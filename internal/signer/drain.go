package signer

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/Labontese/keyroster/internal/keystore"
	"github.com/Labontese/keyroster/internal/krl"
	"github.com/Labontese/keyroster/internal/serial"
	"github.com/Labontese/keyroster/internal/signerdb"
	"github.com/Labontese/keyroster/internal/tlog"
	"github.com/Labontese/keyroster/internal/trust"
	"github.com/Labontese/keyroster/internal/wire"
)

// The refusals of a switch install (03-12e), each an ErrBundleInstall.
var (
	ErrDrainWindowTooShort        = fmt.Errorf("%w: drain_window_too_short", ErrBundleInstall)
	ErrDrainWindowTooLong         = fmt.Errorf("%w: drain_window_too_long", ErrBundleInstall)
	ErrInstallPreviousRequired    = fmt.Errorf("%w: install_previous_required", ErrBundleInstall)
	ErrInstallPreviousInvalid     = fmt.Errorf("%w: install_previous_invalid", ErrBundleInstall)
	ErrInstallPreviousNotExtended = fmt.Errorf("%w: install_previous_not_extended", ErrBundleInstall)
	ErrDrainScanMissing           = fmt.Errorf("%w: drain_scan_missing", ErrBundleInstall)
	// ErrLogKeyNotNewer refuses the install of a log-key change to a key
	// that is no stored log generation above the one in force, with the
	// bundle's algorithm and custody (03-13b). Every signer walk refuses a
	// logged change of that kind by the same name (errLogKeyNotNewer).
	ErrLogKeyNotNewer = fmt.Errorf("%w: log_key_not_newer", ErrBundleInstall)
)

// ErrDrainingKeyUsable refuses a signer start while the backend still
// holds, or cannot say whether it holds, the key of a CA entry the
// installed bundle drains (03-12e): after a switch, ca-rotate retire-key
// removes that key before serve may start.
var ErrDrainingKeyUsable = errors.New("draining_key_still_usable")

// ErrRecoveryConfiguration refuses Serve on a signer started in the
// recovery configuration (Config.Recovery, 03-12e), which holds no CA key.
var ErrRecoveryConfiguration = errors.New("recovery_configuration")

// DrainNote is what a switch install bound for one newly draining CA
// entry (03-12e): its role, generation and trusted_until, and the logged
// certificate of its key with the largest ValidBefore (Recorded false when
// the log records none).
type DrainNote struct {
	Role         string
	Generation   uint32
	TrustedUntil string
	Max          krl.DrainEntry
	Recorded     bool
}

// String is the install-bundle line of n (03-12e): "drain <role>
// generation <g> until <t>; the last certificate the log records for it
// is valid until <v>", with <v> "none recorded" when the log records no
// certificate of the key.
func (n DrainNote) String() string {
	v := "none recorded"
	if n.Recorded {
		v = drainTime(n.Max.ValidBefore)
	}
	return fmt.Sprintf("drain %s generation %d until %s; the last certificate the log records for it is valid until %s", n.Role, n.Generation, n.TrustedUntil, v)
}

// InstallBundleWithPrevious verifies a trust bundle and its policy and
// installs them (KEY-07), as InstallBundle documents, and binds a switch
// (03-12e). previous, when not nil, is the checkpoint note of an
// export-log file kept off the box: it must verify with the log key the
// size rule picks for its size (03-13b), opened through be, cover at least
// one entry and be extended by this log, whether or not the
// install is a switch. An install is a switch when the bundle has a
// draining CA entry that the installed bundle does not have as draining;
// a switch needs previous, and each newly draining entry's trusted_until
// must leave no certificate of its key that the verified log records live
// (krl.DrainBindingHolds), else the install is refused
// drain_window_too_short with that certificate and the earliest acceptable
// trusted_until named. The scan of the log that the binding reads is the
// one the install's own log walk performs; the issuance table is never
// read.
//
// A successor that names another log key than the installed bundle installs
// a log-key change (03-13b): its key must be a stored log generation above
// the one in force, with the bundle's algorithm and custody
// (log_key_not_newer), the old key must open (bundle_key_unavailable) and the
// new key too (rotated_key_unavailable), and it needs previous
// (install_previous_required). One transaction then writes the bundle row,
// the bundle_install entry at index i, whose checkpoint of size i+1 the old
// key signs (the seal), and the log_key_handover entry at i+1, naming the
// bundle's version and both keys, whose checkpoint of size i+2 the new key
// signs under its own origin and which must verify under the bundle's log
// key before COMMIT (rotated_key_unavailable, rolled back). So the database
// holds all of the install or none of it, and never rests at the seal.
//
// On any refusal nothing is written. It returns one DrainNote per newly
// draining entry.
func InstallBundleWithPrevious(ctx context.Context, db *signerdb.DB, be keystore.Backend, pins []string, threshold int,
	bundle, bundleSigs, policy, policySigs []byte, clock serial.Clock, previous []byte) (*trust.Bundle, []DrainNote, error) {
	if db == nil || be == nil {
		return nil, nil, errors.New("signer: InstallBundle needs a state database and a keystore backend")
	}
	if clock == nil {
		clock = time.Now
	}
	// The one clock read of an install: the issued_at bound, InstalledAt
	// and the leaf time (03-12).
	now := clock()
	caKeys, err := db.CAKeys(ctx)
	if errors.Is(err, signerdb.ErrNotInitialised) {
		return nil, nil, ErrNotInitialised
	}
	if err != nil {
		return nil, nil, err
	}
	gens, err := db.CAGenerations(ctx)
	if err != nil {
		return nil, nil, err
	}
	// One budget for install and Status: refuse, before any verification
	// or write, a bundle and policy whose Status reply would not fit
	// wire.MaxStatusFrame, so every installed trust state can be reported.
	// The directory fields are fixed-size, so zero values size them.
	if _, err := statusResponse(caKeys, 0, bundle, bundleSigs, policy, policySigs, statusDirectory{}).Marshal(); err != nil {
		if errors.Is(err, wire.ErrStatusTooLarge) {
			return nil, nil, fmt.Errorf("%w: the bundle, policy and signatures make the Status reply too large: %w", ErrBundleInstall, err)
		}
		return nil, nil, fmt.Errorf("%w: %w", ErrBundleInstall, err)
	}
	// An edited ca_keys row is refused here as at start (03-12, 03-13b).
	if err := checkCAKeysGeneration1(caKeys, gens); err != nil {
		return nil, nil, err
	}
	latest, err := db.LatestBundle(ctx)
	if err != nil && !errors.Is(err, signerdb.ErrNoBundle) {
		return nil, nil, err
	}
	// The log key in force, opened by generation: generation 1 before the
	// genesis install, else the installed bundle's log generation
	// (openOnlineKey, openKeyInForce, 03-13b).
	var (
		logKey    keystore.CAKey
		installed *trust.Bundle
	)
	if latest == nil {
		var g signerdb.CAGeneration
		if g, err = generationOne(gens, "log"); err == nil {
			logKey, err = openOnlineKey(be, g)
		}
	} else if installed, err = trust.ParseBundle(latest.Bundle); err != nil {
		return nil, nil, fmt.Errorf("installed bundle: %w", err)
	} else {
		logKey, _, err = openKeyInForce(be, installed, gens, "log")
	}
	if err != nil {
		return nil, nil, err
	}
	// The install's log walk feeds the drain scan, and opens and checks
	// previous once it knows the log's size and its log keys (03-12e,
	// 03-13b); an earlier log key previous needs opens through be.
	lw, err := newLogWriterWith(ctx, db, logKey, clock, rebuildOptions{drain: true, previous: previous, keys: be})
	if err != nil {
		return nil, nil, err
	}
	var (
		b            *trust.Bundle
		p            *trust.Policy
		installedPol *trust.Policy
	)
	// A successor is verified against the installed record, so that
	// record must be the one the verified log carries.
	if err := checkBundleLogged(latest, lw.loaded.last); err != nil {
		return nil, nil, err
	}
	switch {
	case latest == nil:
		b, p, err = trust.VerifyGenesisBundle(bundle, bundleSigs, policy, policySigs, pins, threshold)
	case len(pins) != 0 || threshold != 0:
		return nil, nil, fmt.Errorf("%w: bundle version %d is installed; a successor is verified against it, so --pin and --threshold apply to the genesis bundle only", ErrBundleInstall, latest.Version)
	default:
		// The upper bound of a switch reads the installed policy too
		// (03-12e).
		installedPol, err = trust.ParsePolicy(latest.Policy)
		if err != nil {
			return nil, nil, fmt.Errorf("installed policy: %w", err)
		}
		b, p, err = trust.VerifySuccessor(installed, latest.Bundle, latest.Policy, bundle, bundleSigs, policy, policySigs)
		if err == nil && b.Version <= latest.Version {
			err = fmt.Errorf("%w: version %d is not above the installed version %d", ErrBundleInstall, b.Version, latest.Version)
		}
	}
	if err != nil {
		return nil, nil, err
	}
	if err := checkIssuedNotAhead(b, now); err != nil {
		return nil, nil, err
	}
	// A log-key change is checked before the bundle's keys, so a log key
	// that is no newer stored generation is refused by that name (03-13b).
	change, changes, err := checkLogKeyChange(b, installed, gens)
	if err != nil {
		return nil, nil, err
	}
	if err := checkBundleKeys(b, caKeys, gens); err != nil {
		return nil, nil, err
	}
	if err := checkOnlineKeysUnchanged(b, installed, gens); err != nil {
		return nil, nil, err
	}
	if err := checkPolicyAdmins(b, p, gens); err != nil {
		return nil, nil, err
	}
	// The verifiers above saw the roots of b and of the installed bundle
	// only; no root of an earlier bundle may be an admin either.
	if err := lw.loaded.checkAdmins(p); err != nil {
		return nil, nil, err
	}
	// The origin is that of the log key the bundle names: the key in force,
	// or the new key of a change, taken from the bundle (checkLogKeyChange
	// found it equal to its stored row), never from the opened key.
	logPub := logKey.PublicKey()
	var newKey keystore.CAKey
	if changes {
		if logPub, err = trust.ParseKey(b.Log.Key); err != nil {
			return nil, nil, fmt.Errorf("%w: the bundle's log key: %w", ErrBundleKeys, err)
		}
		// The new key opens in this run, before anything is written, and
		// signs the handover inside the transaction (03-13b).
		if newKey, err = openRotatedKey(be, change.next); err != nil {
			return nil, nil, err
		}
		if previous == nil {
			return nil, nil, fmt.Errorf("%w: the install of a log-key change (log generation %d to %d) needs --previous, an export-log file of this log kept off the box",
				ErrInstallPreviousRequired, change.old.Generation, change.next.Generation)
		}
	}
	if b.Log.Origin != tlog.Origin(logPub) {
		return nil, nil, fmt.Errorf("%w: log origin %q is not the log key's %q", ErrBundleKeys, b.Log.Origin, tlog.Origin(logPub))
	}
	// The switch's fences, before anything is written (03-12e).
	notes, err := checkSwitchInstall(lw, installed, installedPol, b, p, now, previous != nil)
	if err != nil {
		return nil, nil, err
	}
	enc, err := (&tlog.BundleInstallBody{
		BundleVersion: b.Version, Bundle: bundle, BundleSigs: bundleSigs, Policy: policy, PolicySigs: policySigs,
	}).Encode()
	if err != nil {
		return nil, nil, err
	}
	// handover appends the log_key_handover entry of a change, its
	// checkpoint signed by the new key (03-13b); nothing for another install.
	handover := func(*sql.Tx) error { return nil }
	if changes {
		body, err := (&tlog.LogKeyHandoverBody{BundleVersion: b.Version, OldKey: change.old.PublicKey, NewKey: change.next.PublicKey}).Encode()
		if err != nil {
			return nil, nil, err
		}
		handover = func(tx *sql.Tx) error {
			return lw.appendHandoverLocked(tx, tlog.Leaf{TimeMicros: micros(now), Kind: tlog.KindLogKeyHandover, Body: body}, newKey, logPub)
		}
	}
	// One transaction: the bundle row, the bundle_install entry, whose
	// checkpoint the key in force signs (a change's seal), and a change's
	// handover, so the log never rests at a seal (03-13b).
	err = lw.logTx(ctx, func(tx *sql.Tx) error {
		if err := db.InsertBundle(tx, signerdb.StoredBundle{
			Version: b.Version, Bundle: bundle, BundleSigs: bundleSigs, Policy: policy, PolicySigs: policySigs, InstalledAt: now,
		}); err != nil {
			return err
		}
		if _, err := lw.appendLocked(ctx, tx, tlog.Leaf{TimeMicros: micros(now), Kind: tlog.KindBundleInstall, Body: enc}); err != nil {
			return err
		}
		return handover(tx)
	})
	if err != nil {
		return nil, nil, err
	}
	return b, notes, nil
}

// openPrevious opens previous, the checkpoint note of an export-log file,
// under the log key the size rule picks for the size it claims (at,
// 03-13b): it must verify and cover at least one entry, since a
// checkpoint of the empty log is extended by every log and proves nothing
// (03-12e). A note whose size cannot be read is opened under inForce, the
// walk's own key, for OpenCheckpoint's refusal. That the log extends it is
// the install's log walk's check.
func openPrevious(previous []byte, inForce note.Verifier, at func(n uint64) (note.Verifier, error)) (tlog.Checkpoint, error) {
	v := inForce
	if claim, ok := claimedCheckpoint(previous); ok {
		var err error
		if v, err = at(claim.Size); err != nil {
			return tlog.Checkpoint{}, fmt.Errorf("%w: the checkpoint in --previous covers %d entries: %w", ErrInstallPreviousInvalid, claim.Size, err)
		}
	}
	cp, err := tlog.OpenCheckpoint(previous, v)
	if err != nil {
		return tlog.Checkpoint{}, fmt.Errorf("%w: the checkpoint in --previous does not verify with the log key the size rule picks for its size (%s): %w",
			ErrInstallPreviousInvalid, v.Name(), err)
	}
	if cp.Size == 0 {
		return tlog.Checkpoint{}, fmt.Errorf("%w: the checkpoint in --previous covers 0 entries", ErrInstallPreviousInvalid)
	}
	return cp, nil
}

// checkSwitchInstall applies the fences of a switch to the install of b
// over installed (nil for a genesis install) by lw, the log writer whose
// walk fed the drain scan (03-12e). It refuses drain_scan_missing first
// when lw carries no scan, whatever b is, so a path that did not ask for
// the scan cannot pass by omission. A newly draining entry is one that b
// has as draining and installed does not, by role and generation; an
// entry that was already draining is not bound again, because its end
// never changes. A switch needs previous (install_previous_required), and
// for each newly draining entry the largest ValidBefore that the scan
// recorded for its key must leave no certificate live at its
// trusted_until (krl.DrainBindingHolds), else drain_window_too_short. It
// returns one DrainNote per newly draining entry. Each newly draining
// entry's trusted_until must also be at most drainUpperBound of the
// install's clock reading now, the larger max_ttl_seconds of its role in
// the installed bundle's policy installedPol and in b's policy p, and that
// maximum, else drain_window_too_long; the bound is a sanity bound that
// never falls below the binding, and audit re-derives it with the install
// leaf's time as the clock.
func checkSwitchInstall(lw *Signer, installed *trust.Bundle, installedPol *trust.Policy, b *trust.Bundle, p *trust.Policy, now time.Time, havePrevious bool) ([]DrainNote, error) {
	if lw == nil || lw.loaded.drain == nil {
		return nil, fmt.Errorf("%w: the install was handed no scan of the log", ErrDrainScanMissing)
	}
	newly := newlyDraining(installed, b)
	if len(newly) == 0 {
		return nil, nil
	}
	if !havePrevious {
		return nil, fmt.Errorf("%w: a switch install needs --previous, an export-log file of this log kept off the box", ErrInstallPreviousRequired)
	}
	notes := make([]DrainNote, 0, len(newly))
	for _, ca := range newly {
		pub, err := trust.ParseKey(ca.Key)
		if err != nil {
			return nil, fmt.Errorf("%w: CA %s generation %d: %w", ErrBundleInstall, ca.Role, ca.Generation, err)
		}
		tu, err := unixSeconds(ca.TrustedUntil)
		if err != nil {
			return nil, fmt.Errorf("%w: CA %s generation %d: trusted_until: %w", ErrBundleInstall, ca.Role, ca.Generation, err)
		}
		m, ok := lw.loaded.drain.For(pub.Marshal())
		if ok && !krl.DrainBindingHolds(m.ValidBefore, tu) {
			return nil, fmt.Errorf("%w: the switch of CA %s ends trust at %s, but the log records a certificate of generation %d valid until %s (serial %d, key ID %s, leaf %d); the earliest acceptable trusted_until is %s",
				ErrDrainWindowTooShort, ca.Role, ca.TrustedUntil, ca.Generation, drainTime(m.ValidBefore), m.Serial, m.KeyID, m.Leaf, earliestTrustedUntil(m.ValidBefore))
		}
		bound, err := switchUpperBound(installedPol, p, ca.Role, now, m.ValidBefore)
		if err != nil {
			return nil, fmt.Errorf("%w: the switch of CA %s: %w", ErrDrainWindowTooLong, ca.Role, err)
		}
		if tu > bound {
			return nil, fmt.Errorf("%w: the switch of CA %s ends trust at %s, above the latest acceptable %s",
				ErrDrainWindowTooLong, ca.Role, ca.TrustedUntil, drainTime(bound))
		}
		notes = append(notes, DrainNote{Role: ca.Role, Generation: ca.Generation, TrustedUntil: ca.TrustedUntil, Max: m, Recorded: ok})
	}
	return notes, nil
}

// drainUpperBound is the latest trusted_until a switch install accepts
// (03-12e): max(signerNow + the larger TTL, maxVB) + 300 +
// MaxDrainAllowance + 300, an overflow being an error.
func drainUpperBound(signerNow, ttlPrev, ttlNext, maxVB uint64) (uint64, error) {
	ttl := max(ttlPrev, ttlNext)
	if signerNow > math.MaxUint64-ttl {
		return 0, errors.New("signer-now plus the larger max TTL overflows")
	}
	base := max(signerNow+ttl, maxVB)
	add := uint64(trust.DrainMargin) + uint64(trust.MaxDrainAllowance/time.Second) + krl.PruneMargin
	if base > math.MaxUint64-add {
		return 0, errors.New("the upper bound overflows")
	}
	return base + add, nil
}

// switchUpperBound is drainUpperBound for a switch of role installed at
// now, with the larger max_ttl_seconds of the role in the installed
// policy and in the new one, and maxVB the largest logged ValidBefore of
// the draining key (0 when none). A policy without the role's profile, or
// a clock before 1970, cannot give a bound and refuses (03-12e).
func switchUpperBound(installedPol, p *trust.Policy, role string, now time.Time, maxVB uint64) (uint64, error) {
	ttlPrev, okPrev := trust.RoleMaxTTL(installedPol, role)
	ttlNext, okNext := trust.RoleMaxTTL(p, role)
	if !okPrev || !okNext {
		return 0, errors.New("the upper bound cannot be computed: a policy has no profile of the role")
	}
	if now.Unix() < 0 {
		return 0, errors.New("the upper bound cannot be computed: the signer's clock reads before 1970")
	}
	return drainUpperBound(uint64(now.Unix()), ttlPrev, ttlNext, maxVB) //nolint:gosec // G115: not before 1970, checked above
}

// newlyDraining returns the draining entries of b that installed (nil for
// none) does not have as draining, by role and generation (03-12e).
func newlyDraining(installed, b *trust.Bundle) []trust.CAEntry {
	var out []trust.CAEntry
	for _, ca := range b.CAs {
		if ca.State != "draining" {
			continue
		}
		was := false
		if installed != nil {
			for _, old := range installed.CAs {
				if old.Role == ca.Role && old.Generation == ca.Generation && old.State == "draining" {
					was = true
					break
				}
			}
		}
		if !was {
			out = append(out, ca)
		}
	}
	return out
}

// unixSeconds is the Unix seconds of a TimeFormat time; a time before 1970
// is an error, never converted to a wrapped uint64 (03-12e).
func unixSeconds(s string) (uint64, error) {
	t, err := time.Parse(trust.TimeFormat, s)
	if err != nil {
		return 0, err
	}
	if t.Unix() < 0 {
		return 0, fmt.Errorf("%s is before 1970", s)
	}
	return uint64(t.Unix()), nil //nolint:gosec // G115: not before 1970, checked above
}

// maxTimeFormat is the last second TimeFormat renders, 9999-12-31T23:59:59Z.
const maxTimeFormat = 253402300799

// drainTime renders Unix seconds u for a refusal or a drain line: in
// trust.TimeFormat when that format can render it, as "forever" for
// ssh.CertTimeInfinity and as the decimal seconds otherwise, so a
// ValidBefore at or above 2^63 is never rendered as a negative time
// (03-12e).
func drainTime(u uint64) string {
	switch {
	case u <= maxTimeFormat:
		return time.Unix(int64(u), 0).UTC().Format(trust.TimeFormat)
	case u == math.MaxUint64:
		return "forever"
	}
	return fmt.Sprintf("%d s after 1970", u)
}

// earliestTrustedUntil renders krl.EarliestTrustedUntil(validBefore) for
// the drain_window_too_short refusal (03-12e).
func earliestTrustedUntil(validBefore uint64) string {
	e, ok := krl.EarliestTrustedUntil(validBefore)
	if !ok {
		return "none (that certificate never expires)"
	}
	return drainTime(e)
}

// drainFeed is the signer's one call into tlog.LeafCertificates (03-12e):
// it adds every certificate leaf l (index idx) records to acc. A
// certificate that cannot be read fails the log walk with errLogMismatch,
// never skipped.
func drainFeed(acc *krl.DrainMax, idx uint64, l tlog.Leaf) error {
	certs, err := tlog.LeafCertificates(l)
	if err == nil {
		for _, c := range certs {
			if err = acc.Add(idx, c); err != nil {
				break
			}
		}
	}
	if err != nil {
		return fmt.Errorf("%w: drain scan: leaf %d (%s): %w", errLogMismatch, idx, l.Kind, err)
	}
	return nil
}
