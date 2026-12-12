package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/mod/sumdb/note"

	"github.com/Labontese/keyroster/internal/cert"
	"github.com/Labontese/keyroster/internal/certprofile"
	"github.com/Labontese/keyroster/internal/directory"
	"github.com/Labontese/keyroster/internal/krl"
	"github.com/Labontese/keyroster/internal/tlog"
	"github.com/Labontese/keyroster/internal/trust"
	"github.com/Labontese/keyroster/internal/webauthn"
	"github.com/Labontese/keyroster/internal/wire"
)

// maxLine bounds one export line (a bundle_install leaf carries up to four
// 1 MiB documents, base64 encoded, plus its decoded object).
const maxLine = 16 << 20

// Options configures Verify.
type Options struct {
	// Pins are the SHA256 fingerprints of the offline root keys, obtained
	// out of band. They are the only trust anchor. They name the root set
	// of one trust bundle in the log, the anchor bundle: the genesis
	// bundle, or a later one such as the current roots after a rotation.
	// The anchor's signatures by the pinned roots cover its prev hash, so
	// every earlier bundle is authenticated through the prev-hash chain;
	// the log key and the CA keys are taken from bundle_install entries in
	// that chain, never from the export otherwise.
	Pins []string
	// Threshold is the number of pinned roots that must have signed the
	// anchor bundle; it must equal that bundle's own threshold.
	Threshold int
	// Previous is an earlier signed checkpoint of the same log (optional).
	// The export must extend it: at least as many entries, and its first
	// entries must reproduce the earlier root.
	Previous []byte
	// CertificatesFrom, when set, makes Verify list in Report.Certificates
	// every certificate the log holds at or after that index (03-06b).
	CertificatesFrom *uint64
	// InstallationID is the installation ID the auditor expects: a trust
	// bundle's installation_id, from the ceremony transcript's
	// Installation ID line (03-14c, F05). Empty means not checked by
	// Verify; keyroster audit verify then refuses an installation-bound
	// log unbound (Q-C7). With it, Verify refuses a log whose trust bundle
	// in force names another installation or none. The comparison is with
	// the bundle in force, not the anchor, because trust.VerifySuccessor
	// carries an installation ID unchanged once it is set, while the
	// anchor may predate it.
	InstallationID string
	// Now is the verifier's clock in Unix microseconds; 0 disables the
	// bound (03-14c, F10). With it, Verify refuses a log whose last entry
	// is more than maxLeafAheadMicros (krl.PruneMargin) after Now, with
	// ErrEntryAhead. An entry may be left out of a KRL issued at T only if
	// T >= ValidBefore + krl.PruneMargin, and an accepted issued_at is at
	// most Now + the allowance, so with the allowance equal to PruneMargin
	// an accepted KRL leaves out only certificates already expired at the
	// verifier's clock. The bound is detective: a signer whose clock ran
	// ahead writes the same entries, and keeps writing them at least that
	// late, because appendLocked clamps leaf times forward.
	Now uint64
}

// ErrEntryAhead is wrapped by Verify's refusal of a log whose last entry
// is dated more than maxLeafAheadMicros after Options.Now (03-14c, F10).
var ErrEntryAhead = errors.New("audit: an entry is dated past this verifier's clock")

// maxLeafAheadMicros is how far, in microseconds, the last entry may be
// dated after Options.Now. It is krl.PruneMargin by definition and must
// not exceed it: a larger allowance would let an accepted KRL leave out a
// certificate still valid at the verifier's clock (03-14c, F10).
const maxLeafAheadMicros = krl.PruneMargin * 1_000_000

// entryAheadError is Verify's ErrEntryAhead refusal, with its own text.
type entryAheadError struct{ msg string }

func (e *entryAheadError) Error() string { return e.msg }
func (e *entryAheadError) Unwrap() error { return ErrEntryAhead }

// LoggedCertificate is a certificate a verified log holds: the index and
// kind of its entry and the certificate (SSH wire format) from the
// verified leaf bytes. An issue or login_issue entry holds one; a
// revocation_recovery entry holds every certificate it carries.
type LoggedCertificate struct {
	Index uint64
	Kind  tlog.Kind
	Cert  []byte
}

// PublishedKRL is one published KRL version as the log proves it: the KRL
// re-derived from the log's revocations (verifyKRLPublish), its manifest
// and the ops key's signature, which together are what keyroster-server
// served (serverclient.KRLDocument).
type PublishedKRL struct {
	KRL      []byte
	Manifest []byte
	Sig      []byte
}

// Report summarizes a verified export.
type Report struct {
	Size    uint64
	Root    []byte
	Counts  map[tlog.Kind]uint64
	Serials int // issued certificates (issue leaves), each re-verified
	// IssuedByCA counts the issue leaves per CA role (user, host, machine).
	IssuedByCA map[string]int
	// SummarizedRefusals is the total of all refusal_summary counts:
	// refusals that were counted but not logged individually.
	SummarizedRefusals uint64
	// BundleVersion and PolicyVersion are those of the last installed
	// trust bundle and policy; LogKey is the log key they name.
	BundleVersion uint64
	PolicyVersion uint64
	LogKey        ssh.PublicKey
	// CheckpointKey is the log key that signed the final checkpoint, the
	// one the size rule picks (03-13b). EndsAtChange is set when the last
	// entry installs a log-key change: CheckpointKey is then the old key,
	// whose checkpoint is the change's seal, and LogKey, the new key, has
	// signed nothing in the export.
	CheckpointKey ssh.PublicKey
	EndsAtChange  bool
	// AnchorVersion is the version of the first trust bundle in the log
	// whose root set and threshold are exactly the pins (the anchor).
	AnchorVersion uint64
	// Revocations counts the revoke requests (a subject revocation split
	// over several revoke entries counts once), RevokedEntries the entries
	// their revoke entries list, and KRLPublishes the krl_publish entries;
	// KRLVersion is the last published KRL version (0: none).
	Revocations    int
	RevokedEntries int
	KRLPublishes   int
	KRLVersion     uint64
	// Recoveries counts the revocation_recovery entries (03-06b).
	Recoveries int
	// PendingNegativeProbes counts the negative probe_issue entries after
	// the last krl_publish entry of the log: negative probe serials no
	// published KRL lists yet (03-10, informational; they ride the hourly
	// republish).
	PendingNegativeProbes int
	// Certificates lists, with Options.CertificatesFrom, every
	// certificate at or after that index, in log order: those of the
	// issue and login_issue entries and every certificate a
	// revocation_recovery entry carries.
	Certificates []LoggedCertificate
	// LastKRL is the last krl_publish entry's KRL version, nil when the
	// log has none.
	LastKRL *PublishedKRL
	// Bundle is the trust bundle in force at the end of the log.
	Bundle *trust.Bundle
	// LastTimeMicros is the last entry's leaf time (03-14c, F10).
	LastTimeMicros uint64
}

// anchor is the trust state in force at a point of the log: the last
// bundle and policy that verified against the pins (genesis) or against
// their predecessor (successor), and the keys taken from them.
type anchor struct {
	bundle    *trust.Bundle
	canonical []byte
	policy    *trust.Policy
	policyDoc []byte // the policy's bytes, which a successor's policy chains to
	logKey    ssh.PublicKey
	// logGen is the generation of logKey: 1 for the first bundle's log key,
	// then the logged generation each change installs (03-13b).
	logGen   uint32
	activeCA map[string]ssh.PublicKey // role -> active CA key
	// anchorVersion is the version of the first accepted bundle whose root
	// set and threshold equal the pins (0: none yet); lastMismatch is why
	// the last accepted bundle did not match them.
	anchorVersion uint64
	lastMismatch  error
	// roots are the root keys of every accepted bundle. A retired root
	// may still exist, so no later policy may name one as an admin
	// (KEY-07). It is one set, added to once per bundle, so the check
	// costs each bundle its own admins, not every earlier root again.
	roots trust.RootKeySet
	// gens are the CA key generations the log records (03-12): the
	// ca_init keys as generation 1 and every ca_generation entry.
	gens generationRegistry
	// drain is the drain accumulator (03-12e): per CA key, the logged
	// certificate with the largest ValidBefore among the leaves verified
	// so far, fed from tlog.LeafCertificates as the signer's install is.
	drain *krl.DrainMax
}

// generationRegistry is what audit verify has recorded of the CA key
// generations (03-12). byRole lists each role's generations in order,
// keys maps the raw key bytes of every recorded generation, of any role,
// to the generation that holds them, and initRoles are the roles a
// ca_init entry named (initSeen: one has been seen).
type generationRegistry struct {
	byRole    map[string][]tlog.CAGenerationBody
	keys      map[string]string
	initRoles map[string]bool
	initSeen  bool
}

// caGenerationRoles are the roles a ca_generation entry may name.
var caGenerationRoles = map[string]bool{"user": true, "host": true, "machine": true, "ops": true, "log": true}

func (r *generationRegistry) init() {
	if r.byRole == nil {
		r.byRole, r.keys, r.initRoles = map[string][]tlog.CAGenerationBody{}, map[string]string{}, map[string]bool{}
	}
}

func (r *generationRegistry) record(g tlog.CAGenerationBody) {
	r.init()
	r.byRole[g.Role] = append(r.byRole[g.Role], g)
	if _, seen := r.keys[string(g.PublicKey)]; !seen {
		r.keys[string(g.PublicKey)] = fmt.Sprintf("generation %d of %s", g.Generation, g.Role)
	}
}

// addInit records each key of a ca_init entry as generation 1 of its role,
// by its raw bytes and without refusing anything: no audit fixture before
// 03-12 writes a ca_init entry before its first bundle, and one writes a
// key that does not parse.
func (r *generationRegistry) addInit(body *tlog.CAInitBody) {
	r.init()
	for _, k := range body.Keys {
		if len(r.byRole[k.Role]) == 0 {
			r.record(tlog.CAGenerationBody{Role: k.Role, Generation: 1, PublicKey: k.PublicKey, Alg: k.Alg, Custody: k.Custody})
		}
		r.initRoles[k.Role] = true
	}
	r.initSeen = true
}

// addFirstLogKey counts pub, the first bundle's log key, as generation 1 of
// log among the logged keys, unless the log already records it, as a
// ca_init entry does (03-13b). So no ca_generation entry may name it
// again, in a log with or without a ca_init entry, and no later change can
// return to it as a newer generation. It is not added to byRole, which
// keeps what the ca_init and ca_generation entries record.
func (r *generationRegistry) addFirstLogKey(pub ssh.PublicKey) {
	r.init()
	if _, seen := r.keys[string(pub.Marshal())]; !seen {
		r.keys[string(pub.Marshal())] = "generation 1 of log"
	}
}

// logChange returns the generation of pub, the log key trust bundle b names
// in place of old, the log key in force at generation inForce (03-13b): pub
// must be a generation of role log that the log records, with b's
// algorithm and custody, above inForce. Every refusal is
// log_key_not_newer, the name the signer's install gives the same rule
// once it accepts a log-key change (03-13b S6).
// Validate binds b's log algorithm, and addGeneration a ca_generation's,
// to the key's type, but addInit records a ca_init entry's keys as they
// are, so a ca_init entry that records the log key under another
// algorithm reaches the algorithm refusal through Verify.
func (r *generationRegistry) logChange(b *trust.Bundle, pub, old ssh.PublicKey, inForce uint32) (uint32, error) {
	change := fmt.Sprintf("trust bundle v%d changes the log key from %s (generation %d in force) to %s",
		b.Version, ssh.FingerprintSHA256(old), inForce, ssh.FingerprintSHA256(pub))
	for _, g := range r.byRole["log"] {
		if !bytes.Equal(g.PublicKey, pub.Marshal()) {
			continue
		}
		switch {
		case g.Alg != b.Log.Alg || g.Custody != b.Log.Custody:
			return 0, fmt.Errorf("log_key_not_newer: %s, named with algorithm %s and custody %s, but generation %d of log records algorithm %s and custody %s",
				change, b.Log.Alg, b.Log.Custody, g.Generation, g.Alg, g.Custody)
		case g.Generation <= inForce:
			return 0, fmt.Errorf("log_key_not_newer: %s, generation %d of log, which is not above the generation in force", change, g.Generation)
		}
		return g.Generation, nil
	}
	also := ""
	if label, ok := r.keys[string(pub.Marshal())]; ok {
		also = "; it is " + label
	}
	return 0, fmt.Errorf("log_key_not_newer: %s, which no ca_generation entry of role log records%s", change, also)
}

// addGeneration checks a ca_generation entry against the trust state a in
// force and records it: the role must be one of the five, a bundle_install
// must have come before it, its key must parse with the body's algorithm,
// its generation must be the role's recorded maximum plus 1 (every role is
// at generation 1 with or without a ca_init entry), and its key must equal
// no recorded generation of any role, no root of any accepted bundle, no
// key of the bundle in force and no admin of the policy in force.
func (a *anchor) addGeneration(body *tlog.CAGenerationBody) error {
	if !caGenerationRoles[body.Role] {
		return fmt.Errorf("ca_generation names the role %q, which is none of user, host, machine, ops and log", body.Role)
	}
	if a.bundle == nil {
		return errors.New("ca_generation comes before any bundle_install")
	}
	pub, err := ssh.ParsePublicKey(body.PublicKey)
	if err != nil {
		return fmt.Errorf("ca_generation key: %w", err)
	}
	if pub.Type() != body.Alg {
		return fmt.Errorf("ca_generation records algorithm %s for a %s key", body.Alg, pub.Type())
	}
	last := uint32(1)
	if gs := a.gens.byRole[body.Role]; len(gs) > 0 {
		last = gs[len(gs)-1].Generation
	}
	if body.Generation != last+1 {
		return fmt.Errorf("ca_generation %d of %s does not follow generation %d", body.Generation, body.Role, last)
	}
	fp := ssh.FingerprintSHA256(pub)
	if prior, ok := a.gens.keys[string(body.PublicKey)]; ok {
		return fmt.Errorf("the key %s of ca_generation %d of %s is %s", fp, body.Generation, body.Role, prior)
	}
	if a.roots[string(pub.Marshal())] {
		return fmt.Errorf("the key %s of ca_generation %d of %s is a root of an accepted trust bundle", fp, body.Generation, body.Role)
	}
	equal := func(key string) bool {
		k, err := trust.ParseKey(key)
		return err == nil && bytes.Equal(k.Marshal(), pub.Marshal())
	}
	if b := a.bundle; b != nil {
		for _, ca := range b.CAs {
			if equal(ca.Key) {
				return fmt.Errorf("the key %s of ca_generation %d of %s is the %s CA key of trust bundle v%d", fp, body.Generation, body.Role, ca.Role, b.Version)
			}
		}
		if equal(b.OpsKey.Key) || equal(b.Log.Key) {
			return fmt.Errorf("the key %s of ca_generation %d of %s is the ops or log key of trust bundle v%d", fp, body.Generation, body.Role, b.Version)
		}
	}
	if a.policy != nil {
		for _, adm := range a.policy.Admins {
			if equal(adm.Key) {
				return fmt.Errorf("the key %s of ca_generation %d of %s is policy admin %s", fp, body.Generation, body.Role, adm.Name)
			}
		}
	}
	a.gens.record(*body)
	return nil
}

// checkLoggedGenerations requires every CA entry of b in state next, every
// active CA entry above generation 1, and, once a ca_init entry has been
// seen, every active CA entry of a role it named, to equal a recorded
// generation on role, generation, key, algorithm and custody (03-12). An
// active entry above generation 1 is checked with or without a ca_init
// entry (03-13), because an emergency successor can make a fresh key active
// directly; a log with no ca_init entry leaves only the generation 1 active
// entries unchecked, which only a ca_init entry records.
func (r *generationRegistry) checkLoggedGenerations(b *trust.Bundle) error {
	for _, ca := range b.CAs {
		switch {
		case ca.State == "next":
		case ca.State == "active" && (ca.Generation > 1 || r.initSeen && r.initRoles[ca.Role]):
		default:
			continue
		}
		pub, err := trust.ParseKey(ca.Key)
		if err != nil {
			return fmt.Errorf("bundle_install: %s CA key: %w", ca.Role, err)
		}
		found := false
		for _, g := range r.byRole[ca.Role] {
			if g.Generation == ca.Generation && bytes.Equal(g.PublicKey, pub.Marshal()) && g.Alg == ca.Alg && g.Custody == ca.Custody {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("trust bundle v%d: its %s CA entry %s (generation %d, %s) is no generation the log records", b.Version, ca.State, ca.Role, ca.Generation, ssh.FingerprintSHA256(pub))
		}
	}
	return nil
}

// install verifies one bundle_install entry and makes its bundle the one in
// force. The first must be a genesis bundle (version 1, all-zero prev)
// signed by its own root threshold; every later one must be a valid
// successor of the bundle in force (TUF rule), with its policy chained to
// the policy in force, and its policy must name no root of any earlier
// bundle as an admin. The first bundle's log key is generation 1 of log; a
// bundle that names another log key than the bundle in force must name a
// logged generation of role log above the one in force (03-13b,
// logChange). The first accepted bundle whose root set and threshold are
// exactly opts' pins becomes the anchor (trust.MatchPins); Verify fails at
// the end of the log if there is none. It is installAt with the leaf time
// 0 (03-12e): the smallest leaf time, under which both checks that read it
// are at their strictest, so a caller that has no leaf time can never pass
// a bundle those checks would refuse at its real one: every bundle with a
// CA entry that is not active, a switch included, issued after
// 1970-01-01T00:05:00Z is refused issued_at_after_install_leaf. A leaf
// time of 2^64 - 1 would pass every issued_at and must never stand in for
// an unknown one. The size rule's log keys and the seals they demand are
// Verify's, which knows each entry's index and the checkpoint line.
func (a *anchor) install(body *tlog.BundleInstallBody, opts Options) error {
	return a.installAt(body, opts, 0)
}

// installAt is install for the bundle_install entry whose leaf time is
// leafMicros (03-12e). Before the bundle replaces the one in force, a
// switch's newly draining entries are bound to the verified leaves before
// it and to the upper bound the signer applies with the leaf time as its
// clock, and a bundle that carries a CA entry that is not active may not be
// issued after the leaf time plus 300 s.
func (a *anchor) installAt(body *tlog.BundleInstallBody, opts Options, leafMicros uint64) error {
	var (
		b   *trust.Bundle
		p   *trust.Policy
		err error
	)
	if a.bundle == nil {
		b, p, err = verifySelfSignedGenesis(body)
		if err != nil {
			return fmt.Errorf("bundle_install is not a valid genesis bundle: %w", err)
		}
	} else {
		b, p, err = trust.VerifySuccessor(a.bundle, a.canonical, a.policyDoc, body.Bundle, body.BundleSigs, body.Policy, body.PolicySigs)
		if err != nil {
			return fmt.Errorf("bundle_install is not a valid successor of trust bundle v%d: %w", a.bundle.Version, err)
		}
	}
	if body.BundleVersion != b.Version {
		return fmt.Errorf("bundle_install records bundle version %d, but its bundle is version %d", body.BundleVersion, b.Version)
	}
	// VerifySuccessor checks the policy against next's and prev's roots
	// only; a root retired earlier must not become an admin either.
	if err := trust.CheckAdminsNotRootSet(p, a.roots); err != nil {
		return fmt.Errorf("trust bundle v%d: a root of an earlier trust bundle stays a root: %w", b.Version, err)
	}
	// A next CA entry, an active one above generation 1, and an active one
	// of a role a ca_init entry named must be a generation the log records
	// (03-12, 03-13).
	if err := a.gens.checkLoggedGenerations(b); err != nil {
		return err
	}
	// The switch's binding and upper bound, re-derived from the leaves
	// before this one, and the install-time rule (03-12e).
	if err := a.checkDrainBinding(b, p, leafMicros); err != nil {
		return err
	}
	if err := checkIssuedBeforeInstall(b, leafMicros); err != nil {
		return err
	}
	logKey, err := trust.ParseKey(b.Log.Key)
	if err != nil {
		return fmt.Errorf("bundle_install: log key: %w", err)
	}
	// The log key's generation (03-13b): 1 for the first bundle's, and a
	// change only to a newer logged generation of role log.
	logGen := a.logGen
	switch {
	case a.logKey == nil:
		logGen = 1
	case !bytes.Equal(a.logKey.Marshal(), logKey.Marshal()):
		if logGen, err = a.gens.logChange(b, logKey, a.logKey, a.logGen); err != nil {
			return err
		}
	}
	active := map[string]ssh.PublicKey{}
	for _, ca := range b.CAs {
		if ca.State != "active" {
			continue
		}
		pub, err := trust.ParseKey(ca.Key)
		if err != nil {
			return fmt.Errorf("bundle_install: %s CA key: %w", ca.Role, err)
		}
		active[ca.Role] = pub
	}
	if a.logKey == nil {
		a.gens.addFirstLogKey(logKey)
	}
	a.bundle, a.canonical, a.policy, a.policyDoc, a.logKey, a.logGen, a.activeCA = b, body.Bundle, p, body.Policy, logKey, logGen, active
	if a.roots == nil {
		a.roots = trust.RootKeySet{}
	}
	if err := a.roots.Add(b.Root.Keys); err != nil {
		return fmt.Errorf("trust bundle v%d: %w", b.Version, err)
	}
	if a.anchorVersion == 0 {
		// b is the bundle the verifier returned, so its signatures by its
		// own root threshold were checked; MatchPins adds that this root
		// set and threshold are exactly the pinned ones.
		if err := trust.MatchPins(b, opts.Pins, opts.Threshold); err != nil {
			a.lastMismatch = fmt.Errorf("trust bundle v%d: %w", b.Version, err)
		} else {
			a.anchorVersion = b.Version
		}
	}
	return nil
}

// feedDrain adds every certificate that leaf l, entry idx, records to acc
// (03-12e). A certificate that cannot be read is an error, never skipped.
func feedDrain(acc *krl.DrainMax, idx uint64, l tlog.Leaf) error {
	if acc == nil {
		return errors.New("the verifier holds no scan of the log")
	}
	certs, err := tlog.LeafCertificates(l)
	if err != nil {
		return err
	}
	for _, c := range certs {
		if err := acc.Add(idx, c); err != nil {
			return err
		}
	}
	return nil
}

// checkDrainBinding applies the signer's install binding to b, the bundle
// about to replace a.bundle (03-12e): for each CA entry b has as draining
// and a.bundle does not, by role and generation, the largest ValidBefore
// that the verified leaves before it record for its key must leave no
// certificate live at its trusted_until (krl.DrainBindingHolds), the one
// rule the signer applies too. An entry that was already draining is not
// bound again, because its end never changes. Its trusted_until may then
// be no later than the signer's upper bound, computed with the leaf time
// leafMicros, in whole seconds, as the signer's clock, the role's larger
// max_ttl_seconds of the policy in force and of p, the new policy, and the
// same largest ValidBefore (refused drain_window_too_long). Like the
// issued_at rule this is detective (T-03-413): leaf times are clamped
// forward, so the install's leaf time is at or after the clock reading the
// signer computed its bound with, audit is never stricter than the signer
// was, and a signer that skipped the bound is caught after the fact.
func (a *anchor) checkDrainBinding(b *trust.Bundle, p *trust.Policy, leafMicros uint64) error {
	for _, ca := range b.CAs {
		if ca.State != "draining" || a.wasDraining(ca) {
			continue
		}
		if a.drain == nil {
			return fmt.Errorf("drain scan: trust bundle v%d switches CA %s, but the verifier holds no scan of the log", b.Version, ca.Role)
		}
		pub, err := trust.ParseKey(ca.Key)
		if err != nil {
			return fmt.Errorf("bundle_install: %s CA key: %w", ca.Role, err)
		}
		end, err := time.Parse(trust.TimeFormat, ca.TrustedUntil)
		if err != nil || end.Unix() < 0 {
			return fmt.Errorf("trust bundle v%d: CA %s generation %d: trusted_until %q cannot be bound", b.Version, ca.Role, ca.Generation, ca.TrustedUntil)
		}
		m, ok := a.drain.For(pub.Marshal())
		if ok && !krl.DrainBindingHolds(m.ValidBefore, uint64(end.Unix())) { //nolint:gosec // G115: not before 1970, checked above
			return fmt.Errorf("drain_window_too_short: the switch of CA %s ends trust at %s, but the log records a certificate of generation %d valid until %s (serial %d, key ID %s, leaf %d); the earliest acceptable trusted_until is %s",
				ca.Role, ca.TrustedUntil, ca.Generation, drainTime(m.ValidBefore), m.Serial, m.KeyID, m.Leaf, earliestTrustedUntil(m.ValidBefore))
		}
		ttlPrev, okPrev := trust.RoleMaxTTL(a.policy, ca.Role)
		ttlNext, okNext := trust.RoleMaxTTL(p, ca.Role)
		if !okPrev || !okNext {
			return fmt.Errorf("drain_window_too_long: the switch of CA %s: the upper bound cannot be computed: a policy has no profile of the role", ca.Role)
		}
		bound, err := drainUpperBound(leafMicros/1_000_000, ttlPrev, ttlNext, m.ValidBefore)
		if err != nil {
			return fmt.Errorf("drain_window_too_long: the switch of CA %s: %w", ca.Role, err)
		}
		if uint64(end.Unix()) > bound { //nolint:gosec // G115: not before 1970, checked above
			return fmt.Errorf("drain_window_too_long: the switch of CA %s ends trust at %s, above the latest acceptable %s",
				ca.Role, ca.TrustedUntil, drainTime(bound))
		}
	}
	return nil
}

// drainUpperBound is the signer's upper bound of a switch's trusted_until
// (03-12e): max(signerNow + the larger TTL, maxVB) + 300 +
// MaxDrainAllowance + 300, an overflow being an error.
func drainUpperBound(signerNow, ttlPrev, ttlNext, maxVB uint64) (uint64, error) {
	ttl := max(ttlPrev, ttlNext)
	if signerNow > math.MaxUint64-ttl {
		return 0, errors.New("the install entry's time plus the larger max TTL overflows")
	}
	base := max(signerNow+ttl, maxVB)
	add := uint64(trust.DrainMargin) + uint64(trust.MaxDrainAllowance/time.Second) + krl.PruneMargin
	if base > math.MaxUint64-add {
		return 0, errors.New("the upper bound overflows")
	}
	return base + add, nil
}

// checkIssuedBeforeInstall refuses issued_at_after_install_leaf (03-12e): a
// bundle that carries a CA entry whose state is not active may be issued
// no later than its install entry's leaf time leafMicros plus 300 s, the
// margin the signer's bundle_issued_in_future check allows. It is
// detective (T-03-413): that check compares with the signer's clock
// reading, the leaf time is clamped forward to at or after it, so audit
// refuses only what that check would have refused and catches a signer
// that skipped it after the fact. It is never retroactive: no log written
// before 03-12 holds a bundle with an entry that is not active, so a
// bundle of active entries only, issued by a ceremony clock that ran
// ahead, still verifies.
func checkIssuedBeforeInstall(b *trust.Bundle, leafMicros uint64) error {
	if !slices.ContainsFunc(b.CAs, func(ca trust.CAEntry) bool { return ca.State != "active" }) {
		return nil
	}
	issued, err := time.Parse(trust.TimeFormat, b.IssuedAt)
	if err != nil {
		return fmt.Errorf("trust bundle v%d: issued_at %q: %w", b.Version, b.IssuedAt, err)
	}
	if issued.Unix() < 0 {
		return nil // before 1970: never after a leaf time
	}
	issuedMicros := uint64(issued.Unix()) * 1_000_000 //nolint:gosec // G115: not before 1970, checked above; at most 9999-12-31, so no overflow
	const margin = krl.PruneMargin * 1_000_000
	if leafMicros > math.MaxUint64-margin || issuedMicros <= leafMicros+margin {
		return nil
	}
	return fmt.Errorf("issued_at_after_install_leaf: trust bundle v%d is issued at %s, after its install entry's time %s plus 300 s",
		b.Version, b.IssuedAt, leafTime(leafMicros))
}

// leafTime renders a leaf time in microseconds as RFC 3339 UTC with its
// fraction (03-12e).
func leafTime(us uint64) string {
	if us > math.MaxInt64 {
		return fmt.Sprintf("%d microseconds after 1970", us)
	}
	return time.UnixMicro(int64(us)).UTC().Format(time.RFC3339Nano)
}

// wasDraining reports whether the bundle in force has ca's role and
// generation as draining (03-12e).
func (a *anchor) wasDraining(ca trust.CAEntry) bool {
	if a.bundle == nil {
		return false
	}
	for _, old := range a.bundle.CAs {
		if old.Role == ca.Role && old.Generation == ca.Generation && old.State == "draining" {
			return true
		}
	}
	return false
}

// maxTimeFormat is the last second trust.TimeFormat renders,
// 9999-12-31T23:59:59Z.
const maxTimeFormat = 253402300799

// drainTime renders Unix seconds u as the signer's refusal does (03-12e):
// in trust.TimeFormat when that format can render it, as "forever" for
// ssh.CertTimeInfinity and as the decimal seconds otherwise.
func drainTime(u uint64) string {
	switch {
	case u <= maxTimeFormat:
		return time.Unix(int64(u), 0).UTC().Format(trust.TimeFormat)
	case u == math.MaxUint64:
		return "forever"
	}
	return fmt.Sprintf("%d s after 1970", u)
}

// earliestTrustedUntil renders krl.EarliestTrustedUntil(validBefore)
// (03-12e).
func earliestTrustedUntil(validBefore uint64) string {
	e, ok := krl.EarliestTrustedUntil(validBefore)
	if !ok {
		return "none (that certificate never expires)"
	}
	return drainTime(e)
}

// verifySelfSignedGenesis verifies the first bundle_install entry as a
// genesis bundle pinned to its own root set and threshold: version 1 with
// the all-zero prev, its policy hash, and its own threshold of its roots
// signing both documents. Whether those roots are the operator's is decided
// by the anchor (trust.MatchPins), not here.
func verifySelfSignedGenesis(body *tlog.BundleInstallBody) (*trust.Bundle, *trust.Policy, error) {
	g, err := trust.ParseBundle(body.Bundle)
	if err != nil {
		return nil, nil, fmt.Errorf("bundle: %w", err)
	}
	own := make([]string, 0, len(g.Root.Keys))
	for _, rk := range g.Root.Keys {
		pub, err := trust.ParseKey(rk.Key)
		if err != nil {
			return nil, nil, fmt.Errorf("bundle: root key: %w", err)
		}
		own = append(own, ssh.FingerprintSHA256(pub))
	}
	return trust.VerifyGenesisBundle(body.Bundle, body.BundleSigs, body.Policy, body.PolicySigs, own, int(g.Root.Threshold))
}

// checkIssue checks an issue leaf's certificate against the bundle and
// policy in force: it must be signed by the active CA of the leaf's role,
// be a host certificate exactly for the host role, carry the policy
// version in force in its key ID and in the leaf, and stay within the
// role's certificate profile of that policy (cert.CheckIssued: validity
// cap, extensions, critical options, principals, subject key), with a
// validity that starts where cert.Build puts it for an issuance between
// the serial and leafMicros (both microsecond times; see Verify).
func (a *anchor) checkIssue(b *tlog.IssueBody, c *ssh.Certificate, kid cert.KeyID, leafMicros uint64) error {
	role := kid.CA
	if a.bundle == nil {
		return errors.New("issue entry before the first bundle_install: no root-signed CA key is in force")
	}
	want, ok := a.activeCA[role]
	if !ok {
		return fmt.Errorf("trust bundle v%d has no active %s CA", a.bundle.Version, role)
	}
	if !bytes.Equal(c.SignatureKey.Marshal(), want.Marshal()) {
		return fmt.Errorf("certificate for CA role %s signed by %s, not by the role's active CA %s in trust bundle v%d",
			role, ssh.FingerprintSHA256(c.SignatureKey), ssh.FingerprintSHA256(want), a.bundle.Version)
	}
	wantType := uint32(ssh.UserCert)
	if role == trust.RoleHost {
		wantType = ssh.HostCert
	}
	if c.CertType != wantType {
		return fmt.Errorf("certificate type %s for CA role %s, want %s", certTypeName(c.CertType), role, certTypeName(wantType))
	}
	if kid.Policy != a.policy.Version {
		return fmt.Errorf("key ID pol=%d, but the policy in force is version %d", kid.Policy, a.policy.Version)
	}
	if b.PolicyVersion != a.policy.Version {
		return fmt.Errorf("leaf records policy version %d, but the policy in force is version %d", b.PolicyVersion, a.policy.Version)
	}
	profile, err := certprofile.ForRole(role, a.policy)
	if err != nil {
		return fmt.Errorf("policy v%d: %w", a.policy.Version, err)
	}
	from, to, err := issuanceRange(b.Serial, leafMicros)
	if err != nil {
		return err
	}
	if err := cert.CheckIssued(c, profile, from, to); err != nil {
		return fmt.Errorf("certificate outside the %s profile of policy v%d: %w", role, a.policy.Version, err)
	}
	return nil
}

// issuanceRange returns the times between which the signer issued the
// certificate of an issue leaf with serial and leafMicros. serial.Next
// allocates the serial from the clock in microseconds and returns only
// once the clock has reached it, the signer refuses to issue when its
// next clock reading (the issuance time) is below the serial, and
// appendLocked records the issuance time as the leaf time, raised to the
// previous leaf's if the clock went back. So serial <= issuance time <=
// leaf time, and a serial after the leaf time is one the signer could not
// have written.
func issuanceRange(serial, leafMicros uint64) (time.Time, time.Time, error) {
	if serial > math.MaxInt64 || leafMicros > math.MaxInt64 {
		return time.Time{}, time.Time{}, fmt.Errorf("serial %d or leaf time %d out of range", serial, leafMicros)
	}
	if serial > leafMicros {
		return time.Time{}, time.Time{}, fmt.Errorf("serial %d is after the leaf time %d: the signer allocates serials from its clock in microseconds, never after the issuance time the leaf records",
			serial, leafMicros)
	}
	return time.UnixMicro(int64(serial)), time.UnixMicro(int64(leafMicros)), nil //nolint:gosec // G115: both <= math.MaxInt64, checked above
}

// directoryInForce is the directory the log's last directory_install entry
// installed (D-01), kept as the walk goes, the way anchor keeps the policy
// in force.
type directoryInForce struct {
	raw     []byte // canonical bytes; nil while no directory is installed
	sigs    []byte // the admins' signatures it was installed with
	dir     *directory.Directory
	version uint64
	// shas maps the version of every directory a directory_install entry
	// installed to the SHA-256 of its document, without signatures
	// (DirectoryInstallBody.Directory): the basis a heartbeat reports and a
	// forget's confirmation names (03-08c).
	shas map[uint64][32]byte
	// authErr is why the directory is not authorized under the policy in
	// force (nil: it is). It is the one cached result for the current
	// (directory, policy) pair: authorizeDirectory runs only when one side
	// changes, at a directory_install entry and after each bundle_install
	// entry, and every login_issue entry reads it (review finding
	// 02-04-F8). A directory installed under an earlier policy therefore
	// stays in force across a policy change that still authorizes it,
	// such as one that only adds the WebAuthn RP, as the signer's start-up
	// check (loadDirectory) treats it.
	authErr error
}

// authorizeDirectory checks a directory against pol the way the signer
// authorizes one (InstallDirectory, loadDirectory): signed by at least
// pol's admin quorum of distinct admins, and every role within pol's user
// CA profile.
func authorizeDirectory(raw, sigs []byte, d *directory.Directory, pol *trust.Policy) error {
	if _, err := directory.VerifySignatures(raw, sigs, pol); err != nil {
		return fmt.Errorf("not signed by the admin quorum of policy v%d: %w", pol.Version, err)
	}
	if err := directory.CheckPolicy(d, pol); err != nil {
		return fmt.Errorf("outside the user CA profile of policy v%d: %w", pol.Version, err)
	}
	return nil
}

// install verifies one directory_install entry (kind 7) against the trust
// state in force and makes its directory the one in force: the document
// parses, is the successor of the directory in force (version + 1, prev =
// SHA-256 of its bytes; version 1 with the all-zero prev first), is
// bound to the installation of the bundle in force (CheckInstallation),
// signed by the admin quorum of the policy in force and fits that policy's
// CA profiles, and the entry records that policy's version and the
// document's own version.
func (ds *directoryInForce) install(body *tlog.DirectoryInstallBody, a *anchor) error {
	if a.policy == nil {
		return errors.New("directory_install before the first bundle_install: no root-signed policy is in force")
	}
	if body.PolicyVersion != a.policy.Version {
		return fmt.Errorf("entry records policy version %d, but the policy in force is version %d", body.PolicyVersion, a.policy.Version)
	}
	d, err := directory.Parse(body.Directory)
	if err != nil {
		return fmt.Errorf("directory does not parse: %w", err)
	}
	if body.Version != d.Version {
		return fmt.Errorf("entry records directory version %d, but its document is version %d", body.Version, d.Version)
	}
	if err := directory.CheckSuccessor(ds.raw, d); err != nil {
		return fmt.Errorf("directory v%d is not the successor of the directory in force (v%d): %w", d.Version, ds.version, err)
	}
	// D-04: the signer installs a directory only for the installation of
	// the bundle in force (InstallDirectory).
	if err := directory.CheckInstallation(d, a.bundle.InstallationID); err != nil {
		return fmt.Errorf("directory v%d is not bound to the installation of trust bundle v%d: %w", d.Version, a.bundle.Version, err)
	}
	if err := authorizeDirectory(body.Directory, body.Sigs, d, a.policy); err != nil {
		return fmt.Errorf("directory v%d is %w", d.Version, err)
	}
	ds.raw, ds.sigs, ds.dir, ds.version, ds.authErr = body.Directory, body.Sigs, d, d.Version, nil
	if ds.shas == nil {
		ds.shas = map[uint64][32]byte{}
	}
	ds.shas[d.Version] = sha256.Sum256(body.Directory)
	return nil
}

// recheck recomputes the cached authorization of the directory in force
// under b's policy pol, after a bundle_install entry made b the bundle in
// force: the signer's start-up check (loadDirectory), including its
// installation rule, under which a directory without an installation ID
// stays authorized (CheckStoredInstallation, the lenient D-04 answer).
func (ds *directoryInForce) recheck(b *trust.Bundle, pol *trust.Policy) {
	if ds.dir == nil {
		return
	}
	if err := directory.CheckStoredInstallation(ds.dir, b.InstallationID); err != nil {
		ds.authErr = fmt.Errorf("not bound to the installation of trust bundle v%d: %w", b.Version, err)
		return
	}
	ds.authErr = authorizeDirectory(ds.raw, ds.sigs, ds.dir, pol)
}

// issuance is the walk's state shared by issue and login_issue entries.
// The signer issues both from one serial counter and one issuance table,
// and its start-up check counts both kinds together (02-01, T-02-116), so
// serials form one strictly increasing sequence across the two kinds, and
// a request ID is used at most once by a login.
type issuance struct {
	lastSerial uint64
	// seen is whether any certificate (of either kind) came before. It is
	// its own variable: Report.Serials counts issue entries only.
	seen bool
	// issueIDs and loginIDs map the request IDs (32 hex digits, the key
	// ID's req field) of issue and login_issue entries to their entry
	// index. A login request ID must be new to both, and an issue entry
	// must not reuse a login's. Two issue entries are not compared, which
	// keeps the Phase 1 checks of issue entries unchanged.
	issueIDs map[string]uint64
	loginIDs map[string]uint64
	// hostIDs are the request IDs of host_issue entries (03-09): one
	// namespace with the other two.
	hostIDs map[string]uint64
	// probeIDs are the request IDs of probe_issue entries (03-10), one
	// namespace with the other three; probes is audit's probe index.
	probeIDs map[string]uint64
	probes   *probesInForce
	// machineIDs are the request IDs of machine_issue entries (03-11),
	// one namespace with the other four.
	machineIDs map[string]uint64
}

// next records a verified certificate with serial.
func (s *issuance) next(serial uint64) {
	s.lastSerial, s.seen = serial, true
}

const (
	// maxLoginSkewSeconds is the signer's freshness window for a login
	// request's CreatedAt (internal/signer maxClockSkew).
	maxLoginSkewSeconds = 300
	// backdateSeconds is how far cert.Build puts ValidAfter before the
	// issuance time, so a certificate for ValidForSeconds spans exactly
	// ValidForSeconds + backdateSeconds. The login fixtures build their
	// certificates with cert.Build, so a change there fails them.
	backdateSeconds = 300
)

// verifyLoginIssue re-proves one login_issue entry (kind 8) from the log
// alone (KEY-02, T-02-17): the logged request bytes, the directory and the
// policy in force, and the certificate. Every failure names its check.
func verifyLoginIssue(index uint64, body *tlog.LoginIssueBody, leafMicros uint64, a *anchor, ds *directoryInForce, iss *issuance) error {
	req, err := wire.ParseLoginIssueSigningBytes(body.Request)
	if err != nil {
		return fmt.Errorf("logged request: %w", err)
	}
	if a.policy == nil {
		return errors.New("login_issue before the first bundle_install: no root-signed policy is in force")
	}
	if body.PolicyVersion != a.policy.Version {
		return fmt.Errorf("entry records policy version %d, but the policy in force is version %d", body.PolicyVersion, a.policy.Version)
	}
	if ds.dir == nil {
		return fmt.Errorf("entry records directory version %d, but no directory is installed", body.DirectoryVersion)
	}
	if body.DirectoryVersion != ds.version {
		return fmt.Errorf("entry records directory version %d, but the directory in force is version %d", body.DirectoryVersion, ds.version)
	}
	if ds.authErr != nil {
		return fmt.Errorf("the directory in force (v%d) is not authorized under the policy in force: directory v%d is %w", ds.version, ds.version, ds.authErr)
	}
	rp := a.policy.WebAuthn
	if rp == nil {
		return fmt.Errorf("policy v%d has no WebAuthn relying party, so no login could be approved", a.policy.Version)
	}
	switch {
	case len(body.Evidence) != 1:
		return fmt.Errorf("entry carries %d evidence items, want exactly one %s", len(body.Evidence), wire.EvidenceWebAuthnAssertion)
	case body.Evidence[0].Type != wire.EvidenceWebAuthnAssertion:
		return fmt.Errorf("evidence type %q, want %s", body.Evidence[0].Type, wire.EvidenceWebAuthnAssertion)
	}
	asrt, err := wire.ParseWebAuthnAssertion(body.Evidence[0].Blob)
	if err != nil {
		return fmt.Errorf("passkey assertion does not parse: %w", err)
	}
	grant, err := ds.dir.Authorize(req.Subject, req.Roles)
	if err != nil {
		return fmt.Errorf("directory v%d grants no login to user %q for roles %q: %w", ds.version, req.Subject, req.Roles, err)
	}
	cred, ok := ds.dir.Credential(req.Subject, asrt.CredentialID)
	if !ok {
		return fmt.Errorf("directory v%d binds no credential %s to user %q", ds.version,
			base64.RawURLEncoding.EncodeToString(asrt.CredentialID), req.Subject)
	}
	if err := webauthn.VerifyAssertion(cred, rp.RPID, rp.Origins, sha256.Sum256(body.Request), webauthn.Assertion{
		CredentialID:      asrt.CredentialID,
		AuthenticatorData: asrt.AuthenticatorData,
		ClientDataJSON:    asrt.ClientDataJSON,
		Signature:         asrt.Signature,
	}); err != nil {
		return fmt.Errorf("passkey assertion of user %q does not approve the logged request: %w", req.Subject, err)
	}
	if !slices.Equal(req.Principals, grant.Principals) {
		return fmt.Errorf("request principals %q differ from what directory v%d grants for roles %q: %q",
			req.Principals, ds.version, grant.Roles, grant.Principals)
	}
	profile, err := certprofile.ForRole(trust.RoleUser, a.policy)
	if err != nil {
		return fmt.Errorf("policy v%d: %w", a.policy.Version, err)
	}
	profileCap := uint64(profile.MaxTTL / time.Second) //nolint:gosec // G115: the profile cap is positive (certprofile.ForRole)
	if ttl := uint64(req.ValidForSeconds); ttl > min(grant.MaxTTLSeconds, profileCap) {
		return fmt.Errorf("request TTL %d s is above the cap: role %d s, user CA profile %d s", ttl, grant.MaxTTLSeconds, profileCap)
	}
	// The certificate must carry exactly what cert.Build gives the signer's
	// request: the profile defaults plus the requested extensions, each
	// named once and granted by the selected roles.
	wantExt := maps.Clone(profile.DefaultExtensions)
	named := make(map[string]bool, len(req.Extensions))
	for _, e := range req.Extensions {
		if named[e] {
			return fmt.Errorf("request names extension %q twice", e)
		}
		named[e] = true
		if !slices.Contains(grant.Extensions, e) {
			return fmt.Errorf("request extension %q is not granted by roles %q", e, grant.Roles)
		}
		wantExt[e] = ""
	}

	// The certificate: the issue-entry checks with the user CA role, then
	// the binding to the request.
	ib := &tlog.IssueBody{CARole: uint8(wire.CARoleUser), Serial: body.Serial, PolicyVersion: body.PolicyVersion, Cert: body.Cert, KeyID: body.KeyID}
	c, kid, err := checkIssue(ib, iss.lastSerial, iss.seen)
	if err != nil {
		return err
	}
	if kid.Roles == nil || kid.V3 {
		return errors.New("a login_issue entry must carry a kr2 key ID, not kr1 or kr3")
	}
	if err := a.checkIssue(ib, c, kid, leafMicros); err != nil {
		return err
	}
	// The key is compared by identity, not by the request's bytes: the
	// passkey approved bytes that decode to exactly one key, and a signer
	// before the canonical-encoding refusal logged a non-canonical
	// encoding (an RSA mpint with a leading zero) verbatim.
	subject, err := ssh.ParsePublicKey(req.SubjectKey)
	if err != nil {
		return fmt.Errorf("request subject key does not parse: %w", err)
	}
	if !bytes.Equal(c.Key.Marshal(), subject.Marshal()) {
		return fmt.Errorf("certificate key %s is not the request's subject key", ssh.FingerprintSHA256(c.Key))
	}
	if !slices.Equal(c.ValidPrincipals, req.Principals) {
		return fmt.Errorf("certificate principals %q differ from the request's %q", c.ValidPrincipals, req.Principals)
	}
	if span, want := c.ValidBefore-c.ValidAfter, uint64(req.ValidForSeconds)+uint64(backdateSeconds); span != want {
		return fmt.Errorf("certificate spans %d s, but cert.Build gives %d s for the requested %d s", span, want, req.ValidForSeconds)
	}
	if !maps.Equal(c.Extensions, wantExt) {
		return fmt.Errorf("certificate extensions %q, want exactly the profile defaults and the requested extensions %q",
			slices.Sorted(maps.Keys(c.Extensions)), slices.Sorted(maps.Keys(wantExt)))
	}
	if len(c.CriticalOptions) != 0 {
		return fmt.Errorf("certificate carries critical options %q; a login request sets none", slices.Sorted(maps.Keys(c.CriticalOptions)))
	}
	reqID := hex.EncodeToString(req.RequestID[:])
	switch {
	case kid.Subject != req.Subject:
		return fmt.Errorf("key ID sub=%s, but the request's subject is %q", kid.Subject, req.Subject)
	case kid.Request != reqID:
		return fmt.Errorf("key ID req=%s, but the request ID is %s", kid.Request, reqID)
	case kid.Directory != body.DirectoryVersion:
		return fmt.Errorf("key ID dir=%d, but the entry records directory version %d", kid.Directory, body.DirectoryVersion)
	case !slices.Equal(kid.Roles, grant.Roles):
		return fmt.Errorf("key ID roles %q differ from the roles the directory grants %q", kid.Roles, grant.Roles)
	}
	if prev, used := iss.loginIDs[reqID]; used {
		return fmt.Errorf("request ID %s replayed: entry %d already issued a login certificate for it", reqID, prev)
	}
	if prev, used := iss.issueIDs[reqID]; used {
		return fmt.Errorf("request ID %s replayed: issue entry %d already used it", reqID, prev)
	}
	if prev, used := iss.hostIDs[reqID]; used {
		return fmt.Errorf("request ID %s replayed: host_issue entry %d already used it", reqID, prev)
	}
	if prev, used := iss.probeIDs[reqID]; used {
		return fmt.Errorf("request ID %s replayed: probe_issue entry %d already used it", reqID, prev)
	}
	if prev, used := iss.machineIDs[reqID]; used {
		return fmt.Errorf("request ID %s replayed: machine_issue entry %d already used it", reqID, prev)
	}
	// The signer refuses a CreatedAt more than 300 s from its clock when the
	// request arrives, then reads the serial from that clock (serial.Next,
	// microseconds) and the issuance time right after it. Both must lie
	// within 300 s of CreatedAt, in whole seconds, CreatedAt's unit. The
	// issuance time is recovered from the certificate (ValidAfter is it
	// minus the backdate, rounded down); checkIssue put it between the
	// serial and the entry time. The entry time itself is not compared:
	// appendLocked raises it to the previous leaf's time when the clock
	// went back, so an honest login's entry time can lie far after its
	// issuance. Without the issuance bound, a signer could hold an
	// approval and issue against it later, under a serial taken when it
	// arrived and a raised entry time.
	serialSecs := body.Serial / 1e6
	if d := absDiff(serialSecs, req.CreatedAt); d > maxLoginSkewSeconds {
		return fmt.Errorf("request CreatedAt is %d s from the serial's time (created %d, serial %d s); the signer accepts at most %d s",
			d, req.CreatedAt, serialSecs, maxLoginSkewSeconds)
	}
	issuedSecs := c.ValidAfter + backdateSeconds
	if d := absDiff(issuedSecs, req.CreatedAt); d > maxLoginSkewSeconds {
		return fmt.Errorf("request CreatedAt is %d s from the certificate's issuance time (created %d, issued %d s: ValidAfter + %d s backdate); the signer accepts at most %d s",
			d, req.CreatedAt, issuedSecs, backdateSeconds, maxLoginSkewSeconds)
	}
	iss.loginIDs[reqID] = index
	iss.next(body.Serial)
	return nil
}

func absDiff(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return b - a
}

func certTypeName(t uint32) string {
	switch t {
	case ssh.UserCert:
		return "user"
	case ssh.HostCert:
		return "host"
	default:
		return fmt.Sprintf("unknown(%d)", t)
	}
}

// logKeysBySize is the size rule (03-13b): a checkpoint of size N is
// verified under the log key of the trust bundle in force after the first
// N-1 leaves, and under the first bundle's key while none is installed.
// Each element is a log key and the smallest size it signs. A change whose
// bundle_install entry is at index i signs from size i+2, so the
// checkpoint of size i+1, the first to cover the change, is the old key's:
// the old key seals the history it signed, and every later checkpoint is
// the new key's. An export carries that seal for every change below its
// final size (checkSeals).
type logKeysBySize []logKeyFrom

// logKeyFrom is a log key, the smallest checkpoint size it signs and the
// version of the trust bundle that installed it.
type logKeyFrom struct {
	size    uint64
	key     ssh.PublicKey
	version uint64
}

// install records key, the log key of trust bundle version, in force
// after the bundle_install entry at index.
func (s *logKeysBySize) install(index uint64, key ssh.PublicKey, version uint64) {
	switch n := len(*s); {
	case n == 0:
		*s = append(*s, logKeyFrom{0, key, version})
	case !bytes.Equal((*s)[n-1].key.Marshal(), key.Marshal()):
		*s = append(*s, logKeyFrom{index + 2, key, version})
	}
}

// at returns the log key the size rule picks for a checkpoint of size n.
func (s logKeysBySize) at(n uint64) ssh.PublicKey {
	key := s[0].key
	for _, k := range s[1:] {
		if k.size <= n {
			key = k.key
		}
	}
	return key
}

// open verifies the signed checkpoint msg under the log key the size rule
// picks for the size msg claims, read from its text before any signature
// is checked. A note whose text cannot be read opens under no key, so it
// is opened under the last key only for OpenCheckpoint's refusal.
func (s logKeysBySize) open(msg []byte) (tlog.Checkpoint, error) {
	key := s[len(s)-1].key
	claim, ok := claimed(msg)
	if ok {
		key = s.at(claim.Size)
	}
	v, err := tlog.NewNoteVerifier(tlog.Origin(key), key)
	if err != nil {
		return tlog.Checkpoint{}, fmt.Errorf("log key %s: %w", ssh.FingerprintSHA256(key), err)
	}
	cp, err := tlog.OpenCheckpoint(msg, v)
	if err != nil && ok {
		return tlog.Checkpoint{}, fmt.Errorf("its size %d picks the log key %s under the size rule: %w", claim.Size, ssh.FingerprintSHA256(key), err)
	}
	return cp, err
}

// change names the change s[j], j >= 1: its bundle version, its install
// entry and the old key.
func (s logKeysBySize) change(j int) string {
	return fmt.Sprintf("trust bundle v%d, installed at entry %d, changes the log key from %s",
		s[j].version, s[j].size-2, ssh.FingerprintSHA256(s[j-1].key))
}

// sealedBy returns the change j >= 1 whose seal has size n, the change
// installed at entry n-1, or 0 when there is none.
func (s logKeysBySize) sealedBy(n uint64) int {
	for j := 1; j < len(s); j++ {
		if s[j].size == n+1 {
			return j
		}
	}
	return 0
}

// checkSeals checks the seals on the checkpoint line of an export whose
// final checkpoint has size n and whose leaf hashes are hashes (owner
// decisions, 2026-12-11). Every change below n needs its seal: the
// checkpoint of size i+1, where i is its install entry, signed by the old
// key under the old key's origin, whose root is the root of the first i+1
// leaves. A change at the last leaf needs none: the final checkpoint,
// which the size rule gives to the old key, is its seal. The seals come
// in ascending size, and one that seals no change below n is refused.
// Every refusal is log_key_change_unsealed.
func (s logKeysBySize) checkSeals(seals []string, n uint64, hashes [][]byte) error {
	sealed := map[int]bool{}
	var last uint64
	for e, msg := range seals {
		claim, ok := claimed([]byte(msg))
		if !ok {
			return fmt.Errorf("log_key_change_unsealed: seal %d of the checkpoint line is not a checkpoint note", e)
		}
		if e > 0 && claim.Size <= last {
			return fmt.Errorf("log_key_change_unsealed: the seal of size %d repeats an earlier seal or follows a larger one", claim.Size)
		}
		last = claim.Size
		if claim.Size >= n {
			return fmt.Errorf("log_key_change_unsealed: the seal of size %d is not below the final size %d", claim.Size, n)
		}
		j := s.sealedBy(claim.Size)
		if j == 0 {
			return fmt.Errorf("log_key_change_unsealed: the seal of size %d seals no log-key change", claim.Size)
		}
		old := s[j-1].key
		v, err := tlog.NewNoteVerifier(tlog.Origin(old), old)
		if err != nil {
			return fmt.Errorf("log_key_change_unsealed: %s: %w", s.change(j), err)
		}
		cp, err := tlog.OpenCheckpoint([]byte(msg), v)
		if err != nil {
			return fmt.Errorf("log_key_change_unsealed: %s, and its seal of size %d: %w", s.change(j), claim.Size, err)
		}
		tree, err := tlog.FromHashes(hashes[:cp.Size])
		if err != nil {
			return err
		}
		root, err := tree.Root()
		if err != nil {
			return err
		}
		if !bytes.Equal(root, cp.Root) {
			return fmt.Errorf("log_key_change_unsealed: %s, but the root of its seal is not the root of the first %d entries", s.change(j), cp.Size)
		}
		sealed[j] = true
	}
	for j := 1; j < len(s); j++ {
		if s[j].size-1 < n && !sealed[j] {
			return fmt.Errorf("log_key_change_unsealed: %s, but the checkpoint line carries no seal of size %d by that key", s.change(j), s[j].size-1)
		}
	}
	return nil
}

// checkHandover checks the log_key_handover entry b at index (03-13b,
// planner decision "The handover entry"): it must come right after the
// bundle_install entry of the last change, at index-1, and name that
// change's bundle version, the key in force before it and the key it
// installs. Every refusal is log_key_handover_invalid. The entry is not
// demanded after a change: every checkpoint after the change's seal is
// already the new key's.
func (s logKeysBySize) checkHandover(index uint64, b *tlog.LogKeyHandoverBody) error {
	j := len(s) - 1
	if j < 1 || s[j].size != index+1 {
		return fmt.Errorf("log_key_handover_invalid: entry %d does not follow the bundle_install entry of a log-key change", index)
	}
	if b.BundleVersion != s[j].version {
		return fmt.Errorf("log_key_handover_invalid: entry %d names trust bundle v%d, but the entry before it is the change of %s", index, b.BundleVersion, s.change(j))
	}
	if !bytes.Equal(b.OldKey, s[j-1].key.Marshal()) || !bytes.Equal(b.NewKey, s[j].key.Marshal()) {
		return fmt.Errorf("log_key_handover_invalid: entry %d names the change from %s to %s, but %s, to %s", index,
			fingerprint(b.OldKey), fingerprint(b.NewKey), s.change(j), ssh.FingerprintSHA256(s[j].key))
	}
	return nil
}

// claimed reads the checkpoint a note claims, without checking any
// signature: note.Open with no verifier returns a well-formed note inside
// its UnverifiedNoteError, and its text is parsed as OpenCheckpoint
// parses it.
func claimed(msg []byte) (tlog.Checkpoint, bool) {
	if len(msg) > tlog.MaxCheckpoint {
		return tlog.Checkpoint{}, false
	}
	_, err := note.Open(msg, note.VerifierList())
	var unverified *note.UnverifiedNoteError
	if !errors.As(err, &unverified) {
		return tlog.Checkpoint{}, false
	}
	cp, err := tlog.ParseCheckpointText(unverified.Note.Text)
	if err != nil {
		return tlog.Checkpoint{}, false
	}
	return cp, true
}

// Verify checks an export read from r. Its only trust anchors are the
// pinned root fingerprints in opts; it trusts nothing in the export but
// the leaf bytes and the checkpoint, and only after checking them:
//
//   - strict JSONL: leaf indices exactly 0..n-1, exactly one checkpoint
//     line and it is last; the "decoded" objects are informational, except
//     for the fields the restore runbook reads with grep (03-02,
//     checkGrepFields and checkReplayFields), which must be the leaf's own:
//     "kind" once on every leaf line; "bundle_version" once on every
//     bundle_install line; on a directory_install line, "version" once
//     where present, and "directory" and "sigs" once each, both or
//     neither, as the standard base64 of its document and signatures; on a
//     revocation_recovery line, "import_krl_versions" once, as the KRL
//     versions of its imports (checkImportVersions); and none of the last
//     five on a line of another kind. A host_forget line must be byte for
//     byte the line Export writes for its leaf, so all its decoded fields
//     are the leaf's own, and no other line may carry "approved_once" or
//     "host_gone" (checkForgetFields). Parsed with keys unescaped, no line
//     repeats a key in one object or has a top-level key export does not
//     write, every leaf line's decoded "kind" is its leaf's kind, and no
//     line of another kind carries a key only host_forget renders
//     (checkLineKeys)
//   - every leaf decodes, records its own index, and leaf times never
//     decrease
//   - the first bundle_install entry holds a genesis bundle (version 1,
//     all-zero prev) and policy signed by its own root threshold; every
//     later one is a successor of the bundle in force, signed by the
//     previous roots' threshold and its own, whose prev is the SHA-256 of
//     the bundle in force and whose policy is either unchanged or the next
//     policy version chained to the one in force (trust.VerifySuccessor);
//     no policy names a root of that bundle or of any earlier one as an
//     admin; each records its bundle's version. The first bundle's log key
//     is generation 1 of log, and a bundle that names another log key than
//     the bundle in force names a generation of role log that a
//     ca_generation entry recorded, with the bundle's algorithm and
//     custody, above the generation in force (03-13b); the first bundle's
//     log key counts as a logged key, so no ca_generation entry names it
//     again, with or without a ca_init entry
//   - the anchor: some bundle in the log has exactly the pinned root set at
//     exactly opts.Threshold (trust.MatchPins), and the first such bundle
//     is reported as Report.AnchorVersion. The pinned roots' signatures
//     over the anchor cover its prev hash, so every earlier bundle (and,
//     through policy_sha256, its policy) is authenticated by the prev-hash
//     chain back to the genesis bundle, and every later bundle by
//     VerifySuccessor. A log in which no bundle matches the pins is
//     refused. Pins of a root set that is exposed still anchor any chain
//     that root set signed, so after rotating away from exposed roots,
//     auditors pin the new roots
//   - every issue leaf comes after the first bundle_install and holds a
//     certificate whose CA signature verifies over its signed bytes
//     (expired certificates included), signed by the active CA of the
//     leaf's role in the bundle in force, of the role's type (host
//     certificates for the host CA only), whose key ID and leaf carry the
//     policy version in force, whose serial equals the leaf's and the key
//     ID's, which stays within the role's profile of the policy in force
//     (validity cap, extensions, critical options, principals, subject
//     key; cert.CheckIssued), whose serial is not after the leaf time and
//     whose ValidAfter is what cert.Build sets for an issuance between the
//     two (both microsecond times: the serial is allocated from the
//     signer's clock), so a postdated or backdated certificate is refused,
//     and serials strictly increase across the log, in one sequence with
//     the login_issue entries'
//   - every directory_install entry holds a directory that parses, is the
//     successor of the directory installed before it (version + 1, prev =
//     its SHA-256; version 1 with the all-zero prev first), is signed by at
//     least the admin quorum of the policy in force and fits that policy's
//     user CA profile, and records that policy's version and its own
//   - every login_issue entry is re-proven from the log (KEY-02): its
//     logged request bytes parse canonically, it records the policy and
//     directory in force, and that directory is authorized under that
//     policy (re-checked after each bundle_install); it carries exactly one
//     webauthn-assertion/v1 item that verifies against the credential the
//     directory binds to the request's active user, under the policy's
//     WebAuthn RP and origins, with challenge = SHA-256 of the logged
//     request bytes; the request's principals equal the directory's grant
//     for its roles, its TTL is within the role and user CA caps, and its
//     extensions are granted; the certificate passes the issue-entry checks
//     for the user CA, is for the request's subject key with exactly its
//     principals, spans what cert.Build gives the requested TTL, carries
//     exactly the profile defaults and the requested extensions and no
//     critical option, and its kr2 key ID names the request's subject,
//     request ID, the policy and directory versions, the granted roles and
//     the serial; its request ID was used by no earlier issue or
//     login_issue entry; and its CreatedAt is within 300 s, in whole
//     seconds, of both the serial's time and the certificate's issuance
//     time (ValidAfter + the 300 s backdate, which the issue-entry checks
//     put between the serial and the entry time). The entry time itself
//     is not compared with CreatedAt: the signer raises it to the previous
//     leaf's time after a clock step back
//   - the RFC 6962 root recomputed from the leaf bytes alone equals the
//     root of the checkpoint, the checkpoint covers exactly n entries, and
//     it is signed by the log key the size rule picks (03-13b): the key of
//     the root-signed bundle in force after the first n-1 entries, so an
//     export that ends at a change's install entry is the old key's (the
//     seal) and every longer one the new key's. Report.LogKey is the log
//     key of the bundle in force at the end in either case,
//     Report.CheckpointKey the key that signed the checkpoint, and
//     Report.EndsAtChange says the export ends at a change's install entry
//   - every log-key change below that size carries its seal on the
//     checkpoint line (owner decisions, 2026-12-11): the old key's
//     checkpoint, under the old key's origin, of exactly the size that
//     first covers its install entry, whose root is recomputed from those
//     entries; seals come in ascending size and each seals a change below
//     the final size, else log_key_change_unsealed (checkSeals)
//   - a log_key_handover entry (03-13b) comes right after the
//     bundle_install entry of a log-key change and names that bundle's
//     version, the log key in force before it and the one it installs,
//     else log_key_handover_invalid (checkHandover); it is not demanded
//     after a change, and its line is the one Export writes for it
//     (checkForgetFields)
//   - with opts.Previous, that checkpoint is signed by the log key the size
//     rule picks for its own size, and the log neither shrank nor rewrote
//     the entries it covered
//   - with opts.Now, no entry is dated more than krl.PruneMargin (300 s)
//     after the verifier's clock (03-14c, F10): leaf times never go back,
//     so the last entry is checked, and the refusal wraps ErrEntryAhead.
//     It is checked after the checkpoint, the root and opts.Previous
//     (03-14c, review item F2), so the refusal means a log the log key
//     signed, and the time it names is one the signer logged, not one a
//     forger chose
//   - with opts.InstallationID, the trust bundle in force at the end of
//     the log names exactly that installation ID (03-14c, F05), checked
//     after every other check, so this refusal means a valid log of
//     another installation, or of one whose bundle names none
//
// Login issuances are re-proven from the log, as above: a signer holding
// the CA key and the log key cannot log a login certificate that passes
// unless the user's bound passkey approved exactly the logged request.
// Admin issuances (issue entries, kind 1) are still not: an issue leaf
// records the admin evidence (SSHSIG signatures over the request's
// signing bytes) but only a SHA-256 digest of the request, so neither the
// signatures nor the admin quorum of the policy in force, nor that the
// certificate is the one the admins approved, can be verified from the
// log: a signer holding the CA key can log an unauthorized admin issuance
// with any evidence and the log still verifies. Without opts.Previous it
// cannot detect a log rolled back to an earlier prefix either. Nor can it
// detect an entry dated in the future once the verifier's clock is within
// 300 s of it, or ever with opts.Now 0. A leaf kind
// this version has no check for is refused, never skipped.
func Verify(r io.Reader, opts Options) (*Report, error) {
	if len(opts.Pins) == 0 {
		return nil, errors.New("audit: no pinned root fingerprints")
	}
	if err := trust.CheckPins(opts.Pins, opts.Threshold); err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if opts.InstallationID != "" && !trust.IsInstallationID(opts.InstallationID) {
		return nil, fmt.Errorf("audit: the expected installation ID %q is not 32 lowercase hex digits", opts.InstallationID)
	}
	rep := &Report{Counts: map[tlog.Kind]uint64{}, IssuedByCA: map[string]int{}}
	tree := tlog.NewLog()
	var (
		trustState = anchor{drain: krl.NewDrainMax()}
		logKeys    logKeysBySize // the size rule's log keys (03-13b)
		dirState   directoryInForce
		hashes     [][]byte
		checkpoint []byte
		seals      []string
		lineNo     int
		lastTime   uint64
		lastIndex  uint64
		lastKind   tlog.Kind
	)
	iss := issuance{issueIDs: map[string]uint64{}, loginIDs: map[string]uint64{}, hostIDs: map[string]uint64{},
		probeIDs: map[string]uint64{}, probes: newProbesInForce(), machineIDs: map[string]uint64{}}
	// pendingNegatives counts the negative probe_issue entries after the
	// last krl_publish entry (Report.PendingNegativeProbes, 03-10).
	var pendingNegatives int
	revs := newRevocations()
	hosts := newHostsInForce()
	machines := newMachinesInForce()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	for sc.Scan() {
		lineNo++
		line, err := parseLine(sc.Bytes())
		if err != nil {
			return nil, fmt.Errorf("audit: line %d: %w", lineNo, err)
		}
		isCheckpoint := line.Checkpoint != ""
		if checkpoint != nil {
			if isCheckpoint {
				return nil, fmt.Errorf("audit: line %d: more than one checkpoint line", lineNo)
			}
			return nil, fmt.Errorf("audit: line %d: the checkpoint line is not last", lineNo)
		}
		if isCheckpoint {
			if err := checkLineKeys(sc.Bytes(), nil); err != nil {
				return nil, fmt.Errorf("audit: line %d: %w", lineNo, err)
			}
			checkpoint, seals = []byte(line.Checkpoint), line.Seals
			continue
		}
		want := tree.Size()
		switch {
		case *line.Index < want:
			return nil, fmt.Errorf("audit: line %d: index %d repeated or out of order (want %d)", lineNo, *line.Index, want)
		case *line.Index > want:
			return nil, fmt.Errorf("audit: line %d: index %d out of order, or entries %d..%d missing", lineNo, *line.Index, want, *line.Index-1)
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(line.Leaf)
		if err != nil || base64.StdEncoding.EncodeToString(raw) != line.Leaf {
			return nil, fmt.Errorf("audit: line %d: leaf is not canonical base64", lineNo)
		}
		leaf, err := tlog.DecodeLeaf(raw)
		if err != nil {
			return nil, fmt.Errorf("audit: entry %d: %w", want, err)
		}
		if leaf.Index != want {
			return nil, fmt.Errorf("audit: entry %d: leaf records index %d", want, leaf.Index)
		}
		if leaf.TimeMicros < lastTime {
			return nil, fmt.Errorf("audit: entry %d: leaf time goes back (%d after %d)", want, leaf.TimeMicros, lastTime)
		}
		lastTime, lastIndex, lastKind = leaf.TimeMicros, want, leaf.Kind
		if err := checkReplayFields(sc.Bytes(), leaf); err != nil {
			return nil, fmt.Errorf("audit: line %d: %w", lineNo, err)
		}
		if err := checkGrepFields(sc.Bytes(), leaf); err != nil {
			return nil, fmt.Errorf("audit: line %d: %w", lineNo, err)
		}
		if err := checkForgetFields(sc.Bytes(), leaf, raw); err != nil {
			return nil, fmt.Errorf("audit: line %d: %w", lineNo, err)
		}
		if err := checkLineKeys(sc.Bytes(), &leaf); err != nil {
			return nil, fmt.Errorf("audit: line %d: %w", lineNo, err)
		}
		if err := revs.before(want, leaf.Kind); err != nil {
			return nil, err
		}
		switch leaf.Kind {
		case tlog.KindBundleInstall:
			body, err := tlog.DecodeBundleInstallBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d: %w", want, err)
			}
			if err := trustState.installAt(body, opts, leaf.TimeMicros); err != nil {
				return nil, fmt.Errorf("audit: entry %d: %w", want, err)
			}
			logKeys.install(want, trustState.logKey, trustState.bundle.Version)
			// The policy in force may have changed: re-check the directory
			// in force under it, once, for every later login_issue entry.
			dirState.recheck(trustState.bundle, trustState.policy)
		case tlog.KindIssue:
			body, err := tlog.DecodeIssueBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d: %w", want, err)
			}
			c, kid, err := checkIssue(body, iss.lastSerial, iss.seen)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d: %w", want, err)
			}
			if kid.Roles != nil {
				// The admin path issues kr1 key IDs; kr2 is the login
				// path's, which an issue leaf must not pass itself off as.
				return nil, fmt.Errorf("audit: entry %d: an issue entry must carry a kr1 key ID, not kr2", want)
			}
			if kid.V3 {
				// kr3 is the proof-of-possession paths' (03-09).
				return nil, fmt.Errorf("audit: entry %d: an issue entry must carry a kr1 key ID, not kr3", want)
			}
			if err := trustState.checkIssue(body, c, kid, leaf.TimeMicros); err != nil {
				return nil, fmt.Errorf("audit: entry %d: %w", want, err)
			}
			if prev, used := iss.loginIDs[kid.Request]; used {
				return nil, fmt.Errorf("audit: entry %d: request ID %s replayed: login_issue entry %d already used it", want, kid.Request, prev)
			}
			if prev, used := iss.hostIDs[kid.Request]; used {
				return nil, fmt.Errorf("audit: entry %d: request ID %s replayed: host_issue entry %d already used it", want, kid.Request, prev)
			}
			if prev, used := iss.probeIDs[kid.Request]; used {
				return nil, fmt.Errorf("audit: entry %d: request ID %s replayed: probe_issue entry %d already used it", want, kid.Request, prev)
			}
			if prev, used := iss.machineIDs[kid.Request]; used {
				return nil, fmt.Errorf("audit: entry %d: request ID %s replayed: machine_issue entry %d already used it", want, kid.Request, prev)
			}
			if _, used := iss.issueIDs[kid.Request]; !used {
				iss.issueIDs[kid.Request] = want
			}
			iss.next(body.Serial)
			revs.addCert(c, kid)
			rep.collect(opts, want, leaf.Kind, body.Cert)
			rep.Serials++
			rep.IssuedByCA[kid.CA]++
		case tlog.KindDirectoryInstall:
			body, err := tlog.DecodeDirectoryInstallBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			if err := dirState.install(body, &trustState); err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			hosts.curDir = body.Version
			machines.curDir = body.Version
		case tlog.KindLoginIssue:
			body, err := tlog.DecodeLoginIssueBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			if err := verifyLoginIssue(want, body, leaf.TimeMicros, &trustState, &dirState, &iss); err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			// verifyLoginIssue checked the certificate and its kr2 key ID.
			c, err := parseCert(body.Cert)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			kid, err := cert.ParseKeyID(c.KeyId)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			revs.addCert(c, kid)
			rep.collect(opts, want, leaf.Kind, body.Cert)
		case tlog.KindHostIssue:
			body, err := tlog.DecodeHostIssueBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			c, err := verifyHostIssue(want, body, leaf.TimeMicros, &trustState, &dirState, &iss, hosts)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			kid, err := hostCertKeyID(c)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			// The host request ID must be new to the probe entries (03-10)
			// and the machine entries (03-11, PD8) too; verifyHostIssue
			// checks the other three kinds.
			if prev, used := iss.probeIDs[kid.Request]; used {
				return nil, fmt.Errorf("audit: entry %d (%s): request ID %s replayed: probe_issue entry %d already used it", want, leaf.Kind, kid.Request, prev)
			}
			if prev, used := iss.machineIDs[kid.Request]; used {
				return nil, fmt.Errorf("audit: entry %d (%s): request ID %s replayed: machine_issue entry %d already used it", want, leaf.Kind, kid.Request, prev)
			}
			revs.addCert(c, kid)
			rep.collect(opts, want, leaf.Kind, body.Cert)
		case tlog.KindMachineIssue:
			// A machine certificate (03-11): verifyMachineIssue re-proves it
			// with the signer's rules and records it in the machine index.
			body, err := tlog.DecodeMachineIssueBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			c, err := verifyMachineIssue(want, body, leaf.TimeMicros, &trustState, &dirState, &iss, machines, hosts)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			kid, err := cert.ParseKeyID(c.KeyId)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			revs.addCert(c, kid)
			rep.collect(opts, want, leaf.Kind, body.Cert)
		case tlog.KindProbeIssue:
			// A probe certificate (03-10): verifyProbeIssue re-proves it and
			// records the certificate and, for a negative one, its own
			// serial entry, which every later krl_publish must list while it
			// is live; no adjacency rule applies (Q1).
			body, err := tlog.DecodeProbeIssueBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			if _, err := verifyProbeIssue(want, body, leaf.TimeMicros, &trustState, &dirState, &iss, hosts, revs); err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			// The probe request ID must be new to the machine entries too
			// (03-11, PD8); verifyProbeIssue checks the other kinds.
			if preq, err := wire.ParseProbeIssueSigningBytes(body.Request); err == nil {
				if prev, used := iss.machineIDs[hex.EncodeToString(preq.RequestID[:])]; used {
					return nil, fmt.Errorf("audit: entry %d (%s): request ID %x replayed: machine_issue entry %d already used it", want, leaf.Kind, preq.RequestID, prev)
				}
			}
			if body.Negative {
				pendingNegatives++
			}
			rep.collect(opts, want, leaf.Kind, body.Cert)
		case tlog.KindRevoke:
			body, err := tlog.DecodeRevokeBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			if err := verifyRevoke(want, body, leaf.TimeMicros, &trustState, revs); err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			hosts.revokeEntries(body.Entries)
			machines.applyRevoke(body)
		case tlog.KindKRLPublish:
			body, err := tlog.DecodeKRLPublishBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			if err := verifyKRLPublish(want, body, leaf.TimeMicros, &trustState, revs); err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			pendingNegatives = 0
		case tlog.KindRevocationRecovery:
			body, err := tlog.DecodeRecoveryBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			// The root of the entries before it, which the recovery
			// request names as the restored log's.
			rootBefore, err := tree.Root()
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			carried, err := verifyRecovery(want, body, leaf.TimeMicros, rootBefore, &trustState, revs, &iss)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			for _, c := range carried {
				rep.collect(opts, want, leaf.Kind, c)
			}
			// The host and machine indexes, by the signer's rules and order
			// (03-09, 03-11 PD3): the carried kr3 host and machine
			// certificates first, paired with their Revoke flag
			// (verifyRecovery carried every certificate in order), then the
			// entries.
			if req, err := wire.ParseRecoverySigningBytes(body.Request); err == nil {
				for _, rc := range req.Certificates {
					if c, err := parseCert(rc.Cert); err == nil {
						hosts.carry(c, rc.Revoke)
						machines.carry(c, rc.Revoke)
					}
				}
			}
			hosts.revokeEntries(body.Entries)
			machines.revokeEntries(body.Entries)
		case tlog.KindHostForget:
			body, err := tlog.DecodeHostForgetBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			if err := verifyForget(want, body, leaf.TimeMicros, &trustState, &dirState, revs); err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
		case tlog.KindRefusalSummary:
			body, err := tlog.DecodeRefusalSummaryBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d: %w", want, err)
			}
			rep.SummarizedRefusals += body.Total()
		case tlog.KindRefusal, tlog.KindClockRegression:
			// No check beyond the strict decode DecodeLeaf already did.
		case tlog.KindCAInit:
			// No check beyond the strict decode DecodeLeaf already did;
			// its keys are recorded as generation 1 of their roles
			// (03-12).
			body, err := tlog.DecodeCAInitBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d: %w", want, err)
			}
			trustState.gens.addInit(body)
		case tlog.KindCAGeneration:
			// A CA key generation (03-12).
			body, err := tlog.DecodeCAGenerationBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d: %w", want, err)
			}
			if revs.revokedKey(body.PublicKey) {
				return nil, fmt.Errorf("audit: entry %d (%s): the key of ca_generation %d of %s was revoked by key in an earlier revoke entry, which the signer refuses (rotation_key_revoked)", want, leaf.Kind, body.Generation, body.Role)
			}
			if err := trustState.addGeneration(body); err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
		case tlog.KindLogKeyHandover:
			// The handover of a log-key change (03-13b): right after the
			// change it names, never demanded.
			body, err := tlog.DecodeLogKeyHandoverBody(leaf.Body)
			if err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
			if err := logKeys.checkHandover(want, body); err != nil {
				return nil, fmt.Errorf("audit: entry %d (%s): %w", want, leaf.Kind, err)
			}
		default:
			// A kind this version has no check for is refused before it is
			// hashed or counted, never skipped. From 03-01 until 03-03 the
			// revoke and krl_publish kinds reached this branch (and
			// TestVerifyKindsWithoutChecks exercised it); since 03-03 every
			// kind tlog.DecodeLeaf accepts has a case above, so no leaf
			// reaches it and no test exercises it: UNVERIFIED in this
			// version. It is kept as the guard that makes a kind added to
			// tlog later fail closed until audit verify has a check for it.
			return nil, fmt.Errorf("audit: entry %d (%s): not verifiable by this version", want, leaf.Kind)
		}
		// The drain scan, once per leaf the kind switch above accepted
		// (03-12e): every refusal of a leaf returns before it.
		if err := feedDrain(trustState.drain, want, leaf); err != nil {
			return nil, fmt.Errorf("audit: entry %d (%s): drain scan: %w", want, leaf.Kind, err)
		}
		hash := tlog.HashLeaf(raw)
		if err := tree.Append(hash); err != nil {
			return nil, fmt.Errorf("audit: entry %d: %w", want, err)
		}
		hashes = append(hashes, hash)
		rep.Counts[leaf.Kind]++
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("audit: read export: %w", err)
	}
	if err := revs.finish(); err != nil {
		return nil, err
	}
	if checkpoint == nil {
		return nil, errors.New("audit: empty log: the export has no checkpoint line")
	}
	if tree.Size() == 0 {
		return nil, errors.New("audit: empty log: the export has no entries")
	}
	if trustState.logKey == nil {
		return nil, errors.New("audit: the export has no bundle_install entry, so no root-signed log key")
	}
	if trustState.anchorVersion == 0 {
		return nil, fmt.Errorf("audit: bundle_install is not anchored in the pinned roots: no trust bundle in the log has exactly the pinned root set at threshold %d (%w)",
			opts.Threshold, trustState.lastMismatch)
	}
	// The checkpoint and Previous are each opened under the log key the
	// size rule picks for the size they claim (03-13b).
	cp, err := logKeys.open(checkpoint)
	if err != nil {
		return nil, fmt.Errorf("audit: checkpoint: %w", err)
	}
	if cp.Size != tree.Size() {
		return nil, fmt.Errorf("audit: the checkpoint covers %d entries, the export has %d", cp.Size, tree.Size())
	}
	root, err := tree.Root()
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if !bytes.Equal(root, cp.Root) {
		return nil, errors.New("audit: root mismatch: the entries do not reproduce the signed checkpoint")
	}
	if err := logKeys.checkSeals(seals, cp.Size, hashes); err != nil {
		return nil, fmt.Errorf("audit: checkpoint line: %w", err)
	}
	if opts.Previous != nil {
		prev, err := logKeys.open(opts.Previous)
		if err != nil {
			return nil, fmt.Errorf("audit: previous checkpoint: %w", err)
		}
		if prev.Size > cp.Size {
			return nil, fmt.Errorf("audit: log shrank: the previous checkpoint covers %d entries, this log has %d", prev.Size, cp.Size)
		}
		old, err := tlog.FromHashes(hashes[:prev.Size])
		if err != nil {
			return nil, fmt.Errorf("audit: %w", err)
		}
		oldRoot, err := old.Root()
		if err != nil {
			return nil, fmt.Errorf("audit: %w", err)
		}
		if !bytes.Equal(oldRoot, prev.Root) {
			return nil, fmt.Errorf("audit: log rewritten: the first %d entries do not reproduce the previous checkpoint", prev.Size)
		}
	}
	// The verifier's clock (03-14c, F10), once the log is authenticated:
	// after the checkpoint, the root and opts.Previous (review item F2), so
	// the time it names is one the log key signed, and before the
	// installation binding, which refuses only a valid log. Leaf times
	// never go back, so the last entry is the latest, and the log verifies
	// again once this clock reaches its time minus the allowance.
	if opts.Now != 0 && lastTime > opts.Now+maxLeafAheadMicros {
		rfc := func(us uint64) string { return time.UnixMicro(int64(us)).UTC().Format(time.RFC3339Nano) } //nolint:gosec // G115: for display only
		return nil, &entryAheadError{fmt.Sprintf("audit: entry %d (%s), the last, is more than %d s after this verifier's clock %s (its time is %s): "+
			"a KRL published at that time could leave out revocations of certificates that are still valid. "+
			"The signer never dates a later entry before an earlier one, so correcting its clock does not clear this: it clears when this clock reaches %s. "+
			"Check the signer's journal and the log's clock_regression entries for a clock episode; without one, treat the signer as compromised",
			lastIndex, lastKind, maxLeafAheadMicros/1_000_000, rfc(opts.Now), rfc(lastTime), rfc(lastTime-maxLeafAheadMicros))}
	}
	// The installation binding (03-14c, F05), last, against the bundle in
	// force: VerifySuccessor carries its installation ID unchanged once
	// set, so every earlier bundle that names one names the same.
	if want := opts.InstallationID; want != "" {
		switch got := trustState.bundle.InstallationID; {
		case got == "":
			return nil, fmt.Errorf("audit: the trust bundle in force (v%d) names no installation ID, but %s is expected",
				trustState.bundle.Version, want)
		case got != want:
			return nil, fmt.Errorf("audit: the trust bundle in force (v%d) names installation %s, not the expected %s: this export is the log of another installation",
				trustState.bundle.Version, got, want)
		}
	}
	rep.Size, rep.Root = cp.Size, root
	rep.BundleVersion, rep.PolicyVersion, rep.LogKey = trustState.bundle.Version, trustState.policy.Version, trustState.logKey
	rep.AnchorVersion = trustState.anchorVersion
	rep.CheckpointKey = logKeys.at(cp.Size)
	rep.EndsAtChange = len(logKeys) > 1 && logKeys[len(logKeys)-1].size == cp.Size+1
	rep.Revocations, rep.RevokedEntries, rep.KRLPublishes, rep.KRLVersion = revs.revokes, revs.revokedEntries, revs.publishes, revs.krlVersion
	rep.PendingNegativeProbes = pendingNegatives
	rep.Recoveries, rep.LastKRL, rep.Bundle = revs.recoveries, revs.lastKRL, trustState.bundle
	rep.LastTimeMicros = lastTime
	return rep, nil
}

// collect lists cert, of the entry at index of kind, in Certificates when
// opts asks for the certificates from an index at or before it.
func (rep *Report) collect(opts Options, index uint64, kind tlog.Kind, cert []byte) {
	if opts.CertificatesFrom != nil && index >= *opts.CertificatesFrom {
		rep.Certificates = append(rep.Certificates, LoggedCertificate{Index: index, Kind: kind, Cert: cert})
	}
}

// checkIssue re-verifies the certificate of one issue leaf and returns it
// with its parsed key ID. It does not use ssh.CertChecker, so certificates
// that have since expired still verify.
func checkIssue(b *tlog.IssueBody, prevSerial uint64, havePrev bool) (*ssh.Certificate, cert.KeyID, error) {
	var none cert.KeyID
	pk, err := ssh.ParsePublicKey(b.Cert)
	if err != nil {
		return nil, none, fmt.Errorf("certificate does not parse: %w", err)
	}
	c, ok := pk.(*ssh.Certificate)
	if !ok {
		return nil, none, errors.New("the logged key is not a certificate")
	}
	if !bytes.Equal(c.Marshal(), b.Cert) {
		return nil, none, errors.New("certificate encoding is not canonical")
	}
	if _, isCert := c.SignatureKey.(*ssh.Certificate); isCert {
		return nil, none, errors.New("the CA key of the certificate is itself a certificate")
	}
	if err := cert.CheckCAKey(c.SignatureKey); err != nil {
		return nil, none, fmt.Errorf("certificate signed by an unusable CA key: %w", err)
	}
	if c.Signature == nil {
		return nil, none, errors.New("certificate has no CA signature")
	}
	if err := c.SignatureKey.Verify(signedBytes(c), c.Signature); err != nil {
		return nil, none, fmt.Errorf("CA signature does not verify: %w", err)
	}
	if c.Serial != b.Serial {
		return nil, none, fmt.Errorf("leaf serial %d differs from the certificate serial %d", b.Serial, c.Serial)
	}
	if havePrev && b.Serial <= prevSerial {
		return nil, none, fmt.Errorf("serials not strictly increasing: %d after %d", b.Serial, prevSerial)
	}
	if b.KeyID != c.KeyId {
		return nil, none, errors.New("leaf key ID differs from the certificate key ID")
	}
	kid, err := cert.ParseKeyID(c.KeyId)
	if err != nil {
		return nil, none, fmt.Errorf("certificate key ID: %w", err)
	}
	if kid.Serial != c.Serial {
		return nil, none, fmt.Errorf("key ID serial %d differs from the certificate serial %d", kid.Serial, c.Serial)
	}
	if role := wire.CARole(b.CARole).String(); kid.CA != role {
		return nil, none, fmt.Errorf("key ID CA %q differs from the leaf's CA role %q", kid.CA, role)
	}
	return c, kid, nil
}

// signedBytes returns the bytes the CA signed: the certificate encoding
// without its final signature field (PROTOCOL.certkeys).
func signedBytes(c *ssh.Certificate) []byte {
	c2 := *c
	c2.Signature = nil
	out := c2.Marshal()
	return out[:len(out)-4] // drop the empty signature's length prefix
}

// checkReplayFields checks the "directory" and "sigs" fields of an export
// line's text, which a restore writes back as a proposal with grep
// (03-02, signer-install.md step 3). A line whose text carries either key
// must be a directory_install entry, and each key must occur exactly
// once, followed by the standard base64 of the leaf's own document or
// signatures; so the bytes the runbook extracts are the verified leaf's.
// A line without them, as exports before 03-02 wrote, is not checked, and
// the line's other decoded fields stay informational.
func checkReplayFields(text []byte, leaf tlog.Leaf) error {
	const keyDir, keySigs = `"directory":`, `"sigs":`
	s := string(text)
	if !strings.Contains(s, keyDir) && !strings.Contains(s, keySigs) {
		return nil
	}
	refuse := errors.New("its directory or sigs field is not the document and signatures of its directory_install leaf")
	if leaf.Kind != tlog.KindDirectoryInstall {
		return refuse
	}
	body, err := tlog.DecodeDirectoryInstallBody(leaf.Body)
	if err != nil {
		return err
	}
	for _, f := range []struct {
		key string
		val []byte
	}{{keyDir, body.Directory}, {keySigs, body.Sigs}} {
		if strings.Count(s, f.key) != 1 || !strings.Contains(s, f.key+`"`+base64.StdEncoding.EncodeToString(f.val)+`"`) {
			return refuse
		}
	}
	return nil
}

// checkGrepFields checks the other decoded fields that the restore
// runbook reads from an export line's text with grep, to count, list and
// pick entries (03-02, signer-install.md steps 2 and 3): "kind" on every
// leaf line, "bundle_version" on every bundle_install line, and "version"
// on a directory_install line that carries it (exports written before
// plan 02-12 do not). Each must occur exactly once on such a line,
// followed by the leaf's own value, and a bundle_version or version key
// on a line of another kind is refused; so a line that grep counts, lists
// or picks is the verified leaf it says it is. Export has written each
// key this way since it was added: kind and bundle_version since Phase 1.
func checkGrepFields(text []byte, leaf tlog.Leaf) error {
	s := string(text)
	if strings.Count(s, `"kind":`) != 1 || !strings.Contains(s, `"kind":"`+leaf.Kind.String()+`"`) {
		return fmt.Errorf("its decoded kind is not the kind of its leaf (%s)", leaf.Kind)
	}
	var (
		key      string // the version key of this leaf's kind, if any
		val      uint64
		required bool
	)
	switch leaf.Kind {
	case tlog.KindBundleInstall:
		body, err := tlog.DecodeBundleInstallBody(leaf.Body)
		if err != nil {
			return err
		}
		key, val, required = "bundle_version", body.BundleVersion, true
	case tlog.KindDirectoryInstall:
		body, err := tlog.DecodeDirectoryInstallBody(leaf.Body)
		if err != nil {
			return err
		}
		key, val = "version", body.Version
	}
	for _, k := range []string{"bundle_version", "version"} {
		quoted := `"` + k + `":`
		n := strings.Count(s, quoted)
		if n == 0 && (k != key || !required) {
			continue
		}
		v := quoted + strconv.FormatUint(val, 10)
		if k != key || n != 1 || !strings.Contains(s, v+",") && !strings.Contains(s, v+"}") {
			return fmt.Errorf("its decoded %s field is not the one of its %s leaf", k, leaf.Kind)
		}
	}
	return checkImportVersions(s, leaf)
}

// checkForgetFields binds the decoded fields of a host_forget line
// (03-08c; PR #75 review, owner decision D-1), which the runbook reads to
// see what was forgotten and who signed: the agent's identity, expected
// name, enrollment time and host key fingerprints, approved_once,
// host_gone, the removal and confirmed versions and SHA-256, the request
// ID and times, the policy and directory versions, the evidence types and
// admin_fingerprints (rendered from the leaf's own evidence, whose
// signatures verifyForget checks), and so is every host_issue line (03-09:
// the host-setup runbook reads its serial, host name and key fingerprint
// to revoke a host's certificates), every probe_issue and machine_issue
// line, and every log_key_handover line (03-13b: its bundle version and
// both keys' fingerprints). Such a line, raw its leaf bytes, must
// be byte for byte the line Export writes for it (exportLeafLine): no field
// changed, added, removed, repeated or re-encoded. On a line of any other
// kind neither "approved_once" nor "host_gone" may occur, and checkLineKeys
// refuses there every key only a host_forget line renders, after
// unescaping.
func checkForgetFields(text []byte, leaf tlog.Leaf, raw []byte) error {
	if leaf.Kind != tlog.KindHostForget && leaf.Kind != tlog.KindHostIssue && leaf.Kind != tlog.KindProbeIssue && leaf.Kind != tlog.KindMachineIssue &&
		leaf.Kind != tlog.KindLogKeyHandover {
		s := string(text)
		if strings.Contains(s, `"approved_once":`) || strings.Contains(s, `"host_gone":`) {
			return fmt.Errorf("its decoded approved_once or host_gone field is not one of a host_forget leaf (%s)", leaf.Kind)
		}
		return nil
	}
	want, err := exportLeafLine(leaf.Index, raw)
	if err != nil {
		return err
	}
	if !bytes.Equal(text, want) {
		return fmt.Errorf("its line is not the one export writes for its %s leaf: a decoded field is not the leaf's own", leaf.Kind)
	}
	return nil
}

// forgetOnlyKeys are the decoded keys that only a host_forget line carries
// (decodeHostForget). The other keys of that line, such as request_id,
// created_at, resolved_at and the versions, are rendered by other kinds
// too.
var forgetOnlyKeys = map[string]bool{
	"identity": true, "expected_name": true, "enrolled_at_us": true, "host_key_fingerprints": true,
	"approved_once": true, "host_gone": true, "removal_version": true, "confirmed_version": true,
	"confirmed_sha256": true, "admin_fingerprints": true,
}

// checkLineKeys checks the keys of an export line as a JSON reader sees
// them (PR #75 review, fix round 2): a reader such as jq or Python
// unescapes keys and keeps the last of repeated ones, which the byte checks
// above do not see. Go's encoding/json struct decoding does so too, and it
// also matches keys without regard to case, with Unicode simple folding
// (the Kelvin sign folds to k, the long s to s), at every depth, so exact
// key checks alone do not cover such a reader (03-14c; PR #75 review). It
// parses the line with a token decoder and refuses a key that occurs twice
// in one object at any depth, after unescaping, and a top-level key other
// than "index", "leaf", "decoded", "checkpoint" and "seals" (which
// parseLine allows on the checkpoint line only) written exactly so. On
// a leaf line (leaf not nil) decoded must be an object whose "kind" is the
// name of the leaf's kind, and on a line of another kind than host_forget
// no key of forgetOnlyKeys may occur at any depth. No key of topOnlyKeys
// (boundKeys and "kind") may occur anywhere but at the top level of
// decoded (checkBoundKeysBelowTop; owner decision Q1, 2026-11-11, and
// for "kind" review item F4 under its rule). Then the parsed values of
// boundKeys must be the leaf's own, or absent where the kind does not
// render them (checkBoundValues).
// Last, on every line, a key at any depth that is not lowercase ASCII
// letters, digits and underscores, which is all Export writes, is refused,
// in sorted key order. So a JSON reader, case-folding or not, reads each
// line as the kind of its verified leaf with its bound values, and the
// fields of a host_forget only on a host_forget line, which
// checkForgetFields binds.
func checkLineKeys(text []byte, leaf *tlog.Leaf) error {
	what := "checkpoint"
	if leaf != nil {
		what = leaf.Kind.String()
	}
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.UseNumber()
	keys := map[string]bool{}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if err := walkKeys(dec, tok, keys); err != nil {
		return fmt.Errorf("%w (%s)", err, what)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(text, &top); err != nil {
		return err
	}
	for k := range top {
		switch k {
		case "index", "leaf", "decoded", "checkpoint", "seals":
		default:
			return fmt.Errorf("its key %q is not one export writes (%s)", k, what)
		}
	}
	if leaf == nil {
		return checkKeyCharset(keys, what)
	}
	var decoded map[string]json.RawMessage
	var kind string
	if json.Unmarshal(top["decoded"], &decoded) != nil || json.Unmarshal(decoded["kind"], &kind) != nil || kind != what {
		return fmt.Errorf("its decoded kind is not the kind of its leaf (%s)", what)
	}
	if leaf.Kind != tlog.KindHostForget {
		for k := range keys {
			if forgetOnlyKeys[k] {
				return fmt.Errorf("its decoded %s field is not one of a host_forget leaf (%s)", k, what)
			}
		}
	}
	if err := checkBoundKeysBelowTop(top, decoded, what); err != nil {
		return err
	}
	if err := checkBoundValues(decoded, leaf); err != nil {
		return err
	}
	return checkKeyCharset(keys, what)
}

// boundKeys are the decoded keys whose values checkBoundValues binds by
// kind or refuses, in the order checkBoundKeysBelowTop names them.
var boundKeys = []string{"version", "directory", "sigs", "bundle_version", "import_krl_versions", "policy_version"}

// topOnlyKeys are the keys checkBoundKeysBelowTop refuses below decoded's
// top level, in the order it names them: boundKeys, then "kind", the
// name a reader uses to interpret a line (03-14c, review item F4, under
// owner decision Q1's rule). Export writes "kind" only at decoded's top
// level: a revoke's entries name theirs entry_kind.
var topOnlyKeys = append(slices.Clone(boundKeys), "kind")

// checkBoundKeysBelowTop refuses a key of topOnlyKeys anywhere on a leaf
// line except at the top level of decoded, after unescaping (03-14c;
// owner decision Q1, 2026-11-11). Export writes each only there: decoded's
// nested objects hold other names (counts the reason names, keys role,
// alg, custody and fingerprint, a revoke's entries entry_kind, serial,
// ca_fingerprint, valid_before, key_id and key_fingerprint). Written
// escaped (or, for "kind", spaced) in a nested object, such a key passes
// the byte checks, and checkBoundValues reads the top level only, but a
// recursive reader (jq `..`) reads it. It walks every value of the line
// other than decoded, and every value of decoded; a walk error refuses
// the line.
func checkBoundKeysBelowTop(top, decoded map[string]json.RawMessage, what string) error {
	below := map[string]bool{}
	walk := func(raw json.RawMessage) error {
		dec := json.NewDecoder(bytes.NewReader(raw))
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		return walkKeys(dec, tok, below)
	}
	for k, raw := range top {
		if k == "decoded" {
			continue
		}
		if err := walk(raw); err != nil {
			return fmt.Errorf("%w (%s)", err, what)
		}
	}
	for _, raw := range decoded {
		if err := walk(raw); err != nil {
			return fmt.Errorf("%w (%s)", err, what)
		}
	}
	for _, k := range topOnlyKeys {
		if below[k] {
			return fmt.Errorf("its key %q is below the top level of decoded, where export never writes it (%s)", k, what)
		}
	}
	return nil
}

// checkKeyCharset refuses, in sorted order, the first key that is not one
// or more lowercase ASCII letters, digits and underscores (03-14c; PR #75
// review): Export writes no other key, and a reader that folds case would
// read such a key as the lowercase one the exact checks bind.
func checkKeyCharset(keys map[string]bool, what string) error {
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		ok := k != ""
		for i := 0; i < len(k) && ok; i++ {
			c := k[i]
			ok = c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_'
		}
		if !ok {
			return fmt.Errorf("its key %q is not lowercase ASCII letters, digits and underscores (%s)", k, what)
		}
	}
	return nil
}

// checkBoundValues mirrors the byte checks at the parsed level (03-14c; PR
// #75 review): a key written escaped or spaced passes checkReplayFields,
// checkGrepFields and checkImportVersions unseen, but a JSON reader reads
// it. A parsed "version", "directory" or "sigs" must be the
// directory_install leaf's own (the version as the decimal Export writes,
// the documents as their standard base64), "bundle_version" the
// bundle_install leaf's and "import_krl_versions" the revocation_recovery
// leaf's, and each is refused on a line of any other kind. A parsed
// "policy_version" must be the leaf's own on the kinds whose decoder
// renders it (policyVersionOf), absent being allowed as in older exports,
// and is refused on every other kind. A body that does not decode is left
// to its kind's own check.
func checkBoundValues(decoded map[string]json.RawMessage, leaf *tlog.Leaf) error {
	refuse := func(key string) error {
		return fmt.Errorf("its decoded %s field is not the one of its %s leaf", key, leaf.Kind)
	}
	number := func(key string, want uint64) error {
		if raw, ok := decoded[key]; ok && string(raw) != strconv.FormatUint(want, 10) {
			return refuse(key)
		}
		return nil
	}
	b64 := func(key string, want []byte) error {
		raw, ok := decoded[key]
		if !ok {
			return nil
		}
		var v string
		if json.Unmarshal(raw, &v) != nil || v != base64.StdEncoding.EncodeToString(want) {
			return refuse(key)
		}
		return nil
	}
	absent := func(keys ...string) error {
		for _, k := range keys {
			if _, ok := decoded[k]; ok {
				return refuse(k)
			}
		}
		return nil
	}
	switch leaf.Kind {
	case tlog.KindDirectoryInstall:
		body, err := tlog.DecodeDirectoryInstallBody(leaf.Body)
		if err != nil {
			return nil
		}
		if err := number("version", body.Version); err != nil {
			return err
		}
		if err := b64("directory", body.Directory); err != nil {
			return err
		}
		if err := b64("sigs", body.Sigs); err != nil {
			return err
		}
		if err := absent("bundle_version", "import_krl_versions"); err != nil {
			return err
		}
	case tlog.KindBundleInstall:
		body, err := tlog.DecodeBundleInstallBody(leaf.Body)
		if err != nil {
			return nil
		}
		if err := number("bundle_version", body.BundleVersion); err != nil {
			return err
		}
		if err := absent("version", "directory", "sigs", "import_krl_versions"); err != nil {
			return err
		}
	case tlog.KindRevocationRecovery:
		if err := absent("version", "directory", "sigs", "bundle_version"); err != nil {
			return err
		}
		if raw, ok := decoded["import_krl_versions"]; ok {
			versions, decodes := recoveryImportVersions(*leaf)
			if !decodes {
				return nil
			}
			var got []json.Number
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			if dec.Decode(&got) != nil || len(got) != len(versions) {
				return refuse("import_krl_versions")
			}
			for i, n := range got {
				if n.String() != versions[i] {
					return refuse("import_krl_versions")
				}
			}
		}
	default:
		if err := absent("version", "directory", "sigs", "bundle_version", "import_krl_versions"); err != nil {
			return err
		}
	}
	v, renders, decodes := policyVersionOf(*leaf)
	switch {
	case !decodes:
		return nil
	case renders:
		return number("policy_version", v)
	default:
		return absent("policy_version")
	}
}

// policyVersionOf is the policy version of leaf's body, whether its kind's
// decoder renders "policy_version" (decodeLeaf for issue and
// directory_install, decodeRevoke, decodeRecovery, decodeHostForget,
// decodeLoginIssue, decodeHostIssue, decodeMachineIssue and
// decodeProbeIssue: nine kinds), and whether the body decodes. A
// ca_generation entry (03-12, decodeCAGeneration) renders no
// policy_version.
func policyVersionOf(leaf tlog.Leaf) (version uint64, renders, decodes bool) {
	var err error
	switch leaf.Kind {
	case tlog.KindIssue:
		var b *tlog.IssueBody
		if b, err = tlog.DecodeIssueBody(leaf.Body); err == nil {
			version = b.PolicyVersion
		}
	case tlog.KindDirectoryInstall:
		var b *tlog.DirectoryInstallBody
		if b, err = tlog.DecodeDirectoryInstallBody(leaf.Body); err == nil {
			version = b.PolicyVersion
		}
	case tlog.KindRevoke:
		var b *tlog.RevokeBody
		if b, err = tlog.DecodeRevokeBody(leaf.Body); err == nil {
			version = b.PolicyVersion
		}
	case tlog.KindRevocationRecovery:
		var b *tlog.RecoveryBody
		if b, err = tlog.DecodeRecoveryBody(leaf.Body); err == nil {
			version = b.PolicyVersion
		}
	case tlog.KindHostForget:
		var b *tlog.HostForgetBody
		if b, err = tlog.DecodeHostForgetBody(leaf.Body); err == nil {
			version = b.PolicyVersion
		}
	case tlog.KindLoginIssue:
		var b *tlog.LoginIssueBody
		if b, err = tlog.DecodeLoginIssueBody(leaf.Body); err == nil {
			version = b.PolicyVersion
		}
	case tlog.KindHostIssue:
		var b *tlog.HostIssueBody
		if b, err = tlog.DecodeHostIssueBody(leaf.Body); err == nil {
			version = b.PolicyVersion
		}
	case tlog.KindMachineIssue:
		var b *tlog.MachineIssueBody
		if b, err = tlog.DecodeMachineIssueBody(leaf.Body); err == nil {
			version = b.PolicyVersion
		}
	case tlog.KindProbeIssue:
		var b *tlog.ProbeIssueBody
		if b, err = tlog.DecodeProbeIssueBody(leaf.Body); err == nil {
			version = b.PolicyVersion
		}
	default:
		return 0, false, true
	}
	return version, true, err == nil
}

// walkKeys reads the rest of the JSON value whose first token is tok,
// adds every object key in it, at any depth, to keys, and refuses a key
// that occurs twice in one object.
func walkKeys(dec *json.Decoder, tok json.Token, keys map[string]bool) error {
	d, ok := tok.(json.Delim)
	if !ok {
		return nil // a scalar
	}
	seen := map[string]bool{}
	for dec.More() {
		if d == '{' {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k, ok := kt.(string)
			if !ok {
				return errors.New("an object key is not a string")
			}
			if seen[k] {
				return fmt.Errorf("its key %q occurs twice in one object", k)
			}
			seen[k], keys[k] = true, true
		}
		vt, err := dec.Token()
		if err != nil {
			return err
		}
		if err := walkKeys(dec, vt, keys); err != nil {
			return err
		}
	}
	_, err := dec.Token() // the closing delimiter
	return err
}

// checkImportVersions checks the "import_krl_versions" field, which the
// restore runbook's release check reads with grep (PR #70 review, D-R1):
// on a revocation_recovery line it must occur exactly once, followed by
// the KRL versions of the leaf's own imports in order, as Export writes
// them; on a line of any other kind it must not occur. A recovery leaf
// whose request or an import's manifest does not decode is left to
// verifyRecovery, which refuses it.
func checkImportVersions(s string, leaf tlog.Leaf) error {
	const key = `"import_krl_versions":`
	n := strings.Count(s, key)
	refuse := fmt.Errorf("its decoded import_krl_versions field is not the one of its %s leaf", leaf.Kind)
	if leaf.Kind != tlog.KindRevocationRecovery {
		if n != 0 {
			return refuse
		}
		return nil
	}
	versions, ok := recoveryImportVersions(leaf)
	if !ok {
		return nil // verifyRecovery refuses the leaf
	}
	if n != 1 || !strings.Contains(s, key+"["+strings.Join(versions, ",")+"]") {
		return refuse
	}
	return nil
}

// recoveryImportVersions is the KRL versions of a revocation_recovery
// leaf's imports in order, as decimals, and false when its body, request
// or an import's manifest does not decode (verifyRecovery refuses it).
func recoveryImportVersions(leaf tlog.Leaf) ([]string, bool) {
	body, err := tlog.DecodeRecoveryBody(leaf.Body)
	if err != nil {
		return nil, false
	}
	req, err := wire.ParseRecoverySigningBytes(body.Request)
	if err != nil {
		return nil, false
	}
	versions := make([]string, 0, len(req.Imports))
	for _, im := range req.Imports {
		m, err := krl.ParseManifest(im.Manifest)
		if err != nil {
			return nil, false
		}
		versions = append(versions, strconv.FormatUint(m.KRLVersion, 10))
	}
	return versions, true
}

// parseLine decodes one line strictly: unknown fields, trailing data and
// lines that are neither a leaf line nor a checkpoint line are refused.
func parseLine(b []byte) (*ExportLine, error) {
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, errors.New("empty line")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var l ExportLine
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("not a valid export line: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after the JSON object")
	}
	// "seals", even as null, is a key of the checkpoint line only, with at
	// least one seal (03-13b): a json.RawMessage keeps a null.
	var present struct {
		Seals json.RawMessage `json:"seals"`
	}
	hasSeals := json.Unmarshal(b, &present) == nil && present.Seals != nil
	switch {
	case l.Checkpoint != "" && l.Index == nil && l.Leaf == "" && l.Decoded == nil && (!hasSeals || len(l.Seals) > 0):
	case l.Checkpoint == "" && l.Index != nil && l.Leaf != "" && !hasSeals:
	default:
		return nil, errors.New("neither a leaf line nor a checkpoint line")
	}
	return &l, nil
}
