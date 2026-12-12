package signer

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/mod/sumdb/note"

	"github.com/Labontese/keyroster/internal/keystore"
	"github.com/Labontese/keyroster/internal/krl"
	"github.com/Labontese/keyroster/internal/signerdb"
	"github.com/Labontese/keyroster/internal/tlog"
	"github.com/Labontese/keyroster/internal/trust"
)

// errLogMismatch means the stored leaves do not reproduce the latest signed
// checkpoint (or do not decode), or contradict the tables written with
// them (checkLogCovers): the state database was modified outside the
// signer, or restored inconsistently. The signer refuses to start.
var errLogMismatch = errors.New("signer: log state mismatch")

// logState is the signer's in-memory view of the audit log. Every field is
// guarded by Signer.mu.
type logState struct {
	origin string
	// cpSigner signs checkpoints with the log key. It is an interface so
	// that tests in this package can inject a failing signer; production
	// code sets it only in initLog.
	cpSigner   note.Signer
	cpVerifier note.Verifier

	tree       *tlog.Log // committed state
	lastMicros uint64    // timestamp of the last committed leaf
	// loaded is what the install leaves of the log record, as last
	// loaded from the database. New and InstallBundle compare its last
	// bundle_install body with the stored trust bundle record and check
	// the policy against its root sets; loadDirectory compares its last
	// directory_install body with the stored directory.
	loaded loggedInstalls
	// rebuildOpts are what every rebuild of this Signer's log takes
	// (03-12e): only InstallBundleWithPrevious's log writer asks for the
	// drain scan and the previous checkpoint (newLogWriterWith).
	rebuildOpts rebuildOptions

	// pending is the state after the appends of the open transaction. It
	// replaces tree only after COMMIT succeeded.
	pending       *tlog.Log
	pendingMicros uint64
	// pendingRevoked is loaded.revoked plus the entries of the revoke,
	// revocation_recovery and probe_issue leaves appended in the open transaction,
	// nil while it appended none. It replaces loaded.revoked only after COMMIT succeeded.
	pendingRevoked loggedRevocations
	// pendingHosts is loaded.hosts with the leaves appended in the open
	// transaction applied, nil while it appended none that change it
	// (03-09). It replaces loaded.hosts only after COMMIT succeeded.
	pendingHosts *hostIndex
	// pendingProbes is loaded.probes with the probe_issue and krl_publish
	// leaves appended in the open transaction applied, nil while it
	// appended none (03-10). It replaces loaded.probes only after COMMIT.
	pendingProbes *probeIndex
	// pendingMachines is loaded.machines with the leaves appended in the
	// open transaction applied, nil while it appended none that change it
	// (03-11). It replaces loaded.machines only after COMMIT succeeded.
	pendingMachines *machineIndex
	// probePrompt is set by a Negative probe issuance whose row could not
	// publish at once because the last probe-caused publish is younger
	// than krlCheckInterval; republishIfDue honours it (03-10), and every
	// committed publish clears it (publishedLocked).
	// lastProbePublish is the time of the last probe-caused publish (an
	// immediate one or one the flag made), zero for none. A restart loses
	// both: the row then rides the hourly publish. Guarded by s.mu.
	probePrompt      bool
	lastProbePublish time.Time

	// broken is set when a failed commit left the in-memory state unknown
	// and it could not be reloaded; every later append fails with it.
	broken error
}

// initLog builds the checkpoint signer and verifier for the log key and
// rebuilds the log from the database.
func (s *Signer) initLog(ctx context.Context) error {
	pub := s.logKey.PublicKey()
	s.origin = tlog.Origin(pub)
	cpSigner, err := tlog.NewNoteSigner(s.origin, s.logKey)
	if err != nil {
		return fmt.Errorf("signer: log key: %w", err)
	}
	cpVerifier, err := tlog.NewNoteVerifier(s.origin, pub)
	if err != nil {
		return fmt.Errorf("signer: log key: %w", err)
	}
	s.cpSigner, s.cpVerifier = cpSigner, cpVerifier
	return s.loadLog(ctx)
}

// loadLog replaces the in-memory log with the one rebuilt from the
// database.
func (s *Signer) loadLog(ctx context.Context) error {
	tree, last, installs, err := s.rebuildLog(ctx)
	if err != nil {
		return err
	}
	s.tree, s.lastMicros, s.loaded, s.broken = tree, last, installs, nil
	return nil
}

// rebuildLog recomputes the tree from the stored leaf bytes (not only the
// stored hashes) and requires the latest checkpoint to verify with the log
// key and to match the recomputed size and root. It also returns what the
// bundle_install leaves record.
func (s *Signer) rebuildLog(ctx context.Context) (*tlog.Log, uint64, loggedInstalls, error) {
	return rebuildLogFromWith(ctx, s.db, s.cpVerifier, s.rebuildOpts)
}

// rebuildOptions are what a log walk does beside the rebuild (03-12e).
// With drain, it feeds every certificate the leaves record into a drain
// accumulator (loggedInstalls.drain); with previous, the checkpoint note
// of an export-log file kept off the box, it opens it under the size rule
// (openPrevious, 03-13b) and requires the log to extend it.
//
// The latest checkpoint is verified under the walk's own key, the key in
// force, and no other (03-13b): a log whose latest checkpoint the size rule
// gives to an earlier key is refused log_ends_at_seal. A previous is the
// one checkpoint a walk may verify under an earlier log key: that key is
// opened through keys by its stored generation, never taken from a logged
// bundle or a database row, else the walk refuses bundle_key_unavailable.
// Only install-bundle, the one walk a previous reaches, sets keys.
type rebuildOptions struct {
	drain    bool
	previous []byte
	keys     keystore.Backend
}

// logKeysBySize is the size rule over the bundle_install entries of a log
// (03-13b): a checkpoint of size N is verified under the log key of the
// trust bundle in force after the first N-1 entries, and under the first
// bundle's key (generation 1, the ca-init key) while none is installed.
// Each element is a log key, the smallest checkpoint size it signs, and
// the first logged bundle naming it with its entry. A change installed at
// entry i signs from size i+2: the checkpoint of size i+1, the first to
// cover the change, is the old key's seal. audit verify applies the same
// rule.
type logKeysBySize []logKeyFrom

type logKeyFrom struct {
	size   uint64
	key    ssh.PublicKey
	bundle *trust.Bundle
	entry  uint64
}

// install returns s with b, the bundle the bundle_install entry idx
// installs, recorded.
func (s logKeysBySize) install(idx uint64, b *trust.Bundle) (logKeysBySize, error) {
	key, err := trust.ParseKey(b.Log.Key)
	if err != nil {
		return s, fmt.Errorf("%w: leaf %d: the logged trust bundle's log key: %w", errLogMismatch, idx, err)
	}
	switch n := len(s); {
	case n == 0:
		s = append(s, logKeyFrom{size: 0, key: key, bundle: b, entry: idx})
	case !bytes.Equal(s[n-1].key.Marshal(), key.Marshal()):
		s = append(s, logKeyFrom{size: idx + 2, key: key, bundle: b, entry: idx})
	}
	return s, nil
}

// at returns the index of the key the size rule picks for a checkpoint of
// size n, -1 for a log with no bundle_install entry.
func (s logKeysBySize) at(n uint64) int {
	j := len(s) - 1
	for j > 0 && s[j].size > n {
		j--
	}
	return j
}

// errLogEndsAtSeal is the log_ends_at_seal refusal of every signer walk
// (03-13b): the size rule gives the latest checkpoint to a log key before
// the last one the logged bundles name, because the last entry installs a
// log-key change and the latest checkpoint is its seal. The install of a
// change commits the new key's entry in the same transaction, so no honest
// signer leaves a log there.
var errLogEndsAtSeal = fmt.Errorf("%w: log_ends_at_seal", errLogMismatch)

// checkLatest refuses log_ends_at_seal when the size rule gives the latest
// checkpoint, of size n, to a key before the last one: it needs and opens
// no key.
func (s logKeysBySize) checkLatest(n uint64) error {
	if j := s.at(n); j < len(s)-1 {
		c := s[len(s)-1]
		return fmt.Errorf("%w: the latest checkpoint, of size %d, is the seal of the log-key change entry %d installs (trust bundle v%d, old key %s), which the size rule gives to the old key",
			errLogEndsAtSeal, n, c.entry, c.bundle.Version, ssh.FingerprintSHA256(s[j].key))
	}
	return nil
}

// verifierAt returns the verifier of previous, a checkpoint of size n,
// under the size rule (03-13b). v, the walk's own verifier (the log key the
// caller opened), stands for the last key the logged bundles name, and for
// every size while none is logged; a size the rule gives to an earlier key
// is verified under that key opened through o.keys at its stored
// generation, found in gens by the bundle that installed it (keyInForce),
// else bundle_key_unavailable.
func (o rebuildOptions) verifierAt(keys logKeysBySize, gens []signerdb.CAGeneration, v note.Verifier, n uint64) (note.Verifier, error) {
	j := keys.at(n)
	if j == len(keys)-1 {
		return v, nil
	}
	k := keys[j]
	key, err := o.openLogKey(k, gens)
	if err != nil {
		return nil, fmt.Errorf("%w: the log key %s, which the size rule picks for the checkpoint of size %d (installed at entry %d), does not open: %w",
			ErrBundleKeyUnavailable, ssh.FingerprintSHA256(k.key), n, k.entry, err)
	}
	pub := key.PublicKey()
	pv, err := tlog.NewNoteVerifier(tlog.Origin(pub), pub)
	if err != nil {
		return nil, fmt.Errorf("signer: log key: %w", err)
	}
	return pv, nil
}

// openLogKey opens k's key through o.keys at its stored generation, the
// one keyInForce finds for the bundle that installed it, by
// openGenerationKey (fingerprint, custody and key type pinned).
func (o rebuildOptions) openLogKey(k logKeyFrom, gens []signerdb.CAGeneration) (keystore.CAKey, error) {
	if o.keys == nil {
		return nil, errors.New("no keystore backend to open it with")
	}
	g, err := keyInForce(k.bundle, gens, "log")
	if err != nil {
		return nil, err
	}
	return openGenerationKey(o.keys, g)
}

// claimedCheckpoint reads the checkpoint a note claims, without checking
// any signature (03-13b): note.Open with no verifier returns a well-formed
// note inside its UnverifiedNoteError.
func claimedCheckpoint(msg []byte) (tlog.Checkpoint, bool) {
	if len(msg) > tlog.MaxCheckpoint {
		return tlog.Checkpoint{}, false
	}
	_, err := note.Open(msg, note.VerifierList())
	var unverified *note.UnverifiedNoteError
	if !errors.As(err, &unverified) {
		return tlog.Checkpoint{}, false
	}
	cp, err := tlog.ParseCheckpointText(unverified.Note.Text)
	return cp, err == nil
}

// loggedInstalls is what the install leaves of a log record: the body of
// the last bundle_install leaf (nil when there is none), the root set of
// every logged trust bundle, in log order, the body of the last
// directory_install leaf and the body of the last krl_publish leaf (each
// nil when there is none).
type loggedInstalls struct {
	last          []byte
	roots         [][]trust.RootKey
	lastDirectory []byte
	// lastKRLPublish is the body of the last krl_publish leaf (nil when
	// there is none); loadKRL compares the stored KRL state with it.
	lastKRLPublish []byte
	// revoked is the exact multiset of the entries of the revoke,
	// revocation_recovery and negative probe_issue leaves (03-10).
	// Unlike the other fields it follows the committed log: logTx adds
	// the entries of every revoke leaf that COMMITs (pendingRevoked), and
	// publishKRLLocked compares the revocation rows with it before the
	// ops key signs a KRL built from them.
	revoked loggedRevocations
	// hosts is the host index (03-09): the latest host certificate per
	// host key and the explicitly revoked keys, rebuilt from every leaf by
	// rebuildLogFrom and, like revoked, following the committed log
	// (pendingHosts).
	hosts hostIndex
	// probes is the probe index (03-10), rebuilt and followed like hosts
	// (pendingProbes).
	probes probeIndex
	// machines is the machine index (03-11), rebuilt and followed like
	// hosts (pendingMachines).
	machines machineIndex
	// drain is the drain accumulator of the walk (03-12e): per CA key, the
	// logged certificate with the largest ValidBefore. Only a walk with
	// rebuildOptions.drain fills it; nil otherwise, which the install
	// binding refuses (drain_scan_missing).
	drain *krl.DrainMax
	// logKeys is the size rule over the logged bundles (03-13b).
	logKeys logKeysBySize
	// prev is the last logged trust bundle and prevHash the SHA-256 of its
	// logged bytes, nil and empty before the first; logGen is the log
	// generation it names, the generation in force (03-13b): the state of
	// the chain rule (chain).
	prev     *trust.Bundle
	prevHash string
	logGen   uint32
}

// errLoggedBundlesNotChained and errLogKeyNotNewer are the chain rule's
// refusals in every signer walk (03-13b): the logged trust bundles are not
// a chain, or one changes the log key to no higher log generation logged
// before it.
var (
	errLoggedBundlesNotChained = fmt.Errorf("%w: logged_bundles_not_chained", errLogMismatch)
	errLogKeyNotNewer          = fmt.Errorf("%w: log_key_not_newer", errLogMismatch)
)

// add records the bundle_install leaf idx with body, after the chain rule
// (chain) against gens, the generations the ca_init and ca_generation
// leaves before it record.
func (li *loggedInstalls) add(idx uint64, body []byte, gens loggedGenerations) error {
	b, err := tlog.DecodeBundleInstallBody(body)
	if err != nil {
		return fmt.Errorf("%w: leaf %d: bundle_install body does not decode", errLogMismatch, idx)
	}
	bundle, err := trust.ParseBundle(b.Bundle)
	if err != nil {
		return fmt.Errorf("%w: leaf %d: the logged trust bundle does not parse: %w", errLogMismatch, idx, err)
	}
	if err := li.chain(idx, b, bundle, gens); err != nil {
		return err
	}
	li.last = body
	li.roots = append(li.roots, bundle.Root.Keys)
	li.prev, li.prevHash = bundle, trust.SHA256Hex(b.Bundle)
	li.logKeys, err = li.logKeys.install(idx, bundle)
	return err
}

// chain is the chain rule over the logged trust bundles (03-13b), as audit
// verify's successor chain reads them, without their root signatures: the
// entry idx records its bundle's version; the first logged bundle is
// version 1 with the genesis prev and names log generation 1; every later
// one is the next version and names the previous logged bundle's bytes by
// their SHA-256 (the logged bytes are canonical: the next install's
// successor check requires it). Then a bundle naming another log key than
// the one before it must name a log generation that gens records with its
// algorithm and custody, above the generation in force (no going back).
func (li *loggedInstalls) chain(idx uint64, body *tlog.BundleInstallBody, b *trust.Bundle, gens loggedGenerations) error {
	notChained := func(what string, args ...any) error {
		return fmt.Errorf("%w: leaf %d: %s", errLoggedBundlesNotChained, idx, fmt.Sprintf(what, args...))
	}
	if body.BundleVersion != b.Version {
		return notChained("the entry records bundle version %d, its trust bundle is version %d", body.BundleVersion, b.Version)
	}
	key, err := trust.ParseKey(b.Log.Key)
	if err != nil {
		return fmt.Errorf("%w: leaf %d: the logged trust bundle's log key: %w", errLogMismatch, idx, err)
	}
	if li.prev == nil {
		if b.Version != 1 || b.Prev != trust.GenesisPrev {
			return notChained("the first logged trust bundle is version %d with prev %s, not version 1 with the genesis prev", b.Version, b.Prev)
		}
		if g := gens["log"]; len(g) == 0 || !bytes.Equal(g[0].PublicKey, key.Marshal()) || g[0].Alg != b.Log.Alg || g[0].Custody != b.Log.Custody {
			return notChained("the first logged trust bundle names the log key %s, which is not log generation 1", ssh.FingerprintSHA256(key))
		}
		li.logGen = 1
		return nil
	}
	if b.Version != li.prev.Version+1 || b.Prev != li.prevHash {
		return notChained("trust bundle v%d with prev %s does not follow the logged v%d, whose SHA-256 is %s", b.Version, b.Prev, li.prev.Version, li.prevHash)
	}
	old := li.logKeys[len(li.logKeys)-1].key
	if bytes.Equal(old.Marshal(), key.Marshal()) {
		return nil
	}
	change := fmt.Sprintf("leaf %d: trust bundle v%d changes the log key from %s (generation %d in force) to %s",
		idx, b.Version, ssh.FingerprintSHA256(old), li.logGen, ssh.FingerprintSHA256(key))
	for _, g := range gens["log"] {
		if !bytes.Equal(g.PublicKey, key.Marshal()) {
			continue
		}
		switch {
		case g.Alg != b.Log.Alg || g.Custody != b.Log.Custody:
			return fmt.Errorf("%w: %s, named with algorithm %s and custody %s, but generation %d of log is logged with algorithm %s and custody %s",
				errLogKeyNotNewer, change, b.Log.Alg, b.Log.Custody, g.Generation, g.Alg, g.Custody)
		case g.Generation <= li.logGen:
			return fmt.Errorf("%w: %s, generation %d of log, which is not above the generation in force", errLogKeyNotNewer, change, g.Generation)
		}
		li.logGen = g.Generation
		return nil
	}
	return fmt.Errorf("%w: %s, which no ca_init or ca_generation entry before it records as a log generation", errLogKeyNotNewer, change)
}

// addDirectory records the directory_install leaf idx with body.
func (li *loggedInstalls) addDirectory(idx uint64, body []byte) error {
	if _, err := tlog.DecodeDirectoryInstallBody(body); err != nil {
		return fmt.Errorf("%w: leaf %d: directory_install body does not decode", errLogMismatch, idx)
	}
	li.lastDirectory = body
	return nil
}

// checkAdmins refuses a policy that names a root of any logged trust
// bundle as an admin. trust.VerifySuccessor checks only the roots of the
// bundle it verifies and of its predecessor, but a root retired earlier
// may still exist, and a root never authorizes issuance (KEY-07).
func (li *loggedInstalls) checkAdmins(p *trust.Policy) error {
	if err := trust.CheckAdminsNotRoots(p, li.roots...); err != nil {
		return fmt.Errorf("%w (a root of a trust bundle the log records, retired or not)", err)
	}
	return nil
}

// checkBundleLogged requires the stored trust bundle record (nil when none
// is stored) to be exactly what install, the body of the last
// bundle_install leaf of the verified log (nil when there is none),
// records: the same version and byte-identical bundle, policy and
// signatures. The log is anchored in the log key's signed checkpoint, the
// trust_bundle table is not, so a record written to the database outside
// install-bundle (a tampered backup, an offline edit) is refused instead of
// trusted.
func checkBundleLogged(stored *signerdb.StoredBundle, install []byte) error {
	switch {
	case stored == nil && install == nil:
		return nil
	case stored == nil:
		return fmt.Errorf("%w: the log records an installed trust bundle, but the state database holds none", errLogMismatch)
	case install == nil:
		return fmt.Errorf("%w: trust bundle version %d is stored, but the log records no bundle_install entry", errLogMismatch, stored.Version)
	}
	body, err := tlog.DecodeBundleInstallBody(install)
	if err != nil {
		return fmt.Errorf("%w: last bundle_install entry: %w", errLogMismatch, err)
	}
	if body.BundleVersion != stored.Version || !bytes.Equal(body.Bundle, stored.Bundle) || !bytes.Equal(body.BundleSigs, stored.BundleSigs) ||
		!bytes.Equal(body.Policy, stored.Policy) || !bytes.Equal(body.PolicySigs, stored.PolicySigs) {
		return fmt.Errorf("%w: the stored trust bundle (version %d) is not the one the last bundle_install entry records (version %d)",
			errLogMismatch, stored.Version, body.BundleVersion)
	}
	return nil
}

// checkDirectoryLogged requires the latest stored directory (nil when
// none is stored) to be exactly what install, the body of the last
// directory_install leaf of the verified log (nil when there is none),
// records: the same version and policy version and byte-identical
// document and signatures (T-02-14). The directory table is not anchored
// in the signed checkpoint, so a row overwritten, deleted or written
// outside InstallDirectory, with the log left as it is, is refused
// instead of trusted. It cannot catch the log rolled back together with
// the table to an earlier signed prefix, or a whole older database
// restored: the older directory is then exactly what the shorter log
// records (the C-WR-01 residual, see checkLogCovers).
func checkDirectoryLogged(stored *signerdb.StoredDirectory, install []byte) error {
	switch {
	case stored == nil && install == nil:
		return nil
	case stored == nil:
		return fmt.Errorf("%w: the log's last directory_install entry records an installed directory, but the state database holds none", errLogMismatch)
	case install == nil:
		return fmt.Errorf("%w: directory version %d is stored, but the log records no directory_install entry", errLogMismatch, stored.Version)
	}
	body, err := tlog.DecodeDirectoryInstallBody(install)
	if err != nil {
		return fmt.Errorf("%w: last directory_install entry: %w", errLogMismatch, err)
	}
	if body.Version != stored.Version || body.PolicyVersion != stored.PolicyVersion ||
		!bytes.Equal(body.Directory, stored.Doc) || !bytes.Equal(body.Sigs, stored.Sigs) {
		return fmt.Errorf("%w: the stored directory (version %d) is not the one the last directory_install entry records (version %d)",
			errLogMismatch, stored.Version, body.Version)
	}
	return nil
}

// LogKeyInForce returns the log key of the installed trust bundle, the
// stored log generation keyInForce finds by key, algorithm and custody,
// or generation 1 of the log role before any bundle is installed
// (03-13b). It never reads the ca_keys rows, and it only reads db.
// keyroster-signer doctor checks the log with it.
func LogKeyInForce(ctx context.Context, db *signerdb.DB) (ssh.PublicKey, error) {
	gens, err := db.CAGenerations(ctx)
	if err != nil {
		return nil, err
	}
	var g signerdb.CAGeneration
	stored, err := db.LatestBundle(ctx)
	switch {
	case errors.Is(err, signerdb.ErrNoBundle):
		if g, err = generationOne(gens, "log"); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		b, err := trust.ParseBundle(stored.Bundle)
		if err != nil {
			return nil, fmt.Errorf("signer: installed bundle: %w", err)
		}
		if g, err = keyInForce(b, gens, "log"); err != nil {
			return nil, err
		}
	}
	pub, err := ssh.ParsePublicKey(g.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: stored log generation %d: %w", ErrBundleKeys, g.Generation, err)
	}
	return pub, nil
}

// CheckLog runs the start-up log check of serve without starting a signer:
// the stored leaves must decode, match their stored hashes and reproduce the
// latest checkpoint, which must verify with logKey (the log key in force:
// LogKeyInForce) and no other, the logged bundles must be a chain
// (loggedInstalls.chain) and the log must not rest at a seal
// (log_ends_at_seal, 03-13b), and the leaves must agree with the tables
// that commit with them (checkLogCovers, and the revocation rows with the
// revoke leaves: loggedRevocations.check). It only reads db and opens no
// key. keyroster-signer doctor uses it; an error wraps the reason.
func CheckLog(ctx context.Context, db *signerdb.DB, logKey ssh.PublicKey) error {
	v, err := tlog.NewNoteVerifier(tlog.Origin(logKey), logKey)
	if err != nil {
		return fmt.Errorf("signer: log key: %w", err)
	}
	_, _, _, err = rebuildLogFrom(ctx, db, v)
	return err
}

// LogDrain runs CheckLog's verified log walk with the drain scan and
// returns its accumulator (03-12e): per CA key, the certificate with the
// largest ValidBefore that the log records, carried certificates included.
// keyroster-signer doctor shows from it the earliest trusted_until a
// switch of each role could carry. It only reads db.
func LogDrain(ctx context.Context, db *signerdb.DB, logKey ssh.PublicKey) (*krl.DrainMax, error) {
	v, err := tlog.NewNoteVerifier(tlog.Origin(logKey), logKey)
	if err != nil {
		return nil, fmt.Errorf("signer: log key: %w", err)
	}
	_, _, installs, err := rebuildLogFromWith(ctx, db, v, rebuildOptions{drain: true})
	if err != nil {
		return nil, err
	}
	return installs.drain, nil
}

// CheckTrust runs the start-up trust checks of serve that need no
// keystore backend, on one snapshot of db (it only reads): the installed
// trust bundle record must be consistent (version, policy hash), list
// only stored generations with no root among them (its ops and log keys
// found by key, algorithm and custody, keyInForce, 03-13b), with the
// ca_keys rows equal to generation 1, name no online key or root as a
// policy admin, nor a root of any trust bundle the log records, carry a
// usable profile for every CA role and its log key's origin, and be
// byte-identical to the body of the last bundle_install entry of the log,
// whose logged bundles must be a chain (loggedInstalls.chain, 03-13b).
// With no bundle installed, the log must record none and the ca_keys rows
// must still equal generation 1. The latest stored
// directory must likewise be the one the last directory_install entry
// records (checkDirectoryLogged), and the published KRL state the one the
// last krl_publish entry records (checkKRLLogged), as serve requires at
// start.
// keyroster-signer doctor uses it; an error wraps the reason.
//
// It cannot catch a database rewritten consistently with keys and roots of
// the rewriter's choosing: it has neither the backend's keys nor the
// operator's root pins, and no signer walk checks a root signature of a
// logged bundle (03-13b). serve starts on a rewritten database only if its
// latest checkpoint is signed by the log key of the bundle in force, a key
// the backend opens, so the rewriter holds that key or can use the backend
// (with the agent backend, whoever can use the agent socket can). If the
// bundle in force is genuine, the chain rule makes every logged bundle
// before it genuine; a bundle in force that is itself made up, chained to
// the genuine log before it and naming a log generation the backend opens,
// passes every signer check. The check that holds is keyroster audit
// verify --pin.
func CheckTrust(ctx context.Context, db *signerdb.DB) error {
	var (
		installs loggedInstalls
		gens     = loggedGenerations{}
	)
	snap, err := db.ReadLogWithHashes(ctx, func(idx uint64, leaf, _ []byte) error {
		l, err := tlog.DecodeLeaf(leaf)
		if err != nil {
			return fmt.Errorf("%w: leaf %d does not decode", errLogMismatch, idx)
		}
		switch l.Kind {
		case tlog.KindBundleInstall:
			return installs.add(idx, l.Body, gens)
		case tlog.KindDirectoryInstall:
			return installs.addDirectory(idx, l.Body)
		case tlog.KindKRLPublish:
			installs.lastKRLPublish = l.Body
		case tlog.KindCAInit:
			return gens.addInit(idx, l.Body)
		case tlog.KindCAGeneration:
			return gens.addGeneration(idx, l.Body)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := gens.check(snap.CAGenerations); err != nil {
		return err
	}
	if snap.CAKeys == nil {
		return ErrNotInitialised
	}
	if snap.Bundle != nil {
		ts, err := checkStoredTrust(snap.CAKeys, snap.CAGenerations, snap.Bundle)
		if err != nil {
			return err
		}
		if err := installs.checkAdmins(ts.policy); err != nil {
			return err
		}
	} else if err := checkCAKeysGeneration1(snap.CAKeys, snap.CAGenerations); err != nil {
		// Before the genesis install doctor checks the log under
		// generation 1 (LogKeyInForce), so an edited ca_keys row is
		// refused here (03-13b).
		return err
	}
	if err := checkBundleLogged(snap.Bundle, installs.last); err != nil {
		return err
	}
	if err := checkDirectoryLogged(snap.Directory, installs.lastDirectory); err != nil {
		return err
	}
	return checkKRLLogged(snap.KRL, installs.lastKRLPublish)
}

// rebuildLogFrom is rebuildLog over db with the checkpoint verifier v. It
// reads the leaves, their stored hashes, the latest checkpoint and the
// tables checkLogCovers compares with them from one snapshot
// (signerdb.ReadLogWithHashes), so a leaf the signer appends meanwhile
// cannot make a healthy log look inconsistent (doctor runs against a live
// signer). It is the read-only walk of doctor (CheckLog), which holds no
// backend and needs none: the latest checkpoint is verified under v alone
// (03-13b).
func rebuildLogFrom(ctx context.Context, db *signerdb.DB, v note.Verifier) (*tlog.Log, uint64, loggedInstalls, error) {
	return rebuildLogFromWith(ctx, db, v, rebuildOptions{})
}

// rebuildLogFromWith is rebuildLogFrom with opts (03-12e). With opts.drain
// the last step of each leaf's callback, after the leaf's own checks, its
// index applies and its kind decode, feeds every certificate the leaf
// records into installs.drain (drainFeed), so a leaf the rebuild refuses
// for its own reasons keeps that refusal. With opts.previous it refuses
// install_previous_not_extended when the checkpoint covers more entries
// than the log. Every bundle_install leaf passes the chain rule
// (loggedInstalls.chain) against the generations logged before it; a log
// whose latest checkpoint the size rule gives to an earlier log key is
// refused log_ends_at_seal, and the latest checkpoint is verified under v,
// the key in force, alone (03-13b). opts.previous is verified under the
// log key the size rule picks for its size (verifierAt).
func rebuildLogFromWith(ctx context.Context, db *signerdb.DB, v note.Verifier, opts rebuildOptions) (*tlog.Log, uint64, loggedInstalls, error) {
	var (
		last     uint64
		hashes   [][]byte
		installs loggedInstalls
		issued   issuedSummary
		revoked  = loggedRevocations{}
		gens     = loggedGenerations{}
	)
	if opts.drain {
		installs.drain = krl.NewDrainMax()
	}
	// ReadLogWithHashes yields idx = 0, 1, 2, ... without gaps.
	snap, err := db.ReadLogWithHashes(ctx, func(idx uint64, leaf, hash []byte) error {
		l, err := tlog.DecodeLeaf(leaf)
		if err != nil {
			return fmt.Errorf("%w: leaf %d does not decode", errLogMismatch, idx)
		}
		if l.Index != idx {
			return fmt.Errorf("%w: leaf %d records index %d", errLogMismatch, idx, l.Index)
		}
		if l.TimeMicros < last {
			return fmt.Errorf("%w: leaf %d is older than its predecessor", errLogMismatch, idx)
		}
		if !bytes.Equal(tlog.HashLeaf(leaf), hash) {
			return fmt.Errorf("%w: leaf %d does not match its stored hash", errLogMismatch, idx)
		}
		// The host index follows every leaf in order (03-09, T-02-116).
		if hostRelevant(l.Kind) {
			if err := installs.hosts.apply(l); err != nil {
				return err
			}
		}
		if probeRelevant(l.Kind) {
			if err := installs.probes.apply(l); err != nil {
				return err
			}
		}
		if machineRelevant(l.Kind) {
			if err := installs.machines.apply(l); err != nil {
				return err
			}
		}
		switch l.Kind {
		case tlog.KindBundleInstall:
			if err := installs.add(idx, l.Body, gens); err != nil {
				return err
			}
		case tlog.KindDirectoryInstall:
			if err := installs.addDirectory(idx, l.Body); err != nil {
				return err
			}
		case tlog.KindIssue:
			b, err := tlog.DecodeIssueBody(l.Body)
			if err != nil {
				return fmt.Errorf("%w: leaf %d: issue body does not decode", errLogMismatch, idx)
			}
			issued.count++
			issued.lastSerial = b.Serial
		case tlog.KindLoginIssue:
			// A login certificate shares the issuance table and the serial
			// sequence with the admin path, so it counts the same way.
			b, err := tlog.DecodeLoginIssueBody(l.Body)
			if err != nil {
				return fmt.Errorf("%w: leaf %d: login_issue body does not decode", errLogMismatch, idx)
			}
			issued.count++
			issued.lastSerial = b.Serial
		case tlog.KindHostIssue:
			// A host certificate (03-09) shares the issuance table and the
			// serial sequence too, so it counts the same way (T-02-116).
			b, err := tlog.DecodeHostIssueBody(l.Body)
			if err != nil {
				return fmt.Errorf("%w: leaf %d: host_issue body does not decode", errLogMismatch, idx)
			}
			issued.count++
			issued.lastSerial = b.Serial
		case tlog.KindMachineIssue:
			// A machine certificate (03-11) shares the issuance table and
			// the serial sequence too, so it counts the same way.
			b, err := tlog.DecodeMachineIssueBody(l.Body)
			if err != nil {
				return fmt.Errorf("%w: leaf %d: machine_issue body does not decode", errLogMismatch, idx)
			}
			issued.count++
			issued.lastSerial = b.Serial
		case tlog.KindProbeIssue:
			// A probe certificate (03-10) shares the issuance table and the
			// serial sequence too, so it counts the same way; a negative one
			// also wrote one revocation row, its own serial, which joins the
			// logged set through the one derivation (RevokedEntries).
			b, err := tlog.DecodeProbeIssueBody(l.Body)
			if err != nil {
				return fmt.Errorf("%w: leaf %d: probe_issue body does not decode", errLogMismatch, idx)
			}
			issued.count++
			issued.lastSerial = b.Serial
			entries, err := b.RevokedEntries()
			if err != nil {
				return fmt.Errorf("%w: leaf %d: probe_issue revoked entry: %w", errLogMismatch, idx, err)
			}
			if err := revoked.add(idx, entries); err != nil {
				return err
			}
		case tlog.KindRevoke:
			// A revocation issues nothing: it must not change issued.
			b, err := tlog.DecodeRevokeBody(l.Body)
			if err != nil {
				return fmt.Errorf("%w: leaf %d: revoke body does not decode", errLogMismatch, idx)
			}
			if err := revoked.add(idx, b.Entries); err != nil {
				return err
			}
		case tlog.KindRevocationRecovery:
			// A recovery (03-06b) writes one revocation row per listed
			// entry and issues nothing, like a revocation.
			b, err := tlog.DecodeRecoveryBody(l.Body)
			if err != nil {
				return fmt.Errorf("%w: leaf %d: revocation_recovery body does not decode", errLogMismatch, idx)
			}
			if err := revoked.add(idx, b.Entries); err != nil {
				return err
			}
		case tlog.KindKRLPublish:
			if _, err := tlog.DecodeKRLPublishBody(l.Body); err != nil {
				return fmt.Errorf("%w: leaf %d: krl_publish body does not decode", errLogMismatch, idx)
			}
			installs.lastKRLPublish = l.Body
		case tlog.KindHostForget:
			// A forget (03-08c) issues and revokes nothing, so it counts
			// nothing. DecodeLeaf above already decoded its body strictly
			// (tlog's checkBody), and refused the start with errLogMismatch
			// when it does not decode.
		case tlog.KindCAInit:
			// The ca-init keys are generation 1 of each role (03-12).
			if err := gens.addInit(idx, l.Body); err != nil {
				return err
			}
		case tlog.KindCAGeneration:
			if err := gens.addGeneration(idx, l.Body); err != nil {
				return err
			}
		}
		// The drain scan, last, over a leaf the walk has accepted
		// (03-12e).
		if installs.drain != nil {
			if err := drainFeed(installs.drain, idx, l); err != nil {
				return err
			}
		}
		last = l.TimeMicros
		hashes = append(hashes, hash)
		return nil
	})
	if err != nil {
		if errors.Is(err, errLogMismatch) {
			return nil, 0, loggedInstalls{}, err
		}
		return nil, 0, loggedInstalls{}, fmt.Errorf("%w: %w", errLogMismatch, err)
	}
	// The generation rows commit with their ca_init and ca_generation
	// entries; both the checkpoint and the no-checkpoint path below need
	// them to agree (03-12).
	if err := gens.check(snap.CAGenerations); err != nil {
		return nil, 0, loggedInstalls{}, err
	}
	tree, err := tlog.FromHashes(hashes)
	if err != nil {
		return nil, 0, loggedInstalls{}, fmt.Errorf("%w: %w", errLogMismatch, err)
	}
	if snap.Checkpoint == nil {
		if tree.Size() != 0 {
			return nil, 0, loggedInstalls{}, fmt.Errorf("%w: %d leaves but no checkpoint", errLogMismatch, tree.Size())
		}
		if err := checkLogCovers(snap, 0, issued); err != nil {
			return nil, 0, loggedInstalls{}, err
		}
		if err := revoked.check(snap.Revocations); err != nil {
			return nil, 0, loggedInstalls{}, err
		}
		if err := opts.checkPrevious(installs.logKeys, snap.CAGenerations, v, hashes); err != nil {
			return nil, 0, loggedInstalls{}, err
		}
		installs.revoked = revoked
		return tree, 0, installs, nil
	}
	root, err := tree.Root()
	if err != nil {
		return nil, 0, loggedInstalls{}, fmt.Errorf("%w: %w", errLogMismatch, err)
	}
	if err := installs.logKeys.checkLatest(tree.Size()); err != nil {
		return nil, 0, loggedInstalls{}, err
	}
	cp, err := tlog.OpenCheckpoint(snap.Checkpoint, v)
	if err != nil {
		return nil, 0, loggedInstalls{}, fmt.Errorf("%w: latest checkpoint: %w", errLogMismatch, err)
	}
	if cp.Size != snap.Size || cp.Size != tree.Size() || !bytes.Equal(cp.Root, root) {
		return nil, 0, loggedInstalls{}, fmt.Errorf("%w: checkpoint size %d does not match the %d stored leaves and their root", errLogMismatch, cp.Size, tree.Size())
	}
	if err := checkLogCovers(snap, tree.Size(), issued); err != nil {
		return nil, 0, loggedInstalls{}, err
	}
	if err := revoked.check(snap.Revocations); err != nil {
		return nil, 0, loggedInstalls{}, err
	}
	if err := opts.checkPrevious(installs.logKeys, snap.CAGenerations, v, hashes); err != nil {
		return nil, 0, loggedInstalls{}, err
	}
	installs.revoked = revoked
	return tree, last, installs, nil
}

// checkPrevious opens opts.previous, when there is one, under the size
// rule (openPrevious) and requires the log whose leaf hashes are hashes to
// extend it (checkPreviousExtended).
func (o rebuildOptions) checkPrevious(keys logKeysBySize, gens []signerdb.CAGeneration, v note.Verifier, hashes [][]byte) error {
	if o.previous == nil {
		return nil
	}
	cp, err := openPrevious(o.previous, v, func(n uint64) (note.Verifier, error) { return o.verifierAt(keys, gens, v, n) })
	if err != nil {
		return err
	}
	return checkPreviousExtended(&cp, hashes)
}

// checkPreviousExtended refuses install_previous_not_extended unless the
// log whose leaf hashes are hashes extends previous, the verified
// checkpoint of an export-log file kept off the box (03-12e): previous
// may cover no more entries than the log, and the first previous.Size
// leaves must reproduce its root, so neither a shrunk or restored log nor
// a fork of the same or a larger size passes. A nil previous passes.
func checkPreviousExtended(previous *tlog.Checkpoint, hashes [][]byte) error {
	if previous == nil {
		return nil
	}
	refuse := fmt.Errorf("%w: the log does not extend the checkpoint in --previous (it covers %d entries, this log has %d)",
		ErrInstallPreviousNotExtended, previous.Size, len(hashes))
	if previous.Size > uint64(len(hashes)) {
		return refuse
	}
	prefix, err := tlog.FromHashes(hashes[:previous.Size])
	if err != nil {
		return fmt.Errorf("%w: %w", errLogMismatch, err)
	}
	root, err := prefix.Root()
	if err != nil {
		return fmt.Errorf("%w: %w", errLogMismatch, err)
	}
	if !bytes.Equal(root, previous.Root) {
		return refuse
	}
	return nil
}

// errGenerationsNotLogged is the generations_not_logged start-up refusal
// (03-12): the stored CA key generation rows are not exactly the ca_init
// keys plus the logged ca_generation entries.
var errGenerationsNotLogged = fmt.Errorf("%w: generations_not_logged", errLogMismatch)

// loggedGenerations is what the ca_init and ca_generation leaves of a log
// record (03-12): every CA key generation by role and number, generation 1
// being the ca_init key of the role.
type loggedGenerations map[string][]tlog.CAGenerationBody

// addInit records generation 1 of every key the ca_init leaf idx names.
// A second ca_init leaf, or a role named twice, is errLogMismatch.
func (lg loggedGenerations) addInit(idx uint64, body []byte) error {
	b, err := tlog.DecodeCAInitBody(body)
	if err != nil {
		return fmt.Errorf("%w: leaf %d: ca_init body does not decode", errLogMismatch, idx)
	}
	if len(lg) != 0 {
		return fmt.Errorf("%w: leaf %d is a second ca_init entry", errLogMismatch, idx)
	}
	for _, k := range b.Keys {
		if _, dup := lg[k.Role]; dup {
			return fmt.Errorf("%w: leaf %d: the ca_init entry names role %s twice", errLogMismatch, idx, k.Role)
		}
		lg[k.Role] = []tlog.CAGenerationBody{{Role: k.Role, Generation: 1, PublicKey: k.PublicKey, Alg: k.Alg, Custody: k.Custody}}
	}
	return nil
}

// addGeneration records the ca_generation leaf idx: its role must be known
// from the ca_init leaf, its generation the role's last plus 1, and its
// key equal to no earlier generation of any role.
func (lg loggedGenerations) addGeneration(idx uint64, body []byte) error {
	b, err := tlog.DecodeCAGenerationBody(body)
	if err != nil {
		return fmt.Errorf("%w: leaf %d: ca_generation body does not decode", errLogMismatch, idx)
	}
	prev, ok := lg[b.Role]
	if !ok {
		return fmt.Errorf("%w: leaf %d: ca_generation for role %q, which no ca_init entry names", errLogMismatch, idx, b.Role)
	}
	if last := prev[len(prev)-1].Generation; b.Generation != last+1 {
		return fmt.Errorf("%w: leaf %d: ca_generation %d of %s follows generation %d", errLogMismatch, idx, b.Generation, b.Role, last)
	}
	for _, gs := range lg {
		for _, g := range gs {
			if bytes.Equal(g.PublicKey, b.PublicKey) {
				return fmt.Errorf("%w: leaf %d: the key of ca_generation %d of %s is generation %d of %s", errLogMismatch, idx, b.Generation, b.Role, g.Generation, g.Role)
			}
		}
	}
	lg[b.Role] = append(prev, *b)
	return nil
}

// check requires rows, the stored generation rows, to be exactly the
// recorded generations on role, generation, public key, algorithm and
// custody (the location and the creation time are not logged), in both
// directions.
func (lg loggedGenerations) check(rows []signerdb.CAGeneration) error {
	stored := map[string]signerdb.CAGeneration{}
	for _, r := range rows {
		stored[fmt.Sprintf("%s/%d", r.Role, r.Generation)] = r
	}
	n := 0
	for _, role := range signerdb.CARoles {
		for _, g := range lg[role] {
			n++
			r, ok := stored[fmt.Sprintf("%s/%d", g.Role, g.Generation)]
			if !ok {
				return fmt.Errorf("%w: the log records generation %d of %s, the state database has no such row", errGenerationsNotLogged, g.Generation, g.Role)
			}
			if !bytes.Equal(r.PublicKey, g.PublicKey) || r.Alg != g.Alg || r.Custody != g.Custody {
				return fmt.Errorf("%w: the generation %d row of %s differs from its log entry (key, algorithm or custody)", errGenerationsNotLogged, g.Generation, g.Role)
			}
		}
	}
	for role := range lg {
		if !slices.Contains(signerdb.CARoles, role) {
			return fmt.Errorf("%w: the log records generations of unknown role %q", errGenerationsNotLogged, role)
		}
	}
	if n != len(rows) {
		for _, r := range rows {
			if !slices.ContainsFunc(lg[r.Role], func(g tlog.CAGenerationBody) bool { return g.Generation == r.Generation }) {
				return fmt.Errorf("%w: the state database holds generation %d of %s, which no log entry records", errGenerationsNotLogged, r.Generation, r.Role)
			}
		}
		return fmt.Errorf("%w: the state database holds %d generation rows, the log records %d", errGenerationsNotLogged, len(rows), n)
	}
	return nil
}

// errRevocationsNotLogged is the revocations_not_logged start-up refusal.
var errRevocationsNotLogged = fmt.Errorf("%w: revocations_not_logged", errLogMismatch)

// loggedRevocations counts the entries of the revoke leaves of a log by
// revocationKey: what the revocation row written with each entry holds.
type loggedRevocations map[string]int

// revocationKey ties a revocation row to the entry of the revoke leaf it
// was written with: the leaf index, kind, CA key, serial, key ID, key and
// valid_before in microseconds (validBeforeMicros).
func revocationKey(leaf uint64, kind string, caKey []byte, serial uint64, keyID string, key []byte, validBeforeMicros uint64) string {
	return fmt.Sprintf("%d|%s|%x|%d|%q|%x|%d", leaf, kind, caKey, serial, keyID, key, validBeforeMicros)
}

// revocationKinds maps a revoked entry kind to the revocation row kind.
var revocationKinds = map[uint8]string{
	tlog.RevokedSerial: signerdb.RevocationSerial,
	tlog.RevokedKeyID:  signerdb.RevocationKeyID,
	tlog.RevokedKey:    signerdb.RevocationKey,
}

// add records the entries of the revoke leaf idx.
func (lr loggedRevocations) add(idx uint64, entries []tlog.RevokedEntry) error {
	for _, e := range entries {
		kind, ok := revocationKinds[e.Kind]
		if !ok {
			return fmt.Errorf("%w: leaf %d: revoked entry kind %d", errLogMismatch, idx, e.Kind)
		}
		lr[revocationKey(idx, kind, e.CAKey, e.Serial, e.KeyID, e.Key, validBeforeMicros(e.ValidBeforeSeconds))]++
	}
	return nil
}

// check requires the revocation rows (read from the same snapshot as the
// leaves) to be exactly the logged entries, one row per entry. The
// revocation table is not anchored in the signed checkpoint, but every KRL
// is rebuilt from it (publishKRLLocked): a row deleted outside the signer
// would be left out of the next KRL the ops key signs, which un-revokes
// that certificate on every host that installs it, and a row written
// outside the signer would be published with no revoke leaf recording it.
// Both are refused (revocations_not_logged), at start, by doctor and,
// against the entries the signer appended itself, at every publish
// (publishKRLLocked). Like checkLogCovers, it cannot catch the table
// rolled back together with the log to an earlier signed prefix. It
// does not modify lr.
func (lr loggedRevocations) check(rows []signerdb.Revocation) error {
	n := 0
	for _, c := range lr {
		n += c
	}
	left := maps.Clone(lr)
	if n != len(rows) {
		return fmt.Errorf("%w: the log records %d revoked entries, the state database %d revocation rows (rows deleted or written outside the signer?)",
			errRevocationsNotLogged, n, len(rows))
	}
	for _, r := range rows {
		k := revocationKey(r.LeafIndex, r.Kind, r.CAKey, r.Serial, r.KeyID, r.Key, r.ValidBeforeMicros)
		if left[k] == 0 {
			return fmt.Errorf("%w: revocation row %d is not an entry of revoke leaf %d", errRevocationsNotLogged, r.ID, r.LeafIndex)
		}
		left[k]--
	}
	return nil
}

// issuedSummary is what the issue and login_issue leaves of a log record
// about issuance, in log order: both kinds write an issuance row and raise
// the one serial high-water mark.
type issuedSummary struct {
	count      uint64 // issue and login_issue leaves
	lastSerial uint64 // serial of the last one, 0 when there is none
}

// checkLogCovers compares a log of size entries whose issue and
// login_issue leaves sum up to issued with the tables that commit in the same transactions as its
// leaves (snap, read from the same snapshot): ca-init writes the CA keys
// with the first leaf, and every issuance writes its issuance row and the
// serial high-water mark with its issue or login_issue leaf, and nothing
// deletes them. So the log is empty exactly when no CA keys are recorded,
// it has one issue or login_issue leaf per issuance row, and the last one
// carries the high-water mark. This catches the log tables alone rolled back to an earlier
// signed prefix, or wiped. It cannot catch the whole database restored
// from an older copy, those tables rolled back with the log, or trailing
// entries without issuance cut off: refusals, clock_regression, and
// bundle_install and directory_install entries together with their
// trust_bundle and directory rows, which brings back the older policy and
// directory. Only an earlier checkpoint kept outside the database
// (keyroster audit verify --previous) shows those (C-WR-01, Phase 4).
func checkLogCovers(snap *signerdb.LogSnapshot, size uint64, issued issuedSummary) error {
	switch {
	case snap.CAKeys != nil && size == 0:
		return fmt.Errorf("%w: CA keys are recorded, but the log is empty (wiped?)", errLogMismatch)
	case snap.CAKeys == nil && size != 0:
		return fmt.Errorf("%w: the log has %d entries, but no CA keys are recorded", errLogMismatch, size)
	case issued.count != snap.Issuances || issued.lastSerial != snap.LastSerial:
		return fmt.Errorf("%w: the log records %d issued certificates (issue and login_issue leaves) up to serial %d, the state database %d issuance rows and serial high-water mark %d (log or tables rolled back or modified?)",
			errLogMismatch, issued.count, issued.lastSerial, snap.Issuances, snap.LastSerial)
	}
	return nil
}

// appendLocked appends leaf (its Index is assigned here, and its time is
// raised to the previous leaf's if the clock went back) to the pending
// state of the open transaction tx: it writes the leaf and a checkpoint for
// the new size, signed with the log key, inside tx. The caller holds s.mu
// and runs tx through logTx, which publishes the pending state only after
// COMMIT.
func (s *Signer) appendLocked(_ context.Context, tx *sql.Tx, leaf tlog.Leaf) (uint64, error) {
	return s.appendSignedLocked(tx, leaf, s.origin, func(cp tlog.Checkpoint) ([]byte, error) { return tlog.SignCheckpoint(cp, s.cpSigner) })
}

// appendHandoverLocked appends leaf, the log_key_handover entry of the
// install of a log-key change, to the open transaction tx (03-13b): the one
// append whose checkpoint another key than s.logKey signs. next, the new
// log key opened in this run, signs it under the origin of want, the log key
// the installed bundle names, and the signed checkpoint must verify under
// want with the new size and root before it is written; otherwise, as when
// next does not sign, the append fails rotated_key_unavailable and the
// transaction rolls back. s keeps its own key and verifier.
func (s *Signer) appendHandoverLocked(tx *sql.Tx, leaf tlog.Leaf, next keystore.CAKey, want ssh.PublicKey) error {
	origin := tlog.Origin(want)
	fp := ssh.FingerprintSHA256(want)
	ns, err := tlog.NewNoteSigner(origin, next)
	if err != nil {
		return fmt.Errorf("%w: the new log key %s: %w", ErrRotatedKeyUnavailable, fp, err)
	}
	v, err := tlog.NewNoteVerifier(origin, want)
	if err != nil {
		return fmt.Errorf("signer: log key: %w", err)
	}
	_, err = s.appendSignedLocked(tx, leaf, origin, func(cp tlog.Checkpoint) ([]byte, error) {
		signed, err := tlog.SignCheckpoint(cp, ns)
		if err != nil {
			return nil, fmt.Errorf("%w: the new log key %s does not sign the handover's checkpoint of size %d: %w", ErrRotatedKeyUnavailable, fp, cp.Size, err)
		}
		got, err := tlog.OpenCheckpoint(signed, v)
		if err != nil || got.Size != cp.Size || !bytes.Equal(got.Root, cp.Root) {
			return nil, fmt.Errorf("%w: the handover's checkpoint of size %d does not verify under the bundle's log key %s", ErrRotatedKeyUnavailable, cp.Size, fp)
		}
		return signed, nil
	})
	return err
}

// appendSignedLocked is appendLocked with the checkpoint of the new size
// under origin signed by sign.
func (s *Signer) appendSignedLocked(tx *sql.Tx, leaf tlog.Leaf, origin string, sign func(tlog.Checkpoint) ([]byte, error)) (uint64, error) {
	if s.broken != nil {
		return 0, s.broken
	}
	if s.pending == nil {
		s.pending, s.pendingMicros = s.tree.Clone(), s.lastMicros
	}
	leaf.Index = s.pending.Size()
	leaf.TimeMicros = max(leaf.TimeMicros, s.pendingMicros)
	enc, err := tlog.MarshalLeaf(leaf)
	if err != nil {
		return 0, err
	}
	hash := tlog.HashLeaf(enc)
	if err := s.pending.Append(hash); err != nil {
		return 0, err
	}
	root, err := s.pending.Root()
	if err != nil {
		return 0, err
	}
	signed, err := sign(tlog.Checkpoint{Origin: origin, Size: s.pending.Size(), Root: root})
	if err != nil {
		return 0, err
	}
	if err := s.db.AppendLeaf(tx, leaf.Index, enc, hash); err != nil {
		return 0, err
	}
	if err := s.db.PutCheckpoint(tx, s.pending.Size(), signed); err != nil {
		return 0, err
	}
	entries, revokes, err := revokedEntriesOf(leaf)
	if err != nil {
		return 0, err
	}
	if hostRelevant(leaf.Kind) {
		if s.pendingHosts == nil {
			c := s.loaded.hosts.clone()
			s.pendingHosts = &c
		}
		if err := s.pendingHosts.apply(leaf); err != nil {
			return 0, err
		}
	}
	if probeRelevant(leaf.Kind) {
		if s.pendingProbes == nil {
			c := s.loaded.probes.clone()
			s.pendingProbes = &c
		}
		if err := s.pendingProbes.apply(leaf); err != nil {
			return 0, err
		}
	}
	if machineRelevant(leaf.Kind) {
		if s.pendingMachines == nil {
			c := s.loaded.machines.clone()
			s.pendingMachines = &c
		}
		if err := s.pendingMachines.apply(leaf); err != nil {
			return 0, err
		}
	}
	if revokes {
		if s.pendingRevoked == nil {
			s.pendingRevoked = maps.Clone(s.loaded.revoked)
			if s.pendingRevoked == nil {
				s.pendingRevoked = loggedRevocations{}
			}
		}
		if err := s.pendingRevoked.add(leaf.Index, entries); err != nil {
			return 0, err
		}
	}
	s.pendingMicros = leaf.TimeMicros
	return leaf.Index, nil
}

// revokedEntriesOf returns the revoked entries of a revoke,
// revocation_recovery or probe_issue leaf (a negative probe's own serial,
// none for a positive one, 03-10), and ok false for a leaf of any other
// kind.
func revokedEntriesOf(leaf tlog.Leaf) ([]tlog.RevokedEntry, bool, error) {
	switch leaf.Kind {
	case tlog.KindProbeIssue:
		b, err := tlog.DecodeProbeIssueBody(leaf.Body)
		if err != nil {
			return nil, false, err
		}
		entries, err := b.RevokedEntries()
		if err != nil {
			return nil, false, err
		}
		return entries, true, nil
	case tlog.KindRevoke:
		b, err := tlog.DecodeRevokeBody(leaf.Body)
		if err != nil {
			return nil, false, err
		}
		return b.Entries, true, nil
	case tlog.KindRevocationRecovery:
		b, err := tlog.DecodeRecoveryBody(leaf.Body)
		if err != nil {
			return nil, false, err
		}
		return b.Entries, true, nil
	}
	return nil, false, nil
}

// logTx runs fn in one transaction (the caller holds s.mu). Leaves that fn
// appends through appendLocked join the in-memory log only after COMMIT
// succeeded; on any error they are discarded, and the state is reloaded
// from the database in case a failed commit reached the disk anyway.
func (s *Signer) logTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if s.broken != nil {
		return s.broken
	}
	s.pending, s.pendingRevoked, s.pendingHosts, s.pendingProbes, s.pendingMachines = nil, nil, nil, nil, nil
	err := s.db.WithTx(ctx, fn)
	next, nextMicros, nextRevoked, nextHosts, nextProbes, nextMachines := s.pending, s.pendingMicros, s.pendingRevoked, s.pendingHosts, s.pendingProbes, s.pendingMachines
	s.pending, s.pendingRevoked, s.pendingHosts, s.pendingProbes, s.pendingMachines = nil, nil, nil, nil, nil
	if err == nil {
		if next != nil {
			s.tree, s.lastMicros = next, nextMicros
		}
		if nextRevoked != nil {
			s.loaded.revoked = nextRevoked
		}
		if nextHosts != nil {
			s.loaded.hosts = *nextHosts
		}
		if nextProbes != nil {
			s.loaded.probes = *nextProbes
		}
		if nextMachines != nil {
			s.loaded.machines = *nextMachines
		}
		return nil
	}
	if next != nil {
		rerr := s.loadLog(context.WithoutCancel(ctx))
		if rerr == nil {
			// A COMMIT that reached the disk may have published a KRL:
			// serve the state the reloaded log records, not the one
			// cached before the transaction.
			rerr = s.loadKRL(context.WithoutCancel(ctx))
		}
		if rerr != nil {
			s.broken = fmt.Errorf("signer: audit log state unknown after a failed transaction: %w", rerr)
			s.log.Error("audit log unavailable", "error", rerr.Error())
		}
	}
	if errors.Is(err, errRevocationsNotLogged) && s.broken == nil {
		// publishKRLLocked found the revocation table changed while the
		// signer runs. The rows are not anchored in the log, so no reload
		// can tell which side is right: stop, as at start.
		s.broken = fmt.Errorf("signer: revocation table changed outside the signer: %w", err)
		s.log.Error("audit log unavailable", "error", err.Error())
	}
	return err
}
