// Package signer is the core of keyroster-signer: it accepts framed requests
// on a Unix socket from allowlisted peers only, decides whether to issue, and
// issues every certificate through cert.Build with a serial from the state
// database. "The server proposes, the signer disposes."
//
// The signer runs under a root-signed trust bundle (KEY-07): ca-init
// chooses its five keys, install-bundle verifies the bundle and policy
// against pinned roots, and serve takes every key and the issuance policy
// from the installed bundle. Every admin issue request must carry
// admin-sshsig/v1 evidence from the policy's admins (D-13). A passkey
// login request must carry one webauthn-assertion/v1 item that the signer
// verifies itself against a credential the admin-signed directory binds,
// and the signer computes its principals and TTL cap from that directory
// (KEY-02, D-08); directory versions are installed online.
//
// Every issued certificate is appended to the Merkle audit log, with a new
// signed checkpoint, in the same transaction as the issuance row and the
// serial high-water mark; the certificate leaves the process only after
// that transaction committed (VIS-01).
//
// The package must stay network-less: depguard rule signer-no-network denies
// net/http, net/rpc, crypto/tls, os/exec, net/smtp and the template packages.
package signer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/keyroster/internal/cert"
	"github.com/Labontese/keyroster/internal/keystore"
	"github.com/Labontese/keyroster/internal/krl"
	"github.com/Labontese/keyroster/internal/serial"
	"github.com/Labontese/keyroster/internal/signerdb"
	"github.com/Labontese/keyroster/internal/trust"
	"github.com/Labontese/keyroster/internal/wire"
)

// Config configures a Signer. The CA keys, the log key and the issuance
// policy are not configuration: they come from the root-signed trust
// bundle that install-bundle stored in DB, and the keys from Backend.
type Config struct {
	Backend   keystore.Backend
	DB        *signerdb.DB
	Clock     serial.Clock // defaults to time.Now
	AllowUIDs []uint32
	AllowGIDs []uint32
	Logger    *slog.Logger // defaults to slog.Default()
	// RefusalLogPerMinute and RefusalLogBurst rate-limit individual
	// refusal leaves (D-14); 0 means the default (10 and 10). Refusals
	// above the rate are counted in refusal_summary leaves.
	RefusalLogPerMinute int
	RefusalLogBurst     int
	// StatusDB is a read-only handle (signerdb.OpenReadOnly) on the same
	// database as DB, through which Status checks the latest bundle
	// version without the signer's lock (03-08i). Under WAL it does not
	// wait for a transaction on DB. It must not be DB itself. Nil means
	// every Status refuses state_unavailable.
	StatusDB *signerdb.DB
	// Recovery selects the recovery configuration (03-12e): New runs every
	// stored-trust and log check and opens the ops and log keys, but opens
	// no CA private key and skips the draining-key refusal, so a database
	// restored from before a switch stays recoverable after the old key is
	// gone. Its issuance paths refuse ca_not_configured and Serve refuses
	// recovery_configuration. Only recover-revocations sets it. The zero
	// value is the serving configuration on purpose: a caller that forgets
	// the field gets the strict behaviour.
	Recovery bool
}

// Signer issues certificates.
type Signer struct {
	backend   keystore.Backend
	recovery  bool                           // the recovery configuration (03-12e): no CA key, no Serve
	ca        map[wire.CARole]keystore.CAKey // one key per CA role, from the bundle
	profiles  map[wire.CARole]cert.Profile   // one profile per CA role, from the policy
	policy    *trust.Policy
	logKey    keystore.CAKey
	opsKey    keystore.CAKey // the KRL authority: signs every KRL manifest (krl.Namespace)
	db        *signerdb.DB
	clock     serial.Clock
	allowUIDs []uint32
	allowGIDs []uint32
	log       *slog.Logger

	// bundleVersion is the version of the installed bundle that ca,
	// profiles and policy were loaded from. Issuance refuses once the
	// database holds another version (trust_changed).
	bundleVersion uint64
	// installationID is the installed bundle's installation ID (D-04),
	// "" when it has none; no KRL is published then.
	installationID string
	// bundle is the installed trust bundle the signer loaded at start. A
	// revocation recovery verifies imported KRLs against its ops key
	// (krl.VerifyManifest, 03-06b).
	bundle *trust.Bundle
	// roleCAKeys are the wire encodings of every CA key of each role in
	// the installed bundle, in any state, sorted (krl.RoleCAKeys): a
	// key-ID revocation is recorded under each of them.
	roleCAKeys map[wire.CARole][][]byte
	// installationKeys are the wire encodings of every key the installed
	// bundle names (krl.InstallationKeys), which a machine or probe key
	// must not equal (a key revocation reads krl.UnrevocableKeys instead,
	// 03-13).
	installationKeys map[string]bool
	// newKRLTicker makes the ticker of krlLoop; tests replace it. nil
	// means a time.Ticker of krlCheckInterval.
	newKRLTicker func() (<-chan time.Time, func())
	// krl is the published KRL in force, nil when none is. It is written
	// under mu (loadKRL, Revoke after COMMIT) but read without it: GetKRL
	// serves unauthenticated GET /api/v1/krl and must not wait for an
	// issuance or revocation in flight. A stored state is never modified.
	krl atomic.Pointer[signerdb.KRLState]
	// status is the Status snapshot (03-08i). It is written under mu
	// (publishStatusLocked) and read without it, so Status never waits for
	// a signature in flight. A stored snapshot is never modified.
	status atomic.Pointer[statusSnapshot]
	// statusDB is Config.StatusDB, the read-only handle Status reads the
	// latest bundle version through (03-08i).
	statusDB *signerdb.DB

	// caKeys are the keys of the bundle in force, one row per role, never
	// the ca_keys rows: the stored generation of each CA role's active
	// entry (activeGeneration) and of the ops and log keys (keyInForce).
	// Each is opened in the backend at start by generation (03-12,
	// 03-13b); a recovery start opens only ops and log. Fixed for the
	// life of the process; Status reports them. Only New sets it, which
	// TestStatusWriters checks (03-08i).
	caKeys []signerdb.CAKey
	// bundleRow is the trust_bundle row this process loaded and
	// checkBundleLogged checked against the log at start (loadTrust's
	// stored row, 03-08i). Only New sets it, and it is never modified:
	// Status reports its bytes.
	bundleRow *signerdb.StoredBundle

	// mu serializes every state change: serial allocation, issuance and
	// log appends, each through its commit.
	mu sync.Mutex
	logState
	directoryState
	limiter *refusalLimiter // guarded by mu
	// installLimiter is the refusal-log bucket of refused directory
	// installs, so a flood of other refusals cannot drain it (D-14); what
	// it does not log is counted in limiter. Guarded by mu.
	installLimiter *refusalLimiter
	// hostLimiter is the refusal-log bucket of refused host certificate
	// requests (03-09): host agents are many, so their refusals never drain
	// the shared bucket, and a flood of other refusals never drains theirs.
	// What it does not log is counted in limiter. Guarded by mu.
	hostLimiter *refusalLimiter
	// machineLimiter is the refusal-log bucket of refused machine
	// certificate requests and of 0x0C frames that do not parse (03-11,
	// T-03-398): the route that relays them is anonymous, so a flood of
	// them never drains the shared bucket, and a flood of other refusals
	// never drains theirs. What it does not log is counted in limiter.
	// Guarded by mu.
	machineLimiter *refusalLimiter
	// overloaded counts connections the accept loop refused over the
	// global cap or over their account's share (F16 (03-08h)); the loop
	// never takes mu, and flushSummaries moves the count into the limiter.
	overloaded atomic.Uint64
	// conns is the accept loop's slot accounting (F16 (03-08h)), with its
	// own lock.
	conns *connSlots
	// refusalPerMinute and refusalBurst are the rate and burst of limiter
	// and installLimiter, set once in New and only read afterwards. Serve
	// builds its acceptLimiter from them: that limiter is never under mu,
	// and what it does not log is still counted in overloaded.
	refusalPerMinute, refusalBurst int
	// clockEpisode is set while the clock is behind the serial high-water
	// mark and that episode's clock_regression leaf is logged; the next
	// successful issuance clears it. Guarded by mu.
	clockEpisode bool
}

// New loads the installed trust bundle and its policy, opens every bundle
// key (user, host and machine CA, ops and log key) in the backend, and
// rebuilds the audit log from the state database. It refuses to start
// without an installed bundle, when any bundle key is missing from the
// backend, when the stored leaves do not reproduce the latest signed
// checkpoint, when the installed bundle record is not the one the last
// bundle_install entry of that log records, when its policy names a
// root of any bundle the log records as an admin, when the latest
// stored directory is not the one the last directory_install entry
// records, and when the stored KRL state is not the one the last
// krl_publish entry records (krl_state_not_logged), and when the
// revocation rows are not exactly the entries of the revoke leaves
// (revocations_not_logged). The trust state is
// loaded only here: once another bundle is installed, the signer refuses
// trust_changed for its status and for every request that issues, logs
// in, installs a directory, revokes, forgets, publishes a KRL or recovers,
// until it is restarted and loads it (03-08i).
func New(cfg Config) (*Signer, error) {
	if cfg.Backend == nil || cfg.DB == nil {
		return nil, errors.New("signer: a keystore backend and a state database are required")
	}
	if cfg.StatusDB != nil && cfg.StatusDB == cfg.DB {
		return nil, errors.New("signer: the status handle must be a separate read-only handle (signerdb.OpenReadOnly), not the state database handle")
	}
	if len(cfg.AllowUIDs) == 0 && len(cfg.AllowGIDs) == 0 {
		return nil, errors.New("signer: the peer allowlist is empty, so every client would be refused")
	}
	if cfg.RefusalLogPerMinute < 0 || cfg.RefusalLogBurst < 0 {
		return nil, errors.New("signer: negative refusal log rate")
	}
	perMinute, burst := cfg.RefusalLogPerMinute, cfg.RefusalLogBurst
	if perMinute == 0 {
		perMinute = DefaultRefusalLogPerMinute
	}
	if burst == 0 {
		burst = DefaultRefusalLogBurst
	}
	ts, err := loadTrust(context.Background(), cfg.DB, cfg.Backend, cfg.Recovery)
	if err != nil {
		return nil, err
	}
	s := &Signer{
		backend:   cfg.Backend,
		recovery:  cfg.Recovery,
		ca:        ts.ca,
		profiles:  ts.profiles,
		policy:    ts.policy,
		logKey:    ts.logKey,
		opsKey:    ts.opsKey,
		caKeys:    ts.caKeys,
		bundleRow: ts.stored,
		db:        cfg.DB,
		statusDB:  cfg.StatusDB,
		clock:     cfg.Clock,
		allowUIDs: slices.Clone(cfg.AllowUIDs),
		allowGIDs: slices.Clone(cfg.AllowGIDs),
		log:       cfg.Logger,

		bundleVersion:  ts.bundle.Version,
		installationID: ts.bundle.InstallationID,
		bundle:         ts.bundle,
		roleCAKeys:     map[wire.CARole][][]byte{},
	}
	for _, role := range []wire.CARole{wire.CARoleUser, wire.CARoleHost, wire.CARoleMachine} {
		keys, err := krl.RoleCAKeys(ts.bundle, role.String())
		if err != nil {
			return nil, fmt.Errorf("signer: installed trust bundle: %w", err)
		}
		s.roleCAKeys[role] = keys
	}
	if s.installationKeys, err = krl.InstallationKeys(ts.bundle); err != nil {
		return nil, fmt.Errorf("signer: installed trust bundle: %w", err)
	}
	if s.clock == nil {
		s.clock = time.Now
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	s.limiter = newRefusalLimiter(perMinute, burst, s.clock())
	s.installLimiter = newRefusalLimiter(perMinute, burst, s.clock())
	s.hostLimiter = newRefusalLimiter(perMinute, burst, s.clock())
	s.machineLimiter = newRefusalLimiter(perMinute, burst, s.clock())
	s.refusalPerMinute, s.refusalBurst = perMinute, burst
	s.conns = newConnSlots()
	if err := s.initLog(context.Background()); err != nil {
		return nil, err
	}
	// The trust state above came from the trust_bundle table; take it only
	// if the verified log's last bundle_install entry records exactly it.
	if err := checkBundleLogged(ts.stored, s.loaded.last); err != nil {
		return nil, err
	}
	// checkStoredTrust above saw only the installed bundle's roots.
	if err := s.loaded.checkAdmins(ts.policy); err != nil {
		return nil, err
	}
	// The installed directory comes last, after the trust and log checks.
	// A directory that is not authorized under the policy in force does not
	// stop the signer (the admin path needs none); logins are refused.
	if err := s.loadDirectory(context.Background()); err != nil {
		return nil, err
	}
	// The published KRL must be the one the log's last krl_publish entry
	// records (krl_state_not_logged).
	if err := s.loadKRL(context.Background()); err != nil {
		return nil, err
	}
	return s, nil
}

// pinnedKey fetches the key for role by fingerprint and checks, as defence
// in depth, the fingerprint and the key type the backend promised.
func pinnedKey(b keystore.Backend, role keystore.Role, fp string) (keystore.CAKey, error) {
	if fp == "" {
		return nil, fmt.Errorf("no fingerprint for role %s", role)
	}
	key, err := b.Key(role, fp)
	if err != nil {
		return nil, err
	}
	if got := ssh.FingerprintSHA256(key.PublicKey()); got != fp {
		return nil, fmt.Errorf("backend returned key %s, want %s", got, fp)
	}
	if err := cert.CheckCAKey(key.PublicKey()); err != nil {
		return nil, err
	}
	return key, nil
}

// CAPublicKey returns the public key of the CA for role, or nil.
func (s *Signer) CAPublicKey(role wire.CARole) ssh.PublicKey {
	if k, ok := s.ca[role]; ok {
		return k.PublicKey()
	}
	return nil
}

// LogPublicKey returns the audit-log checkpoint key.
func (s *Signer) LogPublicKey() ssh.PublicKey { return s.logKey.PublicKey() }

// PolicyVersion returns the version of the installed policy.
func (s *Signer) PolicyVersion() uint64 { return s.policy.Version }

// allowed reports whether the peer's uid, or its primary or any
// supplementary gid, is on the allowlist. Default deny.
func (s *Signer) allowed(p Peer) bool {
	if slices.Contains(s.allowUIDs, p.UID) {
		return true
	}
	if slices.Contains(s.allowGIDs, p.GID) {
		return true
	}
	for _, g := range p.Groups {
		if slices.Contains(s.allowGIDs, g) {
			return true
		}
	}
	return false
}
