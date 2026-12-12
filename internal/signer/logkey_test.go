//go:build linux

package signer

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/keyroster/internal/audit"
	"github.com/Labontese/keyroster/internal/keystore"
	"github.com/Labontese/keyroster/internal/krl"
	"github.com/Labontese/keyroster/internal/signerdb"
	"github.com/Labontese/keyroster/internal/tlog"
	"github.com/Labontese/keyroster/internal/trust"
)

// keyOpen is one key a routeBackend was asked to open (03-13b): by Key,
// the route of a ca-init key, or by KeyAt with a generation and location.
type keyOpen struct {
	role       keystore.Role
	keyAt      bool
	generation uint32
	location   string
}

// routeBackend is a genBackend that records how each key is opened,
// refuses the fingerprints in refuse with the error given there, and
// reports the custody given in custody for those fingerprints, on both
// routes (03-13b).
type routeBackend struct {
	*genBackend
	rmu     sync.Mutex
	opened  []keyOpen
	refuse  map[string]error
	custody map[string]keystore.Custody
}

func newRouteBackend(gb *genBackend) *routeBackend {
	return &routeBackend{genBackend: gb, refuse: map[string]error{}, custody: map[string]keystore.Custody{}}
}

func (b *routeBackend) note(o keyOpen, fp string) error {
	b.rmu.Lock()
	defer b.rmu.Unlock()
	b.opened = append(b.opened, o)
	return b.refuse[fp]
}

// as returns k, reporting the custody set for fp if there is one.
func (b *routeBackend) as(k keystore.CAKey, err error, fp string) (keystore.CAKey, error) {
	b.rmu.Lock()
	defer b.rmu.Unlock()
	if c, ok := b.custody[fp]; ok && err == nil {
		return keyringKey{k, c}, nil
	}
	return k, err
}

func (b *routeBackend) Key(role keystore.Role, fp string) (keystore.CAKey, error) {
	if err := b.note(keyOpen{role: role}, fp); err != nil {
		return nil, err
	}
	k, err := b.genBackend.Key(role, fp)
	return b.as(k, err, fp)
}

func (b *routeBackend) KeyAt(role keystore.Role, generation uint32, fp, location string) (keystore.CAKey, error) {
	if err := b.note(keyOpen{role: role, keyAt: true, generation: generation, location: location}, fp); err != nil {
		return nil, err
	}
	k, err := b.genBackend.KeyAt(role, generation, fp, location)
	return b.as(k, err, fp)
}

// opens returns the recorded opens of role; reset forgets every one.
func (b *routeBackend) opens(role keystore.Role) []keyOpen {
	b.rmu.Lock()
	defer b.rmu.Unlock()
	var out []keyOpen
	for _, o := range b.opened {
		if o.role == role {
			out = append(out, o)
		}
	}
	return out
}

func (b *routeBackend) reset() {
	b.rmu.Lock()
	defer b.rmu.Unlock()
	b.opened = nil
}

// logGeneration records the next generation of role (ops or log) as a
// stored row and a ca_generation leaf signed by the generation-1 log key,
// as prepare does for a CA role, whatever prepare's role gate says
// (03-13b): a fresh Ed25519 key with the custody of generation 1, which
// e's backend holds when held is true.
func logGeneration(t *testing.T, e *genEnv, role keystore.Role, held bool) signerdb.CAGeneration {
	t.Helper()
	ctx := context.Background()
	s := newEd25519(t)
	if held {
		e.be.mu.Lock()
		e.be.keys[ssh.FingerprintSHA256(s.PublicKey())] = s
		e.be.mu.Unlock()
	}
	var latest uint32
	for _, g := range e.gens(t) {
		if g.Role == string(role) {
			latest = max(latest, g.Generation)
		}
	}
	now := time.Now()
	g := signerdb.CAGeneration{Role: string(role), Generation: latest + 1, PublicKey: s.PublicKey().Marshal(), Alg: s.PublicKey().Type(),
		Custody: string(keystore.CustodySoftware), CreatedAtMicros: now.UnixMicro()}
	body, err := (&tlog.CAGenerationBody{Role: g.Role, Generation: g.Generation, PublicKey: g.PublicKey, Alg: g.Alg, Custody: g.Custody}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	lw, err := newLogWriter(ctx, e.db, memKey{e.fx.Roles[keystore.RoleLog]}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := lw.logTx(ctx, func(tx *sql.Tx) error {
		if err := e.db.InsertCAGenerationTx(tx, g); err != nil {
			return err
		}
		_, err := lw.appendLocked(ctx, tx, tlog.Leaf{TimeMicros: micros(now), Kind: tlog.KindCAGeneration, Body: body})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return g
}

// setOps and setLog make b name generation g as its ops or log key.
func setOps(t *testing.T, g signerdb.CAGeneration) func(*trust.Bundle) {
	return func(b *trust.Bundle) {
		b.OpsKey = trust.KeyEntry{Key: formatWire(t, g.PublicKey), Alg: g.Alg, Custody: g.Custody}
	}
}

func setLog(t *testing.T, g signerdb.CAGeneration) func(*trust.Bundle) {
	return func(b *trust.Bundle) {
		pub, err := ssh.ParsePublicKey(g.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		b.Log = trust.LogEntry{Key: trust.FormatKey(pub), Alg: g.Alg, Custody: g.Custody, Origin: trust.LogOrigin(pub)}
	}
}

// putInForce stores the successor of the installed bundle, edited by edit,
// with its bundle_install leaf but without install-bundle's checks
// (writeUnverifiedBundle): before this signer installs an ops or log key
// change, it is how a bundle naming another generation comes into force
// (03-13b).
func putInForce(t *testing.T, e *genEnv, edit func(*trust.Bundle)) {
	t.Helper()
	docs := editedSuccessor(t, e.db, edit, nil, e.fx.Root)
	b, err := trust.ParseBundle(docs[0])
	if err != nil {
		t.Fatal(err)
	}
	writeUnverifiedBundle(t, e.db, e.be, b.Version, docs)
}

// startWith starts a signer over e's state with be, as serve does, or in
// the recovery configuration, with a read-only Status handle.
func startWith(t *testing.T, e *genEnv, be keystore.Backend, recovery bool) (*Signer, error) {
	t.Helper()
	sdb, err := signerdb.OpenReadOnly(e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sdb.Close() })
	return New(Config{Backend: be, DB: e.db, StatusDB: sdb, AllowUIDs: []uint32{1000}, Recovery: recovery})
}

// statusFingerprint returns the fingerprint Status reports for role.
func statusFingerprint(t *testing.T, s *Signer, role string) string {
	t.Helper()
	st, err := s.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range st.Keys {
		if k.Role == role {
			return k.Fingerprint
		}
	}
	t.Fatalf("Status reports no %s key", role)
	return ""
}

func fpOfSigner(s ssh.Signer) string { return ssh.FingerprintSHA256(s.PublicKey()) }

// TestOnlineKeyInForce (03-13b): the signer's ops and log keys are the
// stored generations the bundle in force names by key, algorithm and
// custody, never the ca_keys rows; an edited ca_keys row is refused on
// every path that reads it, a bundle naming a key no row records or a row
// that differs in algorithm or custody is refused, and every path opens
// the two keys by generation through keystore.KeyFor.
func TestOnlineKeyInForce(t *testing.T) {
	ctx := context.Background()
	t.Run("resolves_generation_1_by_key", func(t *testing.T) {
		e := newGenEnv(t)
		logGeneration(t, e, keystore.RoleLog, true)
		logGeneration(t, e, keystore.RoleOps, true)
		s, err := startWith(t, e, e.be, false)
		if err != nil {
			t.Fatalf("start with later ops and log generations stored: %v", err)
		}
		for _, role := range []keystore.Role{keystore.RoleOps, keystore.RoleLog} {
			if got, want := statusFingerprint(t, s, string(role)), fpOfSigner(e.fx.Roles[role]); got != want {
				t.Fatalf("Status reports the %s key %s, want generation 1 %s", role, got, want)
			}
		}
		if !bytes.Equal(s.LogPublicKey().Marshal(), e.logKey().Marshal()) {
			t.Fatal("the signer's log key is not generation 1")
		}
		if err := CheckTrust(ctx, e.db); err != nil {
			t.Fatalf("CheckTrust: %v", err)
		}
	})
	t.Run("resolves_later_ops_generation_by_key", func(t *testing.T) {
		e := newGenEnv(t)
		g := logGeneration(t, e, keystore.RoleOps, true)
		putInForce(t, e, setOps(t, g))
		s, err := startWith(t, e, e.be, false)
		if err != nil {
			t.Fatalf("start with ops generation 2 in force: %v", err)
		}
		if got, want := statusFingerprint(t, s, "ops"), fingerprintOfWire(g.PublicKey); got != want {
			t.Fatalf("Status reports the ops key %s, want generation 2 %s", got, want)
		}
		if err := CheckTrust(ctx, e.db); err != nil {
			t.Fatalf("CheckTrust: %v", err)
		}
	})
	t.Run("resolves_later_log_generation_by_key", func(t *testing.T) {
		// The log's checkpoints are still the generation-1 key's, which
		// the start checks under the size rule only later in 03-13b; the
		// key choice is loadTrust's, before the log walk.
		e := newGenEnv(t)
		g := logGeneration(t, e, keystore.RoleLog, true)
		putInForce(t, e, setLog(t, g))
		ts, err := loadTrust(ctx, e.db, e.be, false)
		if err != nil {
			t.Fatalf("loadTrust with log generation 2 in force: %v", err)
		}
		if !bytes.Equal(ts.logKey.PublicKey().Marshal(), g.PublicKey) {
			t.Fatalf("loadTrust opened the log key %s, want generation 2 %s", ssh.FingerprintSHA256(ts.logKey.PublicKey()), fingerprintOfWire(g.PublicKey))
		}
		i := slices.IndexFunc(ts.caKeys, func(k signerdb.CAKey) bool { return k.Role == "log" })
		if i < 0 || !bytes.Equal(ts.caKeys[i].PublicKey, g.PublicKey) {
			t.Fatal("the reported log row is not generation 2")
		}
		if err := CheckTrust(ctx, e.db); err != nil {
			t.Fatalf("CheckTrust: %v", err)
		}
	})
	t.Run("log_key_in_force_reads_later_generation", func(t *testing.T) {
		// What doctor checks the log under: generation 2 once a bundle
		// naming it is in force, generation 1 before.
		e := newGenEnv(t)
		g := logGeneration(t, e, keystore.RoleLog, true)
		pub, err := LogKeyInForce(ctx, e.db)
		if err != nil || !bytes.Equal(pub.Marshal(), e.logKey().Marshal()) {
			t.Fatalf("LogKeyInForce with generation 1 in force = %v, %v; want generation 1", pub, err)
		}
		putInForce(t, e, setLog(t, g))
		pub, err = LogKeyInForce(ctx, e.db)
		if err != nil || !bytes.Equal(pub.Marshal(), g.PublicKey) {
			t.Fatalf("LogKeyInForce with generation 2 in force = %v, %v; want generation 2 %s", pub, err, fingerprintOfWire(g.PublicKey))
		}
	})
	t.Run("krl_signed_by_later_ops_generation", func(t *testing.T) {
		// The key the signer opened is the one that signs: a KRL it
		// publishes verifies under the bundle in force (ops generation 2)
		// and not under the same bundle naming generation 1. newGenEnv's
		// state with an installation ID, without which no KRL is published.
		fx := NewFixture(t, 1, 1)
		fx.InstallationID = testInstallationID
		e := &genEnv{fx: fx, dbPath: filepath.Join(t.TempDir(), "signer.db"), be: newGenBackend(fx)}
		db, err := signerdb.Open(e.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		e.db = db
		fx.Bootstrap(t, db, e.be, nil)
		g := logGeneration(t, e, keystore.RoleOps, true)
		putInForce(t, e, setOps(t, g))
		s, err := e.start()
		if err != nil {
			t.Fatalf("start with ops generation 2 in force: %v", err)
		}
		if !s.republishIfDue(ctx) {
			t.Fatal("the signer published no KRL")
		}
		got := s.GetKRL()
		inForce, _ := installedDocs(t, e.db)
		if _, err := krl.VerifyManifest(got.Manifest, got.Sig, got.KRL, inForce, e.fx.InstallationID, 0); err != nil {
			t.Fatalf("the KRL does not verify under ops generation 2: %v", err)
		}
		old := *inForce
		ops1 := e.fx.Roles[keystore.RoleOps].PublicKey()
		old.OpsKey = trust.KeyEntry{Key: trust.FormatKey(ops1), Alg: ops1.Type(), Custody: inForce.OpsKey.Custody}
		if _, err := krl.VerifyManifest(got.Manifest, got.Sig, got.KRL, &old, e.fx.InstallationID, 0); err == nil {
			t.Fatal("the KRL verifies under ops generation 1")
		}
	})
	t.Run("edited_ca_keys_row_refused", func(t *testing.T) {
		for _, role := range []string{"ops", "log"} {
			want := "ca_keys " + role
			refused := func(t *testing.T, what string, err error) {
				t.Helper()
				if !errors.Is(err, ErrBundleKeys) || !strings.Contains(err.Error(), want) {
					t.Fatalf("%s after an edit of the %s ca_keys row = %v, want ErrBundleKeys naming %q", what, role, err, want)
				}
			}
			e := newGenEnv(t)
			docs := editedSuccessor(t, e.db, nil, nil, e.fx.Root)
			e.exec(t, `UPDATE ca_keys SET pubkey = ? WHERE role = ?`, newKeyWire(t), role)
			_, err := e.start()
			refused(t, "start", err)
			refused(t, "CheckTrust", CheckTrust(ctx, e.db))
			refused(t, "install-bundle", mustRefusedInstall(t, e, docs, ErrBundleKeys))
			leaves, rows := e.leaves(t), len(e.gens(t))
			_, err = e.prepare(keystore.RoleUser, "")
			refused(t, "prepare", err)
			if e.leaves(t) != leaves || len(e.gens(t)) != rows {
				t.Fatal("the refused prepare wrote")
			}
		}
	})
	t.Run("bundle_log_key_with_no_row_refused", func(t *testing.T) {
		for _, role := range []string{"log", "ops"} {
			e := newGenEnv(t)
			foreign := signerdb.CAGeneration{Role: role, Generation: 2, PublicKey: newKeyWire(t), Alg: ssh.KeyAlgoED25519, Custody: string(keystore.CustodySoftware)}
			if role == "log" {
				// A logged change to a log key no logged generation records is
				// refused earlier, by every walk's chain rule (log_key_not_newer,
				// 03-13b S6a): the bundle is stored as a row only, with no
				// bundle_install entry, so the stored-trust check is what refuses.
				d := editedSuccessor(t, e.db, setLog(t, foreign), nil, e.fx.Root)
				if err := e.db.WithTx(ctx, func(tx *sql.Tx) error {
					return e.db.InsertBundle(tx, signerdb.StoredBundle{Version: 2, Bundle: d[0], BundleSigs: d[1], Policy: d[2], PolicySigs: d[3], InstalledAt: time.Now()})
				}); err != nil {
					t.Fatal(err)
				}
			} else {
				putInForce(t, e, setOps(t, foreign))
			}
			_, err := e.start()
			if !errors.Is(err, ErrBundleKeys) || !strings.Contains(err.Error(), "no stored generation") {
				t.Fatalf("start with a bundle %s key no row records = %v, want ErrBundleKeys naming no stored generation", role, err)
			}
			if err := CheckTrust(ctx, e.db); !errors.Is(err, ErrBundleKeys) || !strings.Contains(err.Error(), "no stored generation") {
				t.Fatalf("CheckTrust with a bundle %s key no row records = %v", role, err)
			}
		}
	})
	t.Run("alg_or_custody_differs_refused", func(t *testing.T) {
		for _, role := range []string{"ops", "log"} {
			for _, field := range []string{"alg", "custody"} {
				t.Run(role+"_"+field, func(t *testing.T) {
					e := newGenEnv(t)
					caKeys, err := e.db.CAKeys(ctx)
					if err != nil {
						t.Fatal(err)
					}
					stored, err := e.db.LatestBundle(ctx)
					if err != nil {
						t.Fatal(err)
					}
					gens := e.gens(t)
					if _, err := checkStoredTrust(caKeys, gens, stored); err != nil {
						t.Fatalf("control: %v", err)
					}
					// The generation-1 row and its ca_keys row differ from
					// the bundle alike, so only the bundle comparison sees it.
					edit := func(alg, custody *string) {
						if field == "alg" {
							*alg = ssh.KeyAlgoECDSA256
						} else {
							*custody = string(keystore.CustodyAgent)
						}
					}
					for i := range gens {
						if gens[i].Role == role && gens[i].Generation == 1 {
							edit(&gens[i].Alg, &gens[i].Custody)
						}
					}
					for i := range caKeys {
						if caKeys[i].Role == role {
							edit(&caKeys[i].Alg, &caKeys[i].Custody)
						}
					}
					if err := checkCAKeysGeneration1(caKeys, gens); err != nil {
						t.Fatalf("the edit must keep ca_keys equal to generation 1: %v", err)
					}
					_, err = checkStoredTrust(caKeys, gens, stored)
					if !errors.Is(err, ErrBundleKeys) || !strings.Contains(err.Error(), "stored generation 1 of that key") {
						t.Fatalf("a %s row whose %s differs from the bundle's = %v, want ErrBundleKeys naming stored generation 1 of that key", role, field, err)
					}
				})
			}
		}
	})
	t.Run("opens_by_generation_on_every_path", func(t *testing.T) {
		e := newGenEnv(t)
		e.exec(t, `UPDATE ca_key_generations SET location = 'loc-g1-' || role WHERE generation = 1 AND role IN ('ops', 'log')`)
		rb := newRouteBackend(e.be)
		// routed requires every open of each role to go through KeyAt at
		// generation 1 with the row's location, and at least one.
		routed := func(t *testing.T, path string, roles ...keystore.Role) {
			t.Helper()
			for _, role := range roles {
				opens := rb.opens(role)
				if len(opens) == 0 {
					t.Fatalf("%s opened no %s key", path, role)
				}
				for _, o := range opens {
					if !o.keyAt || o.generation != 1 || o.location != "loc-g1-"+string(role) {
						t.Fatalf("%s opened the %s key as %+v, want KeyAt at generation 1 with location loc-g1-%s", path, role, o, role)
					}
				}
			}
			rb.reset()
		}
		if _, err := startWith(t, e, rb, false); err != nil {
			t.Fatalf("start: %v", err)
		}
		routed(t, "start", keystore.RoleOps, keystore.RoleLog)
		if _, err := startWith(t, e, rb, true); err != nil {
			t.Fatalf("recovery start: %v", err)
		}
		routed(t, "recovery start", keystore.RoleOps, keystore.RoleLog)
		docs := editedSuccessor(t, e.db, nil, nil, e.fx.Root)
		if _, err := InstallBundle(ctx, e.db, rb, nil, 0, docs[0], docs[1], docs[2], docs[3], nil); err != nil {
			t.Fatalf("install-bundle: %v", err)
		}
		routed(t, "install-bundle", keystore.RoleLog)
		if _, err := PrepareGeneration(ctx, e.db, rb, keystore.RoleUser, "", nil); err != nil {
			t.Fatalf("prepare: %v", err)
		}
		routed(t, "prepare", keystore.RoleLog)
		if _, err := RetireKeys(ctx, e.db, rb, keystore.RoleUser); !errors.Is(err, ErrNoDrainingEntry) {
			t.Fatalf("retire-key = %v, want no_draining_entry", err)
		}
		routed(t, "retire-key", keystore.RoleLog)
	})
}

// TestStartBundleKeyUnavailable (03-13b): a start, serve or the recovery
// configuration, whose ops or log key of the bundle in force does not open
// is refused bundle_key_unavailable naming the role, generation and
// fingerprint, with the backend's error wrapped and no other generation
// tried; install-bundle, prepare and retire-key refuse an unopenable log
// key in force by the same name. Nothing is written.
func TestStartBundleKeyUnavailable(t *testing.T) {
	ctx := context.Background()
	// refusedStart starts over e with be and requires bundle_key_unavailable
	// naming role, generation and fp, with no leaf appended.
	refusedStart := func(t *testing.T, e *genEnv, be keystore.Backend, recovery bool, role string, generation uint32, fp string) error {
		t.Helper()
		leaves := e.leaves(t)
		s, err := startWith(t, e, be, recovery)
		if s != nil || !errors.Is(err, ErrBundleKeyUnavailable) {
			t.Fatalf("start = %v, want bundle_key_unavailable", err)
		}
		for _, want := range []string{"bundle_key_unavailable", role, fmt.Sprintf("generation %d", generation), fp} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("the refusal does not name %q: %v", want, err)
			}
		}
		if n := e.leaves(t); n != leaves {
			t.Fatalf("%d leaves after the refusal, want %d", n, leaves)
		}
		return err
	}
	for _, tc := range []struct {
		name     string
		role     keystore.Role
		recovery bool
	}{
		{"log_key_unopenable_refused", keystore.RoleLog, false},
		{"ops_key_unopenable_refused", keystore.RoleOps, false},
		{"recovery_log_key_unopenable_refused", keystore.RoleLog, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newGenEnv(t)
			// Generation 2 of the role is stored and held: the start must
			// not fall back to it.
			g2 := logGeneration(t, e, tc.role, true)
			e.be.drop(t, tc.role, 1)
			rb := newRouteBackend(e.be)
			_ = refusedStart(t, e, rb, tc.recovery, string(tc.role), 1, fpOfSigner(e.fx.Roles[tc.role]))
			for _, o := range rb.opens(tc.role) {
				if o.generation != 1 {
					t.Fatalf("the start tried generation %d of the %s key (%s) after generation 1 did not open", o.generation, tc.role, fingerprintOfWire(g2.PublicKey))
				}
			}
		})
	}
	t.Run("later_generation_unopenable_no_fallback", func(t *testing.T) {
		for _, role := range []keystore.Role{keystore.RoleOps, keystore.RoleLog} {
			e := newGenEnv(t)
			g2 := logGeneration(t, e, role, false)
			if role == keystore.RoleLog {
				putInForce(t, e, setLog(t, g2))
			} else {
				putInForce(t, e, setOps(t, g2))
			}
			rb := newRouteBackend(e.be)
			_ = refusedStart(t, e, rb, false, string(role), 2, fingerprintOfWire(g2.PublicKey))
			for _, o := range rb.opens(role) {
				if o.generation != 2 {
					t.Fatalf("the start opened generation %d of the %s key, the bundle in force names generation 2", o.generation, role)
				}
			}
		}
	})
	t.Run("credential_refused_stays_wrapped", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			role     keystore.Role
			recovery bool
		}{
			{"log", keystore.RoleLog, false},
			{"ops", keystore.RoleOps, false},
			{"recovery_log", keystore.RoleLog, true},
			{"recovery_ops", keystore.RoleOps, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newGenEnv(t)
				rb := newRouteBackend(e.be)
				fp := fpOfSigner(e.fx.Roles[tc.role])
				rb.refuse[fp] = fmt.Errorf("the card refused the PIN: %w", keystore.ErrCredentialRefused)
				err := refusedStart(t, e, rb, tc.recovery, string(tc.role), 1, fp)
				if !errors.Is(err, keystore.ErrCredentialRefused) {
					t.Fatalf("the refusal %v does not wrap keystore.ErrCredentialRefused", err)
				}
			})
		}
	})
	t.Run("custody_mismatch_is_bundle_keys", func(t *testing.T) {
		// A key that opens but reports another custody than its row is a
		// key-record mismatch, not a key that does not open.
		for _, role := range []keystore.Role{keystore.RoleLog, keystore.RoleOps} {
			e := newGenEnv(t)
			rb := newRouteBackend(e.be)
			rb.custody[fpOfSigner(e.fx.Roles[role])] = keystore.CustodyAgent
			_, err := startWith(t, e, rb, false)
			if !errors.Is(err, ErrBundleKeys) || errors.Is(err, ErrBundleKeyUnavailable) || !strings.Contains(err.Error(), "custody") {
				t.Fatalf("start with the %s key reporting another custody = %v, want ErrBundleKeys naming custody, not bundle_key_unavailable", role, err)
			}
		}
	})
	t.Run("genesis_install_log_key_unopenable_refused", func(t *testing.T) {
		// Before any bundle, the install opens generation 1 of the log key
		// by generation, as every other path does.
		fx := NewFixture(t, 1, 1)
		db := newStateDB(t)
		gb := newGenBackend(fx)
		cas, err := InitCA(ctx, db, gb, "test", map[string]string{}, fx.Selection(), nil)
		if err != nil {
			t.Fatalf("InitCA: %v", err)
		}
		rb := newRouteBackend(gb)
		fp := fpOfSigner(fx.Roles[keystore.RoleLog])
		rb.refuse[fp] = errors.New("the key is not held")
		leaves := leafCount(t, db)
		b, bs, p, ps := SignDocs(t, fx.GenesisBundle(t, cas, fx.Policy()), fx.Policy(), fx.Root)
		_, err = InstallBundle(ctx, db, rb, []string{fx.RootPin()}, 1, b, bs, p, ps, nil)
		if !errors.Is(err, ErrBundleKeyUnavailable) || !strings.Contains(err.Error(), "generation 1") || !strings.Contains(err.Error(), fp) {
			t.Fatalf("genesis install with the log key unopenable = %v, want bundle_key_unavailable naming generation 1 and %s", err, fp)
		}
		if n := leafCount(t, db); n != leaves {
			t.Fatalf("%d leaves after the refusal, want %d", n, leaves)
		}
		if _, err := db.LatestBundle(ctx); !errors.Is(err, signerdb.ErrNoBundle) {
			t.Fatalf("a bundle is stored after the refusal: %v", err)
		}
		opens := rb.opens(keystore.RoleLog)
		if len(opens) == 0 {
			t.Fatal("the genesis install opened no log key")
		}
		for _, o := range opens {
			if !o.keyAt || o.generation != 1 {
				t.Fatalf("the genesis install opened the log key as %+v, want KeyAt at generation 1", o)
			}
		}
	})
	t.Run("install_log_key_unopenable_refused", func(t *testing.T) {
		e := newGenEnv(t)
		docs := editedSuccessor(t, e.db, nil, nil, e.fx.Root)
		e.be.drop(t, keystore.RoleLog, 1)
		err := mustRefusedInstall(t, e, docs, ErrBundleKeyUnavailable)
		if !strings.Contains(err.Error(), "generation 1") || !strings.Contains(err.Error(), fpOfSigner(e.fx.Roles[keystore.RoleLog])) {
			t.Fatalf("the refusal does not name the generation and fingerprint: %v", err)
		}
	})
	t.Run("prepare_log_key_unopenable_refused", func(t *testing.T) {
		e := newGenEnv(t)
		e.be.drop(t, keystore.RoleLog, 1)
		leaves, rows := e.leaves(t), len(e.gens(t))
		if _, err := e.prepare(keystore.RoleUser, ""); !errors.Is(err, ErrBundleKeyUnavailable) {
			t.Fatalf("prepare = %v, want bundle_key_unavailable", err)
		}
		if e.leaves(t) != leaves || len(e.gens(t)) != rows || e.be.provisionCount() != 0 {
			t.Fatal("the refused prepare wrote or created a key")
		}
	})
	t.Run("retire_log_key_unopenable_refused", func(t *testing.T) {
		e := newGenEnv(t)
		e.be.drop(t, keystore.RoleLog, 1)
		if _, err := RetireKeys(ctx, e.db, e.be, keystore.RoleUser); !errors.Is(err, ErrBundleKeyUnavailable) {
			t.Fatalf("retire-key = %v, want bundle_key_unavailable", err)
		}
	})
	t.Run("retire_log_key_unopenable_keeps_draining_key", func(t *testing.T) {
		// After a user CA switch, generation 1 of the user role drains and
		// the backend still holds it: a retire-key refused for the log key
		// removes nothing.
		e := newGenEnv(t)
		t0 := time.Now().UTC().Truncate(time.Second).Add(time.Minute)
		g2 := e.mustPrepare(t, keystore.RoleUser)
		if _, err := e.install(editedSuccessor(t, e.db, func(b *trust.Bundle) {
			insertCA(b, nextEntry(t, g2))
			b.IssuedAt = t0.Format(trust.TimeFormat)
		}, nil, e.fx.Root)); err != nil {
			t.Fatalf("ceremony 1: %v", err)
		}
		cp, _, err := e.db.LatestCheckpoint(ctx)
		if err != nil {
			t.Fatal(err)
		}
		d := switchDocs(t, e, t0, 20*time.Second, trust.RoleUser)
		if _, _, err := InstallBundleWithPrevious(ctx, e.db, e.be, nil, 0, d[0], d[1], d[2], d[3], fixedClock(t0.Add(20*time.Second)), cp); err != nil {
			t.Fatalf("the switch: %v", err)
		}
		draining := fpOfSigner(e.fx.Roles[keystore.RoleUser])
		if !e.be.held(draining) {
			t.Fatal("control: the backend does not hold the draining user key")
		}
		e.be.drop(t, keystore.RoleLog, 1)
		leaves := e.leaves(t)
		if _, err := RetireKeys(ctx, e.db, e.be, keystore.RoleUser); !errors.Is(err, ErrBundleKeyUnavailable) {
			t.Fatalf("retire-key = %v, want bundle_key_unavailable", err)
		}
		if !e.be.held(draining) {
			t.Fatal("the refused retire-key removed the draining user key")
		}
		if n := e.leaves(t); n != leaves {
			t.Fatalf("%d leaves after the refusal, want %d", n, leaves)
		}
	})
}

// TestInstallStillRefusesKeyChange (03-13b): a successor that names a
// stored later generation as its ops key passes the chain rule and is
// still refused by the signer, by the generation change, with nothing
// written; the signer starts on the old bundle. A valid --previous (the
// latest checkpoint) changes nothing. The ops key rotates in 03-13c.
func TestInstallStillRefusesKeyChange(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		role     keystore.Role
		previous bool
	}{
		{"ops_key_change_refused", keystore.RoleOps, false},
		{"ops_key_change_with_previous_refused", keystore.RoleOps, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newGenEnv(t)
			g := logGeneration(t, e, tc.role, true)
			edit := setOps(t, g)
			if tc.role == keystore.RoleLog {
				edit = setLog(t, g)
			}
			docs := editedSuccessor(t, e.db, edit, nil, e.fx.Root)
			var err error
			if tc.previous {
				leaves := e.leaves(t)
				cp, _, cerr := e.db.LatestCheckpoint(ctx)
				if cerr != nil {
					t.Fatal(cerr)
				}
				_, _, err = InstallBundleWithPrevious(ctx, e.db, e.be, nil, 0, docs[0], docs[1], docs[2], docs[3], nil, cp)
				if !errors.Is(err, ErrBundleKeys) {
					t.Fatalf("install with a valid previous = %v, want %v", err, ErrBundleKeys)
				}
				if n := e.leaves(t); n != leaves {
					t.Fatalf("%d leaves after the refusal, want %d", n, leaves)
				}
				if v, _ := e.db.LatestBundleVersion(ctx); v != 1 {
					t.Fatalf("bundle version %d after the refusal, want 1", v)
				}
			} else {
				err = mustRefusedInstall(t, e, docs, ErrBundleKeys)
			}
			if errors.Is(err, trust.ErrVersionChain) {
				t.Fatalf("the chain rule refused the change: %v", err)
			}
			if want := fmt.Sprintf("%s key from generation 1 to generation 2", tc.role); !strings.Contains(err.Error(), want) {
				t.Fatalf("the refusal does not name %q: %v", want, err)
			}
			if _, err := e.start(); err != nil {
				t.Fatalf("start on the old bundle: %v", err)
			}
		})
	}
}

// rawAppend appends one leaf of kind with body to e's log as a signer
// writes it, without any signer code (03-13b): the leaf and the checkpoint
// of its size, signed by key under key's own origin, and the rows extra
// writes, in one transaction. It builds honest logs across a log-key change
// as S6b's install will write them, and forged ones, alike.
func rawAppend(t *testing.T, e *genEnv, key ssh.Signer, kind tlog.Kind, body []byte, extra func(tx *sql.Tx) error) {
	t.Helper()
	ctx := context.Background()
	hashes, err := e.db.LeafHashes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := tlog.FromHashes(hashes)
	if err != nil {
		t.Fatal(err)
	}
	// The leaf time never falls behind its predecessor's, as appendLocked
	// raises it, so a clock stepped back does not make the log refused.
	at := micros(time.Now())
	if err := e.db.ForEachLeaf(ctx, func(_ uint64, leaf []byte) error {
		l, err := tlog.DecodeLeaf(leaf)
		if err == nil {
			at = max(at, l.TimeMicros)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	enc, err := tlog.MarshalLeaf(tlog.Leaf{Index: tree.Size(), TimeMicros: at, Kind: kind, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	if err := tree.Append(tlog.HashLeaf(enc)); err != nil {
		t.Fatal(err)
	}
	root, err := tree.Root()
	if err != nil {
		t.Fatal(err)
	}
	origin := tlog.Origin(key.PublicKey())
	ns, err := tlog.NewNoteSigner(origin, key)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := tlog.SignCheckpoint(tlog.Checkpoint{Origin: origin, Size: tree.Size(), Root: root}, ns)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.db.WithTx(ctx, func(tx *sql.Tx) error {
		if extra != nil {
			if err := extra(tx); err != nil {
				return err
			}
		}
		if err := e.db.AppendLeaf(tx, tree.Size()-1, enc, tlog.HashLeaf(enc)); err != nil {
			return err
		}
		return e.db.PutCheckpoint(tx, tree.Size(), signed)
	}); err != nil {
		t.Fatal(err)
	}
}

// newLogGen returns the next log generation, a fresh key that e's backend
// holds when held is true, neither stored nor logged yet.
func newLogGen(t *testing.T, e *genEnv, held bool) (signerdb.CAGeneration, ssh.Signer) {
	t.Helper()
	k := newEd25519(t)
	if held {
		hold(e, k)
	}
	var latest uint32
	for _, g := range e.gens(t) {
		if g.Role == "log" {
			latest = max(latest, g.Generation)
		}
	}
	return signerdb.CAGeneration{Role: "log", Generation: latest + 1, PublicKey: k.PublicKey().Marshal(), Alg: k.PublicKey().Type(),
		Custody: string(keystore.CustodySoftware), CreatedAtMicros: time.Now().UnixMicro()}, k
}

// logGenEntry records g with its row and its ca_generation entry signed by by.
func logGenEntry(t *testing.T, e *genEnv, by ssh.Signer, g signerdb.CAGeneration) {
	t.Helper()
	body, err := (&tlog.CAGenerationBody{Role: g.Role, Generation: g.Generation, PublicKey: g.PublicKey, Alg: g.Alg, Custody: g.Custody}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	rawAppend(t, e, by, tlog.KindCAGeneration, body, func(tx *sql.Tx) error { return e.db.InsertCAGenerationTx(tx, g) })
}

// rawLogGeneration records the next log generation (newLogGen) with its row
// and its ca_generation entry signed by by, and returns the row and the key.
func rawLogGeneration(t *testing.T, e *genEnv, by ssh.Signer, held bool) (signerdb.CAGeneration, ssh.Signer) {
	t.Helper()
	g, k := newLogGen(t, e, held)
	logGenEntry(t, e, by, g)
	return g, k
}

// logGenRow returns the stored generation n of role log.
func logGenRow(t *testing.T, e *genEnv, n uint32) signerdb.CAGeneration {
	t.Helper()
	i := slices.IndexFunc(e.gens(t), func(g signerdb.CAGeneration) bool { return g.Role == "log" && g.Generation == n })
	if i < 0 {
		t.Fatalf("no stored log generation %d", n)
	}
	return e.gens(t)[i]
}

// rawBundle logs the successor of the installed bundle, edited by edit,
// with its row and its bundle_install entry signed by by.
func rawBundle(t *testing.T, e *genEnv, by ssh.Signer, edit func(*trust.Bundle)) {
	t.Helper()
	logDocs(t, e, by, editedSuccessor(t, e.db, edit, nil, e.fx.Root), true)
}

// logDocs logs the trust bundle and policy d with its bundle_install entry
// signed by by, and with its row when store is true: a bundle logged a
// second time has none, since a stored version must rise.
func logDocs(t *testing.T, e *genEnv, by ssh.Signer, d [4][]byte, store bool) {
	t.Helper()
	b, err := trust.ParseBundle(d[0])
	if err != nil {
		t.Fatal(err)
	}
	enc, err := (&tlog.BundleInstallBody{BundleVersion: b.Version, Bundle: d[0], BundleSigs: d[1], Policy: d[2], PolicySigs: d[3]}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	var row func(tx *sql.Tx) error
	if store {
		row = func(tx *sql.Tx) error {
			return e.db.InsertBundle(tx, signerdb.StoredBundle{Version: b.Version, Bundle: d[0], BundleSigs: d[1], Policy: d[2], PolicySigs: d[3], InstalledAt: time.Now()})
		}
	}
	rawAppend(t, e, by, tlog.KindBundleInstall, enc, row)
}

// storedDocs returns the four documents of the installed bundle.
func storedDocs(t *testing.T, e *genEnv) [4][]byte {
	t.Helper()
	sb, err := e.db.LatestBundle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return [4][]byte{sb.Bundle, sb.BundleSigs, sb.Policy, sb.PolicySigs}
}

// nextDocs returns the root-signed successor of the bundle and policy d,
// edited by edit, as editedSuccessor does for the installed one.
func nextDocs(t *testing.T, e *genEnv, d [4][]byte, edit func(*trust.Bundle)) [4][]byte {
	t.Helper()
	b, err := trust.ParseBundle(d[0])
	if err != nil {
		t.Fatal(err)
	}
	p, err := trust.ParsePolicy(d[2])
	if err != nil {
		t.Fatal(err)
	}
	pol := nextPolicy(t, p, nil)
	next := successor(t, b, pol)
	next.CAs, next.Root.Keys = slices.Clone(b.CAs), slices.Clone(b.Root.Keys)
	if edit != nil {
		edit(next)
	}
	return docs4(t, next, pol, e.fx.Root)
}

// written is what a refused walk must leave as it was (03-13b): the leaf,
// checkpoint, bundle and generation rows and the keys the backend created
// and holds.
func written(t *testing.T, e *genEnv) string {
	t.Helper()
	raw, err := sql.Open("sqlite", e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	var cps, bundles int
	if err := raw.QueryRow(`SELECT (SELECT COUNT(*) FROM checkpoint), (SELECT COUNT(*) FROM trust_bundle)`).Scan(&cps, &bundles); err != nil {
		t.Fatal(err)
	}
	e.be.mu.Lock()
	held := slices.Sorted(maps.Keys(e.be.keys))
	e.be.mu.Unlock()
	return fmt.Sprintf("%d leaves, %d checkpoints, %d bundles, %d generations, %d keys created, held %v",
		e.leaves(t), cps, bundles, len(e.gens(t)), e.be.provisionCount(), held)
}

// hold makes e's backend hold k.
func hold(e *genEnv, k ssh.Signer) {
	e.be.mu.Lock()
	defer e.be.mu.Unlock()
	e.be.keys[fpOfSigner(k)] = k
}

// refusalLeaf is the body of an entry that needs no row.
func refusalLeaf(t *testing.T) []byte {
	t.Helper()
	b, err := (&tlog.RefusalBody{Reason: tlog.ReasonMalformed, Detail: "filler"}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// rotLog is a bootstrapped state whose log changes its log key as S6b's
// install will write it (03-13b): keys[0] is generation 1, keys[j] the
// key the j-th change installs at entry installs[j-1], whose
// bundle_install entry the key before it signs (the seal), followed by one
// entry the new key signs.
type rotLog struct {
	e        *genEnv
	keys     []ssh.Signer
	installs []int
}

func newRotLog(t *testing.T) *rotLog {
	t.Helper()
	e := newGenEnv(t)
	return &rotLog{e: e, keys: []ssh.Signer{e.fx.Roles[keystore.RoleLog]}}
}

func (r *rotLog) inForce() ssh.Signer { return r.keys[len(r.keys)-1] }

// seal prepares the next log generation and installs a successor naming
// it, both entries signed by the key in force, so that the log rests at the
// change's seal: a state only a test builds.
func (r *rotLog) seal(t *testing.T) {
	t.Helper()
	g, k := rawLogGeneration(t, r.e, r.inForce(), true)
	r.installs = append(r.installs, r.e.leaves(t))
	rawBundle(t, r.e, r.inForce(), setLog(t, g))
	r.keys = append(r.keys, k)
}

// change is seal followed by one entry under the new key, as S6b's install
// writes a change with its handover; until the handover kind exists the
// entry is a filler of an existing kind, which the walk's rules do not read.
func (r *rotLog) change(t *testing.T) {
	t.Helper()
	r.seal(t)
	r.fill(t, 1)
}

// fill appends n entries under the key in force.
func (r *rotLog) fill(t *testing.T, n int) {
	t.Helper()
	for range n {
		rawAppend(t, r.e, r.inForce(), tlog.KindRefusal, refusalLeaf(t), nil)
	}
}

// latestCP returns the latest stored checkpoint.
func latestCP(t *testing.T, e *genEnv) []byte {
	t.Helper()
	cp, _, err := e.db.LatestCheckpoint(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

// storedCP returns the stored checkpoint of size n.
func storedCP(t *testing.T, e *genEnv, n int) []byte {
	t.Helper()
	raw, err := sql.Open("sqlite", e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	var cp []byte
	if err := raw.QueryRow(`SELECT note FROM checkpoint WHERE size = ?`, n).Scan(&cp); err != nil {
		t.Fatal(err)
	}
	return cp
}

// signedBy signs the checkpoint of the first n stored leaves with key under
// key's origin.
func signedBy(t *testing.T, e *genEnv, key ssh.Signer, n int) []byte {
	t.Helper()
	hashes, err := e.db.LeafHashes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tree, err := tlog.FromHashes(hashes[:n])
	if err != nil {
		t.Fatal(err)
	}
	root, err := tree.Root()
	if err != nil {
		t.Fatal(err)
	}
	ns, err := tlog.NewNoteSigner(tlog.Origin(key.PublicKey()), key)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := tlog.SignCheckpoint(tlog.Checkpoint{Origin: tlog.Origin(key.PublicKey()), Size: tree.Size(), Root: root}, ns)
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

// opensUnder reports whether the checkpoint note cp verifies under key.
func opensUnder(cp []byte, key ssh.PublicKey) bool {
	v, err := tlog.NewNoteVerifier(tlog.Origin(key), key)
	if err != nil {
		return false
	}
	_, err = tlog.OpenCheckpoint(cp, v)
	return err == nil
}

// appendVia appends one entry through the running signer s.
func appendVia(t *testing.T, s *Signer) {
	t.Helper()
	ctx := context.Background()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.logTx(ctx, func(tx *sql.Tx) error {
		_, err := s.appendLocked(ctx, tx, tlog.Leaf{TimeMicros: micros(time.Now()), Kind: tlog.KindRefusal, Body: refusalLeaf(t)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// exportOf exports e's log and returns the export and its checkpoint line.
func exportOf(t *testing.T, e *genEnv) (string, audit.ExportLine, error) {
	t.Helper()
	var buf bytes.Buffer
	if _, err := audit.Export(context.Background(), &buf, e.db); err != nil {
		return "", audit.ExportLine{}, err
	}
	out := strings.TrimRight(buf.String(), "\n")
	var line audit.ExportLine
	if err := json.Unmarshal([]byte(out[strings.LastIndexByte(out, '\n')+1:]), &line); err != nil {
		t.Fatal(err)
	}
	return buf.String(), line, nil
}

// verifyExport runs audit verify over export under e's root pin.
func verifyExport(t *testing.T, e *genEnv, export string) *audit.Report {
	t.Helper()
	rep, err := audit.Verify(strings.NewReader(export), audit.Options{Pins: []string{e.fx.RootPin()}, Threshold: 1})
	if err != nil {
		t.Fatalf("audit verify of the export: %v", err)
	}
	return rep
}

// TestLogKeyRotationRead (03-13b S6a): a signer starts on, checks, takes
// --previous from and exports a log that changes its log key, under the
// size rule: a checkpoint is verified under the log key of the bundle in
// force after all but its last entry, so the seal (the checkpoint that
// first covers a change) is the old key's and every later one the new
// key's. The latest checkpoint is verified under the key in force alone,
// and a log resting at a seal is refused log_ends_at_seal; a --previous is
// verified under the key its size picks, an earlier one opened through the
// backend, so a forged seal under a key it lacks is refused
// bundle_key_unavailable with nothing written; export-log writes every seal
// below the final size.
func TestLogKeyRotationRead(t *testing.T) {
	ctx := context.Background()
	t.Run("start_on_rotated_log_signs_with_bundle_key", func(t *testing.T) {
		r := newRotLog(t)
		r.change(t)
		// Past the seal the old key is never needed: the start opens only
		// the key in force, so it starts with the old key gone.
		r.e.be.drop(t, keystore.RoleLog, 1)
		rb := newRouteBackend(r.e.be)
		s, err := startWith(t, r.e, rb, false)
		if err != nil {
			t.Fatalf("start on a rotated log one entry past the seal: %v", err)
		}
		for _, o := range rb.opens(keystore.RoleLog) {
			if o.generation != 2 {
				t.Fatalf("the start opened log generation %d, want only generation 2", o.generation)
			}
		}
		if !bytes.Equal(s.LogPublicKey().Marshal(), r.keys[1].PublicKey().Marshal()) {
			t.Fatal("the signer's log key is not the bundle's")
		}
		appendVia(t, s)
		if cp := latestCP(t, r.e); !opensUnder(cp, r.keys[1].PublicKey()) || opensUnder(cp, r.keys[0].PublicKey()) {
			t.Fatal("the next checkpoint is not signed by the bundle's log key alone")
		}
		export, _, err := exportOf(t, r.e)
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		if rep := verifyExport(t, r.e, export); !bytes.Equal(rep.CheckpointKey.Marshal(), r.keys[1].PublicKey().Marshal()) || rep.EndsAtChange {
			t.Fatalf("audit names %s as the final checkpoint's signer (ends at change %t), want the new key", ssh.FingerprintSHA256(rep.CheckpointKey), rep.EndsAtChange)
		}
	})
	t.Run("start_at_seal_refused", func(t *testing.T) {
		// The old key is held: the start still refuses, opening no log key
		// but the one in force, and appends nothing.
		r := newRotLog(t)
		r.seal(t)
		for _, recovery := range []bool{false, true} {
			rb := newRouteBackend(r.e.be)
			before := written(t, r.e)
			_, err := startWith(t, r.e, rb, recovery)
			if !errors.Is(err, errLogMismatch) || !strings.Contains(err.Error(), "log_ends_at_seal") {
				t.Fatalf("start (recovery %t) on a log resting at the seal = %v, want log_ends_at_seal", recovery, err)
			}
			for _, o := range rb.opens(keystore.RoleLog) {
				if o.generation != 2 {
					t.Fatalf("the refused start (recovery %t) opened log generation %d, want only generation 2", recovery, o.generation)
				}
			}
			if after := written(t, r.e); after != before {
				t.Fatalf("the refused start wrote: %s, was %s", after, before)
			}
		}
	})
	t.Run("previous_opened_by_size", func(t *testing.T) {
		r := newRotLog(t)
		r.fill(t, 1)
		before := latestCP(t, r.e)
		r.change(t)
		seal := storedCP(t, r.e, r.installs[0]+1)
		after := latestCP(t, r.e)
		install := func(previous []byte) error {
			d := editedSuccessor(t, r.e.db, nil, nil, r.e.fx.Root)
			_, _, err := InstallBundleWithPrevious(ctx, r.e.db, r.e.be, nil, 0, d[0], d[1], d[2], d[3], nil, previous)
			return err
		}
		refused := func(name string, previous []byte) {
			t.Helper()
			leaves := r.e.leaves(t)
			if err := install(previous); !errors.Is(err, ErrInstallPreviousInvalid) {
				t.Fatalf("install with %s = %v, want install_previous_invalid", name, err)
			}
			if n := r.e.leaves(t); n != leaves {
				t.Fatalf("%d leaves after the refusal, want %d", n, leaves)
			}
		}
		// The size rule picks the old key up to the seal and the new key
		// after it; the same roots under the other key are refused.
		refused("a checkpoint before the change signed by the new key", signedBy(t, r.e, r.keys[1], r.installs[0]))
		refused("the seal signed by the new key", signedBy(t, r.e, r.keys[1], r.installs[0]+1))
		refused("a checkpoint after the seal signed by the old key", signedBy(t, r.e, r.keys[0], r.installs[0]+2))
		for name, previous := range map[string][]byte{"before the change": before, "the seal": seal, "after the change": after} {
			if err := install(previous); err != nil {
				t.Fatalf("install with --previous %s: %v", name, err)
			}
		}
	})
	t.Run("doctor_on_rotated_log_ok", func(t *testing.T) {
		// Doctor reads and opens no key: the old key may be gone.
		r := newRotLog(t)
		r.change(t)
		r.e.be.drop(t, keystore.RoleLog, 1)
		pub, err := LogKeyInForce(ctx, r.e.db)
		if err != nil || !bytes.Equal(pub.Marshal(), r.keys[1].PublicKey().Marshal()) {
			t.Fatalf("LogKeyInForce = %v, %v; want the new key", pub, err)
		}
		if err := CheckLog(ctx, r.e.db, pub); err != nil {
			t.Fatalf("CheckLog: %v", err)
		}
		if acc, err := LogDrain(ctx, r.e.db, pub); err != nil || acc == nil {
			t.Fatalf("LogDrain = %v, %v", acc, err)
		}
		if err := CheckTrust(ctx, r.e.db); err != nil {
			t.Fatalf("CheckTrust: %v", err)
		}
	})
	t.Run("export_carries_seals", func(t *testing.T) {
		r := newRotLog(t)
		r.change(t)
		r.change(t)
		export, line, err := exportOf(t, r.e)
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		want := []string{string(storedCP(t, r.e, r.installs[0]+1)), string(storedCP(t, r.e, r.installs[1]+1))}
		if !slices.Equal(line.Seals, want) {
			t.Fatalf("the checkpoint line carries %d seals, want the stored checkpoints of sizes %d and %d in that order", len(line.Seals), r.installs[0]+1, r.installs[1]+1)
		}
		for j, s := range line.Seals {
			if !opensUnder([]byte(s), r.keys[j].PublicKey()) {
				t.Fatalf("seal %d is not the old key's", j)
			}
		}
		if rep := verifyExport(t, r.e, export); !bytes.Equal(rep.CheckpointKey.Marshal(), r.keys[2].PublicKey().Marshal()) {
			t.Fatal("audit does not name the third key as the final checkpoint's signer")
		}
	})
	t.Run("export_ending_at_change_has_no_seal_entry", func(t *testing.T) {
		// Only a test builds a database resting at a seal; export-log, which
		// is no walk, exports it as stored.
		r := newRotLog(t)
		r.seal(t)
		export, line, err := exportOf(t, r.e)
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		if line.Seals != nil || strings.Contains(export[strings.LastIndexByte(strings.TrimRight(export, "\n"), '\n')+1:], `"seals"`) {
			t.Fatalf("the export ending at the change carries seals: %v", line.Seals)
		}
		if rep := verifyExport(t, r.e, export); !rep.EndsAtChange || !bytes.Equal(rep.CheckpointKey.Marshal(), r.keys[0].PublicKey().Marshal()) {
			t.Fatal("audit does not report the export as ending at the change, vouched for by the old key")
		}
		r.fill(t, 1)
		r.seal(t)
		export, line, err = exportOf(t, r.e)
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		if want := []string{string(storedCP(t, r.e, r.installs[0]+1))}; !slices.Equal(line.Seals, want) {
			t.Fatalf("the export ending at the second change carries %d seals, want only the first change's", len(line.Seals))
		}
		if rep := verifyExport(t, r.e, export); !rep.EndsAtChange {
			t.Fatal("audit does not report the export as ending at the second change")
		}
	})
	t.Run("export_missing_seal_refused", func(t *testing.T) {
		r := newRotLog(t)
		r.change(t)
		sealSize := r.installs[0] + 1
		r.e.exec(t, `DELETE FROM checkpoint WHERE size = ?`, sealSize)
		_, _, err := exportOf(t, r.e)
		if err == nil || !strings.Contains(err.Error(), "log_key_change_unsealed") || !strings.Contains(err.Error(), fmt.Sprintf("size %d", sealSize)) ||
			!strings.Contains(err.Error(), fmt.Sprintf("entry %d", r.installs[0])) {
			t.Fatalf("export with the seal's row removed = %v, want log_key_change_unsealed naming entry %d and size %d", err, r.installs[0], sealSize)
		}
	})
	t.Run("forged_seal_as_previous_refused", func(t *testing.T) {
		// forged is a database rewritten by someone without the backend's
		// keys: a predecessor bundle names a log key kF (generation 2, its
		// row and ca_generation entry logged), and the bundle in force,
		// naming generation 3, is installed by an entry whose checkpoint,
		// the seal, kF signs; the log goes on past it under generation 3.
		// It returns the seal. heldF makes the backend hold kF: the twin.
		forged := func(t *testing.T, heldF bool) (*genEnv, []byte) {
			t.Helper()
			e := newGenEnv(t)
			k1 := e.fx.Roles[keystore.RoleLog]
			gF, kF := rawLogGeneration(t, e, k1, heldF)
			g3, k3 := rawLogGeneration(t, e, k1, true)
			rawBundle(t, e, k1, setLog(t, gF))
			rawBundle(t, e, kF, setLog(t, g3))
			seal := latestCP(t, e)
			rawAppend(t, e, k3, tlog.KindRefusal, refusalLeaf(t), nil)
			return e, seal
		}
		install := func(e *genEnv, previous []byte) error {
			d := editedSuccessor(t, e.db, nil, nil, e.fx.Root)
			_, _, err := InstallBundleWithPrevious(ctx, e.db, e.be, nil, 0, d[0], d[1], d[2], d[3], nil, previous)
			return err
		}
		twin, twinSeal := forged(t, true)
		if err := install(twin, twinSeal); err != nil {
			t.Fatalf("twin with the seal's key held: %v", err)
		}
		e, seal := forged(t, false)
		before := written(t, e)
		if err := install(e, seal); !errors.Is(err, ErrBundleKeyUnavailable) {
			t.Fatalf("install with a forged seal as --previous = %v, want bundle_key_unavailable", err)
		}
		if after := written(t, e); after != before {
			t.Fatalf("the refused install wrote: %s, was %s", after, before)
		}
	})
}

// laterIssued moves a bundle's issued_at one second on, so that it is
// another bundle of the same version and prev.
func laterIssued(t *testing.T) func(*trust.Bundle) {
	return func(b *trust.Bundle) {
		at, err := time.Parse(trust.TimeFormat, b.IssuedAt)
		if err != nil {
			t.Fatal(err)
		}
		b.IssuedAt = at.Add(time.Second).Format(trust.TimeFormat)
	}
}

// TestLogWalkRules (03-13b S6a): every signer walk (start, serve and
// recovery; install-bundle; prepare; retire-key; doctor's CheckLog and
// LogDrain, and CheckTrust for the chain rule) reads the logged trust
// bundles as a chain, refuses a log-key change to no higher logged log
// generation, and refuses a log resting at a seal. Each row is a log that
// exactly one rule refuses, by name and with nothing written, beside an
// honest twin that every walk accepts (retire-key reaching its own
// no_draining_entry).
func TestLogWalkRules(t *testing.T) {
	ctx := context.Background()
	const notChained, notNewer = "logged_bundles_not_chained", "log_key_not_newer"
	rows := []struct {
		name, want string
		trust      bool   // CheckTrust's walk applies the rule too
		inForce    uint32 // when set, the only log generation a walk may open
		build      func(t *testing.T, refused bool) *genEnv
	}{
		{"made_up_bundle_between_real_ones", notChained, true, 0, func(t *testing.T, refused bool) *genEnv {
			e := newGenEnv(t)
			v2 := editedSuccessor(t, e.db, nil, nil, e.fx.Root)
			v3 := nextDocs(t, e, v2, nil)
			if refused {
				v2 = editedSuccessor(t, e.db, laterIssued(t), nil, e.fx.Root)
			}
			logDocs(t, e, e.fx.Roles[keystore.RoleLog], v2, true)
			logDocs(t, e, e.fx.Roles[keystore.RoleLog], v3, true)
			return e
		}},
		{"version_not_next", notChained, true, 0, func(t *testing.T, refused bool) *genEnv {
			e := newGenEnv(t)
			rawBundle(t, e, e.fx.Roles[keystore.RoleLog], func(b *trust.Bundle) {
				if refused {
					b.Version = 3
				}
			})
			return e
		}},
		{"real_bundle_logged_twice", notChained, true, 0, func(t *testing.T, refused bool) *genEnv {
			e := newGenEnv(t)
			v2 := editedSuccessor(t, e.db, nil, nil, e.fx.Root)
			logDocs(t, e, e.fx.Roles[keystore.RoleLog], v2, true)
			if refused {
				logDocs(t, e, e.fx.Roles[keystore.RoleLog], v2, false)
			}
			return e
		}},
		{"prepared_never_installed_key", notChained, true, 0, func(t *testing.T, refused bool) *genEnv {
			// The made-up bundle names a prepared generation 3 the backend
			// opens; the genuine bundle in force is logged again last, and
			// generation 3 signs the latest checkpoint, as the size rule
			// gives it. The second copy breaks the chain first.
			r := newRotLog(t)
			r.change(t)
			v2 := storedDocs(t, r.e)
			g3, k3 := rawLogGeneration(t, r.e, r.inForce(), true)
			if refused {
				logDocs(t, r.e, r.inForce(), nextDocs(t, r.e, v2, setLog(t, g3)), false)
				logDocs(t, r.e, k3, v2, false)
			}
			return r.e
		}},
		{"first_logged_bundle_not_genesis", notChained, true, 0, func(t *testing.T, refused bool) *genEnv {
			fx := NewFixture(t, 1, 1)
			e := &genEnv{fx: fx, dbPath: filepath.Join(t.TempDir(), "signer.db"), be: newGenBackend(fx)}
			db, err := signerdb.Open(e.dbPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			e.db = db
			cas, err := InitCA(ctx, db, e.be, "test", map[string]string{}, fx.Selection(), nil)
			if err != nil {
				t.Fatal(err)
			}
			k := fx.Roles[keystore.RoleLog]
			g2, k2 := rawLogGeneration(t, e, k, true)
			b := fx.GenesisBundle(t, cas, fx.Policy())
			if refused {
				setLog(t, g2)(b)
				k = k2
			}
			logDocs(t, e, k, docs4(t, b, fx.Policy(), fx.Root), true)
			return e
		}},
		{"return_to_earlier_log_key/2_to_1", notNewer, true, 0, func(t *testing.T, refused bool) *genEnv {
			r := newRotLog(t)
			r.change(t)
			if refused {
				rawBundle(t, r.e, r.inForce(), setLog(t, logGenRow(t, r.e, 1)))
				rawAppend(t, r.e, r.keys[0], tlog.KindRefusal, refusalLeaf(t), nil)
			}
			return r.e
		}},
		{"return_to_earlier_log_key/3_to_2", notNewer, true, 0, func(t *testing.T, refused bool) *genEnv {
			r := newRotLog(t)
			r.change(t)
			r.change(t)
			if refused {
				rawBundle(t, r.e, r.inForce(), setLog(t, logGenRow(t, r.e, 2)))
				rawAppend(t, r.e, r.keys[1], tlog.KindRefusal, refusalLeaf(t), nil)
			}
			return r.e
		}},
		{"change_to_generation_logged_after_its_bundle", notNewer, true, 0, func(t *testing.T, refused bool) *genEnv {
			r := newRotLog(t)
			if !refused {
				r.change(t)
				return r.e
			}
			g2, k2 := newLogGen(t, r.e, true)
			rawBundle(t, r.e, r.inForce(), setLog(t, g2))
			logGenEntry(t, r.e, k2, g2)
			return r.e
		}},
		{"log_resting_at_seal", "log_ends_at_seal", false, 2, func(t *testing.T, refused bool) *genEnv {
			r := newRotLog(t)
			if refused {
				r.seal(t)
			} else {
				r.change(t)
			}
			return r.e
		}},
	}
	walks := []struct {
		name string
		twin error // what the twin's run returns
		run  func(t *testing.T, e *genEnv, be keystore.Backend) error
	}{
		{"start", nil, func(t *testing.T, e *genEnv, be keystore.Backend) error {
			_, err := startWith(t, e, be, false)
			return err
		}},
		{"start_recovery", nil, func(t *testing.T, e *genEnv, be keystore.Backend) error {
			_, err := startWith(t, e, be, true)
			return err
		}},
		{"install_bundle", nil, func(t *testing.T, e *genEnv, be keystore.Backend) error {
			d := editedSuccessor(t, e.db, nil, nil, e.fx.Root)
			_, _, err := InstallBundleWithPrevious(ctx, e.db, be, nil, 0, d[0], d[1], d[2], d[3], nil, nil)
			return err
		}},
		{"prepare", nil, func(_ *testing.T, e *genEnv, be keystore.Backend) error {
			_, err := PrepareGeneration(ctx, e.db, be, keystore.RoleUser, "", nil)
			return err
		}},
		{"retire_key", ErrNoDrainingEntry, func(_ *testing.T, e *genEnv, be keystore.Backend) error {
			_, err := RetireKeys(ctx, e.db, be, keystore.RoleUser)
			return err
		}},
		{"check_log", nil, func(_ *testing.T, e *genEnv, _ keystore.Backend) error {
			pub, err := LogKeyInForce(ctx, e.db)
			if err != nil {
				return err
			}
			return CheckLog(ctx, e.db, pub)
		}},
		{"log_drain", nil, func(_ *testing.T, e *genEnv, _ keystore.Backend) error {
			pub, err := LogKeyInForce(ctx, e.db)
			if err != nil {
				return err
			}
			_, err = LogDrain(ctx, e.db, pub)
			return err
		}},
		{"check_trust", nil, func(_ *testing.T, e *genEnv, _ keystore.Backend) error { return CheckTrust(ctx, e.db) }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			for _, w := range walks {
				if w.name == "check_trust" && !row.trust {
					continue
				}
				t.Run(w.name, func(t *testing.T) {
					twin := row.build(t, false)
					if err := w.run(t, twin, twin.be); !errors.Is(err, w.twin) {
						t.Fatalf("the honest twin: %v, want %v", err, w.twin)
					}
					e := row.build(t, true)
					rb := newRouteBackend(e.be)
					before := written(t, e)
					err := w.run(t, e, rb)
					if !errors.Is(err, errLogMismatch) || !strings.Contains(err.Error(), row.want) {
						t.Fatalf("%s = %v, want %s", w.name, err, row.want)
					}
					if after := written(t, e); after != before {
						t.Fatalf("the refused %s wrote: %s, was %s", w.name, after, before)
					}
					for _, o := range rb.opens(keystore.RoleLog) {
						if row.inForce != 0 && o.generation != row.inForce {
							t.Fatalf("the refused %s opened log generation %d, want only generation %d", w.name, o.generation, row.inForce)
						}
					}
				})
			}
		})
	}
}

// prepareLog prepares the next log generation as S5's command will
// (03-13b): through the internal prepareGeneration, with a key the backend
// creates and its ca_generation entry signed by the log key in force.
func prepareLog(t *testing.T, e *genEnv) signerdb.CAGeneration {
	t.Helper()
	ctx := context.Background()
	b, _ := installedDocs(t, e.db)
	key, _, err := openKeyInForce(e.be, b, e.gens(t), "log")
	if err != nil {
		t.Fatal(err)
	}
	lw, err := newLogWriter(ctx, e.db, key, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	g, err := prepareGeneration(ctx, lw, e.db, e.be, keystore.RoleLog, "", time.Now)
	if err != nil {
		t.Fatalf("prepare the next log generation: %v", err)
	}
	return g
}

// pubOf parses the key of the stored generation g.
func pubOf(t *testing.T, g signerdb.CAGeneration) ssh.PublicKey {
	t.Helper()
	pub, err := ssh.ParsePublicKey(g.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// rotateDocs returns the root-signed successor of the installed bundle that
// names log generation g.
func rotateDocs(t *testing.T, e *genEnv, g signerdb.CAGeneration) [4][]byte {
	t.Helper()
	return editedSuccessor(t, e.db, setLog(t, g), nil, e.fx.Root)
}

// installRot installs d through be with previous.
func installRot(e *genEnv, be keystore.Backend, d [4][]byte, previous []byte) error {
	_, _, err := InstallBundleWithPrevious(context.Background(), e.db, be, nil, 0, d[0], d[1], d[2], d[3], nil, previous)
	return err
}

// rotate prepares the next log generation and installs a successor naming
// it, with the latest checkpoint as --previous, and returns the generation.
func rotate(t *testing.T, e *genEnv) signerdb.CAGeneration {
	t.Helper()
	g := prepareLog(t, e)
	if err := installRot(e, e.be, rotateDocs(t, e, g), latestCP(t, e)); err != nil {
		t.Fatalf("install of the change to log generation %d: %v", g.Generation, err)
	}
	return g
}

// faultyKey is a key that opens with the public key the backend pins and
// signs through sign. With after set it reports after as its public key
// once the backend has handed it over (its custody read): a key whose
// signatures the note signer's own check accepts, under the key it reports,
// but the bundle's key does not (03-13b).
type faultyKey struct {
	keystore.CAKey
	sign   func(r io.Reader, data []byte) (*ssh.Signature, error)
	after  ssh.PublicKey
	handed atomic.Bool
}

func (k *faultyKey) Custody() keystore.Custody {
	k.handed.Store(true)
	return k.CAKey.Custody()
}

func (k *faultyKey) PublicKey() ssh.PublicKey {
	if k.after != nil && k.handed.Load() {
		return k.after
	}
	return k.CAKey.PublicKey()
}

func (k *faultyKey) Sign(r io.Reader, data []byte) (*ssh.Signature, error) { return k.sign(r, data) }

// faultyBackend is a genBackend that opens the key with fingerprint fp
// through wrap.
type faultyBackend struct {
	*genBackend
	fp   string
	wrap func(keystore.CAKey) keystore.CAKey
}

func (b *faultyBackend) Key(role keystore.Role, fp string) (keystore.CAKey, error) {
	k, err := b.genBackend.Key(role, fp)
	if err == nil && fp == b.fp {
		return b.wrap(k), nil
	}
	return k, err
}

func (b *faultyBackend) KeyAt(role keystore.Role, generation uint32, fp, location string) (keystore.CAKey, error) {
	k, err := b.genBackend.KeyAt(role, generation, fp, location)
	if err == nil && fp == b.fp {
		return b.wrap(k), nil
	}
	return k, err
}

// TestLogKeyRotationInstall (03-13b S6b): install-bundle installs a
// successor naming a newer prepared log generation in one transaction: the
// bundle row, the bundle_install entry whose checkpoint the old key signs
// (the seal), and the log_key_handover entry whose checkpoint the new key
// signs, checked under the bundle's log key before COMMIT. The next start
// signs with the new key and opens no earlier one. Every refusal before the
// transaction writes nothing and leaves a signer that starts on the old
// bundle.
func TestLogKeyRotationInstall(t *testing.T) {
	ctx := context.Background()
	// refused requires err to name name (and to be want, when set), nothing
	// written since before, and, after restore (when set), a start on the
	// old bundle with the log key old.
	refused := func(t *testing.T, e *genEnv, before string, err, want error, name string, old ssh.PublicKey, restore func()) {
		t.Helper()
		if err == nil || (want != nil && !errors.Is(err, want)) || !strings.Contains(err.Error(), name) {
			t.Fatalf("install = %v, want %s", err, name)
		}
		if after := written(t, e); after != before {
			t.Fatalf("the refused install wrote: %s, was %s", after, before)
		}
		if restore != nil {
			restore()
		}
		s, err := startWith(t, e, e.be, false)
		if err != nil {
			t.Fatalf("start on the old bundle: %v", err)
		}
		if !bytes.Equal(s.LogPublicKey().Marshal(), old.Marshal()) {
			t.Fatal("the signer does not start on the old bundle's log key")
		}
	}
	t.Run("install_and_restart_signs_with_new_key", func(t *testing.T) {
		e := newGenEnv(t)
		g := prepareLog(t, e)
		newKey := pubOf(t, g)
		i := e.leaves(t)
		if err := installRot(e, e.be, rotateDocs(t, e, g), latestCP(t, e)); err != nil {
			t.Fatalf("install: %v", err)
		}
		e.be.drop(t, keystore.RoleLog, 1)
		s, err := startWith(t, e, e.be, false)
		if err != nil {
			t.Fatalf("restart with the old key gone: %v", err)
		}
		if !bytes.Equal(s.LogPublicKey().Marshal(), newKey.Marshal()) {
			t.Fatal("the restarted signer's log key is not the new key")
		}
		appendVia(t, s)
		if cp := latestCP(t, e); !opensUnder(cp, newKey) || opensUnder(cp, e.logKey()) {
			t.Fatal("the next checkpoint is not signed by the new key alone")
		}
		export, line, err := exportOf(t, e)
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		if want := []string{string(storedCP(t, e, i+1))}; !slices.Equal(line.Seals, want) {
			t.Fatalf("the export carries %d seals, want the stored checkpoint of size %d", len(line.Seals), i+1)
		}
		rep := verifyExport(t, e, export)
		if !bytes.Equal(rep.CheckpointKey.Marshal(), newKey.Marshal()) || rep.EndsAtChange {
			t.Fatalf("audit names %s as the final checkpoint's signer (ends at change %t), want the new key", ssh.FingerprintSHA256(rep.CheckpointKey), rep.EndsAtChange)
		}
		if n := rep.Counts[tlog.KindLogKeyHandover]; n != 1 {
			t.Fatalf("audit counts %d log_key_handover entries, want 1", n)
		}
	})
	t.Run("start_right_after_install_before_any_append", func(t *testing.T) {
		e := newGenEnv(t)
		g := prepareLog(t, e)
		newKey := pubOf(t, g)
		i := e.leaves(t)
		if err := installRot(e, e.be, rotateDocs(t, e, g), latestCP(t, e)); err != nil {
			t.Fatalf("install: %v", err)
		}
		e.be.drop(t, keystore.RoleLog, 1)
		if _, err := startWith(t, e, e.be, false); err != nil {
			t.Fatalf("start right after the install with the old key gone: %v", err)
		}
		export, line, err := exportOf(t, e)
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		if want := []string{string(storedCP(t, e, i+1))}; !slices.Equal(line.Seals, want) {
			t.Fatalf("the export carries %d seals, want the stored checkpoint of size %d", len(line.Seals), i+1)
		}
		if rep := verifyExport(t, e, export); !bytes.Equal(rep.CheckpointKey.Marshal(), newKey.Marshal()) || rep.EndsAtChange {
			t.Fatalf("audit names %s as the final checkpoint's signer (ends at change %t), want the new key", ssh.FingerprintSHA256(rep.CheckpointKey), rep.EndsAtChange)
		}
	})
	t.Run("install_with_previous_before_change_ok", func(t *testing.T) {
		e := newGenEnv(t)
		before := latestCP(t, e)
		e.mustPrepare(t, keystore.RoleUser)
		g := prepareLog(t, e)
		if err := installRot(e, e.be, rotateDocs(t, e, g), before); err != nil {
			t.Fatalf("install with --previous taken before the change: %v", err)
		}
		s, err := startWith(t, e, e.be, false)
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		if !bytes.Equal(s.LogPublicKey().Marshal(), g.PublicKey) {
			t.Fatal("the signer's log key is not the new key")
		}
	})
	t.Run("two_rotations_ok", func(t *testing.T) {
		e := newGenEnv(t)
		rotate(t, e)
		first := e.leaves(t) - 2
		export1, line1, err := exportOf(t, e)
		if err != nil {
			t.Fatalf("export after the first change: %v", err)
		}
		if len(line1.Seals) != 1 {
			t.Fatalf("the export after the first change carries %d seals, want 1", len(line1.Seals))
		}
		verifyExport(t, e, export1)
		g3 := prepareLog(t, e)
		second := e.leaves(t)
		if err := installRot(e, e.be, rotateDocs(t, e, g3), []byte(line1.Checkpoint)); err != nil {
			t.Fatalf("second install with --previous the export carrying the first seal: %v", err)
		}
		export2, line2, err := exportOf(t, e)
		if err != nil {
			t.Fatalf("export after the second change: %v", err)
		}
		if want := []string{string(storedCP(t, e, first+1)), string(storedCP(t, e, second+1))}; !slices.Equal(line2.Seals, want) {
			t.Fatalf("the final export carries %d seals, want both changes' seals in order", len(line2.Seals))
		}
		if rep := verifyExport(t, e, export2); !bytes.Equal(rep.CheckpointKey.Marshal(), g3.PublicKey) {
			t.Fatal("audit does not name generation 3 as the final checkpoint's signer")
		}
	})
	t.Run("log_rotation_beside_ca_switch_ok", func(t *testing.T) {
		e := newGenEnv(t)
		t0 := time.Now().UTC().Truncate(time.Second).Add(time.Minute)
		u2 := e.mustPrepare(t, keystore.RoleUser)
		if _, err := e.install(editedSuccessor(t, e.db, func(b *trust.Bundle) {
			insertCA(b, nextEntry(t, u2))
			b.IssuedAt = t0.Format(trust.TimeFormat)
		}, nil, e.fx.Root)); err != nil {
			t.Fatalf("ceremony 1: %v", err)
		}
		g := prepareLog(t, e)
		sb, err := e.db.LatestBundle(ctx)
		if err != nil {
			t.Fatal(err)
		}
		prev, err := trust.ParseBundle(sb.Bundle)
		if err != nil {
			t.Fatal(err)
		}
		next, err := trust.BuildSuccessor(prev, sb.Bundle, sb.Policy, trust.SuccessorOptions{
			Roots: prev.Root.Keys, Threshold: prev.Root.Threshold, Policy: sb.Policy,
			IssuedAt: t0.Format(trust.TimeFormat), InstallationID: prev.InstallationID,
			CASwitch: []string{trust.RoleUser}, DrainAllowance: 20 * time.Second,
			LogRotate: &trust.KeyEntry{Key: formatWire(t, g.PublicKey), Alg: g.Alg, Custody: g.Custody},
		})
		if err != nil {
			t.Fatalf("BuildSuccessor: %v", err)
		}
		pol, err := trust.ParsePolicy(sb.Policy)
		if err != nil {
			t.Fatal(err)
		}
		d := docs4(t, next, pol, e.fx.Root)
		i := e.leaves(t)
		_, notes, err := InstallBundleWithPrevious(ctx, e.db, e.be, nil, 0, d[0], d[1], d[2], d[3], fixedClock(t0.Add(20*time.Second)), latestCP(t, e))
		if err != nil {
			t.Fatalf("install of a switch beside a log-key change: %v", err)
		}
		if len(notes) != 1 || notes[0].Role != trust.RoleUser {
			t.Fatalf("the install bound %d drains, want the user switch", len(notes))
		}
		if n := e.leaves(t); n != i+2 {
			t.Fatalf("%d leaves after the install, want %d", n, i+2)
		}
		export, line, err := exportOf(t, e)
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		if want := []string{string(storedCP(t, e, i+1))}; !slices.Equal(line.Seals, want) {
			t.Fatalf("the export carries %d seals, want the change's", len(line.Seals))
		}
		if rep := verifyExport(t, e, export); !bytes.Equal(rep.CheckpointKey.Marshal(), g.PublicKey) {
			t.Fatal("audit does not name the new key as the final checkpoint's signer")
		}
	})
	t.Run("install_appends_seal_and_handover", func(t *testing.T) {
		e := newGenEnv(t)
		g := prepareLog(t, e)
		newKey := pubOf(t, g)
		i := e.leaves(t)
		d := rotateDocs(t, e, g)
		rb := newRouteBackend(e.be)
		if err := installRot(e, rb, d, latestCP(t, e)); err != nil {
			t.Fatalf("install: %v", err)
		}
		if n := e.leaves(t); n != i+2 {
			t.Fatalf("%d leaves after the install, want %d", n, i+2)
		}
		for _, o := range rb.opens(keystore.RoleLog) {
			if !o.keyAt || (o.generation != 1 && o.generation != g.Generation) {
				t.Fatalf("the install opened the log key as %+v, want KeyAt at generation 1 or %d", o, g.Generation)
			}
		}
		var leaves []tlog.Leaf
		if err := e.db.ForEachLeaf(ctx, func(_ uint64, leaf []byte) error {
			l, err := tlog.DecodeLeaf(leaf)
			leaves = append(leaves, l)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		leaves = leaves[i:]
		if len(leaves) != 2 || leaves[0].Kind != tlog.KindBundleInstall || leaves[1].Kind != tlog.KindLogKeyHandover {
			t.Fatalf("the install appended %d leaves, want a bundle_install and a log_key_handover entry", len(leaves))
		}
		b, err := trust.ParseBundle(d[0])
		if err != nil {
			t.Fatal(err)
		}
		h, err := tlog.DecodeLogKeyHandoverBody(leaves[1].Body)
		if err != nil {
			t.Fatal(err)
		}
		if h.BundleVersion != b.Version || !bytes.Equal(h.OldKey, e.logKey().Marshal()) || !bytes.Equal(h.NewKey, g.PublicKey) {
			t.Fatalf("the handover names v%d from %s to %s, want v%d from the old key to the new key", h.BundleVersion, fingerprintOfWire(h.OldKey), fingerprintOfWire(h.NewKey), b.Version)
		}
		seal := storedCP(t, e, i+1)
		if !opensUnder(seal, e.logKey()) || opensUnder(seal, newKey) {
			t.Fatal("the bundle_install entry's checkpoint is not the old key's alone")
		}
		_, line, err := exportOf(t, e)
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		if !slices.Equal(line.Seals, []string{string(seal)}) {
			t.Fatal("export-log does not write the stored seal")
		}
		latest := latestCP(t, e)
		if !bytes.Equal(latest, storedCP(t, e, i+2)) || !opensUnder(latest, newKey) || opensUnder(latest, e.logKey()) {
			t.Fatal("the handover's checkpoint is not the latest, signed by the new key alone")
		}
	})
	t.Run("old_key_unavailable_refused", func(t *testing.T) {
		e := newGenEnv(t)
		g := prepareLog(t, e)
		d, prev := rotateDocs(t, e, g), latestCP(t, e)
		e.be.drop(t, keystore.RoleLog, 1)
		before := written(t, e)
		refused(t, e, before, installRot(e, e.be, d, prev), ErrBundleKeyUnavailable, "generation 1", e.logKey(), func() { hold(e, e.fx.Roles[keystore.RoleLog]) })
	})
	t.Run("new_key_not_a_stored_generation_refused", func(t *testing.T) {
		e := newGenEnv(t)
		g, _ := newLogGen(t, e, true)
		d, prev := rotateDocs(t, e, g), latestCP(t, e)
		before := written(t, e)
		refused(t, e, before, installRot(e, e.be, d, prev), ErrBundleInstall, "log_key_not_newer", e.logKey(), nil)
	})
	t.Run("new_key_earlier_generation_refused", func(t *testing.T) {
		// Generation 3 is installed, skipping the prepared generation 2: a
		// change back to 2 or to 1 is refused.
		e := newGenEnv(t)
		g2 := prepareLog(t, e)
		g3 := prepareLog(t, e)
		if err := installRot(e, e.be, rotateDocs(t, e, g3), latestCP(t, e)); err != nil {
			t.Fatalf("install of generation 3: %v", err)
		}
		for _, g := range []signerdb.CAGeneration{g2, logGenRow(t, e, 1)} {
			d, prev := rotateDocs(t, e, g), latestCP(t, e)
			before := written(t, e)
			err := installRot(e, e.be, d, prev)
			refused(t, e, before, err, ErrBundleInstall, "log_key_not_newer", pubOf(t, g3), nil)
			if !strings.Contains(err.Error(), fmt.Sprintf("generation %d", g.Generation)) || !strings.Contains(err.Error(), "generation 3") {
				t.Fatalf("the refusal does not name generations %d and 3: %v", g.Generation, err)
			}
		}
	})
	t.Run("new_key_unopenable_refused", func(t *testing.T) {
		e := newGenEnv(t)
		g := prepareLog(t, e)
		d, prev := rotateDocs(t, e, g), latestCP(t, e)
		e.be.drop(t, keystore.RoleLog, g.Generation)
		before := written(t, e)
		refused(t, e, before, installRot(e, e.be, d, prev), nil, "rotated_key_unavailable", e.logKey(), nil)
	})
	t.Run("new_key_signature_fails_refused", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			swap bool
		}{
			{"signs_with_another_key", false},
			{"reports_another_key_after_open", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newGenEnv(t)
				g := prepareLog(t, e)
				other := newEd25519(t)
				fb := &faultyBackend{genBackend: e.be, fp: fingerprintOfWire(g.PublicKey), wrap: func(k keystore.CAKey) keystore.CAKey {
					fk := &faultyKey{CAKey: k, sign: other.Sign}
					if tc.swap {
						fk.after = other.PublicKey()
					}
					return fk
				}}
				d, prev := rotateDocs(t, e, g), latestCP(t, e)
				before := written(t, e)
				refused(t, e, before, installRot(e, fb, d, prev), nil, "rotated_key_unavailable", e.logKey(), nil)
			})
		}
	})
	t.Run("previous_missing_refused", func(t *testing.T) {
		e := newGenEnv(t)
		g := prepareLog(t, e)
		d := rotateDocs(t, e, g)
		before := written(t, e)
		refused(t, e, before, installRot(e, e.be, d, nil), ErrInstallPreviousRequired, "log-key change", e.logKey(), nil)
	})
	t.Run("previous_under_wrong_key_refused", func(t *testing.T) {
		e := newGenEnv(t)
		g := prepareLog(t, e)
		d := rotateDocs(t, e, g)
		nk, err := e.be.Key(keystore.RoleLog, fingerprintOfWire(g.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		prev := signedBy(t, e, nk, e.leaves(t))
		before := written(t, e)
		refused(t, e, before, installRot(e, e.be, d, prev), ErrInstallPreviousInvalid, "install_previous_invalid", e.logKey(), nil)
	})
	t.Run("install_is_one_transaction", func(t *testing.T) {
		// The new key opens but fails on the handover's checkpoint, after
		// the bundle row, the bundle_install entry and its seal were written
		// in the transaction: none of them is committed.
		e := newGenEnv(t)
		g := prepareLog(t, e)
		fb := &faultyBackend{genBackend: e.be, fp: fingerprintOfWire(g.PublicKey), wrap: func(k keystore.CAKey) keystore.CAKey {
			return &faultyKey{CAKey: k, sign: func(io.Reader, []byte) (*ssh.Signature, error) { return nil, errors.New("the device refused to sign") }}
		}}
		d, prev := rotateDocs(t, e, g), latestCP(t, e)
		before := written(t, e)
		refused(t, e, before, installRot(e, fb, d, prev), nil, "rotated_key_unavailable", e.logKey(), nil)
	})
	t.Run("doctor_after_rotation_reports_log_ok", func(t *testing.T) {
		// Doctor's checks read and open no key: the old key may be gone.
		e := newGenEnv(t)
		g := rotate(t, e)
		e.be.drop(t, keystore.RoleLog, 1)
		pub, err := LogKeyInForce(ctx, e.db)
		if err != nil || !bytes.Equal(pub.Marshal(), g.PublicKey) {
			t.Fatalf("LogKeyInForce = %v, %v; want the new key", pub, err)
		}
		if err := CheckLog(ctx, e.db, pub); err != nil {
			t.Fatalf("CheckLog: %v", err)
		}
		if acc, err := LogDrain(ctx, e.db, pub); err != nil || acc == nil {
			t.Fatalf("LogDrain = %v, %v", acc, err)
		}
		if err := CheckTrust(ctx, e.db); err != nil {
			t.Fatalf("CheckTrust: %v", err)
		}
	})
	t.Run("start_new_key_unopenable_refused", func(t *testing.T) {
		// The old key is held, and the start neither opens nor signs with it.
		e := newGenEnv(t)
		g := rotate(t, e)
		e.be.drop(t, keystore.RoleLog, g.Generation)
		rb := newRouteBackend(e.be)
		before := written(t, e)
		_, err := startWith(t, e, rb, false)
		if !errors.Is(err, ErrBundleKeyUnavailable) || !strings.Contains(err.Error(), fmt.Sprintf("generation %d", g.Generation)) {
			t.Fatalf("start with the new key gone = %v, want bundle_key_unavailable naming generation %d", err, g.Generation)
		}
		for _, o := range rb.opens(keystore.RoleLog) {
			if o.generation != g.Generation {
				t.Fatalf("the refused start opened log generation %d, want only generation %d", o.generation, g.Generation)
			}
		}
		if after := written(t, e); after != before {
			t.Fatalf("the refused start wrote: %s, was %s", after, before)
		}
	})
	t.Run("status_reports_log_key_in_force", func(t *testing.T) {
		e := newGenEnv(t)
		g := rotate(t, e)
		s, err := startWith(t, e, e.be, false)
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		if got, want := statusFingerprint(t, s, "log"), fingerprintOfWire(g.PublicKey); got != want {
			t.Fatalf("Status reports the log key %s, want the new key %s", got, want)
		}
	})
	t.Run("prepare_exported_still_refuses_log", func(t *testing.T) {
		e := newGenEnv(t)
		before := written(t, e)
		if _, err := PrepareGeneration(ctx, e.db, e.be, keystore.RoleLog, "", nil); !errors.Is(err, ErrRotationRole) {
			t.Fatalf("PrepareGeneration(log) = %v, want rotation_role_not_supported", err)
		}
		if _, err := RetireKeys(ctx, e.db, e.be, keystore.RoleLog); !errors.Is(err, ErrRotationRole) {
			t.Fatalf("RetireKeys(log) = %v, want rotation_role_not_supported", err)
		}
		if after := written(t, e); after != before {
			t.Fatalf("the refused prepare or retire-key wrote: %s, was %s", after, before)
		}
	})
}
