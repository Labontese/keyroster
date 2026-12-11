//go:build linux

package signer

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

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
				putInForce(t, e, setLog(t, foreign))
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
// stored later generation as its ops or log key passes the chain rule and
// is still refused by the signer, by the generation change, with nothing
// written; the signer starts on the old bundle. A valid --previous (the
// latest checkpoint) changes nothing.
func TestInstallStillRefusesKeyChange(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		role     keystore.Role
		previous bool
	}{
		{"log_key_change_refused", keystore.RoleLog, false},
		{"ops_key_change_refused", keystore.RoleOps, false},
		{"log_key_change_with_previous_refused", keystore.RoleLog, true},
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
