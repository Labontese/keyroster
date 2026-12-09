//go:build linux

package signer

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/keyroster/internal/cert"
	"github.com/Labontese/keyroster/internal/directory"
	"github.com/Labontese/keyroster/internal/keystore"
	"github.com/Labontese/keyroster/internal/keystore/software"
	"github.com/Labontese/keyroster/internal/signerdb"
	"github.com/Labontese/keyroster/internal/tlog"
	"github.com/Labontese/keyroster/internal/trust"
	"github.com/Labontese/keyroster/internal/wire"
)

// emergencyDocsDB returns the root-signed emergency successor of the
// bundle installed in db for role, built by trust.BuildSuccessor at
// issuedAt with the installed policy unchanged, signed by root: fresh, when
// given, becomes the role's active entry; otherwise the role's next entry
// is promoted (03-13).
func emergencyDocsDB(t *testing.T, db *signerdb.DB, root ssh.Signer, issuedAt time.Time, role string, fresh *signerdb.CAGeneration) [4][]byte {
	t.Helper()
	sb, err := db.LatestBundle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	prev, err := trust.ParseBundle(sb.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	em := trust.CAEmergency{Role: role}
	if fresh != nil {
		e := nextEntry(t, *fresh)
		em.Fresh = &e
	}
	next, err := trust.BuildSuccessor(prev, sb.Bundle, sb.Policy, trust.SuccessorOptions{
		Roots: prev.Root.Keys, Threshold: prev.Root.Threshold, Policy: sb.Policy,
		IssuedAt: issuedAt.UTC().Format(trust.TimeFormat), InstallationID: prev.InstallationID,
		CAEmergency: []trust.CAEmergency{em},
	})
	if err != nil {
		t.Fatalf("BuildSuccessor: %v", err)
	}
	pol, err := trust.ParsePolicy(sb.Policy)
	if err != nil {
		t.Fatal(err)
	}
	return docs4(t, next, pol, root)
}

// prepare prepares the next generation of each of roles, in order, with
// the signer stopped, and starts it again on the kit's backend; no
// ceremony follows (03-13).
func (k *swKit) prepare(t *testing.T, roles ...keystore.Role) []signerdb.CAGeneration {
	t.Helper()
	var gens []signerdb.CAGeneration
	k.stopped(t, func(db *signerdb.DB) {
		for _, r := range roles {
			g, err := PrepareGeneration(context.Background(), db, k.gb, r, "", k.clk.Now)
			if err != nil {
				t.Fatalf("PrepareGeneration(%s): %v", r, err)
			}
			gens = append(gens, g)
		}
	})
	return gens
}

// emergency installs, at a ceremony time and without the log's
// checkpoint (no --previous), the emergency successor of role that
// emergencyDocsDB builds, and requires that it installs with no drain note
// and that the signer starts again on the kit's backend (03-13).
func (k *swKit) emergency(t *testing.T, role string, fresh *signerdb.CAGeneration) {
	t.Helper()
	at := k.ceremonyTime(t)
	notes, err := k.install(t, emergencyDocsDB(t, k.e.db, k.e.fx.Root, at, role, fresh), false)
	if err != nil {
		t.Fatalf("the emergency install: %v", err)
	}
	if len(notes) != 0 {
		t.Fatalf("drain notes %+v after an emergency install, want none", notes)
	}
}

// freshUser prepares user generation 2 and installs the user emergency
// that makes it active, generation 1 retired, and returns generation 2
// (03-13).
func freshUser(t *testing.T, k *swKit) signerdb.CAGeneration {
	t.Helper()
	g := k.prepare(t, keystore.RoleUser)[0]
	k.emergency(t, trust.RoleUser, &g)
	return g
}

// keyRevoke is a key revocation of key, created now on re's clock with a
// fresh request ID and signed by re's first admin (03-13).
func keyRevoke(t *testing.T, re *revokeEnv, key []byte) *wire.RevokeRequest {
	t.Helper()
	req := &wire.RevokeRequest{InstallationID: re.fx.InstallationID, Target: wire.TargetKey, Key: key, CreatedAt: uint64(re.clock.Now().Unix()), Reason: "test"} //nolint:gosec // G115: after 1970
	if _, err := rand.Read(req.RequestID[:]); err != nil {
		t.Fatal(err)
	}
	return re.signed(req, re.fx.Admins[0])
}

// requireIssuesWith issues a user certificate through k's signer and
// requires that the key of gen signed it (03-13).
func requireIssuesWith(t *testing.T, k *swKit, gen []byte) {
	t.Helper()
	c := k.issueAdmin(t, wire.CARoleUser, 600)
	if !bytes.Equal(c.SignatureKey.Marshal(), gen) {
		t.Fatalf("the certificate is signed by %s, want %s", ssh.FingerprintSHA256(c.SignatureKey), fingerprintOfWire(gen))
	}
}

// TestEmergencyInstall (03-13): the signer installs an emergency successor
// of either shape without --previous, starts with the retired key still
// held and with its key file gone, and signs with the new key; a serial
// revocation made before the install stays in the KRL it publishes after
// it. A key revocation of a retired or draining CA key is accepted, and one
// of the active or a next CA key, or of a prepared key that the bundle
// does not name retired or draining (of any role, an abandoned one
// included), is refused key_is_ca_of_this_installation, the generations
// read in the revoke transaction. Machine and probe issuance still refuse
// the retired CA key as a subject key.
func TestEmergencyInstall(t *testing.T) {
	t.Run("fresh_installs_and_issues_with_new_key", func(t *testing.T) {
		re := newRevokeEnv(t, 1, 1, testInstallationID)
		k := newSwKit(re)
		re.revokeAny(t, &wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: re.serial})
		g1 := re.fx.Roles[keystore.RoleUser].PublicKey().Marshal()
		g := freshUser(t, k)
		b, _ := installedDocs(t, k.e.db)
		if b.Version != 2 || trust.ActiveCA(b, trust.RoleUser).Generation != 2 || caEntry(t, b, trust.RoleUser).State != "retired" {
			t.Fatalf("installed bundle v%d with active user generation %d and user generation 1 %s, want v2, generation 2 and retired",
				b.Version, trust.ActiveCA(b, trust.RoleUser).Generation, caEntry(t, b, trust.RoleUser).State)
		}
		requireIssuesWith(t, k, g.PublicKey)
		// A KRL published after the install is still built from every row
		// (03-03): a key revocation publishes one, and it lists the serial
		// revoked before the install.
		other := newKeyWire(t)
		re.revokeAny(t, &wire.RevokeRequest{Target: wire.TargetKey, Key: other})
		if p := k.e.parsedKRL(t); !p.RevokesSerial(g1, re.serial) || !p.RevokesKey(other) {
			t.Fatalf("the KRL published after the emergency install lacks serial %d under user generation 1 or the key revoked after it", re.serial)
		}
	})
	t.Run("next_promoted_installs_without_previous", func(t *testing.T) {
		k := newSwKit(newRevokeEnv(t, 1, 1, testInstallationID))
		gens := k.ceremony1(t, k.ceremonyTime(t), keystore.RoleUser)
		k.emergency(t, trust.RoleUser, nil)
		b, _ := installedDocs(t, k.e.db)
		if a := trust.ActiveCA(b, trust.RoleUser); a.Generation != 2 || a.Key != formatWire(t, gens[0].PublicKey) {
			t.Fatalf("the active user entry is generation %d (%s), want the promoted generation 2", a.Generation, a.Key)
		}
		requireIssuesWith(t, k, gens[0].PublicKey)
	})
	t.Run("held_retired_key_does_not_stop_start", func(t *testing.T) {
		k := newSwKit(newRevokeEnv(t, 1, 1, testInstallationID))
		g := freshUser(t, k)
		fp1 := ssh.FingerprintSHA256(k.e.fx.Roles[keystore.RoleUser].PublicKey())
		if !k.gb.held(fp1) {
			t.Fatalf("the backend no longer holds the retired key %s", fp1)
		}
		if err := k.start(t, k.gb); err != nil {
			t.Fatalf("start with the retired key %s held: %v", fp1, err)
		}
		requireIssuesWith(t, k, g.PublicKey)
	})
	t.Run("retired_key_file_deleted_start_and_sign", func(t *testing.T) {
		// The software backend's file check over a state directory whose
		// generation-1 user key file is removed; the double drops that key
		// too, so a start that opened the retired key would fail.
		k := newSwKit(newRevokeEnv(t, 1, 1, testInstallationID))
		g := freshUser(t, k)
		dir := t.TempDir()
		file := filepath.Join(dir, "software", "user.age")
		if err := os.Mkdir(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("generation 1"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		k.gb.drop(t, keystore.RoleUser, 1)
		if held, err := software.GenerationHeld(dir, keystore.RoleUser, 1); err != nil || held {
			t.Fatalf("the software backend holds generation 1 of user: %t, %v; want the file gone", held, err)
		}
		if err := k.start(t, softwareHolds{genBackend: k.gb, stateDir: dir}); err != nil {
			t.Fatalf("start with the retired key's file gone: %v", err)
		}
		requireIssuesWith(t, k, g.PublicKey)
	})
	t.Run("installation_keys_keep_retired", func(t *testing.T) {
		k := newSwKit(newRevokeEnv(t, 1, 1, testInstallationID))
		freshUser(t, k)
		g1 := k.e.fx.Roles[keystore.RoleUser].PublicKey()
		if !k.e.s.installationKeys[string(g1.Marshal())] {
			t.Fatalf("the signer's installation keys lack the retired user CA key %s", ssh.FingerprintSHA256(g1))
		}
	})
	t.Run("revoke_retired_ca_key_accepted", func(t *testing.T) {
		re := newRevokeEnv(t, 1, 1, testInstallationID)
		k := newSwKit(re)
		freshUser(t, k)
		g1 := re.fx.Roles[keystore.RoleUser].PublicKey().Marshal()
		re.revokeAny(t, &wire.RevokeRequest{Target: wire.TargetKey, Key: g1})
		if !k.e.parsedKRL(t).RevokesKey(g1) {
			t.Fatal("the published KRL does not list the retired user CA key")
		}
		if err := k.audit(t); err != nil {
			t.Fatalf("audit of the revocation of the retired key: %v", err)
		}
	})
	t.Run("revoke_new_active_key_refused", func(t *testing.T) {
		re := newRevokeEnv(t, 1, 1, testInstallationID)
		g := freshUser(t, newSwKit(re))
		re.refusedRevoke(keyRevoke(t, re, g.PublicKey), "key_is_ca_of_this_installation")
	})
	t.Run("revoke_next_ca_key_refused", func(t *testing.T) {
		re := newRevokeEnv(t, 1, 1, testInstallationID)
		k := newSwKit(re)
		gens := k.ceremony1(t, k.ceremonyTime(t), keystore.RoleUser)
		re.refusedRevoke(keyRevoke(t, re, gens[0].PublicKey), "key_is_ca_of_this_installation")
	})
	t.Run("revoke_draining_ca_key_accepted", func(t *testing.T) {
		re := newRevokeEnv(t, 1, 1, testInstallationID)
		k := newSwKit(re)
		at := k.ceremonyTime(t)
		k.ceremony1(t, at, keystore.RoleUser)
		k.at(t, at.Add(10*time.Second))
		if _, err := k.install(t, k.switchDocs(t, at, 0, trust.RoleUser), true); err != nil {
			t.Fatalf("the switch install: %v", err)
		}
		b, _ := installedDocs(t, k.e.db)
		if caEntry(t, b, trust.RoleUser).State != "draining" {
			t.Fatalf("user generation 1 is %s after the switch, want draining", caEntry(t, b, trust.RoleUser).State)
		}
		g1 := re.fx.Roles[keystore.RoleUser].PublicKey().Marshal()
		re.revokeAny(t, &wire.RevokeRequest{Target: wire.TargetKey, Key: g1})
		if !k.e.parsedKRL(t).RevokesKey(g1) {
			t.Fatal("the published KRL does not list the draining user CA key")
		}
		if err := k.audit(t); err != nil {
			t.Fatalf("audit of the revocation of the draining key: %v", err)
		}
	})
	t.Run("revoke_prepared_key_refused", func(t *testing.T) {
		re := newRevokeEnv(t, 1, 1, testInstallationID)
		k := newSwKit(re)
		g := k.prepare(t, keystore.RoleUser)[0]
		re.refusedRevoke(keyRevoke(t, re, g.PublicKey), "key_is_ca_of_this_installation")
		if err := k.audit(t); err != nil {
			t.Fatalf("audit after the refusal: %v", err)
		}
	})
	t.Run("revoke_abandoned_prepared_key_refused", func(t *testing.T) {
		// Generations 2 and 3 are prepared and the emergency makes 3
		// active: 2, older than the active one, is named by no bundle.
		re := newRevokeEnv(t, 1, 1, testInstallationID)
		k := newSwKit(re)
		gens := k.prepare(t, keystore.RoleUser, keystore.RoleUser)
		k.emergency(t, trust.RoleUser, &gens[1])
		re.refusedRevoke(keyRevoke(t, re, gens[0].PublicKey), "key_is_ca_of_this_installation")
	})
	t.Run("revoke_prepared_key_of_other_role_refused", func(t *testing.T) {
		re := newRevokeEnv(t, 1, 1, testInstallationID)
		g := newSwKit(re).prepare(t, keystore.RoleHost)[0]
		re.refusedRevoke(keyRevoke(t, re, g.PublicKey), "key_is_ca_of_this_installation")
	})
	t.Run("retired_ca_key_machine_refused", func(t *testing.T) {
		// The directory first: m.restart starts the signer on the env's
		// own backend, which lacks the kit's new generation.
		m := newMachineEnv(t)
		mk := newSwKit(m.revokeEnv)
		old := m.fx.Roles[keystore.RoleUser]
		doc, sigs := m.machineDirectory(t, func(d *directory.Directory) {
			d.Machines = append(d.Machines, directory.Machine{Name: "olduser", Key: trust.FormatKey(old.PublicKey()), Roles: []string{"deploy"},
				MaxTTLSeconds: 3600, Status: directory.StatusActive})
		})
		m.seedDirectory(t, doc, sigs)
		m.docs = append(m.docs, doc)
		m.restart(t)
		freshUser(t, mk)
		m.refusedMachine(t, m.machineReq(old, "olduser"), "machine_key_unusable", wire.CodeRefused)
	})
	t.Run("retired_ca_key_probe_refused", func(t *testing.T) {
		h := newHostEnv(t, 90)
		old := h.fx.Roles[keystore.RoleUser]
		freshUser(t, newSwKit(h.revokeEnv))
		r, _ := h.probeReq(h.ed, "web1", true)
		r.ProbeKey = old.PublicKey().Marshal()
		h.refusedProbe(t, h.probeSign(r, h.ed, old, wire.ProbePoPNamespace, wire.ProbePoPNamespace), "probe_key_unusable", wire.CodeRefused)
	})
}

// TestEmergencyPrepare (03-13): prepare refuses a key that this signer's
// KRL revokes by key (rotation_key_revoked) and writes no generation row
// and no leaf, and another key still prepares.
func TestEmergencyPrepare(t *testing.T) {
	// revokedKit revokes a fresh key, no key of the installation, by key
	// through the running signer and returns the kit and that key.
	revokedKit := func(t *testing.T) (*swKit, ssh.Signer) {
		t.Helper()
		re := newRevokeEnv(t, 1, 1, testInstallationID)
		k := newSwKit(re)
		s := newEd25519(t)
		re.revokeAny(t, &wire.RevokeRequest{Target: wire.TargetKey, Key: s.PublicKey().Marshal()})
		return k, s
	}
	// prepareHeld places s in the kit's generation backend and prepares it
	// as the next user generation with its fingerprint, the signer stopped
	// on db.
	prepareHeld := func(k *swKit, db *signerdb.DB, s ssh.Signer) (signerdb.CAGeneration, error) {
		fp := ssh.FingerprintSHA256(s.PublicKey())
		k.gb.mu.Lock()
		k.gb.keys[fp] = s
		k.gb.mu.Unlock()
		return PrepareGeneration(context.Background(), db, k.gb, keystore.RoleUser, fp, k.clk.Now)
	}
	rowCount := func(t *testing.T, db *signerdb.DB) int {
		t.Helper()
		gens, err := db.CAGenerations(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return len(gens)
	}
	t.Run("revoked_key_refused", func(t *testing.T) {
		k, s := revokedKit(t)
		k.stopped(t, func(db *signerdb.DB) {
			leaves, rows := leafCount(t, db), rowCount(t, db)
			_, err := prepareHeld(k, db, s)
			if !errors.Is(err, ErrKeyRevoked) || !strings.Contains(err.Error(), "rotation_key_revoked") {
				t.Fatalf("PrepareGeneration of a key revoked by key = %v, want rotation_key_revoked", err)
			}
			if n := leafCount(t, db); n != leaves {
				t.Fatalf("%d leaves after the refusal, want %d", n, leaves)
			}
			if n := rowCount(t, db); n != rows {
				t.Fatalf("%d generation rows after the refusal, want %d", n, rows)
			}
		})
		if err := k.audit(t); err != nil {
			t.Fatalf("audit after the refusal: %v", err)
		}
	})
	t.Run("other_key_prepares", func(t *testing.T) {
		k, _ := revokedKit(t)
		k.stopped(t, func(db *signerdb.DB) {
			g, err := prepareHeld(k, db, newEd25519(t))
			if err != nil || g.Generation != 2 {
				t.Fatalf("PrepareGeneration of another key = generation %d, %v; want generation 2", g.Generation, err)
			}
		})
	})
}

// TestEmergencyHostCert (03-13): after an emergency install of the host CA,
// a host key's new request inside its latest certificate's window gets a
// certificate of the new key, and a second request inside that
// certificate's window gets it back; under one key the window holds as
// before. A certificate a recovery carried keeps its window against a new
// key only while the installed bundle trusts the key that signed it: one
// of the retired key lifts it, one of a draining key keeps it, and a
// certificate issued after a carried one lifts it after a switch.
func TestEmergencyHostCert(t *testing.T) {
	// replaced issues c1 to web1's key, then 10 s later, with the signer
	// stopped, prepares host generation 2 and installs the emergency that
	// makes it active, and issues again inside c1's window: it requires c2
	// signed by generation 2's key, with a serial and a leaf index above
	// c1's, and returns the env, the kit, c2 and its response.
	replaced := func(t *testing.T) (*hostEnv, *swKit, *ssh.Certificate, *wire.IssueResponse) {
		t.Helper()
		h := newHostEnv(t, 90)
		k := newSwKit(h.revokeEnv)
		c1, r1 := h.mustHost(h.hostReq(h.ed, "web1"))
		h.tickTo(issuedSecs(c1) + 10)
		g := k.prepare(t, keystore.RoleHost)[0]
		k.emergency(t, trust.RoleHost, &g)
		c2, r2 := h.mustHost(h.hostReq(h.ed, "web1"))
		if !bytes.Equal(c2.SignatureKey.Marshal(), g.PublicKey) {
			t.Fatalf("the certificate %d s after c1, after the host CA change, is signed by %s, want generation 2's key %s",
				issuedSecs(c2)-issuedSecs(c1), ssh.FingerprintSHA256(c2.SignatureKey), fingerprintOfWire(g.PublicKey))
		}
		if r2.Serial <= r1.Serial || r2.LeafIndex <= r1.LeafIndex {
			t.Fatalf("c2 has serial %d and leaf %d, want both above c1's serial %d and leaf %d", r2.Serial, r2.LeafIndex, r1.Serial, r1.LeafIndex)
		}
		return h, k, c2, r2
	}
	t.Run("new_key_issues_inside_old_window", func(t *testing.T) {
		_, k, _, _ := replaced(t)
		if err := k.audit(t); err != nil {
			t.Fatalf("audit of the host certificate of the new key: %v", err)
		}
	})
	t.Run("second_inside_new_window_redelivered", func(t *testing.T) {
		h, k, c2, r2 := replaced(t)
		before := h.leafCount(tlog.KindHostIssue)
		h.tickTo(issuedSecs(c2) + 10)
		c3, r3 := h.mustHost(h.hostReq(h.ed, "web1"))
		if !bytes.Equal(c3.Marshal(), c2.Marshal()) || r3.Serial != r2.Serial || r3.LeafIndex != r2.LeafIndex {
			t.Fatalf("a new request 10 s after c2 got serial %d and leaf %d, want c2 back (serial %d, leaf %d)", r3.Serial, r3.LeafIndex, r2.Serial, r2.LeafIndex)
		}
		if n := h.leafCount(tlog.KindHostIssue); n != before {
			t.Fatalf("%d host_issue leaves after the re-delivery, want %d", n, before)
		}
		if err := k.audit(t); err != nil {
			t.Fatalf("audit after the re-delivery: %v", err)
		}
	})
	// carry has a recovery carry a certificate of web1's key with c's
	// principals and key ID but serial ser, signed by ca and issued at the
	// second issued for 90 s, and returns it (03-13).
	carry := func(t *testing.T, h *hostEnv, c *ssh.Certificate, ser uint64, ca ssh.Signer, issued uint64) *ssh.Certificate {
		t.Helper()
		kid, err := cert.ParseKeyID(c.KeyId)
		if err != nil {
			t.Fatal(err)
		}
		kid.Serial, kid.Request = ser, strings.Repeat("ef", 16)
		carried, err := cert.Build(cert.Request{Profile: cert.Profile{CertType: ssh.HostCert, MaxTTL: time.Hour}, Subject: h.ed.PublicKey(),
			Principals: c.ValidPrincipals, Now: time.Unix(int64(issued), 0), ValidFor: 90 * time.Second, Serial: ser, KeyID: kid}, //nolint:gosec // G115: test times
			ca, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		h.recover(t, h.recoveryRequest(t, nil, []wire.RecoveredCertificate{{Cert: carried.Marshal()}}, nil))
		return carried
	}
	// switchHost prepares host generation 2 and installs, at the next whole
	// second and 10 s later, the successor that adds it as next and the
	// switch that makes it active and generation 1 draining (03-13).
	switchHost := func(t *testing.T, k *swKit) {
		t.Helper()
		at := k.ceremonyTime(t)
		k.ceremony1(t, at, keystore.RoleHost)
		k.at(t, at.Add(10*time.Second))
		if _, err := k.install(t, k.switchDocs(t, at, 0, trust.RoleHost), true); err != nil {
			t.Fatalf("the host switch install: %v", err)
		}
	}
	t.Run("carried_retired_key_cert_new_key_at_once", func(t *testing.T) {
		// A recovery carries a certificate of web1's key signed by the
		// retired host CA key, with a serial above c2's; it becomes the
		// latest, but a host agent refuses a certificate of a retired key,
		// so a request 10 s after c2 gets one of the new key, and a request
		// 10 s after that gets it back (03-13).
		h, k, c2, _ := replaced(t)
		ser := c2.Serial + 1
		carry(t, h, c2, ser, h.fx.Roles[keystore.RoleHost], issuedSecs(c2))
		before := h.leafCount(tlog.KindHostIssue)
		h.tickTo(issuedSecs(c2) + 10)
		c3, r3 := h.mustHost(h.hostReq(h.ed, "web1"))
		if !bytes.Equal(c3.SignatureKey.Marshal(), c2.SignatureKey.Marshal()) || r3.Serial <= ser {
			t.Fatalf("a request 10 s after c2, after a recovery carried a certificate of the retired host CA key, got serial %d signed by %s, want a new certificate of generation 2's key %s with a serial above %d",
				r3.Serial, ssh.FingerprintSHA256(c3.SignatureKey), ssh.FingerprintSHA256(c2.SignatureKey), ser)
		}
		if n := h.leafCount(tlog.KindHostIssue); n != before+1 {
			t.Fatalf("%d host_issue leaves after the new certificate, want %d", n, before+1)
		}
		h.tickTo(issuedSecs(c3) + 10)
		c4, r4 := h.mustHost(h.hostReq(h.ed, "web1"))
		if !bytes.Equal(c4.Marshal(), c3.Marshal()) || r4.Serial != r3.Serial {
			t.Fatalf("a request 10 s after c3 got serial %d, want c3 back (serial %d)", r4.Serial, r3.Serial)
		}
		if err := k.audit(t); err != nil {
			t.Fatalf("audit after the new certificate: %v", err)
		}
	})
	t.Run("carried_draining_key_cert_redelivered", func(t *testing.T) {
		// After a switch of the host CA, a recovery carries a certificate
		// of web1's key signed by the draining key, which a host agent
		// still accepts, with a serial above c1's; it becomes the latest
		// and keeps its window against the new key, so a request 10 s
		// later gets it back (03-13).
		h := newHostEnv(t, 90)
		k := newSwKit(h.revokeEnv)
		c1, _ := h.mustHost(h.hostReq(h.ed, "web1"))
		h.tickTo(issuedSecs(c1) + 10)
		switchHost(t, k)
		now := uint64(k.now().Unix()) //nolint:gosec // G115: after 1970
		ser := c1.Serial + 1
		carried := carry(t, h, c1, ser, h.fx.Roles[keystore.RoleHost], now)
		before := h.leafCount(tlog.KindHostIssue)
		h.tickTo(now + 10)
		c2, r2 := h.mustHost(h.hostReq(h.ed, "web1"))
		if !bytes.Equal(c2.Marshal(), carried.Marshal()) || r2.Serial != ser {
			t.Fatalf("a request 10 s after a recovery carried a certificate of the draining host CA key got serial %d signed by %s, want the carried certificate back (serial %d)",
				r2.Serial, ssh.FingerprintSHA256(c2.SignatureKey), ser)
		}
		if n := h.leafCount(tlog.KindHostIssue); n != before {
			t.Fatalf("%d host_issue leaves after the re-delivery, want %d", n, before)
		}
		if err := k.audit(t); err != nil {
			t.Fatalf("audit after the re-delivery: %v", err)
		}
	})
	t.Run("carried_then_issued_then_switch_lifts_once", func(t *testing.T) {
		// A recovery carries a certificate of web1's key signed by the
		// active host CA key; 40 s later, past its window, a request gets a
		// new certificate c2, which replaces it as the latest; after a
		// switch of the host CA, a request inside c2's window gets one of
		// the new key at once, though the old key still drains, and a
		// request 10 s later gets that one back (03-13).
		h := newHostEnv(t, 90)
		k := newSwKit(h.revokeEnv)
		c1, _ := h.mustHost(h.hostReq(h.ed, "web1"))
		carried := carry(t, h, c1, c1.Serial+1, h.fx.Roles[keystore.RoleHost], issuedSecs(c1))
		h.tickTo(issuedSecs(carried) + 40)
		c2, r2 := h.mustHost(h.hostReq(h.ed, "web1"))
		if r2.Serial <= carried.Serial {
			t.Fatalf("a request 40 s after the carried certificate got serial %d, want a new certificate above %d", r2.Serial, carried.Serial)
		}
		h.tickTo(issuedSecs(c2) + 5)
		switchHost(t, k)
		before := h.leafCount(tlog.KindHostIssue)
		c3, r3 := h.mustHost(h.hostReq(h.ed, "web1"))
		if bytes.Equal(c3.SignatureKey.Marshal(), c2.SignatureKey.Marshal()) || r3.Serial <= r2.Serial {
			t.Fatalf("a request %d s after c2, after the host switch, got serial %d signed by %s, want a new certificate of generation 2's key",
				issuedSecs(c3)-issuedSecs(c2), r3.Serial, ssh.FingerprintSHA256(c3.SignatureKey))
		}
		if n := h.leafCount(tlog.KindHostIssue); n != before+1 {
			t.Fatalf("%d host_issue leaves after the new certificate, want %d", n, before+1)
		}
		h.tickTo(issuedSecs(c3) + 10)
		c4, r4 := h.mustHost(h.hostReq(h.ed, "web1"))
		if !bytes.Equal(c4.Marshal(), c3.Marshal()) || r4.Serial != r3.Serial {
			t.Fatalf("a request 10 s after c3 got serial %d, want c3 back (serial %d)", r4.Serial, r3.Serial)
		}
		if err := k.audit(t); err != nil {
			t.Fatalf("audit after the switch: %v", err)
		}
	})
	t.Run("same_key_inside_window_redelivered", func(t *testing.T) {
		h := newHostEnv(t, 90)
		c1, r1 := h.mustHost(h.hostReq(h.ed, "web1"))
		before := h.leafCount(tlog.KindHostIssue)
		h.tickTo(issuedSecs(c1) + 10)
		c2, r2 := h.mustHost(h.hostReq(h.ed, "web1"))
		if !bytes.Equal(c2.Marshal(), c1.Marshal()) || r2.Serial != r1.Serial || r2.LeafIndex != r1.LeafIndex {
			t.Fatalf("a new request 10 s after c1 under the same key got serial %d and leaf %d, want c1 back (serial %d, leaf %d)", r2.Serial, r2.LeafIndex, r1.Serial, r1.LeafIndex)
		}
		if n := h.leafCount(tlog.KindHostIssue); n != before {
			t.Fatalf("%d host_issue leaves after the re-delivery, want %d", n, before)
		}
	})
}
