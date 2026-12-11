package audit

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/keyroster/internal/tlog"
	"github.com/Labontese/keyroster/internal/trust"
)

// rotation is a log whose bundles change the log key (03-13b): keys[0] is
// the first bundle's log key and keys[j] the key the j-th change installs,
// whose bundle_install entry is at index installs[j-1]; last is the bundle
// in force at the end.
type rotation struct {
	*fixture
	keys     []ssh.Signer
	installs []int
	last     docs
}

// rotationLog is a log of an issuance under the first log key, then, per
// change, a ca_generation entry of the next log generation, the successor
// naming it and an issuance. withInit starts the log with a ca_init entry,
// as a signer's log does; without it the first bundle_install is entry 0.
func rotationLog(t *testing.T, withInit bool, changes int) *rotation {
	t.Helper()
	var (
		f *fixture
		g docs
	)
	if withInit {
		f, g = initFixture(t, nil)
	} else {
		f = newBareFixture(t, "ed25519")
		g = f.signDocs(f.genesis(), f.policy(), f.root)
		f.addBundle(g)
	}
	r := &rotation{fixture: f, keys: []ssh.Signer{f.logKey}, last: g}
	f.addIssue()
	for j := range changes {
		k := newSigner(t, "ed25519")
		f.add(tlog.KindCAGeneration, caGenBody(t, "log", uint32(j+2), k.PublicKey())) //nolint:gosec // G115: test generation
		r.change(k.PublicKey(), "agent")
		r.keys = append(r.keys, k)
		f.addIssue()
	}
	return r
}

// change logs the successor of the bundle in force that names pub, with
// custody, as its log key.
func (r *rotation) change(pub ssh.PublicKey, custody string) {
	r.t.Helper()
	d := r.signDocs(nextBundle(r.t, r.last, withLogKey(pub, custody)), r.policy(), r.root)
	r.installs = append(r.installs, len(r.leaves))
	r.addBundle(d)
	r.last = d
}

// nextBundle is the successor of d: the same entries, the next version and
// d's hash as prev, then edit.
func nextBundle(t testing.TB, d docs, edit func(*trust.Bundle)) *trust.Bundle {
	t.Helper()
	b := mustBundle(t, d)
	b.Version, b.Prev = b.Version+1, trust.SHA256Hex(d.bundle)
	if edit != nil {
		edit(b)
	}
	return b
}

// withLogKey makes a bundle name pub, with custody, as its log key.
func withLogKey(pub ssh.PublicKey, custody string) func(*trust.Bundle) {
	return func(b *trust.Bundle) {
		b.Log = trust.LogEntry{Key: trust.FormatKey(pub), Alg: pub.Type(), Custody: custody, Origin: tlog.Origin(pub)}
	}
}

// cpUnder signs the checkpoint of the first n leaves with key, under key's
// own origin.
func (f *fixture) cpUnder(key ssh.Signer, n int) []byte {
	f.t.Helper()
	return f.checkpointWith(key, tlog.Origin(key.PublicKey()), n)
}

// exportUnder exports the first n leaves with their checkpoint signed by
// key.
func (f *fixture) exportUnder(key ssh.Signer, n int) string {
	f.t.Helper()
	var buf bytes.Buffer
	if _, err := Export(context.Background(), &buf, &memLog{leaves: f.leaves[:n], note: f.cpUnder(key, n)}); err != nil {
		f.t.Fatal(err)
	}
	return buf.String()
}

// keyForSize is the size rule stated independently of the code: the
// checkpoint of size n is signed by the log key of the bundle in force
// after the first n-1 leaves, the first bundle's key before any change.
func (r *rotation) keyForSize(n int) ssh.Signer {
	k := r.keys[0]
	for j, at := range r.installs {
		if n-1 >= at+1 {
			k = r.keys[j+1]
		}
	}
	return k
}

// notSignedBy is the refusal of a checkpoint not signed by key.
func notSignedBy(key ssh.Signer) string {
	return "not signed by the log key " + tlog.Origin(key.PublicKey())
}

// TestVerifyLogKeyRotation (03-13b, D-14): audit verify follows a log-key
// change through a root-signed successor. A checkpoint of size N is opened
// under the log key of the bundle in force after the first N-1 leaves, the
// final one and Previous alike, so the checkpoint that first covers a
// change's install leaf is the old key's (the seal) and every later one the
// new key's. A change is accepted only to a logged ca_generation of role
// log, with equal algorithm and custody, above the generation in force.
func TestVerifyLogKeyRotation(t *testing.T) {
	ok := func(t *testing.T, f *fixture, export string, previous []byte) *Report {
		t.Helper()
		rep, err := f.verify(export, previous)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		return rep
	}
	refused := func(t *testing.T, f *fixture, export string, previous []byte, want ...string) {
		t.Helper()
		rep, err := f.verify(export, previous)
		if err == nil {
			t.Fatalf("Verify accepted the export: %+v", rep)
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Fatalf("Verify error = %q, want it to name %q", err, w)
			}
		}
	}
	sameKey := func(t *testing.T, got ssh.PublicKey, want ssh.Signer) {
		t.Helper()
		if got == nil || !bytes.Equal(got.Marshal(), want.PublicKey().Marshal()) {
			t.Fatalf("Report.LogKey = %v, want the end bundle's log key %s", got, ssh.FingerprintSHA256(want.PublicKey()))
		}
	}

	t.Run("change_verifies_final_under_new_key", func(t *testing.T) {
		r := rotationLog(t, true, 1)
		n := len(r.leaves)
		rep := ok(t, r.fixture, r.exportUnder(r.keys[1], n), nil)
		sameKey(t, rep.LogKey, r.keys[1])
		if rep.Size != uint64(n) || rep.BundleVersion != 2 || rep.Serials != 2 || rep.Counts[tlog.KindBundleInstall] != 2 || rep.Counts[tlog.KindCAGeneration] != 1 { //nolint:gosec // G115: test size
			t.Fatalf("report %+v, want %d entries, bundle v2 and both issuances checked", rep, n)
		}
	})
	t.Run("export_right_after_install_verifies_under_old_key", func(t *testing.T) {
		r := rotationLog(t, true, 1)
		n := r.installs[0] + 1 // the seal: the first checkpoint covering the install leaf
		rep := ok(t, r.fixture, r.exportUnder(r.keys[0], n), nil)
		sameKey(t, rep.LogKey, r.keys[1])
		if rep.Size != uint64(n) || rep.BundleVersion != 2 { //nolint:gosec // G115: test size
			t.Fatalf("report %+v, want %d entries ending at bundle v2", rep, n)
		}
	})
	t.Run("previous_before_change_verifies", func(t *testing.T) {
		r := rotationLog(t, true, 1)
		export := r.exportUnder(r.keys[1], len(r.leaves))
		for _, n := range []int{1, r.installs[0], r.installs[0] + 1} {
			ok(t, r.fixture, export, r.cpUnder(r.keys[0], n))
		}
	})
	t.Run("previous_after_change_verifies", func(t *testing.T) {
		r := rotationLog(t, true, 1)
		r.addRefusal()
		export := r.exportUnder(r.keys[1], len(r.leaves))
		for _, n := range []int{r.installs[0] + 2, len(r.leaves) - 1, len(r.leaves)} {
			ok(t, r.fixture, export, r.cpUnder(r.keys[1], n))
		}
	})
	t.Run("two_changes_three_segments_verify", func(t *testing.T) {
		r := rotationLog(t, true, 2)
		n := len(r.leaves)
		rep := ok(t, r.fixture, r.exportUnder(r.keys[2], n), nil)
		sameKey(t, rep.LogKey, r.keys[2])
		if rep.BundleVersion != 3 || rep.Serials != 3 || rep.Counts[tlog.KindCAGeneration] != 2 {
			t.Fatalf("report %+v, want bundle v3, three issuances and two ca_generation entries", rep)
		}
		// Every prefix that holds the genesis bundle verifies under the key
		// the size rule picks, and every size is a Previous of the whole log.
		export := r.exportUnder(r.keys[2], n)
		for size := 1; size <= n; size++ {
			if size >= 2 {
				ok(t, r.fixture, r.exportUnder(r.keyForSize(size), size), nil)
			}
			ok(t, r.fixture, export, r.cpUnder(r.keyForSize(size), size))
		}
	})
	t.Run("change_without_ca_init_to_logged_generation_ok", func(t *testing.T) {
		r := rotationLog(t, false, 1)
		rep := ok(t, r.fixture, r.exportUnder(r.keys[1], len(r.leaves)), nil)
		sameKey(t, rep.LogKey, r.keys[1])
		ok(t, r.fixture, r.exportUnder(r.keys[0], r.installs[0]+1), nil)
	})

	t.Run("final_under_old_key_after_seal_refused", func(t *testing.T) {
		r := rotationLog(t, true, 1)
		r.addRefusal()
		for n := r.installs[0] + 2; n <= len(r.leaves); n++ {
			ok(t, r.fixture, r.exportUnder(r.keys[1], n), nil)
			refused(t, r.fixture, r.exportUnder(r.keys[0], n), nil, "audit: checkpoint", notSignedBy(r.keys[1]))
		}
	})
	t.Run("final_under_new_key_before_change_refused", func(t *testing.T) {
		r := rotationLog(t, true, 1)
		for _, n := range []int{r.installs[0], r.installs[0] + 1} {
			ok(t, r.fixture, r.exportUnder(r.keys[0], n), nil)
			refused(t, r.fixture, r.exportUnder(r.keys[1], n), nil, "audit: checkpoint", notSignedBy(r.keys[0]))
		}
	})
	t.Run("previous_under_wrong_key_refused", func(t *testing.T) {
		// Across two changes, every size of Previous under every key but
		// the one the size rule picks.
		r := rotationLog(t, true, 2)
		export := r.exportUnder(r.keys[2], len(r.leaves))
		for size := 1; size <= len(r.leaves); size++ {
			want := r.keyForSize(size)
			ok(t, r.fixture, export, r.cpUnder(want, size))
			for _, k := range r.keys {
				if k != want {
					refused(t, r.fixture, export, r.cpUnder(k, size), "audit: previous checkpoint", notSignedBy(want))
				}
			}
		}
	})
	t.Run("change_to_unlogged_key_refused", func(t *testing.T) {
		// A key no ca_generation entry records.
		r := rotationLog(t, true, 0)
		fresh := newSigner(t, "ed25519")
		r.change(fresh.PublicKey(), "agent")
		refused(t, r.fixture, r.exportUnder(r.keys[0], len(r.leaves)), nil,
			"log_key_not_newer", ssh.FingerprintSHA256(fresh.PublicKey()), "no ca_generation entry of role log records")
		// A key logged as a generation of another role.
		r = rotationLog(t, true, 0)
		user2 := newSigner(t, "ed25519")
		r.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, user2.PublicKey()))
		ok(t, r.fixture, r.exportUnder(r.keys[0], len(r.leaves)), nil)
		r.change(user2.PublicKey(), "agent")
		refused(t, r.fixture, r.exportUnder(r.keys[0], len(r.leaves)), nil,
			"log_key_not_newer", ssh.FingerprintSHA256(user2.PublicKey()), "no ca_generation entry of role log records")
	})
	t.Run("change_to_earlier_generation_refused", func(t *testing.T) {
		// Generations 2 and 3 logged, the change to 3 installed, then one
		// to 2.
		r := rotationLog(t, true, 0)
		k2, k3 := newSigner(t, "ed25519"), newSigner(t, "ed25519")
		r.add(tlog.KindCAGeneration, caGenBody(t, "log", 2, k2.PublicKey()))
		r.add(tlog.KindCAGeneration, caGenBody(t, "log", 3, k3.PublicKey()))
		r.change(k3.PublicKey(), "agent")
		r.addIssue()
		ok(t, r.fixture, r.exportUnder(k3, len(r.leaves)), nil)
		r.change(k2.PublicKey(), "agent")
		refused(t, r.fixture, r.exportUnder(k3, len(r.leaves)), nil,
			"log_key_not_newer", ssh.FingerprintSHA256(k2.PublicKey()), "generation 2 of log", "generation 3 in force")
		// An equal generation: the ca_init entry records k1 as generation 1
		// of log, but the genesis bundle names another key, so generation 1
		// is in force and a change to k1 is no newer.
		f := newBareFixture(t, "ed25519")
		k0, k1 := f.logKey, newSigner(t, "ed25519")
		f.logKey = k1
		f.add(tlog.KindCAInit, f.caInitBody())
		f.logKey = k0
		g := f.signDocs(f.genesis(), f.policy(), f.root)
		f.addBundle(g)
		f.addIssue()
		e := &rotation{fixture: f, keys: []ssh.Signer{k0}, last: g}
		ok(t, f, f.exportUnder(k0, len(f.leaves)), nil)
		e.change(k1.PublicKey(), "agent")
		refused(t, f, f.exportUnder(k0, len(f.leaves)), nil,
			"log_key_not_newer", ssh.FingerprintSHA256(k1.PublicKey()), "generation 1 of log", "generation 1 in force")
	})
	t.Run("change_back_to_generation_1_refused", func(t *testing.T) {
		for _, withInit := range []bool{true, false} {
			r := rotationLog(t, withInit, 1)
			k1 := r.keys[0]
			ok(t, r.fixture, r.exportUnder(r.keys[1], len(r.leaves)), nil)
			r.change(k1.PublicKey(), "agent")
			refused(t, r.fixture, r.exportUnder(r.keys[1], len(r.leaves)), nil,
				"log_key_not_newer", ssh.FingerprintSHA256(k1.PublicKey()))
			// Logging the first key again as generation 3 of log is refused
			// too, so no later change can name it as a newer generation.
			r = rotationLog(t, withInit, 1)
			r.add(tlog.KindCAGeneration, caGenBody(t, "log", 3, r.keys[0].PublicKey()))
			refused(t, r.fixture, r.exportUnder(r.keys[1], len(r.leaves)), nil,
				"(ca_generation)", "generation 1 of log")
		}
	})
	t.Run("change_alg_or_custody_differs_refused", func(t *testing.T) {
		// Custody: generation 2 is logged with custody agent, the
		// successor names it with custody tpm.
		r := rotationLog(t, true, 0)
		k2 := newSigner(t, "ed25519")
		r.add(tlog.KindCAGeneration, caGenBody(t, "log", 2, k2.PublicKey()))
		r.change(k2.PublicKey(), "tpm")
		refused(t, r.fixture, r.exportUnder(r.keys[0], len(r.leaves)), nil,
			"log_key_not_newer", ssh.FingerprintSHA256(k2.PublicKey()), "custody tpm", "generation 2 of log records")
		// Algorithm: no log reaches this, since Validate binds a bundle's
		// log alg and addGeneration a ca_generation's alg to the key's
		// type; the rule itself is called with a generation recorded with
		// another algorithm, and accepts the same generation recorded with
		// the key's own.
		for _, alg := range []string{"ecdsa-sha2-nistp256", k2.PublicKey().Type()} {
			f := newBareFixture(t, "ed25519")
			g := f.signDocs(f.genesis(), f.policy(), f.root)
			opts := Options{Pins: f.pins(), Threshold: 1}
			var a anchor
			if err := a.install(installBody(g), opts); err != nil {
				t.Fatalf("install of the genesis bundle: %v", err)
			}
			a.gens.record(tlog.CAGenerationBody{Role: "log", Generation: 2, PublicKey: k2.PublicKey().Marshal(), Alg: alg, Custody: "agent"})
			v2 := f.signDocs(nextBundle(t, g, withLogKey(k2.PublicKey(), "agent")), f.policy(), f.root)
			err := a.install(installBody(v2), opts)
			if alg == k2.PublicKey().Type() {
				if err != nil {
					t.Fatalf("install of a change to generation 2 recorded with the key's algorithm: %v", err)
				}
				continue
			}
			if err == nil || !strings.Contains(err.Error(), "log_key_not_newer") || !strings.Contains(err.Error(), "algorithm "+alg) {
				t.Fatalf("install of a change to generation 2 recorded with algorithm %s: %v, want log_key_not_newer naming it", alg, err)
			}
		}
	})
}
