package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/keyroster/internal/tlog"
	"github.com/Labontese/keyroster/internal/trust"
)

// rotation is a log whose bundles change the log key (03-13b): keys[0] is
// the first bundle's log key and keys[j] the key the j-th change installs,
// whose bundle_install entry is at index installs[j-1] and whose successor
// is changes[j-1]; last is the bundle in force at the end.
type rotation struct {
	*fixture
	keys     []ssh.Signer
	installs []int
	changes  []docs
	last     docs
}

// rotationLog is a log of an issuance under the first log key, then, per
// change, a ca_generation entry of the next log generation, the successor
// naming it and an issuance. withInit starts the log with a ca_init entry,
// as a signer's log does; without it the first bundle_install is entry 0.
func rotationLog(t testing.TB, withInit bool, changes int) *rotation {
	t.Helper()
	return rotationLogWith(t, nil, withInit, changes)
}

// rotationLogWith is rotationLog under root (nil: a root of its own).
func rotationLogWith(t testing.TB, root ssh.Signer, withInit bool, changes int) *rotation {
	t.Helper()
	var (
		f *fixture
		g docs
	)
	if withInit {
		f, g = initFixture(t, root)
	} else {
		f = newBareFixture(t, "ed25519")
		if root != nil {
			f.root = root
		}
		g = f.signDocs(f.genesis(), f.policy(), f.root)
		f.addBundle(g)
	}
	r := &rotation{fixture: f, keys: []ssh.Signer{f.logKey}, last: g}
	f.addIssue()
	for j := range changes {
		k := newSigner(t, "ed25519")
		f.add(tlog.KindCAGeneration, caGenBody(t, "log", uint32(j+2), k.PublicKey())) //nolint:gosec // G115: test generation
		r.change(k, "agent")
		f.addIssue()
	}
	return r
}

// change logs the successor of the bundle in force that names k, with
// custody, as its log key.
func (r *rotation) change(k ssh.Signer, custody string) {
	r.t.Helper()
	d := r.signDocs(nextBundle(r.t, r.last, withLogKey(k.PublicKey(), custody)), r.policy(), r.root)
	r.installs, r.keys, r.changes = append(r.installs, len(r.leaves)), append(r.keys, k), append(r.changes, d)
	r.addBundle(d)
	r.last = d
}

// addHandover logs a log_key_handover entry naming trust bundle version and
// the change from old to next (03-13b).
func (f *fixture) addHandover(version uint64, old, next ssh.PublicKey) {
	f.t.Helper()
	raw, err := (&tlog.LogKeyHandoverBody{BundleVersion: version, OldKey: old.Marshal(), NewKey: next.Marshal()}).Encode()
	if err != nil {
		f.t.Fatal(err)
	}
	f.add(tlog.KindLogKeyHandover, raw)
}

// handover logs the handover entry of the last change: its bundle's
// version, the key in force before it and the key it installs.
func (r *rotation) handover() {
	r.t.Helper()
	j := len(r.keys) - 1
	r.addHandover(mustBundle(r.t, r.last).Version, r.keys[j-1].PublicKey(), r.keys[j].PublicKey())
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

// exportWith exports the first n leaves with final as their checkpoint
// and, when there are any, seals on the checkpoint line.
func (f *fixture) exportWith(n int, final []byte, seals ...[]byte) string {
	f.t.Helper()
	var buf bytes.Buffer
	if _, err := Export(context.Background(), &buf, &memLog{leaves: f.leaves[:n], note: final}); err != nil {
		f.t.Fatal(err)
	}
	if len(seals) == 0 {
		return buf.String()
	}
	line := ExportLine{Checkpoint: string(final)}
	for _, s := range seals {
		line.Seals = append(line.Seals, string(s))
	}
	b, err := json.Marshal(line)
	if err != nil {
		f.t.Fatal(err)
	}
	out := strings.TrimSuffix(buf.String(), "\n")
	return out[:strings.LastIndexByte(out, '\n')+1] + string(b) + "\n"
}

// exportUnder exports the first n leaves with their checkpoint signed by
// key and the seal of every change below n: the checkpoint of size
// installs[j]+1 signed by keys[j], in ascending size.
func (r *rotation) exportUnder(key ssh.Signer, n int) string {
	r.t.Helper()
	var seals [][]byte
	for j, at := range r.installs {
		if at+1 < n {
			seals = append(seals, r.cpUnder(r.keys[j], at+1))
		}
	}
	return r.exportWith(n, r.cpUnder(key, n), seals...)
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

// endsAt reports whether a change's install entry is the last of n leaves.
func (r *rotation) endsAt(n int) bool {
	return slices.Contains(r.installs, n-1)
}

// signNote signs a checkpoint of size and root with key under origin.
func signNote(t testing.TB, key ssh.Signer, origin string, size uint64, root []byte) []byte {
	t.Helper()
	ns, err := tlog.NewNoteSigner(origin, key)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := tlog.SignCheckpoint(tlog.Checkpoint{Origin: origin, Size: size, Root: root}, ns)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// notSignedBy is the refusal of a checkpoint not signed by key.
func notSignedBy(key ssh.Signer) string {
	return "not signed by the log key " + tlog.Origin(key.PublicKey())
}

func fp(k ssh.Signer) string { return ssh.FingerprintSHA256(k.PublicKey()) }

// TestVerifyLogKeyRotation (03-13b, D-14): audit verify follows a log-key
// change through a root-signed successor. A checkpoint of size N is opened
// under the log key of the bundle in force after the first N-1 leaves, the
// final one and Previous alike, so the checkpoint that first covers a
// change's install leaf is the old key's (the seal) and every later one the
// new key's. Every change below the final size needs its seal on the
// checkpoint line (owner decisions, 2026-12-11), and the report names the
// key that signed the final checkpoint and whether the export ends at a
// change. A change is accepted only to a logged ca_generation of role log,
// with equal algorithm and custody, above the generation in force.
func TestVerifyLogKeyRotation(t *testing.T) {
	// ok verifies export and checks that the report names the key the size
	// rule picks for its size as the checkpoint's signer, and says whether
	// a change's install entry is its last.
	ok := func(t *testing.T, r *rotation, export string, previous []byte) *Report {
		t.Helper()
		rep, err := r.verify(export, previous)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		n := int(rep.Size) //nolint:gosec // G115: test size
		if want := r.keyForSize(n); rep.CheckpointKey == nil || !bytes.Equal(rep.CheckpointKey.Marshal(), want.PublicKey().Marshal()) {
			t.Fatalf("Report.CheckpointKey = %v, want %s, the key the size rule picks for size %d", rep.CheckpointKey, fp(want), n)
		}
		if rep.EndsAtChange != r.endsAt(n) {
			t.Fatalf("Report.EndsAtChange = %t at size %d, want %t", rep.EndsAtChange, n, r.endsAt(n))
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
			t.Fatalf("Report.LogKey = %v, want the end bundle's log key %s", got, fp(want))
		}
	}
	// sealed is a log with one change and two leaves after its install.
	sealed := func(t *testing.T) (r *rotation, n, i int) {
		r = rotationLog(t, true, 1)
		r.addRefusal()
		return r, len(r.leaves), r.installs[0]
	}

	t.Run("change_verifies_final_under_new_key", func(t *testing.T) {
		r := rotationLog(t, true, 1)
		n := len(r.leaves)
		rep := ok(t, r, r.exportUnder(r.keys[1], n), nil)
		sameKey(t, rep.LogKey, r.keys[1])
		if rep.Size != uint64(n) || rep.BundleVersion != 2 || rep.Serials != 2 || rep.Counts[tlog.KindBundleInstall] != 2 || rep.Counts[tlog.KindCAGeneration] != 1 { //nolint:gosec // G115: test size
			t.Fatalf("report %+v, want %d entries, bundle v2 and both issuances checked", rep, n)
		}
	})
	t.Run("export_right_after_install_verifies_under_old_key", func(t *testing.T) {
		r := rotationLog(t, true, 1)
		n := r.installs[0] + 1 // the seal: the first checkpoint covering the install leaf
		rep := ok(t, r, r.exportUnder(r.keys[0], n), nil)
		sameKey(t, rep.LogKey, r.keys[1])
		if rep.Size != uint64(n) || rep.BundleVersion != 2 || !rep.EndsAtChange { //nolint:gosec // G115: test size
			t.Fatalf("report %+v, want %d entries ending at the change to bundle v2", rep, n)
		}
	})
	t.Run("previous_before_change_verifies", func(t *testing.T) {
		r := rotationLog(t, true, 1)
		export := r.exportUnder(r.keys[1], len(r.leaves))
		for _, n := range []int{1, r.installs[0], r.installs[0] + 1} {
			ok(t, r, export, r.cpUnder(r.keys[0], n))
		}
	})
	t.Run("previous_after_change_verifies", func(t *testing.T) {
		r := rotationLog(t, true, 1)
		r.addRefusal()
		export := r.exportUnder(r.keys[1], len(r.leaves))
		for _, n := range []int{r.installs[0] + 2, len(r.leaves) - 1, len(r.leaves)} {
			ok(t, r, export, r.cpUnder(r.keys[1], n))
		}
	})
	t.Run("two_changes_three_segments_verify", func(t *testing.T) {
		r := rotationLog(t, true, 2)
		n := len(r.leaves)
		rep := ok(t, r, r.exportUnder(r.keys[2], n), nil)
		sameKey(t, rep.LogKey, r.keys[2])
		if rep.BundleVersion != 3 || rep.Serials != 3 || rep.Counts[tlog.KindCAGeneration] != 2 {
			t.Fatalf("report %+v, want bundle v3, three issuances and two ca_generation entries", rep)
		}
		// Every prefix that holds the genesis bundle verifies under the key
		// the size rule picks, and every size is a Previous of the whole log.
		export := r.exportUnder(r.keys[2], n)
		for size := 1; size <= n; size++ {
			if size >= 2 {
				ok(t, r, r.exportUnder(r.keyForSize(size), size), nil)
			}
			ok(t, r, export, r.cpUnder(r.keyForSize(size), size))
		}
	})
	t.Run("change_without_ca_init_to_logged_generation_ok", func(t *testing.T) {
		r := rotationLog(t, false, 1)
		rep := ok(t, r, r.exportUnder(r.keys[1], len(r.leaves)), nil)
		sameKey(t, rep.LogKey, r.keys[1])
		ok(t, r, r.exportUnder(r.keys[0], r.installs[0]+1), nil)
	})
	t.Run("changes_in_adjacent_leaves_verify", func(t *testing.T) {
		// Three changes in leaves i, i+1 and i+2, sealed at sizes i+1, i+2
		// and i+3 by the first three keys.
		r := rotationLog(t, true, 0)
		ks := []ssh.Signer{newSigner(t, "ed25519"), newSigner(t, "ed25519"), newSigner(t, "ed25519")}
		for j, k := range ks {
			r.add(tlog.KindCAGeneration, caGenBody(t, "log", uint32(j+2), k.PublicKey())) //nolint:gosec // G115: test generation
		}
		for _, k := range ks {
			r.change(k, "agent")
		}
		r.addIssue()
		n := len(r.leaves)
		if rep := ok(t, r, r.exportUnder(r.keys[3], n), nil); rep.BundleVersion != 4 {
			t.Fatalf("report %+v, want bundle v4", rep)
		}
		export := r.exportUnder(r.keys[3], n)
		for size := 1; size <= n; size++ {
			if size >= 2 {
				ok(t, r, r.exportUnder(r.keyForSize(size), size), nil)
			}
			ok(t, r, export, r.cpUnder(r.keyForSize(size), size))
		}
	})
	t.Run("old_key_fork_ending_at_change_reported", func(t *testing.T) {
		// A holder of only the old key keeps the leaves before the change,
		// appends its own, and installs the same successor later, or never.
		r, _, i := sealed(t)
		for _, install := range []bool{true, false} {
			c := *r.fixture
			c.leaves = slices.Clone(r.leaves[:i])
			c.addRefusal()
			c.addRefusal()
			fk := &rotation{fixture: &c, keys: r.keys[:1:1]}
			if install {
				fk.installs, fk.keys = []int{len(c.leaves)}, append(fk.keys, r.keys[1])
				c.addBundle(r.changes[0])
			}
			n := len(c.leaves)
			export := fk.exportUnder(r.keys[0], n)
			rep := ok(t, fk, export, r.cpUnder(r.keys[0], i))
			if install && (rep.BundleVersion != 2 || !rep.EndsAtChange) {
				t.Fatalf("report %+v, want the fork reported as ending at the change to bundle v2", rep)
			}
			refused(t, fk.fixture, export, r.cpUnder(r.keys[0], i+1), "log rewritten")
			for size := i + 2; size <= len(r.leaves); size++ {
				refused(t, fk.fixture, export, r.cpUnder(r.keyForSize(size), size), "audit: previous checkpoint")
			}
		}
	})

	t.Run("final_under_old_key_after_seal_refused", func(t *testing.T) {
		r := rotationLog(t, true, 1)
		r.addRefusal()
		for n := r.installs[0] + 2; n <= len(r.leaves); n++ {
			ok(t, r, r.exportUnder(r.keys[1], n), nil)
			refused(t, r.fixture, r.exportUnder(r.keys[0], n), nil, "audit: checkpoint", notSignedBy(r.keys[1]))
		}
	})
	t.Run("final_under_new_key_before_change_refused", func(t *testing.T) {
		r := rotationLog(t, true, 1)
		for _, n := range []int{r.installs[0], r.installs[0] + 1} {
			ok(t, r, r.exportUnder(r.keys[0], n), nil)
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
			ok(t, r, export, r.cpUnder(want, size))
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
		r.change(fresh, "agent")
		refused(t, r.fixture, r.exportUnder(r.keys[0], len(r.leaves)), nil,
			"log_key_not_newer", fp(fresh), "no ca_generation entry of role log records")
		// A key logged as a generation of another role.
		r = rotationLog(t, true, 0)
		user2 := newSigner(t, "ed25519")
		r.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, user2.PublicKey()))
		ok(t, r, r.exportUnder(r.keys[0], len(r.leaves)), nil)
		r.change(user2, "agent")
		refused(t, r.fixture, r.exportUnder(r.keys[0], len(r.leaves)), nil,
			"log_key_not_newer", fp(user2), "no ca_generation entry of role log records")
	})
	t.Run("change_to_earlier_generation_refused", func(t *testing.T) {
		// Generations 2 and 3 logged, the change to 3 installed, then one
		// to 2.
		r := rotationLog(t, true, 0)
		k2, k3 := newSigner(t, "ed25519"), newSigner(t, "ed25519")
		r.add(tlog.KindCAGeneration, caGenBody(t, "log", 2, k2.PublicKey()))
		r.add(tlog.KindCAGeneration, caGenBody(t, "log", 3, k3.PublicKey()))
		r.change(k3, "agent")
		r.addIssue()
		ok(t, r, r.exportUnder(k3, len(r.leaves)), nil)
		r.change(k2, "agent")
		refused(t, r.fixture, r.exportUnder(k3, len(r.leaves)), nil,
			"log_key_not_newer", fp(k2), "generation 2 of log", "generation 3 in force")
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
		ok(t, e, e.exportUnder(k0, len(f.leaves)), nil)
		e.change(k1, "agent")
		refused(t, f, e.exportUnder(k0, len(f.leaves)), nil,
			"log_key_not_newer", fp(k1), "generation 1 of log", "generation 1 in force")
	})
	t.Run("change_back_to_generation_1_refused", func(t *testing.T) {
		for _, withInit := range []bool{true, false} {
			r := rotationLog(t, withInit, 1)
			k1 := r.keys[0]
			ok(t, r, r.exportUnder(r.keys[1], len(r.leaves)), nil)
			r.change(k1, "agent")
			refused(t, r.fixture, r.exportUnder(r.keys[1], len(r.leaves)), nil,
				"log_key_not_newer", fp(k1))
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
		r.change(k2, "tpm")
		refused(t, r.fixture, r.exportUnder(r.keys[0], len(r.leaves)), nil,
			"log_key_not_newer", fp(k2), "custody tpm", "generation 2 of log records")
		// Algorithm, through Verify: a ca_init entry records k1 as the log
		// key under another algorithm, the genesis bundle names k0, and a
		// change names k1 with its own algorithm.
		f := newBareFixture(t, "ed25519")
		k0, k1 := f.logKey, newSigner(t, "ed25519")
		f.logKey = k1
		body, err := tlog.DecodeCAInitBody(f.caInitBody())
		if err != nil {
			t.Fatal(err)
		}
		f.logKey = k0
		body.Keys[4].Alg = "ecdsa-sha2-nistp256" // the log key, after user, host, machine and ops
		raw, err := body.Encode()
		if err != nil {
			t.Fatal(err)
		}
		f.add(tlog.KindCAInit, raw)
		g := f.signDocs(f.genesis(), f.policy(), f.root)
		f.addBundle(g)
		e := &rotation{fixture: f, keys: []ssh.Signer{k0}, last: g}
		ok(t, e, e.exportUnder(k0, len(f.leaves)), nil)
		e.change(k1, "agent")
		refused(t, f, e.exportUnder(k0, len(f.leaves)), nil,
			"log_key_not_newer", fp(k1), "algorithm ecdsa-sha2-nistp256")
		// The rule itself, called with a generation recorded with another
		// algorithm, and the same generation recorded with the key's own.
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
	t.Run("log_generation_logged_after_its_bundle_refused", func(t *testing.T) {
		r := rotationLog(t, true, 0)
		k2 := newSigner(t, "ed25519")
		r.change(k2, "agent")
		r.add(tlog.KindCAGeneration, caGenBody(t, "log", 2, k2.PublicKey()))
		r.addIssue()
		refused(t, r.fixture, r.exportUnder(k2, len(r.leaves)), nil,
			"log_key_not_newer", fp(k2), "no ca_generation entry of role log records")
		tw := rotationLog(t, true, 1)
		ok(t, tw, tw.exportUnder(tw.keys[1], len(tw.leaves)), nil)
	})

	// The seals (owner decisions, 2026-12-11). Each refusal has a twin with
	// the right seal that verifies.
	t.Run("seal_missing_refused", func(t *testing.T) {
		r, n, i := sealed(t)
		ok(t, r, r.exportUnder(r.keys[1], n), nil)
		refused(t, r.fixture, r.exportWith(n, r.cpUnder(r.keys[1], n)), nil,
			"log_key_change_unsealed", "trust bundle v2", fmt.Sprintf("entry %d", i), fp(r.keys[0]))
		// Two changes, the second's seal missing.
		r2 := rotationLog(t, true, 2)
		n2 := len(r2.leaves)
		ok(t, r2, r2.exportUnder(r2.keys[2], n2), nil)
		refused(t, r2.fixture, r2.exportWith(n2, r2.cpUnder(r2.keys[2], n2), r2.cpUnder(r2.keys[0], r2.installs[0]+1)), nil,
			"log_key_change_unsealed", "trust bundle v3", fmt.Sprintf("entry %d", r2.installs[1]), fp(r2.keys[1]))
	})
	t.Run("seal_wrong_root_refused", func(t *testing.T) {
		r, n, i := sealed(t)
		ok(t, r, r.exportUnder(r.keys[1], n), nil)
		forged := signNote(t, r.keys[0], tlog.Origin(r.keys[0].PublicKey()), uint64(i+1), bytes.Repeat([]byte{7}, tlog.HashSize)) //nolint:gosec // G115: test size
		refused(t, r.fixture, r.exportWith(n, r.cpUnder(r.keys[1], n), forged), nil,
			"log_key_change_unsealed", "trust bundle v2", "root")
	})
	t.Run("seal_wrong_size_refused", func(t *testing.T) {
		// The old key's signature over the first i+2 leaves, claiming i+2.
		r, n, i := sealed(t)
		ok(t, r, r.exportUnder(r.keys[1], n), nil)
		refused(t, r.fixture, r.exportWith(n, r.cpUnder(r.keys[1], n), r.cpUnder(r.keys[0], i+2)), nil,
			"log_key_change_unsealed", fmt.Sprintf("size %d", i+2))
	})
	t.Run("seal_replayed_old_checkpoint_refused", func(t *testing.T) {
		r, n, i := sealed(t)
		ok(t, r, r.exportUnder(r.keys[1], n), nil)
		for _, size := range []int{i, 1} {
			refused(t, r.fixture, r.exportWith(n, r.cpUnder(r.keys[1], n), r.cpUnder(r.keys[0], size)), nil,
				"log_key_change_unsealed", fmt.Sprintf("size %d", size))
		}
	})
	t.Run("seal_under_wrong_key_refused", func(t *testing.T) {
		r, n, i := sealed(t)
		ok(t, r, r.exportUnder(r.keys[1], n), nil)
		for _, k := range []ssh.Signer{r.keys[1], newSigner(t, "ed25519")} {
			refused(t, r.fixture, r.exportWith(n, r.cpUnder(r.keys[1], n), r.cpUnder(k, i+1)), nil,
				"log_key_change_unsealed", "trust bundle v2", notSignedBy(r.keys[0]))
		}
	})
	t.Run("seal_old_key_with_new_origin_refused", func(t *testing.T) {
		r, n, i := sealed(t)
		ok(t, r, r.exportUnder(r.keys[1], n), nil)
		seal := r.checkpointWith(r.keys[0], tlog.Origin(r.keys[1].PublicKey()), i+1)
		refused(t, r.fixture, r.exportWith(n, r.cpUnder(r.keys[1], n), seal), nil,
			"log_key_change_unsealed", "trust bundle v2", notSignedBy(r.keys[0]))
	})
	t.Run("seal_entry_for_no_change_refused", func(t *testing.T) {
		r, n, i := sealed(t)
		final, seal := r.cpUnder(r.keys[1], n), r.cpUnder(r.keys[0], i+1)
		ok(t, r, r.exportWith(n, final, seal), nil)
		beyond := signNote(t, r.keys[1], tlog.Origin(r.keys[1].PublicKey()), uint64(n+5), bytes.Repeat([]byte{7}, tlog.HashSize)) //nolint:gosec // G115: test size
		for name, c := range map[string]struct {
			seals [][]byte
			want  string
		}{
			"no_change_size": {[][]byte{r.cpUnder(r.keys[0], i), seal}, fmt.Sprintf("size %d", i)},
			"final_size":     {[][]byte{seal, final}, fmt.Sprintf("size %d", n)},
			"beyond_log":     {[][]byte{seal, beyond}, fmt.Sprintf("size %d", n+5)},
			"duplicate":      {[][]byte{seal, seal}, fmt.Sprintf("size %d", i+1)},
		} {
			t.Run(name, func(t *testing.T) {
				refused(t, r.fixture, r.exportWith(n, final, c.seals...), nil, "log_key_change_unsealed", c.want)
			})
		}
		// The final size of an export that ends at a change, whose final
		// checkpoint is its seal.
		e := rotationLog(t, true, 1)
		m := e.installs[0] + 1
		ok(t, e, e.exportUnder(e.keys[0], m), nil)
		refused(t, e.fixture, e.exportWith(m, e.cpUnder(e.keys[0], m), e.cpUnder(e.keys[0], m)), nil,
			"log_key_change_unsealed", fmt.Sprintf("size %d", m))
		// Out of order, across two changes.
		r2 := rotationLog(t, true, 2)
		n2 := len(r2.leaves)
		s1, s2 := r2.cpUnder(r2.keys[0], r2.installs[0]+1), r2.cpUnder(r2.keys[1], r2.installs[1]+1)
		ok(t, r2, r2.exportWith(n2, r2.cpUnder(r2.keys[2], n2), s1, s2), nil)
		refused(t, r2.fixture, r2.exportWith(n2, r2.cpUnder(r2.keys[2], n2), s2, s1), nil,
			"log_key_change_unsealed", fmt.Sprintf("size %d", r2.installs[0]+1))
		// Malformed lines: an empty or null seals on the checkpoint line, and
		// seals on a leaf line.
		export := r.exportUnder(r.keys[1], n)
		last := strings.LastIndex(strings.TrimSuffix(export, "\n"), "\n") + 1
		cpLine, _ := json.Marshal(ExportLine{Checkpoint: string(final)})
		for _, bad := range []string{
			export[:last] + strings.TrimSuffix(string(cpLine), "}") + `,"seals":[]}` + "\n",
			export[:last] + strings.TrimSuffix(string(cpLine), "}") + `,"seals":null}` + "\n",
			strings.Replace(export, `{"index":0,`, `{"seals":["x"],"index":0,`, 1),
			strings.Replace(export, `{"index":0,`, `{"seals":null,"index":0,`, 1),
		} {
			refused(t, r.fixture, bad, nil, "neither a leaf line nor a checkpoint line")
		}
	})
	t.Run("later_key_forgery_refused", func(t *testing.T) {
		// A later key, logged as the next generation, and a root-signed
		// successor naming it that was never installed, placed after the
		// honest log a Previous covers and signed onward by the later key.
		r := rotationLog(t, true, 0)
		r.addRefusal()
		prev := r.cpUnder(r.keys[0], len(r.leaves))
		later := newSigner(t, "ed25519")
		r.add(tlog.KindCAGeneration, caGenBody(t, "log", 2, later.PublicKey()))
		r.change(later, "agent")
		r.addRefusal()
		n, i := len(r.leaves), r.installs[0]
		for _, p := range [][]byte{nil, prev} {
			ok(t, r, r.exportUnder(later, n), p)
			refused(t, r.fixture, r.exportWith(n, r.cpUnder(later, n)), p, "log_key_change_unsealed", fp(r.keys[0]))
			refused(t, r.fixture, r.exportWith(n, r.cpUnder(later, n), r.cpUnder(later, i+1)), p,
				"log_key_change_unsealed", notSignedBy(r.keys[0]))
		}
	})
	t.Run("wrong_key_with_right_origin_refused", func(t *testing.T) {
		// Signed by another log key under the origin of the key the rule
		// picks: the final checkpoint and Previous.
		r, n, i := sealed(t)
		other := newSigner(t, "ed25519")
		seal := r.cpUnder(r.keys[0], i+1)
		refused(t, r.fixture, r.exportWith(n, r.checkpointWith(other, tlog.Origin(r.keys[1].PublicKey()), n), seal), nil,
			"audit: checkpoint", notSignedBy(r.keys[1]))
		export := r.exportUnder(r.keys[1], n)
		for _, size := range []int{i, i + 1, n} {
			want := r.keyForSize(size)
			ok(t, r, export, r.cpUnder(want, size))
			refused(t, r.fixture, export, r.checkpointWith(other, tlog.Origin(want.PublicKey()), size),
				"audit: previous checkpoint", notSignedBy(want))
		}
	})
	t.Run("previous_size_0_under_later_key_refused", func(t *testing.T) {
		r := rotationLog(t, true, 1)
		export := r.exportUnder(r.keys[1], len(r.leaves))
		ok(t, r, export, r.cpUnder(r.keys[0], 0))
		refused(t, r.fixture, export, r.cpUnder(r.keys[1], 0), "audit: previous checkpoint", notSignedBy(r.keys[0]))
	})
	t.Run("previous_larger_than_final_after_change_refused", func(t *testing.T) {
		r, n, i := sealed(t)
		full := r.exportUnder(r.keys[1], n)
		for _, size := range []int{i + 2, n} {
			p := r.cpUnder(r.keys[1], size)
			ok(t, r, full, p)
			refused(t, r.fixture, r.exportUnder(r.keys[0], i+1), p, "log shrank")
		}
	})

	// The handover entry (03-13b S6h, planner decision "The handover
	// entry"): accepted only right after the bundle_install entry of the
	// change it names, and not demanded (the changes above have none).
	// handoverLog is a log whose last entry installs a change to logged
	// generation 2 of log.
	handoverLog := func(t *testing.T) *rotation {
		r := rotationLog(t, true, 0)
		k := newSigner(t, "ed25519")
		r.add(tlog.KindCAGeneration, caGenBody(t, "log", 2, k.PublicKey()))
		r.change(k, "agent")
		return r
	}
	// invalid requires the export of r, signed by the key the size rule
	// picks, to be refused log_key_handover_invalid naming entry at.
	invalid := func(t *testing.T, r *rotation, at int, want ...string) {
		t.Helper()
		n := len(r.leaves)
		refused(t, r.fixture, r.exportUnder(r.keyForSize(n), n), nil,
			append([]string{fmt.Sprintf("audit: entry %d (log_key_handover): log_key_handover_invalid", at)}, want...)...)
	}
	t.Run("handover_after_change_verifies", func(t *testing.T) {
		r := handoverLog(t)
		i := r.installs[0]
		r.handover()
		ok(t, r, r.exportUnder(r.keys[1], i+2), nil) // ends at the handover
		r.addIssue()
		n := len(r.leaves)
		rep := ok(t, r, r.exportUnder(r.keys[1], n), nil)
		sameKey(t, rep.LogKey, r.keys[1])
		if rep.Size != uint64(n) || rep.BundleVersion != 2 || rep.Counts[tlog.KindLogKeyHandover] != 1 || rep.Serials != 2 { //nolint:gosec // G115: test size
			t.Fatalf("report %+v, want %d entries, bundle v2, one log_key_handover and both issuances checked", rep, n)
		}
		export := r.exportUnder(r.keys[1], n)
		for size := 1; size <= n; size++ {
			ok(t, r, export, r.cpUnder(r.keyForSize(size), size))
		}
		// A second change, with its own handover.
		k3 := newSigner(t, "ed25519")
		r.add(tlog.KindCAGeneration, caGenBody(t, "log", 3, k3.PublicKey()))
		r.change(k3, "agent")
		r.handover()
		r.addRefusal()
		rep = ok(t, r, r.exportUnder(k3, len(r.leaves)), nil)
		if rep.BundleVersion != 3 || rep.Counts[tlog.KindLogKeyHandover] != 2 {
			t.Fatalf("report %+v, want bundle v3 and two log_key_handover entries", rep)
		}
	})
	t.Run("handover_misplaced_refused", func(t *testing.T) {
		// As the first entry, before any bundle.
		f := newBareFixture(t, "ed25519")
		f.addHandover(2, f.logKey.PublicKey(), newSigner(t, "ed25519").PublicKey())
		f.addBundle(f.signDocs(f.genesis(), f.policy(), f.root))
		invalid(t, &rotation{fixture: f, keys: []ssh.Signer{f.logKey}}, 0)
		// After a bundle_install that changes no log key.
		r := rotationLog(t, true, 0)
		d := r.signDocs(nextBundle(t, r.last, nil), r.policy(), r.root)
		r.addBundle(d)
		r.last = d
		ok(t, r, r.exportUnder(r.keys[0], len(r.leaves)), nil)
		at := len(r.leaves)
		r.addHandover(2, r.keys[0].PublicKey(), newSigner(t, "ed25519").PublicKey())
		invalid(t, r, at)
		// Two entries after the change: after an issuance, and after the
		// change's own handover.
		r = handoverLog(t)
		r.addIssue()
		ok(t, r, r.exportUnder(r.keys[1], len(r.leaves)), nil)
		at = len(r.leaves)
		r.handover()
		invalid(t, r, at)
		r = handoverLog(t)
		r.handover()
		ok(t, r, r.exportUnder(r.keys[1], len(r.leaves)), nil)
		at = len(r.leaves)
		r.handover()
		invalid(t, r, at)
	})
	t.Run("handover_wrong_version_refused", func(t *testing.T) {
		for _, v := range []uint64{1, 3} {
			r := handoverLog(t)
			at := len(r.leaves)
			r.addHandover(v, r.keys[0].PublicKey(), r.keys[1].PublicKey())
			invalid(t, r, at, fmt.Sprintf("trust bundle v%d", v), "trust bundle v2")
		}
	})
	t.Run("handover_after_two_changes", func(t *testing.T) {
		// After a second change, the handover naming the first is refused.
		r := handoverLog(t)
		k3 := newSigner(t, "ed25519")
		r.add(tlog.KindCAGeneration, caGenBody(t, "log", 3, k3.PublicKey()))
		r.change(k3, "agent")
		at := len(r.leaves)
		r.addHandover(2, r.keys[0].PublicKey(), r.keys[1].PublicKey())
		invalid(t, r, at, "trust bundle v2", "trust bundle v3")
		// Two changes in adjacent entries: the handover after the second
		// names it and verifies; one naming the first is refused.
		for _, second := range []bool{true, false} {
			r := rotationLog(t, true, 0)
			k2, k3 := newSigner(t, "ed25519"), newSigner(t, "ed25519")
			r.add(tlog.KindCAGeneration, caGenBody(t, "log", 2, k2.PublicKey()))
			r.add(tlog.KindCAGeneration, caGenBody(t, "log", 3, k3.PublicKey()))
			r.change(k2, "agent")
			r.change(k3, "agent")
			at := len(r.leaves)
			if !second {
				r.addHandover(2, r.keys[0].PublicKey(), k2.PublicKey())
				invalid(t, r, at, "trust bundle v2", "trust bundle v3")
				continue
			}
			r.handover()
			r.addIssue()
			if rep := ok(t, r, r.exportUnder(k3, len(r.leaves)), nil); rep.Counts[tlog.KindLogKeyHandover] != 1 {
				t.Fatalf("report %+v, want one log_key_handover", rep)
			}
		}
	})
	t.Run("handover_does_not_replace_seal", func(t *testing.T) {
		r := handoverLog(t)
		r.handover()
		r.addIssue()
		n := len(r.leaves)
		ok(t, r, r.exportUnder(r.keys[1], n), nil)
		refused(t, r.fixture, r.exportWith(n, r.cpUnder(r.keys[1], n)), nil,
			"log_key_change_unsealed", "trust bundle v2", fp(r.keys[0]))
	})
	t.Run("handover_wrong_keys_refused", func(t *testing.T) {
		third := newSigner(t, "ed25519")
		for name, keys := range map[string]func(r *rotation) [2]ssh.Signer{
			"swapped":   func(r *rotation) [2]ssh.Signer { return [2]ssh.Signer{r.keys[1], r.keys[0]} },
			"third_old": func(r *rotation) [2]ssh.Signer { return [2]ssh.Signer{third, r.keys[1]} },
			"third_new": func(r *rotation) [2]ssh.Signer { return [2]ssh.Signer{r.keys[0], third} },
		} {
			t.Run(name, func(t *testing.T) {
				r := handoverLog(t)
				at := len(r.leaves)
				k := keys(r)
				r.addHandover(2, k[0].PublicKey(), k[1].PublicKey())
				invalid(t, r, at, fp(k[0]), fp(k[1]))
			})
		}
	})
	t.Run("handover_line_fields_bound", func(t *testing.T) {
		r := handoverLog(t)
		at := len(r.leaves)
		r.handover()
		r.addIssue()
		export := r.exportUnder(r.keys[1], len(r.leaves))
		ok(t, r, export, nil)
		other := fp(newSigner(t, "ed25519"))
		for name, edit := range map[string][2]string{
			"version": {`"handover_bundle_version":2`, `"handover_bundle_version":3`},
			"old_key": {`"old_log_key_fingerprint":"` + fp(r.keys[0]) + `"`, `"old_log_key_fingerprint":"` + other + `"`},
			"new_key": {`"new_log_key_fingerprint":"` + fp(r.keys[1]) + `"`, `"new_log_key_fingerprint":"` + other + `"`},
			"added":   {`"handover_bundle_version":2,`, `"handover_bundle_version":2,"note":1,`},
			"removed": {`"new_log_key_fingerprint":"` + fp(r.keys[1]) + `",`, ``},
		} {
			if strings.Count(export, edit[0]) != 1 {
				t.Fatalf("%s: the export does not render %s once", name, edit[0])
			}
			refused(t, r.fixture, strings.Replace(export, edit[0], edit[1], 1), nil,
				fmt.Sprintf("audit: line %d: ", at+1), "log_key_handover")
		}
	})
}
