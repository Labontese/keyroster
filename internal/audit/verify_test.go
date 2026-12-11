package audit

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/ssh"

	"github.com/Labontese/keyroster/internal/cert"
	"github.com/Labontese/keyroster/internal/certprofile"
	"github.com/Labontese/keyroster/internal/directory"
	"github.com/Labontese/keyroster/internal/krl"
	"github.com/Labontese/keyroster/internal/sshsig"
	"github.com/Labontese/keyroster/internal/tlog"
	"github.com/Labontese/keyroster/internal/trust"
	"github.com/Labontese/keyroster/internal/webauthn"
	"github.com/Labontese/keyroster/internal/webauthn/webauthntest"
	"github.com/Labontese/keyroster/internal/wire"
)

// memLog is an in-memory LogSource.
type memLog struct {
	leaves [][]byte
	note   []byte
}

func (m *memLog) ReadLog(_ context.Context, fn func(uint64, []byte) error) ([]byte, uint64, error) {
	for i, l := range m.leaves {
		if err := fn(uint64(i), l); err != nil { //nolint:gosec // G115: test index
			return nil, 0, err
		}
	}
	return m.note, uint64(len(m.leaves)), nil
}

// fixture builds a log the way the signer does: a root key signs a genesis
// trust bundle and policy naming the log key and the user, host and machine
// CAs; the log starts with their bundle_install entry. Tests can tamper with
// any part of it and re-sign checkpoints as a log-key holder would.
type fixture struct {
	t         testing.TB
	root      ssh.Signer
	logKey    ssh.Signer
	ca        ssh.Signer // user CA
	hostCA    ssh.Signer
	machineCA ssh.Signer
	ops       ssh.Signer
	admin     ssh.Signer
	leaves    [][]byte
	micros    uint64
	serial    uint64
	request   byte
}

func newSigner(t testing.TB, alg string) ssh.Signer {
	t.Helper()
	var (
		s   ssh.Signer
		err error
	)
	switch alg {
	case "ed25519":
		var priv ed25519.PrivateKey
		_, priv, err = ed25519.GenerateKey(rand.Reader)
		if err == nil {
			s, err = ssh.NewSignerFromKey(priv)
		}
	case "p256":
		var priv *ecdsa.PrivateKey
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err == nil {
			s, err = ssh.NewSignerFromKey(priv)
		}
	}
	if err != nil || s == nil {
		t.Fatalf("new %s key: %v", alg, err)
	}
	return s
}

// newBareFixture generates the keys but logs nothing.
func newBareFixture(t testing.TB, logAlg string) *fixture {
	t.Helper()
	return newBareFixtureAt(t, logAlg, time.Now())
}

// newBareFixtureAt is newBareFixture with a log that starts at start. The
// leaf time and the serial start at the same microsecond and each add
// raises the leaf time, so every issue leaf's time is at or after its
// serial, as the signer writes them (serial.Next).
func newBareFixtureAt(t testing.TB, logAlg string, start time.Time) *fixture {
	t.Helper()
	us := uint64(start.UnixMicro()) //nolint:gosec // G115: test times are after 1970
	return &fixture{
		t: t, root: newSigner(t, "ed25519"), logKey: newSigner(t, logAlg),
		ca: newSigner(t, "ed25519"), hostCA: newSigner(t, "ed25519"), machineCA: newSigner(t, "ed25519"),
		ops: newSigner(t, "ed25519"), admin: newSigner(t, "ed25519"),
		micros: us, serial: us,
	}
}

// newFixture is a log that starts with the root-signed genesis
// bundle_install entry, as every signer log does after ca-init.
func newFixture(t testing.TB, logAlg string) *fixture {
	t.Helper()
	return newFixtureAt(t, logAlg, time.Now())
}

// newFixtureAt is newFixture with a log that starts at start.
func newFixtureAt(t testing.TB, logAlg string, start time.Time) *fixture {
	t.Helper()
	f := newBareFixtureAt(t, logAlg, start)
	f.addBundle(f.signDocs(f.genesis(), f.policy(), f.root))
	return f
}

// issuedAt is the issuance time the signer pairs with serial: serials are
// allocated from the clock in microseconds (serial.Next), and the
// certificate is built right after.
func issuedAt(serial uint64) time.Time { return time.UnixMicro(int64(serial)) } //nolint:gosec // G115: test serials are microsecond times

// pins are the fixture root's fingerprint.
func (f *fixture) pins() []string { return []string{ssh.FingerprintSHA256(f.root.PublicKey())} }

// policy is the genesis policy: one admin, one profile per CA role.
func (f *fixture) policy() *trust.Policy {
	return &trust.Policy{
		Version: 1, Prev: trust.GenesisPrev, AdminQuorum: 1,
		Admins: []trust.AdminKey{{Name: "alice", Key: trust.FormatKey(f.admin.PublicKey())}},
		CAProfiles: []trust.CAProfile{
			{Role: trust.RoleUser, MaxTTLSeconds: 43200, DefaultExtensions: []string{"permit-pty"}, AllowedExtensions: []string{}, AllowedCriticalOptions: []string{}},
			{Role: trust.RoleHost, MaxTTLSeconds: 2592000, DefaultExtensions: []string{}, AllowedExtensions: []string{}, AllowedCriticalOptions: []string{}},
			{Role: trust.RoleMachine, MaxTTLSeconds: 86400, DefaultExtensions: []string{"permit-pty"}, AllowedExtensions: []string{}, AllowedCriticalOptions: []string{}},
		},
	}
}

// genesis is the version 1 bundle: the fixture root at threshold 1, its
// CAs, ops key and log key. signDocs sets the policy hash.
func (f *fixture) genesis() *trust.Bundle {
	ca := func(role string, s ssh.Signer) trust.CAEntry {
		return trust.CAEntry{Role: role, Key: trust.FormatKey(s.PublicKey()), Alg: s.PublicKey().Type(), Custody: "agent", State: "active", Generation: 1}
	}
	return &trust.Bundle{
		Version: 1, Prev: trust.GenesisPrev, IssuedAt: time.Now().UTC().Truncate(time.Second).Format(trust.TimeFormat),
		Root:   trust.RootSet{Keys: []trust.RootKey{{Key: trust.FormatKey(f.root.PublicKey()), Custody: "software"}}, Threshold: 1},
		CAs:    []trust.CAEntry{ca(trust.RoleUser, f.ca), ca(trust.RoleHost, f.hostCA), ca(trust.RoleMachine, f.machineCA)},
		OpsKey: trust.KeyEntry{Key: trust.FormatKey(f.ops.PublicKey()), Alg: f.ops.PublicKey().Type(), Custody: "agent"},
		Log: trust.LogEntry{Key: trust.FormatKey(f.logKey.PublicKey()), Alg: f.logKey.PublicKey().Type(), Custody: "agent",
			Origin: tlog.Origin(f.logKey.PublicKey())},
	}
}

// docs are the four documents of a bundle_install entry.
type docs struct {
	version                                uint64
	bundle, bundleSigs, policy, policySigs []byte
}

// signDocs sets b's policy hash and returns the canonical bundle and policy
// with detached SSHSIG signatures by every signer.
func (f *fixture) signDocs(b *trust.Bundle, pol *trust.Policy, signers ...ssh.Signer) docs {
	f.t.Helper()
	d := docs{version: b.Version}
	var err error
	if d.policy, err = pol.Canonical(); err != nil {
		f.t.Fatal(err)
	}
	b.PolicySHA256 = trust.SHA256Hex(d.policy)
	if d.bundle, err = b.Canonical(); err != nil {
		f.t.Fatal(err)
	}
	for _, s := range signers {
		bs, err := sshsig.Sign(rand.Reader, s, trust.NamespaceBundle, d.bundle)
		if err != nil {
			f.t.Fatal(err)
		}
		ps, err := sshsig.Sign(rand.Reader, s, trust.NamespacePolicy, d.policy)
		if err != nil {
			f.t.Fatal(err)
		}
		d.bundleSigs, d.policySigs = append(d.bundleSigs, bs...), append(d.policySigs, ps...)
	}
	return d
}

// addBundle logs a bundle_install entry for d.
func (f *fixture) addBundle(d docs) {
	f.t.Helper()
	b, err := (&tlog.BundleInstallBody{BundleVersion: d.version, Bundle: d.bundle, BundleSigs: d.bundleSigs, Policy: d.policy, PolicySigs: d.policySigs}).Encode()
	if err != nil {
		f.t.Fatal(err)
	}
	f.add(tlog.KindBundleInstall, b)
}

// add appends a leaf of kind with body at the next index.
func (f *fixture) add(kind tlog.Kind, body []byte) {
	f.t.Helper()
	f.micros++
	raw, err := tlog.MarshalLeaf(tlog.Leaf{Index: uint64(len(f.leaves)), TimeMicros: f.micros, Kind: kind, Body: body})
	if err != nil {
		f.t.Fatal(err)
	}
	f.leaves = append(f.leaves, raw)
}

// newCert issues a real certificate through cert.Build.
func (f *fixture) newCert(serial uint64, now time.Time) *ssh.Certificate {
	f.t.Helper()
	subject := newSigner(f.t, "ed25519").PublicKey()
	f.request++
	keyID := cert.KeyID{CA: "user", Subject: "u:alice", Request: strings.Repeat(hex.EncodeToString([]byte{f.request}), 16), Policy: 1, Serial: serial}
	c, err := cert.Build(cert.Request{
		Profile: cert.DefaultUserProfile(), Subject: subject, Principals: []string{"alice"},
		Now: now, ValidFor: time.Hour, KeyID: keyID, Serial: serial,
	}, f.ca, rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

// issueBody returns the issue leaf body for c.
func issueBody(t testing.TB, c *ssh.Certificate, serial uint64) []byte {
	t.Helper()
	b, err := (&tlog.IssueBody{CARole: uint8(wire.CARoleUser), Serial: serial, PolicyVersion: 1, Cert: c.Marshal(), KeyID: c.KeyId}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// addIssue issues and logs one certificate with the next serial.
func (f *fixture) addIssue() {
	f.t.Helper()
	f.serial++
	f.add(tlog.KindIssue, issueBody(f.t, f.newCert(f.serial, issuedAt(f.serial)), f.serial))
}

func (f *fixture) addRefusal() {
	f.t.Helper()
	b, err := (&tlog.RefusalBody{PeerUID: 1000, Reason: tlog.ReasonBadPrincipal, Detail: "bad_principal"}).Encode()
	if err != nil {
		f.t.Fatal(err)
	}
	f.add(tlog.KindRefusal, b)
}

// checkpoint signs the checkpoint for the first n leaves with key.
func (f *fixture) checkpointWith(key ssh.Signer, origin string, n int) []byte {
	f.t.Helper()
	var hashes [][]byte
	for _, l := range f.leaves[:n] {
		hashes = append(hashes, tlog.HashLeaf(l))
	}
	tree, err := tlog.FromHashes(hashes)
	if err != nil {
		f.t.Fatal(err)
	}
	root, err := tree.Root()
	if err != nil {
		f.t.Fatal(err)
	}
	ns, err := tlog.NewNoteSigner(origin, key)
	if err != nil {
		f.t.Fatal(err)
	}
	msg, err := tlog.SignCheckpoint(tlog.Checkpoint{Origin: origin, Size: uint64(n), Root: root}, ns) //nolint:gosec // G115: test size
	if err != nil {
		f.t.Fatal(err)
	}
	return msg
}

func (f *fixture) checkpoint(n int) []byte {
	return f.checkpointWith(f.logKey, tlog.Origin(f.logKey.PublicKey()), n)
}

// lines exports the whole log, checkpointed by the log key, as JSONL lines.
func (f *fixture) lines() []string {
	f.t.Helper()
	var buf bytes.Buffer
	if _, err := Export(context.Background(), &buf, &memLog{leaves: f.leaves, note: f.checkpoint(len(f.leaves))}); err != nil {
		f.t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
}

func join(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

func (f *fixture) verify(export string, previous []byte) (*Report, error) {
	return Verify(strings.NewReader(export), Options{Pins: f.pins(), Threshold: 1, Previous: previous})
}

// standard is a log of two issuances, a refusal and an issuance.
func standard(t testing.TB, logAlg string) *fixture {
	f := newFixture(t, logAlg)
	f.addIssue()
	f.addIssue()
	f.addRefusal()
	f.addIssue()
	return f
}

func TestVerifyOK(t *testing.T) {
	for _, alg := range []string{"ed25519", "p256"} {
		t.Run(alg, func(t *testing.T) {
			f := standard(t, alg)
			rep, err := f.verify(join(f.lines()), nil)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if rep.Size != 5 || rep.Serials != 3 || rep.Counts[tlog.KindIssue] != 3 || rep.Counts[tlog.KindRefusal] != 1 ||
				rep.Counts[tlog.KindBundleInstall] != 1 || rep.IssuedByCA["user"] != 3 || rep.BundleVersion != 1 || rep.PolicyVersion != 1 {
				t.Fatalf("report %+v", rep)
			}
		})
	}
}

// leafLine re-encodes line with its leaf bytes replaced.
func leafLine(t *testing.T, line string, edit func([]byte) []byte) string {
	t.Helper()
	var l ExportLine
	if err := json.Unmarshal([]byte(line), &l); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(l.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	l.Leaf = base64.StdEncoding.EncodeToString(edit(append([]byte(nil), raw...)))
	out, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// TestVerifyDetectsTampering: every modification of the export fails with a
// specific reason; editing only the informational "decoded" object does
// not.
func TestVerifyDetectsTampering(t *testing.T) {
	f := standard(t, "ed25519")
	all := f.lines() // bundle_install, 4 leaf lines, checkpoint
	bi, base := all[0], all[1:]
	cp := base[4]
	other := newSigner(t, "ed25519")
	// header (22 domain + 8 index + 8 time + 1 kind + 3 length) + role 1 +
	// serial 8 + policy 8 lands inside the request digest.
	const digestByte = 42 + 17 + 5
	cases := []struct {
		name  string
		lines func() []string
		want  string // "" = must verify
	}{
		{"flipped_leaf_byte", func() []string {
			l := append([]string(nil), base...)
			l[1] = leafLine(t, l[1], func(b []byte) []byte { b[digestByte] ^= 1; return b })
			return l
		}, "root mismatch"},
		{"removed_leaf_line", func() []string { return append(append([]string(nil), base[:1]...), base[2:]...) }, "missing"},
		{"truncated_tail_keeps_checkpoint", func() []string { return []string{base[0], base[1], cp} }, "checkpoint covers 5 entries"},
		{"checkpoint_other_key", func() []string {
			l := append([]string(nil), base[:4]...)
			forged := f.checkpointWith(other, tlog.Origin(f.logKey.PublicKey()), 5)
			out, _ := json.Marshal(ExportLine{Checkpoint: string(forged)})
			return append(l, string(out))
		}, "not signed by the log key"},
		{"checkpoint_not_last", func() []string { return []string{base[0], base[1], base[2], cp, base[3]} }, "not last"},
		{"two_checkpoint_lines", func() []string { return append(append([]string(nil), base...), cp) }, "more than one checkpoint"},
		{"duplicate_index", func() []string { return []string{base[0], base[1], base[1], base[2], base[3], cp} }, "repeated"},
		{"swapped_lines", func() []string { return []string{base[1], base[0], base[2], base[3], cp} }, "out of order"},
		{"no_leaf_after_bundle", func() []string { return nil }, "empty log"},
		{"no_checkpoint", func() []string { return base[:4] }, "empty log"},
		{"unknown_field", func() []string {
			l := append([]string(nil), base...)
			l[0] = strings.Replace(l[0], `{"index"`, `{"extra":1,"index"`, 1)
			return l
		}, "unknown field"},
		{"blank_line", func() []string { return []string{base[0], "", base[1], base[2], base[3], cp} }, "empty line"},
		{"decoded_only_edit_still_ok", func() []string {
			l := append([]string(nil), base...)
			var line ExportLine
			if err := json.Unmarshal([]byte(l[0]), &line); err != nil {
				t.Fatal(err)
			}
			line.Decoded = json.RawMessage(`{"kind":"issue","serial":1,"principals":["root"],"note":"edited"}`)
			out, _ := json.Marshal(line)
			l[0] = string(out)
			return l
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := f.verify(join(append([]string{bi}, tc.lines()...)), nil)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Verify accepted the tampered export: %+v", rep)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Verify error = %q, want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestVerifyEmpty: an export without entries or without a checkpoint
// verifies nothing.
func TestVerifyEmpty(t *testing.T) {
	f := newFixture(t, "ed25519")
	cp := f.lines()[1]
	for name, export := range map[string]string{"empty_export": "", "checkpoint_without_entries": join([]string{cp})} {
		t.Run(name, func(t *testing.T) {
			if _, err := f.verify(export, nil); err == nil || !strings.Contains(err.Error(), "empty log") {
				t.Fatalf("Verify error = %v, want empty log", err)
			}
		})
	}
}

// forgeCert signs c with ca outside cert.Build (as a compromised CA or a
// log-key holder rewriting history could), setting the nonce, signature
// key and signature over the certificate's signed bytes.
func forgeCert(t *testing.T, c *ssh.Certificate, ca ssh.Signer, sigKey ssh.PublicKey) *ssh.Certificate {
	t.Helper()
	c.Nonce = make([]byte, 32)
	if _, err := rand.Read(c.Nonce); err != nil {
		t.Fatal(err)
	}
	c.SignatureKey = sigKey
	c.Signature = nil
	out := c.Marshal()
	sig, err := ca.Sign(rand.Reader, out[:len(out)-4])
	if err != nil {
		t.Fatal(err)
	}
	c.Signature = sig
	return c
}

// TestVerifyChecksCertificates: a log-key holder can re-sign checkpoints,
// so audit verify also re-checks every logged certificate.
func TestVerifyChecksCertificates(t *testing.T) {
	cases := []struct {
		name  string
		build func(t *testing.T, f *fixture)
		want  string
	}{
		{"cert_bad_signature", func(t *testing.T, f *fixture) {
			f.serial++
			c := f.newCert(f.serial, issuedAt(f.serial))
			c.Signature.Blob = append([]byte(nil), c.Signature.Blob...)
			c.Signature.Blob[0] ^= 1
			f.add(tlog.KindIssue, issueBody(t, c, f.serial))
		}, "CA signature"},
		{"leaf_serial_differs_from_cert", func(t *testing.T, f *fixture) {
			f.serial++
			f.add(tlog.KindIssue, issueBody(t, f.newCert(f.serial, issuedAt(f.serial)), f.serial+1))
		}, "serial"},
		{"serial_not_increasing", func(t *testing.T, f *fixture) {
			f.addIssue()
			s := f.serial - 10
			f.add(tlog.KindIssue, issueBody(t, f.newCert(s, issuedAt(s)), s))
		}, "serial"},
		{"serial_repeated", func(t *testing.T, f *fixture) {
			f.addIssue()
			f.add(tlog.KindIssue, issueBody(t, f.newCert(f.serial, issuedAt(f.serial)), f.serial))
		}, "serial"},
		{"key_id_serial_differs", func(t *testing.T, f *fixture) {
			f.serial++
			c := f.newCert(f.serial, issuedAt(f.serial))
			c.KeyId = strings.Replace(c.KeyId, fmt.Sprintf("/ser=%d", f.serial), fmt.Sprintf("/ser=%d", f.serial+1), 1)
			c = forgeCert(t, c, f.ca, f.ca.PublicKey())
			b, err := (&tlog.IssueBody{CARole: 1, Serial: f.serial, Cert: c.Marshal(), KeyID: c.KeyId}).Encode()
			if err != nil {
				t.Fatal(err)
			}
			f.add(tlog.KindIssue, b)
		}, "key ID"},
		// The admin path issues kr1; a kr2 (login) key ID on an issue
		// leaf would pass an admin issuance off as a passkey login.
		{"issue_with_kr2_key_id", func(t *testing.T, f *fixture) {
			f.serial++
			c := f.newCert(f.serial, issuedAt(f.serial))
			kid, err := cert.ParseKeyID(c.KeyId)
			if err != nil {
				t.Fatal(err)
			}
			kid.Directory, kid.Roles = 1, []string{"ops"}
			c.KeyId = kid.String()
			f.add(tlog.KindIssue, issueBody(t, forgeCert(t, c, f.ca, f.ca.PublicKey()), f.serial))
		}, "kr1"},
		{"leaf_key_id_differs", func(t *testing.T, f *fixture) {
			f.serial++
			c := f.newCert(f.serial, issuedAt(f.serial))
			b, err := (&tlog.IssueBody{CARole: 1, Serial: f.serial, Cert: c.Marshal(), KeyID: c.KeyId + "x"}).Encode()
			if err != nil {
				t.Fatal(err)
			}
			f.add(tlog.KindIssue, b)
		}, "key ID"},
		{"signature_key_is_certificate", func(t *testing.T, f *fixture) {
			f.serial++
			caCert := f.newCert(f.serial, issuedAt(f.serial)) // a certificate standing in as the CA key
			f.serial++
			c := f.newCert(f.serial, issuedAt(f.serial))
			c = forgeCert(t, c, f.ca, caCert)
			f.add(tlog.KindIssue, issueBody(t, c, f.serial))
		}, "certificate"},
		{"leaf_time_decreases", func(_ *testing.T, f *fixture) {
			f.addIssue()
			f.micros -= 10
			f.addRefusal()
		}, "time"},
		{"leaf_records_wrong_index", func(t *testing.T, f *fixture) {
			f.addRefusal()
			b, err := (&tlog.RefusalBody{Reason: tlog.ReasonMalformed}).Encode()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := tlog.MarshalLeaf(tlog.Leaf{Index: 7, TimeMicros: f.micros + 1, Kind: tlog.KindRefusal, Body: b})
			if err != nil {
				t.Fatal(err)
			}
			f.leaves = append(f.leaves, raw)
		}, "records index"},
		// C-WR-06: a CA-key holder signing outside the role's profile of
		// the policy in force (user: 43200 s, permit-pty only).
		{"validity_at_policy_cap_ok", func(t *testing.T, f *fixture) {
			f.serial++
			c := f.newCert(f.serial, issuedAt(f.serial))
			c.ValidBefore = c.ValidAfter + 43200 + 300
			f.add(tlog.KindIssue, issueBody(t, forgeCert(t, c, f.ca, f.ca.PublicKey()), f.serial))
		}, ""},
		{"validity_above_policy_cap", func(t *testing.T, f *fixture) {
			f.serial++
			c := f.newCert(f.serial, issuedAt(f.serial))
			c.ValidBefore = c.ValidAfter + 43200 + 300 + 1
			f.add(tlog.KindIssue, issueBody(t, forgeCert(t, c, f.ca, f.ca.PublicKey()), f.serial))
		}, "outside the user profile of policy v1"},
		{"extension_outside_policy", func(t *testing.T, f *fixture) {
			f.serial++
			c := f.newCert(f.serial, issuedAt(f.serial))
			c.Extensions["permit-agent-forwarding"] = ""
			f.add(tlog.KindIssue, issueBody(t, forgeCert(t, c, f.ca, f.ca.PublicKey()), f.serial))
		}, "extension"},
		{"critical_option_outside_policy", func(t *testing.T, f *fixture) {
			f.serial++
			c := f.newCert(f.serial, issuedAt(f.serial))
			c.CriticalOptions = map[string]string{"force-command": "/bin/sh"}
			f.add(tlog.KindIssue, issueBody(t, forgeCert(t, c, f.ca, f.ca.PublicKey()), f.serial))
		}, "critical option"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "ed25519")
			f.addIssue()
			tc.build(t, f)
			_, err := f.verify(join(f.lines()), nil)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Verify error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestVerifyChecksIssuanceTime (F-WR-01): cert.Build sets ValidAfter to the
// issuance time minus its five-minute backdate, and the signer issues at a
// time between the serial (a microsecond clock reading, serial.Next) and
// the leaf time. A logged certificate whose validity starts anywhere else,
// postdated or backdated, is one the signer could not have produced, even
// with a span within the profile's cap.
func TestVerifyChecksIssuanceTime(t *testing.T) {
	year := 365 * 24 * time.Hour
	cases := []struct {
		name  string
		start time.Time // the log's first leaf time and serial
		build func(t *testing.T, f *fixture)
		want  string
	}{
		{"expired_certificate_still_ok", time.Now().Add(-2 * year), func(_ *testing.T, f *fixture) {
			f.addIssue()
		}, ""},
		{"postdated_to_2030", time.Now(), func(t *testing.T, f *fixture) {
			f.serial++
			c := f.newCert(f.serial, time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) // a 1 h span, within the 12 h cap
			f.add(tlog.KindIssue, issueBody(t, c, f.serial))
		}, "valid after"},
		{"postdated_by_a_minute", time.Now(), func(t *testing.T, f *fixture) {
			f.serial++
			f.add(tlog.KindIssue, issueBody(t, f.newCert(f.serial, issuedAt(f.serial).Add(time.Minute)), f.serial))
		}, "valid after"},
		{"backdated_a_year", time.Now(), func(t *testing.T, f *fixture) {
			f.serial++
			f.add(tlog.KindIssue, issueBody(t, f.newCert(f.serial, issuedAt(f.serial).Add(-year)), f.serial))
		}, "valid after"},
		{"serial_after_leaf_time", time.Now(), func(t *testing.T, f *fixture) {
			f.serial = f.micros + uint64(time.Second/time.Microsecond)
			f.add(tlog.KindIssue, issueBody(t, f.newCert(f.serial, issuedAt(f.serial)), f.serial))
		}, "serial"},
		// The signer raises a leaf's time to its predecessor's when the
		// clock stepped back (appendLocked): a refusal logged an hour
		// ahead, then an issuance at the corrected clock.
		{"leaf_time_raised_ok", time.Now(), func(_ *testing.T, f *fixture) {
			f.micros += uint64(time.Hour / time.Microsecond)
			f.addRefusal()
			f.addIssue()
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixtureAt(t, "ed25519", tc.start)
			f.addIssue()
			tc.build(t, f)
			_, err := f.verify(join(f.lines()), nil)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Verify error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestIdenticalRefusalsAreDistinctEntries: two leaves with identical
// content except index and time both count (VIS-01 adjacency).
func TestIdenticalRefusalsAreDistinctEntries(t *testing.T) {
	f := newFixture(t, "ed25519")
	f.addRefusal()
	f.addRefusal()
	rep, err := f.verify(join(f.lines()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Size != 3 || rep.Counts[tlog.KindRefusal] != 2 {
		t.Fatalf("report %+v, want two refusal entries", rep)
	}
}

func TestVerifyPrevious(t *testing.T) {
	f := standard(t, "ed25519")
	export := join(f.lines())

	t.Run("previous_ok", func(t *testing.T) {
		if _, err := f.verify(export, f.checkpoint(3)); err != nil {
			t.Fatalf("Verify with an earlier checkpoint of this log: %v", err)
		}
	})
	t.Run("previous_same_size_ok", func(t *testing.T) {
		if _, err := f.verify(export, f.checkpoint(5)); err != nil {
			t.Fatalf("Verify with the current checkpoint as previous: %v", err)
		}
	})
	t.Run("previous_rewritten", func(t *testing.T) {
		g := &fixture{t: t, logKey: f.logKey, ca: f.ca, micros: f.micros, serial: f.serial}
		g.addRefusal()
		g.addRefusal()
		g.addRefusal()
		_, err := f.verify(export, g.checkpoint(3))
		if err == nil || !strings.Contains(err.Error(), "log rewritten") {
			t.Fatalf("Verify error = %v, want log rewritten", err)
		}
	})
	t.Run("previous_shrank", func(t *testing.T) {
		g := standard(t, "ed25519")
		g.logKey = f.logKey
		g.addRefusal()
		_, err := f.verify(export, g.checkpoint(6))
		if err == nil || !strings.Contains(err.Error(), "log shrank") {
			t.Fatalf("Verify error = %v, want log shrank", err)
		}
	})
	t.Run("previous_other_key", func(t *testing.T) {
		other := newSigner(t, "ed25519")
		_, err := f.verify(export, f.checkpointWith(other, tlog.Origin(f.logKey.PublicKey()), 3))
		if err == nil || !strings.Contains(err.Error(), "previous") {
			t.Fatalf("Verify error = %v, want a previous-checkpoint error", err)
		}
	})
}

// roleProfile returns a certificate profile of certType for test
// certificates of any role.
func roleProfile(certType uint32) cert.Profile {
	p := cert.Profile{CertType: certType, MaxTTL: 24 * time.Hour}
	if certType == ssh.UserCert {
		p.DefaultExtensions = map[string]string{"permit-pty": ""}
	}
	return p
}

// addRoleIssue logs a certificate of certType for CA role, signed by ca,
// whose key ID carries pol and whose leaf records leafPol.
func (f *fixture) addRoleIssue(role wire.CARole, ca ssh.Signer, certType uint32, pol, leafPol uint64) {
	f.t.Helper()
	f.serial++
	f.request++
	keyID := cert.KeyID{CA: role.String(), Subject: "s:e2e", Request: strings.Repeat(hex.EncodeToString([]byte{f.request}), 16), Policy: pol, Serial: f.serial}
	c, err := cert.Build(cert.Request{
		Profile: roleProfile(certType), Subject: newSigner(f.t, "ed25519").PublicKey(), Principals: []string{"alice"},
		Now: issuedAt(f.serial), ValidFor: time.Hour, KeyID: keyID, Serial: f.serial,
	}, ca, rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	b, err := (&tlog.IssueBody{CARole: uint8(role), Serial: f.serial, PolicyVersion: leafPol, Cert: c.Marshal(), KeyID: c.KeyId}).Encode()
	if err != nil {
		f.t.Fatal(err)
	}
	f.add(tlog.KindIssue, b)
}

// successor returns the version 2 bundle after the genesis bundle g (the
// same keys unless edit changes them).
func (f *fixture) successor(g docs, edit func(*trust.Bundle)) *trust.Bundle {
	f.t.Helper()
	prev, err := trust.ParseBundle(g.bundle)
	if err != nil {
		f.t.Fatal(err)
	}
	next := *prev
	next.Version, next.Prev = 2, trust.SHA256Hex(g.bundle)
	if edit != nil {
		edit(&next)
	}
	return &next
}

// TestVerifyAnchoring (VIS-03): audit verify trusts the log key and the CA
// keys only through bundle_install entries that verify against the
// operator's pins, and checks every issuance against the bundle and policy
// in force.
func TestVerifyAnchoring(t *testing.T) {
	type tc struct {
		name      string
		build     func(t *testing.T) (*fixture, Options)
		want      string // "" = must verify
		wantCheck func(t *testing.T, rep *Report)
	}
	pinsOf := func(signers ...ssh.Signer) []string {
		var out []string
		for _, s := range signers {
			out = append(out, ssh.FingerprintSHA256(s.PublicKey()))
		}
		return out
	}
	// standardOpts verifies against the fixture's own root.
	standardOpts := func(f *fixture) Options { return Options{Pins: f.pins(), Threshold: 1} }
	// twoRoots is a fixture whose genesis bundle lists roots A and B with
	// the given threshold and is signed by signers.
	twoRoots := func(t *testing.T, threshold uint32, signers func(a, b ssh.Signer) []ssh.Signer) (*fixture, ssh.Signer, ssh.Signer) {
		f := newBareFixture(t, "ed25519")
		a, b := f.root, newSigner(t, "ed25519")
		g := f.genesis()
		g.Root = trust.RootSet{Keys: []trust.RootKey{
			{Key: trust.FormatKey(a.PublicKey()), Custody: "software"},
			{Key: trust.FormatKey(b.PublicKey()), Custody: "software"},
		}, Threshold: threshold}
		f.addBundle(f.signDocs(g, f.policy(), signers(a, b)...))
		f.addIssue()
		return f, a, b
	}
	cases := []tc{
		{"control_ok", func(t *testing.T) (*fixture, Options) {
			f := newFixture(t, "ed25519")
			f.addIssue()
			return f, standardOpts(f)
		}, "", func(t *testing.T, rep *Report) {
			if rep.BundleVersion != 1 || rep.PolicyVersion != 1 || rep.IssuedByCA["user"] != 1 {
				t.Fatalf("report %+v", rep)
			}
		}},
		{"unpinned_root", func(t *testing.T) (*fixture, Options) {
			// The bundle lists and is signed by its own root; the operator
			// pinned another root.
			f := newFixture(t, "ed25519")
			f.addIssue()
			return f, Options{Pins: pinsOf(newSigner(t, "ed25519")), Threshold: 1}
		}, "not anchored in the pinned roots", nil},
		{"bundle_signed_by_unpinned_root", func(t *testing.T) (*fixture, Options) {
			// The bundle lists the pinned root but only another key signed it.
			f := newBareFixture(t, "ed25519")
			f.addBundle(f.signDocs(f.genesis(), f.policy(), newSigner(t, "ed25519")))
			f.addIssue()
			return f, standardOpts(f)
		}, "threshold not met", nil},
		{"pins_name_other_root", func(t *testing.T) (*fixture, Options) {
			f := newFixture(t, "ed25519")
			f.addIssue()
			return f, Options{Pins: append(f.pins(), pinsOf(newSigner(t, "ed25519"))...), Threshold: 1}
		}, "not anchored in the pinned roots", nil},
		{"threshold_not_met", func(t *testing.T) (*fixture, Options) {
			// Roots A and B at threshold 2, but only A signed.
			f, a, b := twoRoots(t, 2, func(a, _ ssh.Signer) []ssh.Signer { return []ssh.Signer{a} })
			return f, Options{Pins: pinsOf(a, b), Threshold: 2}
		}, "threshold not met", nil},
		{"threshold_above_bundle", func(t *testing.T) (*fixture, Options) {
			// Both roots signed a threshold-1 bundle; the operator demands 2.
			f, a, b := twoRoots(t, 1, func(a, b ssh.Signer) []ssh.Signer { return []ssh.Signer{a, b} })
			return f, Options{Pins: pinsOf(a, b), Threshold: 2}
		}, "not anchored in the pinned roots", nil},
		{"two_roots_threshold_2_ok", func(t *testing.T) (*fixture, Options) {
			f, a, b := twoRoots(t, 2, func(a, b ssh.Signer) []ssh.Signer { return []ssh.Signer{a, b} })
			return f, Options{Pins: pinsOf(a, b), Threshold: 2}
		}, "", nil},
		{"threshold_zero", func(t *testing.T) (*fixture, Options) {
			f := newFixture(t, "ed25519")
			f.addIssue()
			return f, Options{Pins: f.pins(), Threshold: 0}
		}, "threshold", nil},
		{"no_pins", func(t *testing.T) (*fixture, Options) {
			f := newFixture(t, "ed25519")
			f.addIssue()
			return f, Options{Threshold: 1}
		}, "no pinned root", nil},
		{"host_ca_under_user_role", func(t *testing.T) (*fixture, Options) {
			f := newFixture(t, "ed25519")
			f.addRoleIssue(wire.CARoleUser, f.hostCA, ssh.UserCert, 1, 1)
			return f, standardOpts(f)
		}, "not by the role's active CA", nil},
		{"machine_ca_under_user_role", func(t *testing.T) (*fixture, Options) {
			f := newFixture(t, "ed25519")
			f.addRoleIssue(wire.CARoleUser, f.machineCA, ssh.UserCert, 1, 1)
			return f, standardOpts(f)
		}, "not by the role's active CA", nil},
		{"user_ca_under_host_role", func(t *testing.T) (*fixture, Options) {
			f := newFixture(t, "ed25519")
			f.addRoleIssue(wire.CARoleHost, f.ca, ssh.HostCert, 1, 1)
			return f, standardOpts(f)
		}, "not by the role's active CA", nil},
		{"every_role_ok", func(t *testing.T) (*fixture, Options) {
			f := newFixture(t, "ed25519")
			f.addRoleIssue(wire.CARoleUser, f.ca, ssh.UserCert, 1, 1)
			f.addRoleIssue(wire.CARoleHost, f.hostCA, ssh.HostCert, 1, 1)
			f.addRoleIssue(wire.CARoleMachine, f.machineCA, ssh.UserCert, 1, 1)
			return f, standardOpts(f)
		}, "", func(t *testing.T, rep *Report) {
			if rep.IssuedByCA["user"] != 1 || rep.IssuedByCA["host"] != 1 || rep.IssuedByCA["machine"] != 1 {
				t.Fatalf("issued by CA = %v, want one per role", rep.IssuedByCA)
			}
		}},
		{"user_cert_type_under_host_role", func(t *testing.T) (*fixture, Options) {
			f := newFixture(t, "ed25519")
			f.addRoleIssue(wire.CARoleHost, f.hostCA, ssh.UserCert, 1, 1)
			return f, standardOpts(f)
		}, "certificate type", nil},
		{"host_cert_type_under_machine_role", func(t *testing.T) (*fixture, Options) {
			f := newFixture(t, "ed25519")
			f.addRoleIssue(wire.CARoleMachine, f.machineCA, ssh.HostCert, 1, 1)
			return f, standardOpts(f)
		}, "certificate type", nil},
		{"issue_before_bundle", func(t *testing.T) (*fixture, Options) {
			f := newBareFixture(t, "ed25519")
			f.addIssue()
			f.addBundle(f.signDocs(f.genesis(), f.policy(), f.root))
			return f, standardOpts(f)
		}, "before the first bundle_install", nil},
		{"no_bundle", func(t *testing.T) (*fixture, Options) {
			f := newBareFixture(t, "ed25519")
			f.addRefusal()
			return f, standardOpts(f)
		}, "no bundle_install", nil},
		{"policy_version_mismatch", func(t *testing.T) (*fixture, Options) {
			f := newFixture(t, "ed25519")
			f.addRoleIssue(wire.CARoleUser, f.ca, ssh.UserCert, 2, 2)
			return f, standardOpts(f)
		}, "pol=2", nil},
		{"leaf_policy_version_mismatch", func(t *testing.T) (*fixture, Options) {
			// The certificate says pol=1, the leaf records policy 2.
			f := newFixture(t, "ed25519")
			f.addRoleIssue(wire.CARoleUser, f.ca, ssh.UserCert, 1, 2)
			return f, standardOpts(f)
		}, "policy version", nil},
		{"bundle_version_field_mismatch", func(t *testing.T) (*fixture, Options) {
			f := newBareFixture(t, "ed25519")
			d := f.signDocs(f.genesis(), f.policy(), f.root)
			d.version = 7
			f.addBundle(d)
			f.addIssue()
			return f, standardOpts(f)
		}, "bundle version", nil},
		{"successor_same_log_key_ok", func(t *testing.T) (*fixture, Options) {
			f := newBareFixture(t, "ed25519")
			g := f.signDocs(f.genesis(), f.policy(), f.root)
			f.addBundle(g)
			f.addIssue()
			f.addBundle(f.signDocs(f.successor(g, nil), f.policy(), f.root))
			f.addIssue()
			return f, standardOpts(f)
		}, "", func(t *testing.T, rep *Report) {
			if rep.BundleVersion != 2 || rep.Counts[tlog.KindBundleInstall] != 2 || rep.Serials != 2 {
				t.Fatalf("report %+v, want bundle v2 after two installs and two issuances", rep)
			}
		}},
		{"successor_not_root_signed", func(t *testing.T) (*fixture, Options) {
			f := newBareFixture(t, "ed25519")
			g := f.signDocs(f.genesis(), f.policy(), f.root)
			f.addBundle(g)
			f.addBundle(f.signDocs(f.successor(g, nil), f.policy(), newSigner(t, "ed25519")))
			return f, standardOpts(f)
		}, "not a valid successor", nil},
		// A-WR-02, C-WR-05: a successor's policy chains like the bundle,
		// so pol=N names one policy.
		{"successor_policy_chained_ok", func(t *testing.T) (*fixture, Options) {
			f := newBareFixture(t, "ed25519")
			g := f.signDocs(f.genesis(), f.policy(), f.root)
			f.addBundle(g)
			pol := f.policy()
			pol.Version, pol.Prev = 2, trust.SHA256Hex(g.policy)
			pol.CAProfiles[0].MaxTTLSeconds = 3600
			f.addBundle(f.signDocs(f.successor(g, nil), pol, f.root))
			f.addRoleIssue(wire.CARoleUser, f.ca, ssh.UserCert, 2, 2)
			return f, standardOpts(f)
		}, "", func(t *testing.T, rep *Report) {
			if rep.PolicyVersion != 2 || rep.Serials != 1 {
				t.Fatalf("report %+v, want policy v2 and one issuance", rep)
			}
		}},
		{"successor_policy_same_version_refused", func(t *testing.T) (*fixture, Options) {
			// Another policy (other profile) under the version in force.
			f := newBareFixture(t, "ed25519")
			g := f.signDocs(f.genesis(), f.policy(), f.root)
			f.addBundle(g)
			pol := f.policy()
			pol.CAProfiles[0].MaxTTLSeconds = 3600
			f.addBundle(f.signDocs(f.successor(g, nil), pol, f.root))
			return f, standardOpts(f)
		}, "a changed policy must be version 2", nil},
		{"successor_policy_unchained_refused", func(t *testing.T) (*fixture, Options) {
			f := newBareFixture(t, "ed25519")
			g := f.signDocs(f.genesis(), f.policy(), f.root)
			f.addBundle(g)
			pol := f.policy()
			pol.Version, pol.Prev = 2, trust.SHA256Hex([]byte("another policy"))
			f.addBundle(f.signDocs(f.successor(g, nil), pol, f.root))
			return f, standardOpts(f)
		}, "a changed policy must be version 2", nil},
		{"log_key_change", func(t *testing.T) (*fixture, Options) {
			// A change to a key no ca_generation entry of role log records
			// (03-13b); TestVerifyLogKeyRotation covers accepted changes.
			f := newBareFixture(t, "ed25519")
			g := f.signDocs(f.genesis(), f.policy(), f.root)
			f.addBundle(g)
			newLog := newSigner(t, "ed25519")
			f.addBundle(f.signDocs(f.successor(g, func(b *trust.Bundle) {
				b.Log = trust.LogEntry{Key: trust.FormatKey(newLog.PublicKey()), Alg: newLog.PublicKey().Type(), Custody: "agent", Origin: tlog.Origin(newLog.PublicKey())}
			}), f.policy(), f.root))
			return f, standardOpts(f)
		}, "no ca_generation entry of role log records", nil},
		{"successor_ca_rotation_checked", func(t *testing.T) (*fixture, Options) {
			// A successor makes another key the active user CA, which the
			// chain rule refuses (03-12b): an entry other than a next one
			// never changes. The active-CA check of certificates is now
			// reached through a next or an aborted key
			// (TestVerifyCAGeneration/issue_by_next_refused and
			// abort_key_never_signed).
			f := newBareFixture(t, "ed25519")
			g := f.signDocs(f.genesis(), f.policy(), f.root)
			f.addBundle(g)
			f.addIssue()
			newUser := newSigner(t, "ed25519")
			f.addBundle(f.signDocs(f.successor(g, func(b *trust.Bundle) {
				b.CAs[0].Key = trust.FormatKey(newUser.PublicKey())
			}), f.policy(), f.root))
			f.addIssue() // still signed by the old user CA
			return f, standardOpts(f)
		}, "an entry changes (only a next entry may become retired)", nil},
		{"decoded_only_edit_still_ok", func(t *testing.T) (*fixture, Options) {
			f := newFixture(t, "ed25519")
			f.addIssue()
			return f, standardOpts(f)
		}, "", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, opts := c.build(t)
			lines := f.lines()
			if c.name == "decoded_only_edit_still_ok" {
				// The informational object of the bundle_install line names
				// another log key and root; Verify never reads it.
				var line ExportLine
				if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
					t.Fatal(err)
				}
				other := trust.FormatKey(newSigner(t, "ed25519").PublicKey())
				line.Decoded = json.RawMessage(fmt.Sprintf(`{"kind":"bundle_install","bundle_version":1,"log_key":%q,"root":%q}`, other, other))
				out, err := json.Marshal(line)
				if err != nil {
					t.Fatal(err)
				}
				lines[0] = string(out)
			}
			rep, err := Verify(strings.NewReader(join(lines)), opts)
			if c.want == "" {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				if c.wantCheck != nil {
					c.wantCheck(t, rep)
				}
				return
			}
			if err == nil {
				t.Fatalf("Verify accepted the export: %+v", rep)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Verify error = %q, want it to mention %q", err, c.want)
			}
		})
	}
}

// TestVerifyRefusesRetiredRootAsAdmin (F-WR-02, KEY-07): a root stays a
// root after a rotation retires it. Root A signs genesis v1, v2 rotates to
// root B, and v3, signed by B, lists A as an admin. VerifySuccessor sees
// only v3's predecessor (root B), so Verify checks every policy against
// the roots of every bundle installed before it.
func TestVerifyRefusesRetiredRootAsAdmin(t *testing.T) {
	onlyRoot := func(s ssh.Signer) trust.RootSet {
		return trust.RootSet{Keys: []trust.RootKey{{Key: trust.FormatKey(s.PublicKey()), Custody: "software"}}, Threshold: 1}
	}
	chain := func(t *testing.T, admin func(a ssh.Signer) ssh.PublicKey) (*fixture, ssh.Signer) {
		f := newBareFixture(t, "ed25519")
		a, b := f.root, newSigner(t, "ed25519")
		g := f.signDocs(f.genesis(), f.policy(), a)
		f.addBundle(g)
		f.addIssue()
		v2 := f.signDocs(f.successor(g, func(bd *trust.Bundle) { bd.Root = onlyRoot(b) }), f.policy(), a, b)
		f.addBundle(v2)
		p1, err := f.policy().Canonical()
		if err != nil {
			t.Fatal(err)
		}
		pol := f.policy()
		pol.Version, pol.Prev = 2, trust.SHA256Hex(p1)
		pol.Admins = append(pol.Admins, trust.AdminKey{Name: "extra", Key: trust.FormatKey(admin(a))})
		v3 := f.successor(v2, func(bd *trust.Bundle) { bd.Root = onlyRoot(b) })
		v3.Version = 3
		f.addBundle(f.signDocs(v3, pol, b))
		return f, b
	}
	t.Run("retired_root_refused", func(t *testing.T) {
		f, b := chain(t, func(a ssh.Signer) ssh.PublicKey { return a.PublicKey() })
		_, err := Verify(strings.NewReader(join(f.lines())), Options{Pins: []string{ssh.FingerprintSHA256(b.PublicKey())}, Threshold: 1})
		if !errors.Is(err, trust.ErrKeyIsRoot) || !strings.Contains(err.Error(), "entry 3") {
			t.Fatalf("Verify = %v, want trust.ErrKeyIsRoot at entry 3 (the v3 bundle_install)", err)
		}
	})
	t.Run("control_fresh_admin_ok", func(t *testing.T) {
		f, b := chain(t, func(ssh.Signer) ssh.PublicKey { return newSigner(t, "ed25519").PublicKey() })
		rep, err := Verify(strings.NewReader(join(f.lines())), Options{Pins: []string{ssh.FingerprintSHA256(b.PublicKey())}, Threshold: 1})
		if err != nil || rep.BundleVersion != 3 || rep.PolicyVersion != 2 {
			t.Fatalf("Verify = %+v, %v; want bundle v3, policy v2", rep, err)
		}
	})
}

// TestVerifyBundleChainLinear: the retired-root check (KEY-07) costs each
// bundle_install entry work for its own roots and admins only, not for the
// roots of every earlier bundle, so verifying a hostile export of B
// successor bundles is linear in B, not quadratic. Allocations are
// deterministic where time is not: four times the bundles must cost about
// four times the allocations (quadratic growth gave about ten times).
func TestVerifyBundleChainLinear(t *testing.T) {
	allocs := func(bundles int) float64 {
		lf := newLoginFixture(t, false)
		for range bundles {
			lf.installPolicy(func(*trust.Policy) {})
		}
		export := join(lf.lines())
		return testing.AllocsPerRun(1, func() {
			if _, err := lf.verify(export, nil); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
	small, large := allocs(100), allocs(400)
	ratio := large / small
	if ratio > 6 {
		t.Fatalf("Verify of 400 successor bundles allocates %.0f times, of 100 %.0f times: ratio %.1f, want about 4 (linear)", large, small, ratio)
	}
	t.Logf("allocations: 100 bundles %.0f, 400 bundles %.0f, ratio %.1f", small, large, ratio)
}

// TestVerifyAnchorsOnLaterBundle (VIS-03, KEY-07): the pins may name the
// root set of any trust bundle in the log, not only the genesis bundle.
// The first bundle whose root set and threshold are exactly the pins is the
// anchor; the bundles before it are authenticated by the prev-hash chain,
// the ones after it by VerifySuccessor, and pins that match no bundle fail
// closed. This test goes red if anchoring becomes genesis-only again.
func TestVerifyAnchorsOnLaterBundle(t *testing.T) {
	// check is one Verify call over the case's log.
	type check struct {
		pins       []ssh.Signer
		threshold  int    // 0 = 1
		want       string // "" = must verify
		why        string // with want: the specific reason, also required
		wantAnchor uint64
	}
	pinsOf := func(signers ...ssh.Signer) []string {
		var out []string
		for _, s := range signers {
			out = append(out, ssh.FingerprintSHA256(s.PublicKey()))
		}
		return out
	}
	onlyRoot := func(s ssh.Signer) trust.RootSet {
		return trust.RootSet{Keys: []trust.RootKey{{Key: trust.FormatKey(s.PublicKey()), Custody: "software"}}, Threshold: 1}
	}
	// rootSet is the root set of roots at threshold.
	rootSet := func(threshold uint32, roots ...ssh.Signer) trust.RootSet {
		set := trust.RootSet{Threshold: threshold}
		for _, r := range roots {
			set.Keys = append(set.Keys, trust.RootKey{Key: trust.FormatKey(r.PublicKey()), Custody: "software"})
		}
		return set
	}
	// rotatedTo is genesis by root A (the fixture root) and an issuance,
	// then successor v2 with the root set and signers v2 returns for A, and
	// an issuance under v2.
	rotatedTo := func(t *testing.T, v2 func(a ssh.Signer) (trust.RootSet, []ssh.Signer)) (f *fixture, a ssh.Signer) {
		f = newBareFixture(t, "ed25519")
		a = f.root
		g := f.signDocs(f.genesis(), f.policy(), a)
		f.addBundle(g)
		f.addIssue()
		roots, signers := v2(a)
		f.addBundle(f.signDocs(f.successor(g, func(b *trust.Bundle) { b.Root = roots }), f.policy(), signers...))
		f.addIssue()
		return f, a
	}
	// rotated is the homelab rotation: genesis by root A (the fixture
	// root) and an issuance, then successor v2 naming root C, signed by
	// v2Signers, and an issuance under v2. edit changes v2 before signing.
	rotated := func(t *testing.T, edit func(*trust.Bundle), v2Signers func(a, c ssh.Signer) []ssh.Signer) (f *fixture, a, c ssh.Signer) {
		f = newBareFixture(t, "ed25519")
		a, c = f.root, newSigner(t, "ed25519")
		g := f.signDocs(f.genesis(), f.policy(), a)
		f.addBundle(g)
		f.addIssue()
		f.addBundle(f.signDocs(f.successor(g, func(b *trust.Bundle) {
			b.Root = onlyRoot(c)
			if edit != nil {
				edit(b)
			}
		}), f.policy(), v2Signers(a, c)...))
		f.addIssue()
		return f, a, c
	}
	both := func(a, c ssh.Signer) []ssh.Signer { return []ssh.Signer{a, c} }

	cases := []struct {
		name  string
		build func(t *testing.T) (*fixture, []check)
	}{
		{"rotation_new_pins_anchor_v2", func(t *testing.T) (*fixture, []check) {
			f, _, c := rotated(t, nil, both)
			return f, []check{{pins: []ssh.Signer{c}, wantAnchor: 2}}
		}},
		{"rotation_old_pins_anchor_v1", func(t *testing.T) (*fixture, []check) {
			f, a, _ := rotated(t, nil, both)
			return f, []check{{pins: []ssh.Signer{a}, wantAnchor: 1}}
		}},
		{"rotation_twice_pins_middle_anchor_v2", func(t *testing.T) (*fixture, []check) {
			// v3 rotates on from C to D: pins C anchor on v2, and v3 is
			// still checked as v2's successor.
			f := newBareFixture(t, "ed25519")
			a, c, d := f.root, newSigner(t, "ed25519"), newSigner(t, "ed25519")
			g := f.signDocs(f.genesis(), f.policy(), a)
			f.addBundle(g)
			v2 := f.signDocs(f.successor(g, func(b *trust.Bundle) { b.Root = onlyRoot(c) }), f.policy(), a, c)
			f.addBundle(v2)
			v3 := f.successor(v2, func(b *trust.Bundle) { b.Root = onlyRoot(d) })
			v3.Version = 3
			f.addBundle(f.signDocs(v3, f.policy(), c, d))
			f.addIssue()
			return f, []check{
				{pins: []ssh.Signer{a}, wantAnchor: 1},
				{pins: []ssh.Signer{c}, wantAnchor: 2},
				{pins: []ssh.Signer{d}, wantAnchor: 3},
			}
		}},
		{"fork_under_old_pins", func(t *testing.T) (*fixture, []check) {
			// Accepted property, not a bug: root A, exposed, signs a
			// separate genesis with its own log key and CAs. Pins of A
			// anchor whatever A signed, so the fork verifies under them;
			// pins of the new root C refuse it, because no bundle of the
			// fork has C's root set. After rotating away from exposed
			// roots, auditors pin the new roots (root-ceremony.md).
			_, a, c := rotated(t, nil, both)
			fork := newBareFixture(t, "ed25519")
			fork.root = a
			fork.addBundle(fork.signDocs(fork.genesis(), fork.policy(), a))
			fork.addIssue()
			return fork, []check{
				{pins: []ssh.Signer{a}, wantAnchor: 1},
				{pins: []ssh.Signer{c}, want: "not anchored in the pinned roots", why: "pinned root set at threshold 1"},
			}
		}},
		{"v2_not_signed_by_previous_root", func(t *testing.T) (*fixture, []check) {
			f, _, c := rotated(t, nil, func(_, c ssh.Signer) []ssh.Signer { return []ssh.Signer{c} })
			return f, []check{{pins: []ssh.Signer{c}, want: "not a valid successor", why: "(previous roots) signed by 0"}}
		}},
		{"v2_not_signed_by_new_root", func(t *testing.T) (*fixture, []check) {
			// The previous root alone cannot hand trust to a root set
			// that never signed.
			f, a, c := rotated(t, nil, func(a, _ ssh.Signer) []ssh.Signer { return []ssh.Signer{a} })
			return f, []check{
				{pins: []ssh.Signer{c}, want: "not a valid successor", why: "(new roots) signed by 0"},
				{pins: []ssh.Signer{a}, want: "not a valid successor", why: "(new roots) signed by 0"},
			}
		}},
		{"v2_prev_mismatch", func(t *testing.T) (*fixture, []check) {
			f, _, c := rotated(t, func(b *trust.Bundle) { b.Prev = trust.SHA256Hex([]byte("another bundle")) }, both)
			return f, []check{{pins: []ssh.Signer{c}, want: "not a valid successor", why: "is not the previous bundle's SHA-256"}}
		}},
		{"v1_tampered_anchor_v2", func(t *testing.T) (*fixture, []check) {
			// The v1 policy bytes are changed in the log: v1 no longer
			// matches its own policy_sha256.
			f := newBareFixture(t, "ed25519")
			a, c := f.root, newSigner(t, "ed25519")
			g := f.signDocs(f.genesis(), f.policy(), a)
			v2 := f.signDocs(f.successor(g, func(b *trust.Bundle) { b.Root = onlyRoot(c) }), f.policy(), a, c)
			pol := f.policy()
			pol.CAProfiles[0].MaxTTLSeconds = 3600
			tampered := g
			var err error
			if tampered.policy, err = pol.Canonical(); err != nil {
				t.Fatal(err)
			}
			f.addBundle(tampered)
			f.addBundle(v2)
			return f, []check{{pins: []ssh.Signer{c}, want: "not a valid genesis bundle", why: "policy_sha256 does not match"}}
		}},
		{"v1_replaced_and_resigned_anchor_v2", func(t *testing.T) (*fixture, []check) {
			// A holder of the old root A replaces v1 by another genesis
			// it signs (another policy, so other bundle bytes) and keeps
			// the real v2. v1 verifies on its own, but v2's prev names
			// the real v1, so the chain from the anchor breaks.
			f := newBareFixture(t, "ed25519")
			a, c := f.root, newSigner(t, "ed25519")
			g := f.signDocs(f.genesis(), f.policy(), a)
			v2 := f.signDocs(f.successor(g, func(b *trust.Bundle) { b.Root = onlyRoot(c) }), f.policy(), a, c)
			pol := f.policy()
			pol.CAProfiles[0].MaxTTLSeconds = 3600
			f.addBundle(f.signDocs(f.genesis(), pol, a))
			f.addIssue()
			f.addBundle(v2)
			return f, []check{{pins: []ssh.Signer{c}, want: "not a valid successor", why: "is not the previous bundle's SHA-256"}}
		}},
		{"pins_match_no_bundle", func(t *testing.T) (*fixture, []check) {
			f, _, c := rotated(t, nil, both)
			return f, []check{{pins: []ssh.Signer{c, newSigner(t, "ed25519")}, want: "not anchored in the pinned roots", why: "2 pins, 1 roots"}}
		}},
		// G-WR-03: multi-root sets, a root in both sets, duplicate
		// signatures, and a root set that recurs.
		{"two_new_roots_threshold_2_anchor_v2", func(t *testing.T) (*fixture, []check) {
			// v2 names C and D at threshold 2, signed by A, C and D. The
			// anchor must be the exact set at the exact threshold.
			c, d := newSigner(t, "ed25519"), newSigner(t, "ed25519")
			f, a := rotatedTo(t, func(a ssh.Signer) (trust.RootSet, []ssh.Signer) {
				return rootSet(2, c, d), []ssh.Signer{a, c, d}
			})
			return f, []check{
				{pins: []ssh.Signer{c, d}, threshold: 2, wantAnchor: 2},
				{pins: []ssh.Signer{d, c}, threshold: 2, wantAnchor: 2},
				{pins: []ssh.Signer{c, d}, threshold: 1, want: "not anchored in the pinned roots", why: "bundle threshold 2, pinned threshold 1"},
				{pins: []ssh.Signer{c}, threshold: 1, want: "not anchored in the pinned roots", why: "1 pins, 2 roots"},
				{pins: []ssh.Signer{a}, wantAnchor: 1},
			}
		}},
		{"two_new_roots_threshold_2_one_signed", func(t *testing.T) (*fixture, []check) {
			c, d := newSigner(t, "ed25519"), newSigner(t, "ed25519")
			f, _ := rotatedTo(t, func(a ssh.Signer) (trust.RootSet, []ssh.Signer) {
				return rootSet(2, c, d), []ssh.Signer{a, c}
			})
			return f, []check{{pins: []ssh.Signer{c, d}, threshold: 2, want: "not a valid successor", why: "(new roots) signed by 1 of 2 roots, need 2"}}
		}},
		{"duplicate_signature_toward_threshold_2", func(t *testing.T) (*fixture, []check) {
			// C's signature appears twice on both documents; it counts once.
			c, d := newSigner(t, "ed25519"), newSigner(t, "ed25519")
			f, _ := rotatedTo(t, func(a ssh.Signer) (trust.RootSet, []ssh.Signer) {
				return rootSet(2, c, d), []ssh.Signer{a, c, c}
			})
			return f, []check{{pins: []ssh.Signer{c, d}, threshold: 2, want: "not a valid successor", why: "(new roots) signed by 1 of 2 roots, need 2"}}
		}},
		{"root_in_both_sets_counts_toward_both", func(t *testing.T) (*fixture, []check) {
			// v2 keeps A and adds C at threshold 1. A's signature alone
			// meets the previous AND the new threshold (G-WR-02): C is
			// listed without ever signing.
			c := newSigner(t, "ed25519")
			f, a := rotatedTo(t, func(a ssh.Signer) (trust.RootSet, []ssh.Signer) {
				return rootSet(1, a, c), []ssh.Signer{a}
			})
			return f, []check{
				{pins: []ssh.Signer{a, c}, wantAnchor: 2},
				{pins: []ssh.Signer{a}, wantAnchor: 1},
			}
		}},
		{"root_in_both_sets_threshold_2", func(t *testing.T) (*fixture, []check) {
			// v2 keeps A and adds C at threshold 2: A alone meets the
			// previous threshold but not the new one.
			c := newSigner(t, "ed25519")
			alone, _ := rotatedTo(t, func(a ssh.Signer) (trust.RootSet, []ssh.Signer) {
				return rootSet(2, a, c), []ssh.Signer{a}
			})
			if _, err := Verify(strings.NewReader(join(alone.lines())), Options{Pins: []string{ssh.FingerprintSHA256(alone.root.PublicKey())}, Threshold: 1}); err == nil ||
				!strings.Contains(err.Error(), "(new roots) signed by 1 of 2 roots, need 2") {
				t.Fatalf("v2 {A, C} at threshold 2 signed by A alone: Verify error = %v, want the new roots' threshold refusal", err)
			}
			f, a := rotatedTo(t, func(a ssh.Signer) (trust.RootSet, []ssh.Signer) {
				return rootSet(2, a, c), []ssh.Signer{a, c}
			})
			return f, []check{
				{pins: []ssh.Signer{a, c}, threshold: 2, wantAnchor: 2},
				{pins: []ssh.Signer{a, c}, threshold: 1, want: "not anchored in the pinned roots", why: "bundle threshold 2, pinned threshold 1"},
			}
		}},
		{"root_set_recurs_first_match_anchors", func(t *testing.T) (*fixture, []check) {
			// v1 {A} -> v2 {C} -> v3 {A}: pins A anchor on the first bundle
			// with that root set, v1.
			f := newBareFixture(t, "ed25519")
			a, c := f.root, newSigner(t, "ed25519")
			g := f.signDocs(f.genesis(), f.policy(), a)
			f.addBundle(g)
			v2 := f.signDocs(f.successor(g, func(b *trust.Bundle) { b.Root = onlyRoot(c) }), f.policy(), a, c)
			f.addBundle(v2)
			v3 := f.successor(v2, func(b *trust.Bundle) { b.Root = onlyRoot(a) })
			v3.Version = 3
			f.addBundle(f.signDocs(v3, f.policy(), c, a))
			f.addIssue()
			return f, []check{
				{pins: []ssh.Signer{a}, wantAnchor: 1},
				{pins: []ssh.Signer{c}, wantAnchor: 2},
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, checks := tc.build(t)
			export := join(f.lines())
			for _, ch := range checks {
				threshold := ch.threshold
				if threshold == 0 {
					threshold = 1
				}
				rep, err := Verify(strings.NewReader(export), Options{Pins: pinsOf(ch.pins...), Threshold: threshold})
				if ch.want != "" {
					if err == nil {
						t.Fatalf("pins %v: Verify accepted the log, anchored on v%d", pinsOf(ch.pins...), rep.AnchorVersion)
					}
					for _, w := range []string{ch.want, ch.why} {
						if !strings.Contains(err.Error(), w) {
							t.Fatalf("pins %v: Verify error = %q, want it to mention %q", pinsOf(ch.pins...), err, w)
						}
					}
					continue
				}
				if err != nil {
					t.Fatalf("pins %v: Verify: %v", pinsOf(ch.pins...), err)
				}
				if rep.AnchorVersion != ch.wantAnchor {
					t.Fatalf("pins %v: anchored on trust bundle v%d, want v%d", pinsOf(ch.pins...), rep.AnchorVersion, ch.wantAnchor)
				}
			}
		})
	}
}

// TestVerifyKindsWithoutChecks: from plan 02-01 until 02-04, audit verify
// refused every directory_install and login_issue leaf with "not
// verifiable by this version" (T-02-115), and from 03-01 until 03-03 every
// revoke and krl_publish leaf (T-03-07). Plans 02-04 and 03-03 gave those
// kinds real checks; these cases keep the interim leaves, whose bodies
// only encode (the directory bytes are no directory, the request bytes
// prove nothing), and show that the interim refusal was replaced by a
// check, not by a pass:
// Verify still returns an error and no report, the error names the entry
// and its kind, and it is not the interim text. Each export carries a
// checkpoint correctly signed over all its leaves. The control shows every
// Phase 1 kind still verifies.
func TestVerifyKindsWithoutChecks(t *testing.T) {
	encode := func(t *testing.T, b interface{ Encode() ([]byte, error) }) []byte {
		t.Helper()
		out, err := b.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, tc := range []struct {
		name string
		kind tlog.Kind
		body func(t *testing.T) []byte
		want string // the check that must refuse it ("": any but the interim refusal)
	}{
		{"directory_install_unproven_refused", tlog.KindDirectoryInstall, func(t *testing.T) []byte {
			return encode(t, &tlog.DirectoryInstallBody{Version: 1, PolicyVersion: 1, Directory: []byte("not a directory"), Sigs: []byte("no signatures")})
		}, ""},
		{"login_issue_unproven_refused", tlog.KindLoginIssue, func(t *testing.T) []byte {
			return encode(t, &tlog.LoginIssueBody{Serial: 1 << 60, PolicyVersion: 1, DirectoryVersion: 1, Request: []byte("request"),
				Evidence: []wire.Evidence{{Type: wire.EvidenceWebAuthnAssertion, Blob: []byte("assertion")}}, Cert: []byte("cert"), KeyID: "kr2"})
		}, "logged request: "},
		// From 03-01 until 03-03 the default branch refused these two kinds
		// (T-03-07); 03-03 gave them real checks.
		{"revoke_unproven_refused", tlog.KindRevoke, func(t *testing.T) []byte {
			return encode(t, &tlog.RevokeBody{PolicyVersion: 1, ResolvedAtSeconds: 1, Request: []byte("request"),
				Evidence: []wire.Evidence{{Type: wire.EvidenceAdminSSHSIG, Blob: []byte("sig")}},
				Entries:  []tlog.RevokedEntry{{Kind: tlog.RevokedSerial, CAKey: []byte("ca"), Serial: 1}}})
		}, "logged request: "},
		{"krl_publish_unproven_refused", tlog.KindKRLPublish, func(t *testing.T) []byte {
			return encode(t, &tlog.KRLPublishBody{KRLVersion: 1, BundleVersion: 1, Manifest: []byte("manifest"), Sig: []byte("sig")})
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := standard(t, "ed25519")
			idx := len(f.leaves)
			f.add(tc.kind, tc.body(t))
			rep, err := f.verify(join(f.lines()), nil)
			if err == nil || rep != nil {
				t.Fatalf("Verify = %+v, %v; want no report and the refusal of entry %d", rep, err, idx)
			}
			if prefix := fmt.Sprintf("audit: entry %d (%s): ", idx, tc.kind); !strings.HasPrefix(err.Error(), prefix) {
				t.Fatalf("error %q, want it to start with %q", err, prefix)
			}
			if strings.Contains(err.Error(), "not verifiable by this version") {
				t.Fatalf("error %q is the interim refusal, not a check of the %s entry", err, tc.kind)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q, want the check %q", err, tc.want)
			}
			t.Logf("refused by its check: %v", err)
		})
	}
	t.Run("phase1_kinds_still_verify", func(t *testing.T) {
		f := standard(t, "ed25519")
		f.add(tlog.KindCAInit, encode(t, &tlog.CAInitBody{Keys: []tlog.CAInitKey{{Role: "log", PublicKey: []byte{1}, Alg: "ssh-ed25519", Custody: "agent"}}}))
		f.add(tlog.KindClockRegression, encode(t, &tlog.ClockRegressionBody{NowMicros: 1, HighWaterMicros: 2}))
		f.add(tlog.KindRefusalSummary, encode(t, &tlog.RefusalSummaryBody{WindowStartMicros: 1, WindowEndMicros: 2,
			Counts: []tlog.ReasonCount{{Reason: tlog.ReasonMalformed, Count: 3}}}))
		rep, err := f.verify(join(f.lines()), nil)
		if err != nil {
			t.Fatalf("Verify of a log of Phase 1 kinds: %v", err)
		}
		for _, k := range []tlog.Kind{tlog.KindIssue, tlog.KindRefusal, tlog.KindRefusalSummary, tlog.KindClockRegression, tlog.KindCAInit, tlog.KindBundleInstall} {
			if rep.Counts[k] < 1 {
				t.Fatalf("report counts no %s leaf: %+v", k, rep.Counts)
			}
		}
	})
}

// The relying party of the audit login fixtures.
const (
	auditRPID   = "keyroster.example.org"
	auditOrigin = "https://keyroster.example.org"
)

// loginFixture is a fixture whose log also holds directory_install and
// login_issue entries, built with the real directory, webauthn, wire, cert
// and certprofile packages the way the signer writes them (internal/signer
// InstallDirectory and LoginIssue). Like every fixture, its export carries
// a checkpoint signed with the test's own log key over all its leaves, so a
// tampered entry is caught only by the entry checks, never by the
// checkpoint: it models a compromised signer that holds the log key.
type loginFixture struct {
	*fixture
	docs       docs          // the bundle and policy in force
	pol        *trust.Policy // the policy in force
	alice, bob *webauthntest.Authenticator
	dirRaw     []byte // the directory in force
	dirVersion uint64
}

// loginPolicy is the fixture policy, with the WebAuthn RP when withRP and a
// user CA profile that also allows agent and port forwarding as extras and
// the source-address critical option, so cases can tamper with them.
func (f *fixture) loginPolicy(withRP bool) *trust.Policy {
	p := f.policy()
	p.CAProfiles[0].AllowedExtensions = []string{"permit-agent-forwarding", "permit-port-forwarding"}
	p.CAProfiles[0].AllowedCriticalOptions = []string{"source-address"}
	if withRP {
		p.WebAuthn = &trust.WebAuthnRP{RPID: auditRPID, Origins: []string{auditOrigin}}
	}
	return p
}

// newLoginFixture is a log that starts with the genesis bundle_install
// entry under loginPolicy(withRP), on a whole second, with soft
// authenticators for alice (EdDSA) and bob (ES256).
func newLoginFixture(t testing.TB, withRP bool) *loginFixture {
	t.Helper()
	return newLoginFixtureRoot(t, withRP, nil)
}

// newLoginFixtureRoot is newLoginFixture with root as the genesis root
// (nil: a new one).
func newLoginFixtureRoot(t testing.TB, withRP bool, root ssh.Signer) *loginFixture {
	t.Helper()
	f := newBareFixtureAt(t, "ed25519", time.Now().Truncate(time.Second))
	if root != nil {
		f.root = root
	}
	lf := &loginFixture{fixture: f, pol: f.loginPolicy(withRP)}
	lf.docs = f.signDocs(f.genesis(), lf.pol, f.root)
	f.addBundle(lf.docs)
	var err error
	if lf.alice, err = webauthntest.New(webauthn.AlgEdDSA); err != nil {
		t.Fatal(err)
	}
	if lf.bob, err = webauthntest.New(webauthn.AlgES256); err != nil {
		t.Fatal(err)
	}
	return lf
}

// installPolicy logs a successor bundle (the same roots, CAs and log key,
// signed by the fixture root) whose policy is the successor of the policy
// in force (version + 1, prev = its SHA-256), changed by edit.
func (lf *loginFixture) installPolicy(edit func(*trust.Policy)) {
	lf.t.Helper()
	prev, err := trust.ParseBundle(lf.docs.bundle)
	if err != nil {
		lf.t.Fatal(err)
	}
	next := *prev
	next.Version, next.Prev = prev.Version+1, trust.SHA256Hex(lf.docs.bundle)
	p := *lf.pol
	p.Version, p.Prev = lf.pol.Version+1, trust.SHA256Hex(lf.docs.policy)
	edit(&p)
	lf.docs = lf.signDocs(&next, &p, lf.root)
	lf.addBundle(lf.docs)
	lf.pol = &p
}

// directory returns the next directory version, chained to the directory
// in force: alice (her EdDSA credential) holds role ops (principal
// role:ops, 3600 s, extension permit-agent-forwarding), bob (his ES256
// credential) role dev (role:dev, 1800 s). edit changes it before Sort.
func (lf *loginFixture) directory(edit func(*directory.Directory)) *directory.Directory {
	prev := trust.GenesisPrev
	if lf.dirRaw != nil {
		prev = trust.SHA256Hex(lf.dirRaw)
	}
	cred := func(a *webauthntest.Authenticator) []directory.Credential {
		c := a.Credential()
		return []directory.Credential{{ID: base64.RawURLEncoding.EncodeToString(c.ID), Alg: c.Alg, SPKI: base64.StdEncoding.EncodeToString(c.SPKI)}}
	}
	d := &directory.Directory{
		Version: lf.dirVersion + 1,
		Prev:    prev,
		Users: []directory.User{
			{Name: "alice", Status: directory.StatusActive, Credentials: cred(lf.alice)},
			{Name: "bob", Status: directory.StatusActive, Credentials: cred(lf.bob)},
		},
		Roles: []directory.Role{
			{Name: "ops", Principals: []string{"role:ops"}, MaxTTLSeconds: 3600, Extensions: []string{"permit-agent-forwarding"}, Users: []string{"alice"}},
			{Name: "dev", Principals: []string{"role:dev"}, MaxTTLSeconds: 1800, Users: []string{"bob"}},
		},
	}
	if edit != nil {
		edit(d)
	}
	d.Sort()
	return d
}

// role returns d's role name, for edits.
func role(d *directory.Directory, name string) *directory.Role {
	for i := range d.Roles {
		if d.Roles[i].Name == name {
			return &d.Roles[i]
		}
	}
	panic("no role " + name)
}

// addDirectory logs a directory_install entry for d, signed by signers
// (default: the policy admin) under the policy in force, with the body
// changed by edit, and makes d the directory in force.
func (lf *loginFixture) addDirectory(d *directory.Directory, edit func(*tlog.DirectoryInstallBody), signers ...ssh.Signer) {
	lf.t.Helper()
	doc, err := d.Canonical()
	if err != nil {
		lf.t.Fatal(err)
	}
	if len(signers) == 0 {
		signers = []ssh.Signer{lf.admin}
	}
	var sigs []byte
	for _, s := range signers {
		sig, err := sshsig.Sign(rand.Reader, s, directory.Namespace, doc)
		if err != nil {
			lf.t.Fatal(err)
		}
		sigs = append(sigs, sig...)
	}
	b := &tlog.DirectoryInstallBody{Version: d.Version, PolicyVersion: lf.pol.Version, Directory: doc, Sigs: sigs}
	if edit != nil {
		edit(b)
	}
	body, err := b.Encode()
	if err != nil {
		lf.t.Fatal(err)
	}
	lf.add(tlog.KindDirectoryInstall, body)
	lf.dirRaw, lf.dirVersion = doc, d.Version
}

// login is one login issuance as the fixture builds it, in the order of
// the signer's steps. A case changes it before the assertion (pre: what
// the user's passkey then approves) or after it (post: what a compromised
// signer logs on its own).
type login struct {
	req        *wire.LoginIssueRequest
	auth       *webauthntest.Authenticator // signs the assertion (default alice's)
	bob        *webauthntest.Authenticator // bob's, for cases that use it
	assertion  *wire.WebAuthnAssertion
	evidence   []wire.Evidence // nil: the assertion as the only item
	ca         ssh.Signer      // nil: the user CA
	certKey    ssh.PublicKey
	principals []string // the certificate's
	validFor   time.Duration
	keyID      cert.KeyID
	extra      map[string]string
	critical   map[string]string
	serial     uint64
	issued     time.Time // the certificate's issuance time (zero: issuedAt(serial))
	dirVersion uint64
	polVersion uint64
	// request is what the entry logs as the request (nil: the request's
	// SigningBytes, as the signer logs it).
	request []byte
}

// leafSecs is the whole-second time of the next leaf.
func (lf *loginFixture) leafSecs() uint64 { return (lf.micros + 1) / 1e6 }

// addLogin logs a login_issue entry: by default alice's request for all
// her roles (principals [role:ops], 600 s, created at the entry time)
// approved by her passkey, and the certificate cert.Build gives the user
// CA for it under the policy and directory in force, with the next serial.
// It returns the login as logged.
func (lf *loginFixture) addLogin(pre, post func(*login)) *login {
	lf.t.Helper()
	key := newSigner(lf.t, "ed25519").PublicKey()
	l := &login{
		req: &wire.LoginIssueRequest{SubjectKey: key.Marshal(), Subject: "alice", Principals: []string{"role:ops"},
			ValidForSeconds: 600, CreatedAt: lf.leafSecs()},
		auth: lf.alice, bob: lf.bob, certKey: key, serial: lf.serial + 1, dirVersion: lf.dirVersion, polVersion: lf.pol.Version,
	}
	if _, err := rand.Read(l.req.RequestID[:]); err != nil {
		lf.t.Fatal(err)
	}
	if pre != nil {
		pre(l)
	}
	a := l.auth.Assert(auditRPID, auditOrigin, l.req.Digest())
	l.assertion = &wire.WebAuthnAssertion{CredentialID: a.CredentialID, AuthenticatorData: a.AuthenticatorData, ClientDataJSON: a.ClientDataJSON, Signature: a.Signature}
	roles := []string{"ops"}
	if d, err := directory.Parse(lf.dirRaw); err == nil {
		if g, err := d.Authorize(l.req.Subject, l.req.Roles); err == nil {
			roles = g.Roles
		}
	}
	profile, err := certprofile.ForRole(trust.RoleUser, lf.pol)
	if err != nil {
		lf.t.Fatal(err)
	}
	l.principals = slices.Clone(l.req.Principals)
	l.validFor = time.Duration(l.req.ValidForSeconds) * time.Second
	l.keyID = cert.KeyID{CA: "user", Subject: l.req.Subject, Request: hex.EncodeToString(l.req.RequestID[:]),
		Policy: l.polVersion, Directory: l.dirVersion, Roles: roles}
	l.extra = map[string]string{}
	for _, e := range l.req.Extensions {
		if _, isDefault := profile.DefaultExtensions[e]; !isDefault {
			l.extra[e] = ""
		}
	}
	if post != nil {
		post(l)
	}
	l.keyID.Serial = l.serial
	ca := l.ca
	if ca == nil {
		ca = lf.ca
	}
	issued := l.issued
	if issued.IsZero() {
		issued = issuedAt(l.serial)
	}
	c, err := cert.Build(cert.Request{Profile: profile, Subject: l.certKey, Principals: l.principals, Now: issued,
		ValidFor: l.validFor, KeyID: l.keyID, Serial: l.serial, ExtraExtensions: l.extra, CriticalOptions: l.critical}, ca, rand.Reader)
	if err != nil {
		lf.t.Fatal(err)
	}
	evidence := l.evidence
	if evidence == nil {
		blob, err := l.assertion.Marshal()
		if err != nil {
			lf.t.Fatal(err)
		}
		evidence = []wire.Evidence{{Type: wire.EvidenceWebAuthnAssertion, Blob: blob}}
	}
	request := l.request
	if request == nil {
		request = l.req.SigningBytes()
	}
	body, err := (&tlog.LoginIssueBody{Serial: l.serial, PolicyVersion: l.polVersion, DirectoryVersion: l.dirVersion,
		Request: request, Evidence: evidence, Cert: c.Marshal(), KeyID: c.KeyId}).Encode()
	if err != nil {
		lf.t.Fatal(err)
	}
	lf.add(tlog.KindLoginIssue, body)
	lf.serial = max(lf.serial, l.serial)
	return l
}

// paddedKey is an ssh-rsa key blob that parses but is not canonical, and
// the key it denotes.
type paddedKey struct {
	blob []byte
	key  ssh.PublicKey
}

// nonCanonicalRSAKey returns a fresh 3072-bit ssh-rsa key whose exponent
// mpint carries a superfluous leading zero byte (00 01 00 01).
// ssh.ParsePublicKey accepts it and its Marshal is one byte shorter; both
// are checked, so a case that uses it cannot pass vacuously.
func nonCanonicalRSAKey(t testing.TB) paddedKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	blob := ssh.Marshal(struct {
		Name string
		E    []byte
		N    *big.Int
	}{ssh.KeyAlgoRSA, []byte{0, 1, 0, 1}, k.N})
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatalf("the padded RSA key does not parse: %v", err)
	}
	if bytes.Equal(pub.Marshal(), blob) || k.E != 65537 {
		t.Fatal("the padded RSA key is canonical")
	}
	return paddedKey{blob: blob, key: pub}
}

// addIssueWithRequest logs an admin issue entry under the policy in force
// whose kr1 key ID names request ID reqHex, with the next serial.
func (lf *loginFixture) addIssueWithRequest(reqHex string) {
	lf.t.Helper()
	lf.serial++
	keyID := cert.KeyID{CA: "user", Subject: "u:alice", Request: reqHex, Policy: lf.pol.Version, Serial: lf.serial}
	c, err := cert.Build(cert.Request{Profile: cert.DefaultUserProfile(), Subject: newSigner(lf.t, "ed25519").PublicKey(),
		Principals: []string{"alice"}, Now: issuedAt(lf.serial), ValidFor: time.Hour, KeyID: keyID, Serial: lf.serial}, lf.ca, rand.Reader)
	if err != nil {
		lf.t.Fatal(err)
	}
	body, err := (&tlog.IssueBody{CARole: uint8(wire.CARoleUser), Serial: lf.serial, PolicyVersion: lf.pol.Version, Cert: c.Marshal(), KeyID: c.KeyId}).Encode()
	if err != nil {
		lf.t.Fatal(err)
	}
	lf.add(tlog.KindIssue, body)
}

// TestVerifyLoginTampering (KEY-02, T-02-17, T-02-18, T-02-84): audit
// verify re-proves every directory_install and login_issue entry from the
// log. Each case builds a valid log in process with the real packages and
// then changes one thing as a compromised signer could: it holds the CA
// key and the log key, so every checkpoint is re-signed over the changed
// entries, and only the entry checks can catch it. Each tampered case must
// fail with its named check; the controls (want "") verify.
func TestVerifyLoginTampering(t *testing.T) {
	// base is a log with the RP policy and directory v1 installed.
	base := func(t *testing.T) *loginFixture {
		lf := newLoginFixture(t, true)
		lf.addDirectory(lf.directory(nil), nil)
		return lf
	}
	// oneLogin is base plus one login changed by pre and post.
	oneLogin := func(pre, post func(*login)) func(t *testing.T) *loginFixture {
		return func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.addLogin(pre, post)
			return lf
		}
	}
	other := func(t *testing.T) ssh.Signer { return newSigner(t, "ed25519") }
	stranger := newSigner(t, "ed25519").PublicKey()
	rsaPadded := nonCanonicalRSAKey(t)
	widened := []string{"role:ops", "root"}
	cases := []struct {
		name  string
		build func(t *testing.T) *loginFixture
		want  string // "" = must verify
		check func(t *testing.T, rep *Report)
	}{
		// Controls.
		{name: "login_ok", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.addLogin(nil, nil)
			lf.addLogin(nil, nil)
			return lf
		}, check: func(t *testing.T, rep *Report) {
			if rep.Counts[tlog.KindLoginIssue] != 2 || rep.Counts[tlog.KindDirectoryInstall] != 1 || rep.Serials != 0 || rep.IssuedByCA["user"] != 0 {
				t.Fatalf("report %+v: want 2 login certificates, 1 directory install, and no issue entries counted as issued", rep)
			}
		}},
		{name: "login_named_role_ok", build: oneLogin(func(l *login) { l.req.Roles = []string{"ops"} }, nil)},
		{name: "login_granted_extension_ok", build: oneLogin(func(l *login) { l.req.Extensions = []string{"permit-agent-forwarding"} }, nil)},
		{name: "login_bob_ok", build: oneLogin(func(l *login) {
			l.auth, l.req.Subject, l.req.Principals, l.req.ValidForSeconds = l.bob, "bob", []string{"role:dev"}, 1800
		}, nil)},
		{name: "login_created_300s_before_ok", build: oneLogin(func(l *login) { l.req.CreatedAt -= 300 }, nil)},
		{name: "login_created_300s_after_ok", build: oneLogin(func(l *login) { l.req.CreatedAt += 300 }, nil)},
		{name: "login_ttl_at_role_cap_ok", build: oneLogin(func(l *login) { l.req.ValidForSeconds = 3600 }, nil)},

		// The passkey authorization.
		{name: "login_assertion_bit_flip", build: oneLogin(nil, func(l *login) { l.assertion.Signature[7] ^= 0x10 }),
			want: `(login_issue): passkey assertion of user "alice" does not approve the logged request: webauthn: assertion signature does not verify`},
		{name: "login_principals_widened_after_approval", build: oneLogin(nil, func(l *login) { l.req.Principals, l.principals = widened, widened }),
			want: `(login_issue): passkey assertion of user "alice" does not approve the logged request: webauthn: challenge mismatch`},
		{name: "login_other_users_credential", build: oneLogin(func(l *login) { l.auth = l.bob }, nil), want: "(login_issue): directory v1 binds no credential"},
		{name: "login_two_evidence_items", build: oneLogin(nil, func(l *login) {
			blob, _ := l.assertion.Marshal()
			l.evidence = []wire.Evidence{{Type: wire.EvidenceWebAuthnAssertion, Blob: blob}, {Type: wire.EvidenceWebAuthnAssertion, Blob: blob}}
		}), want: "(login_issue): entry carries 2 evidence items, want exactly one webauthn-assertion/v1"},
		{name: "login_admin_evidence", build: oneLogin(nil, func(l *login) {
			l.evidence = []wire.Evidence{{Type: wire.EvidenceAdminSSHSIG, Blob: []byte("sshsig")}}
		}), want: `(login_issue): evidence type "admin-sshsig/v1", want webauthn-assertion/v1`},
		{name: "login_assertion_unparseable", build: oneLogin(nil, func(l *login) {
			l.evidence = []wire.Evidence{{Type: wire.EvidenceWebAuthnAssertion, Blob: []byte("not an assertion")}}
		}), want: "(login_issue): passkey assertion does not parse"},
		{name: "login_without_rp", build: func(t *testing.T) *loginFixture {
			lf := newLoginFixture(t, false)
			lf.addDirectory(lf.directory(nil), nil)
			lf.addLogin(nil, nil)
			return lf
		}, want: "(login_issue): policy v1 has no WebAuthn relying party"},

		// The directory grant.
		{name: "login_principals_widened", build: oneLogin(func(l *login) { l.req.Principals = widened }, nil),
			want: `(login_issue): request principals ["role:ops" "root"] differ from what directory v1 grants for roles ["ops"]: ["role:ops"]`},
		{name: "login_unknown_user", build: oneLogin(func(l *login) { l.req.Subject = "mallory" }, nil),
			want: `(login_issue): directory v1 grants no login to user "mallory"`},
		{name: "login_disabled_user", build: func(t *testing.T) *loginFixture {
			lf := newLoginFixture(t, true)
			lf.addDirectory(lf.directory(func(d *directory.Directory) { d.Users[0].Status = directory.StatusDisabled }), nil)
			lf.addLogin(nil, nil)
			return lf
		}, want: `(login_issue): directory v1 grants no login to user "alice"`},
		{name: "login_role_not_granted", build: oneLogin(func(l *login) { l.req.Roles = []string{"dev"} }, nil),
			want: `(login_issue): directory v1 grants no login to user "alice" for roles ["dev"]`},
		{name: "login_ttl_above_role", build: oneLogin(func(l *login) { l.req.ValidForSeconds = 3601 }, nil),
			want: "(login_issue): request TTL 3601 s is above the cap: role 3600 s, user CA profile 43200 s"},
		{name: "login_extension_not_granted", build: oneLogin(func(l *login) { l.req.Extensions = []string{"permit-port-forwarding"} }, nil),
			want: `(login_issue): request extension "permit-port-forwarding" is not granted by roles ["ops"]`},
		{name: "login_extension_twice", build: oneLogin(func(l *login) {
			l.req.Extensions = []string{"permit-agent-forwarding", "permit-agent-forwarding"}
		}, nil), want: `(login_issue): request names extension "permit-agent-forwarding" twice`},

		// The directory and policy in force.
		{name: "login_under_never_installed_directory", build: oneLogin(func(l *login) { l.dirVersion = 2 }, nil),
			want: "(login_issue): entry records directory version 2, but the directory in force is version 1"},
		{name: "login_before_any_directory", build: func(t *testing.T) *loginFixture {
			lf := newLoginFixture(t, true)
			lf.addLogin(nil, nil)
			return lf
		}, want: "(login_issue): entry records directory version 0, but no directory is installed"},
		{name: "login_policy_version_wrong", build: oneLogin(func(l *login) { l.polVersion = 2 }, nil),
			want: "(login_issue): entry records policy version 2, but the policy in force is version 1"},
		{name: "login_under_unauthorized_directory", build: func(t *testing.T) *loginFixture {
			// Policy v2 replaces the admin who signed directory v1: v1
			// stays in force but is no longer authorized.
			lf := base(t)
			carol := other(t)
			lf.installPolicy(func(p *trust.Policy) {
				p.Admins = []trust.AdminKey{{Name: "carol", Key: trust.FormatKey(carol.PublicKey())}}
			})
			lf.addLogin(nil, nil)
			return lf
		}, want: "(login_issue): the directory in force (v1) is not authorized under the policy in force: directory v1 is not signed by the admin quorum of policy v2"},
		{name: "login_under_directory_above_new_cap", build: func(t *testing.T) *loginFixture {
			// Policy v2 lowers the user CA cap below role ops's 3600 s.
			lf := base(t)
			lf.installPolicy(func(p *trust.Policy) {
				p.CAProfiles = slices.Clone(p.CAProfiles)
				p.CAProfiles[0].MaxTTLSeconds = 1800
			})
			lf.addLogin(nil, nil)
			return lf
		}, want: "(login_issue): the directory in force (v1) is not authorized under the policy in force: directory v1 is outside the user CA profile of policy v2"},
		{name: "login_after_resigned_directory_ok", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			carol := other(t)
			lf.installPolicy(func(p *trust.Policy) {
				p.Admins = []trust.AdminKey{{Name: "carol", Key: trust.FormatKey(carol.PublicKey())}}
			})
			lf.addDirectory(lf.directory(nil), nil, carol)
			lf.addLogin(nil, nil)
			return lf
		}},
		{name: "login_directory_survives_rp_policy_change", build: func(t *testing.T) *loginFixture {
			// T-02-84 (02-04-F2): directory v1 installed under policy v1
			// without RP; policy v2 changes only the version, prev and
			// RP; a login under dir=1, pol=2; directory v2 under pol=2;
			// a login under dir=2, pol=2.
			lf := newLoginFixture(t, false)
			lf.addDirectory(lf.directory(nil), nil)
			lf.installPolicy(func(p *trust.Policy) {
				p.WebAuthn = &trust.WebAuthnRP{RPID: auditRPID, Origins: []string{auditOrigin}}
			})
			if l := lf.addLogin(nil, nil); l.dirVersion != 1 || l.polVersion != 2 {
				t.Fatalf("first login under dir=%d pol=%d, want dir=1 pol=2", l.dirVersion, l.polVersion)
			}
			lf.addDirectory(lf.directory(nil), nil)
			if l := lf.addLogin(nil, nil); l.dirVersion != 2 || l.polVersion != 2 {
				t.Fatalf("second login under dir=%d pol=%d, want dir=2 pol=2", l.dirVersion, l.polVersion)
			}
			return lf
		}, check: func(t *testing.T, rep *Report) {
			if rep.Counts[tlog.KindLoginIssue] != 2 || rep.Counts[tlog.KindDirectoryInstall] != 2 || rep.PolicyVersion != 2 || rep.BundleVersion != 2 {
				t.Fatalf("report %+v: want 2 login certificates and 2 directory installs under bundle v2, policy v2", rep)
			}
		}},

		// directory_install entries.
		{name: "directory_install_non_admin", build: func(t *testing.T) *loginFixture {
			lf := newLoginFixture(t, true)
			lf.addDirectory(lf.directory(nil), nil, other(t))
			return lf
		}, want: "(directory_install): directory v1 is not signed by the admin quorum of policy v1"},
		{name: "directory_prev_wrong", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.addDirectory(lf.directory(func(d *directory.Directory) { d.Prev = trust.SHA256Hex([]byte("not the directory in force")) }), nil)
			return lf
		}, want: "(directory_install): directory v2 is not the successor of the directory in force (v1)"},
		{name: "directory_version_skipped", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.addDirectory(lf.directory(func(d *directory.Directory) { d.Version = 3 }), nil)
			return lf
		}, want: "(directory_install): directory v3 is not the successor of the directory in force (v1)"},
		{name: "directory_first_not_v1", build: func(t *testing.T) *loginFixture {
			lf := newLoginFixture(t, true)
			lf.addDirectory(lf.directory(func(d *directory.Directory) { d.Version = 2 }), nil)
			return lf
		}, want: "(directory_install): directory v2 is not the successor of the directory in force (v0)"},
		{name: "directory_role_ttl_above_user_cap", build: func(t *testing.T) *loginFixture {
			lf := newLoginFixture(t, true)
			lf.addDirectory(lf.directory(func(d *directory.Directory) { role(d, "ops").MaxTTLSeconds = 43201 }), nil)
			return lf
		}, want: "(directory_install): directory v1 is outside the user CA profile of policy v1"},
		{name: "directory_policy_version_wrong", build: func(t *testing.T) *loginFixture {
			lf := newLoginFixture(t, true)
			lf.addDirectory(lf.directory(nil), func(b *tlog.DirectoryInstallBody) { b.PolicyVersion = 2 })
			return lf
		}, want: "(directory_install): entry records policy version 2, but the policy in force is version 1"},
		{name: "directory_version_mismatch", build: func(t *testing.T) *loginFixture {
			lf := newLoginFixture(t, true)
			lf.addDirectory(lf.directory(nil), func(b *tlog.DirectoryInstallBody) { b.Version = 2 })
			return lf
		}, want: "(directory_install): entry records directory version 2, but its document is version 1"},
		{name: "directory_before_bundle", build: func(t *testing.T) *loginFixture {
			f := newBareFixture(t, "ed25519")
			lf := &loginFixture{fixture: f, pol: f.loginPolicy(true)}
			var err error
			if lf.alice, err = webauthntest.New(webauthn.AlgEdDSA); err != nil {
				t.Fatal(err)
			}
			lf.bob = lf.alice
			lf.addDirectory(lf.directory(nil), nil)
			return lf
		}, want: "(directory_install): directory_install before the first bundle_install"},
		{name: "login_before_bundle", build: func(t *testing.T) *loginFixture {
			// A login_issue as the log's first entry: no root-signed
			// policy is in force to check it against.
			f := newBareFixture(t, "ed25519")
			lf := &loginFixture{fixture: f, pol: f.loginPolicy(true)}
			var err error
			if lf.alice, err = webauthntest.New(webauthn.AlgEdDSA); err != nil {
				t.Fatal(err)
			}
			lf.bob = lf.alice
			lf.addLogin(nil, nil)
			return lf
		}, want: "(login_issue): login_issue before the first bundle_install"},
		{name: "login_request_not_signing_bytes", build: oneLogin(nil, func(l *login) {
			// The wire body (fields and evidence, no domain tag) logged
			// instead of the signing bytes the passkey approved.
			body, err := l.req.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			l.request = body
		}), want: "(login_issue): logged request: "},

		// The certificate.
		{name: "login_cert_key_not_subject", build: oneLogin(nil, func(l *login) { l.certKey = stranger }),
			want: "(login_issue): certificate key SHA256:"},
		// A subject key that parses but is not canonically encoded denotes
		// exactly one key: the certificate carries that key's canonical
		// encoding, and the log verifies (an entry from a signer that did
		// not yet refuse such a key). A certificate for another key is
		// still refused.
		{name: "login_rsa_non_canonical_subject_key_ok", build: oneLogin(func(l *login) {
			l.req.SubjectKey, l.certKey = rsaPadded.blob, rsaPadded.key
		}, nil)},
		{name: "login_rsa_non_canonical_subject_key_cert_key_not_subject", build: oneLogin(func(l *login) {
			l.req.SubjectKey = rsaPadded.blob
		}, nil), want: "(login_issue): certificate key SHA256:"},
		{name: "login_subject_key_unparseable", build: oneLogin(func(l *login) { l.req.SubjectKey = []byte("not a key") }, nil),
			want: "(login_issue): request subject key does not parse:"},
		{name: "login_cert_principals_differ", build: oneLogin(nil, func(l *login) { l.principals = widened }),
			want: `(login_issue): certificate principals ["role:ops" "root"] differ from the request's ["role:ops"]`},
		{name: "login_cert_span_wrong", build: oneLogin(nil, func(l *login) { l.validFor = 3600 * time.Second }),
			want: "(login_issue): certificate spans 3900 s, but cert.Build gives 900 s for the requested 600 s"},
		{name: "login_cert_extra_extension", build: oneLogin(nil, func(l *login) { l.extra["permit-port-forwarding"] = "" }),
			want: "(login_issue): certificate extensions"},
		{name: "login_cert_critical_option", build: oneLogin(nil, func(l *login) { l.critical = map[string]string{"source-address": "192.0.2.0/24"} }),
			want: `(login_issue): certificate carries critical options ["source-address"]`},
		{name: "login_cert_by_host_ca", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.addLogin(nil, func(l *login) { l.ca = lf.hostCA })
			return lf
		}, want: "(login_issue): certificate for CA role user signed by"},
		{name: "login_kr1_key_id", build: oneLogin(nil, func(l *login) { l.keyID.Roles, l.keyID.Directory = nil, 0 }),
			want: "(login_issue): a login_issue entry must carry a kr2 key ID, not kr1"},
		{name: "login_kr2_roles_not_grant", build: oneLogin(nil, func(l *login) { l.keyID.Roles = []string{"dev", "ops"} }),
			want: `(login_issue): key ID roles ["dev" "ops"] differ from the roles the directory grants ["ops"]`},
		{name: "login_kr2_subject_wrong", build: oneLogin(nil, func(l *login) { l.keyID.Subject = "bob" }),
			want: `(login_issue): key ID sub=bob, but the request's subject is "alice"`},
		{name: "login_kr2_request_wrong", build: oneLogin(nil, func(l *login) { l.keyID.Request = strings.Repeat("ab", 16) }),
			want: "(login_issue): key ID req=abababababababababababababababab, but the request ID is"},
		{name: "login_kr2_dir_wrong", build: oneLogin(nil, func(l *login) { l.keyID.Directory = 2 }),
			want: "(login_issue): key ID dir=2, but the entry records directory version 1"},
		{name: "login_kr2_pol_wrong", build: oneLogin(nil, func(l *login) { l.keyID.Policy = 2 }),
			want: "(login_issue): key ID pol=2, but the policy in force is version 1"},

		// Freshness.
		{name: "login_created_301s_before", build: oneLogin(func(l *login) { l.req.CreatedAt -= 301 }, nil),
			want: "(login_issue): request CreatedAt is 301 s from the serial's time"},
		{name: "login_created_301s_after", build: oneLogin(func(l *login) { l.req.CreatedAt += 301 }, nil),
			want: "(login_issue): request CreatedAt is 301 s from the serial's time"},
		// The signer logged a refusal while its clock ran 600 s ahead, then
		// the clock was stepped back and a login was issued on the
		// corrected clock: appendLocked raises the login's leaf time to the
		// refusal's, but its serial and CreatedAt are the real time.
		{name: "login_after_leaf_time_raised_ok", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.micros += 600e6
			lf.addRefusal()
			lf.addLogin(func(l *login) { l.req.CreatedAt = l.serial / 1e6 }, nil)
			return lf
		}},
		// The same raised leaf time cannot excuse a CreatedAt 600 s from
		// the serial: the signer checks CreatedAt against its clock, which
		// the serial is read from.
		{name: "login_created_at_raised_leaf_time", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.micros += 600e6
			lf.addRefusal()
			lf.addLogin(nil, nil) // CreatedAt = the raised leaf time
			return lf
		}, want: "(login_issue): request CreatedAt is 600 s from the serial's time"},
		// A compromised signer holds a passkey approval (CreatedAt = T) and
		// logs the login a week later: the serial right after T (no
		// certificate came in between), the leaf time T+7d and a
		// certificate issued at T+7d, inside [serial, leaf time]. The
		// serial agrees with CreatedAt, but the certificate was not issued
		// within the approval's freshness window.
		{name: "login_held_approval_refused", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.micros += uint64(7 * 24 * time.Hour / time.Microsecond)
			lf.addLogin(func(l *login) { l.req.CreatedAt = l.serial / 1e6 },
				func(l *login) { l.issued = issuedAt(lf.micros + 1) }) // the next leaf's time
			return lf
		}, want: "(login_issue): request CreatedAt is 6048"}, // 604800 s, or 604801 across a second boundary
		// The issuance-time bound at its edges, with the serial at
		// CreatedAt and the leaf time raised 600 s so the issuance range
		// allows both certificates.
		{name: "login_issued_300s_after_created_ok", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.micros += 600e6
			lf.addLogin(func(l *login) { l.req.CreatedAt = l.serial / 1e6 },
				func(l *login) { l.issued = time.Unix(int64(l.req.CreatedAt)+300, 0) }) //nolint:gosec // G115: test times are after 1970
			return lf
		}},
		{name: "login_issued_301s_after_created", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.micros += 600e6
			lf.addLogin(func(l *login) { l.req.CreatedAt = l.serial / 1e6 },
				func(l *login) { l.issued = time.Unix(int64(l.req.CreatedAt)+301, 0) }) //nolint:gosec // G115: test times are after 1970
			return lf
		}, want: "(login_issue): request CreatedAt is 301 s from the certificate's issuance time"},

		// Replay: request IDs are single-use for logins.
		{name: "login_request_replayed", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			first := lf.addLogin(nil, nil)
			lf.addLogin(func(l *login) { cp := *first.req; l.req, l.certKey = &cp, first.certKey }, nil)
			return lf
		}, want: "(login_issue): request ID "},
		{name: "login_reuses_issue_request_id", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.addIssueWithRequest(strings.Repeat("cd", 16))
			lf.addLogin(func(l *login) { copy(l.req.RequestID[:], bytes.Repeat([]byte{0xcd}, 16)) }, nil)
			return lf
		}, want: "(login_issue): request ID cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd replayed: issue entry 2 already used it"},
		{name: "issue_reuses_login_request_id", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			first := lf.addLogin(nil, nil)
			lf.addIssueWithRequest(hex.EncodeToString(first.req.RequestID[:]))
			return lf
		}, want: "replayed: login_issue entry 2 already used it"},
		{name: "issue_request_ids_not_compared_with_each_other", build: func(t *testing.T) *loginFixture {
			// Phase 1 behaviour, unchanged: two issue entries are not
			// compared with each other (verify.go, issuance).
			lf := base(t)
			lf.addIssueWithRequest(strings.Repeat("ef", 16))
			lf.addIssueWithRequest(strings.Repeat("ef", 16))
			return lf
		}},

		// One serial sequence across issue and login_issue entries.
		{name: "login_after_issue_ascending_ok", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.addIssue()
			lf.addLogin(nil, nil)
			lf.addIssue()
			return lf
		}},
		{name: "login_serial_not_above_issue", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.addIssue()
			lf.addLogin(nil, func(l *login) { l.serial = lf.serial })
			return lf
		}, want: "(login_issue): serials not strictly increasing"},
		{name: "login_serial_below_issue", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.addIssue()
			lf.addLogin(nil, func(l *login) { l.serial = lf.serial - 1 })
			return lf
		}, want: "(login_issue): serials not strictly increasing"},
		{name: "issue_after_login_ascending_ok", build: func(t *testing.T) *loginFixture {
			lf := base(t)
			lf.addLogin(nil, nil)
			lf.addIssue()
			return lf
		}},
		{name: "issue_serial_not_above_login", build: func(t *testing.T) *loginFixture {
			// The log's first certificate is a login; the next issue
			// entry reuses its serial.
			lf := base(t)
			lf.addLogin(nil, nil)
			lf.serial--
			lf.addIssue()
			return lf
		}, want: "serials not strictly increasing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lf := tc.build(t)
			rep, err := lf.verify(join(lf.lines()), nil)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				if tc.check != nil {
					tc.check(t, rep)
				}
				return
			}
			if err == nil || rep != nil {
				t.Fatalf("Verify accepted the tampered log: %+v", rep)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Verify error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestVerifyReplayFields: a line that carries the directory or sigs key a
// restore replays from (03-02) verifies only as a directory_install line
// with each key once and the leaf's own bytes as its value, so the
// replayed bytes are the verified leaf's (03-02 pre-merge review). A line
// without them, as exports before 03-02 wrote, is not checked, and other
// decoded fields stay informational.
func TestVerifyReplayFields(t *testing.T) {
	lf := newLoginFixture(t, true)
	lf.addDirectory(lf.directory(nil), nil)
	all := lf.lines() // bundle_install, directory_install, checkpoint
	editDecoded := func(i int, edit func(m map[string]any)) []string {
		t.Helper()
		return editDecodedLine(t, all, i, edit)
	}
	other := base64.StdEncoding.EncodeToString([]byte(`{"version":1,"roles":[{"name":"evil"}]}`))
	const refused = "its directory or sigs field is not the document and signatures of its directory_install leaf"
	cases := []struct {
		name  string
		lines []string
		want  string // "" = must verify
	}{
		{"as_exported_ok", all, ""},
		{"reencoded_unchanged_ok", editDecoded(1, func(map[string]any) {}), ""},
		{"other_decoded_field_ok", editDecoded(1, func(m map[string]any) { m["note"] = "added by a later binary" }), ""},
		{"directory_swapped_refused", editDecoded(1, func(m map[string]any) { m["directory"] = other }), refused},
		{"sigs_swapped_refused", editDecoded(1, func(m map[string]any) { m["sigs"] = other }), refused},
		{"sigs_missing_refused", editDecoded(1, func(m map[string]any) { delete(m, "sigs") }), refused},
		{"nested_decoy_refused", editDecoded(1, func(m map[string]any) { m["x"] = map[string]any{"directory": other} }), refused},
		{"pre_03_02_line_ok", editDecoded(1, func(m map[string]any) { delete(m, "directory"); delete(m, "sigs") }), ""},
		{"decoy_on_other_kind_refused", editDecoded(0, func(m map[string]any) {
			m["kind"], m["version"], m["directory"], m["sigs"] = "directory_install", 1, other, other
		}), refused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := lf.verify(join(tc.lines), nil)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Verify = %+v, %v; want an error with %q", rep, err, tc.want)
			}
		})
	}
}

// editDecodedLine returns a copy of lines with line i re-encoded, its
// decoded object changed by edit.
func editDecodedLine(t *testing.T, lines []string, i int, edit func(m map[string]any)) []string {
	t.Helper()
	l := append([]string(nil), lines...)
	var line ExportLine
	if err := json.Unmarshal([]byte(l[i]), &line); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(line.Decoded, &m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	dec, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	line.Decoded = dec
	out, err := json.Marshal(line)
	if err != nil {
		t.Fatal(err)
	}
	l[i] = string(out)
	return l
}

// TestVerifyGrepFields: the decoded fields the restore runbook reads with
// grep to count, list and pick entries (signer-install.md steps 2 and 3)
// verify only as the leaf's own (03-02 pre-merge review, round 2): "kind"
// once on every leaf line, "bundle_version" once on every bundle_install
// line, and "version", where present, once on a directory_install line,
// each with the leaf's value and on no other line. hidden_final_install
// is the review's case: with v3 relabelled as a refusal, the runbook's
// grep would list only v1 and v2, and a replay would stop at v2.
func TestVerifyGrepFields(t *testing.T) {
	lf := newLoginFixture(t, true)
	for range 3 {
		lf.addDirectory(lf.directory(nil), nil)
	}
	lf.addLogin(nil, nil)
	all := lf.lines() // bundle_install v1, directory_install v1, v2, v3, login_issue, checkpoint
	edit := func(i int, f func(m map[string]any)) []string {
		t.Helper()
		return editDecodedLine(t, all, i, f)
	}
	raw := func(i int, old, repl string) []string {
		t.Helper()
		if !strings.Contains(all[i], old) {
			t.Fatalf("line %d has no %s", i, old)
		}
		l := append([]string(nil), all...)
		l[i] = strings.Replace(l[i], old, repl, 1)
		return l
	}
	const (
		kind          = "its decoded kind is not the kind of its leaf"
		version       = "its decoded version field is not the one of its"
		bundleVersion = "its decoded bundle_version field is not the one of its"
	)
	cases := []struct {
		name  string
		lines []string
		want  string // "" = must verify
	}{
		{"as_exported_ok", all, ""},
		{"other_decoded_field_ok", edit(2, func(m map[string]any) { m["note"] = "added by a later binary" }), ""},
		{"hidden_final_install_refused", edit(3, func(m map[string]any) { m["kind"] = "refusal" }), kind},
		{"kind_missing_refused", edit(2, func(m map[string]any) { delete(m, "kind") }), kind},
		{"kind_spaced_refused", raw(3, `"kind":"directory_install"`, `"kind" : "directory_install"`), kind},
		{"kind_decoy_nested_refused", edit(0, func(m map[string]any) { m["x"] = map[string]any{"kind": "directory_install"} }), kind},
		{"kind_decoy_escaped_key_refused", edit(0, func(m map[string]any) { m[`x"kind`] = "directory_install" }), kind},
		{"version_edited_refused", edit(2, func(m map[string]any) { m["version"] = 3 }), version},
		{"version_longer_number_refused", edit(2, func(m map[string]any) { m["version"] = 23 }), version},
		{"version_twice_refused", edit(2, func(m map[string]any) { m["x"] = map[string]any{"version": 2} }), version},
		{"version_missing_ok", edit(2, func(m map[string]any) { delete(m, "version") }), ""},
		{"version_on_other_kind_refused", edit(0, func(m map[string]any) { m["version"] = 2 }), version},
		{"bundle_version_edited_refused", edit(0, func(m map[string]any) { m["bundle_version"] = 2 }), bundleVersion},
		{"bundle_version_missing_refused", edit(0, func(m map[string]any) { delete(m, "bundle_version") }), bundleVersion},
		{"bundle_version_on_other_kind_refused", edit(3, func(m map[string]any) { m["bundle_version"] = 1 }), bundleVersion},
		// The other kind's key with the value the check computes for this
		// line (round 3): only the key compare refuses these.
		{"bundle_version_colliding_on_directory_refused", edit(3, func(m map[string]any) { m["bundle_version"] = 3 }), bundleVersion},
		{"version_colliding_on_bundle_refused", edit(0, func(m map[string]any) { m["version"] = 1 }), version},
		{"version_zero_on_login_refused", edit(4, func(m map[string]any) { m["version"] = 0 }), version},
		{"bundle_version_zero_on_login_refused", edit(4, func(m map[string]any) { m["bundle_version"] = 0 }), bundleVersion},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := lf.verify(join(tc.lines), nil)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Verify = %+v, %v; want an error with %q", rep, err, tc.want)
			}
		})
	}
}

// auditInstallationID is the installation ID of the revocation fixtures'
// genesis bundle.
const auditInstallationID = "00112233445566778899aabbccddeeff"

// revokeFixture is a fixture whose genesis bundle has an installation ID
// and whose log can hold revoke and krl_publish entries written the way the
// signer writes them: admin-signed requests, entries resolved from the
// logged certificates, and KRLs built with krl.PublishSet from every
// logged entry, signed by the bundle's ops key.
type revokeFixture struct {
	*fixture
	entries    []krl.Entry // every revoke entry logged so far
	krlVersion uint64
}

func newRevokeFixture(t testing.TB) *revokeFixture {
	t.Helper()
	f := newBareFixtureAt(t, "ed25519", time.Now())
	g := f.genesis()
	g.InstallationID = auditInstallationID
	f.addBundle(f.signDocs(g, f.policy(), f.root))
	return &revokeFixture{fixture: f}
}

// issue logs one certificate (kr1, subject u:alice, an hour) and returns
// it.
func (rf *revokeFixture) issue() *ssh.Certificate {
	rf.t.Helper()
	rf.serial++
	c := rf.newCert(rf.serial, issuedAt(rf.serial))
	rf.add(tlog.KindIssue, issueBody(rf.t, c, rf.serial))
	return c
}

// secs is the next leaf's time in whole seconds (add raises the leaf time
// by one microsecond first).
func (rf *revokeFixture) secs() uint64 { return (rf.micros + 1) / 1_000_000 }

// serialEntry is the serial entry of c as the signer writes it.
func serialEntry(c *ssh.Certificate) tlog.RevokedEntry {
	return tlog.RevokedEntry{Kind: tlog.RevokedSerial, CAKey: c.SignatureKey.Marshal(), Serial: c.Serial, ValidBeforeSeconds: c.ValidBefore}
}

// revoke logs a revoke entry for req, resolved now (CreatedAt and
// ResolvedAtSeconds the next leaf's whole seconds), signed by the policy
// admin, listing entries; edit (optional) changes the body after signing.
func (rf *revokeFixture) revoke(req *wire.RevokeRequest, entries []tlog.RevokedEntry, edit func(*tlog.RevokeBody)) {
	rf.t.Helper()
	at := rf.secs()
	if req.CreatedAt == 0 {
		req.CreatedAt = at
	}
	if req.Reason == "" {
		req.Reason = "test"
	}
	if req.InstallationID == "" {
		req.InstallationID = auditInstallationID
	}
	if req.RequestID == ([16]byte{}) {
		if _, err := rand.Read(req.RequestID[:]); err != nil {
			rf.t.Fatal(err)
		}
	}
	sig, err := sshsig.Sign(rand.Reader, rf.admin, wire.RevokeSSHSIGNamespace, req.SigningBytes())
	if err != nil {
		rf.t.Fatal(err)
	}
	b := &tlog.RevokeBody{PolicyVersion: 1, ResolvedAtSeconds: at, Request: req.SigningBytes(),
		Evidence: []wire.Evidence{{Type: wire.EvidenceAdminSSHSIG, Blob: sig}}, Entries: entries}
	if edit != nil {
		edit(b)
	}
	body, err := b.Encode()
	if err != nil {
		rf.t.Fatal(err)
	}
	rf.add(tlog.KindRevoke, body)
	kinds := map[uint8]uint8{tlog.RevokedSerial: krl.EntrySerial, tlog.RevokedKeyID: krl.EntryKeyID, tlog.RevokedKey: krl.EntryKey}
	for _, e := range b.Entries {
		rf.entries = append(rf.entries, krl.Entry{Kind: kinds[e.Kind], CAKey: e.CAKey, Serial: e.Serial, KeyID: e.KeyID, Key: e.Key, ValidBefore: e.ValidBeforeSeconds})
	}
}

// publishOpts changes a krl_publish entry before it is signed: its
// version, issued_at (whole seconds), the entries the KRL is built from,
// and the bundle version it names (03-12e).
type publishOpts struct {
	version  uint64
	issuedAt uint64
	entries  []krl.Entry
	data     []byte // the KRL bytes, instead of the ones built
	bundle   uint64 // the bundle version in force
}

// publish logs a krl_publish entry as the signer writes one: issued at the
// next leaf's whole seconds, version max(prev + 1, issued_at), the KRL
// krl.PublishSet builds from every logged entry, its manifest signed by
// the ops key. edit (optional) changes the options first.
func (rf *revokeFixture) publish(edit func(*publishOpts)) {
	rf.t.Helper()
	o := &publishOpts{issuedAt: rf.secs(), entries: rf.entries, bundle: 1}
	o.version = max(rf.krlVersion+1, o.issuedAt)
	if edit != nil {
		edit(o)
	}
	if o.data == nil {
		set, err := krl.PublishSet(o.entries, o.issuedAt)
		if err != nil {
			rf.t.Fatal(err)
		}
		if o.data, err = krl.Encode(set, o.version, time.Unix(int64(o.issuedAt), 0)); err != nil { //nolint:gosec // G115: a test time
			rf.t.Fatal(err)
		}
	}
	m := krl.Manifest{InstallationID: auditInstallationID, KRLVersion: o.version, KRLSHA256: krl.SHA256Hex(o.data),
		IssuedAt: time.Unix(int64(o.issuedAt), 0).UTC().Format(trust.TimeFormat), BundleVersion: o.bundle, LogIndex: uint64(len(rf.leaves))} //nolint:gosec // G115: test values
	manifest, err := m.Canonical()
	if err != nil {
		rf.t.Fatal(err)
	}
	sig, err := sshsig.Sign(rand.Reader, rf.ops, krl.Namespace, manifest)
	if err != nil {
		rf.t.Fatal(err)
	}
	body, err := (&tlog.KRLPublishBody{KRLVersion: o.version, BundleVersion: o.bundle, IssuedAtSeconds: o.issuedAt,
		SHA256: sha256.Sum256(o.data), Manifest: manifest, Sig: sig}).Encode()
	if err != nil {
		rf.t.Fatal(err)
	}
	rf.add(tlog.KindKRLPublish, body)
	rf.krlVersion = o.version
}

func (rf *revokeFixture) verifyAll() (*Report, error) {
	return rf.verify(join(rf.lines()), nil)
}

func subjectAlice() *wire.RevokeRequest {
	return &wire.RevokeRequest{Target: wire.TargetSubject, SubjectKind: wire.SubjectUser, Subject: "u:alice"}
}

// bigSKKey returns a fresh canonical sk-ssh-ed25519@openssh.com public key
// of exactly size bytes (at least 74), padded by its application string.
func bigSKKey(t testing.TB, size int) []byte {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := ssh.Marshal(struct {
		Name        string
		KeyBytes    []byte
		Application string
	}{ssh.KeyAlgoSKED25519, pub, "ssh:" + strings.Repeat("x", size-74)})
	if p, err := ssh.ParsePublicKey(k); err != nil || len(k) != size || !bytes.Equal(p.Marshal(), k) {
		t.Fatalf("security-key key of %d bytes: %v", len(k), err)
	}
	return k
}

// fillKeyCap logs explicit-key revocations of 8000-byte keys, each
// followed by its KRL publish, up to krl.MaxRevokedKeyBytes, and returns
// the first key.
func (rf *revokeFixture) fillKeyCap() []byte {
	rf.t.Helper()
	var first []byte
	for range krl.MaxRevokedKeyBytes / 8004 {
		k := bigSKKey(rf.t, 8000)
		if first == nil {
			first = k
		}
		rf.revoke(&wire.RevokeRequest{Target: wire.TargetKey, Key: k}, []tlog.RevokedEntry{{Kind: tlog.RevokedKey, Key: k}}, nil)
		rf.publish(nil)
	}
	return first
}

// asV1 returns an edit that logs req as a 03-01 v1 request (no
// installation ID, keyroster/revoke-request/v1), signed by the admin under
// namespace.
func (rf *revokeFixture) asV1(req *wire.RevokeRequest, namespace string) func(*tlog.RevokeBody) {
	return func(b *tlog.RevokeBody) {
		v1 := *req
		v1.InstallationID = ""
		b.Request = v1.SigningBytes()
		sig, err := sshsig.Sign(rand.Reader, rf.admin, namespace, b.Request)
		if err != nil {
			rf.t.Fatal(err)
		}
		b.Evidence = []wire.Evidence{{Type: wire.EvidenceAdminSSHSIG, Blob: sig}}
	}
}

// TestVerifyRevocations (REVOKE-01..03, T-03-13, T-03-14, T-03-16, T-03-202):
// audit verify re-derives every revoke entry from the admin-signed request
// and the logged certificates, and every krl_publish entry from the logged
// revocations, and refuses every entry a signer could not have written.
func TestVerifyRevocations(t *testing.T) {
	type tc struct {
		name  string
		build func(rf *revokeFixture)
		want  string // "" accepted, otherwise a substring of the refusal
	}
	cases := []tc{
		{"revoke_subject_accepted", func(rf *revokeFixture) {
			c1, c2 := rf.issue(), rf.issue()
			rf.revoke(subjectAlice(), []tlog.RevokedEntry{serialEntry(c1), serialEntry(c2)}, nil)
			rf.publish(nil)
		}, ""},
		// Installation binding (pre-merge review of PR #61, owner decision
		// 2026-10-26): a v2 request names its installation; a 03-01 v1
		// request names none, revokes only by serial and is signed under
		// keyroster/revoke-request/v1.
		{"revoke_other_installation_refused", func(rf *revokeFixture) {
			c := rf.issue()
			rf.revoke(&wire.RevokeRequest{InstallationID: "ffffffffffffffffffffffffffffffff", Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial},
				[]tlog.RevokedEntry{serialEntry(c)}, nil)
		}, "revoke_installation_mismatch"},
		{"revoke_v1_serial_accepted", func(rf *revokeFixture) {
			c := rf.issue()
			req := &wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}
			rf.revoke(req, []tlog.RevokedEntry{serialEntry(c)}, rf.asV1(req, wire.RevokeSSHSIGNamespaceV1))
			rf.publish(nil)
		}, ""},
		{"revoke_v1_under_v2_namespace_refused", func(rf *revokeFixture) {
			c := rf.issue()
			req := &wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}
			rf.revoke(req, []tlog.RevokedEntry{serialEntry(c)}, rf.asV1(req, wire.RevokeSSHSIGNamespace))
		}, "does not approve the logged request under keyroster/revoke-request/v1"},
		{"revoke_v2_under_v1_namespace_refused", func(rf *revokeFixture) {
			c := rf.issue()
			req := &wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}
			rf.revoke(req, []tlog.RevokedEntry{serialEntry(c)}, func(b *tlog.RevokeBody) {
				sig, err := sshsig.Sign(rand.Reader, rf.admin, wire.RevokeSSHSIGNamespaceV1, b.Request)
				if err != nil {
					rf.t.Fatal(err)
				}
				b.Evidence = []wire.Evidence{{Type: wire.EvidenceAdminSSHSIG, Blob: sig}}
			})
		}, "does not approve the logged request under keyroster/revoke-request/v2"},
		{"revoke_v1_key_id_refused", func(rf *revokeFixture) {
			c := rf.issue()
			req := &wire.RevokeRequest{Target: wire.TargetKeyID, CARole: wire.CARoleUser, KeyID: c.KeyId}
			rf.revoke(req, []tlog.RevokedEntry{{Kind: tlog.RevokedKeyID, CAKey: rf.ca.PublicKey().Marshal(), KeyID: c.KeyId, ValidBeforeSeconds: c.ValidBefore}},
				rf.asV1(req, wire.RevokeSSHSIGNamespaceV1))
		}, "revokes only by serial"},
		{"revoke_entries_tampered", func(rf *revokeFixture) {
			c1, _ := rf.issue(), rf.issue()
			rf.revoke(subjectAlice(), []tlog.RevokedEntry{serialEntry(c1)}, nil) // omits the live c2
		}, "lists 1 entries, but the log shows 2"},
		{"revoke_entry_valid_before_tampered", func(rf *revokeFixture) {
			c := rf.issue()
			e := serialEntry(c)
			e.ValidBeforeSeconds -= 3600 // so it would be pruned early
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}, []tlog.RevokedEntry{e}, nil)
		}, "but the log shows serial"},
		{"revoke_entry_ca_key_tampered", func(rf *revokeFixture) {
			c := rf.issue()
			e := serialEntry(c)
			e.CAKey = rf.hostCA.PublicKey().Marshal()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}, []tlog.RevokedEntry{e}, nil)
		}, "but the log shows serial"},
		{"revoke_entry_other_target_refused_serial", func(rf *revokeFixture) {
			c1, c2 := rf.issue(), rf.issue()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c1.Serial}, []tlog.RevokedEntry{serialEntry(c2)}, nil)
		}, "but the log shows serial"},
		{"revoke_entry_other_target_refused_key_id", func(rf *revokeFixture) {
			c1, c2 := rf.issue(), rf.issue()
			ca := rf.ca.PublicKey().Marshal()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetKeyID, CARole: wire.CARoleUser, KeyID: c1.KeyId},
				[]tlog.RevokedEntry{{Kind: tlog.RevokedKeyID, CAKey: ca, KeyID: c2.KeyId, ValidBeforeSeconds: c2.ValidBefore}}, nil)
		}, "but the log shows key ID"},
		{"revoke_entry_other_target_refused_key", func(rf *revokeFixture) {
			k1, k2 := newSigner(rf.t, "ed25519").PublicKey().Marshal(), newSigner(rf.t, "ed25519").PublicKey().Marshal()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetKey, Key: k1}, []tlog.RevokedEntry{{Kind: tlog.RevokedKey, Key: k2}}, nil)
		}, "but the log shows key"},
		{"revoke_key_id_ca_set_mismatch_refused_missing", func(rf *revokeFixture) {
			c := rf.issue()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetKeyID, CARole: wire.CARoleUser, KeyID: c.KeyId}, nil, nil)
		}, "lists 0 entries, but the log shows 1"},
		{"revoke_key_id_ca_set_mismatch_refused_foreign", func(rf *revokeFixture) {
			c := rf.issue()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetKeyID, CARole: wire.CARoleUser, KeyID: c.KeyId}, []tlog.RevokedEntry{
				{Kind: tlog.RevokedKeyID, CAKey: rf.ca.PublicKey().Marshal(), KeyID: c.KeyId, ValidBeforeSeconds: c.ValidBefore},
				{Kind: tlog.RevokedKeyID, CAKey: rf.hostCA.PublicKey().Marshal(), KeyID: c.KeyId}}, nil)
		}, "lists 2 entries, but the log shows 1"},
		{"revoke_key_id_accepted", func(rf *revokeFixture) {
			c := rf.issue()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetKeyID, CARole: wire.CARoleUser, KeyID: c.KeyId},
				[]tlog.RevokedEntry{{Kind: tlog.RevokedKeyID, CAKey: rf.ca.PublicKey().Marshal(), KeyID: c.KeyId, ValidBeforeSeconds: c.ValidBefore}}, nil)
			rf.publish(nil)
		}, ""},
		// Pre-merge review of PR #61 (owner decision 2026-10-26, T-03-211):
		// a key-ID entry the log's issuance does not support would never
		// leave the KRL, and the signer refuses it (key_id_not_issued).
		{"key_id_not_issued_refused", func(rf *revokeFixture) {
			id := "kr1/ca=user/sub=nobody/req=000102030405060708090a0b0c0d0e0f/pol=1/ser=1"
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetKeyID, CARole: wire.CARoleUser, KeyID: id},
				[]tlog.RevokedEntry{{Kind: tlog.RevokedKeyID, CAKey: rf.ca.PublicKey().Marshal(), KeyID: id}}, nil)
		}, "key_id_not_issued"},
		{"key_id_not_issued_empty_refused", func(rf *revokeFixture) {
			id := "kr1/ca=user/sub=nobody/req=000102030405060708090a0b0c0d0e0f/pol=1/ser=1"
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetKeyID, CARole: wire.CARoleUser, KeyID: id}, nil, nil)
		}, "key_id_not_issued"},
		{"key_id_of_other_role_refused", func(rf *revokeFixture) {
			c := rf.issue() // a user certificate
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetKeyID, CARole: wire.CARoleHost, KeyID: c.KeyId},
				[]tlog.RevokedEntry{{Kind: tlog.RevokedKeyID, CAKey: rf.hostCA.PublicKey().Marshal(), KeyID: c.KeyId}}, nil)
		}, "key_id_not_issued"},
		// The explicit-key cap (krl.CheckExplicitKeys): the byte cap is
		// reached with krl.MaxRevokedKeyBytes / 8004 keys of 8000 bytes; a
		// key already revoked is accepted again at the cap, a new one is
		// refused.
		{"explicit_key_cap_relist_accepted", func(rf *revokeFixture) {
			first := rf.fillKeyCap()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetKey, Key: first}, []tlog.RevokedEntry{{Kind: tlog.RevokedKey, Key: first}}, nil)
			rf.publish(nil)
		}, ""},
		{"explicit_key_cap_refused", func(rf *revokeFixture) {
			rf.fillKeyCap()
			k := bigSKKey(rf.t, 8000)
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetKey, Key: k}, []tlog.RevokedEntry{{Kind: tlog.RevokedKey, Key: k}}, nil)
		}, "explicit_key_cap_reached"},
		{"revoke_key_accepted", func(rf *revokeFixture) {
			k := newSigner(rf.t, "ed25519").PublicKey().Marshal()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetKey, Key: k}, []tlog.RevokedEntry{{Kind: tlog.RevokedKey, Key: k}}, nil)
			rf.publish(nil)
		}, ""},
		{"revoke_key_of_installation_refused", func(rf *revokeFixture) {
			k := rf.ca.PublicKey().Marshal()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetKey, Key: k}, []tlog.RevokedEntry{{Kind: tlog.RevokedKey, Key: k}}, nil)
		}, "key_is_ca_of_this_installation"},
		// Host subjects resolve since 03-09b; machine subjects arrive
		// with 03-11.
		{"revoke_subject_host_accepted", func(rf *revokeFixture) {
			c := rf.issueHostKR1("web1")
			rf.revoke(subjectHost("web1"), []tlog.RevokedEntry{serialEntry(c)}, nil)
			rf.publish(nil)
		}, ""},
		{"revoke_not_admin_refused", func(rf *revokeFixture) {
			c := rf.issue()
			req := &wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}
			rf.revoke(req, []tlog.RevokedEntry{serialEntry(c)}, func(b *tlog.RevokeBody) {
				sig, err := sshsig.Sign(rand.Reader, newSigner(rf.t, "ed25519"), wire.RevokeSSHSIGNamespace, b.Request)
				if err != nil {
					rf.t.Fatal(err)
				}
				b.Evidence = []wire.Evidence{{Type: wire.EvidenceAdminSSHSIG, Blob: sig}}
			})
		}, "not an admin"},
		{"revoke_wrong_namespace_refused", func(rf *revokeFixture) {
			c := rf.issue()
			req := &wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}
			rf.revoke(req, []tlog.RevokedEntry{serialEntry(c)}, func(b *tlog.RevokeBody) {
				sig, err := sshsig.Sign(rand.Reader, rf.admin, wire.AdminSSHSIGNamespace, b.Request)
				if err != nil {
					rf.t.Fatal(err)
				}
				b.Evidence = []wire.Evidence{{Type: wire.EvidenceAdminSSHSIG, Blob: sig}}
			})
		}, "does not approve the logged request"},
		{"revoke_resolved_after_leaf_refused", func(rf *revokeFixture) {
			c := rf.issue()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}, []tlog.RevokedEntry{serialEntry(c)},
				func(b *tlog.RevokeBody) { b.ResolvedAtSeconds++ })
		}, "is after the leaf time"},
		{"revoke_resolved_far_from_created_refused", func(rf *revokeFixture) {
			c := rf.issue()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial, CreatedAt: rf.secs() - 301},
				[]tlog.RevokedEntry{serialEntry(c)}, nil)
		}, "from the request's CreatedAt"},
		{"revoke_clock_rollback_accepted", func(rf *revokeFixture) {
			c := rf.issue()
			// Two hours on, the clock steps back one: the leaf time stays
			// (appendLocked raises it), the resolution time does not. c is
			// live at T and not at the leaf time.
			rf.micros += 2 * 3600 * 1_000_000
			back := rf.secs() - 3600
			if !krl.EntryLive(c.ValidBefore, back) || krl.EntryLive(c.ValidBefore, rf.secs()) {
				rf.t.Fatal("the case does not separate T from the leaf time")
			}
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetSubject, SubjectKind: wire.SubjectUser, Subject: "u:alice", CreatedAt: back},
				[]tlog.RevokedEntry{serialEntry(c)}, func(b *tlog.RevokeBody) { b.ResolvedAtSeconds = back })
			rf.publish(nil)
		}, ""},
		// Pre-merge review of PR #61: the signer writes the krl_publish
		// entry right after every revocation, in the same transaction, so
		// a revocation followed by another entry, or by none, is refused.
		{"revoke_unpublished_at_end_refused", func(rf *revokeFixture) {
			c := rf.issue()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}, []tlog.RevokedEntry{serialEntry(c)}, nil)
		}, "is not followed by the krl_publish entry"},
		{"revoke_published_after_another_entry_refused", func(rf *revokeFixture) {
			c := rf.issue()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}, []tlog.RevokedEntry{serialEntry(c)}, nil)
			rf.issue()
			rf.publish(nil)
		}, "is not followed by the krl_publish entry"},
		{"revoke_followed_by_revoke_refused", func(rf *revokeFixture) {
			c1, c2 := rf.issue(), rf.issue()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c1.Serial}, []tlog.RevokedEntry{serialEntry(c1)}, nil)
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c2.Serial}, []tlog.RevokedEntry{serialEntry(c2)}, nil)
			rf.publish(nil)
		}, "is not followed by the krl_publish entry"},
		{"revoke_subject_relist_accepted", func(rf *revokeFixture) {
			c1, c2 := rf.issue(), rf.issue()
			rf.revoke(subjectAlice(), []tlog.RevokedEntry{serialEntry(c1), serialEntry(c2)}, nil)
			rf.publish(nil)
			rf.revoke(subjectAlice(), []tlog.RevokedEntry{serialEntry(c1), serialEntry(c2)}, nil)
			rf.publish(nil)
		}, ""},
		{"revoke_subject_excluding_revoked_refused", func(rf *revokeFixture) {
			c1, c2 := rf.issue(), rf.issue()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c1.Serial}, []tlog.RevokedEntry{serialEntry(c1)}, nil)
			rf.publish(nil)
			// c1 is already revoked; a sweep that leaves it out is refused.
			rf.revoke(subjectAlice(), []tlog.RevokedEntry{serialEntry(c2)}, nil)
		}, "lists 1 entries, but the log shows 2"},
		{"revoke_request_replayed_refused", func(rf *revokeFixture) {
			c := rf.issue()
			req := &wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}
			rf.revoke(req, []tlog.RevokedEntry{serialEntry(c)}, nil)
			rf.publish(nil)
			rf.revoke(req, []tlog.RevokedEntry{serialEntry(c)}, nil)
		}, "replayed"},
		{"krl_publish_digest_tampered", func(rf *revokeFixture) {
			c := rf.issue()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}, []tlog.RevokedEntry{serialEntry(c)}, nil)
			rf.publish(func(o *publishOpts) { o.entries = nil }) // a KRL that omits the revocation, ops-signed
		}, "re-derived from the log's revocations"},
		{"krl_publish_early_prune_refused", func(rf *revokeFixture) {
			c := rf.issue()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}, []tlog.RevokedEntry{serialEntry(c)}, nil)
			// Published while c is live, but pruned as if issued after E.
			rf.publish(func(o *publishOpts) {
				set, err := krl.PublishSet(rf.entries, c.ValidBefore+krl.PruneMargin)
				if err != nil {
					rf.t.Fatal(err)
				}
				if o.data, err = krl.Encode(set, o.version, time.Unix(int64(o.issuedAt), 0)); err != nil { //nolint:gosec // G115: a test time
					rf.t.Fatal(err)
				}
			})
		}, "re-derived from the log's revocations"},
		{"krl_publish_time_derived_accepted", func(rf *revokeFixture) {
			rf.publish(nil) // version = issued_at
			if rf.krlVersion != rf.secs() {
				rf.t.Fatalf("version %d, want issued_at %d", rf.krlVersion, rf.secs())
			}
		}, ""},
		{"krl_publish_same_second_plus_one_accepted", func(rf *revokeFixture) {
			rf.publish(nil)
			rf.publish(nil) // the same second: prev + 1, above issued_at
		}, ""},
		{"krl_publish_03_01_plus_one_accepted", func(rf *revokeFixture) {
			rf.publish(func(o *publishOpts) { o.version = 1 })
			rf.publish(func(o *publishOpts) { o.version = 2 })
		}, ""},
		{"krl_publish_version_not_above_prev_refused_equal", func(rf *revokeFixture) {
			rf.publish(nil)
			v := rf.krlVersion
			rf.publish(func(o *publishOpts) { o.version = v })
		}, "is not above the previous version"},
		{"krl_publish_version_not_above_prev_refused_below", func(rf *revokeFixture) {
			rf.publish(nil)
			v := rf.krlVersion
			rf.publish(func(o *publishOpts) { o.version = v - 1 })
		}, "is not above the previous version"},
		{"krl_publish_version_above_max_refused", func(rf *revokeFixture) {
			rf.publish(func(o *publishOpts) { o.version = max(1, o.issuedAt) + 1 })
		}, "is above max(previous + 1, issued_at)"},
		{"krl_publish_version_between_refused", func(rf *revokeFixture) {
			rf.publish(func(o *publishOpts) { o.version = 1 })
			rf.publish(func(o *publishOpts) { o.version = 5 }) // between 2 and issued_at
		}, "is neither the previous version + 1"},
		{"krl_publish_issued_after_leaf_refused", func(rf *revokeFixture) {
			rf.publish(func(o *publishOpts) { o.issuedAt++; o.version = o.issuedAt })
		}, "is after the leaf time"},
		{"krl_publish_log_index_refused", func(rf *revokeFixture) {
			// The manifest names the index the entry was built for; a refusal
			// inserted before it moves it one entry later.
			n := len(rf.leaves)
			rf.publish(nil)
			raw := rf.leaves[n]
			rf.leaves = rf.leaves[:n]
			rf.addRefusal()
			rf.add(tlog.KindKRLPublish, mustLeafBody(rf.t, raw))
		}, "manifest names log index"},
		{"republish_unchanged_set", func(rf *revokeFixture) {
			c := rf.issue()
			rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}, []tlog.RevokedEntry{serialEntry(c)}, nil)
			rf.publish(nil)
			rf.micros += 10 * 60 * 1_000_000
			rf.publish(nil)
			rf.micros += 3 * 3600 * 1_000_000 // past E: the next one prunes c
			rf.publish(nil)
		}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rf := newRevokeFixture(t)
			c.build(rf)
			rep, err := rf.verifyAll()
			if c.want == "" {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				t.Logf("accepted: %d revocations, %d entries, %d KRL publishes", rep.Revocations, rep.RevokedEntries, rep.KRLPublishes)
				return
			}
			if err == nil || rep != nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Verify = %+v, %v; want a refusal containing %q", rep, err, c.want)
			}
			t.Logf("refused: %v", err)
		})
	}
}

// TestVerifyRevokeSplit (T-03-16): a subject revocation of more than
// tlog.MaxRevokedEntries certificates is accepted over adjacent revoke
// entries of one request (every one but the last full, ascending) and
// refused when its parts are not adjacent.
func TestVerifyRevokeSplit(t *testing.T) {
	build := func(t *testing.T, between func(rf *revokeFixture)) (*Report, error) {
		rf := newRevokeFixture(t)
		var entries []tlog.RevokedEntry
		for range tlog.MaxRevokedEntries + 1 {
			entries = append(entries, serialEntry(rf.issue()))
		}
		req := subjectAlice()
		rf.revoke(req, entries[:tlog.MaxRevokedEntries], nil)
		between(rf)
		rf.revoke(req, entries[tlog.MaxRevokedEntries:], nil)
		rf.publish(nil)
		return rf.verifyAll()
	}
	t.Run("revoke_subject_split_joined_accepted", func(t *testing.T) {
		rep, err := build(t, func(*revokeFixture) {})
		if err != nil || rep.Revocations != 1 || rep.RevokedEntries != tlog.MaxRevokedEntries+1 {
			t.Fatalf("Verify = %+v, %v; want one revocation of 4097 entries", rep, err)
		}
	})
	t.Run("revoke_subject_split_unpublished_refused", func(t *testing.T) {
		// The krl_publish entry follows the last part, not the first.
		rf := newRevokeFixture(t)
		var entries []tlog.RevokedEntry
		for range tlog.MaxRevokedEntries + 1 {
			entries = append(entries, serialEntry(rf.issue()))
		}
		req := subjectAlice()
		rf.revoke(req, entries[:tlog.MaxRevokedEntries], nil)
		rf.revoke(req, entries[tlog.MaxRevokedEntries:], nil)
		rf.issue()
		rf.publish(nil)
		if rep, err := rf.verifyAll(); err == nil || rep != nil || !strings.Contains(err.Error(), "is not followed by the krl_publish entry") {
			t.Fatalf("Verify = %+v, %v; want the unpublished split refused", rep, err)
		}
	})
	t.Run("revoke_subject_split_nonadjacent_refused", func(t *testing.T) {
		rep, err := build(t, func(rf *revokeFixture) { rf.addRefusal() })
		if err == nil || rep != nil || !strings.Contains(err.Error(), "does not continue it") {
			t.Fatalf("Verify = %+v, %v; want the split refused", rep, err)
		}
		t.Logf("refused: %v", err)
	})
}

// TestVerifyRevokeExportLines (PR #59 review, round 3): the as-exported
// lines of a revoke entry with two entries and of a krl_publish entry pass
// Verify: each entry's kind is rendered as entry_kind, and neither line
// carries a bundle_version or version key.
func TestVerifyRevokeExportLines(t *testing.T) {
	rf := newRevokeFixture(t)
	c1, c2 := rf.issue(), rf.issue()
	rf.revoke(subjectAlice(), []tlog.RevokedEntry{serialEntry(c1), serialEntry(c2)}, nil)
	rf.publish(nil)
	lines := rf.lines()
	if _, err := rf.verify(join(lines), nil); err != nil {
		t.Fatalf("Verify of the as-exported lines: %v", err)
	}
	rev, pub := lines[len(lines)-3], lines[len(lines)-2]
	for _, want := range []string{`"kind":"revoke"`, `"target":"subject"`, `"subject":"u:alice"`, `"entry_kind":"serial"`, `"admins":["SHA256:`} {
		if !strings.Contains(rev, want) {
			t.Errorf("revoke line lacks %s:\n%s", want, rev)
		}
	}
	if strings.Count(rev, `"entry_kind":`) != 2 || strings.Count(rev, `"kind":`) != 1 {
		t.Errorf("revoke line: %d entry_kind and %d kind keys, want 2 and 1:\n%s", strings.Count(rev, `"entry_kind":`), strings.Count(rev, `"kind":`), rev)
	}
	for _, want := range []string{`"kind":"krl_publish"`, `"krl_version":`, `"krl_sha256":`, `"issued_at":`} {
		if !strings.Contains(pub, want) {
			t.Errorf("krl_publish line lacks %s:\n%s", want, pub)
		}
	}
	for _, l := range []string{rev, pub} {
		if strings.Contains(l, `"bundle_version":`) || strings.Contains(l, `"version":`) {
			t.Errorf("a revoke or krl_publish line carries a bundle_version or version key:\n%s", l)
		}
	}
}

// TestVerifyKRLPublishBeyondRowRange (valid_before_beyond_row_range_kept,
// audit side): a revoke entry whose certificate is valid until
// ssh.CertTimeInfinity is stored in the signer's row as NULL (unknown);
// the KRL the signer builds from that row is the one audit verify
// re-derives from the leaf's ValidBefore, at any realistic time.
func TestVerifyKRLPublishBeyondRowRange(t *testing.T) {
	rf := newRevokeFixture(t)
	body, err := tlog.DecodeBundleInstallBody(mustLeafBody(t, rf.leaves[0]))
	if err != nil {
		t.Fatal(err)
	}
	var a anchor
	if err := a.install(body, Options{Pins: rf.pins(), Threshold: 1}); err != nil {
		t.Fatal(err)
	}
	ca := rf.ca.PublicKey().Marshal()
	for _, years := range []int64{0, 100} {
		rs := newRevocations()
		rs.add([]tlog.RevokedEntry{{Kind: tlog.RevokedSerial, CAKey: ca, Serial: 77, ValidBeforeSeconds: ssh.CertTimeInfinity}})
		rf.micros += uint64(years) * 365 * 24 * 3600 * 1_000_000 //nolint:gosec // G115: test values
		// The signer's view: the row's valid_before NULL, so 0.
		rf.entries = []krl.Entry{{Kind: krl.EntrySerial, CAKey: ca, Serial: 77}}
		rf.krlVersion = 0
		rf.publish(nil)
		l, err := tlog.DecodeLeaf(rf.leaves[len(rf.leaves)-1])
		if err != nil {
			t.Fatal(err)
		}
		pb, err := tlog.DecodeKRLPublishBody(l.Body)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyKRLPublish(l.Index, pb, l.TimeMicros, &a, rs); err != nil {
			t.Fatalf("%d years on: verifyKRLPublish of the signer's KRL: %v", years, err)
		}
	}
}

func mustLeafBody(t testing.TB, raw []byte) []byte {
	t.Helper()
	l, err := tlog.DecodeLeaf(raw)
	if err != nil {
		t.Fatal(err)
	}
	return l.Body
}

// installSuccessor logs a successor bundle (version + 1, the same roots,
// CAs and log key, signed by the fixture root) changed by editBundle, with
// the policy in force unchanged.
func (lf *loginFixture) installSuccessor(editBundle func(*trust.Bundle)) {
	lf.t.Helper()
	prev, err := trust.ParseBundle(lf.docs.bundle)
	if err != nil {
		lf.t.Fatal(err)
	}
	next := *prev
	next.Version, next.Prev = prev.Version+1, trust.SHA256Hex(lf.docs.bundle)
	editBundle(&next)
	lf.docs = lf.signDocs(&next, lf.pol, lf.root)
	lf.addBundle(lf.docs)
}

// TestVerifyDirectoryInstallation (D-04, T-03-20, T-03-25): audit verify
// applies the signer's installation rules. A directory_install entry must
// name the installation of the bundle in force (none while it has none);
// an ID-less directory installed before the bundle gained an ID stays in
// force for logins (the lenient 03-01 answer), and the rebind's
// directory_install entry verifies.
func TestVerifyDirectoryInstallation(t *testing.T) {
	const other = "ffffffffffffffffffffffffffffffff"
	withID := func(id string) func(*directory.Directory) {
		return func(d *directory.Directory) { d.InstallationID = id }
	}
	refusedAt := func(t *testing.T, lf *loginFixture, want string) {
		t.Helper()
		entry := fmt.Sprintf("entry %d (directory_install)", len(lf.leaves)-1)
		_, err := lf.verify(join(lf.lines()), nil)
		if err == nil || !strings.Contains(err.Error(), entry) || !strings.Contains(err.Error(), want) {
			t.Fatalf("Verify = %v, want a refusal at %s naming %q", err, entry, want)
		}
	}
	bound := func(t *testing.T) *loginFixture {
		lf := newLoginFixture(t, true)
		lf.installSuccessor(func(b *trust.Bundle) { b.InstallationID = auditInstallationID })
		return lf
	}
	t.Run("other_installation_refused", func(t *testing.T) {
		lf := bound(t)
		lf.addDirectory(lf.directory(withID(other)), nil)
		refusedAt(t, lf, "names another installation")
	})
	t.Run("missing_installation_refused", func(t *testing.T) {
		lf := bound(t)
		lf.addDirectory(lf.directory(nil), nil)
		refusedAt(t, lf, "names no installation")
	})
	t.Run("unknown_installation_refused", func(t *testing.T) {
		lf := newLoginFixture(t, true)
		lf.addDirectory(lf.directory(withID(auditInstallationID)), nil)
		refusedAt(t, lf, "the trust bundle in force has none")
	})
	t.Run("matching_installation_accepted", func(t *testing.T) {
		lf := bound(t)
		lf.addDirectory(lf.directory(withID(auditInstallationID)), nil)
		lf.addLogin(nil, nil)
		if _, err := lf.verify(join(lf.lines()), nil); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("rebind_leaf_accepted", func(t *testing.T) {
		lf := newLoginFixture(t, true)
		lf.addDirectory(lf.directory(nil), nil)
		lf.addLogin(nil, nil)
		lf.installSuccessor(func(b *trust.Bundle) { b.InstallationID = auditInstallationID })
		// Lenient: the ID-less directory stays in force for logins.
		lf.addLogin(nil, nil)
		// The rebind: the next version, identical but for the ID.
		lf.addDirectory(lf.directory(withID(auditInstallationID)), nil)
		lf.addLogin(nil, nil)
		rep, err := lf.verify(join(lf.lines()), nil)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Counts[tlog.KindDirectoryInstall] != 2 || rep.Counts[tlog.KindLoginIssue] != 3 {
			t.Fatalf("report: %d directory installs, %d logins; want 2 and 3", rep.Counts[tlog.KindDirectoryInstall], rep.Counts[tlog.KindLoginIssue])
		}
	})
}

// TestVerifyBundlePoP (owner decision 2026-10-24, T-03-206): a
// bundle_install entry whose policy turns pop.hosts off fails at that
// entry; a successor that keeps it verifies.
func TestVerifyBundlePoP(t *testing.T) {
	t.Run("pop_hosts_removed_refused", func(t *testing.T) {
		lf := newLoginFixture(t, true)
		lf.installPolicy(func(p *trust.Policy) { p.PoP = &trust.PoPPolicy{Hosts: true} })
		lf.installPolicy(func(p *trust.Policy) { p.PoP = &trust.PoPPolicy{Machines: true} })
		entry := fmt.Sprintf("entry %d: bundle_install", len(lf.leaves)-1)
		_, err := lf.verify(join(lf.lines()), nil)
		if err == nil || !strings.Contains(err.Error(), entry) || !strings.Contains(err.Error(), "pop_hosts_removed") {
			t.Fatalf("Verify = %v, want pop_hosts_removed at %s", err, entry)
		}
	})
	t.Run("pop_hosts_kept_accepted", func(t *testing.T) {
		lf := newLoginFixture(t, true)
		lf.installPolicy(func(p *trust.Policy) { p.PoP = &trust.PoPPolicy{Hosts: true} })
		lf.installPolicy(func(p *trust.Policy) { p.PoP = &trust.PoPPolicy{Hosts: true, Machines: true} })
		if _, err := lf.verify(join(lf.lines()), nil); err != nil {
			t.Fatal(err)
		}
	})
}

// recoveryOpts changes a revocation_recovery entry the fixture logs: the
// request before it is signed (req), the signer of its evidence, the
// entries (nil: derived as the signer derives them), the resolution time,
// and the body after signing (body).
type recoveryOpts struct {
	req        func(*wire.RecoveryRequest)
	signer     ssh.Signer
	entries    func([]tlog.RevokedEntry) []tlog.RevokedEntry
	resolvedAt uint64
	body       func(*tlog.RecoveryBody)
}

// importKRL is a KRL version listing entries (nothing pruned), of version,
// for installation, its manifest signed by signer (the ops key when nil).
func (rf *revokeFixture) importKRL(entries []krl.Entry, version uint64, signer ssh.Signer, installation string) wire.RecoveryImport {
	rf.t.Helper()
	set, err := krl.PublishSet(entries, 0)
	if err != nil {
		rf.t.Fatal(err)
	}
	data, err := krl.Encode(set, version, time.Unix(1_700_000_000, 0))
	if err != nil {
		rf.t.Fatal(err)
	}
	return rf.signImport(data, version, signer, installation)
}

// signImport is importKRL over KRL bytes data.
func (rf *revokeFixture) signImport(data []byte, version uint64, signer ssh.Signer, installation string) wire.RecoveryImport {
	rf.t.Helper()
	if signer == nil {
		signer = rf.ops
	}
	m := krl.Manifest{InstallationID: installation, KRLVersion: version, KRLSHA256: krl.SHA256Hex(data),
		IssuedAt: time.Unix(1_700_000_000, 0).UTC().Format(trust.TimeFormat), BundleVersion: 1, LogIndex: 1}
	manifest, err := m.Canonical()
	if err != nil {
		rf.t.Fatal(err)
	}
	sig, err := sshsig.Sign(rand.Reader, signer, krl.Namespace, manifest)
	if err != nil {
		rf.t.Fatal(err)
	}
	return wire.RecoveryImport{KRL: data, Manifest: manifest, Sig: sig}
}

// issuedCerts are the certificates the fixture's issue and login_issue
// leaves logged, by serial.
func (rf *revokeFixture) issuedCerts() map[uint64]*ssh.Certificate {
	rf.t.Helper()
	out := map[uint64]*ssh.Certificate{}
	for _, raw := range rf.leaves {
		l, err := tlog.DecodeLeaf(raw)
		if err != nil {
			rf.t.Fatal(err)
		}
		var blob []byte
		switch l.Kind {
		case tlog.KindIssue:
			b, _ := tlog.DecodeIssueBody(l.Body)
			blob = b.Cert
		case tlog.KindLoginIssue:
			b, _ := tlog.DecodeLoginIssueBody(l.Body)
			blob = b.Cert
		default:
			continue
		}
		c, err := parseCert(blob)
		if err != nil {
			rf.t.Fatal(err)
		}
		out[c.Serial] = c
	}
	return out
}

// lostCert is a user certificate (u:alice, an hour from now) with a serial
// above every logged one, which the log never logs: a certificate a
// restore lost.
func (rf *revokeFixture) lostCert(serial uint64) *ssh.Certificate {
	rf.t.Helper()
	return rf.newCert(serial, time.UnixMicro(int64(rf.micros))) //nolint:gosec // G115: a test time
}

// lostHostCert is a host certificate (s:e2e, valid for an hour from now)
// with serial, which the log never logs: a lost host certificate.
func (rf *revokeFixture) lostHostCert(serial uint64, now time.Time) *ssh.Certificate {
	rf.t.Helper()
	rf.request++
	keyID := cert.KeyID{CA: wire.CARoleHost.String(), Subject: "s:e2e", Request: strings.Repeat(hex.EncodeToString([]byte{rf.request}), 16), Policy: 1, Serial: serial}
	c, err := cert.Build(cert.Request{
		Profile: roleProfile(ssh.HostCert), Subject: newSigner(rf.t, "ed25519").PublicKey(), Principals: []string{"alice"},
		Now: now, ValidFor: time.Hour, KeyID: keyID, Serial: serial,
	}, rf.hostCA, rand.Reader)
	if err != nil {
		rf.t.Fatal(err)
	}
	return c
}

// lostProbeCert is a probe certificate as the signer gives one (03-10d):
// a user certificate for keyroster-probe:web1 under the machine CA, with
// a kr3 key ID of ca=machine and subject probe.web1, and serial, which the
// log never logs: a lost probe certificate. Nothing in it says whether it
// was a positive or a negative probe.
func (rf *revokeFixture) lostProbeCert(serial uint64) *ssh.Certificate {
	rf.t.Helper()
	req := make([]byte, 16)
	if _, err := rand.Read(req); err != nil {
		rf.t.Fatal(err)
	}
	keyID := cert.KeyID{V3: true, CA: wire.CARoleMachine.String(), Subject: "probe.web1", Request: hex.EncodeToString(req), Policy: 1, Directory: 1, Serial: serial}
	return rf.lostMachineCertWith(serial, keyID, []string{cert.ReservedPrincipalPrefix + "web1"})
}

// lostMachineCert is a kr1 machine certificate (m:ci, an hour from now)
// with serial, which the log never logs: a lost machine certificate that
// is not a probe certificate.
func (rf *revokeFixture) lostMachineCert(serial uint64) *ssh.Certificate {
	rf.t.Helper()
	rf.request++
	keyID := cert.KeyID{CA: wire.CARoleMachine.String(), Subject: "m:ci", Request: strings.Repeat(hex.EncodeToString([]byte{rf.request}), 16), Policy: 1, Serial: serial}
	return rf.lostMachineCertWith(serial, keyID, []string{"ci"})
}

// lostMachineCertWith is a user certificate under the machine CA with
// keyID and principals, valid for an hour from now.
func (rf *revokeFixture) lostMachineCertWith(serial uint64, keyID cert.KeyID, principals []string) *ssh.Certificate {
	rf.t.Helper()
	profile := roleProfile(ssh.UserCert)
	profile.ReservedPrincipals = true
	c, err := cert.Build(cert.Request{
		Profile: profile, Subject: newSigner(rf.t, "ed25519").PublicKey(), Principals: principals,
		Now: time.UnixMicro(int64(rf.micros)), ValidFor: time.Hour, KeyID: keyID, Serial: serial, //nolint:gosec // G115: a test time
	}, rf.machineCA, rand.Reader)
	if err != nil {
		rf.t.Fatal(err)
	}
	return c
}

// treeRoot is the root of the fixture's leaves.
func (rf *revokeFixture) treeRoot() [32]byte {
	rf.t.Helper()
	var hashes [][]byte
	for _, l := range rf.leaves {
		hashes = append(hashes, tlog.HashLeaf(l))
	}
	tree, err := tlog.FromHashes(hashes)
	if err != nil {
		rf.t.Fatal(err)
	}
	root, err := tree.Root()
	if err != nil {
		rf.t.Fatal(err)
	}
	var out [32]byte
	copy(out[:], root)
	return out
}

// recover logs a revocation_recovery entry as the signer writes one: the
// request names this log's size and root and the installation, is signed
// by the policy admin, and its entries are krl.RecoveryEntries over the
// imports and certs with the logged certificates as the lookup. edit
// (optional) changes it.
func (rf *revokeFixture) recover(imports []wire.RecoveryImport, certs []wire.RecoveredCertificate, edit func(*recoveryOpts)) {
	rf.t.Helper()
	req := &wire.RecoveryRequest{InstallationID: auditInstallationID, CreatedAt: rf.secs(), RestoredSize: uint64(len(rf.leaves)), //nolint:gosec // G115: test size
		RestoredRoot: rf.treeRoot(), Imports: imports, Certificates: certs}
	if _, err := rand.Read(req.RequestID[:]); err != nil {
		rf.t.Fatal(err)
	}
	o := &recoveryOpts{signer: rf.admin, resolvedAt: rf.secs()}
	if edit != nil {
		edit(o)
	}
	if o.req != nil {
		o.req(req)
	}
	sb, err := req.SigningBytes()
	if err != nil {
		rf.t.Fatal(err)
	}
	sig, err := sshsig.Sign(rand.Reader, o.signer, wire.RecoverySSHSIGNamespace, sb)
	if err != nil {
		rf.t.Fatal(err)
	}
	var parsed []*krl.Parsed
	for _, im := range imports {
		p, err := krl.Parse(im.KRL)
		if err != nil {
			rf.t.Fatal(err)
		}
		parsed = append(parsed, p)
	}
	var rcs []krl.RecoveredCert
	for _, rc := range certs {
		c, err := parseCert(rc.Cert)
		if err != nil {
			rf.t.Fatal(err)
		}
		rcs = append(rcs, krl.RecoveredCert{CAKey: c.SignatureKey.Marshal(), Serial: c.Serial, KeyID: c.KeyId, ValidBefore: c.ValidBefore, Revoke: rc.Revoke})
	}
	issued := rf.issuedCerts()
	derived, err := krl.RecoveryEntries(parsed, rcs, func(serial uint64) ([]byte, string, uint64, bool) {
		c, ok := issued[serial]
		if !ok {
			return nil, "", 0, false
		}
		return c.SignatureKey.Marshal(), c.KeyId, c.ValidBefore, true
	})
	if err != nil && o.entries == nil {
		rf.t.Fatal(err)
	}
	entries := revokedEntries(derived)
	if o.entries != nil {
		entries = o.entries(entries)
	}
	b := &tlog.RecoveryBody{PolicyVersion: 1, ResolvedAtSeconds: o.resolvedAt, Request: sb,
		Evidence: []wire.Evidence{{Type: wire.EvidenceAdminSSHSIG, Blob: sig}}, Entries: entries}
	if o.body != nil {
		o.body(b)
	}
	body, err := b.Encode()
	if err != nil {
		rf.t.Fatal(err)
	}
	rf.add(tlog.KindRevocationRecovery, body)
	kinds := map[uint8]uint8{tlog.RevokedSerial: krl.EntrySerial, tlog.RevokedKeyID: krl.EntryKeyID, tlog.RevokedKey: krl.EntryKey}
	for _, e := range b.Entries {
		rf.entries = append(rf.entries, krl.Entry{Kind: kinds[e.Kind], CAKey: e.CAKey, Serial: e.Serial, KeyID: e.KeyID, Key: e.Key, ValidBefore: e.ValidBeforeSeconds})
	}
}

// sha256SectionKRL is a KRL of version whose only section is a SHA-256
// fingerprint section (type 5), which ssh-keygen may write and this
// installation never publishes.
func sha256SectionKRL(t testing.TB, version uint64) []byte {
	t.Helper()
	var b cryptobyte.Builder
	b.AddBytes([]byte(krl.Magic))
	b.AddUint32(krl.FormatVersion)
	b.AddUint64(version)
	b.AddUint64(0)
	b.AddUint64(0)
	b.AddUint32LengthPrefixed(func(*cryptobyte.Builder) {})
	b.AddUint32LengthPrefixed(func(*cryptobyte.Builder) {})
	b.AddUint8(5)
	b.AddUint32LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint32LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, 32)) })
	})
	out, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestVerifyRecovery (03-06b): audit verify re-derives every
// revocation_recovery entry from its signed request, the trust state in
// force and the log before it, and refuses every entry a signer could not
// have written.
func TestVerifyRecovery(t *testing.T) {
	// base logs one certificate and a recovery that imports a KRL listing
	// it and a key, and carries a lost user certificate it revokes.
	base := func(rf *revokeFixture, edit func(*recoveryOpts)) (c *ssh.Certificate, im wire.RecoveryImport, lost *ssh.Certificate) {
		c = rf.issue()
		key := newSigner(rf.t, "ed25519").PublicKey().Marshal()
		im = rf.importKRL([]krl.Entry{{Kind: krl.EntrySerial, CAKey: c.SignatureKey.Marshal(), Serial: c.Serial, ValidBefore: c.ValidBefore},
			{Kind: krl.EntryKey, Key: key}}, 7, nil, auditInstallationID)
		lost = rf.lostCert(rf.serial + 1000)
		rf.recover([]wire.RecoveryImport{im}, []wire.RecoveredCertificate{{Cert: lost.Marshal(), Revoke: true}}, edit)
		return c, im, lost
	}
	type tc struct {
		name  string
		build func(rf *revokeFixture)
		want  string // "" accepted, otherwise a substring of the refusal
	}
	cases := []tc{
		{"recovery_accepted", func(rf *revokeFixture) { base(rf, nil); rf.publish(nil) }, ""},
		{"recovery_entries_tampered", func(rf *revokeFixture) {
			base(rf, func(o *recoveryOpts) { o.entries = func(es []tlog.RevokedEntry) []tlog.RevokedEntry { return es[1:] } })
			rf.publish(nil)
		}, "its entries are not those"},
		{"recovery_entry_vb_tampered", func(rf *revokeFixture) {
			base(rf, func(o *recoveryOpts) {
				o.entries = func(es []tlog.RevokedEntry) []tlog.RevokedEntry {
					for i := range es {
						if es[i].Kind == tlog.RevokedSerial && es[i].ValidBeforeSeconds > 0 {
							es[i].ValidBeforeSeconds--
							break
						}
					}
					return es
				}
			})
			rf.publish(nil)
		}, "its entries are not those"},
		{"recovery_entry_added_unbound", func(rf *revokeFixture) {
			base(rf, func(o *recoveryOpts) {
				o.entries = func(es []tlog.RevokedEntry) []tlog.RevokedEntry {
					return append(es, tlog.RevokedEntry{Kind: tlog.RevokedSerial, CAKey: rf.ca.PublicKey().Marshal(), Serial: 424242})
				}
			})
			rf.publish(nil)
		}, "its entries are not those"},
		{"recovery_restored_root_mismatch", func(rf *revokeFixture) {
			base(rf, func(o *recoveryOpts) { o.req = func(r *wire.RecoveryRequest) { r.RestoredRoot[0] ^= 1 } })
			rf.publish(nil)
		}, "restored root that is not the root"},
		{"recovery_restored_size_mismatch", func(rf *revokeFixture) {
			base(rf, func(o *recoveryOpts) { o.req = func(r *wire.RecoveryRequest) { r.RestoredSize-- } })
			rf.publish(nil)
		}, "names a restored log of"},
		{"recovery_not_admin", func(rf *revokeFixture) {
			base(rf, func(o *recoveryOpts) { o.signer = newSigner(rf.t, "ed25519") })
			rf.publish(nil)
		}, "not an admin of policy"},
		{"recovery_other_installation", func(rf *revokeFixture) {
			base(rf, func(o *recoveryOpts) {
				o.req = func(r *wire.RecoveryRequest) { r.InstallationID = "ffffffffffffffffffffffffffffffff" }
			})
			rf.publish(nil)
		}, "recovery_installation_mismatch"},
		{"recovery_import_unsigned", func(rf *revokeFixture) {
			c := rf.issue()
			im := rf.importKRL([]krl.Entry{{Kind: krl.EntrySerial, CAKey: c.SignatureKey.Marshal(), Serial: c.Serial}}, 7, newSigner(rf.t, "ed25519"), auditInstallationID)
			rf.recover([]wire.RecoveryImport{im}, nil, nil)
			rf.publish(nil)
		}, "recovery_import_invalid"},
		{"recovery_import_hash_section", func(rf *revokeFixture) {
			rf.issue()
			rf.recover([]wire.RecoveryImport{rf.signImport(sha256SectionKRL(rf.t, 7), 7, nil, auditInstallationID)}, nil, func(o *recoveryOpts) {
				o.entries = func([]tlog.RevokedEntry) []tlog.RevokedEntry { return nil }
			})
			rf.publish(nil)
		}, "fingerprint section"},
		{"recovery_certificate_forged", func(rf *revokeFixture) {
			rf.issue()
			lost := rf.lostCert(rf.serial + 1000)
			other := newSigner(rf.t, "ed25519")
			forged := forgeCert(rf.t.(*testing.T), lost, other, other.PublicKey())
			rf.recover(nil, []wire.RecoveredCertificate{{Cert: forged.Marshal(), Revoke: true}}, nil)
			rf.publish(nil)
		}, "recovery_certificate_invalid"},
		{"recovery_certificate_already_logged", func(rf *revokeFixture) {
			c := rf.issue()
			rf.recover(nil, []wire.RecoveredCertificate{{Cert: c.Marshal(), Revoke: true}}, nil)
			rf.publish(nil)
		}, "recovery_certificate_not_lost"},
		{"recovery_user_certificate_kept", func(rf *revokeFixture) {
			rf.issue()
			rf.recover(nil, []wire.RecoveredCertificate{{Cert: rf.lostCert(rf.serial + 1000).Marshal(), Revoke: false}}, nil)
			rf.publish(nil)
		}, "recovery_user_certificate_kept"},
		// 03-10d (Q-R option 1): a recovery revokes every lost probe
		// certificate, told apart by its key ID, both polarities; a lost
		// machine certificate that is not a probe may still be kept.
		{"recovery_probe_certificate_kept", func(rf *revokeFixture) {
			rf.issue()
			rf.recover(nil, []wire.RecoveredCertificate{{Cert: rf.lostProbeCert(rf.serial + 1000).Marshal(), Revoke: false}}, nil)
			rf.publish(nil)
		}, "(recovery_probe_certificate_kept)"},
		{"recovery_probe_certificate_revoked_verifies", func(rf *revokeFixture) {
			rf.issue()
			rf.recover(nil, []wire.RecoveredCertificate{{Cert: rf.lostProbeCert(rf.serial + 1000).Marshal(), Revoke: true}}, nil)
			rf.publish(nil)
		}, ""},
		{"recovery_machine_certificate_kept_verifies", func(rf *revokeFixture) {
			rf.issue()
			rf.recover(nil, []wire.RecoveredCertificate{{Cert: rf.lostMachineCert(rf.serial + 1000).Marshal(), Revoke: false}}, nil)
			rf.publish(nil)
		}, ""},
		// A recovery carries only the lost certificates krl.CheckCarriedLost
		// admits at its CreatedAt, as the signer requires (PR #69 review,
		// D-R2); the resolution time plays no part.
		{"recovery_certificate_expired", func(rf *revokeFixture) {
			rf.issue()
			lost := rf.lostCert(rf.serial + 1000)
			rf.recover(nil, []wire.RecoveredCertificate{{Cert: lost.Marshal(), Revoke: false}}, func(o *recoveryOpts) {
				o.req = func(r *wire.RecoveryRequest) { r.CreatedAt = lost.ValidBefore + 600 }
			})
			rf.publish(nil)
		}, "(recovery_certificate_expired)"},
		{"recovery_expired_revoked_accepted", func(rf *revokeFixture) {
			rf.issue()
			lost := rf.lostCert(rf.serial + 1000)
			rf.recover(nil, []wire.RecoveredCertificate{{Cert: lost.Marshal(), Revoke: true}}, func(o *recoveryOpts) {
				o.req = func(r *wire.RecoveryRequest) { r.CreatedAt = lost.ValidBefore + 600 }
			})
			rf.publish(nil)
		}, ""},
		{"recovery_prepared_live_applied_late_accepted", func(rf *revokeFixture) {
			rf.issue()
			// A host certificate valid until two hours ago; the request was
			// prepared while it was live and is resolved now, after it
			// expired.
			lost := rf.lostHostCert(rf.serial+1000, time.UnixMicro(int64(rf.micros)).Add(-3*time.Hour)) //nolint:gosec // G115: a test time
			rf.recover(nil, []wire.RecoveredCertificate{{Cert: lost.Marshal(), Revoke: false}}, func(o *recoveryOpts) {
				o.req = func(r *wire.RecoveryRequest) { r.CreatedAt = lost.ValidBefore - 1000 }
			})
			rf.publish(nil)
		}, ""},
		// Round 2 (PR #69 review): a carried user certificate is revoked
		// whatever any clock says; kept, it is refused even when it
		// expired before the resolution time.
		{"recovery_user_kept_applied_late", func(rf *revokeFixture) {
			rf.issue()
			lost := rf.newCert(rf.serial+1000, time.UnixMicro(int64(rf.micros)).Add(-3*time.Hour)) //nolint:gosec // G115: a test time
			rf.recover(nil, []wire.RecoveredCertificate{{Cert: lost.Marshal(), Revoke: false}}, func(o *recoveryOpts) {
				o.req = func(r *wire.RecoveryRequest) { r.CreatedAt = lost.ValidBefore - 1000 }
			})
			rf.publish(nil)
		}, "(recovery_user_certificate_kept)"},
		{"recovery_unpublished_at_end", func(rf *revokeFixture) { base(rf, nil) }, "not followed by the krl_publish entry"},
		{"recovery_publish_not_above_import", func(rf *revokeFixture) {
			c := rf.issue()
			ahead := rf.secs() + 1000
			im := rf.importKRL([]krl.Entry{{Kind: krl.EntrySerial, CAKey: c.SignatureKey.Marshal(), Serial: c.Serial, ValidBefore: c.ValidBefore}}, ahead, nil, auditInstallationID)
			rf.recover([]wire.RecoveryImport{im}, nil, nil)
			rf.publish(nil)
		}, "is not above the imported version"},
		{"recovery_resolved_after_leaf", func(rf *revokeFixture) {
			base(rf, func(o *recoveryOpts) { o.resolvedAt = rf.secs() + 10 })
			rf.publish(nil)
		}, "is after the leaf time"},

		// Successive recoveries (PR #66 review): a certificate that only a
		// recovery carried never joins the log's issuance, so a later
		// recovery's entry for it has ValidBefore 0, as on the signer.
		{"recovery_after_recovery_vb_zero_accepted", func(rf *revokeFixture) {
			_, _, lost := base(rf, nil)
			rf.publish(nil)
			im := rf.importKRL([]krl.Entry{{Kind: krl.EntrySerial, CAKey: lost.SignatureKey.Marshal(), Serial: lost.Serial}}, rf.krlVersion, nil, auditInstallationID)
			rf.recover([]wire.RecoveryImport{im}, nil, nil)
			if e := rf.entries[len(rf.entries)-1]; e.Serial != lost.Serial || e.ValidBefore != 0 {
				rf.t.Fatalf("the second recovery's entry %+v, want serial %d with ValidBefore 0", e, lost.Serial)
			}
			rf.publish(nil)
		}, ""},
		{"recovery_after_recovery_vb_from_leaf_refused", func(rf *revokeFixture) {
			_, _, lost := base(rf, nil)
			rf.publish(nil)
			im := rf.importKRL([]krl.Entry{{Kind: krl.EntrySerial, CAKey: lost.SignatureKey.Marshal(), Serial: lost.Serial}}, rf.krlVersion, nil, auditInstallationID)
			rf.recover([]wire.RecoveryImport{im}, nil, func(o *recoveryOpts) {
				o.entries = func(es []tlog.RevokedEntry) []tlog.RevokedEntry {
					es[0].ValidBeforeSeconds = lost.ValidBefore // from the first recovery's carried certificate
					return es
				}
			})
			rf.publish(nil)
		}, "its entries are not those"},
		{"recovery_carried_not_in_subject_revoke", func(rf *revokeFixture) {
			c, _, _ := base(rf, nil)
			rf.publish(nil)
			rf.revoke(subjectAlice(), []tlog.RevokedEntry{serialEntry(c)}, nil)
			rf.publish(nil)
		}, ""},
		{"recovery_carried_in_subject_revoke_refused", func(rf *revokeFixture) {
			c, _, lost := base(rf, nil)
			rf.publish(nil)
			rf.revoke(subjectAlice(), []tlog.RevokedEntry{serialEntry(c), serialEntry(lost)}, nil)
			rf.publish(nil)
		}, "lists 2 entries, but the log shows 1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rf := newRevokeFixture(t)
			c.build(rf)
			rep, err := rf.verifyAll()
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("Verify: %v", err)
			case c.want == "" && rep.Recoveries == 0:
				t.Fatal("Verify counted no recovery")
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("Verify = %v, want a refusal containing %q", err, c.want)
			}
		})
	}
}

// TestVerifyRecoveryExportLines: the as-exported lines of a recovery
// verify, and its line carries counts only and none of the keys Verify
// binds to other kinds.
func TestVerifyRecoveryExportLines(t *testing.T) {
	rf := newRevokeFixture(t)
	c := rf.issue()
	im := rf.importKRL([]krl.Entry{{Kind: krl.EntrySerial, CAKey: c.SignatureKey.Marshal(), Serial: c.Serial, ValidBefore: c.ValidBefore}}, 7, nil, auditInstallationID)
	rf.recover([]wire.RecoveryImport{im}, []wire.RecoveredCertificate{{Cert: rf.lostCert(rf.serial + 1000).Marshal(), Revoke: true}}, nil)
	rf.publish(nil)
	lines := rf.lines()
	rep, err := rf.verify(join(lines), nil)
	if err != nil || rep.Recoveries != 1 {
		t.Fatalf("Verify of the as-exported lines: %+v, %v", rep, err)
	}
	line := lines[len(lines)-3]
	for _, want := range []string{`"kind":"revocation_recovery"`, `"restored_size":2`, `"imports":1`, `"import_krl_versions":[7]`,
		`"certificates":1`, `"certificates_revoked":1`, `"entries":2`, `"admins":["SHA256:`} {
		if !strings.Contains(line, want) {
			t.Errorf("revocation_recovery line lacks %s:\n%s", want, line)
		}
	}
	for _, key := range []string{`"bundle_version":`, `"version":`, `"directory":`, `"sigs":`} {
		if strings.Contains(line, key) {
			t.Errorf("revocation_recovery line carries %s:\n%s", key, line)
		}
	}
	if strings.Count(line, `"kind":`) != 1 {
		t.Errorf("revocation_recovery line has %d kind keys, want 1", strings.Count(line, `"kind":`))
	}
	if strings.Contains(line, base64.StdEncoding.EncodeToString(im.KRL)) {
		t.Error("the revocation_recovery line renders the KRL bytes")
	}
}

// TestVerifyRecoveryImportVersions (PR #70 review, D-R1): the
// "import_krl_versions" field the restore runbook's release check reads
// with grep is the leaf's own: once on a revocation_recovery line, with
// the versions of its imports in order, and on no line of another kind.
func TestVerifyRecoveryImportVersions(t *testing.T) {
	rf := newRevokeFixture(t)
	c := rf.issue()
	im7 := rf.importKRL([]krl.Entry{{Kind: krl.EntrySerial, CAKey: c.SignatureKey.Marshal(), Serial: c.Serial, ValidBefore: c.ValidBefore}}, 7, nil, auditInstallationID)
	im19 := rf.importKRL(nil, 19, nil, auditInstallationID)
	rf.recover([]wire.RecoveryImport{im7, im19}, nil, nil)
	rf.publish(nil)
	all := rf.lines()
	rec, pub, issue := len(all)-3, len(all)-2, len(all)-4
	if !strings.Contains(all[rec], `"import_krl_versions":[7,19]`) {
		t.Fatalf("the revocation_recovery line lacks the import versions:\n%s", all[rec])
	}
	edit := func(i int, f func(m map[string]any)) []string {
		t.Helper()
		return editDecodedLine(t, all, i, f)
	}
	const refused = "its decoded import_krl_versions field is not the one of its"
	const plain = `"import_krl_versions":[7,19]`
	if strings.Count(all[rec], plain) != 1 {
		t.Fatalf("the revocation_recovery line lacks %s once:\n%s", plain, all[rec])
	}
	hidden := slices.Clone(all)
	hidden[rec] = strings.Replace(hidden[rec], plain, `"import_krl_versions" :[7,20],"x\"import_krl_versions":[7,19]`, 1)
	for _, tc := range []struct {
		name  string
		lines []string
		want  string // "" = must verify
	}{
		{"as_exported_ok", all, ""},
		{"edited_refused", edit(rec, func(m map[string]any) { m["import_krl_versions"] = []int{7, 20} }), refused},
		{"one_left_out_refused", edit(rec, func(m map[string]any) { m["import_krl_versions"] = []int{7} }), refused},
		{"one_added_refused", edit(rec, func(m map[string]any) { m["import_krl_versions"] = []int{7, 19, 20} }), refused},
		{"reordered_refused", edit(rec, func(m map[string]any) { m["import_krl_versions"] = []int{19, 7} }), refused},
		{"missing_refused", edit(rec, func(m map[string]any) { delete(m, "import_krl_versions") }), refused},
		{"twice_refused", edit(rec, func(m map[string]any) { m["x"] = map[string]any{"import_krl_versions": []int{7, 19}} }), refused},
		{"on_krl_publish_refused", edit(pub, func(m map[string]any) { m["import_krl_versions"] = []int{7, 19} }), refused},
		{"on_issue_refused", edit(issue, func(m map[string]any) { m["import_krl_versions"] = []int{} }), refused},
		// The parsed value branch (03-14c): a spaced top-level key with
		// other versions, the line's bytes keeping one plain key with the
		// leaf's own. After owner decision Q1 only a top-level key holding
		// an escaped quote carries those bytes; the charset check refuses
		// it too, last.
		{"parsed_value_refused", hidden, refused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := rf.verify(join(tc.lines), nil)
			if tc.want == "" {
				if err != nil || rep.Recoveries != 1 {
					t.Fatalf("Verify: %+v, %v", rep, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Verify = %+v, %v; want an error with %q", rep, err, tc.want)
			}
		})
	}
}

// TestRecoveryLeafFitsExportLine: a revocation_recovery leaf with a body
// of exactly tlog.MaxRecoveryBody, written with Export's line encoder, is
// read back by Verify's line reader (maxLine) without "token too long".
func TestRecoveryLeafFitsExportLine(t *testing.T) {
	b := &tlog.RecoveryBody{PolicyVersion: 1, ResolvedAtSeconds: 1, Request: make([]byte, wire.MaxRecoveryRequest)}
	// 8+8+3+3+3 bytes of fixed fields; key entries take 23 bytes plus
	// their key.
	rest := tlog.MaxRecoveryBody - 25 - wire.MaxRecoveryRequest
	for rest > 0 {
		k := min(rest-23, wire.MaxSubjectKeyLen)
		b.Entries = append(b.Entries, tlog.RevokedEntry{Kind: tlog.RevokedKey, Key: bytes.Repeat([]byte{'k'}, k)})
		rest -= 23 + k
	}
	body, err := b.Encode()
	if err != nil || len(body) != tlog.MaxRecoveryBody {
		t.Fatalf("a body of %d bytes (%v), want exactly %d", len(body), err, tlog.MaxRecoveryBody)
	}
	leaf, err := tlog.MarshalLeaf(tlog.Leaf{Kind: tlog.KindRevocationRecovery, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := Export(context.Background(), &buf, &memLog{leaves: [][]byte{leaf}, note: []byte("note")}); err != nil {
		t.Fatal(err)
	}
	if first := bytes.IndexByte(buf.Bytes(), '\n'); first < 14<<20 {
		t.Fatalf("the export line is %d bytes, want the largest body's (above 14 MiB)", first)
	}
	_, err = Verify(&buf, Options{Pins: []string{"SHA256:" + strings.Repeat("A", 43)}, Threshold: 1})
	if err == nil || strings.Contains(err.Error(), "too long") || !strings.Contains(err.Error(), "entry 0 (revocation_recovery)") {
		t.Fatalf("Verify = %v; want the line read and the entry checked (and refused: its request is zeros)", err)
	}
}

// TestVerifyCertificatesFrom: with Options.CertificatesFrom, the report
// lists exactly the certificates at or after that index, from the leaf
// bytes: those of issue and login_issue entries, and every certificate a
// revocation_recovery entry carries, each with its entry's index and kind.
func TestVerifyCertificatesFrom(t *testing.T) {
	t.Run("recovery_carried_listed", func(t *testing.T) {
		rf := newRevokeFixture(t)
		rf.issue()
		from := uint64(len(rf.leaves))
		c2 := rf.issue()
		lost := rf.lostCert(rf.serial + 1000)
		rf.recover(nil, []wire.RecoveredCertificate{{Cert: lost.Marshal(), Revoke: true}}, nil)
		rf.publish(nil)
		rep, err := Verify(strings.NewReader(join(rf.lines())), Options{Pins: rf.pins(), Threshold: 1, CertificatesFrom: &from})
		if err != nil {
			t.Fatal(err)
		}
		want := []LoggedCertificate{{Index: from, Kind: tlog.KindIssue, Cert: c2.Marshal()}, {Index: from + 1, Kind: tlog.KindRevocationRecovery, Cert: lost.Marshal()}}
		if !slices.EqualFunc(rep.Certificates, want, func(a, b LoggedCertificate) bool {
			return a.Index == b.Index && a.Kind == b.Kind && bytes.Equal(a.Cert, b.Cert)
		}) {
			t.Fatalf("Certificates = %+v, want %+v", rep.Certificates, want)
		}
		if rep, err := rf.verifyAll(); err != nil || rep.Certificates != nil {
			t.Fatalf("without CertificatesFrom: %+v, %v; want no list", rep.Certificates, err)
		}
	})
	t.Run("login_issue_listed", func(t *testing.T) {
		lf := newLoginFixture(t, true)
		lf.addDirectory(lf.directory(nil), nil)
		lf.addLogin(nil, nil)
		body, err := tlog.DecodeLoginIssueBody(mustLeafBody(t, lf.leaves[len(lf.leaves)-1]))
		if err != nil {
			t.Fatal(err)
		}
		zero := uint64(0)
		rep, err := Verify(strings.NewReader(join(lf.lines())), Options{Pins: lf.pins(), Threshold: 1, CertificatesFrom: &zero})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Certificates) != 1 || rep.Certificates[0].Kind != tlog.KindLoginIssue || !bytes.Equal(rep.Certificates[0].Cert, body.Cert) {
			t.Fatalf("Certificates = %+v, want the login certificate", rep.Certificates)
		}
	})
}

// TestVerifyLastKRL: Report.LastKRL is the last published KRL, re-derived
// from the log: its SHA-256 is the manifest's, with the logged manifest
// and signature.
func TestVerifyLastKRL(t *testing.T) {
	rf := newRevokeFixture(t)
	c := rf.issue()
	rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}, []tlog.RevokedEntry{serialEntry(c)}, nil)
	rf.publish(nil)
	rep, err := rf.verifyAll()
	if err != nil {
		t.Fatal(err)
	}
	if rep.LastKRL == nil {
		t.Fatal("no LastKRL")
	}
	m, err := krl.VerifyManifest(rep.LastKRL.Manifest, rep.LastKRL.Sig, rep.LastKRL.KRL, rep.Bundle, auditInstallationID, 0)
	if err != nil || m.KRLVersion != rep.KRLVersion || m.KRLSHA256 != krl.SHA256Hex(rep.LastKRL.KRL) {
		t.Fatalf("LastKRL: %+v, %v", m, err)
	}
	p, err := krl.Parse(rep.LastKRL.KRL)
	if err != nil || !p.RevokesSerial(c.SignatureKey.Marshal(), c.Serial) {
		t.Fatalf("LastKRL does not list the revoked serial: %v", err)
	}
}

// hostFixture is a log for host certificates (03-09): the genesis bundle
// with an installation ID and a policy with pop.hosts and a host cap,
// and directory version 1 with web1 (active, keys key and key2,
// principals web1) and web2 (disabled, key off).
type hostFixture struct {
	*loginFixture
	key, key2, off ssh.Signer
	hosts          []directory.Host
	machines       []directory.Machine // nil: the directory has no machines
}

func newHostFixture(t testing.TB, capSeconds uint64) *hostFixture {
	t.Helper()
	f := newBareFixtureAt(t, "ed25519", time.Now().Truncate(time.Second))
	pol := f.loginPolicy(false)
	pol.PoP = &trust.PoPPolicy{Hosts: true}
	pol.CAProfiles[1].MaxTTLSeconds = capSeconds
	g := f.genesis()
	g.InstallationID = auditInstallationID
	lf := &loginFixture{fixture: f, pol: pol}
	lf.docs = f.signDocs(g, pol, f.root)
	f.addBundle(lf.docs)
	var err error
	if lf.alice, err = webauthntest.New(webauthn.AlgEdDSA); err != nil {
		t.Fatal(err)
	}
	if lf.bob, err = webauthntest.New(webauthn.AlgES256); err != nil {
		t.Fatal(err)
	}
	hf := &hostFixture{loginFixture: lf, key: newSigner(t, "ed25519"), key2: newSigner(t, "p256"), off: newSigner(t, "ed25519")}
	hf.hosts = []directory.Host{
		{Name: "web1", HostGroup: "lab", Keys: []string{trust.FormatKey(hf.key.PublicKey()), trust.FormatKey(hf.key2.PublicKey())}, Principals: []string{"web1"}, Status: directory.StatusActive},
		{Name: "web2", HostGroup: "lab", Keys: []string{trust.FormatKey(hf.off.PublicKey())}, Principals: []string{"web2"}, Status: directory.StatusDisabled},
	}
	hf.publish()
	return hf
}

// publish logs the next directory version with hf.hosts and hf.machines.
func (hf *hostFixture) publish() {
	hf.t.Helper()
	hosts := slices.Clone(hf.hosts)
	for i := range hosts {
		hosts[i].Keys = slices.Sorted(slices.Values(hosts[i].Keys))
	}
	hf.addDirectory(hf.directory(func(d *directory.Directory) {
		d.InstallationID = auditInstallationID
		d.HostGroups = []directory.HostGroup{{Name: "lab", Accounts: []directory.AccountMap{{Account: "root", Roles: []string{"ops"}}}}}
		d.Hosts = hosts
		d.Machines = slices.Clone(hf.machines)
	}), nil)
}

// rf is hf as a revokeFixture, for revoke, publish and recover entries.
func (hf *hostFixture) rf() *revokeFixture { return &revokeFixture{fixture: hf.fixture} }

// advance moves the log's clock (leaf times and serials) on by d.
func (hf *hostFixture) advance(d time.Duration) {
	hf.micros += uint64(d.Microseconds()) //nolint:gosec // G115: test durations
	hf.serial = max(hf.serial, hf.micros)
}

// hostIssue is one host issuance as the fixture builds it, in the order
// of the signer's steps; pre changes the request before the proof of
// possession is signed, tamper after, post the certificate and body.
type hostIssue struct {
	req        *wire.HostIssueRequest
	popKey     ssh.Signer
	evidence   []wire.Evidence
	ca         ssh.Signer
	principals []string
	lifetime   uint64
	capSeconds uint64
	keyID      cert.KeyID
	serial     uint64
	issued     time.Time
	dirVersion uint64
	polVersion uint64
	cert       *ssh.Certificate
}

// hostCap is min(2592000, the policy in force's host cap).
func (hf *hostFixture) hostCap() uint64 { return min(2592000, hf.pol.CAProfiles[1].MaxTTLSeconds) }

// addHost logs a host_issue entry: by default key's request for web1,
// valid_for 0, created at the entry time, signed by key, and the
// certificate cert.Build gives the host CA for it with the entry's
// principals for the cap in force, with the next serial.
func (hf *hostFixture) addHost(key ssh.Signer, pre, tamper, post func(*hostIssue)) *hostIssue {
	hf.t.Helper()
	h := &hostIssue{
		req:    &wire.HostIssueRequest{InstallationID: auditInstallationID, HostName: "web1", HostKey: key.PublicKey().Marshal(), CreatedAt: hf.leafSecs()},
		popKey: key, ca: hf.hostCA, principals: []string{"web1"}, lifetime: hf.hostCap(), capSeconds: hf.hostCap(),
		serial: hf.serial + 1, dirVersion: hf.dirVersion, polVersion: hf.pol.Version,
	}
	if _, err := rand.Read(h.req.RequestID[:]); err != nil {
		hf.t.Fatal(err)
	}
	if pre != nil {
		pre(h)
	}
	for _, x := range hf.hosts {
		if x.Name == h.req.HostName {
			h.principals = slices.Clone(x.Principals)
		}
	}
	sig, err := sshsig.Sign(rand.Reader, h.popKey, wire.HostPoPNamespace, h.req.SigningBytes())
	if err != nil {
		hf.t.Fatal(err)
	}
	h.evidence = []wire.Evidence{{Type: wire.EvidenceHostPoP, Blob: sig}}
	if tamper != nil {
		tamper(h)
	}
	h.keyID = cert.KeyID{V3: true, CA: "host", Subject: h.req.HostName, Request: hex.EncodeToString(h.req.RequestID[:]), Policy: h.polVersion, Directory: h.dirVersion}
	if post != nil {
		post(h)
	}
	h.keyID.Serial = h.serial
	issued := h.issued
	if issued.IsZero() {
		issued = issuedAt(h.serial)
	}
	pub, err := ssh.ParsePublicKey(h.req.HostKey)
	if err != nil {
		hf.t.Fatal(err)
	}
	c, err := cert.Build(cert.Request{Profile: cert.Profile{CertType: ssh.HostCert, MaxTTL: 2592000 * time.Second}, Subject: pub, Principals: h.principals,
		Now: issued, ValidFor: time.Duration(h.lifetime) * time.Second, KeyID: h.keyID, Serial: h.serial}, h.ca, rand.Reader) //nolint:gosec // G115: test lifetimes
	if err != nil {
		hf.t.Fatal(err)
	}
	h.cert = c
	body, err := (&tlog.HostIssueBody{Serial: h.serial, PolicyVersion: h.polVersion, DirectoryVersion: h.dirVersion, CapSeconds: h.capSeconds,
		Request: h.req.SigningBytes(), Evidence: h.evidence, Cert: c.Marshal(), KeyID: c.KeyId}).Encode()
	if err != nil {
		hf.t.Fatal(err)
	}
	hf.add(tlog.KindHostIssue, body)
	hf.serial = max(hf.serial, h.serial)
	return h
}

func (hf *hostFixture) verifyHosts() (*Report, error) { return hf.verify(join(hf.lines()), nil) }

func (hf *hostFixture) wantFail(t *testing.T, want string) {
	t.Helper()
	if _, err := hf.verifyHosts(); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("verify = %v, want an error containing %q", err, want)
	}
}

func (hf *hostFixture) wantPass(t *testing.T) *Report {
	t.Helper()
	rep, err := hf.verifyHosts()
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return rep
}

// hostCAChange logs generation 2 of the host CA, a fresh key, as a
// ca_generation entry, installs a version 2 successor whose host CA entry
// of generation 1 is retired and whose generation 2 entry, of that key, is
// active, and makes that key hf.hostCA (03-13). An active entry above
// generation 1 needs a logged generation, with or without a ca_init entry.
func (hf *hostFixture) hostCAChange() {
	hf.t.Helper()
	k := newSigner(hf.t, "ed25519")
	hf.add(tlog.KindCAGeneration, caGenBody(hf.t, "host", 2, k.PublicKey()))
	next := hf.successor(hf.docs, func(b *trust.Bundle) {
		b.CAs = slices.Clone(b.CAs)
		at := slices.IndexFunc(b.CAs, func(c trust.CAEntry) bool { return c.Role == trust.RoleHost && c.Generation == 1 })
		b.CAs[at].State = "retired"
		e := trust.CAEntry{Role: trust.RoleHost, Key: trust.FormatKey(k.PublicKey()), Alg: k.PublicKey().Type(), Custody: "agent", State: "active", Generation: 2}
		b.CAs = slices.Insert(b.CAs, at+1, e)
	})
	hf.addBundle(hf.signDocs(next, hf.pol, hf.root))
	hf.hostCA = k
}

// hostSwitch logs generation 2 of the host CA, a fresh key, as a
// ca_generation entry and installs a version 2 successor that adds it as
// next, then a version 3 successor, issued at the next entry's whole
// seconds, that makes it active and generation 1 draining until the floor
// of that switch; it makes the new key hf.hostCA and returns the draining
// end in Unix seconds (03-13).
func (hf *hostFixture) hostSwitch() uint64 {
	hf.t.Helper()
	k := newSigner(hf.t, "ed25519")
	hf.add(tlog.KindCAGeneration, caGenBody(hf.t, "host", 2, k.PublicKey()))
	v2 := hf.signDocs(hf.successor(hf.docs, func(b *trust.Bundle) {
		b.CAs = slices.Clone(b.CAs)
		at := slices.IndexFunc(b.CAs, func(c trust.CAEntry) bool { return c.Role == trust.RoleHost && c.Generation == 1 })
		e := trust.CAEntry{Role: trust.RoleHost, Key: trust.FormatKey(k.PublicKey()), Alg: k.PublicKey().Type(), Custody: "agent", State: "next", Generation: 2}
		b.CAs = slices.Insert(b.CAs, at+1, e)
	}), hf.pol, hf.root)
	hf.addBundle(v2)
	prev, err := trust.ParseBundle(v2.bundle)
	if err != nil {
		hf.t.Fatal(err)
	}
	next := *prev
	next.Version, next.Prev = 3, trust.SHA256Hex(v2.bundle)
	next.IssuedAt = time.Unix(int64(hf.leafSecs()), 0).UTC().Format(trust.TimeFormat) //nolint:gosec // G115: a test time
	tu, err := trust.DrainFloor(next.IssuedAt, hf.hostCap(), hf.hostCap())
	if err != nil {
		hf.t.Fatal(err)
	}
	next.CAs = slices.Clone(prev.CAs)
	for i := range next.CAs {
		switch ca := &next.CAs[i]; {
		case ca.Role == trust.RoleHost && ca.State == "active":
			ca.State, ca.TrustedUntil = "draining", time.Unix(int64(tu), 0).UTC().Format(trust.TimeFormat) //nolint:gosec // G115: a test time
		case ca.Role == trust.RoleHost && ca.State == "next":
			ca.State = "active"
		}
	}
	hf.addBundle(hf.signDocs(&next, hf.pol, hf.root))
	hf.hostCA = k
	return tu
}

// carryOld logs a revocation_recovery that carries a certificate of hf's
// first key signed by old, with the next serial, and the krl_publish
// after it under bundle version bundle (03-13).
func (hf *hostFixture) carryOld(old ssh.Signer, bundle uint64) {
	hf.t.Helper()
	rf := hf.rf()
	hf.serial++
	cur := hf.hostCA
	hf.hostCA = old
	lost := rf.lostHostCertFor(hf, hf.serial)
	hf.hostCA = cur
	rf.recover(nil, []wire.RecoveredCertificate{{Cert: lost.Marshal()}}, nil)
	rf.publish(func(o *publishOpts) { o.bundle = bundle })
}

// TestVerifyHostIssue: audit verify re-proves every host_issue entry from
// the log alone, with the signer's rules (03-09).
func TestVerifyHostIssue(t *testing.T) {
	t.Run("valid_passes", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, nil, nil)
		hf.addHost(hf.key2, nil, nil, nil)
		if rep := hf.wantPass(t); rep.Counts[tlog.KindHostIssue] != 2 {
			t.Fatalf("counts %v", rep.Counts)
		}
	})
	t.Run("principals_differ_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, nil, func(h *hostIssue) { h.principals = []string{"web1", "evil"} })
		hf.wantFail(t, "principals")
	})
	t.Run("key_not_listed_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		other := newSigner(t, "ed25519")
		hf.addHost(other, nil, nil, nil)
		hf.wantFail(t, "does not list key")
	})
	t.Run("pop_by_other_key_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, func(h *hostIssue) { h.popKey = hf.key2 }, nil, nil)
		hf.wantFail(t, "proof of possession")
	})
	t.Run("lifetime_not_cap_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, nil, func(h *hostIssue) { h.lifetime = 89 })
		hf.wantFail(t, "lives 89 s")
	})
	t.Run("wrong_ca_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, nil, func(h *hostIssue) { h.ca = hf.ca })
		hf.wantFail(t, "signed by")
	})
	t.Run("unknown_host_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, func(h *hostIssue) { h.req.HostName = "web9" }, nil, nil)
		hf.wantFail(t, "has no host")
	})
	t.Run("host_disabled_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.off, func(h *hostIssue) { h.req.HostName = "web2" }, nil, nil)
		hf.wantFail(t, "not active")
	})
	// 03-10d: under a policy that never set pop.hosts (a successor may not
	// clear it, so installPolicy cannot), the failure comes from audit's own
	// host-issue rule, not from the trust rule that refuses clearing it.
	t.Run("pop_hosts_off_fails", func(t *testing.T) {
		hf := newProbeFixtureNoPoP(t).hostFixture
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantFail(t, "does not set pop.hosts, so no host certificate could be issued")
	})
	t.Run("installation_mismatch_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, func(h *hostIssue) { h.req.InstallationID = "fedcba9876543210fedcba9876543210" }, nil, nil)
		hf.wantFail(t, "installation")
	})
	t.Run("field_changed_after_signing_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, func(h *hostIssue) { h.req.CreatedAt-- }, nil)
		hf.wantFail(t, "proof of possession does not verify")
	})
	t.Run("revoked_key_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		rf := hf.rf()
		rf.revoke(&wire.RevokeRequest{Target: wire.TargetKey, Key: hf.key.PublicKey().Marshal()},
			[]tlog.RevokedEntry{{Kind: tlog.RevokedKey, Key: hf.key.PublicKey().Marshal()}}, nil)
		rf.publish(nil)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantFail(t, "explicitly revoked")
	})
	t.Run("recent_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, nil, nil)
		hf.advance(10 * time.Second)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantFail(t, "host_cert_recent")
	})
	t.Run("host_ca_change_issues_at_once_passes", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, nil, nil)
		hf.advance(10 * time.Second)
		hf.hostCAChange()
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantPass(t)
	})
	t.Run("host_ca_change_second_inside_new_window_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, nil, nil)
		hf.advance(10 * time.Second)
		hf.hostCAChange()
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantPass(t)
		hf.advance(10 * time.Second)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantFail(t, "host_cert_recent")
	})
	t.Run("carried_retired_key_cert_lifts_window_once", func(t *testing.T) {
		// After a host CA change and its one extra certificate, a recovery
		// carries a certificate of the same host key signed by the retired
		// host CA key, with a serial above the latest; it becomes the
		// latest, but a host agent refuses a certificate of a retired key,
		// so the next request gets one of the new key at once, and the one
		// after it waits out that certificate's window (03-13).
		hf := newHostFixture(t, 90)
		old := hf.hostCA
		hf.addHost(hf.key, nil, nil, nil)
		hf.advance(10 * time.Second)
		hf.hostCAChange()
		hf.addHost(hf.key, nil, nil, nil)
		hf.advance(5 * time.Second)
		hf.carryOld(old, 2)
		hf.wantPass(t)
		hf.advance(5 * time.Second)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantPass(t)
		hf.advance(5 * time.Second)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantFail(t, "host_cert_recent")
	})
	t.Run("carried_draining_key_cert_keeps_window_fails", func(t *testing.T) {
		// After a switch of the host CA, a recovery carries a certificate
		// of the host key signed by the draining key, which a host agent
		// still accepts: it keeps its window against the new key (03-13).
		hf := newHostFixture(t, 90)
		old := hf.hostCA
		hf.addHost(hf.key, nil, nil, nil)
		hf.advance(10 * time.Second)
		hf.hostSwitch()
		hf.advance(5 * time.Second)
		hf.carryOld(old, 3)
		hf.wantPass(t)
		hf.advance(5 * time.Second)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantFail(t, "host_cert_recent")
	})
	t.Run("carried_draining_key_cert_past_end_lifts_window_passes", func(t *testing.T) {
		// The same carried certificate of the draining key, carried 10 s
		// before the draining end: a request 5 s after that end, inside the
		// carried certificate's window, gets a certificate of the new key,
		// because at that second a host agent no longer trusts the draining
		// key (03-13).
		hf := newHostFixture(t, 90)
		old := hf.hostCA
		tu := hf.hostSwitch()
		hf.advance(time.Duration((tu-10)*1e6-hf.micros) * time.Microsecond) //nolint:gosec // G115: a test time
		hf.carryOld(old, 3)
		hf.wantPass(t)
		hf.advance(15 * time.Second)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantPass(t)
	})
	t.Run("carried_then_issued_then_switch_lifts_once", func(t *testing.T) {
		// A recovery carries a certificate of the host key signed by the
		// active host CA key; 40 s later, past its window, a host_issue
		// issues one, which replaces it as the latest; after a switch of
		// the host CA the next request gets a certificate of the new key
		// at once, though the old key still drains, and the one after it
		// waits out that certificate's window (03-13).
		hf := newHostFixture(t, 90)
		hf.carryOld(hf.hostCA, 1)
		hf.advance(40 * time.Second)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantPass(t)
		hf.advance(5 * time.Second)
		hf.hostSwitch()
		hf.advance(5 * time.Second)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantPass(t)
		hf.advance(5 * time.Second)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantFail(t, "host_cert_recent")
	})
	t.Run("nonzero_valid_for_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, func(h *hostIssue) { h.req.ValidForSeconds = 90 }, nil, nil)
		hf.wantFail(t, "valid_for")
	})
	t.Run("recent_after_principals_change_passes", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, nil, nil)
		hf.hosts[0].Principals = []string{"web1", "www"}
		hf.publish()
		hf.advance(time.Second)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantPass(t)
	})
	t.Run("second_exception_same_version_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, nil, nil)
		hf.hosts[0].Principals = []string{"web1", "www"}
		hf.publish()
		hf.advance(time.Second)
		hf.addHost(hf.key, nil, nil, nil)
		hf.advance(time.Second)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantFail(t, "host_cert_recent")
	})
	t.Run("rename_entry_recent_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, nil, nil)
		hf.hosts[0].Name = "web1b"
		hf.publish()
		hf.advance(time.Second)
		hf.addHost(hf.key, func(h *hostIssue) { h.req.HostName = "web1b" }, nil, nil)
		hf.wantFail(t, "host_cert_recent")
	})
	t.Run("cert_revoked_hold_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		h := hf.addHost(hf.key, nil, nil, nil)
		rf := hf.rf()
		rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleHost, Serial: h.serial}, []tlog.RevokedEntry{serialEntry(h.cert)}, nil)
		rf.publish(nil)
		hf.advance(time.Hour)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantFail(t, "cert_revoked")
	})
	t.Run("issued_after_new_directory_passes", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		h := hf.addHost(hf.key, nil, nil, nil)
		rf := hf.rf()
		rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleHost, Serial: h.serial}, []tlog.RevokedEntry{serialEntry(h.cert)}, nil)
		rf.publish(nil)
		hf.publish()
		hf.advance(time.Second)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantPass(t)
	})
	t.Run("restored_lost_revoked_cert_hold_fails", func(t *testing.T) {
		for _, variant := range []string{"revoke_flag", "krl_entry"} {
			t.Run(variant, func(t *testing.T) {
				hf := newHostFixture(t, 90)
				hf.addHost(hf.key, nil, nil, nil)
				hf.advance(30 * time.Second)
				// A certificate the restore lost: issued, not in this log.
				rf := hf.rf()
				lostSerial := hf.serial + 1
				hf.serial = lostSerial
				lost := rf.lostHostCertFor(hf, lostSerial)
				var imports []wire.RecoveryImport
				revoke := variant == "revoke_flag"
				if !revoke {
					imports = []wire.RecoveryImport{rf.importKRL([]krl.Entry{{Kind: krl.EntrySerial, CAKey: lost.SignatureKey.Marshal(), Serial: lost.Serial, ValidBefore: lost.ValidBefore}},
						1, hf.ops, auditInstallationID)}
				}
				rf.recover(imports, []wire.RecoveredCertificate{{Cert: lost.Marshal(), Revoke: revoke}}, nil)
				rf.publish(nil)
				hf.advance(31 * time.Second)
				hf.addHost(hf.key, nil, nil, nil)
				hf.wantFail(t, "cert_revoked")
			})
		}
	})
	t.Run("raised_cap_window_passes", func(t *testing.T) {
		hf := newHostFixture(t, 86400)
		hf.addHost(hf.key, nil, nil, nil)
		hf.installPolicy(func(p *trust.Policy) { p.CAProfiles[1].MaxTTLSeconds = 2592000 })
		hf.advance(16 * time.Hour)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantPass(t)
	})
	t.Run("stale_agent_cap_not_stranded", func(t *testing.T) {
		hf := newHostFixture(t, 86400)
		hf.addHost(hf.key, nil, nil, nil)
		hf.installPolicy(func(p *trust.Policy) { p.CAProfiles[1].MaxTTLSeconds = 2592000 })
		hf.advance(16 * time.Hour)
		hf.addHost(hf.key, nil, nil, nil)
		hf.installPolicy(func(p *trust.Policy) { p.CAProfiles[1].MaxTTLSeconds = 86400 })
		hf.advance(20 * 24 * time.Hour)
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantPass(t)
	})
	t.Run("cap_seconds_not_policy_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, nil, func(h *hostIssue) { h.capSeconds = 89 })
		hf.wantFail(t, "CapSeconds")
	})
	t.Run("replayed_request_id_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		h := hf.addHost(hf.key, nil, nil, nil)
		hf.addHost(hf.key2, func(x *hostIssue) { x.req.RequestID = h.req.RequestID }, nil, nil)
		hf.wantFail(t, "replayed")
		hf = newHostFixture(t, 90)
		h = hf.addHost(hf.key, nil, nil, nil)
		hf.addIssueWithRequest(hex.EncodeToString(h.req.RequestID[:]))
		hf.wantFail(t, "replayed")
		hf = newHostFixture(t, 90)
		id := strings.Repeat("5a", 16)
		hf.addIssueWithRequest(id)
		hf.addHost(hf.key, func(x *hostIssue) {
			b, _ := hex.DecodeString(id)
			copy(x.req.RequestID[:], b)
		}, nil, nil)
		hf.wantFail(t, "replayed")
	})
	t.Run("serial_not_increasing_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		h := hf.addHost(hf.key, nil, nil, nil)
		hf.addHost(hf.key2, nil, nil, func(x *hostIssue) { x.serial = h.serial })
		hf.wantFail(t, "serials not strictly increasing")
	})
	t.Run("kr1_or_kr2_key_id_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, nil, func(h *hostIssue) { h.keyID.V3 = false; h.keyID.Directory = 0 })
		hf.wantFail(t, "kr3")
	})
	t.Run("kr3_in_issue_entry_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.serial++
		c, err := cert.Build(cert.Request{Profile: cert.Profile{CertType: ssh.HostCert, MaxTTL: time.Hour}, Subject: hf.key.PublicKey(), Principals: []string{"web1"},
			Now: issuedAt(hf.serial), ValidFor: 90 * time.Second, Serial: hf.serial,
			KeyID: cert.KeyID{V3: true, CA: "host", Subject: "web1", Request: strings.Repeat("ab", 16), Policy: 1, Directory: 1, Serial: hf.serial}}, hf.hostCA, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		body, err := (&tlog.IssueBody{CARole: uint8(wire.CARoleHost), Serial: hf.serial, PolicyVersion: 1, Cert: c.Marshal(), KeyID: c.KeyId}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		hf.add(tlog.KindIssue, body)
		hf.wantFail(t, "kr3")
	})
	t.Run("kr3_in_login_entry_fails", func(t *testing.T) {
		lf := newLoginFixture(t, true)
		lf.addDirectory(lf.directory(nil), nil)
		lf.addLogin(nil, func(l *login) { l.keyID.Roles, l.keyID.V3, l.keyID.CA = nil, true, "host" })
		if _, err := lf.verify(join(lf.lines()), nil); err == nil || !strings.Contains(err.Error(), "key ID") {
			t.Fatalf("verify = %v, want a refusal of the kr3 key ID", err)
		}
	})
	t.Run("directory_not_authorized_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.installPolicy(func(p *trust.Policy) {
			p.Admins = append(p.Admins, trust.AdminKey{Name: "bob", Key: trust.FormatKey(newSigner(t, "ed25519").PublicKey())})
			p.AdminQuorum = 2
		})
		hf.addHost(hf.key, nil, nil, nil)
		hf.wantFail(t, "not authorized")
	})
	t.Run("raised_leaf_time_passes", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, nil, nil)
		// The next entry's time is raised past a clock step; its serial and
		// certificate keep the signer's own clock.
		serial := hf.serial + 1
		hf.micros += 3600 * 1e6
		hf.addHost(hf.key2, func(h *hostIssue) { h.serial = serial; h.req.CreatedAt = serial / 1e6 }, nil, nil)
		hf.wantPass(t)
	})
	t.Run("issued_long_after_created_fails", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, func(h *hostIssue) { h.req.CreatedAt -= 400 }, nil, nil)
		hf.wantFail(t, "CreatedAt")
	})
	t.Run("recent_judged_by_cert_time_not_leaf_time", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		h := hf.addHost(hf.key, nil, nil, nil)
		// A raised leaf time far past the window must not hide a second
		// certificate issued (by its own time) inside it.
		serial := h.serial + 10e6
		hf.micros += 3600 * 1e6
		hf.addHost(hf.key, func(x *hostIssue) { x.serial = serial; x.req.CreatedAt = serial / 1e6 }, nil, nil)
		hf.wantFail(t, "host_cert_recent")
	})
	t.Run("issuance_sequence_counts_kind_11", func(t *testing.T) {
		hf := newHostFixture(t, 90)
		hf.addHost(hf.key, nil, nil, nil)
		hf.addIssueWithRequest(strings.Repeat("cd", 16))
		if rep := hf.wantPass(t); rep.Counts[tlog.KindHostIssue] != 1 || rep.Counts[tlog.KindIssue] != 1 {
			t.Fatalf("counts %v", rep.Counts)
		}
	})
}

// lostHostCertFor is a kr3 host certificate for hf's first key with serial
// that no entry of the log issued, as a restore loses one.
func (rf *revokeFixture) lostHostCertFor(hf *hostFixture, serial uint64) *ssh.Certificate {
	rf.t.Helper()
	c, err := cert.Build(cert.Request{Profile: cert.Profile{CertType: ssh.HostCert, MaxTTL: time.Hour}, Subject: hf.key.PublicKey(), Principals: []string{"web1"},
		Now: issuedAt(serial), ValidFor: 90 * time.Second, Serial: serial,
		KeyID: cert.KeyID{V3: true, CA: "host", Subject: "web1", Request: strings.Repeat("ef", 16), Policy: hf.pol.Version, Directory: hf.dirVersion, Serial: serial}}, hf.hostCA, rand.Reader)
	if err != nil {
		rf.t.Fatal(err)
	}
	return c
}

// TestVerifyHostIssueRevokeAndRestore: a revoke by serial of a host
// certificate verifies, and CertificatesFrom lists the certificate with
// kind host_issue (03-06b's collection, 03-09).
func TestVerifyHostIssueRevokeAndRestore(t *testing.T) {
	hf := newHostFixture(t, 90)
	from := uint64(len(hf.leaves))
	h := hf.addHost(hf.key, nil, nil, nil)
	rf := hf.rf()
	rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleHost, Serial: h.serial}, []tlog.RevokedEntry{serialEntry(h.cert)}, nil)
	rf.publish(nil)
	rep, err := Verify(strings.NewReader(join(hf.lines())), Options{Pins: hf.pins(), Threshold: 1, CertificatesFrom: &from})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Certificates) != 1 || rep.Certificates[0].Kind != tlog.KindHostIssue || !bytes.Equal(rep.Certificates[0].Cert, h.cert.Marshal()) {
		t.Fatalf("Certificates %+v, want the host certificate as host_issue", rep.Certificates)
	}
}

// subjectHost is a subject revocation of host name.
func subjectHost(name string) *wire.RevokeRequest {
	return &wire.RevokeRequest{Target: wire.TargetSubject, SubjectKind: wire.SubjectHost, Subject: name}
}

// issueHostKR1 logs one kr1 host certificate with subject (keyroster ca
// issue --ca host --subject S, an hour) and returns it.
func (rf *revokeFixture) issueHostKR1(subject string) *ssh.Certificate {
	rf.t.Helper()
	rf.serial++
	rf.request++
	keyID := cert.KeyID{CA: wire.CARoleHost.String(), Subject: subject, Request: strings.Repeat(hex.EncodeToString([]byte{rf.request}), 16), Policy: 1, Serial: rf.serial}
	c, err := cert.Build(cert.Request{
		Profile: roleProfile(ssh.HostCert), Subject: newSigner(rf.t, "ed25519").PublicKey(), Principals: []string{subject},
		Now: issuedAt(rf.serial), ValidFor: time.Hour, KeyID: keyID, Serial: rf.serial,
	}, rf.hostCA, rand.Reader)
	if err != nil {
		rf.t.Fatal(err)
	}
	b, err := (&tlog.IssueBody{CARole: uint8(wire.CARoleHost), Serial: rf.serial, PolicyVersion: 1, Cert: c.Marshal(), KeyID: c.KeyId}).Encode()
	if err != nil {
		rf.t.Fatal(err)
	}
	rf.add(tlog.KindIssue, b)
	return c
}

// TestVerifyRevokeHost (03-09b): audit verify re-derives a host subject
// revocation as the signer resolves it: every live kr1 and kr3 host
// certificate of the subject, under the host role (machine subjects:
// TestVerifyRevokeMachine, 03-11).
func TestVerifyRevokeHost(t *testing.T) {
	bySerial := func(es ...tlog.RevokedEntry) []tlog.RevokedEntry {
		slices.SortFunc(es, func(a, b tlog.RevokedEntry) int { return cmp.Compare(a.Serial, b.Serial) })
		return es
	}
	t.Run("subject_host_matches_signer", func(t *testing.T) {
		hf := newHostFixture(t, 3600)
		h1, h2 := hf.addHost(hf.key, nil, nil, nil), hf.addHost(hf.key2, nil, nil, nil)
		rf := hf.rf()
		rf.revoke(subjectHost("web1"), bySerial(serialEntry(h1.cert), serialEntry(h2.cert)), nil)
		rf.publish(nil)
		if rep := hf.wantPass(t); rep.Revocations != 1 || rep.RevokedEntries != 2 {
			t.Fatalf("report: %d revocations, %d entries; want 1 and 2", rep.Revocations, rep.RevokedEntries)
		}
	})
	t.Run("subject_host_missing_entry_fails", func(t *testing.T) {
		hf := newHostFixture(t, 3600)
		h1 := hf.addHost(hf.key, nil, nil, nil)
		hf.addHost(hf.key2, nil, nil, nil)
		rf := hf.rf()
		rf.revoke(subjectHost("web1"), []tlog.RevokedEntry{serialEntry(h1.cert)}, nil)
		rf.publish(nil)
		if _, err := hf.verifyHosts(); err == nil {
			t.Fatal("a host revoke entry listing fewer serials than the live host certificates verified")
		}
	})
	t.Run("subject_host_kr1_and_kr3_both_listed", func(t *testing.T) {
		for _, both := range []bool{true, false} {
			hf := newHostFixture(t, 3600)
			h := hf.addHost(hf.key, nil, nil, nil)
			rf := hf.rf()
			k1 := rf.issueHostKR1("web1")
			want := []tlog.RevokedEntry{serialEntry(h.cert)}
			if both {
				want = append(want, serialEntry(k1))
			}
			rf.revoke(subjectHost("web1"), bySerial(want...), nil)
			rf.publish(nil)
			if _, err := hf.verifyHosts(); (err == nil) != both {
				t.Fatalf("listing the kr1 certificate too: %v; verify error %v", both, err)
			}
		}
	})
}

// TestVerifyLeafTimeBound (03-14c, F10, Q-C4 B): with Options.Now, Verify
// refuses a log whose last entry is more than krl.PruneMargin after the
// verifier's clock, naming the time it clears, so a KRL published at a
// forward-dated time cannot drop the revocation of a certificate still
// valid at that clock. Now 0 bounds nothing.
func TestVerifyLeafTimeBound(t *testing.T) {
	rfc := func(us uint64) string { return time.UnixMicro(int64(us)).UTC().Format(time.RFC3339Nano) } //nolint:gosec // G115: test times
	verifyAt := func(rf *revokeFixture, now uint64, previous []byte) (*Report, error) {
		return Verify(strings.NewReader(join(rf.lines())), Options{Pins: rf.pins(), Threshold: 1, Previous: previous, Now: now})
	}
	t.Run("forward_dated_republish_refused", func(t *testing.T) {
		now := uint64(time.Now().UnixMicro()) //nolint:gosec // G115: after 1970
		rf := newRevokeFixture(t)
		c := rf.issue()
		rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}, []tlog.RevokedEntry{serialEntry(c)}, nil)
		rf.publish(nil)
		prev := rf.checkpoint(len(rf.leaves))
		rf.micros = (c.ValidBefore + krl.PruneMargin + 1) * 1_000_000
		rf.publish(nil)
		rep, err := verifyAt(rf, now, prev)
		if !errors.Is(err, ErrEntryAhead) || !strings.Contains(err.Error(), "is more than 300 s after this verifier's clock") ||
			!strings.Contains(err.Error(), "it clears when this clock reaches") {
			t.Fatalf("Verify = %+v, %v; want ErrEntryAhead naming the clear time", rep, err)
		}
	})
	// The bound runs only on an authenticated log (03-14c, review item
	// F2): a file a forger dated ahead is refused for what it is, not as
	// the signer's clock running ahead at a time the forger chose.
	t.Run("ahead_under_foreign_pins_not_anchored", func(t *testing.T) {
		now := uint64(time.Now().UnixMicro()) //nolint:gosec // G115: after 1970
		rf := newRevokeFixture(t)
		rf.micros = now + 3600*1_000_000
		rf.addRefusal()
		foreign := []string{ssh.FingerprintSHA256(newSigner(t, "ed25519").PublicKey())}
		rep, err := Verify(strings.NewReader(join(rf.lines())), Options{Pins: foreign, Threshold: 1, Now: now})
		if err == nil || errors.Is(err, ErrEntryAhead) || !strings.Contains(err.Error(), "not anchored in the pinned roots") {
			t.Fatalf("Verify = %+v, %v; want the anchor refusal, not ErrEntryAhead", rep, err)
		}
	})
	t.Run("ahead_without_checkpoint_refused_as_such", func(t *testing.T) {
		now := uint64(time.Now().UnixMicro()) //nolint:gosec // G115: after 1970
		rf := newRevokeFixture(t)
		rf.micros = now + 3600*1_000_000
		rf.addRefusal()
		lines := rf.lines()
		if !strings.Contains(lines[len(lines)-1], `"checkpoint"`) {
			t.Fatalf("the last line is not the checkpoint line:\n%s", lines[len(lines)-1])
		}
		rep, err := Verify(strings.NewReader(join(lines[:len(lines)-1])), Options{Pins: rf.pins(), Threshold: 1, Now: now})
		if err == nil || errors.Is(err, ErrEntryAhead) || !strings.Contains(err.Error(), "the export has no checkpoint line") {
			t.Fatalf("Verify = %+v, %v; want the no-checkpoint refusal, not ErrEntryAhead", rep, err)
		}
	})
	t.Run("ahead_past_its_checkpoint_refused_as_such", func(t *testing.T) {
		now := uint64(time.Now().UnixMicro()) //nolint:gosec // G115: after 1970
		rf := newRevokeFixture(t)
		rf.micros = now + 3600*1_000_000
		rf.addRefusal()
		var buf bytes.Buffer // the checkpoint signs one entry fewer than the file holds
		if _, err := Export(context.Background(), &buf, &memLog{leaves: rf.leaves, note: rf.checkpoint(len(rf.leaves) - 1)}); err != nil {
			t.Fatal(err)
		}
		rep, err := Verify(&buf, Options{Pins: rf.pins(), Threshold: 1, Now: now})
		if err == nil || errors.Is(err, ErrEntryAhead) || !strings.Contains(err.Error(), "the checkpoint covers") {
			t.Fatalf("Verify = %+v, %v; want the checkpoint-size refusal, not ErrEntryAhead", rep, err)
		}
	})
	t.Run("ahead_edited_after_signing_root_mismatch", func(t *testing.T) {
		now := uint64(time.Now().UnixMicro()) //nolint:gosec // G115: after 1970
		rf := newRevokeFixture(t)
		rf.addRefusal()
		signed := rf.checkpoint(len(rf.leaves)) // the log key signs the honest log
		last := len(rf.leaves) - 1
		l, err := tlog.DecodeLeaf(rf.leaves[last])
		if err != nil {
			t.Fatal(err)
		}
		l.TimeMicros = now + 3600*1_000_000 // then the last entry is dated ahead
		if rf.leaves[last], err = tlog.MarshalLeaf(l); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer // re-rendered from the edited leaf, under the honest checkpoint
		if _, err := Export(context.Background(), &buf, &memLog{leaves: rf.leaves, note: signed}); err != nil {
			t.Fatal(err)
		}
		rep, err := Verify(&buf, Options{Pins: rf.pins(), Threshold: 1, Now: now})
		if err == nil || errors.Is(err, ErrEntryAhead) || !strings.Contains(err.Error(), "root mismatch") {
			t.Fatalf("Verify = %+v, %v; want the root mismatch, not ErrEntryAhead", rep, err)
		}
	})
	t.Run("ahead_forked_from_previous_refused_as_such", func(t *testing.T) {
		now := uint64(time.Now().UnixMicro()) //nolint:gosec // G115: after 1970
		rf := newRevokeFixture(t)
		rf.addRefusal()
		prev := rf.checkpoint(len(rf.leaves)) // bundle_install, refusal
		rf.leaves = rf.leaves[:1]
		rf.addRefusal() // a later time, so another entry 1: the log forks there
		rf.micros = now + 3600*1_000_000
		rf.addRefusal()
		rep, err := verifyAt(rf, now, prev)
		if err == nil || errors.Is(err, ErrEntryAhead) || !strings.Contains(err.Error(), "log rewritten") {
			t.Fatalf("Verify = %+v, %v; want the rewrite refusal against Previous, not ErrEntryAhead", rep, err)
		}
	})
	t.Run("zero_now_unbounded", func(t *testing.T) {
		rf := newRevokeFixture(t)
		c := rf.issue()
		rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}, []tlog.RevokedEntry{serialEntry(c)}, nil)
		rf.publish(nil)
		rf.micros = (c.ValidBefore + krl.PruneMargin + 1) * 1_000_000
		rf.publish(nil)
		if rep, err := verifyAt(rf, 0, nil); err != nil || rep.LastKRL == nil {
			t.Fatalf("Now 0: Verify = %+v, %v; want the forward-dated log verified", rep, err)
		}
	})
	t.Run("at_allowance_ok", func(t *testing.T) {
		rf := newRevokeFixture(t)
		rf.addRefusal()
		if rep, err := verifyAt(rf, rf.micros-krl.PruneMargin*1_000_000, nil); err != nil {
			t.Fatalf("last entry exactly 300 s after Now: Verify = %+v, %v; want it verified", rep, err)
		}
	})
	t.Run("past_allowance_refused", func(t *testing.T) {
		rf := newRevokeFixture(t)
		rf.addRefusal()
		if rep, err := verifyAt(rf, rf.micros-krl.PruneMargin*1_000_000-1, nil); !errors.Is(err, ErrEntryAhead) {
			t.Fatalf("last entry 300 s + 1 µs after Now: Verify = %+v, %v; want ErrEntryAhead", rep, err)
		}
	})
	t.Run("within_allowance_cannot_drop_valid", func(t *testing.T) {
		rf := newRevokeFixture(t)
		c := rf.issue()
		rf.revoke(&wire.RevokeRequest{Target: wire.TargetSerial, CARole: wire.CARoleUser, Serial: c.Serial}, []tlog.RevokedEntry{serialEntry(c)}, nil)
		now := (c.ValidBefore - 1) * 1_000_000 // c is still valid at the verifier's clock
		rf.micros = now + krl.PruneMargin*1_000_000 - 1
		rf.publish(func(o *publishOpts) { o.entries = nil }) // a KRL that leaves c out, at Now + 300 s
		if rf.micros != now+krl.PruneMargin*1_000_000 {
			t.Fatalf("the publish is at %d, want Now + 300 s (%d)", rf.micros, now+krl.PruneMargin*1_000_000)
		}
		rep, err := verifyAt(rf, now, nil)
		if err == nil || errors.Is(err, ErrEntryAhead) || !strings.Contains(err.Error(), "re-derived from the log's revocations") {
			t.Fatalf("Verify = %+v, %v; want the KRL re-derivation to refuse a KRL without c", rep, err)
		}
	})
	t.Run("allowance_is_prune_margin", func(t *testing.T) {
		if maxLeafAheadMicros != krl.PruneMargin*1_000_000 {
			t.Fatalf("the allowance is %d µs, want krl.PruneMargin (%d s)", maxLeafAheadMicros, krl.PruneMargin)
		}
	})
	t.Run("two_ahead_leaves_names_last", func(t *testing.T) {
		now := uint64(time.Now().UnixMicro()) //nolint:gosec // G115: after 1970
		rf := newRevokeFixture(t)
		rf.micros = now + 3600*1_000_000
		rf.addRefusal()
		first := rf.micros
		rf.micros += 600 * 1_000_000
		rf.addRefusal()
		last := rf.micros
		rep, err := verifyAt(rf, now, nil)
		want := "it clears when this clock reaches " + rfc(last-krl.PruneMargin*1_000_000) + "."
		if !errors.Is(err, ErrEntryAhead) || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), rfc(first-krl.PruneMargin*1_000_000)) {
			t.Fatalf("Verify = %+v, %v; want ErrEntryAhead with %q", rep, err, want)
		}
	})
	t.Run("last_time_reported", func(t *testing.T) {
		rf := newRevokeFixture(t)
		rf.issue()
		rf.addRefusal()
		rep, err := verifyAt(rf, uint64(time.Now().UnixMicro()), nil) //nolint:gosec // G115: after 1970
		if err != nil || rep.LastTimeMicros != rf.micros {
			t.Fatalf("Verify = %+v, %v; want LastTimeMicros %d", rep, err, rf.micros)
		}
	})
}

// TestVerifyBoundValues (03-14c; PR #75 review): the decoded values the
// byte checks bind or forbid by kind, written escaped or spaced so that
// those checks do not see them, are bound as a JSON reader parses them;
// and policy_version is the leaf's own on the kinds that render it, absent
// on the others. Lines of TestVerifyGrepFields' fixture: 0 bundle_install,
// 2 directory_install v2, 4 login_issue.
func TestVerifyBoundValues(t *testing.T) {
	lf := newLoginFixture(t, true)
	for range 3 {
		lf.addDirectory(lf.directory(nil), nil)
	}
	lf.addLogin(nil, nil)
	all := lf.lines() // bundle_install v1, directory_install v1, v2, v3, login_issue, checkpoint
	edit := func(i int, f func(m map[string]any)) []string {
		t.Helper()
		return editDecodedLine(t, all, i, f)
	}
	rawIn := func(lines []string, i int, old, repl string) []string {
		t.Helper()
		if !strings.Contains(lines[i], old) {
			t.Fatalf("line %d has no %s", i, old)
		}
		l := slices.Clone(lines)
		l[i] = strings.Replace(l[i], old, repl, 1)
		return l
	}
	raw := func(i int, old, repl string) []string {
		t.Helper()
		return rawIn(all, i, old, repl)
	}
	inject := func(i int, frag string) []string {
		t.Helper()
		return raw(i, "}}", frag+"}}")
	}
	pv := func(i int) string { // the policy_version line i renders
		t.Helper()
		var line ExportLine
		var m map[string]json.RawMessage
		if json.Unmarshal([]byte(all[i]), &line) != nil || json.Unmarshal(line.Decoded, &m) != nil || m["policy_version"] == nil {
			t.Fatalf("line %d renders no policy_version", i)
		}
		return string(m["policy_version"])
	}
	pv2, pv4 := pv(2), pv(4)
	next := func(v string) string {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return strconv.FormatUint(n+1, 10)
	}
	other := base64.StdEncoding.EncodeToString([]byte(`{"version":1,"roles":[{"name":"evil"}]}`))
	spacedPair := rawIn(rawIn(edit(2, func(m map[string]any) { m["directory"] = other }), 2, `"directory":`, `"directory" :`), 2, `"sigs":`, `"sigs" :`)
	spacedSigs := rawIn(rawIn(edit(2, func(m map[string]any) { m["sigs"] = other }), 2, `"directory":`, `"directory" :`), 2, `"sigs":`, `"sigs" :`)
	field := func(key, kind string) string {
		return "its decoded " + key + " field is not the one of its " + kind + " leaf"
	}
	cases := []struct {
		name  string
		lines []string
		want  string // "" = must verify
	}{
		{"escaped_version_refused", raw(2, `"version":2}`, `"versio\u006e":3}`), field("version", "directory_install")},
		{"spaced_version_refused", raw(2, `"version":2}`, `"version" :3}`), field("version", "directory_install")},
		{"escaped_version_same_value_ok", raw(2, `"version":2}`, `"versio\u006e":2}`), ""},
		{"spaced_replay_pair_refused", spacedPair, field("directory", "directory_install")},
		// The sigs and bundle_version value branches (03-14c). Only the
		// sigs branch refuses spaced_sigs (the directory stays the leaf's
		// own). A required bundle_version must still occur once as
		// "bundle_version": in the line's bytes; after owner decision Q1
		// only a top-level key holding an escaped quote carries it, which
		// the charset check refuses too, last.
		{"spaced_sigs_refused", spacedSigs, field("sigs", "directory_install")},
		{"bundle_version_value_refused", raw(0, `"bundle_version":1,`, `"bundle_version" :2,"x\"bundle_version":1,`), field("bundle_version", "bundle_install")},
		{"escaped_directory_on_bundle_install_refused", inject(0, `,"d\u0069rectory":"`+other+`"`), field("directory", "bundle_install")},
		{"escaped_version_on_bundle_install_refused", inject(0, `,"versio\u006e":99`), field("version", "bundle_install")},
		{"escaped_bundle_version_on_directory_install_refused", inject(2, `,"bundle\u005fversion":1`), field("bundle_version", "directory_install")},
		{"escaped_import_versions_on_bundle_install_refused", inject(0, `,"import\u005fkrl_versions":[1]`), field("import_krl_versions", "bundle_install")},
		{"policy_version_edited_refused", raw(4, `"policy_version":`+pv4+`,`, `"policy_version":`+next(pv4)+`,`), field("policy_version", "login_issue")},
		{"policy_version_escaped_refused", raw(2, `"policy_version":`+pv2+`,`, `"policy_versio\u006e":`+next(pv2)+`,`), field("policy_version", "directory_install")},
		{"policy_version_on_bundle_install_refused", inject(0, `,"policy_version":1`), field("policy_version", "bundle_install")},
		{"policy_version_missing_ok", edit(2, func(m map[string]any) { delete(m, "policy_version") }), ""},
		{"number_form_refused", raw(2, `"policy_version":`+pv2+`,`, `"policy_version":`+pv2+`.0,`), field("policy_version", "directory_install")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := lf.verify(join(tc.lines), nil)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Verify: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Verify = %+v, %v; want an error with %q", rep, err, tc.want)
			}
		})
	}
}

// TestVerifyBoundKeysBelowTop (03-14c; owner decision Q1, 2026-11-11):
// Export writes version, directory, sigs, bundle_version,
// import_krl_versions and policy_version only at the top level of decoded,
// so each is refused at any other depth of a leaf line, after unescaping,
// also on a kind where the name is legal or bound at the top level.
// Written escaped inside a nested object, such a key passes the byte
// checks, and checkBoundValues reads the top level only; a recursive
// reader (jq `..`) reads it. Lines: TestVerifyBoundValues' fixture (0
// bundle_install, 2 directory_install v2) and a recovery fixture.
func TestVerifyBoundKeysBelowTop(t *testing.T) {
	lf := newLoginFixture(t, true)
	for range 3 {
		lf.addDirectory(lf.directory(nil), nil)
	}
	lf.addLogin(nil, nil)
	login := lf.lines()
	rf := newRevokeFixture(t)
	c := rf.issue()
	im7 := rf.importKRL([]krl.Entry{{Kind: krl.EntrySerial, CAKey: c.SignatureKey.Marshal(), Serial: c.Serial, ValidBefore: c.ValidBefore}}, 7, nil, auditInstallationID)
	rf.recover([]wire.RecoveryImport{im7}, nil, nil)
	rf.publish(nil)
	recovery := rf.lines()
	rec := len(recovery) - 3
	if !strings.Contains(recovery[rec], `"kind":"revocation_recovery"`) {
		t.Fatalf("line %d is not the revocation_recovery line:\n%s", rec, recovery[rec])
	}
	nest := func(all []string, i int, frag string) string { // frag inside a new nested object of decoded
		t.Helper()
		if !strings.HasSuffix(all[i], "}}") {
			t.Fatalf("line %d does not end with decoded's object", i)
		}
		l := slices.Clone(all)
		l[i] = strings.TrimSuffix(l[i], "}}") + `,"x":{` + frag + `}}}`
		return join(l)
	}
	below := func(key, kind string) string {
		return `its key "` + key + `" is below the top level of decoded, where export never writes it (` + kind + `)`
	}
	cases := []struct {
		name   string
		verify func(string) (*Report, error)
		export string
		want   string
	}{
		{"version_on_directory_install", func(s string) (*Report, error) { return lf.verify(s, nil) }, nest(login, 2, `"versio\u006e":2`), below("version", "directory_install")},
		{"directory_on_directory_install", func(s string) (*Report, error) { return lf.verify(s, nil) }, nest(login, 2, `"d\u0069rectory":"e30="`), below("directory", "directory_install")},
		{"sigs_on_directory_install", func(s string) (*Report, error) { return lf.verify(s, nil) }, nest(login, 2, `"sig\u0073":"e30="`), below("sigs", "directory_install")},
		{"bundle_version_on_bundle_install", func(s string) (*Report, error) { return lf.verify(s, nil) }, nest(login, 0, `"bundle\u005fversion":1`), below("bundle_version", "bundle_install")},
		{"import_krl_versions_on_revocation_recovery", func(s string) (*Report, error) { return rf.verify(s, nil) }, nest(recovery, rec, `"import\u005fkrl_versions":[7]`), below("import_krl_versions", "revocation_recovery")},
		{"policy_version_on_directory_install", func(s string) (*Report, error) { return lf.verify(s, nil) }, nest(login, 2, `"policy_versio\u006e":1`), below("policy_version", "directory_install")},
		// kind (03-14c, review item F4, under Q1's rule): a recursive reader would read an entry kind the log never logged.
		// Written plain, a second "kind": fails checkGrepFields' byte count; written escaped or spaced, it does not.
		{"kind_plain_on_directory_install", func(s string) (*Report, error) { return lf.verify(s, nil) }, nest(login, 2, `"kind":"clock_regression"`), "its decoded kind is not the kind of its leaf (directory_install)"},
		{"kind_escaped_on_directory_install", func(s string) (*Report, error) { return lf.verify(s, nil) }, nest(login, 2, `"kin\u0064":"clock_regression","now_micros":1`), below("kind", "directory_install")},
		{"kind_spaced_on_directory_install", func(s string) (*Report, error) { return lf.verify(s, nil) }, nest(login, 2, `"kind" :"clock_regression","now_micros":1`), below("kind", "directory_install")},
		{"kind_escaped_on_revocation_recovery", func(s string) (*Report, error) { return rf.verify(s, nil) }, nest(recovery, rec, `"kin\u0064":"clock_regression"`), below("kind", "revocation_recovery")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := tc.verify(tc.export)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Verify = %+v, %v; want an error with %q", rep, err, tc.want)
			}
		})
	}
}

// caGenBody is the ca_generation body of generation gen of role with key
// pub, custody agent (03-12).
func caGenBody(t testing.TB, role string, gen uint32, pub ssh.PublicKey) []byte {
	t.Helper()
	b, err := (&tlog.CAGenerationBody{Role: role, Generation: gen, PublicKey: pub.Marshal(), Alg: pub.Type(), Custody: "agent"}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// caInitBody is the ca_init body of the fixture's five keys, as the signer
// writes it before its first bundle_install (custody agent, as genesis).
func (f *fixture) caInitBody() []byte {
	f.t.Helper()
	body := &tlog.CAInitBody{}
	for _, k := range []struct {
		role string
		s    ssh.Signer
	}{{"user", f.ca}, {"host", f.hostCA}, {"machine", f.machineCA}, {"ops", f.ops}, {"log", f.logKey}} {
		body.Keys = append(body.Keys, tlog.CAInitKey{Role: k.role, PublicKey: k.s.PublicKey().Marshal(), Alg: k.s.PublicKey().Type(), Custody: "agent"})
	}
	b, err := body.Encode()
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

// initFixture is a log that starts as a signer's does: a ca_init entry with
// the fixture's keys, then the genesis bundle_install (03-12). It returns
// the genesis documents.
func initFixture(t testing.TB, root ssh.Signer) (*fixture, docs) {
	t.Helper()
	f := newBareFixture(t, "ed25519")
	if root != nil {
		f.root = root
	}
	f.add(tlog.KindCAInit, f.caInitBody())
	g := f.signDocs(f.genesis(), f.policy(), f.root)
	f.addBundle(g)
	return f, g
}

// emergencyLog is a log that starts as a signer's does, a ca_init entry with the fixture's keys and then the genesis bundle_install, under a genesis bundle that names auditInstallationID, so that a revoke entry reaches its target checks and an active CA entry needs a logged generation (03-13).
func emergencyLog(t testing.TB) (*revokeFixture, docs) {
	t.Helper()
	f := newBareFixture(t, "ed25519")
	f.add(tlog.KindCAInit, f.caInitBody())
	g := f.genesis()
	g.InstallationID = auditInstallationID
	d := f.signDocs(g, f.policy(), f.root)
	f.addBundle(d)
	return &revokeFixture{fixture: f}, d
}

// noInitLog is emergencyLog without the ca_init entry: its first entry is
// the genesis bundle_install, under a genesis bundle that names
// auditInstallationID, so that a revoke entry reaches its target checks
// (03-13).
func noInitLog(t testing.TB) (*revokeFixture, docs) {
	t.Helper()
	f := newBareFixture(t, "ed25519")
	g := f.genesis()
	g.InstallationID = auditInstallationID
	d := f.signDocs(g, f.policy(), f.root)
	f.addBundle(d)
	return &revokeFixture{fixture: f}, d
}

// withNext returns an edit that adds generation gen of the user CA with key
// pub in state next, after the active user entry.
func withNext(pub ssh.PublicKey, gen uint32) func(*trust.Bundle) {
	return func(b *trust.Bundle) {
		e := trust.CAEntry{Role: trust.RoleUser, Key: trust.FormatKey(pub), Alg: pub.Type(), Custody: "agent", State: "next", Generation: gen}
		b.CAs = append([]trust.CAEntry{b.CAs[0], e}, b.CAs[1:]...)
	}
}

// TestVerifyCAGeneration (03-12): audit verify records each ca_init key as
// generation 1 of its role and checks every ca_generation entry: one of
// the five roles, after the first bundle_install, the role's previous
// generation plus 1, and a key equal to no earlier generation, no root of
// any accepted bundle, no key of the bundle in force and no admin of the
// policy in force. At each bundle_install every next entry must be a
// logged generation, and, once a ca_init entry came before, so must every
// active CA entry; a log with no ca_init entry still verifies.
func TestVerifyCAGeneration(t *testing.T) {
	ok := func(t *testing.T, f *fixture) *Report {
		t.Helper()
		rep, err := f.verify(join(f.lines()), nil)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		return rep
	}
	refused := func(t *testing.T, f *fixture) {
		t.Helper()
		if _, err := f.verify(join(f.lines()), nil); err == nil {
			t.Fatal("Verify accepted the log")
		} else {
			t.Logf("refused: %v", err)
		}
	}
	key := func(t *testing.T) ssh.PublicKey { return newSigner(t, "ed25519").PublicKey() }
	t.Run("ca_generation_ok", func(t *testing.T) {
		f := standard(t, "ed25519")
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, key(t)))
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 3, key(t)))
		f.add(tlog.KindCAGeneration, caGenBody(t, "host", 2, key(t)))
		if rep := ok(t, f); rep.Counts[tlog.KindCAGeneration] != 3 {
			t.Fatalf("the report counts %d ca_generation entries, want 3", rep.Counts[tlog.KindCAGeneration])
		}
	})
	t.Run("genesis_ca_init_is_generation_1", func(t *testing.T) {
		f, _ := initFixture(t, nil)
		f.addIssue()
		ok(t, f)
	})
	t.Run("ca_init_recorded_without_refusal", func(t *testing.T) {
		f := standard(t, "ed25519")
		f.add(tlog.KindCAInit, encodeBody(t, &tlog.CAInitBody{Keys: []tlog.CAInitKey{{Role: "log", PublicKey: []byte{1}, Alg: "ssh-ed25519", Custody: "agent"}}}))
		ok(t, f)
	})
	t.Run("log_without_ca_init_still_verifies", func(t *testing.T) {
		ok(t, standard(t, "ed25519"))
	})
	t.Run("ca_generation_not_increasing_refused", func(t *testing.T) {
		f := standard(t, "ed25519")
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, key(t)))
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, key(t)))
		refused(t, f)
	})
	t.Run("ca_generation_skips_a_number_refused", func(t *testing.T) {
		f := standard(t, "ed25519")
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 3, key(t)))
		refused(t, f)
	})
	t.Run("ca_generation_key_reused_refused", func(t *testing.T) {
		// The key of a ca_init entry, here one no bundle names.
		f := standard(t, "ed25519")
		k := key(t)
		f.add(tlog.KindCAInit, encodeBody(t, &tlog.CAInitBody{Keys: []tlog.CAInitKey{{Role: "log", PublicKey: k.Marshal(), Alg: k.Type(), Custody: "agent"}}}))
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, k))
		refused(t, f)
		// The key of an earlier generation of another role.
		f = standard(t, "ed25519")
		k = key(t)
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, k))
		f.add(tlog.KindCAGeneration, caGenBody(t, "host", 2, k))
		refused(t, f)
	})
	t.Run("ca_generation_key_equals_root_refused", func(t *testing.T) {
		f := standard(t, "ed25519")
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, f.root.PublicKey()))
		refused(t, f)
	})
	t.Run("ca_generation_key_equals_admin_refused", func(t *testing.T) {
		f := standard(t, "ed25519")
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, f.admin.PublicKey()))
		refused(t, f)
	})
	t.Run("ca_generation_key_equals_earlier_root_refused", func(t *testing.T) {
		f := newBareFixture(t, "ed25519")
		g := f.signDocs(f.genesis(), f.policy(), f.root)
		f.addBundle(g)
		r2 := newSigner(t, "ed25519")
		// v2 replaces the root R with R2; R and R2 both sign it.
		f.addBundle(f.signDocs(f.successor(g, func(b *trust.Bundle) {
			b.Root.Keys = []trust.RootKey{{Key: trust.FormatKey(r2.PublicKey()), Custody: "software"}}
		}), f.policy(), f.root, r2))
		if _, err := f.verify(join(f.lines()), nil); err != nil {
			t.Fatalf("the root rotation does not verify: %v", err)
		}
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, f.root.PublicKey()))
		refused(t, f)
	})
	t.Run("ca_generation_key_equals_bundle_key_refused", func(t *testing.T) {
		f := standard(t, "ed25519")
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, f.ops.PublicKey()))
		refused(t, f)
	})
	t.Run("unknown_role_refused", func(t *testing.T) {
		f := standard(t, "ed25519")
		f.add(tlog.KindCAGeneration, caGenBody(t, "foo", 2, key(t)))
		refused(t, f)
	})
	t.Run("before_first_bundle_refused", func(t *testing.T) {
		f := newBareFixture(t, "ed25519")
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, key(t)))
		f.addBundle(f.signDocs(f.genesis(), f.policy(), f.root))
		refused(t, f)
	})
	t.Run("bundle_next_not_logged_refused", func(t *testing.T) {
		f := newBareFixture(t, "ed25519")
		g := f.signDocs(f.genesis(), f.policy(), f.root)
		f.addBundle(g)
		f.addBundle(f.signDocs(f.successor(g, withNext(key(t), 2)), f.policy(), f.root))
		refused(t, f)
	})
	t.Run("next_logged_ok", func(t *testing.T) {
		f := newBareFixture(t, "ed25519")
		g := f.signDocs(f.genesis(), f.policy(), f.root)
		f.addBundle(g)
		k := key(t)
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, k))
		f.addBundle(f.signDocs(f.successor(g, withNext(k, 2)), f.policy(), f.root))
		ok(t, f)
	})
	// chain is the bundle after g (version g's plus 1), with edit applied,
	// signed by f's root (03-12b).
	chain := func(f *fixture, g docs, edit func(*trust.Bundle)) docs {
		b := f.successor(g, func(b *trust.Bundle) {
			b.CAs = slices.Clone(b.CAs)
			if edit != nil {
				edit(b)
			}
		})
		b.Version = g.version + 1
		return f.signDocs(b, f.policy(), f.root)
	}
	// retire is the abort of the user CA generation gen.
	retire := func(gen uint32) func(*trust.Bundle) {
		return func(b *trust.Bundle) {
			for i := range b.CAs {
				if b.CAs[i].Role == trust.RoleUser && b.CAs[i].Generation == gen {
					b.CAs[i].State = "retired"
				}
			}
		}
	}
	// nextAfter adds generation gen of the user CA with key pub as next,
	// after the last user entry.
	nextAfter := func(pub ssh.PublicKey, gen uint32) func(*trust.Bundle) {
		return func(b *trust.Bundle) {
			at := 0
			for i, c := range b.CAs {
				if c.Role == trust.RoleUser {
					at = i + 1
				}
			}
			b.CAs = slices.Insert(b.CAs, at, trust.CAEntry{Role: trust.RoleUser, Key: trust.FormatKey(pub), Alg: pub.Type(), Custody: "agent", State: "next", Generation: gen})
		}
	}
	// issueBy logs one certificate signed by ca instead of the active user
	// CA.
	issueBy := func(f *fixture, ca ssh.Signer) {
		active := f.ca
		f.ca = ca
		f.addIssue()
		f.ca = active
	}
	refusedWith := func(t *testing.T, f *fixture, text string) {
		t.Helper()
		_, err := f.verify(join(f.lines()), nil)
		if err == nil || !strings.Contains(err.Error(), text) {
			t.Fatalf("Verify = %v, want a refusal naming %q", err, text)
		}
	}
	// nextInForce is a bare fixture whose bundle in force (version 2) adds
	// the logged generation 2 of user, k, as next.
	nextInForce := func(t *testing.T) (*fixture, docs, ssh.Signer) {
		t.Helper()
		f := newBareFixture(t, "ed25519")
		g := f.signDocs(f.genesis(), f.policy(), f.root)
		f.addBundle(g)
		k := newSigner(t, "ed25519")
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, k.PublicKey()))
		v2 := chain(f, g, nextAfter(k.PublicKey(), 2))
		f.addBundle(v2)
		return f, v2, k
	}
	t.Run("abort_ok", func(t *testing.T) {
		f, v2, _ := nextInForce(t)
		f.addBundle(chain(f, v2, retire(2)))
		f.addIssue()
		ok(t, f)
	})
	t.Run("next_after_abort_ok", func(t *testing.T) {
		f, v2, _ := nextInForce(t)
		v3 := chain(f, v2, retire(2))
		f.addBundle(v3)
		k3 := key(t)
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 3, k3))
		f.addBundle(chain(f, v3, nextAfter(k3, 3)))
		f.addIssue()
		ok(t, f)
	})
	t.Run("issue_by_next_refused", func(t *testing.T) {
		// The signer never signs with a next key: audit refuses an issue
		// entry signed by one.
		f, _, k := nextInForce(t)
		f.addIssue()
		ok(t, f)
		issueBy(f, k)
		refusedWith(t, f, "not by the role's active CA")
	})
	t.Run("abort_key_never_signed", func(t *testing.T) {
		f, v2, k := nextInForce(t)
		f.addIssue()
		f.addBundle(chain(f, v2, retire(2)))
		f.addIssue()
		ok(t, f) // the control: the active key before and after the abort
		issueBy(f, k)
		refusedWith(t, f, "not by the role's active CA")
	})
	t.Run("active_not_logged_refused_when_ca_init_precedes", func(t *testing.T) {
		f, g := initFixture(t, nil)
		other := key(t)
		f.addBundle(f.signDocs(f.successor(g, func(b *trust.Bundle) {
			b.CAs[0].Key, b.CAs[0].Alg = trust.FormatKey(other), other.Type()
		}), f.policy(), f.root))
		refused(t, f)
	})
	t.Run("ca_init_then_unchanged_successor_ok", func(t *testing.T) {
		f, g := initFixture(t, nil)
		f.addBundle(f.signDocs(f.successor(g, nil), f.policy(), f.root))
		f.addIssue()
		ok(t, f)
	})
	t.Run("genesis_active_not_ca_init_refused", func(t *testing.T) {
		f := newBareFixture(t, "ed25519")
		ca := f.ca
		f.ca = newSigner(t, "ed25519") // the ca_init entry names another user CA key
		f.add(tlog.KindCAInit, f.caInitBody())
		f.ca = ca
		f.addBundle(f.signDocs(f.genesis(), f.policy(), f.root))
		refused(t, f)
	})
	t.Run("line_with_policy_version_refused", func(t *testing.T) {
		f := standard(t, "ed25519")
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, key(t)))
		lines := f.lines()
		i := len(lines) - 2 // the ca_generation line, before the checkpoint
		if !strings.Contains(lines[i], `"kind":"ca_generation"`) {
			t.Fatalf("line %d is not the ca_generation line: %s", i, lines[i])
		}
		lines[i] = strings.Replace(lines[i], `"decoded":{`, `"decoded":{"policy_version":1,`, 1)
		if _, err := f.verify(join(lines), nil); err == nil {
			t.Fatal("Verify accepted a ca_generation line with a policy_version")
		}
	})
}

// encodeBody encodes a leaf body for a test.
func encodeBody(t testing.TB, b interface{ Encode() ([]byte, error) }) []byte {
	t.Helper()
	enc, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

// switchLog is a log that starts at t0 with the genesis bundle issued at
// t0, logs generation 2 of the user CA and adds it as next in bundle v2,
// then logs one issue leaf of generation 1 issued at t0 plus 10 s for the
// policy's user max_ttl_seconds, and returns the fixture, the v2 documents
// and that certificate (03-12e).
func switchLog(t *testing.T, t0 time.Time) (*fixture, docs, *ssh.Certificate) {
	t.Helper()
	return switchLogWith(t, t0, nil, "")
}

// switchLogWith is switchLog under root (nil: a new one) with a genesis
// bundle that names installationID ("": none), so a revokeFixture can be
// built on it and a fuzz seed verifies under another log's pins (03-12e).
func switchLogWith(t testing.TB, t0 time.Time, root ssh.Signer, installationID string) (*fixture, docs, *ssh.Certificate) {
	t.Helper()
	f := newBareFixtureAt(t, "ed25519", t0)
	if root != nil {
		f.root = root
	}
	gb := f.genesis()
	gb.IssuedAt = t0.UTC().Format(trust.TimeFormat)
	gb.InstallationID = installationID
	g := f.signDocs(gb, f.policy(), f.root)
	f.addBundle(g)
	k := newSigner(t, "ed25519")
	f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, k.PublicKey()))
	v2b := f.successor(g, func(b *trust.Bundle) {
		e := trust.CAEntry{Role: trust.RoleUser, Key: trust.FormatKey(k.PublicKey()), Alg: k.PublicKey().Type(), Custody: "agent", State: "next", Generation: 2}
		b.CAs = slices.Insert(slices.Clone(b.CAs), 1, e)
	})
	v2 := f.signDocs(v2b, f.policy(), f.root)
	f.addBundle(v2)
	var ttl uint64
	for _, prof := range f.policy().CAProfiles {
		if prof.Role == trust.RoleUser {
			ttl = prof.MaxTTLSeconds
		}
	}
	now := t0.Add(10 * time.Second)
	f.serial = uint64(now.UnixMicro()) //nolint:gosec // G115: after 1970
	f.micros = max(f.micros, f.serial)
	f.request++
	keyID := cert.KeyID{CA: "user", Subject: "u:alice", Request: strings.Repeat(hex.EncodeToString([]byte{f.request}), 16), Policy: 1, Serial: f.serial}
	c, err := cert.Build(cert.Request{
		Profile: cert.DefaultUserProfile(), Subject: newSigner(t, "ed25519").PublicKey(), Principals: []string{"alice"},
		Now: now, ValidFor: time.Duration(ttl) * time.Second, KeyID: keyID, Serial: f.serial, //nolint:gosec // G115: a policy TTL
	}, f.ca, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.add(tlog.KindIssue, issueBody(t, c, f.serial))
	return f, v2, c
}

// switchBundle returns the successor of the bundle of d that makes the
// user CA's next generation active and its active generation draining
// until trustedUntil, in Unix seconds, under the policy of d (03-12e).
func (f *fixture) switchBundle(d docs, trustedUntil uint64) docs {
	f.t.Helper()
	return f.switchBundleWith(d, trustedUntil, nil)
}

// switchBundleWith is switchBundle with edit (nil: none) applied to the
// successor before it is signed (03-12e).
func (f *fixture) switchBundleWith(d docs, trustedUntil uint64, edit func(*trust.Bundle)) docs {
	f.t.Helper()
	prev, err := trust.ParseBundle(d.bundle)
	if err != nil {
		f.t.Fatal(err)
	}
	pol, err := trust.ParsePolicy(d.policy)
	if err != nil {
		f.t.Fatal(err)
	}
	next := *prev
	next.Version, next.Prev = d.version+1, trust.SHA256Hex(d.bundle)
	next.CAs = slices.Clone(prev.CAs)
	for i := range next.CAs {
		switch ca := &next.CAs[i]; {
		case ca.Role == trust.RoleUser && ca.State == "active":
			ca.State = "draining"
			ca.TrustedUntil = time.Unix(int64(trustedUntil), 0).UTC().Format(trust.TimeFormat) //nolint:gosec // G115: a test time
		case ca.Role == trust.RoleUser && ca.State == "next":
			ca.State = "active"
		}
	}
	if edit != nil {
		edit(&next)
	}
	return f.signDocs(&next, pol, f.root)
}

// addNext logs generation gen of the user CA (a new key) as a ca_generation
// entry, then the successor of the bundle of d that adds it as next after
// the role's last entry, under the policy of d, and returns that
// successor's documents (03-12e).
func (f *fixture) addNext(d docs, gen uint32) docs {
	f.t.Helper()
	k := newSigner(f.t, "ed25519")
	f.add(tlog.KindCAGeneration, caGenBody(f.t, "user", gen, k.PublicKey()))
	prev, err := trust.ParseBundle(d.bundle)
	if err != nil {
		f.t.Fatal(err)
	}
	pol, err := trust.ParsePolicy(d.policy)
	if err != nil {
		f.t.Fatal(err)
	}
	next := *prev
	next.Version, next.Prev = d.version+1, trust.SHA256Hex(d.bundle)
	last := 0
	for i, ca := range prev.CAs {
		if ca.Role == trust.RoleUser {
			last = i
		}
	}
	e := trust.CAEntry{Role: trust.RoleUser, Key: trust.FormatKey(k.PublicKey()), Alg: k.PublicKey().Type(), Custody: "agent", State: "next", Generation: gen}
	next.CAs = slices.Insert(slices.Clone(prev.CAs), last+1, e)
	nd := f.signDocs(&next, pol, f.root)
	f.addBundle(nd)
	return nd
}

// alignLeaf sets the fixture's leaf clock so that the next leaf's time is
// the whole second secs, and returns it in microseconds (03-12e).
func (f *fixture) alignLeaf(secs uint64) uint64 {
	f.t.Helper()
	if secs*1_000_000 <= f.micros {
		f.t.Fatalf("alignLeaf(%d) is not after the leaf clock %d", secs, f.micros)
	}
	f.micros = secs*1_000_000 - 1
	return secs * 1_000_000
}

// unixAt is the Unix seconds of a trust.TimeFormat time (03-12e).
func unixAt(t testing.TB, s string) uint64 {
	t.Helper()
	at, err := time.Parse(trust.TimeFormat, s)
	if err != nil || at.Unix() < 0 {
		t.Fatalf("time %q: %v", s, err)
	}
	return uint64(at.Unix()) //nolint:gosec // G115: not before 1970, checked above
}

// TestDrainUpperBoundOverflow (03-12e): audit's copy of the signer's upper
// bound refuses an overflow and never wraps, at the same edge as the
// signer's copy (TestInstallUpperBound/overflow_refused): a maximum at
// which the sum just fits gives 2^64 - 1, one more is an error. It is a
// pure test because Verify cannot reach the overflow: a maximum that near
// 2^64 makes the binding refuse first, and a leaf time cannot come near
// it.
func TestDrainUpperBoundOverflow(t *testing.T) {
	const top, add = ^uint64(0), uint64(300 + 7*24*3600 + 300)
	if got, err := drainUpperBound(1_800_000_000, 3600, 3600, top-add); err != nil || got != top {
		t.Fatalf("drainUpperBound with maxVB %d = %d, %v; want %d", top-add, got, err, top)
	}
	for _, vb := range []uint64{top - add + 1, top} {
		if got, err := drainUpperBound(1_800_000_000, 3600, 3600, vb); err == nil {
			t.Fatalf("drainUpperBound with maxVB %d = %d, nil; want an overflow error", vb, got)
		}
	}
	if got, err := drainUpperBound(top-100, 3600, 3600, 0); err == nil {
		t.Fatalf("drainUpperBound with the leaf time near 2^64 = %d, nil; want an overflow error", got)
	}
}

// TestVerifySwitchTracer (03-12e): audit re-derives the drain binding at a
// switch's bundle_install from the leaves before it. A certificate of the
// newly draining key valid until V leaves trust ending at V + 299 refused
// with drain_window_too_short, and V + 300 verifies.
func TestVerifySwitchTracer(t *testing.T) {
	t0 := time.Now().UTC().Truncate(time.Second)
	t.Run("binding_boundary", func(t *testing.T) {
		f, v2, c := switchLog(t, t0)
		f.addBundle(f.switchBundle(v2, c.ValidBefore+299))
		if _, err := f.verify(join(f.lines()), nil); err == nil || !strings.Contains(err.Error(), "drain_window_too_short") {
			t.Fatalf("Verify with trusted_until V + 299 = %v, want drain_window_too_short", err)
		}
		f, v2, c = switchLog(t, t0)
		f.addBundle(f.switchBundle(v2, c.ValidBefore+300))
		rep, err := f.verify(join(f.lines()), nil)
		if err != nil {
			t.Fatalf("Verify with trusted_until V + 300: %v", err)
		}
		if rep.BundleVersion != 3 {
			t.Fatalf("the report names bundle version %d, want 3", rep.BundleVersion)
		}
	})
}

// TestVerifySwitch (03-12e): audit verify re-derives a switch from the
// export alone. The key a switch activates must have been logged as next
// (the shared chain rule, ErrVersionChain); the binding counts every leaf
// kind that carries a certificate, carried ones included; the upper bound
// is the signer's with the install leaf's time as its clock; a bundle with
// a CA entry that is not active may not be issued after its install leaf's
// time plus 300 s, which no log of active entries only is held to; and an
// entry already draining is not bound again at a later install. The leaf
// times of the clock cases are weeks in the past, so a verifier that reads
// the wall clock instead of the leaf time fails them.
func TestVerifySwitch(t *testing.T) {
	past := time.Now().UTC().Add(-21 * 24 * time.Hour).Truncate(time.Second)
	now := time.Now().UTC().Truncate(time.Second)
	const userTTL = 43200 // the fixture policy's user max_ttl_seconds
	const day = 24 * 3600 * 1_000_000
	verified := func(t *testing.T, f *fixture, version uint64) {
		t.Helper()
		rep, err := f.verify(join(f.lines()), nil)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if rep.BundleVersion != version {
			t.Fatalf("the report names bundle version %d, want %d", rep.BundleVersion, version)
		}
	}
	// refusal requires Verify to refuse f's log with an error holding every
	// one of want, and returns it; refusedWith drops it.
	refusal := func(t *testing.T, f *fixture, want ...string) error {
		t.Helper()
		_, err := f.verify(join(f.lines()), nil)
		if err == nil {
			t.Fatalf("Verify accepted the log, want a refusal holding %q", want)
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Fatalf("Verify: %v, want it to hold %q", err, w)
			}
		}
		return err
	}
	refusedWith := func(t *testing.T, f *fixture, want ...string) {
		t.Helper()
		_ = refusal(t, f, want...)
	}
	t.Run("switch_activating_unlogged_key_refused", func(t *testing.T) {
		f, g := initFixture(t, nil)
		k := newSigner(t, "ed25519")
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, k.PublicKey()))
		issued := unixAt(t, mustBundle(t, g).IssuedAt)
		// Generation 2 is logged but was never next: the switch skips the
		// add-next step.
		bad := f.successor(g, func(b *trust.Bundle) {
			b.CAs = slices.Clone(b.CAs)
			b.CAs[0].State = "draining"
			b.CAs[0].TrustedUntil = time.Unix(int64(issued+userTTL+300), 0).UTC().Format(trust.TimeFormat) //nolint:gosec // G115: a test time
			e := trust.CAEntry{Role: trust.RoleUser, Key: trust.FormatKey(k.PublicKey()), Alg: k.PublicKey().Type(), Custody: "agent", State: "active", Generation: 2}
			b.CAs = slices.Insert(b.CAs, 1, e)
		})
		f.addBundle(f.signDocs(bad, f.policy(), f.root))
		err := refusal(t, f, "CA user generation")
		if !errors.Is(err, trust.ErrVersionChain) {
			t.Fatalf("Verify: %v, want trust.ErrVersionChain from the shared chain rule", err)
		}
	})
	t.Run("switch_activating_logged_key_ok", func(t *testing.T) {
		f, v2, c := switchLog(t, now)
		f.addBundle(f.switchBundle(v2, c.ValidBefore+300))
		verified(t, f, 3)
	})
	t.Run("drain_binding_violated_refused", func(t *testing.T) {
		f, v2, c := switchLog(t, now)
		f.addBundle(f.switchBundle(v2, c.ValidBefore+299))
		refusedWith(t, f, "drain_window_too_short", fmt.Sprintf("serial %d", c.Serial))
	})
	t.Run("carried_certificate_counts", func(t *testing.T) {
		f, v2, c := switchLogWith(t, now, nil, auditInstallationID)
		rf := &revokeFixture{fixture: f}
		// A day later a recovery carries a lost certificate of generation 1,
		// revoked, valid an hour past then: past every issue leaf's.
		rf.micros += day
		lost := rf.lostCert(rf.serial + 1000)
		if lost.ValidBefore <= c.ValidBefore {
			t.Fatalf("the carried certificate (valid before %d) does not outlive the logged one (%d)", lost.ValidBefore, c.ValidBefore)
		}
		rf.recover(nil, []wire.RecoveredCertificate{{Cert: lost.Marshal(), Revoke: true}}, nil)
		rf.publish(func(o *publishOpts) { o.bundle = 2 })
		rf.addBundle(rf.switchBundle(v2, c.ValidBefore+300))
		refusedWith(t, rf.fixture, "drain_window_too_short", fmt.Sprintf("serial %d", lost.Serial))
	})
	t.Run("login_certificate_counts", func(t *testing.T) {
		lf := newLoginFixture(t, true)
		lf.addDirectory(lf.directory(nil), nil)
		k := newSigner(t, "ed25519")
		lf.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, k.PublicKey()))
		lf.installSuccessor(withNext(k.PublicKey(), 2))
		// A day later a login_issue leaf records the only certificate of
		// generation 1; the switch's floor is a day earlier.
		lf.micros += day
		lf.serial = lf.micros
		l := lf.addLogin(nil, nil)
		floor := unixAt(t, mustBundle(t, lf.docs).IssuedAt) + userTTL + 300
		lf.addBundle(lf.switchBundle(lf.docs, floor))
		refusedWith(t, lf.fixture, "drain_window_too_short", fmt.Sprintf("serial %d", l.serial))
	})
	// upperBound is a switch log in the past whose switch leaf is a day
	// after its last leaf, on the whole second at, and the bound the signer
	// computes there: at + the user max TTL (above the logged certificate's
	// ValidBefore) + 300 + 7 d + 300.
	upperBound := func(t *testing.T) (*fixture, docs, uint64) {
		f, v2, c := switchLog(t, past)
		at := f.micros/1_000_000 + 24*3600
		f.alignLeaf(at)
		if at+userTTL <= c.ValidBefore {
			t.Fatal("the logged certificate sets the bound; the case needs the leaf time to")
		}
		return f, v2, at + userTTL + 300 + 7*24*3600 + 300
	}
	t.Run("upper_bound_violated_refused", func(t *testing.T) {
		f, v2, bound := upperBound(t)
		f.addBundle(f.switchBundle(v2, bound+1))
		refusedWith(t, f, "drain_window_too_long", "above the latest acceptable "+time.Unix(int64(bound), 0).UTC().Format(trust.TimeFormat)) //nolint:gosec // G115: a test time
	})
	t.Run("upper_bound_at_limit_ok", func(t *testing.T) {
		f, v2, bound := upperBound(t)
		f.addBundle(f.switchBundle(v2, bound))
		verified(t, f, 3)
	})
	// lateSwitch is a switch log in the past whose switch, issued at the
	// switch leaf's whole-second time plus late seconds, ends trust at its
	// floor; it returns the switch leaf's time.
	lateSwitch := func(t *testing.T, late uint64) (*fixture, uint64) {
		f, v2, _ := switchLog(t, past)
		at := f.micros/1_000_000 + 10
		us := f.alignLeaf(at)
		issued := at + late
		f.addBundle(f.switchBundleWith(v2, issued+userTTL+300, func(b *trust.Bundle) {
			b.IssuedAt = time.Unix(int64(issued), 0).UTC().Format(trust.TimeFormat) //nolint:gosec // G115: a test time
		}))
		return f, us
	}
	t.Run("issued_at_after_install_leaf_refused", func(t *testing.T) {
		f, us := lateSwitch(t, 301)
		refusedWith(t, f, "issued_at_after_install_leaf", "trust bundle v3",
			"after its install entry's time "+time.UnixMicro(int64(us)).UTC().Format(time.RFC3339Nano)+" plus 300 s") //nolint:gosec // G115: a test time
		f, _ = lateSwitch(t, 300)
		verified(t, f, 3)
	})
	t.Run("issued_at_rule_applies_to_next_bundles", func(t *testing.T) {
		f := newBareFixtureAt(t, "ed25519", past)
		gb := f.genesis()
		gb.IssuedAt = past.Format(trust.TimeFormat)
		g := f.signDocs(gb, f.policy(), f.root)
		f.addBundle(g)
		k := newSigner(t, "ed25519")
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, k.PublicKey()))
		at := f.micros/1_000_000 + 10
		f.alignLeaf(at)
		v2 := f.successor(g, func(b *trust.Bundle) {
			withNext(k.PublicKey(), 2)(b)
			b.IssuedAt = time.Unix(int64(at+301), 0).UTC().Format(trust.TimeFormat) //nolint:gosec // G115: a test time
		})
		f.addBundle(f.signDocs(v2, f.policy(), f.root))
		refusedWith(t, f, "issued_at_after_install_leaf", "trust bundle v2")
	})
	t.Run("issued_at_rule_not_retroactive", func(t *testing.T) {
		// A log of active entries only, from a ceremony machine whose clock
		// ran a month ahead of the signer's.
		f := newBareFixtureAt(t, "ed25519", past)
		gb := f.genesis()
		gb.IssuedAt = past.Add(30 * 24 * time.Hour).Format(trust.TimeFormat)
		g := f.signDocs(gb, f.policy(), f.root)
		f.addBundle(g)
		f.addIssue()
		v2 := f.successor(g, func(b *trust.Bundle) { b.IssuedAt = past.Add(31 * 24 * time.Hour).Format(trust.TimeFormat) })
		f.addBundle(f.signDocs(v2, f.policy(), f.root))
		f.addIssue()
		verified(t, f, 2)
	})
	t.Run("issue_after_switch_by_draining_refused", func(t *testing.T) {
		f, v2, c := switchLog(t, now)
		f.addBundle(f.switchBundle(v2, c.ValidBefore+300))
		f.addIssue() // signed by f.ca, generation 1, now draining
		refusedWith(t, f, "not by the role's active CA")
	})
	t.Run("second_switch_while_draining_ok", func(t *testing.T) {
		f, v2, c := switchLog(t, now)
		v3 := f.switchBundle(v2, c.ValidBefore+300)
		f.addBundle(v3)
		v4 := f.addNext(v3, 3)
		floor := unixAt(t, mustBundle(t, v4).IssuedAt) + userTTL + 300
		f.addBundle(f.switchBundle(v4, floor))
		verified(t, f, 5)
	})
	t.Run("second_switch_after_recovery_carried_certificate_ok", func(t *testing.T) {
		f, v2, c := switchLogWith(t, now, nil, auditInstallationID)
		rf := &revokeFixture{fixture: f}
		end := c.ValidBefore + 300
		v3 := rf.switchBundle(v2, end)
		rf.addBundle(v3)
		// After the switch a recovery carries a revoked certificate of the
		// draining generation 1 that is valid past its trusted_until minus
		// 300 s (RC-04).
		rf.micros += day / 2
		lost := rf.lostCert(rf.serial + 1000)
		if lost.ValidBefore <= end-300 {
			t.Fatalf("the carried certificate (valid before %d) does not outlive trusted_until %d minus 300 s", lost.ValidBefore, end)
		}
		rf.recover(nil, []wire.RecoveredCertificate{{Cert: lost.Marshal(), Revoke: true}}, nil)
		rf.publish(func(o *publishOpts) { o.bundle = 3 })
		v4 := rf.addNext(v3, 3)
		floor := unixAt(t, mustBundle(t, v4).IssuedAt) + userTTL + 300
		rf.addBundle(rf.switchBundle(v4, floor))
		verified(t, rf.fixture, 5)
	})
	t.Run("trusted_until_before_epoch_refused", func(t *testing.T) {
		f, v2, _ := switchLog(t, now)
		f.addBundle(f.switchBundleWith(v2, 0, func(b *trust.Bundle) {
			for i := range b.CAs {
				if b.CAs[i].State == "draining" {
					b.CAs[i].TrustedUntil = "1969-12-31T23:59:59Z"
				}
			}
		}))
		err := refusal(t, f, "the switch floor cannot be computed")
		if !errors.Is(err, trust.ErrVersionChain) {
			t.Fatalf("Verify: %v, want trust.ErrVersionChain from the shared chain rule", err)
		}
	})
	t.Run("install_without_leaf_time_fails_closed", func(t *testing.T) {
		// install, which has no leaf time, must refuse a bundle that the
		// leaf-time checks refuse at some leaf time: here a ceremony-1
		// bundle with a next entry, issued now. The anchor holds the
		// logged generation, so no other check can refuse it.
		f := newBareFixtureAt(t, "ed25519", now)
		g := f.signDocs(f.genesis(), f.policy(), f.root)
		opts := Options{Pins: f.pins(), Threshold: 1}
		var a anchor
		if err := a.install(installBody(g), opts); err != nil {
			t.Fatalf("install of the genesis bundle: %v", err)
		}
		k := newSigner(t, "ed25519")
		gen, err := tlog.DecodeCAGenerationBody(caGenBody(t, "user", 2, k.PublicKey()))
		if err != nil {
			t.Fatal(err)
		}
		if err := a.addGeneration(gen); err != nil {
			t.Fatal(err)
		}
		v2 := f.signDocs(f.successor(g, withNext(k.PublicKey(), 2)), f.policy(), f.root)
		if err := a.install(installBody(v2), opts); err == nil || !strings.Contains(err.Error(), "issued_at_after_install_leaf") {
			t.Fatalf("install of a next bundle without a leaf time: %v, want issued_at_after_install_leaf", err)
		}
	})
}

// mustBundle parses the bundle of d (03-12e).
func mustBundle(t testing.TB, d docs) *trust.Bundle {
	t.Helper()
	b, err := trust.ParseBundle(d.bundle)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// installBody is the bundle_install body of d (03-12e).
func installBody(d docs) *tlog.BundleInstallBody {
	return &tlog.BundleInstallBody{BundleVersion: d.version, Bundle: d.bundle, BundleSigs: d.bundleSigs, Policy: d.policy, PolicySigs: d.policySigs}
}

// userEmergency is the edit of the user emergency (03-13): on a clone of
// the CA list, the user entry of generation 1 becomes retired and a user
// entry of generation 2 with key k, active, custody agent, follows it.
func userEmergency(k ssh.PublicKey) func(*trust.Bundle) {
	return func(b *trust.Bundle) {
		b.CAs = slices.Clone(b.CAs)
		at := slices.IndexFunc(b.CAs, func(c trust.CAEntry) bool { return c.Role == trust.RoleUser && c.Generation == 1 })
		b.CAs[at].State = "retired"
		e := trust.CAEntry{Role: trust.RoleUser, Key: trust.FormatKey(k), Alg: k.Type(), Custody: "agent", State: "active", Generation: 2}
		b.CAs = slices.Insert(b.CAs, at+1, e)
	}
}

// TestVerifyEmergency (03-13): audit verify accepts an emergency install
// whose new active key is a logged generation and refuses one whose key
// the log never recorded, with or without a ca_init entry; it accepts a key
// revocation of a retired or draining CA key, and of a logged generation
// the bundle names retired, and refuses one of an active or next CA key
// and of a logged generation no bundle names retired or draining, as the
// signer does (krl.UnrevocableKeys); a retired CA key is still refused as a
// machine or probe key (krl.InstallationKeys); and a ca_generation whose key
// an earlier revoke entry revoked by key is refused (rotation_key_revoked),
// while one of another key verifies.
func TestVerifyEmergency(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	verified := func(t *testing.T, f *fixture, version uint64) {
		t.Helper()
		rep, err := f.verify(join(f.lines()), nil)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if rep.BundleVersion != version {
			t.Fatalf("the report names bundle version %d, want %d", rep.BundleVersion, version)
		}
	}
	// refusal requires Verify to refuse f's log with an error holding every
	// one of want, and returns it; refusedWith drops it.
	refusal := func(t *testing.T, f *fixture, want ...string) error {
		t.Helper()
		_, err := f.verify(join(f.lines()), nil)
		if err == nil {
			t.Fatalf("Verify accepted the log, want a refusal holding %q", want)
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Fatalf("Verify: %v, want it to hold %q", err, w)
			}
		}
		return err
	}
	refusedWith := func(t *testing.T, f *fixture, want ...string) {
		t.Helper()
		_ = refusal(t, f, want...)
	}
	// freshInstall is emergencyLog with generation 2 of the user CA, key k,
	// logged and the user emergency installed as v2.
	freshInstall := func(t *testing.T, k ssh.PublicKey) *revokeFixture {
		t.Helper()
		rf, d := emergencyLog(t)
		f := rf.fixture
		f.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, k))
		f.addBundle(f.signDocs(f.successor(d, userEmergency(k)), f.policy(), f.root))
		return rf
	}
	revokeKey := func(rf *revokeFixture, k []byte) {
		rf.t.Helper()
		rf.revoke(&wire.RevokeRequest{Target: wire.TargetKey, Key: k}, []tlog.RevokedEntry{{Kind: tlog.RevokedKey, Key: k}}, nil)
	}
	publish := func(rf *revokeFixture, bundle uint64) {
		rf.t.Helper()
		rf.publish(func(o *publishOpts) { o.bundle = bundle })
	}
	t.Run("fresh_install_verifies", func(t *testing.T) {
		rf := freshInstall(t, newSigner(t, "ed25519").PublicKey())
		verified(t, rf.fixture, 2)
	})
	t.Run("fresh_unlogged_refused", func(t *testing.T) {
		rf, d := emergencyLog(t)
		f := rf.fixture
		f.addBundle(f.signDocs(f.successor(d, userEmergency(newSigner(t, "ed25519").PublicKey())), f.policy(), f.root))
		refusedWith(t, f, "its active CA entry user (generation 2", "is no generation the log records")
	})
	t.Run("fresh_unlogged_no_ca_init_refused", func(t *testing.T) {
		rf, d := noInitLog(t)
		f := rf.fixture
		f.addBundle(f.signDocs(f.successor(d, userEmergency(newSigner(t, "ed25519").PublicKey())), f.policy(), f.root))
		refusedWith(t, f, "its active CA entry user (generation 2", "is no generation the log records")
	})
	t.Run("no_ca_init_generation_one_verifies", func(t *testing.T) {
		rf, d := noInitLog(t)
		rf.addNext(d, 2)
		verified(t, rf.fixture, 2)
	})
	// revokedMadeActive revokes a fresh key by key, publishes the KRL and
	// installs the user emergency that makes that key active with no
	// ca_generation of it; the install is refused, with or without a
	// ca_init entry, because the active entry is above generation 1 and no
	// generation the log records.
	revokedMadeActive := func(t *testing.T, rf *revokeFixture, d docs) {
		t.Helper()
		f := rf.fixture
		k := newSigner(t, "ed25519").PublicKey()
		revokeKey(rf, k.Marshal())
		publish(rf, 1)
		f.addBundle(f.signDocs(f.successor(d, userEmergency(k)), f.policy(), f.root))
		refusedWith(t, f, "its active CA entry user (generation 2", "is no generation the log records")
	}
	t.Run("revoked_key_made_active_no_ca_init_refused", func(t *testing.T) {
		rf, d := noInitLog(t)
		revokedMadeActive(t, rf, d)
	})
	t.Run("revoked_key_made_active_refused", func(t *testing.T) {
		rf, d := emergencyLog(t)
		revokedMadeActive(t, rf, d)
	})
	t.Run("revoke_retired_ca_key_verifies", func(t *testing.T) {
		rf := freshInstall(t, newSigner(t, "ed25519").PublicKey())
		revokeKey(rf, rf.ca.PublicKey().Marshal())
		publish(rf, 2)
		verified(t, rf.fixture, 2)
	})
	t.Run("revoke_new_active_key_refused", func(t *testing.T) {
		k := newSigner(t, "ed25519").PublicKey()
		rf := freshInstall(t, k)
		revokeKey(rf, k.Marshal())
		publish(rf, 2)
		refusedWith(t, rf.fixture, "key_is_ca_of_this_installation")
	})
	t.Run("revoke_draining_ca_key_verifies", func(t *testing.T) {
		f, v2, c := switchLogWith(t, now, nil, auditInstallationID)
		rf := &revokeFixture{fixture: f}
		rf.addBundle(rf.switchBundle(v2, c.ValidBefore+300))
		revokeKey(rf, rf.ca.PublicKey().Marshal())
		publish(rf, 3)
		verified(t, rf.fixture, 3)
	})
	t.Run("revoke_prepared_key_refused", func(t *testing.T) {
		rf, _ := emergencyLog(t)
		p := newSigner(t, "ed25519").PublicKey()
		rf.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, p))
		revokeKey(rf, p.Marshal())
		publish(rf, 1)
		refusedWith(t, rf.fixture, "key_is_ca_of_this_installation", "logged CA key generation")
	})
	t.Run("revoke_prepared_key_named_retired_verifies", func(t *testing.T) {
		rf, d := emergencyLog(t)
		f := rf.fixture
		v2 := f.addNext(d, 2)
		v3 := mustBundle(t, v2)
		v3.Version, v3.Prev = 3, trust.SHA256Hex(v2.bundle)
		v3.CAs = slices.Clone(v3.CAs)
		at := slices.IndexFunc(v3.CAs, func(c trust.CAEntry) bool { return c.Role == trust.RoleUser && c.State == "next" })
		v3.CAs[at].State = "retired"
		p, err := trust.ParseKey(v3.CAs[at].Key)
		if err != nil {
			t.Fatal(err)
		}
		f.addBundle(f.signDocs(v3, f.policy(), f.root))
		revokeKey(rf, p.Marshal())
		publish(rf, 3)
		verified(t, f, 3)
	})
	t.Run("revoke_next_ca_key_refused", func(t *testing.T) {
		rf, d := emergencyLog(t)
		v2 := rf.addNext(d, 2)
		b := mustBundle(t, v2)
		p, err := trust.ParseKey(b.CAs[slices.IndexFunc(b.CAs, func(c trust.CAEntry) bool { return c.Role == trust.RoleUser && c.State == "next" })].Key)
		if err != nil {
			t.Fatal(err)
		}
		revokeKey(rf, p.Marshal())
		publish(rf, 2)
		refusedWith(t, rf.fixture, "key_is_ca_of_this_installation")
	})
	t.Run("retired_ca_key_machine_refused", func(t *testing.T) {
		mf := newMachineFixture(t)
		k := newSigner(t, "ed25519").PublicKey()
		mf.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, k))
		mf.installSuccessor(userEmergency(k))
		mf.machines = append(mf.machines, directory.Machine{Name: "olduser", Key: trust.FormatKey(mf.ca.PublicKey()), Roles: []string{"deploy"},
			MaxTTLSeconds: 3600, Status: directory.StatusActive})
		mf.publish()
		mf.addMachine(mf.ca, nil, nil, nil)
		mf.wantFail(t, "machine_key_unusable")
	})
	t.Run("retired_ca_key_probe_refused", func(t *testing.T) {
		pf := newProbeFixture(t)
		k := newSigner(t, "ed25519").PublicKey()
		pf.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, k))
		pf.installSuccessor(userEmergency(k))
		pf.addProbe(pf.key, false, func(p *probeIssue) { p.req.ProbeKey, p.probePoPKey = pf.ca.PublicKey().Marshal(), pf.ca }, nil, nil)
		pf.wantFail(t, "probe_key_unusable")
	})
	t.Run("prepare_revoked_key_refused", func(t *testing.T) {
		// K is no key of the installation and no logged generation, so the
		// revocation verifies; the generation of K logged after it does not.
		rf, _ := emergencyLog(t)
		k := newSigner(t, "ed25519").PublicKey()
		revokeKey(rf, k.Marshal())
		publish(rf, 1)
		rf.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, k))
		refusedWith(t, rf.fixture, "rotation_key_revoked")
	})
	t.Run("prepare_other_key_verifies", func(t *testing.T) {
		rf, _ := emergencyLog(t)
		revokeKey(rf, newSigner(t, "ed25519").PublicKey().Marshal())
		publish(rf, 1)
		rf.add(tlog.KindCAGeneration, caGenBody(t, "user", 2, newSigner(t, "ed25519").PublicKey()))
		verified(t, rf.fixture, 1)
	})
}
