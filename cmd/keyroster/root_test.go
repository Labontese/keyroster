package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/Labontese/keyroster/internal/rootceremony"
	"github.com/Labontese/keyroster/internal/sshsig"
	"github.com/Labontese/keyroster/internal/trust"
)

// useKeyring routes the CLI's ssh-agent connection to an in-memory keyring
// served over net.Pipe, so the ceremony runs on every OS without a socket.
func useKeyring(t *testing.T, keys ...ed25519.PrivateKey) {
	t.Helper()
	keyring := agent.NewKeyring()
	for _, k := range keys {
		if err := keyring.Add(agent.AddedKey{PrivateKey: k}); err != nil {
			t.Fatal(err)
		}
	}
	prev := dialAgent
	dialAgent = func() (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			_ = agent.ServeAgent(keyring, server)
			_ = server.Close()
		}()
		return client, nil
	}
	t.Cleanup(func() { dialAgent = prev })
}

// ceremony holds the input files of a root signing.
type ceremony struct {
	dir, caPubkeys, policy, roots, out string
	rootKeys                           []ed25519.PrivateKey
	caKeys                             map[string]*ecdsa.PrivateKey // by ca-pubkeys role
}

// newCeremony writes a genesis policy (via keyroster root genesis-policy),
// ca-pubkeys.json with fresh P-256 keys, and roots.pub with n fresh
// Ed25519 software roots.
func newCeremony(t *testing.T, n int) *ceremony {
	t.Helper()
	c := newCeremonyInputs(t)
	var roots bytes.Buffer
	for range n {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := ssh.NewPublicKey(priv.Public())
		if err != nil {
			t.Fatal(err)
		}
		roots.WriteString(trust.FormatKey(pub) + " custody=software\n")
		c.rootKeys = append(c.rootKeys, priv)
	}
	writeTestFile(t, c.roots, roots.Bytes())
	return c
}

// newCeremonyInputs writes the genesis policy and ca-pubkeys.json; roots.pub
// is left to the caller.
func newCeremonyInputs(t *testing.T) *ceremony {
	t.Helper()
	dir := t.TempDir()
	c := &ceremony{
		dir:       dir,
		caPubkeys: filepath.Join(dir, "ca-pubkeys.json"),
		policy:    filepath.Join(dir, "genesis-policy.json"),
		roots:     filepath.Join(dir, "roots.pub"),
		out:       filepath.Join(dir, "out"),
		caKeys:    map[string]*ecdsa.PrivateKey{},
	}
	_, adminPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	adminPub, err := ssh.NewPublicKey(adminPriv.Public())
	if err != nil {
		t.Fatal(err)
	}
	adminFile := filepath.Join(dir, "alice.pub")
	writeTestFile(t, adminFile, ssh.MarshalAuthorizedKey(adminPub))
	if code, _, stderr := run(t, "root", "genesis-policy", "--admin", "alice="+adminFile, "--out", c.policy); code != 0 {
		t.Fatalf("genesis-policy exit %d: %s", code, stderr)
	}

	cas := &trust.CAPubKeys{}
	for _, role := range trust.CAPubKeyRoles {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := ssh.NewPublicKey(priv.Public())
		if err != nil {
			t.Fatal(err)
		}
		cas.Keys = append(cas.Keys, trust.CAPubKey{Role: role, Key: trust.FormatKey(pub), Alg: pub.Type(), Custody: "tpm"})
		c.caKeys[role] = priv
	}
	data, err := cas.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, c.caPubkeys, data)
	return c
}

func (c *ceremony) fingerprint(t *testing.T, i int) string {
	t.Helper()
	pub, err := ssh.NewPublicKey(c.rootKeys[i].Public())
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(pub)
}

func (c *ceremony) sign(t *testing.T, threshold string, root int, extra ...string) (int, string, string) {
	t.Helper()
	args := []string{"root", "sign", "--ca-pubkeys", c.caPubkeys, "--policy", c.policy, "--roots", c.roots,
		"--threshold", threshold, "--out-dir", c.out, "--agent-key", c.fingerprint(t, root)}
	return run(t, append(args, extra...)...)
}

func (c *ceremony) verify(t *testing.T, threshold string, pins ...string) (int, string, string) {
	t.Helper()
	args := []string{"trust", "verify", "--threshold", threshold,
		"--bundle", filepath.Join(c.out, "bundle.json"), "--policy", filepath.Join(c.out, "policy.json")}
	for _, p := range pins {
		args = append(args, "--pin", p)
	}
	return run(t, args...)
}

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := dispatch(context.Background(), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil { //nolint:gosec // G703: a path inside the test's TempDir
		t.Fatal(err)
	}
}

// TestRootSignTrustVerifyRoundTrip runs the whole ceremony in process:
// genesis-policy, root sign with an agent-held root (hash-prefix
// confirmation on stdin), trust verify against the pinned fingerprint, a
// one-byte tamper refused, and stock ssh-keygen accepting the signatures.
func TestRootSignTrustVerifyRoundTrip(t *testing.T) {
	c := newCeremony(t, 1)
	useKeyring(t, c.rootKeys...)
	fixed := time.Date(2026, 10, 5, 7, 0, 0, 0, time.UTC)
	prevNow := ceremonyNow
	ceremonyNow = func() time.Time { return fixed }
	t.Cleanup(func() { ceremonyNow = prevNow })

	// A wrong confirmation signs nothing but leaves the bundle to inspect.
	code, _, stderr := c.sign(t, "1", 0, "--confirm", "00000000")
	if code != 1 || !strings.Contains(stderr, "nothing was signed") {
		t.Fatalf("wrong confirmation: exit %d, stderr %q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(c.out, "bundle.json.sigs")); !os.IsNotExist(err) {
		t.Fatalf("a signature file exists after a refused confirmation (stat error %v)", err)
	}
	bundle, err := os.ReadFile(filepath.Join(c.out, "bundle.json")) //nolint:gosec // G304: test file
	if err != nil {
		t.Fatal(err)
	}
	if b, err := trust.ParseBundle(bundle); err != nil || b.IssuedAt != "2026-10-05T07:00:00Z" {
		t.Fatalf("bundle.json: %v (issued_at %v)", err, b)
	}
	hash := trust.SHA256Hex(bundle)

	// The operator types the hash prefix on stdin.
	prevIn := ceremonyInput
	ceremonyInput = strings.NewReader(hash[:8] + "\n")
	t.Cleanup(func() { ceremonyInput = prevIn })
	code, stdout, stderr := c.sign(t, "1", 0)
	if code != 0 {
		t.Fatalf("root sign exit %d: %s", code, stderr)
	}
	if !strings.Contains(stderr, "SOFTWARE ROOT:") {
		t.Fatalf("an --agent-key root labelled custody=software signed without the SOFTWARE ROOT banner:\n%s", stderr)
	}
	for _, want := range []string{"Bundle SHA-256: " + hash, "SOFTWARE ROOT", c.fingerprint(t, 0)} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("root sign output lacks %q:\n%s", want, stdout)
		}
	}

	// Signing twice with the same root is refused.
	if code, _, stderr := c.sign(t, "1", 0, "--confirm", hash[:8]); code != 1 || !strings.Contains(stderr, "already holds a signature") {
		t.Fatalf("second signature by the same root: exit %d, stderr %q", code, stderr)
	}

	code, stdout, stderr = c.verify(t, "1", c.fingerprint(t, 0))
	if code != 0 {
		t.Fatalf("trust verify exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "OK: 1 of 1 pinned roots signed both documents (bundle 1, policy 1, threshold 1)") {
		t.Fatalf("trust verify output:\n%s", stdout)
	}

	// Stock ssh-keygen accepts both signatures under their namespaces.
	if keygen := sshKeygenOracle(t); keygen != "" {
		pub, err := ssh.NewPublicKey(c.rootKeys[0].Public())
		if err != nil {
			t.Fatal(err)
		}
		allowed := filepath.Join(c.dir, "allowed_signers")
		writeTestFile(t, allowed, append([]byte("root "), ssh.MarshalAuthorizedKey(pub)...))
		for _, doc := range []struct{ file, ns string }{{"bundle.json", trust.NamespaceBundle}, {"policy.json", trust.NamespacePolicy}} {
			msg, err := os.ReadFile(filepath.Join(c.out, doc.file)) //nolint:gosec // G304: test file
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(keygen, "-Y", "verify", "-f", allowed, "-I", "root", "-n", doc.ns, "-s", filepath.Join(c.out, doc.file+".sigs")) //nolint:gosec // G204: test oracle
			cmd.Stdin = bytes.NewReader(msg)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("ssh-keygen -Y verify %s: %v\n%s", doc.file, err, out)
			}
		}
	}

	// One changed byte in bundle.json (a still-valid issued_at) breaks the
	// signature, and verification fails.
	tampered := bytes.Clone(bundle)
	i := bytes.Index(tampered, []byte("T07:00:00Z")) + len("T07:00:0")
	tampered[i] = '1'
	writeTestFile(t, filepath.Join(c.out, "bundle.json"), tampered)
	if code, _, stderr := c.verify(t, "1", c.fingerprint(t, 0)); code != 1 || !strings.Contains(stderr, "threshold not met") {
		t.Fatalf("trust verify of a tampered bundle: exit %d, want 1 for a missing signature (stderr %q)", code, stderr)
	}
}

// TestRootSignTwoOfTwoRoundTrip checks a threshold-2 ceremony: one root's
// signature is not enough, both are.
func TestRootSignTwoOfTwoRoundTrip(t *testing.T) {
	c := newCeremony(t, 2)
	useKeyring(t, c.rootKeys...)
	pins := []string{c.fingerprint(t, 0), c.fingerprint(t, 1)}

	code, _, stderr := c.sign(t, "2", 0, "--confirm", "00000000")
	if code != 1 {
		t.Fatalf("expected the wrong confirmation to fail: %s", stderr)
	}
	bundle, err := os.ReadFile(filepath.Join(c.out, "bundle.json")) //nolint:gosec // G304: test file
	if err != nil {
		t.Fatal(err)
	}
	prefix := trust.SHA256Hex(bundle)[:8]
	if code, _, stderr := c.sign(t, "2", 0, "--confirm", prefix); code != 0 {
		t.Fatalf("first root sign: exit %d: %s", code, stderr)
	}
	if code, _, stderr := c.verify(t, "2", pins...); code != 1 || !strings.Contains(stderr, "threshold not met") {
		t.Fatalf("verify with 1 of 2 signatures: exit %d, stderr %q", code, stderr)
	}
	if code, _, stderr := c.sign(t, "2", 1, "--confirm", prefix); code != 0 {
		t.Fatalf("second root sign: exit %d: %s", code, stderr)
	}
	code, stdout, stderr := c.verify(t, "2", pins...)
	if code != 0 || !strings.Contains(stdout, "OK: 2 of 2 pinned roots signed both documents (bundle 2, policy 2, threshold 2)") {
		t.Fatalf("verify with 2 of 2 signatures: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	// Pinning only one of the two roots does not match the bundle's root set.
	if code, _, stderr := c.verify(t, "1", pins[0]); code != 1 || !strings.Contains(stderr, "pinned root fingerprints do not match") {
		t.Fatalf("verify with a partial pin set: exit %d, stderr %q", code, stderr)
	}
}

// sshKeygenOracle returns ssh-keygen's path, or "" (test continues without
// the oracle step) when it is missing, unless KEYROSTER_REQUIRE_ORACLE=1
// (CI), where a missing oracle fails the test.
func sshKeygenOracle(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("ssh-keygen")
	if err != nil {
		if os.Getenv("KEYROSTER_REQUIRE_ORACLE") == "1" {
			t.Fatalf("ssh-keygen not found and KEYROSTER_REQUIRE_ORACLE=1: %v", err)
		}
		t.Logf("ssh-keygen not found; skipping the oracle step: %v", err)
		return ""
	}
	return p
}

// softwareRoot is a root created by keyroster root init.
type softwareRoot struct {
	path, pub, fingerprint, passphrase string
}

// passphraseFD returns, as a --passphrase-fd argument, the read end of a
// pipe that holds pass and a newline; the test owns and closes the pipe.
func passphraseFD(t *testing.T, pass string) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if _, err := w.WriteString(pass + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return strconv.FormatUint(uint64(r.Fd()), 10)
}

// initSoftwareRoot runs keyroster root init with pass on a pipe and checks
// its outputs: an armored age file (mode 0600 outside Windows), a .pub
// labelled custody=software, the fingerprint on stdout and the SOFTWARE
// ROOT banner on stderr.
func initSoftwareRoot(t *testing.T, dir, name, pass string) softwareRoot {
	t.Helper()
	r := softwareRoot{path: filepath.Join(dir, name+".age"), passphrase: pass}
	r.pub = r.path + ".pub"
	code, stdout, stderr := run(t, "root", "init", "--out", r.path, "--passphrase-fd", passphraseFD(t, pass))
	if code != 0 {
		t.Fatalf("root init %s: exit %d: %s", name, code, stderr)
	}
	if !strings.HasPrefix(stderr, "SOFTWARE ROOT:") || !strings.Contains(stderr, "docs/runbooks/root-ceremony.md") {
		t.Fatalf("root init stderr lacks the SOFTWARE ROOT banner:\n%s", stderr)
	}
	enc, err := os.ReadFile(r.path) //nolint:gosec // G304: test file
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(enc, []byte("-----BEGIN AGE ENCRYPTED FILE-----\n")) {
		t.Fatalf("%s does not start with the age armor header: %q", r.path, enc[:min(len(enc), 40)])
	}
	if bytes.Contains(enc, []byte("OPENSSH PRIVATE KEY")) {
		t.Fatalf("%s holds a plaintext private key", r.path)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(r.path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v, want 0600", r.path, st.Mode().Perm())
		}
	}
	pubLine, err := os.ReadFile(r.pub) //nolint:gosec // G304: test file
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(pubLine), " custody=software\n") {
		t.Fatalf("%s = %q, want a key line ending in custody=software", r.pub, pubLine)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(pubLine)
	if err != nil {
		t.Fatal(err)
	}
	r.fingerprint = ssh.FingerprintSHA256(pub)
	if strings.TrimSpace(stdout) != r.fingerprint {
		t.Fatalf("root init stdout = %q, want the fingerprint %s", stdout, r.fingerprint)
	}
	return r
}

// typeHashPrefix answers the next confirmation prompt with the hash prefix
// of the bundle.json that root sign has written by the time it asks.
func typeHashPrefix(t *testing.T, outDir string) {
	t.Helper()
	prev := ceremonyInput
	ceremonyInput = &hashPrefixReader{path: filepath.Join(outDir, "bundle.json")}
	t.Cleanup(func() { ceremonyInput = prev })
}

type hashPrefixReader struct {
	path string
	r    io.Reader
}

func (h *hashPrefixReader) Read(p []byte) (int, error) {
	if h.r == nil {
		data, err := os.ReadFile(h.path) //nolint:gosec // G304: test file
		if err != nil {
			return 0, err
		}
		h.r = strings.NewReader(trust.SHA256Hex(data)[:8] + "\n")
	}
	return h.r.Read(p)
}

// signWithKey runs root sign --key with the root's passphrase on a pipe.
func (c *ceremony) signWithKey(t *testing.T, threshold string, r softwareRoot, extra ...string) (int, string, string) {
	t.Helper()
	typeHashPrefix(t, c.out)
	args := []string{"root", "sign", "--ca-pubkeys", c.caPubkeys, "--policy", c.policy, "--roots", c.roots,
		"--threshold", threshold, "--out-dir", c.out, "--key", r.path, "--passphrase-fd", passphraseFD(t, r.passphrase)}
	return run(t, append(args, extra...)...)
}

// writeRoots concatenates the roots' .pub files into the ceremony's
// roots.pub.
func (c *ceremony) writeRoots(t *testing.T, roots ...softwareRoot) {
	t.Helper()
	var all []byte
	for _, r := range roots {
		data, err := os.ReadFile(r.pub) //nolint:gosec // G304: test file
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, data...)
	}
	writeTestFile(t, c.roots, all)
}

// TestSoftwareRoot runs the homelab ceremony end to end (D-10): two
// age-encrypted software roots from keyroster root init, root sign --key
// with root A at threshold 1, and trust verify pinning both roots. The
// subtests reuse the two roots (each scrypt run costs about a second, many
// more under the race detector) for the refusals and the 1-of-2 flow.
func TestSoftwareRoot(t *testing.T) {
	c := newCeremonyInputs(t)
	a := initSoftwareRoot(t, c.dir, "root-a", "correct horse battery staple A")
	b := initSoftwareRoot(t, c.dir, "root-b", "correct horse battery staple B")
	c.writeRoots(t, a, b)

	code, stdout, stderr := c.signWithKey(t, "1", a)
	if code != 0 {
		t.Fatalf("root sign --key: exit %d: %s", code, stderr)
	}
	if !strings.Contains(stderr, "SOFTWARE ROOT:") {
		t.Fatalf("root sign --key printed no SOFTWARE ROOT banner:\n%s", stderr)
	}
	for _, want := range []string{a.fingerprint, b.fingerprint, "custody=software", "signed "} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("root sign output lacks %q:\n%s", want, stdout)
		}
	}
	code, stdout, stderr = c.verify(t, "1", a.fingerprint, b.fingerprint)
	if code != 0 {
		t.Fatalf("trust verify: exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "OK: 1 of 2 pinned roots signed both documents (bundle 1, policy 1, threshold 1)") || !strings.Contains(stdout, "signed by root "+a.fingerprint) {
		t.Fatalf("trust verify output:\n%s", stdout)
	}

	sigsOf := func(t *testing.T, dir string) [2][]byte {
		t.Helper()
		var out [2][]byte
		for i, f := range []string{"bundle.json.sigs", "policy.json.sigs"} {
			data, err := os.ReadFile(filepath.Join(dir, f)) //nolint:gosec // G304: test file
			if err != nil {
				t.Fatal(err)
			}
			out[i] = data
		}
		return out
	}

	t.Run("wrong_passphrase", func(t *testing.T) {
		before := sigsOf(t, c.out)
		wrong := b
		wrong.passphrase = b.passphrase + "!"
		code, _, stderr := c.signWithKey(t, "1", wrong)
		if code != 1 || !strings.Contains(stderr, "nothing was signed") {
			t.Fatalf("wrong passphrase: exit %d, stderr %q", code, stderr)
		}
		if after := sigsOf(t, c.out); !bytes.Equal(after[0], before[0]) || !bytes.Equal(after[1], before[1]) {
			t.Fatal("a signature file changed after a wrong passphrase")
		}
	})

	t.Run("short_passphrase", func(t *testing.T) {
		path := filepath.Join(c.dir, "short.age")
		code, _, stderr := run(t, "root", "init", "--out", path, "--passphrase-fd", passphraseFD(t, strings.Repeat("x", 19)))
		if code != 1 || !strings.Contains(stderr, "at least 20") {
			t.Fatalf("19-character passphrase: exit %d, stderr %q", code, stderr)
		}
		for _, p := range []string{path, path + ".pub"} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Fatalf("%s exists after a refused init (stat error %v)", p, err)
			}
		}
	})

	t.Run("existing_output", func(t *testing.T) {
		before, err := os.ReadFile(a.path) //nolint:gosec // G304: test file
		if err != nil {
			t.Fatal(err)
		}
		code, _, stderr := run(t, "root", "init", "--out", a.path, "--passphrase-fd", passphraseFD(t, "a different passphrase entirely"))
		if code != 1 || !strings.Contains(stderr, "already exists") {
			t.Fatalf("init over an existing key: exit %d, stderr %q", code, stderr)
		}
		if after, err := os.ReadFile(a.path); err != nil || !bytes.Equal(after, before) { //nolint:gosec // G304: test file
			t.Fatalf("the existing key file changed (%v)", err)
		}
		// A leftover .pub alone also blocks init: the new key would get a
		// public key file that is not its own.
		orphan := filepath.Join(c.dir, "orphan.age")
		writeTestFile(t, orphan+".pub", []byte("left over\n"))
		if code, _, stderr := run(t, "root", "init", "--out", orphan, "--passphrase-fd", passphraseFD(t, "a different passphrase entirely")); code != 1 || !strings.Contains(stderr, "already exists") {
			t.Fatalf("init next to an existing .pub: exit %d, stderr %q", code, stderr)
		}
		if _, err := os.Lstat(orphan); !os.IsNotExist(err) {
			t.Fatalf("%s was created (stat error %v)", orphan, err)
		}
	})

	t.Run("custody_mismatch", func(t *testing.T) {
		// roots.pub claims hardware custody for root A, whose key is in
		// fact the software file: --key refuses to sign under that label.
		for _, custody := range []string{"piv", "fido"} {
			m := newCeremonyInputs(t)
			apub, err := os.ReadFile(a.pub) //nolint:gosec // G304: test file
			if err != nil {
				t.Fatal(err)
			}
			bpub, err := os.ReadFile(b.pub) //nolint:gosec // G304: test file
			if err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, m.roots, append([]byte(strings.Replace(string(apub), "custody=software", "custody="+custody, 1)), bpub...))
			code, _, stderr := m.signWithKey(t, "1", a)
			if code != 1 || !strings.Contains(stderr, "custody") {
				t.Fatalf("--key for a root declared custody=%s: exit %d, stderr %q", custody, code, stderr)
			}
			if custody != "fido" && !strings.Contains(stderr, "false custody label") {
				t.Fatalf("custody=%s refused for the wrong reason: %q", custody, stderr)
			}
			if _, err := os.Stat(filepath.Join(m.out, "bundle.json.sigs")); !os.IsNotExist(err) {
				t.Fatalf("custody=%s: a signature file exists (stat error %v)", custody, err)
			}
		}
	})

	t.Run("key_and_agent_key", func(t *testing.T) {
		base := []string{"root", "sign", "--ca-pubkeys", c.caPubkeys, "--policy", c.policy, "--roots", c.roots, "--threshold", "1", "--out-dir", c.out}
		for name, extra := range map[string][]string{
			"both":         {"--key", a.path, "--agent-key", a.fingerprint},
			"neither":      {},
			"fd_for_agent": {"--agent-key", a.fingerprint, "--passphrase-fd", "0"},
		} {
			before := sigsOf(t, c.out)
			code, _, stderr := run(t, append(append([]string{}, base...), extra...)...)
			if code != 2 {
				t.Fatalf("%s: exit %d, want a usage error (stderr %q)", name, code, stderr)
			}
			if after := sigsOf(t, c.out); !bytes.Equal(after[0], before[0]) || !bytes.Equal(after[1], before[1]) {
				t.Fatalf("%s: a signature file changed", name)
			}
		}
		if code, _, _ := run(t, "root", "init", "--out", filepath.Join(c.dir, "x.age"), "--passphrase", "a passphrase on the command line"); code != 2 {
			t.Fatalf("root init accepted a --passphrase flag: exit %d", code)
		}
	})

	t.Run("two_roots_both_sign", func(t *testing.T) {
		// The ceremony signs with root B too, proving its medium and
		// passphrase now rather than in an emergency (D-10).
		if code, _, stderr := c.signWithKey(t, "1", b); code != 0 {
			t.Fatalf("root sign --key B: exit %d: %s", code, stderr)
		}
		code, stdout, stderr := c.verify(t, "1", a.fingerprint, b.fingerprint)
		if code != 0 || !strings.Contains(stdout, "OK: 2 of 2 pinned roots signed both documents (bundle 2, policy 2, threshold 1)") {
			t.Fatalf("verify after both roots signed: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
		if code, _, stderr := c.signWithKey(t, "1", a); code != 1 || !strings.Contains(stderr, "already holds a signature") {
			t.Fatalf("second signature by root A: exit %d, stderr %q", code, stderr)
		}
	})

	t.Run("one_of_two_root_b_only", func(t *testing.T) {
		onlyB := *c
		onlyB.out = filepath.Join(c.dir, "out-b")
		if code, _, stderr := onlyB.signWithKey(t, "1", b); code != 0 {
			t.Fatalf("root sign --key B: exit %d: %s", code, stderr)
		}
		code, stdout, stderr := onlyB.verify(t, "1", a.fingerprint, b.fingerprint)
		if code != 0 || !strings.Contains(stdout, "OK: 1 of 2 pinned roots signed both documents (bundle 1, policy 1, threshold 1)") || !strings.Contains(stdout, "signed by root "+b.fingerprint) {
			t.Fatalf("a bundle signed by root B alone: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	})

	t.Run("unrelated_root_ignored", func(t *testing.T) {
		_, thirdPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		third, err := ssh.NewSignerFromKey(thirdPriv)
		if err != nil {
			t.Fatal(err)
		}
		thirdSign := func(t *testing.T, dir string) {
			t.Helper()
			for _, doc := range []struct{ file, ns string }{{"bundle.json", trust.NamespaceBundle}, {"policy.json", trust.NamespacePolicy}} {
				msg, err := os.ReadFile(filepath.Join(dir, doc.file)) //nolint:gosec // G304: test file
				if err != nil {
					t.Fatal(err)
				}
				sig, err := sshsig.Sign(rand.Reader, third, doc.ns, msg)
				if err != nil {
					t.Fatal(err)
				}
				if err := appendSignature(filepath.Join(dir, doc.file+".sigs"), sig); err != nil {
					t.Fatal(err)
				}
			}
		}
		thirdFP := ssh.FingerprintSHA256(third.PublicKey())

		// Next to root B's signature, the third key's is reported and ignored.
		dirB := filepath.Join(c.dir, "out-b")
		thirdSign(t, dirB)
		code, stdout, stderr := c.verifyIn(t, dirB, "1", a.fingerprint, b.fingerprint)
		if code != 0 || !strings.Contains(stdout, "OK: 1 of 2 pinned roots signed both documents (bundle 1, policy 1, threshold 1)") ||
			!strings.Contains(stdout, "ignored: bundle signature by non-pinned key "+thirdFP) {
			t.Fatalf("verify with an extra unrelated signature: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}

		// On its own, the third key's signature counts for nothing.
		dirC := filepath.Join(c.dir, "out-third")
		if err := os.MkdirAll(dirC, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"bundle.json", "policy.json"} {
			data, err := os.ReadFile(filepath.Join(dirB, f)) //nolint:gosec // G304: test file
			if err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, filepath.Join(dirC, f), data)
		}
		thirdSign(t, dirC)
		if code, _, stderr := c.verifyIn(t, dirC, "1", a.fingerprint, b.fingerprint); code != 1 || !strings.Contains(stderr, "threshold not met") {
			t.Fatalf("verify with only an unrelated signature: exit %d, stderr %q", code, stderr)
		}
	})
}

// verifyIn runs trust verify on the bundle and policy in dir.
func (c *ceremony) verifyIn(t *testing.T, dir, threshold string, pins ...string) (int, string, string) {
	t.Helper()
	other := *c
	other.out = dir
	return other.verify(t, threshold, pins...)
}

// TestRootSignRefusesRootAsAdmin (B-CR-01, KEY-07): root sign refuses a
// policy that lists one of the roots as an admin, before it writes anything
// into --out-dir.
func TestRootSignRefusesRootAsAdmin(t *testing.T) {
	c := newCeremony(t, 1)
	useKeyring(t, c.rootKeys...)
	pub, err := ssh.NewPublicKey(c.rootKeys[0].Public())
	if err != nil {
		t.Fatal(err)
	}
	rootFile := filepath.Join(c.dir, "root.pub")
	writeTestFile(t, rootFile, ssh.MarshalAuthorizedKey(pub))
	c.policy = filepath.Join(c.dir, "root-admin-policy.json")
	if code, _, stderr := run(t, "root", "genesis-policy", "--admin", "root="+rootFile, "--out", c.policy); code != 0 {
		t.Fatalf("genesis-policy exit %d: %s", code, stderr)
	}
	code, _, stderr := c.sign(t, "1", 0, "--confirm", "00000000")
	if code != 1 || !strings.Contains(stderr, "policy admin key equals a root key") || !strings.Contains(stderr, "nothing was written or signed") {
		t.Fatalf("root sign of a root-as-admin policy: exit %d, stderr %q", code, stderr)
	}
	if _, err := os.Stat(c.out); !os.IsNotExist(err) {
		t.Fatalf("--out-dir exists after the refusal (stat error %v)", err)
	}
}

// TestRootSignAppendsAfterMissingNewline (B-WR-02): a .sigs file whose last
// block lacks its newline still takes the next root's signature, and both
// signatures count.
func TestRootSignAppendsAfterMissingNewline(t *testing.T) {
	c := newCeremony(t, 2)
	useKeyring(t, c.rootKeys...)
	pins := []string{c.fingerprint(t, 0), c.fingerprint(t, 1)}
	if code, _, _ := c.sign(t, "2", 0, "--confirm", "00000000"); code != 1 {
		t.Fatal("expected the wrong confirmation to fail")
	}
	bundle, err := os.ReadFile(filepath.Join(c.out, "bundle.json")) //nolint:gosec // G304: test file
	if err != nil {
		t.Fatal(err)
	}
	prefix := trust.SHA256Hex(bundle)[:8]
	if code, _, stderr := c.sign(t, "2", 0, "--confirm", prefix); code != 0 {
		t.Fatalf("first root sign: exit %d: %s", code, stderr)
	}
	for _, f := range []string{"bundle.json.sigs", "policy.json.sigs"} {
		path := filepath.Join(c.out, f)
		data, err := os.ReadFile(path) //nolint:gosec // G304: test file
		if err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, path, bytes.TrimRight(data, "\n"))
	}
	if code, _, stderr := c.sign(t, "2", 1, "--confirm", prefix); code != 0 {
		t.Fatalf("second root sign: exit %d: %s", code, stderr)
	}
	if code, _, stderr := c.verify(t, "2", pins...); code != 0 {
		t.Fatalf("verify after appending to files without a final newline: exit %d, stderr %q", code, stderr)
	}
}

// TestAppendSignatureRefusesUnparseable (B-WR-02): appending to a file that
// does not parse as SSHSIG blocks is refused and the file is unchanged.
func TestAppendSignatureRefusesUnparseable(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(rand.Reader, s, trust.NamespaceBundle, []byte("doc"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.json.sigs")
	garbage := []byte("not a signature\n")
	writeTestFile(t, path, garbage)
	if err := appendSignature(path, sig); err == nil || !strings.Contains(err.Error(), "left unchanged") {
		t.Fatalf("appendSignature to an unparseable file = %v, want a refusal", err)
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, garbage) { //nolint:gosec // G304: test file
		t.Fatalf("file changed after the refusal: %q, %v", data, err)
	}
}

// TestRootSignRerunAfterPartialFailure (B-WR-03): when only the bundle
// signature was written (the policy append failed), a rerun with the same
// root signs only the policy; a further rerun is refused. Signature files
// are replaced atomically, with no temporary file left behind.
func TestRootSignRerunAfterPartialFailure(t *testing.T) {
	c := newCeremony(t, 1)
	useKeyring(t, c.rootKeys...)
	fp := c.fingerprint(t, 0)
	if code, _, _ := c.sign(t, "1", 0, "--confirm", "00000000"); code != 1 {
		t.Fatal("expected the wrong confirmation to fail")
	}
	bundle, err := os.ReadFile(filepath.Join(c.out, "bundle.json")) //nolint:gosec // G304: test file
	if err != nil {
		t.Fatal(err)
	}
	prefix := trust.SHA256Hex(bundle)[:8]
	if code, _, stderr := c.sign(t, "1", 0, "--confirm", prefix); code != 0 {
		t.Fatalf("first root sign: exit %d: %s", code, stderr)
	}
	if err := os.Remove(filepath.Join(c.out, "policy.json.sigs")); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := c.sign(t, "1", 0, "--confirm", prefix)
	if code != 0 {
		t.Fatalf("rerun after a missing policy signature: exit %d: %s", code, stderr)
	}
	for _, want := range []string{
		filepath.Join(c.out, "bundle.json.sigs") + " already holds a signature by " + fp + "; not signing it again",
		"signed " + filepath.Join(c.out, "policy.json") + " with " + fp,
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("rerun output lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "signed "+filepath.Join(c.out, "bundle.json")+" with") {
		t.Fatalf("rerun signed the bundle again:\n%s", stdout)
	}
	for _, f := range []string{"bundle.json.sigs", "policy.json.sigs"} {
		data, err := os.ReadFile(filepath.Join(c.out, f)) //nolint:gosec // G304: test file
		if err != nil {
			t.Fatal(err)
		}
		if sigs, err := sshsig.ParseAll(data); err != nil || len(sigs) != 1 {
			t.Fatalf("%s holds %d signatures (%v), want 1", f, len(sigs), err)
		}
		if runtime.GOOS != "windows" {
			if fi, err := os.Stat(filepath.Join(c.out, f)); err != nil || fi.Mode().Perm() != 0o644 {
				t.Fatalf("%s mode %v (%v), want 0644", f, fi.Mode().Perm(), err)
			}
		}
	}
	if code, _, stderr := c.verify(t, "1", fp); code != 0 {
		t.Fatalf("trust verify after the rerun: exit %d: %s", code, stderr)
	}

	if code, _, stderr := c.sign(t, "1", 0, "--confirm", prefix); code != 1 ||
		!strings.Contains(stderr, "already holds a signature") || !strings.Contains(stderr, "nothing to sign") {
		t.Fatalf("rerun with both documents signed: exit %d, stderr %q", code, stderr)
	}
	entries, err := os.ReadDir(c.out)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temporary file %s left in --out-dir", e.Name())
		}
	}
}

// TestTrustVerifyReportsSignersPerDocument (B-WR-04): with pins {A, B, C}
// at threshold 2, A and B sign the bundle and B and C the policy. Each
// document meets the threshold, so verification passes, but only B signed
// both, and the report must say so rather than "2 of 3".
func TestTrustVerifyReportsSignersPerDocument(t *testing.T) {
	c := newCeremony(t, 3)
	useKeyring(t, c.rootKeys...)
	if code, _, _ := c.sign(t, "2", 0, "--confirm", "00000000"); code != 1 {
		t.Fatal("expected the wrong confirmation to fail")
	}
	signers := make([]ssh.Signer, len(c.rootKeys))
	for i, k := range c.rootKeys {
		s, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		signers[i] = s
	}
	for _, doc := range []struct {
		file, ns string
		by       []int
	}{{"bundle.json", trust.NamespaceBundle, []int{0, 1}}, {"policy.json", trust.NamespacePolicy, []int{1, 2}}} {
		msg, err := os.ReadFile(filepath.Join(c.out, doc.file)) //nolint:gosec // G304: test file
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range doc.by {
			sig, err := sshsig.Sign(rand.Reader, signers[i], doc.ns, msg)
			if err != nil {
				t.Fatal(err)
			}
			if err := appendSignature(filepath.Join(c.out, doc.file+".sigs"), sig); err != nil {
				t.Fatal(err)
			}
		}
	}
	a, b, cc := c.fingerprint(t, 0), c.fingerprint(t, 1), c.fingerprint(t, 2)
	code, stdout, stderr := c.verify(t, "2", a, b, cc)
	if code != 0 {
		t.Fatalf("trust verify: exit %d: %s", code, stderr)
	}
	for _, want := range []string{
		"signed by root " + b + "\n",
		"root " + a + " signed the bundle only\n",
		"root " + cc + " signed the policy only\n",
		"OK: 1 of 3 pinned roots signed both documents (bundle 2, policy 2, threshold 2)\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("trust verify output lacks %q:\n%s", want, stdout)
		}
	}
	for _, wrong := range []string{"signed by root " + a, "signed by root " + cc} {
		if strings.Contains(stdout, wrong) {
			t.Fatalf("trust verify reports %q, but that root signed one document only:\n%s", wrong, stdout)
		}
	}
}

// setCeremonyNow fixes the ceremony clock at ts until the test ends.
func setCeremonyNow(t *testing.T, ts string) {
	t.Helper()
	at, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		t.Fatal(err)
	}
	prev := ceremonyNow
	ceremonyNow = func() time.Time { return at }
	t.Cleanup(func() { ceremonyNow = prev })
}

// successorInputs are the flags a successor is built from, as root sign's
// mismatch refusal names them: the CA flags too, given or not (03-12b
// review), the switch's two included (03-12e2), and the emergency's two
// (03-13).
const successorInputs = "--prev, --roots, --threshold, --policy, --ca-next, --ca-next-fingerprint, --ca-retire, --ca-switch, --drain-allowance, --ca-emergency and --ca-emergency-fingerprint"

// TestRootSignSuccessor (KEY-07, owner decision 1) runs root sign --prev in
// the homelab rotation shape: a genesis bundle by software roots A and B at
// threshold 1, signed by A, is succeeded by a bundle naming software roots
// C and D at threshold 1, which the previous root A and the new root C sign
// with --key. The subtests share the four roots (each scrypt run costs
// about a second); refusals that come before decryption cost none.
func TestRootSignSuccessor(t *testing.T) {
	g := newCeremonyInputs(t)
	a := initSoftwareRoot(t, g.dir, "root-a", "correct horse battery staple A")
	b := initSoftwareRoot(t, g.dir, "root-b", "correct horse battery staple B")
	g.writeRoots(t, a, b)
	setCeremonyNow(t, "2026-10-05T07:00:00Z")
	code, stdout, stderr := g.signWithKey(t, "1", a)
	if code != 0 {
		t.Fatalf("genesis root sign --key: exit %d: %s", code, stderr)
	}
	if strings.Contains(stdout, "Successor of") || strings.Contains(stdout, "signatures needed") {
		t.Fatalf("a genesis signing printed the successor header:\n%s", stdout)
	}
	c := initSoftwareRoot(t, g.dir, "root-c", "correct horse battery staple C")
	d := initSoftwareRoot(t, g.dir, "root-d", "correct horse battery staple D")
	newRoots := &ceremony{dir: g.dir, roots: filepath.Join(g.dir, "new-roots.pub")}
	newRoots.writeRoots(t, c, d)
	setCeremonyNow(t, "2026-10-06T07:00:00Z")
	prevPolicy := filepath.Join(g.out, "policy.json")
	// prevSHA is the SHA-256 of the bundle in force, as recorded at its
	// install.
	prevSHA := fileSHA256(t, filepath.Join(g.out, "bundle.json"))

	// sign runs root sign --prev g.out --prev-sha256 prevSHA into out with
	// policy and threshold. key nil signs with an --agent-key in extra
	// instead; a later --prev and --prev-sha256 in extra win.
	sign := func(t *testing.T, out, policy, threshold string, key *softwareRoot, extra ...string) (int, string, string) {
		t.Helper()
		typeHashPrefix(t, out)
		args := []string{"root", "sign", "--prev", g.out, "--prev-sha256", prevSHA, "--roots", newRoots.roots, "--threshold", threshold,
			"--policy", policy, "--out-dir", out}
		if key != nil {
			args = append(args, "--key", key.path, "--passphrase-fd", passphraseFD(t, key.passphrase))
		}
		return run(t, append(args, extra...)...)
	}
	verifyOut := func(t *testing.T, out string) error {
		t.Helper()
		read := func(dir, name string) []byte {
			data, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: test file
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
		prevBundle := read(g.out, "bundle.json")
		prev, err := trust.ParseBundle(prevBundle)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = trust.VerifySuccessor(prev, prevBundle, read(g.out, "policy.json"),
			read(out, "bundle.json"), read(out, "bundle.json.sigs"), read(out, "policy.json"), read(out, "policy.json.sigs"))
		return err
	}
	mustNotExist := func(t *testing.T, path string) {
		t.Helper()
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s exists after a refusal (stat error %v)", path, err)
		}
	}
	// policyV2 writes a policy chained to the genesis policy (version 2,
	// prev its SHA-256, a shorter user TTL), edited by edit, and returns
	// its path.
	policyV2 := func(t *testing.T, name string, edit func(p *trust.Policy)) string {
		t.Helper()
		v1, err := os.ReadFile(prevPolicy) //nolint:gosec // G304: test file
		if err != nil {
			t.Fatal(err)
		}
		p, err := trust.ParsePolicy(v1)
		if err != nil {
			t.Fatal(err)
		}
		p.CAProfiles[0].MaxTTLSeconds = 3600
		p.Version, p.Prev = 2, trust.SHA256Hex(v1)
		edit(p)
		data, err := p.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(g.dir, name)
		writeTestFile(t, path, data)
		return path
	}
	rootKey := func(t *testing.T, r softwareRoot) string {
		t.Helper()
		line, err := os.ReadFile(r.pub) //nolint:gosec // G304: test file
		if err != nil {
			t.Fatal(err)
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil {
			t.Fatal(err)
		}
		return trust.FormatKey(pub)
	}
	// rootA signs edited copies of the bundle in force (copyPrev). It is
	// decrypted once, on first use: each scrypt run costs about a second.
	var rootA *rootceremony.Root
	outer := t
	signA := func(t *testing.T, name string, doc []byte) []byte {
		t.Helper()
		if rootA == nil {
			r, err := rootceremony.OpenRoot(readTestFile(t, a.path), []byte(a.passphrase))
			if err != nil {
				t.Fatal(err)
			}
			rootA = r
			outer.Cleanup(r.Close)
		}
		sign := rootA.SignBundle
		if name == "policy.json" {
			sign = rootA.SignPolicy
		}
		sig, err := sign(rand.Reader, doc)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	// copyPrev copies the genesis bundle.json, policy.json and their .sigs
	// into a new directory, the named file transformed by edit. With
	// resign, the edited file's .sigs is replaced by root A's signature over
	// it, so the copy passes the prev's own signature check and a refusal
	// test reaches the check it is about. It returns the directory and the
	// SHA-256 of its bundle.json, for --prev-sha256.
	copyPrev := func(t *testing.T, name string, edit func([]byte) []byte, resign bool) (string, string) {
		t.Helper()
		dir, err := os.MkdirTemp(g.dir, "prev-")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"bundle.json", "policy.json"} {
			data := readTestFile(t, filepath.Join(g.out, f))
			sigs := readTestFile(t, filepath.Join(g.out, f+".sigs"))
			if f == name {
				data = edit(data)
				if resign {
					sigs = signA(t, f, data)
				}
			}
			writeTestFile(t, filepath.Join(dir, f), data)
			writeTestFile(t, filepath.Join(dir, f+".sigs"), sigs)
		}
		return dir, fileSHA256(t, filepath.Join(dir, "bundle.json"))
	}

	succ := filepath.Join(g.dir, "succ")
	t.Run("previous_root_signs_with_key", func(t *testing.T) {
		code, stdout, stderr := sign(t, succ, prevPolicy, "1", &a)
		if code != 0 {
			t.Fatalf("root sign --prev --key A: exit %d: %s", code, stderr)
		}
		prevBundle, err := os.ReadFile(filepath.Join(g.out, "bundle.json")) //nolint:gosec // G304: test file
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"Successor of trust bundle v1, sha256 " + trust.SHA256Hex(prevBundle),
			"signatures needed: 1 of the 2 previous roots AND 1 of the 2 new roots, on both documents",
			"Trust bundle version 2",
			"signed " + filepath.Join(succ, "bundle.json") + " with " + a.fingerprint,
			"signed " + filepath.Join(succ, "policy.json") + " with " + a.fingerprint,
		} {
			if !strings.Contains(stdout, want) {
				t.Fatalf("root sign --prev output lacks %q:\n%s", want, stdout)
			}
		}
		// G-WR-02: the bundle in force has threshold 1.
		if !strings.Contains(stderr, "WARNING: the bundle in force has root threshold 1") {
			t.Fatalf("root sign --prev of a threshold-1 bundle lacks the warning:\n%s", stderr)
		}
		shown := false
		for _, line := range strings.Split(stdout, "\n") {
			shown = shown || (strings.Contains(line, a.fingerprint) && strings.Contains(line, "custody=software"))
		}
		if !shown || !strings.Contains(stderr, "SOFTWARE ROOT:") {
			t.Fatalf("previous root A not shown with custody=software, or no SOFTWARE ROOT banner:\n%s\n%s", stdout, stderr)
		}
		if err := verifyOut(t, succ); !errors.Is(err, trust.ErrThreshold) {
			t.Fatalf("VerifySuccessor with the previous root's signature only: err = %v, want %v", err, trust.ErrThreshold)
		}
	})

	t.Run("new_root_signs_with_key", func(t *testing.T) {
		// Its own out-dir, so it does not depend on another subtest: the
		// new root C signs first, as in the runbook, then the previous root
		// A completes the successor.
		out := filepath.Join(g.dir, "succ-new-first")
		if code, _, stderr := sign(t, out, prevPolicy, "1", &c); code != 0 {
			t.Fatalf("root sign --prev --key C: exit %d: %s", code, stderr)
		}
		if err := verifyOut(t, out); !errors.Is(err, trust.ErrThreshold) || !strings.Contains(err.Error(), "(previous roots)") {
			t.Fatalf("VerifySuccessor with the new root's signature only: err = %v, want the previous roots' %v", err, trust.ErrThreshold)
		}
		if code, _, stderr := sign(t, out, prevPolicy, "1", &a); code != 0 {
			t.Fatalf("root sign --prev --key A: exit %d: %s", code, stderr)
		}
		if err := verifyOut(t, out); err != nil {
			t.Fatalf("VerifySuccessor after C and A signed: %v", err)
		}
	})

	t.Run("unknown_root_refused", func(t *testing.T) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := ssh.NewPublicKey(priv.Public())
		if err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(g.dir, "out-unknown")
		code, _, stderr := sign(t, out, prevPolicy, "1", nil, "--agent-key", ssh.FingerprintSHA256(pub))
		if code != 1 || !strings.Contains(stderr, "not one of") || !strings.Contains(stderr, "previous bundle") {
			t.Fatalf("unknown signing root: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, filepath.Join(out, "bundle.json.sigs"))
		mustNotExist(t, filepath.Join(out, "policy.json.sigs"))
	})

	t.Run("missing_flags_with_prev", func(t *testing.T) {
		code, _, stderr := run(t, "root", "sign", "--prev", g.out, "--threshold", "1", "--policy", prevPolicy,
			"--out-dir", filepath.Join(g.dir, "out-usage"), "--agent-key", a.fingerprint)
		if code != 2 || !strings.Contains(stderr, "with --prev, --prev-sha256, --policy, --roots, --threshold, --out-dir") {
			t.Fatalf("--prev without --roots: exit %d, stderr %q", code, stderr)
		}
	})

	// G-CR-01: --prev needs the SHA-256 recorded when the bundle in force
	// was installed, and that bundle must match it and carry its own roots'
	// signatures, before anything is written.
	t.Run("prev_sha256_required", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"missing", []string{"--prev", g.out}},
			{"empty", []string{"--prev", g.out, "--prev-sha256", ""}},
			{"short", []string{"--prev", g.out, "--prev-sha256", prevSHA[:63]}},
			{"uppercase", []string{"--prev", g.out, "--prev-sha256", strings.ToUpper(prevSHA)}},
			{"without_prev", []string{"--prev-sha256", prevSHA, "--ca-pubkeys", g.caPubkeys}},
		} {
			out := filepath.Join(g.dir, "out-sha-"+tc.name)
			args := append([]string{"root", "sign"}, tc.args...)
			args = append(args, "--roots", newRoots.roots, "--threshold", "1", "--policy", prevPolicy, "--out-dir", out, "--agent-key", a.fingerprint)
			if code, _, stderr := run(t, args...); code != 2 || !strings.Contains(stderr, "--prev-sha256") {
				t.Fatalf("%s: exit %d, stderr %q", tc.name, code, stderr)
			}
			mustNotExist(t, out)
		}
	})

	t.Run("prev_sha256_mismatch_refused", func(t *testing.T) {
		out := filepath.Join(g.dir, "out-sha-mismatch")
		other := trust.SHA256Hex([]byte("another bundle"))
		code, _, stderr := sign(t, out, prevPolicy, "1", nil, "--agent-key", a.fingerprint, "--prev-sha256", other)
		if code != 1 || !strings.Contains(stderr, "has sha256 "+prevSHA+", not the recorded --prev-sha256 "+other) ||
			!strings.Contains(stderr, "nothing was written or signed") {
			t.Fatalf("--prev-sha256 of another bundle: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, out)
	})

	t.Run("prev_without_sigs_refused", func(t *testing.T) {
		// The real bundle in force, byte for byte (so the SHA-256 matches),
		// but without its .sigs files.
		prev, err := os.MkdirTemp(g.dir, "prev-unsigned-")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"bundle.json", "policy.json"} {
			writeTestFile(t, filepath.Join(prev, f), readTestFile(t, filepath.Join(g.out, f)))
		}
		out := filepath.Join(g.dir, "out-unsigned")
		code, _, stderr := sign(t, out, prevPolicy, "1", nil, "--agent-key", a.fingerprint, "--prev", prev)
		if code != 1 || !strings.Contains(stderr, "bundle.json.sigs") || !strings.Contains(stderr, "nothing was written or signed") {
			t.Fatalf("--prev without .sigs: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, out)
	})

	t.Run("prev_signed_by_non_root_refused", func(t *testing.T) {
		// The policy's .sigs holds only a signature by a key that is not a
		// root of the bundle in force.
		prev, sha := copyPrev(t, "policy.json", func(p []byte) []byte { return p }, false)
		other, err := ssh.NewSignerFromKey(newEd25519Key(t))
		if err != nil {
			t.Fatal(err)
		}
		sig, err := sshsig.Sign(rand.Reader, other, trust.NamespacePolicy, readTestFile(t, prevPolicy))
		if err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(prev, "policy.json.sigs"), sig)
		out := filepath.Join(g.dir, "out-non-root")
		code, _, stderr := sign(t, out, prevPolicy, "1", nil, "--agent-key", a.fingerprint, "--prev", prev, "--prev-sha256", sha)
		if code != 1 || !strings.Contains(stderr, "policy (its own roots) signed by 0 of 2 roots, need 1") || !strings.Contains(stderr, "nothing was written or signed") {
			t.Fatalf("--prev policy signed by a non-root: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, out)
	})

	t.Run("previous_root_custody_mismatch_refused", func(t *testing.T) {
		// The previous bundle labels A custody=piv: --key holds A in
		// software, so the label would be false, and the error names the
		// previous bundle as the label's source.
		prev, sha := copyPrev(t, "bundle.json", func(data []byte) []byte {
			pb, err := trust.ParseBundle(data)
			if err != nil {
				t.Fatal(err)
			}
			for i, rk := range pb.Root.Keys {
				if rk.Key == rootKey(t, a) {
					pb.Root.Keys[i].Custody = "piv"
				}
			}
			out, err := pb.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			return out
		}, true)
		out := filepath.Join(g.dir, "out-custody")
		code, _, stderr := sign(t, out, prevPolicy, "1", &a, "--prev", prev, "--prev-sha256", sha) // the later flags win
		if code != 1 || !strings.Contains(stderr, filepath.Join(prev, "bundle.json")+" declares custody=piv") || !strings.Contains(stderr, "false custody label") {
			t.Fatalf("previous root labelled piv signing with --key: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, filepath.Join(out, "bundle.json.sigs"))
		mustNotExist(t, filepath.Join(out, "policy.json.sigs"))
	})

	t.Run("carried_root_custody_change_refused", func(t *testing.T) {
		// G-WR-01: the new roots file lists the previous root A again, now
		// labelled piv. Signing with A from an agent would then show no
		// SOFTWARE ROOT banner. The successor is refused before anything
		// is written.
		relabelled := filepath.Join(g.dir, "relabelled-roots.pub")
		writeTestFile(t, relabelled, []byte(rootKey(t, a)+" custody=piv\n"+rootKey(t, c)+" custody=software\n"))
		out := filepath.Join(g.dir, "out-relabelled")
		code, _, stderr := sign(t, out, prevPolicy, "1", nil, "--agent-key", a.fingerprint, "--roots", relabelled)
		if code != 1 || !strings.Contains(stderr, "root "+a.fingerprint+" is carried over from the previous bundle but changes custody from software to piv") {
			t.Fatalf("previous root relabelled piv in the new roots: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, out)
	})

	for _, tc := range []struct {
		name string
		root softwareRoot
	}{{"admin_is_previous_root", a}, {"admin_is_new_root", c}} {
		t.Run(tc.name, func(t *testing.T) {
			policy := policyV2(t, tc.name+".json", func(p *trust.Policy) {
				p.Admins = append(p.Admins, trust.AdminKey{Name: "root", Key: rootKey(t, tc.root)})
			})
			out := filepath.Join(g.dir, "out-"+tc.name)
			code, _, stderr := sign(t, out, policy, "1", &a)
			if code != 1 || !strings.Contains(stderr, "policy admin key equals a root key") || !strings.Contains(stderr, "nothing was written or signed") {
				t.Fatalf("%s: exit %d, stderr %q", tc.name, code, stderr)
			}
			mustNotExist(t, out)
		})
	}

	t.Run("chained_policy_v2_accepted", func(t *testing.T) {
		policy := policyV2(t, "policy-v2.json", func(*trust.Policy) {})
		out := filepath.Join(g.dir, "out-chained")
		for _, r := range []*softwareRoot{&a, &c} {
			if code, _, stderr := sign(t, out, policy, "1", r); code != 0 {
				t.Fatalf("root sign --prev with a chained v2 policy by %s: exit %d: %s", r.path, code, stderr)
			}
		}
		if err := verifyOut(t, out); err != nil {
			t.Fatalf("VerifySuccessor with a chained v2 policy: %v", err)
		}
	})

	t.Run("unchained_policy_refused", func(t *testing.T) {
		policy := policyV2(t, "policy-unchained.json", func(p *trust.Policy) { p.Version, p.Prev = 1, trust.GenesisPrev })
		out := filepath.Join(g.dir, "out-unchained")
		code, _, stderr := sign(t, out, policy, "1", &a)
		if code != 1 || !strings.Contains(stderr, "a changed policy must be version 2") {
			t.Fatalf("unchained policy: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, out)
	})

	t.Run("out_dir_equals_prev_refused", func(t *testing.T) {
		before, err := os.ReadDir(g.out)
		if err != nil {
			t.Fatal(err)
		}
		code, _, stderr := sign(t, g.out+string(filepath.Separator)+".", prevPolicy, "1", &a)
		if code != 1 || !strings.Contains(stderr, "is the --prev directory") {
			t.Fatalf("--out-dir equal to --prev: exit %d, stderr %q", code, stderr)
		}
		if after, err := os.ReadDir(g.out); err != nil || len(after) != len(before) {
			t.Fatalf("the --prev directory changed: %d entries, then %d (%v)", len(before), len(after), err)
		}
	})

	t.Run("prev_not_canonical_refused", func(t *testing.T) {
		// Pinned by its own SHA-256, so the refusal is the parse.
		prev, sha := copyPrev(t, "bundle.json", func(b []byte) []byte { return append(b[:len(b)-1], ' ', '\n') }, false)
		out := filepath.Join(g.dir, "out-noncanonical")
		args := []string{"root", "sign", "--prev", prev, "--prev-sha256", sha, "--roots", newRoots.roots, "--threshold", "1",
			"--policy", prevPolicy, "--out-dir", out, "--agent-key", a.fingerprint}
		if code, _, stderr := run(t, args...); code != 1 || !strings.Contains(stderr, "not canonical") {
			t.Fatalf("non-canonical previous bundle: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, out)
	})

	t.Run("prev_policy_mismatch_refused", func(t *testing.T) {
		other := policyV2(t, "policy-other.json", func(*trust.Policy) {})
		otherData, err := os.ReadFile(other) //nolint:gosec // G304: test file
		if err != nil {
			t.Fatal(err)
		}
		// Signed by root A, so the refusal is the policy hash chain.
		prev, sha := copyPrev(t, "policy.json", func([]byte) []byte { return otherData }, true)
		out := filepath.Join(g.dir, "out-policy-mismatch")
		args := []string{"root", "sign", "--prev", prev, "--prev-sha256", sha, "--roots", newRoots.roots, "--threshold", "1",
			"--policy", prevPolicy, "--out-dir", out, "--agent-key", a.fingerprint}
		if code, _, stderr := run(t, args...); code != 1 || !strings.Contains(stderr, "not the previous bundle's policy") {
			t.Fatalf("previous policy.json not the bundle's policy: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, out)
	})

	t.Run("clock_before_prev_refused", func(t *testing.T) {
		setCeremonyNow(t, "2026-10-05T06:59:59Z")
		out := filepath.Join(g.dir, "out-clock")
		code, _, stderr := sign(t, out, prevPolicy, "1", &a)
		if code != 1 || !strings.Contains(stderr, "2026-10-05T07:00:00Z") || !strings.Contains(stderr, "clock") {
			t.Fatalf("ceremony clock before the previous issued_at: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, out)
	})

	t.Run("rerun_signs_only_missing", func(t *testing.T) {
		out := filepath.Join(g.dir, "out-rerun")
		if code, _, stderr := sign(t, out, prevPolicy, "1", &a); code != 0 {
			t.Fatalf("first signing by A: exit %d: %s", code, stderr)
		}
		if err := os.Remove(filepath.Join(out, "policy.json.sigs")); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := sign(t, out, prevPolicy, "1", &a)
		if code != 0 {
			t.Fatalf("rerun by A after a missing policy signature: exit %d: %s", code, stderr)
		}
		for _, want := range []string{
			filepath.Join(out, "bundle.json.sigs") + " already holds a signature by " + a.fingerprint,
			"signed " + filepath.Join(out, "policy.json") + " with " + a.fingerprint,
		} {
			if !strings.Contains(stdout, want) {
				t.Fatalf("rerun output lacks %q:\n%s", want, stdout)
			}
		}
		if strings.Contains(stdout, "signed "+filepath.Join(out, "bundle.json")+" with") {
			t.Fatalf("the rerun signed the bundle again:\n%s", stdout)
		}
		before, err := os.ReadFile(filepath.Join(out, "bundle.json")) //nolint:gosec // G304: test file
		if err != nil {
			t.Fatal(err)
		}
		code, _, stderr = sign(t, out, prevPolicy, "2", &a)
		if code != 1 || !strings.Contains(stderr, "does not match "+successorInputs) {
			t.Fatalf("rerun with --threshold 2: exit %d, stderr %q", code, stderr)
		}
		if after, err := os.ReadFile(filepath.Join(out, "bundle.json")); err != nil || !bytes.Equal(after, before) { //nolint:gosec // G304: test file
			t.Fatalf("bundle.json changed after a refused rerun (%v)", err)
		}
	})

	// The CA changes of a successor (03-12b). prepareFile writes a
	// prepare file, as keyroster-signer ca-rotate prepare does, for role
	// at generation gen with a fresh Ed25519 key, and returns its path,
	// the key and its fingerprint.
	prepareFile := func(t *testing.T, role string, gen uint32) (string, string, string) {
		t.Helper()
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := ssh.NewPublicKey(priv.Public())
		if err != nil {
			t.Fatal(err)
		}
		data, err := trust.CanonicalJSON(struct {
			Role       string `json:"role"`
			Generation uint32 `json:"generation"`
			Key        string `json:"key"`
			Alg        string `json:"alg"`
			Custody    string `json:"custody"`
		}{role, gen, trust.FormatKey(pub), pub.Type(), "software"})
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.CreateTemp(g.dir, role+"-g"+strconv.FormatUint(uint64(gen), 10)+"-*.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		return f.Name(), trust.FormatKey(pub), ssh.FingerprintSHA256(pub)
	}
	// verifyFrom is verifyOut against the bundle in force in prevDir.
	verifyFrom := func(t *testing.T, prevDir, out string) (*trust.Bundle, error) {
		t.Helper()
		prevBundle := readTestFile(t, filepath.Join(prevDir, "bundle.json"))
		prev, err := trust.ParseBundle(prevBundle)
		if err != nil {
			t.Fatal(err)
		}
		b, _, err := trust.VerifySuccessor(prev, prevBundle, readTestFile(t, filepath.Join(prevDir, "policy.json")),
			readTestFile(t, filepath.Join(out, "bundle.json")), readTestFile(t, filepath.Join(out, "bundle.json.sigs")),
			readTestFile(t, filepath.Join(out, "policy.json")), readTestFile(t, filepath.Join(out, "policy.json.sigs")))
		return b, err
	}
	// editBundle is a copyPrev edit of the bundle in force.
	editBundle := func(t *testing.T, edit func(b *trust.Bundle)) func([]byte) []byte {
		return func(data []byte) []byte {
			b, err := trust.ParseBundle(data)
			if err != nil {
				t.Fatal(err)
			}
			edit(b)
			out, err := b.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
	}
	// userEntries sets b's user CA entries to the active one and extra.
	userEntries := func(b *trust.Bundle, extra ...trust.CAEntry) {
		b.CAs = append(append([]trust.CAEntry{b.CAs[0]}, extra...), b.CAs[1:]...)
	}
	fileKey := func(t *testing.T, role string, gen uint32, state string) (trust.CAEntry, string) {
		t.Helper()
		_, key, fp := prepareFile(t, role, gen)
		return trust.CAEntry{Role: role, Key: key, Alg: ssh.KeyAlgoED25519, Custody: "software", State: state, Generation: gen}, fp
	}
	t.Run("ca_next_signs_and_verifies", func(t *testing.T) {
		file, key, fp := prepareFile(t, "user", 2)
		out := filepath.Join(g.dir, "out-ca-next")
		code, stdout, stderr := sign(t, out, prevPolicy, "1", &a, "--ca-next", "user="+file, "--ca-next-fingerprint", "user="+fp)
		if code != 0 {
			t.Fatalf("root sign --ca-next by A: exit %d: %s", code, stderr)
		}
		for _, want := range []string{"CA user gen 2 " + fp + ": none -> next\n", "Root set: CHANGED (added 2, removed 2)\n"} {
			if !strings.Contains(stdout, want) {
				t.Fatalf("root sign --ca-next output lacks %q:\n%s", want, stdout)
			}
		}
		// A co-signer who leaves out the CA flags builds another successor,
		// and the refusal names the CA flags among the inputs (03-12b
		// review).
		if code, _, stderr := sign(t, out, prevPolicy, "1", &c); code != 1 || !strings.Contains(stderr, "does not match "+successorInputs+"; refusing to sign a different bundle") {
			t.Fatalf("root sign by C without the CA flags: exit %d, stderr %q", code, stderr)
		}
		if code, _, stderr := sign(t, out, prevPolicy, "1", &c, "--ca-next", "user="+file, "--ca-next-fingerprint", "user="+fp); code != 0 {
			t.Fatalf("root sign --ca-next by C: exit %d: %s", code, stderr)
		}
		b, err := verifyFrom(t, g.out, out)
		if err != nil {
			t.Fatalf("VerifySuccessor of the next CA successor: %v", err)
		}
		if b.CAs[1] != (trust.CAEntry{Role: "user", Key: key, Alg: ssh.KeyAlgoED25519, Custody: "software", State: "next", Generation: 2}) {
			t.Fatalf("the successor's CAs %+v, want the prepared key as user generation 2 next", b.CAs)
		}
	})
	t.Run("ca_next_fingerprint_mismatch_refused", func(t *testing.T) {
		file, _, _ := prepareFile(t, "user", 2)
		_, _, other := prepareFile(t, "user", 2)
		out := filepath.Join(g.dir, "out-ca-next-mismatch")
		code, _, stderr := sign(t, out, prevPolicy, "1", &a, "--ca-next", "user="+file, "--ca-next-fingerprint", "user="+other)
		if code != 1 || !strings.Contains(stderr, "ca_next_fingerprint_mismatch") {
			t.Fatalf("a wrong --ca-next-fingerprint: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, out)
	})
	usage := func(t *testing.T, name, want string, extra ...string) {
		t.Helper()
		out := filepath.Join(g.dir, "out-"+name)
		code, _, stderr := sign(t, out, prevPolicy, "1", &a, extra...)
		if code != 2 || !strings.Contains(stderr, "root sign: "+want) {
			t.Fatalf("%v: exit %d, stderr %q; want exit 2 and %q", extra, code, stderr, want)
		}
		mustNotExist(t, out)
	}
	t.Run("ca_next_without_fingerprint_refused", func(t *testing.T) {
		file, _, _ := prepareFile(t, "user", 2)
		usage(t, "no-fp", "--ca-next user needs --ca-next-fingerprint user=SHA256:...", "--ca-next", "user="+file)
	})
	t.Run("ca_next_fingerprint_without_ca_next_refused", func(t *testing.T) {
		_, _, fp := prepareFile(t, "user", 2)
		usage(t, "fp-only", "--ca-next-fingerprint user needs --ca-next user=FILE", "--ca-next-fingerprint", "user="+fp)
	})
	t.Run("ca_next_role_not_the_files_role_refused", func(t *testing.T) {
		file, _, fp := prepareFile(t, "user", 2)
		usage(t, "role-slip", "--ca-next host="+file+": the file holds role user, not host", "--ca-next", "host="+file, "--ca-next-fingerprint", "host="+fp)
	})
	t.Run("ca_pubkeys_with_prev_refused", func(t *testing.T) {
		out := filepath.Join(g.dir, "out-ca")
		code, _, stderr := sign(t, out, prevPolicy, "1", nil, "--agent-key", a.fingerprint, "--ca-pubkeys", g.caPubkeys)
		if code != 2 || !strings.Contains(stderr, "root sign: --ca-pubkeys is for a genesis bundle; a successor changes CA entries only with --ca-next, --ca-retire, --ca-switch and --ca-emergency") {
			t.Fatalf("--ca-pubkeys with --prev: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, out)
	})
	t.Run("ca_retire_next_signs", func(t *testing.T) {
		next, fp := fileKey(t, "user", 2, "next")
		dir, sha := copyPrev(t, "bundle.json", editBundle(t, func(b *trust.Bundle) { userEntries(b, next) }), true)
		out := filepath.Join(g.dir, "out-ca-retire")
		code, stdout, stderr := sign(t, out, prevPolicy, "1", &a, "--prev", dir, "--prev-sha256", sha, "--ca-retire", "user:2")
		if code != 0 || !strings.Contains(stdout, "CA user gen 2 "+fp+": next -> retired\n") {
			t.Fatalf("root sign --ca-retire by A: exit %d: %s\n%s", code, stderr, stdout)
		}
		if code, _, stderr := sign(t, out, prevPolicy, "1", &c, "--prev", dir, "--prev-sha256", sha, "--ca-retire", "user:2"); code != 0 {
			t.Fatalf("root sign --ca-retire by C: exit %d: %s", code, stderr)
		}
		b, err := verifyFrom(t, dir, out)
		if err != nil {
			t.Fatalf("VerifySuccessor of the abort: %v", err)
		}
		if b.CAs[1].State != "retired" || b.CAs[1].Key != next.Key {
			t.Fatalf("the abort's CAs %+v, want user generation 2 retired", b.CAs)
		}
	})
	t.Run("ca_retire_active_refused", func(t *testing.T) {
		out := filepath.Join(g.dir, "out-retire-active")
		code, _, stderr := sign(t, out, prevPolicy, "1", &a, "--ca-retire", "user:1")
		if code != 1 || !strings.Contains(stderr, "only a next entry can be retired") {
			t.Fatalf("--ca-retire user:1: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, out)
	})
	t.Run("ca_retire_unknown_generation_refused", func(t *testing.T) {
		out := filepath.Join(g.dir, "out-retire-unknown")
		code, _, stderr := sign(t, out, prevPolicy, "1", &a, "--ca-retire", "user:9")
		if code != 1 || !strings.Contains(stderr, "no such entry") {
			t.Fatalf("--ca-retire user:9: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, out)
	})
	t.Run("two_changes_one_role_refused", func(t *testing.T) {
		file, _, fp := prepareFile(t, "user", 2)
		usage(t, "two-changes", "at most one CA change per role: user is named more than once",
			"--ca-next", "user="+file, "--ca-next-fingerprint", "user="+fp, "--ca-retire", "user:2")
	})
	t.Run("installation_id_new_with_ca_next", func(t *testing.T) {
		dir, sha := copyPrev(t, "bundle.json", editBundle(t, func(b *trust.Bundle) { b.InstallationID = "" }), true)
		file, _, fp := prepareFile(t, "user", 2)
		out := filepath.Join(g.dir, "out-id-ca-next")
		args := []string{"--prev", dir, "--prev-sha256", sha, "--installation-id", "new", "--ca-next", "user=" + file, "--ca-next-fingerprint", "user=" + fp}
		code, stdout, stderr := sign(t, out, prevPolicy, "1", &a, args...)
		if code != 0 {
			t.Fatalf("root sign --installation-id new --ca-next: exit %d: %s", code, stderr)
		}
		for _, want := range []string{"(new in this version)\n", "CA user gen 2 " + fp + ": none -> next\n"} {
			if !strings.Contains(stdout, want) {
				t.Fatalf("root sign output lacks %q:\n%s", want, stdout)
			}
		}
		if code, _, stderr := sign(t, out, prevPolicy, "1", &c, args...); code != 0 {
			t.Fatalf("root sign by C: exit %d: %s", code, stderr)
		}
		if b, err := verifyFrom(t, dir, out); err != nil || b.InstallationID == "" {
			t.Fatalf("VerifySuccessor of the combined successor: %+v, %v", b, err)
		}
	})
	t.Run("ca_next_generation_not_above_refused", func(t *testing.T) {
		retired, _ := fileKey(t, "user", 3, "retired")
		dir, sha := copyPrev(t, "bundle.json", editBundle(t, func(b *trust.Bundle) { userEntries(b, retired) }), true)
		for _, leg := range []struct {
			gen  uint32
			want string
		}{{2, "the generation is not above every earlier generation of the role"}, {3, "entries must be ordered"}} {
			file, _, fp := prepareFile(t, "user", leg.gen)
			out := filepath.Join(g.dir, "out-not-above-"+strconv.FormatUint(uint64(leg.gen), 10))
			code, _, stderr := sign(t, out, prevPolicy, "1", &a, "--prev", dir, "--prev-sha256", sha, "--ca-next", "user="+file, "--ca-next-fingerprint", "user="+fp)
			if code != 1 || !strings.Contains(stderr, leg.want) {
				t.Fatalf("--ca-next of generation %d below a retired 3: exit %d, stderr %q; want %q", leg.gen, code, stderr, leg.want)
			}
			mustNotExist(t, out)
		}
	})
	t.Run("ca_flags_need_prev", func(t *testing.T) {
		file, _, fp := prepareFile(t, "user", 2)
		out := filepath.Join(g.dir, "out-genesis-ca-next")
		code, _, stderr := run(t, "root", "sign", "--ca-pubkeys", g.caPubkeys, "--policy", prevPolicy, "--roots", g.roots, "--threshold", "1",
			"--out-dir", out, "--agent-key", a.fingerprint, "--ca-next", "user="+file, "--ca-next-fingerprint", "user="+fp)
		if code != 2 || !strings.Contains(stderr, "root sign: --ca-next, --ca-next-fingerprint, --ca-retire, --ca-emergency and --ca-emergency-fingerprint need --prev") {
			t.Fatalf("--ca-next in genesis mode: exit %d, stderr %q", code, stderr)
		}
		mustNotExist(t, out)
	})

	// The emergency replacement (03-13).
	t.Run("ca_emergency_fingerprint_mismatch", func(t *testing.T) {
		file, _, fp := prepareFile(t, "user", 2)
		_, _, other := prepareFile(t, "user", 2)
		out := filepath.Join(g.dir, "out-ca-emergency-mismatch")
		want := "ca_emergency_fingerprint_mismatch: --ca-emergency-fingerprint user=" + other + " is not the key of " + file + " (" + fp + "); nothing was written or signed"
		code, _, stderr := sign(t, out, prevPolicy, "1", &a, "--ca-emergency", "user="+file, "--ca-emergency-fingerprint", "user="+other)
		if code != 1 || !strings.Contains(stderr, want) {
			t.Fatalf("a wrong --ca-emergency-fingerprint: exit %d, stderr %q; want exit 1 and %q", code, stderr, want)
		}
		mustNotExist(t, out)
	})
	t.Run("ca_emergency_file_needs_fingerprint", func(t *testing.T) {
		file, _, _ := prepareFile(t, "user", 2)
		usage(t, "em-no-fp", "--ca-emergency user=FILE needs --ca-emergency-fingerprint user=SHA256:...", "--ca-emergency", "user="+file)
	})
	t.Run("ca_emergency_fingerprint_without_file", func(t *testing.T) {
		_, _, fp := prepareFile(t, "user", 2)
		usage(t, "em-fp-only", "--ca-emergency-fingerprint user needs --ca-emergency user=FILE", "--ca-emergency-fingerprint", "user="+fp)
		// The promotion form takes no file, so no fingerprint either.
		usage(t, "em-promote-fp", "--ca-emergency-fingerprint user needs --ca-emergency user=FILE", "--ca-emergency", "user", "--ca-emergency-fingerprint", "user="+fp)
	})
	t.Run("ca_emergency_bad_form", func(t *testing.T) {
		usage(t, "em-bad-form", "--ca-emergency user=: want ROLE or ROLE=FILE", "--ca-emergency", "user=")
	})
	t.Run("ca_emergency_and_ca_next_same_role", func(t *testing.T) {
		file, _, fp := prepareFile(t, "user", 2)
		usage(t, "em-and-next", "at most one CA change per role: user is named more than once",
			"--ca-next", "user="+file, "--ca-next-fingerprint", "user="+fp, "--ca-emergency", "user")
	})
	t.Run("ca_emergency_needs_prev", func(t *testing.T) {
		// A refusal reads no confirmation; an empty input keeps a run that
		// is not refused from waiting on stdin.
		prevIn := ceremonyInput
		ceremonyInput = strings.NewReader("")
		t.Cleanup(func() { ceremonyInput = prevIn })
		_, _, fp := prepareFile(t, "user", 2)
		const want = "root sign: --ca-next, --ca-next-fingerprint, --ca-retire, --ca-emergency and --ca-emergency-fingerprint need --prev"
		for i, flagArgs := range [][]string{{"--ca-emergency", "user"}, {"--ca-emergency-fingerprint", "user=" + fp}} {
			out := filepath.Join(g.dir, "out-genesis-ca-emergency-"+strconv.Itoa(i))
			code, _, stderr := run(t, append([]string{"root", "sign", "--ca-pubkeys", g.caPubkeys, "--policy", prevPolicy, "--roots", g.roots, "--threshold", "1",
				"--out-dir", out, "--agent-key", a.fingerprint}, flagArgs...)...)
			if code != 2 || !strings.Contains(stderr, want) {
				t.Fatalf("%v in genesis mode: exit %d, stderr %q; want exit 2 and %q", flagArgs, code, stderr, want)
			}
			mustNotExist(t, out)
		}
	})
}

// TestRootSignSuccessorThreshold1Warning (G-WR-02): root sign --prev warns
// that one current root can rotate trust when the bundle in force has root
// threshold 1, and only then. The roots are held in an in-memory agent; a
// wrong confirmation stops each run after the warning, before any
// signature.
func TestRootSignSuccessorThreshold1Warning(t *testing.T) {
	const warning = "WARNING: the bundle in force has root threshold 1"
	keyC := newEd25519Key(t)
	for _, tc := range []struct {
		threshold string
		warns     bool
	}{{"1", true}, {"2", false}} {
		t.Run("threshold_"+tc.threshold, func(t *testing.T) {
			g := newCeremony(t, 2)
			useKeyring(t, append(append([]ed25519.PrivateKey{}, g.rootKeys...), keyC)...)
			setCeremonyNow(t, "2026-10-05T07:00:00Z")
			for i := range g.rootKeys {
				typeHashPrefix(t, g.out)
				if code, _, stderr := g.sign(t, tc.threshold, i); code != 0 {
					t.Fatalf("genesis root sign by root %d: exit %d: %s", i, code, stderr)
				}
			}
			setCeremonyNow(t, "2026-10-06T07:00:00Z")
			newRoots := filepath.Join(g.dir, "new-roots.pub")
			writeTestFile(t, newRoots, []byte(rootLine(t, keyC)))
			code, _, stderr := run(t, "root", "sign", "--prev", g.out, "--prev-sha256", fileSHA256(t, filepath.Join(g.out, "bundle.json")),
				"--roots", newRoots, "--threshold", "1", "--policy", filepath.Join(g.out, "policy.json"),
				"--out-dir", filepath.Join(g.dir, "succ"), "--agent-key", keyFingerprint(t, keyC), "--confirm", "00000000")
			if code != 1 || !strings.Contains(stderr, "nothing was signed") {
				t.Fatalf("root sign --prev with a wrong confirmation: exit %d: %s", code, stderr)
			}
			if strings.Contains(stderr, warning) != tc.warns {
				t.Fatalf("previous threshold %s: warning shown = %v, want %v:\n%s", tc.threshold, !tc.warns, tc.warns, stderr)
			}
		})
	}
}

// TestRootSuccessorPolicy covers keyroster root successor-policy (D-09):
// the successor of a policy without an RP and of one with another RP
// (version + 1, prev = SHA-256 of the policy in force, every other field
// unchanged, the one-way warning on stderr), and its refusals, each of
// which writes nothing: an existing --out, a non-canonical --prev, an
// unchanged RP, an IP literal, a tailnet domain, an origin with a path,
// a policy at the last version, and missing flags.
func TestRootSuccessorPolicy(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	admin := filepath.Join(dir, "alice.pub")
	writeTestFile(t, admin, ssh.MarshalAuthorizedKey(pub))
	plain := filepath.Join(dir, "plain.json")
	if code, _, stderr := run(t, "root", "genesis-policy", "--admin", "alice="+admin, "--user-max-ttl", "8h", "--out", plain); code != 0 {
		t.Fatalf("genesis-policy exited %d: %s", code, stderr)
	}
	withRP := filepath.Join(dir, "with-rp.json")
	if code, _, stderr := run(t, "root", "genesis-policy", "--admin", "alice="+admin, "--webauthn-rp-id", "keyroster.example.org", "--out", withRP); code != 0 {
		t.Fatalf("genesis-policy with RP exited %d: %s", code, stderr)
	}
	read := func(t *testing.T, path string) ([]byte, *trust.Policy) {
		t.Helper()
		data, err := os.ReadFile(path) //nolint:gosec // G304: a file inside the test's TempDir
		if err != nil {
			t.Fatal(err)
		}
		p, err := trust.ParsePolicy(data)
		if err != nil {
			t.Fatalf("%s does not parse as a canonical policy: %v", path, err)
		}
		return data, p
	}
	successor := func(name string, extra ...string) (int, string, string, string) {
		out := filepath.Join(dir, name)
		code, stdout, stderr := run(t, append([]string{"root", "successor-policy", "--out", out}, extra...)...)
		return code, stdout, stderr, out
	}
	// wantSuccessor checks next against prev: version + 1, prev hash, the
	// RP, and every other field unchanged.
	wantSuccessor := func(t *testing.T, prevPath, nextPath, rpID string, origins []string) {
		t.Helper()
		prevData, prev := read(t, prevPath)
		_, next := read(t, nextPath)
		if next.Version != prev.Version+1 || next.Prev != trust.SHA256Hex(prevData) {
			t.Fatalf("successor version %d prev %s, want version %d prev %s", next.Version, next.Prev, prev.Version+1, trust.SHA256Hex(prevData))
		}
		if next.WebAuthn == nil || next.WebAuthn.RPID != rpID || !slices.Equal(next.WebAuthn.Origins, origins) {
			t.Fatalf("successor RP %+v, want %s %q", next.WebAuthn, rpID, origins)
		}
		rest, prevRest := *next, *prev
		rest.Version, rest.Prev, rest.WebAuthn = 0, "", nil
		prevRest.Version, prevRest.Prev, prevRest.WebAuthn = 0, "", nil
		a, errA := rest.Canonical()
		b, errB := prevRest.Canonical()
		if errA != nil || errB != nil || !bytes.Equal(a, b) {
			t.Fatalf("successor changed a field besides version, prev and RP (%v, %v):\n%s\nwas\n%s", errA, errB, a, b)
		}
	}
	wantNothing := func(t *testing.T, path string) {
		t.Helper()
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s written despite the refusal (stat %v)", path, err)
		}
	}

	t.Run("adds_rp", func(t *testing.T) {
		code, stdout, stderr, out := successor("v2.json", "--prev", plain, "--webauthn-rp-id", "keyroster.example.org")
		if code != 0 {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		wantSuccessor(t, plain, out, "keyroster.example.org", []string{"https://keyroster.example.org"})
		if !strings.Contains(stderr, "WARNING: rp_id is a one-way setting.") || strings.Contains(stdout, "WARNING") {
			t.Fatalf("the one-way warning is not on stderr only:\nstdout %s\nstderr %s", stdout, stderr)
		}
		data, _ := read(t, out)
		for _, want := range []string{"rp_id:   (none) -> keyroster.example.org", "origins: (none) -> https://keyroster.example.org",
			"sha256: " + trust.SHA256Hex(data), "successor of policy v1"} {
			if !strings.Contains(stdout, want) {
				t.Fatalf("stdout lacks %q:\n%s", want, stdout)
			}
		}
	})
	t.Run("changes_rp_with_origins", func(t *testing.T) {
		code, stdout, stderr, out := successor("changed.json", "--prev", withRP, "--webauthn-rp-id", "login.example.org",
			"--webauthn-origin", "https://login.example.org:8443", "--webauthn-origin", "https://login.example.org")
		if code != 0 {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		wantSuccessor(t, withRP, out, "login.example.org", []string{"https://login.example.org", "https://login.example.org:8443"})
		if !strings.Contains(stdout, "rp_id:   keyroster.example.org -> login.example.org") || !strings.Contains(stderr, "one-way") {
			t.Fatalf("old and new RP or warning missing:\nstdout %s\nstderr %s", stdout, stderr)
		}
	})
	t.Run("out_exists", func(t *testing.T) {
		existing := filepath.Join(dir, "existing.json")
		writeTestFile(t, existing, []byte("keep me"))
		code, _, stderr := run(t, "root", "successor-policy", "--prev", plain, "--webauthn-rp-id", "keyroster.example.org", "--out", existing)
		data, _ := os.ReadFile(existing) //nolint:gosec // G304: a file inside the test's TempDir
		if code == 0 || !strings.Contains(stderr, "already exists") || string(data) != "keep me" {
			t.Fatalf("exit %d, stderr %q, file %q; want the refusal and the file unchanged", code, stderr, data)
		}
	})
	t.Run("prev_not_canonical", func(t *testing.T) {
		data, _ := read(t, plain)
		reformatted := filepath.Join(dir, "reformatted.json")
		writeTestFile(t, reformatted, append(bytes.TrimSuffix(data, []byte("\n")), ' ', '\n'))
		code, _, stderr, out := successor("from-reformatted.json", "--prev", reformatted, "--webauthn-rp-id", "keyroster.example.org")
		if code == 0 || !strings.Contains(stderr, "not canonical") {
			t.Fatalf("exit %d, stderr %q; want the canonical refusal", code, stderr)
		}
		wantNothing(t, out)
	})
	t.Run("rp_unchanged", func(t *testing.T) {
		code, _, stderr, out := successor("same.json", "--prev", withRP, "--webauthn-rp-id", "keyroster.example.org")
		if code == 0 || !strings.Contains(stderr, "nothing to change") {
			t.Fatalf("exit %d, stderr %q; want the nothing-to-change refusal", code, stderr)
		}
		wantNothing(t, out)
	})
	for _, tc := range []struct {
		name, rpID, why string
		origins         []string
	}{
		{"rp_id_ip_literal", "192.0.2.10", "IP address", nil},
		{"rp_id_tailnet_domain", "tail1234.ts.net", "tailnet domain", nil},
		{"origin_with_path", "keyroster.example.org", "is not https://keyroster.example.org", []string{"https://keyroster.example.org/login"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--prev", plain, "--webauthn-rp-id", tc.rpID}
			for _, o := range tc.origins {
				args = append(args, "--webauthn-origin", o)
			}
			code, _, stderr, out := successor(tc.name+".json", args...)
			if code == 0 || !strings.Contains(stderr, tc.why) || strings.Contains(stderr, "WARNING") {
				t.Fatalf("exit %d, stderr %q; want a refusal naming %q and no warning", code, stderr, tc.why)
			}
			wantNothing(t, out)
		})
	}
	t.Run("last_version", func(t *testing.T) {
		_, p := read(t, plain)
		p.Version = math.MaxUint64
		data, err := p.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		last := filepath.Join(dir, "last.json")
		writeTestFile(t, last, data)
		code, _, stderr, out := successor("after-last.json", "--prev", last, "--webauthn-rp-id", "keyroster.example.org")
		if code == 0 || !strings.Contains(stderr, "last possible version") {
			t.Fatalf("exit %d, stderr %q; want the last-version refusal", code, stderr)
		}
		wantNothing(t, out)
	})
	t.Run("missing_flags", func(t *testing.T) {
		for _, args := range [][]string{
			{"--prev", plain, "--out", filepath.Join(dir, "x.json")},
			{"--prev", plain, "--webauthn-rp-id", "keyroster.example.org"},
			{"--out", filepath.Join(dir, "y.json"), "--webauthn-rp-id", "keyroster.example.org"},
		} {
			code, _, stderr := run(t, append([]string{"root", "successor-policy"}, args...)...)
			if code == 0 || !strings.Contains(stderr, "--prev and --out are required, with --webauthn-rp-id, --pop-hosts or --pop-machines") {
				t.Fatalf("%v: exit %d, stderr %q; want the usage refusal", args, code, stderr)
			}
		}
	})
}

// rootSignInto runs root sign with root i of c into out: a genesis from c's
// inputs, or with prevDir a successor of the bundle there (same roots and
// policy). extra is appended (for example --installation-id new).
func (c *ceremony) rootSignInto(t *testing.T, out, prevDir string, i int, extra ...string) (int, string, string) {
	t.Helper()
	typeHashPrefix(t, out)
	args := []string{"root", "sign", "--policy", c.policy, "--roots", c.roots, "--threshold", "1", "--out-dir", out, "--agent-key", c.fingerprint(t, i)}
	if prevDir == "" {
		args = append(args, "--ca-pubkeys", c.caPubkeys)
	} else {
		args = append(args, "--prev", prevDir, "--prev-sha256", fileSHA256(t, filepath.Join(prevDir, "bundle.json")))
	}
	return run(t, append(args, extra...)...)
}

// sigCount returns the number of SSHSIG blocks in path.
func sigCount(t *testing.T, path string) int {
	t.Helper()
	return strings.Count(string(readTestFile(t, path)), "-----BEGIN SSH SIGNATURE-----")
}

// bundleIn parses dir's bundle.json and returns it with its bytes.
func bundleIn(t *testing.T, dir string) (*trust.Bundle, []byte) {
	t.Helper()
	data := readTestFile(t, filepath.Join(dir, "bundle.json"))
	b, err := trust.ParseBundle(data)
	if err != nil {
		t.Fatal(err)
	}
	return b, data
}

// idlessGenesis writes into a new directory a genesis bundle of c without
// an installation ID (as every Phase 1 and 2 bundle is), signed by root 0,
// with c's policy, and returns the directory.
func (c *ceremony) idlessGenesis(t *testing.T) string {
	t.Helper()
	src := filepath.Join(c.dir, "genesis-with-id")
	if code, _, stderr := c.rootSignInto(t, src, "", 0); code != 0 {
		t.Fatalf("genesis root sign: exit %d: %s", code, stderr)
	}
	b, _ := bundleIn(t, src)
	b.InstallationID = ""
	doc, err := b.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	policy := readTestFile(t, c.policy)
	dir := filepath.Join(c.dir, "genesis-idless")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(c.rootKeys[0])
	if err != nil {
		t.Fatal(err)
	}
	bs, err := sshsig.Sign(rand.Reader, signer, trust.NamespaceBundle, doc)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := sshsig.Sign(rand.Reader, signer, trust.NamespacePolicy, policy)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(dir, "bundle.json"), doc)
	writeTestFile(t, filepath.Join(dir, "bundle.json.sigs"), bs)
	writeTestFile(t, filepath.Join(dir, "policy.json"), policy)
	writeTestFile(t, filepath.Join(dir, "policy.json.sigs"), ps)
	return dir
}

// copyDir copies the regular files of src into a new directory dst.
func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		writeTestFile(t, filepath.Join(dst, e.Name()), readTestFile(t, filepath.Join(src, e.Name())))
	}
}

// TestRootSignInstallationID (D-04): every genesis bundle gets a fresh
// installation ID that the ceremony summary shows, marked new;
// --installation-id accepts only "new", needs --prev, and is refused when
// the bundle in force already has an ID.
func TestRootSignInstallationID(t *testing.T) {
	c := newCeremony(t, 1)
	useKeyring(t, c.rootKeys...)
	t.Run("genesis_gets_an_id_shown_as_new", func(t *testing.T) {
		code, stdout, stderr := c.rootSignInto(t, c.out, "", 0)
		if code != 0 {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		b, _ := bundleIn(t, c.out)
		if !trust.IsInstallationID(b.InstallationID) || !strings.Contains(stdout, "installation id: "+b.InstallationID+" (new in this version)\n") {
			t.Fatalf("genesis bundle installation ID %q; summary:\n%s", b.InstallationID, stdout)
		}
	})
	t.Run("successor_shows_the_carried_id", func(t *testing.T) {
		out := filepath.Join(c.dir, "succ")
		code, stdout, stderr := c.rootSignInto(t, out, c.out, 0)
		prev, _ := bundleIn(t, c.out)
		if code != 0 || !strings.Contains(stdout, "installation id: "+prev.InstallationID+"\n") {
			t.Fatalf("exit %d: %s\n%s", code, stderr, stdout)
		}
	})
	for _, tc := range []struct {
		name  string
		prev  string
		extra []string
		want  string
	}{
		{"flag_without_prev_usage_error", "", []string{"--installation-id", "new"}, "needs --prev"},
		{"flag_not_new_usage_error", c.out, []string{"--installation-id", "0123456789abcdef0123456789abcdef"}, `only the literal "new"`},
		{"flag_with_prev_id_usage_error", c.out, []string{"--installation-id", "new"}, "already has installation ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(c.dir, tc.name)
			code, _, stderr := c.rootSignInto(t, out, tc.prev, 0, tc.extra...)
			if code != 2 || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, want 2 with %q: %s", code, tc.want, stderr)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatalf("%s exists after a usage error", out)
			}
		})
	}
}

// TestRootSignAccumulates (checker iteration 2, 03-15): the installation ID
// is drawn only when the out-dir holds no bundle, so further root
// signings, on this machine or after the out-dir was copied elsewhere,
// rebuild the byte-identical bundle and their signatures accumulate; a
// stored bundle whose ID does not fit the inputs is refused as a
// different bundle, naming --installation-id.
func TestRootSignAccumulates(t *testing.T) {
	c := newCeremony(t, 3)
	useKeyring(t, c.rootKeys...)
	signOK := func(t *testing.T, out, prev string, i int, extra ...string) {
		t.Helper()
		if code, _, stderr := c.rootSignInto(t, out, prev, i, extra...); code != 0 {
			t.Fatalf("root %d into %s: exit %d: %s", i, filepath.Base(out), code, stderr)
		}
	}
	wantSame := func(t *testing.T, out string, before []byte, sigs int) *trust.Bundle {
		t.Helper()
		b, data := bundleIn(t, out)
		if !bytes.Equal(data, before) {
			t.Fatalf("%s/bundle.json changed after a further root signing", filepath.Base(out))
		}
		if n := sigCount(t, filepath.Join(out, "bundle.json.sigs")); n != sigs {
			t.Fatalf("%s/bundle.json.sigs holds %d signatures, want %d", filepath.Base(out), n, sigs)
		}
		if n := sigCount(t, filepath.Join(out, "policy.json.sigs")); n != sigs {
			t.Fatalf("%s/policy.json.sigs holds %d signatures, want %d", filepath.Base(out), n, sigs)
		}
		return b
	}
	idless := c.idlessGenesis(t)

	t.Run("genesis_second_root_same_bundle", func(t *testing.T) {
		out := filepath.Join(c.dir, "genesis")
		signOK(t, out, "", 0)
		first, data := bundleIn(t, out)
		signOK(t, out, "", 1)
		if b := wantSame(t, out, data, 2); b.InstallationID != first.InstallationID || b.InstallationID == "" {
			t.Fatalf("installation ID %q after the second root, want %q", b.InstallationID, first.InstallationID)
		}
	})
	newID := filepath.Join(c.dir, "succ-new-id")
	t.Run("successor_new_id_second_root_same_bundle", func(t *testing.T) {
		signOK(t, newID, idless, 0, "--installation-id", "new")
		first, data := bundleIn(t, newID)
		if !trust.IsInstallationID(first.InstallationID) {
			t.Fatalf("--installation-id new gave %q", first.InstallationID)
		}
		signOK(t, newID, idless, 1, "--installation-id", "new")
		if b := wantSame(t, newID, data, 2); b.InstallationID != first.InstallationID {
			t.Fatal("the installation ID changed")
		}
	})
	t.Run("successor_new_id_after_copy", func(t *testing.T) {
		_, data := bundleIn(t, newID)
		copied := filepath.Join(t.TempDir(), "elsewhere")
		copyDir(t, newID, copied)
		signOK(t, copied, idless, 2, "--installation-id", "new")
		wantSame(t, copied, data, 3)
	})
	t.Run("existing_bundle_id_without_flag_refused", func(t *testing.T) {
		copied := filepath.Join(t.TempDir(), "no-flag")
		copyDir(t, newID, copied)
		code, _, stderr := c.rootSignInto(t, copied, idless, 2)
		if code != 1 || !strings.Contains(stderr, "refusing to sign a different bundle") || !strings.Contains(stderr, "--installation-id") {
			t.Fatalf("exit %d, want the different-bundle refusal naming --installation-id: %s", code, stderr)
		}
	})
	t.Run("flag_but_stored_has_no_id_refused", func(t *testing.T) {
		out := filepath.Join(c.dir, "succ-no-id")
		signOK(t, out, idless, 0)
		if b, _ := bundleIn(t, out); b.InstallationID != "" {
			t.Fatalf("a successor of an ID-less bundle without the flag carries ID %q", b.InstallationID)
		}
		code, _, stderr := c.rootSignInto(t, out, idless, 1, "--installation-id", "new")
		if code != 1 || !strings.Contains(stderr, "refusing to sign a different bundle") || !strings.Contains(stderr, "--installation-id") {
			t.Fatalf("exit %d, want the different-bundle refusal naming --installation-id: %s", code, stderr)
		}
	})
	t.Run("successor_keeps_prev_id", func(t *testing.T) {
		genesis := filepath.Join(c.dir, "genesis")
		prev, _ := bundleIn(t, genesis)
		out := filepath.Join(c.dir, "succ-keeps")
		signOK(t, out, genesis, 0)
		_, data := bundleIn(t, out)
		signOK(t, out, genesis, 1)
		if b := wantSame(t, out, data, 2); b.InstallationID != prev.InstallationID {
			t.Fatalf("successor installation ID %q, want the previous bundle's %q", b.InstallationID, prev.InstallationID)
		}
	})
}

// TestRootSuccessorPolicyPoP (owner decision 2026-10-24): successor-policy
// --pop-hosts and --pop-machines start from the previous policy's pop, set
// only the switches given, print the change and, whenever the successor's
// pop.hosts is true, the one-way note; a request that changes nothing is
// refused.
func TestRootSuccessorPolicyPoP(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	admin := filepath.Join(dir, "alice.pub")
	writeTestFile(t, admin, ssh.MarshalAuthorizedKey(pub))
	plain := filepath.Join(dir, "plain.json")
	if code, _, stderr := run(t, "root", "genesis-policy", "--admin", "alice="+admin, "--webauthn-rp-id", "keyroster.example.org", "--out", plain); code != 0 {
		t.Fatalf("genesis-policy exited %d: %s", code, stderr)
	}
	successor := func(t *testing.T, name string, extra ...string) (int, string, string, *trust.Policy) {
		t.Helper()
		out := filepath.Join(dir, name)
		code, stdout, stderr := run(t, append([]string{"root", "successor-policy", "--out", out}, extra...)...)
		if code != 0 {
			return code, stdout, stderr, nil
		}
		p, err := trust.ParsePolicy(readTestFile(t, out))
		if err != nil {
			t.Fatal(err)
		}
		return code, stdout, stderr, p
	}
	const note = "note: pop.hosts cannot be removed once set (pop_hosts_removed)"

	t.Run("successor_policy_pop_hosts_note", func(t *testing.T) {
		code, stdout, stderr, p := successor(t, "hosts.json", "--prev", plain, "--pop-hosts")
		if code != 0 || p.PoP == nil || !p.PoP.Hosts || p.PoP.Machines || p.Version != 2 {
			t.Fatalf("exit %d, stderr %q, pop %+v", code, stderr, p)
		}
		if !strings.Contains(stdout, "pop: (none) -> hosts=true machines=false") || !strings.Contains(stderr, note) {
			t.Fatalf("change or note missing:\nstdout %s\nstderr %s", stdout, stderr)
		}
		if strings.Contains(stdout, "rp_id:") || strings.Contains(stderr, "rp_id is a one-way setting") {
			t.Fatalf("an RP change is reported though the RP was not changed:\nstdout %s\nstderr %s", stdout, stderr)
		}
		if p.WebAuthn == nil || p.WebAuthn.RPID != "keyroster.example.org" {
			t.Fatalf("the RP was not carried over: %+v", p.WebAuthn)
		}
	})
	t.Run("successor_policy_keeps_pop_hosts", func(t *testing.T) {
		code, stdout, stderr, p := successor(t, "both.json", "--prev", filepath.Join(dir, "hosts.json"), "--pop-machines")
		if code != 0 || p.PoP == nil || !p.PoP.Hosts || !p.PoP.Machines || p.Version != 3 {
			t.Fatalf("exit %d, stderr %q, pop %+v", code, stderr, p)
		}
		if !strings.Contains(stdout, "pop: hosts=true machines=false -> hosts=true machines=true") || !strings.Contains(stderr, note) {
			t.Fatalf("change or note missing:\nstdout %s\nstderr %s", stdout, stderr)
		}
	})
	t.Run("successor_policy_machines_only_no_note", func(t *testing.T) {
		code, _, stderr, p := successor(t, "machines.json", "--prev", plain, "--pop-machines")
		if code != 0 || p.PoP == nil || p.PoP.Hosts || !p.PoP.Machines {
			t.Fatalf("exit %d, stderr %q, pop %+v", code, stderr, p)
		}
		if strings.Contains(stderr, note) {
			t.Fatalf("the pop.hosts note is printed although pop.hosts is false:\n%s", stderr)
		}
	})
	t.Run("successor_policy_pop_noop_refused", func(t *testing.T) {
		code, _, stderr, _ := successor(t, "noop.json", "--prev", filepath.Join(dir, "hosts.json"), "--pop-hosts")
		if code == 0 || !strings.Contains(stderr, "nothing to change") {
			t.Fatalf("a successor that changes nothing: exit %d, stderr %q", code, stderr)
		}
		if _, err := os.Stat(filepath.Join(dir, "noop.json")); !os.IsNotExist(err) {
			t.Fatal("noop.json was written")
		}
		code, _, stderr, _ = successor(t, "noop-rp.json", "--prev", plain, "--webauthn-rp-id", "keyroster.example.org")
		if code == 0 || !strings.Contains(stderr, "nothing to change") {
			t.Fatalf("an unchanged RP: exit %d, stderr %q", code, stderr)
		}
	})
	t.Run("successor_policy_rp_and_pop", func(t *testing.T) {
		code, stdout, stderr, p := successor(t, "rp-pop.json", "--prev", plain, "--webauthn-rp-id", "login.example.org", "--pop-hosts")
		if code != 0 || p.WebAuthn.RPID != "login.example.org" || p.PoP == nil || !p.PoP.Hosts {
			t.Fatalf("exit %d, stderr %q, policy %+v", code, stderr, p)
		}
		if !strings.Contains(stdout, "rp_id:   keyroster.example.org -> login.example.org") || !strings.Contains(stdout, "pop: (none) -> hosts=true") ||
			!strings.Contains(stderr, "rp_id is a one-way setting") || !strings.Contains(stderr, note) {
			t.Fatalf("output:\nstdout %s\nstderr %s", stdout, stderr)
		}
	})
	t.Run("successor_policy_origin_without_rp_refused", func(t *testing.T) {
		code, _, stderr, _ := successor(t, "origin.json", "--prev", plain, "--pop-hosts", "--webauthn-origin", "https://x.example.org")
		if code == 0 || !strings.Contains(stderr, "--webauthn-origin needs --webauthn-rp-id") {
			t.Fatalf("exit %d, stderr %q", code, stderr)
		}
	})
}

// caPrepareFile writes the prepare file of role's CA generation gen with
// the key of seed n, as keyroster-signer ca-rotate prepare writes it, and
// returns its path and the key's fingerprint (03-12e2).
func (f *goldenFixture) caPrepareFile(t *testing.T, role string, gen uint32, n byte) (string, string) {
	t.Helper()
	key := seedPub(t, n)
	pub, err := trust.ParseKey(key)
	if err != nil {
		t.Fatal(err)
	}
	data, err := trust.CanonicalJSON(caNextFile{Role: role, Generation: gen, Key: key, Alg: pub.Type(), Custody: "software"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.dir, role+"-g"+strconv.FormatUint(uint64(gen), 10)+".json")
	writeTestFile(t, path, data)
	return path, ssh.FingerprintSHA256(pub)
}

// ceremony runs a whole successor ceremony named name on the bundle in
// force under its own policy with the extra flags (03-12e2): root sign's
// display, A's and B's signatures and trust verify --prev. It returns the
// display, trust verify's output and the out-dir.
func (f *goldenFixture) ceremony(t *testing.T, name string, extra ...string) (string, string, string) {
	t.Helper()
	pol, out := filepath.Join(f.prev, "policy.json"), filepath.Join(f.dir, name)
	rs := f.display(t, pol, out, f.fpA, extra...)
	f.signWith(t, pol, out, f.fpA, extra...)
	f.signWith(t, pol, out, f.fpB, extra...)
	return rs, f.verifyPrev(t, out), out
}

// advance makes the successor in out, signed by A and B, the bundle in
// force (03-12e2).
func (f *goldenFixture) advance(t *testing.T, out string) {
	t.Helper()
	f.prev, f.prevSHA = out, fileSHA256(t, filepath.Join(out, "bundle.json"))
}

// rootSign runs root sign --prev on the bundle in force under its own
// policy with the confirmation confirm and the extra flags, and returns the
// exit code, stdout and stderr (03-12e2).
func (f *goldenFixture) rootSign(t *testing.T, out, fp, confirm string, extra ...string) (int, string, string) {
	t.Helper()
	return run(t, append([]string{"root", "sign", "--prev", f.prev, "--prev-sha256", f.prevSHA, "--roots", f.roots, "--threshold", "2",
		"--policy", filepath.Join(f.prev, "policy.json"), "--out-dir", out, "--agent-key", fp, "--confirm", confirm}, extra...)...)
}

// caFingerprint is the SHA256 fingerprint of the bundle in force's CA
// entry of role and generation gen (03-12e2).
func (f *goldenFixture) caFingerprint(t *testing.T, role string, gen uint32) string {
	t.Helper()
	b, err := trust.ParseBundle(readTestFile(t, filepath.Join(f.prev, "bundle.json")))
	if err != nil {
		t.Fatal(err)
	}
	for _, ca := range b.CAs {
		if ca.Role == role && ca.Generation == gen {
			pub, err := trust.ParseKey(ca.Key)
			if err != nil {
				t.Fatal(err)
			}
			return ssh.FingerprintSHA256(pub)
		}
	}
	t.Fatalf("the bundle in force has no %s CA generation %d", role, gen)
	return ""
}

// switchLines are the two CA-change lines of role's switch from generation
// old (fingerprint oldFP) to generation old+1 (newFP), in a successor issued
// at issued whose policies give the role the maximum TTL ttl, with the
// allowance a (03-12e2): the old key is trusted until issued plus ttl plus
// 300 s plus a, and the advised install time is issued plus a.
func switchLines(t *testing.T, role string, old uint32, oldFP, newFP, issued string, ttl, a time.Duration) string {
	t.Helper()
	at, err := time.Parse(trust.TimeFormat, issued)
	if err != nil {
		t.Fatal(err)
	}
	until := at.Add(ttl + 300*time.Second + a).Format(trust.TimeFormat)
	by := at.Add(a).Format(trust.TimeFormat)
	return "CA " + role + " gen " + strconv.FormatUint(uint64(old), 10) + " " + oldFP + ": active -> draining, trusted until " + until + "; install by " + by + " (advice)\n" +
		"CA " + role + " gen " + strconv.FormatUint(uint64(old)+1, 10) + " " + newFP + ": next -> active\n"
}

// TestRootSignSwitchFlags (03-12e2): root sign --ca-switch and
// --drain-allowance on the golden fixture, whose roots are agent keys. A
// refusal is a usage error (exit 2) with its own text and writes nothing;
// a role with no next entry is the builder's refusal (exit 1); a switch
// with any allowance from 0 to the cap signs and verifies, and root sign
// and trust verify --prev print the same two CA-change lines. The user
// profile of the fixture's policy allows 12h and the host profile 720h.
func TestRootSignSwitchFlags(t *testing.T) {
	const userTTL, hostTTL = 12 * time.Hour, 720 * time.Hour
	// refused runs root sign with a wrong confirmation, so that a check
	// that let the flags through would stop at the prompt with exit 1.
	refused := func(t *testing.T, f *goldenFixture, code int, want string, extra ...string) {
		t.Helper()
		out := filepath.Join(f.dir, "out-refused")
		got, _, stderr := f.rootSign(t, out, f.fpA, "00000000", extra...)
		if got != code || !strings.Contains(stderr, want) {
			t.Fatalf("root sign %q: exit %d, stderr %q; want exit %d and %q", extra, got, stderr, code, want)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("%s exists after a refusal (stat error %v)", out, err)
		}
	}
	// switched is a fixture whose bundle in force has the user CA
	// generation 2 (seed 40) as next, with the ceremony clock at
	// 2026-10-07T00:00:00Z.
	switched := func(t *testing.T) *goldenFixture {
		t.Helper()
		f := newGoldenFixture(t)
		f.nextInForce(t, 40)
		setCeremonyNow(t, "2026-10-07T00:00:00Z")
		return f
	}
	contains := func(t *testing.T, what, got, want string) {
		t.Helper()
		if !strings.Contains(got, want) {
			t.Fatalf("%s lacks %q:\n%s", what, want, got)
		}
	}
	// both checks root sign's display and trust verify's output.
	both := func(t *testing.T, rs, tv, want string) {
		t.Helper()
		contains(t, "root sign", rs, want)
		contains(t, "trust verify --prev", tv, want)
	}

	t.Run("ca_switch_needs_prev", func(t *testing.T) {
		// A genesis argument set that is otherwise complete, so the
		// generic required-flags check cannot be what refuses it.
		f := newGoldenFixture(t)
		setCeremonyNow(t, "2026-10-05T00:00:00Z")
		out := filepath.Join(f.dir, "out-genesis")
		code, _, stderr := run(t, "root", "sign", "--ca-pubkeys", f.caPubkeys, "--policy", filepath.Join(f.prev, "policy.json"), "--roots", f.roots,
			"--threshold", "2", "--out-dir", out, "--agent-key", f.fpA, "--confirm", "00000000", "--ca-switch", "user")
		if code != 2 || !strings.Contains(stderr, "root sign: --ca-switch needs --prev\n") {
			t.Fatalf("--ca-switch without --prev: exit %d, stderr %q", code, stderr)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("%s exists after a refusal (stat error %v)", out, err)
		}
	})
	t.Run("drain_allowance_needs_ca_switch", func(t *testing.T) {
		refused(t, switched(t), 2, "root sign: --drain-allowance needs --ca-switch\n", "--drain-allowance", "1h")
	})
	t.Run("drain_allowance_above_cap_refused", func(t *testing.T) {
		refused(t, switched(t), 2, "root sign: --drain-allowance 168h0m1s is above the cap of 168h0m0s\n",
			"--ca-switch", "user", "--drain-allowance", "168h0m1s")
	})
	t.Run("drain_allowance_negative_refused", func(t *testing.T) {
		refused(t, switched(t), 2, "root sign: --drain-allowance -1s must be a whole number of seconds from 0 to 168h0m0s\n",
			"--ca-switch", "user", "--drain-allowance", "-1s")
	})
	t.Run("drain_allowance_fraction_refused", func(t *testing.T) {
		refused(t, switched(t), 2, "root sign: --drain-allowance 1.5s must be a whole number of seconds from 0 to 168h0m0s\n",
			"--ca-switch", "user", "--drain-allowance", "1.5s")
	})
	t.Run("switch_role_without_next_refused", func(t *testing.T) {
		// The fixture's genesis bundle has no next entry.
		f := newGoldenFixture(t)
		setCeremonyNow(t, "2026-10-07T00:00:00Z")
		refused(t, f, 1, "CA user: no next entry to switch to", "--ca-switch", "user")
	})
	t.Run("drain_allowance_zero_accepted", func(t *testing.T) {
		f := switched(t)
		want := switchLines(t, "user", 1, f.caFingerprint(t, "user", 1), f.caFingerprint(t, "user", 2), "2026-10-07T00:00:00Z", userTTL, 0)
		rs, tv, _ := f.ceremony(t, "out", "--ca-switch", "user", "--drain-allowance", "0s")
		both(t, rs, tv, want)
	})
	t.Run("drain_allowance_at_cap_accepted", func(t *testing.T) {
		f := switched(t)
		want := switchLines(t, "user", 1, f.caFingerprint(t, "user", 1), f.caFingerprint(t, "user", 2), "2026-10-07T00:00:00Z", userTTL, trust.MaxDrainAllowance)
		rs, tv, _ := f.ceremony(t, "out", "--ca-switch", "user", "--drain-allowance", "168h0m0s")
		both(t, rs, tv, want)
	})
	t.Run("switch_with_next_of_another_role_accepted", func(t *testing.T) {
		f := switched(t)
		file, hfp := f.caPrepareFile(t, "host", 2, 41)
		want := switchLines(t, "user", 1, f.caFingerprint(t, "user", 1), f.caFingerprint(t, "user", 2), "2026-10-07T00:00:00Z", userTTL, 24*time.Hour) +
			"CA host gen 2 " + hfp + ": none -> next\n"
		rs, tv, _ := f.ceremony(t, "out", "--ca-switch", "user", "--ca-next", "host="+file, "--ca-next-fingerprint", "host="+hfp)
		both(t, rs, tv, want)
	})
	t.Run("two_roles_switch_accepted", func(t *testing.T) {
		f := switched(t)
		file, hfp := f.caPrepareFile(t, "host", 2, 41)
		_, _, out := f.ceremony(t, "out-host-next", "--ca-next", "host="+file, "--ca-next-fingerprint", "host="+hfp)
		f.advance(t, out)
		setCeremonyNow(t, "2026-10-07T01:00:00Z")
		want := switchLines(t, "user", 1, f.caFingerprint(t, "user", 1), f.caFingerprint(t, "user", 2), "2026-10-07T01:00:00Z", userTTL, time.Hour) +
			switchLines(t, "host", 1, f.caFingerprint(t, "host", 1), hfp, "2026-10-07T01:00:00Z", hostTTL, time.Hour)
		rs, tv, _ := f.ceremony(t, "out-switch", "--ca-switch", "user", "--ca-switch", "host", "--drain-allowance", "1h")
		both(t, rs, tv, want)
	})
	t.Run("second_switch_over_a_draining_entry_accepted", func(t *testing.T) {
		// Roles switch one at a time, and a role switches again while
		// its earlier key still drains: that entry prints no line.
		f := switched(t)
		fp1, fp2 := f.caFingerprint(t, "user", 1), f.caFingerprint(t, "user", 2)
		_, _, out := f.ceremony(t, "out-switch-1", "--ca-switch", "user")
		f.advance(t, out)
		setCeremonyNow(t, "2026-10-07T01:00:00Z")
		file, fp3 := f.caPrepareFile(t, "user", 3, 42)
		_, _, out = f.ceremony(t, "out-next-3", "--ca-next", "user="+file, "--ca-next-fingerprint", "user="+fp3)
		f.advance(t, out)
		setCeremonyNow(t, "2026-10-07T02:00:00Z")
		want := switchLines(t, "user", 2, fp2, fp3, "2026-10-07T02:00:00Z", userTTL, time.Hour)
		rs, tv, _ := f.ceremony(t, "out-switch-2", "--ca-switch", "user", "--drain-allowance", "1h")
		both(t, rs, tv, want)
		for _, got := range []string{rs, tv} {
			if strings.Contains(got, "CA user gen 1 "+fp1) {
				t.Fatalf("the second switch prints a line for the draining generation 1:\n%s", got)
			}
		}
	})
	t.Run("repeat_in_the_same_dir_signs_the_same_bundle", func(t *testing.T) {
		// A second root in the same out-dir, later, rebuilds the stored
		// successor with its issued_at and signs those bytes.
		f := switched(t)
		ca := []string{"--ca-switch", "user", "--drain-allowance", "1h"}
		pol, out := filepath.Join(f.prev, "policy.json"), filepath.Join(f.dir, "out")
		f.display(t, pol, out, f.fpA, ca...)
		f.signWith(t, pol, out, f.fpA, ca...)
		before := readTestFile(t, filepath.Join(out, "bundle.json"))
		setCeremonyNow(t, "2026-10-07T06:00:00Z")
		f.signWith(t, pol, out, f.fpB, ca...)
		if after := readTestFile(t, filepath.Join(out, "bundle.json")); !bytes.Equal(after, before) {
			t.Fatal("bundle.json changed when the second root signed")
		}
		want := switchLines(t, "user", 1, f.caFingerprint(t, "user", 1), f.caFingerprint(t, "user", 2), "2026-10-07T00:00:00Z", userTTL, time.Hour)
		contains(t, "trust verify --prev", f.verifyPrev(t, out), want)
	})
	t.Run("repeat_with_another_allowance_refused", func(t *testing.T) {
		// Other switch flags in the same out-dir build another bundle:
		// refused, the switch's flags named among the inputs, and nothing
		// is signed. A refused bundle is burned and the repeat uses a
		// fresh out-dir.
		f := switched(t)
		ca := []string{"--ca-switch", "user", "--drain-allowance", "1h"}
		pol, out := filepath.Join(f.prev, "policy.json"), filepath.Join(f.dir, "out")
		f.display(t, pol, out, f.fpA, ca...)
		f.signWith(t, pol, out, f.fpA, ca...)
		confirm := fileSHA256(t, filepath.Join(out, "bundle.json"))[:8]
		sigs := func() []byte {
			return append(readTestFile(t, filepath.Join(out, "bundle.json.sigs")), readTestFile(t, filepath.Join(out, "policy.json.sigs"))...)
		}
		before := sigs()
		for _, extra := range [][]string{{"--ca-switch", "user", "--drain-allowance", "2h"}, {"--ca-switch", "user"}, nil} {
			code, _, stderr := f.rootSign(t, out, f.fpB, confirm, extra...)
			if code != 1 || !strings.Contains(stderr, "does not match "+successorInputs+"; refusing to sign a different bundle") {
				t.Fatalf("a second root with %q: exit %d, stderr %q", extra, code, stderr)
			}
		}
		if !bytes.Equal(sigs(), before) {
			t.Fatal("a refused repeat wrote a signature")
		}
	})
	// A successor that changes the role's max_ttl in the same ceremony: the
	// end is the ceremony's issued_at plus the larger of the policy in
	// force's and the successor's user max_ttl, 300 s and the allowance.
	// root sign (root.go) and trust verify --prev (trust.go) each pass the
	// two policies to CAChanges, so a lowered successor catches a successor
	// passed twice and a raised one catches the policy in force passed
	// twice (pre-merge review).
	for _, c := range []struct {
		name string
		next time.Duration
		ttl  time.Duration
	}{
		{"successor_policy_lowers_the_user_max_ttl", time.Hour, userTTL},
		{"successor_policy_raises_the_user_max_ttl", 24 * time.Hour, 24 * time.Hour},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := switched(t)
			base := readTestFile(t, filepath.Join(f.prev, "policy.json"))
			next := diffSuccessor(t, base, func(p *trust.Policy) {
				for i := range p.CAProfiles {
					if p.CAProfiles[i].Role == "user" {
						p.CAProfiles[i].MaxTTLSeconds = uint64(c.next / time.Second) //nolint:gosec // G115: a positive test constant
					}
				}
			})
			pol, out := filepath.Join(f.dir, "policy-next.json"), filepath.Join(f.dir, "out")
			writeTestFile(t, pol, next)
			ca := []string{"--ca-switch", "user", "--drain-allowance", "1h"}
			rs := f.display(t, pol, out, f.fpA, ca...)
			f.signWith(t, pol, out, f.fpA, ca...)
			f.signWith(t, pol, out, f.fpB, ca...)
			tv := f.verifyPrev(t, out)
			want := switchLines(t, "user", 1, f.caFingerprint(t, "user", 1), f.caFingerprint(t, "user", 2), "2026-10-07T00:00:00Z", c.ttl, time.Hour)
			both(t, rs, tv, want)
			// The successor policy really is the one that changes.
			both(t, rs, tv, "Successor policy: v2, sha256 "+trust.SHA256Hex(next))
		})
	}
	t.Run("switch_signs_and_verifies", func(t *testing.T) {
		f := switched(t)
		want := switchLines(t, "user", 1, f.caFingerprint(t, "user", 1), f.caFingerprint(t, "user", 2), "2026-10-07T00:00:00Z", userTTL, 90*time.Second)
		if !strings.Contains(want, ": active -> draining, trusted until 2026-10-07T12:06:30Z; install by 2026-10-07T00:01:30Z (advice)\n") {
			t.Fatalf("switchLines = %q", want)
		}
		rs, tv, _ := f.ceremony(t, "out", "--ca-switch", "user", "--drain-allowance", "90s")
		both(t, rs, tv, want)
	})
}

// TestRootSignLogRotate (03-13b): root sign --log-rotate on the golden
// fixture, whose roots are agent keys. The flag takes the log prepare file
// that keyroster-signer ca-rotate prepare --role log writes, with the key's
// fingerprint as read from the signer console. A usage refusal is exit 2,
// a wrong fingerprint or a prepare file of another role exit 1, each before
// anything is written; the flag combines with the CA flags.
func TestRootSignLogRotate(t *testing.T) {
	// refused runs root sign with a wrong confirmation, so that a check
	// that let the flags through would stop at the prompt with exit 1,
	// after prepareBundle wrote the out-dir.
	refused := func(t *testing.T, f *goldenFixture, code int, want string, extra ...string) {
		t.Helper()
		out := filepath.Join(f.dir, "out-refused")
		got, _, stderr := f.rootSign(t, out, f.fpA, "00000000", extra...)
		if got != code || !strings.Contains(stderr, want) {
			t.Fatalf("root sign %q: exit %d, stderr %q; want exit %d and %q", extra, got, stderr, code, want)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("%s exists after a refusal (stat error %v)", out, err)
		}
	}
	fixture := func(t *testing.T) *goldenFixture {
		t.Helper()
		f := newGoldenFixture(t)
		setCeremonyNow(t, "2026-10-06T00:00:00Z")
		return f
	}

	t.Run("log_rotate_fingerprint_mismatch", func(t *testing.T) {
		f := fixture(t)
		file, fp := f.caPrepareFile(t, "log", 2, 50)
		_, other := f.caPrepareFile(t, "log", 3, 51)
		refused(t, f, 1, "log_rotate_fingerprint_mismatch: --log-rotate-fingerprint "+other+" is not the key of "+file+" ("+fp+"); nothing was written or signed",
			"--log-rotate", file, "--log-rotate-fingerprint", other)
	})
	t.Run("log_rotate_needs_fingerprint", func(t *testing.T) {
		f := fixture(t)
		file, _ := f.caPrepareFile(t, "log", 2, 50)
		refused(t, f, 2, "root sign: --log-rotate needs --log-rotate-fingerprint SHA256:...\n", "--log-rotate", file)
	})
	t.Run("log_rotate_fingerprint_without_file", func(t *testing.T) {
		f := fixture(t)
		_, fp := f.caPrepareFile(t, "log", 2, 50)
		refused(t, f, 2, "root sign: --log-rotate-fingerprint needs --log-rotate FILE\n", "--log-rotate-fingerprint", fp)
	})
	t.Run("log_rotate_needs_prev", func(t *testing.T) {
		// A genesis argument set that is otherwise complete, so the
		// generic required-flags check cannot be what refuses it; each of
		// the two flags alone and both together.
		f := fixture(t)
		file, fp := f.caPrepareFile(t, "log", 2, 50)
		for i, flagArgs := range [][]string{{"--log-rotate", file, "--log-rotate-fingerprint", fp}, {"--log-rotate", file}, {"--log-rotate-fingerprint", fp}} {
			out := filepath.Join(f.dir, "out-genesis-"+strconv.Itoa(i))
			code, _, stderr := run(t, append([]string{"root", "sign", "--ca-pubkeys", f.caPubkeys, "--policy", filepath.Join(f.prev, "policy.json"), "--roots", f.roots,
				"--threshold", "2", "--out-dir", out, "--agent-key", f.fpA, "--confirm", "00000000"}, flagArgs...)...)
			if code != 2 || !strings.Contains(stderr, "root sign: --log-rotate and --log-rotate-fingerprint need --prev\n") {
				t.Fatalf("%q without --prev: exit %d, stderr %q", flagArgs, code, stderr)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatalf("%s exists after a refusal (stat error %v)", out, err)
			}
		}
	})
	t.Run("log_rotate_file_of_ca_role_refused", func(t *testing.T) {
		// The right fingerprint, so the role is what refuses the file.
		f := fixture(t)
		for i, role := range []string{"user", "host", "machine"} {
			file, fp := f.caPrepareFile(t, role, 2, byte(50+i))
			refused(t, f, 1, "--log-rotate "+file+": "+file+`: the prepare file names role "`+role+`", a CA role: give it to --ca-next or --ca-emergency, not --log-rotate; nothing was written or signed`,
				"--log-rotate", file, "--log-rotate-fingerprint", fp)
		}
	})
	t.Run("log_rotate_file_of_ops_role_refused", func(t *testing.T) {
		f := fixture(t)
		file, fp := f.caPrepareFile(t, "ops", 2, 50)
		refused(t, f, 1, "--log-rotate "+file+": "+file+`: the prepare file names role "ops": an ops-key rotation is not supported yet (03-13c); nothing was written or signed`,
			"--log-rotate", file, "--log-rotate-fingerprint", fp)
	})
	t.Run("log_rotate_with_ca_next_ok", func(t *testing.T) {
		// One ceremony adds the user CA generation 2 as next and replaces
		// the log key. A co-signer who leaves out the log flags builds
		// another bundle and is refused, with nothing signed.
		f := fixture(t)
		prev, err := trust.ParseBundle(readTestFile(t, filepath.Join(f.prev, "bundle.json")))
		if err != nil {
			t.Fatal(err)
		}
		oldLog, err := trust.ParseKey(prev.Log.Key)
		if err != nil {
			t.Fatal(err)
		}
		userFile, userFP := f.caPrepareFile(t, "user", 2, 41)
		logFile, logFP := f.caPrepareFile(t, "log", 2, 50)
		ca := []string{"--ca-next", "user=" + userFile, "--ca-next-fingerprint", "user=" + userFP}
		lr := append(slices.Clone(ca), "--log-rotate", logFile, "--log-rotate-fingerprint", logFP)
		pol, out := filepath.Join(f.prev, "policy.json"), filepath.Join(f.dir, "out")
		rs := f.display(t, pol, out, f.fpA, lr...)
		f.signWith(t, pol, out, f.fpA, lr...)
		sigs := func() []byte {
			return append(readTestFile(t, filepath.Join(out, "bundle.json.sigs")), readTestFile(t, filepath.Join(out, "policy.json.sigs"))...)
		}
		before := sigs()
		confirm := fileSHA256(t, filepath.Join(out, "bundle.json"))[:8]
		if code, _, stderr := f.rootSign(t, out, f.fpB, confirm, ca...); code != 1 || !strings.Contains(stderr, "refusing to sign a different bundle") {
			t.Fatalf("a co-signer without the log flags: exit %d, stderr %q", code, stderr)
		}
		if !bytes.Equal(sigs(), before) {
			t.Fatal("a refused co-signer wrote a signature")
		}
		f.signWith(t, pol, out, f.fpB, lr...)
		tv := f.verifyPrev(t, out)
		logPub, err := trust.ParseKey(seedPub(t, 50))
		if err != nil {
			t.Fatal(err)
		}
		origin := trust.LogOrigin(logPub)
		for _, want := range []string{
			"CA user gen 2 " + userFP + ": none -> next\n",
			"Log key change: CHANGED " + ssh.FingerprintSHA256(oldLog) + " -> " + logFP + ", new origin " + origin + "\n",
			"Ops key change: unchanged\n",
		} {
			for what, got := range map[string]string{"root sign": rs, "trust verify --prev": tv} {
				if !strings.Contains(got, want) {
					t.Fatalf("%s lacks %q:\n%s", what, want, got)
				}
			}
		}
		b, err := trust.ParseBundle(readTestFile(t, filepath.Join(out, "bundle.json")))
		if err != nil {
			t.Fatal(err)
		}
		if want := (trust.LogEntry{Key: seedPub(t, 50), Alg: ssh.KeyAlgoED25519, Custody: "software", Origin: origin}); b.Log != want {
			t.Fatalf("the successor's log entry %+v, want %+v", b.Log, want)
		}
		if b.OpsKey != prev.OpsKey {
			t.Fatalf("the successor's ops key %+v, want the one in force %+v", b.OpsKey, prev.OpsKey)
		}
	})
}
