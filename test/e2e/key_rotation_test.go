//go:build e2e && e2ekeyrotation

package e2e

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Labontese/keyroster/internal/agent/spool"
	"github.com/Labontese/keyroster/internal/directory"
	"github.com/Labontese/keyroster/internal/signerclient"
	"github.com/Labontese/keyroster/internal/trust"
	"github.com/Labontese/keyroster/internal/wire"
)

// keyRotLine is logged once, as TestEmergencyCARotation's last statement,
// so that the lane's log shows the test ran to its end (03-13).
const keyRotLine = "emergency CA replacement: a fresh and a next user CA key took over, and the retired key revoked by key was refused by the host that kept the old bundle"

// keyRotFailedLogin is the start of the sshd log line (LogLevel VERBOSE)
// for a refused publickey login of user from src, which a certificate
// signed by a CA key that TrustedUserCAKeys does not list gets. A copy of
// caRotFailedLogin, which the e2ekeyrotation tag does not compile (03-13).
func keyRotFailedLogin(user, src string) string {
	return "Failed publickey for " + user + " from " + src + " port"
}

// keyRotKeyLine is the trust.FormatKey line of the OpenSSH .pub file path
// (a copy of caRotKeyLine, 03-13).
func keyRotKeyLine(t *testing.T, path string) string {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(readPub(t, path)))
	if err != nil {
		t.Fatal(err)
	}
	return trust.FormatKey(pub)
}

// keyRotUserCALines are the user CA lines of the live user_ca_keys of h,
// in file order: the file also lists the machine CA keys, which are
// dropped (a copy of caRotUserCALines, 03-13).
func keyRotUserCALines(t *testing.T, h *agentHost, userCAs ...string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.root, "etc", "ssh", "keyroster", "current", "user_ca_keys")) //nolint:gosec // test fixture
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		for _, u := range userCAs {
			if l == u {
				out = append(out, l)
			}
		}
	}
	return out
}

// keyRotCeremony runs root sign --prev prevDir (its recorded SHA-256
// prevSHA) with the root in rootAgent and the CA flags ca, into out: first
// with a wrong confirmation, which signs nothing, then with the real hash
// prefix. It returns the display. Then trust verify --prev checks the
// signed successor against the pin (a copy of caRotCeremony, 03-13).
func keyRotCeremony(t *testing.T, rootAgent, rootFP, rootsPub, prevDir, prevSHA, out string, ca ...string) string {
	t.Helper()
	sign := append([]string{"root", "sign", "--prev", prevDir, "--prev-sha256", prevSHA, "--roots", rootsPub, "--threshold", "1",
		"--policy", filepath.Join(prevDir, "policy.json"), "--out-dir", out, "--agent-key", rootFP}, ca...)
	code, display := keyrosterWithAgent(t, rootAgent, append(sign, "--confirm", "00000000")...)
	if code != 1 || !strings.Contains(display, "nothing was signed") {
		t.Fatalf("root sign --prev %v with a wrong confirmation exited %d:\n%s", ca, code, display)
	}
	succ, err := os.ReadFile(filepath.Join(out, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	if code, msg := keyrosterWithAgent(t, rootAgent, append(sign, "--confirm", trust.SHA256Hex(succ)[:8])...); code != 0 {
		t.Fatalf("root sign --prev %v exited %d:\n%s", ca, code, msg)
	}
	code, verified := runKeyroster(t, "trust", "verify", "--prev", prevDir, "--prev-sha256", prevSHA, "--pin", rootFP, "--threshold", "1",
		"--bundle", filepath.Join(out, "bundle.json"), "--policy", filepath.Join(out, "policy.json"))
	if code != 0 || !strings.Contains(verified, "OK: successor of trust bundle") {
		t.Fatalf("trust verify --prev of %s exited %d:\n%s", out, code, verified)
	}
	return display + verified
}

// keyRotInstall installs the successor in dir on env's stopped signer and
// starts serve again; it returns the new stop function (a copy of
// caRotInstall, 03-13).
func keyRotInstall(t *testing.T, env *signerEnv, dir string, version string) func() {
	t.Helper()
	if code, out := env.signerCmd(t, "install-bundle", "--state-dir", env.StateDir,
		"--bundle", filepath.Join(dir, "bundle.json"), "--policy", filepath.Join(dir, "policy.json")); code != 0 ||
		!strings.Contains(out, "installed bundle version "+version) {
		t.Fatalf("install-bundle of %s exited %d:\n%s", dir, code, out)
	}
	return serveStoppable(t, env)
}

// keyRotDirectory builds an installation-bound directory as agentDirectory
// does (role ops with principal role:ops, host group lab mapping account to
// ops), with one host entry in host group lab per name in hosts, named by
// the host key in the .pub file hosts maps it to (03-13).
func keyRotDirectory(t *testing.T, env *signerEnv, account string, hosts map[string]string) []byte {
	t.Helper()
	d := &directory.Directory{Version: 1, Prev: trust.GenesisPrev, Users: []directory.User{}, Groups: []directory.Group{},
		Roles:          []directory.Role{{Name: "ops", Principals: []string{"role:ops"}, MaxTTLSeconds: 3600, Extensions: []string{}, Users: []string{}, Groups: []string{}}},
		HostGroups:     []directory.HostGroup{{Name: "lab", Accounts: []directory.AccountMap{{Account: account, Roles: []string{"ops"}}}}},
		Hosts:          []directory.Host{},
		InstallationID: env.InstallationID,
	}
	for name, hostKeyPub := range hosts {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(readPub(t, hostKeyPub)))
		if err != nil {
			t.Fatal(err)
		}
		d.Hosts = append(d.Hosts, directory.Host{Name: name, HostGroup: "lab", Keys: []string{trust.FormatKey(key)}, Principals: []string{name}, Status: directory.StatusActive})
	}
	d.Sort()
	doc, err := d.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.Parse(doc); err != nil {
		t.Fatalf("test directory: %v", err)
	}
	return doc
}

// keyRotSpool writes h's spool as refreshSpool does, but with the bundle
// and policy of st, a status saved earlier, in place of the signer's
// current ones: the host is held back on that bundle while it takes the
// signer's current directory and KRL (03-13).
func keyRotSpool(t *testing.T, h *agentHost, st *wire.StatusResponse) {
	t.Helper()
	ctx := context.Background()
	pol, err := trust.ParsePolicy(st.Policy)
	if err != nil {
		t.Fatal(err)
	}
	s := spool.State{
		Bundles:  map[uint64]spool.Doc{st.BundleVersion: {Body: st.Bundle, Sigs: st.BundleSigs}},
		Policies: map[uint64]spool.Doc{pol.Version: {Body: st.Policy, Sigs: st.PolicySigs}},
	}
	dir, err := signerclient.GetDirectory(ctx, h.signer.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if dir.Version > 0 {
		s.Directories = map[uint64]spool.Doc{dir.Version: {Body: dir.Directory, Sigs: dir.Sigs}}
	}
	k, err := signerclient.GetKRL(ctx, h.signer.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if len(k.KRL) > 0 {
		var m struct {
			Version uint64 `json:"krl_version"`
		}
		if err := json.Unmarshal(k.Manifest, &m); err != nil {
			t.Fatal(err)
		}
		s.KRLs = map[uint64]spool.KRLFiles{m.Version: {KRL: k.KRL, Manifest: k.Manifest, Sig: k.Sig}}
	}
	if err := spool.Write(h.spoolDr, s); err != nil {
		t.Fatal(err)
	}
}

// TestEmergencyCARotation (03-13, D-14, KEY-08, REVOKE-01) replaces a
// compromised user CA key end to end, with the real binaries, a
// keyroster-server and two hosts whose sshd keyroster-agent drives. The
// active key is refused as a key revocation. A freshly prepared key
// replaces it in one root ceremony (a wrong fingerprint refused first):
// host A, which applies the successor, refuses the old CA's certificate
// and, after one intermediate step of LoginGraceTime plus 30 s in which
// neither key is trusted, accepts the new one. The retired key is then
// revoked by key, and host B, which kept the old bundle, refuses the old
// CA's certificate through the KRL alone. A next key then replaces the
// fresh one with no wait, and the exported log verifies across all of it
// (the e2e-keyrotation lane, 9.5p1 and 10.5p1).
func TestEmergencyCARotation(t *testing.T) {
	// 1. Setup: the server and a stoppable signer, the admin's CLI, the
	// root, two hosts named in one directory, and c1 on both.
	login := currentUser(t)
	env := startServerEnv(t, serverOpts{PoPHosts: true, StoppableSigner: true})
	sg := env.Signer
	admin := adminCLI(t, env, sg.AdminFingerprint)
	keys := t.TempDir()
	rootAgent, rootFP, rootsPub := sg.RootAgent, sg.RootFingerprints[0], filepath.Join(filepath.Dir(sg.BundleDir), "roots.pub")
	hA := newAgentHost(t, sg)
	hB := newAgentHost(t, sg)
	installAgentDirectory(t, sg, keyRotDirectory(t, sg, login, map[string]string{"web1": hA.sshd.hostKey, "web2": hB.sshd.hostKey}))
	c1 := issueAgentCert(t, sg, "c1", "role:ops")
	for _, h := range []struct {
		name string
		h    *agentHost
	}{{"A", hA}, {"B", hB}} {
		h.h.refreshSpool(t)
		if code, r, stderr := h.h.apply(t); code != 0 || !r.Reloaded || r.SelfTest != "pass" {
			t.Fatalf("step 1: the first install on host %s: exit %d, report %+v\nstderr:\n%s", h.name, code, r, stderr)
		}
		h.h.wantAccepted(t, "step 1: c1 after the first install on host "+h.name, c1, login)
	}
	gen1, fp1 := keyRotKeyLine(t, sg.UserCAPub), fingerprint(t, sg.UserCAPub)

	// 2. The active key is refused as a key (admin request 1).
	code, out, errOut := env.keyroster(t, admin, "", "revoke", "key", sg.UserCAPub, "--reason", "e2e active CA key")
	if both := out + errOut; code == 0 || !strings.Contains(both, "an active or next CA key") || !strings.Contains(both, "nothing was revoked") {
		t.Fatalf("step 2: keyroster revoke key of the active user CA key exited %d, want a refusal naming an active or next CA key:\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}

	// 3. Prepare generation 2 with the signer stopped, refuse a wrong
	// fingerprint, sign the emergency successor and install it. Host B's
	// status is saved first: it keeps that bundle from here on.
	old, err := signerclient.Status(context.Background(), sg.Socket)
	if err != nil {
		t.Fatalf("step 3: status for host B: %v", err)
	}
	env.StopSigner()
	k2 := filepath.Join(keys, "user_g2")
	sshKeygen(t, "-q", "-t", "ed25519", "-N", "", "-C", "user-g2", "-f", k2)
	sshAdd(t, sg.RoleAgent, k2)
	fp2, gen2 := fingerprint(t, k2+".pub"), keyRotKeyLine(t, k2+".pub")
	prepared2 := filepath.Join(keys, "user-g2.json")
	if code, out := sg.signerCmd(t, "ca-rotate", "prepare", "--state-dir", sg.StateDir, "--role", "user", "--key", fp2, "--out", prepared2); code != 0 ||
		!strings.Contains(out, "role user generation 2 "+fp2) {
		t.Fatalf("step 3: ca-rotate prepare of generation 2 exited %d:\n%s", code, out)
	}
	v1, err := os.ReadFile(filepath.Join(sg.BundleDir, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	wrong := filepath.Join(keys, "succ-wrong-fp")
	if code, out := keyrosterWithAgent(t, rootAgent, "root", "sign", "--prev", sg.BundleDir, "--prev-sha256", trust.SHA256Hex(v1),
		"--roots", rootsPub, "--threshold", "1", "--policy", filepath.Join(sg.BundleDir, "policy.json"), "--out-dir", wrong,
		"--agent-key", rootFP, "--ca-emergency", "user="+prepared2, "--ca-emergency-fingerprint", "user="+rootFP, "--confirm", "00000000"); code != 1 ||
		!strings.Contains(out, "ca_emergency_fingerprint_mismatch") {
		t.Fatalf("step 3: root sign with a wrong --ca-emergency-fingerprint exited %d, want 1 and ca_emergency_fingerprint_mismatch:\n%s", code, out)
	}
	if _, err := os.Stat(wrong); !os.IsNotExist(err) {
		t.Fatalf("step 3: %s exists after the refused root sign (stat error %v)", wrong, err)
	}
	succ := filepath.Join(keys, "succ-emergency-fresh")
	out = keyRotCeremony(t, rootAgent, rootFP, rootsPub, sg.BundleDir, trust.SHA256Hex(v1), succ,
		"--ca-emergency", "user="+prepared2, "--ca-emergency-fingerprint", "user="+fp2)
	for _, want := range []string{
		"CA user gen 1 " + fp1 + ": active -> retired; EMERGENCY: retired without a drain\n",
		"CA user gen 2 " + fp2 + ": none -> active\n",
	} {
		if n := strings.Count(out, want); n != 2 {
			t.Fatalf("step 3: root sign and trust verify print %q %d times, want once each:\n%s", want, n, out)
		}
	}
	stop := keyRotInstall(t, sg, succ, "2")
	c2 := issueAgentCert(t, sg, "c2", "role:ops")
	if got := parseCertInfo(t, sshKeygen(t, "-L", "-f", c2.cert)).signingCAFP; got != fp2 {
		t.Fatalf("step 3: c2 is signed by CA %s, want generation 2's %s", got, fp2)
	}

	// 4. Host A applies the fresh replacement through one intermediate
	// step, in which neither user CA key is trusted.
	hA.refreshSpool(t)
	before := hA.current(t)
	run := hA.start(t)
	deadline := time.Now().Add(15 * time.Second)
	for hA.current(t) == before {
		if time.Now().After(deadline) {
			t.Fatal("step 4: current never moved to the intermediate generation")
		}
		time.Sleep(20 * time.Millisecond)
	}
	mid := hA.current(t)
	// The marker names that intermediate, and moves to step final right
	// after the swap: the next swap is the final one.
	for {
		pending, err := os.ReadFile(filepath.Join(hA.state, "pending.json"))
		var m struct {
			Intermediate uint64 `json:"intermediate"`
			Step         string `json:"step"`
		}
		if err == nil && json.Unmarshal(pending, &m) == nil && "gen/"+strconv.FormatUint(m.Intermediate, 10) == mid && m.Step == "final" {
			break
		}
		if time.Now().After(deadline) || hA.current(t) != mid {
			t.Fatalf("step 4: while current names %s, pending.json = %s (%v); want that intermediate at step final", mid, pending, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Neither user CA key is in the intermediate's user CA file.
	if got := keyRotUserCALines(t, hA, gen1, gen2); len(got) != 0 {
		t.Fatalf("step 4: while current names %s, live user CA lines of host A %q, want none", mid, got)
	}
	hA.wantRefused(t, "step 4: c1 while current names the intermediate", c1, login, "127.0.0.2", keyRotFailedLogin(login, "127.0.0.2"))
	hA.wantRefused(t, "step 4: c2 while current names the intermediate", c2, login, "127.0.0.3", keyRotFailedLogin(login, "127.0.0.3"))
	code, r, stderr := run.finish(t)
	if code != 0 || r.Intermediate == 0 || r.WaitedMS < int64(agentLoginGrace+30)*1000 || r.SelfTest != "pass" || r.Reloaded {
		t.Fatalf("step 4: the emergency successor on host A: exit %d, report %+v\nstderr:\n%s", code, r, stderr)
	}
	hA.wantAccepted(t, "step 4: c2 after the final swap", c2, login)
	hA.wantRefused(t, "step 4: c1 after the final swap", c1, login, "127.0.0.4", keyRotFailedLogin(login, "127.0.0.4"))
	if got := keyRotUserCALines(t, hA, gen1, gen2); len(got) != 1 || got[0] != gen2 {
		t.Fatalf("step 4: live user CA lines of host A %q, want generation 2 only", got)
	}

	// 5. Host B, which kept the old bundle, still accepts c1.
	hB.wantAccepted(t, "step 5: c1 on host B, which kept the old bundle", c1, login)

	// 6. Revocation by key: the new active key is refused (admin request
	// 2), the retired one is revoked (admin request 3).
	code, out, errOut = env.keyroster(t, admin, "", "revoke", "key", k2+".pub", "--reason", "e2e new active CA key")
	if both := out + errOut; code == 0 || !strings.Contains(both, "an active or next CA key") {
		t.Fatalf("step 6: keyroster revoke key of the new active user CA key exited %d, want a refusal naming an active or next CA key:\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	code, out, errOut = env.keyroster(t, admin, "", "revoke", "key", sg.UserCAPub, "--reason", "e2e retired CA key")
	wantLine := "This is the user CA key of generation 1, retired in trust bundle v2: every certificate it signed is refused, valid ones too, wherever this KRL is applied; the key takes one of the KRL's 1000 explicit-key slots for good."
	if code != 0 || !strings.Contains(out, "The server reports key "+fp1+" revoked") || !strings.Contains(out, wantLine) {
		t.Fatalf("step 6: keyroster revoke key of the retired user CA key exited %d, want 0 with %q:\nstdout:\n%s\nstderr:\n%s\nserver log:\n%s", code, wantLine, out, errOut, env.Stderr.String())
	}

	// 7. Host B, still on the old bundle, takes the new KRL and refuses c1
	// through it alone; host A applies the same KRL and keeps c2.
	keyRotSpool(t, hB, old)
	if code, r, stderr := hB.apply(t); code != 0 || r.SelfTest != "pass" {
		t.Fatalf("step 7: the KRL under the old bundle on host B: exit %d, report %+v\nstderr:\n%s", code, r, stderr)
	}
	if got := keyRotUserCALines(t, hB, gen1, gen2); len(got) != 1 || got[0] != gen1 {
		t.Fatalf("step 7: live user CA lines of host B %q, want generation 1 only", got)
	}
	hB.wantRefused(t, "step 7: c1 on host B through the KRL", c1, login, "127.0.0.5", logRevoked)
	if code, out := sshKeygenQ(t, filepath.Join(hB.root, "etc", "ssh", "keyroster", "current", "revoked.krl"), c1.cert); code != 1 || !strings.Contains(out, "REVOKED") {
		t.Fatalf("step 7: ssh-keygen -Q of host B's live KRL and c1 exited %d, want 1 and REVOKED:\n%s", code, out)
	}
	hA.refreshSpool(t)
	if code, r, stderr := hA.apply(t); code != 0 {
		t.Fatalf("step 7: the KRL on host A: exit %d, report %+v\nstderr:\n%s", code, r, stderr)
	}
	hA.wantAccepted(t, "step 7: c2 on host A after the KRL", c2, login)

	// 8. The next-key replacement: ceremony 1 adds generation 3 as next,
	// then an emergency promotes it, with no wait on host A.
	stop()
	k3 := filepath.Join(keys, "user_g3")
	sshKeygen(t, "-q", "-t", "ed25519", "-N", "", "-C", "user-g3", "-f", k3)
	sshAdd(t, sg.RoleAgent, k3)
	fp3, gen3 := fingerprint(t, k3+".pub"), keyRotKeyLine(t, k3+".pub")
	prepared3 := filepath.Join(keys, "user-g3.json")
	if code, out := sg.signerCmd(t, "ca-rotate", "prepare", "--state-dir", sg.StateDir, "--role", "user", "--key", fp3, "--out", prepared3); code != 0 ||
		!strings.Contains(out, "role user generation 3 "+fp3) {
		t.Fatalf("step 8: ca-rotate prepare of generation 3 exited %d:\n%s", code, out)
	}
	v2, err := os.ReadFile(filepath.Join(succ, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	next3 := filepath.Join(keys, "succ-next")
	out = keyRotCeremony(t, rootAgent, rootFP, rootsPub, succ, trust.SHA256Hex(v2), next3,
		"--ca-next", "user="+prepared3, "--ca-next-fingerprint", "user="+fp3)
	if n := strings.Count(out, "CA user gen 3 "+fp3+": none -> next\n"); n != 2 {
		t.Fatalf("step 8: root sign and trust verify print the next line %d times, want once each:\n%s", n, out)
	}
	stop = keyRotInstall(t, sg, next3, "3")
	hA.refreshSpool(t)
	code, r, stderr = hA.apply(t)
	if code != 0 || r.WaitedMS < int64(agentLoginGrace+30)*1000 || r.Intermediate != 0 || r.SelfTest != "pass" {
		t.Fatalf("step 8: the next key on host A: exit %d, report %+v\nstderr:\n%s", code, r, stderr)
	}
	if got := keyRotUserCALines(t, hA, gen2, gen3); len(got) != 2 || got[0] != gen2 || got[1] != gen3 {
		t.Fatalf("step 8: live user CA lines of host A %q, want generation 2 then generation 3", got)
	}
	stop()
	v3, err := os.ReadFile(filepath.Join(next3, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	promoted := filepath.Join(keys, "succ-emergency-next")
	out = keyRotCeremony(t, rootAgent, rootFP, rootsPub, next3, trust.SHA256Hex(v3), promoted, "--ca-emergency", "user")
	for _, want := range []string{
		"CA user gen 2 " + fp2 + ": active -> retired; EMERGENCY: retired without a drain\n",
		"CA user gen 3 " + fp3 + ": next -> active\n",
	} {
		if n := strings.Count(out, want); n != 2 {
			t.Fatalf("step 8: root sign and trust verify print %q %d times, want once each:\n%s", want, n, out)
		}
	}
	_ = keyRotInstall(t, sg, promoted, "4") // serve stops at the test's cleanup
	hA.refreshSpool(t)
	code, r, stderr = hA.apply(t)
	if code != 0 || r.Intermediate != 0 || r.WaitedMS >= int64(agentLoginGrace)*1000 || r.Reloaded || r.SelfTest != "pass" {
		t.Fatalf("step 8: the promoted next key on host A: exit %d, report %+v\nstderr:\n%s", code, r, stderr)
	}
	if got := keyRotUserCALines(t, hA, gen1, gen2, gen3); len(got) != 1 || got[0] != gen3 {
		t.Fatalf("step 8: live user CA lines of host A %q, want generation 3 only", got)
	}
	c3 := issueAgentCert(t, sg, "c3", "role:ops")
	hA.wantAccepted(t, "step 8: c3 at once", c3, login)
	hA.wantRefused(t, "step 8: c2 after its key was retired", c2, login, "127.0.0.6", keyRotFailedLogin(login, "127.0.0.6"))

	// 9. The exported log verifies, and the bundle in force lists user
	// generations 1 and 2 retired and 3 active.
	if code, out := auditVerifyPins(t, sg.RootFingerprints, sg.exportLog(t), "--installation-id", sg.InstallationID); code != 0 ||
		!strings.Contains(out, "trust bundle v4") {
		t.Fatalf("step 9: audit verify exited %d:\n%s", code, out)
	}
	st, err := signerclient.Status(context.Background(), sg.Socket)
	if err != nil {
		t.Fatalf("step 9: %v", err)
	}
	b, err := trust.ParseBundle(st.Bundle)
	if err != nil {
		t.Fatalf("step 9: %v", err)
	}
	var users []trust.CAEntry
	for _, e := range b.CAs {
		if e.Role == "user" {
			users = append(users, e)
		}
	}
	want := []struct {
		gen   uint32
		state string
		key   string
	}{{1, "retired", gen1}, {2, "retired", gen2}, {3, "active", gen3}}
	if len(users) != len(want) {
		t.Fatalf("step 9: the bundle in force lists user entries %+v, want generations 1 and 2 retired and 3 active", users)
	}
	for i, w := range want {
		if users[i].Generation != w.gen || users[i].State != w.state || users[i].Key != w.key {
			t.Fatalf("step 9: the bundle in force lists user entries %+v, want generations 1 and 2 retired and 3 active", users)
		}
	}
	t.Log(keyRotLine)
}

// logRotLine is logged once, as TestLogKeyRotation's last statement, so
// that the lane's log shows the test ran to its end (03-13b).
const logRotLine = "log-key rotation: log generation 2 took over under its seal, the export across the change verified, and the signer restarted twice on the new key"

// logRotExport is an export-log file read line by line: the leaf lines'
// kinds and bundle versions, and the checkpoint line's note and seals
// (03-13b).
type logRotExport struct {
	kinds    []string
	versions []uint64 // bundle_version of a bundle_install line, else 0
	note     string
	seals    []string
}

// readLogRotExport parses the export-log file path.
func readLogRotExport(t *testing.T, path string) logRotExport {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	var e logRotExport
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	for i, l := range lines {
		var line struct {
			Decoded    json.RawMessage `json:"decoded"`
			Checkpoint string          `json:"checkpoint"`
			Seals      []string        `json:"seals"`
		}
		if err := json.Unmarshal([]byte(l), &line); err != nil {
			t.Fatalf("export line %d: %v", i, err)
		}
		if i == len(lines)-1 {
			e.note, e.seals = line.Checkpoint, line.Seals
			break
		}
		var d struct {
			Kind          string `json:"kind"`
			BundleVersion uint64 `json:"bundle_version"`
		}
		if err := json.Unmarshal(line.Decoded, &d); err != nil {
			t.Fatalf("export line %d: %v", i, err)
		}
		e.kinds, e.versions = append(e.kinds, d.Kind), append(e.versions, d.BundleVersion)
	}
	return e
}

// noteHead is the origin line and the size line of a signed checkpoint
// note.
func noteHead(note string) (origin, size string) {
	l := strings.SplitN(note, "\n", 3)
	if len(l) < 3 {
		return "", ""
	}
	return l[0], l[1]
}

// TestLogKeyRotation (03-13b, D-14, KEY-08) rotates the log key end to
// end with the real binaries, as docs/runbooks/ca-rotation.md "Rotating
// the log key" does: export E1, prepare log generation 2 with the signer
// stopped, root sign --log-rotate (a wrong fingerprint refused first),
// install with --previous E1 (refused without it), start, issue, export
// E2. E2's checkpoint line carries the old key's seal of the change, the
// new key's log_key_handover entry follows the change, and audit verify of
// E2, with and without --previous E1, names generation 2 as the signer of
// the final checkpoint. The signer then restarts once more and issues
// (the e2e-keyrotation lane, 9.5p1 and 10.5p1).
func TestLogKeyRotation(t *testing.T) {
	// 1. A signer under a generated root, c1, and E1, the export taken
	// before anything of the rotation (the install's --previous).
	login := currentUser(t)
	keys := t.TempDir()
	sg := prepareSigner(t, bootstrapOpts{})
	stop := serveStoppable(t, sg)
	rootFP, rootsPub := sg.RootFingerprints[0], filepath.Join(filepath.Dir(sg.BundleDir), "roots.pub")
	issueAgentCert(t, sg, "c1", login)
	e1 := sg.exportLog(t)
	fp1 := fingerprint(t, sg.LogPub)
	v1, err := os.ReadFile(filepath.Join(sg.BundleDir, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	b1, err := trust.ParseBundle(v1)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Prepare log generation 2 with the signer stopped, then serve on.
	stop()
	k2 := filepath.Join(keys, "log_g2")
	sshKeygen(t, "-q", "-t", "ed25519", "-N", "", "-C", "log-g2", "-f", k2)
	sshAdd(t, sg.RoleAgent, k2)
	fp2 := fingerprint(t, k2+".pub")
	prepared := filepath.Join(keys, "log-g2.json")
	if code, out := sg.signerCmd(t, "ca-rotate", "prepare", "--state-dir", sg.StateDir, "--role", "log", "--key", fp2, "--out", prepared); code != 0 ||
		!strings.Contains(out, "role log generation 2 "+fp2) {
		t.Fatalf("step 2: ca-rotate prepare --role log exited %d:\n%s", code, out)
	}
	stop = serveStoppable(t, sg)

	// 3. The ceremony: a wrong fingerprint is refused before anything is
	// written; the right one signs, and root sign and trust verify each
	// print the log key's change and the unchanged ops key.
	wrong := filepath.Join(keys, "succ-wrong-fp")
	if code, out := keyrosterWithAgent(t, sg.RootAgent, "root", "sign", "--prev", sg.BundleDir, "--prev-sha256", trust.SHA256Hex(v1),
		"--roots", rootsPub, "--threshold", "1", "--policy", filepath.Join(sg.BundleDir, "policy.json"), "--out-dir", wrong,
		"--agent-key", rootFP, "--log-rotate", prepared, "--log-rotate-fingerprint", rootFP, "--confirm", "00000000"); code != 1 ||
		!strings.Contains(out, "log_rotate_fingerprint_mismatch") {
		t.Fatalf("step 3: root sign with a wrong --log-rotate-fingerprint exited %d, want 1 and log_rotate_fingerprint_mismatch:\n%s", code, out)
	}
	if _, err := os.Stat(wrong); !os.IsNotExist(err) {
		t.Fatalf("step 3: %s exists after the refused root sign (stat error %v)", wrong, err)
	}
	succ := filepath.Join(keys, "succ-log-rotate")
	out := keyRotCeremony(t, sg.RootAgent, rootFP, rootsPub, sg.BundleDir, trust.SHA256Hex(v1), succ,
		"--log-rotate", prepared, "--log-rotate-fingerprint", fp2)
	for _, want := range []string{"Log key change: CHANGED " + fp1 + " -> " + fp2 + ", new origin ", "Ops key change: unchanged\n", "CA entries: unchanged\n"} {
		if n := strings.Count(out, want); n != 2 {
			t.Fatalf("step 3: root sign and trust verify print %q %d times, want once each:\n%s", want, n, out)
		}
	}
	v2, err := os.ReadFile(filepath.Join(succ, "bundle.json")) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	b2, err := trust.ParseBundle(v2)
	if err != nil {
		t.Fatal(err)
	}

	// 4. The install with the signer stopped: refused without --previous,
	// then installed with --previous E1, as the switch's install is.
	stop()
	install := []string{"install-bundle", "--state-dir", sg.StateDir, "--bundle", filepath.Join(succ, "bundle.json"), "--policy", filepath.Join(succ, "policy.json")}
	if code, out := sg.signerCmd(t, install...); code == 0 || !strings.Contains(out, "install_previous_required") {
		t.Fatalf("step 4: install-bundle of the log-key change without --previous exited %d, want install_previous_required:\n%s", code, out)
	}
	if code, out := sg.signerCmd(t, append(install, "--previous", e1)...); code != 0 ||
		!strings.Contains(out, "installed bundle version 2") || !strings.Contains(out, "log         "+fp2+" ") {
		t.Fatalf("step 4: install-bundle --previous of the log-key change exited %d, want version 2 with log key %s:\n%s", code, fp2, out)
	}

	// 5. The first restart on the new key, an issuance and E2.
	stop = serveStoppable(t, sg)
	issueAgentCert(t, sg, "c2", login)
	e2 := sg.exportLog(t)
	x := readLogRotExport(t, e2)
	at := -1
	for i, k := range x.kinds {
		if k == "bundle_install" && x.versions[i] == 2 {
			at = i
		}
	}
	if at < 0 || at+1 >= len(x.kinds) || x.kinds[at+1] != "log_key_handover" {
		t.Fatalf("step 5: E2's entries %q (bundle versions %v): want bundle v2's bundle_install followed by log_key_handover", x.kinds, x.versions)
	}
	if len(x.seals) != 1 {
		t.Fatalf("step 5: E2's checkpoint line carries %d seals, want the one of the change at entry %d", len(x.seals), at)
	}
	if origin, size := noteHead(x.seals[0]); origin != b1.Log.Origin || size != strconv.Itoa(at+1) {
		t.Fatalf("step 5: E2's seal is of origin %q and size %q, want the old key's origin %q and size %d", origin, size, b1.Log.Origin, at+1)
	}
	if origin, _ := noteHead(x.note); origin != b2.Log.Origin {
		t.Fatalf("step 5: E2's final checkpoint is of origin %q, want the new key's %q", origin, b2.Log.Origin)
	}
	signedBy := "checkpoint signed by: " + fp2 + " (the log key of the trust bundle in force)\n"
	for _, extra := range [][]string{nil, {"--previous", e1}} {
		if code, out := auditVerify(t, sg, e2, extra...); code != 0 || !strings.Contains(out, "trust bundle v2") || !strings.Contains(out, signedBy) {
			t.Fatalf("step 5: audit verify %v of E2 exited %d, want 0 naming trust bundle v2 and %q:\n%s", extra, code, signedBy, out)
		}
	}

	// 6. The second restart, and an issuance.
	stop()
	_ = serveStoppable(t, sg) // serve stops at the test's cleanup
	issueAgentCert(t, sg, "c3", login)
	if code, out := auditVerify(t, sg, sg.exportLog(t), "--previous", e2); code != 0 || !strings.Contains(out, signedBy) {
		t.Fatalf("step 6: audit verify --previous E2 of the export after the second restart exited %d:\n%s", code, out)
	}
	t.Log(logRotLine)
}
