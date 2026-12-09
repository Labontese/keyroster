package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEmergencyRunbook (03-13): ca-rotation.md describes the emergency
// replacement of a compromised CA key with what each party sees, what it
// does not replace and what is not proven; revoke.md, host-setup.md and
// signer-install.md say what is now true; and no runbook still sends the
// operator to a procedure that does not exist. Each leaf removes every
// backtick from its window and normalizes the whitespace before it looks
// for a phrase, so a phrase is found whatever the wrapping and the code
// spans.
func TestEmergencyRunbook(t *testing.T) {
	runbook := func(t *testing.T, name string) string {
		t.Helper()
		return string(readTestFile(t, filepath.Join("..", "..", "docs", "runbooks", name)))
	}
	window := func(t *testing.T, name string, e *signingSection) string {
		t.Helper()
		w, err := sectionWindow(runbook(t, name), e)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return w
	}
	requirePhrases := func(t *testing.T, where, w string, phrases ...string) {
		t.Helper()
		flat := normalizeSpace(strings.ReplaceAll(w, "`", ""))
		for _, p := range phrases {
			if !strings.Contains(flat, p) {
				t.Errorf("%s lacks %q", where, p)
			}
		}
	}
	t.Run("ca_rotation_emergency", func(t *testing.T) {
		const section = "Emergency: a CA key is compromised"
		w := window(t, "ca-rotation.md", &signingSection{id: "ca_rotation_emergency", file: "ca-rotation.md", section: section})
		// P1 to P18, then P24 to P28.
		requirePhrases(t, `ca-rotation.md "`+section+`"`, w,
			"retires the compromised key with no drain",
			"the no-failed-login guarantee of a normal rotation does not hold here",
			"One role per ceremony unless more than one key is compromised",
			"ca_emergency_fingerprint_mismatch",
			"active -> retired; EMERGENCY: retired without a drain",
			"draining -> retired; EMERGENCY: retired before its trusted until",
			"The install needs no --previous",
			"150 s with the default LoginGraceTime of 120",
			"with no time bound",
			"UNVERIFIED: the e2e test runs with probe self-tests off",
			"The ops and log keys live in the same signer backend and are not replaced by this procedure",
			"one of the KRL's 1000 explicit-key slots for good",
			"one admin suffices whatever the policy's admin quorum",
			"An audit binary older than this version refuses",
			"Upgrade the signer and the server first",
			"removes only draining keys, never a retired one",
			"UNVERIFIED on the agent, tpm and piv backends",
			"may itself be refused krl_too_large",
			"A replacement helps only once the attacker no longer reaches the signer host",
			"run keyroster machine renew without --if-due on each automation host",
			"for the host CA it reaches clients, whose RevokedHostKeys file holds the KRL, and not sshd on the hosts",
			"REVOKED (exit 1) means the KRL revokes the key by key: stop, and prepare another key",
			"a host key gets at most one extra certificate per change of the host CA key",
			// P32 to P51: who revokes what after an emergency, when not to
			// use it, and every UNVERIFIED label of the section.
			"When only a draining key is suspect and the active key is not, do not use this procedure",
			"and keep the active key; that revocation runs in the signer's and audit's unit tests only (UNVERIFIED against sshd)",
			"A planned or precautionary rotation uses the two ceremonies above",
			"A next key that is not made the replacement is retired by the successor as well; if you do not trust it, revoke it by key too",
			"the emergency retirement of a draining key is UNVERIFIED end to end",
			"an entry that was retired before gets no change line and shows as retired in the summary's CA keys list",
			"UNVERIFIED end to end: no test replaces a machine CA end to end",
			"trust the old key, and a next key that the successor retired, until they apply the successor or a KRL that revokes that key",
			// P60, in place of P40: the carried host certificate after an
			// emergency.
			"a host key whose latest certificate a revocation recovery carried gets its certificate of the new key at once as well, since the emergency retires every other host CA key and a host agent refuses a certificate of a retired key, UNVERIFIED on a real host",
			"one admin revokes by key every key this successor retired that you do not trust, one keyroster revoke key each: the compromised key, and a next key that was not made the replacement",
			"Each of them takes its own explicit-key slot of the KRL for good",
			"the entry stays draining until its trusted until (UNVERIFIED against sshd: the signer's and audit's unit tests only)",
			"Only the revocation of a retired user CA key runs in a test (TestEmergencyCARotation, in the e2e-keyrotation job); a draining key and the machine and host cases are UNVERIFIED",
			"so the revocation by key reaches it (UNVERIFIED for an older build)",
			"does not trust the new key accepts no certificate of the role",
			"upgraded if it is older, applies the successor (UNVERIFIED for an older build)",
			"remove by hand each key the emergency retired that you do not trust (the compromised key, and a next key that was not made the replacement)",
			"The host's KRL is the one it last applied. UNVERIFIED: no test runs this check",
			"(UNVERIFIED end to end: the signer and audit verify run this in unit tests, no agent host does)",
			"such an account needs an admin's sync as that account (UNVERIFIED: reasoned from the code, not run)",
			// P55 to P59: the section's first sentence and its last four labels.
			"Use this when the active key of the user, host or machine CA, with or without its draining key, is known or suspected to be in someone else's hands",
			"UNVERIFIED: no test runs a signer before this version and then this audit binary over its log",
			"because it never reads the KRL (UNVERIFIED: reasoned from the code, not run)",
			"UNVERIFIED for the real software backend: no test starts it after the retired key's file was deleted",
			"UNVERIFIED: no test fills the KRL and then replaces the CA",
		)
	})
	t.Run("run_in_ci", func(t *testing.T) {
		w := window(t, "ca-rotation.md", &signingSection{id: "run_in_ci", file: "ca-rotation.md", section: "Run in CI"})
		requirePhrases(t, `ca-rotation.md "Run in CI"`, w,
			"TestEmergencyCARotation (the e2e-keyrotation job, OpenSSH 9.5p1 and 10.5p1) replaces a compromised user CA key with a fresh key and with the next key", // P52
			"UNVERIFIED: the emergency for the machine and host CA, a draining key revoked by key against sshd, and an older agent build",                           // P53
		)
	})
	t.Run("revoke_md", func(t *testing.T) {
		section3 := window(t, "revoke.md", &signingSection{id: "revoke_key", file: "revoke.md", section: "3. Revoke a key"})
		requirePhrases(t, `revoke.md "3. Revoke a key"`, section3,
			"a retired or draining CA key can be revoked",                                       // P19
			"a CA key prepared on the signer that the bundle does not name retired or draining", // P29
		)
		refusals := &signingSection{id: "refusals", file: "revoke.md", section: "5. Refusals"}
		requirePhrases(t, `revoke.md "5. Refusals"`, window(t, "revoke.md", refusals),
			"Replace a compromised active CA key first", // P20
		)
		tooLarge := &signingSection{id: "krl_too_large", file: "revoke.md", section: "5. Refusals", within: refusals,
			start: "### `krl_too_large`", end: "### `explicit_key_cap_reached`"}
		requirePhrases(t, "revoke.md krl_too_large", window(t, "revoke.md", tooLarge),
			"no test fills the KRL and then replaces the CA", // P21
		)
	})
	t.Run("no_stale_hand_off", func(t *testing.T) {
		dir := filepath.Join("..", "..", "docs", "runbooks")
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(path) //nolint:gosec // a runbook of this repository
			if err != nil {
				return err
			}
			for _, stale := range []string{"procedure does not exist yet", "emergency CA rotation (03-13)", "emergency CA replacement (03-13)", "is 03-13's"} {
				if strings.Contains(string(data), stale) {
					t.Errorf("%s still holds %q", path, stale)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	t.Run("host_setup_window", func(t *testing.T) {
		w := window(t, "host-setup.md", &signingSection{id: "host_certificates", file: "host-setup.md", section: "Host certificates"})
		requirePhrases(t, `host-setup.md "Host certificates"`, w,
			"A change of the host CA key is the other", // P30
			// P61, in place of P54, and P62: the carried host certificate.
			"A host key whose latest certificate a revocation recovery carried, rather than the signer issuing it, gets that exception only once the bundle in force no longer trusts the key that signed it (retired, absent, or draining past its end), since a host agent refuses such a certificate; while that key is trusted, a request inside that certificate's window gets it back (UNVERIFIED on a real host)",
			"signed by a draining host CA key that an admin revoked by key: the bundle still trusts that key, so the signer re-delivers the certificate inside its window, and the agent refuses it because the KRL revokes its CA key (UNVERIFIED: reasoned from the code, not run)",
		)
	})
	t.Run("signer_install_key_revoked", func(t *testing.T) {
		requirePhrases(t, "signer-install.md", runbook(t, "signer-install.md"),
			"rotation_key_revoked: the KRL already revokes the new key by key", // P31
		)
	})
}
