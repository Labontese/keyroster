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
		)
	})
	t.Run("signer_install_key_revoked", func(t *testing.T) {
		requirePhrases(t, "signer-install.md", runbook(t, "signer-install.md"),
			"rotation_key_revoked: the KRL already revokes the new key by key", // P31
		)
	})
}
