//go:build unix

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestPKCS11AskpassScript runs the script of docs/backends/pkcs11.md step 2
// that writes the askpass script (pkcs11AskpassScript) with the system's sh.
// It proves that the script parses, that it writes exactly two lines
// (`#!/bin/sh` and `exec cat /etc/keyroster-signer/token-pin`) into a new
// file with mode 0700, and that it refuses an existing file and a link to
// nothing, changing and creating nothing.
//
// It is run by the test's own user, in a temporary directory, never through
// `sudo runuser`, and the askpass script that it writes is not run. No leaf
// reads or writes anything under /etc: the path is an argument, and the file
// that the script writes names the PIN file of the guide only as text.
func TestPKCS11AskpassScript(t *testing.T) {
	// run starts the script on path and returns its combined output and
	// exit status.
	run := func(t *testing.T, path string) (string, int) {
		t.Helper()
		cmd := exec.Command("sh", "-c", pkcs11AskpassScript, "sh", path) //nolint:gosec // G204: the guide's script under test, run by the system's sh
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		err := cmd.Run()
		if err == nil {
			return out.String(), 0
		}
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("running sh: %v", err)
		}
		return out.String(), ee.ExitCode()
	}

	t.Run("parses", func(t *testing.T) {
		cmd := exec.Command("sh", "-n", "-c", pkcs11AskpassScript) //nolint:gosec // G204: the guide's script under test, run by the system's sh
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh -n -c: %v\n%s", err, out)
		}
	})

	t.Run("writes_script", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "askpass.sh")
		out, code := run(t, path)
		if code != 0 {
			t.Errorf("exit status %d, want 0; output %q", code, out)
		}
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("the file was not written: %v; output %q", err, out)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o700 {
			t.Errorf("the file's mode is %v, want a regular file with mode 0700", fi.Mode())
		}
		const want = "#!/bin/sh\nexec cat /etc/keyroster-signer/token-pin\n"
		if got, err := os.ReadFile(path); err != nil || string(got) != want { //nolint:gosec // G304: a path in this test's own temporary directory
			t.Errorf("the file holds %q (%v), want %q", got, err, want)
		}
	})

	t.Run("existing_regular_file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "askpass.sh")
		if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		out, code := run(t, path)
		if code == 0 {
			t.Errorf("exit status 0 for an existing file, want non-zero; output %q", out)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != "old\n" { //nolint:gosec // G304: a path in this test's own temporary directory
			t.Errorf("the file is %q (%v), want %q", got, err, "old\n")
		}
		if fi, err := os.Lstat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("the file's mode is %v (%v), want 0600 as before", fi, err)
		}
	})

	t.Run("link_to_nothing", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "askpass.sh")
		target := filepath.Join(dir, "nowhere")
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		out, code := run(t, path)
		if code == 0 {
			t.Errorf("exit status 0 for a link to nothing, want non-zero; output %q", out)
		}
		if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the link's target was created: %v", err)
		}
		if got, err := os.Readlink(path); err != nil || got != target {
			t.Errorf("the link is %q (%v), want it unchanged", got, err)
		}
	})
}
