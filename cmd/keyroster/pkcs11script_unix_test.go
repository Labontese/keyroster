//go:build unix

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestPKCS11AskpassScript runs the script of docs/backends/pkcs11.md step 2
// that writes the askpass script (pkcs11AskpassScript) with the system's sh.
// It proves that the script parses; that on a new path it writes exactly two
// lines (`#!/bin/sh` and `exec cat /etc/keyroster-signer/token-pin`) into a
// regular file with mode 0700, prints `written:` and the path on stderr and
// nothing on stdout; and that on a path that already exists, whatever it is
// (a regular file, a link to nothing, a FIFO, a link to a FIFO), it exits 1
// with `nothing written` on stderr, changes and creates nothing, and does
// not block on the path (every run has a deadline of 10 seconds).
//
// Every refusal here comes from the two tests that stand before the
// redirection, because the path exists when the script starts. What
// noclobber adds, for a path that appears after the tests and before the
// redirection, is not proved: no test can make that path appear between two
// commands of the script.
//
// It is run by the test's own user, in a temporary directory, never through
// `sudo runuser`, and the askpass script that it writes is not run. No leaf
// reads or writes anything under /etc: the path is an argument, and the file
// that the script writes names the PIN file of the guide only as text.
func TestPKCS11AskpassScript(t *testing.T) {
	const refused = "nothing written\n"
	// run starts the script on path with a deadline of 10 seconds and returns
	// its stdout, its stderr and its exit status. A run that reaches the
	// deadline fails the leaf: the script did not return.
	run := func(t *testing.T, path string) (string, string, int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "sh", "-c", pkcs11AskpassScript, "sh", path) //nolint:gosec // G204: the guide's script under test, run by the system's sh
		cmd.WaitDelay = 2 * time.Second
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if ctx.Err() != nil {
			t.Fatalf("the script did not return within 10 seconds: it blocked on the path %s; stderr so far %q", path, stderr.String())
		}
		if err == nil {
			return stdout.String(), stderr.String(), 0
		}
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("running sh: %v", err)
		}
		return stdout.String(), stderr.String(), ee.ExitCode()
	}
	// refusedRun checks the exit status and the two streams of a refusal.
	refusedRun := func(t *testing.T, path string) {
		t.Helper()
		stdout, stderr, code := run(t, path)
		if code != 1 {
			t.Errorf("exit status %d, want 1; stderr %q", code, stderr)
		}
		if stdout != "" {
			t.Errorf("stdout %q, want it empty", stdout)
		}
		if stderr != refused {
			t.Errorf("stderr %q, want exactly %q", stderr, refused)
		}
	}
	isFIFO := func(t *testing.T, path string) {
		t.Helper()
		fi, err := os.Lstat(path)
		if err != nil || fi.Mode()&os.ModeNamedPipe == 0 || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s is %v (%v), want a FIFO with mode 0600 as before", path, fi, err)
		}
	}

	t.Run("parses", func(t *testing.T) {
		cmd := exec.Command("sh", "-n", "-c", pkcs11AskpassScript) //nolint:gosec // G204: the guide's script under test, run by the system's sh
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sh -n -c: %v\n%s", err, out)
		}
	})

	t.Run("writes_script", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "askpass.sh")
		stdout, stderr, code := run(t, path)
		if code != 0 {
			t.Errorf("exit status %d, want 0; stderr %q", code, stderr)
		}
		if stdout != "" {
			t.Errorf("stdout %q, want it empty", stdout)
		}
		if want := "written: " + path + "\n"; stderr != want {
			t.Errorf("stderr %q, want exactly %q", stderr, want)
		}
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("the file was not written: %v; stderr %q", err, stderr)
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
		refusedRun(t, path)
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
		refusedRun(t, path)
		if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the link's target was created: %v", err)
		}
		if got, err := os.Readlink(path); err != nil || got != target {
			t.Errorf("the link is %q (%v), want it unchanged", got, err)
		}
	})

	t.Run("existing_fifo", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "askpass.sh")
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
		refusedRun(t, path)
		isFIFO(t, path)
	})

	t.Run("link_to_fifo", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "askpass.sh")
		target := filepath.Join(dir, "fifo")
		if err := syscall.Mkfifo(target, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		refusedRun(t, path)
		if got, err := os.Readlink(path); err != nil || got != target {
			t.Errorf("the link is %q (%v), want it unchanged", got, err)
		}
		isFIFO(t, target)
	})
}
