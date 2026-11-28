//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestPIVSecretEntryScriptOnTerminal runs the script of docs/backends/piv.md
// steps 3 and 5 (pivSecretEntryScript) on a terminal given by util-linux
// script(1), while the test's own stdin for script is a pipe:
// `script -qec "sh -c '<script>' sh <path>" /dev/null`. It proves what
// TestPIVSecretEntryScript cannot without a terminal: that two equal entries
// write the file with mode 0600, that a paste that ends its own line followed
// by an empty line is read as one entry, that an empty line before the first
// entry is ignored too, and that unequal entries, an end of input after the
// first entry and an existing path write nothing.
//
// It does not look at the terminal's echo: with a pipe the input arrives
// before `stty -echo` runs, so the terminal echoes it and the output holds
// the key. The echo off, the signals and the sudo lines are measured by hand.
// The test needs util-linux script and fails, never skips, when it is
// missing.
func TestPIVSecretEntryScriptOnTerminal(t *testing.T) {
	scriptBin, err := exec.LookPath("script")
	if err != nil {
		t.Fatalf("this test needs util-linux script(1) on PATH to give the entry script a terminal: %v", err)
	}
	ver, err := exec.Command(scriptBin, "--version").CombinedOutput() //nolint:gosec // G204: the script(1) found on PATH, asked for its version
	if err != nil || !strings.Contains(string(ver), "util-linux") {
		t.Fatalf("this test needs util-linux script(1); `script --version` says %q (%v)", ver, err)
	}

	const key = "S3cret-9f2A"
	// run starts the script on a terminal with input on script's stdin and
	// returns the combined output and the exit status (-1 when script did not
	// exit normally).
	run := func(t *testing.T, path, input string) (string, int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		command := "sh -c '" + pivSecretEntryScript + "' sh " + path
		cmd := exec.CommandContext(ctx, scriptBin, "-qec", command, "/dev/null") //nolint:gosec // G204: the guide's script under test, run by script(1) found on PATH
		cmd.Env = append(os.Environ(), "SHELL=/bin/sh")
		cmd.Stdin = strings.NewReader(input)
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		err := cmd.Run()
		if ctx.Err() != nil {
			t.Fatalf("script did not end within 30 s; output so far: %q", out.String())
		}
		if err == nil {
			return out.String(), 0
		}
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("running script: %v", err)
		}
		return out.String(), ee.ExitCode()
	}
	newPath := func(t *testing.T) string { return filepath.Join(t.TempDir(), "secret") }
	written := func(t *testing.T, path, out string, code int) {
		t.Helper()
		if code != 0 {
			t.Errorf("exit status %d, want 0; output %q", code, out)
		}
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("the file was not written: %v; output %q", err, out)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
			t.Errorf("the file's mode is %v, want a regular file with mode 0600", fi.Mode())
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != key+"\n" { //nolint:gosec // G304: a path in this test's own temporary directory
			t.Errorf("the file holds %q (%v), want the entry and one line end", got, err)
		}
		if !strings.Contains(out, "written: "+path) {
			t.Errorf("the output lacks `written: %s`: %q", path, out)
		}
	}
	notWritten := func(t *testing.T, path, out string, code int) {
		t.Helper()
		if code != 1 {
			t.Errorf("exit status %d, want 1; output %q", code, out)
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the path exists after a refused entry: %v", err)
		}
	}

	t.Run("equal_entries", func(t *testing.T) {
		path := newPath(t)
		out, code := run(t, path, key+"\n"+key+"\n")
		written(t, path, out, code)
	})
	t.Run("empty_line_before_the_first_entry", func(t *testing.T) {
		path := newPath(t)
		out, code := run(t, path, "\n"+key+"\n"+key+"\n")
		written(t, path, out, code)
	})
	t.Run("entries_pasted_with_their_own_line_end_and_enter", func(t *testing.T) {
		path := newPath(t)
		out, code := run(t, path, key+"\n\n"+key+"\n\n")
		written(t, path, out, code)
	})
	t.Run("unequal_entries", func(t *testing.T) {
		path := newPath(t)
		out, code := run(t, path, key+"\nother\n")
		notWritten(t, path, out, code)
		if !strings.Contains(out, "nothing written") {
			t.Errorf("the output lacks `nothing written`: %q", out)
		}
	})
	t.Run("one_entry_then_end_of_input", func(t *testing.T) {
		path := newPath(t)
		out, code := run(t, path, key+"\n")
		notWritten(t, path, out, code)
	})
	t.Run("existing_regular_file", func(t *testing.T) {
		path := newPath(t)
		if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, code := run(t, path, key+"\n"+key+"\n")
		if code != 1 {
			t.Errorf("exit status %d, want 1; output %q", code, out)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != "old\n" { //nolint:gosec // G304: a path in this test's own temporary directory
			t.Errorf("the file is %q (%v), want it unchanged", got, err)
		}
	})
}
