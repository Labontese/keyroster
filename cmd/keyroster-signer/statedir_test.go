//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestCAInitStateDir: ca-init refuses a state directory that is absent, that
// the caller does not own, or whose mode is not exactly 0700, and it creates
// no directory (checkStateDir, called through openState before the lock, the
// database and the backend). Every leaf runs ca-init with --out below a
// temporary directory of its own and checks the exit status, the output and
// that the --out file was not written. The last leaf is the control: a
// directory that the caller owns with mode 0700 gets past the check, so the
// refusals above come from the directory and not from the arguments.
//
// The directory of another owner is /: the test makes no ownership change and
// needs no privilege. Nothing is written there, because the check refuses
// before the lock and the database, and --out lies below a temporary
// directory. Where the caller owns / (root outside a user namespace), there is
// no directory of another owner to refuse and the leaf skips, as the package's
// other tests that need an ordinary user do; CI runs the package as an
// ordinary user.
func TestCAInitStateDir(t *testing.T) {
	caInit := func(t *testing.T, dir, backend string) (int, string) {
		t.Helper()
		out := filepath.Join(t.TempDir(), "ca-pubkeys.json")
		code, text := runSigner(t, "ca-init", "--state-dir", dir, "--backend", backend, "--out", out)
		if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("ca-init wrote %s although it refused or failed (%v)", out, err)
		}
		return code, text
	}
	refused := func(t *testing.T, dir, backend, want string) {
		t.Helper()
		code, text := caInit(t, dir, backend)
		if code != 1 || !strings.Contains(text, want) {
			t.Fatalf("ca-init on %s exited %d, want 1 and %q in the output:\n%s", dir, code, want, text)
		}
	}

	t.Run("absent", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "never-created")
		refused(t, dir, "agent", "state dir:")
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("ca-init created the state directory, or it cannot be inspected: %v", err)
		}
	})

	for _, c := range []struct {
		name string
		mode os.FileMode
		want string
	}{
		{"mode_0755", 0o755, "has mode 0755, want 0700"},
		{"mode_0500", 0o500, "has mode 0500, want 0700"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, c.mode); err != nil { //nolint:gosec // G302: the test sets the refused mode on purpose
				t.Fatal(err)
			}
			refused(t, dir, "agent", c.want)
			// The check comes before the lock file and the database.
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Errorf("ca-init put %d entries into a state directory it refused", len(entries))
			}
		})
	}

	t.Run("other_owner", func(t *testing.T) {
		// The one fixture is /, which another user owns. ca-init refuses it
		// before the lock and the database, so nothing is written there.
		const dir = "/"
		fi, err := os.Lstat(dir)
		if err != nil {
			t.Fatal(err)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatalf("cannot read the owner of %s", dir)
		}
		if int64(st.Uid) == int64(os.Getuid()) {
			t.Skip("ca-init's owner check needs a directory of another user, and / is the caller's; run the tests as a normal user")
		}
		refused(t, dir, "agent", "is not owned by uid")
	})

	t.Run("owned_0700", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: the test sets the mode that ca-init requires
			t.Fatal(err)
		}
		code, text := caInit(t, dir, "nosuch")
		if code != 1 || strings.Contains(text, "state dir") || !strings.Contains(text, `unknown backend "nosuch"`) {
			t.Fatalf("ca-init on a directory of the caller's with mode 0700 exited %d, want 1, the refusal of the unknown backend and no state dir refusal:\n%s", code, text)
		}
	})
}
