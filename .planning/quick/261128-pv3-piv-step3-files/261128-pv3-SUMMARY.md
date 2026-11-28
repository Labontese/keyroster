---
phase: quick-261128-pv3
plan: 01
type: summary
subsystem: piv-backend-docs
tags: [docs, piv, runbook, signer, secret-files, terminal-echo]
status: complete
requires: []
provides: ["steps 3 and 5 of docs/backends/piv.md enter the PIN and the management key twice with the terminal's echo off, as the signer's user, with root creating only the directory", "step 1 ends by removing the management key file from the administrator's machine", "pins of the new text of steps 1, 3 and 5 in cmd/keyroster/runbook_test.go", "TestPIVSecretEntryScript and TestPIVSecretEntryScriptOnTerminal, which run the guide's script without a terminal and, on Linux, on one"]
affects: []
key-files:
  modified: [docs/backends/piv.md, docs/security/needs-hardware.md, cmd/keyroster/runbook_test.go]
  created: [cmd/keyroster/pivscript_unix_test.go, cmd/keyroster/pivscript_linux_test.go]
decisions:
  - "Step 3 writes the PIN file and the management key file as the signer's user, with `sudo runuser`, so root creates only the directory (the owner's decision of 2026-11-28)."
  - "Steps 3 and 5 enter the secret twice with the terminal's echo off, through one script that refuses an existing path before it asks (the owner's decision of 2026-11-28)."
  - "The script ignores empty lines, ends on HUP, INT, QUIT and TERM through its exit trap, and ignores TSTP while it asks; the guide says what to do when a secret reaches the shell's prompt."
  - "The text says that the backend does not check the owner, instead of saying that the files must be owned by the signer user."
  - "Step 1 removes the management key file from the administrator's machine, and step 3 pastes the key from the password manager, so no file with the key is carried to the signer host."
  - "Step 4 of piv.md (who runs ca-init, and the state directory) is not touched here."
requirements: []
metrics:
  completed: 2026-11-28
actuals:
  tasks: 9
  commits: 10
plan_head_before: 1ad5fb2
---

# Quick 261128-pv3 Plan 01: steps 3 and 5 of the PIV setup enter the PIN and the key as the signer's user, twice, without echo

Step 3 of docs/backends/piv.md creates `/etc/keyroster-signer/piv` as root and writes the PIN file and the management key file as the signer's user, each through one script that asks for the secret twice with the terminal's echo off. The fourth line of step 5's block, which places the management key for a CA rotation, uses the same script. Step 1 ends by shredding the management key file on the administrator's machine, and step 5 no longer calls step 3's root form an exception. The text is pinned by tests, and the script itself runs in tests without a terminal and, on Linux, on one. No product code changed.

## Before and after

Before (docs/backends/piv.md at 1ad5fb2):

- Step 1 (:180-208) created the file `mgmt-key` "On an administrator's machine (not the signer host if you can avoid it)" (:184-185, :200) and ended with "Keep the PIN, PUK and management key in your password manager." (:208). The file stayed where it was made.
- Step 3 (:231-247) said the files must be "owned by the signer user" (:235). Its block (:238-244) installed `mgmt-key` from the working directory of the signer host (`sudo install ... mgmt-key /etc/keyroster-signer/piv/mgmt-key`, :241) and shredded it there (:243). No step moved the file from the administrator's machine to the signer host, and the copy on the administrator's machine was never removed. The block also gave the directory to the signer's user (`sudo install -d`, :239) and then wrote below it three times as root: `sudo install ... /dev/null .../pin` (:240), the install of `mgmt-key` (:241) and `sudoedit .../pin` (:242).
- Step 5 (:272-333) said that every command naming that directory runs as the signer's user, "never as root below that directory" (:276-278), and excused step 3: "Step 3's root `sudo install` form is for the first setup only, while root has just created the directory, and is never used again." (:284-285). `install -d` also succeeds on a directory that existed before, and nothing checked that. Its block placed the management key with `sudo runuser -u keyroster-signer -- sh -c 'umask 077 && set -C && cat >"$1"' sh "$K"` (the fourth line), the sentence before the block said "in one block run on the signer host", and the paragraph after it told the operator to paste the key "into the `cat` of the fourth line and end it with Ctrl-D".

What the task first wrote, and then replaced, twice: the first version of step 3 used the same `cat >"$1"` form for both files, so what the operator typed or pasted was shown by the terminal and stayed in its scrollback and in any recording of its output, and `set -C` stops only an existing regular file (and a link to none), not a FIFO or a device. The second version used a script that turned the echo off and read two entries. Measured under a pseudo-terminal, that script had four faults, all fixed in the form below: a paste that ends in its own line end, followed by the Enter the guide asks for, made the second read empty, so the script ended with `nothing written` and the operator's second paste went to the shell's prompt, where it is shown, run as a command and kept in the shell's history; after Ctrl-Z and `fg` the entry went on with the echo on; Ctrl-\ (SIGQUIT) was not trapped, and under dash the script died without its exit trap and left the echo off; and step 5 still said "in one block" beside "run the lines one at a time", while a block pasted whole feeds the next line to the entry. No test ran the script on a terminal either, so a script without its equality check passed every test.

After:

- Step 1 ends with: "Once the management key is there, remove its file from this machine; step 3 pastes the key from the password manager and reads no file:", the line `shred -u mgmt-key`, and a pointer to step 5 for what `shred` cannot promise on an SSD or a copy-on-write filesystem.
- Step 3 says that both must be regular files (not symlinks) with mode 0600 or stricter, that the backend refuses a file with any group or other permission bit and does not check the owner, and so the files are written as the signer's user on the signer host, with root creating only the directory. Its block is three lines: `sudo install -d -o keyroster-signer -g keyroster-signer -m 0700 /etc/keyroster-signer/piv`, then `sudo runuser -u keyroster-signer -- sh -c '<script>' sh /etc/keyroster-signer/piv/pin`, then the same with `/etc/keyroster-signer/piv/mgmt-key`. The text tells the operator to run the lines one at a time, to enter the PIN, then the management key from the password manager, when `enter:` is the last thing on the screen and again when `again:` is, pressing Enter after each unless the paste ended the line itself (an empty line is ignored); says that the echo is off while it asks, that the file is written only when both entries are equal (and then `written:` and the path are printed), that after `nothing written`, or with neither line, the shell's prompt is back, so nothing more is to be entered and the line is run again, and that a path that already exists is refused whatever it is, before it asks, with `nothing written` (to replace a file, remove it first as the signer's user). It ends with "Nothing is written as root below the signer's directory, and no file with the key lies in a working directory of the signer host." A further paragraph says that with the echo off the secret does not reach the terminal's scrollback or a recording of its output, that a recorder of the terminal's input still sees it (sudo's I/O log does with `log_input`), that steps 3 and 5 are to be run in a session no such recorder follows, and that a secret entered at the shell's prompt instead is shown, run as a command and kept in the shell's history: the history is turned off first (`set +o history` in bash), and a secret that reached the prompt is treated as exposed, with a new PIN or a new management key (step 1).
- Step 5's sentence before the block says "with one block of five lines, run one at a time on the signer host". The fourth line of the block is `sudo runuser -u keyroster-signer -- sh -c '<script>' sh "$K"`; the block is still five lines. The paragraph after it says to run the lines one at a time, because a line pasted together with the fourth would be read as the key; that the fourth line asks for the key twice with the echo off as step 3 does; to go on to the last line only after the fourth has printed `written:` and the path; and, after `nothing written`, to enter nothing more and run the fourth line again. Step 5's sentence on step 3 reads: "Step 3 writes both files the same way: root creates the directory and nothing below it."
- docs/security/needs-hardware.md gains one checklist item, after the item on steps 1-3: the entry lines of steps 3 and 5, run through `sudo runuser` on the signer host's terminal; nothing typed or pasted at `enter:` and `again:` is shown, also after Ctrl-Z; a paste that ends its own line, followed by Enter, still writes the file; `written:` appears only after two equal entries; and the terminal's echo is on again afterwards, also after Ctrl-C and Ctrl-\.

The owner decided on 2026-11-28 that step 3 is written in the form step 5 already used, so that root creates only the directory, and later the same day that both steps enter the secret twice with the echo off.

## The script

One script, the same in the three lines (it holds no apostrophe, so it stays inside the single quotes of the line, and no backquote):

```
umask 077 && set -C && [ ! -e "$1" ] && [ ! -L "$1" ] && trap "stty echo" EXIT && trap "exit 1" HUP INT QUIT TERM && trap "" TSTP && stty -echo && printf "enter: " >&2 && a= && while [ -z "$a" ]; do IFS= read -r a || break; done && [ -n "$a" ] && printf "\nagain: " >&2 && b= && while [ -z "$b" ]; do IFS= read -r b || break; done && printf "\n" >&2 && [ "$a" = "$b" ] && printf "%s\n" "$a" >"$1" && printf "written: %s\n" "$1" >&2 || { printf "nothing written\n" >&2; exit 1; }
```

What each part is there for:

- `umask 077` gives the new file mode 0600; `set -C` makes the shell create it only if it does not exist, a second guard behind the check.
- `[ ! -e "$1" ] && [ ! -L "$1" ]` refuses every path that already exists (a regular file, a FIFO, a device, a link, a link to nothing) before the script asks and before it changes the terminal. `set -C` alone stops only an existing regular file and a link to none.
- `trap "stty echo" EXIT` turns the echo on again however the script ends; `trap "exit 1" HUP INT QUIT TERM` makes a hang-up, Ctrl-C, Ctrl-\ or a termination end it through that trap; `trap "" TSTP` ignores Ctrl-Z while it asks, so the entry cannot be stopped and resumed with the echo on.
- `stty -echo` turns the echo off. Without a terminal it fails, and the script then writes nothing.
- Each entry is read in a loop that skips empty lines (`while [ -z "$a" ]; do IFS= read -r a || break; done`), so a paste that ends its own line, followed by Enter, is one entry; `IFS= read -r` keeps leading and trailing spaces and backslashes as typed. An end of input ends the loop with the entry empty, and the empty first entry ends the script before the second prompt.
- `[ "$a" = "$b" ]` lets only two equal entries through; the first loop's `[ -n "$a" ]` refuses an end of input before the first entry.
- `printf "%s\n" "$a" >"$1"` writes the entry as one line; `written:` and the path follow. Anything else prints `nothing written` and exits 1.

## What the backend checks

internal/keystore/piv/piv.go, `checkSecretFile` (:742-754): `os.Lstat` of the path; refused when the mode is not a regular file (so a symlink is refused, :747-749); refused when `Perm()&0o077 != 0` (any group or other bit, :750-752); then `os.ReadFile`. It compares the file's owner with nothing, and nothing else in the package reads an owner (a search of internal/keystore/piv for `Stat_t`, `Uid`, `Getuid` and `syscall.` returns nothing). `readSecretFile` (:731-738) wraps it for the PIN file; `parseOptions` trims the PIN's line end with `strings.TrimRight(..., "\r\n")` (:247), and `checkManagementKey` trims the key's whitespace with `strings.TrimSpace` before hex decoding (:290). The file's mode comes from `umask 077` alone; a directory that widens new files (a default ACL) is caught only by this refusal at `ca-init`, which was read from `checkSecretFile` and not measured here.

## The pins (cmd/keyroster/runbook_test.go, TestCARotationBackendSteps)

- `pivSecretEntryScript` is a constant that holds the script, with a comment that says what it does and that steps 3 and 5 carry it word for word; `pivEntryLine(path)` builds an entry line from it; `pivMgmtKeyBlock`'s fourth line is `pivEntryLine("$K")`. The fixtures and rules of `pivMgmtKeyBlockProblems` are unchanged, and `sudoRunuserScript` still masks the script.
- Leaf `piv_step_3_files`:
  - step 1's window (from `### 1. Prepare the YubiKey: no default credentials` up to the line that starts `### 2.`) holds `remove its file from this machine` and the whole line `shred -u mgmt-key`;
  - step 3's window (from `### 3. Store the PIN and management key for the signer` up to, not including, `### 4. Initialise the CA`) holds exactly one fenced block, whose trimmed lines are exactly the three lines above, in order (compared whole, so a further root line such as a `sudo tee` onto the key's path, or another owner in the `install -d` line, fails it); no line that begins `sudo install` other than the `install -d` line and no line that holds `sudoedit`, each with its own message; and the phrases (whitespace runs joined) `It does not check the owner`, `Root creates only the directory`, `The terminal's echo is off while it asks`, `The file is written only when both entries are equal`, `an empty line is ignored`, `enter nothing more, and run the line again`, `It refuses a path that already exists, whatever it is, before it asks`, `Nothing is written as root below the signer's directory`, `no file with the key lies in a working directory of the signer host`, `A recorder of the terminal's input still sees them` and `treat a secret that reached the prompt as exposed`.
- Leaf `piv_mgmt_key_round_trip`: the five-line block with the new fourth line; the phrases `Step 3 writes both files the same way`, `The fourth line asks for the key twice`, ``only after the fourth has printed `written:` `` and `a line pasted together with the fourth would be read as the key`; and refusals, each with its own message, of `for the first setup only`, ``the `cat` of the fourth line``, `end it with Ctrl-D` and `in one block run on the signer host` in step 5's window.
- Counted on piv.md as it stood before the pins were written: every new required phrase 0, the line `shred -u mgmt-key` 1 (in step 3, outside step 1's window), `for the first setup only` 1.

## The scripts' own tests

`TestPIVSecretEntryScript` (cmd/keyroster/pivscript_unix_test.go, build constraint `unix`) runs the constant with the system's `sh`, never with a terminal, on a path in a temporary directory, with a pipe on stdin that holds two equal lines. Its leaves: `parses` (`sh -n -c` exits 0); `no_terminal_writes_nothing` (new path: exit status 1, the path still absent, stderr holds the line `nothing written` and at least one other line, which are `stty`'s complaints and are not compared); and three existing-path leaves, `existing_regular_file` (content unchanged), `existing_fifo` (made with `syscall.Mkfifo`, still a FIFO) and `link_to_nothing` (a link to a path that does not exist, unchanged, target not created), each with exit status 1 and stderr exactly `nothing written` and a line end, so the refusal came before `stty` ran. Each leaf still holds with the second form.

`TestPIVSecretEntryScriptOnTerminal` (cmd/keyroster/pivscript_linux_test.go, build constraint `linux`) runs the constant on a terminal given by util-linux `script`: `script -qec "sh -c '<script>' sh <path>" /dev/null`, with `SHELL=/bin/sh` and the entries on `script`'s stdin through a pipe, under a 30-second timeout. Its leaves: `equal_entries` (exit 0, the file holds the entry and one line end, mode 0600, the output holds `written: ` and the path); `entries_pasted_with_their_own_line_end_and_enter` (`K\n\nK\n\n`: the same); `unequal_entries` (exit 1, path absent, `nothing written` in the output); `one_entry_then_end_of_input` (exit 1, path absent); `existing_regular_file` (exit 1, content unchanged). It does not look at the echo: with a pipe the input arrives before `stty -echo` runs, so the terminal echoes it and the output holds the key (a comment says so). When `script` is not on PATH, or `script --version` does not name util-linux, it fails with a message that says what it needs; it does not skip. It passed 30 runs in a row locally.

Which CI lanes run it: the package's tests run on Linux in one lane only, `build-test` (ubuntu-24.04, `CGO_ENABLED=1 go test -race -count=1 -timeout 15m ./...`), which therefore runs the terminal test and needs util-linux `script` on that runner image. The other lanes either run other packages' tests on Linux (piv, e2e-tpm: `./cmd/keyroster-signer/` and `./internal/...`), only compile (`test/distro`, the e2e builds), run fuzz targets, or run on another system: `cli-macos` runs this package's tests with macOS's `sh` and so the no-terminal test, and `cli-windows` builds neither new file. The linters, the dependency firewall and the test-only firewall (`scripts/dep-firewall.sh`, `scripts/testonly-firewall.sh`, both run locally and clean) accept the new files; the `//nolint:gosec` comments follow the package's other tests that run a tool (G204, and G304 for a path in the test's own temporary directory; the constant carries one for G101, its name holds "Secret").

## The RED (test commit 369ab5e, detached worktree outside the repository)

`-run "Runbook|CARotation|HostTrust|SignerInstall|MoveAside|Restore|SecurityDocs|TestPIVSecretEntryScript"`: exit 1; no `[build failed]`, `[setup failed]`, `--- SKIP` or timeout line. The only `--- FAIL:` lines were `TestCARotationBackendSteps` (the parent), `piv_mgmt_key_round_trip` and `piv_step_3_files`. `TestPIVSecretEntryScript`, `TestPIVSecretEntryScriptOnTerminal` and their leaves passed (the script tests read no document). Messages:

- `piv_mgmt_key_round_trip`: `piv.md step 5: consecutive: no fenced block holds the five lines of the management key's round trip as consecutive whole lines, in order`; step 5 lacks `a line pasted together with the fourth would be read as the key`; it still says that the block is run as one block on the signer host.
- `piv_step_3_files`: the block of step 3 is the first form's three lines, not the wanted ones; step 3 lacks `an empty line is ignored`, `enter nothing more, and run the line again` and `treat a secret that reached the prompt as exposed`.

## The mutants (after the document commit)

Each: the unmutated narrow run (`^(TestCARotationBackendSteps|TestSecurityDocs|TestPIVSecretEntryScript|TestPIVSecretEntryScriptOnTerminal)$`) passed first; one exact replacement per file, asserted to occur the stated number of times (once, except Q11 to Q13 in piv.md: three times, the three entry lines); the narrow run failed with the named leaf's `--- FAIL:` line; `git checkout --` of the file(s); sha256 of each file equal to the one before; `git status --short -- cmd internal test docs .github` empty. sha256 before every mutant: piv.md `be76d8b7696bd51e65b2168d6fa5b46c2537dda26976ebe9abe5f6de74a6a24c`, runbook_test.go `bfd4cf70a5e19a609f0a905afea048bf0395a6ed803f47c843e407459c8713b1`; after every mutant the same values. "L-pin", "L-key" and "L-K" are the entry lines of step 3 (pin, key) and step 5.

| Mutant | Exact replacement | Failing line | sha256 mutated |
| --- | --- | --- | --- |
| Q1 | step 3's L-key becomes `sudo install -o keyroster-signer -g keyroster-signer -m 0600 mgmt-key /etc/keyroster-signer/piv/mgmt-key` | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the block differs; the root install refused) | `1949cb770a0ac484d2761c0adaca84bbb03098b9fd1d954df7df2b6f5f25a821` |
| Q2 | the line `sudoedit /etc/keyroster-signer/piv/pin` added after step 3's last command line | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the block differs; the `sudoedit` refusal) | `de418c51924dbf64a201ad8a74956cd60d0bbcff21fe991a22915274be6dd023` |
| Q3 | ` && set -C` removed from step 3's L-pin only | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the block differs) | `c1abbe357a5ec74a63dc36710f852bb47c1875858e8b17ae2d9372abe6bb24af` |
| Q4 | step 5's two-line sentence "Step 3 writes both files the same way: ..." replaced by "Step 3's root `sudo install` form is for the first setup only, ..." | `--- FAIL: TestCARotationBackendSteps/piv_mgmt_key_round_trip` (the phrase lacking and the refusal) | `1db78f9c669b6b14ebd83fde61cc93257f2b3d525c0c70118435fdff89d7e3b3` |
| Q5 | step 1's `"\nshred -u mgmt-key\n"` becomes `"\n"` (the fence around it stays, empty) | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (step 1 lacks the line) | `b6601379ea8ba7221e26b7ba580f956624274a8ce43e04358645ce6858bd4f84` |
| Q6 | ` && stty -echo` removed from step 3's L-pin only | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the block differs) | `2c7bb0be5bfb43b4f269bce6bc5dd16442cb0be68cec6427894f738d4f38f78b` |
| Q7 | the line `sudo tee /etc/keyroster-signer/piv/mgmt-key` added after step 3's L-key | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the block differs) | `74d76dc0163238c61eeb37997bb671eae740f5e43276997a802fe7a02741bf58` |
| Q8 | `sudo install -d -o keyroster-signer` becomes `sudo install -d -o root` in step 3 | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the block differs; the `sudo install` refusal) | `5922e0583529bc9c2ce8a2db64975e8f5df16250f14850720a162f7f9ddf17b8` |
| Q9 | step 5's L-K becomes `sudo runuser -u keyroster-signer -- sh -c 'umask 077 && set -C && cat >"$1"' sh "$K"` | `--- FAIL: TestCARotationBackendSteps/piv_mgmt_key_round_trip` (`consecutive: no fenced block holds the five lines ...`) | `4cef225a0b6d6244eebe7c403df2e9ff25051542bfd05776de85eb4d162f5a4f` |
| Q10 | step 5's paragraph after the block (from "Run the lines one at a time: a line pasted together ..." on) replaced by the earlier form's paragraph ("Run the lines one at a time. The fourth line asks for the key twice ... run the fourth line again.") | `--- FAIL: TestCARotationBackendSteps/piv_mgmt_key_round_trip` (`lacks "a line pasted together with the fourth would be read as the key"`) | `e7f7171160d06286b1048b0afea7008bfd1e2690de02165f477dec82ffd055c4` |
| Q11 | `[ ! -e "$1" ] && [ ! -L "$1" ] && ` removed from the constant in runbook_test.go and from the three lines of piv.md | `--- FAIL: TestPIVSecretEntryScript/existing_regular_file`, `/existing_fifo` and `/link_to_nothing` (stderr holds `stty`'s complaints around the message); the terminal test and the document leaves passed | runbook_test.go `d26cdcbf0229d1d8afd7b8b214ca486717045dd230a82f4c42f0ceeb89e119ec`, piv.md `f6618a5868439a0619be716bb815efae39ad9e72682a6db355a01caeb940718c` |
| Q12 | ` && [ "$a" = "$b" ]` removed from the constant and from the three lines | `--- FAIL: TestPIVSecretEntryScriptOnTerminal/unequal_entries` and `/one_entry_then_end_of_input` (the file is written with unequal entries); nothing else failed | runbook_test.go `6f3ca84eb50be613a1d1a55380e142d2a72d772bef15c6ef282ba95732c31515`, piv.md `6dfa79cd54383b55e31727cf1262685cd54fc5c7234b50106f01d03c094f3923` |
| Q13 | `b= && while [ -z "$b" ]; do IFS= read -r b \|\| break; done` becomes `IFS= read -r b` in the constant and the three lines | `--- FAIL: TestPIVSecretEntryScriptOnTerminal/entries_pasted_with_their_own_line_end_and_enter` (`nothing written`); nothing else failed | runbook_test.go `95842d96ca812cdbbabbb8272288c750b8a609adce9377ea87af98b866a7576a`, piv.md `00230b67b2978753d55c8432b3d1488f9f5a61b7ad8a15ed0b7ecb9af01bd589` |
| Q14 | `QUIT ` removed from the trap of step 3's L-pin | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the block differs) | `23513804f7f6d1dcb8307c68992964ca044f30900e7ce30a7459a2f8a21317d1` |
| Q15 | step 5's sentence before the block put back to `again, in one block run on the signer host:` | `--- FAIL: TestCARotationBackendSteps/piv_mgmt_key_round_trip` (the refusal) | `c437c77adcae847eb7c3c082ab320914694651cf9351e4c9ee97527b50b4493c` |
| Q16 | `treat a secret that reached the` becomes `treat a secret that reached a` | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (`lacks "treat a secret that reached the prompt as exposed"`) | `e14aa028c47855e1d02da58e57cef9634dd79115f8c591efbd4e9b9de53a4120` |

Under Q11 to Q13 the document leaves passed (the constant and the document were changed together), so only the script tests catch a script without the check, without the equality test or without the loop. A script without the existing-path check still refuses an existing regular file on a terminal (`set -C` makes the write fail), so the terminal test's existing-path leaf does not catch Q11; the no-terminal test does.

## The script under a pseudo-terminal, measured

As the own user in WSL (dash, bash 5.2.21 and `bash --posix`), no sudo and no `runuser`, in a temporary directory that the harness removes; the script cut from the three lines of piv.md is byte-equal to the script file the harness holds. Fifteen cases, and the three shells gave the same line for every case. In every case the terminal's echo was on again afterwards, and the key was never in the captured terminal output.

| Case | Exit status | The path afterwards | Output |
| --- | --- | --- | --- |
| two equal entries | 0 | regular file, mode 0600, the entry and a line end | `enter:`, `again:`, `written:` and the path |
| unequal entries | 1 | absent | `enter:`, `again:`, `nothing written` |
| empty lines, then end of input | 1 | absent | `enter:`, `nothing written` |
| existing regular file | 1 | as it was (content `old`, mode 0644) | `nothing written` only |
| existing FIFO | 1 | still the FIFO | `nothing written` only |
| link to nothing | 1 | still the link | `nothing written` only |
| stdin a pipe, inside a pseudo-terminal | 1 | absent | `stty`'s complaint, `nothing written`, `stty`'s complaint |
| Ctrl-C at the first prompt | 1 | absent | `enter:` only, neither `written:` nor `nothing written` |
| Ctrl-C at the second prompt | 1 | absent | `enter:`, `again:` only |
| Ctrl-D at the first prompt | 1 | absent | `enter:`, `nothing written` |
| each entry pasted with its own line end, then Enter | 0 | regular file, mode 0600, the entry | `enter:`, `again:`, `written:` and the path |
| Ctrl-\ at the first prompt | 1 | absent | `enter:` only |
| each entry ended with Ctrl-D twice instead of Enter | 0 | regular file, mode 0600, the entry | `enter:`, `again:`, `written:` and the path |
| first entry, then end of input | 1 | absent | `enter:`, `again:`, `nothing written` |
| Ctrl-Z at the first prompt, then both entries | 0 | regular file, mode 0600, the entry | `enter:`, `again:`, `written:` and the path |

With an interactive bash as the parent (`bash --norc -i`, `HISTFILE` a file in a temporary directory, the entry line typed at the prompt without `sudo runuser`, each input sent only after the prompt it answers appeared):

- each entry pasted with its own line end, then Enter: the file is written with the key; the key is not in the terminal's output and not in the history file after the shell exits;
- Ctrl-Z at `enter:`, then both entries: no `Stopped` in the output, the key not in the output, the file written;
- Ctrl-\ at `enter:`: the script ends, nothing is written, the prompt is back; a word typed afterwards is shown, and `stty -a` run at the prompt then reports `echo`;
- after `nothing written` (unequal entries), a word typed at the prompt: it is in the output, it was run as a command (`command not found`), and after the shell exits it is in the history file (this is what the guide warns of);
- the same after `set +o history` was run first: the word is in the output and was run as a command, and after the shell exits there is no history file, so the word is not in it.

What a recorder sees: util-linux 2.39.3 `script` with separate output and input logs (`script -q -O <out> -I <in>`), itself inside a pseudo-terminal, the script under dash on a temporary path, two equal entries. The outer terminal's output and the output log do not hold the secret (the output log holds `enter:`, `again:` and `written:` with the path); the input log holds it; the file holds it. With `script` giving the terminal while the entries come through a pipe (the form the Linux test uses): equal entries exit 0 and write the file with mode 600, unequal entries and an end of input after the first exit 1 and write nothing, an existing path exits 1 and leaves the file.

What sudo's manual page says (the `sudoers(5)` page installed in WSL, sudo 1.9.15p5):

- `log_passwords`: "Most programs that require a user's password will disable echo before reading the password to avoid displaying the plaintext password on the screen. However, if terminal input is being logged (see “I/O LOGGING”), the password will still be present in the I/O log." It is on by default; when it is off, sudoers only tries to hide a password after a prompt that matches `passprompt_regex`.
- `log_input`: "If set, sudo will run the command in a pseudo-terminal (if sudo was run from a terminal) and log all user input." It is off by default.
- I/O log format: "User input may contain sensitive information such as passwords (even if they are not echoed to the screen), which will be stored in the log file unencrypted."

busybox `sh` is not installed and was not measured.

## The gates

Run through `bash scripts/linux.sh` from this worktree, on the head after the document commit:

- narrow run (`^(TestCARotationBackendSteps|TestSecurityDocs|TestPIVSecretEntryScript|TestPIVSecretEntryScriptOnTerminal)$`): passes;
- `CGO_ENABLED=1 go test -race -count=1 -timeout 15m ./cmd/keyroster/`: `ok`, 308 s;
- `go vet ./cmd/keyroster/` (also with `GOOS=windows` and `GOOS=darwin`): no output; `gofmt -l cmd/keyroster`: no output;
- `golangci-lint run ./...` under linux, `GOOS=windows` and `GOOS=darwin`: 0 issues each (neither the unix nor the linux test file builds on Windows);
- `scripts/dep-firewall.sh` and `scripts/testonly-firewall.sh`: clean;
- `git diff --name-only origin/main...HEAD`: this plan and its summary, cmd/keyroster/runbook_test.go, cmd/keyroster/pivscript_unix_test.go, cmd/keyroster/pivscript_linux_test.go, docs/backends/piv.md and docs/security/needs-hardware.md only;
- no test counts or pins the checklist of needs-hardware.md in a way the new item breaks: the one test that reads it (securitydocs_test.go) windows the block that starts at "CA key generations", which follows the new item;
- a search of docs, README.md, CONTRIBUTING.md, scripts, .github and the comments under cmd and internal for the old way of entering the key (`Ctrl-D`, "into the `cat`", "paste the key", the old fourth line, "in one block run") found it only in step 3 and step 5 of piv.md, which the rounds rewrote. The runbooks that name "the block of piv.md step 5" and ca-rotation.md's "with no key pasted" stay true.

The full gate was not run. The task changes two documents and the tests of one package, and the pull request's checks run everything. Its fourth lint cannot run in a linked worktree on this host in any case.

## Commits

- 81b8d49 docs(quick-261128-pv3): plan step 3 of the PIV setup as the signer's user
- 58715fd test(cli): pin that step 3 of the PIV setup writes its files as the signer's user
- 3d9c780 docs(piv): write the PIN and management key files as the signer's user in step 3
- 7a55a93 docs(quick-261128-pv3): record the change
- c7a1694 test(cli): pin the echo-off entry of the PIV guide's steps 3 and 5 and run its script without a terminal
- 05d42f4 docs(piv): enter the PIN and the management key twice without echo in steps 3 and 5
- 1aa0861 docs(quick-261128-pv3): record the echo-off entry and its proofs
- 369ab5e test(cli): run the PIV guide's entry script on a terminal and pin its second form
- f501352 docs(piv): ignore empty lines and more signals in the entry, and say what to do when a secret reaches the prompt
- the commit of this record: docs(quick-261128-pv3): record the entry's second form and its proofs

## UNVERIFIED

- The three entry lines under a real `sudo runuser` on a terminal (sudo with or without its own pseudo-terminal, or sudo-rs), on a real signer host and with the card, including how Ctrl-C, Ctrl-\ and Ctrl-Z reach the script there.
- A terminal left without echo after SIGKILL or a lost session (the traps cannot run then).
- busybox `sh`.
- An operator's shell other than bash (`set +o history` is bash's).
- `install -d` on a directory that existed before.
- That the files' mode comes from `umask 077` alone: a directory that widens new files (a default ACL) is caught only by the backend's refusal at `ca-init`.
- That the Linux CI runner image has util-linux `script` (the terminal test fails, and does not skip, when it is missing).

As facts, not unknowns: CI runs the script without a terminal on Linux and macOS and on a terminal on Linux (the `build-test` lane), and does not look at the echo there; nothing in CI runs the `sudo runuser` lines, or step 1, 3 or 5 of piv.md. piv.md's own banner already says the guide is not validated on hardware.

## Not changed here

- Step 4 of piv.md (who runs `ca-init`, and the state directory): a task of its own.
- Step 5's other lines and rules (the shred on every exit status, the start of the signer only after the shred and only when the command exited 0, the pins on them).
- Every other backend's guide.
- Product code.
