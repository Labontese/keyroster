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
  tasks: 12
  commits: 13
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
- Step 3 says that both must be regular files (not symlinks) with mode 0600 or stricter, that the backend refuses a file with any group or other permission bit and does not check the owner, and so the files are written as the signer's user on the signer host, after turning the shell's history off first (`set +o history` in bash), so that a secret that reaches the shell's prompt by mistake is not kept in it, with root creating only the directory. Its block is three lines: `sudo install -d -o keyroster-signer -g keyroster-signer -m 0700 /etc/keyroster-signer/piv`, then `sudo runuser -u keyroster-signer -- sh -c '<script>' sh /etc/keyroster-signer/piv/pin`, then the same with `/etc/keyroster-signer/piv/mgmt-key`. The text tells the operator to run the lines one at a time, to enter the PIN, then the management key from the password manager, when `enter:` is the last thing on the screen and again when `again:` is, pressing Enter after each unless the paste ended the line itself (an empty line is ignored); says that the echo is off while it asks, that the file is written only when both entries are equal (and then `written:` and the path are printed), that after `nothing written`, or with neither line, the shell's prompt is back, so nothing more is to be entered and the line is run again, and that a path that already exists is refused whatever it is, before it asks, with `nothing written` (to replace a file, remove it first as the signer's user). It ends with "Nothing is written as root below the signer's directory, and no file with the key lies in a working directory of the signer host." A further paragraph says that with the echo off the secret does not reach the terminal's scrollback or a recording of its output, that a recorder of the terminal's input still sees it (sudo's I/O log does with `log_input`), that steps 3 and 5 are to be run in a session no such recorder follows, and that a secret entered at the shell's prompt instead is shown and run as a command, and kept in the shell's history unless the history is off, and is to be treated as exposed: it is changed on the card with step 1's commands (they ask for the current PIN or key, so the current one is entered, not the default), and the new one is used from then on.
- Step 5's sentence before the block says to turn the shell's history off first, as in step 3 (`set +o history` in bash), and then to run "this block of five lines, one at a time, on the signer host". The fourth line of the block is `sudo runuser -u keyroster-signer -- sh -c '<script>' sh "$K"`; the block is still five lines. The paragraph after it says to run the lines one at a time, because a line pasted together with the fourth would be read as the key; that the fourth line asks for the key twice with the echo off as step 3 does, pressing Enter after each unless the paste ended the line itself; to go on to the last line only after the fourth has printed `written:` and the path; after `nothing written`, to enter nothing more and run the fourth line again; and that a key that reached the shell's prompt is to be treated as exposed, as step 3 says. Step 5's sentence on step 3 reads: "Step 3 writes both files the same way: root creates the directory and nothing below it."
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
- Each entry is read in a loop that skips empty lines (`while [ -z "$a" ]; do IFS= read -r a || break; done`), so a paste that ends its own line, followed by Enter, is one entry; `IFS= read -r` keeps leading and trailing spaces and backslashes as typed. An end of input with nothing on the line ends the loop with the entry empty, and the empty first entry ends the script before the second prompt; data before an end of input is taken as the entry.
- `[ "$a" = "$b" ]` lets only two equal entries through; the first loop's `[ -n "$a" ]` refuses an end of input before the first entry.
- `printf "%s\n" "$a" >"$1"` writes the entry as one line; `written:` and the path follow. Anything else prints `nothing written` and exits 1.

## What the backend checks

internal/keystore/piv/piv.go, `checkSecretFile` (:742-754): `os.Lstat` of the path; refused when the mode is not a regular file (so a symlink is refused, :747-749); refused when `Perm()&0o077 != 0` (any group or other bit, :750-752); then `os.ReadFile`. It compares the file's owner with nothing, and nothing else in the package reads an owner (a search of internal/keystore/piv for `Stat_t`, `Uid`, `Getuid` and `syscall.` returns nothing). `readSecretFile` (:731-738) wraps it for the PIN file; `parseOptions` trims the PIN's line end with `strings.TrimRight(..., "\r\n")` (:247), and `checkManagementKey` trims the key's whitespace with `strings.TrimSpace` before hex decoding (:290). The file's mode comes from `umask 077` alone; a directory that widens new files (a default ACL) is caught only by this refusal at `ca-init`, which was read from `checkSecretFile` and not measured here.

## The pins (cmd/keyroster/runbook_test.go, TestCARotationBackendSteps)

- `pivSecretEntryScript` is a constant that holds the script, with a comment that says what it does and that steps 3 and 5 carry it word for word; `pivEntryLine(path)` builds an entry line from it; `pivMgmtKeyBlock`'s fourth line is `pivEntryLine("$K")`. The fixtures and rules of `pivMgmtKeyBlockProblems` are unchanged, and `sudoRunuserScript` still masks the script.
- Leaf `piv_step_3_files`:
  - step 1's window (from `### 1. Prepare the YubiKey: no default credentials` up to the line that starts `### 2.`) holds `remove its file from this machine` and the whole line `shred -u mgmt-key`;
  - step 3's window (from `### 3. Store the PIN and management key for the signer` up to, not including, `### 4. Initialise the CA`) holds exactly one fenced block, whose trimmed lines are exactly the three lines above, in order (compared whole, so a further root line such as a `sudo tee` onto the key's path, or another owner in the `install -d` line, fails it); no line that begins `sudo install` other than the `install -d` line and no line that holds `sudoedit`, each with its own message; and the phrases (whitespace runs joined) `It does not check the owner`, `Root creates only the directory`, `The terminal's echo is off while it asks`, `The file is written only when both entries are equal`, `an empty line is ignored`, `enter nothing more, and run the line again`, `It refuses a path that already exists, whatever it is, before it asks`, `Nothing is written as root below the signer's directory`, `no file with the key lies in a working directory of the signer host`, `A recorder of the terminal's input still sees them`, `Treat a secret that reached the prompt as exposed`, `Turn the shell's history off first`, `press Enter after each unless the paste ended the line itself`, ``kept in the shell's history unless the history is off`` and `enter the current one, not the default`; the old words `turn the history off first` (lower case, without "shell's") are refused with a message that says the history advice still stands after the lines; and an order check on the flattened text of step 3 requires `Turn the shell's history off first` to occur before `sudo install -d`, with a message that says step 3 gives the history advice after the lines it is for (or not at all).
- Leaf `piv_mgmt_key_round_trip`: the five-line block with the new fourth line; the phrases `Step 3 writes both files the same way`, `The fourth line asks for the key twice`, ``only after the fourth has printed `written:` `` `a line pasted together with the fourth would be read as the key`, `Turn the shell's history off first, as in step 3`, `then run this block of five lines, one at a time, on the signer host`, `press Enter after each unless the paste ended the line itself` and `Treat a key that reached the shell's prompt as exposed, as step 3 says`; refusals, each with its own message, of `for the first setup only`, ``the `cat` of the fourth line``, `end it with Ctrl-D` and `in one block run on the signer host` in step 5's window; and an order check on the flattened text of step 5 that requires `Turn the shell's history off first, as in step 3` to occur before `K=/etc/keyroster-signer/piv/mgmt-key`, with a message that says step 5 gives the history advice after the block (or not at all).
- Counted on piv.md as it stood before the pins were written: every new required phrase 0, the line `shred -u mgmt-key` 1 (in step 3, outside step 1's window), `for the first setup only` 1.

## The scripts' own tests

`TestPIVSecretEntryScript` (cmd/keyroster/pivscript_unix_test.go, build constraint `unix`) runs the constant with the system's `sh`, never with a terminal, on a path in a temporary directory, with a pipe on stdin that holds two equal lines. Its leaves: `parses` (`sh -n -c` exits 0); `no_terminal_writes_nothing` (new path: exit status 1, the path still absent, stderr holds the line `nothing written` and at least one other line, which are `stty`'s complaints and are not compared); and three existing-path leaves, `existing_regular_file` (content unchanged), `existing_fifo` (made with `syscall.Mkfifo`, still a FIFO) and `link_to_nothing` (a link to a path that does not exist, unchanged, target not created), each with exit status 1 and stderr exactly `nothing written` and a line end, so the refusal came before `stty` ran. Each leaf still holds with the second form.

`TestPIVSecretEntryScriptOnTerminal` (cmd/keyroster/pivscript_linux_test.go, build constraint `linux`) runs the constant on a terminal given by util-linux `script`: `script -qec "sh -c '<script>' sh <path>" /dev/null`, with `SHELL=/bin/sh` and the entries on `script`'s stdin through a pipe, under a 30-second timeout. Its leaves: `equal_entries` (exit 0, the file holds the entry and one line end, mode 0600, the output holds `written: ` and the path); `empty_line_before_the_first_entry` (`\nK\nK\n`: the same); `entries_pasted_with_their_own_line_end_and_enter` (`K\n\nK\n\n`: the same); `unequal_entries` (exit 1, path absent, `nothing written` in the output); `one_entry_then_end_of_input` (exit 1, path absent); `existing_regular_file` (exit 1, content unchanged). It does not look at the echo: with a pipe the input arrives before `stty -echo` runs, so the terminal echoes it and the output holds the key (a comment says so). When `script` is not on PATH, or `script --version` does not name util-linux, it fails with a message that says what it needs; it does not skip. It passed 30 runs in a row locally.

Which CI lanes run it: the package's tests run on Linux in one lane only, `build-test` (ubuntu-24.04, `CGO_ENABLED=1 go test -race -count=1 -timeout 15m ./...`), which therefore runs the terminal test and needs util-linux `script` on that runner image. The other lanes either run other packages' tests on Linux (piv, e2e-tpm: `./cmd/keyroster-signer/` and `./internal/...`), only compile (`test/distro`, the e2e builds), run fuzz targets, or run on another system: `cli-macos` runs this package's tests with macOS's `sh` and so the no-terminal test, and `cli-windows` builds neither new file. The linters, the dependency firewall and the test-only firewall (`scripts/dep-firewall.sh`, `scripts/testonly-firewall.sh`, both run locally and clean) accept the new files; the `//nolint:gosec` comments follow the package's other tests that run a tool (G204, and G304 for a path in the test's own temporary directory; the constant carries one for G101, its name holds "Secret").

## The RED (test commit 369ab5e, detached worktree outside the repository)

`-run "Runbook|CARotation|HostTrust|SignerInstall|MoveAside|Restore|SecurityDocs|TestPIVSecretEntryScript"`: exit 1; no `[build failed]`, `[setup failed]`, `--- SKIP` or timeout line. The only `--- FAIL:` lines were `TestCARotationBackendSteps` (the parent), `piv_mgmt_key_round_trip` and `piv_step_3_files`. `TestPIVSecretEntryScript`, `TestPIVSecretEntryScriptOnTerminal` and their leaves passed (the script tests read no document). Messages:

- `piv_mgmt_key_round_trip`: `piv.md step 5: consecutive: no fenced block holds the five lines of the management key's round trip as consecutive whole lines, in order`; step 5 lacks `a line pasted together with the fourth would be read as the key`; it still says that the block is run as one block on the signer host.
- `piv_step_3_files`: the block of step 3 is the first form's three lines, not the wanted ones; step 3 lacks `an empty line is ignored`, `enter nothing more, and run the line again` and `treat a secret that reached the prompt as exposed`.

The fourth round's test commit (b52164f), the same command in a detached worktree: exit 1, no `[build failed]`, `[setup failed]`, `--- SKIP` or timeout line; the only `--- FAIL:` lines were the parent, `piv_mgmt_key_round_trip` (the four new phrases lacking, and the order check) and `piv_step_3_files` (`Treat a secret that reached the prompt as exposed`, `Turn the shell's history off first`, ``kept in the shell's history unless the history is off`` and `enter the current one, not the default` lacking, since step 3 already held the Enter phrase; the refusal of the old words; and the order check). Both script tests passed with all their leaves, the new leaf `empty_line_before_the_first_entry` included: the script already ignores an empty line before the first entry, so that leaf is proved by mutant Q17 and not by this RED.

## The mutants (after the document commit of the fourth round)

Each: the unmutated narrow run (`^(TestCARotationBackendSteps|TestSecurityDocs|TestPIVSecretEntryScript|TestPIVSecretEntryScriptOnTerminal)$`) passed first; one exact replacement per file (Q18 and Q20 two replacements in piv.md), asserted to occur the stated number of times (once, except Q11, Q12, Q13 and Q17 in piv.md: three times, the three entry lines); the narrow run failed with the named leaf's `--- FAIL:` line and with no other leaf; `git checkout --` of the file(s); sha256 of each file equal to the one before; `git status --short -- cmd internal test docs .github` empty. sha256 before every mutant: piv.md `2cc3ec09828f59e95164fb4bfc9fca2cbeac9fbbf99b857b38a6c97fe535abe0`, runbook_test.go `ee4fc87bb0bc343f1619a63ba68ef3fbe6843ebdcc5a06b8ba15c66cec65ec0a`; after every mutant the same values. "L-pin", "L-key" and "L-K" are the entry lines of step 3 (pin, key) and step 5. Q10, Q15 and Q16 were adapted to the text as it now stands.

| Mutant | Exact replacement | Failing line | sha256 mutated |
| --- | --- | --- | --- |
| Q1 | step 3's L-key becomes `sudo install -o keyroster-signer -g keyroster-signer -m 0600 mgmt-key /etc/keyroster-signer/piv/mgmt-key` | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the block differs; the root install refused) | `72bc28e76feb5e822e2c7d48e36ab891515fed092151d7ad3203444bc1ad491a` |
| Q2 | the line `sudoedit /etc/keyroster-signer/piv/pin` added after step 3's last command line | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the block differs; the `sudoedit` refusal) | `dc0011f26c84184debae6cd6bc5e8e9b5c58b7685d7b415e31f934fbe55350dd` |
| Q3 | ` && set -C` removed from step 3's L-pin only | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the block differs) | `4b056db569d79faa45f8d32aa8b2a0c3a1f7dbd0b944089d5d91eef77824cfb7` |
| Q4 | step 5's two-line sentence "Step 3 writes both files the same way: ..." replaced by "Step 3's root `sudo install` form is for the first setup only, ..." | `--- FAIL: TestCARotationBackendSteps/piv_mgmt_key_round_trip` (the phrase lacking and the refusal) | `2150e8d27beea39b5602a16254c65c90ca3b44c0b38b3d2ee56087874bb050da` |
| Q5 | step 1's `"\nshred -u mgmt-key\n"` becomes `"\n"` (the fence around it stays, empty) | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (step 1 lacks the line) | `7c3c8506917266784b6434d7f787cfe823e142830360954909666a6c90b97103` |
| Q6 | ` && stty -echo` removed from step 3's L-pin only | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the block differs) | `a26a43b38c3fc769aabae04c52899e374cbd26069a8229fa7ea76b138e3015dc` |
| Q7 | the line `sudo tee /etc/keyroster-signer/piv/mgmt-key` added after step 3's L-key | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the block differs) | `51580c26c5a405a98467b42852d227363663531110468acafbb38beac27ead85` |
| Q8 | `sudo install -d -o keyroster-signer` becomes `sudo install -d -o root` in step 3 | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the block differs; the `sudo install` refusal) | `8c13c5e6369b73cc636f085d671c67289556585012d79c71f20fd600416d1afe` |
| Q9 | step 5's L-K becomes `sudo runuser -u keyroster-signer -- sh -c 'umask 077 && set -C && cat >"$1"' sh "$K"` | `--- FAIL: TestCARotationBackendSteps/piv_mgmt_key_round_trip` (`consecutive: no fenced block holds the five lines ...`) | `5eecd0787dbb340f2d6c0a93ff0082387ea0280ec7562f9c46f23c76be8e3e0e` |
| Q10 | step 5's paragraph after the block, as it now stands (from "`<arguments>` is ..." to "command, so the key"), replaced by the earlier form's paragraph ("Run the lines one at a time. The fourth line asks for the key twice ... run the fourth line again.") | `--- FAIL: TestCARotationBackendSteps/piv_mgmt_key_round_trip` (phrases lacking) | `e295cf21b422f2d218414fbe6c8c9726f369403647fe1d07187d3c11cc6a97ad` |
| Q11 | `[ ! -e "$1" ] && [ ! -L "$1" ] && ` removed from the constant in runbook_test.go and from the three lines of piv.md | `--- FAIL: TestPIVSecretEntryScript/existing_regular_file`, `/existing_fifo` and `/link_to_nothing` (stderr holds `stty`'s complaints around the message); the terminal test and the document leaves passed | runbook_test.go `a3baac7319fde02be056e55b786c0bef5822686f44ad1dfb67ffe5230545600b`, piv.md `bb33aa44b796f75e3dd5fdd0d0faa4ca028773deeb6908167160d1e20c628a3b` |
| Q12 | ` && [ "$a" = "$b" ]` removed from the constant and from the three lines | `--- FAIL: TestPIVSecretEntryScriptOnTerminal/unequal_entries` and `/one_entry_then_end_of_input` (the file is written with unequal entries); nothing else failed | runbook_test.go `dbf4caf9de702cfcd385ff4b163f087046fbf04cd805605b2ae4ecc676470611`, piv.md `26fcf7b12058b7afdaff2c1ef30288191e62fc5ba2105e2179f65e8e8ad67728` |
| Q13 | `b= && while [ -z "$b" ]; do IFS= read -r b \|\| break; done` becomes `IFS= read -r b` in the constant and the three lines | `--- FAIL: TestPIVSecretEntryScriptOnTerminal/entries_pasted_with_their_own_line_end_and_enter` (`nothing written`); nothing else failed | runbook_test.go `2f16c39f7b0cc6dfdd50c27bac8c43df0a4b08ed9e21eef7893211c9595f1488`, piv.md `b37cfd91ed940cc356cd6379bc17f50ebb837a07f751d1d2f532cdf80fa8faf6` |
| Q14 | `QUIT ` removed from the trap of step 3's L-pin | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the block differs) | `9e9b98ca69d7b9ad0a15e44b15e304e7e47f6241ffc76e9f0c21123114670a1d` |
| Q15 | step 5's sentence before the block ("again. Turn the shell's history off first, as in step 3 ... on the signer host:") put back to `again, in one block run on the signer host:` | `--- FAIL: TestCARotationBackendSteps/piv_mgmt_key_round_trip` (two phrases lacking, the refusal, the order check) | `1f197b44ec56fdf8240598d4fc09c8c3880c28a22f9203b6d0bcb928674ca4e1` |
| Q16 | `Treat a secret that reached the` becomes `Treat a` | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (`lacks "Treat a secret that reached the prompt as exposed"`) | `242b2b4539f0dc065c68c6028d7cfd35f00bef92f9fa88e8a18f639e58402c44` |
| Q17 | `a= && while [ -z "$a" ]; do IFS= read -r a \|\| break; done && [ -n "$a" ]` becomes `IFS= read -r a && [ -n "$a" ]` in the constant and the three lines | `--- FAIL: TestPIVSecretEntryScriptOnTerminal/empty_line_before_the_first_entry` (`nothing written`); nothing else failed | runbook_test.go `a1b051f113a9c5696f308596914ff9d108575589fe612b022bd970cf6f1a4497`, piv.md `47a9b17607c6be96c7851e7a3489f68ce13a37934e6985db63ebacc87afc5ec7` |
| Q18 | step 3's sentence "Turn the shell's history off first (`set +o history` in bash), so that a secret that reaches the shell's prompt by mistake is not kept in it." moved from before the block to the start of the paragraph "With the echo off" | `--- FAIL: TestCARotationBackendSteps/piv_step_3_files` (the order check only) | `3295591a19e3ee13ada0f9d31a87cd65cf2a231580e9cf05c98ef66988880257` |
| Q19 | `, and press Enter after each unless the paste ended` and the next line's `the line itself` removed from step 5's paragraph only (step 3 keeps its own) | `--- FAIL: TestCARotationBackendSteps/piv_mgmt_key_round_trip` (`lacks "press Enter after each unless the paste ended the line itself"`, that phrase only) | `57e2ac7224c8d09ed8e4de4fc8bf75c9369da93af5f1d436f7429c8ac98d4395` |
| Q20 | step 5's sentence split: "Run this block of five lines, one at a time, on the signer host:" stays before the block, and "Turn the shell's history off first, as in step 3 (`set +o history` in bash)." goes to the start of the paragraph after it | `--- FAIL: TestCARotationBackendSteps/piv_mgmt_key_round_trip`: the lines `lacks "then run this block of five lines, one at a time, on the signer host"` and the order check (`gives the history advice after the block (or not at all)`) | `1ca155183b7a1dcb719743d1691e3ea935db2962b8f1f734cea0d2e03f249693` |

Under Q11 to Q13 and Q17 the document leaves passed (the constant and the document were changed together), so only the script tests catch a script without the check, without the equality test or without the loops. A script without the existing-path check still refuses an existing regular file on a terminal (`set -C` makes the write fail), so the terminal test's existing-path leaf does not catch Q11; the no-terminal test does. Before the fourth round no leaf sent an empty line before the first entry (in `K\n\nK\n\n` the empty line is read by the second loop), so the first entry's loop was guarded by nothing; Q17 is its mutant.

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

## The fourth round

What this round did, on a head whose checks were green:

- Tests: a leaf `empty_line_before_the_first_entry` in the Linux terminal test (input `\nK\nK\n`, checked as the other written leaves), with the test's comment extended; new required phrases in `piv_step_3_files` and `piv_mgmt_key_round_trip`, the capitalised `Treat a secret that reached the prompt as exposed`, the refusal of the old lower-case history words, and one order check in each leaf (the history advice before step 3's lines, and before step 5's block). The RED could not prove the new leaf (the script already ignores the empty line), so mutant Q17 does.
- Documents (docs/backends/piv.md only; the three entry lines, the block of step 5 and needs-hardware.md did not change): step 3 gives the history advice before the lines (`Turn the shell's history off first (set +o history in bash), so that a secret that reaches the shell's prompt by mistake is not kept in it`); step 3's paragraph on a secret that reached the prompt says it is kept in the history unless the history is off, and that it is to be treated as exposed and changed on the card with step 1's commands (entering the current PIN or key, not the default); step 5's sentence before the block gives the same history advice first and then "this block of five lines, one at a time, on the signer host"; step 5's paragraph after the block says to press Enter after each entry unless the paste ended the line itself, and to treat a key that reached the shell's prompt as exposed, as step 3 says.
- Each new sentence was checked against what the measurements under an interactive bash recorded: after `set +o history` a word typed at the prompt is run and is not in the history file (bash writes no history file), and a paste that ends its own line needs no Enter and tolerates one.
- The whole package passes with the new text, and no test outside the two leaves quotes a sentence this round changed.
- Mutants Q1 to Q16 were run again (Q10, Q15 and Q16 adapted) and Q17 to Q20 added; all are killed, each by the leaf it names and by no other.

## The gates

Run through `bash scripts/linux.sh` from this worktree, on the head after the document commit:

- narrow run (`^(TestCARotationBackendSteps|TestSecurityDocs|TestPIVSecretEntryScript|TestPIVSecretEntryScriptOnTerminal)$`): passes;
- `CGO_ENABLED=1 go test -race -count=1 -timeout 15m ./cmd/keyroster/`: `ok`, 282 s; `TestPIVSecretEntryScriptOnTerminal` with `-count=30`: `ok`, 154 s;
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
- 31925d2 docs(quick-261128-pv3): record the entry's second form and its proofs
- b52164f test(cli): send an empty line before the PIV entry's first entry and pin where the guide gives the history advice
- 972acfd docs(piv): give the history advice before the lines, and step 5 its Enter and exposure sentences
- the commit of this record: docs(quick-261128-pv3): record the fourth round and correct the end-of-input sentence

## UNVERIFIED

- The three entry lines under a real `sudo runuser` on a terminal (sudo with or without its own pseudo-terminal, or sudo-rs), on a real signer host and with the card, including how Ctrl-C, Ctrl-\ and Ctrl-Z reach the script there.
- A terminal left without echo after SIGKILL or a lost session (the traps cannot run then).
- busybox `sh`.
- An operator's shell other than bash (`set +o history` is bash's).
- `install -d` on a directory that existed before.
- That the files' mode comes from `umask 077` alone: a directory that widens new files (a default ACL) is caught only by the backend's refusal at `ca-init`.
- That the Linux CI runner image has util-linux `script` (the terminal test fails, and does not skip, when it is missing).
- That `ykman`'s commands of step 1 ask for the current PIN or key on a card whose credentials were already changed (step 1 is not run in CI).

As facts, not unknowns: CI runs the script without a terminal on Linux and macOS and on a terminal on Linux (the `build-test` lane), and does not look at the echo there; nothing in CI runs the `sudo runuser` lines, or step 1, 3 or 5 of piv.md. piv.md's own banner already says the guide is not validated on hardware.

## Not changed here

- Step 4 of piv.md (who runs `ca-init`, and the state directory): a task of its own.
- Step 5's other lines and rules (the shred on every exit status, the start of the signer only after the shred and only when the command exited 0, the pins on them).
- Every other backend's guide.
- Product code.
