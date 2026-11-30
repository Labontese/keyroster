---
phase: quick-261130-cai
plan: 01
type: summary
subsystem: pkcs11-backend-docs
tags: [docs, pkcs11, runbook, root-ceremony, signer, state-directory, ca-init]
status: complete
requires: []
provides: ["step 5 of docs/backends/pkcs11.md creates the signer's state directory as root and runs ca-init as the signer's user", "step 2 of docs/backends/pkcs11.md writes the PIN file and the askpass script as the signer's user, the PIN entered twice with the echo off, and root creates only the directory", "step 4 of docs/backends/pkcs11.md runs ssh-add as the signer's user", "sections 2 and 6 of docs/runbooks/root-ceremony.md send the reader to the lines that run as the signer's user instead of showing bare commands", "pins of the blocks, the sentences and the pointers' targets, a sweep of docs/ for bare ca-init, install-bundle and ca-rotate commands, and TestPKCS11AskpassScript, in cmd/keyroster"]
affects: []
key-files:
  modified: [docs/backends/pkcs11.md, docs/runbooks/root-ceremony.md, docs/security/needs-hardware.md, cmd/keyroster/runbook_test.go]
  created: [cmd/keyroster/pkcs11script_unix_test.go]
decisions:
  - "One task, what the code refuses and what root writes (the owner's decision of 2026-11-30): the three bare lines, step 2's files written by the signer's user, the placeholder user, and the two stale sentences."
requirements: []
metrics:
  completed: 2026-11-30
actuals:
  tasks: 7
  commits: 6
plan_head_before: 091fd02
---

# Quick 261130-cai Plan 01: the PKCS#11 guide and the root ceremony run the signer's commands as the signer's user

docs/backends/pkcs11.md and docs/runbooks/root-ceremony.md now run `ca-init`, `install-bundle`, `ssh-add` and the writing of the PIN files as the signer's user, on directories that root creates, as docs/backends/piv.md and docs/runbooks/signer-install.md already do. Tests pin the lines, the sentences and the pointers, and a sweep of every Markdown file below docs/ refuses a bare `ca-init`, `install-bundle` or `ca-rotate` command. No product code changed.

## Before and after

Before (at 091fd02):

- docs/backends/pkcs11.md :158-175, step 5: one fenced block that began with a bare `keyroster-signer ca-init --state-dir /var/lib/keyroster-signer \` and its option lines. It named no user and created no state directory. Its paragraph said to continue with the root ceremony and `install-bundle` as for any backend.
- docs/runbooks/root-ceremony.md :103-109, section 2 step 1: a bare `keyroster-signer ca-init --state-dir /var/lib/keyroster-signer --backend <backend> --out /media/transfer/ca-pubkeys.json`. Section 6 (:253-265): a bare `keyroster-signer install-bundle --state-dir /var/lib/keyroster-signer \` that read the four files from the medium.
- docs/backends/pkcs11.md :95-114, step 2: as root, `install -d -m 0700 -o signer -g signer /etc/keyroster-signer`, `install -m 0600 -o signer -g signer /dev/null /etc/keyroster-signer/token-pin`, a comment to write the PIN into the file with an editor, `cat >/etc/keyroster-signer/askpass.sh <<'EOF'`, then `chown signer:signer` and `chmod 0700`. Root wrote below a directory that the signer's user owns.
- docs/backends/pkcs11.md :58-60 named a placeholder user `signer`, where the shipped units and deploy/sysusers.d/keyroster.conf use `keyroster-signer`; step 4 (:141-148) named no user for `ssh-add`.
- Two sentences were out of date: docs/backends/pkcs11.md :138-139 ("Plan 01-13 ships the systemd units for the signer and its agent. Until then run the agent under the signer user with your service manager.", although deploy/systemd/keyroster-signer-agent.service exists) and docs/runbooks/root-ceremony.md :99-101 ("the `keyroster-signer ca-init` and `install-bundle` commands arrive with plan 01-07").

After:

- Step 5 of docs/backends/pkcs11.md says that `ca-init` refuses a state directory that the calling user does not own or whose mode is not 0700, and that it does not create one. Its block has two commands, and the first is the line that piv.md step 4 has:

```
sudo install -d -o keyroster-signer -g keyroster-signer -m 0700 /var/lib/keyroster-signer
sudo runuser -u keyroster-signer -- keyroster-signer ca-init --state-dir /var/lib/keyroster-signer \
  --backend agent \
  --backend-opt socket=/run/keyroster-signer-agent/agent.sock \
  --backend-opt custody=pkcs11-agent \
  --key user=SHA256:... --key host=SHA256:... --key machine=SHA256:... \
  --key ops=SHA256:... --key log=SHA256:...
```

  Its paragraph says that `ca-init` writes `/var/lib/keyroster-signer/ca-pubkeys.json`, that the file is copied out as the signer's user with the `cat` line of section 4 of signer-install.md (a runbook written for a root shell, where `sudo` in front would make the caller's shell open the file on the medium), and that `install-bundle` also runs as the signer's user, with the block of that runbook's section 6 in the same root shell, leaving out the group options `-g keyroster-signer -G tss` of its last command, which are for the TPM backend only.
- Step 2 creates `/etc/keyroster-signer` as root with `sudo install -d -o keyroster-signer -g keyroster-signer -m 0700`, and writes both files as the signer's user, in three lines: the directory, the entry line of piv.md step 3 with the path `/etc/keyroster-signer/token-pin` (it asks for the PIN twice with the terminal's echo off, writes the file with mode 0600 only when both entries are equal, and refuses a path that already exists), and a line that writes the askpass script (`#!/bin/sh` and `exec cat /etc/keyroster-signer/token-pin`, mode 0700, refusing an existing path). The step says to turn the shell's history off first, to run the lines one at a time, and that nothing is written as root below the signer's directory.
- Step 4 runs both commands as the signer's user, which owns the agent's socket and the askpass script: `sudo runuser -u keyroster-signer -- env SSH_AUTH_SOCK=... ssh-add -s MODULE </dev/null` with the askpass variables inside `env`, and `... ssh-add -l -E sha256`.
- The introduction to Setup names the user `keyroster-signer`, the user of the shipped units, which deploy/sysusers.d/keyroster.conf creates and sections 2 and 3 of signer-install.md install, and says that the commands of steps 2, 4 and 5 are written for an administrator's shell, with `sudo` in front.
- Step 3 says that the repository ships deploy/systemd/keyroster-signer-agent.service, which runs the agent as `keyroster-signer` on this socket and creates the socket directory, that its `-P` list names three modules (set it to the one in use), that it sets no `YUBIHSM_PKCS11_CONF`, and that no run has loaded a PKCS#11 module through this unit (UNVERIFIED; see the banner of signer-install.md).
- Section 2 of docs/runbooks/root-ceremony.md has no command block: step 1 says that `ca-init` writes its files into the state directory, refuses a directory that the calling user does not own, so it runs as the signer's user on a directory that root creates, and points to section 4 of signer-install.md (TPM), step 4 of piv.md and step 5 of pkcs11.md, then to the `cat` line of section 4 for copying `ca-pubkeys.json` to the transfer USB as the signer's user, in a root shell. Section 6 has no command block either: it says that `install-bundle` runs as the signer's user, on copies of the four files that this user made, with the block of section 6 of signer-install.md in a root shell, and that the group options of its last command are for the TPM backend only. The pins still come from the paper.
- docs/security/needs-hardware.md section 1 has one new checklist item for the lines of pkcs11.md steps 2, 4 and 5 as written, through `sudo runuser -u keyroster-signer`.

The owner decided on 2026-11-30 that this is one task, what the code refuses and what root writes: the three bare lines, step 2's files written by the signer's user, the placeholder user replaced by `keyroster-signer`, and the two stale sentences, with pins and mutants. It does not cover a rewrite of pkcs11.md around the shipped agent unit (a drop-in for the module list or for `YUBIHSM_PKCS11_CONF`, loading the token against the unit).

## What the code and the files check

- cmd/keyroster-signer/cainit.go:57, install.go:71, rotate.go:69 and :166 call `openState`; serve.go:230-233 `openState` calls `checkStateDir`; serve.go:150-169 `checkStateDir` requires an existing directory, owned by the calling uid, with mode exactly 0700. Nothing in cmd/keyroster-signer creates the directory; cmd/keyroster-signer/statedir_test.go `TestCAInitStateDir` pins the refusals.
- cmd/keyroster-signer/cainit.go:54: the default `--out` is `{state-dir}/ca-pubkeys.json`.
- deploy/systemd/keyroster-signer-agent.service: `User=keyroster-signer` (:26), one `ExecStart=` line (:23) with `-a /run/keyroster-signer-agent/agent.sock` and a `-P` list of three comma-separated modules, `RuntimeDirectory=keyroster-signer-agent` (:28) and `RuntimeDirectoryMode=0700` (:29); no line holds `YUBIHSM_PKCS11_CONF`.
- deploy/sysusers.d/keyroster.conf :8 has the line that begins `u keyroster-signer `.
- docs/runbooks/signer-install.md: section 2 installs `keyroster-signer` to `/usr/local/bin/` (:84); section 3 runs `systemd-sysusers` on `keyroster.conf` and says that it creates the system user `keyroster-signer` (:115 and :122); the banner says that the agent unit's PKCS#11 path "has still not run anywhere" (:22); section 4 (:149) holds one `cat /var/lib/keyroster-signer/ca-pubkeys.json >` line (:172); section 6 (:183) holds one fenced block with `-g keyroster-signer -G tss` and `keyroster-signer install-bundle`, and says that `incoming` and its files are created as the signer's user.
- docs/backends/piv.md has `### 4. Initialise the CA` and, in step 3, the entry line and the text on entering a secret and on a secret that reached the shell's prompt, which pkcs11.md step 2 refers to. cmd/keyroster/pivscript_linux_test.go:80 asserts that the entry script's file has mode 0600.

## The new test (cmd/keyroster/pkcs11script_unix_test.go)

`TestPKCS11AskpassScript` (Unix only, in the manner of pivscript_unix_test.go) runs the script of step 2's third line, the constant `pkcs11AskpassScript` of runbook_test.go, with the system's `sh -c <script> sh <path>` in a temporary directory, as the test's own user. Leaves:

- `parses`: `sh -n -c` of the script exits 0.
- `writes_script`: a new path. Exit 0; the file's bytes are exactly `#!/bin/sh\nexec cat /etc/keyroster-signer/token-pin\n`; a regular file with mode exactly 0700.
- `existing_regular_file`: the path holds `old\n` with mode 0600. A non-zero exit; the bytes and the mode are unchanged.
- `link_to_nothing`: the path is a symbolic link to a path that does not exist. A non-zero exit; the target does not exist afterwards; the link is unchanged.

It proves that the script of step 2's third line parses, writes exactly those two lines with mode 0700, and refuses an existing file and a dangling link. It is run by the test's own user, never through `sudo runuser`, and the askpass script that it writes is not run. No leaf reads or writes anything under /etc.

## The pins (cmd/keyroster/runbook_test.go, TestCARotationBackendSteps)

Constants and functions beside the PIV ones: `pkcs11InstallDirLine`, `pkcs11AskpassScript` (task T1), `pkcs11AskpassLine()`, and `bareSignerCommands(text)`, which returns, over every fenced block of `text` with backslash continuations joined (`joinContinued`), each command that begins, after its leading blanks, with `keyroster-signer ` or `sudo keyroster-signer ` and one of `ca-init`, `install-bundle`, `ca-rotate` (the subcommands that open the state directory through `openState`).

One helper, the closure `signerInstallPointers(t, who)`: the two checks of `piv_step_4_ca_init` on signer-install.md (one `cat` line in section 4; one fenced block in section 6 that holds `-g keyroster-signer -G tss` and `keyroster-signer install-bundle`), with a `who` argument that begins every message. `piv_step_4_ca_init` calls it with `piv.md step 4`; its other checks are unchanged. This is the only change to an existing leaf.

Six leaves after `piv_step_4_ca_init`. Block comparisons remove leading blanks only; phrases are checked on the flattened text of the window.

- `pkcs11_user_and_unit`: the introduction to Setup (four phrases: the user of the shipped units, the sysusers file, the install sections, the `sudo` form), pkcs11.md holds no `` `signer` is the OS user `` and no `-o signer`, `-g signer` or `signer:signer` in a fenced block, deploy/sysusers.d/keyroster.conf has the `u keyroster-signer ` line; step 3 (five phrases, no `Plan 01-13`, the socket path of its own block line) against the unit file (`User=keyroster-signer`, one `ExecStart=` with `-a /run/keyroster-signer-agent/agent.sock` and a `-P` list that splits into exactly three entries, `RuntimeDirectory=keyroster-signer-agent`, no line with `YUBIHSM_PKCS11_CONF`) and against the banner of signer-install.md (`has still not run anywhere`).
- `pkcs11_step_2_files`: one fenced block equal to `pkcs11InstallDirLine`, `pivEntryLine("/etc/keyroster-signer/token-pin")` and `pkcs11AskpassLine()`; no line that begins `install `, `cat >`, `chown ` or `chmod `, no `sudo install` other than the directory line, no `sudoedit` or `with an editor`; `pkcs11AskpassScript` holds `exec cat /etc/keyroster-signer/token-pin`; nine phrases; the history advice before the block.
- `pkcs11_step_4_load`: one fenced block equal to the four lines; no joined command that begins `SSH_AUTH_SOCK=` or `ssh-add`; the askpass path equals the one in `pkcs11AskpassLine()`; one phrase.
- `pkcs11_step_5_ca_init`: one fenced block equal to the seven lines (the first is `pivStateDirLine`); no line that begins `keyroster-signer ca-init` or `sudo keyroster-signer`; twelve phrases; no `sudo runuser` form for `install-bundle`; the helper with `pkcs11.md step 5`.
- `root_ceremony_signer_host`: section 2 holds no `arrive with plan`, no fenced line with `keyroster-signer`, and six phrases; section 6 holds no fenced block and five phrases; the targets (the helper with `root-ceremony.md`; piv.md has `### 4. Initialise the CA`; pkcs11.md has `### 5. Initialise the CA`).
- `signer_commands_name_the_user`: `bareSignerCommands` on three literals (a `ca-rotate` command gives one result, a `sudo keyroster-signer install-bundle` command gives one, and a `runuser ... -- \` line followed by an indented `keyroster-signer ca-init` line gives none), then over every Markdown file below docs/ (it walks the directory and fails below ten files): no results, each reported with the file and the command.

Counted on the documents as they were at 091fd02: every new phrase 0 in its window, except four sentences that the new text keeps from the old, each once (the sentence that the PIN reaches `ssh-add` only through `SSH_ASKPASS`, `Pin every role to its key by fingerprint` and `A second run is refused and changes nothing` in pkcs11.md; `from the paper` in section 6 of root-ceremony.md); and `bareSignerCommands` over docs/ gave exactly three results (pkcs11.md's `ca-init`, root-ceremony.md's `ca-init` and its `install-bundle`).

## The RED

Run from a detached worktree of the pins' commit (30bb2b9) outside the repository, with the narrow run: exit 1; no `[build failed]`, `[setup failed]`, `--- SKIP` or timeout line; the `--- FAIL:` lines are the parent `TestCARotationBackendSteps` and exactly the six new leaves, and `signer_commands_name_the_user` reports exactly the three commands above; `piv_step_4_ca_init` and every other old leaf pass. `TestPKCS11AskpassScript` passes with all its leaves: it reads no document, so the RED could not prove it, and it is proved by the mutants K19 and K20.

## Mutants

Each mutant is one exact replacement asserted to occur once. The unmutated narrow run passed first. After each, the narrow run failed with the `--- FAIL:` lines named (and those of their parents) and with no other leaf's, and the file was restored with `git checkout --`, its sha256 compared and `git status --short -- cmd internal test docs deploy .github` empty. None survived; every mutated test file built. In the descriptions, `\n` is a line end, so a backslash before a line end shows as `\\n`; K11's replaced text begins with the blank before `The unit`.

- K1: in `docs/backends/pkcs11.md`, `sudo runuser -u keyroster-signer -- keyroster-signer ca-init --state-dir` becomes `keyroster-signer ca-init --state-dir`. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_step_5_ca_init`, `TestCARotationBackendSteps/signer_commands_name_the_user`. sha256 `docs/backends/pkcs11.md`: before `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`, mutated `3d00dd1cc9fade1efed93ebf2c46a3470fc97ac2252cf35235ef381b6556db34`, after `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`.
- K2: in `docs/backends/pkcs11.md`, `sudo install -d -o keyroster-signer -g keyroster-signer -m 0700 /var/lib/keyroster-signer\n` becomes nothing. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_step_5_ca_init`. sha256 `docs/backends/pkcs11.md`: before `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`, mutated `fe37de81ff8a9423feb72aa9b290d5f87b586dbf67746a03cd38ed484114599c`, after `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`.
- K3: in `docs/backends/pkcs11.md`, `-m 0700 /var/lib/keyroster-signer` becomes `-m 0750 /var/lib/keyroster-signer`. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_step_5_ca_init`. sha256 `docs/backends/pkcs11.md`: before `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`, mutated `81d4fa4193c80fd396ed862d8a4224b08c3c9f623b29b8e7a79d9d918ddfc492`, after `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`.
- K4: in `docs/backends/pkcs11.md`, `--backend agent \\n` becomes `--backend agent \ \n`. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_step_5_ca_init`. sha256 `docs/backends/pkcs11.md`: before `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`, mutated `a7db50efca6e90716b73726f250c2a17e21cbbc5cc04f208202e9bd661c9cfd9`, after `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`.
- K5: in `docs/backends/pkcs11.md`, `` `install-bundle` also runs as the signer's user, with the block of that\nrunbook's section 6 in the same root shell: leave out the group options\n`-g keyroster-signer -G tss` of its last command, which are for the TPM\nbackend only. `` becomes nothing. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_step_5_ca_init`. sha256 `docs/backends/pkcs11.md`: before `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`, mutated `dcaef76fab1cff6b1ba0947912af9087485e3c52f36068ab7b9132cc4c4134ea`, after `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`.
- K6: in `docs/backends/pkcs11.md`, `-o keyroster-signer -g keyroster-signer -m 0700 /etc/keyroster-signer\n` becomes `-o root -g root -m 0700 /etc/keyroster-signer\n`. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_step_2_files`. sha256 `docs/backends/pkcs11.md`: before `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`, mutated `2b100ebb85ae44b0ec709b72cd9d5fb5c0785ff761365e5b110b077c2163be13`, after `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`.
- K7: in `docs/backends/pkcs11.md`, `sh /etc/keyroster-signer/token-pin` becomes `sh /etc/keyroster-signer/pin`. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_step_2_files`. sha256 `docs/backends/pkcs11.md`: before `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`, mutated `1673ca72cef6b594ded388d3fc5374d77bd23a66f6e07045a0652c2cef03204f`, after `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`.
- K8: in `docs/backends/pkcs11.md`, `umask 077 && set -C && printf` becomes `umask 077 && printf`. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_step_2_files`. sha256 `docs/backends/pkcs11.md`: before `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`, mutated `8a71172c04a5b4fe2a4f58fde33f8573087722ab5fe3acd8811866aed12cd2a4`, after `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`.
- K9: in `docs/backends/pkcs11.md`, `sudo install -d -o keyroster-signer -g keyroster-signer -m 0700 /etc/keyroster-signer\n` becomes `sudo install -d -o keyroster-signer -g keyroster-signer -m 0700 /etc/keyroster-signer\nsudo install -m 0600 -o keyroster-signer -g keyroster-signer /dev/null /etc/keyroster-signer/token-pin\n`. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_step_2_files`. sha256 `docs/backends/pkcs11.md`: before `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`, mutated `a44c7234c5b27217ba70816a354fc0ed1f1cdf9d3678e9f36c9f15e0dfab2d7f`, after `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`.
- K10: in `docs/backends/pkcs11.md`, `sudo runuser -u keyroster-signer -- env SSH_AUTH_SOCK=/run/keyroster-signer-agent/agent.sock \\n` becomes `SSH_AUTH_SOCK=/run/keyroster-signer-agent/agent.sock \\n`. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_step_4_load`. sha256 `docs/backends/pkcs11.md`: before `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`, mutated `de042ec23d7dbfaeed2f5cfff45e588174b77bfdf3081604b23f2444cf31fccd`, after `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`.
- K11: in `docs/backends/pkcs11.md`, ``  The unit\nsets no `YUBIHSM_PKCS11_CONF`. `` becomes nothing. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_user_and_unit`. sha256 `docs/backends/pkcs11.md`: before `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`, mutated `63c2799f0424153d405c1d80e38e1f661baa9b1dc49a23b94d72c4299ed45cb2`, after `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`.
- K12: in `docs/backends/pkcs11.md`, `` The OS user that runs `keyroster-signer` is `` becomes `` `signer` is the OS user that runs `keyroster-signer`. It is ``. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_user_and_unit`. sha256 `docs/backends/pkcs11.md`: before `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`, mutated `f4f0323ba6017ff240ac93aff3d1d559399a69485ce9e1b5b8518bc35725bbad`, after `6889982a656de9fc2f64ddb5364e813b1360d906853b9286af26d32fbf5679aa`.
- K13: in `docs/runbooks/root-ceremony.md`, `, so it runs as the signer's user, on a directory that root creates` becomes nothing. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/root_ceremony_signer_host`. sha256 `docs/runbooks/root-ceremony.md`: before `706d6ab5067e1251d8cf77d514f5da1d00dc239bd515e2723c5b2617724e62f1`, mutated `2404ada4d45b1f80c8e2b1abb21e50b4914c847c78243945d5209b68e7052f40`, after `706d6ab5067e1251d8cf77d514f5da1d00dc239bd515e2723c5b2617724e62f1`.
- K14: in `docs/runbooks/root-ceremony.md`, `The signer verifies the bundle and policy against the pins and logs the` becomes `` ```\nkeyroster-signer install-bundle --state-dir /var/lib/keyroster-signer \\n  --pin SHA256:<A from paper> --pin SHA256:<B from paper> --threshold 1 \\n  --bundle /media/transfer/ceremony/bundle.json --policy /media/transfer/ceremony/policy.json\n```\n\nThe signer verifies the bundle and policy against the pins and logs the ``. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/root_ceremony_signer_host`, `TestCARotationBackendSteps/signer_commands_name_the_user`. sha256 `docs/runbooks/root-ceremony.md`: before `706d6ab5067e1251d8cf77d514f5da1d00dc239bd515e2723c5b2617724e62f1`, mutated `21ebb3f22d87cd0a639bb5776b281442580e594215049145989b009df7dcabee`, after `706d6ab5067e1251d8cf77d514f5da1d00dc239bd515e2723c5b2617724e62f1`.
- K15: in `docs/runbooks/root-ceremony.md`, `On the signer host, which has a network but no root key:` becomes `On the signer host, which has a network but no root key (the commands arrive with plan 01-07):`. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/root_ceremony_signer_host`. sha256 `docs/runbooks/root-ceremony.md`: before `706d6ab5067e1251d8cf77d514f5da1d00dc239bd515e2723c5b2617724e62f1`, mutated `c2556a87d5447cfa10664aa66ded671aee0411a52c6b2351ffe8926bdb831f12`, after `706d6ab5067e1251d8cf77d514f5da1d00dc239bd515e2723c5b2617724e62f1`.
- K16: in `deploy/systemd/keyroster-signer-agent.service`, `UMask=0077\n` becomes `UMask=0077\nEnvironment=YUBIHSM_PKCS11_CONF=/etc/yubihsm_pkcs11.conf\n`. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_user_and_unit`. sha256 `deploy/systemd/keyroster-signer-agent.service`: before `2957601737ce3858edc3a99c7bfee4c81a611aa1a64f4539e40e66018fe1ebe4`, mutated `bad1abd1c5af5340a2ef4c68c7036da204caaf26845e8f4a6308ba96107f465a`, after `2957601737ce3858edc3a99c7bfee4c81a611aa1a64f4539e40e66018fe1ebe4`.
- K17: in `deploy/systemd/keyroster-signer-agent.service`, `/usr/lib/softhsm/libsofthsm2.so,` becomes nothing. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_user_and_unit`. sha256 `deploy/systemd/keyroster-signer-agent.service`: before `2957601737ce3858edc3a99c7bfee4c81a611aa1a64f4539e40e66018fe1ebe4`, mutated `4c30f1d679ac5d62673556c8eeb5fea95ac3400755f9d9c9be71703981112140`, after `2957601737ce3858edc3a99c7bfee4c81a611aa1a64f4539e40e66018fe1ebe4`.
- K18: in `docs/runbooks/signer-install.md`, `runuser -u keyroster-signer -g keyroster-signer -G tss -- \\n  keyroster-signer install-bundle --state-dir /var/lib/keyroster-signer \\n  --pin SHA256:<A from paper>` becomes `runuser -u keyroster-signer -- \\n  keyroster-signer install-bundle --state-dir /var/lib/keyroster-signer \\n  --pin SHA256:<A from paper>`. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/piv_step_4_ca_init`, `TestCARotationBackendSteps/pkcs11_step_5_ca_init`, `TestCARotationBackendSteps/root_ceremony_signer_host`. sha256 `docs/runbooks/signer-install.md`: before `ce9598239310656f9db9867d968c5547a1256ca8041500a61475c8f963a7d8bd`, mutated `15f90067de775954bfef86c19c2d9efc5a7215087955f8fe2a3467123310a19c`, after `ce9598239310656f9db9867d968c5547a1256ca8041500a61475c8f963a7d8bd`.
- K19: in `cmd/keyroster/runbook_test.go`, `umask 077 && set -C && printf "%s\n" "#!/bin/sh"` becomes `umask 077 && printf "%s\n" "#!/bin/sh"`. Failing: `TestPKCS11AskpassScript`, `TestPKCS11AskpassScript/existing_regular_file`, `TestPKCS11AskpassScript/link_to_nothing`, `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_step_2_files`. sha256 `cmd/keyroster/runbook_test.go`: before `9e689f20215fb484dda4c4d2b68ca5c063efa2cdd048f42441a73a8c427d09bc`, mutated `5e17a125aafcd412453b36f63fa72929798bf80a06ce55a15c7806c2f470ac5f`, after `9e689f20215fb484dda4c4d2b68ca5c063efa2cdd048f42441a73a8c427d09bc`.
- K20: in `cmd/keyroster/runbook_test.go`, `chmod 0700 "$1"` becomes `chmod 0755 "$1"`. Failing: `TestPKCS11AskpassScript`, `TestPKCS11AskpassScript/writes_script`, `TestCARotationBackendSteps`, `TestCARotationBackendSteps/pkcs11_step_2_files`. sha256 `cmd/keyroster/runbook_test.go`: before `9e689f20215fb484dda4c4d2b68ca5c063efa2cdd048f42441a73a8c427d09bc`, mutated `45e499ca2961b37ea1dd0ddc8fbe76d016e43792842360b4f93001c22903b9ce`, after `9e689f20215fb484dda4c4d2b68ca5c063efa2cdd048f42441a73a8c427d09bc`.
- K21: in `cmd/keyroster/runbook_test.go`, `(?:ca-init|install-bundle|ca-rotate)` becomes `(?:ca-init|install-bundle)`. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/signer_commands_name_the_user`. sha256 `cmd/keyroster/runbook_test.go`: before `9e689f20215fb484dda4c4d2b68ca5c063efa2cdd048f42441a73a8c427d09bc`, mutated `ea1eb02a4f46e2b499a48fc64875ebe2999a6500d1ba03bc2f67a48b0ca0f737`, after `9e689f20215fb484dda4c4d2b68ca5c063efa2cdd048f42441a73a8c427d09bc`.
- K22: in `cmd/keyroster/runbook_test.go`, `for _, c := range joinContinued(b) {\n\t\t\tif signerStateCommand` becomes `for _, c := range b {\n\t\t\tif signerStateCommand`. Failing: `TestCARotationBackendSteps`, `TestCARotationBackendSteps/signer_commands_name_the_user`. sha256 `cmd/keyroster/runbook_test.go`: before `9e689f20215fb484dda4c4d2b68ca5c063efa2cdd048f42441a73a8c427d09bc`, mutated `2b9e8ccc37329987d1c97cf0d394df0bc1cb7a9c50bb779a2a7c8fec8ae65f8e`, after `9e689f20215fb484dda4c4d2b68ca5c063efa2cdd048f42441a73a8c427d09bc`.

K22's replacement removes the join of continued lines, so that each line of a block is a command of its own. Of the six new leaves only `signer_commands_name_the_user` calls `bareSignerCommands`: its third literal (a `runuser ... -- \` line followed by an indented `keyroster-signer ca-init` line) then gives one result instead of none, and the walk finds the continued lines of signer-install.md.

## Gates

All through `bash scripts/linux.sh`, from the worktree, on the tree of the last test or document commit (the commit that follows adds only this record).

- The narrow run `go test -count=1 -timeout 5m -v -run '^(TestCARotationBackendSteps|TestSecurityDocs|TestPKCS11AskpassScript|TestPIVSecretEntryScript)$' ./cmd/keyroster/`: ok on the unmutated tree before K1; the race run below, after K22, runs the same tests on the restored tree.
- `CGO_ENABLED=1 go test -race -count=1 -timeout 20m ./cmd/keyroster/`: ok, 291.133s, exit 0.
- `go vet ./cmd/keyroster/` and `gofmt -l cmd/keyroster`: clean.
- golangci-lint `run ./...` under linux, with `GOOS=windows` and with `GOOS=darwin`: `0 issues.` each.
- `bash scripts/dep-firewall.sh`: exit 0 (no banned package for the signer, the agent or the fetcher). `bash scripts/testonly-firewall.sh`: clean for 6 GOOS and tag combinations.
- The RED and K1 to K22: above.

The full gate was not run: the task changes three documents and tests, and the pull request's checks run everything.

## Commits

- C1 `docs(quick-261130-cai): plan the signer's commands as the signer's user in the PKCS#11 guide and the root ceremony`
- T1 `test(cli): run the line of the PKCS#11 guide that writes the askpass script`
- R1 `test(cli): pin that the PKCS#11 guide and the root ceremony run the signer's commands as the signer's user`
- W1 `docs(pkcs11): write the PIN files and run ssh-add and ca-init as the signer's user`
- W2 `docs(root-ceremony): send ca-init and install-bundle to the lines that run as the signer's user`
- C2 `docs(quick-261130-cai): record the change` (this file)

## UNVERIFIED

- Every changed line of pkcs11.md on a real signer host: the three lines of step 2 through `sudo runuser` on a terminal (CI runs the entry script on a terminal and the askpass line's script by the system's `sh`, both as the test's own user, never through `sudo runuser`); the askpass script used by `ssh-add`; `ssh-add -s` through `sudo runuser ... env`; `ca-init` through `sudo runuser` with a PKCS#11 token behind the agent.
- `install -d` on a directory that existed before (`/etc/keyroster-signer`, the state directory).
- The shipped agent unit with a PKCS#11 module (the guide says so).
- The pointers of root-ceremony.md followed on a host without a TPM: signer-install.md's `cat` line and its section 6 block in a root shell, without the group options.
- `install-bundle` as the signer's user without group options on a host with the agent backend behind a token.

What runs in CI: the state directory's refusals (`TestCAInitStateDir`); `ca-init` and `install-bundle` as `keyroster-signer` with the agent backend and plain keys (test/systemd/smoke.sh); `ssh-add -s`, `ca-init` and `install-bundle` with SoftHSM2 as the runner's own user (the `e2e-pkcs11` lanes), with the files of scripts/softhsm-setup.sh and not those of step 2. Nothing in CI runs a line of pkcs11.md or of root-ceremony.md's sections 2 and 6 as written.

## Not changed here

Steps 1 and 3's own lines of docs/backends/pkcs11.md (step 3's block and bullets), the section on a root key on a PKCS#11 token, section 2 step 2 and sections 3 to 5 and 7 of docs/runbooks/root-ceremony.md, the units under deploy/, docs/runbooks/signer-install.md and docs/backends/piv.md.
