---
phase: quick-261130-cai
plan: 01
type: execute
wave: 1
depends_on: []
files_modified:
  - docs/backends/pkcs11.md
  - docs/runbooks/root-ceremony.md
  - docs/security/needs-hardware.md
  - cmd/keyroster/runbook_test.go
  - cmd/keyroster/pkcs11script_unix_test.go
autonomous: true
requirements: []
must_haves:
  truths:
    - "Step 5 of docs/backends/pkcs11.md creates the state directory as root with `sudo install -d -o keyroster-signer -g keyroster-signer -m 0700 /var/lib/keyroster-signer` and nothing below it, and the signer's user runs ca-init through `sudo runuser -u keyroster-signer --`. Its paragraph says that the file ca-init writes is copied out as that user and that install-bundle also runs as the signer's user."
    - "Step 2 of docs/backends/pkcs11.md creates the directory of the PIN file as root and writes the PIN file and the askpass script as the signer's user, the PIN entered twice with the terminal's echo off by the entry line of docs/backends/piv.md step 3. Root writes nothing below the signer's directory."
    - "Step 4 runs ssh-add and ssh-add -l as the signer's user, which owns the agent's socket and the askpass script."
    - "The placeholder user `signer` of docs/backends/pkcs11.md is `keyroster-signer`, the user of the shipped units, and the two sentences that say a unit or a command arrives with a later plan are gone."
    - "Section 2 step 1 and section 6 of docs/runbooks/root-ceremony.md no longer show a bare keyroster-signer line: they send the reader to the lines that run as the signer's user (signer-install.md sections 4 and 6, piv.md step 4, pkcs11.md step 5)."
    - "cmd/keyroster/runbook_test.go pins the blocks, the sentences and the pointers' targets, and no file below docs/ shows a bare `keyroster-signer ca-init`, `install-bundle` or `ca-rotate` command."
    - "The headings of the two guides are unchanged. No product code changes."
---

<objective>
Two operator documents show commands that the code refuses, and one of them has root write below another user's directory.

docs/backends/pkcs11.md step 5 and docs/runbooks/root-ceremony.md sections 2 and 6 show a bare `keyroster-signer ca-init` or `install-bundle` line. `ca-init`, `install-bundle` and `ca-rotate` open the state directory through `openState` (cmd/keyroster-signer/cainit.go:57, install.go:71, rotate.go:69 and :166), `openState` calls `checkStateDir` (cmd/keyroster-signer/serve.go:230-233), and `checkStateDir` (serve.go:150-169) requires an existing directory, owned by the calling uid, with mode exactly 0700. Nothing in cmd/keyroster-signer creates the directory, so a bare line fails for an administrator and for root.

docs/backends/pkcs11.md step 2 runs as root below a directory that the signer's user owns: `install -m 0600 -o signer ...`, a PIN written with an editor, and a `cat >` of the askpass script followed by `chown` and `chmod`. docs/backends/piv.md step 3 was changed to write its secrets as the signer's user with the echo off; step 2 of the PKCS#11 guide now does the same. The guide also names a placeholder user `signer` where the shipped units and deploy/sysusers.d/keyroster.conf use `keyroster-signer`, and step 3 and root-ceremony.md section 2 carry two sentences that say a unit or a command arrives with a later plan, although both exist.

The owner decided on 2026-11-30 that this is one task: what the code refuses and what root writes. It covers the three bare lines, step 2's files written by the signer's user, the placeholder user, and the two stale sentences, with tests and mutants. It does not cover a rewrite of pkcs11.md around the shipped agent unit (a drop-in for the module list or for `YUBIHSM_PKCS11_CONF`, loading the token against the unit).

Blocks P0 and P2 to P5 rewrite pkcs11.md, blocks R2 and R6 rewrite root-ceremony.md, and block N adds one item to the hardware checklist. Each block is applied by a script that asserts the old text occurs exactly once.
</objective>

<tasks>

<task type="auto" tdd="true">
  <name>Task 1 (C1): this plan</name>
  <files>.planning/quick/261130-cai-pkcs11-ceremony-ca-init/261130-cai-PLAN.md</files>
  <action>Commit the plan before any other change.</action>
  <verify><automated>git show --stat HEAD</automated></verify>
</task>

<task type="auto" tdd="true">
  <name>Task 2 (T1): run the line that writes the askpass script</name>
  <files>cmd/keyroster/runbook_test.go, cmd/keyroster/pkcs11script_unix_test.go</files>
  <action>The constant `pkcs11AskpassScript` is the script of step 2's third line, word for word. `TestPKCS11AskpassScript` (Unix only, in the manner of pivscript_unix_test.go) runs it with the system's `sh -c <script> sh <path>` in a temporary directory, as the test's own user. Leaves: `parses`; `writes_script` (exactly the two lines, a regular file with mode 0700); `existing_regular_file` and `link_to_nothing` (a non-zero exit, nothing written or created). The code is a document's script, so this test passes at once and is proved by mutants of the constant, not by a RED.</action>
  <verify><automated>bash scripts/linux.sh 'exec 2>&1; go vet ./cmd/keyroster/ && go test -count=1 -timeout 5m -v -run "^TestPKCS11AskpassScript$" ./cmd/keyroster/'</automated></verify>
</task>

<task type="auto" tdd="true">
  <name>Task 3 (R1): pin the two guides, RED first</name>
  <files>cmd/keyroster/runbook_test.go</files>
  <action>In TestCARotationBackendSteps, after `piv_step_4_ca_init`, six leaves: `pkcs11_user_and_unit`, `pkcs11_step_2_files`, `pkcs11_step_4_load`, `pkcs11_step_5_ca_init`, `root_ceremony_signer_host` and `signer_commands_name_the_user`. The first five compare the one fenced block of their window with the dictated lines and require the dictated sentences; the sixth walks every Markdown file below docs/ and refuses a command that begins with `keyroster-signer` or `sudo keyroster-signer` followed by `ca-init`, `install-bundle` or `ca-rotate`. One helper holds the two checks on signer-install.md that `piv_step_4_ca_init` made (one `cat` line in section 4; one fenced block in section 6 with the group options and `install-bundle`), so that three guides share them. The phrases and lines are counted on the documents as they stand before the change (every new phrase 0 in its window; three bare commands below docs/). The RED is run from a detached worktree of this commit outside the repository.</action>
  <verify><automated>bash scripts/linux.sh 'exec 2>&1; go vet ./cmd/keyroster/ && go test -count=1 -timeout 5m -v -run "^(TestCARotationBackendSteps|TestSecurityDocs|TestPKCS11AskpassScript|TestPIVSecretEntryScript)$" ./cmd/keyroster/'</automated></verify>
</task>

<task type="auto">
  <name>Task 4 (W1): docs/backends/pkcs11.md and docs/security/needs-hardware.md</name>
  <files>docs/backends/pkcs11.md, docs/security/needs-hardware.md</files>
  <action>Apply blocks P0, P2, P3, P4 and P5 and block N by scripts that assert the old text occurs exactly once and write LF only. Before that, check each sentence of the new text against the code, the unit file and the signer-install.md sections it names.</action>
  <verify><automated>bash scripts/linux.sh 'exec 2>&1; go test -count=1 -timeout 5m -v -run "^(TestCARotationBackendSteps|TestSecurityDocs)$" ./cmd/keyroster/'</automated></verify>
</task>

<task type="auto">
  <name>Task 5 (W2): docs/runbooks/root-ceremony.md</name>
  <files>docs/runbooks/root-ceremony.md</files>
  <action>Apply blocks R2 and R6 the same way.</action>
  <verify><automated>bash scripts/linux.sh 'exec 2>&1; go test -count=1 -timeout 5m -v -run "^(TestCARotationBackendSteps|TestSecurityDocs)$" ./cmd/keyroster/'</automated></verify>
</task>

<task type="auto">
  <name>Task 6: prove the pins and the script test with mutants, run the gates</name>
  <files>docs/backends/pkcs11.md, docs/runbooks/root-ceremony.md, docs/runbooks/signer-install.md, deploy/systemd/keyroster-signer-agent.service, cmd/keyroster/runbook_test.go</files>
  <action>K1 to K22: each mutant is one exact replacement asserted to occur once; the narrow run must fail with the named leaves' `--- FAIL:` lines and with no other leaf's; the file is restored with `git checkout --` and its sha256 compared. Then the narrow run, the race test of the package, vet, gofmt, golangci-lint under linux, windows and darwin, and the two firewall scripts. The full gate is not run: the task changes three documents and tests, and the pull request's checks run everything.</action>
  <verify><automated>bash scripts/dep-firewall.sh && bash scripts/testonly-firewall.sh</automated></verify>
</task>

<task type="auto">
  <name>Task 7 (C2): the record</name>
  <files>.planning/quick/261130-cai-pkcs11-ceremony-ca-init/261130-cai-SUMMARY.md</files>
  <action>The SUMMARY states what the three places said before and say now, what the code checks, the new test, the pins, the RED, the mutants, the gates, and what stays UNVERIFIED.</action>
  <verify><automated>git show --stat HEAD</automated></verify>
</task>

</tasks>

<second_round>
Three changes on top of the first round's head (2bf3447). The commits, the pins and the mutants are in the form of the first round.

- The line of docs/backends/pkcs11.md step 2 that writes the askpass script relied on noclobber alone, which refuses an existing regular file and a link to nothing but not a FIFO or a link to a FIFO. It gets `[ ! -e "$1" ] && [ ! -L "$1" ]` in front of the redirection, as the entry line beside it has, and prints `written:` and the path or `nothing written`. The constant `pkcs11AskpassScript`, its comment, `TestPKCS11AskpassScript` (a deadline of 10 seconds, exact stderr, new leaves `existing_fifo` and `link_to_fifo`), the paragraph after the block and the pin of `pkcs11_step_2_files` follow.
- Section 2 step 1 of docs/runbooks/root-ceremony.md gets one sentence for the backends that have no guide (a software key, plain keys in the signer's agent), with new phrases and target checks in `root_ceremony_signer_host`.
- `bareSignerCommands` joins a line with the next only where the backslash is the line's last byte, as the shell does, with a fourth literal in `signer_commands_name_the_user`. `joinContinued` is unchanged.
</second_round>

<second_round_tasks>

<task type="auto" tdd="true">
  <name>Task 8 (T2): the constant and its test</name>
  <files>cmd/keyroster/runbook_test.go, cmd/keyroster/pkcs11script_unix_test.go</files>
  <action>The new script, the comment of the constant and the script test with its two FIFO leaves, as above. The pin of the guide's line follows in R2, so this commit leaves `pkcs11_step_2_files` red until W3.</action>
  <verify><automated>bash scripts/linux.sh 'exec 2>&1; go vet ./cmd/keyroster/ && go test -count=1 -timeout 5m -v -run "^TestPKCS11AskpassScript$" ./cmd/keyroster/'</automated></verify>
</task>

<task type="auto" tdd="true">
  <name>Task 9 (R2): the pins, RED first</name>
  <files>cmd/keyroster/runbook_test.go</files>
  <action>Two phrases for `pkcs11_step_2_files` and the check on the constant, three phrases and three target checks for `root_ceremony_signer_host`, `shellJoinContinued` and the fourth literal of `signer_commands_name_the_user`. The RED is run from a detached worktree of this commit outside the repository: the parent, `pkcs11_step_2_files` and `root_ceremony_signer_host` fail, and nothing else.</action>
  <verify><automated>bash scripts/linux.sh 'exec 2>&1; go vet ./cmd/keyroster/ && go test -count=1 -timeout 5m -v -run "^(TestCARotationBackendSteps|TestSecurityDocs|TestPKCS11AskpassScript|TestPIVSecretEntryScript)$" ./cmd/keyroster/'</automated></verify>
</task>

<task type="auto">
  <name>Task 10 (W3, W4): the two documents</name>
  <files>docs/backends/pkcs11.md, docs/runbooks/root-ceremony.md</files>
  <action>W3: the third line of step 2's block and the paragraph after it. W4: step 1 of section 2. Each by a script that asserts the old text occurs exactly once.</action>
  <verify><automated>bash scripts/linux.sh 'exec 2>&1; go test -count=1 -timeout 5m -v -run "^(TestCARotationBackendSteps|TestSecurityDocs|TestPKCS11AskpassScript|TestPIVSecretEntryScript)$" ./cmd/keyroster/'</automated></verify>
</task>

<task type="auto">
  <name>Task 11: mutants K1 to K28 on the final tree, the gates</name>
  <files>docs/backends/pkcs11.md, docs/runbooks/root-ceremony.md, docs/runbooks/signer-install.md, deploy/systemd/keyroster-signer-agent.service, cmd/keyroster/runbook_test.go</files>
  <action>K1 to K28, each an exact replacement asserted to occur once, the narrow run failing with the named leaves and no other, then the restore and the sha256 comparison. Then the narrow run, the race test of the package, vet, gofmt, golangci-lint under linux, windows and darwin, and the two firewall scripts.</action>
  <verify><automated>bash scripts/dep-firewall.sh && bash scripts/testonly-firewall.sh</automated></verify>
</task>

<task type="auto">
  <name>Task 12 (C3): the record</name>
  <files>.planning/quick/261130-cai-pkcs11-ceremony-ca-init/261130-cai-SUMMARY.md</files>
  <action>The SUMMARY gets a section for the second round, and the first round's text is corrected where the second round changed it.</action>
  <verify><automated>git show --stat HEAD</automated></verify>
</task>

</second_round_tasks>
