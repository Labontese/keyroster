---
phase: 03-linux-agent-and-revocation
plan: 13b
type: execute
wave: 42
depends_on: ["03-13"]
files_modified:
  - internal/trust/castate.go
  - internal/trust/verify.go
  - internal/trust/onlinekeys.go
  - internal/trust/onlinekeys_test.go
  - internal/trust/successor.go
  - internal/trust/successor_test.go
  - internal/trust/fuzz_test.go
  - internal/rootceremony/cachanges.go
  - internal/rootceremony/cachanges_test.go
  - internal/rootceremony/imports_test.go
  - cmd/keyroster/root.go
  - cmd/keyroster/trust.go
  - cmd/keyroster/canext.go
  - cmd/keyroster/canext_test.go
  - cmd/keyroster/root_test.go
  - cmd/keyroster/ceremony_golden_test.go
  - cmd/keyroster/recover_test.go
  - cmd/keyroster/runbook_test.go
  - cmd/keyroster/testdata/ceremony/successor_added_admin.root_sign.golden
  - cmd/keyroster/testdata/ceremony/successor_added_admin.trust_verify.golden
  - cmd/keyroster/testdata/ceremony/successor_ca_abort.root_sign.golden
  - cmd/keyroster/testdata/ceremony/successor_ca_abort.trust_verify.golden
  - cmd/keyroster/testdata/ceremony/successor_ca_emergency_fresh.root_sign.golden
  - cmd/keyroster/testdata/ceremony/successor_ca_emergency_fresh.trust_verify.golden
  - cmd/keyroster/testdata/ceremony/successor_ca_emergency_next.root_sign.golden
  - cmd/keyroster/testdata/ceremony/successor_ca_emergency_next.trust_verify.golden
  - cmd/keyroster/testdata/ceremony/successor_ca_next.root_sign.golden
  - cmd/keyroster/testdata/ceremony/successor_ca_next.trust_verify.golden
  - cmd/keyroster/testdata/ceremony/successor_ca_switch.root_sign.golden
  - cmd/keyroster/testdata/ceremony/successor_ca_switch.trust_verify.golden
  - cmd/keyroster/testdata/ceremony/successor_every_field.root_sign.golden
  - cmd/keyroster/testdata/ceremony/successor_pop.root_sign.golden
  - cmd/keyroster/testdata/ceremony/successor_pop.trust_verify.golden
  - cmd/keyroster/testdata/ceremony/successor_rp_only.root_sign.golden
  - cmd/keyroster/testdata/ceremony/successor_unchanged.root_sign.golden
  - cmd/keyroster/testdata/ceremony/successor_unchanged.trust_verify.golden
  - cmd/keyroster/testdata/ceremony/successor_log_rotate.root_sign.golden
  - cmd/keyroster/testdata/ceremony/successor_log_rotate.trust_verify.golden
  - internal/signer/trust.go
  - internal/signer/drain.go
  - internal/signer/rotate.go
  - internal/signer/logstate.go
  - internal/signer/logkey_test.go
  - internal/signer/rotate_test.go
  - cmd/keyroster-signer/doctor.go
  - cmd/keyroster-signer/doctor_test.go
  - cmd/keyroster-signer/install.go
  - cmd/keyroster-signer/rotate.go
  - cmd/keyroster-signer/rotate_test.go
  - internal/audit/verify.go
  - internal/audit/logkey_test.go
  - internal/audit/verify_test.go
  - test/e2e/key_rotation_test.go
  - .github/workflows/e2e.yml
  - docs/runbooks/ca-rotation.md
  - docs/runbooks/signer-install.md
  - docs/runbooks/ceremony-transcript-template.md
  - .planning/phases/03-linux-agent-and-revocation/03-13b-PLAN.md
  - .planning/ROADMAP.md
  - .planning/STATE.md
autonomous: false
requirements: [KEY-08]

must_haves:
  truths:
    - "Owner decisions (2026-12-10): the old log key signs the checkpoint of the entry installing a log-key change, accepted by audit under a bundle naming the new key, and must open at install; signer and audit refuse a log key that is not a higher generation than the one in force; the install requires --previous, verified under the key in force at its size"
    - "D-14: audit verify accepts a log-key change through a root-signed successor, keeps checking every logged entry across it, certificates of both generations included, and opens the final checkpoint and --previous under the key in force at their size"
    - "The chain rule accepts a log or ops entry that is unchanged or a key equal to no key of the previous bundle or of the rest of the successor, and nothing else"
    - "root sign --log-rotate needs its fingerprint and refuses a wrong one (log_rotate_fingerprint_mismatch) before writing; every successor ceremony prints a changed-or-unchanged line for the log and the ops key"
    - "Signer paths and doctor find the log and ops keys of the bundle in force by key; a start that cannot open one is refused bundle_key_unavailable, with no fallback"
    - "install-bundle installs a newer log generation sealed by the old key, refuses each unusable key, older generation or missing export by name with nothing written, and the next start signs with the new key; prepare --role log works, ops stays refused"
    - "TestLogKeyRotation passes in both e2e-keyrotation lanes with no new check; revoke recover verifies across a rotation; the runbook procedure is pinned"
  artifacts:
    - path: "internal/trust/onlinekeys.go"
      provides: "the chain rule for the ops and log entries of a successor"
    - path: "test/e2e/key_rotation_test.go"
      provides: "TestLogKeyRotation"
      contains: "func TestLogKeyRotation("
  key_links:
    - from: "internal/trust/successor.go"
      to: "internal/trust/onlinekeys.go"
      via: "BuildSuccessor runs checkSuccessorChain, so root sign never signs a log or ops change the rule refuses"
    - from: ".github/workflows/e2e.yml"
      to: "test/e2e/key_rotation_test.go"
      via: "the e2e-keyrotation job's -run list and PASS loop name TestLogKeyRotation"
---

<objective>
The log-key rotation (D-14, KEY-08), the second of the four plans the owner cut the old 03-13 into on 2026-12-05. KEY-08 stays pending until 03-13c.

Today the log key chosen at ca-init never changes: the chain rule has no rule for a successor's log and ops entries, the signer opens both keys from the ca-init rows and refuses a change at install, and audit verify refuses a change ("log key change unsupported") and opens checkpoints with one key. After this plan one root ceremony replaces the log key, the old key seals the old history, the signer continues under the new key, and exports from both sides verify.

Out of scope: the ops-key rotation (03-13c), old-key removal and restore cases (03-13d), witnesses (Phase 4). No module, wire format, route or CI check is added.
</objective>

<execution_context>
@~/.claude/gsd-core/workflows/execute-plan.md
@~/.claude/gsd-core/templates/summary.md
</execution_context>

<context>
@.planning/phases/03-linux-agent-and-revocation/03-CONTEXT.md
@.planning/phases/03-linux-agent-and-revocation/03-13-PLAN.md

03-13-PLAN.md's "Delivery protocol" holds with this plan's names. What differs:
- **One pull request per slice**, branched from origin/main once the slices it depends on have merged; each records its base SHA, and each merge leaves main building and green.
- **Tracking.** The plan file lands with S1; each slice updates ROADMAP and STATE as the protocol requires, and 03-13b becomes `[x]` in S8. `03-13b-SUMMARY.md` gains one section per slice; it is the one file beyond `files_modified`.
- **Goals, not dictation.** Names in backticks are fixed; prose texts are the executor's and name the key, generation or size concerned.
- **RED first** in full-process slices: tests marked (red) are committed first and fail on assertions, never on a build; the next commit changes no test.
- **Stop rule:** stop and report if a slice passes about 1,500 changed lines or needs a file outside its list.
- Comments cite `(03-13b)`; hand-offs name `03-13c` or `03-13d`.
</context>

## Owner decisions (final; do not ask again)

Daniel, 2026-12-10, unless dated otherwise.

- **The old key seals the change.** The checkpoint of the bundle_install entry that installs a log-key change is signed by the old log key: the old key seals its last checkpoint, which commits to the change. Audit accepts that old-key checkpoint under a bundle that already names the new key. The old key must open at install.
- **No going back.** Signer and audit refuse a log key that is not a higher generation than the one in force. A failed rotation needs a new prepared key and a new ceremony.
- **`--previous` is required** for the install of a log-key change (an export-log file taken before the ceremony and kept off the box), as a CA switch install already does; it is verified under the key in force at its size.
- **Process (2026-12-09).** Thin slices, each its own pull request of at most about 1,500 changed lines, each leaving main working; full process only for slices changing internal/trust, internal/signer, internal/audit or internal/krl, light otherwise; executors get goals and required tests, not dictated code.
- **Standing.** 03-13-PLAN.md's owner decisions of 2026-12-05 hold (among them: the new log key lives in the same backend with the custody of generation 1, T-03-487; the e2e-keyrotation lane stops at 900 s).

Defaults the owner was told (not his decisions):
- The start refusal for an unopenable key of the bundle in force has its own name, `bundle_key_unavailable`; `ops_key_unavailable` stays the running signer's KRL-publish refusal, as revoke.md and signer-install.md describe it.
- A log rotation in the same ceremony as a CA change is allowed in code and advised against in the runbook (precedent: "one role per ceremony advised", 2026-12-05).
- S2 prints the changed-or-unchanged line for both keys; 03-13c then only adds its ops flag.

## Planner decisions

- **The size rule.** The checkpoint of size N is verified under the log key of the bundle in force after the first N−1 leaves (none installed: the first bundle's key, equal to the ca-init key). So the checkpoint that first covers a change's install leaf is the old key's, every later one the new key's, and a checkpoint is opened with the key its claimed size picks. Audit (S3) and the signer's start-up check, `openPrevious`, `CheckLog` and `LogDrain` (S6) apply this one rule.
- **No going back lives in the signer and audit.** Bundle entries carry no generation, so the chain rule only refuses keys of the previous bundle; agents (chain rule only) would accept a return to a key two bundles back, which every signer (stored rows) and audit (logged ca_generation entries) refuses.
- **A log without ca_init.** Audit counts the first bundle's log key as generation 1, so a return to it is refused either way.
- **Names.** New: `log_rotate_fingerprint_mismatch`; `rotated_key_unavailable` (the new key does not open or test-sign at install); `log_key_not_newer` (the new key is no stored log generation above the one in force); `bundle_key_unavailable` (a key of the bundle in force does not open: at start, and the old key at install). Reused: `install_previous_required`, `install_previous_invalid`, `install_previous_not_extended`, `rotation_role_not_supported`.
- **The generation rule is for the log key**; the signer keeps refusing any ops change until 03-13c.
- **S6 before S5.** `prepareGeneration` itself refuses role log today. S6 lets the internal `prepareGeneration` accept log while the exported `PrepareGeneration`, which the command calls, still refuses it; S6's tests prepare real log generations that way; S5 opens the command.

## Slices and order

Merge order **S1, S2, S4, S3, S6, S5, S7, S8**. S1, S2 and S4 share no file. S3 precedes S6, so no signer writes a log audit cannot read; S5 and S7 follow S6, so no prepared log key or signed bundle exists that no signer can install.

| id | goal | risk class | depends on | est. lines |
|---|---|---|---|---|
| S1 | A successor changes the log or ops key only to a key the previous bundle never held; the builder can set a new log key | full | none | 400-600 |
| S2 | Every successor ceremony shows whether the log and ops keys change | light | none | 250-400 |
| S4 | The signer and doctor find the log and ops keys from the bundle in force; an unopenable one stops the start by name | full | none | 450-700 |
| S3 | audit verify follows a log-key change under the size rule | full | S1 | 500-800 |
| S6 | install-bundle and start accept a newer log key sealed by the old one | full | S1, S3, S4 | 800-1,300 |
| S5 | `ca-rotate prepare --role log` | full | S6 | 200-350 |
| S7 | `root sign --log-rotate FILE --log-rotate-fingerprint SHA256:...` | light | S1, S2, S6 | 250-400 |
| S8 | End to end in CI, `revoke recover` across a rotation, the runbook | light | S3, S5, S6, S7 | 600-900 |

<tasks>

<task type="tracer">
  <name>S1: The chain rule for the ops and log entries, and the builder's log field</name>
  <files>internal/trust/onlinekeys.go (new), internal/trust/onlinekeys_test.go (new), internal/trust/castate.go, internal/trust/verify.go, internal/trust/successor.go, internal/trust/successor_test.go, internal/trust/fuzz_test.go</files>
  <read_first>`checkSuccessorChain`; `checkCATransitions` (its previous-key set and `added` map); `Validate` (already refuses a log or ops key equal to another key of the same bundle, and a wrong origin); `BuildSuccessor`.</read_first>
  <behavior>
    - Each of the log and ops entries is byte-identical to prev's, or a new key equal to no key of prev (CA entries, ops, log, roots) and to no key the successor adds elsewhere; refusals go through `ErrVersionChain` naming the entry. No verifier checks this today: S1 closes a gap, and no honest bundle so far changes either key.
    - The same key with another custody, an ops/log swap, and a new key equal to a CA key added in the same successor are refused (the test asserts which error wins: the chain reason or `ErrDuplicateKey`).
    - A log change beside any CA change (next, abort, switch, emergency) is accepted; the CA rule is unchanged.
    - `SuccessorOptions` gains a new-log-key field (suggested `LogRotate`); the builder derives the origin with `LogOrigin`, sets the entry before `Validate` and `checkSuccessorChain`, and refuses prev's own key. The ops field is 03-13c's.
  </behavior>
  <action>
Implement the rule in the new file, called from the chain rule so it shares the CA rule's key sets; extend `FuzzCATransitions`' model to both entries (or add a target `scripts/fuzz.sh` runs), stating the rule independently of the code.

Required tests (red = fails before the change). TestOnlineKeyTransitions calls the rule on a next bundle that has not been through `Validate`, as TestCATransitions does, so each refusal is the rule's own: `log_unchanged_ok`, `ops_unchanged_ok`, `log_rotate_ok`, `ops_rotate_ok`, `log_rotate_beside_ca_emergency_ok`, `log_rotate_beside_ca_next_ok`; refused (red): `log_key_equals_prev_ca_key_refused`, `log_key_equals_prev_ops_key_refused`, `log_key_equals_prev_root_refused` (that root dropped from next), `ops_key_equals_prev_ca_key_refused`, `log_same_key_changed_custody_refused`, `ops_log_swap_refused`, `log_key_equals_ca_key_added_in_same_successor_refused`. (A same key with another alg is not a case: `checkOnlineKey`, run by `Validate` on every path that reaches the rule, requires the alg to equal the key's type.) TestBuildSuccessorLogRotate (red): `sets_entry_and_origin`, `same_as_prev_refused`, `key_of_prev_ca_refused`. TestCATransitions and the TestBuildSuccessor* functions unchanged; fuzz seeds for a log rotation, an ops rotation and a swap.

Out of scope: generations (S3, S6), the ceremony lines (S2), the flag (S7), the ops builder field (03-13c). Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/trust/ && test -z "$(gofmt -l internal/trust)" && go test -race -count=1 -timeout 15m -v -run "^(TestOnlineKeyTransitions|TestBuildSuccessorLogRotate|TestCATransitions)$" ./internal/trust/ && go test -run "^$" -fuzz "^FuzzCATransitions$" -fuzztime 60s ./internal/trust/ && test -z "$(git status --short -- internal/trust/testdata)" && go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a module test fails (the rule must refuse no bundle an existing fixture builds), or the fuzz run disagrees with the model or leaves a corpus file</fails_when>
  </verify>
  <done>Every verifier running the chain rule accepts only the unchanged-or-new shape for both entries; the builder can set a new log key.</done>
</task>

<task type="auto">
  <name>S2: The log and ops lines of the ceremony output</name>
  <files>internal/rootceremony/cachanges.go, internal/rootceremony/cachanges_test.go, internal/rootceremony/imports_test.go, cmd/keyroster/root.go, cmd/keyroster/trust.go, cmd/keyroster/ceremony_golden_test.go, the 18 successor goldens under cmd/keyroster/testdata/ceremony/</files>
  <read_first>`RootSetLine` (the model); `Summary` (already prints lines starting `Ops key (KRL authority): ` and `Log key: `); `checkInvariants` (knows no line after `Root set: `).</read_first>
  <behavior>
    - Root sign `--prev` and trust verify `--prev` print, right after the root-set line, one line for the log key and one for the ops key: unchanged, or `CHANGED` with old and new fingerprints (the log line also names the new origin).
    - Each line starts with a prefix no `Summary` line starts with (for example `Log key change: `, `Ops key change: `), so each grep finds one line.
    - The same key with another alg or custody shows as changed.
    - Genesis output is unchanged; the 18 successor goldens gain exactly two lines each; no golden is added.
    - `checkInvariants` requires one line of each prefix in a successor output, after `Root set: ` and before `Trust bundle version`, and none in genesis output.
  </behavior>
  <action>
Add two line functions beside `RootSetLine`, print them in both commands, regenerate with `-update-golden` (TestCeremonyGolden only) and read each diff. Required tests: TestLogKeyLine and TestOpsKeyLine: `unchanged`, `changed`, `same_key_other_custody`; TestCeremonyGolden green on all 20 cases; a leaf showing `checkInvariants` fails a successor output missing one line.

Out of scope: a `--log-rotate` golden (S7), runbook text (S8). Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/rootceremony/ ./cmd/keyroster/ && test -z "$(gofmt -l internal/rootceremony cmd/keyroster)" && go test -race -count=1 -timeout 15m ./internal/rootceremony/ ./cmd/keyroster/' && B=<the slice base SHA> && D=$(git diff -U0 "$B" -- cmd/keyroster/testdata/ceremony/) && test -n "$D" && test "$(git diff --name-only "$B" -- cmd/keyroster/testdata/ceremony/ | wc -l)" -eq 18 && git diff --quiet "$B" -- cmd/keyroster/testdata/ceremony/genesis_pop.root_sign.golden cmd/keyroster/testdata/ceremony/genesis_pop.trust_verify.golden && test "$(printf '%s\n' "$D" | grep -cE '^-[^-]')" -eq 0 && test "$(printf '%s\n' "$D" | grep -cE '^\+[^+]')" -eq 36</automated>
    <fails_when>non-zero exit: a test fails, or the golden diff is empty, touches other than 18 files, changes a genesis golden, removes a line, or adds other than two lines per golden</fails_when>
  </verify>
  <done>Every successor ceremony shows both key lines; the goldens prove additions only.</done>
</task>

<task type="auto" tdd="true">
  <name>S4: The signer finds its log and ops keys from the bundle in force</name>
  <files>internal/signer/trust.go, internal/signer/drain.go, internal/signer/rotate.go, internal/signer/logstate.go, internal/signer/logkey_test.go (new), cmd/keyroster-signer/doctor.go, cmd/keyroster-signer/doctor_test.go</files>
  <read_first>`loadTrust`, `checkBundleKeys`, `checkStoredTrust`, `checkCAKeysGeneration1`, `activeGeneration`, `openGenerationKey`, `openRoleKey`; `readDBFacts` (doctor: log key from the `ca_keys` row).</read_first>
  <behavior>
    - One resolver, the analogue of `activeGeneration`, returns for role log or ops the stored generation row whose key, alg and custody equal the bundle's entry. `loadTrust` (serve, recover-revocations), `checkBundleKeys`, `checkStoredTrust` (so `CheckTrust`), `InstallBundleWithPrevious`, `PrepareGeneration`, `RetireKeys` and `readDBFacts` use it; with generation 1 rows only, behaviour is today's.
    - The key rows the signer reports (`ts.caKeys`, and so the Status reply and `keyFingerprint`) carry the log and ops keys in force, as they already do for CA roles, not the `ca_keys` rows.
    - `checkCAKeysGeneration1` is unchanged, so an edited `ca_keys` row cannot steer the resolver.
    - Install still refuses any log or ops change with today's `ErrBundleKeys`: S4 accepts no new input.
    - A start (serve, recover-revocations) whose log or ops key of the bundle in force does not open is refused `bundle_key_unavailable` naming role, generation and fingerprint, trying no other generation; install-bundle, prepare and retire-key return the same name for an unopenable log key in force.
    - `bundle_key_unavailable` keeps the backend's error wrapped, so `errors.Is(err, keystore.ErrCredentialRefused)` still holds for a refused PIN or credential and the exit status that stops systemd restarts is kept.
    - `ops_key_unavailable` of the running signer is unchanged.
  </behavior>
  <action>
Add the resolver, route every listed path through it, keep `openRoleKey` only where a ca-init key is meant, drop the "still the ca-init keys" comments.

Required tests (red = fails before the change). TestOnlineKeyInForce: `resolves_generation_1_by_key`, `edited_ca_keys_row_refused`, `bundle_log_key_with_no_row_refused`, `alg_or_custody_differs_refused`. TestStartBundleKeyUnavailable (red): `log_key_unopenable_refused`, `ops_key_unopenable_refused`, `recovery_log_key_unopenable_refused`, each asserting nothing appended, and `credential_refused_stays_wrapped` (`errors.Is` with `keystore.ErrCredentialRefused`). TestInstallStillRefusesKeyChange: `log_key_change_refused`, `ops_key_change_refused`. `doctor_reads_log_key_in_force` in doctor_test.go. Every existing test of internal/signer and cmd/keyroster-signer passes unchanged, the swtpm and fake-card PIV tests included (they now open generation 1 of log and ops through `KeyFor`); recovery_test.go is not edited.

Out of scope: accepting a changed key and the size rule (S6), prepare `--role log` (S5). Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/signer/ ./cmd/keyroster-signer/ && test -z "$(gofmt -l internal/signer cmd/keyroster-signer)" && go test -race -count=1 -timeout 15m -v -run "^(TestOnlineKeyInForce|TestStartBundleKeyUnavailable|TestInstallStillRefusesKeyChange)$" ./internal/signer/ && go test -race -count=1 -timeout 15m ./...' && B=<the slice base SHA> && test -z "$(git diff --name-only "$B" -- internal/signer/recovery_test.go)"</automated>
    <fails_when>non-zero exit: a test fails, or recovery_test.go (which pins ops_key_unavailable) changed</fails_when>
  </verify>
  <done>No path reads the log or ops key from the ca-init rows; an unopenable key of the bundle in force stops the start by name; every existing test passes unchanged.</done>
</task>

<task type="auto" tdd="true">
  <name>S3: audit verify across log-key changes</name>
  <files>internal/audit/verify.go, internal/audit/logkey_test.go (new), internal/audit/verify_test.go (fixture helpers, and TestVerifyAnchoring's `log_key_change` case, which pins "log key change unsupported" today and changes with it)</files>
  <behavior>
    - An export whose bundles change the log key verifies; its final checkpoint and `Previous` are opened under the size rule; a change is accepted only to a logged ca_generation of role log (alg, custody equal) above the generation in force. This replaces `anchor.installAt`'s "log key change unsupported".
    - With the install leaf at index i, the checkpoint of size i+1 verifies under the old key; a larger size under the old key, or a size up to i+1 under the new key, is refused.
    - Every logged entry is checked across the change as today; `Report.LogKey` stays the end bundle's key; single-key logs verify as today; the doc comments of `Verify` and `install` are updated.
  </behavior>
  <action>
Required tests (red = fails before the change), TestVerifyLogKeyRotation. Accepted (red): `change_verifies_final_under_new_key`, `export_right_after_install_verifies_under_old_key`, `previous_before_change_verifies`, `previous_after_change_verifies`, `two_changes_three_segments_verify`, `change_without_ca_init_to_logged_generation_ok`. Refused: `final_under_old_key_after_seal_refused`, `final_under_new_key_before_change_refused`, `previous_under_wrong_key_refused`, `change_to_unlogged_key_refused`, `change_to_earlier_generation_refused`, `change_back_to_generation_1_refused`, `change_alg_or_custody_differs_refused`. Existing audit tests green; `FuzzVerifyExport` 60 s clean.

Out of scope: the signer (S6), new report fields, witnesses. Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/audit/ && test -z "$(gofmt -l internal/audit)" && go test -race -count=1 -timeout 15m -v -run "^TestVerifyLogKeyRotation$" ./internal/audit/ && go test -run "^$" -fuzz "^FuzzVerifyExport$" -fuzztime 60s ./internal/audit/ && test -z "$(git status --short -- internal/audit/testdata)" && go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a test fails, or the fuzz run fails or leaves a corpus file</fails_when>
  </verify>
  <done>Exports across any number of log-key changes verify, and every checkpoint or change breaking the size or generation rule is refused.</done>
</task>

<task type="auto" tdd="true">
  <name>S6: install-bundle and start across a log-key change</name>
  <files>internal/signer/drain.go, internal/signer/trust.go, internal/signer/logstate.go, internal/signer/rotate.go, internal/signer/logkey_test.go, cmd/keyroster-signer/install.go, cmd/keyroster-signer/doctor.go, cmd/keyroster-signer/doctor_test.go</files>
  <behavior>
    - A successor naming a newer prepared log generation installs; its install leaf is appended and sealed by the old key; the next start signs with the new key.
    - Before the transaction, each refusal writing nothing: the old key opens (`bundle_key_unavailable`); the new key is a stored log generation above the one in force, alg and custody equal (`log_key_not_newer`); it opens through `KeyFor` and a test signature verifies under the bundle's key (`rotated_key_unavailable`); `--previous` is given (`install_previous_required`, its text naming the log-key change), verifies under the key in force at its size (`install_previous_invalid`) and is extended by the log (`install_previous_not_extended`).
    - The install appends exactly one leaf under the old key; a changed ops key stays refused as in S4.
    - `rebuildLogFromWith` (start), `openPrevious`, `CheckLog` and `LogDrain` (doctor) apply the size rule; the start signs with the bundle's log key, never an older one. The signatures of `rebuildLogFrom`, `rebuildLogFromWith`, `CheckLog` and `LogDrain` stay as they are (extra inputs travel in `rebuildOptions`), so their existing test callers do not change.
    - Every checkpoint a signer walk accepts before it serves or appends (the start through `initLog` and `rebuildLogFromWith`, the install walk, the prepare walk) is verified under a key the backend opened in that run, never under a key known only from a logged bundle or a database row. While the latest checkpoint is the seal of a change, the start opens the old key through `KeyFor` and verifies the seal with it, else `bundle_key_unavailable`. Today's guarantee holds after the plan: a rewritten database does not start unless the rewriter can put keys in the backend (as `CheckTrust`'s comment states).
    - Only the internal `prepareGeneration`'s role gate opens to log; the exported `PrepareGeneration` and `RetireKeys` keep refusing it, and the existing refusal tests of rotate_test.go pass unchanged.
    - Doctor shows a log generation replaced by a rotation as no longer in force, never as "prepared".
    - install-bundle's `--previous` help names the log-key change; a log rotation beside a CA switch installs with the one `--previous`.
  </behavior>
  <action>
If the slice passes about 1,500 lines, split it: **S6a** "start, doctor and `--previous` read a log with segments" (the size rule in the readers, the opened-key property and the forged-predecessor refusals) merges first, then **S6b** "install writes the change" (the checks, the seal, the prepare split). Both carry the opened-key property. S6a changes what a start accepts only for a log whose latest checkpoint is a seal, which no honest signer writes before S6b; a database forged to hold one is refused by S6a's tests.

Required tests (red = fails before the change), TestLogKeyRotationInstall. Accepted (red): `install_and_restart_signs_with_new_key` (the kit's audit verify passes), `start_right_after_install_before_any_append`, `install_with_previous_before_change_ok`, `two_rotations_ok`, `log_rotation_beside_ca_switch_ok`, `install_appends_one_leaf_under_old_key`. Refused, each asserting nothing written and a start on the old bundle: `old_key_unavailable_refused`, `new_key_not_a_stored_generation_refused`, `new_key_earlier_generation_refused`, `new_key_unopenable_refused`, `new_key_test_signature_fails_refused`, `previous_missing_refused`, `previous_under_wrong_key_refused`. A forged predecessor bundle_install naming a key the backend lacks, with the latest checkpoint signed by that key, is refused `bundle_key_unavailable` with nothing written: `forged_seal_refused_at_start`, `forged_seal_refused_at_install`, `forged_seal_refused_at_prepare`. Also `doctor_replaced_log_generation_not_prepared`, `start_new_key_unopenable_refused` (nothing signed by the old key after the install), `doctor_after_rotation_reports_log_ok`, `status_reports_log_key_in_force`, `prepare_exported_still_refuses_log`.

Out of scope: the prepare command (S5), the flag (S7), an ops change (03-13c), a lost bundle after a restore (03-13d).
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/signer/ ./cmd/keyroster-signer/ && test -z "$(gofmt -l internal/signer cmd/keyroster-signer)" && go test -race -count=1 -timeout 15m -v -run "^(TestLogKeyRotationInstall|TestStartBundleKeyUnavailable)$" ./internal/signer/ && go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a module test fails</fails_when>
  </verify>
  <done>A signer installs a newer log key sealed by the old one, restarts on it, refuses every unusable key, older generation or missing export by name, and doctor agrees.</done>
</task>

<task type="auto" tdd="true">
  <name>S5: ca-rotate prepare --role log</name>
  <files>internal/signer/rotate.go, internal/signer/rotate_test.go, cmd/keyroster-signer/rotate.go, cmd/keyroster-signer/rotate_test.go, docs/runbooks/signer-install.md, cmd/keyroster/runbook_test.go</files>
  <behavior>
    - `keyroster-signer ca-rotate prepare --role log` records the next log generation (custody of generation 1, the next free PIV slot, `rotation_key_revoked` and the distinctness checks as for CA roles), its leaf signed by the log key in force, and prints the prepare file and fingerprint.
    - `--role ops` and retire-key of ops or log stay `rotation_role_not_supported` (ops text naming 03-13c); the help texts and signer-install.md's `rotation_role_not_supported` line, and its pin, change in one commit.
  </behavior>
  <action>
Required tests (red = fails before the change): `prepare_log_records_generation_2` (red), `prepare_log_after_rotation_records_generation_3` (red), `prepare_log_custody_mismatch_refused`, `prepare_log_revoked_key_refused`, `prepare_log_piv_takes_next_free_slot` (fake card), `prepare_ops_still_refused`, `retire_key_log_refused`, `retire_key_ops_refused`, and `ca_rotate_prepare_role_log` (red) in cmd/keyroster-signer/rotate_test.go.

Out of scope: retire-key for old log keys (03-13d), ops (03-13c). Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/signer/ ./cmd/keyroster-signer/ ./cmd/keyroster/ && test -z "$(gofmt -l internal/signer cmd/keyroster-signer cmd/keyroster)" && go test -race -count=1 -timeout 15m ./internal/signer/ ./cmd/keyroster-signer/ ./cmd/keyroster/'</automated>
    <fails_when>non-zero exit: a test or the runbook pin fails</fails_when>
  </verify>
  <done>An operator prepares the next log key from the command line; ops stays refused.</done>
</task>

<task type="auto">
  <name>S7: keyroster root sign --log-rotate</name>
  <files>cmd/keyroster/root.go, cmd/keyroster/canext.go, cmd/keyroster/canext_test.go, cmd/keyroster/root_test.go, cmd/keyroster/ceremony_golden_test.go, cmd/keyroster/testdata/ceremony/successor_log_rotate.root_sign.golden (new), cmd/keyroster/testdata/ceremony/successor_log_rotate.trust_verify.golden (new)</files>
  <behavior>
    - The root holders build the successor from the log prepare file and the fingerprint read from the signer console, through S1's builder field.
    - `--log-rotate FILE` needs `--log-rotate-fingerprint` and `--prev` (usage refusals, exit 2); a wrong fingerprint is `log_rotate_fingerprint_mismatch` (exit 1, nothing written or signed); a file of a CA role or ops is refused naming its role (ops: 03-13c); the CA parser's roles stay CA-only; the flag combines with CA flags.
  </behavior>
  <action>
Required tests: `log_rotate_fingerprint_mismatch` (out dir absent), `log_rotate_needs_fingerprint`, `log_rotate_fingerprint_without_file`, `log_rotate_needs_prev`, `log_rotate_file_of_ca_role_refused`, `log_rotate_file_of_ops_role_refused`, `log_rotate_with_ca_next_ok`, and TestCeremonyGolden's two `successor_log_rotate` cases (log line `CHANGED`, ops line unchanged).

Out of scope: `--ops-rotate` (03-13c). Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./cmd/keyroster/ && test -z "$(gofmt -l cmd/keyroster)" && go test -race -count=1 -timeout 15m ./cmd/keyroster/' && B=<the slice base SHA> && test "$(git diff --name-only --diff-filter=A "$B" -- cmd/keyroster/testdata/ceremony/ | wc -l)" -eq 2 && git diff --quiet "$B" -- $(MSYS_NO_PATHCONV=1 git ls-tree --name-only "$B" cmd/keyroster/testdata/ceremony/)</automated>
    <fails_when>non-zero exit: a test fails, the slice adds other than two goldens, or an existing golden changed</fails_when>
  </verify>
  <done>A root ceremony rotates the log key from a prepare file; a wrong fingerprint never reaches a signature.</done>
</task>

<task type="auto">
  <name>S8: End to end, revoke recover across a rotation, and the runbook</name>
  <files>test/e2e/key_rotation_test.go, .github/workflows/e2e.yml, cmd/keyroster/recover_test.go, docs/runbooks/ca-rotation.md, docs/runbooks/signer-install.md, docs/runbooks/ceremony-transcript-template.md, cmd/keyroster/runbook_test.go</files>
  <behavior>
    - TestLogKeyRotation: export E1, prepare log generation 2, root sign `--log-rotate`, stop, install with `--previous E1`, start, issue, export E2, `audit verify E2` with and without `--previous E1` pass, restart once more and issue. It reuses the `keyRot` helpers, `exportLog` and the `--previous` install call shape of ca_rotation_test.go's switch, which stays unedited.
    - The lane's `-run` list and PASS loop name `TestEmergencyCARotation|TestLogKeyRotation`; no job, matrix or check is added; the 900 s stop holds.
    - `keyroster revoke recover` with a restored export before the change and a saved one after it passes the prefix rule; a fork is still refused. The test stops where the request is prepared: applying it to a signer holding the pre-rotation bundle is 03-13d's lost-bundle case, and the runbook says stop.
    - ca-rotation.md gains "Rotating the log key" (export first, prepare, the ceremony reading both key lines, install with `--previous`, an export taken after the seal kept off the box as the next `--previous`, each refusal, the advice against combining with a CA change, the old key must open, no way back but a new prepare and ceremony, no way out of a lost log key in force). signer-install.md names `bundle_key_unavailable`, `rotated_key_unavailable` and `log_key_not_newer`; the transcript template gains the log-key line; each is pinned.
  </behavior>
  <action>
If the slice passes about 1,500 lines, cut it as S8a (e2e and lane) and S8b (recover test and runbook). Required tests: TestLogKeyRotation (local pre-check on 9.5p1 and 10.5p1, then both CI lanes with their PASS lines); `recover_across_log_rotation`, `recover_fork_across_rotation_refused`; one pin per new refusal name and runbook sentence.

Out of scope: an ops rotation end to end (03-13c), a drill on real hosts (03-16).
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; for v in 9.5p1 10.5p1; do KEYROSTER_OPENSSH_PREFIX="$HOME/.cache/keyroster/openssh-$v" go test -tags "e2e e2ekeyrotation" -run "^(TestEmergencyCARotation|TestLogKeyRotation)$" -count=1 -timeout 20m -v ./test/e2e/... || exit 1; done && go test -race -count=1 -timeout 15m ./cmd/keyroster/' && test "$(grep -cF 'TestEmergencyCARotation|TestLogKeyRotation' .github/workflows/e2e.yml)" -eq 1 && grep -qF 'for t in TestEmergencyCARotation TestLogKeyRotation;' .github/workflows/e2e.yml</automated>
    <fails_when>non-zero exit: the e2e test fails on either OpenSSH build, a cmd/keyroster test or pin fails, or the lane does not name both tests; in CI each lane's log holds one `--- PASS:` line per test and a go test time of at most 900 s</fails_when>
  </verify>
  <done>The rotation runs end to end against real sshd builds in CI, recover is shown across it, and an operator can follow the runbook.</done>
</task>

</tasks>

<threat_model>
## Trust Boundaries

| Boundary | Description |
|----------|-------------|
| root holders → every verifier | a log or ops change is trusted only through the root threshold; the two key lines are what each root holder checks |
| signer console → root sign | the fingerprint read from the console is the only link from the prepare file to the stored key |
| off-box export → install-bundle | `--previous` pins the history the old key signed |
| signer backend → signer | the install needs the old and the new log key to open; the start needs the keys of the bundle in force |

## STRIDE Threat Register

Threat IDs are unique within the phase. T-03-82 and T-03-86 are carried from the 2026-10-24 text of 03-13; T-03-491 to T-03-495 are new (T-03-490 is the highest row defined before this plan).

| Threat ID | Category | Component | Severity | Disposition | Mitigation Plan |
|-----------|----------|-----------|----------|-------------|-----------------|
| T-03-82 | Tampering | rewriting history by swapping the log key | high | mitigate | change only in a root-signed successor to a key prev never held (S1); the old key seals and audit applies the size rule (S3, S6); newer logged generation only (S3; `log_key_not_newer`, S6); `--previous` required (S6); e2e with `--previous E1` (S8). Residual: Phase 4 witnesses anchor externally |
| T-03-86 | Denial of service | a signer that cannot restart after a log-key change | medium | mitigate | the new key opens and test-signs before the transaction (`rotated_key_unavailable`, S6); no fallback at start (`bundle_key_unavailable`, S4); start-up check under the size rule (S6); e2e restarts twice (S8) |
| T-03-491 | Denial of service | the old log key does not open at install | medium | accept | a consequence of the decisions of 2026-12-10, told to the owner on 2026-12-10; `bundle_key_unavailable`, nothing written (S6). Residual: such a signer cannot serve today either; a way out of a lost log key in force is not in this plan and is noted for 03-13d (runbook, S8) |
| T-03-492 | Denial of service | a failed rotation cannot be undone; each attempt burns a generation (on PIV a slot); a new key lost after install also blocks prepare, which signs with the key in force | medium | accept | a consequence of the decisions of 2026-12-10, told to the owner on 2026-12-10; the install test signature (S6); prepare refuses by name (S4). Residual: as T-03-491, noted for 03-13d |
| T-03-493 | Spoofing | a holder of the retired log key signs a checkpoint for a size after the change | high | mitigate | the size rule accepts the old key only up to the seal (S3, S6 start check); one leaf under the old key at install (S6). Residual: a holder of the old key can present a fork that never installs the rotation, or that ends at a re-logged seal; it verifies against any export taken before the seal, so the runbook keeps an export taken after the seal, off the box, as the next `--previous` (S8) |
| T-03-495 | Tampering | a rewritten database whose latest checkpoint is a forged seal, signed by a key named only in a forged logged bundle, accepted by a signer that verifies it with that logged key | high | mitigate | every checkpoint a signer walk accepts before serving or appending is verified under a key the backend opened in that run; a seal needs the old key opened through `KeyFor`, else `bundle_key_unavailable` (S6: `forged_seal_refused_at_start`, `_at_install`, `_at_prepare`) |
| T-03-494 | Denial of service | the off-box export is missing, stale or of another log | low | mitigate | `install_previous_required`, `install_previous_invalid`, nothing written (S6); the runbook takes the export first (S8) |
| T-03-SC | Tampering | dependencies | low | mitigate | no module added; go.mod and go.sum unchanged in every slice |
</threat_model>

<verification>
Each slice's verify passes locally and its pull request's required checks are green; full-process slices record RED commits failing at the named leaves on assertions. After S8 every truth of `must_haves` holds on main, and both e2e-keyrotation lanes show `--- PASS: TestLogKeyRotation (` within 900 s.
</verification>

<success_criteria>
Every truth of `must_haves` holds on main after S8, and 03-13c finds the ops chain rule and the ops ceremony line in place.
</success_criteria>

<output>
One section per slice in `.planning/phases/03-linux-agent-and-revocation/03-13b-SUMMARY.md`. Leave `requirements-completed` empty: KEY-08 completes with 03-13c.
</output>

## What stays UNVERIFIED

- Log generations on TPM, PIV and agent backends: the provisioning code reads as role-agnostic (software and TPM accept role log, PIV has a log slot), but only the software backend, swtpm and the fake card run; no real card or HSM.
- Whether a test signature at install proves the key opens at the next start on every backend (PIN or touch policy, an agent that forgets keys).

## Cross-plan notes

- **03-13c (wave 43)** finds the ops chain rule (S1) and the ops line (S2) in place, adds `--ops-rotate`, `prepare --role ops`, the ops install and the server fix, and decides whether the generation rule applies to the ops key.
- **03-13d (wave 44)** keeps the removal of old log keys and the restore cases across a rotation. An old log key must not be removed while it signs the latest checkpoint (the seal), since the start opens it to verify the seal; a way out of a lost log key in force is noted there.
