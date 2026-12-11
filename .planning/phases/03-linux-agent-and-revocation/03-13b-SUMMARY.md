---
phase: 03-linux-agent-and-revocation
plan: 13b
subsystem: trust
tags: [log-key-rotation, chain-rule, key-rotation, signer, audit]
status: in-progress
requires: [03-13]
provides: [checkOnlineKeyTransitions in the chain rule for the ops and log entries, SuccessorOptions.LogRotate in BuildSuccessor, LogKeyLine and OpsKeyLine in the successor ceremony output, the signer's ops and log keys resolved from the stored generations of the bundle in force (keyInForce, openOnlineKey, LogKeyInForce), audit verify across log-key changes (logKeysBySize, the size rule; checkSeals, each change's seal on the checkpoint line; generationRegistry.logChange, the generation rule; Report.CheckpointKey and Report.EndsAtChange, and audit verify's checkpoint signed by line), the signer's log walks across log-key changes (logKeysBySize and verifierAt in the start, install, prepare and retire-key walks, openPrevious, CheckLog and LogDrain; an earlier key opened through the backend, else bundle_key_unavailable), export-log's seals (audit.SealSource, signerdb.DB.ReadLogWithCheckpoints), the --previous reader accepting seals]
affects: [03-13c, 03-13d]
requirements-completed: []
actuals:
  tasks: 5         # S1, S2, S4, S3 and S6a of 9
  commits: 9       # git rev-list --count 4baf21e..HEAD on the S6a branch with this record: S1, S2, S4 and S3 as merged, the toolchain pin (#138), S6a's three commits and this record
plan_head_before: 4baf21e5be6ec7d69afc6f46571ead6e6a5c0162
---

# Phase 03 Plan 13b: the log-key rotation Summary

The plan runs in nine slices, one pull request each, merged in the order S1, S2, S4, S3,
S6a, S6b, S5, S7, S8 (see the plan; S6 was cut in two on 2026-12-11). 03-13b stays open
until S8.

## S1: the chain rule for the ops and log entries, and the builder's log field

Base: `4baf21e5be6ec7d69afc6f46571ead6e6a5c0162` (origin/main, PR #134). Branch
`p03/13b-log-key-rotation`.

**What changed.** Until now no verifier checked a successor's ops or log entry against the
previous bundle. `checkOnlineKeyTransitions` (internal/trust/onlinekeys.go) closes that gap.
`checkCATransitions` runs it after the CA roles, on the same key sets. Each of the two
entries, ops first, must be byte-identical to the previous bundle's, or carry a key that
matches no key of the previous bundle (CA entries in any state, ops, log, roots) and no key
the successor adds for a CA or for the other entry. Any other entry is refused with
`ErrVersionChain`, naming the entry, one of three reasons, and the key's fingerprint.
Moving the same key into new custody is refused, so a new custody label cannot launder a
key. Every path that runs the chain rule gets the rule: the signer, every agent, audit,
`root sign --prev` and `trust verify --prev`. No honest bundle so far changes either key,
and the full suite passes unchanged.

`SuccessorOptions.LogRotate` (`*KeyEntry`) sets the new log entry in `BuildSuccessor`
before `Validate` and the chain rule, with the origin `LogOrigin` derives. The builder
refuses the log key in force: an identical entry is what the chain rule reads as
unchanged. The ops field belongs to 03-13c. Doc comments of `checkCATransitions`,
`checkSuccessorChain` and `BuildSuccessor` name the rule.

**Tests.**
- TestOnlineKeyTransitions calls `checkCATransitions` on a successor that has not been
  through `Validate`.
  - Accepted, 9 leaves: `log_unchanged_ok`, `ops_unchanged_ok`, `log_rotate_ok`,
    `ops_rotate_ok`, `ops_and_log_rotate_ok`, and a log rotation beside a CA emergency,
    next, abort and switch.
  - Refused, 12 leaves: the plan's seven and `log_key_equals_prev_retired_ca_key_refused`,
    `ops_key_equals_prev_log_key_refused`, `ops_same_key_changed_custody_refused`,
    `ops_and_log_rotate_to_one_new_key_refused` and
    `ops_key_equals_ca_key_added_in_emergency_refused`. Each asserts the entry and reason.
  - `validate_wins_over_the_rule` pins that `Validate` refuses a log key equal to a CA key
    the same successor adds with `ErrDuplicateKey`, before the rule's own reason.
- TestBuildSuccessorLogRotate:
  - `sets_entry_and_origin`: the output also verifies through `VerifySuccessor`.
  - `same_as_prev_refused`: the exact entry in force.
  - `key_of_prev_ca_refused`: `ErrDuplicateKey` from `Validate`.
  - `key_not_parsed_refused`: `ErrInvalid`.
- FuzzCATransitions reads two more bytes, ops then log. A 0 byte keeps the previous entry,
  so every earlier input keeps its meaning. `onlineFuzzModel` states the rule on its own,
  and the CA-added keys are taken as the successor's CA keys the previous bundle does not
  hold. There are six new seeds: a log rotation, an ops rotation, the swap, the log key in
  new custody, a log key added as a CA key too, and both keys rotated beside an emergency.
- TestCATransitions and the TestBuildSuccessor* functions are unedited.

**RED** (36cbb35; `SuccessorOptions.LogRotate` declared and unused so the tests compile):
`go test -race -v -run '^(TestOnlineKeyTransitions|TestBuildSuccessorLogRotate|TestCATransitions|FuzzCATransitions)$'`
exited 1, every failure an assertion, no panic.
- Failing leaves:
  - the 12 refusal leaves of TestOnlineKeyTransitions (`err = <nil>, want ErrVersionChain`);
  - all four TestBuildSuccessorLogRotate leaves;
  - FuzzCATransitions seeds #12, #13 and #14 (the swap, the new custody, the key also
    added as a CA key; `the model accepts false`).
- Passing: TestCATransitions, the nine accepted leaves and `validate_wins_over_the_rule`
  (no rule needed). The log-rotation, ops-rotation and emergency seeds (#10, #11, #15) were
  accepted by both the code and the model.

**GREEN** (2820eb2, no test changed): the same run exited 0.

**Verify** (the plan's command, 60 s fuzz included):
- First run, on the uncommitted GREEN tree: exit 1.
  - The fuzz ran 829,629 execs in 60 s with no failure and left no corpus file.
  - Two tests outside internal/trust failed under the full parallel race load:
    `TestDirectoryInstallPending/cleanup_failure_still_reports_install` (internal/server,
    503 after its 10 s wait) and `TestIssueResponseCarriesCommittedLeaf` (internal/signer,
    `clock_regression`). Neither builds a bundle whose ops or log key changes.
  - Each passed when run alone with `-race` (0.72 s and 0.17 s).
- Second run, on the committed tree at 2820eb2: exit 0.
  - The fuzz ran 861,796 execs in 60 s, again leaving no corpus file.
  - All 36 packages with tests passed.

**Mutants** (single lines, after GREEN, never committed; each file's sha256 equal before
and after):
1. root keys of prev skipped (castate.go): `log_key_equals_prev_root_refused`.
2. CA keys of prev skipped (castate.go): `log_key_equals_prev_ca_key_refused`.
3. keys added elsewhere skipped: `log_key_equals_ca_key_added_in_same_successor_refused`.
4. changed custody treated as unchanged: `log_same_key_changed_custody_refused`.
5. rule applied to log only: `ops_key_equals_prev_ca_key_refused`.
6. builder accepts prev's own key: `same_as_prev_refused`.
7. rule not called: every refusal leaf.
8. a new key not recorded as added: `ops_and_log_rotate_to_one_new_key_refused`.
9. builder does not set the entry: `sets_entry_and_origin`.
10. same-key reason dropped: `log_same_key_changed_custody_refused`.

None survived, so no test was added after GREEN.

**Deviations.**
1. The RED commit adds the `LogRotate` field declaration to successor.go (no behaviour),
   because TestBuildSuccessorLogRotate does not compile without it.
2. The tests beyond the plan's list (the five extra refusal leaves, the abort and switch
   leaves, `ops_and_log_rotate_ok`, `validate_wins_over_the_rule`, `key_not_parsed_refused`)
   pin cases the rule's text covers.

Changed lines (committed, against the base, before this record): 8 files, 833 insertions,
22 deletions; without the plan file 7 files, 465 insertions, 9 deletions. go.mod and go.sum
are unchanged.

## S2: the log and ops lines of the ceremony output

Base: `1377a64f6e74eeb553be0c0ad155459d8d61047c` (origin/main, PR #135, which holds S1).
Branch `p03/13b-s2-ceremony-lines`. One code commit (3477da8), then this record.

**What changed.** `rootceremony.LogKeyLine` and `rootceremony.OpsKeyLine` sit beside
`RootSetLine`. `root sign --prev` and `trust verify --prev` print them right after the
root-set line.
- `Log key change: unchanged` or `Log key change: CHANGED <old fp> -> <new fp>, new origin
  <origin>`; `Ops key change: ` likewise, without the origin.
- A key that stays under another alg or custody counts as changed, and the line adds
  `, alg A -> B` or `, custody A -> B` after the two (equal) fingerprints.
- Both prefixes are ones no `Summary` line starts with, so one grep finds each line.
  Genesis output is unchanged.
- Today no honest successor changes either key, so every successor ceremony reads
  `unchanged` on both lines. 03-13b S7 and 03-13c add the flags that change a key.

`checkInvariants` (ceremony_golden_test.go) requires one line of each prefix in a
successor output, after `Root set: ` and before `Trust bundle version`, and none in genesis
output.

**Tests.**
- TestLogKeyLine and TestOpsKeyLine: `unchanged`, `changed`, `same_key_other_custody`.
- TestCeremonyGolden green on all 20 cases (no golden added).
- TestCeremonyKeyLineInvariants: the committed `successor_unchanged` goldens, root sign and
  trust verify, pass `checkInvariants`; each fails it with one error naming the line when
  the log line or the ops line is missing, when the ops line is doubled and when the log
  line stands before the root-set line; a genesis output holding a line fails.
- TestExportedAPI lists the two new exported names.

**Goldens.** Regenerated with `-update-golden` on TestCeremonyGolden only, and each diff
read: 18 files, 36 added lines, none removed; every hunk is the two lines between the
root-set line and the `Trust bundle version` line; both genesis goldens are untouched.

**Verify** (the plan's command with B = `1377a64`): exit 0. internal/rootceremony passed in
26 s and cmd/keyroster in 290 s, both with `-race`; the golden checks of the command
counted 18 files, 0 removed and 36 added lines.

**Deviations.**
1. `internal/rootceremony/imports_test.go` is outside S2's file list. TestExportedAPI pins
   the package's exported names exactly, so the two new exported line functions needed the
   file. The orchestrator approved the addition; the plan's `files_modified` and task S2's
   `<files>` line name it now.
2. `checkInvariants` takes a small interface (`invariantT`) instead of `*testing.T`, so
   TestCeremonyKeyLineInvariants can record what it reports. `*testing.T` still satisfies
   it, and no existing assertion changed.
3. Tests beyond the plan: `same_key_other_alg` in both line tests, and the doubled,
   misplaced and genesis leaves of TestCeremonyKeyLineInvariants.
4. Some repo-bound Go test code and edits were appended with shell heredocs or small
   scripts instead of the Write and Edit tools. The files hold no carriage return.

Changed lines (committed, against the base, before this record): 24 files, 292 insertions,
10 deletions; the 18 goldens account for 36 of the insertions. go.mod and go.sum are
unchanged.

## S4: the signer finds its log and ops keys from the bundle in force

Base: `1377a64f6e74eeb553be0c0ad155459d8d61047c` (PR #135), rebased without conflict onto
`1d0294dfc029067ffcd49842c7d8cd8008c78a89` (origin/main, PR #136, which holds S2; S2 and S4
share no file). Branch `p03/13b-s4-keys-in-force`. Commits after the rebase: RED 270e4ca,
GREEN d1fdc66, a lint fix 359d5c2, a second RED 571f120 and its fix fb04597, then this
record.

**What changed.** Until now the signer took its log key and ops key from the `ca_keys` rows,
the ca-init record. Now every path takes them from the bundle in force.
- `keyInForce` (internal/signer/trust.go) is the analogue of `activeGeneration` for the two
  keys a bundle names without a generation number. It returns the stored generation row
  whose key equals the bundle's ops or log key, and requires its algorithm and custody to be
  the bundle's. It never reads `ca_keys`. A bundle key that no row records is refused
  `ErrBundleKeys` ("no stored generation"), and so is a row that differs in alg or custody.
- `openOnlineKey` opens that row by generation through `keystore.KeyFor`, with the row's
  location. A key that does not open is `bundle_key_unavailable`, naming the role, the
  generation and the fingerprint. The backend's error stays wrapped, so a refused PIN or
  credential still ends the service with the exit status that stops systemd restarts
  (`errors.Is(err, keystore.ErrCredentialRefused)`, commands.go). No other generation is
  tried. A row that does not parse, or a key that opens under another custody, stays
  `ErrBundleKeys`.
- The paths that use it:
  - `loadTrust`: serve, and the recovery configuration, which opens only ops and log;
  - `checkBundleKeys` and `checkStoredTrust`, and so `CheckTrust`;
  - `InstallBundleWithPrevious`: before the genesis install it opens generation 1 of the
    log key (`generationOne`); afterwards, the installed bundle's log generation;
  - `PrepareGeneration` and `RetireKeys`;
  - doctor: `readDBFacts` checks the log under `LogKeyInForce`, which reads only the
    database.
- The key rows the signer reports (`ts.caKeys`, so the Status reply) are the generations in
  force, as they already were for the CA roles.
- `checkCAKeysGeneration1` is unchanged. It now also runs in install, prepare and, before
  the genesis install, in `CheckTrust`, so an edited `ca_keys` row is still refused
  everywhere it was before and cannot steer the resolver.
- Install refuses any ops or log key change itself (`checkOnlineKeysUnchanged`,
  `ErrBundleKeys`, naming the role and both generations). S1's chain rule now accepts a
  change to a fresh key, and this signer installs no such change until S6.
- `openRoleKey` is no longer called by any signer path. It stays because an existing test
  helper uses it. Comments that called the reported keys the ca-init keys now describe the
  keys in force (signer.go, status.go, trust.go, drain.go).

**Tests** (internal/signer/logkey_test.go, new; one subtest in cmd/keyroster-signer/doctor_test.go).
A test backend (`routeBackend`) records how each key is opened (by role, or by generation
and location) and can refuse a fingerprint or report another custody for it.
- TestOnlineKeyInForce:
  - `resolves_generation_1_by_key`, `resolves_later_ops_generation_by_key`,
    `resolves_later_log_generation_by_key`, `log_key_in_force_reads_later_generation`;
  - `krl_signed_by_later_ops_generation`: a KRL the signer publishes verifies under ops
    generation 2 and not under generation 1;
  - `edited_ca_keys_row_refused` (start, CheckTrust, install, prepare);
  - `bundle_log_key_with_no_row_refused`;
  - `alg_or_custody_differs_refused` (four sub-leaves);
  - `opens_by_generation_on_every_path`: start, recovery start, install, prepare and
    retire-key each open by generation with the row's location.
- TestStartBundleKeyUnavailable:
  - `log_key_unopenable_refused`, `ops_key_unopenable_refused`,
    `recovery_log_key_unopenable_refused`, `later_generation_unopenable_no_fallback`. Each
    names role, generation and fingerprint, appends no leaf, and tries no other generation.
  - `credential_refused_stays_wrapped` (log and ops, at a normal start and in recovery).
  - `custody_mismatch_is_bundle_keys`.
  - `genesis_install_log_key_unopenable_refused`, `install_log_key_unopenable_refused`,
    `prepare_log_key_unopenable_refused`, `retire_log_key_unopenable_refused`.
  - `retire_log_key_unopenable_keeps_draining_key`: after a user CA switch, the backend
    still holds the draining key.
- TestInstallStillRefusesKeyChange: `log_key_change_refused`, `ops_key_change_refused`,
  each also with a valid `--previous`. Each checks the error is not `ErrVersionChain`, that
  nothing is written, and that the signer still starts.
- TestDoctorLogKeyInForce:
  - `doctor_reads_log_key_in_force`: a swapped `ca_keys` log row with a checkpoint
    re-signed by it fails `log_mismatch`;
  - `doctor_no_bundle_ca_keys_log_row_edited`: before the genesis install, the edited row
    fails `trust_mismatch`.
- Every existing test of internal/signer and cmd/keyroster-signer is unedited;
  recovery_test.go is unchanged.

**RED** (270e4ca; the `ErrBundleKeyUnavailable` sentinel declared so the tests compile):
the three test functions and the doctor subtest exited 1, every failure an assertion.
Only `resolves_generation_1_by_key` passed: with generation 1 only, the rows agree.

**GREEN** (d1fdc66, no test changed):
- the same run exited 0;
- the full `go test -race ./...` exited 0;
- the cmd package exited 0 with `KEYROSTER_TPM_REQUIRE=1` and again with
  `-tags piv,pivfake`; the swtpm and fake-card PIV tests open generation 1 of log and ops
  through `KeyFor`;
- the plan's verify command exited 0.

**Mutants** (single lines on the GREEN code, never committed; each file's sha256 equal
before and after; none survived):
1. match by key only, ignoring alg: `alg_or_custody_differs_refused/ops_alg`, `/log_alg`.
2. ignoring custody: `/ops_custody`, `/log_custody`.
3. fall back to the generation-1 row when no row matches: `bundle_log_key_with_no_row_refused`.
4. open another generation when the key does not open: `later_generation_unopenable_no_fallback`.
5. wrap the backend error with `%v`: `credential_refused_stays_wrapped`.
6. `loadTrust` reads the `ca_keys` row: `opens_by_generation_on_every_path`.
7. install reads the `ca_keys` row: `install_log_key_unopenable_refused`.
8. prepare reads the `ca_keys` row: `prepare_log_key_unopenable_refused`.
9. retire-key reads the `ca_keys` row: `retire_log_key_unopenable_refused`.
10. doctor reads the `ca_keys` log row: `doctor_reads_log_key_in_force`.
11. to 13. `checkCAKeysGeneration1` skipped in `loadTrust`, install and prepare: each
    `edited_ca_keys_row_refused`.
14. the key-change refusal skipped: both TestInstallStillRefusesKeyChange leaves.
15. `checkStoredTrust` takes the origin from the `ca_keys` row: `resolves_later_log_generation_by_key`.
16. `checkBundleKeys` checks no role: `bundle_log_key_with_no_row_refused`.

**Second round** (571f120 tests, fb04597 code). Three tests failed before the code change,
each on an assertion:
- `doctor_no_bundle_ca_keys_log_row_edited` (doctor reported the log OK);
- `custody_mismatch_is_bundle_keys` (the mismatch was wrapped as `bundle_key_unavailable`);
- `genesis_install_log_key_unopenable_refused` (the genesis install opened the ca-init key
  by role).

The other new leaves pinned behaviour that already held and passed before the change:
- `log_key_in_force_reads_later_generation`, `krl_signed_by_later_ops_generation`;
- the `--previous` and credential leaves;
- `retire_log_key_unopenable_keeps_draining_key`.

After the change all passed.

**Lint.** golangci-lint v2.14.0 with the repository's configuration, run the four ways CI
runs it (default, GOOS=windows, GOOS=darwin, and the PIV lane's tags and paths), reports 0
issues. Its first run flagged two unchecked results in the new test file, fixed in 359d5c2.

**Verify** on the rebased tree (the plan's command with B = `1d0294d`): exit 0; the three
named functions passed, then every package with tests (36) under `-race`.
`go build ./...`, `go vet ./...` and `gofmt -l .` are clean.

**UNVERIFIED.** A later generation of the log or ops key has been opened only by in-process
test backends: the generation-aware double, and the recording backend that wraps it. The
swtpm and fake-card PIV tests and the agent backend open generation 1 only. A later log
or ops generation on a real TPM, PIV card or ssh-agent backend has not been exercised; S5
creates such keys, and S8's end-to-end lane runs them. A start with log generation 2 in force
is checked only up to the key choice (`loadTrust`): the start's log walk still verifies
every checkpoint under the key in force, and S6's size rule is what lets it cross a log-key
change.

**Deviations.**
1. The plan says install keeps refusing a log or ops change "with today's
   `ErrBundleKeys`". After S1 the chain rule no longer refuses it, so S4 adds the refusal
   (`checkOnlineKeysUnchanged`) with a new message.
2. `checkCAKeysGeneration1` is also called in install, prepare and (with no bundle)
   `CheckTrust`, to keep today's refusal of an edited `ca_keys` row on paths that no longer
   read the row otherwise.
3. Doctor reports a log key it cannot resolve as `log_mismatch`, instead of failing outright
   with "no log key recorded".
4. Tests beyond the plan's list, as above. The second round, the `signer.go` and
   `status.go` comments, and the genesis install's open by generation were requested during
   the slice. `signer.go` and `status.go` joined S4's files for comments only.
5. The branch was rebased onto PR #136 by replaying its commits; it shares no file with S2.

Changed lines (committed, against `1d0294d`, before this record): 9 files, 1,102
insertions, 130 deletions; the new test file accounts for 721 insertions. go.mod and go.sum
are unchanged.

## S3: audit verify across log-key changes, with the seals and the checkpoint's signer

Base: `0fb4145050131f7165b3367cc61e86d8c72610e4` (origin/main, PR #137, which holds S1, S2
and S4, and the go1.27.5 toolchain pin of PR #138). Branch `p03/13b-s3-audit-verify`.
Commits: RED 68c6110 and GREEN f31f715 under the first text of task S3; the amendment of
the plan after the owner decisions of 2026-12-11 (617891b); RED a91b1cf and GREEN f6a5976
for the amended task; this record. The two earlier commits of this record (dff6a3a,
bb26e3e) are superseded by this section.

**What changed** (internal/audit/verify.go, the `ExportLine` type in export.go,
cmd/keyroster/audit.go). Until now audit verify refused any bundle that named another log
key ("log key change unsupported") and opened every checkpoint with one key. It now follows
a change made through a root-signed successor and demands each change's seal.
- **The size rule** (`logKeysBySize`). Verify records, at each bundle_install entry, the log
  key in force after it and the bundle's version. A change whose install entry is at index
  i signs from size i+2. A checkpoint of size N is opened under the key of the bundle in
  force after its first N-1 entries, and under the first bundle's key before any change. So
  the checkpoint of size i+1, the first to cover the change, is the old key's (the seal),
  and every later one is the new key's.
  - The size is read from the checkpoint's own text before any signature is checked
    (`claimed`): `note.Open` with no verifier hands back the unverified note, and its text
    is parsed as `OpenCheckpoint` parses it.
  - The final checkpoint and `Previous` follow the same rule. A refusal names the size and
    the key the rule picked.
- **The seals** (`checkSeals`, owner decisions of 2026-12-11). The checkpoint line may carry
  `seals`, a non-empty list of signed notes. Every change below the final size needs its
  seal there: opened under the old key and the old key's origin, of exactly size i+1, with
  the root Verify recomputes from the first i+1 leaves. A change at the last leaf needs
  none, since the final checkpoint is its seal. The seals are checked after the final
  checkpoint's root and before `Previous`. Each refusal is `log_key_change_unsealed`:
  - naming the change's bundle version, install entry and old key for a missing seal, one
    not signed by the old key under its origin, or one whose root differs;
  - naming the seal's size for one that repeats or follows a larger one, is not below the
    final size, or seals no change.
  - An empty or null `seals`, or `seals` on a leaf line (even null), is refused by
    `parseLine` as "neither a leaf line nor a checkpoint line". `checkLineKeys` accepts the
    key written exactly so.
  - `Export` writes no seals before S6a; every export across a change here is assembled by
    the tests.
- **The generation rule** (`generationRegistry.logChange`, called from `installAt`). The
  anchor tracks `logGen`, the generation of the log key in force: 1 for the first bundle's
  key. A bundle that names another log key must name a generation of role log that a
  ca_generation entry recorded, with the bundle's algorithm and custody, above `logGen`,
  which then becomes that generation. Each refusal is `log_key_not_newer` and names the
  bundle version, both keys and the generations. This replaces "log key change
  unsupported". `addInit` records a ca_init entry's keys as they are, so a ca_init entry
  that names the log key under another algorithm reaches the algorithm refusal through
  Verify; the `logChange` comment says so.
- **No way back without ca_init** (`addFirstLogKey`). The first bundle's log key counts as
  generation 1 of log among the logged keys, unless the log already records it, as a
  ca_init entry does. Without this, a log with no ca_init entry could change K1 to K2, log
  K1 again as generation 3 of log, and change back to it. The key is not added to `byRole`,
  so ca_init handling is unchanged.
- **The checkpoint's signer.** `Report.CheckpointKey` is the key the size rule picks for
  the final checkpoint, and `Report.EndsAtChange` is set when the last entry installs a
  change. `Report.LogKey` stays the end bundle's key. `keyroster audit verify` prints, right
  after the `last entry time:` line, `checkpoint signed by: <fingerprint> (the log key of
  the trust bundle in force)`. For an export that ends at a change it prints instead that
  this is the previous log key, that the export ends at that bundle version, which changes
  the log key to the new key, and that the new key has signed nothing in it. `--json` gains
  `checkpoint_key` and `ends_at_change`. The OK line, `log_key` and every other line keep
  their text and order.
- Every logged entry is checked across the change as before. Single-key logs carry no
  `seals` and verify as before. The doc comments of `Verify` and `install` describe both
  rules and the seals.

**Tests.** internal/audit/logkey_test.go (new). The fixture `rotationLog` builds a log with
a ca_init entry or without, an issuance, then per change a ca_generation entry of the next
log generation, the successor naming it, and another issuance. Its export helper writes the
seals the rule requires, and a lower-level helper writes any final checkpoint and seals.
`keyForSize` states the size rule independently of the code. Every accepted export also
asserts `CheckpointKey` and `EndsAtChange` against that statement. TestVerifyLogKeyRotation:
- accepted:
  - `change_verifies_final_under_new_key`;
  - `export_right_after_install_verifies_under_old_key` (the old key signed it,
    `EndsAtChange`, and `LogKey` is the new key);
  - `previous_before_change_verifies` and `previous_after_change_verifies`;
  - `two_changes_three_segments_verify` and `changes_in_adjacent_leaves_verify` (three
    changes in leaves i, i+1 and i+2): every prefix and every `Previous` size;
  - `change_without_ca_init_to_logged_generation_ok`;
  - `old_key_fork_ending_at_change_reported`: a holder of only the old key keeps the leaves
    before the change, appends two refusals and installs the same successor, or never
    installs it. Both forks verify; the one that installs it is reported as ending at the
    change, signed by the old key. Both are refused against the honest seal and every later
    honest checkpoint.
- refused. Most leaves sit beside a twin that verifies: the same log under the right key,
  with the right seal, or before the refused change. The exceptions are the fresh key of
  `change_to_unlogged_key_refused`, the re-logged first key of
  `change_back_to_generation_1_refused`, and the custody case. The leaves:
  - `final_under_old_key_after_seal_refused`, `final_under_new_key_before_change_refused`
    and `previous_under_wrong_key_refused` (every size under every wrong key, across two
    changes);
  - `change_to_unlogged_key_refused`, `change_to_earlier_generation_refused` (an equal
    generation too, through a ca_init entry naming another log key) and
    `change_back_to_generation_1_refused`;
  - `change_alg_or_custody_differs_refused`: custody tpm against custody agent; the
    algorithm through Verify, by a ca_init entry naming the log key under ECDSA; and the
    rule called directly, which accepts the key's own algorithm;
  - `log_generation_logged_after_its_bundle_refused`;
  - `seal_missing_refused` (also the second of two changes), `seal_wrong_root_refused`,
    `seal_wrong_size_refused`, `seal_replayed_old_checkpoint_refused` (sizes i and 1),
    `seal_under_wrong_key_refused` (the new key and a third key),
    `seal_old_key_with_new_origin_refused`;
  - `seal_entry_for_no_change_refused`: a size that is no change, the final size, the size
    of a change at the last leaf, beyond the log, a duplicate, out of order, and the
    malformed lines;
  - `later_key_forgery_refused`: a later key logged as the next generation and its
    successor appended after the honest log, with no seal and with a seal by that key,
    with and without `Previous`;
  - `wrong_key_with_right_origin_refused` (final and `Previous`),
    `previous_size_0_under_later_key_refused` and
    `previous_larger_than_final_after_change_refused`.
- TestAuditVerifyCheckpointSigner (cmd/keyroster): `single_key_names_log_key` runs the
  command over a single-key export; `ends_at_change_names_old_key` prints a report that ends
  at a change. `FuzzVerifyExport` gains a seed across a change, with its seal.
- TestVerifyAnchoring's `log_key_change` case expects the generation refusal. No other
  existing test is edited.

**RED.** 68c6110: all 13 leaves of the first text and `TestVerifyAnchoring/log_key_change`
failed on assertions. a91b1cf: `go vet` was clean; all 27 leaves of
TestVerifyLogKeyRotation and both of TestAuditVerifyCheckpointSigner failed, every failure
an assertion. Accepted leaves failed because the old line-key check refuses `seals` or
because `CheckpointKey` was nil. Each refused leaf failed through its twin, or because its
refusal did not name what the test wants. `Report.CheckpointKey`, `Report.EndsAtChange`,
`ExportLine.Seals` and an empty `printCheckpointSigner` were stubs, so the tests built. The
fuzz seed's setup also fails at a91b1cf, since the old line-key check refuses its export.

**GREEN.** f6a5976 changes no test. On that tree, each command run alone and in sequence,
every one exited 0:
- the amended plan's verify command: vet, gofmt, both named tests, `FuzzVerifyExport` for
  60 s with no corpus file left in testdata, and `go test -race ./...`;
- `go build ./...`, `go vet ./...` and gofmt;
- `go test -race -count=1 -timeout 15m ./...` once more on its own, with 36 packages ok;
- golangci-lint v2.14.0 with the repository's configuration for GOOS linux, windows and
  darwin, with 0 issues.

**Mutants** of the rework: single lines on f6a5976, never committed. The sha256 of verify.go
was equal before and after each, and none survived. Each entry names the leaf that killed
it:
1. the seal's root not compared: `seal_wrong_root_refused`.
2. the seal's size not exactly i+1 (`<=` in `sealedBy`): `seal_wrong_size_refused`.
3. the seal opened under the new key: `change_verifies_final_under_new_key` and every leaf
   whose export carries a seal.
4. the seal's origin not checked (the verifier named by the seal's own origin):
   `seal_old_key_with_new_origin_refused`.
5. a missing seal accepted: `seal_missing_refused`, `later_key_forgery_refused`.
6. a duplicate or out-of-order seal accepted: `seal_entry_for_no_change_refused/duplicate`.
7. a seal for a size that is no change accepted: `seal_entry_for_no_change_refused/no_change_size`,
   `seal_wrong_size_refused`.
8. the end bundle's key reported as the checkpoint's signer:
   `export_right_after_install_verifies_under_old_key`.
9. `EndsAtChange` never set: `export_right_after_install_verifies_under_old_key`.
10. the last-leaf change demands a seal: `export_right_after_install_verifies_under_old_key`.
11. a seal of the final size accepted: `seal_entry_for_no_change_refused`.
12. `seals` on a leaf line accepted: `seal_entry_for_no_change_refused`.
13. an empty `seals` accepted: `seal_entry_for_no_change_refused`.

The thirteen mutants of the first GREEN (f31f715) each changed one line of the size rule or
the generation rule: the size a change signs from, the keys `at` considers, the claimed
size, `Previous`'s key, the generation comparisons, the algorithm and custody, and
`addFirstLogKey`. None survived.

**UNVERIFIED.**
- No signer writes a log-key change or its seals yet (S6a, S6b), so every log with a change
  here is built by the tests. An export from a real signer across a change is first
  verified in S8's end-to-end lane.
- When a checkpoint's text cannot be read, it is opened under the end bundle's key, only so
  `OpenCheckpoint` gives its refusal. No test tells which key it used, since every key
  refuses such a note.

**Deviations.**
1. `addFirstLogKey` is beyond the plan's text. It is how "a return to the first key is
   refused either way" holds against a re-logged key.
2. `"seals":null` is refused like an empty list: neither the plan nor the export writes it,
   and accepting it would read as no seals.
3. The ends-at-change line's wording and the single-key line's suffix are this slice's
   choice; the plan fixes only the prefix `checkpoint signed by: `.

go.mod and go.sum are unchanged; `golang.org/x/mod` was already required.

## S6a: the signer reads a log across a log-key change, and export-log writes the seals

Base: `afcb3b453ec00163ec1e2e7da33c3da90ff856ff` (origin/main, PR #139, which holds S1, S2,
S4 and S3). Branch `p03/13b-s6a-read-rotated-log`. Commits: RED 2d099d3, GREEN b7ad34d, a
lint fix 4413359, then this record.

**What changed.** Until now every signer walk verified the log's checkpoints under one key,
the log key in force, and export-log wrote no seals. Each of them now reads a log across a
log-key change by S3's size rule. No signer installs such a change yet (S6b), so every log
with a change here is built by the tests.
- **The size rule in the walk** (`logKeysBySize`, internal/signer/logstate.go). The walk
  records, at each bundle_install entry, the log key it installs. The first bundle's key
  applies from size 0, and a change installed at entry i from size i+2. `verifierAt` picks
  the verifier of a checkpoint of size N by that rule. The last segment's key is the walk's
  own verifier, the key the caller opened, so a stored checkpoint under any other key is
  refused as before.
- **The paths that use it.** The start (`rebuildLogFromWith`, through `rebuildLog`),
  install's walk (`InstallBundleWithPrevious`), prepare's and retire-key's walks, `CheckLog`
  and `LogDrain`. A started signer signs its next checkpoint with the bundle's log key (S4's
  `loadTrust`), also when its last stored checkpoint is the old key's seal.
- **Only opened keys vouch for an earlier segment** (`rebuildOptions.keys`). On the start,
  install, prepare and retire-key walks, a checkpoint the rule gives to an earlier key (the
  seal, or a `--previous` of that size) is verified under that key opened through the
  backend in that run: the generation `keyInForce` finds for the bundle that installed it,
  opened by `openGenerationKey`. A key that does not open is `bundle_key_unavailable`, naming
  the key, the size and the install entry. A key known only from the logged bundle or a
  database row is never used there. Doctor (`CheckLog`, `LogDrain`) holds no backend: with
  `loggedKeys` it verifies an earlier segment under the logged bundle's key. `CheckLog` still
  calls `rebuildLogFrom`, which is now that backend-less walk. The signatures
  of `rebuildLogFrom`, `rebuildLogFromWith`, `CheckLog` and `LogDrain` are unchanged.
- **`openPrevious`** (drain.go) reads the size the `--previous` checkpoint claims
  (`claimedCheckpoint`, no signature checked), then verifies it under the key the rule picks
  for that size. It now runs inside install's walk, once the logged bundles are known. Size 0
  stays refused.
- **export-log writes the seals** (internal/audit/export.go). The checkpoint line carries
  `seals`, one per log-key change below the final size, in ascending size: the stored
  checkpoint of size i+1 for a change at entry i. A change at the last entry has none, and a
  log with no change has no `seals` key. The changes are found from the leaves as they are
  written. The seals are read in the same read transaction as the leaves and the final
  checkpoint (`SealSource`, implemented by `signerdb.DB.ReadLogWithCheckpoints`). A missing
  seal row fails the export with `log_key_change_unsealed`, naming the bundle version, the
  install entry, the old key and the size. A plain `LogSource` exports with no seals, and
  `LogSource` keeps its shape. The package comment documents `seals`.
- **The `--previous` reader** of install-bundle (cmd/keyroster-signer/install.go) accepts
  `seals` on the checkpoint line without reading them. Any other extra key stays
  `install_previous_invalid`.
- No non-test file deletes or rewrites checkpoint rows.

**Tests.**
- TestLogKeyRotationRead (internal/signer/logkey_test.go). Its logs are written by test
  helpers: per change, a ca_generation entry of the next log generation and a root-signed
  successor naming it, each checkpoint signed under the key the rule picks.
  - `start_on_rotated_log_signs_with_bundle_key`: past the seal, with the old key gone, the
    start opens only generation 2, appends a checkpoint under the new key alone, and its
    export verifies with audit verify, naming the new key.
  - `start_at_seal_opens_old_key`: the last stored checkpoint is the seal. The start opens
    log generations 1 and 2 by generation; with the old key gone it refuses
    `bundle_key_unavailable` naming that key and appends nothing.
  - `previous_opened_by_size`: `--previous` before the change, at the seal and after it is
    accepted; each of those sizes under the other key is refused.
  - `doctor_on_rotated_log_ok`: `CheckLog` and `LogDrain` with the old key gone from the
    backend, at the seal and after it; a seal re-signed by the new key is refused.
  - `export_carries_seals` (two changes: both seals, in order, each the old key's),
    `export_ending_at_change_has_no_seal_entry`, `export_missing_seal_refused`.
  - `forged_seal_refused_at_start` (also the recovery start), `_at_install` and
    `_at_prepare`: a database rewritten by someone without the backend's keys, where a
    logged generation the backend does not hold signs the seal of the change to the bundle
    in force. Each refuses `bundle_key_unavailable` and writes nothing; the twin whose
    backend holds that key passes.
- TestReadLogWithCheckpointsSnapshot (internal/signerdb/db_test.go): a leaf and a checkpoint
  committed during the read are not seen, and the sizes are asked for after the leaves.
- TestExportWithoutChangeUnchanged (internal/audit/export_test.go): an export with no change
  is byte for byte the former format and asks for no checkpoint.
- TestInstallBundlePreviousSeals (cmd/keyroster-signer/rotate_test.go):
  `install_previous_with_seals_read`, `install_previous_other_extra_key_refused`.
- Every existing test is unedited; recovery_test.go is unchanged.

**RED** (2d099d3; `ReadLogWithCheckpoints` a stub returning no checkpoints, so the tests
built). All ten leaves of TestLogKeyRotationRead, TestReadLogWithCheckpointsSnapshot and
`install_previous_with_seals_read` failed, every failure an assertion. Two passed before the
change: `install_previous_other_extra_key_refused`, which pins today's refusal, and
TestExportWithoutChangeUnchanged, which pins today's format.

**GREEN** (b7ad34d, no test changed). The first run of the plan's verify command on the
staged change failed in TestStatusWriters, the package's syntactic gate, on an assignment
through a pointer dereference in `logKeysBySize.install`. `install` now returns the slice,
before the commit. On the committed change the plan's verify command exited 0 for both
halves: the Go command (vet, gofmt, the two named tests, and `go test -race ./...`, 36
packages ok) and the grep gate.

**Mutants** (single lines on b7ad34d, never committed; each file's sha256 equal before and
after; none survived). Each entry names the leaf or test that killed it:
1. a change signs from size i+1, one too early: `start_at_seal_opens_old_key`,
   `previous_opened_by_size`, `doctor_on_rotated_log_ok`, the three forged leaves.
2. from size i+3, one too late: `start_on_rotated_log_signs_with_bundle_key`,
   `previous_opened_by_size`, `doctor_on_rotated_log_ok`, the three forged leaves.
3. the walks verify the seal under the logged bundle's key instead of an opened one:
   `start_at_seal_opens_old_key` and the three forged leaves.
4. `openPrevious` opens under the key in force whatever the size: `previous_opened_by_size`.
5. `CheckLog` without `loggedKeys`: `doctor_on_rotated_log_ok`. Run on b7ad34d, and again
   on 4413359 as `rebuildLogFrom` without `loggedKeys`, killed by the same leaf.
6. `LogDrain` without `loggedKeys`: `doctor_on_rotated_log_ok`.
7. `keyInForce` takes log generation 1, so the start opens and signs with the old key:
   `start_on_rotated_log_signs_with_bundle_key` and six other leaves, and
   `TestStartBundleKeyUnavailable/later_generation_unopenable_no_fallback`.
8. the export skips the last change's seal: `export_carries_seals`,
   `export_ending_at_change_has_no_seal_entry`, `start_on_rotated_log_signs_with_bundle_key`.
9. the seals written in descending size: `export_carries_seals`.
10. a seal entry for a change at the final size: `export_ending_at_change_has_no_seal_entry`.
11. a missing seal row skipped: `export_missing_seal_refused`.
12. the seals read outside the read transaction: TestReadLogWithCheckpointsSnapshot, by its
    10-minute timeout, not by an assertion. The database holds one connection, so a read
    outside the transaction waits for it.
13. the `--previous` reader accepts unknown keys: `install_previous_other_extra_key_refused`.
14. the `--previous` reader ignores `seals` as an unknown key: `install_previous_with_seals_read`.

**Lint.** golangci-lint v2.14.0 with the repository's configuration reported, for GOOS
windows and darwin, `rebuildLogFrom` unused once `CheckLog` no longer called it (on linux
test files use it). Fixed in 4413359: `rebuildLogFrom` is now doctor's backend-less walk and
`CheckLog` calls it as before.

**Checks** on 4413359, each run alone: `go build ./...`, `go vet ./...` and gofmt exited
0; golangci-lint for GOOS linux, windows and darwin reported 0 issues; and
`go test -race -count=1 -timeout 15m ./...` exited 0, with 36 packages ok.

**UNVERIFIED.**
- No signer writes a log-key change yet (S6b), so every log with a change here is built by
  the tests. An export across a change from a running signer is first verified end to end
  in S8.
- A later log generation has been opened only by the in-process test backends. The swtpm,
  fake-card PIV and agent backends open generation 1 only.
- keyroster-signer doctor's output on a rotated log is checked through `CheckLog` and
  `LogDrain`, not through the command.

**Deviations.**
1. Retire-key's walk also opens earlier log keys through its backend, as prepare's does
   (both in rotate.go). UNVERIFIED: no test runs retire-key on a rotated log.
2. doctor.go, doctor_test.go and cmd/keyroster-signer/export.go are unchanged. Doctor calls
   `CheckLog` and `LogDrain` as before, and export-log reaches the seals through `SealSource`
   without a changed call.

Changed lines (committed, against `afcb3b4`, before this record): 11 files, 1,052
insertions, 55 deletions; the tests account for 671 insertions. go.mod and go.sum are
unchanged.
