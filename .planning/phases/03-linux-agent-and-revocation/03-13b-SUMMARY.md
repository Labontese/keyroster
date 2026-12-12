---
phase: 03-linux-agent-and-revocation
plan: 13b
subsystem: trust
tags: [log-key-rotation, chain-rule, key-rotation, signer, audit]
status: complete
requires: [03-13]
provides: [checkOnlineKeyTransitions in the chain rule for the ops and log entries, SuccessorOptions.LogRotate in BuildSuccessor, LogKeyLine and OpsKeyLine in the successor ceremony output, the signer's ops and log keys resolved from the stored generations of the bundle in force (keyInForce, openOnlineKey, LogKeyInForce), audit verify across log-key changes (logKeysBySize, the size rule; checkSeals, each change's seal on the checkpoint line; generationRegistry.logChange, the generation rule; Report.CheckpointKey and Report.EndsAtChange, and audit verify's checkpoint signed by line), the signer's log walks across log-key changes (logKeysBySize in every walk; the chain rule, loggedInstalls.chain, logged_bundles_not_chained and log_key_not_newer, in the start, install, prepare, retire-key, CheckLog, LogDrain and CheckTrust walks; log_ends_at_seal, checkLatest; verifierAt and openPrevious for a --previous, an earlier key opened through the backend, else bundle_key_unavailable), export-log's seals (audit.SealSource, signerdb.DB.ReadLogWithCheckpoints), the --previous reader accepting well-formed seals, leaf kind 17 log_key_handover (tlog.KindLogKeyHandover, tlog.LogKeyHandoverBody; audit verify's checkHandover and log_key_handover_invalid; export's handover_bundle_version, old_log_key_fingerprint and new_log_key_fingerprint), install-bundle's log-key change (checkLogKeyChange, openRotatedKey, appendHandoverLocked; log_key_not_newer and rotated_key_unavailable at install), prepareGeneration's checkGenerationRole taking role log, doctor's replaced state, PrepareGeneration and ca-rotate prepare taking role log (checkGenerationRole; retire-key keeps checkRotationRole, CA roles only), root sign --log-rotate and --log-rotate-fingerprint (parseLogRotateFile and readLogRotateFile beside the CA reader on the shared parsePrepareFile and readPrepareFile; log_rotate_fingerprint_mismatch), TestLogKeyRotation in the e2e-keyrotation lane, the log-key rotation procedure in docs/runbooks/ca-rotation.md and its refusals in docs/runbooks/signer-install.md]
affects: [03-13c, 03-13d]
requirements-completed: []
actuals:
  tasks: 10        # S1, S2, S4, S3, S6a, S6h, S6b, S5, S7 and S8 of 10
  commits: 20      # git rev-list --count 4baf21e..HEAD on the S8 branch with the fix round's record: S1, S2, S4, S3, S6a, S6h, S6b, S5 and S7 as merged, the toolchain pin (#138), the docs changes (#142, #145), S8's two RED, two GREEN and record, and its fix round's RED, GREEN and record
plan_head_before: 4baf21e5be6ec7d69afc6f46571ead6e6a5c0162
---

# Phase 03 Plan 13b: the log-key rotation Summary

The plan runs in ten slices, one pull request each, merged in the order S1, S2, S4, S3,
S6a, S6h, S6b, S5, S7, S8 (see the plan; S6 was cut in three on 2026-12-11). S8 closes
03-13b.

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

## S6a: the signer reads a log across a log-key change, every walk reads the logged bundles as a chain, and export-log writes the seals

Base: `afcb3b453ec00163ec1e2e7da33c3da90ff856ff` (origin/main, PR #139, which holds S1, S2,
S4 and S3). Branch `p03/13b-s6a-read-rotated-log`. Commits: RED 2d099d3, GREEN b7ad34d and
a lint fix 4413359 under the earlier text of the task; the plan amendment 9bbc29f (the owner
decisions of 2026-12-11); the rework's RED 1e71114, GREEN a1a9307 and a test-helper fix
2be01d8; then this record.

**What changed.** Before S6a every signer walk verified the log's checkpoints under one key,
the log key in force, read the logged trust bundles without relating them to each other, and
export-log wrote no seals. No signer installs a log-key change yet (S6b), so every log with
a change here is built by the tests, as S6b's install will write it: the bundle_install
entry under the old key (the seal), then one entry under the new key (until S6h adds the
handover kind, a filler of an existing kind).
- **The chain rule in every walk** (`loggedInstalls.add` and `chain`,
  internal/signer/logstate.go). The start (serve and recovery), install-bundle's, prepare's
  and retire-key's walks and doctor's `CheckLog` and `LogDrain` reach it through
  `rebuildLogFromWith`, doctor's `CheckTrust` through its own walk. Each bundle_install
  entry must record its bundle's version (UNVERIFIED: no test logs an entry whose version
  differs from its bundle's; `version_not_next` changes both together); the first logged
  bundle must be version 1 with the genesis prev (UNVERIFIED: no test logs a first bundle
  of another version or prev; `first_logged_bundle_not_genesis` changes only its log key)
  and name log generation 1 (key, algorithm and custody of the ca_init entry's log key; the
  key is tested, the algorithm and custody UNVERIFIED); every later one must be version
  prev+1 and carry as `prev` the SHA-256 of the previous logged bundle's bytes. Any break is
  `logged_bundles_not_chained`, naming the entry and what differs. A bundle naming another
  log key than the one before it must name a log generation that a ca_init or ca_generation
  entry logged before it records, with the bundle's algorithm and custody (UNVERIFIED: no
  test logs a change whose algorithm or custody differs from the logged generation's),
  above the generation in force; else `log_key_not_newer`, naming the entry, both keys and
  the generation in force, and the new key's logged generation when one records it. The
  generations are the walk's own, logged so far, never the stored rows. Both refusals wrap
  `errLogMismatch`: doctor reports a log mismatch and serve does not start. The walk checks
  no root signature (planner decision "The walk checks no root signature").
- **The latest checkpoint is the key in force's.** Every walk refuses `log_ends_at_seal`
  when the size rule gives the latest checkpoint to a key before the last one the logged
  bundles name, that is when the last entry installs a log-key change
  (`logKeysBySize.checkLatest`). The refusal opens no key and names the change's entry,
  bundle version and old key. UNVERIFIED: install-bundle with a `--previous` on a log
  resting at a seal; that the refusal comes before the `--previous` is opened holds by
  reading the code only (the walks tested here pass no `--previous`). The latest checkpoint
  is then verified under the walk's own key, the key in force the caller opened (doctor:
  `LogKeyInForce`), and no other.
- **An earlier log key opens only for a `--previous`** (`rebuildOptions.keys`,
  `verifierAt`, `openPrevious`). A `--previous` of any size, a seal's included, is verified
  under the key the size rule picks for its size; an earlier key is opened through the
  install's backend at the stored generation `keyInForce` finds for the bundle that
  installed it (`openGenerationKey`), else `bundle_key_unavailable`, naming the key, the
  size and the install entry. Only install-bundle sets `keys`; the start no longer defaults
  it to its backend, prepare and retire-key are back on `newLogWriter`, and `loggedKeys`,
  doctor's path to an earlier key, is removed. The signatures of `rebuildLogFrom`,
  `rebuildLogFromWith`, `CheckLog` and `LogDrain` are unchanged.
- **What holds** (`CheckTrust`'s comment): a rewritten database starts only if its latest
  checkpoint is signed by the log key of the bundle in force, a key the backend opens; if
  the bundle in force is genuine, the chain rule makes every logged bundle before it
  genuine. A made-up bundle in force, chained to the genuine log before it, is the
  documented residual that `keyroster audit verify --pin` catches (T-03-497).
- **export-log writes the seals** (internal/audit/export.go). The checkpoint line carries
  `seals`, one per log-key change below the final size, in ascending size: the stored
  checkpoint of size i+1 for a change at entry i. A change at the last entry has none, and a
  log with no change has no `seals` key. The seals are read in the same read transaction as
  the leaves and the final checkpoint (`SealSource`, implemented by
  `signerdb.DB.ReadLogWithCheckpoints`). A missing seal row fails the export with
  `log_key_change_unsealed`, naming the bundle version, the install entry, the old key and
  the size. export-log is no walk: it exports a database resting at a seal as stored. A
  plain `LogSource` exports with no seals and keeps its shape. The package comment
  documents `seals`.
- **The `--previous` reader** of install-bundle (cmd/keyroster-signer/install.go) accepts
  `seals` on the checkpoint line without reading the notes, if it is a non-empty list of
  strings. `null`, an empty list or a list of non-strings is `install_previous_invalid`:
  the plan's format text makes an empty `seals` a malformed line, and is silent on the
  install reader's case, so the reader refuses as audit verify does. Any other extra key
  stays `install_previous_invalid`.
- No non-test file deletes or rewrites checkpoint rows.

**Tests.**
- TestLogWalkRules (new, internal/signer/logkey_test.go). Nine logs, each refused by one
  rule, each beside an honest twin. Every walk runs on a fresh state: start, start in the
  recovery configuration, install-bundle (`InstallBundleWithPrevious`), prepare of the user
  role, retire-key (the twin reaches its own `no_draining_entry`), `CheckLog`, `LogDrain`,
  and `CheckTrust` for every row but the last. Each refused run asserts the name and that
  nothing was written: leaf, checkpoint, bundle and generation rows, keys created and keys
  held.
  - `made_up_bundle_between_real_ones` (the prev rule alone), `version_not_next` (the
    version rule alone), `real_bundle_logged_twice`, `first_logged_bundle_not_genesis` (a
    genesis bundle naming log generation 2): `logged_bundles_not_chained`.
  - `prepared_never_installed_key`: after the genuine change to generation 2, a prepared
    generation 3 the backend opens, a made-up bundle naming it, and the genuine bundle in
    force logged again last, with the latest checkpoint signed by generation 3:
    `logged_bundles_not_chained`, met at the second copy.
  - `return_to_earlier_log_key/2_to_1` and `/3_to_2`, and
    `change_to_generation_logged_after_its_bundle`: `log_key_not_newer`.
  - `log_resting_at_seal`, the old key held: `log_ends_at_seal`, and no walk opens a log
    generation but generation 2, the one in force.
- TestLogKeyRotationRead. Its change helper now follows each bundle_install entry with one
  entry under the new key; a lower-level helper builds a log resting at a seal.
  - Accepted: `start_on_rotated_log_signs_with_bundle_key` (the old key gone, only
    generation 2 opened, the next checkpoint the new key's alone, the export verified),
    `previous_opened_by_size` (before the change, at the seal and after it; each size under
    the other key refused), `doctor_on_rotated_log_ok` (`CheckLog`, `LogDrain` and
    `CheckTrust` with the old key gone), `export_carries_seals`,
    `export_ending_at_change_has_no_seal_entry` (over a log resting at a seal).
  - Changed: `start_at_seal_opens_old_key` is now `start_at_seal_refused`: with the old key
    held, serve and recovery refuse `log_ends_at_seal`, open no log generation but 2 and
    write nothing.
  - Replaced: `forged_seal_refused_at_start`, `_at_install` and `_at_prepare`, whose
    databases rest at the seal, by TestLogWalkRules' `log_resting_at_seal`;
    `forged_seal_as_previous_refused` keeps the opened-key property: a forged predecessor
    names a key the backend lacks, the log goes on past the seal it signs, and an install
    whose `--previous` is that seal is refused `bundle_key_unavailable` with nothing
    written; the twin whose backend holds the key installs.
  - Refused: `export_missing_seal_refused`.
- TestReadLogWithCheckpointsSnapshot (internal/signerdb/db_test.go): a leaf and a checkpoint
  committed during the read are not seen, and the sizes are asked for after the leaves. It
  now runs under a 30-second context deadline.
- TestExportWithoutChangeUnchanged (internal/audit/export_test.go): an export with no change
  is byte for byte the former format.
- TestInstallBundlePreviousSeals (cmd/keyroster-signer/rotate_test.go):
  `install_previous_with_seals_read`, `install_previous_other_extra_key_refused`, and
  `install_previous_malformed_seals_refused` (`null`, `[]`, `[1]`).
- One merged test changed: see the deviations. recovery_test.go is unchanged.

**RED.** The first RED, 2d099d3, is described in the earlier record of this slice: every
leaf it added failed on an assertion, with `ReadLogWithCheckpoints` a stub. The rework's RED,
1e71114, ran on the code of 4413359:
- Failed, each on an assertion (a walk returning nil or another refusal where a name was
  wanted): all 71 walk leaves of TestLogWalkRules (every honest twin passed),
  `start_at_seal_refused` and `install_previous_malformed_seals_refused`.
- Passed before the change: `start_on_rotated_log_signs_with_bundle_key`,
  `previous_opened_by_size`, `doctor_on_rotated_log_ok` and the three export leaves (logs
  past the seal, which 4413359 already read); `forged_seal_as_previous_refused` (4413359
  already opened an earlier key for a `--previous` through the backend); the two older
  leaves of TestInstallBundlePreviousSeals; TestReadLogWithCheckpointsSnapshot (only its
  deadline is new); and `bundle_log_key_with_no_row_refused` with its new fixture.

**GREEN** (a1a9307, no test changed). TestLogKeyRotationRead, TestLogWalkRules,
TestStartBundleKeyUnavailable and TestOnlineKeyInForce in internal/signer,
TestInstallBundlePreviousSeals and TestInstallBundlePreviousFlag in cmd/keyroster-signer
and TestReadLogWithCheckpointsSnapshot passed, with -race.

**Mutants** (the plan's ten, on a1a9307, never committed; logstate.go's sha256 equal before
and after each; none survived; every kill is an assertion, none a timeout). Each entry names
the leaves that killed it; "every walk" means start, start_recovery, install_bundle, prepare,
retire_key, check_log, log_drain and, for chain rows, check_trust:
1. the version rule dropped: `version_not_next`, every walk.
2. the prev rule dropped: `made_up_bundle_between_real_ones`, every walk.
3. the first-bundle rule dropped (generation 1 not compared): `first_logged_bundle_not_genesis`,
   every walk.
4. the generation rule dropped: `return_to_earlier_log_key/2_to_1` and `/3_to_2`, every walk.
5. the generation compared with generation 1 instead of the one in force:
   `return_to_earlier_log_key/3_to_2`, every walk.
6. the generations looked up among the stored rows, read before the walk, instead of the
   entries logged before the bundle: `change_to_generation_logged_after_its_bundle`, the seven
   walks through `rebuildLogFromWith` (the mutant leaves CheckTrust's walk as it is).
7. the chain rule not in CheckTrust's walk (its call of `add` replaced by recording the
   entry): the `check_trust` leaf of all eight chain rows.
8. `log_ends_at_seal` removed: `start_at_seal_refused` and every walk of `log_resting_at_seal`,
   which then fail on the seal's signature instead of by name.
9. `log_ends_at_seal` one entry late: `start_on_rotated_log_signs_with_bundle_key`,
   `previous_opened_by_size`, `doctor_on_rotated_log_ok`, `forged_seal_as_previous_refused`
   and the honest twins of TestLogWalkRules' rows that end one entry past a change.
10. a `--previous` at a seal's size verified under the logged key, nothing opened:
    `forged_seal_as_previous_refused`.

A first form of mutant 6, which read the stored rows inside the walk's read transaction,
deadlocked on the database's one connection; it was stopped by hand and does not count.

**UNVERIFIED.**
- No signer writes a log-key change yet (S6b), so every log with a change here is built by
  the tests. An export across a change from a running signer is first verified end to end
  in S8.
- A later log generation has been opened only by the in-process test backends. The swtpm,
  fake-card PIV and agent backends open generation 1 only.
- keyroster-signer doctor's output on a rotated log, or on a log the walk refuses, is
  checked through `CheckLog`, `LogDrain` and `CheckTrust`, not through the command.
- That a made-up bundle in force, chained to the genuine log, passes every signer walk
  (T-03-497's residual) follows from the design; no test runs it.
- Four branches of the chain rule and the seal refusal that no test row and no mutant
  exercises: an entry whose bundle version differs from its bundle's; a first logged bundle
  that is not version 1 or lacks the genesis prev; an algorithm or custody that differs
  from the logged generation's, on the first bundle and on a log-key change; and
  install-bundle with a `--previous` on a log resting at a seal, where the seal refusal
  before the `--previous` is opened holds by reading only.

**Deviations.**
1. `TestOnlineKeyInForce/bundle_log_key_with_no_row_refused`, merged with S4, is the one
   existing test changed, in its fixture only. For the log role it logged, by hand, a
   change to a log key that no logged generation records; every walk's generation rule now
   refuses that log `log_key_not_newer`, CheckTrust's walk before its stored-trust check.
   The log role's bundle is now stored as a trust_bundle row with no bundle_install entry,
   so the walk has nothing to refuse and the start (`loadTrust`) and CheckTrust both still
   reach "no stored generation", as run. The ops iteration is unchanged and runs. The plan's
   sentence that every other existing test passes unchanged now names this leaf.
2. Mutants 6 and 10 are not single lines: 6 changes one call and adds a helper that reads
   the stored rows, 10 changes two lines (the open and the key it yields). Mutant 7 drops
   CheckTrust's call of `add` for a line that only records the entry.
3. 2be01d8 changes the test helper `rawAppend` after GREEN: it raises each leaf time to its
   predecessor's, as `appendLocked` does. In mutant 3's run the wall clock apparently stepped back
   between two appends, and the refused log of `return_to_earlier_log_key/3_to_2`'s prepare
   leaf was refused as older than its predecessor instead of by the rule under test. No
   assertion changed.
4. doctor.go, doctor_test.go and cmd/keyroster-signer/export.go are unchanged. Doctor calls
   `CheckLog`, `LogDrain` and `CheckTrust` as before, and export-log reaches the seals
   through `SealSource` without a changed call.
5. The size rule of the earlier text (an earlier key for the latest checkpoint, at start,
   in prepare, retire-key and doctor) and its mutants are gone with the owner decisions of
   2026-12-11; so is the earlier deviation that retire-key opened earlier log keys.

Changed lines (committed, against `afcb3b4`, before this record): 15 files, 1,747 insertions,
114 deletions; code and tests 11 files, 1,460 insertions, 63 deletions (1,387 changed lines
at the rework's RED commit), of which the tests 962 insertions and 1 deletion. go.mod and
go.sum are unchanged.

## S6h: tlog and audit verify know the log_key_handover entry

Base: `296f420a887f6cda0af9c8def71a5a9bd42c9b9f` (origin/main, PR #140, which holds S1, S2,
S4, S3 and S6a). Branch `p03/13b-s6h-handover-entry`. Commits: RED 432ad28, GREEN 273acc6,
the first record 6c0e247; then a second round, RED 706621d and GREEN f7e5534 (each key a
canonical plain key), its record a2381ad, and the record of the final runs.

**What changed.** Before S6h no leaf kind recorded the handover of a log-key change, and
audit verify refused kind 17 as a kind it has no check for. Nothing writes the entry yet:
S6b's install will, right after the bundle_install entry of a change.
- **Leaf kind 17, `log_key_handover`** (`KindLogKeyHandover`, `LogKeyHandoverBody`,
  internal/tlog/leaf.go). The body is the version of the trust bundle whose install changed
  the log key (uint64), then the old and the new log key in SSH wire encoding, each
  uint16-length-prefixed and at most 8 KiB. Each key must be the canonical wire encoding of
  a plain public key: the encoder and the strict decoder refuse a key that does not parse, a
  certificate, an encoding other than the parsed key's own (`Marshal`), two keys that are
  equal (canonical encodings only, so equal keys are equal bytes), and short or trailing
  bytes; decode-then-encode reproduces the input. `Kind.valid` accepts 17, and
  docs/format-registry.md lists it in use (03-13b) and names 18 as the next free kind. It
  records no certificate (`LeafCertificates`' default).
- **audit verify** (`logKeysBySize.checkHandover`, internal/audit/verify.go) accepts the
  entry only at index i+1 after the bundle_install entry at index i of the last log-key
  change, naming that bundle's version, the log key in force before it and the one it
  installs. Anything else is `log_key_handover_invalid`, naming the entry and, for a wrong
  version or wrong keys, what the entry names and what the change is. It does not demand the
  entry after a change. The size rule, the seal checks, `Report.CheckpointKey`,
  `Report.EndsAtChange` and the lines of `keyroster audit verify` are unchanged;
  `Report.Counts` counts the kind, so `--json`'s kind counts name it.
- **export** (`decodeLeaf`, internal/audit/export.go) renders `handover_bundle_version`,
  `old_log_key_fingerprint` and `new_log_key_fingerprint`. These names are outside
  `boundKeys`, and the version is not named `bundle_version`, which verify binds to
  bundle_install lines and the restore runbook greps. Verify binds every rendered field by
  requiring a log_key_handover line to be byte for byte the line Export writes for its leaf
  (`checkForgetFields`, as for host_forget and the issuance kinds).
- No kind switch outside internal/tlog and internal/audit changed. The signer's walks
  (`rebuildLogFromWith`, `CheckTrust`) have no default that refuses a kind, the host, probe
  and machine indexes and `revokedEntriesOf` ignore kind 17, and cmd/keyroster builds its
  `--json` counts from `Report.Counts`; so a walk reads the entry as an entry that writes no
  row (by reading the code; since S6b, signer tests run the start, install, prepare and
  doctor walks and export-log on a log holding the entry, see UNVERIFIED).

**Tests.**
- TestLogKeyHandoverBody (new, internal/tlog/leaf_test.go): round trip, the layout, a
  trailing byte, a cut body through DecodeLeaf, `equal_keys_refused`,
  `key_does_not_parse_refused` (junk, empty, truncated and with a trailing byte, old or new
  key), `non_canonical_key_refused` (an RSA key whose exponent carries a leading zero byte,
  old or new), `certificate_as_key_refused`, `two_encodings_of_one_key_refused` (an RSA key
  and its padded encoding, refused as not canonical), `short_or_trailing_bytes_refused`
  (every prefix, a trailing byte, a trailing key) and `kind_name` (17, `log_key_handover`,
  valid; a kind-17 leaf with a refusal body is refused).
- TestFormatRegistry with the registry's kind-17 row, and `every_kind_is_classified` with
  kind 17 as carrying no certificate.
- TestVerifyLogKeyRotation (internal/audit/logkey_test.go) gains:
  - `handover_after_change_verifies`: an export ending at the handover and one past it
    verify under the new key with the old key's seal; the report names the new key and
    counts one `log_key_handover`; every size verifies as a Previous; a second change with
    its own handover counts two.
  - `handover_misplaced_refused`: as the first entry; after a bundle_install that changes no
    log key; after an issuance that follows the change; after the change's own handover.
    Each case but the first has a twin without the misplaced entry that verifies; the
    first-entry case has none.
  - `handover_wrong_version_refused` (v1 and v3 for a change to v2) and
    `handover_wrong_keys_refused` (`swapped`, `third_old`, `third_new`).
  - `handover_after_two_changes`: after a second change, a handover naming the first change's
    version and keys is refused; after two changes in adjacent entries, the handover naming
    the second verifies and one naming the first is refused.
  - `handover_does_not_replace_seal`: a correct handover in an export whose seal is removed
    is still refused `log_key_change_unsealed`.
  - `handover_line_fields_bound`: the export with the version, the old key's fingerprint or
    the new key's fingerprint edited on the handover's line, or with a field added to or
    removed from it, is refused, naming the line.
- FuzzDecodeLeaf and FuzzVerifyExport each gain a seed holding the entry; FuzzVerifyExport's
  seed is checked to verify.

**RED** (432ad28). The tlog and audit test packages do not build: the tests name
`KindLogKeyHandover`, `LogKeyHandoverBody` and `DecodeLogKeyHandoverBody`, which do not
exist before the change. No test could use the kind without them: `MarshalLeaf` refuses
kind 17 before the change, so even a hand-built leaf could only be refused as malformed, and
TestLogKeyHandoverBody tests the new exported type itself. The red is therefore a build
error, for all four required tests alike.

The second round's RED (706621d) ran on 6c0e247's code. Failed, each on an assertion:
`non_canonical_key_refused` and `certificate_as_key_refused` (Encode accepted the key) and
`two_encodings_of_one_key_refused` (refused as two equal keys, not as non-canonical).
Passed before the change, as they test behaviour 273acc6 already had: the audit additions
`handover_after_two_changes`, `handover_does_not_replace_seal` and the added and removed
fields of `handover_line_fields_bound`.

**GREEN** (273acc6, no test changed). TestLogKeyHandoverBody, TestFormatRegistry,
TestLeafCertificates, TestRecoveryBody and TestHostForgetBody in internal/tlog, and
TestVerifyLogKeyRotation in internal/audit, passed with -race; so did the whole of
internal/tlog, internal/audit and cmd/keyroster. The second round's GREEN (f7e5534, no test
changed): the same tlog tests passed with -race, as did the whole of internal/tlog and a
10-second FuzzDecodeLeaf run that left no corpus file.

**Mutants** (the plan's five, on 273acc6, never committed; the sha256 of verify.go and
leaf.go equal before and after each; none survived; each kill is an assertion):
1. the entry accepted at any index (`s[j].size != index+1` dropped, only "no change yet"
   kept): `handover_misplaced_refused` (the handover after an issuance that follows the
   change).
2. its version not compared: `handover_wrong_version_refused`.
3. its keys not compared: `handover_wrong_keys_refused/swapped`, `/third_old` and
   `/third_new`.
4. the decoder accepting two equal keys (on 273acc6, the comparison of the parsed keys made
   false): TestLogKeyHandoverBody/`equal_keys_refused`. Since f7e5534 the comparison is of
   the bytes; this mutant was not run again on it.
5. its rendered version left unbound (log_key_handover dropped from `checkForgetFields`'
   exact-line kinds): `handover_line_fields_bound`.

**UNVERIFIED.**
- revoke recover on a log holding the entry: no test runs it; that it reads the entry as an
  entry that writes no row holds by reading the code. (When S6h merged, no signer wrote the
  entry and the signer start, doctor and export-log were listed here too. S6b's
  TestLogKeyRotationInstall now runs them on logs its install writes: the start
  (`install_and_restart_signs_with_new_key`, `start_right_after_install_before_any_append`),
  doctor's `CheckLog`, `LogDrain` and `CheckTrust` (`doctor_after_rotation_reports_log_ok`),
  export-log (the exports those leaves verify), and the install and prepare walks
  (`two_rotations_ok`).)
- A verifier from before S6h refuses an export holding the entry when it decodes the leaf,
  not at its kind switch: at 296f420, `Verify` calls `tlog.DecodeLeaf`, whose body check
  has no case for kind 17 and refuses it, so the refusal reads "audit: entry N: tlog:
  malformed leaf: unknown kind 17", before the kind switch and its "not verifiable by this
  version". That holds by reading the code at 296f420; it is not run.
- The `err != nil` branches after `DecodeLogKeyHandoverBody` in Verify and in `decodeLeaf`
  cannot be reached: DecodeLeaf has already decoded the body strictly.

**Deviations.**
1. Two existing assertions changed, in the RED commit: the lists of
   kinds not in use in `TestRecoveryBody/kinds_are_a_set` and
   `TestHostForgetBody/kinds_are_a_set` (internal/tlog/leaf_test.go) name 18 instead of 17,
   with their comments. They pin the kinds not in use, and `MarshalLeaf` checks only
   `Kind.valid`, so any valid kind 17 fails them (a probe that only made 17 valid, run and
   restored before the RED commit: "MarshalLeaf accepted kind 17" in both). The same lists
   moved when kinds 12, 13 and 14 came into use.
2. `FuzzDecodeLeaf`'s body switch gains the kind's case, and kind 17 joins its seed loop's
   kind list, beside the seed the plan asks for: the switch refuses any kind it has no case
   for, so a kind-17 seed would fail it. The plan's sentence that every existing test passes
   unchanged now names these three.
3. docs/format-registry.md, whose row TestFormatRegistry pins, went into the RED commit.
4. Mutant 5's single line unbinds every rendered field of the handover's line, not the
   version alone: the line is bound as a whole. Mutant 4's first form, `if false`, did not
   compile (an unused import); the form run was the equality test followed by `&& false`.
5. The plan's text said a verifier from before S6h refuses the entry with "not verifiable by
   this version"; its sentence now names the decode refusal found at 296f420 (see
   UNVERIFIED).

Changed lines (committed, against `296f420`, before this record): code and tests 8 files,
491 insertions, 10 deletions, of which the tests 362 insertions and 5 deletions. go.mod and
go.sum are unchanged.

**Final runs** on a2381ad, each alone; the commit after it changes only this record. The
plan's verify command exited 0: go vet and gofmt clean; TestLogKeyHandoverBody,
TestFormatRegistry and TestLeafCertificates in internal/tlog and TestVerifyLogKeyRotation in
internal/audit passed with -race; FuzzDecodeLeaf (425 corpus inputs) and FuzzVerifyExport
(534) ran 60 seconds each without a failure and left no file under internal/tlog/testdata or
internal/audit/testdata; the full `go test -race -count=1 -timeout 15m ./...` passed in 36
packages, with 9 packages without tests and none failing. golangci-lint for GOOS linux,
windows and darwin: 0 issues each.

## S6b: install-bundle writes a log-key change sealed by the old key and taken over by the new one

Base: `feebea2ef08afff45fe0970b563998f14a9c8814` (origin/main, PR #141, which holds S1, S2,
S4, S3, S6a and S6h). Branch `p03/13b-s6b-install-log-key`. Commits: RED a4d97b4, GREEN
3270642, then this record.

**What changed.** Before S6b install-bundle refused every change of the log or ops key
(`checkOnlineKeysUnchanged`). Now a successor naming a newer prepared log generation
installs.
- **The checks before the transaction** (`InstallBundleWithPrevious`,
  internal/signer/drain.go; `checkLogKeyChange` and `openRotatedKey`, trust.go). The old key
  in force must open (`bundle_key_unavailable`, as before). The key the bundle names must be
  a stored log generation with the bundle's algorithm and custody, above the generation in
  force (`log_key_not_newer`, an `ErrBundleInstall`, naming both generations and the key);
  this check runs before `checkBundleKeys`, whose "no stored generation" would otherwise
  answer first. The new key must open through `keystore.KeyFor` at its stored generation
  (`rotated_key_unavailable`, wrapping the backend's error; a key that opens with another
  custody than its row stays the `ErrBundleKeys` mismatch). The install needs `--previous`
  (`install_previous_required`, its text naming the log-key change and both generations);
  the walk verifies it under the key the size rule picks for its size
  (`install_previous_invalid`) and requires the log to extend it
  (`install_previous_not_extended`), as S6a made it. The origin the bundle names must be
  the new key's, taken from the bundle, not from the opened key. Each refusal writes
  nothing.
- **One transaction** (one `logTx`). It writes the bundle row, then the bundle_install entry
  at index i, appended by `appendLocked` with the old key (its checkpoint of size i+1 is the
  seal, stored as every checkpoint is and written by export-log), then the
  `log_key_handover` entry at i+1 naming the bundle's version, the old key and the new key,
  appended by the new helper `appendHandoverLocked` (logstate.go). That helper has the new
  key sign the checkpoint of size i+2 under the new key's origin and verifies it under the
  bundle's log key, with its size and root, before the row is written; a failure to sign or
  to verify is `rotated_key_unavailable` and rolls the transaction back. `appendLocked` and
  every other caller keep signing with the writer's one key; both go through
  `appendSignedLocked`, the former body of `appendLocked` with the signing passed in. The
  writer's own key and verifier are not swapped, so a failed transaction reloads the log
  under the old key, which still holds for the rolled-back database.
- **Ops** stays refused: `checkOnlineKeysUnchanged` now checks the ops key, and the log key
  only before the genesis install (generation 1), with the same refusal text.
- **Prepare** (rotate.go). The internal `prepareGeneration` checks its role with the new
  `checkGenerationRole`, which also takes log; the exported `PrepareGeneration` and
  `RetireKeys` keep `checkRotationRole`, so the command still refuses log until S5.
- **Doctor** (`generationFacts`, cmd/keyroster-signer/doctor.go) lists an ops or log
  generation below the one the bundle in force names as `replaced`, no longer as
  `prepared`. The doc comment of `doctor.GenerationFact` (internal/doctor/doctor.go, outside
  the task's file list, three lines) names the new state.
- install-bundle's `--previous` help names the log-key change.

**Tests.**
- TestLogKeyRotationInstall (new, internal/signer/logkey_test.go). Its log generations are
  prepared through the internal `prepareGeneration` (helper `prepareLog`), as S5's command
  will.
  - Accepted: `install_and_restart_signs_with_new_key` (with the old key gone the restart
    signs with the new key; the export carries the stored seal, audit verify passes, names
    the new key as the final checkpoint's signer and counts one `log_key_handover`);
    `start_right_after_install_before_any_append` (the same, with the export taken before
    any append: not ending at the change); `install_with_previous_before_change_ok`;
    `two_rotations_ok` (the second install's `--previous` is the checkpoint line of an
    export carrying the first seal; the final export carries both seals in order);
    `log_rotation_beside_ca_switch_ok` (a user CA switch and a log-key change in one
    successor built by `trust.BuildSuccessor`, one `--previous`);
    `install_appends_seal_and_handover` (exactly two leaves; the seal opens under the old
    key alone and is the one export-log writes; the handover names the version and both
    keys; its checkpoint, the latest, opens under the new key alone; the install opens the
    log key only at generations 1 and 2, by generation).
  - Refused, each with nothing written (leaves, checkpoints, bundles, generations, created
    and held keys) and a start on the old bundle with the old log key:
    `old_key_unavailable_refused`, `new_key_not_a_stored_generation_refused`,
    `new_key_earlier_generation_refused` (generation 3 installed, skipping the prepared 2;
    back to 2 and back to 1), `new_key_unopenable_refused`,
    `new_key_signature_fails_refused` (`signs_with_another_key`: refused by the note
    signer's own check of each signature; `reports_another_key_after_open`: a key that
    reports the pinned public key until the backend has handed it over and another one
    after, so the note signer's check passes and only the check under the bundle's key
    refuses), `previous_missing_refused`, `previous_under_wrong_key_refused` and
    `install_is_one_transaction` (a new key that refuses to sign the handover's checkpoint,
    after the bundle row, the bundle_install entry and its seal were written in the
    transaction).
  - Also `doctor_after_rotation_reports_log_ok` (`LogKeyInForce`, `CheckLog`, `LogDrain` and
    `CheckTrust` with the old key gone), `start_new_key_unopenable_refused`
    (`bundle_key_unavailable` naming generation 2, only generation 2 opened, nothing
    written), `status_reports_log_key_in_force` and `prepare_exported_still_refuses_log`
    (renamed `retire_key_exported_still_refuses_log` in S5, which removed its prepare
    half).
- TestDoctorReplacedLogGeneration/`doctor_replaced_log_generation_not_prepared` (new,
  cmd/keyroster-signer/doctor_test.go): `generationFacts` with log generations 1, 2 and 3
  and a bundle naming 2 lists them as replaced, active and prepared.
- S6a's TestLogKeyRotationRead and TestLogWalkRules and S6h's tests pass unchanged; S6a's
  change helper keeps its filler entry.

**RED** (a4d97b4, run on feebea2's code). Every leaf of TestLogKeyRotationInstall but
`prepare_exported_still_refuses_log` failed on an assertion, none on a build. All but one
failed in `prepareLog`, whose internal `prepareGeneration` refused the log role
(`rotation_role_not_supported`); `new_key_not_a_stored_generation_refused` failed on its
own assertion (the install refused `ErrBundleKeys`, "no stored generation", not
`log_key_not_newer`). `doctor_replaced_log_generation_not_prepared` failed on its assertion
(generation 1 listed as prepared). `prepare_exported_still_refuses_log` passed before the
change, as it tests behaviour that stays.

**GREEN** (3270642, no test changed): every leaf of TestLogKeyRotationInstall (both cases
of `new_key_signature_fails_refused`) and `doctor_replaced_log_generation_not_prepared`
pass; `go test -race -count=1` of internal/signer, cmd/keyroster-signer, internal/doctor,
internal/audit and internal/tlog passes, so every earlier test of those packages passes
unchanged apart from the two rows of deviation 1.

**Mutants** (the plan's six, on 3270642, never committed; the sha256 of drain.go and
logstate.go equal before and after each; each run is `-run TestLogKeyRotationInstall`):
1. The handover in a second `logTx` after COMMIT: killed by `install_is_one_transaction`
   (the refused install wrote 4 leaves, 2 bundles, was 3 and 1), and by both cases of
   `new_key_signature_fails_refused`.
2. No handover: killed by `install_appends_seal_and_handover` (4 leaves, want 5) and by
   `install_and_restart_signs_with_new_key` (the restart refuses `log_ends_at_seal`), with
   nine other leaves.
3. The handover signed by the old key. The signer holds no old key apart from its note
   signer, so the mutant sends the handover through `appendLocked` (the old key, the old
   origin, no check): killed by `install_appends_seal_and_handover` ("the handover's
   checkpoint is not the latest, signed by the new key alone") and by
   `install_and_restart_signs_with_new_key` (the restart: "checkpoint not signed by the log
   key"). The narrower form, only the handover's checkpoint signed by the writer's note
   signer inside `appendHandoverLocked`, is killed too: the note signer refuses the new
   origin, so every accepted install fails `rotated_key_unavailable`.
4. The bundle_install entry signed by the new key (through `appendHandoverLocked` when the
   key changes): killed by `install_appends_seal_and_handover` ("the bundle_install entry's
   checkpoint is not the old key's alone") and by `install_and_restart_signs_with_new_key`
   (audit verify: `log_key_change_unsealed`).
5. The handover's checkpoint not verified under the bundle's key (`if false && (...)`):
   killed by `new_key_signature_fails_refused/reports_another_key_after_open` (install =
   nil, want `rotated_key_unavailable`), and by nothing else, as deviation 4 says.
6. The handover naming `b.Version + 1`: killed by `install_appends_seal_and_handover` ("the
   handover names v3 ..., want v2") and by `install_and_restart_signs_with_new_key` (audit
   verify: `log_key_handover_invalid`). The signer's restart in that leaf accepted the log:
   the signer's walk decodes the handover's body strictly, through tlog's leaf decoding
   (`checkBody`, internal/tlog/leaf.go), but does not compare its version and keys with the
   change before it; audit verify makes that comparison (as S6h made it).

**UNVERIFIED.**
- Only the software-style test backend installs a change: no TPM, PIV or agent backend, no
  real card or HSM (the plan's list).
- That the new key's handover signature at install proves the key opens at the next start
  on every backend (PIN or touch policy, an agent that forgets keys): the tests' backend
  holds every key it opened.
- A failure later in the transaction: `install_is_one_transaction` injects the failure at
  the signing of the handover's checkpoint; a failure after the signature check, or at
  COMMIT, is not injected, and that `logTx`'s reload then leaves the one-shot writer broken
  (the plan accepts it) holds by reading the code.
- `keyroster-signer doctor` run as a command after a real rotation: no command test builds
  one before S5 opens prepare to the log role; `generationFacts` and doctor's log and trust
  checks are tested directly.
- `openRotatedKey`'s custody mismatch (`ErrBundleKeys`): no test runs it. The algorithm
  and custody branch of `checkLogKeyChange` at install (a stored log generation whose
  algorithm or custody differs from the bundle's, `log_key_not_newer`) has no test of its
  own error name; `alg_or_custody_differs_refused` in internal/signer/logkey_test.go tests
  `checkStoredTrust`, not the install.
- On a log with two rotations written by real installs, no test passes a `--previous` from
  before the first change or the first seal: `two_rotations_ok`'s second install passes the
  checkpoint line of an export taken after the first handover.
- `install_previous_not_extended` has no leaf for a log-key change; the general check is
  tested in internal/signer/drain_test.go.

**Deviations.**
1. The two log rows of `TestInstallStillRefusesKeyChange` (internal/signer/logkey_test.go),
   `log_key_change_refused` and `log_key_change_with_previous_refused`, are removed in the
   RED commit; its two ops rows stay byte for byte and its doc comment speaks of ops only.
   They required every log-key change to be refused (`ErrBundleKeys`, "log key from
   generation 1 to generation 2"), the behaviour S6b replaces: without `--previous` the
   install is now refused `install_previous_required`, and with a valid `--previous` it
   installs. TestLogKeyRotationInstall covers both: `previous_missing_refused`, and the
   accepted installs (`install_and_restart_signs_with_new_key` and the others).
2. `doctor_replaced_log_generation_not_prepared` is in cmd/keyroster-signer/doctor_test.go
   (TestDoctorReplacedLogGeneration), not in TestLogKeyRotationInstall: `generationFacts`
   is in package main.
3. internal/doctor/doctor.go is outside the task's file list: only the doc comment of
   `GenerationFact` changed, to name the `replaced` state.
4. `new_key_signature_fails_refused` has two cases. In `signs_with_another_key` the note
   signer of internal/tlog already refuses a signature that does not verify under the key
   the signer reports, so the check under the bundle's key is not what refuses it;
   `reports_another_key_after_open` is the case only that check refuses, and it is the one
   that kills mutant 5.
5. Mutant 1 (the handover in a second transaction) is two lines, not one: the handover
   leaves the install's transaction and a second `logTx` runs it after COMMIT.
6. Mutant 3 is run in two forms (see Mutants): the writer keeps no old key of its own
   beside its note signer, so "signed by the old key" is the handover appended as
   `appendLocked` appends every other entry, and, narrower, its checkpoint signed by that
   note signer.

Changed lines (committed, against `feebea2`, before this record): 9 files, 775
insertions, 23 deletions; of them the two test files 554 and 5, the code 221 and 18.
go.mod and go.sum are unchanged.

**Final runs** (on 3270642's code, each alone). The plan's verify command: vet, gofmt and
the four named internal/signer tests passed, and so did the checkpoint grep gate; its full
`go test -race ./...` failed once in cmd/keyroster-signer,
`TestSignerRestartMixedBundle/tpm`, where doctor after retire-key reported
`clock_regression` (the wall clock 2 s behind the serial high-water mark), the known flake
class of deferred-items.md; that test changes no log key. It passed 5 runs of 5 alone
under `-race`. The separate `go test -race -count=1 -timeout 15m ./...` then passed in 36
packages, with 9 packages without tests and none failing. golangci-lint for GOOS linux,
windows and darwin: 0 issues each.

## S5: ca-rotate prepare --role log

Base: `b8a6e98137d0c98e6448d04fe588264d12c1c2b6` (origin/main, PR #143, which holds S1, S2,
S4, S3, S6a, S6h and S6b, and the docs change of PR #142). Branch `p03/13b-s5-prepare-log`.
Commits: RED 288511d, GREEN 1edb761, the record 70ae55f, then the further tests 4431f01
and this record's update.

**What changed.**
- **Prepare** (internal/signer/rotate.go). The exported `PrepareGeneration`, which the
  command calls, now checks its role with `checkGenerationRole`, as the internal
  `prepareGeneration` already did (S6b). A log generation gets the checks a CA role gets:
  the custody of log generation 1 (`rotation_custody_mismatch`), the next free slot (the
  `used` locations of every stored generation row go to the backend), `rotation_key_revoked`
  and the distinctness checks. Its row and `ca_generation` entry are written in one `logTx`,
  the entry signed by the log key in force.
- **The refusals**, all `rotation_role_not_supported`. `checkGenerationRole` (prepare) takes
  user, host, machine and log; ops is refused naming 03-13c only, an unknown role naming the
  four. `checkRotationRole` (retire-key) takes user, host and machine; ops is refused naming
  03-13c, and log with its own text: retire-key removes draining CA keys, and removing an
  earlier log key is 03-13d's.
- **The command** (cmd/keyroster-signer/rotate.go): the `ca-rotate` summary and the help of
  `prepare --role` name the log role; retire-key's help is unchanged. The output line and the
  prepare file are the ones a CA role gets (`role log generation <N> ...`).
- **The runbook**: the `rotation_role_not_supported` line of docs/runbooks/signer-install.md
  says what prepare and retire-key take, and its pin in TestSignerInstallSwitchFences
  (cmd/keyroster/runbook_test.go) changed with it, in the GREEN commit. In the record's
  update the prepare section also says what holds for `--role log` today (the ceremony step
  and the log-key procedure arrive with later parts of 03-13b; until then a prepared log
  generation is installed by nothing, cannot be removed, and on piv holds a shared
  generation slot), and the `rotation_key_revoked` line says prepare refuses such a key for
  role log too, the check being by key; both sentences are pinned in
  TestSignerInstallSwitchFences.
- docs/cli-reference.md: the `ca-rotate` text and the prepare `--role` row follow the help.

**Tests.**
- TestPrepareLogGeneration (new, internal/signer/rotate_test.go), through the exported
  `PrepareGeneration` and `RetireKeys`:
  - `prepare_log_records_generation_2`: log generation 2, custody software, the backend's
    location, one row and one `ca_generation` leaf naming it, whose checkpoint opens under
    log generation 1; a start afterwards still serves generation 1.
  - `prepare_log_after_rotation_records_generation_3`: after a log rotation installed
    (S6b's `rotate` helper) and log generation 1 removed from the backend, prepare records
    generation 3; its checkpoint opens under generation 2 and not under generation 1.
  - `prepare_log_twice_records_generations_2_and_3` (4431f01): two prepares with no install
    between record generations 2 and 3, both rows stored, the second entry's checkpoint
    opening under generation 1, the key in force, and not under generation 2.
  - `prepare_log_key_equal_root_refused`, `prepare_log_key_equal_admin_refused` and
    `prepare_log_key_equal_replaced_generation_refused` (4431f01): `--key` naming the root,
    an admin, or, after an installed log-key change, the replaced log generation 1, refused
    as TestPrepareGeneration's `key_equal_*` leaves assert (`ErrBundleKeys` naming the root
    key or the admin; `ErrKeySelection` naming stored generation 1 of log), nothing written.
  - `prepare_log_custody_mismatch_refused` (the `--key` path, a key of custody agent against
    generation 1's software) and `prepare_log_revoked_key_refused` (a key revoked by key
    through the running signer, as TestEmergencyPrepare does for user), each naming log and
    writing nothing.
  - `prepare_log_piv_takes_next_free_slot`: a test backend, `slotCard`, applying the piv
    backend's slot rule (the first of 87 to 95 that no `used` entry names); user generation
    2 takes 87, then log generation 2 takes 88, its provisioning call received `[87]` and its
    row records 88.
  - `prepare_ops_still_refused` (naming 03-13c and not log), `retire_key_log_refused`
    (after a rotation: naming 03-13d, nothing written, log generation 1 still held) and
    `retire_key_ops_refused` (naming 03-13c, nothing written).
- TestCARotatePrepareLog/`ca_rotate_prepare_role_log` (new,
  cmd/keyroster-signer/rotate_test.go): on the agent backend `ca-rotate prepare --role log
  --key` exits 0 and prints exactly the generation line and the prepare file line; the
  prepare file is log generation 2 of that key, custody agent; two log rows are stored;
  doctor exits 0, the signer starts, audit verify of export-log's export passes and counts
  one `ca_generation`; the help of `prepare` names the log role.
- Two earlier leaves pinned prepare's refusal of the log role, and each lost only that
  assertion in the RED commit (deviation 1); 4431f01 renamed the second, which now tests
  only RetireKeys, `retire_key_exported_still_refuses_log`, and corrected its failure text.

**RED** (288511d, run on b8a6e98's code). Failing on assertions, none on a build: every
leaf of TestPrepareLogGeneration but `retire_key_ops_refused` (prepare of log refused
`rotation_role_not_supported`; the ops text named log; retire-key of log named 03-13b, not
03-13d), and `ca_rotate_prepare_role_log` (exit 1). The plan marks three of them red; the
custody, revoked-key, slot, ops and retire-key-of-log leaves were red too, because they go
through the exported function or pin the new texts. `retire_key_ops_refused` passed before
the change, as it tests behaviour that stays.

**GREEN** (1edb761, no test changed but the runbook pin): every new leaf passes. The plan's
verify command (vet, gofmt and `go test -race` of internal/signer, cmd/keyroster-signer and
cmd/keyroster) failed once in cmd/keyroster, TestAgentLifetime ("ssh-agent did not create
.../agent.sock within 5 s", with the three packages running at once); that test passed
alone, and the verify command then passed (exit 0).

**Mutants** (on 1edb761, never committed; the sha256 of rotate.go equal before and after
each; each run is `-run` TestPrepareLogGeneration, TestPrepareGeneration and
TestRetireKey):
1. `PrepareGeneration` back on `checkRotationRole`: killed by
   `prepare_log_records_generation_2` and the four other `prepare_log_*` leaves.
2. `checkGenerationRole` accepting ops (`return nil` for ops): killed by
   `prepare_ops_still_refused` and `TestPrepareGeneration/role_ops_refused`.
3. `RetireKeys` on `checkGenerationRole`: killed by `retire_key_log_refused` (the refusal is
   then `no_draining_entry`) and `TestRetireKey/unsupported_role_refused`.
4. (on 4431f01's tests, the same way) The distinctness check skipped for role log only
   (`&& role != keystore.RoleLog` on `checkGenerationDistinct`'s refusal): killed by
   `prepare_log_key_equal_root_refused` and `prepare_log_key_equal_admin_refused` (prepare
   succeeds) and `prepare_log_key_equal_replaced_generation_refused` (the refusal is then the
   database's unique constraint on the key, not `ErrKeySelection`).

**UNVERIFIED.**
- `PrepareGeneration` driving the piv backend for role log, on a card or on the fake card:
  internal/signer's slot leaf uses the test backend `slotCard`. The piv backend's own
  allocation for log does run on the fake card, in a `piv,pivfake` build
  (internal/keystore/piv/piv_test.go, TestPIVGenerationAllocator/
  `ops_and_log_allocate_from_the_same_pool`: log generation 2 takes the slot after those
  recorded).
- The software and tpm backends creating a log generation from the command: the command
  test uses the agent backend with `--key`; internal/signer's tests use the provisioning
  test backend.
- No command-level test of `ca-rotate prepare --role ops`, of `ca-rotate retire-key --role
  log` or `--role ops`, or of an existing `--out` with `--role log`; those refusals are
  tested in internal/signer only, and the `--out` check is the one a CA role gets.
- `prepare_log_custody_mismatch_refused` cannot tell which generation 1 is compared: every
  fixture custody is software, so a check against another role's generation 1 would refuse
  the same way.
- A root ceremony and an install of a log key prepared by the command: the ceremony flag is
  S7's and the run end to end S8's.

**Deviations.**
1. Two existing leaves changed in the RED commit, each losing only its assertion that
   prepare refuses the log role: TestPrepareGeneration/`role_log_refused` (the role list of
   its loop drops log; `role_ops_refused` and `role_unknown_refused` stay), and
   TestLogKeyRotationInstall/`prepare_exported_still_refuses_log`
   (internal/signer/logkey_test.go, outside the task's file list), which kept its
   retire-key refusal and its nothing-written check and was renamed in 4431f01
   (`retire_key_exported_still_refuses_log`).
2. `prepare_log_piv_takes_next_free_slot` uses a test backend, not the fake card: that card
   builds only with the tags `piv,pivfake` and cgo, which internal/signer's tests do not
   use; in cmd/keyroster-signer only rotate_piv_test.go (outside the task's file list) is
   built that way, and the piv CI job runs only TestSignerRestartMixedBundle's piv leg
   there.

Changed lines (committed, against `b8a6e98`, before this record): 7 files, 281 insertions,
29 deletions; of them code 36 and 23, tests 242 and 5, the runbook 3 and 1. 4431f01 adds
tests 57 and 2. go.mod and go.sum are unchanged.

## S7: keyroster root sign --log-rotate

Base: `f301cc02ec38e7bf99c1f8ec3b6627f3c2980b8b` (origin/main, PR #144, which holds S1, S2,
S4, S3, S6a, S6h, S6b and S5). Branch `p03/13b-s7-log-rotate`. Commits: RED c99da47, GREEN
7d19b12, then this record.

**What changed.**
- **The flags** (cmd/keyroster/root.go). `--log-rotate FILE` takes the log key's prepare
  file, which `keyroster-signer ca-rotate prepare --role log` writes (S5), and
  `--log-rotate-fingerprint SHA256:...` that key's fingerprint as read from the signer
  console. The file's key, algorithm and custody go to the builder's log field
  (`SuccessorOptions.LogRotate`, S1), which derives the origin; the chain rule refuses a key
  the bundle in force holds.
- **The usage refusals**, exit 2, before any file is read: either flag without `--prev`
  (`--log-rotate and --log-rotate-fingerprint need --prev`, a line of its own beside the CA
  flags' one), the file without its fingerprint, the fingerprint without its file.
- **The file**, read in the successor branch beside the CA flags' files, before the bundle in
  force is read and before anything is written or signed: a file the reader refuses is exit 1;
  a fingerprint that is not the file's key is `log_rotate_fingerprint_mismatch` (exit 1),
  naming the flag's value, the file and the fingerprint of the file's key.
- **The roles** (cmd/keyroster/canext.go). The strict reading of a prepare file (size,
  canonical JSON, generation at least 2, a canonical key of type alg, a custody) is now
  `parsePrepareFile` and `readPrepareFile`, shared by the CA reader and the new log reader;
  each passes its own role check, run where the CA reader checked the role before.
  `parseLogRotateFile` takes role log only: a CA role's file is refused naming its role and
  `--ca-next` or `--ca-emergency`, an ops file naming 03-13c, any other role naming log.
  `parseCANextFile` keeps the CA roles only, with the same checks and texts as before.
- **Combined ceremonies.** The flag combines with the CA flags; advising one role per ceremony
  is the runbook's (S8).
- **The output.** No new line: S2's `Log key change: ` line shows `CHANGED` with the old and new
  fingerprints and the new origin, and the ops line `Ops key change: unchanged`. Two goldens
  are added and none changed.
- docs/cli-reference.md: the usage line, the two flags with their help text, and one sentence
  naming `log_rotate_fingerprint_mismatch`.

**Tests.**
- TestRootSignLogRotate (new, cmd/keyroster/root_test.go), on the golden fixture (agent
  roots). Each refusal runs with a wrong confirmation, so that a refusal that did not happen
  would stop at the prompt after the out-dir was written:
  - `log_rotate_fingerprint_mismatch`: exit 1, the whole refusal text, the out-dir absent.
  - `log_rotate_needs_fingerprint`, `log_rotate_fingerprint_without_file`: exit 2 with their
    texts, the out-dir absent.
  - `log_rotate_needs_prev`: an otherwise complete genesis argument set with both flags, with
    the file alone and with the fingerprint alone: exit 2 with the needs-`--prev` text,
    nothing written.
  - `log_rotate_file_of_ca_role_refused` (user, host and machine files, each with its right
    fingerprint) and `log_rotate_file_of_ops_role_refused`: exit 1 with the role's text, the
    out-dir absent.
  - `log_rotate_with_ca_next_ok`: `--ca-next user` and `--log-rotate` in one ceremony. Root A
    signs; root B without the log flags is refused (`refusing to sign a different bundle`) and
    writes no signature; root B with them signs; trust verify `--prev` passes. Both outputs
    hold the CA line, the `CHANGED` log line with the old and new fingerprints and the
    origin, and the unchanged ops line; the successor's log entry is the file's key, alg,
    custody and the derived origin, and its ops key the one in force.
- TestCeremonyGolden/`successor_log_rotate` (new leaves `root_sign` and `trust_verify`): the two
  new goldens, generated with `-run` on this group only; each leaf also asserts the
  `Log key change: CHANGED ` line, `Ops key change: unchanged` and `CA entries: unchanged`.
  Against `successor_unchanged`'s goldens they differ in the log-key change line, the
  summary's log key line and the bundle hash only.
- TestCANextParserStaysCAOnly/`log_file_refused` (new, cmd/keyroster/canext_test.go):
  `parseCANextFile` refuses a log prepare file with its own text.

**RED** (c99da47, run on f301cc0's code). Failing on assertions, none on a build (the tests
use only helpers that exist at the base; the prepare files are written with `caPrepareFile`,
which takes any role): the seven TestRootSignLogRotate leaves and
TestCeremonyGolden/`successor_log_rotate`, each refused with exit 2 `flag provided but not
defined: -log-rotate` where it wanted another exit code or text.
TestCANextParserStaysCAOnly/`log_file_refused` passed before the change: it guards behaviour
that stays, now that the CA reader shares its parsing with the log reader.

**GREEN** (7d19b12, no test changed). Every new leaf and every existing one passes. The plan's
verify command (vet, gofmt and `go test -race` of cmd/keyroster, then exactly two goldens
added and no golden of f301cc0 changed) exited 0.

**Mutants** (on 7d19b12, never committed; the sha256 of root.go and canext.go equal to the
committed files after each):
1. The fingerprint comparison skipped (root.go, `false && got != want`): killed by
   `log_rotate_fingerprint_mismatch` (the run reaches the prompt: exit 1 without the refusal
   text).
2. A CA role's file accepted by `--log-rotate` (canext.go, the CA-role case returns nil):
   killed by `log_rotate_file_of_ca_role_refused`.
3. The CA parser accepting role log (canext.go, `&& role != logRole` on `parseCANextFile`'s
   role check): killed by TestCANextParserStaysCAOnly/`log_file_refused`.

**UNVERIFIED.**
- A prepare file written by the signer's own `ca-rotate prepare --role log`, taken through
  root sign, an install and a restart: the tests write the bytes the signer's writer writes
  (the CA prepare file's bytes are pinned on both sides; the log file differs only in its
  role); the run end to end is S8's.
- The log reader on a link, a directory or an oversize file: it is the CA flags'
  `readPrepareFile`, whose checks TestReadCANextFile covers through `readCANextFile` only.
- A log prepare file of generation 1, not canonical, or whose alg is not its key's type,
  through `--log-rotate`: those shared checks are tested through the CA parser
  (TestParseCANextFile) only.
- The builder refusing the log key in force, or another key of the bundle, through
  `--log-rotate`: tested on the builder (S1, TestBuildSuccessorLogRotate), not through the
  command.

**Deviations.**
1. The co-signer refusal (`... does not match <inputs>; refusing to sign a different bundle`)
   does not name `--log-rotate` and `--log-rotate-fingerprint` among the inputs it lists.
   Naming them would change the list that three existing assertions pin word for word
   (`successorInputs` in root_test.go), and every existing test stays unchanged. The refusal
   itself holds and is tested (`log_rotate_with_ca_next_ok`); a comment at the list says so.
2. The role refusals are exit 1, as the CA reader's refusal of a file's role is. `--ca-next`'s
   slip between the flag's role and the file's is exit 2, but `--log-rotate` names no role.
3. docs/cli-reference.md, this summary, ROADMAP.md and STATE.md are outside the task's file
   list; the slice's brief puts them in this slice.

Changed lines (committed, against `f301cc0`, before this record): code 2 files, 117
insertions and 25 deletions; tests 3 files, 179 insertions; goldens 2 new files, 71 lines.
go.mod and go.sum are unchanged.

## S8: end to end, revoke recover across a rotation, and the runbook

Base: `678d6cb86c43939d6e8c76f1c1aec571c6610430` (origin/main, PR #146, which holds S1 to
S7). Branch `p03/13b-s8-e2e-runbook`. Commits: RED baaaab4, GREEN 81003b3, a second pin 88c1ab8 with its
sentence aa73cf1, the record 714e44e, then a fix round of the runbook text: its pins 3227066,
its text ff5e14d, and this record.

**What changed.** No production code.
- **TestLogKeyRotation** (test/e2e/key_rotation_test.go, tags `e2e e2ekeyrotation`) rotates
  the log key with the real binaries, reusing the key-rotation helpers and the `--previous`
  install of the switch: a signer and an issue; E1, the export taken first; `ca-rotate prepare
  --role log` of generation 2 with the signer stopped; `root sign --log-rotate`, refused first
  with a wrong `--log-rotate-fingerprint` (`log_rotate_fingerprint_mismatch`, no out-dir), then
  signed, root sign and trust verify each printing `Log key change: CHANGED <old> -> <new>`,
  `Ops key change: unchanged` and `CA entries: unchanged`; the install refused without
  `--previous` (`install_previous_required`) and accepted with E1, its `log` line naming the new
  key; a start, an issue and E2. E2 holds bundle v2's `bundle_install` followed by
  `log_key_handover`, its checkpoint line carries one seal, of the old key's origin and of the
  size that first covers the install, and its final checkpoint has the new origin. audit verify
  of E2 with and without `--previous E1` exits 0 naming trust bundle v2 and
  `checkpoint signed by: <generation 2> (the log key of the trust bundle in force)`. A second
  restart, an issue, and the export after it verifies with `--previous E2`.
- **The lane** (.github/workflows/e2e.yml, `e2e-keyrotation`): the `-run` list and the PASS
  loop name `TestEmergencyCARotation|TestLogKeyRotation`. No job, matrix, check or timeout
  changed.
- **TestRevokeRecoverLogRotation** (cmd/keyroster/recover_test.go). The log builder of the
  recover tests learns a log-key change as install-bundle writes it (the `ca_generation` entry,
  the root-signed successor's `bundle_install`, the `log_key_handover`), signs each checkpoint
  under the size rule and exports the seals as export-log does.
  `recover_across_log_rotation`: a restored export under the old key and a saved one under the
  new key with its seal pass the prefix rule, and the request carries the lost certificates on
  both sides of the change. `recover_fork_across_rotation_refused`: a fork of the restored
  export, which verifies on its own, is refused `recovery_fork` with no request written. The
  tests stop where the request is written; applying it to a signer that holds the bundle from
  before the change is 03-13d's lost-bundle case, and the runbook says stop.
- **The runbooks.** docs/runbooks/ca-rotation.md gains "Rotating the log key":
  - **Step 1, the export first.** A new export is always taken before the prepare and verified;
    where an earlier off-box export exists, it is also verified with `--previous` against that
    one. The text says what the export proves: it anchors the log from step 1 to the install, and
    without an earlier off-box export nothing vouches for the log before step 1. An export taken
    at or after the install attempt is no anchor.
  - **The prepare.** The prepare file is `log-g<N>.json`, and prepare always takes the
    generation above the highest one stored, also after a burned bundle. `--out` refuses an
    existing file. The newest prepared generation's file is tied to the ceremony by the
    fingerprint read from the console.
  - **The ceremony** reads a list that includes both key lines.
  - **The install** uses `--previous`. Each refusal says whether the bundle stays usable (a
    missing or wrong `--previous`), is burned (`log_key_not_newer` at the install,
    `rotated_key_unavailable`), or the operator stops (`install_previous_not_extended`,
    `bundle_key_unavailable` for the key in force, and the three log refusals of the walk,
    `log_ends_at_seal`, `logged_bundles_not_chained` and the walk's `log_key_not_newer`).
    The two `log_key_not_newer` are told apart by their messages, and the signer is started
    again only after a refusal that is not a stop.
  - **After the install.** The export taken after the seal is kept off the box as the next
    `--previous`.
  - **Rules and limits.** The advice against a CA change in the same successor. The old key
    must open. Nothing undoes a change but a new prepare and ceremony. A lost log key in force
    has no way out in this version.
  - **The auditor's reading.** How the auditor reads `checkpoint signed by:`. export-log
    reads the database as it is, so an export that ends at a change comes from a cut copy, a
    fork, or a database no honest signer wrote. export-log carries every seal, and none is
    removed.

  docs/runbooks/signer-install.md:
  - **New section "Install a log-key change".** It names `bundle_key_unavailable`,
    `rotated_key_unavailable`, `log_key_not_newer` (telling the walk's message from the
    install's), `log_ends_at_seal` and `logged_bundles_not_chained`, with what the operator does.
    For a rewritten database: keep it, compare it with the newest off-box export, and restore
    from a backup taken after that export and after the last log-key change.
  - **The restore warning** says what a restore brings back. From before a CA switch, the old
    CA key becomes the active key again. From before a log-key change, the old log key becomes
    the key in force again, a restore that is not covered (03-13d).
  - **The prepare section** points at the procedure instead of saying that nothing installs a
    prepared log generation.

  The ceremony transcript template gains the log-key row.
- docs/adr/0012: "Built today" and the Consequences bullet on the advice describe what exists
  now. The bullet cites `log_rotate_with_ca_next_ok` for the combined successor `root sign`
  builds. docs/cli-reference.md: the `install-bundle --previous` help, which the code's help had
  extended in S6b, now matches it.

**Tests.**
- TestLogKeyRotationRunbook (new, cmd/keyroster/runbook_test.go):
  - one leaf per new sentence and refusal name of the two runbooks;
  - the prepare section's old sentences absent;
  - after the fix round, the action half of each refusal pinned, and the sentences it replaced
    absent (`corrected_sentences_gone`);
  - the restore warning's text on the keys a restore brings back (`restore_warning_keys`, read
    without the blockquote markers).
- TestCARotationSwitchRunbook: `exports_leave_the_box` counts three exports in ca-rotation.md,
  the log-key rotation's step 1 being the third.
- TestRootCeremonyPolicyChecks: the new `log_rotate_sign` window carries every successor
  check plus both key lines and the fingerprint refusal; the transcript window the log-key row;
  the output prefixes `Log key change: CHANGED ` and `Ops key change: unchanged`.
- TestCARotationInstallBlocks: the log-key install block, five files, `--previous` on the
  copied export from the medium.
- TestSignerInstallSwitchFences: the prepare pin names the sentence that replaces "installed by
  nothing".

**RED** (baaaab4 run with the runbook text of 678d6cb, 88c1ab8 with that of 81003b3). Failing
on assertions, none on a build: the 42 TestLogKeyRotationRunbook leaves, TestRootCeremonyPolicyChecks'
`log_rotate_sign`, `transcript_template` and `output_prefixes`, TestCARotationInstallBlocks'
`rotating_the_log_key`, TestSignerInstallSwitchFences, and `prepare_newest_generation`. The two
recover leaves passed before any change: the slice adds no code, and the mutants below show
that they fail when the behaviour they guard goes.

**GREEN** (81003b3 and aa73cf1, no test changed). Each part of the plan's verify command
passed, with its e2e loop run inside a namespace wrapper that gives the test a private
`/etc/hosts` naming `keyroster.localhost`, because that name does not resolve in the local
WSL; the `-race` run of cmd/keyroster and the two workflow greps ran as written outside it.
go test times:

| OpenSSH | TestEmergencyCARotation | TestLogKeyRotation | package |
|---|---|---|---|
| 9.5p1 | 76.22 s | 0.64 s | 99.06 s |
| 10.5p1 | 76.95 s | 0.59 s | 137.30 s |

TestLogKeyRotation is short because it runs no sshd, server or host agent: its steps are the
signer, the ceremony tools and audit verify.

**Mutants** (never committed; each file's sha256 equal to the committed one after each):
1. export-log's seals dropped (internal/audit/export.go, `_, err = seals(...)`): killed by
   TestLogKeyRotation at step 5 (`E2's checkpoint line carries 0 seals`), through the e2e loop
   in the wrapper on 9.5p1.
2. audit verify opening `--previous` under the final log key instead of the size rule's
   (internal/audit/verify.go, `logKeys[len(logKeys)-1:].open`): killed by
   `recover_across_log_rotation` (`recovery_fork`, the restored checkpoint not signed by the new
   key).
3. revoke recover's prefix check without `Previous` (cmd/keyroster/recover.go): killed by
   `recover_fork_across_rotation_refused` (exit 0 and a request written).
4. The runbook pins, in one run: the no-seal-removed clause cut, `log_ends_at_seal` renamed in
   signer-install.md, the transcript row removed, and the newest-generation sentence removed,
   killed by `every_seal_carried`, `si_log_ends_at_seal`, `transcript_template` and
   `prepare_newest_generation` respectively.
5. The fix round's pins, 28 document mutants, one run each, each file restored byte for byte.
   - Removing or reverting each new or tightened sentence killed its own leaf. The leaves
     include:
     - `refusal_restart` with its exception list removed;
     - `refusal_previous_not_extended` with its restore action removed;
     - `refusal_burned` with "prepare again" removed;
     - `export_keep_step1`.
   - Reverting a replaced sentence also killed `corrected_sentences_gone`.
   - Putting back "If there is none, take one now" killed `corrected_sentences_gone`.
   - Dropping step 1's export block killed `exports_leave_the_box` (2 exports, want 3).

   The fix round's RED (3227066) ran against the text of 714e44e and failed on assertions only:
   26 TestLogKeyRotationRunbook leaves. `export_keep_step1` passed, because its sentence was
   already there.

**UNVERIFIED and not covered.**
- A log-key rotation on the TPM and PIV backends end to end (the e2e test runs the agent
  backend), and on any real signer host.
- The lost-bundle case: a recovery request across a change applied to a signer that holds the
  bundle from before it (03-13d).
- A lost log key in force: there is no way out in this version (03-13d).
- With more than one log generation prepared, the install accepts a successor naming any of
  them above the one in force; the runbook tells the operator to use the newest one's file,
  and nothing in the code enforces that.
- A restore from before a log-key change: the old log key stays in the backend (retire-key
  refuses role log), so the restored signer would serve with it. This is by reading the code;
  no test starts a signer on such a database. The runbook says stop and escalate (03-13d).
- That a bundle refused `install_previous_invalid` installs afterwards with the right export
  is by reading the code (nothing is written before the refusal). The e2e test shows it for
  `install_previous_required` only.
- A successor that combines a log rotation with a CA switch, and the install of any combined
  successor on a signer: no test runs either.
- Both CI lanes' PASS lines for TestLogKeyRotation: they run on the pull request.

Changed lines (committed, against `678d6cb`, before the fix round's record): tests 3 files,
582 insertions and 13 deletions; workflow 1 file, 2 and 2; runbooks 3 files, 356 insertions
and 8 deletions. go.mod and go.sum are unchanged.

## The plan as built

03-13b built the root-signed rotation of the log key (D-14): the chain rule for the ops and
log entries, the ceremony's log and ops lines and `root sign --log-rotate`, `ca-rotate prepare
--role log`, install-bundle's change sealed by the old key and taken over by the new one in one
transaction (leaf kind 17), the signer's walks and audit verify across changes under the size
rule with every seal demanded, export-log's seals, an end-to-end test in the `e2e-keyrotation`
lane, and the runbook procedure. KEY-08 stays pending until 03-13c, the ops key's rotation.
The lost-bundle case after a rotation and the removal of earlier log keys are 03-13d's.
