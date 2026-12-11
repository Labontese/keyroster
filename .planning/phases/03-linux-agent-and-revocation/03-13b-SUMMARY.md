---
phase: 03-linux-agent-and-revocation
plan: 13b
subsystem: trust
tags: [log-key-rotation, chain-rule, key-rotation, signer]
status: in-progress
requires: [03-13]
provides: [checkOnlineKeyTransitions in the chain rule for the ops and log entries, SuccessorOptions.LogRotate in BuildSuccessor, LogKeyLine and OpsKeyLine in the successor ceremony output, the signer's ops and log keys resolved from the stored generations of the bundle in force (keyInForce, openOnlineKey, LogKeyInForce)]
affects: [03-13c, 03-13d]
requirements-completed: []
actuals:
  tasks: 3         # S1, S2 and S4 of 8
  commits: 8       # git rev-list --count 4baf21e..HEAD on the S4 branch with this record: S1 and S2 as merged, S4's five commits and this record
plan_head_before: 4baf21e5be6ec7d69afc6f46571ead6e6a5c0162
---

# Phase 03 Plan 13b: the log-key rotation Summary

The plan runs in eight slices, one pull request each, merged in the order S1, S2, S4, S3,
S6, S5, S7, S8 (see the plan). 03-13b stays open until S8.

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
