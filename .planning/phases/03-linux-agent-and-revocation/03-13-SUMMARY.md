---
phase: 03-linux-agent-and-revocation
plan: 13
subsystem: trust
tags: [ca-rotation, emergency, revocation, chain-rule, ceremony]
status: complete
requires: [03-12g]
provides: [checkRoleEmergency in the CA chain rule, trust.CAEmergency and BuildSuccessor's emergency, keyroster root sign --ca-emergency and --ca-emergency-fingerprint, the EMERGENCY marks of the CA-change lines and four goldens, krl.UnrevocableKeys and signerdb CAGenerationsTx, the revocation by key of a retired or draining CA key in the signer, audit and the CLI, rotation_key_revoked in prepare and audit, cert.HostCertRecent with the signing key, trust.CAKeyTrustedAt for the window of a carried host certificate, TestEmergencyCARotation and the e2e-keyrotation lane, the emergency section of ca-rotation.md and the other runbooks' texts with their pins, the early texts of 03-13b, 03-13c and 03-13d]
affects: [03-13b, 03-13c, 03-13d, 03-14, 03-15, 03-16]
requirements-completed: []
actuals:
  tokens: 185552    # chars/4 over the realized diff against BASE with this record
  tasks: 10        # Tasks 1, 2, 3, 3b, 3c, 4 and 5, Task 6 up to the PR, its CI on P6's head and its record, and the second and third rounds on the open PR; Task 7 is the owner's merge
  commits: 27      # git rev-list --count cf6907c..HEAD with this record: R2, G2, R3, G3, R3b, G3b, R3c, G3c, C4, R5, W5, P6, the first record, RA, GA, RB, GB, TC, TE, RD, WD, the second record, RE, GE, RF, WF and this record
plan_head_before: cf6907c6f33fb2dd7644264913e8153f29b20d17
---

plan file size: 322074 bytes
plan file sha256: fb142956a4f58d66ce692de3e3b11796d271f984b69c7293ba1f91cc6fdbd222

# Phase 03 Plan 13: emergency replacement of a compromised CA key Summary

One root ceremony now replaces a compromised CA key of any role: `keyroster root sign
--ca-emergency ROLE` promotes the role's next key, and `--ca-emergency ROLE=FILE` with the
mandatory `--ca-emergency-fingerprint` makes a freshly prepared key active. The chain rule of
every verifier accepts exactly that shape (the active entry retired with no drain, one entry
active, every other entry of the role retired), and root sign and trust verify mark the
retired line `EMERGENCY`. One admin can then revoke a retired or draining CA key by key
(`krl.UnrevocableKeys`, in the signer and audit verify); active and next CA keys, the ops,
log and root keys, and a prepared CA key the bundle does not name retired or draining stay
refused, and `ca-rotate prepare` refuses a key the KRL already revokes by key
(`rotation_key_revoked`). After a change of the host CA key a host gets a certificate of the
new key at once (`cert.HostCertRecent`), in the signer and audit, with the agent unchanged,
unless a revocation recovery carried its latest certificate and the bundle in force still
trusts the key that signed it (the third round on the open PR, below); and audit verify
requires a recorded generation for every active CA entry above generation 1 (the second round
on the open PR, below).
TestEmergencyCARotation runs in a new `e2e-keyrotation` lane on OpenSSH 9.5p1 and 10.5p1,
and ca-rotation.md gains the section "Emergency: a CA key is compromised", with the other
runbooks' hand-offs, the new text pinned by tests. The plan's text, the early texts of 03-13b,
03-13c and 03-13d, and the wave shift of 03-14 to 03-16 are published with it.

## Task 1 (session 1)

BASE: cf6907c6f33fb2dd7644264913e8153f29b20d17. origin/main after `git fetch origin`:
cf6907c6f33fb2dd7644264913e8153f29b20d17 (equal to BASE).

Moves since BASE: `git log --oneline cf6907c6f33fb2dd7644264913e8153f29b20d17..origin/main`
printed nothing; there is no move for the guard to let through.

Branch: `p03/13-emergency-ca-replacement` already existed at dispatch, pointing at origin/main
(cf6907c), with no upstream; the plan's Branch rule covers that case, so it was verified and
nothing was created. The placed plan file is a modified file in the working tree.

The ten checks of Task 1's verify block, in order, each extracted byte for byte from its plan line
(lines 824 to 842) into a file outside the repository and run with `bash <file>` from the
repository's root (the `D=` placeholder of the first set to the dispatch's sha256 of that
session, the text before deviation 11's one-byte change; the sixth run with
`OWNER_DENY_CS` and `OWNER_DENY_CI` naming the owner's private pattern files):

| Check | Plan line | Exit | Output |
|---|---|---|---|
| plan file, main's old text, no SUMMARY or early plan on main, 03-12g's SUMMARY on main | 824 | 0 | none |
| stop guard and later waves | 826 | 0 | none (the log since BASE is empty) |
| ROADMAP and STATE base values | 828 | 0 | `stopped_at: "Completed 03-12g-PLAN.md (PR #120)"` |
| ruleset and e2e.yml | 830 | 0 | none |
| WSL builds and tools | 832 | 0 | none |
| the owner's private pattern files | 834 | 0 | none |
| anchors and new names | 836 | 0 | none |
| free mutant and threat IDs | 838 | 0 | none |
| working tree equals origin/main under the read paths | 840 | 0 | none |
| lane gate on main's push run of BASE | 842 | 0 | `e2e-rotation (9.5p1): go test 679.175 s`, `e2e-rotation (10.5p1): go test 674.868 s`, `e2e-keyrotation (9.5p1): no lines` |

Base values as read on origin/main (the third check asserts each; Task 6 starts from them):

- ROADMAP: `**Plans:** 41/45 plans executed in 44 waves.`; `| 3. Linux Agent and Revocation | 41/45 |`;
  `- [ ] 03-13-PLAN.md — Log-key and ops-key rotation, emergency CA replacement`; the four lines
  `**Wave 41** *(blocked on Wave 40 completion)*` to `**Wave 44** *(blocked on Wave 43 completion)*`
  once each; no `**Wave 45**`; 45 rows `- [.] 03-`.
- STATE: `stopped_at: "Completed 03-12g-PLAN.md (PR #120)"` (one line), `  total_plans: 80`,
  `  completed_plans: 76`, `Plan: 41 of 45`; `last_updated: "2026-11-23T20:26:05.108Z"` and
  `state_head: 1c2c3e0450804d8ee26922df08684765b9e07223` as "Gate base values at cf6907c" quotes
  them (not asserted by the check).
- Ruleset: 30 contexts; CONTRIBUTING.md `requires these 30 checks`; e2e.yml 181 lines, no
  `e2e-keyrotation`, the rotation `-run` list once, two `-count=1 -timeout 20m -v` lines.

The long lines of the plan were read whole from a copy folded at 1400 characters, made by a few
lines of Python that read the file in binary mode (the same result as `sed -n '<N>p' | fold -w
1400`); every command was run from its extracted bytes, never retyped.

test-time base: keyroster=327.025 signer=472.066 audit=105.950 at=1796792945

(Re-measured in Task 6's session, because session 1's base, keyroster=368.404 signer=490.677
audit=96.007 at=1796620272, was more than 24 hours old: the same command on origin/main
(cf6907c, equal to BASE) in a detached worktree outside the repository, in the background with
nothing else running in WSL, exit 0. The `at` value is the epoch second at the start of the run;
it ended at 1796705067. WSL's boot id was the same before and after it, and the same as for the
delta and full gates below.)

## Task 2 (session 1): the tracer

### Commits

| Step | SHA | Subject |
|---|---|---|
| R2 | 53dbf4c5049db26e606c26ca1aaf8d8cc3aad60f | `test(03-13): pin the emergency CA replacement in the chain rule and the ceremony` |
| G2 | c899416d386e0fd1d383d7be62d9f92841ce9665 | `feat(trust): replace a compromised CA key in one root ceremony` |

Both are signed, authored as the owner, and staged by path. Every staged file's `git diff --cached`
was read in full before each commit, and the staged-lines scan exited 0 before each.

### R2 and its RED

R2 changes the 11 files of the plan's list and nothing else. It adds declarations only: the
`checkRoleEmergency` stub, `CAEmergency` and its `SuccessorOptions` field, the two root sign flags
(their values not yet used), and `parseCAChanges`'s two new parameters. Everything else is tests.

The RED is plan line 879's command, extracted byte for byte, with `R2=<the SHA of R2>` set to R2's
SHA. One addition was made: before the command's closing `rm -rf "$W"`, a `cp` of its log to a file
outside the repository, so that the failures could be counted afterwards. The addition does not
change the command's verdict. It ran in a detached worktree at R2 and exited 0, with no build or
setup failure, no panic, no skip and no timeout.

- `--- FAIL:` lines: 52 (parents included). The plan's named failures are all among them. Every
  other one is a new R2 leaf, or a leaf whose pin R2 changes by the plan's dictation
  (`successorInputs`, the `--ca-pubkeys` text and the need-`--prev` text):
  TestRootSignSuccessor/`rerun_signs_only_missing`, `ca_next_signs_and_verifies`,
  `ca_pubkeys_with_prev_refused` and `ca_flags_need_prev`.
- The controls passed: `emergency_removes_entry_refused`, `emergency_trigger_changed_key_refused`,
  `emergency_trigger_changed_custody_refused`, `draining_to_retired_refused`,
  `switch_retires_earlier_draining_refused`, `abort_next_ok`, TestCeremonyGolden/`successor_ca_abort/root_sign`
  and `successor_ca_switch/trust_verify`, FuzzCATransitions `seed#0` and `seed#7`, and
  TestParseCAChangesSwitch. FuzzCATransitions `seed#8` and `seed#9` failed, as dictated.
- Outside the RED's `-run` list, the dictated `successorInputs` pin also failed
  TestRootSignSwitchFlags/`repeat_with_another_allowance_refused` at R2 (seen in a run of the R2
  tree before the commit). It passes at G2.

### G2

G2 builds "The rule, the builder and the ceremony": the emergency branch and its comment bullet
in castate.go, the builder and its comment in successor.go, the two suffixes in cachanges.go, the
flags, usage texts and fingerprint check in canext.go and root.go, and the three changed root.go
texts. It changes no test. Two guards in G2 cannot be reached in unmutated code: `if active >= 0`
in `checkRoleEmergency` and `if promote >= 0` in BuildSuccessor's apply loop. They are there so
that M531, M540 and M590 die by an assertion, never by an index panic.

The four new goldens hold exactly the dictated CA-change lines:

- `successor_ca_emergency_fresh.{root_sign,trust_verify}.golden`:
  `CA user gen 1 SHA256:UldozjhLRtMxFfVP9NKV++9jn3fXpWdh/Z6cBNjeyeg: active -> retired; EMERGENCY: retired without a drain`
  then `CA user gen 2 SHA256:/IOzXQlPE0KazWYL6P2934TM/0zU3Xn7KJQODwX4v6Q: none -> active`;
- `successor_ca_emergency_next.{root_sign,trust_verify}.golden`: the same first line, then
  `CA user gen 2 SHA256:/IOzXQlPE0KazWYL6P2934TM/0zU3Xn7KJQODwX4v6Q: next -> active`.

Each was read in full. After `-update-golden`, `git status` listed exactly these four as untracked,
and `git diff --quiet BASE -- cmd/keyroster/testdata/ceremony/` held for the 16 goldens of BASE.

Runs at G2. Each go command ran in WSL through `scripts/linux.sh` from the repository's root.

- The 60 s fuzz run before the commit
  (`go test -run "^$" -fuzz "^FuzzCATransitions$" -fuzztime 60s ./internal/trust/`): exit 0,
  last line `ok  	github.com/Labontese/keyroster/internal/trust	60.748s`. No file appeared
  under `internal/trust/testdata`.
- golangci-lint, `$HOME/go/bin/golangci-lint run ./...` under GOOS linux, windows and darwin,
  on the content as committed: `0 issues.` and exit 0 for each of the three.
- Verify command of plan line 881, byte for byte: exit 0. It printed these `ok` lines:
  - the `-race` tests: `internal/trust 2.883s`, `internal/rootceremony 26.005s`,
    `cmd/keyroster 281.688s`;
  - its fuzz run: `fuzz: elapsed: 1m0s, execs: 870232`, then `ok ... internal/trust 60.433s`.

  `internal/trust/testdata` stayed clean, the golden-line checks held, and `EMERGENCY` occurs in
  exactly four tracked goldens.
- Verify command of plan line 877, with R2's and G2's SHAs filled in: exit 0. It checks that G2's
  parent is R2 and R2's file list. It also checks that G2 changes no test, adds only the four
  goldens, and leaves the 16 goldens of BASE unchanged.

### Mutants M530 to M545 and M584 to M592

Each mutant was one replacement, and the script asserted that its original text occurred exactly
once in the file before applying it.

Each mutant then went through the same steps:
1. `go vet` of the package (exit 0 for all 25).
2. The group's command:
   `bash scripts/linux.sh 'exec 2>&1; go test -count=1 -timeout 5m -v -run "<pattern>" <package>'`.
3. `git checkout -- <file>`.
4. A sha256 check of the restored file against its value before the mutant (equal for all 25).
5. `git status --short -- cmd internal test docs .github` (empty for all 25).

Each group's command was first run unmutated:

| Group | Unmutated run | Result |
|---|---|---|
| the rule | `^TestCATransitions$` in `./internal/trust/` | exit 0, 62 PASS |
| the builder | `^TestBuildSuccessorCAEmergency$` in `./internal/trust/` | exit 0, 9 PASS |
| the display | `^TestCAChanges$` in `./internal/rootceremony/` | exit 0, 14 PASS |
| root sign | `^TestRootSignSuccessor$` in `./cmd/keyroster/` | exit 0, 39 PASS |

Every mutant was killed by assertion failures, with go test exit 1. No mutant had a build failure,
setup failure, skip, panic or timeout.

| Mutant | Replacement | Killed by (every failing leaf) |
|---|---|---|
| M530 | the trigger `if slices.Contains(after, retired) {` becomes `if false && (slices.Contains(after, retired)) {` | TestCATransitions/`emergency_fresh_ok` and the other 16 leaves R2's RED named in TestCATransitions |
| M531 | `if actives != 1 {` becomes `if false && actives != 1 {` | `abort_active_refused` (gen 2, step 4's reason), `emergency_two_active_refused` (gen 3, step 5's reason) |
| M532 | step 3 `if old.State != "next" \|\| cur != want {` becomes `if false && (...) {` | `emergency_promotes_retired_refused`, `emergency_promotes_draining_refused`, `emergency_next_changes_key_refused` |
| M533 | step 4 also accepts prev's next entry unchanged | `emergency_keeps_next_refused` |
| M534 | step 2's removed-entry check prefixed `false &&` | `emergency_removes_entry_refused` (its reason is then step 4's, at gen 1) |
| M535 | `if false && e.Generation <= maxGen {` | `emergency_fresh_not_above_refused` |
| M536 | `if false && prevKeys[key] {` | `emergency_fresh_prev_key_refused` |
| M537 | `if false && added[key] {` (the key still recorded) | `emergency_fresh_key_twice_refused` |
| M538 | `if false && j != active {` | `emergency_adds_next_refused` |
| M539 | `for _, em := range o.CAEmergency[:0] {` (the apply loop) | TestBuildSuccessorCAEmergency/`fresh_ok`, `next_ok`, `retires_draining_and_next_ok` |
| M540 | `case false && em.Fresh == nil && roleEntry(...) < 0:` | `promote_without_next_refused` |
| M541 | `case false && other:` | `also_in_ca_next_refused` |
| M542 | `changes.emergencyFP[role]; false && got != want {` | TestRootSignSuccessor/`ca_emergency_fingerprint_mismatch` |
| M543 | `c.emergencyFP[role]; false && !ok {` | `ca_emergency_file_needs_fingerprint` |
| M544 | `w.WriteString("; EMERGENCY: retired without a drain")` becomes `w.WriteString("")` | TestCAChanges/`emergency_fresh`, `emergency_next`, `emergency_retires_draining` |
| M545 | the draining suffix's `w.WriteString(...)` becomes `_ = old.TrustedUntil` | TestCAChanges/`emergency_retires_draining` |
| M584 | `+len(caEmergency)+len(caEmergencyFP)` removed from the need-`--prev` condition | `ca_emergency_needs_prev` |
| M585 | the trigger compares role, generation and state only (`slices.ContainsFunc`) | `emergency_trigger_changed_key_refused`, `emergency_trigger_changed_custody_refused` |
| M586 | step 3 becomes `if old.State != "next" {` (by generation only) | `emergency_next_changes_key_refused` |
| M587 | `if false && c.emergency[role] == "" {` | `ca_emergency_fingerprint_without_file` |
| M588 | `if false && e.rest == "" && strings.Contains(v, "=") {` | `ca_emergency_bad_form` |
| M589 | `note(e.role)` becomes `_ = e` | `ca_emergency_and_ca_next_same_role` |
| M590 | `case false && slices.ContainsFunc(o.CAEmergency[:i], ...):` | `named_twice_refused` |
| M591 | `case false && em.Fresh != nil && em.Fresh.Role != role:` | `fresh_role_mismatch_refused` |
| M592 | `case false && em.Fresh != nil && slices.ContainsFunc(prev.CAs, ...):` | `fresh_generation_taken_refused` |

Restore checks after the last mutant:
- `git status --short` shows no change under `cmd`, `internal`, `test`, `docs` or `.github`.
- The four mutated files equal G2's, as their sha256 values match.

## Task 3 (session 2): the signer after an emergency, and the revocation of a CA key by key

### Commits

| Step | SHA | Subject |
|---|---|---|
| R3 | 138605c7733ab81ae8a4fb3179fb209383859b1d | `test(03-13): pin the revocation of a retired CA key and the refusal of a prepared one` |
| G3 | 415a2bd5936c8a32872d737b847f7e1f7a2060f3 | `feat(revoke): revoke a retired or draining CA key by key and refuse a prepared one` |

Both are signed, authored as the owner, and staged by path. Every staged file's `git diff --cached`
was read in full after the last edit and before each commit (the new emergency_test.go whole), and
the staged-lines scan exited 0 before each.

### R3 and its RED

R3 changes the eight files of the plan's list and nothing else. It adds declarations only: a
`krl.UnrevocableKeys` stub that returns `InstallationKeys(b)` and a `CAGenerationsTx` stub that
returns `nil, nil`, each marked "The tests pin it before it is written." Everything else is tests.
Before R3 was committed, G3 was built in the working tree and every R3 leaf passed against it, and
the five packages passed (without `-race`, before the lint change of deviation 7); the G3 files
were then set aside, the stubs put in, and the five packages run at the R3 tree, where exactly the
17 named leaves (and their parents) failed.

The RED is plan line 919's command, extracted byte for byte, with `R3=<the SHA of R3>` set to R3's
SHA and the same addition as deviation 3 (a `cp` of its log before the closing `rm -rf "$W"`). It
ran in a detached worktree at R3 and exited 0 in 25 s, with no build or setup failure, no panic, no
skip and no timeout.

- `--- FAIL:` lines: 23, against the plan's list of 17 named failures, all present. The other six
  are five parents of named leaves (TestUnrevocableKeys, TestEmergencyInstall, TestVerifyEmergency,
  TestRevokeKeyCAKey, TestRevokeHost) and the one leaf of the named TestRevokeRefusalText that
  fails, `key_is_ca_of_this_installation`. No other test failed.
- The controls passed, among them TestOracleCAKeyRevoked (the oracle required),
  TestUnrevocableKeys/`active_and_next_in` and `stored_active_in`, the nine TestEmergencyInstall
  controls, the six TestVerifyEmergency controls, TestRevokeKeyCAKey/`plain_key_no_line` and
  TestRevokeHost/`no_keys_flag_no_key_requests`.
- The log holds `This is the user CA key of generation` (twice, in the wanted lines),
  `an active or next CA key` and `a CA key prepared on the signer`.
- The failing messages are the expected ones: the stub's set holds the retired and draining keys
  and lacks the prepared one (`in the set = true, want false`, `= false, want true`);
  `CAGenerationsTx inside the transaction = []`; the signer refuses the retired and draining keys
  (`revoke refused: key_is_ca_of_this_installation`) and accepts the prepared ones (`want the
  refusal key_is_ca_of_this_installation`); audit refuses the retired, draining and named-retired
  keys (`a key of trust bundle v2`) and accepts the prepared one; the CLI prints the old refusal
  text and no CA-key line.

### G3

G3 builds "The revocation and the CLI texts" and the G3 comment and text changes of "The sweep"
(krl.go:428, recovery.go:356, signer revoke.go:54, rotate.go:28, :92 and :110). It changes no test.
Machine and probe issuance still read `installationKeys` in the signer and `krl.InstallationKeys` in
audit; a key revocation reads `krl.UnrevocableKeys` over `CAGenerationsTx` inside the revoke
transaction in the signer, and over the log's generation registry in audit.

Runs at G3, each through `scripts/linux.sh` from the repository's root:

- golangci-lint, `$HOME/go/bin/golangci-lint run ./...` under GOOS linux, windows and darwin, on
  the content as committed: `0 issues.` and exit 0 for each of the three (see deviation 7).
- Verify command of plan line 917, with the three SHAs filled in: exit 0.
- Verify command of plan line 921, byte for byte: exit 0 in 416 s. The vet, gofmt and grep checks
  held, and the `-race` tests with the oracle required printed `internal/krl 8.858s`,
  `internal/signerdb 3.977s`, `internal/signer 408.031s`, `internal/audit 98.187s` and
  `cmd/keyroster 328.255s`.

### Mutants M546 to M559, M593 to M596 and M600 to M604

Each mutant was one replacement, its original asserted to occur exactly once in its file (and, for
M593 to M596, on the plan's line). Each then went through the steps of Task 2's mutants: `go vet`
of the package (exit 0 for all 23), the group's command
`bash scripts/linux.sh 'exec 2>&1; go test -count=1 -timeout 5m -v -run "<pattern>" <package>'`,
`git checkout -- <file>`, a sha256 check of the restored file (equal for all 23), and
`git status --short -- cmd internal test docs .github` (empty for all 23).

Each group's command was first run unmutated, each exit 0: the predicate (`internal/krl 0.012s`),
the store (`internal/signerdb 0.056s`), the CLI (`cmd/keyroster 0.424s`), audit
(`internal/audit 2.181s`) and the signer (`internal/signer 1.076s`).

Every mutant was killed by assertion failures of its named leaf, with go test exit 1. No mutant had
a build failure, setup failure, skip, panic or timeout, and no output named `clock_regression`.

| Mutant | Replacement | Killed by (every failing leaf) |
|---|---|---|
| M546 | `if ca.State == "active" \|\| ca.State == "next" {` becomes `if ca.State == "active" \|\| ca.State == "next" \|\| ca.State == "retired" {` | TestUnrevocableKeys/`retired_and_draining_left_out`, `stored_retired_and_draining_left_out` |
| M547 | the same line becomes `... \|\| ca.State == "next" \|\| ca.State == "draining" {` | `retired_and_draining_left_out`, `stored_retired_and_draining_left_out` |
| M548 | the same line becomes `if ca.State == "active" {` | `active_and_next_in` |
| M549 | `keep("ops", b.OpsKey.Key)` becomes `keep("ops", b.Log.Key)` | `ops_log_roots_in` |
| M550 | `keep("log", b.Log.Key)` becomes `keep("log", b.OpsKey.Key)` | `ops_log_roots_in` |
| M551 | `for _, rk := range b.Root.Keys {` becomes `for _, rk := range b.Root.Keys[:0] {` | `ops_log_roots_in` |
| M552 | as the plan's row | TestEmergencyInstall/`revoke_retired_ca_key_accepted`, `revoke_draining_ca_key_accepted` |
| M553 | as the plan's row | `revoke_new_active_key_refused`, `revoke_next_ca_key_refused`, `revoke_prepared_key_refused`, `revoke_abandoned_prepared_key_refused`, `revoke_prepared_key_of_other_role_refused` |
| M554 | as the plan's row | `revoke_prepared_key_refused`, `revoke_abandoned_prepared_key_refused`, `revoke_prepared_key_of_other_role_refused` |
| M555 | as the plan's row | TestVerifyEmergency/`revoke_retired_ca_key_verifies`, `revoke_draining_ca_key_verifies`, `revoke_prepared_key_refused`, `revoke_prepared_key_named_retired_verifies` |
| M556 | as the plan's row | TestVerifyRevocations/`revoke_key_of_installation_refused`; TestVerifyEmergency/`revoke_new_active_key_refused`, `revoke_prepared_key_refused`, `revoke_next_ca_key_refused` |
| M557 | `_, _ = fmt.Fprintf(stdout, "This is the %s` becomes `_, _ = fmt.Fprintf(io.Discard, "This is the %s` | TestRevokeKeyCAKey/`retired_user_ca_line`, `draining_line` |
| M558 | `if ca, ok := revocableCAEntry(r.bundle, key); ok {` becomes `...; !ok {` | `retired_user_ca_line`, `draining_line`, `plain_key_no_line` |
| M559 | as the plan's row | TestRevokeRefusalText/`key_is_ca_of_this_installation` |
| M593 | as the plan's row (machineissue.go:135) | TestEmergencyInstall/`retired_ca_key_machine_refused` (`issued serial ..., want the refusal machine_key_unusable`) |
| M594 | as the plan's row (probeissue.go:101) | `retired_ca_key_probe_refused` (`want the refusal probe_key_unusable`) |
| M595 | as the plan's row (audit machineissue.go:139) | TestVerifyEmergency/`retired_ca_key_machine_refused` |
| M596 | as the plan's row (audit probeissue.go:262) | `retired_ca_key_probe_refused` |
| M600 | `for _, k := range stored {` becomes `for _, k := range stored[:0] {` | TestUnrevocableKeys/`stored_prepared_in` |
| M601 | `if !revocable[string(k)] {` becomes `if true \|\| !revocable[string(k)] {` | `stored_retired_and_draining_left_out` |
| M602 | as the plan's row | TestVerifyEmergency/`revoke_prepared_key_refused` |
| M603 | as the plan's row | TestCAGenerationsTx (`CAGenerationsTx inside the transaction = []`) |
| M604 | as the plan's row | TestRevokeRefusalText/`key_is_ca_of_this_installation` |

The restored files' sha256 values, each equal before and after every mutant of it (krl.go's is
the committed G3 content):

- internal/krl/krl.go `711b2022e07c9e7fb8fb7687da4f394aee7c4d14e540201bd7d54835cdd4dc4f`
- internal/signer/revoke.go `439def447487108a27e9977bb94ec174cfedb58ccd884c4c68d49081190f65b5`
- internal/audit/revoke.go `8cf4498d4b033095972d2947149da4443302cbf3517cf6c702a25989da597309`
- cmd/keyroster/revoke.go `c645f65c36c1499ae7c9619a29a63e04c2580690f9fa74b60c8ae19e89b0cdb8`
- internal/signer/machineissue.go `c9d1387b16c8fcf74af2f315967a13cb142b1bbed65906d7d5c94629bfab014f`
- internal/signer/probeissue.go `2823d3be5c1c004d06365dc8a23ca0f511a82b4879d3c2b84dd3eec45edd9abf`
- internal/audit/machineissue.go `48c1a0f166497da88bdaa5d2f3fda70790c6cf60b4c1ff3b8f6d416a225f668d`
- internal/audit/probeissue.go `ba513004daecae6c7f953fbdc21987bb648aa809f9eaf755e2cbc62893697c07`
- internal/signerdb/trust.go `483a349aeda7911e08b276c6158f275022fcc5c6323020b9ba0b420eba5d9ab7`

After the last mutant, `git status --short -- cmd internal test docs .github` was empty and HEAD
was G3.

## Task 3b (session 3): prepare refuses a key the KRL revokes by key, and audit mirrors it

### Commits

| Step | SHA | Subject |
|---|---|---|
| R3b | 16be6d2aaa30605617044c0254c19a1f2cb4eb9d | `test(03-13): pin the refusal to prepare a key the KRL revokes` |
| G3b | 62625e497225eedacf29fe66d68da1d926ed0a8a | `feat(signer): refuse to prepare a CA key the KRL revokes by key` |

Both are signed, authored as the owner, and staged by path. Before each commit every staged
file's `git diff --cached` was read in full, one file per call (R3b: the four files; G3b: the
three), and the staged-lines scan exited 0.

### R3b and its RED

R3b changes the four files of the plan's list and nothing else. Its declarations: `ErrKeyRevoked`
with its dictated comment in rotate.go's `var` block, not returned; `revokedKey` after `add` in
internal/audit/revoke.go with its dictated comment and "The tests pin it before it is written.",
returning false. Its tests: TestEmergencyPrepare (`revoked_key_refused`, `other_key_prepares`) in
internal/signer/emergency_test.go, on `newRevokeEnv(t, 1, 1, testInstallationID)` and `newSwKit`,
the key revoked through `re.revokeAny`, then placed in the kit's generation backend and prepared
with its fingerprint inside the kit's `stopped`, the leaf count and generation rows read on that
handle before and after; and TestVerifyEmergency's `prepare_revoked_key_refused` and
`prepare_other_key_verifies` on `emergencyLog`. Before R3b was committed, G3b was built in the
working tree and the four new leaves passed against it; the G3b code was then set aside, the
declarations put in, and the signer and audit packages run in full at the R3b tree: exactly the two
named leaves and their parents failed.

The RED is plan line 952's command, extracted byte for byte, with `R3b=<the SHA of R3b>` filled in
and the addition of deviation 3 (a `cp` of its log before the closing `rm -rf "$W"`). It ran in a
detached worktree at R3b and exited 0 in 15 s, with no build or setup failure, no panic, no skip
and no timeout.

- `--- FAIL:` lines: 4, the plan's two named leaves and their two parents.
- The controls passed: TestEmergencyPrepare/`other_key_prepares`,
  TestVerifyEmergency/`prepare_other_key_verifies` and `revoke_retired_ca_key_verifies`, and every
  other TestVerifyEmergency leaf.
- The failing messages are the expected ones: `PrepareGeneration of a key revoked by key = <nil>,
  want rotation_key_revoked` and `Verify accepted the log, want a refusal holding
  ["rotation_key_revoked"]`.

### G3b

G3b builds "The prepared key"'s two code paragraphs and changes no test. In `prepareGeneration`'s
`lw.logTx` closure the revocation rows are read with `db.RevocationsTx(ctx, tx)` before
`InsertCAGenerationTx`, and a row of kind `key` with the new key's bytes returns the dictated
`ErrKeyRevoked` error, which the existing path wraps with `orphaned(...)`; the doc comment gains the
dictated clause. Audit's `revokedKey` scans `rs.entries`, and the `ca_generation` case refuses with
the dictated message before `trustState.addGeneration(body)`. See deviation 8 for one `:=`.

Runs at G3b, each through `scripts/linux.sh` from the repository's root:

- golangci-lint, `$HOME/go/bin/golangci-lint run ./...` under GOOS linux, windows and darwin, on
  the content as committed: `0 issues.` and exit 0 for each of the three.
- Verify command of plan line 950, with the three SHAs filled in: exit 0.
- Verify command of plan line 954, byte for byte: exit 0 in 417 s. The vet, gofmt and grep checks
  held, and the `-race` tests printed `internal/signer 414.843s`, `internal/audit 97.938s`,
  `internal/signerdb 3.797s` and `cmd/keyroster-signer 47.883s`.
- The branch was pushed to `origin/p03/13-emergency-ca-replacement` at G3b.

### Mutants M605 to M608

Each mutant was one replacement, its original asserted to occur exactly once in its file, and then
went through the steps of Task 2's mutants: `go vet` of the package (exit 0 for all four), the
group's command, `git checkout -- <file>`, a sha256 check of the restored file (equal for all
four), and `git status --short -- cmd internal test docs .github` (empty for all four). The
groups' commands were first run unmutated: prepare (`^TestEmergencyPrepare$` in
`./internal/signer/`, exit 0, `ok 0.133s`) and audit (`^(TestVerifyEmergency|TestVerifyRevocations)$`
in `./internal/audit/`, exit 0, 60 PASS lines, `ok 2.210s`). Every mutant was killed by assertion
failures with go test exit 1; no build or setup failure, skip, panic, timeout or `clock_regression`.

| Mutant | Replacement | Killed by (every failing leaf) |
|---|---|---|
| M605 | `r.Kind == signerdb.RevocationKey && bytes.Equal(r.Key, g.PublicKey)` becomes `false && r.Kind == signerdb.RevocationKey && bytes.Equal(r.Key, g.PublicKey)` | TestEmergencyPrepare/`revoked_key_refused` (`= <nil>, want rotation_key_revoked`) |
| M606 | `bytes.Equal(r.Key, g.PublicKey)` becomes `!bytes.Equal(r.Key, g.PublicKey)` | `other_key_prepares` (`= generation 0, rotation_key_revoked: ...; want generation 2`), and `revoked_key_refused` |
| M607 | `if revs.revokedKey(body.PublicKey) {` becomes `if false && revs.revokedKey(body.PublicKey) {` | TestVerifyEmergency/`prepare_revoked_key_refused` |
| M608 | `bytes.Equal(e.Key, key)` becomes `!bytes.Equal(e.Key, key)` | `prepare_other_key_verifies` (`entry 4 (ca_generation): ... (rotation_key_revoked)`), and `prepare_revoked_key_refused` |

The restored files' sha256 values, equal before and after each mutant and to G3b's content:

- internal/signer/rotate.go `e13c42f218fd64fe45951cab7601509513a07363e352b0136333a349746ec360`
- internal/audit/verify.go `f861b313b8329d63802360c4eccbe313d9e79c86b5b5a33e37535a885208e377`
- internal/audit/revoke.go `feaa189d20927d12b828fd3a8e06deaeb27335ef8553d1dfab5187b02b0d1965`

## Task 3c (session 3): the host certificate window after a change of the signing key

### Commits

| Step | SHA | Subject |
|---|---|---|
| R3c | 6fe113f20fdf218c41fbd2cf1368fed1ef5f0729 | `test(03-13): pin a host certificate of the new host CA right after a change` |
| G3c | 9d46d62233e21a643c1d165dba44587f7d1ce147 | `feat(cert): issue a host certificate of the new host CA at once after a change` |

Both are signed, authored as the owner, and staged by path. Before each commit every staged
file's `git diff --cached` was read in full, one file per call (R3c: the six files; G3c: the
three), and the staged-lines scan exited 0.

### R3c and its RED

R3c changes the six files of the plan's list and nothing else. `cert.HostCertRecent` takes the last
parameter `signedBy ssh.PublicKey`, unread; the signer passes `caKey.PublicKey()` at both calls
(hostissue.go:116 and :164) and audit passes `c.SignatureKey` (hostissue.go:175). A search of the
tree found the 17 calls the plan names and the definition, nothing else. The tests:

- internal/cert/hostrecent_test.go: the 14 calls pass `nil`; the four leaves
  `signing_key_change_lifts_window`, `same_signing_key_keeps_window`, `one_nil_key_keeps_window`
  and `revoked_wins_over_key_change`, with keys A and B from the package's `newEd25519Signer`.
- internal/signer/emergency_test.go: TestEmergencyHostCert on `newHostEnv(t, 90)` and `newSwKit`
  over its `revokeEnv`. The helper of the first two leaves issues c1 to web1's key, moves the clock
  10 s, prepares host generation 2 with the signer stopped (the kit's `prepare`) and installs the
  emergency that makes it active (the kit's `emergency`, whose ceremony time moves the clock to the
  next whole second), then asks again (about 11 s after c1, inside its 30 s window) and requires
  c2 signed by generation 2's key with a serial and a leaf index above c1's.
  `second_inside_new_window_redelivered` then asks 10 s after c2 and requires c2's bytes, serial
  and leaf index back with no new host_issue leaf; both run the kit's `audit`.
  `same_key_inside_window_redelivered` asks 10 s after c1 under one key and gets c1 back.
- internal/audit/verify_test.go: a fixture method `hostCAChange` after `wantPass` (the version 2
  successor from `hf.successor(hf.docs, ...)`, the host entry of generation 1 retired and a
  generation 2 entry of a fresh key active, signed with `hf.signDocs(next, hf.pol, hf.root)`,
  added with `hf.addBundle`, and `hf.hostCA` set to the new key), and the leaves
  `host_ca_change_issues_at_once_passes` and `host_ca_change_second_inside_new_window_fails`.

Before R3c was committed, G3c was built in the working tree and every new leaf passed against it;
the G3c code was then set aside and `go build ./...`, vet, gofmt and the packages
`internal/cert`, `internal/signer`, `internal/audit` and `internal/server` run at the R3c tree:
exactly the five named leaves and their parents failed, and `internal/server` passed.

The RED is plan line 987's command, extracted byte for byte, with `R3c=<the SHA of R3c>` filled in
and the addition of deviation 3. It ran in a detached worktree at R3c and exited 0 in 16 s, with no
build or setup failure, no panic, no skip and no timeout.

- `--- FAIL:` lines: 8, the plan's five named leaves and their three parents.
- The controls passed: TestHostCertRecent/`same_signing_key_keeps_window`, `one_nil_key_keeps_window`
  and `revoked_wins_over_key_change`, TestEmergencyHostCert/`same_key_inside_window_redelivered`
  and TestVerifyHostIssue/`recent_fails`, with every other leaf of the three tests.
- The failing messages are the expected ones: `prev signed by A, signedBy B, inside the window:
  "host_cert_recent", want ""`; in the signer, the certificate after the host CA change is c1
  again (`0 s after c1`), signed by generation 1's key, `want generation 2's key`; in audit,
  `entry 4 (host_issue): issued 10 s after the previous host certificate ... (host_cert_recent)`.

### G3c

G3c builds "The host window" and changes no test: the key arm after the `prev.Revoked` arm, with
its dictated comment and the `bytes` import; the doc comment's new bullet after `cert_revoked` and
its last-paragraph sentence; the two dictated comment lines at the end of the signer's comment at
hostissue.go:156-161; and audit's item 12 gains `and the certificate's signing key`. The agent's
code is unchanged.

Runs at G3c, each through `scripts/linux.sh` from the repository's root:

- golangci-lint, `$HOME/go/bin/golangci-lint run ./...` under GOOS linux, windows and darwin, on
  the content as committed: `0 issues.` and exit 0 for each of the three.
- Verify command of plan line 985, with the three SHAs filled in: exit 0 (it also checks that
  `internal/agent` is unchanged from BASE).
- Verify command of plan line 989, byte for byte: exit 0 in 474 s. `go build ./...`, vet, gofmt
  and the grep checks held, and the `-race` tests printed `internal/cert 7.734s`,
  `internal/signer 449.939s`, `internal/audit 95.209s` and `internal/server 168.246s`.
- The branch was pushed to `origin/p03/13-emergency-ca-replacement` at G3c.

### Mutants M609 to M614

Each mutant was one replacement, its original asserted to occur exactly once in its file, and then
went through the steps of Task 2's mutants: `go vet` of the package (exit 0 for all six), the
group's command, `git checkout -- <file>`, a sha256 check of the restored file (equal for all six),
and `git status --short -- cmd internal test docs .github` (empty for all six). The groups'
commands were first run unmutated, each exit 0: the host rule (`^TestHostCertRecent$` in
`./internal/cert/`, 14 PASS lines, `ok 0.566s`), the host signer (`^TestEmergencyHostCert$` in
`./internal/signer/`, 4 PASS lines, `ok 0.222s`) and host audit (`^TestVerifyHostIssue$` in
`./internal/audit/`, 38 PASS lines, `ok 0.131s`). Every mutant was killed by assertion failures
of its named leaf with go test exit 1; no build or setup failure, skip, panic, timeout or
`clock_regression`.

| Mutant | Replacement | Killed by (every failing leaf) |
|---|---|---|
| M609 | `if prev.Cert.SignatureKey != nil && signedBy != nil && !bytes.Equal(prev.Cert.SignatureKey.Marshal(), signedBy.Marshal()) {` becomes `if false && prev.Cert.SignatureKey != nil && ...` | TestHostCertRecent/`signing_key_change_lifts_window` |
| M610 | `!bytes.Equal(prev.Cert.SignatureKey.Marshal(), signedBy.Marshal())` becomes `bytes.Equal(prev.Cert.SignatureKey.Marshal(), signedBy.Marshal())` | `same_signing_key_keeps_window`, and `signing_key_change_lifts_window` |
| M611 | internal/signer/hostissue.go:166 `s.directoryVersion, entry.Principals, caKey.PublicKey()) {` becomes `s.directoryVersion, entry.Principals, latest.cert.SignatureKey) {` | TestEmergencyHostCert/`new_key_issues_inside_old_window`, and `second_inside_new_window_redelivered` |
| M612 | the same argument becomes `hostKey` | `second_inside_new_window_redelivered` (`got serial ... and leaf 7, want c2 back (... leaf 6)`), and `same_key_inside_window_redelivered` |
| M613 | internal/audit/hostissue.go:176 `entry.Principals, c.SignatureKey); d {` becomes `entry.Principals, hostKey); d {` | TestVerifyHostIssue/`host_ca_change_second_inside_new_window_fails` (`verify = <nil>, want an error containing "host_cert_recent"`), and `recent_fails`, `second_exception_same_version_fails`, `rename_entry_recent_fails`, `recent_judged_by_cert_time_not_leaf_time` |
| M614 | the same argument becomes `nil` | `host_ca_change_issues_at_once_passes` (`entry 4 (host_issue): issued 10 s after ... (host_cert_recent)`), and `host_ca_change_second_inside_new_window_fails` |

The restored files' sha256 values, equal before and after each mutant and to G3c's content:

- internal/cert/hostrecent.go `19e8ce9e3ad96951ee8178e36dc31878195851917aeed6c9ce1d794ebda8c4e5`
- internal/signer/hostissue.go `53223a48a01996a8aa0e1605400a95b80d1d492c3712c399bb40ac5938281940`
- internal/audit/hostissue.go `e405059a11f46cae957abdb125565098b5ffbe6ad6efe69bc9b555d857a2d662`

After the last mutant, `git status --short -- cmd internal test docs .github` was empty, the tree
under `internal`, `cmd`, `test`, `docs` and `.github` equalled HEAD, and HEAD was G3c.

## Task 4 (session 4): TestEmergencyCARotation and the e2e-keyrotation lane

### Commit

| Step | SHA | Subject |
|---|---|---|
| C4 | b0e7d33778a27c28ce6dd04e2683820a4228fd51 | `test(e2e): replace a compromised user CA key end to end in a lane of its own` |

Signed, authored as the owner, and staged by path. Before the commit the staged diff of each of
the four files was read in full, one file per call (the new test file whole), and the
staged-lines scan exited 0.

### What C4 holds

- test/e2e/key_rotation_test.go (new, 437 lines), first line `//go:build e2e && e2ekeyrotation`.
  Its helpers are copies with the prefix `keyRot` (`keyRotFailedLogin`, `keyRotKeyLine`,
  `keyRotUserCALines`, `keyRotCeremony` with its wrong-confirmation leg, `keyRotInstall`), and
  two more: `keyRotDirectory(t, env, account, hosts)`, which names web1 and web2 in host group
  lab by their host keys with role ops' principal `role:ops`, and `keyRotSpool(t, h, st)`, which
  writes a host's spool with a saved status's bundle and policy and the signer's current
  directory and KRL. TestEmergencyCARotation runs the nine steps of "The end-to-end test"; every
  failure message written in the test function starts with `step N: `, the `what` of each login
  check included. `keyRotLine` is logged once as the last statement. The file names neither
  `requireRealHome` nor `hostTrustKR`.
- .github/workflows/e2e.yml: the five dictated comment lines at 23 to 27 (sha256
  `8e586ad82aa8060de97da6e7050bac56076ed98c6f5a49ed4737c4bf08491aec`, as the verify command
  wants) and, after one blank line, the job `e2e-keyrotation`, a copy of `e2e-rotation` with
  only the dictated differences (id, name, the test step's name and run line, the PASS loop's
  name and line, the upload step's name and artifact name). The diff from BASE removes exactly
  the four comment lines.
- .github/rulesets/main-integrity.json: the two contexts after `e2e-rotation (10.5p1)`, 32 in
  all.
- CONTRIBUTING.md: `requires these 32 checks` and the two dictated rows.

### Runs

Each go command ran in WSL through `scripts/linux.sh` from the repository's root.

- The static checks (plan line 1016's command, byte for byte): exit 0. The three tag sets vet,
  gofmt is clean, the main and e2e-rotation tag sets do not compile the file, the tagged lint
  printed `0 issues.`, and `check-pinned-actions` reported all 59 `uses:` pinned.
- The pre-check (plan line 1018's command, byte for byte), in the background with nothing else
  in WSL: exit 0 in 209 s for both versions.

  | | 9.5p1 | 10.5p1 |
  |---|---|---|
  | PASS line | `--- PASS: TestEmergencyCARotation (77.27s)` | `--- PASS: TestEmergencyCARotation (75.30s)` |
  | `go test` time | `ok ... test/e2e 119.202s` | `ok ... test/e2e 96.863s` |
  | `keyRotLine` | once | once |
  | step 4 (intermediate 3) | `waited_ms=33034` | `waited_ms=33062` |
  | step 8, the next key | `waited_ms=33035`, intermediate 0 | `waited_ms=33141`, intermediate 0 |
  | step 8, the promotion | `waited_ms=0`, intermediate 0, no reload | `waited_ms=0`, intermediate 0, no reload |

  No `--- SKIP:` or `--- FAIL:` line. The refusals, the same on both builds: in step 4, c1 and
  c2 while current named the intermediate (from 127.0.0.2 and 127.0.0.3) and c1 after the final
  swap (127.0.0.4), each `Failed publickey for <login> from <src> port`; in step 7, c1 on host B
  from 127.0.0.5 with `revoked by file`; in step 8, c2 from 127.0.0.6 with `Failed publickey`.
  Step 7's KRL under the old bundle applied on host B (exit 0, self-test pass). Step 8's first
  `WaitedMS` assertion held at the first run, so no re-run was needed.
- golangci-lint, `$HOME/go/bin/golangci-lint run ./...` under GOOS linux, windows and darwin, on
  the content as committed: `0 issues.` and exit 0 for each of the three.
- Verify command of plan line 1014, with C4's and G3c's SHAs filled in: exit 0.
- The branch was pushed to `origin/p03/13-emergency-ca-replacement` at C4.

### M560

Plan line 1020's command, byte for byte, after C4 was committed: exit 0 in 146 s (the unmutated
control on 10.5p1 passed first). The replacement of the tab-indented line `case "active", "next":`
by `case "active", "next", "retired":` in internal/trust/castate.go was unique, `go vet
./internal/trust/` passed, and the mutated run printed
`key_rotation_test.go:277: step 4: current never moved to the intermediate generation` and
`--- FAIL: TestEmergencyCARotation (23.16s)`, with no `[build failed]` and no timeout: with the
retired key still trusted, the change is a pure widening and host A never enters an
intermediate generation. The file was restored with `git checkout --`, its sha256
(`7d5fe62294c0beec5ca2dbda4a6a5a1414ed70032a1882d3012514ac675750af`) equal before and after, and
`git status --short -- cmd internal test docs .github` was empty.

## Task 5 (session 4): the emergency procedure in the runbooks

### Commits

| Step | SHA | Subject |
|---|---|---|
| R5 | 6da8556ac16c1a23518a18b1f9459e5f74afadb1 | `test(03-13): pin the emergency procedure in the runbooks` |
| W5 | f11434b812451182fbf10d6c04557e4037961ba3 | `docs(runbooks): the emergency CA replacement, revocation of a retired CA key and the prepared-key and host-window rules` |

Both signed, authored as the owner, and staged by path. Before each commit the staged diff of
every file was read in full, one file per call (the new test file whole), and the staged-lines
scan exited 0.

### R5 and its RED

R5 adds cmd/keyroster/emergency_runbook_test.go and changes cmd/keyroster/runbook_test.go, with
the documents unchanged:

- TestEmergencyRunbook, five leaves: `ca_rotation_emergency` (P1 to P18 and P24 to P28 in the
  section "Emergency: a CA key is compromised"), `revoke_md` (P19 and P29 in "3. Revoke a key",
  P20 in "5. Refusals", P21 between the `krl_too_large` and `explicit_key_cap_reached` headings),
  `no_stale_hand_off` (no runbook holds a stale hand-off text), `host_setup_window` (P30) and
  `signer_install_key_revoked` (P31). Each leaf removes every backtick from its window and
  normalizes the whitespace before it looks for a phrase.
- runbook_test.go: the transcript template's `CA emergency: role, the retired fingerprint`; the
  entry `ca_emergency_sign` (from `### Sign the emergency successor` to `### Install the emergency
  successor`) with the checks of every successor signing, the two lines of each shape and
  `ca_emergency_fingerprint_mismatch`; the prefixes `active -> retired; EMERGENCY` and
  `none -> active`; P22 and P23 in place of the bare `03-13` of TestSignerInstallSwitchFences; and
  the allowlist of TestCARotationSwitchRunbook, now `03-13b`, `03-13c`, `03-13d` and `03-16`.

The RED is plan line 1052's command, with `R5=<the SHA of R5>` set to R5's SHA and the addition
of deviation 3. A first attempt, started with `MSYS_NO_PATHCONV=1` in front, failed before any
test ran: git received the temporary directory's path unconverted, so the worktree was created
where the next `cd` did not look, and the command exited 1 with `no FAIL for
TestEmergencyRunbook/ca_rotation_emergency`. The command removed that worktree itself. Run again
without the prefix, it exited 0 in 20 s, with no build or setup failure, no panic, no skip and
no timeout.

- `--- FAIL:` lines: 13. They are the eight named (the five TestEmergencyRunbook leaves,
  TestSignerInstallSwitchFences, TestCARotationSwitchRunbook and TestRootCeremonyPolicyChecks),
  the parent TestEmergencyRunbook, and four leaves of named tests: TestRootCeremonyPolicyChecks/
  `transcript_template`, `ca_emergency_sign` and `output_prefixes`, and
  TestCARotationSwitchRunbook/`no_plan_numbers`. No other test failed.
- The failing messages are the expected ones: the emergency section `matches 0 sections, want
  1`; revoke.md lacks P19, P29, P20 and P21; ca-rotation.md and signer-install.md still hold
  `is 03-13's`, revoke.md the three stale texts; host-setup.md lacks P30, signer-install.md
  P31, P22 and P23; the transcript lacks its row; no section quotes the two new prefixes;
  ca-rotation.md names plan 03-13 outside a code span (twice).
- Before the commit, the whole package at R5's tree failed in exactly those four top-level
  tests (`FAIL ... cmd/keyroster 133.142s`), with no build failure and no skip.

### W5

W5 applies blocks B1 to B10 to the five runbooks. Each replaced text was asserted present once
before the edit, and each inserted block's anchor once.

- ca-rotation.md: B1 (the slots shared with the log and ops keys, from 03-13b and 03-13c); B2
  (the early end of a draining entry points to the new section); B3, the section "Emergency: a
  CA key is compromised" copied from plan lines 396 to 595 before `## Run in CI`, with the one
  change of deviation 9.
- revoke.md: B4 (section 3's refusal sentence and its tested paragraph), B5 (the
  `key_is_ca_of_this_installation` row, copied exactly) and B6 (the `krl_too_large` remedy).
- signer-install.md: B7 (the six hand-offs to 03-13b, 03-13c and 03-13d) and B9 (the
  `rotation_key_revoked` refusal, copied exactly after `rotation_custody_mismatch`).
- host-setup.md: B10 (a change of the host CA key is the other exception to the window).
- ceremony-transcript-template.md: B8, the `CA emergency:` row after the `CA switch:` row,
  copied exactly.

A replacement that fit on its line stayed there (deviation 10); the others were rewrapped
within their paragraph, every word outside the replaced text unchanged. Each of the five files
has no CR.

The pins, counted over each whole runbook with backticks removed and whitespace normalized: P1
to P31, the transcript row and the emergency shape line `active -> retired; EMERGENCY: retired
without a drain`, 33 in all, each 0 at R5 and 1 at W5.

### Runs

Each go command ran in WSL through `scripts/linux.sh` from the repository's root.

- Verify command of plan line 1054, byte for byte, at W5's tree: exit 0 in 67 s. It printed
  `ok  	github.com/Labontese/keyroster/cmd/keyroster	64.680s`; vet and gofmt are clean, the
  sweep `(^|[^-0-9A-Za-z])03-13([^0-9a-z]|$)` finds nothing in docs/runbooks, the five files
  have no CR, and the emergency section occurs once, before `## Run in CI`.
- The RED's tests, verbose (`-run "Runbook|CARotation|SignerInstall|RootCeremony"`): exit 0, 111
  `--- PASS:` lines, no `--- FAIL:` or `--- SKIP:` line, `ok ... 3.401s`.
- golangci-lint, `$HOME/go/bin/golangci-lint run ./...` under GOOS linux, windows and darwin, on
  the content as committed: `0 issues.` and exit 0 for each of the three.
- Verify command of plan line 1050, with R5's, W5's and C4's SHAs filled in: exit 0.
- The branch was pushed to `origin/p03/13-emergency-ca-replacement` at W5.

### Mutants M561 to M583, M597 to M599 and M615 to M619

Each mutant was one replacement in a runbook at W5, its original asserted to occur exactly once
in its file, then `go vet ./cmd/keyroster/` (exit 0 for all 31), `go test -count=1 -timeout 5m
-v -run "^(TestEmergencyRunbook|TestSignerInstallSwitchFences)$" ./cmd/keyroster/`,
`git checkout -- <file>`, a sha256 check of the restored file (equal for all 31) and
`git status --short -- cmd internal test docs .github` (empty for all 31). The command was
first run unmutated: exit 0, seven PASS lines, `ok 0.090s`. (An earlier control attempt reached a
shell without Go and ran no test; no mutant ran before the control passed.) Every mutant was
killed by its named leaf failing on the missing phrase, with go test exit 1 and no build or
setup failure, skip, panic or timeout.

| Mutant | File | Replacement | Killed by |
|---|---|---|---|
| M561 | ca-rotation.md | `with no drain and makes` becomes `with a drain and makes` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M562 | ca-rotation.md | `rotation does not hold here.` becomes `rotation does hold here.` | `ca_rotation_emergency` |
| M563 | ca-rotation.md | `One role per ceremony unless` becomes `One role per ceremony, unless` | `ca_rotation_emergency` |
| M564 | ca-rotation.md | `` `ca_emergency_fingerprint_mismatch`; then stop `` becomes `` `ca_next_fingerprint_mismatch`; then stop `` | `ca_rotation_emergency` |
| M565 | ca-rotation.md | `EMERGENCY: retired without a drain` becomes `EMERGENCY: retired with no drain` | `ca_rotation_emergency` |
| M566 | ca-rotation.md | `EMERGENCY: retired before its` becomes `EMERGENCY: retired ahead of its` | `ca_rotation_emergency` |
| M567 | ca-rotation.md | `The install needs no` becomes `The install needs` | `ca_rotation_emergency` |
| M568 | ca-rotation.md | `(150 s with the default` becomes `(150 s at the default` | `ca_rotation_emergency` |
| M569 | ca-rotation.md | `with no time bound` becomes `with no fixed time bound` | `ca_rotation_emergency` |
| M570 | ca-rotation.md | `runs with probe self-tests off)` becomes `runs with probe self-tests turned off)` | `ca_rotation_emergency` |
| M571 | ca-rotation.md | `live in the same signer backend` becomes `live in the signer backend` | `ca_rotation_emergency` |
| M572 | ca-rotation.md | `slots for good,` becomes `slots permanently,` | `ca_rotation_emergency` |
| M573 | ca-rotation.md | `and one admin suffices` becomes `and a single admin suffices` | `ca_rotation_emergency` |
| M574 | ca-rotation.md | `An audit binary older than this version` becomes `An audit binary older than this one` | `ca_rotation_emergency` |
| M575 | ca-rotation.md | `signer and the server first,` becomes `signer and the server before anything else,` | `ca_rotation_emergency` |
| M576 | ca-rotation.md | `never a retired one` becomes `not a retired one` | `ca_rotation_emergency` |
| M577 | ca-rotation.md | `UNVERIFIED on the agent, tpm` becomes `UNVERIFIED on the agent and tpm` | `ca_rotation_emergency` |
| M578 | ca-rotation.md | `may itself be refused` becomes `may also be refused` | `ca_rotation_emergency` |
| M579 | revoke.md | `CA key can be revoked, which refuses` becomes `CA key may be revoked, which refuses` | TestEmergencyRunbook/`revoke_md` |
| M580 | revoke.md | `Replace a compromised active CA key first` becomes `First replace a compromised active CA key` | `revoke_md` |
| M581 | revoke.md | `no test fills the KRL` becomes `no test fills up the KRL` | `revoke_md` |
| M582 | signer-install.md | `rotates in 03-13b and the ops key` becomes `rotates in 03-13b, the ops key` | TestSignerInstallSwitchFences |
| M583 | signer-install.md | `those cases are 03-13d's.` becomes `those cases belong to 03-13d.` | TestSignerInstallSwitchFences |
| M597 | ca-rotation.md | `helps only once` becomes `helps once` | `ca_rotation_emergency` |
| M598 | ca-rotation.md | `on each automation host` becomes `on every automation host` | `ca_rotation_emergency` |
| M599 | ca-rotation.md | `reaches clients,` becomes `reaches the clients,` | `ca_rotation_emergency` |
| M615 | ca-rotation.md | `stop, and prepare another key` becomes `stop, or prepare another key` | `ca_rotation_emergency` |
| M616 | ca-rotation.md | `at most one extra certificate` becomes `at most two extra certificates` | `ca_rotation_emergency` |
| M617 | revoke.md | `a CA key prepared on the signer that the bundle does not name` becomes `a CA key prepared on the signer that no bundle names` | `revoke_md` |
| M618 | host-setup.md | `A change of the host CA` / `key is the other` (across a line break) becomes `... key is another` | TestEmergencyRunbook/`host_setup_window` |
| M619 | signer-install.md | `the KRL already revokes the new key by key` becomes `the KRL already lists the new key` | TestEmergencyRunbook/`signer_install_key_revoked` |

The restored files' sha256 values, equal before and after each mutant and to W5's content:

- docs/runbooks/ca-rotation.md `fe4a519bc4c6fc7210df2942cc3ecb367d51d6f0dca4f475310e0da3402ba2f6`
- docs/runbooks/revoke.md `ae0896c3da80bf0b174e392c40a022021e520fc802d3e97ae59133844dbb0767`
- docs/runbooks/signer-install.md `0c958681d72ef43b78fc1192055832d78476c938e5119a4c895b1a52195fdb8a`
- docs/runbooks/host-setup.md `c626c6b3d761a56803e562af2d475d636bc26f2cd953282793358c8d3b226771`

After the last mutant, `git status --short -- cmd internal test docs .github` was empty and HEAD
was W5.

## Task 6: the publication, the gates, the PR and the tracking update

**Precondition** (2026-12-08): HEAD was W5 f11434b812451182fbf10d6c04557e4037961ba3, equal to the
remote head. The plan file in the working tree was the committed text of deviation 11 (322,074
bytes, its sha256 the `plan file sha256:` line above, no CR). After `git fetch origin`, origin/main
was still cf6907c6f33fb2dd7644264913e8153f29b20d17, equal to BASE: no move since Task 1
(`git log --oneline cf6907c6f33fb2dd7644264913e8153f29b20d17..origin/main` printed nothing). Task
1's first three checks (plan lines 824, 826 and 828, each extracted byte for byte from the plan
file by a script; `D` filled with the sha256 above) exited 0, 0 and 0; the third printed
`stopped_at: "Completed 03-12g-PLAN.md (PR #120)"`. Every verify command of Task 6 (plan lines 1098
to 1118) was extracted the same way and run with `bash <file>` from the repository's root, with
the owner's two private pattern files named through their variables where a command reads them.

### Commits

| Step | SHA | Subject |
|---|---|---|
| P6 | cd1c98795c963feba8894048b12d113b32caecb8 | `docs(03-13): plan the emergency CA replacement and split the key rotation` |

### P6

- The three early plans: written earlier with the Write tool from "The three early plans" and
  compared byte for byte, again in this session, with plan lines 669 to 702, 707 to 739 and 744 to
  774 of the committed plan text: equal (03-13b 2,360 bytes, sha256
  a708485c6c828c76953ba964fde1161a6d32875507341fee34dc45a29a94e449; 03-13c 2,172 bytes,
  7b9f6f3e810ee1982fd5e79dfbb32b629ebae0c8da0fb88adc6ce4a6f60ea4bf; 03-13d 1,818 bytes,
  aeebe314453ae6166ebe2c86a3956786b9cd74171e336b2a91a3403359945ceb), no CR in any; not rewritten.
- Staged by path: the plan file and the three early plans. `git show :<the plan> | sha256sum`
  printed fb142956a4f58d66ce692de3e3b11796d271f984b69c7293ba1f91cc6fdbd222, the `plan file
  sha256:` line above, and the staged blob is 322,074 bytes.
- The staged diffs, after the last edit, one file per command: each early plan's
  `git diff --cached` was read whole (34, 33 and 31 added lines, new files). The plan file's
  staged diff (1,589 lines, 364,500 bytes) was saved to a file outside the repository, its blob
  checked by size and sha256 as above and the diff's file header read; it was not read whole
  (deviation 12).
- The publish scan: the whole-file legs of the seventh verify command (up to its first
  `git cat-file` leg) on the four files exited 0 before the commit, and so did the whole command;
  after the commit, its `git cat-file` leg then reading the plan at HEAD, the whole command exited
  0 again, and once more before the push.
- The staged-lines scan exited 0 before the commit.
- Committed signed (SSH signature present), authored as Daniel Gustafsson, committed by
  keyroster-bot: 4 files, 1,386 insertions, 176 deletions, no file deleted. The plan file at HEAD
  hashes to the `plan file sha256:` line above.

### Gates

Each ran in the background with nothing else running in WSL; WSL's boot id was the same before
and after the base, the delta gate and the full gate.

- **The base**, re-measured first in this session (see Task 1, the `test-time base:` line):
  keyroster 332.760 s, signer 507.593 s, audit 99.004 s.
- **The delta gate** (the fifth verify command) at P6: exit 0 in 397 s.
  `ok ... cmd/keyroster 312.737s` (-20.023 s against the base), `ok ... internal/signer 405.148s`
  (-102.445 s), `ok ... internal/audit 103.513s` (+4.509 s); no FAIL or DATA RACE. The plan
  expected +2 s to +15 s each; two packages ran faster than their base on the same WSL boot, and
  the difference is not isolated here.
- **The full gate** (the sixth verify command) at P6: exit 0 on its first run, in 905 s. 36 `ok`
  lines (among them internal/agent/apply 728.681 s, internal/signer 546.102 s, cmd/keyroster
  371.664 s, internal/server 176.551 s), nine packages without test files, no FAIL, DATA RACE or
  SKIP line; every `go vet` tag set clean; gofmt clean; golangci-lint `0 issues.` under linux,
  windows and darwin and on the `e2e,e2ekeyrotation` pass; capslock v0.3.3: keyroster-signer 97
  pairs (baseline 97), keyroster-agent 37 (37), keyroster-agent-fetch 23 (23), no pair new against
  a baseline; dep-firewall clean (EXEC leaves keyroster-agent only through
  internal/agent/execsite, 2 edges; `os/exec <- modernc.org/libc` the documented exception for
  keyroster-signer under both tag sets; no banned packages); testonly-firewall clean (6 GOOS/tag
  combinations); check-pinned-actions: all 59 `uses:` references pinned to commit SHAs. No clock
  flake and no re-run.

### Push and the PR

- Before the push: `git fetch origin` (origin/main still cf6907c), the stop guard (plan line
  826) exit 0, the seventh verify command (the publish scan) exit 0 and the eighth (authorship)
  exit 0. `env -u GITHUB_TOKEN -u GH_TOKEN git push -u origin p03/13-emergency-ca-replacement`:
  f11434b..cd1c987, accepted by the pre-push hook.
- **PR #134** (https://github.com/Labontese/keyroster/pull/134), opened by keyroster-bot through
  scripts/gh-as-bot.sh, base main, not a draft, title
  `feat(trust): replace a compromised CA key in one ceremony and revoke the old key`. Its body is
  the ten lines of Task 6's step 2 (plan lines 1080 to 1089), taken from the plan's bytes by a
  script (the list indent removed, each line one bullet), written to a file outside the
  repository and scanned before use for dotted quads, the private terms, the owner's pattern
  files, carriage returns, `@` and attribution lines: clean (a planted dotted quad made the same
  pattern hit); passed with `--body-file` (deviation 13). Read back after creation: the title as
  dictated, the body GitHub holds equal to the file, `autoMergeRequest` null (the eleventh verify
  command exit 0).

### The tracking update

After the PR existed, once, by scoped `Edit`s only (no GSD command, never a whole-file write).

- ROADMAP.md: the three wave heads over 03-16, 03-15 and 03-14 became `**Wave 47** *(blocked on
  Wave 46 completion)*`, `**Wave 46** ...` and `**Wave 45** *(blocked on Wave 44 completion)*`,
  renamed top-down and each edit anchored on its head and plan row; then 03-13's row became the
  dictated `- [x] 03-13-PLAN.md — Key rotation, emergency CA replacement (D-14, KEY-08,
  REVOKE-01): ...` row, followed by the three early plans under `**Wave 42**` to `**Wave 44**`,
  each after a blank line, as dictated; the Plans line became `42/48 plans executed in 47 waves`;
  the progress row `| 42/48 |`.
- STATE.md, its six lines: `stopped_at: "Completed 03-13-PLAN.md (PR #134)"` (the number from
  the PR's creation and `scripts/gh-as-bot.sh pr view`), `last_updated: "2026-12-08T05:07:33.736Z"`
  (printed by `date -u +%Y-%m-%dT%H:%M:%S.%3NZ` at the edit), `state_head:
  cd1c98795c963feba8894048b12d113b32caecb8` (P6), `  total_plans: 83`, `  completed_plans: 77`,
  `Plan: 42 of 48`. The percentage, the progress bar and `Status:` are unchanged.
- The `wave:` lines of 03-14, 03-15 and 03-16 became 45, 46 and 47; their `depends_on` stay.
- No CR in any of the five files. REQUIREMENTS.md is not touched: KEY-08 stays pending until
  03-13c, and REVOKE-01 was complete before this plan.
- Before this commit, a copy of the third verify command with P6 filled in and only its last leg
  dropped (the PLAN and SUMMARY counts at HEAD, which need this commit) exited 0: ROADMAP equals
  the intended file, STATE differs from origin/main's only in its six lines, each later plan only
  in its wave line, the early plans' waves are 42, 43 and 44, and no file holds a CR.
- Totals after the update: `**Plans:** 42/48 plans executed in 47 waves.`,
  `| 3. Linux Agent and Revocation | 42/48 |`, `total_plans: 83`, `completed_plans: 77`,
  `Plan: 42 of 48`, `stopped_at: "Completed 03-13-PLAN.md (PR #134)"`; 83 PLAN and 77 SUMMARY
  files under .planning/phases at this commit (80 and 76 on origin/main).

### CI on P6's head

The pull_request runs for head cd1c987 (P6), started by the PR's creation: CI 47991728319, E2E
47991728531, E2E TPM 47991728387, PIV 47991728343, E2E distro 47991728324, E2E PKCS#11
47991728358, Systemd 47991728374, CodeQL 47991728312, Workflow lint 47991728403, PR title
47991728390. With P6 as HEAD (deviation 14):

- The first verify command exited 0: every required check passed (`--required --watch`);
  cli-windows, cli-macos, `e2e-rotation (9.5p1)`, `e2e-rotation (10.5p1)`,
  `e2e-keyrotation (9.5p1)` and `e2e-keyrotation (10.5p1)` read `pass`; the house e2e gate in
  `MODE=pr` passed on E2E run 47991728531 (probe lanes 290.520 s and 296.759 s against their 420 s
  cap). All 33 checks GitHub lists for the PR read `pass`.
- The second verify command (the lane gate) exited 0 on run 47991728531, printing
  `e2e-keyrotation (9.5p1): go test 96.881 s`, `e2e-keyrotation (10.5p1): go test 93.816 s`,
  `e2e-rotation (9.5p1): go test 672.577 s` and `e2e-rotation (10.5p1): go test 672.902 s`; the
  fixed line once per key-rotation lane, no SKIP or FAIL, and no other lane ran
  TestEmergencyCARotation.

The budget: both key-rotation lanes' `go test` times are far below the 900 s stop (the plan
expected 80 s to 110 s), and the rotation lanes stay below it as well. The main lanes read
763.922 s (9.5p1) and 776.719 s (10.5p1).

| | 9.5p1 | 10.5p1 |
|---|---|---|
| `go test` | 96.881 s | 93.816 s |
| PASS line | `--- PASS: TestEmergencyCARotation (69.93s)` | `--- PASS: TestEmergencyCARotation (69.09s)` |
| step 4 (intermediate 3), key_rotation_test.go:300 | `waited_ms=33002` | `waited_ms=33003` |
| step 8, the next key, :368 | `waited_ms=33002`, intermediate 0 | `waited_ms=33002`, intermediate 0 |
| step 8, the promotion, :392 | `waited_ms=0`, intermediate 0, no reload | `waited_ms=0`, intermediate 0, no reload |
| `keyRotLine` (:436) | once | once |

The rotation lanes' tests in the same run: TestCANextAndAbort 35.85 s and 35.70 s,
TestCARotationNoFailedLogin 470.98 s and 470.57 s, TestHostCARotation 137.78 s and 133.96 s
(9.5p1 and 10.5p1).

### This commit

Staged by path: .planning/ROADMAP.md, .planning/STATE.md, the three later plans and this
SUMMARY. `git diff --cached` of each file but this SUMMARY was read in full, one file at a time,
after the last edit. This SUMMARY, a new file, was read whole from its staged diff before its
two last small edits; after them only the difference between the staged diff before and after
those edits was read, not the whole staged diff again (deviation 15). The staged-lines scan
exited 0 before the commit. Its subject is `docs(03-13): complete emergency-ca-replacement
plan`.

### CI on this commit's head (7d5fff2)

The pull_request runs for head 7d5fff27b0168cfd89aa776c5224282a7b6c9685, this commit: CI
47996817146, E2E 47996817029, E2E TPM 47996817092, PIV 47996816984, E2E distro 47996816994,
E2E PKCS#11 47996816980, Systemd 47996817100, CodeQL 47996816998, Workflow lint 47996817144, PR
title 47996817017. All 33 checks GitHub lists for the PR passed.

| | 9.5p1 | 10.5p1 |
|---|---|---|
| `go test` (e2e-keyrotation) | 93.328 s | 94.181 s |
| PASS line | `--- PASS: TestEmergencyCARotation (69.48s)` | `--- PASS: TestEmergencyCARotation (69.14s)` |
| step 4 (intermediate 3), key_rotation_test.go:300 | `waited_ms=33002` | `waited_ms=33003` |
| step 8, the next key, :368 | `waited_ms=33002`, intermediate 0 | `waited_ms=33003`, intermediate 0 |
| step 8, the promotion, :392 | `waited_ms=0`, intermediate 0, no reload | `waited_ms=0`, intermediate 0, no reload |
| `keyRotLine` (:436) | once | once |

### Verify commands of Task 6

- Before this commit: the fifth (delta gate) and sixth (full gate) exit 0, on P6, whose tree
  outside .planning is W5's; the seventh (publish scan) exit 0 before P6, after P6 and before the
  push; the eighth (authorship) exit 0 before the push; the eleventh (auto-merge) exit 0 after the
  PR's creation; the first and second on P6's head as recorded above.
- The first (required checks, the six named checks and the house e2e gate in `MODE=pr`) and the
  second (the lane gate) run again on this commit's head after its push and CI, and the third
  (ROADMAP, STATE, waves and the file counts), the fourth (files, plan bytes, mutant and threat
  rows) and the seventh to eleventh after its push; their results cannot be named in the commit
  they are about.

## The second round on the open PR (session 5)

What changed, by the owner's decisions of 2026-12-09:

- audit verify requires a recorded generation for every active CA entry above generation 1,
  with or without a `ca_init` entry in the log (`checkLoggedGenerations`,
  internal/audit/verify.go). Before, an active entry was checked only once a `ca_init` entry
  naming its role had been seen, so a log without one verified an emergency successor that made
  an unrecorded key active, a key revoked by key included. Its one caller is `installAt` (the
  genesis install and every `bundle_install`). An ordinary promotion needs nothing new: its next
  entry already had to be a recorded generation. The signer writes a `ca_init` entry at its
  genesis and a `ca_generation` entry for every key it prepares, and installs no active entry
  that is not a stored generation, so no log it writes changes verdict. An installation whose
  log has no `ca_init` entry and that rotated a CA key without a generation record now fails
  audit verify; no test from before this plan fails on it, and no release exists. Three
  fixtures of this plan, behind four leaves, installed an active generation-2 entry without its
  record and now log its `ca_generation` entry, as a signer's log does: `hostCAChange`
  (TestVerifyHostIssue's two `host_ca_change_` leaves) and the fixtures of TestVerifyEmergency's
  `retired_ca_key_machine_refused` and `retired_ca_key_probe_refused`.
- `cert.HostPrev` gains `Carried`, true when a `revocation_recovery` carried the latest
  certificate and false when a `host_issue` leaf issued it; the signer's host index and audit's
  `hostsInForce` set it on their recovery paths. `cert.HostCertRecent` lifts the window on a
  change of the signing key only for a latest certificate the signer issued: a carried one may
  be signed by any CA key of its role in the bundle, retired ones too, so its key says nothing
  about a change of the key that signs. A host whose latest certificate a recovery carried
  waits out that certificate's window after a change of the host CA key instead of getting a
  certificate of the new key at once. The `cert_revoked` and principals arms are unchanged. The
  zero value of `Carried` keeps the earlier behaviour, so no earlier leaf changed.
- TestCATransitions gains two rows that change only the custody of the promoted next entry and
  of a next entry the emergency retires; both are refused, which pins that the emergency branch
  of the chain rule compares whole entries (internal/trust/castate.go, `cur != want` and
  `after[j] != want`).
- TestEmergencyCARotation's step 4 asserts, while `current` names the intermediate generation,
  that host A's live `user_ca_keys` holds a line of neither user CA key; it adds no wait. The
  e2e-keyrotation lanes are its only run.
- ca-rotation.md "Emergency: a CA key is compromised": when not to use it (a suspect draining
  key alone is revoked by key; a planned rotation uses the two ceremonies); every key the
  successor retired that is not trusted (the compromised key, and a next key that was not made
  the replacement) is revoked by key, one `keyroster revoke key` each, each taking its own
  explicit-key slot, and removed from the backend the same way; an entry retired before gets no
  change line and shows as `retired` in the `CA keys` list (root sign skips an unchanged entry
  in its CA-change lines and lists every entry with its state); a host that has not applied the
  successor and does not trust the new key accepts no certificate of the role once the old key
  is revoked by key; the labels of a draining key revoked by key, the emergency retirement of a
  draining key, the machine CA end to end and the carried host certificate; what
  `TestEmergencyCARotation` runs, also under "Run in CI". host-setup.md: the carried host
  certificate's window. ca-rotation.md's first sentence of the section now names the active key,
  with or without its draining key, as the reason to use it. 28 new phrases are pinned (P32 to
  P59, 59 in all), eight of them on UNVERIFIED labels the text already had (P45, P49 to P51,
  P56 to P59), so that every UNVERIFIED label of the section is pinned.

### Commits

| Step | SHA | Subject |
|---|---|---|
| RA | 6d1e0b6379e12a9d0d8a4734c6ae0d2d492e22d4 | `test(03-13): pin a recorded generation for an active CA entry above generation 1` |
| GA | 68be3e10be40e0ed1eb075f14a572715256cca2f | `fix(audit): require a recorded generation for every active CA entry above generation 1` |
| RB | b6ffd8d571fbb726baff67e98cb5421e0081bdb6 | `test(03-13): pin the host window for a host certificate a recovery carried` |
| GB | 13a5d347b9098dd0bc00045fdbfe7a2789183e60 | `fix(cert): keep the host window for a host certificate a recovery carried` |
| TC | f2094241ab01e623731d34c74bac7d39cc99f7a2 | `test(trust): pin the whole-entry comparison of the emergency branch` |
| TE | 093b03198ffde22eb7f97537d2f880c652dad9d5 | `test(e2e): check that the intermediate user CA file holds neither user CA key` |
| RD | 661fe576e8a09913420f58f5793ee870f2c36c15 | `test(03-13): pin who revokes what after an emergency and the section's UNVERIFIED labels` |
| WD | 301e5ecec24966c4e450f51c301b4556bf1649df | `docs(runbooks): revoke every untrusted key an emergency retired, and label what runs` |

Every commit is signed, authored as Daniel Gustafsson and committed by keyroster-bot, staged by
path; `git diff --cached` of each staged file was read whole, one file at a time, after the last
edit, and the staged-lines scan exited 0 before each commit. TC and TE have no RED: TC's rows
test code the plan already has and pass at once (their proof is M631 and M632); TE's assertion
runs only in the e2e-keyrotation lanes.

### Runs

- RA's RED, `go test -count=1 -timeout 15m -v ./internal/audit/`: exit 1; exactly
  TestVerifyEmergency/`fresh_unlogged_no_ca_init_refused` and
  TestVerifyEmergency/`revoked_key_made_active_no_ca_init_refused` failed (`Verify accepted the
  log, want a refusal holding ...`); every other leaf passed, `no_ca_init_generation_one_verifies`
  and `revoked_key_made_active_refused` among them (10.540 s).
- GA: internal/audit `ok` (10.714 s); internal/signer `ok` (137.332 s).
- RB declares `Carried` on `cert.HostPrev`, unread. Its RED over internal/cert, internal/audit and
  internal/signer: exactly TestHostCertRecent/`carried_prev_keeps_window`,
  TestVerifyHostIssue/`carried_retired_key_cert_keeps_window_fails` and
  TestEmergencyHostCert/`carried_retired_key_cert_redelivered` failed; every other test passed.
- GB: `go vet ./...` exit 0; internal/cert `ok` (6.245 s), internal/audit `ok` (12.007 s),
  internal/signer `ok` (126.184 s), whose tests run audit verify over the signer's logs.
- TC: internal/trust `ok` (0.423 s).
- TE: gofmt clean, `go vet -tags "e2e e2ekeyrotation" ./test/e2e/` exit 0, golangci-lint with
  those tags and `--new-from-rev=origin/main` `0 issues.`; its run is the CI below.
- RD's RED, `-run "^TestEmergencyRunbook$"`: exactly `ca_rotation_emergency` (17 `lacks` lines),
  `run_in_ci` (2) and `host_setup_window` (1) failed; P45, P49 to P51 and P56 to P59, on text the
  section already had, passed.
- WD: the runbook tests `ok` (8.910 s); cmd/keyroster `ok` (60.346 s).

### Mutants M620 to M660

Under the mutant rule (plan line 175): each one replacement whose original occurred exactly once
in its file, the unmutated command passing first, `go vet` of the mutated package exit 0, the
named `--- FAIL:` lines with the failing assertion's message and no build, setup or SKIP line,
the file restored with `git checkout --`, its sha256 equal before and after, and
`git status --short -- cmd internal test docs .github` empty after each. M620 to M623 ran with
`-run "^TestVerifyEmergency$" ./internal/audit/`, M624 with `-run "^TestHostCertRecent$"
./internal/cert/`, M625 to M627 with `-run "^TestEmergencyHostCert$" ./internal/signer/`, M628
to M630 with `-run "^TestVerifyHostIssue$" ./internal/audit/`, M631 and M632 with
`-run "^TestCATransitions$" ./internal/trust/`, and M633 to M660 with
`-run "^TestEmergencyRunbook$" ./cmd/keyroster/`, each document mutant with exactly one `lacks`
line, its own pin; every command with `-timeout 5m`. TE's assertion has no mutant: no local run
of the e2e test is part of this round.

| Mutant | File | Replacement | Killed by |
|---|---|---|---|
| M620 | verify.go | `(ca.Generation > 1 \|\| r.initSeen && r.initRoles[ca.Role])` becomes `(r.initSeen && r.initRoles[ca.Role])` | TestVerifyEmergency/`revoked_key_made_active_no_ca_init_refused`, `fresh_unlogged_no_ca_init_refused` |
| M621 | verify.go | `(ca.Generation > 1 \|\| r.initSeen` becomes `(ca.Generation > 2 \|\| r.initSeen` | TestVerifyEmergency/`fresh_unlogged_no_ca_init_refused`, `revoked_key_made_active_no_ca_init_refused` |
| M622 | verify.go | `(ca.Generation > 1 \|\| r.initSeen` becomes `(ca.Generation >= 1 \|\| r.initSeen` | TestVerifyEmergency/`no_ca_init_generation_one_verifies`, `fresh_unlogged_no_ca_init_refused`, `revoked_key_made_active_no_ca_init_refused`, `revoke_draining_ca_key_verifies`, `retired_ca_key_machine_refused`, `retired_ca_key_probe_refused` |
| M623 | verify.go | `case ca.State == "active" && (ca.Generation > 1` becomes `case false && ca.State == "active" && (ca.Generation > 1` | TestVerifyEmergency/`revoked_key_made_active_refused`, `fresh_unlogged_refused`, `fresh_unlogged_no_ca_init_refused`, `revoked_key_made_active_no_ca_init_refused` |
| M624 | hostrecent.go | `if !prev.Carried && prev.Cert.SignatureKey != nil` becomes `if prev.Cert.SignatureKey != nil` | TestHostCertRecent/`carried_prev_keeps_window` |
| M625 | hostindex.go | `issuedUnderDir: kid.Directory, carried: true})` becomes `issuedUnderDir: kid.Directory, carried: false})` | TestEmergencyHostCert/`carried_retired_key_cert_redelivered` |
| M626 | hostindex.go | `Carried: h.carried}` becomes `Carried: !h.carried}` | TestEmergencyHostCert/`carried_retired_key_cert_redelivered`, `new_key_issues_inside_old_window`, `second_inside_new_window_redelivered` |
| M627 | hostindex.go | `reqSHA256: sha256.Sum256(b.Request)})` becomes `reqSHA256: sha256.Sum256(b.Request), carried: true})` | TestEmergencyHostCert/`new_key_issues_inside_old_window`, `second_inside_new_window_redelivered`, `carried_retired_key_cert_redelivered` |
| M628 | hostissue.go | `h.record(c, life, kid.Directory, true)` becomes `h.record(c, life, kid.Directory, false)` | TestVerifyHostIssue/`carried_retired_key_cert_keeps_window_fails` |
| M629 | hostissue.go | `hosts.record(c, body.CapSeconds, body.DirectoryVersion, false)` becomes `hosts.record(c, body.CapSeconds, body.DirectoryVersion, true)` | TestVerifyHostIssue/`host_ca_change_issues_at_once_passes`, `host_ca_change_second_inside_new_window_fails`, `carried_retired_key_cert_keeps_window_fails` |
| M630 | hostissue.go | `Carried: l.carried}` becomes `Carried: !l.carried}` | TestVerifyHostIssue/`carried_retired_key_cert_keeps_window_fails`, `host_ca_change_issues_at_once_passes`, `host_ca_change_second_inside_new_window_fails` |
| M631 | castate.go | `if old.State != "next" \|\| cur != want {` becomes `if old.State != "next" \|\| cur.Key != want.Key \|\| cur.State != want.State {` | TestCATransitions/`emergency_next_changes_custody_refused` |
| M632 | castate.go | `if j < 0 \|\| after[j] != want {` becomes `if j < 0 \|\| after[j].State != want.State \|\| after[j].Key != want.Key \|\| after[j].TrustedUntil != want.TrustedUntil {` | TestCATransitions/`emergency_retires_next_changes_custody_refused` |
| M633 | ca-rotation.md, P32 | `When only a draining key is suspect` becomes `When only a draining key is doubted` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M634 | ca-rotation.md, P33 | `unit tests only (UNVERIFIED against sshd). A planned` becomes `unit tests only. A planned` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M635 | ca-rotation.md, P34 | `A planned or\nprecautionary rotation uses` becomes `A planned\nrotation uses` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M636 | ca-rotation.md, P35 | `revoke it by key too (` becomes `revoke it (` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M637 | ca-rotation.md, P36 | `the emergency retirement of a draining key is UNVERIFIED\n  end to end` becomes `the emergency retirement of a draining key is covered\n  end to end` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M638 | ca-rotation.md, P37 | `an entry that was retired before gets no change line` becomes `an entry that was retired before gets a change line` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M639 | ca-rotation.md, P38 | `UNVERIFIED end to end: no test replaces a machine CA end to end; ` becomes `` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M640 | ca-rotation.md, P39 | `trust the old key, and a next key that the successor retired, until` becomes `trust the old key until` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M641 | ca-rotation.md, P40 | `; a host key whose latest certificate a revocation recovery carried gets none and waits out that certificate's window, UNVERIFIED on a real host)` becomes `)` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M642 | ca-rotation.md, P41 | `one admin revokes by key every key this` becomes `one admin revokes by key the key this` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M643 | ca-rotation.md, P42 | `Each of them takes its own` becomes `Each of them takes a` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M644 | ca-rotation.md, P43 | `until (UNVERIFIED against sshd: the signer's and audit's unit tests\nonly). The entry` becomes `until. The entry` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M645 | ca-rotation.md, P44 | `Only the revocation of a retired user CA key runs\nin a test` becomes `Only the user CA case runs\nin a test` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M646 | ca-rotation.md, P45 | `reaches it (UNVERIFIED for an older build). For the` becomes `reaches it. For the` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M647 | ca-rotation.md, P46 | `and does not trust the new key accepts no certificate of` becomes `and does not trust the new key accepts every certificate of` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M648 | ca-rotation.md, P47 | `applies the successor\n(UNVERIFIED for an older build). Upgrade` becomes `applies the successor. Upgrade` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M649 | ca-rotation.md, P48 | `remove by hand each key the` becomes `remove by hand the key the` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M650 | ca-rotation.md, P49 | `it last applied. UNVERIFIED: no test runs this check.` becomes `it last applied.` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M651 | ca-rotation.md, P50 | ` (UNVERIFIED end to end: the signer and audit verify run this in unit tests, no agent host does)` becomes `` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M652 | ca-rotation.md, P51 | `needs an admin's sync as that account (UNVERIFIED: reasoned from the code, not run)` becomes `needs an admin's sync as that account` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M653 | ca-rotation.md, P52 | `10.5p1) replaces a compromised user CA key` becomes `10.5p1) replaces a user CA key` | TestEmergencyRunbook/`run_in_ci` |
| M654 | ca-rotation.md, P53 | `key, which a host that kept the old bundle then refuses. UNVERIFIED: the` becomes `key, which a host that kept the old bundle then refuses. Also: the` | TestEmergencyRunbook/`run_in_ci` |
| M655 | host-setup.md, P54 | `gets no such exception` becomes `gets the same exception` | TestEmergencyRunbook/`host_setup_window` |
| M656 | ca-rotation.md, P55 | `machine CA, with or\nwithout its draining key` becomes `machine CA, or its\ndraining key` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M657 | ca-rotation.md, P56 | `Prepare another. UNVERIFIED: no test runs a signer` becomes `Prepare another. No test runs a signer` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M658 | ca-rotation.md, P57 | `never reads the KRL (UNVERIFIED: reasoned` becomes `never reads the KRL (reasoned` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M659 | ca-rotation.md, P58 | `run in CI; UNVERIFIED for the real software backend:` becomes `run in CI; for the real software backend:` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M660 | ca-rotation.md, P59 | `expire. UNVERIFIED: no test` becomes `expire. No test` | TestEmergencyRunbook/`ca_rotation_emergency` |

### Gates

- The base, re-measured on origin/main (cf6907c) in a detached worktree outside the repository:
  the `test-time base:` line above (keyroster 327.025 s, signer 472.066 s, audit 105.950 s).
- The delta gate (plan line 1106): exit 0; cmd/keyroster 301.017 s (-26.008 s against the base),
  internal/signer 406.048 s (-66.018 s), internal/audit 106.144 s (+0.194 s).
- The full gate (plan line 1108): exit 0 in 1050 s; golangci-lint `0 issues.` under linux,
  windows and darwin and on the `e2e,e2ekeyrotation` pass; capslock, the firewalls and the
  pinned-actions check clean.
- The publish scan (plan line 1110) and the authorship check (plan line 1112): exit 0.
- The files check (plan line 1104), unchanged: exit 1, `the branch's files are not exactly
  files_modified plus the SUMMARY`, because internal/signer/hostindex.go is not in
  files_modified (deviation 16). Its copy that also leaves out internal/signer/hostindex.go and
  changes nothing else: exit 0.

### CI on WD's head

The pull_request runs for head 301e5ecec24966c4e450f51c301b4556bf1649df: CI 48237109697, E2E
48237109188, E2E TPM 48237108769, PIV 48237108985, E2E distro 48237109185, E2E PKCS#11
48237108922, Systemd 48237109453, CodeQL 48237109204, Workflow lint 48237109048, PR title
48237109373.
The first verify command (plan line 1098) and the second (plan line 1100) exited 0; all 33
checks GitHub lists for the PR passed.

| | 9.5p1 | 10.5p1 |
|---|---|---|
| `go test` (e2e-keyrotation) | 105.575 s | 106.652 s |
| PASS line | `--- PASS: TestEmergencyCARotation (70.50s)` | `--- PASS: TestEmergencyCARotation (70.07s)` |
| step 4, `waited_ms` | 33000 | 33003 |
| step 8, the next key, `waited_ms` | 33002 | 33002 |
| `go test` (e2e-rotation) | 674.271 s | 677.094 s |

The PR body was replaced through `scripts/gh-as-bot.sh pr edit --body-file`: its host-window
line and its count of pinned phrases were no longer true, and it did not list the audit rule.
Read back, it equals the file; the PR text scan (plan line 1116) and the auto-merge check (plan
line 1118) exited 0.

### Where the code now differs from the plan's text

The plan file is not edited (its bytes and the `plan file sha256:` line above stay); these
statements of it no longer describe the code:

- T-03-482 (plan line 1310), its last clause: "a log with no `ca_init` entry verifies such an
  entry, as it does today (`checkLoggedGenerations`, internal/audit/verify.go:296-326)". audit
  verify now refuses an active entry above generation 1 that the log records no generation for,
  with or without a `ca_init` entry.
- The host window (plan lines 75, 289, 504 and 1084, among them G3c's doc bullet "a nil on
  either side keeps the rule below"): a change of the signing key lifts the window when the
  latest certificate was issued by the signer, or was carried by a revocation recovery and is
  signed by a key the bundle in force no longer trusts for the host role (the third round,
  below); a carried latest certificate whose signing key the bundle still trusts keeps its
  window, and the doc bullet of `cert.HostCertRecent` says so.

### This commit

Staged by path: this SUMMARY. Its `git diff --cached` was read whole after the last edit; the
staged-lines scan exited 0 before the commit. Its subject is `docs(03-13): record the second
round on the open PR`. The verify commands of Task 6 on its head run after its push and CI;
their results cannot be named in the commit they are about (deviation 14).

## The third round on the open PR (session 6)

What changed, by the owner's decision of 2026-12-09 that narrows the second round's rule:

- A latest host certificate that a revocation recovery carried keeps its window against a new
  host CA key only while the bundle in force trusts the key that signed it for the host role:
  active, next, or draining before its `trusted_until` (`trust.TrustedCAs`). That is the set a
  host agent accepts a host certificate from (internal/agent/apply/hostcert.go pins it, and
  `hostcert.VerifyAnswer` refuses any other key) and the set keyroster's known_hosts lines name.
  A carried certificate whose key is retired, absent, or draining past its end lifts the window
  as an issued one does, since a host agent refuses it. Under the second round's rule every
  carried certificate kept its window, so after an emergency, which retires every other host CA
  key, a host whose latest certificate was carried with the old key got that certificate back
  for the rest of its window, and its agent refuses it.
- `trust.CAKeyTrustedAt(b, role, key, t)` reports whether key is the key of an entry
  `TrustedCAs(b, role, t)` returns. `cert.HostPrev` gains `CAKeyTrusted`, which is not index
  state: each caller sets it at the time it passes to `cert.HostCertRecent`. The signer
  (`hostPrev`, internal/signer/hostissue.go) uses its installed bundle and the clock reading of
  the window check; audit verify (`hostsInForce.prev`, internal/audit/hostissue.go) uses the
  bundle in force at the entry and the certificate's issuance second (ValidAfter + 300). That
  is the same bundle: the signer checks before it appends a leaf that its installed bundle is
  the one in force, and a bundle is installed only with the signer stopped. Audit's second is
  not before the signer's reading, and a key's trust in a fixed bundle only ever ends, so when
  the signer lifts the window audit lifts it too; when the signer keeps it, no leaf is written.
  A `trusted_until` has whole seconds, so the sub-second part of the signer's clock changes no
  answer. The answer is taken at the request, never when the recovery carries the certificate:
  a draining key's end can pass between the two.
- The key arm of `cert.HostCertRecent` reads `(!prev.Carried || !prev.CAKeyTrusted)`. The zero
  value of `CAKeyTrusted` is false, so a caller that does not set it makes a carried certificate
  lift the window: one more logged certificate, the behaviour before the second round, rather
  than the re-delivery of a certificate an agent may refuse. The `cert_revoked` and principals
  arms are unchanged.
- Accepted with the decision: a certificate forged with a retired host CA key and carried in by
  a recovery again yields one extra certificate per host key; the doc bullet of
  `cert.HostCertRecent` says so.
- Not changed, and labelled in host-setup.md: a carried certificate of a draining host CA key
  that an admin revoked by key. The bundle still trusts that key, so the signer re-delivers the
  certificate inside its window, and the agent refuses it because the KRL revokes its CA key
  (UNVERIFIED: reasoned from the code, not run).
- Leaves whose meaning changed: TestHostCertRecent's `carried_prev_keeps_window` now sets
  `CAKeyTrusted` (a carried certificate of a trusted key keeps the window); audit's
  `carried_retired_key_cert_keeps_window_fails` became `carried_retired_key_cert_lifts_window_once`
  and the signer's `carried_retired_key_cert_redelivered` became
  `carried_retired_key_cert_new_key_at_once`, each now requiring a certificate of the new key at
  once and that certificate's window after it. New leaves: TestHostCertRecent's
  `carried_untrusted_key_lifts_window` and `issued_trusted_key_lifts_window`; TestCAKeyTrustedAt's
  `trusted_set`, `draining_until_its_end`, `role_and_absent_key` and `nil_bundle_or_key`; audit's
  `carried_draining_key_cert_keeps_window_fails`,
  `carried_draining_key_cert_past_end_lifts_window_passes` and
  `carried_then_issued_then_switch_lifts_once`, with the fixtures `hostSwitch` and `carryOld`;
  the signer's `carried_draining_key_cert_redelivered` and
  `carried_then_issued_then_switch_lifts_once`.
- ca-rotation.md's host row of the emergency: a host key whose latest certificate was carried
  gets its certificate of the new key at once as well. host-setup.md "Host certificates": a
  carried certificate keeps its window only while the bundle in force trusts its key, and a
  carried certificate of a draining key revoked by key is re-delivered and refused by the agent.
  P60 replaces P40, P61 replaces P54, and P62 is new: 60 phrases pinned in all.

### CI on the second record's head (44aae4c)

The pull_request runs for head 44aae4c1886c669f44b44dcc82f300f1b17b1f04, the second round's
record: CI 48242028162, E2E 48242028254, E2E TPM 48242028363, PIV 48242028219, E2E distro
48242028183, E2E PKCS#11 48242028335, Systemd 48242028240, CodeQL 48242028241, Workflow lint
48242028209, PR title 48242028397; each concluded `success`. Its tree outside .planning is
WD's, whose lane times are recorded above.

### Commits

| Step | SHA | Subject |
|---|---|---|
| RE | 759246f6671d9c9be9387706572159ba40ea7eaa | `test(03-13): pin the host window of a carried certificate to the trust of its signing key` |
| GE | 662692142f6d0696fc39d2616365d0a85a39356b | `fix(cert): keep a carried certificate's host window only while its signing key is trusted` |
| RF | 67dc6957876bd6e9a541e374a78853652eb5d439 | `test(03-13): pin the runbook text on a carried host certificate's window` |
| WF | ef367afa592eeb97518b810e1bf5db0e060c76c8 | `docs(runbooks): a carried host certificate keeps its window only while its key is trusted` |

Every commit is signed, authored as Daniel Gustafsson and committed by keyroster-bot, staged by
path; `git diff --cached` of each staged file was read whole, one file at a time, after the last
edit, and the staged-lines scan exited 0 before each commit.

### Runs

- RE declares `CAKeyTrusted` on `cert.HostPrev`, unread, and `trust.CAKeyTrustedAt` as a stub
  that returns false. Its RED over internal/cert, internal/trust, internal/audit and
  internal/signer: exactly TestHostCertRecent/`carried_untrusted_key_lifts_window`,
  TestCAKeyTrustedAt/`trusted_set`, `draining_until_its_end` and `role_and_absent_key`,
  TestVerifyHostIssue/`carried_retired_key_cert_lifts_window_once` and
  `carried_draining_key_cert_past_end_lifts_window_passes`, and
  TestEmergencyHostCert/`carried_retired_key_cert_new_key_at_once` failed; every other test
  passed, the new guard leaves among them.
- GE: gofmt clean, `go vet ./...` exit 0; internal/cert `ok` (4.928 s), internal/trust `ok`
  (0.476 s), internal/audit `ok` (9.808 s), internal/signer `ok` (80.832 s), whose tests run
  audit verify over the signer's logs.
- RF's RED, `-run "^TestEmergencyRunbook$"`: exactly `ca_rotation_emergency` (one `lacks` line,
  P60) and `host_setup_window` (two, P61 and P62) failed.
- WF: the runbook tests `ok` (14.683 s); cmd/keyroster `ok` (56.145 s).

### Mutants M661 to M680

Under the mutant rule (plan line 175), as in the second round. M661 to M663 ran with
`-run "^TestHostCertRecent$" ./internal/cert/`, M664 to M666 with `-run "^TestCAKeyTrustedAt$"
./internal/trust/`, M667 to M672 with `-run "^TestVerifyHostIssue$" ./internal/audit/`, M673 to
M677 with `-run "^TestEmergencyHostCert$" ./internal/signer/`, and M678 to M680 with
`-run "^TestEmergencyRunbook$" ./cmd/keyroster/`, each document mutant with exactly one `lacks`
line, its own pin; every command with `-timeout 5m`.

| Mutant | File | Replacement | Killed by |
|---|---|---|---|
| M661 | hostrecent.go | `if (!prev.Carried \|\| !prev.CAKeyTrusted) && prev.Cert.SignatureKey != nil` becomes `if !prev.Carried && prev.Cert.SignatureKey != nil` | TestHostCertRecent/`carried_untrusted_key_lifts_window` |
| M662 | hostrecent.go | `if (!prev.Carried \|\| !prev.CAKeyTrusted) && prev.Cert.SignatureKey != nil` becomes `if !prev.CAKeyTrusted && prev.Cert.SignatureKey != nil` | TestHostCertRecent/`issued_trusted_key_lifts_window` |
| M663 | hostrecent.go | `if (!prev.Carried \|\| !prev.CAKeyTrusted) && prev.Cert.SignatureKey != nil` becomes `if prev.Cert.SignatureKey != nil` | TestHostCertRecent/`carried_prev_keeps_window` |
| M664 | castate.go | `range TrustedCAs(b, role, t)` becomes `range IssuingCAs(b, role)` | TestCAKeyTrustedAt/`trusted_set`, `draining_until_its_end` |
| M665 | castate.go | `bytes.Equal(pub.Marshal(), want)` becomes `bytes.HasPrefix(pub.Marshal(), want[:23])` | TestCAKeyTrustedAt/`trusted_set`, `draining_until_its_end`, `role_and_absent_key` |
| M666 | castate.go | the nil guard returns `true` instead of `false` | TestCAKeyTrustedAt/`nil_bundle_or_key` |
| M667 | audit hostissue.go | `CAKeyTrustedAt(b, trust.RoleHost,` becomes `CAKeyTrustedAt(b, trust.RoleUser,` | TestVerifyHostIssue/`carried_draining_key_cert_keeps_window_fails` |
| M668 | audit hostissue.go | `CAKeyTrusted: trust.CAKeyTrustedAt(` becomes `CAKeyTrusted: l.carried \|\| trust.CAKeyTrustedAt(` | TestVerifyHostIssue/`carried_retired_key_cert_lifts_window_once`, `carried_draining_key_cert_past_end_lifts_window_passes` |
| M669 | audit hostissue.go | the trust check's second moved 3600 s earlier | TestVerifyHostIssue/`carried_draining_key_cert_past_end_lifts_window_passes` |
| M670 | audit hostissue.go | `hosts.record(c, body.CapSeconds, body.DirectoryVersion, false)` becomes `..., true)` | TestVerifyHostIssue/`carried_then_issued_then_switch_lifts_once` |
| M671 | audit hostissue.go | `Carried: l.carried,` becomes `Carried: !l.carried,` | TestVerifyHostIssue/`carried_draining_key_cert_keeps_window_fails`, `carried_then_issued_then_switch_lifts_once` |
| M672 | audit hostissue.go | `h.record(c, life, kid.Directory, true)` becomes `..., false)` | TestVerifyHostIssue/`carried_draining_key_cert_keeps_window_fails` |
| M673 | signer hostissue.go | `p.CAKeyTrusted = trust.CAKeyTrustedAt(...)` becomes `p.CAKeyTrusted = l.carried` | TestEmergencyHostCert/`carried_retired_key_cert_new_key_at_once` |
| M674 | signer hostissue.go | `p.CAKeyTrusted = trust.CAKeyTrustedAt(...)` becomes `p.CAKeyTrusted = false` | TestEmergencyHostCert/`carried_draining_key_cert_redelivered` |
| M675 | hostindex.go | `issuedUnderDir: kid.Directory, carried: true})` becomes `..., carried: false})` | TestEmergencyHostCert/`carried_draining_key_cert_redelivered` |
| M676 | hostindex.go | `reqSHA256: sha256.Sum256(b.Request)})` becomes `reqSHA256: sha256.Sum256(b.Request), carried: true})` | TestEmergencyHostCert/`carried_then_issued_then_switch_lifts_once` |
| M677 | hostindex.go | `Carried: h.carried}` becomes `Carried: !h.carried}` | TestEmergencyHostCert/`carried_draining_key_cert_redelivered`, `carried_then_issued_then_switch_lifts_once` |
| M678 | ca-rotation.md, P60 | `carried gets its certificate of the new key at once as well, since the emergency` becomes `carried gets none, since the emergency` | TestEmergencyRunbook/`ca_rotation_emergency` |
| M679 | host-setup.md, P61 | `trusts the key that signed it (retired, absent, or draining past its` becomes `names the key that signed it (retired, absent, or draining past its` | TestEmergencyRunbook/`host_setup_window` |
| M680 | host-setup.md, P62 | `revokes its CA key (UNVERIFIED: reasoned from the code, not run).` becomes `revokes its CA key.` | TestEmergencyRunbook/`host_setup_window` |

### Gates

- The base: the `test-time base:` line above (keyroster 327.025 s, signer 472.066 s, audit
  105.950 s), kept, under 24 h old.
- The delta gate (plan line 1106): exit 0; cmd/keyroster 327.553 s (+0.528 s against the base),
  internal/signer 423.303 s (-48.763 s), internal/audit 94.993 s (-10.957 s).
- The full gate (plan line 1108): exit 0 in 1006 s; golangci-lint `0 issues.` under linux,
  windows and darwin and on the `e2e,e2ekeyrotation` pass; capslock, the firewalls and the
  pinned-actions check clean.
- The publish scan (plan line 1110) and the authorship check (plan line 1112): exit 0.
- The files check (plan line 1104), unchanged: exit 1, `the branch's files are not exactly
  files_modified plus the SUMMARY`, on internal/signer/hostindex.go alone (deviation 16; this
  round changes no file outside files_modified). Its copy that also leaves out
  internal/signer/hostindex.go and changes nothing else: exit 0.

### CI on WF's head

GitHub listed the checks of WF's head only after the push had been registered; the watch ran
after a wait for that head and its six named checks, at most 15 minutes. The pull_request runs
for head ef367afa592eeb97518b810e1bf5db0e060c76c8: CI 48314713705, E2E 48314713613, E2E TPM
48314713456, PIV 48314713538, E2E distro 48314714315, E2E PKCS#11 48314713771, Systemd
48314713628, CodeQL 48314713496, Workflow lint 48314713880, PR title 48314713398. The first
verify command (plan line 1098) and the second (plan line 1100) exited 0; all 33 checks GitHub
lists for the PR passed.

| | 9.5p1 | 10.5p1 |
|---|---|---|
| `go test` (e2e-keyrotation) | 105.599 s | 105.796 s |
| PASS line | `--- PASS: TestEmergencyCARotation (70.48s)` | `--- PASS: TestEmergencyCARotation (70.00s)` |
| step 4, `waited_ms` | 33002 | 33003 |
| step 8, the next key, `waited_ms` | 33002 | 33002 |
| `go test` (e2e-rotation) | 662.386 s | 668.922 s |

The PR body was replaced through `scripts/gh-as-bot.sh pr edit --body-file`: its host-window
line, its count of pinned phrases and its UNVERIFIED list were no longer true. Read back, it
equals the file; the PR text scan (plan line 1116) and the auto-merge check (plan line 1118)
exited 0.

### This commit

Staged by path: this SUMMARY. Its `git diff --cached` was read whole after the last edit; the
staged-lines scan exited 0 before the commit. Its subject is `docs(03-13): record the third
round on the open PR`. The verify commands of Task 6 on its head run after its push and CI;
their results cannot be named in the commit they are about (deviation 14).

## Deviations from Plan

1. **The builder's error types (the plan's wording has no counterpart to copy).** The plan wraps
   the five BuildSuccessor refusals "as BuildSuccessor wraps CANext's own refusals". BuildSuccessor
   has no refusal of its own for CANext. CANext's errors come from Validate and the chain rule.
   G2 therefore follows the closest analogue, `applySwitch`:
   - `ErrInvalid` for the misuses (named twice, also changed by another CA change, a fresh key of
     another role, a generation the role already has);
   - `ErrVersionChain` for a promotion without a next entry, as for a switch without one.

   The texts are the dictated ones. Nothing changes what is accepted or refused.

   Ruling: accepted, the texts and what is accepted or refused are the dictated ones.
2. **The golden-update command's argument order (a plan command corrected, nothing loosened).**
   The plan writes `go test -run '^TestCeremonyGolden$' -update-golden ./cmd/keyroster/`.
   `go test` passes an unknown flag, and everything after it, to the test binary. The package was
   therefore not built (`no Go files` in the repository root, `[setup failed]`), and no file was
   written. G2 ran `go test -count=1 -timeout 15m -run "^TestCeremonyGolden$" ./cmd/keyroster/
   -update-golden` instead, the same correction as 03-12e2's deviation 2.

   Ruling: accepted, the same correction as 03-12e2's.
3. **The RED command keeps a copy of its log (an addition, its verdict unchanged).** Plan line
   879's command deletes its temporary directory, log included, at the end. The run replaced
   `rm -rf "$W"; exit $s` with `cp "$L" "$RED_SAVE"; rm -rf "$W"; exit $s`, so that the failures
   could be counted and named above. The checks themselves were run byte for byte.

   Ruling: accepted, the verdict is unchanged; a later RED may keep its log the same way.
4. **Further R2 leaves failed on the dictated pins (a RED wider than its list, nothing loosened).**
   At R2, four existing leaves of TestRootSignSuccessor (`rerun_signs_only_missing`,
   `ca_next_signs_and_verifies`, `ca_pubkeys_with_prev_refused`, `ca_flags_need_prev`) and
   TestRootSignSwitchFlags/`repeat_with_another_allowance_refused` failed besides the named ones,
   each on the dictated change of a pinned text (`successorInputs`, the `--ca-pubkeys` text and the
   need-`--prev` text). Each passes at G2.

   Ruling: accepted, they follow from the dictated pins.
5. **TestRevokeRefusalText names every missing text (a test reports more, nothing loosened).** Its
   loop over the wanted texts stopped at the first missing one (`t.Fatalf`), so the RED log would
   have held `an active or next CA key` but never `a CA key prepared on the signer`, which the RED
   command requires in the log. R3 changes that one call to `t.Errorf`, with the comment "Every
   missing text is named, not only the first (03-13)." Each row still fails when any wanted text is
   missing, and the refusal check before the loop still stops the row.

   Ruling: accepted, every wanted text is still asserted and the RED's required log texts are
   printed.
6. **`retired_key_file_deleted_start_and_sign` uses 03-12e's file-check double, not a real
   software backend (a test fixture chosen, its claim narrowed).** The plan reads "software
   backend: the retired generation's `.age` file removed, a start and a signature with the new key
   succeed". The switch-kit fixtures run on the `genBackend` double, and a real software backend
   would need the age scrypt work factor, which `internal/keystore/software` does not export, so
   each start under `-race` would pay the default scrypt cost (not measured). The leaf therefore uses
   the pattern of 03-12e's `software_file_held`: `softwareHolds{genBackend: k.gb, stateDir: dir}`,
   whose Holds is the software backend's own file check (`software.GenerationHeld`) over a state
   directory whose `software/user.age` (generation 1's file name) was written and removed, and
   `k.gb.drop` removes generation 1 from the double as well, so a start that opened the retired
   key would fail. A start and a signature with the new key succeed. What this proves: the signer's
   start neither needs nor opens the retired generation, and the software backend's file check
   reports it absent. What it does not prove: a start of the real software backend (age decryption
   of the new generation's file) with the retired file gone. Task 5's wording of this step should
   carry that limit (UNVERIFIED for the real software backend) unless a later run exercises it.

   Ruling: accepted with its limit; the leaf proves that a start does not open the retired key
   and that the new key signs, and a start of the real software backend with the retired key's
   file gone stays UNVERIFIED, to be said so wherever Task 5's runbook text or this SUMMARY
   speaks of it.
7. **UnrevocableKeys' state test is two `if` statements, not a `switch` (lint, nothing changed).**
   The first G3 build tested the CA entry's state in an untagged `switch`, which staticcheck
   (QF1002) flags. A tagged `switch ca.State` would make M546 and M547 impossible as one
   replacement without a duplicate-case build failure, so G3 uses two sequential `if` statements
   (`if ca.State == "active" || ca.State == "next" {` and
   `if ca.State == "retired" || ca.State == "draining" {`). Behaviour is identical; lint was re-run
   under all three configurations on the committed content.

   Ruling: accepted, the set is the dictated one and each mutant's target stayed unique.
8. **The closure's append line assigns instead of declaring (a compile fix, nothing changed).**
   The dictated read of `db.RevocationsTx(ctx, tx)` at the top of the `lw.logTx` closure in
   `prepareGeneration` declares `revs, err :=`, after which the closure's existing
   `_, err := lw.appendLocked(...)` no longer compiles (`no new variables on left side of :=`).
   G3b changes that one line to `_, err = lw.appendLocked(...)`. The closure returns the same error
   in every case; nothing is accepted or refused differently.

   Ruling: accepted, a compile fix with no change of behaviour.
9. **"The old key in the backend" labels the software backend's start UNVERIFIED (a claim
   narrowed to what ran, per the ruling on deviation 6).** Block B3 (plan lines 396 to 595)
   ends that paragraph with "A signer start and a signature with the new key after the file was
   deleted run in CI for the software backend; the removal is UNVERIFIED on the agent, tpm and piv
   backends and on a real signer host." What runs in CI is deviation 6's leaf, on the file-check
   double, not a start of the real software backend. W5 writes instead: "A signer start that does
   not open the retired key, the software backend's file check reporting the deleted file absent,
   and a signature with the new key run in CI; UNVERIFIED for the real software backend: no test
   starts it after the retired key's file was deleted. The removal is UNVERIFIED on the agent, tpm
   and piv backends and on a real signer host." No pin fixes the replaced words; P16 and P17 are
   unchanged and found, and M577's target stays on one line. The procedure the operator follows
   (stop the signer, delete the file as the signer's user, record it) is the dictated one; only
   the statement of what was tested is narrowed. The plan's "What stays UNVERIFIED" calls the
   software backend's start without the file unit-tested; that unit test is deviation 6's leaf,
   with the same limit.

   Ruling: accepted, the UNVERIFIED label is required and no pinned words changed.
10. **Three one-line replacements stayed on their line (formatting, no word changed).** B1 in
    ca-rotation.md (`generations and, from 03-13b and 03-13c, by the log and ops keys. A slot is
    never`, 81 columns) and two of B7 in signer-install.md (`rotation_role_not_supported`'s
    bullet, 89 columns, and `the log and ops keys from 03-13b and 03-13c included, ...`, 81
    columns) replace a text on a single line and were left on that line rather than rewrapped at
    about 72 columns, so that the diff shows the replaced words only. The rendered Markdown is the
    same either way, and every pin and mutant target is found whatever the wrapping. The longer
    lines inside B3 are the plan's block, copied exactly.

    Ruling: accepted, formatting only.
11. **The plan's text names a key `KN` at line 327, not `K2` (one byte of the plan, before its
    commit).** The plan's text at line 327 named a key `K2` (in `caGenBody(t, "user", 2, K2)`,
    a descriptive name in the description of the leaf `prepare_other_key_verifies`), which the
    plan's own publish scan reads as a label and refuses. The name was changed to `KN` in the
    plan before it was committed: one byte, and no test, code or command changed. The sessions
    before the last one ran from the text with sha256
    836d98ac827531a31fb60bde3dc2af55c2ed80d4c7ffee42543864ae4112e63f, which differs from the
    committed text (the `plan file sha256:` line above, the same size) in that one byte.

    Ruling: accepted, the scan's pattern is unchanged.
12. **The plan file's staged diff was checked by its blob, not read whole (the read narrowed).**
    The Delivery protocol asks every staged diff to be read in full before each commit. The plan
    file's staged diff in P6 (1,589 lines, 364,500 bytes) was saved to a file outside the
    repository; its staged blob was checked by size (322,074 bytes) and sha256 against the
    `plan file sha256:` line, which names the committed text, and the diff's file header was
    read. Its text was not read line by line in this session. The three early plans' diffs were
    read whole, and the publish scan ran over all four files.
13. **The PR body went through `--body-file`, built from the plan's bytes (a command form, the
    text unchanged).** `gh pr create` without a terminal needs the body as an argument or a file.
    The ten lines of step 2 were taken from plan lines 1080 to 1089 by a script that removed only
    the list indent, written to a file outside the repository, scanned, and passed with
    `--body-file`, with `--base main` and `--head` named, as 03-12g's deviation 8 did.
14. **The CI record is of P6's head (an order of steps, nothing loosened).** Step 5 records both
    key-rotation lanes' times, TestEmergencyCARotation's durations, its WaitedMS readings and the
    run IDs in the SUMMARY. The SUMMARY commit starts a new CI round of its own, whose results
    cannot be written into the commit they are about, so the record above was taken from the
    pull_request round of P6's head, whose tree outside .planning is the same as this commit's,
    after the first and second verify commands passed on it with P6 as HEAD; the two commands
    are run again on this commit's head after its push.
15. **This SUMMARY's last staged diff was read in part (the read narrowed; the record corrected
    in the second round).** The Delivery protocol asks every staged diff to be read in full after
    the last edit. In the first record's commit, this SUMMARY's staged diff was read whole before
    its two last small edits; after them only the difference between the staged diff before and
    after those edits was read. The paragraph under "This commit" of Task 6 said otherwise and
    now says this. The second round's record commit read its staged diff whole after its last
    edit.
16. **internal/signer/hostindex.go changes, outside files_modified (one file more on the branch;
    the check unchanged).** The owner's decision 2 of 2026-12-09 sets `Carried` where the signer
    builds its `cert.HostPrev` and where its recovery path sets the latest certificate, both in
    internal/signer/hostindex.go, which the plan's files_modified (55 files) does not list. The
    fourth verify command (plan line 1104) therefore fails on that file alone: it was run
    unchanged and its failure recorded, and a copy that differs only in leaving that one file out
    of the comparison exited 0. files_modified, its count 55 and the command are unchanged.
17. **The second round's rule for a carried host certificate is narrowed (the owner's decision;
    the second round's record kept).** The owner's decision of 2026-12-09 for the third round
    keeps the window of a carried latest host certificate only while the bundle in force trusts
    its signing key for the host role. The section of the second round (session 5) stays the
    record of what that round did, with two corrections: its fixture count (three fixtures,
    behind four leaves) and its bullet on the host window under "Where the code now differs from
    the plan's text", which now states the code after the third round. The third round changes
    no file outside files_modified.

## What stays UNVERIFIED

In the words of the plan ("What stays UNVERIFIED"):

- The host and machine roles of an emergency replacement end to end (unit tests of the rule, the builder, the signer and audit only); a client's refresh after a host-CA replacement (03-12g's TestHostCARotation covers the refresh path, not an emergency); an automation account after a host-CA replacement by a prepared key, which `keyroster machine renew` leaves without the new line until an admin's sync (reasoned from 03-12g's step, which adds lines only over names a trusted line already carries, and from the narrowing that runs before it).
- A host certificate of the new key right after a host-CA change: `cert.HostCertRecent`, the signer (`TestEmergencyHostCert`) and audit (`TestVerifyHostIssue`'s two `host_ca_change_` leaves) run it in unit tests; no agent host asks for it, takes it or serves it in any test, so that a host's sshd presents the new certificate before its next renewal is reasoned, not run.
- A host key whose latest certificate a revocation recovery carried, after a change of the host CA key: `cert.HostCertRecent`'s `carried_prev_keeps_window`, `carried_untrusted_key_lifts_window` and `issued_trusted_key_lifts_window`, `TestCAKeyTrustedAt`, the signer's `carried_retired_key_cert_new_key_at_once`, `carried_draining_key_cert_redelivered` and `carried_then_issued_then_switch_lifts_once`, and audit's `carried_retired_key_cert_lifts_window_once`, `carried_draining_key_cert_keeps_window_fails`, `carried_draining_key_cert_past_end_lifts_window_passes` and `carried_then_issued_then_switch_lifts_once` run it in unit tests; no agent host does, and ca-rotation.md and host-setup.md label it UNVERIFIED on a real host. The signer's answer past a draining key's end runs in audit's `carried_draining_key_cert_past_end_lifts_window_passes` only; no signer leaf issues past that end.
- A carried host certificate of a draining host CA key that an admin revoked by key: the bundle still trusts the key, so the signer re-delivers the certificate inside its window, and the agent refuses it because the KRL revokes its CA key (internal/agent/hostcert/hostcert.go, `k.RevokesKey(ca)`); reasoned from the code, not run, and host-setup.md labels it so.
- The emergency retirement of a draining key end to end: TestCATransitions' `emergency_retires_draining_ok`, the builder's `retires_draining_and_next_ok` and TestCAChanges' `emergency_retires_draining` run it; no signer install, agent or sshd does.
- A log with no `ca_init` entry: the signer of this version writes one at its genesis (internal/signer/trust.go:46, :154); audit verify's refusal of an unrecorded active entry above generation 1 in such a log, and its acceptance of an honest one, run in audit's unit tests only.
- The refusals around a prepared key (a revocation by key of a prepared generation, and prepare of a key the KRL revokes) run in the signer's and audit's unit tests only; the runbook's check before signing (block B3) runs on no host.
- That a signer before this version writes a log this version's audit verify refuses (a key revocation of a prepared key no bundle names, or a prepare of a key the KRL revokes by key): reasoned from the code at BASE (internal/signer/revoke.go:243, internal/signer/rotate.go:219). The refusal of such a log runs in audit's unit tests (`revoke_prepared_key_refused`, `prepare_revoked_key_refused`, on logs built entry by entry as such a signer writes them); no test runs a signer of BASE and then the audit of this version over its log, and the runbook's advice for that case (block B3) runs on no host.
- A draining key revoked by key against a real sshd: the signer's `revoke_draining_ca_key_accepted` and audit's `revoke_draining_ca_key_verifies` run, nothing with sshd; the entry stays draining until its trusted until.
- A machine or host CA key revoked by key. For the machine CA, that sshd on each host that applies the KRL refuses the key's certificates is reasoned from the user case, which the e2e test runs. For the host CA, the entry reaches clients through the KRL their `RevokedHostKeys ~/.ssh/<krl>` line names (cmd/keyroster/knownhosts.go:39, :89), not sshd on the hosts; a host that kept the old bundle sees its own certificate as revoked (internal/agent/hostcert/hostcert.go:671, `k.RevokesKey(ca)`; `Due` returns `revoked`, :906-907) and asks for one it cannot accept until it applies the successor. Both are reasoned from the code and run in no test.
- That `keyroster machine renew` without `--if-due` replaces a certificate of a draining machine CA key revoked by key, while `--if-due` keeps it until it is due (cmd/keyroster/machinerenew.go:338-346; it never reads the KRL, :483): reasoned from the code, not run.
- An agent older than this build given an emergency bundle (the KRL-alone path is reasoned from internal/agent/state/verify.go:211-243 and not run on an older build).
- A machine-CA replacement on a host with probe self-tests on, and how long its pause is (reasoned bound: `probe_cert_recent` for min(3600, L/3) seconds, internal/signer/probeissue.go:131-135, plus the gate's budget and back-off, internal/agent/apply/probegate.go:548-556, so about an hour); 03-16 tests it (the owner's third default).
- A two-role replacement and the empty `user_ca_keys` of its intermediate step.
- The manual removal of a retired key on the agent, tpm and piv backends and on a real signer host (the software backend's start without the file is unit-tested).
- The `krl_too_large` remedy (no test fills the KRL to 4 MiB and then replaces the CA).
- Every step on a real host, and Windows.

The item on the manual removal of a retired key calls the software backend's start without
the retired key's file unit-tested. That unit test is
`retired_key_file_deleted_start_and_sign`, which runs on the file-check double of deviation 6,
not on the real software backend; a start of the real software backend with the retired key's
file deleted therefore stays UNVERIFIED as well, as ca-rotation.md says (deviation 9).
