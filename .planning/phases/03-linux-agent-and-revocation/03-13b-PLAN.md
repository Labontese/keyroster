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
  - cmd/keyroster-signer/export.go
  - internal/audit/verify.go
  - internal/audit/export.go
  - internal/audit/export_test.go
  - internal/audit/fuzz_test.go
  - internal/audit/logkey_test.go
  - internal/audit/verify_test.go
  - internal/tlog/leaf.go
  - internal/tlog/leaf_test.go
  - internal/tlog/certs_test.go
  - internal/tlog/fuzz_test.go
  - docs/format-registry.md
  - internal/signerdb/log.go
  - internal/signerdb/db_test.go
  - cmd/keyroster/audit.go
  - cmd/keyroster/audit_test.go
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
    - "Owner decisions (2026-12-11): every log-key change in an export carries its seal, the old key's checkpoint of exactly the size that first covers the change's install entry, and audit verify demands it, recomputing that root from the entries; export-log writes the seals and no code deletes a checkpoint row; audit verify names the log key that signed the final checkpoint and says when an export ends at a change"
    - "Owner decisions (2026-12-11, the signer's walk): every signer walk, doctor's included, refuses logged bundles that are not a chain (each after the first the next version, naming the one before it by its SHA-256; logged_bundles_not_chained) and a log-key change to no higher log generation than the one in force (log_key_not_newer); the install of a log-key change commits a log_key_handover entry signed by the new key in the same transaction as the bundle_install entry and its seal, and every walk refuses a log whose latest checkpoint the size rule gives to an earlier key (log_ends_at_seal); a --previous may still be the seal"
    - "D-14: audit verify accepts a log-key change through a root-signed successor, keeps checking every logged entry across it, certificates of both generations included, and opens the final checkpoint and --previous under the key in force at their size"
    - "The chain rule accepts a log or ops entry that is unchanged or a key equal to no key of the previous bundle or of the rest of the successor, and nothing else"
    - "root sign --log-rotate needs its fingerprint and refuses a wrong one (log_rotate_fingerprint_mismatch) before writing; every successor ceremony prints a changed-or-unchanged line for the log and the ops key"
    - "Signer paths and doctor find the log and ops keys of the bundle in force by key; a start that cannot open one is refused bundle_key_unavailable, with no fallback"
    - "install-bundle installs a newer log generation sealed by the old key and taken over, in the same transaction, by the new key's log_key_handover entry, refuses each unusable key, older generation or missing export by name with nothing written, and the next start signs with the new key without opening the old one; prepare --role log works, ops stays refused"
    - "TestLogKeyRotation passes in both e2e-keyrotation lanes with no new check; revoke recover verifies across a rotation; the runbook procedure is pinned"
  artifacts:
    - path: "internal/trust/onlinekeys.go"
      provides: "the chain rule for the ops and log entries of a successor"
    - path: "test/e2e/key_rotation_test.go"
      provides: "TestLogKeyRotation"
      contains: "func TestLogKeyRotation("
    - path: "internal/tlog/leaf.go"
      provides: "leaf kind 17, log_key_handover: the new log key's first entry, right after the change it takes over"
      contains: "KindLogKeyHandover"
  key_links:
    - from: "internal/signer/drain.go"
      to: "internal/signer/logstate.go"
      via: "the install of a log-key change commits its log_key_handover entry in the transaction of the bundle_install and its seal, so the walk's log_ends_at_seal refuses no log an honest signer wrote"
    - from: "internal/trust/successor.go"
      to: "internal/trust/onlinekeys.go"
      via: "BuildSuccessor runs checkSuccessorChain, so root sign never signs a log or ops change the rule refuses"
    - from: "internal/audit/export.go"
      to: "internal/audit/verify.go"
      via: "export-log's checkpoint line carries the seal of every change below its final size, which Verify demands (log_key_change_unsealed)"
    - from: ".github/workflows/e2e.yml"
      to: "test/e2e/key_rotation_test.go"
      via: "the e2e-keyrotation job's -run list and PASS loop name TestLogKeyRotation"
---

<objective>
The log-key rotation (D-14, KEY-08), the second of the four plans the owner cut the old 03-13 into on 2026-12-05. KEY-08 stays pending until 03-13c.

Today the log key chosen at ca-init never changes: the chain rule has no rule for a successor's log and ops entries, the signer opens both keys from the ca-init rows and refuses a change at install, and audit verify refuses a change ("log key change unsupported") and opens checkpoints with one key. After this plan one root ceremony replaces the log key, the old key seals the old history, the new key's first entry takes over in the same transaction, the signer continues under the new key, and exports from both sides verify, each carrying the seal of every change it spans. Every signer walk reads the logged bundles as one unbroken chain that never returns to an earlier log key, and refuses a log that rests at a seal.

Out of scope: the ops-key rotation (03-13c), old-key removal and restore cases (03-13d), witnesses (Phase 4). No module, route or CI check is added. The format changes are the `seals` key of an export's checkpoint line and leaf kind 17, `log_key_handover` (owner decisions of 2026-12-11; the kind is the planner's design within them, planner decision "The handover entry").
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
- **Every change is proven by the old key inside the export (2026-12-11).** For each log-key change whose install entry is at index i, the export carries the old key's checkpoint of size i+1, the seal, and audit verify demands it. Verify recomputes the root of the first i+1 entries, compares it with the seal's root and requires the size to be exactly i+1: a signature check alone is not enough. The signer signs and keeps each seal, and export-log writes them.
- **The report names the key behind the export (2026-12-11).** audit verify shows which log key signed the final checkpoint, and says so when an export ends exactly at a change, whose final checkpoint is then the old key's. The log key of the end bundle alone is no longer what an auditor is shown as the key that vouches for an export.
- **The signer's walk reads the logged bundles as a chain (2026-12-11).** Every signer walk, doctor's included, requires each logged bundle after the first to be the next version and to name the one before it by its SHA-256, as audit verify's successor chain does, and a log-key change to name a higher log generation than the one in force (no going back, 2026-12-10). A log that breaks either is refused by every walk.
- **The new key takes over in the install's transaction (2026-12-11).** The install of a log-key change commits, in the same transaction as the bundle_install entry and its seal, an entry signed by the new key that covers the change, so an honest signer never rests at the old key's seal; every signer walk refuses a log whose latest checkpoint the size rule gives to an earlier key. A `--previous` may still be a checkpoint taken at the seal, opened under the old key; only the latest stored checkpoint may not be the old key's.
- **Process (2026-12-09).** Thin slices, each its own pull request of at most about 1,500 changed lines, each leaving main working; full process only for slices changing internal/trust, internal/signer, internal/audit or internal/krl, light otherwise; executors get goals and required tests, not dictated code.
- **Standing.** 03-13-PLAN.md's owner decisions of 2026-12-05 hold (among them: the new log key lives in the same backend with the custody of generation 1, T-03-487; the e2e-keyrotation lane stops at 900 s).

Defaults the owner was told (not his decisions):
- The start refusal for an unopenable key of the bundle in force has its own name, `bundle_key_unavailable`; `ops_key_unavailable` stays the running signer's KRL-publish refusal, as revoke.md and signer-install.md describe it.
- A log rotation in the same ceremony as a CA change is allowed in code and advised against in the runbook (precedent: "one role per ceremony advised", 2026-12-05).
- S2 prints the changed-or-unchanged line for both keys; 03-13c then only adds its ops flag.

## Planner decisions

- **The size rule.** The checkpoint of size N is verified under the log key of the bundle in force after the first N−1 leaves (none installed: the first bundle's key, equal to the ca-init key). So the checkpoint that first covers a change's install leaf is the old key's, every later one the new key's, and a checkpoint is opened with the key its claimed size picks. Audit (S3) and the signer's start-up check, `openPrevious`, `CheckLog` and `LogDrain` (S6a) apply this one rule. In the signer, after the owner decisions of 2026-12-11, the rule picks an earlier key only for a `--previous`: the latest stored checkpoint must be one the rule gives to the last key the logged bundles name, the key in force (`log_ends_at_seal`).
- **The seals and their place in the export.** The seal of a change whose bundle_install entry is at index i is the checkpoint of size i+1, which the size rule gives to the old key. export-log writes the seals on its last line, the checkpoint line: `{"checkpoint":"<signed note>","seals":["<signed note>",...]}`.
  - One entry per change whose seal size is below the final size, in ascending size. A change at the last entry has no entry: the final checkpoint is its seal. A log with no such change has no `seals` key, so its export is byte for byte today's.
  - The seals ride the checkpoint line, not lines of their own, so an export keeps one line per entry and its checkpoint line last. The restore runbook's release check counts on that (`wc -l` minus one, `sed -n` by entry), and every reader of the last line keeps working: audit verify's and revoke recover's read the checkpoint and ignore other keys; install-bundle's strict reader learns to accept `seals` (S6a).
  - Verify refuses, as `log_key_change_unsealed` naming the change's bundle version, entry and old key (for an entry that seals no change, its size): a change below the final size without its seal; a seal that is not signed by the old key under the old key's origin, whose size is not exactly i+1, or whose root differs from the root of the first i+1 entries; an entry that seals no change (a size that is no change's seal size, the final size, or beyond the log); a duplicate or an entry out of ascending order. An empty `seals`, or `seals` on a leaf line, is refused as a malformed line.
  - A verifier from before this plan refuses an export that carries `seals`: it parses strictly and the key is unknown to it. So no verifier accepts a change without its seal, and a single-key export verifies in every version. An install-bundle from before S6a refuses a `--previous` carrying `seals` (`install_previous_invalid`); only a log that holds a change has one. A verifier from before S6h likewise refuses an export holding a `log_key_handover` entry, when it decodes the leaf: tlog's body check refuses kind 17 ("audit: entry N: tlog: malformed leaf: unknown kind 17"), before audit verify's kind switch.
  - Each note is at most `tlog.MaxCheckpoint` (16 KiB) and a signer's is a few hundred bytes, so the last line stays inside install-bundle's 1 MiB `--previous` tail for any realistic number of changes.
- **Seals are never pruned.** A seal is the `checkpoint` row of its size (one row per size, primary key `size`, migration 0002); there is no separate store. At this plan's base no code deletes or rewrites a `checkpoint` row: signerdb inserts one through `PutCheckpoint` in each append transaction and reads the latest (`latestCheckpoint`), migrations 0003 to 0006 do not touch the table, and only tests that forge a database delete or edit rows (internal/signer log_test.go, rotate_test.go, trustanchor_test.go; cmd/keyroster-signer doctor_test.go). No slice may add such code, test files aside; S6a's and S6b's verify gate it. The start checks only the latest checkpoint, so a seal removed by someone who rewrites the database surfaces when export-log refuses (`log_key_change_unsealed`), and in audit.
- **No going back lives in the signer and audit.** Bundle entries carry no generation, so the chain rule only refuses keys of the previous bundle; agents (chain rule only) would accept a return to a key two bundles back, which every signer refuses (the install against the stored rows, S6b; every walk against the ca_init and ca_generation entries logged before each bundle, S6a) and audit refuses (logged ca_generation entries).
- **The walk reads the logged bundles as a chain** (owner decision of 2026-12-11). Each signer walk, in `loggedInstalls.add`, which `rebuildLogFromWith` and doctor's `CheckTrust` both call, requires: the first logged bundle is version 1 with the genesis prev and names log generation 1 (as the genesis install does); every later one is version prev+1 and carries as `prev` the SHA-256 of the previous logged bundle's bytes (the logged bytes are canonical: the next install's successor check requires it); each body's `bundle_version` is its bundle's version; a bundle naming another log key than the one before it names a log generation logged before it, with equal algorithm and custody, above the one in force. The hash chain is what closes the made-up-bundle shape: when the bundle in force is genuine, every logged bundle before it is the genuine history, so no made-up bundle can sit between real ones and a real bundle cannot be logged twice.
- **The walk checks no root signature.** It could: `trust.VerifySelfSigned` for the first logged bundle, then `trust.VerifySuccessor` for each later one, a few signature checks per install, and installs are rare. It is left out for three reasons. (1) The only roots the walk could check against are those the log supplies: the signer keeps no root pins (install-bundle takes `--pin` for the genesis install only and stores none), so the first logged bundle's roots are whatever a rewriter wrote, and a rewriter refused for a made-up successor rewrites from the genesis bundle instead, which costs nothing more. (2) `CheckTrust`'s documented residual already covers that case: a database rewritten consistently with keys and roots of the rewriter's choosing passes every signer check, and the check that holds is `keyroster audit verify --pin`. (3) The start verifies no root signature of the stored bundle either (`checkStoredTrust`), so a signature check in the walk alone would suggest a guarantee no signer check gives. So a made-up bundle logged last, chained to the genuine one before it and naming a log generation the backend opens, is not refused by the walk: it is that residual (T-03-497).
- **The handover entry** (owner decision of 2026-12-11, its shape the planner's). The install of a log-key change appends, right after the bundle_install entry at index i, an entry of the new leaf kind 17, `log_key_handover` (`KindLogKeyHandover`), whose body names the installed bundle's version and the old and new log key. The size rule already gives its checkpoint, of size i+2, to the new key, so the size rule, the seal format and S3's seal checks stay as they are. Rejected:
  - a co-signature by the new key on the seal: the latest checkpoint would still be one the size rule gives to the old key, which the owner's walk rule refuses, and audit verify ignores a signature under another name (`tlog.OpenCheckpoint`), so it would prove nothing to an auditor;
  - a second note of size i+1 by the new key: the `checkpoint` table holds one row per size, and it contradicts the size rule;
  - an entry of an existing kind: `refusal` and `clock_regression` would record events that did not happen (audit counts the first as a refusal, and its entry-ahead refusal tells auditors to read the second as a clock episode), `refusal_summary` needs at least one count and adds to the summarized refusals, `krl_publish` is the ops key's and publishes a KRL, `ca_generation` records a new key, and a re-logged `bundle_install` or `directory_install` is refused by the version rules (audit's, and the walk's chain rule).
  A new kind touches `Kind.valid`, the registry, `every_kind_is_classified`, audit verify's kind switch, whose default refuses an unknown kind, and export's `decodeLeaf`; no agent reads the audit log (no package under internal/agent imports internal/tlog), and revoke recover reads exports through audit verify. Audit verify accepts the entry only right after a change and naming it, and does not demand it: every checkpoint after a change's seal is already the new key's, so a demand would prove nothing more and would refuse S3's merged leaves. That new kind is S6h's.
- **A log resting at a seal.** An honest signer never leaves one: the install writes the bundle row, the bundle_install entry, its checkpoint (the seal), the handover entry and its checkpoint in one `logTx`, so a crash or a failed COMMIT leaves the database before the install or after the handover. No signer before S6b writes a change at all. A database found resting at a seal is therefore not one an honest signer of this plan wrote: every walk refuses it `log_ends_at_seal` (start, install-bundle, prepare, retire-key, doctor), naming the change's entry, bundle version and old key. There is no way out in this plan, deliberately: the operator treats the database as rewritten, keeps it, compares it with the last off-box export (`keyroster audit verify --previous`) and restores; restore across a rotation is 03-13d's. export-log, which is no walk, still exports such a database, and audit verify reports that export as ending at the change (S3).
- **A log without ca_init.** Audit counts the first bundle's log key as generation 1, so a return to it is refused either way.
- **Names.** New: `log_rotate_fingerprint_mismatch`; `rotated_key_unavailable` (the new key does not open at install, or its handover signature does not verify under the bundle's key); `log_key_not_newer` (the new key is no stored log generation above the one in force); `bundle_key_unavailable` (a key of the bundle in force does not open: at start, and the old key at install; and the earlier key a `--previous` of an earlier segment's size needs); `log_key_change_unsealed` (a change without a valid seal: audit verify, and export-log for a seal not stored); the export key `seals`; audit verify's line prefix `checkpoint signed by: ` and its JSON fields `checkpoint_key` and `ends_at_change`; and, from the owner decisions of 2026-12-11, `logged_bundles_not_chained` (the walk's chain rule), `log_ends_at_seal` (a log whose latest checkpoint the size rule gives to an earlier key), the leaf kind 17 `log_key_handover` (`KindLogKeyHandover`) and audit verify's `log_key_handover_invalid` (that entry anywhere but right after the change it names, or naming another version or key). `log_key_not_newer` is also the walk's name for a logged change to no higher generation. Reused: `install_previous_required`, `install_previous_invalid`, `install_previous_not_extended`, `rotation_role_not_supported`.
- **The generation rule is for the log key**; the signer keeps refusing any ops change until 03-13c.
- **S6 is cut in three.** With the seals, S6 is estimated above 1,500 changed lines, so it is three pull requests: S6a (start, doctor, `--previous` and export-log read a log with segments, export-log writes the seals, and every walk applies the chain rule and refuses a log resting at a seal), then S6h (tlog and audit verify know the `log_key_handover` entry), then S6b (install-bundle writes the change and its handover). S6a carries the export writer so that every signer able to write a change exports its seals. S6h was added by the owner decisions of 2026-12-11: it changes internal/audit/export.go after S6a and must merge before S6b, the first signer that writes the entry. S6a's tests do not need it: they follow each change with a filler entry under the new key, since the walk's rules do not read that entry's kind.
- **S6b before S5.** `prepareGeneration` itself refuses role log today. S6b lets the internal `prepareGeneration` accept log while the exported `PrepareGeneration`, which the command calls, still refuses it; S6b's tests prepare real log generations that way; S5 opens the command.

## Slices and order

Merge order **S1, S2, S4, S3, S6a, S6h, S6b, S5, S7, S8**. S1, S2 and S4 share no file. S3 precedes S6a and S6b, so no signer writes a log audit cannot read; S6a precedes S6b, so every signer able to write a change exports its seals and refuses a log resting at a seal; S6h follows S6a (both change internal/audit/export.go) and precedes S6b, so audit reads the handover entry before any signer writes it; S5 and S7 follow S6b, so no prepared log key or signed bundle exists that no signer can install. The owner decisions of 2026-12-11 on the signer's walk change S6a, add S6h and change S6b and S8; S1, S2, S4 and S3 (merged) and S5 and S7 are unchanged by them.

| id | goal | risk class | depends on | est. lines |
|---|---|---|---|---|
| S1 | A successor changes the log or ops key only to a key the previous bundle never held; the builder can set a new log key | full | none | 400-600 |
| S2 | Every successor ceremony shows whether the log and ops keys change | light | none | 250-400 |
| S4 | The signer and doctor find the log and ops keys from the bundle in force; an unopenable one stops the start by name | full | none | 450-700 |
| S3 | audit verify follows a log-key change under the size rule, demands each change's seal, and names the key that signed the final checkpoint | full | S1 | 1,100-1,450 |
| S6a | start, doctor, `--previous` and export-log read a log with segments; export-log writes the seals; every walk reads the logged bundles as a chain and refuses a log resting at a seal | full | S1, S3, S4 | 1,350-1,500 |
| S6h | tlog and audit verify know the `log_key_handover` entry | full | S6a | 350-550 |
| S6b | install-bundle writes a newer log key sealed by the old one and taken over by the new one in one transaction, and the start continues on it | full | S6a, S6h | 800-1,250 |
| S5 | `ca-rotate prepare --role log` | full | S6b | 200-350 |
| S7 | `root sign --log-rotate FILE --log-rotate-fingerprint SHA256:...` | light | S1, S2, S6b | 250-400 |
| S8 | End to end in CI, `revoke recover` across a rotation, the runbook | light | S3, S5, S6b, S7 | 600-900 |

S3's estimate counts what its branch already holds (about 550 changed lines of code and tests at its GREEN commit). If S3 passes about 1,500, its last part, the audit verify line and its tests in cmd/keyroster, is cut out as S3b and merges before S6a.

S6a's estimate counts as the stop rule does, code and tests against its base: its branch holds 1,107 (1,052 insertions, 55 deletions at 4413359), and the amendment of 2026-12-11 adds about 100 to 150 lines of code and 250 to 350 of tests, less the four leaves its new tests replace and the `loggedKeys` path it removes. If its RED commit shows it heading past about 1,500, the `--previous` reader and TestInstallBundlePreviousSeals (cmd/keyroster-signer/install.go and rotate_test.go, about 55 lines) move to S6b, which then also lists those two files: before S6b no signer writes a seal, so no `--previous` carries one.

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

Out of scope: generations (S3, S6b), the ceremony lines (S2), the flag (S7), the ops builder field (03-13c). Stop rule as in the context.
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

Out of scope: accepting a changed key (S6b) and the size rule in the signer (S6a), prepare `--role log` (S5). Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/signer/ ./cmd/keyroster-signer/ && test -z "$(gofmt -l internal/signer cmd/keyroster-signer)" && go test -race -count=1 -timeout 15m -v -run "^(TestOnlineKeyInForce|TestStartBundleKeyUnavailable|TestInstallStillRefusesKeyChange)$" ./internal/signer/ && go test -race -count=1 -timeout 15m ./...' && B=<the slice base SHA> && test -z "$(git diff --name-only "$B" -- internal/signer/recovery_test.go)"</automated>
    <fails_when>non-zero exit: a test fails, or recovery_test.go (which pins ops_key_unavailable) changed</fails_when>
  </verify>
  <done>No path reads the log or ops key from the ca-init rows; an unopenable key of the bundle in force stops the start by name; every existing test passes unchanged.</done>
</task>

<task type="auto" tdd="true">
  <name>S3: audit verify across log-key changes, with the seals and the checkpoint's signer</name>
  <files>internal/audit/verify.go, internal/audit/export.go (the `ExportLine` type only: `Export` writes no seal before S6a), internal/audit/logkey_test.go (new in S3), internal/audit/verify_test.go (fixture helpers, and TestVerifyAnchoring's `log_key_change` case, which pinned "log key change unsupported" and changes with it), internal/audit/fuzz_test.go (a seed), cmd/keyroster/audit.go, cmd/keyroster/audit_test.go</files>
  <behavior>
    - An export whose bundles change the log key verifies; its final checkpoint and `Previous` are opened under the size rule; a change is accepted only to a logged ca_generation of role log (alg, custody equal) above the generation in force. This replaces `anchor.installAt`'s "log key change unsupported".
    - With the install leaf at index i, the checkpoint of size i+1 verifies under the old key; a larger size under the old key, or a size up to i+1 under the new key, is refused.
    - Every change below the final size is accepted only with its seal on the checkpoint line, checked as the planner decision "The seals and their place in the export" states, per the owner decisions of 2026-12-11: opened under the old key and its origin, size exactly i+1, root equal to the root Verify recomputes from the first i+1 leaves. A change at the last leaf is sealed by the final checkpoint itself. Each refusal there names `log_key_change_unsealed` and the change's bundle version, its entry and the old key (for an entry that seals no change, its size); the malformed-line refusals keep the parser's wording.
    - The report names the log key that signed the final checkpoint (suggested `Report.CheckpointKey`) and whether the export ends at a change (suggested `Report.EndsAtChange`), per the owner decision of 2026-12-11; `Report.LogKey` stays the end bundle's key. `keyroster audit verify` prints, after the `last entry time:` line, one line starting `checkpoint signed by: ` that names that key; for an export that ends at a change it also says that its final checkpoint is the old key's seal, names the new key and the bundle version, and says the new key has signed nothing in this export. `--json` gains `checkpoint_key` and `ends_at_change`. The OK line, `log_key` and every other line keep their text and order, so the existing pins of the output hold (TestVerifyOutput, the `lineAfter` checks of audit_test.go, test/e2e's JSON `log_key`).
    - Every logged entry is checked across the change as today. An export without a change carries no `seals` key and verifies as today. The doc comments of `Verify` and `install` describe both rules and the seals. The `logChange` comment no longer says that only a hand-built registry reaches the algorithm refusal: a ca_init entry that records the log key under another algorithm reaches it through Verify.
    - S3 claims no export writer: `Export` writes no `seals` until S6a, so every export across a change in S3's tests is assembled by the test.
  </behavior>
  <action>
S3's branch holds a RED and a GREEN commit made under the earlier text of this task (68c6110, f31f715). The rework adds a RED commit for the new and changed leaves, then a GREEN commit, and rewrites S3's section of the SUMMARY to match.

Required tests (red = fails before the change), TestVerifyLogKeyRotation. The fixture's export helper writes the seals the rule requires, so the 13 existing leaves keep their names and meaning; a lower-level helper assembles exports with a missing, forged or misplaced seal. Every accepted leaf also asserts the report's checkpoint key and ends-at-change flag.
- Accepted: `change_verifies_final_under_new_key`; `export_right_after_install_verifies_under_old_key` (red: the report names the old key as the checkpoint's signer and says the export ends at the change); `previous_before_change_verifies`; `previous_after_change_verifies`; `two_changes_three_segments_verify`; `change_without_ca_init_to_logged_generation_ok`; `changes_in_adjacent_leaves_verify` (three changes in leaves i, i+1 and i+2, sealed at sizes i+1, i+2 and i+3 under the first three keys; every prefix and every `Previous` size under the key the rule picks); `old_key_fork_ending_at_change_reported` (red: a holder of only the old key keeps the leaves before the change, appends what it likes, places the unchanged successor at a later entry j and signs size j+1. It verifies, and the report names the old key and the change. The same fork, and a fork that never installs the change, are refused when `Previous` is the honest seal or any later honest checkpoint).
- Refused, each beside a twin under the right key, or with the right seal, that verifies: `final_under_old_key_after_seal_refused`; `final_under_new_key_before_change_refused`; `previous_under_wrong_key_refused`; `change_to_unlogged_key_refused`; `change_to_earlier_generation_refused`; `change_back_to_generation_1_refused`; `change_alg_or_custody_differs_refused`; and, all red:
  - `seal_missing_refused`;
  - `seal_wrong_root_refused`;
  - `seal_wrong_size_refused` (the old key's signature over the root of the first i+2 leaves, claiming size i+2);
  - `seal_replayed_old_checkpoint_refused` (the old key's honest checkpoint of size i, and of size 1, in the seal's place);
  - `seal_under_wrong_key_refused` (the new key's, and a third key's, each under its own origin);
  - `seal_old_key_with_new_origin_refused`;
  - `seal_entry_for_no_change_refused` (sizes of a leaf that is no change, the final size and beyond the log; a duplicate; entries out of order; an empty `seals`; `seals` on a leaf line);
  - `later_key_forgery_refused` (a later key, logged as the next generation, and a root-signed successor naming it that was never installed: placed after the honest log a `Previous` covers, installed and signed onward by the later key; refused with no seal and with a seal signed by the later key, with and without that `Previous`);
  - `wrong_key_with_right_origin_refused` (final and `Previous`: a checkpoint signed by another log key under the origin of the key the rule picks);
  - `previous_size_0_under_later_key_refused`;
  - `previous_larger_than_final_after_change_refused`;
  - `log_generation_logged_after_its_bundle_refused`.

TestAuditVerifyCheckpointSigner in cmd/keyroster/audit_test.go (red): `single_key_names_log_key` (the command over a single-key export: the line after `last entry time:` starts `checkpoint signed by: ` and names the log key; `--json` has `checkpoint_key` equal to `log_key` and `ends_at_change` false) and `ends_at_change_names_old_key` (a report that ends at a change: the line names the old key and the change; `ends_at_change` true). `FuzzVerifyExport` gains a seed of an export across a change with its seal and runs 60 s clean. TestVerifyAnchoring's `log_key_change` case stays as S3 changed it; no other existing test changes.

Out of scope: writing, keeping and exporting seals (S6a, S6b), the signer, witnesses. Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/audit/ ./cmd/keyroster/ && test -z "$(gofmt -l internal/audit cmd/keyroster)" && go test -race -count=1 -timeout 15m -v -run "^TestVerifyLogKeyRotation$" ./internal/audit/ && go test -race -count=1 -timeout 15m -v -run "^TestAuditVerifyCheckpointSigner$" ./cmd/keyroster/ && go test -run "^$" -fuzz "^FuzzVerifyExport$" -fuzztime 60s ./internal/audit/ && test -z "$(git status --short -- internal/audit/testdata)" && go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a test fails, or the fuzz run fails or leaves a corpus file</fails_when>
  </verify>
  <done>Exports across any number of log-key changes verify only with every change's seal; every checkpoint, seal or change breaking the size, seal or generation rule is refused; audit verify names the key that signed the final checkpoint and flags an export that ends at a change.</done>
</task>

<task type="auto" tdd="true">
  <name>S6a: start, doctor, --previous and export-log read a log with segments; every walk reads the logged bundles as a chain</name>
  <files>internal/signer/drain.go, internal/signer/trust.go, internal/signer/logstate.go, internal/signer/rotate.go (the prepare and retire-key walks), internal/signer/logkey_test.go, cmd/keyroster-signer/doctor.go, cmd/keyroster-signer/doctor_test.go, cmd/keyroster-signer/install.go (the `--previous` reader), cmd/keyroster-signer/rotate_test.go, cmd/keyroster-signer/export.go (only if its call changes), internal/audit/export.go, internal/audit/export_test.go, internal/signerdb/log.go, internal/signerdb/db_test.go</files>
  <behavior>
    - `rebuildLogFromWith` (start), `openPrevious`, `CheckLog` and `LogDrain` (doctor) apply the size rule; the start signs with the bundle's log key, never an older one. The signatures of `rebuildLogFrom`, `rebuildLogFromWith`, `CheckLog` and `LogDrain` stay as they are (extra inputs travel in `rebuildOptions`), so their existing test callers do not change.
    - **The chain rule** (owner decision of 2026-12-11, planner decision "The walk reads the logged bundles as a chain"). `loggedInstalls.add`, which every walk reaches (the start, install, prepare and retire-key walks and doctor's `CheckLog` and `LogDrain` through `rebuildLogFromWith`, and doctor's `CheckTrust` through its own walk), takes the generations logged so far and refuses: a first logged bundle that is not version 1 with `trust.GenesisPrev` or does not name log generation 1; a later one that is not version prev+1 or whose `Prev` is not `trust.SHA256Hex` of the previous logged bundle's bytes; a body whose `bundle_version` is not its bundle's version (all `logged_bundles_not_chained`, naming the entry and what differs); and a log-key change to a key that no ca_init or ca_generation entry before it records as a log generation with the bundle's algorithm and custody above the generation in force (`log_key_not_newer`, naming the entry, the key and both generations). Both refusals wrap `errLogMismatch`, as `generations_not_logged` does, so doctor reports a log mismatch and serve refuses to start. No root signature is checked (planner decision "The walk checks no root signature").
    - **The latest checkpoint is the key in force's** (owner decision of 2026-12-11). Every walk refuses `log_ends_at_seal`, naming the change's entry, bundle version and old key, when the size rule gives the latest checkpoint to a key before the last one the logged bundles name: when the last entry installs a log-key change, so that the latest checkpoint is its seal. The refusal needs and opens no key. The latest checkpoint is verified under the walk's own key, the key in force the caller opened (doctor: `LogKeyInForce`), and no other; so `start_at_seal_opens_old_key`'s behaviour of the earlier text of this task is gone.
    - **`--previous` keeps the size rule** (owner decision of 2026-12-11). A `--previous` of any size, a seal's included, is opened under the key the rule picks for its size; an earlier key is opened through the backend by its stored generation (`openGenerationKey`), else `bundle_key_unavailable`. That is the one place a walk still opens an earlier log key, so `rebuildOptions.keys` stays only where a `--previous` can arrive (the install); the start, prepare and retire-key walks drop it, and `loggedKeys`, doctor's path to an earlier key, is removed: with the latest checkpoint always the key in force's and no `--previous` in doctor, it has no reachable use. The doc comments of `rebuildOptions`, `verifierAt`, `rebuildLogFrom`, `rebuildLogFromWith`, `CheckLog`, `newLogWriter`, `newLogWriterWith`, `PrepareGeneration` and `RetireKeys` say what holds now.
    - What holds after the plan, in place of the earlier sentence that a rewritten database does not start unless the rewriter can put keys in the backend: a rewritten database starts only if its latest checkpoint is signed by the log key of the bundle in force, a key the backend opens, so the rewriter holds that key or can use the backend; and if the bundle in force is genuine, the chain rule makes every logged bundle before it genuine. A bundle in force that is itself made up, chained to the genuine log before it, is `CheckTrust`'s documented residual (no root pins on the signer), which `keyroster audit verify --pin` catches (T-03-497). `CheckTrust`'s comment says so.
    - export-log writes the seals on its checkpoint line as the planner decision "The seals and their place in the export" states, per the owner decision of 2026-12-11: for each bundle_install entry at index i whose bundle names another log key than the one before it, with i+1 below the final size, the stored checkpoint of size i+1, in ascending size, read in the same read transaction as the leaves and the final checkpoint. A log with no such change exports byte for byte as today. A change whose seal is not stored makes the export fail `log_key_change_unsealed`, naming the change and the size; export-log then leaves no file, as for any failure today. `LogSource`, its callers and the test sources in internal/audit and cmd/keyroster keep their shape; the package comment of internal/audit documents the `seals` key. export-log is no walk: it exports what is stored, a database resting at a seal included, and audit verify reports that export as ending at the change (S3).
    - install-bundle's `--previous` reader accepts a checkpoint line that carries `seals` and does not read them; any other extra key stays `install_previous_invalid`, as 03-12e made it.
    - No non-test file deletes or rewrites a `checkpoint` row (planner decision "Seals are never pruned"); the gate greps comments too, so none spells out such a statement.
    - S6a's install still refuses every log or ops change (S4), so no honest signer writes a seal before S6b. Its tests build logs that hold changes as S6b's install will write them, signed with keys the backend holds: the bundle_install entry under the old key (the seal), then one entry under the new key. Until S6h adds the handover kind that entry is a filler of an existing kind; the walk's rules do not read its kind. Forged logs use keys the backend lacks or bundles that break the chain.
  </behavior>
  <action>
S6a's branch holds RED 2d099d3, GREEN b7ad34d and the lint fix 4413359, made under the earlier text of this task. The rework, on the same branch, adds a RED commit for the new and changed leaves (red = fails on 4413359, on an assertion), then a GREEN commit that changes no test, and rewrites S6a's section of the SUMMARY to match, as S3's rework did.

Required tests. TestLogKeyRotationRead in internal/signer/logkey_test.go. Its change helper now follows each bundle_install entry with one entry under the new key, so its honest logs rest past the seal; a lower-level helper builds a log resting at a seal.
- Accepted: `start_on_rotated_log_signs_with_bundle_key` (with the old key gone the start opens only the key in force); `previous_opened_by_size` (an install with `--previous` taken before the change, at the seal and after it; each of those sizes signed by the other key is refused); `doctor_on_rotated_log_ok` (`CheckLog`, `LogDrain` and `CheckTrust` past the change with the old key gone); `export_carries_seals` (one entry per change below the final size, in ascending size, each the stored checkpoint, and `audit.Verify` accepts the export); `export_ending_at_change_has_no_seal_entry` (over a database resting at a seal, which only a test builds: export-log writes it with no seal entry, and audit verify reports it ending at the change).
- Changed (red): `start_at_seal_opens_old_key` becomes `start_at_seal_refused`: with the old key held, the start, serve and recovery alike, refuses `log_ends_at_seal`, opens no log generation but the one in force and appends nothing.
- Replaced: `forged_seal_refused_at_start`, `_at_install` and `_at_prepare`, whose forged databases rest at the seal and so now meet `log_ends_at_seal` first, are covered by TestLogWalkRules' `log_resting_at_seal` row. `forged_seal_as_previous_refused` keeps the opened-key property where it still applies: a forged predecessor bundle_install names a key the backend lacks, the log continues past its seal under the key in force, and an install whose `--previous` is that seal is refused `bundle_key_unavailable` with nothing written; the twin whose backend holds that key installs.
- Refused: `export_missing_seal_refused` (the test removes the seal's row: `log_key_change_unsealed`).

TestLogWalkRules (new, red) in internal/signer/logkey_test.go. Each row but `prepared_never_installed_key` is a log refused by exactly one rule (every change in a row other than `log_resting_at_seal` is followed by an entry under its new key, so `log_ends_at_seal` does not fire), beside an honest twin that passes, and runs through every walk: start (serve and recovery), install-bundle (`InstallBundleWithPrevious`), prepare (`PrepareGeneration` of a CA role), retire-key (`RetireKeys`; its walk runs before its own `no draining entry` refusal, which the twin reaches), and doctor (`CheckLog` and `LogDrain`; `CheckTrust` too for the chain rows). Each refused run asserts its name and that nothing was written (no leaf, checkpoint, bundle or generation row, no backend key created or removed). Rows:
- `made_up_bundle_between_real_ones`: a made-up version 2 in place of the real one, then the real version 3, whose `prev` is the real version 2's hash: `logged_bundles_not_chained`, by the prev rule alone.
- `version_not_next`: a root-signed bundle naming its predecessor's hash with a version skipped: `logged_bundles_not_chained`, by the version rule alone.
- `real_bundle_logged_twice`: the bundle in force logged a second time at the end: `logged_bundles_not_chained`.
- `prepared_never_installed_key`: after the genuine generation-2 install, a prepared log generation 3 that the backend opens, a made-up bundle naming it, and the genuine bundle in force logged again last, the latest checkpoint signed by generation 3, the key the size rule gives it, which the backend opens (the shape the chain rule is for). It breaks the chain, goes back from generation 3 to 2 and rests on a checkpoint the size rule gives to an earlier key; the walk meets the second copy first and refuses `logged_bundles_not_chained` (the chain rule is checked before the generation rule). Its twin is the same log without the made-up bundle and the second copy.
- `first_logged_bundle_not_genesis`: a first logged bundle naming log generation 2: `logged_bundles_not_chained`.
- `return_to_earlier_log_key`: root-signed successors, each chained to the one before it, changing the log key from generation 1 to 2 and back to 1, and from 1 to 2 to 3 and back to 2: `log_key_not_newer` for both.
- `change_to_generation_logged_after_its_bundle`: the change's ca_generation entry comes after its bundle_install entry: `log_key_not_newer`.
- `log_resting_at_seal`: the last entry installs a change and the latest checkpoint is the old key's seal, the old key held: `log_ends_at_seal`, and the walk opens no earlier log key.

Elsewhere:
- In cmd/keyroster-signer/rotate_test.go, where the install's `--previous` refusals are tested: `install_previous_with_seals_read` and `install_previous_other_extra_key_refused`.
- In internal/audit/export_test.go, an export of a log without a change is byte for byte the format before this slice.
- In internal/signerdb/db_test.go, the seals come from the same snapshot as the leaves: an append committed during the read is not seen.

Every other existing test of internal/signer, internal/signerdb, internal/audit and cmd/keyroster-signer passes unchanged, except `TestOnlineKeyInForce/bundle_log_key_with_no_row_refused` (S4), whose fixture now stores the log role's bundle as a trust_bundle row with no bundle_install entry: its hand-built log changed the log key to a key no logged generation records, which every walk now refuses `log_key_not_newer`, CheckTrust's walk before the stored-trust check ("no stored generation") the leaf pins. The chain rule refuses no log an honest signer writes; an older test it breaks has built an unchained log by hand: stop and report it.

Mutants (single lines on the GREEN commit, never committed; each must be killed by the named leaf, and the SUMMARY records which killed it). The former mutants 5 and 6 (`CheckLog` and `LogDrain` without `loggedKeys`) go with that option.
1. The version rule dropped: `version_not_next`.
2. The prev rule dropped: `made_up_bundle_between_real_ones`.
3. The first-bundle rule dropped: `first_logged_bundle_not_genesis`.
4. The generation rule dropped: `return_to_earlier_log_key`.
5. The generation compared with generation 1 instead of the one in force: `return_to_earlier_log_key` (back to 2 after 3).
6. The generation looked up among the stored rows instead of the entries logged before the bundle: `change_to_generation_logged_after_its_bundle`.
7. The chain rule only in `rebuildLogFromWith`, not in `CheckTrust`'s walk: a chain row's `CheckTrust` run.
8. `log_ends_at_seal` removed, so the seal opens under the old key as before: `log_resting_at_seal`, `start_at_seal_refused`.
9. `log_ends_at_seal` one entry late, refusing also the checkpoint after the seal: `start_on_rotated_log_signs_with_bundle_key` and every twin.
10. `--previous` at a seal's size opened under the logged key instead of one the backend opened: `forged_seal_as_previous_refused`.

Out of scope: the install of a change and its handover, and the prepare split (S6b), the handover kind (S6h), the prepare command (S5), the flag (S7), an ops change (03-13c), a lost bundle after a restore (03-13d). Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/signer/ ./internal/signerdb/ ./internal/audit/ ./cmd/keyroster-signer/ && test -z "$(gofmt -l internal/signer internal/signerdb internal/audit cmd/keyroster-signer)" && go test -race -count=1 -timeout 15m -v -run "^(TestLogKeyRotationRead|TestLogWalkRules|TestStartBundleKeyUnavailable)$" ./internal/signer/ && go test -race -count=1 -timeout 15m ./...' && test -z "$(grep -rilE '(delete[[:space:]]+from|update|replace[[:space:]]+into|drop[[:space:]]+table)[[:space:]]+checkpoint\b' --include='*.go' --include='*.sql' --exclude='*_test.go' internal cmd)"</automated>
    <fails_when>non-zero exit: a module test fails, or a non-test Go or SQL file deletes, rewrites or drops checkpoint rows (the pattern matches the four forging test files and no other file at this plan's base)</fails_when>
  </verify>
  <done>A signer starts on, checks, takes `--previous` from and exports a log with segments under the size rule; export-log carries every seal; every walk refuses by name logged bundles that break the chain or go back to an earlier log key, and a log resting at a seal; a `--previous` seal under a key the backend lacks stops the install by name; no code removes a seal.</done>
</task>

<task type="auto" tdd="true">
  <name>S6h: the log_key_handover entry in tlog and audit verify</name>
  <files>internal/tlog/leaf.go, internal/tlog/leaf_test.go, internal/tlog/certs_test.go (`every_kind_is_classified`), internal/tlog/fuzz_test.go (a seed), docs/format-registry.md, internal/audit/verify.go, internal/audit/export.go (`decodeLeaf` only), internal/audit/logkey_test.go, internal/audit/fuzz_test.go (a seed)</files>
  <read_first>`Kind.valid`, `checkBody` and a small body type such as `CAGenerationBody` (internal/tlog/leaf.go); `TestFormatRegistry` (internal/tlog/registry_test.go); `LeafCertificates` and `every_kind_is_classified`; Verify's kind switch and its `default:` branch, `logKeysBySize.install`, `checkLineKeys`, `boundKeys` and `checkBoundValues` (internal/audit/verify.go); `decodeLeaf` (internal/audit/export.go).</read_first>
  <behavior>
    - tlog gains kind 17, `KindLogKeyHandover`, export name `log_key_handover` (planner decision "The handover entry"), with a body type (suggested `LogKeyHandoverBody`): the version of the bundle whose install changed the log key, and the old and the new log key in SSH wire encoding. Its strict decoder refuses a key that does not parse, two equal keys and short or trailing bytes; decode-then-encode reproduces the input. `Kind.valid` accepts 17; docs/format-registry.md lists it in use (03-13b) and names 18 as the next free kind; it records no certificate (`LeafCertificates`).
    - audit verify accepts a `log_key_handover` entry only at index i+1 after a bundle_install entry at index i that changes the log key, naming that bundle's version, the key in force before it and the key it installs; anything else is `log_key_handover_invalid`, naming the entry. It does not demand the entry after a change (planner decision "The handover entry"). The size rule, the seal checks, `Report.CheckpointKey`, `Report.EndsAtChange` and every output line of `keyroster audit verify` are unchanged; `Report.Counts` counts the kind, so `--json`'s kind counts name it.
    - export-log renders it (`decodeLeaf`): the bundle version and both keys' fingerprints, under field names `checkLineKeys` accepts on that kind: names outside `boundKeys`, or bound by `checkBoundValues` as `bundle_version` is to bundle_install lines.
    - The signer's walks read it as any entry (it writes no row); nothing writes it before S6b.
  </behavior>
  <action>
Required tests (red = fails before the change). In internal/tlog: TestLogKeyHandoverBody (red: round trip; refused: equal keys, a key that does not parse, trailing bytes), TestFormatRegistry and `every_kind_is_classified` with kind 17, and a seed of `FuzzDecodeLeaf`. In internal/audit/logkey_test.go, TestVerifyLogKeyRotation gains (red): `handover_after_change_verifies` (an export holding a change, its handover and its seal verifies; the report names the new key and counts one `log_key_handover`), `handover_misplaced_refused` (after an entry that changes no log key, two entries after the change, as the first entry), `handover_wrong_version_refused`, `handover_wrong_keys_refused` (old and new swapped; a third key) and `handover_line_fields_bound` (a rendered field edited on its line is refused). `FuzzVerifyExport` gains a seed holding the entry and runs 60 s clean. Every existing test of internal/tlog and internal/audit passes unchanged, S3's leaves included, except three that pin kind 17 as unused or unknown: the lists of kinds not in use in `TestRecoveryBody/kinds_are_a_set` and `TestHostForgetBody/kinds_are_a_set` name 18 instead of 17, and `FuzzDecodeLeaf`'s body switch, which refuses any kind it has no case for, gains the kind's case.

Mutants (single lines on the GREEN commit, never committed; each killed by a named leaf): the entry accepted at any index; its version not compared; its keys not compared; the decoder accepting two equal keys; its rendered version left unbound.

Out of scope: writing the entry (S6b). Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/tlog/ ./internal/audit/ && test -z "$(gofmt -l internal/tlog internal/audit)" && go test -race -count=1 -timeout 15m -v -run "^(TestLogKeyHandoverBody|TestFormatRegistry|TestLeafCertificates)$" ./internal/tlog/ && go test -race -count=1 -timeout 15m -v -run "^TestVerifyLogKeyRotation$" ./internal/audit/ && go test -run "^$" -fuzz "^FuzzDecodeLeaf$" -fuzztime 60s ./internal/tlog/ && go test -run "^$" -fuzz "^FuzzVerifyExport$" -fuzztime 60s ./internal/audit/ && test -z "$(git status --short -- internal/tlog/testdata internal/audit/testdata)" && go test -race -count=1 -timeout 15m ./...'</automated>
    <fails_when>non-zero exit: a test fails, or a fuzz run fails or leaves a corpus file</fails_when>
  </verify>
  <done>tlog encodes and strictly decodes the handover entry, the registry lists kind 17, and audit verify accepts it only right after the change it names.</done>
</task>

<task type="auto" tdd="true">
  <name>S6b: install-bundle writes a log-key change sealed by the old key and taken over by the new one</name>
  <files>internal/signer/drain.go, internal/signer/trust.go, internal/signer/logstate.go, internal/signer/rotate.go, internal/signer/logkey_test.go, cmd/keyroster-signer/install.go, cmd/keyroster-signer/doctor.go, cmd/keyroster-signer/doctor_test.go</files>
  <behavior>
    - A successor naming a newer prepared log generation installs, in one transaction (one `logTx`, owner decision of 2026-12-11): the bundle row; the bundle_install entry at index i, whose checkpoint of size i+1, signed by the old key, is the seal, stored as every checkpoint is and written by export-log (S6a); and the `log_key_handover` entry at i+1 (S6h), naming the bundle's version and both keys, whose checkpoint of size i+2 is signed by the new key, opened in this run, under its own origin. How the log writer switches from the old key to the new one is the executor's; any helper for it is new, and `appendLocked`'s other callers keep signing with one key. After a failed COMMIT, `logTx`'s reload may mark this one-shot writer broken (it may hold the new key's verifier while the stored log still ends under the old key); the install returns the COMMIT's error either way and install-bundle exits, so that is accepted, and `install_is_one_transaction` asserts that the database holds all of the install or none of it.
    - A crash or a failed COMMIT leaves the database before the install or after the handover, never resting at the seal (planner decision "A log resting at a seal"). The next start signs with the new key and opens no earlier log key: the old key may already be gone.
    - Before the transaction, each refusal writing nothing: the old key opens (`bundle_key_unavailable`); the new key is a stored log generation above the one in force, alg and custody equal (`log_key_not_newer`); it opens through `KeyFor` (`rotated_key_unavailable`); `--previous` is given (`install_previous_required`, its text naming the log-key change), verifies under the key the size rule picks for its size (`install_previous_invalid`) and is extended by the log (`install_previous_not_extended`). Inside the transaction, before COMMIT, the handover's checkpoint must verify under the bundle's log key: that signature replaces the separate test signature of the earlier text of this task, and a failure is `rotated_key_unavailable` and rolls back.
    - The install appends exactly two leaves, the bundle_install under the old key and the handover under the new key; a changed ops key stays refused as in S4. The opened-key property of S6a holds for the install walk across the change.
    - Only the internal `prepareGeneration`'s role gate opens to log; the exported `PrepareGeneration` and `RetireKeys` keep refusing it, and the existing refusal tests of rotate_test.go pass unchanged.
    - Doctor shows a log generation replaced by a rotation as no longer in force, never as "prepared".
    - install-bundle's `--previous` help names the log-key change; a log rotation beside a CA switch installs with the one `--previous`.
  </behavior>
  <action>
Required tests (red = fails before the change), TestLogKeyRotationInstall:
- Accepted (red):
  - `install_and_restart_signs_with_new_key`: the kit's export carries the seal and the handover, audit verify passes, and the report names the new key as the final checkpoint's signer;
  - `start_right_after_install_before_any_append` (its expectation inverted by the owner decisions of 2026-12-11): the start succeeds with the old key gone, and an export taken then carries the seal entry, verifies, names the new key and does not end at the change;
  - `install_with_previous_before_change_ok`;
  - `two_rotations_ok`: the second install's `--previous` is an export that carries the first seal, and the final export carries both;
  - `log_rotation_beside_ca_switch_ok`;
  - `install_appends_seal_and_handover` (formerly `install_appends_one_leaf_under_old_key`): exactly two leaves; the bundle_install's stored checkpoint opens under the old key alone and is the seal export-log writes; the handover names the bundle's version and both keys, and its checkpoint, the latest, opens under the new key alone.
- Refused, each asserting nothing written and a start on the old bundle: `old_key_unavailable_refused`, `new_key_not_a_stored_generation_refused`, `new_key_earlier_generation_refused`, `new_key_unopenable_refused`, `new_key_signature_fails_refused` (formerly `new_key_test_signature_fails_refused`: a backend key whose signature does not verify under the bundle's key, `rotated_key_unavailable`, rolled back), `previous_missing_refused`, `previous_under_wrong_key_refused`, and `install_is_one_transaction` (red: a new-key signer that fails on the handover's checkpoint leaves no bundle row, no leaf and no seal, and the start runs on the old bundle).
- Also `doctor_replaced_log_generation_not_prepared`, `start_new_key_unopenable_refused` (nothing signed by the old key after the install), `doctor_after_rotation_reports_log_ok`, `status_reports_log_key_in_force`, `prepare_exported_still_refuses_log`.

S6a's TestLogKeyRotationRead and TestLogWalkRules and S6h's tests pass unchanged; S6a's change helper may switch its filler entry to the handover kind, a test-helper change that keeps every leaf's assertion.

Mutants (single lines on the GREEN commit, never committed; each killed by the named leaf):
1. The handover appended in a second transaction after the install's: `install_is_one_transaction`.
2. No handover written: `install_and_restart_signs_with_new_key` (the restart refuses `log_ends_at_seal`), `install_appends_seal_and_handover`.
3. The handover's checkpoint signed by the old key: `install_appends_seal_and_handover`.
4. The bundle_install's checkpoint signed by the new key: `install_appends_seal_and_handover`, and audit verify's `log_key_change_unsealed` in `install_and_restart_signs_with_new_key`.
5. The handover's signature not checked before COMMIT: `new_key_signature_fails_refused`.
6. The handover naming another version or key: audit verify's `log_key_handover_invalid` in `install_and_restart_signs_with_new_key`.

Out of scope: the prepare command (S5), the flag (S7), an ops change (03-13c), a lost bundle after a restore (03-13d). Stop rule as in the context.
  </action>
  <verify>
    <automated>bash scripts/linux.sh 'exec 2>&1; go vet ./internal/signer/ ./cmd/keyroster-signer/ && test -z "$(gofmt -l internal/signer cmd/keyroster-signer)" && go test -race -count=1 -timeout 15m -v -run "^(TestLogKeyRotationInstall|TestLogKeyRotationRead|TestLogWalkRules|TestStartBundleKeyUnavailable)$" ./internal/signer/ && go test -race -count=1 -timeout 15m ./...' && test -z "$(grep -rilE '(delete[[:space:]]+from|update|replace[[:space:]]+into|drop[[:space:]]+table)[[:space:]]+checkpoint\b' --include='*.go' --include='*.sql' --exclude='*_test.go' internal cmd)"</automated>
    <fails_when>non-zero exit: a module test fails, or a non-test Go or SQL file deletes, rewrites or drops checkpoint rows</fails_when>
  </verify>
  <done>A signer installs a newer log key sealed by the old one and taken over by the new one in one transaction, restarts on it without the old key, exports the seal, refuses every unusable key, older generation or missing export by name, and doctor agrees.</done>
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
    - TestLogKeyRotation: export E1, prepare log generation 2, root sign `--log-rotate`, stop, install with `--previous E1`, start, issue, export E2, `audit verify E2` with and without `--previous E1` pass, restart once more and issue. E2's checkpoint line carries the seal, and `audit verify E2` prints a `checkpoint signed by: ` line naming generation 2's key. It reuses the `keyRot` helpers, `exportLog` and the `--previous` install call shape of ca_rotation_test.go's switch, which stays unedited.
    - The lane's `-run` list and PASS loop name `TestEmergencyCARotation|TestLogKeyRotation`; no job, matrix or check is added; the 900 s stop holds.
    - `keyroster revoke recover` with a restored export before the change and a saved one after it passes the prefix rule; a fork is still refused. The test stops where the request is prepared: applying it to a signer holding the pre-rotation bundle is 03-13d's lost-bundle case, and the runbook says stop.
    - ca-rotation.md gains "Rotating the log key" (export first, prepare, the ceremony reading both key lines, install with `--previous`, an export taken after the seal kept off the box as the next `--previous`, each refusal, the advice against combining with a CA change, the old key must open, no way back but a new prepare and ceremony, no way out of a lost log key in force). It also tells the auditor to read audit verify's `checkpoint signed by:` line: an export that ends at the change is vouched for by the old key alone, and a later one by the new key; export-log never writes one that ends at a change (the install commits the new key's handover with it), so such an export is a cut copy or a fork. It says that export-log carries every change's seal and that no seal is ever removed from the signer's database. signer-install.md names `bundle_key_unavailable`, `rotated_key_unavailable` and `log_key_not_newer`, and `log_ends_at_seal` and `logged_bundles_not_chained`, each with what the operator does: the database was not written by an honest signer, so keep it, compare it with the last off-box export and restore; there is no way out of either in this plan (03-13d). The transcript template gains the log-key line; each is pinned.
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
| export-log → audit verify | each change's seal on the checkpoint line is the old key's proof of the history it handed over; the `checkpoint signed by:` line names the key that vouches for the export |
| signer database → signer walk | the logged bundles count only as one chain ending at the bundle in force, never returning to an earlier log key, and the latest checkpoint only under that bundle's log key |

## STRIDE Threat Register

Threat IDs are unique within the phase. T-03-82 and T-03-86 are carried from the 2026-10-24 text of 03-13; T-03-491 to T-03-498 are new (T-03-490 is the highest row defined before this plan; T-03-497 and T-03-498 come with the owner decisions of 2026-12-11 on the signer's walk).

| Threat ID | Category | Component | Severity | Disposition | Mitigation Plan |
|-----------|----------|-----------|----------|-------------|-----------------|
| T-03-82 | Tampering | rewriting history by swapping the log key | high | mitigate | change only in a root-signed successor to a key prev never held (S1); audit opens every checkpoint under the size rule and demands each change's seal, the old key's checkpoint of exactly the size that first covers the install entry, whose root it recomputes from the entries, so an export spanning a change verifies only with a checkpoint by the key in force before it, whoever wrote the export (S3); the signer seals each change with the old key, commits the new key's handover in the same transaction, never deletes a seal and export-log carries them (S6a, S6b); every signer walk reads the logged bundles as a chain and refuses a log resting at a seal (S6a); newer logged generation only (S3; `log_key_not_newer`, S6a in every walk, S6b at install); `--previous` required (S6b); e2e with `--previous E1` (S8). Residual: a holder of the key in force can still rewrite what follows the auditor's last `--previous`, as without a rotation; Phase 4 witnesses anchor externally |
| T-03-86 | Denial of service | a signer that cannot restart after a log-key change | medium | mitigate | the new key opens before the transaction and signs the handover inside it, its signature checked under the bundle's key before COMMIT (`rotated_key_unavailable`, S6b); no fallback at start (`bundle_key_unavailable`, S4); start-up check under the size rule, which after the install needs only the new key (S6a); e2e restarts twice (S8) |
| T-03-491 | Denial of service | the old log key does not open at install | medium | accept | a consequence of the decisions of 2026-12-10, told to the owner on 2026-12-10; `bundle_key_unavailable`, nothing written (S6b). Residual: such a signer cannot serve today either; a way out of a lost log key in force is not in this plan and is noted for 03-13d (runbook, S8) |
| T-03-492 | Denial of service | a failed rotation cannot be undone; each attempt burns a generation (on PIV a slot); a new key lost after install also blocks prepare, which signs with the key in force | medium | accept | a consequence of the decisions of 2026-12-10, told to the owner on 2026-12-10; the new key's handover signature, checked before COMMIT (S6b); prepare refuses by name (S4). Residual: as T-03-491, noted for 03-13d |
| T-03-493 | Spoofing | a holder of the retired log key signs a checkpoint for a size after the change | high | mitigate | the size rule accepts the old key only up to the seal (S3; in the signer only for a `--previous`, S6a); one leaf under the old key at install, then the new key's handover in the same transaction (S6b); every signer walk refuses a log whose latest checkpoint is an earlier key's (`log_ends_at_seal`, S6a); audit verify names the key that signed the final checkpoint and says when an export ends at a change (S3). Residual, after the decisions of 2026-12-11: a holder of the old key can present a fork that never installs the rotation and so shows the old state (the old bundle and log key in force); nothing in that export flags it, and it verifies against any `Previous` taken before the seal. A fork that re-logs the change and ends at it verifies too, but audit verify names the old key as the signer of its final checkpoint and says the export ends at a change; no signer signs onward from it, since every walk refuses a log resting at a seal, and export-log never ends an honest export there, so the new key vouches for nothing in it. Both are refused against a `Previous` at or after the seal (S3, `old_key_fork_ending_at_change_reported`), so the runbook keeps an export taken after the seal, off the box, as the next `--previous` (S8). Written into a signer's database, the fork that never installs the rotation starts while the backend still holds the old key, its holder having signed its latest checkpoint: the rollback residual `checkLogCovers` documents (C-WR-01), shown by a `Previous` taken after the seal, and ended for the start by 03-13d's removal of old keys |
| T-03-495 | Tampering | a rewritten database whose latest checkpoint, or whose `--previous`, is a forged seal, signed by a key named only in a forged logged bundle, accepted by a signer that verifies it with that logged key | high | mitigate | no signer walk accepts a latest checkpoint the size rule gives to an earlier key (`log_ends_at_seal`, S6a: TestLogWalkRules `log_resting_at_seal`, `start_at_seal_refused`); a `--previous` of a seal's size is verified under that key opened through `KeyFor`, else `bundle_key_unavailable` (S6a: `forged_seal_as_previous_refused`); doctor, which holds no backend, verifies only the latest checkpoint and only under the key in force |
| T-03-496 | Tampering | a holder of a later log key, named by a root-signed successor that was never installed (for example a failed rotation's), logs that key as the next generation, installs the successor after the auditor's last `--previous` and signs onward, without the key in force before the change | medium | mitigate | audit demands every change's seal from the key in force before it, so a later key alone seals nothing (S3: `later_key_forgery_refused`, `log_key_change_unsealed`). Residual: none beyond T-03-82's (a holder of the key in force) |
| T-03-497 | Tampering | a rewriter of the signer database who can sign with a log generation the backend opens (an earlier one, or a prepared one never put in force) logs a made-up bundle naming it, so the size rule gives that key the latest checkpoint, with the genuine bundle in force logged again last; the signer then signs onward with the key in force over the made-up entries | high | mitigate | every signer walk, doctor's included, reads the logged bundles as a chain (first version 1 with the genesis prev naming log generation 1, then version prev+1 naming the previous bundle's SHA-256) and a log-key change only to a higher logged generation, else `logged_bundles_not_chained` or `log_key_not_newer` (S6a: TestLogWalkRules). Residual: the walk checks no root signature (planner decision), so a made-up bundle in force, chained to the genuine log before it and naming a log generation the backend opens, is not refused by the signer; it is `CheckTrust`'s documented residual (a database rewritten with keys and roots of the rewriter's choosing), and `keyroster audit verify --pin` refuses it |
| T-03-498 | Tampering | a holder of the old log key with write access to the signer database writes a history whose last entry is the genuine bundle_install of a log-key change, sealed by the old key over a rewritten prefix; a signer that starts on it signs onward with the new key, which then vouches for the rewritten history | high | mitigate | the install commits the new key's `log_key_handover` entry in the same transaction as the bundle_install and its seal, so no honest log rests at a seal (S6b: `install_is_one_transaction`, `install_appends_seal_and_handover`); every walk refuses a log whose latest checkpoint the size rule gives to an earlier key (`log_ends_at_seal`, S6a: `start_at_seal_refused`, TestLogWalkRules `log_resting_at_seal`), and the rewriter cannot sign past the seal without the new key. Residual: none beyond T-03-493's |
| T-03-494 | Denial of service | the off-box export is missing, stale or of another log | low | mitigate | `install_previous_required`, `install_previous_invalid`, nothing written (S6b); the runbook takes the export first (S8) |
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
- Whether the new key's handover signature at install proves the key opens at the next start on every backend (PIN or touch policy, an agent that forgets keys).
- That the signer's walk lets a made-up bundle in force, chained to the genuine log, pass (T-03-497's residual) follows from the design (no root signature in the walk); no test runs it.
- Exports across a change written by a running signer: S3 verifies exports its tests assemble, S6a logs its tests build, S6b real installs on the software backend; the first from the end-to-end lane against real sshd builds is S8's.

## Cross-plan notes

- **03-13c (wave 43)** finds the ops chain rule (S1) and the ops line (S2) in place, adds `--ops-rotate`, `prepare --role ops`, the ops install and the server fix, and decides whether the generation rule applies to the ops key.
- **03-13d (wave 44)** keeps the removal of old log keys and the restore cases across a rotation. After the owner decisions of 2026-12-11 no start needs an old log key: the latest checkpoint is always the key in force's, and a log resting at a seal is refused (`log_ends_at_seal`, no way out in this plan). An install whose `--previous` was taken at or before a change still opens that change's old key (S6a), so once old keys are removed such a `--previous` is refused `bundle_key_unavailable`, and the runbook's next `--previous` must be an export taken after the last change. Removing the old key also stops a start on a database rolled back to before the change (T-03-493's residual). A way out of a lost log key in force, and of a database found resting at a seal, is noted there. Removing an old log key removes no seal: audit checks a seal with the public key from the logged bundles, and no code deletes a checkpoint row. A signer.db restored from a backup taken before a change holds neither the change nor its seal: the lost-bundle case.
