---
phase: 03-linux-agent-and-revocation
plan: 13b
type: execute
wave: 42
depends_on: ["03-13"]
files_modified:
  - .planning/phases/03-linux-agent-and-revocation/03-13b-PLAN.md
  - .planning/ROADMAP.md
  - .planning/STATE.md
autonomous: false
requirements: [KEY-08]

must_haves:
  truths:
    - "Early plan, split off the old 03-13 by the owner on 2026-12-05: its scope and the owner's decisions are fixed here; the tasks, files, anchors and tests are planned out in full after 03-13 merges. Until then this file is a specification, not an executable plan"
    - "D-14: the audit log key rotates through a root-signed successor; audit verify accepts the change and keeps checking every checkpoint under the key in force at its size"
---

## Objective

The log-key rotation (D-14, KEY-08), the second of the four plans the owner cut the old 03-13 into on 2026-12-05.

Scope:
- a chain rule for the ops and log entries of a successor (a key that equals no key of the previous bundle and no other key of the successor), with the fields BuildSuccessor needs;
- `keyroster root sign --log-rotate FILE` with a mandatory fingerprint flag, and a changed or unchanged line for the log and ops keys in the ceremony output of root sign and trust verify, goldens by additions only;
- the signer finds the log and ops keys in force from the bundle in force and the generation row found by key; `ca-rotate prepare --role log`; retire-key still refuses ops and log;
- install-bundle and start with a changed log key: the new key opened and test-signed before the transaction, a named refusal with nothing written, the key that signs the install's checkpoint, `--previous` verified under the key in force at its size, a start that cannot open a key of the bundle in force refused by name;
- audit verify across log-key changes, and `keyroster revoke recover` across a rotation;
- TestLogKeyRotation in the e2e-keyrotation lane (its `-run` list and PASS loop extended; no new check).

## Before execution

Written on 2026-12-05 with 03-13's plan and published in its PR so that the wave shift happens once. Threats carried from the old 03-13 text: T-03-82 (rewriting history by swapping the log key) and T-03-86 (a signer that cannot restart after a log-key change). The owner decisions of 2026-12-05 bind it, and the standing rules of 03-13-PLAN.md ("Owner decisions") hold.
