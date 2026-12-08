---
phase: 03-linux-agent-and-revocation
plan: 13d
type: execute
wave: 44
depends_on: ["03-13c"]
files_modified:
  - .planning/phases/03-linux-agent-and-revocation/03-13d-PLAN.md
  - .planning/ROADMAP.md
  - .planning/STATE.md
autonomous: false
requirements: [KEY-08]

must_haves:
  truths:
    - "Early plan, split off the old 03-13 by the owner on 2026-12-05: its scope and the owner's decisions are fixed here; the tasks, files, anchors and tests are planned out in full after 03-13c merges. Until then this file is a specification, not an executable plan"
    - "The restore cases the runbooks hand to this plan are handled by name, and a key that no bundle in force uses any more can be removed from the signer backend by a command"
---

## Objective

The restore cases and the removal of old keys (D-14, KEY-08), the last of the four plans the owner cut the old 03-13 into on 2026-12-05.

Scope:
- a recovery whose imports are signed under an ops key the restored bundle does not name; a lost bundle install replayed under the restore gate; a lost generation row (re-recorded with the kept key at the same generation, or abandoned), with the request binding and the gate exception they need;
- the lost-generation console texts and their pins, and the text after a commit that failed on disk;
- removal from the backend of keys that no bundle in force uses any more: the key of a CA that an emergency moved straight to retired, and old ops and log keys after a rotation, which 03-13's runbook describes as a manual step labelled UNVERIFIED (owner, 2026-12-05).

## Before execution

Written on 2026-12-05 with 03-13's plan and published in its PR. Until this plan is in, signer-install.md keeps "stop" for the lost-bundle and lost-generation cases and names this plan. The owner decisions of 2026-12-05 bind it.
