---
phase: 03-linux-agent-and-revocation
plan: 13c
type: execute
wave: 43
depends_on: ["03-13b"]
files_modified:
  - .planning/phases/03-linux-agent-and-revocation/03-13c-PLAN.md
  - .planning/ROADMAP.md
  - .planning/STATE.md
autonomous: false
requirements: [KEY-08]

must_haves:
  truths:
    - "Early plan, split off the old 03-13 by the owner on 2026-12-05: its scope and the owner's decisions are fixed here; the tasks, files, anchors and tests are planned out in full after 03-13b merges. Until then this file is a specification, not an executable plan"
    - "The ops key rotates through a root-signed successor; the KRL is republished under the new key with every live entry, keyroster-server keeps serving the KRL and the agents' state across the change, and every agent follows with no lockout"
---

## Objective

The ops-key rotation with the server fix (D-14, KEY-08), the third of the four plans the owner cut the old 03-13 into on 2026-12-05. KEY-08 completes with it.

Scope:
- `keyroster root sign --ops-rotate FILE` with a fingerprint flag, `ca-rotate prepare --role ops`, and the ops line of the ceremony output;
- the KRL republished at start under the ops key of the bundle in force, before the first request, with what a failed publish does decided in this plan; recover-revocations signs with the ops key the restored bundle names;
- keyroster-server across an ops-key change: the KRL route and the agents' state route do not answer 503 for good when the kept copy is signed by the previous ops key, and the window between the new bundle and the new-key KRL is bounded and named;
- the agents' handling of a new ops key (built in 03-08k) proven end to end;
- TestOpsKeyRotation in the e2e-keyrotation lane, through keyroster-server, with its admin requests counted.

## Before execution

Written on 2026-12-05 with 03-13's plan and published in its PR. Threat carried from the old 03-13 text: T-03-83 (KRLs signed by a stale or unauthorised ops key). Until this plan is in, the ops key of an installation whose CA key was replaced in an emergency stays in the same signer backend (03-13's runbook says so). The owner decisions of 2026-12-05 bind it.
