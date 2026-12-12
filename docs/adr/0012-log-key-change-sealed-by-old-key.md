# 0012. A log-key change is sealed by the old key and taken over by the new one

Status: Accepted
Date: 2026-12-10, extended 2026-12-11

## Context

A checkpoint is signed by the log key, and the key defines the log's origin. Until now the log key chosen at `ca-init` never changed. The rotation design (D-14) requires that `audit verify` accepts a log-key change through a root-signed successor and keeps checking certificates of both generations. A rotation must also not let a signer or an attacker go back to a retired key, and must not leave a log that ends on the old key's last checkpoint.

## Decision

- Size rule: the checkpoint of size N is verified under the log key of the bundle in force after the first N-1 leaves. So the checkpoint that first covers a change's install entry belongs to the old key, and every later one to the new key.
- The old key seals the change: it signs the checkpoint of exactly the size that first covers the `bundle_install` entry. The old key must open at install.
- The new key takes over in the same transaction. The install commits the bundle row, the `bundle_install` entry and its seal, then a `log_key_handover` entry (leaf kind 17) and its checkpoint signed by the new key. An honest signer never rests at a seal.
- `export-log` writes each seal under `seals` on its checkpoint line. `audit verify` demands one for every change below the final size, recomputes the root of the entries it covers and requires the exact size (`log_key_change_unsealed`). It names the key that signed the final checkpoint.
- No going back: signer and audit refuse a log key that is not a higher generation than the one in force (`log_key_not_newer`). A failed rotation needs a new prepared key and a new ceremony.
- The install requires `--previous`, an export taken before the ceremony and kept off the box, verified under the key in force at its size.
- Every signer walk reads the logged bundles as a chain, each the next version naming the one before by its SHA-256 (`logged_bundles_not_chained`), and refuses a log whose latest checkpoint the size rule gives to an earlier key (`log_ends_at_seal`).

## Alternatives considered

- A co-signature by the new key on the seal: the latest checkpoint would still be the old key's, which the walk refuses, and `audit verify` ignores a signature under another name.
- A second note of the seal's size by the new key: the checkpoint table holds one row per size, and it contradicts the size rule.
- A handover entry of an existing kind: the candidates would record an event that did not happen, mean something else (a KRL publication, a new key), or be refused by the version rules.
- Checking root signatures in the signer's walk: left out, because the signer keeps no root pins, so a rewriter supplies the roots. `audit verify --pin` is the check that holds against a rewritten database.
- A way out of a log resting at a seal: none, by decision. The database is treated as rewritten, compared with the last export kept off the box, and restored.

## Consequences

- Seals are never pruned. A seal is the checkpoint row of its size, and no code deletes or rewrites those rows.
- A verifier from before this change refuses an export that has `seals` or a kind 17 entry, because it parses strictly. A single-key export is unchanged, so the plan expects it to verify in every version.
- The agents' chain rule alone would accept a return to a key two bundles back. The signer and `audit verify` refuse it.
- Restore across a rotation (03-13d) and the ops key (03-13c) are separate plans.
- The plan allows a log rotation in the same ceremony as a CA change and advises against it (precedent: one role per ceremony). `root sign` builds such a successor: the test `log_rotate_with_ca_next_ok` (`cmd/keyroster/root_test.go`) builds one that adds a next CA key and replaces the log key, and `trust verify --prev` prints both changes. UNVERIFIED: a successor that combines a log rotation with a CA switch, and the install of any combined successor on a signer; no test runs either. `docs/runbooks/ca-rotation.md` "Rotating the log key" gives the advice.

## Built today

The install of a log-key change, `audit verify` across it, the signer's walks, the seals in `export-log` and leaf kind 17 are built, and the successor builder accepts a new log key. `ca-rotate prepare --role log` records the next log generation, and `root sign --log-rotate` builds the successor from its prepare file. `TestLogKeyRotation` runs the whole rotation with the real binaries, from the export and the prepare through the ceremony and the install to a restart under the new key, in the `e2e-keyrotation` lane, and `docs/runbooks/ca-rotation.md` "Rotating the log key" is the procedure. The rotation has not been run on a real signer host or on the TPM and PIV backends.

## Sources

- [.planning/phases/03-linux-agent-and-revocation/03-13b-PLAN.md](../../.planning/phases/03-linux-agent-and-revocation/03-13b-PLAN.md): the decisions of 2026-12-10 and 2026-12-11, and the planner decisions
- [.planning/phases/03-linux-agent-and-revocation/03-CONTEXT.md](../../.planning/phases/03-linux-agent-and-revocation/03-CONTEXT.md): D-14
- [docs/format-registry.md](../format-registry.md): leaf kind 17
- [internal/tlog/checkpoint.go](../../internal/tlog/checkpoint.go), [internal/signer/drain.go](../../internal/signer/drain.go), [internal/signer/rotate.go](../../internal/signer/rotate.go), [internal/trust/successor.go](../../internal/trust/successor.go)
