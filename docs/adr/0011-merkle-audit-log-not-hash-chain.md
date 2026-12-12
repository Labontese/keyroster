# 0011. A Merkle audit log with signed checkpoints, not a hash chain

Status: Accepted
Date: 2026-10-04

## Context

The core promise is that nobody can hide what they granted. A plain hash chain proves only internal consistency: someone with write access to the database can rewrite history and recompute the chain, or cut off its tail, and nobody outside can tell. The log must also say what authorized each certificate, and it can cover only what passes through the signer.

## Decision

- The audit log is a Merkle tree with RFC 6962 hashing (`transparency-dev/merkle`), kept in the signer's own database. Only the signer appends to it.
- An entry and the state change it records commit in one transaction, and a certificate leaves the signer only after its entry has committed.
- The signer signs checkpoints (origin, size, root hash) with the log key, as C2SP signed notes (`x/mod/sumdb/note`). A log key defines the origin, so a different key is a different log.
- Entries carry the authorization evidence, so `audit verify` can re-prove it. `keyroster audit verify` checks an export end to end against pinned root fingerprints, and with `--previous` against an earlier checkpoint.
- Leaf kinds and tags are append-only and live in the format registry. A reader with no check for a kind refuses it.

## Alternatives considered

- A hash chain in a table: it cannot detect truncation, rollback or different views for different readers without an external anchor, and it has no consistency proofs. The project's decision is worded "Merkle audit log with witnesses, not hash chain".
- `x/mod/sumdb/tlog` for the hashing: considered and rejected. It would have removed one dependency. No further reason is recorded.
- Tessera: production-ready, but a second storage system, so "certificate issued" in SQLite and "entry in the log" on disk become a distributed commit. Revisit if the log goes public or grows large.
- Trillian: needs MySQL or Spanner and separate gRPC services, and is superseded by Tessera.
- Publishing checkpoints to a public Sigsum log: optional and later, since it is an external service.

## Consequences

- Tamper evidence is only as strong as who holds an earlier checkpoint. An operator can check an export against one by hand (`audit verify --previous`). Agents and the CLI are meant to keep a checkpoint and check consistency automatically at sync, and an independent witness is meant to cosign. Both are planned for Phase 4 (VIS-02).
- A log cannot show a certificate that was signed outside keyroster. Login reconciliation against sshd's own login lines is the planned answer (VIS-05, Phase 5).
- Every new leaf kind needs its verification rule in the same change.

## Built today

The log, the checkpoints, `export-log` and `audit verify` are built, with 17 leaf kinds. Outside `internal/signer` and `internal/audit`, only the CLI's `audit` and `revoke recover` commands import `internal/tlog`: no agent or server code reads the log. `keyroster audit verify --previous` checks that an export extends an earlier checkpoint or export that the operator kept. Missing are the automatic consistency check when an agent or the CLI syncs, a witness and an inclusion-proof view in the UI.

## Sources

- [.planning/PROJECT.md](../../.planning/PROJECT.md): Active (visibility), Key Decisions
- [.planning/research/STACK.md](../../.planning/research/STACK.md): the Tamper-Evident Audit Log table
- [.planning/research/ARCHITECTURE.md](../../.planning/research/ARCHITECTURE.md): section 4, anti-pattern 8
- [.planning/research/PITFALLS.md](../../.planning/research/PITFALLS.md): pitfall 12
- [.planning/phases/01-trust-core/01-CONTEXT.md](../../.planning/phases/01-trust-core/01-CONTEXT.md): D-15, and [01-RESEARCH.md](../../.planning/phases/01-trust-core/01-RESEARCH.md) open question 3
- [.planning/REQUIREMENTS.md](../../.planning/REQUIREMENTS.md): VIS-01 to VIS-05
- [.planning/ROADMAP.md](../../.planning/ROADMAP.md): Phase 4, success criterion 4
- [docs/format-registry.md](../format-registry.md), [docs/cli-reference.md](../cli-reference.md): `audit verify` and its `--previous` flag
- [internal/tlog/log.go](../../internal/tlog/log.go), [internal/tlog/checkpoint.go](../../internal/tlog/checkpoint.go)
