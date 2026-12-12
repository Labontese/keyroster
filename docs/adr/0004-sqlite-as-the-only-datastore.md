# 0004. SQLite as the only datastore

Status: Accepted
Date: 2026-10-04

## Context

keyroster stores users, credentials, roles, hosts, the index of issued certificates, revocations and the audit log. The audit entry and the state change it records must commit together, or the log can disagree with the state. The product promises one binary per role and a setup that takes minutes.

## Decision

- SQLite is the only datastore, through `modernc.org/sqlite`, a pure Go driver, so `CGO_ENABLED=0` holds.
- The signer keeps its own database file. The server keeps another. The signer is the only writer of its file.
- Each database runs in WAL mode. Migrations are embedded SQL files applied above `PRAGMA user_version`, in about fifty lines of the project's own code.
- The audit entry and the state change commit in one transaction.

## Alternatives considered

- `mattn/go-sqlite3`: it needs cgo, which breaks `CGO_ENABLED=0` cross-compilation and reproducible builds. It is slightly faster, but a CA issues at most thousands of certificates a day.
- bbolt: a key-value store, so indexes, queries and migrations for relational data (users, roles, principals, hosts) would be hand-rolled, which is more code to audit.
- PostgreSQL: not in v1. It breaks the single-binary setup and adds a networked attack surface and credentials. It is to be reconsidered only if high availability or active-active becomes a requirement (v2 or later).
- A migration library such as goose: it pulls extra dependencies for a small job.

## Consequences

- One node. Availability beyond one node is not designed for.
- The SQL stays portable (no SQLite-only JSON tricks in hot paths), to keep a move to PostgreSQL possible.
- The research names `VACUUM INTO` plus age encryption for backups. Backup and restore of server state is still open as OPS-01.
- Restoring an older copy of the signer's database must not reuse serials or lose revocations. The restore runbook and the recovery of lost revocations deal with that.

## Built today

`internal/signerdb` and `internal/serverdb` use `modernc.org/sqlite`, set `journal_mode(WAL)`, and apply embedded migrations by `user_version`. No code or runbook uses `VACUUM INTO`, so the encrypted backup of the research is not built.

## Sources

- [.planning/research/STACK.md](../../.planning/research/STACK.md): Storage, and the What NOT to Use table
- [.planning/research/SUMMARY.md](../../.planning/research/SUMMARY.md): the signer is the only writer of its own file
- [.planning/REQUIREMENTS.md](../../.planning/REQUIREMENTS.md): CA-03 (serials), OPS-01
- [internal/signerdb/db.go](../../internal/signerdb/db.go), [internal/serverdb/db.go](../../internal/serverdb/db.go), [internal/serverdb/migrate.go](../../internal/serverdb/migrate.go)
- [docs/runbooks/signer-install.md](../runbooks/signer-install.md): restore
