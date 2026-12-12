# Architecture decision records

An architecture decision record (ADR) is a short file that states one decision, why it was taken, what was rejected and what follows from it. The records here explain the design of keyroster as it stands. The reasoning behind each decision already lives in the planning documents under `.planning/`; a record gathers it in one place and links back, so a contributor does not have to dig it out of research notes.

A record states what the project decided. It does not claim that the code does it. Every record has a "Built today" section that says how far main has come, and it says so plainly where main differs from the decision.

## When to write one

Write a record when a decision is costly or hard to reverse, or when a contributor would otherwise re-open it. Examples: the choice of language, the shape of a signed document, who holds which key, what an issued certificate contains. Do not write one for a bug fix, a refactor, a naming choice or a detail that a code comment covers.

Records are not rewritten when the project changes its mind. Write a new record, set the old one's status to `Superseded by NNNN` and link both ways. A record may be extended when the same decision gains a rule (0012 is an example); the date line then says so.

## Format

One file per decision, named `NNNN-short-title.md` with the next free four-digit number. Aim for 25 to 50 lines. Links are repo-relative.

```
# NNNN. Title

Status: Proposed | Accepted | Superseded by NNNN
Date: YYYY-MM-DD

## Context
The forces and constraints that made this a decision.

## Decision
What the project does, in plain statements.

## Alternatives considered
What was rejected and why. Only alternatives that a repo file names.

## Consequences
What gets easier, what gets harder, and what is now hard to undo.

## Built today
How far main has come. Name the gaps, and mark anything not exercised as UNVERIFIED.

## Sources
Repo-relative links to the files that state the decision and its reasons.
```

Every decision, reason and rejected alternative in a record must be stated in a file in this repository, and that file goes under Sources. If no file states it, it does not go in the record. `Date` is the day the decision was first recorded in the planning documents (`.planning/PROJECT.md` or the phase context named under Sources), not the day the ADR was written.

## Index

| Number | Title | Status |
|---|---|---|
| [0001](0001-self-hosted-open-source.md) | Self-hosted, fully open source, no paid security tier | Accepted |
| [0002](0002-no-proxy-in-the-data-path.md) | No proxy in the data path: stock OpenSSH verifies | Accepted |
| [0003](0003-go-with-static-binaries.md) | Go, with static binaries (`CGO_ENABLED=0`) | Accepted |
| [0004](0004-sqlite-as-the-only-datastore.md) | SQLite as the only datastore | Accepted |
| [0005](0005-server-rendered-web-ui.md) | A server-rendered web UI with no npm | Accepted |
| [0006](0006-separate-signer-that-verifies-evidence.md) | A separate, network-less signer that verifies evidence itself | Accepted |
| [0007](0007-offline-root-signs-bundles-never-certificates.md) | An offline root that signs bundles and policy, never certificates | Accepted |
| [0008](0008-key-custody-hardware-is-optional.md) | Key custody: hardware is optional, and software custody is labelled evaluation only | Accepted |
| [0009](0009-signed-documents-and-pull-only-agents.md) | Signed documents and pull-only agents | Accepted |
| [0010](0010-own-krl-encoder.md) | The project owns its KRL encoder and parser | Accepted |
| [0011](0011-merkle-audit-log-not-hash-chain.md) | A Merkle audit log with signed checkpoints, not a hash chain | Accepted |
| [0012](0012-log-key-change-sealed-by-old-key.md) | A log-key change is sealed by the old key and taken over by the new one | Accepted |
| [0013](0013-short-lived-user-certificates.md) | Short-lived certificates for people, longer-lived with a KRL for machines | Accepted |
| [0014](0014-local-accounts-with-passkeys.md) | Local accounts with passkeys in v1, OIDC later | Accepted |
| [0015](0015-inventory-discovers-and-reports-only.md) | Inventory discovers and reports; it does not change keys | Accepted |
| [0016](0016-role-principals-in-certificates.md) | Certificates carry role principals, not account names | Accepted |
