# 0015. Inventory discovers and reports; it does not change keys

Status: Accepted
Date: 2026-10-04

## Context

Plain SSH keys in `authorized_keys` grant access outside the CA. Showing them is part of the core promise, knowing exactly who has access to what. Rewriting them is a different matter: a bug in an automated rewrite becomes a fleet-wide outage and locks out people and automation.

## Decision

- In v1 the inventory only discovers and reports. It resolves the effective `authorized_keys` of each account with `sshd -T -C`, classifies keys (weak, old, unknown, duplicated) and flags rogue CA trust and sshd posture.
- The agent reads metadata only: key type, size, fingerprint, comment and options. It never ships raw files and never reads private key material.
- Files are opened without following links and with owner and mode checked, because the agent runs as root over files that users control.
- The agent never deletes or rewrites `authorized_keys`, and it never disables password or console access.
- Remediation is a report and an exported list. Migration tooling comes in a later milestone, with approval and a dry run.

## Alternatives considered

- Automatic removal or rewriting of `authorized_keys` in v1: it locks people and automation out, and a bug becomes a fleet-wide outage. Deferred as the highest-risk automation.
- Guided migration from keys to certificates: out of scope for v1, and listed as v2.
- Reading private keys to rate their strength: it would put key material in the server database. Only the path, type and whether the key is encrypted are reported, from the header.

## Consequences

- Visibility ends where the report ends. Cleaning up the keys found is manual until the migration milestone.
- The agent must resolve paths through `sshd -T -C`, never by assuming defaults, and must cover the Windows `administrators_authorized_keys` file.
- Inventory depends on the agent and the log, so it comes after both (Phase 5).

## Built today

Not built. The README says the inventory is planned, and INV-01 to INV-04 are open. Only the agent's design rules above are recorded.

## Sources

- [.planning/PROJECT.md](../../.planning/PROJECT.md): Out of Scope, Key Decisions
- [.planning/research/FEATURES.md](../../.planning/research/FEATURES.md): the inventory section, the anti-features table
- [.planning/research/PITFALLS.md](../../.planning/research/PITFALLS.md): pitfalls 6 and 16
- [.planning/research/ARCHITECTURE.md](../../.planning/research/ARCHITECTURE.md): the inventory data flow in section 5
- [.planning/REQUIREMENTS.md](../../.planning/REQUIREMENTS.md): INV-01 to INV-04
- [.planning/ROADMAP.md](../../.planning/ROADMAP.md): Phase 5
- [README.md](../../README.md): Status
