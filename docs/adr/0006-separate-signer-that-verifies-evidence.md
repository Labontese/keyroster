# 0006. A separate, network-less signer that verifies evidence itself

Status: Accepted
Date: 2026-10-04

## Context

The threat model includes a compromised CA server and a malicious admin. If the web or API process holds the CA key, or merely asks a signer to sign what the database says is approved, one remote code execution or one database write mints certificates for the whole fleet. Hardware keeps a key from being copied, but not from being misused while an attacker is present.

## Decision

- The CA keys live in `keyroster-signer`, a separate process under its own OS user. It listens on a Unix socket only. Its systemd unit sets `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX` and `IPAddressDeny=any`. A lint rule (`signer-no-network`) and `scripts/dep-firewall.sh` keep network, template, exec and plugin packages out of its dependency graph.
- The server proposes and the signer disposes. The signer issues only when the request carries evidence it checks itself: an SSHSIG over the request digest by enough admin keys listed in the root-signed policy, or a WebAuthn assertion verified by a small verifier inside the signer. Any other evidence type refuses the whole request. `go-webauthn` is used in the server only.
- The signer, not the server, decides the principals and the TTL cap, from the installed directory.
- A certificate leaves the signer only after its audit log entry has committed.

## Alternatives considered

- The server or API process holds the key, or loads it from a config file or the database: any web compromise becomes a silent, permanent CA compromise.
- Approvals stored as database rows, with the signer signing what the API asks: a database or admin compromise forges approvals, and two-person control becomes theatre. The research lists three step-ca CVEs (CVE-2025-44005, CVE-2026-30836, CVE-2025-66406) of the kind that authorization outside the signing boundary allows.
- A separate signer on its own hardware, or threshold signing (FROST): possible later over the same protocol, not in v1.

## Consequences

- The signer is larger than a bare key holder (evidence checks, policy evaluation, the log) but far smaller than the server. A new admin action needs its evidence defined first.
- A log outage stops issuance, by design.
- New kinds of evidence arrive through policy updates, never through a signer bypass.
- A compromised signer host can still ask the key for signatures while the attacker is present. The log and its verifiers are what make that visible.

## Built today

The signer, its socket, its unit and both checks exist. It verifies admin SSHSIG evidence and passkey assertions. Evidence for approvals and for policy versions signed by a quorum is not built, so KEY-02 stays open: two-person approval and quorum-signed policy changes are Phase 4. `root genesis-policy` sets `admin_quorum` to 1 by default.

## Sources

- [.planning/research/ARCHITECTURE.md](../../.planning/research/ARCHITECTURE.md): the summary, section 3, Pattern 1, anti-patterns 1 and 2
- [.planning/research/PITFALLS.md](../../.planning/research/PITFALLS.md): pitfall 10
- [.planning/PROJECT.md](../../.planning/PROJECT.md): Active (certificate authority), Key Decisions
- [.planning/phases/01-trust-core/01-CONTEXT.md](../../.planning/phases/01-trust-core/01-CONTEXT.md): D-13
- [.planning/phases/02-passkey-login-mvp/02-CONTEXT.md](../../.planning/phases/02-passkey-login-mvp/02-CONTEXT.md): D-08, D-17
- [.planning/REQUIREMENTS.md](../../.planning/REQUIREMENTS.md): KEY-01, KEY-02
- [docs/security/custody.md](../security/custody.md), [docs/runbooks/signer-install.md](../runbooks/signer-install.md)
- [deploy/systemd/keyroster-signer.service](../../deploy/systemd/keyroster-signer.service), [.golangci.yml](../../.golangci.yml), [scripts/dep-firewall.sh](../../scripts/dep-firewall.sh), [internal/signer/evidence.go](../../internal/signer/evidence.go)
