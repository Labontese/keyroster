# 0006. A separate, network-less signer that verifies evidence itself

Status: Accepted
Date: 2026-10-04

## Context

The threat model includes a compromised CA server and a malicious admin. If the web or API process holds the CA key, or merely asks a signer to sign what the database says is approved, one remote code execution or one database write mints certificates for the whole fleet. Hardware keeps a key from being copied, but not from being misused while an attacker is present.

## Decision

- The CA keys live in `keyroster-signer`, a separate process under its own OS user. It listens on a Unix socket only. Its systemd unit sets `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX` and `IPAddressDeny=any`. A lint rule (`signer-no-network`) and `scripts/dep-firewall.sh` keep network, template, exec and plugin packages out of its dependency graph.
- The server proposes and the signer disposes. The signer issues only when the request carries evidence it checks itself, and each kind of request accepts only its own evidence types. Any other type refuses the whole request. `go-webauthn` is used in the server only.
  - An admin-authorised certificate: an SSHSIG over the request digest from at least the policy's `admin_quorum` distinct admin keys listed in the root-signed policy.
  - A user login: one WebAuthn assertion over the request digest, verified by a small verifier inside the signer against the credential in the installed directory.
  - A host or machine certificate: a proof of possession, an SSHSIG by the key the directory lists for that host or machine. A probe certificate needs the host key's proof and the probe key's proof.
- The signer, not the server, decides the TTL cap. On a user login it also decides the principals: it takes them from the installed directory and refuses a request that differs. For an admin-authorised certificate the principals come from the admin-signed request and are checked against the CA profile's rules only.
- A certificate leaves the signer only after its audit log entry has committed.

## Alternatives considered

- The server or API process holds the key, or loads it from a config file or the database: any web compromise becomes a silent, permanent CA compromise.
- Approvals stored as database rows, with the signer signing what the API asks: a database or admin compromise forges approvals, and two-person control becomes theatre. The research lists three step-ca CVEs (CVE-2025-44005, CVE-2026-30836, CVE-2025-66406) of the kind that authorization outside the signing boundary allows.
- A separate signer on its own hardware, or threshold signing (FROST): possible later over the same protocol, not in v1.

## Consequences

- The signer is larger than a bare key holder (evidence checks, policy evaluation, the log) but far smaller than the server. A new admin action needs its evidence defined first.
- A log outage stops issuance, by design.
- New kinds of evidence arrive through policy updates, not through a signer bypass (D-13).
- Someone who controls the signer host can still ask the key for signatures while present. Signatures made with the key outside keyroster are not in its log either, so the log does not show them. Detecting them needs reconciliation against the hosts' own login logs, which is planned (ADR 0011).

## Built today

The signer, its socket, its unit and both checks exist. It verifies admin SSHSIG evidence against the policy's `admin_quorum`, passkey assertions on a login and the proofs of possession above. `root genesis-policy` sets `admin_quorum` to 1 by default. KEY-02 is still pending in REQUIREMENTS: its Phase 2 clauses are complete, and the "required approvals" clause (a second person approving access) arrives with Phase 4, and so do quorum-gated policy changes (AUTHZ-03).

## Sources

- [.planning/research/ARCHITECTURE.md](../../.planning/research/ARCHITECTURE.md): the summary, section 3, Pattern 1, anti-patterns 1 and 2
- [.planning/research/PITFALLS.md](../../.planning/research/PITFALLS.md): pitfall 10
- [.planning/PROJECT.md](../../.planning/PROJECT.md): Active (certificate authority), Key Decisions
- [.planning/phases/01-trust-core/01-CONTEXT.md](../../.planning/phases/01-trust-core/01-CONTEXT.md): D-13
- [.planning/phases/02-passkey-login-mvp/02-CONTEXT.md](../../.planning/phases/02-passkey-login-mvp/02-CONTEXT.md): D-08, D-17
- [.planning/REQUIREMENTS.md](../../.planning/REQUIREMENTS.md): KEY-01, KEY-02
- [.planning/research/PITFALLS.md](../../.planning/research/PITFALLS.md): pitfall 12 (issuance outside the app, reconciliation from the host side)
- [docs/security/custody.md](../security/custody.md), [docs/runbooks/signer-install.md](../runbooks/signer-install.md)
- [deploy/systemd/keyroster-signer.service](../../deploy/systemd/keyroster-signer.service), [.golangci.yml](../../.golangci.yml), [scripts/dep-firewall.sh](../../scripts/dep-firewall.sh), [internal/signer/evidence.go](../../internal/signer/evidence.go), [internal/signer/login.go](../../internal/signer/login.go), [internal/signer/issue.go](../../internal/signer/issue.go), [internal/signer/hostissue.go](../../internal/signer/hostissue.go), [internal/signer/machineissue.go](../../internal/signer/machineissue.go), [internal/signer/probeissue.go](../../internal/signer/probeissue.go)
