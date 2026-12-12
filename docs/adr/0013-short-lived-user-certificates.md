# 0013. Short-lived certificates for people, longer-lived with a KRL for machines

Status: Accepted
Date: 2026-10-04

## Context

Revocation reaches a host only as a KRL file that its agent has fetched. A certificate that expires within hours rarely needs one. Automation cannot approve a passkey prompt at every login, so it needs certificates that live longer, with revocation as the emergency brake.

## Decision

- User certificates last hours. The root-signed policy caps them (12 hours by default) and the signer enforces the cap. The login defaults to the cap and `--ttl` can only shorten it.
- The CLI generates the key in memory, loads key and certificate into `ssh-agent` with a lifetime equal to the certificate's remaining validity, and never writes the private key to disk.
- Machine certificates are day-scale (24 hours by default), within the machine CA cap and the role caps. A machine renews by proving it holds its key.
- Host certificates last the smaller of 30 days and the policy's host cap (720 hours by default). They are renewed at two thirds of their life, by proof of possession of the host key.
- Revoking a person, host or machine revokes the certificates the signer's issuance records show for them and that are still live, by serial, through the KRL. For a person it revokes, disables the user, then revokes again to catch a certificate issued in between (revoke runbook).

## Alternatives considered

- Long-lived or non-expiring user certificates: they defeat short lifetimes and make the KRL mandatory for humans.
- Online revocation checks, with sshd asking the CA: rejected in ADR 0002, because it makes the CA a login dependency.

## Consequences

- The CA becomes a login dependency. If it is down while certificates expire, users are locked out, so an offline break-glass CA scoped to one emergency account is planned (BREAK-01).
- People re-authenticate with a passkey every few hours.
- KRL entries for short-lived serials can be pruned once the certificate has expired, with a margin for host clocks (ADR 0010).
- Revocation delay is the agent's poll interval, about one minute.

## Built today

The caps and defaults are built: 12 hours, 720 hours and 24 hours in `root genesis-policy`. `keyroster login` loads the agent with a lifetime (its macOS real-browser leg is UNVERIFIED), machines and hosts renew by proof of possession, and revocation by serial, key ID, key, person, host and machine is built. The break-glass CA is not (plan 03-14).

## Sources

- [.planning/PROJECT.md](../../.planning/PROJECT.md): Active (certificate authority), Key Decisions
- [.planning/research/FEATURES.md](../../.planning/research/FEATURES.md): the anti-features table
- [.planning/research/ARCHITECTURE.md](../../.planning/research/ARCHITECTURE.md): sections 5 and 6
- [.planning/research/PITFALLS.md](../../.planning/research/PITFALLS.md): pitfall 6
- [.planning/phases/02-passkey-login-mvp/02-CONTEXT.md](../../.planning/phases/02-passkey-login-mvp/02-CONTEXT.md): D-14, D-15, D-16
- [.planning/phases/03-linux-agent-and-revocation/03-CONTEXT.md](../../.planning/phases/03-linux-agent-and-revocation/03-CONTEXT.md): D-09, D-10, D-15, D-16
- [.planning/REQUIREMENTS.md](../../.planning/REQUIREMENTS.md): AUTH-03, AUTH-06, REVOKE-01, BREAK-01
- [docs/cli-reference.md](../cli-reference.md): `root genesis-policy` defaults
- [docs/runbooks/revoke.md](../runbooks/revoke.md): revoking a person
- [docs/runbooks/host-setup.md](../runbooks/host-setup.md): host certificate lifetime, [.planning/ROADMAP.md](../../.planning/ROADMAP.md): plans 03-09 and 03-11b
