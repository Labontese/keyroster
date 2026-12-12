# 0016. Certificates carry role principals, not account names

Status: Accepted
Date: 2026-10-10

## Context

Without an `AuthorizedPrincipalsFile`, sshd accepts a certificate whenever the login name appears among its principals. A certificate that carries `root` or `admin` then works on every host that trusts the CA, and each shared account name becomes a master key. "Which roles may log in as which account on which hosts" cannot be said that way.

## Decision

- A certificate's principals are role principals, written `role:<name>`, plus `u:<username>` for a personal account. They are never raw account names or host names.
- Each host maps its local accounts to the role principals it accepts, with `AuthorizedPrincipalsFile`. A missing file means deny.
- The agent writes those files from the admin-signed directory, which it verifies itself against the root-signed policy. One shared renderer, `directory.RenderPrincipalsFile`, serves the agent and the manual `keyroster host principals` command, so both write the same bytes.
- The signer decides the principals. It recomputes the set from the installed directory and refuses a request that does not match it exactly. It also refuses empty principals and any with a wildcard, comma, whitespace or control character.
- A role lists its principals and has its own maximum TTL. A host group maps each local account to the role principals it accepts.

## Alternatives considered

- Account names as principals: they work with sshd's defaults but stop working once the agent manages principals files, and they turn shared names into global master keys.
- Host names as principals, or one certificate per host: certificates multiply, and policy gets encoded in certificates that cannot change until they expire.
- `AuthorizedPrincipalsCommand`: it is not supported on Windows, and an online check against the CA was rejected (ADR 0002).

## Consequences

- One-way. The principal format is baked into issued certificates and into every host's principals files. Changing it means reconfiguring every host and issuing again.
- One certificate works on every host its role permits, and access is still decided centrally.
- Hosts receive the full directory, so root on any enrolled host can read the whole user and role list. This is to be revisited before several teams share one installation.
- In Phase 3 a host belongs to exactly one host group. Several groups per host are deferred.

## Built today

Roles, groups, host groups, the shared renderer, `keyroster host principals` and the signer's principal checks are built (AUTHZ-01, AUTHZ-02, CA-02). The agent renders the files on Linux.

## Sources

- [.planning/phases/02-passkey-login-mvp/02-CONTEXT.md](../../.planning/phases/02-passkey-login-mvp/02-CONTEXT.md): D-06, D-07, D-08
- [.planning/phases/03-linux-agent-and-revocation/03-CONTEXT.md](../../.planning/phases/03-linux-agent-and-revocation/03-CONTEXT.md): D-03, D-11
- [.planning/research/PITFALLS.md](../../.planning/research/PITFALLS.md): pitfalls 3 and 4
- [.planning/research/ARCHITECTURE.md](../../.planning/research/ARCHITECTURE.md): host-side principal mapping, anti-pattern 5
- [.planning/REQUIREMENTS.md](../../.planning/REQUIREMENTS.md): CA-02, AUTHZ-01, AUTHZ-02
- [docs/cli-reference.md](../cli-reference.md): `host principals`
- [docs/runbooks/host-setup.md](../runbooks/host-setup.md)
