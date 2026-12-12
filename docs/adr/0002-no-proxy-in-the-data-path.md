# 0002. No proxy in the data path: stock OpenSSH verifies

Status: Accepted
Date: 2026-10-04

## Context

Access platforms such as Teleport put a gateway or a custom sshd between users and hosts. That buys session recording, web terminals and SSO, at the price of a second large codebase in the path of every login. keyroster is built for a small, auditable attack surface and must work with stock OpenSSH on every target platform, with no patched sshd.

## Decision

- keyroster never carries SSH traffic. Users connect to hosts with their own ssh client.
- Stock sshd verifies user certificates: `TrustedUserCAKeys` names the user CA, `RevokedKeys` the KRL and `AuthorizedPrincipalsFile` the principals.
- The stock ssh client verifies host certificates: an `@cert-authority` line in a known-hosts file names the host CA, and `RevokedHostKeys` the host KRL.
- keyroster only issues certificates and keeps those files in sync, on each host and on each client (`keyroster known-hosts sync`).

## Alternatives considered

- Proxy or bastion mode: out of scope by decision, because it doubles the codebase. Users can still use `ProxyJump` themselves.
- Session recording or command logging: needs a proxy or a custom sshd. The substitute is login-level audit (who, which certificate, which host, when) by log correlation, with `auditd` or `tlog` pointed to for host-side command auditing.
- A web terminal: a web shell on the CA server would be the highest-value target in the system.
- sshd asking the CA about revocation (`AuthorizedPrincipalsCommand` calling a CA API): it makes the CA a login dependency and adds a network path from every sshd to the CA. KRL files distributed by the agent replace it.
- A patched or replacement sshd: excluded by the compatibility constraint.

## Consequences

- There is no session recording. The visibility promise covers who has access and who logged in, not what they did.
- A revocation takes effect on a host only once it has fetched the new KRL.
- Correctness is defined by stock OpenSSH behaviour across versions, so CI runs the end-to-end suite against real sshd built from OpenSSH 9.5p1 and 10.5p1. Windows' own 9.5p2 has no upstream release and is covered by a manual check only.
- A restriction in a certificate is only as strong as the verifier on that host. Non-OpenSSH verifiers have dropped restrictions before (PITFALLS pitfall 9).

## Built today

No keyroster component relays SSH traffic. The only SSH connection keyroster opens is the agent's probe self-test, over loopback on the host it runs on. The end-to-end suites against real sshd run in CI (see the required checks in CONTRIBUTING). Only Linux hosts have an agent. Windows, macOS and BSD agents are not built, and neither is the login-level audit by log correlation (login reconciliation, Phase 5).

## Sources

- [.planning/PROJECT.md](../../.planning/PROJECT.md): Out of Scope, Constraints (Compatibility), Key Decisions
- [.planning/research/FEATURES.md](../../.planning/research/FEATURES.md): the anti-features table
- [.planning/research/PITFALLS.md](../../.planning/research/PITFALLS.md): pitfall 9
- [.planning/ROADMAP.md](../../.planning/ROADMAP.md): Phase 5 (other platforms)
- [README.md](../../README.md), [CONTRIBUTING.md](../../CONTRIBUTING.md): the OpenSSH versions in CI
- [docs/cli-reference.md](../cli-reference.md): the agent's self-test over loopback
- [docs/runbooks/enroll-user.md](../runbooks/enroll-user.md): the client's known-hosts file and `RevokedHostKeys`
