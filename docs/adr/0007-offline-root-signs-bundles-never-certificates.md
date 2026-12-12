# 0007. An offline root that signs bundles and policy, never certificates

Status: Accepted
Date: 2026-10-04

## Context

OpenSSH certificates do not chain. `TrustedUserCAKeys` is a flat list of keys, and a certificate cannot act as a CA key. The X.509 habit of an offline root that signs an online intermediate therefore fails: a certificate signed by a certificate is invalid on stock OpenSSH, and software that accepted one had a critical flaw (Teleport CVE-2025-49825). The online CA key is the trust anchor every host sees. Yet an agent needs something to pin that outlives a compromised server.

## Decision

- An offline root of M-of-N keys signs the trust bundle (the CA keys of each role with their states, the ops key, the log key, the root set, the installation ID) and the policy. It never signs a certificate, and the tooling refuses to use it for one.
- The online CA keys sign certificates. Hosts trust them because the root-signed bundle lists them.
- Agents pin the root fingerprints and threshold at enrollment. They apply only documents the root, or a key it delegated to, signed, and refuse older versions.
- Roots sign with SSHSIG, so stock `ssh-keygen -Y verify` can check a ceremony without keyroster code.
- The signer refuses a certificate-type key as a CA key.

## Alternatives considered

- An offline root with an online intermediate, as in X.509: it was a candidate in PROJECT.md and does not work for OpenSSH.
- One CA key for everything: user and host trust could not rotate or be revoked apart, and the blast radius would be total. User, host and machine CAs, an ops key and a log key are separate instead.
- Shamir secret sharing for the root: rejected as a second, incompatible model. Independent keys plus a threshold are the same model for software and hardware roots.
- Threshold signing (FROST) for the CA key: deferred to v2 or later.

## Consequences

- Any change to the CA set or the policy needs a root ceremony. A CA key rotation takes two ceremonies (add the next key, then switch).
- Trust is pinned at enrollment, so changing the trust model afterwards would mean re-enrolling the fleet. That is why the bundle format and the ceremony came before the agent.
- Root custody is the operator's choice, software on offline media or hardware. A software root is allowed and visible: the ceremony prints a SOFTWARE ROOT banner, the bundle records the custody and `doctor` warns.

## Built today

The ceremony tooling, the bundle and successor verification and the CA-07 refusal are built, and CI tests hardware roots with software stand-ins. KEY-07 stays open until a real offline ceremony has run with real keys.

## Sources

- [.planning/research/PITFALLS.md](../../.planning/research/PITFALLS.md): pitfall 1
- [.planning/research/ARCHITECTURE.md](../../.planning/research/ARCHITECTURE.md): section 2 (no chain, option comparison, recommended model), the build order rationale
- [.planning/PROJECT.md](../../.planning/PROJECT.md): Active (CA key protection), Context
- [.planning/phases/01-trust-core/01-CONTEXT.md](../../.planning/phases/01-trust-core/01-CONTEXT.md): D-10, D-11
- [.planning/phases/03-linux-agent-and-revocation/03-CONTEXT.md](../../.planning/phases/03-linux-agent-and-revocation/03-CONTEXT.md): D-14
- [.planning/REQUIREMENTS.md](../../.planning/REQUIREMENTS.md): CA-07, KEY-07, AGENT-01, AGENT-03
- [docs/runbooks/root-ceremony.md](../runbooks/root-ceremony.md), [.planning/ROADMAP.md](../../.planning/ROADMAP.md): Phase 1
