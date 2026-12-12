# 0001. Self-hosted, fully open source, no paid security tier

Status: Accepted
Date: 2026-10-04

## Context

keyroster guards access to servers, so its CA key and its audit log have to stay in the operator's hands. The products it is compared with keep security features behind a paid tier or a hosted service: two-person approval, HSM-backed CA keys, hardware-key enforcement and SSH key discovery are Enterprise features in Teleport or Vault. Openness and the absence of those tiers are the stated differentiator.

## Decision

- keyroster is self-hosted only. There is no hosted offering, and the CA key never leaves the operator's environment.
- Every security feature is in the open source code (Apache-2.0). Nothing is held back for an enterprise tier.
- The core function depends on no external service. There is no telemetry, phone-home or license check, and no outbound call except those the operator configures. The server does no ACME itself: TLS certificates come from files the operator provides.

## Alternatives considered

- A hosted or SaaS offering: out of scope, because the CA key would leave the customer's environment.
- An open core with paid security features: the repository records no argument for it. The research lists what competitors charge for and treats giving those features away as the point of the project.
- Telemetry or a license prompt: rejected because it violates the self-hosted trust model.

## Consequences

- No hosted fallback exists. Key custody, rotation and backups are the operator's job.
- The operator provides a TLS certificate that users' browsers trust, because passkeys need a trusted origin.
- Anything that needs an outside service stays optional. Publishing log checkpoints to a public witness is optional and off by default, and the research keeps any external anchor out of the core path. None is built.
- Problems are reported in public issues. Vulnerabilities go through private reporting.

## Built today

The repository is public under Apache-2.0 and the README marks it pre-alpha. No releases exist yet. That no code path makes an outbound call the operator did not configure: not checked.

## Sources

- [.planning/PROJECT.md](../../.planning/PROJECT.md): What This Is, Out of Scope, Context, Constraints, Key Decisions
- [.planning/research/FEATURES.md](../../.planning/research/FEATURES.md): the paywall summary and the telemetry anti-feature
- [.planning/phases/01-trust-core/01-CONTEXT.md](../../.planning/phases/01-trust-core/01-CONTEXT.md): D-03 (license), D-04 (public repository)
- [.planning/phases/02-passkey-login-mvp/02-CONTEXT.md](../../.planning/phases/02-passkey-login-mvp/02-CONTEXT.md): D-10 (operator-provided TLS)
- [.planning/research/ARCHITECTURE.md](../../.planning/research/ARCHITECTURE.md): public witnesses are optional and off by default
- [.planning/research/STACK.md](../../.planning/research/STACK.md): the external Sigsum anchor is opt-in and not core-path
- [README.md](../../README.md), [SECURITY.md](../../SECURITY.md), [LICENSE](../../LICENSE)
