# 0014. Local accounts with passkeys in v1, OIDC later

Status: Accepted
Date: 2026-10-04

## Context

The first release is meant to be self-contained, with as small an attack surface as possible. A person's identity has to resist phishing, and it must not be reducible to a row that someone with database access can write.

## Decision

- Accounts are local to the installation. An account stays unusable until it has registered at least one WebAuthn credential, and signing in needs user verification. Any WebAuthn credential counts (platform, synced or security key), with attestation `none`, so hardware stays optional.
- Enrollment is by single-use invite. A credential counts only once an admin signs it into the directory, so a pending row on the server is never authority.
- The signer checks the assertion itself, over a digest that includes the fingerprint of the key being certified. The web UI offers no sign-in route other than a passkey.
- The WebAuthn relying-party ID is one DNS hostname, set in the root-signed policy. IP addresses are refused.
- OIDC and SSO are deferred to v2. WebAuthn should remain required for signing even then.

## Alternatives considered

- OIDC or SSO in v1: deferred, to keep v1 self-contained and its attack surface small.
- LDAP, AD or SCIM sync: a large attack surface, to come after OIDC.
- TOTP: phishable and replayable within its window, weaker than the threat model. It is not accepted as a factor that can authorize signing.
- A device-code login flow: phishable by design. The login uses a browser loopback with `state` and PKCE, and shows the same key fingerprint in the CLI and on the page.

## Consequences

- The operator needs a DNS name and a TLS certificate that browsers trust, because WebAuthn rejects IP origins and certificate errors.
- Changing the hostname later invalidates every enrolled passkey. This is one-way.
- Sign counters are not relied on, because synced passkeys report zero.
- A credential is bound or reset by installing a new directory version, and that already needs the policy's `admin_quorum` of distinct admin signatures. The CLI can co-sign a proposal (`keyroster directory sign`). The quorum is 1 unless the root sets a higher one, so by default one admin signature suffices.
- AUTH-05 ("binding or resetting a user's credential requires admin quorum") is still pending in REQUIREMENTS, assigned to Phase 4. 02-CONTEXT D-01 says Phase 4 raises the quorum value, not the format. ROADMAP's Phase 4 criterion adds that a change to credentials or quorum settings takes effect only after the configured quorum approves it.

## Built today

Phase 2 is verified: invites, passkey registration, web sign-in and `keyroster login` run, with real logins from Linux and Windows. The macOS real-browser leg is UNVERIFIED. `TestNoNonPasskeySignInRoute` guards the route list. The research also names one-time recovery codes; whether the code has them was not checked. OIDC is not built.

## Sources

- [.planning/PROJECT.md](../../.planning/PROJECT.md): Out of Scope, Key Decisions
- [.planning/research/FEATURES.md](../../.planning/research/FEATURES.md): the anti-features table
- [.planning/research/STACK.md](../../.planning/research/STACK.md): WebAuthn, TOTP, What NOT to Use
- [.planning/research/PITFALLS.md](../../.planning/research/PITFALLS.md): pitfalls 13 and 14
- [.planning/phases/02-passkey-login-mvp/02-CONTEXT.md](../../.planning/phases/02-passkey-login-mvp/02-CONTEXT.md): D-03, D-05, D-09, D-12, D-13
- [.planning/REQUIREMENTS.md](../../.planning/REQUIREMENTS.md): AUTH-01 to AUTH-05
- [.planning/ROADMAP.md](../../.planning/ROADMAP.md): Phase 2 verification, Phase 4 success criterion 1
- [internal/server/routes_test.go](../../internal/server/routes_test.go)
- [internal/signer/directory.go](../../internal/signer/directory.go), [internal/directory/verify.go](../../internal/directory/verify.go), [cmd/keyroster/directory.go](../../cmd/keyroster/directory.go): the quorum check on a directory install and `directory sign`
