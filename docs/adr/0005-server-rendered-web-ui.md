# 0005. A server-rendered web UI with no npm

Status: Accepted
Date: 2026-10-04

## Context

The web UI is the most privileged surface of the server: approvals and revocations are made there. Every script, framework and build tool in it widens what has to be audited and what an attacker can poison through the supply chain.

## Decision

- Pages are rendered on the server with `html/template`, which escapes by context. Forms are plain HTML with post-redirect-get.
- Templates and assets are compiled into the binary with `embed`. There is no npm, no bundler and no build step.
- One small hand-written JavaScript file runs the WebAuthn ceremony (`navigator.credentials.create` and `get`) and nothing else.
- Responses carry a strict Content-Security-Policy that allows scripts, styles, images and connections from the same origin only, plus `http.CrossOriginProtection` against cross-site requests.

## Alternatives considered

- A single-page framework (React, Vue, Svelte) with npm: hundreds of transitive packages in the most privileged UI, a build toolchain in the supply chain, and token storage in JavaScript.
- `@simplewebauthn/browser`: it works, but brings an npm dependency for something the browser API already does.
- htmx: acceptable as a later addition (one vendored file), but not in v1. Every added script is attack surface for the most privileged UI.
- `templ`: type-safe templates, but it adds a code generator and a pre-1.0 runtime dependency, while `html/template` is in the standard library.

## Consequences

- Interaction is limited to what forms and one script can do.
- A CSP without inline script means every behaviour change goes through the one JavaScript file or the server.
- The custody warning is rendered by the server, from the custody the signer reports, not by client code. Pages built from the signer's status carry it while any key is in software custody. Error pages answered without a status (the signer cannot be reached, an internal error, a rate-limit answer and some not-found answers) do not.

## Built today

`internal/server/web` holds the templates, one stylesheet and one script (`app.js`, about 300 lines). No `package.json` is tracked. `internal/server/headers.go` sets the CSP and wraps the handler in `http.NewCrossOriginProtection`. The pages cover registration, sign-in, login approval and a read-only account view. Issuing, revoking and managing policy from the UI (UI-02 to UI-04) are not built.

## Sources

- [.planning/research/STACK.md](../../.planning/research/STACK.md): Web UI, What NOT to Use
- [.planning/phases/02-passkey-login-mvp/02-CONTEXT.md](../../.planning/phases/02-passkey-login-mvp/02-CONTEXT.md): the web UI stack carried forward, D-02 (UI scope), D-18 (custody banner)
- [.planning/REQUIREMENTS.md](../../.planning/REQUIREMENTS.md): UI-01 to UI-04
- [internal/server/headers.go](../../internal/server/headers.go), [internal/server/web/embed.go](../../internal/server/web/embed.go), [internal/server/render.go](../../internal/server/render.go): where the banner is set
