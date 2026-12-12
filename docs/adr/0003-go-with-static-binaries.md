# 0003. Go, with static binaries (`CGO_ENABLED=0`)

Status: Accepted
Date: 2026-10-04

## Context

The project needs a mature library to build, sign and parse OpenSSH certificates, static binaries for Linux, Windows, macOS and FreeBSD from one CI job, a small, auditable dependency set, reproducible builds and a vulnerability scanner that ignores code the binary never calls.

## Decision

- Every binary is written in Go and built with `CGO_ENABLED=0 go build -trimpath`.
- Certificates are built and signed natively with `golang.org/x/crypto/ssh`, never by shelling out to `ssh-keygen`. `ssh-keygen` and a real sshd are the test oracle in CI.
- The one runtime use of `ssh-keygen` is on the host: the agent runs the host's own `ssh-keygen -l` on every CA line and `ssh-keygen -Q` on every KRL before it installs them, so the host's own tools must read what sshd will read.
- The standard library supplies the HTTP server, TLS, templates and most of the crypto. Dependencies are kept few.
- The one exception is optional hardware backends behind build tags (the `piv` tag needs cgo). They are not in the default binaries.

## Alternatives considered

- Rust: `ssh-key` was at 0.6.7, with 0.7.0 long in release candidates and all of RustCrypto pre-1.0. An equivalent server was estimated at 150 to 300 crates, against about 6 to 10 direct Go modules. Cross-compiling to macOS and FreeBSD needs a toolchain per target. Rust wins on memory safety, but the security-critical crypto is in Go's audited standard library and the gap was judged small.
- A cgo SQLite driver and libfido2: both break the static, reproducible build. See ADR 0004 and the CLI login flow, which goes through the browser for this reason.
- Shelling out to `ssh-keygen` to sign: its behaviour varies by OpenSSH version, it adds parsing of human-oriented output and it adds a runtime dependency.

## Consequences

- Go has no maintained KRL library, so the project owns one (ADR 0010).
- `golang.org/x/crypto` must stay current. The research names v0.52.0 as the floor for the 2026 SSH advisories. CI runs `govulncheck`.
- The CLI cannot speak CTAP through libfido2 without cgo, so passkey login uses the browser.
- Reproducible, signed releases are a goal (REPO-05, REPO-06), not a fact yet.

## Built today

`go.mod` declares `go 1.26.0` with `toolchain go1.27.5`. It lists 13 direct modules, above the 6 to 10 the research expected. CI builds with `CGO_ENABLED=0`. The signer, server, agent and fetcher binaries run on Linux only. No release has been published.

## Sources

- [.planning/research/STACK.md](../../.planning/research/STACK.md): section 1 (Go against Rust), Version Compatibility, Alternatives Considered
- [.planning/research/ARCHITECTURE.md](../../.planning/research/ARCHITECTURE.md): anti-pattern 6 (shelling out to `ssh-keygen`)
- [.planning/phases/02-passkey-login-mvp/02-CONTEXT.md](../../.planning/phases/02-passkey-login-mvp/02-CONTEXT.md): static binaries carried forward
- [.planning/REQUIREMENTS.md](../../.planning/REQUIREMENTS.md): REPO-05, REPO-06
- [go.mod](../../go.mod), [README.md](../../README.md), [CONTRIBUTING.md](../../CONTRIBUTING.md): the `build-piv` and `govulncheck` checks
- [internal/agent/apply/validate.go](../../internal/agent/apply/validate.go), [internal/agent/apply/sshd.go](../../internal/agent/apply/sshd.go): the agent's own use of `ssh-keygen -l` and `-Q`
