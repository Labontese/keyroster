# 0010. The project owns its KRL encoder and parser

Status: Accepted
Date: 2026-10-04

## Context

Revocation reaches sshd as an OpenSSH Key Revocation List (`RevokedKeys`). If that file is unreadable, sshd refuses public-key logins for every user, so a malformed list locks out a fleet. Go's `x/crypto` has no KRL support. No maintained library exists: `stripe/krl` is archived (April 2025) and `go-authn/krl` was a few days old when the stack was chosen. The Rust `ssh-key` crate has none either.

## Decision

- `internal/krl` writes and reads KRLs itself, following `PROTOCOL.krl`. The format is small: the stack research estimated 400 to 600 lines.
- The encoder is deterministic: the same set always gives the same bytes. It writes certificate sections (serials, ranges, key IDs) and explicit keys. It never writes a signature, fingerprint, extension or bitmap section.
- The parser reads every section type `ssh-keygen` may write, strictly, with memory bounded by its input. A KRL is capped at 4 MiB.
- `ssh-keygen -Q` is the test oracle, in both directions, and the parser and the encoder each have a native fuzz target (`FuzzParseKRL`, `FuzzEncodeKRL`). CI runs each fuzz target for 30 seconds.
- The signer and `audit verify` share one liveness rule, one pruning rule and one set builder, so they cannot disagree on what a KRL must list.

## Alternatives considered

- `stripe/krl`: archived, so no fixes.
- `go-authn/krl`: too new to depend on. It is kept as a reference with OpenSSH's `krl.c`.
- Switching to Rust: its `ssh-key` crate has no KRL support either, so both languages would have needed an encoder of their own.

## Consequences

- A security-critical parser is the project's own code, so it needs fuzzing and the oracle tests as a standing cost.
- A KRL can hold at most 4 MiB. The runbook for revocation names the refusal when the cap is reached.
- An entry whose certificate's `valid_before` is known is dropped from a KRL once `valid_before` plus 300 seconds (`krl.PruneMargin`) has passed. An entry whose validity is unknown (0) is not pruned, and the research states that key and CA-key revocations are never pruned.
- Only KRL format version 1 is written.

## Built today

`internal/krl` holds the encoder (`krl.go`), the parser (`parse.go`) and the manifest (`manifest.go`). `oracle_test.go` checks the encoder against `ssh-keygen -Q` in both directions, and `fuzz_test.go` fuzzes the parser. The oracle tests skip when `ssh-keygen` is missing. The CI job `build-test` sets `KEYROSTER_REQUIRE_ORACLE=1`, so a missing `ssh-keygen` fails the job instead. Which OpenSSH versions that `ssh-keygen` covers: not checked.

## Sources

- [.planning/research/STACK.md](../../.planning/research/STACK.md): the language table (KRL row), Core Technologies, What NOT to Use
- [.planning/research/ARCHITECTURE.md](../../.planning/research/ARCHITECTURE.md): section 5, anti-pattern 6
- [.planning/research/PITFALLS.md](../../.planning/research/PITFALLS.md): pitfall 5
- [.planning/REQUIREMENTS.md](../../.planning/REQUIREMENTS.md): REVOKE-02
- [internal/krl/krl.go](../../internal/krl/krl.go), [internal/krl/oracle_test.go](../../internal/krl/oracle_test.go), [internal/krl/fuzz_test.go](../../internal/krl/fuzz_test.go)
- [docs/runbooks/revoke.md](../runbooks/revoke.md)
