# 0008. Key custody: hardware is optional, software is for evaluation only

Status: Accepted
Date: 2026-10-04, extended 2026-10-08

## Context

Hardware stops a key from being copied. It does not stop misuse by someone who controls the signer host while they are there. The product has to run for an installation with a single TPM or with no hardware at all, and for one with an HSM. Whoever verifies a bundle or a log must be able to see how weakly a key is held.

## Decision

- Hardware is optional at every level. Nothing may make a hardware authenticator or hardware custody mandatory. The levels are `pkcs11-agent`, `piv`, `tpm`, `vtpm`, `agent` and `software`.
- The custody of every online key is recorded in `ca-pubkeys.json`, signed into the trust bundle by the root and written to the `ca_init` log entry. The signer reports it itself, and no flag, environment variable or configuration of the CLI or server can hide or soften it.
- A software key (an age-encrypted file) is for evaluation only. It does not meet the compromised-signer-host threat, because the signer decrypts it into memory at start. `doctor` warns, every `keyroster ca issue` prints a banner while any key is software, and the server shows the same text on every page.
- The CA algorithm follows the backend: Ed25519 where it is supported, ECDSA P-256 on a TPM. The bundle, the policy and the signer carry the algorithm and are algorithm-agnostic.
- PKCS#11 HSMs are reached through OpenSSH `ssh-agent` and `ssh-pkcs11-helper`, not linked into the signer. The TPM manufacturer maps to custody by an allowlist that fails closed to `vtpm`.

## Alternatives considered

- Mandatory hardware: excluded by the rule above. The repository records no further reason.
- Linking a vendor PKCS#11 module into the signer by default: vendor C code in the most sensitive process, and cgo. The agent route keeps it in a separate process.
- A network HSM or cloud KMS: out of scope for v1, as it breaks "no external services". The PKCS#11 abstraction keeps the door open.
- A software key held by the server process: dev mode only, with a loud banner. In the isolated signer it is the evaluation floor described above.

## Consequences

- No backend survives a live signer-host compromise as a signing oracle. What the signer adds is that it refuses to sign without evidence and logs before it releases (ADR 0006).
- Custody claims differ in strength. PKCS#11 custody is declared by the operator, PIV custody is reported by the card without attestation, and the TPM manufacturer ID is self-reported. `doctor` prints INFO lines for these, never the OK hardware line.
- A vTPM is only as safe as its hypervisor host. It is weaker than a physical TPM and stronger than a software key.

## Built today

The software, agent, PKCS#11, TPM and PIV backends are built (KEY-03 to KEY-06). They are tested in CI against stand-ins: SoftHSM2, swtpm and an in-memory card. No backend has been validated on real hardware. The checks still owed are listed in `needs-hardware.md`. The PIV backend is built only with `-tags piv`.

## Sources

- [docs/security/custody.md](../security/custody.md), [docs/security/needs-hardware.md](../security/needs-hardware.md)
- [.planning/phases/01-trust-core/01-CONTEXT.md](../../.planning/phases/01-trust-core/01-CONTEXT.md): D-07 to D-12
- [.planning/phases/02-passkey-login-mvp/02-CONTEXT.md](../../.planning/phases/02-passkey-login-mvp/02-CONTEXT.md): the optional-hardware rule, D-05, D-18
- [.planning/research/STACK.md](../../.planning/research/STACK.md): signer backends, What NOT to Use
- [.planning/research/ARCHITECTURE.md](../../.planning/research/ARCHITECTURE.md): the option comparison in section 2
- [.planning/REQUIREMENTS.md](../../.planning/REQUIREMENTS.md): KEY-03 to KEY-07
- [internal/custodytext/custodytext.go](../../internal/custodytext/custodytext.go)
