# keyroster

[![CI](https://github.com/Labontese/keyroster/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Labontese/keyroster/actions/workflows/ci.yml)
[![E2E](https://github.com/Labontese/keyroster/actions/workflows/e2e.yml/badge.svg?branch=main)](https://github.com/Labontese/keyroster/actions/workflows/e2e.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Labontese/keyroster/badge)](https://scorecard.dev/viewer/?uri=github.com/Labontese/keyroster)

keyroster is a self-hosted SSH certificate authority and access roster for teams. It issues, tracks, renews and revokes OpenSSH certificates, finds the plain SSH keys that still grant access outside the CA, and keeps a tamper-evident audit log, so that at any moment you know exactly who has access to what and can revoke it immediately. It works with stock OpenSSH and is fully open source, with no security features held back for an enterprise tier.

> **Warning: keyroster is pre-alpha software. It is incomplete, its formats and interfaces will change without notice, and it has not had a security review. Do not use it in production or to protect anything that matters.**

## Status

Development happens in public. The current work is the trust core: an offline trust root, a separate signer process that holds the CA keys (preferably in hardware), and a Merkle audit log. Nothing here is ready for real use yet.

Discovering and reporting the plain SSH keys that grant access outside the CA (the inventory) is planned and not built yet. A revocation takes effect on a host or a client only once it has fetched the new revocation list.

## Get the software

There are no releases yet: no binaries, no packages and no signed artifacts are published. To try keyroster, clone the repository and build it with the Go toolchain named in `go.mod`'s `toolchain` line:

```
git clone https://github.com/Labontese/keyroster.git
cd keyroster
export GOTOOLCHAIN=$(awk '$1 == "toolchain" {print $2}' go.mod)
CGO_ENABLED=0 go build -trimpath -o keyroster ./cmd/keyroster
```

The same form builds the other binaries from `./cmd/keyroster-signer`, `./cmd/keyroster-server`, `./cmd/keyroster-agent` and `./cmd/keyroster-agent-fetch`. These four run on Linux only. CI builds everything with `CGO_ENABLED=0 go build ./...` (`.github/workflows/ci.yml`), and the runbooks give the same `go build -trimpath -o ...` lines for the signer, the server and the CLI (`docs/runbooks/signer-install.md`, `docs/runbooks/server-install.md`).

Read the [CLI reference](docs/cli-reference.md) for the commands and flags of every binary, and the runbooks in [docs/runbooks](docs/runbooks) for the procedures:

- [Root ceremony](docs/runbooks/root-ceremony.md)
- [Install the signer](docs/runbooks/signer-install.md)
- [Install the server](docs/runbooks/server-install.md)
- [Enroll a user](docs/runbooks/enroll-user.md)
- [Manual host setup](docs/runbooks/host-setup.md)
- [Machine identities](docs/runbooks/machine-identities.md)
- [CA rotation](docs/runbooks/ca-rotation.md)
- [Revoke certificates, keys and users](docs/runbooks/revoke.md)

The decisions behind the design, with the alternatives that were rejected, are in the [architecture decision records](docs/adr/README.md).

## Bugs and feature requests

Report a bug or ask for a feature in [GitHub Issues](https://github.com/Labontese/keyroster/issues). Use the issue forms, and remove secrets, private keys, host names and addresses from anything you paste. A security problem does not belong in an issue: see Security below.

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains the pull request flow, the signed commits and the checks every change must pass, and it states the policy on tests: a change that adds or changes behaviour adds or changes automated tests in the same pull request.

## License

keyroster is licensed under the [Apache License, Version 2.0](LICENSE).

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Do not open public issues for security problems.
