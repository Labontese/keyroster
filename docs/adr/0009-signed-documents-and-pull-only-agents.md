# 0009. Signed documents and pull-only agents

Status: Accepted
Date: 2026-10-04

## Context

A host agent runs as root and edits sshd's trust files. If it applies whatever the server sends, an attacker who owns the server never needs the CA key: they push their own CA key or principal map to every host. sshd also ignores the signature section of a KRL, so a revocation list has no integrity check of its own.

## Decision

- Every document that changes who may log in is signed by a key the server does not hold. The trust bundle and policy are signed by the root, the directory by the admin quorum, and each KRL version by the ops key. TLS and mTLS give confidentiality and keep out noise. They are not the authority.
- The KRL travels as its bytes plus a manifest (installation ID, KRL version, SHA-256, issue time, bundle version, log index) that the ops key signs under `keyroster/krl/v1`. The encoder writes no signature section.
- The agent only pulls over outbound connections. It has no listening port and a closed set of typed operations, with no remote exec and no file or script endpoint.
- The agent is two processes. An unprivileged fetcher has the network. A root applier has no network access beyond loopback, which its unit allows for its self-test against the local sshd. It re-verifies everything the fetcher hands it and writes only an allowlist of paths.
- Before it installs a KRL, the applier parses it and has the host's own `ssh-keygen -Q` read it. It swaps the KRL in with the other trust files as one generation, self-tests against sshd over loopback and rolls back to the last good generation when the self-test fails. An older KRL version never replaces a newer one. The host alerts when its KRL is 24 hours old and never locks out because of age (D-10).

## Alternatives considered

- An agent that applies what the server sends over TLS: server compromise becomes fleet takeover.
- A signature inside the KRL: the encoder's own notes say sshd ignores it, and the research notes differ on whether newer sshd refuses it. Either way sshd checks no integrity.
- Push to a listening agent, or remote command execution and plugins through the agent: a port on every host, and a possible botnet if the server falls.
- One process for fetching and applying: the split is costly to change later, as it changes units, IPC and the threat model.

## Consequences

- A compromised server that does not hold the root, ops or admin keys can withhold updates, but the agent accepts only signed documents, so the server cannot inject a CA or remove a revocation. Withholding is detected, not prevented: a host alerts when its KRL is 24 hours old.
- These checks protect against installing a file that does not parse and against a half-written install. They do not protect a KRL file that later goes missing or unreadable: sshd then refuses public-key authentication for all users (PITFALLS pitfall 5). The agent's drift check reports a missing or changed file, or a trust setting changed outside its drop-in, and repairs nothing.
- Revocation takes about a minute, the 60 second poll. The server flags a host silent for 3 minutes.
- A new signed format needs its own domain-separation tag and binds an installation ID (see the format registry).

## Built today

The Linux fetcher and applier exist, with pinning, the signed KRL manifest, `sshd -t`, a self-test and rollback. Break-glass access, the log-key and ops-key rotations and the restore cases of Phase 3 are still open. There is no agent for other platforms.

## Sources

- [.planning/research/ARCHITECTURE.md](../../.planning/research/ARCHITECTURE.md): the boundary table (rule and B6), patterns 2 and 4, anti-patterns 3 and 7
- [.planning/research/PITFALLS.md](../../.planning/research/PITFALLS.md): pitfalls 2 and 5
- [.planning/research/FEATURES.md](../../.planning/research/FEATURES.md): the anti-features table
- [.planning/phases/03-linux-agent-and-revocation/03-CONTEXT.md](../../.planning/phases/03-linux-agent-and-revocation/03-CONTEXT.md): D-05, D-10
- [.planning/REQUIREMENTS.md](../../.planning/REQUIREMENTS.md): AGENT-02 to AGENT-04, REVOKE-03
- [internal/krl/krl.go](../../internal/krl/krl.go), [internal/krl/manifest.go](../../internal/krl/manifest.go), [docs/format-registry.md](../format-registry.md), [scripts/dep-firewall.sh](../../scripts/dep-firewall.sh)
- [internal/agent/apply/apply.go](../../internal/agent/apply/apply.go), [internal/agent/apply/drift.go](../../internal/agent/apply/drift.go), [internal/agent/apply/units.go](../../internal/agent/apply/units.go): the apply engine, the drift check and the applier's unit
- [docs/runbooks/host-setup.md](../runbooks/host-setup.md): the units and their network access
