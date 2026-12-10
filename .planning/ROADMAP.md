# Roadmap: ssh-cert-manager

## Overview

Six coarse phases take ssh-cert-manager from an empty repository to a security-reviewed public release. The trust core comes first, because every later feature writes through it and none of it can be retrofitted cheaply: the network-less signer, hardware-backed CA keys, the offline trust root and the Merkle audit log, all verified against real `sshd`, in a repository run with GitHub best practice from the first commit. Phase 2 is the MVP checkpoint: a passkey login yields a short-lived certificate in ssh-agent and a real SSH session. Phase 3 hands the Linux fleet to the host agent (trusted CAs, principals, KRL revocation, host certificates, rotation and break-glass). Phase 4 makes the system insider-resistant (quorum-signed policy, two-person JIT approvals, a witnessed log) and operable from the web UI. Phase 5 completes the visibility promise with inventory of plain keys, login reconciliation and a single who-has-access overview, and brings the agent to Windows, macOS and the BSDs. Phase 6 hardens and ships: reproducible signed releases, signed agent updates, backup/restore, documentation and an external security review.

**Documentation convention (owner decision 2026-10-23).** Documentation is written as the product is built and collected at the end:
- Every plan that changes a step an operator or user performs updates its runbook in the same PR. Each step is labelled as run (where and when) or UNVERIFIED. This is part of the definition of done for every plan from Phase 3 on.
- After Phase 3, a short README with a quickstart (install server, signer and agent, first certificate) is written, because that is the first time the whole chain can be installed.
- In Phase 6, a documentation pass collects the runbooks into an install guide, a CLI reference, an architecture overview and a user-facing threat model, written with `gsd-doc-writer` and fact-checked against the code with `gsd-doc-verifier`.

## Phases

**Phase Numbering:**
- Integer phases (1, 2, 3): Planned milestone work
- Decimal phases (2.1, 2.2): Urgent insertions (marked with INSERTED)

Decimal phases appear between their surrounding integers in numeric order.

- [ ] **Phase 1: Trust Core** - Network-less signer with hardware-backed CA keys, offline trust root and Merkle audit log, verified against real sshd, in a repo run with GitHub best practice from the first commit
- [x] **Phase 2: Passkey Login MVP** - Passkey sign-in and `sshcm login` put a short-lived certificate in ssh-agent and give the first real SSH login (completed 2026-10-23)
- [ ] **Phase 3: Linux Agent and Revocation** - Enrolled Linux hosts stay in sync automatically: trusted CAs, principals, KRL, host certificates, rotation and break-glass
- [ ] **Phase 4: Insider Resistance and Web UI** - Quorum-signed policy, two-person JIT access and a witnessed audit log, all operable from the web UI
- [ ] **Phase 5: Visibility and Cross-Platform Agents** - Key inventory, login reconciliation and one who-has-access overview, with agents on Windows, macOS and BSD
- [ ] **Phase 6: Hardening and Release** - Reproducible signed releases, signed agent updates, backup/restore, documentation and an external security review

## Phase Details

### Phase 1: Trust Core

**Goal**: An admin can stand up a hardware-backed, auditable CA whose certificates stock OpenSSH accepts and whose signing rules cannot be bypassed, before any user or host exists.
**Mode:** mvp
**Depends on**: Nothing (first phase)
**Requirements**: REPO-01, REPO-02, REPO-03, REPO-04, CA-01, CA-02, CA-03, CA-04, CA-05, CA-06, CA-07, CA-08, KEY-01, KEY-03, KEY-04, KEY-05, KEY-07, VIS-01, VIS-03
**Success Criteria** (what must be TRUE):
  1. Every change reaches `main` only through a PR with signed commits, a review and green CI (build, test, lint, govulncheck, fuzzing, e2e against real sshd) running SHA-pinned, least-privilege actions; CodeQL, Dependabot (gomod + actions), secret scanning with push protection and OpenSSF Scorecard are active; SECURITY.md with private vulnerability reporting, README, LICENSE, CONTRIBUTING, CODE_OF_CONDUCT, CODEOWNERS and issue/PR templates are published.
  2. Admin can run the offline trust-root ceremony with M-of-N root keys, software on offline media or hardware (1-of-2 software roots in the homelab) and get a root that signs trust bundles, KRL authority and policy (starting with a genesis policy), and that the tooling refuses to use for signing certificates.
  3. Admin can initialise separate user, host and machine CAs whose keys live in a PKCS#11 HSM reached via ssh-agent (SoftHSM2 in CI, YubiHSM 2 on real hardware), a TPM 2.0 or a YubiKey PIV slot, and are only ever used by the network-less `sshcm-signer` process.
  4. A certificate issued through the signer is accepted by real `sshd` on OpenSSH 9.5p2 and on the latest release in CI. It carries a unique non-zero serial that is never reissued, even after the signer's state is restored from an older copy, plus a structured key ID and `permit-pty`-only extensions. The signer refuses empty, wildcard or malformed principals, certificate-type CA keys, and anything other than a client-supplied public key.
  5. Every issuance is in the Merkle audit log before the certificate is released; `sshcm audit verify` checks the log end to end, fails on any tampered or removed entry, and can export it.

**Plans:** 21/21 plans executed; 01-17..01-21 work the KEY-07 gap, and KEY-07 stays open after them until the owner's real offline ceremony (a later v4 rotation (v3 became the Phase 2 RP successor, 02-13); owner decision 2026-10-09) (11 waves plus 4 gap waves; executed and merged one at a time, each PR through an owner merge gate — see 01-SKELETON.md "Delivery Protocol"; plan numbers are identifiers, waves decide order)

Plans:
**Wave 1**
- [x] 01-01-PLAN.md — Public repo with signed, scrubbed history, minimal Go module + CI, keyroster-bot identity, rulesets main-integrity/main-review, `scripts/merge-gate.sh` (wave 1)

**Wave 2** *(blocked on Wave 1 completion)*
- [x] 01-02-PLAN.md — Walking skeleton: `keyroster ca issue` → `keyroster-signer` (UDS, agent-held CA) → cert accepted by sshd 10.5p1 (WSL); SignCert guard and signer-no-network lint (wave 2)
- [x] 01-03-PLAN.md — CodeQL, Scorecard, Dependabot, secret scanning + push protection, private vulnerability reporting, Actions least privilege, community files (wave 2)

**Wave 3** *(blocked on Wave 2 completion)*
- [x] 01-16-PLAN.md — Signing-boundary refusal suite split out of 01-02: one refusal through the real socket, named tables (principals, key IDs, extensions, keys, serials, wire, agent, DB, concurrency, restore), four decoder fuzz targets (wave 3; after 01-02, before 01-04)

**Wave 4** *(blocked on Wave 3 completion)*
- [x] 01-04-PLAN.md — CI e2e matrix on sshd 9.5p1/10.5p1, sshd and signer negative cases, fuzz job; e2e and fuzz required on main (wave 4)

**Wave 5** *(blocked on Wave 4 completion)*
- [x] 01-05-PLAN.md — Merkle audit log before release, rate-limited refusal logging (D-14), export-log + `keyroster audit verify`, tamper suite (wave 5)
- [x] 01-06-PLAN.md — Trust anchor: SSHSIG, canonical trust bundle + genesis policy, `root sign` / `trust verify`, sk-dummy hardware-root stand-in (wave 5)

**Wave 6** *(blocked on Wave 5 completion)*
- [x] 01-07-PLAN.md — Signer under the root-signed bundle: `ca-init` (user/host/machine/ops/log), `install-bundle`, admin-SSHSIG evidence (D-13), policy profiles (wave 6)
- [x] 01-09-PLAN.md — Software roots for the homelab (age, two roots, 1-of-2) and the offline ceremony runbook (wave 6)

**Wave 7** *(blocked on Wave 6 completion)*
- [x] 01-08-PLAN.md — Separate user/host/machine CAs proven against real sshd (no TOFU) and root-anchored `audit verify --pin` (wave 7)

**Wave 8** *(blocked on Wave 7 completion)*
- [x] 01-10-PLAN.md — PKCS#11/SoftHSM2 through ssh-agent: P-256 and Ed25519 lanes, PKCS#11-held root (wave 8)
- [x] 01-11-PLAN.md — TPM 2.0 backend (P-256) with swtpm CI lane and vTPM custody detection; legitimacy gate for go-tpm-keyfiles (wave 8)

**Wave 9** *(blocked on Wave 8 completion)*
- [x] 01-12-PLAN.md — Build-tagged YubiKey PIV backend and the needs-hardware tracking for Phase 6 (wave 9)
- [x] 01-13-PLAN.md — systemd sandbox, `keyroster-signer doctor`, dependency firewall, capslock baseline, signer install runbook (wave 9)

**Wave 10** *(blocked on Wave 9 completion)*
- [x] 01-14-PLAN.md — Homelab vTPM signer and the owner's offline root ceremony; doctor and root-anchored audit on the VM (wave 10)

**Wave 11** *(blocked on Wave 10 completion)*
- [x] 01-15-PLAN.md — Windows OpenSSH 9.5p2 manual check (blocking owner checkpoint), final required checks, Scorecard (wave 11)

**Gap closure: KEY-07 (01-VERIFICATION.md gap 3; owner decisions 2026-10-08). The waves below count within the gap set.**
- [x] 01-17-PLAN.md — Successor bundle builder: `keyroster root sign --prev`, with BuildSuccessor sharing VerifySuccessor's chain rule; e2e root rotation of a live signer (gap wave 1)
- [x] 01-19-PLAN.md — Remove the KEY-07 overclaims from the SUMMARYs; record the deferred review design items (C-WR-06 part 2, C-WR-01 remainder, D-WR-02, D-WR-04) (gap wave 1)
- [x] 01-18-PLAN.md — Verify rotations against the new roots: `trust verify --prev`, `audit verify` anchored on any bundle, and the rotation runbook (gap wave 2)
- [x] 01-20-PLAN.md — Rehearsal rotation (owner decision 2026-10-09): TEST roots C and D made in WSL with simulated USB media sign bundle v2, the owner approves the one-way install by hash, and the homelab signer moves to v2; the offline ceremony stays UNVERIFIED and KEY-07 stays open (gap wave 3)
- [x] 01-21-PLAN.md — Destroy TEST roots A and B (owner checkpoint) around pre- and post-destruction audits, record the real offline ceremony as an owed v3 rotation from C and D (KEY-07 stays open); the VM keeps passwordless sudo by owner decision 2026-10-10 (gap wave 4)

**UI hint**: no
**Research**: HIGH. Ed25519 via PKCS#11/ssh-agent (OpenSSH 10.1/10.2 caveats), YubiHSM 2 forced-audit semantics, TPM key algorithm (assume P-256), signer sandboxing (own OS user, systemd hardening), restore-safe serial allocation. Decide CA key algorithm and custody together.

### Phase 2: Passkey Login MVP

**Goal**: A user signs in with a passkey and, with one command, gets a short-lived certificate in ssh-agent that lets them SSH into a host as exactly the principals their role grants: the first end-to-end login.
**Mode:** mvp
**Depends on**: Phase 1
**Requirements**: AUTH-01, AUTH-02, AUTH-03, AUTH-04, KEY-02, KEY-06, AUTHZ-01, UI-01, PLAT-05
**Success Criteria** (what must be TRUE):
  1. Admin creates a local account that stays unusable until the user registers at least one passkey/FIDO2 key; the user then signs in to the web UI with that key.
  2. User runs `sshcm login` on Linux, macOS or Windows, sees the same public-key fingerprint in the CLI and in the browser, approves, and gets a certificate (hours, capped by role) in ssh-agent that leaves the agent when the certificate expires.
  3. Admin defines roles mapping users and groups to principals on host groups; the user's certificate carries exactly those principals and logs them in to a manually configured host running stock OpenSSH.
  4. The signer refuses to sign, whatever the server sends, when the WebAuthn assertion is missing, replayed or bound to a different request digest, or when the policy version is not root/quorum-signed.
  5. Server and signer run on Linux and serve a server-rendered web UI embedded in the binary, with a strict CSP and no npm dependencies; when the CA runs on an encrypted software key, every CLI command and every UI page shows a loud evaluation-only warning.

**Plans:** 14/14 plans complete in 11 waves. They execute and merge one at a time, each PR through an owner merge gate (01-SKELETON.md "Delivery Protocol", branches `p02/NN-slug`). Plan numbers are identifiers; waves decide order.

**Verification:** passed 2026-10-23 (02-VERIFICATION.md), with four owner overrides. SC2's macOS real-browser leg is closed UNVERIFIED (no Mac), so AUTH-03 and PLAT-05 stay Pending. Windows removal at expiry was timed from a cold start on 2026-10-23. Follow-ups are in `.planning/todos/pending/` (2026-10-23).

Plans:
**Wave 1**
- [x] 02-01-PLAN.md — Phase tracer: RP in the root-signed policy, admin-signed directory installed online, passkey assertion over a LoginIssueRequest verified in the signer, kr2 certificate, real sshd login

**Wave 2** *(blocked on Wave 1 completion)*
- [x] 02-02-PLAN.md — Gating probes (Windows pipe IdentityAgent A2, GNOME gcr A3), then keyroster's in-memory agent on Windows (D-15 option A), go-winio admin dial, cli-windows/cli-macos CI jobs
- [x] 02-03-PLAN.md — Signer boundary: SC4 refusal suite with controls, named refusal matrix, concurrency, restart re-verification, GetDirectory, per-type frame caps, fuzz targets

**Wave 3** *(blocked on Wave 2 completion)*
- [x] 02-04-PLAN.md — `keyroster root successor-policy` (adds the RP) and `audit verify` re-proving every login certificate's passkey authorization
- [x] 02-05-PLAN.md — KEY-06 software CA keystore, signer Status (custody from the signer), CLI evaluation-only banner; owner wording checkpoint

**Wave 4** *(blocked on Wave 3 completion)*
- [x] 02-06-PLAN.md — keyroster-server (TLS from files with reload, strict headers, banner on every page, trust endpoint), pinned `keyroster init`, systemd units, server runbook

**Wave 5** *(blocked on Wave 4 completion)*
- [x] 02-07-PLAN.md — SSHSIG-authenticated admin API, server DB, invites, `keyroster user add`

**Wave 6** *(blocked on Wave 5 completion)*
- [x] 02-08-PLAN.md — Owner dependency review of go-webauthn, then passkey registration through invites (pending SPKI credentials, fingerprints), differential oracle, dependency bans

**Wave 7** *(blocked on Wave 6 completion)*
- [x] 02-09-PLAN.md — `keyroster user approve` and the verified-base directory edit pipeline (diff, SSHSIG, co-signing, install through the server); first admin enrolls the same way

**Wave 8** *(blocked on Wave 7 completion)*
- [x] 02-10-PLAN.md — Passkey web sign-in, sessions, read-only account page
- [x] 02-11-PLAN.md — D-06 checkpoint, then roles, groups, host groups and the shared principals renderer (`keyroster host principals`)

**Wave 9** *(blocked on Wave 8 completion)*
- [x] 02-12-PLAN.md — `keyroster login`: fingerprint on CLI and page, loopback with state and PKCE, mint at redemption, certificate checks, agent with lifetime (Linux, macOS, Windows)

**Wave 10** *(blocked on Wave 9 completion)*
- [x] 02-13-PLAN.md — Homelab: D-09 hostname checkpoint, bundle v3 with the RP (KEY-07 offline ceremony becomes v4), keyroster-server with tailscale cert, owner enrolled (D-04)

**Wave 11** *(blocked on Wave 10 completion)*
- [x] 02-14-PLAN.md — Homelab: real logins from the owner's workstation (Windows) and the laptop (Linux) to a stock OpenSSH host, corroborated by audit log and sshd journal; platform record (macOS UNVERIFIED); cli-macos required (cli-windows after the go-winio fix, owner decision D1)

**UI hint**: yes
**Research**: MEDIUM-HIGH. CLI WebAuthn transport (default: browser loopback with PKCE + state; libfido2 needs cgo), Windows webauthn.dll/CTAP for non-admin users, Windows ssh-agent named pipe, WebAuthn origin rules (hostname + TLS, IP-origin guard).

### Phase 3: Linux Agent and Revocation

**Goal**: Enrolled Linux hosts are kept in sync automatically (trusted CAs, principals, KRL and host certificates), so access granted, revoked or rotated centrally takes effect across the fleet without hand-edited sshd config and without risking lockout.
**Mode:** mvp
**Depends on**: Phase 2
**Requirements**: AGENT-01, AGENT-02, AGENT-03, AGENT-04, AGENT-05, AGENT-06, AGENT-07, AUTHZ-02, REVOKE-01, REVOKE-02, REVOKE-03, REVOKE-04, AUTH-06, KEY-08, BREAK-01, PLAT-01
**Success Criteria** (what must be TRUE):
  1. Admin enrolls a Linux host (Debian 12+, Ubuntu 24.04+, RHEL family 9 and later not in FIPS mode, Alpine, Arch, Proxmox VE 8+) with a one-time join token. The agent pins the server's TLS root SPKI set and hostname, the trust root and the installation ID, talks pull-only over mTLS with a closed set of typed operations (no inbound port, no remote exec), and applies only CA sets, host policy and KRLs signed by the pinned root or its delegated keys; unsigned or older versions are rejected.
  2. The agent writes sshd config, `TrustedUserCAKeys`, `AuthorizedPrincipalsFile` (generated from signed host policy) and the KRL atomically, validates with `sshd -t`, reloads, self-tests and rolls back on failure. It reports drift found by periodic `sshd -T -C` checks (e.g. missing `RevokedKeys`) and sends heartbeats with hashes of the applied config, CA set and KRL version.
  3. Admin revokes a certificate (by serial or key ID) or a key from the CLI, and every enrolled host refuses it after its next pull. The KRL (own encoder, cross-checked with `ssh-keygen -Q`) is SSHSIG-signed and installed atomically with a last-good copy, older versions are refused, and a corrupt or missing KRL never locks out the fleet.
  4. Users connect to enrolled hosts without a TOFU prompt: agents obtain and renew host certificates by proof of possession of the host key, and `sshcm` manages the `@cert-authority` known_hosts line and the revoked host keys list. Machine/automation identities obtain day-scale certificates within role caps.
  5. Admin rotates a CA key with no failed logins (old and new trusted in parallel until heartbeats show every host converged), and with the server down an offline break-glass CA still grants login to the dedicated emergency account and to nothing else.

**Plans:** 42/48 plans executed in 47 waves. They execute and merge one at a time, each PR through an owner merge gate (01-SKELETON.md "Delivery Protocol", branches `p03/NN-slug`). Plan numbers are identifiers; waves decide order.

Plans:
**Wave 1**
- [x] 03-01-PLAN.md — Phase tracer: D-04 installation ID checkpoint, then `keyroster revoke serial` → signer revoke + krl_publish → own KRL encoder with an ops-signed, installation-bound manifest → real sshd refuses after a swap with no reload

**Wave 2** *(blocked on Wave 1 completion)*
- [x] 03-02-PLAN.md — Phase 2 follow-ups (agent check before issuance, lifetime at Add, redeem window), the two negative tests, three doc fixes, and the owner-approved rewording of AGENT-01, REVOKE-01 and PLAT-01
- [x] 03-03-PLAN.md — KRL core: strict parser, oracle both directions, fuzzing, revoke by key ID, key and user in the signer (D-09), hourly re-publish with a start-up publish (D-10), time-derived krl_version, safe pruning, audit verify rules, the restore stop for lost revocations

**Wave 3** *(blocked on Wave 2 completion)*
- [x] 03-03b-PLAN.md — Revocation from the CLI: `revoke key-id`, `revoke key`, `revoke user` with the second sweep and exits 3 and 4, the CLI's KRL listing check, the answer's serials through the server, subject and key e2e, disable-versus-revoke runbooks (split from 03-03, owner decision 2026-10-25, PR #60)

**Wave 4** *(blocked on Wave 3 completion)*
- [x] 03-04-PLAN.md — Installation-bound directory with hosts and machines, policy PoP switch, `host add`, `machine add`, `directory rebind`

**Wave 5** *(blocked on Wave 4 completion)*
- [x] 03-05-PLAN.md — D-05 network checkpoint (the owner decides how the no-network applier reaches sshd for the self-test), then the apply engine offline: verify against pins, atomic generations, `sshd -t`, reload only when needed, self-test, rollback; sshd re-read matrix

**Wave 6** *(blocked on Wave 5 completion)*
- [x] 03-06-PLAN.md — Distro detection, D-07 refusals, D-08 Phase 2 takeover, drift checks, seven-image distro matrix (owner applies the ruleset)

**Wave 7** *(blocked on Wave 6 completion)*
- [x] 03-06b-PLAN.md — Recovery of the revocations a signer restore lost, the code (owner decision 2026-10-25, Q2: merged before 03-07): the owner's lost-certificates answer (pre-answered 2026-10-26), keyroster-server keeps the KRL it served, `keyroster revoke recover` and `keyroster-signer recover-revocations` import it with the saved export's last KRL in one admin-signed `revocation_recovery` transaction, audit rule, unit tests, vectors and fuzzing, the tracer

**Wave 8** *(blocked on Wave 7 completion)*
- [x] 03-06c-PLAN.md — Recovery of the revocations a signer restore lost, the procedure: the restore runbook keeps the server's KRL copy under the hold and runs the recovery before the release in place of 03-03's stop, the e2e drill, the runbook pins and systemd-sandbox blocks, the todo closed (split from 03-06b, owner decision 2026-10-26, PR #66)

**Wave 9** *(blocked on Wave 8 completion)*
- [x] 03-07-PLAN.md — Join tokens, enrollment with host-key PoP, `host approve`, separate mTLS agent listener, fetcher/applier split, pull of signed state

**Wave 10** *(blocked on Wave 9 completion)*
- [x] 03-08-PLAN.md — Heartbeats, `host status`, staleness and silence alerts, periodic drift, identity rotation, hardened systemd and OpenRC units

**Wave 11** *(blocked on Wave 10 completion)*
- [x] 03-08b-PLAN.md — Forget, the server half (owner decision Q1, 2026-10-29: split, server first; forget stays single-admin): agent-row writes keyed by identity, the removal confirmation recorded once (serverdb 0007) and kept when the name is re-used, forget by agent identity with `forget_name_ambiguous`, a delete that re-checks the facts in one transaction, the re-enroll e2e (PR #72 fix-round carry-overs)

**Wave 12** *(blocked on Wave 11 completion)*
- [x] 03-08c-PLAN.md — Forget through the signer (owner decision 03-08 D-1, 2026-10-28): `keyroster host forget` and `--host-gone` carry admin signatures the signer checks (one for a never-approved agent, the policy's admin quorum otherwise, owner decision Q3), a `host_forget` audit entry (leaf kind 16) in the signer's transaction, audit verify and export, vectors and fuzzing; the server deletes only after the signer accepted, fail-closed

**Wave 13** *(blocked on Wave 12 completion)*
- [x] 03-08d-PLAN.md — Verified KRLs land whatever else a capture holds (F07, F08): a KRL-alone pass after render, size or CA-line refusals (also of the intermediate) and after reset-directory

**Wave 14** *(blocked on Wave 13 completion)*
- [x] 03-08e-PLAN.md — The spool and a cut-short takeover never hold back a KRL (F01, F09): the fetcher refuses answers above the applier's read caps and heals its spool; the run loop repairs the drop-in while a Phase 2 removal is unfinished; apply --once has run's path defaults

**Wave 15** *(blocked on Wave 14 completion)*
- [x] 03-08j-PLAN.md — A host reads past a verified version it cannot apply and reports it (PR #76 review F8): the unapplied record, the fetcher's cursor past it, and the unapplied status

**Wave 16** *(blocked on Wave 15 completion)*
- [x] 03-08k-PLAN.md — KRLs land across an ops-key change: a fully verified successor's key authorises a KRL, and a KRL only a retired key signed is refused

**Wave 17** *(blocked on Wave 16 completion)*
- [x] 03-08f-PLAN.md — The policy in force decides what a host trusts (F02, F03): the stored directory checked again under it (no principals while unauthorized, the new admins' directory taken at the same version or higher), and rotations that keep the policy verified with the signatures delivered per bundle

**Wave 18** *(blocked on Wave 17 completion)*
- [x] 03-08g-PLAN.md — Server signer capacity (F11, F12, F13): the server's signer-call budget with its agent share and a per-agent in-flight slot, one directory fetch per change, and a KRL served only once its copy is durable

**Wave 19** *(blocked on Wave 18 completion)*
- [x] 03-08h-PLAN.md — Signer connection shares (F07, F16): directories hosts cannot render refused at install, per-account connection shares in the accept loop, and each slot released before the server's next call

**Wave 20** *(blocked on Wave 19 completion)*
- [x] 03-08i-PLAN.md — Signer status without the lock: one snapshot published after every committed directory change, answered while a slow signature holds the signer's lock, with the trust check kept through a read-only handle

**Wave 21** *(blocked on Wave 20 completion)*
- [x] 03-09-PLAN.md — Host certificates by proof of possession (kr3, leaf kind 11, installation-bound requests, re-delivery), the persisted drop-in spec, renewal with signer bounds and agent back-off, the served-certificate self-test; T-03-100 recorded (redeem-directory)

**Wave 22** *(blocked on Wave 21 completion)*
- [x] 03-09b-PLAN.md — CLI-managed @cert-authority and revoked-hosts files for every user (known-hosts sync and the login refresh, T-03-100 redeem-directory), keyroster revoke host (serials, disable, --keys opt-in), principal and key losses revoked before an install

**Wave 23** *(blocked on Wave 22 completion)*
- [x] 03-10-PLAN.md — Probe certificates by proof of possession: frame 0x0B and leaf kind 12, machine-CA probe certificates with force-command /bin/false and a loopback source-address, the negative probe as a revoked serial, audit re-proof, the agent route and budget, the keyroster-probe: reservation, and the sshd PK_OK e2e test in its own CI job

**Wave 24** *(blocked on Wave 23 completion)*
- [x] 03-10b-PLAN.md — The agent's probe self-test: the probe issuance step and fetcher, PK_OK queries from a dedicated loopback source, the hold-and-retry gate for changes that add access, probe state and budget, status reporting and the test-only seam

**Wave 25** *(blocked on Wave 24 completion)*
- [x] 03-10c-PLAN.md — Probe account checks, the distro matrix, the systemd test and the runbook

**Wave 26** *(blocked on Wave 25 completion)*
- [x] 03-10d-PLAN.md — No rollback widens back to last-good after a landed removal; a recovery revokes every lost probe certificate

**Wave 27** *(blocked on Wave 26 completion)*
- [x] 03-11-PLAN.md — Machine certificates by proof of possession, signer half: frame 0x0C and leaf kind 13, the signer's MachineIssue with the cert_revoked hold and the 12-per-hour bound, the machine index, audit re-proof, the install-time reservations and the signer side of revoke machine

**Wave 28** *(blocked on Wave 27 completion)*
- [x] 03-11b-PLAN.md — The machine renew route, machine renew, revoke machine in the CLI, the e2e test and the runbooks (AUTH-06 and REVOKE-01 complete)

**Wave 29** *(blocked on Wave 28 completion)*
- [x] 03-14b-PLAN.md — Show what a root signs (F04, F14): the policy in force and each changed field before a successor is signed or verified, a warning for hand-written changes, and the PoP switches in every ceremony summary

**Wave 30** *(blocked on Wave 29 completion)*
- [x] 03-14c-PLAN.md — Installation binding (F05, F06, F10): audit verify names and binds the installation, the CLI pins it at init, entries dated past the auditor's clock are refused in audit verify and recover, and export lines bind what JSON readers read

**Wave 31** *(blocked on Wave 30 completion)*
- [x] 03-14d-PLAN.md — Admin issue requests name their installation (F15): keyroster/issue-request/v2, the signer's refusals before any CA key, ca issue --installation-id, and one test that classifies every keyroster/ tag and signed request type

**Wave 32** *(blocked on Wave 31 completion)*
- [x] 03-12-PLAN.md — CA key generations and the restore gate (D-14, KEY-08): the generation table and the ca_generation leaf, ca-rotate prepare, the restore-recovery-pending marker, and an install refusal for a future issued_at

**Wave 33** *(blocked on Wave 32 completion)*
- [x] 03-12b-PLAN.md — CA rotation, ceremony 1 and abort (D-14, KEY-08): the chain rule for add-next and abort, root sign --ca-next and --ca-retire, the CA-change section, the Bundle reflect gate, the agent answer sets and the rotation e2e lane

**Wave 34** *(blocked on Wave 33 completion)*
- [x] 03-12c-PLAN.md — CA rotation, agent and format readers (D-14, KEY-08): draining and trusted_until in the bundle, the time-aware CA sets, the drop latch and bundle_behind

**Wave 35** *(blocked on Wave 34 completion)*
- [x] 03-12d-PLAN.md — CA rotation, CLI readers (D-14, KEY-08): known_hosts narrowing, login and machine renew on the issuing set, and the host status live count

**Wave 36** *(blocked on Wave 35 completion)*
- [x] 03-12e-PLAN.md — CA rotation, switch binding and fences (D-14, KEY-08): the chain rule switch, the drain binding, key removal, recovery without CA keys and audit re-derivation

**Wave 37** *(blocked on Wave 36 completion)*
- [x] 03-12e2-PLAN.md — CA rotation, ceremony 2 tool and proof (D-14, KEY-08): root sign --ca-switch, the ceremony runbook and the no-failed-login e2e

**Wave 38** *(blocked on Wave 37 completion)*
- [x] 03-12f-PLAN.md — CA rotation, TPM and PIV generations (D-14, KEY-08): generations and key removal on TPM and PIV, the backend gate, doctor and the swtpm and fake-card proofs

**Wave 39** *(blocked on Wave 38 completion)*
- [x] 03-12f2-PLAN.md — CA rotation, host-CA end-to-end test (D-14, KEY-08): TestHostCARotation in the e2e-rotation lane and the host-CA runbook gate

**Wave 40** *(blocked on Wave 39 completion)*
- [x] 03-12g-PLAN.md — CA rotation, host trust for automation (D-14, REVOKE-04, KEY-08): keyroster machine renew adds the line of a new host CA, exit 4 when it cannot

**Wave 41** *(blocked on Wave 40 completion)*
- [x] 03-13-PLAN.md — Key rotation, emergency CA replacement (D-14, KEY-08, REVOKE-01): one root ceremony replaces a compromised CA key, a retired or draining CA key is revoked by key, the e2e-keyrotation lane

**Wave 42** *(blocked on Wave 41 completion)*
- [ ] 03-13b-PLAN.md — Key rotation, the log key (D-14, KEY-08): root-signed log-key rotation and audit verify across it (in eight slices; S1, the chain rule for the log and ops keys, done)

**Wave 43** *(blocked on Wave 42 completion)*
- [ ] 03-13c-PLAN.md — Key rotation, the ops key (D-14, KEY-08): root-signed ops-key rotation, the KRL and the server across it

**Wave 44** *(blocked on Wave 43 completion)*
- [ ] 03-13d-PLAN.md — Key rotation, restore cases and old keys (D-14, KEY-08): lost bundle and generation after a restore, removal of retired keys from the backend

**Wave 45** *(blocked on Wave 44 completion)*
- [ ] 03-14-PLAN.md — Offline break-glass CA scoped to the emergency account (D-13)

**Wave 46** *(blocked on Wave 45 completion)*
- [ ] 03-15-PLAN.md — D-01 checkpoint, rehearsal, then the owner's real offline v4 ceremony (closes KEY-07), directory rebind, TEST roots C and D destroyed

**Wave 47** *(blocked on Wave 46 completion)*
- [ ] 03-16-PLAN.md — Homelab dogfood: enroll the owner's hosts, take over the 02-14 hosts, drills (revocation, no TOFU, corrupt file, break-glass, machine, rotation if chosen, forget and re-enrollment)

**Phase close (after verification):** the README quickstart (install server, signer and agent, first certificate) on branch `p03/close`, per the documentation convention.

**UI hint**: no
**Docs**: runbooks per plan as above; once the phase is verified, add the short README with a quickstart (documentation convention).
**Research**: MEDIUM. KRL format and fuzzing for the in-house encoder (no maintained Go library), sshd `Include`/drop-in variance across distros, whether `RevokedKeys` is re-read without reload (settle with an integration test). Dogfood on the laptop, the homelab server and Proxmox.

### Phase 4: Insider Resistance and Web UI

**Goal**: No single admin can grant access unobserved: policy and credential changes need a quorum, sensitive access needs a second person, and the audit log is witnessed. All of it can be operated from the web UI.
**Mode:** mvp
**Depends on**: Phase 3
**Requirements**: AUTH-05, AUTHZ-03, AUTHZ-04, AUTHZ-05, AUTHZ-06, AUTHZ-07, VIS-02, VIS-06, UI-02, UI-03, UI-04
**Also delivers:** REVOKE-01's UI part (revoke from the UI), moved from Phase 3 by owner decision D-12 (2026-10-23), under UI-02.
**Success Criteria** (what must be TRUE):
  1. A change to roles, principals, credentials (including binding or resetting a user's passkey) or quorum settings takes effect only after the configured admin quorum approves it; every policy version is numbered and signed, and the signer refuses to act under a version that lacks quorum.
  2. A user requests just-in-time access to a sensitive role and another person approves it in the UI with WebAuthn step-up; the approval is bound to that exact request, works once, and the resulting certificate expires no later than the approval.
  3. Any single admin can revoke immediately, while un-revoking requires quorum; a single-admin instance is clearly labelled as such, and its sensitive changes wait out a timelock with notification.
  4. Agents and the CLI verify signed checkpoints with consistency proofs and raise an alert if the log ever shrinks or forks (e.g. a DB admin rewriting history); the UI audit browser shows each entry with its inclusion proof.
  5. Admin can issue, revoke and manage roles and policy from the UI with CLI parity, and sees convergence for the current KRL, CA set and policy (e.g. "KRL applied on 47/48 hosts").

**Plans**: TBD
**UI hint**: yes
**Research**: Standard patterns. Formalise the policy/quorum model and write threat-model tests (malicious admin, compromised server) before building.

### Phase 5: Visibility and Cross-Platform Agents

**Goal**: The admin sees in one place who has access to what right now, covering certificates and the plain keys that live outside the CA, with alerts for access we never granted, across Linux, Windows, macOS and BSD hosts.
**Mode:** mvp
**Depends on**: Phase 3, Phase 4
**Requirements**: INV-01, INV-02, INV-03, INV-04, VIS-04, VIS-05, BREAK-02, PLAT-02, PLAT-03, PLAT-04
**Success Criteria** (what must be TRUE):
  1. Each enrolled host reports the effective `authorized_keys` per account (resolved via `sshd -T -C`, including Windows `administrators_authorized_keys`), read-only, metadata only and symlink-safe, and the keys are classified as weak, old, unknown or duplicated across hosts.
  2. Admin sees rogue CA trust flagged (`cert-authority` lines in authorized_keys, unknown keys in `TrustedUserCAKeys`, unexpected `AuthorizedKeysCommand`) and each host's sshd posture (password auth, root login, weak algorithms).
  3. A login with a certificate serial that is not in the issuance log raises an alert, and every break-glass login is recorded in the audit log and visible in reconciliation.
  4. One overview shows all certificates, keys, hosts, principals and expiry: who has access to what, now.
  5. The agent's sync and inventory work on Windows OpenSSH 9.5p2+ (correct ACLs, config inserted before `Match Group administrators`, lowercase principals, admin key file; dogfooded on the owner's workstation), on macOS, and on FreeBSD, OpenBSD and NetBSD.

**Plans**: TBD
**UI hint**: yes
**Research**: HIGH. Windows ACL semantics, principal case and domain/Entra accounts, `verify-required`, KRL behaviour on 9.5p2, login log formats (`sshd`/`sshd-session`/`sshd-auth`/Windows OpenSSH Operational log), macOS launchd and paths, BSD paths.

### Phase 6: Hardening and Release

**Goal**: Anyone can verify and safely run a release (reproducible, signed, documented, externally reviewed), and an admin can recover from disaster without breaking serial or audit guarantees.
**Mode:** mvp
**Depends on**: Phase 5
**Requirements**: REPO-05, REPO-06, REPO-07, OPS-01, OPS-02, OPS-03
**Success Criteria** (what must be TRUE):
  1. Anyone can rebuild a tagged release from source and get byte-identical static (`CGO_ENABLED=0`) binaries for every target platform.
  2. Releases are published on GitHub Releases with cosign signatures, an SBOM and SLSA provenance, versioned by semver from Conventional Commits; agents self-update only to releases signed by the project release key and refuse anything else.
  3. Admin can back up and restore server state (encrypted); after a restore no serial is reissued and the audit log is intact and still verifies.
  4. A new admin can install from the install guide and follow published runbooks for CA rotation, break-glass and restore, backed by a documented threat model.
  5. An external security review is completed and its findings are resolved or documented before the first public release.

**Plans**: TBD
**UI hint**: no
**Docs**: the collected documentation pass (install guide, CLI reference, architecture overview, user-facing threat model) with `gsd-doc-writer` and `gsd-doc-verifier`, per the documentation convention.
**Research**: Standard patterns (GoReleaser, cosign, SLSA provenance, cyclonedx-gomod). Also run the PITFALLS "looks done but isn't" checklist and per-platform rotation and break-glass drills.

## Progress

**Execution Order:**
Phases execute in numeric order: 1 → 2 → 3 → 4 → 5 → 6

| Phase | Plans Complete | Status | Completed |
|-------|----------------|--------|-----------|
| 1. Trust Core | 21/21 | In Progress|  |
| 2. Passkey Login MVP | 14/14 | Complete    | 2026-10-23 |
| 3. Linux Agent and Revocation | 42/48 | In Progress | - |
| 4. Insider Resistance and Web UI | 0/TBD | Not started | - |
| 5. Visibility and Cross-Platform Agents | 0/TBD | Not started | - |
| 6. Hardening and Release | 0/TBD | Not started | - |
