# Runbook: install the sandboxed signer (TPM backend)

This runbook takes an admin from a fresh Debian 13 or Ubuntu 24.04 VM with a
TPM 2.0 device to a running, sandboxed `keyroster-signer` whose CA keys live
in the TPM. It ends with `keyroster-signer doctor` reporting no FAIL.

> **What CI covers and what it does not.** The `systemd-sandbox` check runs
> the same units on an Ubuntu 24.04 runner (`test/systemd/smoke.sh`): it
> installs them, bootstraps the signer, issues a certificate as a
> `keyroster-admin` member, checks that the signer's network namespace holds
> only `lo`, checks the sandbox of the signer and of its ssh-agent unit, runs
> `doctor`, and gates `systemd-analyze security` at exposure 2.0 for the
> signer unit and 1.4 for the agent unit. That run uses the **agent**
> backend, because the runner has no TPM.
> The TPM backend itself is tested in CI against swtpm over a Unix socket
> (`e2e-tpm`), not through `/dev/tpmrm0`. **This runbook's TPM path (the
> `tpm.conf` drop-in, `/dev/tpmrm0`, group `tss`, and the
> `runuser -g keyroster-signer -G tss` commands below) has not run in CI.**
> It was run by hand, steps 1 to 9 except the issuance example in step 8, on
> the homelab VM in plan 01-14 (Ubuntu 26.04 guest, Proxmox vTPM, custody
> `vtpm`). The agent unit's PKCS#11 path (`-P` loading a module through
> `ssh-pkcs11-helper` under the unit's sandbox) has still not run anywhere:
> the smoke test loads plain keys only. See
> [docs/security/custody.md](../security/custody.md).

## What you need

- A VM running **Debian 13** or **Ubuntu 24.04** with systemd. On Proxmox VE,
  add a **TPM State** (v2.0) to the VM before first boot, so that the guest
  has `/dev/tpmrm0`.
- Root on that VM.
- The two binaries `keyroster-signer` and `keyroster` for linux/amd64.
- This repository at the same reviewed commit (for `deploy/`).
- For the root ceremony: the offline ceremony machine and transfer USB from
  [root-ceremony.md](root-ceremony.md).

> **A Proxmox vTPM is custody `vtpm`, not `tpm` (D-08).** Proxmox's vTPM is
> swtpm on the Proxmox host; its manufacturer ID is `IBM`. The signer records
> the keys as custody `vtpm`, the root signs that into the bundle, and
> `doctor` prints `WARN vtpm_custody`. The keys are only as safe as the
> Proxmox host: whoever controls that host (root, backups, snapshot exports)
> controls the vTPM state that wraps the CA keys. The guest alone cannot
> export them. This is weaker than a physical TPM and stronger than a
> software key.

## 1. Check the TPM

```
ls -l /dev/tpmrm0
getent group tss
```

`/dev/tpmrm0` must exist and belong to group `tss` (mode `crw-rw----`). If
group `tss` or the udev rule is missing, install the distribution's
`tpm-udev` package, then check again. The signer only needs the resource
manager device; it does not use `tpm2-abrmd` or `tpm2-tools`.

## 2. Verify and install the binaries

Phase 1 has no signed releases yet (Phase 6). Build from the reviewed commit
on two independent machines with the **same Go toolchain version**, the one
in `go.mod`'s `toolchain` line, and compare the hashes. Set `GOTOOLCHAIN`
from that line as below: a local Go of an older version would otherwise
build the binaries too, with a standard library whose fixed
vulnerabilities they reach. Go builds are designed to be reproducible with
these flags, so the hashes should match. **UNVERIFIED:** no keyroster test
or CI job builds the same commit on two machines and compares the hashes.
A CI job that does, on two independent runners, would verify it (Phase 6,
REPO-05). Investigate any difference before installing:

```
export GOTOOLCHAIN=$(awk '$1 == "toolchain" {print $2}' go.mod)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o keyroster-signer ./cmd/keyroster-signer
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o keyroster ./cmd/keyroster
go version keyroster-signer keyroster      # both must print the toolchain line's version
sha256sum keyroster-signer keyroster
```

Record both SHA-256 values. Copy the binaries to the VM, check the hashes
there again, and install them:

```
sha256sum keyroster-signer keyroster      # must equal the recorded values
install -m 0755 -o root -g root keyroster-signer keyroster /usr/local/bin/
keyroster-signer version
```

**Upgrading to a build with CA key generations (03-12).** The first
writable open of `signer.db` by this build (`serve`, `install-bundle`,
`ca-init`, `ca-rotate prepare` or `recover-revocations`) migrates it from
schema 5 to schema 6 and seeds one generation row per role from the
ca-init keys; until then `doctor` and `export-log` on a schema-5 database
refuse with `has schema version 5, this binary reads 6`. Under a restore
marker only `recover-revocations` opens `signer.db` for writing (`doctor`
and `export-log` open it read-only and migrate nothing), so a backup taken
before the upgrade and restored after it is migrated there
(`--migrate-only`, in the restore section below). There is no binary
downgrade after the migration, because an older binary refuses schema 6:
take a `signer.db` backup first. An installed bundle whose active CA entry
carries a generation number other than 1 makes `serve` refuse after the
upgrade, because the signer now reads that field; `keyroster root sign`
always writes 1, so only a hand-made bundle can be affected, and the fix
is a successor with generation 1. (Run in CI:
TestMigrations/upgrade_from_v5,
TestOpenReadOnlyRefuses/schema_5_refused_with_schema_line and
TestCheckBundleKeysGenerations/generation_field_mismatch_refused.
UNVERIFIED on the homelab signer.)

## 3. Install the system user, the units and the TPM drop-in

From the repository checkout:

```
install -D -m 0644 deploy/sysusers.d/keyroster.conf /etc/sysusers.d/keyroster.conf
systemd-sysusers /etc/sysusers.d/keyroster.conf
install -m 0644 deploy/systemd/keyroster-signer.service /etc/systemd/system/
install -D -m 0644 deploy/systemd/keyroster-signer.service.d/tpm.conf \
  /etc/systemd/system/keyroster-signer.service.d/tpm.conf
systemctl daemon-reload
```

- `keyroster.conf` creates the system user `keyroster-signer` (no login
  shell) and the group `keyroster-admin`.
- `keyroster-signer.service` runs the signer as `keyroster-signer` with no
  network namespace access (`PrivateNetwork=yes`, `AF_UNIX` sockets only,
  `IPAddressDeny=any`), no capabilities, a system-call filter, a read-only
  file system apart from its state and runtime directories, and no core
  dumps.
- `tpm.conf` adds exactly two things for the TPM backend:
  `SupplementaryGroups=tss` and `DeviceAllow=/dev/tpmrm0 rw`. Install it only
  for the TPM backend: without group `tss` on the host the unit does not
  start.
- `keyroster-signer-agent.service` (the signer's own ssh-agent) is for the
  agent and PKCS#11 backends only. The TPM backend does not need it. **Never
  forward that agent.**

Check the unit before it holds any key:

```
systemd-analyze security keyroster-signer.service
```

CI measured an overall exposure of **0.7 (SAFE)** for the unit without the
drop-in; CI fails above 2.0. If you use the agent or PKCS#11 backend, check
`keyroster-signer-agent.service` the same way: CI fails above 1.4. Its
exposure of **1.3 (OK)** was measured offline (`systemd-analyze security
--offline=yes`, systemd 255.4), not yet on a CI runner (UNVERIFIED).

## 4. Create the state directory and the CA keys in the TPM

`ca-init` and `install-bundle` run before the unit's first start, as the
signer's user. Outside the unit that user is not in group `tss`, so give it
the group for these commands only:

```
install -d -o keyroster-signer -g keyroster-signer -m 0700 /var/lib/keyroster-signer
runuser -u keyroster-signer -g keyroster-signer -G tss -- \
  keyroster-signer ca-init --state-dir /var/lib/keyroster-signer --backend tpm
```

`ca-init` creates the user, host, machine, ops and log keys as ECDSA P-256
keys inside the TPM and prints the manufacturer and custody, for example
`TPM manufacturer: IBM → custody vtpm`. It writes
`/var/lib/keyroster-signer/ca-pubkeys.json`. Copy that file (public keys
only) to the transfer USB. Read it as the signer's user, which owns the
state directory and could replace the file by a link to a file only root
may read:

```
# The signer's user opens the file; root's shell opens only the target
# on the medium, which is root's.
runuser -u keyroster-signer -- cat /var/lib/keyroster-signer/ca-pubkeys.json >/media/transfer/ca-pubkeys.json
sha256sum /media/transfer/ca-pubkeys.json   # record in the transcript
```

## 5. Root ceremony

Run [root-ceremony.md](root-ceremony.md) from step 2.2 (genesis policy) to
step 5 on the offline ceremony machine. Each admin listed with `--admin`
will authorize issuance with their own SSH key. The software roots print a
`SOFTWARE ROOT` banner, and `doctor` warns about them later (D-11).

## 6. Install the bundle

Copy the signed bundle and policy where the signer's user can read them,
and pin the root fingerprints **from the paper transcript**. Root creates
and writes nothing below the state directory, which the signer's user owns
and could fill with links: `incoming` and its files are created as that
user, a stale file of an earlier attempt is removed as that user first,
and root's shell only opens the files on the medium:

```
S=/var/lib/keyroster-signer
runuser -u keyroster-signer -- sh -c 'umask 077 && mkdir -p "$1"' sh "$S/incoming"
runuser -u keyroster-signer -- rm -f "$S/incoming/bundle.json" "$S/incoming/bundle.json.sigs" \
  "$S/incoming/policy.json" "$S/incoming/policy.json.sigs"
for f in bundle.json bundle.json.sigs policy.json policy.json.sigs; do
  runuser -u keyroster-signer -- sh -c 'umask 077 && set -C && cat >"$1"' sh "$S/incoming/$f" <"/media/transfer/ceremony/$f"
done
runuser -u keyroster-signer -g keyroster-signer -G tss -- \
  keyroster-signer install-bundle --state-dir /var/lib/keyroster-signer \
  --pin SHA256:<A from paper> --pin SHA256:<B from paper> --threshold 1 \
  --bundle /var/lib/keyroster-signer/incoming/bundle.json \
  --policy /var/lib/keyroster-signer/incoming/policy.json
```

## 7. Start the signer

```
systemctl enable --now keyroster-signer.service
systemctl status keyroster-signer.service
ls -l /run/keyroster-signer/signer.sock    # srw-rw---- keyroster-signer keyroster-admin
```

The unit restarts a failed signer after 5 seconds, at most 5 times in 10
minutes. It never restarts on **exit status 78**: the key store refused the
PIV PIN or a TPM key's auth value (the TPM backend proves each key's
`{role}.auth`, or `{role}-g<N>.auth` for a later generation, with one
test signature at start; a wrong auth on a generation file is not run in
CI and is UNVERIFIED, though it shares the probe of generation 1's key),
or the PIV backend refused to try the PIN with fewer than 2 retries left.
Each restart would spend another of the device's limited attempts.
`systemctl status` then shows `status=78`. Fix the PIN file or restore
the `{role}.auth` and `{role}-g<N>.auth` files from backup, check the device by hand ([piv.md](../backends/piv.md)), then run `systemctl
reset-failed keyroster-signer.service` and start it again.

Check the sandbox on the running process:

```
pid=$(systemctl show -p MainPID --value keyroster-signer.service)
nsenter -t "$pid" -n ip -br link            # only lo
grep -E '^(CapEff|NoNewPrivs|Seccomp):' /proc/$pid/status   # 0, 1, 2
```

## 8. Add admins

An admin is a local account in group `keyroster-admin` whose SSH key is an
admin in the genesis policy. Group membership lets them reach the socket;
the signer still checks each peer's credentials and requires the admin's
signature (D-13) on every request:

```
usermod -aG keyroster-admin alice
```

Alice logs in again (for the new group), loads her admin key into her own
ssh-agent and issues, for example:

```
keyroster ca issue --installation-id <installation id> --admin-key SHA256:<alice admin key> \
  --pubkey ~/.ssh/id_ed25519.pub --principal alice --subject u:alice --ttl 1h
```

`<installation id>` is the 32 hex digits on the installation id line of
the ceremony transcript (its Installation ID line since 03-14c), of
`keyroster init` or of `keyroster trust verify`. Never take it from the
signer: the request names the installation Alice means to approve
(03-14d).

The signer refuses, before any CA key is used, a request that does not
name its installation (`issue_installation_missing`), one that names
another (`issue_installation_mismatch`), and one that names an
installation where the signer's trust bundle has none
(`issue_installation_unknown`). ca issue adds a hint to each and says
that nothing was issued. A signer whose trust bundle names no
installation (a bundle from before D-04) accepts the request without the
flag. If ca issue says the signer's bundle names no installation ID,
leave out the flag only after `keyroster trust verify` shows
`installation id: none` for the installation you mean to approve.

**Upgrade order:** upgrade keyroster-signer and keyroster together before
admins pass `--installation-id` (section 2 installs both from one build).
An older keyroster-signer refuses a request with the flag as
`malformed_request`, and ca issue then says so (reasoned from the parser
and TestSignerFraming's trailing_byte case). A keyroster CLI older than
the signer cannot send the flag: where the signer's bundle names an
installation ID it is refused `issue_installation_missing` without a hint,
so upgrade it. After the upgrade, every ca issue on an installation that
has an ID needs the flag. Run in CI:
TestIssueInstallation, TestCAIssueInstallation and
TestTrustRefuses/issue_names_installation (e2e). UNVERIFIED on the
homelab signer, whose bundle names no installation until 03-15, and
UNVERIFIED for an upgrade with a real older signer or CLI.

**Connection limits.** The signer handles at most 32 connections at once,
and at most 16 from one account (uid). No slot is reserved.
keyroster-server keeps its own calls to 12, plus one read of the published
KRL, and each of its calls returns only after the signer has freed that
connection. So outside a slow signature (below), the server alone never
fills its share.

- A connection over either limit is closed unanswered, and the CLI's
  receive error names both causes. Retry.
- The journal shows `refused` with `reason=uid_share_exceeded` or
  `reason=too_many_connections` and the uid, at most about 10 lines a
  minute. Every such connection is counted as overloaded in the next
  `refusal_summary` entry.
- Two admin accounts together can still fill every slot.
- Shares are counted per uid. In the shipped layout keyroster-server runs
  as its own user (deploy/sysusers.d). A deployment that runs it and an
  admin under one uid gives them a single share of 16 between them.

**During a slow signature**, for example while a hardware key waits for a
touch, the calls that need the signer's lock wait with it: logins, issues,
revocations, directory installs and directory reads, forgets, and the
logging of every refused request. The signer's status is not among them
(03-08i): it answers from a snapshot of the installed directory and the
trust state it loaded, and checks the latest bundle version through a
separate read-only database handle, so keyroster-server keeps a recent
status. keyroster-server gives up on a call that waits at its own timeout,
but the connection keeps its slot until the signature is done. When more
than 3 of them pile up, the signer can close the server's next calls
unanswered, its KRL and catch-up reads included, although it could
otherwise answer those at once outside a signature that runs inside the
signer's database transaction. Hosts keep the KRL they applied and ask
again at their next poll, and distribution resumes once the signature is
done.

How long a signature can hold the lock has no fixed cap. With the agent
backend each signature can take up to twice its 30 s request deadline (one
retry on a new connection). A PIV key pinned with `--key` and generated with
a touch policy waits for the card's own timeout. One operation can sign more
than once while it holds the lock (the CA key and then the log key, or the
ops key and then the log key). Answer touch prompts promptly.

Run in CI (TestPeerShare, TestOverloadDoesNotStallAccept, TestAwaitClose,
03-08h; TestStatusLockFree, TestStatusSnapshot,
TestDeliveryDuringHeldSignature, 03-08i); UNVERIFIED on a real host.

## 9. Run doctor

Run `doctor` as the signer's user (as root it fails with
`running_as_root`), with group `tss` so that it can read the TPM's
manufacturer:

```
runuser -u keyroster-signer -g keyroster-signer -G tss -- \
  keyroster-signer doctor --state-dir /var/lib/keyroster-signer
```

It prints one line per check, `LEVEL code: message`, and exits 1 on any
FAIL. It only reads: it opens the database read-only, opens no network
socket and runs no program. With the agent backend, after a CA switch, it
asks the agent's own Unix socket whether it still lists the draining key.

| Result | Meaning | What to do |
|---|---|---|
| `FAIL running_as_root` | doctor ran as root | Run it as `keyroster-signer`. |
| `FAIL state_dir_permissions` | state directory not 0700 or not owned by the signer's user | `chown keyroster-signer: …; chmod 0700 …` |
| `FAIL db_permissions` | `signer.db` readable by others | `chmod 0600 /var/lib/keyroster-signer/signer.db` |
| `FAIL db_integrity` | SQLite integrity check failed, or the database cannot be read | Stop the signer; restore from backup; investigate. |
| `FAIL log_mismatch` | the stored audit log does not reproduce its signed checkpoint, or contradicts what was recorded with it: CA keys but an empty log, or issue entries that do not match the issuance rows and the serial high-water mark (the log tables cut back to an earlier signed prefix, or wiped) | The database was changed outside the signer. Stop, keep a copy, investigate. `serve` refuses to start. |
| `FAIL trust_mismatch` | the installed trust bundle is not one `serve` would load: it does not list the keys ca-init recorded (for example another log key), names an online key or a root (of any bundle the log records) as a policy admin, or is not the bundle the log's last `bundle_install` entry records; or the stored directory is not the one the log's last `directory_install` entry records | The database was changed outside the signer. Stop, keep a copy, investigate. `serve` refuses to start. |
| `FAIL clock_regression` | the wall clock is behind the last issued serial | See [the clock warning](#snapshot-restore-check-the-clock-first). |
| `WARN no_bundle` | no trust bundle installed | Run step 6. |
| `WARN software_root` | a root has custody software (`SOFTWARE ROOT:`) | Expected for the homelab (D-10); move to hardware roots (D-11). |
| `WARN vtpm_custody` | the online keys are in a virtual TPM | Expected on a Proxmox vTPM (D-08); see above. |
| `WARN software_key_in_agent` | the online keys are plain keys in ssh-agent | Test and development only. |
| `WARN custody_mismatch` | the TPM now maps to another custody than the one recorded | The VM may run on another TPM than the bundle claims. Investigate before issuing. |
| `INFO pkcs11_custody_declared` | the online keys are recorded as custody `pkcs11-agent`, which the operator declared at `ca-init` and nothing verifies | Expected with the PKCS#11 backend. Check on the HSM that the keys in `ca-pubkeys.json` are HSM keys ([pkcs11.md](../backends/pkcs11.md)). |
| `WARN tpm_unavailable` | doctor could not read the TPM, or keys are recorded with TPM custody but the TPM was not inspected | Check `/dev/tpmrm0` and group `tss`, and that the recorded backend is `tpm`. Until then the TPM custody is unconfirmed. |
| `FAIL restore_recovery_pending` | the marker `restore-recovery-pending` exists in the state directory: a restore was not recovered or ruled out | Follow the restore section (step 2b). `serve`, `ca-init`, `install-bundle` and `ca-rotate prepare` refuse until then. |
| `WARN installed_issued_at_after_now` | the installed bundle is dated after this clock | It blocks every later successor until real time catches up. Check the clock. |
| `WARN unrecorded_generation_file` | a `<role>-g<N>.age` file in the state directory's `software` directory, or a `<role>-g<N>.tpmkey` or `<role>-g<N>.auth` file in its `tpm` directory, that no generation row names | See [Prepare a CA key generation](#prepare-a-ca-key-generation). |
| `FAIL draining_key_still_usable` | the backend still holds the key of a draining CA entry: the software backend has a file at its generation's name, the tpm backend has the key file or the auth file at its generation's name, or the agent lists it | See [Remove the old key after a switch](#remove-the-old-key-after-a-switch). `serve` refuses to start until then. |
| `WARN draining_key_unchecked` | doctor could not ask whether the backend still holds a draining key (for example, the agent did not answer, the software or tpm key files could not be examined, or no generation row names the key), or the backend is piv, whose card doctor does not read: there the line is printed for every draining entry | Check the backend by hand; `serve` refuses to start while the key is held. |

`OK generations` lists each role's active and prepared CA key
generations with their fingerprints (03-12). `OK switch_floor` names, per
CA role, the certificate that sets the earliest `trusted_until` a switch
of that role could carry (see [Remove the old key after a
switch](#remove-the-old-key-after-a-switch)). (Run in CI: the doctor tests
of cmd/keyroster-signer and internal/doctor.)

On the homelab VM the expected result is no FAIL, `WARN vtpm_custody` and
one `WARN software_root` per root.

doctor has neither the backend's keys nor your root pins. A database
rewritten consistently, with keys and roots of the rewriter's choosing,
passes doctor. `serve` refuses it only while the rewriter cannot also put
their keys into the backend (it opens every key by its recorded
fingerprint; with the agent backend, whoever can use the agent socket can
add keys). The check that holds is `keyroster audit verify --pin` with
your pins. Compare the root fingerprints doctor prints with your pins.

`keyroster audit verify` also names the installation (03-14c, F05).
`--installation-id <installation id>`, the ID on the ceremony
transcript's Installation ID line, binds the result to one installation:
audit verify refuses a log whose trust bundle in force names another
installation, or none. It also refuses a log whose trust bundle names an
installation unless you pass `--installation-id` or
`--any-installation`, which verifies without binding and still prints
the ID. After the `anchored:` line it prints `installation id:` (the ID
and whether it was checked, or `none`) and `last entry time:` (the time
and index of the log's last entry). On an installation whose trust
bundle names no installation ID (pre-D-04; the homelab until 03-15),
leave out `--installation-id`, and audit verify prints
`installation id: none`. (Run in CI: TestVerifyInstallationBinding,
TestAuditVerifyInstallation and TestAuditVerifiesIssuance/binds_installation
(e2e). UNVERIFIED on a real signer, and on the homelab until its bundle
names an installation at 03-15.)

audit verify refuses an entry more than 300 s after the verifier's clock
(03-14c, F10). A signer whose clock ran ahead writes such entries and
keeps writing later ones at least as late, so correcting its clock does
not clear the refusal: it lasts until this machine's clock reaches the
last entry's time minus 300 s, which the message names. Check the
signer's journal and the log's clock_regression entries; without a clock
episode, treat the signer as compromised. (Run in CI:
TestVerifyLeafTimeBound and TestAuditVerifyClock. UNVERIFIED on a real
signer.)

## Prepare a CA key generation

When a CA key is to be rotated (03-12, D-14), its next generation is
prepared first, with the signer stopped and the state lock free, as the
signer's user:

```
systemctl stop keyroster-signer.service
runuser -u keyroster-signer -g keyroster-signer -G tss -- \
  keyroster-signer ca-rotate prepare --state-dir /var/lib/keyroster-signer \
  --role user --key SHA256:... --out /var/lib/keyroster-signer/incoming/user-g2.json
systemctl start keyroster-signer.service
```

The tpm and piv backends create the key themselves, so leave `--key` out
for them: piv refuses it, and tpm accepts it only for a key file you
placed, which must carry noDA.

`--key` names the new key by its fingerprint, and the agent backend
needs it. Without `--key` the software backend creates the key itself,
as `software/<role>-g<N>.age` in the state directory; with `--key` it
instead opens a `<role>-g<N>.age` file there that you placed, encrypted
to the signer's passphrase, and refuses unless its fingerprint is the
one `--key` names. `prepare` records the new
generation as a row and a `ca_generation` audit-log entry in one
transaction, writes the prepare file (the new public key, its generation,
algorithm and custody) for the root ceremony in docs/runbooks/ca-rotation.md, and prints
`role <role> generation <N> <fingerprint> <alg> <custody>`. Read that
fingerprint aloud from the signer console to the second person. It
changes nothing that a host or a client trusts: the bundle in force still
names the old key, and the ceremony and the rest of the rotation are in
`docs/runbooks/ca-rotation.md`.

`--role log` prepares the next generation of the log key in the same way,
with the same flags and checks: the new key must have the custody of log
generation 1, and the output line reads `role log generation <N> ...`.
The root ceremony reads its prepare file with
`keyroster root sign --log-rotate`, and the install of that successor
makes the new key the log key: the procedure is "Rotating the log key" in
docs/runbooks/ca-rotation.md, and its refusals are in "Install a log-key
change" below. A prepared log generation that no installed bundle names
cannot be removed (03-13d), and with the piv backend it holds one of the
shared generation slots, so prepare the log key only for a ceremony that
is planned.

The refusals, by name, and what to do:

- `rotation_role_not_supported`: prepare takes the roles user, host,
  machine and log, and the ops key rotates in 03-13c; retire-key takes the
  roles user, host and machine, and removing an earlier log key is 03-13d's.
- `rotation_not_supported_on_backend`: the stored backend name is not one
  that rotates (agent, software, tpm and piv rotate).
- `piv_no_free_slot`: every generation slot from 0x87 to 0x95 is recorded
  by a generation row, and nothing was generated. A rotation never
  changes custody, so this card rotates no further.
- `rotation_custody_mismatch`: the new key's custody is not the one the
  role's first generation records; a rotation never changes custody.
- `rotation_key_revoked`: the KRL already revokes the new key by key, so
  every certificate it signed would be refused once it is active; nothing
  was recorded. Prepare another key. A log key signs no certificate, but
  prepare refuses such a key for role log all the same: the check is by
  key, whatever the role.
- a key equal to a stored generation of any role, to a root of any bundle
  the log records (a rotated-out root included), to a key of the
  installed bundle or to an admin of the installed policy: select another
  key.
- `restore_recovery_pending`: the state directory was restored; follow
  the restore section first.
- `generations_not_logged`, at start and in doctor: the generation rows
  and the audit log disagree. Stop, do not edit `signer.db`, restore from
  a backup and follow the restore section.

With the software backend, `prepare` writes `<role>-g<N>.age` in the state
directory's `software` directory (mode 0600; generation 1 stays
`<role>.age`). After a restore, a file of that name that no generation row
names (doctor warns `unrecorded_generation_file`) is, when no prepare is
running and no `--key` prepare of yours is waiting for it, a key from a
prepare that the restore lost: destroy it unless you placed it for a
`--key` prepare, but only after the restore section has run to its end,
because where that section stops on a lost generation the file may hold
that generation's key, and never record a lost key with `--key`.

With the tpm backend, `prepare` creates the key inside the TPM with noDA
and writes `tpm/<role>-g<N>.tpmkey` and `tpm/<role>-g<N>.auth` in the
state directory (mode 0600; generation 1 stays `tpm/<role>.tpmkey` and
`tpm/<role>.auth`). After a restore, a pair of that name that no
generation row names (doctor warns `unrecorded_generation_file`) is, when
no prepare is running and no `--key` prepare of yours is waiting for it, a
key from a prepare that the restore lost: destroy it unless you placed it
for a `--key` prepare, but only after the restore section has run to its
end, because where that section stops on a lost generation the pair may
hold that generation's key, and never record a lost key with `--key`.
doctor's `unrecorded_generation_file` warning and prepare's refusal over
an existing file, with the software and the tpm backend alike, say this
in short: destroy such a file only once the restore section has run to
its end, and keep it where that section stops on a lost generation.

With the piv backend, `prepare` generates the key on the card in the
first slot in 0x87 to 0x95 that no generation row records, and prints
that slot after `prepare file:` as `location: <slot>` (`location: 87` for
the first rotation): write that line into the transcript beside the
fingerprint. The 15 slots are shared by every role's later generations,
the log and ops keys from 03-13b and 03-13c included, and a slot is never reused,
even after retire-key emptied or overwrote it; with none left, prepare
refuses `piv_no_free_slot`. A key in the next slot that no generation row
records (a lost prepare, a `signer.db` restored from before a prepare, or
a key put there by hand) makes prepare refuse `ErrSlotOccupied` (printed
`slot already holds a key`, naming the slot) on every later run, for
every role, until the slot is emptied; overwriting the slot by hand does
not clear it. On firmware 5.7 and later `ykman piv keys delete <slot>`
empties it, and only when the rule of piv.md "Generation slots" allows
it: never on a restored database before this runbook's restore section
has run to its end, never while a signed bundle waits to be installed (a
bundle that `install-bundle` refuses with `no stored generation` names a
generation the database lost, and the slot's key may be that
generation's key), and never a key you keep in the slot for another use.
The signer is stopped for the delete. Below 5.7 nothing empties it short
of `ykman piv reset`, which destroys every CA key on the card. Each
`ykman` command is UNVERIFIED.

On a PIV signer the example above is not run as it stands, because it
starts the signer right after prepare: the block of piv.md step 5
([piv.md](../backends/piv.md)) replaces it. That block stops the signer,
places the management key at the path ca-init stored (the
`mgmt-key-file` option), runs the prepare, shreds the key on every exit
status and then starts the signer only when prepare exited 0, so the key
is gone before the start, and no `--backend-opt` is needed. So, after a
refused prepare, the key is already shredded and the signer is still
stopped: run `sudo systemctl start keyroster-signer.service`
by hand (the refusal wrote nothing the signer serves), fix the cause, and
run the block again. A draining PIV generation is reported by doctor as
`WARN draining_key_unchecked`: doctor does not ask the card.

(Run in CI: TestCARotatePrepareTracer, TestPrepareGeneration,
TestGenerationsLogged, TestSignerRestartMixedBundle and
TestDoctorUnrecordedGenerationFile; for tpm, TestTPMGenerationFiles,
TestTPMProvisionGenerationRefusals, TestTPMKeyAtExact and the `tpm` leg of
TestSignerRestartMixedBundle on swtpm in the `e2e-tpm` job; for piv,
TestPIVGenerationAllocator, TestGenerationKeyAfterReopen,
TestPIVManagementKeyAtUse and the `piv` leg of TestSignerRestartMixedBundle
on the fake card in the `build-piv` job. CI runs the TPM path on swtpm
and the PIV path on an in-memory fake card; real hardware is not
exercised. UNVERIFIED: every physical TPM, the homelab vTPM signer, whose
first prepare is 03-15's, and every YubiKey; the block of piv.md step 5
is not run in CI.)

## Install a successor bundle: stop, install, start

The signer loads the trust bundle and its policy once, when it starts.
Install a successor bundle (from a later ceremony) only with the service
stopped. The successor comes from
[root-ceremony.md, "Rotate the roots"](root-ceremony.md#rotate-the-roots-successor-bundle),
and is checked there with `keyroster trust verify --prev` against the new
roots' paper fingerprints before it is copied to the signer:

```
systemctl stop keyroster-signer.service
runuser -u keyroster-signer -g keyroster-signer -G tss -- \
  keyroster-signer install-bundle --state-dir /var/lib/keyroster-signer \
  --bundle /var/lib/keyroster-signer/incoming/bundle.json \
  --policy /var/lib/keyroster-signer/incoming/policy.json
systemctl start keyroster-signer.service
```

A successor takes no `--pin` or `--threshold`: it is verified against the
installed bundle. Its policy must be the installed policy unchanged, or
the next policy version with the installed policy's SHA-256 as `prev`, so
that `pol=N` in a certificate's key ID names exactly one policy. `serve`, `ca-init` and `install-bundle` hold an exclusive
lock on `signer.lock` in the state directory, so `install-bundle` refuses
with "the state directory is in use by another keyroster-signer process"
while the service runs. If a successor is installed under a running signer
anyway (for example by a process that ignores the lock), that signer
refuses `trust_changed` for its status and for every request that issues,
logs in, installs a directory, revokes, forgets or publishes a KRL, until it
is restarted; it never issues under the superseded policy.

> **UNVERIFIED on the homelab signer.** The lock and the `trust_changed`
> refusal are exercised by the Go tests only (`TestStateDirLock`,
> `TestTrustChangedUnderLiveSigner`). `TestRootRotationLiveSigner` runs
> stop, install and start for a successor with the real binaries on the
> agent backend. On the homelab vTPM signer, the stop, install and start
> sequence above ran in plan 01-20 (a rehearsal rotation to bundle v2):
> `install-bundle` printed the SHA-256 checked before the copy, and the
> signer was serving again under the new bundle. Plan 02-13 ran the same
> sequence for bundle v3, the policy successor that adds the WebAuthn RP
> (signed by a TEST root on a networked workstation). `install-bundle`
> without `--pin` printed the SHA-256 that `trust verify --prev` had
> accepted, and the signer then served with `policy_version=2`. Doctor
> showed `trust bundle version 3` and no FAIL. Creating
> `signer.lock` inside the systemd sandbox is covered by the CI `systemd`
> smoke check (`test/systemd/smoke.sh`, which starts `serve` in the
> sandbox). On the homelab signer, the sandboxed `serve` of the current
> build created it (plan 01-20); the refusal while it is held was not
> exercised there.

`install-bundle` refuses `bundle_issued_in_future` (03-12): a bundle,
genesis or successor, whose `issued_at` is later than the signer's clock
plus 300 s. The usual cause is a ceremony machine whose clock runs ahead.
Set that clock right, repeat the ceremony from a fresh output directory
and destroy the refused files; nothing was written on the signer. Always
take a `signer.db` backup and an export right after every bundle install: the
restore section explains what a restore that brings back an older bundle
costs. (Run in CI: TestInstallIssuedAtAhead. UNVERIFIED on the homelab
signer.)

### Install a CA switch: `--previous`

The second ceremony of a CA rotation (docs/runbooks/ca-rotation.md)
signs a switch: a successor in which a role's `next` key becomes
`active` and its old `active` key becomes `draining`, trusted until the
entry's `trusted_until` (by the hosts for the user and machine roles;
for the host role by the clients, and by the agents, which accept host
certificates signed by it until then). A switch install needs `--previous`,
an export-log file of this log kept off the box: the newest export you
saved, taken right after the last install. The signer reads only the
file's last line, the `{"checkpoint":...}` line that `export-log`
writes, from at most its last 1 MiB, and requires that this log extends
that checkpoint. Copy the export in as the signer's user, then install.
The export of an earlier switch stays in `incoming`, and the copy refuses
to overwrite it, so it is removed first, as that user. The three commands
are chained, so that the install never runs against a stale export after
a failed copy:

```
S=/var/lib/keyroster-signer
systemctl stop keyroster-signer.service
runuser -u keyroster-signer -- rm -f "$S/incoming/previous.jsonl" &&
runuser -u keyroster-signer -- sh -c 'umask 077 && set -C && cat >"$1"' sh "$S/incoming/previous.jsonl" <"/media/transfer/export.jsonl" &&
runuser -u keyroster-signer -g keyroster-signer -G tss -- keyroster-signer install-bundle --state-dir /var/lib/keyroster-signer \
  --bundle /var/lib/keyroster-signer/incoming/bundle.json \
  --policy /var/lib/keyroster-signer/incoming/policy.json \
  --previous /var/lib/keyroster-signer/incoming/previous.jsonl
```

After its CA lines, `install-bundle` prints one line per key the switch
starts to drain: `drain <role> generation <g> until <t>; the last
certificate the log records for it is valid until <v>` (`none recorded`
when the log records no certificate of that key). Write it into the
operations log. Do not start the signer yet: the old key must leave the
backend first (below).

The install binds the switch to the log: it reads every certificate the
verified log records, the certificates a revocation recovery carries
included, revoked or not, and requires that the draining key's
`trusted_until` is at least 300 s after the largest ValidBefore among
that key's certificates, so that no certificate the signer issued under
the old key outlives the trust in that key. The refusals, by name, and
what to do (each writes nothing; destroy the refused switch files and
never use them again):

- `install_previous_required`: a switch install was run without
  `--previous`. Run it again with the newest saved export.
- `install_previous_invalid`: the file's last line is not a checkpoint
  of this log: not an export-log file, a bare checkpoint, an export of
  another installation, a checkpoint that covers no entry, or a last
  line longer than 1 MiB. Use the export-log file itself.
- `install_previous_not_extended`: this log does not extend the export:
  it has fewer entries than the checkpoint covers, or its first entries
  give another root (a fork). The database was restored or changed after
  that export. Stop, do not install, and follow the restore section.
- `drain_window_too_short`: the log records a certificate of the old
  key valid until `<v>` (the refusal names its serial, key ID and log
  entry), and `trusted_until` is earlier than `<v>` plus 300 s; the
  refusal names the earliest acceptable `trusted_until`. Repeat the
  second ceremony with an end at or after it. `none (that certificate
  never expires)` means that certificate blocks a switch of this key for
  good; escalate. Revoking the certificate does not help: the maximum
  counts revoked certificates too.
- `drain_window_too_long`: `trusted_until` is above the latest
  acceptable end, the larger of the signer's clock plus the role's
  largest `max_ttl_seconds` and that ValidBefore, plus 300 s, the
  7-day drain allowance and 300 s more. Check the ceremony machine's
  clock and the allowance, and repeat the second ceremony.

`keyroster audit verify` derives both bounds again from the export's
entries, with the install entry's time as the clock.

The scan reads each log entry once. Measured with the repository's
benchmark on a development machine, not in CI: about 1.2 s for 100 000
entries and 11 s for 1 000 000 (about 11 µs per entry). Larger logs, and
the scan's peak memory, are UNVERIFIED.

Take a `signer.db` backup and an export right after the switch install,
as after every install, and keep the export off the box: it is the
`--previous` of the next switch and the anchor of a later restore.

### Remove the old key after a switch

While the backend still holds the draining key, `serve` refuses to
start with `draining_key_still_usable: the backend still holds
generation <g> of the <role> CA (<fingerprint>), which the installed
bundle drains; run keyroster-signer ca-rotate retire-key` (or `cannot
tell whether the backend holds it: <error>` when the backend cannot
answer), and doctor reports `FAIL draining_key_still_usable`. A switch
is installed while the old key is still held; then, with the signer
still stopped, remove the key as the signer's user:

```
runuser -u keyroster-signer -g keyroster-signer -G tss -- keyroster-signer ca-rotate retire-key --state-dir /var/lib/keyroster-signer --role user
```

retire-key proves before it removes: it checks that the stored bundle is
the one the verified log records and signs a test message with the
role's active key, and when that key cannot sign it refuses
`active_key_unusable` and removes nothing. It then prints one line per
draining generation of the role, `role <r> generation <g>
<fingerprint>: removed` or `: not held`, and finally `retire-key: no
draining key of role <r> is held` with exit 0. While a generation is
still held it exits 1 with `retire_key_incomplete: <n> draining
generation(s) of role <r> are still held`; run it again once the cause
is fixed. Start the signer only after exit 0. Per backend:

- **software:** it decrypts the generation's file (`software/<role>.age`
  for generation 1, `software/<role>-g<N>.age` after), checks that it
  holds the draining key, deletes it and syncs the directory. A link at
  that name is removed, never followed. A file that holds another key
  (`not removed: the file holds another key (<fingerprint>)`) or that
  cannot be decrypted (`not removed: the file cannot be decrypted: ...`)
  stays and counts as held: inspect it, and delete it as the signer's
  user only once you know what it is.
- **agent:** retire-key cannot remove a key from an agent. For a key the
  agent still lists it prints `... still held by the agent; write this
  public key line into retire-<role>-g<g> and run:
  SSH_AUTH_SOCK=<socket> ssh-add -d retire-<role>-g<g>`, then that public
  key line, and for each certificate identity of the same key a second
  command for `retire-<role>-g<g>-cert.pub` with the certificate's line.
  `<socket>` is the signer's own agent socket, the `socket` option stored
  at ca-init, never your default agent. Run the commands, then run
  retire-key again. With a PKCS#11 provider behind the agent (custody
  `pkcs11-agent`), the old key object must also be deleted from the
  token: otherwise the next provider load adds it to the agent again, and
  `serve` refuses `draining_key_still_usable` again (UNVERIFIED: no
  PKCS#11 token has been rotated; CI removes the printed keys through the
  printed socket with an agent client, not with `ssh-add`).
- **tpm:** it checks that a regular `tpm/<role>.tpmkey` (generation 1;
  `tpm/<role>-g<N>.tpmkey` after) holds the draining key, deletes it and
  its `.auth` file and syncs the directory. A link, another entry or a
  lone auth file at the generation's name is removed unchecked, because
  no key at that name can be opened. A key file that holds another key
  (`not removed: the file holds another key (<fingerprint>)`), one that
  does not read as a TPM key
  (`not removed: keystore tpm: the key file cannot be read as a TPM key: ...`),
  or a directory that is not empty stays and counts as held: inspect it,
  and delete both files as the signer's user
  (`runuser -u keyroster-signer -- rm -f /var/lib/keyroster-signer/tpm/<role>.tpmkey /var/lib/keyroster-signer/tpm/<role>.auth`)
  only once you know what it is, then run retire-key again. After a crash
  between the two deletions, run retire-key again: it finishes the
  removal. The deletion removes the key's wrapped blobs and destroys
  nothing inside the TPM: an earlier copy of both files still signs on
  the same TPM (UNVERIFIED on a physical TPM and on the homelab vTPM
  signer, whose first retire-key is 03-16's).
- **piv:** it checks that the recorded slot holds the draining key and
  overwrites it with a throwaway key (PIN once, touch never), on every
  firmware. It needs the management key: on a PIV signer, run retire-key
  through the block of piv.md step 5, which stops the signer, places the
  key, runs this retire-key, shreds the key on every exit status and
  starts the signer only after exit 0. Without the key at the stored path
  it reports `not removed:` naming `mgmt-key-file` and exits 1, and the
  signer stays stopped until the block runs again with the key. The slot
  stays recorded and is never reused. That the overwrite destroys the old
  key is UNVERIFIED on a real card.

Other refusals: `no_draining_entry` (the installed bundle drains no key
of that role), `restore_recovery_pending`, `draining_generation_unknown`
and `draining_names_the_active_generation` (the bundle and the stored
generations disagree: stop and investigate), and the log refusals of
`install-bundle`. retire-key writes no log entry. It removes draining
keys only: an aborted key is destroyed by hand (ca-rotation.md, "Abort").

After the switch, doctor prints, per CA role, `OK switch_floor: <role>
generation <g>: the certificate that sets the earliest trusted_until a
switch could carry is serial <s> (key ID <k>, valid until <v>); the
earliest is <e>`, or `... the log records no certificate of this key;
the earliest is the floor`: read it before the next second ceremony.

The binding covers what the verified log records. It does not cover a
certificate signed with the old key outside the signer, a copy of the
state directory or of a key file taken before retire-key, or a restored
database from before the switch that is served while its backend holds
the old key again (next section). (Run in CI: TestSwitchTracer,
TestInstallPrevious, TestInstallBundlePreviousFlag, TestDrainBinding,
TestRetireKey, TestServeRefusesWhileBackendHoldsDrainingKey and
TestDoctorSwitch. UNVERIFIED on a real signer host.)

### Install a log-key change

A successor signed with `keyroster root sign --log-rotate` changes the log
key (docs/runbooks/ca-rotation.md, "Rotating the log key"). Its install
needs `--previous` as a switch does, with the same copy of the newest
saved export and the same three `install_previous_` refusals. One
transaction writes the bundle, its install entry, whose checkpoint the
old log key signs (the seal), and the new key's `log_key_handover` entry,
whose checkpoint the new key signs: all of it or nothing. The signer
signs with the new key from its next start. The refusals of a log-key
change, by name, and what to do:

- `bundle_key_unavailable`: at the install, the log key in force does not
  open in the backend, so the seal cannot be signed; at start, the ops or
  log key of the bundle in force does not open. For the log key in force there is no
  way out in this version: the signer can neither seal a change nor serve.
  Stop, keep the backend and the state directory as they are, and
  escalate (03-13d). Inside `install_previous_invalid`, the same name
  means that the earlier log key an export from before an earlier change
  needs does not open: use the newest saved export, taken after that
  change's seal.
- `rotated_key_unavailable`: the new log key does not open, or its
  checkpoint of the handover entry does not verify under the key the
  bundle names; nothing was written: a key that does not open is refused
  before the transaction starts, and a checkpoint that does not verify
  rolls it back. Check the backend. The bundle is burned: prepare again
  and repeat the ceremony.
- `log_key_not_newer`, at the install: the successor names a log key that
  is no stored log generation above the one in force, or one stored with
  another algorithm or custody. Nothing was written. The bundle is burned:
  prepare again on this signer and repeat the ceremony.

The log refusals of a log-key change, which every walk of the log applies
(at start, in doctor, and in install-bundle, prepare and retire-key):

- `log_ends_at_seal`: the latest checkpoint is the seal of a log-key
  change, which the install never leaves behind, because it commits the
  new key's entry in the same transaction.
- `logged_bundles_not_chained`: the trust bundles the log records are not
  a chain, each the successor of the one before.
- `log_key_not_newer`, in a walk: a logged bundle changes the log key to
  no higher log generation logged before it.

Their `log_key_not_newer` says `log state mismatch` and names a leaf; the
install's says `bundle refused`. Each of these three means that the
database was rewritten or cut. Stop, do not edit `signer.db`, and keep
the database as it is: copy the state directory aside before anything
else. Compare its audit log with the newest export kept off the box,
entry by entry, to see where they part, then restore from a backup taken after that export and after the install
of the last log-key change, as the restore section below says. A restore
of a backup from before a log-key change is not covered in this version:
stop and escalate (03-13d). There is no other way out of these in this
version; what a restore cannot repair is 03-13d's.

(Run in CI: TestLogKeyRotationInstall, TestLogKeyRotationRead,
TestLogWalkRules, TestInstallBundlePreviousSeals, TestDoctorLogKeyInForce
and, end to end with the real binaries, TestLogKeyRotation in the
`e2e-keyrotation` job. UNVERIFIED: a log-key change on a real signer host
and on the TPM and PIV backends.)

## Snapshot restore: check the clock first

Certificate serials are microsecond timestamps that only increase (CA-03),
so the signer fails closed when the wall clock is behind the last issued
serial (research Pitfall 9). A VM restored from a snapshot starts with the
snapshot's clock until NTP corrects it, and its database holds the
snapshot's high-water mark.

**Before starting a restored signer, check the clock.** The restore
procedure below holds the signer stopped until then:

```
timedatectl                                  # "System clock synchronized: yes"
runuser -u keyroster-signer -g keyroster-signer -G tss -- \
  keyroster-signer doctor --state-dir /var/lib/keyroster-signer
```

Start the signer only when `timedatectl` reports a synchronized clock and
`doctor` shows `OK clock`. `FAIL clock_regression` means the clock is still
behind the high-water mark: fix time synchronization first. Never move the
serial high-water mark down by hand.

A restore also brings back an older audit log. Certificates issued after
the snapshot are missing from it, while verifiers (and the bundle) may have
seen a longer log. Record every restore in the operations log.

Neither `doctor` nor `serve` can tell a restored database from a current
one: the whole file is consistent with itself. The same holds for a log
cut back together with its issuance rows and high-water mark, or cut back
by trailing entries that issue nothing (refusals, and trust bundle and
directory installs). Only an earlier export kept outside the signer shows
it: keep each export, and verify the next one with
`keyroster audit verify --previous <earlier export>`.

### A restore brings back the older trust bundle, policy and directory

> **Warning.** Restoring an older `signer.db` also restores the trust
> bundle, policy and directory it held. Admins removed since are accepted
> again, users disabled since can log in again, and credentials removed
> since work again. `serve` and `doctor` accept it, because the older state
> is exactly what the older log records. The same happens when someone
> with write access to `signer.db` cuts the log and those tables back to
> an earlier signed prefix. The keys come back with that bundle too. A
> restore from before a CA switch makes the old CA key the active key
> again ("Restore from before the last switch" below). A restore from
> before a log-key change makes the old log key the log key in force
> again, because it stays in the backend: nothing removes an earlier log
> key in this version. That restore is not covered in this version: stop
> and escalate (03-13d). UNVERIFIED: no test starts a signer on a
> database from before a log-key change. The ops key does not change in
> this version, so a restore cannot roll it back. Phase 4 makes
> `serve` refuse to start without a witnessed checkpoint at least as new
> as the local one; until then this check is the operator's.

Before starting the signer after a restore:

**Hold the signer and keyroster-server first.** A restored signer that
logs anything before step 1 exports its log (a request that reaches it,
or the refusal summary it writes when it stops after refusing one) forks
the log, and step 2 then ends the procedure. So hold both units with a
drop-in that makes every start fail, on the signer host that is to serve
the restored `signer.db`, before it is copied in (for a VM snapshot, the
current signer VM: see below). As root:

```
bash -eu -s keyroster-server keyroster-signer <<'EOF'
test "$#" -gt 0
for u in "$@"; do
  install -d -m 0755 "/etc/systemd/system/$u.service.d"
  printf '[Unit]\nAssertPathExists=/nonexistent-restore-hold\n' >"/etc/systemd/system/$u.service.d/restore-hold.conf"
done
systemctl daemon-reload
for u in "$@"; do
  systemctl stop "$u.service"
done
for u in "$@"; do
  test "$(systemctl show -p LoadState --value "$u.service")" = loaded
  systemctl show -p DropInPaths --value "$u.service" | grep -q "/$u.service.d/restore-hold.conf"
  if systemctl start "$u.service"; then
    systemctl stop "$u.service"
    echo "$u.service started: the hold is NOT in force" >&2
    exit 1
  fi
done
echo "held: $*"
EOF
```

Leave out `keyroster-server` where it is not installed. The drop-in
asserts a path that never exists, so every start of the unit fails
loudly, a start that keyroster-server's `Wants=` asks for included: each
`systemctl start` above prints `Assertion failed on job for ...`, which
is the hold working. (A `Condition` would skip the start silently;
`systemctl mask` does not work, because the units are files in
`/etc/systemd/system`.) The block writes both drop-ins and reloads
systemd before it stops the units, so that no new start succeeds after
the stop. A unit already waiting to restart after a crash (`activating`,
`auto-restart`) is not held by the drop-in and can still start before
the stop; the `systemctl stop` that follows stops it, and every start
after that fails. Only the last line's `held:` means the hold is in
force. Keep it until the release after step 2b.

**Keep keyroster-server's KRL copy, right after `held:`.** keyroster-server
keeps the last KRL it served in `/var/lib/keyroster-server/krl-served.json`
(see [server-install.md](server-install.md)). The hold stopped the server, so
the file holds the last KRL any host could have fetched from it, including
revocations made after your latest saved export. Step 2b imports it. Keep a
copy before anything else changes. As root, on the host where
keyroster-server runs:

```
bash -eu <<'EOF'
runuser -u keyroster-server -- test -d /var/lib/keyroster-server -a -x /var/lib/keyroster-server
test ! -e /root/recovery
install -d -m 0700 /root/recovery
listed=$(runuser -u keyroster-server -- find -H /var/lib/keyroster-server -maxdepth 1 -name krl-served.json -print)
if [ -n "$listed" ]; then
  runuser -u keyroster-server -- test -f /var/lib/keyroster-server/krl-served.json
  runuser -u keyroster-server -- head -c 5620745 /var/lib/keyroster-server/krl-served.json > /root/recovery/server-krl.json
  test -s /root/recovery/server-krl.json
  test "$(stat -c %s /root/recovery/server-krl.json)" -le 5620744
  echo "kept: /root/recovery/server-krl.json"
else
  echo "no server KRL copy: /var/lib/keyroster-server/krl-served.json does not exist"
fi
EOF
```

The block prints exactly one of two lines, and that line decides which form
of step 2b applies. Write it into the operations log.

- `kept: /root/recovery/server-krl.json`: the copy is kept, and step 2b
  passes it as `--krl`.
- `no server KRL copy: ...`: keyroster-server has served no KRL since it
  keeps copies (03-06b). Only after this line does step 2b leave `--krl`
  out.

**The copy is only as trustworthy as the keyroster-server account.**
Whoever controls that account can put an older genuine KRL into
`krl-served.json` before the capture (a direct write bypasses the server's
never-lower rule), or remove the file. Such a copy passes every check of
step 2b, and the revocations made after its version and after your latest
saved export would then be silently left out of the recovery. The
cross-check below compares the copy with the KRL the enrolled hosts
enforce (T-03-277). Run it before step 2b.

The block's rules:

- Root reads the server's file only as keyroster-server, and copies it only
  when that account sees a regular file (after following links) of at most
  5 620 744 bytes, the most `keyroster revoke recover` reads from a `--krl`
  file. A link still reaches any regular file that account can read. Root
  writes only its own directory, `/root/recovery`.
- Only a listing of the state directory that succeeded and does not name
  the file prints `no server KRL copy`. A listing that fails stops the
  block. The listing (`find -H`) follows the state directory when it is
  itself a link, for example to state kept on another disk, and follows
  no link inside it.
- The block stops when it ends without one of the two lines, and then it
  claims neither:
  - the server account cannot reach or list its state directory
    (keyroster-server is not installed on this host, or the directory is
    missing or unreadable);
  - `/root/recovery` exists from an earlier run (move it into the
    operations record first, then run the block again; never remove it);
  - the file is listed but is not a regular file (a link that leads
    nowhere or to a device, a FIFO), cannot be read, or is larger than
    5 620 744 bytes.

  Keep the hold and find out why, and escalate if you cannot. A file that
  the server account turns into a FIFO between the block's check and its
  copy makes the block wait instead: stop it with Ctrl-C, move
  `/root/recovery` into the operations record, and escalate.
- Where keyroster-server runs on another host, hold it there with the hold
  block (naming only `keyroster-server`), because the hold block holds only
  the units on the host where it runs. Then run this block there, and copy
  `/root/recovery/server-krl.json` to `/root/recovery/` on the signer host,
  into a directory of mode 0700 that only root can read. (UNVERIFIED: no
  test copies the file from another host.)
- Where no keyroster-server runs anywhere, the block stops at its first
  line. Keep the hold and escalate: this runbook covers only a signer
  behind keyroster-server.

Run in CI (`systemd-sandbox`, `test/systemd/smoke.sh`, 03-06c), with the
block verbatim:

- without the state directory: it stops and prints neither line;
- with the directory and no file: `no server KRL copy`;
- with the directory unreadable to the server account: it stops and prints
  neither line;
- over an existing `/root/recovery`: it stops;
- with the file a link that leads nowhere, a link to `/dev/zero`, a FIFO,
  a file of mode 000, or a file of 5 620 745 bytes: it stops, prints
  neither line and writes at most 5 620 745 bytes;
- with the state directory a link to a directory elsewhere: `kept:` when
  that directory holds a fixture file, with a copy equal to the fixture
  byte for byte; and, when that directory is unreadable to the server
  account, it stops and prints neither line;
- with a fixture file written as keyroster-server: `kept:`, with a copy
  equal to the fixture byte for byte.

UNVERIFIED on a real host, and a listing that fails on a disk error (CI
runs only an unreadable directory).

**Cross-check the copy against the hosts (T-03-277).** Hosts get a KRL
only through keyroster-server, which writes `krl-served.json` before it
serves a KRL (03-06b). So a host that enforces a newer KRL than the copy
proves that the copy was rolled back or removed. That is all a passing
cross-check proves: the copy is at least as new as the KRL every host you
checked enforces. It does not prove that the copy is the newest KRL the
signer published (see what it cannot catch, below). The hold keeps every
host where it is: no new KRL reaches a host until the release.

1. On at least one enrolled host, and preferably on every enrolled host
   you can reach, run as root:

   ```
   keyroster-agent krl-version
   ```

   It prints one line, `installed KRL version: <N>`, and changes nothing
   (it reads the agent's state and takes no lock). Write each host's name
   and number into the operations log.

2. As root, on the host that holds `/root/recovery`, run this block with
   every number from part 1 as its arguments:

   ```
   bash -eu -s <host KRL version> [<host KRL version> ...] <<'EOF'
   KEPT=/root/recovery/server-krl.json
   set -o pipefail
   stop() { echo "cross-check: $*" >&2; exit 1; }
   [ "$#" -gt 0 ] || stop "no host's installed KRL version given; run keyroster-agent krl-version on at least one enrolled host"
   v=0
   if [ -e "$KEPT" ]; then
     [ "$(wc -l <"$KEPT")" -eq 1 ] || stop "$KEPT is not one line"
     grep -Eqx '\{"krl":"[A-Za-z0-9+/=]+","manifest":"[A-Za-z0-9+/=]+","sig":"[A-Za-z0-9+/=]+"\}' "$KEPT" || stop "$KEPT is not a KRL document as keyroster-server writes it"
     v=$(cut -d'"' -f8 "$KEPT" | base64 -d | grep -o '"krl_version":[0-9]*' | cut -d: -f2) || stop "$KEPT has no KRL version"
   fi
   for n in "$v" "$@"; do
     case "$n" in '' | *[!0-9]* | 0?* | ???????????????????*) stop "'$n' is not a KRL version" ;; esac
   done
   for h in "$@"; do
     [ "$h" -le "$v" ] || stop "a host enforces KRL v$h, above v$v of the kept server copy: the copy was rolled back or removed. Keep the hold and escalate"
   done
   echo "cross-check passed: the kept server copy's KRL v$v is at least every host's installed KRL version ($*)"
   EOF
   ```

Only the last line's `cross-check passed:` lets step 2b run; write it into
the operations log. If the block stops, keep the hold and escalate. After
the capture block printed `no server KRL copy`, the copy counts as version
0, so any host that enforces a KRL stops the block: either the copy was
removed, or the server's state directory was lost with it, and either way
revocations after your latest saved export may be lost.

The cross-check cannot help where no host is enrolled, or where every host
you reach is under the same control as the keyroster-server account (it
could then set what `keyroster-agent krl-version` prints). Nor can it catch
a keyroster-server account that withheld KRLs from the hosts before it
rolled back its copy (PR #71 review F6): it served the hosts an older KRL,
or none, while the signer published newer ones, so every host enforces at
most that older version, and a copy rolled back to it passes. A passing
cross-check therefore never clears a suspected compromise of the server
host: escalate every restore after a suspected compromise of the server
host, whatever the cross-check prints.

Run in CI e2e: the block on fixture copies, with hosts above, equal to and
below the copy and with no copy (`TestRestoreCrossCheck`), and
`keyroster-agent krl-version` on an enrolled host against the server's own
`krl-served.json`, then against an older genuine copy, which stops the block
(`TestAgentEnrollEndToEnd`, 03-07). UNVERIFIED on a real host until 03-16.

**Keep users away until the pending disables at the end of step 3 have
been revoked again.** From the moment the restored signer starts again
until the pending disables at the end of step 3 have been revoked again,
it serves the restored, older directory, then the replayed versions: a
user disabled in a lost
version can log in again, and a role removed in a lost version grants
again. Keep keyroster-server unreachable to users for that time, for
example with a firewall rule that admits only the admin workstation; set
it before you release the hold. The admin's `keyroster directory install` goes through the
server, so stopping it is not an option. The rule also stops machines
from renewing their certificates, because the renew route is on the same
port. Keep it until the pending disables at the end of step 3 have been
revoked again. A pending disable counts as revoked again only once its
disable is installed and confirmed, one name at a time (step 3,
**Pending disables**); a re-run whose proposal is only written does not
count. (UNVERIFIED: no test blocks user access.)

**Taking a file backup of `signer.db`.** No other document describes
it, and keyroster-signer has no backup command. Copy `signer.db` and its
`-wal` and `-shm` files, those that exist, as one set, and only while
the signer is stopped and cannot start: run the hold block above, copy
the files into a directory of mode 0700 that only root can read, then
run step 2's release block below and start the signer again. A backup
restores nothing, so it needs neither the capture block nor step 2b. A copy of
a running signer's files is not a backup, because SQLite may write to
them during the copy. An online copy (SQLite's `.backup` command, or
`VACUUM INTO` on a read-only connection, run as keyroster-signer) needs
the `sqlite3` program, which this runbook does not install, and has not
been tried (UNVERIFIED). Keep backups, like saved exports, off the
signer VM's disk.

**From a file backup of `signer.db`:** with the hold in force, replace
`signer.db` and its `-wal` and `-shm` files together with those in the
backup directory `<backup>` (an absolute path). Files the backup does not
have are removed, or SQLite would replay the newer WAL onto the older
file. The block refuses unless the signer is `inactive` or `failed` (not
`activating`, which includes a pending restart), and it holds the state
directory's lock (`signer.lock`, which `serve`, `ca-init` and
`install-bundle` hold while they run) until it ends, so it refuses while
any of them runs, also one started outside systemd:

```
bash -eu -s <backup> <<'EOF'
S=/var/lib/keyroster-signer
test -e /etc/systemd/system/keyroster-signer.service.d/restore-hold.conf
st=$(systemctl show -p ActiveState --value keyroster-signer.service)
if [ "$st" != inactive ] && [ "$st" != failed ]; then
  echo "keyroster-signer.service is $st: hold it first" >&2
  exit 1
fi
exec 9<"$S/signer.lock"
if ! flock -n 9; then
  echo "$S is in use by another keyroster-signer process" >&2
  exit 1
fi
test -s "$1/signer.db"
rm -f "$S/restore-recovery-pending"
runuser -u keyroster-signer -- sh -c 'umask 077 && set -C && : >"$1"' sh "$S/restore-recovery-pending"
rm -f "$S/signer.db" "$S/signer.db-wal" "$S/signer.db-shm"
for f in signer.db signer.db-wal signer.db-shm; do
  if [ -e "$1/$f" ]; then
    runuser -u keyroster-signer -- sh -c 'umask 077 && set -C && cat >"$1"' sh "$S/$f" <"$1/$f"
  fi
done
echo "restored signer.db from $1"
EOF
```

The file-restore block also writes the marker `restore-recovery-pending`
in the state directory (03-12), after the lock check and before
`signer.db` is replaced. From then on `serve`, `ca-init`, `install-bundle`
and `ca-rotate prepare` refuse `restore_recovery_pending`, doctor reports
it as a FAIL, and `export-log` still works. The block creates the marker
and the restored files as keyroster-signer (`runuser`), and as root it
only removes entries in the state directory: keyroster-signer owns that
directory, so a root write there would follow any link that account
planted, while a write as keyroster-signer reaches only what that
account could write itself. A VM-snapshot restore that
never runs the block carries no marker, and nothing can detect that
locally: the hold-first rule above is the control there. After a restore,
a `<role>-g<N>.age` file in the state directory's `software` directory
that no generation row names (doctor warns `unrecorded_generation_file`)
is, when no prepare is running, normally a key from a prepare that the
restore lost: destroy it unless you placed it for a `--key` prepare, but
only once this restore has run to its end ("Restore from before the last
switch" included), because where it stops on a lost generation the file
may hold that generation's key, and never record a lost key with
`--key`. The same holds for a `<role>-g<N>.tpmkey` and `.auth` pair in
the `tpm` directory that no generation row names. (Run in CI: TestRestoreMarker,
TestRestoreRunbookChecks and the `systemd-sandbox` job, where smoke.sh
runs the block and the marker's lifecycle under the real units.)

**A backup older than this build.** This applies after the file-restore
block on every path: a file backup, a disk-only snapshot or a fresh VM. A
`signer.db` taken before the upgrade to 03-12 is at schema 5, and after
the file-restore block `export-log` and `doctor` refuse it (`has schema
version 5, this binary reads 6`), while every command that could migrate
it is refused by the marker: under the marker only `recover-revocations`
opens `signer.db` for writing. So, after the file-restore block, run
this as the signer's user:

```
runuser -u keyroster-signer -g keyroster-signer -G tss -- \
  keyroster-signer recover-revocations --state-dir /var/lib/keyroster-signer --migrate-only
```

It takes the one lock the marker does not refuse, applies the migration,
writes nothing else and keeps the marker. Then take the export of step 1
below and go on with the steps in their order. Never release the marker
to get past the schema refusal: that releases the hold without the
recovery, and the revocations that the restore lost come back. (Run in
CI: TestRestoreMarker/schema5_restore_migrates_under_marker and
TestRestoreMarker/migrate_only_writes_nothing_else; smoke.sh runs the
flag on the restored, already current, database under the real units.
UNVERIFIED: the migration of a real schema-5 backup on a signer host.)

**From a disk-only VM snapshot (Proxmox): never boot the snapshot.** A
signer VM booted from a rolled-back disk starts the signer and
keyroster-server before you can hold them. So do not roll back the
signer VM (that would also discard the current VM's disk, its saved
exports included), and never boot its snapshot or a copy of it. Take
the three files out of the snapshot's disk instead, and restore them on
the current signer VM as a file backup (UNVERIFIED: no step of this
paragraph has run, and none can run in CI):

- On the current signer VM, run the hold block and the capture block
  above, and set the firewall rule (above).
- On the Proxmox host, make a copy of only the signer VM's system disk
  as it was at the snapshot, with the storage's own tools (for example a
  ZFS clone of the disk's snapshot, or `qemu-img convert` of a qcow2
  disk's internal snapshot), and attach the copy to a helper VM (any
  Linux VM other than the signer VM, `<helper id>`) as an extra disk. Do
  not clone the whole signer VM with `qm clone <id>`: that also copies its
  vTPM state, which wraps the TPM backend's CA keys, into a second VM.
- In the helper VM, mount the copy's root file system read-only
  (`mount -o ro`) and copy `var/lib/keyroster-signer/signer.db` and its
  `-wal` and `-shm` files, those that exist, as one set, with their
  `sha256sum`. Mounting the copy on the Proxmox host itself also works
  for some storage types, but it makes the host's kernel parse a file
  system that the signer VM wrote; prefer the helper VM.
- An encrypted disk (LUKS) opens in the helper VM only with a passphrase
  or recovery key. If its only key is sealed to the signer VM's vTPM,
  nothing outside that VM can open it, and this restore is not possible:
  escalate.
- Copy the set to the current signer VM, into a new directory
  `<backup>` of mode 0700 owned by root, check the `sha256sum` values
  there, and run the file restore block above with that `<backup>`. Then
  delete the disk copy and the helper's copy of the files.
- Continue with step 1. The saved export of step 2 is the one kept on
  the current signer VM or off it, never one from the snapshot's disk.

**If the current signer VM cannot be used,** install a fresh signer VM
by this runbook, steps 1 to 3, and create the state directory of step 4,
but run neither `ca-init` nor `install-bundle` (step 6): the restored
`signer.db` brings the key records, the trust bundle and the policy of
the same genesis. Create the lock file as the signer's user
(`runuser -u keyroster-signer -- touch /var/lib/keyroster-signer/signer.lock`),
then hold, run the capture block on the host where keyroster-server runs,
take the three files out of the snapshot's disk as above, run the file
restore and continue with step 1. If keyroster-server ran on the old VM
and its state directory is lost with it, the capture block cannot keep
its copy, and step 2b then imports only the saved export: revocations
made after the latest saved export stay lost (T-03-207's remaining
residual). This works only where
the fresh signer reaches the same CA keys: `serve` opens every key by
its recorded fingerprint, so it needs the same HSM or keys behind the
agent backend, or for the software backend its `software` directory
taken from the snapshot's disk with the three files. Keys in a TPM
cannot leave the old VM's TPM, so for the TPM backend it is not
possible. If it is not possible, or `serve` or
step 2 refuses, escalate. (UNVERIFIED: no part of this has run.)

A `signer.db` from a snapshot or a backup older than this build is at
schema 5, so on the snapshot and fresh-VM paths too, after the file
restore and before step 1, run the `--migrate-only` command of the
paragraph "A backup older than this build" above. (UNVERIFIED on the
homelab signer.)

**A VM snapshot with RAM is not supported for the signer VM.** Never
resume one: the signer process would run on from the snapshot's memory
and can log entries (for example a refusal summary it was holding)
before any hold. This runbook does not cover taking the disk out of one
either; escalate. Take disk-only snapshots of the signer VM.

If the signer logged entries after the restore anyway, step 2 shows the
fork and you stop and escalate: that stays the rule whenever step 2
detects a fork. Phase 4's witnessed checkpoint removes the problem
structurally (see the warning above).

1. With the hold in force, export the restored log:

   ```
   runuser -u keyroster-signer -g keyroster-signer -G tss -- \
     keyroster-signer export-log --state-dir /var/lib/keyroster-signer --out /tmp/restored.jsonl
   ```

2. Verify the restored export on its own first:

   ```
   keyroster audit verify --pin SHA256:<A from paper> --pin SHA256:<B from paper> --threshold 1 --installation-id <installation id> \
     /tmp/restored.jsonl
   ```

   It must pass. If it fails, do not compare it with anything and read
   nothing from it: stop there, keep the signer stopped, record the result
   in the operations log, and escalate; this runbook does not cover that
   case. Keep the hold in force. The comparisons and the `grep` commands below read the restored
   export's fields as well as the saved export's, and only this command
   checks every entry of the restored export.

   Then compare it with the latest export you kept from before the
   restore. That saved export must come from storage that no restore
   rolled back: the current signer VM's own disk, or a copy kept off the
   signer VM. Never take it from a snapshot's disk or from the backup you
   restored: an export from there is as old as the restored log, and the
   comparison would show nothing lost.

   ```
   keyroster audit verify --pin SHA256:<A from paper> --pin SHA256:<B from paper> --threshold 1 --installation-id <installation id> \
     --previous /root/latest-saved.jsonl /tmp/restored.jsonl
   ```

   A restored log that is older than the saved one is reported as shrunk
   (`log shrank`) or rewritten. Since plan 02-04, `audit verify` verifies
   logs that contain `directory_install` and `login_issue` entries, and
   `audit verify` checks revoke and krl_publish entries since 03-03 (the
   signer writes them since plan 03-01); an older `audit verify` binary
   refuses them, so use a current one. A binary built between plans 02-01
   and 02-04, or before plan 03-03 for a log with a `revoke` or
   `krl_publish` entry, says "not verifiable by this version", which is
   not a sign of tampering. A Phase 1 binary usually stops earlier, at the
   bundle whose policy added the WebAuthn RP (`json: unknown field
   "webauthn"`), which is not a sign of tampering either; see the
   compatibility note in
   [root-ceremony.md](root-ceremony.md#change-the-policy-successor-policy-for-example-add-the-webauthn-rp).
   `TestAuditLoginAcrossPolicyChange` (e2e) runs this command on two
   exports of a signer with a directory and login certificates: the later
   export verifies with `--previous` set to the earlier one, and the
   earlier export is refused as `log shrank` with `--previous` set to the
   later one. That is two exports of one live signer, not a restored
   database.

   If it passes, the restored log extends the saved one: the restore took
   back nothing that the saved export records, and there is nothing in it
   to compare or replay. Run step 2b all the same: a revocation made after
   the saved export is in neither file.

   If it fails, whatever it reports (`log shrank`, `log rewritten` or
   another refusal), verify the saved export itself, and that the restored
   log is a prefix of it, before you read anything from the saved export:

   ```
   keyroster audit verify --pin SHA256:<A from paper> --pin SHA256:<B from paper> --threshold 1 --installation-id <installation id> \
     /root/latest-saved.jsonl
   keyroster audit verify --pin SHA256:<A from paper> --pin SHA256:<B from paper> --threshold 1 --installation-id <installation id> \
     --previous /tmp/restored.jsonl /root/latest-saved.jsonl
   ```

   Both must pass. If either fails, do not use the saved export at all:
   not for the counts below, and not for step 3's list and proposals. Stop
   there, keep the signer stopped, record both results in the operations
   log, and escalate; this runbook does not cover that case. The second
   command also fails when the restored signer logged entries after the
   restore, which the hold is there to prevent: the restored log is then
   no prefix of the saved one, and its lost entries cannot be told apart
   this way. The command above does not do
   these checks: it verifies the restored export (which the standalone
   command above has already checked; `log shrank` and `log rewritten` are
   reported only after it did) and reads only the last checkpoint of the
   saved one, and what it reports looks the same for a
   log that was cut back as for one that was cut back and rewritten. The
   first command checks every entry of the saved export, including the
   decoded fields that the `grep` commands below and in step 3 read (see
   "What makes the replay safe" in step 3), so the counts, the list and
   the bytes they give are the ones the signer logged. The second proves
   that the restored log is a prefix of the saved one, so the lost entries
   are exactly the saved export's entries after it.

   Once both pass, compare the versions by hand, in both files, to see
   what the restore took back:

   ```
   grep -o '"bundle_version":[0-9]*' /root/latest-saved.jsonl | tail -n 1
   grep -o '"bundle_version":[0-9]*' /tmp/restored.jsonl | tail -n 1
   grep -c '"kind":"directory_install"' /root/latest-saved.jsonl
   grep -c '"kind":"directory_install"' /tmp/restored.jsonl
   ```

   The first pair is the installed trust bundle version. The second pair
   counts directory installs, which is the installed directory version
   (each install is the next version, starting at 1). If the restored
   numbers are lower, the restore reinstated an older bundle or directory.
   `doctor` also prints the restored bundle version (`OK bundle`).

   Then count the revocations in both verified exports:

   ```
   grep -c '"kind":"revoke"' /root/latest-saved.jsonl
   grep -c '"kind":"revoke"' /tmp/restored.jsonl
   ```

   Record both counts in the operations log. Whatever they show, recover
   in step 2b before you release the hold. The restored log is a prefix of
   the saved one (the second check above), so the difference is exactly
   the number of lost revoke entries. The count reads only the `"kind":`
   key, which `audit verify` binds once per line to the entry's own kind.
   It cannot see a revocation made after the latest saved export (T-03-207),
   which only keyroster-server's copy holds.

   So take a saved export after every revocation (see
   [revoke.md](revoke.md#7-the-audit-log-after-a-revocation)). The recovery
   also imports keyroster-server's copy, kept by the capture block, which
   covers the revocations after the latest saved export while that
   server's state directory survives the restore. When the server's state
   directory is lost with the restore, only the saved export is imported,
   and revocations after it stay lost.

   `<installation id>` in this section's audit verify commands is the ID
   on the ceremony transcript's Installation ID line (03-14c). On an
   installation whose trust bundle names no installation ID (pre-D-04;
   the homelab until 03-15), leave out `--installation-id`, and audit
   verify prints `installation id: none`. If audit verify refuses an
   entry ahead of the clock here, keep the hold and do not release it
   before this machine's clock passes the time the message names;
   escalate unless the signer's journal shows a clock episode. (Run in
   CI: TestAuditVerifyInstallation, TestAuditVerifyClock and
   TestRestoreRunbookChecks (e2e). UNVERIFIED in a real restore, and on
   the homelab until 03-15.)

   **2b. Recover the revocations the restore lost (every restore, before
   the release).** Run it after every restore, whatever the counts above
   show, and with the hold in force, and only after the cross-check of the
   server copy against the hosts printed `cross-check passed:` (T-03-277).
   The restored signer's first KRL after the restore must be the
   recovery's, and it lists every revocation that either import holds. Every lost user certificate is revoked too. Lost
   host and machine certificates are listed, and are revoked only when the
   admin names them (the owner's answer `revoke-users-list-others`,
   03-06b). Run the five parts in this order:

   1. **Check the clock, under the hold, before the recovery.** The
      recovery publishes a KRL whose version comes from the signer's
      clock, and that version must be above every KRL version it imports.
      As root:

      ```
      timedatectl                                  # "System clock synchronized: yes"
      runuser -u keyroster-signer -g keyroster-signer -G tss -- \
        keyroster-signer doctor --state-dir /var/lib/keyroster-signer
      ```

      Go on only when `timedatectl` reports a synchronized clock and
      `doctor` shows `OK clock`, as in [Snapshot restore: check the clock
      first](#snapshot-restore-check-the-clock-first).

      With the restore marker present (03-12), `doctor` prints
      `FAIL restore_recovery_pending` and exits 1 here, and that is
      expected until the recovery or the release; the line this step
      reads is `OK clock`, and a FAIL for any other reason is not
      expected. (Run in CI: TestRestoreRunbookChecks. UNVERIFIED on the
      homelab signer.)

   2. **Copy the inputs to the admin.** An admin account (section 8, for
      example `alice`, with her own ssh-agent and `keyroster` config) signs
      the recovery. It must be an admin of the **restored** policy: a
      policy restored older can lack admins added since. Root must not
      create, change or write a path the admin can write (step 3 below
      explains why). So the block writes as the admin with `runuser`, and
      root reads only its own files and passes their bytes on standard
      input. As root, with `<admin>` that account:

      ```
      bash -eu -s <admin> <<'EOF'
      A=$1
      H=$(getent passwd "$A" | cut -d: -f6)
      test -n "$H"
      test -d /root/recovery
      runuser -u "$A" -- sh -c 'umask 077 && mkdir -m 0700 "$1"' sh "$H/recovery-in"
      copy_in() {
        runuser -u "$A" -- sh -c 'umask 077 && set -C && cat >"$1" && chmod 0600 "$1"' sh "$H/recovery-in/$1" <"$2"
      }
      copy_in restored.jsonl /tmp/restored.jsonl
      copy_in latest-saved.jsonl /root/latest-saved.jsonl
      files="restored.jsonl latest-saved.jsonl"
      if [ -e /root/recovery/server-krl.json ]; then
        copy_in server-krl.json /root/recovery/server-krl.json
        files="$files server-krl.json"
      fi
      echo "copied $files to $H/recovery-in for $A"
      EOF
      ```

      Only the last line's `copied` means the files are there. It names
      `server-krl.json` exactly when the capture block printed `kept:`.
      `mkdir` refuses a name that exists, a planted link included, and
      root does not remove it. The admin removes it, or you ask them which
      name is free and use that one.

   3. **The admin signs the recovery.** In their own session, with their
      ssh-agent and `keyroster` config, and with the directory the copy
      printed:

      ```
      keyroster revoke recover --restored /home/<admin>/recovery-in/restored.jsonl \
        --saved /home/<admin>/recovery-in/latest-saved.jsonl \
        --krl /home/<admin>/recovery-in/server-krl.json \
        --out /home/<admin>/recovery-in/recovery.bin
      ```

      Leave out `--krl ...` only when the capture block printed `no server
      KRL copy`. When it printed `kept:`, the summary must list the server
      copy among the imports, as a line that starts `import:
      /home/<admin>/recovery-in/server-krl.json: KRL v`. That line ends
      with the KRL's counts or, when the copy is the saved export's last
      KRL, with `same as saved export, log entry <n>, imported once`. If no
      such line is there, answer `n` and run the command again with
      `--krl`. Root's release check in part 5 checks the same again.

      Read the summary before you answer `y` at `Sign this recovery?
      [y/N]`:

      - `installation:` names the installation.
      - `restored log:` gives both logs' sizes.
      - Each `import:` line names a KRL and its version. A line that ends
        `same as ..., imported once` names an input identical to an
        earlier one, which the request carries once.
      - `lost certificate: ... : revoke` lines name the lost user
        certificates, which are always revoked.
      - `lost probe certificates revoked: <n> (...)` counts the lost probe
        certificates (ca `machine`, subject `probe.<host>`), which have
        `revoke` lines too. The recovery revokes every lost probe
        certificate, positive and negative alike, because nothing in a
        probe certificate says which it was, and a lost negative left out
        of the KRL would let sshd accept it. A host whose positive probe
        certificate was revoked finds it in the KRL (`positive_in_krl`)
        and asks the signer for a new pair. Until that pair is issued,
        additions of access on that host wait, up to about two hours
        (03-10d).
      - `lost certificate: ... : keep; public key ...` lines name lost host
        and machine certificates. Each of these lines prints the
        certificate's public key. Revoke one now by adding `--revoke-lost
        SERIAL` (repeatable) and running the command again, or later with
        `keyroster revoke key` and that public key (see
        [revoke.md](revoke.md#7-the-audit-log-after-a-revocation)).
        Name with `--revoke-lost SERIAL` every lost certificate of a
        machine or host whose disable is still pending (a proposal not yet
        installed): the recovery otherwise keeps it live (revoke.md,
        section 7). The recovery summary names each lost certificate's
        subject and key (`lost certificate: serial S, ROLE, subject NAME,
        key ...`), so match it by subject against the pending disables.
      - `lost certificates expired before this request, not carried: <n>`
        counts the lost host and machine certificates that had expired.

      The command ends `wrote the signed recovery request to
      /home/<admin>/recovery-in/recovery.bin`.

      Since 03-14c, recover also checks the installation and the clock
      (F06, F10). It refuses a restored export of another installation
      than your config pins, or than `--installation-id` gives, and a
      config pin and an `--installation-id` that differ
      (`recovery_installation_other`: escalate, do not release the hold).
      It refuses on a config that pins no installation while the export
      names one (`recovery_installation_not_pinned`). Then keep the hold
      and run the same command again with `--installation-id <ID>`, the
      ID on the ceremony transcript's Installation ID line. If that ID is
      not the one the refusal names, escalate; do not release the hold.
      `keyroster init` cannot pin it now, because it needs the server and
      its signer, which the hold stops. `--installation-id` checks this
      run only and is never written to your config, so once the hold is
      released and the server answers, pin the installation:
      `keyroster init --force --server <URL> --tls-pin <pin> --root-pin <fp> [--root-pin ...] --threshold <n> --user <name> [--admin-key <your admin key>]`.
      It refuses an export dated ahead of the clock
      (`recovery_clock_ahead`: keep the hold; if the signer's journal
      shows a clock episode, wait until this machine's clock passes the
      time named and run recover again; otherwise escalate). (Run in CI:
      TestRevokeRecover, its `--installation-id` cases
      flag_pins_unpinned_config, flag_other_installation_refused,
      flag_conflicts_config_refused, flag_malformed_refused and
      flag_id_less_exports_refused, and unpinned_config_refused.
      UNVERIFIED in a real restore.)

   4. **Read the request back.** As root:

      ```
      bash -eu -s <admin> <<'EOF'
      H=$(getent passwd "$1" | cut -d: -f6)
      test -n "$H"
      if [ -e /root/recovery/recovery.bin ]; then
        echo "/root/recovery/recovery.bin exists: move the refused request aside first (step 2b)" >&2
        exit 1
      fi
      runuser -u "$1" -- test -f "$H/recovery-in/recovery.bin"
      runuser -u "$1" -- head -c 9470227 "$H/recovery-in/recovery.bin" > /root/recovery/recovery.bin
      test -s /root/recovery/recovery.bin
      test "$(stat -c %s /root/recovery/recovery.bin)" -le 9470226
      echo "read the recovery request back to /root/recovery/recovery.bin"
      EOF
      ```

      Root reads the admin's file only as the admin, and copies it only
      when that account sees a regular file (after following links) of at
      most 9 470 226 bytes, the most `recover-revocations` reads. Root
      writes only its own directory. Only the last line's `read the
      recovery request back` means the copy is there. The block stops when
      the admin's file is not a regular file (a link that leads nowhere or
      to a device, a FIFO), cannot be read, or is larger, and it stops with
      a reason when `/root/recovery/recovery.bin` exists from an earlier
      read-back: move that file aside first, with the block below the
      refusals. A file the admin turns into a FIFO between the check and
      the copy makes the block wait instead: stop it with Ctrl-C, move the
      partial file aside the same way, and escalate.

   5. **Apply it under the hold.** As root:

      ```
      runuser -u keyroster-signer -g keyroster-signer -G tss -- \
        keyroster-signer recover-revocations --state-dir /var/lib/keyroster-signer < /root/recovery/recovery.bin
      ```

      It takes the state directory's lock, runs every start-up check of
      the signer and applies the request in one transaction. It writes
      one `revocation_recovery` entry and publishes one KRL, and it never
      serves. It prints `recovered: <n> entries from <n> imported KRLs, <n>
      lost certificates revoked, <n> kept; KRL v<v> (log entries <i>,
      <j>)`: write that line into the operations log. Then export the log
      again and verify it, on its own pins and as an extension of the
      restored log:

      ```
      runuser -u keyroster-signer -g keyroster-signer -G tss -- \
        keyroster-signer export-log --state-dir /var/lib/keyroster-signer --out /tmp/recovered.jsonl
      ```

      ```
      keyroster audit verify --pin SHA256:<A from paper> --pin SHA256:<B from paper> --threshold 1 --installation-id <installation id> \
        /tmp/recovered.jsonl
      keyroster audit verify --pin SHA256:<A from paper> --pin SHA256:<B from paper> --threshold 1 --installation-id <installation id> \
        --previous /tmp/restored.jsonl /tmp/recovered.jsonl
      ```

      Both verifies must pass. Then, as root, run the release check:

      ```
      bash -eu <<'EOF'
      RESTORED=/tmp/restored.jsonl
      RECOVERED=/tmp/recovered.jsonl
      KEPT=/root/recovery/server-krl.json
      set -o pipefail
      stop() { echo "release check: $*" >&2; exit 1; }
      test -s "$RESTORED"
      test -s "$RECOVERED"
      n=$(($(wc -l <"$RESTORED") - 1))
      [ "$(wc -l <"$RECOVERED")" -eq $((n + 3)) ] || stop "$RECOVERED does not hold exactly two entries after the $n of $RESTORED"
      [ "$(sed -n "$((n + 1))p" "$RECOVERED" | grep -c "^{\"index\":$n,.*\"kind\":\"revocation_recovery\"")" = 1 ] || stop "entry $n is not a revocation_recovery"
      [ "$(sed -n "$((n + 2))p" "$RECOVERED" | grep -c "^{\"index\":$((n + 1)),.*\"kind\":\"krl_publish\"")" = 1 ] || stop "entry $((n + 1)) is not a krl_publish"
      imported=$(sed -n "$((n + 1))p" "$RECOVERED" | grep -o '"import_krl_versions":\[[0-9,]*\]' | tr -dc '0-9,') || stop "entry $n names no imported KRL versions"
      if [ -e "$KEPT" ]; then
        [ "$(wc -l <"$KEPT")" -eq 1 ] || stop "$KEPT is not one line"
        grep -Eqx '\{"krl":"[A-Za-z0-9+/=]+","manifest":"[A-Za-z0-9+/=]+","sig":"[A-Za-z0-9+/=]+"\}' "$KEPT" || stop "$KEPT is not a KRL document as keyroster-server writes it"
        v=$(cut -d'"' -f8 "$KEPT" | base64 -d | grep -o '"krl_version":[0-9]*' | cut -d: -f2) || stop "$KEPT has no KRL version"
        case "$v" in '' | *[!0-9]*) stop "$KEPT has no single KRL version" ;; esac
        printf '%s\n' "$imported" | tr , '\n' | grep -x "$v" >/dev/null || stop "the recovery did not import the kept server copy, KRL v$v (it imported KRL versions [$imported])"
        echo "release check passed: entries $n (revocation_recovery) and $((n + 1)) (krl_publish), imported KRL versions [$imported], the kept server copy's v$v among them"
      else
        echo "release check passed: entries $n (revocation_recovery) and $((n + 1)) (krl_publish), imported KRL versions [$imported], no server KRL copy kept"
      fi
      EOF
      ```

      Only the last line's `release check passed:` counts, and its two
      entries must be the `log entries <i>, <j>` of the `recovered:` line.
      The check reads only what the two verifies bound: an export holds
      its entries one per line, indices in order, and a checkpoint line
      last; and the `"kind":` key of every line, and on a
      `revocation_recovery` line the `"import_krl_versions":` key, occur
      once each with the leaf's own value. So it passes only when this
      recovery appended exactly its two entries to the restored log (a
      restored log that already holds a recovery from an earlier restore
      included) and, after `kept:`, when the recovery imported the kept
      copy's KRL version, also where that version came in through the
      saved export. It reads the kept copy only in the form keyroster-server
      writes it: one line holding the document's three fields. If either
      verify fails or the release check stops, keep the hold and escalate.

      If either verify refuses an entry ahead of the clock (03-14c), keep
      the hold and do not release it before this machine's clock passes
      the time the message names; escalate unless the signer's journal
      shows a clock episode. (Run in CI: TestAuditVerifyClock.
      UNVERIFIED in a real restore.)

   **The restore marker's release (03-12).** A successful
   `recover-revocations` removes the marker and says so, with a
   `restore-recovery-pending removed:` line on stderr and the same line in
   the journal; a refusal leaves it. After `nothing to recover`, release
   the marker with this command, run as the signer's user:

   ```
   runuser -u keyroster-signer -g keyroster-signer -- \
     keyroster-signer recover-revocations --state-dir /var/lib/keyroster-signer --no-recovery-needed
   ```

   Clear the marker before the hold is released: a start under it is
   refused, and the unit then restarts in a loop. A release is recorded on
   stderr and in the journal, and in no audit-log entry. Read the journal
   with `journalctl -t keyroster-signer _UID=<the signer user's uid>`:
   the identifier is set by the sender and any local user can write to the
   journal socket, so an entry from another `_UID` is not a release.
   `--no-recovery-needed` is a local release that nothing authenticates: it
   does not check this step's precondition (no server KRL copy), anyone
   who can run commands as the signer's user or as root can run it, and a
   release without a recovery is visible only in the journal. The marker
   guards against operator error, not against a local actor. (Run in CI:
   TestRestoreMarker, the journal entry included,
   TestRestoreRecoversLostRevocations, a real recovery under the marker in
   the e2e lanes, and smoke.sh. UNVERIFIED on the homelab signer: a real
   recovery that carries a certificate in this flow, and the journal
   entry.)

   **The refusals and outcomes of step 2b, and what to do.** Both commands
   exit 1 on a refusal and write nothing. `keyroster revoke recover`
   prints `keyroster revoke: refused (<name>): <reason>`, and
   `recover-revocations` prints `refused: <name>: <reason>`. Keep the hold
   for every one of them:

   - `nothing to recover` (from `keyroster revoke recover`, exit 0, no
     file written): neither export's trust bundle has an installation ID
     and no `--krl` was given, so no KRL was ever published, and there is
     no recovery to apply. Release the hold only when the capture block
     printed `no server KRL copy`. After `kept:`, a `nothing to recover`
     keeps the hold: the server copy was left out. Run the command again
     with `--krl`, which then refuses `recovery_installation_lost`, and
     escalate.
   - `recovery_installation_lost`: the restored trust bundle has no
     installation ID, but the saved export's bundle has one, or a server
     copy was given. A lost bundle added the installation ID, or the
     server copy proves that a KRL was published under one. Escalate.
     (UNVERIFIED: no restore of such a bundle has run.)
   - `recovery_fork`: neither export extends the other. Escalate, as for
     a fork in step 2.
   - `... does not verify on your trust pins: ...`: an export does not
     verify on the admin's pins. Escalate, as in step 2.
   - `--out ... exists`: an earlier attempt left `recovery.bin`. Ask the
     admin to move it aside, then run the command again.
   - `recovery_import_invalid`: a `--krl` file that is not a KRL
     document, or an import that does not verify under the restored bundle
     and its installation ID. Check that `server-krl.json` is the file
     the capture block kept. If it is, escalate. An import signed under
     another ops key is possible only after 03-13c rotates the ops key, and
     a certificate that only a lost bundle's CA generation names
     (`recovery_certificate_invalid`) is possible only after a CA rotation
     has installed a bundle that the restored database lacks. The
     lost-bundle and lost-generation cases are 03-13d's, with a scoped
     exception to the restore marker; a lost installation ID is
     the remedy of `recovery_installation_not_pinned` above
     (`--installation-id`), not a re-init (UNVERIFIED).
   - `recovery_revoke_lost_unknown`: `--revoke-lost` named a serial that
     is not a lost host or machine certificate. Correct the serial from
     the summary.
   - `recovery_too_large`: the live revocations do not fit in one recovery
     (about 80 000 serials under a P-256 CA and 128 000 under Ed25519,
     T-03-269). Escalate.
   - `the state directory is in use by another keyroster-signer process
     ...` (from `recover-revocations`): something else holds the state
     directory's lock. Find it (the hold must keep the unit stopped), then
     run the same line again.
   - `recovery_version_not_above_import`: the signer's clock is not yet
     past the newest imported version (T-03-208). Wait the seconds the
     reason names, then run the same line again with the same file.
   - `recovery_evidence_invalid`: the admin who signed is not an admin of
     the restored policy. Move the refused request aside (below), and have
     one who is make and sign it again, from part 2 on, which copies the
     inputs to that admin. Escalate when there is none (T-03-276).
   - `recovery_log_mismatch`: the request was made for another log state.
     Either the restored signer logged something after the export of step
     1, or the recovery already ran. If an earlier run of this file
     printed `recovered:`, the recovery is done: go on with its export.
     Otherwise stop and escalate, as for a fork.
   - `recovery_malformed`, `recovery_installation_mismatch`,
     `duplicate_request`, `recovery_certificate_not_lost`,
     `recovery_certificate_expired`, `recovery_user_certificate_kept` or
     `recovery_probe_certificate_kept`:
     the file is not the request this runbook's `keyroster revoke recover`
     wrote for this restore. Move the refused request aside (below), make
     it again from part 3 on with a current binary, and escalate if the
     refusal repeats.
   - `unavailable: ...` (`krl_no_installation_id`, `ops_key_unavailable`,
     `trust_changed`): the signer cannot sign now. Escalate.

   **Move a refused request aside** before you read a new one back. As
   root:

   ```
   bash -eu <<'EOF'
   test -f /root/recovery/recovery.bin
   d=/root/recovery/refused-$(date -u +%Y%m%dT%H%M%SZ)
   mkdir -m 0700 "$d"
   mv /root/recovery/recovery.bin "$d/recovery.bin"
   echo "moved the refused request to $d/recovery.bin"
   EOF
   ```

   Write its last line into the operations log. The refused request stays
   in `/root/recovery` as part of the operations record. Never delete it,
   and never remove `/root/recovery`, which holds the kept server copy.
   The admin moves their own `recovery.bin` aside too (see `--out ...
   exists` above). Part 4 then reads the new request back.

   **Release the hold** only after step 2b, in one of two cases:

   - the recovery's two `audit verify` runs passed and the release check
     printed `release check passed:`;
   - `keyroster revoke recover` printed `nothing to recover` after the
     capture block printed `no server KRL copy`.

   No restored signer starts before that, so none publishes a KRL that
   lacks a lost revocation. The clock was checked in step 2b. Make sure
   the firewall rule keeps users away, and then, as root:

   ```
   bash -eu -s keyroster-server keyroster-signer <<'EOF'
   test "$#" -gt 0
   for u in "$@"; do
     rm "/etc/systemd/system/$u.service.d/restore-hold.conf"
   done
   systemctl daemon-reload
   for u in "$@"; do
     if systemctl is-failed --quiet "$u.service"; then systemctl reset-failed "$u.service"; fi
   done
   echo "released: $*"
   EOF
   systemctl start keyroster-signer.service keyroster-server.service
   ```

   Name the same units as for the hold. Where keyroster-server runs on
   another host, the release on the signer host names only
   `keyroster-signer` and starts only `keyroster-signer.service`. Then, as
   root on the server's host, run the release block naming only
   `keyroster-server`, and start `keyroster-server.service` there.
   (UNVERIFIED: no test releases a server held on another host.) The
   release resets a unit that had failed before the hold, for example a
   signer that crash-looped on a damaged database until systemd's start
   limit stopped it: without the reset, systemd refuses its start until
   the limit's 10 minutes have passed.

3. Reinstall what the restore lost, with the same bytes as before and
   before anyone installs anything new. Install the exact versions that
   were lost: a different version 2 built on the restored version 1 is
   accepted too, and the disablements of the lost version are then gone
   for good.

   Keep users away until the pending disables below have been revoked
   again (the firewall rule set before step 1): each installed and
   confirmed, as **Pending disables** below says.

   **Enrolled hosts and a re-made version (owner decision D-R2, PR #71).**
   An enrolled host whose agent already accepted a lost version refuses a
   *different* version with that number, and every version built on it:
   its applier reports `directory_not_verified` ("does not chain") on
   every run. Its KRLs keep applying (the applier verifies them against
   the bundle it accepted and installs them alone), but its principals
   stay at the lost version until it is re-bootstrapped.

   - **Escalate before you install a lost version differently, or a
     different version with a lost number, while any host is enrolled.**
     Replaying the exact bytes from the saved export (below) needs none of
     this: a host that saw the lost version accepts the same bytes as a
     no-op.
   - **Which hosts saw a lost version.** On each enrolled host, as root,
     `/var/lib/keyroster-agent/outbox/accepted.json` names, per kind, the
     bundle and directory version the agent accepted or, when higher, the
     version it verified but could not apply (its unapplied record,
     03-08j). Either way the host refuses a different version with that
     number.

     A host's `accepted.json` reports `directory` 0 on purpose while the
     directory it chains from is not authorized by the policy it is under
     (03-08f). That directory is the recorded one when the host holds a
     record, otherwise the accepted one. The fetcher then asks for the
     server's current directory, and `last_apply` usually names
     `directory_not_authorized`, or a refusal of the recorded state such as
     `ca_line_rejected`. The directory version the host actually holds is
     then named in `last_apply`'s error text, or is `directory.version` in
     `/var/lib/keyroster-agent/outbox/status.json` (the DIRECTORY column of
     `keyroster host status`). Use that version, not 0, to decide whether
     the host saw a lost directory. A host that holds a lost directory
     version, and is offered the re-made version with that number as its
     newest, reports `directory_fork`. Run in CI
     (`lagging_host_admin_removed_principals_dropped`,
     `recorded_bundle_over_unauthorized_directory_reports_directory_0`,
     `same_version_other_bytes_refused_as_fork`, 03-08f); UNVERIFIED on the
     homelab.

     A host whose `directory` is above the restored signer's
     directory version saw a lost directory. A host whose `bundle` is above
     the restored signer's bundle version saw a lost bundle: compare it
     with the restored signer's bundle version as you noted it at restore
     time, before anything new was installed. If that bundle is only
     recorded (`accepted.json`'s bundle is above the restored signer's
     bundle version, while `bundle.version` in
     `/var/lib/keyroster-agent/outbox/status.json`, the accepted one, is
     not), clear the record and the lost bundle together, as root on the
     host. `keyroster host status` flagging the host `diverged` is a second
     signal, not the trigger: it shows while the server's current bundle
     is below the recorded one, or at its number with other bytes. A
     status whose record carries no SHA-256 (the field is optional) is
     judged by the number only, so its flag goes once a re-made version
     reaches the recorded number. The steps:
     1. Read the host's accepted bundle version: `bundle.version` in
        `/var/lib/keyroster-agent/outbox/status.json` (the BUNDLE column
        of `keyroster host status`). `accepted.json` is no guide here: it
        names the recorded version.
     2. List `/var/lib/keyroster-agent/spool/` (`sudo ls`) and remove
        (`sudo rm`) every `bundle-N.json`, `bundle-N.json.sigs` and
        `bundle-N.policy.sigs` whose N is above that accepted version. Leave the other files alone. Do
        this before step 3: an apply that runs between the two steps then
        finds no lost bundle to record again.
     3. `sudo rm /var/lib/keyroster-agent/unapplied.json`.
     4. Wait for the fetcher's next poll (60 s): the running service
        applies the re-made chain it brings from the accepted bundle. Or
        run `sudo keyroster-agent apply --once` after that poll. An apply
        in between can report `bundle_older`, `bundle_chain_gap` or
        `bundle_not_verified`; its KRL still lands.

     Removing only the record does not converge: the spool still holds the
     lost bundle, so the next apply verifies it, refuses it and records it
     again, and the fetcher never asks for the re-made version with that
     number; if the lost bundle has since become applicable, the host
     installs it instead. Escalate only if the accepted bundle itself was
     lost, because `reset-directory` re-bootstraps the directory only. For
     a lost directory, reset the directory as below. A host you cannot
     reach must be assumed to have seen both. Run in CI (03-08j):
     `fork_after_the_record_refused`, `fetcher_cursor_follows_the_record`,
     and for the remedy `removed_record_takes_the_remade_bundle_chain` (a
     recorded bundle 2 that a restore lost, re-made up to 2' and up to 3',
     with the spool as the fetcher leaves it: removing only the record
     brings the lost bundle back or fails to chain; an apply between steps
     2 and 3 records nothing; the full remedy and a fetch from the accepted
     bundle install the re-made chain).
     UNVERIFIED: that the fetcher then asks from the accepted bundle and
     brings the re-made versions is reasoned from its cursor (the lower of
     `accepted.json` and the spool's newest version), not run with a real
     fetcher; that a lost policy file left in the spool is harmless (the
     applier finds a bundle's policy by its SHA-256) is reasoned, not run;
     and no test runs an actual signer restore on a real host.
   - **Re-bootstrap each such host** once the re-made chain is installed,
     as root on the host:

     ```
     keyroster-agent reset-directory
     ```

     It drops the accepted directory and the spool's directory files,
     prints the version and SHA-256 it dropped, and writes the outbox's
     `accepted.json`. It accepts nothing itself. At the fetcher's next poll
     the agent receives the server's current directory and accepts it the
     way a first install does: signed by the admin quorum of the policy it
     accepted, for its pinned installation, with no chain to anything it
     held before. So check, after the next poll, that `last_apply` in
     `/var/lib/keyroster-agent/status.json` names the directory version
     that `keyroster directory show` reports on your workstation, and that
     its `errors` are empty; a different version means the server served
     another admin-signed version than the one you installed: escalate.
     Until the new directory arrives the host keeps the principals it had,
     and newer KRLs keep applying, with the CA keys of the bundle the host
     accepted (03-08d). That holds on a host that also saw a lost bundle:
     its KRLs apply alone while you escalate, and `last_apply` names both
     `bundle_not_verified` and `host_not_in_directory`. Run in CI:
     `TestResetDirectory/lost_bundle_then_reset_krl_still_applied` and
     `TestResetDirectory/reset_then_newer_krl_before_directory_arrives`
     (03-08d); UNVERIFIED on a real host.
   - Run in CI: `TestResetDirectory` and `TestKRLAlone` (the agent's
     apply tests), and `TestInstallLayout` (the command after an install).
     UNVERIFIED: no restore with a re-made version has been run against an
     enrolled host, and `reset-directory` has not run on a real host.

   **Replay the lost installs in log order**, not all bundles first. A
   directory version is checked against the policy in force when it is
   installed (its admin quorum and the user CA cap), so a directory version
   that was installed under bundle v1 can be refused once a later bundle
   v2 with other admins or a lower cap is back. List the order from the
   saved export; the lost entries are the ones after the restored log's
   last entry:

   ```
   grep -n -o '"kind":"\(bundle\|directory\)_install"' /root/latest-saved.jsonl
   ```

   - **A lost `bundle_install`:** stop the signer, run `install-bundle`
     with that bundle (see
     [Install a successor bundle](#install-a-successor-bundle-stop-install-start)),
     and start it again only if a lost directory version follows.
     (UNVERIFIED: no test replays a lost bundle.) If `install-bundle`
     refuses that bundle with `no stored generation`, stop: the bundle
     names a CA key generation that the restored database lacks (a lost
     generation, which is 03-13d's case), this restore has not run to its
     end, and a key file or a PIV slot key that no generation row names is
     kept, not destroyed.
   - **A lost `directory_install`:** write it back as a proposal from the
     saved export, which step 2 verified, and install it with `keyroster
     directory install`, one version at a time, in log order:

     1. Write the proposal of the lost version `V` (`directory.json` and
        `directory.json.sigs`) from the export's decoded line:

        ```
        bash -eu <<'EOF'
        V=2                                   # the lost directory version
        SAVED=/root/latest-saved.jsonl
        D=/root/replay/v$V
        mkdir -p "$D"
        grep '"kind":"directory_install"' "$SAVED" | grep -E ",\"version\":$V[,}]" > "$D/line"
        test "$(wc -l < "$D/line")" -eq 1
        grep -o '"directory":"[^"]*"' "$D/line" | cut -d'"' -f4 | base64 -d > "$D/directory.json"
        grep -o '"sigs":"[^"]*"' "$D/line" | cut -d'"' -f4 | base64 -d > "$D/directory.json.sigs"
        test -s "$D/directory.json"
        test -s "$D/directory.json.sigs"
        rm "$D/line"
        echo "wrote the proposal of directory version $V to $D"
        EOF
        ```

        Paste it whole: it runs in its own `bash -eu`, which stops at the
        first line that fails, so your shell stays open. Only the last
        line's `wrote the proposal` means the proposal is complete; without
        it, do not install anything from that directory.

        The decoded `directory` and `sigs` fields are in every export that
        `keyroster-signer export-log` writes since plan 03-02. An older
        export has only `version` and `policy_version` there (the bytes are
        then only inside the leaf, and the `test -s` lines stop): export the
        saved log again with a current binary, or keep the proposal
        directories of past installs.
     2. Copy the proposal to the admin who installs it. `/root` is mode
        0700, so an admin account (section 8, for example `alice`, with
        her own ssh-agent and `keyroster` config) cannot read
        `/root/replay`. Root must not create, change or write any path
        the admin can write: the admin can plant a symbolic link in their
        own home (for example `~/replay` pointing at
        `/var/lib/keyroster-signer`), and root would follow it. So the
        block below writes as the admin, with `runuser`, and root only
        reads its own files and passes their bytes on standard input. As
        root, with `<admin>` that account and `V` the lost version:

        ```
        bash -eu -s <admin> <<'EOF'
        V=2                                   # the lost directory version
        H=$(getent passwd "$1" | cut -d: -f6)
        test -n "$H"
        runuser -u "$1" -- sh -c 'umask 077 && mkdir -m 0700 "$1"' sh "$H/replay-v$V"
        for f in directory.json directory.json.sigs; do
          runuser -u "$1" -- sh -c 'umask 077 && set -C && cat >"$1" && chmod 0600 "$1"' sh "$H/replay-v$V/$f" <"/root/replay/v$V/$f"
        done
        echo "copied the proposal of directory version $V to $H/replay-v$V for $1"
        EOF
        ```

        Only the last line's `copied the proposal` means both files are
        there. The block sets the modes itself (0700 and 0600), so that
        neither a umask nor a default ACL inherited from the home
        directory widens them. `mkdir` refuses a name that exists, a planted link
        included; root does not remove it. The admin removes it, or you
        ask them which name is free and use that one.

        If the admin runs `keyroster` on a workstation instead, copy the
        two files there, into a directory only that admin can read, and
        use that path below.
     3. With the restored signer running, wait at least 5 s after it
        started, or restart keyroster-server: the server keeps the signer's
        status for up to 5 s, and until then it can still report the
        version it served before the restore. Then, as that admin, with
        the directory the copy printed:

        ```
        keyroster directory install /home/<admin>/replay-v2
        ```

        It must print `The server reports directory version 2 installed`.
        `The server already serves proposal ... nothing to do` means the
        server still reported the pre-restore version: wait and run it
        again. Check on the signer host that the signer holds the version
        (`keyroster audit verify` of a new export counts the directory
        installs).

   **What makes the replay safe, and what it does not cover.** `audit
   verify` does not interpret the `decoded` part of an export line, except
   for the fields these `grep` commands read. `kind` on every line,
   `bundle_version` on every `bundle_install` line, and `version`,
   `directory` and `sigs` on a `directory_install` line that carries them
   must each occur once, with the value of the line's own leaf (for
   `directory` and `sigs`, the standard base64 of its document and
   signatures), and on no line of another kind. So after step 2's two
   `audit verify` commands, the counts of step 2 and the list above come
   from the verified leaves, and the proposal written from the saved export
   is the document and signatures of the verified `directory_install` leaf
   of version `V`: an edited or relabelled field, or a decoy one on another
   line or nested in the same line, is refused, and an escaped or missing
   field makes the `test` lines stop. The signer checks the replay again:
   the directory must carry the admin quorum's signatures under the policy
   in force, and its `prev` must be the SHA-256 of the restored version.
   The residual: these checks bind the replay to the saved export's
   checkpoint, which the log key signs. A saved export written by someone
   who holds the log key (a compromised signer) verifies too, until Phase 4
   witnesses the checkpoints. Keep saved exports where only operators can
   write them.

   **A lost version that binds a passkey cannot be replayed.**
   keyroster-server refuses it with 409 `credential_not_pending`, because
   the passkey's pending entry was deleted at the original install, and
   every later lost version chains to it, so none of them installs either.
   Replay up to that version. Then re-invite that user
   (`keyroster user add NAME --reinvite`, see
   [enroll-user.md](enroll-user.md)), approve the new passkey, and make the
   later lost changes again by hand, disablements first. (UNVERIFIED: this
   case and its re-invite path have not been run.) Those are different
   versions with the lost numbers: escalate first while any host is
   enrolled, and re-bootstrap every enrolled host that saw a lost version
   (**Enrolled hosts and a re-made version**, at the start of this step).

   **Pending disables: revoke them again after the last lost version.**
   (03-11b; UNVERIFIED: no test runs a restore with a pending disable.) A
   disable that is still a pending proposal is not in force, and the holds
   that kept its machine or host from new certificates are released by the
   versions you reinstall (the reason is below). Revoke them again one
   name at a time:

   1. Replay every lost directory version, the last one included, as
      above. If the restore lost none, start right after the release in
      step 2b.
   2. Take the first name. For a machine whose disable is still pending,
      run `keyroster revoke machine NAME --out DIR` with a new DIR; for
      such a host, `keyroster revoke host NAME --out DIR` (the sweeps and
      their exit codes are in revoke.md, section 4c for a machine and
      section 4b for a host).
   3. The run writes a second disable proposal next to the first: co-sign
      and install exactly one of the two, because once one is installed
      the other no longer builds on the installed version and is refused.
      Only then take the next name and go back to step 2: its re-run then
      builds on the version you just installed. Do not run the re-runs of
      several names before installing: they all build on the same version,
      so once the first is installed every other is refused, and that
      install releases the other names' holds.
   4. When every name is done, confirm each: run `keyroster revoke machine
      NAME` (for a host, `keyroster revoke host NAME`) once more, without
      `--out`. It must exit 0 and print the line that starts `Directory
      version V lists NAME as disabled (the server's word), and the KRL
      lists every certificate of NAME`. Any other result, for example exit
      3 or exit 4, means that name is not confirmed: read what the run
      printed, and if its disable is not installed, go back to step 2 for
      it; then confirm it again.
   5. Then take the new export (below), and lift the firewall rule only
      after that.

   Why after the last lost version: the recovery stamps the holds it arms
   with the restored directory version, and every lost version you
   reinstall is newer, so each releases them (any newer directory version
   releases a hold). A revoke run before the replay is released the same
   way. A `revoke machine` run after the last lost version holds the
   machine's name until the next version, which should be its disable:
   that is why each name's disable is installed before the next name's
   re-run, whose install would release the hold.
   Hosts have no name hold: the re-run revokes the host's certificates in
   the signer's records again and holds a host key again only when its
   latest certificate is one of them and not yet revoked (revoke.md,
   section 4b); a host key whose latest certificate is one the recovery
   carried is not held again, so for a compromised host key use `--keys`
   or install the disable at once (D-R2, accepted). If a lost disable
   cannot be replayed (the passkey-chain case above), redo it with
   `keyroster revoke machine NAME` or `keyroster revoke host NAME` after
   the last replayed version, not with a bare directory edit, so the sweep
   runs at the right version.

   **After the replay, the new export is the baseline.** The replayed
   installs are new log entries with new times, so the log no longer
   extends the pre-restore export: `audit verify --previous
   /root/latest-saved.jsonl` refuses the new export. Export the log again
   with step 1's command and `--out /tmp/after-replay.jsonl` (the service
   may keep running), then verify it on its own pins and against the
   export of the restored log from step 1; both must pass:

   ```
   keyroster audit verify --pin SHA256:<A from paper> --pin SHA256:<B from paper> --threshold 1 --installation-id <installation id> \
     /tmp/after-replay.jsonl
   keyroster audit verify --pin SHA256:<A from paper> --pin SHA256:<B from paper> --threshold 1 --installation-id <installation id> \
     --previous /tmp/restored.jsonl /tmp/after-replay.jsonl
   ```

   The second command proves that the new log extends the restored one,
   so nothing was cut back or rewritten between step 1 and the replay.
   Then keep the new export as the next `--previous`, and keep the
   pre-restore export and `/tmp/restored.jsonl` with the operations log as
   the record of the restore.

> **Run in CI e2e (TestRestoreReplaysLostDirectory, 03-02)** on a test
> signer, for a lost directory version that adds a role and binds no
> passkey: a file-level restore of `signer.db` (its `-wal` and `-shm`
> files replaced together, or SQLite replays the newer WAL onto the older
> file), the signer then reporting the older version, the export of the
> restored log taken while the signer is stopped, step 2's `audit verify`
> of the restored export on its own, step 2's two `audit verify` runs of
> the saved export (on its own pins, and with `--previous`
> set to the restored export), step 3's extraction commands above
> verbatim, a copy of the proposal to another directory of mode 0700
> with files of mode 0600 (as the test's own user, so not the runbook's
> `runuser` copy block, which the `systemd-sandbox` check below runs),
> the wait, `keyroster directory install` of
> that copy with the signer then reporting the lost
> version with the same bytes, the new export verifying on its own pins
> and with `--previous` set to the restored export, and `audit verify
> --previous` refusing it against the pre-restore export.
>
> **Run in CI (`systemd-sandbox`, `test/systemd/smoke.sh`, 03-02)** with
> the repository's units on an Ubuntu 24.04 runner: the hold block above
> verbatim for keyroster-server and keyroster-signer, each start then
> refused with `Assertion failed on job for ...`; the file restore block
> verbatim, from a copy of the signer's database taken under the hold,
> refusing first while another process holds `signer.lock`, with stale
> `-wal` and `-shm` files in the state directory and a backup set of
> `signer.db` and an empty `-wal`: the restored `signer.db` and `-wal` are
> the backup's bytes, keyroster-signer 0600, and the stale `-shm` is gone;
> the release block verbatim, with the signer crash-looped into its
> start limit before the hold (a temporary drop-in), so that it starts
> again only because the release resets it; and the signer starting again with
> `doctor` passing. No keyroster-server runs in that check: its unit is
> held and its start refused, never started. It also runs step 3's copy
> block verbatim for an admin account: it refuses with the account's
> `~/replay-v2` planted as a link to a directory of root's, which keeps
> its owner, mode and contents, and once the admin has removed the link
> it writes both files as the admin, mode 0600 in a directory of mode
> 0700, with root's bytes.
>
> **Run in CI e2e (TestRestoreRecoversLostRevocations, 03-06c)** on a
> test signer behind a test keyroster-server, with the harness's agent
> backend. The setup:
>
> - user certificates A, B and C (three subjects), and a control
>   certificate E that is never revoked, are issued before the backup;
> - after the backup, a user certificate D and host certificates H and H2
>   are issued, A is revoked by key ID, C with `keyroster revoke user`, H2
>   with `keyroster revoke serial --ca host` and a plain key K with
>   `keyroster revoke key`;
> - the saved export is taken, and then B is revoked with `keyroster
>   revoke serial`, so only the server's `krl-served.json` holds that
>   revocation;
> - the server and the signer are stopped, the server's copy is kept, and
>   the backup is restored.
>
> C is a certificate the restored log knows and H2 a lost host
> certificate, so only the imported KRLs keep them revoked; the rule that
> revokes every lost user certificate covers neither. Then the restored
> export (taken while the signer is stopped) and step 2's three verifies;
> `keyroster revoke recover` with the kept copy as `--krl`, whose summary
> lists the copy among the imports, revokes the lost user certificate D
> and keeps H and H2 with their public keys; and `keyroster-signer
> recover-revocations` before the restored signer ever starts. It is
> refused while another process holds `signer.lock` and with the evidence
> of a key that is no admin (`recovery_evidence_invalid`), each time with
> the log unchanged, then applies the file once, and a second run is
> refused `recovery_log_mismatch`. The recovered log adds exactly one
> `revocation_recovery` entry and one `krl_publish` to the restored log,
> at the indices its `recovered:` line names, so no KRL was published
> between them, and it verifies on its own and with `--previous` set to
> the restored export. The release check passes on it with the kept copy,
> and stops on the restored export given as the recovered one and on a
> server copy whose version the recovery did not import. With both
> started again, the served KRL makes `ssh-keygen -Q` refuse A, B, C, D,
> H2 and K and accept E and H, and sshd refuses A, B, C and D and accepts
> E. `keyroster revoke key` with the public key the summary printed then
> revokes H. A restarted signer serves the same KRL version, which still
> refuses all of them, and the final export verifies. The test runs the
> commands as its own user, not the runbook's `runuser` blocks, which the
> `systemd-sandbox` check below runs; it runs the release check's script
> as the runbook has it.
>
> **Run in CI e2e (TestRestoreRecoveryAfterRecovery, PR #70 review)**: a
> restore whose backup already holds a recovery, and whose server copy is
> the saved export's last KRL because the saved export was taken after
> the last revocation. `keyroster revoke recover` lists the copy as `same
> as saved export, log entry <n>, imported once` and imports one KRL; the
> recovery appends its two entries to the restored log, which then holds
> two recoveries; and the release check passes by the saved export's
> version. The served KRL then refuses both revoked certificates.
>
> **Run in CI (`systemd-sandbox`, `test/systemd/smoke.sh`, 03-06c)** with
> the blocks of step 2b verbatim, under the hold, for the admin account:
> the copy block refusing a planted `~/recovery-in` link and then copying
> with the server copy kept and without it; the read-back block stopping
> on a request planted as a FIFO, a link to `/dev/zero` or a link that
> leads nowhere, and then reading the request back; the recovery line
> with a request that does not parse, refused `recovery_malformed` with
> `signer.db` unchanged; after that refusal, the read-back stopping with
> its reason, the move block moving the refused request aside, and a new
> request read back and refused the same way; and the release check on
> fixture exports (no recovery is applied in that job), passing on a
> restored log that already holds a recovery, with the kept copy's
> version imported and without a kept copy, and stopping on a version
> that was not imported (v9, and v1, which only a prefix match would
> find in v19) and on a recovered
> log that adds nothing. The capture block's runs are listed with that
> block above.
>
> **UNVERIFIED (step 2b):** a real signer host, and the TPM and PKCS#11
> backends for `recover-revocations` (CI e2e runs the harness's agent
> backend); the copy of the server's file from another host, and the
> release of a server held on another host; a request or server copy
> turned into a FIFO between a block's check and its copy (the block
> waits; the runbook says to stop it); and a fresh signer VM whose server
> copy died with the old VM, after which only the saved export's KRL is
> imported and revocations after the latest saved export stay lost
> (T-03-207's remaining residual).
>
> **UNVERIFIED:** a VM snapshot restore (the disk copy, the helper VM,
> the read-only mount and the transfer of the three files to the current
> signer VM) and the fresh signer VM when the current one cannot be
> used, the hold and the file restore on a
> real signer host (a running keyroster-server, or the TPM drop-in beside
> the hold), the file restore's refusal of a signer that is `activating`
> (run once by hand against a throwaway unit in auto-restart, not in
> CI), a backup whose `-wal` holds committed frames (CI's backup `-wal`
> is empty, so only the file handling is run), the replay of a lost
> `bundle_install`, a lost version that
> binds a passkey and the re-invite after it, keeping users away from the server, the version counts of
> step 2 against a real restored signer, the stop in step 2 for a
> restored export that does not verify on its own (the refusals
> themselves are run in the audit unit tests), and step 2 when the saved
> export's prefix check fails and the procedure stops, for example for a
> restored signer that logged K > 0 entries after the restore despite
> the hold and had lost L > 0:
> step 2's first command then reports `log shrank` when K < L and `log
> rewritten` otherwise, and the prefix check `log rewritten` when K <= L
> and `log shrank` when K > L. The `grep` patterns of step 2 match
> the export line format written by `keyroster-signer export-log`, not a
> real export of a restored signer.

### Restore from before the last switch

When the restored `signer.db` is older than the last switch install, its
bundle names the old key as the active key and has no draining entry,
so nothing but the key's absence keeps `serve` from issuing under it:
retire-key removed it, but an agent or PKCS#11 provider reload can bring
it back. The recovery opens no CA private key, so it works without the
old key. Follow the restore procedure above, in this order:

1. Hold the signer and keyroster-server and write the marker, as above,
   and export the restored log (`/tmp/restored.jsonl`, step 1).
2. Make the recovery with `keyroster revoke recover` (step 2b).
3. Apply it with `recover-revocations` (step 2b, part 5). It releases the
   marker. A warning line after its `recovered:` line names each carried
   certificate of a draining key that stays valid past that key's
   `trusted_until` minus 300 s; write it into the operations log.
4. Take a fresh export of the recovered log as the signer's user:

   ```
   runuser -u keyroster-signer -g keyroster-signer -G tss -- keyroster-signer export-log --state-dir /var/lib/keyroster-signer --out /var/lib/keyroster-signer/incoming/fresh.jsonl
   ```

5. Check that the restored log is a prefix of the newest saved export
   and no fork. On this path the `--previous` of step 6 is an export of
   the restored log itself and anchors nothing, so this check is the one
   that shows it:

   ```
   keyroster audit verify --pin SHA256:<A from paper> --pin SHA256:<B from paper> --threshold 1 --installation-id <installation id> \
     --previous /tmp/restored.jsonl <the newest saved export>
   ```

   Go on only when it exits 0 with a verified report. Otherwise stop and
   escalate, as for a fork in step 2.
6. Install, from the ceremony media and in order, every trust bundle the
   restored database lacks (the switch among them), each with that fresh
   export, copied in as in "Install a successor bundle":

   ```
   runuser -u keyroster-signer -g keyroster-signer -G tss -- keyroster-signer install-bundle --state-dir /var/lib/keyroster-signer \
     --bundle /var/lib/keyroster-signer/incoming/bundle.json \
     --policy /var/lib/keyroster-signer/incoming/policy.json \
     --previous /var/lib/keyroster-signer/incoming/fresh.jsonl
   ```

7. Run retire-key for each switched role, as in "Remove the old key
   after a switch", and start the signer only after its exit 0.

Before you start the restored signer, also check that the backend does
not hold the old key, whose fingerprint the draining entry of the switch
bundle names. With the software backend, the old generation's file
(`user.age` for generation 1) must not be listed, not even as a link:

```
runuser -u keyroster-signer -g keyroster-signer -G tss -- ls -la /var/lib/keyroster-signer/software/
```

With the agent backend, through the signer's own socket (the `socket`
option stored at ca-init), no line may show that fingerprint:

```
runuser -u keyroster-signer -g keyroster-signer -G tss -- env SSH_AUTH_SOCK=<socket> ssh-add -l
```

With the tpm backend, the old generation's `.tpmkey` and `.auth` files
(`user.tpmkey` and `user.auth` for generation 1) must not be listed, not
even as links:

```
runuser -u keyroster-signer -g keyroster-signer -G tss -- ls -la /var/lib/keyroster-signer/tpm/
```

With the piv backend there is no file to list, and the check is still
made for you: retire-key in step 7 and serve's start-up check read the
recorded slot by its key, so a draining key left in its slot is caught
there. But a restore from before a prepare leaves that generation's key
in a slot that no restored row records, and the next prepare then
refuses `ErrSlotOccupied`. docs/backends/piv.md "Generation slots" says
what to do: the slot is emptied only after this section has run to its
end, and where it stops on a lost generation the slot's key may be that
generation's key and is not deleted.

If the ceremony media lacks the switch bundle (a lost switch bundle), or
the restored database lacks a generation row of a key the newest bundle
names (a lost generation), stop: those cases are 03-13d's. (Run in CI:
TestRestoredPreSwitchSignerCannotIssue and TestRecoveryOpensNoCAKey.
UNVERIFIED on a real signer host.)
