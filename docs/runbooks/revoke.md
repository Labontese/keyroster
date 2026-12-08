# Runbook: revoke certificates, keys and users

This runbook revokes issued certificates: one by its serial (section 1)
or its key ID (section 2), a key with every certificate for it (section
3), or every live certificate of a user, who is then disabled (section 4).
The admin signs a revocation request; keyroster-server forwards it
unchanged; the signer alone checks the admin's signature, records the
revocation in its audit log and publishes a new KRL (OpenSSH Key
Revocation List). Revocation is CLI only (D-12): no web page offers it.

Disabling a user (`keyroster user disable`), revoking a role or unmapping
an account stops only **new** certificates: one already issued stays
valid until its ValidBefore. `keyroster revoke user NAME` (section 4)
ends the issued ones too, on every host that applies the KRL.

> **What a revocation does, and what it does not do yet.** The signer
> records it and publishes the next KRL version at once. A host refuses
> the certificate only once that KRL is in the file its sshd's
> `RevokedKeys` points to. On a host enrolled with the keyroster agent
> ([host-setup.md, "Enrolling a host"](host-setup.md#enrolling-a-host),
> 03-07), the agent fetches, verifies and installs it within one poll
> ([How fast changes arrive](host-setup.md#how-fast-changes-arrive); run
> in CI e2e, `TestAgentEnrollEndToEnd`; UNVERIFIED on a real host until
> 03-16). A host set up by hand gets no KRL: no keyroster command fetches
> and verifies the KRL for a hand install yet, and there the certificate
> keeps working until it expires. **UNVERIFIED**: installing a KRL on a
> host by hand; no runbook step or command does it, and only the e2e
> harness swaps a KRL file under a running sshd.
>
> This is for user and machine certificates (both are OpenSSH user
> certificates). A **host** certificate (`--ca host`) is different: sshd's
> `RevokedKeys` applies to user authentication only, so no host refuses
> to present its own revoked host certificate. Only an SSH client refuses
> it, once the KRL is in the file its `RevokedHostKeys` (ssh_config)
> points to. `keyroster login` and `keyroster known-hosts sync` write the
> verified KRL to `~/.ssh/keyroster_revoked_hosts.krl`, which the strict
> Host block of `~/.ssh/keyroster_ssh_config` names as `RevokedHostKeys`
> ([enroll-user.md, "Trusting hosts without TOFU"](enroll-user.md#trusting-hosts-without-tofu)).
> Run in CI e2e (03-09b): `TestHostCertNoTOFU/refused_after_refresh` and
> `TestHostCertNoTOFU/refused_through_krl_alone` (real ssh refuses the
> revoked host certificate after a refresh, on OpenSSH 9.5p1 and
> 10.5p1). **UNVERIFIED** on a real client until 03-16.

> **What is tested and what is not.**
>
> - **Run in CI e2e** (`TestRevokeSerialEndToEnd`, 03-01, on OpenSSH
>   9.5p1 and 10.5p1): `keyroster init`, `keyroster revoke serial`
>   through keyroster-server to the signer, `GET /api/v1/krl`, the
>   manifest check against the root-pinned bundle, `ssh-keygen -Q` on the
>   candidate file, and real sshd refusing the revoked certificate after
>   the KRL file is swapped in, with no reload and no signal, while
>   another certificate keeps logging in.
> - **Run in CI e2e (03-03b)**, same lanes: `keyroster revoke key-id`,
>   `keyroster revoke key` and `keyroster revoke user` against real sshd
>   (`TestRevokeKeyEndToEnd`, `TestRevokeUserEndToEnd`), sections 2 to 4.
> - **Run locally in 03-01**: the serial test on OpenSSH 10.5p1 and 9.5p1
>   in WSL.
> - **UNVERIFIED until 03-16**: every homelab step. The homelab's trust
>   bundles v1 to v3 carry no installation ID, so the signer there refuses
>   every revocation (`krl_no_installation_id`) until the v4 ceremony
>   (03-15) adds one.

## Before you start

- You are an admin: your SSH key is one of the admins of the root-signed
  policy and is loaded in ssh-agent. `keyroster init` saved it as
  `admin_key`; `--admin-key SHA256:...` uses another key in the agent.
  One admin is enough, whatever the policy's admin quorum: revocation only
  ever removes access.
- The trust bundle in force carries an installation ID (`keyroster root
  sign` gives every genesis bundle one and prints it as
  `installation id: ...`; `keyroster root sign --prev ... --installation-id new`
  adds one to a successor of a bundle without). Without it the signer
  publishes no KRL. **UNVERIFIED**: that upgrade end to end (install
  such a successor with `install-bundle`, restart the signer, revoke). Only
  its parts are tested: `root sign --installation-id new`
  (`TestRootSignInstallationID`) and a successor that adds an ID passing
  the successor checks (`TestInstallationIDSuccessor`). The v4 ceremony
  rehearsal (03-15) installs and starts such a successor, and the homelab
  revocation drill (03-16) revokes under it.
- You know the certificate's serial and the CA that issued it. On a
  certificate file, `ssh-keygen -L -f id_ed25519-cert.pub` prints it as
  `Serial:`; keyroster key IDs end in `/ser=<serial>`, and sshd logs both
  on every login.

## 1. Revoke by serial: `keyroster revoke serial`

```
keyroster revoke serial SERIAL --ca user --reason "laptop lost"
```

`--ca` is `user` (the default), `host` or `machine`. `--reason` is
printable ASCII, at most 256 bytes, and goes into the audit log with the
request. The command verifies the served trust bundle against your root
pins first, then signs the request in ssh-agent under
`keyroster/revoke-request/v2`. The request names the installation ID of
that bundle, so your signature revokes in no other installation: the
signer refuses a request for another installation
(`revoke_installation_mismatch`) and a 03-01 request under
`keyroster/revoke-request/v1`, which names none
(`revoke_installation_missing`). Run in CI (signer, audit and CLI tests,
03-03 pre-merge review).

Expected output:

```
The server reports serial 1792869357962865 (user) revoked: KRL v1792919647 published (log entries 5, 6).
Checked: the server serves KRL v1792919647, signed by the ops key of your root-pinned trust bundle (log entry 6), issued at 2026-10-25T09:14:07Z, at most 300 s before this request.
Checked: KRL v1792919647 lists serial 1792869357962865 under a user CA key of your trust bundle, so it revokes that certificate.
Hosts enforce it once their keyroster agent applies this KRL.
```

The two log entries are the `revoke` entry and the `krl_publish` entry,
written in one transaction with the revocation itself. The KRL version is
the publish time in seconds or the previous version plus 1, whichever is
larger, so it always grows and a restored signer with a correct clock
publishes above every version it lost (03-03). Run in CI e2e
(`TestRevokeSerialEndToEnd`, 03-01, versions since 03-03).

With `--ca host` the last line instead says that a host certificate is
checked by SSH clients, not by sshd, and that clients refuse it once
`keyroster login` or `keyroster known-hosts sync` has written this KRL to
`~/.ssh/keyroster_revoked_hosts.krl` (see the box at the top).

The server's answer is not signed, and a compromised keyroster-server
could drop the request and answer success. So the command reads the
published KRL after the answer and requires its manifest to verify
against your root-pinned trust bundle and its installation ID, with at
least the reported KRL version and `krl_publish` entry, issued no more
than 300 s before the request (the signer refuses a request further than
that from its clock, and the manifest's `issued_at` is that clock
reading). If that fails it prints `the server reports serial N revoked,
but that could not be confirmed: ...` and exits non-zero; nothing tells
you whether the signer revoked, so check the signer host. This catches an
invented version, and an earlier genuine KRL replayed under an invented
answer when it was published more than 300 s before the request. A
genuine KRL issued after that point passes these checks too (they have no
upper bound, and the signer re-publishes the KRL by itself every hour,
section 6), so a compromised keyroster-server could show a fresh, genuine
KRL without forwarding the request. The command therefore also reads the
KRL it verified (`krl.Parse`, strict) and exits non-zero unless it lists
the serial under one of the trust bundle's CA keys for `--ca`; every
revoke command does the same for its own target (sections 2 to 4). An
absent entry is never reported as revoked: the refusal (`... does not
list serial N ... (not listed)`) names both causes, a revocation that is
not effective or an entry already pruned (an expired certificate leaves
the KRL 300 s after its ValidBefore), and a KRL that does not parse is a
refusal too. The confirmation, the listing check and each of their
refusals ran in the CLI tests against a stub server
(`TestRevokeSerialConfirm`, `TestRevokeKRLCheck`); the confirmed path
also runs in CI e2e.

## 2. Revoke by key ID: `keyroster revoke key-id`

```
keyroster revoke key-id 'kr2/ca=user/sub=alice/req=.../ser=1792991036721938' --ca user --reason "laptop lost"
```

This revokes every certificate with that key ID signed by a CA key of the
`--ca` role (`user`, the default, `host` or `machine`) under which this
signer issued one; sshd logs the key ID (`ID kr2/...`) on every login,
and `ssh-keygen -L -f CERT` prints it as `Key ID:`. The signer refuses a
key ID it never issued (`key_id_not_issued`): such an entry would never
leave the KRL. A certificate this signer did not issue is revoked by its
key (section 3). The entry stays in the KRL until 300 s after the
ValidBefore of the latest such certificate (pruning, section 6), and the
signer re-publishes the KRL every hour (D-10). The command exits 0 only
when the verified KRL lists the key ID under a CA key of the role.

Expected output (from CI):

```
The server reports key ID "kr1/ca=user/sub=u:c/req=f123331cdbc07dde4d7e67345513b6a8/pol=1/ser=1792990664644870" (user) revoked: KRL v1792990666 published (log entries 8, 9).
Checked: the server serves KRL v1792990666, signed by the ops key of your root-pinned trust bundle (log entry 9), issued at 2026-10-26T04:57:45Z, at most 300 s before this request.
Checked: KRL v1792990666 lists key ID "kr1/ca=user/sub=u:c/req=f123331cdbc07dde4d7e67345513b6a8/pol=1/ser=1792990664644870" under a user CA key of your trust bundle, so it revokes every certificate with that key ID that key signed.
Hosts enforce it once their keyroster agent applies this KRL.
```

What is tested: run in CI e2e (03-03b) (`TestRevokeKeyEndToEnd`: sshd
refuses the certificate after the KRL swap); the listing check and its
refusals in the CLI tests (`TestRevokeKRLCheck`). Every homelab step is
UNVERIFIED until 03-16. Check the result with `keyroster audit verify`
(section 7) or a KRL file with `ssh-keygen -Q` (section 6).

## 3. Revoke a key: `keyroster revoke key`

```
keyroster revoke key ~/.ssh/id_ed25519.pub --reason "laptop lost"
```

This revokes the public key itself, as an explicit KRL key: sshd then
refuses it as a plain key from `authorized_keys` and in every
certificate for it, whichever CA signed that certificate. It is the way
to cut off a certificate this signer holds no record of (issued by a
restored older signer state, or by a CA outside this installation) and a
plain key that is still in `authorized_keys` files. FILE is one public
key in `authorized_keys` format; a certificate file revokes the
certificate's key, and the command says so (`Note: ... holds a
certificate`). An explicit key never leaves the KRL, so at most 1000
keys, taking at most 1 MiB, can be revoked this way
([`explicit_key_cap_reached`](#explicit_key_cap_reached)); an active or
next CA key, the ops, log and root keys of this installation's trust
bundle, and a CA key prepared on the signer that the bundle does not name
retired or draining are refused (`key_is_ca_of_this_installation`), while
a retired or draining CA key can be revoked, which refuses every
certificate it signed ([ca-rotation.md](ca-rotation.md), "Emergency: a CA
key is compromised"). The command exits 0 only when the verified KRL
lists the key.

Expected output (from CI):

```
The server reports key SHA256:HMM+1fMK1KXnOAXKmIVC79cfZiYELMKq+rXy5WAGzIk revoked: KRL v1792990665 published (log entries 6, 7).
Checked: the server serves KRL v1792990665, signed by the ops key of your root-pinned trust bundle (log entry 7), issued at 2026-10-26T04:57:45Z, at most 300 s before this request.
Checked: KRL v1792990665 lists key SHA256:HMM+1fMK1KXnOAXKmIVC79cfZiYELMKq+rXy5WAGzIk as an explicit key, so it revokes that key plain and in every certificate for it.
sshd refuses the key once its host's keyroster agent applies this KRL. As a host key, it is refused only by SSH clients whose RevokedHostKeys file holds this KRL.
```

What is tested: run in CI e2e (03-03b) (`TestRevokeKeyEndToEnd`: sshd
refuses the plain key from `authorized_keys` and a certificate for it,
and accepts another certificate); the certificate-file note and the
listing check in the CLI tests (`TestRevokeKRLCheck`). A retired user CA
key revoked by key, refused by sshd on a host that kept the old bundle:
run in CI e2e (`TestEmergencyCARotation`); a draining one: in the
signer's and audit's unit tests only, UNVERIFIED against sshd. Revoking
a host key that SSH clients then refuse is UNVERIFIED. Every homelab
step is UNVERIFIED until 03-16.

## 4. Revoke a user: `keyroster revoke user`

```
keyroster revoke user alice --yes --reason "left the team"
```

This cuts a person off: every live certificate of the user, then the
user disabled, then the certificates issued in between. Revocation and
the directory change are separate transactions under separate
authority, so the command runs them in a fixed order:

1. **First revocation.** The signer revokes every certificate of its
   issuance records whose key ID names the user under the user CA and
   that is still live (ValidBefore + 300 s not passed); it prints their
   serials. This is never undone.
2. **Disable.** The user is set `disabled` in a signed directory version
   (the same pipeline as `keyroster user disable`: diff, confirmation or
   `--yes`, signature). At admin quorum 1 it is installed; above it is
   written as a proposal (`--out DIR` names it).
3. **Second revocation.** Once the server reports the install, the
   command revokes the user again. That catches a certificate issued by
   a login that completed between steps 1 and 2. It also runs when the
   directory already shows the user disabled or absent (no directory
   change then): another admin's disable installed after step 1 leaves
   such a certificate too. Its answer re-lists the
   certificates of step 1 next to any new one, because no revocation
   leaves out certificates already revoked; the KRL lists each serial
   once.

Each answer's serials are printed and checked against the verified KRL.
The answer is unsigned, so the check covers exactly the serials it
reports, and the output says so; when it reports more certificates than
it lists (at most 4096), the output says the rest are not checked and
`keyroster audit verify` on an exported log checks them all (section 7).
`--yes` is needed when stdin is not a terminal; without it the command
refuses before it revokes anything.

Expected output at admin quorum 1 (from CI, the SHA-256 values
shortened):

```
First revocation of alice: the server reports 2 certificate(s) revoked: KRL v1792991045 published (log entries 10, 11).
Serials: 1792991036721938 1792991036724417
Checked: the server serves KRL v1792991045, signed by the ops key of your root-pinned trust bundle (log entry 11), issued at 2026-10-26T05:04:05Z, at most 300 s before this request.
Checked: KRL v1792991045 lists each of the 2 serial(s) the server's answer reports, under a user CA key of your trust bundle. The answer is unsigned, so a certificate it does not report is not checked here; keyroster audit verify on an exported log checks every revocation.
Directory version 5, based on version 4 (SHA-256 08ffd469...), the admin-signed version the server serves. Changes:
  ~ user alice active -> disabled
SHA-256 of directory version 5: fab32ef9...
The server reports directory version 5 installed (SHA-256 fab32ef9..., log leaf 12).
That is the server's word: the signer's audit log is the proof (keyroster audit verify on a log exported on the signer host must print "directory installs 5").
Second revocation (after the disable) of alice: the server reports 2 certificate(s) revoked: KRL v1792991046 published (log entries 13, 14).
Serials: 1792991036721938 1792991036724417
Checked: ... (as for the first)
alice is disabled, and the KRL lists every certificate of alice the server reported. Hosts enforce it once their keyroster agent applies this KRL.
```

So the audit log holds two revoke entries for one `revoke user`, the
second repeating the first one's certificates (plus any issued in
between), each followed by its krl_publish entry.

| Status | Meaning | What to do |
|---|---|---|
| exit 0 | Revoked, the user disabled and swept again. Also when the user was already disabled or is not in the installed directory: then there is no directory change, but both revocations run (the second catches a certificate issued before another admin's disable was installed), and the output says so. That the user is already disabled or absent is the server's word, and the output says that too: the CLI checks the admins' signatures on the directory the server serves, not that the signer holds it, so a server can serve an older version; when it serves none, nothing signed backs it. | Nothing. Confirm the install on the signer host ([enroll-user.md](enroll-user.md#confirm-on-the-signer-host)); for a user already disabled or absent, check there that `directory installs` is the version the output names, or 0 when the output says the server serves no directory (a manual step, UNVERIFIED). |
| exit 1 | The first revocation failed or could not be confirmed: nothing is reported revoked. The directory step still ran, because disabling stops new certificates, and the output names its result: the user is disabled now, was already disabled or is not in the directory; or the disable is only a proposal (admin quorum above 1, or `--out DIR`); or the directory step failed too. | Disabled, already disabled or absent: run `keyroster revoke user NAME` again. A proposal: have it co-signed (at admin quorum above 1) and installed (`keyroster directory sign`, `keyroster directory install`), then run `keyroster revoke user NAME` again. The directory step failed: run `keyroster user disable NAME`, then `keyroster revoke user NAME`. |
| exit 3 | Partial. Revoked, but the user is NOT disabled (the directory step failed), or disabled (or already disabled or not in the directory) but the second revocation failed. The user may still obtain certificates, or hold one issued in between. | Run `keyroster revoke user NAME` again: it revokes every live certificate again, those issued since included, then disables and sweeps. A bare `keyroster user disable NAME` would leave the certificates issued in between. |
| exit 4 | Admin quorum above 1, or `--out DIR`: revoked, disable pending. The disable is a proposal, and the user can still obtain certificates until it is installed. | Have it co-signed (at admin quorum above 1) and installed (`keyroster directory sign`, `keyroster directory install`), then run `keyroster revoke user NAME` again. |

The exits ran in CI (cmd/keyroster revoke tests, 03-03b): `TestRevokeUser`
against a stub server, which also checks the order revoke, install,
revoke. Exit 0 at quorum 1 is run in CI e2e (03-03b)
(`TestRevokeUserEndToEnd`: both of alice's certificates refused by sshd
after the KRL swap, bob's accepted, alice's next login refused
`user_disabled`, `keyroster audit verify` passing with the two revoke
entries). Exits 1, 3 and 4 against a real server are UNVERIFIED (only
the stub server runs them), and so is exit 0 for a user already disabled
or absent (both revocations, no directory change); every homelab step is UNVERIFIED until
03-16.

What it does not cover:

- **Certificates outside the signer's records.** A certificate issued by
  a restored older signer state or by a CA outside this installation is
  not found; with none found the output says `No live certificates of
  NAME in this signer's records; revoke a certificate issued elsewhere
  with keyroster revoke key.` Do that (section 3).
- **Other subject names.** The signer matches the subject in the key ID
  exactly. A certificate issued with `keyroster ca issue --subject u:alice`
  names `u:alice`, not `alice`: revoke it by serial, key ID or key.
- **Admin issuance.** Disabling stops passkey logins only; a policy admin
  can still issue a certificate with `keyroster ca issue`.
- **The window at quorum above 1** stays open until the proposal is
  installed (exit 4), and a compromised keyroster-server that reports an
  install that did not happen moves the second revocation early. Both
  close in Phase 4 (a signer-side issuance barrier and signed install
  receipts). Until then, confirm the install on the signer host and run
  the command again after it.
- Machine subjects are section 4c's `keyroster revoke machine`. Host
  subjects are section 4b's.

## 4b. Revoking a host: `keyroster revoke host`

```
keyroster revoke host web1 --yes
keyroster revoke host web1 --keys --yes
```

`keyroster revoke host NAME [--keys] [--yes] [--out DIR] [--reason TEXT]
[--admin-key FP]` ends a host's certificates, then its entry, in this
order:

1. **The first sweep.** A subject revocation of NAME under the host CA.
   The signer resolves it from its own issuance records, not from the
   directory: every live kr3 certificate of the entry NAME and every kr1
   certificate issued with `keyroster ca issue --ca host --subject NAME`.
   Each serial the answer reports is checked in the verified KRL under a
   host CA key of your trust bundle.
2. **The directory step**, also after a failed first sweep: NAME is
   disabled in a signed directory version (installed at admin quorum 1, a
   proposal otherwise), or it is already disabled, or it is not in the
   directory. That NAME is already disabled or absent is the server's
   word, and the output says so: the CLI checks the admins' signatures on
   the directory the server serves, not that the signer holds it. When
   your host trust state (`host-trust.json`, enroll-user.md) belongs to
   this installation, a served directory older than the version it
   holds, or an equal version with another SHA-256, is refused: the
   directory step fails (exit 3), nothing is reported disabled and
   `--keys` takes no key from that entry. The line that reports NAME
   already disabled or absent also says which of three things happened:
   the served version is not older than the one your host trust files
   hold (the floor applied, with that version); there is no host trust
   state of this installation, so no floor was checked; or the state
   could not be read, so no floor was checked (a warning on stderr names
   the file). Run in CI (03-09b):
   `TestRevokeHost/stale_directory_already_disabled_refused_exit_3`,
   `TestRevokeHost/equal_version_other_sha_refused_exit_3`,
   `TestRevokeHost/floor_equal_version_same_sha_exit_0`,
   `TestRevokeHost/unreadable_floor_warns`.
3. **`--keys`**, only when the first sweep succeeded and the entry was
   found: one explicit-key revocation per host key of the verified entry,
   never the keys the server reports. An explicit key never leaves the KRL,
   and the signer refuses that key for good (`host_key_revoked`), so use
   it for a compromised host key only. A key the signer refuses (for
   example `explicit_key_cap_reached`) is listed as omitted with its
   reason, and the next key is still tried. Without `--keys` the command
   says that no host key was revoked as an explicit key.
4. **The second sweep**, after an installed disable or an entry that was
   already disabled: it revokes anything issued in between.

| Exit | Meaning |
|---|---|
| 0 | The first sweep, the disable (installed, or already in place), every `--keys` key and the second sweep all succeeded. |
| 1 | The first sweep failed (the directory step still ran; no key and no second sweep was sent), or the setup failed. Run the command again. |
| 3 | A partial result: the directory step failed (the host is NOT disabled), the second sweep failed, the name is not in the directory, or a key was omitted. |
| 4 | The disable is only a proposal; nothing else is missing. |

3 beats 4 (both texts print), and 1 beats both.

**The hold.** After the first sweep the signer refuses the host's keys a
new certificate (`cert_revoked`) until a directory version newer than the
one it holds is installed. ANY newer version releases that hold. With
exit 4, install the proposal (which disables NAME) as the next version: if
another version is installed first, NAME can obtain certificates again
while it is still active. Once the disable is installed, run `keyroster
revoke host NAME` again; its second sweep revokes anything issued in
between. A host key with no certificate yet is not held (T-03-349; the
signer-side issuance barrier is Phase 4's). A repeated revoke only holds
if the certificate was not already revoked: when a host key's latest
certificate is already revoked, the signer keeps the directory version
of the first revoke, so once a newer directory version has been
installed, running `revoke host` again does not renew the hold (owner
decision D-R2). The second sweep, or the next `revoke host`, catches a
certificate issued again in between; the hard barrier is Phase 4's
issuance barrier.

**Unknown names.** A name that is not in the directory is still swept,
because the signer resolves the subject from its issuance records. That is
how the certificates of a host removed earlier are retired: `keyroster
revoke host OLDNAME` (exit 3, also with no certificate). Its agent may still
be enrolled and still receives state; end that with `keyroster host
forget`.

**Other subjects.** A kr1 host certificate issued with `keyroster ca issue
--ca host` under another subject than NAME is not found: revoke it by
serial or key ID (sections 1 and 2).

**Clients refuse the host only after a refresh.** The KRL and the CA lines
reach a client at its next `keyroster login` or `keyroster known-hosts
sync` ([enroll-user.md, "Trusting hosts without TOFU"](enroll-user.md#trusting-hosts-without-tofu)).
After that, the client refuses the host twice over: through the KRL, and
because a disabled name has no `@cert-authority` line while it stays in
the strict Host block.

**The agent keeps receiving state.** `revoke host` changes nothing about
the agent's enrolment: it keeps receiving signed state, and this KRL,
until `keyroster host forget` (owner decision D-R1).

> **Warning.** Certificates that a signer recovery kept are not covered
> by this revoke: revoke each with `keyroster revoke key FILE` (section 3;
> the recovery summary prints the key, section 7). `--keys` covers a key
> still in the entry. Every `revoke host` run that sent a request ends
> with that notice.

Run in CI (03-09b): `TestRevokeHost` (the CLI against a stub server: the
order, the exit codes, `--keys`, the texts), `TestRevokeHostSubject` (the
signer: kr1 and kr3, the exact subject, the hold and its release),
`TestLiveIssuanceForSubject` and `TestVerifyRevokeHost` (audit verify
re-derives a host subject). Run in CI e2e (03-09b):
`TestHostCertNoTOFU/revoke_host_exit_0_agent_still_served` (exit 0, the
agent still served) and the three `refused_*` subtests. **UNVERIFIED until
03-16**: every step on a real host and client.

## 4c. Revoking a machine: `keyroster revoke machine`

```
keyroster revoke machine ci --yes
keyroster revoke machine ci --keys --yes
```

`keyroster revoke machine NAME [--keys] [--yes] [--out DIR] [--reason
TEXT] [--admin-key FP]` is `keyroster revoke host` for a machine entry
(03-11b): the same four steps, exit codes and base floor as section 4b.

1. **The first sweep.** A subject revocation of NAME under the machine CA.
   The signer resolves it from its issuance records: every live machine
   certificate (`kr3`, `ca=machine`, `sub=NAME`). Each serial the answer
   reports is checked in the verified KRL under a machine CA key of your
   trust bundle.
2. **The directory step**, also after a failed first sweep: NAME disabled
   in a signed directory version (installed at admin quorum 1, a proposal
   otherwise), already disabled, or not in the directory, with the host
   trust floor of section 4b.
3. **`--keys`**, only when the first sweep succeeded and the entry was
   found: one explicit-key revocation of the entry's key. The signer then
   refuses that key for good (`machine_key_revoked`). A key the signer
   refuses (`explicit_key_cap_reached`, `key_is_ca_of_this_installation`)
   is listed as omitted with its reason (exit 3). Without `--keys` the
   command says that no machine key was revoked as an explicit key.
4. **The second sweep**, after an installed disable or an entry already
   disabled: it revokes anything issued in between.

The exit table is section 4b's: 0 done, 1 the first sweep or the setup
failed, 3 partial, 4 the disable is only a proposal; 3 beats 4 and 1 beats
both. A name that starts with `probe.` is refused before anything is sent
(exit 2): probe certificates share the machine CA and are never revoked by
subject.

**The two holds.** After the first sweep (a subject revocation of NAME), the
signer refuses NAME new certificates (`cert_revoked`) until a directory
version newer than the one it holds is installed, in two ways: by its
name, whether or not a certificate was live (a machine with no live
certificate is held by name too), and on its key's latest certificate.
ANY newer directory version releases both. With exit 4, install the
proposal (which disables NAME) as the next version: if another version is
installed first, NAME can obtain certificates again while it is still
active. Once the disable is installed, run `keyroster revoke machine NAME`
again; its second sweep revokes anything issued in between.

**Unknown names and renames.** A name that is not in the directory is
still swept (exit 3): a machine that is not in the directory obtains no
new certificate under that name. The sweep matches the exact subject, so
certificates the same key obtained under a former machine name are not
covered, and the CLI cannot see former names (the admin API serves only the
installed directory). Every run that sent a request says so: run
`keyroster revoke machine OLDNAME` for each former name, or use `--keys`
while the key is still in the entry.

**Re-adding a name with a new key: sweep first.** Run `keyroster revoke
machine NAME` before you remove the entry and add the name again with a
new key: a subject revoke logged after the re-add holds the new key until
the next directory version.

**After a signer restore.** A restore can lose the version that disabled a
machine. Run `keyroster revoke machine NAME` again for every pending
disable once the last lost directory version is back:
[signer-install.md, step 3, "Pending disables"](signer-install.md).

**`--keys` and the explicit-key cap.** An explicit key never leaves the
KRL and counts toward the cap of section 5
([`explicit_key_cap_reached`](#explicit_key_cap_reached)): use `--keys` for
a compromised machine key only.

> **Warning.** Certificates that a signer recovery kept are not covered
> by this revoke: revoke each with `keyroster revoke key FILE` (section 3;
> the recovery summary prints the key, section 7). Every `revoke machine`
> run that sent a request ends with that notice.

Run in CI (03-11b): `TestRevokeMachine` (the CLI against a stub server:
the order, the exit codes, the base floor, `--keys`, the `probe.` refusal,
the texts) and, on OpenSSH 9.5p1 and 10.5p1 in the e2e-probe job,
`TestMachineIdentityEndToEnd/revoke_machine_refuses_login_and_renewal`
(the login refused at a real sshd, then `machine_disabled`) and
`TestMachineIdentityEndToEnd/keys_revokes_key_for_good`
(`machine_key_revoked`). **UNVERIFIED until 03-16**: every step on a real
host. The re-run after a signer restore is UNVERIFIED: no test runs a
restore with a pending disable.

## 5. Refusals

| What you see | Why | What to do |
|---|---|---|
| `the signer has issued no certificate with this serial` (`unknown_serial`) | The serial is not one this signer issued, or it is mistyped. | Check the serial. Revoke the certificate by its key ID (`keyroster revoke key-id`, section 2) or, when this signer did not issue it, by its key (`keyroster revoke key`, section 3). |
| `the signer has issued no certificate with this key ID under that CA` (`key_id_not_issued`) | The key ID is mistyped, `--ca` names another role, or this signer did not issue it. | Check the key ID and `--ca`; revoke a certificate this signer did not issue by its key (section 3). |
| `the key is an active or next CA key, or the ops, log or root key` (`key_is_ca_of_this_installation`) | The key is an active or next CA key or the ops, log or root key of the bundle in force, or a prepared CA key that no bundle names retired or draining yet. An explicit-key entry on such a key would refuse every certificate it signed, or will sign once it is active. | Replace a compromised active CA key first ([ca-rotation.md](ca-rotation.md), "Emergency: a CA key is compromised"); once retired, its key can be revoked as a key. |
| `the KRL holds as many explicit keys as it may` (`explicit_key_cap_reached`) | See [below](#explicit_key_cap_reached). | See below. |
| `this signer does not revoke this kind of subject` (`subject_kind_unsupported`) | A host or machine subject reached a signer older than this CLI: a signer without host subjects refuses every subject but a user, one without machine certificates refuses machine subjects. | Run the command again after you upgrade the signer (keyroster-signer first, then keyroster-server). |
| `the signer refuses a subject revocation of a probe. name` (`subject_reserved`) | A subject revocation named a `probe.` subject: probe certificates share the machine CA and are never revoked by subject (`keyroster revoke machine` refuses such a name before sending). | Name a machine of the directory: `probe.` names are reserved for probe certificates. |
| `... (revoke_installation_missing)` or `... another installation ... (revoke_installation_mismatch)` | The request reached the signer without an installation ID (this CLI always sends one), or for another installation than the signer's. | Check the server URL and root pins `keyroster init` saved; a missing ID means something between the CLI and the signer changed the request. |
| `... names installation <served>, but your config pins installation <pinned>: it is another installation's bundle under your roots` | The CLI's own refusal (03-14c, F06), before anything is signed: the server serves another installation's bundle under your roots. | Treat the server as compromised and escalate. (Run in CI: TestInstallationPinned; UNVERIFIED on a real host) |
| `... your saved config pins no installation ID, but the server's root-verified trust bundle names one; ...` | The CLI's own refusal (03-14c, F06), before anything is signed: your config was saved before keyroster pinned installations, or before this installation had an ID. The message names the bundle's installation ID. | Compare the printed ID with the ceremony transcript's Installation ID line, then re-run `keyroster init --force --server <URL> --tls-pin <pin> --root-pin <fp> [--root-pin ...] --threshold <n> --user <name> [--admin-key <your admin key>]`. (Run in CI: TestInstallationPinned; UNVERIFIED on a real host) |
| `the server reports ... revoked, but that could not be confirmed: KRL vN, the one the server serves, does not list ... (not listed)` | The verified KRL does not list the target: the revocation is not effective, or the entry was already pruned (section 6). | Treat it as not revoked. Check the signer's `revoked` line (`journalctl -u keyroster-signer`) and run the command again. |
| `the KRL the server serves (vN) is signed but does not parse` | The ops key signed bytes that the strict parser refuses. | Treat it as not revoked; read the signer's log. |
| `... was not issued by that CA` (`ca_role_mismatch`) | `--ca` names another CA than the one that issued it. | Pass the right `--ca`. |
| `.../api/v1/admin/revoke: admin authentication failed` (HTTP 401) | keyroster-server refused the request's admin signature before the signer saw it: the key is not a policy admin, or your clock differs from the server's by more than 2 minutes (the CLI then adds `your clock differs from the server by Ns`). | Use an admin key from the root-signed policy (`--admin-key SHA256:...`), or fix the clock. |
| `the signer refused the revocation; nothing was revoked: ... HTTP 403: [peer text: "REASON"]` | The signer refused it for REASON. The one an operator can hit is `request_time_skew`: the request was created more than 5 minutes before the signer saw it (ssh-agent took that long to sign, say while waiting for a touch, or the clocks differ). | Run the command again; for another REASON, read the signer's log (`journalctl -u keyroster-signer`). |
| `the signer has already accepted a request with this ID` (`duplicate_request`) | The signer saw this request ID before; the CLI picks a fresh random one each run, so only a resent request gets this. | Run the command again. |
| `the server cannot reach its signer (HTTP 503) ... The signer's log names the reason` | The signer could not decide. Its log names `krl_no_installation_id` (the bundle in force has no installation ID), `krl_too_large` or `revocations_not_logged` (both below), `ops_key_unavailable` (the ops key could not sign the KRL manifest) or `trust_changed` (another trust bundle was installed under the running signer; restart it). | Read the signer's log (`journalctl -u keyroster-signer`). |

The CLI's text in every row ran in the CLI tests against a stub server
(`TestRevokeRefusalText`; the two KRL rows in `TestRevokeKRLCheck`), the
401 row with a key that is not a policy admin. Against the real server
and signer, end to end, every row is **UNVERIFIED**: the e2e tests run
only successful revocations. The
signer's own refusals ran in its unit tests (`TestRevoke`, among them
`no_installation_id_refused`, and `TestRevokeKRLTooLarge`); on the
homelab `krl_no_installation_id` is UNVERIFIED until 03-16.

A refusal by the signer is logged in its audit log: individually within
the refusal rate (10 a minute), otherwise only as a count in the next
`refusal_summary` entry, without the request. A request that
keyroster-server refuses itself (malformed, admin authentication, body
too large, rate limit, or 503 because it cannot reach the signer) never
reaches the signer, so the audit log has no entry for it; look in the
server's log instead (`journalctl -u keyroster-server`, which names
every admin authentication failure).

### A 503 whose outcome is unknown

When keyroster-server loses the signer's answer to a revocation (its call
times out after 10 s, or the connection breaks), it logs `revocation:
signer call failed, outcome unknown` and answers 503. The CLI then reports
`the server cannot reach its signer (HTTP 503); try again later; the
revocation may not have been recorded`. The signer may still revoke after
that: a revocation waiting behind a slow signature (a hardware key waiting
for a touch, say) commits once that signature ends, unless by then the
signer's clock is more than 5 minutes (300 s) past the request's creation
time. That time is the CLI host's clock when it built the request, so a
clock offset between the two hosts moves the bound by the offset
(keyroster-server accepts an admin request whose time is up to 120 s off
its own clock). The signer checks the request's time only once it holds
its lock, so it then refuses it with `request_time_skew`, and nothing is
revoked. Since 03-08i the
server keeps serving the KRL during such a signature, so a host or a CLI
that reads the KRL in between can be served the KRL from before the
revocation for up to 5 s (krlTTL) after the signer commits it. Hosts take
the new KRL at their next poll after that.

To confirm the outcome:

- Run the same `keyroster revoke` command again once any touch prompt on
  the signer host is answered. The CLI draws a fresh request ID, and the
  signer does not refuse a target it has already revoked: it records it
  again and publishes the next KRL version. keyroster-server drops its
  cached KRL on that success, and the CLI exits 0 only when the KRL it
  then reads verifies against your root-pinned bundle and lists the
  target. If the rerun gets the same 503, either the signer is still
  busy, or it refused for a reason its log names that no rerun gets past
  until it is fixed: `krl_no_installation_id`, `krl_too_large`,
  `revocations_not_logged`, `ops_key_unavailable` or `trust_changed`
  (see the table above), or `state_unavailable` after an `audit log
  unavailable` line (the signer stopped after a failed transaction;
  restart it). Read `journalctl -u keyroster-signer` before you run it
  again.
- Or, on the signer host, `journalctl -u keyroster-signer` shows a
  `revoked` line if the signer revoked it. The line carries every field
  for every target, the unused ones zero or empty, so match `msg=revoked` together
  with the one field that names your target: `serial=N` for a serial,
  `key_id=ID` for a key ID, `subject=NAME` for a user. A serial
  revocation reads, for example, `level=INFO msg=revoked target=serial
  serial=42 key_id="" subject="" ca=user entries=1 ...`. For a key the
  line is `msg=revoked target=key serial=0 key_id="" subject=""
  ca=unknown(0) ...`, which does not name the key, so match it by its
  time and `admins=`, or run the command again instead.

Run in CI: the server's 503 and dropped KRL cache on an unknown outcome
(`TestKRLCache/uncertain_outcome_drops_cache`), revoking an already
revoked key again (`TestRevokeSubject/explicit_key_cap_relist_accepted`)
and a second sweep of a user (`TestRevokeSubject/revoke_user_second_sweep_relists`)
in the signer's tests, the refusal of a request created more than 300 s
earlier (`TestRevoke/stale_request_refused`), and the CLI's KRL check
(`TestRevokeKRLCheck`). A second revocation of the same serial or key ID,
a rerun after an unknown outcome, a revocation refused
`request_time_skew` after waiting behind a held signature, the older KRL
served during a held signature, and the signer's `revoked` journal line
are reasoned from the code: **UNVERIFIED**, in CI and on a real host.

### `krl_too_large`

A KRL is at most 4 MiB, about half a million revoked serials that are not
adjacent to one another. A revocation whose KRL would be larger is refused
and rolled back, so the revocation table never holds an entry that no
published KRL carries. The remedy is an emergency CA replacement of the
role ([ca-rotation.md](ca-rotation.md), "When keyroster revoke refuses
krl_too_large"), which makes every certificate of the old key useless on
each host that applies it, followed by a revocation of the old key by key
for the hosts that have not. **UNVERIFIED**: no test fills the KRL and
then replaces the CA. The refusal and its rollback ran in the signer's
unit tests (`TestRevokeKRLTooLarge`).

### `explicit_key_cap_reached`

An explicit key never leaves the KRL, so the signer revokes at most 1000
distinct keys by key, taking at most 1 MiB of the KRL (an RSA key above
4096 bits or a security-key key with a long application string reaches
the 1 MiB first). `keyroster revoke host --keys` and `keyroster revoke
machine --keys` use the same cap. Revoking a key that is already revoked
always works.
Beyond the cap a key revocation is refused and nothing is recorded, so
the other 3 MiB of the KRL stay for serial and key-ID entries, which
leave it as their certificates expire: one admin cannot fill the KRL for
good. What one admin can still do is use up the cap, after which no
further key can be revoked by key; revocation by serial, key ID and
subject still works, and audit verify shows every key revocation and who
signed it. **There is no remedy in this version**, because revocation
rows are never deleted: remove such a key from every `authorized_keys`
file by hand, and revoke its certificates by serial. The refusal and the
cap ran in the signer's, audit's and krl's unit tests
(`explicit_key_cap_reached`, `explicit_key_cap_refused`,
`TestCheckExplicitKeys`, pre-merge review of PR #61).

### `revocations_not_logged`

Every KRL is rebuilt from the signer's revocation table, which the signed
log does not anchor. Before the ops key signs a new KRL, the signer
requires the table to hold exactly the entries its revoke log entries
record. A row deleted, added or changed outside the signer (another
process writing the state database) is refused: nothing of the
revocation is kept, and the KRL in force stays published and served.
From then on the signer refuses every request that writes to the audit
log (issuance, login, revocation) until it is restarted; the unit test
checks issuance. On restart it refuses to start with the same reason, as
`keyroster-signer doctor` reports. Find and stop whatever
wrote the database. **UNVERIFIED**: no recovery procedure has been
written or run. The refusal ran in the signer's unit tests
(`TestRevocationsChangedWhileRunning`, `TestRevocationsNotLogged`).

## 6. Where the KRL is served

keyroster-server serves the published KRL to any TLS client at
`GET /api/v1/krl`: a JSON document with the KRL bytes, a canonical
manifest and the ops key's detached SSHSIG over it (namespace
`keyroster/krl/v1`). The signer publishes its first KRL, which revokes
nothing, the first time `serve` starts with a trust bundle that carries
an installation ID, before it accepts a request, so a 404 `no_krl` now
means the signer has not published yet: its bundle has no installation
ID, or that first publish failed (its log says why, and it tries again
every minute). From then on the signer publishes the next version by
itself whenever the last one is an hour old, with a fresh `issued_at` and
the same entries, so a reader can tell a KRL that stopped being updated
(D-10). An entry stays in the KRL until its certificate's ValidBefore +
300 s at the KRL's `issued_at`; an explicit key stays for good. The
signer revokes a key ID only when it issued a certificate with that key
ID under a CA key of the role (otherwise `key_id_not_issued`; revoke a
certificate it did not issue by its key), so every key-ID entry leaves
once its certificate expires. The KRL keeps the
sections of CA keys the trust bundle no longer trusts until their entries
expire. Run in CI (internal/krl and internal/signer tests, 03-03). The
route needs no login, so keyroster-server keeps the
signer's last answer for up to 5 seconds and asks the signer at most
once for any number of requests in that time; a revocation through it
drops the copy before it answers, so the next read shows the new
version. The bytes are the signer's, unchanged. HTTP clients are told
not to cache it (`Cache-Control: no-store`). The cache ran in the
server's unit tests against a stub signer (`TestKRLCache`).

keyroster-server also keeps the last KRL document it served, in
`krl-served.json` in its state directory (`/var/lib/keyroster-server`,
see [server-install.md](server-install.md)). It verifies each KRL against
the signer's trust bundle and installation ID and writes it there before
it serves it. It never replaces the copy with a lower version. The route
answers 503, and logs why, rather than serve a KRL in any of these cases:

- it could not keep the KRL (`KRL not kept: ...`);
- the KRL does not verify;
- the KRL's version is below the one it served;
- the KRL has the same version as the one it served, but other bytes;
- the copy it read at start does not verify, so it cannot be the
  version floor;
- the signer has no KRL after the server served one.

A signer restore does not roll this file back, so it is the restore's
source for revocations made after the latest saved export
([signer-install.md](signer-install.md#a-restore-brings-back-the-older-trust-bundle-policy-and-directory),
step 2b). That source is only as trustworthy as the keyroster-server
account: whoever controls it can put an older genuine KRL there before
the restore. The restore compares the copy with the KRL the enrolled
hosts enforce before it imports it (`keyroster-agent krl-version`, the
cross-check after the capture block, T-03-277). That catches a copy rolled
back below a host's KRL, not a server account that withheld KRLs from the
hosts before it rolled the copy back, so a restore after a suspected
compromise of the server host is always escalated. The copy and each of the 503 answers are run in CI
(internal/server tests, 03-06b). Remedies for a copy that does not
verify are in server-install.md, labelled UNVERIFIED there.

The server is not trusted for any of it. A reader accepts a KRL only when
the manifest's signature is by the ops key of its root-pinned trust
bundle, the manifest names the installation ID it pinned, its
`krl_version` is above the version it holds, and its `krl_sha256` is the
SHA-256 of the KRL bytes (`krl.VerifyManifest`). Run in CI e2e
(`TestRevokeSerialEndToEnd`, 03-01) through the CLI's pinned TLS client.
Every `keyroster revoke` command runs this check after its revocation and
then parses the KRL for its own target (section 1); no command fetches
the KRL for a hand install yet.

To see what a KRL file revokes, `ssh-keygen -Q -l -f revoked.krl` lists
its CA keys with their serials and key IDs, and its explicit keys;
`ssh-keygen -Q -f revoked.krl CERT_OR_KEY.pub` prints `REVOKED` (exit 1)
or `ok` (exit 0) for one certificate or key. Neither checks the manifest:
only a KRL that passed `krl.VerifyManifest` is the signer's. `-Q -l` ran
locally with OpenSSH 10.5p1 on a KRL our encoder wrote
(`test/vectors/krl_full_v1.hex`, 03-03b); `-Q` on a certificate runs in CI
e2e (`TestRevokeSerialEndToEnd`).

## 7. The audit log after a revocation

`keyroster audit verify` checks revoke and krl_publish entries since
03-03: each revoke entry against the admin-signed request it logs and the
certificates the log issued, and each published KRL against the one it
re-derives from the logged revocations. An older binary says "not
verifiable by this version" at the first such entry; that is not
tampering, use a current binary. `keyroster audit verify --json` counts
the entries by kind (`revoke`, `krl_publish`): each revocation adds one
of each, and a `keyroster revoke user` that disables the user adds two
of each (section 4). Run in the audit and signer unit tests
(`TestVerifyRevocations`, `TestRevokeSubjectTracer`) and in CI e2e
(`TestRevokeSerialEndToEnd`, `TestRevokeUserEndToEnd`); on the homelab
UNVERIFIED until 03-16.

Always take a saved export after every revocation
(`keyroster-signer export-log`, kept off the signer VM). A signer
restore loses every revocation made after the latest saved export, and
the revoke counts of the restore's step 2 cannot see such a revocation
(T-03-207). The restore's step 2b in
[signer-install.md](signer-install.md#a-restore-brings-back-the-older-trust-bundle-policy-and-directory)
recovers lost revocations under the hold, before the restored signer
serves. It imports the saved export's last KRL and keyroster-server's
copy (section 6). The server's copy covers revocations made after the
latest saved export, but only while the server's state directory
survives the restore. When it does not, only the saved export is
imported, and revocations made after it stay lost.

**A lost host or machine certificate that the recovery kept.** The
recovery revokes every lost user certificate. It keeps lost host and
machine certificates unless the admin names them with `--revoke-lost
SERIAL`, and its summary prints each kept certificate's public key:
`lost certificate: serial <s>, host, ...: keep; public key <key>; revoke
later with: keyroster revoke key <file with this public key>`. To revoke
one later, write that public key (the text after `public key`, up to the
`;`) into a file, and run `keyroster revoke key FILE` (section 3). That
revokes the key plain and in every certificate for it. This path is
run in CI e2e (03-06c): `TestRestoreRecoversLostRevocations` revokes a
kept host certificate this way, with the public key read from the
summary. A kept host certificate is in neither the issuance records nor
audit's subject index, so neither `keyroster revoke host` nor
`keyroster revoke machine` nor the
revocations before a directory install that removes a host find it: they
end with the notice "Certificates that a signer recovery kept are not
covered by this revoke: revoke each with `keyroster revoke key FILE`"
(section 4b, T-03-345's residual).

## 8. On the homelab

**UNVERIFIED until 03-16.** The homelab signer runs under trust bundle v3,
which has no installation ID, so every revocation there is refused with
`krl_no_installation_id` until the v4 ceremony (03-15). No homelab host
has `RevokedKeys` configured by keyroster until it is enrolled with the
agent (03-07; the homelab enrollment is 03-16).
