# PKCS#11 HSM backend (YubiHSM 2 and other tokens)

keyroster can keep its online keys (the user, host and machine CAs, the ops
key and the log key) inside a PKCS#11 hardware security module. The keys are
generated on the token and never leave it. keyroster itself never loads the
vendor's PKCS#11 module: the signer talks to an OpenSSH `ssh-agent`, and the
agent runs the module in OpenSSH's separate `ssh-pkcs11-helper` process
(KEY-03). Vendor C code therefore never runs inside `keyroster-signer`, and
the keyroster binaries stay pure Go.

The keystore backend is `agent` with the custody label `pkcs11-agent`. The
custody is recorded in the signer's state, in `ca-pubkeys.json`, in the
root-signed trust bundle and in the audit log's `ca_init` entry, so anyone
who verifies the bundle or the log sees that the keys are declared
HSM-held.

**The custody is declared by the operator, not verified (D-WR-03).** The
ssh-agent protocol does not say where a key lives: a key from the HSM, a
key from a SoftHSM token and a plain key added with `ssh-add` look the
same, and an entry's comment is whatever the loader set. The signer
therefore records `pkcs11-agent` because `ca-init` was told so. `ca-init`
prints "custody pkcs11-agent declared by the operator, not verified", and
`doctor` prints `INFO pkcs11_custody_declared` instead of the OK
hardware-custody line. Whoever signs the bundle should check, on the HSM
itself, that the five public keys in `ca-pubkeys.json` are HSM keys (for
example `yubihsm-shell` or `pkcs11-tool --list-objects`) before signing.

## When to use it

Use this backend when the CA host has, or can reach locally, a PKCS#11 token:

- **YubiHSM 2** (module `yubihsm_pkcs11.so`, talking to `yubihsm-connector`
  on localhost)
- **Nitrokey HSM 2** or **SmartCard-HSM** (OpenSC's `opensc-pkcs11.so`)
- any other token with a PKCS#11 module that supports EC key pairs

A TPM is the other hardware option (`--backend tpm`, custody `tpm`), and its
CA keys are always P-256. With a PKCS#11 token the algorithm is whatever the
token holds (D-09): Ed25519 when the token and the agent support it,
otherwise P-256.

## Requirements

- **OpenSSH 10.5 or newer for the signer's agent where possible.** 10.5
  fixed a bug where a locked agent that was forwarded could be made to add
  PKCS#11 providers remotely. The signer's agent is never forwarded (see
  below), but run a fixed agent anyway.
- **Ed25519 keys need `ssh-agent` 10.1 or newer.** OpenSSH added Ed25519 keys
  on PKCS#11 tokens in 10.1. An older agent (for example Ubuntu 24.04's
  9.6p1) refuses to load them (`agent refused operation`). With an older
  agent, generate P-256 keys instead.
- The keys must be key pairs with a public-key object and a private-key
  object that share a `CKA_ID`, as `ssh-pkcs11-helper` expects. Give each key
  a unique `CKA_ID` and a label.

## Setup

In the steps below, `MODULE` stands for the absolute, symlink-resolved path
of the vendor module. The OS user that runs `keyroster-signer` is
`keyroster-signer`, the user of the shipped units, which
`deploy/sysusers.d/keyroster.conf` creates. Sections 2 and 3 of
[signer-install.md](../runbooks/signer-install.md) install the binary and
that user. The commands of steps 2, 4 and 5 are written for an
administrator's shell, with `sudo` in front.

### 1. Prepare the token

Create one key pair per role on the token, with the vendor's tool or with
OpenSC's `pkcs11-tool`, for example:

```
pkcs11-tool --module MODULE --login --pin env:TOKEN_PIN \
  --keypairgen --key-type EC:prime256v1 --id 01 --label user-ca
```

and likewise `host-ca` (id 02), `machine-ca` (03), `ops` (04) and `log` (05).
Use `EC:edwards25519` for Ed25519 keys. `--pin env:NAME` reads the PIN from
an environment variable instead of the command line, where every local user
could read it with `ps`.

For a **YubiHSM 2**:

- install `yubihsm-connector` and run it bound to `127.0.0.1` only;
- point the module at it with a `yubihsm_pkcs11.conf` containing
  `connector = http://127.0.0.1:12345`, and set `YUBIHSM_PKCS11_CONF` to
  that file in the agent's environment;
- create a dedicated authentication key for the signer with only the signing
  capabilities it needs (`sign-ecdsa` for P-256, `sign-eddsa` for Ed25519)
  and delete or disable the factory default authentication key;
- the PKCS#11 PIN is the authentication key ID followed by its password (for
  example `0002` + password).

List the public keys and their labels without logging in:

```
ssh-keygen -D MODULE
```

### 2. Store the PIN for ssh-add

`ssh-add` gets the token PIN from an askpass script that prints a file.
Both belong to the signer's user and are written as that user: root creates
only the directory. Turn the shell's history off first (`set +o history` in
bash), so that a PIN that reaches the shell's prompt by mistake is not kept
in it:

```
sudo install -d -o keyroster-signer -g keyroster-signer -m 0700 /etc/keyroster-signer
sudo runuser -u keyroster-signer -- sh -c 'umask 077 && set -C && [ ! -e "$1" ] && [ ! -L "$1" ] && trap "stty echo" EXIT && trap "exit 1" HUP INT QUIT TERM && trap "" TSTP && stty -echo && printf "enter: " >&2 && a= && while [ -z "$a" ]; do IFS= read -r a || break; done && [ -n "$a" ] && printf "\nagain: " >&2 && b= && while [ -z "$b" ]; do IFS= read -r b || break; done && printf "\n" >&2 && [ "$a" = "$b" ] && printf "%s\n" "$a" >"$1" && printf "written: %s\n" "$1" >&2 || { printf "nothing written\n" >&2; exit 1; }' sh /etc/keyroster-signer/token-pin
sudo runuser -u keyroster-signer -- sh -c 'umask 077 && set -C && [ ! -e "$1" ] && [ ! -L "$1" ] && printf "%s\n" "#!/bin/sh" "exec cat /etc/keyroster-signer/token-pin" >"$1" && chmod 0700 "$1" && printf "written: %s\n" "$1" >&2 || { printf "nothing written\n" >&2; exit 1; }' sh /etc/keyroster-signer/askpass.sh
```

Run the lines one at a time. The second is the entry line of step 3 of
[piv.md](piv.md), with this file's path: it asks for the PIN twice with the
terminal's echo off, writes the file (mode 0600) only when both entries are
equal, and refuses a path that already exists. What that step says about
entering a secret, and about a secret that reached the shell's prompt,
holds here too. The third line writes the askpass script (mode 0700) and
prints `written:` and its path. It refuses a path that already exists,
whatever it is, before it opens it, and prints `nothing written`. To
replace either file, remove it first as the signer's user
(`sudo runuser -u keyroster-signer -- rm -f` and the file's path). Nothing
is written as root below the signer's directory.

The PIN then reaches `ssh-add` only through `SSH_ASKPASS`: it never appears
in a command line, a shell history or a log.

### 3. Run a dedicated agent for the signer

Run one `ssh-agent` for the signer, as the signer user, on its own socket,
allowing only the vendor module with `-P`:

```
ssh-agent -D -a /run/keyroster-signer-agent/agent.sock -P MODULE
```

- `-P` is an allowlist of provider paths (comma-separated patterns). The
  agent compares it with the resolved path of the module, so list the real
  file, not a symlink. List several modules only if the token really needs
  them.
- The socket directory `/run/keyroster-signer-agent` is owned by the signer
  user with mode 0700.
- **Never forward this agent and never share it with interactive users.**
  Do not point any login session's `SSH_AUTH_SOCK` at it and never use it
  with `ssh -A`: anyone who can talk to the agent can ask it to sign with
  the CA keys. Root keys never go into this agent either; they live in a
  separate offline agent during a ceremony (see the
  [root ceremony runbook](../runbooks/root-ceremony.md)).

The repository ships a unit for this agent,
`deploy/systemd/keyroster-signer-agent.service`: it runs the agent as
`keyroster-signer` on this socket and creates the socket directory. Its
`-P` list names three modules: set it to the one module in use. The unit
sets no `YUBIHSM_PKCS11_CONF`. No run has loaded a PKCS#11 module through
this unit yet (UNVERIFIED; see the banner of
[signer-install.md](../runbooks/signer-install.md)).

### 4. Load the token

The agent's socket and the askpass script belong to the signer's user, so
both commands run as that user:

```
sudo runuser -u keyroster-signer -- env SSH_AUTH_SOCK=/run/keyroster-signer-agent/agent.sock \
  SSH_ASKPASS=/etc/keyroster-signer/askpass.sh SSH_ASKPASS_REQUIRE=force DISPLAY=:0 \
  ssh-add -s MODULE </dev/null
sudo runuser -u keyroster-signer -- env SSH_AUTH_SOCK=/run/keyroster-signer-agent/agent.sock ssh-add -l -E sha256
```

The second command prints the SHA256 fingerprints of the five keys. The
agent keeps the token session open; after the agent or the token restarts,
load the token again before the signer can sign. The signer itself does not
need a restart: after a failed agent request it drops the connection and
tries once more on a new one, and it gives up on any request the agent has
not answered within 30 seconds, so a hung agent cannot block it (D-WR-06).
Until the token is loaded again, signing requests fail.

### 5. Initialise the CA

`ca-init` refuses a state directory that the calling user does not own or
whose mode is not 0700, and it does not create one. Root creates the
directory and nothing below it, and the signer's user, which owns the
agent's socket, runs `ca-init`. Pin every role to its key by fingerprint.
The signer never picks "the first key" in the agent:

```
sudo install -d -o keyroster-signer -g keyroster-signer -m 0700 /var/lib/keyroster-signer
sudo runuser -u keyroster-signer -- keyroster-signer ca-init --state-dir /var/lib/keyroster-signer \
  --backend agent \
  --backend-opt socket=/run/keyroster-signer-agent/agent.sock \
  --backend-opt custody=pkcs11-agent \
  --key user=SHA256:... --key host=SHA256:... --key machine=SHA256:... \
  --key ops=SHA256:... --key log=SHA256:...
```

`ca-init` runs once per state directory. A second run is refused and changes
nothing. It writes `/var/lib/keyroster-signer/ca-pubkeys.json` (public keys
only). The state directory is the signer's user's, so copy the file out as
that user, with the `cat` line of section 4 of
[signer-install.md](../runbooks/signer-install.md). That runbook is written
for a root shell (`sudo -i`): run its lines there as written. With `sudo`
in front instead, the shell that opens the file on the medium is yours, not
root's. Then continue with the root ceremony (`keyroster root sign`) and
`keyroster-signer install-bundle` as for any backend; the bundle records
custody `pkcs11-agent` for all five keys (declared, see above).
`install-bundle` also runs as the signer's user, with the block of that
runbook's section 6 in the same root shell: leave out the group options
`-g keyroster-signer -G tss` of its last command, which are for the TPM
backend only.

## A root key on a PKCS#11 token

A root key can also live on a PKCS#11 token, reached through its own offline
`ssh-agent` during the ceremony: declare it `custody=pkcs11` in `roots.pub`
(a YubiKey PIV root is declared `custody=piv`, see the runbook) and sign with
`keyroster root sign --agent-key SHA256:...`. Keep root and CA keys on
different tokens and in different agents.

## What CI verifies, and what needs hardware

The `E2E PKCS#11` workflow (`.github/workflows/e2e-pkcs11.yml`) uses SoftHSM2
as the stand-in for a YubiHSM 2 (D-12). `scripts/softhsm-setup.sh` creates a
CA token with the five role keys and a separate root token, and
`test/e2e/pkcs11_test.go` runs, in two lanes:

- `e2e-pkcs11 (distro-p256)`: P-256 keys in Ubuntu's own ssh-agent (9.6p1),
  which also must refuse Ed25519 token keys;
- `e2e-pkcs11 (10.5p1-ed25519)`: Ed25519 keys in an OpenSSH 10.5p1 agent.

Each lane runs `ca-init`, a root-signed bundle with the root in its own
token, `install-bundle`, an admin-signed `keyroster ca issue`, a login on a
real sshd and `keyroster audit verify --pin`; it also checks that a second
`ca-init` is refused, that eight concurrent issuances get distinct valid
certificates, and that the PIN appears in no output and no process command
line.

**needs-hardware:** no real YubiHSM 2 (or other hardware HSM) has been
tested yet. Validation on real hardware, including the connector setup and
the authentication-key capabilities above, is tracked as a needs-hardware
item for the Phase 6 review (D-12); see
[docs/security/needs-hardware.md](../security/needs-hardware.md).
