---
phase: quick-261128-st4
plan: 01
type: summary
subsystem: piv-backend-docs
tags: [docs, piv, runbook, signer, state-directory, ca-init]
status: complete
requires: []
provides: ["step 4 of docs/backends/piv.md creates the signer's state directory as root and runs ca-init as the signer's user", "the build section of docs/backends/piv.md installs the PIV build at /usr/local/bin/keyroster-signer, where the shipped unit runs it", "step 4's pointers into signer-install.md say that runbook is written for a root shell", "pins of step 4's block (leading blanks only), its sentences and its pointers' targets, and of the build's install line, in cmd/keyroster/runbook_test.go", "TestCAInitStateDir, which runs ca-init against a state directory that is absent, of mode 0755 or 0500, or not the caller's (/)"]
affects: []
key-files:
  modified: [docs/backends/piv.md, docs/security/needs-hardware.md, cmd/keyroster/runbook_test.go]
  created: [cmd/keyroster-signer/statedir_test.go]
decisions:
  - "Step 4 is its own task after pull request #125: root creates the state directory, the signer's user runs ca-init (the owner's decision of 2026-11-28)."
requirements: []
metrics:
  completed: 2026-11-28
actuals:
  tasks: 8
  commits: 10
plan_head_before: cb75e3e
---

# Quick 261128-st4 Plan 01: step 4 of the PIV setup runs ca-init as the signer's user

Step 4 of docs/backends/piv.md now creates the state directory as root and runs `ca-init` as the signer's user through `sudo runuser`. A new test shows what the code refuses, and the lines and sentences of step 4 are pinned. A second round, in the same pull request, installs the PIV build where the unit runs it, sends the two pointers of step 4 into signer-install.md to a root shell, makes the block's pin compare line ends exactly, and gives the owner check's test one fixture, `/`.

## Before and after

Before (docs/backends/piv.md at cb75e3e, :286-299): step 4 held one fenced block with a bare `keyroster-signer ca-init --state-dir /var/lib/keyroster-signer \` line and its three option lines. It named no user and created no state directory, and its paragraph said to continue with the root ceremony and `install-bundle` as for any backend.

After: step 4 says that `ca-init` refuses a state directory that the calling user does not own or whose mode is not 0700, and that it does not create one. Its block has two commands:

```
sudo install -d -o keyroster-signer -g keyroster-signer -m 0700 /var/lib/keyroster-signer
sudo runuser -u keyroster-signer -- keyroster-signer ca-init --state-dir /var/lib/keyroster-signer \
  --backend piv \
  --backend-opt pin-file=/etc/keyroster-signer/piv/pin \
  --backend-opt mgmt-key-file=/etc/keyroster-signer/piv/mgmt-key
```

Its paragraph says that `ca-init` writes `/var/lib/keyroster-signer/ca-pubkeys.json` (public keys only) into a directory that the signer's user owns, so the file is copied out as that user, with the `cat` line of section 4 of signer-install.md. That runbook is written for a root shell (`sudo -i`): its lines are run there as written, and with `sudo` in front instead the shell that opens the file on the medium is the caller's, not root's. `install-bundle` also runs as the signer's user, with the block of that runbook's section 6 in the same root shell, leaving out the group options `-g keyroster-signer -G tss` of its last command, which are for the TPM backend only. The first round had said "as section 4 of signer-install.md does" and gave `install-bundle` a `sudo runuser` form; that sent a reader who prefixes every command with `sudo` to lines written for a root shell (signer-install.md:31 lists "Root on that VM" and none of its command lines begins with `sudo`), and `runuser ... cat ... >/media/transfer/...` run through `sudo` is opened by the caller's shell. The heading and the paragraph on a second run are unchanged.

The build section (Default binaries do not include PIV) built the signer into the working directory and never said where it goes. The unit runs `/usr/local/bin/keyroster-signer` (deploy/systemd/keyroster-signer.service:26), docs/runbooks/signer-install.md:84 installs the default build there, and steps 4 and 5 call `keyroster-signer` by name, so a reader who followed the install runbook got `unknown backend "piv"` from step 4's line. The section now says to install this build as `/usr/local/bin/keyroster-signer`, in place of the default binary, with the line

```
sudo install -m 0755 -o root -g root keyroster-signer /usr/local/bin/
```

and says that `ca-init --backend piv` on a default binary fails with `unknown backend "piv"` because the build that was found is then not this one.

docs/security/needs-hardware.md: the checklist item for `ca-init` now names the two lines of step 4 (the `sudo install -d` of the state directory, then `ca-init` as the signer's user through `sudo runuser`, reaching the card by the polkit rule of step 2) and keeps the recording of the printed firmware and algorithm line.

The owner decided on 2026-11-28 that step 4 is written this way, as its own task after pull request #125.

## What the code checks

- cmd/keyroster-signer/cainit.go:57 calls `openState`; serve.go:230-233 `openState` calls `checkStateDir`; serve.go:150-169 `checkStateDir` requires an existing directory, owned by the calling uid, with mode exactly 0700. The refusals read `state dir: ...`, `state dir <path> is not owned by uid <n>` and `state dir <path> has mode <mode>, want 0700`.
- No non-test file of cmd/keyroster-signer creates the state directory.
- cmd/keyroster-signer/install.go:71: `install-bundle` opens the state directory through the same `openState`.
- cmd/keyroster-signer/cainit.go:33 and :54: the default `--out` is `{state-dir}/ca-pubkeys.json`.
- The files of step 3 are written as the signer's user with mode 0600, and step 2's polkit rule gives the card to `keyroster-signer` alone.
- deploy/systemd/keyroster-signer.service:46-47 has `StateDirectory=keyroster-signer` and `StateDirectoryMode=0700`, but `ca-init` runs before the unit's first start.
- deploy/systemd/keyroster-signer.service:26 runs `/usr/local/bin/keyroster-signer serve ...`, and docs/runbooks/signer-install.md:84 installs the default build there.
- docs/runbooks/signer-install.md :149-158 creates the directory with `install -d` and runs `ca-init` through `runuser` for the TPM, and :161-175 copies `ca-pubkeys.json` out as the signer's user. test/systemd/smoke.sh:153 and :168-169 run the same two steps (create the directory, run `ca-init` as the signer's user) with the agent backend in CI.

## The new test (cmd/keyroster-signer/statedir_test.go)

`TestCAInitStateDir` (Linux only) runs `ca-init --state-dir <dir> --backend <name> --out <path in a directory of its own>` through `runSigner` and checks the exit status, the output, and that the `--out` file was not written. Leaves:

- `absent`: a path that was never created. Exit 1, `state dir:` in the output, and the path is still absent afterwards.
- `mode_0755` and `mode_0500`: Exit 1, `has mode 0755, want 0700` (or `0500`), and the directory is still empty.
- `other_owner`: the one fixture is `/`, read with `os.Lstat`; nothing is written there, because the check refuses before the lock and the database and `--out` lies below a temporary directory. Exit 1, `is not owned by uid`. Where the caller owns `/` (root outside a user namespace), there is no directory of another owner to refuse, and the leaf skips, as the package's other tests that need an ordinary user do (doctor_test.go:46-47); CI runs the package as an ordinary user (.github/workflows/ci.yml:53). The first round's version made a directory for root and gave it to uid and gid 65534 with `os.Chown`; no CI lane runs that branch, and it fails on correct code for root inside a user namespace or without CAP_CHOWN, so the second round removed it.
- `owned_0700`: the control. A directory of mode 0700 that the caller owns, backend `nosuch`. Exit 1, no `state dir` in the output, and the refusal of the unknown backend. The check lets the right directory through.

## The pins (cmd/keyroster/runbook_test.go, TestCARotationBackendSteps)

Two leaves.

`piv_step_4_ca_init` works on the text of step 4 only (from its heading up to, not including, step 5's heading). It requires exactly one fenced block whose five lines, with only their leading blanks removed, equal the two commands above, in order (the first is the constant `pivStateDirLine`, beside `pivInstallDirLine`). Only leading blanks go because a blank after a continuation backslash ends the command there, and the next line then runs as a command of its own (measured). It refuses a line that begins with `keyroster-signer ca-init` (ca-init as the calling user) and one that begins with `sudo keyroster-signer` (ca-init as root). It requires nine phrases on the flattened text: the refusal of a state directory that the caller does not own or whose mode is not 0700, `it does not create one`, `Root creates the directory and nothing below it`, the file `ca-pubkeys.json` that `ca-init` writes, ``copy the file out as that user, with the `cat` line of section 4``, ``is written for a root shell (`sudo -i`)``, `the shell that opens the file on the medium is yours, not root's`, `` `install-bundle` also runs as the signer's user, with the block of that runbook's section 6 ``, and `which are for the TPM backend only`. It refuses the old words ``also runs as the signer's user (`sudo runuser``. It also checks the two pointers' targets in signer-install.md: its section 4 holds exactly one line with `cat /var/lib/keyroster-signer/ca-pubkeys.json >`, and its section 6 holds exactly one fenced block that holds `-g keyroster-signer -G tss` and `keyroster-signer install-bundle`; each failure says which pointer of step 4 no longer finds its target.

`piv_build_installed`, before `piv_step_3_files`, works on the build section: the whole line `sudo install -m 0755 -o root -g root keyroster-signer /usr/local/bin/` in a fenced block, three phrases (``Install this build on the signer host as `/usr/local/bin/keyroster-signer` ``, `the shipped unit runs that path`, ``call `keyroster-signer` by name``), and, in deploy/systemd/keyroster-signer.service, exactly one line that begins with `ExecStart=` and it begins with `ExecStart=/usr/local/bin/keyroster-signer `.

Lines and phrases were taken from the dictated text by script and counted on the files as they stood (every new phrase of piv.md 0, the install line 0, the old `install-bundle` words 1).

## The RED of the first round (test commit ed03776, detached worktree outside the repository)

`go test -run '^(TestCARotationBackendSteps|TestSecurityDocs)$' ./cmd/keyroster/` exited 1, with no build or setup failure, no skip and no timeout. The only FAIL lines:

```
--- FAIL: TestCARotationBackendSteps
    --- FAIL: TestCARotationBackendSteps/piv_step_4_ca_init
```

The leaf's messages were the block comparison, the refusal of the bare ca-init line, and the seven missing phrases. `TestCAInitStateDir` passed with all five leaves in the same worktree: the code already refuses, so the RED could not prove the new test. That test is proved by the mutants S7 to S10.

## The RED of the second round (test commit 9a67f0c, detached worktree outside the repository)

The same narrow run exited 1, with no build or setup failure, no skip and no timeout (the tests ran as an ordinary user). The only FAIL lines:

```
--- FAIL: TestCARotationBackendSteps
    --- FAIL: TestCARotationBackendSteps/piv_build_installed
    --- FAIL: TestCARotationBackendSteps/piv_step_4_ca_init
```

`piv_build_installed` failed on the missing install line and the three missing phrases, and not on the unit's check. `piv_step_4_ca_init` failed on the five new or changed phrases and the refusal of the old `sudo runuser` words, and not on the block comparison or the two pointer checks, which pass on the files as they stood. `TestCAInitStateDir` passed with all five leaves (`other_owner` ran and passed; it did not skip).

## The mutants of the first round

Each is one exact replacement, asserted to occur once; the narrow run failed with the named leaf and its parent test and with no other `--- FAIL:` line; the file was restored with `git checkout --`, its sha256 compared (equal), and `git status --short -- cmd internal test docs .github` was empty. Unmutated sha256: docs/backends/piv.md 27f5ada6e7a31985ada9f16d095fec73f1db4ff51e7548d8405206b57f6f4515; cmd/keyroster-signer/serve.go 881824a23272c76dad67f404a386d636c2835aeee805b8cc065d65291f503348.

| Label | File | Replacement | Failing lines (besides the parent) | sha256 of the mutated file |
|---|---|---|---|---|
| S1 | piv.md | `sudo runuser -u keyroster-signer -- keyroster-signer ca-init --state-dir` becomes `keyroster-signer ca-init --state-dir` | `TestCARotationBackendSteps/piv_step_4_ca_init` (block and refusal of the bare line) | d16fc13bebf920000fcb5fb5d375a4bd2daf51748a796a643742857dbb2460fa |
| S2 | piv.md | step 4's `sudo install -d ... /var/lib/keyroster-signer` line removed with its line end | `TestCARotationBackendSteps/piv_step_4_ca_init` (block) | 379891f5b05d9474be9f0a201b7b3f062503d681071a5447a32311503d5dc108 |
| S3 | piv.md | `-o keyroster-signer -g keyroster-signer -m 0700 /var/lib/keyroster-signer` becomes `-o root -g keyroster-signer -m 0700 /var/lib/keyroster-signer` | `TestCARotationBackendSteps/piv_step_4_ca_init` (block) | 3fcebf867f3a066d7f3bda889736c35d69b292fef63f035d5e72c4f42b2e8225 |
| S4 | piv.md | `-m 0700 /var/lib/keyroster-signer` becomes `-m 0750 /var/lib/keyroster-signer` | `TestCARotationBackendSteps/piv_step_4_ca_init` (block) | 9f2ff222a4a96d5e3f98f83126c0a9a0cc32c97b3802fb3684d7169803b7d495 |
| S5 | piv.md | `, and it does not create one` removed | `TestCARotationBackendSteps/piv_step_4_ca_init` (the one missing phrase) | 094a3e92922b6f3441ff2e6a651e38d9ed1b744df306717b8b85a2147fab1334 |
| S6 | piv.md | the sentence from the space before `` `install-bundle` also runs as the `` through `only.`, as wrapped over four lines, removed | `TestCARotationBackendSteps/piv_step_4_ca_init` (the two missing phrases) | eed79aee3b326a8c3c418b779224f34f8d5165a02b93129fc352f1b377a6af1e |
| S7 | serve.go | `int64(os.Getuid())` becomes `int64(st.Uid)` | `TestCAInitStateDir/other_owner` | f5f175d3a0d42bea6b4e6b0b3013a38b26264f181a3e1ebcf7630171ba993c58 |
| S8 | serve.go | `if fi.Mode().Perm() != 0o700 {` becomes `if fi.Mode().Perm()&0o077 != 0 {` | `TestCAInitStateDir/mode_0500` | 04f798df73444aa9688bce25a0d03ab0095b263753ed904cd3263101432dc3cf |
| S9 | serve.go | `if fi.Mode().Perm() != 0o700 {` becomes `if fi.Mode().Perm()&0o700 != 0o700 {` | `TestCAInitStateDir/mode_0755` | 4f81b7b867154fc765091458a02a650f776f1988942e3d0d989b7e71b286e88f |
| S10 | serve.go | `_ = os.MkdirAll(dir, 0o700)` added as the first statement of `checkStateDir` | `TestCAInitStateDir/absent` | 8eb0839a63205123dc98d6162650dfa1481ff012e83e84b9f6b19ec9f873c758 |

S1 to S6 and S7 to S10 were first run on the tree at W1 (16d8575). After the sixth commit (T2, below) S7 to S10 were run again on the final tree of the test file, with the same results and the same sha256 pairs. S1 to S6 were not run again: neither docs/backends/piv.md (27f5ada6e7a31985ada9f16d095fec73f1db4ff51e7548d8405206b57f6f4515) nor cmd/keyroster/runbook_test.go (9c40d62666610ba39c2a8383ff1d92f2d1d4f210b1a5e126df72f97ff845ef9e) changed in T2; the sha256 of both is equal before and after it.

## The mutants of the second round (the final tree)

S1 to S10 were run again on the final tree, adapted where the text moved, and S11 to S16 are new. The rule is the same: one exact replacement asserted to occur once, the narrow run, the named leaf and its parent as the only failing lines, the file restored with `git checkout --`, sha256 equal before and after, and `git status --short -- cmd internal test docs .github deploy` empty. For S13, S15 and S16 a leaf that already pinned the mutated line was allowed to fail too; none did. Unmutated sha256: docs/backends/piv.md 3228478a198a09ed55e83891e7aa4be643833881e5ec3d29257ccec390e0cc35; cmd/keyroster-signer/serve.go 881824a23272c76dad67f404a386d636c2835aeee805b8cc065d65291f503348; deploy/systemd/keyroster-signer.service 24058153fff8a3e935d67698b9ba41ff3292ef2bf04c9b123eeea7dfe02bd41b; docs/runbooks/signer-install.md ce9598239310656f9db9867d968c5547a1256ca8041500a61475c8f963a7d8bd. The unmutated narrow runs of both packages passed with no skip before the mutants.

| Label | File | Replacement | Failing lines (besides the parent) | sha256 of the mutated file |
|---|---|---|---|---|
| S1 | piv.md | `sudo runuser -u keyroster-signer -- keyroster-signer ca-init --state-dir` becomes `keyroster-signer ca-init --state-dir` | `piv_step_4_ca_init` | 2e5bcea0bd8021037b7d762aba029f2be9856053007e069fa47fbe911faf3687 |
| S2 | piv.md | step 4's `sudo install -d ... /var/lib/keyroster-signer` line removed with its line end | `piv_step_4_ca_init` | 8f44651a49f1507525697ab3b1d9419640649c5ab512e0789e9c1693ca199168 |
| S3 | piv.md | `-o keyroster-signer -g keyroster-signer -m 0700 /var/lib/keyroster-signer` becomes `-o root -g keyroster-signer -m 0700 /var/lib/keyroster-signer` | `piv_step_4_ca_init` | 3497ca0de8a3054c2a79396aaf9511dd7e79545f33f317fedc0c11800ba76544 |
| S4 | piv.md | `-m 0700 /var/lib/keyroster-signer` becomes `-m 0750 /var/lib/keyroster-signer` | `piv_step_4_ca_init` | 5957abf537834d2b6ca58aca261fd7c7eb4c8a19c5882a9560b909f0b055b317 |
| S5 | piv.md | `, and it does not create one` removed | `piv_step_4_ca_init` (the one missing phrase) | 81e691b0c85f54dab1ae506fd3cfca8b856fe5826ba1c0a6e4eb778fd773ce95 |
| S6 | piv.md | the sentence from `` `install-bundle` also runs as the `` through `backend only.`, with its line end, removed, as wrapped over four lines | `piv_step_4_ca_init` (the two missing phrases) | 62177c4d6b6c9a5d4932988d48d18195acda224624edc6e1b36dc9ff7b6d1566 |
| S7 | serve.go | `int64(os.Getuid())` becomes `int64(st.Uid)` | `TestCAInitStateDir/other_owner` | f5f175d3a0d42bea6b4e6b0b3013a38b26264f181a3e1ebcf7630171ba993c58 |
| S8 | serve.go | `if fi.Mode().Perm() != 0o700 {` becomes `if fi.Mode().Perm()&0o077 != 0 {` | `TestCAInitStateDir/mode_0500` | 04f798df73444aa9688bce25a0d03ab0095b263753ed904cd3263101432dc3cf |
| S9 | serve.go | the same `if` becomes `if fi.Mode().Perm()&0o700 != 0o700 {` | `TestCAInitStateDir/mode_0755` | 4f81b7b867154fc765091458a02a650f776f1988942e3d0d989b7e71b286e88f |
| S10 | serve.go | `_ = os.MkdirAll(dir, 0o700)` added as the first statement of `checkStateDir` | `TestCAInitStateDir/absent` | 8eb0839a63205123dc98d6162650dfa1481ff012e83e84b9f6b19ec9f873c758 |
| S11 | piv.md | the install line's `/usr/local/bin/` becomes `/usr/bin/` | `piv_build_installed` | 0f5464263251fa9d105279760a3044123c83bf45abcf78ff5e66a83af6d68285 |
| S12 | piv.md | ``written for a root shell (`sudo -i`)`` becomes `written for any shell` | `piv_step_4_ca_init` (the one missing phrase) | 63855b9fa2363e77385828ed1462e13c7852228704ad6cc0a3a087a1fa523a6c |
| S13 | unit | `ExecStart=/usr/local/bin/keyroster-signer ` becomes `ExecStart=/usr/bin/keyroster-signer ` | `piv_build_installed` (the unit's check) | e0572595efd58ef59b99dba9205ce3890548e5100c722d1f108ba359e0ab3e25 |
| S14 | piv.md | a blank is added after the backslash that ends step 4's `sudo runuser ... ca-init --state-dir /var/lib/keyroster-signer \` line | `piv_step_4_ca_init` (the block comparison only) | a614d30a9c36b8b0890adb236e07ad861978b18ff4dfb93d89f945ab864841a5 |
| S15 | signer-install.md | in section 6's block, `runuser -u keyroster-signer -g keyroster-signer -G tss -- \` becomes `runuser -u keyroster-signer -- \` (matched together with the two lines that follow it, so that it occurs once) | `piv_step_4_ca_init` (the pointer to section 6) | 15f90067de775954bfef86c19c2d9efc5a7215087955f8fe2a3467123310a19c |
| S16 | signer-install.md | `-- cat /var/lib/keyroster-signer/ca-pubkeys.json >/media/transfer/ca-pubkeys.json` becomes `-- cp /var/lib/keyroster-signer/ca-pubkeys.json /media/transfer/ca-pubkeys.json` | `piv_step_4_ca_init` (the pointer to section 4) | 6129c1f5d22cc3e0f89c434fbe84ceb073255020c938afd3e30b38b63fb9c40a |

`piv_step_4_ca_init` and `piv_build_installed` are the leaves of `TestCARotationBackendSteps`.

## The lint run and the sixth commit

After W1, `golangci-lint run ./...` under Linux reported `G302: Expect file permissions to be 0600 or less (gosec)` on the `os.Chmod(dir, 0o700)` of the `owned_0700` leaf in statedir_test.go. Under windows and darwin the file is not compiled and the runs were clean. T2 adds to that line the annotation that the file's other chmod line carries: `//nolint:gosec // G302: the test sets the mode that ca-init requires`. Nothing else changed; T1, R1 and W1 were not rewritten.

## The gates

Run through `scripts/linux.sh` from the worktree:

- The narrow runs of `TestCARotationBackendSteps|TestSecurityDocs` (./cmd/keyroster/) and `TestCAInitStateDir` (./cmd/keyroster-signer/): pass, all leaves. After T2, `TestCAInitStateDir` passes with all five leaves.
- `CGO_ENABLED=1 go test -race -count=1 -timeout 20m ./cmd/keyroster/ ./cmd/keyroster-signer/` on the tree at W1: both ok. After T2 the run of ./cmd/keyroster-signer/ was repeated: ok. The run of ./cmd/keyroster/ was not repeated (no file of that package changed after W1).
- `go vet` and gofmt over both packages: clean at W1; over cmd/keyroster-signer again after T2: clean.
- golangci-lint under linux, windows and darwin: at W1 linux reported the one G302 issue above, windows and darwin 0 issues. After T2: 0 issues under each of the three.
- `bash scripts/dep-firewall.sh` and `bash scripts/testonly-firewall.sh`: clean at W1; not repeated after T2 (no file of theirs changed).
- The second round, on the final tree (before this record's commit): the narrow runs pass (all leaves of `TestCARotationBackendSteps`, `TestSecurityDocs` and `TestCAInitStateDir`, no skip); `CGO_ENABLED=1 go test -race -count=1 -timeout 20m ./cmd/keyroster/ ./cmd/keyroster-signer/` both ok; `go vet` and gofmt over both packages clean; golangci-lint under linux, windows and darwin 0 issues each; `scripts/dep-firewall.sh` and `scripts/testonly-firewall.sh` clean.
- The PR title check (`scripts/check-pr-title.sh`): OK.
- The full gate was not run: the task changes two documents and tests, and the pull request's checks run everything.

## Commits

1. C1 2c8d24f8b01ff1783548fe371c2f73cfc2bce12b docs(quick-261128-st4): plan step 4 of the PIV setup as the signer's user
2. T1 43d4a45faed5e0ececfbbc2f0633c81233ddaeb3 test(signer): ca-init refuses a state directory that is absent, not the caller's or not mode 0700
3. R1 ed0377600b0d7e65b04c95aa37799546ed80ec5c test(cli): pin that step 4 of the PIV setup runs ca-init as the signer's user
4. W1 16d8575796c21a7e417ddc621f0a60e788439d7c docs(piv): run ca-init as the signer's user, on a state directory that root creates
5. T2 a9f7241ea9859a939a848e047202b282c13b2a5b test(signer): annotate the control leaf's chmod for the linter
6. C2 77f26cbdc39f6449825c79117d05c08d6da59f0d docs(quick-261128-st4): record the change
7. T3 afdb530cbd2014d3e0428c5d329e57cb0aed25a5 test(signer): take / as the directory of another owner and skip where the caller owns it
8. R2 9a67f0c5b389b823915d629521c88926c36a7860 test(cli): pin where the PIV build goes, the root shell of step 4's pointers and the block's line ends
9. W2 48973464b2daa347e0fa8de7acb1965a6fd8642b docs(piv): install the PIV build where the unit runs it, and send step 4's reader to a root shell
10. C3 docs(quick-261128-st4): record the second round (this file's update)

## UNVERIFIED

- Step 4's two lines on a real signer host: sudo or sudo-rs, `runuser`, `pcscd` and the polkit rule, the card.
- `install -d` on a state directory that existed before.
- `install-bundle` as the signer's user without group options on a host with the PIV backend.
- The copy of `ca-pubkeys.json` out of the state directory on such a host: the `cat` line of signer-install.md's section 4 and the block of its section 6, run in a root shell on a host with the PIV backend (that runbook is written for the TPM).
- Which `keyroster-signer` `sudo runuser` finds on a signer host (sudo's own search path), and so whether it is the PIV build at `/usr/local/bin`.
- The leaf `other_owner` as root: it skips there, and no CI lane runs the package as root.

What runs in CI: the state directory's refusals (the new test), and the same two steps with the agent backend in test/systemd/smoke.sh. Nothing in CI runs a line of piv.md. piv.md's own banner already says the guide is not validated on hardware.

## Not changed here

Steps 1 to 3 and 5 of docs/backends/piv.md and the rest of that guide apart from its build section and step 4; the paragraph on a second run after step 4; every other guide and runbook, the unit and docs/runbooks/signer-install.md (the new checks read the last two and the mutants S13, S15 and S16 change them and restore them); all product code.
