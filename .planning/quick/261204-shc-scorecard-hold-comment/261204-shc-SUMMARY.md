---
phase: quick-261204-shc
plan: 01
subsystem: ci-workflows
tags: [ci, scorecard, comment]
status: complete
requires: []
provides: ["a Scorecard workflow whose comments match its pin"]
affects: []
key-files:
  modified: [.github/workflows/scorecard.yml]
decisions:
  - "The two comment lines that said ossf/scorecard-action is held at v2.5.0 are removed; the `uses:` line (v2.6.0) is not touched."
requirements: []
metrics:
  completed: 2026-12-04
actuals:
  tasks: 1
  commits: 3
plan_head_before: 9cbfdafc81b2424ec041987672e21117014cab2a
---

# Quick 261204-shc Plan 01: the Scorecard workflow no longer says scorecard-action is held at v2.5.0

Workflow comment change only; no behaviour and no product code.

## What the comment said, and why it is untrue now

Quick task 261124-spb set `ossf/scorecard-action` back to v2.5.0 and put two comment lines above the `uses:` line: "Held at v2.5.0: the container image of v2.6.0 cannot be pulled (ossf/scorecard-action#1752). Take v2.6.0 or later once it can." The owner's decision then was that when Dependabot proposes v2.6.0 again, that pull request waits until the image can be pulled.

Pull request #129 (Dependabot's actions group, merged 2026-12-04T02:04:12Z as 9cbfdaf) moved the `uses:` line to v2.6.0 and left the comment, so the comment contradicted the line below it.

## Proof that the image can be pulled

Read with `scripts/gh-as-bot.sh` on 2026-12-04:

- At 2026-12-04T02:08:51Z: run 47248702518 (event `push`, head 9cbfdafc81b2424ec041987672e21117014cab2a) has conclusion `success`.
- In the same run's log, read at the same time, three lines:
  - `/usr/bin/docker pull ghcr.io/ossf/scorecard-action:v2.6.0` (log time 02:06:47Z)
  - `Digest: sha256:7f092e5a4a363af001cca6cdb04f111e212173ba602336104394e7febc2c6e48`
  - `Status: Downloaded newer image for ghcr.io/ossf/scorecard-action:v2.6.0`
- At 2026-12-04T02:08:54Z: ossf/scorecard-action#1752 has state `closed`, closed_at 2026-11-24T21:25:01Z.

Before the change: the two lines occur exactly once in `.github/workflows/scorecard.yml` (lines 32 and 33 at 9cbfdaf), and no other file outside `.planning/` holds `Held at v2.5.0` or `scorecard-action#1752` (`git grep` over the tree at 9cbfdaf, excluding `.planning/`: only those two lines).

## The change

`.github/workflows/scorecard.yml`, two lines removed, nothing added:

```diff
@@ -29,8 +29,6 @@ jobs:
       - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
         with:
           persist-credentials: false
-      # Held at v2.5.0: the container image of v2.6.0 cannot be pulled
-      # (ossf/scorecard-action#1752). Take v2.6.0 or later once it can.
       - uses: ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5 # v2.6.0
         with:
           results_file: results.sarif
```

The change was applied by a script that asserts the two lines occur exactly once as one text.

## Gates

- `git diff origin/main -- .github/workflows/scorecard.yml`: two removed lines, none added, as above.
- The file holds no carriage return (count 0); `git diff --check` is clean; the file's one line that names `ossf/scorecard-action` is the `uses:` line at v2.6.0.
- `bash scripts/check-pinned-actions.sh`: exit 0, "all 55 uses: references in .github/workflows are pinned to commit SHAs".
- `git diff --name-only origin/main...HEAD` lists the workflow and the PLAN (the SUMMARY joins them with the commit that adds this file).
- The scan of the staged added lines: exit 0 for the PLAN and for this SUMMARY. For the workflow commit the staged change has no added lines, and the scan exits 1 on an empty set of added lines; there was nothing to scan.
- `PR_TITLE='ci(scorecard): remove the comment that held scorecard-action at v2.5.0' bash scripts/check-pr-title.sh`: "PR title OK".
- Each commit carries one `gpgsig` header; author Daniel Gustafsson, committer keyroster-bot.
- Not run: Go tests, lint and build. No Go code changes; the pull request's own checks run.

## UNVERIFIED

A Scorecard run with this exact file. No check of a pull request runs the Scorecard workflow (it runs on a push to main, on a schedule and by hand); the first run on main after the merge shows it.

## Commits

- `docs(quick-261204-shc): plan the removal of the hold comment in the Scorecard workflow` (the PLAN)
- `ci(scorecard): remove the comment that held scorecard-action at v2.5.0` (scorecard.yml)
- `docs(quick-261204-shc): record the removal` (this SUMMARY)

## Not changed here

The older task's PLAN and SUMMARY (261124-spb) are history and are not edited. No ROADMAP or STATE change.
