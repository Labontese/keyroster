---
phase: quick-261204-shc
plan: 01
type: execute
wave: 1
depends_on: []
files_modified:
  - .github/workflows/scorecard.yml
autonomous: true
requirements: []
must_haves:
  truths:
    - "The Scorecard workflow no longer carries the two-line comment that says ossf/scorecard-action is held at v2.5.0; its `uses:` line (v2.6.0, as #129 left it) is unchanged byte for byte."
    - "No product code changes. No ROADMAP or STATE change. The older task 261124-spb PLAN and SUMMARY are history and are not changed."
---

<objective>
Quick task 261124-spb set ossf/scorecard-action back to v2.5.0 and put a two-line comment above the `uses:` line: "Held at v2.5.0: the container image of v2.6.0 cannot be pulled (ossf/scorecard-action#1752). Take v2.6.0 or later once it can." Pull request #129 (Dependabot's actions group, merged 2026-12-04T02:04:12Z as 9cbfdaf) moved the `uses:` line to v2.6.0 and left the comment, which is now untrue. The image can be pulled: the Scorecard run 47248702518 on 9cbfdaf concluded success and pulled ghcr.io/ossf/scorecard-action:v2.6.0, and ossf/scorecard-action#1752 is closed. Remove the two comment lines.
</objective>

<tasks>

<task type="auto">
  <name>Task 1: remove the hold comment from the Scorecard workflow</name>
  <files>.github/workflows/scorecard.yml</files>
  <action>Remove lines 32 and 33 of the file at 9cbfdaf (the two comment lines, with their line ends) with a script that asserts the two lines occur exactly once as one text. Before the change, check that run 47248702518 is a success on 9cbfdaf with the pull in its log, that #1752 is closed, and that no file outside .planning/ other than the workflow holds "Held at v2.5.0" or "scorecard-action#1752". Nothing else in the file changes.</action>
  <verify><automated>git diff origin/main -- .github/workflows/scorecard.yml && bash scripts/check-pinned-actions.sh</automated></verify>
</task>

</tasks>
