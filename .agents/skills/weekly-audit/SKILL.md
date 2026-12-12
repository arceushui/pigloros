---
name: weekly-audit
description: Weekly audit of lessons-learned, project skills, agent rules, hooks and AGENTS.md against the past week's owner corrections and merged work, delivered as one pull request. Use every week or when the user asks to audit or update the skills.
---

# Weekly Audit

Run once a week from a fresh worktree off `origin/main`
(see [using-git-worktrees](../using-git-worktrees/SKILL.md)). Deliver one PR;
the owner decides every rule change.

## Audit

1. **Corrections.** Read the week's owner corrections: PR review comments
   (`gh pr list --state merged --search "merged:>=<date>"`, then each PR's
   comments), `task-observer` records, and any feedback notes the owner supplies. For each, check that the rule
   is in the AGENTS.md rule table or the owning skill. Enforce it with code
   when it can be (hook, script, CI oracle); drop a rule whose mistake can no
   longer happen.
2. **Lessons-learned routing.** Every link in
   [lessons-learned](../lessons-learned/SKILL.md) resolves, each new or
   renamed skill has a routing row when it is project-specific, and no
   second checklist has grown there.
3. **Skills.** For each project skill touched or contradicted this week:
   commands still work, references exist, no contradiction with AGENTS.md,
   commands run read-only against real data.
4. **Hooks and guards.** `.claude/settings.json` hooks, `scripts/agent_*_guard.py`
   and their CI steps still match the rule table; add a test for each new
   past mistake.
5. **Stale items.** Remove references to deleted files, closed tickets and
   expired freezes.

## Deliver

Commit only task files, push the branch, open a PR listing each change and the
correction that motivated it, and state anything unverified. Do not label
`ready-to-merge`.
