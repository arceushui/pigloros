## Agent instructions

Before starting any task, read `CONTEXT.md` for domain vocabulary and `README.md` for the project overview.

For a current-behavior audit or documentation update, use the checked-in implementation source as evidence. Decision records, tickets, and plans describe intent or history; they do not prove current implementation behavior. Do not consult external project records for a source-only behavior audit.

Before writing code, read `.agents/skills/lessons-learned/SKILL.md` — it documents every mistake made in prior sessions so you don't repeat them.

### Worktree isolation

Every task MUST run in its own `git worktree` — never work directly on `main`. Name the worktree after the task or ticket (e.g. `#83-hasher-port`). Commit from the worktree, then remove it when done.

```bash
git fetch origin main
git worktree add ../pigloros-<task-name> -b <branch-name> origin/main
cd ../pigloros-<task-name>
# ... work ...
git worktree remove ../pigloros-<task-name>
```

### Issue tracker

Redmine: `redmine.piglor.com/projects/pigloros`. GitHub Issues (`arceushui/pigloros`) is for community contributions. See `.agents/issue-tracker.md`.

### Multi-agent models

Use the project model-selection policy in `.agents/model-policy.md` when delegating implementation and independent review work.

### Triage labels

Default five-label vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `.agents/triage-labels.md`.

### Domain knowledge

- **CONTEXT.md** — domain glossary (use exact terms, don't drift to synonyms)
- **Architecture decisions** — project history and intent, not proof of current behavior
- **Notion** — design docs and Wave specs (MCP configured)
- See `.agents/domain.md` for consumer rules

### Coverage and quality gates

Hosted CI is the evidence for build, test, lint, coverage and mutation results.
Do not run Cargo locally: push the branch and read the jobs
(`gh run view <run-id> --log-failed`). Only `cargo generate-lockfile` may run
locally; the versioned `.githooks/pre-commit` hook runs `cargo fmt --check` and
Clippy on commit, so keep `core.hooksPath=.githooks`. A commit or merge may
skip that hook with `--no-verify`, because CI runs the same checks; never skip
the push hook.

CI enforces the workspace gates: `cargo fmt`, Clippy (pedantic, warnings
denied), `cargo nextest run --workspace --all-features --locked --run-ignored
all`, doctests via `cargo test --doc -- --include-ignored`, and coverage via
`cargo llvm-cov nextest` at 99% lines and regions. If new code cannot be
covered by a test, **remove it** — don't leave dead branches. The 1% tolerance
is only for LLVM regions with no source mapping; it does not exempt tests or
production code.

### Merging

Merge only through the Trunk merge queue, which enqueues pull requests labelled
`ready-to-merge`. Add that label only when an explicit maintainer request or
standing authorization covers the PR, its independent review is clean
(re-reviewed after every later change), and required CI is green. Green checks
alone are not merge authority. `/trunk merge` comments are disabled. Never press
Merge or call the GitHub merge API. Before each push, fetch and merge the latest
`origin/main` and, for a stacked PR, its updated parent branch. Never rebase,
amend, or force-push a pushed branch. A real fix may be pushed while
the PR is queued; it ejects the PR, so review and verify the new head before
relabeling within the same explicit authorization. See
[`docs/merge-queue.md`](docs/merge-queue.md).

### Features and sizing

- **0 → 1** (new crate, plugin, or binary): architecture-first, ADR required
- **0 → many** (test expansion): keep tests focused on public interfaces (seams), not internals
- **MVP ≠ simplest** — cut the thinnest slice *of the final architecture*, built on the seams the full vision requires (ports, schema versions, documented extension points). Never ship a shortcut that must be thrown away when the future arrives

### Agent rules

Each rule the owner has had to repeat, with what enforces it. When the owner
corrects an agent, fix the mistake and add the rule here; enforce it with code
when it can be, and drop a rule once its mistake can no longer happen.

| Rule | Enforced by |
| --- | --- |
| No local Cargo except `cargo generate-lockfile` | `scripts/agent_command_guard.py` (Claude Code `PreToolUse` hook in `.claude/settings.json`) denies it; tested by `scripts/test_agent_command_guard.py` in CI |
| Never hand-edit `Cargo.lock`; new or changed Rust comment lines carry no ADR, Redmine, ticket or PR numbers | `scripts/agent_edit_guard.py` (Claude Code `PreToolUse` hook on `Edit\|Write` in `.claude/settings.json`) denies it; tested by `scripts/test_agent_edit_guard.py` in CI |
| Never skip the push hook (`git push --no-verify`) or override or unset `core.hooksPath` without the owner's approval; a commit or merge may skip the pre-commit hook, because CI runs the same checks | Same guard asks the owner |
| Never rebase, amend or force-push a pushed branch | Same guard asks the owner |
| Fetch and merge the latest `origin/main` and updated parent branch before each push | Judgment call — nothing enforces it |
| Merge only through the Trunk queue | Branch protection and the queue (`docs/merge-queue.md`) |
| Stale `Cargo.lock` after a merge: restore main's lock first, and run `cargo generate-lockfile` only if the hook still rejects it | `.githooks/pre-commit` and the `pinned-dependencies` job in `ci.yml` reject a lock Cargo would change, both through `scripts/check_staged_lockfiles.sh` (tested by `scripts/test_pre_commit_lockfile.py` in CI); the restore order is a judgment call |
| Label `ready-to-merge` only with explicit maintainer authorization, a clean independent review, and green CI | Judgment call — nothing enforces it |
| Root-cause the first failing job before a rerun | Judgment call — nothing enforces it |
| Report PR verification complete only after required CI is green on the pushed head | Judgment call — no status-reporting gate enforces it |
| Comment audits inspect the full contents of every in-scope file, verify behavior claims against current source and tests, and list unverified external claims separately | the user-level `/no-comments` skill, `.agents/skills/rust-quality-gates/references/code-edits.md`, and `.agents/skills/code-review/SKILL.md`; reviewer judgment |
| No legacy or compatibility shims; replace directly | Judgment call — review finding |
| A slow CI lane rebuilds only what its inputs changed: key a cached build by its input hash (signed when it enters a trust chain), store multi-GB results where they are not evicted (release assets, not the 10 GB Actions cache), and never cache by disabling a check | Per-lane workflow policy oracles pin the cache steps, for example `scripts/check_qemu_closure_workflow_policy.py` for the QEMU kernel cache; when to add a cache is a judgment call |

### Pull Request Workflow

When opening a pull request:

- Include the Redmine ticket ID (for example, `[#1234]`) in the PR title or description. For community PRs tied to a GitHub-only issue with no Redmine ticket, reference the GitHub issue instead (see `.agents/issue-tracker.md`).
- Open the PR as a draft, which runs only the quick checks on each push. Once they are green and the PR's own review is clean, mark it ready (`gh pr ready`), which starts the full run on the same commit. To fix anything later, convert it back to draft (`gh pr ready --undo`), push, then mark it ready again. See [`docs/merge-queue.md`](docs/merge-queue.md).
- Once the PR's own review is clean and the full run is green, add the `ready for review` label. That starts an automated Gemini review, which posts its review as a PR comment and sets exactly one of `ai-approved` or `ai-changes-requested`; the AI Review Verdict workflow records that label as a GitHub review, clears the opposite label and removes `ready for review` so the next round can start; adding `ready for review` clears any old verdict labels. After adding `ready for review`, watch the PR (for example with `gh pr view --json labels,comments`). On `ai-changes-requested`, read the review comment, convert the PR back to draft, fix every finding, merge `origin/main` and push; once it is marked ready and the full run is green again, add `ready for review` again. The labels record the automated review; they never replace the independent review or the owner's `ready-to-merge` decision, and the automation never adds `ready-to-merge`.
