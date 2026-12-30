# Merging through the merge queue

Every change reaches `main` through [Trunk Merge Queue](https://docs.trunk.io/merge-queue).
The queue tests each pull request on top of the latest `main` **plus every
pull request queued ahead of it**, and merges exactly what it tested. Start each
task branch from the latest `origin/main`. Before each push, fetch and merge
the latest `origin/main` (and the updated parent branch for a stacked pull
request). Do not rebase, amend or force-push a branch that has been pushed.
The queue still runs its own integration test against the current base and
queued pull requests.

```mermaid
flowchart LR
    A["Open draft PR"] --> Q["Quick checks green +<br/>independent review clean"]
    Q --> B["Mark ready:<br/>full CI green"]
    B --> V["ready for review<br/>(automated review)"]
    V --> D["ready-to-merge<br/>label added"]
    D --> F["Trunk tests main + PRs ahead<br/>on a draft test PR"]
    F -- pass --> G["Trunk merges into main"]
    F -- fail --> H["PR removed with a comment;<br/>others re-tested without it"]
```

## Merging a pull request

1. Open the pull request against `main` as a **draft**. Each push to a draft
   runs only the [quick checks](../CONTRIBUTING.md#draft-pull-requests-run-the-quick-checks).
2. The changes get an independent review, re-run after every later change.
   Agents working for the maintainer run that review themselves.
3. Once the quick checks are green and the review is clean, mark the pull
   request ready. That starts the full run on the same commit; wait for it to be
   green, then add `ready for review` for the automated review. To fix anything,
   convert the pull request back to draft, push, and mark it ready again.
4. Once the review is clean and CI is green, the maintainer or an agent
   acting on an explicit request or standing authorization for this PR adds the
   **`ready-to-merge`** label. That label is the only
   way into the queue; `/trunk merge` comments are switched off (see
   [Who can merge](#who-can-merge)). Wait for the required checks on the current
   head before adding it; Trunk also checks GitHub's mergeability state.
5. Wait. Trunk posts its status on the pull request and merges when the queue
   test passes.

Removing the label, or cancelling in the Trunk web app, takes the pull request
out of the queue.

Do **not**:

- press GitHub's Merge button or call the merge API — the `main -> queue only`
  ruleset rejects it, and any merge outside the queue resets every queued
  test;
- rebase, amend or force-push a pushed branch. Before each push, fetch and
  merge `origin/main` and, for a stacked pull request, its updated parent
  branch. The merge queue does not replace this update requirement;
- cancel and re-submit a pull request whose test was reset — Trunk restarts it
  automatically and re-submitting moves it to the back of the queue.

## Who can merge

Merging is a maintainer decision, not a CI check. Agents add the label only when
a direct request or explicit standing authorization covers the PR, independent
review is clean, and required CI is green. They act through the maintainer's
own account, so agents add no collaborator or bot. The AI Review Verdict
workflow turns the `ai-approved` or `ai-changes-requested` label, set by the
review automation after it posts its review comment, into a GitHub review. That
review is advisory input to the independent review: it never adds
`ready-to-merge`, and the ruleset requires no approvals. The approve path
needs the repository setting "Allow GitHub Actions to create and approve pull
requests" turned on. The review is attached to the commit that was current
when the label was added. A late or re-run job leaves a newer verdict
alone, unless the same label was added again within a minute of its own event.
If the head has moved or the verdict label was removed, no review is posted and
both verdict labels and the bot reviews are cleared. If a verdict is lost or the job fails, remove and re-add
`ready for review` (or re-run the failed job) to start a new round. The queue entry point is restricted as follows:

- **Trunk GitHub commands are disabled**, so a `/trunk merge` comment from
  anyone does nothing.
- **Trunk enqueues on the `ready-to-merge` label.** GitHub lets only users
  with triage, write, maintain or admin access, and installed GitHub Apps,
  add labels. Contributors working from forks cannot.
- The only collaborator is the maintainer (`arceushui`). Give a new
  collaborator triage access or above only if they should be able to merge.
- Do not configure Dependabot or any other app to add `ready-to-merge`.
  Dependabot pull requests merge like any other: review, then add the label.
- Members of the Trunk organization (`piglor`) can also submit from the
  Trunk web app, browser extension or CLI. Keep the maintainer as the only
  member, and keep **Allowed Bot Submitters** empty so no bot can submit.

A new push to a queued pull request cancels it in Trunk ("PR pushed to"). If
an author pushes after you labelled the pull request, remove the label, review
the new commits, and add it again.

## Stacked pull requests

Trunk supports [GitHub stacked pull requests](https://docs.github.com/en/pull-requests/get-started/about-stacked-prs):
labelling a pull request in a stack tests that pull request and every pull
request below it in one CI run and merges them together.

If Trunk replies that the pull request "is not part of a stack that targets a
branch with a Merge Queue" for a real GitHub stack, merge the bottom pull
request (the one targeting `main`) through the queue first and continue
upwards as GitHub retargets each pull request, and report the stack to Trunk
support.

## When a queued pull request fails or waits

Trunk's comment on the pull request names the failing required check; open the
linked job log before changing anything.

| Symptom | Usual cause | Action |
|---|---|---|
| "Waiting to enter queue" / **Not Ready** | The pull request's own required checks are red or pending, or it has merge conflicts | Fix or re-run the failing check; resolve conflicts by merging the latest `origin/main` into the branch |
| `ci-gate` is pending for hours | The pull request, or one ahead of it in the queue test, changes a path of a [QEMU guest lane](../CONTRIBUTING.md#qemu-guest-lanes) | Wait for the lane; read its job log if it fails |
| Labelled pull request never enters the queue | Label enqueueing is off in Trunk, or the label name does not match | Check Trunk's label setting (see [Repository configuration](#repository-configuration)), then remove and re-add the label |
| "target branch (`main`) was updated outside of the merge queue" | Something merged without the queue | Nothing; Trunk restarts the affected tests |
| `cargo-crap` fails at "Resolve trusted cargo-crap baseline" | Neither the base commit (after waiting up to 30 minutes for an unfinished `main` run) nor any of the 30 `main` commits before it has a trusted baseline; Rust changes fail closed rather than self-baseline | Wait for `main`'s `ci` run to publish one; Trunk re-tests, or remove and re-add the label afterwards |
| "Waiting for tests to start on a bisection of its batch" | A batch failed and Trunk is isolating the culprit | Nothing; pull requests that pass re-enter the queue |
| Every gate fails within seconds after a scope step error | GitHub's changed-file API was unavailable; the scope jobs fall back to the full gate set, so a repeat means a different problem | Read the scope job log |
| `CodeQL (Rust)` reports "analyses from advanced configurations cannot be processed when the default setup is enabled" | CodeQL **default setup** was enabled for the repository | Settings → Advanced Security → CodeQL analysis → **Switch to advanced** |
| Queue test pull request has no CI at all | The `ci` workflow is disabled | Actions → `ci` → **Enable workflow** |
| `github-advanced-security` fails with "requested model is not supported" | The optional Copilot code-scanning AI findings agent | Not a required check; ignore or disable it |

"Flaky" is not a diagnosis: a retry is reasonable only for a confirmed
infrastructure failure, and a second identical failure is real.

## Repository configuration

For maintainers changing settings; everything above works without touching
these.

- **Trunk:** one queue on `main` (`app.trunk.io`, organization `piglor`) in
  Draft PR mode, so the existing `pull_request` CI runs on Trunk's
  `trunk-merge/*` test pull requests without workflow changes.
- **Rulesets on `main`:**
  - `main -> queue only` — restrict updates, deletions and force pushes; the
    Trunk GitHub App is the only bypass actor, as **Exempt**. Adding a person
    to this bypass list lets merges skip the queue and reset it.
  - `Require Rust quality gates` — required checks `ci-gate`,
    `diff mutation testing`, `Trunk Code Quality` and `CodeQL (Rust)`;
    "require branches to be up to date" stays **off**. `ci-gate` needs every
    blocking CI job directly and checks each result, so no further job of that
    workflow needs to be a required check. It also needs the three
    [QEMU guest lanes](../CONTRIBUTING.md#qemu-guest-lanes), so a failed guest
    run stops a pull request in their scope. A draft run reports `ci-gate`,
    `diff mutation testing` and `CodeQL (Rust)` under `draft-*` names, so they
    stay pending: GitHub counts a skipped required check as passed, and quick
    checks alone must never satisfy the ruleset. Trunk's `trunk-merge/*` test
    pull requests are drafts and always run everything.
  - `main` — pull request required (0 approvals), resolved conversations,
    linear history, CodeQL alerts block (code scanning rule). That rule needs
    an uploaded CodeQL analysis for every head that merges, so the `codeql`
    job runs even for documentation-only pull requests once they are ready;
    skipping it leaves the PR "Not mergeable" and it never enters the queue.
- Trunk must not bypass the two mergeability rulesets: they decide when a pull
  request may enter the queue.
- Keep Trunk's merge method compatible with linear history (squash or rebase).
- **Trunk merge queue settings:** **GitHub commands** disabled (no
  `/trunk` comment commands); label enqueueing enabled with the label
  `ready-to-merge`; **Allowed Bot Submitters** empty. GitHub comments and
  statuses can stay enabled.
- **Label:** create the `ready-to-merge` label once (Issues → Labels).
