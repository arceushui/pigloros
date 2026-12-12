---
name: ci-first-failure
description: Find the first failing hosted CI job and step for a pull request or run and report its log excerpt before any rerun. Use when CI is red, a queue run failed, or the user asks why a check failed.
---

# CI First Failure

Read-only. Report the root cause; do not rerun, cancel, push or relabel unless
the user separately asks. Local Cargo is not run: hosted jobs are the evidence.

## Steps

1. Pick the run. For a PR, list its runs; otherwise use the run id given.

   ```bash
   gh pr checks <pr> --json name,state,link,completedAt
   gh run list --branch <branch> --limit 5 --json databaseId,status,conclusion,createdAt,name
   ```

2. Find the earliest failed job, not the loudest. Order by `completedAt` and
   ignore jobs cancelled because another job failed.

   ```bash
   gh run view <run-id> --json jobs \
     --jq '[.jobs[] | select(.conclusion=="failure") | {name, databaseId, completedAt, steps: [.steps[] | select(.conclusion=="failure") | .name]}] | sort_by(.completedAt)'
   ```

3. Read only that job's failing log.

   ```bash
   gh run view <run-id> --job <job-id> --log-failed
   ```

4. Report: job, first failing step, the decisive log lines (quote them), and
   whether the cause is the change, main's baseline, or CI infrastructure
   (timeout, cache, runner). Say `unknown` when the log does not show it.

A timeout or cancelled-by-timeout job is itself the finding: report the
job's limit and duration. Fix the cause before any rerun.
