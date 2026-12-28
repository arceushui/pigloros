#!/usr/bin/env python3
"""Decide whether a main push repeats what a merge-queue test already ran.

A push may leave a job out only if that job concluded `success` in a queue test
the Trunk app started for the same git tree, or for the tree of a later `main`
commit whose queue branch grew from a `main` commit older than the pushed one.
`tested=true` in GITHUB_OUTPUT means every job in `LEFT_OUT_JOBS` did so;
`soak_proven=true` means the Windows readiness soak did too. Every doubt,
failure or unknown state writes `false`, which runs the jobs.

The queue run tests the merge of its branch head into its base. Trunk builds
the head on that base, so the tested tree is the head's tree; a commit pushed
to main between the two and reverted before the merge would not be seen. The
daily full run bounds that.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from collections.abc import Callable
from datetime import datetime

QUEUE_APP = "trunk-io[bot]"
QUEUE_BRANCH_PREFIX = "trunk-merge/"
WORKFLOW_PATH = ".github/workflows/ci.yml"
# A batch lands on main one commit at a time, seconds apart. The run of an
# earlier commit can start before the tested tip is there.
SETTLE_SECONDS = 60
# Every job a tested push leaves out, as GitHub names it in a run. The CI policy
# test derives this list from the workflows.
LEFT_OUT_JOBS = (
    "pinned-dependencies",
    "source-policies",
    "owner-bridge-policies",
    "conformance-fixtures",
    "conformance-non-linux",
    "plugin-component-fixtures",
    "third-party-notices / generate",
    "fmt",
    "feature-matrix",
    "test",
    "test shard (1/3)",
    "test shard (2/3)",
    "test shard (3/3)",
    "test-shards",
    "clippy",
    "rustdoc",
    "reference-evaluator-release",
    "dependency-policy (audit / deny / shear)",
    "ledger-windows",
    "docker-build",
    "world-client-wasm",
    "world-client-browser-parity",
    "asan build (nextest archive)",
    "asan shard (remainder-1)",
    "asan shard (remainder-2)",
    "asan shard (remainder-3)",
    "asan shard (conformance-remainder)",
    "asan shard (bundle-coverage)",
    "asan shard (bundle-public-1)",
    "asan shard (bundle-public-2)",
    "asan shard (moat-proof)",
    "static-launcher",
    "credential-custody",
)
SOAK_JOB = "owner-bridge-windows / readiness-soak"
PAGE = 100
# A commit response lists at most this many files on its first page.
FILE_PAGE_LIMIT = 300
# A change to one of these can change what a cache holds, and only a full run
# writes the caches again; a change to the workflows changes what was tested.
CACHE_INPUT_NAMES = ("Cargo.toml", "Cargo.lock", "rust-toolchain", "rust-toolchain.toml")
CACHE_INPUT_PREFIXES = (".github/", ".cargo/", "Dockerfile", ".dockerignore")

Fetch = Callable[[str], object]


class FullRun(Exception):
    """A reason to run every job."""


def gh_fetch(path: str) -> object:
    """Read one GitHub REST resource."""
    completed = subprocess.run(
        ["gh", "api", "--method", "GET", path],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return json.loads(completed.stdout)


def _seconds(commit: dict) -> float:
    date = commit["commit"]["committer"]["date"]
    return datetime.fromisoformat(date.replace("Z", "+00:00")).timestamp()


def changes_cache_input(files: list) -> bool:
    """Whether any changed or renamed path can change a cache."""
    paths = [
        path
        for entry in files
        for path in (entry["filename"], entry.get("previous_filename"))
        if path
    ]
    return any(
        path.rsplit("/", 1)[-1] in CACHE_INPUT_NAMES
        or path.startswith(CACHE_INPUT_PREFIXES)
        or "/.cargo/" in path
        for path in paths
    )


def first_parents(commits: list, head: str) -> list:
    """Return the first-parent history of `head`, as far as `commits` lists it."""
    by_sha = {commit["sha"]: commit for commit in commits}
    history = []
    current = head
    while current in by_sha:
        history.append(by_sha[current])
        parents = by_sha[current]["parents"]
        current = parents[0]["sha"] if parents else None
    return history


def landed_by(fetch: Fetch, repository: str, main: list, sha: str, run: dict) -> bool:
    """Whether the tree `run` tested vouches for `sha`.

    It does for a commit with that tree. It also does for an earlier commit if
    the queue branch grew from a `main` commit older than it, up to the first
    commit after that one to reach the tested tree, and to none if that one
    already has it. A later return to the same tree, such as a revert, proves
    nothing about the commits it reverted.
    """
    tree = run["head_commit"]["tree_id"]
    order = [commit["sha"] for commit in main]
    matches = [
        index for index, commit in enumerate(main) if commit["commit"]["tree"]["sha"] == tree
    ]
    own = order.index(sha)
    if own in matches:
        return True
    if not any(index < own for index in matches):
        return False
    head = run["head_sha"]
    listed = fetch(f"repos/{repository}/commits?sha={head}&per_page={PAGE}")
    history = first_parents(listed, head)
    if not history or history[0]["commit"]["tree"]["sha"] != tree:
        return False
    on_main = set(order)
    base = next((commit["sha"] for commit in history if commit["sha"] in on_main), None)
    if base is None:
        return False
    end = order.index(base)
    tip = max((index for index in matches if index <= end), default=None)
    return tip is not None and tip <= own < end


def job_conclusions(fetch: Fetch, repository: str, run_id: int) -> dict:
    """Return each job name's conclusion in the run's latest attempt.

    A name that several jobs share counts as success only if all of them do.
    """
    jobs: list = []
    page = 1
    while True:
        answer = fetch(
            f"repos/{repository}/actions/runs/{run_id}/jobs"
            f"?filter=latest&per_page={PAGE}&page={page}"
        )
        jobs += answer["jobs"]
        if len(jobs) >= answer["total_count"] or not answer["jobs"]:
            break
        page += 1
    if len(jobs) != answer["total_count"]:
        raise FullRun(f"the job list of queue run {run_id} is truncated")
    conclusions: dict = {}
    for job in jobs:
        if conclusions.get(job["name"], "success") == "success":
            conclusions[job["name"]] = job["conclusion"]
    return conclusions


def is_queue_success(run: dict, repository: str) -> bool:
    """Whether a run is a successful queue test the Trunk app started here."""
    return (
        run["event"] == "pull_request"
        and run["path"] == WORKFLOW_PATH
        and run["status"] == "completed"
        and run["conclusion"] == "success"
        and run["head_branch"].startswith(QUEUE_BRANCH_PREFIX)
        and run["actor"]["login"] == QUEUE_APP
        and run["actor"]["type"] == "Bot"
        and run["repository"]["full_name"] == repository
        and run["head_repository"]["full_name"] == repository
    )


def tested_run(fetch: Fetch, repository: str, sha: str) -> tuple[dict, dict]:
    """Return a queue run that proves every left-out job, and its conclusions."""
    listed = fetch(f"repos/{repository}/commits?sha=main&per_page={PAGE}")
    main = first_parents(listed, listed[0]["sha"])
    if sha not in [commit["sha"] for commit in main]:
        raise FullRun(f"{sha} is not on the first-parent history of main")
    runs = fetch(
        f"repos/{repository}/actions/workflows/ci.yml/runs"
        f"?event=pull_request&status=success&actor=trunk-io%5Bbot%5D&per_page={PAGE}"
    )["workflow_runs"]
    reason = "no successful queue test covers the tree of this commit or its batch"
    for run in runs:
        if not is_queue_success(run, repository) or not landed_by(
            fetch, repository, main, sha, run
        ):
            continue
        conclusions = job_conclusions(fetch, repository, run["id"])
        unproven = [name for name in LEFT_OUT_JOBS if conclusions.get(name) != "success"]
        if not unproven:
            return run, conclusions
        reason = f"queue run {run['id']} did not pass {', '.join(unproven[:3])}"
    raise FullRun(reason)


def decide(
    fetch: Fetch,
    repository: str,
    sha: str,
    now: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[bool, bool, str]:
    """Return whether the commit was tested, whether the soak was too, and why."""
    try:
        commit = fetch(f"repos/{repository}/commits/{sha}")
        files = commit["files"]
        if commit["sha"] != sha or len(files) >= FILE_PAGE_LIMIT:
            raise FullRun("the changed files are unknown or may be truncated")
        if changes_cache_input(files):
            raise FullRun("the commit changes a cache input or a workflow")
        try:
            run, conclusions = tested_run(fetch, repository, sha)
        except FullRun:
            age = now() - _seconds(commit)
            if not 0 <= age < SETTLE_SECONDS:
                raise
            sleep(SETTLE_SECONDS - age)
            run, conclusions = tested_run(fetch, repository, sha)
    except FullRun as reason:
        return False, False, str(reason)
    except Exception as error:  # noqa: BLE001 - any doubt means the full run
        return False, False, f"the decision failed: {type(error).__name__}: {error}"
    soak = conclusions.get(SOAK_JOB) == "success"
    return True, soak, f"queue run {run['id']} ({run['head_branch']}) tested this tree"


def main() -> None:
    tested, soak, reason = decide(
        gh_fetch, os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"]
    )
    outputs = f"tested={str(tested).lower()}\nsoak_proven={str(soak).lower()}\n"
    print(f"{outputs}{reason}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(outputs)


if __name__ == "__main__":
    main()
