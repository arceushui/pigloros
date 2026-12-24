#!/usr/bin/env python3
"""Decide whether a main push repeats what a merge-queue test already ran.

Writes `tested=true` to GITHUB_OUTPUT only when the GitHub API shows that the
Trunk app's queue test of the same git tree concluded with success and the
commit changes no cache input. Every doubt, failure or unknown state writes
`tested=false`, which runs every job.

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
# A later commit vouches for an earlier one only within the same batch.
BATCH_SECONDS = 120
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


def batch_of(commits: list, sha: str) -> list:
    """Return `sha` and the later first-parent main commits of its batch."""
    by_sha = {commit["sha"]: commit for commit in commits}
    chain = []
    current = commits[0]["sha"]
    while current != sha:
        chain.append(by_sha.get(current))
        if chain[-1] is None or not chain[-1]["parents"]:
            raise FullRun(f"{sha} is not on the first-parent history of main")
        current = chain[-1]["parents"][0]["sha"]
    if sha not in by_sha:
        raise FullRun(f"{sha} is not on the first-parent history of main")
    own = by_sha[sha]
    later = [
        commit for commit in chain if 0 <= _seconds(commit) - _seconds(own) <= BATCH_SECONDS
    ]
    return [own, *later]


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


def tested_run(fetch: Fetch, repository: str, sha: str) -> dict | None:
    """Return the queue run that tested this commit or its batch, if any."""
    commits = fetch(f"repos/{repository}/commits?sha=main&per_page=100")
    trees = {commit["commit"]["tree"]["sha"] for commit in batch_of(commits, sha)}
    runs = fetch(
        f"repos/{repository}/actions/workflows/ci.yml/runs"
        "?event=pull_request&status=success&actor=trunk-io%5Bbot%5D&per_page=100"
    )["workflow_runs"]
    for run in runs:
        if is_queue_success(run, repository) and run["head_commit"]["tree_id"] in trees:
            return run
    return None


def decide(
    fetch: Fetch,
    repository: str,
    sha: str,
    now: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[bool, str]:
    """Return whether the commit was tested, and why."""
    try:
        commit = fetch(f"repos/{repository}/commits/{sha}")
        files = commit["files"]
        if commit["sha"] != sha or len(files) >= FILE_PAGE_LIMIT:
            raise FullRun("the changed files are unknown or may be truncated")
        if changes_cache_input(files):
            raise FullRun("the commit changes a cache input or a workflow")
        run = tested_run(fetch, repository, sha)
        age = now() - _seconds(commit)
        if run is None and 0 <= age < SETTLE_SECONDS:
            sleep(SETTLE_SECONDS - age)
            run = tested_run(fetch, repository, sha)
        if run is None:
            raise FullRun("no successful queue test has the tree of this commit or its batch")
    except FullRun as reason:
        return False, str(reason)
    except Exception as error:  # noqa: BLE001 - any doubt means the full run
        return False, f"the decision failed: {type(error).__name__}: {error}"
    return True, f"queue run {run['id']} ({run['head_branch']}) tested this tree"


def main() -> None:
    tested, reason = decide(gh_fetch, os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"])
    print(f"tested={str(tested).lower()}: {reason}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"tested={str(tested).lower()}\n")


if __name__ == "__main__":
    main()
