#!/usr/bin/env python3
"""Every doubt about a queue test must select the full run."""

from __future__ import annotations

import copy
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import main_run_scope as scope

REPOSITORY = "owner/repo"
NOW = 1_800_000_000.0
MAIN_COMMITS = f"repos/{REPOSITORY}/commits?sha=main&per_page=100"
QUEUE_RUNS = (
    f"repos/{REPOSITORY}/actions/workflows/ci.yml/runs"
    "?event=pull_request&status=success&actor=trunk-io%5Bbot%5D&per_page=100"
)


def commit(sha: str, parent: str, tree: str, age: float = 600, files=("src/lib.rs",)) -> dict:
    date = datetime.fromtimestamp(NOW - age, timezone.utc).isoformat()
    return {
        "sha": sha,
        "parents": [{"sha": parent}],
        "commit": {"tree": {"sha": tree}, "committer": {"date": date}},
        "files": [{"filename": name} for name in files],
    }


def queue_run(tree: str) -> dict:
    return {
        "id": 7,
        "event": "pull_request",
        "path": ".github/workflows/ci.yml",
        "status": "completed",
        "conclusion": "success",
        "head_branch": "trunk-merge/pr-1/uuid",
        "head_sha": f"queue-{tree}",
        "actor": {"login": "trunk-io[bot]", "type": "Bot"},
        "repository": {"full_name": REPOSITORY},
        "head_repository": {"full_name": REPOSITORY},
        "head_commit": {"tree_id": tree},
    }


def passing_jobs() -> list:
    return [
        {"name": name, "conclusion": "success"}
        for name in (*scope.LEFT_OUT_JOBS, scope.SOAK_JOB, "coverage")
    ]


class Api:
    """A fake GitHub that answers only the exact requests the script may make.

    `history` is main, newest first, one entry per listing; `queues` maps a
    queue head to its history.
    """

    def __init__(self, history: list, runs: list, queues: dict, jobs: list) -> None:
        self.history, self.runs, self.queues, self.jobs = history, runs, queues, jobs
        self.listings = 0
        self.requests: list[str] = []
        self.total: int | None = None

    def __call__(self, path: str) -> object:
        self.requests.append(path)
        if path == MAIN_COMMITS:
            listing = self.history[min(self.listings, len(self.history) - 1)]
            self.listings += 1
            return copy.deepcopy(listing)
        if path == f"repos/{REPOSITORY}/commits/c1":
            return copy.deepcopy(next(c for c in self.history[-1] if c["sha"] == "c1"))
        if path == QUEUE_RUNS:
            return {"workflow_runs": copy.deepcopy(self.runs)}
        for head, listing in self.queues.items():
            if path == f"repos/{REPOSITORY}/commits?sha={head}&per_page=100":
                return copy.deepcopy(listing)
        prefix = f"repos/{REPOSITORY}/actions/runs/7/jobs?filter=latest&per_page=100&page="
        if path.startswith(prefix):
            start = (int(path.removeprefix(prefix)) - 1) * 100
            total = len(self.jobs) if self.total is None else self.total
            return {"total_count": total, "jobs": copy.deepcopy(self.jobs[start : start + 100])}
        raise AssertionError(f"unexpected request: {path}")


class DecideTest(unittest.TestCase):
    def setUp(self) -> None:
        self.own = commit("c1", "c0", "t1")
        self.base = commit("c0", "root", "t0")
        self.sleeps: list[float] = []

    def decide(self, api) -> tuple[bool, bool]:
        tested, soak, reason = scope.decide(
            api, REPOSITORY, "c1", now=lambda: NOW, sleep=self.sleeps.append
        )
        self.assertTrue(reason)
        return tested, soak

    def is_tested(self, api) -> bool:
        return self.decide(api)[0]

    def api(self, runs=None, history=None, queues=None, jobs=None) -> Api:
        return Api(
            history or [[self.own, self.base]],
            [queue_run("t1")] if runs is None else runs,
            queues or {},
            passing_jobs() if jobs is None else jobs,
        )

    def batch(self, *, base: str, tree: str = "t2", own_first: bool = True) -> Api:
        """Main is c0, c1, c2; the queue tested `tree` on a branch grown from `base`."""
        tip = commit("c2", "c1" if own_first else "c0", "t2")
        if own_first:
            main = [tip, self.own, self.base]
        else:
            self.own = commit("c1", "c2", "t1")
            main = [self.own, tip, self.base]
        parents = {"c0": "root", "c1": "c0", "c2": "c1"}
        temporary = commit("temp", base, "t-temp")
        head = commit(f"queue-{tree}", "temp", tree)
        head["parents"].append({"sha": "pull"})
        grown = [head, temporary, commit("pull", "c0", "t-pull")]
        grown += [commit(sha, parents[sha], "x") for sha in parents]
        return self.api([queue_run(tree)], [main], {f"queue-{tree}": grown})

    def test_a_queue_tested_tree_is_tested(self) -> None:
        self.assertEqual(self.decide(self.api()), (True, True))
        self.assertEqual(self.sleeps, [])

    def test_only_a_successful_queue_run_of_the_app_in_this_repository_counts(self) -> None:
        changes = {
            "event": "workflow_dispatch",
            "path": ".github/workflows/other.yml",
            "status": "in_progress",
            "conclusion": "failure",
            "head_branch": "feature/trunk-merge/x",
            "actor": {"login": "someone", "type": "User"},
            "repository": {"full_name": "fork/repo"},
            "head_repository": {"full_name": "fork/repo"},
            "head_commit": {"tree_id": "other"},
        }
        for field, value in changes.items():
            with self.subTest(field=field):
                self.assertFalse(self.is_tested(self.api([queue_run("t1") | {field: value}])))
        for actor in (
            {"login": "trunk-io[bot]", "type": "User"},
            {"login": "github-actions[bot]", "type": "Bot"},
        ):
            with self.subTest(actor=actor):
                self.assertFalse(self.is_tested(self.api([queue_run("t1") | {"actor": actor}])))

    def test_every_left_out_job_must_have_succeeded(self) -> None:
        for name in scope.LEFT_OUT_JOBS:
            for conclusion in ("skipped", "failure", "cancelled", None, "missing"):
                jobs = [job for job in passing_jobs() if job["name"] != name]
                if conclusion != "missing":
                    jobs.append({"name": name, "conclusion": conclusion})
                with self.subTest(name=name, conclusion=conclusion):
                    self.assertEqual(self.decide(self.api(jobs=jobs)), (False, False))

    def test_the_soak_is_proven_only_by_its_own_success(self) -> None:
        for conclusion in ("skipped", "failure", None, "missing"):
            jobs = [job for job in passing_jobs() if job["name"] != scope.SOAK_JOB]
            if conclusion != "missing":
                jobs.append({"name": scope.SOAK_JOB, "conclusion": conclusion})
            with self.subTest(conclusion=conclusion):
                self.assertEqual(self.decide(self.api(jobs=jobs)), (True, False))

    def test_every_page_of_jobs_is_read(self) -> None:
        padding = [{"name": f"extra {n}", "conclusion": "success"} for n in range(100)]
        self.assertTrue(self.is_tested(self.api(jobs=padding + passing_jobs())))

    def test_a_truncated_job_list_is_the_full_run(self) -> None:
        short = self.api()
        short.total = len(short.jobs) + 1
        self.assertFalse(self.is_tested(short))
        long = self.api()
        long.total = len(long.jobs) - 1
        self.assertFalse(self.is_tested(long))

    def test_a_shared_job_name_counts_only_if_every_job_passed(self) -> None:
        again = {"name": "fmt", "conclusion": "success"}
        self.assertTrue(self.is_tested(self.api(jobs=[*passing_jobs(), again])))
        for conclusion in ("failure", "skipped", None):
            failed = {"name": "fmt", "conclusion": conclusion}
            for jobs in ([failed, *passing_jobs()], [*passing_jobs(), failed]):
                with self.subTest(conclusion=conclusion, first=jobs[0] is failed):
                    self.assertFalse(self.is_tested(self.api(jobs=jobs)))

    def test_a_missing_field_is_doubt(self) -> None:
        for field in queue_run("t1"):
            if field in ("id", "head_sha"):
                continue
            run = queue_run("t1")
            del run[field]
            with self.subTest(field=field):
                self.assertFalse(self.is_tested(self.api([run])))
        for field in ("files", "commit", "sha"):
            own = copy.deepcopy(self.own)
            del own[field]
            with self.subTest(commit_field=field):
                self.assertFalse(self.is_tested(lambda path, own=own: own))
        for value in (None, {"login": "trunk-io[bot]"}):
            with self.subTest(actor=value):
                self.assertFalse(self.is_tested(self.api([queue_run("t1") | {"actor": value}])))
        self.assertFalse(self.is_tested(self.api([queue_run("t1") | {"head_commit": None}])))
        for field in ("name", "conclusion"):
            jobs = passing_jobs()
            del jobs[0][field]
            with self.subTest(job_field=field):
                self.assertFalse(self.is_tested(self.api(jobs=jobs)))

    def test_an_api_error_or_unexpected_answer_is_doubt(self) -> None:
        def failing(good, part: str):
            def fetch(path: str) -> object:
                if part in path:
                    raise subprocess.CalledProcessError(1, "gh")
                return good(path)

            return fetch

        for part in ("commits/", "sha=main", "/runs?", "/jobs?"):
            with self.subTest(part=part):
                self.assertFalse(self.is_tested(failing(self.api(), part)))
        self.assertFalse(self.is_tested(failing(self.batch(base="c0"), "sha=queue-")))
        for answer in ({}, [], None, {"message": "Not Found"}):
            with self.subTest(answer=answer):
                self.assertFalse(self.is_tested(lambda path, answer=answer: answer))

    def test_no_queue_run_is_the_full_run(self) -> None:
        self.assertFalse(self.is_tested(self.api([])))

    def test_cache_inputs_and_workflows_select_the_full_run(self) -> None:
        for name in (
            "Cargo.lock",
            "crates/a/Cargo.toml",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            "fuzz/.cargo/config.toml",
            ".github/workflows/ci.yml",
            "Dockerfile",
            ".dockerignore",
        ):
            with self.subTest(name=name):
                self.own = commit("c1", "c0", "t1", files=("src/lib.rs", name))
                self.assertFalse(self.is_tested(self.api()))
        self.own = commit("c1", "c0", "t1")
        self.own["files"] = [{"filename": "a.txt", "previous_filename": "Cargo.lock"}]
        self.assertFalse(self.is_tested(self.api()))

    def test_a_possibly_truncated_file_list_is_the_full_run(self) -> None:
        names = tuple(f"src/{number}.rs" for number in range(300))
        self.own = commit("c1", "c0", "t1", files=names)
        self.assertFalse(self.is_tested(self.api()))

    def test_a_tested_batch_tip_vouches_for_the_commits_it_landed(self) -> None:
        self.assertTrue(self.is_tested(self.batch(base="c0")))

    def test_a_batch_does_not_vouch_for_the_commit_it_grew_from_or_earlier(self) -> None:
        for base in ("c1", "c2"):
            with self.subTest(base=base):
                self.assertFalse(self.is_tested(self.batch(base=base)))

    def test_a_tree_older_than_the_commit_does_not_count(self) -> None:
        older = self.batch(base="c0", own_first=False)
        self.assertFalse(self.is_tested(older))
        self.assertNotIn("sha=queue-", " ".join(older.requests))
        self.assertFalse(self.is_tested(self.api([queue_run("t0")])))

    def test_the_base_follows_only_the_first_parents_of_the_queue_branch(self) -> None:
        main = [commit("c3", "c2", "t3"), commit("c2", "c1", "t2"), self.own, self.base]
        head = commit("queue-t3", "temp", "t3")
        head["parents"].append({"sha": "pull"})
        queue = [head, commit("temp", "c1", "x"), commit("pull", "c0", "x"),
                 commit("c1", "c0", "t1"), commit("c0", "root", "t0")]
        api = self.api([queue_run("t3")], [main], {"queue-t3": queue})
        vouched = [
            entry["sha"] for entry in main
            if scope.landed_by(api, REPOSITORY, main, entry["sha"], queue_run("t3"))
        ]
        self.assertEqual(vouched, ["c3", "c2"])

    def vouched(self, main: list, base: str, tree: str) -> list:
        """The commits a run of `tree`, queued on a branch grown from `base`, covers."""
        older = main[[entry["sha"] for entry in main].index(base):]
        head = f"queue-{tree}"
        queue = [commit(head, base, tree), *older]
        api = self.api([queue_run(tree)], [main], {head: queue})
        return [
            entry["sha"] for entry in main
            if scope.landed_by(api, REPOSITORY, main, entry["sha"], queue_run(tree))
        ]

    def test_a_change_queued_with_its_revert_is_not_vouched_for(self) -> None:
        tested = commit("x", "c0", "t")
        bad = commit("c1", "x", "bad")
        main = [commit("y", "c1", "t"), bad, tested, self.base]
        self.assertEqual(self.vouched(main, "x", "t"), ["y", "x"])

    def test_every_commit_with_the_tested_tree_is_covered(self) -> None:
        main = [commit("empty", "x", "t"), commit("x", "c0", "t"), self.base]
        self.assertEqual(self.vouched(main, "x", "t"), ["empty", "x"])

    def test_a_revert_to_the_tested_tree_does_not_vouch_for_what_it_reverted(self) -> None:
        # c0, x (tree t, tested), c1, then a revert of c1 that restores t.
        tested = commit("x", "c0", "t")
        self.own = commit("c1", "x", "bad")
        revert = commit("y", "c1", "t")
        main = [revert, self.own, tested, self.base]
        queue = [commit("queue-t", "c0", "t"), self.base]
        api = self.api([queue_run("t")], [main], {"queue-t": queue})
        self.assertEqual(self.decide(api), (False, False))
        vouched = [
            entry["sha"] for entry in main
            if scope.landed_by(api, REPOSITORY, main, entry["sha"], queue_run("t"))
        ]
        self.assertEqual(vouched, ["y", "x"])

    def test_a_queue_branch_that_does_not_show_its_base_is_doubt(self) -> None:
        for listing in (
            [],
            [commit("queue-t2", "gone", "t2")],
            [commit("queue-t2", "c0", "other"), commit("c0", "root", "t0")],
        ):
            api = self.batch(base="c0")
            api.queues["queue-t2"] = listing
            with self.subTest(listing=[entry["sha"] for entry in listing]):
                self.assertFalse(self.is_tested(api))

    def test_a_tree_on_a_side_branch_of_main_does_not_count(self) -> None:
        side = commit("side", "c1", "t9")
        merge = commit("c2", "c1", "t2")
        merge["parents"].append({"sha": "side"})
        history = [[merge, side, self.own, self.base]]
        self.assertFalse(self.is_tested(self.api([queue_run("t9")], history)))

    def test_a_commit_that_main_does_not_list_is_the_full_run(self) -> None:
        other = commit("c3", "c2", "t3")
        self.assertFalse(self.is_tested(self.api(history=[[other], [self.own]])))

    def test_a_young_commit_waits_once_for_its_batch_tip(self) -> None:
        self.own = commit("c1", "c0", "t1", age=5)
        api = self.batch(base="c0")
        api.history = [[self.own, self.base], api.history[0]]
        self.assertTrue(self.is_tested(api))
        self.assertEqual(self.sleeps, [55])

    def test_a_young_commit_without_a_tip_runs_in_full_after_one_wait(self) -> None:
        self.own = commit("c1", "c0", "t1", age=5)
        self.assertFalse(self.is_tested(self.api([])))
        self.assertEqual(self.sleeps, [55])


class MainTest(unittest.TestCase):
    def test_the_outputs_name_the_decision(self) -> None:
        for tested, soak in ((True, False), (False, False), (True, True)):
            with self.subTest(tested=tested, soak=soak), tempfile.TemporaryDirectory() as work:
                output = Path(work, "output")
                environment = {
                    "GITHUB_REPOSITORY": REPOSITORY,
                    "GITHUB_SHA": "c1",
                    "GITHUB_OUTPUT": str(output),
                }
                with mock.patch.dict(os.environ, environment), mock.patch.object(
                    scope, "decide", return_value=(tested, soak, "why")
                ):
                    scope.main()
                self.assertEqual(
                    output.read_text(),
                    f"tested={str(tested).lower()}\nsoak_proven={str(soak).lower()}\n",
                )

    def test_gh_fetch_reads_one_resource(self) -> None:
        completed = subprocess.CompletedProcess([], 0, stdout='{"a": 1}')
        with mock.patch.object(scope.subprocess, "run", return_value=completed) as run:
            self.assertEqual(scope.gh_fetch("repos/x"), {"a": 1})
        self.assertEqual(run.call_args.args[0], ["gh", "api", "--method", "GET", "repos/x"])
        self.assertTrue(run.call_args.kwargs["check"])


if __name__ == "__main__":
    unittest.main()
