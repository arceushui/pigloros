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


def commit(sha: str, parent: str, tree: str, age: float, files=("src/lib.rs",)) -> dict:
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
        "actor": {"login": "trunk-io[bot]", "type": "Bot"},
        "repository": {"full_name": REPOSITORY},
        "head_repository": {"full_name": REPOSITORY},
        "head_commit": {"tree_id": tree},
    }


class Api:
    """A fake GitHub: `history` is main, newest first, one entry per listing."""

    def __init__(self, sha: str, history: list, runs: list) -> None:
        self.sha, self.history, self.runs = sha, history, runs
        self.listings = 0

    def __call__(self, path: str) -> object:
        commits = self.history[min(self.listings, len(self.history) - 1)]
        if path.startswith(f"repos/{REPOSITORY}/commits?"):
            self.listings += 1
            return copy.deepcopy(commits)
        if path.startswith(f"repos/{REPOSITORY}/commits/"):
            known = [entry for entry in self.history[-1] if entry["sha"] == self.sha]
            return copy.deepcopy(known[0])
        return {"workflow_runs": copy.deepcopy(self.runs)}


class DecideTest(unittest.TestCase):
    def setUp(self) -> None:
        self.own = commit("c1", "c0", "t1", age=600)
        self.sleeps: list[float] = []

    def decide(self, api) -> bool:
        tested, reason = scope.decide(
            api, REPOSITORY, "c1", now=lambda: NOW, sleep=self.sleeps.append
        )
        self.assertTrue(reason)
        return tested

    def api(self, runs=None, history=None) -> Api:
        return Api(
            "c1",
            history or [[self.own]],
            [queue_run("t1")] if runs is None else runs,
        )

    def test_a_queue_tested_tree_is_tested(self) -> None:
        self.assertTrue(self.decide(self.api()))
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
                self.assertFalse(self.decide(self.api([queue_run("t1") | {field: value}])))
        impostor = queue_run("t1") | {"actor": {"login": "trunk-io[bot]", "type": "User"}}
        self.assertFalse(self.decide(self.api([impostor])))

    def test_a_missing_field_is_doubt(self) -> None:
        for field in queue_run("t1"):
            if field == "id":
                continue
            run = queue_run("t1")
            del run[field]
            with self.subTest(field=field):
                self.assertFalse(self.decide(self.api([run])))
        for field in ("files", "commit", "sha"):
            own = copy.deepcopy(self.own)
            del own[field]
            with self.subTest(commit_field=field):
                self.assertFalse(self.decide(lambda path, own=own: own))
        for value in (None, {"login": "trunk-io[bot]"}):
            with self.subTest(actor=value):
                self.assertFalse(self.decide(self.api([queue_run("t1") | {"actor": value}])))
        self.assertFalse(self.decide(self.api([queue_run("t1") | {"head_commit": None}])))

    def test_an_api_error_or_unexpected_answer_is_doubt(self) -> None:
        good = self.api()

        def failing(prefix: str):
            def fetch(path: str) -> object:
                if prefix in path:
                    raise subprocess.CalledProcessError(1, "gh")
                return good(path)

            return fetch

        for prefix in ("commits/", "commits?", "/runs?"):
            with self.subTest(prefix=prefix):
                self.assertFalse(self.decide(failing(prefix)))
        for answer in ({}, [], None, {"message": "Not Found"}):
            with self.subTest(answer=answer):
                self.assertFalse(self.decide(lambda path, answer=answer: answer))

    def test_no_queue_run_is_the_full_run(self) -> None:
        self.assertFalse(self.decide(self.api([])))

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
                self.own = commit("c1", "c0", "t1", age=600, files=("src/lib.rs", name))
                self.assertFalse(self.decide(self.api()))
        self.own = commit("c1", "c0", "t1", age=600)
        self.own["files"] = [{"filename": "a.txt", "previous_filename": "Cargo.lock"}]
        self.assertFalse(self.decide(self.api()))

    def test_a_possibly_truncated_file_list_is_the_full_run(self) -> None:
        names = tuple(f"src/{number}.rs" for number in range(scope.FILE_PAGE_LIMIT))
        self.own = commit("c1", "c0", "t1", age=600, files=names)
        self.assertFalse(self.decide(self.api()))

    def test_a_tested_batch_tip_vouches_for_the_commit_below_it(self) -> None:
        tip = commit("c2", "c1", "t2", age=595)
        self.assertTrue(self.decide(self.api([queue_run("t2")], [[tip, self.own]])))

    def test_a_tested_commit_of_a_later_batch_does_not(self) -> None:
        later = commit("c2", "c1", "t2", age=600 - scope.BATCH_SECONDS - 1)
        self.assertFalse(self.decide(self.api([queue_run("t2")], [[later, self.own]])))

    def test_an_earlier_or_side_branch_tree_does_not_count(self) -> None:
        earlier = commit("c0", "base", "t0", age=601)
        self.assertFalse(self.decide(self.api([queue_run("t0")], [[self.own, earlier]])))
        side = commit("side", "c1", "t9", age=599)
        merge = commit("c2", "c1", "t2", age=598)
        merge["parents"].append({"sha": "side"})
        self.assertFalse(self.decide(self.api([queue_run("t9")], [[merge, side, self.own]])))

    def test_a_commit_that_main_does_not_list_is_the_full_run(self) -> None:
        other = commit("c3", "c2", "t3", age=1)
        for history in ([other, self.own], [commit("c3", "c1", "t3", age=1)]):
            with self.subTest(history=history[0]["parents"]):
                self.assertFalse(self.decide(Api("c1", [history, [self.own]], [queue_run("t1")])))

    def test_a_young_commit_waits_once_for_its_batch_tip(self) -> None:
        self.own = commit("c1", "c0", "t1", age=5)
        tip = commit("c2", "c1", "t2", age=1)
        api = self.api([queue_run("t2")], [[self.own], [tip, self.own]])
        self.assertTrue(self.decide(api))
        self.assertEqual(self.sleeps, [scope.SETTLE_SECONDS - 5])

    def test_a_young_commit_without_a_tip_runs_in_full_after_one_wait(self) -> None:
        self.own = commit("c1", "c0", "t1", age=5)
        self.assertFalse(self.decide(self.api([])))
        self.assertEqual(len(self.sleeps), 1)


class MainTest(unittest.TestCase):
    def test_the_output_names_the_decision(self) -> None:
        for tested in (True, False):
            with self.subTest(tested=tested), tempfile.TemporaryDirectory() as directory:
                output = Path(directory, "output")
                environment = {
                    "GITHUB_REPOSITORY": REPOSITORY,
                    "GITHUB_SHA": "c1",
                    "GITHUB_OUTPUT": str(output),
                }
                with mock.patch.dict(os.environ, environment), mock.patch.object(
                    scope, "decide", return_value=(tested, "why")
                ):
                    scope.main()
                self.assertEqual(output.read_text(), f"tested={str(tested).lower()}\n")

    def test_gh_fetch_reads_one_resource(self) -> None:
        completed = subprocess.CompletedProcess([], 0, stdout='{"a": 1}')
        with mock.patch.object(scope.subprocess, "run", return_value=completed) as run:
            self.assertEqual(scope.gh_fetch("repos/x"), {"a": 1})
        self.assertEqual(run.call_args.args[0], ["gh", "api", "--method", "GET", "repos/x"])
        self.assertTrue(run.call_args.kwargs["check"])


if __name__ == "__main__":
    unittest.main()
