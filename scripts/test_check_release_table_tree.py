#!/usr/bin/env python3
"""Test ``check_release_table_tree.py`` against temporary git repositories."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import check_release_table_tree as checker

DOCUMENT = b"throwaway failure policy\n"
DOCUMENT_PATH = "docs/counterfactual-failure-policy.md"
DOCUMENT_NAME = "failure-policy.md"
IDENTITY = ("-c", "user.name=test", "-c", "user.email=test@example.invalid")


def git(repo: Path, *args: str) -> str:
    command = ["git", "-C", str(repo), *IDENTITY, *args]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


class ReleaseTableTree(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        self.repo = base / "repo"
        self.input = base / "input"
        self.input.mkdir()
        (self.repo / "docs").mkdir(parents=True)
        git(self.repo, "init", "--quiet")
        (self.repo / DOCUMENT_PATH).write_bytes(DOCUMENT)
        self.commit()
        self.item = {
            "path": DOCUMENT_PATH,
            "git_blob_id": git(self.repo, "rev-parse", f"HEAD:{DOCUMENT_PATH}"),
            "blake3": "00" * 32,
        }
        self.manifest = {
            "source_tree_id": git(self.repo, "rev-parse", "HEAD^{tree}"),
            "failure_policy": {
                "file": DOCUMENT_NAME,
                "path": DOCUMENT_PATH,
                "git_mode": "100644",
            },
            "rows": [
                {"profile_id": profile_id, "dossier": f"{profile_id}.md"}
                for profile_id in checker.DETERMINISTIC
            ],
        }
        (self.input / DOCUMENT_NAME).write_bytes(DOCUMENT)
        for profile_id in checker.DETERMINISTIC:
            self.write_dossier(profile_id, self.item)

    def commit(self) -> None:
        git(self.repo, "add", "--all")
        git(self.repo, "commit", "--quiet", "--no-gpg-sign", "-m", "reviewed")

    def write_dossier(self, profile_id: str, item: dict[str, str]) -> None:
        block = json.dumps({"failure_policy": item})
        text = f"# Throwaway dossier\n\n```{checker.BLOCK}\n{block}\n```\n"
        (self.input / f"{profile_id}.md").write_text(text, encoding="utf-8")

    def run_check(self, commit: str = "HEAD") -> tuple[int, str]:
        (self.input / checker.MANIFEST).write_text(json.dumps(self.manifest), encoding="utf-8")
        arguments = ["--input", str(self.input), "--repo", str(self.repo), "--commit", commit]
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            status = checker.main(arguments)
        return status, output.getvalue()

    def use_path(self, path: str) -> None:
        self.manifest["failure_policy"]["path"] = path
        for profile_id in checker.DETERMINISTIC:
            self.write_dossier(profile_id, {**self.item, "path": path})

    def assert_rejected(self, reason: str, commit: str = "HEAD") -> None:
        status, output = self.run_check(commit)
        self.assertEqual(status, 1, output)
        self.assertIn(reason, output)

    def test_matching_input_passes(self) -> None:
        self.assertEqual(self.run_check()[0], 0)

    def test_tree_of_another_commit_is_rejected(self) -> None:
        (self.repo / "other").write_text("later\n", encoding="utf-8")
        self.commit()
        self.assert_rejected("source_tree_id is not the tree")
        self.assertEqual(self.run_check("HEAD~1")[0], 0)

    def test_unknown_commit_is_rejected(self) -> None:
        self.assert_rejected("release table input rejected", "no-such-commit")

    def test_another_blob_id_is_rejected(self) -> None:
        for profile_id in checker.DETERMINISTIC:
            self.write_dossier(profile_id, {**self.item, "git_blob_id": "1" * 40})
        self.assert_rejected("git_blob_id is not the tree's blob")

    def test_differing_items_are_rejected(self) -> None:
        self.write_dossier(checker.DETERMINISTIC[1], {**self.item, "blake3": "11" * 32})
        self.assert_rejected("carry different items")

    def test_another_path_is_rejected(self) -> None:
        self.manifest["failure_policy"]["path"] = "docs/other.md"
        self.assert_rejected("is not the manifest path")

    def test_absent_path_is_rejected(self) -> None:
        self.use_path("docs/absent.md")
        self.assert_rejected("no single entry")

    def test_directory_path_is_rejected(self) -> None:
        self.use_path("docs")
        self.assert_rejected("is not a regular file")

    def test_directory_listing_is_not_the_file(self) -> None:
        # ``docs/`` lists the one file, whose blob ID the dossiers name.
        self.use_path("docs/")
        self.assert_rejected("has no file at 'docs/'")

    def test_pathspec_magic_is_a_literal_path(self) -> None:
        for path in [":(glob)docs/*.md", f":(top){DOCUMENT_PATH}"]:
            self.use_path(path)
            self.assert_rejected("no single entry")

    def test_replaced_blob_is_not_the_reviewed_file(self) -> None:
        replacement = self.input / "replacement"
        replacement.write_bytes(b"replaced\n")
        replacement_id = git(self.repo, "hash-object", "-w", str(replacement))
        git(self.repo, "replace", self.item["git_blob_id"], replacement_id)
        self.assertEqual(self.run_check()[0], 0)
        (self.input / DOCUMENT_NAME).write_bytes(b"replaced\n")
        self.assert_rejected("is not the reviewed tree's file")

    def test_executable_file_is_rejected(self) -> None:
        git(self.repo, "update-index", "--chmod=+x", DOCUMENT_PATH)
        git(self.repo, "commit", "--quiet", "--no-gpg-sign", "-m", "executable")
        self.manifest["source_tree_id"] = git(self.repo, "rev-parse", "HEAD^{tree}")
        self.assert_rejected("is not a regular file")

    def test_manifest_mode_is_checked(self) -> None:
        self.manifest["failure_policy"]["git_mode"] = "100755"
        self.assert_rejected("git_mode is not 100644")

    def test_another_document_is_rejected(self) -> None:
        (self.input / DOCUMENT_NAME).write_bytes(b"edited\n")
        self.assert_rejected("is not the reviewed tree's file")

    def test_dossier_without_one_block_is_rejected(self) -> None:
        dossier = self.input / f"{checker.DETERMINISTIC[0]}.md"
        valid = dossier.read_text(encoding="utf-8")
        for text in ["no block\n", valid + valid, f"```{checker.BLOCK}\n{{}}\n"]:
            dossier.write_text(text, encoding="utf-8")
            self.assert_rejected("release row block")

    def test_missing_row_and_plain_names_are_required(self) -> None:
        self.manifest["rows"][0]["dossier"] = "../outside.md"
        self.assert_rejected("is not a plain file name")
        self.manifest["rows"].pop(0)
        self.assert_rejected("needs one deterministic-local-v1 row")

    def test_malformed_manifest_is_rejected(self) -> None:
        del self.manifest["failure_policy"]
        self.assert_rejected("release table input rejected")


if __name__ == "__main__":
    unittest.main()
