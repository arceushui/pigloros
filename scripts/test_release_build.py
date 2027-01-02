#!/usr/bin/env python3
"""Tests for `release_build.py`, on a made-up source tree with a stand-in for cargo."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import package_gateway
import release_build
from test_make_provisional_table import inputs
from test_package_gateway import metadata

SOURCE = (
    "contracts/gateway/v1/openapi.json",
    "fixtures/conformance/inputs/case.json",
    "docs/counterfactual-failure-policy.md",
    "deploy/gateway/plugins.json",
    "deploy/systemd/piglor-gateway.service",
    "LICENSE",
    "Cargo.lock",
    ".cargo/config.toml",
    "scripts/made.py",
)
VERSION = "0.4.0"


class ReleaseBuildTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()
        self.root = self.base / "repo"
        for name in SOURCE:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name, encoding="utf-8")
        (self.root / ".gitignore").write_text("target/\n", encoding="utf-8")
        for command in (
            ("init", "--quiet"),
            ("add", "."),
            ("-c", "user.name=t", "-c", "user.email=t@t", "commit", "--quiet", "-m", "made"),
        ):
            subprocess.run(["git", "-C", str(self.root), *command], check=True)
        found = inputs(self.base)
        self.notices, self.evaluator = found["notices"], found["evaluator"]
        self.closure = self.base / "closure"
        self.table = self.base / "table"
        self.ran: list[tuple[str, ...]] = []
        self.built_with: str | None = None
        self.failing: str | None = None
        self.on_build = lambda: None
        self.program: bytes | None = None
        self.build_environment: dict = {}
        for patch in (
            mock.patch.object(release_build, "ROOT", self.root),
            mock.patch.object(release_build, "execute", self.execute),
            mock.patch.dict(os.environ),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        os.environ.pop("CARGO_TARGET_DIR", None)
        checked = mock.patch.object(release_build.tree_check, "check")
        self.tree_check = checked.start()
        self.addCleanup(checked.stop)

    def execute(self, command: tuple[str, ...], environment: dict | None = None) -> str:
        self.ran.append(command)
        if self.failing in command:
            raise subprocess.CalledProcessError(1, command)
        if command == release_build.BUILD_COMMAND:
            self.build_environment = environment
            self.built_with = environment[release_build.TABLE_VARIABLE]
            program = Path(environment["CARGO_TARGET_DIR"]) / "release/piglor-gateway"
            program.parent.mkdir(parents=True, exist_ok=True)
            built = self.program
            if built is None:
                built = b"program" + (self.table / "row.epf1").read_bytes()
            if built:
                program.write_bytes(built)
            self.on_build()
            return ""
        if command == release_build.METADATA_COMMAND:
            return json.dumps(metadata())
        return f"{command[-1]} output\n"

    def run_build_tool(self, *arguments: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = release_build.main(list(arguments))
        return code, out.getvalue(), err.getvalue()

    def make_closure(self, output: Path | None = None) -> tuple[int, str, str]:
        return self.run_build_tool(
            "closure",
            "--notices", str(self.notices),
            "--evaluator", str(self.evaluator),
            "--output", str(output or self.closure),
        )

    def make_table(self) -> None:
        manifest = (self.closure / "manifest.json").read_bytes()
        rule = f"air-gapped-closure-v1:{package_gateway.blake3(manifest).hex()}"
        self.table.mkdir()
        rows = [{"profile_id": release_build.CLOSURE_ROW, "epf1": "row.epf1"}]
        (self.table / "release-table.json").write_text(json.dumps({"rows": rows}))
        (self.table / "row.epf1").write_bytes(b"\x00" + rule.encode() + b"\x00")

    def build(self, *flags: str, output: str = "release") -> tuple[int, str, str]:
        return self.run_build_tool(
            "build",
            "--table", str(self.table),
            "--closure", str(self.closure),
            "--notices", str(self.notices),
            "--evaluator", str(self.evaluator),
            "--output", str(self.base / output),
            *flags,
        )

    def refused(self, reason: str) -> None:
        code, out, err = self.build()
        self.assertEqual((1, ""), (code, out), err)
        self.assertIn(reason, err)
        self.assertFalse((self.base / "release").exists())
        self.assertEqual([], list(self.base.glob("tmp*")))

    def test_the_closure_needs_no_build_and_is_the_one_the_bundle_holds(self) -> None:
        code, out, err = self.make_closure()
        self.assertEqual((0, ""), (code, err))
        self.assertEqual([release_build.METADATA_COMMAND], self.ran)
        manifest = (self.closure / "manifest.json").read_bytes()
        self.assertEqual(VERSION, json.loads(manifest)["bundle_version"])
        self.assertIn(f"closure digest: {package_gateway.blake3(manifest).hex()}\n", out)
        self.make_table()
        code, out, err = self.build()
        self.assertEqual((0, ""), (code, err))
        release = self.base / "release"
        package = release / f"pigloros-gateway-{VERSION}"
        self.assertEqual(manifest, (package / "closure/manifest.json").read_bytes())
        self.assertEqual(str(self.table), self.built_with)
        self.assertEqual("verify-bundle", self.ran[-2][1])
        record = json.loads((release / "provenance.json").read_text())
        head = release_build.git("rev-parse", "HEAD")
        self.assertEqual(head, record["commit"])
        self.assertFalse(record["measurement"])
        program = b"program" + (self.table / "row.epf1").read_bytes()
        self.assertEqual(hashlib.sha256(program).hexdigest(), record["binary_sha256"])
        self.assertEqual("release table input matches the reviewed tree", record["tree_check"])
        self.assertIn(f"{record['tree_check']}\n", out)
        self.assertEqual(str(self.root / "target"), self.build_environment["CARGO_TARGET_DIR"])
        archive = release / f"pigloros-gateway-{VERSION}.tar.gz"
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), record["bundle_sha256"])
        self.assertEqual(["release-table.json", "row.epf1"], sorted(record["table_blake3"]))
        self.assertIn(f"binary SHA-256: {record['binary_sha256']}\n", out)
        self.tree_check.assert_called_once_with(self.table, self.root, head, False)

    def test_a_measurement_build_is_checked_and_recorded_as_one(self) -> None:
        self.make_closure()
        self.make_table()
        self.assertEqual(0, self.build("--measurement")[0])
        self.assertTrue(self.tree_check.call_args.args[3])
        record = json.loads((self.base / "release/provenance.json").read_text())
        self.assertTrue(record["measurement"])

    def test_a_table_of_another_closure_is_refused_before_the_build(self) -> None:
        self.make_closure()
        self.make_table()
        (self.table / "row.epf1").write_bytes(b"another")
        self.refused("the release table does not name this closure")
        (self.table / "release-table.json").write_text('{"rows": []}')
        self.refused("the release table does not name this closure")
        (self.table / "release-table.json").write_text("{}")
        self.refused("'rows'")
        self.assertNotIn(release_build.BUILD_COMMAND, self.ran)

    def test_a_table_that_is_not_of_the_commit_is_refused(self) -> None:
        self.make_closure()
        self.make_table()
        self.tree_check.side_effect = release_build.tree_check.Rejected("made-up rejection")
        self.refused("made-up rejection")
        self.assertNotIn(release_build.BUILD_COMMAND, self.ran)

    def test_the_program_of_an_earlier_build_is_never_packaged(self) -> None:
        self.make_closure()
        self.make_table()
        stale = self.root / "target/release/piglor-gateway"
        stale.parent.mkdir(parents=True)
        stale.write_bytes(b"program" + (self.table / "row.epf1").read_bytes())
        self.program = b""
        self.refused("the build left no program at")

    def test_a_program_without_the_tables_records_is_refused(self) -> None:
        self.make_closure()
        self.make_table()
        self.program = b"built with another table"
        self.refused("does not hold row.epf1 of the table")

    def test_the_settings_that_change_a_build_are_recorded(self) -> None:
        self.make_closure()
        self.make_table()
        settings = {
            "CARGO_BUILD_TARGET": "x86_64-unknown-linux-gnu",
            "CARGO_PROFILE_RELEASE_LTO": "true",
            "RUSTC": "/opt/rustc",
            "CC": "clang",
            "CFLAGS": "-O3",
        }
        os.environ.update(settings)
        self.assertEqual(0, self.build()[0])
        record = json.loads((self.base / "release/provenance.json").read_text())
        self.assertEqual(settings, {name: record["environment"][name] for name in settings})

    def test_another_closure_in_the_bundle_is_refused(self) -> None:
        self.make_closure()
        self.make_table()
        (self.notices / package_gateway.NOTICE_FILES[0]).write_text("changed")
        self.refused("is not the closure of the first pass")

    def test_a_checkout_that_is_not_its_commit_is_refused(self) -> None:
        self.make_closure()
        self.make_table()
        (self.root / "scripts/added.py").write_text("added")
        self.refused("the checkout is not the source tree")
        code, _, err = self.make_closure(self.base / "another")
        self.assertEqual(1, code)
        self.assertIn("the checkout is not the source tree", err)

    def test_an_untracked_file_outside_the_scripts_is_refused(self) -> None:
        self.make_closure()
        self.make_table()
        added = self.root / "deploy/added.rs"
        added.write_text("added", encoding="utf-8")
        self.refused("the checkout is not the source tree: deploy/added.rs")
        # Hidden from `git status` on this computer only, it still counts.
        (self.root / ".git/info/exclude").write_text("added.rs\n", encoding="utf-8")
        self.refused("the checkout is not the source tree: deploy/added.rs")
        self.assertNotIn(release_build.BUILD_COMMAND, self.ran)

    def test_an_output_that_exists_or_is_in_the_source_tree_is_refused(self) -> None:
        for output, reason in (
            (self.base, "already exists"),
            (self.root / "closure", "must be outside the source tree"),
        ):
            code, _, err = self.make_closure(output)
            self.assertEqual(1, code)
            self.assertIn(reason, err)

    def test_a_failing_command_leaves_no_release(self) -> None:
        self.make_closure()
        self.make_table()
        for failing in ("build", "verify-bundle"):
            self.failing = failing
            with self.subTest(failing):
                self.refused("returned non-zero exit status 1")

    def test_the_commands_are_those_of_the_ci_release_job(self) -> None:
        workflow = Path(__file__).resolve().parent.parent / ".github/workflows/ci.yml"
        text = " ".join(workflow.read_text(encoding="utf-8").replace("\\\n", " ").split())
        for command in (release_build.BUILD_COMMAND, release_build.METADATA_COMMAND):
            self.assertIn(" ".join(command), text)


class ExecuteTests(unittest.TestCase):
    def test_a_command_runs_in_the_source_tree_and_only_the_build_streams(self) -> None:
        self.assertEqual(f"{release_build.ROOT}\n", release_build.execute(("pwd",)))
        self.assertEqual("", release_build.execute(("true",), dict(os.environ)))
        with self.assertRaises(subprocess.CalledProcessError):
            release_build.execute(("false",))


if __name__ == "__main__":
    unittest.main()
