#!/usr/bin/env python3
"""Test the pinned tool installer and how workflows may install Cargo tools."""

import copy
import hashlib
import io
import os
import pathlib
import re
import subprocess
import tarfile
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/install-pinned-tool.sh"
PINNED = ("cargo-modules", "cargo-depgraph", "cargo-fuzz")
# The tools CI takes from install-action. Add a name only after finding it, with
# a digest, in the manifests of the pinned action.
ACTION_TOOLS = frozenset({
    "cargo-about", "cargo-audit", "cargo-crap", "cargo-deny", "cargo-llvm-cov",
    "cargo-mutants", "cargo-nextest", "cargo-shear", "covgate", "wasm-pack",
})
PINNED_OR_BINSTALL = re.compile(r"cargo-(?:binstall|depgraph|fuzz|modules)\b")
CARGO_INSTALL = re.compile(r"\bcargo(?:[ \t]+[+-]\S+)*[ \t]+b?install\b")


def strings(node):
    """Every string in a workflow except the display names."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key != "name":
                yield from strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from strings(value)
    elif isinstance(node, str):
        yield node


def install_errors(workflow: dict) -> list[str]:
    """How one workflow installs a tool in a way the repository forbids."""
    errors = []
    allowed = {f"bash scripts/install-pinned-tool.sh {tool}" for tool in PINNED}
    for text in strings(workflow):
        joined = text.replace("\\\n", " ")
        if PINNED_OR_BINSTALL.search(joined) and text not in allowed:
            errors.append(f"only the pinned installer may name this tool: {text!r}")
        if CARGO_INSTALL.search(joined):
            errors.append(f"cargo install and binstall are not allowed: {text!r}")
    for job in workflow.get("jobs", {}).values():
        for step in job.get("steps", []):
            if not str(step.get("uses", "")).lower().startswith("taiki-e/install-action@"):
                continue
            inputs = step.get("with", {})
            if inputs.get("fallback") != "none":
                errors.append(f"install-action needs fallback: none: {inputs}")
            if set(inputs) - {"tool", "fallback"}:
                errors.append(f"install-action takes only tool and fallback: {inputs}")
            tools = [t for t in re.split(r"[,\s]+", str(inputs.get("tool", ""))) if t]
            if not tools or any(t.partition("@")[0] not in ACTION_TOOLS for t in tools):
                errors.append(f"install-action may install only listed tools: {inputs}")
    return errors


def workflows() -> dict[str, dict]:
    paths = sorted((ROOT / ".github/workflows").glob("*.y*ml"))
    return {path.name: yaml.safe_load(path.read_text(encoding="utf-8")) for path in paths}


def archive(members: dict[str, bytes], links: dict[str, str] | None = None) -> bytes:
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tar.addfile(info)
    return data.getvalue()


PROGRAM = b"#!/bin/sh\n"
# Stands in for curl: records its arguments, then serves FIXTURE or fails as
# curl does for a missing file.
FAKE_CURL = """#!/bin/sh
printf '%s\\n' "$@" >>"$CALLS"
while [ "$1" != --output ]; do shift; done
[ -f "$FIXTURE" ] || exit 22
cp "$FIXTURE" "$2"
"""


class InstallerTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = pathlib.Path(temporary.name)
        (self.work / "path").mkdir()
        curl = self.work / "path/curl"
        curl.write_text(FAKE_CURL, encoding="utf-8")
        curl.chmod(0o755)
        self.bin = self.work / "cargo/bin"
        self.calls = self.work / "calls"

    def run_bash(self, *arguments: str, download: bytes | None) -> subprocess.CompletedProcess:
        fixture = self.work / "download"
        if download is not None:
            fixture.write_bytes(download)
        environment = {
            **os.environ,
            "PATH": f"{self.work / 'path'}{os.pathsep}{os.environ['PATH']}",
            "CARGO_HOME": str(self.work / "cargo"),
            "FIXTURE": str(fixture),
            "CALLS": str(self.calls),
        }
        return subprocess.run(
            ["bash", *arguments], env=environment, capture_output=True, text=True, check=False
        )

    def install(self, download: bytes | None, sha256: str | None = None):
        if sha256 is None:
            sha256 = hashlib.sha256(download or b"").hexdigest()
        # $0 differs from the sourced file, so the script only defines the function.
        return self.run_bash(
            "-c", 'source "$1"; shift; install_archive "$@"', "test", str(SCRIPT),
            "cargo-fuzz", "https://example.invalid/tool.tar.gz", sha256,
            download=download,
        )

    def installed(self) -> list[str]:
        return sorted(path.name for path in self.bin.glob("*"))

    def test_installs_only_the_named_program(self) -> None:
        result = self.install(archive({"cargo-fuzz": PROGRAM, "extra": PROGRAM}))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installed(), ["cargo-fuzz"])
        self.assertEqual((self.bin / "cargo-fuzz").read_bytes(), PROGRAM)
        self.assertTrue(os.access(self.bin / "cargo-fuzz", os.X_OK))
        arguments = self.calls.read_text(encoding="utf-8").split("\n")
        self.assertIn("=https", arguments)
        self.assertIn("--fail", arguments)

    def test_rejects_a_wrong_digest_before_unpacking(self) -> None:
        result = self.install(b"not even an archive", sha256="0" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum did NOT match", result.stderr)
        self.assertNotIn("tar:", result.stderr)
        self.assertEqual(
            self.calls.read_text(encoding="utf-8").strip().split("\n")[-1],
            "https://example.invalid/tool.tar.gz",
        )
        self.assertEqual(self.installed(), [])

    def test_rejects_a_missing_file(self) -> None:
        result = self.install(None)
        self.assertEqual(result.returncode, 22)
        self.assertEqual(self.installed(), [])

    def test_rejects_an_archive_without_the_program(self) -> None:
        for name, download in (
            ("absent", archive({"other": PROGRAM})),
            ("nested", archive({"dir/cargo-fuzz": PROGRAM})),
            ("empty", archive({"cargo-fuzz": b""})),
            ("link", archive({"other": PROGRAM}, {"cargo-fuzz": "other"})),
        ):
            with self.subTest(name):
                result = self.install(download)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(self.installed(), [])

    def test_each_tool_downloads_its_pinned_release_and_checks_it(self) -> None:
        for tool in PINNED:
            with self.subTest(tool):
                self.calls.unlink(missing_ok=True)
                result = self.run_bash(str(SCRIPT), tool, download=archive({tool: PROGRAM}))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("checksum did NOT match", result.stderr)
                url = self.calls.read_text(encoding="utf-8").strip().split("\n")[-1]
                self.assertRegex(
                    url, rf"^https://github\.com/.+/releases/download/.+/{tool}-\d+\.\d+\.\d+-"
                )
                self.assertEqual(self.installed(), [])

    def test_rejects_a_tool_without_a_pin(self) -> None:
        for arguments in ((), ("cargo-deny",)):
            with self.subTest(arguments):
                result = self.run_bash(str(SCRIPT), *arguments, download=None)
                self.assertEqual(result.returncode, 1)
                self.assertIn("no pin for tool", result.stderr)
                self.assertFalse(self.calls.exists())


class WorkflowPolicyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.workflows = workflows()

    def test_workflows_install_tools_only_the_allowed_ways(self) -> None:
        for name, workflow in self.workflows.items():
            with self.subTest(name):
                self.assertEqual(install_errors(workflow), [])

    def test_the_pinned_tools_are_installed_by_the_script(self) -> None:
        found = set(strings(self.workflows))
        for tool in PINNED:
            self.assertIn(f"bash scripts/install-pinned-tool.sh {tool}", found)

    def test_a_change_to_the_installer_runs_the_fuzz_workflow(self) -> None:
        triggers = self.workflows["fuzz.yml"].get(True, self.workflows["fuzz.yml"].get("on"))
        self.assertIn("scripts/install-pinned-tool.sh", triggers["pull_request"]["paths"])

    def assert_rejected(self, step: dict, reason: str) -> None:
        workflow = copy.deepcopy(self.workflows["ci.yml"])
        workflow["jobs"]["depgraph"]["steps"].append(step)
        errors = install_errors(workflow)
        self.assertTrue(any(reason in error for error in errors), (step, errors))

    def test_rejects_other_ways_to_install(self) -> None:
        action = "taiki-e/install-action@073e1fd0bc889c9aee68dbaaa927cde1b5653a83"

        def install(tool: str, **inputs: str) -> dict:
            return {"uses": action, "with": {"tool": tool, **inputs}}

        for tool in PINNED:
            self.assert_rejected(install(tool, fallback="none"), "only the pinned installer")
            self.assert_rejected(install(f"{tool}@1.0.0", fallback="none"), "listed tools")
            self.assert_rejected({"run": f"cargo install {tool}"}, "cargo install")
            self.assert_rejected({"run": f"cargo binstall -y {tool}"}, "cargo install")
            self.assert_rejected(
                {"run": f"curl -LO https://example.invalid/{tool}.tgz"}, "only the pinned"
            )
            self.assert_rejected(
                {"run": f"bash scripts/install-pinned-tool.sh {tool} && true"}, "only the pinned"
            )
        for command in (
            "cargo +nightly install some-tool",
            "cargo --locked install some-tool",
            "cargo \\\n  binstall some-tool",
        ):
            self.assert_rejected({"run": command}, "cargo install")
        self.assert_rejected({"uses": "cargo-bins/cargo-binstall@main"}, "only the pinned")
        self.assert_rejected(install("cargo-binstall", fallback="none"), "listed tools")
        self.assert_rejected(install("cargo-nextest"), "fallback: none")
        self.assert_rejected(install("cargo-nextest", fallback="cargo-binstall"), "fallback: none")
        self.assert_rejected(
            install("cargo-nextest", fallback="none", checksum="false"), "only tool and fallback"
        )
        for tool in ("cargo-outdated", "cargo-deny,cargo-outdated", "${{ env.TOOL }}", ""):
            self.assert_rejected(install(tool, fallback="none"), "listed tools")


if __name__ == "__main__":
    unittest.main()
