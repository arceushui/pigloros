#!/usr/bin/env python3
"""Keep rustup from installing a toolchain or component on its own in CI.

With ``RUSTUP_AUTO_INSTALL: "0"`` a job that uses Rust without installing it
fails with rustup's own message instead of downloading inside some other step.
Reusable workflows do not inherit ``env``, so every workflow file sets it.

A command that clears its environment drops the setting and has to set it
again. Only ``.github/workflows`` and ``scripts`` are read, and no test here
finds a new command of that kind.
"""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
NAME = "RUSTUP_AUTO_INSTALL"
SETTING = f'  {NAME}: "0"'
ACCEPTED = {
    ".py": re.compile(f'"{NAME}": "0"'),
    ".sh": re.compile(rf"(?<![\w$]){NAME}=0(?=\s|$)"),
}
PACKAGER = ROOT / "scripts" / "package-reference-evaluator.sh"
WORKFLOWS = [
    path
    for pattern in ("*.yml", "*.yaml")
    for path in (ROOT / ".github" / "workflows").glob(pattern)
]


def mentions(path: Path) -> list[str]:
    return [line for line in path.read_text().splitlines() if NAME in line]


class AutoInstall(unittest.TestCase):
    def test_every_workflow_disables_it_once_at_the_top_level(self) -> None:
        self.assertTrue(WORKFLOWS)
        for path in WORKFLOWS:
            with self.subTest(workflow=path.name):
                environment = yaml.safe_load(path.read_text()).get("env", {})
                self.assertEqual(environment.get(NAME), "0")
                self.assertEqual(mentions(path), [SETTING])

    def test_scripts_name_it_only_with_the_same_value(self) -> None:
        other = {
            f"{path.relative_to(ROOT).as_posix()}: {line.strip()}"
            for path in (ROOT / "scripts").rglob("*")
            if path.is_file()
            and path.suffix in ACCEPTED
            and path != Path(__file__).resolve()
            for line in mentions(path)
            if NAME in ACCEPTED[path.suffix].sub("", line)
        }
        self.assertEqual(other, set())

    def test_the_image_builder_sets_it_before_it_builds(self) -> None:
        builder = re.split("^FROM ", (ROOT / "Dockerfile").read_text(), flags=re.M)[1]
        self.assertIn(f"\nENV {NAME}=0\n", builder.split("cargo build")[0])
        self.assertEqual(builder.count(NAME), 1)

    def test_the_packager_keeps_it_across_its_cleared_environment(self) -> None:
        function = re.search(
            r"^trusted_rustup\(\) \{\n.*?^\}$", PACKAGER.read_text(), re.M | re.S
        )
        self.assertIsNotNone(function)
        script = (
            "set -eu\n"
            "trusted_tool_path=$PATH user_home=/nonexistent RUSTUP_HOME=/nonexistent\n"
            f"rustup_path=$(command -v env)\n{function.group()}\ntrusted_rustup\n"
        )
        environment = subprocess.run(
            ["bash", "-c", script], capture_output=True, check=True, text=True
        ).stdout
        self.assertIn(f"{NAME}=0", environment.splitlines())


if __name__ == "__main__":
    unittest.main()
