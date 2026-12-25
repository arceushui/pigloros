#!/usr/bin/env python3
"""Keep rustup from installing a toolchain or component on its own in CI.

With ``RUSTUP_AUTO_INSTALL: "0"`` a job that uses Rust without installing it
fails with rustup's own message instead of downloading inside some other step.
Reusable workflows do not inherit ``env``, so every workflow file sets it.

Only ``.github/workflows`` and ``scripts`` are read, and a command that clears
its environment would drop the setting.
"""

from __future__ import annotations

from pathlib import Path
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
NAME = "RUSTUP_AUTO_INSTALL"
SETTING = f'  {NAME}: "0"'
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
            and path.suffix in (".py", ".sh")
            and path != Path(__file__).resolve()
            for line in mentions(path)
            if f'"{NAME}": "0"' not in line
        }
        self.assertEqual(other, set())


if __name__ == "__main__":
    unittest.main()
