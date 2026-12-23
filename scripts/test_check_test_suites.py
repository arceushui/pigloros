#!/usr/bin/env python3
"""Tests for the forgotten test file checker."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts/check_test_suites.py"
SUITE = '[package]\nname = "a"\nautotests = false\n\n[[test]]\nname = "suite"\n'


class TestSuites(unittest.TestCase):
    """Each case builds one crate and runs the checker over it."""

    def check(self, manifest: str, files: dict[str, str]) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as directory:
            crate = Path(directory) / "crates/a"
            for name, text in {"Cargo.toml": manifest, **files}.items():
                path = crate / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(CHECKER), directory], capture_output=True, text=True, check=False
            )

    def test_accepts_modules_and_listed_programs(self) -> None:
        manifest = SUITE + '\n[[test]]\nname = "alone"\n\n[[test]]\nname = "named"\npath = "tests/other.rs"\n'
        files = {
            "tests/suite.rs": 'mod one;\n#[cfg(feature = "x")]\nmod two;\npub mod support;\n',
            "tests/one.rs": "",
            "tests/two.rs": "",
            "tests/alone.rs": "",
            "tests/other.rs": "",
            "tests/support/mod.rs": "",
        }
        result = self.check(manifest, files)
        self.assertEqual((result.returncode, result.stderr), (0, ""))

    def test_refuses_a_forgotten_file(self) -> None:
        result = self.check(SUITE, {"tests/suite.rs": "mod one;\n", "tests/one.rs": "", "tests/two.rs": ""})
        self.assertEqual(result.returncode, 1)
        self.assertIn("crates/a/tests/two.rs", result.stderr)
        self.assertNotIn("one.rs", result.stderr)

    def test_refuses_a_forgotten_directory_program(self) -> None:
        result = self.check(SUITE, {"tests/suite.rs": "", "tests/two/main.rs": ""})
        self.assertEqual(result.returncode, 1)
        self.assertIn("crates/a/tests/two/main.rs", result.stderr)

    def test_a_commented_or_nested_module_does_not_count(self) -> None:
        for body in (
            "// mod one;\n",
            "/*\nmod one;\n*/\n",
            "/* /* */\nmod one;\n*/\n",
            "mod inner {\n    mod one;\n}\n",
        ):
            with self.subTest(body=body):
                result = self.check(SUITE, {"tests/suite.rs": body, "tests/one.rs": ""})
                self.assertEqual(result.returncode, 1)

    def test_a_module_with_a_path_runs_only_that_file(self) -> None:
        for attributes in (
            '#[path = "two.rs"]\n',
            '#[cfg(feature = "x")]\n#[path = "two.rs"]\n',
            '#[path = "two.rs"]\n// Why.\n',
        ):
            with self.subTest(attributes=attributes):
                files = {"tests/suite.rs": f"{attributes}mod one;\n", "tests/one.rs": "", "tests/two.rs": ""}
                result = self.check(SUITE, files)
                self.assertEqual(result.returncode, 1)
                self.assertIn("crates/a/tests/one.rs", result.stderr)
                self.assertNotIn("two.rs", result.stderr)

    def test_ignores_a_crate_that_cargo_discovers(self) -> None:
        result = self.check('[package]\nname = "a"\n', {"tests/one.rs": ""})
        self.assertEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
