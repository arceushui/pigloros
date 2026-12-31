#!/usr/bin/env python3
"""Run both release table writers against the built row writer.

Usage: release_table_writer_e2e.py --row-writer PATH

The inputs are the synthetic ones of ``test_make_release_table.py``. The row
writer's ``check`` applies the rules of the release build, so this shows that the
build takes what the generator, the measurement run and
``make_provisional_table.py`` write. It also runs the row writer's ``show``.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import epf1_budgets_ci as measurement
import make_provisional_table as provisional
import make_release_table as make
import package_gateway
import test_make_provisional_table as provisional_inputs
import test_make_release_table as synthetic

WRITER: Path
TEST_KEYS = synthetic.ROOT / "crates/pos-core/src/test_trust_keys.rs"


class BuiltRowWriterTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()

    def generate(self, inputs: dict, name: str) -> tuple[int, str, str]:
        command = synthetic.arguments(self.base, inputs, WRITER, self.base / name)
        return synthetic.run(command, self.base)

    def test_the_build_rules_take_the_generated_table(self) -> None:
        for name in ("table", "again"):
            code, _, err = self.generate(synthetic.documents(), name)
            self.assertEqual((0, ""), (code, err))
        first = synthetic.contents(self.base / "table")
        self.assertEqual(first, synthetic.contents(self.base / "again"))
        self.assertEqual(first["replay-local.epf1"], first["replay-air-gapped.epf1"])

    def test_the_build_rules_refuse_a_test_key(self) -> None:
        inputs = synthetic.documents()
        listed = re.findall('"([0-9a-f]{64})"', TEST_KEYS.read_text(encoding="utf-8"))
        inputs["release-trust-local"]["operator_public_key"] = listed[0]
        code, _, err = self.generate(inputs, "table")
        self.assertEqual(1, code)
        self.assertIn("the row writer's check failed", err)
        self.assertFalse((self.base / "table").exists())

    def test_the_build_rules_take_the_provisional_table(self) -> None:
        document = synthetic.blob(package_gateway.FAILURE_POLICY)
        tree = synthetic.git("rev-parse", "HEAD^{tree}")
        trust = {
            mode: {
                "policy_id": "made-up-policy",
                "operator_public_key": synthetic.KEYS[mode],
                "genesis_digest": "33" * 32,
            }
            for mode in make.MODES
        }
        blob_id = synthetic.git("rev-parse", f"HEAD:{package_gateway.FAILURE_POLICY}")
        closure = b"made-up closure manifest"
        measurement.write_provisional_table(
            str(WRITER), self.base, closure, tree, blob_id, document, trust
        )

    def test_show_prints_the_version_and_digest_of_every_record(self) -> None:
        code, _, err = self.generate(synthetic.documents(), "table")
        self.assertEqual((0, ""), (code, err))
        shown = self.show(self.base / "table")
        self.assertEqual((0, ""), (shown.returncode, shown.stderr))
        rows = [line.split() for line in shown.stdout.splitlines()]
        self.assertEqual(
            [
                ["local", "live-local-v1"],
                ["air-gapped", "live-air-gapped-v1"],
                ["local", "replay-v1"],
                ["air-gapped", "replay-v1"],
                ["local", "deterministic-local-v1"],
                ["air-gapped", "deterministic-air-gapped-v1"],
            ],
            [row[:2] for row in rows],
        )
        for row in rows:
            self.assertRegex(row[2], r"^semantic_version=\d+\.\d+\.\d+$")
            self.assertRegex(row[3], r"^profile_digest=[0-9a-f]{64}$")
        # The two replay rows are one record.
        self.assertEqual(rows[2][2:], rows[3][2:])
        self.assertNotEqual(rows[0][3], rows[1][3])

    def test_show_refuses_what_the_build_would_refuse(self) -> None:
        shown = self.show(self.base)
        self.assertNotEqual(0, shown.returncode)
        self.assertEqual("", shown.stdout)

    def test_the_provisional_command_writes_a_table_the_build_takes(self) -> None:
        found = provisional_inputs.inputs(self.base)
        found["row-writer"] = WRITER
        for mode in make.MODES:
            text = provisional_inputs.release_trust(mode, "a").replace(
                "a" * 64, synthetic.KEYS[mode]
            )
            found[f"release-trust-{mode}"].write_text(text, encoding="utf-8")
        clean = mock.patch.object(make.SourceTree, "checkout_problems", return_value=[])
        with clean, contextlib.redirect_stdout(io.StringIO()):
            code = provisional.main(provisional_inputs.command(found))
        self.assertEqual(0, code)
        self.assertEqual(6, len(self.show(found["output"] / "table").stdout.splitlines()))

    def show(self, directory: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [str(WRITER), "show", str(directory)], capture_output=True, text=True
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--row-writer", type=Path, required=True)
    WRITER = parser.parse_args().row_writer.resolve()
    unittest.main(argv=sys.argv[:1])
