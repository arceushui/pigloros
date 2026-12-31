#!/usr/bin/env python3
"""Run both release table writers against the built row writer.

Usage: release_table_writer_e2e.py --row-writer PATH

The inputs are the synthetic ones of ``test_make_release_table.py``. The row
writer's ``check`` applies the rules of the release build, so this shows that the
build takes what the generator and the measurement run write.
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
import unittest
from pathlib import Path

import epf1_budgets_ci as measurement
import make_release_table as make
import package_gateway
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--row-writer", type=Path, required=True)
    WRITER = parser.parse_args().row_writer.resolve()
    unittest.main(argv=sys.argv[:1])
