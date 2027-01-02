#!/usr/bin/env python3
"""Tests for `make_provisional_table.py`, with a stand-in row writer.

``release_table_writer_e2e.py`` runs the same command with the built row writer.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import check_release_table_tree
import make_provisional_table as provisional
import make_release_table as make
import package_gateway

SCRIPTS = Path(__file__).resolve().parent
# Writes a record of each row that the tree check can read; ``check`` accepts.
WRITER = f"""#!{sys.executable}
import json, sys
from pathlib import Path
sys.path.insert(0, {str(SCRIPTS)!r})
from test_epf1_budgets_ci import epf1
if sys.argv[1] == "write":
    stated = json.loads(Path(sys.argv[3]).read_text())
    for name, row in stated["rows"].items():
        record = epf1(row["scheduler_driver_order"], row["artifact_rules"][0])
        (Path(sys.argv[2]) / f"{{name}}.epf1").write_bytes(record)
"""


def release_trust(mode: str, digit: str) -> str:
    text = (
        f'policy_id = "trial-{mode}"\n'
        f'operator_public_key = "{digit * 64}"\n'
        f'genesis_digest = "{digit * 64}"\n'
        f'deployment_scope = "{mode}"\n'
    )
    return text + ("drift_margin_seconds = 86400\n" if mode == "air-gapped" else "")


def inputs(base: Path) -> dict[str, Path]:
    """Every input of the command, below ``base``; the output does not exist yet."""
    found = {
        "release-trust-local": base / "release-trust-local.toml",
        "release-trust-air-gapped": base / "release-trust-air-gapped.toml",
        "row-writer": base / "writer",
        "evaluator": base / "evaluator",
        "notices": base / "notices",
        "output": base / "made",
    }
    found["release-trust-local"].write_text(release_trust("local", "a"), encoding="utf-8")
    found["release-trust-air-gapped"].write_text(release_trust("air-gapped", "b"), encoding="utf-8")
    found["row-writer"].write_text(WRITER, encoding="utf-8")
    found["row-writer"].chmod(0o755)
    found["notices"].mkdir()
    for name in package_gateway.NOTICE_FILES:
        (found["notices"] / name).write_text(name, encoding="utf-8")
    for name in package_gateway.EVALUATOR_FILES:
        path = found["evaluator"] / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name, encoding="utf-8")
    listed = "".join(
        f"{package_gateway.blake3(name.encode()).hex()}  {name}\n"
        for name in package_gateway.EVALUATOR_FILES
        if name != package_gateway.EVALUATOR_DIGESTS
    )
    (found["evaluator"] / package_gateway.EVALUATOR_DIGESTS).write_text(listed, encoding="utf-8")
    return found


def command(found: dict[str, Path]) -> list[str]:
    return [part for name, path in found.items() for part in (f"--{name}", str(path))]


class ProvisionalTableTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()
        self.inputs = inputs(self.base)
        clean = mock.patch.object(make.SourceTree, "checkout_problems", return_value=[])
        self.checkout = clean.start()
        self.addCleanup(clean.stop)

    def run_command(self) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = provisional.main(command(self.inputs))
        return code, out.getvalue(), err.getvalue()

    def refused(self, reason: str) -> None:
        code, out, err = self.run_command()
        self.assertEqual((1, ""), (code, out), err)
        self.assertIn(reason, err)
        self.assertFalse(self.inputs["output"].exists())
        self.assertEqual([], list(self.base.glob("tmp*")))

    def test_the_table_is_provisional_and_names_the_trial_anchors_and_the_closure(self) -> None:
        code, out, err = self.run_command()
        self.assertEqual((0, ""), (code, err))
        table = self.inputs["output"] / "table"
        closure = self.inputs["output"] / "closure"
        manifest = json.loads((table / "release-table.json").read_text())
        self.assertEqual("a" * 64, manifest["local_anchor"]["operator_public_key"])
        self.assertEqual("b" * 64, manifest["air_gapped_anchor"]["genesis_tps1_digest"])
        stated = (closure / "manifest.json").read_bytes()
        self.assertEqual("0.0.0", json.loads(stated)["bundle_version"])
        self.assertIn(f"closure digest: {package_gateway.blake3(stated).hex()}\n", out)
        root = provisional.measurement.ROOT
        check_release_table_tree.check(table, root, "HEAD", measurement=True)
        with self.assertRaisesRegex(check_release_table_tree.Rejected, "provisional"):
            check_release_table_tree.check(table, root, "HEAD")

    def test_release_trust_the_generator_would_refuse_is_refused(self) -> None:
        local = self.inputs["release-trust-local"]
        other = self.inputs["release-trust-air-gapped"]
        for reason, path, text in (
            ("can't be read", local, "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"),
            ("local release trust.seed is not a field", local,
             release_trust("local", "a") + 'seed = "x"\n'),
            ("local release trust.operator_public_key is missing", local,
             'policy_id = "p"\ngenesis_digest = "x"\ndeployment_scope = "local"\n'),
            ("name one operator key", other, release_trust("air-gapped", "a")),
            ("is for the scope 'air-gapped'", local,
             release_trust("air-gapped", "c")),
            ("drift_margin_seconds is not 86400", other,
             release_trust("air-gapped", "b").replace("86400", "1")),
        ):
            good = path.read_text()
            path.write_text(text, encoding="utf-8")
            with self.subTest(reason):
                if reason == "is for the scope 'air-gapped'":
                    # The extra margin line is not a field of a Local file.
                    path.write_text(text.replace("drift_margin_seconds = 86400\n", ""))
                self.refused(reason)
            path.write_text(good, encoding="utf-8")

    def test_an_output_that_exists_or_is_in_the_source_tree_is_refused(self) -> None:
        self.inputs["output"].mkdir()
        code, _, err = self.run_command()
        self.assertEqual(1, code)
        self.assertIn("already exists", err)
        self.inputs["output"] = provisional.measurement.ROOT / "made-provisional-table"
        self.refused("must be outside the source tree")

    def test_a_checkout_that_is_not_its_commit_is_refused(self) -> None:
        self.checkout.return_value = ["the checkout is not the source tree: Cargo.toml"]
        self.refused("the checkout is not the source tree")

    def test_a_missing_evaluator_file_or_a_failing_writer_is_refused(self) -> None:
        (self.inputs["evaluator"] / "licences.json").unlink()
        self.refused("the evaluator package misses licences.json")
        (self.inputs["evaluator"] / "licences.json").write_text("licences.json")
        self.inputs["row-writer"].write_text("#!/bin/sh\necho refused >&2\nexit 3\n")
        self.refused("the row writer's write failed: refused")


if __name__ == "__main__":
    unittest.main()
