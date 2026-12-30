#!/usr/bin/env python3
"""Tests of the client conformance generator and of the client identity digests."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import client_identity  # noqa: E402
import generate_client_conformance_fixtures as fixtures  # noqa: E402


class Cases(unittest.TestCase):
    def test_the_committed_files_are_the_generated_ones(self) -> None:
        self.assertEqual(fixtures.main(["--check"]), 0)

    def test_written_files_pass_the_check_and_a_changed_one_fails(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            self.assertEqual(fixtures.main([], output), 0)
            self.assertEqual(fixtures.main(["--check"], output), 0)
            (output / "denied/outcome.cbor").write_bytes(b"")
            with contextlib.redirect_stderr(io.StringIO()) as said:
                self.assertEqual(fixtures.main(["--check"], output), 1)
            self.assertIn("denied/outcome.cbor", said.getvalue())

    def test_the_encoder_gives_the_deterministic_forms(self) -> None:
        # RFC 8949 appendix A and section 4.2.1.
        self.assertEqual(fixtures.cbor([23, 24, -1, 1000000]).hex(), "841718182" "01a000f4240")
        self.assertEqual(fixtures.cbor({"aa": None, "b": True}).hex(), "a26162f5626161f6")


class Identity(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for name, content in [
            ("clients/clean-room-cli/pigloros.py", "start"),
            ("clients/clean-room-cli/pigloros_client/api.py", "api"),
            ("clients/clean-room-cli/pigloros_client/__pycache__/api.pyc", "cache"),
            ("clients/clean-room-cli/tests/test_api.py", "test"),
            ("deploy/web/client/app.js", "app"),
            ("contracts/gateway/v1/openapi.json", "{}"),
            (".github/workflows/ci.yml", "chrome-version: 1.2\nchrome-version: 1.2\n"),
            ("Cargo.lock", "lock"),
            ("rust-toolchain.toml", "toolchain"),
        ]:
            self.write(name, content)

    def write(self, name: str, content: str) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def command_line(self) -> dict:
        return client_identity.identity("command-line", None, self.root)

    def test_only_program_files_change_the_command_line_digests(self) -> None:
        before = self.command_line()
        self.write("clients/clean-room-cli/tests/test_api.py", "other")
        self.assertEqual(self.command_line(), before)
        self.write("clients/clean-room-cli/pigloros_client/api.py", "other")
        after = self.command_line()
        self.assertNotEqual(after["source_digest"], before["source_digest"])
        self.assertNotEqual(after["binary_digest"], before["binary_digest"])
        self.assertEqual(after["build_digest"], before["build_digest"])
        self.assertNotEqual(before["source_digest"], before["binary_digest"])

    def test_the_web_digests_cover_the_browser_and_the_pos_program(self) -> None:
        with mock.patch.object(client_identity, "program_digest", return_value=bytes(32)):
            before = client_identity.identity("web", Path("pos"), self.root)
            self.write(".github/workflows/ci.yml", "chrome-version: 1.3\n")
            browser = client_identity.identity("web", Path("pos"), self.root)
        with mock.patch.object(client_identity, "program_digest", return_value=bytes([1]) * 32):
            program = client_identity.identity("web", Path("pos"), self.root)
        self.assertNotEqual(browser["build_digest"], before["build_digest"])
        self.assertNotEqual(program["binary_digest"], browser["binary_digest"])
        self.assertEqual(program["source_digest"], before["source_digest"])

    def test_the_pos_program_is_needed_for_the_web_client_only(self) -> None:
        for client, pos in [("web", None), ("command-line", Path("pos"))]:
            with self.assertRaises(SystemExit):
                client_identity.identity(client, pos, self.root)

    def test_two_browser_pins_are_refused(self) -> None:
        self.write(".github/workflows/ci.yml", "chrome-version: 1\nchrome-version: 2\n")
        with self.assertRaises(SystemExit):
            client_identity.browser_version(self.root)

    def test_b3sum_gives_the_program_digest(self) -> None:
        done = mock.Mock(stdout="ab" * 32 + "\n")
        with mock.patch.object(client_identity.subprocess, "run", return_value=done):
            self.assertEqual(client_identity.program_digest(Path("pos")), bytes([0xAB]) * 32)

    def test_the_declaration_is_printed_with_the_identity(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as said:
            self.assertEqual(client_identity.main(["command-line"]), 0)
        printed = json.loads(said.getvalue())
        self.assertEqual(printed["review"]["state"], "not yet reviewed")
        self.assertFalse(printed["organisationally_independent"])
        self.assertIsNone(printed["implementation"]["organization_id"])


if __name__ == "__main__":
    unittest.main()
