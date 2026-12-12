#!/usr/bin/env python3
"""Tests for scripts/agent_edit_guard.py and its .claude/settings.json hook."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import agent_edit_guard as guard  # noqa: E402


def decision(tool: str, **tool_input: str) -> str | None:
    verdict = guard.check_edit(tool, tool_input)
    return verdict[0] if verdict else None


class CargoLock(unittest.TestCase):
    def test_hand_edits_are_denied(self) -> None:
        self.assertEqual(decision("Edit", file_path="/r/Cargo.lock", old_string="a", new_string="b"), "deny")
        self.assertEqual(decision("Write", file_path="/r/Cargo.lock", content="x"), "deny")

    def test_other_manifests_pass(self) -> None:
        self.assertIsNone(decision("Edit", file_path="/r/Cargo.toml", old_string="a", new_string="b"))


class Comments(unittest.TestCase):
    def test_new_reference_in_comment_is_denied(self) -> None:
        for text in ("// see ADR-087", "/// Per Redmine #1234", "let x = 1; // PR 1940", "    * ticket #1203"):
            self.assertEqual(
                decision("Edit", file_path="/r/a.rs", old_string="", new_string=text), "deny", text
            )

    def test_unchanged_lines_are_not_judged(self) -> None:
        old = "// see ADR-087\nfn a() {}"
        new = "// see ADR-087\nfn b() {}"
        self.assertIsNone(decision("Edit", file_path="/r/a.rs", old_string=old, new_string=new))

    def test_code_and_strings_outside_comments_pass(self) -> None:
        self.assertIsNone(
            decision("Edit", file_path="/r/a.rs", old_string="", new_string='let s = "ADR-087";')
        )

    def test_non_rust_files_pass(self) -> None:
        self.assertIsNone(
            decision("Edit", file_path="/r/a.md", old_string="", new_string="// ADR-087")
        )

    def test_write_diffs_against_existing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.rs"
            path.write_text("// ADR-087\n")
            self.assertIsNone(decision("Write", file_path=str(path), content="// ADR-087\nfn a() {}\n"))
            self.assertEqual(
                decision("Write", file_path=str(path), content="// ADR-087\n// PR #1940\n"), "deny"
            )

    def test_write_to_new_file_is_judged_whole(self) -> None:
        self.assertEqual(decision("Write", file_path="/nonexistent/a.rs", content="// ADR-1\n"), "deny")


class Refinements(unittest.TestCase):
    def test_reindented_existing_reference_passes(self) -> None:
        old = "    // see ADR-069\n    run();"
        new = "        // see ADR-069\n        run();"
        self.assertIsNone(decision("Edit", file_path="/r/a.rs", old_string=old, new_string=new))

    def test_nested_lockfile_is_denied(self) -> None:
        self.assertEqual(
            decision("Write", file_path="/r/fuzz/Cargo.lock", content="x"), "deny"
        )

    def test_reference_inside_string_literal_passes(self) -> None:
        self.assertIsNone(
            decision("Edit", file_path="/r/a.rs", old_string="", new_string='let u = "http://a/#1234";')
        )

    def test_comment_after_string_is_judged(self) -> None:
        self.assertEqual(
            decision("Edit", file_path="/r/a.rs", old_string="", new_string='let s = "x"; // ticket 1234'),
            "deny",
        )

    def test_short_and_worded_references_are_denied(self) -> None:
        for text in ("// fixes #83", "// PR-12", "// issue #1234", "// ticket 1234"):
            self.assertEqual(
                decision("Edit", file_path="/r/a.rs", old_string="", new_string=text), "deny", text
            )

    def test_ordinary_prose_and_colours_pass(self) -> None:
        for text in ("// the issue 2 of the loop", "// a pr 2 thing; step 3", "// color #000000"):
            self.assertIsNone(
                decision("Edit", file_path="/r/a.rs", old_string="", new_string=text), text
            )

    def test_char_and_raw_string_literals_do_not_hide_comments(self) -> None:
        for text in ("let c = '\"'; // see ADR-5", 'let s = r#"a " b"#; // ADR-5', "let c = '\\''; // ADR-5"):
            self.assertEqual(
                decision("Edit", file_path="/r/a.rs", old_string="", new_string=text), "deny", text
            )

    def test_raw_byte_string_does_not_hide_comment(self) -> None:
        for text in ('let x = br"\\"; // ADR-5', 'let x = cr#"a\\"#; // ADR-5'):
            self.assertEqual(
                decision("Edit", file_path="/r/a.rs", old_string="", new_string=text), "deny", text
            )

    def test_raw_string_body_and_lifetimes_are_not_comments(self) -> None:
        for text in ('let s = r#"// ADR-5"#;', "fn a<'a>(x: &'a str) {}", "*ticket1 = 3;"):
            self.assertIsNone(
                decision("Edit", file_path="/r/a.rs", old_string="", new_string=text), text
            )

    def test_non_utf8_existing_file_does_not_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.rs"
            path.write_bytes(b"\xff\xfe")
            self.assertIsNone(decision("Write", file_path=str(path), content="fn a() {}\n"))

    def test_relative_path_resolves_against_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a.rs").write_text("// ADR-087\n")
            verdict = guard.check_edit(
                "Write", {"file_path": "a.rs", "content": "// ADR-087\nfn a() {}\n"}, tmp
            )
            self.assertIsNone(verdict)

    def test_multi_edit_checks_each_edit(self) -> None:
        edits = [
            {"old_string": "a", "new_string": "b"},
            {"old_string": "", "new_string": "// ADR-087"},
        ]
        self.assertEqual(
            guard.check_edit("MultiEdit", {"file_path": "/r/a.rs", "edits": edits})[0], "deny"
        )


class Hook(unittest.TestCase):
    def run_hook(self, payload: dict) -> str:
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "agent_edit_guard.py")],
            input=json.dumps(payload), capture_output=True, text=True, check=True,
        ).stdout

    def test_denial_is_emitted(self) -> None:
        out = json.loads(self.run_hook(
            {"tool_name": "Edit", "tool_input": {"file_path": "/r/Cargo.lock", "old_string": "a", "new_string": "b"}}
        ))
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_malformed_stdin_is_silent(self) -> None:
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "agent_edit_guard.py")],
            input="not json", capture_output=True, text=True, check=True,
        )
        self.assertEqual(result.stdout, "")

    def test_other_tools_and_bad_input_are_silent(self) -> None:
        self.assertEqual(self.run_hook({"tool_name": "Bash", "tool_input": {}}), "")
        self.assertEqual(self.run_hook({"tool_name": "Edit", "tool_input": "x"}), "")

    def test_settings_wire_the_hook(self) -> None:
        settings = json.loads((ROOT / ".claude" / "settings.json").read_text())
        entries = settings["hooks"]["PreToolUse"]
        self.assertTrue(any(
            e["matcher"] == "Edit|Write|MultiEdit"
            and any("agent_edit_guard.py" in h["command"] for h in e["hooks"])
            for e in entries
        ))


if __name__ == "__main__":
    unittest.main()
