#!/usr/bin/env python3
"""Every file that a QEMU evidence guest imports triggers and is recorded by its lane."""

from __future__ import annotations

import fnmatch
import os
import pathlib
import re
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
LANES = {
    "non-interference": ("non-interference-qemu.yml", "qemu-non-interference.sh"),
    "plugin-conformance": ("plugin-conformance-qemu.yml", "qemu-plugin-conformance.sh"),
    "qemu-evidence": ("qemu-closure-evidence.yml", "qemu-closure-evidence.sh"),
}
RELATIVE_FILE = re.compile(r"(?<![\w/}.])\.\.?/[\w./-]*\w\.\w+")
PROVENANCE = re.compile(r"^provenance_files=\(\n(.*?)^\)", re.MULTILINE | re.DOTALL)


def guest_sources(root: pathlib.Path, guest: str) -> set[str]:
    """Return the guest file and every file reached through relative Nix paths."""
    found: set[str] = set()
    pending = [guest]
    while pending:
        name = pending.pop()
        if name in found:
            continue
        found.add(name)
        if not name.endswith(".nix"):
            continue
        code = re.sub(r"(?m)^\s*#.*$", "", (root / name).read_text(encoding="utf-8"))
        for path in RELATIVE_FILE.findall(code):
            pending.append(os.path.normpath(os.path.join(os.path.dirname(name), path)))
    return found


def recorded_files(script: str) -> set[str]:
    match = PROVENANCE.search(script)
    if match is None:
        raise AssertionError("the producer has no provenance_files list")
    return set(match.group(1).split())


def pull_request_paths(workflow: str) -> list[str]:
    return yaml.load(workflow, Loader=yaml.BaseLoader)["on"]["pull_request"]["paths"]


def untriggered(sources: set[str], patterns: list[str]) -> set[str]:
    return {
        source
        for source in sources
        if not any(fnmatch.fnmatchcase(source, pattern) for pattern in patterns)
    }


class QemuGuestSources(unittest.TestCase):
    def test_every_lane_triggers_on_and_records_its_guest_sources(self) -> None:
        for lane, (workflow, producer) in LANES.items():
            with self.subTest(lane=lane):
                sources = guest_sources(ROOT, f"deploy/nixos/{lane}/guest.nix")
                self.assertIn("deploy/nixos/rust-programs.nix", sources)
                patterns = pull_request_paths(
                    (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8")
                )
                self.assertEqual(untriggered(sources, patterns), set())
                script = (ROOT / "scripts" / producer).read_text(encoding="utf-8")
                self.assertEqual(sources - recorded_files(script), set())

    def test_imports_are_followed_and_comments_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "guest").mkdir()
            (root / "guest/guest.nix").write_text(
                "# import ./unused.nix\n[ (import ../shared.nix) ./run.sh ]\n",
                encoding="utf-8",
            )
            (root / "shared.nix").write_text("import ./deep.nix\n", encoding="utf-8")
            (root / "deep.nix").write_text("{ }\n", encoding="utf-8")
            self.assertEqual(
                guest_sources(root, "guest/guest.nix"),
                {"guest/guest.nix", "shared.nix", "deep.nix", "guest/run.sh"},
            )

    def test_a_dropped_file_is_reported(self) -> None:
        self.assertEqual(
            recorded_files("provenance_files=(\n  a.nix\n  b.nix\n)\n"), {"a.nix", "b.nix"}
        )
        with self.assertRaises(AssertionError):
            recorded_files("files=()\n")
        patterns = pull_request_paths("on:\n  pull_request:\n    paths: [a/**, c.nix]\n")
        self.assertEqual(untriggered({"a/x.nix", "b.nix"}, patterns), {"b.nix"})


if __name__ == "__main__":
    unittest.main()
