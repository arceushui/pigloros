#!/usr/bin/env python3
"""Each QEMU evidence lane triggers on every file that its guest names.

Files named by a relative path must also be in the lane's provenance list.
"""

from __future__ import annotations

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
REPOSITORY_FILE = re.compile(r'repository \+ "/([^"]+\.\w+)"')
PROVENANCE = re.compile(r"^provenance_files=\(\n(.*?)^\)", re.MULTILINE | re.DOTALL)


def without_comments(text: str) -> str:
    return re.sub(r"(?m)(^|\s)#.*$", "", text)


def guest_sources(root: pathlib.Path, guest: str) -> tuple[set[str], set[str]]:
    """Return the files reached by relative paths and those named from the root."""
    found: set[str] = set()
    named: set[str] = set()
    pending = [guest]
    while pending:
        name = pending.pop()
        if name in found:
            continue
        found.add(name)
        if not name.endswith(".nix"):
            continue
        code = without_comments((root / name).read_text(encoding="utf-8"))
        named.update(REPOSITORY_FILE.findall(code))
        for path in RELATIVE_FILE.findall(code):
            pending.append(os.path.normpath(os.path.join(os.path.dirname(name), path)))
    return found, named


def recorded_files(script: str) -> set[str]:
    match = PROVENANCE.search(script)
    if match is None:
        raise AssertionError("the producer has no provenance_files list")
    return set(without_comments(match.group(1)).split())


def pull_request_paths(workflow: str) -> list[str]:
    return yaml.load(workflow, Loader=yaml.BaseLoader)["on"]["pull_request"]["paths"]


def glob(pattern: str) -> re.Pattern[str]:
    parts = re.split(r"(\*\*|\*)", pattern)
    wildcards = {"**": ".*", "*": "[^/]*"}
    return re.compile("".join(wildcards.get(part, re.escape(part)) for part in parts))


def triggers(source: str, patterns: list[str]) -> bool:
    """Apply the patterns in order; a later `!` pattern removes an earlier match."""
    matched = False
    for pattern in patterns:
        if glob(pattern.removeprefix("!")).fullmatch(source):
            matched = not pattern.startswith("!")
    return matched


def untriggered(sources: set[str], patterns: list[str]) -> set[str]:
    return {source for source in sources if not triggers(source, patterns)}


class QemuGuestSources(unittest.TestCase):
    def test_every_lane_triggers_on_and_records_its_guest_sources(self) -> None:
        for lane, (workflow, producer) in LANES.items():
            with self.subTest(lane=lane):
                sources, named = guest_sources(ROOT, f"deploy/nixos/{lane}/guest.nix")
                self.assertIn("deploy/nixos/rust-programs.nix", sources)
                patterns = pull_request_paths(
                    (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8")
                )
                self.assertEqual(untriggered(sources | named, patterns), set())
                script = (ROOT / "scripts" / producer).read_text(encoding="utf-8")
                self.assertEqual(sources - recorded_files(script), set())

    def test_imports_are_followed_and_comments_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "guest").mkdir()
            (root / "guest/guest.nix").write_text(
                "# import ./unused.nix\n"
                '[ (import ../shared.nix) ./run.sh (repository + "/data/a.json") ] # ./no.sh\n',
                encoding="utf-8",
            )
            (root / "shared.nix").write_text("import ./deep.nix\n", encoding="utf-8")
            (root / "deep.nix").write_text("{ }\n", encoding="utf-8")
            self.assertEqual(
                guest_sources(root, "guest/guest.nix"),
                (
                    {"guest/guest.nix", "shared.nix", "deep.nix", "guest/run.sh"},
                    {"data/a.json"},
                ),
            )

    def test_a_dropped_file_is_reported(self) -> None:
        self.assertEqual(
            recorded_files("provenance_files=(\n  a.nix\n  # b.nix\n  c.nix # d.nix\n)\n"),
            {"a.nix", "c.nix"},
        )
        with self.assertRaises(AssertionError):
            recorded_files("files=()\n")
        patterns = pull_request_paths("on:\n  pull_request:\n    paths: [a/**, c.nix]\n")
        self.assertEqual(untriggered({"a/b/x.nix", "b.nix"}, patterns), {"b.nix"})
        self.assertEqual(untriggered({"a/x.nix", "a/b/x.nix"}, ["a/*"]), {"a/b/x.nix"})
        self.assertEqual(untriggered({"a/x.nix"}, ["a/**", "!a/x.nix"]), {"a/x.nix"})
        self.assertEqual(untriggered({"a/x.nix"}, ["!a/x.nix", "a/**"]), set())


if __name__ == "__main__":
    unittest.main()
