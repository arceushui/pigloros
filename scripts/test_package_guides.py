#!/usr/bin/env python3
"""Tests for `package_guides.py`."""

from __future__ import annotations

import contextlib
import hashlib
import io
import tarfile
import tempfile
import unittest
from pathlib import Path

import package_guides

MEMBERS = (*package_guides.GUIDES, *package_guides.LINKED)


class PackageGuidesTest(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.root = self.scratch / "root"
        for name in MEMBERS:
            self.write(self.root / name, name)
        self.output = self.scratch / "pigloros-guides-0.4.0"

    def write(self, path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def run_packager(self, root: Path, output: Path) -> tuple[int, str]:
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            code = package_guides.main(["--root", str(root), str(output)])
        return code, errors.getvalue()

    def refused(self, reason: str) -> None:
        code, errors = self.run_packager(self.root, self.output)
        self.assertEqual(code, 1, errors)
        self.assertIn(reason, errors)
        self.assertFalse(self.output.exists())

    def test_the_folder_and_its_archive_carry_their_own_digests(self) -> None:
        bundle = self.scratch / "pigloros-gateway-0.4.0.tar.gz"
        self.write(bundle, "bundle")
        code, errors = self.run_packager(self.root, self.output)
        self.assertEqual((code, errors), (0, ""))
        listed = (self.output / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            listed,
            [
                f"{hashlib.sha256(name.encode()).hexdigest()}  {name}"
                for name in sorted(MEMBERS)
            ],
        )
        archive = self.scratch / f"{self.output.name}.tar.gz"
        checksum = (self.scratch / f"{archive.name}.sha256").read_text(encoding="utf-8")
        self.assertEqual(
            checksum, f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n"
        )
        with tarfile.open(archive) as tar:
            files = sorted(entry.name for entry in tar.getmembers() if entry.isreg())
        self.assertEqual(
            files,
            sorted(f"{self.output.name}/{name}" for name in (*MEMBERS, "SHA256SUMS")),
        )
        self.assertEqual(bundle.read_text(encoding="utf-8"), "bundle")

    def test_an_existing_output_is_refused(self) -> None:
        self.write(self.scratch / f"{self.output.name}.tar.gz", "")
        self.refused("already exists")

    def test_a_missing_document_is_refused(self) -> None:
        (self.root / package_guides.LINKED[0]).unlink()
        self.refused("is not a plain file")

    def test_a_link_to_a_packaged_document_or_elsewhere_is_accepted(self) -> None:
        self.write(
            self.root / package_guides.GUIDES[0],
            "[a](user-guide.md) [b](../gateway-operator-runbook.md#restore) "
            "[c](#here) [d](https://example.org/x)",
        )
        self.assertEqual(self.run_packager(self.root, self.output), (0, ""))

    def test_a_link_to_a_file_that_is_not_packaged_is_refused(self) -> None:
        self.write(self.root / package_guides.GUIDES[1], "[gone](../merge-queue.md)")
        self.refused("links to ../merge-queue.md, which is not packaged")

    def test_the_committed_guides_package(self) -> None:
        self.assertEqual(self.run_packager(package_guides.ROOT, self.output), (0, ""))


if __name__ == "__main__":
    unittest.main()
