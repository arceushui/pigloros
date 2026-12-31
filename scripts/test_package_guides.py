#!/usr/bin/env python3
"""Tests for `package_guides.py`."""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import re
import tarfile
import tempfile
import unittest
from pathlib import Path

import package_guides

MEMBERS = (*package_guides.GUIDES, *package_guides.LINKED)


ROOT = Path(__file__).resolve().parent.parent
SECOND_PLACE = "/mnt/keys/gateway"
OPTION = " --resident-second-place "
ELSEWHERE = "/media/keys/gateway"


def lines_of(path: str) -> list[str]:
    return (ROOT / path).read_text(encoding="utf-8").splitlines()


def serve_of(path: str) -> str:
    """The last ``ExecStart`` of a unit file or a sample in a guide."""
    return [line.strip() for line in lines_of(path) if line.strip().startswith("ExecStart=/")][-1]


class SecondPlaceSampleTest(unittest.TestCase):
    local = serve_of("deploy/systemd/drop-ins/local-erasure.conf")
    air_gapped = serve_of("deploy/systemd/drop-ins/air-gapped-local-erasure.conf")

    def test_each_erasure_drop_in_names_the_second_place_and_may_lack_it(self) -> None:
        for name, serve in (
            ("local-erasure.conf", self.local),
            ("air-gapped-local-erasure.conf", self.air_gapped),
        ):
            self.assertTrue(serve.endswith(f"{OPTION}{SECOND_PLACE}"), serve)
            self.assertIn(
                f"ReadWritePaths=-{SECOND_PLACE}", lines_of(f"deploy/systemd/drop-ins/{name}")
            )

    def test_every_later_exec_start_keeps_the_second_place(self) -> None:
        previews = " --allow-positive-registration"
        erasure = " --require-local-erasure"
        for path, expected in (
            ("docs/guides/setup-guide.md", f"{self.local}{previews}"),
            ("scripts/epf1_budgets/drop-ins/positive-registration.conf",
             f"{self.local}{previews}"),
            ("scripts/epf1_budgets/drop-ins/air-gapped-positive-registration.conf",
             f"{self.air_gapped}{previews}"),
            ("apps/piglor-gateway/README.md",
             self.local.replace(erasure, f" --require-local-fork-authority{erasure}")),
        ):
            with self.subTest(path):
                self.assertIn(expected, [line.strip() for line in lines_of(path)])

    def test_each_sample_for_another_directory_is_the_erasure_drop_in_with_it(self) -> None:
        guide = (ROOT / "docs/resident-keys-operator-guide.md").read_text(encoding="utf-8")
        samples = [
            [line.strip() for line in block.splitlines() if line.strip()]
            for block in re.findall(r"```ini\n(.*?)```", guide, re.DOTALL)
        ]
        expected = [
            [
                "[Service]",
                "ExecStart=",
                serve.replace(SECOND_PLACE, ELSEWHERE),
                f"ReadWritePaths=-{ELSEWHERE}",
            ]
            for serve in (self.local, self.air_gapped)
        ]
        self.assertEqual(expected, samples)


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

    def test_a_link_to_a_packaged_document_or_elsewhere_is_kept(self) -> None:
        text = (
            "[a](user-guide.md) [b](../gateway-operator-runbook.md#restore) "
            "[c](#here) [d](https://example.org/x)"
        )
        self.write(self.root / package_guides.GUIDES[0], text)
        self.assertEqual(self.run_packager(self.root, self.output), (0, ""))
        packaged = self.output / package_guides.GUIDES[0]
        self.assertEqual(packaged.read_text(encoding="utf-8"), text)

    def test_a_link_to_a_file_that_is_not_packaged_becomes_its_path(self) -> None:
        for name in (package_guides.GUIDES[1], package_guides.LINKED[2]):
            self.write(self.root / name, "See [the\n`[unit]` file](../../deploy/a.service#x).")
        self.assertEqual(self.run_packager(self.root, self.output), (0, ""))
        for name, path in (
            (package_guides.GUIDES[1], "deploy/a.service"),
            (package_guides.LINKED[2], "deploy/a.service"),
        ):
            self.assertEqual(
                (self.output / name).read_text(encoding="utf-8"),
                f"See the\n`[unit]` file (`{path}` in the source code).",
            )

    def test_the_same_input_gives_the_same_bytes(self) -> None:
        self.assertEqual(self.run_packager(self.root, self.output), (0, ""))
        os.utime(self.root / package_guides.GUIDES[0], (1, 1))
        again = self.scratch / "again" / self.output.name
        again.parent.mkdir()
        self.assertEqual(self.run_packager(self.root, again), (0, ""))
        for name in (f"{self.output.name}.tar.gz", f"{self.output.name}.tar.gz.sha256"):
            self.assertEqual(
                (self.scratch / name).read_bytes(), (again.parent / name).read_bytes()
            )

    def test_the_committed_documents_package_without_a_broken_link(self) -> None:
        self.assertEqual(self.run_packager(package_guides.ROOT, self.output), (0, ""))
        for name in MEMBERS:
            packaged = (self.output / name).read_text(encoding="utf-8")
            for _, target, _heading in package_guides.LINK.findall(packaged):
                if target and "://" not in target:
                    self.assertTrue(((self.output / name).parent / target).is_file(), target)
        for name in package_guides.GUIDES:
            source = (package_guides.ROOT / name).read_bytes()
            self.assertEqual((self.output / name).read_bytes(), source, name)


if __name__ == "__main__":
    unittest.main()
