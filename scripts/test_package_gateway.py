#!/usr/bin/env python3
"""Tests for `package_gateway.py`."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import package_gateway
from generate_pmf1_golden_vectors import blake3


def metadata() -> dict:
    """`cargo metadata` of a workspace where the Gateway links one crate."""

    def package(name: str, licence: str | None) -> dict:
        return {"id": name, "name": name, "version": "0.4.0", "license": licence}

    return {
        "packages": [package("piglor-gateway", "MIT"), package("linked", None)],
        "resolve": {
            "nodes": [
                {
                    "id": "piglor-gateway",
                    "deps": [{"pkg": "linked", "dep_kinds": [{"kind": None}]}],
                },
                {"id": "linked", "deps": []},
            ]
        },
    }


class PackageGatewayTest(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.root = self.scratch / "root"
        for name in (
            "contracts/gateway/v1/openapi.json",
            "contracts/gateway/v1/examples/session.json",
            "fixtures/conformance/README.md",
            "fixtures/conformance/inputs/case.json",
            "fixtures/conformance/trust/operator.seed",
            "fixtures/conformance/BLAKE3SUMS",
            "fixtures/conformance/SHA256SUMS",
            "docs/counterfactual-failure-policy.md",
            "deploy/gateway/plugins.json",
            "LICENSE",
            "deploy/systemd/air-gapped/piglor-gateway.service",
            "deploy/systemd/piglor-gateway-resident-keys.sh",
            "deploy/systemd/journald@pigloros.conf",
        ):
            self.write(self.root / name, name)
        (self.root / "deploy/systemd/piglor-gateway-resident-keys.sh").chmod(0o755)
        self.notices = self.scratch / "notices"
        for name in package_gateway.NOTICE_FILES:
            self.write(self.notices / name, name)
        self.evaluator = self.scratch / "evaluator"
        for name in package_gateway.EVALUATOR_FILES:
            self.write(self.evaluator / name, name)
        self.write(
            self.evaluator / "BLAKE3SUMS",
            "".join(
                f"{blake3(name.encode()).hex()}  {name}\n"
                for name in package_gateway.EVALUATOR_FILES
                if name != "BLAKE3SUMS"
            ),
        )
        (self.evaluator / "bin/pos-reference-evaluator").chmod(0o755)
        self.gateway = self.write(self.scratch / "piglor-gateway", "program")
        self.metadata = self.write(self.scratch / "metadata.json", json.dumps(metadata()))
        self.output = self.scratch / "pigloros-gateway-0.4.0"

    def write(self, path: Path, text: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def run_packager(self, *flags: str, output: Path | None = None) -> tuple[int, str]:
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            code = package_gateway.main(
                [
                    "--gateway",
                    str(self.gateway),
                    "--metadata",
                    str(self.metadata),
                    "--notices",
                    str(self.notices),
                    "--evaluator",
                    str(self.evaluator),
                    "--root",
                    str(self.root),
                    *flags,
                    str(output or self.output),
                ]
            )
        return code, errors.getvalue()

    def refused(self, reason: str) -> None:
        code, errors = self.run_packager()
        self.assertEqual(code, 1, errors)
        self.assertIn(reason, errors)
        self.assertFalse(self.output.exists())

    def test_the_closure_lists_its_members_and_no_test_key(self) -> None:
        code, errors = self.run_packager()
        self.assertEqual(code, 0, errors)
        closure = self.output / "closure"
        text = (closure / "manifest.json").read_bytes()
        manifest = json.loads(text)
        canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n"
        self.assertEqual(text, canonical.encode("ascii"))
        self.assertEqual(manifest["format_version"], 1)
        self.assertEqual(manifest["mode_profile_id"], "gateway-mode-air-gapped-v1")
        self.assertEqual(manifest["bundle_version"], "0.4.0")
        paths = [file["path"] for file in manifest["files"]]
        self.assertEqual(
            paths,
            sorted(
                [
                    "LICENSE",
                    "contract/examples/session.json",
                    "contract/openapi.json",
                    "fixtures/README.md",
                    "fixtures/inputs/case.json",
                    "notices/THIRD-PARTY-NOTICES.txt",
                    "notices/third-party-notices.json",
                    "plugins.json",
                    "policy/counterfactual-failure-policy.md",
                    "sbom.cdx.json",
                    *(f"evaluator/{name}" for name in package_gateway.EVALUATOR_FILES),
                ]
            ),
        )
        for file in manifest["files"]:
            data = (closure / file["path"]).read_bytes()
            self.assertEqual(file["size"], len(data), file["path"])
            self.assertEqual(file["blake3"], blake3(data).hex(), file["path"])
        bill = json.loads((closure / "sbom.cdx.json").read_text(encoding="utf-8"))
        self.assertEqual(
            [component["name"] for component in bill["components"]],
            [path for path in paths if path != "sbom.cdx.json"],
        )

    def test_the_release_folder_and_its_archive(self) -> None:
        self.assertEqual(self.run_packager()[0], 0)
        program = json.loads(
            (self.output / "piglor-gateway.sbom.cdx.json").read_text(encoding="utf-8")
        )
        self.assertEqual(program["metadata"]["component"]["name"], "piglor-gateway")
        self.assertEqual([each["name"] for each in program["components"]], ["linked"])
        listed = (self.output / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        digests = dict(reversed(line.split("  ", 1)) for line in listed)
        files = {
            path.relative_to(self.output).as_posix(): path
            for path in self.output.rglob("*")
            if path.is_file() and path != self.output / "SHA256SUMS"
        }
        self.assertEqual(sorted(digests), sorted(files))
        for name, path in files.items():
            self.assertEqual(digests[name], hashlib.sha256(path.read_bytes()).hexdigest())
        archive = self.scratch / "pigloros-gateway-0.4.0.tar.gz"
        checksum = (self.scratch / f"{archive.name}.sha256").read_text(encoding="utf-8")
        self.assertEqual(
            checksum, f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n"
        )
        with tarfile.open(archive) as tar:
            entries = {entry.name: entry for entry in tar.getmembers()}
        root = self.output.name
        self.assertEqual(entries[f"{root}/piglor-gateway"].mode, 0o755)
        self.assertEqual(entries[f"{root}/closure/manifest.json"].mode, 0o644)
        self.assertEqual(
            entries[f"{root}/closure/evaluator/bin/pos-reference-evaluator"].mode, 0o755
        )
        self.assertEqual(
            entries[f"{root}/systemd/piglor-gateway-resident-keys.sh"].mode, 0o755
        )
        self.assertTrue(all(entry.mtime == 0 for entry in entries.values()))

    def test_the_same_input_gives_the_same_archive(self) -> None:
        self.assertEqual(self.run_packager()[0], 0)
        os.utime(self.root / "contracts/gateway/v1/openapi.json", (1, 1))
        again = self.scratch / "again" / self.output.name
        again.parent.mkdir()
        self.assertEqual(self.run_packager(output=again)[0], 0)
        archive = f"{self.output.name}.tar.gz"
        self.assertEqual(
            (self.scratch / archive).read_bytes(), (again.parent / archive).read_bytes()
        )

    def test_a_given_bundle_version_names_the_closure(self) -> None:
        code, errors = self.run_packager("--bundle-version", "2.0.1")
        self.assertEqual((code, errors), (0, ""))
        closure = self.output / "closure"
        manifest = json.loads((closure / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["bundle_version"], "2.0.1")

    def test_an_existing_output_is_refused(self) -> None:
        for name in ("", ".tar.gz", ".tar.gz.sha256"):
            with self.subTest(name=name):
                taken = self.scratch / f"{self.output.name}{name}"
                taken.write_text("", encoding="utf-8")
                code, errors = self.run_packager()
                self.assertEqual(code, 1)
                self.assertIn("already exists", errors)
                taken.unlink()

    def test_a_link_is_refused(self) -> None:
        (self.root / "fixtures/conformance/inputs/link.json").symlink_to("case.json")
        self.refused("is a link or a special file")

    def test_a_linked_folder_is_refused(self) -> None:
        (self.root / "contracts/gateway/v1/linked").symlink_to("examples")
        self.refused("is a link or a special file")

    def test_a_name_a_manifest_may_not_list_is_refused(self) -> None:
        self.write(self.root / "fixtures/conformance/inputs/a b.json", "")
        self.refused("the manifest may not list 'fixtures/inputs/a b.json'")

    def test_a_tilde_is_not_a_listable_character(self) -> None:
        self.write(self.root / "fixtures/conformance/inputs/a~b.json", "")
        self.refused("the manifest may not list 'fixtures/inputs/a~b.json'")

    def test_a_listed_path_has_at_most_255_bytes(self) -> None:
        for length, listed in ((255, True), (256, False)):
            with self.subTest(length=length):
                name = f"fixtures/{'d' * 100}/{'e' * 100}/{'f' * (length - 211)}"
                self.assertEqual(package_gateway.listable(name), listed)
        self.assertFalse(package_gateway.listable("manifest.json"))
        self.assertFalse(package_gateway.listable("a/../b"))

    def test_a_missing_source_folder_is_refused(self) -> None:
        self.notices = self.scratch / "nowhere"
        self.evaluator = self.scratch / "nowhere"
        self.refused("is not a plain directory")

    def test_an_executable_failure_policy_is_refused(self) -> None:
        (self.root / "docs/counterfactual-failure-policy.md").chmod(0o755)
        self.refused("is not a plain document")

    def test_a_partial_evaluator_package_is_refused(self) -> None:
        (self.evaluator / "provenance.json").unlink()
        self.refused("the evaluator package misses provenance.json")

    def test_an_extra_evaluator_file_is_refused(self) -> None:
        self.write(self.evaluator / "bin/another", "")
        self.refused("the evaluator package also holds bin/another")

    def test_a_changed_evaluator_file_is_refused(self) -> None:
        self.write(self.evaluator / "licences.json", "changed")
        self.refused("the evaluator package does not match its BLAKE3SUMS")

    def test_a_left_out_name_is_left_out_at_any_depth(self) -> None:
        for name in ("inputs/trust/nested.seed", "inputs/SHA256SUMS", "inputs/BLAKE3SUMS"):
            self.write(self.root / "fixtures/conformance" / name, name)
        code, errors = self.run_packager()
        self.assertEqual(code, 0, errors)
        inputs = self.output / "closure/fixtures/inputs"
        self.assertEqual(sorted(path.name for path in inputs.iterdir()), ["case.json"])

    def test_a_bundle_version_has_three_numbers(self) -> None:
        for version in ("1.0", "01.0.0", "1.0.0-rc.1", "1000000000.0.0"):
            with self.subTest(version=version):
                code, errors = self.run_packager("--bundle-version", version)
                self.assertEqual(code, 1)
                self.assertIn("is not a bundle version", errors)

    def test_a_closure_over_a_limit_is_refused(self) -> None:
        for limit, reason in (
            ("MAX_FILES", "more than 1 files"),
            ("MAX_TOTAL_BYTES", "larger than 1 bytes"),
            ("MAX_MANIFEST_BYTES", "the manifest is larger than 1 bytes"),
        ):
            with self.subTest(limit=limit), mock.patch.object(package_gateway, limit, 1):
                self.refused(reason)

    def test_the_committed_sources_hold_what_the_closure_takes(self) -> None:
        root = package_gateway.ROOT
        for name in (package_gateway.FAILURE_POLICY, package_gateway.PLUGINS):
            self.assertTrue((root / name).is_file(), name)
        fixtures = package_gateway.files_below(
            root / package_gateway.FIXTURES, package_gateway.FIXTURES_LEFT_OUT
        )
        self.assertTrue(fixtures)
        self.assertFalse([name for name in fixtures if name.endswith(".seed")])
        self.assertTrue(package_gateway.files_below(root / package_gateway.CONTRACT))
        self.assertTrue(package_gateway.files_below(root / package_gateway.UNITS))


if __name__ == "__main__":
    unittest.main()
