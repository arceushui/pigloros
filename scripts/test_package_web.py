#!/usr/bin/env python3
"""Tests for `package_web.py` and for the web units it packages."""

from __future__ import annotations

import configparser
import contextlib
import hashlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import package_web
import write_web_manifest


def metadata() -> dict:
    """`cargo metadata` of a workspace where `pos-cli` has one normal and one dev dependency."""

    def package(name: str, licence: str | None) -> dict:
        return {"id": name, "name": name, "version": "1.0.0", "license": licence}

    def dependency(name: str, kind: str | None) -> dict:
        return {"pkg": name, "dep_kinds": [{"kind": kind}]}

    return {
        "packages": [
            package("pos-cli", "MIT"),
            package("linked", "Apache-2.0"),
            package("transitive", None),
            package("test-only", "MIT"),
            package("unrelated", "MIT"),
        ],
        "resolve": {
            "nodes": [
                {
                    "id": "pos-cli",
                    "deps": [dependency("linked", None), dependency("test-only", "dev")],
                },
                {"id": "linked", "deps": [dependency("transitive", "build")]},
                {"id": "transitive", "deps": [dependency("linked", None)]},
                {"id": "test-only", "deps": []},
                {"id": "unrelated", "deps": []},
            ]
        },
    }


class PackageWebTest(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.pos = self.program("exit 0")
        self.notices = self.scratch / "notices"
        self.notices.mkdir()
        for name in package_web.NOTICE_FILES:
            (self.notices / name).write_text(name, encoding="utf-8")
        self.metadata = self.scratch / "metadata.json"
        self.metadata.write_text(json.dumps(metadata()), encoding="utf-8")
        self.output = self.scratch / "package"

    def program(self, body: str) -> Path:
        path = self.scratch / "pos"
        path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        path.chmod(0o755)
        return path

    def run_packager(self, *flags: str) -> tuple[int, str]:
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            code = package_web.main(
                [
                    "--pos",
                    str(self.pos),
                    "--notices",
                    str(self.notices),
                    "--metadata",
                    str(self.metadata),
                    *flags,
                    str(self.output),
                ]
            )
        return code, errors.getvalue()

    def test_the_package_holds_every_part_and_one_digest_list(self) -> None:
        self.assertEqual(self.run_packager(), (0, ""))
        listed = {}
        for line in (self.output / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ")
            listed[name] = digest
            content = (self.output / name).read_bytes()
            self.assertEqual(hashlib.sha256(content).hexdigest(), digest, name)
        self.assertEqual(
            sorted(listed),
            [
                "bin/pos",
                *sorted(
                    f"client/{name}"
                    for name in ["manifest.json", *write_web_manifest.names(package_web.CLIENT)]
                ),
                "notices/THIRD-PARTY-NOTICES.txt",
                "notices/third-party-notices.json",
                "sbom.cdx.json",
                "systemd/piglor-web.service",
                "systemd/piglor-web.service.d/air-gapped.conf",
            ],
        )
        self.assertEqual((self.output / "bin" / "pos").stat().st_mode & 0o777, 0o755)

    def client_copy(self) -> Path:
        client = self.scratch / "client"
        shutil.copytree(package_web.CLIENT, client)
        return client

    def test_the_committed_manifest_lists_every_client_file_with_its_digest(self) -> None:
        self.assertEqual(write_web_manifest.main(["--check"]), 0)

    def test_the_manifest_writer_rewrites_a_stale_list(self) -> None:
        client = self.client_copy()
        (client / "extra.js").write_text("export {};\n", encoding="utf-8")
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            stale = write_web_manifest.main(["--check", "--client", str(client)])
        self.assertEqual(stale, 1)
        self.assertIn("does not match the folder", errors.getvalue())
        self.assertEqual(write_web_manifest.main(["--client", str(client)]), 0)
        manifest = json.loads((client / "manifest.json").read_text(encoding="utf-8"))
        self.assertIn(
            {
                "path": "extra.js",
                "size": 11,
                # The BLAKE3 digest of the file, computed outside this repository's code.
                "blake3": "ca24cdd0e8dc3986a5b6c0de7822e205d4eb160b40360403bd4af93a4622a6fd",
            },
            manifest["files"],
        )

    def test_a_file_the_manifest_does_not_list_stops_the_package(self) -> None:
        client = self.client_copy()
        (client / "views" / "extra.js").write_text("export {};\n", encoding="utf-8")
        code, errors = self.run_packager("--client", str(client))
        self.assertEqual(code, 1)
        self.assertIn("the manifest does not list views/extra.js", errors)
        self.assertFalse(self.output.exists())

    def test_the_sbom_names_the_client_with_no_dependencies(self) -> None:
        self.assertEqual(self.run_packager()[0], 0)
        bill = json.loads((self.output / "sbom.cdx.json").read_text(encoding="utf-8"))
        (client,) = [part for part in bill["components"] if part["name"] == "pigloros-web-client"]
        manifest = (self.output / "client" / "manifest.json").read_bytes()
        self.assertEqual(client["version"], json.loads(manifest)["client_version"])
        self.assertEqual(client["licenses"], [{"expression": "MIT"}])
        self.assertEqual(
            client["hashes"], [{"alg": "BLAKE3", "content": package_web.blake3(manifest).hex()}]
        )
        self.assertEqual(bill["dependencies"], [{"ref": client["bom-ref"], "dependsOn": []}])

    def test_the_sbom_lists_only_what_pos_links(self) -> None:
        self.assertEqual(self.run_packager()[0], 0)
        bill = json.loads((self.output / "sbom.cdx.json").read_text(encoding="utf-8"))
        self.assertEqual(bill["metadata"]["component"]["name"], "pos-cli")
        self.assertEqual(
            [
                (part["name"], part["licenses"])
                for part in bill["components"]
                if part["type"] == "library"
            ],
            [("linked", [{"expression": "Apache-2.0"}]), ("transitive", [])],
        )

    def test_an_existing_output_is_not_replaced(self) -> None:
        self.output.mkdir()
        code, errors = self.run_packager()
        self.assertEqual(code, 1)
        self.assertIn("already exists", errors)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_a_client_folder_that_pos_refuses_is_not_shipped(self) -> None:
        self.pos = self.program("echo 'app.js does not match' >&2; exit 1")
        code, errors = self.run_packager()
        self.assertEqual(code, 1)
        self.assertIn("app.js does not match", errors)
        self.assertFalse(self.output.exists())

    def test_a_missing_or_linked_part_stops_the_package(self) -> None:
        (self.notices / "third-party-notices.json").unlink()
        code, errors = self.run_packager()
        self.assertEqual(code, 1)
        self.assertIn("third-party-notices.json is not a plain file", errors)
        (self.notices / "third-party-notices.json").symlink_to(self.metadata)
        self.assertEqual(self.run_packager()[0], 1)
        self.assertFalse(self.output.exists())

    def test_a_manifest_path_that_is_not_plain_copies_nothing(self) -> None:
        client = self.scratch / "client"
        client.mkdir()
        for path in ("../metadata.json", "/etc/hostname", "a//b", "a/./b", "a\\b", 7):
            with self.subTest(path=path):
                manifest = {"files": [{"path": path}]}
                (client / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
                code, errors = self.run_packager("--client", str(client))
                self.assertEqual(code, 1)
                self.assertIn(f"may not list {path!r}", errors)
                self.assertEqual(
                    sorted(child.name for child in self.scratch.iterdir()),
                    ["client", "metadata.json", "notices", "pos"],
                )

    def test_metadata_without_pos_is_refused(self) -> None:
        empty = {"packages": [], "resolve": {"nodes": []}}
        self.metadata.write_text(json.dumps(empty), encoding="utf-8")
        code, errors = self.run_packager()
        self.assertEqual(code, 1)
        self.assertIn("does not name one pos-cli package", errors)


def unit(name: str) -> configparser.RawConfigParser:
    parser = configparser.RawConfigParser(strict=True)
    parser.optionxform = str
    parser.read_string((package_web.UNITS / name).read_text(encoding="utf-8"))
    return parser


class WebUnitTest(unittest.TestCase):
    def test_the_unit_starts_with_the_gateway_as_a_user_without_privileges(self) -> None:
        base = unit("piglor-web.service")
        self.assertEqual(base["Unit"]["After"], "piglor-gateway.service")
        self.assertEqual(base["Install"]["WantedBy"], "piglor-gateway.service")
        service = base["Service"]
        for key, value in {
            "DynamicUser": "yes",
            "Restart": "on-failure",
            "NoNewPrivileges": "yes",
            "CapabilityBoundingSet": "",
            "AmbientCapabilities": "",
            "PrivateMounts": "yes",
            "RestrictAddressFamilies": "AF_INET AF_INET6",
        }.items():
            self.assertEqual(service[key], value, key)
        for hidden in ("-/tmp", "-/var/lib/pigloros", "-/etc/credstore.encrypted"):
            self.assertIn(hidden, service["InaccessiblePaths"].split())
        # Local mode keeps the page up while the Gateway is down.
        self.assertNotIn("BindsTo", base["Unit"])
        self.assertNotIn("PrivateNetwork", service)

    def test_the_air_gapped_drop_in_joins_the_gateway_network_and_stops_with_it(self) -> None:
        drop_in = (package_web.UNITS / "piglor-web.service.d/air-gapped.conf").read_text(
            encoding="utf-8"
        )
        lines = drop_in.splitlines()
        for required in (
            "BindsTo=piglor-gateway.service",
            "JoinsNamespaceOf=piglor-gateway.service",
            "PrivateNetwork=yes",
        ):
            self.assertIn(required, lines)

    def test_the_air_gapped_web_server_is_limited_as_the_gateway_is(self) -> None:
        gateway = (package_web.ROOT / "deploy/systemd/air-gapped/piglor-gateway.service").read_text(
            encoding="utf-8"
        )
        base = (package_web.UNITS / "piglor-web.service").read_text(encoding="utf-8")
        drop_in = (package_web.UNITS / "piglor-web.service.d/air-gapped.conf").read_text(
            encoding="utf-8"
        )
        web = set((base + drop_in).splitlines())
        limits = [
            line
            for line in gateway.splitlines()
            if line.startswith(("InaccessiblePaths=", "After="))
        ]
        self.assertEqual(len(limits), 4)
        for line in limits:
            self.assertIn(line, web)

        def families(lines) -> set[str]:
            (line,) = [line for line in lines if line.startswith("RestrictAddressFamilies=")]
            return set(line.partition("=")[2].split())

        self.assertLessEqual(families(web), families(gateway.splitlines()))

if __name__ == "__main__":
    unittest.main()
