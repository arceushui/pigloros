#!/usr/bin/env python3
"""Tests for `package_web.py` and for the web units it packages."""

from __future__ import annotations

import configparser
import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import package_web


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
                "client/app.js",
                "client/index.html",
                "client/manifest.json",
                "desktop/49-piglor-client.rules",
                "desktop/firefox-policies.json",
                "desktop/piglor-open-client",
                "desktop/pigloros-air-gapped.desktop",
                "desktop/pigloros-local.desktop",
                "notices/THIRD-PARTY-NOTICES.txt",
                "notices/third-party-notices.json",
                "sbom.cdx.json",
                "systemd/piglor-browser-open@.service",
                "systemd/piglor-browser@.service",
                "systemd/piglor-web.service",
                "systemd/piglor-web.service.d/air-gapped.conf",
            ],
        )
        for program in ("bin/pos", "desktop/piglor-open-client"):
            self.assertEqual((self.output / program).stat().st_mode & 0o777, 0o755, program)

    def test_the_sbom_lists_only_what_pos_links(self) -> None:
        self.assertEqual(self.run_packager()[0], 0)
        bill = json.loads((self.output / "sbom.cdx.json").read_text(encoding="utf-8"))
        self.assertEqual(bill["metadata"]["component"]["name"], "pos-cli")
        self.assertEqual(
            [(part["name"], part["licenses"]) for part in bill["components"]],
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

class BrowserTest(unittest.TestCase):
    def setUp(self) -> None:
        self.browser = (package_web.BROWSER_UNITS / "piglor-browser@.service").read_text(
            encoding="utf-8"
        )
        self.lines = self.browser.splitlines()

    def test_the_browser_is_in_the_gateway_network_with_no_capability(self) -> None:
        for required in (
            "BindsTo=piglor-gateway.service",
            "JoinsNamespaceOf=piglor-gateway.service",
            "PrivateNetwork=yes",
            "User=piglor-browser",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
            "AmbientCapabilities=",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        ):
            self.assertIn(required, self.lines)

    def test_the_compositor_is_the_only_host_socket_the_browser_is_given(self) -> None:
        self.assertIn("TemporaryFileSystem=/run:ro /var:ro /tmp", self.lines)
        self.assertEqual(
            [line for line in self.lines if line.startswith(("BindPaths=", "BindReadOnlyPaths="))],
            [
                "BindReadOnlyPaths=/run/user/%i/wayland-0:/run/piglor-wayland/wayland-0",
                "BindReadOnlyPaths=-/var/cache/fontconfig",
            ],
        )
        # JoinsNamespaceOf= would share the Gateway's /tmp.
        self.assertNotIn("PrivateTmp=yes", self.lines)

    def test_the_icon_does_not_start_a_stopped_gateway(self) -> None:
        opener = (package_web.BROWSER_UNITS / "piglor-browser-open@.service").read_text(
            encoding="utf-8"
        )
        self.assertIn("systemctl is-active --quiet piglor-gateway.service && ", opener)
        self.assertNotIn("BindsTo=", opener)
        rules = (package_web.DESKTOP / "49-piglor-client.rules").read_text(encoding="utf-8")
        self.assertIn('"piglor-browser-open@" + subject.user + ".service"', rules)
        self.assertNotIn('"piglor-browser@', rules)
        icon = (package_web.DESKTOP / "piglor-open-client").read_text(encoding="utf-8")
        self.assertIn('exec systemctl start "piglor-browser-open@$(id -un).service"', icon)


if __name__ == "__main__":
    unittest.main()
