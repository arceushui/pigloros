#!/usr/bin/env python3
"""Tests for `package_web.py` and for the web units it packages."""

from __future__ import annotations

import configparser
import contextlib
import ctypes
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import pwd
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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
                "desktop/49-piglor-client.rules",
                "desktop/firefox-policies.json",
                "desktop/piglor-browser-socket",
                "desktop/piglor-copy-downloads",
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
        programs = ("piglor-open-client", "piglor-browser-socket", "piglor-copy-downloads")
        for program in ("bin/pos", *(f"desktop/{name}" for name in programs)):
            self.assertEqual((self.output / program).stat().st_mode & 0o777, 0o755, program)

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

def directives(name: str) -> list[str]:
    """Every setting of a browser unit, in order, each with its section.

    Unlike a search for lines, the whole list shows a reset, a repeat or a
    setting in the wrong section.
    """
    section = ""
    found = []
    for line in (package_web.BROWSER_UNITS / name).read_text(encoding="utf-8").splitlines():
        if not line or line.startswith(("#", ";")):
            continue
        if line.endswith("\\") or line != line.strip():
            raise ValueError(f"{name}: unexpected form: {line!r}")
        if line.startswith("["):
            section = line
        else:
            found.append(f"{section}{line}")
    return found


def section(name: str, lines: str) -> list[str]:
    return [f"[{name}]{line}" for line in lines.strip().splitlines()]


def desktop(name: str) -> str:
    return (package_web.DESKTOP / name).read_text(encoding="utf-8")


def code(text: str, comment: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.startswith(comment))


class BrowserTest(unittest.TestCase):
    maxDiff = None

    def test_the_browser_unit_holds_exactly_these_settings(self) -> None:
        self.assertEqual(
            directives("piglor-browser@.service"),
            section(
                "Unit",
                """
Description=PiglorOS browser on an Air-Gapped host
BindsTo=piglor-gateway.service
After=piglor-gateway.service piglor-web.service
JoinsNamespaceOf=piglor-gateway.service
""",
            )
            + section(
                "Service",
                """
Type=exec
User=piglor-browser-%i
Group=piglor-browser-%i
UMask=0077
PrivateNetwork=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
TemporaryFileSystem=/run:ro /var:ro /tmp:mode=1777
ExecStartPre=+/usr/bin/nsenter --mount=/proc/1/ns/mnt /usr/bin/piglor-browser-socket pin %i
ExecStopPost=+/usr/bin/nsenter --mount=/proc/1/ns/mnt /usr/bin/piglor-browser-socket release %i
BindReadOnlyPaths=-/run/piglor-browser-socket/%i:/run/piglor-wayland
BindReadOnlyPaths=-/var/cache/fontconfig
PrivateDevices=yes
PrivateIPC=yes
ProtectSystem=strict
ProtectHome=yes
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
StateDirectory=piglor-browser/%i
StateDirectoryMode=0700
RuntimeDirectory=piglor-browser/%i
RuntimeDirectoryMode=0700
Environment=HOME=%S/piglor-browser/%i XDG_RUNTIME_DIR=%t/piglor-browser/%i
Environment=WAYLAND_DISPLAY=/run/piglor-wayland/wayland-0 MOZ_ENABLE_WAYLAND=1
Environment=MOZ_DISABLE_AUTO_SAFE_MODE=1
Environment=PIGLOR_CLIENT_URL=http://localhost:8081/
ExecStart=/usr/bin/firefox --no-remote --profile %S/piglor-browser/%i ${PIGLOR_CLIENT_URL}
TimeoutStopSec=15
""",
            ),
        )

    def test_the_opener_unit_holds_exactly_these_settings(self) -> None:
        self.assertEqual(
            directives("piglor-browser-open@.service"),
            section(
                "Unit",
                """
Description=Open the PiglorOS browser
Requisite=piglor-gateway.service
After=piglor-gateway.service
""",
            )
            + section(
                "Service",
                """
Type=oneshot
ExecStart=/bin/sh -c 'uid=$$(id -u -- "$$1") && exec systemctl --job-mode=fail start "piglor-browser@$$uid.service"' sh %i
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
PrivateNetwork=yes
PrivateDevices=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
""",
            ),
        )

    def test_the_polkit_rule_is_exactly_this(self) -> None:
        self.assertEqual(
            code(desktop("49-piglor-client.rules"), "//"),
            """polkit.addRule(function (action, subject) {
  if (action.id === "org.freedesktop.systemd1.manage-units" &&
      subject.local && subject.active &&
      typeof subject.user === "string" && subject.user !== "" &&
      action.lookup("unit") === "piglor-browser-open@" + subject.user + ".service" &&
      action.lookup("verb") === "start" &&
      subject.isInGroup("piglor-client")) {
    return polkit.Result.YES;
  }
});""",
        )

    def test_the_icon_commands_are_exactly_these(self) -> None:
        self.assertEqual(
            code(desktop("piglor-open-client"), "#"),
            """set -eu
[ "${WAYLAND_DISPLAY:-wayland-0}" = wayland-0 ]
user=$(id -un)
exec systemctl start "piglor-browser-open@$user.service\"""",
        )
        for name, command in (
            ("pigloros-local.desktop", "/usr/bin/firefox http://localhost:8081/"),
            ("pigloros-air-gapped.desktop", "/usr/bin/piglor-open-client"),
        ):
            self.assertEqual(
                desktop(name).splitlines(),
                [
                    "[Desktop Entry]",
                    "Type=Application",
                    "Name=PiglorOS",
                    f"Exec={command}",
                    "Icon=firefox",
                    "Terminal=false",
                ],
            )

    def test_the_firefox_policies_are_exactly_these(self) -> None:
        self.assertEqual(
            json.loads(desktop("firefox-policies.json")),
            {
                "policies": {
                    "CaptivePortal": False,
                    "DNSOverHTTPS": {"Enabled": False, "Locked": True},
                    "DisableAppUpdate": True,
                    "DisableFirefoxStudies": True,
                    "DisableTelemetry": True,
                    "DontCheckDefaultBrowser": True,
                    "OverrideFirstRunPage": "",
                    "OverridePostUpdatePage": "",
                }
            },
        )


def load_program(name: str):
    loader = importlib.machinery.SourceFileLoader(
        name.replace("-", "_"), str(package_web.DESKTOP / name)
    )
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    previous, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = previous
    return module


class CompositorSocketTest(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.helper = load_program("piglor-browser-socket")
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        self.socket = self.scratch / "wayland-0"
        listener.bind(str(self.socket))

    def test_a_socket_of_the_user_is_opened(self) -> None:
        found = self.helper.open_socket(str(self.socket), os.getuid())
        self.addCleanup(os.close, found)
        self.assertEqual(os.fstat(found).st_ino, self.socket.stat().st_ino)

    def test_a_link_a_plain_file_and_another_users_socket_are_refused(self) -> None:
        link = self.scratch / "link"
        link.symlink_to(self.socket)
        plain = self.scratch / "plain"
        plain.touch()
        for path, uid in (
            (link, os.getuid()),
            (plain, os.getuid()),
            (self.socket, os.getuid() + 1),
        ):
            with self.subTest(path=path, uid=uid), self.assertRaises(ValueError):
                self.helper.open_socket(str(path), uid)

    def test_only_a_pin_or_release_of_an_ordinary_user_is_run(self) -> None:
        refused = ([], ["pin"], ["mount", "1001"])
        spellings = ("0", "01001", "-1", "+1001", " 1001", "1_001", "\u0661", "x", "")
        for arguments in (*refused, *(["pin", spelling] for spelling in spellings)):
            with self.subTest(arguments=arguments):
                errors = io.StringIO()
                with contextlib.redirect_stderr(errors):
                    self.assertEqual(self.helper.main(arguments), 2)
                self.assertEqual(
                    errors.getvalue(), "usage: piglor-browser-socket pin|release <user id>\n"
                )

    def test_the_library_calls_have_their_types(self) -> None:
        libc = self.helper.c_library()
        text = ctypes.c_char_p
        self.assertEqual(
            libc.mount.argtypes, [text, text, text, ctypes.c_ulong, ctypes.c_void_p]
        )
        self.assertEqual(libc.umount2.argtypes, [text, ctypes.c_int])
        self.assertEqual((libc.mount.restype, libc.umount2.restype), (ctypes.c_int, ctypes.c_int))


# Runs the program as one user, with its own folder of downloads.
COPY_DRIVER = """
import importlib.machinery, importlib.util, os, pwd, sys
program, state, person_uid, browser_uid, *arguments = sys.argv[1:]
loader = importlib.machinery.SourceFileLoader("copy_downloads", program)
helper = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(helper)
def account(name):
    uids = {"tester": person_uid, "piglor-browser-" + person_uid: browser_uid}
    return pwd.struct_passwd((name, "x", int(uids[name]), os.getgid(), "", "/", "/bin/sh"))
helper.pwd.getpwnam = account
helper.become = lambda account: None
helper.STATE = state
sys.exit(helper.main(arguments))
"""


class CopyDownloadsTest(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.downloads = self.root / "1001" / "Downloads"
        self.downloads.mkdir(parents=True)
        self.into = self.root / "copied"

    def copy(self, user="tester", uids=("1001", "998")) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                COPY_DRIVER,
                str(package_web.DESKTOP / "piglor-copy-downloads"),
                str(self.root),
                *uids,
                user,
                str(self.into),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def copied(self) -> list[tuple[str, int]]:
        return sorted(
            (str(path.relative_to(self.into)), path.lstat().st_mode)
            for path in self.into.rglob("*")
        )

    def test_only_plain_files_are_copied_as_private_files(self) -> None:
        (self.downloads / "sub" / "deeper").mkdir(parents=True)
        (self.downloads / "empty").mkdir()
        large = bytes(range(256)) * 1000
        (self.downloads / "sub" / "deeper" / "-report.txt").write_bytes(large)
        (self.downloads / "tool").write_bytes(b"")
        (self.downloads / "tool").chmod(0o4755)
        secrets = self.root / "secrets"
        secrets.mkdir()
        (secrets / "key").write_text("secret", encoding="utf-8")
        (self.downloads / "file-link").symlink_to(secrets / "key")
        (self.downloads / "folder-link").symlink_to(secrets)
        os.mkfifo(self.downloads / "pipe")
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(str(self.downloads / "socket"))
        result = self.copy()
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(
            self.copied(),
            [
                ("sub", stat.S_IFDIR | 0o700),
                ("sub/deeper", stat.S_IFDIR | 0o700),
                ("sub/deeper/-report.txt", stat.S_IFREG | 0o600),
                ("tool", stat.S_IFREG | 0o600),
            ],
        )
        self.assertEqual((self.into / "sub" / "deeper" / "-report.txt").read_bytes(), large)
        self.assertEqual(self.into.stat().st_mode, stat.S_IFDIR | 0o700)

    def test_an_existing_folder_is_left_as_it_was(self) -> None:
        (self.downloads / "report").write_bytes(b"x" * 1_000_000)
        self.into.mkdir()
        (self.into / "mine").touch()
        result = self.copy()
        self.assertEqual(result.returncode, 1)
        self.assertIn("File exists", result.stderr)
        self.assertEqual([path.name for path in self.into.iterdir()], ["mine"])

    def assert_fails_without_a_folder(self, reason: str, **copy) -> None:
        result = self.copy(**copy)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(reason, result.stderr)
        self.assertFalse(os.path.lexists(self.into))

    def test_an_unreadable_folder_or_file_leaves_no_copy(self) -> None:
        (self.downloads / "a").write_text("copied first", encoding="utf-8")
        hidden = self.downloads / "hidden"
        for make in (hidden.mkdir, hidden.touch):
            make()
            hidden.chmod(0)
            self.assert_fails_without_a_folder("Permission denied: 'hidden'")
            hidden.chmod(0o700)
            hidden.rmdir() if hidden.is_dir() else hidden.unlink()

    def test_missing_or_linked_downloads_leave_no_folder(self) -> None:
        self.downloads.rmdir()
        self.assert_fails_without_a_folder("No such file or directory")
        self.downloads.symlink_to(self.root)
        self.assert_fails_without_a_folder("Not a directory")

    def test_a_missing_account_and_root_are_refused(self) -> None:
        self.assert_fails_without_a_folder("nobody-here", user="nobody-here")
        for uids in (("0", "998"), ("1001", "0")):
            with self.subTest(uids=uids):
                self.assert_fails_without_a_folder("root has no browser downloads", uids=uids)

    def test_a_forged_name_or_a_cut_stream_leaves_no_folder(self) -> None:
        helper = load_program("piglor-copy-downloads")

        def block(data: bytes) -> bytes:
            return len(data).to_bytes(4, "big") + data

        outside = os.fsencode(self.root / "outside")
        names = (b"../outside", outside, b"a//b", b"a/./b", b"a/..", b"")
        forged = [b"SF" + block(name) + block(b"x") + block(b"") + b"E" for name in names]
        whole = b"SF" + block(b"a/b") + block(b"data") + block(b"") + b"E"
        cut = [whole[:length] for length in range(len(whole))]
        for sent in (*forged, *cut):
            with self.subTest(sent=sent):
                with self.assertRaises(helper.CopyError):
                    helper.receive(io.BytesIO(sent), str(self.into))
                self.assertFalse(self.into.exists())
                self.assertFalse((self.root / "outside").exists())
        helper.receive(io.BytesIO(whole), str(self.into))
        self.assertEqual((self.into / "a" / "b").read_bytes(), b"data")

    def test_root_is_given_up_groups_first(self) -> None:
        helper = load_program("piglor-copy-downloads")
        account = pwd.struct_passwd(("tester", "x", 1001, 1002, "", "/", "/bin/sh"))
        calls = mock.Mock()
        with mock.patch.multiple(
            helper.os, initgroups=calls.initgroups, setgid=calls.setgid, setuid=calls.setuid
        ):
            helper.become(account)
        self.assertEqual(
            calls.mock_calls,
            [mock.call.initgroups("tester", 1002), mock.call.setgid(1002), mock.call.setuid(1001)],
        )


if __name__ == "__main__":
    unittest.main()
