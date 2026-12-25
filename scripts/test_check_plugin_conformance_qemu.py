#!/usr/bin/env python3
"""Unit tests for scripts/check_plugin_conformance_qemu.py."""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

import check_plugin_conformance_qemu as checker


VALID_HASH = "a" * 64
VALID_COMMIT = "b" * 40
VALID_BASE = "c" * 40
VALID_UUID = "12345678-1234-4321-abcd-0123456789ab"
QEMU_STORE = "/nix/store/00000000000000000000000000000kvm-qemu-host-cpu-only-11.1.2"
STORE_PATHS = {
    "vm": "/nix/store/11111111111111111111111111111111-vm",
    "toplevel": "/nix/store/22222222222222222222222222222222-toplevel",
    "kernel": "/nix/store/33333333333333333333333333333333-linux-6.12.50",
    "systemd": "/nix/store/44444444444444444444444444444444-systemd-260",
    "qemu": QEMU_STORE,
    "ddi": "/nix/store/55555555555555555555555555555555-ddi",
    "collector": "/nix/store/66666666666666666666666666666666-collector",
}
STATIC_PHDRS = """\
Elf file type is EXEC (Executable file)
Program Headers:
  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align
  LOAD           0x000000 0x0000000000400000 0x0000000000400000 0x001000 0x001000 R E 0x1000
"""
NON_EXEC_PHDRS = """\
Elf file type is EXEC (Executable file)
Program Headers:
  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align
  LOAD           0x000000 0x0000000000400000 0x0000000000400000 0x001000 0x001000 R   0x1000
"""
DYNAMIC_PHDRS = (
    STATIC_PHDRS
    + "  INTERP         0x000318 0x0000000000400318 0x0000000000400318 0x00001c 0x00001c R   0x1\n"
)
NET_DEV_LO = """\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0
"""
MOUNTINFO_OK = "1 0 0:21 / / rw,relatime - tmpfs none rw\n2 1 0:22 / /nix/store ro,relatime - 9p nix-store ro\n"
BINARY_DIGESTS = (
    f"{'1' * 64}  /nix/store/abc-ddi/adapter\n"
    f"{'2' * 64}  /nix/store/abc-ddi/pos-plugin-worker\n"
)
HOSTED_REPORT_TSV = "".join(
    f"plugin-conformance-{family}\tpass\t{'c' * 64}\n" for family in checker.PLUGIN_FAMILIES
)


def write_record(root: pathlib.Path, accelerator: str, reason: str, arch: str, event: str) -> None:
    record = {"accelerator": accelerator, "architecture": arch, "event": event,
              "group": None, "reason": reason}
    (root / "host" / "qemu-accelerator.json").write_text(json.dumps(record) + "\n", encoding="utf-8")


def write_valid_tree(root: pathlib.Path, arch: str = "x86_64") -> None:
    host = root / "host"
    guest = root / "guest"
    host.mkdir(parents=True)
    guest.mkdir(parents=True)
    (host / "qemu-groups").write_text("Groups:\t \n", encoding="utf-8")
    (host / "vm-exit-status").write_text("0\n", encoding="utf-8")
    (host / "vm-cleanup").write_text(
        "qemu-process\texited\nwork-directory\tremoved\n", encoding="utf-8"
    )
    (host / "store-paths.json").write_text(json.dumps(STORE_PATHS) + "\n", encoding="utf-8")
    (host / "flake-metadata.json").write_text(
        json.dumps({"locked": {"type": "path"}}) + "\n", encoding="utf-8"
    )
    (host / "path-info.json").write_text(
        json.dumps({"version": 2, "info": {v.removeprefix("/nix/store/"): {} for v in STORE_PATHS.values()}}) + "\n",
        encoding="utf-8",
    )
    (host / "provenance").write_text(
        f"git-head\t{VALID_COMMIT}\ngithub-sha\t{VALID_COMMIT}\npr-head-sha\t{VALID_COMMIT}\n"
        f"merge-parent\t{VALID_BASE}\nmerge-parent\t{VALID_COMMIT}\nfile\tdeploy/nixos/flake.nix\t{VALID_HASH}\n",
        encoding="utf-8",
    )
    (host / "runner").write_text(f"uname\tLinux runner 6.8 {arch}\ndev-kvm\tabsent\n", encoding="utf-8")
    (host / "qemu-query-kvm.json").write_text(
        '{"return": {"enabled": false, "present": true}}\n', encoding="utf-8"
    )
    reason = "dev-kvm-absent" if arch == "x86_64" else "aarch64"
    write_record(root, "tcg", reason, arch, "pull_request")
    (host / "qemu-argv").write_bytes(
        b"\x00".join(
            [
                f"{QEMU_STORE}/bin/qemu-system-{arch}".encode(),
                b"-accel",
                b"tcg",
                b"-nic",
                b"none",
            ]
        )
        + b"\x00"
    )
    (host / "qemu-exe").write_text(
        f"{QEMU_STORE}/bin/.qemu-system-{arch}-wrapped\n", encoding="utf-8"
    )
    (host / "qemu-net-dev").write_text(NET_DEV_LO, encoding="utf-8")
    (host / "root-hash.txt").write_text(VALID_HASH + "\n", encoding="utf-8")
    (host / "binary-sha256.txt").write_text(BINARY_DIGESTS, encoding="utf-8")

    (guest / "root-hash.txt").write_text(VALID_HASH + "\n", encoding="utf-8")
    (guest / "arch").write_text(arch + "\n", encoding="utf-8")
    (guest / "kernel-release").write_text("6.12.50\n", encoding="utf-8")
    (guest / "systemd-version").write_text("systemd 260 (260)\n", encoding="utf-8")
    (guest / "boot-id").write_text(VALID_UUID + "\n", encoding="utf-8")
    (guest / "proc-cmdline").write_text(
        "console=ttyS0 systemd.allow_userspace_verity=0 \n", encoding="utf-8"
    )
    (guest / "mountinfo").write_text(MOUNTINFO_OK, encoding="utf-8")
    (guest / "fb-tunnels-sysctl").write_text("2\n", encoding="utf-8")
    (guest / "status").write_text("ok\n", encoding="utf-8")
    (guest / "smoke-exit-code").write_text("2\n", encoding="utf-8")
    (guest / "smoke-stdout").write_bytes(b"")
    (guest / "adapter-phdrs.txt").write_text(STATIC_PHDRS, encoding="utf-8")
    (guest / "worker-phdrs.txt").write_text(STATIC_PHDRS, encoding="utf-8")
    (guest / "binary-sha256.txt").write_text(BINARY_DIGESTS, encoding="utf-8")
    for mode in ("local", "air-gapped"):
        (guest / f"report-{mode}.tsv").write_text(HOSTED_REPORT_TSV, encoding="utf-8")
        (guest / f"wall-ms-{mode}").write_text("1234\n", encoding="utf-8")


class PluginConformanceQemuCheckerTests(unittest.TestCase):
    def test_valid_tree_and_cli_pass_both_architectures(self) -> None:
        for arch in ("x86_64", "aarch64"):
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                write_valid_tree(root, arch=arch)
                checker.check_evidence(root, arch, "pull_request")
                self.assertEqual(checker.main(["--architecture", arch, "--event", "pull_request", str(root)]), 0)

    def test_rejects_unsupported_architecture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            with self.assertRaisesRegex(checker.EvidenceError, "unsupported architecture"):
                checker.check_evidence(root, "riscv64", "pull_request")

    def test_rejects_missing_file_and_cli_returns_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            (root / "guest" / "status").unlink()
            with self.assertRaisesRegex(checker.EvidenceError, "missing or unreadable"):
                checker.check_evidence(root, "x86_64", "pull_request")
            self.assertEqual(checker.main(["--architecture", "x86_64", "--event", "pull_request", str(root)]), 1)

    def test_rejects_nonzero_vm_exit_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            (root / "host" / "vm-exit-status").write_text("1\n", encoding="utf-8")
            with self.assertRaisesRegex(checker.EvidenceError, "status 0"):
                checker.check_evidence(root, "x86_64", "pull_request")

    def test_rejects_malformed_and_duplicate_vm_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            (root / "host" / "vm-cleanup").write_text(
                "qemu-process\texited\nqemu-process\trunning\nwork-directory\tremoved\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(checker.EvidenceError, "duplicate vm-cleanup"):
                checker.check_evidence(root, "x86_64", "pull_request")
            (root / "host" / "vm-cleanup").write_text("bad-line\n", encoding="utf-8")
            with self.assertRaisesRegex(checker.EvidenceError, "malformed vm-cleanup"):
                checker.check_evidence(root, "x86_64", "pull_request")

    def test_rejects_bad_closure_provenance_and_runner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            (root / "host" / "path-info.json").write_text('{"version": 2, "info": {}}\n', encoding="utf-8")
            with self.assertRaisesRegex(checker.EvidenceError, "path-info.json missing"):
                checker.check_evidence(root, "x86_64", "pull_request")
            write_valid_tree(root / "p")
            (root / "p" / "host" / "provenance").write_text("git-head\tnot-a-sha\n", encoding="utf-8")
            with self.assertRaisesRegex(checker.EvidenceError, "malformed git-head"):
                checker.check_evidence(root / "p", "x86_64", "pull_request")
            write_valid_tree(root / "r")
            (root / "r" / "host" / "runner").write_text("uname\tLinux aarch64\n", encoding="utf-8")
            with self.assertRaisesRegex(checker.EvidenceError, "host/runner"):
                checker.check_evidence(root / "r", "x86_64", "pull_request")

    def test_rejects_kvm_enabled_int_zero_and_bad_json(self) -> None:
        for payload in (
            '{"return": {"enabled": true}}\n',
            '{"return": {"enabled": 0}}\n',
            '{"return": {}}\n',
            "not-json\n",
        ):
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                write_valid_tree(root)
                (root / "host" / "qemu-query-kvm.json").write_text(payload, encoding="utf-8")
                with self.assertRaises(checker.EvidenceError):
                    checker.check_evidence(root, "x86_64", "pull_request")

    def test_each_event_accepts_only_its_recorded_accelerator(self) -> None:
        exe = f"{QEMU_STORE}/bin/qemu-system-x86_64".encode()
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            write_record(root, "kvm", "kvm-usable", "x86_64", "pull_request")
            with self.assertRaisesRegex(checker.EvidenceError, "-accel kvm"):
                checker.check_evidence(root, "x86_64", "pull_request")
            (root / "host" / "qemu-argv").write_bytes(exe + b"\x00-accel\x00kvm\x00-nic\x00none\x00")
            with self.assertRaisesRegex(checker.EvidenceError, "did not report kvm"):
                checker.check_evidence(root, "x86_64", "pull_request")
            (root / "host" / "qemu-query-kvm.json").write_text(
                '{"return": {"enabled": true, "present": true}}\n', encoding="utf-8"
            )
            checker.check_evidence(root, "x86_64", "pull_request")
            (root / "host" / "qemu-accelerator.json").unlink()
            with self.assertRaisesRegex(checker.EvidenceError, "missing or unreadable"):
                checker.check_evidence(root, "x86_64", "pull_request")

    def test_a_pull_request_tests_the_merge_of_its_recorded_head(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            provenance = root / "host" / "provenance"
            text = provenance.read_text(encoding="utf-8")
            base = f"merge-parent\t{VALID_BASE}\n"
            head = f"merge-parent\t{VALID_COMMIT}\n"
            for broken in (base + head, head), (base + head, head + base), (base, base + base):
                provenance.write_text(text.replace(*broken), encoding="utf-8")
                with self.subTest(broken=broken), self.assertRaisesRegex(
                    checker.EvidenceError, "not the merge"
                ):
                    checker.check_evidence(root, "x86_64", "pull_request")

    def test_reads_the_recorded_groups_of_qemu(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            held = root / "host" / "qemu-groups"
            held.write_text("Groups:\t0 \n", encoding="utf-8")
            with self.assertRaisesRegex(checker.EvidenceError, "supplementary groups"):
                checker.check_evidence(root, "x86_64", "pull_request")
            held.unlink()
            with self.assertRaisesRegex(checker.EvidenceError, "missing or unreadable"):
                checker.check_evidence(root, "x86_64", "pull_request")

    def test_a_scheduled_run_is_tcg_and_has_no_pr_head(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            write_record(root, "tcg", "daily-tcg-run", "x86_64", "schedule")
            with self.assertRaisesRegex(checker.EvidenceError, "host/provenance"):
                checker.check_evidence(root, "x86_64", "schedule")
            provenance = root / "host" / "provenance"
            lines = provenance.read_text(encoding="utf-8").splitlines(keepends=True)
            provenance.write_text(
                "".join(line for line in lines if not line.startswith("pr-head-sha")),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(checker.EvidenceError, "outside a pull request"):
                checker.check_evidence(root, "x86_64", "schedule")
            provenance.write_text(
                "".join(line for line in lines if not line.startswith(("pr-head-sha", "merge-parent"))),
                encoding="utf-8",
            )
            checker.check_evidence(root, "x86_64", "schedule")
            write_record(root, "kvm", "kvm-usable", "x86_64", "schedule")
            with self.assertRaisesRegex(checker.EvidenceError, "may not record 'kvm'"):
                checker.check_evidence(root, "x86_64", "schedule")

    def test_rejects_a_host_qemu_other_than_the_pinned_one(self) -> None:
        names = ["qemu-host-cpu-only-10.2.4", "qemu-host-cpu-only-11.1.20", "qemu-11.1.2",
                 "qemu-host-cpu-only-11.1.2-x"]
        paths = [f"/nix/store/{'1' * 32}-{name}" for name in names]
        paths += [f"/nix/store/{'e' * 32}-qemu-host-cpu-only-11.1.2",
                  f"/tmp/{'1' * 32}-qemu-host-cpu-only-11.1.2", 7, None]
        for qemu in paths:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                write_valid_tree(root)
                paths_file = root / "host" / "store-paths.json"
                recorded = json.loads(paths_file.read_text(encoding="utf-8"))
                if qemu is None:
                    del recorded["qemu"]
                else:
                    recorded["qemu"] = qemu
                paths_file.write_text(json.dumps(recorded), encoding="utf-8")
                with self.subTest(qemu=qemu), self.assertRaisesRegex(
                    checker.EvidenceError, "not qemu-host-cpu-only-11.1.2"
                ):
                    checker.check_evidence(root, "x86_64", "pull_request")

    def test_rejects_bad_qemu_argv_and_exe(self) -> None:
        exe = f"{QEMU_STORE}/bin/qemu-system-x86_64".encode()
        bad_argvs = [
            (b"qemu\x00-accel\x00tcg\x00-nic\x00none\x00", "argv\\[0\\]"),
            (exe + b"\x00-nic\x00none\x00", "-accel tcg"),
            (exe + b"\x00-accel\x00kvm\x00-nic\x00none\x00", "-accel tcg"),
            (exe + b"\x00-accel\x00tcg\x00", "-nic none"),
            (exe + b"\x00-accel\x00tcg\x00-nic\x00none\x00-nic\x00user\x00", "forbidden -nic"),
            (exe + b"\x00-accel\x00tcg\x00-nic\x00none\x00-enable-kvm\x00", "-enable-kvm"),
            (exe + b"\x00-accel\x00tcg\x00-nic\x00none\x00-netdev\x00user,id=n0\x00", "forbidden networking"),
        ]
        for raw, pattern in bad_argvs:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                write_valid_tree(root)
                (root / "host" / "qemu-argv").write_bytes(raw)
                with self.assertRaisesRegex(checker.EvidenceError, pattern):
                    checker.check_evidence(root, "x86_64", "pull_request")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            (root / "host" / "qemu-exe").write_text("/usr/bin/qemu-system-x86_64\n", encoding="utf-8")
            with self.assertRaisesRegex(checker.EvidenceError, "qemu-exe"):
                checker.check_evidence(root, "x86_64", "pull_request")

    def test_rejects_extra_or_missing_network_interface(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            (root / "host" / "qemu-net-dev").write_text(
                NET_DEV_LO + "  eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(checker.EvidenceError, "isolated"):
                checker.check_evidence(root, "x86_64", "pull_request")
            (root / "host" / "qemu-net-dev").write_text("header1\nheader2\n", encoding="utf-8")
            with self.assertRaisesRegex(checker.EvidenceError, "isolated"):
                checker.check_evidence(root, "x86_64", "pull_request")

    def test_rejects_dynamic_or_non_executable_phdrs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            (root / "guest" / "worker-phdrs.txt").write_text(DYNAMIC_PHDRS, encoding="utf-8")
            with self.assertRaisesRegex(checker.EvidenceError, "PT_INTERP"):
                checker.check_evidence(root, "x86_64", "pull_request")
            (root / "guest" / "worker-phdrs.txt").write_text(STATIC_PHDRS, encoding="utf-8")
            (root / "guest" / "adapter-phdrs.txt").write_text(NON_EXEC_PHDRS, encoding="utf-8")
            with self.assertRaisesRegex(checker.EvidenceError, "executable PT_LOAD"):
                checker.check_evidence(root, "x86_64", "pull_request")

    def test_rejects_mismatched_or_zero_root_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            (root / "guest" / "root-hash.txt").write_text("b" * 64 + "\n", encoding="utf-8")
            with self.assertRaisesRegex(checker.EvidenceError, "root hash"):
                checker.check_evidence(root, "x86_64", "pull_request")
            (root / "host" / "root-hash.txt").write_text("0" * 64 + "\n", encoding="utf-8")
            (root / "guest" / "root-hash.txt").write_text("0" * 64 + "\n", encoding="utf-8")
            with self.assertRaisesRegex(checker.EvidenceError, "root hash"):
                checker.check_evidence(root, "x86_64", "pull_request")

    def test_rejects_guest_metadata_mountinfo_and_smoke_errors(self) -> None:
        cases = [
            ("arch", "aarch64\n", "guest arch"),
            ("kernel-release", "6.6.1\n", "kernel-release"),
            ("systemd-version", "init 1\n", "systemd-version"),
            ("fb-tunnels-sysctl", "0\n", "fb_tunnels_only_for_init_net"),
            ("proc-cmdline", "console=ttyS0\n", "allow_userspace_verity"),
            ("mountinfo", "1 0 254:0 / / rw - ext4 /dev/vda1 rw\n", "mutable block disk"),
            ("status", "failed\n", "status ok"),
            ("smoke-exit-code", "0\n", "smoke exit code"),
            ("smoke-stdout", "unexpected\n", "smoke-stdout"),
        ]
        for filename, content, pattern in cases:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                write_valid_tree(root)
                (root / "guest" / filename).write_text(content, encoding="utf-8")
                with self.assertRaisesRegex(checker.EvidenceError, pattern):
                    checker.check_evidence(root, "x86_64", "pull_request")

    def test_rejects_duplicate_all_zero_or_mismatched_binary_digests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            (root / "guest" / "binary-sha256.txt").write_text(
                BINARY_DIGESTS + f"{'3' * 64}  /tmp/adapter\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(checker.EvidenceError, "duplicate binary"):
                checker.check_evidence(root, "x86_64", "pull_request")
            (root / "guest" / "binary-sha256.txt").write_text(
                f"{'0' * 64}  /nix/store/abc-ddi/adapter\n{'2' * 64}  /nix/store/abc-ddi/pos-plugin-worker\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(checker.EvidenceError, "all-zero"):
                checker.check_evidence(root, "x86_64", "pull_request")
            (root / "guest" / "binary-sha256.txt").write_text(
                f"{'9' * 64}  /nix/store/abc-ddi/adapter\n{'2' * 64}  /nix/store/abc-ddi/pos-plugin-worker\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(checker.EvidenceError, "do not match"):
                checker.check_evidence(root, "x86_64", "pull_request")

    def test_rejects_bad_hosted_report_or_wall_time(self) -> None:
        bad_walls = ("not-a-number\n", "²\n", "0\n", "-5\n")
        for wall in bad_walls:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                write_valid_tree(root)
                (root / "guest" / "wall-ms-local").write_text(wall, encoding="utf-8")
                with self.assertRaisesRegex(checker.EvidenceError, "wall-ms-local"):
                    checker.check_evidence(root, "x86_64", "pull_request")

        bad_reports = [
            (HOSTED_REPORT_TSV.replace("\tpass\t", "\tfail\t", 1), "did not pass"),
            ("plugin-conformance-positive\tpass\t" + "c" * 64 + "\n", "missing expected families"),
            (HOSTED_REPORT_TSV.replace("c" * 64, "   ", 1), "invalid observed value"),
            (HOSTED_REPORT_TSV.replace("c" * 64, "0" * 64, 1), "invalid observed value"),
            ("bad-row-without-tabs\n", "malformed report-local.tsv"),
            (HOSTED_REPORT_TSV + "plugin-conformance-positive\tpass\t" + "c" * 64 + "\n", "duplicate case"),
            (HOSTED_REPORT_TSV.replace("plugin-conformance-positive", "plugin-conformance-unknown"), "missing expected families"),
        ]
        for content, pattern in bad_reports:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                write_valid_tree(root)
                (root / "guest" / "report-local.tsv").write_text(content, encoding="utf-8")
                with self.assertRaisesRegex(checker.EvidenceError, pattern):
                    checker.check_evidence(root, "x86_64", "pull_request")

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_tree(root)
            (root / "guest" / "report-air-gapped.tsv").unlink()
            with self.assertRaisesRegex(checker.EvidenceError, "missing or unreadable"):
                checker.check_evidence(root, "x86_64", "pull_request")


if __name__ == "__main__":
    unittest.main()
