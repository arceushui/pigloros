#!/usr/bin/env python3
"""Unit tests for scripts/check_non_interference_qemu.py."""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

import check_non_interference_qemu as checker


def write_record(root: pathlib.Path, accelerator: str, reason: str, arch: str, event: str) -> None:
    record = {"accelerator": accelerator, "architecture": arch, "event": event,
              "group": None, "reason": reason}
    (root / "host" / "qemu-accelerator.json").write_text(json.dumps(record), encoding="utf-8")


def write_valid_evidence(root: pathlib.Path, arch: str = "x86_64") -> None:
    host = root / "host"
    guest = root / "guest"
    executions = guest / "non-interference" / "executions"
    reports = guest / "non-interference" / "reports"
    host.mkdir(parents=True, exist_ok=True)
    executions.mkdir(parents=True, exist_ok=True)
    reports.mkdir(parents=True, exist_ok=True)

    root_hash = "a" * 64
    (host / "qemu-query-kvm.json").write_text(
        json.dumps({"return": {"enabled": False, "present": False}}), encoding="utf-8"
    )
    (host / "qemu-argv").write_bytes(b"qemu\x00-accel\x00tcg\x00")
    reason = "dev-kvm-absent" if arch == "x86_64" else "aarch64"
    write_record(root, "tcg", reason, arch, "pull_request")
    (host / "qemu-groups").write_text("Groups:\t \n", encoding="utf-8")
    (host / "vm-exit-status").write_text("0\n", encoding="utf-8")
    (host / "root-hash.txt").write_text(f"{root_hash}\n", encoding="utf-8")
    (guest / "arch").write_text(f"{arch}\n", encoding="utf-8")
    (guest / "status").write_text("ok\n", encoding="utf-8")
    (guest / "proc-cmdline").write_text(
        "console=ttyS0 systemd.allow_userspace_verity=0\n", encoding="utf-8"
    )
    (guest / "smoke-exit-code").write_text("1\n", encoding="utf-8")
    (guest / "driver-exit-code").write_text("0\n", encoding="utf-8")
    (guest / "root-hash.txt").write_text(f"{root_hash}\n", encoding="utf-8")

    air_gapped = {}
    for index in range(48):
        digest = f"{index:064x}"
        air_gapped[f"NI-ROW-{index:02d}-S-A"] = digest
        (executions / f"{digest}.nia1").write_bytes(b"nia1")

    nir1_digest = "b" * 64
    (reports / f"{nir1_digest}.nir1").write_bytes(b"nir1")
    (guest / "summary.json").write_text(
        json.dumps(
            {
                "air_gapped_nia1": air_gapped,
                "total_nia1_count": 192,
                "nir1_report_digest": nir1_digest,
                "nir1_all_equal": True,
            }
        ),
        encoding="utf-8",
    )


class CheckNonInterferenceQemuTests(unittest.TestCase):
    def test_valid_evidence_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_evidence(root)
            self.assertEqual(checker.main(["--architecture", "x86_64", "--event", "pull_request", str(root)]), 0)

    def test_kvm_enabled_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_evidence(root)
            (root / "host" / "qemu-query-kvm.json").write_text(
                json.dumps({"return": {"enabled": True, "present": True}}), encoding="utf-8"
            )
            self.assertEqual(checker.main(["--architecture", "x86_64", "--event", "pull_request", str(root)]), 1)

    def test_each_event_accepts_only_its_recorded_accelerator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_evidence(root)
            host = root / "host"
            pull_request = ["--architecture", "x86_64", "--event", "pull_request", str(root)]
            write_record(root, "kvm", "kvm-usable", "x86_64", "pull_request")
            self.assertEqual(checker.main(pull_request), 1)
            (host / "qemu-argv").write_bytes(b"qemu\x00-accel\x00kvm\x00")
            (host / "qemu-query-kvm.json").write_text(
                json.dumps({"return": {"enabled": True, "present": True}}), encoding="utf-8"
            )
            self.assertEqual(checker.main(pull_request), 0)
            write_record(root, "kvm", "kvm-usable", "x86_64", "schedule")
            scheduled = ["--architecture", "x86_64", "--event", "schedule", str(root)]
            self.assertEqual(checker.main(scheduled), 1)
            (host / "qemu-accelerator.json").unlink()
            self.assertEqual(checker.main(pull_request), 1)

    def test_reads_the_recorded_groups_of_qemu(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_evidence(root)
            held = root / "host" / "qemu-groups"
            held.write_text("Groups:\t0 \n", encoding="utf-8")
            with self.assertRaisesRegex(checker.EvidenceError, "supplementary groups"):
                checker.check_evidence(root, "x86_64", "pull_request")
            held.unlink()
            with self.assertRaisesRegex(checker.EvidenceError, "missing evidence file"):
                checker.check_evidence(root, "x86_64", "pull_request")

    def test_missing_nia1_file_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_evidence(root)
            (root / "guest" / "non-interference" / "executions" / f"{0:064x}.nia1").unlink()
            self.assertEqual(checker.main(["--architecture", "x86_64", "--event", "pull_request", str(root)]), 1)

    def test_fewer_than_48_cases_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_evidence(root)
            summary_path = root / "guest" / "summary.json"
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            summary["air_gapped_nia1"].pop(next(iter(summary["air_gapped_nia1"])))
            summary_path.write_text(json.dumps(summary), encoding="utf-8")
            self.assertEqual(checker.main(["--architecture", "x86_64", "--event", "pull_request", str(root)]), 1)

    def test_root_hash_mismatch_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_valid_evidence(root)
            (root / "guest" / "root-hash.txt").write_text("c" * 64 + "\n", encoding="utf-8")
            self.assertEqual(checker.main(["--architecture", "x86_64", "--event", "pull_request", str(root)]), 1)


if __name__ == "__main__":
    unittest.main()
