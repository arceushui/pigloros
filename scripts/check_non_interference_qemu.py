#!/usr/bin/env python3
"""Verify hosted Air-Gapped non-interference QEMU evidence."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

import qemu_accelerator

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_AIR_GAPPED_CASES = 48
EXPECTED_TOTAL_CASES = 192


class EvidenceError(RuntimeError):
    """Raised when recorded non-interference QEMU evidence fails a check."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise EvidenceError(message)


def read_text(path: pathlib.Path) -> str:
    require(path.is_file(), f"missing evidence file: {path}")
    return path.read_text(encoding="utf-8")


def check_evidence(root: pathlib.Path, architecture: str, event: str) -> None:
    host = root / "host"
    guest = root / "guest"

    argv = read_text(host / "qemu-argv").split("\0")
    try:
        qemu_accelerator.check(
            read_text(host / qemu_accelerator.RECORD),
            [arg for arg in argv if arg],
            read_text(host / "qemu-groups"),
            read_text(host / "qemu-query-kvm.json"),
            architecture,
            event,
        )
    except qemu_accelerator.AcceleratorError as error:
        raise EvidenceError(str(error)) from error

    require(read_text(host / "vm-exit-status").strip() == "0", "VM did not exit cleanly (0)")
    require(read_text(guest / "arch").strip() == architecture, "guest architecture mismatch")
    require(read_text(guest / "status").strip() == "ok", "guest collector status is not ok")
    require(
        "systemd.allow_userspace_verity=0" in read_text(guest / "proc-cmdline"),
        "kernel dm-verity enforcement flag missing from /proc/cmdline",
    )
    require(
        read_text(guest / "smoke-exit-code").strip() == "1",
        "unexpected /adapter smoke exit code (expected 1)",
    )
    require(
        read_text(guest / "driver-exit-code").strip() == "0",
        "pos-ni-air-gapped-driver did not exit 0",
    )

    host_hash = read_text(host / "root-hash.txt").strip()
    guest_hash = read_text(guest / "root-hash.txt").strip()
    require(bool(HEX64_RE.match(host_hash)), "malformed host DDI root hash")
    require(host_hash == guest_hash, "guest DDI root hash does not match host DDI root hash")

    summary = json.loads(read_text(guest / "summary.json"))
    air_gapped = summary.get("air_gapped_nia1")
    require(
        isinstance(air_gapped, dict) and len(air_gapped) == EXPECTED_AIR_GAPPED_CASES,
        f"expected {EXPECTED_AIR_GAPPED_CASES} mode-A NIA1 entries in summary.json",
    )
    require(
        summary.get("total_nia1_count") == EXPECTED_TOTAL_CASES,
        f"expected total_nia1_count == {EXPECTED_TOTAL_CASES}",
    )
    require(summary.get("nir1_all_equal") is True, "NIR1 must report all equal")

    nir1_digest = summary.get("nir1_report_digest")
    require(
        isinstance(nir1_digest, str) and bool(HEX64_RE.match(nir1_digest)),
        "invalid nir1_report_digest in summary.json",
    )
    nir1_path = guest / "non-interference" / "reports" / f"{nir1_digest}.nir1"
    require(nir1_path.is_file() and nir1_path.stat().st_size > 0, f"missing NIR1 file: {nir1_path}")

    executions_dir = guest / "non-interference" / "executions"
    for case_id, digest in air_gapped.items():
        require(
            isinstance(case_id, str) and case_id.endswith("-A"),
            f"unexpected non-Air-Gapped case key in summary: {case_id}",
        )
        require(
            isinstance(digest, str) and bool(HEX64_RE.match(digest)),
            f"invalid NIA1 digest for {case_id}",
        )
        nia1_path = executions_dir / f"{digest}.nia1"
        require(
            nia1_path.is_file() and nia1_path.stat().st_size > 0,
            f"missing NIA1 file for {case_id}: {nia1_path}",
        )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--architecture", required=True, choices=("x86_64", "aarch64"))
    parser.add_argument("--event", required=True, choices=qemu_accelerator.EVENTS)
    parser.add_argument("evidence_dir", type=pathlib.Path)
    args = parser.parse_args(argv)
    try:
        check_evidence(args.evidence_dir, args.architecture, args.event)
    except (EvidenceError, json.JSONDecodeError) as error:
        print(f"non-interference QEMU evidence check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
