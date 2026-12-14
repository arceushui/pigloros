#!/usr/bin/env python3
"""Unit tests for deploy/nixos/plugin-conformance/build-plugin-ddi.sh."""

from __future__ import annotations

import pathlib
import re
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "deploy/nixos/plugin-conformance/build-plugin-ddi.sh"


def extract_elf_validator() -> str:
    """Extract the embedded Python ELF validator block from build-plugin-ddi.sh."""
    text = SCRIPT.read_text(encoding="utf-8")
    match = re.search(r"python3 -I -c '\n(.*?)\n' \"\$\{architecture\}\"", text, re.DOTALL)
    if match is None:
        raise AssertionError("could not find embedded ELF validator in build-plugin-ddi.sh")
    return match.group(1)


def make_synthetic_elf(
    *,
    machine: int = 62,
    include_interp: bool = False,
    executable_entry: bool = True,
    total_size: int = 120_000,
) -> bytes:
    """Build a minimal 64-bit little-endian ELF image for testing the validator."""
    ph_offset = 64
    ph_size = 56
    segments = [
        # PT_LOAD (1), PF_R|PF_X (5), offset 0, vaddr 0x400000, paddr 0x400000, filesz, memsz, align
        (1, 5, 0, 0x400000, 0x400000, total_size, total_size, 0x1000),
    ]
    if include_interp:
        segments.append((3, 4, 0, 0x400100, 0x400100, 16, 16, 1))
    entry = 0x400200 if executable_entry else 0x1000
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # ELFDATA2LSB
    header[6] = 1  # EV_CURRENT
    struct.pack_into("<HHI", header, 16, 2, machine, 1)
    struct.pack_into("<Q", header, 24, entry)
    struct.pack_into("<Q", header, 32, ph_offset)
    struct.pack_into("<HH", header, 54, ph_size, len(segments))

    body = bytearray(total_size)
    body[0:64] = header
    for index, seg in enumerate(segments):
        struct.pack_into("<IIQQQQQQ", body, ph_offset + index * ph_size, *seg)
    return bytes(body)


class BuildPluginDdiTests(unittest.TestCase):
    """Verify shell syntax, layout requirements, and static ELF validation."""

    def test_bash_syntax_is_valid(self) -> None:
        result = subprocess.run(
            ["bash", "-n", str(SCRIPT)],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_script_installs_both_adapter_and_worker_side_by_side(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn('validate_static_elf "${ADAPTER}"', text)
        self.assertIn('validate_static_elf "${WORKER}"', text)
        self.assertIn('cp -- "${ADAPTER}" "${work}/tree/adapter"', text)
        self.assertIn('cp -- "${WORKER}" "${work}/tree/pos-plugin-worker"', text)
        self.assertIn("Format=erofs", text)
        self.assertIn("Verity=signature", text)

    def test_elf_validator_accepts_valid_static_x86_64_and_arm64(self) -> None:
        validator = extract_elf_validator()
        with tempfile.TemporaryDirectory() as tmp:
            for arch, machine in (("x86-64", 62), ("arm64", 183)):
                elf_path = pathlib.Path(tmp) / f"bin-{arch}"
                elf_path.write_bytes(make_synthetic_elf(machine=machine))
                result = subprocess.run(
                    [sys.executable, "-I", "-c", validator, arch, str(elf_path)],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_elf_validator_rejects_dynamic_wrong_arch_and_bad_entry(self) -> None:
        validator = extract_elf_validator()
        with tempfile.TemporaryDirectory() as tmp:
            cases = [
                ("dynamic", "x86-64", make_synthetic_elf(machine=62, include_interp=True)),
                ("wrong-arch", "arm64", make_synthetic_elf(machine=62)),
                ("bad-entry", "x86-64", make_synthetic_elf(machine=62, executable_entry=False)),
                ("non-elf", "x86-64", b"#!/bin/sh\necho hi\n"),
            ]
            for name, arch, payload in cases:
                elf_path = pathlib.Path(tmp) / name
                elf_path.write_bytes(payload)
                result = subprocess.run(
                    [sys.executable, "-I", "-c", validator, arch, str(elf_path)],
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0, f"{name} unexpectedly succeeded")


if __name__ == "__main__":
    unittest.main()
