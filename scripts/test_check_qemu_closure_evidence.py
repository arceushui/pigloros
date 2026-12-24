#!/usr/bin/env python3
"""Adversarial tests for the #444 part (a) packaged-closure evidence checker."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import io
from contextlib import redirect_stderr

import check_qemu_closure_evidence as checker
import provider_conformance_report as pcr1
from test_provider_records import (
    BINARY,
    CONTRACT,
    FEATURES,
    HCP1,
    expected_capability_digest,
    sdy1_bytes,
    signed,
    spm1_bytes,
)
from test_qemu_timeout_proof import record as encode_tme2


ROOT = pathlib.Path(__file__).resolve().parent.parent
CERTIFICATE_PATH = ROOT / "deploy/nixos/dev-trust/root-hash-dev-test.crt"
FLAKE_LOCK_PATH = ROOT / "deploy/nixos/flake.lock"
CERTIFICATE = CERTIFICATE_PATH.read_text(encoding="utf-8")
FLAKE_LOCK = json.loads(FLAKE_LOCK_PATH.read_text(encoding="utf-8"))
# Independent oracle: `openssl x509 -noout -subject -ext subjectKeyIdentifier`
# on the committed certificate, formatted by ADR-087 Part C.2.
DESCRIPTION = "PiglorOS public dev-test root-hash signing: 0539d5095cd5ea12c02ab66d7328aa1351b9fe0d"
UNTRUSTED_PATH = ROOT / "deploy/nixos/dev-trust/root-hash-untrusted-dev-test.crt"
UNTRUSTED = UNTRUSTED_PATH.read_text(encoding="utf-8")
REVIEWER_PATH = ROOT / "deploy/nixos/dev-trust/evidence-reviewer-dev-test.id"
REVIEWER = REVIEWER_PATH.read_text(encoding="utf-8").strip()
UNTRUSTED_DESCRIPTION = (
    "PiglorOS public dev-test untrusted root-hash signing: 681f6802dd22c3b9ec796fa30fa238c18d8e857d"
)
HASH = "0123456789abcdfghijklmnpqrsvwxyz"


def store(name: str, digit: str = "a") -> str:
    return f"/nix/store/{HASH[:31]}{digit}-{name}"


PATHS = {
    "vm": store("nixos-vm"),
    "toplevel": store("nixos-system-piglor-qemu-evidence-26.05"),
    "kernel": store("linux-6.12.117"),
    "kernelDev": store("linux-6.12.117-dev"),
    "systemd": store("systemd-260.5"),
    "qemu": store("qemu-host-cpu-only-11.1.2"),
    "trustedCertificate": store("root-hash-dev-test.crt"),
    "kernelConfig": store("linux-config-6.12.117"),
    "collector": store("piglor-qemu-evidence"),
    "collectorUnit": store("unit-piglor-qemu-evidence.service"),
    "conformance": store("pos-sandboxd-conformance-0"),
    "images": store("piglor-qemu-evidence-images"),
}
COMMIT_SHA = "1" * 40
PR_HEAD_SHA = "2" * 40
PROVENANCE = (
    f"git-head\t{COMMIT_SHA}\ngithub-sha\t{COMMIT_SHA}\npr-head-sha\t{PR_HEAD_SHA}\n"
    f"merge-parent\t{'4' * 40}\nmerge-parent\t{PR_HEAD_SHA}\n" + "".join(
        f"file\t{name}\t{hashlib.sha256((ROOT / name).read_bytes()).hexdigest()}\n"
        for name in checker.PROVENANCE_FILES))
SYSTEMD = PATHS["systemd"]
DAEMON = f"{SYSTEMD}/lib/systemd/systemd-mountfsd"
WORKER = f"{SYSTEMD}/lib/systemd/systemd-mountwork"
CMDLINE = (
    f"init={PATHS['toplevel']}/init loglevel=4 lsm=landlock,yama,bpf "
    "systemd.allow_userspace_verity=0 console=ttyS0\n"
)
MOUNTINFO = (
    "22 1 0:21 / / rw,relatime shared:1 - tmpfs tmpfs rw,mode=755\n"
    "23 22 0:5 / /dev rw,nosuid shared:2 - devtmpfs devtmpfs rw,size=4096k\n"
    "30 22 0:30 / /nix/.ro-store rw,relatime shared:9 - 9p nix-store rw,cache=loose,trans=virtio\n"
    "31 22 0:31 / /nix/.rw-store rw,relatime shared:10 - tmpfs tmpfs rw,mode=755\n"
    "32 22 0:32 / /nix/store ro,relatime shared:11 - overlay overlay rw,lowerdir=/nix/.ro-store\n"
    "40 22 0:40 / /tmp/xchg rw,relatime shared:20 - 9p xchg rw,trans=virtio\n"
)
NET_DEV = (
    "Inter-|   Receive                            |  Transmit\n"
    " face |bytes    packets errs drop fifo frame compressed multicast|bytes\n"
    "    lo:       0       0    0    0    0     0          0         0        0\n"
)
NS = "pid\tpid:[4026531836]\nuser\tuser:[4026531837]\nmnt\tmnt:[4026531841]\n"


CLOSURE = ("toplevel", "kernel", "systemd", "collector", "collectorUnit", "conformance", "images")


INITRD = store("initrd-linux-6.12.117", "c")


def info(*names: str, paths: dict[str, str] = PATHS) -> str:
    # The kernel's outputs share one derivation; every other path has its own.
    entries = {paths[name].removeprefix("/nix/store/"): {
        "narHash": f"sha256-{name}",
        "deriver": f"{HASH}-{'linux-6.12.117' if name.startswith('kernel') else name}.drv",
    } for name in names}
    if "toplevel" in names and len(names) > 1:  # a toplevel closure also holds its initrd
        entries[INITRD.removeprefix("/nix/store/")] = {"narHash": "sha256-initrd"}
    return json.dumps({"version": 2, "storeDir": "/nix/store", "info": entries})


def with_paths(files: dict, **changes: str) -> dict[str, str]:
    """Record other store identities consistently on the host side."""
    paths = {**PATHS, **changes}
    files["host/store-paths.json"] = json.dumps(paths)
    files["host/path-info.json"] = info(*paths, paths=paths)
    files["host/toplevel-closure.json"] = info(*CLOSURE, paths=paths)
    return paths


def qemu_argv(architecture: str, *extra: str) -> bytes:
    # The derived runner: qemu-vm's -machine without its kvm:tcg list, then -accel tcg.
    machine = {"x86_64": [], "aarch64": ["-machine", "virt,gic-version=max"]}
    # qemu-vm's aarch64 input and display devices, as recorded on the hosted runner.
    devices = {"x86_64": ["-device", "virtio-keyboard", "-usb", "-device", "usb-tablet,bus=usb-bus.0"],
               "aarch64": ["-device", "virtio-keyboard", "-device", "virtio-gpu-pci",
                                         "-device", "usb-ehci,id=usb0", "-device", "usb-kbd",
                                         "-device", "usb-tablet"]}
    argv = [f"{PATHS['qemu']}/bin/qemu-system-{architecture}", *machine[architecture],
            "-accel", "tcg", "-cpu", "max", "-name", "piglor-qemu-evidence", "-m", "2048", "-smp", "4",
            "-device", "virtio-rng-pci", "-virtfs", "local,path=/nix/store,security_model=none,mount_tag=nix-store",
            "-virtfs", "local,path=/tmp/qemu-evidence.AbCdEf0123/xchg,security_model=none,mount_tag=xchg",
            "-virtfs", "local,path=/tmp/qemu-evidence.AbCdEf0123/xchg,security_model=none,mount_tag=shared",
            *devices[architecture],
            "-kernel", f"{PATHS['toplevel']}/kernel", "-initrd", f"{INITRD}/initrd",
            "-append", f"loglevel=4 init={PATHS['toplevel']}/init regInfo=/x console=ttyS0",
            "-nographic", "-nic", "none", "-no-reboot", "-qmp", "unix:qmp.sock,server=on,wait=off", *extra]
    return b"".join(argument.encode() + b"\0" for argument in argv)


def valid_files(architecture: str) -> dict[str, bytes | str]:
    image = checker.ARCHITECTURES[architecture]
    files: dict[str, bytes | str] = {
        "host/flake-metadata.json": json.dumps({"locks": FLAKE_LOCK, "revision": "0" * 40}),
        "host/store-paths.json": json.dumps(PATHS),
        "host/path-info.json": info(*PATHS),
        "host/toplevel-closure.json": info(*CLOSURE),
        "host/provenance": PROVENANCE,
        "host/system-trusted-keys.pem": CERTIFICATE,
        "host/system-certificate-list": checker.pem_certificate(CERTIFICATE),
        "host/runner": f"uname\tLinux 6.11.0-1018-azure #18 SMP {architecture}\ndev-kvm\tabsent\n",
        "host/serial-console.log": "[    0.000000] Booting Linux\n"
                                   "\x1b]3008;start=1;bootid=5f431e7d06ad4bf8a0985e35ceb5569a;pid=1\x1b\\\n",
        "host/qemu-argv": qemu_argv(architecture),
        "host/qemu-exe": f"{PATHS['qemu']}/bin/qemu-system-{architecture}\n",
        "host/qemu-net-dev": NET_DEV,
        "host/vm-exit-status": "0\n",
        "host/qemu-query-kvm.json": '{"return": {"enabled": false, "present": true}}\n',
        "host/vm-cleanup": "qemu-process\texited\nwork-directory\tremoved\n",
        "guest/boot-id": "5f431e7d-06ad-4bf8-a098-5e35ceb5569a\n",
        "guest/mountinfo": MOUNTINFO,
        "guest/status": "complete\n",
        "guest/terminal-i13": ("i13\tverified\nlauncher-exit\t64\ncontrol-pid\t271\n"
                               "stdin-pipe\t91\t91\nstdout-pipe\t92\t92\n"
                               "stderr\t/dev/null\nstdout-queue\t0\teagain\n"),
        "guest/terminal-i13-stderr": "",
        "guest/terminal-i13-status": "0\n",
        "guest/proc-directory": ("live\t0\tsleep\n"
                                 "reaped\t1\tcat: /proc/self/fd/10/comm: No such process\n"),
        "guest/collector": f"{PATHS['collector']}/bin/piglor-qemu-evidence\n",
        "guest/uname-machine": f"{architecture}\n",
        "guest/uname-release": "6.12.117\n",
        "guest/systemctl-version": "systemd 260 (260.5)\n+PAM +AUDIT -SELINUX\n",
        "guest/current-system": PATHS["toplevel"] + "\n",
        "guest/booted-system": PATHS["toplevel"] + "\n",
        "guest/booted-kernel": f"{PATHS['kernel']}/{image}\n",
        "guest/systemd-package": SYSTEMD + "\n",
        "guest/detect-virt-vm": "qemu\n",
        "guest/detect-virt-container": "none\n",
        "guest/container-markers": "/run/systemd/container\tabsent\n/run/host/container-manager\tabsent\n",
        "guest/proc-cmdline": CMDLINE,
        "guest/kernel-config": (
            "#\n# Automatically generated file; DO NOT EDIT.\n#\n"
            "CONFIG_DM_VERITY=m\nCONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG=y\n"
            "# CONFIG_MODULE_SIG is not set\n"
            f'CONFIG_SYSTEM_TRUSTED_KEYS="{PATHS["trustedCertificate"]}"\n\n'
        ),
        "guest/kernel-log": f"Loading compiled-in X.509 certificates\nLoaded X.509 cert '{DESCRIPTION}'\n",
        "guest/proc-keys": (
            "0d4a3c2e I------     1 perm 1f0b0000     0     0 keyring   .builtin_trusted_keys: 1\n"
            "1f2e3d4c I------     1 perm 1f030000     0     0 asymmetri "
            f"{DESCRIPTION}: X509.rsa 26836d74 []\n"
            "2a3b4c5d I------     1 perm 1f0b0000     0     0 keyring   .blacklist: empty\n"
        ),
        "guest/builtin-trusted-keys": (
            f"{0x0d4a3c2e}\tkeyring;0;0;1f0b0000;.builtin_trusted_keys\n"
            f"{0x1f2e3d4c}\tasymmetric;0;0;1f030000;{DESCRIPTION}\n"
        ),
        "guest/verity-d": "".join(
            f"{path}\tabsent\n" for path in [*checker.STATIC_VERITY_DIRS, f"{SYSTEMD}/lib/verity.d"]
        ),
        "guest/mountfsd-units": (
            "# /etc/systemd/system/systemd-mountfsd.service\n[Service]\n"
            f"ExecStart={DAEMON}\nNoNewPrivileges=yes\n"
            "# /etc/systemd/system/systemd-mountfsd.socket\n[Socket]\n"
            "ListenStream=/run/systemd/io.systemd.MountFileSystem\n"
            "# /etc/systemd/system/systemd-mountfsd.socket.d/overrides.conf\n[Unit]\n[Socket]\n"
        ),
        "guest/mountfsd-service-properties": (
            "Id=systemd-mountfsd.service\nActiveState=active\nSubState=running\nMainPID=310\n"
            "ControlGroup=/system.slice/systemd-mountfsd.service\n"
            "FragmentPath=/etc/systemd/system/systemd-mountfsd.service\nDropInPaths=\n"
            f"ExecStart={{ path={DAEMON} ; argv[]={DAEMON} }}\n"
            "Environment=\nEnvironmentFiles=\nPassEnvironment=\nUnsetEnvironment=\n"
        ),
        "guest/mountfsd-socket-properties": (
            "Id=systemd-mountfsd.socket\nActiveState=active\nSubState=listening\n"
            "FragmentPath=/etc/systemd/system/systemd-mountfsd.socket\n"
            "DropInPaths=/etc/systemd/system/systemd-mountfsd.socket.d/overrides.conf\n"
            "Listen=/run/systemd/io.systemd.MountFileSystem (Stream)\n"
        ),
        "guest/manager-environment": "LANG=C.UTF-8\nPATH=/run/current-system/sw/bin\n",
        "guest/pid1-namespaces": NS,
    }
    files["host/kernel-config"] = files["guest/kernel-config"]
    files.update(case_files())
    files.update(executable_files(architecture))
    files.update(network_files())
    for name in ("start", "cpu-throttling", "nonzero-exit", "signal", "straggler", "runtime-timeout", "cancelled",
                 "pre-release-input", "provider-death"):
        files.update(daemon_files(name))
    # The provider conformance cases are judged by scripts/check_provider_conformance.py.
    files["guest/provider-cases/filesystem-escape/leftovers"] = "clean\n"
    for pid, exe, environ in (
        ("310", DAEMON, b"LANG=C.UTF-8\0NOTIFY_SOCKET=/run/systemd/notify\0"),
        ("311", WORKER, b"LANG=C.UTF-8\0MOUNTFS_FIXED_WORKER=1\0"),
    ):
        files[f"guest/processes/{pid}/exe"] = exe + "\n"
        files[f"guest/processes/{pid}/environ"] = environ
        files[f"guest/processes/{pid}/namespaces"] = NS
    return files


# --- Part (b) case records -------------------------------------------------------

ROOT_HASH, SALT = "ab" * 32, "cd" * 32
IMAGES = PATHS["images"]
ATTEMPT = "/run/pigloros/sandbox/attempts/" + "e" * 32 + "/root"
BACKING = "/var/lib/pigloros/sandbox/images/" + "f" * 64
MAPPER = "root-8a5cfdc4b2c35aa0"
HELD_DEVICES = (
    f"loop\tloop0\t{BACKING}\t{BACKING}\t7:0\tloop0p1,loop0p2,loop0p3\n"
    f"dm\tdm-0\t{MAPPER}\tCRYPT-VERITY-8a5cfdc4b2c35aa0-{MAPPER}\t253:0\tloop0p1,loop0p2\n"
)
TABLE = (f"{MAPPER}: 0 1136 verity 1 7:1 7:2 4096 4096 142 1 sha256 {ROOT_HASH} {SALT} "
         "2 root_hash_sig_key_desc cryptsetup:8a5cfdc4\n")
READBACK = checker.readback_bytes()
RUNTIME_AFTER = ("\td\t700\nsandbox\td\t700\nsandbox/attempts\td\t700\n"
                 "sandbox/registry\td\t700\nsandbox/registry/activation\tf\t600\n")
REPLY = json.dumps({
    "partitions": [{"designator": "root", "writable": False, "growFileSystem": False,
                    "partitionNumber": 1, "architecture": "x86-64", "fileSystemType": "erofs",
                    "size": 581632, "offset": 20480, "mountFileDescriptor": 0, "mountPoint": ["/"]}],
    "singleFileSystem": False, "imagePolicy": "root=signed:=absent",
    "imageSize": 0, "sectorSize": 512, "imageName": "piglor-evidence-image",
}, indent=4) + "\n"


def ddi(root_hash: str = ROOT_HASH, salt: str = SALT, version: int = 1, hash_type: int = 1,
        salt_size: int = 32, adapter: bytes | None = None, extra: bytes = b"") -> bytes:
    """A minimal three-partition GPT image: data, a verity superblock and the
    root-verity-sig JSON, at 512-byte sectors."""
    image = bytearray(512 * 8)
    header = bytearray(92)
    header[:8] = b"EFI PART"
    struct.pack_into("<QII", header, 72, 2, 3, 128)
    image[512:604] = header
    for index, (first, last) in enumerate(((5, 5), (6, 6), (7, 7))):
        entry = bytearray(128)
        entry[:16] = bytes([index + 1]) * 16
        struct.pack_into("<QQ", entry, 32, first, last)
        image[1024 + 128 * index:1024 + 128 * (index + 1)] = entry
    superblock = bytearray(512)
    superblock[:8] = b"verity\0\0"
    struct.pack_into("<II", superblock, 8, version, hash_type)
    struct.pack_into("<H", superblock, 80, salt_size)
    superblock[88:120] = bytes.fromhex(salt)
    image[6 * 512:7 * 512] = superblock
    signature = json.dumps({"rootHash": root_hash, "signature": "AA=="}).encode()
    image[7 * 512:7 * 512 + len(signature)] = signature
    return bytes(image) + erofs_file(X86_ADAPTER if adapter is None else adapter) + extra


def erofs_file(data: bytes) -> bytes:
    """How mkfs.erofs stores an uncompressed file: whole blocks contiguously,
    then the trailing partial block inline after the next inode, so the file
    never occurs contiguously unless its size is a multiple of the block."""
    whole = len(data) - len(data) % 4096
    return data[:whole] + b"\0inode\0" + data[whole:]


TAMPERED_OFFSET = 5 * 512 + 10


def tampered_ddi(adapter: bytes | None = None, extra: bytes = b"") -> bytes:
    image = bytearray(ddi(adapter=adapter, extra=extra))
    image[TAMPERED_OFFSET] ^= 0x01
    return bytes(image)


def static_elf(machine: int, tag: bytes, *, interpreter: bool = False, size: int = 200_000) -> bytes:
    """A minimal 64-bit ELF header and two program headers, then tagged filler."""
    header = bytearray(64)
    header[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", header, 16, 3, machine, 1)
    struct.pack_into("<Q", header, 32, 64)
    struct.pack_into("<HH", header, 54, 56, 2)
    headers = bytearray(112)
    # One PT_LOAD that maps the whole file at 0x400000, with the entry point
    # just after the headers.
    total = 176 + size
    struct.pack_into("<IIQQQQQQ", headers, 0, 1, 5, 0, 0x400000, 0x400000, total, total, 4096)
    struct.pack_into("<Q", header, 24, 0x400000 + 176)
    # PT_INTERP names the loader of a dynamic executable; PT_NOTE does not.
    struct.pack_into("<I", headers, 56, 3 if interpreter else 4)
    # Non-repeating filler, so that no part of the file occurs elsewhere.
    return bytes(header + headers) + tag + hashlib.shake_256(tag).digest(size - len(tag))


X86_ADAPTER = static_elf(62, b"adapter")


ELF_FORMAT = "is not a 64-bit little-endian ELF executable"
WRONG_EXECUTABLE = "is not an executable for"
BAD_HEADERS = "malformed program header table"
NO_LOAD = "no loadable segment"
DYNAMIC = "dynamically linked"
TRUNCATED = "is truncated: a loadable segment reaches beyond the file"
SEGMENT_SIZES = "file size exceeds its memory size"
BAD_ENTRY = "entry point is in no executable loadable segment"
NOT_CARRIED = "does not carry the adapter exactly once"


def two_loads(first_flags: int, second_flags: int, entry: int) -> bytes:
    """The adapter with two PT_LOAD segments, the first at 0x400000 (4096 bytes) and the second at
    0x600000 (the whole file), with the given flags and entry point, as a real static link has."""
    data = bytearray(X86_ADAPTER)
    total = len(data)
    struct.pack_into("<IIQQQQQQ", data, 64, 1, first_flags, 0, 0x400000, 0x400000, 4096, 4096, 4096)
    struct.pack_into("<IIQQQQQQ", data, 120, 1, second_flags, 0, 0x600000, 0x600000, total, total, 4096)
    struct.pack_into("<Q", data, 24, entry)
    return bytes(data)


def table_at_end() -> bytes:
    """The adapter with its program header table moved to the very end of the file."""
    data = bytearray(X86_ADAPTER)
    start = len(data) - 112
    data[start:] = data[64:176]
    struct.pack_into("<Q", data, 32, start)
    return bytes(data)


def elf_accepted() -> list[bytes]:
    """Valid static x86-64 executables at the edges of the rules."""
    total = len(X86_ADAPTER)

    def patched(offset: int, data: bytes) -> bytes:
        return X86_ADAPTER[:offset] + data + X86_ADAPTER[offset + len(data):]

    # The entry at the first byte of its segment, and in the part of a segment that the file does not
    # hold (a file size below the memory size, with the entry in that zero-filled tail).
    bss = patched(104, struct.pack("<Q", total + 5000))
    bss = bss[:96] + struct.pack("<Q", total - 1000) + bss[104:]
    bss = bss[:24] + struct.pack("<Q", 0x400000 + total + 100) + bss[32:]
    # The file's executable type as well as the position-independent one (e_type 2 and 3 are both
    # accepted: a static glibc link is ET_DYN, a non-PIE one ET_EXEC); a segment that starts inside
    # the file and ends exactly at its end; the program header table ending exactly at the end of
    # the file; and a file of exactly the size floor.
    offset_segment = patched(72, struct.pack("<Q", 100))
    offset_segment = offset_segment[:96] + struct.pack("<Q", total - 100) + offset_segment[104:]
    # Two loadable segments, as in a real link: the entry point is in the executable one, whichever
    # comes first, and the other (read-only) one does not matter. A file size equal to the memory
    # size is every other fixture's default.
    return [patched(24, struct.pack("<Q", 0x400000)), bss, patched(16, struct.pack("<H", 2)),
            offset_segment, table_at_end(), static_elf(62, b"adapter", size=checker.MIN_EXECUTABLE_BYTES - 176),
            two_loads(4, 5, 0x600000 + 176), two_loads(5, 4, 0x400000 + 176)]


def elf_defects() -> list[tuple[str, bytes]]:
    """Adapters that are not loadable static x86-64 executables, each wrong in one way,
    with the message of the rule that must refuse it."""
    machine = checker.ELF_MACHINES["x86_64"]

    def patched(offset: int, data: bytes, base: bytes = X86_ADAPTER) -> bytes:
        return base[:offset] + data + base[offset + len(data):]

    end = 0x400000 + len(X86_ADAPTER)
    return [
        # The 7-byte stand-in the staged SIM1 used to name, a script, and a file below the size floor.
        (ELF_FORMAT, b"adapter"), (ELF_FORMAT, b"#!/bin/sh\n" + bytes(200_000)),
        (ELF_FORMAT, X86_ADAPTER[:99_999]),
        # A wrong class, byte order or ident version.
        (ELF_FORMAT, patched(4, b"\x01")), (ELF_FORMAT, patched(5, b"\x02")),
        (ELF_FORMAT, patched(6, b"\x09")),
        # A header that is valid except for one byte of the magic number (each of the four).
        *[(ELF_FORMAT, patched(index, bytes([X86_ADAPTER[index] ^ 1]))) for index in range(4)],
        # Another architecture, every file type but an executable or a shared object (relocatable,
        # none, core, and a value no type has), and a wrong ELF version.
        (WRONG_EXECUTABLE, static_elf(checker.ELF_MACHINES["aarch64"], b"adapter")),
        *[(WRONG_EXECUTABLE, patched(16, struct.pack("<H", kind))) for kind in (0, 1, 4, 5)],
        (WRONG_EXECUTABLE, patched(20, struct.pack("<I", 9))),
        # Dynamically linked: no loader exists inside the image's root.
        (DYNAMIC, static_elf(machine, b"adapter", interpreter=True)),
        # Nothing to load: no program headers, or none of type PT_LOAD.
        (NO_LOAD, patched(56, struct.pack("<H", 0))), (NO_LOAD, patched(64, struct.pack("<I", 4))),
        # A program header table beyond the file, or too small an entry.
        (BAD_HEADERS, patched(32, struct.pack("<Q", 10**9))), (BAD_HEADERS, patched(54, struct.pack("<H", 8))),
        # One byte below the smallest entry, a table one byte past the end of the file, and a table
        # of which only the first entry fits (so that the entry count matters).
        (BAD_HEADERS, patched(54, struct.pack("<H", 55))),
        (BAD_HEADERS, patched(32, struct.pack("<Q", len(X86_ADAPTER) - 111))),
        (BAD_HEADERS, patched(32, struct.pack("<Q", len(X86_ADAPTER) - 56))),
        # Truncated above the size floor with the headers intact; and a segment larger than the file.
        (TRUNCATED, X86_ADAPTER[:150_000]), (TRUNCATED, patched(96, struct.pack("<Q", 300_000))),
        # A file size that fits the file only from offset zero: with the segment's own offset it
        # reaches 100 bytes past the end.
        (TRUNCATED, patched(72, struct.pack("<Q", 100))),
        # A file size above the memory size while inside the file, with the entry point still inside
        # the memory size (176 < 200), so that no other rule refuses it.
        (SEGMENT_SIZES, patched(104, struct.pack("<Q", 200))),
        # ... and by exactly one byte (the file size is the whole file, the memory size one less).
        (SEGMENT_SIZES, patched(104, struct.pack("<Q", len(X86_ADAPTER) - 1))),
        # One byte more than the file holds, with the memory size to match.
        (TRUNCATED, patched(104, struct.pack("<Q", len(X86_ADAPTER) + 1),
                            patched(96, struct.pack("<Q", len(X86_ADAPTER) + 1)))),
        # The entry point in a segment that is not executable while another loadable segment is.
        (BAD_ENTRY, two_loads(5, 4, 0x600000 + 176)), (BAD_ENTRY, two_loads(4, 5, 0x400000 + 176)),
        # An entry point outside every segment, one past the end of the only segment, and one in a
        # segment that is readable and writable but not executable.
        (BAD_ENTRY, patched(24, struct.pack("<Q", 0x10))), (BAD_ENTRY, patched(24, struct.pack("<Q", end))),
        (BAD_ENTRY, patched(68, struct.pack("<I", 4))), (BAD_ENTRY, patched(68, struct.pack("<I", 6))),
    ]
# The raw reply's imageSize is the positive image's length, adapter included.
IMAGE_SIZE = len(ddi())
REPLY = REPLY.replace('"imageSize": 0', f'"imageSize": {IMAGE_SIZE}')


def executable_files(architecture: str, adapter: bytes | None = None) -> dict[str, bytes]:
    """The architecture's adapter, and the images that carry it."""
    machine = checker.ELF_MACHINES[architecture]
    adapter = static_elf(machine, b"adapter") if adapter is None else adapter
    return {
        "host/images/adapter": adapter,
        "host/images/positive.raw": ddi(adapter=adapter),
        "host/images/wrong-key.raw": ddi(adapter=adapter),
        "host/images/tampered.raw": tampered_ddi(adapter),
    }


def case_files() -> dict[str, bytes | str]:
    files: dict[str, bytes | str] = {
        "host/images/positive.raw": ddi(),
        "host/images/tampered.raw": tampered_ddi(),
        "host/images/wrong-key.raw": ddi(),
        "host/images/tampered-offset": f"{TAMPERED_OFFSET}\n",
        "host/images/positive.der": checker.pem_certificate(CERTIFICATE),
        "host/images/wrong-key.der": checker.pem_certificate(UNTRUSTED),
        "host/images/root-hash.txt": ROOT_HASH,
        "guest/cases/verity-d-planted": "/run/verity.d/piglor-untrusted.crt\tf\n",
        "guest/cases/kernel-log": "device-mapper: verity: 7:1: data block 7 is corrupted\n",
        "guest/cases/mountfsd-log": "[   12.000000] piglor-qemu-evidence systemd-mountwork[311]: Mounted image.\n",
        "guest/cases/mountfsd-reply/devices-before": "",
        "guest/cases/mountfsd-reply/reply": REPLY,
        "guest/cases/mountfsd-reply/stderr": "",
        "guest/cases/mountfsd-reply/status": "0\n",
        "guest/cases/mountfsd-reply/timing": "mountimage-seconds\t71.25\n",
        "guest/cases/mountfsd-reply/devices-after": "",
    }
    for case, image, signer, description in (
        ("positive", "positive", "positive", DESCRIPTION),
        ("tampered", "tampered", "tampered", DESCRIPTION),
        ("wrong-key", "wrong-key", "wrong-key", UNTRUSTED_DESCRIPTION),
        ("verity-d", "wrong-key", "wrong-key", UNTRUSTED_DESCRIPTION),
    ):
        base = f"guest/cases/{case}"
        files.update({
            f"{base}/arguments": (f"{IMAGES}/{image}.raw\n{IMAGES}/{signer}.der\n{description}\n"
                                  f"{IMAGES}/adapter\nhonest\n"),
            f"{base}/driver-stderr": "",
            f"{base}/driver-status": "0\n",
            f"{base}/timing": "activation-seconds\t12.50\n",
            f"{base}/devices-before": "",
            f"{base}/devices-after": "",
            f"{base}/runtime-after": RUNTIME_AFTER,
        })
        if case in checker.MOUNTED_CASES:
            whole = (f"0\t{hashlib.sha256(READBACK).hexdigest()}" if case == "positive"
                     else "1\tsha256sum: -: Input/output error")
            files.update({
                f"{base}/report": f"activation\tmounted\t1234\t{ATTEMPT}\nrelease\tdetached\nremoval\tremoved\n",
                f"{base}/devices-held": HELD_DEVICES,
                f"{base}/mountinfo-held": MOUNTINFO + (
                    f"90 22 253:0 / {ATTEMPT} ro,relatime shared:50 - erofs /proc/self/fd/20 ro\n"),
                f"{base}/dm-table-held": TABLE,
                f"{base}/readback": (f"file\t{whole}\n"
                                     f"block-0\t0\t{hashlib.sha256(READBACK[:4096]).hexdigest()}\n"),
            })
        else:
            files[f"{base}/report"] = "activation\trefused\tMethodRejected\nrelease\tnone\nremoval\tremoved\n"
    return files


INIT_NETNS = "net:[4026531840]"
UNIT_NETNS = "net:[4026532200]"
LINK_LO = "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
def link(index: int, name: str, kind: str) -> str:
    return (f"{index}: {name}@NONE: <NOARP> mtu 1480 qdisc noop state DOWN mode DEFAULT group default "
            f"qlen 1000\\    link/{kind} 0.0.0.0 brd 0.0.0.0\n")


LINK_TUNL = link(2, "tunl0", "ipip")
FALLBACKS = LINK_TUNL + link(3, "sit0", "sit") + link(4, "ip6tnl0", "tunnel6") + link(5, "gre0", "gre")
MODULES = "".join(f"{name} 12288 0 - Live 0x0000000000000000\n" for name in ("ipip", "sit", "ip6_tunnel", "ip_gre"))
ADDRESSES = ("1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"
             "1: lo    inet6 ::1/128 scope host noprefixroute \\       valid_lft forever preferred_lft forever\n")
ROUTES4 = ("local 127.0.0.0/8 dev lo table local proto kernel scope host src 127.0.0.1\n"
           "local 127.0.0.1 dev lo table local proto kernel scope host src 127.0.0.1\n"
           "broadcast 127.255.255.255 dev lo table local proto kernel scope link src 127.0.0.1\n")
ROUTES6 = ("local ::1 dev lo table local proto kernel metric 0 pref medium\n"
           "multicast ff00::/8 dev lo table local proto kernel metric 256 pref medium\n")


def network_files() -> dict[str, bytes | str]:
    files: dict[str, bytes | str] = {
        "guest/network/boot-sysctl": "1\n",
        "guest/network/init-netns": INIT_NETNS + "\n",
        "guest/network/init-links": LINK_LO + FALLBACKS,
        "guest/network/modules": MODULES,
    }
    for case, value in checker.NETWORK_CASES.items():
        base = f"guest/network/{case}"
        files.update({
            f"{base}/sysctl": f"{value}\n", f"{base}/status": "0\n", f"{base}/netns": UNIT_NETNS + "\n",
            f"{base}/stderr": "", f"{base}/journal": "Nov 25 piglor-network: Finished.\n",
            f"{base}/links": LINK_LO + (FALLBACKS if value == "0" else ""),
            f"{base}/addrs": ADDRESSES, f"{base}/routes4": ROUTES4, f"{base}/routes6": ROUTES6,
        })
    return files


PROVIDER_BINARY = "/var/lib/pigloros/sandbox/providers/" + "ab" * 32
RUNTIME_PROPERTY_ROWS = {
    "Id": "piglor-sandbox-runtime.service", "ActiveState": "active", "SubState": "running",
    "MainPID": "412", "Type": "notify", "NotifyAccess": "main", "ExitType": "main",
    "KillMode": "control-group", "Restart": "no", "CollectMode": "inactive-or-failed", "UMask": "0077",
    "StandardInput": "null", "TimeoutStartUSec": "30s", "RuntimeMaxUSec": "infinity", "Environment": "",
    "PassEnvironment": "",
    "ExecStart": f"{{ path={PROVIDER_BINARY} ; argv[]={PROVIDER_BINARY} provider-runtime ; ignore_errors=no ; "
                 "start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }",
}


def runtime_properties(**changes: str | None) -> str:
    """The `systemctl show` text, with rows replaced, or removed for None."""
    rows = {**RUNTIME_PROPERTY_ROWS, **changes}
    return "".join(f"{key}={value}\n" for key, value in rows.items() if value is not None)


RUNTIME_PROPERTIES = runtime_properties()


def runtime_credentials(**data: object) -> str:
    """The collector's credential lines: one `NAME<TAB>JSON` each, empty lists unless given."""
    return "".join(f'{key}\t{json.dumps({"type": kind, "data": data.get(key, [])}, separators=(",", ":"))}\n'
                   for key, kind in checker.CREDENTIAL_PROPERTIES.items())


RUNTIME_CREDENTIALS = runtime_credentials()
HOST = "piglor-qemu-evidence"
STOPPING = f"[ 120.0] {HOST} systemd[1]: Stopping /var/lib/pigloros/sandbox/providers/ab provider-runtime...\n"
DEACTIVATED = f"[ 121.0] {HOST} systemd[1]: piglor-sandbox-runtime.service: Deactivated successfully.\n"
RUNTIME_LOG = (f"[ 100.0] {HOST} systemd[1]: Starting /var/lib/pigloros/sandbox/providers/ab provider-runtime...\n"
               f"[ 101.0] {HOST} systemd[1]: Started /var/lib/pigloros/sandbox/providers/ab provider-runtime.\n"
               + STOPPING + DEACTIVATED)
RECOVERY_RETIRED = (f"[ 101.5] {HOST} piglor-sandbox-runtime[820]: retired held attempt unit "
                    "pigloros-attempt-0123456789abcdef0123456789abcdef.service\n")
RECOVERY_FINISHED = (f"[ 101.6] {HOST} piglor-sandbox-runtime[820]: "
                     "pos-sandboxd: restart reconciliation finished\n")
RUNTIME_TREE = ("\td\t700\nsandbox\td\t700\nsandbox/staging\td\t700\nsandbox/registry\td\t700\n"
                "provider-execute.sock\ts\t600\nprovider-control.sock\ts\t600\n")
LAUNCHER_HEADERS = ("ELF Header:\n  Type:                              EXEC (Executable file)\n"
                    "Program Headers:\n  Type           Offset   VirtAddr\n  LOAD           0x000000 0x400000\n"
                    "  GNU_STACK      0x000000 0x000000\n\nThere is no dynamic section in this file.\n")
LAUNCHER_DIGEST = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
D1, D2, D3 = "1" * 64, "2" * 64, "3" * 64
EXECUTE_REPORT = ("execute\texecuted\noutcome\tCompleted\nattempt\t0123456789abcdef0123456789abcdef\n"
                  "events\t11,12\nready1\tpresent\n"
                  "release1\tpresent\n" + f"rqe1\t{D1}\nkoe1\t{D2}\ntermination\t{D3}\nagr1\t{D1}\n"
                  + f"raw\tagr1\t{D2}\nraw\tspr1\t{D3}\nraw\tspy1\t{D1}\nraw\tsau1\t0\t{D2}\n"
                  + f"raw\tsau1\t1\t{D3}\noutput\t6\t{D1}\nbundle\tverified\n")
EXECUTE_ATTEMPT = "0123456789abcdef0123456789abcdef"


def encode_tme2_fixture(changes: dict | None = None) -> bytes:
    return encode_tme2({(2,): bytes.fromhex(EXECUTE_ATTEMPT), **(changes or {})}, bytes.fromhex(D3))


ATTEMPT_JOURNAL = (
    f"[ 110.0] {HOST} systemd[1]: "
    "pigloros-attempt-0123456789abcdef0123456789abcdef.service: Deactivated successfully.\n"
)


def describe_files(base: str) -> dict[str, bytes | str]:
    spm1 = spm1_bytes()
    return {
        f"{base}/sdy1": sdy1_bytes(spm1), f"{base}/spm1": spm1,
        f"{base}/describe-report": "describe\tcaptured\n", f"{base}/describe-stderr": "",
        f"{base}/describe-status": "0\n",
    }


def daemon_files(case: str) -> dict[str, bytes | str]:
    base = f"guest/daemon/{case}"
    raw = {name: name.encode() for name in
           ("agr1", "rqe1", "koe1", "spr1", "spy1", "ready1", "release1", "sau1-0", "sau1-1")}
    raw["tme2"] = encode_tme2_fixture({(13,): [0, 1, 0], (28,): None})
    report = EXECUTE_REPORT
    journal = ATTEMPT_JOURNAL
    if case in {"nonzero-exit", "signal", "runtime-timeout"}:
        code, service = {
            "nonzero-exit": (8, "exit-code"), "signal": (8, "signal"), "runtime-timeout": (6, "timeout"),
        }[case]
        report = (report.replace("outcome\tCompleted", "outcome\tUnavailableAfterAdmission")
                  .replace("events\t11,12", f"events\t11,12,{code}")
                  .replace(f"output\t6\t{D1}\n", f"raw\tsau1\t2\t{D1}\n"))
        journal = journal.replace("Deactivated successfully.", f"Failed with result '{service}'.")
        raw["sau1-2"] = b"sau1-2"
        if case == "runtime-timeout":
            raw["tme2"] = encode_tme2_fixture()
        else:
            if case == "signal":
                report += "signal\tadapter-killed\n"
            result = [5, 2, 9] if case == "signal" else [4, 1, 70]
            raw["tme2"] = encode_tme2_fixture({(13,): result, (28,): None})
    if case == "cancelled":
        report = (report.replace("outcome\tCompleted", "outcome\tCancelled")
                  .replace("events\t11,12", "events\t11,12,1")
                  .replace(f"output\t6\t{D1}\n", f"raw\tsau1\t2\t{D1}\n"))
        report += "cancel\tcancelled-and-cleaned\n"
        journal = journal.replace("Deactivated successfully.", "Failed with result 'signal'.")
        raw["sau1-2"] = b"sau1-2"
        raw["tme2"] = encode_tme2_fixture({(13,): [5, 2, 9], (14,): 5, (26,): 1, (28,): None})
    if case == "pre-release-input":
        report = (report.replace("outcome\tCompleted", "outcome\tUnavailableAfterAdmission")
                  .replace("events\t11,12", "events\t10")
                  .replace("ready1\tpresent", "ready1\tabsent")
                  .replace("release1\tpresent", "release1\tabsent")
                  .replace(f"raw\tsau1\t1\t{D3}\n", "")
                  .replace(f"output\t6\t{D1}\n", ""))
        journal = ""
        for absent in ("ready1", "release1", "sau1-1"):
            del raw[absent]
        raw["tme2"] = encode_tme2_fixture({(6,): 0, (11,): None, (13,): None, (28,): None})
    runtime_log = RUNTIME_LOG
    recovery = {}
    if case == "provider-death":
        report = f"execute\tprovider-died\nattempt\t0123456789abcdef0123456789abcdef\nagr1\t{D1}\n"
        journal = ATTEMPT_JOURNAL.replace("Deactivated successfully.", "Stopped.")
        raw.clear()
        runtime_log = (
            f"[ 109.0] {HOST} systemd[1]: piglor-sandbox-runtime.service: Main process exited, code=killed, status=9/KILL\n"
            f"[ 109.1] {HOST} systemd[1]: piglor-sandbox-runtime.service: Failed with result 'signal'.\n"
            + RUNTIME_LOG.replace(STOPPING, RECOVERY_RETIRED + RECOVERY_FINISHED + STOPPING)
        )
        recovery = {
            f"{base}/recovery-status": "0\n",
            f"{base}/recovery-state": "MainPID=820\nActiveState=active\nSubState=running\nResult=success\n",
            **{f"{base}/{name}": "" for name in ("recovery-unit", "recovery-cgroup",
                                                "recovery-mounts", "recovery-attempt-files")},
            f"{base}/recovery-stderr": "", f"{base}/recovery-reconcile": "0\n",
        }
    if case == "cpu-throttling":
        raw["tme2"] = encode_tme2_fixture({
            (10,): [[[0, 22], 23], 24, [b"unused"] * 3 + [b"nr_throttled 2\nthrottled_usec 5\n"]],
            (11, 2, 3): b"nr_throttled 3\nthrottled_usec 6\n",
            (13,): [0, 1, 0],
            (28,): None,
        })
        recovery = {f"{base}/cpu-max": f"pigloros-attempt-{EXECUTE_ATTEMPT}.service\t23\t75000 100000\n"}
    if case == "straggler":
        recovery = {f"{base}/straggler-processes": "", f"{base}/straggler-scan-status": "0\n"}
    if case == checker.DESCRIBE_CASE:
        recovery = describe_files(base)
    return {
        f"{base}/stage-report": f"staged\t{PROVIDER_BINARY}\nunstaged\n", f"{base}/stage-stderr": "",
        f"{base}/stage-status": "0\n", f"{base}/start-status": "0\n", f"{base}/stop-status": "0\n",
        f"{base}/start-stderr": "", f"{base}/leftover-units": "",
        f"{base}/launcher-sha256": LAUNCHER_DIGEST + "  /nix/store/" + "a" * 32 + "-pos-sandboxd/bin/pos-sandboxd\n",
        f"{base}/provider-sha256": f"{LAUNCHER_DIGEST}  {PROVIDER_BINARY}\n",
        f"{base}/start-state": "ActiveState=active\nSubState=running\nResult=success\nExecMainStatus=0\n",
        f"{base}/start-journal": RUNTIME_LOG.split("[ 120.0]")[0],
        f"{base}/launcher-program-headers": LAUNCHER_HEADERS,
        f"{base}/fb-tunnels-sysctl": "1\n",
        f"{base}/runtime-properties": RUNTIME_PROPERTIES, f"{base}/runtime-exe": PROVIDER_BINARY + "\n",
        f"{base}/runtime-credentials": RUNTIME_CREDENTIALS,
        f"{base}/runtime-tree": RUNTIME_TREE, f"{base}/runtime-log": runtime_log,
        f"{base}/execute-report": report + "".join(
            f"bundle-record\t{name}\t{hashlib.sha256(content).hexdigest()}\n" for name, content in raw.items()),
        f"{base}/execute-stderr": "",
        **{f"{base}/execute-bundle/{name}": content for name, content in raw.items()},
        f"{base}/execute-status": "0\n", f"{base}/attempt-journal": journal,
        f"{base}/exchange-journal": "", f"{base}/executable-diagnostics": "",
        f"{base}/leftover-mounts": "",
        f"{base}/leftover-umount-failures": "",
        **recovery,
    }


def substitute_bundle_record(files: dict, base: str, name: str, replacement: bytes) -> None:
    """Replace one bundle record and the guest verifier hash that covers it."""
    record, report = f"{base}/execute-bundle/{name}", f"{base}/execute-report"
    old_digest = hashlib.sha256(files[record]).hexdigest()
    new_digest = hashlib.sha256(replacement).hexdigest()
    files[report] = files[report].replace(
        f"bundle-record\t{name}\t{old_digest}", f"bundle-record\t{name}\t{new_digest}")
    files[record] = replacement


def write(root: pathlib.Path, files: dict[str, bytes | str]) -> None:
    recovery = "guest/daemon/provider-death"
    if f"{recovery}/recovery-status" in files:
        (root / recovery / "execute-bundle").mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))


# --- Independent DER encoder for certificate-description cases ----------------


def der(tag: int, content: bytes) -> bytes:
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    length = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length)]) + length + content


def oid(text: str) -> bytes:
    arcs = [int(arc) for arc in text.split(".")]
    body = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        while arc > 0x7F:
            arc >>= 7
            chunk.append(0x80 | (arc & 0x7F))
        body.extend(reversed(chunk))
    return der(0x06, bytes(body))


def certificate(subject: list[tuple[str, bytes]], serial: bytes, skid: bytes | None) -> str:
    name = der(0x30, b"".join(der(0x31, der(0x30, oid(o) + der(0x0C, v))) for o, v in subject))
    algorithm = der(0x30, oid("1.2.840.113549.1.1.11") + b"\x05\x00")
    fields = [der(0xA0, der(0x02, b"\x02")), der(0x02, serial), algorithm, name,
              der(0x30, der(0x17, b"260101000000Z") * 2), name,
              der(0x30, algorithm + der(0x03, b"\x00\x01"))]
    if skid is not None:
        extension = der(0x30, oid(checker.OID_SUBJECT_KEY_ID) + der(0x04, der(0x04, skid)))
        fields.append(der(0xA3, der(0x30, extension)))
    body = der(0x30, der(0x30, b"".join(fields)) + algorithm + der(0x03, b"\x00\x01"))
    encoded = base64.b64encode(body).decode()
    lines = [encoded[index:index + 64] for index in range(0, len(encoded), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


def description_of(text: str) -> str:
    return checker.kernel_key_description(checker.pem_certificate(text))


CN, O, EMAIL = checker.OID_COMMON_NAME, checker.OID_ORGANIZATION, checker.OID_EMAIL


class CertificateDescriptionTests(unittest.TestCase):
    def test_committed_certificate_matches_the_openssl_oracle(self):
        self.assertEqual(description_of(CERTIFICATE), DESCRIPTION)

    def test_x509_fabricate_name_rules(self):
        skid = bytes.fromhex("00ff10")
        cases = [
            ([(CN, b"Release")], "Release: 00ff10"),
            ([(O, b"Piglor"), (CN, b"Piglor release")], "Piglor release: 00ff10"),
            ([(O, b"PiglorOS Project"), (CN, b"PiglorOS signing")], "PiglorOS signing: 00ff10"),
            ([(O, b"Example"), (CN, b"Release")], "Example: Release: 00ff10"),
            ([(O, b"Example")], "Example: 00ff10"),
            ([(EMAIL, b"root@example.org")], "root@example.org: 00ff10"),
            ([], ": 00ff10"),
            ([(CN, b"First"), (CN, b"Last")], "Last: 00ff10"),
            ([(CN, b"Release\0hidden")], "Release: 00ff10"),
        ]
        for subject, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(description_of(certificate(subject, b"\x01", skid)), expected)

    def test_serial_is_the_fallback_identifier(self):
        text = certificate([(CN, b"Release")], b"\x00\x80\x01", None)
        self.assertEqual(description_of(text), "Release: 008001")

    def test_malformed_certificates_are_refused(self):
        valid = certificate([(CN, b"Release")], b"\x01", b"\x01")
        der_bytes = base64.b64decode("".join(valid.splitlines()[1:-1]))
        broken = [
            "", valid.replace("CERTIFICATE", "PUBLIC KEY"), valid + valid, valid[:-30] + "\n",
        ]
        for text in broken:
            with self.subTest(text=text[:40]), self.assertRaises(checker.EvidenceError):
                description_of(text)
        for data in (der_bytes[:-1], der_bytes + b"\0", b"\x30\x80\x00\x00", b"\x31\x00",
                     der(0x30, der(0x02, b"\x01")), b"\x30\x85\x01\x00\x00\x00\x00"):
            with self.subTest(data=data[:8]), self.assertRaises(checker.EvidenceError):
                checker.kernel_key_description(data)
        for content in (b"", b"\x2a\x86"):
            with self.subTest(oid=content), self.assertRaises(checker.EvidenceError):
                checker.der_oid(content)


# --- Independent ELF64 writer for the certificate-list extraction ------------

LIST_ADDRESS, SIZE_ADDRESS = 0xFFFFFFFF83000000, 0xFFFFFFFF83001000


def vmlinux(listed: bytes, length: int | None = None, symbols=None, symtab: bool = True,
            size_kind: int = 1, padding: int = 0) -> bytes:
    """A little-endian ELF64 image: .init.rodata holds the list, .rodata its
    64-bit length; .symtab and .strtab name them (section indexes 1 and 2).
    PADDING bytes precede each symbol inside its section."""
    length = len(listed) if length is None else length
    symbols = symbols if symbols is not None else [
        ("system_certificate_list", 1, LIST_ADDRESS + padding),
        ("system_certificate_list_size", 2, SIZE_ADDRESS + padding)]
    strings = b"\0" + b"".join(name.encode() + b"\0" for name, _, _ in symbols)
    table, offset = bytearray(24), 1
    for name, section, address in symbols:
        table += struct.pack("<IBBHQQ", offset, 0x10, 0, section, address, 0)
        offset += len(name) + 1
    blobs = [b"\xdd" * padding + listed + b"\xee" * 16, b"\xdd" * padding + struct.pack("<Q", length),
             bytes(table), strings]
    position, offsets = 64, []
    for blob in blobs:
        offsets.append(position)
        position += len(blob)
    headers = [bytes(64),
               struct.pack("<IIQQQQIIQQ", 0, 1, 0, LIST_ADDRESS, offsets[0], len(blobs[0]), 0, 0, 1, 0),
               struct.pack("<IIQQQQIIQQ", 0, size_kind, 0, SIZE_ADDRESS, offsets[1], len(blobs[1]), 0, 0, 8, 0)]
    if symtab:
        headers.append(struct.pack("<IIQQQQIIQQ", 0, 2, 0, 0, offsets[2], len(blobs[2]), 4, 1, 8, 24))
    headers.append(struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, offsets[3], len(blobs[3]), 0, 0, 1, 0))
    header = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, position, 0, 64, 0, 0, 64, len(headers), 0)
    return header + b"".join(blobs) + b"".join(headers)


class CertificateListTests(unittest.TestCase):
    DER = checker.pem_certificate(CERTIFICATE)

    def test_the_list_is_read_through_the_elf_symbols(self):
        self.assertEqual(checker.certificate_list(vmlinux(self.DER)), self.DER)
        # The recorded length decides, so trailing bytes are copied, not hidden.
        self.assertEqual(checker.certificate_list(vmlinux(self.DER, len(self.DER) + 4)),
                         self.DER + b"\xee" * 4)
        # Symbols inside their sections are read at their offset from sh_addr.
        self.assertEqual(checker.certificate_list(vmlinux(self.DER, padding=0x10)), self.DER)

    def test_malformed_or_stripped_images_are_refused(self):
        stripped = vmlinux(self.DER, symtab=False)
        cases = {
            "not ELF": b"MZ" + vmlinux(self.DER)[2:],
            "stripped": stripped,
            "symbol absent": vmlinux(self.DER, symbols=[("system_certificate_list_size", 2, SIZE_ADDRESS)]),
            "symbol twice": vmlinux(self.DER, symbols=[
                ("system_certificate_list", 1, LIST_ADDRESS), ("system_certificate_list", 1, LIST_ADDRESS),
                ("system_certificate_list_size", 2, SIZE_ADDRESS)]),
            "undefined symbol": vmlinux(self.DER, symbols=[
                ("system_certificate_list", 0, LIST_ADDRESS), ("system_certificate_list_size", 2, SIZE_ADDRESS)]),
            "length past the section": vmlinux(self.DER, len(self.DER) + 17),
            "offset list past the section": vmlinux(self.DER, len(self.DER) + 17, padding=0x10),
            "offset size past the section": vmlinux(self.DER, symbols=[
                ("system_certificate_list", 1, LIST_ADDRESS + 0x10),
                ("system_certificate_list_size", 2, SIZE_ADDRESS + 0x14)], padding=0x10),
            "address before the section": vmlinux(self.DER, symbols=[
                ("system_certificate_list", 1, LIST_ADDRESS - 1), ("system_certificate_list_size", 2, SIZE_ADDRESS)]),
            "length in a NOBITS section": vmlinux(self.DER, size_kind=checker.SHT_NOBITS),
            "section headers cut off": vmlinux(self.DER)[:-10],
        }
        for case, image in cases.items():
            with self.subTest(case=case), self.assertRaises(checker.EvidenceError):
                checker.certificate_list(image)

    def test_extract_cli_writes_the_list_once_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            (base / "vmlinux").write_bytes(vmlinux(self.DER))
            (base / "stripped").write_bytes(vmlinux(self.DER, symtab=False))
            (base / "short").write_bytes(b"\x7fELF\x02\x01")
            command = [sys.executable, "-I", str(pathlib.Path(checker.__file__)), "extract-certificate-list",
                       str(base / "vmlinux"), str(base / "list")]
            result = subprocess.run(command, capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((base / "list").read_bytes(), self.DER)
            for arguments, code in (
                ([str(base / "vmlinux"), str(base / "list")], 1),  # never overwrites
                ([str(base / "missing"), str(base / "a")], 1),
                ([str(base / "stripped"), str(base / "b")], 1),
                ([str(base / "short"), str(base / "c")], 1),
                ([str(base / "vmlinux")], 2),
            ):
                with self.subTest(arguments=arguments), redirect_stderr(io.StringIO()):
                    self.assertEqual(checker.main(["extract-certificate-list", *arguments]), code)
            self.assertFalse((base / "a").exists() or (base / "b").exists() or (base / "c").exists())


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.base = pathlib.Path(self.directory.name)
        self.count = 0

    def evidence(self, architecture: str = "x86_64", change=None) -> pathlib.Path:
        self.count += 1
        root = self.base / str(self.count)
        files = valid_files(architecture)
        store_config = files["host/kernel-config"]
        if change:
            change(files)
        if files.get("host/kernel-config") == store_config and "guest/kernel-config" in files:
            # A guest kernel-config case models a different store kernel too,
            # so that only the option under test differs.
            files["host/kernel-config"] = files["guest/kernel-config"]
        write(root, files)
        return root

    def verdict(self, architecture: str = "x86_64", change=None) -> dict:
        return checker.check(self.evidence(architecture, change), architecture, CERTIFICATE, FLAKE_LOCK,
                             untrusted_certificate=UNTRUSTED, reviewer_key_id=REVIEWER)

    def refuses(self, change, architecture: str = "x86_64") -> None:
        with self.assertRaises(checker.EvidenceError):
            self.verdict(architecture, change)

    def test_valid_evidence_holds_on_both_architectures(self):
        for architecture in ("x86_64", "aarch64"):
            with self.subTest(architecture=architecture):
                verdict = self.verdict(architecture)
                self.assertEqual(verdict["accelerator"], "tcg")
                self.assertEqual(verdict["certificate_key_description"], DESCRIPTION)
                self.assertEqual(verdict["kernel_config"]["dm_verity_keyring"], {
                    checker.VERITY_SIG: "y",
                    checker.VERITY_FALLBACKS[0]: "absent",
                    checker.VERITY_FALLBACKS[1]: "absent",
                })
                self.assertEqual(verdict["kernel_config"]["context"]["MODULE_SIG"], "n")
                self.assertEqual([m["type"] for m in verdict["builtin_trusted_keys"]], ["asymmetric"])
                self.assertEqual(verdict["mountfsd"]["processes"], {"310": DAEMON, "311": WORKER})
                self.assertEqual(verdict["nixpkgs"]["narHash"], checker.PINNED_NIXPKGS_NAR_HASH)
                self.assertEqual(verdict["nixpkgs_qemu"]["narHash"], checker.PINNED_QEMU_NIXPKGS_NAR_HASH)
                self.assertEqual(verdict["qemu_version"], "11.1.2")
                self.assertEqual(verdict["kernel_command_line"], CMDLINE.rstrip("\n"))

    def test_timeout_proof_oracle_is_bound_by_evidence_provenance(self):
        self.assertIn("scripts/qemu_timeout_proof.py", checker.PROVENANCE_FILES)

    def test_sealed_evidence_can_be_checked_again_against_its_manifest(self):
        def seal(edit=None):
            def change(files):
                files["checker-verdict.json"] = "{}"
                digests = {f"./{name}": hashlib.sha256(
                    content if isinstance(content, bytes) else content.encode()).hexdigest()
                    for name, content in files.items()}
                lines = [f"{digest}  {name}" for name, digest in sorted(digests.items())]
                if edit:
                    lines = edit(lines)
                files["SHA256SUMS"] = "".join(line + "\n" for line in lines)
            return change
        self.assertEqual(self.verdict(change=seal())["accelerator"], "tcg")
        for edit in (
            lambda lines: lines[1:],
            lambda lines: [*lines, lines[0]],
            lambda lines: [*lines, "0" * 64 + "  ./host/missing"],
            lambda lines: ["0" * 64 + lines[0][64:], *lines[1:]],
            lambda lines: [lines[0].replace("  ", " "), *lines[1:]],
        ):
            with self.subTest(edit=edit):
                self.refuses(seal(edit))
        def tampered(files):
            seal()(files)
            files["guest/status"] = "complete\n\n"
        self.refuses(tampered)

    def test_module_signing_must_be_off(self):
        def module_sig(value):
            def change(files):
                files["guest/kernel-config"] = files["guest/kernel-config"].replace(
                    "# CONFIG_MODULE_SIG is not set\n", value)
            return change
        self.assertEqual(self.verdict(change=module_sig(""))["kernel_config"]["context"]["MODULE_SIG"], "absent")
        for value in ("CONFIG_MODULE_SIG=y\n", "CONFIG_MODULE_SIG=m\n"):
            with self.subTest(value=value), self.assertRaisesRegex(
                    checker.EvidenceError, "signing_key.x509 into system_certificate_list"):
                self.verdict(change=module_sig(value))

    def test_fallbacks_recorded_as_not_set_still_hold(self):
        def not_set(files):
            files["guest/kernel-config"] += "".join(
                f"# CONFIG_{name} is not set\n" for name in checker.VERITY_FALLBACKS)
        self.assertEqual(set(self.verdict(change=not_set)["kernel_config"]["dm_verity_keyring"].values()),
                         {"y", "n"})

    def test_other_builtin_keys_are_recorded_but_do_not_satisfy_the_tie(self):
        def extra(files):
            files["guest/proc-keys"] = files["guest/proc-keys"].replace("keys: 1", "keys: 2")
            files["guest/builtin-trusted-keys"] += "77\tasymmetric;0;0;1f030000;Build time autogenerated kernel key: 01\n"
        self.assertEqual(len(self.verdict(change=extra)["builtin_trusted_keys"]), 2)

    def test_inventory_refuses_missing_extra_and_non_regular_entries(self):
        def without_status(files):
            files.pop("guest/status")
        changes = [
            lambda f: f.pop("guest/verity-d"),
            lambda f: f.pop("guest/provider-cases/filesystem-escape/leftovers"),
            lambda f: f.pop("host/qemu-argv"),
            lambda f: f.update({"guest/fabricated": "x"}),
            lambda f: f.update({"host/extra": "x"}),
            lambda f: f.update({"fabricated.json": "{}"}),
            lambda f: f.update({"SHA256SUMS/x": "{}"}),
            lambda f: f.pop("host/runner") and f.update({"host/runner.d/x": "x"}),
            lambda f: f.update({"guest/processes/abc/exe": DAEMON + "\n"}),
            lambda f: f.pop("guest/processes/311/environ"),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.refuses(change)
        root = self.evidence(change=without_status)
        os.symlink("/etc/hostname", root / "guest/status")
        with self.assertRaises(checker.EvidenceError):
            checker.check(root, "x86_64", CERTIFICATE, FLAKE_LOCK,
                          untrusted_certificate=UNTRUSTED, reviewer_key_id=REVIEWER)

    def test_identity_fabrication_is_refused(self):
        other = store("nixos-system-other", "b")
        changes = [
            lambda f: f.update({"host/store-paths.json": json.dumps({**PATHS, "extra": other})}),
            lambda f: f.update({"host/store-paths.json": json.dumps({**PATHS, "vm": "/tmp/vm"})}),
            lambda f: f.update({"host/flake-metadata.json": json.dumps({"locks": {"nodes": {}}})}),
            lambda f: f.update({"host/path-info.json": info("vm", "toplevel", "kernel", "systemd", "qemu")}),
            lambda f: f.update({"host/path-info.json": json.dumps({PATHS["vm"]: {"narHash": "x"}})}),
            lambda f: f.update({"host/toplevel-closure.json": info("toplevel", "systemd")}),
            lambda f: f.update({"host/toplevel-closure.json": "not json"}),
            lambda f: f.update({"guest/current-system": other + "\n"}),
            lambda f: f.update({"guest/booted-system": other + "\n"}),
            lambda f: f.update({"guest/current-system": PATHS["toplevel"] + "\n\n"}),
            lambda f: f.update({"guest/booted-kernel": f"{PATHS['kernel']}/vmlinux\n"}),
            lambda f: f.update({"guest/systemd-package": store("systemd-260.4") + "\n"}),
            lambda f: f.update({"guest/systemctl-version": "systemd 260 (260.4)\n"}),
            lambda f: f.update({"guest/uname-release": "6.12.118\n"}),
            lambda f: f.update({"guest/uname-release": b"\xff\n"}),
            lambda f: f.update({"host/system-trusted-keys.pem": certificate([(CN, b"Other")], b"\1", b"\1")}),
            lambda f: with_paths(f, trustedCertificate=store("other.pem")),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.refuses(change)

    def test_evidence_is_bound_to_the_tested_commit_and_inputs(self):
        name = checker.PROVENANCE_FILES[0]
        line = next(l for l in PROVENANCE.splitlines() if l.startswith(f"file\t{name}\t"))
        changes = [
            lambda f: f.update({"host/provenance": PROVENANCE.replace(f"github-sha\t{COMMIT_SHA}", "github-sha\t" + "3" * 40)}),
            lambda f: f.update({"host/provenance": PROVENANCE.replace(f"pr-head-sha\t{PR_HEAD_SHA}\n", "")}),
            lambda f: f.update({"host/provenance": PROVENANCE.replace(PR_HEAD_SHA, "main")}),
            lambda f: f.update({"host/provenance": PROVENANCE + f"git-head\t{COMMIT_SHA}\n"}),
            lambda f: f.update({"host/provenance": PROVENANCE.replace(line + "\n", "")}),
            lambda f: f.update({"host/provenance": PROVENANCE + line + "\n"}),
            lambda f: f.update({"host/provenance": PROVENANCE.replace(line, line[:-64] + "0" * 64)}),
            lambda f: f.update({"host/provenance": PROVENANCE + "file\tREADME.md\t" + "0" * 64 + "\n"}),
            lambda f: f.update({"host/provenance": PROVENANCE + "garbage\n"}),
            lambda f: f.update({"host/provenance": PROVENANCE.replace(f"merge-parent\t{PR_HEAD_SHA}\n", "")}),
            lambda f: f.update({"host/provenance": PROVENANCE.replace(f"merge-parent\t{PR_HEAD_SHA}", "merge-parent\t" + "5" * 40)}),
            lambda f: f.update({"host/provenance": PROVENANCE + f"merge-parent\t{PR_HEAD_SHA}\n"}),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.refuses(change)
        with tempfile.TemporaryDirectory() as directory:
            repository = pathlib.Path(directory)
            for other in checker.PROVENANCE_FILES:
                (repository / other).parent.mkdir(parents=True, exist_ok=True)
                (repository / other).write_bytes((ROOT / other).read_bytes())
            checker.check(self.evidence(), "x86_64", CERTIFICATE, FLAKE_LOCK, repository,
                          untrusted_certificate=UNTRUSTED, reviewer_key_id=REVIEWER)
            (repository / name).write_bytes(b"# edited after the run\n")
            with self.assertRaises(checker.EvidenceError):
                checker.check(self.evidence(), "x86_64", CERTIFICATE, FLAKE_LOCK, repository,
                              untrusted_certificate=UNTRUSTED, reviewer_key_id=REVIEWER)

    def test_a_changed_sysctl_drop_in_is_refused(self):
        dropin = "deploy/sysctl.d/60-piglor-sandbox.conf"
        self.assertIn(dropin, checker.PROVENANCE_FILES)
        with tempfile.TemporaryDirectory() as directory:
            repository = pathlib.Path(directory)
            for other in checker.PROVENANCE_FILES:
                (repository / other).parent.mkdir(parents=True, exist_ok=True)
                (repository / other).write_bytes((ROOT / other).read_bytes())
            evidence = self.evidence()
            checker.check(evidence, "x86_64", CERTIFICATE, FLAKE_LOCK, repository,
                          untrusted_certificate=UNTRUSTED, reviewer_key_id=REVIEWER)
            (repository / dropin).write_bytes(b"net.core.fb_tunnels_only_for_init_net = 0\n")
            with self.assertRaisesRegex(checker.EvidenceError, "60-piglor-sandbox.conf differs"):
                checker.check(evidence, "x86_64", CERTIFICATE, FLAKE_LOCK, repository,
                              untrusted_certificate=UNTRUSTED, reviewer_key_id=REVIEWER)

    def test_the_compiled_in_list_must_be_exactly_the_certificate(self):
        der = checker.pem_certificate(CERTIFICATE)
        self.assertEqual(self.verdict()["compiled_in_certificate_list"],
                         {"bytes": len(der), "sha256": hashlib.sha256(der).hexdigest()})
        # Same CN and SKID, so the same kernel key description, but another key.
        twin = checker.pem_certificate(certificate([(CN, b"PiglorOS public dev-test root-hash signing")],
                                                   b"\1", bytes.fromhex(DESCRIPTION.rsplit(": ", 1)[1])))
        self.assertEqual(checker.kernel_key_description(twin), DESCRIPTION)
        key = "host/system-certificate-list"
        changes = [
            lambda f: f.update({key: twin}),
            lambda f: f.update({key: der + b"\0"}),
            lambda f: f.update({key: der + twin}),
            lambda f: f.update({key: der[:-1]}),
            lambda f: f.update({key: b""}),
            lambda f: f.pop(key),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.refuses(change)

    def test_the_vmlinux_is_the_booted_kernel_build(self):
        def deriver(files, value):
            document = json.loads(files["host/path-info.json"])
            document["info"][PATHS["kernelDev"].removeprefix("/nix/store/")]["deriver"] = value
            files["host/path-info.json"] = json.dumps(document)
        changes = [
            lambda f: deriver(f, f"{HASH}-linux-6.12.118.drv"),
            lambda f: deriver(f, None),
            lambda f: with_paths(f, kernelDev=store("linux-6.12.117-headers")),
            lambda f: with_paths(f, kernelDev=store("linux-6.12.117", "b")),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.refuses(change)

    def test_verdict_names_the_checker_and_the_commit(self):
        verdict = self.verdict()
        self.assertEqual(verdict["checker_sha256"],
                         hashlib.sha256(pathlib.Path(checker.__file__).read_bytes()).hexdigest())
        self.assertEqual(verdict["provenance"]["commits"]["github-sha"], COMMIT_SHA)

    def test_guest_facts_match_the_store(self):
        changes = [
            lambda f: f.update({"guest/collector": "/tmp/fake-collector\n"}),
            lambda f: f.update({"host/toplevel-closure.json": info("toplevel", "kernel", "systemd", "collector")}),
            lambda f: f.update({"host/toplevel-closure.json": info("toplevel", "kernel", "systemd", "collectorUnit")}),
            lambda f: f.update({"host/kernel-config": f["host/kernel-config"] + "CONFIG_EXTRA=y\n"}),
            lambda f: f.update({"host/kernel-config": f["host/kernel-config"].replace("CONFIG_DM_VERITY=m", "CONFIG_DM_VERITY=y")}),
            lambda f: f.update({"guest/kernel-config": f["guest/kernel-config"].replace("CONFIG_DM_VERITY=m\n", ""),
                                "host/kernel-config": f["host/kernel-config"].replace("CONFIG_DM_VERITY=m\n", "")}),
            lambda f: f.update({"guest/kernel-config": f["guest/kernel-config"].replace("CONFIG_DM_VERITY=m", "# CONFIG_DM_VERITY is not set"),
                                "host/kernel-config": f["host/kernel-config"].replace("CONFIG_DM_VERITY=m", "# CONFIG_DM_VERITY is not set")}),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.refuses(change)
        self.verdict(change=lambda f: f.update({"host/kernel-config": "# comment\n" + f["host/kernel-config"]}))

    def test_the_wrapped_emulator_image_is_accepted(self):
        wrapped = f"{PATHS['qemu']}/bin/.qemu-system-x86_64-wrapped\n"
        self.verdict(change=lambda f: f.update({"host/qemu-exe": wrapped}))

    def test_aarch64_devices_are_its_own(self):
        self.refuses(lambda f: f.update({"host/qemu-argv": qemu_argv("aarch64", "-usb")}), "aarch64")
        self.refuses(lambda f: f.update({"host/qemu-argv": qemu_argv("aarch64").replace(
            b"virt,gic-version=max", b"virt,gic-version=3,secure=on")}), "aarch64")
        self.refuses(lambda f: f.update({"host/qemu-argv": qemu_argv("aarch64").replace(
            b"-device\0virtio-gpu-pci\0", b"")}), "aarch64")

    def test_systemctl_omits_an_empty_environment_files_list(self):
        key = "guest/mountfsd-service-properties"
        self.verdict(change=lambda f: f.update({key: f[key].replace("EnvironmentFiles=\n", "")}))

    def test_escaped_mount_points_are_unescaped(self):
        spaced = MOUNTINFO + "64 22 0:64 / /run/with\\040space rw - tmpfs tmpfs rw\n"
        self.verdict(change=lambda f: f.update({"guest/mountinfo": spaced}))
        self.assertEqual(checker.unescape_mount_field("/run/with\\040space\\134x"), "/run/with space\\x")
        # A block device behind an escaped mount point is still found.
        hidden = MOUNTINFO + "65 22 254:0 / /srv/a\\040b rw - ext4 /dev/vdd rw\n"
        with self.assertRaisesRegex(checker.EvidenceError, "/srv/a b"):
            self.verdict(change=lambda f: f.update({"guest/mountinfo": hidden}))

    def test_boot_nonce_disks_and_overlays_are_recorded(self):
        verdict = self.verdict()["guest_storage"]
        self.assertEqual(verdict["boot_id"], "5f431e7d-06ad-4bf8-a098-5e35ceb5569a")
        self.assertEqual(verdict["mounts"]["/nix/store"]["fstype"], "overlay")
        changes = [
            lambda f: f.update({"guest/boot-id": "not-a-uuid\n"}),
            lambda f: f.update({"guest/boot-id": "00000000-06ad-4bf8-a098-5e35ceb5569a\n"}),
            lambda f: f.update({"guest/mountinfo": MOUNTINFO.replace("- tmpfs tmpfs rw,mode=755\n", "- ext4 /dev/vda rw\n", 1)}),
            lambda f: f.update({"guest/mountinfo": MOUNTINFO + "50 22 254:0 / /mnt rw - ext4 /dev/vdb rw\n"}),
            lambda f: f.update({"guest/mountinfo": MOUNTINFO.replace(" - overlay overlay", " - 9p nix-store")}),
            lambda f: f.update({"guest/mountinfo": MOUNTINFO.replace("/nix/.rw-store", "/nix/.other")}),
            lambda f: f.update({"guest/mountinfo": MOUNTINFO + "garbage\n"}),
            lambda f: f.update({"guest/mountinfo": MOUNTINFO + "62 22 254:0 / /mnt/a\\040b rw - ext4 data rw\n"}),
            lambda f: f.update({"guest/mountinfo": MOUNTINFO + "63 22 254:0 / /media rw - erofs image rw\n"}),
            lambda f: f.update({"guest/mountinfo": MOUNTINFO + "60 22 254:0 / /srv rw - ext4 /dev/vdc rw\n"
                                                              "61 22 0:61 / /srv rw - tmpfs tmpfs rw\n"}),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.refuses(change)

    def test_kernel_release_series_is_pinned(self):
        def kernel(release: str):
            def change(files):
                paths = with_paths(files, kernel=store(f"linux-{release}"),
                                   kernelDev=store(f"linux-{release}-dev"))
                files["guest/uname-release"] = f"{release}\n"
                files["guest/booted-kernel"] = f"{paths['kernel']}/bzImage\n"
            return change
        self.assertEqual(self.verdict(change=kernel("6.12.118"))["kernel_release"], "6.12.118")
        self.refuses(kernel("6.18.63"))

    def test_flake_lock_must_pin_the_reviewed_nixpkgs(self):
        root = self.evidence()
        for change in (
            lambda lock: lock["nodes"]["nixpkgs"]["locked"].update(narHash="sha256-AAAA"),
            lambda lock: lock["nodes"]["nixpkgs"]["locked"].update(url="https://example.org/n.tar.gz"),
            lambda lock: lock["nodes"]["nixpkgs"]["locked"].update(lastModified=1),
            lambda lock: lock["nodes"]["root"].update(inputs={"nixpkgs": "nixpkgs", "x": "x"}),
            lambda lock: lock["nodes"]["nixpkgs-qemu"]["locked"].update(narHash="sha256-AAAA"),
            lambda lock: lock["nodes"]["nixpkgs-qemu"]["locked"].update(lastModified=1),
            lambda lock: lock["nodes"]["root"].update(inputs={"nixpkgs": "nixpkgs"}),
            lambda lock: lock["nodes"].pop("nixpkgs-qemu"),
            lambda lock: lock["nodes"]["nixpkgs-qemu"]["locked"].update(url="https://example.org/q.tar.gz"),
            lambda lock: lock["nodes"]["nixpkgs-qemu"]["locked"].update(type="github"),
        ):
            lock = json.loads(json.dumps(FLAKE_LOCK))
            change(lock)
            with self.subTest(change=change), self.assertRaises(checker.EvidenceError):
                checker.check(root, "x86_64", CERTIFICATE, lock,
                              untrusted_certificate=UNTRUSTED, reviewer_key_id=REVIEWER)

    def test_the_evaluated_qemu_input_and_version_are_the_reviewed_ones(self):
        recorded = json.loads(json.dumps(FLAKE_LOCK))
        recorded["nodes"]["nixpkgs-qemu"]["locked"]["narHash"] = "sha256-AAAA"
        unrecorded = json.loads(json.dumps(FLAKE_LOCK))
        del unrecorded["nodes"]["nixpkgs-qemu"]
        changes = [
            (lambda f: f.update({"host/flake-metadata.json": json.dumps({"locks": recorded})}),
             "evaluated flake inputs differ"),
            (lambda f: f.update({"host/flake-metadata.json": json.dumps({"locks": unrecorded})}),
             "evaluated flake inputs differ"),
        ]
        for name in ("qemu-host-cpu-only-10.2.4", "qemu-host-cpu-only-11.1.20", "qemu-11.1.2",
                     "qemu-host-cpu-only-11.1.2-x"):
            changes.append((lambda f, name=name: with_paths(f, qemu=store(name)),
                            "the host QEMU is not qemu-host-cpu-only-11.1.2"))
        for change, message in changes:
            with self.subTest(message=message), self.assertRaisesRegex(checker.EvidenceError, message):
                checker.check(self.evidence(change=change), "x86_64", CERTIFICATE, FLAKE_LOCK,
                              untrusted_certificate=UNTRUSTED, reviewer_key_id=REVIEWER)

    def test_runner_accelerator_and_network_are_verified(self):
        changes = [
            lambda f: f.update({"guest/uname-machine": "aarch64\n"}),
            lambda f: f.update({"host/runner": "uname\tLinux 6.11 aarch64\ndev-kvm\tabsent\n"}),
            lambda f: f.update({"host/runner": "uname\tLinux 6.11 x86_64\n"}),
            lambda f: f.update({"host/vm-exit-status": "124\n"}),
            lambda f: f.update({"guest/status": "partial\n"}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-machine", "accel=kvm:tcg")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-machine", "accel=tcg")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(b"-accel\0tcg\0", b"")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-drive", "file=disk.qcow2")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-fsdev", "local,id=f,path=/")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-device", "virtio-blk-pci,drive=d")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-virtfs", "local,path=/home,mount_tag=home")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-virtfs", "local,path=/home")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-device", "vmxnet3")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-monitor", "stdio")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "disk.img")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-qmp", "tcp:0.0.0.0:4444,server=on")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(
                b"unix:qmp.sock,server=on,wait=off", b"tcp:0.0.0.0:4444,server=on,wait=off")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(b"-m\x002048", b"-m\x004096")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(b"-smp\x004", b"-smp\x008")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(b"-nographic\x00", b"")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(
                f"{INITRD}/initrd".encode(), f"{store('initrd-linux-6.12.117', 'd')}/initrd".encode())}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(
                f"{INITRD}/initrd".encode(), b"/tmp/initrd")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-cpu")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-S")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-machine", "q35")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(
                b"usb-tablet,bus=usb-bus.0", b"usb-tablet,bus=usb-bus.0,serial=x")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-device", "virtio-fs-pci")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-device", "usb-host,hostbus=1")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-device", "virtio-rng-pci")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(b"-device\0usb-tablet,bus=usb-bus.0\0", b"")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(b"-usb\0", b"")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-usb")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(
                b"qemu-evidence.AbCdEf0123/xchg,security_model=none,mount_tag=xchg",
                b"qemu-evidence.AbCdEf0123/../xchg,security_model=none,mount_tag=xchg")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(
                b"/tmp/qemu-evidence.AbCdEf0123/xchg", b"/nix/store/xchg")}),
            *[lambda f, o=option: f.update({"host/qemu-argv": qemu_argv("x86_64", o, "x")})
              for option in ("-hdc", "-hdd", "-fda", "-pflash", "-sd", "-mtdblock", "-global",
                             "-usbdevice", "-cdrom")],
            *[lambda f, d=device: f.update({"host/qemu-argv": qemu_argv("x86_64", "-device", d)})
              for device in ("scsi-hd,drive=d", "virtio-scsi-pci", "ide-cd", "usb-storage",
                             "nvme,serial=1", "e1000,netdev=n", "vhost-user-fs-pci", "usb-net",
                             "usb-uas")],
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(
                b"path=/nix/store,", b"path=/,")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(
                b"path=/tmp/qemu-evidence.AbCdEf0123/xchg,security_model=none,mount_tag=shared", b"path=/home,security_model=none,mount_tag=shared")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(
                b"security_model=none,mount_tag=xchg", b"security_model=passthrough,mount_tag=xchg")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(
                b"mount_tag=xchg", b"mount_tag=xchg,readonly=on")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(b"mount_tag=shared", b"mount_tag=home")}),
            lambda f: f.update({"host/qemu-query-kvm.json": '{"return": {"enabled": true, "present": true}}'}),
            lambda f: f.update({"host/qemu-query-kvm.json": '{"error": {"class": "GenericError"}}'}),
            lambda f: f.update({"host/qemu-query-kvm.json": ""}),
            lambda f: f.update({"host/vm-cleanup": "qemu-process\tunobserved-or-running\nwork-directory\tremoved\n"}),
            lambda f: f.update({"host/vm-cleanup": "qemu-process\texited\nwork-directory\tpresent\n"}),
            lambda f: f.update({"host/vm-cleanup": "qemu-process\texited\n"}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-enable-kvm")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-accel", "kvm")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "--accel", "tcg")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-netdev", "user,id=n0")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-nic", "user")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-nic", "none")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(b"-nic\0none\0", b"")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-kernel", "/boot/vmlinuz")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(
                f"{PATHS['toplevel']}/kernel".encode(), f"{store('other')}/kernel".encode())}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(
                f"init={PATHS['toplevel']}/init".encode(), b"init=/bin/sh")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-append", "init=/bin/sh")}),
            lambda f: f.update({"host/qemu-net-dev": NET_DEV + "  eth0: 0 0 0 0 0 0 0 0 0\n"}),
            lambda f: f.update({"host/qemu-net-dev": NET_DEV.replace("lo:", "eth0:")}),
            lambda f: f.update({"host/runner": f["host/runner"] + "dev-kvm\tcrw-rw-rw- root kvm\n"}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-device", "virtio-net-pci,netdev=n0")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64", "-M", "accel=kvm")}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64")[:-1]}),
            lambda f: f.update({"host/qemu-argv": b"\0"}),
            lambda f: f.update({"host/qemu-argv": qemu_argv("x86_64").replace(b"-accel\0tcg", b"-accel\0kvm")}),
            lambda f: f.update({"host/qemu-exe": "/usr/bin/qemu-system-x86_64\n"}),
            lambda f: f.update({"host/qemu-exe": f"{PATHS['qemu']}/bin/.qemu-system-aarch64-wrapped\n"}),
            lambda f: f.update({"host/qemu-exe": f"{store('qemu-other')}/bin/.qemu-system-x86_64-wrapped\n"}),
            lambda f: f.update({"guest/detect-virt-vm": "kvm\n"}),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.refuses(change)

    def test_command_line_follows_the_strict_provider_rule(self):
        init = f"init={PATHS['toplevel']}/init "
        for line in (
            "console=ttyS0\n",
            "systemd.allow_userspace_verity=1\n",
            "systemd.allow_userspace_verity=0 systemd.allow_userspace_verity=0\n",
            "systemd.allow_userspace_verity=0 rd.systemd.allow_userspace_verity=1\n",
            "systemd.allow_userspace_verity=0 systemd.allow-userspace-verity=1\n",
            "systemd.allow_userspace_verity=0 systemd_allow_userspace_verity\n".replace("systemd_", "systemd."),
            "systemd.allow_userspace_verity=no\n",
            'systemd.allow_userspace_verity=0 init="/x y"\n',
            "systemd.allow_userspace_verity=0 init=/x\\y\n",
            "systemd.allow_userspace_verity=0 x='y'\n",
            "systemd.allow_userspace_verity=0 x=\x01\n",
            "systemd.allow_userspace_verity=0 x=\x7f\n",
            "systemd.allow_userspace_verity=0 x=é\n",
        ):
            with self.subTest(line=line):
                self.refuses(lambda f, line=line: f.update({"guest/proc-cmdline": init + line}))
        for line in ("systemd.allow_userspace_verity=0\n", "a\tsystemd.allow_userspace_verity=0\r\nb\n"):
            with self.subTest(line=line):
                self.verdict(change=lambda f, line=line: f.update({"guest/proc-cmdline": init + line}))
        for line in ("systemd.allow_userspace_verity=0\n", init + init + "systemd.allow_userspace_verity=0\n",
                     f"init={store('other')}/init systemd.allow_userspace_verity=0\n"):
            with self.subTest(line=line):
                self.refuses(lambda f, line=line: f.update({"guest/proc-cmdline": line}))

    def test_kernel_configuration_is_exact(self):
        sig = "CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG=y\n"
        changes = [
            lambda f: f.update({"guest/kernel-config": f["guest/kernel-config"].replace(sig, "")}),
            lambda f: f.update({"guest/kernel-config": f["guest/kernel-config"].replace(
                sig, "# CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG is not set\n")}),
            lambda f: f.update({"guest/kernel-config": f["guest/kernel-config"] +
                                f"CONFIG_{checker.VERITY_FALLBACKS[0]}=y\n"}),
            lambda f: f.update({"guest/kernel-config": f["guest/kernel-config"] +
                                f"CONFIG_{checker.VERITY_FALLBACKS[1]}=y\n"}),
            lambda f: f.update({"guest/kernel-config": f["guest/kernel-config"] + sig}),
            lambda f: f.update({"guest/kernel-config": f["guest/kernel-config"] + "garbage\n"}),
            lambda f: f.update({"guest/kernel-config": f["guest/kernel-config"].replace(
                PATHS["trustedCertificate"], store("other.pem"))}),
            lambda f: f.update({"guest/kernel-config": f["guest/kernel-config"].replace(
                f'"{PATHS["trustedCertificate"]}"', PATHS["trustedCertificate"])}),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.refuses(change)

    def test_builtin_keyring_tie_is_exact(self):
        keys = "guest/builtin-trusted-keys"
        proc = "guest/proc-keys"
        member = f"{0x1f2e3d4c}\tasymmetric;0;0;1f030000;{DESCRIPTION}\n"
        changes = [
            lambda f: f.update({proc: f[proc].replace(".builtin_trusted_keys", ".other")}),
            lambda f: f.update({proc: f[proc] + f[proc].splitlines(keepends=True)[0]}),
            lambda f: f.update({proc: f[proc].replace("keys: 1", "keys: 2")}),
            lambda f: f.update({proc: f[proc].replace("keys: 1", "keys")}),
            lambda f: f.update({keys: f[keys].replace(member, ""),
                                proc: f[proc].replace("keys: 1", "keys: empty")}),
            lambda f: f.update({keys: f[keys].replace("asymmetric;", "user;")}),
            lambda f: f.update({keys: f[keys].replace(DESCRIPTION, DESCRIPTION + "0")}),
            lambda f: f.update({keys: f[keys].replace(DESCRIPTION, DESCRIPTION.upper())}),
            lambda f: f.update({keys: f[keys] + member.replace(str(0x1f2e3d4c), "88"),
                                proc: f[proc].replace("keys: 1", "keys: 2")}),
            lambda f: f.update({keys: f[keys] + member.replace("asymmetric", "user").replace(str(0x1f2e3d4c), "88"),
                                proc: f[proc].replace("keys: 1", "keys: 2")}),
            lambda f: f.update({keys: f[keys] + member, proc: f[proc].replace("keys: 1", "keys: 2")}),
            lambda f: f.update({keys: member}),
            lambda f: f.update({keys: f[keys].replace(f"{0x0d4a3c2e}\t", "999\t")}),
            lambda f: f.update({keys: f[keys].replace(";0;0;1f030000;", ";0;0;1f030000")}),
            lambda f: f.update({keys: f[keys].replace("\t", " ")}),
            lambda f: f.update({keys: ""}),
            lambda f: f.update({"guest/kernel-log": "Loading compiled-in X.509 certificates\n"}),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.refuses(change)

    def test_every_verity_d_directory_is_recorded_and_empty(self):
        prefix = f"{SYSTEMD}/lib/verity.d"
        changes = [
            lambda f: f.update({"guest/verity-d": f["guest/verity-d"] + "/etc/verity.d/x.crt\tf\n"}),
            lambda f: f.update({"guest/verity-d": f["guest/verity-d"].replace(
                "/etc/verity.d\tabsent\n", "/etc/verity.d\tdirectory\n/etc/verity.d/a.crt\tf\n")}),
            lambda f: f.update({"guest/verity-d": f["guest/verity-d"].replace(f"{prefix}\tabsent\n", "")}),
            lambda f: f.update({"guest/verity-d": "".join(reversed(f["guest/verity-d"].splitlines(True)))}),
            lambda f: f.update({"guest/verity-d": f["guest/verity-d"].replace(
                "/run/verity.d\tabsent", "/run/verity.d\tregular file")}),
            lambda f: f.update({"guest/verity-d": f["guest/verity-d"].replace(prefix, store("systemd") + "/lib/verity.d")}),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.refuses(change)
        self.verdict(change=lambda f: f.update({"guest/verity-d": f["guest/verity-d"].replace(
            "/run/verity.d\tabsent", "/run/verity.d\tdirectory")}))

    def test_mountfsd_environment_and_container_checks(self):
        service, units = "guest/mountfsd-service-properties", "guest/mountfsd-units"
        changes = [
            lambda f: f.update({service: f[service].replace("Environment=\n", "Environment=A=1\n")}),
            lambda f: f.update({service: f[service].replace("EnvironmentFiles=\n", "EnvironmentFiles=/e (ignore_errors=no)\n")}),
            lambda f: f.update({service: f[service].replace("PassEnvironment=\n", "PassEnvironment=X\n")}),
            lambda f: f.update({service: f[service].replace("DropInPaths=\n", "DropInPaths=/etc/x.conf\n")}),
            lambda f: f.update({service: f[service].replace("ActiveState=active", "ActiveState=failed")}),
            lambda f: f.update({service: f[service] + "Id=duplicate\n"}),
            lambda f: f.update({service: f[service] + "garbage\n"}),
            lambda f: f.update({"guest/mountfsd-socket-properties": f["guest/mountfsd-socket-properties"].replace(
                "ActiveState=active", "ActiveState=inactive")}),
            lambda f: f.update({units: f[units] + "Environment=SYSTEMD_VERITY_SHARING=1\n"}),
            lambda f: f.update({units: f[units] + " EnvironmentFile = /etc/mountfsd.env\n"}),
            lambda f: f.update({"guest/manager-environment": "SYSTEMD_PROC_CMDLINE=x\n"}),
            lambda f: f.update({"guest/manager-environment": "SYSTEMD_MOUNTFSD_IMAGE_POLICY_TRUSTED=x\n"}),
            lambda f: f.update({"guest/processes/311/environ": b"SYSTEMD_VERITY_SHARING=1\0"}),
            lambda f: f.update({"guest/processes/310/environ": b"SYSTEMD_MOUNTFSD_IMAGE_POLICY_UNTRUSTED=root=open\0"}),
            lambda f: f.update({"guest/processes/310/environ": b"SYSTEMD_PROC_CMDLINE=x\0"}),
            lambda f: f.update({"guest/processes/310/environ": b"A=1"}),
            lambda f: f.update({"guest/processes/311/exe": DAEMON + "\n"}),
            lambda f: f.update({"guest/processes/311/exe": "/usr/bin/sh\n"}),
            lambda f: f.update({service: f[service].replace("MainPID=310", "MainPID=311")}),
            lambda f: f.update({"guest/processes/311/namespaces": NS.replace("4026531836", "4026532000")}),
            lambda f: f.update({"guest/processes/311/namespaces": NS.replace("4026531837", "4026532000")}),
            lambda f: f.update({"guest/processes/311/namespaces": "pid\tpid:[4026531836]\n"}),
            lambda f: f.update({"guest/processes/311/namespaces": NS + "pid\tpid:[4026531836]\n"}),
            lambda f: f.update({"guest/pid1-namespaces": NS + "user\tuser:[4026531837]\n"}),
            lambda f: f.update({"guest/detect-virt-container": "systemd-nspawn\n"}),
            lambda f: f.update({"guest/container-markers": f["guest/container-markers"].replace(
                "container\tabsent", "container\tpresent")}),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.refuses(change)
        mount_namespace = NS.replace("4026531841", "4026532111")
        self.verdict(change=lambda f: f.update({"guest/processes/310/namespaces": mount_namespace}))

    def test_mount_image_cases_hold_and_report_the_live_state(self):
        verdict = self.verdict()["mount_image_cases"]
        self.assertEqual((verdict["root_hash"], verdict["salt"]), (ROOT_HASH, SALT))
        held = verdict["positive"]["held"]
        self.assertEqual((held["loop"], held["partitions"], held["dm"]), ("loop0", "loop0p1,loop0p2,loop0p3", "dm-0"))
        self.assertEqual(held["root_hash_sig_key_desc"], "cryptsetup:8a5cfdc4")
        self.assertEqual(verdict["tampered"]["readback"]["file"][0], "1")
        self.assertEqual(verdict["wrong-key"]["report"][0], ["activation", "refused", "MethodRejected"])
        self.assertEqual((verdict["mountfsd_reply"]["imageSize"], verdict["mountfsd_reply"]["sectorSize"]),
                         (IMAGE_SIZE, 512))
        self.assertEqual(verdict["tampered_offset"], TAMPERED_OFFSET)
        self.assertEqual(verdict["mountfsd_reply"]["cold_mountimage_seconds"], 71.25)
        self.assertEqual(verdict["positive"]["activation_seconds"], 12.5)
        self.assertEqual(verdict["positive"]["held"]["dm_device"], "253:0")

    def test_the_adapter_is_a_real_static_executable_the_image_carries(self):
        for architecture in ("x86_64", "aarch64"):
            adapter = self.verdict(architecture)["mount_image_cases"]["adapter"]
            expected = executable_files(architecture)["host/images/adapter"]
            self.assertEqual(adapter["adapter_sha256"], hashlib.sha256(expected).hexdigest())
            self.assertEqual(adapter["adapter_bytes"], len(expected))
        # Like the real image, the file is not contiguous in it: its tail is inline.
        self.assertEqual(len(X86_ADAPTER) % 4096 != 0, True)
        self.assertEqual(ddi().count(X86_ADAPTER), 0)

    def test_a_stand_in_or_broken_adapter_fails_closed(self):
        def broken(adapter):
            """An adapter carried by every image, so only it is wrong."""
            return lambda f: f.update(executable_files("x86_64", adapter))

        def carried(**image):
            """Images built with `image`, all alike, so only the carrying is wrong."""
            return lambda f: f.update({
                "host/images/positive.raw": ddi(**image), "host/images/wrong-key.raw": ddi(**image),
                "host/images/tampered.raw": tampered_ddi(**image)})

        changes = [(message, broken(defect)) for message, defect in elf_defects()] + [
            # The stand-in in the file alone.
            (ELF_FORMAT, lambda f: f.update({"host/images/adapter": b"adapter"})),
            # The images do not carry the adapter's blocks exactly once, then its tail.
            (NOT_CARRIED, carried(adapter=b"other")),
            (NOT_CARRIED, carried(extra=erofs_file(X86_ADAPTER))),
            (NOT_CARRIED, carried(extra=X86_ADAPTER[:196_608])),
            ("adapter's tail", carried(adapter=X86_ADAPTER[:-1] + b"X")),
            ("adapter's tail", carried(adapter=X86_ADAPTER[:196_608])),
            ("host/images", lambda f: f.pop("host/images/adapter")),
        ]
        for message, change in changes:
            with self.subTest(message=message, change=change), \
                    self.assertRaisesRegex(checker.EvidenceError, message):
                self.verdict(change=change)

    def test_a_tiny_or_constant_tail_is_not_a_positional_binding(self):
        # A tail under MIN_TAIL_BYTES is left to the SIM1 digest; a longer one that is a single
        # repeated byte would be found in any zero-filled block, so it is refused.
        machine = checker.ELF_MACHINES["x86_64"]
        blocks = 196_608 - 176
        short = static_elf(machine, b"adapter", size=blocks + checker.MIN_TAIL_BYTES - 1)
        resized = REPLY.replace(f'"imageSize": {IMAGE_SIZE}', f'"imageSize": {len(ddi(adapter=short))}')
        self.verdict(change=lambda f: f.update({**executable_files("x86_64", short),
                                                "guest/cases/mountfsd-reply/reply": resized}))
        constant = static_elf(machine, b"adapter", size=blocks + checker.MIN_TAIL_BYTES)
        constant = constant[:-checker.MIN_TAIL_BYTES] + bytes(checker.MIN_TAIL_BYTES)
        resized = REPLY.replace(f'"imageSize": {IMAGE_SIZE}', f'"imageSize": {len(ddi(adapter=constant))}')
        with self.assertRaisesRegex(checker.EvidenceError, "adapter's tail"):
            self.verdict(change=lambda f: f.update({**executable_files("x86_64", constant),
                                                    "guest/cases/mountfsd-reply/reply": resized}))

    def test_the_shell_scripts_parse(self):
        # The Python in build-images.sh sits in a single-quoted shell string: an apostrophe in it
        # ends the quote, which no test of the extracted Python can see.
        for name in ("deploy/nixos/qemu-evidence/build-images.sh", "deploy/nixos/qemu-evidence/collect-evidence.sh",
                     "scripts/qemu-closure-evidence.sh"):
            with self.subTest(script=name):
                parsed = subprocess.run(["bash", "-n", str(ROOT / name)], capture_output=True, text=True,
                                        check=False)
                self.assertEqual(parsed.returncode, 0, parsed.stderr)

    def test_build_images_applies_the_checkers_rules_to_the_adapter(self):
        text = (ROOT / "deploy/nixos/qemu-evidence/build-images.sh").read_text(encoding="utf-8")
        start = text.index("python3 -I -c '", text.index("(static_executable)"))
        end = text.index('"${ADAPTER}"', start) + len('"${ADAPTER}"')
        block = text[start:end]
        # Between the shell's quotes there is no quote; run the block through bash as the script does.
        self.assertNotIn("'", block[len("python3 -I -c '"):block.index("' \"${architecture}\"")])
        script = 'architecture="$1"\nADAPTER="$2"\n' + block + "\n"
        aarch64 = static_elf(checker.ELF_MACHINES["aarch64"], b"adapter")
        names = {"x86-64": "x86_64", "arm64": "aarch64"}
        # Each case is accepted (no message) or refused by the rule whose message both copies give.
        cases = [("x86-64", X86_ADAPTER, None), ("arm64", aarch64, None)]
        cases += [("x86-64", accepted, None) for accepted in elf_accepted()]
        cases += [("x86-64", defect, message) for message, defect in elf_defects()]
        # Each architecture's adapter is wrong for the other.
        cases += [("x86-64", aarch64, WRONG_EXECUTABLE), ("arm64", X86_ADAPTER, WRONG_EXECUTABLE)]
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "adapter"
            for name, adapter, message in cases:
                path.write_bytes(adapter)
                run = subprocess.run(["bash", "-c", script, "bash", name, str(path)],
                                     capture_output=True, text=True, check=False)
                with self.subTest(name=name, size=len(adapter), message=message):
                    if message is None:
                        self.assertEqual(run.returncode, 0, run.stderr)
                        checker.static_executable(adapter, names[name], "adapter")
                    else:
                        self.assertNotEqual(run.returncode, 0)
                        self.assertRegex(run.stderr, message)
                        with self.assertRaisesRegex(checker.EvidenceError, message):
                            checker.static_executable(adapter, names[name], "adapter")

    def test_mount_image_case_fabrication_fails_closed(self):
        positive, tampered = "guest/cases/positive", "guest/cases/tampered"
        refused, reply = "guest/cases/wrong-key", "guest/cases/mountfsd-reply"
        leftover = f"loop\tloop1\t{BACKING}\t{BACKING}\t7:32\tloop1p1,loop1p2,loop1p3\n"
        def without(key):
            return json.dumps({name: value for name, value in json.loads(REPLY).items() if name != key})
        held_mount = f"90 22 253:0 / {ATTEMPT} ro,relatime shared:50 - erofs /proc/self/fd/20 ro\n"
        other_mount = f"90 22 0:44 / {ATTEMPT} ro,relatime shared:50 - erofs /dev/loop0p1 ro\n"
        changes = [
            # Inventory: a missing case, file, or extra case.
            lambda f: [f.pop(name) for name in list(f) if name.startswith("guest/cases/verity-d/")],
            lambda f: f.pop(f"{positive}/readback"),
            lambda f: f.update({"guest/cases/extra/report": ""}),
            lambda f: f.pop("host/images/root-hash.txt"),
            lambda f: f.update({f"{reply}/extra": ""}),
            # Inputs: other signers, descriptions or images.
            lambda f: f.update({"host/images/positive.der": checker.pem_certificate(UNTRUSTED)}),
            lambda f: f.update({"host/images/wrong-key.der": checker.pem_certificate(CERTIFICATE)}),
            lambda f: f.update({"host/images/root-hash.txt": "ef" * 32}),
            lambda f: f.update({"host/images/positive.raw": b"not a disk"}),
            lambda f: f.update({"host/images/positive.raw": ddi(root_hash="AB" * 32)}),
            lambda f: f.update({"host/images/positive.raw": ddi(version=2)}),
            lambda f: f.update({"host/images/positive.raw": ddi(hash_type=0)}),
            lambda f: f.update({"host/images/positive.raw": ddi(salt_size=64)}),
            lambda f: f.update({"host/images/positive.raw": ddi()[:6 * 512 + 100]}),
            lambda f: f.update({"host/images/positive.raw": ddi()[:6 * 512] + b"veriti\0\0" + ddi()[6 * 512 + 8:]}),
            lambda f: f.update({"host/images/wrong-key.raw": ddi(root_hash="ef" * 32)}),
            lambda f: f.update({"host/images/wrong-key.raw": ddi(salt="ef" * 32)}),
            lambda f: f.update({"host/images/tampered.raw": ddi()}),
            lambda f: f.update({"host/images/tampered.raw": tampered_ddi()[:-1]}),
            lambda f: f.update({"host/images/tampered-offset": f"{TAMPERED_OFFSET + 1}\n"}),
            lambda f: f.update({"host/images/tampered-offset": "x\n"}),
            lambda f: f.update({"host/images/tampered.raw": bytes(b ^ (i == 600) for i, b in enumerate(ddi())),
                                "host/images/tampered-offset": "600\n"}),
            lambda f: f.pop("host/images/wrong-key.raw"),
            lambda f: f.update({f"{positive}/arguments": f[f"{positive}/arguments"].replace(
                DESCRIPTION, UNTRUSTED_DESCRIPTION)}),
            lambda f: f.update({f"{refused}/arguments": f[f"{refused}/arguments"].replace(
                "wrong-key.der", "positive.der")}),
            lambda f: f.update({"guest/cases/verity-d/arguments": f["guest/cases/positive/arguments"]}),
            # Outcomes: refusals, failed releases, unfinished protocols.
            lambda f: f.update({f"{positive}/driver-status": "1\n"}),
            lambda f: f.update({f"{positive}/report": "activation\trefused\tMethodRejected\n"}),
            lambda f: f.update({f"{positive}/report": f[f"{positive}/report"].replace("detached", "failed\tTeardownFailure")}),
            lambda f: f.update({f"{positive}/report": f[f"{positive}/report"].replace("\tremoved", "\tfailed\tUnsafeRegistry")}),
            lambda f: f.update({f"{positive}/report": f[f"{positive}/report"].replace(ATTEMPT, "/tmp/root")}),
            lambda f: f.update({f"{refused}/report": f"activation\tmounted\t1\t{ATTEMPT}\nrelease\tdetached\nremoval\tremoved\n"}),
            lambda f: f.update({f"{refused}/report": "activation\trefused\tTransport\nrelease\tnone\nremoval\tremoved\n"}),
            lambda f: f.update({"guest/cases/verity-d/report": ""}),
            # Live state: topology, table, mount and readback.
            lambda f: f.update({f"{positive}/devices-held": HELD_DEVICES.replace(BACKING + "\t" + BACKING, BACKING + "\t-")}),
            lambda f: f.update({f"{positive}/devices-held": HELD_DEVICES.replace(",loop0p3", "")}),
            lambda f: f.update({f"{positive}/devices-held": HELD_DEVICES.replace("CRYPT-VERITY-", "CRYPT-PLAIN-")}),
            lambda f: f.update({f"{positive}/devices-held": HELD_DEVICES.replace("\tloop0p1,loop0p2\n", "\tloop0p1\n")}),
            lambda f: f.update({f"{positive}/devices-held": HELD_DEVICES + leftover}),
            lambda f: f.update({f"{positive}/dm-table-held": TABLE.replace(ROOT_HASH, "ef" * 32)}),
            lambda f: f.update({f"{positive}/dm-table-held": TABLE.replace(SALT, "-")}),
            lambda f: f.update({f"{positive}/dm-table-held": TABLE.replace(" 2 root_hash_sig_key_desc cryptsetup:8a5cfdc4", "")}),
            lambda f: f.update({f"{positive}/dm-table-held": TABLE.replace(" 2 root_hash", " 3 root_hash")}),
            lambda f: f.update({f"{positive}/dm-table-held": TABLE.replace("sha256", "sha1")}),
            lambda f: f.update({f"{positive}/dm-table-held": TABLE + TABLE}),
            lambda f: f.update({f"{positive}/mountinfo-held": f[f"{positive}/mountinfo-held"].replace(" ro,relatime", " rw,relatime")}),
            lambda f: f.update({f"{positive}/mountinfo-held": f[f"{positive}/mountinfo-held"].replace("- erofs", "- squashfs")}),
            lambda f: f.update({f"{positive}/mountinfo-held": MOUNTINFO}),
            lambda f: f.update({f"{positive}/mountinfo-held": MOUNTINFO + other_mount}),
            lambda f: f.update({f"{positive}/mountinfo-held": MOUNTINFO + held_mount.replace(
                "/proc/self/fd/20", "/dev/loop0p1")}),
            lambda f: f.update({f"{positive}/mountinfo-held": MOUNTINFO + held_mount.replace(
                "/proc/self/fd/20", "/proc/self/fd/x")}),
            # A non-ASCII decimal digit (ARABIC-INDIC DIGIT TWO) is not a descriptor number.
            lambda f: f.update({f"{positive}/mountinfo-held": MOUNTINFO + held_mount.replace(
                "/proc/self/fd/20", "/proc/self/fd/\u0662")}),
            # mountfsd's journal is recorded, not judged, but it must be there exactly once.
            lambda f: f.pop("guest/cases/mountfsd-log"),
            lambda f: f.update({"guest/cases/mountfsd-log.1": ""}),
            lambda f: f.update({f"{positive}/timing": "activation-seconds\tlong\n"}),
            lambda f: f.pop(f"{positive}/timing"),
            lambda f: f.update({f"{positive}/mountinfo-held": MOUNTINFO + held_mount.replace("253:0", "253:1")}),
            lambda f: f.update({f"{positive}/mountinfo-held": MOUNTINFO + held_mount + held_mount}),
            lambda f: f.update({f"{positive}/devices-held": HELD_DEVICES.replace("253:0", "dm-0")}),
            lambda f: f.update({f"{positive}/readback": f[f"{tampered}/readback"]}),
            lambda f: f.update({f"{tampered}/readback": f[f"{positive}/readback"]}),
            lambda f: f.update({f"{tampered}/readback": f[f"{tampered}/readback"].replace("block-0\t0", "block-0\t1")}),
            lambda f: f.update({f"{tampered}/readback": "file\t1\tsha256sum: -: Input/output error\n"}),
            lambda f: f.update({"guest/cases/kernel-log": "device-mapper: verity: loaded\n"}),
            # Cleanup: devices or attempt directories that remain.
            lambda f: f.update({f"{positive}/devices-after": leftover}),
            lambda f: f.update({f"{refused}/devices-after": HELD_DEVICES}),
            lambda f: f.update({f"{refused}/devices-before": leftover}),
            lambda f: f.update({f"{positive}/runtime-after": RUNTIME_AFTER + "sandbox/attempts/x\td\t700\n"}),
            lambda f: f.update({"guest/cases/verity-d-planted": ""}),
            # The raw reply.
            lambda f: f.update({f"{reply}/status": "1\n"}),
            lambda f: f.update({f"{reply}/timing": "activation-seconds\t71.25\n"}),
            lambda f: f.update({f"{reply}/timing": "mountimage-seconds\t\u0667\u0661.25\n"}),
            lambda f: f.update({f"{reply}/reply": without("imageSize")}),
            lambda f: f.update({f"{reply}/reply": REPLY.replace('"sectorSize": 512', '"sectorSize": true')}),
            lambda f: f.update({f"{reply}/reply": REPLY.replace('"erofs"', '"ext4"')}),
            lambda f: f.update({f"{reply}/reply": REPLY.replace(f'"imageSize": {IMAGE_SIZE}', f'"imageSize": {IMAGE_SIZE + 1}')}),
            lambda f: f.update({f"{reply}/reply": REPLY.replace('"sectorSize": 512', '"sectorSize": 4096')}),
            lambda f: f.update({f"{reply}/reply": REPLY.replace("root=signed:=absent", "root=verity:=absent")}),
            lambda f: f.update({f"{reply}/reply": REPLY.replace("root=signed:=absent", "root=signed+erofs:=absent")}),
            lambda f: f.update({f"{reply}/reply": without("imagePolicy")}),
            lambda f: f.update({f"{reply}/reply": "[]\n"}),
            lambda f: f.update({f"{reply}/devices-after": "loop\tloop2\t/run/piglor-evidence-image.raw\t-\t7:64\t\n"}),
            lambda f: f.update({f"{reply}/devices-after": "dm\tdm-1\tx\tCRYPT-VERITY-x\t253:1\tloop2p1\n"}),
            lambda f: f.update({f"{reply}/devices-after": "loop\tloop5\t/var/lib/other.img\t/var/lib/other.img\t7:80\t\n"}),
            lambda f: f.update({f"{reply}/devices-before": "garbage\n"}),
        ]
        for change in changes:
            with self.subTest(change=change):
                self.refuses(change)

    def test_private_network_unit_holds_only_the_loopback_once_the_sysctl_is_set(self):
        network = self.verdict()["private_network"]
        self.assertEqual(network["boot_sysctl"], 1)
        self.assertEqual(network["fb-0"]["links"], ["lo", "tunl0", "sit0", "ip6tnl0", "gre0"])
        for case in ("fb-1", "fb-2"):
            self.assertEqual(network[case]["links"], ["lo"])
            self.assertEqual(network[case]["addresses"], sorted(checker.LOOPBACK_ADDRESSES))
            self.assertEqual(network[case]["routes6"], ROUTES6.splitlines())

    def test_private_network_main_table_loopback_route_is_accepted_deliberately(self):
        main_table = "::1 dev lo proto kernel metric 256 pref medium\n"
        # The kernel names a local-table route's kind, so the main table is the
        # only place an unkinded ::1 route is accepted (explicit or implied).
        for routes in (main_table, ROUTES6 + main_table, ROUTES6.replace("::1 ", "::1/128 "),
                       "::1 dev lo table main proto kernel metric 256 pref medium\n"):
            with self.subTest(routes=routes):
                verdict = self.verdict(change=lambda f, r=routes: f.update({"guest/network/fb-1/routes6": r}))
                self.assertEqual(verdict["private_network"]["fb-1"]["links"], ["lo"])

    def test_private_network_linked_device_names_are_normalised(self):
        addresses = ADDRESSES.replace("1: lo ", "1: lo@lo ", 1)
        self.assertEqual(self.verdict(change=lambda f: f.update({"guest/network/fb-1/addrs": addresses}))
                         ["private_network"]["fb-1"]["addresses"], sorted(checker.LOOPBACK_ADDRESSES))

    def test_terminal_i13_requires_a_live_helper_with_the_same_empty_stdout_pipe(self):
        self.assertEqual(self.verdict()["terminal_i13"]["stdout_read"], "eagain")
        for original, substituted in (
            ("launcher-exit\t64", "launcher-exit\t0"),
            ("control-pid\t271", "control-pid\t0"),
            ("stdout-pipe\t92\t92", "stdout-pipe\t92\t93"),
            ("stdout-pipe\t92\t92", "stdout-pipe\t91\t91"),
            ("stdout-queue\t0\teagain", "stdout-queue\t0\teof"),
            ("stdout-queue\t0\teagain", "stdout-queue\t1\teagain"),
        ):
            def change(files, old=original, new=substituted):
                name = "guest/terminal-i13"
                files[name] = files[name].replace(old, new)

            with self.subTest(substituted=substituted), self.assertRaisesRegex(
                checker.EvidenceError, "terminal I13"
            ):
                self.verdict(change=change)
        with self.assertRaisesRegex(checker.EvidenceError, "terminal I13"):
            self.verdict(change=lambda files: files.update({"guest/terminal-i13-status": "124\n"}))

    def test_a_proc_directory_descriptor_must_resolve_a_live_task_and_refuse_a_reaped_one(self):
        self.assertEqual(self.verdict()["proc_directory"],
                         {"kernel_series": "6.12", "live": "sleep", "reaped_status": 1})
        enoent = "reaped\t1\tcat: /proc/self/fd/7/comm: No such file or directory\n"
        self.assertEqual(self.verdict(change=lambda files: files.update({"guest/proc-directory": (
            "live\t0\tsleep\n" + enoent)}))["proc_directory"]["reaped_status"], 1)
        for content in (
            "live\t0\tsleep\n",
            "reaped\t1\tcat: /proc/self/fd/10/comm: No such process\nlive\t0\tsleep\n",
            "live\t1\tcat: /proc/self/fd/10/comm: No such process\n"
            "reaped\t1\tcat: /proc/self/fd/10/comm: No such process\n",
            "live\t0\t\nreaped\t1\tcat: /proc/self/fd/10/comm: No such process\n",
            "live\t0\tsleep\treaped\n" "reaped\t1\tcat: /proc/self/fd/10/comm: No such process\n",
            "live\t0\tsleep\nreaped\t0\tsleep\n",
            "live\t0\tsleep\nreaped\tx\tcat: /proc/self/fd/10/comm: No such process\n",
            "live\t0\tsleep\nreaped\t-1\tcat: /proc/self/fd/10/comm: No such process\n",
            "live\t0\tsleep\nreaped\t01\tcat: /proc/self/fd/10/comm: No such process\n",
            "live\t0\tsleep\nreaped\t1\tcat: /proc/self/fd/10/comm: Permission denied\n",
            "live\t0\tsleep\nreaped\t1\tcat: /proc/self/fd/10/comm: No such process\textra\n",
        ):
            with self.subTest(content=content), self.assertRaisesRegex(
                checker.EvidenceError, "/proc directory"
            ):
                self.verdict(change=lambda files, text=content: files.update({"guest/proc-directory": text}))

    def test_the_provider_runtime_is_the_staged_binary_started_as_the_selector_would(self):
        daemon = self.verdict()["provider_runtime"]["start"]
        self.assertEqual(daemon["binary"], PROVIDER_BINARY)
        self.assertEqual(daemon["properties"]["Type"], "notify")
        self.assertEqual(sorted(daemon["endpoints"]), ["provider-control.sock", "provider-execute.sock"])

    def test_the_first_describe_is_captured_as_raw_records_that_name_each_other(self):
        described = self.verdict()["provider_describe"]
        spm1 = spm1_bytes()
        self.assertEqual(described, {
            "sdy1_bytes": len(sdy1_bytes(spm1)), "spm1_bytes": len(spm1),
            "spm1_digest": spm1[-98:-66].hex(),
        })

    def test_a_describe_that_was_not_captured_or_does_not_bind_is_refused(self):
        base = "guest/daemon/start"
        spm1 = spm1_bytes()
        tampered = bytearray(spm1)
        tampered[5] ^= 1
        shape = "not a signed three element record"
        oversized_sdy1 = signed("SDY1", ["SDY1", 1, "k" * checker.SDY1_MAX_BYTES])
        oversized_spm1 = signed("SPM1", ["x" * checker.SPM1_MAX_BYTES])
        another_shape = signed("SDY1", ["SDY1", 2, b"x" * 16, b"y" * 32])
        cases = [
            ({f"{base}/describe-status": "1\n"}, "describe was not captured"),
            ({f"{base}/describe-report": "describe\trefused\n"}, "describe was not captured"),
            ({f"{base}/sdy1": b""}, shape),
            ({f"{base}/sdy1": sdy1_bytes(spm1)[:-1]}, shape),
            ({f"{base}/sdy1": oversized_sdy1}, shape),
            ({f"{base}/sdy1": sdy1_bytes(spm1, request_id=b"x" * 16)}, "does not answer"),
            ({f"{base}/sdy1": another_shape}, "does not answer"),
            ({f"{base}/sdy1": sdy1_bytes(spm1_bytes(binary=b"\x66" * 32))}, "names a different SPM1"),
            ({f"{base}/spm1": b""}, shape),
            ({f"{base}/spm1": b"\x84" + spm1[1:]}, shape),
            ({f"{base}/spm1": spm1[:-1]}, shape),
            ({f"{base}/spm1": oversized_spm1}, shape),
            ({f"{base}/spm1": bytes(tampered)}, "does not carry its own digest"),
        ]
        for change, message in cases:
            with self.subTest(message=message, change=sorted(change)), \
                    self.assertRaisesRegex(checker.EvidenceError, message):
                self.verdict(change=lambda files, change=change: files.update(change))

    def test_the_provider_records_give_the_pcr1_subject(self):
        self.assertEqual(self.verdict()["provider_conformance"]["subject"], {
            "provider_binary_digest": BINARY.hex(), "public_contract_digest": CONTRACT.hex(),
            "capability_set_digest": expected_capability_digest().hex(),
            "required_hcp1_feature_set_digest": FEATURES.hex(), "tested_hcp1_digest": HCP1.hex(),
        })

    def test_the_unsigned_pcr1_of_each_architecture_is_assembled(self):
        pcf1 = pcr1.pcf1_digest(pcr1.CASES_VECTOR.read_bytes())
        for architecture in ("x86_64", "aarch64"):
            with self.subTest(architecture=architecture):
                verdict = checker.check(self.evidence(architecture), architecture, CERTIFICATE, FLAKE_LOCK,
                                        untrusted_certificate=UNTRUSTED, reviewer_key_id=REVIEWER)
                expected = pcr1.pcr1_unsigned(
                    architecture, pcr1.ConformanceSubject(BINARY, CONTRACT, expected_capability_digest(),
                                                          FEATURES, HCP1), pcf1, REVIEWER)
                self.assertEqual(verdict["provider_conformance"]["pcr1_unsigned"],
                                 {"encoding": expected.encoding.hex(),
                                  "report_digest": expected.report_digest.hex()})

    def test_records_that_cannot_give_a_pcr1_subject_are_refused(self):
        base = "guest/daemon/start"
        other = spm1_bytes(binary=b"\x66" * 32)

        def mismatched(files):
            files.update({f"{base}/sdy1": sdy1_bytes(other, binary=BINARY), f"{base}/spm1": other})

        def zero_digest(files):
            zero = spm1_bytes(contract=bytes(32))
            files.update({f"{base}/sdy1": sdy1_bytes(zero), f"{base}/spm1": zero})

        def no_capability(files):
            empty = spm1_bytes(capabilities=[])
            files.update({f"{base}/sdy1": sdy1_bytes(empty), f"{base}/spm1": empty})

        for change, message in ((mismatched, "do not name the same provider"),
                                (no_capability, "does not name capabilities"),
                                (zero_digest, "not a nonzero 32-byte digest")):
            with self.subTest(message=message), self.assertRaisesRegex(
                    checker.EvidenceError, "do not give a PCR1 subject.*" + message):
                checker.check(self.evidence(change=change), "x86_64", CERTIFICATE, FLAKE_LOCK,
                              untrusted_certificate=UNTRUSTED, reviewer_key_id=REVIEWER)
        with self.assertRaisesRegex(checker.EvidenceError, "reviewer key id is empty"):
            checker.check(self.evidence(), "x86_64", CERTIFICATE, FLAKE_LOCK,
                          untrusted_certificate=UNTRUSTED, reviewer_key_id="")

    def test_the_execute_evidence_is_the_selectors_own_observation(self):
        execution = self.verdict()["provider_runtime"]["start"]["execution"]
        self.assertEqual(execution, {"outcome": "Completed", "events": "11,12"})

    def test_the_runtime_timeout_fixture_requires_the_independently_validated_proof(self):
        base = "guest/daemon/runtime-timeout"
        execution = self.verdict()["provider_runtime"]["runtime-timeout"]["execution"]
        self.assertEqual(execution, {"outcome": "UnavailableAfterAdmission", "events": "11,12,6"})

        def substitute(files, replacement):
            substitute_bundle_record(files, base, "tme2", replacement)

        cases = (
            (encode_tme2_fixture({(28,): None}), "released timeout proof"),
            (encode_tme2_fixture({(13,): [0, 1, 0], (28,): None}), "does not match the execute fixture"),
            (encode_tme2_fixture({(28, 1, 1): 25_000_000_001}), "observations are out of order"),
        )
        for record, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(checker.EvidenceError, error):
                self.verdict(change=lambda files, record=record: substitute(files, record))

    def test_signal_requires_a_report_from_the_exact_pidfd_observer(self):
        path = "guest/daemon/signal/execute-report"
        with self.assertRaisesRegex(checker.EvidenceError, "no matching pidfd signal result"):
            self.verdict(change=lambda files: files.update({
                path: files[path].replace("signal\tadapter-killed\n", ""),
            }))

    def test_the_cancelled_fixture_requires_its_authenticated_cancel_result(self):
        path = "guest/daemon/cancelled/execute-report"
        verdict = self.verdict()["provider_runtime"]["cancelled"]["execution"]
        self.assertEqual(verdict, {"outcome": "Cancelled", "events": "11,12,1"})
        with self.assertRaisesRegex(checker.EvidenceError, "no matching authenticated cancel result"):
            self.verdict(change=lambda files: files.update({
                path: files[path].replace("cancel\tcancelled-and-cleaned\n", ""),
            }))

    def test_the_cancelled_fixture_requires_systemds_sigkill_result(self):
        path = "guest/daemon/cancelled/attempt-journal"
        self.assertEqual(
            self.verdict()["provider_runtime"]["cancelled"]["execution"]["outcome"], "Cancelled")
        with self.assertRaisesRegex(checker.EvidenceError, "no Failed with result 'signal' line"):
            self.verdict(change=lambda files: files.update({
                path: files[path].replace(
                    "Failed with result 'signal'.", "Deactivated successfully.")
            }))

    def test_a_manager_start_line_contradicts_a_pre_release_input_failure(self):
        base = "guest/daemon/pre-release-input"
        unit = "pigloros-attempt-0123456789abcdef0123456789abcdef.service"
        journal = f"[ 109.0] {HOST} systemd[1]: Started {unit}.\n"
        with self.assertRaisesRegex(checker.EvidenceError, "failure started an attempt unit"):
            self.verdict(change=lambda files: files.update({f"{base}/attempt-journal": journal}))

    def test_provider_death_requires_restart_and_clean_removal(self):
        base = "guest/daemon/provider-death"
        execution = self.verdict()["provider_runtime"]["provider-death"]["execution"]
        self.assertEqual(execution, {"outcome": "ProviderDied", "restarted_pid": 820})
        for record in ("recovery-unit", "recovery-cgroup", "recovery-mounts", "recovery-attempt-files"):
            with self.subTest(record=record), self.assertRaisesRegex(checker.EvidenceError, record):
                self.verdict(change=lambda files: files.update({f"{base}/{record}": "present\n"}))
        with self.assertRaisesRegex(checker.EvidenceError, "did not finish in time"):
            self.verdict(change=lambda files: files.update({f"{base}/recovery-reconcile": "1\n"}))
        log = f"{base}/runtime-log"

        def with_log(change):
            return lambda files: files.update({log: change(files[log])})

        with self.assertRaisesRegex(checker.EvidenceError, "did not record retiring or stopping"):
            self.verdict(change=with_log(lambda text: text.replace(RECOVERY_RETIRED, "")))
        with self.assertRaisesRegex(checker.EvidenceError, "did not record retiring or stopping"):
            self.verdict(change=with_log(lambda text: text.replace(RECOVERY_RETIRED, "").replace(
                "Starting", RECOVERY_RETIRED + "Starting", 1)))
        stopped = RECOVERY_RETIRED.replace("retired held", "stopped surviving")
        self.verdict(change=with_log(lambda text: text.replace(RECOVERY_RETIRED, stopped)))
        for wrong in (RECOVERY_RETIRED.replace("0123", "4567"), stopped.replace("0123", "4567")):
            with self.assertRaisesRegex(checker.EvidenceError, "did not record retiring or stopping"):
                self.verdict(change=with_log(lambda text, wrong=wrong: text.replace(RECOVERY_RETIRED, wrong)))
        with self.assertRaisesRegex(checker.EvidenceError, "did not record retiring or stopping"):
            self.verdict(change=with_log(lambda text: text.replace(RECOVERY_RETIRED, "").replace(
                "Starting", stopped + "Starting", 1)))
        with self.assertRaisesRegex(checker.EvidenceError, "never shows the provider restarting"):
            self.verdict(change=with_log(lambda text: text.replace("Started", "Starting")))
        with self.assertRaisesRegex(checker.EvidenceError, "restart reconciliation failed"):
            self.verdict(change=with_log(lambda text: text.replace(
                RECOVERY_RETIRED, RECOVERY_RETIRED.replace(
                    "retired held attempt unit", "pos-sandboxd: restart reconciliation failed: x # "))))
        with self.assertRaisesRegex(checker.EvidenceError, "did not record finishing"):
            self.verdict(change=with_log(lambda text: text.replace(RECOVERY_FINISHED, "")))
        with self.assertRaisesRegex(checker.EvidenceError, "did not record finishing"):
            self.verdict(change=with_log(lambda text: text.replace(
                RECOVERY_RETIRED + RECOVERY_FINISHED, RECOVERY_FINISHED + RECOVERY_RETIRED)))
        with self.assertRaisesRegex(checker.EvidenceError, "did not restart and reach READY"):
            self.verdict(change=lambda files: files.update({f"{base}/recovery-status": "1\n"}))

    def test_an_attempt_unit_left_by_an_earlier_case_is_refused(self):
        path = "guest/daemon/start/leftover-units"
        line = "pigloros-attempt-01010101010101010101010101018000.service loaded failed failed x\n"
        with self.assertRaisesRegex(checker.EvidenceError, "left attempt units behind"):
            self.verdict(change=lambda files: files.update({path: line}))

    def test_the_leftover_unit_sweep_lives_inside_daemon_case(self):
        root = pathlib.Path(__file__).resolve().parent.parent
        lines = (root / "deploy/nixos/qemu-evidence/collect-evidence.sh").read_text().splitlines()
        self.assertTrue(lines[0].startswith("#"))
        first = next(line for line in lines if line.strip() and not line.lstrip().startswith("#"))
        self.assertFalse(first.startswith(" "))
        start = next(index for index, line in enumerate(lines) if line.startswith("daemon_case() {"))
        end = next(index for index in range(start + 1, len(lines)) if lines[index] == "}")
        body = "\n".join(lines[start:end])
        self.assertIn('>"${dir}/leftover-units"', body)
        self.assertLess(body.index('>"${dir}/leftover-units"'), body.index("systemctl kill"))
        self.assertLess(body.index("systemctl kill"), body.index("provision_runtime"))
        before_functions = lines[:next(i for i, line in enumerate(lines) if re.match(r"\w+\(\) \{", line))]
        self.assertEqual([line for line in before_functions if "systemctl" in line], [])

    def test_cpu_case_rejects_wrong_quota_and_no_throttling_delta(self):
        base = "guest/daemon/cpu-throttling"
        path = f"{base}/cpu-max"
        for changed in ("23\t100000 100000", "24\t75000 100000"):
            with self.subTest(changed=changed), self.assertRaisesRegex(checker.EvidenceError, "cpu.max readback"):
                self.verdict(change=lambda files: files.update({
                    path: f"pigloros-attempt-{EXECUTE_ATTEMPT}.service\t{changed}\n",
                }))
        record = encode_tme2_fixture({
            (10,): [[[0, 22], 23], 24, [b"unused"] * 3 + [b"nr_throttled 2\nthrottled_usec 5\n"]],
            (11, 2, 3): b"nr_throttled 2\nthrottled_usec 6\n",
            (13,): [0, 1, 0],
            (28,): None,
        })
        with self.assertRaisesRegex(checker.EvidenceError, "nr_throttled did not increase"):
            self.verdict(change=lambda files: substitute_bundle_record(files, base, "tme2", record))

    def test_the_straggler_must_not_outlive_the_attempt(self):
        path = "guest/daemon/straggler/straggler-processes"
        with self.assertRaisesRegex(checker.EvidenceError, "orphan outlived"):
            self.verdict(change=lambda files: files.update({path: "812 adapter idle 600000\n"}))

    def test_a_failed_straggler_scan_is_refused(self):
        path = "guest/daemon/straggler/straggler-scan-status"
        with self.assertRaisesRegex(checker.EvidenceError, "could not scan"):
            self.verdict(change=lambda files: files.update({path: "1\n"}))

    def test_the_runtime_timeout_fixture_may_finish_cleanup_before_the_stop_post_read(self):
        base = "guest/daemon/runtime-timeout"
        record = encode_tme2_fixture({(24, 2): 25_000_000_000})
        execution = self.verdict(change=lambda files: substitute_bundle_record(
            files, base, "tme2", record))["provider_runtime"]["runtime-timeout"]["execution"]
        self.assertEqual(execution["events"], "11,12,6")

    def test_the_tme2_record_is_bound_to_the_report_and_the_managers_result(self):
        base = "guest/daemon/start"
        cases = (
            (encode_tme2_fixture({(2,): b"\x01" * 16, (13,): [0, 1, 0], (28,): None}), "attempt identity differs"),
            (encode_tme2(
                {(2,): bytes.fromhex(EXECUTE_ATTEMPT), (13,): [0, 1, 0], (28,): None}, b"\x02" * 32),
             "digest differs"),
            (encode_tme2_fixture({(13,): [5, 2, 9], (28,): None}), "service result 5 differs"),
            (encode_tme2_fixture({(13,): None, (28,): None}), "service result None differs"),
        )
        for record, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(checker.EvidenceError, error):
                self.verdict(change=lambda files, record=record: substitute_bundle_record(
                    files, base, "tme2", record))

    def test_a_pre_release_failure_must_not_carry_a_service_result(self):
        base = "guest/daemon/pre-release-input"
        record = encode_tme2_fixture({(6,): 0, (11,): None, (13,): [0, 1, 0], (28,): None})
        with self.assertRaisesRegex(checker.EvidenceError, "service result 0 differs"):
            self.verdict(change=lambda files: substitute_bundle_record(files, base, "tme2", record))

    def test_the_execute_bundle_must_be_exactly_the_hashed_records(self):
        base = "guest/daemon/start"
        report = f"{base}/execute-report"
        agr1 = hashlib.sha256(b"agr1").hexdigest()
        oversized = b"x" * (64 * 1024 + 1)

        def over_limit(files):
            substitute_bundle_record(files, base, "agr1", oversized)

        def empty(files):
            substitute_bundle_record(files, base, "agr1", b"")

        changes = (
            (lambda f: f.update({report: f[report].replace(f"bundle-record\tagr1\t{agr1}\n", "")}),
             "guest verifier hashes do not cover"),
            (lambda f: f.update({f"{base}/execute-bundle/extra": b"extra"}), "unexpected records"),
            (empty, "differs from the guest verifier's record"),
            (over_limit, "differs from the guest verifier's record"),
        )
        for change, message in changes:
            with self.subTest(message=message), self.assertRaisesRegex(checker.EvidenceError, message):
                self.verdict(change=change)

    def test_cancel_and_signal_lines_belong_only_to_their_own_cases(self):
        base = "guest/daemon/start"
        report = f"{base}/execute-report"
        for line, message in (("cancel\tcancelled-and-cleaned\n", "authenticated cancel result"),
                              ("signal\tadapter-killed\n", "pidfd signal result")):
            with self.subTest(line=line), self.assertRaisesRegex(checker.EvidenceError, message):
                self.verdict(change=lambda f, line=line: f.update({report: f[report] + line}))

    def test_a_failed_fixture_carries_no_signed_output(self):
        base = "guest/daemon/nonzero-exit"
        with self.assertRaisesRegex(checker.EvidenceError, "failed fixture has signed output"):
            self.verdict(change=lambda f: f.update(
                {f"{base}/execute-report": f[f"{base}/execute-report"] + f"output\t6\t{D1}\n"}))

    def test_the_output_line_is_a_length_and_a_nonzero_digest(self):
        report = "guest/daemon/start/execute-report"
        zero = "0" * 64
        for bad in ("output\t6", f"output\t06\t{D1}", f"output\t6\t{zero}", "output\t6\tbad",
                    f"output\t6\t{D1}\textra"):
            with self.subTest(bad=bad), self.assertRaisesRegex(checker.EvidenceError, "malformed output line"):
                self.verdict(change=lambda f, bad=bad: f.update(
                    {report: EXECUTE_REPORT.replace(f"output\t6\t{D1}", bad)}))

    def test_provider_death_fails_closed_on_every_unobserved_property(self):
        base = "guest/daemon/provider-death"
        report, died = f"{base}/execute-report", "0123456789abcdef0123456789abcdef"

        def edit_report(old: str, new: str):
            return lambda f: f.update({report: f[report].replace(old, new, 1)})

        zero = "0" * 64
        changes = [
            (lambda f: f.update({f"{base}/execute-status": "1\n"}), "could not observe provider death"),
            (lambda f: f.update({report: f[report] + "outcome\tCompleted\n"}), "did not bind interrupted"),
            (edit_report("execute\tprovider-died", "execute\texecuted"), "did not bind interrupted"),
            (edit_report(f"attempt\t{died}", f"attempt\t{'0' * 32}"), "did not bind interrupted"),
            (edit_report(f"agr1\t{D1}", f"agr1\t{zero}"), "did not bind interrupted"),
            (edit_report(f"agr1\t{D1}", "agr1\tnothex"), "did not bind interrupted"),
            (edit_report(f"agr1\t{D1}\n", ""), "did not bind interrupted"),
            (lambda f: f.update({f"{base}/execute-bundle/tme2": b"x"}), "emitted a terminal bundle"),
            (lambda f: f.update({
                f"{base}/runtime-log": f[f"{base}/runtime-log"].replace(
                    "code=killed, status=9/KILL", "code=exited, status=1/FAILURE")
            }), "SIGKILL exit"),
            (lambda f: f.update({f"{base}/attempt-journal": ""}), "never shows the attempt unit"),
            (lambda f: f.update({
                f"{base}/attempt-journal":
                    "[ 109.0] " + HOST + " systemd[1]: pigloros-attempt-ffffffffffffffffffffffffffffffff.service: Stopped.\n"
            }), "never shows the attempt unit"),
        ]
        for change, message in changes:
            with self.subTest(message=message), self.assertRaisesRegex(checker.EvidenceError, message):
                self.verdict(change=change)

    def test_a_provider_death_bundle_that_is_a_file_is_refused_as_evidence(self):
        root = self.evidence()
        bundle = root / "guest/daemon/provider-death/execute-bundle"
        shutil.rmtree(bundle)
        bundle.write_bytes(b"")
        with self.assertRaisesRegex(checker.EvidenceError, "emitted a terminal bundle or left no empty"):
            checker.check(root, "x86_64", CERTIFICATE, FLAKE_LOCK,
                          untrusted_certificate=UNTRUSTED, reviewer_key_id=REVIEWER)

    def test_a_stager_failure_reaches_the_error_message(self):
        base = "guest/daemon/start"
        stage_only = checker.DAEMON_STAGE_FILES | checker.DAEMON_LEFTOVER_FILES

        def stage_failed(files, status="1\n", report=""):
            for name in [n for n in files if n.startswith(f"{base}/")]:
                if name.split("/", 3)[3] not in stage_only:
                    del files[name]
            files.update({f"{base}/stage-status": status, f"{base}/stage-report": report,
                          f"{base}/stage-stderr": "stager exploded\n"})

        with self.assertRaisesRegex(checker.EvidenceError, "stager did not stage.*stager exploded"):
            self.verdict(change=stage_failed)
        staged = f"staged\t{PROVIDER_BINARY}\nunstaged\n"
        with self.assertRaisesRegex(checker.EvidenceError, "did not start and stop cleanly"):
            self.verdict(change=lambda f: stage_failed(f, "0\n", staged))

    def test_a_leaked_mount_or_a_failed_detach_fails_closed(self):
        base = "guest/daemon/start"
        for name in ("leftover-mounts", "leftover-umount-failures"):
            for content in ("/run/pigloros/sandbox/attempts/x/root erofs\n", "\n", " "):
                with self.subTest(name=name, content=content):
                    with self.assertRaisesRegex(checker.EvidenceError, f"left mounts behind \\({name}\\)"):
                        self.verdict(change=lambda f, n=name, c=content: f.update({f"{base}/{n}": c}))

    def test_the_attempt_unit_line_may_follow_other_lines_of_the_journal(self):
        noise = f"[ 109.0] {HOST} systemd[1]: Started something.service.\n"
        journal = noise + ATTEMPT_JOURNAL + noise
        self.assertEqual(
            self.verdict(change=lambda f: f.update({"guest/daemon/start/attempt-journal": journal}))
            ["provider_runtime"]["start"]["execution"]["outcome"], "Completed")

    def test_another_attempt_unit_cannot_supply_the_execute_success_line(self):
        journal = (
            f"[ 110.0] {HOST} systemd[1]: "
            "pigloros-attempt-ffffffffffffffffffffffffffffffff.service: Deactivated successfully.\n"
        )
        with self.assertRaisesRegex(checker.EvidenceError, "no Deactivated successfully line"):
            self.verdict(change=lambda f: f.update({"guest/daemon/start/attempt-journal": journal}))

    def test_a_failed_execute_quotes_the_failed_reconciliation_line(self):
        base = "guest/daemon/start"
        line = "pos-sandboxd: restart reconciliation failed: restart reconciliation deadline elapsed"

        def refuse(files, log):
            files[f"{base}/execute-status"] = "1\n"
            files[f"{base}/runtime-log"] += log

        with self.assertRaisesRegex(checker.EvidenceError, f"runtime log: '{line}'"):
            self.verdict(change=lambda files: refuse(files, f"{line}\n"))
        with self.assertRaisesRegex(checker.EvidenceError, "did not execute") as caught:
            self.verdict(change=lambda files: refuse(files, ""))
        self.assertNotIn("runtime log", str(caught.exception))
        # A long cause chain is cut at its end, keeping the error itself.
        with self.assertRaisesRegex(checker.EvidenceError, f"runtime log: '{line}: a") as caught:
            self.verdict(change=lambda files: refuse(files, f"{line}: {'a' * 500}: last\n"))
        self.assertNotIn("last", str(caught.exception))

    def test_a_timing_line_is_not_a_stop_failure(self):
        path = "guest/daemon/start/runtime-log"
        line = (f"[ 105.0] {HOST} ab[412]: pos-sandboxd: timing: egress probe connect"
                " took 5000 ms: connection timed out\n")
        self.verdict(change=lambda files: files.update({path: files[path] + line}))
        # Any other line of the runtime's own still counts.
        other = line.replace("timing: ", "")
        with self.assertRaisesRegex(checker.EvidenceError, "Result=success"):
            self.verdict(change=lambda files: files.update({path: files[path] + other}))

    def test_execute_fabrication_fails_closed(self):
        base = "guest/daemon/start"
        report, journal = f"{base}/execute-report", f"{base}/attempt-journal"

        def edit(old: str, new: str):
            return lambda f: f.update({report: EXECUTE_REPORT.replace(old, new, 1)})

        zero = "0" * 64
        changes = [
            (lambda f: f.pop(report), "malformed daemon record start"),
            (lambda f: f.pop(journal), "malformed daemon record start"),
            (lambda f: f.update({f"{base}/execute-status": "1\n"}), "did not execute"),
            (lambda f: f.update({report: "execute\trefused\tSandboxUnavailable\n"}), "did not execute"),
            (lambda f: f.update({report: ""}), "did not execute"),
            (lambda f: f.update({report: EXECUTE_REPORT + "\n"}), "malformed line"),
            (edit("outcome\tCompleted", "outcome\tCancelled"), "not Completed"),
            (edit("outcome\tCompleted\n", ""), "not Completed"),
            (edit("outcome\tCompleted", "outcome\tCompleted\textra"), "not Completed"),
            (edit("attempt\t0123456789abcdef0123456789abcdef", "attempt\tbad"),
             "malformed attempt identity"),
            (edit("attempt\t0123456789abcdef0123456789abcdef\n", ""), "no valid attempt identity"),
            (edit("ready1\tpresent", "ready1\tabsent"), "no ready1"),
            (edit("release1\tpresent", "release1\tabsent"), "no release1"),
            (edit("release1\tpresent\n", ""), "no release1"),
            *[(edit(f"{key}\t{digest}", f"{key}\t{bad}"), f"no nonzero digest for {key}")
              for key, digest in (("rqe1", D1), ("koe1", D2), ("termination", D3), ("agr1", D1))
              for bad in (zero, "x", D1[:-1], "A" * 64)],
            *[(edit(f"raw\t{key}\t{digest}", f"raw\t{key}\t{zero}"), f"no nonzero digest for raw {key}")
              for key, digest in (("agr1", D2), ("spr1", D3), ("spy1", D1))],
            (edit("raw\tspy1\t" + D1 + "\n", ""), "no nonzero digest for raw spy1"),
            (edit(f"raw\tsau1\t0\t{D2}\nraw\tsau1\t1\t{D3}\n", ""), "no SAU1 record"),
            (edit(f"raw\tsau1\t0\t{D2}", f"raw\tsau1\tbad\t{D2}"), "unknown key"),
            (edit(f"raw\tsau1\t0\t{D2}", f"raw\tsau1\t0\t{zero}"), "no nonzero digest for raw sau1 0"),
            (edit("events\t11,12\n", ""), "invalid lifecycle events"),
            (edit("events\t11,12", "events\t"), "invalid lifecycle events"),
            (edit("events\t11,12", "events\t11,12\textra"), "invalid lifecycle events"),
            (edit("events\t11,12", "events\tgarbage"), "invalid lifecycle events"),
            (edit("events\t11,12", "events\t12,11"), "invalid lifecycle events"),
            (edit(f"raw\tsau1\t1\t{D3}\n", ""), "one raw SAU1 record per event"),
            (edit(f"raw\tsau1\t1\t{D3}", f"raw\tsau1\t1\t{D3}\nraw\tsau1\t2\t{D1}"),
             "one raw SAU1 record per event"),
            (edit(f"output\t6\t{D1}\n", ""), "no nonempty output"),
            (edit(f"output\t6\t{D1}", f"output\t0\t{D1}"), "no nonempty output"),
            (edit("bundle\tverified\n", ""), "did not verify the terminal bundle"),
            (lambda f: f.pop(f"{base}/execute-bundle/tme2"), "execute bundle is incomplete"),
            (lambda f: f.update({f"{base}/execute-bundle/tme2": b"tampered"}), "differs from the guest verifier's record"),
            # An `agr1` line is not satisfied by `raw agr1` alone, nor the other way round.
            (edit(f"agr1\t{D1}\nraw", "raw"), "no nonzero digest for agr1"),
            (lambda f: f.update({report: EXECUTE_REPORT + "outcome\tCompleted\n"}), "malformed or repeated"),
            (lambda f: f.update({report: EXECUTE_REPORT + "execute\texecuted\n"}), "malformed or repeated"),
            # A digest line holds exactly one digest, matched whole.
            (edit(f"rqe1\t{D1}", f"rqe1\t{D1}\t{D1}"), "no nonzero digest for rqe1"),
            (edit(f"koe1\t{D2}", f"koe1\tx{D2}"), "no nonzero digest for koe1"),
            (edit(f"koe1\t{D2}", f"koe1\t{D2}0"), "no nonzero digest for koe1"),
            (edit(f"koe1\t{D2}", f"koe1\t{D2}\n"), "malformed line"),
            (lambda f: f.update({report: EXECUTE_REPORT + "stray\n"}), "malformed or repeated"),
            (lambda f: f.update({report: EXECUTE_REPORT + "mystery\tvalue\n"}),
             "unknown key"),
            (lambda f: f.update({report: EXECUTE_REPORT + "raw\tmystery\t" + D1 + "\n"}),
             "unknown key"),
            (lambda f: f.update({report: EXECUTE_REPORT + "output\t0\tbad\n"}),
             "malformed or repeated line"),
            (lambda f: f.update({
                report: EXECUTE_REPORT.replace("raw\tsau1\t1\t" + D3, "raw\tsau1\t2\t" + D3)
            }), "one raw SAU1 record per event"),
            (lambda f: f.update({journal: ""}), "no Deactivated successfully"),
            (lambda f: f.update({journal: DEACTIVATED}), "no Deactivated successfully"),
            (lambda f: f.update({
                journal: f"[ 110.0] {HOST} systemd[1]: systemd-sysctl.service: Deactivated successfully.\n"
            }), "no Deactivated successfully"),
            (lambda f: f.update({journal: ATTEMPT_JOURNAL.replace("successfully", "with result")}),
             "no Deactivated successfully"),
            (lambda f: f.update({journal: ATTEMPT_JOURNAL.replace("systemd[1]", "other[7]")}),
             "no Deactivated successfully"),
            (lambda f: f.update({journal: ATTEMPT_JOURNAL.replace("systemd[1]", "systemd[2]")}),
             "no Deactivated successfully"),
            (lambda f: f.update({journal: ATTEMPT_JOURNAL.replace("successfully.", "successfully.x")}),
             "no Deactivated successfully"),
            (lambda f: f.update({journal: ATTEMPT_JOURNAL.replace("successfully.", "successfully")}),
             "no Deactivated successfully"),
        ]
        for change, message in changes:
            with self.subTest(message=message):
                with self.assertRaisesRegex(checker.EvidenceError, re.escape(message)):
                    self.verdict(change=change)

    def test_provider_runtime_fabrication_fails_closed(self):
        base = "guest/daemon/start"
        properties = f"{base}/runtime-properties"
        changes = [
            (lambda f: f.pop(f"{base}/runtime-log"), "malformed daemon record start"),
            (lambda f: f.pop(f"{base}/start-stderr"), "malformed daemon record start"),
            (lambda f: f.update({f"{base}/extra": ""}), "unexpected"),
            (lambda f: f.update({"guest/daemon/other/x": ""}), "does not hold exactly"),
            (lambda f: f.update({f"{base}/stage-status": "1\n"}), "did not stage and unstage"),
            (lambda f: f.update({f"{base}/stage-report": "staged\t/tmp/x\nunstaged\n"}), "did not stage"),
            (lambda f: f.update({f"{base}/stage-report": f"staged\t{PROVIDER_BINARY}\n"}), "did not stage"),
            (lambda f: f.update({f"{base}/stage-report": ""}), "did not stage"),
            (lambda f: f.update({f"{base}/start-status": "1\n", f"{base}/start-stderr": "Job failed\n"}),
             "start stderr: 'Job failed'"),
            (lambda f: f.update({f"{base}/stop-status": "1\n"}), "did not start and stop cleanly"),
            # The executable that stands in for the provider.
            (lambda f: f.update({f"{base}/runtime-exe": "/nix/store/x-other\n"}), "not the staged provider binary"),
            # The runtime refuses step 7 below 1 (R14 N12): only a start at 1 or more counts.
            *[(lambda f, value=value: f.update({f"{base}/fb-tunnels-sysctl": value}),
               "below the 1 that the provider requires")
              for value in ("0\n", "x\n", "\n", "-1\n", "\u0661\n", "1" * 5000 + "\n", "1" * 10 + "\n")],
            (lambda f: f.update({f"{base}/launcher-sha256": "nothing\n"}), "launcher digest line is malformed"),
            # One case per sub-check of the digest line (the rest of the line stays valid).
            *[(lambda f, line=line: f.update({f"{base}/launcher-sha256": line + "\n"}),
               "launcher digest line is malformed")
              for line in (
                  "c" * 63 + "  /nix/store/" + "a" * 32 + "-pos-sandboxd/bin/pos-sandboxd",
                  "c" * 65 + "  /nix/store/" + "a" * 32 + "-pos-sandboxd/bin/pos-sandboxd",
                  "g" * 64 + "  /nix/store/" + "a" * 32 + "-pos-sandboxd/bin/pos-sandboxd",
                  "C" * 64 + "  /nix/store/" + "a" * 32 + "-pos-sandboxd/bin/pos-sandboxd",
                  LAUNCHER_DIGEST + "  /tmp/pos-sandboxd",
                  LAUNCHER_DIGEST + "  nix/store/" + "a" * 32 + "-pos-sandboxd/bin/pos-sandboxd",
                  LAUNCHER_DIGEST + "  /nix/store/" + "a" * 32 + "-pos-sandboxd/bin/pos-sandboxd  x",
                  LAUNCHER_DIGEST + " /nix/store/" + "a" * 32 + "-pos-sandboxd/bin/pos-sandboxd",
                  # A bare digest has one field; the path must start with /nix/store/ exactly.
                  LAUNCHER_DIGEST,
                  LAUNCHER_DIGEST + "  /nix/other/" + "a" * 32 + "-pos-sandboxd/bin/pos-sandboxd",
                  LAUNCHER_DIGEST + "  /nix/storefoo/" + "a" * 32 + "-pos-sandboxd/bin/pos-sandboxd",
                  LAUNCHER_DIGEST + "  /tmp/nix/store/" + "a" * 32 + "-pos-sandboxd/bin/pos-sandboxd")],
            # The ELF Type line: only an executable or a position-independent executable passes.
            (lambda f: f.update({f"{base}/launcher-program-headers": LAUNCHER_HEADERS.replace(
                "EXEC (Executable file)", "REL (Relocatable file)")}),
             "not a loadable statically linked"),
            (lambda f: f.update({f"{base}/launcher-program-headers": LAUNCHER_HEADERS.replace(
                "  Type:                              EXEC (Executable file)\n", "")}),
             "not a loadable statically linked"),
            (lambda f: f.update({f"{base}/launcher-program-headers": LAUNCHER_HEADERS.replace(
                "EXEC (Executable file)", "CORE (Core file)")}),
             "not a loadable statically linked"),
            # The Type value must be exactly EXEC or DYN followed by its description, and the
            # line must start with `Type:`.
            (lambda f: f.update({f"{base}/launcher-program-headers": LAUNCHER_HEADERS.replace(
                "EXEC (Executable file)", "NONE (None)")}),
             "not a loadable statically linked"),
            (lambda f: f.update({f"{base}/launcher-program-headers": LAUNCHER_HEADERS.replace(
                "EXEC (Executable file)", "EXECUTABLE (Executable file)")}),
             "not a loadable statically linked"),
            (lambda f: f.update({f"{base}/launcher-program-headers": LAUNCHER_HEADERS.replace(
                "EXEC (Executable file)", "DYNAMIC (Shared object file)")}),
             "not a loadable statically linked"),
            (lambda f: f.update({f"{base}/launcher-program-headers": LAUNCHER_HEADERS.replace(
                "  Type:  ", "  Machine type: Type:  ")}),
             "not a loadable statically linked"),
            (lambda f: f.update({f"{base}/launcher-program-headers": LAUNCHER_HEADERS + "  INTERP  0x0\n"}),
             "not a loadable statically linked"),
            (lambda f: f.update({f"{base}/launcher-program-headers": LAUNCHER_HEADERS.replace("LOAD", "NOTE")}),
             "not a loadable statically linked"),
            # DOWNLOAD is not a LOAD segment, and a dynamic section that NEEDs a library is not static.
            (lambda f: f.update({f"{base}/launcher-program-headers": LAUNCHER_HEADERS.replace("LOAD", "DOWNLOAD")}),
             "not a loadable statically linked"),
            (lambda f: f.update({f"{base}/launcher-program-headers": LAUNCHER_HEADERS
                                 + " 0x0001 (NEEDED)  Shared library: [libc.so.6]\n"}),
             "not a loadable statically linked"),
            # The installed copy must be the launcher, byte for byte.
            (lambda f: f.update({f"{base}/provider-sha256": f"{'d' * 64}  {PROVIDER_BINARY}\n"}),
             "installed provider executable is not the launcher"),
            (lambda f: f.update({f"{base}/provider-sha256": f"{LAUNCHER_DIGEST}  /tmp/other\n"}),
             "installed provider executable is not the launcher"),
            # A well-formed path of another installed object, and a malformed line, are refused.
            (lambda f: f.update({f"{base}/provider-sha256":
                                 f"{LAUNCHER_DIGEST}  /var/lib/pigloros/sandbox/providers/{'cd' * 32}\n"}),
             "installed provider executable is not the launcher"),
            (lambda f: f.update({f"{base}/provider-sha256": "nothing\n"}),
             "installed provider executable is not the launcher"),
            (lambda f: f.update({f"{base}/provider-sha256": LAUNCHER_DIGEST + "\n"}),
             "installed provider executable is not the launcher"),
            (lambda f: f.update({f"{base}/provider-sha256": f"{LAUNCHER_DIGEST}  {PROVIDER_BINARY}  x\n"}),
             "installed provider executable is not the launcher"),
            # How it stopped: the unit is collected, so the journal carries the Result. One
            # marker per case, each on a line that would otherwise be a good stop.
            *[(lambda f, marker=marker: f.update({f"{base}/runtime-log": RUNTIME_LOG + marker + "\n"}),
               "Result=success")
              for marker in ("systemd[1]: piglor-sandbox-runtime.service: Failed with result 'exit-code'.",
                             "systemd[1]: piglor-sandbox-runtime.service: Main process exited, killed with SIGKILL",
                             "systemd[1]: piglor-sandbox-runtime.service: Stopping timed out. Terminating.",
                             "systemd[1]: piglor-sandbox-runtime.service: Killing process 412 (pos-sandboxd)")],
            (lambda f: f.update({f"{base}/runtime-log": RUNTIME_LOG.replace("Deactivated successfully.", "Stopped.")}),
             "no Stopping and Deactivated"),
            # Only PID 1's line counts: not the daemon's own, not another unit's, not a stale one.
            (lambda f: f.update({f"{base}/runtime-log": RUNTIME_LOG.replace(
                f"{HOST} systemd[1]: piglor-sandbox-runtime.service:",
                f"{HOST} piglor-sandbox-runtime[412]: Deactivated successfully.\n[ 0.0] x y:")}),
             "no Stopping and Deactivated"),
            (lambda f: f.update({f"{base}/runtime-log": RUNTIME_LOG.replace(
                "piglor-sandbox-runtime.service: Deactivated", "other.service: Deactivated")}),
             "no Stopping and Deactivated"),
            (lambda f: f.update({f"{base}/runtime-log": DEACTIVATED + RUNTIME_LOG.replace(DEACTIVATED, "")}),
             "no Stopping and Deactivated"),
            (lambda f: f.update({f"{base}/runtime-log": RUNTIME_LOG.replace(STOPPING, "")}),
             "no Stopping and Deactivated"),
            # Each anchor of RUNTIME_STOPPED, one case per mutant: the Stopping line must start a
            # journal line (the leading ^); the Deactivated line must start one (text before its
            # `[` on the same line, such as a daemon writing a copy, does not count) and end its
            # line (the trailing $); and both lines are PID 1's, so `systemd[1]` is exact.
            (lambda f: f.update({f"{base}/runtime-log": RUNTIME_LOG.replace(
                DEACTIVATED, "daemon wrote: " + DEACTIVATED)}),
             "no Stopping and Deactivated"),
            (lambda f: f.update({f"{base}/runtime-log": RUNTIME_LOG.replace(
                "systemd[1]: Stopping", "systemd[412]: Stopping")}),
             "no Stopping and Deactivated"),
            (lambda f: f.update({f"{base}/runtime-log": RUNTIME_LOG.replace(
                "systemd[1]: piglor-sandbox-runtime.service: Deactivated",
                "systemd[412]: piglor-sandbox-runtime.service: Deactivated")}),
             "no Stopping and Deactivated"),
            (lambda f: f.update({f"{base}/runtime-log": RUNTIME_LOG.replace(
                "Deactivated successfully.\n", "Deactivated successfully. (copied)\n")}),
             "no Stopping and Deactivated"),
            (lambda f: f.update({f"{base}/runtime-log": RUNTIME_LOG.replace(
                STOPPING, "x " + STOPPING)}),
             "no Stopping and Deactivated"),
            # Socket and directory modes (R11 5.2 O9).
            (lambda f: f.update({f"{base}/runtime-tree": RUNTIME_TREE.replace("provider-execute.sock\ts\t600", "provider-execute.sock\ts\t777")}),
             "provider-execute.sock has mode 777"),
            (lambda f: f.update({f"{base}/runtime-tree": RUNTIME_TREE.replace("sandbox/staging\td\t700", "sandbox/staging\td\t755")}),
             "directories .*staging.* are not mode 700"),
            (lambda f: f.update({f"{base}/runtime-tree": "\td\t700\nprovider-execute.sock\ts\t600\n"}),
             "no socket at /run/pigloros/provider-control.sock"),
            (lambda f: f.update({f"{base}/runtime-tree": "provider-execute.sock\tf\t600\n"
                                                         "provider-control.sock\ts\t600\n"}),
             "no socket at /run/pigloros/provider-execute.sock"),
            # ExecStart: the path clause must be the binary as well as argv[0].
            (lambda f: f.update({properties: runtime_properties(ExecStart=RUNTIME_PROPERTY_ROWS["ExecStart"].replace(
                f"path={PROVIDER_BINARY} ;", "path=/nix/store/x-other ;"))}), "does not run"),
            (lambda f: f.update({properties: runtime_properties(MainPID="0")}), "does not run"),
            (lambda f: f.update({properties: runtime_properties(ExecStart=RUNTIME_PROPERTY_ROWS["ExecStart"].replace(
                "ignore_errors=no", "ignore_errors=yes"))}), "does not run"),
            (lambda f: f.update({properties: runtime_properties(
                ExecStart=RUNTIME_PROPERTY_ROWS["ExecStart"] + " { path=/bin/true ; argv[]=/bin/true ; "
                                                               "ignore_errors=no ; }")}), "does not run"),
            (lambda f: f.update({properties: runtime_properties(ExecStart=RUNTIME_PROPERTY_ROWS["ExecStart"].replace(
                " provider-runtime ;", " recovery-peer ;"))}), "does not run"),
            (lambda f: f.update({properties: RUNTIME_PROPERTIES + "Id=again\n"}), "malformed"),
            # Properties R11 5.2 does not allow, or an environment of any kind.
            *[(lambda f, key=key: f.update({properties: RUNTIME_PROPERTIES + f"{key}=something\n"}), key)
              for key in checker.EMPTY_UNIT_PROPERTIES],
            # The credential lists are read over the bus: all five must be there and empty.
            *[(lambda f, key=key: f.update({f"{base}/runtime-credentials": runtime_credentials(
                **{key: [["name", [1, 2, 3]]]})}), f"has credentials: \\['{key}'\\]")
              for key in checker.CREDENTIAL_PROPERTIES],
            (lambda f: f.update({f"{base}/runtime-credentials": ""}), "credential properties are \\[\\]"),
            (lambda f: f.update({f"{base}/runtime-credentials":
                                 "".join(RUNTIME_CREDENTIALS.splitlines(True)[1:])}),
             "credential properties are"),
            (lambda f: f.update({f"{base}/runtime-credentials": RUNTIME_CREDENTIALS + RUNTIME_CREDENTIALS.splitlines(True)[0]}),
             "credential line is malformed"),
            (lambda f: f.update({f"{base}/runtime-credentials": RUNTIME_CREDENTIALS + "Other\t{\"data\":[]}\n"}),
             "credential properties are"),
            (lambda f: f.update({f"{base}/runtime-credentials": "SetCredential\t[unprintable]\n"}),
             "credential line is malformed"),
            (lambda f: f.update({f"{base}/runtime-credentials": "SetCredential no tab\n"}),
             "credential line is malformed"),
            # A busctl that failed leaves the name and a tab and no JSON: refused, naming the line.
            (lambda f: f.update({f"{base}/runtime-credentials": RUNTIME_CREDENTIALS.replace(
                'LoadCredential\t{"type":"a(ss)","data":[]}', "LoadCredential\t", 1)}),
             r"credential line is malformed or of the wrong type: 'LoadCredential\\t'"),
            # Each property carries its own D-Bus type.
            *[(lambda f, key=key, kind=kind, wrong=wrong: f.update({f"{base}/runtime-credentials": RUNTIME_CREDENTIALS.replace(
                f'{key}\t{{"type":"{kind}"', f'{key}\t{{"type":"{wrong}"', 1)}), "wrong type")
              for key, kind in checker.CREDENTIAL_PROPERTIES.items()
              for wrong in ("s", "a(sv)", "as" if kind != "as" else "a(say)")],
            (lambda f: f.update({f"{base}/runtime-credentials": RUNTIME_CREDENTIALS.replace(
                '"type":"a(say)",', "", 1)}),
             "wrong type"),
            (lambda f: f.update({f"{base}/runtime-credentials": RUNTIME_CREDENTIALS.replace(
                '"data":[]', '"data":"x"', 1)}),
             "credential line is malformed"),
            (lambda f: f.update({properties: runtime_properties(Environment=None)}), "Environment=None"),
            (lambda f: f.update({properties: runtime_properties(PassEnvironment=None)}), "PassEnvironment=None"),
        ]
        # One mutation per required property: a wrong value for each row of the table.
        wrong = {"Id": "other.service", "ActiveState": "failed", "SubState": "dead", "Type": "exec",
                 "NotifyAccess": "all", "ExitType": "cgroup", "KillMode": "process", "Restart": "always",
                 "CollectMode": "inactive", "UMask": "0022", "StandardInput": "tty",
                 "TimeoutStartUSec": "infinity", "RuntimeMaxUSec": "5s", "Environment": "SECRET=1",
                 "PassEnvironment": "HOME"}
        for key, value in wrong.items():
            changes.append((lambda f, key=key, value=value: f.update({properties: runtime_properties(**{key: value})}),
                            f"{key}={value!r}"))
        for change, message in changes:
            with self.subTest(change=change, message=message), self.assertRaisesRegex(checker.EvidenceError, message):
                self.verdict(change=change)

    def test_the_runtime_may_start_at_one_or_more(self):
        base = "guest/daemon/start"
        for value in ("1\n", "2\n"):
            with self.subTest(value=value):
                self.verdict(change=lambda f, v=value: f.update({f"{base}/fb-tunnels-sysctl": v}))

    def test_a_static_executable_or_a_static_pie_is_a_launcher(self):
        base = "guest/daemon/start"
        for kind in ("EXEC (Executable file)", "DYN (Position-Independent Executable file)",
                     "DYN (Shared object file)"):
            headers = LAUNCHER_HEADERS.replace("EXEC (Executable file)", kind)
            with self.subTest(kind=kind):
                self.verdict(change=lambda f, h=headers: f.update({f"{base}/launcher-program-headers": h}))

    def test_only_the_interp_segment_type_makes_the_launcher_dynamic(self):
        base = "guest/daemon/start"
        # A word that merely contains INTERP is not the program interpreter segment.
        accepted = LAUNCHER_HEADERS + "  NOTE           0x0 NOTINTERP INTERPOSED-COMMENT\n"
        self.verdict(change=lambda f: f.update({f"{base}/launcher-program-headers": accepted}))
        with self.assertRaisesRegex(checker.EvidenceError, "not a loadable statically linked"):
            self.verdict(change=lambda f: f.update(
                {f"{base}/launcher-program-headers": LAUNCHER_HEADERS + "  INTERP         0x0\n"}))

    def test_a_failed_probe_explains_itself(self):
        """The first QEMU run failed with no probe files: the error must carry the unit's stderr."""
        def failed(files):
            for name in checker.NETWORK_PROBE_FILES:
                files.pop(f"guest/network/fb-0/{name}")
            files["guest/network/fb-0/status"] = "1\n"
            files["guest/network/fb-0/stderr"] = "Failed to find executable bash\n"
        with self.assertRaisesRegex(checker.EvidenceError,
                                    r"status 1\); stderr: 'Failed to find executable bash'; "
                                    r"probe files written: \[\]"):
            self.verdict(change=failed)

        # A failed `ip` leaves the files it had created: the case is still judged by its
        # status and stderr first, and says which probe files exist.
        def partial(files):
            for name in ("addrs", "routes4", "routes6"):
                files.pop(f"guest/network/fb-1/{name}")
            files["guest/network/fb-1/status"] = "2\n"
            files["guest/network/fb-1/stderr"] = "  RTNETLINK answers: Operation not permitted \n"
        with self.assertRaisesRegex(checker.EvidenceError,
                                    r"status 2\); stderr: 'RTNETLINK answers: Operation not permitted'; "
                                    r"probe files written: \['links', 'netns'\]"):
            self.verdict(change=partial)

        def silent(files):
            for name in checker.NETWORK_PROBE_FILES:
                files.pop(f"guest/network/fb-1/{name}")
        with self.assertRaisesRegex(checker.EvidenceError, r"completed but wrote only \[\]"):
            self.verdict(change=silent)

        def incomplete(files):
            files.pop("guest/network/fb-1/routes6")
        with self.assertRaisesRegex(checker.EvidenceError, r"completed but wrote only \['addrs', 'links'"):
            self.verdict(change=incomplete)
        with self.assertRaisesRegex(checker.EvidenceError, "wrote to stderr: 'warning'"):
            self.verdict(change=lambda f: f.update({"guest/network/fb-2/stderr": "warning\n"}))
        # ASCII whitespace alone is no output, but other Unicode whitespace is output.
        self.verdict(change=lambda f: f.update({"guest/network/fb-2/stderr": " \t\r\n"}))
        for text in ("\u00a0", "\u001c", "\u001f", "\u2028", "\u3000"):
            with self.subTest(stderr=text), self.assertRaisesRegex(checker.EvidenceError, "wrote to stderr"):
                self.verdict(change=lambda f, text=text: f.update({"guest/network/fb-2/stderr": text + "\n"}))
        # A failure that systemd-run logged only to the journal leaves stderr empty; say so.
        def logged_only(files):
            for name in checker.NETWORK_PROBE_FILES:
                files.pop(f"guest/network/fb-1/{name}")
            files["guest/network/fb-1/status"] = "1\n"
            files["guest/network/fb-1/stderr"] = ""
        with self.assertRaisesRegex(checker.EvidenceError,
                                    r"stderr: '' \(empty: systemd-run printed nothing\); "
                                    r"probe files written: \[\]; "
                                    r"look in guest/network/fb-1/journal"):
            self.verdict(change=logged_only)
        # A record with a missing run file or an unexpected file is named precisely, with the
        # probe files that exist.
        with self.assertRaisesRegex(
                checker.EvidenceError,
                r"malformed network record fb-1: missing \['journal'\], unexpected \[\], "
                r"probe files \['addrs', 'links', 'netns', 'routes4', 'routes6'\]"):
            self.verdict(change=lambda f: f.pop("guest/network/fb-1/journal"))
        with self.assertRaisesRegex(checker.EvidenceError, r"unexpected \['extra'\]"):
            self.verdict(change=lambda f: f.update({"guest/network/fb-1/extra": ""}))

    def test_private_network_fabrication_fails_closed(self):
        base = "guest/network"
        changes = [
            (lambda f: f.pop(f"{base}/modules"), "does not hold exactly"),
            (lambda f: f.update({f"{base}/extra": ""}), "does not hold exactly"),
            (lambda f: f.pop(f"{base}/fb-1/routes6"), "completed but wrote only"),
            (lambda f: f.update({f"{base}/boot-sysctl": "x\n"}), "does not boot"),
            (lambda f: f.update({f"{base}/boot-sysctl": "0\n"}), "does not boot"),
            (lambda f: f.update({f"{base}/boot-sysctl": "2\n"}), "does not boot"),
            (lambda f: f.update({f"{base}/boot-sysctl": "7\n"}), "does not boot"),
            # The modules, and the control: value 0 must show the host's fallback devices.
            (lambda f: f.update({f"{base}/modules": ""}), "tunnel modules are not loaded"),
            (lambda f: f.update({f"{base}/modules": MODULES.replace("ip_gre", "ip_gre2")}),
             "tunnel modules are not loaded"),
            (lambda f: f.update({f"{base}/init-links": LINK_LO}), "no fallback tunnel device"),
            (lambda f: f.update({f"{base}/init-links": LINK_LO + LINK_TUNL}), "no fallback tunnel device"),
            (lambda f: f.update({f"{base}/fb-0/links": LINK_LO}), "lacks the host's fallback"),
            (lambda f: f.update({f"{base}/fb-0/links": LINK_LO + LINK_TUNL}), "lacks the host's fallback"),
            (lambda f: f.update({f"{base}/fb-0/links": LINK_LO + FALLBACKS + link(6, "evil0", "ipip")}),
             "lacks the host's fallback"),
            (lambda f: f.update({f"{base}/fb-1/links": LINK_LO + LINK_TUNL}), "more than lo"),
            (lambda f: f.update({f"{base}/fb-2/links": LINK_TUNL}), "lacks exactly one lo"),
            (lambda f: f.update({f"{base}/fb-1/links": LINK_LO + LINK_LO}), "lacks exactly one lo"),
            (lambda f: f.update({f"{base}/fb-1/links": "garbage\n"}), "malformed"),
            (lambda f: f.update({f"{base}/fb-1/sysctl": "0\n"}), "did not run with"),
            (lambda f: f.update({f"{base}/fb-1/status": "1\n"}), "did not complete"),
            (lambda f: f.update({f"{base}/fb-1/netns": INIT_NETNS + "\n"}), "network namespace of its own"),
            (lambda f: f.update({f"{base}/fb-1/netns": "net:[x]\n"}), "network namespace of its own"),
            (lambda f: f.update({f"{base}/fb-1/addrs": ADDRESSES.split("\n")[0] + "\n"}), "lacks exactly one lo"),
            (lambda f: f.update({f"{base}/fb-1/addrs": ADDRESSES + "2: eth0    inet 10.0.0.2/24 scope global eth0\n"}),
             "more than lo"),
            (lambda f: f.update({f"{base}/fb-1/addrs": "1: lo\n"}), "malformed"),
            # Routes: empty, off lo, via a gateway, outside the allowlist.
            (lambda f: f.update({f"{base}/fb-1/routes4": ""}), "lacks the loopback host route"),
            (lambda f: f.update({f"{base}/fb-2/routes6": ""}), "lacks the loopback host route"),
            (lambda f: f.update({f"{base}/fb-1/routes4": "\n"}), "blank line"),
            (lambda f: f.update({f"{base}/fb-1/routes4": ROUTES4 + "default via 10.0.0.1 dev eth0\n"}),
             "other than the loopback's own"),
            (lambda f: f.update({f"{base}/fb-1/routes4": ROUTES4 + "local 127.0.0.0/8 via 127.0.0.2 dev lo table local\n"}),
             "other than the loopback's own"),
            (lambda f: f.update({f"{base}/fb-1/routes4": ROUTES4 + "local 10.0.0.0/8 dev lo table local\n"}),
             "other than the loopback's own"),
            (lambda f: f.update({f"{base}/fb-1/routes4": ROUTES4 + "127.0.0.0/8 dev lo\n"}),
             "other than the loopback's own"),
            (lambda f: f.update({f"{base}/fb-1/routes4": ROUTES4 + "unreachable 127.0.0.1 dev lo table local\n"}),
             "other than the loopback's own"),
            (lambda f: f.update({f"{base}/fb-1/routes4": "broadcast 127.255.255.255 dev lo table local\n"}),
             "lacks the loopback host route"),
            (lambda f: f.update({f"{base}/fb-2/routes6": "local ::1 dev eth0 table local\n"}),
             "other than the loopback's own"),
            (lambda f: f.update({f"{base}/fb-2/routes6": "local ::1 dev\n"}), "other than the loopback's own"),
            (lambda f: f.update({f"{base}/fb-2/routes6": ROUTES6 + "fe80::/64 dev lo proto kernel\n"}),
             "other than the loopback's own"),
            (lambda f: f.update({f"{base}/fb-2/routes6": ROUTES6 + "default via fe80::1 dev lo\n"}),
             "other than the loopback's own"),
            # An unkinded ::1 route in the local table is refused: the kernel
            # always prints `local` for that table, so it is not what it printed.
            (lambda f: f.update({f"{base}/fb-2/routes6": ROUTES6 + "::1 dev lo table local\n"}),
             "other than the loopback's own"),
            (lambda f: f.update({f"{base}/fb-2/routes6": ROUTES6 + "local ::1 dev lo table main\n"}),
             "other than the loopback's own"),
            # Fields beyond the first dev and table: a second device or table,
            # a gateway, a nexthop id, encapsulation, a global scope or source.
            *[(lambda f, tail=tail: f.update(
                {f"{base}/fb-1/routes6": ROUTES6 + "local ::1 dev lo table local " + tail + "\n"}),
               "other than the loopback's own")
              for tail in ("dev eth0", "table main", "gateway fe80::1", "nhid 5", "encap ip id 1",
                           "src 2001:db8::1", "scope global", "proto bgp", "metric x", "linkdown extra", "dev",
                           # A repeated flag; a non-ASCII digit; an unbounded metric; the IPv4
                           # loopback as an IPv6 source; an allowed value on the wrong key.
                           "linkdown linkdown", "metric ٧", "metric " + "1" * 11, "src 127.0.0.1",
                           "dev local", "table lo", "scope table", "pref kernel")],
            (lambda f: f.update({f"{base}/fb-1/routes4": ROUTES4 + "local 127.0.0.0/8 dev lo table local src ::1\n"}),
             "other than the loopback's own"),
            (lambda f: f.update(
                {f"{base}/fb-1/routes4": ROUTES4 + "local 127.0.0.0/8 dev lo table local metric 0 metric 1\n"}),
             "other than the loopback's own"),
            (lambda f: f.update(
                {f"{base}/fb-1/routes4": ROUTES4 + "local 127.0.0.0/8 dev lo table local src 10.0.0.1\n"}),
             "other than the loopback's own"),
            (lambda f: f.update({f"{base}/fb-2/routes6": "multicast ff00::/8 dev lo table local\n"}),
             "lacks the loopback host route"),
        ]
        for change, message in changes:
            with self.subTest(change=change), self.assertRaisesRegex(checker.EvidenceError, message):
                self.verdict(change=change)

    def test_cli_writes_one_verdict_and_refuses_bad_input(self):
        root = self.evidence()
        verdict = self.base / "verdict.json"
        command = [sys.executable, str(pathlib.Path(checker.__file__)), "--architecture", "x86_64",
                   "--certificate", str(CERTIFICATE_PATH), "--untrusted-certificate", str(UNTRUSTED_PATH),
                   "--flake-lock", str(FLAKE_LOCK_PATH), "--reviewer-key-id", REVIEWER,
                   "--verdict", str(verdict), str(root)]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(verdict.read_text())["architecture"], "x86_64")
        self.assertEqual(checker.main(command[2:]), 1)  # the verdict already exists
        for arguments in (
            ["--architecture", "riscv64"],
            ["--certificate", str(root / "missing.pem")],
            ["--untrusted-certificate", str(CERTIFICATE_PATH)],
            ["--flake-lock", str(CERTIFICATE_PATH)],
            ["--reviewer-key-id", ""],
        ):
            changed = list(command[2:])
            changed[changed.index(arguments[0]) + 1] = arguments[1]
            changed[changed.index("--verdict") + 1] = str(self.base / f"v{len(arguments[1])}.json")
            with self.subTest(arguments=arguments):
                self.assertEqual(checker.main(changed), 1)


if __name__ == "__main__":
    unittest.main()
