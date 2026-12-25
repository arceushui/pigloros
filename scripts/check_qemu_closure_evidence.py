#!/usr/bin/env python3
"""Verify #444 parts (a) and (b) packaged-closure evidence from one QEMU TCG boot.

ADR-087 gate 5 (Parts A.1, C.1, C.3 and D.1) asks #444 to record, on the
packaged NixOS 26.05 closure and on both architectures:

- the package and kernel store identities of the pinned closure;
- the full .builtin_trusted_keys contents, tied to the root-hash certificate
  by its exact kernel key description: exactly one member carries it, and
  that member is `asymmetric`;
- the store kernel's compiled-in certificate list, which must be the
  committed certificate's DER byte for byte, so that the key material and
  not only its description is the certificate's;
- the three dm-verity root-hash signature keyring options;
- the kernel command line, which must pass the provider's strict
  `systemd.allow_userspace_verity=0` rule;
- every verity.d directory systemd consults;
- mountfsd's units, drop-ins and environment, without a
  SYSTEMD_MOUNTFSD_*, SYSTEMD_PROC_CMDLINE or SYSTEMD_VERITY_SHARING
  override, outside any container.

Part (b) runs the production admission, registry and activation path
(`pos-sandboxd-conformance`) against the packaged mountfsd and kernel:

- the adapter: the image's /adapter is a real, loadable static ELF
  executable of the architecture (no PT_INTERP, so it runs inside a root
  that holds nothing else, and never the 7-byte stand-in), and the signed
  positive image carries its whole 4096-byte blocks exactly once, then its
  tail, which mkfs.erofs stores inline beside the inode;
- the images: wrong-key carries the positive image's root hash and salt,
  and tampered differs from positive in exactly one root data byte;
- positive: an image signed by the trusted key mounts as read-only EROFS
  from a dm-verity device (same major:minor; mountfsd's source is the
  /proc/self/fd path of the node it opened) whose
  live table carries the image's root hash and
  salt and a non-empty root_hash_sig_key_desc, over the three loopNpK
  partitions of one loop device whose backing file resolves in the
  provider's namespace; the file reads back byte for byte; detach and
  directory removal leave no loop or dm device;
- tampered: one flipped data byte mounts, then fails its read with EIO and
  a dm-verity corruption message, and is released the same way;
- wrong-key, alone and with its certificate in /run/verity.d: mountfsd
  refuses, and no device remains;
- one raw MountImage reply carries the image's size, 512-byte sectors and
  the effective image policy root=signed:=absent, and its devices go away
  once its descriptors close. It runs first, so that its first MountImage
  also loads what mountfsd's probing needs before the timed driver cases.

scripts/qemu-closure-evidence.sh only records. This checker owns every
judgement and derives the expected key description from the certificate
itself, independently of the kernel. A published artifact can be checked
again: its checker-verdict.json and SHA256SUMS sit beside guest/ and host/,
and every file must then match SHA256SUMS. The provenance check hashes the
reviewed inputs in this checker's own checkout, so a re-check needs the
repository at the tested commit.
Usage:

  check_qemu_closure_evidence.py --architecture ARCH --certificate PEM \
      --untrusted-certificate PEM --flake-lock LOCK --verdict OUT EVIDENCE_DIR
  check_qemu_closure_evidence.py extract-certificate-list VMLINUX OUT

The second form is the producer's: it copies `system_certificate_list` out
of the store kernel's unstripped vmlinux, located through its ELF symbols,
into OUT, so that this file owns the ELF parsing too.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import pathlib
import re
import struct
import sys
from typing import NamedTuple

# Isolated mode (`python -I`) leaves the script's own directory off the path.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import generate_pmf1_golden_vectors as golden  # noqa: E402
import provider_conformance_report as pcr1  # noqa: E402
import provider_records as records  # noqa: E402


PINNED_NIXPKGS_REV = "f1e5c356f35d07e7b71a6b5e6c9338e0b029e0c0"
PINNED_NIXPKGS_URL = f"https://github.com/NixOS/nixpkgs/archive/{PINNED_NIXPKGS_REV}.tar.gz"
PINNED_NIXPKGS_NAR_HASH = "sha256-qXFIqA6FCcx7XeDzw0ZNlkDT9UiCzrNDwK8RuU8RcHM="
PINNED_NIXPKGS_LAST_MODIFIED = 1794552581
# The second nixpkgs input, used only for the host QEMU that runs the guest.
PINNED_QEMU_NIXPKGS_REV = "a349d4b3ce421fa2a68b233bf13609665ebf0884"
PINNED_QEMU_NIXPKGS_URL = f"https://github.com/NixOS/nixpkgs/archive/{PINNED_QEMU_NIXPKGS_REV}.tar.gz"
PINNED_QEMU_NIXPKGS_NAR_HASH = "sha256-CiN1yJeCXmymj87irCF6TEvUCqZU7dRwN0C91bQ5t/Y="
PINNED_QEMU_NIXPKGS_LAST_MODIFIED = 1796840808
QEMU_VERSION = "11.1.2"
QEMU_STORE_NAME = f"qemu-host-cpu-only-{QEMU_VERSION}"
SYSTEMD_VERSION_LINE = ("systemd", "260", "(260.5)")
KERNEL_SERIES = "6.12"
ARCHITECTURES = {"x86_64": "bzImage", "aarch64": "Image"}
STORE_PATH = re.compile(r"/nix/store/[0-9abcdfghijklmnpqrsvwxyz]{32}-[A-Za-z0-9+._?=-]+")
STORE_NAMES = ("vm", "toplevel", "kernel", "kernelDev", "systemd", "qemu", "trustedCertificate",
               "kernelConfig", "collector", "collectorUnit", "conformance", "images")
REPOSITORY = pathlib.Path(__file__).resolve().parent.parent
# The reviewed inputs whose exact bytes the evidence depends on; the host
# records their SHA-256 in host/provenance next to the tested commit.
PROVENANCE_FILES = (
    "scripts/check_qemu_closure_evidence.py",
    "scripts/qemu-closure-evidence.sh",
    "scripts/qemu_qmp_query_kvm.py",
    "scripts/qemu_timeout_proof.py",
    "scripts/generate_pmf1_golden_vectors.py",
    "scripts/provider_conformance_report.py",
    "scripts/provider_records.py",
    "deploy/nixos/flake.nix",
    "deploy/nixos/flake.lock",
    "deploy/nixos/modules/mountfsd-activation.nix",
    "deploy/nixos/rust-programs.nix",
    "deploy/nixos/qemu-evidence/guest.nix",
    "deploy/nixos/qemu-evidence/collect-evidence.sh",
    "deploy/nixos/qemu-evidence/build-images.sh",
    "deploy/nixos/dev-trust/root-hash-dev-test.crt",
    "deploy/nixos/dev-trust/root-hash-dev-test.key",
    "deploy/nixos/dev-trust/root-hash-untrusted-dev-test.crt",
    "deploy/nixos/dev-trust/root-hash-untrusted-dev-test.key",
    "deploy/nixos/dev-trust/fixture-reviewer-dev-test.key",
    "deploy/nixos/dev-trust/evidence-reviewer-dev-test.id",
    "deploy/sysctl.d/60-piglor-sandbox.conf",
    "crates/pos-conformance/tests/vectors/provider-cases-v1.json",
)
COLLECTOR_PROGRAM = "bin/piglor-qemu-evidence"
COMMIT = re.compile(r"[0-9a-f]{40}")
VERITY_SIG = "DM_VERITY_VERIFY_ROOTHASH_SIG"
VERITY_FALLBACKS = (
    "DM_VERITY_VERIFY_ROOTHASH_SIG_SECONDARY_KEYRING",
    "DM_VERITY_VERIFY_ROOTHASH_SIG_PLATFORM_KEYRING",
)
CONTEXT_OPTIONS = ("SECONDARY_TRUSTED_KEYRING", "INTEGRITY_PLATFORM_KEYRING", "MODULE_SIG")
USERSPACE_VERITY_KEYS = {"systemd.allow_userspace_verity", "rd.systemd.allow_userspace_verity"}
REQUIRED_USERSPACE_VERITY_WORD = "systemd.allow_userspace_verity=0"
# The exact -device models and -usb use of qemu-vm's runner for this guest,
# as recorded on the hosted runners. Any other device is foreign: no disk,
# network or host-passthrough model can be added unnoticed.
DEVICES = {
    "x86_64": ["usb-tablet,bus=usb-bus.0", "virtio-keyboard", "virtio-rng-pci"],
    "aarch64": ["usb-ehci,id=usb0", "usb-kbd", "usb-tablet", "virtio-gpu-pci", "virtio-keyboard",
                "virtio-rng-pci"],
}
# The whole argv shape of that runner: each flag with its exact count, and
# the fixed values. Anything else, a positional disk image included, is not
# the reviewed runner (the guest has no disk image and no network).
VALUELESS_FLAGS = {"-usb", "-nographic", "-no-reboot"}
SINGLE_FLAGS = {flag: 1 for flag in ("-accel", "-append", "-cpu", "-initrd", "-kernel", "-m", "-name",
                                     "-nic", "-no-reboot", "-nographic", "-qmp", "-smp")}
ARCHITECTURE_FLAGS = {"x86_64": {"-usb": 1}, "aarch64": {"-machine": 1}}
MACHINES = {"x86_64": [], "aarch64": ["virt,gic-version=max"]}
# guest.nix: memorySize, cores and the QMP socket in the run's working directory.
PINNED_VALUES = {"-accel": "tcg", "-cpu": "max", "-name": "piglor-qemu-evidence", "-m": "2048",
                 "-smp": "4", "-nic": "none", "-qmp": "unix:qmp.sock,server=on,wait=off"}
# Block-device file systems; the guest mounts none of them.
BLOCK_FSTYPES = {"ext2", "ext3", "ext4", "xfs", "btrfs", "vfat", "msdos", "exfat", "ntfs", "ntfs3",
                 "f2fs", "erofs", "squashfs", "iso9660", "udf", "jfs", "reiserfs", "bcachefs"}
# The workflow writes these beside guest/ and host/ after the check.
SEAL_FILES = {"checker-verdict.json", "SHA256SUMS"}
FORBIDDEN_EXACT = {"SYSTEMD_PROC_CMDLINE", "SYSTEMD_VERITY_SHARING"}
FORBIDDEN_PREFIX = "SYSTEMD_MOUNTFSD_"
STATIC_VERITY_DIRS = ("/etc/verity.d", "/run/verity.d", "/usr/local/lib/verity.d", "/usr/lib/verity.d")
CONTAINER_MARKERS = ("/run/systemd/container", "/run/host/container-manager")
HOST_FILES = {
    "flake-metadata.json", "store-paths.json", "path-info.json", "toplevel-closure.json",
    "system-trusted-keys.pem", "runner", "serial-console.log", "qemu-argv", "qemu-exe",
    "qemu-net-dev", "vm-exit-status", "provenance", "kernel-config", "qemu-query-kvm.json",
    "vm-cleanup", "system-certificate-list", "images",
}
# Part (b): the images the guest ran, copied from the recorded store path.
HOST_IMAGE_FILES = {"positive.raw", "tampered.raw", "wrong-key.raw", "tampered-offset", "positive.der",
                    "wrong-key.der", "root-hash.txt", "adapter"}
# The unit runs these inside a root that holds only the image's own files.
ELF_MACHINES = {"x86_64": 62, "aarch64": 183}
PT_LOAD, PT_INTERP = 1, 3
PF_X = 1
EROFS_BLOCK = 4096
MIN_TAIL_BYTES = 64
# Far above any stand-in: a real static Rust executable is megabytes.
MIN_EXECUTABLE_BYTES = 100_000
ADAPTER_ARGUMENT = "honest"
GUEST_FILES = {
    "status", "collector", "boot-id", "mountinfo", "uname-machine", "uname-release", "systemctl-version", "current-system",
    "booted-system", "booted-kernel", "systemd-package", "detect-virt-vm",
    "detect-virt-container", "container-markers", "proc-cmdline", "kernel-config",
    "kernel-log", "proc-keys", "builtin-trusted-keys", "verity-d", "mountfsd-units",
    "mountfsd-service-properties", "mountfsd-socket-properties", "manager-environment",
    "pid1-namespaces", "cases", "network", "daemon",
    "terminal-i13", "terminal-i13-stderr", "terminal-i13-status",
    "proc-directory", "provider-cases",
}
DRIVER_CASES = ("positive", "tampered", "wrong-key", "verity-d")
MOUNTED_CASES = ("positive", "tampered")
DRIVER_FILES = {"arguments", "report", "driver-stderr", "driver-status", "timing", "devices-before",
                "devices-after", "runtime-after"}
HELD_FILES = {"devices-held", "mountinfo-held", "dm-table-held", "readback"}
REPLY_FILES = {"devices-before", "reply", "stderr", "status", "timing", "devices-after"}
# ADR-069 R14: the network of a PrivateNetwork= unit under each value of
# net.core.fb_tunnels_only_for_init_net. Value 0 is the control: the fallback
# tunnel devices the loaded modules create in the init namespace must then
# appear in the unit's, or the other values prove nothing.
NETWORK_CASES = {"fb-0": "0", "fb-1": "1", "fb-2": "2"}
NETWORK_ENTRIES = {"boot-sysctl", "init-netns", "init-links", "modules", *NETWORK_CASES}
# Each case holds the run's own files; the probe's files exist only if its unit
# got as far as writing them, so a failed case still has an explaining record.
NETWORK_RUN_FILES = {"sysctl", "status", "stderr", "journal"}
NETWORK_PROBE_FILES = {"netns", "links", "addrs", "routes4", "routes6"}
# The attempt unit's result as PID 1 reports it, and the TME2 service result code it must match.
# "Deactivated successfully" is what systemd v260.5 says for Result=success.
JOURNAL_SERVICE_RESULTS = {
    "Deactivated successfully.": 0,
    "Failed with result 'exit-code'.": 4,
    "Failed with result 'signal'.": 5,
    "Failed with result 'timeout'.": 3,
}


class ExecuteCase(NamedTuple):
    expected_outcome: str
    terminal_code: str | None
    journal_result: str | None


EXECUTE_CASES = {
    "pre-release-input": ExecuteCase("UnavailableAfterAdmission", "10", None),
    "cpu-throttling": ExecuteCase("Completed", None, "Deactivated successfully."),
    "start": ExecuteCase("Completed", None, "Deactivated successfully."),
    "nonzero-exit": ExecuteCase("UnavailableAfterAdmission", "8", "Failed with result 'exit-code'."),
    "signal": ExecuteCase("UnavailableAfterAdmission", "8", "Failed with result 'signal'."),
    "straggler": ExecuteCase("Completed", None, "Deactivated successfully."),
    # KillSignal=SIGKILL makes systemd report a daemon-requested stop as signal.
    "cancelled": ExecuteCase("Cancelled", "1", "Failed with result 'signal'."),
    "runtime-timeout": ExecuteCase("UnavailableAfterAdmission", "6", "Failed with result 'timeout'."),
}
DAEMON_CASES = (*EXECUTE_CASES, "provider-death")
DAEMON_RECOVERY_FILES = {"recovery-status", "recovery-state", "recovery-stderr", "recovery-unit",
                         "recovery-cgroup", "recovery-mounts", "recovery-attempt-files", "recovery-reconcile"}
DAEMON_STAGE_FILES = {"stage-report", "stage-stderr", "stage-status", "start-status", "stop-status",
                      "start-stderr", "launcher-sha256", "launcher-program-headers", "fb-tunnels-sysctl",
                      "leftover-units"}
# `start-state` and `start-journal` are diagnostics: required to exist, and read only to explain
# a failed start.
DAEMON_LEFTOVER_FILES = {"leftover-mounts", "leftover-umount-failures"}
DESCRIBE_FILES = {"sdy1", "spm1", "describe-report", "describe-stderr", "describe-status"}
DESCRIBE_CASE = "start"
# The collector's one describe request: the id the driver sends, which the SDY1 must echo.
DESCRIBE_REQUEST_ID = b"pigloros-216-sdq"
# A signed record is [unsigned array, digest, signature]: deterministic CBOR puts the digest and
# the signature last, each a one-byte-length byte string, and the fields of the unsigned array
# at fixed offsets, so no decoder is needed to bind the records to each other.
DIGEST_HEAD = b"\x58\x20"
SIGNATURE_HEAD = b"\x58\x40"
SDY1_UNSIGNED_HEAD = b"\x88dSDY1\x01P"
SDY1_MAX_BYTES = 1024
SPM1_MAX_BYTES = 65536
DIGEST_BYTES = 32
SIGNATURE_BYTES = 64
DAEMON_RUNTIME_FILES = {"runtime-properties", "runtime-credentials", "runtime-exe", "runtime-tree",
                        "runtime-log", "provider-sha256", "start-state", "start-journal",
                        "execute-report", "execute-stderr", "execute-status", "attempt-journal",
                        "exchange-journal", "leftover-mounts", "leftover-umount-failures",
                        "executable-diagnostics", "execute-bundle"}
# R11 5.2 gives the unit no environment, no descriptor and no credential. These environment and
# descriptor lists must be empty or omitted (systemctl show omits some empty lists); the
# credential lists cannot be read that way and are checked through `runtime-credentials`
# (CREDENTIAL_PROPERTIES). `ListenStream` belongs to socket units, which the runtime unit has
# none of.
EMPTY_UNIT_PROPERTIES = ("EnvironmentFiles", "Sockets", "OpenFile", "ExtraFileDescriptors")
# The credential lists, which `systemctl show` cannot print: read over the bus as JSON, each with
# its D-Bus type, and each must be an empty list.
CREDENTIAL_PROPERTIES = {"SetCredential": "a(say)", "SetCredentialEncrypted": "a(say)",
                         "LoadCredential": "a(ss)", "LoadCredentialEncrypted": "a(ss)",
                         "ImportCredential": "as"}
# The manager's own lines for the stop, as `journalctl -o short-monotonic` prints them: PID 1
# says it is stopping the unit, and later that the unit deactivated successfully. A line a
# daemon wrote, one for another unit, or one from before the stop does not count.
RUNTIME_STOPPED = re.compile(
    r"^\[[^\]]+\] \S+ systemd\[1\]: Stopping [^\n]*\n(?:[^\n]*\n)*?"
    r"\[[^\]]+\] \S+ systemd\[1\]: piglor-sandbox-runtime\.service: Deactivated successfully\.$",
    re.M)
# The selector client's report of one execute exchange (`pos-sandboxd-conformance execute`): one
# tab-separated line per observation, each key matched exactly (`agr1` is the execution's
# authenticated digest, `raw agr1` the BLAKE3 of the raw signed bytes: different lines). These
# are the selector's own observations. The pidfd-anchored /proc procedure that observed the
# attempt unit is proven only by ReleaseV1 having been sent, a barrier that needed it; nothing
# more is claimed. The report carries the digests of RQE1, KOE1 and TME2 ("termination"); the
# guest verifier's per-record hashes bind the bundle records to them.
EXECUTE_DIGESTS = ("rqe1", "koe1", "termination", "agr1")
EXECUTE_RAW = ("agr1", "spr1", "spy1")
HEX_DIGEST = re.compile(r"[0-9a-f]{64}")
# A Completed SPY1 has exactly the ReadyV1 and ReleaseV1 events, in that order.
RELEASED_EVENTS = ("11", "12")
PROVIDER_BINARY_PATH = re.compile(r"/var/lib/pigloros/sandbox/providers/[0-9a-f]{64}")
# The composed provider runtime: started as the staged provider binary, then stopped. The unit
# is not the production `pigloros-provider-runtime-<hex32>.service` and carries no confinement
# beyond the common property set; the shared confinement set is later work. `Result` after the
# stop is read from the journal, because the unit is collected (CollectMode=inactive-or-failed)
# once it stops.
RUNTIME_UNIT_PROPERTIES = {
    "Id": "piglor-sandbox-runtime.service", "ActiveState": "active", "SubState": "running",
    "Type": "notify", "NotifyAccess": "main", "ExitType": "main", "KillMode": "control-group",
    "Restart": "no", "CollectMode": "inactive-or-failed", "UMask": "0077", "StandardInput": "null",
    "TimeoutStartUSec": "30s", "Environment": "", "PassEnvironment": "", "RuntimeMaxUSec": "infinity",
}
RUNTIME_ENDPOINTS = ("provider-execute.sock", "provider-control.sock")
ENDPOINT_MODE, DIRECTORY_MODE = "600", "700"
STOP_FAILURES = ("Failed with result", "SIGKILL", "timed out", "Killing process")
# The runtime's own timing diagnostics, one line each, quote errors such as a tolerated connect timeout.
TIMING_LINE = re.compile(r"^\[[^\]]+\] \S+ \S+: pos-sandboxd: timing: .*$", re.M)
LOOPBACK_ADDRESSES = {("lo", "inet", "127.0.0.1/8"), ("lo", "inet6", "::1/128")}
# The modules guest.nix loads, and the fallback device each creates in a new
# network namespace while the sysctl is 0 (ipip, sit, ip6_tunnel, ip_gre).
TUNNEL_MODULES = {"ipip", "sit", "ip6_tunnel", "ip_gre"}
FALLBACK_DEVICES = {"tunl0", "sit0", "ip6tnl0", "gre0"}
ROUTE_KINDS = {"local", "broadcast", "multicast", "unicast", "unreachable", "blackhole", "prohibit", "throw"}
ROUTES4_ALLOWED = {"kinds": {"local": {"127.0.0.0/8", "127.0.0.1"},
                             "broadcast": {"127.0.0.0", "127.255.255.255"}},
                   "unicast": set(), "main": set(), "required": {"127.0.0.0/8"}, "src": {"127.0.0.1"}}
ROUTES6_ALLOWED = {"kinds": {"local": {"::1", "::1/128"}, "multicast": {"ff00::/8"}},
                   "unicast": {"::1", "::1/128"}, "main": {"::1", "::1/128"}, "required": {"::1", "::1/128"},
                   "src": {"::1"}}
LINK_NAME = re.compile(r"[0-9]+: ([^\s:@]+)(?:@\S+)?: ")
CASE_ENTRIES = {*DRIVER_CASES, "mountfsd-reply", "verity-d-planted", "kernel-log", "mountfsd-log"}
ATTEMPT_ROOT = re.compile(r"/run/pigloros/sandbox/attempts/[0-9a-f]{32}/root")
PLANTED_CERTIFICATE = "/run/verity.d/piglor-untrusted.crt"
# The effective policy packaged systemd v260.5 returned on both architectures
# (run 43854451008): the request without its filesystem flags, which the
# provider accepts (ADR-087 Part A.1).
REPLY_POLICY = "root=signed:=absent"
# mountfsd mounts the dm-verity node it opened through a descriptor, so the
# mount's source is that descriptor's /proc path, as recorded in that run.
MOUNT_SOURCE = re.compile(r"/proc/self/fd/[0-9]+")
READBACK_BLOCKS = 16
PROCESS_FILES = {"exe", "environ", "namespaces"}
OID_COMMON_NAME = "2.5.4.3"
OID_ORGANIZATION = "2.5.4.10"
OID_EMAIL = "1.2.840.113549.1.9.1"
OID_SUBJECT_KEY_ID = "2.5.29.14"


class EvidenceError(ValueError):
    """The recorded evidence does not establish a required property."""


# --- Certificate: the kernel key description, derived independently --------


def der_read(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read one definite-length DER element; return (tag, content, next offset)."""
    if offset + 2 > len(data):
        raise EvidenceError("truncated DER element")
    tag, first = data[offset], data[offset + 1]
    offset += 2
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise EvidenceError("unsupported DER length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    else:
        length = first
    if offset + length > len(data):
        raise EvidenceError("truncated DER content")
    return tag, data[offset:offset + length], offset + length


def der_children(content: bytes) -> list[tuple[int, bytes]]:
    children, offset = [], 0
    while offset < len(content):
        tag, value, offset = der_read(content, offset)
        children.append((tag, value))
    return children


def der_oid(content: bytes) -> str:
    if not content:
        raise EvidenceError("empty OID")
    arcs, value = [], 0
    for byte in content:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    if content[-1] & 0x80:
        raise EvidenceError("truncated OID")
    first = min(arcs[0] // 40, 2)
    return ".".join(str(arc) for arc in [first, arcs[0] - 40 * first, *arcs[1:]])


def pem_certificate(text: str) -> bytes:
    match = re.fullmatch(
        r"-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=\n]+)-----END CERTIFICATE-----\n", text
    )
    if not match:
        raise EvidenceError("certificate is not exactly one PEM CERTIFICATE block")
    return base64.b64decode(match.group(1).replace("\n", ""), validate=True)


def kernel_key_description(der: bytes) -> str:
    """Return x509_key_preparse()'s description (ADR-087 Part C.2)."""
    tag, certificate, end = der_read(der, 0)
    if tag != 0x30 or end != len(der):
        raise EvidenceError("certificate is not one DER SEQUENCE")
    fields = der_children(certificate)
    if len(fields) != 3 or fields[0][0] != 0x30:
        raise EvidenceError("certificate is not tbsCertificate, algorithm, signature")
    tbs = der_children(fields[0][1])
    if tbs and tbs[0][0] == 0xA0:
        tbs = tbs[1:]
    if len(tbs) < 6 or tbs[0][0] != 0x02 or tbs[4][0] != 0x30:
        raise EvidenceError("tbsCertificate lacks serial or subject")
    serial, subject = tbs[0][1], tbs[4][1]
    segments: dict[str, bytes] = {}
    for rdn_tag, rdn in der_children(subject):
        if rdn_tag != 0x31:
            raise EvidenceError("subject RDN is not a SET")
        for attribute_tag, attribute in der_children(rdn):
            parts = der_children(attribute)
            if attribute_tag != 0x30 or len(parts) != 2 or parts[0][0] != 0x06:
                raise EvidenceError("malformed subject attribute")
            oid = der_oid(parts[0][1])
            if oid in (OID_COMMON_NAME, OID_ORGANIZATION, OID_EMAIL):
                segments[oid] = parts[1][1]  # the kernel keeps the last one
    cn, o = segments.get(OID_COMMON_NAME, b""), segments.get(OID_ORGANIZATION, b"")
    if cn and o and not (cn.startswith(o) or (len(cn) >= 7 and len(o) >= 7 and cn[:7] == o[:7])):
        name = o + b": " + cn
    else:
        name = cn or o or segments.get(OID_EMAIL, b"")
    name = name.split(b"\0", 1)[0]  # strlen()
    identifier = serial
    for tag, extensions in tbs[5:]:
        if tag != 0xA3:
            continue
        sequence = der_children(extensions)
        if len(sequence) != 1 or sequence[0][0] != 0x30:
            raise EvidenceError("malformed extensions")
        for extension_tag, extension in der_children(sequence[0][1]):
            parts = der_children(extension)
            if extension_tag != 0x30 or not parts or parts[0][0] != 0x06 or parts[-1][0] != 0x04:
                raise EvidenceError("malformed extension")
            if der_oid(parts[0][1]) == OID_SUBJECT_KEY_ID:
                value = parts[-1][1]
                if len(value) < 2 or value[0] != 0x04 or value[1] != len(value) - 2:
                    raise EvidenceError("malformed subjectKeyIdentifier")
                identifier = value[2:]
    try:
        return name.decode("utf-8") + ": " + identifier.hex()
    except UnicodeDecodeError as error:
        raise EvidenceError("certificate subject is not UTF-8") from error


# --- Store kernel: the compiled-in certificate list ---------------------------

# certs/system_certificates.S: the list and its 64-bit length.
CERTIFICATE_LIST_SYMBOL = "system_certificate_list"
CERTIFICATE_LIST_SIZE_SYMBOL = "system_certificate_list_size"
SHT_SYMTAB, SHT_NOBITS = 2, 8


def elf_sections(image: bytes) -> list[tuple]:
    """(name offset, type, address, offset, size, link) of each section of a
    little-endian ELF64 image, as both supported architectures build vmlinux."""
    if image[:6] != b"\x7fELF\x02\x01":
        raise EvidenceError("vmlinux is not a little-endian ELF64 image")
    shoff, = struct.unpack_from("<Q", image, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", image, 0x3A)
    if shentsize != 64 or shnum == 0 or shoff + 64 * shnum > len(image):
        raise EvidenceError("vmlinux has no readable section header table")
    sections = []
    for index in range(shnum):
        name, kind, _, address, offset, size, link = struct.unpack_from(
            "<IIQQQQI", image, shoff + 64 * index)
        if kind != SHT_NOBITS and offset + size > len(image):
            raise EvidenceError(f"vmlinux section {index} lies outside the image")
        sections.append((name, kind, address, offset, size, link))
    return sections


def elf_symbols(image: bytes, sections: list[tuple], wanted: set[str]) -> dict[str, tuple[int, int]]:
    """(section index, address) of each wanted symbol, which must be unique."""
    tables = [section for section in sections if section[1] == SHT_SYMTAB]
    if len(tables) != 1 or tables[0][5] >= len(sections):
        raise EvidenceError("vmlinux must have exactly one symbol table; is it stripped?")
    _, _, _, offset, size, link = tables[0]
    strings_offset, strings_size = sections[link][3], sections[link][4]
    strings = image[strings_offset:strings_offset + strings_size]
    found: dict[str, list[tuple[int, int]]] = {name: [] for name in wanted}
    for entry in range(offset, offset + size - size % 24, 24):
        name, _, _, section, address, _ = struct.unpack_from("<IBBHQQ", image, entry)
        end = strings.find(b"\0", name)
        symbol = strings[name:end].decode("ascii", "replace") if end >= 0 else ""
        if symbol in found:
            found[symbol].append((section, address))
    for symbol, matches in found.items():
        if len(matches) != 1:
            raise EvidenceError(f"vmlinux must define {symbol} exactly once, found {len(matches)}")
    return {symbol: matches[0] for symbol, matches in found.items()}


def elf_bytes(image: bytes, sections: list[tuple], section: int, address: int, length: int) -> bytes:
    if section == 0 or section >= len(sections) or sections[section][1] == SHT_NOBITS:
        raise EvidenceError("a certificate list symbol is not in a section with file contents")
    _, _, base, offset, size, _ = sections[section]
    if address < base or address + length > base + size:
        raise EvidenceError("a certificate list symbol lies outside its section")
    return image[offset + address - base:offset + address - base + length]


def certificate_list(image: bytes) -> bytes:
    """The `system_certificate_list` bytes, `system_certificate_list_size` long."""
    sections = elf_sections(image)
    symbols = elf_symbols(image, sections, {CERTIFICATE_LIST_SYMBOL, CERTIFICATE_LIST_SIZE_SYMBOL})
    length, = struct.unpack("<Q", elf_bytes(image, sections, *symbols[CERTIFICATE_LIST_SIZE_SYMBOL], 8))
    return elf_bytes(image, sections, *symbols[CERTIFICATE_LIST_SYMBOL], length)


def check_certificate_list(evidence: Evidence, der: bytes) -> dict:
    """ADR-087 Part C.1: the kernel compiles in exactly the committed certificate.

    The kernel key description is derived from the certificate's names, so a
    different certificate with the same CN and SKID would carry it too. The
    whole compiled-in list must equal the committed DER: no other key, no
    module signing key and no trailing bytes.
    """
    recorded = evidence.raw("host/system-certificate-list")
    if recorded != der:
        raise EvidenceError("the store kernel's compiled-in certificate list is not exactly the certificate")
    return {"bytes": len(recorded), "sha256": hashlib.sha256(recorded).hexdigest()}


# --- Recorded evidence --------------------------------------------------------


class Evidence:
    def __init__(self, root: pathlib.Path):
        self.root = root
        self.processes = self._inventory()

    def _inventory(self) -> list[str]:
        top = {path.name for path in self.root.iterdir()}
        if not {"guest", "host"} <= top <= {"guest", "host"} | SEAL_FILES \
                or any((self.root / name).is_dir() for name in top & SEAL_FILES):
            raise EvidenceError(f"evidence root must hold guest/ and host/, found {sorted(top)}")
        for name, expected in (("host", HOST_FILES), ("guest", GUEST_FILES | {"processes"})):
            found = {path.name for path in (self.root / name).iterdir()}
            if found != expected:
                missing, extra = sorted(expected - found), sorted(found - expected)
                raise EvidenceError(f"{name}/ files differ: missing {missing}, unexpected {extra}")
        self._inventory_cases()
        self._inventory_network()
        self._inventory_daemon()
        found = {path.name for path in (self.root / "host" / "images").iterdir()}
        if found != HOST_IMAGE_FILES:
            raise EvidenceError(f"host/images/ differs: {sorted(found)}")
        processes = sorted(path.name for path in (self.root / "guest" / "processes").iterdir())
        for pid in processes:
            directory = self.root / "guest" / "processes" / pid
            if not pid.isdigit() or {path.name for path in directory.iterdir()} != PROCESS_FILES:
                raise EvidenceError(f"malformed process record: {pid}")
        for path in self.root.rglob("*"):
            if path.is_symlink() or not (path.is_dir() or path.is_file()):
                raise EvidenceError(f"evidence entry is not a regular file: {path}")
        if "SHA256SUMS" in top:
            self._verify_manifest()
        return processes

    def _inventory_cases(self) -> None:
        cases = self.root / "guest" / "cases"
        if {path.name for path in cases.iterdir()} != CASE_ENTRIES:
            raise EvidenceError("guest/cases/ does not hold exactly the part (b) cases")
        for name in DRIVER_CASES:
            found = {path.name for path in (cases / name).iterdir()}
            if found not in (DRIVER_FILES, DRIVER_FILES | HELD_FILES):
                raise EvidenceError(f"malformed case record: {name}: {sorted(found)}")
        if {path.name for path in (cases / "mountfsd-reply").iterdir()} != REPLY_FILES:
            raise EvidenceError("malformed case record: mountfsd-reply")

    def _inventory_daemon(self) -> None:
        daemon = self.root / "guest" / "daemon"
        if {path.name for path in daemon.iterdir()} != set(DAEMON_CASES):
            raise EvidenceError("guest/daemon/ does not hold exactly the composed runtime cases")
        for name in DAEMON_CASES:
            found = {path.name for path in (daemon / name).iterdir()}
            extra = {
                "provider-death": DAEMON_RECOVERY_FILES,
                "straggler": {"straggler-processes", "straggler-scan-status"},
                "cpu-throttling": {"cpu-max"},
                DESCRIBE_CASE: DESCRIBE_FILES,
            }.get(name, set())
            if found not in (DAEMON_STAGE_FILES, DAEMON_STAGE_FILES | DAEMON_LEFTOVER_FILES,
                             DAEMON_STAGE_FILES | DAEMON_RUNTIME_FILES | extra):
                raise EvidenceError(
                    f"malformed daemon record {name}: missing {sorted(DAEMON_STAGE_FILES - found)}, "
                    f"unexpected {sorted(found - DAEMON_STAGE_FILES - DAEMON_RUNTIME_FILES - extra)}, "
                    f"runtime files {sorted(found & DAEMON_RUNTIME_FILES)}")

    def _inventory_network(self) -> None:
        network = self.root / "guest" / "network"
        if {path.name for path in network.iterdir()} != NETWORK_ENTRIES:
            raise EvidenceError("guest/network/ does not hold exactly the ADR-069 R14 records")
        for name in NETWORK_CASES:
            found = {path.name for path in (network / name).iterdir()}
            # The run's own files must all exist; the probe's may be any subset, because a
            # failed `ip` leaves the files it had already created. check_network_case then
            # judges status and stderr before it requires the whole probe.
            missing = sorted(NETWORK_RUN_FILES - found)
            unexpected = sorted(found - NETWORK_RUN_FILES - NETWORK_PROBE_FILES)
            if missing or unexpected:
                raise EvidenceError(
                    f"malformed network record {name}: missing {missing}, unexpected {unexpected}, "
                    f"probe files {sorted(found & NETWORK_PROBE_FILES)}")

    def _verify_manifest(self) -> None:
        """A sealed artifact must match its manifest, file for file."""
        manifest = self.root / "SHA256SUMS"
        files = sorted(f"./{path.relative_to(self.root).as_posix()}" for path in self.root.rglob("*")
                       if path.is_file() and path != manifest)
        listed = {}
        for line in (self.root / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            match = re.fullmatch(r"([0-9a-f]{64})  (\./.+)", line)
            if not match or match.group(2) in listed:
                raise EvidenceError(f"malformed SHA256SUMS line: {line!r}")
            listed[match.group(2)] = match.group(1)
        if sorted(listed) != files:
            raise EvidenceError("SHA256SUMS does not list exactly the evidence files")
        for name, digest in listed.items():
            if hashlib.sha256((self.root / name).read_bytes()).hexdigest() != digest:
                raise EvidenceError(f"{name} differs from SHA256SUMS")

    def raw(self, name: str) -> bytes:
        return (self.root / name).read_bytes()

    def text(self, name: str) -> str:
        try:
            return self.raw(name).decode("utf-8")
        except UnicodeDecodeError as error:
            raise EvidenceError(f"{name} is not UTF-8") from error

    def line(self, name: str) -> str:
        value = self.text(name)
        if not value.endswith("\n") or "\n" in value[:-1]:
            raise EvidenceError(f"{name} must be exactly one line")
        return value[:-1]

    def json(self, name: str):
        try:
            return json.loads(self.text(name))
        except json.JSONDecodeError as error:
            raise EvidenceError(f"{name} is not JSON") from error


def tab_fields(line: str, count: int, name: str) -> list[str]:
    fields = line.split("\t")
    if len(fields) != count:
        raise EvidenceError(f"malformed {name} line: {line!r}")
    return fields


def tab_map(text: str, name: str) -> dict[str, str]:
    result = {}
    for line in text.splitlines():
        key, value = tab_fields(line, 2, name)
        if key in result:
            raise EvidenceError(f"{name} repeats {key}")
        result[key] = value
    return result


def store_info(evidence: Evidence, name: str) -> dict:
    """`nix path-info --json --json-format 2`: store objects keyed by base name."""
    document = evidence.json(name)
    if not isinstance(document, dict) or document.get("version") != 2 \
            or document.get("storeDir") != "/nix/store" or not isinstance(document.get("info"), dict):
        raise EvidenceError(f"{name} is not a version 2 store path info document")
    return document["info"]


def check_store_identity(evidence: Evidence, architecture: str, lock: dict) -> dict:
    paths = evidence.json("host/store-paths.json")
    if not isinstance(paths, dict) or sorted(paths) != sorted(STORE_NAMES):
        raise EvidenceError("store-paths.json must name exactly the recorded store identities")
    for name, path in paths.items():
        if not isinstance(path, str) or not STORE_PATH.fullmatch(path):
            raise EvidenceError(f"{name} is not a store path: {path!r}")
    nodes = lock.get("nodes", {})
    pinned = {
        "nixpkgs": {"lastModified": PINNED_NIXPKGS_LAST_MODIFIED, "narHash": PINNED_NIXPKGS_NAR_HASH,
                    "type": "tarball", "url": PINNED_NIXPKGS_URL},
        "nixpkgs-qemu": {"lastModified": PINNED_QEMU_NIXPKGS_LAST_MODIFIED,
                         "narHash": PINNED_QEMU_NIXPKGS_NAR_HASH, "type": "tarball",
                         "url": PINNED_QEMU_NIXPKGS_URL},
    }
    if any(nodes.get(name, {}).get("locked") != locked for name, locked in pinned.items()) \
            or nodes.get("root") != {"inputs": {name: name for name in pinned}}:
        raise EvidenceError("flake.lock does not pin exactly the reviewed nixpkgs and QEMU nixpkgs "
                            "revisions")
    locked = nodes["nixpkgs"]["locked"]
    metadata = evidence.json("host/flake-metadata.json")
    recorded = metadata.get("locks", {}).get("nodes", {})
    if any(recorded.get(name, {}).get("locked") != pin for name, pin in pinned.items()):
        raise EvidenceError("evaluated flake inputs differ from flake.lock")
    if paths["qemu"].split("-", 1)[1] != QEMU_STORE_NAME:
        raise EvidenceError(f"the host QEMU is not {QEMU_STORE_NAME}")
    path_info = store_info(evidence, "host/path-info.json")
    closure = store_info(evidence, "host/toplevel-closure.json")
    nar_hashes = {}
    for name, path in paths.items():
        info = path_info.get(path.removeprefix("/nix/store/"))
        if not isinstance(info, dict) or not isinstance(info.get("narHash"), str):
            raise EvidenceError(f"path-info.json lacks {name}")
        nar_hashes[name] = info["narHash"]
    for name in ("toplevel", "kernel", "systemd", "collector", "collectorUnit", "conformance", "images"):
        if paths[name].removeprefix("/nix/store/") not in closure:
            raise EvidenceError(f"the toplevel closure lacks {name}")
    # The vmlinux the certificate list came from is the booted kernel's own
    # build: the dev output of the same derivation.
    kernel_info = path_info[paths["kernel"].removeprefix("/nix/store/")]
    dev_info = path_info[paths["kernelDev"].removeprefix("/nix/store/")]
    if paths["kernelDev"].split("-", 1)[1] != paths["kernel"].split("-", 1)[1] + "-dev" \
            or not isinstance(kernel_info.get("deriver"), str) \
            or dev_info.get("deriver") != kernel_info["deriver"]:
        raise EvidenceError("kernelDev is not the dev output of the recorded kernel's derivation")
    if evidence.line("guest/collector") != f"{paths['collector']}/{COLLECTOR_PROGRAM}":
        raise EvidenceError("the guest evidence was not written by the recorded collector")
    toplevel = evidence.line("guest/current-system")
    if toplevel != paths["toplevel"] or evidence.line("guest/booted-system") != toplevel:
        raise EvidenceError("the guest did not boot the recorded toplevel")
    if evidence.line("guest/booted-kernel") != f"{paths['kernel']}/{ARCHITECTURES[architecture]}":
        raise EvidenceError("the guest did not boot the recorded kernel image")
    if evidence.line("guest/systemd-package") != paths["systemd"]:
        raise EvidenceError("the guest systemd package differs from the recorded one")
    version = evidence.text("guest/systemctl-version").split("\n", 1)[0].split()
    if tuple(version[:3]) != SYSTEMD_VERSION_LINE:
        raise EvidenceError(f"unexpected systemd version: {version[:3]}")
    release = evidence.line("guest/uname-release")
    kernel_name = paths["kernel"].split("-", 1)[1]
    if not release.startswith(KERNEL_SERIES + ".") or kernel_name != f"linux-{release}":
        raise EvidenceError(f"unexpected kernel release {release!r} for {kernel_name!r}")
    return {"nixpkgs": locked, "nixpkgs_qemu": nodes["nixpkgs-qemu"]["locked"],
            "qemu_version": QEMU_VERSION, "store_paths": paths,
            "nar_hashes": nar_hashes,
            "systemd_version": " ".join(version[:3]), "kernel_release": release}


def check_runner(evidence: Evidence, architecture: str, paths: dict) -> dict:
    if evidence.line("guest/uname-machine") != architecture:
        raise EvidenceError("the guest architecture differs from the job architecture")
    runner = tab_map(evidence.text("host/runner"), "runner")
    if sorted(runner) != ["dev-kvm", "uname"] or not runner["uname"].endswith(" " + architecture):
        raise EvidenceError("the runner record does not show the job architecture")
    if evidence.line("host/vm-exit-status") != "0" or evidence.line("guest/status") != "complete":
        raise EvidenceError("the guest did not complete its evidence and power off cleanly")
    argv = evidence.raw("host/qemu-argv").split(b"\0")
    if argv[-1] != b"" or len(argv) < 2:
        raise EvidenceError("qemu-argv is not a NUL-terminated argument vector")
    argv = [argument.decode("utf-8") for argument in argv[:-1]]
    # nixpkgs wraps the emulator with wrapGApp: argv[0] keeps the public
    # name, and the running image is the wrapped binary beside it.
    executable = f"{paths['qemu']}/bin/qemu-system-{architecture}"
    images = (executable, f"{paths['qemu']}/bin/.qemu-system-{architecture}-wrapped")
    if evidence.line("host/qemu-exe") not in images or argv[0] != executable:
        raise EvidenceError("the running QEMU is not the recorded package's system emulator")
    options = qemu_options(argv)
    expected = {**SINGLE_FLAGS, "-virtfs": 3, "-device": len(DEVICES[architecture]),
                **ARCHITECTURE_FLAGS[architecture]}
    counts = {flag: len(values) for flag, values in options.items()}
    if counts != expected:
        raise EvidenceError(f"QEMU options {counts} are not the reviewed runner's {expected}")
    for flag, value in PINNED_VALUES.items():
        if options[flag] != [value]:
            raise EvidenceError(f"QEMU {flag} {options[flag]} is not the reviewed runner's {value}")
    if sorted(options["-device"]) != sorted(DEVICES[architecture]):
        raise EvidenceError(f"QEMU devices {sorted(options['-device'])} are not the reviewed runner's")
    if options.get("-machine", []) != MACHINES[architecture]:
        raise EvidenceError(f"QEMU machine {options.get('-machine')} is not the reviewed runner's")
    initrd = options["-initrd"][0]
    closure = store_info(evidence, "host/toplevel-closure.json")
    if not re.fullmatch(rf"{STORE_PATH.pattern}/initrd", initrd) \
            or initrd.split("/")[3] not in closure or "-initrd-linux-" not in initrd:
        raise EvidenceError(f"QEMU -initrd {initrd} is not the recorded toplevel's initrd")
    accelerators, nics = options["-accel"], options["-nic"]
    kernels, appends, shares = options["-kernel"], options["-append"], options["-virtfs"]
    # ADR-069 R13 §2.3: started with `-accel tcg` only, and QEMU reports no KVM.
    if accelerators != ["tcg"]:  # pinned above; restated for the R13 claim
        raise EvidenceError(f"QEMU must be started with exactly -accel tcg, not {accelerators}")
    reported = evidence.json("host/qemu-query-kvm.json")
    if not isinstance(reported, dict) or not isinstance(reported.get("return"), dict) \
            or reported["return"].get("enabled") is not False:
        raise EvidenceError("QEMU does not report KVM as disabled")
    if nics != ["none"]:
        raise EvidenceError("QEMU must run with exactly one -nic none")
    init = f"init={paths['toplevel']}/init"
    if kernels != [f"{paths['toplevel']}/kernel"] or len(appends) != 1 \
            or appends[0].split().count(init) != 1:
        raise EvidenceError("QEMU did not boot the recorded toplevel's kernel and init")
    interfaces = [line.split(":", 1)[0].strip() for line in evidence.text("host/qemu-net-dev").splitlines()[2:]]
    if interfaces != ["lo"]:
        raise EvidenceError(f"QEMU's network namespace has interfaces {interfaces}, not only lo")
    if evidence.line("guest/detect-virt-vm") != "qemu":
        raise EvidenceError("the guest does not detect TCG QEMU virtualization")
    virtfs = check_virtfs(shares)
    cleanup = tab_map(evidence.text("host/vm-cleanup"), "vm-cleanup")
    if cleanup != {"qemu-process": "exited", "work-directory": "removed"}:
        raise EvidenceError(f"the run did not stop QEMU and remove its disposable state: {cleanup}")
    return {"accelerator": "tcg", "qemu_reports": reported["return"], "virtualization": "qemu",
            "runner": runner, "virtfs": virtfs, "cleanup": cleanup}


def qemu_options(argv: list[str]) -> dict[str, list[str | None]]:
    """Split argv[1:] into flags and their values; a stray word is refused."""
    options: dict[str, list[str | None]] = {}
    index = 1
    while index < len(argv):
        flag = argv[index]
        if not flag.startswith("-"):
            raise EvidenceError(f"QEMU argument {flag!r} is not a flag (a positional disk image?)")
        if flag in VALUELESS_FLAGS:
            options.setdefault(flag, []).append(None)
            index += 1
            continue
        if index + 1 >= len(argv) or argv[index + 1].startswith("-"):
            raise EvidenceError(f"QEMU option {flag} has no value")
        options.setdefault(flag, []).append(argv[index + 1])
        index += 2
    return options


def check_virtfs(shares: list[str]) -> dict[str, str]:
    """qemu-vm's three 9p shares for this guest (useHostCerts is off): the
    host store, and the run's exchange directory as both xchg and shared."""
    parsed = {}
    for share in shares:
        if ",," in share:
            raise EvidenceError("escaped commas in -virtfs are not interpreted")
        fields = share.split(",")
        options = dict(field.split("=", 1) for field in fields[1:] if "=" in field)
        if fields[0] != "local" or len(options) != len(fields) - 1 or set(options) != {
                "path", "security_model", "mount_tag"} or options["security_model"] != "none" \
                or options["mount_tag"] in parsed:
            raise EvidenceError(f"unexpected -virtfs share: {share}")
        parsed[options["mount_tag"]] = options["path"]
    exchange = parsed.get("xchg", "")
    if sorted(parsed) != ["nix-store", "shared", "xchg"] or parsed["nix-store"] != "/nix/store" \
            or not re.fullmatch(r"/tmp/qemu-evidence\.[A-Za-z0-9]{10}/xchg", exchange) \
            or parsed["shared"] != exchange:
        raise EvidenceError(f"QEMU shares {parsed}, not the store and the run's exchange directory")
    return parsed


def unescape_mount_field(field: str) -> str:
    """mountinfo escapes space, tab, newline and backslash as \\ooo octal."""
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), field)


def check_guest_storage(evidence: Evidence) -> dict:
    """ADR-069 R13 §4: the boot nonce, and the guest's disks and overlays."""
    boot_id = evidence.line("guest/boot-id")
    if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", boot_id):
        raise EvidenceError("guest/boot-id is not a boot UUID")
    # systemd announces the boot ID on the serial console that the host captured.
    if f"bootid={boot_id.replace('-', '')}".encode() not in evidence.raw("host/serial-console.log"):
        raise EvidenceError("the host's serial console did not show the recorded guest boot")
    mounts, disks = {}, []
    for line in evidence.text("guest/mountinfo").splitlines():
        left, separator, right = line.partition(" - ")
        fields, tail = left.split(), right.split()
        if not separator or len(fields) < 6 or len(tail) < 2:
            raise EvidenceError(f"malformed mountinfo line: {line!r}")
        point = unescape_mount_field(fields[4])
        mounts[point] = {"fstype": tail[0], "source": unescape_mount_field(tail[1]),
                         "options": fields[5]}
        if mounts[point]["source"].startswith("/dev/") or tail[0] in BLOCK_FSTYPES:
            disks.append(point)
    # qemu-vm with no disk image: a tmpfs root, the host store over 9p, and a
    # tmpfs-backed overlay as the writable /nix/store. No block device.
    expected = {"/": "tmpfs", "/nix/.ro-store": "9p", "/nix/.rw-store": "tmpfs", "/nix/store": "overlay"}
    if any(mounts.get(path, {}).get("fstype") != fstype for path, fstype in expected.items()):
        raise EvidenceError("the guest root and store are not tmpfs, 9p and a tmpfs overlay")
    if disks:
        raise EvidenceError(f"the guest mounts block devices: {disks}")
    return {"boot_id": boot_id, "mounts": {path: mounts[path] for path in expected}}


def check_command_line(evidence: Evidence, toplevel: str) -> str:
    """ADR-087 Part C.3: the provider's strict command-line precondition."""
    raw = evidence.raw("guest/proc-cmdline")
    if any(byte > 0x7E or (byte < 0x20 and byte not in b"\t\n\r") for byte in raw):
        raise EvidenceError("the kernel command line has non-ASCII or control bytes")
    line = raw.decode("ascii")
    if any(character in line for character in "\"'\\"):
        raise EvidenceError("the kernel command line has a quote or backslash")
    words = [word for word in re.split(r"[ \t\n\r]", line) if word]
    if words.count(f"init={toplevel}/init") != 1:
        raise EvidenceError("the kernel command line does not start the recorded toplevel")
    matches = [word for word in words
               if word.split("=", 1)[0].replace("-", "_") in USERSPACE_VERITY_KEYS]
    if matches != [REQUIRED_USERSPACE_VERITY_WORD]:
        raise EvidenceError(f"the command line must carry exactly one {REQUIRED_USERSPACE_VERITY_WORD}")
    return line.rstrip("\n")


def kernel_config_values(evidence: Evidence, name: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in evidence.text(name).splitlines():
        match = re.fullmatch(r"CONFIG_([A-Za-z0-9_]+)=(.*)|# CONFIG_([A-Za-z0-9_]+) is not set", line)
        if not match:
            if line and not line.startswith("#"):
                raise EvidenceError(f"unparsed kernel config line: {line!r}")
            continue
        option, value = (match.group(1), match.group(2)) if match.group(1) else (match.group(3), "n")
        if option in values:
            raise EvidenceError(f"{name} repeats {option}")
        values[option] = value
    return values


def check_kernel_config(evidence: Evidence, certificate_path: str) -> dict:
    """/proc/config.gz must be the store kernel's configuration, option for option.

    Exact equality holds by construction: nixpkgs' generate-config.pl resolves
    the configuration with the same toolchain, so CONFIG_CC_VERSION_TEXT and
    the other toolchain-derived options are already final in the configfile.
    The kernel build symlinks that configfile as .config before building, and
    IKCONFIG embeds what it built from. Any drift fails closed.
    """
    values = kernel_config_values(evidence, "guest/kernel-config")
    if values != kernel_config_values(evidence, "host/kernel-config"):
        raise EvidenceError("the running kernel's configuration differs from the store kernel's")
    if values.get("DM_VERITY") not in ("y", "m"):
        raise EvidenceError("CONFIG_DM_VERITY must be y or m")
    recorded = {name: values.get(name, "absent") for name in (VERITY_SIG, *VERITY_FALLBACKS)}
    if recorded[VERITY_SIG] != "y":
        raise EvidenceError(f"CONFIG_{VERITY_SIG} must be y")
    for name in VERITY_FALLBACKS:
        if recorded[name] not in ("n", "absent"):
            raise EvidenceError(f"CONFIG_{name} must be disabled")
    # certs/system_certificates.S puts signing_key.x509 at the head of the list.
    if values.get("MODULE_SIG", "n") != "n":
        raise EvidenceError("CONFIG_MODULE_SIG must be disabled: module signing puts "
                            "signing_key.x509 into system_certificate_list")
    if values.get("SYSTEM_TRUSTED_KEYS") != f'"{certificate_path}"':
        raise EvidenceError("CONFIG_SYSTEM_TRUSTED_KEYS is not the recorded certificate")
    return {"dm_verity_keyring": recorded,
            "system_trusted_keys": certificate_path,
            "context": {name: values.get(name, "absent") for name in CONTEXT_OPTIONS}}


def check_keyring(evidence: Evidence, description: str) -> list[dict]:
    """ADR-087 Part C.3, Q6.2/Q6.9: exactly one asymmetric member carries it."""
    keyrings = []
    for line in evidence.text("guest/proc-keys").splitlines():
        fields = line.split(None, 8)
        if len(fields) == 9 and fields[7] == "keyring" \
                and fields[8].split(": ", 1)[0] == ".builtin_trusted_keys":
            keyrings.append(fields)
    if len(keyrings) != 1:
        raise EvidenceError("/proc/keys must show exactly one .builtin_trusted_keys")
    serial, summary = int(keyrings[0][0], 16), keyrings[0][8].split(": ", 1)
    members = []
    for line in evidence.text("guest/builtin-trusted-keys").splitlines():
        key, described = tab_fields(line, 2, "builtin-trusted-keys")
        parts = described.split(";", 4)
        if not key.isdigit() or len(parts) != 5:
            raise EvidenceError(f"malformed key description: {line!r}")
        members.append({"serial": int(key), "type": parts[0], "uid": parts[1], "gid": parts[2],
                        "permissions": parts[3], "description": parts[4]})
    if not members or members[0]["serial"] != serial or members[0]["type"] != "keyring" \
            or members[0]["description"] != ".builtin_trusted_keys":
        raise EvidenceError("builtin-trusted-keys does not start with the /proc/keys keyring")
    keyring, members = members[0], members[1:]
    if len({member["serial"] for member in members}) != len(members) or keyring["serial"] in \
            {member["serial"] for member in members}:
        raise EvidenceError("builtin-trusted-keys repeats a member")
    expected_count = "empty" if not members else str(len(members))
    if len(summary) != 2 or summary[1] != expected_count:
        raise EvidenceError("/proc/keys and keyctl disagree on the member count")
    carriers = [member for member in members if member["description"] == description]
    if len(carriers) != 1 or carriers[0]["type"] != "asymmetric":
        raise EvidenceError("exactly one asymmetric member must carry the certificate description")
    if f"Loaded X.509 cert '{description}'" not in evidence.text("guest/kernel-log"):
        raise EvidenceError("the kernel log does not show the certificate being loaded")
    return members


def check_verity_d(evidence: Evidence, systemd: str) -> list[dict]:
    expected = [*STATIC_VERITY_DIRS, f"{systemd}/lib/verity.d"]
    records = []
    for line in evidence.text("guest/verity-d").splitlines():
        path, kind = tab_fields(line, 2, "verity-d")
        if len(records) == len(expected) or path != expected[len(records)]:
            raise EvidenceError(f"unexpected verity.d entry: {line!r}")
        if kind not in ("absent", "directory"):
            raise EvidenceError(f"{path} is a {kind}")
        records.append({"path": path, "state": kind})
    if len(records) != len(expected):
        raise EvidenceError("verity-d does not cover every directory systemd consults")
    return records


def forbidden(names) -> list[str]:
    return sorted(name for name in names
                  if name in FORBIDDEN_EXACT or name.startswith(FORBIDDEN_PREFIX))


def properties(evidence: Evidence, name: str) -> dict[str, str]:
    result = {}
    for line in evidence.text(name).splitlines():
        key, separator, value = line.partition("=")
        if not separator or key in result:
            raise EvidenceError(f"malformed {name} line: {line!r}")
        result[key] = value
    return result


def check_mountfsd(evidence: Evidence, systemd: str) -> dict:
    service = properties(evidence, "guest/mountfsd-service-properties")
    socket = properties(evidence, "guest/mountfsd-socket-properties")
    if service.get("Id") != "systemd-mountfsd.service" or service.get("ActiveState") != "active" \
            or socket.get("Id") != "systemd-mountfsd.socket" or socket.get("ActiveState") != "active":
        raise EvidenceError("mountfsd's service and socket must both be active")
    for key in ("Environment", "PassEnvironment", "DropInPaths"):
        if service.get(key) != "":
            raise EvidenceError(f"systemd-mountfsd.service must have an empty {key}=")
    # systemctl show omits an empty EnvironmentFiles= list instead of printing it.
    if service.get("EnvironmentFiles", "") != "":
        raise EvidenceError("systemd-mountfsd.service must have no EnvironmentFiles=")
    for line in evidence.text("guest/mountfsd-units").splitlines():
        directive = line.strip().split("=", 1)[0].strip()
        if directive in ("Environment", "EnvironmentFile", "PassEnvironment"):
            raise EvidenceError(f"a mountfsd unit or drop-in sets {directive}=")
    manager = [line.split("=", 1)[0] for line in evidence.text("guest/manager-environment").splitlines()]
    if forbidden(manager):
        raise EvidenceError(f"the manager environment sets {forbidden(manager)}")
    if evidence.line("guest/detect-virt-container") != "none" or [
        tab_fields(line, 2, "container-markers")
        for line in evidence.text("guest/container-markers").splitlines()
    ] != [[marker, "absent"] for marker in CONTAINER_MARKERS]:
        raise EvidenceError("the evidence guest runs in a container")
    init = tab_map(evidence.text("guest/pid1-namespaces"), "pid1-namespaces")
    daemon, worker = f"{systemd}/lib/systemd/systemd-mountfsd", f"{systemd}/lib/systemd/systemd-mountwork"
    executables = {}
    for pid in evidence.processes:
        base = f"guest/processes/{pid}"
        executables[pid] = evidence.line(f"{base}/exe")
        if executables[pid] not in (daemon, worker):
            raise EvidenceError(f"unexpected process in mountfsd's cgroup: {executables[pid]}")
        environ = evidence.raw(f"{base}/environ")
        if environ and not environ.endswith(b"\0"):
            raise EvidenceError(f"process {pid} environment is not NUL-terminated")
        names = [entry.split(b"=", 1)[0].decode("utf-8", "replace")
                 for entry in environ.split(b"\0")[:-1]]
        if forbidden(names):
            raise EvidenceError(f"mountfsd process {pid} sets {forbidden(names)}")
        namespaces = tab_map(evidence.text(f"{base}/namespaces"), "namespaces")
        if sorted(init) != ["mnt", "pid", "user"] or sorted(namespaces) != sorted(init) \
                or namespaces["pid"] != init["pid"] or namespaces["user"] != init["user"]:
            raise EvidenceError(f"mountfsd process {pid} is not in the host PID and user namespaces")
    if executables.get(service.get("MainPID")) != daemon or worker not in executables.values():
        raise EvidenceError("mountfsd's main process and at least one worker must be recorded")
    return {"service": service, "socket": socket, "processes": executables}

# --- Part (b): MountImage cases -------------------------------------------------


def readback_bytes() -> bytes:
    """The readback file build-images.sh writes, derived independently."""
    blocks = []
    for index in range(READBACK_BLOCKS):
        marker = f"PiglorOS #444 readback block {index:04d}\n".encode()
        blocks.append(marker + b"." * (4095 - len(marker)) + b"\n")
    return b"".join(blocks)


def image_verity(image: bytes) -> tuple[str, str, range]:
    """(root hash, salt, root partition byte range) of a systemd-repart DDI:
    the salt from the verity superblock of its second GPT partition, the root
    hash from the JSON in its third, both as lowercase hex."""
    if image[512:520] != b"EFI PART":
        raise EvidenceError("the recorded image has no 512-byte-sector GPT")
    first, count, size = struct.unpack_from("<QII", image, 512 + 72)
    entries, extents = [], []
    for index in range(count):
        entry = image[first * 512 + index * size:first * 512 + (index + 1) * size]
        if len(entry) < 48:
            raise EvidenceError("the recorded image's GPT is cut off")
        if entry[:16] != bytes(16):
            start, last = struct.unpack_from("<QQ", entry, 32)
            entries.append(image[start * 512:(last + 1) * 512])
            extents.append(range(start * 512, (last + 1) * 512))
    if len(entries) != 3:
        raise EvidenceError("the recorded image does not have exactly three partitions")
    verity, signature = entries[1], entries[2]
    # cryptsetup's `struct verity_sb`: signature, version and hash type at
    # 0, 8 and 12, the salt size at 80 and the salt from 88.
    if len(verity) < 120:
        raise EvidenceError("the recorded image's verity partition is shorter than its superblock and salt")
    if verity[:8] != b"verity\0\0":
        raise EvidenceError("the recorded image's verity partition has no verity superblock")
    if struct.unpack_from("<II", verity, 8) != (1, 1):
        raise EvidenceError("the recorded image's verity superblock is not version 1 with hash type 1")
    if struct.unpack_from("<H", verity, 80)[0] != 32:
        raise EvidenceError("the recorded image's verity salt is not 32 bytes")
    try:
        root_hash = json.loads(signature.split(b"\0", 1)[0])["rootHash"]
    except (ValueError, KeyError, TypeError) as error:
        raise EvidenceError("the recorded image's signature partition has no rootHash") from error
    if not isinstance(root_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", root_hash):
        raise EvidenceError("the recorded image's rootHash is not 64 lowercase hex digits")
    return root_hash, verity[88:120].hex(), extents[0]


def device_records(evidence: Evidence, name: str) -> tuple[list[list[str]], list[list[str]]]:
    loops, mappers = [], []
    for line in evidence.text(name).splitlines():
        fields = line.split("\t")
        if len(fields) != 6 or fields[0] not in ("loop", "dm"):
            raise EvidenceError(f"malformed {name} line: {line!r}")
        (loops if fields[0] == "loop" else mappers).append(fields[1:])
    return loops, mappers


def require_no_devices(evidence: Evidence, name: str) -> None:
    loops, mappers = device_records(evidence, name)
    if loops or mappers:
        raise EvidenceError(f"{name} shows a loop or device-mapper device: {loops + mappers}")


def report_lines(evidence: Evidence, case: str) -> list[list[str]]:
    if evidence.line(f"guest/cases/{case}/driver-status") != "0":
        raise EvidenceError(f"the {case} driver did not complete its protocol")
    return [line.split("\t") for line in evidence.text(f"guest/cases/{case}/report").splitlines()]


def check_arguments(evidence: Evidence, case: str, images: str, signer: str, description: str) -> None:
    expected = (f"{images}/{case if case != 'verity-d' else 'wrong-key'}.raw\n{images}/{signer}.der\n"
                f"{description}\n{images}/adapter\n{ADAPTER_ARGUMENT}\n")
    if evidence.text(f"guest/cases/{case}/arguments") != expected:
        raise EvidenceError(f"the {case} driver did not get the recorded image, signer, description "
                            "and adapter")


def static_executable(data: bytes, architecture: str, name: str) -> None:
    """Require a real, loadable static ELF executable of the architecture."""
    if len(data) < MIN_EXECUTABLE_BYTES or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1 \
            or data[6] != 1:
        raise EvidenceError(f"the {name} is not a 64-bit little-endian ELF executable")
    kind, machine, version = struct.unpack_from("<HHI", data, 16)
    if kind not in (2, 3) or machine != ELF_MACHINES[architecture] or version != 1:
        raise EvidenceError(f"the {name} is not an executable for {architecture}")
    offset, = struct.unpack_from("<Q", data, 32)
    size, count = struct.unpack_from("<HH", data, 54)
    if size < 56 or offset + size * count > len(data):
        raise EvidenceError(f"the {name} has a malformed program header table")
    segments = [struct.unpack_from("<IIQQQQQQ", data, offset + index * size) for index in range(count)]
    loads = [segment for segment in segments if segment[0] == PT_LOAD]
    if not loads:
        raise EvidenceError(f"the {name} has no loadable segment")
    if any(segment[0] == PT_INTERP for segment in segments):
        raise EvidenceError(f"the {name} is dynamically linked, so it cannot run inside the image's root")
    # A truncated file keeps its headers but loses what they map, and its
    # entry point must lie in a segment that is mapped and executable.
    if any(segment[2] + segment[5] > len(data) for segment in loads):
        raise EvidenceError(f"the {name} is truncated: a loadable segment reaches beyond the file")
    if any(segment[5] > segment[6] for segment in loads):
        raise EvidenceError(f"the {name} has a loadable segment whose file size exceeds its memory size")
    entry, = struct.unpack_from("<Q", data, 24)
    if not any(segment[1] & PF_X and segment[3] <= entry < segment[3] + segment[6] for segment in loads):
        raise EvidenceError(f"the {name}'s entry point is in no executable loadable segment")


def check_adapter(evidence: Evidence, architecture: str, positive: bytes) -> dict:
    """The image's /adapter is the real static executable, and the image holds it.

    The root is uncompressed EROFS, whose whole blocks of a file are stored
    contiguously but whose trailing partial block is stored inline next to
    the inode (FLAT_INLINE). So the adapter is found as its whole 4096-byte
    blocks exactly once, then its tail at least once. The tail has no
    position to check it at (the inode that holds it need not follow the
    blocks), so a tail of fewer than MIN_TAIL_BYTES is left to the staged
    SIM1's digest, which the positive case only mounts if activation read
    back, and a longer one must not be a single repeated byte, which any
    zero-filled block would contain.
    """
    adapter = evidence.raw("host/images/adapter")
    static_executable(adapter, architecture, "adapter")
    whole = len(adapter) - len(adapter) % EROFS_BLOCK
    blocks, tail = adapter[:whole], adapter[whole:]
    if positive.count(blocks) != 1:
        raise EvidenceError("the positive image does not carry the adapter exactly once")
    if len(tail) >= MIN_TAIL_BYTES and (len(set(tail)) < 2 or tail not in positive):
        raise EvidenceError("the positive image does not carry the adapter's tail")
    return {"adapter_sha256": hashlib.sha256(adapter).hexdigest(), "adapter_bytes": len(adapter)}


def check_held(evidence: Evidence, case: str, root: str, verity: tuple[str, str]) -> dict:
    """ADR-087 D.1 / Q7.13 / Q8.4: the live mount, dm-verity table and topology."""
    base = f"guest/cases/{case}"
    loops, mappers = device_records(evidence, f"{base}/devices-held")
    if len(loops) != 1 or len(mappers) != 1:
        raise EvidenceError(f"the held {case} root is not exactly one loop and one dm device")
    (loop, backing, resolved, _, partitions), (mapper, dm_name, dm_uuid, device, slaves) = loops[0], mappers[0]
    if not re.fullmatch(r"\d+:\d+", device):
        raise EvidenceError(f"the {case} dm device number {device!r} is malformed")
    if not re.fullmatch(r"/var/lib/pigloros/sandbox/images/[0-9a-f]{64}", backing) or resolved != backing:
        raise EvidenceError(f"the {case} loop backing file {backing!r} does not resolve in this namespace")
    if partitions != ",".join(f"{loop}p{index}" for index in (1, 2, 3)):
        raise EvidenceError(f"the {case} loop device does not carry the three loopNpK partitions")
    if not dm_uuid.startswith("CRYPT-VERITY-") or slaves != f"{loop}p1,{loop}p2":
        raise EvidenceError(f"the {case} dm device is not a CRYPT-VERITY- device over loopNp1 and loopNp2")
    tables = [line for line in evidence.text(f"{base}/dm-table-held").splitlines()
              if line.startswith(f"{dm_name}: ")]
    if len(tables) != 1:
        raise EvidenceError(f"dm-table-held has no single table for {dm_name}")
    table = tables[0].split()[1:]
    if len(table) < 15 or table[2:4] != ["verity", "1"] or table[6:8] != ["4096", "4096"] \
            or table[10] != "sha256":
        raise EvidenceError(f"the {case} live table is not a format-1 sha256 verity table: {table}")
    if (table[11], table[12]) != verity:
        raise EvidenceError(f"the {case} live table's root hash or salt differs from the image")
    optional = table[14:]
    if not table[13].isdigit() or int(table[13]) != len(optional):
        raise EvidenceError(f"the {case} live table's optional arguments are miscounted")
    if "root_hash_sig_key_desc" not in optional \
            or optional.index("root_hash_sig_key_desc") + 1 >= len(optional):
        raise EvidenceError(f"the {case} live table has no root_hash_sig_key_desc")
    signature_key = optional[optional.index("root_hash_sig_key_desc") + 1]
    mounts = []
    for line in evidence.text(f"{base}/mountinfo-held").splitlines():
        left, _, right = line.partition(" - ")
        fields, tail = left.split(), right.split()
        if len(fields) >= 6 and unescape_mount_field(fields[4]) == root:
            mounts.append((fields[2], fields[5].split(","), tail[:1],
                           unescape_mount_field(tail[1]) if len(tail) > 1 else None))
    if len(mounts) != 1 or mounts[0][0] != device or "ro" not in mounts[0][1] \
            or mounts[0][2] != ["erofs"] or not MOUNT_SOURCE.fullmatch(mounts[0][3] or ""):
        raise EvidenceError(f"the {case} root is not mounted once as read-only EROFS from its "
                            f"dm-verity device {device}: {mounts}")
    return {"loop": loop, "backing_file": backing, "partitions": partitions, "dm": mapper,
            "dm_name": dm_name, "dm_uuid": dm_uuid, "dm_device": device, "table": " ".join(table),
            "root_hash_sig_key_desc": signature_key}


def readback_records(evidence: Evidence, case: str) -> dict[str, tuple[str, str]]:
    records = {}
    for line in evidence.text(f"guest/cases/{case}/readback").splitlines():
        what, status, digest = tab_fields(line, 3, "readback")
        records[what] = (status, digest)
    if sorted(records) != ["block-0", "file"]:
        raise EvidenceError(f"the {case} readback does not cover the file and its first block")
    return records


def recorded_seconds(evidence: Evidence, case: str, what: str) -> float:
    """A case's recorded duration in seconds: kept in the verdict, not judged."""
    match = re.fullmatch(rf"{what}-seconds\t([0-9]+\.[0-9]{{2}})", evidence.line(f"guest/cases/{case}/timing"))
    if not match:
        raise EvidenceError(f"malformed {case} timing")
    return float(match.group(1))


def activation_seconds(evidence: Evidence, case: str) -> float:
    """Seconds from the driver's start to its activation report."""
    return recorded_seconds(evidence, case, "activation")


def check_mounted_case(evidence: Evidence, case: str, root_verity: tuple[str, str]) -> dict:
    base = f"guest/cases/{case}"
    report = report_lines(evidence, case)
    if len(report) != 3 or report[0][:2] != ["activation", "mounted"] or len(report[0]) != 4 \
            or not report[0][2].isdigit() or not ATTEMPT_ROOT.fullmatch(report[0][3]) \
            or report[1:] != [["release", "detached"], ["removal", "removed"]]:
        raise EvidenceError(f"the {case} case did not mount, detach and remove: {report}")
    held = check_held(evidence, case, report[0][3], root_verity)
    expected = readback_bytes()
    block = hashlib.sha256(expected[:4096]).hexdigest()
    records = readback_records(evidence, case)
    if records["block-0"] != ("0", block):
        raise EvidenceError(f"the {case} root's first readback block differs")
    if case == "positive" and records["file"] != ("0", hashlib.sha256(expected).hexdigest()):
        raise EvidenceError("the positive root's readback file differs from the image's")
    if case == "tampered" and (records["file"][0] == "0" or "Input/output error" not in records["file"][1]):
        raise EvidenceError("the tampered root's readback did not fail with EIO")
    for name in ("devices-before", "devices-after"):
        require_no_devices(evidence, f"{base}/{name}")
    check_runtime_after(evidence, case)
    return {"report": report, "held": held, "readback": records,
            "activation_seconds": activation_seconds(evidence, case)}


def check_refused_case(evidence: Evidence, case: str) -> dict:
    base = f"guest/cases/{case}"
    report = report_lines(evidence, case)
    if report != [["activation", "refused", "MethodRejected"], ["release", "none"], ["removal", "removed"]]:
        raise EvidenceError(f"mountfsd did not refuse the {case} case: {report}")
    for name in ("devices-before", "devices-after"):
        require_no_devices(evidence, f"{base}/{name}")
    check_runtime_after(evidence, case)
    return {"report": report, "activation_seconds": activation_seconds(evidence, case)}


def check_runtime_after(evidence: Evidence, case: str) -> None:
    """The attempt directory is gone; the registry keeps its records for (c)."""
    for line in evidence.text(f"guest/cases/{case}/runtime-after").splitlines():
        path = tab_fields(line, 3, "runtime-after")[0]
        if path.startswith("sandbox/attempts/"):
            raise EvidenceError(f"the {case} attempt directory remains: {path}")


def check_mountfsd_reply(evidence: Evidence, image_size: int) -> dict:
    base = "guest/cases/mountfsd-reply"
    if evidence.line(f"{base}/status") != "0":
        raise EvidenceError("the raw MountImage call failed")
    reply = evidence.json(f"{base}/reply")
    if not isinstance(reply, dict):
        raise EvidenceError("the raw MountImage reply is not an object")
    for key, expected in (("imageSize", image_size), ("sectorSize", 512)):
        if not isinstance(reply.get(key), int) or isinstance(reply.get(key), bool) or reply[key] != expected:
            raise EvidenceError(f"the raw MountImage reply's {key} is not {expected}")
    if reply.get("imagePolicy") != REPLY_POLICY:
        raise EvidenceError(f"the raw MountImage reply's imagePolicy {reply.get('imagePolicy')!r} is not "
                            f"{REPLY_POLICY}")
    partitions = reply.get("partitions")
    if not isinstance(partitions, list) or [
        (partition.get("designator"), partition.get("fileSystemType"))
        for partition in partitions if isinstance(partition, dict)
    ] != [("root", "erofs")]:
        raise EvidenceError("the raw MountImage reply does not describe exactly one EROFS root")
    for name in ("devices-before", "devices-after"):
        require_no_devices(evidence, f"{base}/{name}")
    return {"imageSize": reply["imageSize"], "sectorSize": reply["sectorSize"],
            "imagePolicy": reply.get("imagePolicy"),
            "cold_mountimage_seconds": recorded_seconds(evidence, "mountfsd-reply", "mountimage")}


def check_cases(evidence: Evidence, architecture: str, paths: dict, trusted: tuple[bytes, str],
                untrusted: tuple[bytes, str]) -> dict:
    """#444 part (b): real MountImage, readback, failure closure and cleanup."""
    if evidence.raw("host/images/positive.der") != trusted[0] \
            or evidence.raw("host/images/wrong-key.der") != untrusted[0]:
        raise EvidenceError("the images were not signed with the committed dev/test certificates")
    positive = evidence.raw("host/images/positive.raw")
    root_hash, salt, root_extent = image_verity(positive)
    verity = (root_hash, salt)
    if evidence.text("host/images/root-hash.txt") != root_hash:
        raise EvidenceError("root-hash.txt differs from the image's signed root hash")
    if image_verity(evidence.raw("host/images/wrong-key.raw"))[:2] != verity:
        raise EvidenceError("the wrong-key image does not carry the positive image's root hash and salt")
    tampered = evidence.raw("host/images/tampered.raw")
    offset = evidence.line("host/images/tampered-offset")
    if not offset.isdigit() or len(tampered) != len(positive) or int(offset) not in root_extent \
            or [index for index in range(len(positive)) if positive[index] != tampered[index]] != [int(offset)]:
        raise EvidenceError("the tampered image does not differ from the positive one in exactly one "
                            "root data byte at the recorded offset")
    images = paths["images"]
    for case, signer, description in (
        ("positive", "positive", trusted[1]), ("tampered", "tampered", trusted[1]),
        ("wrong-key", "wrong-key", untrusted[1]), ("verity-d", "wrong-key", untrusted[1]),
    ):
        check_arguments(evidence, case, images, signer, description)
    if evidence.text("guest/cases/verity-d-planted") != f"{PLANTED_CERTIFICATE}\tf\n":
        raise EvidenceError("the verity-d case did not plant exactly the untrusted certificate")
    if not re.search(r"device-mapper: verity: \S+: data block \d+ is corrupted",
                     evidence.text("guest/cases/kernel-log")):
        raise EvidenceError("the kernel log shows no dm-verity data block corruption")
    return {
        "adapter": check_adapter(evidence, architecture, positive),
        "root_hash": root_hash, "salt": salt, "tampered_offset": int(offset),
        **{case: check_mounted_case(evidence, case, verity) for case in MOUNTED_CASES},
        **{case: check_refused_case(evidence, case) for case in ("wrong-key", "verity-d")},
        "mountfsd_reply": check_mountfsd_reply(evidence, len(positive)),
    }



def link_names(evidence: Evidence, name: str) -> list[str]:
    names = []
    for line in evidence.text(name).splitlines():
        match = LINK_NAME.match(line)
        if not match:
            raise EvidenceError(f"malformed {name} line: {line!r}")
        names.append(match.group(1))
    return names


def address_set(evidence: Evidence, name: str) -> set[tuple[str, str, str]]:
    addresses = set()
    for line in evidence.text(name).splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[2] not in ("inet", "inet6"):
            raise EvidenceError(f"malformed {name} line: {line!r}")
        # `ip` prints a linked device as NAME@PEER.
        addresses.add((fields[1].split("@")[0], fields[2], fields[3]))
    return addresses


# The fields `ip route` prints after a loopback route's destination, with the
# values each may take; `linkdown` stands alone, `src` is the family's own
# loopback address and `metric` is a short ASCII number. Anything else (`via`,
# `gateway`, `nhid`, `encap`, `nexthop`, a global scope ...) is not the
# loopback's own, and no field or flag may appear twice.
ROUTE_FIELDS = {"dev": {"lo"}, "table": {"local", "main"}, "proto": {"kernel"}, "scope": {"host", "link"},
                "src": None, "metric": None, "pref": {"medium"}}
ROUTE_FLAGS = {"linkdown"}
METRIC_DIGITS = 10


def route_fields(fields: list[str], src: set[str]) -> dict[str, str] | None:
    """The `key value` pairs and flags of a route's tail, or None if any is foreign or repeated."""
    pairs, index = {}, 0
    while index < len(fields):
        key = fields[index]
        if key in pairs:
            return None
        if key in ROUTE_FLAGS:
            pairs[key] = ""
            index += 1
            continue
        if key not in ROUTE_FIELDS or index + 1 >= len(fields):
            return None
        value = fields[index + 1]
        allowed = src if key == "src" else ROUTE_FIELDS[key]
        if allowed is None:
            valid = value.isascii() and value.isdigit() and len(value) <= METRIC_DIGITS
        else:
            valid = value in allowed
        if not valid:
            return None
        pairs[key] = value
        index += 2
    return pairs


def require_loopback_routes(evidence: Evidence, name: str, family: dict) -> list[str]:
    """Every route is one of the loopback's own, and the host route is there.

    A route is `[KIND] DESTINATION` and then only the fields of ROUTE_FIELDS,
    each at most once, with `dev lo`. A kinded route (`local`, `broadcast`,
    `multicast`) is in the local table. IPv6 may also hold the `::1` host route
    without a kind in the main table, which some kernels print with no `table`
    field; the same route unkinded in the local table is refused, because the
    kernel always names a local-table route's kind.
    """
    routes = evidence.text(name).splitlines()
    seen = set()
    for line in routes:
        fields = line.split()
        if not fields:
            raise EvidenceError(f"{name} holds a blank line")
        kind = fields[0] if fields[0] in ROUTE_KINDS else None
        destination = fields[1 if kind else 0] if len(fields) > 1 else ""
        pairs = route_fields(fields[(2 if kind else 1):], family["src"])
        allowed = family["kinds"].get(kind, set()) if kind else family["unicast"]
        if kind:
            table_ok = pairs is not None and pairs.get("table") == "local"
        else:
            table_ok = pairs is not None and pairs.get("table") in (None, "main")
        if pairs is None or pairs.get("dev") != "lo" or destination not in allowed or not table_ok \
                or (not kind and destination not in family["main"]):
            raise EvidenceError(f"{name} holds a route other than the loopback's own: {line!r}")
        seen.add(destination)
    if not seen & family["required"]:
        raise EvidenceError(f"{name} lacks the loopback host route: {routes}")
    return routes


def check_network_case(evidence: Evidence, name: str, value: str, init: tuple[str, list[str]]) -> dict:
    base = f"guest/network/{name}"
    if evidence.line(f"{base}/sysctl") != value:
        raise EvidenceError(f"{name} did not run with net.core.fb_tunnels_only_for_init_net={value}")
    status = evidence.line(f"{base}/status")
    stderr = evidence.text(f"{base}/stderr").strip(" \t\r\n")
    present = sorted(probe for probe in NETWORK_PROBE_FILES if (evidence.root / base / probe).exists())
    if status != "0":
        silent = "" if stderr else " (empty: systemd-run printed nothing)"
        raise EvidenceError(f"the {name} PrivateNetwork= unit did not complete (status {status}); "
                            f"stderr: {stderr[:400]!r}{silent}; probe files written: {present}; "
                            f"look in {base}/journal")
    if stderr:
        raise EvidenceError(f"the {name} PrivateNetwork= unit wrote to stderr: {stderr[:400]!r}")
    if present != sorted(NETWORK_PROBE_FILES):
        raise EvidenceError(f"the {name} PrivateNetwork= unit completed but wrote only {present}")
    netns = evidence.line(f"{base}/netns")
    if not re.fullmatch(r"net:\[[0-9]+\]", netns) or netns == init[0]:
        raise EvidenceError(f"the {name} unit did not run in a network namespace of its own")
    links = link_names(evidence, f"{base}/links")
    addresses = address_set(evidence, f"{base}/addrs")
    extra = [link for link in links if link != "lo"]
    if links.count("lo") != 1 or len(set(links)) != len(links) or not addresses >= LOOPBACK_ADDRESSES:
        raise EvidenceError(f"the {name} unit lacks exactly one lo with 127.0.0.1/8 and ::1/128: "
                            f"{links} {sorted(addresses)}")
    if value == "0":
        # The control: the fallback device of every loaded tunnel module
        # appears, and each is one the host has too.
        if not FALLBACK_DEVICES <= set(extra) or any(link not in init[1] for link in extra):
            raise EvidenceError(f"with value 0 the unit lacks the host's fallback tunnel devices: {links}")
    elif extra or addresses != LOOPBACK_ADDRESSES:
        raise EvidenceError(f"the {name} unit holds more than lo with 127.0.0.1/8 and ::1/128: "
                            f"{links} {sorted(addresses)}")
    return {"links": links, "addresses": sorted(addresses),
            "routes4": require_loopback_routes(evidence, f"{base}/routes4", ROUTES4_ALLOWED),
            "routes6": require_loopback_routes(evidence, f"{base}/routes6", ROUTES6_ALLOWED)}


def execute_observations(report: list[str]) -> dict[tuple[str, ...], list[str]]:
    """Parse the closed execute report, including indexed raw SAU1 digests."""
    seen: dict[tuple[str, ...], list[str]] = {}
    for line in report:
        fields = line.split("\t")
        if not fields or not fields[0]:
            raise EvidenceError(f"the execute report has a malformed line: {line!r}")
        width = 1
        if fields[0] in {"raw", "bundle-record"}:
            width = 3 if fields[:2] == ["raw", "sau1"] else 2
        key = tuple(fields[:width])
        if len(fields) <= width or key in seen:
            raise EvidenceError(f"the execute report has a malformed or repeated line: {line!r}")
        if key not in {
            ("execute",), ("outcome",), ("attempt",), ("events",), ("ready1",), ("release1",), ("bundle",), ("cancel",), ("signal",),
            ("rqe1",), ("koe1",), ("termination",), ("agr1",), ("output",),
            ("raw", "agr1"), ("raw", "spr1"), ("raw", "spy1"),
        } and not (
            len(key) == 3 and key[:2] == ("raw", "sau1")
            and re.fullmatch(r"0|[1-9][0-9]*", key[2])
        ) and key[:1] != ("bundle-record",):
            raise EvidenceError(f"the execute report has an unknown key: {line!r}")
        values = fields[width:]
        if key == ("attempt",) and (
            len(values) != 1 or not re.fullmatch(r"[0-9a-f]{32}", values[0])
        ):
            raise EvidenceError(f"the execute report has a malformed attempt identity: {line!r}")
        if key == ("output",) and (
            len(values) != 2
            or not re.fullmatch(r"0|[1-9][0-9]*", values[0])
            or not HEX_DIGEST.fullmatch(values[1])
            or values[1] == "0" * 64
        ):
            raise EvidenceError(f"the execute report has a malformed output line: {line!r}")
        seen[key] = values
    return seen


def has_one_nonzero_digest(values: list[str]) -> bool:
    return (
        len(values) == 1
        and HEX_DIGEST.fullmatch(values[0]) is not None
        and values[0] != "0" * 64
    )


def reconciliation_failure(evidence: Evidence, base: str) -> str:
    """The runtime's last failed-reconciliation line, quoted, or nothing."""
    lines = [line for line in evidence.text(f"{base}/runtime-log").splitlines()
             if "restart reconciliation failed" in line]
    return f"; runtime log: {lines[-1][:400]!r}" if lines else ""


def check_execute(evidence: Evidence, base: str, name: str) -> dict:
    """Bind the case's signed selector outcome and the manager's result to one attempt."""
    execute_case = EXECUTE_CASES[name]
    expected_outcome = execute_case.expected_outcome
    terminal_code = execute_case.terminal_code
    journal_result = execute_case.journal_result
    released = journal_result is not None
    if terminal_code is None:
        expected_events = RELEASED_EVENTS
    elif released:
        expected_events = (*RELEASED_EVENTS, terminal_code)
    else:
        expected_events = (terminal_code,)
    report = evidence.text(f"{base}/execute-report").splitlines()
    if evidence.line(f"{base}/execute-status") != "0" or report[:1] != ["execute\texecuted"]:
        raise EvidenceError(f"the {name} execute exchange did not execute: {report[:1]}; stderr: "
                            f"{evidence.text(f'{base}/execute-stderr').strip()[:400]!r}"
                            f"{reconciliation_failure(evidence, base)}")
    seen = execute_observations(report)
    expected_cancel = ["cancelled-and-cleaned"] if name == "cancelled" else None
    if seen.get(("cancel",)) != expected_cancel:
        raise EvidenceError(f"the {name} fixture has no matching authenticated cancel result")
    expected_signal = ["adapter-killed"] if name == "signal" else None
    if seen.get(("signal",)) != expected_signal:
        raise EvidenceError(f"the {name} fixture has no matching pidfd signal result")
    if seen.get(("outcome",)) != [expected_outcome]:
        raise EvidenceError(f"the {name} attempt outcome is {seen.get(('outcome',))}, not {expected_outcome}")
    for ordinal in ("ready1", "release1"):
        presence = "present" if released else "absent"
        if seen.get((ordinal,)) != [presence]:
            raise EvidenceError(f"the {name} receipt has no {ordinal} {presence} observation: {seen.get((ordinal,))}")
    events = seen.get(("events",))
    if events != [",".join(expected_events)]:
        raise EvidenceError(f"the {name} execute report has invalid lifecycle events")
    for key in EXECUTE_DIGESTS + tuple(("raw", raw) for raw in EXECUTE_RAW):
        key = (key,) if isinstance(key, str) else key
        value = seen.get(key, [""])
        if not has_one_nonzero_digest(value):
            raise EvidenceError(f"the {name} execute report has no nonzero digest for {' '.join(key)}")
    sau1_keys = [key for key in seen if key[:2] == ("raw", "sau1")]
    if not sau1_keys:
        raise EvidenceError(f"the {name} execute report names no SAU1 record or no events")
    if {key[2] for key in sau1_keys} != {str(index) for index in range(len(expected_events))}:
        raise EvidenceError(f"the {name} execute report needs one raw SAU1 record per event in order")
    for key in sau1_keys:
        value = seen[key]
        if not has_one_nonzero_digest(value):
            raise EvidenceError(f"the {name} execute report has no nonzero digest for {' '.join(key)}")
    output = seen.get(("output",))
    if terminal_code is None and (output is None or output[0] == "0"):
        raise EvidenceError(f"the {name} Completed fixture has no nonempty output")
    if terminal_code is not None and output is not None:
        raise EvidenceError(f"the {name} failed fixture has signed output")
    attempt = seen.get(("attempt",))
    if attempt is None or attempt[0] == "0" * 32:
        raise EvidenceError(f"the {name} execute report has no valid attempt identity")
    if seen.get(("bundle",)) != ["verified"]:
        raise EvidenceError(f"the {name} selector did not verify the terminal bundle")
    check_execute_bundle(evidence, base, seen, len(expected_events), released, name == "runtime-timeout",
                         journal_result)
    unit = f"pigloros-attempt-{attempt[0]}.service"
    prefix = rf"^\[[^\]]+\] \S+ systemd\[1\]: {re.escape(unit)}: "
    journal = evidence.text(f"{base}/attempt-journal")
    if journal_result is None:
        if names_unit_on_manager_line(journal, unit):
            raise EvidenceError(f"the {name} failure started an attempt unit")
    elif not re.search(prefix + re.escape(journal_result) + "$", journal, re.M):
        raise EvidenceError(f"the {name} attempt unit {unit} has no {journal_result.removesuffix('.')} line from systemd[1]")
    if name == "straggler":
        if evidence.line(f"{base}/straggler-scan-status") != "0":
            raise EvidenceError("the guest could not scan its processes for the straggler's orphan")
        if evidence.text(f"{base}/straggler-processes") != "":
            raise EvidenceError("the straggler adapter's orphan outlived the completed attempt: "
                                f"{evidence.text(f'{base}/straggler-processes').strip()[:400]!r}")
    return {"outcome": expected_outcome, "events": events[0]}


def names_unit_on_manager_line(journal: str, unit: str) -> bool:
    """Whether a line from PID 1 names the unit."""
    pattern = (
        rf"^\[[^\]]+\] \S+ systemd\[1\]: [^\n]*"
        rf"(?<![a-zA-Z0-9_.-]){re.escape(unit)}(?![a-zA-Z0-9_-])"
    )
    return re.search(pattern, journal, re.M) is not None


def check_execute_bundle(evidence: Evidence, base: str, observations: dict,
                         audit_count: int, released: bool, expect_timeout: bool,
                         journal_result: str | None) -> None:
    # The certificate extraction CLI runs with Python's isolated mode.
    from qemu_timeout_proof import MAX_RECORD_BYTES, TimeoutProofError, check_timeout_proof, tme2_binding

    path = f"{base}/execute-bundle"
    directory = evidence.root / path
    expected = {"agr1", "rqe1", "koe1", "tme2", "spr1", "spy1"}
    if released:
        expected.update(("ready1", "release1"))
    expected.update(f"sau1-{index}" for index in range(audit_count))
    if not directory.is_dir() or {entry.name for entry in directory.iterdir()} != expected:
        raise EvidenceError("the execute bundle is incomplete or contains unexpected records")
    hashes = {key[1]: values for key, values in observations.items() if key[0] == "bundle-record"}
    if set(hashes) != expected:
        raise EvidenceError("the guest verifier hashes do not cover exactly the execute bundle")
    records = {}
    for name, digest in hashes.items():
        with (directory / name).open("rb") as stream:
            raw = stream.read(MAX_RECORD_BYTES + 1)
        if not raw or len(raw) > MAX_RECORD_BYTES or digest != [hashlib.sha256(raw).hexdigest()]:
            raise EvidenceError(f"the execute bundle record {name} differs from the guest verifier's record")
        records[name] = raw
    try:
        timed_out = check_timeout_proof(records["tme2"])
        attempt_id, service_result, termination = tme2_binding(records["tme2"])
    except TimeoutProofError as error:
        raise EvidenceError(f"the execute bundle has invalid TME2 timeout evidence: {error}") from error
    if timed_out != expect_timeout:
        raise EvidenceError("the TME2 timeout proof does not match the execute fixture")
    if [attempt_id.hex()] != observations.get(("attempt",)):
        raise EvidenceError("the TME2 attempt identity differs from the execute report's attempt")
    if [termination.hex()] != observations.get(("termination",)):
        raise EvidenceError("the TME2 digest differs from the execute report's termination digest")
    if service_result != JOURNAL_SERVICE_RESULTS.get(journal_result):
        raise EvidenceError(f"the TME2 service result {service_result} differs from the attempt unit's "
                            f"journal result {journal_result!r}")

    if base == "guest/daemon/cpu-throttling":
        check_cpu_throttling(evidence.line(f"{base}/cpu-max"), attempt_id.hex(), records["tme2"])


def check_cpu_throttling(cpu_max: str, attempt_id: str, tme2: bytes) -> None:
    from qemu_timeout_proof import TimeoutProofError, tme2_cpu_snapshots

    try:
        inode, baseline, terminal = tme2_cpu_snapshots(tme2)
    except TimeoutProofError as error:
        raise EvidenceError(f"invalid TME2 CPU snapshots: {error}") from error
    reading = re.fullmatch(r"([^\t]+)\t([0-9]{1,20})\t([0-9]{1,20}) ([0-9]{1,20})", cpu_max)
    if reading is None or reading[1] != f"pigloros-attempt-{attempt_id}.service":
        raise EvidenceError("cpu.max readback does not identify the completed attempt")
    observed_inode, quota, period = map(int, reading.groups()[1:])
    if observed_inode != inode or not 1_000 <= period <= 1_000_000 or quota != period * 3 // 4:
        raise EvidenceError("cpu.max readback differs from the staged 75% CPU quota or cgroup")

    for name in (b"nr_throttled", b"throttled_usec"):
        pattern = rb"^" + name + rb" ([0-9]{1,20})$"
        before = re.findall(pattern, baseline, re.M)
        after = re.findall(pattern, terminal, re.M)
        if len(before) != 1 or len(after) != 1 or int(after[0]) <= int(before[0]):
            raise EvidenceError(f"cpu.stat {name.decode('ascii')} did not increase during the attempt")


def check_provider_death(evidence: Evidence, base: str, original_pid: str, log: str) -> dict:
    if evidence.line(f"{base}/execute-status") != "0":
        raise EvidenceError(f"the selector could not observe provider death: {evidence.text(f'{base}/execute-stderr')[:400]}")
    report = execute_observations(evidence.text(f"{base}/execute-report").splitlines())
    attempt, digest = report.get(("attempt",), ["0" * 32])[0], report.get(("agr1",), [""])[0]
    if (set(report) != {("attempt",), ("agr1",), ("execute",)}
            or report[("execute",)] != ["provider-died"]
            or attempt == "0" * 32 or not HEX_DIGEST.fullmatch(digest) or digest == "0" * 64
            or len(report[("agr1",)]) != 1):
        raise EvidenceError("the provider-death report did not bind interrupted execution to AGR1")
    bundle = evidence.root / base / "execute-bundle"
    if not bundle.is_dir() or any(bundle.iterdir()):
        raise EvidenceError("the dead provider emitted a terminal bundle or left no empty bundle directory")
    unit = f"pigloros-attempt-{attempt}.service"
    if not names_unit_on_manager_line(evidence.text(f"{base}/attempt-journal"), unit):
        raise EvidenceError(f"the journal never shows the attempt unit {unit} from systemd[1]")
    killed = re.search(
        r"^\[[^\]]+\] \S+ systemd\[1\]: piglor-sandbox-runtime\.service: Main process exited, code=killed, status=9/KILL$",
        log, re.M,
    )
    if killed is None:
        raise EvidenceError("systemd did not report the provider's SIGKILL exit")
    if evidence.line(f"{base}/recovery-reconcile") != "0":
        raise EvidenceError("the recovered provider's restart reconciliation did not finish in time")
    restarted_log = log[killed.end():]
    second_start = re.search(
        r"^\[[^\]]+\] \S+ systemd\[1\]: Started .* provider-runtime\.$", restarted_log, re.M,
    )
    if second_start is None:
        raise EvidenceError("the journal never shows the provider restarting after its SIGKILL")
    recovered_log = restarted_log[second_start.end():]
    if "restart reconciliation failed" in recovered_log:
        raise EvidenceError("the recovered provider's restart reconciliation failed")
    retired = re.search(
        rf"^\[[^\]]+\] \S+ \S+: (?:retired held|stopped surviving) attempt unit {re.escape(unit)}$",
        recovered_log, re.M,
    )
    if retired is None:
        raise EvidenceError("the recovered provider did not record retiring or stopping the surviving attempt unit")
    if re.search(
        r"^\[[^\]]+\] \S+ \S+: pos-sandboxd: restart reconciliation finished$",
        recovered_log[retired.end():], re.M,
    ) is None:
        raise EvidenceError("the recovered provider did not record finishing its restart reconciliation")
    state = properties(evidence, f"{base}/recovery-state")
    restarted = state.get("MainPID", "")
    if (evidence.line(f"{base}/recovery-status") != "0" or not restarted.isdigit()
            or restarted in ("0", original_pid) or state.get("Result") != "success"
            or state.get("ActiveState") != "active" or state.get("SubState") != "running"):
        raise EvidenceError(f"the provider did not restart and reach READY: {evidence.text(f'{base}/recovery-stderr')[:400]}")
    for record in ("recovery-unit", "recovery-cgroup", "recovery-mounts", "recovery-attempt-files"):
        if evidence.text(f"{base}/{record}"):
            raise EvidenceError(f"the recovered provider left the original attempt behind ({record})")
    return {"outcome": "ProviderDied", "restarted_pid": int(restarted)}


def check_daemon_case(evidence: Evidence, name: str) -> dict:
    """The composed runtime started as exactly the staged provider binary and was stopped."""
    base = f"guest/daemon/{name}"
    report = evidence.text(f"{base}/stage-report").splitlines()
    fields = report[0].split("\t") if report else []
    if evidence.line(f"{base}/stage-status") != "0" or len(fields) != 2 or fields[0] != "staged" \
            or not PROVIDER_BINARY_PATH.fullmatch(fields[1]) or report[1:] != ["unstaged"]:
        raise EvidenceError(f"the {name} stager did not stage and unstage the provider: {report}; "
                            f"stderr: {evidence.text(f'{base}/stage-stderr').strip()[:400]!r}")
    if evidence.text(f"{base}/leftover-units") != "":
        raise EvidenceError(f"an earlier case left attempt units behind before {name} started: "
                            f"{evidence.text(f'{base}/leftover-units').strip()[:400]!r}")
    binary = fields[1]
    started = (evidence.root / base / "runtime-log").exists()
    if not started or evidence.line(f"{base}/start-status") != "0" or evidence.line(f"{base}/stop-status") != "0":
        log = evidence.text(f"{base}/runtime-log") if (evidence.root / base / "runtime-log").exists() else ""
        start_journal = evidence.text(f"{base}/start-journal") \
            if (evidence.root / base / "start-journal").exists() else ""
        start_stderr = evidence.text(f"{base}/start-stderr").strip(" \t\r\n")[:400]
        start_state = evidence.text(f"{base}/start-state") \
            if (evidence.root / base / "start-state").exists() else ""
        raise EvidenceError(f"the {name} runtime unit did not start and stop cleanly; "
                            f"start stderr: {start_stderr!r}; "
                            f"state after the start: {start_state.split()!r}; "
                            f"journal after the start: {start_journal.strip()[-600:]!r}; "
                            f"log: {log.strip()[-600:]!r}")
    check_launcher(evidence, base, binary)
    # The runtime refuses step 7 below 1 (ADR-069 R14 N12), so a start that proves anything ran at
    # at least 1; the guest gets it from the production sysctl.d drop-in.
    sysctl = evidence.line(f"{base}/fb-tunnels-sysctl")
    if not (re.fullmatch(r"[0-9]{1,9}", sysctl) and int(sysctl) >= 1):
        raise EvidenceError(f"the {name} runtime started with net.core.fb_tunnels_only_for_init_net="
                            f"{sysctl!r}, below the 1 that the provider requires")
    unit = properties(evidence, f"{base}/runtime-properties")
    for key, expected in RUNTIME_UNIT_PROPERTIES.items():
        if unit.get(key) != expected:
            raise EvidenceError(f"the {name} runtime unit has {key}={unit.get(key)!r}, not {expected!r}")
    # systemctl show omits some empty lists instead of printing them.
    for key in EMPTY_UNIT_PROPERTIES:
        if unit.get(key, "") != "":
            raise EvidenceError(f"the {name} runtime unit has {key}={unit[key]!r}")
    check_credentials(evidence, f"{base}/runtime-credentials", name)
    # One ExecStart entry, for exactly the binary and argv, that does not ignore errors.
    exec_start = unit.get("ExecStart", "")
    if not unit.get("MainPID", "").isdigit() or int(unit["MainPID"]) == 0 \
            or exec_start.count("path=") != 1 \
            or f"path={binary} ; argv[]={binary} provider-runtime ; ignore_errors=no ;" not in exec_start:
        raise EvidenceError(f"the {name} runtime unit does not run {binary} provider-runtime: {unit.get('ExecStart')!r}")
    if evidence.line(f"{base}/runtime-exe") != binary:
        raise EvidenceError(f"the {name} runtime process is not the staged provider binary")
    log = evidence.text(f"{base}/runtime-log")
    stop_log = TIMING_LINE.sub("", log)
    if name == "provider-death":
        stop_log = stop_log.replace("piglor-sandbox-runtime.service: Failed with result 'signal'.", "")
    failures = [marker for marker in STOP_FAILURES if marker in stop_log]
    if not RUNTIME_STOPPED.search(log) or failures:
        raise EvidenceError(f"the {name} runtime unit did not stop with Result=success: "
                            f"{failures or 'no Stopping and Deactivated successfully lines from systemd[1]'}; "
                            f"log: {log.strip()[-600:]!r}")
    execution = (check_provider_death(evidence, base, unit["MainPID"], log) if name == "provider-death"
                 else check_execute(evidence, base, name))
    # A mount that outlives the runtime is a leak; the collector writes both files empty when
    # nothing leaked and every detach succeeded.
    for leftover in ("leftover-mounts", "leftover-umount-failures"):
        if evidence.text(f"{base}/{leftover}") != "":
            raise EvidenceError(f"the {name} runtime left mounts behind ({leftover}): "
                                f"{evidence.text(f'{base}/{leftover}').strip()[:400]!r}")
    tree = {}
    for line in evidence.text(f"{base}/runtime-tree").splitlines():
        path, kind, mode = tab_fields(line, 3, "runtime-tree")
        tree[path] = (kind, mode)
    for endpoint in RUNTIME_ENDPOINTS:
        if tree.get(endpoint, ("", ""))[0] != "s":
            raise EvidenceError(f"the {name} runtime bound no socket at /run/pigloros/{endpoint}")
        if tree[endpoint][1] != ENDPOINT_MODE:
            raise EvidenceError(f"the {name} runtime socket {endpoint} has mode {tree[endpoint][1]}, "
                                f"not {ENDPOINT_MODE}")
    loose = sorted(path for path, (kind, mode) in tree.items() if kind == "d" and mode != DIRECTORY_MODE)
    if loose:
        raise EvidenceError(f"the {name} runtime directories {loose} are not mode {DIRECTORY_MODE}")
    return {"binary": binary, "properties": unit, "execution": execution,
            "endpoints": {e: tree[e] for e in RUNTIME_ENDPOINTS}}


def signed_record(record: bytes, magic: str, limit: int) -> tuple[bytes, bytes]:
    """The unsigned array's bytes and the self-digest of a signed three element record.

    The digest must be the BLAKE3 of the record's domain and the exact unsigned array.
    """
    tail = len(DIGEST_HEAD) + DIGEST_BYTES + len(SIGNATURE_HEAD) + SIGNATURE_BYTES
    digest_end = len(record) - len(SIGNATURE_HEAD) - SIGNATURE_BYTES
    digest_start = digest_end - DIGEST_BYTES
    if not tail < len(record) <= limit or record[:1] != b"\x83" \
            or record[digest_start - len(DIGEST_HEAD):digest_start] != DIGEST_HEAD \
            or record[digest_end:digest_end + len(SIGNATURE_HEAD)] != SIGNATURE_HEAD:
        raise EvidenceError(f"the captured {magic} is not a signed three element record")
    unsigned = record[1:digest_start - len(DIGEST_HEAD)]
    digest = record[digest_start:digest_end]
    if golden.blake3(f"PiglorOS.{magic}.v1\0".encode() + unsigned) != digest:
        raise EvidenceError(f"the captured {magic} does not carry its own digest")
    return unsigned, digest


def sdy1_spm1_digest(sdy1: bytes) -> bytes:
    """The SPM1 digest a captured SDY1 names, after its request identity is checked."""
    unsigned, _ = signed_record(sdy1, "SDY1", SDY1_MAX_BYTES)
    request_end = len(SDY1_UNSIGNED_HEAD) + len(DESCRIBE_REQUEST_ID)
    digest_start = request_end + len(DIGEST_HEAD)
    if not unsigned.startswith(SDY1_UNSIGNED_HEAD) \
            or unsigned[len(SDY1_UNSIGNED_HEAD):request_end] != DESCRIBE_REQUEST_ID \
            or unsigned[request_end:digest_start] != DIGEST_HEAD:
        raise EvidenceError("the captured SDY1 does not answer the collector's describe request")
    return unsigned[digest_start:digest_start + DIGEST_BYTES]


def check_provider_describe(evidence: Evidence) -> dict:
    """The raw first-describe SDY1 and the SPM1 it names, as the collector captured them."""
    base = f"guest/daemon/{DESCRIBE_CASE}"
    if evidence.line(f"{base}/describe-status") != "0" \
            or evidence.text(f"{base}/describe-report") != "describe\tcaptured\n":
        raise EvidenceError("the provider describe was not captured: "
                            f"{evidence.text(f'{base}/describe-stderr').strip()[:400]!r}")
    sdy1, spm1 = evidence.raw(f"{base}/sdy1"), evidence.raw(f"{base}/spm1")
    _, digest = signed_record(spm1, "SPM1", SPM1_MAX_BYTES)
    if sdy1_spm1_digest(sdy1) != digest:
        raise EvidenceError("the captured SDY1 names a different SPM1 than the captured one")
    return {"sdy1_bytes": len(sdy1), "spm1_bytes": len(spm1), "spm1_digest": digest.hex()}


def check_provider_subject(evidence: Evidence, architecture: str, reviewer_key_id: str) -> dict:
    """The tested provider's PCR1 digests and the unsigned PCR1 of the architecture."""
    base = f"guest/daemon/{DESCRIBE_CASE}"
    try:
        subject = records.conformance_subject(evidence.raw(f"{base}/sdy1"), evidence.raw(f"{base}/spm1"))
        unsigned = pcr1.pcr1_unsigned(
            architecture, subject, pcr1.pcf1_digest(pcr1.CASES_VECTOR.read_bytes()), reviewer_key_id)
    except (records.RecordError, pcr1.ReportError) as error:
        raise EvidenceError(f"the provider records do not give a PCR1 subject: {error}") from error
    return {"subject": {name: value.hex() for name, value in subject._asdict().items()},
            "pcr1_unsigned": {"encoding": unsigned.encoding.hex(),
                              "report_digest": unsigned.report_digest.hex()}}


def check_credentials(evidence: Evidence, path: str, name: str) -> None:
    """Each credential list of the runtime unit is present and empty (R11 5.2)."""
    seen = {}
    for line in evidence.text(path).splitlines():
        key, _, value = line.partition("\t")
        try:
            document = json.loads(value)
        except json.JSONDecodeError:
            document = None
        if key in seen or not isinstance(document, dict) or not isinstance(document.get("data"), list) \
                or document.get("type") != CREDENTIAL_PROPERTIES.get(key):
            raise EvidenceError(f"the {name} runtime unit's credential line is malformed or of the wrong "
                                f"type: {line!r}")
        seen[key] = document["data"]
    if sorted(seen) != sorted(CREDENTIAL_PROPERTIES):
        raise EvidenceError(f"the {name} runtime unit's credential properties are {sorted(seen)}, "
                            f"not {sorted(CREDENTIAL_PROPERTIES)}")
    held = sorted(key for key, data in seen.items() if data)
    if held:
        raise EvidenceError(f"the {name} runtime unit has credentials: {held}")


def check_launcher(evidence: Evidence, base: str, binary: str) -> None:
    """The provider executable is the statically linked pos-sandboxd the attempt units bind."""
    digest = evidence.line(f"{base}/launcher-sha256").split("  ")
    if len(digest) != 2 or not re.fullmatch(r"[0-9a-f]{64}", digest[0]) or not digest[1].startswith("/nix/store/"):
        raise EvidenceError(f"the {base} launcher digest line is malformed")
    headers = evidence.text(f"{base}/launcher-program-headers")
    if not re.search(r"^\s*Type:\s+(EXEC|DYN) ", headers, re.M) or re.search(r"\bINTERP\b", headers) \
            or not re.search(r"^\s*LOAD\s", headers, re.M) or "(NEEDED)" in headers:
        raise EvidenceError(f"the {base} launcher is not a loadable statically linked ELF file")
    # The copy the stager installed is the launcher, byte for byte.
    installed = evidence.line(f"{base}/provider-sha256").split("  ")
    if len(installed) != 2 or installed[0] != digest[0] or installed[1] != binary:
        raise EvidenceError(f"the {base} installed provider executable is not the launcher: {installed}")


def check_daemon(evidence: Evidence) -> dict:
    return {name: check_daemon_case(evidence, name) for name in DAEMON_CASES}


def check_terminal_i13(evidence: Evidence) -> dict:
    """Require the guest's I13 observation from the live stop-post helper."""
    if evidence.line("guest/terminal-i13-status") != "0":
        diagnostic = evidence.text("guest/terminal-i13-stderr").strip()
        raise EvidenceError(f"the terminal I13 fixture failed: {diagnostic[:400]!r}")
    report = evidence.text("guest/terminal-i13")
    observed = re.fullmatch(
        r"i13\tverified\nlauncher-exit\t64\ncontrol-pid\t([1-9][0-9]*)\n"
        r"stdin-pipe\t([1-9][0-9]*)\t\2\nstdout-pipe\t([1-9][0-9]*)\t\3\n"
        r"stderr\t/dev/null\nstdout-queue\t0\teagain\n", report
    )
    if observed is None or observed[2] == observed[3]:
        raise EvidenceError("the terminal I13 fixture did not prove distinct inherited pipes and empty stdout")
    return {"launcher_exit": 64, "control_pid": int(observed[1]), "stdout_queue": 0,
            "stdout_read": "eagain"}


PROC_GONE = re.compile(r"cat: /proc/self/fd/[0-9]+/comm: No such (?:process|file or directory)")


def check_proc_directory(evidence: Evidence) -> dict:
    """A /proc/PID directory descriptor stops resolving once its task is reaped."""
    rows = evidence.text("guest/proc-directory").splitlines()
    if len(rows) != 2:
        raise EvidenceError(f"the /proc directory probe must hold a live and a reaped row: {rows!r}")
    live, reaped = rows
    live_row, reaped_row = live.split("\t"), reaped.split("\t")
    if live_row[0] != "live" or len(live_row) != 3 or live_row[1] != "0" or not live_row[2]:
        raise EvidenceError(f"the /proc directory descriptor did not resolve a live task: {live!r}")
    if reaped_row[0] != "reaped" or len(reaped_row) != 3 \
            or not re.fullmatch(r"[1-9][0-9]*", reaped_row[1]) or not PROC_GONE.fullmatch(reaped_row[2]):
        raise EvidenceError(f"the /proc directory descriptor still resolves a reaped task: {reaped!r}")
    return {"kernel_series": KERNEL_SERIES, "live": live_row[2], "reaped_status": int(reaped_row[1])}


def check_network(evidence: Evidence) -> dict:
    """ADR-069 R14: the unit holds only lo whenever the sysctl is at least 1."""
    # The packaged value: the production sysctl.d drop-in sets 1 (the kernel's own default, 0, is
    # what the cases below set explicitly as the control).
    if evidence.line("guest/network/boot-sysctl") != "1":
        raise EvidenceError("the packaged guest does not boot with net.core.fb_tunnels_only_for_init_net=1")
    modules = {line.split()[0] for line in evidence.text("guest/network/modules").splitlines() if line.split()}
    if not TUNNEL_MODULES <= modules:
        raise EvidenceError(f"the tunnel modules are not loaded: {sorted(TUNNEL_MODULES - modules)}")
    init_netns = evidence.line("guest/network/init-netns")
    init_links = link_names(evidence, "guest/network/init-links")
    if not FALLBACK_DEVICES <= set(init_links):
        raise EvidenceError("the init namespace has no fallback tunnel device to compare with")
    return {"boot_sysctl": 1, "init_links": init_links, "modules": sorted(TUNNEL_MODULES),
            **{name: check_network_case(evidence, name, value, (init_netns, init_links))
               for name, value in NETWORK_CASES.items()}}


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_provenance(evidence: Evidence, repository: pathlib.Path) -> dict:
    """Bind the evidence to the tested commit and to the checked-out inputs."""
    commits, files, parents = {}, {}, []
    for line in evidence.text("host/provenance").splitlines():
        fields = line.split("\t")
        if len(fields) == 2 and fields[0] in ("git-head", "github-sha", "pr-head-sha") \
                and fields[0] not in commits and COMMIT.fullmatch(fields[1]):
            commits[fields[0]] = fields[1]
        elif len(fields) == 2 and fields[0] == "merge-parent" and COMMIT.fullmatch(fields[1]):
            parents.append(fields[1])
        elif len(fields) == 3 and fields[0] == "file" and fields[1] not in files \
                and re.fullmatch(r"[0-9a-f]{64}", fields[2]):
            files[fields[1]] = fields[2]
        else:
            raise EvidenceError(f"malformed provenance line: {line!r}")
    if sorted(commits) != ["git-head", "github-sha", "pr-head-sha"] \
            or commits["git-head"] != commits["github-sha"]:
        raise EvidenceError("the evidence does not name the tested commit")
    # pull_request tests refs/pull/N/merge: base first, pull request head second.
    if len(parents) != 2 or parents[1] != commits["pr-head-sha"]:
        raise EvidenceError("the tested commit is not the merge of the recorded pull request head")
    if sorted(files) != sorted(PROVENANCE_FILES):
        raise EvidenceError("provenance does not hash exactly the reviewed inputs")
    for name, digest in files.items():
        if sha256_file(repository / name) != digest:
            raise EvidenceError(f"{name} differs from the input the evidence was produced from")
    return {"commits": commits, "merge_parents": parents, "files": files}


def check(root: pathlib.Path, architecture: str, certificate: str, lock: dict,
          repository: pathlib.Path = REPOSITORY, *, untrusted_certificate: str,
          reviewer_key_id: str) -> dict:
    if architecture not in ARCHITECTURES:
        raise EvidenceError(f"unsupported architecture {architecture!r}")
    der = pem_certificate(certificate)
    description = kernel_key_description(der)
    untrusted_der = pem_certificate(untrusted_certificate)
    untrusted = (untrusted_der, kernel_key_description(untrusted_der))
    if untrusted[1] == description:
        raise EvidenceError("the untrusted certificate carries the trusted key description")
    evidence = Evidence(root)
    provenance = check_provenance(evidence, repository)
    identity = check_store_identity(evidence, architecture, lock)
    paths = identity["store_paths"]
    if evidence.text("host/system-trusted-keys.pem") != certificate \
            or not paths["trustedCertificate"].endswith("-root-hash-dev-test.crt"):
        raise EvidenceError("the kernel's trusted-keys file is not the reviewed certificate")
    return {
        "architecture": architecture,
        "checker_sha256": sha256_file(pathlib.Path(__file__).resolve()),
        "provenance": provenance,
        **identity,
        **check_runner(evidence, architecture, paths),
        "guest_storage": check_guest_storage(evidence),
        "kernel_command_line": check_command_line(evidence, paths["toplevel"]),
        "kernel_config": check_kernel_config(evidence, paths["trustedCertificate"]),
        "certificate_key_description": description,
        "builtin_trusted_keys": check_keyring(evidence, description),
        "compiled_in_certificate_list": check_certificate_list(evidence, der),
        "verity_d": check_verity_d(evidence, paths["systemd"]),
        "mountfsd": check_mountfsd(evidence, paths["systemd"]),
        "mount_image_cases": check_cases(evidence, architecture, paths, (der, description), untrusted),
        "private_network": check_network(evidence),
        "provider_runtime": check_daemon(evidence),
        "provider_describe": check_provider_describe(evidence),
        "provider_conformance": check_provider_subject(evidence, architecture, reviewer_key_id),
        "terminal_i13": check_terminal_i13(evidence),
        "proc_directory": check_proc_directory(evidence),
    }


def extract(argv: list[str]) -> int:
    """extract-certificate-list VMLINUX OUT: the producer's recording step."""
    if len(argv) != 2:
        print("usage: check_qemu_closure_evidence.py extract-certificate-list VMLINUX OUT", file=sys.stderr)
        return 2
    try:
        listed = certificate_list(pathlib.Path(argv[0]).read_bytes())
        with open(argv[1], "xb") as output:
            output.write(listed)
    except (EvidenceError, OSError, struct.error) as error:
        print(f"qemu closure evidence: {error}", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["extract-certificate-list"]:
        return extract(argv[1:])
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--architecture", required=True)
    parser.add_argument("--certificate", required=True, type=pathlib.Path)
    parser.add_argument("--untrusted-certificate", required=True, type=pathlib.Path)
    parser.add_argument("--flake-lock", required=True, type=pathlib.Path)
    parser.add_argument("--verdict", required=True, type=pathlib.Path)
    parser.add_argument("--reviewer-key-id", required=True, help="the reviewer named by the unsigned PCR1")
    parser.add_argument("evidence", type=pathlib.Path)
    arguments = parser.parse_args(argv)
    try:
        verdict = check(arguments.evidence, arguments.architecture,
                        arguments.certificate.read_text(encoding="utf-8"),
                        json.loads(arguments.flake_lock.read_text(encoding="utf-8")),
                        untrusted_certificate=arguments.untrusted_certificate.read_text(encoding="utf-8"),
                        reviewer_key_id=arguments.reviewer_key_id)
        with arguments.verdict.open("x", encoding="utf-8") as output:
            json.dump(verdict, output, indent=2, sort_keys=True)
            output.write("\n")
    except (EvidenceError, OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"qemu closure evidence: {error}", file=sys.stderr)
        return 1
    print(f"qemu closure evidence holds for {arguments.architecture}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
