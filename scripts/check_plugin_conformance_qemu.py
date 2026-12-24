#!/usr/bin/env python3
"""Verify hosted QEMU evidence produced by scripts/qemu-plugin-conformance.sh."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

import qemu_accelerator


SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
BINARY_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")
ZERO_SHA256 = "0" * 64
VALID_ARCHITECTURES = ("x86_64", "aarch64")
REQUIRED_STORE_KEYS = ("vm", "toplevel", "kernel", "systemd", "qemu", "ddi", "collector")
# The host QEMU deploy/nixos/flake.nix pins; 10.2.4 can abort in TCG at boot.
QEMU_STORE_RE = re.compile(
    r"^/nix/store/[0-9abcdfghijklmnpqrsvwxyz]{32}-qemu-host-cpu-only-11\.1\.2$"
)
PLUGIN_FAMILIES = (
    "positive",
    "denied",
    "malformed",
    "resource-exhaustion",
    "deletion-redaction",
    "downgrade",
    "independent-evaluation",
)
HOSTED_MODES = ("local", "air-gapped")


class EvidenceError(ValueError):
    """Recorded QEMU plugin conformance evidence failed verification."""


def read_text(path: pathlib.Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        raise EvidenceError(f"missing or unreadable evidence file: {path.name}") from error


def read_bytes(path: pathlib.Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as error:
        raise EvidenceError(f"missing or unreadable evidence file: {path.name}") from error


def read_single_line(path: pathlib.Path) -> str:
    text = read_text(path)
    lines = text.splitlines()
    if len(lines) != 1 or lines[0] != lines[0].strip() or not lines[0]:
        raise EvidenceError(f"expected single non-empty trimmed line in {path.name}: {text!r}")
    return lines[0]


def read_json_object(path: pathlib.Path) -> dict:
    try:
        payload = json.loads(read_text(path))
    except json.JSONDecodeError as error:
        raise EvidenceError(f"invalid JSON in {path.name}: {error}") from error
    if not isinstance(payload, dict):
        raise EvidenceError(f"expected JSON object in {path.name}")
    return payload


def check_phdrs(name: str, text: str) -> None:
    if "Elf file type is" not in text:
        raise EvidenceError(f"{name} readelf header missing")
    has_exec_load = False
    for line in text.splitlines():
        tokens = line.split()
        if not tokens:
            continue
        if tokens[0] == "INTERP":
            raise EvidenceError(f"{name} is dynamically linked (PT_INTERP present)")
        if tokens[0] == "LOAD" and "E" in tokens:
            has_exec_load = True
    if not has_exec_load:
        raise EvidenceError(f"{name} has no executable PT_LOAD segment")


def check_net_dev(text: str) -> None:
    interfaces = []
    for line in text.splitlines()[2:]:
        if ":" not in line:
            continue
        iface = line.split(":", 1)[0].strip()
        if iface:
            interfaces.append(iface)
    if interfaces != ["lo"]:
        raise EvidenceError(f"QEMU network namespace is not isolated: {interfaces!r}")


def allowed_qemu_binaries(store_paths: dict, architecture: str) -> tuple[str, str]:
    qemu_store = store_paths.get("qemu")
    if not isinstance(qemu_store, str) or not qemu_store.startswith("/nix/store/"):
        raise EvidenceError("store-paths.json missing valid qemu store path")
    return (
        f"{qemu_store}/bin/qemu-system-{architecture}",
        f"{qemu_store}/bin/.qemu-system-{architecture}-wrapped",
    )


def check_qemu_argv(raw: bytes, store_paths: dict, architecture: str) -> list[str]:
    args = [part.decode("utf-8", errors="replace") for part in raw.split(b"\x00") if part]
    if not args:
        raise EvidenceError("host/qemu-argv is empty")
    allowed = allowed_qemu_binaries(store_paths, architecture)
    if args[0] not in allowed:
        raise EvidenceError(f"QEMU argv[0] {args[0]!r} does not match pinned store path")
    has_nic_none = False
    idx = 1
    while idx < len(args):
        arg = args[idx]
        if arg in ("-net", "-netdev"):
            raise EvidenceError(f"QEMU argv contains forbidden networking flag {arg!r}")
        if arg == "-machine":
            if idx + 1 >= len(args) or args[idx + 1].startswith("-"):
                raise EvidenceError("QEMU -machine missing value")
            idx += 2
            continue
        if arg == "-nic":
            if idx + 1 >= len(args) or args[idx + 1] != "none":
                raise EvidenceError(f"QEMU argv has forbidden -nic value: {args[idx : idx + 2]!r}")
            has_nic_none = True
            idx += 2
            continue
        if arg == "-device" and idx + 1 < len(args) and "virtio-net" in args[idx + 1].lower():
            raise EvidenceError(f"QEMU argv adds network device: {args[idx + 1]!r}")
        idx += 1
    if not has_nic_none:
        raise EvidenceError("QEMU argv missing '-nic none'")
    return args


def check_qemu_exe(exe: str, store_paths: dict, architecture: str) -> None:
    if exe not in allowed_qemu_binaries(store_paths, architecture):
        raise EvidenceError(f"qemu-exe {exe!r} does not match pinned store path")


def check_closure_metadata(
    flake_metadata: dict, store_paths: dict, path_info: dict
) -> None:
    locked = flake_metadata.get("locked")
    if not isinstance(locked, dict) or not locked:
        raise EvidenceError("flake-metadata.json missing locked metadata")
    if path_info.get("version") != 2 or not isinstance(path_info.get("info"), dict):
        raise EvidenceError("path-info.json must be json-format 2 with an info mapping")
    qemu_store = store_paths.get("qemu")
    if not isinstance(qemu_store, str) or not QEMU_STORE_RE.fullmatch(qemu_store):
        raise EvidenceError(f"the host QEMU is not qemu-host-cpu-only-11.1.2: {qemu_store!r}")
    info = path_info["info"]
    for key in REQUIRED_STORE_KEYS:
        path = store_paths.get(key)
        if not isinstance(path, str) or not path.startswith("/nix/store/"):
            raise EvidenceError(f"store-paths.json missing valid store path for {key!r}")
        store_name = path.removeprefix("/nix/store/")
        entry = info.get(path) if path in info else info.get(store_name)
        if not isinstance(entry, dict):
            raise EvidenceError(f"path-info.json missing entry for {key!r}: {path}")


def check_provenance(text: str, event: str) -> None:
    commits: dict[str, str] = {}
    parents: list[str] = []
    file_count = 0
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[0] in ("git-head", "github-sha", "pr-head-sha"):
            if not SHA1_RE.match(parts[1]):
                raise EvidenceError(f"malformed {parts[0]} in host/provenance: {parts[1]!r}")
            commits[parts[0]] = parts[1]
        elif len(parts) == 2 and parts[0] == "merge-parent" and SHA1_RE.match(parts[1]):
            parents.append(parts[1])
        elif len(parts) == 3 and parts[0] == "file":
            if not SHA256_RE.match(parts[2]) or parts[2] == ZERO_SHA256:
                raise EvidenceError(f"malformed file digest in host/provenance: {line!r}")
            file_count += 1
    required = {"git-head", "github-sha"}
    if event == "pull_request":
        required.add("pr-head-sha")
    if set(commits.keys()) != required or file_count == 0:
        raise EvidenceError("host/provenance missing required commit SHAs or file digests")
    if event != "pull_request":
        if parents:
            raise EvidenceError("host/provenance names merge parents outside a pull request")
    # pull_request tests refs/pull/N/merge: base first, pull request head second.
    elif len(parents) != 2 or parents[1] != commits["pr-head-sha"]:
        raise EvidenceError("the tested commit is not the merge of the recorded pull request head")


def check_runner(text: str, architecture: str) -> None:
    uname_lines = [line for line in text.splitlines() if line.startswith("uname\t")]
    if len(uname_lines) != 1 or architecture not in uname_lines[0]:
        raise EvidenceError(f"host/runner uname does not report {architecture!r}")


def check_mountinfo(text: str) -> None:
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        raise EvidenceError("guest/mountinfo is empty")
    has_root = False
    for line in lines:
        parts = line.split(" - ", 1)
        if len(parts) != 2:
            raise EvidenceError(f"malformed guest/mountinfo line: {line!r}")
        left = parts[0].split()
        right = parts[1].split()
        if len(left) >= 5 and left[4] == "/":
            has_root = True
        if len(right) >= 2 and (right[1].startswith("/dev/vd") or right[1].startswith("/dev/sd")):
            raise EvidenceError(f"unexpected mutable block disk in guest/mountinfo: {right[1]!r}")
    if not has_root:
        raise EvidenceError("guest/mountinfo missing root mount '/'")


def parse_binary_digests(name: str, text: str) -> dict[str, str]:
    digests: dict[str, str] = {}
    for line in text.splitlines():
        match = BINARY_LINE_RE.match(line)
        if not match:
            raise EvidenceError(f"malformed {name} line: {line!r}")
        digest, raw_path = match.group(1), match.group(2)
        if digest == ZERO_SHA256:
            raise EvidenceError(f"all-zero digest in {name}: {line!r}")
        basename = pathlib.PurePosixPath(raw_path).name
        if basename in digests:
            raise EvidenceError(f"duplicate binary entry {basename!r} in {name}")
        digests[basename] = digest
    if set(digests.keys()) != {"adapter", "pos-plugin-worker"}:
        raise EvidenceError(f"unexpected binary digests in {name}: {sorted(digests)!r}")
    return digests


ASCII_UINT_RE = re.compile(r"^[0-9]+$")
FAILURE_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9._:/-]+$")


def check_hosted_report(mode: str, report_text: str, wall_ms_text: str) -> None:
    if not ASCII_UINT_RE.match(wall_ms_text) or int(wall_ms_text) <= 0:
        raise EvidenceError(f"invalid wall-ms-{mode}: {wall_ms_text!r}")
    seen: dict[str, tuple[str, str]] = {}
    for line in report_text.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            raise EvidenceError(f"malformed report-{mode}.tsv line: {line!r}")
        case_id, outcome, observed = parts
        if observed == ZERO_SHA256 or (
            not SHA256_RE.match(observed) and not FAILURE_CODE_RE.match(observed)
        ):
            raise EvidenceError(f"invalid observed value in report-{mode}.tsv: {observed!r}")
        if case_id in seen:
            raise EvidenceError(f"duplicate case {case_id!r} in report-{mode}.tsv")
        if outcome != "pass":
            raise EvidenceError(f"case {case_id!r} did not pass in {mode}: {outcome!r}")
        seen[case_id] = (outcome, observed)
    expected_ids = {f"plugin-conformance-{family}" for family in PLUGIN_FAMILIES}
    if set(seen.keys()) != expected_ids:
        raise EvidenceError(f"report-{mode}.tsv missing expected families: {sorted(seen)!r}")


def check_cleanup_record(text: str) -> None:
    entries: dict[str, str] = {}
    for line in text.splitlines():
        if "\t" not in line:
            raise EvidenceError(f"malformed vm-cleanup line: {line!r}")
        key, value = line.split("\t", 1)
        if key in entries:
            raise EvidenceError(f"duplicate vm-cleanup key: {key!r}")
        entries[key] = value
    if entries != {"qemu-process": "exited", "work-directory": "removed"}:
        raise EvidenceError(f"incomplete VM cleanup record: {entries!r}")


def check_evidence(evidence_dir: pathlib.Path, architecture: str, event: str) -> None:
    if architecture not in VALID_ARCHITECTURES:
        raise EvidenceError(f"unsupported architecture: {architecture}")

    host = evidence_dir / "host"
    guest = evidence_dir / "guest"

    if read_single_line(host / "vm-exit-status") != "0":
        raise EvidenceError("VM did not exit with status 0")

    check_cleanup_record(read_text(host / "vm-cleanup"))
    store_paths = read_json_object(host / "store-paths.json")
    flake_metadata = read_json_object(host / "flake-metadata.json")
    path_info = read_json_object(host / "path-info.json")
    check_closure_metadata(flake_metadata, store_paths, path_info)
    check_provenance(read_text(host / "provenance"), event)
    check_runner(read_text(host / "runner"), architecture)

    args = check_qemu_argv(read_bytes(host / "qemu-argv"), store_paths, architecture)
    try:
        qemu_accelerator.check(
            read_text(host / qemu_accelerator.RECORD),
            args,
            read_text(host / "qemu-groups"),
            read_text(host / "qemu-query-kvm.json"),
            architecture,
            event,
        )
    except qemu_accelerator.AcceleratorError as error:
        raise EvidenceError(str(error)) from error
    check_qemu_exe(read_single_line(host / "qemu-exe"), store_paths, architecture)
    check_net_dev(read_text(host / "qemu-net-dev"))

    host_hash = read_single_line(host / "root-hash.txt")
    guest_hash = read_single_line(guest / "root-hash.txt")
    if not SHA256_RE.match(host_hash) or host_hash == ZERO_SHA256 or host_hash != guest_hash:
        raise EvidenceError("DDI root hash missing, malformed, or mismatched between host and guest")

    guest_arch = read_single_line(guest / "arch")
    if guest_arch != architecture:
        raise EvidenceError(f"guest arch {guest_arch!r} does not match {architecture!r}")

    kernel_release = read_single_line(guest / "kernel-release")
    if not kernel_release.startswith("6.12."):
        raise EvidenceError(f"unexpected guest/kernel-release: {kernel_release!r}")
    systemd_version = read_text(guest / "systemd-version").strip()
    if not systemd_version.startswith("systemd "):
        raise EvidenceError(f"unexpected guest/systemd-version: {systemd_version!r}")
    if not UUID_RE.match(read_single_line(guest / "boot-id")):
        raise EvidenceError("guest/boot-id is not a valid UUID")
    cmdline_tokens = read_text(guest / "proc-cmdline").strip().split()
    if "systemd.allow_userspace_verity=0" not in cmdline_tokens:
        raise EvidenceError("guest/proc-cmdline missing systemd.allow_userspace_verity=0")
    check_mountinfo(read_text(guest / "mountinfo"))

    sysctl = read_single_line(guest / "fb-tunnels-sysctl")
    if sysctl not in ("1", "2"):
        raise EvidenceError(f"unexpected fb_tunnels_only_for_init_net value: {sysctl!r}")

    if read_single_line(guest / "status") != "ok":
        raise EvidenceError("guest collector did not report status ok")

    if read_single_line(guest / "smoke-exit-code") != "2":
        raise EvidenceError("unexpected /adapter DDI smoke exit code")
    if read_bytes(guest / "smoke-stdout") != b"":
        raise EvidenceError("expected empty guest/smoke-stdout on wire error exit 2")

    check_phdrs("adapter", read_text(guest / "adapter-phdrs.txt"))
    check_phdrs("pos-plugin-worker", read_text(guest / "worker-phdrs.txt"))
    host_digests = parse_binary_digests("host/binary-sha256.txt", read_text(host / "binary-sha256.txt"))
    guest_digests = parse_binary_digests("guest/binary-sha256.txt", read_text(guest / "binary-sha256.txt"))
    if host_digests != guest_digests:
        raise EvidenceError("host and guest DDI binary digests do not match")

    for mode in HOSTED_MODES:
        check_hosted_report(
            mode,
            read_text(guest / f"report-{mode}.tsv"),
            read_single_line(guest / f"wall-ms-{mode}"),
        )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--architecture", required=True, choices=VALID_ARCHITECTURES)
    parser.add_argument("--event", required=True, choices=qemu_accelerator.EVENTS)
    parser.add_argument("evidence_dir", type=pathlib.Path)
    args = parser.parse_args(argv)
    try:
        check_evidence(args.evidence_dir, args.architecture, args.event)
    except EvidenceError as error:
        print(f"plugin conformance QEMU check failed: {error}", file=sys.stderr)
        return 1
    print(f"plugin conformance QEMU evidence verified ({args.architecture})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
