#!/usr/bin/env python3
"""Enforce ADR-110 E15's source boundary before subject-encryption activation.

`TYPES` lists the activation surface: the activation type `SubjectEncryptorLock`,
the ADR-137 G2 activation constructors (three functions and one type), the
ADR-137 L4 root guard `OwnerStoreRootGuardV1`, and the real ADR-091
enrollment and unlock adapters with their volatile store (E15 item (v), #1484
and #1485).
Extend it when another activation constructor lands; pure codecs, role enums and
the lease, permit and generation types are not activation names. References to
these names stay in file-gated fixtures, so a function pointer, inferred return
type or struct literal cannot hide a builder.
Existing protocol-test fakes are exempt from the non-fake
port rule. The feature-graph checker separately excludes test-support from
deployable graphs. This source check does not establish activation approval.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from check_owner_bridge_unsafe_policy import _group_end, scan
from check_trusted_clock_port_impls import SKIPPED_PARTS, strip_comments

# ADR-137 G2 adds four activation constructors. Their types (the lease, the
# owner permit and the lease generation) stay out: ungated code must name them.
# Constructing a `GatewayConsentLeaseV1` is `acquire_gateway_consent_lease`
# (and the root guard below, its only caller); minting an
# `OwnerConsentPermitV1` is `mint_owner_consent_permit`. The `Leased`
# origin is not defined yet: add it to TYPES when it lands.
TYPES = (
    "SubjectEncryptorLock",
    "acquire_gateway_consent_lease",
    "mint_owner_consent_permit",
    "destroy_subject_key",
    "VolatileSubjectNonceLedgerV1",
    # E15 (v): the real owner adapter, built as an `EnrollmentPort` or an
    # `UnlockPort`, and the test-support store it is composed with until #1373.
    "OwnerEnrollmentAdapter",
    "OwnerUnlockAdapter",
    "VolatileEnrollmentStore",
    # ADR-137 L4/L5: the composition root guard is the only entry to the
    # qualified owner store and the L5 generation commit.
    "OwnerStoreRootGuardV1",
    # The only registration path of the reserved owner id.
    "register_owner_process_key",
    # The leased open of the owner store: the root guard behind one call.
    "open_leased_owner_store_v1",
)
# The deployable-app files that may each name exactly one activation constructor
# outside cfg(test): the serve composition names the leased open, and the offline
# `migrate-mode` names the root guard, which it locks lease-free. Each must carry
# the leading Linux test-support file gate below. Remove these allowances when
# the activation slice lands.
APP_ALLOWANCE = {
    "apps/piglor-gateway/src/profile_serve.rs": "open_leased_owner_store_v1",
    "apps/piglor-gateway/src/owner_mode_migration.rs": "OwnerStoreRootGuardV1",
}
APP_ALLOWANCE_FILE_GATE = re.compile(
    r'\A\s*#!\[\s*cfg\s*\(\s*all\s*\(\s*target_os\s*=\s*"linux"\s*,\s*'
    r'any\s*\(\s*test\s*,\s*feature\s*=\s*"test-support"\s*\)\s*\)\s*\)\s*\]'
)
PORTS = ("EnrollmentPort", "UnlockPort")
PRODUCTION_ALLOWLIST: tuple[str, ...] = ()
PRODUCTION_APP_PREFIX = "apps/piglor-owner/"
NAMES = "|".join((*TYPES, *PORTS))
TYPE_NAMES = "|".join(TYPES)
FILE_GATE = re.compile(
    r'\A\s*#!\[\s*cfg\s*\(\s*any\s*\(\s*test\s*,\s*feature\s*=\s*"test-support"\s*\)\s*\)\s*\]'
)
ALIAS = re.compile(r"\buse\b[^;]*\b(?:" + NAMES + r")\s+as\b", re.DOTALL)
TYPE_ALIAS = re.compile(r"\btype\s+\w+[^;=]*=[^;]*\b(?:" + NAMES + r")\b", re.DOTALL)
ACTIVATION_REFERENCE = re.compile(r"\b(?:" + TYPE_NAMES + r")\b")
PORT_IMPL = re.compile(
    # These traits have no generic parameters, but Rust permits empty arguments.
    # Punctuation can separate tokens without intervening whitespace.
    r"\b(?:" + "|".join(PORTS) + r")\b\s*(?:(?:::\s*)?<\s*>\s*)?for\b\s*([^;{]+)",
    re.DOTALL,
)
REFERENCE = re.compile(r"\b(?:" + NAMES + r")\b")
PORT_REFERENCE = re.compile(r"\b(?:" + "|".join(PORTS) + r")\b")
MACRO = re.compile(r"\b\w+\s*!\s*([({\[])")
TEST_ITEM = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:#\[[^\]]*\]\s*)*")
# Equivalence of the prefilter: `scan` and `strip_comments` only blank text or turn
# a raw identifier into underscores, so a name absent from the raw file is absent
# from the scanned code, and every finding of `check_source` needs one of these names.
GUARDS = (*TYPES, *PORTS)
FAKES = {
    "crates/pos-owner-bridge/tests/protocol/main.rs": {"FakeEnrollment", "FakeUnlock"},
}


def without_test_items(code: str) -> str:
    """Mask explicitly cfg(test) items, preserving source offsets."""
    if re.match(r"\A\s*(?:#!\[[^\]]*\]\s*)*?#!\[\s*cfg\(\s*test\s*\)\s*\]", code):
        return ""
    result = list(code)
    for match in TEST_ITEM.finditer(code):
        end = match.end()
        while end < len(code) and code[end] not in "{;":
            end += 1
        if end < len(code) and code[end] == "{":
            depth = 1
            end += 1
            while end < len(code) and depth:
                depth += (code[end] == "{") - (code[end] == "}")
                end += 1
        else:
            end += 1
        result[match.start():end] = " " * (end - match.start())
    return "".join(result)


def check_source(
    relative: str,
    text: str,
    allowlist: tuple[str, ...] = PRODUCTION_ALLOWLIST,
    allowance: dict[str, str] | None = None,
) -> list[str]:
    """Check real tokens and the actual file-leading gate, not quoted examples.

    A file in `allowlist` may name the activation types without the gate.
    """
    if not any(token in text for token in GUARDS):
        return []
    scanned = scan(text)
    code = scanned.code
    errors = []
    if ALIAS.search(code) or TYPE_ALIAS.search(code):
        errors.append("activation type or owner port is hidden by an alias")
    for offset in scanned.raw_identifiers:
        identifier = re.match(r"r#(\w+)", text[offset:])
        if identifier and identifier[1] in (*TYPES, *PORTS):
            errors.append("raw identifier hides an activation type or owner port")
    name = (allowance or {}).get(relative)
    if name and APP_ALLOWANCE_FILE_GATE.match(strip_comments(text)):
        code = re.sub(rf"\b{re.escape(name)}\b", " " * len(name), code)
    allowed = relative in allowlist
    gated = allowed or FILE_GATE.match(strip_comments(text)) is not None
    nonfake = any(
        match[1].strip() not in FAKES.get(relative, set()) for match in PORT_IMPL.finditer(code)
    )
    hidden_port = any(
        PORT_REFERENCE.search(code[match.end():_group_end(code, match.start(1))])
        for match in MACRO.finditer(code)
    )
    if not gated and (ACTIVATION_REFERENCE.search(code) or nonfake or hidden_port):
        errors.append("activation constructor or non-fake owner port lacks the E15 file gate")
    app_exempt = allowed and relative.startswith(PRODUCTION_APP_PREFIX)
    if relative.startswith("apps/") and not app_exempt and REFERENCE.search(without_test_items(code)):
        errors.append("deployable app names the activation surface outside cfg(test)")
    return [f"{relative}: {error}" for error in errors]


def unvisited(relative: str) -> bool:
    parts = relative.split("/")
    return (
        Path(relative).as_posix() != relative
        or Path(relative).is_absolute()
        or any(part in ("", ".", "..") for part in parts)
        or not relative.endswith(".rs")
        or parts[0] in SKIPPED_PARTS
    )


def allowlist_errors(root: Path, allowlist: tuple[str, ...]) -> list[str]:
    errors = []
    for relative in allowlist:
        path = root / relative
        if unvisited(relative):
            errors.append(f"{relative}: production allowlist entry is not a path the scan visits")
        elif relative.startswith("apps/") and not relative.startswith(PRODUCTION_APP_PREFIX):
            outside = f"production allowlist names an app outside {PRODUCTION_APP_PREFIX}"
            errors.append(f"{relative}: {outside}")
        elif not path.is_file():
            errors.append(f"{relative}: production allowlist entry does not exist")
        elif FILE_GATE.match(strip_comments(path.read_text(encoding="utf-8"))):
            errors.append(f"{relative}: production allowlist entry is also gated")
    return errors


def allowance_errors(root: Path, allowance: dict[str, str]) -> list[str]:
    errors = []
    for relative, name in allowance.items():
        path = root / relative
        if name not in TYPES:
            errors.append(f"{relative}: app allowance names no activation constructor")
        elif not relative.startswith("apps/"):
            errors.append(f"{relative}: app allowance entry is outside apps/")
        elif unvisited(relative) or not path.is_file():
            errors.append(f"{relative}: app allowance entry does not exist")
        elif not APP_ALLOWANCE_FILE_GATE.match(strip_comments(path.read_text(encoding="utf-8"))):
            errors.append(f"{relative}: app allowance entry lacks its file gate")
    return errors


def violations(
    root: Path,
    allowlist: tuple[str, ...] = PRODUCTION_ALLOWLIST,
    allowance: dict[str, str] | None = None,
) -> list[str]:
    errors = [*allowlist_errors(root, allowlist), *allowance_errors(root, allowance or {})]
    for path in sorted(root.rglob("*.rs")):
        relative = path.relative_to(root)
        if relative.parts[0] in SKIPPED_PARTS:
            continue
        text = path.read_text(encoding="utf-8")
        errors.extend(check_source(relative.as_posix(), text, allowlist, allowance))
    return errors


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    errors = violations(parser.parse_args().root.resolve(), allowance=APP_ALLOWANCE)
    if errors:
        raise SystemExit("\n".join(errors))
    print("subject-encryption activation remains confined to test support")


if __name__ == "__main__":
    main()
