#!/usr/bin/env python3
"""Enforce ADR-110 E15's source boundary around subject encryption.

`TYPES` lists the activation surface: the activation type `SubjectEncryptorLock`,
the ADR-137 G2 activation constructors, the ADR-137 L4 root guard
`OwnerStoreRootGuardV1`, the real ADR-091 enrollment and unlock adapters and the
volatile test stores. Extend it when another constructor lands; pure codecs,
role enums and the lease, permit and generation types are not activation names.
A name may appear in a file gated for tests, or in one of the production files
listed below, so a function pointer, inferred return type or struct literal
cannot hide a builder anywhere else.
Existing protocol-test fakes are exempt from the non-fake
port rule. The feature-graph checker separately excludes test-support from
deployable graphs.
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
# Names that are never production (ADR-137 G2 and the volatile test stores): no
# production entry exempts them from the gate.
TEST_ONLY = ("destroy_subject_key", "VolatileSubjectNonceLedgerV1", "VolatileEnrollmentStore")
PORTS = ("EnrollmentPort", "UnlockPort")
# The production files that may name the activation surface without the gate.
PRODUCTION_ALLOWLIST: tuple[str, ...] = (
    "crates/pos-core/src/key_registry/owner_process.rs",
    "crates/pos-core/src/owner_consent_permit.rs",
    "crates/pos-owner-adapter/src/ceremony.rs",
    "crates/pos-owner-adapter/src/destruction.rs",
    "crates/pos-owner-adapter/src/enrollment.rs",
    "crates/pos-owner-adapter/src/enrollment/discard.rs",
    "crates/pos-owner-adapter/src/inventory.rs",
    "crates/pos-owner-adapter/src/orphan_recovery.rs",
    "crates/pos-owner-adapter/src/root.rs",
    "crates/pos-owner-adapter/src/unlock.rs",
    "crates/pos-owner-bridge/src/encryptor_lock/linux.rs",
    "crates/pos-owner-bridge/src/encryptor_lock/linux/nonce_ledger.rs",
    "crates/pos-owner-bridge/src/encryptor_lock/linux/nonce_ledger/provision.rs",
    "crates/pos-owner-bridge/src/encryptor_lock/linux/nonce_ledger/replace.rs",
    "crates/pos-owner-bridge/src/encryptor_lock/linux/owner_session.rs",
    "crates/pos-owner-bridge/src/encryptor_lock/linux/subject_keys.rs",
    "crates/pos-owner-bridge/src/encryptor_lock/linux/subject_keys/delete.rs",
    "crates/pos-store/src/owner_store_composition.rs",
    "crates/pos-store/src/sqlite/gateway_consent_lease.rs",
    "crates/pos-store/src/sqlite/owner_store_binding.rs",
    "crates/pos-store/src/sqlite/subject_key_staging/destroy.rs",
    "crates/pos-store/src/sqlite/subject_key_staging/owner_signing.rs",
)
# A deployable composition outside `apps/piglor-owner` may name only the listed
# names: the Gateway's profile serve opens the owner store under its lease.
PRODUCTION_APP_NAMES: dict[str, tuple[str, ...]] = {
    "apps/piglor-gateway/src/profile_serve.rs": ("open_leased_owner_store_v1",),
}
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
    allowlist: tuple[str, ...] = (),
    app_names: dict[str, tuple[str, ...]] | None = None,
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
    for name in (app_names or {}).get(relative, ()):
        code = re.sub(rf"\b{name}\b", " " * len(name), code)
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
    if allowed or (app_names or {}).get(relative):
        production = without_test_items(scanned.code)
        errors.extend(
            f"production file names the test-only {name}"
            for name in TEST_ONLY
            if re.search(rf"\b{name}\b", production)
        )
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


def app_name_errors(root: Path, app_names: dict[str, tuple[str, ...]]) -> list[str]:
    errors = []
    for relative, names in app_names.items():
        errors.extend(
            f"{relative}: production app entry names the test-only {name}"
            for name in names
            if name in TEST_ONLY
        )
        path = root / relative
        if unvisited(relative) or not path.is_file():
            errors.append(f"{relative}: production app entry does not exist")
            continue
        code = without_test_items(scan(path.read_text(encoding="utf-8")).code)
        errors.extend(
            f"{relative}: production app entry no longer names {name}"
            for name in names
            if not re.search(rf"\b{name}\b", code)
        )
    return errors


def violations(
    root: Path,
    allowlist: tuple[str, ...] = (),
    app_names: dict[str, tuple[str, ...]] | None = None,
) -> list[str]:
    errors = [*allowlist_errors(root, allowlist), *app_name_errors(root, app_names or {})]
    for path in sorted(root.rglob("*.rs")):
        relative = path.relative_to(root)
        if relative.parts[0] in SKIPPED_PARTS:
            continue
        text = path.read_text(encoding="utf-8")
        errors.extend(check_source(relative.as_posix(), text, allowlist, app_names))
    return errors


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    errors = violations(
        parser.parse_args().root.resolve(), PRODUCTION_ALLOWLIST, PRODUCTION_APP_NAMES
    )
    if errors:
        raise SystemExit("\n".join(errors))
    print("the subject-encryption surface is confined to its listed files and tests")


if __name__ == "__main__":
    main()
