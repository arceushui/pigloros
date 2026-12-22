#!/usr/bin/env python3
"""Keep the consent lease generation constructor inside the consent lease.

`pos-consent-lease-generation` holds `ConsentLeaseGenerationV1` and the one
production constructor, `committed_lease_generation`. A crate can call it only
with a direct dependency on that crate, so:

- only `crates/pos-core` (for the type) and `crates/pos-store` (for the
  constructor) may name the package in any manifest table, under any alias;
- in Rust source outside that crate, only the consent lease file may name the
  constructor, and `pos-core` and `pos-store` never re-export the crate or the
  constructor.

Comments are ignored. The check is textual and reads manifests and sources.
"""

from __future__ import annotations

import argparse
import re
import tomllib
from pathlib import Path

from check_trusted_clock_port_impls import SKIPPED_PARTS, strip_comments

PACKAGE = "pos-consent-lease-generation"
HOME = "crates/pos-consent-lease-generation"
DEPENDANTS = ("crates/pos-core/Cargo.toml", "crates/pos-store/Cargo.toml")
MINT_SITE = "crates/pos-store/src/sqlite/gateway_consent_lease.rs"
CONSTRUCTOR = re.compile(r"\bcommitted_lease_generation\b")
REEXPORT = re.compile(
    r"\bpub(?:\s*\([^)]*\))?\s+(?:use|extern\s+crate)\s+(?::\s*:\s*)?"
    r"pos_consent_lease_generation\b([^;]*);"
)


def dependency_tables(manifest: dict) -> list[dict]:
    tables = [manifest, *manifest.get("target", {}).values()]
    return [
        table.get(kind, {})
        for table in [*tables, manifest.get("workspace", {})]
        for kind in ("dependencies", "dev-dependencies", "build-dependencies")
    ]


def names_package(manifest: dict) -> bool:
    return any(
        name == PACKAGE or (isinstance(spec, dict) and spec.get("package") == PACKAGE)
        for table in dependency_tables(manifest)
        for name, spec in table.items()
    )


def check_source(relative: str, text: str) -> list[str]:
    if relative.startswith(f"{HOME}/"):
        return []
    code = strip_comments(text)
    errors = [
        f"{relative}: re-exports the consent lease generation crate"
        for match in REEXPORT.finditer(code)
        if match[1].strip() != "::ConsentLeaseGenerationV1"
    ]
    if relative != MINT_SITE and CONSTRUCTOR.search(code):
        errors.append(f"{relative}: names the consent lease generation constructor")
    return errors


def violations(root: Path) -> list[str]:
    errors = []
    for path in sorted(root.rglob("Cargo.toml")):
        relative = path.relative_to(root)
        if SKIPPED_PARTS.intersection(relative.parts):
            continue
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        if names_package(manifest) and relative.as_posix() not in DEPENDANTS:
            errors.append(f"{relative.as_posix()}: may not depend on {PACKAGE}")
    for path in sorted(root.rglob("*.rs")):
        relative = path.relative_to(root)
        if relative.parts[0] in SKIPPED_PARTS:
            continue
        text = path.read_text(encoding="utf-8")
        errors.extend(check_source(relative.as_posix(), text))
    return errors


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    errors = violations(parser.parse_args().root.resolve())
    if errors:
        raise SystemExit("\n".join(errors))
    print("the consent lease generation constructor is confined to the consent lease")


if __name__ == "__main__":
    main()
