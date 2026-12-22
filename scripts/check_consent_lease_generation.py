#!/usr/bin/env python3
"""Keep the consent lease generation constructor inside the consent lease.

`pos-consent-lease-generation` holds `ConsentLeaseGenerationV1` and the one
production constructor, `committed_lease_generation`. A crate can call it only
with a direct dependency on that crate, so:

- only `crates/pos-core` (for the type) and `crates/pos-store` (for the
  constructor) may depend on the package, and only under its own name;
- outside that crate, Rust code names it only in the two imports of
  `ALLOWED_IMPORTS`: `pos-core` re-exports the type, and the consent lease
  imports the constructor. Any other mention is refused, which covers
  re-exports, aliases, globs, wrappers by path and macro arguments;
- the constructor is otherwise named only by its one call, inside the consent
  lease's private `next_generation`, which only the lease commit calls;
- in the consent lease file the only functions returning the type are those
  two, the commit staying `pub(crate)`;
- `pos-core` and `pos-store` use no identifier-building macro, which could
  spell these names without writing them.

Comments and literals are ignored. The check is textual.
"""

from __future__ import annotations

import argparse
import re
import tomllib
from pathlib import Path

from check_owner_bridge_unsafe_policy import _group_end, scan
from check_trusted_clock_port_impls import SKIPPED_PARTS

PACKAGE = "pos-consent-lease-generation"
HOME = "crates/pos-consent-lease-generation"
DEPENDANTS = ("crates/pos-core", "crates/pos-store")
CORE_SITE = "crates/pos-core/src/consent_authority.rs"
MINT_SITE = "crates/pos-store/src/sqlite/gateway_consent_lease.rs"
CRATE = "pos_consent_lease_generation"
TYPE = "ConsentLeaseGenerationV1"
CONSTRUCTOR = "committed_lease_generation"
MINTER = "next_generation"
COMMIT = "commit_gateway_consent_lease_generation"
# The one statement of each file that may name the crate, with any single
# braces of the imported name removed.
ALLOWED_IMPORTS = {
    CORE_SITE: f"pub use {CRATE}::{TYPE}",
    MINT_SITE: f"use {CRATE}::{CONSTRUCTOR}",
}
# The visibility each function of the lease file that returns the type has.
RETURNING = {MINTER: "", COMMIT: "pub(crate)"}
STATEMENT = re.compile(r"(?:\bpub(?:\s*\([^)]*\))?\s+)?\b(?:use|extern\s+crate)\b[^;]*;")
FUNCTION = re.compile(
    r"(?P<visibility>\bpub(?:\s*\([^)]*\))?\s+)?"
    r"(?:\b(?:const|async|unsafe)\s+)*\bfn\s+(?P<name>\w+)(?P<signature>[^{;]*)"
)
NAME_BUILDERS = re.compile(r"\b(?:paste|pastey|concat_idents)\b")
BUILDER_PACKAGES = ("paste", "pastey", "concat-idents")


def dependency_tables(manifest: dict) -> list[dict]:
    tables = [manifest, *manifest.get("target", {}).values()]
    return [
        table.get(kind, {})
        for table in [*tables, manifest.get("workspace", {})]
        for kind in ("dependencies", "dev-dependencies", "build-dependencies")
    ]


def dependencies(manifest: dict) -> list[tuple[str, str]]:
    """Every dependency of `manifest` as its local name and package name."""
    return [
        (name, spec.get("package", name) if isinstance(spec, dict) else name)
        for table in dependency_tables(manifest)
        for name, spec in table.items()
    ]


def check_manifest(relative: str, manifest: dict) -> list[str]:
    errors = []
    crate = relative.removesuffix("/Cargo.toml")
    for name, package in dependencies(manifest):
        if package == PACKAGE and crate not in DEPENDANTS:
            errors.append(f"{relative}: may not depend on {PACKAGE}")
        elif package == PACKAGE and name != PACKAGE:
            errors.append(f"{relative}: renames {PACKAGE}")
        if crate in DEPENDANTS and package in BUILDER_PACKAGES:
            errors.append(f"{relative}: may not depend on the name-building {package}")
    return errors


def normalized(statement: str) -> str:
    text = " ".join(statement.rstrip(";").split())
    return re.sub(r"\{\s*([\w:]+)\s*,?\s*\}", r"\1", text).replace("use ::", "use ")


def without_allowed_import(relative: str, code: str) -> str:
    """Blank the one import `relative` may have, keeping offsets."""
    for match in STATEMENT.finditer(code):
        if normalized(match[0]) == ALLOWED_IMPORTS.get(relative):
            blank = " " * (match.end() - match.start())
            return code[: match.start()] + blank + code[match.end() :]
    return code


def body_of(code: str, function: re.Match) -> range:
    opening = code.find("{", function.end())
    return range(opening, _group_end(code, opening))


def check_lease(code: str) -> list[str]:
    """Hold the one call and the two functions that hand out the type."""
    errors = []
    functions = {match["name"]: match for match in FUNCTION.finditer(code)}
    for match in FUNCTION.finditer(code):
        returned = match["signature"].partition("->")[2]
        visibility = "".join((match["visibility"] or "").split())
        if TYPE in returned and RETURNING.get(match["name"]) != visibility:
            errors.append(f"{MINT_SITE}: {match['name']} may not return {TYPE}")
    uses = [found.start() for found in re.finditer(rf"\b{CONSTRUCTOR}\b", code)]
    calls = [found.start() for found in re.finditer(rf"\b{CONSTRUCTOR}\s*\(", code)]
    minter = functions.get(MINTER)
    inside = minter is not None and all(use in body_of(code, minter) for use in uses)
    if uses and (uses != calls or len(uses) != 1 or not inside):
        errors.append(f"{MINT_SITE}: {CONSTRUCTOR} is only called once, in {MINTER}")
    callers = [
        found.start()
        for found in re.finditer(rf"\b{MINTER}\b", code)
        if not code[: found.start()].rstrip().endswith("fn")
    ]
    commit = functions.get(COMMIT)
    if callers and (commit is None or not all(at in body_of(code, commit) for at in callers)):
        errors.append(f"{MINT_SITE}: only {COMMIT} may use {MINTER}")
    declaration = r"\btype\s+\w+[^;=]*=|\b(?:static|const)\s+(?!fn\b)\w+\s*:"
    if re.search(rf"(?:{declaration})[^;{{]*\b{TYPE}\b", code):
        errors.append(f"{MINT_SITE}: may not alias or store {TYPE}")
    return errors


def check_source(relative: str, text: str) -> list[str]:
    if relative.startswith(f"{HOME}/"):
        return []
    dependant = relative.startswith(tuple(f"{crate}/" for crate in DEPENDANTS))
    watched = (CRATE, CONSTRUCTOR, "paste", "concat_idents") if dependant else (CRATE, CONSTRUCTOR)
    if not any(token in text for token in watched):
        return []
    scanned = scan(text)
    errors = [
        f"{relative}: raw identifier hides a consent lease generation name"
        for offset in scanned.raw_identifiers
        if re.match(rf"r#(?:{CRATE}|{CONSTRUCTOR})\b", text[offset:])
    ]
    code = without_allowed_import(relative, scanned.code)
    if re.search(rf"\b{CRATE}\b", code):
        errors.append(f"{relative}: names the consent lease generation crate")
    if relative == MINT_SITE:
        errors.extend(check_lease(code))
    elif re.search(rf"\b{CONSTRUCTOR}\b", code):
        errors.append(f"{relative}: names the consent lease generation constructor")
    if dependant and NAME_BUILDERS.search(code):
        errors.append(f"{relative}: builds identifiers with a macro")
    return errors


def violations(root: Path) -> list[str]:
    errors = []
    for path in sorted(root.rglob("Cargo.toml")):
        relative = path.relative_to(root)
        if SKIPPED_PARTS.intersection(relative.parts):
            continue
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        errors.extend(check_manifest(relative.as_posix(), manifest))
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
