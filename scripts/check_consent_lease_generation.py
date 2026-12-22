#!/usr/bin/env python3
"""Keep the consent lease generation constructor inside the consent lease.

`pos-consent-lease-generation` holds `ConsentLeaseGenerationV1` and the one
production constructor, `committed_lease_generation`. A crate can name it only
through a dependency on that crate. This check is an allowlist: it lists every
permitted mention and refuses all others.

- Manifests: each mention of the package, in any table, key or value, must be
  one of `MANIFEST_MENTIONS` exactly. That refuses every other dependant,
  renames, `package =` aliases, workspace dependencies and patches.
- The leaf crate: only its manifest and `src/lib.rs`, whose code is pinned, so
  no second constructor, derive or trait implementation can appear unreviewed.
- Rust sources: only `pos-core` may re-export the type, and only the consent
  lease may import the constructor and call it once, in its private
  `next_generation`, which only the lease commit uses. In that file the type is
  named only by its import and those functions' signatures, and by the fence
  read's parameter. Every other mention of the crate or constructor is refused.
- `pos-core`, `pos-store` and the leaf crate have no build script, include only
  Rust files (which are therefore scanned) and use no identifier-building macro.

Comments are ignored, raw identifiers count as their names, and the check is
textual.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import tomllib
from pathlib import Path

from check_owner_bridge_unsafe_policy import _group_end, scan
from check_trusted_clock_port_impls import strip_comments

PACKAGE = "pos-consent-lease-generation"
CRATE = "pos_consent_lease_generation"
HOME = f"crates/{PACKAGE}"
DEPENDANTS = ("crates/pos-core", "crates/pos-store")
AUDITED = (*DEPENDANTS, HOME)
CORE_SITE = "crates/pos-core/src/consent_authority.rs"
MINT_SITE = "crates/pos-store/src/sqlite/gateway_consent_lease.rs"
TYPE = "ConsentLeaseGenerationV1"
CONSTRUCTOR = "committed_lease_generation"
MINTER = "next_generation"
COMMIT = "commit_gateway_consent_lease_generation"
FENCE = "require_current_consent_lease_generation"
# The visibility of each function whose signature may name the type, and whether
# it may return it.
SIGNATURES = {MINTER: ("", True), COMMIT: ("pub(crate)", True), FENCE: ("pub", False)}

PATH_SPEC = {"path": f"../{PACKAGE}"}
# Every permitted mention of the package in a manifest: the table path and the
# exact value. A list value permits that one list member.
MANIFEST_MENTIONS = {
    "Cargo.toml": [(("workspace", "members"), [HOME])],
    "crates/pos-core/Cargo.toml": [
        (("dependencies", PACKAGE), PATH_SPEC),
        (("dev-dependencies", PACKAGE), {**PATH_SPEC, "features": ["test-support"]}),
        (("features", "test-support"), [f"{PACKAGE}/test-support"]),
    ],
    "crates/pos-store/Cargo.toml": [(("dependencies", PACKAGE), PATH_SPEC)],
    f"{HOME}/Cargo.toml": [(("package", "name"), PACKAGE)],
}
LEAF_MANIFEST_TABLES = {"package", "features", "lints"}
LEAF_SOURCE = f"{HOME}/src/lib.rs"
LEAF_CODE = """
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]
use std::num::NonZeroU64;
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ConsentLeaseGenerationV1(NonZeroU64);
impl ConsentLeaseGenerationV1 {
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn new(value: u64) -> Option<Self> {
        match NonZeroU64::new(value) {
            Some(generation) => Some(Self(generation)),
            None => None,
        }
    }
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}
#[must_use]
pub const fn committed_lease_generation(value: NonZeroU64) -> ConsentLeaseGenerationV1 {
    ConsentLeaseGenerationV1(value)
}
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    #[test]
    fn a_generation_is_never_zero() {
        assert_eq!(ConsentLeaseGenerationV1::new(0), None);
        assert_eq!(
            ConsentLeaseGenerationV1::new(7).map(ConsentLeaseGenerationV1::get),
            Some(7)
        );
        assert_eq!(committed_lease_generation(NonZeroU64::MIN).get(), 1);
    }
}
"""

# The one statement of each file that may name the crate, with any single
# braces of the imported name removed.
ALLOWED_IMPORTS = {
    CORE_SITE: f"pub use {CRATE}::{TYPE}",
    MINT_SITE: f"use {CRATE}::{CONSTRUCTOR}",
}
STATEMENT = re.compile(r"(?:\bpub(?:\s*\([^)]*\))?\s+)?\b(?:use|extern\s+crate)\b[^;]*;")
FUNCTION = re.compile(
    r"(?P<visibility>\bpub(?:\s*\([^)]*\))?\s+)?"
    r"(?:\b(?:const|async|unsafe)\s+)*\bfn\s+(?P<name>\w+)(?P<signature>[^{;]*)"
)
NAME_BUILDERS = re.compile(r"\b(?:paste|pastey|concat_idents)\b")
BUILDER_PACKAGES = ("paste", "pastey", "concat-idents")
INCLUDE = re.compile(r"\binclude\s*!\s*[(\[{]\s*(?P<literal>\"[^\"]*\")?")
PATH_ATTRIBUTE = re.compile(r"#!?\[[^\]]*?\bpath\s*=\s*(?P<literal>\"[^\"]*\")?")
RUST_LITERAL = re.compile(r'"(?:(?!target/)[^"\\])*\.rs"')
DEPENDENCY_KINDS = (
    "dependencies",
    "dev-dependencies",
    "dev_dependencies",
    "build-dependencies",
    "build_dependencies",
)
SKIPPED_ROOTS = (("target",), (".git",), (".trunk",), ("node_modules",), ("fuzz", "target"))


def within(relative: str, crates: tuple[str, ...]) -> bool:
    return relative.startswith(tuple(f"{crate}/" for crate in crates))


def files(root: Path, pattern: str) -> list[tuple[str, Path]]:
    """Every file matching `pattern` outside the top-level build and tool trees."""
    found = []
    for path in sorted(root.rglob(pattern)):
        parts = path.relative_to(root).parts
        if not any(parts[: len(skipped)] == skipped for skipped in SKIPPED_ROOTS):
            found.append(("/".join(parts), path))
    return found


def dependency_packages(manifest: dict) -> list[str]:
    tables = [manifest, *manifest.get("target", {}).values(), manifest.get("workspace", {})]
    return [
        spec.get("package", name) if isinstance(spec, dict) else name
        for table in tables
        for kind in DEPENDENCY_KINDS
        for name, spec in table.get(kind, {}).items()
    ]


def remove_mention(manifest: dict, keys: tuple[str, ...], value: object) -> None:
    """Drop one permitted mention, only where it has exactly the given value."""
    table = manifest
    for key in keys[:-1]:
        table = table.get(key, {})
    current = table.get(keys[-1])
    if isinstance(value, list) and isinstance(current, list):
        for member in value:
            if member in current:
                current.remove(member)
    elif current == value:
        del table[keys[-1]]


def check_manifest(relative: str, manifest: dict) -> list[str]:
    errors = []
    remaining = copy.deepcopy(manifest)
    for keys, value in MANIFEST_MENTIONS.get(relative, []):
        remove_mention(remaining, keys, value)
    text = json.dumps(remaining, default=str)
    if PACKAGE.removeprefix("pos-") in text or CRATE.removeprefix("pos_") in text:
        errors.append(f"{relative}: mention of {PACKAGE} that is not permitted")
    crate = relative.removesuffix("/Cargo.toml")
    if crate == HOME and set(manifest) - LEAF_MANIFEST_TABLES:
        errors.append(f"{relative}: the leaf crate manifest may hold only its package")
    if crate not in AUDITED:
        return errors
    if "build" in manifest.get("package", {}):
        errors.append(f"{relative}: may not name a build script")
    targets = [manifest.get("lib", {})]
    for kind in ("bin", "test", "bench", "example"):
        targets.extend(manifest.get(kind, []))
    if any(not target.get("path", "x.rs").endswith(".rs") for target in targets):
        errors.append(f"{relative}: target path is not a Rust file")
    errors.extend(
        f"{relative}: may not depend on the name-building {package}"
        for package in dependency_packages(manifest)
        if package in BUILDER_PACKAGES
    )
    return errors


def normalized(statement: str) -> str:
    text = " ".join(statement.rstrip(";").split())
    return re.sub(r"\{\s*([\w:]+)\s*,?\s*\}", r"\1", text).replace("use ::", "use ")


def body_of(code: str, function: re.Match) -> range:
    opening = code.find("{", function.end())
    return range(opening, _group_end(code, opening))


def mentions(code: str, name: str) -> list[int]:
    return [found.start() for found in re.finditer(rf"\b{name}\b", code)]


def check_lease(code: str) -> list[str]:
    """Hold the one call, and the only places that may name the type."""
    errors = []
    functions = {match["name"]: match for match in FUNCTION.finditer(code)}
    permitted = []
    for match in STATEMENT.finditer(code):
        if match[0].startswith("pub"):
            errors.append(f"{MINT_SITE}: may not re-export anything")
        else:
            permitted.append(range(match.start(), match.end()))
    for match in FUNCTION.finditer(code):
        expected = SIGNATURES.get(match["name"])
        if expected is None:
            continue
        visibility, returns = expected
        if "".join((match["visibility"] or "").split()) != visibility:
            errors.append(f"{MINT_SITE}: {match['name']} has the wrong visibility")
        if not returns and TYPE in match["signature"].partition("->")[2]:
            errors.append(f"{MINT_SITE}: {match['name']} may not return {TYPE}")
        permitted.append(range(match.start(), match.end()))
    if any(not any(at in span for span in permitted) for at in mentions(code, TYPE)):
        errors.append(f"{MINT_SITE}: names {TYPE} outside its permitted places")
    calls = [found.start() for found in re.finditer(rf"\b{CONSTRUCTOR}\s*\(", code)]
    imported = [
        at
        for at in mentions(code, CONSTRUCTOR)
        if not any(at in span for span in permitted if code[span.start :].startswith("use"))
    ]
    minter = functions.get(MINTER)
    if minter is None or imported != calls or len(calls) != 1 or calls[0] not in body_of(code, minter):
        errors.append(f"{MINT_SITE}: {CONSTRUCTOR} must be called exactly once, in {MINTER}")
    commit = functions.get(COMMIT)
    used = [at for at in mentions(code, MINTER) if not code[:at].rstrip().endswith("fn")]
    if commit is None or any(at not in body_of(code, commit) for at in used):
        errors.append(f"{MINT_SITE}: only {COMMIT} may use {MINTER}")
    return errors


def check_inclusions(relative: str, text: str) -> list[str]:
    """Every included or redirected source file must be a scanned Rust file."""
    code = strip_comments(text)
    return [
        f"{relative}: includes a file that is not a scanned Rust source"
        for pattern in (INCLUDE, PATH_ATTRIBUTE)
        for match in pattern.finditer(code)
        if not (match["literal"] and RUST_LITERAL.fullmatch(match["literal"]))
    ]


def check_source(relative: str, text: str) -> list[str]:
    if within(relative, (HOME,)):
        return []
    dependant = within(relative, DEPENDANTS)
    # Raw identifiers name the same items as plain ones.
    plain = re.sub(r"\br#(?=[A-Za-z_])", "  ", text)
    errors = check_inclusions(relative, plain) if dependant else []
    watched = [CRATE, CONSTRUCTOR, *(["paste", "concat_idents"] if dependant else [])]
    if relative not in ALLOWED_IMPORTS and not any(token in plain for token in watched):
        return errors
    code = scan(plain).code
    rest = code
    if relative in ALLOWED_IMPORTS:
        allowed = [
            match
            for match in STATEMENT.finditer(code)
            if normalized(match[0]) == ALLOWED_IMPORTS[relative]
        ]
        if len(allowed) != 1:
            errors.append(f"{relative}: must hold exactly one `{ALLOWED_IMPORTS[relative]};`")
        for match in allowed[:1]:
            rest = code[: match.start()] + " " * len(match[0]) + code[match.end() :]
    if mentions(rest, CRATE):
        errors.append(f"{relative}: names the consent lease generation crate")
    if relative == MINT_SITE:
        errors.extend(check_lease(code))
    elif mentions(rest, CONSTRUCTOR):
        errors.append(f"{relative}: names the consent lease generation constructor")
    if dependant and NAME_BUILDERS.search(code):
        errors.append(f"{relative}: builds identifiers with a macro")
    return errors


def code_of(text: str) -> str:
    return " ".join(strip_comments(text).split())


def check_required(root: Path) -> list[str]:
    """The sites exist, and the leaf crate is exactly the pinned code."""
    errors = [
        f"{site}: the permitted site is missing"
        for site in (CORE_SITE, MINT_SITE, LEAF_SOURCE)
        if not (root / site).is_file()
    ]
    leaf = sorted(
        path.relative_to(root / HOME).as_posix()
        for path in (root / HOME).rglob("*")
        if path.is_file()
    )
    if leaf != ["Cargo.toml", "src/lib.rs"]:
        errors.append(f"{HOME}: may hold only Cargo.toml and src/lib.rs")
    source = root / LEAF_SOURCE
    if source.is_file() and code_of(source.read_text(encoding="utf-8")) != code_of(LEAF_CODE):
        errors.append(f"{LEAF_SOURCE}: differs from the pinned code")
    errors.extend(
        f"{crate}/build.rs: build scripts are refused"
        for crate in AUDITED
        if (root / crate / "build.rs").exists()
    )
    return errors


def violations(root: Path) -> list[str]:
    errors = check_required(root)
    for relative, path in files(root, "Cargo.toml"):
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        errors.extend(check_manifest(relative, manifest))
    for relative, path in files(root, "*.rs"):
        errors.extend(check_source(relative, path.read_text(encoding="utf-8")))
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
