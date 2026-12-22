#!/usr/bin/env python3
"""Keep `hand-built-credentials` out of every deployable build.

The feature makes the credential loader accept a directory the service built
for itself. Only `[dev-dependencies]` may enable it, and the conformance
adapter's `test-support` feature, whose binary is a test fixture. The loader
declares it empty and no other feature of the loader may reach it. No
manifest may depend on the adapter, under any name, and no adapter feature may
forward to its `test-support`. No deployable build file may name the feature or
the adapter, turn on every feature, or build test targets.
"""

from __future__ import annotations

import argparse
import re
import tomllib
from pathlib import Path

from check_test_support_features import DEPLOYABLE_SECTIONS, manifests

FEATURE = "hand-built-credentials"
LOADER = "pos-local-erasure-loader"
ADAPTER = "pos-gateway-conformance-adapter"
ADAPTER_FORWARD = f"{LOADER}/{FEATURE}"
DEPLOY_FILES = ("Dockerfile*", "deploy/**/*", ".github/workflows/deploy.yml")
# The commands and target selections that build with dev-dependencies, and the
# flag that turns on every feature.
TEST_BUILD = re.compile(
    r"(?<![\w-])--(?:all-features|all-targets|tests?|bench(?:es)?|examples?)(?![\w-])"
    r"|\bcargo(?:\s+\+\S+)?\s+(?:nextest|test|bench|t)\b"
)
NIX_PACKAGE = re.compile(r"buildRustPackage\s*(?:rec\s*)?\(?\s*\{")


def dependency_tables(manifest: dict) -> list[tuple[str, dict]]:
    """Every dependency table that can reach a deployable build."""
    tables = [(section, manifest.get(section, {})) for section in DEPLOYABLE_SECTIONS]
    for target, target_tables in manifest.get("target", {}).items():
        tables.extend(
            (f"target.{target}.{section}", target_tables.get(section, {}))
            for section in DEPLOYABLE_SECTIONS
        )
    workspace = manifest.get("workspace", {})
    tables.append(("workspace.dependencies", workspace.get("dependencies", {})))
    return tables


def resolved_package(key: str, spec: object) -> str:
    """The package a dependency names, which a rename moves out of its key."""
    return spec.get("package", key) if isinstance(spec, dict) else key


def dependency_violations(manifest: dict) -> list[str]:
    found: list[str] = []
    for section, dependencies in dependency_tables(manifest):
        for key, spec in dependencies.items():
            if isinstance(spec, dict) and FEATURE in spec.get("features", []):
                found.append(f"[{section}] {key} enables {FEATURE}")
            if resolved_package(key, spec) == ADAPTER:
                found.append(f"[{section}] {key} depends on the {ADAPTER} fixture")
    return found


def member_violation(package: str, feature: str, member: str) -> str | None:
    """Why `feature` may not list `member`, if it may not."""
    if package == ADAPTER and member == "test-support":
        return f"feature {feature} forwards the fixture's test-support"
    reaches = member.endswith(f"/{FEATURE}") or (package == LOADER and member == FEATURE)
    allowed = (package, feature, member) == (ADAPTER, "test-support", ADAPTER_FORWARD)
    return f"feature {feature} enables {member}" if reaches and not allowed else None


def manifest_violations(manifest: dict) -> list[str]:
    found = dependency_violations(manifest)
    package = manifest.get("package", {}).get("name")
    features = manifest.get("features", {})
    if package == LOADER and features.get(FEATURE) != []:
        found.append(f"{LOADER} must declare {FEATURE} as an empty feature")
    for feature, members in features.items():
        found.extend(
            violation
            for member in members
            if (violation := member_violation(package, feature, member))
        )
    return found


def deploy_violations(path: Path) -> list[str]:
    """How one deployable build file could ship a binary built for tests."""
    text = path.read_text(encoding="utf-8", errors="replace")
    found = [
        f"a deployable build must not use {token}"
        for token in (FEATURE, ADAPTER)
        if token in text
    ]
    found.extend(
        f"a deployable build must not use {match.group(0)}, which builds test code"
        for match in TEST_BUILD.finditer(text)
    )
    # A Nix Rust package runs `cargo test` unless its check phase is off.
    if any("doCheck = false;" not in body for body in NIX_PACKAGE.split(text)[1:]):
        found.append("every Nix Rust package must set doCheck = false")
    return found


def violations(root: Path) -> list[str]:
    found: list[str] = []
    for path in manifests(root):
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        found.extend(
            f"{path.relative_to(root)}: {violation}"
            for violation in manifest_violations(manifest)
        )
    for pattern in DEPLOY_FILES:
        for path in sorted(root.glob(pattern)):
            if path.is_file():
                found.extend(
                    f"{path.relative_to(root)}: {violation}"
                    for violation in deploy_violations(path)
                )
    return found


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    root = parser.parse_args().root.resolve()
    found = violations(root)
    if found:
        raise SystemExit("\n".join(found))
    print(f"{FEATURE} is out of every deployable build")


if __name__ == "__main__":
    main()
