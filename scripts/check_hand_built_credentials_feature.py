#!/usr/bin/env python3
"""Keep `hand-built-credentials` out of every deployable build.

The feature makes the credential loader accept a directory the service built
for itself. Only `[dev-dependencies]` may enable it, and the conformance
adapter's `test-support` feature, whose binary is a test fixture. The loader
declares it empty and no other feature of the loader may reach it. No
deployable build command may name it or turn on every feature.
"""

from __future__ import annotations

import argparse
import tomllib
from pathlib import Path

from check_test_support_features import DEPLOYABLE_SECTIONS, manifests

FEATURE = "hand-built-credentials"
LOADER = "pos-local-erasure-loader"
ADAPTER = "pos-gateway-conformance-adapter"
ADAPTER_FORWARD = f"{LOADER}/{FEATURE}"
DEPLOY_FILES = ("Dockerfile*", "deploy/**/*", ".github/workflows/deploy.yml")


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


def manifest_violations(manifest: dict) -> list[str]:
    found: list[str] = []
    package = manifest.get("package", {}).get("name")
    for section, dependencies in dependency_tables(manifest):
        for dependency, spec in dependencies.items():
            if isinstance(spec, dict) and FEATURE in spec.get("features", []):
                found.append(f"[{section}] {dependency} enables {FEATURE}")
            if dependency == ADAPTER:
                found.append(f"[{section}] depends on the {ADAPTER} fixture")
    features = manifest.get("features", {})
    if package == LOADER and features.get(FEATURE) != []:
        found.append(f"{LOADER} must declare {FEATURE} as an empty feature")
    for feature, members in features.items():
        for member in members:
            reaches = member.endswith(f"/{FEATURE}") or (
                package == LOADER and member == FEATURE
            )
            allowed = (package, feature, member) == (ADAPTER, "test-support", ADAPTER_FORWARD)
            if reaches and not allowed:
                found.append(f"feature {feature} enables {member}")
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
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            found.extend(
                f"{path.relative_to(root)}: a deployable build must not use {token}"
                for token in (FEATURE, "--all-features")
                if token in text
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
