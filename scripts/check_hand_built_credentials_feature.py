#!/usr/bin/env python3
"""Keep `hand-built-credentials` out of every deployable build.

The feature makes the credential loader accept a directory the service built
for itself. Only `[dev-dependencies]` may enable it, and the conformance
adapter's `test-support` feature, whose binary is a test fixture. The loader
declares it empty and no other feature of the loader may reach it. No
manifest may depend on the adapter, under any name, and no adapter feature may
forward to its `test-support`. A release build refuses the feature in the
loader itself, so the loader must keep that guard and no release-like profile
may turn debug assertions on.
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
GUARD = re.compile(
    r'^#\[cfg\(all\(feature = "hand-built-credentials", not\(debug_assertions\)\)\)\]\n'
    r"compile_error!\(",
    re.MULTILINE,
)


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


def turns_on_debug_assertions(profile: dict) -> bool:
    """Whether a profile table, or an override inside it, turns them on."""
    return profile.get("debug-assertions") is True or any(
        turns_on_debug_assertions(value)
        for value in profile.values()
        if isinstance(value, dict)
    )


def profile_violations(manifest: dict) -> list[str]:
    """Only `dev` and `test` may keep the assertions the compile guard needs."""
    return [
        f"[profile.{name}] turns debug-assertions on"
        for name, profile in manifest.get("profile", {}).items()
        if name not in ("dev", "test") and turns_on_debug_assertions(profile)
    ]


def guard_violations(path: Path, manifest: dict) -> list[str]:
    """The loader's sources must refuse a release build of the feature."""
    source = path.parent / "src"
    if manifest.get("package", {}).get("name") != LOADER or not source.is_dir():
        return []
    root = source / "lib.rs"
    text = root.read_text(encoding="utf-8") if root.is_file() else ""
    return [] if GUARD.search(text) else [f"{LOADER} lacks its release compile_error! guard"]


def violations(root: Path) -> list[str]:
    found: list[str] = []
    for path in [*manifests(root), *sorted(root.glob(".cargo/config.toml"))]:
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        found.extend(
            f"{path.relative_to(root)}: {violation}"
            for violation in (
                *manifest_violations(manifest),
                *profile_violations(manifest),
                *guard_violations(path, manifest),
            )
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
