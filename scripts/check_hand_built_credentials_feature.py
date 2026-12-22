#!/usr/bin/env python3
"""Keep `hand-built-credentials` out of every deployable build.

The feature makes the credential loader accept a directory the service built
for itself. Only `[dev-dependencies]` may enable it, and the conformance
adapter's `test-support` feature, whose binary is a test fixture. The loader
declares it empty and no other feature of the loader may reach it. No
manifest may depend on the adapter, under any name, and no adapter feature may
forward to its `test-support`. A release build refuses the feature in the
loader itself, so the loader must keep that guard, no release-like profile may
turn debug assertions on or inherit `dev` or `test`, and no cargo config in the
tree may set them.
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
ASSERTING_PROFILES = ("dev", "test")
BUILT_IN_PROFILES = ("dev", "test", "release", "bench")
CONFIG_NAMES = ("config", "config.toml")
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
    """Only `dev` and `test` themselves may keep debug assertions, not overrides."""
    found: list[str] = []
    for name, profile in manifest.get("profile", {}).items():
        overrides = [value for value in profile.values() if isinstance(value, dict)]
        tables = overrides if name in ASSERTING_PROFILES else [profile]
        if any(turns_on_debug_assertions(table) for table in tables):
            found.append(f"[profile.{name}] turns debug-assertions on")
    return found


def reaches_asserting_profile(name: str, parents: dict[str, str]) -> bool:
    seen: set[str] = set()
    while name in parents and name not in seen:
        seen.add(name)
        name = parents[name]
        if name in ASSERTING_PROFILES:
            return True
    return False


def inheritance_violations(documents: list[dict]) -> list[str]:
    """A custom profile inheriting `dev` or `test` would ship with assertions."""
    parents = {
        name: profile["inherits"]
        for document in documents
        for name, profile in document.get("profile", {}).items()
        if name not in BUILT_IN_PROFILES and "inherits" in profile
    }
    return [
        f"[profile.{name}] inherits the assertions of dev or test"
        for name in sorted(parents)
        if reaches_asserting_profile(name, parents)
    ]


def names_debug_assertions(value: object) -> bool:
    """Whether a key or string anywhere in a config value names them."""
    if isinstance(value, dict):
        return any(map(names_debug_assertions, [*value.keys(), *value.values()]))
    if isinstance(value, list):
        return any(map(names_debug_assertions, value))
    return isinstance(value, str) and "debug-assertions" in value.lower().replace("_", "-")


def cargo_configs(root: Path) -> list[Path]:
    return sorted(
        path
        for name in CONFIG_NAMES
        for path in root.rglob(f".cargo/{name}")
        if not {"target", ".git"}.intersection(path.relative_to(root).parts)
    )


def guard_violations(path: Path, manifest: dict) -> list[str]:
    """The loader's crate root must refuse a release build of the feature."""
    if manifest.get("package", {}).get("name") != LOADER:
        return []
    root = path.parent / manifest.get("lib", {}).get("path", "src/lib.rs")
    text = root.read_text(encoding="utf-8") if root.is_file() else ""
    return [] if GUARD.search(text) else [f"{LOADER} lacks its release compile_error! guard"]


def load(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def violations(root: Path) -> list[str]:
    documents: list[dict] = []
    found: list[str] = []
    for path in manifests(root):
        manifest = load(path)
        documents.append(manifest)
        found.extend(
            f"{path.relative_to(root)}: {violation}"
            for violation in (
                *manifest_violations(manifest),
                *profile_violations(manifest),
                *guard_violations(path, manifest),
            )
        )
    for path in cargo_configs(root):
        config = load(path)
        documents.append(config)
        if names_debug_assertions(config):
            found.append(f"{path.relative_to(root)}: a cargo config sets debug-assertions")
    return [*found, *inheritance_violations(documents)]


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
