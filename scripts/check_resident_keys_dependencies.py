#!/usr/bin/env python3
"""Pin what `pos-resident-keys` links and who may link it.

The crate keeps one holder's key file and copy. Its normal dependencies are a
closed list, so no store adapter, runtime, SQLite, network, async or plugin
crate is a direct one; `rustix` is for Linux only, and it has no build
dependency. Tests may use more. Only the two holders may depend on the crate:
the Gateway and the host inference service.
"""

from __future__ import annotations

import argparse
import tomllib
from pathlib import Path

from check_test_support_features import manifests

CRATE = "pos-resident-keys"
NORMAL = frozenset({"pos-core", "pos-crypto", "getrandom", "thiserror", "zeroize"})
LINUX = 'cfg(target_os = "linux")'
LINUX_ONLY = frozenset({"rustix"})
DEPENDANTS = frozenset({"piglor-gateway", "piglor-inference"})
SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")


def dependency_tables(manifest: dict) -> list[tuple[str | None, str, dict]]:
    """Every dependency table of a package, with its target."""
    tables = [(None, section, manifest.get(section, {})) for section in SECTIONS]
    for target, target_tables in manifest.get("target", {}).items():
        tables.extend(
            (target, section, target_tables.get(section, {})) for section in SECTIONS
        )
    return tables


def resolved_package(key: str, spec: object, workspace: dict) -> str:
    """The package a dependency names, which a rename moves out of its key."""
    if not isinstance(spec, dict):
        return key
    if spec.get("workspace"):
        return resolved_package(key, workspace.get(key), {})
    return spec.get("package", key)


def crate_violations(manifest: dict, workspace: dict) -> list[str]:
    found: list[str] = []
    for target, section, dependencies in dependency_tables(manifest):
        if section == "dev-dependencies":
            continue
        allowed: frozenset[str] = frozenset()
        if section == "dependencies":
            allowed = NORMAL | (LINUX_ONLY if target == LINUX else frozenset())
        where = f"target.{target}.{section}" if target else section
        for key, spec in dependencies.items():
            package = resolved_package(key, spec, workspace)
            if package not in allowed:
                found.append(f"[{where}] {CRATE} may not depend on {package}")
    return found


def dependant_violations(manifest: dict, workspace: dict) -> list[str]:
    name = manifest.get("package", {}).get("name")
    if name in DEPENDANTS:
        return []
    return [
        f"[{section}] {name} may not depend on {CRATE}"
        for _target, section, dependencies in dependency_tables(manifest)
        for key, spec in dependencies.items()
        if resolved_package(key, spec, workspace) == CRATE
    ]


def load(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def violations(root: Path) -> list[str]:
    loaded = {path: load(path) for path in manifests(root)}
    workspace = loaded.get(root / "Cargo.toml", {}).get("workspace", {})
    shared = workspace.get("dependencies", {})
    found: list[str] = []
    seen = False
    for path, manifest in loaded.items():
        is_crate = manifest.get("package", {}).get("name") == CRATE
        seen = seen or is_crate
        check = crate_violations if is_crate else dependant_violations
        found.extend(
            f"{path.relative_to(root)}: {violation}"
            for violation in check(manifest, shared)
        )
    if not seen:
        found.append(f"no manifest declares {CRATE}")
    return found


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    root = parser.parse_args().root.resolve()
    found = violations(root)
    if found:
        raise SystemExit("\n".join(found))
    print(f"{CRATE} keeps its dependencies and dependants")


if __name__ == "__main__":
    main()
