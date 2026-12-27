#!/usr/bin/env python3
"""Prove that no community Plugin can run in the Gateway, so its `host_calls` is 0.

The `host_calls` budget of the Gateway release rows is not counted; it rests on this check:

- the non-dev dependency graph of `apps/piglor-gateway` (normal, build and target-specific
  dependencies, optional ones included) holds neither `pos-plugin-supervisor` nor
  `pos-plugin-host`;
- non-test Gateway code uses nothing from `pos_runtime::community_plugin_host` except `cbor`,
  and nothing from `pos_store::community`;
- no `pub use` statement in the `lib.rs` of `pos-runtime` or `pos-store` names either module,
  whether as a path, inside a brace group or under another name.

Stated limits: the graph is read from the manifests of path dependencies, and the source
rules are textual. They do not follow a re-export made in any other file, a type alias or a
wrapper item.
"""

from __future__ import annotations

import argparse
import re
import tomllib
from pathlib import Path

from check_authority_trust_root_seal import (
    _block_end,
    _in_crate_tests,
    _non_test_references,
    _scan,
    _sources,
    _test_files,
    _without_tests,
)
from check_counterfactual_adapter_seal import PUBLIC_USE, _deployable_tables

GATEWAY = "apps/piglor-gateway"
FORBIDDEN_PACKAGES = frozenset({"pos-plugin-supervisor", "pos-plugin-host"})
HOST_MODULE = re.compile(r"\bcommunity_plugin_host\b")
CBOR_PATH = re.compile(r"\s*::\s*cbor\b")
GROUP = re.compile(r"\s*::\s*\{")
STORE_PATH = re.compile(r"::\s*community\b|\bcommunity\s*::")
USE_STATEMENT = re.compile(r"\buse\s[^;]*;")
STORE_MODULE = re.compile(r"\bcommunity\b")
CRATE_ROOTS = ("crates/pos-runtime/src/lib.rs", "crates/pos-store/src/lib.rs")
COMMUNITY_MODULE = re.compile(r"\bcommunity(?:_plugin_host)?\b")


def _manifest(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def graph_violations(root: Path) -> list[str]:
    root = root.resolve()
    shared = _manifest(root / "Cargo.toml").get("workspace", {}).get("dependencies", {})
    pending = [root / GATEWAY]
    seen: set[Path] = set()
    found: list[str] = []
    while pending:
        directory = pending.pop()
        if directory in seen:
            continue
        seen.add(directory)
        manifest = _manifest(directory / "Cargo.toml")
        parent = manifest["package"]["name"]
        for _, dependencies in _deployable_tables(manifest):
            for key, spec in dependencies.items():
                spec = spec if isinstance(spec, dict) else {}
                base = directory
                if spec.get("workspace"):
                    declared = shared.get(key, {})
                    spec = declared if isinstance(declared, dict) else {}
                    base = root
                name = spec.get("package", key)
                if "path" in spec:
                    child = (base / spec["path"]).resolve()
                    name = _manifest(child / "Cargo.toml")["package"]["name"]
                    pending.append(child)
                if name in FORBIDDEN_PACKAGES:
                    found.append(f"{GATEWAY}: {parent} depends on {name}")
    return sorted(set(found))


def _group_items(group: str) -> list[str]:
    """The top-level items of the inside of a `{...}` use group."""
    items, depth, start = [], 0, 0
    for index, char in enumerate(group):
        depth += {"{": 1, "}": -1}.get(char, 0)
        if char == "," and not depth:
            items.append(group[start:index])
            start = index + 1
    items.append(group[start:])
    return [item.strip() for item in items if item.strip()]


def _names_only_cbor(code: str, position: int) -> bool:
    if CBOR_PATH.match(code, position):
        return True
    group = GROUP.match(code, position)
    if not group:
        return False
    inside = code[group.end() : _block_end(code, group.end()) - 1]
    return all(re.match(r"cbor\b", item) for item in _group_items(inside))


def _uses(name: str, code: str) -> list[str]:
    found: list[str] = []
    if any(not _names_only_cbor(code, match.end()) for match in HOST_MODULE.finditer(code)):
        found.append(f"{name}: uses community_plugin_host beyond its cbor module")
    imported = any(STORE_MODULE.search(statement) for statement in USE_STATEMENT.findall(code))
    if imported or STORE_PATH.search(code):
        found.append(f"{name}: uses the community module of pos_store")
    return found


def source_violations(root: Path) -> list[str]:
    base = root.resolve()
    raw: dict[Path, str] = {}
    codes: dict[Path, str] = {}
    for path in _sources(base / GATEWAY, ".rs"):
        raw[path], codes[path] = _scan(path.read_text(encoding="utf-8", errors="replace"))
    tests = _test_files(codes) | {
        path for path in codes if _in_crate_tests(path.relative_to(base), base)
    }
    referenced, found = _non_test_references(
        raw, codes, [path for path in codes if path not in tests], base
    )
    for path, code in codes.items():
        if path not in tests or path in referenced:
            found.extend(_uses(path.relative_to(base).as_posix(), _without_tests(code)))
    for name in CRATE_ROOTS:
        code = _scan((base / name).read_text(encoding="utf-8"))[1]
        if any(COMMUNITY_MODULE.search(statement) for statement in PUBLIC_USE.findall(code)):
            found.append(f"{name}: re-exports a community module at the crate root")
    return sorted(found)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    root = parser.parse_args().root
    found = graph_violations(root) + source_violations(root)
    if found:
        raise SystemExit("\n".join(found))
    print("the Gateway links and uses no community Plugin host")


if __name__ == "__main__":
    main()
