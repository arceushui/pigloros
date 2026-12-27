#!/usr/bin/env python3
"""Adversarial tests for the Gateway host-call confinement checker."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts/check_gateway_host_calls.py"


def package(name: str, extra: str = "") -> str:
    return f'[package]\nname = "{name}"\n{extra}'


TREE = {
    "Cargo.toml": '[workspace.dependencies]\nshared = { path = "crates/shared" }\n',
    "apps/piglor-gateway/Cargo.toml": package(
        "piglor-gateway",
        '[dependencies]\npos-runtime = { path = "../../crates/pos-runtime" }\nserde = "1"\n'
        '[dev-dependencies]\npos-plugin-host = { path = "../../crates/pos-plugin-host" }\n',
    ),
    "crates/pos-runtime/Cargo.toml": package("pos-runtime"),
    "crates/pos-runtime/src/lib.rs": "pub mod community_plugin_host;\n",
    "crates/pos-store/src/lib.rs": "pub mod community;\n",
    "crates/pos-plugin-host/Cargo.toml": package("pos-plugin-host"),
    "crates/pos-plugin-supervisor/Cargo.toml": package("pos-plugin-supervisor"),
    "crates/shared/Cargo.toml": package(
        "shared",
        '[dependencies]\npos-plugin-supervisor = { path = "../pos-plugin-supervisor" }\n',
    ),
    "apps/piglor-gateway/src/lib.rs": (
        "use pos_runtime::community_plugin_host::cbor;\n"
        "use pos_runtime::{community_plugin_host::{cbor::{self, Value}}, Driver};\n"
        "// community_plugin_host::load and pos_store::community in a comment\n"
        'const NOTE: &str = "pos_store::community";\n'
        "#[cfg(test)]\nmod tests;\n"
        "#[cfg(test)]\nmod inline { use pos_store::community::X; }\n"
    ),
    "apps/piglor-gateway/src/tests.rs": "use pos_store::community::X;\n",
    "apps/piglor-gateway/tests/public.rs": "use pos_runtime::community_plugin_host::load;\n",
}

LINKED = {
    "direct dependency": (
        '[dependencies]\npos-plugin-host = { path = "../../crates/pos-plugin-host" }\n'
    ),
    "optional dependency": (
        "[dependencies]\n"
        'pos-plugin-supervisor = { path = "../../crates/pos-plugin-supervisor", optional = true }\n'
    ),
    "build dependency": (
        '[build-dependencies]\npos-plugin-host = { path = "../../crates/pos-plugin-host" }\n'
    ),
    "target dependency": (
        "[target.'cfg(unix)'.dependencies]\n"
        'pos-plugin-host = { path = "../../crates/pos-plugin-host" }\n'
    ),
    "renamed dependency": (
        "[dependencies]\n"
        'host = { package = "pos-plugin-host", path = "../../crates/pos-plugin-host" }\n'
    ),
    "transitive workspace dependency": "[dependencies]\nshared = { workspace = true }\n",
}

USED = {
    "host module item": "use pos_runtime::community_plugin_host::load;\n",
    "host module glob": "use pos_runtime::community_plugin_host::*;\n",
    "host module itself": "use pos_runtime::community_plugin_host as host;\n",
    "host module self": "use pos_runtime::community_plugin_host::{self, cbor};\n",
    "host module group": "use pos_runtime::community_plugin_host::{cbor, load};\n",
    "host module in a use tree": "use pos_runtime::{community_plugin_host, Driver};\n",
    "host module inline": "fn f() { pos_runtime::community_plugin_host::load(); }\n",
    "host module named like cbor": "use pos_runtime::community_plugin_host::cbor_load;\n",
    "store module": "use pos_store::community::X;\n",
    "store module in a use tree": "use pos_store::{community, sqlite};\n",
    "store module inline": "fn f() { pos_store::community::open(); }\n",
    "store module through an alias": "use pos_store as s;\nfn f() { s::community::open(); }\n",
}


REEXPORTS = (
    ("pos-runtime", "pub use community_plugin_host::load;\n"),
    ("pos-runtime", "pub use community_plugin_host as plugins;\n"),
    ("pos-runtime", "pub use {community_plugin_host, driver::Driver};\n"),
    ("pos-runtime", "pub use crate::{driver::Driver, community_plugin_host::{load as start}};\n"),
    ("pos-runtime", "use community_plugin_host as hidden;\npub use hidden as plugins;\n"),
    ("pos-store", "pub use community::{Owner, Store};\n"),
    ("pos-store", "pub use community as owners;\n"),
    ("pos-store", "pub use self::{sqlite::SqliteStore, community};\n"),
)


def run(files: dict[str, str]) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as root:
        for name, content in files.items():
            path = Path(root, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(CHECKER), "--root", root], capture_output=True, text=True
        )


def rejects(files: dict[str, str], message: str, what: str) -> None:
    result = run(files)
    assert result.returncode != 0 and message in result.stderr, (what, result.stderr)


def main() -> None:
    allowed = run(TREE)
    assert allowed.returncode == 0, allowed.stderr
    gateway = "apps/piglor-gateway/Cargo.toml"
    for what, dependencies in LINKED.items():
        rejects({**TREE, gateway: package("piglor-gateway", dependencies)}, "depends on", what)
    source = "apps/piglor-gateway/src/lib.rs"
    for what, code in USED.items():
        rejects({**TREE, source: code}, "src/lib.rs: uses", what)
    rejects(
        {**TREE, "apps/piglor-gateway/build.rs": "use pos_store::community::X;\n"},
        "build.rs: uses",
        "build script",
    )
    rejects(
        {
            **TREE,
            source: '#[path = "../tests/shim.rs"]\nmod shim;\n',
            "apps/piglor-gateway/tests/shim.rs": "use pos_store::community::X;\n",
        },
        "tests/shim.rs: uses",
        "non-test code pulled in from the test directory",
    )
    for root, code in REEXPORTS:
        rejects({**TREE, f"crates/{root}/src/lib.rs": code}, "crate-root `use`", code)
    unrelated = "pub use community_pin::X;\n"
    for root in ("pos-runtime", "pos-store"):
        other = run({**TREE, f"crates/{root}/src/lib.rs": unrelated})
        assert other.returncode == 0, (root, other.stderr)
    subprocess.run([sys.executable, str(CHECKER)], check=True, capture_output=True)
    print("Gateway host-call checker tests passed")


if __name__ == "__main__":
    main()
