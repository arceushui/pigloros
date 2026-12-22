#!/usr/bin/env python3
"""Adversarial tests for the hand-built-credentials feature policy checker."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts/check_hand_built_credentials_feature.py"
LOADER_PATH = '{ path = "../pos-local-erasure-loader", features = ["hand-built-credentials"] }'

LOADER = """
[package]
name = "pos-local-erasure-loader"

[features]
test-support = []
hand-built-credentials = []
"""
ADAPTER = """
[package]
name = "pos-gateway-conformance-adapter"

[features]
test-support = ["pos-local-erasure-loader/hand-built-credentials"]
"""

GUARD = (
    '#[cfg(all(feature = "hand-built-credentials", not(debug_assertions)))]\n'
    'compile_error!("tests only");\n'
)
LOADER_MANIFEST = "crates/loader/Cargo.toml"
LOADER_ROOT = "crates/loader/src/lib.rs"

ALLOWED = {
    "guarded loader": {LOADER_MANIFEST: LOADER, LOADER_ROOT: GUARD},
    "dev and test debug assertions": {
        "Cargo.toml": "[profile.dev]\ndebug-assertions = true\n"
        "[profile.test]\ndebug-assertions = true\n"
    },
    "release without debug assertions": {
        "Cargo.toml": "[profile.release]\nlto = true\ndebug-assertions = false\n"
    },
    "renamed unrelated dependency": {
        "Cargo.toml": '[dependencies]\nalias = { package = "pos-core", path = "x" }\n'
    },
    "loader declaration": {"Cargo.toml": LOADER},
    "adapter test-support": {"Cargo.toml": ADAPTER},
    "dev dependency": {
        "Cargo.toml": f"[dev-dependencies]\npos-local-erasure-loader = {LOADER_PATH}\n"
    },
    "target dev dependency": {
        "Cargo.toml": "[target.'cfg(unix)'.dev-dependencies]\n"
        f"pos-local-erasure-loader = {LOADER_PATH}\n"
    },
}

REJECTED = {
    "dependency": {"Cargo.toml": f"[dependencies]\npos-local-erasure-loader = {LOADER_PATH}\n"},
    "build dependency": {
        "Cargo.toml": f"[build-dependencies]\npos-local-erasure-loader = {LOADER_PATH}\n"
    },
    "target dependency": {
        "Cargo.toml": "[target.'cfg(unix)'.dependencies]\n"
        f"pos-local-erasure-loader = {LOADER_PATH}\n"
    },
    "workspace dependency": {
        "Cargo.toml": f"[workspace.dependencies]\npos-local-erasure-loader = {LOADER_PATH}\n"
    },
    "adapter dependency": {
        "Cargo.toml": '[dependencies]\npos-gateway-conformance-adapter = { path = "x" }\n'
    },
    "renamed adapter dependency": {
        "Cargo.toml": "[dependencies]\n"
        'fixture = { package = "pos-gateway-conformance-adapter", path = "x" }\n'
    },
    "renamed adapter workspace dependency": {
        "Cargo.toml": "[workspace.dependencies]\n"
        'fixture = { package = "pos-gateway-conformance-adapter", path = "x" }\n'
    },
    "adapter feature forwards test-support": {
        "Cargo.toml": ADAPTER + 'fixtures = ["test-support"]\n'
    },
    "loader default": {
        "Cargo.toml": LOADER + 'default = ["hand-built-credentials"]\n'
    },
    "loader test-support": {
        "Cargo.toml": LOADER.replace(
            "test-support = []", 'test-support = ["hand-built-credentials"]'
        )
    },
    "loader feature not empty": {
        "Cargo.toml": LOADER.replace(
            "hand-built-credentials = []", 'hand-built-credentials = ["test-support"]'
        )
    },
    "another test-support forwards": {
        "Cargo.toml": '[package]\nname = "piglor-gateway"\n[features]\n'
        'test-support = ["pos-local-erasure-loader/hand-built-credentials"]\n'
    },
    "weak forward": {
        "Cargo.toml": '[features]\ndefault = ["pos-local-erasure-loader?/hand-built-credentials"]\n'
    },
    "adapter default forwards": {
        "Cargo.toml": ADAPTER + 'default = ["pos-local-erasure-loader/hand-built-credentials"]\n'
    },
    "loader without the guard": {LOADER_MANIFEST: LOADER, LOADER_ROOT: "//! loader\n"},
    "commented-out guard": {
        LOADER_MANIFEST: LOADER,
        LOADER_ROOT: "".join(f"// {line}\n" for line in GUARD.splitlines()),
    },
    "guard for another feature": {
        LOADER_MANIFEST: LOADER,
        LOADER_ROOT: GUARD.replace("hand-built-credentials", "test-support"),
    },
    "release debug assertions": {
        "Cargo.toml": "[profile.release]\ndebug-assertions = true\n"
    },
    "bench debug assertions": {
        "Cargo.toml": "[profile.bench]\ndebug-assertions = true\n"
    },
    "custom profile debug assertions": {
        "Cargo.toml": '[profile.dist]\ninherits = "release"\ndebug-assertions = true\n'
    },
    "release package override": {
        "Cargo.toml": "[profile.release.package.pos-local-erasure-loader]\n"
        "debug-assertions = true\n"
    },
    "cargo config profile": {
        ".cargo/config.toml": "[profile.release]\ndebug-assertions = true\n"
    },
}


def run(files: dict[str, str]) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as directory:
        for name, text in files.items():
            path = Path(directory) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(CHECKER), "--root", directory],
            capture_output=True,
            text=True,
            check=False,
        )


def main() -> None:
    for label, files in ALLOWED.items():
        result = run(files)
        assert result.returncode == 0, f"{label}: {result.stderr}"
    for label, files in REJECTED.items():
        result = run(files)
        assert result.returncode != 0, f"{label} was accepted"
        assert "Traceback" not in result.stderr, f"{label}: {result.stderr}"
    result = subprocess.run(
        [sys.executable, str(CHECKER)], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, f"repository: {result.stderr}"
    print("hand-built-credentials feature policy tests passed")


if __name__ == "__main__":
    main()
