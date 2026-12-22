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

NIX_PACKAGE = """
  a = rustPlatform.buildRustPackage {
    cargoBuildFlags = [ "--package" "pos-sandboxd" "--bin" "pos-sandboxd" ];
    buildFeatures = [ "test-support" ];
    doCheck = false;
  };
"""

ALLOWED = {
    "release image build": {
        "Dockerfile": "RUN cargo build --locked --release --bin piglor-gateway\n"
    },
    "another crate's test-support package": {"deploy/nixos/guest.nix": NIX_PACKAGE},
    "unrelated --all flag": {"deploy/collect.sh": "systemctl list-units --all --plain\n"},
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
    "image build names it": {"Dockerfile": "RUN cargo build --features hand-built-credentials\n"},
    "image build enables everything": {"Dockerfile": "RUN cargo build --all-features\n"},
    "deployment build": {"deploy/nixos/flake.nix": 'cargoExtraArgs = "--all-features";\n'},
    "deploy workflow": {
        ".github/workflows/deploy.yml": "run: cargo build --features x/hand-built-credentials\n"
    },
    "release build of every target": {
        "Dockerfile": "RUN cargo build --release --all-targets\n"
    },
    "release build of the tests": {"Dockerfile": "RUN cargo build --release --tests\n"},
    "one test target": {"Dockerfile": "RUN cargo build --release --test=store\n"},
    "benchmarks": {"Dockerfile": "RUN cargo build --release --benches\n"},
    "examples": {"deploy/build.sh": "cargo build --release --examples\n"},
    "cargo test": {".github/workflows/deploy.yml": "run: cargo test --release\n"},
    "cargo nextest": {"deploy/build.sh": "cargo +1.97.1 nextest run\n"},
    "adapter test-support": {
        "Dockerfile": "RUN cargo build -p pos-gateway-conformance-adapter "
        "--features test-support\n"
    },
    "adapter Nix package": {
        "deploy/nixos/guest.nix": NIX_PACKAGE.replace(
            "pos-sandboxd", "pos-gateway-conformance-adapter"
        )
    },
    "Nix package that runs its tests": {
        "deploy/nixos/guest.nix": NIX_PACKAGE.replace("    doCheck = false;\n", "")
    },
    "second Nix package that runs its tests": {
        "deploy/nixos/guest.nix": NIX_PACKAGE
        + NIX_PACKAGE.replace("doCheck = false;", "doCheck = true;")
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
