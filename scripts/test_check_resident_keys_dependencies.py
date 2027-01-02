#!/usr/bin/env python3
"""Adversarial tests for the resident key crate's dependency checker."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts/check_resident_keys_dependencies.py"
CRATE = "crates/keys/Cargo.toml"
OTHER = "crates/other/Cargo.toml"
LINUX = "[target.'cfg(target_os = \"linux\")'.dependencies]\n"
PACKAGE = '[package]\nname = "pos-resident-keys"\n'
DECLARED = (
    PACKAGE
    + '[dependencies]\npos-core = { path = "x" }\ngetrandom = { workspace = true }\n'
    + LINUX
    + "rustix = { workspace = true }\n"
    + '[dev-dependencies]\npos-store = { path = "x" }\npos-runtime = { path = "x" }\n'
)
USES_CRATE = 'pos-resident-keys = { path = "x" }\n'


def package(name: str, rest: str) -> str:
    return f'[package]\nname = "{name}"\n{rest}'


ALLOWED = {
    "the crate as declared": {CRATE: DECLARED},
    "the Gateway depends on it": {
        CRATE: DECLARED,
        OTHER: package("piglor-gateway", f"[dependencies]\n{USES_CRATE}"),
    },
    "the inference service depends on it": {
        CRATE: DECLARED,
        OTHER: package("piglor-inference", f"{LINUX}{USES_CRATE}"),
    },
    "an unrelated package": {
        CRATE: DECLARED,
        OTHER: package("pos-cli", '[dependencies]\npos-core = { path = "x" }\n'),
    },
    "a plain version requirement": {CRATE: PACKAGE + '[dependencies]\nzeroize = "1"\n'},
}

REJECTED = {
    "no crate at all": {OTHER: package("pos-cli", "")},
    "a store adapter": {CRATE: PACKAGE + '[dependencies]\npos-store = { path = "x" }\n'},
    "a renamed runtime": {
        CRATE: PACKAGE + '[dependencies]\nzeroize = { package = "pos-runtime", path = "x" }\n'
    },
    "a runtime renamed in the workspace": {
        "Cargo.toml": "[workspace.dependencies]\n"
        'zeroize = { package = "tokio", version = "1" }\n',
        CRATE: PACKAGE + "[dependencies]\nzeroize = { workspace = true }\n",
    },
    "rustix outside Linux": {
        CRATE: PACKAGE + "[dependencies]\nrustix = { workspace = true }\n"
    },
    "rustix for another target": {
        CRATE: PACKAGE + "[target.'cfg(unix)'.dependencies]\nrustix = \"1\"\n"
    },
    "SQLite on Linux": {CRATE: PACKAGE + LINUX + 'rusqlite = "0.44"\n'},
    "a build dependency": {CRATE: PACKAGE + '[build-dependencies]\npos-core = { path = "x" }\n'},
    "a plugin depends on it": {
        CRATE: DECLARED,
        OTHER: package("pos-plugin-host", f"[dependencies]\n{USES_CRATE}"),
    },
    "a dev-dependency elsewhere": {
        CRATE: DECLARED,
        OTHER: package("pos-store", f"[dev-dependencies]\n{USES_CRATE}"),
    },
    "a target dependency elsewhere": {
        CRATE: DECLARED,
        OTHER: package("pos-cli", f"{LINUX}{USES_CRATE}"),
    },
    "a renamed dependency elsewhere": {
        CRATE: DECLARED,
        OTHER: package(
            "pos-cli",
            '[dependencies]\nkeys = { package = "pos-resident-keys", path = "x" }\n',
        ),
    },
    "a workspace rename elsewhere": {
        "Cargo.toml": "[workspace.dependencies]\n"
        'keys = { package = "pos-resident-keys", path = "x" }\n',
        CRATE: DECLARED,
        OTHER: package("pos-cli", "[dependencies]\nkeys = { workspace = true }\n"),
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
    print("resident key dependency policy tests passed")


if __name__ == "__main__":
    main()
