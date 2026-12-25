#!/usr/bin/env python3
"""Refuse a workflow job that uses Rust before installing a toolchain.

Without an install step, the first ``cargo``, ``rustc`` or ``rustup`` call makes
rustup download the pinned toolchain inside whatever step made it.

A step uses Rust when its ``run`` text names one of those tools outside a
comment line, when it runs a shell script that does, when it names a Python
script listed in ``PYTHON_SCRIPTS_THAT_RUN_RUST``, or when it is one of
``ACTIONS_THAT_RUN_RUST``.

Limits: this reads text and does not execute anything. A new Python script or
action that starts Rust must be added to its list, a command built from
variables is not seen, a shell script is followed only after ``bash``, ``sh``,
``source`` or at the start of a line, and components that ``rust-toolchain.toml`` asks for
beyond those the install step names are not checked.
"""

from __future__ import annotations

from pathlib import Path
import re
import tomllib
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
PIN = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]

INSTALL_ACTION = "dtolnay/rust-toolchain@"
ACTIONS_THAT_RUN_RUST = ("Swatinem/rust-cache@", "github/codeql-action/init@")
PYTHON_SCRIPTS_THAT_RUN_RUST = (
    "scripts/measure_sim1_proof_heap.py",
    "scripts/test_pre_commit_lockfile.py",
)
# These print the words but start nothing.
SHELL_SCRIPTS_THAT_ONLY_NAME_RUST = ("scripts/assert-no-ignored-in-test-summary.sh",)
RUST_COMMAND = re.compile(r"(?<![\w.-])(cargo|rustc|rustup)(?![\w./=-])")
SHELL_SCRIPT = re.compile(
    r"""(?:^\s*(?:\./)?|\b(?:bash|sh|source)\s+["']?)([\w./-]+\.sh)\b""", re.M
)


def code_lines(text: str) -> str:
    return "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )


def script_runs_rust(path: str, seen: set[str]) -> bool:
    script = ROOT / path
    if path in seen | set(SHELL_SCRIPTS_THAT_ONLY_NAME_RUST) or not script.is_file():
        return False
    seen.add(path)
    return text_runs_rust(script.read_text(), seen)


def text_runs_rust(text: str, seen: set[str]) -> bool:
    code = code_lines(text)
    return (
        RUST_COMMAND.search(code) is not None
        or any(path in code for path in PYTHON_SCRIPTS_THAT_RUN_RUST)
        or any(script_runs_rust(path, seen) for path in SHELL_SCRIPT.findall(code))
    )


def installs_toolchain(step: dict) -> bool:
    """Whether the step always installs the pin or a dated nightly."""
    if "if" in step or "continue-on-error" in step:
        return False
    if str(step.get("uses", "")).startswith(INSTALL_ACTION):
        toolchain = str(step.get("with", {}).get("toolchain", ""))
        return (
            toolchain in (PIN, "${{ env.RUSTUP_TOOLCHAIN }}")
            or re.fullmatch(r"nightly-\d{4}-\d{2}-\d{2}", toolchain) is not None
        )
    return False


def uses_rust(step: dict) -> bool:
    return str(step.get("uses", "")).startswith(ACTIONS_THAT_RUN_RUST) or (
        text_runs_rust(str(step.get("run", "")), set())
    )


def first_use_without_install(job: dict) -> str | None:
    """Name the first step that uses Rust before any toolchain install."""
    for number, step in enumerate(job.get("steps", []), start=1):
        if installs_toolchain(step):
            return None
        if uses_rust(step):
            return f"step {number}: {step.get('name') or step.get('uses') or step['run']}"
    return None


class Workflows(unittest.TestCase):
    def test_every_job_installs_a_toolchain_before_using_rust(self) -> None:
        refused = [
            f"{path.name} job {name}, {step}"
            for path in WORKFLOWS
            for name, job in yaml.safe_load(path.read_text())["jobs"].items()
            if (step := first_use_without_install(job)) is not None
        ]
        self.assertEqual(refused, [])


class Rule(unittest.TestCase):
    INSTALL = {"uses": f"{INSTALL_ACTION}0000", "with": {"toolchain": PIN}}

    def test_refuses_each_way_of_using_rust_without_an_install(self) -> None:
        for step in (
            {"run": "cargo audit"},
            {"run": "set -e\nversion=$(rustc --version)"},
            {"run": "rustup target add wasm32-unknown-unknown"},
            {"run": "/home/runner/.cargo/bin/cargo build"},
            {"run": "python scripts/test_pre_commit_lockfile.py"},
            {"run": "bash scripts/check-adapter-graph.sh"},
            {"run": "set -e\nscripts/check-adapter-graph.sh --all"},
            {"uses": "Swatinem/rust-cache@0000"},
            {"uses": "github/codeql-action/init@0000"},
        ):
            with self.subTest(step=step):
                self.assertIsNotNone(first_use_without_install({"steps": [step]}))
                self.assertIsNone(
                    first_use_without_install({"steps": [self.INSTALL, step]})
                )

    def test_refuses_an_install_that_does_not_cover_the_use(self) -> None:
        use = {"run": "cargo build"}
        for steps in (
            [use, self.INSTALL],
            [{**self.INSTALL, "if": "false"}, use],
            [{**self.INSTALL, "continue-on-error": True}, use],
            [{**self.INSTALL, "with": {"toolchain": "stable"}}, use],
        ):
            with self.subTest(steps=steps):
                self.assertIsNotNone(first_use_without_install({"steps": steps}))

    def test_allows_text_that_starts_nothing(self) -> None:
        for run in (
            "# cargo build\necho ok",
            "python scripts/check_cargo_crap_ci_policy.py",
            "ls ~/.cargo/registry target/cargo/",
            "bash scripts/assert-no-ignored-in-test-summary.sh log",
            "case $path in scripts/run_mutation_canary.sh) ;; esac",
        ):
            with self.subTest(run=run):
                self.assertIsNone(first_use_without_install({"steps": [{"run": run}]}))


if __name__ == "__main__":
    unittest.main()
