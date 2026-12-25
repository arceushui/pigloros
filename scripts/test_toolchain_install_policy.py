#!/usr/bin/env python3
"""Refuse a workflow job that uses Rust before installing a toolchain.

Without an install step, the first ``cargo``, ``rustc`` or ``rustup`` call makes
rustup download the pinned toolchain inside whatever step made it.

A step uses Rust when its ``run`` text names one of those tools outside a
comment line, when it runs a shell script that does, when it names a Python
script listed in ``PYTHON_SCRIPTS_THAT_RUN_RUST``, or when it is one of
``ACTIONS_THAT_RUN_RUST``. A shell script is followed after ``bash``, ``sh``,
``source`` or ``sudo``, or at the start of a line; a leading variable such as
``${here}/`` is resolved against the repository root and the calling script's
directory.

An install covers a use only if it installs the toolchain that the use selects:
``+name`` on the command, else ``RUSTUP_TOOLCHAIN``, else the pin while
``rust-toolchain.toml`` is there.

Limits: this reads text and does not execute anything. It does not see into
composite actions, or a new Python script or action that starts Rust until it is
listed, or a command or script file name built from variables. Components that
``rust-toolchain.toml`` asks for beyond those an install step names are not
checked, so rustup may still download them at the first ``cargo`` call.

Also not read: ``RUSTUP_TOOLCHAIN`` set anywhere but in an ``env:`` block
(inline before the command, ``export``, ``$GITHUB_ENV``), ``rustup run``, and
``working-directory`` when resolving a script. Removing ``rust-toolchain.toml``
counts for the whole step that does it.
"""

from __future__ import annotations

from pathlib import Path
import re
import tempfile
import tomllib
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted(
    path
    for pattern in ("*.yml", "*.yaml")
    for path in (ROOT / ".github" / "workflows").glob(pattern)
)
PIN = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]

INSTALL_ACTION = "dtolnay/rust-toolchain@"
ACTIONS_THAT_RUN_RUST = ("Swatinem/rust-cache@", "github/codeql-action/init@")
PYTHON_SCRIPTS_THAT_RUN_RUST = (
    "scripts/measure_sim1_proof_heap.py",
    "scripts/test_pre_commit_lockfile.py",
    "scripts/third_party_notices.py",
)
# These print the words but start nothing.
SHELL_SCRIPTS_THAT_ONLY_NAME_RUST = ("scripts/assert-no-ignored-in-test-summary.sh",)
RUST_COMMAND = re.compile(r"(?<![\w.-])(cargo|rustc|rustup)(?![\w./=-])")
SHELL_SCRIPT = re.compile(
    r"""(?:^\s*(?:sudo\s+(?:-\S+\s+)*)?|\b(?:bash|sh|source|sudo)\s+(?:-\S+\s+(?:pipefail\s+)?)*)"""
    r"""["']?((?:\$\{\{[^}\n]*\}\}/|\$\{?\w+\}?/|\./)?[\w./-]+\.sh)\b""",
    re.M,
)
SCRIPT_PREFIX = re.compile(r"^(?:\$\{\{[^}]*\}\}/|\$\{?\w+\}?/|\./)")
REMOVES_THE_PIN = re.compile(r"^\s*rm\s+(?:-f\s+)?rust-toolchain\.toml\s*$", re.M)
EXPLICIT_TOOLCHAIN = re.compile(r"\s+\+([\w.-]+)")


def code_lines(text: str) -> str:
    return "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )


def shell_scripts(code: str, directory: Path) -> list[Path]:
    """Return the existing shell scripts that ``code`` runs from ``directory``."""
    found = []
    for reference in SHELL_SCRIPT.findall(code):
        name = SCRIPT_PREFIX.sub("", reference)
        found += [
            candidate.resolve()
            for candidate in (ROOT / name, directory / name)
            if candidate.is_file() and candidate.resolve().is_relative_to(ROOT)
        ]
    return found


def text_runs_rust(text: str, directory: Path, seen: set[Path]) -> bool:
    code = code_lines(text)
    if RUST_COMMAND.search(code) or any(
        path in code for path in PYTHON_SCRIPTS_THAT_RUN_RUST
    ):
        return True
    for script in shell_scripts(code, directory):
        name = script.relative_to(ROOT).as_posix()
        if script in seen or name in SHELL_SCRIPTS_THAT_ONLY_NAME_RUST:
            continue
        seen.add(script)
        if text_runs_rust(script.read_text(), script.parent, seen):
            return True
    return False


def uses_rust(step: dict) -> bool:
    return str(step.get("uses", "")).startswith(ACTIONS_THAT_RUN_RUST) or (
        text_runs_rust(str(step.get("run", "")), ROOT, set())
    )


def is_unconditional(step: dict) -> bool:
    return "if" not in step and "continue-on-error" not in step


def installed_by(step: dict, environment: dict) -> str | None:
    """Name the toolchain the step always installs: the pin or a dated nightly."""
    if not is_unconditional(step):
        return None
    if not str(step.get("uses", "")).startswith(INSTALL_ACTION):
        return None
    toolchain = str(step.get("with", {}).get("toolchain", ""))
    if toolchain == "${{ env.RUSTUP_TOOLCHAIN }}":
        toolchain = str(environment.get("RUSTUP_TOOLCHAIN", ""))
    if toolchain == PIN or re.fullmatch(r"nightly-\d{4}-\d{2}-\d{2}", toolchain):
        return toolchain
    return None


def is_covered(
    step: dict, environment: dict, installed: set[str], pin_file: bool
) -> bool:
    """Whether every toolchain the step selects has been installed."""
    code = code_lines(str(step.get("run", "")))
    commands = list(RUST_COMMAND.finditer(code))
    explicit = [EXPLICIT_TOOLCHAIN.match(code, found.end()) for found in commands]
    if (
        commands
        and all(explicit)
        and not shell_scripts(code, ROOT)
        and not any(path in code for path in PYTHON_SCRIPTS_THAT_RUN_RUST)
    ):
        return {found.group(1) for found in explicit} <= installed
    selected = environment.get("RUSTUP_TOOLCHAIN") or (PIN if pin_file else None)
    return selected in installed if selected else bool(installed)


def first_use_without_install(
    job: dict, workflow_environment: dict | None = None
) -> str | None:
    """Name the first step that uses Rust before its toolchain is installed."""
    installed: set[str] = set()
    pin_file = True
    for number, step in enumerate(job.get("steps", []), start=1):
        environment = {
            **(workflow_environment or {}),
            **job.get("env", {}),
            **step.get("env", {}),
        }
        toolchain = installed_by(step, environment)
        if toolchain:
            installed.add(toolchain)
            continue
        if is_unconditional(step) and REMOVES_THE_PIN.search(str(step.get("run", ""))):
            pin_file = False
        if uses_rust(step) and not is_covered(step, environment, installed, pin_file):
            return f"step {number}: {step.get('name') or step.get('uses') or step['run']}"
    return None


def jobs_of(path: Path) -> list[tuple[str, dict, dict]]:
    workflow = yaml.safe_load(path.read_text())
    return [
        (f"{path.name} job {name}", job, workflow.get("env", {}))
        for name, job in workflow["jobs"].items()
    ]


ALL_JOBS = [entry for path in WORKFLOWS for entry in jobs_of(path)]


class Workflows(unittest.TestCase):
    def test_every_job_installs_a_toolchain_before_using_rust(self) -> None:
        refused = [
            f"{label}, {step}"
            for label, job, environment in ALL_JOBS
            if (step := first_use_without_install(job, environment)) is not None
        ]
        self.assertEqual(refused, [])

    def test_removing_the_install_of_any_job_is_refused(self) -> None:
        unnoticed = []
        removed = 0
        for label, job, environment in ALL_JOBS:
            steps = job.get("steps", [])
            kept = [
                step
                for step in steps
                if not str(step.get("uses", "")).startswith(INSTALL_ACTION)
            ]
            if len(kept) == len(steps):
                continue
            removed += 1
            if first_use_without_install({**job, "steps": kept}, environment) is None:
                unnoticed.append(label)
        self.assertGreater(removed, 0)
        self.assertEqual(unnoticed, [])

    def test_the_listed_scripts_exist(self) -> None:
        for path in PYTHON_SCRIPTS_THAT_RUN_RUST + SHELL_SCRIPTS_THAT_ONLY_NAME_RUST:
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).is_file())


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
            {"run": "bash -x scripts/check-adapter-graph.sh"},
            {"run": 'bash "$GITHUB_WORKSPACE/scripts/check-adapter-graph.sh"'},
            {"run": "sudo scripts/check-adapter-graph.sh"},
            {
                "run": "bash plugins/community/examples/"
                "compatibility-prototype/verify-fixtures.sh"
            },
            {"run": "python scripts/third_party_notices.py rust-std-report"},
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

    def test_a_nightly_install_covers_only_what_selects_the_nightly(self) -> None:
        nightly = "nightly-2026-07-01"
        install = {**self.INSTALL, "with": {"toolchain": nightly}}
        from_environment = {
            **self.INSTALL,
            "with": {"toolchain": "${{ env.RUSTUP_TOOLCHAIN }}"},
        }
        plain = {"run": "cargo build"}
        override = {"RUSTUP_TOOLCHAIN": nightly}
        for steps, environment in (
            ([install, plain], {}),
            ([from_environment, plain], {}),
            ([install, {"run": f"cargo +{nightly} build\ncargo build"}], {}),
            ([install, {"run": "cargo +nightly-2000-01-01 build"}], {}),
        ):
            with self.subTest(steps=steps):
                self.assertIsNotNone(
                    first_use_without_install({"steps": steps}, environment)
                )
        for steps, environment in (
            ([install, {"run": f"cargo +{nightly} build"}], {}),
            ([{"run": "rm -f rust-toolchain.toml"}, install, plain], {}),
            ([install, plain], override),
            ([from_environment, plain], override),
        ):
            with self.subTest(steps=steps):
                self.assertIsNone(
                    first_use_without_install({"steps": steps}, environment)
                )

    def test_skips_a_script_outside_the_repository(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "outside.sh"
            script.write_text("cargo build\n")
            job = {"steps": [{"run": f"source {script}"}]}
            self.assertIsNone(first_use_without_install(job))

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
