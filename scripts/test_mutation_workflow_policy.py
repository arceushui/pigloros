#!/usr/bin/env python3
"""Keep mutation evidence dependent on a passing, identical test harness."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import pathlib
import random
import shlex
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

import yaml

from ci_stage_policy import SafeLoader


ROOT = pathlib.Path(__file__).resolve().parent.parent
NIGHTLY = "nightly-2026-07-01"
PLANNER_PATH = ROOT / "scripts/plan_mutation_shards.py"
PLANNER_SPEC = importlib.util.spec_from_file_location("plan_mutation_shards", PLANNER_PATH)
PLANNER = importlib.util.module_from_spec(PLANNER_SPEC)
PLANNER_SPEC.loader.exec_module(PLANNER)
BASELINE_RUN = """set -euo pipefail
apps=(
  piglor-gateway piglor-ledger piglor-owner piglor-world-client pos-cli
  pos-experiment pos-gateway-conformance-adapter pos-plugin-host
  pos-plugin-supervisor pos-plugin-worker
)
case "$PART" in
  apps) select=() flag=-p ;;
  rest) select=(--workspace) flag=--exclude ;;
  *) echo "unknown baseline part: $PART" >&2; exit 1 ;;
esac
for package in "${apps[@]}"; do select+=("$flag" "$package"); done
cargo test "${select[@]}" --all-features --locked -- \\
  -Zunstable-options --fail-fast --include-ignored --test-threads=4 \\
  2>&1 | tee "${RUNNER_TEMP}/mutation-baseline.log"
bash scripts/assert-no-ignored-in-test-summary.sh "${RUNNER_TEMP}/mutation-baseline.log"
"""
CHANGES_RUN = """set -euo pipefail
relevant=false
if [[ "$FORCE_MUTATION" = true ]]; then
  relevant=true
else
  changed_paths="${RUNNER_TEMP}/mutation-changes.paths"
  git diff --name-only --diff-filter=ACMRT -z "$BASE_SHA...$HEAD_SHA" \\
    > "$changed_paths"
  while IFS= read -r -d '' path; do
    case "$path" in
      *.rs|Cargo.toml|*/Cargo.toml|Cargo.lock|rust-toolchain.toml|.cargo/config.toml|fixtures/conformance/*|.github/workflows/mutation.yml|scripts/run_mutation_canary.sh|scripts/plan_mutation_shards.py|scripts/test_mutation_workflow_policy.py)
        relevant=true
        break
        ;;
    esac
  done < "$changed_paths"
fi
echo "relevant=$relevant" >> "$GITHUB_OUTPUT"
"""
MUTATION_IF = (
    "needs.mutation-changes.outputs.relevant == 'true' && "
    "needs.mutation-plan.result == 'success' && "
    "needs.mutation-canary.result == 'success' && "
    "needs.mutation-plan.outputs.shards != '0'"
)
GATE_RUN = """set -euo pipefail
test "${{ needs.mutation-changes.result }}" = success
if [[ "${{ needs.mutation-changes.outputs.relevant }}" = true ]]; then
  test "${{ needs.mutation-plan.result }}" = success
  test "${{ needs.mutation-baseline.result }}" = success
  test "${{ needs.mutation-canary.result }}" = success
  total="${{ needs.mutation-plan.outputs.total }}"
  case "${{ needs.mutation-plan.outputs.shards }}" in
    0)
      test "$total" = 0
      test "${{ needs.mutation.result }}" = skipped
      ;;
    [1-9] | 1[0-9] | 2[0-4])
      [[ "$total" =~ ^[1-9][0-9]*$ ]]
      test "${{ needs.mutation.result }}" = success
      ;;
    *)
      exit 1
      ;;
  esac
else
  test "${{ needs.mutation-plan.result }}" = skipped
  test "${{ needs.mutation-baseline.result }}" = skipped
  test "${{ needs.mutation-canary.result }}" = skipped
  test "${{ needs.mutation.result }}" = skipped
fi
"""
CANARY_RUN = "bash scripts/run_mutation_canary.sh"
PLAN_RUN = (
    'python3 scripts/plan_mutation_shards.py plan --diff "${{ runner.temp }}/changes.diff"'
)
VERIFY_RUN = """python3 scripts/plan_mutation_shards.py verify \\
  --diff "${{ runner.temp }}/changes.diff" \\
  --total "${{ needs.mutation-plan.outputs.total }}" \\
  --digest "${{ needs.mutation-plan.outputs.digest }}" \\
  --shards "${{ needs.mutation-plan.outputs.shards }}" \\
  --shard "${{ matrix.shard }}" \\
  --assignments "${RUNNER_TEMP}/mutation-assignments"
"""
PLANNER_SHA256 = "41bcb50e4f033d29fb6a317e9910a452d23e21a0b8cbf1a71253995ef4f7ddca"
CANARY_SCRIPT_SHA256 = "63b2cd804a68009427485f06dc24a7880cabda0968e9a8fdb104c55d89cb6792"
# Pin the complete reviewed parsed program, including comments and heredoc data.
# This policy snapshot is not a shell-semantics oracle; digest changes need review.
MUTATION_RUN_SHA256 = (
    "d156587fcb71bf558236d9eb28e30c2bffc3ce938eb86fb53fcfc91bb6945093"
)
SHARED_HARNESS_ARGS = [
    "--workspace", "--all-features", "--no-shuffle", "--baseline", "run",
    "--jobs", "1", "--cap-lints", "true", "--cargo-arg=--locked",
    "--", "--", "-Zunstable-options", "--fail-fast", "--include-ignored",
    "--test-threads=4",
]
LIBTEST_ARGUMENTS = [
    "-Zunstable-options", "--fail-fast", "--include-ignored", "--test-threads=4",
]
BASELINE_PARTS = ["apps", "rest"]
BASELINE_ENV = {
    "CARGO_BUILD_JOBS": "3",
    "CARGO_INCREMENTAL": "1",
    "CARGO_UNSTABLE_FEATURE_UNIFICATION": "true",
    "CARGO_RESOLVER_FEATURE_UNIFICATION": "workspace",
    "PART": "${{ matrix.part }}",
}
CHROME_ENV = {"CHROME_PATH": "${{ steps.setup-chrome.outputs.chrome-path }}"}
def pinned_chrome_steps(condition: str) -> list[dict]:
    """The pinned Chrome of the web client browser test, installed and named."""
    return [
        {
            "name": "Install the pinned Chrome of the web client browser test",
            "id": "setup-chrome",
            "if": condition,
            "uses": "browser-actions/setup-chrome@48ad923757ca74d66703209fe939badbdf80f2f4",
            "with": {"chrome-version": "151.0.7922.47"},
        },
        {
            "name": "Name the pinned Chrome",
            "if": condition,
            "env": CHROME_ENV,
            "run": "test -x \"${CHROME_PATH}\" && printf 'CHROME_PATH=%s\\n' \"${CHROME_PATH}\" >>\"${GITHUB_ENV}\"",
        },
    ]


BASELINE_STEPS = [
    {
        "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "with": {"persist-credentials": False},
    },
    {
        "uses": "dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8",
        "with": {"toolchain": "${{ env.RUSTUP_TOOLCHAIN }}"},
    },
    *pinned_chrome_steps("matrix.part == 'apps'"),
    {
        "name": "Prove the mutation test harness",
        "env": BASELINE_ENV,
        "run": BASELINE_RUN,
    },
    {
        "name": "Upload mutation baseline log",
        "if": "always()",
        "uses": "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
        "with": {
            "name": "mutation-baseline-${{ matrix.part }}",
            "path": "${{ runner.temp }}/mutation-baseline.log",
            "if-no-files-found": "error",
        },
    },
]
BROWSER_TEST_RUN = """if grep -q '^pos-cli ' "${RUNNER_TEMP}/mutation-assignments"; then
  echo 'runs=true' >>"${GITHUB_OUTPUT}"
fi
"""
MUTATION_DIFF_RUN = """set -euo pipefail
git diff --relative --unified=0 \\
  "origin/${BASE_REF}...HEAD" \\
  > "${RUNNER_TEMP}/changes.diff"
"""
MUTATION_DIFF_STEP = {
    "name": "Capture pull-request diff",
    "env": {
        "BASE_REF": (
            "${{ github.event.pull_request.base.ref || "
            "github.event.repository.default_branch }}"
        ),
    },
    "run": MUTATION_DIFF_RUN,
}


def cargo_mutants_arguments(command: str) -> list[str]:
    tokens = " ".join(command.replace("\\\n", " ").split()).split()
    start = next(
        (index for index in range(len(tokens) - 1)
         if tokens[index:index + 2] == ["cargo", "mutants"]),
        None,
    )
    if start is None:
        raise AssertionError("mutation producer command must invoke cargo mutants")
    end = next(
        (index for index in range(start + 2, len(tokens))
         if tokens[index].startswith("--test-threads=")),
        None,
    )
    if end is None:
        raise AssertionError("mutation producer command must select its libtest threads")
    return tokens[start + 2:end + 1]


def shared_harness_arguments(arguments: list[str]) -> list[str]:
    shared: list[str] = []
    index = 0
    value_options = {"--baseline", "--jobs", "--cap-lints"}
    standalone_options = {"--workspace", "--all-features", "--no-shuffle"}
    while index < len(arguments):
        argument = arguments[index]
        if argument in standalone_options or argument == "--cargo-arg=--locked":
            shared.append(argument)
        elif argument in value_options:
            shared.extend(arguments[index:index + 2])
            index += 1
        elif argument == "--":
            shared.extend(arguments[index:])
            break
        index += 1
    return shared


def selection_arguments(arguments: list[str]) -> list[str]:
    """Drop the options that only say how to run the selected mutants."""
    run_options = {"--shard", "--sharding", "--output", "--baseline", "--jobs", "--timeout",
                   "--build-timeout", "--cap-lints"}
    selected: list[str] = []
    index = 0
    while arguments[index] != "--":
        if arguments[index] in run_options:
            index += 2
            continue
        selected.append(arguments[index])
        index += 1
    return selected


BUILD_CACHE_ACTIONS = ("Swatinem/rust-cache@", "actions/cache")


def check_contract(workflow: dict, canary_script: str | None = None) -> None:
    """Reject toolchain drift, baseline bypasses, and permissive fan-in."""
    events_key = "on" if "on" in workflow else True
    if set(workflow) != {
        "name", events_key, "permissions", "concurrency", "env", "jobs",
    }:
        raise AssertionError("preserve the reviewed workflow-level controls")
    if workflow.get(events_key) != {
        "workflow_call": None,
        "workflow_dispatch": None,
    }:
        raise AssertionError("preserve the reviewed mutation workflow triggers")
    if workflow.get("permissions") != {"contents": "read"}:
        raise AssertionError("mutation workflow permissions must remain read-only")
    if workflow.get("concurrency") != {
        "group": "mutation-${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}",
        "cancel-in-progress": True,
    }:
        raise AssertionError("preserve mutation workflow concurrency controls")
    if workflow.get("env") != {
        "RUSTUP_AUTO_INSTALL": "0",
        "RUSTUP_TOOLCHAIN": NIGHTLY,
        "CARGO_PROFILE_TEST_DEBUG": "line-tables-only",
        "CARGO_BUILD_JOBS": "1",
    }:
        raise AssertionError(
            "baseline and mutants must share the pinned nightly and serial compiler jobs"
        )
    jobs = workflow["jobs"]
    if set(jobs) != {
        "mutation-changes", "mutation-plan", "mutation-baseline",
        "mutation-canary", "mutation", "mutation-gate",
    }:
        raise AssertionError("preserve the reviewed mutation workflow job set")
    harness_steps = {
        "mutation-plan": (None, None),
        "mutation-baseline": (
            "Prove the mutation test harness",
            BASELINE_ENV,
        ),
        "mutation": (
            "Run mutants in changed lines",
            {"CARGO_INCREMENTAL": "1"},
        ),
    }
    for name in ("mutation-plan", "mutation-baseline", "mutation"):
        job = jobs[name]
        if job.get("env") is not None or "continue-on-error" in job:
            raise AssertionError(
                "mutation jobs must not override workflow env or become nonblocking"
            )
        toolchains = [
            step for step in job["steps"]
            if step.get("uses", "").startswith("dtolnay/rust-toolchain@")
        ]
        if len(toolchains) != 1 or toolchains[0].get("with") != {
            "toolchain": "${{ env.RUSTUP_TOOLCHAIN }}"
        }:
            raise AssertionError("install the selected nightly in every cargo job")
        if any(
            step.get("uses", "").startswith(BUILD_CACHE_ACTIONS)
            for step in job["steps"]
        ):
            raise AssertionError("mutation jobs must not restore or save a build cache")
        harness_name, harness_env = harness_steps[name]
        for step in job["steps"]:
            expected_step_env = (
                harness_env if harness_name and step.get("name") == harness_name else None
            )
            if name != "mutation-baseline" and step.get("name") == MUTATION_DIFF_STEP["name"]:
                expected_step_env = MUTATION_DIFF_STEP["env"]
            if name != "mutation-plan" and step.get("name") == "Name the pinned Chrome":
                expected_step_env = CHROME_ENV
            if "continue-on-error" in step or step.get("env") != expected_step_env:
                raise AssertionError(
                    "only harness steps must override build jobs or incremental compilation; "
                    "all failures stay blocking"
                )
    baseline = jobs["mutation-baseline"]
    if set(baseline) != {
        "name", "needs", "if", "runs-on", "timeout-minutes", "strategy", "steps",
    }:
        raise AssertionError("baseline job controls must remain allowlisted")
    if (
        baseline.get("name") != "mutation test baseline (${{ matrix.part }})"
        or baseline.get("strategy")
        != {"fail-fast": False, "matrix": {"part": BASELINE_PARTS}}
        or baseline.get("needs") != "mutation-changes"
        or baseline.get("runs-on") != "ubuntu-24.04"
        or baseline.get("if") != "needs.mutation-changes.outputs.relevant == 'true'"
        or baseline.get("timeout-minutes") != 30
    ):
        raise AssertionError("baseline must run for every relevant change")
    baseline_runs = [step for step in baseline["steps"] if "run" in step]
    if baseline_runs != [pinned_chrome_steps("matrix.part == 'apps'")[1], {
        "name": "Prove the mutation test harness",
        "env": BASELINE_ENV,
        "run": BASELINE_RUN,
    }]:
        raise AssertionError("baseline must execute the complete mutation harness")
    if baseline["steps"] != BASELINE_STEPS:
        raise AssertionError("baseline must retain its ordered, blocking steps and report")
    changes = jobs["mutation-changes"]
    if changes != {
        "name": "detect mutation-relevant changes",
        "runs-on": "ubuntu-24.04",
        "outputs": {"relevant": "${{ steps.changes.outputs.relevant }}"},
        "steps": [
            {
                "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "with": {"fetch-depth": 0},
            },
            {
                "id": "changes",
                "name": "Classify changed paths",
                "env": {
                    "BASE_SHA": "${{ github.event.pull_request.base.sha }}",
                    "HEAD_SHA": "${{ github.event.pull_request.head.sha || github.sha }}",
                    "FORCE_MUTATION": "${{ github.event_name == 'workflow_dispatch' }}",
                },
                "run": CHANGES_RUN,
            },
        ],
    }:
        raise AssertionError("preserve the changed-path producer and canary trigger")
    plan = jobs["mutation-plan"]
    if plan != {
        "name": "mutation shard plan",
        "needs": "mutation-changes",
        "if": "needs.mutation-changes.outputs.relevant == 'true'",
        "runs-on": "ubuntu-24.04",
        "timeout-minutes": 10,
        "outputs": {
            name: "${{ steps.plan.outputs." + name + " }}"
            for name in ("total", "digest", "shards", "matrix")
        },
        "steps": [
            {
                "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "with": {"fetch-depth": 0},
            },
            {
                "uses": "dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8",
                "with": {"toolchain": "${{ env.RUSTUP_TOOLCHAIN }}"},
            },
            {
                "uses": "taiki-e/install-action@72c3ce8c13229c05980c8b8d810f42bc12148908",
                "with": {"tool": "cargo-mutants@27.1.0", "fallback": "none"},
            },
            MUTATION_DIFF_STEP,
            {"id": "plan", "name": "Plan the mutation shards", "run": PLAN_RUN},
        ],
    }:
        raise AssertionError("preserve the shard plan producer")
    if hashlib.sha256(PLANNER_PATH.read_bytes()).hexdigest() != PLANNER_SHA256:
        raise AssertionError("preserve the reviewed shard planner")
    canary = jobs["mutation-canary"]
    if canary != {
        "name": "mutation gate canary",
        "needs": "mutation-changes",
        "if": "needs.mutation-changes.outputs.relevant == 'true'",
        "runs-on": "ubuntu-24.04",
        "timeout-minutes": 10,
        "steps": [
            {
                "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "with": {"persist-credentials": False},
            },
            {
                "uses": "dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8",
                "with": {"toolchain": "${{ env.RUSTUP_TOOLCHAIN }}"},
            },
            {
                "uses": "taiki-e/install-action@72c3ce8c13229c05980c8b8d810f42bc12148908",
                "with": {"tool": "cargo-mutants@27.1.0", "fallback": "none"},
            },
            {
                "name": "Run the deliberately weakened-test canary",
                "run": CANARY_RUN,
            },
            {
                "name": "Upload mutation canary report",
                "if": "always()",
                "uses": "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
                "with": {
                    "name": "mutation-canary",
                    "path": "${{ runner.temp }}/mutation-canary.*/",
                    "if-no-files-found": "error",
                },
            },
        ],
    }:
        raise AssertionError("preserve the ordered, blocking canary execution graph")
    if canary_script is None:
        canary_script = (ROOT / "scripts/run_mutation_canary.sh").read_text(encoding="utf-8")
    if (
        'cp "${script_directory}/../rust-toolchain.toml" "${project}/rust-toolchain.toml"'
        not in canary_script
        or 'pipeline_status=("${PIPESTATUS[@]}")' not in canary_script
        or 'tee_status="${pipeline_status[1]}"' not in canary_script
    ):
        raise AssertionError("the canary must use the repository toolchain and retain its full report")
    mutation = jobs["mutation"]
    if set(mutation) != {
        "name", "needs", "if", "runs-on", "timeout-minutes", "strategy", "steps",
    }:
        raise AssertionError("mutation worker controls must remain allowlisted")
    if (
        mutation.get("name") != "diff mutation testing (shard ${{ matrix.shard }})"
        or mutation.get("needs") != [
            "mutation-changes", "mutation-plan", "mutation-canary"
        ]
        or mutation.get("if") != MUTATION_IF
        or mutation.get("runs-on") != "ubuntu-24.04"
        or mutation.get("timeout-minutes") != 70
    ):
        raise AssertionError("mutation workers require the reviewed blocking controls")
    if mutation["strategy"] != {
        "fail-fast": False,
        "max-parallel": 8,
        "matrix": {"shard": "${{ fromJSON(needs.mutation-plan.outputs.matrix) }}"},
    }:
        raise AssertionError("retain every planned blocking shard on at most eight runners")
    installers = [
        step for step in mutation["steps"]
        if step.get("uses", "").startswith("taiki-e/install-action@")
    ]
    if len(installers) != 1 or installers[0].get("with") != {
        "tool": "cargo-mutants@27.1.0", "fallback": "none"
    }:
        raise AssertionError("retain the validated cargo-mutants version")
    mutation_step = next(
        step for step in mutation["steps"]
        if step.get("name") == "Run mutants in changed lines"
    )
    if "if" in mutation_step:
        raise AssertionError("mutation execution must be unconditional")
    if mutation["steps"] != [
        {
            "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            "with": {"persist-credentials": False, "fetch-depth": 0},
        },
        {
            "uses": "dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8",
            "with": {"toolchain": "${{ env.RUSTUP_TOOLCHAIN }}"},
        },
        {
            "uses": "taiki-e/install-action@72c3ce8c13229c05980c8b8d810f42bc12148908",
            "with": {"tool": "cargo-mutants@27.1.0", "fallback": "none"},
        },
        MUTATION_DIFF_STEP,
        {"name": "Confirm the shard plan", "run": VERIFY_RUN},
        {
            "name": "Find whether this shard runs the web client browser test",
            "id": "browser-test",
            "run": BROWSER_TEST_RUN,
        },
        *pinned_chrome_steps("steps.browser-test.outputs.runs == 'true'"),
        {
            "name": "Run mutants in changed lines",
            "env": {"CARGO_INCREMENTAL": "1"},
            "run": mutation_step["run"],
        },
        {
            "name": "Upload mutation report",
            "if": "always()",
            "uses": "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
            "with": {
                "name": "mutation-report-shard-${{ matrix.shard }}",
                "path": "${{ runner.temp }}/mutants",
                "if-no-files-found": "ignore",
            },
        },
    ]:
        raise AssertionError("mutation workers must retain their ordered reviewed steps")
    command = " ".join(mutation_step["run"].replace("\\\n", " ").split())
    required = (
        'timeout --foreground "${remaining}s" cargo mutants --package "$package" '
        '--all-features --in-diff "${{ runner.temp }}/changes.diff" --no-shuffle '
        '--shard "${slice}/${slices}" --sharding round-robin --output "$report" '
        "--baseline run --jobs 1 "
        "--timeout 240 --build-timeout 600 --cap-lints true --cargo-arg=--locked "
        "-- -- -Zunstable-options --fail-fast --include-ignored --test-threads=4 "
        "mutation_status=$? set -e"
    )
    if (
        "remaining=$((3600 - SECONDS))" not in command
        or required not in command
        or not command.endswith('exit "$failed_status"')
    ):
        raise AssertionError("preserve mutation scope, limits, harness and exit status")
    if (
        hashlib.sha256(mutation_step["run"].encode("utf-8")).hexdigest()
        != MUTATION_RUN_SHA256
    ):
        raise AssertionError("preserve the reviewed mutation program, not inert command text")
    canary_arguments = cargo_mutants_arguments(canary_script)
    worker_arguments = cargo_mutants_arguments(mutation_step["run"])
    worker_selection = selection_arguments(
        shlex.split(" ".join(["cargo", "mutants", *worker_arguments]))[2:]
    )
    if worker_selection != PLANNER.selection_arguments(
        "${{ runner.temp }}/changes.diff", "$package",
    ):
        raise AssertionError("the plan and the shards must select the same mutants")
    canary_harness = shared_harness_arguments(canary_arguments)
    worker_harness = shared_harness_arguments(worker_arguments)
    # The canary's crate is its whole workspace; a shard run names one package.
    worker_expected = [a for a in SHARED_HARNESS_ARGS if a != "--workspace"]
    if canary_harness != SHARED_HARNESS_ARGS or worker_harness != worker_expected:
        raise AssertionError("canary and mutation shards must share the test harness")
    if "--annotations=none" not in canary_arguments:
        raise AssertionError("the expected canary survivor must not emit a GitHub warning")
    if hashlib.sha256(canary_script.encode("utf-8")).hexdigest() != CANARY_SCRIPT_SHA256:
        raise AssertionError("preserve the reviewed mutation-canary program")
    gate = jobs["mutation-gate"]
    if gate != {
        "name": "diff mutation testing",
        "if": "always()",
        "needs": [
            "mutation-changes", "mutation-plan", "mutation-baseline",
            "mutation-canary", "mutation"
        ],
        "runs-on": "ubuntu-24.04",
        "steps": [{
            "name": "Require every relevant mutation shard to pass",
            "run": GATE_RUN,
        }]
    }:
        raise AssertionError("fan-in must require the baseline and every shard")


def workspace_packages(root: pathlib.Path = ROOT) -> set[str]:
    """Name every member of the workspace manifest."""
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    names = set()
    for pattern in manifest["workspace"]["members"]:
        directories = sorted(root.glob(pattern))
        if not directories:
            raise AssertionError(f"workspace member matches nothing: {pattern}")
        for directory in directories:
            member = tomllib.loads((directory / "Cargo.toml").read_text(encoding="utf-8"))
            names.add(member["package"]["name"])
    return names


def baseline_cargo_arguments(run: str, part: str) -> list[str]:
    """Run the real baseline script against a recording cargo."""
    with tempfile.TemporaryDirectory() as directory:
        temporary = pathlib.Path(directory)
        cargo = temporary / "cargo"
        cargo.write_text(
            "#!/usr/bin/env bash\n"
            'printf "%s\\n" "$@" > "${RUNNER_TEMP}/arguments"\n'
            "echo 'test result: ok. 1 passed; 0 failed; 0 ignored;'\n",
            encoding="utf-8",
        )
        cargo.chmod(0o755)
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", run],
            cwd=ROOT, capture_output=True, text=True, check=False,
            env={
                **os.environ,
                "PATH": f"{temporary}{os.pathsep}{os.environ['PATH']}",
                "RUNNER_TEMP": str(temporary),
                "PART": part,
            },
        )
        if result.returncode != 0:
            raise AssertionError(f"baseline part {part} failed: {result.stderr}")
        return (temporary / "arguments").read_text(encoding="utf-8").splitlines()


def check_partition(run: str, parts: list[str], packages: set[str]) -> None:
    """Require every workspace package, whole, in exactly one baseline part."""
    seen: list[str] = []
    for part in parts:
        arguments = baseline_cargo_arguments(run, part)
        split = arguments.index("--")
        cargo, libtest = arguments[:split], arguments[split + 1:]
        if cargo[:1] != ["test"] or libtest != LIBTEST_ARGUMENTS:
            raise AssertionError("every part must run the whole libtest harness")
        named: list[str] = []
        excluded: list[str] = []
        flags: list[str] = []
        remaining = iter(cargo[1:])
        for argument in remaining:
            if argument == "-p":
                named.append(next(remaining))
            elif argument == "--exclude":
                excluded.append(next(remaining))
            else:
                flags.append(argument)
        workspace = "--workspace" in flags
        if sorted(flags) != sorted(
            ["--all-features", "--locked", *(["--workspace"] if workspace else [])]
        ):
            raise AssertionError("a part must not narrow the tests of its packages")
        if (workspace and named) or (not workspace and (excluded or not named)):
            raise AssertionError("a part selects by -p, or by --workspace and --exclude")
        unknown = set(named + excluded) - packages
        if unknown:
            raise AssertionError(f"not workspace packages: {sorted(unknown)}")
        seen.extend(packages - set(excluded) if workspace else named)
    missing = packages - set(seen)
    repeated = {name for name in seen if seen.count(name) > 1}
    if missing or repeated:
        raise AssertionError(
            f"packages in no part: {sorted(missing)}; in several: {sorted(repeated)}"
        )


class MutationWorkflowPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = yaml.load(
            (ROOT / ".github/workflows/mutation.yml").read_text(encoding="utf-8"),
            Loader=SafeLoader,
        )

    def test_repository_contract(self) -> None:
        check_contract(self.workflow)
        ci = yaml.load(
            (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"),
            Loader=SafeLoader,
        )
        self.assertIn(
            {"name": "Test mutation workflow policy",
             "run": "python scripts/test_mutation_workflow_policy.py"},
            ci["jobs"]["pinned-dependencies"]["steps"],
        )

    def test_rejects_trigger_permission_and_job_set_drift(self) -> None:
        on_key = "on" if "on" in self.workflow else True
        cases = []

        missing_trigger = copy.deepcopy(self.workflow)
        missing_trigger[on_key].pop("workflow_dispatch")
        cases.append(("missing dispatch trigger", missing_trigger))

        elevated_permissions = copy.deepcopy(self.workflow)
        elevated_permissions["permissions"]["contents"] = "write"
        cases.append(("write permission", elevated_permissions))

        extra_job = copy.deepcopy(self.workflow)
        extra_job["jobs"]["unreviewed"] = {"runs-on": "ubuntu-latest", "steps": []}
        cases.append(("extra job", extra_job))

        workflow_shell_override = copy.deepcopy(self.workflow)
        workflow_shell_override["defaults"] = {"run": {"shell": "bash {0}"}}
        cases.append(("workflow shell override", workflow_shell_override))

        for description, changed in cases:
            with self.subTest(change=description), self.assertRaises(AssertionError):
                check_contract(changed)

    def test_rejects_job_graph_bypasses(self) -> None:
        cases = []

        gate_shell_override = copy.deepcopy(self.workflow)
        gate_shell_override["jobs"]["mutation-gate"]["defaults"] = {
            "run": {"shell": "bash {0}"},
        }
        cases.append(("gate shell override", gate_shell_override))

        gate_without_strict_mode = copy.deepcopy(self.workflow)
        gate_step = gate_without_strict_mode["jobs"]["mutation-gate"]["steps"][0]
        gate_step["run"] = gate_step["run"].replace("set -euo pipefail\n", "", 1)
        cases.append(("gate without strict mode", gate_without_strict_mode))

        baseline_action = copy.deepcopy(self.workflow)
        baseline_action["jobs"]["mutation-baseline"]["steps"].insert(
            2, {"uses": "actions/checkout@unreviewed"},
        )
        cases.append(("injected baseline action", baseline_action))

        skipped_installer = copy.deepcopy(self.workflow)
        skipped_installer["jobs"]["mutation-baseline"]["steps"][1]["if"] = "false"
        cases.append(("skipped baseline toolchain", skipped_installer))

        worker_permissions = copy.deepcopy(self.workflow)
        worker_permissions["jobs"]["mutation"]["permissions"] = {"contents": "write"}
        cases.append(("worker write permission", worker_permissions))

        for description, changed in cases:
            with self.subTest(change=description), self.assertRaises(AssertionError):
                check_contract(changed)

    def test_classifier_fails_when_git_diff_fails(self) -> None:
        run = self.workflow["jobs"]["mutation-changes"]["steps"][1]["run"]
        with tempfile.TemporaryDirectory() as temporary:
            fake_bin = pathlib.Path(temporary) / "bin"
            fake_bin.mkdir()
            fake_git = fake_bin / "git"
            fake_git.write_text("#!/usr/bin/env bash\nexit 47\n", encoding="utf-8")
            fake_git.chmod(0o755)
            output = pathlib.Path(temporary) / "github-output"
            env = dict(os.environ)
            env.update({
                "BASE_SHA": "missing-base",
                "HEAD_SHA": "deadbeef",
                "FORCE_MUTATION": "false",
                "GITHUB_OUTPUT": str(output),
                "RUNNER_TEMP": temporary,
                "PATH": str(fake_bin) + os.pathsep + env["PATH"],
            })
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", run],
                capture_output=True,
                check=False,
                env=env,
            )
            self.assertEqual(result.returncode, 47, result.stderr.decode())
            self.assertFalse(output.exists())

    def test_rejects_canary_execution_graph_drift(self) -> None:
        changes_run = self.workflow["jobs"]["mutation-changes"]["steps"][1]["run"]

        def changed_checkout_order(workflow: dict) -> None:
            steps = workflow["jobs"]["mutation-canary"]["steps"]
            steps[0], steps[3] = steps[3], steps[0]

        def added_action(workflow: dict) -> None:
            workflow["jobs"]["mutation-canary"]["steps"].insert(
                3, {"uses": "actions/checkout@unreviewed"},
            )

        def replaced_artifact(workflow: dict) -> None:
            workflow["jobs"]["mutation-canary"]["steps"][-1] = {
                "name": "Upload mutation canary report",
                "if": "always()",
                "uses": "actions/checkout@unreviewed",
            }

        def made_producer_nonblocking(workflow: dict) -> None:
            workflow["jobs"]["mutation-canary"]["steps"][3]["continue-on-error"] = True

        def hid_canary_path(workflow: dict) -> None:
            workflow["jobs"]["mutation-changes"]["steps"][1]["run"] = (
                changes_run.replace("|scripts/run_mutation_canary.sh", "|scripts/other.sh")
                .replace("fi\n", "# scripts/run_mutation_canary.sh\nfi\n", 1)
            )

        for description, mutate in (
            ("checkout after producer", changed_checkout_order),
            ("extra action", added_action),
            ("artifact replaced", replaced_artifact),
            ("nonblocking producer", made_producer_nonblocking),
            ("canary path only in comment", hid_canary_path),
        ):
            changed = copy.deepcopy(self.workflow)
            mutate(changed)
            with self.subTest(change=description), self.assertRaises(AssertionError):
                check_contract(changed)

    def test_rejects_canary_harness_and_report_drift(self) -> None:
        script = (ROOT / "scripts/run_mutation_canary.sh").read_text(encoding="utf-8")
        weakened_harness = script.replace("--include-ignored", "", 1)
        with self.assertRaisesRegex(AssertionError, "share the test harness"):
            check_contract(self.workflow, weakened_harness)

        unrecorded_output = script.replace(
            'tee_status="${pipeline_status[1]}"', "", 1,
        )
        with self.assertRaisesRegex(AssertionError, "retain its full report"):
            check_contract(self.workflow, unrecorded_output)

    def test_rejects_wrong_or_missing_toolchain(self) -> None:
        for value in (
            {},
            {"RUSTUP_TOOLCHAIN": "1.97.1"},
            dict(self.workflow["env"], RUSTUP_TOOLCHAIN="nightly-2026-08-28"),
        ):
            with self.subTest(value=value):
                changed = copy.deepcopy(self.workflow)
                changed["env"] = value
                with self.assertRaisesRegex(AssertionError, "pinned nightly"):
                    check_contract(changed)

    def test_rejects_bypasses_and_harness_drift(self) -> None:
        for name, field, value in (
            ("mutation-baseline", "if", "false"),
            ("mutation-baseline", "continue-on-error", True),
            ("mutation", "needs", ["mutation-changes"]),
            ("mutation", "if", "always()"),
            ("mutation", "env", {"RUSTUP_TOOLCHAIN": "stable"}),
            ("mutation-gate", "needs", ["mutation-changes", "mutation"]),
            ("mutation-gate", "continue-on-error", True),
        ):
            with self.subTest(job=name, field=field):
                changed = copy.deepcopy(self.workflow)
                changed["jobs"][name][field] = value
                with self.assertRaises(AssertionError):
                    check_contract(changed)
        for name in ("mutation-baseline", "mutation"):
            changed = copy.deepcopy(self.workflow)
            run = next(step for step in changed["jobs"][name]["steps"]
                       if "--include-ignored" in step.get("run", ""))
            run["run"] = run["run"].replace("--include-ignored", "")
            with self.subTest(job=name), self.assertRaises(AssertionError):
                check_contract(changed)

    def test_rejects_inert_mutant_programs(self) -> None:
        run = next(
            step["run"] for step in self.workflow["jobs"]["mutation"]["steps"]
            if step.get("name") == "Run mutants in changed lines"
        )
        for name, inert in (
            ("early success", "exit 0\n" + run),
            ("false branch", "failed_status=0\nif false; then\n" + run
             + 'fi\nexit "$failed_status"\n'),
            ("unused function", "never_run_mutants() {\n" + run
             + '}\nfailed_status=0\nexit "$failed_status"\n'),
            ("inert heredoc", ": <<'DISABLED_MUTATION'\n" + run
             + 'DISABLED_MUTATION\nfailed_status=0\nexit "$failed_status"\n'),
        ):
            with self.subTest(program=name):
                changed = copy.deepcopy(self.workflow)
                step = next(
                    step for step in changed["jobs"]["mutation"]["steps"]
                    if step.get("name") == "Run mutants in changed lines"
                )
                step["run"] = inert
                with self.assertRaisesRegex(AssertionError, "reviewed mutation program"):
                    check_contract(changed)

    def test_rejects_incomplete_or_overcommitted_shards(self) -> None:
        planned = "${{ fromJSON(needs.mutation-plan.outputs.matrix) }}"
        for fail_fast, max_parallel, shard in (
            (False, 8, list(range(16))),
            (False, 8, [0]),
            (False, 8, "${{ fromJSON(needs.mutation-plan.outputs.total) }}"),
            (False, 16, planned),
            (True, 8, planned),
        ):
            strategy = {
                "fail-fast": fail_fast, "max-parallel": max_parallel,
                "matrix": {"shard": shard},
            }
            with self.subTest(strategy=strategy):
                changed = copy.deepcopy(self.workflow)
                changed["jobs"]["mutation"]["strategy"] = strategy
                with self.assertRaisesRegex(AssertionError, "every planned blocking shard"):
                    check_contract(changed)

    def test_rejects_missing_or_bypassed_plan(self) -> None:
        def removed(workflow: dict) -> None:
            del workflow["jobs"]["mutation-plan"]

        def nonblocking(workflow: dict) -> None:
            workflow["jobs"]["mutation-plan"]["steps"][-1]["continue-on-error"] = True

        def fixed_total(workflow: dict) -> None:
            workflow["jobs"]["mutation-plan"]["outputs"]["shards"] = "0"

        def unconfirmed_shard(workflow: dict) -> None:
            del workflow["jobs"]["mutation"]["steps"][4]

        def ungated_plan(workflow: dict) -> None:
            workflow["jobs"]["mutation-gate"]["needs"].remove("mutation-plan")

        def ungated_baseline(workflow: dict) -> None:
            workflow["jobs"]["mutation-gate"]["needs"].remove("mutation-baseline")

        def baseline_unchecked(workflow: dict) -> None:
            step = workflow["jobs"]["mutation-gate"]["steps"][0]
            step["run"] = step["run"].replace(
                'test "${{ needs.mutation-baseline.result }}" = success', "true",
            )

        def conditional_gate(workflow: dict) -> None:
            workflow["jobs"]["mutation-gate"]["if"] = "success()"

        for mutate in (
            removed, nonblocking, fixed_total, unconfirmed_shard, ungated_plan,
            ungated_baseline, baseline_unchecked, conditional_gate,
        ):
            changed = copy.deepcopy(self.workflow)
            mutate(changed)
            with self.subTest(change=mutate.__name__), self.assertRaises(AssertionError):
                check_contract(changed)

    def test_rejects_shard_selection_the_plan_does_not_see(self) -> None:
        changed = copy.deepcopy(self.workflow)
        planned = PLANNER.selection_arguments
        with mock.patch.object(
            PLANNER, "selection_arguments",
            lambda *arguments: [*planned(*arguments), "--exclude", "crates/**"],
        ), self.assertRaisesRegex(AssertionError, "must select the same mutants"):
            check_contract(changed)

    def test_rejects_missing_or_wrong_mutator_version(self) -> None:
        for value in (None, {}, {"tool": "cargo-mutants"},
                      {"tool": "cargo-mutants@27.0.0"}):
            with self.subTest(value=value):
                changed = copy.deepcopy(self.workflow)
                step = next(
                    step for step in changed["jobs"]["mutation"]["steps"]
                    if step.get("uses", "").startswith("taiki-e/install-action@")
                )
                if value is None:
                    step.pop("with")
                else:
                    step["with"] = value
                with self.assertRaisesRegex(AssertionError, "validated cargo-mutants"):
                    check_contract(changed)

    def test_rejects_worker_harness_and_deadline_drift(self) -> None:
        for before, after in (
            ('--shard "${slice}/${slices}"', '--shard "0/1"'),
            ("--sharding round-robin", "--sharding slice"),
            ("--baseline run", "--baseline skip"),
            ("--jobs 1", "--jobs 0"),
            ("--jobs 1", "--jobs 2"),
            ("--jobs 1", "--jobs 4"),
            ("--test-threads=4", "--test-threads=2"),
            ("--timeout 240", "--timeout 120"),
            ("--timeout 240", "--timeout 241"),
            ("--build-timeout 600", "--build-timeout 601"),
            ("3600 - SECONDS", "3660 - SECONDS"),
            ('--package "$package"', "--workspace"),
        ):
            with self.subTest(before=before, after=after):
                changed = copy.deepcopy(self.workflow)
                step = next(
                    step for step in changed["jobs"]["mutation"]["steps"]
                    if step.get("name") == "Run mutants in changed lines"
                )
                self.assertEqual(step["run"].count(before), 1)
                step["run"] = step["run"].replace(before, after)
                with self.assertRaisesRegex(AssertionError, "scope, limits, harness"):
                    check_contract(changed)
        changed = copy.deepcopy(self.workflow)
        step = next(
            step for step in changed["jobs"]["mutation-baseline"]["steps"]
            if step.get("name") == "Prove the mutation test harness"
        )
        step["run"] = step["run"].replace("--test-threads=4", "--test-threads=2")
        with self.assertRaisesRegex(AssertionError, "complete mutation harness"):
            check_contract(changed)

    def test_every_package_is_in_exactly_one_baseline_part(self) -> None:
        packages = workspace_packages()
        check_partition(BASELINE_RUN, BASELINE_PARTS, packages)
        # A package added later lands in a part without an edit.
        check_partition(BASELINE_RUN, BASELINE_PARTS, packages | {"pos-added-later"})

    def test_rejects_packages_outside_or_twice_in_the_baseline(self) -> None:
        packages = workspace_packages()
        cargo = 'cargo test "${select[@]}" --all-features --locked'
        loop = 'for package in "${apps[@]}"; do select+=("$flag" "$package"); done'
        for message, before, after in (
            ("in several", "rest) select=(--workspace) flag=--exclude ;;",
             "rest) select=(--workspace) flag=--exclude; apps=() ;;"),
            ("in no part", loop,
             loop + '; [ "$PART" = rest ] && select+=(--exclude pos-core)'),
            ("in several", loop,
             loop + '; [ "$PART" = apps ] && select+=(-p pos-core)'),
            ("not workspace packages", "pos-experiment pos-gateway",
             "pos-experiment pos-removed pos-gateway"),
            ("must not narrow", cargo, cargo + " --lib"),
            ("must not narrow", cargo, cargo.replace(" --all-features", "")),
            ("libtest harness", "--include-ignored ", ""),
            ("selects by", "rest) select=(--workspace)", "rest) select=()"),
            ("failed", "  apps) select=() flag=-p ;;\n", ""),
        ):
            with self.subTest(after=after):
                self.assertEqual(BASELINE_RUN.count(before), 1)
                with self.assertRaisesRegex(AssertionError, message):
                    check_partition(
                        BASELINE_RUN.replace(before, after), BASELINE_PARTS, packages,
                    )
        for message, parts in (
            ("in no part", ["apps"]),
            ("in no part", ["rest"]),
            ("in several", ["apps", "rest", "rest"]),
            ("unknown baseline part", ["apps", "rest", "other"]),
        ):
            with self.subTest(parts=parts), self.assertRaisesRegex(AssertionError, message):
                check_partition(BASELINE_RUN, parts, packages)

    def test_rejects_a_reshaped_baseline_matrix_or_unification(self) -> None:
        for strategy in (
            None,
            {"fail-fast": False, "matrix": {"part": ["apps"]}},
            {"fail-fast": False, "matrix": {"part": ["apps", "rest"], "exclude": [
                {"part": "rest"}]}},
            {"fail-fast": True, "matrix": {"part": BASELINE_PARTS}},
        ):
            with self.subTest(strategy=strategy):
                changed = copy.deepcopy(self.workflow)
                if strategy is None:
                    del changed["jobs"]["mutation-baseline"]["strategy"]
                    message = "controls must remain allowlisted"
                else:
                    changed["jobs"]["mutation-baseline"]["strategy"] = strategy
                    message = "every relevant change"
                with self.assertRaisesRegex(AssertionError, message):
                    check_contract(changed)
        for name in ("CARGO_UNSTABLE_FEATURE_UNIFICATION",
                     "CARGO_RESOLVER_FEATURE_UNIFICATION", "PART"):
            with self.subTest(removed=name):
                changed = copy.deepcopy(self.workflow)
                del next(step for step in changed["jobs"]["mutation-baseline"]["steps"]
                             if step.get("name") == "Prove the mutation test harness")["env"][name]
                with self.assertRaisesRegex(AssertionError, "override build jobs"):
                    check_contract(changed)

    def test_rejects_missing_or_nonserial_compiler_jobs(self) -> None:
        for value in (None, "", "auto", "2", "4", 1):
            with self.subTest(value=value):
                changed = copy.deepcopy(self.workflow)
                if value is None:
                    changed["env"].pop("CARGO_BUILD_JOBS")
                else:
                    changed["env"]["CARGO_BUILD_JOBS"] = value
                with self.assertRaisesRegex(AssertionError, "serial compiler jobs"):
                    check_contract(changed)

    def test_rejects_incorrect_baseline_compiler_budget(self) -> None:
        for value in (
            None, {},
            {"CARGO_BUILD_JOBS": "1", "CARGO_INCREMENTAL": "1"},
            {"CARGO_BUILD_JOBS": "2", "CARGO_INCREMENTAL": "1"},
            {"CARGO_BUILD_JOBS": "4", "CARGO_INCREMENTAL": "1"},
            {"CARGO_BUILD_JOBS": 3, "CARGO_INCREMENTAL": "1"},
            {"CARGO_BUILD_JOBS": "3", "CARGO_INCREMENTAL": "1", "RUSTUP_TOOLCHAIN": "stable"},
        ):
            with self.subTest(step_env=value):
                changed = copy.deepcopy(self.workflow)
                step = next(
                    step for step in changed["jobs"]["mutation-baseline"]["steps"]
                    if step.get("name") == "Prove the mutation test harness"
                )
                if value is None:
                    step.pop("env", None)
                else:
                    step["env"] = value
                with self.assertRaisesRegex(AssertionError, "override build jobs"):
                    check_contract(changed)
        changed = copy.deepcopy(self.workflow)
        changed["jobs"]["mutation-baseline"]["env"] = {"CARGO_BUILD_JOBS": "3"}
        with self.assertRaisesRegex(AssertionError, "override workflow env"):
            check_contract(changed)

    def test_rejects_any_mutation_build_cache(self) -> None:
        for name in ("mutation-baseline", "mutation"):
            for uses in (
                "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0",
                "actions/cache@0000000000000000000000000000000000000000",
                "actions/cache/restore@0000000000000000000000000000000000000000",
            ):
                with self.subTest(job=name, uses=uses):
                    changed = copy.deepcopy(self.workflow)
                    changed["jobs"][name]["steps"].insert(2, {"uses": uses})
                    with self.assertRaisesRegex(AssertionError, "build cache"):
                        check_contract(changed)

    def test_rejects_missing_or_wrong_harness_incremental_mode(self) -> None:
        for name in ("mutation-baseline", "mutation"):
            extra = {"CARGO_BUILD_JOBS": "3"} if name == "mutation-baseline" else {}
            for value in (None, {}, {**extra, "CARGO_INCREMENTAL": "0"},
                          {**extra, "CARGO_INCREMENTAL": 1},
                          {**extra, "CARGO_INCREMENTAL": "1", "RUSTUP_TOOLCHAIN": "stable"}):
                with self.subTest(job=name, value=value):
                    changed = copy.deepcopy(self.workflow)
                    step = next(step for step in changed["jobs"][name]["steps"]
                                if "--include-ignored" in step.get("run", ""))
                    if value is None:
                        step.pop("env", None)
                    else:
                        step["env"] = value
                    with self.assertRaisesRegex(AssertionError, "incremental compilation"):
                        check_contract(changed)

    def test_rejects_incremental_override_outside_harness_steps(self) -> None:
        for name in ("mutation-baseline", "mutation"):
            changed = copy.deepcopy(self.workflow)
            changed["jobs"][name]["steps"][0]["env"] = {"CARGO_INCREMENTAL": "1"}
            with self.subTest(job=name), self.assertRaisesRegex(
                AssertionError, "incremental compilation",
            ):
                check_contract(changed)

    def test_real_fan_in_rejects_unsuccessful_baseline_and_shards(self) -> None:
        run = self.workflow["jobs"]["mutation-gate"]["steps"][0]["run"]

        def verdict(
            relevant: bool = True, changes: str = "success", plan: str = "success",
            baseline: str = "success", canary: str = "success",
            shards: str = "success", total: str = "11", count: str = "2",
        ) -> int:
            script = run
            for key, value in {
                "mutation-changes.result": changes,
                "mutation-changes.outputs.relevant": str(relevant).lower(),
                "mutation-plan.result": plan,
                "mutation-plan.outputs.total": total,
                "mutation-plan.outputs.shards": count,
                "mutation-baseline.result": baseline,
                "mutation-canary.result": canary,
                "mutation.result": shards,
            }.items():
                script = script.replace("${{ needs." + key + " }}", value)
            return subprocess.run(
                ["bash", "--noprofile", "--norc", "-c", script],
                capture_output=True, check=False,
            ).returncode

        irrelevant = {
            "relevant": False, "plan": "skipped", "baseline": "skipped",
            "canary": "skipped", "shards": "skipped", "total": "", "count": "",
        }
        no_mutants = {"shards": "skipped", "total": "0", "count": "0"}
        for passing in (
            {}, {"total": "1", "count": "1"}, {"total": "500", "count": "24"},
            irrelevant, no_mutants,
        ):
            with self.subTest(passing=passing):
                self.assertEqual(verdict(**passing), 0)
        for state in ("failure", "cancelled", "skipped", ""):
            for job in ("changes", "plan", "baseline", "canary", "shards"):
                with self.subTest(job=job, state=state):
                    self.assertNotEqual(verdict(**{job: state}), 0)
            for job in ("changes", "plan", "baseline", "canary"):
                with self.subTest(job=job, state=state, mutants=0):
                    self.assertNotEqual(verdict(**{**no_mutants, job: state}), 0)
        for rejected in (
            {**no_mutants, "shards": "success"},
            {**no_mutants, "shards": "failure"},
            {**no_mutants, "total": "5"},
            {**no_mutants, "total": ""},
            {"total": "0"},
            {"total": ""},
            {"count": ""},
            {"count": "25"},
            {"count": "-1"},
            {"count": "all"},
            {**irrelevant, "plan": "success"},
            {**irrelevant, "baseline": "success"},
            {**irrelevant, "canary": "success"},
            {**irrelevant, "shards": "failure"},
        ):
            with self.subTest(rejected=rejected):
                self.assertNotEqual(verdict(**rejected), 0)

    def test_timeout_log_selector_preserves_the_timeout_status(self) -> None:
        run = next(
            step["run"] for step in self.workflow["jobs"]["mutation"]["steps"]
            if step.get("name") == "Run mutants in changed lines"
        )
        self.assertEqual(run.count("| sort -nr | "), 1)
        selector = "sort -nr | " + run.split("| sort -nr | ", 1)[1].split(')"', 1)[0]
        # Exercise the real pipeline, not Cargo or filesystem fixture creation.
        # Exceed pipe capacity so an early-closing consumer exposes SIGPIPE.
        many = "".join(f"{index}.0 mutants.out/log/case {index}.log\n"
                       for index in range(20_000))
        for listing, expected in (
            ("", ""),
            ("1.0 mutants.out/log/only.log\n", "mutants.out/log/only.log"),
            (many, "mutants.out/log/case 19999.log"),
        ):
            with self.subTest(entries=listing.count("\n")):
                result = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c",
                     'mutation_status=124\nlatest_log="$(' + selector + ')"\n'
                     'printf "%s\\n" "$latest_log"\nexit "$mutation_status"'],
                    input=listing, capture_output=True, text=True, check=False,
                    timeout=10,
                )
                self.assertEqual(result.returncode, 124, result.stderr)
                self.assertEqual(result.stdout, expected + "\n")
                self.assertEqual(result.stderr, "")


NO_MUTANTS = "\x1b[32m INFO\x1b[0m No mutants to filter\n"


def mutants_of(*counts: tuple[str, int]) -> list[tuple[str, str]]:
    return [
        (package, f"{package} mutant {index}")
        for package, count in counts
        for index in range(count)
    ]


def listing(mutants: list[tuple[str, str]]) -> str:
    return json.dumps(
        [{"package": package, "name": name} for package, name in mutants], indent=2,
    )


FAKE_CARGO = """#!/usr/bin/env python3
import json, pathlib, sys
root = pathlib.Path(__file__).parent
arguments = sys.argv[1:]
with (root / "argv").open("a") as handle:
    handle.write(json.dumps(arguments) + "\\n")
stdout = (root / "stdout").read_text()
if "--package" in arguments:
    package = arguments[arguments.index("--package") + 1]
    override = root / ("stdout-" + package)
    if override.exists():
        stdout = override.read_text()
    else:
        stdout = json.dumps([m for m in json.loads(stdout) if m["package"] == package])
sys.stdout.write(stdout)
sys.stderr.write((root / "stderr").read_text())
sys.exit(int((root / "status").read_text()))
"""


class ShardPlannerTests(unittest.TestCase):
    """Run the planner as the workflow does, against a fake cargo."""

    def run_planner(
        self, arguments: list[str], stdout: str, stderr: str = "", status: int = 0,
        alone: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess, dict[str, str], list[list[str]], str | None]:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            files = {"stdout": stdout, "stderr": stderr, "status": str(status)}
            files.update({
                "stdout-" + package: text for package, text in (alone or {}).items()
            })
            for name, text in files.items():
                (root / name).write_text(text, encoding="utf-8")
            cargo = root / "cargo"
            cargo.write_text(FAKE_CARGO, encoding="utf-8")
            cargo.chmod(0o755)
            output = root / "github-output"
            assignments = root / "assignments"
            env = dict(os.environ)
            env.update({
                "GITHUB_OUTPUT": str(output),
                "PATH": str(root) + os.pathsep + env["PATH"],
            })
            if arguments[0] == "verify":
                arguments = [*arguments, "--assignments", str(assignments)]
            result = subprocess.run(
                [sys.executable, str(PLANNER_PATH), *arguments],
                capture_output=True, text=True, check=False, env=env,
            )
            outputs = dict(
                line.split("=", 1)
                for line in output.read_text(encoding="utf-8").splitlines()
            ) if output.exists() else {}
            argv = root / "argv"
            recorded = [
                json.loads(line)
                for line in argv.read_text(encoding="utf-8").splitlines()
            ] if argv.exists() else []
            written = (
                assignments.read_text(encoding="utf-8") if assignments.exists() else None
            )
            return result, outputs, recorded, written

    def check_plan(self, counts: dict[str, int]) -> list[list[tuple[str, int, int]]]:
        """Every mutant lands in exactly one slice of its own package."""
        shards = PLANNER.pack_shards(mutants_of(*counts.items()))
        self.assertLessEqual(len(shards), 24)
        covered: dict[str, list[int]] = {}
        for runs in shards:
            self.assertTrue(runs)
            for package, index, of in runs:
                # cargo-mutants' round-robin sharding of the package's own listing.
                cut = list(range(counts[package]))[index::of]
                self.assertTrue(cut, (package, index, of))
                covered.setdefault(package, []).extend(cut)
        self.assertEqual(
            {package: sorted(cut) for package, cut in covered.items()},
            {package: list(range(count)) for package, count in counts.items()},
        )
        return shards

    @staticmethod
    def load(runs: list[tuple[str, int, int]], counts: dict[str, int]) -> int:
        """A shard's weight: six mutants per run, plus its mutants."""
        return sum(
            6 + len(range(counts[package])[index::of])
            for package, index, of in runs
        )

    def largest_load(self, counts: dict[str, int]) -> int:
        shards = self.check_plan(counts)
        return max(self.load(runs, counts) for runs in shards)

    def test_small_packages_share_shards_beside_big_ones(self) -> None:
        for name, counts, shards, largest in (
            ("one big, fifteen small",
             {"big": 150, **{f"p{i:02d}": 1 for i in range(15)}}, 23, 16),
            ("two big, fourteen small",
             {"a": 60, "b": 60, **{f"p{i:02d}": 2 for i in range(14)}}, 19, 16),
            ("one package", {"a": 150}, 15, 16),
            ("one large package", {"a": 1038}, 24, 50),
            ("twenty-six packages", {f"p{i:02d}": 5 for i in range(26)}, 13, 22),
            ("forty-three packages", {f"p{i:02d}": 1 for i in range(43)}, 22, 14),
            # One package more than the shards: cut some, leave no shard idle.
            ("twenty-five of forty", {f"p{i:02d}": 40 for i in range(25)}, 24, 64),
            ("twenty-five of thirty", {f"p{i:02d}": 30 for i in range(25)}, 24, 53),
            ("forty-nine of twenty-five",
             {f"p{i:02d}": 25 for i in range(49)}, 24, 80),
        ):
            with self.subTest(case=name):
                plan = self.check_plan(counts)
                self.assertEqual(
                    (len(plan), max(self.load(runs, counts) for runs in plan)),
                    (shards, largest),
                )
                if len(plan) < 24:
                    for runs in plan:
                        self.assertLessEqual(sum(
                            counts[package] > 10 * of for package, _, of in runs
                        ), 1)

    def test_one_package_takes_one_shard_per_ten_mutants_up_to_the_limit(self) -> None:
        for total, shards in (
            (1, 1), (10, 1), (11, 2), (21, 3), (150, 15), (160, 16), (161, 17),
            (240, 24), (241, 22), (1038, 24),
        ):
            with self.subTest(total=total):
                self.assertEqual(len(self.check_plan({"a": total})), shards)

    def test_a_gateway_mutant_weighs_four_others(self) -> None:
        shards = self.check_plan({"a": 80, "piglor-gateway": 80})
        slices = {package: of for runs in shards for package, _, of in runs}
        self.assertEqual(slices["piglor-gateway"], 8)
        self.assertEqual(slices["a"], 2)

    def test_random_mixes_are_covered_once_under_the_stated_bound(self) -> None:
        generator = random.Random(1901)
        for trial in range(1500):
            counts = {
                f"p{index:02d}": generator.choice(
                    (1, 2, 9, 10, 11, generator.randint(1, 60), generator.randint(1, 400)),
                )
                for index in range(generator.randint(1, 65))
            }
            total, packages = sum(counts.values()), len(counts)
            # With every slice at most `size` mutants there are at most twenty-four
            # runs more than packages, and the heaviest-first spread ends within
            # one run of the even split.
            size = max(10, -(-total // 24))
            bound = -(-(total + 6 * packages) // 24) + size + 12
            unsplit, _ = PLANNER.spread(
                [(6 + count, package, 0, 1) for package, count in counts.items()], 24,
            )
            with self.subTest(trial=trial, counts=counts):
                plan = self.check_plan(counts)
                largest = max(self.load(runs, counts) for runs in plan)
                self.assertLessEqual(largest, bound)
                self.assertLessEqual(largest, max(16, unsplit))
                # Leaving shards idle never costs load: twenty-four would not help.
                if len(plan) < 24:
                    units = [
                        (self.load([run], counts), *run) for runs in plan for run in runs
                    ]
                    self.assertLessEqual(
                        largest, max(16, PLANNER.spread(units, 24)[0]),
                    )

    def test_plan_publishes_the_listing_and_the_matrix(self) -> None:
        mutants = mutants_of(("a", 11), ("b", 1))
        result, outputs, argv, _ = self.run_planner(
            ["plan", "--diff", "changes.diff"], listing(mutants),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(outputs, {
            "total": "12", "digest": PLANNER.digest_of(mutants),
            "shards": "3", "matrix": "[0,1,2]",
        })
        self.assertEqual(argv, [[
            "mutants", "--list", "--json", "--workspace", "--all-features",
            "--in-diff", "changes.diff", "--no-shuffle", "--cargo-arg=--locked",
        ]])

    def test_plans_no_shard_only_for_a_known_no_mutant_message(self) -> None:
        for message in (
            "Diff file is empty", "Diff changes no Rust source files",
            "No mutants to filter",
        ):
            with self.subTest(message=message):
                result, outputs, _, _ = self.run_planner(
                    ["plan", "--diff", "changes.diff"], "",
                    f"    Updating crates.io index\n\x1b[32m INFO\x1b[0m {message}\n",
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(outputs, {
                    "total": "0", "digest": PLANNER.digest_of([]),
                    "shards": "0", "matrix": "[]",
                })

    def test_rejects_an_untrusted_listing(self) -> None:
        good = listing(mutants_of(("a", 3)))
        for name, stdout, stderr, status in (
            ("tool failure", good, "", 1),
            ("diff mismatch", "", NO_MUTANTS, 5),
            ("silent", "", "", 0),
            ("unknown message", "", " INFO Nothing to do\n", 0),
            ("message inside another", "", " INFO No mutants to filter today\n", 0),
            ("two messages", "", NO_MUTANTS + " INFO Diff file is empty\n", 0),
            ("warning", "", NO_MUTANTS + " WARN something\n", 0),
            ("error", "", NO_MUTANTS + "ERROR something\n", 0),
            ("message on stdout", "No mutants to filter\n", "", 0),
            ("empty array", "[]", NO_MUTANTS, 0),
            ("truncated", good[:-5], "", 0),
            ("object", '{"name": "a", "package": "a"}', "", 0),
            ("unnamed", '[{"package": "a"}]', "", 0),
            ("blank name", '[{"name": "", "package": "a"}]', "", 0),
            ("no package", '[{"name": "a"}]', "", 0),
            ("unsafe package", '[{"name": "a", "package": "a b"}]', "", 0),
            ("path package", '[{"name": "a", "package": "../a"}]', "", 0),
        ):
            with self.subTest(case=name):
                result, outputs, _, _ = self.run_planner(
                    ["plan", "--diff", "changes.diff"], stdout, stderr, status,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(outputs, {})

    def test_shards_together_write_every_planned_run(self) -> None:
        counts = {f"p{index:02d}": 3 for index in range(27)}
        mutants = mutants_of(*counts.items())
        planned = PLANNER.pack_shards(mutants)
        self.assertTrue(any(len(runs) > 1 for runs in planned))
        written = []
        for shard in range(len(planned)):
            result, _, _, assignments = self.run_planner(
                ["verify", "--diff", "changes.diff", "--total", str(len(mutants)),
                 "--digest", PLANNER.digest_of(mutants),
                 "--shards", str(len(planned)), "--shard", str(shard)],
                listing(mutants),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            written += assignments.splitlines()
        self.assertEqual(sorted(written), [f"{package} 0 1" for package in counts])

    def test_shard_confirms_the_plan_and_each_package_listing(self) -> None:
        mutants = mutants_of(("a", 11), ("b", 2))
        planned = PLANNER.digest_of(mutants)

        def verify(
            total: str = "13", shards: str = "3", shard: str = "0",
            digest: str = planned, stdout: str = listing(mutants),
            alone: dict[str, str] | None = None,
        ) -> tuple[int, str | None, list[list[str]]]:
            result, _, argv, written = self.run_planner(
                ["verify", "--diff", "changes.diff", "--total", total,
                 "--digest", digest, "--shards", shards, "--shard", shard],
                stdout, alone=alone,
            )
            return result.returncode, written, argv

        runs = []
        for shard in ("0", "1", "2"):
            status, written, argv = verify(shard=shard)
            self.assertEqual(status, 0)
            runs += written.splitlines()
            self.assertEqual(
                sorted({call[4] for call in argv[1:]}),
                sorted({line.split()[0] for line in written.splitlines()}),
            )
        self.assertEqual(sorted(runs), ["a 0 2", "a 1 2", "b 0 1"])
        same_size = mutants_of(("a", 11)) + [("b", "other 0"), ("b", "other 1")]
        for name, rejected in (
            ("another set", {"stdout": listing(same_size)}),
            ("another order", {"stdout": listing(list(reversed(mutants)))}),
            ("another package", {"stdout": listing(mutants_of(("a", 11), ("c", 2)))}),
            ("package alone differs", {"alone": {"a": listing(mutants_of(("a", 10)))}}),
            ("package alone reordered",
             {"alone": {"a": listing(list(reversed(mutants_of(("a", 11)))))}}),
            ("empty digest", {"digest": ""}),
            ("different total", {"total": "12"}),
            ("too few shards", {"shards": "2"}),
            ("too many shards", {"shards": "16"}),
            ("shard past the plan", {"shard": "3"}),
            ("negative shard", {"shard": "-1"}),
            ("empty total", {"total": ""}),
        ):
            with self.subTest(case=name):
                status, written, _ = verify(**rejected)
                self.assertNotEqual(status, 0)
                self.assertIsNone(written)


class ShardRunTests(unittest.TestCase):
    """Run the shard step's program against a fake timeout and cargo mutants."""

    def run_step(
        self, assignments: str | None, statuses: dict[str, int],
    ) -> tuple[int, list[str], list[str]]:
        workflow = yaml.load(
            (ROOT / ".github/workflows/mutation.yml").read_text(encoding="utf-8"),
            Loader=SafeLoader,
        )
        run = next(
            step["run"] for step in workflow["jobs"]["mutation"]["steps"]
            if step.get("name") == "Run mutants in changed lines"
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            if assignments is not None:
                (root / "mutation-assignments").write_text(assignments, encoding="utf-8")
            table = "".join(
                f'    "{run_name}") exit {status} ;;\n'
                for run_name, status in statuses.items()
            )
            timeout = root / "timeout"
            timeout.write_text(
                "#!/usr/bin/env bash\n"
                # `timeout --foreground Ns cargo mutants --package P ... --shard S`
                'package="$6"\n'
                'while [[ "$1" != --shard ]]; do shift || exit 99; done\n'
                f'echo "$package $2" >> "{root}/calls"\n'
                f'case "$package $2" in\n{table}    *) exit 0 ;;\nesac\n',
                encoding="utf-8",
            )
            timeout.chmod(0o755)
            env = dict(os.environ)
            env.update({
                "RUNNER_TEMP": temporary,
                "PATH": str(root) + os.pathsep + env["PATH"],
            })
            result = subprocess.run(
                ["bash", "-e", "-c", run.replace("${{ runner.temp }}", temporary)],
                capture_output=True, text=True, check=False, env=env, cwd=temporary,
            )
            calls = root / "calls"
            return result.returncode, (
                calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []
            ), result.stdout.splitlines()

    def test_runs_every_package_slice_and_keeps_the_first_failure(self) -> None:
        assignments = "a 0 2\na 1 2\nb 0 1\n"
        every = ["a 0/2", "a 1/2", "b 0/1"]
        for statuses, status, ran in (
            ({}, 0, every),
            ({"a 0/2": 2, "b 0/1": 4}, 2, every),
            ({"a 1/2": 4}, 4, every),
            ({"b 0/1": 3}, 3, every),
            ({"a 1/2": 124}, 124, every[:2]),
            ({"a 0/2": 2, "a 1/2": 124}, 124, every[:2]),
        ):
            with self.subTest(statuses=statuses):
                self.assertEqual(self.run_step(assignments, statuses)[:2], (status, ran))

    def test_names_each_slice_and_those_not_run_after_a_watchdog_stop(self) -> None:
        _, _, output = self.run_step(
            "a 0 2\na 1 2\nb 0 1\n", {"a 0/2": 2, "a 1/2": 124},
        )
        self.assertEqual(output[-4:], [
            "a 0/2: exit 2", "a 1/2: exit 124", "b 0/1: not run",
            "First failure: a 0/2",
        ])

    def test_fails_without_a_slice_to_run(self) -> None:
        for assignments in (None, ""):
            with self.subTest(assignments=assignments):
                status, calls, _ = self.run_step(assignments, {})
                self.assertNotEqual(status, 0)
                self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
