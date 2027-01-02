#!/usr/bin/env python3
"""Validate the executable semantics of the required cargo-crap CI gate."""

from __future__ import annotations

import pathlib
import hashlib
import json
import sys

import yaml

from ci_stage_policy import (
    ASAN_BUILD_IF,
    CODEQL_IF,
    CORE_STAGE_IF,
    COVERAGE_IF,
    CORE_STAGE_NEEDS,
    DOCKER_BUILD_IF,
    MAIN_REPORT_IF,
    MATERIALIZE_IF,
    MAIN_REPORT_NEEDS,
    PREFLIGHT_STAGE_NEEDS,
    SafeLoader,
    ci_gate_requires,
)


CHECKOUT_ACTION = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
INSTALL_ACTION = "taiki-e/install-action@72c3ce8c13229c05980c8b8d810f42bc12148908"
UPLOAD_ACTION = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
DOWNLOAD_ACTION = "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"
BASELINE_RESOLVER = "scripts/resolve_cargo_crap_baseline.sh"
COVERAGE_MERGER = "scripts/merge_owner_bridge_lcov.py"
COVERAGE_MERGER_SHA256 = '5aded2c2efd208194ac002c902ea86773e95b75dddbd2323c8f5e4303768a99d'
MERGE_COVERAGE_COMMAND = 'python scripts/merge_owner_bridge_lcov.py --linux "${{ runner.temp }}/coverage.lcov" --native "${{ runner.temp }}/owner-windows-lcov/owner-windows.lcov" --receipt "${{ runner.temp }}/owner-windows-lcov/owner-windows-lcov-receipt.json" --workspace "${{ github.workspace }}" --checkout "${{ github.sha }}" --output "${{ runner.temp }}/cargo-crap-coverage.lcov"\n'
COVERAGE_CONVERTER = "scripts/coverage_json_to_lcov.py"
COVERAGE_CONVERTER_SHA256 = '187fbaa722f1419523162bf259fa71cd14f0019d7eb50e0c4e249ead9bb437b0'
# From the measuring run to the LCOV upload. Only these steps run, so the file
# cargo-crap reads is derived from the report this run measured.
MEASURED_LCOV_STEPS = (
    {
        "name": "Generate coverage report for changed-code gate",
        "run": 'cargo llvm-cov nextest --workspace --all-features --locked --json '
               '--output-path "${{ runner.temp }}/coverage.json" --user-config-file none '
               '--ignore-default-filter --run-ignored all --no-fail-fast\n',
    },
    {
        "name": "Enforce changed production Rust code coverage first",
        "run": 'covgate check "${{ runner.temp }}/coverage.json" --base "${{ '
               "github.event_name == 'pull_request' && github.event.pull_request.base.sha || "
               "github.event_name == 'push' && github.event.before || 'origin/main' }}\" "
               "--no-github-summary\n",
    },
    {
        "name": "Upload coverage JSON for region diagnosis",
        "uses": UPLOAD_ACTION,
        "with": {
            "name": "coverage-json-${{ github.sha }}",
            "path": "${{ runner.temp }}/coverage.json",
            "retention-days": 1,
            "if-no-files-found": "error",
        },
    },
    {
        "name": "Enforce workspace coverage floor",
        "run": "python3 scripts/check_workspace_coverage_floor.py --fail-under-lines 99 "
               '--fail-under-regions 99 "${{ runner.temp }}/coverage.json"\n',
    },
    {
        "name": "Preserve failed coverage diagnostics",
        "if": "${{ failure() }}",
        "uses": UPLOAD_ACTION,
        "with": {
            "name": "coverage-diagnostics-${{ github.sha }}",
            "path": "${{ runner.temp }}/coverage.json",
            "retention-days": 1,
            "if-no-files-found": "ignore",
        },
    },
    {
        "name": "Export LCOV for cargo-crap",
        "run": 'python3 -I scripts/coverage_json_to_lcov.py "${{ runner.temp }}/coverage.json" '
               '"${{ runner.temp }}/coverage.lcov"',
    },
    {
        "name": "Upload LCOV for cargo-crap",
        "uses": UPLOAD_ACTION,
        "with": {
            "name": "coverage-lcov-${{ github.sha }}",
            "path": "${{ runner.temp }}/coverage.lcov",
            "retention-days": 1,
            "if-no-files-found": "error",
        },
    },
)
LCOV_ARTIFACT_PREFIX = "coverage-lcov-"
# Either environment could change what the measuring and exporting commands run.
WORKFLOW_ENV = {"RUSTUP_AUTO_INSTALL": "0", "CARGO_TERM_COLOR": "always", "RUSTFLAGS": "-D warnings"}
COVERAGE_ENV = {
    "RUSTC_BOOTSTRAP": "1",
    "CARGO_INCREMENTAL": "0",
    "CARGO_PROFILE_TEST_DEBUG": "line-tables-only",
}
# Every coverage step before the measuring run, whole except for action
# commits. Any of them could redirect a later step through GITHUB_ENV or
# GITHUB_PATH or edit scripts/, so review a change for that, then update this.
EARLIER_COVERAGE_STEPS_SHA256 = '7b457d770570cbaac790697e29a09874b0b94d1b6135eb3da08aef5225f1534b'
SCOPED_JOB_IF = COVERAGE_IF
SCOPED_CARGO_CRAP_JOB_IF = (
    "${{ !cancelled() && needs.coverage.result == 'success' && "
    "(needs.owner-bridge-windows.result == 'success' || "
    "(needs.ci_change_scope.outputs.owner_windows == 'false' && needs.owner-bridge-windows.result == 'skipped')) && "
    "(needs.owner-ctap-uhid.result == 'success' || "
    "(needs.ci_change_scope.outputs.owner_uhid == 'false' && needs.owner-ctap-uhid.result == 'skipped')) && "
    "(needs.ci_change_scope.outputs.rust == 'true' || "
    "github.event_name != 'pull_request') }}"
)
# The native lane ran unless the trusted scope explicitly said 'false'. Every
# native-only step uses NATIVE_MEASURED and every Linux-only step uses
# NATIVE_SKIPPED, so an empty or unknown scope fails closed to the merge.
NATIVE_MEASURED = "${{ needs.ci_change_scope.outputs.owner_windows != 'false' }}"
NATIVE_SKIPPED = "${{ needs.ci_change_scope.outputs.owner_windows == 'false' }}"
SHIM_ALLOW_ENV = {
    "NATIVE_SHIM_ALLOW": (
        "${{ needs.ci_change_scope.outputs.owner_windows == 'false' && "
        "'crates/pos-owner-bridge-windows/**' || '' }}"
    ),
    # The pos-owner-ctap sources are hidden from scoring only when the owner
    # U-tier, whose counters the trusted baseline includes, did not run.
    "UHID_ALLOW": (
        "${{ needs.ci_change_scope.outputs.owner_uhid == 'false' && "
        "'crates/pos-owner-ctap/**' || '' }}"
    ),
}
SHIM_ALLOW_ARG = '${NATIVE_SHIM_ALLOW:+--allow "${NATIVE_SHIM_ALLOW}"} \\\n  '
UHID_ALLOW_ARG = '${UHID_ALLOW:+--allow "${UHID_ALLOW}"} \\\n  '
# The owner U-tier (ADR-110 E20, Redmine #1476) ran unless the trusted scope
# explicitly said 'false'; an empty or unknown scope fails closed to the merge.
UHID_MEASURED = "${{ needs.ci_change_scope.outputs.owner_uhid != 'false' }}"
UHID_SKIPPED_BASELINE = (
    "${{ steps.baseline.outputs.run-id != '' && "
    "needs.ci_change_scope.outputs.owner_uhid == 'false' }}"
)
UHID_MERGE_COMMAND = (
    "python scripts/merge_owner_uhid_lcov.py \\\n"
    '  --linux "${{ runner.temp }}/cargo-crap-coverage.lcov" \\\n'
    '  --uhid "${{ runner.temp }}/owner-uhid-lcov/owner-uhid.lcov" \\\n'
    '  --receipt "${{ runner.temp }}/owner-uhid-lcov/owner-uhid-lcov-receipt.json" \\\n'
    '  --workspace "${{ github.workspace }}" \\\n'
    '  --checkout "${{ github.sha }}" \\\n'
    '  --output "${{ runner.temp }}/cargo-crap-coverage-uhid.lcov"\n'
    'mv "${{ runner.temp }}/cargo-crap-coverage-uhid.lcov" "${{ runner.temp }}/cargo-crap-coverage.lcov"\n'
)
LINUX_ONLY_COVERAGE_COMMAND = (
    'cp "${{ runner.temp }}/coverage.lcov" "${{ runner.temp }}/cargo-crap-coverage.lcov"'
)
DROP_SHIM_BASELINE_COMMAND = (
    "set -euo pipefail\n"
    'baseline="${RUNNER_TEMP}/cargo-crap-baseline.json"\n'
    "jq -e '.entries |= map(select(.file | gsub(\"\\\\\\\\\"; \"/\") | "
    "test(\"(^|/)crates/pos-owner-bridge-windows/\") | not))' \\\n"
    '  "${baseline}" > "${baseline}.scoped"\n'
    'mv "${baseline}.scoped" "${baseline}"\n'
)
DROP_UHID_BASELINE_COMMAND = DROP_SHIM_BASELINE_COMMAND.replace(
    "(^|/)crates/pos-owner-bridge-windows/", "(^|/)crates/pos-owner-ctap/src/"
)
# Every --exclude in the workflow, with why. cargo-crap reads each one relative
# to every package, so a single source file is never named here: cfg(test)
# sources are derived, and other exceptions are reviewed in the deriving script.
EXCLUSIONS = {
    "tests/**": "Cargo integration tests",
    "benches/**": "Cargo benchmarks",
    "examples/**": "Cargo examples",
}
EXCLUSION_ARGS = "".join(f"--exclude '{path}' \\\n  " for path in EXCLUSIONS)
TEST_ONLY_ARG = '"${test_only[@]}" \\\n  '
SCORE_PREAMBLE = (
    "set -euo pipefail\n"
    'mapfile -t test_only < "${RUNNER_TEMP}/cargo-crap-test-only.txt"\n'
    "cargo crap --workspace \\\n"
    '  --lcov "${{ runner.temp }}/cargo-crap-coverage.lcov" \\\n'
    "  --missing pessimistic \\\n"
    "  --jobs 2 \\\n  "
)
DERIVE_COMMAND = (
    "set -euo pipefail\n"
    "cargo metadata --locked --no-deps --format-version 1 |\n"
    '  python scripts/cargo_crap_test_sources.py list > "${RUNNER_TEMP}/cargo-crap-test-only.txt"\n'
)
DROP_TEST_ONLY_BASELINE_COMMAND = (
    "python scripts/cargo_crap_test_sources.py drop "
    '"${{ runner.temp }}/cargo-crap-baseline.json" '
    '"${{ runner.temp }}/cargo-crap-test-only.txt"\n'
)
KEEP_BASELINE_COMMAND = (
    "set -euo pipefail\n"
    'listing="$(gh api --method GET --paginate "repos/${GITHUB_REPOSITORY}/actions/artifacts" '
    '-f name="cargo-crap-baseline-${GITHUB_SHA}" -f per_page=100)"\n'
    "# Count what the resolver would take, with its filters.\n"
    """live="$(jq --slurp --arg sha "${GITHUB_SHA}" 'if length == 0 then "no listing" """
    "else [.[].artifacts[] | select(.expired == false) "
    '| select(.workflow_run.head_branch == "main") '
    "| select(.workflow_run.head_sha == $sha) "
    "| select(.workflow_run.head_repository_id == .workflow_run.repository_id)] "
    """| length end' <<< "${listing}")"\n"""
    'if [[ "${live}" == "0" ]]; then\n'
    "  echo 'publish=true' >> \"${GITHUB_OUTPUT}\"\n"
    "fi\n"
)
GENERATE_BASELINE_COMMAND = (
    SCORE_PREAMBLE
    + EXCLUSION_ARGS
    + TEST_ONLY_ARG
    + SHIM_ALLOW_ARG
    + UHID_ALLOW_ARG
    + "--format json \\\n"
    '  --output "${{ runner.temp }}/cargo-crap-baseline.json"\n'
)
ANALYZE_COMMAND = (
    SCORE_PREAMBLE
    + EXCLUSION_ARGS
    + TEST_ONLY_ARG
    + SHIM_ALLOW_ARG
    + UHID_ALLOW_ARG
    + '--baseline "${{ runner.temp }}/cargo-crap-baseline.json" \\\n'
    "  --epsilon 0 \\\n"
    "  --format json \\\n"
    '  --output "${{ runner.temp }}/cargo-crap-report.json"\n'
)
# Standard-stage jobs start from the complete core set (the core stage pass
# rule), except the ASan build, which starts beside the core jobs; cargo-crap
# starts from coverage. None consumes cargo-crap output, so
# the native Windows lane that cargo-crap waits for never delays or hides their
# findings. ci-gate requires cargo-crap directly.
STAGED_MAIN_JOBS = {
    **dict.fromkeys(
        (
            "rustdoc",
            "reference-evaluator-release",
            "audit",
            "world-client-wasm",
        ),
        (CORE_STAGE_NEEDS, CORE_STAGE_IF),
    ),
    "asan-build": (PREFLIGHT_STAGE_NEEDS, ASAN_BUILD_IF),
    "materialize-conformance-bundles": (CORE_STAGE_NEEDS, MATERIALIZE_IF),
    "docker-build": (CORE_STAGE_NEEDS, DOCKER_BUILD_IF),
    "world-client-browser-parity": (
        ["ci_change_scope", "world-client-wasm"],
        "${{ !cancelled() && needs.ci_change_scope.result == 'success' && "
        "needs.world-client-wasm.result == 'success' && "
        "(needs.ci_change_scope.outputs.rust == 'true' || "
        "github.event_name != 'pull_request') }}",
    ),
}
# Mutation and the ASan shards never wait for cargo-crap.
FINAL_CHECK_JOBS = ("mutation-checks", "asan")


MAIN_REPORT_JOBS = ("modules-structure", "depgraph")


class PolicyError(RuntimeError):
    """The workflow does not provide the required cargo-crap gate."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise PolicyError(message)


def named_step(steps: list[object], name: str) -> dict:
    matches = [
        step for step in steps if isinstance(step, dict) and step.get("name") == name
    ]
    require(len(matches) == 1, f"expected exactly one {name!r} step")
    return matches[0]


def check_staged_main_job(jobs: dict, name: str, needs: list[str], expected: str) -> None:
    job = jobs.get(name)
    require(isinstance(job, dict), f"missing staged main job {name!r}")
    require(job.get("needs") == needs, f"{name} direct dependencies changed")
    condition = job.get("if")
    require(isinstance(condition, str), f"{name} must have a job condition")
    require(
        condition.startswith("${{ !cancelled() && "),
        f"{name} must opt into evaluation after optional skipped ancestors",
    )
    for dependency in needs:
        require(
            f"needs.{dependency}.result == 'success'" in condition,
            f"{name} must require successful {dependency}",
        )
    require(
        "needs.ci_change_scope.outputs.rust == 'true' || "
        "github.event_name != 'pull_request'" in condition,
        f"{name} must retain Rust-scope filtering",
    )
    require(condition == expected, f"{name} must use its canonical stage condition")


# The `codeql` job `if` in ci.yml must equal the canonical stage condition.
CODEQL_CONDITION = CODEQL_IF


def check_codeql_job(jobs: dict) -> None:
    """CodeQL waits for preflight on Rust PRs but always runs for docs-only PRs.

    The main ruleset's code_scanning rule needs an uploaded analysis for every
    pull-request head, so a Rust-scope skip would make documentation-only pull
    requests unmergeable.
    """
    job = jobs.get("codeql")
    require(isinstance(job, dict), "missing codeql job")
    require(
        job.get("needs") == PREFLIGHT_STAGE_NEEDS,
        "codeql direct dependencies changed",
    )
    condition = job.get("if")
    require(isinstance(condition, str), "codeql must have a job condition")
    require(
        " ".join(condition.split()) == CODEQL_CONDITION,
        "codeql must run once preflight passes, and always for documentation-only pull requests",
    )


def check_baseline_resolver(path: pathlib.Path | None = None) -> None:
    path = path or pathlib.Path(__file__).with_name("resolve_cargo_crap_baseline.sh")
    resolver = path.read_text(encoding="utf-8")
    required_fragments = (
        ("#!/usr/bin/env bash\n", "baseline resolver must be an executable Bash script"),
        ("set -euo pipefail\n", "baseline resolver must fail closed"),
        ("BASELINE_RETRY_ATTEMPTS=30\n", "baseline retry attempts changed"),
        ("BASELINE_RETRY_DELAY_SECONDS=10\n", "baseline retry delay changed"),
        ("MAIN_RUN_POLL_DELAY_SECONDS=60\n", "main run poll delay changed"),
        ("BASELINE_WAIT_LIMIT_SECONDS=1800\n", "baseline wait bound changed"),
        ("MAIN_RUN_REGISTRATION_LIMIT_SECONDS=600\n", "main run registration window changed"),
        ("GH_API_ATTEMPTS=3\n", "GitHub API attempts changed"),
        ("GH_API_RETRY_DELAY_SECONDS=30\n", "GitHub API retry delay changed"),
        (
            "if ((elapsed + MAIN_RUN_POLL_DELAY_SECONDS > MAIN_RUN_REGISTRATION_LIMIT_SECONDS)); then\n"
            '      reason="no main ci.yml run exists for trusted base ${TRUSTED_BASE_SHA} after ${elapsed}s"\n'
            "      break\n",
            "baseline resolver must bound the main run registration window and record why it stopped",
        ),
        (
            '  if [[ "${main_run_status}" == "completed" ]]; then\n'
            "    publish_baseline_if_available\n"
            '    reason="main ci.yml run ${main_run_id} for trusted base ${TRUSTED_BASE_SHA} completed with conclusion ',
            "baseline resolver must recheck the artifact and record why it stopped after main's run completed",
        ),
        (
            '  if [[ "${crap_job_status}" == "completed" ]]; then\n'
            "    publish_baseline_if_available\n"
            '    reason="the cargo-crap job of main ci.yml run ${main_run_id} for trusted base ${TRUSTED_BASE_SHA} completed with conclusion ',
            "baseline resolver must recheck the artifact and record why it stopped after main's cargo-crap job completed",
        ),
        (
            '    reason="main ci.yml run ${main_run_id} for trusted base ${TRUSTED_BASE_SHA} is still ${main_run_status} after ${elapsed}s; ',
            "baseline resolver must record why it stopped at the wait bound",
        ),
        (
            '"repos/${GITHUB_REPOSITORY}/actions/runs/$1/jobs"',
            "baseline resolver must inspect main's cargo-crap job",
        ),
        (
            '-f filter=latest -f per_page=100',
            "baseline resolver must read the latest main run attempt",
        ),
        (
            'select(.name == \\"cargo-crap\\")',
            "baseline resolver must wait for main's cargo-crap job only",
        ),
        (
            '    if GH_API_OUTPUT="$(gh api "$@")"; then\n',
            "baseline resolver must route GitHub API calls through its retry wrapper",
        ),
        (
            "for ((failure = 1; failure <= GH_API_ATTEMPTS; failure++)); do",
            "baseline resolver must bound GitHub API retries",
        ),
        (
            "  echo \"::error::GitHub API request $4 failed ${GH_API_ATTEMPTS} consecutive times; "
            "failing closed without a trusted main baseline\"\n  exit 1\n}\n",
            "persistent GitHub API failures must fail closed before the bootstrap decision",
        ),
        (
            "if ((elapsed + MAIN_RUN_POLL_DELAY_SECONDS > BASELINE_WAIT_LIMIT_SECONDS)); then",
            "baseline resolver must bound its wait for main",
        ),
        (
            'sleep "${MAIN_RUN_POLL_DELAY_SECONDS}"',
            "baseline resolver main run poll delay is not enforced",
        ),
        (
            '"repos/${GITHUB_REPOSITORY}/actions/workflows/ci.yml/runs"',
            "baseline resolver must wait only for main's ci.yml run",
        ),
        (
            '-f branch=main -f head_sha="${TRUSTED_BASE_SHA}" -f per_page=100',
            "baseline resolver must query main's run of the trusted commit",
        ),
        (
            'select(.head_branch == \\"main\\")',
            "baseline resolver must wait only for a main-branch run",
        ),
        (
            'select(.head_sha == \\"${TRUSTED_BASE_SHA}\\")',
            "baseline resolver must wait only for the trusted main commit",
        ),
        (
            "select(.head_repository.id == .repository.id)",
            "baseline resolver must not wait for fork runs",
        ),
        (
            'if [[ "${main_run_status}" == "completed" ]]; then',
            "baseline resolver must stop waiting once main's run completed",
        ),
        (
            "for ((attempt = 1; attempt <= BASELINE_RETRY_ATTEMPTS; attempt++)); do",
            "baseline resolver must use bounded retries",
        ),
        (
            "if (( attempt < BASELINE_RETRY_ATTEMPTS )); then",
            "baseline resolver must not sleep after the final attempt",
        ),
        (
            'sleep "${BASELINE_RETRY_DELAY_SECONDS}"',
            "baseline resolver retry delay is not enforced",
        ),
        (
            '"repos/${GITHUB_REPOSITORY}/actions/artifacts"',
            "baseline resolver must inspect repository artifacts directly",
        ),
        (
            '-f name="cargo-crap-baseline-${sha}"',
            "baseline resolver must request the exact baseline artifact",
        ),
        (
            "select(.expired == false)",
            "baseline resolver must reject expired artifacts",
        ),
        (
            'select(.workflow_run.head_branch == \\"main\\")',
            "baseline resolver must require a main-branch artifact",
        ),
        (
            'TRUSTED_BASE_SHA="$(git merge-base "${BASE_SHA}" origin/main)"',
            "baseline resolver must derive the trusted main merge-base",
        ),
        (
            'BASELINE_ARTIFACT_NAME="cargo-crap-baseline-${TRUSTED_BASE_SHA}"',
            "baseline resolver must name the trusted main artifact",
        ),
        (
            'select(.workflow_run.head_sha == \\"${sha}\\")',
            "baseline resolver must require the exact main commit of the artifact",
        ),
        (
            "select(.workflow_run.head_repository_id == .workflow_run.repository_id)",
            "baseline resolver must reject fork artifacts",
        ),
        (
            'git diff --quiet "${BASE_SHA}...HEAD"',
            "baseline bootstrap must reject Rust or Cargo-policy changes",
        ),
        (
            'echo "baseline-sha=${sha}" >> "${GITHUB_OUTPUT}"',
            "baseline resolver must publish the artifact commit",
        ),
        (
            'publish_baseline_if_available() {\n  publish_baseline_of "${TRUSTED_BASE_SHA}"\n}\n',
            "baseline resolver must look up the trusted main commit first",
        ),
        ("ANCESTOR_BASELINE_WALK_LIMIT=30\n", "ancestor baseline walk bound changed"),
        (
            'ancestors="$(git rev-list --first-parent --skip=1 \\\n'
            '    --max-count="${ANCESTOR_BASELINE_WALK_LIMIT}" "${TRUSTED_BASE_SHA}")"',
            "ancestor baseline fallback must walk a bounded first-parent main history",
        ),
        (
            '    publish_baseline_of "${ancestor}" \\\n',
            "ancestor baseline fallback must look up each ancestor's exact artifact",
        ),
        (
            "  publish_baseline_if_available\ndone\n\npublish_ancestor_baseline\n",
            "ancestor baseline fallback must run only after the wait for main's trusted-base run",
        ),
    )
    for fragment, message in required_fragments:
        require(fragment in resolver, message)
    require(
        resolver.count("publish_ancestor_baseline\n") == 1,
        "ancestor baseline fallback must run exactly once, after the wait",
    )
    require(
        resolver.count("gh api") == 1,
        "baseline resolver must issue every GitHub API call through its retry wrapper",
    )
    require(
        resolver.endswith(
            "  .cargo/config.toml .cargo-crap.toml; then\n"
            '  echo "::notice::Trusted main baseline unavailable: ${reason}; bootstrapping because '
            'this pull request changes no Rust or Cargo policy inputs"\n'
            "  echo 'bootstrap=true' >> \"${GITHUB_OUTPUT}\"\n"
            "  exit 0\n"
            "fi\n"
            'echo "::error::Trusted main baseline unavailable: ${reason}; failing closed because '
            'this pull request changes Rust or Cargo policy inputs"\n'
            "exit 1\n"
        ),
        "baseline resolver must end with the restricted bootstrap and fail-closed decision",
    )
    require(
        "-f status=success" not in resolver,
        "baseline resolver must not require whole-workflow completion",
    )


def check_coverage_merger(path: pathlib.Path | None = None) -> None:
    path = path or pathlib.Path(__file__).with_name("merge_owner_bridge_lcov.py")
    try:
        digest = hashlib.sha256(path.read_text(encoding="utf-8").encode("utf-8")).hexdigest()
    except (OSError, UnicodeError) as error:
        raise PolicyError(f"native coverage merger is unavailable: {error}") from error
    require(digest == COVERAGE_MERGER_SHA256, "native coverage merger differs from its reviewed program")


def check_coverage_converter(path: pathlib.Path | None = None) -> None:
    path = path or pathlib.Path(__file__).with_name("coverage_json_to_lcov.py")
    try:
        digest = hashlib.sha256(path.read_text(encoding="utf-8").encode("utf-8")).hexdigest()
    except (OSError, UnicodeError) as error:
        raise PolicyError(f"coverage LCOV converter is unavailable: {error}") from error
    require(digest == COVERAGE_CONVERTER_SHA256, "coverage LCOV converter differs from its reviewed program")


def check_measured_lcov(coverage_steps: list) -> None:
    generate, export, upload = (MEASURED_LCOV_STEPS[index] for index in (0, -2, -1))
    for expected, message in (
        (generate, "cargo-crap input must start from this run's complete measured report"),
        (export, "cargo-crap must reuse the completed hosted LCOV instrumentation"),
        (upload, "coverage must publish the exact required LCOV artifact"),
    ):
        require(named_step(coverage_steps, expected["name"]) == expected, message)
    start = coverage_steps.index(generate)
    require(
        coverage_steps[start : start + len(MEASURED_LCOV_STEPS)] == list(MEASURED_LCOV_STEPS),
        "only the reviewed steps may run between measuring coverage and publishing its LCOV",
    )


def check_earlier_coverage_steps(coverage_steps: list) -> None:
    earlier = coverage_steps[: coverage_steps.index(MEASURED_LCOV_STEPS[0])]
    unpinned = [
        {**step, "uses": step["uses"].partition("@")[0]} if "uses" in step else step
        for step in earlier
    ]
    digest = hashlib.sha256(json.dumps(unpinned, sort_keys=True).encode("utf-8")).hexdigest()
    require(
        digest == EARLIER_COVERAGE_STEPS_SHA256,
        f"coverage steps before the measuring run differ from the reviewed ones (digest {digest})",
    )


def may_publish_lcov(step: dict) -> bool:
    """Whether a step could upload an artifact under the LCOV's name."""
    if not str(step.get("uses", "")).casefold().startswith("actions/upload-"):
        return False
    # Action inputs are matched without regard to case.
    names = [value for key, value in step.get("with", {}).items() if str(key).casefold() == "name"]
    for name in names or ["artifact"]:
        literal, expression, _ = str(name).partition("${{")
        if literal.startswith(LCOV_ARTIFACT_PREFIX) or (
            expression and LCOV_ARTIFACT_PREFIX.startswith(literal)
        ):
            return True
    return False


def lcov_publishers(jobs: dict, root: pathlib.Path) -> list[dict]:
    """Return every such step of these jobs and of the workflows they call."""
    publishers = []
    for job in jobs.values():
        if "uses" in job:
            require(str(job["uses"]).startswith("./"), "called workflows must be local files")
            try:
                called = yaml.load(
                    (root / job["uses"]).read_text(encoding="utf-8"), Loader=SafeLoader
                )
            except (OSError, UnicodeError) as error:
                raise PolicyError(f"called workflow is unavailable: {error}") from error
            publishers += lcov_publishers(called["jobs"], root)
        steps = job.get("steps", [])
        require(
            not any(str(step.get("uses", "")).startswith("./") for step in steps),
            "local actions are not checked for artifact uploads",
        )
        publishers += [step for step in steps if may_publish_lcov(step)]
    return publishers


def check_workflow(
    workflow_path: pathlib.Path,
    baseline_resolver_path: pathlib.Path | None = None,
    coverage_merger_path: pathlib.Path | None = None,
    coverage_converter_path: pathlib.Path | None = None,
) -> None:
    check_baseline_resolver(baseline_resolver_path)
    check_coverage_merger(coverage_merger_path)
    check_coverage_converter(coverage_converter_path)
    with workflow_path.open(encoding="utf-8") as stream:
        workflow = yaml.load(stream, Loader=SafeLoader)

    require(isinstance(workflow, dict), "workflow root must be a mapping")
    require(
        workflow.get("permissions") == {"actions": "read", "contents": "read"},
        "workflow must grant only the reads needed for trusted baseline artifacts",
    )
    jobs = workflow.get("jobs")
    require(isinstance(jobs, dict), "workflow jobs must be a mapping")
    coverage = jobs.get("coverage")
    require(isinstance(coverage, dict), "missing required coverage job")
    require("continue-on-error" not in coverage, "coverage job must be blocking")
    require(
        coverage.get("needs") == PREFLIGHT_STAGE_NEEDS,
        "coverage must wait for the trusted scope and fast preflight",
    )
    require(
        coverage.get("if") == SCOPED_JOB_IF,
        "coverage must skip documentation-only pull requests",
    )

    require(
        workflow.get("env") == WORKFLOW_ENV and coverage.get("env") == COVERAGE_ENV,
        "coverage must be measured and exported in the reviewed environment",
    )
    require(
        "defaults" not in workflow and "defaults" not in coverage,
        "coverage steps must run in the default shell",
    )

    coverage_steps = coverage.get("steps")
    require(isinstance(coverage_steps, list), "coverage steps must be an array")
    check_measured_lcov(coverage_steps)
    check_earlier_coverage_steps(coverage_steps)
    require(
        lcov_publishers(jobs, pathlib.Path(__file__).resolve().parents[1])
        == [MEASURED_LCOV_STEPS[-1]],
        "only the reviewed coverage step may publish a coverage-lcov-* artifact",
    )

    job = jobs.get("cargo-crap")
    require(isinstance(job, dict), "missing visible cargo-crap job")
    require(
        set(job)
        == {"name", "needs", "if", "runs-on", "timeout-minutes", "steps"},
        "cargo-crap job metadata or execution controls changed",
    )
    require(job.get("name") == "cargo-crap", "cargo-crap check name changed")
    require(
        job.get("needs") == ["ci_change_scope", "coverage", "owner-bridge-windows", "owner-ctap-uhid"],
        "cargo-crap must wait for hosted coverage, the native lane and the owner U-tier",
    )
    require(
        job.get("if") == SCOPED_CARGO_CRAP_JOB_IF,
        "cargo-crap must skip documentation-only pull requests",
    )
    require(job.get("runs-on") == "ubuntu-24.04", "cargo-crap runner changed")
    require(job.get("timeout-minutes") == 70, "cargo-crap timeout changed")
    steps = job.get("steps")
    require(isinstance(steps, list), "cargo-crap steps must be an array")
    require(len(steps) == 22, "cargo-crap must contain the exact trusted step sequence")
    require([step.get("name") for step in steps] == [
        None, None, "Install cargo-crap", "Download hosted LCOV", "Download hosted native LCOV",
        "Bind native and Linux coverage to this checkout",
        "Use Linux coverage without the unmeasured native shim",
        "Download owner U-tier LCOV", "Add owner U-tier coverage to this checkout's LCOV",
        "Reject repository cargo-crap configuration", "Derive test-only sources",
        "Resolve trusted cargo-crap baseline", "Download trusted base baseline",
        "Drop the unmeasured native shim from the trusted baseline",
        "Drop the unmeasured owner U-tier sources from the trusted baseline",
        "Drop test-only sources from the trusted baseline",
        "Generate trusted current baseline", "Analyze CRAP score changes", "Enforce cargo-crap policy",
        "Upload cargo-crap report", "Keep an existing baseline over a scheduled one",
        "Publish trusted main baseline",
    ], "cargo-crap evidence steps must retain their reviewed order")
    require(steps[1] == {"uses": "dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8",
                         "with": {"toolchain": "1.97.1"}}, "cargo-crap toolchain changed")

    require(
        steps[0] == {"uses": CHECKOUT_ACTION, "with": {"fetch-depth": 0}},
        "cargo-crap must start with a full pinned checkout",
    )
    install = named_step(steps, "Install cargo-crap")
    require(
        install
        == {
            "name": "Install cargo-crap",
            "uses": INSTALL_ACTION,
            "with": {"tool": "cargo-crap@0.2.2", "fallback": "none"},
        },
        "cargo-crap installation changed",
    )
    require(
        named_step(steps, "Download hosted LCOV")
        == {
            "name": "Download hosted LCOV",
            "uses": DOWNLOAD_ACTION,
            "with": {
                "name": "coverage-lcov-${{ github.sha }}",
                "path": "${{ runner.temp }}",
            },
        },
        "cargo-crap must download the exact hosted LCOV artifact",
    )
    require(named_step(steps, "Download hosted native LCOV") == {
        "name": "Download hosted native LCOV", "if": NATIVE_MEASURED, "uses": DOWNLOAD_ACTION,
        "with": {"name": "owner-windows-lcov-${{ github.sha }}", "path": "${{ runner.temp }}/owner-windows-lcov"},
    }, "cargo-crap must download native LCOV for this checkout")
    require(named_step(steps, "Bind native and Linux coverage to this checkout") == {
        "name": "Bind native and Linux coverage to this checkout", "if": NATIVE_MEASURED,
        "run": MERGE_COVERAGE_COMMAND,
    }, "cargo-crap must bind actual hosted counters before scoring")
    require(named_step(steps, "Use Linux coverage without the unmeasured native shim") == {
        "name": "Use Linux coverage without the unmeasured native shim", "if": NATIVE_SKIPPED,
        "run": LINUX_ONLY_COVERAGE_COMMAND,
    }, "cargo-crap may score Linux LCOV alone only when the native lane is out of scope")
    require(named_step(steps, "Download owner U-tier LCOV") == {
        "name": "Download owner U-tier LCOV", "if": UHID_MEASURED, "uses": DOWNLOAD_ACTION,
        "with": {"name": "owner-uhid-lcov-${{ github.sha }}", "path": "${{ runner.temp }}/owner-uhid-lcov"},
    }, "cargo-crap must download the owner U-tier LCOV for this checkout")
    require(named_step(steps, "Add owner U-tier coverage to this checkout's LCOV") == {
        "name": "Add owner U-tier coverage to this checkout's LCOV", "if": UHID_MEASURED,
        "run": UHID_MERGE_COMMAND,
    }, "cargo-crap must add the actual owner U-tier counters before scoring")
    require(named_step(steps, "Drop the unmeasured native shim from the trusted baseline") == {
        "name": "Drop the unmeasured native shim from the trusted baseline",
        "if": "${{ steps.baseline.outputs.run-id != '' && "
              "needs.ci_change_scope.outputs.owner_windows == 'false' }}",
        "run": DROP_SHIM_BASELINE_COMMAND,
    }, "only an out-of-scope native lane may drop shim entries from the trusted baseline")
    require(named_step(steps, "Drop the unmeasured owner U-tier sources from the trusted baseline") == {
        "name": "Drop the unmeasured owner U-tier sources from the trusted baseline",
        "if": UHID_SKIPPED_BASELINE,
        "run": DROP_UHID_BASELINE_COMMAND,
    }, "only a skipped owner U-tier may drop pos-owner-ctap entries from the trusted baseline")
    require(named_step(steps, "Derive test-only sources") == {
        "name": "Derive test-only sources", "run": DERIVE_COMMAND,
    }, "cargo-crap must derive the test-only sources of this checkout")
    require(named_step(steps, "Drop test-only sources from the trusted baseline") == {
        "name": "Drop test-only sources from the trusted baseline",
        "if": "${{ steps.baseline.outputs.run-id != '' }}",
        "run": DROP_TEST_ONLY_BASELINE_COMMAND,
    }, "the trusted baseline must follow the same test-only rule")
    require(
        named_step(steps, "Reject repository cargo-crap configuration")
        == {
            "name": "Reject repository cargo-crap configuration",
            "run": "test ! -e .cargo-crap.toml",
        },
        "repository cargo-crap configuration must be rejected",
    )

    require(
        named_step(steps, "Resolve trusted cargo-crap baseline")
        == {
            "name": "Resolve trusted cargo-crap baseline",
            "id": "baseline",
            "timeout-minutes": 45,
            "env": {
                "BASE_SHA": "${{ github.event.pull_request.base.sha }}",
                "EVENT_NAME": "${{ github.event_name }}",
                "GH_TOKEN": "${{ github.token }}",
            },
            "run": BASELINE_RESOLVER,
        },
        "trusted baseline resolution changed",
    )
    require(
        named_step(steps, "Download trusted base baseline")
        == {
            "name": "Download trusted base baseline",
            "if": "${{ steps.baseline.outputs.run-id != '' }}",
            "uses": DOWNLOAD_ACTION,
            "with": {
                "name": "cargo-crap-baseline-${{ steps.baseline.outputs.baseline-sha }}",
                "path": "${{ runner.temp }}",
                "github-token": "${{ github.token }}",
                "repository": "${{ github.repository }}",
                "run-id": "${{ steps.baseline.outputs.run-id }}",
            },
        },
        "trusted base artifact download changed",
    )
    require(
        named_step(steps, "Generate trusted current baseline")
        == {
            "name": "Generate trusted current baseline",
            "if": "${{ steps.baseline.outputs.bootstrap == 'true' }}",
            "env": SHIM_ALLOW_ENV,
            "run": GENERATE_BASELINE_COMMAND,
        },
        "trusted current baseline generation changed",
    )
    require(
        named_step(steps, "Analyze CRAP score changes")
        == {"name": "Analyze CRAP score changes", "env": SHIM_ALLOW_ENV, "run": ANALYZE_COMMAND},
        "cargo-crap analysis command changed",
    )
    require(
        named_step(steps, "Enforce cargo-crap policy")
        == {
            "name": "Enforce cargo-crap policy",
            "run": (
                "python scripts/check_cargo_crap_report.py "
                '"${{ runner.temp }}/cargo-crap-report.json"'
            ),
        },
        "cargo-crap policy verdict must be an unconditional blocking step",
    )
    report_upload = named_step(steps, "Upload cargo-crap report")
    require(
        report_upload.get("if") == "${{ always() }}"
        and report_upload.get("uses") == UPLOAD_ACTION
        and report_upload.get("with", {}).get("path")
        == "${{ runner.temp }}/cargo-crap-report.json",
        "cargo-crap report must always upload through the pinned Action",
    )
    require(
        named_step(steps, "Keep an existing baseline over a scheduled one")
        == {
            "name": "Keep an existing baseline over a scheduled one",
            "id": "published",
            "if": "${{ github.event_name == 'schedule' }}",
            "env": {"GH_TOKEN": "${{ github.token }}"},
            "run": KEEP_BASELINE_COMMAND,
        },
        "the daily run must not shadow an existing baseline",
    )
    require(
        named_step(steps, "Publish trusted main baseline")
        == {
            "name": "Publish trusted main baseline",
            "if": (
                "${{ github.event_name != 'pull_request' && "
                "github.ref == 'refs/heads/main' && (github.event_name != 'schedule' "
                "|| steps.published.outputs.publish == 'true') }}"
            ),
            "uses": UPLOAD_ACTION,
            "with": {
                "name": "cargo-crap-baseline-${{ github.sha }}",
                "path": "${{ runner.temp }}/cargo-crap-baseline.json",
                "retention-days": 90,
                "if-no-files-found": "error",
            },
        },
        "green main must publish the next trusted baseline",
    )

    # cargo-crap waits for the native Windows lane. ci-gate requires it, so
    # neither mutation nor ASan may wait for it.
    for name in FINAL_CHECK_JOBS:
        stage_job = jobs.get(name)
        require(isinstance(stage_job, dict), f"missing job {name!r}")
        require("cargo-crap" not in stage_job.get("needs", []),
                f"{name} must not wait for cargo-crap")
    require(ci_gate_requires(jobs, "cargo-crap"),
            "ci-gate must reject a non-success cargo-crap result in Rust scope")
    for name in MAIN_REPORT_JOBS:
        report = jobs.get(name)
        require(isinstance(report, dict), f"missing main report job {name!r}")
        require(report.get("needs") == MAIN_REPORT_NEEDS,
                f"{name} must wait for the standard set and cargo-crap")
        require(
            report.get("if") == MAIN_REPORT_IF,
            f"{name} must run only after successful standard checks and cargo-crap",
        )

    for name, (needs, condition) in STAGED_MAIN_JOBS.items():
        check_staged_main_job(jobs, name, needs, condition)
    check_codeql_job(jobs)


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else root / ".github/workflows/ci.yml"
    try:
        check_workflow(path)
        require(
            not (root / ".cargo-crap-baseline.json").exists(),
            "static repository cargo-crap baseline is not allowed",
        )
    except (OSError, yaml.YAMLError, PolicyError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print("==> cargo-crap CI policy OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
