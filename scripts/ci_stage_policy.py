"""Canonical stage prerequisites and the fan-in of .github/workflows/ci.yml.

Each later stage waits for the earlier stages' jobs directly and repeats their
pass rule as its job condition, so starting a stage never costs an extra
runner-queue hop. These constants are that pass rule written as GitHub
expressions; the workflow, the CI policy test and the per-job checkers (ASan,
cargo-crap, Memory benchmark) all compare against them, so the copies in
ci.yml cannot drift apart. ci-gate applies the same rule to every blocking job,
and its real script is executed here to judge a job's result.

A push to main whose tree a merge-queue test passed (``tested``) starts only
coverage and CodeQL from these stages; the jobs that publish nothing skip.

A draft pull request (``QUICK``) runs only the quick checks: coverage, CodeQL,
the ASan build, mutation testing and the owner lanes skip, the ASan shards
follow the build, every later stage follows because coverage did not succeed,
and the jobs that report required checks take other names.

Every stage condition starts with ``!cancelled()`` so a skipped dependency is
judged by the explicit result checks below rather than by implicit success().
"""

from __future__ import annotations

import functools
import json
import os
import subprocess

import yaml

# The libyaml parser is many times faster and reads the files under .github as
# the Python one does; it accepts a few malformed ones, such as a tab before a
# value, which check-pinned-yaml-references.py refuses with the Python parser.
# A PyYAML built without libyaml uses the Python parser here too.
SafeLoader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
SafeDumper = getattr(yaml, "CSafeDumper", yaml.SafeDumper)

RUST_SCOPE = "needs.ci_change_scope.outputs.rust"
IN_RUST_SCOPE = f"({RUST_SCOPE} == 'true' || github.event_name != 'pull_request')"
TESTED_SCOPE = "needs.ci_change_scope.outputs.tested"
TESTED = f"{TESTED_SCOPE} == 'true'"
NOT_TESTED = f"{TESTED_SCOPE} != 'true'"
SCOPE_SUCCEEDED = "needs.ci_change_scope.result == 'success'"
# True only for a draft pull request. Trunk's merge-queue test pull requests
# (trunk-merge/*) are drafts too and run everything, as does every other event.
QUICK = (
    "github.event_name == 'pull_request' && github.event.pull_request.draft && "
    "!startsWith(github.head_ref, 'trunk-merge/')"
)
NOT_QUICK = f"!({QUICK})"
# ready_for_review starts the full run on the commit the draft already has.
QUICK_TRIGGER_TYPES = ["opened", "synchronize", "reopened", "ready_for_review"]
QUICK_ENV = "${{ " + QUICK + " }}"


def quick_name(quick: str, full: str) -> str:
    """A job name that is ``full`` on a full run and ``quick`` on a quick one."""
    return "${{ " + f"{QUICK} && '{quick}' || '{full}'" + " }}"


# Job -> (quick name, full name). A skipped job reports as passing, so no job
# may carry a required check name on a quick run. GitHub does not evaluate the
# name of a job its own condition skips, so a skipped caller shows this text.
DRAFT_NAMES = {
    "codeql": ("draft-codeql-lane", "CodeQL (Rust)"),
    "codeql-required": ("draft-codeql", "CodeQL (Rust)"),
    "mutation-checks": ("draft-mutation-lane", "diff mutation testing"),
    "mutation-required": ("draft-mutation", "diff mutation testing"),
    "ci-gate": ("draft-gate", "ci-gate"),
}
# The conditions of the jobs the preflight stage waits for.
PREFLIGHT_SCOPED_IF = "${{ " + f"{IN_RUST_SCOPE} && {NOT_TESTED}" + " }}"
PREFLIGHT_ALWAYS_IF = "${{ " + NOT_TESTED + " }}"

# Preflight stage: always-required jobs, Trunk (pull requests only) and the
# Rust-scoped policy jobs.
PREFLIGHT_ALWAYS_JOBS = ("conformance-fixtures", "conformance-non-linux")
PREFLIGHT_SCOPED_JOBS = (
    "pinned-dependencies",
    "source-policies",
    "owner-bridge-policies",
    "plugin-component-fixtures",
    "third-party-notices",
)
PREFLIGHT_STAGE_NEEDS = [
    "ci_change_scope",
    "trunk-pr",
    "pinned-dependencies",
    "source-policies",
    "owner-bridge-policies",
    "conformance-fixtures",
    "conformance-non-linux",
    "plugin-component-fixtures",
    "third-party-notices",
]
# Core stage: the preflight set plus the core jobs.
CORE_JOBS = ("fmt", "feature-matrix", "test", "test-shards", "clippy", "coverage")
CORE_STAGE_NEEDS = [*PREFLIGHT_STAGE_NEEDS, *CORE_JOBS]
# Standard stage: the core set plus CodeQL and the normal checks.
STANDARD_JOBS = (
    "rustdoc",
    "reference-evaluator-release",
    "materialize-conformance-bundles",
    "audit",
    "ledger-windows",
    "docker-build",
    "world-client-wasm",
    "world-client-browser-parity",
    "asan-build",
    "static-launcher",
)
STANDARD_STAGE_NEEDS = [*CORE_STAGE_NEEDS, "codeql", *STANDARD_JOBS]
MAIN_REPORT_NEEDS = [*STANDARD_STAGE_NEEDS, "cargo-crap"]
# The ASan shards run the archive build's output and use no other job's.
ASAN_NEEDS = [*PREFLIGHT_STAGE_NEEDS, "asan-build"]

STAGE_NEEDS = {
    "preflight": PREFLIGHT_STAGE_NEEDS,
    "core": CORE_STAGE_NEEDS,
    "standard": STANDARD_STAGE_NEEDS,
}


def _results(jobs: tuple[str, ...], value: str) -> str:
    return " && ".join(f"needs.{job}.result == '{value}'" for job in jobs)


# The preflight stage passes exactly when this holds.
PREFLIGHT_PASSED = (
    "needs.ci_change_scope.result == 'success' && "
    f"{_results(PREFLIGHT_ALWAYS_JOBS, 'success')} && "
    "((github.event_name == 'pull_request' && needs.trunk-pr.result == 'success') || "
    "(github.event_name != 'pull_request' && needs.trunk-pr.result == 'skipped')) && "
    f"(({RUST_SCOPE} == 'true' && {_results(PREFLIGHT_SCOPED_JOBS, 'success')}) || "
    f"({RUST_SCOPE} != 'true' && {_results(PREFLIGHT_SCOPED_JOBS, 'skipped')}))"
)
# The core stage passes exactly when this holds.
CORE_PASSED = (
    f"{PREFLIGHT_PASSED} && "
    f"(({RUST_SCOPE} != 'false' && {_results(CORE_JOBS, 'success')}) || "
    f"({RUST_SCOPE} == 'false' && {_results(CORE_JOBS, 'skipped')}))"
)
# The standard stage passes exactly when this holds.
STANDARD_PASSED = (
    f"{CORE_PASSED} && needs.codeql.result == 'success' && "
    f"(({RUST_SCOPE} != 'false' && {_results(STANDARD_JOBS, 'success')}) || "
    f"({RUST_SCOPE} == 'false' && {_results(STANDARD_JOBS, 'skipped')}))"
)


def _condition(*terms: str) -> str:
    return "${{ !cancelled() && " + " && ".join(terms) + " }}"


# Preflight's own checks, after the scope job's result.
_PREFLIGHT_CHECKS = PREFLIGHT_PASSED.removeprefix(f"{SCOPE_SUCCEEDED} && ")
PREFLIGHT_STAGE_IF = _condition(SCOPE_SUCCEEDED, NOT_TESTED, _PREFLIGHT_CHECKS, IN_RUST_SCOPE)
# Coverage feeds the trusted cargo-crap baseline, so a tested push runs it
# although the jobs it otherwise waits for are skipped.
COVERAGE_IF = _condition(
    SCOPE_SUCCEEDED,
    NOT_QUICK,
    f"({TESTED} || ({_PREFLIGHT_CHECKS} && {IN_RUST_SCOPE}))",
)
CORE_STAGE_IF = _condition(CORE_PASSED, IN_RUST_SCOPE)
DOCKER_BUILD_IF = _condition(
    CORE_PASSED, "needs.third-party-notices.result == 'success'", IN_RUST_SCOPE
)
# The queue materializes only the pull-request variant of the bundles, so a
# tested push runs the published one itself.
MATERIALIZE_IF = _condition(
    SCOPE_SUCCEEDED,
    f"({TESTED} || ({CORE_PASSED.removeprefix(f'{SCOPE_SUCCEEDED} && ')} && {IN_RUST_SCOPE}))",
)
# The ruleset's code_scanning rule needs an analysis for every pull-request
# head that can merge, so documentation-only pull requests run CodeQL whatever
# preflight reports; a draft cannot merge and gets its analysis once marked ready.
# A tested push still publishes main's code scanning result. CodeQL uses no core
# job's output, so it starts with the core jobs.
CODEQL_IF = _condition(
    SCOPE_SUCCEEDED,
    NOT_QUICK,
    f"({TESTED} || ({_PREFLIGHT_CHECKS}) || {RUST_SCOPE} == 'false')",
)
# The ASan build and mutation testing use no core job's output, so they start
# with the core jobs; a quick run skips them here and not through coverage.
MUTATION_IF = _condition(
    PREFLIGHT_PASSED,
    NOT_QUICK,
    "github.event_name == 'pull_request'",
    f"{RUST_SCOPE} == 'true'",
)
ASAN_BUILD_IF = _condition(
    SCOPE_SUCCEEDED, NOT_TESTED, NOT_QUICK, _PREFLIGHT_CHECKS, IN_RUST_SCOPE
)
ASAN_IF = _condition(PREFLIGHT_PASSED, "needs.asan-build.result == 'success'", IN_RUST_SCOPE)
# The queue never runs the main reports, so a tested push runs them.
MAIN_REPORT_IF = _condition(
    "github.event_name != 'pull_request'",
    SCOPE_SUCCEEDED,
    f"({TESTED} || ({STANDARD_PASSED.removeprefix(f'{SCOPE_SUCCEEDED} && ')}))",
    "needs.cargo-crap.result == 'success'",
)

# Every job that starts once a stage passes: name -> (stage, needs, condition).
STAGE_CONSUMERS = {
    **{
        name: ("preflight", PREFLIGHT_STAGE_NEEDS, PREFLIGHT_STAGE_IF)
        for name in (
            "fmt",
            "feature-matrix",
            "test",
            "test-shard",
            "clippy",
            "static-launcher",
            "credential-custody",
        )
    },
    "coverage": ("preflight", PREFLIGHT_STAGE_NEEDS, COVERAGE_IF),
    **{
        name: ("core", CORE_STAGE_NEEDS, CORE_STAGE_IF)
        for name in (
            "rustdoc",
            "reference-evaluator-release",
            "audit",
            "world-client-wasm",
        )
    },
    "materialize-conformance-bundles": ("core", CORE_STAGE_NEEDS, MATERIALIZE_IF),
    "docker-build": ("core", CORE_STAGE_NEEDS, DOCKER_BUILD_IF),
    "codeql": ("preflight", PREFLIGHT_STAGE_NEEDS, CODEQL_IF),
    "mutation-checks": ("preflight", PREFLIGHT_STAGE_NEEDS, MUTATION_IF),
    "asan-build": ("preflight", PREFLIGHT_STAGE_NEEDS, ASAN_BUILD_IF),
    "asan": ("preflight", ASAN_NEEDS, ASAN_IF),
    "modules-structure": ("standard", MAIN_REPORT_NEEDS, MAIN_REPORT_IF),
    "depgraph": ("standard", MAIN_REPORT_NEEDS, MAIN_REPORT_IF),
}
CI_GATE_ENV = {
    "NEEDS": "${{ toJSON(needs) }}",
    "EVENT_NAME": "${{ github.event_name }}",
    "QUICK": QUICK_ENV,
}


def ci_gate_script(jobs: dict) -> str:
    """Return ci-gate's script if it is one unconditional blocking check."""
    gate = jobs.get("ci-gate", {})
    steps = gate.get("steps", [])
    if (
        gate.get("if") != "${{ always() }}"
        or "continue-on-error" in gate
        or "defaults" in gate
        or len(steps) != 1
        or set(steps[0]) != {"name", "env", "run"}
        or steps[0]["env"] != CI_GATE_ENV
    ):
        raise ValueError("ci-gate must be one unconditional blocking result check")
    return steps[0]["run"]


@functools.lru_cache(maxsize=None)
def _run_gate(script: str, needs: str, event: str, quick: str = "false") -> bool:
    environment = {
        "PATH": os.environ.get("PATH", os.defpath),
        "NEEDS": needs,
        "EVENT_NAME": event,
        "QUICK": quick,
    }
    completed = subprocess.run(
        ["bash", "-c", script], env=environment, capture_output=True, check=False
    )
    return completed.returncode == 0


def ci_gate_passes(
    script: str, results: dict[str, str], *, event: str, quick: str = "false",
    **outputs: str,
) -> bool:
    """Run ci-gate's script over these needed job results and scope outputs."""
    needs = {name: {"result": result, "outputs": {}} for name, result in results.items()}
    if "ci_change_scope" in needs:
        needs["ci_change_scope"]["outputs"] = outputs
    return _run_gate(script, json.dumps(needs, sort_keys=True), event, quick)


def ci_gate_requires(jobs: dict, name: str) -> bool:
    """ci-gate needs a Rust-scoped job and accepts only its result for the scope."""
    needs = jobs.get("ci-gate", {}).get("needs", [])
    if name not in needs:
        return False
    try:
        script = ci_gate_script(jobs)
    except ValueError:
        return False
    return all(
        ci_gate_passes(
            script, {"ci_change_scope": "success", name: result}, event="push", rust=rust
        )
        == (result == expected)
        for rust, expected in (("true", "success"), ("false", "skipped"))
        for result in ("success", "failure", "cancelled", "skipped")
    )
