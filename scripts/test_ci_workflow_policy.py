#!/usr/bin/env python3
"""Contract tests for CI change scope and the core Rust gate policy."""

from __future__ import annotations

import ast
import copy
import functools
import hashlib
import json
import os
import pathlib
import re
import shlex
import subprocess
import tempfile
import tomllib
import unittest

import yaml

import ci_stage_policy as stages
import main_run_scope
import test_check_owner_runtime_custody_policy as custody_policy_tests
import test_check_workspace_coverage_floor as coverage_floor_tests
import test_merge_owner_bridge_lcov as native_lcov_tests
import test_qemu_guest_packages as qemu_guest_package_tests
import test_qemu_guest_sources as qemu_guest_source_tests
import owner_bridge_windows_workflow_policy as native_policy
from check_memory_store_benchmark_ci_policy import GithubActionsLoader
from check_owner_runtime_custody_policy import UniqueKeys
from check_asan_ci_policy import EXPECTED_DISK_REPORT_STEP
from check_asan_ci_policy import EXPECTED_SDK_HEADROOM_STEP
from check_asan_ci_policy import EXPECTED_SDK_HEADROOM_WHEN_SHORT_STEP
from check_asan_ci_policy import SDK_KEEP_FREE_CHECK, SDK_KEEP_FREE_GIB


ROOT = pathlib.Path(__file__).resolve().parent.parent
FILTER_PATH = ROOT / ".github" / "rust-scope.yml"
CI_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "ci.yml"
CODEQL_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "codeql.yml"
VERDICT_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "ai-review-verdict.yml"
RUST_CACHE_ACTION = "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0"
TRUSTED_MAIN_SAVE_IF = "${{ github.ref == 'refs/heads/main' }}"
RESTORE_ONLY_SAVE_IF = "false"
ALLOWED_NON_PR_SAVE_IFS = frozenset({TRUSTED_MAIN_SAVE_IF, RESTORE_ONLY_SAVE_IF})
NO_PR_CACHE_WRITE_WORKFLOW_PATHS = (
    CI_WORKFLOW_PATH,
    ROOT / ".github" / "workflows" / "fuzz.yml",
    ROOT / ".github" / "workflows" / "memory-store-benchmark.yml",
    ROOT / ".github" / "workflows" / "sim1-proof-risk.yml",
    ROOT / ".github" / "workflows" / "thread-sanitizer.yml",
)
# Nightly workflows whose caches were evicted before the next run read them.
NO_BUILD_CACHE_WORKFLOW_PATHS = (
    ROOT / ".github" / "workflows" / "fuzz.yml",
    ROOT / ".github" / "workflows" / "thread-sanitizer.yml",
)
BUILD_CACHE_ACTIONS = ("Swatinem/rust-cache@", "actions/cache")
TRUSTED_MAIN_DOCKER_CACHE_TO = (
    "${{ github.ref == 'refs/heads/main' && 'type=gha,mode=max' || '' }}"
)
CORE_CACHE_KEYS = {
    "feature-matrix": ("feature-matrix", TRUSTED_MAIN_SAVE_IF),
    "test": ("test-nextest", RESTORE_ONLY_SAVE_IF),
    "test-shard": ("test-nextest", TRUSTED_MAIN_SAVE_IF),
    "clippy": ("clippy", TRUSTED_MAIN_SAVE_IF),
    "coverage": ("coverage", TRUSTED_MAIN_SAVE_IF),
}
REPORT_RESTORE_ONLY_CACHE_KEYS = {
    "modules-structure": "clippy",
}
# An inexact restore carries old dependency builds, so main drops it and saves
# an entry built from an empty target directory.
CLEAN_TARGET_STEP = {
    "name": "Build the saved cache entry from a clean target directory",
    "if": "${{ github.ref == 'refs/heads/main' && steps.rust-cache.outputs.cache-hit != 'true' }}",
    "run": "rm -rf -- target",
}
# The one saving job that keeps the inexact restore on main: a cold run there
# takes most of the time limit.
INEXACT_RESTORE_JOB = "coverage"
# These jobs build no debug info, which keeps their cache entries in the shared
# budget. The environment is part of the cache key, so a report job that
# restores an entry must carry its writer's.
NO_DEBUG_INFO_ENV = {"CARGO_PROFILE_DEV_DEBUG": "0"}
NO_DEBUG_INFO_JOBS = ("feature-matrix", "clippy", "modules-structure")
COVERAGE_GENERATE_STEP = {
    "name": "Generate coverage report for changed-code gate",
    "run": (
        "cargo llvm-cov nextest --workspace --all-features --locked "
        '--json --output-path "${{ runner.temp }}/coverage.json" '
        "--user-config-file none --ignore-default-filter "
        "--run-ignored all --no-fail-fast\n"
    ),
}
COVERAGE_CHANGED_CODE_STEP = {
    "name": "Enforce changed production Rust code coverage first",
    "run": (
        'covgate check "${{ runner.temp }}/coverage.json" --base "${{ '
        "github.event_name == 'pull_request' && "
        "github.event.pull_request.base.sha || github.event_name == 'push' && "
        'github.event.before || \'origin/main\' }}" --no-github-summary\n'
    ),
}
COVERAGE_UPLOAD_JSON_WITH = {
    "name": "coverage-json-${{ github.sha }}",
    "path": "${{ runner.temp }}/coverage.json",
    "retention-days": 1,
    "if-no-files-found": "error",
}
COVERAGE_FLOOR_STEP = {
    "name": "Enforce workspace coverage floor",
    "run": (
        "python3 scripts/check_workspace_coverage_floor.py "
        "--fail-under-lines 99 --fail-under-regions 99 "
        '"${{ runner.temp }}/coverage.json"\n'
    ),
}
COVERAGE_JOB_ENV = {
    "RUSTC_BOOTSTRAP": "1",
    "CARGO_INCREMENTAL": "0",
    "CARGO_PROFILE_TEST_DEBUG": "line-tables-only",
}
COVERAGE_FLOOR_CHECKER_SHA256 = (
    "976168c9dd51dcfd222ede01c8868b67448bd668362a94c60b91f3236214ec41"
)
CORE_JOB_NAMES = ("fmt", "feature-matrix", "test", "test-shard", "clippy", "coverage")
# Phase-1 package scope: on a pull request these jobs build, lint and test only
# the packages ci_change_scope resolved with scripts/affected_packages.py. Any
# other event, and a missing output, selects the whole workspace.
SCOPED_PACKAGES = (
    "${{ github.event_name == 'pull_request' && "
    "needs.ci_change_scope.outputs.rust_packages || '--workspace' }}"
)
SCOPED_DOC_PACKAGES = (
    "${{ github.event_name == 'pull_request' && "
    "needs.ci_change_scope.outputs.rust_doc_packages || '--workspace' }}"
)
SCOPED_PACKAGE_JOBS = frozenset(
    {"feature-matrix", "test", "test-shard", "clippy", "rustdoc", "asan-build", "asan"}
)
READ_SCOPED_PACKAGES = 'read -ra packages <<<"${CARGO_PACKAGES}"\n'
FEATURE_MATRIX_STEPS = (
    {
        "name": "cargo check (no default features)",
        "env": {"CARGO_PACKAGES": SCOPED_PACKAGES},
        "run": READ_SCOPED_PACKAGES
        + 'cargo check "${packages[@]}" --all-targets --no-default-features --locked\n',
    },
    {
        "name": "Plugin trust registry Memory vectors (no default features)",
        "run": "cargo test -p pos-store --no-default-features "
        "--test plugin_trust_registry_memory_public "
        "--test plugin_trust_registry_memory_policy_public "
        "--test plugin_trust_registry_memory_evaluation_public --locked\n",
    },
    {
        "name": "cargo check (all features, all targets)",
        "env": {"CARGO_PACKAGES": SCOPED_PACKAGES},
        "run": READ_SCOPED_PACKAGES
        + 'cargo check "${packages[@]}" --all-targets --all-features --locked\n',
    },
    {
        "name": "Prove reference evaluator implementation independence",
        "run": "bash scripts/check-reference-evaluator-independence.sh",
    },
    {
        "name": "Prove the conformance adapter dependency graph",
        "run": "bash scripts/check-adapter-graph.sh",
    },
)
WORKSPACE_DOCTEST_STEP = {
    "name": "cargo test doctests (all features, ignored included)",
    "env": {"CARGO_DOC_PACKAGES": SCOPED_DOC_PACKAGES},
    "run": "set -euo pipefail\n"
    'if [[ "${CARGO_DOC_PACKAGES}" == none ]]; then\n'
    "  echo 'No affected package has a library target; no doctest is in scope.'\n"
    "  exit 0\n"
    "fi\n"
    'read -ra packages <<<"${CARGO_DOC_PACKAGES}"\n'
    'cargo test "${packages[@]}" --all-features --locked --doc -- --include-ignored '
    "2>&1 | tee /tmp/cargo-doctest.log\n",
}
WORKSPACE_DOCTEST_SUMMARY_STEP = {
    "name": "Require no ignored test in the doctest summary",
    "env": {"CARGO_DOC_PACKAGES": SCOPED_DOC_PACKAGES},
    "run": "set -euo pipefail\n"
    'if [[ "${CARGO_DOC_PACKAGES}" != none ]]; then\n'
    "  bash scripts/assert-no-ignored-in-test-summary.sh /tmp/cargo-doctest.log\n"
    "fi\n",
}
WORKSPACE_RUSTDOC_STEP = {
    "name": "cargo doc (warnings denied)",
    "env": {
        "CARGO_INCREMENTAL": "0",
        "RUSTDOCFLAGS": "-D warnings",
        "CARGO_PACKAGES": SCOPED_PACKAGES,
    },
    "run": READ_SCOPED_PACKAGES
    + 'cargo doc "${packages[@]}" --all-features --no-deps --locked\n',
}
TEST_SHARD_STEP = {
    "name": "cargo nextest partition (all features, ignored included)",
    "env": {"SHARD": "${{ matrix.shard }}", "CARGO_PACKAGES": SCOPED_PACKAGES},
    "run": "set -euo pipefail\n"
    'log="${RUNNER_TEMP}/nextest-shard.log"\n'
    + READ_SCOPED_PACKAGES
    + "no_tests=fail\n"
    'if [[ "${CARGO_PACKAGES}" != --workspace ]]; then\n'
    "  no_tests=pass\n"
    "fi\n"
    "printf 'nextest partition: slice:%s/3\\n' \"${SHARD}\" >\"${log}\"\n"
    'cargo nextest run "${packages[@]}" --all-features --locked \\\n'
    "  --user-config-file none --ignore-default-filter \\\n"
    '  --run-ignored all --no-fail-fast --no-tests="${no_tests}" \\\n'
    '  --partition "slice:${SHARD}/3" 2>&1 | tee -a "${log}"\n',
}
CLIPPY_WORKSPACE_STEP = {
    "name": "cargo clippy (workspace lint policy, pedantic, deny warnings)",
    "env": {"CARGO_PACKAGES": SCOPED_PACKAGES},
    "run": READ_SCOPED_PACKAGES
    + 'cargo clippy "${packages[@]}" --all-features --all-targets --locked -- \\\n'
    "  -D warnings -W clippy::pedantic\n",
}
# The fuzz workspace is linted whatever the package scope, as the pre-commit
# hook lints it: a change to a crate it depends on can break it.
CLIPPY_FUZZ_STEP = {
    "name": "cargo clippy (fuzz workspace, pedantic, deny warnings)",
    "env": {"CARGO_TARGET_DIR": "target"},
    "run": "cargo clippy --manifest-path fuzz/Cargo.toml --all-targets --locked "
    "--no-deps -- -D warnings -W clippy::pedantic\n",
}
RUSTDOC_JOB_IF = stages.CORE_STAGE_IF
MAIN_PUSH_TRIGGER = {"branches": ["main"]}
PULL_REQUEST_TRIGGER = {"types": stages.QUICK_TRIGGER_TYPES}
# Every other job must be in ci-gate's needs. The two reporters publish the
# required check names for codeql and mutation-checks, which ci-gate needs.
NON_BLOCKING_JOBS = frozenset({
    "ci-gate", "codeql-required", "depgraph", "dynamic-ci", "modules-structure",
    "mutation-required",
})
PINNED_DEPENDENCIES_NEEDS = "ci_change_scope"
PINNED_DEPENDENCIES_IF = stages.PREFLIGHT_SCOPED_IF
SCHEDULE_TRIGGER = [{"cron": "41 3 * * *"}]
# A push to main alone may look for the queue test of its tree.
MAIN_PUSH_ONLY = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
MAIN_RUN_DECISION_STEPS = [
    {
        "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "if": MAIN_PUSH_ONLY,
        "continue-on-error": True,
        "with": {"fetch-depth": 1, "persist-credentials": False},
    },
    {
        "name": "Look for a merge-queue test of this tree",
        "id": "tested",
        "if": MAIN_PUSH_ONLY,
        "continue-on-error": True,
        "timeout-minutes": 3,
        "env": {"GH_TOKEN": "${{ github.token }}"},
        "run": "python3 scripts/main_run_scope.py",
    },
]
# What a push whose tree the queue tested still runs: the publishers.
TESTED_PUSH_JOBS = frozenset({
    "ci_change_scope", "coverage", "owner-bridge-windows", "owner-ctap-uhid",
    "cargo-crap", "codeql", "codeql-required", "mutation-required", "modules-structure", "depgraph", "materialize-conformance-bundles", "ci-gate",
})
# Each QEMU guest lane's job -> the scope key that puts a pull request in it.
QEMU_LANES = {
    "plugin-conformance-qemu": "plugin_conformance_qemu",
    "non-interference-qemu": "non_interference_qemu",
    "qemu-closure-evidence": "qemu_closure",
}
# Every job a draft pull request leaves out although a ready one runs it.
QUICK_SKIPPED_JOBS = frozenset({
    "coverage", "rustdoc", "reference-evaluator-release", "materialize-conformance-bundles",
    "audit", "docker-build", "world-client-wasm", "world-client-browser-parity",
    "asan-build", "asan", "cargo-crap", "codeql", "mutation-checks",
    "owner-bridge-windows", "owner-ctap-uhid",
})
# One group per main push, and the daily run apart from a manual one.
CONCURRENCY_KEY = (
    "${{ github.workflow }}-${{ github.event_name == 'push' && github.sha || github.ref }}"
    "${{ github.event_name == 'schedule' && '-schedule' || '' }}"
)
CI_WORKFLOW_POLICY_TEST_STEP = {
    "name": "Test CI workflow policy",
    "run": "python scripts/test_ci_workflow_policy.py",
}
# The preflight policy checks run as parallel jobs so each one finishes well
# inside its timeout. Every job shares the reachability, setup and result
# contract of pinned-dependencies, including its runner, checkout, pinned
# Python and hash-pinned install steps; each check runs exactly once, in the
# job listed here, in this order, with exactly this step body.
PREFLIGHT_POLICY_JOB_TIMEOUT = 10
PREFLIGHT_POLICY_RUNNER = "ubuntu-24.04"
PREFLIGHT_POLICY_JOB_KEYS = {"name", "needs", "if", "runs-on", "timeout-minutes", "steps"}
LOST_POLICY_CHECK = (
    "exactly its policy checks|must run exactly once|run the CI workflow policy test"
)
PREFLIGHT_POLICY_SETUP = [
    {
        "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "with": {"persist-credentials": False},
    },
    {
        "uses": "actions/setup-python@5fda3b95a4ea91299a34e894583c3862153e4b97",
        "with": {"python-version": "3.12.11"},
    },
    {
        "name": "Install pinned dependency checker",
        "run": "python -m pip install --require-hashes --only-binary=:all: "
        "--requirement requirements-pinned-dependencies.txt\n",
    },
]
PREFLIGHT_POLICY_SETUP_STEPS = len(PREFLIGHT_POLICY_SETUP)
PREFLIGHT_POLICY_STEPS = {
    "pinned-dependencies": (
        {
            "name": "Install the pinned Rust toolchain",
            "uses": "dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8",
            "with": {"toolchain": "1.97.1"},
        },
        {
            "name": "Check immutable Action and Docker references",
            "run": "bash scripts/check-pinned-dependencies.sh",
        },
        {
            "name": "Test pinned dependency checker",
            "run": "bash scripts/test-check-pinned-dependencies.sh",
        },
        {
            "name": "Check and test container image sources",
            "run": "python scripts/check_image_sources.py\n"
            "python scripts/test_check_image_sources.py\n",
        },
        {
            "name": "Test CI workflow policy",
            "run": "python scripts/test_ci_workflow_policy.py",
        },
        {
            "name": "Test the main run decision",
            "run": "python3 scripts/test_main_run_scope.py",
        },
        {
            "name": "Test the affected-package resolver",
            "run": "python scripts/test_affected_packages.py",
        },
        {
            "name": "Test mutation workflow policy",
            "run": "python scripts/test_mutation_workflow_policy.py",
        },
        {
            "name": "Test deploy workflow policy",
            "run": "python scripts/test_deploy_workflow_policy.py",
        },
        {
            "name": "Test the image mirror and its workflow policy",
            "run": "python scripts/test_mirror_pinned_images.py",
        },
        {
            "name": "Test ignored-test summary checker",
            "run": "python scripts/test_assert_no_ignored_in_test_summary.py",
        },
        {
            "name": "Test agent command guard",
            "run": "python scripts/test_agent_command_guard.py",
        },
        {
            "name": "Test agent edit guard",
            "run": "python scripts/test_agent_edit_guard.py",
        },
        {
            "name": "Test pinned tool installs",
            "run": "python scripts/test_install_pinned_tool.py",
        },
        {
            "name": "Test the pre-commit lockfile check",
            "run": "python scripts/test_pre_commit_lockfile.py",
        },
        {
            "name": "Check that Cargo would change neither lockfile",
            "run": 'bash scripts/check_staged_lockfiles.sh "" fuzz/',
        },
        {
            "name": "Test the release table tree check",
            "run": "python scripts/test_check_release_table_tree.py",
        },
        {
            "name": "Test that no workflow lets rustup install on its own",
            "run": "python scripts/test_rustup_auto_install_policy.py",
        },
        {
            "name": "Test provider conformance judge",
            "run": "python scripts/test_check_provider_conformance.py",
        },
        {
            "name": "Check and test the PCR1-U assembly",
            "run": (
                "python scripts/provider_conformance_report.py --check\n"
                "python scripts/test_provider_conformance_report.py\n"
                "python scripts/test_provider_records.py\n"
            ),
        },
        {
            "name": "Check ASan CI policy",
            "run": "bash scripts/check-asan-ci-policy.sh",
        },
        {
            "name": "Test ASan CI policy checker",
            "run": (
                "python scripts/test_check_asan_ci_policy.py\n"
                "python scripts/test_check_lsan_suppression_report.py\n"
            ),
        },
        {
            "name": "Check MemoryStore benchmark CI policy",
            "run": "python scripts/check_memory_store_benchmark_ci_policy.py",
        },
        {
            "name": "Test MemoryStore benchmark CI policy checker",
            "run": "python scripts/test_check_memory_store_benchmark_ci_policy.py",
        },
        {
            "name": "Check delegated isolated-test policy",
            "run": (
                "python scripts/check_isolated_test_runner_policy.py\n"
                "python scripts/test_check_isolated_test_runner_policy.py\n"
            ),
        },
        {
            "name": "Check cargo-crap CI policy",
            "run": "python scripts/check_cargo_crap_ci_policy.py",
        },
        {
            "name": "Test cargo-crap policy checkers",
            "run": (
                "python scripts/test_check_cargo_crap_ci_policy.py\n"
                "python scripts/test_check_cargo_crap_report.py\n"
                "python scripts/test_cargo_crap_test_sources.py\n"
                "python scripts/test_coverage_json_to_lcov.py\n"
            ),
        },
        {
            "name": "Check test-support feature policy",
            "run": (
                "python scripts/check_test_support_features.py\n"
                "python scripts/test_check_test_support_features.py\n"
            ),
        },
        {
            "name": "Test rust-test-policy test-code classification",
            "run": "python scripts/test_rust_test_policy.py",
        },
        {
            "name": "Test the Air-Gapped test namespace helpers",
            "run": "python scripts/test_air_gapped_seccomp_exec.py",
        },
        {
            "name": "Test the EPF1 budget measurement tool",
            "run": "python scripts/test_epf1_budget_tool.py",
        },
        {
            "name": "Test the scheduled EPF1 budget run scripts",
            "run": "python scripts/test_epf1_budgets_ci.py",
        },
        {
            "name": "Test the release parity program",
            "run": "python scripts/test_epf1_parity_tool.py",
        },
        {
            "name": "Test the release acceptance program",
            "run": "python scripts/test_epf1_acceptance_tool.py",
        },
        {
            "name": "Test the release table generator and the host facts collector",
            "run": (
                "python scripts/test_make_release_table.py\n"
                "python scripts/test_collect_host_facts.py\n"
            ),
        },
        {
            "name": "Test the release VM tools and the release build command",
            "run": (
                "python scripts/test_make_provisional_table.py\n"
                "python scripts/test_reset_trial_host.py\n"
                "python scripts/test_release_build.py\n"
            ),
        },
        {
            "name": "Check current community Plugin adapter documentation",
            "run": (
                "python scripts/check_plugin_adapter_docs.py\n"
                "python scripts/test_check_plugin_adapter_docs.py\n"
            ),
        },
        {
            "name": "Check PMF1 golden vectors match their generator",
            "run": "python scripts/generate_pmf1_golden_vectors.py --check",
        },
        {
            "name": "Check independent owner-bridge codec vectors",
            "run": (
                "python scripts/owner_bridge_vectors.py --check\n"
                "python scripts/test_owner_bridge_vectors.py\n"
            ),
        },
        {
            "name": "Check independent owner-bridge WebAuthn fixture",
            "run": "python scripts/owner_bridge_webauthn_fixtures.py --check",
        },
        {
            "name": "Test Wasmtime pin checker",
            "run": "python scripts/test_check_wasmtime_feature_pin.py",
        },
        {
            "name": "Check and test the third-party notice generator",
            "run": (
                "python scripts/third_party_notices.py check\n"
                "python scripts/test_third_party_notices.py\n"
            ),
        },
        {
            "name": "Test the web package script and units",
            "run": "python scripts/test_package_web.py",
        },
        {
            "name": "Test the Gateway package script",
            "run": "python scripts/test_package_gateway.py",
        },
        {
            "name": "Test the guides package script",
            "run": "python scripts/test_package_guides.py",
        },
        {
            "name": "Test the clean-room command-line client",
            "run": (
                'docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL \\\n'
                '  --security-opt no-new-privileges --user 65534:65534 --workdir /client \\\n'
                '  --volume "${PWD}/clients/clean-room-cli:/client:ro" \\\n'
                '  --volume "${PWD}/contracts/gateway/v1:/contract:ro" \\\n'
                '  --volume "${pythonLocation}:${pythonLocation}:ro" \\\n'
                '  --env PIGLOROS_CONTRACT=/contract --env LD_LIBRARY_PATH="${pythonLocation}/lib" \\\n'
                '  ghcr.io/arceushui/pigloros/base/ubuntu@sha256:224a1869083a311ef3f13648a154ba79832fbef6364d31493642ca03082da254 \\\n'
                '  "${pythonLocation}/bin/python3" -I -B -m unittest\n'
            ),
        },
    ),
    "source-policies": (
        {
            "name": "Check counterfactual adapter seal policy",
            "run": (
                "python scripts/check_counterfactual_adapter_seal.py\n"
                "python scripts/test_check_counterfactual_adapter_seal.py\n"
            ),
        },
        {
            "name": "Check authority trust-root seal policy",
            "run": (
                "python scripts/check_authority_trust_root_seal.py\n"
                "python scripts/test_check_authority_trust_root_seal.py\n"
            ),
        },
        {
            "name": "Check trusted-clock port implementation policy",
            "run": (
                "python scripts/check_trusted_clock_port_impls.py\n"
                "python scripts/test_check_trusted_clock_port_impls.py\n"
            ),
        },
        {
            "name": "Check Plugin trust registry confinement policy",
            "run": (
                "python scripts/check_plugin_trust_registry_impls.py\n"
                "python scripts/test_check_plugin_trust_registry_impls.py\n"
            ),
        },
        {
            "name": "Check composition fallback registry confinement policy",
            "run": (
                "python scripts/check_composition_fallback_registry_impls.py\n"
                "python scripts/test_check_composition_fallback_registry_impls.py\n"
            ),
        },
        {
            "name": "Check fixture evaluation instant and admission host confinement policy",
            "run": (
                "python scripts/check_fixture_instant_confinement.py\n"
                "python scripts/test_check_fixture_instant_confinement.py\n"
            ),
        },
        {
            "name": "Check hand-built credential feature policy",
            "run": (
                "python scripts/check_hand_built_credentials_feature.py\n"
                "python scripts/test_check_hand_built_credentials_feature.py\n"
            ),
        },
        {
            "name": "Check resident key crate dependency policy",
            "run": (
                "python scripts/check_resident_keys_dependencies.py\n"
                "python scripts/test_check_resident_keys_dependencies.py\n"
            ),
        },
        {
            "name": "Check Gateway host-call confinement policy",
            "run": (
                "python scripts/check_gateway_host_calls.py\n"
                "python scripts/test_check_gateway_host_calls.py\n"
            ),
        },
        {
            "name": "Check that a test program runs every test file",
            "run": (
                "python scripts/check_test_suites.py\n"
                "python scripts/test_check_test_suites.py\n"
            ),
        },
    ),
    "owner-bridge-policies": (
        {
            "name": "Check owner-bridge Windows unsafe policy",
            "run": (
                "python scripts/check_owner_bridge_unsafe_policy.py\n"
                "python scripts/test_check_owner_bridge_unsafe_policy.py\n"
            ),
        },
        {
            "name": "Check owner-bridge encryptor-lock dependency pin",
            "run": (
                "python scripts/check_owner_bridge_lock.py\n"
                "python scripts/test_check_owner_bridge_lock.py\n"
            ),
        },
        {
            "name": "Check subject-encryption activation boundary",
            "run": (
                "python scripts/check_subject_encryption_activation.py\n"
                "python scripts/test_check_subject_encryption_activation.py\n"
            ),
        },
        {
            "name": "Test Windows shim coverage exclusions",
            "run": "python scripts/test_owner_bridge_windows_cov_ignore.py",
        },
    ),
}
EXPECTED_EXCLUDES = {
    "!**/*.md",
    "!**/*.mdx",
    "!**/*.adoc",
    "!**/*.rst",
    "!.agents/**",
    "!docs/**",
}
# Every path the native Windows owner lane builds, lints, tests or executes,
# plus the gates that consume its evidence. Keep this a subset check: the
# filter may grow, it must never lose one of these.
REQUIRED_OWNER_WINDOWS_PATTERNS = (
    "crates/pos-owner-bridge-windows/**",
    "crates/pos-owner-bridge/**",
    "crates/pos-owner-bridge-codec/**",
    "apps/piglor-owner/**",
    "crates/pos-crypto/**",
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/**",
    ".config/**",
    "clippy.toml",
    ".clippy.toml",
    "rustfmt.toml",
    ".rustfmt.toml",
    "covgate.toml",
    ".gitattributes",
    "fixtures/owner-bridge/**",
    ".github/workflows/owner-bridge-windows.yml",
    ".github/workflows/ci.yml",
    ".github/rust-scope.yml",
    "scripts/*owner*",
    "scripts/*cargo_crap*",
)
OWNER_WINDOWS_LANE_IF = (
    "${{ !cancelled() && needs.ci_change_scope.result == 'success' && "
    "(needs.ledger-windows.result == 'success' || "
    "(needs.ci_change_scope.outputs.tested == 'true' && "
    "needs.ledger-windows.result == 'skipped')) && "
    "needs.ci_change_scope.outputs.rust == 'true' && "
    "needs.ci_change_scope.outputs.owner_windows == 'true' && "
    + stages.NOT_QUICK + " }}"
)
OWNER_WINDOWS_SCOPE_STEP = {
    "name": "Resolve the Windows-owner scope",
    "id": "owner_windows",
    "env": {
        "DETECTED": "${{ github.event_name == 'pull_request' && "
        "steps.scope.outcome == 'success' && steps.scope.outputs.owner_windows || '' }}",
        "CHANGED_FILES": "${{ github.event.pull_request.changed_files }}",
        "PULL_NUMBER": "${{ github.event.pull_request.number }}",
        "GH_TOKEN": "${{ github.token }}",
    },
    "run": (
        'scope=true\n'
        'if [[ "${DETECTED}" = false ]]; then\n'
        '  if [[ ! "${CHANGED_FILES}" =~ ^[0-9]+$ ]] || (( 10#${CHANGED_FILES} >= 3000 )); then\n'
        "    echo '::warning::The changed-file list may be truncated; running the Windows owner lane.'\n"
        '  elif [[ ! "${PULL_NUMBER}" =~ ^[0-9]+$ ]]; then\n'
        "    echo '::warning::The pull request number is unavailable; running the Windows owner lane.'\n"
        '  elif ! renamed="$(gh api --method GET --paginate -f per_page=100 \\\n'
        '    "repos/${GITHUB_REPOSITORY}/pulls/${PULL_NUMBER}/files" \\\n'
        '    --jq \'.[] | select(.status == "renamed") | .filename\')"; then\n'
        "    echo '::warning::Renamed files could not be listed; running the Windows owner lane.'\n"
        '  elif [[ -n "${renamed}" ]]; then\n'
        "    echo 'A renamed file may move a lane input; running the Windows owner lane.'\n"
        '  else\n'
        '    scope=false\n'
        '  fi\n'
        'fi\n'
        'printf \'owner_windows=%s\\n\' "${scope}" >> "$GITHUB_OUTPUT"\n'
    ),
}
QEMU_SCOPE_STEP = {
    "name": "Resolve the QEMU guest lane scopes",
    "id": "qemu_scope",
    "env": {
        **{
            name: "${{ github.event_name == 'pull_request' && steps.scope.outcome == 'success' && "
                  f"steps.scope.outputs.{key} || '' }}}}"
            for name, key in (
                ("PLUGIN_CONFORMANCE", "plugin_conformance_qemu"),
                ("NON_INTERFERENCE", "non_interference_qemu"),
                ("CLOSURE", "qemu_closure"),
            )
        },
        "CHANGED_FILES": "${{ github.event.pull_request.changed_files }}",
    },
    "run": (
        'may_skip=false\n'
        'if [[ "${PLUGIN_CONFORMANCE}" = false || "${NON_INTERFERENCE}" = false || "${CLOSURE}" = false ]]; then\n'
        '  if [[ ! "${CHANGED_FILES}" =~ ^[0-9]+$ ]] || (( 10#${CHANGED_FILES} >= 3000 )); then\n'
        "    echo '::warning::The changed-file list may be truncated; running every QEMU guest lane.'\n"
        '  else\n'
        '    may_skip=true\n'
        '  fi\n'
        'fi\n'
        'resolve() {\n'
        '  local scope=true\n'
        '  if [[ "${may_skip}" = true && "$2" = false ]]; then scope=false; fi\n'
        '  printf \'%s=%s\\n\' "$1" "${scope}" >> "$GITHUB_OUTPUT"\n'
        '}\n'
        'resolve plugin_conformance_qemu "${PLUGIN_CONFORMANCE}"\n'
        'resolve non_interference_qemu "${NON_INTERFERENCE}"\n'
        'resolve qemu_closure "${CLOSURE}"\n'
    ),
}
RUST_PACKAGES_SCOPE_STEP = {
    "name": "Resolve the affected Rust packages",
    "id": "rust_packages",
    "env": {
        "EVENT_NAME": "${{ github.event_name }}",
        "DETECTED": "${{ github.event_name == 'pull_request' && steps.scope.outcome == 'success' && steps.scope.outputs.rust || '' }}",
        "HEAD_REF": "${{ github.head_ref }}",
        "CHANGED_FILES": "${{ github.event.pull_request.changed_files }}",
        "PULL_NUMBER": "${{ github.event.pull_request.number }}",
        "GH_TOKEN": "${{ github.token }}",
    },
    "run": (
        'packages=--workspace\n'
        'doc_packages=--workspace\n'
        "selection='^(--workspace|-p [A-Za-z0-9_-]+( -p [A-Za-z0-9_-]+)*)$'\n"
        'listing="${RUNNER_TEMP}/pull-request-files.jsonl"\n'
        'if [[ "${EVENT_NAME}" != pull_request || "${DETECTED}" != true ]]; then\n'
        "  echo 'Not a scoped pull request; running the whole workspace.'\n"
        'elif [[ "${HEAD_REF}" == trunk-merge/* ]]; then\n'
        "  echo 'Merge-queue test pull request; running the whole workspace.'\n"
        'elif [[ ! "${CHANGED_FILES}" =~ ^[0-9]+$ ]] || (( 10#${CHANGED_FILES} >= 3000 )); then\n'
        "  echo '::warning::The changed-file list may be truncated; running the whole workspace.'\n"
        'elif [[ ! "${PULL_NUMBER}" =~ ^[0-9]+$ ]]; then\n'
        "  echo '::warning::The pull request number is unavailable; running the whole workspace.'\n"
        'elif ! gh api --method GET --paginate -f per_page=100 \\\n'
        '  "repos/${GITHUB_REPOSITORY}/pulls/${PULL_NUMBER}/files" \\\n'
        '  --jq \'.[] | {filename, previous_filename}\' >"${listing}"; then\n'
        "  echo '::warning::Changed files could not be listed; running the whole workspace.'\n"
        'elif ! resolved="$(python3 scripts/affected_packages.py \\\n'
        '  --expected-files "$((10#${CHANGED_FILES}))" "${listing}")"; then\n'
        "  echo '::warning::The affected packages could not be resolved; running the whole workspace.'\n"
        'else\n'
        '  mapfile -t lines <<<"${resolved}"\n'
        '  candidate="${lines[0]-}"\n'
        '  candidate="${candidate#rust_packages=}"\n'
        '  doc_candidate="${lines[1]-}"\n'
        '  doc_candidate="${doc_candidate#rust_doc_packages=}"\n'
        '  if (( ${#lines[@]} == 2 )) \\\n'
        '    && [[ "${lines[0]-}" == rust_packages=* && "${lines[1]-}" == rust_doc_packages=* ]] \\\n'
        '    && [[ "${candidate}" =~ ${selection} ]] \\\n'
        '    && [[ "${doc_candidate}" == none || "${doc_candidate}" =~ ${selection} ]] \\\n'
        '    && [[ "${candidate}" != --workspace || "${doc_candidate}" == --workspace ]]; then\n'
        '    packages="${candidate}"\n'
        '    doc_packages="${doc_candidate}"\n'
        '  else\n'
        "    echo '::warning::The affected-package output is malformed; running the whole workspace.'\n"
        '  fi\n'
        'fi\n'
        'printf \'Rust packages: %s\\nDoctest packages: %s\\n\' "${packages}" "${doc_packages}"\n'
        'printf \'rust_packages=%s\\n\' "${packages}" >> "$GITHUB_OUTPUT"\n'
        'printf \'rust_doc_packages=%s\\n\' "${doc_packages}" >> "$GITHUB_OUTPUT"\n'
        'if [[ " ${packages} " == *" -p pos-conformance "* || "${packages}" == --workspace ]]; then\n'
        '  printf \'conformance=true\\n\' >> "$GITHUB_OUTPUT"\n'
        'else\n'
        '  printf \'conformance=false\\n\' >> "$GITHUB_OUTPUT"\n'
        'fi\n'
    ),
}
RUST_PACKAGES_OUTPUTS = {
    "rust_packages": "${{ steps.rust_packages.outputs.rust_packages }}",
    "rust_doc_packages": "${{ steps.rust_packages.outputs.rust_doc_packages }}",
    "conformance": "${{ steps.rust_packages.outputs.conformance }}",
}
CORE_JOB_NEEDS = stages.PREFLIGHT_STAGE_NEEDS
CORE_JOB_IF = stages.PREFLIGHT_STAGE_IF


def assert_core_sdk_headroom(workflow: dict) -> None:
    """Protect the two workers observed exhausting disk during compilation."""
    for job_name, expected in (
        ("test-shard", EXPECTED_SDK_HEADROOM_WHEN_SHORT_STEP),
        ("coverage", EXPECTED_SDK_HEADROOM_STEP),
    ):
        steps = workflow["jobs"][job_name]["steps"]
        if (
            len(steps) < 2
            or steps[0].get("uses")
            != "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
            or steps[1] != expected
            or sum(step.get("name") == expected["name"] for step in steps) != 1
        ):
            raise AssertionError(
                f"{job_name} must reclaim bounded SDK headroom immediately after checkout"
            )
        if (
            steps[-1] != EXPECTED_DISK_REPORT_STEP
            or sum(step == EXPECTED_DISK_REPORT_STEP for step in steps) != 1
        ):
            raise AssertionError(f"{job_name} must end by reporting free disk space")


def load_patterns(key: str = "rust") -> list[str]:
    with FILTER_PATH.open(encoding="utf-8") as stream:
        filters = yaml.load(stream, Loader=UniqueKeys)
    if not isinstance(filters, dict) or not isinstance(filters.get(key), list):
        raise AssertionError(f"rust-scope.yml must define a {key} pattern list")
    patterns = filters[key]
    if not all(isinstance(pattern, str) for pattern in patterns):
        raise AssertionError("rust-scope.yml patterns must be strings")
    return patterns


def assert_owner_windows_filter(patterns: list[str]) -> None:
    """The owner filter is positive-only and keeps every lane input."""
    if any(pattern.startswith("!") for pattern in patterns):
        raise AssertionError("owner_windows must not exclude paths")
    missing = [pattern for pattern in REQUIRED_OWNER_WINDOWS_PATTERNS if pattern not in patterns]
    if missing:
        raise AssertionError(f"owner_windows lost required lane inputs: {missing}")


def picomatch_regex(pattern: str) -> re.Pattern[str]:
    """Translate the picomatch subset paths-filter uses (with ``dot: true``).

    ``*`` and ``?`` stay within one path segment; a whole ``**`` segment spans
    zero or more segments. Brace, extglob and class syntax is rejected so a
    filter cannot silently rely on a construct this model does not reproduce.
    """
    if any(character in pattern for character in "{}[]()+@") or pattern.startswith("!"):
        raise AssertionError(f"unsupported scope pattern: {pattern}")
    segments = pattern.split("/")
    regex = ""
    for index, segment in enumerate(segments):
        last = index == len(segments) - 1
        if segment == "**":
            regex += ".*" if last else "(?:[^/]+/)*"
            continue
        if "**" in segment:
            raise AssertionError(f"unsupported scope pattern: {pattern}")
        regex += "".join(
            "[^/]*" if character == "*" else "[^/]" if character == "?" else re.escape(character)
            for character in segment
        )
        if not last:
            regex += "/"
    return re.compile(regex)


def picomatch(path: str, pattern: str) -> bool:
    return picomatch_regex(pattern).fullmatch(path) is not None


def scope_matches(path: str, patterns: list[str]) -> bool:
    """paths-filter's ``some-with-excludes``: any include and no exclude."""
    includes = [pattern for pattern in patterns if not pattern.startswith("!")]
    excludes = [pattern[1:] for pattern in patterns if pattern.startswith("!")]
    return (any(picomatch(path, pattern) for pattern in includes)
            and not any(picomatch(path, pattern) for pattern in excludes))


def owner_windows_lane_required(paths: list[str], patterns: list[str]) -> bool:
    return any(scope_matches(path, patterns) for path in paths)


def load_workflow(workflow_path: pathlib.Path) -> dict:
    with workflow_path.open(encoding="utf-8") as stream:
        workflow = yaml.load(stream, Loader=UniqueKeys)
    if not isinstance(workflow, dict):
        raise AssertionError(f"{workflow_path} must contain a mapping")
    return workflow


def workflow_triggers(workflow: dict) -> dict:
    """Return the top-level event mapping across PyYAML's YAML 1.1 key forms."""
    triggers = workflow.get("on")
    if triggers is None:
        triggers = workflow.get(True)
    if not isinstance(triggers, dict):
        raise AssertionError("ci.yml must define an event mapping")
    return triggers


def assert_core_jobs_run_on_main_push(workflow: dict) -> None:
    """Require the core Rust gates to remain reachable after a trusted main push."""
    for job_name in CORE_JOB_NAMES:
        job = workflow["jobs"].get(job_name)
        if not isinstance(job, dict):
            raise AssertionError(f"missing core Rust job: {job_name}")
        if job.get("needs") != CORE_JOB_NEEDS:
            raise AssertionError(f"{job_name} must wait for successful preflight")
        if job.get("if") != (stages.COVERAGE_IF if job_name == "coverage" else CORE_JOB_IF):
            raise AssertionError(f"{job_name} must remain reachable on a main push")


def assert_main_push_prerequisites(workflow: dict) -> None:
    """Keep the scope and preflight path available to every main push."""
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        raise AssertionError("ci.yml must define a jobs mapping")

    scope = jobs.get("ci_change_scope")
    if not isinstance(scope, dict):
        raise AssertionError("ci.yml must define ci_change_scope")
    if "needs" in scope:
        raise AssertionError("ci_change_scope must have no prerequisites")
    if "if" in scope:
        raise AssertionError("ci_change_scope must remain unconditional")

    for policy_name in PREFLIGHT_POLICY_STEPS:
        policy_job = jobs.get(policy_name)
        if not isinstance(policy_job, dict):
            raise AssertionError(f"ci.yml must define {policy_name}")
        if policy_job.get("needs") != PINNED_DEPENDENCIES_NEEDS:
            raise AssertionError(f"{policy_name} must wait for ci_change_scope")
        if policy_job.get("if") != PINNED_DEPENDENCIES_IF:
            raise AssertionError(f"{policy_name} must remain reachable on a main push")
    pinned_steps = jobs["pinned-dependencies"].get("steps")
    if (
        not isinstance(pinned_steps, list)
        or CI_WORKFLOW_POLICY_TEST_STEP not in pinned_steps
    ):
        raise AssertionError("pinned-dependencies must run the CI workflow policy test")

    assert_ci_gate_contract(workflow)


def assert_preflight_policy_split(workflow: dict) -> None:
    """Each preflight policy job keeps its checks, setup and gate result."""
    assert_main_push_prerequisites(workflow)
    jobs = workflow["jobs"]
    for policy_name, expected_steps in PREFLIGHT_POLICY_STEPS.items():
        expected_names = tuple(step["name"] for step in expected_steps)
        job = jobs[policy_name]
        if job.get("name") != policy_name:
            raise AssertionError(f"{policy_name} must keep its check name")
        if job.get("runs-on") != PREFLIGHT_POLICY_RUNNER:
            raise AssertionError(f"{policy_name} must keep its pinned runner")
        if (job.get("timeout-minutes") != PREFLIGHT_POLICY_JOB_TIMEOUT
                or "continue-on-error" in job):
            raise AssertionError(f"{policy_name} must keep its blocking 10-minute limit")
        steps = job.get("steps", [])
        if steps[:PREFLIGHT_POLICY_SETUP_STEPS] != PREFLIGHT_POLICY_SETUP:
            raise AssertionError(f"{policy_name} must use the shared pinned Python setup")
        checks = steps[PREFLIGHT_POLICY_SETUP_STEPS:]
        if tuple(step.get("name") for step in checks) != expected_names:
            raise AssertionError(f"{policy_name} must run exactly its policy checks")
        if any("if" in step or "continue-on-error" in step for step in steps):
            raise AssertionError(f"{policy_name} steps must remain unconditional and blocking")
        if tuple(checks) != expected_steps:
            raise AssertionError(f"{policy_name} must run its pinned policy step bodies")
        if set(job) != PREFLIGHT_POLICY_JOB_KEYS:
            raise AssertionError(f"{policy_name} must keep exactly its reviewed job keys")
        for name in expected_names:
            owners = [
                owner
                for owner, candidate in jobs.items()
                for step in candidate.get("steps", [])
                if step.get("name") == name
            ]
            if owners != [policy_name]:
                raise AssertionError(f"{name} must run exactly once, in {policy_name}")


def _rust_cache_steps(job: dict) -> list[dict]:
    return [
        step
        for step in job.get("steps", [])
        if isinstance(step, dict)
        and isinstance(step.get("uses"), str)
        and step["uses"].startswith("Swatinem/rust-cache@")
    ]


def assert_core_rust_cache_contract(workflow: dict) -> None:
    """Require the trusted writer and PR restore paths for core Rust caches."""
    triggers = workflow_triggers(workflow)
    if triggers.get("pull_request") != PULL_REQUEST_TRIGGER:
        raise AssertionError("ci.yml must retain an unfiltered pull_request trigger for cache restores")

    push = triggers.get("push")
    if push != MAIN_PUSH_TRIGGER:
        raise AssertionError("ci.yml must retain a main push trigger for trusted cache writers")

    assert_main_push_prerequisites(workflow)
    assert_core_jobs_run_on_main_push(workflow)
    for job_name, (shared_key, expected_save_if) in CORE_CACHE_KEYS.items():
        cache_steps = _rust_cache_steps(workflow["jobs"][job_name])
        if len(cache_steps) != 1:
            raise AssertionError(f"{job_name} must contain exactly one Rust cache step")
        cache_step = cache_steps[0]
        if cache_step["uses"] != RUST_CACHE_ACTION:
            raise AssertionError(f"{job_name} must use the pinned Rust cache action")
        if cache_step.get("with") != {
            "shared-key": shared_key,
            "save-if": expected_save_if,
        }:
            raise AssertionError(
                f"{job_name} cache must use its pinned shared-key and trusted-main/restore-only policy"
            )
        if "if" in cache_step:
            raise AssertionError(f"{job_name} cache must remain reachable on pull requests")


def is_saving_cache_step(step: dict) -> bool:
    return (
        str(step.get("uses", "")).startswith("Swatinem/rust-cache@")
        and step.get("with", {}).get("save-if") != RESTORE_ONLY_SAVE_IF
    )


def is_clean_target_step(step: dict) -> bool:
    return step.get("name") == CLEAN_TARGET_STEP["name"] or step.get("run") == CLEAN_TARGET_STEP["run"]


def saving_cache_jobs(workflow: dict) -> list[tuple[str, int]]:
    """Return (job name, step index) of every Rust cache step that may save."""
    return [
        (job_name, index)
        for job_name, job in workflow["jobs"].items()
        for index, step in enumerate(job.get("steps", []))
        if is_saving_cache_step(step)
    ]


def assert_saved_cache_entries_start_clean(workflow: dict) -> None:
    for job_name, index in saving_cache_jobs(workflow):
        job = workflow["jobs"][job_name]
        steps = job["steps"]
        if job_name == INEXACT_RESTORE_JOB:
            continue
        target_directories = {
            scope.get("env", {}).get("CARGO_TARGET_DIR", "target")
            for scope in (workflow, job, *steps)
        }
        if (
            steps[index].get("id") != "rust-cache"
            or set(steps[index].get("with", {})) != {"shared-key", "save-if"}
            or target_directories != {"target"}
        ):
            raise AssertionError(f"{job_name} must cache the default target directory under the id rust-cache")
    for job_name, job in workflow["jobs"].items():
        steps = job.get("steps", [])
        slots = [
            index + 1 for index, step in enumerate(steps)
            if job_name != INEXACT_RESTORE_JOB and is_saving_cache_step(step)
        ]
        found = [index for index, step in enumerate(steps) if is_clean_target_step(step)]
        if found == slots and all(steps[slot] == CLEAN_TARGET_STEP for slot in slots):
            continue
        if job_name == INEXACT_RESTORE_JOB:
            raise AssertionError(f"{job_name} must keep its inexact restore on main")
        if not slots:
            raise AssertionError(f"{job_name} must not empty target without a saving cache")
        raise AssertionError(f"{job_name} must drop an inexact restore on main right after it, and only there")


def assert_cache_entries_without_debug_info(workflow: dict) -> None:
    for job_name in NO_DEBUG_INFO_JOBS:
        job = workflow["jobs"][job_name]
        if job.get("env") != NO_DEBUG_INFO_ENV or any(
            name.startswith("CARGO_PROFILE_")
            for step in job["steps"]
            for name in step.get("env", {})
        ):
            raise AssertionError(f"{job_name} must build without debug info, as its cache entry is keyed")


def assert_report_restore_only_rust_cache_contract(workflow: dict) -> None:
    """Require main-only reporting jobs to restore existing core caches without writing."""
    for job_name, shared_key in REPORT_RESTORE_ONLY_CACHE_KEYS.items():
        cache_steps = _rust_cache_steps(workflow["jobs"][job_name])
        if len(cache_steps) != 1 or cache_steps[0] != {
            "uses": RUST_CACHE_ACTION,
            "with": {"shared-key": shared_key, "save-if": RESTORE_ONLY_SAVE_IF},
        }:
            raise AssertionError(
                f"{job_name} cache must restore {shared_key} with save-if: 'false'"
            )


TEST_SHARDS_NEEDS = ["test-shard"]
TEST_SHARDS_IF = "${{ !cancelled() && needs.test-shard.result == 'success' }}"
TEST_SHARD_COUNT = 3


def step_runs(job: dict) -> str:
    return "\n".join(str(step.get("run", "")) for step in job.get("steps", []))


def assert_test_shards_gate(workflow: dict) -> None:
    """Require the shard aggregate to run only on all-shard success and block ci-gate."""
    jobs = workflow["jobs"]
    aggregate = jobs.get("test-shards")
    if not isinstance(aggregate, dict):
        raise AssertionError("ci.yml must define the test-shards aggregate")
    if aggregate.get("needs") != TEST_SHARDS_NEEDS:
        raise AssertionError("test-shards must wait for every test shard")
    if aggregate.get("if") != TEST_SHARDS_IF:
        raise AssertionError("test-shards must run only after every shard succeeded")
    shard = jobs.get("test-shard", {})
    strategy = shard.get("strategy", {})
    expected = list(range(1, TEST_SHARD_COUNT + 1))
    if strategy.get("matrix", {}).get("shard") != expected:
        raise AssertionError(f"test-shard matrix must be shards {expected}")
    if strategy.get("fail-fast") is not False:
        raise AssertionError("test-shard must not cancel sibling shards on failure")
    count = str(TEST_SHARD_COUNT)
    shard_runs = step_runs(shard)
    aggregate_runs = step_runs(aggregate)
    for fragment, runs in (
        (f'--partition "slice:${{SHARD}}/{count}"', shard_runs),
        (f"nextest partition: slice:%s/{count}", shard_runs),
        (f"for shard in {' '.join(map(str, expected))}; do", aggregate_runs),
        (f"slice:${{shard}}/{count}", aggregate_runs),
        (f"--partitioned={count}", aggregate_runs),
    ):
        if fragment not in runs:
            raise AssertionError(f"shard count must agree everywhere: missing {fragment}")
    if "test-shards" not in jobs["ci-gate"]["needs"]:
        raise AssertionError("ci-gate must wait for test-shards")


def assert_no_build_cache(workflow: dict) -> None:
    """Keep caches that are evicted unread out of the shared repository budget."""
    for job_name, job in workflow["jobs"].items():
        for step in job.get("steps", []):
            if str(step.get("uses", "")).startswith(BUILD_CACHE_ACTIONS):
                raise AssertionError(f"{job_name} must not restore or save a build cache")


def assert_pull_requests_never_write_caches(workflow: dict) -> None:
    """Keep every cache write on main so pull requests cannot evict main's caches.

    The repository cache budget is shared; per-PR writes previously pushed it
    past the limit and evicted the trusted main caches every PR restores.
    """
    for job_name, job in workflow["jobs"].items():
        for step in job.get("steps", []):
            uses = step.get("uses", "") if isinstance(step, dict) else ""
            if uses.startswith("Swatinem/rust-cache@"):
                if step.get("with", {}).get("save-if") not in ALLOWED_NON_PR_SAVE_IFS:
                    raise AssertionError(
                        f"{job_name} Rust cache must save only from main or be restore-only"
                    )
            if uses.startswith("docker/build-push-action@"):
                cache_to = step.get("with", {}).get("cache-to")
                if cache_to is not None and cache_to != TRUSTED_MAIN_DOCKER_CACHE_TO:
                    raise AssertionError(f"{job_name} Docker cache must save only from main")


def assert_workspace_coverage_floor_contract(
    workflow: dict,
    checker_source: str | None = None,
) -> None:
    coverage = workflow["jobs"]["coverage"]
    if "continue-on-error" in coverage or "defaults" in coverage:
        raise AssertionError("coverage job must remain blocking without shell overrides")
    if coverage.get("env") != COVERAGE_JOB_ENV:
        raise AssertionError("coverage job env must keep its reviewed instrumentation settings")
    steps = coverage["steps"]
    generate_matches = [
        (idx, step)
        for idx, step in enumerate(steps)
        if isinstance(step, dict) and step.get("name") == COVERAGE_GENERATE_STEP["name"]
    ]
    if len(generate_matches) != 1 or generate_matches[0][1] != COVERAGE_GENERATE_STEP:
        raise AssertionError("coverage must generate coverage.json from the complete nextest run")
    floor_matches = [
        (idx, step)
        for idx, step in enumerate(steps)
        if isinstance(step, dict) and step.get("name") == COVERAGE_FLOOR_STEP["name"]
    ]
    if len(floor_matches) != 1 or floor_matches[0][1] != COVERAGE_FLOOR_STEP:
        raise AssertionError(
            "coverage must enforce the 99% line and region floors from coverage.json"
        )
    generate_idx = generate_matches[0][0]
    floor_idx = floor_matches[0][0]
    export_idx = next(
        (idx for idx, step in enumerate(steps)
         if isinstance(step, dict) and step.get("name") == "Export LCOV for cargo-crap"),
        None,
    )
    upload_idx = next(
        (idx for idx, step in enumerate(steps)
         if isinstance(step, dict) and step.get("name") == "Upload LCOV for cargo-crap"),
        None,
    )
    if (
        export_idx is None
        or upload_idx is None
        or not (generate_idx < floor_idx < export_idx < upload_idx)
    ):
        raise AssertionError(
            "coverage floor check must run after generating coverage.json and before LCOV upload"
        )
    between = steps[generate_idx + 1 : floor_idx]
    if (
        len(between) != 2
        or between[0] != COVERAGE_CHANGED_CODE_STEP
        or not isinstance(between[1], dict)
        or set(between[1].keys()) != {"name", "uses", "with"}
        or between[1].get("name") != "Upload coverage JSON for region diagnosis"
        or not re.fullmatch(
            r"actions/upload-artifact@[0-9a-f]{40}",
            str(between[1].get("uses", "")),
        )
        or between[1].get("with") != COVERAGE_UPLOAD_JSON_WITH
    ):
        raise AssertionError(
            "only read-only changed-code gate and artifact upload may run between generating coverage.json and enforcing the floor"
        )
    source = (
        (ROOT / "scripts/check_workspace_coverage_floor.py").read_text(encoding="utf-8")
        if checker_source is None
        else checker_source
    )
    if hashlib.sha256(source.encode("utf-8")).hexdigest() != COVERAGE_FLOOR_CHECKER_SHA256:
        raise AssertionError(
            "workspace coverage floor checker differs from its reviewed program"
        )


STANDARD_STAGE_RUNNER_CAP = 6
CARGO_CRAP_CONSUMERS = ["ci-gate", "depgraph", "modules-structure"]
# Heavy jobs released by the complete core set. Browser parity follows WASM packaging on
# the same budget. cargo-crap starts earlier, from coverage, and compiles
# nothing (pinned binary, cargo metadata and LCOV parsing in a 10-minute budget,
# plus a bounded idle wait for main's trusted baseline), and ci-gate is a
# lightweight fan-in.
STANDARD_STAGE_JOBS = frozenset(
    {
        "rustdoc",
        "reference-evaluator-release",
        "materialize-conformance-bundles",
        "audit",
        "docker-build",
        "world-client-wasm",
    }
)


def job_needs(job: dict) -> list[str]:
    needs = job.get("needs", [])
    return [needs] if isinstance(needs, str) else list(needs)


def released_by(job: dict, stage: str) -> bool:
    """A job waits for a stage when it needs every one of the stage's jobs."""
    return set(stages.STAGE_NEEDS[stage]).issubset(job_needs(job))


def assert_standard_stage_runner_cap(workflow: dict) -> None:
    """Keep the normal stage within its documented concurrent-runner cap."""
    jobs = workflow["jobs"]
    started = {
        name
        for name, job in jobs.items()
        if released_by(job, "core")
        and not released_by(job, "standard")
    }
    crap = jobs.get("cargo-crap", {})
    if (
        "strategy" in crap
        or crap.get("timeout-minutes") != 70
        or released_by(crap, "core")
        or "coverage" not in job_needs(crap)
    ):
        raise AssertionError("cargo-crap must stay one lightweight runner released by coverage")
    if sorted(name for name, job in jobs.items() if "cargo-crap" in job_needs(job)) != CARGO_CRAP_CONSUMERS:
        raise AssertionError("only ci-gate and the main-only reports may wait for cargo-crap")
    if started != STANDARD_STAGE_JOBS:
        raise AssertionError("standard stage must start exactly the counted jobs")
    if len(started) > STANDARD_STAGE_RUNNER_CAP:
        raise AssertionError("standard stage must start at most six runners")
    for name in sorted(started):
        if "strategy" in jobs[name]:
            raise AssertionError(f"standard stage job {name} must use one runner")
# ── Stage prerequisites without gate hops ───────────────────────────────────
# Every later stage needs the earlier stages' jobs directly and repeats their
# pass rule as its condition. The reference below states the same wiring with
# one pseudo dependency per stage: the consumer must start in exactly the
# circumstances in which ci-gate's own script passes that stage's jobs and the
# reference's remaining terms hold.
IN_SCOPE = (
    "(needs.ci_change_scope.outputs.rust == 'true' || "
    "github.event_name != 'pull_request')"
)
NOT_TESTED = "needs.ci_change_scope.outputs.tested != 'true'"
_PREFLIGHT_HOP = (
    ["ci_change_scope", "preflight-stage"],
    "${{ !cancelled() && " + NOT_TESTED + " && needs.preflight-stage.result == 'success' && " + IN_SCOPE + " }}",
)
_CORE_HOP = (
    ["ci_change_scope", "core-stage"],
    "${{ !cancelled() && " + NOT_TESTED + " && needs.ci_change_scope.result == 'success' && "
    "needs.core-stage.result == 'success' && " + IN_SCOPE + " }}",
)
STAGE_REFERENCE = {
    **dict.fromkeys(
        ("fmt", "feature-matrix", "test", "test-shard", "clippy", "static-launcher",
         "credential-custody"),
        _PREFLIGHT_HOP,
    ),
    **dict.fromkeys(
        ("rustdoc", "reference-evaluator-release", "audit", "world-client-wasm"),
        _CORE_HOP,
    ),
    "materialize-conformance-bundles": (
        ["ci_change_scope", "conformance-fixtures", "core-stage"],
        "${{ !cancelled() && needs.ci_change_scope.result == 'success' && "
        "(needs.ci_change_scope.outputs.tested == 'true' || "
        "(needs.conformance-fixtures.result == 'success' && "
        "needs.core-stage.result == 'success' && " + IN_SCOPE + ")) }}",
    ),
    "docker-build": (
        ["ci_change_scope", "core-stage", "third-party-notices"],
        "${{ !cancelled() && " + NOT_TESTED + " && needs.ci_change_scope.result == 'success' && "
        "needs.core-stage.result == 'success' && "
        "needs.third-party-notices.result == 'success' && " + IN_SCOPE + " }}",
    ),
    "coverage": (
        ["ci_change_scope", "preflight-stage"],
        "${{ !cancelled() && needs.ci_change_scope.result == 'success' && "
        + stages.NOT_QUICK + " && "
        "(needs.ci_change_scope.outputs.tested == 'true' || "
        "(needs.preflight-stage.result == 'success' && " + IN_SCOPE + ")) }}",
    ),
    "codeql": (
        ["ci_change_scope", "preflight-stage"],
        "${{ !cancelled() && needs.ci_change_scope.result == 'success' && "
        + stages.NOT_QUICK + " && "
        "(needs.ci_change_scope.outputs.tested == 'true' || "
        "needs.preflight-stage.result == 'success' || "
        "needs.ci_change_scope.outputs.rust == 'false') }}",
    ),
    # No status function: GitHub adds an implicit success() of every need.
    "mutation-checks": (
        ["ci_change_scope", "preflight-stage"],
        "${{ " + NOT_TESTED + " && " + stages.NOT_QUICK + " && github.event_name == 'pull_request' && "
        "needs.ci_change_scope.outputs.rust == 'true' }}",
    ),
    "asan-build": (
        ["ci_change_scope", "preflight-stage"],
        "${{ !cancelled() && " + NOT_TESTED + " && " + stages.NOT_QUICK + " && "
        "needs.preflight-stage.result == 'success' && " + IN_SCOPE + " }}",
    ),
    "asan": (
        ["ci_change_scope", "preflight-stage", "asan-build"],
        "${{ !cancelled() && " + NOT_TESTED + " && needs.preflight-stage.result == 'success' && "
        "needs.asan-build.result == 'success' && " + IN_SCOPE + " }}",
    ),
    **dict.fromkeys(
        ("modules-structure", "depgraph"),
        (
            ["ci_change_scope", "standard-stage", "cargo-crap"],
            "${{ !cancelled() && github.event_name != 'pull_request' && "
            "needs.ci_change_scope.result == 'success' && "
            "(needs.ci_change_scope.outputs.tested == 'true' || "
            "needs.standard-stage.result == 'success') && "
            "needs.cargo-crap.result == 'success' }}",
        ),
    ),
}
JOB_RESULTS = ("success", "failure", "cancelled", "skipped")
STATUS_FUNCTIONS = frozenset({"always", "cancelled", "success", "failure"})
EXPRESSION_TOKEN = re.compile(
    r"\s*(?:(?P<op>&&|\|\||==|!=|!|\(|\)|,)|(?P<string>'(?:[^']|'')*')"
    r"|(?P<call>[A-Za-z_]+)\(\)|(?P<prefix>startsWith)\("
    r"|(?P<ref>[A-Za-z_][A-Za-z0-9_.-]*))"
)


@functools.lru_cache(maxsize=None)
def parse_condition(text: str) -> tuple:
    """Parse the job-condition subset ci.yml uses into a small syntax tree."""
    text = text.strip()
    if not (text.startswith("${{") and text.endswith("}}")):
        raise AssertionError(f"job condition must be one expression: {text!r}")
    body = text[3:-2].strip()
    tokens: list[tuple[str, str]] = []
    position = 0
    while position < len(body):
        match = EXPRESSION_TOKEN.match(body, position)
        if match is None or match.end() == position:
            raise AssertionError(f"unsupported job condition syntax: {body[position:]!r}")
        position = match.end()
        kind = match.lastgroup
        tokens.append((kind, match.group(kind)))
    index = 0

    def peek() -> str | None:
        return tokens[index][1] if index < len(tokens) and tokens[index][0] == "op" else None

    def take() -> tuple[str, str]:
        nonlocal index
        if index >= len(tokens):
            raise AssertionError("job condition ends early")
        index += 1
        return tokens[index - 1]

    def disjunction() -> tuple:
        node = conjunction()
        while peek() == "||":
            take()
            node = ("or", node, conjunction())
        return node

    def conjunction() -> tuple:
        node = unary()
        while peek() == "&&":
            take()
            node = ("and", node, unary())
        return node

    def unary() -> tuple:
        if peek() == "!":
            take()
            return ("not", unary())
        node = primary()
        if peek() in ("==", "!="):
            operator = take()[1]
            node = ("eq" if operator == "==" else "ne", node, primary())
        return node

    def primary() -> tuple:
        kind, value = take()
        if kind == "op" and value == "(":
            node = disjunction()
            if take() != ("op", ")"):
                raise AssertionError("unbalanced job condition")
            return node
        if kind == "string":
            return ("string", value[1:-1].replace("''", "'"))
        if kind == "call" and value in STATUS_FUNCTIONS:
            return ("call", value)
        if kind == "prefix":
            text_node = disjunction()
            if take() != ("op", ","):
                raise AssertionError("startsWith takes two arguments")
            node = ("startswith", text_node, disjunction())
            if take() != ("op", ")"):
                raise AssertionError("unbalanced job condition")
            return node
        if kind == "ref" and value in ("true", "false"):
            return ("literal", value == "true")
        if kind == "ref":
            return ("ref", value)
        raise AssertionError(f"unsupported job condition term: {value!r}")

    tree = disjunction()
    if index != len(tokens):
        raise AssertionError("trailing job condition text")

    def calls(node: tuple) -> bool:
        return node[0] == "call" or any(
            isinstance(part, tuple) and calls(part) for part in node[1:]
        )

    # GitHub adds success() to a job condition without a status function.
    return tree if calls(tree) else ("and", ("call", "success"), tree)


class Scenario:
    """One combination of dependency results, Rust scope and event."""

    def __init__(self, results: dict[str, str], *, rust: str, event: str,
                 cancelled: bool = False, change: str = "every job passes",
                 tested: str = "", draft: bool = False, head_ref: str = "topic",
                 guests: str = "true") -> None:
        self.guests = guests
        self.tested = tested
        self.draft = draft
        self.head_ref = head_ref
        self.results = results
        self.rust = rust
        self.event = event
        self.cancelled = cancelled
        self.change = change

    def __str__(self) -> str:
        state = ", workflow cancelled" if self.cancelled else ""
        return (f"{self.change} ({self.event}, rust={self.rust!r}, tested={self.tested!r}, "
                f"draft={self.draft}, head={self.head_ref}{state})")


def evaluate_condition(text: str, needs: list[str], scenario: Scenario,
                       results: dict[str, str]) -> bool:
    """Evaluate a job condition the way the Actions runner does for this subset."""

    def value(node: tuple) -> object:
        kind = node[0]
        if kind == "and":
            return truthy(value(node[1])) and truthy(value(node[2]))
        if kind == "or":
            return truthy(value(node[1])) or truthy(value(node[2]))
        if kind == "not":
            return not truthy(value(node[1]))
        if kind in ("eq", "ne"):
            left, right = value(node[1]), value(node[2])
            if not isinstance(left, str) or not isinstance(right, str):
                raise AssertionError("job conditions may compare only strings")
            # Actions compares strings case-insensitively.
            return (left.casefold() == right.casefold()) == (kind == "eq")
        if kind in ("string", "literal"):
            return node[1]
        if kind == "startswith":
            # Actions compares strings case-insensitively.
            return str(value(node[1])).casefold().startswith(str(value(node[2])).casefold())
        if kind == "call":
            return {
                "always": True,
                "cancelled": scenario.cancelled,
                "success": not scenario.cancelled
                and all(results[need] == "success" for need in needs),
                "failure": any(results[need] == "failure" for need in needs),
            }[node[1]]
        reference = node[1]
        if reference == "github.event_name":
            return scenario.event
        if reference == "github.ref":
            return "refs/heads/main"
        if reference == "github.head_ref":
            return scenario.head_ref
        if reference == "github.event.pull_request.draft":
            return scenario.draft
        parts = reference.split(".")
        if len(parts) < 3 or parts[0] != "needs":
            raise AssertionError(f"unsupported job condition reference: {reference}")
        if parts[1] not in needs:
            raise AssertionError(f"job condition reads undeclared {reference}")
        if parts[2:] == ["result"]:
            return results[parts[1]]
        if parts[1:3] == ["ci_change_scope", "outputs"] and len(parts) == 4:
            if parts[3] == "rust":
                return scenario.rust
            if parts[3] == "tested":
                return scenario.tested
            if parts[3] in ("owner_windows", "owner_uhid"):
                return "true"
            if parts[3] in QEMU_LANES.values():
                return scenario.guests
        raise AssertionError(f"unsupported job condition reference: {reference}")

    def truthy(item: object) -> bool:
        return item is True or (isinstance(item, str) and item != "")

    return truthy(value(parse_condition(text)))


def stage_results(jobs: dict, scenario: Scenario) -> dict[str, str]:
    """Scenario results plus ci-gate's verdict on each stage they cover."""
    script = stages.ci_gate_script(jobs)
    results = dict(scenario.results)
    for stage, needs in stages.STAGE_NEEDS.items():
        if set(needs).issubset(scenario.results):
            passed = stages.ci_gate_passes(
                script, {need: scenario.results[need] for need in needs},
                event=scenario.event, rust=scenario.rust, tested=scenario.tested,
            )
            results[f"{stage}-stage"] = "success" if passed else "failure"
    return results


def baseline_result(job: str, *, rust: str, event: str, tested: str = "",
                    quick: bool = False) -> str:
    """The result each job reports in an all-green run of this scope."""
    if quick and job in QUICK_SKIPPED_JOBS:
        return "skipped"
    if event == "push" and tested == "true" and job not in TESTED_PUSH_JOBS:
        return "skipped"
    if job in QEMU_LANES:
        return "success" if event == "pull_request" else "skipped"
    if job == "mutation-checks":
        return "success" if event == "pull_request" and rust == "true" else "skipped"
    if job == "cargo-crap" or job in ("asan", "credential-custody", "test-shard"):
        return "skipped" if rust == "false" else "success"
    if job in ("owner-bridge-windows", "owner-ctap-uhid"):
        return "success" if event != "pull_request" or rust == "true" else "skipped"
    if job == "trunk-pr":
        return "success" if event == "pull_request" else "skipped"
    if job in stages.PREFLIGHT_SCOPED_JOBS:
        return "success" if rust == "true" else "skipped"
    if job in (*stages.CORE_JOBS, *stages.STANDARD_JOBS):
        return "skipped" if rust == "false" else "success"
    return "success"


def stage_scenarios(needs: list[str]):
    """Every all-green run plus each single dependency changed to another result."""
    for event, rust, tested, draft, head_ref in (
        ("pull_request", "true", "", False, "topic"), ("pull_request", "false", "", False, "topic"),
        ("push", "true", "", False, ""), ("push", "false", "", False, ""),
        ("push", "true", "true", False, ""),
        ("pull_request", "true", "", True, "topic"), ("pull_request", "false", "", True, "topic"),
        ("pull_request", "true", "", True, "trunk-merge/pr-1/uuid"),
    ):
            quick = draft and not head_ref.startswith("trunk-merge/")
            baseline = {
                job: baseline_result(job, rust=rust, event=event, tested=tested, quick=quick)
                for job in needs
            }
            scenario = functools.partial(
                Scenario, rust=rust, event=event, tested=tested, draft=draft, head_ref=head_ref)
            yield scenario(dict(baseline))
            yield scenario(dict(baseline), cancelled=True)
            for job in needs:
                for result in JOB_RESULTS:
                    if result == baseline[job]:
                        continue
                    changed = dict(baseline, **{job: result})
                    change = f"{job} is {result}"
                    yield scenario(changed, change=change)
                    if job == "ci_change_scope":
                        # A scope job that did not succeed publishes no outputs.
                        yield Scenario(changed, rust="", event=event, change=change,
                                       draft=draft, head_ref=head_ref)


def assert_stage_consumer(jobs: dict, name: str) -> None:
    """One stage consumer waits for exactly its stage's jobs and pass rule."""
    stage, expected_needs, canonical = stages.STAGE_CONSUMERS[name]
    job = jobs.get(name)
    if not isinstance(job, dict):
        raise AssertionError(f"ci.yml must define stage job {name}")
    needs = job_needs(job)
    missing = sorted(set(expected_needs) - set(needs))
    if missing:
        raise AssertionError(f"{name} must wait for every {stage}-stage job: missing {missing}")
    if needs != expected_needs:
        raise AssertionError(f"{name} direct dependencies changed")
    condition = job.get("if")
    if not isinstance(condition, str) or not condition.startswith("${{ !cancelled() && "):
        raise AssertionError(f"{name} must judge skipped dependencies explicitly")
    reference_needs, reference = STAGE_REFERENCE[name]
    for scenario in stage_scenarios(needs):
        results = stage_results(jobs, scenario)
        starts = evaluate_condition(condition, needs, scenario, results)
        expected = evaluate_condition(reference, reference_needs, scenario, results)
        if starts and not expected:
            raise AssertionError(f"{name} starts although {scenario}")
        if expected and not starts:
            raise AssertionError(f"{name} does not start although {scenario}")
    if condition != canonical:
        raise AssertionError(f"{name} must use the canonical {stage}-stage condition")


def assert_stage_graph(workflow: dict) -> None:
    """Every stage consumer waits for the real jobs of the earlier stages."""
    for name in stages.STAGE_CONSUMERS:
        assert_stage_consumer(workflow["jobs"], name)


# Event, Rust scope and owner-lane scope. Only a pull request can leave a
# scope out. A rust scope of None is an output the scope job did not publish.
GATE_SCENARIOS = tuple(
    (event, rust, owner)
    for event in ("pull_request", "push", "workflow_dispatch")
    for rust in ("true", "false", "", None)
    for owner in ("true", "false", "", "unknown")
    if not (event != "pull_request" and rust == "false")
)


def gate_baseline(needs: list[str], event: str, rust: str | None,
                  owner: str, tested: str = "", quick: bool = False) -> dict[str, str]:
    """The result each needed job reports in an all-green run."""
    results = {
        job: baseline_result(job, rust=rust, event=event, tested=tested, quick=quick)
        for job in needs
    }
    if event == "pull_request" and owner == "false":
        for job in ("owner-bridge-windows", "owner-ctap-uhid"):
            if job in results:
                results[job] = "skipped"
    return results


def run_ci_gate(jobs: dict, results: dict[str, str], *, event: str, rust: str | None,
                owner: str = "true", tested: str | None = None, quick: str = "false",
                **scopes: str) -> bool:
    published = dict(scopes) if rust is None else {"rust": rust, **scopes}
    if tested is not None:
        published["tested"] = tested
    return stages.ci_gate_passes(
        stages.ci_gate_script(jobs), results, event=event, quick=quick,
        owner_windows=owner, owner_uhid=owner, **published,
    )


def assert_ci_gate_contract(workflow: dict) -> None:
    """ci-gate needs every blocking job and accepts only its expected result."""
    jobs = workflow["jobs"]
    try:
        stages.ci_gate_script(jobs)
    except ValueError as error:
        raise AssertionError(str(error)) from error
    needs = job_needs(jobs["ci-gate"])
    if sorted(needs) != sorted(set(jobs) - NON_BLOCKING_JOBS):
        raise AssertionError("ci-gate must need exactly every blocking job")
    for job in needs:
        if "continue-on-error" in jobs[job]:
            raise AssertionError(f"{job} must stay blocking")
    for event, rust, owner, tested in (
        ("pull_request", "true", "", ""), ("pull_request", "true", "false", ""),
        ("push", "true", "false", ""), ("pull_request", "false", "false", ""),
        ("push", "true", "true", "true"), ("schedule", "true", "true", ""),
    ):
        baseline = gate_baseline(needs, event, rust, owner, tested)
        run = functools.partial(
            run_ci_gate, jobs, event=event, rust=rust, owner=owner, tested=tested)
        if not run(baseline):
            raise AssertionError(f"ci-gate must pass an all-green {event} run")
        for job in needs:
            if run({**baseline, job: "failure"}):
                raise AssertionError(f"ci-gate must fail when {job} fails")


# cargo-crap consumes the native LCOV and ci-gate requires both results. The
# main-only reports keep requiring cargo-crap. Mutation, ASan and every
# standard-stage job never wait for the lane.
OWNER_WINDOWS_DOWNSTREAM = sorted((
    "cargo-crap", "ci-gate", "modules-structure", "depgraph",
))


def transitive_needs(jobs: dict, name: str) -> set[str]:
    seen: set[str] = set()
    pending = job_needs(jobs[name])
    while pending:
        dependency = pending.pop()
        if dependency not in seen:
            seen.add(dependency)
            pending.extend(job_needs(jobs.get(dependency, {})))
    return seen


def assert_owner_windows_lane(workflow: dict, native: dict) -> None:
    """The Windows lane runs beside core CI and blocks its direct consumers."""
    jobs = workflow["jobs"]
    expected = {
        "name": "owner-bridge-windows",
        "needs": ["ci_change_scope", "ledger-windows"],
        "if": OWNER_WINDOWS_LANE_IF,
        "uses": "./.github/workflows/owner-bridge-windows.yml",
        "with": {"publish_only": "${{ needs.ci_change_scope.outputs.soak_proven == 'true' }}"},
        "permissions": {"contents": "read"},
    }
    if jobs.get("owner-bridge-windows") != expected:
        raise AssertionError("owner Windows lane must follow the completed ledger runner")
    scope = jobs["ci_change_scope"]
    if scope.get("outputs", {}).get("owner_windows") != (
        "${{ steps.owner_windows.outputs.owner_windows }}"
    ):
        raise AssertionError("owner Windows scope must come only from its resolving step")
    resolving = [step for step in scope["steps"] if step.get("id") == "owner_windows"]
    if resolving != [OWNER_WINDOWS_SCOPE_STEP] or scope["steps"][-1] != OWNER_WINDOWS_SCOPE_STEP:
        raise AssertionError("owner Windows scope must default to the full lane")
    consumers = sorted(name for name, job in jobs.items()
                       if "owner-bridge-windows" in job_needs(job))
    if consumers != ["cargo-crap", "ci-gate"]:
        raise AssertionError("only cargo-crap and ci-gate may wait for the owner Windows lane")
    behind_lane = sorted(name for name in jobs
                         if "owner-bridge-windows" in transitive_needs(jobs, name))
    if behind_lane != OWNER_WINDOWS_DOWNSTREAM:
        raise AssertionError(f"a failed owner Windows lane must not hide other findings: {behind_lane}")
    assert_ci_gate_contract(workflow)
    try:
        native_policy.check(native)
    except native_policy.PolicyError as error:
        raise AssertionError(str(error)) from error


def assert_parallel_validation_contract(workflow: dict) -> None:
    """Moving checks may change scheduling, never scope or failure semantics."""
    assert_core_jobs_run_on_main_push(workflow)
    jobs = workflow["jobs"]
    for owner, required in (
        ("feature-matrix", FEATURE_MATRIX_STEPS),
        ("test", (WORKSPACE_DOCTEST_STEP,)),
        ("rustdoc", (WORKSPACE_RUSTDOC_STEP,)),
        ("clippy", (CLIPPY_FUZZ_STEP,)),
    ):
        job = jobs[owner]
        if job.get("timeout-minutes") != 30 or "continue-on-error" in job:
            raise AssertionError(f"{owner} must keep its blocking 30-minute limit")
        for expected in required:
            occurrences = [
                (name, step)
                for name, candidate in jobs.items()
                for step in candidate.get("steps", [])
                if step.get("name") == expected["name"]
                or step.get("run") == expected["run"]
            ]
            if occurrences != [(owner, expected)]:
                raise AssertionError(f"{owner} must run the exact required step once")
    rustdoc = jobs["rustdoc"]
    if (rustdoc.get("needs") != stages.CORE_STAGE_NEEDS
            or rustdoc.get("if") != RUSTDOC_JOB_IF):
        raise AssertionError("rustdoc must retain its successful standard-stage prerequisites")
    if any(
        str(step.get("uses", "")).startswith("Swatinem/rust-cache@")
        for step in rustdoc["steps"]
    ):
        raise AssertionError("rustdoc must not restore the broken documentation target cache")
    assert_ci_gate_contract(workflow)


def rust_gate_required(paths: list[str], patterns: list[str]) -> bool:
    return any(scope_matches(path, patterns) for path in paths)


def mentions_package_scope(value: object) -> bool:
    return "rust_packages" in str(value) or "rust_doc_packages" in str(value)


def assert_rust_package_scope(workflow: dict) -> None:
    """Phase-1 package scope: resolved once, from the trusted base, fail-safe.

    Only the plain test and lint jobs read it, only through the exact step
    environment that ignores it outside pull requests and defaults a missing
    value to the whole workspace.
    """
    jobs = workflow["jobs"]
    scope = jobs["ci_change_scope"]
    outputs = scope.get("outputs", {})
    for key, value in RUST_PACKAGES_OUTPUTS.items():
        if outputs.get(key) != value:
            raise AssertionError("package scope must come only from its resolving step")
    steps = scope["steps"]
    if [step for step in steps if step.get("id") == "rust_packages"] != [RUST_PACKAGES_SCOPE_STEP]:
        raise AssertionError("package scope must default to the whole workspace")
    ids = [step.get("id") for step in steps]
    if ids.index("rust_packages") < ids.index("scope"):
        raise AssertionError("package scope must follow change detection")
    for step in steps:
        if step.get("id") != "rust_packages" and mentions_package_scope(step):
            raise AssertionError("only the resolving step may produce the package scope")
    expected_env = {"CARGO_PACKAGES": SCOPED_PACKAGES, "CARGO_DOC_PACKAGES": SCOPED_DOC_PACKAGES}
    readers = set()
    for name, job in jobs.items():
        if name == "ci_change_scope":
            continue
        if mentions_package_scope({key: value for key, value in job.items() if key != "steps"}):
            raise AssertionError(f"{name} may read the package scope only in a step environment")
        for step in job.get("steps", []):
            env = step.get("env", {})
            if mentions_package_scope({key: value for key, value in step.items() if key != "env"}):
                raise AssertionError(f"{name} may read the package scope only in a step environment")
            for key, value in env.items():
                if key in expected_env and value != expected_env[key]:
                    raise AssertionError(f"{name} must default {key} to the whole workspace")
                if key not in expected_env and mentions_package_scope(value):
                    raise AssertionError(f"{name} may read the package scope only as {sorted(expected_env)}")
                if key in expected_env:
                    readers.add(name)
    if readers != SCOPED_PACKAGE_JOBS:
        raise AssertionError(
            f"only the phase-1 jobs may use the package scope: {sorted(readers ^ SCOPED_PACKAGE_JOBS)}"
        )
    for owner, step in (
        ("test", WORKSPACE_DOCTEST_SUMMARY_STEP),
        ("test-shard", TEST_SHARD_STEP),
        ("clippy", CLIPPY_WORKSPACE_STEP),
    ):
        if [candidate for candidate in jobs[owner]["steps"]
                if candidate.get("name") == step["name"]] != [step]:
            raise AssertionError(f"{owner} must run the exact scoped step")


def assert_codeql_preparation_contract(workflow: dict) -> None:
    """Prepare real missing inputs without narrowing the native analysis."""
    job = workflow["jobs"]["analyze"]
    steps = job["steps"]
    if job["timeout-minutes"] != 45 or len(steps) != 6:
        raise AssertionError("retain the analysis deadline and complete step inventory")
    if steps[3:] != [
        {"uses": "dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8",
         "with": {"toolchain": "1.97.1"}},
        {"uses": "github/codeql-action/init@915412ff23e8b7659517e607487dbeae018f2934",
         "with": {"languages": "rust", "build-mode": "none"}},
        {"uses": "github/codeql-action/analyze@915412ff23e8b7659517e607487dbeae018f2934",
         "with": {"category": "/language:rust"}},
    ]:
        raise AssertionError("retain the unchanged full CodeQL initialization and analysis")
    # Exact reviewed-program snapshots, not a shell semantics oracle. Preserve
    # every byte, including heredoc data; update only with reviewed setup changes.
    required = (
        (5, "b108cf82452e712068f47994b0588b3cc8bffe17db77f328e3e0a4f36b8e5b06"),
        (1, "8ff9e3fadf283e88daefd380c1de1bdcf915e9ee321bcc8dd9b850c9e6382978"),
    )
    for step, (deadline, digest) in zip(steps[1:3], required):
        if set(step) != {"name", "run", "timeout-minutes"} or step["timeout-minutes"] != deadline:
            raise AssertionError("source preparation must remain bounded, unconditional and blocking")
        if hashlib.sha256(step["run"].encode()).hexdigest() != digest:
            raise AssertionError("source preparation must retain its real inputs and refusal checks")


class CiWorkflowPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.patterns = load_patterns()

    AZURE_MIRROR = "http://azure.archive.ubuntu.com/ubuntu"
    AZURE_LIST = {"apt-mirrors.txt": "http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n"}
    SIMPLE_SOURCES = "Types: deb\nURIs: mirror+file:/etc/apt/apt-mirrors.txt\nSuites: noble\n"
    THIRD_PARTY_SOURCE = "deb [arch=amd64] https://packages.microsoft.com/ubuntu/24.04/prod noble main\n"

    @staticmethod
    def apt_command(apt_dir: pathlib.Path, arguments: str, *, bounded: bool = True) -> str:
        """The recorded apt-get call, scoped to the rewritten Ubuntu sources."""
        scope = (
            "-o Dir::Etc::sourcelist=/dev/null "
            f"-o Dir::Etc::sourceparts={apt_dir}/pigloros-sources.d"
        )
        bound = "timeout --kill-after=10 120 " if bounded else ""
        return f"{bound}apt-get {scope} {arguments}"

    def run_ubuntu_mirror_preparation(
        self, sources: str, runner_lists: dict[str, str],
        packages: tuple[str, ...] = ("b3sum", "jq"), apt_results: tuple[int, ...] = (),
        extra_sources: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], pathlib.Path, dict[str, str], list[tuple[str, str]]]:
        """Run the installer against a sandboxed apt directory.

        ``sudo`` runs its command, ``timeout`` records its bound and runs the
        command, and ``apt-get`` records each call with the mirror list it saw
        and exits with the next of ``apt_results`` (0 once they run out).
        """
        with tempfile.TemporaryDirectory() as directory:
            fixture = pathlib.Path(directory)
            apt_dir = fixture / "apt"
            (apt_dir / "sources.list.d").mkdir(parents=True)
            (apt_dir / "apt.conf.d").mkdir()
            (apt_dir / "sources.list.d/ubuntu.sources").write_text(sources)
            for name, contents in (extra_sources or {}).items():
                (apt_dir / "sources.list.d" / name).write_text(contents)
            for name, contents in runner_lists.items():
                (apt_dir / name).write_text(contents)
            tools = fixture / "bin"
            tools.mkdir()
            calls = fixture / "calls"
            calls.mkdir()
            (calls / "log").write_text("")
            stubs = {
                "sudo": 'exec "$@"\n',
                "timeout": (
                    'printf "timeout %s " "$1 $2" >> "${APT_CALLS}/log"\n'
                    'shift 2\nexec "$@"\n'
                ),
                "apt-get": (
                    'n=$(($(wc -l < "${APT_CALLS}/log") + 1))\n'
                    'cp "${PIGLOROS_APT_DIR}/pigloros-mirrors.txt" "${APT_CALLS}/list.${n}"\n'
                    'printf "apt-get %s\\n" "$*" >> "${APT_CALLS}/log"\n'
                    'results=(${APT_RESULTS})\n'
                    'exit "${results[$((n - 1))]:-0}"\n'
                ),
            }
            for name, body in stubs.items():
                (tools / name).write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body)
                (tools / name).chmod(0o755)
            completed = subprocess.run(
                ["bash", str(ROOT / "scripts/prepare-ubuntu-package-mirror.sh"), *packages],
                env={
                    **os.environ,
                    "PATH": f"{tools}:{os.environ['PATH']}",
                    "PIGLOROS_APT_DIR": str(apt_dir),
                    "APT_CALLS": str(calls),
                    "APT_RESULTS": " ".join(str(result) for result in apt_results),
                },
                text=True, capture_output=True, check=False,
            )
            written = {
                str(path.relative_to(apt_dir)): path.read_text()
                for path in sorted(apt_dir.rglob("*")) if path.is_file()
            }
            log = (calls / "log").read_text().splitlines()
            apt_calls = [
                (line, (calls / f"list.{index}").read_text())
                for index, line in enumerate(log, start=1)
            ]
            return completed, apt_dir, written, apt_calls

    def test_ubuntu_mirror_lists_only_runner_and_ubuntu_hosts(self) -> None:
        # Hosted runners have no IPv6 route to mirrors.edge.kernel.org and its
        # IPv4 address timed out on 2026-11-16; no attempt may list a mirror
        # that neither the runner image nor Ubuntu runs.
        for runner_lists, apt_results in (({}, (124,)), (self.AZURE_LIST, (0, 100))):
            with self.subTest(runner_lists=runner_lists):
                completed, _, _, apt_calls = self.run_ubuntu_mirror_preparation(
                    self.SIMPLE_SOURCES, runner_lists, apt_results=apt_results,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                hosts = {
                    entry.split("\t", 1)[0]
                    for _, mirror_list in apt_calls
                    for entry in mirror_list.splitlines()
                }
                self.assertLessEqual(hosts, {
                    self.AZURE_MIRROR,
                    "http://archive.ubuntu.com/ubuntu",
                    "http://security.ubuntu.com/ubuntu",
                })

    def test_ubuntu_mirror_lists_runner_mirrors_first_then_ubuntu_fallbacks(self) -> None:
        # The GitHub-hosted image's own list (actions/runner-images
        # configure-apt-sources.sh) and the deb822 stanzas it redirects to it.
        runner_list = (
            "http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n"
            "https://archive.ubuntu.com/ubuntu/\tpriority:2\n"
            "https://security.ubuntu.com/ubuntu/\tpriority:3\n"
        )
        original = (
            "Types: deb\nURIs: mirror+file:/etc/apt/apt-mirrors.txt\n"
            "Suites: noble noble-updates noble-backports\nComponents: main universe\n"
            "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n\n"
            "Types: deb\nURIs: mirror+file:/etc/apt/apt-security-mirrors.txt\n"
            "Suites: noble-security\nComponents: main universe\n"
            "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n\n"
            "URIs: https://packages.microsoft.com/ubuntu/24.04/prod\n"
            "# URIs: mirror+file:/etc/apt/apt-mirrors.txt\n"
            "X-Notes: mirror+file:/etc/apt/apt-security-mirrors.txt\n"
            "URIs: mirror+file:/etc/apt/apt-mirrorsXtxt\n"
            "URIs: mirror+file:/etc/apt/apt-mirrors.txt.backup\n"
        )
        completed, apt_dir, written, apt_calls = self.run_ubuntu_mirror_preparation(
            original,
            {
                "apt-mirrors.txt": runner_list,
                "apt-security-mirrors.txt": "https://security.ubuntu.com/ubuntu/\tpriority:1\n# note\n",
            },
            extra_sources={"microsoft-prod.list": self.THIRD_PARTY_SOURCE},
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        redirected = f"\nURIs: mirror+file:{apt_dir}/pigloros-mirrors.txt\n"
        rewritten = original.replace(
            "\nURIs: mirror+file:/etc/apt/apt-mirrors.txt\n", redirected,
        ).replace(
            "\nURIs: mirror+file:/etc/apt/apt-security-mirrors.txt\n", redirected,
        )
        mirror_list = (
            "http://azure.archive.ubuntu.com/ubuntu\tpriority:1\n"
            "https://archive.ubuntu.com/ubuntu\tpriority:2\n"
            "https://security.ubuntu.com/ubuntu\tpriority:3\n"
            "http://archive.ubuntu.com/ubuntu\tpriority:4\n"
            "http://security.ubuntu.com/ubuntu\tpriority:5\n"
        )
        self.assertEqual(written, {
            "apt-mirrors.txt": runner_list,
            "apt-security-mirrors.txt": "https://security.ubuntu.com/ubuntu/\tpriority:1\n# note\n",
            "pigloros-mirrors.txt": mirror_list,
            # No retries, so the mirror method fails over to the next entry at
            # once; a short connect/read timeout bounds each attempt.
            "apt.conf.d/80pigloros-mirror-retries": (
                'Acquire::Retries "0";\n'
                'Acquire::http::Timeout "10";\n'
                'Acquire::https::Timeout "10";\n'
            ),
            "sources.list.d/ubuntu.sources": rewritten,
            # The third-party source stays as it was and outside every apt call:
            # the scoped parts directory holds only the Ubuntu sources.
            "sources.list.d/microsoft-prod.list": self.THIRD_PARTY_SOURCE,
            "pigloros-sources.d/ubuntu.sources": rewritten,
        })
        # Both network phases are bounded; installation reads only the
        # downloaded packages from the same Ubuntu-only indices.
        self.assertEqual(apt_calls, [
            (self.apt_command(apt_dir, "update --error-on=any"), mirror_list),
            (self.apt_command(apt_dir, "install --yes --download-only b3sum jq"), mirror_list),
            (self.apt_command(apt_dir, "install --yes --no-download b3sum jq", bounded=False), mirror_list),
        ])

    def test_ubuntu_mirror_keeps_the_ubuntu_fallbacks_without_a_runner_list(self) -> None:
        completed, apt_dir, written, _ = self.run_ubuntu_mirror_preparation(self.SIMPLE_SOURCES, {})
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(written["pigloros-mirrors.txt"], (
            "http://archive.ubuntu.com/ubuntu\tpriority:1\n"
            "http://security.ubuntu.com/ubuntu\tpriority:2\n"
        ))
        self.assertEqual(
            written["sources.list.d/ubuntu.sources"],
            f"Types: deb\nURIs: mirror+file:{apt_dir}/pigloros-mirrors.txt\nSuites: noble\n",
        )

    def test_ubuntu_mirror_leaves_a_direct_host_security_stanza_untouched(self) -> None:
        # The EC2-hosted image points its security stanza straight at the host.
        security = (
            "Types: deb\nURIs: http://security.ubuntu.com/ubuntu\nSuites: noble-security\n"
        )
        completed, apt_dir, written, _ = self.run_ubuntu_mirror_preparation(
            self.SIMPLE_SOURCES + "\n" + security, {},
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        rewritten = (
            f"Types: deb\nURIs: mirror+file:{apt_dir}/pigloros-mirrors.txt\nSuites: noble\n"
            "\n" + security
        )
        self.assertEqual(written["sources.list.d/ubuntu.sources"], rewritten)
        self.assertEqual(written["pigloros-sources.d/ubuntu.sources"], rewritten)

    def test_ubuntu_mirror_keeps_a_runner_entry_without_a_trailing_newline(self) -> None:
        completed, _, written, _ = self.run_ubuntu_mirror_preparation(self.SIMPLE_SOURCES, {
            "apt-mirrors.txt": "http://azure.archive.ubuntu.com/ubuntu/\tpriority:1",
        })
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(written["pigloros-mirrors.txt"], (
            "http://azure.archive.ubuntu.com/ubuntu\tpriority:1\n"
            "http://archive.ubuntu.com/ubuntu\tpriority:2\n"
            "http://security.ubuntu.com/ubuntu\tpriority:3\n"
        ))

    def test_ubuntu_mirror_fails_when_the_runner_sources_have_no_mirror_list(self) -> None:
        original = "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\nSuites: noble\n"
        completed, _, written, apt_calls = self.run_ubuntu_mirror_preparation(original, {})
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("has no mirror+file Ubuntu archive source to redirect", completed.stdout)
        self.assertEqual(written["sources.list.d/ubuntu.sources"], original)
        self.assertEqual(apt_calls, [])

    def test_ubuntu_mirror_requires_packages_to_install(self) -> None:
        completed, _, _, apt_calls = self.run_ubuntu_mirror_preparation(
            self.SIMPLE_SOURCES, {}, packages=(),
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("::error::usage:", completed.stdout)
        self.assertEqual(apt_calls, [])

    def assert_runner_mirror_free_retry(
        self, apt_results: tuple[int, ...], failed_calls: int, failure: str,
    ) -> None:
        completed, apt_dir, _, apt_calls = self.run_ubuntu_mirror_preparation(
            self.SIMPLE_SOURCES, self.AZURE_LIST,
            packages=("--no-install-recommends", "valgrind"), apt_results=apt_results,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(
            f"::warning::apt {failure} on the Ubuntu sources; retrying once with the mirror "
            f"list without {self.AZURE_MIRROR}\n",
            completed.stdout,
        )
        with_first = (
            f"{self.AZURE_MIRROR}\tpriority:1\n"
            "http://archive.ubuntu.com/ubuntu\tpriority:2\n"
            "http://security.ubuntu.com/ubuntu\tpriority:3\n"
        )
        without_first = (
            "http://archive.ubuntu.com/ubuntu\tpriority:1\n"
            "http://security.ubuntu.com/ubuntu\tpriority:2\n"
        )
        update = self.apt_command(apt_dir, "update --error-on=any")
        download = self.apt_command(
            apt_dir, "install --yes --download-only --no-install-recommends valgrind",
        )
        install = self.apt_command(
            apt_dir, "install --yes --no-download --no-install-recommends valgrind", bounded=False,
        )
        first_attempt = [(update, with_first), (download, with_first)][:failed_calls]
        self.assertEqual(apt_calls, first_attempt + [
            (update, without_first), (download, without_first), (install, without_first),
        ])

    def test_ubuntu_mirror_retries_without_the_runner_mirror_when_the_refresh_times_out(self) -> None:
        # 124 is timeout's status once the 120 s bound expires; 137 is the
        # SIGKILL it sends when apt ignores SIGTERM for the 10 s grace.
        for status in (124, 137):
            with self.subTest(status=status):
                self.assert_runner_mirror_free_retry(
                    (status,), failed_calls=1,
                    failure=f"index refresh timed out after 120s (status {status})",
                )

    def test_ubuntu_mirror_retries_without_the_runner_mirror_when_a_package_download_fails(
        self,
    ) -> None:
        # apt-get exits 100 when a mirror is unreachable.
        self.assert_runner_mirror_free_retry(
            (0, 100), failed_calls=2, failure="package download failed with status 100",
        )

    def test_ubuntu_mirror_retries_with_the_full_list_without_a_runner_mirror(self) -> None:
        completed, apt_dir, _, apt_calls = self.run_ubuntu_mirror_preparation(
            self.SIMPLE_SOURCES, {}, apt_results=(124,),
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(
            "::warning::apt index refresh timed out after 120s (status 124) on the Ubuntu "
            "sources; retrying once with the mirror list\n",
            completed.stdout,
        )
        fallbacks = (
            "http://archive.ubuntu.com/ubuntu\tpriority:1\n"
            "http://security.ubuntu.com/ubuntu\tpriority:2\n"
        )
        self.assertEqual([mirror_list for _, mirror_list in apt_calls], [fallbacks] * 4)
        self.assertEqual(apt_calls[1][0], self.apt_command(apt_dir, "update --error-on=any"))

    def test_ubuntu_mirror_keeps_the_archive_when_the_runner_lists_it_first(self) -> None:
        # A runner list that starts with the Ubuntu archive has no in-region
        # mirror to skip; dropping the archive would leave no main-suite mirror.
        completed, _, written, apt_calls = self.run_ubuntu_mirror_preparation(
            self.SIMPLE_SOURCES,
            {"apt-mirrors.txt": "http://archive.ubuntu.com/ubuntu/\tpriority:1\n"},
            apt_results=(124,),
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("; retrying once with the mirror list\n", completed.stdout)
        fallbacks = (
            "http://archive.ubuntu.com/ubuntu\tpriority:1\n"
            "http://security.ubuntu.com/ubuntu\tpriority:2\n"
        )
        self.assertEqual(written["pigloros-mirrors.txt"], fallbacks)
        self.assertEqual([mirror_list for _, mirror_list in apt_calls], [fallbacks] * 4)

    def test_ubuntu_mirror_fails_closed_when_the_retry_fails(self) -> None:
        cases = {
            (124, 124): "index refresh timed out after 120s (status 124)",
            (0, 100, 0, 100): "package download failed with status 100",
            (100, 0, 137): "package download timed out after 120s (status 137)",
        }
        for apt_results, failure in cases.items():
            with self.subTest(apt_results=apt_results):
                completed, _, _, apt_calls = self.run_ubuntu_mirror_preparation(
                    self.SIMPLE_SOURCES, self.AZURE_LIST, apt_results=apt_results,
                )
                self.assertEqual(completed.returncode, 1)
                self.assertIn(
                    f"::error::apt {failure} on the Ubuntu sources again with the mirror list "
                    f"without {self.AZURE_MIRROR}; failing closed\n",
                    completed.stdout,
                )
                self.assertEqual(len(apt_calls), len(apt_results))
                self.assertNotIn("--no-download", apt_calls[-1][0])

    def test_ubuntu_mirror_fails_closed_when_the_offline_install_fails(self) -> None:
        completed, _, _, apt_calls = self.run_ubuntu_mirror_preparation(
            self.SIMPLE_SOURCES, {}, apt_results=(0, 0, 100),
        )
        self.assertEqual(completed.returncode, 1)
        self.assertIn(
            "::error::apt could not install the downloaded packages; failing closed\n",
            completed.stdout,
        )
        self.assertEqual(len(apt_calls), 3)
        self.assertIn("--no-download", apt_calls[-1][0])
        self.assertNotIn("::warning::", completed.stdout)

    def test_ubuntu_dependency_installers_use_only_the_bounded_installer(self) -> None:
        installers = {}
        for path in (CI_WORKFLOW_PATH, CI_WORKFLOW_PATH.with_name("sim1-proof-risk.yml")):
            for job in load_workflow(path)["jobs"].values():
                for step in job.get("steps", []):
                    run = step.get("run", "")
                    # No caller refreshes or installs outside the bounded script.
                    self.assertNotIn("apt-get", run)
                    self.assertNotIn("apt install", run)
                    lines = [line.strip() for line in run.splitlines()]
                    for line in lines:
                        if "prepare-ubuntu-package-mirror.sh" in line:
                            installers.setdefault(step["name"], []).append(line)
        prepare = "bash scripts/prepare-ubuntu-package-mirror.sh "
        self.assertEqual(installers, {
            "Install evaluator packaging tools": [prepare + "b3sum jq"],
            "Install fixture verification tools": [prepare + "b3sum jq"] * 2,
            "Install b3sum for the client reports": [prepare + "b3sum"],
            "Install the musl and aarch64 cross toolchains": [
                prepare + "--no-install-recommends musl-tools gcc-aarch64-linux-gnu "
                "libc6-dev-arm64-cross",
            ],
            "Install graphviz": [prepare + "graphviz"],
            "Install heap profiler": [prepare + "--no-install-recommends valgrind"],
        })
        paths = workflow_triggers(load_workflow(
            CI_WORKFLOW_PATH.with_name("sim1-proof-risk.yml"),
        ))["pull_request"]["paths"]
        self.assertIn("scripts/prepare-ubuntu-package-mirror.sh", paths)

    def test_filter_has_conservative_positive_default(self) -> None:
        self.assertEqual(self.patterns[0], "**")
        self.assertEqual(set(self.patterns[1:]), EXPECTED_EXCLUDES)

    def test_owner_windows_filter_keeps_every_lane_input(self) -> None:
        patterns = load_patterns("owner_windows")
        assert_owner_windows_filter(patterns)
        for pattern in REQUIRED_OWNER_WINDOWS_PATTERNS:
            with self.subTest(removed=pattern), self.assertRaises(AssertionError):
                assert_owner_windows_filter([p for p in patterns if p != pattern])
        with self.assertRaises(AssertionError):
            assert_owner_windows_filter(patterns + ["!crates/pos-owner-bridge-windows/README.md"])

    def test_owner_windows_filter_covers_every_lane_input_path(self) -> None:
        patterns = load_patterns("owner_windows")
        native = (ROOT / ".github/workflows/owner-bridge-windows.yml").read_text(encoding="utf-8")
        scripts = sorted(set(re.findall(r"scripts/[A-Za-z0-9_.-]+\.(?:py|ps1|sh)", native)))
        self.assertEqual(scripts, [
            "scripts/check_owner_bridge_unsafe_policy.py",
            "scripts/observe-owner-desktop.ps1",
            "scripts/owner_bridge_windows_cov_ignore.py",
            "scripts/prepare-owner-runtime.ps1",
        ])
        for path in (*scripts,
                     "scripts/owner_bridge_runtime.py",
                     "scripts/merge_owner_bridge_lcov.py",
                     "scripts/owner_bridge_windows_workflow_policy.py",
                     "scripts/check_cargo_crap_report.py",
                     "scripts/resolve_cargo_crap_baseline.sh",
                     "crates/pos-owner-bridge-windows/unsafe-inventory.toml",
                     "crates/pos-owner-bridge-windows/runtime-manifest.v1",
                     "crates/pos-owner-bridge-windows/covgate.toml",
                     "crates/pos-owner-bridge-windows/README.md",
                     "crates/pos-owner-bridge/src/lib.rs",
                     "crates/pos-owner-bridge-codec/Cargo.toml",
                     "apps/piglor-owner/src/main.rs",
                     "crates/pos-crypto/src/lib.rs",
                     "Cargo.toml", "Cargo.lock", "rust-toolchain.toml",
                     ".cargo/audit.toml",
                     ".cargo/config.toml",
                     ".config/nextest.toml",
                     "clippy.toml", ".clippy.toml", "rustfmt.toml", ".rustfmt.toml",
                     "covgate.toml", ".gitattributes",
                     "fixtures/owner-bridge/webauthn-es256-v1.fixture",
                     ".github/workflows/ci.yml",
                     ".github/workflows/owner-bridge-windows.yml",
                     ".github/rust-scope.yml"):
            with self.subTest(path=path):
                self.assertTrue(owner_windows_lane_required([path], patterns))
        for path in ("crates/pos-core/src/lib.rs", "crates/pos-store/Cargo.toml",
                     "scripts/check_asan_ci_policy.py", "crates/Cargo.toml",
                     "scripts/asan/owner.sh", "crates/pos-core/Cargo.toml",
                     "crates/pos-owner-bridge-windows-extra/src/lib.rs",
                     "fixtures/other/owner-bridge.fixture", "docs/test-policy.md"):
            with self.subTest(path=path):
                self.assertFalse(owner_windows_lane_required([path], patterns))

    def resolve_owner_windows_scope(self, *, detected: str, changed: str = "12",
                                    number: str = "848", gh_status: int = 0,
                                    gh_output: str = "") -> tuple[str, list[str]]:
        step = OWNER_WINDOWS_SCOPE_STEP
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            tools = root / "bin"
            tools.mkdir()
            calls = root / "gh-calls"
            (tools / "gh").write_text(
                "#!/usr/bin/env bash\n"
                'printf \'%s\\0\' "$@" >> "${GH_CALLS}"\n'
                'printf \'%s\' "${GH_FAKE_OUTPUT}"\n'
                'exit "${GH_FAKE_STATUS}"\n',
                encoding="utf-8",
            )
            (tools / "gh").chmod(0o755)
            output = root / "output"
            subprocess.run(
                ["bash", "-e", "-c", step["run"]], check=True, capture_output=True,
                env=dict(os.environ, PATH=f"{tools}:{os.environ['PATH']}",
                         DETECTED=detected, CHANGED_FILES=changed, PULL_NUMBER=number,
                         GITHUB_REPOSITORY="owner/repository", GITHUB_OUTPUT=str(output),
                         GH_CALLS=str(calls), GH_FAKE_STATUS=str(gh_status),
                         GH_FAKE_OUTPUT=gh_output),
            )
            arguments = calls.read_text(encoding="utf-8").split("\0")[:-1] if calls.exists() else []
            return output.read_text(encoding="utf-8"), arguments

    def test_owner_windows_scope_resolves_only_explicit_false_to_a_skip(self) -> None:
        # Absent filter key, failed or skipped detection and non-pull-request
        # events all reach the step as an empty value.
        for detected in ("true", "", "False", "0", "unknown"):
            with self.subTest(detected=detected):
                output, calls = self.resolve_owner_windows_scope(detected=detected)
                self.assertEqual(output, "owner_windows=true\n")
                self.assertEqual(calls, [])
        output, calls = self.resolve_owner_windows_scope(detected="false")
        self.assertEqual(output, "owner_windows=false\n")
        self.assertEqual(calls, [
            "api", "--method", "GET", "--paginate", "-f", "per_page=100",
            "repos/owner/repository/pulls/848/files",
            "--jq", '.[] | select(.status == "renamed") | .filename',
        ])
        detected = OWNER_WINDOWS_SCOPE_STEP["env"]["DETECTED"]
        for guard in ("github.event_name == 'pull_request'", "steps.scope.outcome == 'success'"):
            self.assertIn(guard, detected)

    def test_owner_windows_scope_runs_the_lane_when_the_file_list_is_uncertain(self) -> None:
        for label, overrides in (
            ("api limit", {"changed": "3000"}),
            ("over api limit", {"changed": "3001"}),
            ("zero-padded api limit", {"changed": "03000"}),
            ("unknown count", {"changed": ""}),
            ("malformed count", {"changed": "12; true"}),
            ("unknown pull request", {"number": ""}),
            ("api failure", {"gh_status": 1}),
            ("api failure with partial output", {"gh_status": 22, "gh_output": ""}),
            ("renamed file", {"gh_output": "crates/pos-owner-bridge-windows/src/moved.rs\n"}),
            ("renamed elsewhere", {"gh_output": "docs/moved.md"}),
        ):
            with self.subTest(label=label):
                output, _ = self.resolve_owner_windows_scope(detected="false", **overrides)
                self.assertEqual(output, "owner_windows=true\n")
        for changed in ("2999", "0999", "08"):
            with self.subTest(changed=changed):
                output, calls = self.resolve_owner_windows_scope(detected="false", changed=changed)
                self.assertEqual(output, "owner_windows=false\n")
                self.assertTrue(calls)
        output, calls = self.resolve_owner_windows_scope(detected="false", changed="3000")
        self.assertEqual(calls, [])

    def test_scope_matcher_follows_picomatch_segments(self) -> None:
        for path, pattern, expected in (
            ("scripts/owner_bridge_runtime.py", "scripts/*owner*", True),
            ("scripts/asan/owner.sh", "scripts/*owner*", False),
            ("README.md", "**/*.md", True),
            ("a/b/c.md", "**/*.md", True),
            (".agents/x.md", "**/*.md", True),
            ("docs/a/b.txt", "docs/**", True),
            ("docs", "docs/**", False),
            ("crates/pos-owner-bridge-windows/src/a.rs", "crates/pos-owner-bridge-windows/**", True),
            ("crates/pos-owner-bridge-windows-extra/a.rs", "crates/pos-owner-bridge-windows/**", False),
            ("x/Cargo.toml", "Cargo.toml", False),
            ("Cargo.toml", "Cargo.toml", True),
            ("src/a.rs", "**", True),
            ("ab", "a?", True),
            ("a/b", "a?b", False),
        ):
            with self.subTest(path=path, pattern=pattern):
                self.assertEqual(picomatch(path, pattern), expected)
        for pattern in ("{a,b}", "a/[bc]", "!a", "a**b", "+(a)"):
            with self.subTest(pattern=pattern), self.assertRaises(AssertionError):
                picomatch_regex(pattern)
        self.assertFalse(scope_matches("docs/a.rs", ["**", "!docs/**"]))
        self.assertTrue(scope_matches("src/a.rs", ["**", "!docs/**"]))

    def test_owner_windows_scope_rejects_weakened_resolution(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        native = load_workflow(ROOT / ".github/workflows/owner-bridge-windows.yml")

        def step(w):
            return next(s for s in w["jobs"]["ci_change_scope"]["steps"] if s.get("id") == "owner_windows")

        for change in (
            lambda w: w["jobs"]["ci_change_scope"]["outputs"].update(
                owner_windows="${{ steps.scope.outputs.owner_windows }}"),
            lambda w: w["jobs"]["ci_change_scope"]["outputs"].update(
                owner_windows="${{ steps.owner_windows.outputs.owner_windows || 'false' }}"),
            lambda w: w["jobs"]["ci_change_scope"]["outputs"].pop("owner_windows"),
            lambda w: step(w).update(run=step(w)["run"].replace(
                '"${DETECTED}" = false', '"${DETECTED}" != true')),
            lambda w: step(w)["env"].update(DETECTED="${{ steps.scope.outputs.owner_windows }}"),
            lambda w: step(w).update(**{"if": "steps.scope.outcome == 'success'"}),
            lambda w: step(w).update(run=step(w)["run"].replace("10#${CHANGED_FILES} >= 3000", "10#${CHANGED_FILES} > 3000")),
            lambda w: step(w).update(run=step(w)["run"].replace("10#${CHANGED_FILES}", "CHANGED_FILES")),
            lambda w: step(w).update(run=step(w)["run"].replace(" -f per_page=100", "")),
            lambda w: step(w).update(run=step(w)["run"].replace("--method GET ", "")),
            lambda w: step(w).update(run=step(w)["run"].replace('select(.status == "renamed")', 'select(.status == "moved")')),
            lambda w: step(w).update(run=step(w)["run"].replace("elif ! renamed=", "elif renamed=")),
            lambda w: step(w)["env"].pop("GH_TOKEN"),
            lambda w: step(w).update(**{"continue-on-error": True}),
            lambda w: w["jobs"]["ci_change_scope"]["steps"].remove(step(w)),
        ):
            mutated = copy.deepcopy(workflow)
            change(mutated)
            with self.subTest(change=change), self.assertRaises(AssertionError):
                assert_owner_windows_lane(mutated, native)

    def test_codeql_prepares_inputs_before_unchanged_analysis(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH.with_name("codeql.yml"))
        assert_codeql_preparation_contract(workflow)
        steps = workflow["jobs"]["analyze"]["steps"]
        installer = (ROOT / "plugins/community/examples/compatibility-prototype/install-tools.sh").read_text()
        for prefix in ("url=", "digest="):
            value = next(line[len(prefix):] for line in steps[1]["run"].splitlines()
                         if line.startswith(prefix))
            self.assertIn(value, installer)
        for step in steps[1:3]:
            subprocess.run(["bash", "-n"], input=step["run"], text=True, check=True)
        source = steps[2]["run"].split("python3 - <<'PY'\n")[1].split("\nPY\n")[0]
        tree = ast.parse(source)
        self.assertEqual(len(tree.body), 2)
        call = tree.body[1].value
        self.assertEqual(call.func.attr, "write_text")
        self.assertEqual(ast.literal_eval(call.func.value.args[0]), "scripts/asan/Cargo.toml")
        self.assertEqual(tomllib.loads(ast.literal_eval(call.args[0])), {
            "package": {"name": "pigloros-asan-extraction-canary", "version": "0.0.0", "edition": "2021"},
            "bin": [{"name": "intentional-leak", "path": "intentional-leak.rs"}],
            "workspace": {},
        })

    def test_codeql_preparation_refuses_missing_or_weakened_inputs(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH.with_name("codeql.yml"))
        for index in (1, 2):
            for key, value in (("if", "false"), ("continue-on-error", True), ("env", {})):
                changed = copy.deepcopy(workflow)
                changed["jobs"]["analyze"]["steps"][index][key] = value
                with self.assertRaises(AssertionError):
                    assert_codeql_preparation_contract(changed)
            changed = copy.deepcopy(workflow)
            del changed["jobs"]["analyze"]["steps"][index]
            with self.assertRaises(AssertionError):
                assert_codeql_preparation_contract(changed)
        for original, replacement in (("sha256sum --check --strict -", "true"),
                                      ("test ! -e scripts/asan/Cargo.toml", "true"),
                                      ("test -s", "test -e")):
            changed = copy.deepcopy(workflow)
            for step in changed["jobs"]["analyze"]["steps"][1:3]:
                step["run"] = step["run"].replace(original, replacement)
            with self.assertRaises(AssertionError):
                assert_codeql_preparation_contract(changed)
        changed = copy.deepcopy(workflow)
        changed["jobs"]["analyze"]["steps"][3]["with"]["config"] = "paths-ignore: [scripts]"
        with self.assertRaises(AssertionError):
            assert_codeql_preparation_contract(changed)
        changed = copy.deepcopy(workflow)
        changed["jobs"]["analyze"]["steps"][1]["run"] += "true || true\n"
        with self.assertRaises(AssertionError):
            assert_codeql_preparation_contract(changed)

    def test_codeql_preparation_refuses_non_executing_checksum_text(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH.with_name("codeql.yml"))
        run = workflow["jobs"]["analyze"]["steps"][1]["run"]
        checksum = next(line for line in run.splitlines()
                        if line.startswith("printf ") and "sha256sum --check" in line)
        quoted = "'" + checksum.replace("'", "'\\''") + "'"
        for replacement in ("# " + checksum, ": " + quoted, "echo " + quoted,
                            "if false; then\n" + checksum + "\nfi",
                            "unused_checksum() {\n" + checksum + "\n}"):
            changed = copy.deepcopy(workflow)
            changed["jobs"]["analyze"]["steps"][1]["run"] = run.replace(checksum, replacement)
            with self.assertRaises(AssertionError):
                assert_codeql_preparation_contract(changed)

    def test_codeql_generates_bindings_for_each_declared_rust_guest_owner(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH.with_name("codeql.yml"))
        run = workflow["jobs"]["analyze"]["steps"][1]["run"]
        # Execute the real owner-selection/generation section, not downloads.
        program = run.split('"$tools_dir/wit-bindgen" --version\n', 1)[1]
        program = program.rsplit('test -z "$(git diff --name-only HEAD)"', 1)[0]
        prototype = pathlib.Path("plugins/community/examples/compatibility-prototype")
        cases = (
            ("legacy", False, True),
            ("both", True, True),
            ("partial-probe", True, False),
            ("missing-required-source", False, False),
            ("preexisting-output", False, False),
            ("generator-failure", True, False),
            ("empty-output", True, False),
            ("dangling-probe", False, False),
            ("probe-is-file", False, False),
            ("linked-probe", False, False),
        )
        for case, has_probe, success in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory(
                prefix="pigloros-codeql-owners-",
                dir="/dev/shm" if pathlib.Path("/dev/shm").is_dir() else None,
            ) as temporary:
                root = pathlib.Path(temporary)
                tools = root / "tools"
                tools.mkdir()
                generator = tools / "wit-bindgen"
                generator.write_text(
                    '#!/bin/sh\nset -eu\n'
                    'test "$#" -eq 6\n'
                    'test "$1" = rust\n'
                    'test "$2" = --world\n'
                    'test "$3" = community-plugin\n'
                    'test "$4" = --out-dir\n'
                    'test "$6" = plugins/community/wit\n'
                    'test -d "$6"\n'
                    'printf "%s\\n" "$5" >> "$PIGLOROS_CODEQL_OWNER_TRACE"\n'
                    'case "$PIGLOROS_CODEQL_STUB_MODE" in\n'
                    '  generator-failure) exit 37 ;;\n'
                    '  empty-output) : > "$5/community_plugin.rs" ;;\n'
                    '  *) printf "generated\\n" > "$5/community_plugin.rs" ;;\n'
                    'esac\n',
                    encoding="utf-8",
                )
                generator.chmod(0o755)
                (root / "plugins/community/wit").mkdir(parents=True)
                guests = ["rust-guest", "probe-guest"] if has_probe else ["rust-guest"]
                for guest in guests:
                    directory = root / prototype / guest
                    (directory / "src").mkdir(parents=True)
                    if case != "partial-probe" or guest != "probe-guest":
                        (directory / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
                    if case != "missing-required-source":
                        (directory / "src/lib.rs").write_text("// owner\n", encoding="utf-8")
                if case == "preexisting-output":
                    (root / prototype / "rust-guest/generated").mkdir()
                elif case == "dangling-probe":
                    (root / prototype / "probe-guest").symlink_to("absent-owner")
                elif case == "probe-is-file":
                    (root / prototype / "probe-guest").write_text("not a directory\n", encoding="utf-8")
                elif case == "linked-probe":
                    other = root / "separate-owner"
                    (other / "src").mkdir(parents=True)
                    (other / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
                    (other / "src/lib.rs").write_text("// owner\n", encoding="utf-8")
                    (root / prototype / "probe-guest").symlink_to(other, target_is_directory=True)
                trace = root / "owner-trace"
                result = subprocess.run(
                    ["bash", "-c", "set -euo pipefail\n"
                     + "tools_dir=" + shlex.quote(str(tools)) + "\n" + program],
                    cwd=root,
                    env=dict(os.environ, PIGLOROS_CODEQL_OWNER_TRACE=str(trace),
                             PIGLOROS_CODEQL_STUB_MODE=case),
                    capture_output=True, text=True, check=False, timeout=10,
                )
                self.assertEqual(result.returncode == 0, success, result.stderr)
                if success:
                    self.assertEqual(
                        trace.read_text(encoding="utf-8").splitlines(),
                        [str(prototype / guest / "generated") for guest in guests],
                    )
                    for guest in guests:
                        self.assertEqual(
                            (root / prototype / guest / "generated/community_plugin.rs")
                            .read_text(encoding="utf-8"), "generated\n",
                        )

    def test_package_scope_is_trusted_and_defaults_to_the_workspace(self) -> None:
        assert_rust_package_scope(load_workflow(CI_WORKFLOW_PATH))

    def test_package_scope_rejects_weakened_resolution_or_consumers(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)

        def step(w: dict) -> dict:
            return next(s for s in w["jobs"]["ci_change_scope"]["steps"]
                        if s.get("id") == "rust_packages")

        def env_of(job: str, name: str):
            def find(w: dict) -> dict:
                return next(s for s in w["jobs"][job]["steps"] if s.get("name") == name)["env"]
            return find

        shard_env = env_of("test-shard", TEST_SHARD_STEP["name"])
        clippy_env = env_of("clippy", CLIPPY_WORKSPACE_STEP["name"])
        doc_env = env_of("test", WORKSPACE_DOCTEST_SUMMARY_STEP["name"])
        coverage_step = lambda w: next(  # noqa: E731
            s for s in w["jobs"]["coverage"]["steps"] if "run" in s)
        for label, change in (
            ("output from paths-filter", lambda w: w["jobs"]["ci_change_scope"]["outputs"].update(
                rust_packages="${{ steps.scope.outputs.rust_packages }}")),
            ("output default narrowed", lambda w: w["jobs"]["ci_change_scope"]["outputs"].update(
                rust_packages="${{ steps.rust_packages.outputs.rust_packages || '-p pos-core' }}")),
            ("doc output dropped", lambda w: w["jobs"]["ci_change_scope"]["outputs"].pop(
                "rust_doc_packages")),
            ("step removed", lambda w: w["jobs"]["ci_change_scope"]["steps"].remove(step(w))),
            ("step conditional", lambda w: step(w).update(**{"if": "always()"})),
            ("step tolerant", lambda w: step(w).update(**{"continue-on-error": True})),
            ("push scoped", lambda w: step(w)["env"].update(DETECTED="${{ steps.scope.outputs.rust }}")),
            ("queue scoped", lambda w: step(w).update(run=step(w)["run"].replace(
                "trunk-merge/*", "trunk-queue/*"))),
            ("truncated list", lambda w: step(w).update(run=step(w)["run"].replace(
                ">= 3000", "> 3000"))),
            ("unchecked output", lambda w: step(w).update(run=step(w)["run"].replace(
                '&& [[ "${candidate}" =~ ${selection} ]] \\\n', ""))),
            ("default narrowed", lambda w: step(w).update(run=step(w)["run"].replace(
                "packages=--workspace\n", "packages='-p pos-core'\n", 1))),
            ("moved before detection", lambda w: w["jobs"]["ci_change_scope"]["steps"].insert(
                1, w["jobs"]["ci_change_scope"]["steps"].pop(
                    w["jobs"]["ci_change_scope"]["steps"].index(step(w))))),
            ("second producer", lambda w: w["jobs"]["ci_change_scope"]["steps"].insert(
                -1, {"name": "x", "run": "echo rust_packages=-p a >> \"$GITHUB_OUTPUT\""})),
            ("scoped on push", lambda w: shard_env(w).update(
                CARGO_PACKAGES="${{ needs.ci_change_scope.outputs.rust_packages }}")),
            ("missing output narrowed", lambda w: clippy_env(w).update(
                CARGO_PACKAGES="${{ github.event_name == 'pull_request' && "
                "needs.ci_change_scope.outputs.rust_packages || '-p pos-core' }}")),
            ("hard-coded selection", lambda w: clippy_env(w).update(CARGO_PACKAGES="-p pos-core")),
            ("doc scope on push", lambda w: doc_env(w).update(
                CARGO_DOC_PACKAGES="${{ needs.ci_change_scope.outputs.rust_doc_packages }}")),
            ("phase-1 job unscoped", lambda w: shard_env(w).pop("CARGO_PACKAGES")),
            ("scope in run text", lambda w: shard_env(w).update(
                SCOPE="${{ needs.ci_change_scope.outputs.rust_packages }}")),
            ("scope in job env", lambda w: w["jobs"]["test-shard"].update(
                env={"CARGO_PACKAGES": SCOPED_PACKAGES})),
            ("coverage scoped", lambda w: coverage_step(w).setdefault("env", {}).update(
                CARGO_PACKAGES=SCOPED_PACKAGES)),
            ("cargo-crap scoped", lambda w: w["jobs"]["cargo-crap"]["steps"][-1].setdefault(
                "env", {}).update(CARGO_PACKAGES=SCOPED_PACKAGES)),
            ("shard runs every package", lambda w: next(
                s for s in w["jobs"]["test-shard"]["steps"]
                if s.get("name") == TEST_SHARD_STEP["name"]).update(
                run=TEST_SHARD_STEP["run"].replace('"${packages[@]}"', "--workspace"))),
            ("shard passes empty workspace", lambda w: next(
                s for s in w["jobs"]["test-shard"]["steps"]
                if s.get("name") == TEST_SHARD_STEP["name"]).update(
                run=TEST_SHARD_STEP["run"].replace("no_tests=fail", "no_tests=pass"))),
            ("doctest summary skipped", lambda w: next(
                s for s in w["jobs"]["test"]["steps"]
                if s.get("name") == WORKSPACE_DOCTEST_SUMMARY_STEP["name"]).update(
                run="true\n")),
        ):
            mutated = copy.deepcopy(workflow)
            change(mutated)
            with self.subTest(change=label), self.assertRaises(AssertionError):
                assert_rust_package_scope(mutated)

    def resolve_package_scope(
        self, *, event: str = "pull_request", detected: str = "true",
        head_ref: str = "feature/scope", changed: str = "1", number: str = "848",
        gh_status: int = 0, listing: str | None = None, python_stub: str | None = None,
        with_script: bool = True,
    ) -> tuple[dict[str, str], list[str], str]:
        """Run the resolving step against a small workspace with a fake gh."""
        if listing is None:
            listing = '{"filename":"crates/a/src/lib.rs","previous_filename":null}\n'
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            for member, manifest in (
                ("crates/a", '[package]\nname = "a"\n'),
                ("crates/b", '[package]\nname = "b"\n[dependencies]\na = { path = "../a" }\n'),
                ("apps/c", '[package]\nname = "c"\n[dev-dependencies]\nb = { path = "../../crates/b" }\n'),
            ):
                (root / member / "src").mkdir(parents=True)
                (root / member / "Cargo.toml").write_text(manifest, encoding="utf-8")
                entry = "main.rs" if member == "apps/c" else "lib.rs"
                (root / member / "src" / entry).write_text("\n", encoding="utf-8")
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/*", "apps/c"]\n', encoding="utf-8")
            (root / ".github").mkdir()
            (root / ".github/rust-scope.yml").write_bytes(FILTER_PATH.read_bytes())
            if with_script:
                (root / "scripts").mkdir()
                (root / "scripts/affected_packages.py").write_bytes(
                    (ROOT / "scripts/affected_packages.py").read_bytes())
            tools = root / "bin"
            tools.mkdir()
            calls = root / "gh-calls"
            (tools / "gh").write_text(
                "#!/usr/bin/env bash\n"
                'printf \'%s\\0\' "$@" >> "${GH_CALLS}"\n'
                'printf \'%s\' "${GH_FAKE_OUTPUT}"\n'
                'exit "${GH_FAKE_STATUS}"\n',
                encoding="utf-8",
            )
            (tools / "gh").chmod(0o755)
            if python_stub is not None:
                (tools / "python3").write_text(
                    "#!/usr/bin/env bash\n" + python_stub, encoding="utf-8")
                (tools / "python3").chmod(0o755)
            output = root / "output"
            temp = root / "runner-temp"
            temp.mkdir()
            env = RUST_PACKAGES_SCOPE_STEP["env"]
            self.assertEqual(set(env), {"EVENT_NAME", "DETECTED", "HEAD_REF", "CHANGED_FILES",
                                        "PULL_NUMBER", "GH_TOKEN"})
            completed = subprocess.run(
                ["bash", "-e", "-c", RUST_PACKAGES_SCOPE_STEP["run"]], check=True,
                capture_output=True, text=True, cwd=root,
                env=dict(os.environ, PATH=f"{tools}:{os.environ['PATH']}",
                         EVENT_NAME=event, DETECTED=detected, HEAD_REF=head_ref,
                         CHANGED_FILES=changed, PULL_NUMBER=number, RUNNER_TEMP=str(temp),
                         GITHUB_REPOSITORY="owner/repository", GITHUB_OUTPUT=str(output),
                         GH_CALLS=str(calls), GH_FAKE_STATUS=str(gh_status),
                         GH_FAKE_OUTPUT=listing),
            )
            values = dict(
                line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
            arguments = calls.read_text(encoding="utf-8").split("\0")[:-1] if calls.exists() else []
            return values, arguments, completed.stdout

    FULL_SCOPE = {
        "rust_packages": "--workspace",
        "rust_doc_packages": "--workspace",
        "conformance": "true",
    }

    def test_package_scope_selects_affected_members_on_a_pull_request(self) -> None:
        values, calls, _ = self.resolve_package_scope()
        self.assertEqual(values, {"rust_packages": "-p a -p b -p c",
                                  "rust_doc_packages": "-p a -p b",
                                  "conformance": "false"})
        self.assertEqual(calls, [
            "api", "--method", "GET", "--paginate", "-f", "per_page=100",
            "repos/owner/repository/pulls/848/files",
            "--jq", ".[] | {filename, previous_filename}",
        ])
        values, _, _ = self.resolve_package_scope(
            listing='{"filename":"apps/c/src/main.rs"}\n')
        self.assertEqual(values, {"rust_packages": "-p c", "rust_doc_packages": "none",
                                  "conformance": "false"})

    def test_package_scope_marks_only_the_exact_conformance_package(self) -> None:
        for packages, expected in (
            ("-p pos-conformance", "true"),
            ("-p pos-conformance-extra", "false"),
        ):
            with self.subTest(packages=packages):
                values, _, _ = self.resolve_package_scope(
                    python_stub=(
                        "printf 'rust_packages=" + packages
                        + "\\nrust_doc_packages=none\\n'\n"
                    )
                )
                self.assertEqual(values["rust_packages"], packages)
                self.assertEqual(values["conformance"], expected)

    def test_package_scope_runs_the_workspace_whenever_unsure(self) -> None:
        for label, overrides in (
            ("push", {"event": "push"}),
            ("dispatch", {"event": "workflow_dispatch"}),
            ("failed detection", {"detected": ""}),
            ("documentation only", {"detected": "false"}),
            ("merge queue", {"head_ref": "trunk-merge/main/1"}),
            ("api limit", {"changed": "3000"}),
            ("zero-padded api limit", {"changed": "03000"}),
            ("unknown count", {"changed": ""}),
            ("malformed count", {"changed": "1; true"}),
            ("count mismatch", {"changed": "2"}),
            ("unknown pull request", {"number": ""}),
            ("api failure", {"gh_status": 1}),
            ("empty listing", {"listing": ""}),
            ("root manifest", {"listing": '{"filename":"Cargo.toml"}\n'}),
            ("lockfile", {"listing": '{"filename":"Cargo.lock"}\n'}),
            ("rename out of a member", {"listing":
                '{"filename":"crates/a/x.rs","previous_filename":"scripts/x.rs"}\n'}),
            ("base without the script", {"with_script": False}),
            ("script failure", {"python_stub": "exit 1\n"}),
            ("one line", {"python_stub": "echo rust_packages=-p a\n"}),
            ("extra line", {"python_stub":
                "printf 'rust_packages=-p a\\nrust_doc_packages=-p a\\nx=y\\n'\n"}),
            ("swapped lines", {"python_stub":
                "printf 'rust_doc_packages=-p a\\nrust_packages=-p a\\n'\n"}),
            ("injected arguments", {"python_stub":
                "printf 'rust_packages=-p a --exclude b\\nrust_doc_packages=-p a\\n'\n"}),
            ("shell text", {"python_stub":
                "printf 'rust_packages=-p a;true\\nrust_doc_packages=-p a\\n'\n"}),
            ("empty selection", {"python_stub":
                "printf 'rust_packages=\\nrust_doc_packages=none\\n'\n"}),
            ("workspace without doctests", {"python_stub":
                "printf 'rust_packages=--workspace\\nrust_doc_packages=none\\n'\n"}),
            ("malformed doc selection", {"python_stub":
                "printf 'rust_packages=-p a\\nrust_doc_packages=-p\\n'\n"}),
        ):
            with self.subTest(label=label):
                values, calls, _ = self.resolve_package_scope(**overrides)
                self.assertEqual(values, self.FULL_SCOPE)
                if label in ("push", "dispatch", "failed detection", "documentation only",
                             "merge queue", "api limit", "zero-padded api limit"):
                    self.assertEqual(calls, [])

    def test_scope_jobs_use_trusted_base_and_fail_closed(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        scope = workflow["jobs"]["ci_change_scope"]
        steps = scope["steps"]
        self.assertEqual(
            steps[0]["with"]["ref"],
            "${{ github.event.pull_request.base.sha }}",
        )
        filter_step = next(step for step in steps if step.get("id") == "scope")
        self.assertEqual(filter_step["with"]["filters"], ".github/rust-scope.yml")
        self.assertIn("hashFiles('.github/rust-scope.yml') != ''", filter_step["if"])
        self.assertIs(filter_step["continue-on-error"], True)
        fallback_step = next(step for step in steps if step.get("id") == "fallback")
        self.assertEqual(fallback_step["if"], "steps.scope.outcome == 'failure'")
        self.assertIn("printf 'rust=true\\n' >> \"$GITHUB_OUTPUT\"", fallback_step["run"])
        full_step = next(step for step in steps if step.get("id") == "full")
        self.assertIn("hashFiles('.github/rust-scope.yml') == ''", full_step["if"])
        self.assertEqual(
            scope["outputs"]["rust"],
            "${{ steps.fallback.outputs.rust || steps.scope.outputs.rust || "
            "steps.full.outputs.rust }}",
        )

    def test_codeql_runs_for_documentation_only_pull_requests(self) -> None:
        # The main ruleset's code_scanning rule needs an uploaded analysis for
        # every PR head, so a Rust-scope skip would leave docs-only PRs unmergeable.
        workflow = load_workflow(CI_WORKFLOW_PATH)
        jobs = workflow["jobs"]
        condition = jobs["codeql"]["if"]
        self.assertEqual(jobs["codeql"]["needs"], stages.PREFLIGHT_STAGE_NEEDS)
        self.assertEqual(condition, stages.CODEQL_IF)
        self.assertTrue(condition.endswith(
            "|| needs.ci_change_scope.outputs.rust == 'false') }}"))
        self.assertIn(stages.NOT_QUICK, condition)
        self.assertNotIn("cargo-crap", condition)
        required = jobs["codeql-required"]
        self.assertEqual(required["name"], stages.quick_name(*stages.DRAFT_NAMES["codeql-required"]))
        self.assertEqual(required["needs"], ["codeql"])
        self.assertIn('test "${CODEQL_RESULT}" = "${expected}"', required["steps"][0]["run"])
        for rust in ("true", "false"):
            baseline = gate_baseline(jobs["ci-gate"]["needs"], "pull_request", rust, "true")
            self.assertFalse(run_ci_gate(jobs, {**baseline, "codeql": "skipped"},
                                         event="pull_request", rust=rust))
        codeql = load_workflow(CODEQL_WORKFLOW_PATH)
        self.assertEqual(list(codeql["jobs"]), ["analyze"])
        self.assertNotIn("if", codeql["jobs"]["analyze"])

    def test_documentation_only_paths_skip_rust_gate(self) -> None:
        paths = [
            "README.md",
            "guide/topic.mdx",
            "adr/decision.adoc",
            "notes/history.rst",
            ".agents/skills/example.md",
            "docs/reference.txt",
        ]
        self.assertFalse(rust_gate_required(paths, self.patterns))

    def test_unknown_and_build_inputs_require_rust_gate(self) -> None:
        paths = ("src/lib.rs", "Cargo.toml", "plugin.wit", ".github/workflows/ci.yml")
        for path in paths:
            with self.subTest(path=path):
                self.assertTrue(rust_gate_required([path], self.patterns))

    def test_deleted_and_renamed_rust_inputs_require_rust_gate(self) -> None:
        self.assertTrue(rust_gate_required(["old.rs"], self.patterns))
        self.assertTrue(rust_gate_required(["old.rs", "moved.md"], self.patterns))

    def test_core_gates_run_after_successful_preflight_on_push(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        assert_core_jobs_run_on_main_push(workflow)

    def test_windows_owner_lane_is_blocking_and_runs_beside_core(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        native = load_workflow(ROOT / ".github/workflows/owner-bridge-windows.yml")
        assert_owner_windows_lane(workflow, native)
        assert_standard_stage_runner_cap(workflow)

    def test_every_native_evidence_step_is_mandatory_and_ordered(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        native = load_workflow(ROOT / ".github/workflows/owner-bridge-windows.yml")
        assert_owner_windows_lane(workflow, native)
        steps = native["jobs"]["owner-bridge-windows"]["steps"]
        for index, _ in enumerate(steps):
            for action in ("remove", "skip", "ignore", "fabricate", "duplicate"):
                changed = copy.deepcopy(native)
                candidates = changed["jobs"]["owner-bridge-windows"]["steps"]
                if action == "remove": candidates.pop(index)
                elif action == "skip": candidates[index]["if"] = "false"
                elif action == "ignore": candidates[index]["continue-on-error"] = True
                elif action == "fabricate": candidates[index] = {"run": "echo fabricated > coverage.json"}
                else: candidates.insert(index, copy.deepcopy(candidates[index]))
                with self.subTest(index=index, action=action), self.assertRaises(AssertionError):
                    assert_owner_windows_lane(workflow, changed)
        changed = copy.deepcopy(native)
        changed["jobs"]["owner-bridge-windows"]["steps"].reverse()
        with self.assertRaises(AssertionError):
            assert_owner_windows_lane(workflow, changed)

    def test_native_graph_controls_types_and_producer_indirection_fail_closed(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        native = load_workflow(ROOT / ".github/workflows/owner-bridge-windows.yml")
        for mutate in (
            lambda w: w.update(permissions={"contents": "write"}),
            lambda w: w.update(env={"FAKE_COVERAGE": "1"}),
            lambda w: w[True].update(pull_request_target={}),
            lambda w: w["jobs"].update(fabricate={"runs-on": "ubuntu-latest"}),
            lambda w: w["jobs"]["owner-bridge-windows"].update(**{"timeout-minutes": 90.0}),
            lambda w: w["jobs"]["owner-bridge-windows"].update(**{"if": "false"}),
            lambda w: w["jobs"]["owner-bridge-windows"]["steps"][0]["with"].update(**{"persist-credentials": 0}),
            # The full 1,000-ceremony readiness soak must stay in the lane.
            lambda w: w["jobs"].pop("readiness-soak"),
            lambda w: w["jobs"]["readiness-soak"]["steps"][-1]["env"].update(
                OWNER_BRIDGE_READINESS_RUNS_PER_WORKER="5"),
            lambda w: w["jobs"]["readiness-soak"]["steps"][-1].update(**{"continue-on-error": True}),
            lambda w: w["jobs"]["readiness-soak"]["steps"][-1].update(
                run=w["jobs"]["readiness-soak"]["steps"][-1]["run"].replace(
                    "--exact $test --nocapture", "--exact $test --nocapture --skip native")),
            lambda w: next(s for s in w["jobs"]["owner-bridge-windows"]["steps"]
                           if s.get("id") == "coverage")["env"].pop(
                "OWNER_BRIDGE_READINESS_RUNS_PER_WORKER"),
        ):
            changed = copy.deepcopy(native); mutate(changed)
            with self.subTest(mutate=mutate), self.assertRaises(AssertionError):
                assert_owner_windows_lane(workflow, changed)
        native_policy.check_repository()
        original = native_policy.producer_sources()
        for name, source in original.items():
            for changed in ("", source + "\n# unreviewed producer\n", "print('fabricated')\n"):
                sources = dict(original, **{name: changed})
                with self.subTest(name=name), self.assertRaises(native_policy.PolicyError):
                    native_policy.check(native, sources)
        with self.assertRaises(native_policy.PolicyError):
            native_policy.check(native, {})

    def test_desktop_observer_cannot_change_native_evidence_or_control_processes(self) -> None:
        native = load_workflow(ROOT / ".github/workflows/owner-bridge-windows.yml")
        coverage = native["jobs"]["owner-bridge-windows"]["steps"][9]
        for before, after in (
            ("--include-ignored", "--include-ignored --skip native"),
            (" --nocapture", ""),
            ("$nativeResult = $LASTEXITCODE", "$nativeResult = 0"),
            ("[System.IO.File]::WriteAllText($marker, 'stop')", "Write-Output 'not stopped'"),
        ):
            changed = copy.deepcopy(native)
            run = changed["jobs"]["owner-bridge-windows"]["steps"][9]["run"]
            self.assertEqual(run.count(before), 1)
            changed["jobs"]["owner-bridge-windows"]["steps"][9]["run"] = run.replace(before, after)
            with self.assertRaises(native_policy.PolicyError):
                native_policy.check(changed)
        self.assertIn("cargo llvm-cov", coverage["run"])
        # A hang must fail this step (so failure-only diagnostics run) and the
        # observer must stream live rather than only after the step returns.
        self.assertEqual(coverage["timeout-minutes"], 65)
        self.assertIn("-NoNewWindow -PassThru", coverage["run"])
        self.assertNotIn("Receive-Job", coverage["run"])
        for change in (
            lambda step: step.pop("timeout-minutes"),
            lambda step: step.update(**{"timeout-minutes": 90}),
            lambda step: step.update(run=step["run"].replace(
                "-NoNewWindow -PassThru", "-NoNewWindow -PassThru -RedirectStandardOutput observer.log")),
        ):
            changed = copy.deepcopy(native)
            change(changed["jobs"]["owner-bridge-windows"]["steps"][9])
            with self.assertRaises(native_policy.PolicyError):
                native_policy.check(changed)
        for name in ("Export failed native coverage diagnostics", "Retain failed native coverage diagnostics"):
            step = next(s for s in native["jobs"]["owner-bridge-windows"]["steps"] if s.get("name") == name)
            self.assertEqual(step["if"], "${{ failure() && !cancelled() && steps.coverage.outcome == 'failure' }}")
        sources = native_policy.producer_sources()
        name = "scripts/observe-owner-desktop.ps1"
        for payload in ("Stop-Process -Id 1", "Get-CimInstance Win32_Process | Select-Object CommandLine"):
            altered = dict(sources, **{name: sources[name] + "\n" + payload})
            with self.assertRaises(native_policy.PolicyError):
                native_policy.check(native, altered)

    def test_windows_owner_lane_rejects_missing_or_weakened_gates(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        native = load_workflow(ROOT / ".github/workflows/owner-bridge-windows.yml")

        def weaken_gate(before: str, after: str):
            def change(w: dict) -> None:
                step = w["jobs"]["ci-gate"]["steps"][0]
                step["run"] = step["run"].replace(before, after)
            return change

        def also_need(job: str, need: str):
            return lambda w: w["jobs"][job].update(needs=[*w["jobs"][job]["needs"], need])

        for change in (
            lambda w: w["jobs"].pop("owner-bridge-windows"),
            lambda w: w["jobs"]["owner-bridge-windows"].update(needs=["ci_change_scope"]),
            lambda w: w["jobs"]["owner-bridge-windows"].update(**{"continue-on-error": True}),
            lambda w: w["jobs"]["owner-bridge-windows"].update(
                **{"if": "${{ needs.ci_change_scope.outputs.owner_windows == 'true' }}"}),
            lambda w: w["jobs"]["owner-bridge-windows"].update(
                **{"if": "${{ needs.ci_change_scope.outputs.rust == 'true' && "
                         "needs.ci_change_scope.outputs.owner_windows != 'false' && false }}"}),
            lambda w: w["jobs"]["owner-bridge-windows"].update(
                **{"if": "${{ needs.ci_change_scope.outputs.rust == 'true' && "
                         "github.event_name == 'pull_request' && "
                         "needs.ci_change_scope.outputs.owner_windows == 'true' }}"}),
            lambda w: w["jobs"]["ci-gate"]["needs"].remove("owner-bridge-windows"),
            lambda w: w["jobs"]["cargo-crap"]["needs"].remove("owner-bridge-windows"),
            also_need("fmt", "owner-bridge-windows"),
            also_need("rustdoc", "cargo-crap"),
            lambda w: w["jobs"]["codeql"].update(needs=["ci_change_scope", "cargo-crap"]),
            also_need("asan-build", "cargo-crap"),
            also_need("mutation-checks", "cargo-crap"),
            also_need("asan", "cargo-crap"),
            lambda w: w["jobs"]["ci-gate"]["steps"][0]["env"].update(NEEDS="{}"),
            lambda w: w["jobs"]["ci-gate"]["steps"][0].update(run="true"),
            weaken_gate('$scope.owner_windows == "false"', '$scope.owner_windows != "true"'),
        ):
            mutated = copy.deepcopy(workflow)
            change(mutated)
            with self.assertRaises(AssertionError):
                assert_owner_windows_lane(mutated, native)

    def test_ci_gate_needs_every_blocking_job(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        assert_ci_gate_contract(workflow)
        for job in workflow["jobs"]["ci-gate"]["needs"]:
            mutated = copy.deepcopy(workflow)
            mutated["jobs"]["ci-gate"]["needs"].remove(job)
            with self.subTest(job=job), self.assertRaisesRegex(
                AssertionError, "every blocking job"
            ):
                assert_ci_gate_contract(mutated)
        mutated = copy.deepcopy(workflow)
        mutated["jobs"]["new-job"] = {"runs-on": "ubuntu-24.04", "steps": [{"run": "true"}]}
        with self.assertRaisesRegex(AssertionError, "every blocking job"):
            assert_ci_gate_contract(mutated)
        for field, value in (("if", "${{ !cancelled() }}"), ("continue-on-error", True)):
            mutated = copy.deepcopy(workflow)
            mutated["jobs"]["ci-gate"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(
                AssertionError, "unconditional blocking"
            ):
                assert_ci_gate_contract(mutated)

    def test_the_fast_parser_reads_every_workflow_as_the_python_one_does(self) -> None:
        paths = sorted(
            path for path in (ROOT / ".github").rglob("*") if path.suffix in (".yml", ".yaml")
        )
        self.assertIn(CI_WORKFLOW_PATH, paths)
        for fast in (stages.SafeLoader, UniqueKeys, GithubActionsLoader):
            python = type("PythonLoader", (yaml.SafeLoader,), {
                "yaml_constructors": fast.yaml_constructors,
                "yaml_implicit_resolvers": fast.yaml_implicit_resolvers,
            })
            for path in paths:
                with self.subTest(loader=fast.__name__, path=path.name):
                    text = path.read_text(encoding="utf-8")
                    # The text form also tells True, 1 and 1.0 apart.
                    self.assertEqual(
                        repr(yaml.load(text, Loader=fast)), repr(yaml.load(text, Loader=python))
                    )

    def test_ci_gate_accepts_only_the_expected_result_of_each_job(self) -> None:
        jobs = load_workflow(CI_WORKFLOW_PATH)["jobs"]
        needs = jobs["ci-gate"]["needs"]
        for event, rust, owner in GATE_SCENARIOS:
            baseline = gate_baseline(needs, event, rust, owner)
            with self.subTest(event=event, rust=rust, owner=owner):
                self.assertTrue(run_ci_gate(jobs, baseline, event=event, rust=rust, owner=owner))
            for job in needs:
                for result in (*JOB_RESULTS, ""):
                    if result == baseline[job]:
                        continue
                    with self.subTest(event=event, rust=rust, owner=owner, job=job,
                                      result=result):
                        self.assertFalse(run_ci_gate(
                            jobs, {**baseline, job: result},
                            event=event, rust=rust, owner=owner,
                        ))

    def test_ci_gate_requires_success_from_a_job_it_has_no_skip_rule_for(self) -> None:
        jobs = load_workflow(CI_WORKFLOW_PATH)["jobs"]
        for rust in ("true", "false"):
            baseline = gate_baseline(jobs["ci-gate"]["needs"], "pull_request", rust, "true")
            for result in JOB_RESULTS:
                with self.subTest(rust=rust, result=result):
                    self.assertEqual(
                        run_ci_gate(jobs, {**baseline, "new-job": result},
                                    event="pull_request", rust=rust),
                        result == "success",
                    )
        script = stages.ci_gate_script(jobs)
        self.assertFalse(stages._run_gate(script, "", "push"))

    def test_only_reporters_of_required_checks_run_in_a_cancelled_run(self) -> None:
        jobs = load_workflow(CI_WORKFLOW_PATH)["jobs"]
        always = sorted(name for name, job in jobs.items() if "always()" in str(job.get("if")))
        self.assertEqual(always, ["ci-gate", "codeql-required", "mutation-required"])
        for name in always:
            self.assertFalse(set(job_needs(jobs[name])) & set(always))
        # The mutation fan-in is the one called job allowed to: skipping it in a
        # cancelled run would rest on what GitHub then concludes for the caller.
        called = sorted(
            (job["uses"], name)
            for job in jobs.values() if "uses" in job
            for name, inner in load_workflow(ROOT / job["uses"])["jobs"].items()
            if "always()" in str(inner.get("if"))
        )
        self.assertEqual(called, [("./.github/workflows/mutation.yml", "mutation-gate")])

    def test_credential_custody_runs_the_built_gateway_under_systemd(self) -> None:
        jobs = load_workflow(CI_WORKFLOW_PATH)["jobs"]
        self.assertIn("credential-custody", jobs["ci-gate"]["needs"])
        job = jobs["credential-custody"]
        self.assertNotIn("continue-on-error", job)
        self.assertEqual(job["steps"][-12:], [
            {"name": "Build the Gateway as deployed",
             "run": "cargo build -p piglor-gateway --locked"},
            {"name": "Load credentials through systemd as a non-root user and as root",
             "run": "scripts/check_credential_custody_systemd.sh target/debug/piglor-gateway"},
            {"name": "Build the web server", "run": "cargo build -p pos-cli --locked"},
            {"name": "Restart the Gateway and web units under systemd",
             "run": "scripts/check_web_restart_systemd.py target/debug/piglor-gateway "
                    "target/debug/pos\n"},
            {"name": "Build the drill's sealer of key file copies",
             "run": "cargo build -p pos-resident-keys --locked --example resident_drill_copy"},
            {"name": "Build the drill's signer of trust records",
             "run": "cargo build -p pos-conformance --locked --bin sign-conformance-report"},
            {"name": "Run the resident key script and its units under systemd",
             "run": "scripts/check_resident_keys_systemd.py target/debug/piglor-gateway "
                    "target/debug/examples/resident_drill_copy "
                    "target/debug/sign-conformance-report\n"},
            {"name": "Test the Gateway database script",
             "run": "python3 scripts/test_gateway_database.py"},
            {"name": "Back up, restore and roll back an installed Gateway under systemd",
             "run": "scripts/check_gateway_restore_systemd.py target/debug/piglor-gateway "
                    "target/debug/sign-conformance-report\n"},
            {"name": "Build the inference service",
             "run": "cargo build -p piglor-inference --locked"},
            {"name": "Run the provenance key script and its units under systemd",
             "run": "scripts/check_provenance_keys_systemd.py target/debug/piglor-gateway "
                    "target/debug/piglor-inference target/debug/sign-conformance-report\n"},
            {"name": "Refuse a release build of the hand-built credential feature",
             "run": "set -euo pipefail\n"
                    'if output="$(cargo check --color=never --release -p pos-local-erasure-loader \\\n'
                    '  --features hand-built-credentials --locked 2>&1)"; then\n'
                    '  echo "${output}"\n'
                    "  echo 'a release build accepted hand-built-credentials' >&2\n"
                    "  exit 1\n"
                    "fi\n"
                    'echo "${output}"\n'
                    "grep -Fqx 'error: hand-built-credentials is for tests and needs debug assertions'"
                    ' <<<"${output}"\n'},
        ])

    def test_owner_uhid_lane_runs_beside_core_and_blocks_only_its_consumers(self) -> None:
        jobs = load_workflow(CI_WORKFLOW_PATH)["jobs"]
        self.assertEqual(jobs["owner-ctap-uhid"], {
            "name": "owner-ctap-uhid",
            "needs": ["ci_change_scope"],
            "if": "${{ needs.ci_change_scope.outputs.rust == 'true' && "
                  "needs.ci_change_scope.outputs.owner_uhid == 'true' && "
                  + stages.NOT_QUICK + " }}",
            "uses": "./.github/workflows/owner-ctap-uhid.yml",
            "permissions": {"contents": "read"},
        })
        scope = jobs["ci_change_scope"]
        self.assertEqual(scope["outputs"]["owner_uhid"], "${{ steps.owner_uhid.outputs.owner_uhid }}")
        self.assertEqual(len([step for step in scope["steps"] if step.get("id") == "owner_uhid"]), 1)
        consumers = sorted(name for name, job in jobs.items() if "owner-ctap-uhid" in job_needs(job))
        self.assertEqual(consumers, ["cargo-crap", "ci-gate"])
        self.assertEqual(sorted(name for name in jobs if "owner-ctap-uhid" in transitive_needs(jobs, name)),
                         OWNER_WINDOWS_DOWNSTREAM)
        scope_filter = yaml.safe_load((ROOT / ".github/rust-scope.yml").read_text(encoding="utf-8"))["owner_uhid"]
        self.assertFalse([pattern for pattern in scope_filter if pattern.startswith("!")])
        for required in ("crates/pos-owner-ctap/**", "crates/pos-owner-bridge/**", "Cargo.lock",
                         ".github/workflows/owner-ctap-uhid.yml", ".github/workflows/ci.yml",
                         ".github/rust-scope.yml", "scripts/*owner*", "scripts/*cargo_crap*", "covgate.toml"):
            self.assertIn(required, scope_filter)

    def test_asan_runs_beside_mutation_and_ci_gate_still_requires_both(self) -> None:
        jobs = load_workflow(CI_WORKFLOW_PATH)["jobs"]
        asan = jobs["asan"]
        self.assertEqual(asan["needs"], stages.ASAN_NEEDS)
        self.assertNotIn("mutation", asan["if"])
        self.assertEqual(asan["if"], stages.ASAN_IF)
        self.assertIn("needs.asan-build.result == 'success'", asan["if"])
        for name in ("mutation-checks", "asan-build"):
            self.assertEqual(jobs[name]["needs"], stages.PREFLIGHT_STAGE_NEEDS)
            self.assertIn(stages.NOT_QUICK, " ".join(jobs[name]["if"].split()))
        for name in ("mutation-checks", "asan-build", "asan"):
            self.assertIn(name, jobs["ci-gate"]["needs"])

    def test_failed_native_diagnostics_cannot_qualify_or_weaken_measurement(self) -> None:
        native = load_workflow(ROOT / ".github/workflows/owner-bridge-windows.yml")
        for name, field, before, after in (
            ("Export failed native coverage diagnostics", "if", "steps.coverage.outcome == 'failure'", "steps.coverage.outcome == 'success'"),
            ("Export failed native coverage diagnostics", "run", "cargo llvm-cov report -p", "cargo llvm-cov -p"),
            ("Export failed native coverage diagnostics", "run", "failed-measurement-diagnostic-only", "qualified"),
            ("Export failed native coverage diagnostics", "run", "Get-ChildItem -LiteralPath $profileDirectory", "Get-ChildItem -LiteralPath $metadata.target_directory"),
            ("Export failed native coverage diagnostics", "run", "Join-Path $metadata.target_directory 'llvm-cov-target'", "$metadata.target_directory"),
            ("Export failed native coverage diagnostics", "run", "CARGO_LLVM_COV_TARGET_DIR", "CARGO_TARGET_DIR"),
            ("Retain failed native coverage diagnostics", "name", "owner-windows-failed-diagnostic-", "owner-windows-lcov-"),
            ("Retain failed native coverage diagnostics", "path", "owner-windows-failed-diagnostic/", "owner-windows.lcov"),
        ):
            changed = copy.deepcopy(native)
            step = next(s for s in changed["jobs"]["owner-bridge-windows"]["steps"] if s.get("name") == name)
            target = step["with"] if field in ("name", "path") else step
            self.assertIn(before, target[field])
            target[field] = target[field].replace(before, after)
            with self.subTest(name=name, field=field), self.assertRaises(native_policy.PolicyError):
                native_policy.check(changed)
        steps = native["jobs"]["owner-bridge-windows"]["steps"]
        measurement = next(s for s in steps if s.get("id") == "coverage")
        self.assertNotIn("continue-on-error", measurement)
        report = next(s for s in steps if s.get("name") == "Export failed native coverage diagnostics")
        self.assertIn("profile unavailable", report["run"])
        self.assertIn("failure()", report["if"])
        self.assertNotIn("--fail-under", report["run"])

    def test_windows_single_native_run_keeps_fixtures_and_documentation_required(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        native = load_workflow(ROOT / ".github/workflows/owner-bridge-windows.yml")
        steps = native["jobs"]["owner-bridge-windows"]["steps"]
        self.assertFalse(any("--skip" in step.get("run", "") for step in steps))
        commands = [step.get("run", "") for step in steps]
        self.assertEqual(sum("cargo llvm-cov -p pos-owner-bridge-windows" in run for run in commands), 1)
        runtime_at = next(index for index, step in enumerate(steps) if step.get("id") == "runtime")
        native_tests_at = next(index for index, step in enumerate(steps) if step.get("id") == "coverage")
        self.assertLess(runtime_at, native_tests_at)
        for name, before, after in (
            (
                "Measure only shim source coverage",
                "--no-fail-fast",
                "",
            ),
            (
                "Measure only shim source coverage",
                "-- --include-ignored",
                "-- --include-ignored --skip tests::native_window_environment_and_buffers_lifecycle",
            ),
            (
                "Measure only shim source coverage",
                "cargo llvm-cov -p",
                "cargo llvm-cov report -p",
            ),
            (
                "Test portable bridge, owner executable and native docs",
                "-p pos-owner-bridge -p piglor-owner",
                "-p pos-owner-bridge",
            ),
            (
                "Test portable bridge, owner executable and native docs",
                "--doc -- --include-ignored",
                "--no-run -- --include-ignored",
            ),
        ):
            mutated = copy.deepcopy(native)
            step = next(s for s in mutated["jobs"]["owner-bridge-windows"]["steps"] if s.get("name") == name)
            self.assertIn(before, step["run"])
            step["run"] = step["run"].replace(before, after)
            with self.subTest(name=name, before=before), self.assertRaises(AssertionError):
                assert_owner_windows_lane(workflow, mutated)

    def test_windows_full_file_coverage_rejects_weakened_or_missing_scopes(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        native = load_workflow(ROOT / ".github/workflows/owner-bridge-windows.yml")
        name = "Enforce both full-file Windows coverage floors"
        for before, after in (
            ("--fail-under-lines 99", "--fail-under-lines 98"),
            ("--fail-under-regions 99", "--fail-under-regions 98"),
            ("--fail-under-lines 95", "--fail-under-lines 94"),
            ("--fail-under-regions 80", "--fail-under-regions 79"),
            ("--scope safe", "--scope ffi"),
            ("--list-report", "--scope all"),
            ("$ffiResult = $LASTEXITCODE", "$ffiResult = 0"),
        ):
            mutated = copy.deepcopy(native)
            step = next(s for s in mutated["jobs"]["owner-bridge-windows"]["steps"] if s.get("name") == name)
            step["run"] = step["run"].replace(before, after)
            with self.subTest(before=before), self.assertRaises(AssertionError):
                assert_owner_windows_lane(workflow, mutated)
        for replacement in (None, "${{ success() }}"):
            mutated = copy.deepcopy(native)
            steps = mutated["jobs"]["owner-bridge-windows"]["steps"]
            step = next(s for s in steps if s.get("name") == name)
            if replacement is None:
                steps.remove(step)
            else:
                step["if"] = replacement
            with self.subTest(replacement=replacement), self.assertRaises(AssertionError):
                assert_owner_windows_lane(workflow, mutated)

    def test_parallel_validation_preserves_every_required_command(self) -> None:
        assert_parallel_validation_contract(load_workflow(CI_WORKFLOW_PATH))

    def test_owner_bridge_coverage_scope_runs_with_fixtures_and_real_metadata(self) -> None:
        jobs = load_workflow(CI_WORKFLOW_PATH)["jobs"]
        expected = (
            ("owner-bridge-policies", {
                "name": "Test Windows shim coverage exclusions",
                "run": "python scripts/test_owner_bridge_windows_cov_ignore.py",
            }),
            ("clippy", {
                "name": "Exercise Windows shim coverage exclusions with real metadata",
                "run": "set -euo pipefail\n"
                "cargo metadata --locked --no-deps --format-version 1 |\n"
                "  python scripts/owner_bridge_windows_cov_ignore.py > "
                '"${RUNNER_TEMP}/owner-bridge-windows-cov-ignore.txt"\n'
                'test -s "${RUNNER_TEMP}/owner-bridge-windows-cov-ignore.txt"\n',
            }),
        )
        for owner, step in expected:
            with self.subTest(job=owner):
                self.assertEqual(
                    [candidate for candidate in jobs[owner]["steps"]
                     if candidate.get("name") == step["name"]],
                    [step],
                )

    def test_native_width_counter_runs_on_the_actual_narrower_target(self) -> None:
        expected = {
            "name": "Exercise native-width canonical length arithmetic",
            "run": "cargo test -p pos-core --target i686-pc-windows-msvc --lib --locked "
            "canonical_length_tests -- --include-ignored",
        }
        steps = load_workflow(CI_WORKFLOW_PATH)["jobs"]["ledger-windows"]["steps"]
        self.assertEqual(
            [step for step in steps if step.get("name") == expected["name"]],
            [expected],
        )

    def test_parallel_validation_rejects_missing_or_weakened_commands(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        for owner, required in (
            ("feature-matrix", FEATURE_MATRIX_STEPS),
            ("test", (WORKSPACE_DOCTEST_STEP,)),
            ("rustdoc", (WORKSPACE_RUSTDOC_STEP,)),
            ("clippy", (CLIPPY_FUZZ_STEP,)),
        ):
            for expected in required:
                for change in ("remove", "if", "continue-on-error", "run"):
                    with self.subTest(owner=owner, step=expected["name"], change=change):
                        mutated = copy.deepcopy(workflow)
                        steps = mutated["jobs"][owner]["steps"]
                        step = next(s for s in steps if s.get("name") == expected["name"])
                        if change == "remove":
                            steps.remove(step)
                        else:
                            step[change] = True if change == "continue-on-error" else "false"
                        with self.assertRaisesRegex(AssertionError, "exact required step"):
                            assert_parallel_validation_contract(mutated)

    def test_rustdoc_contract_rejects_broken_cache_and_weakened_job(self) -> None:
        changes = (
            (
                "steps",
                [{"uses": RUST_CACHE_ACTION}, WORKSPACE_RUSTDOC_STEP],
                "broken documentation target cache",
            ),
            ("needs", ["ci_change_scope"], "standard-stage prerequisites"),
            ("if", "${{ always() }}", "standard-stage prerequisites"),
            ("timeout-minutes", 60, "blocking 30-minute limit"),
            ("continue-on-error", True, "blocking 30-minute limit"),
        )
        for field, value, message in changes:
            with self.subTest(field=field):
                mutated = copy.deepcopy(load_workflow(CI_WORKFLOW_PATH))
                mutated["jobs"]["rustdoc"][field] = value
                with self.assertRaisesRegex(AssertionError, message):
                    assert_parallel_validation_contract(mutated)

    def test_rustdoc_contract_rejects_weakened_environment(self) -> None:
        for variable, value in (("RUSTDOCFLAGS", ""), ("CARGO_INCREMENTAL", "1")):
            with self.subTest(variable=variable):
                mutated = copy.deepcopy(load_workflow(CI_WORKFLOW_PATH))
                step = next(
                    step for step in mutated["jobs"]["rustdoc"]["steps"]
                    if step.get("name") == WORKSPACE_RUSTDOC_STEP["name"]
                )
                step["env"][variable] = value
                with self.assertRaisesRegex(AssertionError, "exact required step"):
                    assert_parallel_validation_contract(mutated)

    def test_parallel_validation_rejects_an_omitted_feature_result(self) -> None:
        mutated = copy.deepcopy(load_workflow(CI_WORKFLOW_PATH))
        mutated["jobs"]["ci-gate"]["needs"].remove("feature-matrix")
        with self.assertRaisesRegex(AssertionError, "every blocking job"):
            assert_parallel_validation_contract(mutated)

    def test_core_workers_reclaim_sdk_headroom_before_cache_and_build(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        assert_core_sdk_headroom(workflow)
        for job_name in ("test-shard", "coverage"):
            with self.subTest(job=job_name):
                program = workflow["jobs"][job_name]["steps"][1]["run"]
                result = subprocess.run(
                    ["bash", "-n"], input=program, text=True, capture_output=True, check=False
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_test_shards_keep_no_checkout_credential(self) -> None:
        checkout = load_workflow(CI_WORKFLOW_PATH)["jobs"]["test-shard"]["steps"][0]
        self.assertEqual(
            checkout,
            {
                "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "with": {"persist-credentials": False},
            },
        )

    def test_core_headroom_rejects_missing_duplicate_or_late_setup(self) -> None:
        for job_name in ("test-shard", "coverage"):
            for change in ("missing", "duplicate", "before-checkout", "after-cache"):
                with self.subTest(job=job_name, change=change):
                    workflow = copy.deepcopy(load_workflow(CI_WORKFLOW_PATH))
                    steps = workflow["jobs"][job_name]["steps"]
                    headroom = steps.pop(1)
                    if change == "duplicate":
                        steps[1:1] = [headroom, copy.deepcopy(headroom)]
                    elif change == "before-checkout":
                        steps.insert(0, headroom)
                    elif change == "after-cache":
                        steps.append(headroom)
                    with self.assertRaisesRegex(AssertionError, "SDK headroom"):
                        assert_core_sdk_headroom(workflow)

    def test_core_headroom_rejects_unsafe_cleanup_or_missing_receipts(self) -> None:
        edits = (
            ("/usr/share/dotnet/sdk", "/usr/share/dotnet"),
            ("/usr/local/lib/android/sdk", "/usr/local"),
            ("test ! -L", "true #"),
            ("readlink -e", "printf"),
            ("--one-file-system", ""),
            ("df -B1", "true #"),
            ("df -i", "true #"),
            ("set -euo pipefail", "set +e"),
        )
        for job_name in ("test-shard", "coverage"):
            for old, new in edits:
                with self.subTest(job=job_name, edit=old):
                    workflow = copy.deepcopy(load_workflow(CI_WORKFLOW_PATH))
                    steps = workflow["jobs"][job_name]["steps"]
                    # Mutate one consumer independently of the parsed YAML alias.
                    steps[1] = copy.deepcopy(steps[1])
                    self.assertIn(old, steps[1]["run"])
                    steps[1]["run"] = steps[1]["run"].replace(old, new)
                    with self.assertRaisesRegex(AssertionError, "SDK headroom"):
                        assert_core_sdk_headroom(workflow)

    def test_core_headroom_rejects_guard_bypasses_and_permissive_steps(self) -> None:
        for job_name in ("test-shard", "coverage"):
            for extra in (
                {"if": "${{ true }}"},
                {"if": "${{ runner.os == 'Linux' }}"},
                {"continue-on-error": True},
                {"shell": "bash {0} || true"},
                {"working-directory": "/tmp"},
            ):
                with self.subTest(job=job_name, extra=extra):
                    workflow = copy.deepcopy(load_workflow(CI_WORKFLOW_PATH))
                    steps = workflow["jobs"][job_name]["steps"]
                    steps[1] = copy.deepcopy(steps[1])
                    steps[1].update(extra)
                    with self.assertRaisesRegex(AssertionError, "SDK headroom"):
                        assert_core_sdk_headroom(workflow)

    def test_core_headroom_rejects_a_changed_free_space_threshold(self) -> None:
        threshold = f"$(({SDK_KEEP_FREE_GIB} * "
        for label, old, new in (
            ("removed", SDK_KEEP_FREE_CHECK, ""),
            ("raised", threshold, f"$(({SDK_KEEP_FREE_GIB + 1} * "),
            ("lowered", threshold, f"$(({SDK_KEEP_FREE_GIB - 1} * "),
        ):
            with self.subTest(edit=label):
                workflow = copy.deepcopy(load_workflow(CI_WORKFLOW_PATH))
                step = workflow["jobs"]["test-shard"]["steps"][1]
                self.assertIn(old, step["run"])
                step["run"] = step["run"].replace(old, new)
                with self.assertRaisesRegex(AssertionError, "SDK headroom"):
                    assert_core_sdk_headroom(workflow)

    def test_coverage_headroom_cannot_keep_the_sdks(self) -> None:
        workflow = copy.deepcopy(load_workflow(CI_WORKFLOW_PATH))
        jobs = workflow["jobs"]
        jobs["coverage"]["steps"][1] = jobs["test-shard"]["steps"][1]
        with self.assertRaisesRegex(AssertionError, "coverage must reclaim"):
            assert_core_sdk_headroom(workflow)

    def test_core_headroom_requires_the_closing_disk_report(self) -> None:
        for job_name in ("test-shard", "coverage"):
            with self.subTest(job=job_name):
                workflow = copy.deepcopy(load_workflow(CI_WORKFLOW_PATH))
                workflow["jobs"][job_name]["steps"].pop()
                with self.assertRaisesRegex(AssertionError, "reporting free disk"):
                    assert_core_sdk_headroom(workflow)

    def run_test_shard_headroom(self, free_bytes: int) -> tuple[str, list[str], list[str]]:
        """Run the shard's script with df, stat and sudo stubbed and temporary SDKs."""
        script = load_workflow(CI_WORKFLOW_PATH)["jobs"]["test-shard"]["steps"][1]["run"]
        sdk_paths = "/usr/local/lib/android/sdk /usr/share/dotnet/sdk"
        self.assertEqual(script.count(sdk_paths), 1)
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory).resolve()
            sdks = [root / "android-sdk", root / "dotnet-sdk"]
            for sdk in sdks:
                sdk.mkdir()
            removals = root / "removals"
            removals.touch()
            for name, body in (
                ("df", f'case "$*" in *--output=avail*) printf "Avail\\n{free_bytes}\\n";; esac'),
                ("stat", "echo 1"),
                ("sudo", f'printf "%s\\n" "$*" >>"{removals}"'),
            ):
                stub = root / name
                stub.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
                stub.chmod(0o755)
            result = subprocess.run(
                ["bash", "-c", script.replace(sdk_paths, " ".join(map(str, sdks)))],
                env={
                    "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                    "GITHUB_WORKSPACE": str(root),
                    "RUNNER_TEMP": str(root),
                },
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = [f"rm -rf --one-file-system -- {sdk}" for sdk in sdks]
            return result.stdout, removals.read_text(encoding="utf-8").splitlines(), expected

    def test_test_shard_keeps_or_removes_sdks_by_free_space(self) -> None:
        threshold = SDK_KEEP_FREE_GIB * 1024**3
        for free_bytes in (threshold, threshold + 1):
            with self.subTest(free_bytes=free_bytes):
                output, removals, _ = self.run_test_shard_headroom(free_bytes)
                self.assertIn(f"CI SDKs kept: {free_bytes} bytes free on /", output)
                self.assertEqual(removals, [])
        for free_bytes in (threshold - 1, 0):
            with self.subTest(free_bytes=free_bytes):
                output, removals, expected = self.run_test_shard_headroom(free_bytes)
                self.assertNotIn("CI SDKs kept", output)
                self.assertEqual(removals, expected)

    def test_the_web_client_browser_test_runs_with_the_pinned_chrome(self) -> None:
        jobs = load_workflow(CI_WORKFLOW_PATH)["jobs"]
        pinned = next(
            step for step in jobs["world-client-browser-parity"]["steps"]
            if step.get("id") == "setup-chrome"
        )
        for job, test_step in (
            ("test-shard", TEST_SHARD_STEP["name"]),
            ("coverage", COVERAGE_GENERATE_STEP["name"]),
        ):
            with self.subTest(job=job):
                steps = jobs[job]["steps"]
                names = [step.get("name") for step in steps]
                named = names.index("Name the pinned Chrome")
                install, name = steps[named - 1 : named + 1]
                self.assertEqual(install["id"], "setup-chrome")
                self.assertEqual(install["uses"], pinned["uses"])
                self.assertEqual(
                    install["with"]["chrome-version"], pinned["with"]["chrome-version"]
                )
                self.assertNotIn("if", install)
                self.assertEqual(
                    name,
                    {
                        "name": "Name the pinned Chrome",
                        "env": {"CHROME_PATH": "${{ steps.setup-chrome.outputs.chrome-path }}"},
                        "run": "test -x \"${CHROME_PATH}\" && printf 'CHROME_PATH=%s\\n' \"${CHROME_PATH}\" >>\"${GITHUB_ENV}\"",
                    },
                )
                self.assertLess(named, names.index(test_step))

    def test_workspace_coverage_floor_uses_exported_json(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        assert_workspace_coverage_floor_contract(workflow)

        def cov_step(wf: dict, name: str) -> dict:
            return next(s for s in wf["jobs"]["coverage"]["steps"] if s.get("name") == name)

        def cov_step_idx(wf: dict, name: str) -> int:
            return next(i for i, s in enumerate(wf["jobs"]["coverage"]["steps"]) if s.get("name") == name)

        for before, after in (
            ("--fail-under-lines 99", "--fail-under-lines 98"),
            ("--fail-under-regions 99", "--fail-under-regions 98"),
            ("scripts/check_workspace_coverage_floor.py", "true #"),
            ("${{ runner.temp }}/coverage.json", "/tmp/fake.json"),
        ):
            mutated = copy.deepcopy(workflow)
            step = cov_step(mutated, COVERAGE_FLOOR_STEP["name"])
            step["run"] = step["run"].replace(before, after)
            with self.subTest(before=before), self.assertRaisesRegex(
                AssertionError, "99% line and region floors"
            ):
                assert_workspace_coverage_floor_contract(mutated)
        for label, mutate, message in (
            ("step removed", lambda w: w["jobs"]["coverage"]["steps"].remove(
                cov_step(w, COVERAGE_FLOOR_STEP["name"])),
             "99% line and region floors"),
            ("step duplicated", lambda w: w["jobs"]["coverage"]["steps"].append(
                copy.deepcopy(COVERAGE_FLOOR_STEP)),
             "99% line and region floors"),
            ("step conditional", lambda w: cov_step(
                w, COVERAGE_FLOOR_STEP["name"]).update({"if": "false"}),
             "99% line and region floors"),
            ("step nonblocking", lambda w: cov_step(
                w, COVERAGE_FLOOR_STEP["name"]).update({"continue-on-error": True}),
             "99% line and region floors"),
            ("step shell override", lambda w: cov_step(
                w, COVERAGE_FLOOR_STEP["name"]).update(shell="true {0}"),
             "99% line and region floors"),
            ("job defaults override", lambda w: w["jobs"]["coverage"].update(
                defaults={"run": {"shell": "true {0}"}}),
             "without shell overrides"),
            ("job nonblocking", lambda w: w["jobs"]["coverage"].update(
                {"continue-on-error": True}),
             "without shell overrides"),
            ("job env changed", lambda w: w["jobs"]["coverage"]["env"].update(
                {"CARGO_INCREMENTAL": "1"}),
             "reviewed instrumentation settings"),
            ("producer path changed", lambda w: cov_step(
                w, COVERAGE_GENERATE_STEP["name"]).update(run="true\n"),
             "generate coverage.json"),
            ("intermediate step inserted", lambda w: w["jobs"]["coverage"]["steps"].insert(
                cov_step_idx(w, COVERAGE_FLOOR_STEP["name"]),
                {"name": "Tamper coverage JSON", "run": "true\n"}),
             "read-only changed-code gate and artifact upload"),
            ("covgate step appended command", lambda w: cov_step(
                w, COVERAGE_CHANGED_CODE_STEP["name"]).update(
                run=COVERAGE_CHANGED_CODE_STEP["run"] + 'echo "{}" > "${{ runner.temp }}/coverage.json"\n'),
             "read-only changed-code gate and artifact upload"),
            ("covgate step nonblocking", lambda w: cov_step(
                w, COVERAGE_CHANGED_CODE_STEP["name"]).update({"continue-on-error": True}),
             "read-only changed-code gate and artifact upload"),
            ("upload step conditional", lambda w: cov_step(
                w, "Upload coverage JSON for region diagnosis").update({"if": "false"}),
             "read-only changed-code gate and artifact upload"),
            ("floor before generate", lambda w: w["jobs"]["coverage"]["steps"].insert(
                0, w["jobs"]["coverage"]["steps"].pop(
                    cov_step_idx(w, COVERAGE_FLOOR_STEP["name"]))),
             "after generating coverage.json"),
            ("floor after lcov upload", lambda w: w["jobs"]["coverage"]["steps"].append(
                w["jobs"]["coverage"]["steps"].pop(
                    cov_step_idx(w, COVERAGE_FLOOR_STEP["name"]))),
             "after generating coverage.json"),
        ):
            mutated = copy.deepcopy(workflow)
            mutate(mutated)
            with self.subTest(label=label), self.assertRaisesRegex(AssertionError, message):
                assert_workspace_coverage_floor_contract(mutated)
        with self.assertRaisesRegex(AssertionError, "reviewed program"):
            assert_workspace_coverage_floor_contract(workflow, checker_source="raise SystemExit(0)\n")

    def test_conformance_fixture_validation_parallel_runner_fails_closed(self) -> None:
        script = (ROOT / "scripts/test-conformance-fixture-validation.sh").read_text(encoding="utf-8")
        preamble = script.split("\nnew_fixture_copy()", 1)[0]

        def run_harness(body: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["bash", "-c", preamble + "\n" + body + "\nwait_for_all_cases\n"],
                capture_output=True, text=True, check=False, timeout=15,
            )

        ok = run_harness(
            'ok_case() { echo "ok $1"; }\n'
            'for i in 1 2 3 4 5; do run_case "ok-$i" ok_case "$i"; done\n'
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)

        non_final = run_harness(
            'silent_fail() { false; true; }\n'
            'ok_case() { true; }\n'
            'run_case ok-1 ok_case\n'
            'run_case non-final silent_fail\n'
        )
        self.assertEqual(non_final.returncode, 1)
        self.assertIn("FAIL: conformance fixture validation case non-final (status=1)", non_final.stderr)

        pipefail = run_harness(
            'pipe_fail() { false | true; }\n'
            'run_case pipe-fail pipe_fail\n'
        )
        self.assertEqual(pipefail.returncode, 1)
        self.assertIn("FAIL: conformance fixture validation case pipe-fail (status=1)", pipefail.stderr)

        unbound = run_harness(
            'unbound_case() { printf "%s" "${CONFORMANCE_UNSET_VAR_TEST}"; }\n'
            'run_case unbound-var unbound_case\n'
        )
        self.assertEqual(unbound.returncode, 1)
        self.assertIn("FAIL: conformance fixture validation case unbound-var (status=1)", unbound.stderr)

        explicit_exit = run_harness(
            'exit_case() { echo "marker"; exit 42; }\n'
            'run_case bad-exit exit_case\n'
        )
        self.assertEqual(explicit_exit.returncode, 1)
        self.assertIn("FAIL: conformance fixture validation case bad-exit (status=42)", explicit_exit.stderr)
        self.assertIn("marker", explicit_exit.stderr)

        duplicate = run_harness(
            'ok_case() { true; }\n'
            'run_case same ok_case\n'
            'run_case same ok_case\n'
        )
        self.assertEqual(duplicate.returncode, 1)
        self.assertIn("duplicate conformance fixture validation case same", duplicate.stderr)

        killed = run_harness(
            'kill_case() { kill -9 "$BASHPID"; }\n'
            'run_case killed-case kill_case\n'
        )
        self.assertEqual(killed.returncode, 1)
        self.assertIn("FAIL: conformance fixture validation case killed-case", killed.stderr)

        missing_status = run_harness(
            'ok_case() { true; }\n'
            'run_case missing-status ok_case\n'
            'wait || true\n'
            'rm -f -- "${temporary_base}/case-missing-status.status"\n'
        )
        self.assertEqual(missing_status.returncode, 1)
        self.assertIn(
            "FAIL: conformance fixture validation case missing-status (status=missing)",
            missing_status.stderr,
        )

    def test_core_rust_caches_restore_on_prs_and_save_only_from_main(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        assert_core_rust_cache_contract(workflow)
        assert_report_restore_only_rust_cache_contract(workflow)

    def test_core_cache_contract_rejects_missing_pull_request_trigger(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        mutated = copy.deepcopy(workflow)
        del workflow_triggers(mutated)["pull_request"]
        with self.assertRaisesRegex(AssertionError, "pull_request"):
            assert_core_rust_cache_contract(mutated)

    def test_core_cache_contract_rejects_filtered_pull_request_trigger(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        mutated = copy.deepcopy(workflow)
        workflow_triggers(mutated)["pull_request"] = {"branches": ["release"]}
        with self.assertRaisesRegex(AssertionError, "unfiltered pull_request"):
            assert_core_rust_cache_contract(mutated)

    def test_core_cache_contract_rejects_missing_main_push_trigger(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        mutated = copy.deepcopy(workflow)
        workflow_triggers(mutated)["push"]["branches"] = ["release"]
        with self.assertRaisesRegex(AssertionError, "main push"):
            assert_core_rust_cache_contract(mutated)

    def test_core_cache_contract_rejects_excluded_main_push_trigger(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        mutated = copy.deepcopy(workflow)
        workflow_triggers(mutated)["push"]["branches"] = ["main", "!main"]
        with self.assertRaisesRegex(AssertionError, "main push"):
            assert_core_rust_cache_contract(mutated)

    def test_core_cache_contract_rejects_path_filtered_main_push_trigger(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        for field, patterns in (
            ("paths", ["crates/**"]),
            ("paths-ignore", ["**"]),
        ):
            with self.subTest(field=field):
                mutated = copy.deepcopy(workflow)
                workflow_triggers(mutated)["push"][field] = patterns
                with self.assertRaisesRegex(AssertionError, "main push"):
                    assert_core_rust_cache_contract(mutated)

    def test_core_cache_contract_rejects_unreachable_main_core_job(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        mutated = copy.deepcopy(workflow)
        mutated["jobs"]["fmt"]["if"] = "${{ github.event_name == 'pull_request' }}"
        with self.assertRaisesRegex(AssertionError, "reachable on a main push"):
            assert_core_rust_cache_contract(mutated)

    def test_core_cache_contract_rejects_unreachable_main_prerequisites(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        for job_name, field, value, message in (
            (
                "ci_change_scope",
                "if",
                "${{ github.event_name == 'pull_request' }}",
                "ci_change_scope must remain unconditional",
            ),
            (
                "ci_change_scope",
                "needs",
                ["trunk-pr"],
                "ci_change_scope must have no prerequisites",
            ),
            (
                "pinned-dependencies",
                "if",
                "${{ github.event_name == 'pull_request' }}",
                "pinned-dependencies must remain reachable on a main push",
            ),
            (
                "pinned-dependencies",
                "needs",
                "trunk-pr",
                "pinned-dependencies must wait for ci_change_scope",
            ),
            (
                "ci-gate",
                "if",
                "${{ github.event_name == 'pull_request' }}",
                "unconditional blocking",
            ),
            (
                "ci-gate",
                "needs",
                ["trunk-pr"],
                "every blocking job",
            ),
        ):
            with self.subTest(job=job_name):
                mutated = copy.deepcopy(workflow)
                mutated["jobs"][job_name][field] = value
                with self.assertRaisesRegex(AssertionError, message):
                    assert_core_rust_cache_contract(mutated)

    def test_core_cache_contract_requires_pinned_preflight_dependency(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        for policy_name in PREFLIGHT_POLICY_STEPS:
            with self.subTest(job=policy_name):
                mutated = copy.deepcopy(workflow)
                mutated["jobs"]["ci-gate"]["needs"].remove(policy_name)
                with self.assertRaisesRegex(AssertionError, "every blocking job"):
                    assert_core_rust_cache_contract(mutated)

    def test_split_policy_jobs_remain_reachable_preflight_inputs(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        for policy_name in ("source-policies", "owner-bridge-policies"):
            for field, value, message in (
                ("if", "${{ github.event_name == 'pull_request' }}",
                 f"{policy_name} must remain reachable on a main push"),
                ("needs", "trunk-pr", f"{policy_name} must wait for ci_change_scope"),
                (None, None, f"ci.yml must define {policy_name}"),
            ):
                with self.subTest(job=policy_name, field=field):
                    mutated = copy.deepcopy(workflow)
                    if field is None:
                        del mutated["jobs"][policy_name]
                    else:
                        mutated["jobs"][policy_name][field] = value
                    with self.assertRaisesRegex(AssertionError, message):
                        assert_core_rust_cache_contract(mutated)

    def test_preflight_policy_split_contract(self) -> None:
        assert_preflight_policy_split(load_workflow(CI_WORKFLOW_PATH))

    def test_preflight_policy_split_keeps_every_check_in_its_job(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        for policy_name, expected_steps in PREFLIGHT_POLICY_STEPS.items():
            for name in (step["name"] for step in expected_steps):
                with self.subTest(job=policy_name, step=name, change="missing"):
                    mutated = copy.deepcopy(workflow)
                    steps = mutated["jobs"][policy_name]["steps"]
                    steps.remove(next(s for s in steps if s.get("name") == name))
                    with self.assertRaisesRegex(AssertionError, LOST_POLICY_CHECK):
                        assert_preflight_policy_split(mutated)
                for other in (*PREFLIGHT_POLICY_STEPS, "fmt"):
                    if other == policy_name:
                        continue
                    for moved in (False, True):
                        change = f"{'moved' if moved else 'duplicated'} to {other}"
                        with self.subTest(job=policy_name, step=name, change=change):
                            mutated = copy.deepcopy(workflow)
                            steps = mutated["jobs"][policy_name]["steps"]
                            step = next(s for s in steps if s.get("name") == name)
                            if moved:
                                steps.remove(step)
                            mutated["jobs"][other]["steps"].append(copy.deepcopy(step))
                            with self.assertRaisesRegex(AssertionError, LOST_POLICY_CHECK):
                                assert_preflight_policy_split(mutated)

    def test_preflight_policy_split_rejects_weakened_jobs(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)

        def drop_one_command(job: dict) -> None:
            step = next(s for s in job["steps"][PREFLIGHT_POLICY_SETUP_STEPS:]
                        if len(s.get("run", "").splitlines()) > 1)
            step["run"] = "".join(step["run"].splitlines(keepends=True)[1:])

        for policy_name in PREFLIGHT_POLICY_STEPS:
            for label, change, message in (
                ("renamed check", lambda job: job.update(name="renamed"), "keep its check name"),
                ("longer timeout", lambda job: job.update({"timeout-minutes": 30}),
                 "blocking 10-minute limit"),
                ("nonblocking", lambda job: job.update({"continue-on-error": True}),
                 "must stay blocking"),
                ("unpinned setup", lambda job: job["steps"][1]["with"].update(
                    {"python-version": "3.12"}), "shared pinned Python setup"),
                ("missing install", lambda job: job["steps"].pop(2),
                 "shared pinned Python setup"),
                ("reordered checks", lambda job: job["steps"].insert(
                    PREFLIGHT_POLICY_SETUP_STEPS, job["steps"].pop()),
                 "exactly its policy checks"),
                ("changed runner", lambda job: job.update({"runs-on": "self-hosted"}),
                 "pinned runner"),
                ("job env", lambda job: job.update(env={"PYTHONPATH": "/tmp"}),
                 "reviewed job keys"),
                ("job permissions", lambda job: job.update(permissions="write-all"),
                 "reviewed job keys"),
                ("job strategy", lambda job: job.update(
                    strategy={"matrix": {"python": ["3.11"]}}), "reviewed job keys"),
                ("job defaults", lambda job: job.update(
                    defaults={"run": {"shell": "true {0}"}}), "reviewed job keys"),
                ("no-op step", lambda job: job["steps"][-1].update(run="true"),
                 "pinned policy step bodies"),
                ("dropped command", drop_one_command, "pinned policy step bodies"),
                ("step env", lambda job: job["steps"][-1].update(env={"PYTHONPATH": "/tmp"}),
                 "pinned policy step bodies"),
                ("step shell", lambda job: job["steps"][-1].update(shell="true {0}"),
                 "pinned policy step bodies"),
                ("conditional step", lambda job: job["steps"][-1].update({"if": "false"}),
                 "unconditional and blocking"),
                ("nonblocking step", lambda job: job["steps"][-1].update(
                    {"continue-on-error": True}), "unconditional and blocking"),
            ):
                with self.subTest(job=policy_name, change=label):
                    mutated = copy.deepcopy(workflow)
                    change(mutated["jobs"][policy_name])
                    with self.assertRaisesRegex(AssertionError, message):
                        assert_preflight_policy_split(mutated)

    def test_core_cache_contract_requires_its_pinned_workflow_invocation(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        mutated = copy.deepcopy(workflow)
        mutated["jobs"]["pinned-dependencies"]["steps"].remove(
            CI_WORKFLOW_POLICY_TEST_STEP
        )
        with self.assertRaisesRegex(
            AssertionError, "run the CI workflow policy test"
        ):
            assert_core_rust_cache_contract(mutated)

    def test_core_cache_contract_rejects_conditional_pr_restore(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        mutated = copy.deepcopy(workflow)
        cache_step = next(
            step
            for step in mutated["jobs"]["test"]["steps"]
            if str(step.get("uses", "")).startswith("Swatinem/rust-cache@")
        )
        cache_step["if"] = "${{ github.event_name == 'push' }}"
        with self.assertRaisesRegex(AssertionError, "reachable on pull requests"):
            assert_core_rust_cache_contract(mutated)

    def test_test_shards_gate_blocks_ci_gate(self) -> None:
        assert_test_shards_gate(load_workflow(CI_WORKFLOW_PATH))

    def test_test_shards_gate_rejects_mutations(self) -> None:
        mutations = {
            "ci-gate must wait for test-shards": lambda w: w["jobs"]["ci-gate"][
                "needs"
            ].remove("test-shards"),
            "only after every shard succeeded": lambda w: w["jobs"]["test-shards"].update(
                {"if": "${{ always() }}"}
            ),
            "wait for every test shard": lambda w: w["jobs"]["test-shards"].update(
                needs=["test"]
            ),
            "must define the test-shards aggregate": lambda w: w["jobs"].pop("test-shards"),
            "matrix must be shards": lambda w: w["jobs"]["test-shard"]["strategy"].update(
                matrix={"shard": [1, 2]}
            ),
            "must not cancel sibling shards": lambda w: w["jobs"]["test-shard"][
                "strategy"
            ].update({"fail-fast": True}),
            "shard count must agree everywhere": lambda w: w["jobs"]["test-shards"][
                "steps"
            ][-1].update(
                run=w["jobs"]["test-shards"]["steps"][-1]["run"].replace(
                    "--partitioned=3", "--partitioned=2"
                )
            ),
        }
        for message, mutate in mutations.items():
            with self.subTest(message=message):
                mutated = copy.deepcopy(load_workflow(CI_WORKFLOW_PATH))
                mutate(mutated)
                with self.assertRaisesRegex(AssertionError, message):
                    assert_test_shards_gate(mutated)

    def test_stage_jobs_wait_for_gate_jobs_directly(self) -> None:
        assert_stage_graph(load_workflow(CI_WORKFLOW_PATH))

    def test_stage_graph_rejects_a_dropped_dependency(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        for name, (stage, needs, _) in stages.STAGE_CONSUMERS.items():
            for dropped in needs:
                with self.subTest(job=name, dropped=dropped):
                    mutated = copy.deepcopy(workflow)
                    # Stage jobs share one aliased list; change only this job.
                    mutated["jobs"][name]["needs"] = [n for n in needs if n != dropped]
                    with self.assertRaisesRegex(
                        AssertionError, f"{name} must wait for every {stage}-stage job"
                    ):
                        assert_stage_consumer(mutated["jobs"], name)

    def test_stage_graph_rejects_a_condition_accepting_a_bad_result(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        representatives: dict[str, str] = {}
        for name, (_, _, condition) in stages.STAGE_CONSUMERS.items():
            representatives.setdefault(condition, name)
        self.assertEqual(len(representatives), 10)
        for condition, name in representatives.items():
            checked = re.findall(r"needs\.[\w-]+\.result == '(?:success|skipped)'", condition)
            self.assertTrue(checked)
            for check in sorted(set(checked)):
                for accepted in ("failure", "cancelled"):
                    with self.subTest(job=name, check=check, accepted=accepted):
                        mutated = copy.deepcopy(workflow)
                        mutated["jobs"][name]["if"] = condition.replace(
                            check, check.split(" == ")[0] + f" != '{accepted}'"
                        )
                        # Some branches cannot run for some jobs (docker-build needs
                        # successful notices, the main reports never run on pull
                        # requests); there only the canonical text rejects a change.
                        unreachable = "'skipped'" in check or (
                            name == "modules-structure" and "trunk-pr" in check)
                        message = (f"{name} (starts although|must use the canonical)"
                                   if unreachable else f"{name} starts although")
                        with self.assertRaisesRegex(AssertionError, message):
                            assert_stage_consumer(mutated["jobs"], name)

    def test_stage_graph_rejects_a_stage_started_early(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        mutations = {
            "mutation-checks must wait for every preflight-stage job": lambda jobs: jobs[
                "mutation-checks"
            ].update(needs=["ci_change_scope"]),
            "asan must wait for every preflight-stage job": lambda jobs: jobs["asan"].update(
                needs=list(stages.PREFLIGHT_STAGE_NEEDS)
            ),
            "mutation-checks direct dependencies changed": lambda jobs: jobs[
                "mutation-checks"
            ].update(needs=list(stages.CORE_STAGE_NEEDS)),
            "asan-build direct dependencies changed": lambda jobs: jobs["asan-build"].update(
                needs=[*stages.PREFLIGHT_STAGE_NEEDS, "coverage"]
            ),
            "asan-build starts although": lambda jobs: jobs["asan-build"].update(
                {"if": stages.PREFLIGHT_STAGE_IF}
            ),
            "modules-structure must wait for every standard-stage job": lambda jobs: jobs[
                "modules-structure"
            ].update(needs=[*stages.CORE_STAGE_NEEDS, "cargo-crap"]),
            "depgraph starts although codeql is": lambda jobs: jobs["depgraph"].update(
                {"if": stages.MAIN_REPORT_IF.replace(
                    " && needs.codeql.result == 'success'", "")}
            ),
            "asan direct dependencies changed": lambda jobs: jobs["asan"].update(
                needs=[*stages.ASAN_NEEDS, "codeql"]
            ),
            "rustdoc must wait for every core-stage job": lambda jobs: jobs["rustdoc"].update(
                needs=list(stages.PREFLIGHT_STAGE_NEEDS), **{"if": stages.PREFLIGHT_STAGE_IF}
            ),
            "asan starts although .*asan-build is failure": lambda jobs: jobs["asan"].update(
                {"if": stages.PREFLIGHT_STAGE_IF}
            ),
            "mutation-checks starts although": lambda jobs: jobs["mutation-checks"].update(
                {"if": stages.MUTATION_IF.replace(f"{stages.NOT_QUICK} && ", "")}
            ),
            "depgraph starts although cargo-crap is": lambda jobs: jobs["depgraph"].update(
                {"if": stages.MAIN_REPORT_IF.replace(
                    " && needs.cargo-crap.result == 'success'", "")}
            ),
            "fmt starts although": lambda jobs: jobs["fmt"].update(
                {"if": "${{ !cancelled() && " + IN_SCOPE + " }}"}
            ),
            "codeql does not start although": lambda jobs: jobs["codeql"].update(
                {"if": stages.ASAN_BUILD_IF}
            ),
            "codeql direct dependencies changed": lambda jobs: jobs["codeql"].update(
                needs=list(stages.CORE_STAGE_NEEDS)
            ),
            "audit direct dependencies changed": lambda jobs: jobs["audit"].update(
                needs=[*stages.CORE_STAGE_NEEDS, "cargo-crap"]
            ),
            "test must judge skipped dependencies explicitly": lambda jobs: jobs["test"].update(
                {"if": stages.PREFLIGHT_STAGE_IF.replace("!cancelled() && ", "")}
            ),
            "fmt must use the canonical preflight-stage condition": lambda jobs: jobs[
                "fmt"
            ].update({"if": stages.PREFLIGHT_STAGE_IF.replace(
                "!cancelled() && ", "!cancelled() && !cancelled() && ")}),
        }
        for message, mutate in mutations.items():
            with self.subTest(message=message):
                mutated = copy.deepcopy(workflow)
                mutate(mutated["jobs"])
                with self.assertRaisesRegex(AssertionError, message):
                    assert_stage_graph(mutated)
    def test_stage_condition_evaluator_follows_actions_semantics(self) -> None:
        scenario = Scenario({"a": "skipped", "b": "success", "ci_change_scope": "success"},
                            rust="True", event="push")
        results = scenario.results
        cases = {
            "${{ needs.b.result == 'success' }}": False,  # implicit success()
            "${{ always() && needs.b.result == 'SUCCESS' }}": True,
            "${{ !cancelled() && (needs.a.result == 'skipped' || false) }}": True,
            "${{ !cancelled() && needs.a.result != 'skipped' || true }}": True,
            "${{ !cancelled() && !(needs.a.result == 'skipped') }}": False,
            "${{ failure() || needs.ci_change_scope.outputs.rust == 'true' }}": True,
            "${{ cancelled() || github.event_name == 'pull_request' }}": False,
        }
        needs = ["a", "b", "ci_change_scope"]
        for condition, expected in cases.items():
            with self.subTest(condition=condition):
                self.assertEqual(
                    evaluate_condition(condition, needs, scenario, results), expected
                )
        for condition in (
            "needs.a.result == 'skipped'",
            "${{ !cancelled() && needs.c.result == 'success' }}",
            "${{ !cancelled() && needs.a.outputs.x == 'y' }}",
            "${{ !cancelled() && env.X == 'y' }}",
            "${{ !cancelled() && contains(needs.*.result, 'failure') }}",
            "${{ !cancelled() && (needs.a.result == 'skipped' }}",
            "${{ !cancelled() && needs.a.result == 'skipped' ) }}",
            "${{ !cancelled() && needs.a.result == 'skipped' && }}",
            "${{ !cancelled() == 'true' }}",
            "${{ !cancelled() && true == 'true' }}",
        ):
            with self.subTest(condition=condition), self.assertRaises(AssertionError):
                evaluate_condition(condition, needs, scenario, results)

    def test_standard_stage_stays_within_runner_cap(self) -> None:
        assert_standard_stage_runner_cap(load_workflow(CI_WORKFLOW_PATH))

    def test_standard_stage_cap_rejects_mutations(self) -> None:
        mutations = {
            "start exactly the counted jobs": lambda w: w["jobs"].update(
                {
                    "extra-heavy-job": {
                        "needs": list(stages.CORE_STAGE_NEEDS),
                        "runs-on": "ubuntu-24.04",
                        "steps": [{"run": "true"}],
                    }
                }
            ),
            "must use one runner": lambda w: w["jobs"]["rustdoc"].update(
                {"strategy": {"matrix": {"part": [1, 2]}}}
            ),
            "only ci-gate and the main-only reports may wait for cargo-crap": lambda w: w["jobs"]["audit"][
                "needs"
            ].append("cargo-crap"),
            "one lightweight runner released by coverage": lambda w: w["jobs"]["cargo-crap"].update(
                {"timeout-minutes": 90}
            ),
            "runner released by coverage": lambda w: w["jobs"]["cargo-crap"].update(
                needs=[*stages.CORE_STAGE_NEEDS, "owner-bridge-windows"]
            ),
        }
        for message, mutate in mutations.items():
            with self.subTest(message=message):
                mutated = copy.deepcopy(load_workflow(CI_WORKFLOW_PATH))
                mutate(mutated)
                with self.assertRaisesRegex(AssertionError, message):
                    assert_standard_stage_runner_cap(mutated)

    def test_pull_requests_never_write_caches(self) -> None:
        for workflow_path in NO_PR_CACHE_WRITE_WORKFLOW_PATHS:
            with self.subTest(workflow=workflow_path.name):
                assert_pull_requests_never_write_caches(load_workflow(workflow_path))

    def test_saved_cache_entries_are_built_from_a_clean_target_except_coverage(self) -> None:
        saving = set()
        for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
            workflow = load_workflow(path)
            assert_saved_cache_entries_start_clean(workflow)
            saving.update((path.name, job_name) for job_name, _ in saving_cache_jobs(workflow))
        self.assertEqual(saving, {
            ("ci.yml", job_name) for job_name in (
                "feature-matrix", "test-shard", "reference-evaluator-release",
                "materialize-conformance-bundles", "conformance-non-linux", "clippy",
                "static-launcher", "coverage",
            )
        } | {("memory-store-benchmark.yml", "benchmark")})

    def test_clean_cache_contract_rejects_a_missing_or_changed_step(self) -> None:
        condition = CLEAN_TARGET_STEP["if"]
        # Aliased YAML steps share one mapping, so each case replaces the entry.
        def with_step(**changes):
            def mutate(steps: list, index: int) -> None:
                steps[index + 1] = {**CLEAN_TARGET_STEP, **changes}
            return mutate

        def with_cache(**changes):
            def mutate(steps: list, index: int) -> None:
                steps[index] = {**steps[index], **changes}
            return mutate

        def drop(steps: list, index: int) -> None:
            del steps[index + 1]

        def delay(steps: list, index: int) -> None:
            steps.insert(index + 1, {"run": "true"})

        def without_id(steps: list, index: int) -> None:
            steps[index] = {key: value for key, value in steps[index].items() if key != "id"}

        def moved_target(steps: list, index: int) -> None:
            steps[-1] = {**steps[-1], "env": {"CARGO_TARGET_DIR": "elsewhere"}}

        def other_workspace(steps: list, index: int) -> None:
            steps[index] = {**steps[index], "with": {**steps[index]["with"], "workspaces": "fuzz"}}

        cases = {
            "no step": (drop, "drop an inexact restore"),
            "another step first": (delay, "drop an inexact restore"),
            "no condition": (with_step(**{"if": "${{ true }}"}), "drop an inexact restore"),
            "any ref": (with_step(**{"if": "${{ steps.rust-cache.outputs.cache-hit != 'true' }}"}),
                        "drop an inexact restore"),
            "exact hits too": (with_step(**{"if": "${{ github.ref == 'refs/heads/main' }}"}),
                               "drop an inexact restore"),
            "exact hits only": (with_step(**{"if": condition.replace("!=", "==")}), "drop an inexact restore"),
            "another directory": (with_step(run="rm -rf -- target/debug"), "drop an inexact restore"),
            "ignored failure": (with_step(**{"continue-on-error": True}), "drop an inexact restore"),
            "no id": (without_id, "under the id rust-cache"),
            "another id": (with_cache(id="cache"), "under the id rust-cache"),
            "another target": (moved_target, "under the id rust-cache"),
            "another workspace": (other_workspace, "under the id rust-cache"),
        }
        for name in ("ci.yml", "memory-store-benchmark.yml"):
            workflow = load_workflow(ROOT / ".github" / "workflows" / name)
            for job_name, index in saving_cache_jobs(workflow):
                if job_name == INEXACT_RESTORE_JOB:
                    continue
                for label, (mutate, message) in cases.items():
                    with self.subTest(job=job_name, case=label):
                        mutated = copy.deepcopy(workflow)
                        steps = list(mutated["jobs"][job_name]["steps"])
                        mutate(steps, index)
                        mutated["jobs"][job_name]["steps"] = steps
                        with self.assertRaisesRegex(AssertionError, f"{job_name} .*{message}"):
                            assert_saved_cache_entries_start_clean(mutated)

    def test_clean_cache_contract_rejects_the_step_on_coverage(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        index = dict(saving_cache_jobs(workflow))[INEXACT_RESTORE_JOB]
        cases = {
            "the reviewed step": CLEAN_TARGET_STEP,
            "another condition": {**CLEAN_TARGET_STEP, "if": "${{ true }}"},
            "another name": {"run": CLEAN_TARGET_STEP["run"]},
            "another command": {**CLEAN_TARGET_STEP, "run": "rm -rf target"},
        }
        for label, step in cases.items():
            with self.subTest(label):
                mutated = copy.deepcopy(workflow)
                mutated["jobs"][INEXACT_RESTORE_JOB]["steps"].insert(index + 1, step)
                with self.assertRaisesRegex(AssertionError, "coverage must keep its inexact restore"):
                    assert_saved_cache_entries_start_clean(mutated)

    def test_clean_cache_contract_rejects_a_second_copy_of_the_step(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        cases = {
            "clippy": "clippy must drop an inexact restore on main right after it, and only there",
            "fmt": "fmt must not empty target without a saving cache",
            "test": "test must not empty target without a saving cache",
            "modules-structure": "modules-structure must not empty target without a saving cache",
        }
        for job_name, message in cases.items():
            with self.subTest(job_name):
                mutated = copy.deepcopy(workflow)
                steps = mutated["jobs"][job_name]["steps"]
                mutated["jobs"][job_name]["steps"] = [*steps, CLEAN_TARGET_STEP]
                with self.assertRaisesRegex(AssertionError, message):
                    assert_saved_cache_entries_start_clean(mutated)

    def test_only_the_step_after_a_saving_cache_may_depend_on_the_ref(self) -> None:
        def cache(save_if: str) -> dict:
            return {"uses": "Swatinem/rust-cache@pin", "with": {"save-if": save_if}}

        saving = cache(TRUSTED_MAIN_SAVE_IF)
        dependency = [f"if of {CLEAN_TARGET_STEP['name']}"]
        self.assertEqual(event_dependencies({"steps": [saving, CLEAN_TARGET_STEP]}), [])
        for steps in (
            [CLEAN_TARGET_STEP],
            [cache(RESTORE_ONLY_SAVE_IF), CLEAN_TARGET_STEP],
            [saving, {"run": "true"}, CLEAN_TARGET_STEP],
            [saving, CLEAN_TARGET_STEP, CLEAN_TARGET_STEP],
        ):
            with self.subTest(steps=steps):
                self.assertEqual(event_dependencies({"steps": steps}), dependency)

    def test_check_and_lint_caches_hold_no_debug_info(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        assert_cache_entries_without_debug_info(workflow)
        for job_name in NO_DEBUG_INFO_JOBS:
            for label, mutate in (
                ("default debug info", lambda job: job.pop("env")),
                ("line tables", lambda job: job.update(env={"CARGO_PROFILE_DEV_DEBUG": "line-tables-only"})),
                ("step override", lambda job: job["steps"][-1].update(env={"CARGO_PROFILE_DEV_DEBUG": "2"})),
            ):
                with self.subTest(job=job_name, case=label):
                    mutated = copy.deepcopy(workflow)
                    mutate(mutated["jobs"][job_name])
                    with self.assertRaisesRegex(AssertionError, "without debug info"):
                        assert_cache_entries_without_debug_info(mutated)

    def test_fuzz_and_thread_sanitizer_keep_no_build_cache(self) -> None:
        for workflow_path in NO_BUILD_CACHE_WORKFLOW_PATHS:
            workflow = load_workflow(workflow_path)
            assert_no_build_cache(workflow)
            for job_name in workflow["jobs"]:
                for action in (
                    RUST_CACHE_ACTION,
                    "actions/cache@0000000000000000000000000000000000000000",
                    "actions/cache/restore@0000000000000000000000000000000000000000",
                ):
                    with self.subTest(workflow=workflow_path.name, job=job_name, action=action):
                        mutated = copy.deepcopy(workflow)
                        mutated["jobs"][job_name]["steps"].insert(1, {"uses": action})
                        with self.assertRaisesRegex(AssertionError, "build cache"):
                            assert_no_build_cache(mutated)

    def test_cache_write_contract_rejects_pull_request_rust_cache_write(self) -> None:
        for label, value in (
            ("missing save-if", None),
            ("yaml bool false", False),
            ("always true", "true"),
        ):
            with self.subTest(case=label):
                mutated = copy.deepcopy(load_workflow(CI_WORKFLOW_PATH))
                cache_step = _rust_cache_steps(mutated["jobs"]["clippy"])[0]
                if value is None:
                    del cache_step["with"]["save-if"]
                else:
                    cache_step["with"]["save-if"] = value
                with self.assertRaisesRegex(
                    AssertionError, "clippy Rust cache must save only from main or be restore-only"
                ):
                    assert_pull_requests_never_write_caches(mutated)
        for job_name, mutate, assertion, message in (
            ("test writes on main",
             lambda w: _rust_cache_steps(w["jobs"]["test"])[0]["with"].update(
                 {"save-if": TRUSTED_MAIN_SAVE_IF}),
             assert_core_rust_cache_contract,
             "test cache must use its pinned shared-key"),
            ("modules-structure writes separate cache",
             lambda w: _rust_cache_steps(w["jobs"]["modules-structure"])[0]["with"].update(
                 {"shared-key": "modules", "save-if": TRUSTED_MAIN_SAVE_IF}),
             assert_report_restore_only_rust_cache_contract,
             "modules-structure cache must restore clippy with save-if: 'false'"),
        ):
            with self.subTest(case=job_name):
                mutated = copy.deepcopy(load_workflow(CI_WORKFLOW_PATH))
                mutate(mutated)
                with self.assertRaisesRegex(AssertionError, message):
                    assertion(mutated)

    def test_cache_write_contract_rejects_pull_request_docker_cache_write(self) -> None:
        mutated = copy.deepcopy(load_workflow(CI_WORKFLOW_PATH))
        build_step = next(
            step
            for step in mutated["jobs"]["docker-build"]["steps"]
            if str(step.get("uses", "")).startswith("docker/build-push-action@")
        )
        build_step["with"]["cache-to"] = "type=gha,mode=max"
        with self.assertRaisesRegex(AssertionError, "docker-build Docker cache must save only from main"):
            assert_pull_requests_never_write_caches(mutated)

    def test_conformance_materialization_honors_rust_scope(self) -> None:
        workflow = load_workflow(CI_WORKFLOW_PATH)
        materialization = workflow["jobs"]["materialize-conformance-bundles"]
        self.assertEqual(materialization["needs"], stages.CORE_STAGE_NEEDS)
        self.assertEqual(materialization["if"], stages.MATERIALIZE_IF)
        self.assertIn("needs.conformance-fixtures.result == 'success'", materialization["if"])
        self.assertTrue(materialization["if"].endswith(
            "(needs.ci_change_scope.outputs.rust == 'true' || "
            "github.event_name != 'pull_request'))) }}"))




STATIC_LAUNCHER_JOB = {'name': 'static-launcher',
 'needs': stages.PREFLIGHT_STAGE_NEEDS,
 'if': stages.PREFLIGHT_STAGE_IF,
 'runs-on': 'ubuntu-24.04',
 'timeout-minutes': 45,
 'env': {'RUSTFLAGS': '-D warnings -C target-feature=+crt-static -C '
                      'relocation-model=static',
         'CC_x86_64_unknown_linux_musl': 'musl-gcc',
         'CC_aarch64_unknown_linux_musl': 'aarch64-linux-gnu-gcc',
         'CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER': 'musl-gcc',
         'CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER': 'aarch64-linux-gnu-gcc'},
 'steps': [{'uses': 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
            'with': {'fetch-depth': 0, 'persist-credentials': False}},
           {'uses': 'dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8',
            'with': {'toolchain': '1.97.1',
                     'targets': 'x86_64-unknown-linux-musl,aarch64-unknown-linux-musl'}},
           {'uses': 'Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0',
            'id': 'rust-cache',
            'with': {'shared-key': 'static-launcher',
                     'save-if': "${{ github.ref == 'refs/heads/main' }}"}},
           {'name': 'Build the saved cache entry from a clean target directory',
            'if': "${{ github.ref == 'refs/heads/main' && "
                  "steps.rust-cache.outputs.cache-hit != 'true' }}",
            'run': 'rm -rf -- target'},
           {'name': 'Install the musl and aarch64 cross toolchains',
            'run': 'set -euo pipefail\n'
                   'bash scripts/prepare-ubuntu-package-mirror.sh '
                   '--no-install-recommends musl-tools gcc-aarch64-linux-gnu '
                   'libc6-dev-arm64-cross\n'},
           {'name': 'Build the provider binary as a static ELF for each architecture',
            'run': 'set -euo pipefail\n'
                   'for target in x86_64-unknown-linux-musl '
                   'aarch64-unknown-linux-musl; do\n'
                   '  cargo build --locked --release --package pos-sandboxd --bin '
                   'pos-sandboxd --target "${target}"\n'
                   'done\n'},
           {'name': 'Require no interpreter, no dynamic section and no shared '
                    'dependency',
            'run': 'set -euo pipefail\n'
                   'for target in x86_64-unknown-linux-musl '
                   'aarch64-unknown-linux-musl; do\n'
                   '  binary="target/${target}/release/pos-sandboxd"\n'
                   '  file "${binary}"\n'
                   '  file "${binary}" | grep -q \'statically linked\'\n'
                   '  if file "${binary}" | grep -qi \'interpreter\\|dynamically '
                   "linked'; then\n"
                   '    echo "${binary} names an interpreter or is dynamically linked" '
                   '>&2\n'
                   '    exit 1\n'
                   '  fi\n'
                   '  if readelf --program-headers --wide "${binary}" | grep -q '
                   "'INTERP'; then\n"
                   '    echo "${binary} has a PT_INTERP program header" >&2\n'
                   '    exit 1\n'
                   '  fi\n'
                   '  readelf --dynamic "${binary}" 2>&1 | grep -q \'There is no '
                   "dynamic section in this file'\n"
                   '  if readelf --section-headers --wide "${binary}" | grep -Eq '
                   "'\\.interp|\\.dynamic|\\.dynsym'; then\n"
                   '    echo "${binary} has dynamic-linking sections" >&2\n'
                   '    exit 1\n'
                   '  fi\n'
                   'done\n'},
           {'name': 'Run the x86_64 binary and require its launcher mode to refuse '
                    'invalid LPV1 input',
            'run': 'set -euo pipefail\n'
                   'binary=target/x86_64-unknown-linux-musl/release/pos-sandboxd\n'
                   'set +e\n'
                   '"${binary}" launch-barrier zz 2> launcher.err\n'
                   'status=$?\n'
                   'set -e\n'
                   'test "${status}" = 64\n'
                   "grep -q 'launch parameters are not a valid LPV1' launcher.err\n"}]}

STATIC_LAUNCHER_JOB_SET = ['asan',
 'asan-build',
 'audit',
 'cargo-crap',
 'ci-gate',
 'ci_change_scope',
 'clippy',
 'codeql',
 'codeql-required',
 'conformance-fixtures',
 'conformance-non-linux',
 'coverage',
 'credential-custody',
 'depgraph',
 'docker-build',
 'dynamic-ci',
 'feature-matrix',
 'fmt',
 'ledger-windows',
 'materialize-conformance-bundles',
 'modules-structure',
 'mutation-checks',
 'mutation-required',
 'non-interference-qemu',
 'owner-bridge-policies',
 'owner-bridge-windows',
 'owner-ctap-uhid',
 'pinned-dependencies',
 'plugin-component-fixtures',
 'plugin-conformance-qemu',
 'qemu-closure-evidence',
 'reference-evaluator-release',
 'rustdoc',
 'source-policies',
 'static-launcher',
 'test',
 'test-shard',
 'test-shards',
 'third-party-notices',
 'trunk-pr',
 'world-client-browser-parity',
 'world-client-wasm']


def assert_static_launcher_contract(workflow: dict) -> None:
    trigger_key = "on" if "on" in workflow else True
    if set(workflow) != {"name", trigger_key, "concurrency", "permissions", "env", "jobs"}:
        raise AssertionError("static-launcher requires the reviewed workflow root envelope")
    if workflow["name"] != "ci" or workflow["concurrency"] != {
        "group": "ci-" + CONCURRENCY_KEY,
        "cancel-in-progress": True,
    }:
        raise AssertionError("static-launcher requires the reviewed workflow controls")
    if set(workflow_triggers(workflow)) != {"push", "pull_request", "schedule", "workflow_dispatch"}:
        raise AssertionError("static-launcher requires the reviewed workflow triggers")
    if workflow_triggers(workflow).get("push") != MAIN_PUSH_TRIGGER:
        raise AssertionError("static-launcher must execute on main pushes")
    if workflow_triggers(workflow).get("schedule") != SCHEDULE_TRIGGER:
        raise AssertionError("static-launcher requires the daily full run")
    if (workflow_triggers(workflow)["pull_request"] != PULL_REQUEST_TRIGGER
            or workflow_triggers(workflow)["workflow_dispatch"] is not None):
        raise AssertionError("static-launcher requires unfiltered pull-request and manual triggers")
    if workflow.get("permissions") != {"actions": "read", "contents": "read"}:
        raise AssertionError("static-launcher requires read-only workflow permissions")
    if workflow.get("env") != {"RUSTUP_AUTO_INSTALL": "0", "CARGO_TERM_COLOR": "always", "RUSTFLAGS": "-D warnings"}:
        raise AssertionError("static-launcher requires the reviewed workflow environment")
    jobs = workflow.get("jobs", {})
    if sorted(jobs) != STATIC_LAUNCHER_JOB_SET:
        raise AssertionError("static-launcher requires the reviewed complete job set")
    if jobs.get("static-launcher") != STATIC_LAUNCHER_JOB:
        raise AssertionError("static-launcher evidence producer differs from its reviewed contract")
    assert_ci_gate_contract(workflow)


def simulate_jobs(jobs: dict, *, event: str, tested: str, rust: str = "true",
                  draft: bool = False, head_ref: str = "topic",
                  guests: str = "true") -> dict[str, str]:
    """Each job's result when every job that starts passes."""
    results: dict[str, str] = {}
    pending = [name for name in jobs if name != "dynamic-ci"]
    while pending:
        for name in list(pending):
            needs = job_needs(jobs[name])
            if not set(needs) <= set(results):
                continue
            condition = jobs[name].get("if")
            if condition is None:
                starts = all(results[need] == "success" for need in needs)
            else:
                text = str(condition)
                if not text.startswith("${{"):
                    text = "${{ " + text + " }}"
                scenario = Scenario(results, rust=rust, event=event, tested=tested,
                                    draft=draft, head_ref=head_ref, guests=guests)
                starts = evaluate_condition(text, needs, scenario, results)
            results[name] = "success" if starts else "skipped"
            pending.remove(name)
    return results


MUTATION_SHARD_MATRIX = "${{ fromJSON(needs.mutation-plan.outputs.matrix) }}"


def run_job_names(job_id: str, job: dict) -> list[str]:
    """The names GitHub gives this job's entries in a full run."""
    name = job.get("name", job_id)
    if job_id in stages.DRAFT_NAMES and name == stages.quick_name(*stages.DRAFT_NAMES[job_id]):
        name = stages.DRAFT_NAMES[job_id][1]
    if "uses" in job:
        callee = load_workflow(ROOT / job["uses"].removeprefix("./"))
        return [
            f"{name} / {inner}"
            for inner_id, inner_job in callee["jobs"].items()
            for inner in run_job_names(inner_id, inner_job)
        ]
    matrix = job.get("strategy", {}).get("matrix")
    if matrix is None:
        if "${{" in name:
            raise AssertionError(f"cannot expand the name of {job_id}")
        return [name]
    names = [name]
    for key, values in matrix.items():
        placeholder = "${{ matrix." + key + " }}"
        # The mutation plan decides this matrix, so there are no names to
        # expand. The unexpanded name is no left-out job, so the exact-list
        # test fails if such a job is ever left out.
        if len(matrix) == 1 and values == MUTATION_SHARD_MATRIX and placeholder in name:
            return [name]
        if not isinstance(values, list) or key in ("include", "exclude") or placeholder not in name:
            raise AssertionError(f"cannot expand the matrix of {job_id}")
        names = [item.replace(placeholder, str(value)) for item in names for value in values]
    if any("${{" in item for item in names):
        raise AssertionError(f"cannot expand the name of {job_id}")
    return names


EVENT_OR_REF = re.compile(
    r"github\.(event|ref|head_ref|base_ref)|GITHUB_(REF|EVENT|HEAD_REF|BASE_REF)")
# Reviewed: each of these gives a queue run and a main push the same value, the
# whole workspace with the conformance shards.
HARMLESS_ENV = frozenset(
    (name, "${{ github.event_name == 'pull_request' && needs.ci_change_scope.outputs."
     + output + " || " + fallback + " }}")
    for name, output, fallback in (
        ("CARGO_PACKAGES", "rust_packages", "'--workspace'"),
        ("CARGO_DOC_PACKAGES", "rust_doc_packages", "'--workspace'"),
        ("ASAN_CONFORMANCE", "conformance", "'true'"),
    )
)


def left_out_jobs(jobs: dict, prefix: str = ""):
    """Each left-out job, and every caller and called job on the way to it."""
    left_out = {*main_run_scope.LEFT_OUT_JOBS, main_run_scope.SOAK_JOB}
    for job_id, job in jobs.items():
        caller = f"{prefix}{job.get('name', job_id)} / "
        if "uses" in job and not any(name.startswith(caller) for name in left_out):
            continue
        if not left_out & {prefix + name for name in run_job_names(job_id, job)}:
            continue
        yield job_id, job
        if "uses" in job:
            callee = load_workflow(ROOT / job["uses"].removeprefix("./"))
            yield from left_out_jobs(callee["jobs"], caller)


def event_dependencies(job: dict) -> list[str]:
    """Where a job's steps could tell a main push from a queue run.

    A cache-write input may differ, so other inputs are only checked for the
    index syntax and, on a called workflow, for what they pass in. The reviewed
    step right after a saving cache changes only what main rebuilds.
    """
    found = [] if "github[" not in json.dumps(job) else ["index syntax"]
    if "uses" in job and EVENT_OR_REF.search(json.dumps(job.get("with", {}))):
        found.append("called workflow input")
    for place in (job, *job.get("steps", [])):
        for name, value in place.get("env", {}).items():
            if EVENT_OR_REF.search(str(value)) and (name, value) not in HARMLESS_ENV:
                found.append(f"env {name}")
    steps = job.get("steps", [])
    reviewed = {index + 1 for index, step in enumerate(steps) if is_saving_cache_step(step)}
    for index, step in enumerate(steps):
        if index in reviewed and step == CLEAN_TARGET_STEP:
            continue
        found.extend(
            f"{key} of {step.get('name')}" for key in ("if", "run")
            if EVENT_OR_REF.search(str(step.get(key, ""))))
    return found


class TestedPushTests(unittest.TestCase):
    """A push whose tree the queue tested runs the publishers and nothing else."""

    def setUp(self) -> None:
        self.jobs = load_workflow(CI_WORKFLOW_PATH)["jobs"]

    def ran(self, **run) -> set[str]:
        results = simulate_jobs(self.jobs, **run)
        needs = job_needs(self.jobs["ci-gate"])
        self.assertTrue(run_ci_gate(
            self.jobs, {job: results[job] for job in needs},
            event=run["event"], rust="true", tested=run["tested"]))
        return {name for name, result in results.items() if result == "success"}

    def test_a_tested_push_runs_only_the_publishers(self) -> None:
        self.assertEqual(self.ran(event="push", tested="true"), TESTED_PUSH_JOBS)

    def test_every_other_run_is_unchanged(self) -> None:
        full = set(self.jobs) - {"dynamic-ci", "trunk-pr", "mutation-checks", *QEMU_LANES}
        for event in ("push", "schedule", "workflow_dispatch"):
            for tested in ("", "false", "unknown"):
                with self.subTest(event=event, tested=tested):
                    self.assertEqual(self.ran(event=event, tested=tested), full)
        pull_request = set(self.jobs) - {"dynamic-ci", "modules-structure", "depgraph"}
        self.assertEqual(self.ran(event="pull_request", tested=""), pull_request)

    def test_ci_gate_judges_a_tested_push_exactly(self) -> None:
        needs = job_needs(self.jobs["ci-gate"])
        baseline = gate_baseline(needs, "push", "true", "true", "true")
        run = functools.partial(
            run_ci_gate, self.jobs, event="push", rust="true", tested="true")
        self.assertTrue(run(baseline))
        for job in needs:
            for result in (*JOB_RESULTS, ""):
                if result != baseline[job]:
                    with self.subTest(job=job, result=result):
                        self.assertFalse(run({**baseline, job: result}))

    def test_only_a_push_may_skip_jobs_as_tested(self) -> None:
        needs = job_needs(self.jobs["ci-gate"])
        for event in ("pull_request", "schedule", "workflow_dispatch"):
            skipped = gate_baseline(needs, "push", "true", "true", "true")
            skipped["trunk-pr"] = "success" if event == "pull_request" else "skipped"
            with self.subTest(event=event):
                self.assertFalse(run_ci_gate(
                    self.jobs, skipped, event=event, rust="true", tested="true"))

    def test_the_decision_runs_only_on_a_main_push(self) -> None:
        scope = self.jobs["ci_change_scope"]
        self.assertEqual(scope["steps"][1:3], MAIN_RUN_DECISION_STEPS)
        self.assertEqual(scope["outputs"]["tested"], "${{ steps.tested.outputs.tested }}")
        self.assertEqual(
            scope["outputs"]["soak_proven"], "${{ steps.tested.outputs.soak_proven }}")
        self.assertEqual(scope["permissions"], {
            "actions": "read", "contents": "read", "pull-requests": "read"})

    def test_the_decision_names_exactly_the_jobs_a_tested_push_leaves_out(self) -> None:
        full = simulate_jobs(self.jobs, event="push", tested="false")
        tested = simulate_jobs(self.jobs, event="push", tested="true")
        left_out = [
            name
            for job_id, job in self.jobs.items()
            if full.get(job_id) == "success" and tested[job_id] == "skipped"
            for name in run_job_names(job_id, job)
        ]
        self.assertEqual(sorted(main_run_scope.LEFT_OUT_JOBS), sorted(left_out))
        native = run_job_names("owner-bridge-windows", self.jobs["owner-bridge-windows"])
        self.assertIn(main_run_scope.SOAK_JOB, native)
        self.assertEqual(main_run_scope.SOAK_JOB.split(" / ")[1], "readiness-soak")

    def test_only_the_mutation_shard_matrix_keeps_its_name_unexpanded(self) -> None:
        name = "shard (${{ matrix.shard }})"

        def names(matrix: dict, label: str = name) -> list[str]:
            return run_job_names("job", {"name": label, "strategy": {"matrix": matrix}})

        self.assertEqual(names({"shard": MUTATION_SHARD_MATRIX}), [name])
        for case, matrix, label in (
            ("another job's output",
             {"shard": "${{ fromJSON(needs.plan.outputs.matrix) }}"}, name),
            ("a second key", {"shard": MUTATION_SHARD_MATRIX, "os": ["linux"]}, name),
            ("no placeholder", {"shard": MUTATION_SHARD_MATRIX}, "shard"),
        ):
            with self.subTest(case=case):
                with self.assertRaisesRegex(AssertionError, "cannot expand"):
                    names(matrix, label)

    def test_no_left_out_job_depends_on_the_event_or_ref(self) -> None:
        checked = []
        for job_id, job in left_out_jobs(self.jobs):
            checked.append(job_id)
            with self.subTest(job=job_id):
                self.assertEqual(event_dependencies(job), [])
        self.assertLessEqual(
            {"fmt", "test-shard", "asan", "third-party-notices", "notices",
             "owner-bridge-windows", "readiness-soak"}, set(checked))

    def test_every_way_of_reading_the_event_or_ref_is_rejected(self) -> None:
        main_only = "${{ github.event_name == 'push' }}"
        for label, mutate in (
            ("step condition", lambda job, step: step.update({"if": main_only})),
            ("index syntax", lambda job, step: step.update(
                {"if": "${{ github['event_name'] == 'push' }}"})),
            ("index in an input", lambda job, step: step.update(
                {"with": {"x": "${{ github['ref'] }}"}})),
            ("step env", lambda job, step: step.update(env={"EVENT": main_only})),
            ("job env", lambda job, step: job.update(env={"REF": "${{ github.ref }}"})),
            ("script variable", lambda job, step: step.update(run='test "$GITHUB_REF" = x')),
            ("script event", lambda job, step: step.update(run="echo $GITHUB_EVENT_NAME")),
            ("script expression", lambda job, step: step.update(
                run="echo ${{ github.event_name }}")),
            ("changed allowlisted value", lambda job, step: step.update(
                env={"CARGO_PACKAGES": main_only})),
        ):
            job = copy.deepcopy(self.jobs["fmt"])
            mutate(job, job["steps"][-1])
            with self.subTest(label):
                self.assertNotEqual(event_dependencies(job), [])

    def test_the_daily_run_does_not_share_a_manual_runs_group(self) -> None:
        codeql = load_workflow(ROOT / ".github/workflows/codeql.yml")
        self.assertEqual(codeql["concurrency"]["group"], "codeql-" + CONCURRENCY_KEY)

    def test_the_windows_soak_publishes_nothing_and_skips_a_tested_push(self) -> None:
        native = load_workflow(ROOT / ".github/workflows/owner-bridge-windows.yml")
        self.assertEqual(workflow_triggers(native)["workflow_call"]["inputs"]["publish_only"], {
            "description": "Run only the job whose coverage later runs consume.",
            "type": "boolean",
            "default": False,
        })
        self.assertEqual(native["jobs"]["readiness-soak"]["if"], "${{ !inputs.publish_only }}")
        self.assertNotIn("if", native["jobs"]["owner-bridge-windows"])


# The required checks a draft withholds. Trunk Code Quality is required too, and
# really runs on a draft.
WITHHELD_CHECKS = frozenset({"ci-gate", "diff mutation testing", "CodeQL (Rust)"})
REQUIRED_CHECKS = WITHHELD_CHECKS | {"Trunk Code Quality"}
# The jobs whose own condition reads the draft state; the rest follow one of them.
QUICK_RULE_JOBS = {
    "ci.yml": {
        "coverage", "codeql", "asan-build", "mutation-checks", "owner-bridge-windows",
        "owner-ctap-uhid",
    },
    "plugin-conformance-qemu.yml": {"evidence"},
    "non-interference-qemu.yml": {"evidence"},
    "qemu-closure-evidence.yml": {"evidence"},
    "fuzz.yml": {"fuzz"},
}
# The draft-rule workflows that no pull_request event starts: ci.yml calls them.
CALLED_QUICK_RULE_WORKFLOWS = frozenset(f"{lane}.yml" for lane in QEMU_LANES)
# Run name -> event, head branch, draft state and whether it is a quick run.
DRAFT_RUNS = {
    "draft": ("pull_request", "topic", True, True),
    "draft with the queue prefix inside its name": ("pull_request", "x/trunk-merge/y", True, True),
    "ready": ("pull_request", "topic", False, False),
    "unknown draft state": ("pull_request", "topic", None, False),
    "merge-queue test draft": ("pull_request", "trunk-merge/pr-1/uuid", True, False),
    "main push": ("push", "", True, False),
    "daily run": ("schedule", "", True, False),
    "manual run": ("workflow_dispatch", "", True, False),
}


def expression_value(expression: str, *, event: str, head_ref: str, draft) -> bool:
    scenario = Scenario({}, rust="true", event=event, draft=draft, head_ref=head_ref)
    return evaluate_condition("${{ " + expression + " }}", [], scenario, {})


def check_names(jobs: dict, results: dict[str, str], *, quick: bool) -> list[str]:
    """Every check name a run of ci.yml reports, skipped jobs included."""
    names = []
    for job_id, result in results.items():
        job = jobs[job_id]
        name = job.get("name", job_id)
        if "${{" in name and job_id in stages.DRAFT_NAMES:
            if name != stages.quick_name(*stages.DRAFT_NAMES[job_id]):
                raise AssertionError(f"{job_id} must use its reviewed name expression")
            quick_name, full_name = stages.DRAFT_NAMES[job_id]
            # GitHub leaves the expression of a skipped job unevaluated.
            if result != "skipped":
                name = quick_name if quick else full_name
        if "uses" in job and result != "skipped":
            callee = load_workflow(ROOT / job["uses"].removeprefix("./"))
            names.extend(
                f"{name} / {inner.get('name', inner_id)}"
                for inner_id, inner in callee["jobs"].items())
        else:
            names.append(name)
    return names


def assert_quick_rule_placement(workflows: dict[str, dict]) -> None:
    """Exactly the reviewed lanes read the draft state, and their triggers see it."""
    for file_name, workflow in workflows.items():
        triggers = workflow_triggers(workflow)
        if file_name in CALLED_QUICK_RULE_WORKFLOWS:
            if "workflow_call" not in triggers or "pull_request" in triggers:
                raise AssertionError(f"{file_name} must get pull requests only from ci.yml")
        elif (triggers["pull_request"] or {}).get("types") != stages.QUICK_TRIGGER_TYPES:
            raise AssertionError(f"{file_name} must start a full run on ready_for_review")
        ruled = {
            job_id for job_id, job in workflow["jobs"].items()
            if "pull_request.draft" in str(job.get("if", ""))
        }
        if ruled != QUICK_RULE_JOBS[file_name]:
            raise AssertionError(f"{file_name} draft rule is on {sorted(ruled)}")
        for job_id in ruled:
            condition = " ".join(workflow["jobs"][job_id]["if"].split())
            if stages.NOT_QUICK not in condition:
                raise AssertionError(f"{file_name} {job_id} must use the canonical draft rule")
            # Only the closure evidence is limited to pull requests.
            event = ("github.event_name == 'pull_request' && "
                     if file_name == "qemu-closure-evidence.yml" else "")
            if file_name != "ci.yml" and condition != (
                "${{ " + event + stages.NOT_QUICK + " }}"
            ):
                raise AssertionError(f"{file_name} {job_id} condition changed")


def assert_quick_runs(jobs: dict) -> None:
    """A draft runs the quick jobs only and reports no withheld check."""
    needs = job_needs(jobs["ci-gate"])
    for label, (event, head_ref, draft, quick) in DRAFT_RUNS.items():
        for rust in ("true", "false") if event == "pull_request" else ("true",):
            run = {"event": event, "head_ref": head_ref, "draft": draft, "rust": rust,
                   "tested": ""}
            results = simulate_jobs(jobs, **run)
            ready = simulate_jobs(jobs, **{**run, "draft": False, "head_ref": "topic"})
            expected = {
                job: "skipped" if quick and job in QUICK_SKIPPED_JOBS else result
                for job, result in ready.items()
            }
            if results != expected:
                changed = sorted(job for job in results if results[job] != expected[job])
                raise AssertionError(f"{label} (rust={rust}) runs the wrong jobs: {changed}")
            gate_env = "true" if expression_value(
                stages.QUICK, event=event, head_ref=head_ref, draft=draft) else "false"
            if not run_ci_gate(jobs, {job: results[job] for job in needs},
                               event=event, rust=rust, quick=gate_env):
                raise AssertionError(f"ci-gate must pass a green {label} (rust={rust}) run")
            if not quick:
                # A full run leaves out only what its event and change scope do.
                left_out = {job for job in QUICK_SKIPPED_JOBS if results[job] == "skipped"}
                allowed = set() if event == "pull_request" else {"mutation-checks"}
                if rust == "false":
                    allowed = QUICK_SKIPPED_JOBS - {"codeql"}
                if left_out != allowed:
                    raise AssertionError(f"{label} (rust={rust}) leaves out {sorted(left_out)}")
            names = check_names(jobs, results, quick=gate_env == "true")
            reported = WITHHELD_CHECKS.intersection(names)
            if quick and reported:
                raise AssertionError(f"{label} (rust={rust}) reports {sorted(reported)}")
            if not quick and reported != WITHHELD_CHECKS:
                raise AssertionError(f"{label} (rust={rust}) must report every required check")


class DraftQuickRunTests(unittest.TestCase):
    """A draft pull request runs the quick checks; everything else runs in full."""

    def setUp(self) -> None:
        self.jobs = load_workflow(CI_WORKFLOW_PATH)["jobs"]
        self.workflows = {
            name: load_workflow(ROOT / ".github/workflows" / name) for name in QUICK_RULE_JOBS
        }

    def test_only_a_draft_outside_the_merge_queue_is_quick(self) -> None:
        self.assertIn(f"'{main_run_scope.QUEUE_BRANCH_PREFIX}'", stages.QUICK)
        for label, (event, head_ref, draft, quick) in DRAFT_RUNS.items():
            with self.subTest(label):
                self.assertEqual(
                    expression_value(stages.QUICK, event=event, head_ref=head_ref, draft=draft),
                    quick)
                self.assertEqual(
                    expression_value(stages.NOT_QUICK, event=event, head_ref=head_ref,
                                     draft=draft),
                    not quick)

    def test_marking_ready_starts_a_run_in_every_workflow_with_the_rule(self) -> None:
        self.assertIn("ready_for_review", stages.QUICK_TRIGGER_TYPES)
        self.assertEqual(
            stages.QUICK_TRIGGER_TYPES,
            ["opened", "synchronize", "reopened", "ready_for_review"])
        assert_quick_rule_placement(self.workflows)
        others = sorted(
            path.name for path in (ROOT / ".github/workflows").glob("*.y*ml")
            if path.name not in QUICK_RULE_JOBS
            and "pull_request.draft" in path.read_text(encoding="utf-8"))
        self.assertEqual(others, [])

    def test_no_other_pull_request_workflow_reports_a_required_name(self) -> None:
        for path in sorted((ROOT / ".github/workflows").glob("*.y*ml")):
            workflow = load_workflow(path)
            triggers = workflow.get("on", workflow.get(True))
            if path.name == "ci.yml" or "pull_request" not in triggers:
                continue
            with self.subTest(path.name):
                names = {job.get("name", job_id) for job_id, job in workflow["jobs"].items()}
                self.assertEqual(names & REQUIRED_CHECKS, set())

    def test_a_draft_runs_the_quick_jobs_and_reports_no_withheld_check(self) -> None:
        assert_quick_runs(self.jobs)
        quick = simulate_jobs(self.jobs, event="pull_request", tested="", draft=True)
        self.assertEqual(
            {name for name, result in quick.items() if result == "success"},
            {
                "ci_change_scope", "trunk-pr", "pinned-dependencies", "source-policies",
                "owner-bridge-policies", "conformance-fixtures", "conformance-non-linux",
                "plugin-component-fixtures", "third-party-notices", "fmt", "feature-matrix",
                "test", "test-shard", "test-shards", "clippy", "ledger-windows",
                "static-launcher", "credential-custody",
                "codeql-required", "mutation-required", "ci-gate", *QEMU_LANES,
            })

    def test_the_draft_gate_accepts_only_the_quick_results(self) -> None:
        needs = job_needs(self.jobs["ci-gate"])
        for rust in ("true", "false"):
            baseline = gate_baseline(needs, "pull_request", rust, "true", quick=True)
            run = functools.partial(
                run_ci_gate, self.jobs, event="pull_request", rust=rust, quick="true")
            self.assertTrue(run(baseline))
            for job in needs:
                for result in (*JOB_RESULTS, ""):
                    if result != baseline[job]:
                        with self.subTest(rust=rust, job=job, result=result):
                            self.assertFalse(run({**baseline, job: result}))
        quick_results = gate_baseline(needs, "pull_request", "true", "true", quick=True)
        for event, quick in (
            ("pull_request", "false"), ("pull_request", ""), ("push", "true"),
            ("schedule", "true"), ("workflow_dispatch", "true"),
        ):
            results = dict(quick_results)
            if event != "pull_request":
                results["trunk-pr"] = "skipped"
            with self.subTest(event=event, quick=quick):
                self.assertFalse(run_ci_gate(
                    self.jobs, results, event=event, rust="true", quick=quick))

    def test_the_reporters_accept_a_skipped_lane_only_on_a_draft(self) -> None:
        def passes(job: str, env: dict) -> bool:
            (step,) = self.jobs[job]["steps"]
            self.assertEqual(set(step["env"]), set(env))
            self.assertEqual(step["env"]["QUICK"], stages.QUICK_ENV)
            return subprocess.run(
                ["bash", "-e", "-c", step["run"]], capture_output=True, check=False,
                env={"PATH": os.environ.get("PATH", os.defpath), **env},
            ).returncode == 0

        for quick in ("true", "false", ""):
            for result in JOB_RESULTS:
                with self.subTest(quick=quick, result=result):
                    expected = "skipped" if quick == "true" else "success"
                    self.assertEqual(
                        passes("codeql-required", {"CODEQL_RESULT": result, "QUICK": quick}),
                        result == expected)
                    for event, rust in (
                        ("pull_request", "true"), ("pull_request", "false"), ("push", "true"),
                    ):
                        ran = event == "pull_request" and rust == "true" and quick != "true"
                        self.assertEqual(
                            passes("mutation-required", {
                                "EVENT_NAME": event, "RUST_SCOPE": rust,
                                "MUTATION_RESULT": result, "QUICK": quick,
                            }),
                            result == ("success" if ran else "skipped"))

    def test_the_reporting_jobs_keep_their_full_run_names(self) -> None:
        self.assertEqual(
            {job_id: full for job_id, (_, full) in stages.DRAFT_NAMES.items()},
            {
                "codeql": "CodeQL (Rust)", "codeql-required": "CodeQL (Rust)",
                "mutation-checks": "diff mutation testing",
                "mutation-required": "diff mutation testing", "ci-gate": "ci-gate",
            })
        for job_id, names in stages.DRAFT_NAMES.items():
            with self.subTest(job=job_id):
                self.assertNotIn(names[0], REQUIRED_CHECKS)
                self.assertEqual(self.jobs[job_id]["name"], stages.quick_name(*names))

    def test_weakened_draft_rules_are_rejected(self) -> None:
        def jobs_with(mutate) -> dict:
            jobs = copy.deepcopy(self.jobs)
            mutate(jobs)
            return jobs

        def drop_rule(job_id: str):
            def mutate(jobs: dict) -> None:
                condition = " ".join(jobs[job_id]["if"].split())
                jobs[job_id]["if"] = condition.replace(
                    " && " + stages.NOT_QUICK, "").replace(stages.NOT_QUICK + " && ", "")
                assert jobs[job_id]["if"] != condition
            return mutate

        def rename(job_id: str, name: str):
            return lambda jobs: jobs[job_id].update(name=name)

        for label, mutate in (
            *((f"{job_id} runs on a draft", drop_rule(job_id))
              for job_id in sorted(QUICK_RULE_JOBS["ci.yml"])),
            ("a quick job gains the rule", lambda jobs: jobs["ledger-windows"].update(
                {"if": jobs["ledger-windows"]["if"].replace(
                    " }}", " && " + stages.NOT_QUICK + " }}")})),
            *((f"{job_id} keeps its required name on a draft",
               rename(job_id, stages.DRAFT_NAMES[job_id][1]))
              for job_id in sorted(stages.DRAFT_NAMES)),
        ):
            with self.subTest(label), self.assertRaises(AssertionError):
                assert_quick_runs(jobs_with(mutate))

        for label, file_name, mutate in (
            ("no ready_for_review", "fuzz.yml",
             lambda workflow: workflow_triggers(workflow)["pull_request"]["types"].pop()),
            ("default trigger types", "ci.yml",
             lambda workflow: workflow_triggers(workflow).update(pull_request=None)),
            ("fuzz limited to pull requests", "fuzz.yml",
             lambda workflow: workflow["jobs"]["fuzz"].update(
                 {"if": "${{ github.event_name == 'pull_request' && "
                        + stages.NOT_QUICK + " }}"})),
            ("a called lane with its own pull-request trigger", "qemu-closure-evidence.yml",
             lambda workflow: workflow_triggers(workflow).update(pull_request={})),
            ("heavy lane without the rule", "non-interference-qemu.yml",
             lambda workflow: workflow["jobs"]["evidence"].pop("if")),
            ("policy job gains the rule", "plugin-conformance-qemu.yml",
             lambda workflow: workflow["jobs"]["policy"].update(
                 {"if": "${{ " + stages.NOT_QUICK + " }}"})),
            ("queue drafts skipped", "fuzz.yml",
             lambda workflow: workflow["jobs"]["fuzz"].update(
                 {"if": "${{ !github.event.pull_request.draft }}"})),
        ):
            workflows = copy.deepcopy(self.workflows)
            mutate(workflows[file_name])
            with self.subTest(label), self.assertRaises(AssertionError):
                assert_quick_rule_placement(workflows)


# What a verdict job runs: a draft leaves the evidence out, every other run needs it.
QEMU_VERDICT_STEP = {
    "name": "Require the evidence unless the pull request is a draft",
    "env": {"EVIDENCE_RESULT": "${{ needs.evidence.result }}", "QUICK": stages.QUICK_ENV},
    "run": 'expected=success\n'
           'if [[ "${QUICK}" == true ]]; then expected=skipped; fi\n'
           'if [[ "${EVIDENCE_RESULT}" != "${expected}" ]]; then\n'
           '  echo "::error::evidence is ${EVIDENCE_RESULT}, expected ${expected}"\n'
           '  exit 1\n'
           'fi\n',
}
PERMISSION_LEVELS = {"none": 0, "read": 1, "write": 2}


def ungranted_permissions(workflow: dict) -> list[str]:
    """What a called job asks for above its caller's grant.

    GitHub refuses to start the whole run for one, even if the job would skip.
    """
    refused = []
    for job_id, job in workflow["jobs"].items():
        if "uses" not in job:
            continue
        granted = job.get("permissions", workflow["permissions"])
        callee = load_workflow(ROOT / job["uses"].removeprefix("./"))
        for inner_id, inner in callee["jobs"].items():
            asked = inner.get("permissions", callee.get("permissions", {}))
            refused.extend(
                f"{job_id}/{inner_id}: {scope}: {level}"
                for scope, level in asked.items()
                if PERMISSION_LEVELS[level] > PERMISSION_LEVELS[granted.get(scope, "none")])
    return refused


class QemuGuestLaneTests(unittest.TestCase):
    """A red QEMU guest run fails ci-gate; a pull request outside a lane does not wait."""

    def setUp(self) -> None:
        self.workflow = load_workflow(CI_WORKFLOW_PATH)
        self.jobs = self.workflow["jobs"]
        self.needs = job_needs(self.jobs["ci-gate"])

    def gate(self, lane: str, result: str, *, event: str = "pull_request",
             scope: str | None = "true", rust: str = "true", quick: bool = False) -> bool:
        """ci-gate's verdict on an all-green run with one lane's result replaced."""
        self.assertIn(lane, self.needs)
        results = gate_baseline(self.needs, event, rust, "true", quick=quick)
        results[lane] = result
        scopes = {} if scope is None else {QEMU_LANES[lane]: scope}
        return run_ci_gate(self.jobs, results, event=event, rust=rust,
                           quick="true" if quick else "false", **scopes)

    def test_ci_calls_each_lane_beside_preflight_when_it_is_in_scope(self) -> None:
        scope = self.jobs["ci_change_scope"]
        (step,) = [step for step in scope["steps"] if step.get("id") == "qemu_scope"]
        self.assertEqual(step, QEMU_SCOPE_STEP)
        for lane, key in QEMU_LANES.items():
            with self.subTest(lane=lane):
                self.assertEqual(scope["outputs"][key], f"${{{{ steps.qemu_scope.outputs.{key} }}}}")
                job = dict(self.jobs[lane])
                job["if"] = " ".join(job["if"].split())
                self.assertEqual(job, {
                    "name": lane,
                    "needs": ["ci_change_scope"],
                    "if": "${{ github.event_name == 'pull_request' && "
                          f"needs.ci_change_scope.outputs.{key} != 'false' }}}}",
                    "uses": f"./.github/workflows/{lane}.yml",
                    "permissions": {"contents": "read"},
                })
                self.assertIn(lane, self.needs)

    def test_every_caller_grants_what_its_called_jobs_ask(self) -> None:
        self.assertEqual(ungranted_permissions(self.workflow), [])
        narrowed = copy.deepcopy(self.workflow)
        narrowed["jobs"]["qemu-closure-evidence"]["permissions"] = {}
        self.assertIn("qemu-closure-evidence/evidence: contents: read",
                      ungranted_permissions(narrowed))

    def test_no_guest_lane_asks_for_more_than_read(self) -> None:
        read_only = {"contents": "read"}
        for lane in QEMU_LANES:
            called = load_workflow(ROOT / ".github/workflows" / f"{lane}.yml")
            with self.subTest(lane=lane):
                self.assertEqual(self.jobs[lane]["permissions"], read_only)
                self.assertEqual(called["permissions"], read_only)
                for job_id, job in called["jobs"].items():
                    self.assertEqual(job.get("permissions", read_only), read_only, job_id)

    def resolve_scopes(self, *, plugin: str = "false", non_interference: str = "false",
                       closure: str = "false", changed: str = "12") -> dict:
        """Run the workflow's resolving step and return its outputs."""
        (step,) = [step for step in self.jobs["ci_change_scope"]["steps"]
                   if step.get("id") == "qemu_scope"]
        with tempfile.TemporaryDirectory() as directory:
            output = pathlib.Path(directory) / "output"
            subprocess.run(
                ["bash", "-e", "-c", step["run"]], check=True, capture_output=True,
                env=dict(os.environ, PLUGIN_CONFORMANCE=plugin,
                         NON_INTERFERENCE=non_interference, CLOSURE=closure,
                         CHANGED_FILES=changed, GITHUB_OUTPUT=str(output)),
            )
            return dict(
                line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())

    def test_only_an_explicit_false_skips_a_lane(self) -> None:
        keys = list(QEMU_LANES.values())
        arguments = ("plugin", "non_interference", "closure")
        for value in ("true", "", "False", "0", "unknown"):
            for index, argument in enumerate(arguments):
                with self.subTest(value=value, lane=argument):
                    self.assertEqual(self.resolve_scopes(**{argument: value}), {
                        key: "true" if position == index else "false"
                        for position, key in enumerate(keys)})
        values = self.resolve_scopes(plugin="", non_interference="", closure="true")
        self.assertEqual(values, dict.fromkeys(keys, "true"))

    def test_a_possibly_truncated_file_list_runs_every_lane(self) -> None:
        everything = dict.fromkeys(QEMU_LANES.values(), "true")
        for changed in ("3000", "03000", "", "12; true"):
            with self.subTest(changed=changed):
                self.assertEqual(self.resolve_scopes(changed=changed), everything)
        self.assertEqual(self.resolve_scopes(changed="2999"),
                         dict.fromkeys(QEMU_LANES.values(), "false"))

    def test_every_lane_list_matches_both_names_of_a_rename(self) -> None:
        # paths-filter reports a renamed file as its old name deleted and its new
        # name added. Only a plain pattern, with no change type, matches both, so
        # the lanes need no rename rule of their own.
        with FILTER_PATH.open(encoding="utf-8") as stream:
            filters = yaml.load(stream, Loader=UniqueKeys)
        for lane, key in QEMU_LANES.items():
            with self.subTest(lane=lane):
                self.assertEqual(
                    [entry for entry in filters[key] if not isinstance(entry, str)], [])

    def test_every_lane_is_in_scope_for_its_workflow_and_its_gates(self) -> None:
        for lane, key in QEMU_LANES.items():
            patterns = load_patterns(key)
            with self.subTest(lane=lane):
                self.assertFalse([pattern for pattern in patterns if pattern.startswith("!")])
                for path in (f".github/workflows/{lane}.yml", ".github/workflows/ci.yml",
                             ".github/rust-scope.yml", "Cargo.lock", "deploy/sysctl.d/x.conf"):
                    self.assertTrue(scope_matches(path, patterns), path)
                for path in ("README.md", "docs/test-policy.md", "crates/pos-time-x/src/lib.rs"):
                    self.assertFalse(scope_matches(path, patterns), path)

    def test_a_documentation_path_can_run_a_lane_without_the_rust_gate(self) -> None:
        path = "deploy/nixos/README.md"
        self.assertTrue(scope_matches(path, load_patterns("qemu_closure")))
        self.assertFalse(scope_matches(path, load_patterns()))
        results = simulate_jobs(self.jobs, event="pull_request", tested="", rust="false")
        for lane in QEMU_LANES:
            with self.subTest(lane=lane):
                self.assertEqual(results[lane], "success")
                self.assertTrue(self.gate(lane, "success", rust="false"))
                for result in ("failure", "cancelled", "skipped"):
                    self.assertFalse(self.gate(lane, result, rust="false"))

    def test_a_red_or_missing_lane_fails_the_gate(self) -> None:
        for lane in QEMU_LANES:
            for scope in ("true", "", None, "unknown"):
                with self.subTest(lane=lane, scope=scope):
                    self.assertTrue(self.gate(lane, "success", scope=scope))
                    for result in ("failure", "cancelled", "skipped", ""):
                        self.assertFalse(self.gate(lane, result, scope=scope), result)

    def test_only_a_lane_out_of_scope_may_skip(self) -> None:
        for lane in QEMU_LANES:
            with self.subTest(lane=lane):
                self.assertTrue(self.gate(lane, "skipped", scope="false"))
                for result in ("success", "failure", "cancelled", ""):
                    self.assertFalse(self.gate(lane, result, scope="false"), result)

    def test_a_draft_still_requires_the_policy_jobs_of_a_lane_in_scope(self) -> None:
        results = simulate_jobs(self.jobs, event="pull_request", tested="", draft=True)
        for lane in QEMU_LANES:
            with self.subTest(lane=lane):
                self.assertEqual(results[lane], "success")
                self.assertTrue(self.gate(lane, "success", quick=True))
                for result in ("failure", "cancelled", "skipped"):
                    self.assertFalse(self.gate(lane, result, quick=True), result)
                self.assertTrue(self.gate(lane, "skipped", scope="false", quick=True))

    def test_other_events_never_call_a_lane(self) -> None:
        for event in ("push", "schedule", "workflow_dispatch"):
            results = simulate_jobs(self.jobs, event=event, tested="")
            for lane in QEMU_LANES:
                with self.subTest(event=event, lane=lane):
                    self.assertEqual(results[lane], "skipped")
                    self.assertTrue(self.gate(lane, "skipped", event=event, scope="true"))
                    for result in ("success", "failure", "cancelled"):
                        self.assertFalse(self.gate(lane, result, event=event), result)

    def test_the_scope_outputs_drive_the_lanes_and_the_gate_alike(self) -> None:
        for scope, ran in (("true", "success"), ("", "success"), ("false", "skipped")):
            results = simulate_jobs(self.jobs, event="pull_request", tested="", guests=scope)
            with self.subTest(scope=scope):
                self.assertEqual({results[lane] for lane in QEMU_LANES}, {ran})
                self.assertTrue(run_ci_gate(
                    self.jobs, {job: results[job] for job in self.needs}, event="pull_request",
                    rust="true", **dict.fromkeys(QEMU_LANES.values(), scope)))

    def test_a_called_lane_fails_when_it_lost_its_evidence(self) -> None:
        for lane in QEMU_LANES:
            called = load_workflow(ROOT / ".github/workflows" / f"{lane}.yml")
            with self.subTest(lane=lane):
                self.assertEqual(called["jobs"]["verdict"], {
                    "name": "evidence verdict",
                    "needs": ["policy", "evidence"],
                    "if": "${{ !cancelled() }}",
                    "runs-on": "ubuntu-24.04",
                    "timeout-minutes": 5,
                    "steps": [QEMU_VERDICT_STEP],
                })
        for quick in ("true", "false", ""):
            for result in (*JOB_RESULTS, ""):
                with self.subTest(quick=quick, result=result):
                    completed = subprocess.run(
                        ["bash", "-e", "-c", QEMU_VERDICT_STEP["run"]], capture_output=True,
                        check=False, env={"PATH": os.environ.get("PATH", os.defpath),
                                          "QUICK": quick, "EVIDENCE_RESULT": result})
                    expected = "skipped" if quick == "true" else "success"
                    self.assertEqual(completed.returncode == 0, result == expected)


class StaticLauncherPolicyTests(unittest.TestCase):
    def test_checked_in_static_launcher_contract(self) -> None:
        assert_static_launcher_contract(load_workflow(CI_WORKFLOW_PATH))

    def test_static_launcher_rejects_weakening(self) -> None:
        original = load_workflow(CI_WORKFLOW_PATH)
        cases = []

        def changed(label, mutate):
            workflow = copy.deepcopy(original)
            mutate(workflow)
            cases.append((label, workflow))

        changed("fabricated success", lambda w: w["jobs"]["static-launcher"].update(steps=[{"run": "true"}]))
        changed("skipped producer", lambda w: w["jobs"]["static-launcher"].update({"if": False}))
        changed("nonblocking producer", lambda w: w["jobs"]["static-launcher"].update({"continue-on-error": True}))
        changed("producer permission escalation", lambda w: w["jobs"]["static-launcher"].update(permissions={"contents": "write"}))
        changed("workflow permission escalation", lambda w: w.update(permissions="write-all"))
        changed("inherited no-op shell", lambda w: w.update(defaults={"run": {"shell": "true {0}"}}))
        changed("inherited working directory", lambda w: w.update(defaults={"run": {"working-directory": "/tmp"}}))
        changed("altered workflow name", lambda w: w.update(name="fabricated-ci"))
        changed("altered concurrency", lambda w: w["concurrency"].update(group="all-branches"))
        changed("disabled cancellation", lambda w: w["concurrency"].update({"cancel-in-progress": False}))
        changed("filtered pull request", lambda w: w["on" if "on" in w else True].update(pull_request={"types": ["opened"]}))
        changed("manual input injection", lambda w: w["on" if "on" in w else True].update(workflow_dispatch={"inputs": {"skip": {"default": True}}}))
        changed("detached trigger", lambda w: w["on" if "on" in w else True].pop("pull_request"))
        changed("injected environment", lambda w: w["env"].update(CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUNNER="true"))
        changed("injected job", lambda w: w["jobs"].update({"fabricate": {"runs-on": "ubuntu-24.04", "steps": [{"run": "true"}]}}))
        changed("reordered checks", lambda w: w["jobs"]["static-launcher"]["steps"].reverse())
        changed("missing architecture", lambda w: w["jobs"]["static-launcher"]["steps"][1]["with"].update(targets="x86_64-unknown-linux-musl"))
        changed("missing ELF inspection", lambda w: w["jobs"]["static-launcher"]["steps"].pop(6))
        changed("missing smoke check", lambda w: w["jobs"]["static-launcher"]["steps"].pop())
        changed("removed producer", lambda w: w["jobs"].pop("static-launcher"))
        changed("removed fan-in dependency", lambda w: w["jobs"]["ci-gate"]["needs"].remove("static-launcher"))
        changed("removed fan-in result", lambda w: w["jobs"]["ci-gate"]["steps"][0]["env"].pop("NEEDS"))
        changed("fabricated fan-in", lambda w: w["jobs"]["ci-gate"]["steps"][0].update(run="true"))
        for label, workflow in cases:
            with self.subTest(label=label), self.assertRaises(AssertionError):
                assert_static_launcher_contract(workflow)

    def test_failed_or_missing_launcher_result_cannot_pass_fan_in(self) -> None:
        jobs = load_workflow(CI_WORKFLOW_PATH)["jobs"]
        self.assertTrue(stages.ci_gate_requires(jobs, "static-launcher"))


def load_tests(loader, tests, pattern):
    # The required central CI policy step also exercises the separately
    # triggered custody workflow, including its producer indirection.
    tests.addTests(loader.loadTestsFromModule(custody_policy_tests))
    tests.addTests(loader.loadTestsFromModule(coverage_floor_tests))
    tests.addTests(loader.loadTestsFromModule(native_lcov_tests))
    tests.addTests(loader.loadTestsFromModule(qemu_guest_source_tests))
    tests.addTests(loader.loadTestsFromModule(qemu_guest_package_tests))
    return tests


# A stateful `gh api` for the verdict script; `--jq` filters run through real jq.
VERDICT_GH_STUB = r"""#!/usr/bin/env python3
import json, pathlib, subprocess, sys, urllib.parse

path = pathlib.Path(__file__).with_name("state.json")
state = json.loads(path.read_text())
args = sys.argv[2:]
method, jq_filter, fields, url = "GET", None, {}, None
while args:
    arg = args.pop(0)
    if arg == "-X":
        method = args.pop(0)
    elif arg == "--jq":
        jq_filter = args.pop(0)
    elif arg == "-f":
        key, value = args.pop(0).split("=", 1)
        fields[key] = value
    elif arg != "--paginate":
        url = arg
parts = url.split("/")[3:]
response = None
paginate = "--paginate" in sys.argv
if method == "GET" and parts == ["issues", "7", "events"]:
    response = state["events"]
elif method == "GET" and parts == ["pulls", "7", "reviews"]:
    response = state["reviews"]
elif method == "GET" and parts == ["pulls", "7"]:
    response = {"head": {"sha": state["head"]}}
elif method == "DELETE" and parts[:3] == ["issues", "7", "labels"]:
    label = urllib.parse.unquote(parts[3])
    if label not in state["labels"]:
        sys.exit("gh: Label does not exist (HTTP 404)")
    state["labels"].remove(label)
    state["events"].append({
        "id": state["events"][-1]["id"] + 1, "event": "unlabeled",
        "created_at": "2026-01-01T09:00:00Z",
        "actor": {"login": "github-actions[bot]"}, "label": {"name": label},
    })
elif method == "POST" and parts == ["pulls", "7", "reviews"]:
    response = {
        "id": 100 + len(state["reviews"]), "user": {"login": "github-actions[bot]"},
        "state": {"APPROVE": "APPROVED", "REQUEST_CHANGES": "CHANGES_REQUESTED"}[fields["event"]],
        "submitted_at": "2026-01-01T09:00:00Z", "commit_id": fields["commit_id"],
    }
    state["reviews"].append(response)
elif method == "PUT" and parts[-1] == "dismissals":
    next(r for r in state["reviews"] if r["id"] == int(parts[3]))["state"] = "DISMISSED"
else:
    sys.exit(f"unexpected gh api {method} {url}")
path.write_text(json.dumps(state))
if jq_filter:
    # Like gh, filter each page separately and stop after one without --paginate.
    pages = [response]
    if isinstance(response, list):
        half = (len(response) + 1) // 2
        pages = [response[:half], response[half:]] if paginate else [response[:half]]
    for page in pages:
        subprocess.run(["jq", "-r", jq_filter], input=json.dumps(page), text=True, check=True)
"""


class VerdictPullRequest:
    """A pull request whose label history the real verdict script runs against."""

    def __init__(self, directory: str) -> None:
        self.root = pathlib.Path(directory)
        self.state_path = self.root / "state.json"
        stub = self.root / "gh"
        stub.write_text(VERDICT_GH_STUB, encoding="utf-8")
        stub.chmod(0o755)
        self.state = {"head": "a" * 40, "labels": [], "events": [], "reviews": []}
        job = load_workflow(VERDICT_WORKFLOW_PATH)["jobs"]["verdict"]
        self.script = job["steps"][0]["run"]

    def label(self, name: str, at: str | None, *, removed_by: str | None = None) -> None:
        if removed_by is None:
            self.state["labels"].append(name)
        else:
            self.state["labels"].remove(name)
        self.state["events"].append({
            "id": len(self.state["events"]) + 1,
            "event": "labeled" if removed_by is None else "unlabeled",
            "created_at": None if at is None else f"2026-01-01T{at}Z",
            "actor": {"login": removed_by or "reviewer"}, "label": {"name": name},
        })

    def review(self, state: str, at: str | None) -> None:
        self.state["reviews"].append({
            "id": 100 + len(self.state["reviews"]), "state": state,
            "user": {"login": "github-actions[bot]"},
            "submitted_at": None if at is None else f"2026-01-01T{at}Z",
        })

    def run(
        self, trigger: str, *, head: str | None = None, at: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run the job for `trigger`'s newest event, or for the one at `at`."""
        listed = [
            event["created_at"] for event in self.state["events"]
            if event["event"] == "labeled" and event["label"]["name"] == trigger
            and event["created_at"]
        ]
        event_time = f"2026-01-01T{at}Z" if at else max(listed, default="2026-01-01T00:00:00Z")
        self.state_path.write_text(json.dumps(self.state), encoding="utf-8")
        result = subprocess.run(
            ["bash", "-c", self.script],
            env={
                "PATH": f"{self.root}{os.pathsep}{os.environ['PATH']}",
                "GITHUB_REPOSITORY": "owner/repo", "PR_NUMBER": "7",
                "LABEL_NAME": trigger, "HEAD_SHA": head or self.state["head"],
                "EVENT_TIME": event_time,
            },
            text=True, capture_output=True, check=False,
        )
        self.state = json.loads(self.state_path.read_text(encoding="utf-8"))
        return result

    def standing(self) -> list[str]:
        return [r["state"] for r in self.state["reviews"] if r["state"] != "DISMISSED"]

    def labels(self) -> set[str]:
        return set(self.state["labels"])


class AiReviewVerdictTests(unittest.TestCase):
    READY = "ready for review"
    APPROVED = "ai-approved"
    CHANGES = "ai-changes-requested"

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.pr = VerdictPullRequest(directory.name)

    def run_job(self, trigger: str, **event: str) -> None:
        result = self.pr.run(trigger, **event)
        self.assertEqual(result.returncode, 0, result.stderr)

    def earlier_round(self, verdict: str, review_state: str) -> None:
        self.pr.label(self.READY, "00:50:00")
        self.pr.label(verdict, "01:00:00")
        self.pr.review(review_state, "01:00:05")
        self.pr.label(self.READY, "01:00:10", removed_by="github-actions[bot]")

    def test_new_round_clears_an_older_verdict(self) -> None:
        for verdict, state in ((self.APPROVED, "APPROVED"), (self.CHANGES, "CHANGES_REQUESTED")):
            with self.subTest(verdict=verdict):
                self.setUp()
                self.earlier_round(verdict, state)
                self.pr.label(self.READY, "02:00:00")
                self.run_job(self.READY)
                self.assertEqual(self.pr.labels(), {self.READY})
                self.assertEqual(self.pr.standing(), [])

    def test_new_round_without_a_verdict_label_succeeds(self) -> None:
        self.pr.label(self.READY, "02:00:00")
        self.run_job(self.READY)
        self.assertEqual(self.pr.labels(), {self.READY})

    def test_new_round_dismisses_a_review_posted_just_after_it_started(self) -> None:
        self.earlier_round(self.APPROVED, "APPROVED")
        self.pr.label(self.READY, "02:00:00")
        self.pr.review("APPROVED", "02:00:01")
        self.run_job(self.READY)
        self.assertEqual(self.pr.standing(), [])

    def test_events_and_reviews_on_a_second_page_are_read(self) -> None:
        self.pr.review("APPROVED", "00:10:00")
        self.pr.review("CHANGES_REQUESTED", "00:20:00")
        self.pr.label(self.APPROVED, "00:30:00")
        self.pr.label(self.READY, "02:00:00")
        self.run_job(self.READY)
        self.assertEqual(self.pr.labels(), {self.READY})
        self.assertEqual(self.pr.standing(), [])

    def test_round_and_verdict_jobs_agree_in_either_order(self) -> None:
        verdicts = (
            (self.APPROVED, "APPROVED"), (self.CHANGES, "CHANGES_REQUESTED"),
        )
        for verdict, state in verdicts:
            for order in ((self.READY, verdict), (verdict, self.READY)):
                with self.subTest(order=order):
                    self.setUp()
                    self.pr.label(self.READY, "01:11:00")
                    self.pr.label(verdict, "01:16:00")
                    for trigger in order:
                        self.run_job(trigger)
                    self.assertEqual(self.pr.labels(), {verdict})
                    self.assertEqual(self.pr.standing(), [state])

    def test_round_job_never_posts_a_review(self) -> None:
        self.earlier_round(self.APPROVED, "APPROVED")
        self.pr.state["head"] = "b" * 40
        self.pr.label(self.READY, "02:00:00")
        self.pr.label(self.APPROVED, "02:05:00")
        self.run_job(self.READY)
        self.assertEqual(len(self.pr.state["reviews"]), 1)

    def test_stale_event_list_with_an_older_event_of_the_same_name_fails(self) -> None:
        for trigger in (self.READY, self.APPROVED):
            with self.subTest(trigger=trigger):
                self.setUp()
                self.earlier_round(self.APPROVED, "APPROVED")
                before = copy.deepcopy(self.pr.state)
                result = self.pr.run(trigger, head="b" * 40, at="02:05:00")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.pr.state["reviews"], before["reviews"])
                self.assertEqual(self.pr.state["labels"], before["labels"])

    def test_same_second_events_are_ordered_by_id(self) -> None:
        self.pr.label(self.READY, "01:00:00")
        self.pr.label(self.APPROVED, "01:00:00")
        self.run_job(self.READY)
        self.run_job(self.APPROVED)
        self.assertEqual(self.pr.standing(), ["APPROVED"])

        self.setUp()
        self.pr.label(self.APPROVED, "01:00:00")
        self.pr.review("APPROVED", "01:00:00")
        self.pr.label(self.READY, "01:00:00")
        self.run_job(self.APPROVED)
        self.run_job(self.READY)
        self.assertEqual(self.pr.labels(), {self.READY})
        self.assertEqual(self.pr.standing(), [])

    def test_late_verdict_job_leaves_a_newer_round_alone(self) -> None:
        self.earlier_round(self.APPROVED, "APPROVED")
        self.pr.label(self.READY, "02:00:00")
        self.run_job(self.APPROVED, head="b" * 40)
        self.assertEqual(self.pr.labels(), {self.APPROVED, self.READY})
        self.assertEqual(len(self.pr.state["reviews"]), 1)

    def test_old_verdict_job_cannot_touch_a_newer_verdict(self) -> None:
        for newer in (self.APPROVED, self.CHANGES):
            with self.subTest(newer=newer):
                self.setUp()
                self.earlier_round(self.APPROVED, "APPROVED")
                if newer == self.APPROVED:
                    self.pr.label(self.APPROVED, "01:30:00", removed_by="github-actions[bot]")
                self.pr.label(self.READY, "01:50:00")
                self.pr.label(newer, "02:00:00")
                before = copy.deepcopy(self.pr.state)
                self.run_job(self.APPROVED, head="b" * 40, at="01:00:00")
                self.assertEqual(self.pr.state["reviews"], before["reviews"])
                self.assertEqual(self.pr.state["labels"], before["labels"])

    def test_verdict_for_a_moved_head_leaves_no_approval(self) -> None:
        self.earlier_round(self.APPROVED, "APPROVED")
        self.pr.label(self.APPROVED, "01:30:00", removed_by="github-actions[bot]")
        self.pr.label(self.READY, "02:00:00")
        self.pr.label(self.APPROVED, "02:05:00")
        self.run_job(self.APPROVED, head="b" * 40)
        self.assertEqual(self.pr.labels(), set())
        self.assertEqual(self.pr.standing(), [])

    def test_moved_head_or_removed_verdict_clears_an_older_approval(self) -> None:
        for moved in (True, False):
            for order in ((self.READY, self.CHANGES), (self.CHANGES, self.READY)):
                with self.subTest(moved=moved, order=order):
                    self.setUp()
                    self.earlier_round(self.APPROVED, "APPROVED")
                    self.pr.label(self.READY, "02:00:00")
                    self.pr.label(self.CHANGES, "02:05:00")
                    if not moved:
                        self.pr.label(self.CHANGES, "02:06:00", removed_by="maintainer")
                    for trigger in order:
                        stale = moved and trigger == self.CHANGES
                        self.run_job(trigger, **({"head": "b" * 40} if stale else {}))
                    self.assertEqual(self.pr.labels(), set())
                    self.assertEqual(self.pr.standing(), [])

    def test_removed_verdict_posts_no_review_unless_the_workflow_removed_it(self) -> None:
        for actor, standing in (("maintainer", []), ("github-actions[bot]", ["APPROVED"])):
            with self.subTest(actor=actor):
                self.setUp()
                self.pr.label(self.APPROVED, "01:00:00")
                self.pr.label(self.APPROVED, "01:01:00", removed_by=actor)
                self.run_job(self.APPROVED)
                self.assertEqual(self.pr.standing(), standing)

    def test_unreadable_times_fail_without_changing_the_pull_request(self) -> None:
        for at, event_time in ((None, "01:00:00"), ("01:00:00", "soon")):
            with self.subTest(at=at, event_time=event_time):
                self.setUp()
                self.pr.label(self.APPROVED, at)
                self.assertNotEqual(self.pr.run(self.APPROVED, at=event_time).returncode, 0)
                self.assertEqual(self.pr.standing(), [])
                self.assertEqual(self.pr.labels(), {self.APPROVED})

    def test_verdict_job_stays_minimal_and_runs_no_pull_request_code(self) -> None:
        workflow = load_workflow(VERDICT_WORKFLOW_PATH)
        job = workflow["jobs"]["verdict"]
        self.assertEqual(workflow["permissions"], {})
        self.assertEqual(job["permissions"], {"pull-requests": "write"})
        self.assertEqual([set(step) for step in job["steps"]], [{"name", "env", "run"}])


if __name__ == "__main__":
    unittest.main()
