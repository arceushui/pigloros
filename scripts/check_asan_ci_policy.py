#!/usr/bin/env python3
"""Validate the executable semantics of the required ASan CI gate."""

from __future__ import annotations

import pathlib
import stat
import sys

import yaml

from ci_stage_policy import (
    ASAN_BUILD_IF,
    ASAN_IF,
    ASAN_NEEDS,
    PREFLIGHT_STAGE_NEEDS,
    SafeLoader,
    ci_gate_requires,
)


ROOT = pathlib.Path(__file__).resolve().parent.parent
EXPECTED_SUPPRESSION = (
    "leak:^<bevy_reflect::utility::GenericTypeCell<"
    "bevy_reflect::type_info::TypeInfo>>::get_or_insert_by_type_id::*$\n"
    "leak:^<bevy_reflect::utility::GenericTypeCell<"
    "bevy_reflect::utility::TypePathComponent>>::get_or_insert_by_type_id::*$\n"
).encode()
EXPECTED_SERIAL_LINKER = b"""#!/bin/sh
# ASan plus build-std test binaries have very large links. Cargo compiles the
# ASan archive in parallel; this linker admits only one link at a time.
exec flock "${RUNNER_TEMP:?}/asan-link.lock" cc "$@"
"""
# Pull requests archive and run only the packages ci_change_scope resolved
# (scripts/affected_packages.py); every other event, and a missing output,
# selects the whole workspace.
SCOPED_PACKAGES = (
    "${{ github.event_name == 'pull_request' && "
    "needs.ci_change_scope.outputs.rust_packages || '--workspace' }}"
)
SCOPED_CONFORMANCE = (
    "${{ github.event_name == 'pull_request' && "
    "needs.ci_change_scope.outputs.conformance || 'true' }}"
)
EXPECTED_COMMAND = """set -euo pipefail
test -x "/usr/bin/llvm-symbolizer-18"
archive_file="${RUNNER_TEMP}/asan-archive/asan-${ASAN_SHARD}-tests.tar.zst"
if [[ "${ASAN_SHARD}" != remainder-1 && "${ASAN_SHARD}" != remainder-2 && "${ASAN_SHARD}" != remainder-3 ]]; then
  archive_file="${RUNNER_TEMP}/asan-archive/asan-conformance-tests.tar.zst"
fi
nextest_args=(
  +nightly-2026-07-01 nextest run
  --archive-file "${archive_file}"
  --extract-to "${GITHUB_WORKSPACE}"
  --extract-overwrite
  --workspace-remap "${GITHUB_WORKSPACE}"
  --user-config-file none
  --ignore-default-filter
  --success-output final
  --no-output-indent
  --test-threads 4
)
conformance="${ASAN_CONFORMANCE}"
if [[ "${CARGO_PACKAGES}" != --workspace ]]; then
  nextest_args+=(--no-tests=pass)
fi
run_asan_partition() {
  ASAN_SYMBOLIZER_PATH="/usr/bin/llvm-symbolizer-18" \\
    cargo "${nextest_args[@]}" "$@"
}
run_conformance_partition() {
  if [[ "${conformance}" == true ]]; then
    run_asan_partition "$@"
  else
    printf 'pos-conformance is not in the affected packages; skipped: %s\\n' "$*"
  fi
}
case "${ASAN_SHARD}" in
  bundle-coverage)
    run_conformance_partition \\
      -E 'binary_id(pos-conformance::bundle_contract_coverage_public)'
    ;;
  bundle-public-1)
    run_conformance_partition \\
      -E 'binary_id(pos-conformance::bundle_contract_public)' \\
      --partition slice:1/2 --run-ignored all
    ;;
  bundle-public-2)
    run_conformance_partition \\
      -E 'binary_id(pos-conformance::bundle_contract_public)' \\
      --partition slice:2/2 --run-ignored all
    ;;
  moat-proof)
    run_conformance_partition \\
      -E 'binary_id(pos-conformance::moat_proof_public)'
    ;;
  remainder-1 | remainder-2 | remainder-3)
    run_asan_partition
    ;;
  conformance-remainder)
    run_conformance_partition \\
      -E 'package(pos-conformance) & not (binary_id(pos-conformance::bundle_contract_coverage_public) | binary_id(pos-conformance::bundle_contract_public) | binary_id(pos-conformance::moat_proof_public))'
    ;;
  *)
    printf 'unknown ASan shard: %s\\n' "${ASAN_SHARD}" >&2
    exit 2
    ;;
esac 2>&1 | tee "${RUNNER_TEMP}/asan.log"
python scripts/check_lsan_suppression_report.py "${RUNNER_TEMP}/asan.log"
"""
# Each remainder shard downloads the archive named after it.
ARCHIVE_ARTIFACT = "asan-nextest-archive-${{ matrix.shard }}"
REMAINDER_SHARDS = ("remainder-1", "remainder-2", "remainder-3")
CONFORMANCE_ARCHIVE_ARTIFACT = "asan-conformance-nextest-archive"
EXPECTED_BUILD_COMMAND = """set -euo pipefail
read -ra packages <<<"${CARGO_PACKAGES}"
# The largest key file's tests were about 30% of the shard time at opt-level
# 0. Sealing and opening records is generic code compiled with pos-crypto's
# level, and needs level 3 to stay inside the store's read time limits. Every
# other workspace crate stays unoptimized.
light=()
for crate in std core alloc pos-core pos-resident-keys; do
  light+=(--config "profile.dev.package.${crate}.opt-level=1")
done
light+=(--config "profile.dev.package.pos-crypto.opt-level=3")
archive_remainder() {
  RUSTFLAGS="-Z sanitizer=address" \\
    cargo +nightly-2026-07-01 nextest archive "${light[@]}" "${packages[@]}" --all-features \\
    --locked -Z build-std --target x86_64-unknown-linux-gnu --tests \\
    -E "$2" --archive-file "${RUNNER_TEMP}/asan-$1-tests.tar.zst"
}
# The second filter is the complement of the other two, which share
# no package, so every test outside pos-conformance is in exactly one
# of the three archives.
first='package(pos-core) | package(pos-runtime) | package(pos-sandboxd) | package(pos-store)'
third='package(pos-resident-keys) | package(pos-crypto)'
archive_remainder remainder-1 "${first}"
archive_remainder remainder-2 "not (${first}) & not (${third}) & not package(pos-conformance)"
archive_remainder remainder-3 "${third}"
test -f "${RUNNER_TEMP}/asan-link.lock"
"""
EXPECTED_BUILD_ENV = {
    "RUSTC_BOOTSTRAP": "1",
    "CARGO_BUILD_JOBS": "4",
    "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": (
        "${{ github.workspace }}/scripts/asan/serial-link.sh"
    ),
    "CARGO_INCREMENTAL": "0",
    "CARGO_PROFILE_TEST_DEBUG": "line-tables-only",
    "CARGO_PACKAGES": SCOPED_PACKAGES,
}
EXPECTED_SDK_HEADROOM_STEP = {
    "name": "Reclaim unused SDK headroom",
    "if": "${{ runner.environment == 'github-hosted' && runner.os == 'Linux' }}",
    "run": """set -euo pipefail
printf 'CI SDK headroom before (bytes)\\n'
df -B1 -- / "${GITHUB_WORKSPACE}" "${RUNNER_TEMP}"
printf 'CI SDK headroom before (inodes)\\n'
df -i -- / "${GITHUB_WORKSPACE}" "${RUNNER_TEMP}"
ci_root_device="$(stat -c '%d' -- /)"
for ci_sdk_path in /usr/local/lib/android/sdk /usr/share/dotnet/sdk; do
  if [[ ! -e "${ci_sdk_path}" && ! -L "${ci_sdk_path}" ]]; then
    printf 'CI SDK absent: %s\\n' "${ci_sdk_path}"
    continue
  fi
  printf 'CI SDK candidate: %s\\n' "${ci_sdk_path}"
  test -d "${ci_sdk_path}"
  test ! -L "${ci_sdk_path}"
  test "$(readlink -e -- "${ci_sdk_path}")" = "${ci_sdk_path}"
  ci_sdk_device="$(stat -c '%d' -- "${ci_sdk_path}")"
  printf 'CI SDK device: %s root=%s sdk=%s\\n' "${ci_sdk_path}" "${ci_root_device}" "${ci_sdk_device}"
  test "${ci_sdk_device}" = "${ci_root_device}"
  sudo rm -rf --one-file-system -- "${ci_sdk_path}"
  printf 'CI SDK removed: %s\\n' "${ci_sdk_path}"
done
printf 'CI SDK headroom after (bytes)\\n'
df -B1 -- / "${GITHUB_WORKSPACE}" "${RUNNER_TEMP}"
printf 'CI SDK headroom after (inodes)\\n'
df -i -- / "${GITHUB_WORKSPACE}" "${RUNNER_TEMP}"
""",
}
# The test shards and the ASan jobs need less space than the runner starts with,
# so they delete the SDKs only below this; coverage always deletes them.
SDK_KEEP_FREE_GIB = 70
SDK_KEEP_FREE_CHECK = f"""ci_sdk_keep_free_bytes=$(({SDK_KEEP_FREE_GIB} * 1024 * 1024 * 1024))
ci_root_free_bytes="$(df -B1 --output=avail -- / | tail -n 1 | tr -dc '0-9')"
if (( ci_root_free_bytes >= ci_sdk_keep_free_bytes )); then
  printf 'CI SDKs kept: %s bytes free on /\\n' "${{ci_root_free_bytes}}"
  exit 0
fi
"""
EXPECTED_SDK_HEADROOM_WHEN_SHORT_STEP = {
    **EXPECTED_SDK_HEADROOM_STEP,
    "run": EXPECTED_SDK_HEADROOM_STEP["run"].replace(
        "ci_root_device=", SDK_KEEP_FREE_CHECK + "ci_root_device=", 1
    ),
}
EXPECTED_DISK_REPORT_STEP = {
    "name": "Report free disk space",
    "if": "${{ always() && runner.os == 'Linux' }}",
    "run": 'df -B1 -- / "${GITHUB_WORKSPACE}" "${RUNNER_TEMP}"',
}
EXPECTED_BUILD_JOB = {
    "name": "asan build (nextest archive)",
    # Starts beside the core jobs, once the preflight set passes.
    "needs": PREFLIGHT_STAGE_NEEDS,
    "if": ASAN_BUILD_IF,
    "runs-on": "ubuntu-24.04",
    "timeout-minutes": 60,
    "steps": [
        {"uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"},
        EXPECTED_SDK_HEADROOM_WHEN_SHORT_STEP,
        {"run": "rm -f rust-toolchain.toml"},
        {
            "uses": "dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31",
            "with": {"toolchain": "nightly-2026-07-01", "components": "rust-src"},
        },
        {
            "name": "Install cargo-nextest for the ASan archive",
            "uses": "taiki-e/install-action@073e1fd0bc889c9aee68dbaaa927cde1b5653a83",
            "with": {"tool": "cargo-nextest@0.9.146", "fallback": "none"},
        },
        {
            "name": "cargo nextest archive with ASan",
            "env": EXPECTED_BUILD_ENV,
            "run": EXPECTED_BUILD_COMMAND,
        },
        {
            "name": "cargo nextest archive for conformance shards",
            "id": "conformance-archive",
            "if": "${{ needs.ci_change_scope.outputs.conformance == 'true' }}",
            "env": EXPECTED_BUILD_ENV,
            "run": """set -euo pipefail
read -ra packages <<<"${CARGO_PACKAGES}"
light=()
for crate in std core alloc pos-core pos-resident-keys; do
  light+=(--config "profile.dev.package.${crate}.opt-level=1")
done
light+=(--config "profile.dev.package.pos-crypto.opt-level=3")
RUSTFLAGS="-Z sanitizer=address" \\
  cargo +nightly-2026-07-01 nextest archive "${light[@]}" "${packages[@]}" --all-features \\
  --locked -Z build-std --target x86_64-unknown-linux-gnu --tests \\
  -E 'package(pos-conformance)' \\
  --archive-file "${RUNNER_TEMP}/asan-conformance-tests.tar.zst"
""",
        },
        *(
            {
                "name": f"Upload ASan {shard} archive",
                "uses": "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
                "with": {
                    "name": f"asan-nextest-archive-{shard}",
                    "path": f"${{{{ runner.temp }}}}/asan-{shard}-tests.tar.zst",
                    "retention-days": 3,
                    "if-no-files-found": "error",
                    "overwrite": True,
                    "compression-level": 0,
                },
            }
            for shard in REMAINDER_SHARDS
        ),
        {
            "name": "Upload conformance ASan test archive",
            "if": "${{ steps.conformance-archive.outcome == 'success' }}",
            "uses": "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
            "with": {
                "name": CONFORMANCE_ARCHIVE_ARTIFACT,
                "path": "${{ runner.temp }}/asan-conformance-tests.tar.zst",
                "retention-days": 3,
                "if-no-files-found": "ignore",
                "overwrite": True,
                "compression-level": 0,
            },
        },
        EXPECTED_DISK_REPORT_STEP,
    ],
}
EXPECTED_WORKFLOW_ENV = {
    "RUSTUP_AUTO_INSTALL": "0",
    "CARGO_TERM_COLOR": "always",
    "RUSTFLAGS": "-D warnings",
}
EXPECTED_STEP_ENV = {
    "ASAN_SHARD": "${{ matrix.shard }}",
    "ASAN_OPTIONS": "detect_leaks=1:detect_odr_violation=0",
    "LSAN_OPTIONS": (
        "suppressions=${{ github.workspace }}/scripts/asan/bevy-reflect.lsan:"
        "print_suppressions=1"
    ),
    "CARGO_PACKAGES": SCOPED_PACKAGES,
    "ASAN_CONFORMANCE": SCOPED_CONFORMANCE,
}
# The shards start once asan-build passes, whatever the core and standard jobs
# report; ci-gate requires every result.
EXPECTED_SCOPE_JOB = ASAN_NEEDS
EXPECTED_SCOPE_IF = ASAN_IF
EXPECTED_JOB_KEYS = {
    "name",
    "needs",
    "if",
    "runs-on",
    "timeout-minutes",
    "strategy",
    "steps",
}
EXPECTED_STRATEGY = {
    "fail-fast": False,
    "max-parallel": 5,
    "matrix": {
        "shard": [
            "remainder-1",
            "remainder-2",
            "remainder-3",
            "conformance-remainder",
            "bundle-coverage",
            "bundle-public-1",
            "bundle-public-2",
            "moat-proof",
        ]
    },
}
CHROME_ENV = {"CHROME_PATH": "${{ steps.setup-chrome.outputs.chrome-path }}"}
EXPECTED_SETUP_STEPS = [
    {
        "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "with": {"persist-credentials": False},
    },
    EXPECTED_SDK_HEADROOM_WHEN_SHORT_STEP,
    {"run": "rm -f rust-toolchain.toml"},
    {
        "uses": "dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31",
        "with": {"toolchain": "nightly-2026-07-01"},
    },
    {
        "name": "Install cargo-nextest for partitioned ASan tests",
        "uses": "taiki-e/install-action@073e1fd0bc889c9aee68dbaaa927cde1b5653a83",
        "with": {"tool": "cargo-nextest@0.9.146", "fallback": "none"},
    },
    {
        "name": "Verify ASan symbolizer",
        "run": """symbolizer="/usr/bin/llvm-symbolizer-18"
test -x "${symbolizer}"
symbolizer_version="$("${symbolizer}" --version)"
grep -Fqx "Ubuntu LLVM version 18.1.3" <<<"${symbolizer_version}"
""",
    },
    # One retry of the ~10 GB download: the first attempt may fail at the
    # artifact store, the retry runs only then on a cleared directory, and
    # the retry itself fails the shard.
    {
        "name": "Download ASan test archive",
        "id": "download-asan-archive",
        "if": (
            "${{ matrix.shard == 'remainder-1' || matrix.shard == 'remainder-2' "
            "|| matrix.shard == 'remainder-3' }}"
        ),
        "continue-on-error": True,
        "uses": "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
        "with": {"name": ARCHIVE_ARTIFACT, "path": "${{ runner.temp }}/asan-archive"},
    },
    {
        "name": "Clear the failed ASan archive download",
        "if": "steps.download-asan-archive.outcome == 'failure'",
        "run": 'rm -rf -- "${RUNNER_TEMP}/asan-archive"',
    },
    {
        "name": "Retry ASan test archive download",
        "if": "steps.download-asan-archive.outcome == 'failure'",
        "uses": "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
        "with": {"name": ARCHIVE_ARTIFACT, "path": "${{ runner.temp }}/asan-archive"},
    },
    {
        "name": "Download conformance ASan test archive",
        "id": "download-conformance-archive",
        "if": (
            "${{ matrix.shard != 'remainder-1' && matrix.shard != 'remainder-2' "
            "&& matrix.shard != 'remainder-3' "
            "&& needs.ci_change_scope.outputs.conformance == 'true' }}"
        ),
        "continue-on-error": True,
        "uses": "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
        "with": {"name": CONFORMANCE_ARCHIVE_ARTIFACT, "path": "${{ runner.temp }}/asan-archive"},
    },
    {
        "name": "Clear the failed conformance archive download",
        "if": "steps.download-conformance-archive.outcome == 'failure'",
        "run": 'rm -rf -- "${RUNNER_TEMP}/asan-archive"',
    },
    {
        "name": "Retry conformance ASan test archive download",
        "if": "steps.download-conformance-archive.outcome == 'failure'",
        "uses": "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
        "with": {"name": CONFORMANCE_ARCHIVE_ARTIFACT, "path": "${{ runner.temp }}/asan-archive"},
    },
    # Only remainder-2 runs the web client browser test, with the pinned Chrome.
    {
        "name": "Install the pinned Chrome of the web client browser test",
        "id": "setup-chrome",
        "if": "matrix.shard == 'remainder-2'",
        "uses": "browser-actions/setup-chrome@48ad923757ca74d66703209fe939badbdf80f2f4",
        "with": {"chrome-version": "151.0.7922.47"},
    },
    {
        "name": "Name the pinned Chrome",
        "if": "matrix.shard == 'remainder-2'",
        "env": CHROME_ENV,
        "run": "test -x \"${CHROME_PATH}\" && printf 'CHROME_PATH=%s\\n' \"${CHROME_PATH}\" >>\"${GITHUB_ENV}\"",
    },
]
SETUP_STEP_COUNT = len(EXPECTED_SETUP_STEPS)
EXPECTED_NEGATIVE_CONTROL_STEP = {
    "name": "Prove unrelated leaks still fail LSan",
    "env": {
        "ASAN_OPTIONS": "detect_leaks=1:detect_odr_violation=0",
        "LSAN_OPTIONS": (
            "suppressions=${{ github.workspace }}/scripts/asan/bevy-reflect.lsan:"
            "print_suppressions=1"
        ),
    },
    "run": """set -euo pipefail
binary="${RUNNER_TEMP}/asan-intentional-leak"
log="${RUNNER_TEMP}/asan-intentional-leak.log"
trap 'rm -f "${binary}" "${log}"' EXIT
rustc +nightly-2026-07-01 -Z sanitizer=address -C debuginfo=1 \\
  --target x86_64-unknown-linux-gnu \\
  scripts/asan/intentional-leak.rs -o "${binary}"
set +e
ASAN_SYMBOLIZER_PATH="/usr/bin/llvm-symbolizer-18" \\
  "${binary}" 2>&1 | tee "${log}"
status=${PIPESTATUS[0]}
set -e
test "${status}" -ne 0
grep -Fqx "SUMMARY: AddressSanitizer: 1234 byte(s) leaked in 1 allocation(s)." "${log}"
! grep -F "Suppressions used:" "${log}"
! grep -F "bevy_reflect::utility::GenericTypeCell" "${log}"
""",
}


class PolicyError(RuntimeError):
    """The workflow does not provide the required non-waived ASan gate."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise PolicyError(message)


def check_suppression_file(suppression_path: pathlib.Path) -> None:
    require(
        suppression_path.read_bytes() == EXPECTED_SUPPRESSION,
        "LSan suppression file must contain exactly the two approved anchored lines",
    )


def check_serial_linker(linker_path: pathlib.Path) -> None:
    require(
        linker_path.read_bytes() == EXPECTED_SERIAL_LINKER,
        "ASan linker wrapper must serialize every link through one lock",
    )
    require(
        stat.S_IMODE(linker_path.stat().st_mode) & 0o111 == 0o111,
        "ASan linker wrapper must be executable",
    )


def check_repository_nextest_configuration(workspace_root: pathlib.Path) -> None:
    repository_config = workspace_root / ".config" / "nextest.toml"
    require(
        not repository_config.exists(),
        "ASan nextest runs require no repository configuration",
    )


def check_workflow(
    workflow_path: pathlib.Path, workspace_root: pathlib.Path | None = None
) -> None:
    check_suppression_file(ROOT / "scripts" / "asan" / "bevy-reflect.lsan")
    check_serial_linker(ROOT / "scripts" / "asan" / "serial-link.sh")
    check_repository_nextest_configuration(workspace_root or ROOT)
    with workflow_path.open(encoding="utf-8") as stream:
        workflow = yaml.load(stream, Loader=SafeLoader)

    require(isinstance(workflow, dict), "workflow root must be a mapping")
    require("defaults" not in workflow, "workflow-level shell defaults are not allowed")
    require(
        workflow.get("env") == EXPECTED_WORKFLOW_ENV,
        "workflow environment changed and could alter ASan execution",
    )

    jobs = workflow.get("jobs")
    require(isinstance(jobs, dict), "workflow jobs must be a mapping")
    build = jobs.get("asan-build")
    require(isinstance(build, dict), "missing ASan archive build job")
    require(
        build == EXPECTED_BUILD_JOB,
        "ASan archive build job must match the exact trusted job",
    )
    job = jobs.get("asan")
    require(isinstance(job, dict), "missing ASan shard job")
    require(set(job) == EXPECTED_JOB_KEYS, "ASan shard graph or metadata changed")
    require(job.get("needs") == EXPECTED_SCOPE_JOB, "ASan scope prerequisite changed")
    require(job.get("if") == EXPECTED_SCOPE_IF, "ASan scope condition changed")
    require(
        job.get("name") == "asan shard (${{ matrix.shard }})",
        "ASan shard check name changed",
    )
    require(job.get("runs-on") == "ubuntu-24.04", "ASan runner changed")
    require(job.get("timeout-minutes") == 60, "ASan timeout changed")
    require(
        job.get("strategy") == EXPECTED_STRATEGY,
        "ASan shard matrix must contain the exact complete partition",
    )
    require("continue-on-error" not in job, "ASan job must fail the workflow")
    require("defaults" not in job, "ASan job must use the standard failing shell")
    require("env" not in job, "ASan job-level environment is not allowed")

    steps = job.get("steps")
    require(isinstance(steps, list), "ASan job steps must be a list")
    require(
        len(steps) == SETUP_STEP_COUNT + 3,
        "ASan job must contain the exact trusted step sequence",
    )
    require(
        steps[:SETUP_STEP_COUNT] == EXPECTED_SETUP_STEPS,
        "ASan setup steps must match the exact pinned trusted sequence",
    )
    require(
        steps[SETUP_STEP_COUNT] == EXPECTED_NEGATIVE_CONTROL_STEP,
        "ASan negative control must match the exact trusted step",
    )
    test_steps = [
        step
        for step in steps
        if isinstance(step, dict) and step.get("name") == "cargo test with ASan"
    ]
    require(len(test_steps) == 1, "ASan job must contain exactly one named test step")
    step = test_steps[0]
    require(step is steps[-2], "ASan test must be the last step before the disk report")
    require(
        steps[-1] == EXPECTED_DISK_REPORT_STEP,
        "ASan job must end with the exact free disk report",
    )
    require(
        set(step) == {"name", "env", "run"},
        "ASan test step must contain exactly name, env, and run",
    )
    require("if" not in step, "ASan test step must be unconditional")
    require("continue-on-error" not in step, "ASan test step must fail the workflow")
    require("shell" not in step, "ASan test step must use the standard failing shell")

    env = step.get("env")
    require(
        env == EXPECTED_STEP_ENV,
        "ASan test environment must match the exact allowlist",
    )

    command = step.get("run")
    require(isinstance(command, str), "ASan test step must have a run command")
    require(command == EXPECTED_COMMAND, "ASan test command changed")

    for name in ("asan-build", "asan"):
        require(
            ci_gate_requires(jobs, name),
            "ci-gate must fail unless the ASan build and every shard succeed",
        )


def main() -> int:
    workflow = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / ".github/workflows/ci.yml"
    try:
        check_workflow(workflow, ROOT)
    except (OSError, yaml.YAMLError, PolicyError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print("==> ASan CI policy OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
