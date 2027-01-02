#!/usr/bin/env python3
"""Adversarial tests for the ASan GitHub Actions policy checker."""

from __future__ import annotations

import copy
import importlib.util
import os
import pathlib
import re
import subprocess
import tempfile
import tomllib
import unittest

import yaml

from ci_stage_policy import SafeDumper, SafeLoader


ROOT = pathlib.Path(__file__).resolve().parent.parent
CHECKER_PATH = ROOT / "scripts" / "check_asan_ci_policy.py"
SUPPRESSION_PATH = ROOT / "scripts" / "asan" / "bevy-reflect.lsan"
SERIAL_LINKER_PATH = ROOT / "scripts" / "asan" / "serial-link.sh"
NEGATIVE_CONTROL_PATH = ROOT / "scripts" / "asan" / "intentional-leak.rs"
EXPECTED_SUPPRESSION = (
    "leak:^<bevy_reflect::utility::GenericTypeCell<"
    "bevy_reflect::type_info::TypeInfo>>::get_or_insert_by_type_id::*$\n"
    "leak:^<bevy_reflect::utility::GenericTypeCell<"
    "bevy_reflect::utility::TypePathComponent>>::get_or_insert_by_type_id::*$\n"
)
SPEC = importlib.util.spec_from_file_location("check_asan_ci_policy", CHECKER_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load {CHECKER_PATH}")
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


class AsanCiPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        with (ROOT / ".github" / "workflows" / "ci.yml").open(encoding="utf-8") as stream:
            self.workflow = yaml.load(stream, Loader=SafeLoader)

    def assert_rejected(self, mutate) -> None:
        workflow = copy.deepcopy(self.workflow)
        mutate(workflow)
        with tempfile.TemporaryDirectory() as directory:
            fixture = pathlib.Path(directory) / "ci.yml"
            with fixture.open("w", encoding="utf-8") as stream:
                yaml.dump(workflow, stream, Dumper=SafeDumper, sort_keys=False)
            with self.assertRaises(CHECKER.PolicyError):
                CHECKER.check_workflow(fixture)

    def assert_headroom_rejected(self, mutate) -> None:
        for job_name in ("asan-build", "asan"):
            with self.subTest(job=job_name):

                def change(workflow: dict) -> None:
                    steps = workflow["jobs"][job_name]["steps"]
                    step = self.headroom_step(workflow, job_name)
                    index = steps.index(step)
                    # Keep a malformed consumer independent of YAML aliases.
                    steps[index] = copy.deepcopy(step)
                    mutate(steps[index])

                self.assert_rejected(change)

    def test_repository_workflow_passes(self) -> None:
        CHECKER.check_workflow(ROOT / ".github" / "workflows" / "ci.yml")

    def test_archive_producer_reclaims_sdk_headroom_before_build(self) -> None:
        steps = self.workflow["jobs"]["asan-build"]["steps"]
        self.assertEqual(steps[1], CHECKER.EXPECTED_SDK_HEADROOM_WHEN_SHORT_STEP)

    def test_sdk_headroom_shell_parses_without_execution(self) -> None:
        result = subprocess.run(
            ["bash", "-n"],
            input=self.headroom_step(self.workflow)["run"],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_sdk_headroom_rejects_widened_paths_and_required_tools(self) -> None:
        for path in (
            "/usr/local/lib/android",
            "/usr/share/dotnet",
            "/usr/share/dotnet/shared",
            "/usr/share/dotnet/host",
            "/usr/lib/llvm-18",
            '"${HOME}/.rustup"',
            '"${HOME}/.cargo"',
            "/var/lib/docker",
            '"${RUNNER_TEMP}"',
            '"${GITHUB_WORKSPACE}"',
            "/home/runner/actions-runner",
        ):
            with self.subTest(path=path):

                def widen_allowlist(step: dict) -> None:
                    step["run"] = step["run"].replace(
                        "/usr/share/dotnet/sdk; do", f"{path}; do"
                    )

                self.assert_headroom_rejected(widen_allowlist)

        def add_sdk_parent(step: dict) -> None:
            step["run"] = step["run"].replace(
                "/usr/share/dotnet/sdk; do",
                "/usr/share/dotnet/sdk /usr/share/dotnet; do",
            )

        self.assert_headroom_rejected(add_sdk_parent)

    def test_sdk_headroom_rejects_a_changed_free_space_threshold(self) -> None:
        gib = CHECKER.SDK_KEEP_FREE_GIB
        for label, old, new in (
            ("removed", CHECKER.SDK_KEEP_FREE_CHECK, ""),
            ("raised", f"$(({gib} * ", f"$(({gib + 1} * "),
            ("lowered", f"$(({gib} * ", f"$(({gib - 1} * "),
        ):
            with self.subTest(edit=label):
                self.assertIn(old, self.headroom_step(self.workflow)["run"])

                def change_threshold(step: dict) -> None:
                    step["run"] = step["run"].replace(old, new)

                self.assert_headroom_rejected(change_threshold)

    def test_rejects_missing_or_changed_disk_report(self) -> None:
        for job_name in ("asan-build", "asan"):
            for label, mutate in (
                ("removed", lambda steps: steps.pop()),
                ("conditional", lambda steps: steps.__setitem__(
                    -1, {**steps[-1], "if": "${{ success() }}"}
                )),
            ):
                with self.subTest(job=job_name, edit=label):
                    self.assert_rejected(
                        lambda w: mutate(w["jobs"][job_name]["steps"])
                    )

    def test_sdk_headroom_requires_all_capacity_receipts(self) -> None:
        for phase in ("before", "after"):
            for kind, command in (("bytes", "df -B1"), ("inodes", "df -i")):
                with self.subTest(phase=phase, kind=kind):
                    receipt = (
                        f"printf 'CI SDK headroom {phase} ({kind})\\n'\n"
                        f'{command} -- / "${{GITHUB_WORKSPACE}}" "${{RUNNER_TEMP}}"\n'
                    )
                    self.assertIn(receipt, self.headroom_step(self.workflow)["run"])

                    def remove_receipt(step: dict) -> None:
                        step["run"] = step["run"].replace(receipt, "")

                    self.assert_headroom_rejected(remove_receipt)

    def test_sdk_headroom_requires_guards_and_sdk_receipts(self) -> None:
        protected_lines = (
            "set -euo pipefail\n",
            '  if [[ ! -e "${ci_sdk_path}" && ! -L "${ci_sdk_path}" ]]; then\n',
            '    printf \'CI SDK absent: %s\\n\' "${ci_sdk_path}"\n',
            '  test -d "${ci_sdk_path}"\n',
            '  test ! -L "${ci_sdk_path}"\n',
            '  test "$(readlink -e -- "${ci_sdk_path}")" = "${ci_sdk_path}"\n',
            '  test "${ci_sdk_device}" = "${ci_root_device}"\n',
            '  printf \'CI SDK removed: %s\\n\' "${ci_sdk_path}"\n',
        )
        for line in protected_lines:
            with self.subTest(line=line):
                self.assertIn(line, self.headroom_step(self.workflow)["run"])

                def remove_guard(step: dict) -> None:
                    step["run"] = step["run"].replace(line, "")

                self.assert_headroom_rejected(remove_guard)

        def cross_filesystems(step: dict) -> None:
            step["run"] = step["run"].replace("--one-file-system ", "")

        self.assert_headroom_rejected(cross_filesystems)

    def test_sdk_headroom_requires_hosted_linux_guard(self) -> None:
        for guard in (
            False,
            "${{ runner.os == 'Linux' }}",
            "${{ runner.environment == 'github-hosted' }}",
        ):
            with self.subTest(guard=guard):
                self.assert_headroom_rejected(
                    lambda step: step.update({"if": guard})
                )
        self.assert_headroom_rejected(lambda step: step.pop("if"))

    def test_sdk_headroom_requires_trusted_early_failing_setup(self) -> None:
        for job_name in ("asan-build", "asan"):
            for change in ("missing", "duplicate", "before-checkout", "after-build"):
                with self.subTest(job=job_name, change=change):

                    def change_setup(workflow: dict) -> None:
                        steps = workflow["jobs"][job_name]["steps"]
                        step = self.headroom_step(workflow, job_name)
                        steps.remove(step)
                        if change == "duplicate":
                            steps[1:1] = [step, copy.deepcopy(step)]
                        elif change == "before-checkout":
                            steps.insert(0, step)
                        elif change == "after-build":
                            steps.append(step)

                    self.assert_rejected(change_setup)
        for extra in (
            {"continue-on-error": True},
            {"shell": "bash {0}"},
            {"env": {"GITHUB_WORKSPACE": "/"}},
        ):
            with self.subTest(extra=extra):
                self.assert_headroom_rejected(
                    lambda step: step.update(extra)
                )

    def test_rejects_repository_nextest_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workspace_root = pathlib.Path(directory)
            config_directory = workspace_root / ".config"
            config_directory.mkdir()
            (config_directory / "nextest.toml").write_text(
                '[profile.default]\ndefault-filter = "none()"\n', encoding="utf-8"
            )
            with self.assertRaisesRegex(
                CHECKER.PolicyError, "no repository configuration"
            ):
                CHECKER.check_workflow(
                    ROOT / ".github" / "workflows" / "ci.yml", workspace_root
                )

    def test_repository_has_only_the_two_approved_suppressions(self) -> None:
        CHECKER.check_suppression_file(SUPPRESSION_PATH)

    def test_policy_checker_rejects_changed_suppression_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            suppression = pathlib.Path(directory) / "bevy-reflect.lsan"
            suppression.write_text(
                EXPECTED_SUPPRESSION + "leak:GenericTypeCell*\n", encoding="utf-8"
            )
            with self.assertRaises(CHECKER.PolicyError):
                CHECKER.check_suppression_file(suppression)

    def test_repository_has_the_intentional_leak_fixture(self) -> None:
        self.assertEqual(
            NEGATIVE_CONTROL_PATH.read_text(encoding="utf-8"),
            "fn main() {\n"
            "    let leaked = Box::leak(Box::new([0_u8; 1_234]));\n"
            "    std::hint::black_box(leaked);\n"
            "}\n",
        )

    def test_requires_leak_detection_and_suppression_reporting(self) -> None:
        self.assert_rejected(
            lambda workflow: self.asan_step(workflow)["env"].pop("LSAN_OPTIONS")
        )

    def test_requires_exact_suppression_path(self) -> None:
        def change_suppression_path(workflow: dict) -> None:
            env = self.asan_step(workflow)["env"]
            env["LSAN_OPTIONS"] = env["LSAN_OPTIONS"].replace(
                "scripts/asan/bevy-reflect.lsan",
                "scripts/asan/other.lsan",
            )

        self.assert_rejected(change_suppression_path)

    def test_requires_canonical_suppression_report_validation(self) -> None:
        def remove_report_validation(workflow: dict) -> None:
            step = self.asan_step(workflow)
            step["run"] = step["run"].replace(
                'python scripts/check_lsan_suppression_report.py "${RUNNER_TEMP}/asan.log"',
                "true",
            )

        self.assert_rejected(remove_report_validation)

    def test_canonical_step_requires_pipefail(self) -> None:
        def remove_pipefail(workflow: dict) -> None:
            step = self.asan_step(workflow)
            step["run"] = step["run"].replace("set -euo pipefail\n", "")

        self.assert_rejected(remove_pipefail)

    def test_requires_intentional_leak_negative_control(self) -> None:
        def remove_negative_control(workflow: dict) -> None:
            steps = workflow["jobs"]["asan"]["steps"]
            steps.remove(self.negative_control_step(workflow))

        self.assert_rejected(remove_negative_control)

    def test_negative_control_must_use_the_same_lsan_options(self) -> None:
        self.assert_rejected(
            lambda workflow: self.negative_control_step(workflow)["env"].update(
                {"LSAN_OPTIONS": "print_suppressions=1"}
            )
        )

    def test_negative_control_must_require_nonzero_exit(self) -> None:
        def remove_failure_assertion(workflow: dict) -> None:
            step = self.negative_control_step(workflow)
            step["run"] = step["run"].replace(
                'test "${status}" -ne 0',
                "true",
            )

        self.assert_rejected(remove_failure_assertion)

    def test_negative_control_must_require_exact_leak_summary(self) -> None:
        def weaken_summary(workflow: dict) -> None:
            step = self.negative_control_step(workflow)
            step["run"] = step["run"].replace(
                'grep -Fqx "SUMMARY: AddressSanitizer: 1234 byte(s) leaked in 1 allocation(s)."',
                'grep -F "AddressSanitizer"',
            )

        self.assert_rejected(weaken_summary)

    def test_negative_control_must_reject_bevy_suppression_match(self) -> None:
        def remove_match_assertion(workflow: dict) -> None:
            step = self.negative_control_step(workflow)
            step["run"] = step["run"].replace(
                '! grep -F "bevy_reflect::utility::GenericTypeCell" "${log}"\n',
                "",
            )

        self.assert_rejected(remove_match_assertion)

    def test_rejects_unbounded_build_concurrency(self) -> None:
        self.assert_rejected(
            lambda workflow: self.build_step(workflow)["env"].pop("CARGO_BUILD_JOBS")
        )

    def test_rejects_missing_serial_linker(self) -> None:
        self.assert_rejected(
            lambda workflow: self.build_step(workflow)["env"].pop(
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"
            )
        )

    def test_rejects_rustflags_linker_override(self) -> None:
        def override_linker(workflow: dict) -> None:
            step = self.build_step(workflow)
            step["run"] = step["run"].replace(
                '-Z sanitizer=address"', '-Z sanitizer=address -C linker=cc"'
            )

        self.assert_rejected(override_linker)

    def test_requires_runtime_proof_of_serial_linking(self) -> None:
        def drop_lock_assertion(workflow: dict) -> None:
            step = self.build_step(workflow)
            step["run"] = step["run"].replace(
                'test -f "${RUNNER_TEMP}/asan-link.lock"\n', ""
            )

        self.assert_rejected(drop_lock_assertion)

    def test_repository_serial_linker_passes(self) -> None:
        CHECKER.check_serial_linker(SERIAL_LINKER_PATH)

    def test_rejects_unserialized_linker_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            linker = pathlib.Path(directory) / "serial-link.sh"
            linker.write_text('#!/bin/sh\nexec cc "$@"\n', encoding="utf-8")
            linker.chmod(0o755)
            with self.assertRaises(CHECKER.PolicyError):
                CHECKER.check_serial_linker(linker)

    def test_rejects_non_executable_linker_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            linker = pathlib.Path(directory) / "serial-link.sh"
            linker.write_bytes(SERIAL_LINKER_PATH.read_bytes())
            linker.chmod(0o644)
            with self.assertRaises(CHECKER.PolicyError):
                CHECKER.check_serial_linker(linker)

    def test_requires_bounded_test_concurrency(self) -> None:
        def remove_test_threads(workflow: dict) -> None:
            step = self.asan_step(workflow)
            self.assertIn("  --test-threads 4\n", step["run"])
            step["run"] = step["run"].replace("  --test-threads 4\n", "")

        self.assert_rejected(remove_test_threads)

    def test_archive_build_rejects_changed_job_metadata(self) -> None:
        changes = {
            "needs": ["ci_change_scope"],
            "if": "${{ always() }}",
            "runs-on": "ubuntu-latest",
            "timeout-minutes": 120,
        }
        for key, value in changes.items():
            with self.subTest(key=key):
                self.assert_rejected(
                    lambda workflow, key=key, value=value: workflow["jobs"][
                        "asan-build"
                    ].update({key: value})
                )

    def test_archive_build_rejects_changed_setup(self) -> None:
        def nextest_step(workflow: dict) -> dict:
            return next(
                step
                for step in workflow["jobs"]["asan-build"]["steps"]
                if "install-action" in step.get("uses", "")
            )

        mutations = {
            "floating nextest": lambda w: nextest_step(w)["with"].update(
                {"tool": "cargo-nextest"}
            ),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                self.assert_rejected(mutate)

    def test_shards_reject_compilation_setup(self) -> None:
        def add_rust_cache(workflow: dict) -> None:
            workflow["jobs"]["asan"]["steps"].insert(
                3,
                {
                    "uses": "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0",
                    "with": {"shared-key": "asan-nightly-2026-07-01"},
                },
            )

        def add_rust_src(workflow: dict) -> None:
            workflow["jobs"]["asan"]["steps"][3]["with"]["components"] = "rust-src"

        def move_download(workflow: dict) -> None:
            workflow["jobs"]["asan"]["steps"][6]["with"]["path"] = "asan-archive"

        for mutate in (add_rust_cache, add_rust_src, move_download):
            with self.subTest(mutation=mutate.__name__):
                self.assert_rejected(mutate)

    def test_requires_archive_build_job(self) -> None:
        self.assert_rejected(lambda workflow: workflow["jobs"].pop("asan-build"))

    def test_shards_require_archive_build_dependency(self) -> None:
        self.assert_rejected(
            lambda workflow: workflow["jobs"]["asan"]["needs"].remove("asan-build")
        )

    def test_shards_require_archive_build_success(self) -> None:
        def drop_build_condition(workflow: dict) -> None:
            job = workflow["jobs"]["asan"]
            job["if"] = job["if"].replace(
                "needs.asan-build.result == 'success' && ", ""
            )

        self.assert_rejected(drop_build_condition)

    def test_archive_build_must_wait_for_exactly_the_preflight_set(self) -> None:
        self.assert_rejected(
            lambda workflow: workflow["jobs"]["asan-build"].update(
                {"needs": ["ci_change_scope"]}
            )
        )
        self.assert_rejected(
            lambda workflow: workflow["jobs"]["asan-build"].update(
                {"needs": [*workflow["jobs"]["asan-build"]["needs"], "coverage"]}
            )
        )
        for dropped in ("source-policies", "third-party-notices", "trunk-pr"):
            with self.subTest(dropped=dropped):
                self.assert_rejected(
                    lambda workflow, dropped=dropped: workflow["jobs"]["asan-build"].update(
                        {"needs": [need for need in workflow["jobs"]["asan-build"]["needs"]
                                   if need != dropped]}
                    )
                )

    def test_archive_build_must_require_the_preflight_pass_rule_and_skip_drafts(self) -> None:
        for check in (
            "needs.source-policies.result == 'success' && ",
            "needs.ci_change_scope.result == 'success' && ",
            "needs.ci_change_scope.outputs.tested != 'true' && ",
            "github.event.pull_request.draft && ",
            " && !startsWith(github.head_ref, 'trunk-merge/')",
        ):
            def drop_condition(workflow: dict, check: str = check) -> None:
                job = workflow["jobs"]["asan-build"]
                self.assertIn(check, job["if"])
                job["if"] = job["if"].replace(check, "", 1)

            with self.subTest(check=check):
                self.assert_rejected(drop_condition)

    def test_shards_must_wait_for_the_preflight_set_and_archive_build(self) -> None:
        for dropped in ("source-policies", "asan-build", "trunk-pr"):
            with self.subTest(dropped=dropped):
                self.assert_rejected(
                    lambda workflow, dropped=dropped: workflow["jobs"]["asan"].update(
                        {"needs": [need for need in workflow["jobs"]["asan"]["needs"]
                                   if need != dropped]}
                    )
                )
        self.assert_rejected(
            lambda workflow: workflow["jobs"]["asan"].update(
                {"needs": [*workflow["jobs"]["asan"]["needs"], "coverage"]}
            )
        )
        self.assert_rejected(
            lambda workflow: workflow["jobs"]["asan"].update(
                {"needs": ["ci_change_scope", "asan-build"]}
            )
        )
        self.assert_rejected(
            lambda workflow: workflow["jobs"]["asan"].update(
                {"if": workflow["jobs"]["asan"]["if"].replace(
                    "needs.asan-build.result == 'success' && ", "")}
            )
        )

    def test_archive_build_requires_instrumented_complete_scope(self) -> None:
        for fragment in (
            'RUSTFLAGS="-Z sanitizer=address" \\\n  ',
            " -Z build-std",
            " --all-features",
            " --tests",
            ' "${packages[@]}"',
        ):
            with self.subTest(fragment=fragment):
                def weaken_build(workflow: dict, removed: str = fragment) -> None:
                    step = self.build_step(workflow)
                    step["run"] = step["run"].replace(removed, "", 1)

                self.assert_rejected(weaken_build)

    def test_archive_builds_reject_another_optimization_scope(self) -> None:
        names = ("cargo nextest archive with ASan", "cargo nextest archive for conformance shards")
        for name in names:
            for kept, changed in (
                ("opt-level=1", "opt-level=3"),
                ("pos-crypto.opt-level=3", "pos-crypto.opt-level=1"),
                ("in std core", "in std pos-sandboxd core"),
                ('package.${crate}.opt-level', "opt-level"),
                ('"${light[@]}" ', ""),
            ):
                with self.subTest(step=name, changed=changed):
                    def change_scope(
                        workflow: dict, name: str = name, kept: str = kept, changed: str = changed
                    ) -> None:
                        (step,) = [
                            step
                            for step in workflow["jobs"]["asan-build"]["steps"]
                            if step.get("name") == name
                        ]
                        self.assertIn(kept, step["run"])
                        step["run"] = step["run"].replace(kept, changed)

                    self.assert_rejected(change_scope)

    def test_archive_build_rejects_extra_environment(self) -> None:
        self.assert_rejected(
            lambda workflow: self.build_step(workflow)["env"].update(
                {"RUSTFLAGS": "-C opt-level=0"}
            )
        )

    def test_archive_build_rejects_continue_on_error(self) -> None:
        self.assert_rejected(
            lambda workflow: workflow["jobs"]["asan-build"].update(
                {"continue-on-error": True}
            )
        )

    def test_archive_build_rejects_github_env_injection(self) -> None:
        def inject_step(workflow: dict) -> None:
            workflow["jobs"]["asan-build"]["steps"].insert(
                -2,
                {
                    "name": "drop instrumentation",
                    "run": "echo 'RUSTFLAGS=' >> \"$GITHUB_ENV\"",
                },
            )

        self.assert_rejected(inject_step)

    def test_rejects_archive_artifact_name_mismatch(self) -> None:
        def rename_download(workflow: dict) -> None:
            download = next(
                step
                for step in workflow["jobs"]["asan"]["steps"]
                if step.get("name") == "Download ASan test archive"
            )
            download["with"]["name"] = "asan-nextest-archive-other"

        self.assert_rejected(rename_download)

    def archive_download_steps(self, workflow: dict) -> list[dict]:
        names = ("Download ASan test archive", "Retry ASan test archive download")
        steps = workflow["jobs"]["asan"]["steps"]
        return [next(step for step in steps if step.get("name") == name) for name in names]

    def test_rejects_archive_download_retry_that_cannot_fail(self) -> None:
        def ignore_retry(workflow: dict) -> None:
            self.archive_download_steps(workflow)[1]["continue-on-error"] = True

        self.assert_rejected(ignore_retry)

    def test_rejects_dropped_archive_download_retry(self) -> None:
        def drop_retry(workflow: dict) -> None:
            steps = workflow["jobs"]["asan"]["steps"]
            steps.remove(self.archive_download_steps(workflow)[1])

        self.assert_rejected(drop_retry)

    def test_rejects_unconditional_archive_clear(self) -> None:
        def always_clear(workflow: dict) -> None:
            clear = next(
                step
                for step in workflow["jobs"]["asan"]["steps"]
                if step.get("name") == "Clear the failed ASan archive download"
            )
            del clear["if"]

        self.assert_rejected(always_clear)

    def test_rejects_ignored_missing_archive_upload(self) -> None:
        def ignore_missing_archive(workflow: dict) -> None:
            upload = next(
                step for step in workflow["jobs"]["asan-build"]["steps"]
                if step.get("name") == "Upload ASan remainder-1 archive"
            )
            upload["with"]["if-no-files-found"] = "ignore"

        self.assert_rejected(ignore_missing_archive)

    def test_requires_exact_archive_retention(self) -> None:
        def shorten_retention(workflow: dict) -> None:
            upload = next(
                step for step in workflow["jobs"]["asan-build"]["steps"]
                if step.get("name") == "Upload ASan remainder-1 archive"
            )
            upload["with"]["retention-days"] = 1

        self.assert_rejected(shorten_retention)

    def test_requires_archive_overwrite_on_rerun(self) -> None:
        def keep_stale_archive(workflow: dict) -> None:
            upload = next(
                step for step in workflow["jobs"]["asan-build"]["steps"]
                if step.get("name") == "Upload ASan remainder-1 archive"
            )
            upload["with"]["overwrite"] = False

        self.assert_rejected(keep_stale_archive)

    def test_requires_extraction_into_workspace(self) -> None:
        for fragment in (
            '  --extract-to "${GITHUB_WORKSPACE}"\n',
            "  --extract-overwrite\n",
            '  --workspace-remap "${GITHUB_WORKSPACE}"\n',
        ):
            with self.subTest(fragment=fragment):
                def move_extraction(workflow: dict, removed: str = fragment) -> None:
                    step = self.asan_step(workflow)
                    step["run"] = step["run"].replace(removed, "")

                self.assert_rejected(move_extraction)

    def test_requires_archive_reuse_in_shards(self) -> None:
        def rebuild_in_shard(workflow: dict) -> None:
            step = self.asan_step(workflow)
            step["run"] = step["run"].replace(
                '  --archive-file "${archive_file}"\n',
                "  --workspace --all-features --locked\n",
            )

        self.assert_rejected(rebuild_in_shard)

    def test_requires_exact_shard_filtersets(self) -> None:
        for old, new in (
            ("    run_asan_partition\n", "    run_asan_partition -E 'test(=none)'\n"),
            ("    run_asan_partition\n", "    run_asan_partition --partition slice:1/2\n"),
            ("asan-${ASAN_SHARD}-tests", "asan-remainder-1-tests"),
            (
                "binary_id(pos-conformance::moat_proof_public)",
                "binary_id(pos-conformance::moat_proof_public) & test(=none)",
            ),
            ("--partition slice:1/2 --run-ignored all", "--partition slice:1/2"),
            (
                "package(pos-conformance) & not (",
                "package(pos-conformance) & (",
            ),
            (
                "binary_id(pos-conformance::moat_proof_public))",
                "binary_id(pos-conformance::moat_proof_public) | "
                "binary_id(pos-conformance::sandbox_provider_contract_public))",
            ),
            (
                "binary_id(pos-conformance::bundle_contract_coverage_public)",
                "binary_id(pos-conformance::bundle_contract_public)",
            ),
        ):
            with self.subTest(old=old):
                def change_filter(
                    workflow: dict, before: str = old, after: str = new
                ) -> None:
                    step = self.asan_step(workflow)
                    self.assertIn(before, step["run"])
                    step["run"] = step["run"].replace(before, after, 1)

                self.assert_rejected(change_filter)

    def test_rejects_partial_conformance_target_allowlist(self) -> None:
        def restore_partial_allowlist(workflow: dict) -> None:
            step = self.asan_step(workflow)
            complete = (
                "package(pos-conformance) & not ("
                "binary_id(pos-conformance::bundle_contract_coverage_public) | "
                "binary_id(pos-conformance::bundle_contract_public) | "
                "binary_id(pos-conformance::moat_proof_public))"
            )
            partial = (
                "package(pos-conformance) & (kind(lib) | kind(bin) | "
                "binary_id(pos-conformance::profile_contract_public) | "
                "binary_id(pos-conformance::sandbox_provider_contract_public))"
            )
            step["run"] = step["run"].replace(complete, partial)
            self.assertIn(partial, step["run"])

        self.assert_rejected(restore_partial_allowlist)

    def test_requires_all_asan_shards(self) -> None:
        self.assert_rejected(
            lambda workflow: workflow["jobs"]["asan"]["strategy"]["matrix"][
                "shard"
            ].pop()
        )

    def test_requires_both_asan_jobs_in_ci_gate(self) -> None:
        for job in ("asan-build", "asan"):
            with self.subTest(job=job):
                self.assert_rejected(
                    lambda workflow, job=job: workflow["jobs"]["ci-gate"]["needs"].remove(job)
                )

    def test_ci_gate_must_run_after_shard_failure(self) -> None:
        self.assert_rejected(lambda workflow: workflow["jobs"]["ci-gate"].pop("if"))

    def test_ci_gate_must_not_accept_every_asan_result(self) -> None:
        self.assert_rejected(
            lambda workflow: workflow["jobs"]["ci-gate"]["steps"][0].update({"run": "true"})
        )

    def test_rejects_commented_serialization(self) -> None:
        source = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        source = source.replace(
            "          CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:",
            "          # CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER:",
        )
        with tempfile.TemporaryDirectory() as directory:
            fixture = pathlib.Path(directory) / "ci.yml"
            fixture.write_text(source, encoding="utf-8")
            with self.assertRaises(CHECKER.PolicyError):
                CHECKER.check_workflow(fixture)

    def test_rejects_disabled_job(self) -> None:
        self.assert_rejected(lambda workflow: workflow["jobs"]["asan"].update({"if": False}))

    def test_requires_pinned_ubuntu_2404_runner(self) -> None:
        self.assert_rejected(
            lambda workflow: workflow["jobs"]["asan"].update(
                {"runs-on": "ubuntu-latest"}
            )
        )

    def test_rejects_disabled_step(self) -> None:
        self.assert_rejected(
            lambda workflow: self.asan_step(workflow).update({"if": False})
        )

    def test_rejects_job_continue_on_error(self) -> None:
        self.assert_rejected(
            lambda workflow: workflow["jobs"]["asan"].update(
                {"continue-on-error": True}
            )
        )

    def test_rejects_step_continue_on_error(self) -> None:
        self.assert_rejected(
            lambda workflow: self.asan_step(workflow).update({"continue-on-error": True})
        )

    def test_rejects_custom_shell(self) -> None:
        self.assert_rejected(
            lambda workflow: self.asan_step(workflow).update({"shell": "bash {0}"})
        )

    def test_rejects_newline_between_rustflags_and_cargo(self) -> None:
        def insert_newline(workflow: dict) -> None:
            step = self.build_step(workflow)
            joined = 'RUSTFLAGS="-Z sanitizer=address" \\\n    cargo'
            self.assertIn(joined, step["run"])
            step["run"] = step["run"].replace(joined, joined.replace(" \\\n", "\n"))

        self.assert_rejected(insert_newline)

    def test_rejects_workflow_level_target_runner(self) -> None:
        self.assert_rejected(
            lambda workflow: workflow["env"].update(
                {"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER": "/bin/true"}
            )
        )

    def test_rejects_job_level_environment(self) -> None:
        self.assert_rejected(
            lambda workflow: workflow["jobs"]["asan"].update(
                {
                    "env": {
                        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER": "/bin/true"
                    }
                }
            )
        )

    def test_rejects_extra_step_environment(self) -> None:
        self.assert_rejected(
            lambda workflow: self.asan_step(workflow)["env"].update(
                {"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER": "/bin/true"}
            )
        )

    def test_rejects_preceding_github_env_injection(self) -> None:
        def inject_step(workflow: dict) -> None:
            workflow["jobs"]["asan"]["steps"].insert(
                -1,
                {
                    "name": "replace test runner",
                    "run": (
                        "echo 'CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=/bin/true' "
                        '>> "$GITHUB_ENV"'
                    ),
                },
            )

        self.assert_rejected(inject_step)

    def test_rejects_skipped_prerequisite(self) -> None:
        def add_skipped_prerequisite(workflow: dict) -> None:
            workflow["jobs"]["skip-asan"] = {
                "if": False,
                "runs-on": "ubuntu-latest",
                "steps": [{"run": "true"}],
            }
            workflow["jobs"]["asan"]["needs"] = "skip-asan"

        self.assert_rejected(add_skipped_prerequisite)

    def test_rejects_test_working_directory(self) -> None:
        self.assert_rejected(
            lambda workflow: self.asan_step(workflow).update(
                {"working-directory": "nested"}
            )
        )

    def test_rejects_floating_installer_toolchain(self) -> None:
        def float_installer(workflow: dict) -> None:
            toolchain_step = next(
                step
                for step in workflow["jobs"]["asan"]["steps"]
                if str(step.get("uses", "")).startswith("dtolnay/rust-toolchain@")
            )
            toolchain_step["with"]["toolchain"] = "nightly"

        self.assert_rejected(float_installer)

    def test_rejects_floating_cargo_selector(self) -> None:
        def float_cargo_selector(workflow: dict) -> None:
            test_step = self.asan_step(workflow)
            test_step["run"] = test_step["run"].replace(
                "+nightly-2026-07-01", "+nightly"
            )

        self.assert_rejected(float_cargo_selector)

    def test_requires_pinned_nextest_version_and_no_fallback(self) -> None:
        def float_nextest_installer(workflow: dict) -> None:
            installer = self.nextest_installer_step(workflow)
            installer["with"]["tool"] = "cargo-nextest"
            installer["with"].pop("fallback")

        self.assert_rejected(float_nextest_installer)

    def test_requires_nextest_default_filter_bypass(self) -> None:
        def remove_default_filter_bypass(workflow: dict) -> None:
            test_step = self.asan_step(workflow)
            test_step["run"] = test_step["run"].replace(
                "  --ignore-default-filter\n", ""
            )

        self.assert_rejected(remove_default_filter_bypass)

    def test_requires_nextest_user_configuration_disabled(self) -> None:
        def enable_user_configuration(workflow: dict) -> None:
            test_step = self.asan_step(workflow)
            test_step["run"] = test_step["run"].replace(
                "  --user-config-file none\n", ""
            )

        self.assert_rejected(enable_user_configuration)

    def test_requires_visible_unindented_nextest_success_output(self) -> None:
        for option in ("--success-output final", "--no-output-indent"):
            with self.subTest(option=option):
                def hide_passing_lsan_reports(
                    workflow: dict, output_option: str = option
                ) -> None:
                    test_step = self.asan_step(workflow)
                    test_step["run"] = test_step["run"].replace(
                        f"  {output_option}\n", ""
                    )

                self.assert_rejected(hide_passing_lsan_reports)

    def test_requires_setup_symbolizer_executable_check(self) -> None:
        def remove_symbolizer_executable_check(workflow: dict) -> None:
            symbolizer_step = self.symbolizer_step(workflow)
            symbolizer_step["run"] = symbolizer_step["run"].replace(
                'test -x "${symbolizer}"\n',
                "",
            )

        self.assert_rejected(remove_symbolizer_executable_check)

    def test_requires_setup_symbolizer_execution(self) -> None:
        def remove_symbolizer_execution(workflow: dict) -> None:
            symbolizer_step = self.symbolizer_step(workflow)
            symbolizer_step["run"] = symbolizer_step["run"].replace(
                'symbolizer_version="$("${symbolizer}" --version)"\n',
                "",
            )

        self.assert_rejected(remove_symbolizer_execution)

    def test_requires_exact_symbolizer_version(self) -> None:
        def change_symbolizer_version(workflow: dict) -> None:
            symbolizer_step = self.symbolizer_step(workflow)
            symbolizer_step["run"] = symbolizer_step["run"].replace(
                "Ubuntu LLVM version 18.1.3",
                "Ubuntu LLVM version 18",
            )

        self.assert_rejected(change_symbolizer_version)

    def test_requires_exact_setup_symbolizer_path(self) -> None:
        def change_setup_symbolizer_path(workflow: dict) -> None:
            symbolizer_step = self.symbolizer_step(workflow)
            symbolizer_step["run"] = symbolizer_step["run"].replace(
                "/usr/bin/llvm-symbolizer-18",
                "/usr/bin/llvm-symbolizer",
            )

        self.assert_rejected(change_setup_symbolizer_path)

    def test_requires_symbolizer_executable_preflight(self) -> None:
        def remove_symbolizer_preflight(workflow: dict) -> None:
            test_step = self.asan_step(workflow)
            test_step["run"] = test_step["run"].replace(
                'test -x "/usr/bin/llvm-symbolizer-18"\n',
                "",
            )

        self.assert_rejected(remove_symbolizer_preflight)

    def test_requires_pinned_symbolizer_path(self) -> None:
        def change_symbolizer_path(workflow: dict) -> None:
            test_step = self.asan_step(workflow)
            test_step["run"] = test_step["run"].replace(
                'ASAN_SYMBOLIZER_PATH="/usr/bin/llvm-symbolizer-18"',
                'ASAN_SYMBOLIZER_PATH="/usr/bin/llvm-symbolizer"',
            )

        self.assert_rejected(change_symbolizer_path)

    def test_archive_build_rejects_any_build_cache(self) -> None:
        caches = {
            "rust-cache": {
                "uses": "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0",
                "with": {"shared-key": "asan-nightly-2026-07-01", "save-if": "false"},
            },
            "actions cache": {
                "uses": "actions/cache@0000000000000000000000000000000000000000",
                "with": {"path": "target", "key": "asan"},
            },
        }
        for label, cache in caches.items():
            with self.subTest(cache=label):
                self.assert_rejected(
                    lambda w, cache=cache: w["jobs"]["asan-build"]["steps"].insert(5, cache)
                )

    def test_requires_incremental_artifacts_disabled(self) -> None:
        self.assert_rejected(
            lambda workflow: self.build_step(workflow)["env"].pop(
                "CARGO_INCREMENTAL", None
            )
        )

    def test_requires_line_table_debuginfo(self) -> None:
        self.assert_rejected(
            lambda workflow: self.build_step(workflow)["env"].pop(
                "CARGO_PROFILE_TEST_DEBUG", None
            )
        )

    def test_rejects_no_run(self) -> None:
        self.assert_rejected(
            lambda workflow: self.append_to_command(workflow, " --no-run")
        )

    def test_rejects_shell_success_override(self) -> None:
        self.assert_rejected(
            lambda workflow: self.append_to_command(workflow, " || true")
        )

    def test_rejects_test_skip_argument(self) -> None:
        self.assert_rejected(
            lambda workflow: self.append_to_command(workflow, " -- --skip anything")
        )

    def test_package_scope_defaults_to_the_workspace_off_pull_requests(self) -> None:
        for step_of in (self.build_step, self.asan_step):
            for value in (
                "${{ needs.ci_change_scope.outputs.rust_packages }}",
                "${{ needs.ci_change_scope.outputs.rust_packages || '--workspace' }}",
                "${{ github.event_name == 'pull_request' && "
                "needs.ci_change_scope.outputs.rust_packages || '-p pos-core' }}",
                "${{ github.event_name == 'push' && "
                "needs.ci_change_scope.outputs.rust_packages || '--workspace' }}",
                "--workspace",
            ):
                with self.subTest(step=step_of.__name__, value=value):
                    self.assert_rejected(
                        lambda workflow, s=step_of, v=value: s(workflow)["env"].update(
                            {"CARGO_PACKAGES": v}
                        )
                    )
                    self.assert_rejected(
                        lambda workflow, s=step_of: s(workflow)["env"].pop("CARGO_PACKAGES")
                    )

    def test_shards_must_not_skip_or_pass_empty_partitions_for_the_workspace(self) -> None:
        for old, new in (
            ('if [[ "${CARGO_PACKAGES}" != --workspace ]]; then\n  nextest_args+=',
             "if true; then\n  nextest_args+="),
            ('if [[ "${conformance}" == true ]]; then', "if false; then"),
            ('conformance="${ASAN_CONFORMANCE}"\n', 'conformance="false"\n'),
            ("    run_asan_partition\n", "    run_conformance_partition\n"),
        ):
            with self.subTest(old=old):
                def change(workflow: dict, before: str = old, after: str = new) -> None:
                    step = self.asan_step(workflow)
                    self.assertIn(before, step["run"])
                    step["run"] = step["run"].replace(before, after, 1)

                self.assert_rejected(change)

    def run_shard(
        self, shard: str, packages: str, *, conformance: bool
    ) -> tuple[list[list[str]], str]:
        """Run the exact shard command with recording cargo and python stubs."""
        command = CHECKER.EXPECTED_COMMAND.replace(
            'test -x "/usr/bin/llvm-symbolizer-18"\n', "", 1
        )
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            tools = root / "bin"
            tools.mkdir()
            calls = root / "calls"
            for tool in ("cargo", "python"):
                (tools / tool).write_text(
                    "#!/usr/bin/env bash\n"
                    f'printf \'%s\\n\' {tool} "$@" --end-- >> "${{CALLS}}"\n',
                    encoding="utf-8",
                )
                (tools / tool).chmod(0o755)
            completed = subprocess.run(
                ["bash", "-e", "-c", command],
                env=dict(
                    os.environ,
                    PATH=f"{tools}:{os.environ['PATH']}",
                    CALLS=str(calls),
                    RUNNER_TEMP=str(root),
                    GITHUB_WORKSPACE=str(root),
                    ASAN_SHARD=shard,
                    CARGO_PACKAGES=packages,
                    ASAN_CONFORMANCE="true" if conformance else "false",
                ),
                capture_output=True,
                text=True,
                check=True,
            )
            text = calls.read_text(encoding="utf-8") if calls.exists() else ""
            recorded = [
                call.strip("\n").split("\n")
                for call in text.split("--end--\n")
                if call.strip("\n")
            ]
            return recorded, completed.stdout

    def build_archives(self, packages: str) -> list[tuple[str, str]]:
        """Run the exact build command with a recording cargo stub."""
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            tools = root / "bin"
            tools.mkdir()
            calls = root / "calls"
            (tools / "cargo").write_text(
                "#!/usr/bin/env bash\n"
                'printf \'%s\\n\' "$@" --end-- >> "${CALLS}"\n',
                encoding="utf-8",
            )
            (tools / "cargo").chmod(0o755)
            (root / "asan-link.lock").touch()
            subprocess.run(
                ["bash", "-e", "-c", self.build_step(self.workflow)["run"]],
                env=dict(
                    os.environ,
                    PATH=f"{tools}:{os.environ['PATH']}",
                    CALLS=str(calls),
                    RUNNER_TEMP=str(root),
                    CARGO_PACKAGES=packages,
                ),
                capture_output=True,
                text=True,
                check=True,
            )
            recorded = [
                call.strip("\n").split("\n")
                for call in calls.read_text(encoding="utf-8").split("--end--\n")
                if call.strip("\n")
            ]
        return [
            (
                pathlib.Path(call[call.index("--archive-file") + 1]).name,
                call[call.index("-E") + 1],
            )
            for call in recorded
        ]

    @staticmethod
    def selects(filterset: str, package: str) -> bool:
        """Evaluate a filterset made only of package(), not, & and |."""
        expression = re.sub(
            r"package\(([\w-]+)\)",
            lambda match: str(match[1] == package),
            filterset,
        ).replace("&", " and ").replace("|", " or ")
        if re.sub(r"True|False|not|and|or|[() ]", "", expression):
            raise AssertionError(f"unsupported filterset: {filterset}")
        return eval(expression, {"__builtins__": {}})

    def test_every_package_runs_in_exactly_one_shard_archive(self) -> None:
        archives = self.build_archives("--workspace")
        self.assertEqual(
            [name for name, _ in archives],
            [f"asan-{shard}-tests.tar.zst" for shard in CHECKER.REMAINDER_SHARDS],
        )
        manifests = [*ROOT.glob("apps/*/Cargo.toml"), *ROOT.glob("crates/*/Cargo.toml"),
                     *ROOT.glob("plugins/*/Cargo.toml")]
        packages = {
            tomllib.loads(path.read_text(encoding="utf-8"))["package"]["name"]
            for path in manifests
        }
        self.assertIn("pos-conformance", packages)
        for package in sorted(packages | {"a-package-added-later"}):
            with self.subTest(package=package):
                hits = [self.selects(filterset, package) for _, filterset in archives]
                expected = 0 if package == "pos-conformance" else 1
                self.assertEqual(sum(hits), expected)
        for shard, (_, filterset) in zip(CHECKER.REMAINDER_SHARDS, archives):
            with self.subTest(shard=shard):
                self.assertTrue(any(self.selects(filterset, name) for name in packages))
        third = dict(archives)["asan-remainder-3-tests.tar.zst"]
        self.assertEqual(
            {name for name in packages if self.selects(third, name)},
            {"pos-crypto", "pos-resident-keys"},
        )
        for _, filterset in archives:
            for name in re.findall(r"package\(([\w-]+)\)", filterset):
                self.assertIn(name, packages)

    def test_rejects_overlapping_or_partial_remainder_archives(self) -> None:
        for old, new in (
            # Dropped complement terms.
            ("not (${first}) & ", ""),
            (" & not (${third})", ""),
            (" & not package(pos-conformance)", ""),
            # Overlapping archives.
            ('"not (${first}) & not (${third}) & not package(pos-conformance)"', '"${first}"'),
            (" | package(pos-crypto)'", " | package(pos-crypto) | package(pos-store)'"),
            ('archive_remainder remainder-3 "${third}"', 'archive_remainder remainder-3 "${first}"'),
            # Packages or whole archives left out.
            (" | package(pos-store)'", "'"),
            (" | package(pos-crypto)'", "'"),
            ('archive_remainder remainder-2 "not', ': "not'),
            ('archive_remainder remainder-3 "${third}"\n', ""),
        ):
            with self.subTest(old=old):
                def change(workflow: dict, before: str = old, after: str = new) -> None:
                    step = self.build_step(workflow)
                    self.assertIn(before, step["run"])
                    step["run"] = step["run"].replace(before, after, 1)

                self.assert_rejected(change)

    def test_rejects_every_shard_downloading_one_archive(self) -> None:
        def share_archive(workflow: dict) -> None:
            for step in self.archive_download_steps(workflow):
                step["with"] = {**step["with"], "name": "asan-nextest-archive-remainder-1"}

        self.assert_rejected(share_archive)

    def third_upload_step(self, workflow: dict) -> dict:
        return next(
            step
            for step in workflow["jobs"]["asan-build"]["steps"]
            if step.get("name") == "Upload ASan remainder-3 archive"
        )

    def test_rejects_missing_third_archive_upload(self) -> None:
        self.assert_rejected(
            lambda workflow: workflow["jobs"]["asan-build"]["steps"].remove(
                self.third_upload_step(workflow)
            )
        )

    def test_rejects_wrong_third_archive_artifact(self) -> None:
        for key, value in (
            ("name", "asan-nextest-archive-remainder-2"),
            ("path", "${{ runner.temp }}/asan-remainder-2-tests.tar.zst"),
        ):
            with self.subTest(key=key):
                self.assert_rejected(
                    lambda workflow, k=key, v=value: self.third_upload_step(workflow)[
                        "with"
                    ].update({k: v})
                )

    def test_rejects_missing_third_shard(self) -> None:
        self.assert_rejected(
            lambda workflow: workflow["jobs"]["asan"]["strategy"]["matrix"][
                "shard"
            ].remove("remainder-3")
        )

    def test_rejects_third_shard_without_its_own_archive(self) -> None:
        def skip_download(workflow: dict) -> None:
            download = self.archive_download_steps(workflow)[0]
            clause = " || matrix.shard == 'remainder-3'"
            self.assertIn(clause, download["if"])
            download["if"] = download["if"].replace(clause, "")

        self.assert_rejected(skip_download)

        for old, new in (
            (' && "${ASAN_SHARD}" != remainder-3', ""),
            (" | remainder-3)", ")"),
        ):
            with self.subTest(old=old):
                def change(workflow: dict, before: str = old, after: str = new) -> None:
                    step = self.asan_step(workflow)
                    self.assertIn(before, step["run"])
                    step["run"] = step["run"].replace(before, after, 1)

                self.assert_rejected(change)

    def test_each_remainder_shard_runs_its_own_whole_archive(self) -> None:
        for shard in CHECKER.REMAINDER_SHARDS:
            with self.subTest(shard=shard):
                calls, _ = self.run_shard(shard, "--workspace", conformance=True)
                run = next(call for call in calls if call[0] == "cargo")
                archive = run[run.index("--archive-file") + 1]
                self.assertTrue(archive.endswith(f"/asan-{shard}-tests.tar.zst"))
                self.assertNotIn("-E", run)
                self.assertNotIn("--partition", run)

    def test_shard_partitions_follow_the_package_scope(self) -> None:
        conformance_only = (
            "bundle-coverage", "bundle-public-1", "bundle-public-2", "moat-proof",
            "conformance-remainder",
        )
        for shard in (*conformance_only, *CHECKER.REMAINDER_SHARDS):
            with self.subTest(shard=shard, scope="workspace"):
                calls, _ = self.run_shard(shard, "--workspace", conformance=True)
                cargo = [call for call in calls if call[0] == "cargo" and "nextest" in call and "run" in call]
                self.assertEqual(len(cargo), 1)
                for call in cargo:
                    self.assertNotIn("--no-tests=pass", call)
                self.assertEqual(calls[-1][0], "python")
            with self.subTest(shard=shard, scope="with conformance"):
                calls, _ = self.run_shard(
                    shard, "-p pos-core -p pos-conformance", conformance=True
                )
                cargo = [call for call in calls if call[0] == "cargo" and "nextest" in call and "run" in call]
                self.assertEqual(len(cargo), 1)
                for call in cargo:
                    self.assertIn("--no-tests=pass", call)
            with self.subTest(shard=shard, scope="without conformance"):
                calls, output = self.run_shard(
                    shard, "-p pos-core -p pos-conformance-extra", conformance=False
                )
                cargo = [call for call in calls if call[0] == "cargo" and "nextest" in call and "run" in call]
                if shard in conformance_only:
                    self.assertEqual(cargo, [])
                    self.assertIn("pos-conformance is not in the affected packages", output)
                else:
                    self.assertEqual(len(cargo), 1)
                    self.assertIn("--no-tests=pass", cargo[0])
                self.assertEqual(calls[-1][0], "python")

    def test_conformance_shard_uses_scope_job_result(self) -> None:
        calls, output = self.run_shard(
            "bundle-coverage", "-p pos-core -p pos-conformance", conformance=False
        )
        self.assertFalse(any(call[0] == "cargo" for call in calls))
        self.assertIn("pos-conformance is not in the affected packages", output)

    @staticmethod
    def headroom_step(workflow: dict, job_name: str = "asan") -> dict:
        return next(
            step
            for step in workflow["jobs"][job_name]["steps"]
            if step.get("name") == "Reclaim unused SDK headroom"
        )

    @staticmethod
    def asan_step(workflow: dict) -> dict:
        return next(
            step
            for step in workflow["jobs"]["asan"]["steps"]
            if step.get("name") == "cargo test with ASan"
        )

    @staticmethod
    def build_step(workflow: dict) -> dict:
        return next(
            step
            for step in workflow["jobs"]["asan-build"]["steps"]
            if step.get("name") == "cargo nextest archive with ASan"
        )

    @staticmethod
    def negative_control_step(workflow: dict) -> dict:
        return next(
            step
            for step in workflow["jobs"]["asan"]["steps"]
            if step.get("name") == "Prove unrelated leaks still fail LSan"
        )

    @staticmethod
    def symbolizer_step(workflow: dict) -> dict:
        return next(
            step
            for step in workflow["jobs"]["asan"]["steps"]
            if step.get("name") == "Verify ASan symbolizer"
        )

    @staticmethod
    def nextest_installer_step(workflow: dict) -> dict:
        return next(
            step
            for step in workflow["jobs"]["asan"]["steps"]
            if step.get("name") == "Install cargo-nextest for partitioned ASan tests"
        )

    @classmethod
    def append_to_command(cls, workflow: dict, suffix: str) -> None:
        step = cls.asan_step(workflow)
        step["run"] = step["run"].rstrip() + suffix


if __name__ == "__main__":
    unittest.main()
