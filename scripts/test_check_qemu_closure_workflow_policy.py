#!/usr/bin/env python3
"""Adversarial checks for the actual QEMU closure evidence workflow and producers."""

from __future__ import annotations

import copy
import pathlib
import subprocess
import sys
import tempfile
import unittest

import check_qemu_closure_workflow_policy as policy


class QemuClosureWorkflowPolicyTests(unittest.TestCase):
    def setUp(self):
        self.workflow = policy.load_workflow((policy.ROOT / policy.WORKFLOW).read_text())
        self.kernel_cache = policy.load_workflow(
            (policy.ROOT / policy.KERNEL_CACHE_WORKFLOW).read_text())
        self.producers = {name: (policy.ROOT / name).read_text() for name in policy.PRODUCER_SHA256}
        self.scope = policy.load_scope((policy.ROOT / policy.SCOPE_FILTER).read_text())

    def check(self, workflow=None, producers=None, scope=None, kernel_cache=None):
        policy.check(workflow or self.workflow,
                     kernel_cache or self.kernel_cache,
                     self.producers if producers is None else producers,
                     self.scope if scope is None else scope)

    def refuses(self, workflow=None, producers=None, scope=None, kernel_cache=None):
        with self.assertRaises(policy.PolicyError):
            self.check(workflow, producers, scope, kernel_cache)

    def test_current_programs_and_complete_graph_are_reviewed(self):
        self.check()
        policy.check_repository()
        self.assertIn("${{ github.run_attempt }}", policy.ARTIFACT_SUFFIX)

    def test_every_input_the_evidence_binds_is_a_pinned_producer(self):
        import check_qemu_closure_evidence as checker
        for name in checker.PROVENANCE_FILES:
            with self.subTest(name=name):
                self.assertIn(name, policy.PRODUCER_SHA256)

    def test_privilege_trigger_runner_and_job_changes_fail_closed(self):
        evidence = lambda w: w["jobs"]["evidence"]
        kernel = lambda w: w["jobs"]["kernel-cache"]
        publisher = self.kernel_cache["jobs"]["kernel-cache"]

        def step(job, name):
            return next(s for s in job["steps"] if name in (s.get("name"), s.get("id")))
        matrix = lambda w: evidence(w)["strategy"]["matrix"]["include"]
        closure_mutations = [
            lambda w: w.update(permissions={"contents": "write"}),
            lambda w: w.update(permissions="write-all"),
            lambda w: w.update(env={"NIX_CONFIG": "substituters = https://example.org"}),
            lambda w: w[True].update(pull_request_target={}),
            # ci.yml alone calls the workflow for a pull request.
            lambda w: w[True].update(pull_request={"paths": ["README.md"]}),
            lambda w: w[True].pop("workflow_call"),
            lambda w: w[True].update(workflow_call={"inputs": {"skip": {"type": "boolean"}}}),
            lambda w: w["jobs"].pop("verdict"),
            lambda w: w["jobs"]["verdict"].update(needs=["policy"]),
            lambda w: w["jobs"]["verdict"].update(**{"if": "false"}),
            lambda w: w["jobs"]["verdict"].update(**{"continue-on-error": True}),
            lambda w: w["jobs"]["verdict"]["steps"][0]["env"].update(QUICK="true"),
            lambda w: w["jobs"]["verdict"]["steps"][0]["env"].update(EVIDENCE_RESULT="success"),
            lambda w: w[True].update(workflow_dispatch={"inputs": {"skip": {"default": "true"}}}),
            lambda w: w["concurrency"].update(group="shared"),
            lambda w: w["jobs"].update(fabricate={"runs-on": "ubuntu-24.04", "steps": [{"run": "true"}]}),
            lambda w: evidence(w).update(needs=[]),
            lambda w: evidence(w).update(**{"continue-on-error": True}),
            lambda w: evidence(w).update(**{"if": "false"}),
            lambda w: evidence(w).update(permissions={"contents": "write"}),
            lambda w: evidence(w).update(env={"EVIDENCE_ARCHITECTURE": "x86_64"}),
            lambda w: evidence(w)["env"].update(NIX_CONFIG="require-sigs = false"),
            lambda w: evidence(w).update(**{"runs-on": "self-hosted"}),
            lambda w: evidence(w).update(**{"timeout-minutes": 345.0}),
            lambda w: evidence(w)["strategy"].update(**{"fail-fast": True}),
            lambda w: matrix(w).pop(),
            lambda w: matrix(w)[1].update(runner="ubuntu-24.04"),
            lambda w: matrix(w)[0].update(runner="ubuntu-latest"),
            lambda w: matrix(w).append({"architecture": "riscv64", "runner": "ubuntu-24.04"}),
            lambda w: evidence(w)["steps"][0]["with"].update(**{"persist-credentials": 0}),
            lambda w: evidence(w)["steps"][-2]["with"].update(**{"retention-days": 1}),
            lambda w: evidence(w)["steps"][-2]["with"].update(**{"if-no-files-found": "ignore"}),
            lambda w: evidence(w)["steps"][-1].update(**{"if": "${{ always() }}"}),
            # The kernel cache in the lane: exact-key fetch and signed import.
            lambda w: evidence(w).pop("if"),
            lambda w: evidence(w).update(**{"if": "${{ always() }}"}),
            lambda w: step(evidence(w), "kernel-cache").update(
                run='bash scripts/qemu-kernel-cache.sh fetch x86_64 "${RUNNER_TEMP}/qemu-kernel-cache"'),
            lambda w: step(evidence(w), "kernel-cache").pop("env"),
            lambda w: step(evidence(w), "kernel-cache")["env"].update(GH_REPO="someone/else"),
            lambda w: step(evidence(w), "Import the signed kernel").update(
                run='nix copy --no-check-sigs --from "file://${RUNNER_TEMP}/qemu-kernel-cache"'),
            lambda w: step(evidence(w), "Import the signed kernel").pop("if"),
            lambda w: evidence(w)["steps"].append(copy.deepcopy(step(publisher, "Publish the signed kernel"))),
            lambda w: step(evidence(w), "Build the pinned guest and record its store identities").update(
                env={"GH_TOKEN": "${{ github.token }}"}),
            lambda w: w["jobs"].pop("kernel-cache-selftest"),
            lambda w: w["jobs"]["kernel-cache-selftest"].update(environment="qemu-kernel-cache"),
            lambda w: w["jobs"]["kernel-cache-selftest"].update(**{"continue-on-error": True}),
            lambda w: step(w["jobs"]["kernel-cache-selftest"], "Sign, verify and import a throwaway path").update(
                env={"QEMU_KERNEL_CACHE_SIGNING_KEY": "${{ secrets.QEMU_KERNEL_CACHE_SIGNING_KEY }}"}),
            lambda w: w["jobs"]["kernel-cache-selftest"].update(permissions={"contents": "write"}),
            lambda w: evidence(w)["steps"].append(copy.deepcopy(step(publisher, "Prune week-old kernel assets"))),
            lambda w: w[True].update(schedule=[{"cron": "23 4 * * *"}]),
            # The closure lane is only called: no trigger or job of the publisher returns.
            lambda w: w[True].update(push={"branches": ["main"]}),
            lambda w: w["concurrency"].update(**{"cancel-in-progress": False}),
            lambda w: w["jobs"].update({"kernel-cache": copy.deepcopy(self.kernel_cache["jobs"]["kernel-cache"])}),
            lambda w: w["jobs"]["policy"].update(permissions={"contents": "write"}),
        ]
        publisher_mutations = [
            lambda w: kernel(w).pop("environment"),
            lambda w: kernel(w).update(environment="production"),
            lambda w: kernel(w).update(**{"if": "${{ always() }}"}),
            lambda w: kernel(w).update(**{"continue-on-error": True}),
            lambda w: kernel(w).pop("permissions"),
            lambda w: kernel(w)["permissions"].update(actions="write"),
            lambda w: kernel(w).update(permissions="write-all"),
            lambda w: kernel(w)["env"].update(QEMU_KERNEL_CACHE_SIGNING_KEY="${{ secrets.QEMU_KERNEL_CACHE_SIGNING_KEY }}"),
            lambda w: step(kernel(w), "Sign the kernel")["env"].update(
                QEMU_KERNEL_CACHE_SIGNING_KEY="${{ secrets.OTHER }}"),
            lambda w: step(kernel(w), "Sign the kernel").update(**{"if": "${{ always() }}"}),
            lambda w: step(kernel(w), "Build the kernel").update(
                env={"QEMU_KERNEL_CACHE_SIGNING_KEY": "${{ secrets.QEMU_KERNEL_CACHE_SIGNING_KEY }}"}),
            lambda w: step(kernel(w), "Build the kernel").update(env={"GH_TOKEN": "${{ github.token }}"}),
            lambda w: step(kernel(w), "Sign the kernel")["env"].update(GH_TOKEN="${{ github.token }}"),
            lambda w: kernel(w)["env"].update(GH_TOKEN="${{ github.token }}"),
            lambda w: step(kernel(w), "kernel-fetch").update(
                run='bash scripts/qemu-kernel-cache.sh fetch "${EVIDENCE_ARCHITECTURE}" "${RUNNER_TEMP}/qemu-kernel-cache"'
                    ' >>"${GITHUB_OUTPUT}" || echo hit=false >>"${GITHUB_OUTPUT}"'),
            lambda w: kernel(w)["steps"].remove(step(kernel(w), "Verify the published kernel")),
            lambda w: step(kernel(w), "Verify the published kernel").update(**{"continue-on-error": True}),
            lambda w: step(kernel(w), "Publish the signed kernel").update(**{"if": "${{ always() }}"}),
            lambda w: step(kernel(w), "Prune week-old kernel assets").update(**{"continue-on-error": True}),
            lambda w: w.update(permissions={"contents": "write"}),
            lambda w: w.update(permissions="write-all"),
            lambda w: w.update(env={"NIX_CONFIG": "require-sigs = false"}),
            lambda w: w[True].update(pull_request={"branches": ["main"]}),
            lambda w: w[True].update(pull_request_target={}),
            lambda w: w[True].update(workflow_call=None),
            lambda w: w[True].update(workflow_dispatch=None),
            lambda w: w[True].update(schedule=[{"cron": "23 4 * * *"}]),
            lambda w: w[True]["push"].update(branches=["**"]),
            lambda w: w[True]["push"].pop("paths"),
            lambda w: w[True]["push"]["paths"].pop(),
            lambda w: w["concurrency"].update(group="shared"),
            lambda w: w["concurrency"].update(**{"cancel-in-progress": True}),
            lambda w: w["jobs"].pop("policy"),
            lambda w: w["jobs"].update(fabricate={"runs-on": "ubuntu-24.04", "steps": [{"run": "true"}]}),
            lambda w: kernel(w).pop("needs"),
            lambda w: kernel(w).update(**{"runs-on": "self-hosted"}),
            lambda w: kernel(w).update(**{"timeout-minutes": 344}),
            lambda w: kernel(w)["strategy"]["matrix"]["include"].pop(),
        ]
        self.check()
        for mutate in closure_mutations:
            changed = copy.deepcopy(self.workflow)
            mutate(changed)
            with self.subTest(mutate=mutate):
                self.refuses(changed)
        for mutate in publisher_mutations:
            changed = copy.deepcopy(self.kernel_cache)
            mutate(changed)
            with self.subTest(mutate=mutate):
                self.refuses(kernel_cache=changed)

    def test_the_scope_paths_cannot_change(self):
        # The lane consumes the sysctl drop-in, so a change to it alone must run the lane.
        self.assertIn("deploy/sysctl.d/**", self.scope)
        # A change to the publisher alone must run the lane, whose policy job reviews it.
        self.assertIn(policy.KERNEL_CACHE_WORKFLOW, self.scope)
        for name, scope in (
            ("absent", "rust:\n  - '**'\n"),
            ("emptied", "qemu_closure: []\n"),
            ("replaced", "qemu_closure: [README.md]\n"),
        ):
            with self.subTest(name=name):
                changed = policy.load_scope(scope)
                with self.assertRaises(policy.PolicyError):
                    policy.check(self.workflow, self.kernel_cache, self.producers, changed)
        for path in self.scope:
            with self.subTest(dropped=path):
                self.refuses(scope=[other for other in self.scope if other != path])
        self.refuses(scope=[*self.scope, "!deploy/nixos/**"])

    def test_the_guest_must_keep_producing_the_control_and_admission_cases(self):
        policy.check_guest_cases(self.producers)
        drift = {
            "the case table": (policy.GUEST, "guestActs = [", "guestActs = [\n    \"unrelated\""),
            "the collector": (policy.COLLECTOR, "cancel-while-running)", "cancel-while-idle)"),
            "an admission case": (policy.COLLECTOR, "missing-host-feature)", "missing-host-feat)"),
            "the vector": (policy.VECTOR, '"act": "cancel"', '"act": "cancel-now"'),
        }
        for name, (file, old, new) in drift.items():
            with self.subTest(name=name):
                changed = {**self.producers, file: self.producers[file].replace(old, new)}
                self.assertNotEqual(changed[file], self.producers[file])
                with self.assertRaises(policy.PolicyError):
                    policy.check_guest_cases(changed)
        absent = {**self.producers, policy.GUEST: "no table"}
        with self.assertRaises(policy.PolicyError):
            policy.check_guest_cases(absent)

    def test_the_judge_step_must_keep_requiring_every_driven_case(self):
        required = "cancel-before-release,cancel-while-running,revoked-while-running,revoked-before-admission,missing-host-feature,concurrent-attempts,broker-crash-recovery"
        edits = {
            "no requirement": (f" --require-run {required}", ""),
            "one case required": (required, required.split(",", 1)[1]),
            "an allowance": (f"--require-run {required}", f"--allow-not-run cancel --require-run {required}"),
        }
        for name, (old, new) in edits.items():
            changed = copy.deepcopy(self.workflow)
            step = next(
                s for job in changed["jobs"].values() for s in job["steps"]
                if s.get("name") == "Judge the provider conformance cases"
            )
            self.assertIn(old, step["run"])
            step["run"] = step["run"].replace(old, new, 1)
            with self.subTest(name=name):
                self.refuses(changed)

    def test_every_step_is_mandatory_ordered_and_blocking(self):
        self.check()
        for argument, workflow in (("workflow", self.workflow), ("kernel_cache", self.kernel_cache)):
            for job, data in workflow["jobs"].items():
                for index, _ in enumerate(data["steps"]):
                    for action in ("remove", "skip", "ignore", "fabricate", "duplicate"):
                        changed = copy.deepcopy(workflow)
                        steps = changed["jobs"][job]["steps"]
                        if action == "remove":
                            steps.pop(index)
                        elif action == "skip":
                            steps[index]["if"] = "false"
                        elif action == "ignore":
                            steps[index]["continue-on-error"] = True
                        elif action == "fabricate":
                            steps[index] = {"run": "echo complete > guest/status"}
                        else:
                            steps.insert(index, copy.deepcopy(steps[index]))
                        with self.subTest(workflow=argument, job=job, index=index, action=action):
                            self.refuses(**{argument: changed})
                if len(data["steps"]) == 1:
                    continue
                changed = copy.deepcopy(workflow)
                changed["jobs"][job]["steps"].reverse()
                with self.subTest(workflow=argument, job=job):
                    self.refuses(**{argument: changed})

    def test_producer_indirection_cannot_skip_checks_or_fabricate_evidence(self):
        self.check()
        for name, original in self.producers.items():
            for changed in ("", original + "\n# changed program\n", original.replace("tcg", "kvm"),
                            original.replace("allow_userspace_verity=0", "allow_userspace_verity=1"),
                            "printf 'complete\\n' >status\n"):
                if changed == original:
                    continue
                with self.subTest(name=name, changed=changed[:30]):
                    self.refuses(producers=dict(self.producers, **{name: changed}))
        self.refuses(producers={})
        self.refuses(producers=dict(self.producers, extra="x"))

    def test_duplicate_keys_malformed_yaml_and_non_mapping_are_refused(self):
        for text in ("jobs: {}\njobs: {}\n", "jobs: {x: {run: a, run: b}}", "[not, a, mapping]",
                     "[unterminated"):
            with self.subTest(text=text), self.assertRaises(policy.PolicyError):
                policy.load_workflow(text)

    def test_cli_and_crlf_checkout_use_the_same_reviewed_program(self):
        result = subprocess.run([sys.executable, str(pathlib.Path(policy.__file__))],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            files = {name: (policy.ROOT / name).read_text()
                     for name in (policy.WORKFLOW, policy.KERNEL_CACHE_WORKFLOW,
                                  policy.SCOPE_FILTER)}
            files.update(self.producers)
            for name, text in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(text.replace("\n", "\r\n").encode())
            policy.check_repository(root)
            for name in (policy.WORKFLOW, policy.KERNEL_CACHE_WORKFLOW):
                original = (root / name).read_bytes()
                (root / name).write_text("[unterminated")
                with self.subTest(name=name), self.assertRaises(policy.PolicyError):
                    policy.check_repository(root)
                (root / name).write_bytes(original)


if __name__ == "__main__":
    unittest.main()
