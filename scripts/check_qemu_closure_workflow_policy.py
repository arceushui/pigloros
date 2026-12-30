#!/usr/bin/env python3
"""Allowlist the #444 QEMU closure evidence workflows and pin their producers.

Both workflow graphs, the evidence lane and the main-only kernel publisher, must
equal the reviewed ones exactly: triggers, permissions, environment, secrets,
jobs, matrix, ordered steps and the producer commands, as must the paths that
put a pull request in the lane's scope. Every
program the evidence steps reach, including the guest definition and its
collector, is pinned by SHA-256 so that changing a producer also changes
this reviewed checker.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys

import yaml

from check_asan_ci_policy import EXPECTED_SDK_HEADROOM_STEP
from check_owner_runtime_custody_policy import PolicyError as CustodyPolicyError
from check_owner_runtime_custody_policy import UniqueKeys, same_graph
from ci_stage_policy import NOT_QUICK, QUICK_ENV


ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOW = ".github/workflows/qemu-closure-evidence.yml"
KERNEL_CACHE_WORKFLOW = ".github/workflows/qemu-kernel-cache.yml"
SCOPE_FILTER = ".github/rust-scope.yml"
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
UPLOAD = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
# Only the steps that read or write the kernel cache releases get a token.
RELEASE_ENV = {"GH_TOKEN": "${{ github.token }}", "GH_REPO": "${{ github.repository }}"}
KERNEL_CACHE_DIR = '"${RUNNER_TEMP}/qemu-kernel-cache"'
EVIDENCE = '"${RUNNER_TEMP}/qemu-closure-evidence"'
# github.sha is the merge commit that the pull_request run actually tests.
# github.run_attempt keeps artifacts distinct across reruns of that commit.
ARTIFACT_SUFFIX = "${{ matrix.architecture }}-${{ github.sha }}-${{ github.run_attempt }}"
# Universal newlines keep the same program across LF and CRLF checkouts. The
# imported policy modules are pinned too: they supply EXPECTED's headroom step
# (with the CI stage conditions that module imports) and the graph comparison.
PRODUCER_SHA256 = {
    "scripts/qemu_timeout_proof.py": "503e70fda573694d2188b8acb3fb37f7ab086bcdc215d5589d15fd9426323def",
    "scripts/check_asan_ci_policy.py": "5673014c630f3ceca8bfe19d5aa8e7570457ddd9639d7642fa93e6e4cbff4f2e",
    "scripts/ci_stage_policy.py": "d93e1e1de9f6c8ca814c8d3a292952613cef1c9af84fae9ac9dd69116c02568f",
    "scripts/check_owner_runtime_custody_policy.py": "197909dece41e34e1f7c04cfc4eccbc69c4648a8b47e5d7b791c268a0814cd90",
    "scripts/install-pinned-nix.sh": "7c569d190b58481aa073f4bbe0ad2bb96b0a480dbaed8b1b15d1b41799ac0bf2",
    "scripts/qemu_qmp_query_kvm.py": "e146d1aa17af33d65b530a663b9ee2396cd45323df169502dda058c56ef73fc6",
    "scripts/qemu-kernel-cache.sh": "b68d5f15083e4c270c14fdc7753d136265531ae353bd7616db5d74b63301a151",
    "scripts/qemu-closure-evidence.sh": "d5afadd0884aee02238b1d87e97170d0a2095a2c869e29736480fdf191babe8d",
    "scripts/provider_conformance_report.py": "6a5854b39c984667dfa4c449d85d5ca7c1c1537c2e550a81273d4e03e3c47dec",
    "scripts/provider_records.py": "e3b6366d46054a63d817b64b3139fffc4fbca131d0e62e50dec2ae3795871296",
    "scripts/generate_pmf1_golden_vectors.py": "9db51b0b079ee38715ea536dc589cd55cd06254e997c419321529c98f77ecf3e",
    "scripts/check_provider_conformance.py": "2fce695ef7c992a59aa13bd3c6595015c9b29d1c8a910e4991091efc9b5680a5",
    "crates/pos-conformance/tests/vectors/provider-cases-v1.json": "954d3e30e87faba855862b2553551b212de04c9fa8e37f568ad883c77a08c5fb",
    "scripts/check_qemu_closure_evidence.py": "52808139ecbb0abf17af172797d4165f0afd392c948a2bccc9c9c3bd8a12b736",
    "deploy/nixos/flake.nix": "4604af398e730e5390b9f5ba1f21a3f8463794bca22b7b41d7896efe8ff8903e",
    "deploy/nixos/flake.lock": "a60c3aa0dd11024e8e1beedfb9ff6ddd8198ff93fbb58be15da7d604c32ecc68",
    "deploy/nixos/modules/mountfsd-activation.nix": "5378ffda1f8f15c666091767e7fc346693e0b95f8715474235311dacc1e15c03",
    "deploy/nixos/rust-programs.nix": "7be967176752bff8f7ebd1dda289f7cded69c9bb475cbc28a3c7f6da40b400a4",
    "deploy/nixos/qemu-evidence/guest.nix": "a3d491ff02147bb384f2ac83341e3934566b7dc33629d73f8e810df2b101dbb2",
    "deploy/nixos/qemu-evidence/collect-evidence.sh": "ac5fff6813085f22cd8f3ca2709f85ab92ad2754b282e3cda26aa32be4353ff8",
    "deploy/nixos/qemu-evidence/build-images.sh": "a0bb61389a80c0fb6518043e558e451a06c5dfb913a72170af1d896f28e21a88",
    "deploy/nixos/dev-trust/root-hash-dev-test.crt": "418702f8e3af31e90ec317776153beeeda4be61e489366379cab3a4a76455896",
    "deploy/nixos/dev-trust/root-hash-dev-test.key": "ca6cdbcf2f58cc20de6e45e63e387be37fc9d46e21d0e6e1212e6c9a0cd0dcd8",
    "deploy/nixos/dev-trust/root-hash-untrusted-dev-test.crt": "baf9bb141cf6c289964a6bf0e07cb5490be7ecc78bba27cdca484c3a73ba547d",
    "deploy/nixos/dev-trust/root-hash-untrusted-dev-test.key": "c1dd51e8357097ba31db0a1cc8c125cc3c7b95235c23ae49b82f74a76db61271",
    "deploy/nixos/dev-trust/fixture-reviewer-dev-test.key": "13e304be3dcd95deabdec86d509f289e06aadbc60a033f6db33917632250f0de",
    "deploy/nixos/dev-trust/evidence-reviewer-dev-test.id": "d9b66f440ba91f95bc91a62dc1e52adb01c796dd26017698d3d4ed87cab398c8",
    "deploy/sysctl.d/60-piglor-sandbox.conf": "b0c1bded474cb544f26bd1126c4b4397c6c776e8b9cc3b09be2708152295b026",
}
CHECKOUT_STEP = {"uses": CHECKOUT, "with": {"persist-credentials": False}}
INSTALL_NIX_STEP = {"name": "Install the hash-pinned Nix release",
                    "run": "bash scripts/install-pinned-nix.sh"}
# The pull-request paths that make ci.yml call the workflow.
SCOPE_PATHS = [
    WORKFLOW,
    ".github/workflows/ci.yml",
    SCOPE_FILTER,
    KERNEL_CACHE_WORKFLOW,
    "deploy/nixos/**",
    "deploy/sysctl.d/**",
    "Cargo.lock",
    "Cargo.toml",
    "apps/pos-sandbox-evidence-adapter/**",
    "apps/pos-sandboxd/**",
    "crates/pos-reference/**",
    "crates/pos-conformance/tests/vectors/provider-cases-v1.json",
    "fixtures/conformance/**",
    "scripts/check_provider_conformance.py",
    "scripts/check_qemu_closure_evidence.py",
    "scripts/test_check_qemu_closure_evidence.py",
    "scripts/qemu_timeout_proof.py",
    "scripts/test_qemu_timeout_proof.py",
    "scripts/generate_pmf1_golden_vectors.py",
    "scripts/provider_conformance_report.py",
    "scripts/provider_records.py",
    "scripts/check_qemu_closure_workflow_policy.py",
    "scripts/test_check_qemu_closure_workflow_policy.py",
    "scripts/check_asan_ci_policy.py",
    "scripts/ci_stage_policy.py",
    "scripts/check_owner_runtime_custody_policy.py",
    "scripts/install-pinned-nix.sh",
    "scripts/qemu-closure-evidence.sh",
    "scripts/qemu_qmp_query_kvm.py",
    "scripts/test_qemu_closure_evidence_producer.py",
    "scripts/qemu-kernel-cache.sh",
]
VERDICT_RUN = (
    'expected=success\n'
    'if [[ "${QUICK}" == true ]]; then expected=skipped; fi\n'
    'if [[ "${EVIDENCE_RESULT}" != "${expected}" ]]; then\n'
    '  echo "::error::evidence is ${EVIDENCE_RESULT}, expected ${expected}"\n'
    '  exit 1\n'
    'fi\n'
)
ARCHITECTURES = {"fail-fast": False, "matrix": {"include": [
    {"architecture": "x86_64", "runner": "ubuntu-24.04"},
    {"architecture": "aarch64", "runner": "ubuntu-24.04-arm"},
]}}
POLICY_JOB = {
    "runs-on": "ubuntu-24.04", "timeout-minutes": 5,
    "steps": [
        CHECKOUT_STEP,
        {"name": "Enforce the evidence workflow and producer pins",
         "run": "python scripts/check_qemu_closure_workflow_policy.py"},
        {"name": "Test the evidence workflow policy",
         "run": "python scripts/test_check_qemu_closure_workflow_policy.py"},
        {"name": "Test the evidence checker",
         "run": "python scripts/test_check_qemu_closure_evidence.py"},
        {"name": "Test the independent timeout proof oracle",
         "run": "python scripts/test_qemu_timeout_proof.py"},
        {"name": "Test the evidence producer",
         "run": "python scripts/test_qemu_closure_evidence_producer.py"},
    ],
}
EXPECTED = {
    "name": "qemu-closure-evidence",
    True: {
        "workflow_call": None,
    },
    "permissions": {"contents": "read"},
    "env": {"RUSTUP_AUTO_INSTALL": "0"},
    "concurrency": {"group": "qemu-closure-evidence-${{ github.ref }}", "cancel-in-progress": True},
    "jobs": {
        "policy": POLICY_JOB,
        "evidence": {
            "name": "evidence (${{ matrix.architecture }})",
            "needs": "policy",
            "if": "${{ github.event_name == 'pull_request' && " + NOT_QUICK + " }}",
            "strategy": ARCHITECTURES,
            "runs-on": "${{ matrix.runner }}",
            "timeout-minutes": 345,
            "env": {"EVIDENCE_ARCHITECTURE": "${{ matrix.architecture }}",
                    "EVIDENCE_PR_HEAD_SHA": "${{ github.event.pull_request.head.sha }}"},
            "steps": [
                CHECKOUT_STEP,
                EXPECTED_SDK_HEADROOM_STEP,
                INSTALL_NIX_STEP,
                {"name": "Fetch the signed kernel built on main", "id": "kernel-cache", "env": RELEASE_ENV,
                 "run": 'if ! bash scripts/qemu-kernel-cache.sh fetch "${EVIDENCE_ARCHITECTURE}"'
                        f' {KERNEL_CACHE_DIR} >>"${{GITHUB_OUTPUT}}"; then\n'
                        "  echo '::warning::qemu-kernel-cache fetch failed: building the kernel from source.'\n"
                        "  echo 'hit=false' >>\"${GITHUB_OUTPUT}\"\n"
                        "fi\n"},
                {"name": "Note a kernel cache miss",
                 "if": "${{ steps.kernel-cache.outputs.hit != 'true' }}",
                 "run": "echo 'qemu-kernel-cache miss, so the kernel is built from source.'"
                        ' >>"${GITHUB_STEP_SUMMARY}"'},
                {"name": "Import the signed kernel",
                 "if": "${{ steps.kernel-cache.outputs.hit == 'true' }}",
                 "run": 'if ! bash scripts/qemu-kernel-cache.sh import "${EVIDENCE_ARCHITECTURE}"'
                        f' {KERNEL_CACHE_DIR}; then\n'
                        "  echo '::warning::qemu-kernel-cache refused: building the kernel from source.'\n"
                        "  echo 'qemu-kernel-cache refused: the kernel was built from source.'"
                        ' >>"${GITHUB_STEP_SUMMARY}"\n'
                        "fi\n"},
                {"name": "Build the pinned guest and record its store identities",
                 "run": f'bash scripts/qemu-closure-evidence.sh build "${{EVIDENCE_ARCHITECTURE}}" {EVIDENCE}'},
                {"name": "Boot the guest under QEMU TCG without network",
                 "run": f'bash scripts/qemu-closure-evidence.sh boot "${{EVIDENCE_ARCHITECTURE}}" {EVIDENCE}'},
                {"name": "Check the recorded evidence",
                 "run": "python scripts/check_qemu_closure_evidence.py"
                        ' --architecture "${EVIDENCE_ARCHITECTURE}"'
                        " --certificate deploy/nixos/dev-trust/root-hash-dev-test.crt"
                        " --untrusted-certificate deploy/nixos/dev-trust/root-hash-untrusted-dev-test.crt"
                        " --flake-lock deploy/nixos/flake.lock"
                        ' --reviewer-key-id "$(cat deploy/nixos/dev-trust/evidence-reviewer-dev-test.id)"'
                        ' --verdict "${RUNNER_TEMP}/qemu-closure-evidence/checker-verdict.json"'
                        f" {EVIDENCE}\n"},
                {"name": "Judge the provider conformance cases",
                 "run": "python scripts/check_provider_conformance.py"
                        " --require-run cancel-before-release,cancel-while-running,revoked-while-running,revoked-before-admission,missing-host-feature,concurrent-attempts,broker-crash-recovery"
                        " crates/pos-conformance/tests/vectors/provider-cases-v1.json"
                        ' "${RUNNER_TEMP}/qemu-closure-evidence/guest/provider-cases"\n'},
                {"name": "Hash every evidence file",
                 "run": f"bash scripts/qemu-closure-evidence.sh seal {EVIDENCE}"},
                {"name": "Publish the hashed evidence", "uses": UPLOAD, "with": {
                    "name": f"qemu-closure-evidence-{ARTIFACT_SUFFIX}",
                    "path": "${{ runner.temp }}/qemu-closure-evidence/",
                    "if-no-files-found": "error", "retention-days": 90,
                }},
                {"name": "Retain failed-run diagnostics, which are not evidence",
                 "if": "${{ !success() }}", "uses": UPLOAD, "with": {
                     "name": f"qemu-closure-diagnostics-{ARTIFACT_SUFFIX}",
                     "path": "${{ runner.temp }}/qemu-closure-evidence/",
                     "if-no-files-found": "ignore", "retention-days": 7,
                 }},
            ],
        },
        "verdict": {
            "name": "evidence verdict",
            "needs": ["policy", "evidence"],
            "if": "${{ !cancelled() }}",
            "runs-on": "ubuntu-24.04",
            "timeout-minutes": 5,
            "steps": [
                {"name": "Require the evidence unless the pull request is a draft",
                 "env": {"EVIDENCE_RESULT": "${{ needs.evidence.result }}", "QUICK": QUICK_ENV},
                 "run": VERDICT_RUN},
            ],
        },
        "kernel-cache-selftest": {
            "name": "kernel cache self-test",
            "needs": "policy",
            "if": "${{ github.event_name == 'pull_request' }}",
            "runs-on": "ubuntu-24.04",
            "timeout-minutes": 20,
            "steps": [
                CHECKOUT_STEP,
                INSTALL_NIX_STEP,
                {"name": "Sign, verify and import a throwaway path",
                 "run": 'bash scripts/qemu-kernel-cache.sh selftest "${RUNNER_TEMP}/qemu-kernel-cache-selftest"'},
            ],
        },
    },
}
KERNEL_CACHE_EXPECTED = {
    "name": "qemu-kernel-cache",
    True: {
        "push": {"branches": ["main"], "paths": [
            KERNEL_CACHE_WORKFLOW,
            "deploy/nixos/**",
            "scripts/install-pinned-nix.sh",
            "scripts/qemu-kernel-cache.sh",
        ]},
    },
    "permissions": {"contents": "read"},
    "env": {"RUSTUP_AUTO_INSTALL": "0"},
    "concurrency": {"group": "qemu-kernel-cache-${{ github.ref }}", "cancel-in-progress": False},
    "jobs": {
        "policy": POLICY_JOB,
        "kernel-cache": {
            "name": "kernel cache",
            "needs": "policy",
            "environment": "qemu-kernel-cache",
            "permissions": {"contents": "write"},
            "strategy": ARCHITECTURES,
            "runs-on": "${{ matrix.runner }}",
            "timeout-minutes": 345,
            "env": {"EVIDENCE_ARCHITECTURE": "${{ matrix.architecture }}"},
            "steps": [
                CHECKOUT_STEP,
                EXPECTED_SDK_HEADROOM_STEP,
                INSTALL_NIX_STEP,
                {"name": "Fetch the published kernel", "id": "kernel-fetch", "env": RELEASE_ENV,
                 "run": 'bash scripts/qemu-kernel-cache.sh fetch "${EVIDENCE_ARCHITECTURE}"'
                        f' {KERNEL_CACHE_DIR} >>"${{GITHUB_OUTPUT}}"'},
                {"name": "Verify the published kernel",
                 "if": "${{ steps.kernel-fetch.outputs.hit == 'true' }}",
                 "run": f'bash scripts/qemu-kernel-cache.sh verify "${{EVIDENCE_ARCHITECTURE}}" {KERNEL_CACHE_DIR}'},
                {"name": "Build the kernel",
                 "if": "${{ steps.kernel-fetch.outputs.hit != 'true' }}",
                 "run": 'bash scripts/qemu-kernel-cache.sh build "${EVIDENCE_ARCHITECTURE}"'},
                {"name": "Sign the kernel",
                 "if": "${{ steps.kernel-fetch.outputs.hit != 'true' }}",
                 "env": {"QEMU_KERNEL_CACHE_SIGNING_KEY": "${{ secrets.QEMU_KERNEL_CACHE_SIGNING_KEY }}"},
                 "run": f'bash scripts/qemu-kernel-cache.sh export "${{EVIDENCE_ARCHITECTURE}}" {KERNEL_CACHE_DIR}'},
                {"name": "Publish the signed kernel",
                 "if": "${{ steps.kernel-fetch.outputs.hit != 'true' }}", "env": RELEASE_ENV,
                 "run": f'bash scripts/qemu-kernel-cache.sh publish "${{EVIDENCE_ARCHITECTURE}}" {KERNEL_CACHE_DIR}'},
                {"name": "Prune week-old kernel assets", "env": RELEASE_ENV,
                 "run": 'bash scripts/qemu-kernel-cache.sh prune "${EVIDENCE_ARCHITECTURE}"'},
            ],
        },
    },
}


class PolicyError(ValueError):
    """The evidence workflow or a producer differs from the reviewed program."""


def load_workflow(text: str) -> dict:
    try:
        value = yaml.load(text, Loader=UniqueKeys)
    except (yaml.YAMLError, TypeError, CustodyPolicyError) as error:
        raise PolicyError(f"invalid evidence workflow: {error}") from error
    if not isinstance(value, dict):
        raise PolicyError("evidence workflow must be a mapping")
    return value


VECTOR = "crates/pos-conformance/tests/vectors/provider-cases-v1.json"
GUEST = "deploy/nixos/qemu-evidence/guest.nix"
COLLECTOR = "deploy/nixos/qemu-evidence/collect-evidence.sh"


def check_guest_cases(producers: dict[str, str]) -> None:
    """The guest must produce every driven control and admission case.

    A case table or collector that drifted from the vector then fails the judge instead of
    leaving the case unrun.
    """
    driven = {case["id"]: case["act"] for case in json.loads(producers[VECTOR])["cases"]
              if case["runner"] in ("control", "admission")}
    listed = re.search(r"guestActs = \[(.*?)\];", producers[GUEST], re.DOTALL)
    acts = set(re.findall(r'"([^"]+)"', listed.group(1))) if listed else set()
    if acts != set(driven.values()):
        raise PolicyError("the guest case table does not run the control and admission cases")
    for case_id in driven:
        if f"{case_id})" not in producers[COLLECTOR]:
            raise PolicyError(f"the guest does not run the case {case_id}")


def load_scope(text: str) -> object:
    return load_workflow(text).get("qemu_closure")


def check(workflow: dict, kernel_cache: dict, producers: dict[str, str], scope: object) -> None:
    if not same_graph(workflow, EXPECTED):
        raise PolicyError("evidence workflow differs from the reviewed execution graph")
    if not same_graph(kernel_cache, KERNEL_CACHE_EXPECTED):
        raise PolicyError("kernel cache workflow differs from the reviewed execution graph")
    if not same_graph(scope, SCOPE_PATHS):
        raise PolicyError("evidence lane scope differs from the reviewed paths")
    if producers.keys() != PRODUCER_SHA256.keys():
        raise PolicyError("evidence producer set changed")
    for name, expected in PRODUCER_SHA256.items():
        if hashlib.sha256(producers[name].encode("utf-8")).hexdigest() != expected:
            raise PolicyError(f"evidence producer differs from the reviewed program: {name}")
    check_guest_cases(producers)


def check_repository(root: pathlib.Path = ROOT) -> None:
    check(load_workflow((root / WORKFLOW).read_text(encoding="utf-8")),
          load_workflow((root / KERNEL_CACHE_WORKFLOW).read_text(encoding="utf-8")),
          {name: (root / name).read_text(encoding="utf-8") for name in PRODUCER_SHA256},
          load_scope((root / SCOPE_FILTER).read_text(encoding="utf-8")))


def main() -> int:
    try:
        check_repository()
    except (PolicyError, OSError, UnicodeError) as error:
        print(f"qemu closure evidence policy: {error}", file=sys.stderr)
        return 1
    print("qemu closure evidence graphs and producer pins hold")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
