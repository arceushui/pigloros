#!/usr/bin/env python3
"""The accelerator choice, its verification, and which run uses which one."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import tempfile
import types
import unittest
from unittest import mock

import yaml

import ci_stage_policy as stages
import qemu_accelerator as accel
import test_qemu_guest_sources as guest_sources

ROOT = pathlib.Path(__file__).resolve().parent.parent
LANES = ("non-interference", "plugin-conformance")


def device(group: int = 993):
    return lambda _: types.SimpleNamespace(st_gid=group)


def missing(_: str):
    raise FileNotFoundError


def probe_giving(plain, grouped=None):
    """Return `plain` without a supplementary group and `grouped` with one."""
    return lambda uid, gid, group, path: plain if group is None else grouped


def forbidden(*_):
    raise AssertionError("the device must not be looked at")


def select(architecture="x86_64", event="pull_request", probe=None, status=None) -> dict:
    return accel.select(architecture, event, 1001, 1001,
                        probe=probe or probe_giving(accel.KVM_USABLE), status=status or device())


def record(accelerator="tcg", reason=accel.ABSENT, event="pull_request",
           architecture="x86_64", group=None, **extra) -> str:
    return json.dumps({"accelerator": accelerator, "architecture": architecture, "event": event,
                       "group": group, "reason": reason, **extra})


def groups(*held) -> str:
    return "Groups:\t" + "".join(f"{group} " for group in held) + "\n"


def answer(enabled) -> str:
    return json.dumps({"return": {"enabled": enabled, "present": True}})


class Selection(unittest.TestCase):
    def test_an_x86_64_pull_request_uses_kvm_when_it_is_usable(self) -> None:
        chosen = select()
        self.assertEqual((chosen["accelerator"], chosen["group"]), ("kvm", None))
        chosen = select(probe=probe_giving(accel.CANNOT_OPEN, accel.KVM_USABLE))
        self.assertEqual((chosen["accelerator"], chosen["group"]), ("kvm", 993))
        self.assertIsNone(accel.warning(chosen))

    def test_an_unusable_device_selects_tcg_and_warns_with_the_reason(self) -> None:
        root_group_only = probe_giving(accel.CANNOT_OPEN, accel.KVM_USABLE)
        cases = (
            (select(status=missing), accel.ABSENT),
            (select(probe=probe_giving(accel.CANNOT_OPEN, accel.CANNOT_OPEN)), accel.CANNOT_OPEN),
            (select(probe=probe_giving(accel.NO_VM)), accel.NO_VM),
            (select(probe=probe_giving(accel.CANNOT_OPEN, accel.NO_VM)), accel.NO_VM),
            # Root's group is never given to QEMU, even if it would open the device.
            (select(probe=root_group_only, status=device(group=0)), accel.CANNOT_OPEN),
        )
        for chosen, reason in cases:
            with self.subTest(reason=reason):
                self.assertEqual(
                    (chosen["accelerator"], chosen["reason"], chosen["group"]),
                    ("tcg", reason, None),
                )
                self.assertIn(f"::warning::KVM is not usable ({reason})", accel.warning(chosen))

    def test_other_runs_use_tcg_without_looking_at_the_device(self) -> None:
        for architecture, event, reason in (
            ("aarch64", "pull_request", accel.AARCH64),
            ("x86_64", "schedule", accel.DAILY_RUN),
            ("x86_64", "workflow_dispatch", accel.EXTRA_RUN),
        ):
            with self.subTest(architecture=architecture, event=event):
                chosen = select(architecture, event, probe=forbidden, status=forbidden)
                self.assertEqual((chosen["accelerator"], chosen["reason"]), ("tcg", reason))
                self.assertIsNone(accel.warning(chosen))
        with self.assertRaises(accel.AcceleratorError):
            select(event="push")

    def test_the_probe_runs_as_the_launched_user_and_groups(self) -> None:
        with mock.patch.object(subprocess, "run") as run:
            run.return_value = types.SimpleNamespace(returncode=0)
            self.assertEqual(accel.probe(1001, 118, None, "/dev/kvm"), accel.KVM_USABLE)
            run.return_value = types.SimpleNamespace(returncode=4)
            self.assertEqual(accel.probe(1001, 118, 993, "/dev/kvm"), accel.NO_VM)
            run.return_value = types.SimpleNamespace(returncode=1)
            with self.assertRaises(accel.AcceleratorError):
                accel.probe(1001, 118, None, "/dev/kvm")
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(commands[0][:6], ["sudo", "-n", "setpriv", "--reuid=1001",
                                           "--regid=118", "--clear-groups"])
        self.assertEqual(commands[1][5], "--groups=993")
        self.assertEqual(commands[1][-2:], ["probe", "/dev/kvm"])

    def test_usable_needs_both_an_open_device_and_a_new_vm(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            node = pathlib.Path(directory) / "kvm"
            self.assertEqual(accel.probe_device(str(node)), 3)
            node.write_bytes(b"")
            # A regular file opens but cannot create a VM.
            self.assertEqual(accel.probe_device(str(node)), 4)
            with mock.patch.object(accel.fcntl, "ioctl") as ioctl:
                ioctl.return_value = os.open(node, os.O_RDONLY)
                self.assertEqual(accel.main(["probe", str(node)]), 0)
            self.assertEqual(ioctl.call_args.args[1:], (accel.KVM_CREATE_VM, 0))


class Verification(unittest.TestCase):
    def check(self, text, args, query, architecture="x86_64", event="pull_request",
              held=None) -> str:
        status = groups() if held is None else held
        return accel.check(text, args, status, query, architecture, event)

    def refused(self, *arguments, **keywords) -> None:
        with self.assertRaises(accel.AcceleratorError):
            self.check(*arguments, **keywords)

    def test_record_argv_and_qemu_answer_that_agree_are_accepted(self) -> None:
        kvm = record("kvm", accel.KVM_USABLE, group=993)
        self.assertEqual(
            self.check(kvm, ["-accel", "kvm"], answer(True), held=groups(993)), "kvm"
        )
        self.assertEqual(self.check(record(), ["-accel", "tcg"], answer(False)), "tcg")
        scheduled = record(reason=accel.DAILY_RUN, event="schedule")
        self.assertEqual(
            self.check(scheduled, ["-accel", "tcg"], answer(False), event="schedule"), "tcg"
        )

    def test_qemu_holds_exactly_the_recorded_group(self) -> None:
        grouped = record("kvm", accel.KVM_USABLE, group=993)
        for held in (groups(), groups(993, 4), groups(994), "", "Uid:\t993\n"):
            with self.subTest(held=held):
                self.refused(grouped, ["-accel", "kvm"], answer(True), held=held)
        self.refused(record(), ["-accel", "tcg"], answer(False), held=groups(993))
        self.refused(
            record("kvm", accel.KVM_USABLE), ["-accel", "kvm"], answer(True), held=groups(993)
        )

    def test_a_duplicate_key_is_refused(self) -> None:
        doubled = record()[:-1] + ', "accelerator": "tcg"}'
        self.refused(doubled, ["-accel", "tcg"], answer(False))
        self.refused(record(), ["-accel", "tcg"], '{"return": {"enabled": true, "enabled": false}}')

    def test_any_disagreement_is_refused(self) -> None:
        kvm = record("kvm", accel.KVM_USABLE)
        self.refused(kvm, ["-accel", "tcg"], answer(True))
        self.refused(kvm, ["-accel", "kvm"], answer(False))
        self.refused(record(), ["-accel", "tcg"], answer(True))
        self.refused(record(), ["-accel", "kvm"], answer(True))

    def test_any_other_accelerator_choice_in_argv_is_refused(self) -> None:
        for args in (
            [],
            ["-accel"],
            ["-accel", "kvm:tcg"],
            ["-accel", "tcg,thread=multi"],
            ["-accel", "tcg", "-accel", "kvm"],
            ["-accel", "tcg", "--accel", "kvm"],
            ["-accel", "tcg", "-enable-kvm"],
            ["-accel", "tcg", "--enable-kvm"],
            ["-accel", "tcg", "-machine", "accel=kvm"],
            ["-accel", "tcg", "-M", "pc,accel=hvf"],
        ):
            with self.subTest(args=args):
                self.refused(record(), args, answer(False))

    def test_a_disallowed_record_is_refused(self) -> None:
        cases = (
            (record("hvf"), "x86_64", "pull_request"),
            (record(extra=1), "x86_64", "pull_request"),
            (record(reason="because"), "x86_64", "pull_request"),
            (record("kvm", accel.ABSENT), "x86_64", "pull_request"),
            (record(group=993), "x86_64", "pull_request"),
            (record("kvm", accel.KVM_USABLE, group=0), "x86_64", "pull_request"),
            (record("kvm", accel.KVM_USABLE, group=True), "x86_64", "pull_request"),
            (record(event="schedule"), "x86_64", "pull_request"),
            (record(architecture="aarch64"), "x86_64", "pull_request"),
            (record("kvm", accel.KVM_USABLE, architecture="aarch64"), "aarch64", "pull_request"),
            (record("kvm", accel.KVM_USABLE, event="schedule"), "x86_64", "schedule"),
            (record(event="schedule"), "x86_64", "schedule"),
            (record(reason=accel.DAILY_RUN, event="workflow_dispatch"), "x86_64",
             "workflow_dispatch"),
            (record(), "x86_64", "push"),
            ("[]", "x86_64", "pull_request"),
            ("", "x86_64", "pull_request"),
        )
        for text, architecture, event in cases:
            with self.subTest(record=text, event=event), self.assertRaises(accel.AcceleratorError):
                accel.check_record(text, architecture, event)


class Lanes(unittest.TestCase):
    def test_each_lane_runs_on_pull_requests_daily_and_on_request(self) -> None:
        for lane in LANES:
            with self.subTest(lane=lane):
                text = (ROOT / f".github/workflows/{lane}-qemu.yml").read_text(encoding="utf-8")
                workflow = yaml.load(text, Loader=yaml.BaseLoader)
                self.assertEqual(set(workflow["on"]), {"pull_request", "schedule", "workflow_dispatch"})
                (schedule,) = workflow["on"]["schedule"]
                self.assertEqual(set(schedule), {"cron"})
                self.assertRegex(schedule["cron"], r"^\d+ \d+ \* \* \*$")
                self.assertEqual(workflow["permissions"], {"contents": "read"})
                self.assertIn("github.event_name", workflow["concurrency"]["group"])
                job = workflow["jobs"]["evidence"]
                # Only a draft pull request leaves the evidence out.
                self.assertEqual(
                    " ".join(job["if"].split()), "${{ " + stages.NOT_QUICK + " }}")
                self.assertNotIn("permissions", job)
                self.assertEqual(job["env"]["EVIDENCE_EVENT"], "${{ github.event_name }}")
                self.assertEqual(
                    job["env"]["EVIDENCE_PR_HEAD_SHA"], "${{ github.event.pull_request.head.sha }}"
                )
                (checked,) = [step["run"] for step in job["steps"]
                              if step.get("name") == "Check the recorded evidence"]
                self.assertIn('--event "${EVIDENCE_EVENT}"', checked)
                self.assertNotIn("continue-on-error", text)

    def test_pull_requests_build_both_plugin_architectures(self) -> None:
        text = (ROOT / ".github/workflows/plugin-conformance-qemu.yml").read_text(encoding="utf-8")
        include = yaml.load(text, Loader=yaml.BaseLoader)["jobs"]["evidence"]["strategy"]["matrix"]["include"]
        pull_request = json.loads(include.split("&& '")[1].split("'")[0])
        self.assertEqual(
            [entry["architecture"] for entry in pull_request], ["x86_64", "aarch64"]
        )

    def test_the_selection_files_trigger_and_are_recorded(self) -> None:
        files = {"scripts/qemu_accelerator.py", "scripts/test_qemu_accelerator.py",
                 "deploy/nixos/qemu-accelerator.nix"}
        for lane in LANES:
            with self.subTest(lane=lane):
                script = (ROOT / f"scripts/qemu-{lane}.sh").read_text(encoding="utf-8")
                self.assertLessEqual(files, guest_sources.recorded_files(script))
                text = (ROOT / f".github/workflows/{lane}-qemu.yml").read_text(encoding="utf-8")
                patterns = guest_sources.pull_request_paths(text)
                self.assertEqual(guest_sources.untriggered(files, patterns), set())

    def test_artifacts_are_named_after_the_selected_accelerator(self) -> None:
        for lane in LANES:
            text = (ROOT / f".github/workflows/{lane}-qemu.yml").read_text(encoding="utf-8")
            steps = yaml.load(text, Loader=yaml.BaseLoader)["jobs"]["evidence"]["steps"]
            names = [step["with"]["name"] for step in steps
                     if step.get("uses", "").startswith("actions/upload-artifact@")]
            self.assertEqual(len(names), 2)
            for name in names:
                self.assertTrue(
                    name.endswith("-${{ steps.boot.outputs.accelerator || 'unselected' }}"), name
                )
            self.assertEqual(
                [step["run"].split()[2] for step in steps if step.get("id") == "boot"], ["boot"]
            )

    def test_the_daily_run_is_x86_64_only(self) -> None:
        for lane in LANES:
            text = (ROOT / f".github/workflows/{lane}-qemu.yml").read_text(encoding="utf-8")
            matrix = yaml.load(text, Loader=yaml.BaseLoader)["jobs"]["evidence"]["strategy"]["matrix"]
            include = matrix["include"]
            if isinstance(include, str):
                daily = include.split("|| '")[1].split("'")[0]
                include = json.loads(daily)
            self.assertEqual([entry["architecture"] for entry in include], ["x86_64"])

    def test_each_producer_selects_once_before_boot_and_never_retries(self) -> None:
        for lane in LANES:
            with self.subTest(lane=lane):
                script = (ROOT / f"scripts/qemu-{lane}.sh").read_text(encoding="utf-8")
                self.assertEqual(script.count('scripts/qemu_accelerator.py" '), 1)
                self.assertEqual(script.count("PIGLOR_QEMU_ACCEL="), 1)
                self.assertLess(script.index('scripts/qemu_accelerator.py" '),
                                script.index("sudo unshare --net"))

    def test_only_the_x86_64_runner_takes_an_accelerator(self) -> None:
        shared = (ROOT / "deploy/nixos/qemu-accelerator.nix").read_text(encoding="utf-8")
        self.assertIn('"-machine virt,gic-version=max -accel tcg"', shared)
        self.assertIn("""''-accel "$PIGLOR_QEMU_ACCEL"''""", shared)
        self.assertNotIn("-accel kvm", shared)
        # Without this line the x86_64 runner would have no guard at all.
        self.assertIn(
            """${lib.optionalString (!isAarch64) ''sed -i '1r ${guard}' "$out/bin/${runner}"''}""",
            shared,
        )
        closure = (ROOT / "deploy/nixos/qemu-evidence/guest.nix").read_text(encoding="utf-8")
        self.assertNotIn("PIGLOR_QEMU_ACCEL", closure)

    def test_the_runner_guard_admits_only_the_two_values(self) -> None:
        shared = (ROOT / "deploy/nixos/qemu-accelerator.nix").read_text(encoding="utf-8")
        start = shared.index('"piglor-qemu-accelerator-guard" \'\'\n')
        body = shared[shared.index("\n", start) + 1:shared.index("\n  '';\n", start)]
        guard = body.replace("''${", "${")
        for value, expected in (("tcg", 0), ("kvm", 0), ("kvm:tcg", 1), ("", 1), (None, 1)):
            env = {"PATH": os.environ["PATH"]}
            if value is not None:
                env["PIGLOR_QEMU_ACCEL"] = value
            with self.subTest(value=value), tempfile.TemporaryDirectory() as directory:
                done = subprocess.run(["bash", "-c", guard], env=env, cwd=directory,
                                      capture_output=True, check=False)
                self.assertEqual(done.returncode, expected)


# Source a producer, replace what needs a real guest, and record the launch command.
BOOT = r"""
source "$1"
require_architecture() { :; }
store_path() { printf '%s\n' "${FAKE}"; }
python3() { cat "${FAKE}/record"; }
sudo() { if [[ $1 == unshare ]]; then printf '%s\n' "$@" >"${FAKE}/launch"; fi; }
sleep() { :; }
ps() { :; }
finish_boot() { wait "$1"; rm -rf -- "$5"; }
boot x86_64 "${FAKE}"
"""


def run_bash(script: str, lane: str, env: dict) -> None:
    producer = str(ROOT / f"scripts/qemu-{lane}.sh")
    done = subprocess.run(["bash", "-c", script, "test", producer], check=False,
                          env={"PATH": os.environ["PATH"], **env}, capture_output=True, text=True)
    if done.returncode != 0:
        raise AssertionError(done.stderr)


class Producers(unittest.TestCase):
    def test_qemu_is_launched_with_the_recorded_accelerator_and_group_only(self) -> None:
        cases = (
            (record(), "--clear-groups", "tcg"),
            (record("kvm", accel.KVM_USABLE), "--clear-groups", "kvm"),
            (record("kvm", accel.KVM_USABLE, group=993), "--groups=993", "kvm"),
        )
        for lane in LANES:
            for text, option, accelerator in cases:
                with self.subTest(lane=lane, option=option, accelerator=accelerator), \
                        tempfile.TemporaryDirectory() as directory:
                    fake = pathlib.Path(directory)
                    (fake / "host").mkdir()
                    (fake / "bin").mkdir()
                    (fake / "bin/run-guest-vm").write_text("", encoding="utf-8")
                    (fake / "record").write_text(text, encoding="utf-8")
                    run_bash(BOOT, lane, {
                        "FAKE": directory, "HOME": directory, "EVIDENCE_EVENT": "pull_request",
                        "GITHUB_OUTPUT": f"{directory}/output",
                        "GITHUB_STEP_SUMMARY": f"{directory}/summary",
                    })
                    launch = (fake / "launch").read_text(encoding="utf-8").splitlines()
                    start = launch.index("setpriv")
                    self.assertEqual(launch[start + 3 : start + 5], [option, "--"])
                    self.assertEqual(
                        [arg for arg in launch if arg.startswith("PIGLOR_QEMU_ACCEL=")],
                        [f"PIGLOR_QEMU_ACCEL={accelerator}"],
                    )
                    self.assertEqual(
                        (fake / "output").read_text(encoding="utf-8"),
                        f"accelerator={accelerator}\n",
                    )
                    self.assertIn(
                        f"`{accelerator}` (`{json.loads(text)['reason']}`)",
                        (fake / "summary").read_text(encoding="utf-8"),
                    )

    def test_the_groups_of_the_running_process_are_recorded(self) -> None:
        script = 'source "$1"; sudo() { "$@"; }; record_qemu "$$" "${FAKE}"'
        for lane in LANES:
            with self.subTest(lane=lane), tempfile.TemporaryDirectory() as directory:
                (pathlib.Path(directory) / "host").mkdir()
                run_bash(script, lane, {"FAKE": directory})
                recorded = (pathlib.Path(directory) / "host/qemu-groups").read_text(encoding="utf-8")
                fields = recorded.split()
                self.assertEqual(fields[0], "Groups:")
                self.assertEqual({int(group) for group in fields[1:]}, set(os.getgroups()))

    def test_only_a_pull_request_records_its_head_and_merge_parents(self) -> None:
        script = 'source "$1"; record_provenance "${FAKE}"'
        head = "a" * 40
        for lane in LANES:
            for event, expected in (("pull_request", [head]), ("schedule", []),
                                    ("workflow_dispatch", [])):
                with self.subTest(lane=lane, event=event), \
                        tempfile.TemporaryDirectory() as directory:
                    (pathlib.Path(directory) / "host").mkdir()
                    run_bash(script, lane, {
                        "FAKE": directory, "EVIDENCE_EVENT": event, "GITHUB_SHA": "b" * 40,
                        "EVIDENCE_PR_HEAD_SHA": head if event == "pull_request" else "",
                    })
                    lines = [line.split("\t") for line in
                             (pathlib.Path(directory) / "host/provenance")
                             .read_text(encoding="utf-8").splitlines()]
                    self.assertEqual(
                        [value for key, value, *_ in lines if key == "pr-head-sha"], expected
                    )
                    parents = [line for line in lines if line[0] == "merge-parent"]
                    self.assertEqual(bool(parents), event == "pull_request")


if __name__ == "__main__":
    unittest.main()
