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

import qemu_accelerator as accel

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
    def check(self, text, args, query, architecture="x86_64", event="pull_request") -> str:
        return accel.check(text, args, query, architecture, event)

    def refused(self, *arguments, **keywords) -> None:
        with self.assertRaises(accel.AcceleratorError):
            self.check(*arguments, **keywords)

    def test_record_argv_and_qemu_answer_that_agree_are_accepted(self) -> None:
        kvm = record("kvm", accel.KVM_USABLE, group=993)
        self.assertEqual(self.check(kvm, ["-accel", "kvm"], answer(True)), "kvm")
        self.assertEqual(self.check(record(), ["-accel", "tcg"], answer(False)), "tcg")
        scheduled = record(reason=accel.DAILY_RUN, event="schedule")
        self.assertEqual(
            self.check(scheduled, ["-accel", "tcg"], answer(False), event="schedule"), "tcg"
        )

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
                self.assertNotIn("if", job)
                self.assertNotIn("permissions", job)
                self.assertEqual(job["env"]["EVIDENCE_EVENT"], "${{ github.event_name }}")
                self.assertEqual(
                    job["env"]["EVIDENCE_PR_HEAD_SHA"], "${{ github.event.pull_request.head.sha }}"
                )
                (checked,) = [step["run"] for step in job["steps"]
                              if step.get("name") == "Check the recorded evidence"]
                self.assertIn('--event "${EVIDENCE_EVENT}"', checked)
                self.assertNotIn("continue-on-error", text)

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


if __name__ == "__main__":
    unittest.main()
