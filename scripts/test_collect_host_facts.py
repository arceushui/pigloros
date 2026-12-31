#!/usr/bin/env python3
"""Tests for the host facts collector, on a made-up host."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import collect_host_facts as facts
import make_release_table as make

UNIT_PATH = "/usr/lib/systemd/system/piglor-gateway.service"
PID = "42"
STATUS = "Name:\tpiglor-gateway\n" + "".join(f"{name}:\t0\n" for name in facts.STATUS_LINES)


class FakeHost(facts.Host):
    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.answers: dict[tuple[str, ...], tuple[int, str]] = {}
        for name, command in facts.COMMANDS.items():
            self.answers[command] = (0, f"{name} output\n")
        for name, command in facts.ANSWERS.items():
            self.answers[command] = (1, f"{name} answer\n")
        self.answers[(facts.PROGRAM, "version")] = (0, "piglor-gateway 0.0.0\n")
        show = ("systemctl", "show", facts.UNIT, "-p")
        self.answers[(*show, "FragmentPath", "--value")] = (0, f"{UNIT_PATH}\n")
        self.answers[(*show, facts.UNIT_PROPERTIES)] = (0, f"FragmentPath={UNIT_PATH}\n")
        self.answers[(*show, "MainPID", "--value")] = (0, f"{PID}\n")
        self.ran: list[tuple[str, ...]] = []

    def run(self, command: tuple[str, ...]) -> tuple[int, str]:
        self.ran.append(command)
        return self.answers[command]

    def put(self, name: str, text: str) -> None:
        path = self.path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


class CollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.host = FakeHost(Path(directory.name))
        self.host.put("/etc/os-release", "ID=ubuntu\n")
        self.host.put("/proc/meminfo", "MemTotal: 8 kB\nMemFree: 1 kB\nSwapTotal: 0 kB\n")
        self.host.put(UNIT_PATH, "[Service]\n")
        self.host.put("/proc/sys/net/ipv6/conf", "")
        for name in facts.NET_FILES:
            table = f"{name} table\n"
            self.host.put(f"/proc/{PID}/net/{name}", table)
        self.host.put(f"/proc/{PID}/status", STATUS)

    def collect(self, mode: str) -> tuple[int, dict, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = facts.main([mode], self.host)
        return code, json.loads(out.getvalue()), err.getvalue()

    def test_every_required_fact_is_read(self) -> None:
        for mode in facts.MODES:
            with self.subTest(mode=mode):
                code, found, err = self.collect(mode)
                self.assertEqual((0, ""), (code, err))
                self.assertEqual((facts.FORMAT, mode), (found["format"], found["mode"]))
                values = found["facts"]
                self.assertLessEqual(set(facts.required(mode)), set(values))
                self.assertEqual("MemTotal: 8 kB\nSwapTotal: 0 kB", values["memory"])
                self.assertEqual("virtualisation answer", values["virtualisation"])
                self.assertEqual(
                    hashlib.sha256(b"[Service]\n").hexdigest(), values["unit_sha256"]
                )
                self.assertIsNone(values["gateway_sha256"])
                self.assertEqual(mode == "air-gapped", "net_dev" in values)
                self.assertEqual([], make.fact_problems(found, mode))

    def test_it_only_reads(self) -> None:
        self.collect("air-gapped")
        verbs = {command[1] for command in self.host.ran if command[0] == "systemctl"}
        self.assertEqual({"--version", "cat", "show", "is-enabled"}, verbs)

    def test_a_file_system_is_named_by_its_uuid(self) -> None:
        for name in ("data_filesystem", "second_place"):
            self.assertEqual("UUID,FSTYPE,OPTIONS", facts.COMMANDS[name][-1])

    def test_the_second_place_is_a_fact_that_needs_its_disk_mounted(self) -> None:
        command = facts.COMMANDS["second_place"]
        self.assertIn("--mountpoint", command)
        _, mounted, _ = self.collect("local")
        self.host.answers[command] = (1, "")
        code, found, err = self.collect("local")
        self.assertEqual(1, code)
        self.assertEqual(f"missing fact: second_place: no answer from {' '.join(command)}\n", err)
        self.assertIn(
            "the local host facts: second_place is missing", make.fact_problems(found, "local")
        )
        self.assertEqual(
            ["second_place differs"], facts.differences(mounted["facts"], found["facts"])
        )

    def test_a_fact_that_cannot_be_read_is_named(self) -> None:
        self.host.answers[facts.COMMANDS["cpus"]] = (1, "")
        self.host.answers[facts.ANSWERS["tpm2"]] = (127, "")
        self.host.path("/etc/os-release").unlink()
        self.host.path("/proc/meminfo").write_text("MemTotal: 8 kB\n", encoding="utf-8")
        self.host.path(UNIT_PATH).unlink()
        code, found, err = self.collect("local")
        self.assertEqual(1, code)
        for name in ("cpus", "tpm2", "os_release", "memory", "unit_sha256"):
            self.assertIsNone(found["facts"][name])
        for line in (
            "cpus: no answer from nproc",
            "tpm2: no answer from systemd-creds has-tpm2",
            "os_release",
            "memory",
            "unit_sha256",
        ):
            self.assertIn(f"missing fact: {line}\n", err)

    def test_an_empty_answer_names_the_command(self) -> None:
        self.host.answers[facts.COMMANDS["clock"]] = (0, "")
        code, found, err = self.collect("local")
        self.assertEqual(1, code)
        self.assertIsNone(found["facts"]["clock"])
        command = "timedatectl show -p Timezone -p LocalRTC -p CanNTP -p NTP -p NTPSynchronized"
        self.assertEqual(f"missing fact: clock: no answer from {command}\n", err)

    def test_a_command_that_fails_is_missing_whatever_it_printed(self) -> None:
        for name in ("cpus", "swap"):
            self.host.answers[facts.COMMANDS[name]] = (1, f"{name} output before the failure\n")
        self.host.answers[(facts.PROGRAM, "version")] = (1, "a usage message\n")
        code, found, err = self.collect("local")
        self.assertEqual(1, code)
        for name in ("cpus", "swap"):
            self.assertIsNone(found["facts"][name])
            self.assertIn(f"missing fact: {name}: no answer from ", err)
        self.assertIsNone(found["facts"]["gateway_version"])

    def test_the_swap_fact_leaves_out_what_is_in_use(self) -> None:
        self.assertEqual(("swapon", "--show=NAME,TYPE,SIZE,PRIO"), facts.COMMANDS["swap"])

    def test_no_swap_and_no_held_package_are_answers(self) -> None:
        for name in ("swap", "held_packages"):
            self.host.answers[facts.COMMANDS[name]] = (0, "")
        code, found, _ = self.collect("local")
        self.assertEqual(0, code)
        self.assertEqual(("", ""), (found["facts"]["swap"], found["facts"]["held_packages"]))

    def test_an_air_gapped_host_needs_the_running_service(self) -> None:
        self.host.answers[("systemctl", "show", facts.UNIT, "-p", "MainPID", "--value")] = (0, "0")
        code, _, err = self.collect("air-gapped")
        self.assertEqual(1, code)
        for name in facts.AIR_GAPPED_FACTS:
            self.assertIn(f"missing fact: {name}\n", err)

    def test_a_host_with_ipv6_off_has_empty_ipv6_tables(self) -> None:
        for name in facts.IPV6_FILES:
            self.host.path(f"/proc/{PID}/net/{name}").unlink()
        self.host.path("/proc/sys/net/ipv6/conf").unlink()
        self.host.path("/proc/sys/net/ipv6").rmdir()
        code, found, _ = self.collect("air-gapped")
        self.assertEqual(0, code)
        self.assertEqual("absent", found["facts"]["ipv6"])
        self.assertEqual([""] * 3, [found["facts"][f"net_{n}"] for n in facts.IPV6_FILES])

    def test_an_unread_ipv6_table_is_missing_where_ipv6_is_on(self) -> None:
        self.host.path(f"/proc/{PID}/net/if_inet6").unlink()
        code, _, err = self.collect("air-gapped")
        self.assertEqual(1, code)
        self.assertIn("missing fact: net_if_inet6\n", err)

    def test_what_changes_on_an_unchanged_host_is_left_out(self) -> None:
        show = ("systemctl", "show", facts.UNIT, "-p", facts.UNIT_PROPERTIES)
        route = "00 80 00 00 00 00000400 {} {} 00200200 lo\n"

        def state(when: str, count: str) -> None:
            run = f"start_time=[{when}] ; stop_time=[n/a] ; pid={count} ; code=(null) ; status=0/0"
            line = f"ExecStart={{ path=/a ; argv[]=/a b ; ignore_errors=no ; {run} }}\n"
            self.host.answers[show] = (0, line)
            table = f"Inter-| Receive\n face |bytes packets\n    lo: {count} {count}\n"
            self.host.put(f"/proc/{PID}/net/dev", table)
            self.host.put(f"/proc/{PID}/net/ipv6_route", route.format(count, count))

        state("Mon 2026-01-05 10:00:00 UTC", "11")
        first = self.collect("air-gapped")[1]["facts"]
        state("Tue 2026-01-06 11:00:00 UTC", "22")
        second = self.collect("air-gapped")[1]["facts"]
        self.assertEqual([], facts.differences(first, second))
        self.assertEqual("Inter-| Receive\n face |bytes packets\nlo:", second["net_dev"])
        self.assertEqual("00 80 00 00 00 00000400 00200200 lo", second["net_ipv6_route"])
        self.assertEqual(
            "ExecStart={ path=/a ; argv[]=/a b ; ignore_errors=no }", second["unit_properties"]
        )

    def test_the_clock_fact_holds_no_time_of_day(self) -> None:
        command = facts.COMMANDS["clock"]
        self.assertEqual(("timedatectl", "show", "-p"), command[:3])
        self.assertFalse({"TimeUSec", "RTCTimeUSec"} & set(command))

    def test_compare_names_every_difference_but_the_time_of_collection(self) -> None:
        first = self.collect("local")[1]
        second = json.loads(json.dumps(first))
        second["facts"]["collected_at"] = "another time"
        self.assertEqual(
            (0, "the two collections differ in collected_at and NTPSynchronized at most\n"),
            self.compare(first, second)[:2],
        )
        second["facts"]["cpus"] = "another"
        second["facts"]["data_filesystem_bytes"] = "another"
        del second["facts"]["glibc"]
        second["facts"]["extra"] = ""
        second["mode"] = "air-gapped"
        code, out, _ = self.compare(first, second)
        self.assertEqual(1, code)
        self.assertEqual(
            [
                "cpus differs",
                "data_filesystem_bytes differs",
                "extra is only in the second",
                "glibc is only in the first",
                "mode differs",
            ],
            out.splitlines(),
        )

    def test_of_the_clock_only_the_synchronisation_state_is_not_compared(self) -> None:
        answer = {
            "Timezone": "Etc/UTC",
            "LocalRTC": "no",
            "CanNTP": "yes",
            "NTP": "no",
            "NTPSynchronized": "no",
        }
        self.assertEqual(tuple(answer), facts.CLOCK_PROPERTIES)

        def collected(**changed: str) -> dict:
            clock = "".join(f"{key}={value}\n" for key, value in {**answer, **changed}.items())
            self.host.answers[facts.COMMANDS["clock"]] = (0, clock)
            return self.collect("local")[1]["facts"]

        first = collected()
        second = collected(NTPSynchronized="yes")
        self.assertIn("NTPSynchronized=yes", second["clock"])
        self.assertEqual([], facts.differences(first, second))
        for name in ("Timezone", "LocalRTC", "CanNTP", "NTP"):
            with self.subTest(name):
                changed = collected(**{name: "other"})
                self.assertEqual(["clock differs"], facts.differences(first, changed))

    def test_compare_refuses_what_it_cannot_read(self) -> None:
        good = self.collect("local")[1]
        for bad in ([], {"facts": 1}):
            code, out, err = self.compare(good, bad)
            self.assertEqual((2, ""), (code, out))
            self.assertIn("can't compare: not a file of this collector", err)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code = facts.main(["compare", "/no/such/file", "/no/such/file"])
        self.assertEqual(2, code)
        self.assertIn("can't compare", err.getvalue())

    def test_compare_takes_two_files_and_a_mode_none(self) -> None:
        for arguments in (["compare", "one"], ["local", "one"]):
            with contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit):
                    facts.main(arguments, self.host)
            self.assertIn("compare takes two facts files", err.getvalue())

    def compare(self, first: object, second: object) -> tuple[int, str, str]:
        paths = []
        for name, content in (("first", first), ("second", second)):
            paths.append(self.host.root / f"{name}.json")
            paths[-1].write_text(json.dumps(content), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = facts.main(["compare", *map(str, paths)])
        return code, out.getvalue(), err.getvalue()

    def test_the_real_commands_answer(self) -> None:
        """A command that this machine has answers here, so a wrong argument shows."""
        host = facts.Host()
        booted = Path("/run/systemd/system").is_dir()
        managed = {"systemctl", "timedatectl", "systemd-creds"}
        for name, command in {**facts.COMMANDS, **facts.ANSWERS}.items():
            # The Gateway's unit is not installed here, and some answers are rightly empty.
            if name == "unit" or name in facts.MAY_BE_EMPTY or not shutil.which(command[0]):
                continue
            if command[0] in managed and command[-1] != "--version" and not booted:
                continue
            # This machine has no second place; every machine has something mounted at "/".
            if name == "second_place":
                command = tuple("/" if word == "/mnt/keys/gateway" else word for word in command)
            with self.subTest(name):
                self.assertTrue(host.run(command)[1].strip(), " ".join(command))

    @unittest.skipUnless(Path("/run/systemd/system").is_dir(), "systemd does not run here")
    def test_the_real_property_lists_answer(self) -> None:
        host = facts.Host()
        clock = facts.output(host, facts.COMMANDS["clock"]) or ""
        self.assertEqual(
            set(facts.CLOCK_PROPERTIES), {line.split("=")[0] for line in clock.splitlines()}
        )
        show = ("systemctl", "show", "systemd-journald.service", "-p", facts.UNIT_PROPERTIES)
        properties = facts.output(host, show) or ""
        self.assertIn("FragmentPath=/", properties)
        self.assertIn("ExecStart={", properties)

    def test_the_real_host_takes_a_failing_command_as_it_is(self) -> None:
        host = facts.Host()
        self.assertEqual(127, host.run(("/no/such/program",))[0])
        self.assertEqual((0, "C\n"), host.run(("sh", "-c", "echo $LC_ALL")))
        with mock.patch.object(facts, "TIMEOUT", 0.01):
            self.assertEqual(127, host.run(("sleep", "5"))[0])


if __name__ == "__main__":
    unittest.main()
