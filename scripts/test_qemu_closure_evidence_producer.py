#!/usr/bin/env python3
"""Tests for the #444 evidence producer's QEMU observation and cleanup logic.

The shell helpers run from the sourced scripts/qemu-closure-evidence.sh with
a passthrough `sudo` stub, against real child processes of this test. The
QMP helper runs against a fake QMP server on a Unix socket. The Nix settings
check runs from the sourced scripts/install-pinned-nix.sh against a stub
`nix`, and the guest's process recording from the sourced collector.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout

import qemu_qmp_query_kvm as qmp


ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "qemu-closure-evidence.sh"
INSTALL_NIX = ROOT / "scripts" / "install-pinned-nix.sh"
KERNEL_CACHE = ROOT / "scripts" / "qemu-kernel-cache.sh"
KERNEL_SIGNING_PUBLIC_KEY = "piglor-qemu-kernel-1:62KZ76u3AzKRSSsmRDqEanDdgOu7j81BXH5VINsQj9c="
COLLECTOR = ROOT / "deploy" / "nixos" / "qemu-evidence" / "collect-evidence.sh"
NIX_SETTINGS = {
    "substituters": "https://cache.nixos.org",
    "trusted-public-keys": "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY= "
                           + KERNEL_SIGNING_PUBLIC_KEY,
    "require-sigs": "true",
    "sandbox": "true",
}
QEMU = "/nix/store/0123456789abcdfghijklmnpqrsvwxya-qemu-host-cpu-only-11.1.2"


class Shell:
    """Run producer functions in bash, with `sudo` passing straight through."""

    def __init__(self, directory: pathlib.Path):
        self.bin = directory / "bin"
        self.bin.mkdir()
        (self.bin / "sudo").write_text('#!/bin/sh\nexec "$@"\n')
        (self.bin / "sudo").chmod(0o755)

    def stub(self, name: str, body: str) -> None:
        (self.bin / name).write_text(f"#!/bin/bash\n{body}\n")
        (self.bin / name).chmod(0o755)

    def run(self, script: str, source: pathlib.Path = SCRIPT) -> subprocess.CompletedProcess:
        environment = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}")
        # writeShellApplication runs the collector with the same options.
        prelude = "set -o errexit -o nounset -o pipefail\n" if source == COLLECTOR else ""
        if source == COLLECTOR:
            script = f'TERMINAL_QUALIFICATION_ROOT="{self.bin.parent}/terminal-qualification"\n{script}'
        return subprocess.run(["bash", "-c", f'{prelude}source "{source}"\n{script}'], env=environment,
                              capture_output=True, text=True, check=False)

    def out(self, script: str, source: pathlib.Path = SCRIPT) -> str:
        result = self.run(script, source)
        if result.returncode:
            raise AssertionError(result.stderr)
        return result.stdout


def start_time(pid: int) -> str:
    return pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]


class ProducerShellTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = pathlib.Path(directory.name)
        self.shell = Shell(self.base)

    def child(self, *command: str) -> subprocess.Popen:
        process = subprocess.Popen(list(command or ("sleep", "60")))
        self.addCleanup(lambda: (process.poll() is None and process.kill(), process.wait()))
        return process

    def zombie(self) -> subprocess.Popen:
        process = subprocess.Popen(["true"])
        deadline = time.monotonic() + 10
        while self.state(process.pid) != "Z":
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        self.addCleanup(process.wait)
        return process

    @staticmethod
    def state(pid: int) -> str:
        try:
            return pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except OSError:
            return ""

    def test_only_the_recorded_emulator_images_match(self):
        for exe, expected in (
            (f"{QEMU}/bin/qemu-system-x86_64", True),
            (f"{QEMU}/bin/.qemu-system-x86_64-wrapped", True),
            (f"{QEMU}/bin/qemu-system-aarch64", False),
            (f"{QEMU}/bin/.qemu-system-aarch64-wrapped", False),
            (f"{QEMU}/bin/qemu-system-x86_64-wrapped", False),
            (f"{QEMU}/bin/.qemu-system-x86_64", False),
            (f"{QEMU}/libexec/qemu-system-x86_64", False),
            ("/nix/store/0123456789abcdfghijklmnpqrsvwxyb-qemu/bin/qemu-system-x86_64", False),
            (f"{QEMU}/bin/qemu-system-x86_64.evil", False),
            ("", False),
        ):
            with self.subTest(exe=exe):
                result = self.shell.run(f'is_qemu_image "{exe}" "{QEMU}" x86_64')
                self.assertEqual(result.returncode == 0, expected, result.stderr)

    def test_process_stat_reads_state_and_start_time(self):
        process = self.child()
        state, start = self.shell.out(f"process_stat {process.pid}").split()
        self.assertIn(state, ("S", "R"))
        self.assertEqual(start, start_time(process.pid))
        process.kill()
        process.wait()
        self.assertEqual(self.shell.out(f"process_stat {process.pid}"), "")

    def test_stop_qemu_kills_a_running_process_and_accepts_exited_ones(self):
        running = self.child()
        self.shell.out(f"stop_qemu {running.pid} {start_time(running.pid)}")
        self.assertIn(self.state(running.pid), ("Z", ""))
        zombie = self.zombie()
        self.shell.out(f"stop_qemu {zombie.pid} 1")
        self.assertEqual(self.state(zombie.pid), "Z")
        # A recycled PID (other start time) is never killed.
        other = self.child()
        self.shell.out(f"stop_qemu {other.pid} 1")
        self.assertIn(self.state(other.pid), ("S", "R"))

    def test_cleanup_record_names_running_zombie_and_recycled_processes(self):
        (self.base / "out" / "host").mkdir(parents=True)
        present = self.base / "work"
        present.mkdir()
        running, zombie = self.child(), self.zombie()
        cases = [
            (running.pid, start_time(running.pid), present, "unobserved-or-running", "present"),
            (zombie.pid, start_time(zombie.pid), self.base / "gone", "exited", "removed"),
            (running.pid, "1", self.base / "gone", "exited", "removed"),
            ("", "", self.base / "gone", "unobserved-or-running", "removed"),
        ]
        for pid, start, work, process, directory in cases:
            with self.subTest(pid=pid, start=start):
                self.shell.out(f'write_cleanup_record "{pid}" "{start}" "{work}" "{self.base}/out"')
                self.assertEqual((self.base / "out/host/vm-cleanup").read_text(),
                                 f"qemu-process\t{process}\nwork-directory\t{directory}\n")

    def test_failed_proc_reads_report_without_exiting(self):
        (self.base / "out" / "host").mkdir(parents=True)
        process = self.child()
        process.kill()
        process.wait()
        result = self.shell.run(f'record_qemu {process.pid} "{self.base}/out" || echo reported-failure')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "reported-failure")
        live = self.child()
        self.shell.out(f'record_qemu {live.pid} "{self.base}/out"')
        argv = (self.base / "out/host/qemu-argv").read_bytes().split(b"\0")
        self.assertEqual(argv[:2], [b"sleep", b"60"])

    def finish(self, qemu_pid: str, start: str, observe_failed: int) -> tuple[subprocess.CompletedProcess, pathlib.Path]:
        out, work = self.base / f"out{self.id()}{qemu_pid}{observe_failed}", self.base / "w"
        (out / "host").mkdir(parents=True)
        (out / "host/serial-console.log").write_text("Power down\n")
        (work / "xchg/guest").mkdir(parents=True, exist_ok=True)
        (work / "xchg/guest/status").write_text("complete\n")
        result = self.shell.run(
            f'true & finish_boot $! "{qemu_pid}" "{start}" {observe_failed} "{work}" "{out}"')
        return result, out

    def test_finish_boot_always_cleans_up_and_fails_only_at_the_end(self):
        zombie = self.zombie()
        for observe_failed, code in ((0, 0), (1, 1)):
            with self.subTest(observe_failed=observe_failed):
                result, out = self.finish(str(zombie.pid), start_time(zombie.pid), observe_failed)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertFalse((self.base / "w").exists())
                self.assertEqual((out / "guest/status").read_text(), "complete\n")
                self.assertEqual((out / "host/vm-exit-status").read_text(), "0\n")
                self.assertEqual((out / "host/vm-cleanup").read_text(),
                                 "qemu-process\texited\nwork-directory\tremoved\n")
        # A QEMU that is still running is stopped before the record is written.
        running = self.child()
        result, out = self.finish(str(running.pid), start_time(running.pid), 0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(self.state(running.pid), ("Z", ""))
        self.assertEqual((out / "host/vm-cleanup").read_text(),
                         "qemu-process\texited\nwork-directory\tremoved\n")
        # A record that cannot be kept fails the step, after the same cleanup.
        out = self.base / "blocked"
        (out / "host").mkdir(parents=True)
        (out / "host/serial-console.log").write_text("")
        (out / "guest").write_text("a file where the guest record goes")
        (self.base / "w/xchg/guest").mkdir(parents=True)
        result = self.shell.run(f'true & finish_boot $! "{zombie.pid}" "{start_time(zombie.pid)}" 0 "{self.base}/w" "{out}"')
        self.assertEqual(result.returncode, 1)
        self.assertIn("record failed 1", result.stderr)
        self.assertFalse((self.base / "w").exists())
        self.assertEqual((out / "host/vm-cleanup").read_text(), "qemu-process\texited\nwork-directory\tremoved\n")
        # No observed QEMU always fails, after the same cleanup.
        result, out = self.finish("", "", 0)
        self.assertEqual(result.returncode, 1)
        self.assertFalse((self.base / "w").exists())
        self.assertIn("unobserved-or-running", (out / "host/vm-cleanup").read_text())

    def nix_stub(self, settings: dict[str, str]) -> pathlib.Path:
        cases = "".join(f"  {name}) printf '%s\\n' '{value}' ;;\n" for name, value in settings.items())
        nix = self.base / "nix"
        nix.write_text(f'#!/bin/bash\n[[ $1 == config && $2 == show ]] || exit 2\n'
                       f'case "$3" in\n{cases}  *) exit 1 ;;\nesac\n')
        nix.chmod(0o755)
        return nix

    def test_nix_settings_must_equal_the_pinned_trust_settings(self):
        result = self.shell.run(f'check_nix_settings "{self.nix_stub(NIX_SETTINGS)}"', INSTALL_NIX)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "".join(f"{name} = {value}\n" for name, value in NIX_SETTINGS.items()))
        for name, value in (("substituters", "https://cache.nixos.org https://evil.example"),
                            ("trusted-public-keys", "evil-1:AAAA"),
                            ("trusted-public-keys", NIX_SETTINGS["trusted-public-keys"] + " evil-1:AAAA"),
                            ("trusted-public-keys", "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="),
                            ("require-sigs", "false"), ("sandbox", "relaxed"), ("sandbox", "")):
            with self.subTest(name=name, value=value):
                result = self.shell.run(
                    f'check_nix_settings "{self.nix_stub({**NIX_SETTINGS, name: value})}"', INSTALL_NIX)
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"effective {name} is", result.stderr)
        # A setting Nix cannot show fails too.
        settings = dict(NIX_SETTINGS)
        del settings["sandbox"]
        result = self.shell.run(f'check_nix_settings "{self.nix_stub(settings)}"', INSTALL_NIX)
        self.assertNotEqual(result.returncode, 0)

    def record(self, pid: int) -> subprocess.CompletedProcess:
        work = self.base / "guest"
        (work / "processes").mkdir(parents=True, exist_ok=True)
        return self.shell.run(f'cd "{work}"\nrecord_process {pid}', COLLECTOR)

    def test_collector_records_a_running_process(self):
        process = self.child()
        result = self.record(process.pid)
        self.assertEqual(result.returncode, 0, result.stderr)
        record = self.base / "guest/processes" / str(process.pid)
        self.assertEqual({path.name for path in record.iterdir()}, {"exe", "environ", "namespaces"})
        self.assertEqual((record / "exe").read_text(), f"{os.readlink(f'/proc/{process.pid}/exe')}\n")
        self.assertEqual((record / "environ").read_bytes(),
                         pathlib.Path(f"/proc/{process.pid}/environ").read_bytes())
        self.assertEqual((record / "namespaces").read_text(), "".join(
            f"{ns}\t{os.readlink(f'/proc/{process.pid}/ns/{ns}')}\n" for ns in ("pid", "user", "mnt")))

    def test_collector_skips_a_process_that_exits_during_the_scan(self):
        gone = self.child()
        gone.kill()
        gone.wait()
        for pid in (gone.pid, self.zombie().pid):
            with self.subTest(pid=pid):
                result = self.record(pid)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse((self.base / "guest/processes" / str(pid)).exists())
        # A process that exits while it is read: the reads fail, then its
        # /proc entry is gone.
        exiting = self.child()
        self.shell.stub("readlink", f"kill -KILL {exiting.pid}; while [[ -e /proc/{exiting.pid} ]]; "
                                    f"do sleep 0.01; done; exit 1")
        threading.Thread(target=exiting.wait, daemon=True).start()
        result = self.record(exiting.pid)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.base / "guest/processes" / str(exiting.pid)).exists())

    def test_collector_keeps_a_process_whose_zombie_leader_has_live_threads(self):
        # The leader calls pthread_exit while another thread sleeps: the leader
        # shows state Z, but the process still runs.
        process = self.child(sys.executable, "-c", (
            "import ctypes, threading, time\n"
            "threading.Thread(target=time.sleep, args=(60,)).start()\n"
            "ctypes.CDLL(None).pthread_exit(None)\n"))
        deadline = time.monotonic() + 10
        while self.state(process.pid) != "Z":
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        self.assertEqual(self.shell.out(f"start_time {process.pid}", COLLECTOR), f"{start_time(process.pid)}\n")
        # It is recorded, or its failed reads fail the collection: never skipped.
        result = self.record(process.pid)
        recorded = (self.base / "guest/processes" / str(process.pid)).exists()
        self.assertTrue((result.returncode == 0 and recorded) or (
            result.returncode == 1 and f"cannot read running process {process.pid}" in result.stderr),
            result.stderr)
        # Once every thread has exited, it is gone.
        process.kill()
        deadline = time.monotonic() + 10
        while len(list(pathlib.Path(f"/proc/{process.pid}/task").glob("*"))) > 1:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        self.assertEqual(self.shell.out(f"start_time {process.pid}", COLLECTOR), "")

    def test_collector_skips_a_reused_pid(self):
        process = self.child()
        # The second stat read shows another start time: the PID was reused.
        counter = self.base / "stat-reads"
        self.shell.stub("cat", f'if [[ $1 == /proc/*/stat ]] && [[ -e "{counter}" ]]; then\n'
                               "  /bin/cat \"$1\" | awk '{ $22 = 1; print }'\n"
                               f'else\n  [[ $1 == /proc/*/stat ]] && touch "{counter}"\n  exec /bin/cat "$@"\nfi')
        result = self.record(process.pid)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(counter.exists())
        self.assertFalse((self.base / "guest/processes" / str(process.pid)).exists())

    def test_collector_fails_on_any_other_read_failure(self):
        process = self.child()
        self.shell.stub("readlink", "printf 'readlink: Permission denied\\n' >&2; exit 1")
        result = self.record(process.pid)
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"cannot read running process {process.pid}", result.stderr)
        # So does a /proc entry whose stat cannot be read.
        self.shell.stub("cat", "exit 1")
        result = self.record(process.pid)
        self.assertEqual(result.returncode, 1)

    def orphan_scan(self, proc: pathlib.Path) -> subprocess.CompletedProcess:
        return self.shell.run(f'orphan_processes "{proc}"', COLLECTOR)

    def proc_entry(self, proc: pathlib.Path, pid: int, *argv: str) -> None:
        (proc / str(pid)).mkdir(parents=True)
        (proc / str(pid) / "cmdline").write_bytes(b"".join(arg.encode() + b"\0" for arg in argv))

    def test_the_orphan_scan_lists_only_the_fixtures_orphan(self):
        fixture = (ROOT / "apps/pos-sandbox-evidence-adapter/src/fixture.rs").read_text()
        milliseconds = re.search(r'ORPHAN_MILLISECONDS: &str = "(\d+)"', fixture).group(1)
        self.assertIn('.args(["idle", ORPHAN_MILLISECONDS])', fixture)
        proc = self.base / "proc"
        self.proc_entry(proc, 7, "/adapter", "idle", milliseconds)
        self.proc_entry(proc, 8, "/root/adapter", "idle", milliseconds)
        self.proc_entry(proc, 9, "/adapter", "terminal-straggler")
        self.proc_entry(proc, 10, "/other-adapter", "idle", milliseconds)
        self.proc_entry(proc, 11)
        result = self.orphan_scan(proc)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(result.stdout.splitlines()), [
            f"7\t/adapter idle {milliseconds}", f"8\t/root/adapter idle {milliseconds}"])

    def test_the_orphan_scan_finds_a_real_process(self):
        (self.base / "idle").write_text("read -r _\n")
        process = subprocess.Popen(["/adapter", "idle", "600000"], executable=shutil.which("bash"),
                                   cwd=self.base, stdin=subprocess.PIPE)
        self.addCleanup(lambda: (process.kill(), process.wait(), process.stdin.close()))
        result = self.orphan_scan(pathlib.Path("/proc"))
        self.assertIn(f"{process.pid}\t/adapter idle 600000", result.stdout.splitlines())

    def test_the_orphan_scan_fails_on_a_process_it_cannot_read(self):
        proc = self.base / "proc"
        self.proc_entry(proc, 7, "init")
        (proc / "8" / "cmdline").mkdir(parents=True)
        self.assertEqual(self.orphan_scan(proc).returncode, 1)

    def test_the_orphan_scan_fails_when_it_cannot_write_a_match(self):
        proc = self.base / "proc"
        self.proc_entry(proc, 7, "/adapter", "idle", "600000")
        result = self.shell.run(f'status=0\norphan_processes "{proc}" >/dev/full || status=$?\necho "$status" >&2',
                                COLLECTOR)
        self.assertEqual(result.stderr.splitlines()[-1], "1", result.stderr)

    def test_the_orphan_scan_fails_when_it_reads_no_process(self):
        self.assertEqual(self.orphan_scan(self.base / "empty").returncode, 1)

    def test_the_orphan_scan_skips_a_process_that_exited(self):
        proc = self.base / "proc"
        self.proc_entry(proc, 7, "init")
        self.proc_entry(proc, 8, "gone")
        self.shell.stub("tr", f'input="$(cat)"; [[ ${{input}} != gone* ]] || {{ rm -r "{proc}/8"; exit 1; }}')
        result = self.orphan_scan(proc)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_straggler_case_records_how_the_scan_ended(self):
        case = self.base / "daemon" / "straggler"
        case.mkdir(parents=True)
        self.shell.stub("systemctl", "echo 42")
        self.shell.stub("journalctl", "true")
        self.shell.stub("pos-sandboxd-conformance", "true")
        for body, status in (("printf 'found\\n'", "0\n"), ("return 1", "1\n")):
            with self.subTest(status=status):
                self.shell.out(f'orphan_processes() {{ {body}; }}\ncd "{self.base}"\n'
                               'execute_case daemon/straggler . 0', COLLECTOR)
                self.assertEqual((case / "straggler-scan-status").read_text(), status)

    def test_readback_records_digests_or_the_whole_read_error(self):
        import check_qemu_closure_evidence as checker
        root = self.base / "root"
        (root / "usr/share/pigloros").mkdir(parents=True)
        expected = checker.readback_bytes()
        (root / "usr/share/pigloros/readback").write_bytes(expected)
        self.assertEqual(self.shell.out(f'readback "{root}"', COLLECTOR), (
            f"file\t0\t{hashlib.sha256(expected).hexdigest()}\n"
            f"block-0\t0\t{hashlib.sha256(expected[:4096]).hexdigest()}\n"))
        # A failed read keeps its whole message, with tabs and newlines flattened.
        self.shell.stub("sha256sum", "/bin/cat >/dev/null\n"
                                     "printf 'sha256sum: -: Input/output error\\n\\textra\\n' >&2; exit 1")
        lines = self.shell.out(f'readback "{root}"', COLLECTOR).splitlines()
        self.assertEqual(lines[0], "file\t1\tsha256sum: -: Input/output error  extra")
        self.assertTrue(lines[1].startswith("block-0\t1\t"), lines)

    def test_network_case_sets_the_sysctl_and_records_the_unit_network(self):
        sysctl = self.base / "fb_tunnels"
        sysctl.write_text("0\n")
        # systemd-run stub: drop the options, run the command as the unit would.
        self.shell.stub("systemd-run", 'while [[ $1 == --* ]]; do shift; done\nexec "$@"')
        self.shell.stub("journalctl", 'printf "journal %s\\n" "$*"')
        self.shell.stub("ip", 'printf "ip %s\\n" "$*"')
        out = self.base / "out"
        out.mkdir()
        script = f'FB_TUNNELS_SYSCTL="{sysctl}"\ncd "{out}"\nnetwork_case fb-1 1'
        self.shell.out(script, COLLECTOR)
        case = out / "network" / "fb-1"
        self.assertEqual(sysctl.read_text(), "1\n")
        self.assertEqual((case / "sysctl").read_text(), "1\n")
        self.assertEqual((case / "status").read_text(), "0\n")
        self.assertRegex((case / "netns").read_text(), r"^net:\[[0-9]+\]\n$")
        self.assertEqual((case / "links").read_text(), "ip -o link show\n")
        self.assertEqual((case / "addrs").read_text(), "ip -o addr show\n")
        self.assertEqual((case / "routes4").read_text(), "ip -4 route show table all\n")
        self.assertEqual((case / "routes6").read_text(), "ip -6 route show table all\n")
        # The unit runs under the script's own bash, and the case records stderr and the journal.
        self.assertEqual((case / "stderr").read_text(), "")
        self.assertIn("--unit=piglor-network-fb-1.service", (case / "journal").read_text())

    def test_the_sysctl_is_restored_to_its_boot_value_and_the_main_body_calls_it(self):
        sysctl = self.base / "fb_tunnels"
        sysctl.write_text("2\n")
        (self.base / "network").mkdir()
        (self.base / "network/boot-sysctl").write_text("0\n")
        self.shell.out(f'FB_TUNNELS_SYSCTL="{sysctl}"\ncd "{self.base}"\nrestore_fb_tunnels', COLLECTOR)
        self.assertEqual(sysctl.read_text(), "0\n")
        # The main body restores right after the last case and before `complete`.
        body = COLLECTOR.read_text().split("for value in 0 1 2; do", 1)[1]
        self.assertRegex(body, r"done\nrestore_fb_tunnels\nproc_directory_probe proc-directory\n\nprintf 'complete")

    def test_the_proc_directory_probe_reads_a_live_task_and_then_a_reaped_one(self):
        probe = self.base / "probe"
        self.shell.out(f'proc_directory_probe "{probe}"', COLLECTOR)
        live, reaped = probe.read_text().splitlines()
        self.assertRegex(live, r"^live\t0\t[a-z]+$")
        self.assertRegex(reaped, r"^reaped\t[1-9][0-9]*\tcat: /proc/self/fd/[0-9]+/comm: No such (process|file or directory)$")

    def test_the_runtime_tree_skips_an_entry_that_vanishes_during_the_listing(self):
        root = self.base / "run-pigloros"
        records = root / "records"
        records.mkdir(parents=True)
        away = self.base / "away"
        away.mkdir()
        # The listing exceeds the pipe's buffer, so `find` still has entries to read when `sort`
        # has its first line.
        count = 4000
        for index in range(count):
            (records / f"{index:0100}").touch()
        self.shell.stub("sort", f'IFS= read -r line\nmv "{records}"/* "{away}"\n'
                                '{ printf "%s\\n" "${line}"; cat; } | /usr/bin/sort')
        listed = self.shell.out(f'RUNTIME_ROOT="{root}"; runtime_tree', COLLECTOR).splitlines()
        self.assertEqual(len(list(away.iterdir())), count)
        self.assertRegex(listed[0], r"^\td\t[0-7]+$")
        self.assertLess(len(listed), count)

    def test_the_runtime_tree_fails_on_a_missing_or_unreadable_directory(self):
        root = self.base / "run-pigloros"
        listing = f'RUNTIME_ROOT="{root}"; runtime_tree'
        self.assertNotEqual(self.shell.run(listing, COLLECTOR).returncode, 0)
        closed = root / "closed"
        closed.mkdir(parents=True)
        self.shell.out(listing, COLLECTOR)
        closed.chmod(0)
        self.addCleanup(closed.chmod, 0o700)
        self.assertNotEqual(self.shell.run(listing, COLLECTOR).returncode, 0)

    def test_a_missing_sysctl_file_stops_the_daemon_case_and_the_boot_record(self):
        missing = self.base / "no-such-sysctl"
        present = self.base / "present-sysctl"
        present.write_text("2\n")
        out = self.base / "out"
        out.mkdir()
        images = self.base / "images"
        images.mkdir()
        (images / "adapter").write_text("adapter")
        launcher, spi1, installed = self.base / "launcher", self.base / "spi1", self.base / "installed"
        for path in (launcher, spi1, installed):
            path.write_text("x")
        # Every other command succeeds, so only the missing sysctl file can fail the run.
        self.shell.stub("pos-sandboxd-conformance",
                        f'printf "staged\\t{installed}\\n"\ncat >/dev/null\nprintf "unstaged\\n"')
        self.shell.stub("sha256sum", 'printf "%s  %s\\n" "$(printf %064d 7)" "$1"')
        self.shell.stub("busctl", 'echo "{\\"type\\":\\"x\\",\\"data\\":[]}"')
        self.shell.stub("systemctl", 'if [[ $1 == show && $* == *--value* ]]; then echo 1; fi')
        for name in ("readelf", "systemd-run", "journalctl", "ip"):
            self.shell.stub(name, "true")
        self.shell.stub("readlink", 'echo "net:[1]"')

        def daemon(sysctl: pathlib.Path) -> subprocess.CompletedProcess:
            return self.shell.run("\n".join([
                f'images="{images}"; spi1="{spi1}"; launcher="{launcher}"',
                f'FB_TUNNELS_SYSCTL="{sysctl}"',
                f'RUNTIME_ROOT="{self.base}/run-pigloros"; STAGE_FIFO="{self.base}/stage-fifo"',
                f'cd "{out}"; rm -rf daemon; mkdir daemon',
                'daemon_case start image.raw signer.der "CN: 01" honest',
                'echo reached-the-end',
            ]), COLLECTOR)

        # With the file the same script runs to its end, so the missing file is the only difference.
        ok = daemon(present)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("reached-the-end", ok.stdout)
        failed = daemon(missing)
        self.assertNotEqual(failed.returncode, 0)
        self.assertNotIn("reached-the-end", failed.stdout)

        def boot(sysctl: pathlib.Path) -> subprocess.CompletedProcess:
            return self.shell.run(f'FB_TUNNELS_SYSCTL="{sysctl}"\ncd "{out}"\nrm -rf network\n'
                                  'record_boot_network\necho reached-the-end', COLLECTOR)

        ok = boot(present)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("reached-the-end", ok.stdout)
        failed = boot(missing)
        self.assertNotEqual(failed.returncode, 0)
        self.assertNotIn("reached-the-end", failed.stdout)

    def test_the_boot_network_is_recorded_from_the_sysctl_file_and_the_guest(self):
        sysctl = self.base / "fb_tunnels"
        sysctl.write_text("2\n")
        out = self.base / "out"
        out.mkdir()
        self.shell.stub("readlink", 'echo "net:[4026531840]"')
        self.shell.stub("ip", 'printf "ip %s\\n" "$*"')
        self.shell.out(f'FB_TUNNELS_SYSCTL="{sysctl}"\ncd "{out}"\nrecord_boot_network', COLLECTOR)
        network = out / "network"
        self.assertEqual((network / "boot-sysctl").read_text(), "2\n")
        self.assertEqual((network / "init-netns").read_text(), "net:[4026531840]\n")
        self.assertEqual((network / "init-links").read_text(), "ip -o link show\n")
        self.assertEqual((network / "modules").read_text(), pathlib.Path("/proc/modules").read_text())

    def test_the_runtime_unit_is_started_with_the_r11_properties(self):
        log = self.base / "argv"
        self.shell.stub("systemd-run", f'printf "%s\\n" "$@" >"{log}"')
        self.shell.out('start_runtime /var/lib/pigloros/sandbox/providers/abc', COLLECTOR)
        arguments = log.read_text().splitlines()
        self.assertEqual(arguments[-3:], ["--", "/var/lib/pigloros/sandbox/providers/abc", "provider-runtime"])
        self.assertEqual(
            sorted(argument for argument in arguments[:-3] if argument != "--quiet"),
            sorted(["--unit=piglor-sandbox-runtime", "--service-type=notify",
                    "--property=NotifyAccess=main", "--property=ExitType=main",
                    "--property=KillMode=control-group", "--property=Restart=no",
                    "--property=TimeoutStartSec=30s", "--property=CollectMode=inactive-or-failed",
                    "--property=UMask=0077", "--property=StandardInput=null"]))

    def test_provider_death_recovery_cleans_endpoints_before_restarting(self):
        calls = self.base / "calls"
        case = self.base / "daemon" / "provider-death"
        case.mkdir(parents=True)
        (case / "execute-report").write_text(
            "execute\tprovider-died\nattempt\t01010101010101010101010101018000\n")
        self.shell.stub("pos-sandboxd-conformance",
                        f'printf "pos-sandboxd-conformance %s\\n" "$*" >>"{calls}"')
        self.shell.stub("systemd-run", f'printf "systemd-run %s\\n" "$*" >>"{calls}"')
        self.shell.stub("systemctl", 'if [[ $1 == show ]]; then '
                        'printf "MainPID=821\\nActiveState=active\\nSubState=running\\nResult=success\\n"; fi')
        self.shell.stub("findmnt", "true")
        self.shell.stub("find", "true")
        self.shell.stub("journalctl", 'echo "pos-sandboxd: restart reconciliation finished"')

        self.shell.out("\n".join([
            f'RUNTIME_ROOT="{self.base}/run-pigloros"; RUNTIME_UNIT=piglor-sandbox-runtime',
            f'cd "{self.base}"; recover_fixture_runtime daemon/provider-death '
            '/var/lib/pigloros/sandbox/providers/abc',
        ]), COLLECTOR)

        self.assertEqual((case / "recovery-reconcile").read_text(), "0\n")
        steps = calls.read_text().splitlines()
        cleanup = steps.index("pos-sandboxd-conformance recover-endpoints")
        restart = next(index for index, step in enumerate(steps) if step.startswith("systemd-run "))
        self.assertLess(cleanup, restart, steps)
        self.assertEqual((case / "recovery-status").read_text(), "0\n")

    def recovery_reconcile(self, journal):
        case = self.base / "daemon" / "provider-death"
        case.mkdir(parents=True)
        (case / "execute-report").write_text(
            "execute\tprovider-died\nattempt\t01010101010101010101010101018000\n")
        self.shell.stub("pos-sandboxd-conformance", "true")
        self.shell.stub("systemd-run", "true")
        self.shell.stub("systemctl", 'if [[ $1 == show ]]; then '
                        'printf "MainPID=821\\nActiveState=active\\nSubState=running\\nResult=success\\n"; fi')
        self.shell.stub("findmnt", "true")
        self.shell.stub("find", "true")
        self.shell.stub("journalctl", f'echo "$*" >>"{self.base}/journal-args"; printf "%s" \'{journal}\'')
        self.shell.out("\n".join([
            f'RUNTIME_ROOT="{self.base}/run-pigloros"; RUNTIME_UNIT=piglor-sandbox-runtime',
            "RECOVERY_WAIT_ATTEMPTS=2; RECOVERY_WAIT_STEP=0",
            f'cd "{self.base}"; recover_fixture_runtime daemon/provider-death '
            '/var/lib/pigloros/sandbox/providers/abc',
        ]), COLLECTOR)
        return (case / "recovery-reconcile").read_text()

    def test_a_describe_that_fails_leaves_empty_records_and_its_status(self):
        out = self.base / "out"
        out.mkdir()
        (self.base / "stage-fifo").touch()
        self.shell.stub("pos-sandboxd-conformance", 'echo "describe refused" >&2\nexit 7')
        self.shell.out(f'cd "{out}"; capture_describe "{out}" "{self.base}" 1', COLLECTOR)
        self.assertEqual((out / "describe-status").read_text(), "7\n")
        self.assertEqual((out / "describe-stderr").read_text(), "describe refused\n")
        self.assertEqual((out / "sdy1").read_bytes(), b"")
        self.assertEqual((out / "spm1").read_bytes(), b"")

    def test_provider_death_recovery_fails_closed_when_the_runtime_reports_nothing(self):
        self.assertEqual(self.recovery_reconcile(""), "1\n")

    def test_provider_death_recovery_does_not_end_on_the_retired_line_alone(self):
        self.assertEqual(self.recovery_reconcile(
            "retired held attempt unit pigloros-attempt-01010101010101010101010101018000.service"), "1\n")

    def test_provider_death_recovery_ends_on_the_real_failure_wording(self):
        self.assertEqual(
            self.recovery_reconcile("pos-sandboxd: restart reconciliation failed: x"), "0\n")

    def test_provider_death_recovery_ends_on_the_finished_line_since_the_restart(self):
        self.assertEqual(
            self.recovery_reconcile("pos-sandboxd: restart reconciliation finished"), "0\n")
        arguments = (self.base / "journal-args").read_text()
        self.assertRegex(arguments, r"--since=@\d+ ")
        self.assertIn("--unit=piglor-sandbox-runtime.service", arguments)

    def test_provider_death_recovery_ignores_another_units_retirement_failure(self):
        self.assertEqual(self.recovery_reconcile(
            "could not retire held attempt unit pigloros-attempt-other.service"), "1\n")

    def test_provider_death_recovery_does_not_end_on_retirement_failure_alone(self):
        self.assertEqual(self.recovery_reconcile(
            "could not retire held attempt unit pigloros-attempt-01010101010101010101010101018000.service"), "1\n")

    def test_provider_death_recovery_does_not_restart_after_endpoint_refusal(self):
        calls = self.base / "calls"
        case = self.base / "daemon" / "provider-death"
        case.mkdir(parents=True)
        (case / "execute-report").write_text(
            "execute\tprovider-died\nattempt\t01010101010101010101010101018000\n")
        self.shell.stub("pos-sandboxd-conformance",
                        f'printf "pos-sandboxd-conformance %s\\n" "$*" >>"{calls}"\nexit 18')
        self.shell.stub("systemd-run", f'printf "systemd-run %s\\n" "$*" >>"{calls}"')
        self.shell.stub("systemctl", 'if [[ $1 == show ]]; then '
                        'printf "MainPID=0\\nActiveState=failed\\nSubState=failed\\nResult=exit-code\\n"; fi')
        self.shell.stub("findmnt", "true")
        self.shell.stub("find", "true")

        self.shell.out("\n".join([
            f'RUNTIME_ROOT="{self.base}/run-pigloros"; RUNTIME_UNIT=piglor-sandbox-runtime',
            f'cd "{self.base}"; recover_fixture_runtime daemon/provider-death '
            '/var/lib/pigloros/sandbox/providers/abc',
        ]), COLLECTOR)

        self.assertEqual(calls.read_text().splitlines(),
                         ["pos-sandboxd-conformance recover-endpoints"])
        self.assertEqual((case / "recovery-status").read_text(), "18\n")

    def test_daemon_case_records_what_the_checker_judges_in_order(self):
        import check_qemu_closure_evidence as checker
        calls = self.base / "calls"
        (self.base / "fb_tunnels").write_text("2\n")
        out = self.base / "out"
        out.mkdir()
        images = self.base / "images"
        images.mkdir()
        (images / "adapter").write_text("adapter")
        launcher, spi1 = self.base / "launcher", self.base / "spi1"
        launcher.write_text("launcher")
        spi1.write_text("spi1")
        installed = self.base / "installed"
        installed.write_text("installed")

        def log(name: str, body: str = "") -> None:
            self.shell.stub(name, f'printf "%s %s\\n" "{name}" "$*" >>"{calls}"\n{body}')

        # The stager reports the installed path, holds until its control FIFO closes, unstages.
        log("pos-sandboxd-conformance",
            'if [[ $1 == describe ]]; then\n'
            f'printf "sdy1 bytes" >"$2/sdy1"; printf "spm1 bytes" >"$2/spm1"; printf "describe\\tcaptured\\n"\n'
            'exit 0\nfi\n'
            f'printf "staged\\t{installed}\\n"\ncat >/dev/null\nprintf "unstaged\\n"')
        log("sha256sum", 'printf "%s  %s\\n" "$(printf %064d 7)" "$1"')
        log("readelf", 'printf "ELF Header:\\n  Type:  EXEC\\n"')
        log("systemd-run", 'echo "start-stderr line" >&2')
        log("systemctl", 'if [[ $1 == show && $* == *--value* ]]; then echo 1; fi')
        log("journalctl", 'echo "journal line"')
        log("busctl", 'case "${@: -1}" in SetCredential*) t="a(say)";; LoadCredential*) t="a(ss)";; '
                      '*) t="as";; esac\n'
                      'echo "{\\"type\\":\\"$t\\",\\"data\\":[]}"')
        script = "\n".join([
            f'images="{images}"; spi1="{spi1}"; launcher="{launcher}"',
            f'RUNTIME_ROOT="{self.base}/run-pigloros"; STAGE_FIFO="{self.base}/stage-fifo"',
            f'FB_TUNNELS_SYSCTL="{self.base}/fb_tunnels"',
            f'cd "{out}"; mkdir daemon',
            'daemon_case start image.raw signer.der "CN: 01" honest',
        ])
        self.shell.out(script, COLLECTOR)
        case = out / "daemon" / "start"
        recorded = {path.name for path in case.iterdir()}
        # Every file the checker's inventory expects after a successful stage is written.
        self.assertEqual(recorded, checker.DAEMON_STAGE_FILES | checker.DAEMON_RUNTIME_FILES
                         | checker.DESCRIBE_FILES)
        self.assertEqual((case / "sdy1").read_bytes(), b"sdy1 bytes")
        self.assertEqual((case / "spm1").read_bytes(), b"spm1 bytes")
        self.assertEqual((case / "describe-report").read_text(), "describe\tcaptured\n")
        self.assertEqual((case / "describe-status").read_text(), "0\n")
        self.assertEqual((case / "start-stderr").read_text(), "start-stderr line\n")
        stage = next(line for line in calls.read_text().splitlines()
                     if line.startswith("pos-sandboxd-conformance stage"))
        self.assertRegex(stage, r"stage image\.raw signer\.der CN: 01 \S+/images/adapter \S+/spi1 "
                                r"runtime-attestation\.ed25519 \S+/launcher \S+ "
                                r"134217728 256 57999 1048576 16777216 honest$")
        # The sysctl the runtime starts under is read from the override file, not a constant.
        self.assertEqual((case / "fb-tunnels-sysctl").read_text(), "2\n")
        self.assertEqual((case / "stage-report").read_text(), f"staged\t{installed}\nunstaged\n")
        self.assertEqual((case / "stage-status").read_text(), "0\n")
        self.assertEqual((case / "start-status").read_text(), "0\n")
        self.assertEqual((case / "stop-status").read_text(), "0\n")
        self.assertIn(str(launcher), (case / "launcher-sha256").read_text())
        self.assertIn(str(installed), (case / "provider-sha256").read_text())
        self.assertIn("ELF Header", (case / "launcher-program-headers").read_text())
        self.assertEqual((case / "runtime-log").read_text(), "journal line\n")
        # The credential lists come over the bus, one NAME<TAB>JSON line each, in the checker's order.
        credentials = (case / "runtime-credentials").read_text().splitlines()
        self.assertEqual([line.split("\t")[0] for line in credentials], list(checker.CREDENTIAL_PROPERTIES))
        self.assertEqual(credentials, [
            f'{key}\t{{"type":"{kind}","data":[]}}' for key, kind in checker.CREDENTIAL_PROPERTIES.items()])
        busctl = [line for line in calls.read_text().splitlines() if line.startswith("busctl ")]
        self.assertEqual(busctl, [
            "busctl --json=short get-property org.freedesktop.systemd1 "
            f"/org/freedesktop/systemd1/unit/piglor_2dsandbox_2druntime_2eservice "
            f"org.freedesktop.systemd1.Service {key}" for key in checker.CREDENTIAL_PROPERTIES])
        # The `systemctl show` property list covers every row the checker judges.
        listed = {name for line in calls.read_text().splitlines() if line.startswith("systemctl show ")
                  and "--property=Id," in line
                  for name in line.split("--property=Id,")[1].split()[0].split(",")}
        judged = set(checker.RUNTIME_UNIT_PROPERTIES) | set(checker.EMPTY_UNIT_PROPERTIES) | {"MainPID", "ExecStart"}
        self.assertLessEqual(judged, listed | {"Id"})
        # Order: the journal is flushed after the stop and before the judged read; the unit's
        # start state and journal are taken before the properties.
        steps = [line.split()[0] + " " + " ".join(line.split()[1:3]) for line in calls.read_text().splitlines()]
        stop = next(i for i, step in enumerate(steps) if step.startswith("systemctl stop"))
        self.assertTrue(steps[stop + 1].startswith("journalctl --sync"), steps)
        self.assertTrue(steps[stop + 2].startswith("journalctl --boot"), steps)
        start = next(i for i, step in enumerate(steps) if step.startswith("systemd-run"))
        self.assertTrue(steps[start + 1].startswith("systemctl show"), steps)
        self.assertTrue(steps[start + 2].startswith("journalctl --sync"), steps)
        lines = calls.read_text().splitlines()
        described = [n for n, line in enumerate(lines) if line.startswith("pos-sandboxd-conformance describe")]
        self.assertEqual(len(described), 1)
        self.assertRegex(lines[described[0]], r"^pos-sandboxd-conformance describe \S+ 1$")
        self.assertLess(next(n for n, line in enumerate(lines) if line.startswith("systemd-run")), described[0])
        # The runtime root is removed again.
        self.assertFalse((self.base / "run-pigloros").exists())

    def provider_case_script(self, out: pathlib.Path, *, stager: str = "staged",
                             start_fails: bool = False, timeout_exit: int | None = None,
                             case_id: str = "work-area-exhaustion", polls: int = 600,
                             noisy: bool = False, rows: str = "execute\\texecuted\\n",
                             driver_exit: int = 3, attempts: int = 1,
                             reconciled: bool = False, recover_exit: int = 0,
                             invocation: str = "4242") -> str:
        """Stub every command provider_case runs and return the script that calls it.

        `stager` is how the stub stager behaves: "staged" reports and holds, "refuses" exits
        without a report, "wedged" never reports and never exits.
        """
        calls = self.base / "calls"
        images = self.base / "images"
        images.mkdir(exist_ok=True)
        (images / "positive.description").write_text("CN: 01\n")
        out.mkdir(exist_ok=True)
        installed = self.base / "installed"

        def log(name: str, body: str = "") -> None:
            self.shell.stub(name, f'printf "%s %s\\n" "{name}" "$*" >>"{calls}"\n{body}')

        tail = {"staged": f'printf "staged\\t{installed}\\n"\ncat >/dev/null\nexit 4',
                "refuses": "exit 4", "wedged": "exec sleep 600"}[stager]
        driver = ('head -c 200000 /dev/zero | tr "\\0" e\nhead -c 200000 /dev/zero | tr "\\0" x >&2\nexit 0'
                  if noisy else f'printf "{rows}"\nexit {driver_exit}')
        log("pos-sandboxd-conformance",
            f"if [[ $1 == execute ]]; then\n{driver}\nfi\n"
            f"if [[ $1 == recover-endpoints ]]; then exit {recover_exit}; fi\n{tail}")
        log("systemd-run", "exit 1" if start_fails else "")
        finished = "echo 'pos-sandboxd: restart reconciliation finished'; " if reconciled else ""
        log("journalctl", f'if [[ $1 != --sync ]]; then {finished}echo "journal line of $*"; fi')
        log("systemctl", 'if [[ $1 == show ]]; then '
            f'if [[ $* == *InvocationID* ]]; then echo "{invocation}"; else echo 4242; fi; fi')
        if timeout_exit is not None:
            # The real `timeout` kills a hung driver and exits 124; the stub is that outcome.
            log("timeout", f'printf "partial" >&2\nexit {timeout_exit}')
        # No loop or device-mapper device, no mount under the runtime root, no attempt unit
        # or cgroup: the case leaves nothing.
        log("find", "")
        script = [
            f'images="{images}"; spi1="{self.base}/spi1"; launcher="{self.base}/launcher"',
            f'RUNTIME_ROOT="{self.base}/run-pigloros"; STAGE_FIFO="{self.base}/stage-fifo"',
            f"STAGE_POLLS={polls}", f'FIXTURE_REVIEWER_KEY="{self.base}/reviewer.key"',
            "RECOVERY_WAIT_ATTEMPTS=2; RECOVERY_WAIT_STEP=0.01",
            "devices() { :; }; DEVICE_POLLS=1",
            f'cd "{out}"; mkdir -p provider-cases',
            f"provider_case {case_id} 67108864 64 30000 1048576 16777216 {attempts} "
            "work-area-exhaustion 33554432",
        ]
        return "\n".join(script)

    def test_provider_case_stages_with_its_ceilings_executes_once_and_records_raw_files(self):
        import check_provider_conformance as judge
        out = self.base / "out"
        self.shell.out(self.provider_case_script(out), COLLECTOR)
        case = out / "provider-cases" / "work-area-exhaustion"
        self.assertEqual({path.name for path in case.iterdir()}, set(judge.CASE_FILES))
        calls = (self.base / "calls").read_text().splitlines()
        stage = next(line for line in calls if line.startswith("pos-sandboxd-conformance stage"))
        # The ceilings follow the export directory and come before the adapter arguments.
        self.assertRegex(
            stage, r"/images/positive\.raw .*/images/positive\.der CN: 01 .*/images/adapter "
                   r".*/spi1 runtime-attestation\.ed25519 .*/launcher \S+ "
                   r"67108864 64 30000 1048576 16777216 work-area-exhaustion 33554432$")
        # The one execute names the runtime's main PID and the stager's export directory.
        execute = [line for line in calls if line.startswith("pos-sandboxd-conformance execute")]
        self.assertEqual(len(execute), 1)
        self.assertRegex(execute[0], r"^pos-sandboxd-conformance execute \S+ 4242$")
        self.assertEqual((case / "execute-report").read_text(), "execute\texecuted\n")
        # A driver that exits non-zero is evidence, not a stop of the collector.
        self.assertEqual((case / "execute-status").read_text(), "3\n")
        self.assertRegex((case / "timings").read_text(), r"^execute-seconds\t[0-9]+\.[0-9]{2}\n$")
        self.assertEqual(judge.parse_leftovers((case / "leftovers").read_text().splitlines()), [])
        self.assertEqual((case / "leftovers").read_text(), "clean\n")
        self.assertIn("stager exit status 4\n", (case / "execute-stderr").read_text())
        # The units' journal is kept beside the driver's own stderr, for a case that never ran.
        self.assertRegex((case / "execute-stderr").read_text(),
                         r"journal line of --boot --since=@[0-9]+\.[0-9]{6} --no-pager "
                         r"--output=short-monotonic --unit=piglor-sandbox-runtime\.service "
                         r"--unit=pigloros-attempt-\*")
        # The unit is stopped after the exchange and the runtime root is removed again.
        steps = [line.split()[0] + " " + " ".join(line.split()[1:2]) for line in calls]
        self.assertLess(steps.index("systemd-run --quiet"), steps.index("pos-sandboxd-conformance execute"))
        self.assertLess(steps.index("pos-sandboxd-conformance execute"), steps.index("systemctl stop"))
        self.assertFalse((self.base / "run-pigloros").exists())

    def test_a_control_case_selects_its_driver_option_and_keeps_its_act_rows_apart(self):
        import check_provider_conformance as judge
        rows = "execute\\texecuted\\noutcome\\tCancelled\\nact\\t{act}\\tdelivered\\n{more}"
        for case_id, option, act in (("cancel-before-release", "--cancel-before-release",
                                      "cancel-before-release"),
                                     ("cancel-while-running", "--cancel-running", "cancel"),
                                     ("revoked-while-running", "--revoke-running", "revoke")):
            more = ("revoke\\t" + "ab" * 32 + "\\t" + "cd" * 16 + "\\t" + "ef" * 32 + "\\tcancelled\\n"
                    if act == "revoke" else "sca1\\trecorded\\n")
            with self.subTest(case_id=case_id):
                out = self.base / case_id
                self.shell.out(self.provider_case_script(
                    out, case_id=case_id, driver_exit=0,
                    rows=rows.format(act=act, more=more)), COLLECTOR)
                case = out / "provider-cases" / case_id
                self.assertEqual({path.name for path in case.iterdir()},
                                 {*judge.CASE_FILES, "act-report"})
                execute = [line for line in (self.base / "calls").read_text().splitlines()
                           if line.startswith("pos-sandboxd-conformance execute")]
                self.assertRegex(execute[-1], rf"^pos-sandboxd-conformance execute \S+ 4242 {option}$")
                self.assertEqual((case / "execute-report").read_text(),
                                 "execute\texecuted\noutcome\tCancelled\n")
                revoke_row = (f"revoke\t{'ab' * 32}\t{'cd' * 16}\t{'ef' * 32}\tcancelled\n"
                              if act == "revoke" else "sca1\trecorded\n")
                self.assertEqual((case / "act-report").read_text(),
                                 f"act\t{act}\tdelivered\n{revoke_row}")
                (self.base / "calls").unlink()

    def test_an_admission_case_stages_a_refused_installation_and_runs_no_runtime(self):
        import check_provider_conformance as judge
        rows = "execute\\trefused\\t{code}\\nrequest\\t{request}\\nact\\t{act}\\tdelivered\\n"
        request = "ab" * 16
        for case_id, defect, code, act in (
                ("revoked-before-admission", f"--revoked-reviewer-key={self.base}/reviewer.key",
                 "TrustRevoked", "revoke-fixture"),
                ("missing-host-feature", "--host-feature-failed",
                 "ProviderCapabilityMissing", "missing-feature")):
            with self.subTest(case_id=case_id):
                out = self.base / case_id
                self.shell.out(self.provider_case_script(
                    out, case_id=case_id, driver_exit=0,
                    rows=rows.format(code=code, request=request, act=act)), COLLECTOR)
                case = out / "provider-cases" / case_id
                self.assertEqual({path.name for path in case.iterdir()},
                                 {*judge.CASE_FILES, "act-report"})
                calls = (self.base / "calls").read_text().splitlines()
                stage = next(line for line in calls if line.startswith("pos-sandboxd-conformance stage"))
                self.assertTrue(stage.endswith(
                    f"67108864 64 30000 1048576 16777216 {defect} work-area-exhaustion 33554432"), stage)
                execute = [line for line in calls if line.startswith("pos-sandboxd-conformance execute")]
                self.assertRegex(execute[-1], rf"^pos-sandboxd-conformance execute \S+ 1 "
                                              rf"--{'revoked-admission' if code == 'TrustRevoked' else 'missing-host-feature'}$")
                self.assertNotIn("systemd-run", "\n".join(calls))
                self.assertEqual((case / "act-report").read_text(), f"act\t{act}\tdelivered\n")
                self.assertEqual((case / "execute-report").read_text(),
                                 f"execute\trefused\t{code}\nrequest\t{request}\n")
                (self.base / "calls").unlink()

    def test_a_broker_kill_restarts_the_runtime_and_records_the_restart_in_the_act_report(self):
        import check_provider_conformance as judge
        agr1 = "ab" * 32
        rows = (f"execute\\texecuted\\noutcome\\tUnavailableAfterAdmission\\nevents\\t\\nagr1\\t{agr1}\\n"
                "act\\tbroker-kill\\tdelivered\\n")
        out = self.base / "out"
        self.shell.out(self.provider_case_script(
            out, case_id="broker-crash-recovery", rows=rows, driver_exit=0, reconciled=True), COLLECTOR)
        case = out / "provider-cases" / "broker-crash-recovery"
        self.assertEqual({path.name for path in case.iterdir()}, {*judge.CASE_FILES, "act-report"})
        self.assertEqual((case / "act-report").read_text(),
                         "act\tbroker-kill\tdelivered\nbroker\trestarted\n")
        calls = (self.base / "calls").read_text().splitlines()
        execute = next(line for line in calls if line.startswith("pos-sandboxd-conformance execute"))
        self.assertRegex(execute, r"^pos-sandboxd-conformance execute \S+ 4242 --broker-kill$")
        steps = [" ".join(line.split()[:2]) for line in calls]
        # The endpoints are cleaned after the exchange and before the runtime is started again.
        recover = steps.index("pos-sandboxd-conformance recover-endpoints")
        self.assertLess(steps.index("pos-sandboxd-conformance execute"), recover)
        self.assertEqual(steps.count("systemd-run --quiet"), 2)
        self.assertLess(recover, len(steps) - 1 - steps[::-1].index("systemd-run --quiet"))
        # The recovery is read from the restarted runtime's own invocation, not the killed one's.
        self.assertTrue(any("journalctl" in line and "_SYSTEMD_INVOCATION_ID=4242" in line
                            for line in calls), calls)
        manifest = judge.load_manifest(
            ROOT / "crates/pos-conformance/tests/vectors/provider-cases-v1.json")
        case_manifest = next(item for item in manifest["cases"] if item["id"] == "broker-crash-recovery")
        verdict = judge.judge_case(
            case_manifest, (case / "execute-report").read_text().splitlines(),
            ["clean"], (case / "act-report").read_text().splitlines())
        self.assertEqual(verdict["status"], "passed", verdict)

    def test_a_broker_that_did_not_finish_reconciling_is_not_recorded_as_restarted(self):
        rows = "execute\\texecuted\\nact\\tbroker-kill\\tdelivered\\n"
        for label, options in (("unreconciled", {}), ("endpoints refused", {"recover_exit": 1, "reconciled": True})):
            with self.subTest(label):
                out = self.base / label.replace(" ", "-")
                self.shell.out(self.provider_case_script(
                    out, case_id="broker-crash-recovery", rows=rows, driver_exit=0, **options), COLLECTOR)
                case = out / "provider-cases" / "broker-crash-recovery"
                self.assertEqual((case / "act-report").read_text(), "act\tbroker-kill\tdelivered\n")
                if options:
                    calls = (self.base / "calls").read_text()
                    self.assertEqual(calls.count("systemd-run --quiet"), 1)
                (self.base / "calls").unlink()

    def test_a_restarted_runtime_without_an_invocation_is_not_recorded_as_restarted(self):
        rows = "execute\\texecuted\\nact\\tbroker-kill\\tdelivered\\n"
        out = self.base / "out"
        self.shell.out(self.provider_case_script(
            out, case_id="broker-crash-recovery", rows=rows, driver_exit=0, reconciled=True,
            invocation=""), COLLECTOR)
        case = out / "provider-cases" / "broker-crash-recovery"
        self.assertEqual((case / "act-report").read_text(), "act\tbroker-kill\tdelivered\n")
        calls = (self.base / "calls").read_text()
        self.assertEqual(calls.count("systemd-run --quiet"), 2)
        self.assertNotIn("_SYSTEMD_INVOCATION_ID", calls)

    def test_a_broker_kill_driver_that_fails_restarts_nothing(self):
        out = self.base / "out"
        self.shell.out(self.provider_case_script(
            out, case_id="broker-crash-recovery", reconciled=True), COLLECTOR)
        case = out / "provider-cases" / "broker-crash-recovery"
        self.assertFalse((case / "act-report").exists())
        self.assertNotIn("recover-endpoints", (self.base / "calls").read_text())

    def test_a_concurrent_case_stages_every_attempt_and_splits_the_rows_of_each(self):
        rows = "".join(
            f"{n}\\texecute\\texecuted\\n{n}\\toutcome\\tCompleted\\n{n}\\tinterval\\t{n}\\t{n + 9}\\n"
            for n in (1, 2, 3))
        out = self.base / "out"
        self.shell.out(self.provider_case_script(
            out, case_id="concurrent-attempts", attempts=3, rows=rows, driver_exit=0), COLLECTOR)
        case = out / "provider-cases" / "concurrent-attempts"
        self.assertEqual({path.name for path in case.iterdir()},
                         {"attempt-1", "attempt-2", "attempt-3", "timings", "leftovers", "live"})
        for n in (1, 2, 3):
            attempt = case / f"attempt-{n}"
            self.assertEqual((attempt / "execute-report").read_text(),
                             "execute\texecuted\noutcome\tCompleted\n")
            self.assertEqual((attempt / "interval").read_text(), f"interval\t{n}\t{n + 9}\n")
        # The guest's diagnostics of the whole case are kept with the first attempt.
        self.assertEqual({path.name for path in (case / "attempt-1").iterdir()},
                         {"execute-report", "interval", "execute-stderr", "execute-status",
                          "runtime-output"})
        self.assertEqual({path.name for path in (case / "attempt-2").iterdir()},
                         {"execute-report", "interval"})
        calls = (self.base / "calls").read_text().splitlines()
        stage = next(line for line in calls if line.startswith("pos-sandboxd-conformance stage"))
        self.assertTrue(stage.endswith(
            "67108864 64 30000 1048576 16777216 --concurrent=3 work-area-exhaustion 33554432"), stage)
        execute = next(line for line in calls if line.startswith("pos-sandboxd-conformance execute"))
        self.assertRegex(execute, r"^pos-sandboxd-conformance execute \S+ 4242 --concurrent=3$")

    def test_a_row_that_no_attempt_owns_leaves_every_attempt_without_evidence(self):
        for stray in ("9\\texecute\\texecuted\\n", "x\\tinterval\\t1\\t2\\n"):
            with self.subTest(stray=stray):
                out = self.base / "out"
                self.shell.out(self.provider_case_script(
                    out, case_id="concurrent-attempts", attempts=2, driver_exit=0,
                    rows="1\\texecute\\texecuted\\n2\\texecute\\texecuted\\n" + stray), COLLECTOR)
                case = out / "provider-cases" / "concurrent-attempts"
                for n in (1, 2):
                    names = {path.name for path in (case / f"attempt-{n}").iterdir()}
                    self.assertFalse(names & {"execute-report", "interval"}, names)
                shutil.rmtree(out)

    def test_each_attempt_file_of_a_concurrent_case_is_capped_on_its_own(self):
        rows = (f"1\\toutcome\\t{'x' * 70000}\\n1\\tinterval\\t{'7' * 70000}\\n"
                "2\\toutcome\\tsmall\\n2\\tinterval\\t1\\t2\\n")
        out = self.base / "out"
        self.shell.out(self.provider_case_script(
            out, case_id="concurrent-attempts", attempts=3, rows=rows, driver_exit=0), COLLECTOR)
        case = out / "provider-cases" / "concurrent-attempts"
        for name in ("execute-report", "interval"):
            self.assertEqual(len((case / "attempt-1" / name).read_bytes()), 65536, name)
        self.assertEqual((case / "attempt-2" / "execute-report").read_text(), "outcome\tsmall\n")
        self.assertEqual((case / "attempt-2" / "interval").read_text(), "interval\t1\t2\n")

    def test_a_concurrent_driver_that_fails_leaves_every_attempt_without_evidence(self):
        out = self.base / "out"
        self.shell.out(self.provider_case_script(
            out, case_id="concurrent-attempts", attempts=2,
            rows="1\\texecute\\texecuted\\n1\\tinterval\\t1\\t2\\n"), COLLECTOR)
        case = out / "provider-cases" / "concurrent-attempts"
        self.assertEqual({path.name for path in case.iterdir()},
                         {"attempt-1", "attempt-2", "timings", "leftovers", "live"})
        self.assertEqual({path.name for path in (case / "attempt-1").iterdir()},
                         {"execute-stderr", "execute-status", "runtime-output"})
        self.assertEqual(list((case / "attempt-2").iterdir()), [])

    def test_a_control_driver_that_fails_leaves_its_report_alone_and_no_act_report(self):
        out = self.base / "out"
        self.shell.out(self.provider_case_script(
            out, case_id="cancel-before-release", rows="execute\\tfailed\\tno\\n"), COLLECTOR)
        case = out / "provider-cases" / "cancel-before-release"
        self.assertEqual((case / "execute-report").read_text(), "execute\tfailed\tno\n")
        self.assertFalse((case / "act-report").exists())

    def test_a_control_driver_that_reports_no_act_leaves_no_act_report(self):
        out = self.base / "out"
        self.shell.out(self.provider_case_script(
            out, case_id="cancel-while-running", driver_exit=0), COLLECTOR)
        case = out / "provider-cases" / "cancel-while-running"
        self.assertEqual((case / "execute-report").read_text(), "execute\texecuted\n")
        self.assertFalse((case / "act-report").exists())

    def test_a_case_that_did_not_stage_has_no_report_and_never_starts_the_runtime(self):
        out = self.base / "out"
        self.shell.out(self.provider_case_script(out, stager="refuses"), COLLECTOR)
        case = out / "provider-cases" / "work-area-exhaustion"
        self.assertEqual({path.name for path in case.iterdir()},
                         {"execute-stderr", "leftovers", "runtime-output"})
        calls = (self.base / "calls").read_text()
        self.assertNotIn("systemd-run", calls)
        self.assertNotIn("conformance execute", calls)
        self.assertIn("stager exit status 4\n", (case / "execute-stderr").read_text())

    def test_a_stager_that_never_reports_is_killed_and_the_case_still_finishes(self):
        out = self.base / "out"
        started = time.monotonic()
        self.shell.out(self.provider_case_script(out, stager="wedged", polls=2), COLLECTOR)
        self.assertLess(time.monotonic() - started, 30)
        case = out / "provider-cases" / "work-area-exhaustion"
        self.assertEqual({path.name for path in case.iterdir()},
                         {"execute-stderr", "leftovers", "runtime-output"})
        # SIGKILL, as the shell reports it.
        self.assertIn("stager exit status 137\n", (case / "execute-stderr").read_text())
        self.assertNotIn("systemd-run", (self.base / "calls").read_text())
        self.assertEqual((case / "leftovers").read_text(), "clean\n")

    def test_a_runtime_that_fails_to_start_leaves_no_report_but_is_stopped_and_checked(self):
        out = self.base / "out"
        self.shell.out(self.provider_case_script(out, start_fails=True), COLLECTOR)
        case = out / "provider-cases" / "work-area-exhaustion"
        self.assertEqual({path.name for path in case.iterdir()},
                         {"execute-stderr", "leftovers", "runtime-output"})
        calls = (self.base / "calls").read_text()
        self.assertNotIn("conformance execute", calls)
        self.assertIn("systemctl stop", calls)
        self.assertEqual((case / "leftovers").read_text(), "clean\n")
        self.assertIn("stager exit status 4\n", (case / "execute-stderr").read_text())

    def test_a_driver_the_timeout_killed_is_recorded_with_its_status_and_the_case_goes_on(self):
        out = self.base / "out"
        self.shell.out(self.provider_case_script(out, timeout_exit=124), COLLECTOR)
        case = out / "provider-cases" / "work-area-exhaustion"
        self.assertEqual((case / "execute-status").read_text(), "124\n")
        self.assertEqual((case / "execute-report").read_text(), "")
        self.assertIn("partial", (case / "execute-stderr").read_text())
        self.assertTrue((case / "timings").exists())
        self.assertEqual((case / "leftovers").read_text(), "clean\n")
        self.assertIn("systemctl stop", (self.base / "calls").read_text())

    def test_a_case_id_that_is_not_a_plain_identifier_is_refused_before_anything_runs(self):
        out = self.base / "out"
        for case_id in ("../x", "A", "a_b", "-a", "a--b", "a-", "''"):
            with self.subTest(case_id=case_id):
                result = self.shell.run(self.provider_case_script(out, case_id=case_id), COLLECTOR)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("is not a case id", result.stderr)
                self.assertEqual(list((out / "provider-cases").iterdir()), [])
                self.assertFalse((self.base / "calls").exists())

    def test_the_guest_bounds_the_report_and_stderr_to_what_the_judge_reads(self):
        import check_provider_conformance as judge
        self.assertEqual(
            self.shell.out('printf "%s" "${EVIDENCE_LIMIT}"', COLLECTOR), str(judge.MAX_EVIDENCE_BYTES))
        out = self.base / "out"
        self.shell.out(self.provider_case_script(out, noisy=True), COLLECTOR)
        case = out / "provider-cases" / "work-area-exhaustion"
        # A driver that writes far more than the bound is cut to it, and no temporary file stays.
        self.assertEqual((case / "execute-report").stat().st_size, judge.MAX_EVIDENCE_BYTES)
        # The noise is cut to leave room for the journal's newest lines and the status line.
        status_line = "stager exit status 4\n"
        stderr = (case / "execute-stderr").read_text()
        noise = "x" * (judge.MAX_EVIDENCE_BYTES - 8192 - 16384 - 32 - 1)
        self.assertTrue(stderr.startswith(noise))
        self.assertFalse(stderr.startswith(noise + "x"))
        self.assertIn("journal line of", stderr)
        self.assertTrue(stderr.endswith(status_line))
        self.assertEqual({path.name for path in case.iterdir()}, set(judge.CASE_FILES))

    def test_a_flood_of_journal_lines_and_noise_keeps_the_newest_within_the_judges_bound(self):
        import check_provider_conformance as judge
        out = self.base / "out"
        script = self.provider_case_script(out, noisy=True)
        padding = "y" * 100
        self.shell.stub(
            "journalctl",
            f'if [[ $1 != --sync ]]; then seq 1 3000 | awk \'{{ printf "line %d {padding}\\n", $1 }}\'; fi')
        self.shell.out(script, COLLECTOR)
        case = out / "provider-cases" / "work-area-exhaustion"
        stderr = (case / "execute-stderr").read_text()
        status_line = "stager exit status 4\n"
        noise = judge.MAX_EVIDENCE_BYTES - 8192 - 16384 - 32 - 1
        self.assertEqual(len(stderr), noise + 1 + 16384 + len(status_line))
        self.assertLessEqual(len(stderr), judge.MAX_EVIDENCE_BYTES)
        self.assertTrue(stderr.startswith("x" * noise))
        self.assertFalse(stderr.startswith("x" * (noise + 1)))
        self.assertIn("line 3000 ", stderr)
        self.assertNotIn("line 2000 ", stderr)
        output = (case / "runtime-output").read_text()
        self.assertEqual(len(output), judge.MAX_EVIDENCE_BYTES)
        self.assertTrue(output.endswith(f"line 3000 {padding}\n"))
        self.assertNotIn("line 1 ", output)

    def timing_case(self, journal: str):
        out = self.base / "out"
        script = self.provider_case_script(out)
        self.shell.stub("journalctl", journal)
        self.shell.out(script, COLLECTOR)
        case = out / "provider-cases" / "work-area-exhaustion"
        return case, (case / "execute-stderr").read_text()

    TIMING = "[    1.000000] host pos-sandboxd[7]: control-exchange timing:"
    RUNTIME_ONLY = 'if [[ $1 != --sync && "$*" != *pigloros-attempt* ]]; then '

    def test_the_first_control_exchange_timing_lines_survive_a_flood_of_later_ones(self):
        case, stderr = self.timing_case(
            'if [[ $1 != --sync ]]; then seq 1 3000 | awk \'{ printf "' + self.TIMING + ' exchange %d\\n", $1 }\'; fi')
        lines = stderr.splitlines()
        self.assertEqual(lines.count(self.TIMING + " exchange 1"), 1)
        self.assertIn(self.TIMING + " exchange 64", lines)
        self.assertNotIn(self.TIMING + " exchange 65", lines)
        self.assertIn(self.TIMING + " exchange 3000", lines)
        self.assertEqual({path.name for path in case.iterdir()}, self.case_files())

    def case_files(self):
        import check_provider_conformance as judge
        return set(judge.CASE_FILES)

    def test_a_journal_far_larger_than_the_pipe_buffer_still_ends_the_case_and_leaves_no_file(self):
        # 64 lines of 1500 bytes exceed the 64 KiB pipe buffer, so a `head -n 64 | head -c` chain
        # always dies of SIGPIPE after the byte cap is reached.
        pad = "z" * 1500
        case, stderr = self.timing_case(
            self.RUNTIME_ONLY + 'seq 1 3000 | awk \'{ printf "' + self.TIMING + ' exchange %d ' + pad + '\\n", $1 }\'; fi')
        head = [line for line in stderr.splitlines() if line.startswith(self.TIMING)]
        self.assertTrue(0 < len(head) < 64)
        self.assertTrue(all(line.endswith(pad) for line in head))
        self.assertLessEqual(sum(len(line) + 1 for line in head), 8192)
        self.assertEqual(stderr.splitlines().count(head[0]), 1)
        self.assertTrue(stderr.endswith("stager exit status 4\n"))
        self.assertEqual({path.name for path in case.iterdir()}, self.case_files())

    def test_the_timing_cap_counts_bytes_of_multibyte_lines(self):
        case, stderr = self.timing_case(
            self.RUNTIME_ONLY + 'seq 1 64 | awk \'{ s = ""; for (i = 0; i < 100; i++) s = s "\\303\\251"; '
            'printf "' + self.TIMING + ' exchange %d %s\\n", $1, s }\'; fi')
        head = [line for line in stderr.encode().split(b"\n") if line.startswith(self.TIMING.encode())]
        self.assertTrue(0 < len(head) < 64)
        self.assertLessEqual(sum(len(line) + 1 for line in head), 8192)
        self.assertEqual({path.name for path in case.iterdir()}, self.case_files())

    def test_the_kept_timing_lines_are_a_strict_prefix_of_the_runtimes(self):
        big = "y" * 9000
        case, stderr = self.timing_case(
            self.RUNTIME_ONLY + 'echo "' + self.TIMING + ' first"; echo "' + self.TIMING + ' big ' + big
            + '"; echo "' + self.TIMING + ' third"; fi')
        self.assertIn(self.TIMING + " first\n", stderr)
        self.assertNotIn("big yyy", stderr)
        self.assertNotIn(" third", stderr)

    def test_a_marker_that_is_not_the_start_of_the_message_is_not_a_timing_line(self):
        case, stderr = self.timing_case(
            self.RUNTIME_ONLY + 'echo "[    1.000000] host pos-sandboxd[7]: quoted control-exchange timing: forged"; '
            'echo "control-exchange timing: bare forged"; echo "' + self.TIMING + ' real"; fi')
        self.assertIn(self.TIMING + " real\n", stderr)
        self.assertNotIn("forged", stderr)

    def test_the_first_quarantine_line_survives_a_flood_of_later_lines(self):
        quarantine = "[    1.000000] host pos-sandboxd[7]: lifecycle quarantine: attempt 01 cleanup Some(refused)"
        case, stderr = self.timing_case(
            'if [[ $1 != --sync ]]; then echo "' + quarantine + '"; seq 1 3000 | awk \'{ printf "line %d\\n", $1 }\'; fi')
        self.assertEqual(stderr.splitlines().count(quarantine), 1)
        self.assertEqual({path.name for path in case.iterdir()}, self.case_files())

    def test_a_timing_line_is_not_repeated_in_the_journal_tail(self):
        case, stderr = self.timing_case(
            'if [[ $1 != --sync ]]; then echo "' + self.TIMING + ' a"; echo "' + self.TIMING
            + ' b"; echo "other line"; fi')
        lines = stderr.splitlines()
        self.assertEqual(lines.count(self.TIMING + " a"), 1)
        self.assertEqual(lines.count(self.TIMING + " b"), 1)
        self.assertEqual(lines.count("other line"), 1)

    def test_a_full_timing_block_and_a_flooded_tail_keep_a_cut_stderr_within_the_judges_bound(self):
        import check_provider_conformance as judge
        pad = "p" * (127 - len(self.TIMING) - 1)
        out = self.base / "out"
        script = self.provider_case_script(out, noisy=True)
        self.shell.stub(
            "journalctl",
            'if [[ $1 == --sync ]]; then exit 0; fi\n' + self.RUNTIME_ONLY
            + 'seq 1 64 | awk \'{ printf "' + self.TIMING + ' %s\\n", "' + pad + '" }\'; else '
            'seq 1 3000 | awk \'{ printf "line %d ' + "y" * 100 + '\\n", $1 }\'; fi')
        self.shell.out(script, COLLECTOR)
        stderr = (out / "provider-cases" / "work-area-exhaustion" / "execute-stderr").read_bytes()
        self.assertEqual(stderr.count((self.TIMING + " " + pad + "\n").encode()), 64)
        self.assertLessEqual(len(stderr), judge.MAX_EVIDENCE_BYTES)

    def test_empty_journal_lines_stay_in_the_tail_when_there_are_no_timing_lines(self):
        case, stderr = self.timing_case(
            'if [[ $1 != --sync ]]; then printf "first\\n\\nsecond\\n"; fi')
        self.assertIn("first\n\nsecond\n", stderr)

    def test_a_cut_stderr_does_not_glue_its_last_line_to_the_timing_lines(self):
        out = self.base / "out"
        script = self.provider_case_script(out, noisy=True)
        self.shell.stub(
            "journalctl", 'if [[ $1 != --sync ]]; then echo "' + self.TIMING + ' exchange 1"; fi')
        self.shell.out(script, COLLECTOR)
        stderr = (out / "provider-cases" / "work-area-exhaustion" / "execute-stderr").read_text()
        self.assertIn("x\n" + self.TIMING + " exchange 1\n", stderr)

    def test_only_the_runtime_units_lines_count_as_timing_lines(self):
        case, stderr = self.timing_case(r'''
if [[ $1 == --sync ]]; then exit 0; fi
if [[ "$*" == *pigloros-attempt* ]]; then
  echo "[    1.000000] host attempt[9]: control-exchange timing: forged by the workload"
  seq 1 3000 | awk '{ printf "line %d\n", $1 }'
else
  echo "[    1.000000] host pos-sandboxd[7]: control-exchange timing: real exchange"
fi
''')
        self.assertIn("control-exchange timing: real exchange\n", stderr)
        self.assertNotIn("forged by the workload", stderr)

    def test_a_failing_journal_read_leaves_no_file_behind_and_the_case_still_ends(self):
        case, stderr = self.timing_case(
            'if [[ $1 == --sync ]]; then exit 0; fi\n'
            'if [[ "$*" == *pigloros-attempt* ]]; then echo "journal tail line"; else exit 1; fi')
        self.assertIn("journal tail line\n", stderr)
        self.assertTrue(stderr.endswith("stager exit status 4\n"))
        self.assertEqual({path.name for path in case.iterdir()}, self.case_files())

    def test_the_captured_journal_starts_at_the_case_and_asks_for_a_form_journalctl_accepts(self):
        out = self.base / "out"
        script = self.provider_case_script(out)
        # One line older than the case and one later; a since that is not `@SECONDS.MICROSECONDS`
        # (the form the collector's other journal reads use) is an error, not an empty journal.
        self.shell.stub("journalctl", r'''
if [[ $1 == --sync ]]; then exit 0; fi
since=""
for argument in "$@"; do
  case "${argument}" in --since=*) since="${argument#--since=}" ;; esac
done
[[ ${since} =~ ^@[0-9]+\.[0-9]{6}$ ]] || { echo "bad since: ${since}" >&2; exit 1; }
epoch="${since#@}"
epoch="${epoch%.*}"
now="$(date +%s)"
if (( now - 3600 >= epoch )); then echo "line before the case"; fi
if (( now + 3600 >= epoch )); then echo "line after the case start"; fi
''')
        self.shell.out(script, COLLECTOR)
        case = out / "provider-cases" / "work-area-exhaustion"
        for name in ("execute-stderr", "runtime-output"):
            text = (case / name).read_text()
            self.assertIn("line after the case start", text, name)
            self.assertNotIn("line before the case", text, name)
            self.assertNotIn("bad since", text, name)

    def test_the_leftovers_name_every_leaked_resource_in_the_judges_format(self):
        import check_provider_conformance as judge
        devices = self.base / "devices"
        devices.write_text("loop\tloop0\t/img\t/img\t7:0\tloop0p1\n")
        self.shell.stub("systemctl", 'echo "pigloros-attempt-0123.service loaded active running x"')
        self.shell.stub("find", 'echo "system.slice/pigloros-attempt-0123.service"')
        out = self.base / "leftovers"
        script = "\n".join([
            f'RUNTIME_ROOT="/proc"; devices() {{ cat "{devices}"; }}; DEVICE_POLLS=1',
            f'record_leftovers "{out}" /dev/null',
        ])
        self.shell.out(script, COLLECTOR)
        rows = out.read_text().splitlines()
        # The mount under the runtime root comes from the real mount table: /proc is mounted.
        self.assertIn("leak\tmount\tloop loop0 /img /img 7:0 loop0p1", rows)
        self.assertIn("leak\tmount\t/proc", rows)
        self.assertIn("leak\tunit\tpigloros-attempt-0123.service", rows)
        self.assertIn("leak\tcgroup\tsystem.slice/pigloros-attempt-0123.service", rows)
        leaked = judge.parse_leftovers(rows)
        self.assertEqual(len(leaked), len(rows))

    def test_a_blank_line_is_no_leak_and_never_becomes_a_row_without_a_detail(self):
        import check_provider_conformance as judge
        devices = self.base / "devices"
        devices.write_text("\n  \n")
        self.shell.stub("systemctl", 'printf "\\n   \\n"')
        self.shell.stub("find", 'printf "\\n\\n"')
        out = self.base / "leftovers"
        script = "\n".join([
            f'RUNTIME_ROOT="{self.base}/none"; devices() {{ cat "{devices}"; }}; DEVICE_POLLS=1',
            f'record_leftovers "{out}" /dev/null',
        ])
        self.shell.out(script, COLLECTOR)
        self.assertEqual(out.read_text(), "clean\n")
        self.assertEqual(judge.parse_leftovers(out.read_text().splitlines()), [])
        # One real leak among blank lines is one row, with its detail.
        self.shell.stub("find", 'printf "\\nsystem.slice/pigloros-attempt-9.service\\n\\n"')
        self.shell.out(script, COLLECTOR)
        self.assertEqual(out.read_text(), "leak\tcgroup\tsystem.slice/pigloros-attempt-9.service\n")

    def test_a_cgroup_walk_that_fails_after_printing_still_records_what_it_found(self):
        import check_provider_conformance as judge
        self.shell.stub("systemctl", "")
        self.shell.stub("find", 'echo "system.slice/pigloros-attempt-7.service"\nexit 1')
        out = self.base / "leftovers"
        script = "\n".join([
            f'RUNTIME_ROOT="{self.base}/none"; devices() {{ :; }}; DEVICE_POLLS=1',
            f'record_leftovers "{out}" /dev/null',
            'echo reached',
        ])
        self.assertEqual(self.shell.out(script, COLLECTOR), "reached\n")
        self.assertEqual(out.read_text(), "leak\tcgroup\tsystem.slice/pigloros-attempt-7.service\n")
        self.assertEqual(len(judge.parse_leftovers(out.read_text().splitlines())), 1)

    def test_a_cgroup_walk_that_fails_before_printing_is_a_leak_and_never_clean(self):
        import check_provider_conformance as judge
        self.shell.stub("systemctl", "")
        out = self.base / "leftovers"
        script = "\n".join([
            f'RUNTIME_ROOT="{self.base}/none"; devices() {{ :; }}; DEVICE_POLLS=1',
            f'record_leftovers "{out}" /dev/null',
            'echo reached',
        ])
        # find fails at once (an unreadable /sys/fs/cgroup), or exits 127 as a missing find does.
        for body in ("exit 1", "exit 127"):
            with self.subTest(body=body):
                self.shell.stub("find", body)
                self.assertEqual(self.shell.out(script, COLLECTOR), "reached\n")
                self.assertEqual(out.read_text(), "leak\tcgroup\tcgroup-walk-failed\n")
                self.assertEqual(
                    judge.parse_leftovers(out.read_text().splitlines()), ["cgroup: cgroup-walk-failed"])
        # A walk that prints a row and then fails keeps that row, and adds no marker.
        self.shell.stub("find", 'echo "system.slice/pigloros-attempt-3.service"\nexit 1')
        self.shell.out(script, COLLECTOR)
        self.assertEqual(out.read_text(), "leak\tcgroup\tsystem.slice/pigloros-attempt-3.service\n")
        # A walk that succeeds and finds nothing is clean.
        self.shell.stub("find", "exit 0")
        self.shell.out(script, COLLECTOR)
        self.assertEqual(out.read_text(), "clean\n")

    def test_only_the_runtime_root_and_what_is_below_it_count_as_a_leaked_mount(self):
        self.shell.stub("systemctl", "")
        self.shell.stub("find", "")
        out = self.base / "leftovers"

        def rows(root: str) -> list[str]:
            script = f'RUNTIME_ROOT="{root}"; devices() {{ :; }}; DEVICE_POLLS=1\nrecord_leftovers "{out}" /dev/null'
            self.shell.out(script, COLLECTOR)
            return out.read_text().splitlines()

        # /proc is mounted, and so is /proc/sys/fs/binfmt_misc or another mount below it.
        self.assertIn("leak\tmount\t/proc", rows("/proc"))
        # A sibling that only shares the prefix is not the runtime root.
        self.assertEqual(rows("/pro"), ["clean"])

    def test_a_mount_a_case_leaves_is_recorded_then_detached_so_the_next_case_can_start(self):
        out = self.base / "out"
        root = self.base / "run-pigloros"
        attempt = f"{root}/sandbox/attempts/0101/root"
        # The first case ends with the attempt's root still mounted: removal then fails with
        # EBUSY, and the next provision_runtime (a plain mkdir) would find the root there.
        (self.base / "mountinfo").write_text(
            f"1 2 0:3 / {root}/sandbox rw - tmpfs tmpfs rw\n9 2 0:4 / {attempt} rw - tmpfs tmpfs rw\n"
            f"9 2 0:5 / {self.base}/run-pigloros-sibling rw - tmpfs tmpfs rw\n")
        detached = self.base / "detached"
        self.shell.stub("umount", f'printf "%s\\n" "$*" >>"{detached}"')
        self.shell.stub(
            "rm", f'for a in "$@"; do [[ $a == --one-file-system && ! -e "{detached}" ]] && exit 1; done\n'
                  'exec /bin/rm "$@"')
        script = self.provider_case_script(out).replace(
            "\nprovider_case ", f'\nMOUNTINFO="{self.base}/mountinfo"\nprovider_case ', 1)
        script += "\nprovider_case second 67108864 64 30000 1048576 16777216 1 honest\necho reached"
        self.assertEqual(self.shell.out(script, COLLECTOR), "reached\n")
        # Deepest first, lazily, and never the sibling that only shares the prefix.
        first = detached.read_text().splitlines()[:2]
        self.assertEqual(first, [f"--lazy -- {attempt}", f"--lazy -- {root}/sandbox"])
        for case in ("work-area-exhaustion", "second"):
            rows = (out / "provider-cases" / case / "leftovers").read_text().splitlines()
            self.assertEqual(rows, [f"leak\tmount\t{root}/sandbox", f"leak\tmount\t{attempt}"])
        self.assertFalse(root.exists())
        # The attempt units a case leaves loaded are stopped, so the next case can reuse their names.
        self.assertIn("systemctl stop pigloros-attempt-*", (self.base / "calls").read_text())

    def test_mountinfo_escapes_are_decoded_before_a_mount_is_recorded_or_detached(self):
        root = self.base / "run pigloros"
        (self.base / "mountinfo").write_text(
            f"1 2 0:3 / {str(root).replace(' ', chr(92) + '040')}/a\\134b rw - tmpfs tmpfs rw\n"
            f"1 2 0:3 / {str(root).replace(' ', chr(92) + '040')}/t\\011t rw - tmpfs tmpfs rw\n")
        script = "\n".join([
            f'RUNTIME_ROOT="{root}"; MOUNTINFO="{self.base}/mountinfo"',
            "runtime_mounts",
        ])
        self.assertEqual(self.shell.out(script, COLLECTOR).split("\n")[:2],
                         [f"{root}/a\\b", f"{root}/t\tt"])
        # A tab in a path becomes a space in the row, so that the row keeps its three fields.
        self.shell.stub("systemctl", "")
        self.shell.stub("find", "")
        out = self.base / "leftovers"
        script += "\n" + "\n".join(["devices() { :; }; DEVICE_POLLS=1", f'record_leftovers "{out}" /dev/null'])
        self.shell.out(script, COLLECTOR)
        self.assertEqual(out.read_text().splitlines(),
                         [f"leak\tmount\t{root}/a\\b", f"leak\tmount\t{root}/t t"])

    def test_mountinfo_decoding_is_byte_exact_single_pass_and_one_line_per_mount(self):
        root = self.base / "root"
        (self.base / "mountinfo").write_text(
            f"1 2 0:3 / {root}/caf\\303\\251 rw - tmpfs tmpfs rw\n"
            f"1 2 0:3 / {root}/x\\134040y rw - tmpfs tmpfs rw\n"
            f"1 2 0:3 / {root}/a\\012b rw - tmpfs tmpfs rw\n")
        script = f'RUNTIME_ROOT="{root}"; MOUNTINFO="{self.base}/mountinfo"; runtime_mounts'
        # Even under a UTF-8 locale: two bytes make the e-acute, a decoded backslash is not
        # decoded again (the text \040 stays), and a decoded newline is a space.
        result = subprocess.run(
            ["bash", "-c", f'source "{COLLECTOR}"\n{script}'],
            env=dict(os.environ, PATH=f"{self.shell.bin}:{os.environ['PATH']}", LC_ALL="C.UTF-8"),
            capture_output=True, check=True)
        self.assertEqual(result.stdout.decode("utf-8").split("\n"),
                         [f"{root}/café", f"{root}/x\\040y", f"{root}/a b", ""])

    def test_a_root_that_a_later_attempt_can_remove_does_not_skip_the_next_case(self):
        out = self.base / "out"
        attempts = self.base / "attempts"
        # The first removal of the root fails (a mount), the retry at the next case succeeds.
        self.shell.stub(
            "rm", f'if [[ " $* " == *" --one-file-system "* && ! -e "{attempts}" ]]; then\n'
                  f'  : >"{attempts}"; exit 1\nfi\nexec /bin/rm "$@"')
        script = self.provider_case_script(out)
        script += "\nprovider_case second 67108864 64 30000 1048576 16777216 1 honest\necho reached"
        self.assertEqual(self.shell.out(script, COLLECTOR), "reached\n")
        second = out / "provider-cases" / "second"
        self.assertIn("execute-report", {path.name for path in second.iterdir()})
        stages = [line for line in (self.base / "calls").read_text().splitlines()
                  if line.startswith("pos-sandboxd-conformance stage")]
        self.assertEqual(len(stages), 2)

    def test_the_stop_of_the_attempt_units_is_bounded_and_their_failed_state_is_cleared(self):
        calls = self.base / "calls"
        (self.base / "mountinfo").write_text("")
        self.shell.stub("timeout", f'printf "timeout %s\\n" "$*" >>"{calls}"')
        self.shell.stub("systemctl", f'printf "systemctl %s\\n" "$*" >>"{calls}"')
        self.shell.out(f'MOUNTINFO="{self.base}/mountinfo"; release_runtime_mounts', COLLECTOR)
        self.assertEqual(calls.read_text().splitlines(), [
            "timeout 30 systemctl stop pigloros-attempt-*", "systemctl reset-failed pigloros-attempt-*"])

    def test_a_runtime_root_that_stays_skips_the_next_case_visibly_and_the_collector_goes_on(self):
        import check_provider_conformance as judge
        out = self.base / "out"
        self.shell.stub("rm", 'for a in "$@"; do [[ $a == --one-file-system ]] && exit 1; done\nexec /bin/rm "$@"')
        script = self.provider_case_script(out)
        script += "\nprovider_case second 67108864 64 30000 1048576 16777216 1 honest\necho reached"
        self.assertEqual(self.shell.out(script, COLLECTOR), "reached\n")
        skipped = out / "provider-cases" / "second"
        # No report, so the judge fails the case as no evidence; the leak row says why.
        self.assertEqual({path.name for path in skipped.iterdir()}, {"execute-stderr", "leftovers"})
        self.assertIn("could not be removed", (skipped / "execute-stderr").read_text())
        self.assertEqual(
            judge.parse_leftovers((skipped / "leftovers").read_text().splitlines()),
            ["mount: runtime-root-not-removed"])
        stages = [line for line in (self.base / "calls").read_text().splitlines()
                  if line.startswith("pos-sandboxd-conformance stage")]
        self.assertEqual(len(stages), 1)

    def test_a_device_one_case_leaks_is_not_the_next_cases_leak(self):
        out = self.base / "out"
        devfile = self.base / "devfile"
        script = self.provider_case_script(out)
        script = script.replace("devices() { :; }", f'devices() {{ cat "{devfile}" 2>/dev/null || true; }}')
        script += "\nprovider_case second 67108864 64 30000 1048576 16777216 1 honest\necho reached"
        # The first case's execute leaks a loop device, which then stays for the rest of the run.
        self.shell.stub(
            "pos-sandboxd-conformance",
            'if [[ $1 == execute ]]; then\n'
            f'  printf "loop\\tloop7\\t/img\\t/img\\t7:7\\t-\\n" >"{devfile}"\n'
            '  printf "execute\\texecuted\\n"\n  exit 0\nfi\n'
            f'printf "staged\\t{self.base}/installed\\n"\ncat >/dev/null\nexit 0')
        self.assertEqual(self.shell.out(script, COLLECTOR), "reached\n")
        first = (out / "provider-cases" / "work-area-exhaustion" / "leftovers").read_text()
        second = (out / "provider-cases" / "second" / "leftovers").read_text()
        self.assertEqual(first, "leak\tmount\tloop loop7 /img /img 7:7 -\n")
        self.assertEqual(second, "clean\n")

    def test_a_runtime_root_that_cannot_be_removed_does_not_stop_the_collector(self):
        out = self.base / "out"
        # A mount a killed stager left makes the removal fail; the leak is in `leftovers`.
        self.shell.stub(
            "rm", 'for a in "$@"; do [[ $a == --one-file-system ]] && exit 1; done\nexec /bin/rm "$@"')
        script = self.provider_case_script(out) + "\necho reached"
        self.assertEqual(self.shell.out(script, COLLECTOR), "reached\n")
        self.assertTrue((out / "provider-cases" / "work-area-exhaustion" / "leftovers").exists())

    def test_the_leftovers_keep_whole_rows_below_the_judges_evidence_limit(self):
        import check_provider_conformance as judge
        self.shell.stub("systemctl", "")
        self.shell.stub("find", 'for i in $(seq 20000); do echo "pigloros-attempt-$i"; done')
        out = self.base / "leftovers"
        script = f'RUNTIME_ROOT="{self.base}/none"; devices() {{ :; }}; DEVICE_POLLS=1\nrecord_leftovers "{out}" /dev/null'
        self.shell.out(script, COLLECTOR)
        self.assertLess(out.stat().st_size, judge.MAX_EVIDENCE_BYTES)
        rows = out.read_text().splitlines()
        self.assertEqual(len(rows), 200)
        self.assertEqual(len(judge.parse_leftovers(rows)), 200)

    def test_the_rows_guest_nix_writes_are_the_rows_the_collector_loop_reads(self):
        vector = json.loads((ROOT / "crates/pos-conformance/tests/vectors/provider-cases-v1.json").read_text())
        nix = (ROOT / "deploy/nixos/qemu-evidence/guest.nix").read_text()
        collector = COLLECTOR.read_text()
        # The columns guest.nix writes: the id, the ceilings in this order, the attempts, the arguments.
        names = re.findall(r'"(\w+)"', re.search(r"providerCeilings = .*?\];", nix, re.S).group(0))
        self.assertEqual(names, ["memory_bytes", "tasks", "watchdog_ms", "output_bytes", "work_bytes"])
        self.assertIn('"${case.id}\\t${providerCeilings}\\t${toString case.attempts}\\t'
                      '${lib.concatStringsSep " " case.arguments}\\n"', nix)
        self.assertIn('lib.concatMapStringsSep "\\t"', nix)
        self.assertIn('builtins.elem case.runner [\n            "single-execute"\n            "concurrent"\n          ]', nix)
        acts = set(re.findall(r'"([\w-]+)"', re.search(r"guestActs = \[(.*?)\];", nix, re.S).group(1)))
        # A white space argument would split into two at the loop, so the build refuses it.
        self.assertIn('builtins.match "[^[:space:]]+" argument != null', nix)
        self.assertIn("lib.assertMsg", nix)
        # The same rows, in Python, fed to the collector's own loop with provider_case stubbed.
        run = [case for case in vector["cases"]
               if case["runner"] in ("single-execute", "concurrent") or case["act"] in acts]
        # Every case of the vector is run by the guest.
        self.assertEqual([case["id"] for case in run], [case["id"] for case in vector["cases"]])
        rows = "".join(
            "\t".join([case["id"], *(str(vector["ceilings"][name]) for name in names),
                       str(case["attempts"]), " ".join(case["arguments"])]) + "\n"
            for case in run)
        loop = re.search(r"^while IFS=.*?^done 3<\"\$\{provider_cases\}\"$", collector, re.S | re.M).group(0)
        rows_file = self.base / "rows"
        rows_file.write_text(rows)
        seen = self.shell.out(
            f'provider_cases="{rows_file}"\nprovider_case() {{ printf "%s\\n" "$*"; }}\n{loop}', COLLECTOR
        ).splitlines()
        ceilings = vector["ceilings"]
        expected = [
            " ".join([case["id"], str(ceilings["memory_bytes"]), str(ceilings["tasks"]),
                      str(ceilings["watchdog_ms"]), str(ceilings["output_bytes"]),
                      str(ceilings["work_bytes"]), str(case["attempts"]), *case["arguments"]])
            for case in run]
        self.assertEqual(seen, expected)
        self.assertEqual(len(set(ceilings.values())), len(ceilings), "distinct values catch a swap")

    def test_every_stage_call_site_is_covered_and_the_guest_ceilings_are_the_stagers_bounds(self):
        # Two call sites, each run by a test that checks its whole argument list: the daemon case
        # above and the provider case. A third one fails here until it has its own test.
        collector = COLLECTOR.read_text()
        self.assertEqual(len(re.findall(r"pos-sandboxd-conformance stage ", collector)), 2)
        # The ceilings the collector gives a case that is not a suite case are the stager's bounds.
        stager = (ROOT / "apps/pos-sandboxd/src/packaged_conformance/stage.rs").read_text()
        bounds = re.search(r"const GUEST_BOUNDS: \[u64; 5\] = \[(.*?)\];", stager, re.S).group(1)
        literal = [int(eval(part.replace("_", ""), {"__builtins__": {}}))  # numbers and `*` only
                   for part in bounds.replace("\n", " ").split(",") if part.strip()]
        shown = self.shell.out('printf "%s\\n" "${GUEST_CEILINGS[@]}"', COLLECTOR).split()
        self.assertEqual([int(value) for value in shown], literal)

    def test_a_failing_busctl_leaves_a_partial_line_and_the_collector_finishes(self):
        import check_qemu_closure_evidence as checker
        calls = self.base / "calls"
        (self.base / "fb_tunnels").write_text("2\n")
        out = self.base / "out"
        out.mkdir()
        images = self.base / "images"
        images.mkdir()
        (images / "adapter").write_text("adapter")
        launcher, spi1, installed = self.base / "launcher", self.base / "spi1", self.base / "installed"
        for path in (launcher, spi1, installed):
            path.write_text("x")
        counter = self.base / "count"
        counter.write_text("0")

        def stub(name: str, body: str = "") -> None:
            self.shell.stub(name, f'printf "%s %s\\n" "{name}" "$*" >>"{calls}"\n{body}')

        stub("pos-sandboxd-conformance", f'printf "staged\\t{installed}\\n"\ncat >/dev/null\nprintf "unstaged\\n"')
        stub("sha256sum", 'printf "%s  %s\\n" "$(printf %064d 7)" "$1"')
        for name in ("readelf", "systemd-run", "journalctl"):
            stub(name, "true")
        stub("systemctl", 'if [[ $1 == show && $* == *--value* ]]; then echo 1; fi')
        # The third busctl call fails and prints nothing; the others print their JSON.
        stub("busctl", f'n=$(( $(cat "{counter}") + 1 )); echo $n >"{counter}"\n'
                       '[[ $n -eq 3 ]] && exit 1\n'
                       'echo "{\\"type\\":\\"x\\",\\"data\\":[]}"')
        script = "\n".join([
            f'images="{images}"; spi1="{spi1}"; launcher="{launcher}"',
            f'RUNTIME_ROOT="{self.base}/run-pigloros"; STAGE_FIFO="{self.base}/stage-fifo"',
            f'FB_TUNNELS_SYSCTL="{self.base}/fb_tunnels"',
            f'cd "{out}"; mkdir daemon',
            'daemon_case start image.raw signer.der "CN: 01" honest',
        ])
        self.shell.out(script, COLLECTOR)
        case = out / "daemon" / "start"
        # The collector went on: the stop status, the log and the stage status are there.
        self.assertEqual((case / "stop-status").read_text(), "0\n")
        self.assertTrue((case / "runtime-log").exists())
        self.assertEqual((case / "stage-status").read_text(), "0\n")
        # The failed call left its name and a tab, and nothing else, as the third line.
        lines = (case / "runtime-credentials").read_text().splitlines()
        self.assertEqual(lines[2], "LoadCredential\t")
        self.assertEqual(len(lines), len(checker.CREDENTIAL_PROPERTIES))

    def test_the_bundle_is_copied_without_changing_ownership_on_the_share(self):
        attempt = "8" * 32
        source = self.base / "terminal-qualification" / attempt
        source.mkdir(parents=True)
        encoded = bytes((0x82, 0x00, 0xF6))
        (source / "tme2").write_bytes(encoded)
        case = self.base / "daemon" / "pre-release-input"
        case.mkdir(parents=True)

        self.shell.stub("systemctl", "echo 42")
        self.shell.stub("journalctl", "true")
        self.shell.stub("pos-sandboxd-conformance", f'printf "attempt\t{attempt}\n"')
        cp = shutil.which("cp")
        self.assertIsNotNone(cp)
        self.shell.stub("cp", f"""
if [[ " $* " != *" --no-preserve=ownership "* ]]; then
  echo 'the 9p share rejected ownership preservation' >&2
  exit 1
fi
exec "{cp}" "$@"
""")
        self.shell.out(f'cd "{self.base}"\nexecute_case daemon/pre-release-input . 0', COLLECTOR)
        self.assertEqual((case / "execute-bundle" / "tme2").read_bytes(), encoded)
        self.assertFalse(source.exists())
        self.assertTrue((case / "attempt-journal").exists())

    def test_each_daemon_case_runs_one_qualification_option(self):
        expected = {"daemon/start": "--qualify", "daemon/signal": "--signal-adapter",
                    "daemon/cancelled": "--cancel", "daemon/pre-release-input": "--fail-input",
                    "daemon/provider-death": "--provider-death"}
        for case_id, option in expected.items():
            with self.subTest(case=case_id):
                case = self.base / case_id
                case.mkdir(parents=True, exist_ok=True)
                log = self.base / "execute-arguments"
                self.shell.stub("systemctl", "echo 42")
                self.shell.stub("journalctl", "true")
                self.shell.stub("pos-sandboxd-conformance", f'printf "%s\\n" "$*" >"{log}"')
                self.shell.out(f'cd "{self.base}"\nexecute_case {case_id} . 0', COLLECTOR)
                self.assertEqual(log.read_text(), f"execute . 42 {option}\n")

    def test_a_provider_case_starts_with_an_empty_qualification_directory(self):
        stale = self.base / "terminal-qualification" / ("1" * 32)
        stale.mkdir(parents=True)
        (stale / "agr1").write_bytes(b"left by the last case")
        out = self.base / "out"
        self.shell.out(self.provider_case_script(out), COLLECTOR)
        self.assertEqual(list((self.base / "terminal-qualification").iterdir()), [])

    def test_the_unit_runs_an_absolute_bash_because_a_unit_path_has_none(self):
        sysctl = self.base / "fb_tunnels"
        sysctl.write_text("0\n")
        log = self.base / "argv"
        self.shell.stub("systemd-run", f'printf "%s\\n" "$@" >"{log}"')
        self.shell.stub("journalctl", "true")
        script = f'FB_TUNNELS_SYSCTL="{sysctl}"\ncd "{self.base}"\nnetwork_case fb-0 0'
        self.shell.out(script, COLLECTOR)
        arguments = log.read_text().splitlines()
        # The harness's own bash, not a literal /bin/bash (which a NixOS guest lacks).
        self.assertEqual(arguments[arguments.index("-c") - 1], self.shell.out('printf %s "$BASH"', COLLECTOR))
        self.assertIn("--unit=piglor-network-fb-0", arguments)

    def test_systemd_runs_stderr_is_recorded_and_a_failing_journal_read_is_not_fatal(self):
        sysctl = self.base / "fb_tunnels"
        sysctl.write_text("0\n")
        self.shell.stub("systemd-run", 'echo "Failed to start transient service" >&2\nexit 1')
        self.shell.stub("journalctl", "exit 1")
        script = f'FB_TUNNELS_SYSCTL="{sysctl}"\ncd "{self.base}"\nnetwork_case fb-1 1'
        self.shell.out(script, COLLECTOR)
        case = self.base / "network/fb-1"
        self.assertEqual((case / "stderr").read_text(), "Failed to start transient service\n")
        # A journal that cannot be read still leaves the case's status and an (empty) journal file.
        self.assertEqual((case / "status").read_text(), "1\n")
        self.assertEqual((case / "journal").read_text(), "")

    def test_a_start_failure_that_systemd_run_does_not_print_leaves_stderr_empty(self):
        sysctl = self.base / "fb_tunnels"
        sysctl.write_text("0\n")
        # A failure that systemd-run does not print leaves stderr empty; the journal is where to look.
        self.shell.stub("systemd-run", "exit 1")
        self.shell.stub("journalctl", 'echo "piglor-network-fb-1.service: Failed with result exec-condition"')
        script = f'FB_TUNNELS_SYSCTL="{sysctl}"\ncd "{self.base}"\nnetwork_case fb-1 1'
        self.shell.out(script, COLLECTOR)
        case = self.base / "network/fb-1"
        self.assertEqual((case / "stderr").read_text(), "")
        self.assertEqual((case / "status").read_text(), "1\n")
        self.assertIn("Failed with result", (case / "journal").read_text())
        self.assertFalse((case / "netns").exists())

    def test_a_failed_ip_command_fails_the_case_even_when_the_last_one_succeeds(self):
        sysctl = self.base / "fb_tunnels"
        sysctl.write_text("0\n")
        self.shell.stub("systemd-run", 'while [[ $1 == --* ]]; do shift; done\nexec "$@"')
        self.shell.stub("journalctl", 'printf "journal %s\\n" "$*"')
        # Only the first `ip` command fails; bash -c would otherwise return the last status.
        self.shell.stub("ip", '[[ $* == "-o link show" ]] && exit 1\nexit 0')
        script = f'FB_TUNNELS_SYSCTL="{sysctl}"\ncd "{self.base}"\nnetwork_case fb-1 1'
        self.shell.out(script, COLLECTOR)
        self.assertEqual((self.base / "network/fb-1/status").read_text(), "1\n")

    def test_network_case_records_a_failed_unit_instead_of_exiting(self):
        sysctl = self.base / "fb_tunnels"
        sysctl.write_text("0\n")
        self.shell.stub("systemd-run", "exit 3")
        self.shell.stub("journalctl", 'printf "journal %s\\n" "$*"')
        script = f'FB_TUNNELS_SYSCTL="{sysctl}"\ncd "{self.base}"\nnetwork_case fb-2 2'
        self.shell.out(script, COLLECTOR)
        self.assertEqual((self.base / "network/fb-2/status").read_text(), "3\n")

    def test_producer_and_checker_hash_the_same_inputs(self):
        import check_qemu_closure_evidence as checker
        listed = self.shell.out('printf "%s\\n" "${provenance_files[@]}"').split()
        self.assertEqual(tuple(listed), checker.PROVENANCE_FILES)


class FakeQmp:
    """A one-connection QMP server that sends scripted replies."""

    def __init__(self, path: pathlib.Path, replies: list[str], greeting: str | None = None):
        self.path, self.replies, self.received = path, replies, []
        self.greeting = greeting if greeting is not None else json.dumps({"QMP": {"version": {}}})
        self.server = socket.socket(socket.AF_UNIX)
        self.server.bind(str(path))
        self.server.listen(1)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        connection, _ = self.server.accept()
        with connection, connection.makefile("rw") as stream:
            stream.write(self.greeting + "\n")
            stream.flush()
            for reply in self.replies:
                line = stream.readline()
                if not line:
                    return
                self.received.append(json.loads(line)["execute"])
                stream.write(reply + "\n")
                stream.flush()

    def close(self):
        self.thread.join(5)
        self.server.close()


class QmpTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.socket = pathlib.Path(directory.name) / "qmp.sock"

    def run_main(self, pid: int = os.getpid()) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = qmp.main([str(self.socket), str(pid), start_time(pid)])
        return code, out.getvalue(), err.getvalue()

    def test_reports_query_kvm_after_capabilities_and_skips_events(self):
        server = FakeQmp(self.socket, [
            json.dumps({"event": "RESUME"}) + "\n" + json.dumps({"return": {}}),
            json.dumps({"return": {"enabled": False, "present": True}}),
        ])
        code, out, err = self.run_main()
        server.close()
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), {"return": {"enabled": False, "present": True}})
        self.assertEqual(server.received, ["qmp_capabilities", "query-kvm"])

    def test_refused_capabilities_missing_greeting_and_garbage_fail(self):
        cases = [
            ([json.dumps({"error": {"class": "CommandNotFound"}}), json.dumps({"return": {}})], None),
            ([json.dumps({"return": {}})], None),
            ([json.dumps({"return": {}}), "[1, 2]"], None),
            ([json.dumps({"return": {}}), "not json"], None),
            ([json.dumps({"return": {}}), json.dumps({"return": {}})], json.dumps({"hello": 1})),
        ]
        for replies, greeting in cases:
            with self.subTest(replies=replies, greeting=greeting):
                self.socket.unlink(missing_ok=True)
                server = FakeQmp(self.socket, replies, greeting)
                code, _, err = self.run_main()
                server.close()
                self.assertEqual(code, 1, err)

    def test_retries_while_qemu_runs_and_stops_once_it_exits(self):
        start = time.monotonic()
        with self.assertRaisesRegex(qmp.QmpError, "never accepted"):
            qmp.connect(str(self.socket), os.getpid(), start_time(os.getpid()), attempts=3, interval=0.01)
        exited = subprocess.Popen(["true"])
        exited.wait()
        with self.assertRaisesRegex(qmp.QmpError, "exited before"):
            qmp.connect(str(self.socket), exited.pid, "1", attempts=1000, interval=0.5)
        # A live process with another start time is a recycled PID, not QEMU.
        with self.assertRaisesRegex(qmp.QmpError, "exited before"):
            qmp.connect(str(self.socket), os.getpid(), "1", attempts=1000, interval=0.5)
        self.assertLess(time.monotonic() - start, 5)

        def late_server():
            time.sleep(0.3)
            FakeQmp(self.socket, [json.dumps({"return": {}}),
                                  json.dumps({"return": {"enabled": False, "present": True}})])
        threading.Thread(target=late_server, daemon=True).start()
        code, out, err = self.run_main()
        self.assertEqual(code, 0, err)
        self.assertFalse(json.loads(out)["return"]["enabled"])

    def test_zombie_qemu_counts_as_exited(self):
        zombie = subprocess.Popen(["true"])
        deadline = time.monotonic() + 10
        zombie_start = start_time(zombie.pid)
        while qmp.running(zombie.pid, zombie_start):
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        self.addCleanup(zombie.wait)
        self.assertFalse(qmp.running(zombie.pid, zombie_start))
        self.assertTrue(qmp.running(os.getpid(), start_time(os.getpid())))

    def test_bad_arguments_are_refused(self):
        for argv in ([], [str(self.socket)], [str(self.socket), "1"], [str(self.socket), "pid", "1"],
                     [str(self.socket), "1", "start"]):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()):
                self.assertEqual(qmp.main(argv), 2)


class KernelCacheTests(unittest.TestCase):
    """scripts/qemu-kernel-cache.sh against a `nix` stub that logs each call."""

    DRV = "/nix/store/0123456789abcdfghijklmnpqrsvwxya-linux-6.12.117.drv"
    OUT = "/nix/store/0123456789abcdfghijklmnpqrsvwxyb-linux-6.12.117"
    DEV = "/nix/store/0123456789abcdfghijklmnpqrsvwxyc-linux-6.12.117-dev"
    MODULES = "/nix/store/0123456789abcdfghijklmnpqrsvwxye-linux-6.12.117-modules"
    OUTPUTS = (OUT, DEV, MODULES)
    APPLY = ('kernel: builtins.concatStringsSep "\\n" (map (output: (builtins.getAttr output kernel).outPath)'
             ' kernel.outputs) + "\\n"')
    SECRET = "piglor-qemu-kernel-1:c2VjcmV0LWtleS1ieXRlcw=="
    PUBLIC = KERNEL_SIGNING_PUBLIC_KEY
    NIXOS = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="
    THROWAWAY_SECRET = "qemu-kernel-cache-selftest:dGhyb3dhd2F5LXNlY3JldA=="
    THROWAWAY_PUBLIC = "qemu-kernel-cache-selftest:dGhyb3dhd2F5LXB1YmxpYw=="
    SAMPLE = "/nix/store/0123456789abcdfghijklmnpqrsvwxyd-qemu-kernel-cache-selftest-1"
    REFUSED = "error: cannot add path because it lacks a signature by a trusted key"
    UNTRUSTED = "path is untrusted"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = pathlib.Path(directory.name)
        self.log = self.base / "nix.log"
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.cache = self.base / "cache"
        self.stub_nix()

    def stub_nix(self, drv: str = DRV, outputs: tuple[str, ...] = OUTPUTS, trusted: str | None = None,
                 public: str | None = None, copy_status: int = 0, verify_status: int = 0,
                 verify_message: str = UNTRUSTED, copy_sleep: int = 0, import_status: int = 0,
                 import_message: str = REFUSED, sample_ca: str = "null") -> None:
        # Each call logs its arguments on one line, and whether it inherited
        # the signing secret. `key convert-secret-to-public` logs what it read
        # on stdin; `copy --to` logs the signing key file's mode and content,
        # read while the copy runs; `store verify` logs a NIX_CONFIG override
        # and passes with one, otherwise it exits with verify_status.
        self.log.unlink(missing_ok=True)
        (self.base / "key-path").unlink(missing_ok=True)
        trusted = f"{self.NIXOS} {self.PUBLIC}" if trusted is None else trusted
        public = self.PUBLIC if public is None else public
        quoted = " ".join(f"'{output}'" for output in outputs)
        listing = f"printf '%s\\n' {quoted}" if outputs else ":"
        (self.bin / "nix").write_text(f"""#!/bin/bash
line="$*"
printf '%s\\n' "${{line//$'\\n'/ }}" >>"{self.log}"
if [[ -n ${{QEMU_KERNEL_CACHE_SIGNING_KEY:-}} ]]; then
  printf 'inherited-secret\\n' >>"{self.log}"
fi
case "$1 $2" in
eval*)
  case "$*" in
  *--apply*) {listing} ;;
  *.drvPath) printf '%s' '{drv}' ;;
  esac ;;
"build --impure") printf '%s\\n' '{self.SAMPLE}' ;;
"path-info --json") printf '{{"%s":{{"ca":%s}}}}\\n' '{self.SAMPLE}' '{sample_ca}' ;;
"key convert-secret-to-public")
  secret="$(cat)"
  printf 'stdin %s\\n' "$secret" >>"{self.log}"
  if [[ $secret == '{self.THROWAWAY_SECRET}' ]]; then
    printf '%s\\n' '{self.THROWAWAY_PUBLIC}'
  else
    printf '%s\\n' '{public}'
  fi ;;
"key generate-secret") printf '%s\\n' '{self.THROWAWAY_SECRET}' ;;
"config show") printf '%s\\n' '{trusted}' ;;
"store delete") ;;
"store verify")
  if [[ -n ${{NIX_CONFIG:-}} ]]; then
    printf 'NIX_CONFIG=%s\\n' "$NIX_CONFIG" >>"{self.log}"
    exit 0
  fi
  if (({verify_status} != 0)); then
    printf '%s\\n' '{verify_message}' >&2
  fi
  exit {verify_status} ;;
"copy --from")
  if (({import_status} != 0)); then
    printf '%s\\n' '{import_message}' >&2
  fi
  exit {import_status} ;;
copy*)
  for arg in "$@"; do
    if [[ $arg == file://*secret-key=* ]]; then
      key="${{arg##*secret-key=}}"
      printf '%s\\n' "$key" >"{self.base}/key-path"
      printf 'key-mode %s\\nkey-content %s\\n' "$(stat -c %a "$key")" "$(cat "$key")" >>"{self.log}"
      sleep {copy_sleep}
    fi
  done
  exit {copy_status} ;;
esac
""")
        (self.bin / "nix").chmod(0o755)

    def environment(self, secret: str | None) -> dict[str, str]:
        environment = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", GITHUB_SHA=self.TIP,
                           GH_REPO="owner/repo", GITHUB_RUN_ID="77", GITHUB_RUN_ATTEMPT="2")
        environment.pop("QEMU_KERNEL_CACHE_SIGNING_KEY", None)
        if secret is not None:
            environment["QEMU_KERNEL_CACHE_SIGNING_KEY"] = secret
        return environment

    def run_cache(self, *args: str, secret: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", str(KERNEL_CACHE), *args], env=self.environment(secret),
                              capture_output=True, text=True, check=False)

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines() if self.log.exists() else []

    def kernel(self, architecture: str) -> str:
        return (f"{ROOT}/deploy/nixos#nixosConfigurations.qemu-evidence-{architecture}"
                ".config.boot.kernelPackages.kernel")

    def path_evals(self, architecture: str) -> list[str]:
        kernel = self.kernel(architecture)
        return [f"eval --raw --no-update-lock-file {kernel} --apply {self.APPLY}"]

    def verify_call(self) -> str:
        return f"store verify --recursive --store file://{self.cache} --sigs-needed 1 {' '.join(self.OUTPUTS)}"

    def key_path(self) -> pathlib.Path:
        return pathlib.Path((self.base / "key-path").read_text().strip())

    def test_key_names_the_kernel_derivation(self):
        result = self.run_cache("key", "aarch64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "key=qemu-kernel-piglor-qemu-kernel-1-aarch64-0123456789abcdfghijklmnpqrsvwxya\n")
        self.assertEqual(self.calls(), [f"eval --raw --no-update-lock-file {self.kernel('aarch64')}.drvPath"])

    def test_key_refuses_an_unexpected_derivation_or_architecture(self):
        self.stub_nix(drv="/nix/store/short-linux.drv")
        result = self.run_cache("key", "x86_64")
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected kernel derivation path", result.stderr)
        for args in (("key", "riscv64"), ("key",), ("build", "x86_64", "extra"),
                     ("verify", "x86_64"), ("import", "riscv64", "dir"), ("sign", "x86_64"),
                     ("selftest",), ("selftest", "dir", "extra")):
            with self.subTest(args=args):
                self.assertEqual(self.run_cache(*args).returncode, 2)

    def test_build_builds_every_output_without_the_signing_key(self):
        result = self.run_cache("build", "x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        kernel = self.kernel("x86_64")
        self.assertEqual(self.calls(), [f"build --no-update-lock-file --no-link --print-build-logs {kernel}^*"])

    def test_export_signs_the_built_paths_with_a_private_temporary_key_file_then_verifies(self):
        result = self.run_cache("export", "x86_64", str(self.cache), secret=self.SECRET)
        self.assertEqual(result.returncode, 0, result.stderr)
        key_path = self.key_path()
        self.assertEqual(self.calls(), [
            "key convert-secret-to-public",
            f"stdin {self.SECRET}",
            "config show trusted-public-keys",
            *self.path_evals("x86_64"),
            f"copy --to file://{self.cache}?compression=zstd&secret-key={key_path} {' '.join(self.OUTPUTS)}",
            "key-mode 600",
            f"key-content {self.SECRET}",
            *self.path_evals("x86_64"),
            self.verify_call(),
        ])
        self.assertFalse(key_path.exists())
        self.assertNotIn(self.SECRET, result.stdout + result.stderr)
        self.assertNotIn("inherited-secret", self.calls())

    def test_export_removes_the_key_file_and_skips_verify_when_the_copy_fails(self):
        self.stub_nix(copy_status=3)
        result = self.run_cache("export", "x86_64", str(self.cache), secret=self.SECRET)
        self.assertEqual(result.returncode, 3)
        self.assertFalse(self.key_path().exists())
        self.assertNotIn(self.verify_call(), self.calls())

    def test_export_removes_the_key_file_when_terminated_or_interrupted(self):
        for signal_number, status in ((signal.SIGTERM, 143), (signal.SIGINT, 130)):
            with self.subTest(signal=signal_number):
                self.stub_nix(copy_sleep=2)
                process = subprocess.Popen(["bash", str(KERNEL_CACHE), "export", "x86_64", str(self.cache)],
                                           env=self.environment(self.SECRET),
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                self.addCleanup(process.kill)
                deadline = time.monotonic() + 10
                while not (self.base / "key-path").exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                process.send_signal(signal_number)
                self.assertEqual(process.wait(timeout=10), status)
                self.assertFalse(self.key_path().exists())

    def test_export_fails_when_verification_fails(self):
        self.stub_nix(verify_status=1)
        result = self.run_cache("export", "x86_64", str(self.cache), secret=self.SECRET)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.calls()[-1], self.verify_call())

    def test_export_refuses_a_key_the_daemon_does_not_trust(self):
        for trusted in (self.NIXOS, f"{self.NIXOS} {self.PUBLIC}x", ""):
            with self.subTest(trusted=trusted):
                self.log.unlink(missing_ok=True)
                self.stub_nix(trusted=trusted)
                result = self.run_cache("export", "x86_64", str(self.cache), secret=self.SECRET)
                self.assertEqual(result.returncode, 1)
                self.assertIn("is not in trusted-public-keys", result.stderr)
                self.assertFalse(any(call.startswith("copy") for call in self.calls()))
                self.assertFalse((self.base / "key-path").exists())

    def test_export_refuses_a_key_with_another_name(self):
        other = "other-key-1:62KZ76u3AzKRSSsmRDqEanDdgOu7j81BXH5VINsQj9c="
        self.stub_nix(public=other, trusted=f"{self.NIXOS} {other}")
        result = self.run_cache("export", "x86_64", str(self.cache), secret=self.SECRET)
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not named piglor-qemu-kernel-1", result.stderr)
        self.assertFalse(any(call.startswith("copy") for call in self.calls()))

    def test_export_without_the_signing_key_does_nothing(self):
        for secret in (None, ""):
            with self.subTest(secret=secret):
                result = self.run_cache("export", "x86_64", str(self.cache), secret=secret)
                self.assertEqual(result.returncode, 1)
                self.assertIn("QEMU_KERNEL_CACHE_SIGNING_KEY is not set", result.stderr)
                self.assertEqual(self.calls(), [])

    def test_the_secret_never_reaches_a_command_line(self):
        self.run_cache("export", "x86_64", str(self.cache), secret=self.SECRET)
        command_lines = [call for call in self.calls() if not call.startswith(("stdin ", "key-content "))]
        self.assertTrue(command_lines)
        for call in command_lines:
            self.assertNotIn(self.SECRET, call)

    def test_verify_requires_signatures_on_every_output(self):
        for status in (0, 1):
            with self.subTest(status=status):
                self.log.unlink(missing_ok=True)
                self.stub_nix(verify_status=status)
                result = self.run_cache("verify", "aarch64", str(self.cache))
                self.assertEqual(result.returncode, status)
                self.assertEqual(self.calls(), [*self.path_evals("aarch64"), self.verify_call()])

    def test_import_copies_the_concrete_paths_with_signature_checks(self):
        result = self.run_cache("import", "aarch64", str(self.cache))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [
            *self.path_evals("aarch64"),
            f"copy --from file://{self.cache} {' '.join(self.OUTPUTS)}",
        ])

    def test_an_unexpected_output_path_stops_before_copying(self):
        for dev in ("", "/nix/store/short-dev", "/nix/store/0123456789abcdfghijklmnpqrsvwxyc-dev/../etc"):
            with self.subTest(dev=dev):
                self.stub_nix(outputs=(self.OUT, dev, self.MODULES))
                result = self.run_cache("import", "x86_64", str(self.cache))
                self.assertEqual(result.returncode, 1)
                self.assertIn("unexpected kernel output path", result.stderr)
                self.assertFalse(any(call.startswith("copy") for call in self.calls()))

    def test_a_kernel_without_outputs_stops_before_copying(self):
        self.stub_nix(outputs=())
        result = self.run_cache("import", "x86_64", str(self.cache))
        self.assertEqual(result.returncode, 1)
        self.assertIn("the kernel has no output paths", result.stderr)
        self.assertFalse(any(call.startswith("copy") for call in self.calls()))

    ASSET = "qemu-kernel-piglor-qemu-kernel-1-x86_64-0123456789abcdfghijklmnpqrsvwxya.tar"
    OLD_ASSET = "qemu-kernel-piglor-qemu-kernel-1-x86_64-0123456789abcdfghijklmnpqrsvwxyz.tar"
    ROTATED = "qemu-kernel-piglor-qemu-kernel-0-x86_64-0123456789abcdfghijklmnpqrsvwxyz.tar"
    OTHER_ARCH = "qemu-kernel-piglor-qemu-kernel-1-aarch64-0123456789abcdfghijklmnpqrsvwxyz.tar"
    OLD = "2026-01-01T00:00:00Z"
    TIP = "0123456789abcdef0123456789abcdef01234567"
    TIP_CALL = "gh api repos/owner/repo/commits/main --jq .sha"
    LISTING = "gh api --paginate repos/owner/repo/releases?per_page=100 --jq "

    @staticmethod
    def tag(asset: str, run: int = 1, attempt: int = 1) -> str:
        return f"{asset.removesuffix('.tar')}.{run}.{attempt}"

    def release(self, asset: str, created: str = OLD, tag: str | None = None, draft: bool = False,
                state: str = "uploaded", release_id: int = 1) -> dict:
        """A release as the REST API lists it, holding one asset."""
        return {"id": release_id, "tag_name": self.tag(asset) if tag is None else tag, "draft": draft,
                "created_at": created, "updated_at": created, "published_at": created,
                "assets": [{"name": asset, "state": state, "created_at": created}]}

    def stub_gh(self, assets: tuple[tuple[str, str], ...] = (), releases: tuple[dict, ...] = (),
                pages: tuple[tuple[dict, ...], ...] = (), listing_status: int = 0, create_status: int = 0,
                download_status: int = 0, archive: pathlib.Path | None = None, tip: str = TIP) -> None:
        # Logs each call as "gh ARGS", the listing's --jq program cut to its
        # first line. The listing runs that program over each page of releases,
        # as gh does: one published release per asset, then `releases`, unless
        # `pages` gives them. `release create` logs the archive's member names.
        if not pages:
            pages = (tuple(self.release(name, created) for name, created in assets) + releases,)
        directory = self.base / "pages"
        shutil.rmtree(directory, ignore_errors=True)
        directory.mkdir()
        for number, page in enumerate(pages):
            (directory / f"{number}.json").write_text(json.dumps(page))
        (self.bin / "gh").write_text(f"""#!/bin/bash
line="$*"
printf 'gh %s\\n' "${{line%%$'\\n'*}}" >>"{self.log}"
case "$1 $2" in
"api --paginate")
  if (({listing_status} != 0)); then printf 'HTTP 502: Bad Gateway\\n' >&2; exit {listing_status}; fi
  printf 'A new release of gh is available\\n' >&2
  for page in "{directory}"/*.json; do jq -r "$5" "$page" || exit 1; done ;;
"api repos/owner/repo/commits/main")
  if [[ "{tip}" == fail ]]; then printf 'HTTP 502: Bad Gateway\\n' >&2; exit 5; fi
  printf '%s\\n' '{tip}' ;;
"release download")
  if (({download_status} != 0)); then exit {download_status}; fi
  cp -- "{archive}" "$7/$5" ;;
"release create")
  printf 'upload-listing %s\\n' "$(tar -tf "$4" | sort | tr '\\n' ' ')" >>"{self.log}"
  exit {create_status} ;;
esac
""")
        (self.bin / "gh").chmod(0o755)

    @staticmethod
    def ago(minutes: int = 0) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 60 * minutes))

    def archive(self, *members: tuple[str, str]) -> pathlib.Path:
        source = self.base / "source"
        shutil.rmtree(source, ignore_errors=True)
        source.mkdir()
        for name, kind in members:
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if kind == "link":
                path.symlink_to("/etc/passwd")
            elif kind == "hardlink":
                os.link(source / "nix-cache-info", path)
            else:
                path.write_text(name)
        archive = self.base / "archive.tar"
        subprocess.run(["tar", "-cf", str(archive), "-C", str(source), "."], check=True)
        return archive

    def gh_calls(self) -> list[str]:
        return [call for call in self.calls() if call.startswith(("gh ", "upload-listing "))]

    def published(self) -> None:
        self.cache.mkdir(exist_ok=True)
        (self.cache / "nix-cache-info").write_text("StoreDir: /nix/store\n")

    def test_fetch_unpacks_the_asset_named_by_the_kernel_derivation(self):
        archive = self.archive(("nix-cache-info", "file"), ("nar/a.nar.zst", "file"))
        self.stub_gh(assets=((self.OTHER_ARCH, self.OLD), (self.ASSET, self.OLD)), archive=archive)
        self.cache.mkdir()
        (self.cache / "stale").write_text("left by an earlier fetch")
        result = self.run_cache("fetch", "x86_64", str(self.cache))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "hit=true\n")
        self.assertEqual((self.cache / "nar" / "a.nar.zst").read_text(), "nar/a.nar.zst")
        self.assertFalse((self.cache / "stale").exists())
        calls = self.gh_calls()
        self.assertEqual(calls[0], self.LISTING)
        self.assertRegex(calls[1], rf"^gh release download {re.escape(self.tag(self.ASSET))} "
                                   rf"--pattern {re.escape(self.ASSET)} --dir /")

    def fetched_from(self, **stub) -> str:
        self.log.unlink(missing_ok=True)
        self.stub_gh(archive=self.archive(("nix-cache-info", "file")), **stub)
        result = self.run_cache("fetch", "x86_64", str(self.cache))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "hit=true\n")
        return self.gh_calls()[1].split()[3]

    def test_fetch_downloads_from_the_newest_release_of_the_kernel(self):
        newest = self.release(self.ASSET, "2026-03-01T00:00:00Z", self.tag(self.ASSET, 2))
        older = (self.release(self.ASSET, self.OLD, self.tag(self.ASSET, 9)),
                 self.release(self.ASSET, "2026-02-01T00:00:00Z", self.tag(self.ASSET, 5)))
        self.assertEqual(self.fetched_from(releases=(older[0], newest, older[1])), newest["tag_name"])

    def test_fetch_reads_every_page_of_releases(self):
        newest = self.release(self.ASSET, "2026-03-01T00:00:00Z", self.tag(self.ASSET, 2))
        self.assertEqual(self.fetched_from(pages=((self.release(self.ASSET),), (newest,))), newest["tag_name"])

    def test_fetch_breaks_a_tie_by_run_then_attempt_as_numbers(self):
        for first, second in (((9, 1), (10, 1)), ((10, 2), (10, 10))):
            with self.subTest(first=first, second=second):
                releases = tuple(self.release(self.ASSET, tag=self.tag(self.ASSET, *run))
                                 for run in (second, first))
                for ordered in (releases, releases[::-1]):
                    self.assertEqual(self.fetched_from(releases=ordered), self.tag(self.ASSET, *second))

    def test_fetch_takes_only_the_exact_key_and_its_own_asset(self):
        # Newer than the real one: a longer tag beginning with the key, a
        # release with no tag name, and an unrelated release.
        stem = self.ASSET.removesuffix(".tar")
        others = tuple(self.release(self.ASSET, "2026-03-01T00:00:00Z", tag)
                       for tag in (f"{stem}.extra.1.1", None, "v1.0.0"))
        others[1]["tag_name"] = None
        real = self.release(self.ASSET)
        real["assets"].insert(0, {"name": "notes.txt", "state": "uploaded", "created_at": self.OLD})
        self.assertEqual(self.fetched_from(releases=(*others, real)), real["tag_name"])

    def test_fetch_misses_without_a_published_release_for_the_kernel(self):
        for stub in ({"assets": ((self.OLD_ASSET, self.OLD), (self.OTHER_ARCH, self.OLD))},
                     {"releases": (self.release(self.ASSET, draft=True),)},
                     {"releases": (self.release(self.ASSET, state="starter"),)},
                     {"releases": (self.release(self.OLD_ASSET, tag=self.tag(self.ASSET)),)},
                     {}):
            with self.subTest(stub=stub):
                self.log.unlink(missing_ok=True)
                self.stub_gh(**stub)
                result = self.run_cache("fetch", "x86_64", str(self.cache))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "hit=false\n")
                self.assertEqual(self.gh_calls(), [self.LISTING])
                self.assertFalse(self.cache.exists())

    def test_fetch_misses_when_the_download_fails(self):
        self.stub_gh(assets=((self.ASSET, self.OLD),), download_status=1)
        result = self.run_cache("fetch", "x86_64", str(self.cache))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "hit=false\n")
        self.assertIn("could not be downloaded", result.stderr)
        self.assertFalse(self.cache.exists())

    def test_fetch_fails_when_the_releases_cannot_be_listed(self):
        self.stub_gh(listing_status=4)
        result = self.run_cache("fetch", "x86_64", str(self.cache))
        self.assertEqual(result.returncode, 4)
        self.assertEqual(result.stdout, "")
        self.assertIn("HTTP 502", result.stderr)

    def test_fetch_refuses_links_and_unexpected_names(self):
        for members in ((("nix-cache-info", "file"), ("nar/link", "link")),
                        (("nix-cache-info", "file"), ("nar/hard", "hardlink")),
                        (("nix-cache-info", "file"), ("nar/a b", "file"))):
            with self.subTest(members=members):
                self.stub_gh(assets=((self.ASSET, self.OLD),), archive=self.archive(*members))
                result = self.run_cache("fetch", "x86_64", str(self.cache))
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertFalse(self.cache.exists())

    def test_fetch_refuses_traversal_and_absolute_names(self):
        (self.base / "payload").write_text("outside the cache")
        for transform, shown in (("s,^,../,", "../payload"), ("s,^,/abs/,", "/abs/payload")):
            with self.subTest(transform=transform):
                archive = self.base / "outside.tar"
                subprocess.run(["tar", "-cf", str(archive), "-P", "-C", str(self.base), "--transform", transform,
                                "payload"], check=True)
                self.stub_gh(assets=((self.ASSET, self.OLD),), archive=archive)
                result = self.run_cache("fetch", "x86_64", str(self.cache))
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"unexpected kernel cache archive entry: {shown}", result.stderr)
                self.assertFalse(self.cache.exists())

    def test_publish_creates_one_release_for_this_run_with_the_cache(self):
        self.published()
        self.stub_gh(assets=((self.ASSET, self.OLD),))
        result = self.run_cache("publish", "x86_64", str(self.cache))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, rf"^kernel cache archive {re.escape(self.ASSET)}: [0-9]+ bytes\n$")
        calls = self.gh_calls()
        # One call that carries the asset, so no published release is changed.
        self.assertEqual(len(calls), 2, calls)
        stem = self.ASSET.removesuffix(".tar")
        self.assertRegex(calls[0], rf"^gh release create {re.escape(stem)}\.77\.2 /.*/{re.escape(self.ASSET)} "
                                   r"--prerelease --latest=false --title ")
        self.assertEqual(calls[1], "upload-listing ./ ./nix-cache-info ")

    def test_publish_fails_when_the_release_cannot_be_created(self):
        self.published()
        self.stub_gh(create_status=3)
        result = self.run_cache("publish", "x86_64", str(self.cache))
        self.assertEqual(result.returncode, 3)

    def test_publish_refuses_an_archive_at_the_asset_limit(self):
        # A copy of the script with a 1 KiB limit, so the test needs no 2 GiB file.
        script = self.base / "scripts" / "qemu-kernel-cache.sh"
        script.parent.mkdir()
        text = KERNEL_CACHE.read_text()
        limit = "asset_limit=$((2 * 1024 * 1024 * 1024))"
        self.assertIn(limit, text)
        script.write_text(text.replace(limit, "asset_limit=1024"))
        self.published()
        self.stub_gh()
        result = subprocess.run(["bash", str(script), "publish", "x86_64", str(self.cache)],
                                env=self.environment(None), capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("is 2 GiB or larger", result.stderr)
        self.assertEqual(self.gh_calls(), [])

    def delete(self, asset: str) -> str:
        return f"gh release delete {self.tag(asset)} --cleanup-tag --yes"

    def test_prune_deletes_only_this_architectures_week_old_other_kernels_but_the_newest(self):
        recent = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        recent_other = "qemu-kernel-piglor-qemu-kernel-1-x86_64-0123456789abcdfghijklmnpqrsvwxy0.tar"
        older = "qemu-kernel-piglor-qemu-kernel-1-x86_64-0123456789abcdfghijklmnpqrsvwxy1.tar"
        self.stub_gh(assets=((self.ASSET, self.OLD), (self.OLD_ASSET, "2026-02-01T00:00:00Z"),
                             (self.ROTATED, "2026-01-02T00:00:00Z"), (older, "2026-01-01T00:00:00Z"),
                             (recent_other, recent), (self.OTHER_ARCH, self.OLD)))
        result = self.run_cache("prune", "x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        # The current kernel is never a candidate. recent_other is the newest of
        # the others, so it stays; every older one goes, newest first.
        self.assertEqual(self.gh_calls(), [
            self.TIP_CALL,
            self.LISTING,
            self.delete(self.OLD_ASSET),
            self.delete(self.ROTATED),
            self.delete(older),
        ])

    def test_prune_deletes_this_architectures_day_old_drafts_by_id(self):
        recent = self.ago()
        self.stub_gh(releases=(
            self.release(self.ASSET, draft=True, state="starter", release_id=11),
            self.release(self.OLD_ASSET, draft=True, release_id=12),
            self.release(self.OLD_ASSET, recent, draft=True, release_id=13),
            self.release(self.OTHER_ARCH, draft=True, release_id=14),
        ))
        result = self.run_cache("prune", "x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(self.gh_calls()[2:]), [
            "gh api -X DELETE repos/owner/repo/releases/11",
            "gh api -X DELETE repos/owner/repo/releases/12",
        ])

    def test_prune_deletes_superseded_releases_of_the_current_kernel_after_an_hour(self):
        superseded = self.tag(self.ASSET, 1)
        for minutes, deleted in ((5, False), (55, False), (65, True)):
            with self.subTest(minutes=minutes):
                self.log.unlink(missing_ok=True)
                self.stub_gh(releases=(
                    self.release(self.ASSET, tag=superseded),
                    self.release(self.ASSET, self.ago(minutes=minutes), self.tag(self.ASSET, 2)),
                ))
                result = self.run_cache("prune", "x86_64")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.gh_calls()[2:],
                                 [f"gh release delete {superseded} --cleanup-tag --yes"] if deleted else [])

    def test_prune_gates_each_superseded_release_on_the_one_that_replaced_it(self):
        oldest, middle, newest = (self.tag(self.ASSET, run) for run in (1, 2, 3))
        self.stub_gh(releases=(
            self.release(self.ASSET, tag=oldest),
            self.release(self.ASSET, self.ago(minutes=120), middle),
            self.release(self.ASSET, self.ago(minutes=5), newest),
        ))
        result = self.run_cache("prune", "x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.gh_calls()[2:], [f"gh release delete {oldest} --cleanup-tag --yes"])

    def test_prune_decides_once_for_a_release_listed_twice(self):
        older, newest = self.tag(self.ASSET, 1), self.tag(self.ASSET, 2)
        twice = self.release(self.ASSET, self.ago(minutes=120), newest)
        twice["assets"] *= 2
        other = self.release(self.OLD_ASSET)
        other["assets"] *= 2
        self.stub_gh(releases=(self.release(self.ASSET, tag=older), twice, other))
        result = self.run_cache("prune", "x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        # Neither the newest of the current kernel nor the newest other goes.
        self.assertEqual(self.gh_calls()[2:], [f"gh release delete {older} --cleanup-tag --yes"])

    def test_prune_times_the_grace_from_publication_not_from_the_upload(self):
        newer = self.release(self.ASSET, tag=self.tag(self.ASSET, 2))
        newer["published_at"] = self.ago(minutes=5)
        self.stub_gh(releases=(self.release(self.ASSET), newer))
        result = self.run_cache("prune", "x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.gh_calls()[2:], [])

    BAD_TIMES = (None, "", "7", "yesterday", "2026-13-01T00:00:00Z", "2026-02-30T00:00:00Z",
                 "2026-01-01T00:00:00Z\n", "x2026-01-01T00:00:00Z", "2026-01-01T00:00:00+00:00", 7, True)

    def test_prune_times_a_draft_by_its_last_change_or_else_its_creation(self):
        old, recent = self.OLD, self.ago(minutes=60)
        cases = [(recent, old, False), (old, recent, True)]
        cases += [(bad, old, True) for bad in self.BAD_TIMES]
        cases += [("", recent, False)]
        drafts, expected = [], []
        for release_id, (updated, created, deleted) in enumerate(cases, start=11):
            draft = self.release(self.ASSET, draft=True, release_id=release_id)
            draft.update(updated_at=updated, created_at=created)
            drafts.append(draft)
            if deleted:
                expected.append(f"gh api -X DELETE repos/owner/repo/releases/{release_id}")
        absent = self.release(self.ASSET, draft=True, release_id=99)
        del absent["updated_at"]
        self.stub_gh(releases=(*drafts, absent))
        result = self.run_cache("prune", "x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(self.gh_calls()[2:]),
                         sorted([*expected, "gh api -X DELETE repos/owner/repo/releases/99"]))

    def test_prune_passes_a_whole_number_id_as_plain_digits(self):
        self.stub_gh(releases=tuple(self.release(self.ASSET, draft=True, release_id=release_id)
                                    for release_id in (7.0, 1e5, 312345678)))
        result = self.run_cache("prune", "x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(self.gh_calls()[2:]), [
            f"gh api -X DELETE repos/owner/repo/releases/{release_id}"
            for release_id in (100000, 312345678, 7)
        ])

    def test_prune_deletes_nothing_for_rows_with_invalid_or_missing_fields(self):
        # Every release here is old, so each would be deleted if it got a row.
        def broken(asset: str = self.OLD_ASSET, **fields) -> dict:
            release = self.release(asset, draft=fields.pop("draft", False), release_id=7)
            release.update(fields)
            return release

        ids = (None, "", "7", 0, 7.5, -7, True, False, [7])
        releases = [broken(draft=draft, id=value) for draft in (True, False) for value in ids]
        releases += [broken(draft=True, updated_at=value, created_at=value) for value in self.BAD_TIMES]
        releases += [broken(self.ROTATED, published_at=value) for value in self.BAD_TIMES]
        releases += [broken(tag_name=value) for value in (None, "")]
        releases += [broken(assets=value) for value in (None, [], "asset", 7, True, {"a": {}}, ["asset"])]
        for field in ("id", "published_at", "assets"):
            release = broken()
            del release[field]
            releases.append(release)
        draft = broken(draft=True)
        del draft["id"]
        # A newest other kernel, so any old release that got a row would go.
        newest = self.release(self.OLD_ASSET.replace("xyz", "xy0"), self.ago(minutes=1))
        self.stub_gh(releases=(*releases, draft, newest))
        result = self.run_cache("prune", "x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.gh_calls(), [self.TIP_CALL, self.LISTING])

    def test_prune_leaves_every_release_that_is_not_this_architectures_kernel(self):
        # Each is old and would be a candidate if it were taken for x86_64.
        key = "qemu-kernel-piglor-x86_64-key-aarch64-0123456789abcdfghijklmnpqrsvwxy{}.tar"
        untagged = self.release(self.OLD_ASSET)
        untagged["tag_name"] = None
        self.stub_gh(releases=(
            self.release(key.format(0)), self.release(key.format(1)), untagged,
            self.release(self.ROTATED, tag="v1.0.0"), self.release(self.ROTATED, tag="qemu-kernel-cache"),
            self.release(self.ROTATED, tag=self.ROTATED.removesuffix(".tar") + ".extra.1.1"),
        ))
        result = self.run_cache("prune", "x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.gh_calls(), [self.TIP_CALL, self.LISTING])

    def test_prune_keeps_the_live_kernel_when_an_older_commit_is_rerun(self):
        # A rerun published ASSET (the newest) while the live kernel is the
        # older OLD_ASSET: it is the newest other asset, so it stays.
        self.stub_gh(assets=((self.ASSET, "2026-03-01T00:00:00Z"), (self.OLD_ASSET, "2026-02-01T00:00:00Z"),
                             (self.ROTATED, "2026-01-02T00:00:00Z")))
        result = self.run_cache("prune", "x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.gh_calls(), [
            self.TIP_CALL,
            self.LISTING,
            self.delete(self.ROTATED),
        ])

    def test_fetch_refuses_a_shallow_target_directory(self):
        self.stub_gh(assets=((self.ASSET, self.OLD),), archive=self.archive(("nix-cache-info", "file")))
        for directory in ("/", "//", "/tmp", "/tmp/", "/tmp/..", "/tmp/.", "/tmp/a/../b", "relative", "/tmp/a b"):
            with self.subTest(directory=directory):
                result = self.run_cache("fetch", "x86_64", directory)
                self.assertEqual(result.returncode, 2)
                self.assertIn("must be a plain absolute path two levels deep", result.stderr)
                self.assertEqual(self.gh_calls(), [])

    def test_prune_without_a_release_does_nothing(self):
        self.stub_gh()
        result = self.run_cache("prune", "x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.gh_calls(), [self.TIP_CALL, self.LISTING])

    def test_prune_deletes_nothing_when_the_tip_cannot_be_read_or_the_commit_is_unknown(self):
        self.stub_gh(assets=((self.ASSET, self.OLD), (self.OLD_ASSET, self.OLD), (self.ROTATED, self.OLD)),
                     tip="fail")
        result = self.run_cache("prune", "x86_64")
        self.assertEqual(result.returncode, 5)
        self.assertIn("HTTP 502", result.stderr)
        self.assertEqual(self.gh_calls(), [self.TIP_CALL])
        self.log.unlink()
        self.stub_gh(assets=((self.ASSET, self.OLD), (self.OLD_ASSET, self.OLD)))
        environment = self.environment(None)
        del environment["GITHUB_SHA"]
        result = subprocess.run(["bash", str(KERNEL_CACHE), "prune", "x86_64"], env=environment,
                                capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GITHUB_SHA", result.stderr)
        # The tip is read first; nothing is listed or deleted after the abort.
        self.assertEqual(self.gh_calls(), [self.TIP_CALL])

    def test_prune_does_nothing_for_a_rerun_of_an_older_commit(self):
        self.stub_gh(assets=((self.ASSET, self.OLD), (self.OLD_ASSET, self.OLD), (self.ROTATED, self.OLD)),
                     tip="f" * 40)
        result = self.run_cache("prune", "x86_64")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("not pruning", result.stdout)
        self.assertEqual(self.gh_calls(), [self.TIP_CALL])

    def selftest(self, **stub) -> subprocess.CompletedProcess:
        self.stub_nix(**{"verify_status": 1, "import_status": 1, **stub})
        return self.run_cache("selftest", str(self.cache))

    def test_selftest_signs_verifies_and_is_refused_on_import(self):
        result = self.selftest()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("kernel cache self-test passed", result.stdout)
        calls = self.calls()
        built = next(call for call in calls if call.startswith("build"))
        self.assertRegex(built, r'^build --impure --no-link --print-out-paths --expr derivation \{ '
                                r'+name = "qemu-kernel-cache-selftest-[0-9]+"; +system = builtins\.currentSystem; '
                                r'+builder = "/bin/sh"; +args = \[ "-c" "echo [0-9]+ > \$out" \]; +\}$')
        key_path = self.key_path()
        verify = f"store verify --recursive --store file://{self.cache} --sigs-needed 1 {self.SAMPLE}"
        self.assertEqual([call for call in calls if call != built], [
            "config show trusted-public-keys",
            "key generate-secret --key-name qemu-kernel-cache-selftest",
            "key convert-secret-to-public",
            f"stdin {self.THROWAWAY_SECRET}",
            f"path-info --json --json-format 1 {self.SAMPLE}",
            f"copy --to file://{self.cache}?compression=zstd&secret-key={key_path} {self.SAMPLE}",
            "key-mode 600",
            f"key-content {self.THROWAWAY_SECRET}",
            verify,
            f"NIX_CONFIG=trusted-public-keys = {self.THROWAWAY_PUBLIC}",
            verify,
            f"store delete {self.SAMPLE}",
            f"copy --from file://{self.cache} {self.SAMPLE}",
        ])
        self.assertFalse(key_path.exists())

    def test_selftest_requires_the_committed_signing_key_to_be_trusted(self):
        for trusted in (self.NIXOS, f"{self.NIXOS} piglor-qemu-kernel-1:short=",
                        f"{self.NIXOS} x{self.PUBLIC}"):
            with self.subTest(trusted=trusted):
                result = self.selftest(trusted=trusted)
                self.assertEqual(result.returncode, 1)
                self.assertIn("trusted-public-keys has no piglor-qemu-kernel-1 key", result.stderr)
                self.assertFalse(any(call.startswith("key") for call in self.calls()))

    def test_selftest_fails_when_the_throwaway_key_is_trusted(self):
        result = self.selftest(trusted=f"{self.NIXOS} {self.PUBLIC} {self.THROWAWAY_PUBLIC}")
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpectedly trusted", result.stderr)

    def test_selftest_splits_the_trust_list_on_any_whitespace(self):
        trusted = f"{self.NIXOS}\\t{self.PUBLIC}\\n{self.THROWAWAY_PUBLIC}"
        self.stub_nix(verify_status=1, import_status=1)
        stub = (self.bin / "nix").read_text()
        old = '"config show") printf \'%s\\n\' '
        self.assertIn(old, stub)
        (self.bin / "nix").write_text(stub.replace(
            old + f"'{self.NIXOS} {self.PUBLIC}'", f"\"config show\") printf '{trusted}\\n'", 1))
        result = self.run_cache("selftest", str(self.cache))
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("unexpectedly trusted", result.stderr)

    def test_selftest_fails_when_an_untrusted_signature_verifies(self):
        result = self.selftest(verify_status=0)
        self.assertEqual(result.returncode, 1)
        self.assertIn("passed verification", result.stderr)

    def test_selftest_refuses_a_content_addressed_sample(self):
        result = self.selftest(sample_ca='"fixed:r:sha256:0123"')
        self.assertEqual(result.returncode, 1)
        self.assertIn("is content-addressed", result.stderr)
        self.assertFalse(any(call.startswith("copy") for call in self.calls()))

    def test_selftest_stops_when_path_info_fails(self):
        self.stub_nix(verify_status=1, import_status=1)
        stub = (self.bin / "nix").read_text().replace('"path-info --json")', '"path-info --json") exit 4 ;;\n"unused")')
        (self.bin / "nix").write_text(stub)
        result = self.run_cache("selftest", str(self.cache))
        self.assertEqual(result.returncode, 4)
        self.assertNotIn("content-addressed", result.stderr)
        self.assertFalse(any(call.startswith("copy") for call in self.calls()))

    def selftest_with(self, case: str, action: str) -> subprocess.CompletedProcess:
        self.stub_nix(verify_status=1, import_status=1)
        stub = (self.bin / "nix").read_text()
        self.assertIn(f"{case})", stub)
        (self.bin / "nix").write_text(stub.replace(f"{case})", f'{case}) {action} ;;\n"unused")', 1))
        return self.run_cache("selftest", str(self.cache))

    def test_selftest_stops_when_the_trust_list_cannot_be_read(self):
        result = self.selftest_with('"config show"', "exit 5")
        self.assertEqual(result.returncode, 5)
        self.assertFalse(any(call.startswith(("key", "copy")) for call in self.calls()))

    def test_selftest_refuses_empty_path_info_output(self):
        result = self.selftest_with('"path-info --json"', ":")
        self.assertEqual(result.returncode, 1)
        self.assertIn("is content-addressed", result.stderr)
        self.assertFalse(any(call.startswith("copy") for call in self.calls()))

    def test_selftest_fails_when_verification_fails_for_another_reason(self):
        result = self.selftest(verify_message="error: opening directory: No such file")
        self.assertEqual(result.returncode, 1)
        self.assertIn("other than trust", result.stderr)
        self.assertFalse(any(call.startswith("store delete") for call in self.calls()))

    def test_selftest_fails_when_the_daemon_imports_an_untrusted_path(self):
        result = self.selftest(import_status=0)
        self.assertEqual(result.returncode, 1)
        self.assertIn("the daemon imported", result.stderr)

    def test_selftest_fails_when_the_import_fails_for_another_reason(self):
        result = self.selftest(import_message="error: unsupported URI")
        self.assertEqual(result.returncode, 1)
        self.assertIn("other than its signature", result.stderr)
        self.assertIn("error: unsupported URI", result.stderr)


# Every property of apps/pos-sandboxd/src/hardening.rs, with the mount points of the provider root
# image it needs, or () for a property that mounts nothing onto the root. A new property fails the
# test below until someone classifies it here.
HARDENING_MOUNT_POINTS = {
    "TypeExec": (), "DynamicUser": (), "NoNewPrivileges": (),
    "PrivateDevices": ("dev",), "PrivateIpc": ("dev",), "PrivateMounts": (),
    "PrivateNetwork": (), "PrivatePids": ("proc",), "PrivateUsersEx": (),
    "CapabilityBoundingSet": (), "AmbientCapabilities": (),
    "ProtectSystem": ("run", "tmp", "var/tmp"), "ProtectHome": ("home", "root", "run"),
    "ProtectControlGroupsEx": ("sys",), "ProtectKernelTunables": ("proc", "sys"),
    "ProtectKernelModules": (), "ProtectKernelLogs": ("dev", "proc"), "ProtectClock": (),
    "ProtectHostname": (), "ProtectProc": ("proc",), "ProcSubset": ("proc",),
    "RestrictNamespaces": (), "RestrictSuidSgid": (), "RestrictRealtime": (),
    "LockPersonality": (), "SystemCallArchitectures": (), "SystemCallErrorNumber": (), "UMask": (), "KillMode": (),
    "KillSignal": (), "SendSigKill": (), "StandardInput": (), "StandardOutput": (), "StandardError": (),
}
# The mount points that transient_unit.rs names as constants, by constant, as image paths.
TRANSIENT_UNIT_MOUNT_POINTS = {"LAUNCHER_DESTINATION": ".pigloros/release-launcher", "WORK_MOUNT_PATH": "work"}
ROOT_DIRECTORY_MOUNT_POINTS = {
    point for points in HARDENING_MOUNT_POINTS.values() for point in points
} | {TRANSIENT_UNIT_MOUNT_POINTS["WORK_MOUNT_PATH"]}
ROOT_FILE_MOUNT_POINT = TRANSIENT_UNIT_MOUNT_POINTS["LAUNCHER_DESTINATION"]


class ImageMountPointTests(unittest.TestCase):
    def test_the_evidence_image_provisions_required_mount_points_with_the_right_types(self):
        script = (ROOT / "deploy/nixos/qemu-evidence/build-images.sh").read_text()
        created_directories = set()
        created_files = set()
        in_mkdir = False
        for line in script.splitlines():
            stripped = line.strip()
            if stripped.startswith("mkdir -p "):
                in_mkdir = True
            if in_mkdir:
                created_directories.update(
                    re.findall(r'"\$\{work\}/tree/([^"]+)"', line)
                )
                in_mkdir = stripped.endswith("\\")
            if stripped.startswith(": >"):
                created_files.update(
                    re.findall(r'"\$\{work\}/tree/([^"]+)"', line)
                )

        support_directories = {"usr/lib", "usr/share/pigloros", ".pigloros"}
        self.assertEqual(
            created_directories,
            ROOT_DIRECTORY_MOUNT_POINTS | support_directories,
        )
        self.assertEqual(created_files, {ROOT_FILE_MOUNT_POINT})

    def test_every_hardening_property_is_classified(self):
        source = (ROOT / "apps/pos-sandboxd/src/hardening.rs").read_text()
        body = source.split("pub enum SystemdHardeningProperty {", 1)[1].split("\n}", 1)[0]
        variants = set(re.findall(r"^\s+([A-Z][A-Za-z0-9]*),", body, re.M))
        self.assertGreater(len(variants), 20)
        self.assertEqual(variants, set(HARDENING_MOUNT_POINTS))

    def test_the_unit_constants_name_the_classified_mount_points(self):
        source = (ROOT / "apps/pos-sandboxd/src/transient_unit.rs").read_text()
        for constant, point in TRANSIENT_UNIT_MOUNT_POINTS.items():
            with self.subTest(constant=constant):
                found = re.search(rf'const {constant}: &str = "/([^"]+)";', source)
                self.assertIsNotNone(found)
                self.assertEqual(found.group(1), point)


if __name__ == "__main__":
    unittest.main()
