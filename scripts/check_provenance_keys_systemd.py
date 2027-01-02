#!/usr/bin/env python3
"""Run the provenance key script, its units and the inference service under real systemd.

Usage: check_provenance_keys_systemd.py <piglor-gateway> <piglor-inference>
<sign-conformance-report>

It installs the shipped Local Gateway, first without the inference service and then
with it, and runs every operator command of the provenance keys. It removes every
Gateway file of the host and creates a user, a mount and credentials, so it runs only
on a throwaway CI runner with passwordless sudo.
"""

import pathlib
import re
import subprocess
import sys
import tempfile
import time

from check_gateway_restore_systemd import UNIT, Gateway, install, reset_host, said, set_up, shown
from check_resident_keys_systemd import (
    CREDENTIALS,
    DATABASE,
    ROOT,
    TIMEOUT,
    TYPE_IT,
    UNITS,
    at_terminal,
    check,
    digest,
    exists,
    line_after,
    make_recovery_key,
    root,
    typed,
)

USER = "pigloros-inference"
BINARY = "/usr/bin/piglor-inference"
SCRIPT = "/usr/local/sbin/piglor-provenance-keys"
SERVICE = "piglor-inference.service"
STATE = "/var/lib/pigloros-inference"
KEY_FILE = f"{STATE}/provenance-keys.v1"
FINAL = f"{CREDENTIALS}/pigloros.provenance-keys.cred"
NEW = f"{CREDENTIALS}/pigloros.provenance-keys.new.cred"
OLD = f"{CREDENTIALS}/pigloros.provenance-keys.old.cred"
NOTE = "/etc/pigloros/provenance-keys.credential"
PLACE = "/mnt/drill-provenance"
SOURCE = "drill-provenance"
COPY = f"{PLACE}/provenance-keys.v1.copy"
RUN = "/run/piglor-provenance-keys"
STOP_BOTH = "Stop both services first"
SECOND_PLACE = f"""\
[Service]
ExecStart=
ExecStart={BINARY} serve --second-place {PLACE}
ReadWritePaths={PLACE}
"""
FINISHED = "Start with the Gateway: finished"


def run_script(*arguments: str) -> tuple[int, str]:
    """The exit code and output of the shipped script, run without a terminal."""
    done = subprocess.run(
        ["sudo", SCRIPT, *arguments],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    output = done.stdout + done.stderr
    print(f"$ {' '.join(arguments)}\n{output}[exit {done.returncode}]", flush=True)
    return done.returncode, output


def keys(*arguments: str, code: int = 0) -> str:
    found, output = run_script(*arguments)
    check(found == code, f"{arguments} exited {found}, not {code}")
    return output


def noted() -> list[str]:
    """What the operator enters of the key files that the database notes."""
    texts = keys("noted", DATABASE).split()
    check(bool(texts) and all(text.startswith("pgnoted1") for text in texts), "no noted texts")
    return texts


def remove_service() -> None:
    """Removes the inference service and its files, also of an earlier run."""
    said("systemctl", "stop", SERVICE)
    said("umount", PLACE)
    gone = (f"{UNITS}/{SERVICE}", f"{UNITS}/{SERVICE}.d", BINARY, SCRIPT, STATE, PLACE, RUN)
    root("rm", "-rf", *gone)
    root("systemctl", "daemon-reload")
    said("systemctl", "reset-failed", "piglor-inference*")


def install_service(inference: str) -> None:
    check(not said("getent", "passwd", USER), f"there is a user {USER} already")
    root("useradd", "--system", "--user-group", "--no-create-home", USER)
    units = ROOT / "deploy/systemd"
    root("install", "-m", "0755", inference, BINARY)
    root("install", "-m", "0755", str(units / "piglor-provenance-keys.sh"), SCRIPT)
    root("install", "-m", "0644", str(units / SERVICE), f"{UNITS}/{SERVICE}")
    drop_in = f"{UNITS}/{UNIT}.d/inference-keys.conf"
    root("install", "-m", "0644", str(units / "drop-ins/inference-keys.conf"), drop_in)
    root("mkdir", "-p", PLACE)
    root("mount", "-t", "tmpfs", "-o", f"mode=0700,uid={USER},gid={USER}", SOURCE, PLACE)
    root("systemctl", "daemon-reload")


def name_second_place(work: str) -> None:
    source = pathlib.Path(work, "second-place.conf")
    source.write_text(SECOND_PLACE, encoding="ascii")
    drop_in = f"{UNITS}/{SERVICE}.d"
    root("mkdir", "-p", drop_in)
    root("install", "-m", "0644", str(source), f"{drop_in}/second-place.conf")
    root("systemctl", "daemon-reload")


def start_service() -> None:
    # Also clears the start limit, which this drill would reach.
    said("systemctl", "reset-failed", SERVICE)
    root("systemctl", "start", SERVICE)


def start_both(gateway: Gateway) -> None:
    start_service()
    gateway.start()


def stop_both(gateway: Gateway) -> None:
    gateway.stop()
    root("systemctl", "stop", SERVICE)


def status_says(*lines: str) -> str:
    """Waits until the status has each of these, and returns it."""
    for _ in range(60):
        _, status = run_script("status")
        if all(line in status for line in lines):
            return status
        time.sleep(1)
    raise AssertionError(f"the status never said {lines}")


def nothing_handed_over_is_left() -> None:
    check(not exists(f"{RUN}/handed") and not exists(f"{RUN}/lost"), "a handed file is left")


def refused_while_a_service_runs(gateway: Gateway) -> None:
    """Each of the two services alone refuses the commands, and nothing is made."""
    commands = (("switch-on", DATABASE), ("noted", DATABASE), ("show-second-place", PLACE))
    gateway.start()
    for command in commands:
        check(STOP_BOTH in keys(*command, code=1), "a running Gateway wasn't refused")
    gateway.stop()
    start_service()
    for command in commands:
        check(STOP_BOTH in keys(*command, code=1), "a running service wasn't refused")
    root("systemctl", "stop", SERVICE)
    check(not any(map(exists, (KEY_FILE, FINAL, NEW))), "a refused command made something")


def switching_on() -> None:
    keys("switch-on", DATABASE)
    check(exists(KEY_FILE) and exists(FINAL), "no key file or credential")
    check(not exists(NEW) and not exists(OLD), "a temporary credential is left")
    # The runner has no TPM.
    check(said("cat", NOTE) == "host", "wrong note")
    owner = said("stat", "-c", "%U %a", KEY_FILE)
    check(owner == f"{USER} 600", f"the key file is {owner}")
    for user, path in (("pigloros", KEY_FILE), (USER, DATABASE)):
        done = subprocess.run(
            ["sudo", "-u", user, "cat", path], capture_output=True, timeout=TIMEOUT
        )
        check(done.returncode != 0, f"{user} can read {path}")
    nothing_handed_over_is_left()

    before = (digest(KEY_FILE), digest(FINAL))
    keys("switch-on", DATABASE, code=80)
    check(before == (digest(KEY_FILE), digest(FINAL)), "a second switch-on changed something")
    check(not exists(NEW) and not exists(OLD), "a temporary credential is left")


def stopped_before_step_3() -> None:
    """The new credential still has its temporary name."""
    final = digest(FINAL)
    root("mv", FINAL, NEW)
    finished = keys("switch-on", DATABASE)
    check("An earlier run had written the key file" in finished, "the earlier run wasn't named")
    check(digest(FINAL) == final and not exists(NEW), "step 3 didn't run")


def running_together(gateway: Gateway) -> None:
    start_both(gateway)
    status = status_says("The key file is in use.", FINISHED, "Refused start: none")
    check("Ready keys: 32" in status, "no ready keys")
    process = shown(SERVICE, "MainPID")
    # What belongs to a process that can't be dumped is root's.
    check(said("stat", "-c", "%U", f"/proc/{process}/fd") == "root", "the service can be dumped")
    limits = said("cat", f"/proc/{process}/limits")
    check(bool(re.search(r"^Max core file size +0 +0 ", limits, re.MULTILINE)), "a core limit")
    stop_both(gateway)


def backing_up(gateway: Gateway, binary: str, work: str) -> tuple[str, str]:
    """Sets up the backup and proves a copy; returns the private key and the checking key."""
    public_key, private_key = make_recovery_key(binary, work)
    found = keys("show-second-place", PLACE)
    check(f"Source: {SOURCE}\nMounted at: {PLACE}\n" in found, "the units see another mount")
    set_up_backup = keys("set-up-backup", public_key, PLACE, SOURCE, PLACE, *noted())
    checking_key = line_after(set_up_backup, "Checking key: ")
    name_second_place(work)
    start_both(gateway)
    status_says(FINISHED, "Confirmed copy: number ", "Ready keys: 32")
    stop_both(gateway)

    copy = f"{work}/provenance-keys.v1.copy"
    root("install", "-m", "0644", COPY, copy)
    code, opened = at_terminal(
        [binary, "resident-keys", "open-copy", copy, checking_key],
        [(TYPE_IT, typed(private_key))],
    )
    check(code == 0, "open-copy failed")
    check_code = line_after(opened, "Check code of this copy: ")
    refused = keys("enter-check-code", check_code, "pgnoted1", code=1)
    check("aren't the noted key files" in refused, "a wrong noted text was taken")
    keys("enter-check-code", check_code, *noted())
    check("Check code: entered" in keys("status"), "the code wasn't noted")
    same = keys("change-recovery-key", public_key, *noted())
    check("That is the present recovery key." in same, "the same key changed something")
    confirmed = keys("confirm-database", DATABASE)
    check("confirmed: 0 handed-out keys" in confirmed, "unexpected unknown keys")
    return private_key, checking_key


def restoring(gateway: Gateway, private_key: str, checking_key: str) -> None:
    """The key file is lost: the status says so, and the copy brings it back."""
    root("rm", KEY_FILE)
    start_both(gateway)
    gateway.answer(200, "GET", "/v1/session")
    status_says("There is no provenance key file.",
                "Refused start: the provenance key file is lost or old")
    stop_both(gateway)

    final = digest(FINAL)
    texts = noted()
    code, output = run_script("restore", PLACE, checking_key, "none", *texts)
    check(code == 1 and not exists(NEW), "a restore ran without a terminal")
    command = ["sudo", SCRIPT, "restore", PLACE, checking_key, "none", *texts]
    for answers, expected in (
        ([(TYPE_IT, typed("wrong"))] * 3, 80),
        ([(TYPE_IT, typed(private_key))], 0),
    ):
        code, output = at_terminal(command, answers)
        print(f"$ restore\n{output}[exit {code}]", flush=True)
        check(code == expected, f"restore exited {code}, not {expected}")
        check(exists(KEY_FILE) == (expected == 0), "a wrong key file after a restore")
        check(not exists(NEW) and not exists(OLD), "a temporary credential is left")
        check((digest(FINAL) != final) == (expected == 0), "a wrong credential after a restore")

    # Every key counts as handed out after a restore, and no room has one.
    start_both(gateway)
    status_says("handed-out provenance keys have no row")
    stop_both(gateway)
    refused = keys("confirm-database", DATABASE, code=1)
    unknown = re.search(r"doesn't know (\d+) handed-out keys", refused)
    check(unknown is not None, "no number of unknown keys")
    keys("confirm-database", DATABASE, unknown[1])
    start_both(gateway)
    status_says(FINISHED, "Refused start: none", "without a receipt")
    stop_both(gateway)


def starting_again(gateway: Gateway) -> None:
    started = keys("start-again", DATABASE)
    check("a new key file under the same file key." in started, "not started again")
    check("Recorded in the database as gone: 0 provenance keys." in started, "nothing recorded")
    nothing_handed_over_is_left()
    root("rm", COPY)
    start_both(gateway)
    status_says(FINISHED, "Confirmed copy: number ")
    stop_both(gateway)

    root("bash", "-c", 'echo garbage >"$1"', "break", FINAL)
    check("doesn't open" in keys("status", code=1), "a broken credential wasn't named")
    key_file = digest(KEY_FILE)
    command = ("start-again-without-old-file", DATABASE)
    check("--credential-is-lost" in keys(*command, code=1), "the script went on")
    keys("--credential-is-lost", *command, code=80)
    check(digest(KEY_FILE) == key_file and not exists(NEW), "a refusal changed something")
    started = keys("--credential-is-lost", *command, "unreadable")
    check("a new key file under the new file key." in started, "not started again")
    check(exists(FINAL) and not exists(NEW) and not exists(OLD), "step 3 didn't run")
    nothing_handed_over_is_left()
    start_both(gateway)
    status_says(FINISHED, "Backup: none.")
    stop_both(gateway)

    # Stopped before step 3, then run again: what it finished is still said.
    final = digest(FINAL)
    root("mv", FINAL, NEW)
    finished = keys(*command, code=81)
    check("had written the key file under the new file key" in finished, "the report was lost")
    check(digest(FINAL) == final and not exists(NEW), "step 3 didn't run")
    nothing_handed_over_is_left()


def drill(binary: str, inference: str, signer_tool: str, work: str) -> str:
    """Returns the private recovery key of this run."""
    install(binary, "local")
    gateway = Gateway("local")
    # It starts and serves on a host without the inference service.
    set_up(gateway, signer_tool, work)
    gateway.answer(200, "GET", "/v1/session")
    gateway.stop()
    install_service(inference)
    refused_while_a_service_runs(gateway)
    switching_on()
    stopped_before_step_3()
    running_together(gateway)
    private_key, checking_key = backing_up(gateway, binary, work)
    restoring(gateway, private_key, checking_key)
    starting_again(gateway)
    return private_key


def main() -> None:
    binary, inference, signer_tool = (
        str(pathlib.Path(argument).resolve()) for argument in sys.argv[1:4]
    )
    reset_host()
    remove_service()
    private_key = ""
    try:
        with tempfile.TemporaryDirectory() as work:
            private_key = drill(binary, inference, signer_tool, work)
    finally:
        journal = said("journalctl", "--namespace=*", "--no-pager", "--boot")
        units = said("journalctl", "--namespace=*", "--no-pager", "--boot",
                     "--unit=piglor-inference*", "--unit=piglor-gateway*")
        print(units[-40000:], flush=True)
    for form in (private_key[: len(private_key) // 2], private_key.replace(" ", "")):
        check(form not in journal, "the recovery key is in the journal")
    remove_service()
    reset_host()
    print("provenance key drill passed")


if __name__ == "__main__":
    main()
