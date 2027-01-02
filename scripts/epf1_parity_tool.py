#!/usr/bin/env python3
"""The release parity program: send its request lists to an installed Gateway and
judge what the Gateway answers.

`run` is one host, as root. For each list it restores the prepared store, starts
the shipped serve unit, sends the list, stops the unit and reads the Event schema
versions from a copy of the store. It writes one JSON record, and at the end it
removes the database and the resident key file. `judge` takes the record of each
host.

The Gateway returns no verdict for a Fork: a Fork or ensemble is `VerifiedExact`
when what the Gateway served equals the committed `expected.json`, and `Diverged`
when it does not. The program attests no trust, revocation or closure.

Needs Python 3.12 or newer, on Linux.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from functools import cache
from pathlib import Path

import epf1_budget_tool as tool
from generate_pmf1_golden_vectors import blake3

ROOT = tool.ROOT
DIRECTORY = "scripts/epf1_parity"
LISTS = ("fork", "replay", "erasure")
EXPECTED = f"{DIRECTORY}/expected.json"
# What a dossier and a record identify the program by.
SUITE = {
    "program": (
        "scripts/epf1_parity_tool.py",
        "scripts/epf1_budget_tool.py",
        "scripts/generate_pmf1_golden_vectors.py",
    ),
    "request_lists": tuple(f"{DIRECTORY}/{name}.json" for name in LISTS),
    "setup_script": (f"{DIRECTORY}/setup-store.sh", "scripts/epf1_budgets/setup-store.sh"),
    "expected_content": (EXPECTED,),
}
MODES = ("local", "air-gapped")
# The resident key file, which lies in the store directory beside the database.
# A retryable answer of one of these is no refusal: the request is sent again.
RETRIED = (429, 503, 504)
# The areas that commit one Event each per Tick.
AREAS = 3
RECORD_FORMAT = 1
# Makes the host identifier this program's own: it matches no other digest of the machine ID.
HOST_DOMAIN = b"pigloros release parity host\0"
# The members of an execution profile, and those of them that differ from row to row.
PROFILE = tuple(
    f"/execution_profile/{name}"
    for name in ("profile_kind", "state", "profile_id", "profile_digest")
)
PER_ROW = PROFILE[2:]


@cache
def content_digest(content: bytes) -> str:
    """The BLAKE3 of a file's content, which is slow to compute here."""
    return blake3(content).hex()


def suite_digests() -> dict:
    """The BLAKE3 of every file of the program, by part and path."""
    return {
        part: {path: content_digest((ROOT / path).read_bytes()) for path in paths}
        for part, paths in SUITE.items()
    }


def host_identifier(machine_id: Path) -> str:
    """This machine in a record, without the machine ID itself."""
    try:
        value = machine_id.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError) as error:
        raise tool.Refused(f"no host identifier: {error}") from error
    if not re.fullmatch("[0-9a-f]{32}", value) or not value.strip("0"):
        raise tool.Refused(f"no host identifier: {machine_id} holds no machine ID")
    return hashlib.sha256(HOST_DOMAIN + value.encode()).hexdigest()


def retry_delay(status: int, headers: dict, data: bytes, interval: float) -> float | None:
    """The seconds after which to send a request again, or None for a final answer."""
    if status not in RETRIED:
        return None
    try:
        problem = json.loads(data)
    except ValueError:
        return None
    if not isinstance(problem, dict) or problem.get("retryable") is not True:
        return None
    after = headers.get("retry-after", "")
    return int(after) if after.isdigit() else interval


def holds(document, value) -> bool:
    """Whether `value` is `document` or a part of it."""
    if document == value:
        return True
    if isinstance(document, dict):
        document = list(document.values())
    return isinstance(document, list) and any(holds(item, value) for item in document)


def discloses(data: bytes, erased: list) -> bool:
    """Whether an answer holds an erased payload: its bytes, their hex or its JSON."""
    lowered = data.lower()
    if any(payload in data or payload.hex().encode() in lowered for payload, _ in erased):
        return True
    try:
        document = json.loads(data)
    except ValueError:
        return False
    return any(
        holds(document, decoded) for _, decoded in erased if isinstance(decoded, (dict, list))
    )


def recordable(pointer: str, value):
    """A checked value as a record holds it: never free text, which could hold anything."""
    if value is None or isinstance(value, (bool, int)):
        return value
    shape = "[0-9a-f]{64}" if pointer == PROFILE[3] else "(?=.{1,40}$)[a-z][a-z0-9]*(-[a-z0-9]+)*"
    if isinstance(value, str) and re.fullmatch(shape, value):
        return value
    return "(not recorded)"


def problem_values(status: int, data: bytes) -> dict:
    """The problem code of a refusal, if it states one."""
    if status < 400:
        return {}
    try:
        problem = json.loads(data)
    except ValueError:
        return {}
    if not isinstance(problem, dict) or "code" not in problem:
        return {}
    return {"/code": recordable("/code", problem["code"])}


def positive_pointer(name: str) -> str:
    return f"/acknowledgements/classes/{name}/positive"


def positive(document: dict, name: str) -> bool:
    classes = tool.resolve(document, "/acknowledgements/classes")
    return any(item["class"] == name and item["positive"] > 0 for item in classes)


def http_steps(plan: dict) -> list[dict]:
    """The steps of a list that send requests."""
    return [step for step in plan["steps"] if "check" not in step]


def path_of(step: dict) -> str:
    """The path template of a step, as its list states it."""
    if "events" in step:
        return f"/v1/timelines/{step['events']['timeline']}/events"
    return step["path"]


def counted(plan: dict) -> set[str]:
    """The variables that say how many members a step reads."""
    return {step["for_each_index"] for step in plan["steps"] if "for_each_index" in step}


def unanswered() -> dict:
    return {"status": None, "values": {}, "retries": 0}


class ListRun:
    """One request list against a running Gateway."""

    def __init__(self, plan: dict, row: int, service: tool.Service, epf1_digest: str) -> None:
        self.plan = plan
        self.service = service
        self.epf1_digest = epf1_digest
        self.variables = {**plan["variables"], **plan["rows"][str(row)]["variables"]}
        self.interval = plan["poll_interval_ms"] / 1000
        self.timeout = plan["timeout_ms"] / 1000
        # The final document of each Fork and ensemble, and the Events of its members.
        self.resources: dict[str, dict] = {}
        self.events: dict[tuple[str, int], list] = {}
        self.exported: list[bytes] = []
        # The payloads to erase, and whether the erasure has been requested.
        self.erased: list[tuple[bytes, object]] = []
        self.erasing = False
        # What the Gateway answered each step with, and the search of a list that erases.
        self.answers: list[dict] = []
        erases = any(step.get("erases") for step in plan["steps"])
        self.search = (
            {"payloads": 0, "answers": 0, "members": 0, "found": False} if erases else None
        )

    def run(self) -> None:
        for step in self.plan["steps"]:
            deadline = self.service.host.monotonic() + self.timeout
            if "check" in step:
                self.check_export(step)
                continue
            method = step.get("method", "GET")
            answer = {"step": step["id"], "method": method, "path": path_of(step)}
            self.answers.append(answer)
            if "for_each_index" in step:
                answer["members"] = []
                for index in range(self.variables[step["for_each_index"]]):
                    member = unanswered()
                    answer["members"].append(member)
                    self.step(step, {**self.variables, "index": index}, deadline, member)
                    if self.erasing:
                        self.search["members"] += 1
                    deadline = self.service.host.monotonic() + self.timeout
                continue
            answer.update(unanswered())
            if "events" in step:
                self.list_events(step, deadline, answer)
            else:
                self.step(step, self.variables, deadline, answer)

    def wait(self, step: dict, seconds: float, deadline: float, what: str) -> None:
        if self.service.host.monotonic() + seconds > deadline:
            raise tool.RunFailed(f"{step['id']}: {what} within {self.timeout} s")
        self.service.host.sleep(seconds)

    def send(
        self,
        step: dict,
        method: str,
        path: str,
        headers: dict,
        body: bytes | None,
        deadline: float,
        answer: dict,
    ) -> tuple[int, bytes]:
        """One request, sent again while its answer is retryable."""
        namespace_pid = self.service.pid if self.service.namespaced else None
        while True:
            status, answered, data = self.service.host.exchange(
                namespace_pid, method, path, headers, body, self.timeout
            )
            answer.update(status=status, values=problem_values(status, data))
            self.service.check()
            if self.erasing:
                self.search["answers"] += 1
                if discloses(data, self.erased):
                    self.search["found"] = True
                    raise tool.RunFailed(f"{step['id']}: the answer holds an erased payload")
            delay = retry_delay(status, answered, data, self.interval)
            if delay is None:
                return status, data
            self.wait(step, delay, deadline, f"no answer but a retryable {status}")
            answer["retries"] += 1

    def step(self, step: dict, variables: dict, deadline: float, answer: dict) -> None:
        """Send the step's request, polling it to its terminal state, and read it."""
        method = step["method"]
        path = tool.substitute(step["path"], variables)
        headers = tool.substitute(step.get("headers", {}), variables)
        body = None
        if "body" in step:
            headers["content-type"] = "application/json"
            body = json.dumps(tool.substitute(step["body"], variables)).encode()
        if step.get("erases"):
            self.erasing = True
        checks = any(key in step for key in ("expect", "until", "epf1", "positive_class")) or (
            not counted(self.plan).isdisjoint(step.get("capture", {}))
        )
        while True:
            status, data = self.send(step, method, path, headers, body, deadline, answer)
            self.check_status(step, status, data)
            if checks:
                answer["values"].update(self.checked_values(step, json.loads(data)))
            until = step.get("until")
            if until is None:
                break
            if tool.resolve(json.loads(data), until["pointer"]) in until["terminal"]:
                break
            self.wait(step, self.interval, deadline, "no terminal state")
        if step.get("collect") == "exported":
            self.exported.append(data)
        if any(key in step for key in ("expect", "capture", "resource", "epf1", "positive_class")):
            self.read(step, json.loads(data))

    def checked_values(self, step: dict, document: dict) -> dict:
        """What the answer holds in every field that the step checks."""
        expected = step.get("expect", {})
        pointers = list(expected)
        if "until" in step:
            pointers.append(step["until"]["pointer"])
        if step.get("epf1"):
            pointers += PROFILE
        names = counted(self.plan)
        pointers += [
            pointer for name, pointer in step.get("capture", {}).items() if name in names
        ]
        found = {}
        for pointer in pointers:
            try:
                value = tool.resolve(document, pointer)
            except tool.RunFailed:
                found[pointer] = "(missing)"
                continue
            wanted = expected.get(pointer)
            # A captured ID is recorded as the placeholder that it equals, not as itself.
            placeholder = isinstance(wanted, str) and "${" in wanted
            if placeholder and value == tool.substitute(wanted, self.variables):
                found[pointer] = wanted
            else:
                found[pointer] = recordable(pointer, value)
        if "positive_class" in step:
            name = step["positive_class"]
            try:
                found[positive_pointer(name)] = positive(document, name)
            except tool.RunFailed:
                found[positive_pointer(name)] = False
        return found

    def check_status(self, step: dict, status: int, data: bytes) -> None:
        # A member of an erased Timeline is `403 deleted` in place of its bytes.
        if step.get("erased_member") and status == 403:
            if tool.resolve(json.loads(data), "/code") == "deleted":
                return
        if status != step["status"]:
            # The body is left out: it could hold a payload.
            code = problem_values(status, data).get("/code")
            raise tool.RunFailed(
                f"{step['id']}: status {status}, expected {step['status']}"
                + (f", code {code}" if code else "")
            )

    def read(self, step: dict, document: dict) -> None:
        for pointer, expected in tool.substitute(step.get("expect", {}), self.variables).items():
            actual = tool.resolve(document, pointer)
            if actual != expected:
                # The list's own words: a substituted value would be a captured ID.
                raise tool.RunFailed(
                    f"{step['id']}: {pointer} is {recordable(pointer, actual)!r},"
                    f" expected {step['expect'][pointer]!r}"
                )
        for name, pointer in step.get("capture", {}).items():
            self.variables[name] = tool.resolve(document, pointer)
        if step.get("epf1"):
            self.check_profile(step, document)
        if "positive_class" in step:
            self.check_positive(step, document)
        if "resource" in step:
            self.resources[step["resource"]] = document

    def check_profile(self, step: dict, document: dict) -> None:
        wanted = {
            "profile_kind": "epf1",
            "state": "installed",
            "profile_id": self.variables["profile"],
            "profile_digest": self.epf1_digest,
        }
        served = tool.resolve(document, "/execution_profile")
        if served != wanted:
            raise tool.RunFailed(f"{step['id']}: the execution profile is not {wanted}")

    def check_positive(self, step: dict, document: dict) -> None:
        name = step["positive_class"]
        if not positive(document, name):
            raise tool.RunFailed(f"{step['id']}: no positive {name} acknowledgement")

    def list_events(self, step: dict, deadline: float, answer: dict) -> None:
        """Every Event of one Timeline, after the cut when the step names it."""
        spec = step["events"]
        headers = tool.substitute(step["headers"], self.variables)
        timeline = tool.substitute(spec["timeline"], self.variables)
        after = tool.substitute(spec.get("after"), self.variables)
        events: list = []
        # A member that never got a Timeline has no Events to read.
        from_seq = None if timeline is None else 0 if after is None else after + 1
        while from_seq is not None:
            path = f"/v1/timelines/{timeline}/events?from_seq={from_seq}"
            status, data = self.send(step, "GET", path, headers, None, deadline, answer)
            self.check_status({"id": step["id"], "status": 200}, status, data)
            page = json.loads(data)
            events += tool.resolve(page, "/events")
            following = tool.resolve(page, "/next_from_seq")
            if following is not None and following <= from_seq:
                raise tool.RunFailed(f"{step['id']}: the pages do not advance")
            from_seq = following
        if not spec.get("erased"):
            self.events[(spec["resource"], spec["member"])] = events
            return
        self.erased = [
            (bytes.fromhex(event["payload_hex"]), event.get("payload")) for event in events
        ]
        self.search["payloads"] = len(self.erased)
        if not self.erased or not all(payload for payload, _ in self.erased):
            raise tool.RunFailed(f"{step['id']}: the Timeline holds no payload to erase")

    def check_export(self, step: dict) -> None:
        """A check of the export members that the steps before have read."""
        if step["check"] == "exported-names-plugin":
            self.check_plugin(step)
            return
        if step["check"] != "exported-holds-erased":
            raise tool.RunFailed(f"{step['id']}: unknown check")
        missing = sum(
            not any(payload in member for member in self.exported) for payload, _ in self.erased
        )
        if not self.erased or missing:
            raise tool.RunFailed(
                f"{step['id']}: no member of the export holds {missing} of the payloads"
            )

    def check_plugin(self, step: dict) -> None:
        """Every record that a Replay reads lists Plugins, the step's one among them."""
        versions = [
            tool.cbor_item(entry[2], maps=True)[0].get("plugin_versions")
            for member in self.exported
            for entry in tool.exp1_entries(member)
        ]
        if not versions or not all(step["plugin"] in (each or {}) for each in versions):
            raise tool.RunFailed(
                f"{step['id']}: the export's records do not all name the Plugin {step['plugin']!r}"
            )


def schema_versions(store: Path, events: list) -> dict:
    """The schema version of each served Event, from a copy of the stopped store."""
    found = {}
    with tool.database_copy(store) as database:
        for event in events:
            query = "SELECT schema_version FROM events WHERE event_id = ?"
            row = database.execute(query, (event["id"],)).fetchone()
            if row:
                found[event["id"]] = row[0]
    return found


def member_content(member: dict, events: list, versions: dict) -> dict:
    """What is compared of one Fork: its end and its recomputed Events per Tick."""
    content = {"condition": member["condition"]} if "condition" in member else {}
    for name in ("state", "recomputed_through_tick", "failure"):
        content[name] = tool.resolve(member, f"/{name}")
    rows = [
        {
            "event_type": event["event_type"],
            "schema_version": versions.get(event["id"]),
            "entity": event["entity"],
            "payload_hex": event["payload_hex"],
        }
        for event in events
    ]
    content["ticks"] = [rows[start : start + AREAS] for start in range(0, len(rows), AREAS)]
    return content


def served_content(requests: ListRun, versions: dict) -> dict:
    content = {}
    for name, document in requests.resources.items():
        members = document.get("forks", [document])
        content[name] = {
            "replay_claim": tool.resolve(document, "/replay_claim"),
            "members": [
                member_content(member, requests.events.get((name, index), []), versions)
                for index, member in enumerate(members)
            ],
        }
    return content


def difference(expected, found, where: str = "") -> str:
    """The first place where two documents differ."""
    if isinstance(expected, dict) and isinstance(found, dict) and set(expected) == set(found):
        pairs = [(key, expected[key], found[key]) for key in expected]
    elif isinstance(expected, list) and isinstance(found, list) and len(expected) == len(found):
        pairs = [(index, one, two) for index, (one, two) in enumerate(zip(expected, found))]
    else:
        return f"{where or '/'} is {json.dumps(found)[:300]}, not {json.dumps(expected)[:300]}"
    for key, one, two in pairs:
        if one != two:
            return difference(one, two, f"{where}/{key}")
    return ""


def verdicts(expected: dict, found: dict) -> dict:
    return {
        name: "VerifiedExact"
        if name in expected and name in found and expected[name] == found[name]
        else "Diverged"
        for name in sorted({*expected, *found})
    }


def run_list(
    host: tool.Host,
    plan: dict,
    row: int,
    prepared: Path,
    expected: dict,
    identity: dict,
) -> dict:
    """Restore, start, send one list, stop and judge it; every failure is recorded."""
    entry = {
        "status": "failed",
        "failure": None,
        "store_sha256": None,
        "copy_written": False,
        "verdicts": {},
        "observed": {},
        "answers": [],
    }
    try:
        tool.check_restore(host, prepared, True)
        tool.restore(host, prepared)
        entry["store_sha256"] = tool.tree_digest(host.store)
        if entry["store_sha256"] != tool.tree_digest(prepared):
            raise tool.RunFailed("the restored store differs from the prepared store")
        with tool.held(host):
            host.systemctl("start", tool.SERVICE)
            service = tool.Service(host, namespaced=tool.air_gapped(row))
            binary = tool.digest(host.proc / str(service.pid) / "exe")
            if identity["binary_sha256"] not in (None, binary):
                raise tool.RunFailed("the program changed between the lists")
            identity["binary_sha256"] = binary
            epf1 = identity["epf1_digests"][plan["rows"][str(row)]["epf1"]]
            requests = ListRun(plan, row, service, epf1)
            # The lists themselves, so that a failed list keeps what it got so far.
            entry["answers"] = requests.answers
            if requests.search is not None:
                entry["erased_search"] = requests.search
            service.await_health(requests.timeout, requests.interval)
            service.check()
            requests.run()
            service.check()
            tool.await_copy(host, prepared, requests.timeout)
            entry["copy_written"] = True
            tool.stop(host)
        events = [event for found in requests.events.values() for event in found]
        entry["observed"] = served_content(requests, schema_versions(host.store, events))
        entry["verdicts"] = verdicts(expected, entry["observed"])
        if "Diverged" in entry["verdicts"].values():
            raise tool.RunFailed(f"Diverged: {difference(expected, entry['observed'])}")
        entry["status"] = "passed"
    except Exception as error:  # every failure of a started list is recorded
        entry["failure"] = f"{type(error).__name__}: {error}"
        try:
            host.systemctl("stop", tool.SERVICE)
        except (OSError, subprocess.CalledProcessError) as stopped:
            entry["failure"] += f"; the service was not stopped: {stopped}"
    return entry


def remove_state(host: tool.Host, prepared: Path) -> None:
    """Remove the database, the resident key file and its copy that the lists wrote.

    The copy goes only if ``prepared`` notes its key file.
    """
    state = host.properties("ActiveState")["ActiveState"]
    if state not in ("inactive", "failed"):
        raise tool.RunFailed(f"{tool.SERVICE} is {state}")
    for copy in tool.trial_copies(host.place, prepared):
        copy.unlink()
    database = f"{tool.DATABASE}-"
    for entry in host.store.iterdir():
        if entry.name == tool.DATABASE or entry.name.startswith((database, tool.KEY_FILE)):
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry)
            else:
                entry.unlink()


def plans_of(mode: str) -> dict[str, tuple[dict, int]]:
    """Each list with its row for a host in `mode`."""
    plans = {}
    for name in LISTS:
        plan = tool.load(ROOT / DIRECTORY / f"{name}.json")
        row = next(
            int(row)
            for row in plan["rows"]
            if tool.air_gapped(int(row)) == (mode == "air-gapped")
        )
        plans[name] = (plan, row)
    return plans


def run(
    host: tool.Host,
    mode: str,
    prepared: Path,
    release_table: Path,
    records: Path,
    replace_store: bool,
    origin: str,
) -> dict:
    """Every list on this host. Refusals raise before anything changes."""
    if host.python < tool.MINIMUM_PYTHON:
        raise tool.Refused("Python 3.12 or newer is needed")
    plans = plans_of(mode)
    epf1_digests = {}
    try:
        for plan, row in plans.values():
            chosen = plan["rows"][str(row)]
            drop_ins = [ROOT / name for name in chosen["drop_ins"]]
            identity = tool.check_unit(host, row, drop_ins)
            epf1 = release_table / f"{chosen['epf1']}.epf1"
            if not epf1.is_file():
                raise tool.Refused(f"{release_table} holds no {epf1.name}")
            epf1_digests[chosen["epf1"]] = blake3(epf1.read_bytes()).hex()
        tool.check_restore(host, prepared, replace_store)
        tool.check_trial_state(host.run, host.principal, host.store)
        tool.check_only_prepared(host.store, prepared)
        tool.check_second_place(host, prepared)
    except tool.RunFailed as error:
        raise tool.Refused(str(error)) from error
    if not (prepared / tool.KEY_FILE).is_file():
        raise tool.Refused(f"{prepared} holds no {tool.KEY_FILE}")
    if Path(os.path.realpath(records)).is_relative_to(host.store):
        raise tool.Refused(f"the records directory must lie outside {host.store}")
    identity.update(
        host_sha256=host_identifier(host.machine_id),
        binary_sha256=None,
        suite=suite_digests(),
        epf1_digests=epf1_digests,
    )
    expected = tool.load(ROOT / EXPECTED)
    records.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc)
    record = {
        "format": RECORD_FORMAT,
        "run_id": uuid.uuid4().hex,
        "mode": mode,
        "origin": origin,
        "started_at": started.isoformat(),
        "status": "failed",
        "failure": "interrupted",
        "identity": identity,
        "lists": {},
    }
    target = records / f"parity-{mode}-{started:%Y%m%dT%H%M%S.%fZ}-{record['run_id']}.json"
    # Written before the lists too, so a killed program still leaves a failed record.
    tool.write_record(target, record)
    try:
        for name, (plan, row) in plans.items():
            record["lists"][name] = run_list(
                host, plan, row, prepared, expected.get(name, {}), identity
            )
            tool.write_record(target, record)
        failed = [name for name, entry in record["lists"].items() if entry["status"] != "passed"]
        record["failure"] = f"lists failed: {', '.join(failed)}" if failed else None
        record["status"] = "failed" if failed else "passed"
    finally:
        # A second signal must not cut the removal short.
        with tool.handling(signal.SIG_IGN, signal.SIGINT, *tool.STOP_SIGNALS):
            try:
                # An interrupted list leaves the service running.
                host.systemctl("stop", tool.SERVICE)
                remove_state(host, prepared)
            except Exception as error:  # a host that keeps the written state does not pass
                record["status"] = "failed"
                record["failure"] = (
                    "the database, the key file and its copy were not removed:"
                    f" {error}; {record['failure']}"
                )
            tool.write_record(target, record)
    return record


def wanted_values(step: dict, chosen: dict, epf1_digest: str) -> dict[str, list]:
    """Each field that a step checks, with the values that pass."""
    wanted = {pointer: [value] for pointer, value in step.get("expect", {}).items()}
    if "until" in step:
        wanted.setdefault(step["until"]["pointer"], step["until"]["terminal"])
    if step.get("epf1"):
        profile = ("epf1", "installed", chosen["variables"]["profile"], epf1_digest)
        wanted.update({pointer: [value] for pointer, value in zip(PROFILE, profile)})
    if "positive_class" in step:
        wanted[positive_pointer(step["positive_class"])] = [True]
    return wanted


def answer_problems(record: dict, name: str, entry: dict) -> list[str]:
    """Where the recorded answers of one list are not what the committed list expects."""
    mode = record["mode"]
    plan, row = plans_of(mode)[name]
    chosen = plan["rows"][str(row)]
    steps = http_steps(plan)
    answers = entry.get("answers") or []
    where = f"{mode}: the {name} list"
    if len(answers) != len(steps):
        return [f"{where} records {len(answers)} answers, not {len(steps)}"]
    names = counted(plan)
    counts: dict[str, object] = {}
    found = []
    # The requests from the erasure on, each of whose answers is searched.
    searched = members_searched = 0
    erasing = False
    for step, answer in zip(steps, answers):
        wrong = f"{where} answer of {step['id']} is not what the list expects"
        sent = (answer["step"], answer["method"], answer["path"])
        if sent != (step["id"], step.get("method", "GET"), path_of(step)):
            found.append(f"{wrong}: it is of another request")
            continue
        erasing = erasing or bool(step.get("erases"))
        status = step.get("status", 200)
        if "for_each_index" in step:
            members = answer["members"]
            count = counts.get(step["for_each_index"])
            if not members or len(members) != count:
                found.append(f"{wrong}: {len(members)} members, not {count}")
            passing = [(status, {})]
            if step.get("erased_member"):
                passing.append((403, {"/code": "deleted"}))
            for index, member in enumerate(members):
                if (member["status"], member["values"]) not in passing:
                    found.append(f"{wrong}: member {index}")
            if erasing:
                searched += len(members)
                members_searched += len(members)
            continue
        searched += erasing
        if answer["status"] != status:
            found.append(f"{wrong}: status {answer['status']}, not {status}")
            continue
        values = dict(answer["values"])
        for variable, pointer in step.get("capture", {}).items():
            if variable in names:
                count = values.pop(pointer, None)
                counts[variable] = count
                if not isinstance(count, int) or count < 1:
                    found.append(f"{wrong}: {pointer} is {count!r}")
        wanted = wanted_values(step, chosen, record["identity"]["epf1_digests"][chosen["epf1"]])
        for pointer in sorted({*wanted, *values}):
            if pointer not in values or values[pointer] not in wanted.get(pointer, []):
                found.append(f"{wrong}: {pointer} is {values.get(pointer, '(not recorded)')!r}")
    if any(step.get("erases") for step in steps):
        search = entry.get("erased_search") or {}
        if (
            search.get("found") is not False
            or not search.get("payloads")
            or search.get("members") != members_searched
            or search.get("answers", 0) < searched
        ):
            found.append(f"{where} records no complete search for the erased payloads")
    return found


def compared_answers(entry: dict) -> list:
    """What two hosts must agree on: statuses and checked values, without what a row or a
    busy host changes.
    """

    def outcome(answer: dict) -> list:
        values = answer.get("values", {})
        kept = {pointer: value for pointer, value in values.items() if pointer not in PER_ROW}
        return [answer.get("status"), kept]

    found = []
    for answer in entry.get("answers", []):
        members = answer.get("members")
        answered = outcome(answer) if members is None else [outcome(one) for one in members]
        found.append([answer.get("step"), answer.get("method"), answer.get("path"), answered])
    search = entry.get("erased_search") or {}
    return [*found, [search.get(name) for name in ("payloads", "members", "found")]]


def record_problems(record: dict, expected: dict) -> list[str]:
    """Why one host's record does not pass."""
    mode = record["mode"]
    found = []
    if record["status"] != "passed":
        found.append(f"{mode}: failed: {record['failure']}")
    if not record["identity"].get("host_sha256"):
        found.append(f"{mode}: the record holds no host identifier")
    if record["identity"]["suite"] != suite_digests():
        found.append(f"{mode}: the record is not of this tree's parity program")
    for name in LISTS:
        entry = record["lists"].get(name)
        if entry is None:
            found.append(f"{mode}: no record of the {name} list")
        elif entry["status"] != "passed":
            found.append(f"{mode}: the {name} list failed: {entry['failure']}")
        elif entry.get("copy_written") is not True:
            found.append(f"{mode}: the {name} list was run without a copy of the key file")
        else:
            if entry["observed"] != expected.get(name, {}):
                where = difference(expected.get(name, {}), entry["observed"])
                found.append(f"{mode}: the {name} list Diverged: {where}")
            found += answer_problems(record, name, entry)
    return found


def one_machine(local: dict, air_gapped: dict) -> bool:
    """Whether both records name the same machine."""
    one, two = (record["identity"].get("host_sha256") for record in (local, air_gapped))
    return bool(one) and one == two


def host_differences(local: dict, air_gapped: dict) -> list[str]:
    """Where the two hosts did not run the same, or were not answered the same."""
    programs = [record["identity"]["binary_sha256"] for record in (local, air_gapped)]
    found = [
        f"the hosts differ in {what}"
        for what, (one, two) in (
            ("the program", programs),
            ("the origin", (local["origin"], air_gapped["origin"])),
        )
        if one != two
    ]
    # CI runs both modes on its one runner; a release has two hosts.
    origins = {local["origin"], air_gapped["origin"]}
    if one_machine(local, air_gapped) and origins != {"ci"}:
        found.append("the two records are of one machine")
    replay = (
        local["identity"]["epf1_digests"]["replay-local"],
        air_gapped["identity"]["epf1_digests"]["replay-air-gapped"],
    )
    if replay[0] != replay[1]:
        found.append("the two replay-v1 EPF1 files are not the same bytes")
    for name in LISTS:
        entries = [record["lists"].get(name, {}) for record in (local, air_gapped)]
        for what, (one, two) in (
            ("", [entry.get("observed") for entry in entries]),
            ("the answers of ", [compared_answers(entry) for entry in entries]),
        ):
            if one != two:
                found.append(f"the hosts differ in {what}the {name} list: {difference(one, two)}")
    return found


def judge(records: list[dict]) -> list[str]:
    """Why the records of the two hosts do not pass together."""
    problems = []
    by_mode = {}
    for record in records:
        if record["format"] != RECORD_FORMAT or record["mode"] not in MODES:
            problems.append("unknown record format or mode")
        elif record["mode"] in by_mode:
            problems.append(f"two records of the {record['mode']} host")
        else:
            by_mode[record["mode"]] = record
    expected = tool.load(ROOT / EXPECTED)
    for mode in MODES:
        if mode in by_mode:
            problems += record_problems(by_mode[mode], expected)
        else:
            problems.append(f"no record of the {mode} host")
    if len(by_mode) == len(MODES):
        problems += host_differences(by_mode["local"], by_mode["air-gapped"])
    return problems


def parse_arguments(arguments: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("run", help="every list on this host, as root")
    one.add_argument("--mode", required=True, choices=MODES, help="the host's mode")
    one.add_argument("--prepared", type=Path, required=True, help="the prepared store")
    one.add_argument(
        "--release-table", type=Path, required=True, help="the release table input, for its EPF1s"
    )
    one.add_argument("--records", type=Path, required=True, help="where the record goes")
    one.add_argument(
        "--replace-store", action="store_true", help=f"allow replacing {tool.STORE_DIRECTORY}"
    )
    one.add_argument("--origin", required=True, choices=tool.ORIGINS, help="where this run is made")
    both = commands.add_parser("judge", help="judge the record of each host")
    both.add_argument("records", type=Path, nargs="+")
    return parser.parse_args(arguments)


def erasure_lines(record: dict) -> list[str]:
    """The erasure list's answers of one host, a line for each step."""
    mode = record["mode"]
    entry = record["lists"].get("erasure", {})
    lines = []
    for answer in entry.get("answers", []):
        said = "; ".join(
            f"{one.get('status')} {json.dumps(one.get('values'), sort_keys=True)}"
            f" retries {one.get('retries')}"
            for one in answer.get("members", [answer])
        )
        request = f"{answer.get('step')} {answer.get('method')} {answer.get('path')}"
        lines.append(f"{mode} erasure: {request}: {said}")
    search = json.dumps(entry.get("erased_search"), sort_keys=True)
    return [*lines, f"{mode} erasure: search for the erased payloads: {search}"]


def judge_files(paths: list[Path]) -> int:
    try:
        records = [tool.load(path) for path in paths]
        problems = judge(records)
        # Said before the verdict, so that it is never read without them.
        for record in records:
            print(
                f"{record['mode']}: origin {record['origin']}, run_id {record['run_id']},"
                f" started_at {record['started_at']}"
            )
        for record in records:
            print("\n".join(erasure_lines(record)))
    except (OSError, KeyError, TypeError, AttributeError, ValueError) as error:
        raise tool.RunFailed(f"not a record of this program: {error!r}") from error
    if problems:
        raise tool.RunFailed("\n".join(problems))
    if one_machine(*records):
        print("both records are of one machine, accepted for origin ci only: no host evidence")
    print(f"the two hosts pass; binary_sha256 {records[0]['identity']['binary_sha256']}")
    return 0


def main(arguments: list[str], host: tool.Host | None = None) -> int:
    options = parse_arguments(arguments)
    try:
        if options.command == "judge":
            return judge_files(options.records)
        with tool.handling(tool.interrupt, *tool.STOP_SIGNALS):
            record = run(
                host or tool.Host(),
                options.mode,
                options.prepared,
                options.release_table,
                options.records,
                options.replace_store,
                options.origin,
            )
        for name, entry in record["lists"].items():
            print(f"{name}: {entry['status']} {entry['failure'] or ''}".rstrip())
        print(f"{record['mode']}: {record['status']} {record['failure'] or ''}".rstrip())
        return 0 if record["status"] == "passed" else 1
    except tool.Refused as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    except tool.RunFailed as error:
        print(error, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
