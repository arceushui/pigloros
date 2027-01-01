"""The operations of the contract, and how one call is made safe.

Rules for requests other than GET (README "Idempotency"):
  * the request is written to the state directory before it is sent;
  * it is unsettled after no answer, a 500, 503 or 504, or a retryable problem;
  * while unsettled, a keyed one is sent only with the same key (and bytes), and
    one without a key is not sent again;
  * 200, 201 and 202 settle it, and so does a lasting 4xx if every send was refused;
  * once a 5xx or no answer left it open, no later error settles it.
After "unsupported-version" the same method, path and body are not sent again.
"""
import json
import re
import sys
import time
import urllib.parse
import uuid
from dataclasses import dataclass

from . import problems, shapes, transport
from .pending import same_body
from .errors import (ClientError, UsageError, safe_text, EXIT_BAD_ANSWER, EXIT_REFUSED,
                     EXIT_RETRY_LATER, EXIT_UNKNOWN, EXIT_UNREACHABLE, EXIT_UNSUPPORTED,
                     EXIT_UNFINISHED, EXIT_USAGE)

# submitAction receipts expire after seven days (action_idempotency_window).
# Stop a day early: after expiry the same request could commit a second time.
ACTION_RESEND_LIMIT = 6 * 24 * 3600
KEY_PATTERN = re.compile(r"[!-~]{1,128}\Z")
# A non-loopback listener serves only the public Ledger; everything else is unauthenticated.
PUBLIC_LISTENER = ("getHealth", "getLedger")
# These build or rebuild a whole export on the Gateway before they answer.
SLOW = ("createExport", "getExport", "getExportMember", "createReplay")
# What --all may collect in memory, counted in answer bytes.
MAX_COLLECTED_BYTES = 32 * 1048576
# 503 codes by which the contract says nothing was done ("Erasure"): (code, operation or any).
NOTHING_DONE = (("erasure-admissions-closed", "requestErasure"), ("erasure-repeat-required", None))


@dataclass(frozen=True)
class Op:
    method: str
    path: str
    schema: str | None
    ok: tuple = (200,)
    keyed: bool = False
    public: bool = False
    actor: bool = True
    media: str = "application/json"


P = "/v1/decision-previews/{preview_id}"
OPERATIONS = {
    "getHealth": Op("GET", "/health", "HealthOk", public=True, actor=False),
    "getLedger": Op("GET", "/v1/ledger", "LedgerView", public=True, actor=False),
    "createPrediction": Op("POST", "/v1/ledger/predictions", "PredictionCreated", (201,)),
    "createTimeline": Op("POST", "/v1/timelines", "TimelineCreated", (201,)),
    "listEvents": Op("GET", "/v1/timelines/{timeline_id}/events", "EventPage"),
    # The two action operations act as the body's entity_id and read no actor header.
    "submitAction": Op("POST", "/v1/timelines/{timeline_id}/actions", "EventView", (201, 200), keyed=True,
                       actor=False),
    "appendSignal": Op("POST", "/v1/timelines/{timeline_id}/signals", "EventView", (201,)),
    "ingestOwnTracksLocation": Op("POST", "/v1/bridges/owntracks", "OwnTracksAccepted", actor=False),
    "getSession": Op("GET", "/v1/session", "Session"),
    "getAuthoringContext": Op("GET", "/v1/authoring-context", "AuthoringContext"),
    "createScenarioRoom": Op("POST", "/v1/scenario-rooms", "ScenarioRoomRevision", (201, 200), keyed=True),
    "deriveScenarioRoomRevision": Op("POST", "/v1/scenario-rooms/{room_id}/revisions", "ScenarioRoomRevision", (201, 200), keyed=True),
    "getScenarioRoomRevision": Op("GET", "/v1/scenario-rooms/{room_id}/revisions/{revision}", "ScenarioRoomRevision"),
    "createPreference": Op("POST", "/v1/preferences", "PreferenceRevision", (201, 200), keyed=True),
    "getPreferenceRevision": Op("GET", "/v1/preferences/{preference_id}/revisions/{revision}", "PreferenceRevision"),
    "createOptionSpec": Op("POST", "/v1/option-specs", "OptionSpecRevision", (201, 200), keyed=True),
    "getOptionSpecRevision": Op("GET", "/v1/option-specs/{option_spec_id}/revisions/{revision}", "OptionSpecRevision"),
    "createDecisionPreview": Op("POST", "/v1/decision-previews", "AdmissionReceipt", (202,), keyed=True),
    "getDecisionPreview": Op("GET", P, "DecisionPreview"),
    "submitSimulatedAction": Op("POST", P + "/actions", "CommittedEventReceipt", (201, 200), keyed=True,
                                actor=False),
    "getPreviewEvidence": Op("GET", P + "/evidence", "PreviewEvidence"),
    "getProjection": Op("GET", "/v1/timelines/{timeline_id}/projection", "ProjectionView"),
    "createReplay": Op("POST", "/v1/replays", "AdmissionReceipt", (202,), keyed=True),
    "getReplay": Op("GET", "/v1/replays/{replay_id}", "Replay"),
    "createFork": Op("POST", P + "/forks", "AdmissionReceipt", (202,), keyed=True),
    "createEnsemble": Op("POST", P + "/ensembles", "AdmissionReceipt", (202,), keyed=True),
    "getFork": Op("GET", "/v1/forks/{fork_id}", "Fork"),
    "getEnsemble": Op("GET", "/v1/ensembles/{ensemble_id}", "Ensemble"),
    "getEnsembleResult": Op("GET", "/v1/ensembles/{ensemble_id}/result", "EnsembleResult"),
    "revokeConsent": Op("POST", "/v1/me/consent-revocations", "ConsentRevocation", (201, 200), keyed=True),
    "requestErasure": Op("POST", "/v1/me/erasures", "AdmissionReceipt", (202,), keyed=True),
    "getErasure": Op("GET", "/v1/me/erasures/{erasure_id}", "Erasure"),
    "createExport": Op("POST", "/v1/me/exports", "AdmissionReceipt", (202,), keyed=True),
    "getExport": Op("GET", "/v1/me/exports/{export_id}", "Export"),
    "getExportMember": Op("GET", "/v1/me/exports/{export_id}/members/{member_index}", None, media="application/cbor"),
}

# Operations the contract marks as draft, as {name: (method, path)}; none today.
# A command for one would use cli.not_served. To serve it, move it into OPERATIONS.
DRAFT_OPERATIONS = {}

# A Replay is named by the URL in its receipt; request_id is something else.
REPLAY_URL = re.compile(r"/v1/replays/([0-7][0-9A-HJKMNP-TV-Z]{25})\Z")


def replay_id(receipt):
    found = REPLAY_URL.match(receipt["operation_url"])
    return found[1] if found else None


class ProblemError(ClientError):
    reported = False  # set once its JSON has been printed
    retry_after = None

    def __init__(self, op, status, code, retryable, title, detail, instance, exit_code, note=""):
        self.op, self.status, self.code, self.retryable = op, status, code, retryable
        self.title, self.detail, self.instance = title, detail, instance
        self.meaning = problems.explain(code, status, retryable)
        self.note = note
        message = "%s refused (HTTP %d, %s): %s" % (op, status, safe_text(code or "no problem body", 64), self.meaning)
        if detail:
            message += " [server detail: %s]" % safe_text(detail, 200)
        if note:
            message += " " + note
        super().__init__(message, exit_code)

    def as_dict(self):
        return {"code": self.code, "status": self.status, "retryable": self.retryable,
                "title": self.title, "detail": self.detail, "instance": self.instance,
                "meaning": self.meaning, "note": self.note or None}


@dataclass
class Result:
    status: int
    data: object
    size: int = 0


def old_unknown(entry):
    """Whether a recorded request may have committed."""
    return not entry.get("answered")


class _Changed(Exception):
    """Two pages of one read describe different things."""


@dataclass
class _Answer:
    status: int = 0
    data: object = None
    problem: dict | None = None
    transport: str | None = None
    sent: bool = True
    bad: str | None = None
    version: bool = False
    retry_after: int | None = None
    size: int = 0


def _mode_name(mode):
    return {"local": "Local", "air-gapped": "Air-Gapped"}.get(mode, "unknown (%s)" % safe_text(mode, 64))


class Client:
    def __init__(self, target, actor, pending, log, secrets, timeout=10.0,
                 retries=3, max_wait=60.0, sleep=time.sleep):
        self.target, self.actor, self.pending, self.log = target, actor, pending, log
        self.secrets = secrets
        self.timeout, self.retries, self.max_wait, self.sleep = timeout, retries, max_wait, sleep
        self.mode = None
        self._mode_tried = False
        self.max_collected = MAX_COLLECTED_BYTES
        self.slow_timeout = 0  # least seconds for a SLOW operation
        self.hide_server_text = False  # set when a secret is too short to redact

    # ----- mode -------------------------------------------------------------
    def mode_label(self):
        """'Local' or 'Air-Gapped', asking the Session once if no answer said."""
        if self.mode is None and not self._mode_tried and self.actor:
            self._mode_tried = True
            saved, self.retries = self.retries, 0
            try:
                self.call("getSession")
            except ClientError:
                pass
            finally:
                self.retries = saved
        return self.mode or "unknown"

    def _observe(self, op, data):
        if not isinstance(data, dict):
            return
        profile = data.get("mode_profile")
        if isinstance(profile, dict) and isinstance(profile.get("mode"), str):
            mode = _mode_name(profile["mode"])
            if self.mode and mode != self.mode:
                print("warning: the Gateway's mode changed from %s to %s" % (self.mode, mode), file=sys.stderr)
            self.mode = mode
        # README "Client cache" rule 3: after an erasure, drop every copy.
        # An Export's generation is the store's redaction generation too.
        generation = data.get("generation" if op == "getExport" else "redaction_generation")
        erased = type(generation) is int and self.pending.rose(self.target.url, generation)
        if op == "getErasure":
            erased = erased or any(
                c.get("class") == "client-cache-signal" and c.get("positive", 0) > 0
                for c in data.get("acknowledgements", {}).get("classes", []))
        if erased:
            dropped = self.pending.drop_all()
            if dropped:
                print("erasure reported: dropped %d unsettled request(s). Any of them may have "
                      "committed, so repeating its command can do it twice." % dropped, file=sys.stderr)
        if type(generation) is int:
            self.pending.remember(self.target.url, generation)  # after the drop, in case of a crash

    # ----- calls ------------------------------------------------------------
    def require_loopback(self, name):
        if not self.target.loopback and name not in PUBLIC_LISTENER:
            raise UsageError("not sent: %s is only for a Gateway on this computer (localhost, 127.0.0.1 "
                             "or ::1). The API has no login, so nothing about you goes to another host." % name)

    def _path(self, op, params, query):
        values = {k: urllib.parse.quote(str(v), safe="") for k, v in params.items()}
        path = op.path.format(**values)
        query = [(k, v) for k, v in query.items() if v is not None]
        if query:
            path += "?" + urllib.parse.urlencode(query)
        return path

    def _refuse_unsupported(self, op, path, text):
        found = self.pending.refused_version(self.target.url, op.method, path, text)
        if found:
            raise ClientError("not sent: the Gateway has answered unsupported-version to this very request "
                              "(same method, address and body), so it is not sent again. "
                              + self._version_advice(found), EXIT_UNSUPPORTED)

    def _version_advice(self, found):
        return ("The client speaks v1 only: ask the operator which versions the Gateway serves, or send a "
                "different request. The client keeps a note, with none of your data in it, in %s; only if "
                "you delete that file will it send this request again." % safe_text(found, 300))

    def call(self, name, params=None, query=None, body=None, key=None, expect=None, auth=None,
             default_key=None):
        """key is the person's own choice; default_key gives way to an unsettled request's key."""
        op = OPERATIONS[name]
        self.require_loopback(name)
        path = self._path(op, params or {}, query or {})
        text = None
        if body is not None:
            text = json.dumps(body, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
            if len(text) > transport.MAX_JSON_BYTES:
                raise UsageError("the request is larger than 1 MiB")
        self._refuse_unsupported(op, path, text)
        entry, old = None, None
        if op.method != "GET":
            actor = self.actor or ""
            self.pending.refuse_doubtful()
            whose = actor if op.actor else None
            same = self.pending.find_same(self.target.url, whose, name, path, text)
            if not op.keyed:
                if same:
                    raise self._not_twice(same[0])
                key = "nokey-" + uuid.uuid4().hex  # names the record; it is never sent
            elif key is None:
                if same:
                    key = same[0]["key"]
                    print("this request is still unsettled: sending it again with its earlier "
                          "Idempotency-Key %s" % key, file=sys.stderr)
                else:
                    key = default_key or "cli-" + uuid.uuid4().hex
            if not KEY_PATTERN.match(key):
                raise UsageError("an Idempotency-Key is 1 to 128 visible ASCII characters")
            if same and key not in [e["key"] for e in same]:
                raise ClientError(
                    "not sent: this request is still unsettled under Idempotency-Key %s, and under a new "
                    "key it could be done twice. Run it without --key, or 'pending retry %s'; only "
                    "'pending drop %s' makes the client forget it."
                    % ((safe_text(same[0]["key"], 128),) * 3), EXIT_USAGE)
            old = self.pending.find_key(self.target.url, whose, key)
            if old:
                actor = old["actor"]
                if (old["op"], old["path"], same_body(old["body"])) == (name, path, same_body(text)):
                    text = old["body"]
                self._refuse_old_action(old)
            entry = self.pending.save(self.target.url, actor, key, name, path, text)
        return self._send(name, op, path, text, key if op.keyed else None, expect or {}, auth, entry,
                          old is not None and old_unknown(old), old is not None)

    def _not_twice(self, entry):
        key = safe_text(entry["key"], 128)
        answered = entry.get("answered")
        return ClientError(
            "not sent: this request is still unsettled (%s), and this operation has no Idempotency-Key, "
            "so sending it again could do it twice. Check whether it was done. 'pending drop %s' makes the "
            "client forget it; then you can send it again."
            % ("the Gateway refused it" if answered else "whether it was done is unknown", key),
            EXIT_RETRY_LATER if answered else EXIT_UNKNOWN)

    def _refuse_old_action(self, entry):
        if (entry["op"] == "submitAction" and not entry.get("answered")
                and time.time() - entry["created"] > ACTION_RESEND_LIMIT):
            raise ClientError(
                "this action was first sent more than six days ago. The Gateway forgets action "
                "keys after seven, so sending it again could commit it twice. Read the Timeline "
                "to see whether it committed, then use 'pending drop'.", EXIT_UNKNOWN)

    def resend(self, entry):
        """Send an unsettled request again exactly as it was recorded."""
        name = entry["op"]
        op = OPERATIONS.get(name)
        if op is None or op.method == "GET":
            raise UsageError("the recorded request names an unknown operation")
        if not op.keyed:
            raise self._not_twice(entry)
        self.require_loopback(name)
        if "check" not in entry:
            raise UsageError("this record cannot be verified (an earlier version wrote it, or it was "
                             "edited). Run the original command again: it reuses the key if the request "
                             "is the same.")
        template = re.sub(r"\\\{\w+\\\}", "[0-9A-Z]{26}", re.escape(op.path))
        if not re.fullmatch(template, entry["path"]):
            raise UsageError("the recorded request has an unexpected path")
        self._refuse_unsupported(op, entry["path"], entry["body"])
        self._refuse_old_action(entry)
        return self._send(name, op, entry["path"], entry["body"], entry["key"], {}, None, entry,
                          old_unknown(entry), True)

    def _headers(self, op, text, key, auth):
        headers = {"Accept": op.media + ", application/problem+json", "User-Agent": "pigloros-cli/1"}
        if op.actor and self.actor:
            headers["x-piglor-actor-entity"] = self.actor
        if text is not None:
            headers["Content-Type"] = "application/json"
        if key is not None:
            headers["Idempotency-Key"] = key
        if auth:
            headers["Authorization"] = auth
        return headers

    def _attempt(self, name, op, path, text, key, expect, auth, number):
        headers = self._headers(op, text, key, auth)
        body = None if text is None else text.encode("ascii")
        entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "operation": name,
                 "attempt": number,
                 "request": {"method": op.method, "path": transport.redact_path(path),
                             "headers": {k: ("[redacted]" if k == "Authorization" else v)
                                         for k, v in headers.items()},
                             "body": text if op.public else transport.body_size(body)}}
        limit = transport.MAX_MEMBER_BYTES if op.media == "application/cbor" else transport.MAX_JSON_BYTES
        answer = _Answer()
        raw = b""
        try:
            status, got, raw = transport.exchange(self.target, op.method, path, headers, body,
                                                  max(self.timeout, self.slow_timeout) if name in SLOW
                                                  else self.timeout, limit)
            answer.status, answer.size = status, len(raw)
            retry_after = got.get("retry-after", "")
            if re.fullmatch(r"[0-9]{1,9}", retry_after):
                answer.retry_after = int(retry_after)
            self._interpret(answer, op, got, raw, expect)
        except transport.TransportError as e:
            answer.transport, answer.sent = str(e), e.sent
        except transport.BadBody as e:
            answer.bad = str(e)
        entry["answer"] = {"status": answer.status or None, "bytes": len(raw)}
        if op.public and answer.status:
            entry["answer"]["body"] = raw.decode("utf-8", "replace")
        if answer.transport or answer.bad:
            entry["answer"]["error"] = answer.transport or answer.bad
        if answer.status in op.ok and not answer.bad and isinstance(answer.data, dict):
            # Only kind, id and revision of what the person made may be kept.
            made = {k: answer.data[k] for k in ("request_id", "id", "revision", "event_id", "seq")
                    if op.method == "POST" and k in answer.data}
            if op.path == "/v1/replays":
                made["replay_id"] = replay_id(answer.data)
            if made:
                entry["made"] = made
        self.log.write(entry)
        return answer

    def _interpret(self, answer, op, headers, raw, expect):
        status = answer.status
        media = headers.get("content-type", "").split(";")[0].strip().lower()
        if status in op.ok:
            if media != op.media:
                answer.bad = "the answer has the wrong content type"
                return
            if op.media == "application/cbor":
                answer.data = raw
                return
            data = transport.parse_json(raw)
            try:
                if op.schema == "Problem":
                    raise shapes.ShapeError("unexpected")
                answer.data = shapes.validate(op.schema, data)
                if op.path == "/v1/replays" and replay_id(answer.data) is None:
                    raise shapes.ShapeError("operation_url does not name a Replay")
                for member, wanted in expect.items():
                    if answer.data.get(member) != wanted:
                        raise shapes.ShapeError("the answer is about something else than asked (%s)" % member)
            except shapes.VersionError as e:
                answer.bad, answer.version = safe_text(e, 200), True
            except shapes.ShapeError as e:
                answer.bad = "the answer does not have the published shape: " + safe_text(e, 200)
        elif 400 <= status <= 599:
            answer.problem = {"code": None, "retryable": status in (429, 502, 503, 504),
                              "title": None, "detail": None, "instance": None}
            if media == "application/problem+json":
                try:
                    data = transport.parse_json(raw)
                except transport.BadBody:
                    return
                if (isinstance(data, dict) and isinstance(data.get("code"), str)
                        and re.fullmatch(r"[a-z0-9-]{1,64}", data["code"])
                        and isinstance(data.get("retryable"), bool)):
                    answer.problem = {"code": data["code"], "retryable": data["retryable"]}
                    for member, size in (("title", 200), ("detail", 500), ("instance", 300)):
                        value = data.get(member)
                        # Redact before cutting, or half a secret could survive.
                        answer.problem[member] = (self.secrets.redact(value)[:size]
                                                  if isinstance(value, str) and not self.hide_server_text
                                                  else None)
        else:
            answer.bad = "unexpected HTTP status %d (redirects are not followed)" % status

    def _mark(self, entry, answered):
        """If this fails the record stays as it was sent: outcome unknown."""
        try:
            self.pending.mark(entry, answered)
        except OSError as e:
            print("warning: cannot write to the state directory: %s" % e.strerror, file=sys.stderr)

    def _send(self, name, op, path, text, key, expect, auth, entry, unknown, held):
        """unknown: an earlier send may have committed. held: an earlier send left it unsettled."""
        number = 0
        if entry:
            self._mark(entry, False)  # from here until an answer, nobody knows
        while True:
            number += 1
            a = self._attempt(name, op, path, text, key, expect, auth, number)
            write = op.method == "POST"
            if a.transport:
                unknown = unknown or (write and a.sent)
                again = not write or op.keyed or not a.sent
            elif a.bad:
                unknown = unknown or write
                again = not a.version and not a.bad.startswith("the answer does not") and (not write or op.keyed)
            elif a.problem:
                p = a.problem
                nothing_done = a.status == 503 and any(
                    p["code"] == code and only in (None, name) for code, only in NOTHING_DONE)
                unknown = unknown or (write and a.status >= 500 and not nothing_done)
                held = held or p["retryable"] or a.status in (500, 503, 504)
                if p["code"] == "unsupported-version":
                    p["note_file"] = self._note_version(op, path, text)
                # A 500 is "retryable: false", yet the same key may be sent again.
                again = p["retryable"] or (op.keyed and a.status == 500)
                again = again and (not write or op.keyed)
                # An identical request cannot change which versions are supported.
                again = again and p["code"] != "unsupported-version"
            else:
                # The Gateway has answered: no local fault may now hide what it said.
                try:
                    if entry:
                        self.pending.drop(entry)
                    self._observe(name, a.data)
                except (ClientError, OSError) as e:
                    print("warning: %s succeeded, but the state directory could not be updated: %s"
                          % (name, safe_text(e, 300)), file=sys.stderr)
                return Result(a.status, a.data, a.size)

            if again and number <= self.retries:
                # --max-wait bounds what the server may ask for, and our own backoff.
                delay = a.retry_after
                if delay is None:
                    delay = min(0.5 * 2 ** (number - 1), 5.0, max(self.max_wait, 0))
                if delay <= self.max_wait:
                    print("%s: %s; trying the same request again in %ss (attempt %d)" % (
                        name, safe_text(a.transport or a.bad or a.problem["code"] or "HTTP %d" % a.status, 200),
                        delay, number + 1), file=sys.stderr)
                    refused_so_far = entry and held and not unknown
                    if refused_so_far:  # an interrupt while waiting must not turn it into "unknown"
                        self._mark(entry, True)
                    self.sleep(delay)
                    if refused_so_far:
                        self._mark(entry, False)
                    continue
            self._fail(name, op, a, entry, unknown, held)

    def _note_version(self, op, path, text):
        try:
            return self.pending.refuse_version(self.target.url, op.method, path, text)
        except (OSError, ClientError) as e:
            print("warning: cannot note in the state directory that this request must not be sent again "
                  "(%s). Do not repeat it." % safe_text(e, 300), file=sys.stderr)
            return None

    def _fail(self, name, op, a, entry, unknown, held):
        write = op.method == "POST"
        if a.problem:
            p = a.problem
            # A lasting 4xx settles only while every send was answered.
            unsupported = p["code"] == "unsupported-version"
            lasting = not p["retryable"] and a.status not in (500, 503, 504)
            # This answer may itself be the lasting one that ends an earlier, passing refusal.
            keep = entry and (unknown or (held and not lasting))
            if entry and not keep:
                self._forget(entry)
            elif keep and not unknown:
                self._mark(entry, True)
            note = "Retry after %d seconds." % a.retry_after if a.retry_after is not None else ""
            if unsupported and p.get("note_file"):
                note = "This request will not be sent again. " + self._version_advice(p["note_file"])
            if keep and (unsupported or not unknown):
                note = (note + " " + self._kept_note(op, entry, unsupported, unknown)).strip()
            if write and unknown:
                code = EXIT_UNKNOWN
                if not unsupported:
                    note = (note + " " + self._unknown_note(op, entry)).strip()
            elif p["code"] == "unsupported-version":
                code = EXIT_UNSUPPORTED
            elif p["retryable"]:
                code = EXIT_RETRY_LATER
            else:
                code = EXIT_REFUSED
            error = ProblemError(name, a.status, p["code"], p["retryable"], p["title"], p["detail"],
                                 p["instance"], code, note)
            error.retry_after = a.retry_after
            raise error
        note = ""
        if write and unknown:
            note = " " + self._unknown_note(op, entry)
        elif entry and held:
            self._mark(entry, True)  # nothing left this time; an earlier refusal still stands
            note = " " + self._kept_note(op, entry, False, False)
        elif entry:
            self._forget(entry)  # nothing was ever sent
        if a.version:
            raise ClientError("%s: %s.%s" % (name, a.bad, note), EXIT_UNSUPPORTED)
        if a.bad:
            raise ClientError("%s: unacceptable answer: %s.%s" % (name, a.bad, note), EXIT_BAD_ANSWER)
        code = EXIT_UNKNOWN if write and unknown else EXIT_UNREACHABLE
        raise ClientError("%s: %s.%s" % (name, a.transport, note), code)

    def _forget(self, entry):
        """Drop a settled record; failing to must not replace the outcome being reported."""
        try:
            self.pending.drop(entry)
        except ClientError as e:
            print("warning: %s" % e, file=sys.stderr)

    def _kept_note(self, op, entry, unsupported, unknown):
        key = entry["key"]
        if unsupported:
            return ("%sThe request stays recorded as unsettled; 'pending drop %s' forgets that record."
                    % ("Whether an earlier send was committed is unknown. " if unknown else "", key))
        if op.keyed:
            return ("The request is kept as unsettled: run the same command again, or 'pending retry %s', to "
                    "send it with the same Idempotency-Key. 'pending drop %s' forgets it." % (key, key))
        return ("The request is kept as unsettled, and as this operation has no Idempotency-Key the client "
                "will not send it again. Check whether it was done; 'pending drop %s' forgets it." % key)

    def _unknown_note(self, op, entry):
        if entry and op.keyed:
            return ("Whether it was committed is unknown. Run the same command again, or 'pending retry %s': "
                    "the same key and body are sent, so it cannot commit twice. It stays recorded until a "
                    "200, 201 or 202 answers it or you 'pending drop' it." % entry["key"])
        return ("Whether it was committed is unknown, and this operation has no Idempotency-Key, so the "
                "client will not send it again. Check whether it was done; 'pending drop %s' forgets it."
                % entry["key"])

    # ----- paging -----------------------------------------------------------
    def events(self, timeline_id, from_seq=0, limit=None, max_pages=10000):
        """Yield pages from from_seq until the Timeline is exhausted.

        Pages are followed by next_from_seq, which (unlike a cursor) cannot go stale.
        Stops after max_collected bytes: the last page's next_from_seq is then not null.
        """
        size = 0
        for _ in range(max_pages):
            result = self.call("listEvents", {"timeline_id": timeline_id},
                               {"from_seq": from_seq, "limit": limit})
            page, size = result.data, size + result.size
            last = from_seq - 1
            for event in page["events"]:
                if event["seq"] <= last:
                    raise ClientError("listEvents: Events are out of Timeline order", EXIT_BAD_ANSWER)
                last = event["seq"]
            yield page
            following = page["next_from_seq"]
            if following is None:
                return
            if following <= max(last, from_seq):
                raise ClientError("listEvents: paging does not advance", EXIT_BAD_ANSWER)
            from_seq = following
            if size >= self.max_collected:
                return
        raise ClientError("listEvents: more pages than any Timeline can hold", EXIT_BAD_ANSWER)

    def projection(self, timeline_id, at_seq=None, limit=None, cursor=None, follow=True):
        """All entries of one Projection Cut; withheld pointers are renumbered."""
        entries, withheld, seen, first, size = [], [], set(), None, 0
        while True:
            result = self.call("getProjection", {"timeline_id": timeline_id},
                               {"at_seq": at_seq, "limit": limit, "cursor": cursor},
                               expect={"timeline_id": timeline_id})
            page, size = result.data, size + result.size
            if first is None:
                first = page
            elif page["at_seq"] != first["at_seq"]:
                raise ClientError("getProjection: the cut changed between pages", EXIT_BAD_ANSWER)
            elif page["provenance"] != first["provenance"]:
                print("warning: the Projection's provenance changed between pages", file=sys.stderr)
            withheld += _renumber(page["availability"]["withheld"], "entries", len(entries))
            entries += page["entries"]
            cursor = page["next_cursor"]
            if cursor is None or not follow:
                break
            if cursor in seen or not page["entries"]:
                raise ClientError("getProjection: paging does not advance", EXIT_BAD_ANSWER)
            seen.add(cursor)
            at_seq = first["at_seq"]
            if size >= self.max_collected:
                break
        return dict(first, entries=entries, next_cursor=cursor,
                    availability=_availability(first, withheld))

    def _collected(self, name, size):
        if size >= self.max_collected:
            raise ClientError("%s: more than %d bytes of pages; read one page at a time with the cursor "
                              "options" % (name, self.max_collected), EXIT_UNFINISHED)

    def export(self, export_id, cursor=None, follow=True):
        """One export with every member page; a stale cursor or a change restarts the read."""
        for restart in range(3):
            try:
                return self._export_once(export_id, cursor, follow)
            except ProblemError as e:
                if e.code != "append-conflict" or not follow or restart == 2:
                    raise
            except _Changed:
                pass
            print("the export changed: reading it again from the first page", file=sys.stderr)
            cursor = None
        raise ClientError("getExport: the export kept changing between pages", EXIT_RETRY_LATER)

    def _export_once(self, export_id, cursor, follow):
        members, withheld, first, last, size = [], [], None, -1, 0
        same = ("generation", "repro_manifest", "manifest_signature", "provenance", "state", "replay_claim",
                "member_count")
        while True:
            result = self.call("getExport", {"export_id": export_id}, {"cursor": cursor},
                               expect={"id": export_id})
            page, size = result.data, size + result.size
            first = first or page
            # next_export_id may appear at any time; the rest of the volume's place may not move.
            place = [{k: v for k, v in (p.get("series") or {}).items() if k != "next_export_id"}
                     for p in (page, first)]
            if any(page.get(k) != first.get(k) for k in same) or place[0] != place[1]:
                raise _Changed
            for member in page["members"]:
                if member["index"] <= last:
                    raise ClientError("getExport: paging does not advance", EXIT_BAD_ANSWER)
                last = member["index"]
            withheld += _renumber(page["availability"]["withheld"], "members", len(members))
            members += page["members"]
            cursor = page["next_cursor"]
            if cursor is None or not follow:
                break
            if not page["members"]:
                raise ClientError("getExport: paging does not advance", EXIT_BAD_ANSWER)
            self._collected("getExport", size)
        return dict(first, members=members, next_cursor=cursor,
                    availability=_availability(first, withheld))

    def evidence(self, preview_id, ensemble_id=None, cursor=None, knowledge_cursor=None, follow=False):
        """Preview evidence. Its two lists page separately; a change restarts the read."""
        for restart in range(3):
            try:
                data = self._evidence_once(preview_id, ensemble_id, cursor, knowledge_cursor, follow)
                if data is not None:
                    return data
            except ProblemError as e:
                if e.code not in ("append-conflict", "mixed-fork-generation") or not follow or restart == 2:
                    raise
            print("the evidence changed while it was read: starting again from the first page", file=sys.stderr)
            cursor = knowledge_cursor = None
        raise ClientError("getPreviewEvidence: the evidence kept changing between pages", EXIT_RETRY_LATER)

    def _evidence_once(self, preview_id, ensemble_id, cursor, knowledge_cursor, follow):
        lists = {"reactions": ["next_cursor", cursor, []], "knowledge": ["knowledge_next_cursor", knowledge_cursor, []]}
        # Each list has its own cursors, so each remembers its own.
        open_lists, first, withheld, size = set(lists), None, [], 0
        seen = {name: set() for name in lists}
        while True:
            result = self.call("getPreviewEvidence", {"preview_id": preview_id},
                               {"ensemble_id": ensemble_id, "cursor": lists["reactions"][1],
                                "knowledge_cursor": lists["knowledge"][1]},
                               expect={"id": preview_id, "preview_id": preview_id, "ensemble_id": ensemble_id})
            page, size = result.data, size + result.size
            if first is None:
                first = page
            elif (page["provenance"], page["claims"]) != (first["provenance"], first["claims"]):
                return None
            withheld += [w for w in page["availability"]["withheld"] if w not in withheld]
            # A finished list has no cursor, so the server repeats its first page: ignore it.
            for name in sorted(open_lists):
                member, _, items = lists[name]
                items += page[name]
                following = page[member]
                if following is None:
                    open_lists.discard(name)
                elif follow:
                    if following in seen[name] or not page[name]:
                        raise ClientError("getPreviewEvidence: paging does not advance", EXIT_BAD_ANSWER)
                    seen[name].add(following)
                lists[name][1] = following
            if not follow or not open_lists:
                break
            self._collected("getPreviewEvidence", size)
        result = dict(first, availability=_availability(first, withheld))
        for name, (member, following, items) in lists.items():
            result[name], result[member] = items, following
        return result

    def wait(self, name, params, states, timeout, expect):
        """Poll a resource until its state is one of `states` or time runs out."""
        deadline, delay = time.monotonic() + timeout, 0.2
        while True:
            data = self.call(name, params, expect=expect).data
            if data["state"] in states or time.monotonic() >= deadline:
                return data
            self.sleep(delay)
            delay = min(delay * 2, 3.0)


def _renumber(withheld, member, offset):
    out = []
    for w in withheld:
        match = re.match(r"/%s/([0-9]{1,9})(/.*)?\Z" % member, w["member"])
        if match:
            w = dict(w, member="/%s/%d%s" % (member, int(match[1]) + offset, match[2] or ""))
        out.append(w)
    return out


def _availability(first, withheld):
    state = first["availability"]["state"]
    if withheld and state == "available":
        state = "partial"
    return {"state": state, "withheld": withheld}
