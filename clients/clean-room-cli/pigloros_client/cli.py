"""Command line: parsing, input files, secrets and the commands."""
import argparse
import base64
import math
import os
import re
import sys

from . import compare as comparing
from . import export, golden, rules, shapes, transport
from .api import Client, OPERATIONS, ProblemError, replay_id
from .errors import (ClientError, UsageError, safe_text, EXIT_OK, EXIT_INTERNAL, EXIT_UNFINISHED)
from .pending import Pending, gateway
from .report import Output, exit_for, ADVERSARIAL_LABEL

DEFAULT_URL = "http://127.0.0.1:8080"
ERASURE_WARNING = "Erasure destroys your data on the Gateway and cannot be undone."


class Parser(argparse.ArgumentParser):
    """argparse, but never echoing a typed value: it could be a secret typed by mistake."""

    def __init__(self, *args, **kwargs):
        kwargs["allow_abbrev"] = False
        super().__init__(*args, **kwargs)

    def error(self, message):
        message = re.sub(r"(invalid [\w-]+ value|invalid choice): ('(\\.|[^'])*'|\"[^\"]*\"|\S+)", r"\1", message)
        message = re.sub(r"(ignored explicit argument) .*", r"\1", message)
        self.print_usage(sys.stderr)
        self.exit(2, "error: %s\n" % safe_text(message, 600))


# ----- argument types --------------------------------------------------------
def ulid(text):
    if not re.fullmatch(r"[0-7][0-9A-HJKMNP-TV-Z]{25}", text):
        raise ValueError
    return text


def seq(text):
    if not re.fullmatch(r"[0-9]{1,16}", text) or int(text) > 2 ** 53 - 1:
        raise ValueError
    return int(text)


def positive(text):
    value = seq(text)
    if value < 1:
        raise ValueError
    return value


def within(low, high):
    def number(text):
        if not re.fullmatch(r"[0-9]{1,16}", text) or not low <= int(text) <= high:
            raise argparse.ArgumentTypeError("the contract takes a whole number from %d to %d" % (low, high))
        return int(text)
    return number


def cursor(schema):
    def text_of(text):
        if not shapes.matches(shapes.SCHEMAS[schema], text):
            raise argparse.ArgumentTypeError("not a cursor: pass the one from an earlier answer, unchanged")
        return text
    return text_of


def digest(text):
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise ValueError
    return text


def revision_ref(text):
    """ID:REVISION:DIGEST"""
    ident, revision, digest = text.split(":")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError
    return {"id": ulid(ident), "revision": positive(revision), "digest": digest}


def parent_ref(text):
    """ID:REVISION"""
    ident, revision = text.split(":")
    return {"id": ulid(ident), "revision": positive(revision)}


def weight(text):
    """DIMENSION=MICRO"""
    name, value = text.split("=")
    return {"dimension": name, "weight_micro": int(value)}


def intervention(text):
    """FIELD=VALUE_MICRO@TICK"""
    name, rest = text.split("=")
    value, tick = rest.split("@")
    return {"field": name, "value_micro": int(value), "effective_tick": seq(tick)}


def finite(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError
    return value


def seconds(text):
    value = finite(text)
    if value < 0:
        raise ValueError
    return value


# ----- input -----------------------------------------------------------------
class Context:
    def __init__(self, client, out):
        self.client, self.out = client, out


def read_input(path, limit, what):
    """Read a file or ('-') standard input. Errors never repeat the path."""
    try:
        if path == "-":
            data = sys.stdin.buffer.read(limit + 1)
        else:
            with open(path, "rb") as handle:
                data = handle.read(limit + 1)
    except OSError:
        raise UsageError("cannot read the %s file" % what) from None
    if len(data) > limit:
        raise UsageError("the %s file is too large" % what)
    return data


def read_credential(path):
    line = read_input(path, 4096, "credential").decode("ascii", "replace").strip()
    if not re.fullmatch(r"[!-~]{8,4096}", line):
        raise UsageError("the credential must be one line of at least 8 visible ASCII characters")
    return line


def read_body(context, path, schema):
    try:
        body = transport.parse_json(read_input(path, transport.MAX_JSON_BYTES, "request"))
    except transport.BadBody as e:
        raise UsageError("request file: %s" % e) from None
    return check_request(schema, body)


def check_request(schema, body):
    """Catch mistakes before sending. Unsupported versions fail closed here too.

    A member this client does not know may be one a later contract added, so it is
    sent as written, with a warning; the Gateway rejects it if it does not take it.
    """
    try:
        shapes.check(shapes.SCHEMAS[schema], body, "request")
    except shapes.VersionError as e:
        raise ClientError(safe_text(e), 7) from None
    except shapes.ShapeError as e:
        raise UsageError(safe_text(e)) from None
    rules.check(schema, body)
    unknown = shapes.unknown_members(schema, body)
    if unknown:
        print("warning: this client does not know these request members; sent as written: %s"
              % safe_text(", ".join(unknown[:5])), file=sys.stderr)
    return body


def need_actor(context):
    if not context.client.actor:
        raise UsageError("name the acting entity with --actor or PIGLOROS_ACTOR")
    return context.client.actor


# ----- commands --------------------------------------------------------------
def get(context, name, params, simulated=False, expect=None, notes=(), **kwargs):
    result = context.client.call(name, params, expect=expect, **kwargs)
    context.out.emit(name, result.data, simulated=simulated, notes=notes, status=result.status)
    return exit_for(result.data)


def post(context, args, name, body, params=None, simulated=False, notes=()):
    result = context.client.call(name, params, body=body, key=getattr(args, "key", None))
    notes = list(notes)
    if result.status == 202:
        notes.append("Admitted, not committed: poll the resource for the outcome.")
    extra = {}
    if name == "createReplay":
        extra["replay_id"] = replay_id(result.data)
        notes.append("Read the outcome with: replay get %s --wait" % extra["replay_id"])
    context.out.emit(name, result.data, simulated=simulated, notes=notes, status=result.status, **extra)
    return EXIT_OK


def cmd_health(c, a):
    return get(c, "getHealth", {})


def cmd_ledger(c, a):
    return get(c, "getLedger", {})


def cmd_predict(c, a):
    return post(c, a, "createPrediction", read_body(c, a.file, "NewPrediction"))


def cmd_timeline_create(c, a):
    return post(c, a, "createTimeline", check_request("CreateTimelineRequest", {"name": a.name}))


def cmd_action(c, a):
    body = read_body(c, a.file, "ActionRequest")
    c.client.actor = c.client.actor or body["entity_id"]  # to read the mode
    return post(c, a, "submitAction", body,
                {"timeline_id": a.timeline}, simulated=True)


def cmd_signal(c, a):
    if a.entity and c.client.actor and a.entity != c.client.actor:
        raise UsageError("not sent: a Society Signal's entity_id must be the acting entity; leave --entity out "
                         "or make it the same as --actor")
    body = {"entity_id": a.entity or need_actor(c), "dimension": a.dimension, "value": a.value}
    return post(c, a, "appendSignal", check_request("SignalRequest", body),
                {"timeline_id": a.timeline}, simulated=True)


def cmd_owntracks(c, a):
    credential = read_credential(a.credential_file)
    handle, colon, secret = credential.partition(":")
    if not colon or not handle or not secret:
        raise UsageError("the credential file must hold handle:secret")
    c.client.require_loopback("ingestOwnTracksLocation")
    c.client.hide_server_text = len(secret) < 8  # it could echo a secret too short to redact
    header = transport.basic_header(handle, secret)
    for value in (credential, secret, header.split()[1]):
        c.client.secrets.add(value)
    body = {"_type": "location", "lat": a.lat, "lon": a.lon, "tst": a.tst}
    result = c.client.call("ingestOwnTracksLocation", body=check_request("OwnTracksLocation", body), auth=header)
    c.out.emit("ingestOwnTracksLocation", result.data, status=result.status)
    return EXIT_OK


def cmd_events(c, a):
    client, tid = c.client, a.timeline
    if a.cursor and a.from_seq is not None:
        raise UsageError("--cursor and --from-seq exclude each other")
    start = a.from_seq or 0
    if a.cursor:
        page = client.call("listEvents", {"timeline_id": tid}, {"cursor": a.cursor, "limit": a.limit}).data
        pages = [page]
        if a.all and page["next_from_seq"] is not None:
            pages += client.events(tid, page["next_from_seq"], a.limit)
    elif a.all:
        pages = client.events(tid, start, a.limit)
    else:
        pages = [client.call("listEvents", {"timeline_id": tid}, {"from_seq": start, "limit": a.limit}).data]
    events, last = [], None
    for page in pages:
        events += page["events"]
        last = page
    notes = []
    if last["next_from_seq"] is not None:
        notes.append("INCOMPLETE: more Events follow; continue with --from-seq %d or use --all"
                     % last["next_from_seq"])
    c.out.emit("listEvents", dict(last, events=events), simulated=True, notes=notes)
    return EXIT_UNFINISHED if a.all and notes else EXIT_OK  # --all stopped at the size limit


def cmd_projection(c, a):
    data = c.client.projection(a.timeline, a.at_seq, a.limit, a.cursor, follow=a.all)
    notes = []
    if data["next_cursor"] is not None:
        notes.append("INCOMPLETE: more entries follow; use --cursor or --all")
    c.out.emit("getProjection", data, simulated=True, notes=notes)
    return EXIT_UNFINISHED if a.all and notes else EXIT_OK


def cmd_session(c, a):
    return get(c, "getSession", {})


def cmd_context(c, a):
    return get(c, "getAuthoringContext", {})


def descriptor_body(c, a):
    try:
        body = transport.parse_json(read_input(a.file, transport.MAX_JSON_BYTES, "request"))
    except transport.BadBody as e:
        raise UsageError("request file: %s" % e) from None
    if isinstance(body, dict) and "descriptor" not in body:
        body = {"descriptor": body}
    return body


def cmd_room_create(c, a):
    return post(c, a, "createScenarioRoom", check_request("CreateScenarioRoomRequest", descriptor_body(c, a)))


def cmd_room_derive(c, a):
    body = descriptor_body(c, a)
    if isinstance(body, dict):
        body = dict(body, parent_revision=a.parent_revision)
    return post(c, a, "deriveScenarioRoomRevision",
                check_request("DeriveScenarioRoomRevisionRequest", body), {"room_id": a.room_id})


def cmd_room_get(c, a):
    return get(c, "getScenarioRoomRevision", {"room_id": a.id, "revision": a.revision},
               expect={"id": a.id, "revision": a.revision})


def revision_body(c, a, schema, member, inline):
    if a.file:
        if inline or a.parent:
            raise UsageError("--file excludes the other content options")
        return read_body(c, a.file, schema)
    if not inline:
        raise UsageError("give --file or the content options")
    body = {"schema_version": 1, member: inline}
    if a.parent:
        body["parent"] = a.parent
    return check_request(schema, body)


def cmd_preference_create(c, a):
    return post(c, a, "createPreference",
                revision_body(c, a, "CreatePreferenceRequest", "weights", a.weight))


def cmd_preference_get(c, a):
    return get(c, "getPreferenceRevision", {"preference_id": a.id, "revision": a.revision},
               expect={"id": a.id, "revision": a.revision})


def cmd_option_create(c, a):
    return post(c, a, "createOptionSpec", read_body(c, a.file, "CreateOptionSpecRequest"))


def cmd_option_get(c, a):
    return get(c, "getOptionSpecRevision", {"option_spec_id": a.id, "revision": a.revision},
               expect={"id": a.id, "revision": a.revision})


def cmd_preview_create(c, a):
    body = {"schema_version": 1, "scenario_room": a.room, "preference": a.preference,
            "option_spec": a.option_spec, "profile_id": a.profile}
    return post(c, a, "createDecisionPreview", check_request("CreateDecisionPreviewRequest", body), simulated=True)


def poll(c, a, name, params, ident, states):
    if not a.wait:
        return get(c, name, params, simulated=True, expect={"id": ident})
    data = c.client.wait(name, params, states, a.wait_timeout, {"id": ident})
    done = data["state"] in states
    c.out.emit(name, data, simulated=True,
               notes=[] if done else ["Stopped waiting: not finished. Read it again later."])
    return exit_for(data) if done else EXIT_UNFINISHED


def cmd_preview_get(c, a):
    return poll(c, a, "getDecisionPreview", {"preview_id": a.id}, a.id, ("committed", "failed", "degraded"))


def cmd_simulate(c, a):
    actor = need_actor(c)
    body = {"entity_id": actor, "event_type": "world.action.v1", "capability": "world.action.v1.submit",
            "observed_seq": a.observed_seq,
            "payload": {"actor_entity_id": actor, "body_entity_id": a.body_entity, "action_kind": a.kind,
                        "params": a.params, "action_scope": 0, "catalogue_version": a.catalogue_version,
                        "tick": a.tick}}
    return post(c, a, "submitSimulatedAction", check_request("SimulatedActionRequest", body),
                {"preview_id": a.preview}, simulated=True)


def cmd_fork_create(c, a):
    if a.file:
        body = read_body(c, a.file, "CreateForkRequest")
    else:
        if None in (a.timeline, a.seq, a.horizon, a.profile, a.label, a.target) or not a.set:
            raise UsageError("give --file, or all of --timeline --seq --horizon --profile --label --target --set")
        ordered, per_tick = [], {}
        for item in sorted(a.set, key=lambda i: i["effective_tick"]):
            ordinal = per_tick.get(item["effective_tick"], 0)
            per_tick[item["effective_tick"]] = ordinal + 1
            ordered.append(dict(item, ordinal=ordinal, target_entity_id=a.target, operation="set"))
        body = check_request("CreateForkRequest", {
            "parent_cut": {"timeline_id": a.timeline, "seq": a.seq}, "horizon_ticks": a.horizon,
            "profile_id": a.profile, "label": a.label, "interventions": ordered})
    return post(c, a, "createFork", body, {"preview_id": a.preview}, simulated=True)


FINISHED = ("complete", "incomplete", "failed", "degraded")


def cmd_replay_create(c, a):
    flags = (a.export, a.timeline, a.manifest_digest)
    if a.file:
        if any(flags):
            raise UsageError("--file excludes --export, --timeline and --manifest-digest")
        body = read_body(c, a.file, "CreateReplayRequest")
    else:
        if None in flags:
            raise UsageError("give --file, or all of --export --timeline --manifest-digest")
        body = check_request("CreateReplayRequest", {
            "export_id": a.export, "expected_manifest_digest": a.manifest_digest, "timeline_id": a.timeline,
            "reproducibility_class": a.reproducibility_class, "profile_id": a.profile,
            "minimum_replay_claim": a.minimum_claim})
    return post(c, a, "createReplay", body, simulated=True)


def cmd_replay_get(c, a):
    return poll(c, a, "getReplay", {"replay_id": a.id}, a.id, ("complete", "failed", "degraded"))


def cmd_fork_get(c, a):
    return poll(c, a, "getFork", {"fork_id": a.id}, a.id, FINISHED)


def cmd_ensemble_create(c, a):
    body = read_body(c, a.file, "CreateEnsembleRequest")
    notes = ["%s: %s" % (safe_text(x["label"], 128), ADVERSARIAL_LABEL)
             for x in body["conditions"] if x["condition"] == "adversarial"]
    return post(c, a, "createEnsemble", body, {"preview_id": a.preview}, simulated=True, notes=notes)


def cmd_ensemble_get(c, a):
    return poll(c, a, "getEnsemble", {"ensemble_id": a.id}, a.id, FINISHED)


def cmd_ensemble_result(c, a):
    return get(c, "getEnsembleResult", {"ensemble_id": a.id}, simulated=True, expect={"id": a.id},
               notes=["Conditions marked 'adversarial' are stress cases, not forecasts."])


def cmd_compare(c, a):
    data = comparing.compare(c.client, a.ordinary, a.adversarial)
    c.out.emit("compareForks", data, simulated=True,
               notes=["Fork %s is the %s." % (a.adversarial, ADVERSARIAL_LABEL),
                      "Calibration: unavailable. No score exists."])
    return EXIT_OK


def not_served(c, a):
    c.out.emit(a.draft, None, simulated=True, served=False, message="not served yet")
    print("%s: not served yet" % a.draft, file=sys.stderr)
    return EXIT_OK


def cmd_evidence(c, a):
    if (a.cursor or a.knowledge_cursor) and not a.ensemble:
        raise UsageError("evidence cursors need --ensemble")
    data = c.client.evidence(a.id, a.ensemble, a.cursor, a.knowledge_cursor, follow=a.all)
    notes = []
    for member, flag in (("next_cursor", "--cursor"), ("knowledge_next_cursor", "--knowledge-cursor")):
        if data[member] is not None:
            notes.append("INCOMPLETE: more follows; use %s with data.%s, or --all" % (flag, member))
    c.out.emit("getPreviewEvidence", data, simulated=True, notes=notes)
    return EXIT_OK


def cmd_export_save(c, a):
    export.check_directory(a.dir, a.series)
    report = (export.save_series if a.series else export.save)(c.client, a.id, a.dir)
    c.out.emit("saveExport", report, simulated=True, notes=export.notes(report))
    whole = report["complete"] if a.series else report["whole_series"] and not report["missing"]
    return EXIT_OK if whole else EXIT_UNFINISHED


def cmd_export_create(c, a):
    if not a.acknowledge_external_copies:
        raise UsageError("copies you receive cannot be recalled; confirm with --acknowledge-external-copies")
    include = a.include
    if not include and a.continue_from:
        include = export.read(c.client, a.continue_from)["include"]  # a series keeps one include
    body = {"schema_version": 1, "include": include or list(export.DEFAULT_INCLUDE),
            "external_copy_acknowledged": True}
    if a.continue_from:
        body["continue_from"] = a.continue_from
    return post(c, a, "createExport", check_request("CreateExportRequest", body))


def cmd_export_get(c, a):
    data = c.client.export(a.id, a.cursor, follow=a.all)
    notes = []
    if data["next_cursor"] is not None:
        notes.append("INCOMPLETE: more members follow; use --cursor or --all")
    c.out.emit("getExport", data, notes=notes)
    return exit_for(data)


def cmd_export_member(c, a):
    result = c.client.call("getExportMember", {"export_id": a.id, "member_index": a.index})
    c.out.emit("getExportMember",
               {"export_id": a.id, "member_index": a.index, "media_type": "application/cbor",
                "byte_size": len(result.data), "content_base64": base64.b64encode(result.data).decode("ascii")},
               simulated=True, status=result.status,
               notes=["The client did not verify the digest and saved nothing. A copy you save "
                      "cannot be recalled."])
    return EXIT_OK


def cmd_revoke(c, a):
    return post(c, a, "revokeConsent", {"consent_ref": a.consent_ref},
                notes=["Revocation stops future protected work and deletes nothing."])


def cmd_erase(c, a):
    if not a.impact_acknowledged:
        raise UsageError(ERASURE_WARNING + " Confirm with --impact-acknowledged.")
    body = {"scope": a.scope, "impact_acknowledged": True}
    return post(c, a, "requestErasure", check_request("ErasureRequest", body), notes=[ERASURE_WARNING])


def cmd_erasure_status(c, a):
    return get(c, "getErasure", {"erasure_id": a.id}, expect={"id": a.id})


def cmd_pending_list(c, a):
    good, bad = c.client.pending.scan()

    def row(e):
        op = OPERATIONS.get(e["op"])
        return {"key": e["key"], "operation": e["op"], "path": e["path"], "actor": e["actor"],
                "gateway": e["base"], "first_sent": e["created"],
                "idempotency_key": bool(op and op.keyed),
                "outcome": "refused for now" if e.get("answered") else "unknown"}

    rows = [row(e) for e in good]
    rows += [dict(row(e) if e else {}, file=name, damaged=wrong) for name, e, wrong in bad]
    c.out.emit("pendingRequests", rows)
    return EXIT_OK


def find_pending(c, key):
    for entry in c.client.pending.entries():
        if entry["key"] == key and gateway(entry["base"]) == gateway(c.client.target.url) and (
                not c.client.actor or entry["actor"] == c.client.actor):
            return entry
    raise UsageError("no unsettled request with that key for this Gateway and actor")


def cmd_pending_retry(c, a):
    entry = find_pending(c, a.pending_key)
    c.client.actor = entry["actor"] or None
    result = c.client.resend(entry)
    extra = {"replay_id": replay_id(result.data)} if entry["op"] == "createReplay" else {}
    c.out.emit(entry["op"], result.data, status=result.status,
               simulated=entry["path"].startswith("/v1/decision-previews")
               or entry["op"] in ("submitAction", "createReplay"), **extra)
    return EXIT_OK


def cmd_pending_drop(c, a):
    # A damaged record is named by its file, or by its key if that can still be read.
    damaged = [name for name, e, _ in c.client.pending.scan()[1]
               if a.pending_key == name or (e and e["key"] == a.pending_key and e["base"] == c.client.target.url)]
    for name in damaged:
        c.client.pending.remove(name)
    if not damaged:
        c.client.pending.drop(find_pending(c, a.pending_key))
    c.out.emit("pendingDrop", {"key": a.pending_key},
               notes=["Forgotten. If it was committed, repeating the command would commit it again."])
    return EXIT_OK


# ----- parser ----------------------------------------------------------------
def build_parser():
    common = Parser(add_help=False, argument_default=argparse.SUPPRESS)
    g = common.add_argument_group("connection")
    g.add_argument("--url", help="Gateway address (env PIGLOROS_URL, default %s)" % DEFAULT_URL)
    g.add_argument("--actor", type=ulid, help="acting entity ULID (env PIGLOROS_ACTOR)")
    g.add_argument("--log", metavar="FILE", help="append a log of requests and answers")
    g.add_argument("--state-dir", help="where unsettled requests are recorded")
    g.add_argument("--timeout", type=finite, help="seconds per exchange (default 10)")
    g.add_argument("--retries", type=seq, help="automatic retries (default 3)")
    g.add_argument("--max-wait", type=finite, help="longest Retry-After to sit out (default 60)")

    root = Parser(prog="pigloros.py", parents=[common],
                  description="Client for the PiglorOS Gateway v1. Decisions, actions and Forks are simulated.")
    groups = root.add_subparsers(dest="group", required=True, metavar="GROUP")

    def group(name, text):
        p = groups.add_parser(name, help=text, parents=[common])
        return p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def command(sub, name, func, text, keyed=False, parents=()):
        p = sub.add_parser(name, help=text, description=text, parents=[common, *parents])
        p.set_defaults(func=func)
        if keyed:
            p.add_argument("--key", help="Idempotency-Key (default: generated and remembered)")
        return p.add_argument

    def waiting(add):
        add("--wait", action="store_true", help="poll until it is finished")
        add("--wait-timeout", type=seconds, default=60.0)

    s = group("host", "health")
    command(s, "health", cmd_health, "is the Gateway up")
    s = group("ledger", "public Prediction Ledger")
    command(s, "show", cmd_ledger, "read the ledger")
    command(s, "predict", cmd_predict, "add a prediction")("--file", required=True)

    s = group("session", "who you are and what you may do")
    command(s, "show", cmd_session, "your Session, grants and consents")
    command(s, "context", cmd_context, "governance record, Plugins and World bodies")

    s = group("room", "Scenario Rooms")
    command(s, "create", cmd_room_create, "create a room", keyed=True)("--file", required=True, help="descriptor JSON or -")
    add = command(s, "derive", cmd_room_derive, "derive the next revision", keyed=True)
    add("room_id", type=ulid)
    add("--parent-revision", type=positive, required=True)
    add("--file", required=True)
    add = command(s, "get", cmd_room_get, "read a revision")
    add("id", type=ulid)
    add("revision", type=positive)

    for name, create, read, text in (("preference", cmd_preference_create, cmd_preference_get, "Preferences"),
                                     ("option-spec", cmd_option_create, cmd_option_get, "OptionSpecs")):
        s = group(name, text)
        add = command(s, "create", create, "create a revision", keyed=True)
        if name == "preference":
            add("--file")
            add("--weight", action="append", type=weight, metavar="DIMENSION=MICRO")
            add("--parent", type=parent_ref, metavar="ID:REVISION")
        else:
            add("--file", required=True)
        add = command(s, "get", read, "read a revision")
        add("id", type=ulid)
        add("revision", type=positive)

    s = group("preview", "Decision Previews (simulated)")
    add = command(s, "create", cmd_preview_create, "ask for a preview", keyed=True)
    for flag in ("--room", "--preference", "--option-spec"):
        add(flag, type=revision_ref, required=True, metavar="ID:REV:DIGEST")
    add("--profile", required=True, help="for example deterministic-local-v1 (not replay-v1)")
    add = command(s, "get", cmd_preview_get, "read a preview")
    add("id", type=ulid)
    waiting(add)
    add = command(s, "evidence", cmd_evidence, "why a preview, and with --ensemble its Forks")
    add("id", type=ulid)
    add("--ensemble", type=ulid)
    add("--cursor", type=cursor("PageCursor"))
    add("--knowledge-cursor", type=cursor("PageCursor"))
    add("--all", action="store_true", help="follow both lists to the end")

    s = group("action", "simulated actions")
    add = command(s, "simulate", cmd_simulate, "submit a preview's simulated action", keyed=True)
    add("--preview", type=ulid, required=True)
    add("--body-entity", type=ulid, required=True)
    add("--kind", choices=["impulse", "target_velocity"], required=True)
    add("--params", nargs=2, type=finite, required=True, metavar=("X", "Z"))
    add("--observed-seq", type=seq, required=True, help="0 before the first action")
    add("--tick", type=seq, default=1)
    add("--catalogue-version", type=seq, default=1)
    add = command(s, "timeline", cmd_action, "submit an action to a Timeline", keyed=True)
    add("timeline", type=ulid)
    add("--file", required=True)

    s = group("timeline", "Timelines, Events and Projections")
    command(s, "create", cmd_timeline_create, "create a Timeline")("--name", required=True, help="the contract requires it")
    add = command(s, "events", cmd_events, "list Events")
    add("timeline", type=ulid)
    add("--from-seq", type=seq)
    add("--limit", type=within(1, 100), help="1 to 100 a page")
    add("--cursor", type=cursor("EventCursor"))
    add("--all", action="store_true", help="follow every page")
    add = command(s, "projection", cmd_projection, "World Projection at a cut")
    add("timeline", type=ulid)
    add("--at-seq", type=seq)
    add("--limit", type=within(1, 100), help="1 to 100 a page")
    add("--cursor", type=cursor("PageCursor"))
    add("--all", action="store_true")
    add = command(s, "signal", cmd_signal, "append a Society Signal")
    add("timeline", type=ulid)
    add("--entity", type=ulid)
    add("--dimension", required=True, choices=["trust", "opinion", "culture", "economy", "polarization"])
    add("--value", type=finite, required=True)

    s = group("owntracks", "OwnTracks bridge")
    add = command(s, "send", cmd_owntracks, "send one location")
    add("--credential-file", required=True, metavar="FILE|-", help="one line handle:secret")
    add("--lat", type=finite, required=True)
    add("--lon", type=finite, required=True)
    add("--tst", type=seq, required=True)

    s = group("fork", "counterfactual Forks (simulated)")
    add = command(s, "create", cmd_fork_create, "request a Fork", keyed=True)
    add("--preview", type=ulid, required=True)
    add("--file")
    add("--timeline", type=ulid)
    add("--seq", type=positive)
    add("--horizon", type=positive)
    add("--profile", help="a deterministic profile")
    add("--label", help="at most 128 bytes")
    add("--target", type=ulid)
    add("--set", action="append", type=intervention, metavar="FIELD=VALUE_MICRO@TICK")
    add = command(s, "get", cmd_fork_get, "read a Fork")
    add("id", type=ulid)
    waiting(add)

    s = group("ensemble", "ensembles (simulated)")
    add = command(s, "create", cmd_ensemble_create, "request an ensemble", keyed=True)
    add("--preview", type=ulid, required=True)
    add("--file", required=True)
    add = command(s, "get", cmd_ensemble_get, "read an ensemble")
    add("id", type=ulid)
    waiting(add)
    command(s, "result", cmd_ensemble_result, "compare its conditions")("id", type=ulid)

    s = group("compare", "compare results (simulated)")
    add = command(s, "forks", cmd_compare, "two complete Forks, Tick by Tick")
    add("--ordinary", type=ulid, required=True)
    add("--adversarial", type=ulid, required=True)

    s = group("replay", "Replays of an exported Timeline (simulated)")
    add = command(s, "create", cmd_replay_create, "request a Replay", keyed=True)
    add("--file", help="a CreateReplayRequest, or -")
    add("--export", type=ulid)
    add("--timeline", type=ulid, help="one of your Timelines that the export holds")
    add("--manifest-digest", type=digest, help="repro_manifest.digest from 'export get'")
    accepted = shapes.SCHEMAS["CreateReplayRequest"]["properties"]["minimum_replay_claim"]["enum"]
    add("--minimum-claim", default="exact", choices=accepted, help="the weakest claim you accept (default exact)")
    add("--class", dest="reproducibility_class", default="recorded-replay",
        choices=["recorded-replay", "profile-recomputation", "cross-profile-conformance"],
        help="only recorded-replay is served")
    add("--profile", default="replay-v1", help="only replay-v1 is served")
    add = command(s, "get", cmd_replay_get, "read a Replay")
    add("id", type=ulid)
    waiting(add)

    s = group("export", "export of your own data (it does not hold all of it)")
    add = command(s, "create", cmd_export_create, "request an export", keyed=True)
    add("--include", action="append", choices=["events", "revisions", "ensemble"],
        help="a class to export, repeatable; without it all three, which is still "
             "not all your data (see README.md)")
    add("--acknowledge-external-copies", action="store_true")
    add("--continue-from", type=ulid, metavar="EXPORT", help="make the next volume after this one")
    add = command(s, "get", cmd_export_get, "status and member list")
    add("id", type=ulid)
    add("--cursor", type=cursor("PageCursor"))
    add("--all", action="store_true")
    add = command(s, "member", cmd_export_member, "one member's bytes, as base64 in the JSON")
    add("id", type=ulid)
    add("index", type=within(0, 1023))

    add = command(s, "save", cmd_export_save, "write every member to files")
    add("id", type=ulid)
    add("--dir", required=True, help="new or empty directory")
    add("--series", action="store_true",
        help="save every volume, making those not made yet; run again to go on")

    s = group("consent", "consent")
    command(s, "revoke", cmd_revoke, "revoke a consent", keyed=True)("consent_ref", type=ulid)

    s = group("erasure", "erasure of your data")
    add = command(s, "request", cmd_erase, ERASURE_WARNING, keyed=True)
    add("--scope", required=True, choices=["private-subject-data", "consented-shared-data", "public-record",
                                           "aggregate", "structural-audit-metadata"],
        help="only private-subject-data and consented-shared-data can be erased")
    add("--impact-acknowledged", action="store_true")
    command(s, "status", cmd_erasure_status, "how far an erasure is")("id", type=ulid)

    s = group("pending", "requests whose outcome is unsettled")
    command(s, "list", cmd_pending_list, "list them")
    command(s, "retry", cmd_pending_retry, "send one again, same key and body")("pending_key")
    command(s, "drop", cmd_pending_drop, "forget one")("pending_key")

    golden.add_parser(groups, common, seconds)
    return root


def default_state_dir():
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "pigloros-client")


def run(argv, secrets):
    parser = build_parser()
    args, extra = parser.parse_known_args(argv)
    if extra:
        names = sorted({safe_text(x.split("=")[0], 40) for x in extra if x.startswith("--")})
        parser.error("unrecognized arguments %s (values are not shown)" % " ".join(names))

    def option(name, default):
        return getattr(args, name, default)

    target = transport.Target(option("url", None) or os.environ.get("PIGLOROS_URL") or DEFAULT_URL)
    actor = option("actor", None) or os.environ.get("PIGLOROS_ACTOR") or None
    if actor:
        try:
            ulid(actor)
        except ValueError:
            raise UsageError("PIGLOROS_ACTOR is not a ULID") from None
    timeout, retries = option("timeout", 10.0), option("retries", 3)
    if not 0 < timeout <= 600 or retries > 20:
        raise UsageError("--timeout must be 0-600 seconds and --retries at most 20")
    client = Client(target, actor, Pending(option("state_dir", None) or default_state_dir()),
                    transport.Log(option("log", None), secrets), secrets,
                    timeout=timeout, retries=retries, max_wait=option("max_wait", 60.0))
    if option("timeout", None) is None:
        client.slow_timeout = 60.0
    client.log.check()
    client.pending.check()
    context = Context(client, Output(client, secrets, sys.stdout))
    try:
        return args.func(context, args)
    except ProblemError as e:
        if not e.reported:
            context.out.emit(e.op, None, ok=False, problem=e.as_dict())
        raise


def main(argv=None):
    secrets = transport.Secrets()
    try:
        return run(sys.argv[1:] if argv is None else argv, secrets)
    except ClientError as e:
        print("error: " + secrets.redact(str(e)), file=sys.stderr)
        return e.exit_code
    except KeyboardInterrupt:
        print("interrupted. A request already sent is kept in 'pending list'.", file=sys.stderr)
        return 130
    except Exception as e:  # never a traceback: it could show request data
        print("internal client error: %s" % type(e).__name__, file=sys.stderr)
        return EXIT_INTERNAL
