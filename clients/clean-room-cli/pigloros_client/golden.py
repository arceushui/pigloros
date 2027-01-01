"""golden-path: the contract's "From start to finish", one JSON line per step.

Keys and the society entity are derived from --run-id, so running the same
run again sends the same requests and cannot commit anything twice.
"""
import hashlib
import re
import secrets
import sys

from . import compare as comparing
from . import export as exporting
from .api import ProblemError
from .errors import ClientError, UsageError, safe_text, EXIT_OK, EXIT_REFUSED, EXIT_RETRY_LATER, EXIT_UNKNOWN, EXIT_UNFINISHED
from .report import ADVERSARIAL_LABEL

PLUGINS = ("gateway-world-actions", "society-area-a", "society-area-b", "society-area-c")
HORIZON = 3
# How a step that did not succeed is listed in the summary.
FAILED_STATUS = {EXIT_REFUSED: "refused", EXIT_RETRY_LATER: "refused-for-now", EXIT_UNKNOWN: "outcome-unknown"}


def society_id(run_id):
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    digest = hashlib.sha256(("society:" + run_id).encode("utf-8")).digest()
    return "0" + "".join(alphabet[b % 32] for b in digest[:25])


def add_parser(groups, common, seconds):
    p = groups.add_parser("golden-path", parents=[common],
                          help="run the whole walkthrough, from session to erasure",
                          description="Runs the whole walkthrough. It exports the classes events, "
                                      "revisions and ensemble, then ENDS BY ERASING your private data "
                                      "on the Gateway, including data made before this run. An export "
                                      "does not hold all your data (for instance no Scenario Room "
                                      "Timelines or Decision Previews; see README.md), so erasing can "
                                      "destroy data you have no copy of.")
    p.add_argument("--acknowledge-erasure", action="store_true")
    p.add_argument("--acknowledge-external-copies", action="store_true")
    p.add_argument("--consent", help="consent reference from the operator")
    p.add_argument("--world-body")
    p.add_argument("--run-id", help="repeat an interrupted run")
    p.add_argument("--wait-timeout", type=seconds, default=60.0)
    p.add_argument("--save-export", metavar="DIR",
                   help="write the export to this new or empty directory, your only chance to keep a copy "
                        "of what an export holds")
    p.set_defaults(func=run)


class Run:
    def __init__(self, context, args):
        self.client, self.out, self.args = context.client, context.out, args
        self.steps = []
        self.current = None  # (step, operation, simulated) not yet in the summary

    def key(self, step):
        return "gp-%s-%s" % (self.args.run_id, step)

    def done(self, step, operation, data, status="done", simulated=False, notes=(), made=None):
        self.out.emit(operation, data, simulated=simulated, notes=notes, compact=True, step=step)
        self.record(step, status, made)

    def at(self, step, operation, simulated=False):
        """Name the step being attempted, so that a failure is reported as that step."""
        self.current = (step, operation, simulated)

    def failed(self, error):
        """One line and one summary row for the step that did not finish."""
        if self.current is None:
            return
        step, operation, simulated = self.current
        if isinstance(error, ProblemError):
            operation, details = error.op, {"problem": error.as_dict()}
        elif isinstance(error, ClientError):
            details = {"error": safe_text(error, 600)}
        else:
            details = {"error": "stopped by %s" % type(error).__name__}
        self.out.emit(operation, None, simulated=simulated, compact=True, step=step, ok=False, **details)
        self.record(step, FAILED_STATUS.get(getattr(error, "exit_code", None), "failed"))

    def record(self, step, status, made=None):
        self.current = None
        row = {"step": step, "status": status}
        if made:
            row["id"] = made
        self.steps.append(row)

    def post(self, step, name, body, params=None, simulated=False, notes=()):
        self.at(step, name, simulated)
        data = exporting.patient(self.client, lambda: self.client.call(
            name, params, body=body, default_key=self.key(step))).data if name == "createExport" else \
            self.client.call(name, params, body=body, default_key=self.key(step)).data
        self.done(step, name, data, simulated=simulated, notes=notes,
                  made=data.get("request_id") or data.get("id") or data.get("event_id"))
        return data

    def stop(self, message):
        raise ClientError("golden path stopped: " + message, EXIT_UNFINISHED)

    # ----- the walkthrough ----------------------------------------------------
    def walk(self):
        client, args = self.client, self.args
        actor = client.actor

        self.at("session", "getSession")
        session = client.call("getSession").data
        self.done("session", "getSession", session)
        self.at("authoring-context", "getAuthoringContext")
        context = client.call("getAuthoringContext").data
        self.done("authoring-context", "getAuthoringContext", context)
        # Checks on what was just read: a failure here is not a request for a room.
        self.at("mode-check", "getSession")
        mode = session["mode_profile"]["mode"]
        if mode not in ("local", "air-gapped"):
            self.stop("unknown execution mode, so no profile can be chosen")
        profile = "deterministic-%s-v1" % mode
        self.at("consent", "getSession")
        self.check_not_revoked(session)
        consent = args.consent or self.only_consent(session)

        self.at("host-check", "getAuthoringContext")
        plugins = [{"plugin_id": p["plugin_id"], "version": p["version"]}
                   for p in context["admitted_plugins"] if p["plugin_id"] in PLUGINS]
        if sorted(p["plugin_id"] for p in plugins) != sorted(PLUGINS):
            self.stop("the host does not offer the four Plugins a Fork needs")
        if not context["governance_record_id"]:
            self.stop("the host has no governance record")
        bodies = context["world_bodies"]
        body_entity = args.world_body or (bodies[0] if bodies else None)
        if body_entity not in bodies:
            self.stop("no recorded World body to act on")

        society = society_id(args.run_id)
        room = self.post("room", "createScenarioRoom", {"descriptor": {
            "schema_version": 1, "tick_duration_ms": 100, "max_ticks": 600, "scheduler_seed": "04" * 32,
            "scheduler_policy": 0, "intervention_policy": 1, "plugins": plugins, "rules": [],
            "participants": [{"entity_id": actor, "kind": "persona"}, {"entity_id": society, "kind": "society"}],
            "initial_conditions": [], "governance_ref": context["governance_record_id"],
            "privacy_export_ref": consent}})
        preference = self.post("preference", "createPreference", {"schema_version": 1, "weights": [
            {"dimension": "nature", "weight_micro": 800000}, {"dimension": "cost", "weight_micro": -400000}]})
        options = self.post("option-spec", "createOptionSpec", {"schema_version": 1, "options": [
            {"key": "coast", "label": "Move to the coast", "tags": ["nature", "quiet"]},
            {"key": "city", "label": "Stay in the city", "tags": ["cost", "culture"]}]})

        def ref(r, digest):
            return {"id": r["id"], "revision": r["revision"], "digest": digest}

        receipt = self.post("preview", "createDecisionPreview", {
            "schema_version": 1, "scenario_room": ref(room, room["provenance"]["digest"]),
            "preference": ref(preference, preference["digest"]), "option_spec": ref(options, options["digest"]),
            "profile_id": profile}, simulated=True)
        preview_id = receipt["request_id"]
        self.at("preview-result", "getDecisionPreview", True)
        preview = client.wait("getDecisionPreview", {"preview_id": preview_id},
                              ("committed", "failed", "degraded"), args.wait_timeout, {"id": preview_id})
        self.done("preview-result", "getDecisionPreview", preview, simulated=True,
                  status="done" if preview["state"] == "committed" else "failed")
        if preview["state"] != "committed":
            self.stop("the preview is %s" % preview["state"])

        def action(version, observed):
            return {"entity_id": actor, "event_type": "world.action.v1", "capability": "world.action.v1.submit",
                    "observed_seq": observed,
                    "payload": {"actor_entity_id": actor, "body_entity_id": body_entity, "action_kind": "impulse",
                                "params": [0.5, 0.25], "action_scope": 0, "catalogue_version": version, "tick": 1}}

        params = {"preview_id": preview_id}
        committed = self.post("action", "submitSimulatedAction", action(1, 0), params, simulated=True)
        timeline, cut = committed["timeline_id"], committed["seq"]
        # The first action is one Tick (cut Tick 1), so the Forks' Ticks start at 2.
        self.at("action-receipt", "submitSimulatedAction", True)
        if cut != 1:
            self.stop("the first action's receipt says seq %d, not 1, so the Forks' Ticks are not known" % cut)
        self.refused_action(params, action(2, cut))

        self.forks(preview_id, timeline, cut, society, profile)
        self.export_revoke_erase(consent)

    def check_not_revoked(self, session):
        states = {c["consent_ref"]: c["state"] for c in session["consents"]}
        revoked = states.get(self.args.consent) == "revoked" if self.args.consent else (
            "revoked" in states.values() and "granted" not in states.values())
        if revoked:
            self.stop("the consent is already revoked. If this run revoked it, the export was done; "
                      "finish with: erasure request --scope private-subject-data --impact-acknowledged "
                      "--key %s" % self.key("erasure"))

    def only_consent(self, session):
        usable = [c["consent_ref"] for c in session["consents"]
                  if c["state"] == "granted" and c["export_permitted"]]
        if len(usable) != 1:
            self.stop("name the consent with --consent (the Session does not say which of %d fits)" % len(usable))
        return usable[0]

    def refused_action(self, params, body):
        """A deliberately unknown catalogue: the approver must refuse it."""
        self.at("refused-action", "submitSimulatedAction", True)
        try:
            self.client.call("submitSimulatedAction", params, body=body, default_key=self.key("refused-action"))
        except ProblemError as e:
            if e.code != "approval-rejected":
                raise
            if e.exit_code != EXIT_REFUSED:
                # An earlier send got no answer, so this one proves nothing about it.
                self.out.emit("submitSimulatedAction", None, simulated=True, compact=True, step="refused-action",
                              ok=False, problem=e.as_dict(),
                              notes=["Refused now, but whether the first send committed is unknown."])
                self.record("refused-action", "outcome-unknown")
                return
            self.out.emit("submitSimulatedAction", None, simulated=True, compact=True, step="refused-action",
                          ok=False, problem=e.as_dict(),
                          notes=["Refused as intended: catalogue_version 2 does not exist. No action was committed."])
            self.record("refused-action", "refused-as-intended")
            return
        self.stop("the action that had to be refused was accepted")

    def forks(self, preview_id, timeline, cut, society, profile):
        conditions = [("ordinary-fork", "Ordinary", 250000, []),
                      ("adversarial-fork", "ADVERSARIAL stress case", -750000, [ADVERSARIAL_LABEL])]
        ids = []
        for step, label, value, notes in conditions:
            body = {"parent_cut": {"timeline_id": timeline, "seq": cut}, "horizon_ticks": HORIZON,
                    "profile_id": profile, "label": label,
                    "interventions": [{"ordinal": 0, "effective_tick": 2, "target_entity_id": society,
                                       "field": "signal_a", "operation": "set", "value_micro": value}]}
            try:
                receipt = self.post(step, "createFork", body, {"preview_id": preview_id},
                                    simulated=True, notes=notes)
            except ProblemError as e:
                if e.exit_code != EXIT_REFUSED:
                    raise  # not a plain refusal: the outcome is open
                self.out.emit("createFork", None, simulated=True, compact=True, step=step, ok=False,
                              problem=e.as_dict(), notes=notes + [
                                  "The Fork was refused: see the problem (incompatible-profile usually means "
                                  "the Gateway is not set up to run Forks). "
                                  "Skipping the Forks and finishing; the walkthrough counts as failed."])
                self.record(step, "refused")
                break
            fork_id = receipt["request_id"]
            self.at(step + "-result", "getFork", True)
            fork = self.client.wait("getFork", {"fork_id": fork_id}, ("complete", "incomplete", "failed", "degraded"),
                                    self.args.wait_timeout, {"id": fork_id})
            complete = fork["state"] == "complete"
            self.done(step + "-result", "getFork", fork, simulated=True, notes=notes,
                      status="done" if complete else fork["state"], made=fork_id)
            if fork["state"] in ("admitted", "forking"):
                self.stop("the Fork has not finished; run again with the same --run-id before erasing anything")
            if complete:
                ids.append(fork_id)
        if len(ids) != 2:
            tried = {s["step"] for s in self.steps}
            for step, *_ in conditions:
                if step not in tried:
                    self.record(step, "skipped")
            self.record("comparison", "skipped")
            return
        self.at("comparison", "compareForks", True)
        data = comparing.compare(self.client, *ids)
        self.done("comparison", "compareForks", data, simulated=True,
                  notes=["The second Fork is the " + ADVERSARIAL_LABEL])

    def read_members(self, export, prefix):
        export_id = export["id"]
        for member in export["members"]:
            step = "%smember-%d" % (prefix, member["index"])
            if member["state"] == "evidence-missing":
                self.record(step, "unavailable")
                continue
            self.at(step, "getExportMember", True)
            data = exporting.patient(self.client, lambda: self.client.call(
                "getExportMember", {"export_id": export_id, "member_index": member["index"]})).data
            self.done(step, "getExportMember", {"member_index": member["index"], "byte_size": len(data)},
                      simulated=True)

    def export_status(self, step, export_id):
        self.at(step, "getExport")
        export = exporting.read(self.client, export_id)
        usable = export["state"] in ("exported", "degraded")
        self.done(step, "getExport", export, made=export_id, status="done" if usable else export["state"])
        if not usable:
            self.stop("the export is %s" % export["state"])
        return export

    def export_all(self):
        """Every volume, before anything is revoked or erased."""
        client, directory = self.client, self.args.save_export
        receipt = self.post("export", "createExport", {
            "schema_version": 1, "include": list(exporting.DEFAULT_INCLUDE),
            "external_copy_acknowledged": True})
        export = self.export_status("export-status", receipt["request_id"])
        if directory:
            self.at("export-save", "saveExport", True)
            if exporting.series_of(export)["more"]:
                report = exporting.save_series(client, export["id"], directory)
                whole = report["complete"]
            else:
                report = exporting.save(client, export["id"], directory)
                whole = not report["missing"]
            self.done("export-save", "saveExport", report, simulated=True, notes=exporting.notes(report),
                      status="done" if whole else "incomplete", made=export["id"])
            if not whole:
                self.stop("the saved export is incomplete (see its notes); nothing was revoked or erased. "
                          "Run again with the same --run-id%s" % (
                              "" if "volumes" in report else " and a new --save-export directory"))
            return
        prefix = "export-"
        while True:
            self.read_members(export, prefix)
            series = exporting.series_of(export)
            if not series["more"]:
                return
            number = series["volume"] + 1
            self.at("export-volume-%d" % number, "createExport")
            export = exporting.next_volume(client, export, self.key("export-%d" % number))
            prefix = "export-v%d-" % number
            self.done("export-volume-%d" % number, "getExport", export, made=export["id"],
                      status="done" if export["state"] in ("exported", "degraded") else export["state"])
            if export["state"] not in ("exported", "degraded"):
                self.stop("volume %d of the export is %s" % (number, export["state"]))

    def export_revoke_erase(self, consent):
        client = self.client
        self.export_all()

        self.post("consent-revocation", "revokeConsent", {"consent_ref": consent})
        receipt = self.post("erasure", "requestErasure",
                            {"scope": "private-subject-data", "impact_acknowledged": True})
        erasure_id = receipt["request_id"]
        self.at("erasure-status", "getErasure")
        erasure = client.wait("getErasure", {"erasure_id": erasure_id},
                              ("complete", "partial-failure", "rejected"), self.args.wait_timeout, {"id": erasure_id})
        finished = erasure["state"] in ("complete", "partial-failure")
        self.done("erasure-status", "getErasure", erasure, made=erasure_id,
                  status="done" if finished else erasure["state"])
        if not finished:
            self.stop("the erasure is %s; read it later with 'erasure status'" % erasure["state"])


def run(context, args):
    if not (args.acknowledge_erasure and args.acknowledge_external_copies):
        raise UsageError("golden-path exports part of your data and then ERASES your private data, "
                         "including data made before this run; an export does not hold all of it (see "
                         "README.md). Confirm with --acknowledge-erasure --acknowledge-external-copies")
    if not context.client.actor:
        raise UsageError("name the acting entity with --actor or PIGLOROS_ACTOR")
    context.client.require_loopback("golden-path")
    if args.save_export:
        exporting.check_directory(args.save_export, series=True)
    args.run_id = args.run_id or secrets.token_hex(8)
    for value in (args.consent, args.world_body):
        if value and not re.fullmatch(r"[0-7][0-9A-HJKMNP-TV-Z]{25}", value):
            raise UsageError("--consent and --world-body must be ULIDs")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", args.run_id):
        raise UsageError("--run-id may hold 1 to 64 letters, digits, - and _")
    print("golden path run id: %s (use --run-id to repeat it safely)" % args.run_id, file=sys.stderr)
    walk = Run(context, args)
    try:
        walk.walk()
    except BaseException as error:  # also an interrupt or a fault: the step must not vanish
        walk.failed(error)
        summary(context, walk, "failed")
        if isinstance(error, ProblemError):
            error.reported = True  # its line is out; the summary stays last
        print("To continue safely: golden-path --run-id %s" % safe_text(args.run_id), file=sys.stderr)
        raise
    complete = all(s["status"] in ("done", "refused-as-intended") for s in walk.steps)
    summary(context, walk, "complete" if complete else "failed")
    return EXIT_OK if complete else EXIT_UNFINISHED


def summary(context, walk, outcome):
    context.out.emit("goldenPath", {"run_id": walk.args.run_id, "outcome": outcome, "steps": walk.steps},
                     simulated=True, compact=True)
