"""Turn answers into the JSON the client prints, with plain-words notes."""
import json

from .problems import explain_failure
from .errors import safe_text, EXIT_OK, EXIT_UNFINISHED

SIMULATED_LABEL = "SIMULATED: nothing here happened in the real world"
ADVERSARIAL_LABEL = "ADVERSARIAL stress case, chosen to be hostile; not a forecast"

REASONS = {"unknown": "for an unstated reason", "unauthorized": "because you may not see it",
           "revoked": "because consent or authority was revoked", "deleted": "because it was erased",
           "unavailable": "because the host cannot supply it"}


# The contract's "Subject scope", said wherever an export could be taken for a copy of everything.
NOT_IN_EXPORT = ("An export is NOT a copy of all your data: it has no Timelines of Scenario Rooms or "
                 "counterfactual Forks, nothing those Forks computed, no Decision Previews, no host "
                 "Timelines, none of your Events in other Timelines and no Events by others about you, "
                 "and some Events only as withheld rows without their content.")

# Replay.verification_outcome. A "complete" Replay can have any of these.
VERIFICATION = {
    "verified-exact": "the recorded outputs were reproduced.",
    "diverged": "NOT REPRODUCED: the replay gave different outputs.",
    "invalid-manifest": "NOT VERIFIED: nothing was run, because the export's manifest was not accepted "
                        "(an unsigned one is not) or the current trust policy revokes its inputs.",
    "unverifiable-artifacts-missing": "NOT VERIFIED: something needed to check it is missing.",
    "incompatible-profile": "NOT VERIFIED: the profile does not fit the record, for instance because the "
                            "release that made it was replaced.",
    "resource-limit-exceeded": "NOT VERIFIED: a limit was reached.",
}


def notes_for(data):
    """What is withheld, unfinished, erased or unmeasured in this answer."""
    notes = []
    if not isinstance(data, dict):
        return notes
    availability = data.get("availability") or {}
    for w in availability.get("withheld", []):
        notes.append("WITHHELD: %s %s" % (safe_text(w["member"], 256), REASONS.get(w["reason"], w["reason"])))
    if availability.get("state") == "unavailable":
        notes.append("WITHHELD: nothing of this resource can be shown")
    state = data.get("state")
    failure = data.get("failure") or {}
    if state == "failed":
        notes.append("FAILED (%s): there is no result" % _failure(failure))
    if state == "incomplete":
        notes.append("INCOMPLETE (%s): the run stopped early; do not treat it as a result" % _failure(failure))
    if failure.get("retryable"):
        notes.append("A new request with a new key may succeed; this resource is never resumed.")
    if state in ("admitted", "forking"):
        notes.append("NOT FINISHED (%s): there is no result yet" % state)
    if state == "degraded":
        notes.append("DEGRADED: part of what it was made from has since been erased or lost")
    recommendation = data.get("recommendation") or {}
    if recommendation.get("status") == "withheld":
        notes.append("The Recommendation is withheld.")
    if recommendation.get("status") == "insufficient-evidence":
        notes.append("Insufficient evidence: no option matches, so nothing is recommended.")
    if recommendation.get("toss_up"):
        notes.append("Toss-up: no option is clearly ahead.")
    outcome_words = VERIFICATION.get(data.get("verification_outcome"))
    if outcome_words:
        notes.append("Verification %s: %s" % (data["verification_outcome"], outcome_words))
    calibration = data.get("calibration")
    if calibration and calibration["status"] == "unavailable":
        notes.append("Calibration: unavailable (%s). No score exists." % calibration.get("reason", "none measured"))
    if calibration and calibration["status"] == "insufficient-evidence":
        notes.append("Calibration: insufficient evidence. No score exists.")
    if data.get("schema_id", "").endswith((":fork", ":ensemble", ":ensemble-result")):
        notes.append("Calibration: unavailable. These results carry no calibration.")
    claim = data.get("replay_claim") or (data.get("claims") or {}).get("replay_claim")
    if claim not in (None, "exact"):
        notes.append("Replay claim: %s" % claim)
    uncertainty = data.get("uncertainty") or {}
    if uncertainty.get("status") in ("unavailable", "insufficient-evidence"):
        notes.append("Uncertainty: %s." % uncertainty["status"])
    if data.get("schema_id", "").endswith(":preview-evidence"):
        notes.append("Inputs say what a rule read, not that one thing caused another.")
        for fork in data.get("forks", []):
            if not fork["included"]:
                notes.append("Fork %d is %s and is left out of the evidence" % (fork["fork_ordinal"], fork["state"]))
    if data.get("deletion_final") is False:
        notes.append("Deletion is NOT YET FINAL: putting back an older copy of the host's keys and "
                     "database could still matter.")
    if data.get("deletion_final") is True:
        notes.append("Deletion is final.")
    series = data.get("series")
    if isinstance(series, dict) and "members" in data:
        notes.append(NOT_IN_EXPORT)
        if series["more"]:
            then = ("the next one is %s" % series["next_export_id"] if series["next_export_id"] else
                    "make the next with: export create --continue-from %s" % data["id"])
            notes.append("Volume %d of a series, and MORE of your data remains: %s" % (series["volume"], then))
        elif series["volume"] > 1:
            notes.append("Volume %d, the last of series %s; the earlier ones hold the rest of the series"
                         % (series["volume"], series["series_id"]))
    for member in data.get("members", []):
        if member.get("state") == "evidence-missing":
            notes.append("DELETED or unavailable: export member %d has no bytes" % member["index"])
        elif member.get("state") in ("structural-only", "redacted-views"):
            notes.append("Export member %d is %s" % (member["index"], member["state"]))
        elif member.get("state") in ("incomplete", "failed", "degraded"):
            why = " (%s)" % _failure(member["failure"]) if member.get("failure") else ""
            notes.append("Member %d is %s%s and is left out of the statistics"
                         % (member["ordinal"], member["state"], why))
    for fork in data.get("forks", []):
        if "ordinal" in fork and fork["state"] != "complete":
            why = " (%s)" % _failure(fork["failure"]) if fork.get("failure") else ""
            notes.append("Fork %d is %s%s: not a result" % (fork["ordinal"], fork["state"], why))
    outcome = data.get("measures_outcome")
    if outcome and outcome["state"] == "failed":
        notes.append("Measures FAILED (%s): no values or statistics" % outcome["code"])
    if state == "partial-failure":
        notes.append("Erasure ended in partial failure: some data could not be proven destroyed "
                     "(expected for a Local host).")
    if "external_copies" in data or "external_copy_disclosure" in data:
        notes.append("Copies outside PiglorOS cannot be recalled.")
    return notes


def _failure(failure):
    code = failure.get("code")
    if not code:
        return "no code"
    return "%s: %s" % (safe_text(code, 64), explain_failure(code))


def exit_for(data):
    """A read that succeeded still fails the run when the resource has no result."""
    if isinstance(data, dict):
        if data.get("state") in ("failed", "incomplete", "rejected"):
            return EXIT_UNFINISHED
        if data.get("verification_outcome") not in (None, "verified-exact"):
            return EXIT_UNFINISHED
        if (data.get("measures_outcome") or {}).get("state") == "failed":
            return EXIT_UNFINISHED
    return EXIT_OK


class Output:
    def __init__(self, client, secrets, stream):
        self.client, self.secrets, self.stream = client, secrets, stream
        self._said_mode = None

    def emit(self, operation, data, simulated=False, notes=(), compact=False, **extra):
        import sys
        mode = self.client.mode_label()
        document = {"operation": operation, "api": "v1", "mode": mode, "simulated": simulated}
        if simulated:
            document["label"] = SIMULATED_LABEL
        document.update(extra)
        document["data"] = data
        document["notes"] = list(notes) + notes_for(data)
        text = json.dumps(document, ensure_ascii=True, indent=None if compact else 2)
        self.stream.write(self.secrets.redact(text) + "\n")
        self.stream.flush()
        if self._said_mode != mode:
            self._said_mode = mode
            print("mode: %s" % mode, file=sys.stderr)
        if simulated:
            print(SIMULATED_LABEL, file=sys.stderr)
        for note in document["notes"]:
            print("note: " + self.secrets.redact(note), file=sys.stderr)
