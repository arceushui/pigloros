"""Every command against the stub."""
import base64
import json
import os
import subprocess
import sys

from pigloros_client import shapes
from pigloros_client.api import OPERATIONS

from .stub import ACTOR, ROOT, StubCase, example

PREVIEW = "01JC0GATEWAYW90PREV1EW0001"
ROOM = "01JC0GATEWAYW9R00M00000001"
TIMELINE = "01JC0GATEWAYW90T1ME11NE001"
FORK = "01JC0GATEWAYW90F0RK0000001"
ENSEMBLE = "01JC0GATEWAYW90ENSEMB1E001"
EXPORT = "01JC0GATEWAYW90EXP0RT00001"
ERASURE = "01JC0GATEWAYW90ERASVRE0001"
CONSENT = "01JC0GATEWAYW90C0NSENT0001"
BODY = "01JC0GATEWAYF1XTVREB0DY000"
SOCIETY = "01JC0GATEWAYW90S0C1ETY0001"


def sent_body(name):
    return example(name)["request"]["body"]


def known(schema, body):
    """A published request without the members added since this client's schemas."""
    return shapes.prune([shapes.SCHEMAS[schema]], body)


class Commands(StubCase):
    def ok(self, *argv, operation, **kwargs):
        result = self.run_cli(*argv, **kwargs)
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(result.doc["operation"], operation)
        self.assertEqual(result.doc["mode"], "Local")
        self.assertIn("mode: Local", result.err)
        self.assertTrue(self.stub.sent(operation), operation + " was not requested")
        return result.doc

    def test_public_and_session(self):
        self.ok("host", "health", operation="getHealth")
        self.ok("ledger", "show", operation="getLedger")
        prediction = self.file("p.json", {"title": "t", "statement": "s", "predicted_outcome": "o",
                                          "confidence": 0.5, "made_at": "2026-01-01", "resolve_by": "2027-01-01",
                                          "osf_link": "x"})
        self.ok("ledger", "predict", "--file", prediction, operation="createPrediction")
        self.assertFalse(self.ok("session", "show", operation="getSession")["simulated"])
        self.ok("session", "context", operation="getAuthoringContext")

    def test_air_gapped_mode_is_shown(self):
        self.stub.always["getSession"] = "session-air-gapped"
        result = self.run_cli("session", "show")
        self.assertEqual(result.doc["mode"], "Air-Gapped")

    def test_rooms_preferences_optionspecs(self):
        descriptor = self.file("room.json", sent_body("scenario-room-society"))
        self.ok("room", "create", "--file", descriptor, operation="createScenarioRoom")
        self.assertEqual(self.stub.sent("createScenarioRoom")[-1].json(), sent_body("scenario-room-society"))
        derive = sent_body("scenario-room-derive")
        self.ok("room", "derive", ROOM, "--parent-revision", str(derive["parent_revision"]), "--file",
                self.file("d.json", derive["descriptor"]), operation="deriveScenarioRoomRevision")
        sent = self.stub.sent("deriveScenarioRoomRevision")[-1].json()  # the descriptor is sent as written
        self.assertEqual(known("DeriveScenarioRoomRevisionRequest", sent),
                         known("DeriveScenarioRoomRevisionRequest", derive))
        self.ok("room", "get", ROOM, "1", operation="getScenarioRoomRevision")

        self.ok("preference", "create", "--weight", "nature=800000", "--weight", "cost=-400000",
                operation="createPreference")
        self.assertEqual(self.stub.sent("createPreference")[-1].json(),
                         known("CreatePreferenceRequest", sent_body("preference-create")))
        self.ok("preference", "get", "01JC0GATEWAYW9PREF0000001A", "1", operation="getPreferenceRevision")
        self.ok("option-spec", "create", "--file", self.file("o.json", sent_body("option-spec-create")),
                operation="createOptionSpec")
        self.ok("option-spec", "get", "01JC0GATEWAYW9QPT10N00001A", "1", operation="getOptionSpecRevision")

    def test_a_newer_request_member_is_sent_with_a_warning(self):
        body = dict(sent_body("option-spec-create"), added_later=1)
        result = self.run_cli("option-spec", "create", "--file", self.file("o.json", body))
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(self.stub.sent("createOptionSpec")[-1].json(), body)
        self.assertIn("request.added_later", result.err)

    def test_preview_and_action(self):
        body = sent_body("decision-preview-admitted")
        refs = ["%s:%d:%s" % (r["id"], r["revision"], r["digest"])
                for r in (body["scenario_room"], body["preference"], body["option_spec"])]
        doc = self.ok("preview", "create", "--room", refs[0], "--preference", refs[1], "--option-spec", refs[2],
                      "--profile", "deterministic-local-v1", operation="createDecisionPreview")
        self.assertTrue(doc["simulated"])
        self.assertEqual(self.stub.sent("createDecisionPreview")[-1].json(),
                         known("CreateDecisionPreviewRequest", body))
        self.stub.script["getDecisionPreview"] = ["decision-preview-admitted-not-committed"]
        doc = self.ok("preview", "get", PREVIEW, "--wait", operation="getDecisionPreview")
        self.assertEqual(doc["data"]["state"], "committed")
        self.assertIn("Calibration: unavailable (no-resolved-predictions). No score exists.", doc["notes"])

        doc = self.ok("action", "simulate", "--preview", PREVIEW, "--body-entity", BODY, "--kind", "impulse",
                      "--params", "0.5", "0.25", "--observed-seq", "2", "--tick", "3",
                      operation="submitSimulatedAction")
        self.assertTrue(doc["simulated"])
        self.assertEqual(self.stub.sent("submitSimulatedAction")[-1].json(),
                         known("SimulatedActionRequest", sent_body("simulated-action-committed")))
        action = self.file("a.json", sent_body("positive-submit-action"))
        self.assertTrue(self.ok("action", "timeline", TIMELINE, "--file", action, operation="submitAction")["simulated"])

    def test_timelines(self):
        self.ok("timeline", "create", "--name", "kitchen", operation="createTimeline")
        doc = self.ok("timeline", "events", TIMELINE, operation="listEvents")
        self.assertTrue(doc["simulated"])
        self.assertEqual(len(doc["data"]["events"]), 9)
        doc = self.ok("timeline", "projection", "6FFDPG8WFNNFDV2SX5Z8HQK76P", "--at-seq", "3",
                      operation="getProjection")
        self.assertIn("WITHHELD: /entries/1/value because you may not see it", doc["notes"])
        self.ok("timeline", "signal", TIMELINE, "--dimension", "trust", "--value", "0.5", operation="appendSignal")

    def test_owntracks_secret_stays_secret(self):
        log = os.path.join(self.tmp, "log")
        result = self.run_cli("--log", log, "owntracks", "send", "--credential-file", "-", "--lat", "1",
                              "--lon", "2", "--tst", "3", stdin="abcd1234:topsecretvalue\n")
        self.assertEqual(result.code, 0, result.err)
        header = self.stub.sent("ingestOwnTracksLocation")[0].headers["authorization"]
        self.assertEqual(base64.b64decode(header.split()[1]), b"abcd1234:topsecretvalue")
        with open(log, encoding="ascii") as handle:
            text = handle.read() + result.out + result.err
        for secret in ("topsecretvalue", header.split()[1]):
            self.assertNotIn(secret, text)

    def test_forks_and_ensembles(self):
        body = sent_body("fork-admitted")
        doc = self.ok("fork", "create", "--preview", PREVIEW, "--file", self.file("f.json", body),
                      operation="createFork")
        self.assertTrue(doc["simulated"])
        doc = self.ok("fork", "create", "--preview", PREVIEW, "--timeline", TIMELINE, "--seq", "1", "--horizon", "3",
                      "--profile", "deterministic-local-v1", "--label", "Ordinary", "--target", SOCIETY,
                      "--set", "signal_a=250000@2", "--set", "signal_b=-1@2", operation="createFork")
        self.assertEqual([i["ordinal"] for i in self.stub.sent("createFork")[-1].json()["interventions"]], [0, 1])
        doc = self.ok("fork", "get", FORK, operation="getFork")
        self.assertIn("Calibration: unavailable. These results carry no calibration.", doc["notes"])
        ensemble = self.file("e.json", sent_body("ensemble-admitted"))
        doc = self.ok("ensemble", "create", "--preview", PREVIEW, "--file", ensemble, operation="createEnsemble")
        self.assertTrue(any("ADVERSARIAL" in n for n in doc["notes"]))
        self.ok("ensemble", "get", ENSEMBLE, "--wait", operation="getEnsemble")
        self.assertTrue(self.ok("ensemble", "result", ENSEMBLE, operation="getEnsembleResult")["simulated"])

    def test_unfinished_and_failed_results(self):
        for name, code, word in (("fork-failed", 9, "FAILED"), ("fork-incomplete", 9, "INCOMPLETE"),
                                 ("fork-forking", 0, "NOT FINISHED"), ("fork-degraded", 0, "DEGRADED")):
            with self.subTest(name):
                self.stub.script["getFork"] = [name]
                result = self.run_cli("fork", "get", FORK)
                self.assertEqual(result.code, code, result.err)
                self.assertIn(word, " ".join(result.doc["notes"]))
        self.stub.always["getFork"] = "fork-forking"
        result = self.run_cli("fork", "get", FORK, "--wait", "--wait-timeout", "0")
        self.assertEqual(result.code, 9)

    def test_withheld_and_erased(self):
        self.stub.script["getDecisionPreview"] = ["decision-preview-degraded"]
        notes = " ".join(self.run_cli("preview", "get", PREVIEW).doc["notes"])
        self.assertIn("because it was erased", notes)
        self.assertIn("Recommendation is withheld", notes)
        self.stub.script["getEnsembleResult"] = ["ensemble-result-withheld"]
        self.assertIn("WITHHELD", " ".join(self.run_cli("ensemble", "result", ENSEMBLE).doc["notes"]))
        self.stub.script["getExport"] = ["export-degraded"]
        self.assertIn("DELETED", " ".join(self.run_cli("export", "get", EXPORT).doc["notes"]))

    def test_export_consent_erasure(self):
        self.ok("export", "create", "--acknowledge-external-copies", operation="createExport")
        self.assertEqual(self.stub.sent("createExport")[-1].json(),
                         known("CreateExportRequest", sent_body("export-admitted")))
        self.ok("export", "get", EXPORT, "--all", operation="getExport")
        doc = self.ok("export", "member", EXPORT, "1", operation="getExportMember")
        self.assertEqual(base64.b64decode(doc["data"]["content_base64"]).hex(),
                         example("export-member-bytes")["response"]["body_hex"])
        self.ok("consent", "revoke", CONSENT, operation="revokeConsent")
        self.ok("erasure", "request", "--scope", "private-subject-data", "--impact-acknowledged",
                operation="requestErasure")
        doc = self.ok("erasure", "status", ERASURE, operation="getErasure")
        self.assertIn("partial failure", " ".join(doc["notes"]))

    def test_destructive_commands_need_confirmation(self):
        for argv in (["export", "create"], ["erasure", "request", "--scope", "private-subject-data"],
                     ["golden-path"]):
            self.assertEqual(self.run_cli(*argv).code, 2, argv)
        self.assertEqual(self.stub.requests, [])

    def test_preview_evidence(self):
        doc = self.ok("preview", "evidence", PREVIEW, operation="getPreviewEvidence")
        self.assertTrue(doc["simulated"])
        self.assertIn("Calibration: unavailable (no-resolved-predictions). No score exists.", doc["notes"])
        self.assertIn("Uncertainty: unavailable.", doc["notes"])
        self.stub.script["getPreviewEvidence"] = ["evidence-partial-forks"]
        doc = self.ok("preview", "evidence", PREVIEW, "--ensemble", ENSEMBLE, operation="getPreviewEvidence")
        self.assertIn("Fork 1 is failed and is left out of the evidence", doc["notes"])
        self.assertIn("ensemble_id=" + ENSEMBLE, self.stub.sent("getPreviewEvidence")[-1].target)
        self.assertEqual(self.run_cli("preview", "evidence", PREVIEW, "--cursor", "x").code, 2)

    def test_deletion_final_and_failure_reasons_are_explained(self):
        erasure = example("erasure-partial-failure")["response"]["body"]
        for final, words in ((False, "NOT YET FINAL"), (True, "Deletion is final")):
            self.stub.script["getErasure"] = [(200, dict(erasure, deletion_final=final))]
            doc = self.run_cli("erasure", "status", ERASURE).doc
            self.assertEqual(doc["data"]["deletion_final"], final)
            self.assertIn(words, " ".join(doc["notes"]))
        self.stub.script["getFork"] = ["fork-failed-artifact-missing"]
        notes = " ".join(self.run_cli("fork", "get", FORK).doc["notes"])
        self.assertIn("artifact-missing: A file the operation needs is absent", notes)

    def test_draft_operations_are_not_served_and_do_not_fail(self):
        for argv, name in ((["replay", "create"], "createReplay"), (["replay", "get", FORK], "getReplay")):
            result = self.run_cli(*argv)
            self.assertEqual(result.code, 0, result.err)
            self.assertEqual((result.doc["operation"], result.doc["message"]), (name, "not served yet"))
            self.assertIn("not served yet", result.err)
        self.assertEqual({r.operation for r in self.stub.requests}, {"getSession"})

    def test_every_served_operation_has_a_command(self):
        action = self.file("a.json", sent_body("positive-submit-action"))
        ref = "%s:1:%s" % (PREVIEW, "0" * 64)
        room = self.file("r.json", sent_body("scenario-room-society"))
        ident = "01JC0GATEWAYW9PREF0000001A"
        prediction = {"title": "t", "statement": "s", "predicted_outcome": "o", "confidence": 0.5,
                      "made_at": "a", "resolve_by": "b", "osf_link": "x"}
        commands = [
            "host health", "ledger show", ["ledger", "predict", "--file", self.file("p.json", prediction)],
            "timeline create", "timeline events " + TIMELINE, "timeline projection " + TIMELINE,
            "timeline signal %s --dimension trust --value 1" % TIMELINE,
            ["action", "timeline", TIMELINE, "--file", action],
            "owntracks send --credential-file %s --lat 1 --lon 1 --tst 1" % self.file("c", "ab:cdefghij"),
            "session show", "session context", ["room", "create", "--file", room],
            ["room", "derive", ROOM, "--parent-revision", "1", "--file", room], "room get %s 1" % ROOM,
            "preference create --weight a=1", "preference get %s 1" % ident,
            ["option-spec", "create", "--file", self.file("o.json", sent_body("option-spec-create"))],
            "option-spec get %s 1" % ident,
            "preview create --room %s --preference %s --option-spec %s --profile deterministic-local-v1"
            % (ref, ref, ref),
            "preview get " + PREVIEW, "preview evidence " + PREVIEW,
            "action simulate --preview %s --body-entity %s --kind impulse --params 1 1 --observed-seq 0"
            % (PREVIEW, BODY),
            ["fork", "create", "--preview", PREVIEW, "--file", self.file("f.json", sent_body("fork-admitted"))],
            "fork get " + FORK,
            ["ensemble", "create", "--preview", PREVIEW, "--file",
             self.file("e.json", sent_body("ensemble-admitted"))],
            "ensemble get " + ENSEMBLE, "ensemble result " + ENSEMBLE,
            "export create --acknowledge-external-copies", "export get " + EXPORT, "export member %s 1" % EXPORT,
            "consent revoke " + CONSENT, "erasure request --scope private-subject-data --impact-acknowledged",
            "erasure status " + ERASURE,
        ]
        for command in commands:
            argv = command.split() if isinstance(command, str) else command
            with self.subTest(argv[:2]):
                result = self.run_cli(*argv)
                self.assertEqual(result.code, 0, result.err)
        self.assertEqual({r.operation for r in self.stub.requests}, set(OPERATIONS))

    def test_unsupported_action_version(self):
        body = dict(sent_body("positive-submit-action"), event_type="world.action.v2")
        result = self.run_cli("action", "timeline", TIMELINE, "--file", self.file("a.json", body))
        self.assertEqual(result.code, 7, result.err)

    def test_unsupported_request_version_is_refused_before_sending(self):
        body = dict(sent_body("preference-create"), schema_version=2)
        result = self.run_cli("preference", "create", "--file", self.file("v.json", body))
        self.assertEqual(result.code, 7)
        self.assertEqual(self.stub.requests, [])

    def test_start_file_runs_isolated(self):
        done = subprocess.run([sys.executable, "-I", str(ROOT / "pigloros.py"), "--url", self.stub.url,
                               "--actor", ACTOR, "--state-dir", self.tmp, "session", "show"],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout)["mode"], "Local")
