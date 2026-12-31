"""The whole walkthrough against a stub that behaves like a capable Gateway."""
import copy
import json
import os

from pigloros_client import blake3
from pigloros_client.export import MANIFEST_DOMAIN, MEMBER_DOMAIN

from .stub import StubCase, example, from_example, ACTOR
from .test_commands import CONSENT

TIMELINE = "01JC0GATEWAYW90T1ME11NE001"
FORKS = ["01JC0GATEWAYW90F0RK0000001", "01JC0GATEWAYW90F0RK0000002"]
TIMELINES = ["01JC0GATEWAYW9F0RK00000001", "01JC0GATEWAYW9F0RK00000002"]
ARGS = ["golden-path", "--acknowledge-erasure", "--acknowledge-external-copies", "--consent", CONSENT,
        "--run-id", "test-run"]
AREA = {TIMELINES[0]: [(0.25, 0, 0), (0.25, 0.125, 0), (0.25, 0.125, 0.09375)],
        TIMELINES[1]: [(-0.75, 0, 0), (-0.75, -0.375, 0), (-0.75, -0.375, -0.28125)]}


def action(request):
    body = request.json()
    if body["payload"]["catalogue_version"] != 1:
        return "simulated-action-approval-rejected"
    status, receipt, headers = from_example("simulated-action-committed")
    return status, dict(receipt, timeline_id=TIMELINE, seq=1), headers


def create_fork(request):
    index = 0 if request.json()["interventions"][0]["value_micro"] > 0 else 1
    status, receipt, headers = from_example("fork-admitted")
    return status, dict(receipt, request_id=FORKS[index]), headers


def get_fork(request):
    index = FORKS.index(request.params["fork_id"])
    fork = copy.deepcopy(example("fork-complete")["response"]["body"])
    fork.update(id=FORKS[index], timeline_id=TIMELINES[index], horizon_ticks=3, recomputed_through_tick=4,
                parent_cut={"timeline_id": TIMELINE, "seq": 1})
    return 200, fork


def events(request):
    timeline = request.params["timeline_id"]
    body = copy.deepcopy(example("events-counterfactual-fork")["response"]["body"])
    values = [v for tick in AREA[timeline] for v in tick]
    for event, value in zip(body["events"], values):
        event["payload"]["value"] = value
    return 200, body


class GoldenPath(StubCase):
    def setUp(self):
        super().setUp()
        self.stub.always.update(submitSimulatedAction=action, createFork=create_fork, getFork=get_fork,
                                listEvents=events)

    def test_whole_walkthrough(self):
        result = self.run_cli(*ARGS)
        self.assertEqual(result.code, 0, result.err)
        documents = result.documents()
        steps = {d["step"]: d for d in documents if "step" in d}
        summary = documents[-1]["data"]
        self.assertEqual(summary["outcome"], "complete")
        self.assertEqual({s["step"]: s["status"] for s in summary["steps"]}["refused-action"], "refused-as-intended")
        self.assertEqual(steps["refused-action"]["problem"]["code"], "approval-rejected")
        self.assertTrue(any("ADVERSARIAL" in n for n in steps["adversarial-fork"]["notes"]))
        ticks = steps["comparison"]["data"]["ticks"]
        self.assertEqual([t["tick"] for t in ticks], [2, 3, 4])
        self.assertEqual(ticks[2]["difference"], {"a": -1.0, "b": -0.5, "c": -0.375})
        for name in ("preview", "action", "ordinary-fork", "adversarial-fork", "comparison"):
            self.assertTrue(steps[name]["simulated"], name)
        self.assertEqual({d["mode"] for d in documents}, {"Local"})
        order = [r.operation for r in self.stub.requests]
        self.assertLess(order.index("getExportMember"), order.index("revokeConsent"))
        self.assertLess(order.index("revokeConsent"), order.index("requestErasure"))
        self.assertEqual(order.count("getExportMember"), 3)
        self.assertEqual(self.stub.sent("createFork")[1].json()["label"], "ADVERSARIAL stress case")
        self.assertEqual(self.stub.sent("createScenarioRoom")[0].json()["descriptor"]["participants"][0],
                         {"entity_id": ACTOR, "kind": "persona"})

    def test_running_again_sends_identical_requests(self):
        self.run_cli(*ARGS)
        first = [(r.headers.get("idempotency-key"), r.body) for r in self.stub.requests if r.method == "POST"]
        self.stub.requests.clear()
        self.run_cli(*ARGS)
        second = [(r.headers.get("idempotency-key"), r.body) for r in self.stub.requests if r.method == "POST"]
        self.assertEqual(first, second)

    def test_cut_connections_along_the_way(self):
        for name in ("createScenarioRoom", "createExport", "revokeConsent", "requestErasure"):
            self.stub.script[name] = ["cut"]
        result = self.run_cli(*ARGS)
        self.assertEqual(result.code, 0, result.err)
        for name in ("createScenarioRoom", "createExport", "revokeConsent", "requestErasure"):
            sent = self.stub.sent(name)
            self.assertEqual(len(sent), 2)
            self.assertEqual(len({(r.headers["idempotency-key"], r.body) for r in sent}), 1)

    def test_a_refused_fork_skips_the_forks_finishes_and_fails(self):
        for reply in ("fork-incompatible-profile", "fork-intervention-not-intervenable"):
            with self.subTest(reply):
                self.stub.requests.clear()
                self.stub.always["createFork"] = reply
                result = self.run_cli(*ARGS)
                self.assertEqual(result.code, 9, result.err)
                summary = result.doc["data"]
                self.assertEqual(summary["outcome"], "failed")
                statuses = {s["step"]: s["status"] for s in summary["steps"]}
                self.assertEqual([statuses[s] for s in ("ordinary-fork", "adversarial-fork", "comparison", "erasure")],
                                 ["refused", "skipped", "skipped", "done"])
                self.assertEqual(len(self.stub.sent("createFork")), 1)
                self.assertEqual(self.stub.sent("getFork"), [])

    def test_a_fork_with_an_open_outcome_stops_the_run(self):
        for replies in (["cut", "fork-incompatible-profile"], ["fork-quota-exceeded"] * 3):
            with self.subTest(replies[0]):
                self.stub.requests.clear()
                self.stub.script["createFork"] = list(replies)
                self.stub.always["createFork"] = replies[-1]
                result = self.run_cli(*ARGS)
                self.assertIn(result.code, (4, 5), result.err)
                self.assertEqual(self.stub.sent("requestErasure"), [])

    def test_a_lost_refused_action_is_not_called_uncommitted(self):
        lost = []

        def refuse(request):
            if request.json()["payload"]["catalogue_version"] != 1 and not lost:
                lost.append(True)
                return "cut"
            return action(request)

        self.stub.always["submitSimulatedAction"] = refuse
        result = self.run_cli(*ARGS)
        self.assertEqual(result.code, 9, result.err)
        statuses = {s["step"]: s["status"] for s in result.doc["data"]["steps"]}
        self.assertEqual(statuses["refused-action"], "outcome-unknown")

    def assert_reported(self, result, failed):
        """One object per line, the failed step among them and in the summary, summary last."""
        lines = [json.loads(line) for line in result.out.splitlines()]
        self.assertEqual(lines[-1]["operation"], "goldenPath")
        self.assertEqual(lines[-1]["data"]["outcome"], "failed")
        self.assertTrue(all("step" in line for line in lines[:-1]), result.out)
        line = [d for d in lines[:-1] if d["step"] == failed][0]
        self.assertFalse(line["ok"])
        self.assertIn(failed, [s["step"] for s in lines[-1]["data"]["steps"] if s["status"] != "done"])
        return line

    def test_a_host_without_a_key_for_personal_data(self):
        body = example("preference-incompatible-profile")["response"]["body"]
        self.stub.always["createPreference"] = "preference-incompatible-profile"
        result = self.run_cli(*ARGS)
        self.assertEqual(result.code, 3, result.err)
        line = self.assert_reported(result, "preference")
        self.assertEqual(line["problem"]["detail"], body["detail"])
        self.assertEqual([(s["step"], s["status"]) for s in result.doc["data"]["steps"]],
                         [("session", "done"), ("authoring-context", "done"), ("room", "done"),
                          ("preference", "refused")])

    def test_every_step_that_fails_is_reported(self):
        self.saveable_export()
        garbled = (200, b"{", {})
        steps = [("getSession", "session"), ("getAuthoringContext", "authoring-context"),
                 ("createScenarioRoom", "room"), ("createPreference", "preference"),
                 ("createOptionSpec", "option-spec"), ("createDecisionPreview", "preview"),
                 ("getDecisionPreview", "preview-result"), ("submitSimulatedAction", "action"),
                 ("createFork", "ordinary-fork"), ("getFork", "ordinary-fork-result"),
                 ("listEvents", "comparison"), ("createExport", "export"), ("getExport", "export-status"),
                 ("getExportMember", "export-member-0"), ("revokeConsent", "consent-revocation"),
                 ("requestErasure", "erasure"), ("getErasure", "erasure-status")]
        saved = dict(self.stub.always)
        for operation, step in steps:
            for reply in ("cut", garbled):
                with self.subTest(step=step, reply=reply):
                    self.stub.always = dict(saved, **{operation: reply})
                    result = self.run_cli(*ARGS, retries=0)
                    self.assertNotEqual(result.code, 0)
                    self.assert_reported(result, step)

    def saveable_export(self):
        manifest = bytes.fromhex(example("export-member-bytes")["response"]["body_hex"])
        body = copy.deepcopy(example("export-exported")["response"]["body"])
        body["repro_manifest"]["digest"] = blake3.hexdigest(MANIFEST_DOMAIN + manifest)
        for member in body["members"]:
            member["byte_size"] = len(manifest)
            member["digest"] = blake3.hexdigest(MEMBER_DOMAIN + manifest)
        self.stub.always["getExport"] = (200, body)

    def test_walkthrough_can_save_the_export(self):
        self.saveable_export()
        directory = os.path.join(self.tmp, "export")
        result = self.run_cli(*ARGS, "--save-export", directory)
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(sorted(os.listdir(os.path.join(directory, "members"))), ["0.cbor", "1.cbor", "2.cbor"])
        # The same directory again is refused before anything is sent.
        self.stub.requests.clear()
        self.assertEqual(self.run_cli(*ARGS, "--save-export", directory).code, 2)
        self.assertEqual(self.stub.requests, [])

    def test_no_erasure_when_the_export_cannot_be_saved(self):
        directory = os.path.join(self.tmp, "export")
        result = self.run_cli(*ARGS, "--save-export", directory)  # the example digest is made up
        self.assertEqual(result.code, 6, result.err)
        self.assertEqual(self.stub.sent("revokeConsent") + self.stub.sent("requestErasure"), [])
        self.assertFalse(os.path.exists(directory))

    def test_nothing_is_erased_after_an_earlier_failure(self):
        for operation, reply in (("createScenarioRoom", "decision-preview-revoked"),
                                 ("getDecisionPreview", "decision-preview-failed"),
                                 ("getFork", "fork-forking"), ("createExport", "export-unauthorized"),
                                 ("getExportMember", "export-member-deleted")):
            with self.subTest(operation):
                self.stub.requests.clear()
                self.stub.script = {operation: [reply] * 3}
                saved = self.stub.always.get(operation)
                self.stub.always[operation] = reply
                result = self.run_cli(*ARGS, "--wait-timeout", "0")
                self.stub.always[operation] = saved
                self.assertNotEqual(result.code, 0)
                self.assertEqual(self.stub.sent("requestErasure"), [])
                self.assertEqual(self.stub.sent("revokeConsent"), [])
                self.assertIn("--run-id test-run", result.err)

    def test_rerun_after_revocation_says_how_to_finish(self):
        session = example("session-local")["response"]["body"]
        consents = [{"consent_ref": CONSENT, "state": "revoked", "export_permitted": True}]
        self.stub.always["getSession"] = (200, dict(session, consents=consents))
        result = self.run_cli(*ARGS)
        self.assertEqual(result.code, 9, result.err)
        self.assertIn("--key gp-test-run-erasure", result.err)
        self.assertEqual([r for r in self.stub.requests if r.method == "POST"], [])

    def test_compare_command(self):
        result = self.run_cli("compare", "forks", "--ordinary", FORKS[0], "--adversarial", FORKS[1])
        self.assertEqual(result.code, 0, result.err)
        self.assertTrue(result.doc["simulated"])
        self.assertEqual(result.doc["data"]["calibration"], {"status": "unavailable"})
        self.stub.always["getFork"] = "fork-incomplete"
        result = self.run_cli("compare", "forks", "--ordinary", FORKS[0], "--adversarial", FORKS[1])
        self.assertNotEqual(result.code, 0)
