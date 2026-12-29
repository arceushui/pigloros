"""Cut connections, timeouts and unknown outcomes: same key, same body, never twice."""
import json
import os
import time

from pigloros_client import api
from pigloros_client.pending import checksum

from .stub import StubCase, example
from .test_commands import PREVIEW, BODY, TIMELINE
from .test_problems import problem

SIMULATE = ["action", "simulate", "--preview", PREVIEW, "--body-entity", BODY, "--kind", "impulse",
            "--params", "0.5", "0.25", "--observed-seq", "0"]
CREATE = ["preference", "create", "--weight", "nature=1"]


class Retries(StubCase):
    def keys_and_bodies(self, operation):
        return {(r.headers["idempotency-key"], r.body) for r in self.stub.sent(operation)}

    def test_cut_connection_is_retried_with_the_same_key_and_body(self):
        self.stub.script["submitSimulatedAction"] = ["cut", "cut", "simulated-action-exact-retry"]
        result = self.run_cli(*SIMULATE)
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(len(self.stub.sent("submitSimulatedAction")), 3)
        self.assertEqual(len(self.keys_and_bodies("submitSimulatedAction")), 1)
        self.assertEqual(self.pending(), [])

    def test_lost_outcome_is_kept_and_a_later_run_reuses_it(self):
        self.stub.always["submitSimulatedAction"] = "cut"
        result = self.run_cli(*SIMULATE)
        self.assertEqual(result.code, 5, result.err)
        self.assertEqual(len(self.pending()), 1)
        self.stub.always["submitSimulatedAction"] = None
        self.assertEqual(self.run_cli(*SIMULATE).code, 0)
        self.assertEqual(len(self.keys_and_bodies("submitSimulatedAction")), 1)
        self.assertEqual(self.pending(), [])

    def test_pending_retry_and_drop(self):
        self.stub.always["createPreference"] = "cut"
        self.assertEqual(self.run_cli(*CREATE, "--key", "mine-1", retries=0).code, 5)
        self.stub.always["createPreference"] = None
        result = self.run_cli("pending", "retry", "mine-1")
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(len(self.keys_and_bodies("createPreference")), 1)
        self.assertEqual(self.pending(), [])
        self.stub.always["createPreference"] = "cut"
        self.run_cli(*CREATE, "--key", "mine-2", retries=0)
        self.assertEqual(self.run_cli("pending", "drop", "mine-2").code, 0)
        self.assertEqual(self.pending(), [])

    def test_timeout(self):
        def slow(request):
            time.sleep(0.6)
            return "preference-create"

        self.stub.script["createPreference"] = [slow]
        # A later --timeout wins over the one run_cli adds.
        result = self.run_cli("--timeout", "0.3", *CREATE)
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(len(self.stub.sent("createPreference")), 2)
        self.assertEqual(len(self.keys_and_bodies("createPreference")), 1)

    def test_indeterminate_503_then_receipt(self):
        self.stub.script["submitSimulatedAction"] = ["simulated-action-indeterminate-commit"]
        self.assertEqual(self.run_cli(*SIMULATE).code, 0)
        self.assertEqual(len(self.keys_and_bodies("submitSimulatedAction")), 1)

    def test_no_error_after_a_lost_answer_settles_the_request(self):
        for name in ("simulated-action-revoked", "simulated-action-idempotency-conflict",
                     "simulated-action-append-conflict", "simulated-action-approval-rejected",
                     "simulated-action-quota-exceeded", "simulated-action-deleted"):
            with self.subTest(name):
                self.stub.script["submitSimulatedAction"] = ["cut", name]
                result = self.run_cli(*SIMULATE, retries=1)
                self.assertEqual(result.code, 5, result.err)
                self.assertEqual(len(self.pending()), 1)
                # A later run: still the same key, and only a 2xx clears it.
                self.stub.script["submitSimulatedAction"] = [name]
                self.assertEqual(self.run_cli(*SIMULATE, retries=0).code, 5)
                self.stub.requests.clear()
                self.assertEqual(self.run_cli(*SIMULATE).code, 0)
                self.assertEqual(self.pending(), [])

    def test_a_clean_refusal_forgets_the_key(self):
        for name in ("simulated-action-approval-rejected", "simulated-action-revoked",
                     "simulated-action-idempotency-conflict", "simulated-action-append-conflict"):
            with self.subTest(name):
                self.stub.script["submitSimulatedAction"] = [name]
                self.assertEqual(self.run_cli(*SIMULATE).code, 3)
                self.assertEqual(self.pending(), [])

    def test_a_500_is_resent_with_the_same_key_on_every_keyed_operation(self):
        ref = "%s:1:%s" % (PREVIEW, "0" * 64)
        preview = ["preview", "create", "--room", ref, "--preference", ref, "--option-spec", ref,
                   "--profile", "deterministic-local-v1"]
        for operation, argv in (("submitSimulatedAction", SIMULATE), ("createPreference", CREATE),
                                ("createDecisionPreview", preview),
                                ("revokeConsent", ["consent", "revoke", PREVIEW])):
            with self.subTest(operation):
                self.stub.script[operation] = [problem("internal-safe-failure", 500, False)]
                result = self.run_cli(*argv)
                self.assertEqual(result.code, 0, result.err)
                self.assertEqual(len(self.stub.sent(operation)), 2)
                self.assertEqual(len(self.keys_and_bodies(operation)), 1)
                self.assertEqual(self.pending(), [])

    def test_a_lasting_500_stays_unknown_until_the_person_drops_it(self):
        self.stub.always["createPreference"] = problem("internal-safe-failure", 500, False)
        result = self.run_cli(*CREATE, "--key", "k500")
        self.assertEqual(result.code, 5, result.err)
        self.assertIn("unknown", result.err)
        self.assertEqual([e["key"] for e in self.pending()], ["k500"])
        self.run_cli("pending", "drop", "k500")
        self.assertEqual(self.pending(), [])

    def test_a_permanent_503_is_not_hammered_but_stays_open(self):
        status, body, _ = problem("temporarily-unavailable", 503, False)
        self.stub.always["requestErasure"] = (status, body)
        result = self.run_cli("erasure", "request", "--scope", "private-subject-data", "--impact-acknowledged")
        self.assertEqual(result.code, 5, result.err)
        self.assertEqual(len(self.stub.sent("requestErasure")), 1)
        self.assertEqual(len(self.pending()), 1)

    def test_garbled_success_is_unknown_and_retried(self):
        self.stub.script["createPreference"] = [(201, b"{not json", {})]
        self.assertEqual(self.run_cli(*CREATE).code, 0)
        self.assertEqual(len(self.keys_and_bodies("createPreference")), 1)

    def test_operations_without_a_key_are_never_repeated(self):
        for operation, argv in (("createTimeline", ["timeline", "create"]),
                                ("appendSignal", ["timeline", "signal", TIMELINE, "--dimension", "trust",
                                                  "--value", "1"])):
            with self.subTest(operation):
                self.stub.always[operation] = "cut"
                result = self.run_cli(*argv)
                self.assertEqual(result.code, 5, result.err)
                self.assertEqual(len(self.stub.sent(operation)), 1)
                self.assertIn("no Idempotency-Key", result.err)

    def test_nothing_listening(self):
        self.stub.close()
        result = self.run_cli(*SIMULATE)
        self.assertEqual(result.code, 8, result.err)
        self.assertEqual(self.pending(), [])

    def test_old_timeline_action_is_not_resent(self):
        action = self.file("a.json", example("positive-submit-action")["request"]["body"])
        argv = ["action", "timeline", TIMELINE, "--file", action]
        self.stub.always["submitAction"] = "cut"
        self.assertEqual(self.run_cli(*argv).code, 5)
        directory = os.path.join(self.tmp, "state", "pending")
        path = os.path.join(directory, os.listdir(directory)[0])
        with open(path, encoding="utf-8") as handle:
            entry = json.load(handle)
        entry["created"] -= api.ACTION_RESEND_LIMIT + 60
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(dict(entry, check=checksum(entry)), handle)
        count = len(self.stub.sent("submitAction"))
        self.stub.always["submitAction"] = None
        for attempt in (argv, ["pending", "retry", entry["key"]]):
            self.assertEqual(self.run_cli(*attempt).code, 5)
        self.assertEqual(len(self.stub.sent("submitAction")), count)

    def test_a_4xx_to_the_first_send_committed_nothing(self):
        self.stub.always["submitSimulatedAction"] = "simulated-action-quota-exceeded"
        self.assertEqual(self.run_cli(*SIMULATE).code, 4)
        self.assertEqual(self.pending(), [])

    def test_pending_retry_of_a_request_with_an_id_in_its_path(self):
        self.stub.script["submitSimulatedAction"] = ["cut"]
        self.assertEqual(self.run_cli(*SIMULATE, "--key", "k-path", retries=0).code, 5)
        result = self.run_cli("pending", "retry", "k-path")
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(len(self.keys_and_bodies("submitSimulatedAction")), 1)

    def test_erasure_drops_every_unsettled_request(self):
        self.stub.always["createPreference"] = "cut"
        self.run_cli(*CREATE, retries=0)
        self.run_cli(*CREATE, retries=0, actor="01JC0GATEWAYF1XTVREACT0R01")
        self.assertEqual(len(self.pending()), 2)
        result = self.run_cli("erasure", "status", "01JC0GATEWAYW90ERASVRE0001")
        self.assertEqual(result.code, 0)
        self.assertIn("twice", result.err)
        self.assertEqual(self.pending(), [])

    def test_action_operations_carry_no_actor_header(self):
        action = self.file("a.json", example("positive-submit-action")["request"]["body"])
        self.run_cli("action", "timeline", TIMELINE, "--file", action)
        self.run_cli(*SIMULATE)
        for operation in ("submitAction", "submitSimulatedAction"):
            self.assertNotIn("x-piglor-actor-entity", self.stub.sent(operation)[0].headers)
