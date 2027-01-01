"""Cut connections, timeouts and unknown outcomes: same key, same body, never twice."""
import json
import os
import time
from unittest import mock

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
        for operation, argv in (("createTimeline", ["timeline", "create", "--name", "t"]),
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

    def test_a_retryable_refusal_is_kept_and_a_later_run_uses_the_same_key(self):
        for status, code, retryable in ((429, "resource-limit-exceeded", True),
                                        (503, "erasure-admissions-closed", False),
                                        (409, "brand-new-thing", True)):
            with self.subTest(status=status):
                operation = "requestErasure" if status == 503 else "createPreference"
                argv = (["erasure", "request", "--scope", "private-subject-data", "--impact-acknowledged"]
                        if status == 503 else CREATE)
                self.stub.requests.clear()
                self.stub.always[operation] = problem(code, status, retryable)[:2]
                result = self.run_cli(*argv, retries=0)
                self.assertEqual(result.code, 3 if status == 503 else 4, result.err)
                self.assertIn("kept as unsettled", result.err)
                self.assertEqual(self.run_cli(*argv, retries=0).code, result.code)
                self.stub.always[operation] = None
                self.assertEqual(self.run_cli(*argv).code, 0)
                self.assertEqual(len(self.keys_and_bodies(operation)), 1)
                self.assertEqual(len(self.stub.sent(operation)), 3)
                self.assertEqual(self.pending(), [])

    def test_a_lasting_refusal_settles_what_was_only_ever_refused(self):
        self.stub.script["createPreference"] = [problem("resource-limit-exceeded", 429, True)[:2],
                                                problem("revoked", 403, False)[:2]]
        self.assertEqual(self.run_cli(*CREATE, retries=0).code, 4)
        self.assertEqual(self.run_cli(*CREATE, retries=0).code, 3)
        self.assertEqual(self.pending(), [])

    def test_an_interrupt_while_waiting_after_a_refusal_leaves_it_refused(self):
        self.stub.always["createPreference"] = problem("resource-limit-exceeded", 429, True)[:2]
        # Client takes its sleep as a default argument.
        with mock.patch.object(api.Client.__init__, "__defaults__",
                               (10.0, 3, 60.0, mock.Mock(side_effect=KeyboardInterrupt))):
            self.assertEqual(self.run_cli(*CREATE).code, 130)
        self.assertEqual([e["outcome"] for e in self.pending()], ["refused for now"])

    def test_not_connecting_does_not_forget_an_earlier_refusal(self):
        self.stub.always["createPreference"] = problem("resource-limit-exceeded", 429, True)[:2]
        self.run_cli(*CREATE, retries=0)
        self.stub.close()
        self.assertEqual(self.run_cli(*CREATE, retries=0).code, 8)
        self.assertEqual(len(self.pending()), 1)

    def test_a_request_without_a_key_is_not_sent_again_while_unsettled(self):
        argv = ["timeline", "create", "--name", "a"]
        for reply, first, again in (("cut", 5, 5), (problem("temporarily-unavailable", 503, True)[:2], 5, 5),
                                    (problem("temporarily-unavailable", 504, False)[:2], 5, 5),
                                    (problem("internal-safe-failure", 500, False)[:2], 5, 5),
                                    (problem("resource-limit-exceeded", 429, True)[:2], 4, 4)):
            with self.subTest(reply=reply):
                self.stub.requests.clear()
                self.stub.always["createTimeline"] = reply
                self.assertEqual(self.run_cli(*argv).code, first)
                self.stub.always["createTimeline"] = None
                result = self.run_cli(*argv)
                self.assertEqual(result.code, again, result.err)
                self.assertIn("pending drop", result.err)
                self.assertEqual(len(self.stub.sent("createTimeline")), 1)
                key = self.pending()[0]["key"]
                self.assertNotEqual(self.run_cli("pending", "retry", key).code, 0)
                self.assertEqual(len(self.stub.sent("createTimeline")), 1)
                self.assertEqual(self.run_cli("pending", "drop", key).code, 0)
                self.assertEqual(self.run_cli(*argv).code, 0)
                self.assertNotIn("idempotency-key", self.stub.sent("createTimeline")[-1].headers)
                self.assertEqual(self.pending(), [])

    def test_a_different_request_does_not_make_an_earlier_one_forgotten(self):
        for operation, one, two in (
                ("createPreference", CREATE, ["preference", "create", "--weight", "cost=1"]),
                ("createTimeline", ["timeline", "create", "--name", "a"], ["timeline", "create", "--name", "b"])):
            with self.subTest(operation):
                self.stub.script[operation] = ["cut"]
                self.run_cli(*one, retries=0)
                self.assertEqual(self.run_cli(*two).code, 0)
                self.assertEqual([e["operation"] for e in self.pending()].count(operation), 1)
                self.stub.script[operation] = ["cut"]
                self.run_cli(*two, retries=0)
                self.assertEqual([e["operation"] for e in self.pending()].count(operation), 2)

    def test_no_other_key_address_or_member_order_gets_round_it(self):
        self.stub.always["createPreference"] = "cut"
        body = example("preference-create")["request"]["body"]
        self.run_cli("preference", "create", "--file", self.file("a.json", body), "--key", "mine", retries=0)
        turned = self.file("b.json", dict(reversed(list(body.items()))))
        result = self.run_cli("preference", "create", "--file", turned, "--key", "other")
        self.assertEqual(result.code, 2, result.err)
        self.assertIn("'pending drop mine'", result.err)
        self.assertEqual(len(self.stub.sent("createPreference")), 1)
        self.stub.always["createPreference"] = None
        url = self.stub.url.replace("127.0.0.1", "localhost")
        result = self.run_cli("--url", url, "preference", "create", "--file", turned)
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(len(self.keys_and_bodies("createPreference")), 1)
        self.assertEqual(self.pending(), [])

    def test_a_4xx_that_is_not_retryable_committed_nothing(self):
        self.stub.always["submitSimulatedAction"] = "simulated-action-revoked"
        self.assertEqual(self.run_cli(*SIMULATE).code, 3)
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
