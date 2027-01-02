"""Replay, and the signed, saved export of the current contract."""
import copy
import json
import os

from pigloros_client import blake3, shapes

from .stub import OPENAPI, StubCase, example
from .test_commands import EXPORT, TIMELINE, known
from .test_problems import problem

REPLAY = "01JC0GATEWAYW90REP1AY00001"
DIGEST = "10" * 32
CREATE = ["replay", "create", "--export", EXPORT, "--timeline", TIMELINE, "--manifest-digest", DIGEST]


class Replays(StubCase):
    def test_create_sends_the_published_request_and_names_the_replay_from_its_url(self):
        result = self.run_cli(*CREATE)
        self.assertEqual(result.code, 0, result.err)
        sent = self.stub.sent("createReplay")[0]
        published = example("replay-admitted")["request"]["body"]
        self.assertEqual(sent.json(), dict(known("CreateReplayRequest", published),
                                           export_id=EXPORT, timeline_id=TIMELINE))
        self.assertIn("idempotency-key", sent.headers)
        # request_id is another id than the Replay's in the published receipt.
        self.assertNotEqual(result.doc["data"]["request_id"], REPLAY)
        self.assertEqual(result.doc["replay_id"], REPLAY)
        self.assertTrue(result.doc["simulated"])

    def test_a_lost_answer_is_retried_with_the_same_key_and_body(self):
        self.stub.script["createReplay"] = ["cut"]
        self.assertEqual(self.run_cli(*CREATE, retries=0).code, 5)
        key = self.pending()[0]["key"]
        result = self.run_cli("pending", "retry", key)
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(result.doc["replay_id"], REPLAY)
        first, second = self.stub.sent("createReplay")
        self.assertEqual((first.body, first.headers["idempotency-key"]),
                         (second.body, second.headers["idempotency-key"]))

    def test_a_receipt_that_names_no_replay_is_not_accepted(self):
        body = dict(example("replay-admitted")["response"]["body"], operation_url="/v1/forks/" + REPLAY)
        self.stub.always["createReplay"] = (202, body)
        result = self.run_cli(*CREATE)
        self.assertEqual(result.code, 6, result.err)
        self.assertEqual(len(self.pending()), 1)

    def test_published_refusals(self):
        for name, code in (("replay-artifact-missing", "artifact-missing"),
                           ("replay-claim-insufficient", "replay-claim-insufficient"),
                           ("replay-incompatible-profile", "incompatible-profile")):
            with self.subTest(name):
                self.stub.always["createReplay"] = name
                result = self.run_cli(*CREATE)
                self.assertEqual(result.code, 3, result.err)
                self.assertEqual(result.doc["problem"]["code"], code)

    def test_only_the_four_listed_claims_can_be_asked_for(self):
        published = OPENAPI["components"]["schemas"]["CreateReplayRequest"]["properties"]["minimum_replay_claim"]
        for claim in published["enum"]:
            self.assertEqual(self.run_cli(*CREATE, "--minimum-claim", claim).code, 0, claim)
        self.stub.requests.clear()
        body = dict(example("replay-admitted")["request"]["body"], minimum_replay_claim="incompatible-profile")
        for argv in (CREATE + ["--minimum-claim", "incompatible-profile"],
                     ["replay", "create", "--file", self.file("r.json", body)]):
            self.assertEqual(self.run_cli(*argv).code, 2)
        self.assertEqual(self.stub.requests, [])

    def test_failure_statuses_of_reading_a_replay(self):
        for status, code, retryable, exit_code, sends in (
                (500, "internal-safe-failure", False, 3, 1), (504, "temporarily-unavailable", True, 4, 3),
                (410, "deleted", False, 3, 1)):
            with self.subTest(status):
                self.stub.requests.clear()
                reply = problem(code, status, retryable)
                self.stub.always["getReplay"] = reply
                result = self.run_cli("replay", "get", REPLAY)
                self.assertEqual(result.code, exit_code, result.err)
                self.assertEqual(result.doc["problem"]["status"], status)
                self.assertEqual(len(self.stub.sent("getReplay")), sends)

    def get(self, reply):
        self.stub.always["getReplay"] = reply
        return self.run_cli("replay", "get", REPLAY, "--wait", "--wait-timeout", "0")

    def test_published_states(self):
        for name, code, note in (("replay-complete", 0, "Verification verified-exact"),
                                 ("replay-degraded", 0, "DEGRADED"),
                                 ("replay-failed", 9, "input-changed")):
            with self.subTest(name):
                result = self.get(name)
                self.assertEqual(result.code, code, result.err)
                self.assertIn(note, " ".join(result.doc["notes"]))

    def test_complete_but_not_verified_is_not_success(self):
        body = example("replay-complete")["response"]["body"]
        for outcome in ("diverged", "invalid-manifest"):
            with self.subTest(outcome):
                result = self.get((200, dict(body, id=REPLAY, verification_outcome=outcome)))
                self.assertEqual(result.code, 9, result.err)
                self.assertIn("NOT", " ".join(result.doc["notes"]))


class SavedExport(StubCase):
    MEMBERS = [b"manifest", b"events", b"replay records"]

    def listing(self, signed=True):
        body = copy.deepcopy(example("export-signed" if signed else "export-exported")["response"]["body"])
        for member, data in zip(body["members"], self.MEMBERS):
            domain = b"Manifest.v3" if member["index"] == 0 else b"Member.v1"
            member.update(byte_size=len(data), digest=blake3.hexdigest(b"PiglorOS.GatewayExport" + domain + b"\0" + data))
        body["members"][2]["class"] = "repro-manifest"  # the replay records
        body["repro_manifest"].update(digest=body["members"][0]["digest"], byte_size=len(self.MEMBERS[0]))
        return body

    def save(self, body):
        self.stub.always.update(getExport=(200, body), getExportMember=lambda r: (
            200, self.MEMBERS[int(r.params["member_index"])], {"Content-Type": "application/cbor"}))
        self.dir = os.path.join(self.tmp, "out")
        return self.run_cli("export", "save", EXPORT, "--dir", self.dir)

    def files(self):
        return sorted(os.path.relpath(os.path.join(at, name), self.dir)
                      for at, _, names in os.walk(self.dir) for name in names)

    def test_the_contracts_layout(self):
        body = self.listing()
        result = self.save(body)
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(self.files(), ["members/0.cbor", "members/1.cbor", "members/2.cbor", "signature.json"])
        self.assertEqual(result.doc["data"]["files"], self.files())
        with open(os.path.join(self.dir, "signature.json")) as handle:
            # Members a later contract adds are not ones this client knows to keep.
            self.assertEqual(json.load(handle), shapes.validate("Export", body)["manifest_signature"])
        for path, mode in (("members", 0o700), ("signature.json", 0o600), ("members/2.cbor", 0o600)):
            self.assertEqual(os.stat(os.path.join(self.dir, path)).st_mode & 0o777, mode, path)

    def test_an_unsigned_export_has_no_signature_file_and_says_so(self):
        result = self.save(self.listing(signed=False))
        self.assertEqual(result.code, 0, result.err)
        self.assertNotIn("signature.json", self.files())
        self.assertIn("UNSIGNED", " ".join(result.doc["notes"]))

    def test_signature_and_manifest_must_agree(self):
        missing = self.listing()
        del missing["manifest_signature"]
        extra = self.listing(signed=False)
        extra["manifest_signature"] = self.listing()["manifest_signature"]
        for body in (missing, extra):
            with self.subTest(signature=body["repro_manifest"]["signature"]):
                result = self.save(body)
                self.assertEqual(result.code, 6, result.err)
                self.assertFalse(os.path.exists(self.dir))

    def test_the_signature_is_shown_by_export_get(self):
        self.stub.always["getExport"] = "export-signed"
        result = self.run_cli("export", "get", EXPORT)
        self.assertEqual(result.doc["data"]["manifest_signature"]["algorithm"], "ed25519")
