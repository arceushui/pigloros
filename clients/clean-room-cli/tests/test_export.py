"""Saving an export, and the BLAKE3 it needs for member 0."""
import copy
import glob
import json
import os

from pigloros_client import blake3
from pigloros_client.export import MANIFEST_DOMAIN, MEMBER_DOMAIN

from .stub import CONTRACT, StubCase, example
from .test_commands import EXPORT
from .test_problems import problem

MANIFEST, DATA = b"manifest" * 300, b"events"


class Blake3(StubCase):
    def test_published_vectors(self):
        # Official BLAKE3 test vectors (input bytes i % 251), first 8 bytes.
        for length, start in ((0, "af1349b9f5f9a1a6"), (1, "2d3adedff11b61f1"), (1024, "42214739f095a406"),
                              (1025, "d00278ae47eb27b3"), (2049, "5f4d72f40d7a5f82"), (8192, "aae792484c8efe4f"),
                              (31744, "62b6960e1a44bcc1")):
            self.assertEqual(blake3.hexdigest(bytes(i % 251 for i in range(length)))[:16], start, length)

    def test_key_digests_of_the_contract(self):
        checked = 0
        for path in glob.glob(str(CONTRACT / "examples" / "*.json")):
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
            key = data["request"].get("headers", {}).get("Idempotency-Key")
            digest = (data["response"].get("body") or {}).get("idempotency_key_digest")
            if key and digest and len(set(digest)) > 2:  # others are placeholders like 4141...
                self.assertEqual(blake3.hexdigest(key.encode()), digest, path)
                checked += 1
        self.assertGreaterEqual(checked, 5)


class Save(StubCase):
    def listing(self, manifest=MANIFEST):
        body = copy.deepcopy(example("export-exported")["response"]["body"])
        body["repro_manifest"].update(digest=blake3.hexdigest(MANIFEST_DOMAIN + manifest),
                                      byte_size=len(manifest))
        body["members"] = body["members"][:2]
        body["member_count"] = 2
        body["members"][0]["byte_size"] = len(manifest)
        body["members"][1].update(byte_size=len(DATA), digest=blake3.hexdigest(MEMBER_DOMAIN + DATA))
        return 200, body

    def members(self, request):
        data = MANIFEST if request.params["member_index"] == "0" else DATA
        return 200, data, {"Content-Type": "application/cbor"}

    def setUp(self):
        super().setUp()
        self.stub.always.update(getExport=self.listing(), getExportMember=self.members)
        self.dir = os.path.join(self.tmp, "out")

    def save(self):
        return self.run_cli("export", "save", EXPORT, "--dir", self.dir)

    def read(self, name):
        with open(os.path.join(self.dir, name), "rb") as handle:
            return handle.read()

    def test_exact_bytes_under_the_member_index(self):
        result = self.save()
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual((self.read("members/0.cbor"), self.read("members/1.cbor")), (MANIFEST, DATA))
        self.assertEqual(os.stat(os.path.join(self.dir, "members", "0.cbor")).st_mode & 0o777, 0o600)
        self.assertEqual([r.operation for r in self.stub.requests if r.operation != "getSession"],
                         ["getExport", "getExportMember", "getExportMember"])
        self.assertTrue(self.stub.sent("getExportMember")[-1].target.endswith("/members/0"))

    def test_an_erasure_in_between_starts_again(self):
        self.stub.script["getExport"] = [self.listing(b"the manifest before the erasure")]
        result = self.save()
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(len(self.stub.sent("getExport")), 2)

    def test_a_manifest_that_never_matches_saves_nothing(self):
        self.stub.always["getExport"] = self.listing(b"other")
        result = self.save()
        self.assertEqual(result.code, 6, result.err)
        self.assertFalse(os.path.exists(self.dir))

    def test_a_listed_member_without_bytes_makes_it_incomplete(self):
        status, body, _ = problem("deleted", 403, False)
        self.stub.script["getExportMember"] = [(status, body)]
        result = self.save()
        self.assertEqual(result.code, 9, result.err)
        self.assertEqual(result.doc["data"]["missing"], [1])
        self.assertIn("INCOMPLETE", " ".join(result.doc["notes"]))
        self.assertEqual(os.listdir(os.path.join(self.dir, "members")), ["0.cbor"])

    def test_nothing_is_overwritten(self):
        os.makedirs(self.dir)
        with open(os.path.join(self.dir, "0.cbor"), "w") as handle:
            handle.write("mine")
        self.assertEqual(self.save().code, 2)
        self.assertEqual(self.stub.requests, [])
        self.assertEqual(self.read("0.cbor"), b"mine")
