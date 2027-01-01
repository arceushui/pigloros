"""A large history: a series of volumes, made, saved and resumed."""
import copy
import json
import os
import shutil
from unittest import mock

from pigloros_client import blake3
from pigloros_client.export import MANIFEST_DOMAIN, MEMBER_DOMAIN

from .stub import StubCase, example, from_example
from .test_commands import CONSENT
from .test_golden import ARGS, GoldenPath
from .test_problems import problem

INCLUDE = ["events", "revisions", "ensemble"]


def ident(number):
    return "01JC0GATEWAYW90EXP0RT%05d" % number


def data(volume, index):
    return b"volume %d member %d" % (volume, index)


class Series:
    """A Gateway whose export of this subject takes `size` volumes."""

    def __init__(self, stub, size, made=1):
        self.size, self.made, self.keys = size, made, {}
        stub.always.update(createExport=self.create, getExport=self.get, getExportMember=self.member)

    def listing(self, volume):
        body = copy.deepcopy(example("export-exported")["response"]["body"])
        body["members"] = body["members"][:2]
        for member in body["members"]:
            index = member["index"]
            domain = MEMBER_DOMAIN if index else MANIFEST_DOMAIN
            member.update(byte_size=len(data(volume, index)), digest=blake3.hexdigest(domain + data(volume, index)))
        body.update(id=ident(volume), include=INCLUDE, member_count=2)
        body["repro_manifest"].update(digest=body["members"][0]["digest"], byte_size=len(data(volume, 0)))
        body["series"] = {"series_id": ident(1), "volume": volume, "more": volume < self.size,
                          "next_export_id": ident(volume + 1) if volume < self.made else None}
        return body

    def get(self, request):
        return 200, self.listing(int(request.params["export_id"][-5:]))

    def create(self, request):
        before = request.json().get("continue_from")
        volume = int(before[-5:]) + 1 if before else 1
        key = request.headers["idempotency-key"]
        if volume <= self.made and before and self.keys.get(volume) != key:
            status, body, _ = problem("idempotency-conflict", 409, False)
            return status, body
        self.made, self.keys[volume] = max(self.made, volume), key
        _, receipt, _ = from_example("export-admitted")
        return 202, dict(receipt, request_id=ident(volume), operation_id=ident(volume))

    def member(self, request):
        volume = int(request.params["export_id"][-5:])
        return 200, data(volume, int(request.params["member_index"])), {"Content-Type": "application/cbor"}


def creations(stub):
    return [(r.json().get("continue_from"), r.headers["idempotency-key"]) for r in stub.sent("createExport")]


class SavingASeries(StubCase):
    def setUp(self):
        super().setUp()
        self.series = Series(self.stub, 3)
        self.dir = os.path.join(self.tmp, "all")

    def save(self, start=1, *extra, **kwargs):
        return self.run_cli("export", "save", ident(start), "--series", "--dir", self.dir, *extra, **kwargs)

    def assert_complete(self, volumes=3):
        for volume in range(1, volumes + 1):
            for index in (0, 1):
                with open(os.path.join(self.dir, "volume-%04d" % volume, "members", "%d.cbor" % index), "rb") as f:
                    self.assertEqual(f.read(), data(volume, index))
        with open(os.path.join(self.dir, "volumes.json")) as handle:
            index = json.load(handle)
        self.assertTrue(index["complete"])
        self.assertEqual([v["export_id"] for v in index["volumes"]], [ident(n) for n in range(1, volumes + 1)])
        self.assertEqual(sorted(os.listdir(self.dir)),
                         ["volume-%04d" % n for n in range(1, volumes + 1)] + ["volumes.json"])

    def test_every_volume_is_made_and_saved(self):
        result = self.save()
        self.assertEqual(result.code, 0, result.err)
        self.assert_complete()
        self.assertEqual([c[0] for c in creations(self.stub)], [ident(1), ident(2)])
        for request in self.stub.sent("createExport"):
            self.assertEqual(request.json()["include"], INCLUDE)

    def test_starting_from_a_later_volume_still_saves_from_the_first(self):
        self.series.made = 3
        self.assertEqual(self.save(3).code, 0)
        self.assert_complete()
        self.assertEqual(creations(self.stub), [])

    def test_one_volume_alone_is_not_called_complete(self):
        result = self.run_cli("export", "save", ident(1), "--dir", self.dir)
        self.assertEqual(result.code, 9, result.err)
        self.assertIn("ONE VOLUME", " ".join(result.doc["notes"]))
        self.assertTrue(os.path.exists(os.path.join(self.dir, "members", "0.cbor")))
        self.assertIn("--continue-from", " ".join(self.run_cli("export", "get", ident(1)).doc["notes"]))

    def test_busy_and_slow_answers_are_tried_again_without_a_second_volume(self):
        create = [problem(code, status, True) for code, status in (
            ("resource-limit-exceeded", 429), ("temporarily-unavailable", 503), ("temporarily-unavailable", 504))]
        self.stub.script["createExport"] = [(s, b) for s, b, _ in create * 2]
        self.stub.script["getExportMember"] = [problem("temporarily-unavailable", 503, True)[:2]] * 5
        result = self.save(retries=1)
        self.assertEqual(result.code, 0, result.err)
        self.assert_complete()
        keys = {}
        for before, key in creations(self.stub):
            keys.setdefault(before, set()).add(key)
        self.assertEqual(len(keys[ident(1)]), 1)
        self.assertEqual(self.pending(), [])

    def test_a_stopped_save_goes_on_where_it_was(self):
        self.stub.script["createExport"] = [self.series.create] + ["export-build-busy"] * 20
        result = self.save(retries=0)
        self.assertEqual(result.code, 4, result.err)
        self.assertIn("INCOMPLETE: 2 volume(s)", result.err)
        self.stub.script["createExport"] = []
        self.stub.requests.clear()
        result = self.save()
        self.assertEqual(result.code, 0, result.err)
        self.assert_complete()
        fetched = {r.params["export_id"] for r in self.stub.sent("getExportMember")}
        self.assertEqual(fetched, {ident(3)})

    def test_a_lost_answer_keeps_the_key(self):
        self.stub.script["createExport"] = ["cut"]
        self.assertEqual(self.save().code, 0)
        keys = [key for before, key in creations(self.stub) if before == ident(1)]
        self.assertEqual((len(keys), len(set(keys))), (2, 1))

    def test_a_volume_someone_else_made_is_used(self):
        def taken(request):
            self.series.made = 2
            return "export-continue-conflict"

        self.stub.script["createExport"] = [taken]
        result = self.save()
        self.assertEqual(result.code, 0, result.err)
        self.assert_complete()

    def refuse(self, times=1):
        status, body, _ = problem("deleted", 403, False)
        self.stub.script["getExportMember"] = [(status, body)] * times

    def member(self, volume=1, name="members/1.cbor"):
        return os.path.join(self.dir, "volume-%04d" % volume, *name.split("/"))

    def content(self, path):
        with open(path, "rb") as handle:
            return handle.read()

    def test_a_volume_saved_with_an_unreadable_member_is_fetched_again(self):
        self.refuse()
        result = self.save()
        self.assertEqual(result.code, 9, result.err)
        self.assertIn("Run the same command again later", " ".join(result.doc["notes"]))
        self.stub.requests.clear()
        result = self.save()
        self.assertEqual(result.code, 0, result.err)
        self.assert_complete()
        self.assertEqual({r.params["export_id"] for r in self.stub.sent("getExportMember")}, {ident(1)})

    def test_a_member_that_stays_unreadable_keeps_the_series_incomplete_and_the_files(self):
        def gone(request):
            if request.params["member_index"] == "1":
                return problem("deleted", 403, False)[:2]
            return self.series.member(request)

        self.stub.script["getExportMember"] = [gone] * 100
        for _ in range(3):
            result = self.save()
            self.assertEqual(result.code, 9, result.err)
            self.assertIn("INCOMPLETE", " ".join(result.doc["notes"]))
            self.assertTrue(os.path.exists(self.member(name="members/0.cbor")))
        self.assertFalse([n for n in os.listdir(self.dir) if ".old-" in n or n.startswith(".partial")])

    def test_a_damaged_or_deleted_file_is_noticed_and_fetched_again(self):
        self.assertEqual(self.save().code, 0)
        whole = self.content(self.member(2))

        def cut(path):
            with open(path, "r+b") as handle:
                handle.truncate(3)

        def flip(path):
            with open(path, "r+b") as handle:
                handle.write(b"X")

        def folder(path):
            shutil.rmtree(os.path.dirname(os.path.dirname(path)))

        for number, harm in enumerate((cut, flip, os.remove, folder), 1):
            with self.subTest(harm=harm.__name__):
                harm(self.member(2))
                result = self.save()
                self.assertEqual(result.code, 0, result.err)
                self.assertIn("volume 2: saved files are damaged or missing", result.err)
                self.assertEqual(self.content(self.member(2)), whole)

    def test_damage_the_gateway_cannot_repair_is_reported_and_nothing_good_is_removed(self):
        self.assertEqual(self.save().code, 0)
        os.remove(self.member())
        manifest = self.content(self.member(name="members/0.cbor"))

        def gone(request):
            if request.params["member_index"] == "1":
                return problem("deleted", 403, False)[:2]
            return self.series.member(request)

        self.stub.script["getExportMember"] = [gone] * 100
        for _ in range(2):
            result = self.save()
            self.assertEqual(result.code, 9, result.err)
            self.assertIn("use a new --dir", " ".join(result.doc["notes"]))
        kept = os.path.join(self.dir, "volume-0001.old-1", "members", "0.cbor")
        self.assertEqual(self.content(kept), manifest)

    def test_a_volume_an_earlier_version_saved_is_checked_too(self):
        self.assertEqual(self.save().code, 0)
        path = os.path.join(self.dir, "volumes.json")
        index = json.loads(self.content(path))
        for volume in index["volumes"]:
            del volume["files"], volume["lost"]
        with open(path, "w") as handle:
            json.dump(index, handle)
        self.stub.requests.clear()
        self.assertEqual(self.save().code, 0)
        self.assertEqual(self.stub.sent("getExportMember"), [])
        os.remove(self.member(3))
        result = self.save()
        self.assertEqual(result.code, 0, result.err)
        self.assertTrue(os.path.exists(self.member(3)))

    def test_an_index_that_cannot_be_written_at_the_end_is_an_ordinary_error(self):
        replace, calls = os.replace, []

        def full(source, target):
            if target.endswith("volumes.json"):
                calls.append(target)
                if len(calls) == 4:  # three volumes, then the closing write
                    raise OSError(28, "No space left on device")
            return replace(source, target)

        with mock.patch("os.replace", full):
            result = self.save()
        self.assertEqual(result.code, 2, result.err)
        self.assertIn("INCOMPLETE", result.err)
        self.assertIn("No space left", result.err)
        self.assertNotIn("internal client error", result.err)
        self.assertFalse([n for n in os.listdir(self.dir) if n.startswith(".partial")])
        self.assertEqual(self.save().code, 0)
        self.assert_complete()

    def test_a_volume_that_does_not_follow_is_refused(self):
        original = self.series.listing

        def other(volume):
            body = original(volume)
            if volume == 2:
                body["series"]["series_id"] = ident(9)
            return body

        self.series.listing = other
        result = self.save()
        self.assertEqual(result.code, 6, result.err)
        self.assertEqual(sorted(os.listdir(self.dir)), ["volume-0001", "volumes.json"])

    def test_an_export_without_its_series_cannot_be_called_complete(self):
        body = self.series.listing(1)
        del body["series"]
        self.stub.always["getExport"] = (200, body)
        self.assertEqual(self.run_cli("export", "save", ident(1), "--dir", self.dir).code, 6)
        self.assertFalse(os.path.exists(self.dir))

    def test_the_folder_of_another_series_or_thing_is_not_written_into(self):
        self.assertEqual(self.save().code, 0)
        other = self.series.listing(1)
        other["series"]["series_id"] = ident(7)
        other["id"] = ident(7)
        self.stub.script["getExport"] = [(200, other)]
        self.assertEqual(self.save(7).code, 2)
        self.file("mine", "x")
        self.assertEqual(self.run_cli("export", "save", ident(1), "--series", "--dir", self.tmp).code, 2)

    def test_create_the_next_volume_by_hand(self):
        result = self.run_cli("export", "create", "--continue-from", ident(1), "--acknowledge-external-copies")
        self.assertEqual(result.code, 0, result.err)
        sent = self.stub.sent("createExport")[0].json()
        self.assertEqual((sent["continue_from"], sent["include"]), (ident(1), INCLUDE))
        self.assertEqual(result.doc["data"]["request_id"], ident(2))

    def test_published_continuation_answers(self):
        for name, code in (("export-continued", 0), ("export-continue-refused", 3),
                           ("export-continue-not-found", 3), ("export-continue-conflict", 3)):
            with self.subTest(name):
                self.stub.always["createExport"] = name
                result = self.run_cli("export", "create", "--continue-from", ident(1), "--include", "events",
                                      "--acknowledge-external-copies")
                self.assertEqual(result.code, code, result.err)
        self.stub.always["getExport"] = "export-series-volume"
        self.assertIn("MORE", " ".join(self.run_cli("export", "get", ident(2)).doc["notes"]))


class WalkthroughWithASeries(GoldenPath):
    """Nothing may be revoked or erased before every volume is read or saved."""

    def setUp(self):
        super().setUp()
        self.series = Series(self.stub, 2, made=0)

    def order(self):
        return [r.operation for r in self.stub.requests]

    def test_all_volumes_are_read_before_anything_is_erased(self):
        result = self.run_cli(*ARGS)
        self.assertEqual(result.code, 0, result.err)
        order = self.order()
        self.assertEqual((order.count("createExport"), order.count("getExportMember")), (2, 4))
        self.assertLess(max(i for i, o in enumerate(order) if o == "getExportMember"), order.index("revokeConsent"))

    def test_all_volumes_are_saved(self):
        directory = os.path.join(self.tmp, "export")
        result = self.run_cli(*ARGS, "--save-export", directory)
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(sorted(os.listdir(directory)), ["volume-0001", "volume-0002", "volumes.json"])

    def test_no_erasure_when_a_volume_cannot_be_made(self):
        def second_fails(request):
            if request.json().get("continue_from"):
                return "export-build-busy"
            return self.series.create(request)

        self.stub.always["createExport"] = second_fails
        for extra in ([], ["--save-export", os.path.join(self.tmp, "export")]):
            with self.subTest(saving=bool(extra)):
                result = self.run_cli(*ARGS, *extra, retries=0)
                self.assertEqual(result.code, 4, result.err)
                self.assertEqual(self.stub.sent("revokeConsent") + self.stub.sent("requestErasure"), [])


# Only the walkthrough tests written here are run against the series.
for name in dir(GoldenPath):
    if name.startswith("test_") and name not in vars(WalkthroughWithASeries):
        setattr(WalkthroughWithASeries, name, None)
del GoldenPath
