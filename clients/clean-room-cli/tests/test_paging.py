"""Pages and cursors of Events, Projections and exports."""
from .stub import StubCase, example, from_example
from .test_commands import TIMELINE, EXPORT, PREVIEW, ENSEMBLE
from .test_problems import problem


def events_page(first, last, following, cursor=None):
    events = [{"id": "01JC0GATEWAYW9EVENT%07d" % n, "entity": "01JC0GATEWAYF1XTVREACT0R00",
               "event_type": "x", "seq": n, "payload_hex": ""} for n in range(first, last + 1)]
    return 200, {"events": events, "next_from_seq": following, "next_cursor": cursor}


class Paging(StubCase):
    def test_events_follow_next_from_seq(self):
        self.stub.script["listEvents"] = [events_page(1, 2, 3), events_page(5, 6, 9), events_page(9, 9, None)]
        result = self.run_cli("timeline", "events", TIMELINE, "--all", "--limit", "2")
        self.assertEqual([e["seq"] for e in result.doc["data"]["events"]], [1, 2, 5, 6, 9])
        self.assertEqual([r.target.split("?")[1] for r in self.stub.sent("listEvents")],
                         ["from_seq=0&limit=2", "from_seq=3&limit=2", "from_seq=9&limit=2"])

    def test_one_page_says_more_follows(self):
        self.stub.script["listEvents"] = ["pagination-first-page"]
        result = self.run_cli("timeline", "events", TIMELINE)
        self.assertIn("--from-seq 2", " ".join(result.doc["notes"]))

    def test_cursor_is_passed_back_unchanged_and_stale_is_explained(self):
        cursor = example("pagination-first-page")["response"]["body"]["next_cursor"]
        self.stub.script["listEvents"] = ["pagination-cursor-page", "pagination-stale-cursor"]
        self.assertEqual(self.run_cli("timeline", "events", TIMELINE, "--cursor", cursor).code, 0)
        self.assertEqual(self.stub.sent("listEvents")[0].target.split("cursor=")[1], cursor)
        result = self.run_cli("timeline", "events", TIMELINE, "--cursor", cursor)
        self.assertEqual(result.code, 3)
        self.assertEqual(result.doc["problem"]["code"], "append-conflict")

    def test_paging_that_does_not_advance_is_refused(self):
        self.stub.always["listEvents"] = events_page(1, 2, 2)
        self.assertEqual(self.run_cli("timeline", "events", TIMELINE, "--all").code, 6)

    def test_projection_pages_keep_the_cut_and_renumber_withheld(self):
        body = from_example("projection-at-seq", {"timeline_id": TIMELINE})[1]
        cursor = "p1.%s.3.%s" % (TIMELINE, body["entries"][1]["entity_id"])
        self.stub.script["getProjection"] = [(200, dict(body, next_cursor=cursor)), (200, body)]
        result = self.run_cli("timeline", "projection", TIMELINE, "--all")
        self.assertEqual(result.code, 0, result.err)
        data = result.doc["data"]
        self.assertEqual(len(data["entries"]), 4)
        self.assertEqual([w["member"] for w in data["availability"]["withheld"]],
                         ["/entries/1/value", "/entries/3/value"])
        self.assertIn("at_seq=3", self.stub.sent("getProjection")[1].target)
        self.assertIn("cursor=" + cursor, self.stub.sent("getProjection")[1].target)

    def test_export_pages_and_stale_cursor_restart(self):
        first = from_example("export-page-with-cursor")[1]
        rest = from_example("export-exported")[1]
        rest = dict(rest, members=rest["members"][2:])
        stale = problem("append-conflict", 409, False)
        self.stub.script["getExport"] = [(200, first), stale, (200, first), (200, rest)]
        result = self.run_cli("export", "get", EXPORT, "--all")
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual([m["index"] for m in result.doc["data"]["members"]], [0, 1, 2])
        targets = [r.target for r in self.stub.sent("getExport")]
        self.assertTrue(targets[1].endswith("cursor=" + first["next_cursor"]))
        self.assertNotIn("cursor", targets[2])

    def evidence(self, seqs, areas, next_cursor=None, knowledge_cursor=None):
        body = from_example("evidence-partial-forks")[1]
        reaction, knowledge = body["reactions"][0], body["knowledge"][0]
        return 200, dict(body, reactions=[dict(reaction, seq=n) for n in seqs],
                         knowledge=[dict(knowledge, writes=["area-%d" % n]) for n in areas],
                         next_cursor=next_cursor, knowledge_next_cursor=knowledge_cursor)

    def test_evidence_pages_its_two_lists_separately(self):
        self.stub.script["getPreviewEvidence"] = [
            self.evidence([4], [1], "r2", "k2"),
            self.evidence([5], [2], "r3", None),
            self.evidence([6], [1], None, "ignored"),  # knowledge restarts without its cursor
        ]
        result = self.run_cli("preview", "evidence", PREVIEW, "--ensemble", ENSEMBLE, "--all")
        self.assertEqual(result.code, 0, result.err)
        data = result.doc["data"]
        self.assertEqual([r["seq"] for r in data["reactions"]], [4, 5, 6])
        self.assertEqual([k["writes"][0] for k in data["knowledge"]], ["area-1", "area-2"])
        self.assertEqual((data["next_cursor"], data["knowledge_next_cursor"]), (None, None))
        targets = [r.target.split("?")[1] for r in self.stub.sent("getPreviewEvidence")]
        self.assertTrue(targets[1].endswith("cursor=r2&knowledge_cursor=k2"))
        self.assertNotIn("knowledge_cursor", targets[2])

    def test_evidence_restarts_when_a_generation_changes(self):
        for code in ("mixed-fork-generation", "append-conflict"):
            with self.subTest(code):
                self.stub.requests.clear()
                self.stub.script["getPreviewEvidence"] = [
                    self.evidence([4], [1], "r2"), problem(code, 409, False), self.evidence([9], [1])]
                result = self.run_cli("preview", "evidence", PREVIEW, "--ensemble", ENSEMBLE, "--all")
                self.assertEqual(result.code, 0, result.err)
                self.assertEqual([r["seq"] for r in result.doc["data"]["reactions"]], [9])
                self.assertNotIn("cursor=", self.stub.sent("getPreviewEvidence")[2].target)
