"""Other hosts, local files, erasures, inconsistent pages and tampered records."""
import copy
import json
import os
import shutil
import unittest
from unittest import mock

from pigloros_client import api, blake3, transport
from pigloros_client.errors import ClientError
from pigloros_client.pending import Pending
from pigloros_client.export import MANIFEST_DOMAIN, MEMBER_DOMAIN

from .stub import StubCase, example, from_example
from .test_commands import CONSENT, ENSEMBLE, EXPORT, PREVIEW, TIMELINE
from .test_golden import ARGS, action
from .test_problems import problem

ERASE = ["erasure", "request", "--scope", "private-subject-data", "--impact-acknowledged"]
CREATE = ["preference", "create", "--weight", "nature=800000"]
REMOTE = ["--url", "http://192.0.2.1:8080"]


class OtherHosts(StubCase):
    def test_nothing_about_the_person_is_sent_to_another_computer(self):
        for argv in (["session", "show"], CREATE, ERASE, ["timeline", "create", "--name", "t"],
                     ["ledger", "predict", "--file", self.file("p", {
                         "title": "t", "statement": "s", "predicted_outcome": "o", "confidence": 0.5,
                         "made_at": "a", "resolve_by": "b", "osf_link": "c"})],
                     ["export", "save", EXPORT, "--dir", os.path.join(self.tmp, "out")], ARGS):
            for url in (REMOTE, ["--url", "https://gateway.example"]):
                with self.subTest(argv=argv[:2], url=url):
                    # A request that did leave would end as "unreachable", not as a usage error.
                    result = self.run_cli(*url, "--timeout", "0.2", *argv, retries=0)
                    self.assertEqual(result.code, 2, result.err)
                    self.assertIn("only for a Gateway on this computer", result.err)
        self.assertEqual(self.pending(), [])

    def test_the_environment_variable_is_held_to_the_same_rule(self):
        with mock.patch.dict(os.environ, PIGLOROS_URL="http://192.0.2.1:8080"):
            args = ["--actor", "01JC0GATEWAYF1XTVREACT0R00", "--state-dir", self.tmp, "session", "show"]
            with mock.patch("sys.stderr"):
                self.assertEqual(api_main(args), 2)


def api_main(args):
    from pigloros_client import cli
    return cli.main(args)


class LocalFiles(StubCase):
    def mode(self, path):
        return os.stat(path).st_mode & 0o777

    def test_log_that_is_a_link_or_readable_by_others_is_refused_before_sending(self):
        target = self.file("target", "")
        os.chmod(target, 0o600)
        link = os.path.join(self.tmp, "link")
        os.symlink(target, link)
        readable = self.file("readable", "")
        os.chmod(readable, 0o644)
        for path in (link, readable):
            with self.subTest(path=os.path.basename(path)):
                result = self.run_cli("--log", path, "session", "show")
                self.assertEqual(result.code, 2, result.err)
        self.assertEqual(self.stub.requests, [])
        self.assertEqual(os.path.getsize(target), 0)
        new = os.path.join(self.tmp, "new.log")
        self.assertEqual(self.run_cli("--log", new, "session", "show").code, 0)
        self.assertEqual(self.mode(new), 0o600)

    def leave_unsettled(self):
        self.stub.script["createPreference"] = ["cut"]
        self.assertEqual(self.run_cli(*CREATE, retries=0).code, 5)
        folder = os.path.join(self.tmp, "state", "pending")
        return folder, os.path.join(folder, os.listdir(folder)[0])

    def rows(self):
        return self.run_cli("pending", "list").doc["data"]

    def test_links_and_large_files_in_the_state_folder_are_not_read(self):
        folder, path = self.leave_unsettled()
        outside = os.path.join(self.tmp, "outside.json")
        os.replace(path, outside)
        os.symlink(outside, path)
        self.assertEqual([r["damaged"] for r in self.rows()], ["it is a symbolic link"])
        with open(os.path.join(folder, "big.json"), "w") as handle:
            handle.write(" " * (4 * 1048576))
        self.assertIn("it is too large", [r["damaged"] for r in self.rows()])

    def test_a_linked_pending_folder_is_not_used(self):
        folder, _ = self.leave_unsettled()
        os.rename(folder, folder + ".real")
        os.symlink(folder + ".real", folder)
        self.assertEqual(self.run_cli("pending", "list").code, 2)
        count = len(self.stub.requests)
        self.assertEqual(self.run_cli(*CREATE).code, 2)
        self.assertEqual(len(self.stub.sent("createPreference")), 1, self.stub.requests[count:])

    def test_a_changed_record_is_not_sent(self):
        _, path = self.leave_unsettled()
        with open(path) as handle:
            entry = json.load(handle)
        key = entry["key"]
        for change in ({"body": entry["body"].replace("800000", "1")}, {"path": "/v1/option-specs"},
                       {"created": entry["created"] + 1}):
            with self.subTest(change=list(change)):
                with open(path, "w") as handle:
                    json.dump(dict(entry, **change), handle)
                self.assertNotEqual(self.run_cli("pending", "retry", key).code, 0)
        # With the check removed it still is not sent.
        with open(path, "w") as handle:
            json.dump({k: v for k, v in entry.items() if k != "check"}, handle)
        self.assertEqual(self.run_cli("pending", "retry", key).code, 2)
        self.assertEqual(len(self.stub.sent("createPreference")), 1)

    def test_a_damaged_record_blocks_a_second_key_until_it_is_dropped(self):
        _, path = self.leave_unsettled()
        with open(path) as handle:
            entry = json.load(handle)
        with open(path, "w") as handle:
            json.dump(dict(entry, body=entry["body"].replace("800000", "1")), handle)
        result = self.run_cli(*CREATE)
        self.assertEqual(result.code, 2, result.err)
        self.assertIn("may be this request", result.err)
        self.assertEqual(len(self.stub.sent("createPreference")), 1)
        self.assertEqual(self.run_cli("pending", "drop", entry["key"]).code, 0)
        self.assertEqual(self.run_cli(*CREATE).code, 0)

    def test_no_unusable_record_lets_the_request_go_out_under_a_new_key(self):
        def cut_short(path):
            with open(path, "r+") as handle:
                handle.truncate(20)

        def emptied(path):
            os.truncate(path, 0)

        def linked(path):
            os.replace(path, os.path.join(self.tmp, "moved"))
            os.symlink(os.path.join(self.tmp, "moved"), path)

        def dangling(path):
            os.remove(path)
            os.symlink(os.path.join(self.tmp, "nowhere"), path)

        def writable(path):
            os.chmod(path, 0o622)

        def unreadable(path):
            os.chmod(path, 0)

        def directory(path):
            os.remove(path)
            os.mkdir(path)

        def moved_elsewhere(path):
            with open(path) as handle:
                entry = json.load(handle)
            with open(path, "w") as handle:
                json.dump(dict(entry, path="/v1/option-specs"), handle)

        for damage in (cut_short, emptied, linked, dangling, writable, unreadable, directory, moved_elsewhere):
            with self.subTest(damage=damage.__name__):
                shutil.rmtree(os.path.join(self.tmp, "state"), ignore_errors=True)
                self.stub.requests.clear()
                _, path = self.leave_unsettled()
                damage(path)
                for argv in (CREATE, CREATE + ["--key", "another"], ERASE):
                    result = self.run_cli(*argv)
                    self.assertEqual(result.code, 2, result.err)
                    self.assertIn("may be this request", result.err)
                self.assertEqual([r.method for r in self.stub.requests if r.method == "POST"], ["POST"])

    def test_a_state_folder_that_is_a_link_or_open_to_others_is_refused(self):
        real = os.path.join(self.tmp, "real")
        os.mkdir(real, 0o700)
        state = os.path.join(self.tmp, "state")
        os.symlink(real, state)
        for given in (state, state + "/", state + "/.", state + "/x/.."):
            with self.subTest(given=given[len(self.tmp):]):
                for argv in (["pending", "list"], CREATE):
                    result = self.run_cli(*argv, "--state-dir", given)
                    self.assertEqual(result.code, 2, result.err)
        os.remove(state)
        os.mkdir(state)
        os.chmod(state, 0o777)
        self.assertEqual(self.run_cli("pending", "list").code, 2)
        self.assertEqual(self.run_cli(*CREATE).code, 2)
        self.assertEqual(self.stub.requests, [])
        self.assertEqual(os.listdir(real) + os.listdir(state), [])

    def test_the_state_folder_is_made_private_under_any_umask(self):
        old = os.umask(0o002)
        try:
            self.leave_unsettled()
        finally:
            os.umask(old)
        self.assertEqual(self.mode(os.path.join(self.tmp, "state")), 0o700)
        self.assertEqual(len(self.rows()), 1)

    def test_erasure_removes_damaged_and_half_written_files_but_not_link_targets(self):
        folder, _ = self.leave_unsettled()
        outside = self.file("outside", "keep me")
        for name, text in (("broken.json", "{"), ("half.tmp", "private")):
            with open(os.path.join(folder, name), "w") as handle:
                handle.write(text)
        os.symlink(outside, os.path.join(folder, "link.json"))
        erasure = copy.deepcopy(example("erasure-partial-failure")["response"]["body"])
        erasure["acknowledgements"]["classes"] = [{"class": "client-cache-signal", "required": 1, "positive": 1}]
        self.stub.always["getErasure"] = (200, dict(erasure, id=ENSEMBLE))
        self.assertEqual(self.run_cli("erasure", "status", ENSEMBLE).code, 0)
        self.assertEqual(os.listdir(folder), [])
        self.assertTrue(os.path.exists(outside))

    def test_a_rise_between_two_runs_drops_unsettled_requests(self):
        context = example("authoring-context-local")["response"]["body"]
        self.run_cli("session", "context")
        self.leave_unsettled()
        self.run_cli("session", "context")
        self.assertEqual(len(self.rows()), 1)
        self.stub.always["getAuthoringContext"] = (200, dict(context, redaction_generation=1))
        self.run_cli("session", "context")
        self.assertEqual(self.rows(), [])

    def test_an_export_generation_is_a_redaction_generation(self):
        self.run_cli("session", "context")
        self.leave_unsettled()
        listing = example("export-exported")["response"]["body"]
        self.stub.always["getExport"] = (200, dict(listing, id=EXPORT, generation=1))
        self.run_cli("export", "get", EXPORT)
        self.assertEqual(self.rows(), [])


class SavingExports(StubCase):
    MANIFEST, DATA = b"manifest", b"events"

    def setUp(self):
        super().setUp()
        body = copy.deepcopy(example("export-exported")["response"]["body"])
        body["repro_manifest"].update(digest=blake3.hexdigest(MANIFEST_DOMAIN + self.MANIFEST),
                                      byte_size=len(self.MANIFEST))
        body["members"], body["member_count"] = body["members"][:2], 2
        body["members"][0].update(byte_size=len(self.MANIFEST))
        body["members"][1].update(byte_size=len(self.DATA),
                                  digest=blake3.hexdigest(MEMBER_DOMAIN + self.DATA))
        self.data = self.DATA
        self.stub.always.update(getExport=(200, body), getExportMember=lambda r: (
            200, self.MANIFEST if r.params["member_index"] == "0" else self.data,
            {"Content-Type": "application/cbor"}))
        self.dir = os.path.join(self.tmp, "out")

    def save(self, path=None):
        return self.run_cli("export", "save", EXPORT, "--dir", path or self.dir)

    def test_other_bytes_of_the_listed_size_are_not_saved(self):
        self.data = b"EVENTS"
        result = self.save()
        self.assertEqual(result.code, 6, result.err)
        self.assertIn("members 1 did not match", result.err)
        self.assertFalse(os.path.exists(self.dir))

    def test_a_link_or_a_folder_others_can_read_is_refused(self):
        real = os.path.join(self.tmp, "real")
        os.mkdir(real, 0o700)
        os.symlink(real, self.dir)
        readable = os.path.join(self.tmp, "readable")
        os.mkdir(readable)
        os.chmod(readable, 0o755)
        for path in (self.dir, self.dir + "/", self.dir + "/.", self.dir + "//./", self.dir + "/sub/..",
                     readable):
            with self.subTest(path=path[len(self.tmp):]):
                self.assertEqual(self.save(path).code, 2)
        self.assertEqual(self.stub.requests, [])
        self.assertEqual(os.listdir(real) + os.listdir(readable), [])
        self.assertEqual(self.save(real).code, 0)


class Gateway(StubCase):
    def test_closed_erasure_admissions_are_a_refusal(self):
        self.stub.always["requestErasure"] = "erasure-admissions-closed"
        result = self.run_cli(*ERASE)
        self.assertEqual(result.code, 3, result.err)
        self.assertEqual(len(self.stub.sent("requestErasure")), 1)
        self.assertEqual([e["outcome"] for e in self.pending()], ["refused for now"])

    def test_but_not_after_a_lost_answer(self):
        self.stub.script["requestErasure"] = ["cut", "erasure-admissions-closed"]
        result = self.run_cli(*ERASE)
        self.assertEqual(result.code, 5, result.err)
        self.assertEqual(len(self.pending()), 1)

    def test_unsupported_version_is_never_retried(self):
        status, body, _ = problem("unsupported-version", 400, True)
        self.stub.always["getFork"] = (status, body)
        self.assertEqual(self.run_cli("fork", "get", "01JC0GATEWAYW90F0RK0000001").code, 7)
        self.assertEqual(len(self.stub.sent("getFork")), 1)

    def test_after_unsupported_version_the_same_request_is_never_sent_again(self):
        status, body, _ = problem("unsupported-version", 400, False)
        fork = ["fork", "get", "01JC0GATEWAYW90F0RK0000001"]
        for operation, argv in (("getFork", fork), ("createPreference", ["preference", "create", "--weight", "a=1"]),
                                ("createTimeline", ["timeline", "create", "--name", "t"])):
            with self.subTest(operation):
                self.stub.script[operation] = [(status, body)]
                result = self.run_cli(*argv)
                self.assertEqual(result.code, 7, result.err)
                self.assertIn("will not be sent again", result.err)
                for _ in range(2):
                    result = self.run_cli(*argv)
                    self.assertEqual(result.code, 7, result.err)
                    self.assertIn("unsupported", result.err)
                self.assertEqual(len(self.stub.sent(operation)), 1)
                self.assertEqual(self.pending(), [])
        # Another target or body is another request.
        self.run_cli("fork", "get", "01JC0GATEWAYW90F0RK0000002")
        self.assertEqual(len(self.stub.sent("getFork")), 2)
        self.assertEqual(self.run_cli("preference", "create", "--weight", "a=2").code, 0)

    def test_unsupported_version_after_a_lost_answer(self):
        status, body, _ = problem("unsupported-version", 400, False)
        self.stub.script["createPreference"] = ["cut", (status, body)]
        argv = ["preference", "create", "--weight", "a=1"]
        result = self.run_cli(*argv, "--key", "k-v")
        self.assertEqual(result.code, 5, result.err)
        for attempt in (argv, ["pending", "retry", "k-v"]):
            self.assertEqual(self.run_cli(*attempt).code, 7)
        self.assertEqual(len(self.stub.sent("createPreference")), 2)
        self.assertEqual(len(self.pending()), 1)

    def test_evidence_lists_may_use_the_same_cursor_string(self):
        status, body, _ = from_example("evidence-preview-only", {"preview_id": PREVIEW})
        body.update(preview_id=PREVIEW, ensemble_id=ENSEMBLE)
        item = {"reactions": {"n": 1}, "knowledge": {"n": 2}}
        first = dict(body, next_cursor="same", knowledge_next_cursor="same")
        with mock.patch.object(api.shapes, "validate", lambda name, value: value):
            self.stub.script["getPreviewEvidence"] = [
                (200, dict(first, **{k: [v] for k, v in item.items()})),
                (200, dict(body, next_cursor=None, knowledge_next_cursor=None,
                           **{k: [v] for k, v in item.items()}))]
            result = self.run_cli("preview", "evidence", PREVIEW, "--ensemble", ENSEMBLE, "--all")
        self.assertEqual(result.code, 0, result.err)
        self.assertEqual(len(result.doc["data"]["knowledge"]), 2)

    def test_export_pages_of_different_generations_are_not_merged(self):
        first = dict(from_example("export-page-with-cursor")[1], id=EXPORT)
        rest = dict(from_example("export-exported")[1], id=EXPORT, generation=1)
        rest["members"] = rest["members"][2:]
        rest["repro_manifest"] = dict(rest["repro_manifest"], digest="11" * 32)
        self.stub.script["getExport"] = [(200, first), (200, rest)] * 3
        result = self.run_cli("export", "get", EXPORT, "--all")
        self.assertEqual(result.code, 4, result.err)
        self.assertEqual(len(self.stub.sent("getExport")), 6)
        self.assertNotIn('"members"', result.out)

    def test_a_short_owntracks_secret_does_not_mangle_output_and_is_not_echoed(self):
        log = os.path.join(self.tmp, "log")
        credential = self.file("c", "longhandle:1")
        send = ["--log", log, "owntracks", "send", "--credential-file", credential,
                "--lat", "1", "--lon", "1", "--tst", "1"]
        result = self.run_cli(*send)
        self.assertEqual(result.code, 0, result.err)
        with open(log) as handle:
            self.assertNotIn("[redacted]1", handle.read() + result.out + result.err)
        status, body, _ = problem("unauthorized", 403, False, detail="password was zq7")
        self.stub.always["ingestOwnTracksLocation"] = (status, body)
        self.file("c", "longhandle:zq7")
        result = self.run_cli(*send)
        self.assertNotIn("zq7", result.out + result.err)
        self.assertIsNone(result.doc["problem"]["detail"])

    def test_all_stops_at_a_size_limit(self):
        with mock.patch.object(api, "MAX_COLLECTED_BYTES", 10):
            events = example("events-counterfactual-fork")["response"]["body"]
            last = events["events"][-1]["seq"]
            self.stub.always["listEvents"] = (200, dict(events, next_from_seq=last + 1))
            result = self.run_cli("timeline", "events", events["events"][0].get("timeline_id", TIMELINE), "--all")
            self.assertEqual(result.code, 9, result.err)
            self.assertEqual(len(self.stub.sent("listEvents")), 1)
            self.assertEqual(result.doc["data"]["next_from_seq"], last + 1)

            status, page, _ = from_example("projection-at-seq", {"timeline_id": TIMELINE})
            page["next_cursor"] = "p1.%s.%d.%s" % (TIMELINE, page["at_seq"], TIMELINE)
            self.stub.always["getProjection"] = (200, page)
            result = self.run_cli("timeline", "projection", TIMELINE, "--all")
            self.assertEqual(result.code, 9, result.err)
            self.assertEqual(len(self.stub.sent("getProjection")), 1)
            self.assertIn("INCOMPLETE", " ".join(result.doc["notes"]))


class UrlsAndLogs(StubCase):
    def test_unusable_urls_are_usage_errors(self):
        for url in ("http://[::1", "http://[abc]", "http://127.0.0.1:0", "http://127.0.0.1:",
                    "http://127.0.0.1:70000", "http://127.0.0.1:x", "http://local host", "ftp://localhost"):
            with self.subTest(url=url):
                result = self.run_cli("--url", url, "session", "show", retries=0)
                self.assertEqual(result.code, 2, result.err)
                self.assertNotIn("internal", result.err)

    def full_disk(self):
        """Opening the log works; every write to it fails as on a full disk."""
        return mock.patch.object(transport.Log, "open", lambda log: os.open("/dev/full", os.O_WRONLY))

    @unittest.skipUnless(os.path.exists("/dev/full"), "needs /dev/full")
    def test_a_log_that_cannot_be_written_does_not_hide_the_answer(self):
        log = os.path.join(self.tmp, "log")
        for argv, member in ((["timeline", "create", "--name", "t"], "id"), (CREATE, "id")):
            with self.subTest(argv=argv[0]), self.full_disk():
                result = self.run_cli("--log", log, *argv)
                self.assertEqual(result.code, 0, result.err)
                self.assertTrue(result.doc["data"][member])
                self.assertIn("the log is incomplete", result.err)
        self.assertEqual(self.pending(), [])

    def test_a_record_that_cannot_be_removed_does_not_hide_the_answer(self):
        fault = ClientError("cannot remove the record", 2)
        with mock.patch.object(Pending, "drop", side_effect=fault):
            result = self.run_cli(*CREATE)
        self.assertEqual(result.code, 0, result.err)
        self.assertTrue(result.doc["data"]["id"])
        self.assertIn("succeeded, but", result.err)


class Walkthrough(StubCase):
    def failed_line(self, result):
        return [d for d in result.documents() if d.get("ok") is False][-1]

    def test_no_single_consent_is_not_reported_as_a_room_failure(self):
        session = example("session-local")["response"]["body"]
        one = {"consent_ref": CONSENT, "state": "granted", "export_permitted": True}
        two = dict(one, consent_ref=EXPORT)
        args = [a for a in ARGS if a not in ("--consent", CONSENT)]
        for consents in ([], [one, two]):
            with self.subTest(count=len(consents)):
                self.stub.always["getSession"] = (200, dict(session, consents=consents))
                result = self.run_cli(*args)
                self.assertEqual(result.code, 9, result.err)
                line = self.failed_line(result)
                self.assertEqual((line["step"], line["operation"]), ("consent", "getSession"))
        self.assertEqual(self.stub.sent("createScenarioRoom"), [])

    def test_no_fork_when_the_action_receipt_is_not_at_seq_1(self):
        def later(request):
            reply = action(request)
            return reply if isinstance(reply, str) else (reply[0], dict(reply[1], seq=4), reply[2])

        self.stub.always["submitSimulatedAction"] = later
        result = self.run_cli(*ARGS)
        self.assertEqual(result.code, 9, result.err)
        self.assertEqual(self.failed_line(result)["step"], "action-receipt")
        self.assertEqual(self.stub.sent("createFork") + self.stub.sent("requestErasure"), [])

    def test_wait_timeout_must_be_a_real_duration(self):
        for value in ("inf", "nan", "-1"):
            for argv in (ARGS, ["preview", "get", PREVIEW, "--wait"]):
                with self.subTest(value=value, command=argv[0]):
                    self.assertEqual(self.run_cli(*argv, "--wait-timeout", value).code, 2)
        self.assertEqual(self.stub.requests, [])
