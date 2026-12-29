"""Answers that are oversized, malformed, misleading or full of control characters."""
import json
import os

from .stub import StubCase, example
from .test_commands import FORK, EXPORT
from .test_problems import problem

SECRET = "s3cret-bridge-value-123"


class Hostile(StubCase):
    def session(self, **changes):
        return dict(example("session-local")["response"]["body"], **changes)

    def refused(self, reply, argv=("session", "show"), operation="getSession"):
        self.stub.always[operation] = reply
        result = self.run_cli(*argv, retries=0)
        self.assertEqual(result.code, 6, result.err)
        self.assertNotIn("Traceback", result.err)
        return result

    def test_bad_bodies(self):
        good = json.dumps(self.session()).encode()
        cases = {
            "oversized": b" " * 1048577 + good, "not json": b"<html>", "bad utf-8": b"\xff\xfe",
            "deep": b"[" * 100000, "NaN": good.replace(b'"generation": 1', b'"generation": NaN'),
            "huge float": b'{"a": 1e999}', "huge integer": b'{"a": ' + b"9" * 100000 + b"}",
            "duplicate member": b'{"a":1,"a":2}', "array": b"[]", "wrong types": b'{"id": 5}',
        }
        for name, raw in cases.items():
            with self.subTest(name):
                self.refused((200, raw))

    def test_bad_framing(self):
        good = json.dumps(self.session()).encode()
        for name, reply in {
            "content type": (200, good, {"Content-Type": "text/html"}),
            "redirect": (302, b"", {"Location": "http://example.invalid/"}),
            "wrong success status": (202, good, {}),
            "short body": (200, good, {"Content-Length": str(len(good) + 100)}),
        }.items():
            with self.subTest(name):
                self.stub.always["getSession"] = reply
                result = self.run_cli("session", "show", retries=0)
                self.assertIn(result.code, (6, 8), result.err)
                self.assertEqual(result.out, "")

    def test_identifiers_are_checked_before_they_reach_a_path_or_screen(self):
        receipt = dict(example("fork-admitted")["response"]["body"], request_id="../../v1/me/erasures\n")
        self.refused((202, receipt), ("fork", "create", "--preview", FORK, "--file",
                                      self.file("f.json", example("fork-admitted")["request"]["body"])), "createFork")

    def test_answer_about_another_resource(self):
        body = example("fork-complete")["response"]["body"]
        self.refused((200, dict(body, id="01JC0GATEWAYW90F0RK0000009")), ("fork", "get", FORK), "getFork")

    def test_control_characters_never_reach_the_terminal(self):
        nasty = "\x1b]0;pwned\x07\x1b[2J\x9b\u202e\r\n\x7f"
        status, body, _ = problem("unauthorized", 403, False, detail=nasty, title=nasty)
        self.stub.always["getFork"] = (status, body)
        results = [self.run_cli("fork", "get", FORK)]
        fork = example("fork-complete")["response"]["body"]
        self.stub.always["getFork"] = (200, dict(fork, label=nasty))
        results.append(self.run_cli("fork", "get", FORK))
        events = {"events": [{"id": FORK, "entity": FORK, "event_type": nasty, "seq": 1, "payload": {nasty: nasty},
                              "payload_hex": ""}], "next_from_seq": None, "next_cursor": None}
        self.stub.always["listEvents"] = (200, events)
        results.append(self.run_cli("timeline", "events", FORK))
        for result in results:
            for text in (result.out, result.err):
                self.assertEqual([c for c in text if c != "\n" and not " " <= c <= "~"], [])

    def send_location(self, *extra):
        return self.run_cli(*extra, "owntracks", "send", "--credential-file",
                            self.file("c", "abcd1234:" + SECRET), "--lat", "1", "--lon", "2", "--tst", "3")

    def test_echoed_credential_is_redacted_even_across_truncation(self):
        for detail in ("you sent " + SECRET, "x" * 190 + SECRET * 30):
            status, body, _ = problem("unauthorized", 403, False, detail=detail)
            self.stub.always["ingestOwnTracksLocation"] = (status, body)
            result = self.send_location()
            self.assertEqual(result.code, 3, result.err)
            self.assertNotIn(SECRET[:8], result.out + result.err)

    def test_there_is_no_access_token(self):
        for argv in (["--token-file", SECRET], ["--token", SECRET], ["--token=" + SECRET]):
            with self.subTest(argv=argv[0]):
                result = self.run_cli(*argv, "session", "show")
                self.assertEqual(result.code, 2)
                self.assertNotIn(SECRET, result.out + result.err)
        for argv in (["session", SECRET], ["--retries", SECRET, "session", "show"]):
            self.assertNotIn(SECRET, self.run_cli(*argv).err)
        self.assertEqual(self.stub.requests, [])
        self.run_cli("session", "show")
        self.run_cli("preference", "create", "--weight", "a=1")
        self.run_cli("host", "health")
        self.assertEqual([r for r in self.stub.requests if "authorization" in r.headers], [])

    def test_credential_is_not_sent_unencrypted_off_this_machine(self):
        self.assertEqual(self.send_location("--url", "http://192.0.2.1:8080").code, 2)

    def test_log_holds_no_protected_answer(self):
        log = os.path.join(self.tmp, "log")
        self.run_cli("--log", log, "preference", "create", "--weight", "nature=800000")
        self.run_cli("--log", log, "session", "show")
        with open(log, encoding="ascii") as handle:
            text = handle.read()
        self.assertIn('"operation": "createPreference"', text)
        self.assertNotIn("weight_micro", text)
        self.assertNotIn("grants", text)
        self.assertNotIn("sha256", text)
        made = json.loads(text.splitlines()[0])["made"]
        self.assertEqual(made, {"id": "01JC0GATEWAYW9PREF0000001A", "revision": 1})

    def test_oversized_export_member(self):
        self.refused((200, b"x" * (8388608 + 1), {"Content-Type": "application/cbor"}),
                     ("export", "member", EXPORT, "1"), "getExportMember")
