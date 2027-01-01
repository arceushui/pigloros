"""Every problem type: its plain words, its exit code, and the examples."""
import glob
import json
import os
import shutil

from pigloros_client import problems

from .stub import CONTRACT, StubCase, load, example
from .test_commands import FORK

REGISTRY = load("problem-types.json")["problem_types"]


def problem(code, status, retryable, **extra):
    body = {"type": problems.PREFIX + code, "title": code, "status": status, "detail": "d", "instance": "/v1/x",
            "code": code, "schema_id": "urn:pigloros:gateway:v1:schema:problem", "retryable": retryable}
    return status, dict(body, **extra), {}


class Problems(StubCase):
    def forget(self):
        """A fresh state folder: after unsupported-version the same request is not sent again."""
        shutil.rmtree(os.path.join(self.tmp, "state"), ignore_errors=True)

    def test_every_registered_problem_and_status(self):
        for entry in REGISTRY:
            for status in entry["statuses"]:
                with self.subTest(code=entry["code"], status=status):
                    self.forget()
                    self.stub.always["getFork"] = problem(entry["code"], status, False)
                    result = self.run_cli("fork", "get", FORK)
                    self.assertEqual(result.code, 7 if entry["code"] == "unsupported-version" else 3, result.err)
                    shown = result.doc["problem"]
                    self.assertEqual((shown["code"], shown["status"]), (entry["code"], status))
                    self.assertEqual(shown["meaning"], problems.explain(entry["code"], status, False))
                    self.assertFalse(result.doc["ok"])
                    self.assertIn(entry["code"], result.err)

    def test_retryable_problems_are_retried_then_exit_4(self):
        self.stub.always["getFork"] = problem("temporarily-unavailable", 503, True)
        result = self.run_cli("fork", "get", FORK)
        self.assertEqual(result.code, 4)
        self.assertEqual(len(self.stub.sent("getFork")), 3)

    def test_unknown_problem_type_is_handled_by_status_and_retryable(self):
        self.stub.always["getFork"] = problem("brand-new-thing", 409, False)
        result = self.run_cli("fork", "get", FORK)
        self.assertEqual(result.code, 3)
        self.assertIn("newer than this client", result.doc["problem"]["meaning"])
        self.stub.script["getFork"] = [problem("brand-new-thing", 418, True)]
        self.stub.always["getFork"] = None
        self.assertEqual(self.run_cli("fork", "get", FORK).code, 0)

    def test_long_retry_after_is_reported_not_sat_out(self):
        status, body, _ = problem("resource-limit-exceeded", 429, True)
        self.stub.always["getFork"] = (status, body, {"Retry-After": "3600"})
        result = self.run_cli("fork", "get", FORK)
        self.assertEqual(result.code, 4)
        self.assertEqual(len(self.stub.sent("getFork")), 1)
        self.assertIn("Retry after 3600 seconds", result.err)

    def test_every_problem_example_of_the_contract(self):
        seen = set()
        for path in glob.glob(str(CONTRACT / "examples" / "*.json")):
            data = json.load(open(path, encoding="utf-8"))
            if data["response"]["status"] < 400:
                continue
            with self.subTest(path=data["name"]):
                self.forget()
                self.stub.always["getFork"] = data["name"]
                result = self.run_cli("fork", "get", FORK, retries=0)
                body = data["response"]["body"]
                expected = 7 if body["code"] == "unsupported-version" else 4 if body["retryable"] else 3
                self.assertEqual(result.code, expected, result.err)
                self.assertEqual(result.doc["problem"]["detail"], body["detail"])
                seen.add(body["code"])
        # The other registered types have no example; they are covered above.
        self.assertLessEqual(set(problems.MEANINGS) - seen, {
            "artifact-missing", "artifact-untrusted", "dependency-graph-incomplete"})

    def test_unsupported_answer_versions(self):
        for member, value in (("schema_id", "urn:pigloros:gateway:v2:schema:session"),
                              ("contract", {"api_major": "v2", "contract_version": "2.0.0"}),
                              ("contract", {"api_major": "v1", "contract_version": "1.9.0"})):
            with self.subTest(value=value):
                body = dict(example("session-local")["response"]["body"], **{member: value})
                self.stub.always["getSession"] = (200, body)
                result = self.run_cli("session", "show")
                self.assertEqual(result.code, 7, result.err)
                self.assertEqual(result.out, "")
