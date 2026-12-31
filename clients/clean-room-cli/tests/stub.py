"""A small stub Gateway that answers with the contract's own examples."""
import contextlib
import copy
import io
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from pigloros_client import cli
from pigloros_client.api import OPERATIONS, DRAFT_OPERATIONS

ROOT = Path(__file__).resolve().parent.parent
CONTRACT = Path(os.environ.get("PIGLOROS_CONTRACT", ROOT.parent / "contract"))
ACTOR = "01JC0GATEWAYF1XTVREACT0R00"


def load(path):
    return json.loads((CONTRACT / path).read_text(encoding="utf-8"))


def example(name):
    return load("examples/%s.json" % name)


OPENAPI = load("openapi.json")
ROUTES = []
for _path, _item in OPENAPI["paths"].items():
    for _method, _operation in _item.items():
        # Only what the client knows: a later contract's additions must not capture its requests.
        if _operation.get("operationId") in {*OPERATIONS, *DRAFT_OPERATIONS}:
            _regex = re.sub(r"\\\{(\w+)\\\}", r"(?P<\1>[^/]+)", re.escape(_path))
            ROUTES.append((_method.upper(), re.compile(_regex + r"\Z"), _operation["operationId"]))

DEFAULTS = {
    "createTimeline": "positive-create-timeline", "listEvents": "events-counterfactual-fork",
    "submitAction": "positive-submit-action", "getSession": "session-local",
    "getAuthoringContext": "authoring-context-local", "createScenarioRoom": "scenario-room-society",
    "deriveScenarioRoomRevision": "scenario-room-derive", "getScenarioRoomRevision": "scenario-room-get",
    "createPreference": "preference-create", "getPreferenceRevision": "preference-get",
    "createOptionSpec": "option-spec-create", "getOptionSpecRevision": "option-spec-get",
    "createDecisionPreview": "decision-preview-admitted", "getDecisionPreview": "decision-preview-committed",
    "submitSimulatedAction": "simulated-action-committed", "getProjection": "projection-at-seq",
    "createFork": "fork-admitted", "createEnsemble": "ensemble-admitted", "getFork": "fork-complete",
    "getEnsemble": "ensemble-complete", "getEnsembleResult": "ensemble-result",
    "revokeConsent": "consent-revocation-recorded", "requestErasure": "erasure-admitted",
    "getErasure": "erasure-partial-failure", "createExport": "export-admitted",
    "getPreviewEvidence": "evidence-preview-only",
    "createReplay": "replay-admitted", "getReplay": "replay-complete",
    "getExport": "export-exported", "getExportMember": "export-member-bytes",
}
# The contract has no success example for these five; built from their schemas.
SYNTHETIC = {
    "getHealth": (200, {"ok": True}),
    "getLedger": (200, {"domain": "piglor.com", "path": "/ledger", "ledger": []}),
    "createPrediction": (201, {"prediction_id": "p-1"}),
    "appendSignal": (201, {"id": "01JC0GATEWAYW9EVENT0000001", "entity": ACTOR,
                           "event_type": "society.signal.v1", "seq": 1, "payload_hex": ""}),
    "ingestOwnTracksLocation": (200, []),
}
ID_PARAMS = {"preview_id": "id", "fork_id": "id", "ensemble_id": "id", "export_id": "id", "erasure_id": "id",
             "replay_id": "id", "preference_id": "id", "option_spec_id": "id"}


def from_example(name, params=None):
    """(status, body, headers) of an example, renamed to the requested ids."""
    response = example(name)["response"]
    if "body_hex" in response:
        return response["status"], bytes.fromhex(response["body_hex"]), {"Content-Type": "application/cbor"}
    body = copy.deepcopy(response["body"])
    if response["status"] < 400 and isinstance(body, dict):
        for param, member in ID_PARAMS.items():
            if params and param in params and member in body:
                body[member] = params[param]
        if params and "room_id" in params and "descriptor" in body and "revision" in params:
            body["id"], body["revision"] = params["room_id"], int(params["revision"])
        if params and "timeline_id" in params and "timeline_id" in body:
            body["timeline_id"] = body["id"] = params["timeline_id"]
        if params and "revision" in params and "revision" in body:
            body["revision"] = int(params["revision"])
    headers = {k: str(v) for k, v in response.get("headers", {}).items()}
    return response["status"], body, headers


class Request:
    def __init__(self, method, target, operation, params, headers, body):
        self.method, self.target, self.operation = method, target, operation
        self.params, self.headers, self.body = params, headers, body

    def json(self):
        return json.loads(self.body)


class Stub:
    """script[operationId] is a list consumed one entry per request:

    "name"                an example
    (status, body[, headers])  bytes are sent as they are, else as JSON
    "cut"                 read the request, close without answering
    a callable(request)   returning any of the above
    """

    def __init__(self):
        self.requests, self.script, self.always = [], {}, {}
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def handle_request(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                split = urllib.parse.urlsplit(self.path)
                operation, params = None, {}
                for method, regex, name in ROUTES:
                    match = regex.match(split.path)
                    if method == self.command and match:
                        operation, params = name, match.groupdict()
                        break
                request = Request(self.command, self.path, operation, params,
                                  {k.lower(): v for k, v in self.headers.items()}, body)
                stub.requests.append(request)
                reply = stub.reply(request)
                if reply == "cut":
                    self.close_connection = True
                    return
                status, payload, headers = reply
                if not isinstance(payload, bytes):
                    payload = json.dumps(payload).encode("utf-8")
                headers = dict(headers)
                media = "application/problem+json" if status >= 400 else "application/json"
                headers.setdefault("Content-Type", media)
                headers.setdefault("Content-Length", str(len(payload)))
                headers.pop("Cache-Control", None)
                self.send_response(status)
                self.send_header("Cache-Control", "no-store")
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()
                with contextlib.suppress(OSError):
                    self.wfile.write(payload)

            do_GET = do_POST = handle_request

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, client_address):
                pass

        self.server = Server(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_port
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def reply(self, request):
        queue = self.script.get(request.operation)
        item = queue.pop(0) if queue else self.always.get(request.operation)
        if callable(item):
            item = item(request)
        if item is None:
            if request.operation in SYNTHETIC:
                status, body = SYNTHETIC[request.operation]
                return status, body, {}
            if request.operation not in DEFAULTS:
                return from_example("not-found-unrouted-path")
            item = DEFAULTS[request.operation]
        if item == "cut":
            return item
        if isinstance(item, str):
            return from_example(item, request.params)
        return item if len(item) == 3 else (item[0], item[1], {})

    def sent(self, operation):
        return [r for r in self.requests if r.operation == operation]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class Outcome:
    def __init__(self, code, out, err):
        self.code, self.out, self.err = code, out, err

    def documents(self):
        decoder, text, found = json.JSONDecoder(), self.out.strip(), []
        while text:
            document, end = decoder.raw_decode(text)
            found.append(document)
            text = text[end:].strip()
        return found

    @property
    def doc(self):
        return self.documents()[-1]


class StubCase(unittest.TestCase):
    def setUp(self):
        self.stub = Stub()
        self.addCleanup(self.stub.close)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def file(self, name, content):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content if isinstance(content, str) else json.dumps(content))
        return path

    def run_cli(self, *argv, stdin="", actor=ACTOR, retries=2):
        common = ["--url", self.stub.url, "--state-dir", os.path.join(self.tmp, "state"),
                  "--retries", str(retries), "--max-wait", "0.05", "--timeout", "5"]
        if actor:
            common += ["--actor", actor]
        out, err = io.StringIO(), io.StringIO()
        old = sys.stdin
        sys.stdin = io.TextIOWrapper(io.BytesIO(stdin.encode("utf-8")))
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code = cli.main(common + list(argv))
                except SystemExit as e:
                    code = e.code
        finally:
            sys.stdin = old
        return Outcome(code, out.getvalue(), err.getvalue())

    def pending(self):
        return self.run_cli("pending", "list").doc["data"]
