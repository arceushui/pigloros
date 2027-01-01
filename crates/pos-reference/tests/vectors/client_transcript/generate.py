"""Write the client transcript vectors.

The expected outcome is written out by hand from the rules and encoded by `cbor2` in its
canonical mode, not by the checker.

    uv run --no-project --python 3.12 --with cbor2==5.6.5 python generate.py
"""

import json
import pathlib

import cbor2

HERE = pathlib.Path(__file__).parent
EXAMPLES = HERE.parents[4] / "contracts/gateway/v1/examples"

ACTOR = "01JC0GATEWAYF1XTVREACT0R00"
EXPORT = "01JC0GATEWAYW90EXP0RT00001"
TIMELINE = "01JC0GATEWAYW9T1ME11NE0001"
ENTITY = "01JC0GATEWAYW9ENT1TY000001"
CONSENT = "01JC0GATEWAYW90C0NSENT0002"
FIRST_EVENT = "01JC0GATEWAYW9EVENT0000001"
SECOND_EVENT = "01JC0GATEWAYW9EVENT0000002"
CURSOR = f"v1.{'0a' * 32}.{TIMELINE}.1"
EXPORT_REQUEST = '{"schema_version":1,"include":["events"],"external_copy_acknowledged":true}'
JSON_TYPE = ["Content-Type", "application/json"]


def text(value):
    return value if isinstance(value, str) else json.dumps(value, separators=(",", ":"))


def answer(status, body, *headers):
    body = text(body).encode()
    headers = [JSON_TYPE, *headers, ["Content-Length", str(len(body))]]
    return {"status": status, "headers": headers, "body": body.hex()}


def exchange(method, target, reply, body=None, key=None, dropped=False):
    headers = [["Host", "localhost"], ["x-piglor-actor-entity", ACTOR]]
    if key:
        headers.append(["Idempotency-Key", key])
    content = b"" if body is None else text(body).encode()
    if body is not None:
        headers.append(["Content-Type", "application/json"])
        headers.append(["Content-Length", str(len(content))])
    return {
        "method": method,
        "target": target,
        "headers": headers,
        "body": content.hex(),
        "answer": reply,
        "dropped": dropped,
    }


def transcript(peer, exchanges):
    numbered = [{"n": n, **each} for n, each in enumerate(exchanges, 1)]
    return {
        "format": "pigloros.client-transcript.v1",
        "peer": peer,
        "truncated": False,
        "exchanges": numbered,
    }


def write(name, value):
    (HERE / name).write_text(json.dumps(value, indent=1) + "\n")


# What the recording proxy's own test records, byte for byte.
def example(name):
    body = json.loads((EXAMPLES / f"{name}.json").read_text())["response"]["body"]
    return json.dumps(body, separators=(",", ":"), sort_keys=True)


NO_STORE = ["Cache-Control", "no-store"]
admission = answer(202, example("export-admitted"), NO_STORE)
write(
    "recorded.json",
    transcript(
        "stand-in",
        [
            exchange("GET", "/health", answer(200, example("health-ready"), NO_STORE)),
            exchange("POST", "/v1/me/exports", None, EXPORT_REQUEST, "export-1", True),
            exchange("POST", "/v1/me/exports", admission, EXPORT_REQUEST, "export-1"),
        ],
    ),
)

# A case with every part of an outcome.
first = {
    "id": FIRST_EVENT,
    "entity": ENTITY,
    "event_type": "timeline.created",
    "seq": 1,
    "payload_hex": "a0",
}
second = {
    "id": SECOND_EVENT,
    "entity": ENTITY,
    "event_type": "society.signal",
    "seq": 2,
    "payload": {
        "dimension": "trust",
        "value": -3,
        "ratio": 0.5,
        "none": None,
        "flag": True,
        "entity_id": ENTITY,
        "list": [ENTITY],
        "at": 17,
    },
    "payload_hex": "a0",
}
exports = f"/v1/me/exports/{EXPORT}"
events = f"/v1/timelines/{TIMELINE}/events"
admitted = {"request_id": EXPORT, "operation_url": exports}
revoked = {"code": "revoked", "retryable": False}
busy = {"code": "temporarily-unavailable", "retryable": True}
signal = {"entity_id": ENTITY, "dimension": "trust", "value": 0.5}
page = {"events": [first], "next_from_seq": 2, "next_cursor": CURSOR}
rest = {"events": [second], "next_from_seq": None, "next_cursor": None}
write(
    "transcript.json",
    transcript(
        "real-gateway",
        [
            exchange("GET", "/v1/session", answer(200, {"id": ACTOR})),
            exchange(
                "POST",
                "/v1/timelines",
                answer(201, {"id": TIMELINE, "name": "mine", "head": 0}),
                {"name": "mine"},
            ),
            exchange("POST", f"/v1/timelines/{TIMELINE}/signals", answer(201, second), signal),
            exchange("GET", f"{events}?limit=1", answer(200, page)),
            exchange("GET", f"{events}?cursor={CURSOR}", answer(200, rest)),
            exchange("POST", "/v1/me/exports", None, EXPORT_REQUEST, "export-1", True),
            exchange("POST", "/v1/me/exports", answer(202, admitted), EXPORT_REQUEST, "export-1"),
            exchange("GET", exports, answer(503, busy)),
            exchange("GET", exports, None),
            exchange("GET", exports, answer(200, {"state": "admitted"})),
            exchange("GET", exports, answer(200, {"state": "exported", "replay_claim": "exact"})),
            exchange(
                "POST",
                "/v1/me/consent-revocations",
                answer(201, {"state": "revoked"}),
                {"consent_ref": CONSENT},
                "revoke-1",
            ),
            exchange("POST", "/v1/me/exports", answer(403, revoked), EXPORT_REQUEST, "export-2"),
            exchange("GET", exports, answer(403, revoked)),
            exchange(
                "POST",
                "/v1/me/erasures",
                None,
                {"scope": "private-subject-data", "impact_acknowledged": True},
                "erase-1",
            ),
        ],
    ),
)

write(
    "rules.json",
    {
        "format": "pigloros.client-fixture-rules.v1",
        "peer": "real-gateway",
        "request_fields": {
            "createTimeline": ["/name"],
            "createExport": ["/include", "/absent"],
            "revokeConsent": ["/consent_ref"],
        },
        "drop": ["at"],
        "label": ["consent_ref", "entity_id", "list"],
        "refused_reads": [{"operation": "getExport", "status": 403, "code": "revoked"}],
        "lost_answers": ["createExport"],
    },
)

included = {"/include": ["events"]}
outcome = {
    "format": "pigloros.client-outcome.v1",
    "operations": [
        {"operation": "createTimeline", "status": 201, "fields": {"/name": "mine"}},
        {"operation": "appendSignal", "status": 201},
        {"operation": "createExport", "status": 202, "fields": included},
        {"operation": "revokeConsent", "status": 201, "fields": {"/consent_ref": "label:1"}},
        {"operation": "createExport", "status": 403, "code": "revoked", "fields": included},
        {"operation": "requestErasure", "unsettled": True},
    ],
    "events": [
        {"event_type": "timeline.created", "payload_hex": "a0"},
        {
            "event_type": "society.signal",
            "payload": {
                "dimension": "trust",
                "value": -3,
                "ratio": 0.5,
                "none": None,
                "flag": True,
                "entity_id": "label:2",
                "list": ["label:2"],
            },
        },
    ],
    "claims": [{"operation": "getExport", "of": 2, "state": "exported", "replay_claim": "exact"}],
    "refused_reads": [{"operation": "getExport", "status": 403, "code": "revoked"}],
}
(HERE / "outcome.cbor").write_bytes(cbor2.dumps(outcome, canonical=True))
