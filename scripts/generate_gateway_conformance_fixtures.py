#!/usr/bin/env python3
"""Generate the gateway-client-conformance fixtures (provider contract 3.0.0, #196).

This is the only writer of the payloads, oracles and evidence-status records of the
`gateway-client-conformance` layer, of its seven provider schemas and of the subject adapter's
`apps/pos-gateway-conformance-adapter/src/subject/schema_digests.rs`. It is called by
`scripts/conformance-fixture-adapters/gateway-http-v1.sh render` (through the `render`
subcommand) and runs offline.

It does not use implementation output as an oracle: no Rust, no cargo and no binary of the
repository. Every expected HTTP exchange is written here by hand from the published Gateway v1
contract (`contracts/gateway/v1/openapi.json` and its problem-type registry) and the exchange
grammar and normalization of `fixtures/conformance/profiles/gateway-client-conformance/
normative-requirements.md`. Every expected response body is also validated against the
contract by `scripts/check_gateway_contract.py`. The only computed values are the `society.signal` payload bytes
(the encoding the requirements text states), the independent-evaluation digests and the Session
provenance digest (the record the `Session` schema states), all derived here. The only primitive it imports is the BLAKE3 hash of
`generate_pmf1_golden_vectors.py`.

Usage:
    python3 scripts/generate_gateway_conformance_fixtures.py          # write every output
    python3 scripts/generate_gateway_conformance_fixtures.py --check  # self-test and verify
    python3 scripts/generate_gateway_conformance_fixtures.py render ...  # one family (adapter)

`--check` first runs the self-tests: the BLAKE3 vectors, a second derivation of every
`society.signal` payload by an independent CBOR decoder, the normalization rules on raw
response shapes, the route and capture rules of every exchange, the capability set and the
step and Event usage of every family against the provider declaration, and every payload
against its schema. It then regenerates every output and compares it with the checked-in file.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import generate_pmf1_golden_vectors as golden  # noqa: E402

FIXTURES = ROOT / "fixtures/conformance"
PROBLEM_TYPES = ROOT / "contracts/gateway/v1/problem-types.json"
BLAKE3_VECTORS = HERE / "data/blake3_test_vectors.json"
SCHEMA_DIGESTS_RUST = ROOT / "apps/pos-gateway-conformance-adapter/src/subject/schema_digests.rs"

CLAIM_LAYER = "gateway-client-conformance"
SCHEMA_ID = "pigloros.gateway-client-conformance.case.v3"
FAMILIES = (
    "positive",
    "denied",
    "malformed",
    "resource-exhaustion",
    "deletion-redaction",
    "downgrade",
    "independent-evaluation",
)
ID_PREFIX = {
    "positive": "pos",
    "denied": "den",
    "malformed": "mal",
    "resource-exhaustion": "res",
    "deletion-redaction": "del",
    "downgrade": "dgr",
    "independent-evaluation": "ind",
}
EXECUTION_MODES = ("local", "air-gapped")

# --- The fixture identities of the requirements text (section "Compositions") ---

# The actor of the `authorized` composition, sent as `x-piglor-actor-entity` when an exchange
# sets `actor`; the World body its fixture catalogue knows; the entity of every Society Signal.
ACTOR = "01JC0GATEWAYF1XTVREACT0R00"
BODY = "01JC0GATEWAYF1XTVREB0DY000"
ENTITY = "01JC0GATEWAYF1XTVRES1GNA10"
ULID_PATTERN = "[0-7][0-9A-HJKMNP-TV-Z]{25}"
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
# The Principal of the authorized compositions' fixture Local Principal document: 16 bytes 0x01.
PRINCIPAL_BYTES = bytes([1]) * 16
# The ADR-134 digest of each Gateway execution-mode profile's current revision: the head of its
# rotation chain in `scripts/check_gateway_contract.py` (`--check` verifies the two agree).
MODE_PROFILE_DIGESTS = {
    "gateway-mode-air-gapped-v1":
        "09d0fc3872c49eb16de3260541d298292504b484b7e9dde442d8a31643957bd1",
    "gateway-mode-local-v1": "26d6c7e75b11df673a1ef2d3210733b4ca431648eab0b9ae93bf4a6f6e69da3f",
}
# The operations the fixture Local Principal is granted, sorted: what its Session discloses.
PRINCIPAL_GRANTS = ["session.read", "timeline.create", "timeline.events.read"]
# The operations the `authorized-consented` fixture Principal is granted (#309), sorted; its one
# consent governs `timeline.create` and `export.create` and permits no export.
CONSENTED_GRANTS = [
    "consent.revoke",
    "export.create",
    "session.read",
    "timeline.create",
    "timeline.events.read",
]
# The operations the `authorized-consented` consent governs, gone from its Session once revoked.
CONSENTED_GOVERNED = ("export.create", "timeline.create")
# The operations the `authorized-rooms` fixture Principal is granted (#303, the Decision Preview
# grants of #305, the export grants and the Fork and Ensemble grants), sorted; its one consent, export permitted, governs
# `timeline.create` and `export.create`, is named as a room's `privacy_export_ref` and may be revoked.
ROOM_GRANTS = [
    "consent.revoke",
    "decision-preview.create",
    "decision-preview.read",
    "ensemble.create",
    "ensemble.read",
    "ensemble.result.read",
    "export.create",
    "export.member.read",
    "export.read",
    "fork.create",
    "fork.read",
    "option-spec.create",
    "option-spec.read",
    "preference.create",
    "preference.read",
    "preview-evidence.read",
    "replay.create",
    "replay.read",
    "scenario-room.create",
    "scenario-room.derive",
    "scenario-room.read",
    "session.read",
    "timeline.create",
    "timeline.projection.read",
    "world.action.v1.submit",
]
# The operations the `authorized-keyed` fixture Principal is granted: the web client's and the
# Fork's, sorted. Its one consent permits Forks and export.
KEYED_GRANTS = sorted(
    set(ROOM_GRANTS) - {"timeline.create"}
    | {"erasure.read", "erasure.request", "timeline.events.read"}
)
# The slots each capture fills (requirements section 2).
CAPTURE_SLOTS = {
    "timeline": ("{timeline}",),
    "consent": ("{consent}",),
    "room": ("{room}",),
    "room-ref": ("{room}", "{room_digest}"),
    "erasure": ("{erasure}",),
    "export": ("{export}",),
    "export-manifest": ("{manifest_digest}",),
    "replay": ("{replay}",),
    "preference": ("{preference}", "{preference_digest}"),
    "option-spec": ("{option_spec}", "{option_spec_digest}"),
    "preview": ("{preview}", "{profile_digest}"),
    "action": ("{factual}",),
    "fork": ("{fork}",),
    "fork-timeline": ("{fork_timeline}",),
    "ensemble": ("{ensemble}",),
    "ensemble-members": ("{ordinary_timeline}", "{adversarial_timeline}"),
}
# The single-participant governance record the `authorized-rooms` Principal document records.
GOVERNANCE = "01JC0GATEWAYW90G0VERN00001"
# The society participant of the fixture rooms, which the grant need not name.
SOCIETY = "01JC0GATEWAYW90S0C1ETY0001"
CURSOR_PATTERN = f"v1\\.[0-9a-f]{{64}}\\.{ULID_PATTERN}\\.[1-9][0-9]*"

# The route of a request path (query removed) and the capability it needs (section "Routes").
ROUTE_CAPABILITY = {
    "health": "gateway.health.read",
    "ledger": "gateway.ledger.read",
    "create": "timeline.create",
    "events": "timeline.events.read",
    "projection": "timeline.projection.read",
    "signals": "timeline.signals.append",
    "actions": "world.action.v1.submit",
    "session": "session.read",
    "revoke": "consent.revoke",
    "erasures": "erasure.request",
    "erasure": "erasure.read",
    "exports": "export.create",
    "export": "export.read",
    "export-member": "export.member.read",
    "rooms": "scenario-room.create",
    "revisions": "scenario-room.derive",
    "revision": "scenario-room.read",
    "previews": "decision-preview.create",
    "preview": "decision-preview.read",
    "preview-actions": "world.action.v1.submit",
    "forks": "fork.create",
    "fork": "fork.read",
    "ensembles": "ensemble.create",
    "ensemble": "ensemble.read",
    "ensemble-result": "ensemble.result.read",
    "authoring-context": "session.read",
    "preferences": "preference.create",
    "preference": "preference.read",
    "option-specs": "option-spec.create",
    "option-spec": "option-spec.read",
    "evidence": "preview-evidence.read",
    "replays": "replay.create",
    "replay": "replay.read",
    "other-major": "session.read",
}
CAPABILITIES = tuple(sorted(set(ROUTE_CAPABILITY.values())))
# The Events a `201` response of a route commits (requirements section 5): a room create or
# derive appends its request claim and the revision.
COMMITTED_EVENTS = {
    "signals": 1,
    "actions": 1,
    "preview-actions": 1,
    "revoke": 1,
    "rooms": 2,
    "revisions": 2,
}
MAX_TIMELINES = 64  # README "Timeline bound"
PREVIEWS_PATH = "/v1/decision-previews"
# The problem `instance` of the getDecisionPreview route: its route template.
PREVIEW_INSTANCE = f"{PREVIEWS_PATH}/{{preview_id}}"
# The problem `instance` of the submitSimulatedAction route: its route template.
PREVIEW_ACTIONS_INSTANCE = f"{PREVIEW_INSTANCE}/actions"
FORKS_INSTANCE = f"{PREVIEW_INSTANCE}/forks"
ENSEMBLES_INSTANCE = f"{PREVIEW_INSTANCE}/ensembles"
FORK_INSTANCE = "/v1/forks/{fork_id}"
ENSEMBLE_INSTANCE = "/v1/ensembles/{ensemble_id}"
RESULT_INSTANCE = f"{ENSEMBLE_INSTANCE}/result"
# A Fork and an Ensemble ID no fixture Gateway holds.
UNKNOWN_FORK = "01JC0GATEWAYW90F0RK0000099"
UNKNOWN_ENSEMBLE = "01JC0GATEWAYW90ENSEMB1E099"
# A Decision Preview ID no fixture Gateway holds.
UNKNOWN_PREVIEW = "01JC0GATEWAYW90PREV1EW0099"
EVENT_LIMIT = 100  # README "Polling": limit defaults to and may not exceed 100


def route_of(path: str) -> str | None:
    base = path.split("?", 1)[0]
    fixed = {
        "/health": "health",
        "/v1/ledger": "ledger",
        "/v1/timelines": "create",
        "/v1/session": "session",
        "/v1/me/consent-revocations": "revoke",
        "/v1/me/erasures": "erasures",
        "/v1/me/exports": "exports",
        "/v1/authoring-context": "authoring-context",
        "/v1/preferences": "preferences",
        "/v1/option-specs": "option-specs",
        "/v2/session": "other-major",
        "/v1/replays": "replays",
    }
    if base in fixed:
        return fixed[base]
    match = re.fullmatch(r"/v1/timelines/([^/]+)/(events|projection|signals|actions)", base)
    if match:
        return match.group(2)
    if re.fullmatch(r"/v1/me/erasures/[^/]+", base):
        return "erasure"
    if re.fullmatch(r"/v1/me/exports/[^/]+", base):
        return "export"
    if re.fullmatch(r"/v1/me/exports/[^/]+/members/[^/]+", base):
        return "export-member"
    if re.fullmatch(r"/v1/scenario-rooms/[^/]+/revisions", base):
        return "revisions"
    if re.fullmatch(r"/v1/scenario-rooms/[^/]+/revisions/[1-9][0-9]*", base):
        return "revision"
    if base == PREVIEWS_PATH:
        return "previews"
    if re.fullmatch(r"/v1/decision-previews/[^/]+/actions", base):
        return "preview-actions"
    if re.fullmatch(r"/v1/decision-previews/[^/]+", base):
        return "preview"
    if re.fullmatch(r"/v1/preferences/[^/]+/revisions/[1-9][0-9]*", base):
        return "preference"
    if re.fullmatch(r"/v1/option-specs/[^/]+/revisions/[1-9][0-9]*", base):
        return "option-spec"
    counterfactual = {
        r"/v1/replays/[^/]+": "replay",
        r"/v1/decision-previews/[^/]+/evidence": "evidence",
        r"/v1/decision-previews/[^/]+/forks": "forks",
        r"/v1/decision-previews/[^/]+/ensembles": "ensembles",
        r"/v1/forks/[^/]+": "fork",
        r"/v1/ensembles/[^/]+": "ensemble",
        r"/v1/ensembles/[^/]+/result": "ensemble-result",
    }
    for pattern, route in counterfactual.items():
        if re.fullmatch(pattern, base):
            return route
    return "rooms" if base == "/v1/scenario-rooms" else None


# --- Deterministic CBOR (only what a `society.signal` payload uses) ---


def cbor_head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([major << 5 | value])
    if value < 0x100:
        return bytes([major << 5 | 24, value])
    return bytes([major << 5 | 25]) + value.to_bytes(2, "big")


def cbor_text(text: str) -> bytes:
    data = text.encode("utf-8")
    return cbor_head(3, len(data)) + data


def cbor_float(value: float) -> bytes:
    """The shortest IEEE 754 width that holds `value` exactly: half, single, then double."""
    half = struct.pack(">e", value)
    if struct.unpack(">e", half)[0] == value:
        return b"\xf9" + half
    single = struct.pack(">f", value)
    if struct.unpack(">f", single)[0] == value:
        return b"\xfa" + single
    return b"\xfb" + struct.pack(">d", value)


def signal_payload(dimension: str, value: float, subject: str | None) -> bytes:
    """A stored `society.signal` payload: a map of four text keys in declaration order."""
    fields = (
        ("dimension", cbor_text(dimension)),
        ("value", cbor_float(value)),
        ("subject", b"\xf6" if subject is None else cbor_text(subject)),
        ("object", b"\xf6"),
    )
    return cbor_head(5, len(fields)) + b"".join(cbor_text(k) + v for k, v in fields)


# --- Exchanges ---


@dataclass
class Exchange:
    router: str
    method: str
    path: str
    expect: dict
    actor: bool = False
    body: object = None
    has_body: bool = False
    # The slots this exchange's response fills: a key of `CAPTURE_SLOTS`.
    capture: str | None = None
    # A `GET` is sent again until the member at this pointer has this text.
    until: tuple[str, str] | None = None
    # The `Idempotency-Key` sent instead of the sub-case ID.
    key: str | None = None

    def payload(self) -> dict:
        value: dict = {
            "router": self.router,
            "method": self.method,
            "path": self.path,
            "expect": self.expect,
        }
        if self.actor:
            value["actor"] = True
        if self.has_body:
            value["body"] = self.body
        if self.capture is not None:
            value["capture"] = self.capture
        if self.until is not None:
            value["until"] = {"pointer": self.until[0], "value": self.until[1]}
        if self.key is not None:
            value["key"] = self.key
        return value


@dataclass
class SubCase:
    id: str
    title: str
    composition: str
    exchanges: list[Exchange]
    canary: str | None = None
    extra: dict = field(default_factory=dict)


def json_body(value: object) -> dict:
    return {"json": value}


# The one response header an observation carries (#1407): every Gateway answer, problems
# included, is `Cache-Control: no-store` (the client-cache rule of the Gateway v1 contract).
NO_STORE = {"cache-control": "no-store"}


def observed(status: int, body: object) -> dict:
    """The observation of a sent exchange: its status, its `cache-control` header and its
    normalized body."""
    return {"status": status, "headers": NO_STORE, "body": body}


def problem_titles() -> dict[str, str]:
    registry = json.loads(PROBLEM_TYPES.read_text(encoding="utf-8"))
    return {entry["code"]: entry["title"] for entry in registry["problem_types"]}


def route_template(path: str) -> str:
    """The problem `instance` of a routed request: its route template, never a run-local ID."""
    base = path.split("?", 1)[0]
    return re.sub(r"^/v1/timelines/[^/]+/", "/v1/timelines/{timeline_id}/", base)


def problem(status: int, code: str, instance: str, retryable: bool = False) -> dict:
    """An RFC 9457 problem of the v1 registry; its detail text is normalized away."""
    return observed(
        status,
        json_body(
            {
                "code": code,
                "detail": "<message>",
                "instance": instance,
                "retryable": retryable,
                "schema_id": "urn:pigloros:gateway:v1:schema:problem",
                "status": status,
                "title": problem_titles()[code],
                "type": f"urn:pigloros:gateway:v1:problem:{code}",
            }
        ),
    )


def routed_problem(status: int, code: str, path: str) -> dict:
    return problem(status, code, route_template(path))


def not_routed(path: str) -> dict:
    """The answer of a router that serves no such path: `instance` is the request path, whose
    captured Timeline ID the normalization turns into `<ulid>`."""
    return problem(404, "not-found-or-unavailable", path.replace("{timeline}", "<ulid>"))


def ulid_text(data: bytes) -> str:
    """The canonical Crockford base32 text of a 16-byte ULID."""
    value = int.from_bytes(data, "big")
    return "".join(CROCKFORD[(value >> (5 * (25 - index))) & 31] for index in range(26))


def session_body(
    mode_profile_id: str,
    mode: str,
    network: str,
    grants: list[str] | None = None,
    generation: int = 1,
    consents: list[dict] | None = None,
) -> dict:
    """The `Session` the contract prescribes for the fixture Local Principal: by default
    generation 1 (its one grant is issued at authority position 1 and binds no consent), binding
    epoch 1, no operator network grant, and the provenance digest of the `Session` schema
    description."""
    principal = ulid_text(PRINCIPAL_BYTES)
    digest = MODE_PROFILE_DIGESTS[mode_profile_id]
    record = (
        b"PiglorOS.GatewaySession.v1\x00"
        + PRINCIPAL_BYTES
        + generation.to_bytes(8, "big")
        + digest.encode("ascii")
        + (1).to_bytes(8, "big")
    )
    return {
        "availability": {"state": "available", "withheld": []},
        "consents": [] if consents is None else consents,
        "contract": {"api_major": "v1", "contract_version": "1.0.0-draft"},
        "execution_profile": {
            "profile_kind": "epf1",
            "reason": "not-installed",
            "state": "unavailable",
        },
        "generation": generation,
        "grants": PRINCIPAL_GRANTS if grants is None else grants,
        "id": "<ulid>",
        "mode_profile": {
            "binding_epoch": 1,
            "mode": mode,
            "mode_profile_digest": digest,
            "mode_profile_id": mode_profile_id,
            "network": network,
            "network_grants": [],
            "profile_kind": "gateway-mode-v1",
        },
        "principal": {"entity_ids": [ACTOR], "principal_id": principal},
        "provenance": {"digest": golden.blake3(record).hex(), "origin": "host-derived"},
        "schema_id": "urn:pigloros:gateway:v1:schema:session",
    }


def session(expect: dict, actor: bool = True, capture: str | None = None) -> Exchange:
    return Exchange("loopback", "GET", "/v1/session", expect, actor=actor, capture=capture)


def consent_revocation_body(generation: int) -> dict:
    """The `ConsentRevocation` the contract prescribes for the `authorized-consented` fixture
    Principal's one consent, revoked at consent Timeline sequence 2 (its `generation`), under the
    Local binding at epoch 1, with the provenance digest of the `ConsentRevocation` schema
    description."""
    digest = MODE_PROFILE_DIGESTS["gateway-mode-local-v1"]
    record = (
        b"PiglorOS.GatewayConsentRevocation.v1\x00"
        + PRINCIPAL_BYTES
        + generation.to_bytes(8, "big")
        + digest.encode("ascii")
        + (1).to_bytes(8, "big")
    )
    return {
        "availability": {"state": "available", "withheld": []},
        "consent_ref": "{consent}",
        "execution_profile": {
            "profile_kind": "epf1",
            "reason": "not-installed",
            "state": "unavailable",
        },
        "future_protected_work": "denied",
        "generation": generation,
        "id": "<ulid>",
        "mode_profile": {
            "binding_epoch": 1,
            "mode": "local",
            "mode_profile_digest": digest,
            "mode_profile_id": "gateway-mode-local-v1",
            "profile_kind": "gateway-mode-v1",
        },
        "provenance": {"digest": golden.blake3(record).hex(), "origin": "host-derived"},
        "schema_id": "urn:pigloros:gateway:v1:schema:consent-revocation",
        "state": "revoked",
    }


def revoke(expect: dict) -> Exchange:
    """Revoke the consent the last `consent` capture named, as the fixture actor."""
    return Exchange(
        "loopback",
        "POST",
        "/v1/me/consent-revocations",
        expect,
        actor=True,
        body={"consent_ref": "{consent}"},
        has_body=True,
    )


ROOMS_PATH = "/v1/scenario-rooms"
ROOM_REVISIONS_PATH = f"{ROOMS_PATH}/{{room}}/revisions"
# The problem `instance` of the derive route: its route template.
ROOM_REVISIONS_INSTANCE = f"{ROOMS_PATH}/{{room_id}}/revisions"
ROOM_REVISION_SCHEMA = "urn:pigloros:gateway:v1:schema:scenario-room-revision"
ROOM_PLUGIN = {"plugin_id": "gateway-world-actions", "version": "0.1.0"}
# The Event types the reviewed host catalogue entry of the room plugin owns.
ROOM_PLUGIN_EVENT_TYPES = ["world.action.v1"]
CAPABILITY_SET_TAG = b"PiglorOS.ScenarioRoom.CapabilitySet.v1\x00"
PLUGIN_COMPOSITION_TAG = b"PiglorOS.ScenarioRoom.PluginComposition.v1\x00"


def framed(data: bytes) -> bytes:
    return len(data).to_bytes(8, "little") + data


def plugin_composition_hash() -> str:
    """The ADR-041 amendment A4 hash of the fixture room's one plugin: its name, version and
    the hash of its sorted, distinct capability (owned Event type) names."""
    names = sorted(set(ROOM_PLUGIN_EVENT_TYPES))
    capabilities = golden.blake3(
        CAPABILITY_SET_TAG + len(names).to_bytes(8, "little") + b"".join(
            framed(name.encode("ascii")) for name in names
        )
    )
    return golden.blake3(
        PLUGIN_COMPOSITION_TAG
        + (1).to_bytes(8, "little")
        + framed(ROOM_PLUGIN["plugin_id"].encode("ascii"))
        + framed(ROOM_PLUGIN["version"].encode("ascii"))
        + capabilities
    ).hex()


def room_rules(value_micro: int) -> list[dict]:
    return [{"rule_id": "gateway-world-actions.nudge.scale", "value_micro": value_micro}]


def room_descriptor(
    value_micro: int,
    privacy_export_ref: str = "{consent}",
    governance_ref: str = GOVERNANCE,
    persona: str = ACTOR,
) -> dict:
    """The fixture room's `ScenarioRoomInput`: one persona (by default the fixture actor) and
    one society participant, the fixture plugin and one rule of it, the governance record (by
    default the recorded one) and the consent (by default the last `consent` capture)."""
    return {
        "governance_ref": governance_ref,
        "initial_conditions": [{"dimension": "trust", "entity_id": SOCIETY, "value_micro": 600000}],
        "intervention_policy": 1,
        "max_ticks": 600,
        "participants": [
            {"entity_id": persona, "kind": "persona"},
            {"entity_id": SOCIETY, "kind": "society"},
        ],
        "plugins": [ROOM_PLUGIN],
        "privacy_export_ref": privacy_export_ref,
        "rules": room_rules(value_micro),
        "schema_version": 1,
        "scheduler_policy": 0,
        "scheduler_seed": "04" * 32,
        "tick_duration_ms": 100,
    }


def room_revision_body(revision: int, value_micro: int, seq: int) -> dict:
    """The `ScenarioRoomRevision` the contract prescribes for a fixture room revision committed
    at `seq` of its room Timeline, under the Local binding at epoch 1. It echoes the captured
    room as its `id` and `room_id` and the captured consent as its `privacy_export_ref`; the
    Timeline and Event IDs, the correlation ID, the descriptor hash and the provenance digest
    (which covers the descriptor hash) are run-local and normalized."""
    descriptor = room_descriptor(value_micro)
    descriptor.update(
        {
            "correlation_id": "<correlation>",
            "descriptor_hash": "<hash>",
            "plugin_composition_hash": plugin_composition_hash(),
            "revision": revision,
            "room_id": "{room}",
            "rule_set_hash": golden.blake3(jcs(room_rules(value_micro))).hex(),
        }
    )
    return {
        "availability": {"state": "available", "withheld": []},
        "commit": {
            "event_id": "<ulid>",
            "event_schema_id": "room.revision.v1",
            "next_cursor": "<cursor>",
            "schema_id": "urn:pigloros:gateway:v1:schema:committed-event-receipt",
            "seq": seq,
            "timeline_id": "<ulid>",
        },
        "descriptor": descriptor,
        "execution_profile": {
            "profile_kind": "epf1",
            "reason": "not-installed",
            "state": "unavailable",
        },
        "id": "{room}",
        "mode_profile": {
            "binding_epoch": 1,
            "mode": "local",
            "mode_profile_digest": MODE_PROFILE_DIGESTS["gateway-mode-local-v1"],
            "mode_profile_id": "gateway-mode-local-v1",
            "profile_kind": "gateway-mode-v1",
        },
        "parent_revision": None if revision == 1 else revision - 1,
        "provenance": {"digest": "<hash>", "origin": "principal-authored"},
        "revision": revision,
        "schema_id": ROOM_REVISION_SCHEMA,
    }


def create_room(
    expect: dict, capture: bool = False, value_micro: int = 250000, **descriptor: str
) -> Exchange:
    return Exchange(
        "loopback",
        "POST",
        ROOMS_PATH,
        expect,
        actor=True,
        body={"descriptor": room_descriptor(value_micro, **descriptor)},
        has_body=True,
        capture="room" if capture else None,
    )


def derive_room(expect: dict, value_micro: int, parent_revision: int = 1) -> Exchange:
    return Exchange(
        "loopback",
        "POST",
        ROOM_REVISIONS_PATH,
        expect,
        actor=True,
        body={"descriptor": room_descriptor(value_micro), "parent_revision": parent_revision},
        has_body=True,
    )


def room_session(*consents: str) -> Exchange:
    """The `authorized-rooms` Principal's Session, capturing its consent: the capture is
    observed with the slot it fills, so the consent reads `{consent}`."""
    listed = [
        {"consent_ref": "{consent}", "export_permitted": True, "state": state}
        for state in consents
    ]
    body = session_body("gateway-mode-local-v1", "local", "denied", ROOM_GRANTS, 3, listed)
    return session(observed(200, json_body(body)), capture="consent")


def room_exchanges() -> list[Exchange]:
    """#303: a room is created (`201`), answered with its original on an exact retry (`200`),
    read back, and derived to revision 2, the third Event of its room Timeline after the
    derive's request claim."""
    created = room_revision_body(1, 250000, 1)
    return [
        room_session("granted"),
        create_room(observed(201, json_body(created)), capture=True),
        create_room(observed(200, json_body(created))),
        Exchange(
            "loopback",
            "GET",
            f"{ROOM_REVISIONS_PATH}/1",
            observed(200, json_body(created)),
            actor=True,
        ),
        derive_room(observed(201, json_body(room_revision_body(2, 500000, 3))), 500000),
    ]


def room_conflict_exchanges() -> list[Exchange]:
    """#303: the sub-case's one idempotency key used for a different create is
    `409 idempotency-conflict`; a derive repeated from the same parent hashes like the head and
    answers it (`200`, the ADR-041 section 7 duplicate), and a different derive from that
    non-head parent is `409 append-conflict`."""
    derived = observed(200, json_body(room_revision_body(2, 500000, 3)))
    return [
        room_session("granted"),
        create_room(observed(201, json_body(room_revision_body(1, 250000, 1))), capture=True),
        create_room(routed_problem(409, "idempotency-conflict", ROOMS_PATH), value_micro=1),
        derive_room(observed(201, json_body(room_revision_body(2, 500000, 3))), 500000),
        derive_room(derived, 500000),
        derive_room(problem(409, "append-conflict", ROOM_REVISIONS_INSTANCE), 750000),
    ]


REFUSED = {"refused": "capability-denied"}
EMPTY_PAGE = observed(
    200, json_body({"events": [], "next_cursor": None, "next_from_seq": None})
)
TIMELINE_PATH = "/v1/timelines/{timeline}"
EVENTS_PATH = f"{TIMELINE_PATH}/events"
ACTIONS_PATH = f"{TIMELINE_PATH}/actions"
SIGNALS_PATH = f"{TIMELINE_PATH}/signals"
PROJECTION_PATH = f"{TIMELINE_PATH}/projection"


def empty_projection_body() -> dict:
    """The `ProjectionView` of an empty root Timeline under the Local binding at epoch 1; the
    Timeline ID and the provenance digest (which covers it) are run-local and normalized."""
    return {
        "at_seq": 0,
        "availability": {"state": "available", "withheld": []},
        "entries": [],
        "execution_profile": {
            "profile_kind": "epf1",
            "reason": "not-installed",
            "state": "unavailable",
        },
        "fold_cursor": 0,
        "generation": 0,
        "id": "<ulid>",
        "mode_profile": {
            "binding_epoch": 1,
            "mode": "local",
            "mode_profile_digest": MODE_PROFILE_DIGESTS["gateway-mode-local-v1"],
            "mode_profile_id": "gateway-mode-local-v1",
            "profile_kind": "gateway-mode-v1",
        },
        "next_cursor": None,
        "provenance": {"digest": "<hash>", "origin": "host-derived"},
        "schema_id": "urn:pigloros:gateway:v1:schema:projection",
        "timeline_id": "<ulid>",
    }


def read_projection(expect: dict, query: str = "") -> Exchange:
    return Exchange("loopback", "GET", f"{PROJECTION_PATH}{query}", expect, actor=True)


def health(router: str = "loopback") -> Exchange:
    return Exchange(router, "GET", "/health", observed(200, json_body({"ok": True})))


def ledger(router: str = "loopback") -> Exchange:
    view = {"domain": "piglor.com", "ledger": [], "path": "/ledger"}
    return Exchange(router, "GET", "/v1/ledger", observed(200, json_body(view)))


def create(
    name: str, capture: bool = True, expect: dict | None = None, actor: bool = False
) -> Exchange:
    """Create a Timeline; on the `authorized` Gateway the fixture actor must send it (#1361)."""
    created = observed(201, json_body({"head": 0, "id": "<ulid>", "name": name}))
    return Exchange(
        "loopback",
        "POST",
        "/v1/timelines",
        created if expect is None else expect,
        actor=actor,
        body={"name": name},
        has_body=True,
        capture="timeline" if capture else None,
    )


def poll(expect: dict, query: str = "", actor: bool = False, router: str = "loopback") -> Exchange:
    return Exchange(router, "GET", f"{EVENTS_PATH}{query}", expect, actor=actor)


def signal_request(subject: str) -> dict:
    return {
        "entity_id": ENTITY,
        "dimension": "trust",
        "value": 0.5,
        "subject": subject,
        "object": None,
    }


def signal_view(subject: str, seq: int) -> dict:
    return {
        "entity": ENTITY,
        "event_type": "society.signal",
        "id": "<ulid>",
        "payload": {"dimension": "trust", "object": None, "subject": subject, "value": 0.5},
        "payload_hex": signal_payload("trust", 0.5, subject).hex(),
        "seq": seq,
    }


def signal(subject: str, expect: dict, router: str = "loopback") -> Exchange:
    return Exchange(
        router,
        "POST",
        SIGNALS_PATH,
        expect,
        body=signal_request(subject),
        has_body=True,
    )


def world_action(params: list) -> dict:
    return {
        "actor_entity_id": ACTOR,
        "body_entity_id": BODY,
        "action_kind": "impulse",
        "params": params,
        "action_scope": 0,
        "catalogue_version": 1,
        "tick": 1,
    }


def action(
    expect: dict,
    params: list | None = None,
    event_type: str = "world.action.v1",
    capability: str = "world.action.v1.submit",
) -> Exchange:
    body = {
        "entity_id": ACTOR,
        "event_type": event_type,
        "capability": capability,
        "payload": world_action([0.5, 0.25] if params is None else params),
    }
    return Exchange(
        "loopback", "POST", ACTIONS_PATH, expect, body=body, has_body=True
    )


ERASURES_PATH = "/v1/me/erasures"
ERASURE_PATH = f"{ERASURES_PATH}/{{erasure}}"
# The problem `instance` of the getErasure route: its route template.
ERASURE_INSTANCE = f"{ERASURES_PATH}/{{erasure_id}}"
# An erasure ID no fixture Gateway holds.
UNKNOWN_ERASURE = "01JC0GATEWAYW90ERASVRE0001"
# The compiled Local erasure policy (ELP1) every Local erasure request pins (ADR-136 §4): the
# digest pos-runtime pins as LOCAL_ERASURE_POLICY_REFERENCE_V1 and recomputes in its tests.
LOCAL_ERASURE_POLICY = "fe93f31901ca7038c8939db15bdc6fa52c262c110ec8b64f2ec5d8cfb17a197e"
RETAINED_CLASSES = ["public-record", "aggregate", "structural-audit-metadata"]


def erasure_request(scope: str, impact: bool = True) -> dict:
    return {"scope": scope, "impact_acknowledged": impact}


def request_erasure(
    expect: dict, scope: str = "private-subject-data", impact: bool = True, actor: bool = True,
    capture: bool = False,
) -> Exchange:
    """`requestErasure` as the fixture actor; every request carries the sub-case ID as its
    Idempotency-Key."""
    return Exchange(
        "loopback",
        "POST",
        ERASURES_PATH,
        expect,
        actor=actor,
        body=erasure_request(scope, impact),
        has_body=True,
        capture="erasure" if capture else None,
    )


def read_erasure(expect: dict, path: str = ERASURE_PATH) -> Exchange:
    return Exchange("loopback", "GET", path, expect, actor=True)


EXPORTS_PATH = "/v1/me/exports"
# The problem `instance` of the getExport and getExportMember routes: their route templates.
EXPORT_INSTANCE = f"{EXPORTS_PATH}/{{export_id}}"
EXPORT_MEMBER_INSTANCE = f"{EXPORT_INSTANCE}/members/{{member_index}}"
# An export ID no fixture Gateway holds.
UNKNOWN_EXPORT = "01JC0GATEWAYW90EXP0RT00099"


def export_request(acknowledged: bool = True) -> dict:
    return {
        "schema_version": 1,
        "include": ["events"],
        "external_copy_acknowledged": acknowledged,
    }


def request_export(
    expect: dict,
    acknowledged: bool = True,
    actor: bool = True,
    version: int = 1,
    capture: bool = False,
) -> Exchange:
    """`createExport` as the fixture actor; every request carries the sub-case ID as its
    Idempotency-Key."""
    return Exchange(
        "loopback",
        "POST",
        EXPORTS_PATH,
        expect,
        actor=actor,
        body=export_request(acknowledged) | {"schema_version": version},
        has_body=True,
        capture="export" if capture else None,
    )


def read_export(
    expect: dict, path: str = f"{EXPORTS_PATH}/{UNKNOWN_EXPORT}", actor: bool = True
) -> Exchange:
    return Exchange("loopback", "GET", path, expect, actor=actor)


# The length of the `EXM3` of the one volume of an `events` export without a data member: its
# fields are the magic, the version, three 16-byte IDs, one include code, no binding, the series
# ID (16 bytes), the volume number, no predecessor, start or next position, the claim code and
# no member.
EMPTY_MANIFEST_BYTES = 84


def export_receipt(key: str) -> dict:
    """The `202` admission receipt of the captured export under the Idempotency-Key `key`; the
    cut and the consent digests cover run-local IDs, normalized away."""
    return {
        "bound_inputs": {
            "consent": "<hash>",
            "cut": "<hash>",
            "mode_profile": MODE_PROFILE_DIGESTS["gateway-mode-local-v1"],
        },
        "idempotency_key_digest": golden.blake3(key.encode("ascii")).hex(),
        "operation_id": "{export}",
        "operation_url": f"{EXPORTS_PATH}/<ulid>",
        "request_id": "{export}",
        "schema_id": "urn:pigloros:gateway:v1:schema:admission-receipt",
        "state": "admitted",
    }


def empty_export() -> dict:
    """The `Export` of an actor that owns no Timeline: the manifest is its one member, under the
    Local binding, with the manifest, provenance and reference digests normalized away."""
    manifest = {"byte_size": EMPTY_MANIFEST_BYTES, "digest": "<hash>"}
    return {
        "availability": {"state": "available", "withheld": []},
        "execution_profile": {
            "profile_kind": "epf1",
            "reason": "not-installed",
            "state": "unavailable",
        },
        "external_copy_disclosure": "copies-outside-pigloros-cannot-be-recalled",
        "generation": 0,
        "id": "{export}",
        "include": ["events"],
        "member_count": 1,
        "members": [
            manifest
            | {
                "class": "repro-manifest",
                "index": 0,
                "media_type": "application/cbor",
                "optionality": "required",
                "ref": "<hash>",
                "replay_claim": "exact",
                "state": "none",
            }
        ],
        "mode_profile": {
            "binding_epoch": 1,
            "mode": "local",
            "mode_profile_digest": MODE_PROFILE_DIGESTS["gateway-mode-local-v1"],
            "mode_profile_id": "gateway-mode-local-v1",
            "profile_kind": "gateway-mode-v1",
        },
        "next_cursor": None,
        "produced_under_mode_profiles": [],
        "provenance": {"digest": "<hash>", "origin": "host-derived"},
        "replay_claim": "exact",
        "repro_manifest": manifest | {"replay_claim": "exact", "signature": "unsigned"},
        "schema_id": "urn:pigloros:gateway:v1:schema:export",
        "series": {"more": False, "next_export_id": None, "series_id": "{export}", "volume": 1},
        "state": "exported",
    }


def export_exchanges() -> list[Exchange]:
    """ADR-142 P43: an export is admitted (`202`), an exact retry answers the same receipt, and
    the export reads back with its manifest as its one member."""
    receipt = observed(202, json_body(export_receipt("pos.12")))
    return [
        request_export(receipt, capture=True),
        request_export(receipt),
        read_export(observed(200, json_body(empty_export())), f"{EXPORTS_PATH}/{{export}}"),
    ]


def admission_receipt(key: str) -> dict:
    """The `202` admission receipt of the captured erasure under the Idempotency-Key `key`:
    BLAKE3 of the key, the pinned policy, the Local mode profile, and the bundle digest that
    covers the store's own erasure identity, normalized away (ADR-136 §7)."""
    return {
        "bound_inputs": {
            "mode_profile": MODE_PROFILE_DIGESTS["gateway-mode-local-v1"],
            "policy": LOCAL_ERASURE_POLICY,
            "trust": "<hash>",
        },
        "idempotency_key_digest": golden.blake3(key.encode("ascii")).hex(),
        "operation_id": "{erasure}",
        "operation_url": f"{ERASURES_PATH}/<ulid>",
        "request_id": "{erasure}",
        "schema_id": "urn:pigloros:gateway:v1:schema:admission-receipt",
        "state": "admitted",
    }


def submitted_erasure() -> dict:
    """The `Erasure` of a submitted private-subject-data request no driver advanced: generation
    0, no obligation yet, the exact claim, the ERS1 state digest normalized away, and the
    store's redaction generation 0, as no ELCG1 has committed (#1407)."""
    return {
        "acknowledgements": {"classes": [], "positive": 0, "required": 0},
        "availability": {"state": "available", "withheld": []},
        "execution_profile": {
            "profile_kind": "epf1",
            "reason": "not-installed",
            "state": "unavailable",
        },
        "external_copies": "not-covered",
        "generation": 0,
        "id": "{erasure}",
        "mode_profile": {
            "binding_epoch": 1,
            "mode": "local",
            "mode_profile_digest": MODE_PROFILE_DIGESTS["gateway-mode-local-v1"],
            "mode_profile_id": "gateway-mode-local-v1",
            "profile_kind": "gateway-mode-v1",
        },
        "provenance": {"digest": "<hash>", "origin": "host-derived"},
        "redaction_generation": 0,
        "replay_claim": "exact",
        "retained_classes": RETAINED_CLASSES,
        "schema_id": "urn:pigloros:gateway:v1:schema:erasure",
        "scope": "private-subject-data",
        "state": "submitted",
    }


def erasure_exchanges() -> list[Exchange]:
    """#1449: a request is admitted (`202`), an exact retry answers the same receipt, the same
    key for another scope is the `409` `idempotency-conflict` problem, and the erasure reads
    back as submitted."""
    receipt = observed(202, json_body(admission_receipt("pos.10")))
    return [
        request_erasure(receipt, capture=True),
        request_erasure(receipt),
        request_erasure(
            problem(409, "idempotency-conflict", ERASURES_PATH), scope="consented-shared-data"
        ),
        read_erasure(observed(200, json_body(submitted_erasure()))),
    ]


def preview_request(profile_id: str | None = "deterministic-local-v1", version: int = 1) -> dict:
    """A `createDecisionPreview` body naming input revisions no fixture Gateway holds; without
    `profile_id` when it is None."""
    def reference(identifier: str) -> dict:
        return {"id": identifier, "revision": 1, "digest": "ab" * 32}

    body = {
        "schema_version": version,
        "scenario_room": reference("01JC0GATEWAYW9R00M00000001"),
        "preference": reference("01JC0GATEWAYW9PREF0000001A"),
        "option_spec": reference("01JC0GATEWAYW9QPT10N00001A"),
    }
    if profile_id is not None:
        body["profile_id"] = profile_id
    return body


def create_preview(expect: dict, actor: bool = True, **request) -> Exchange:
    """`createDecisionPreview` (#305); every request carries the sub-case ID as its
    Idempotency-Key."""
    return Exchange(
        "loopback",
        "POST",
        PREVIEWS_PATH,
        expect,
        actor=actor,
        body=preview_request(**request),
        has_body=True,
    )


def read_preview(expect: dict) -> Exchange:
    return Exchange("loopback", "GET", f"{PREVIEWS_PATH}/{UNKNOWN_PREVIEW}", expect, actor=True)


def preview_action(
    expect: dict,
    actor: bool = True,
    event_type: str = "world.action.v1",
    capability: str = "world.action.v1.submit",
) -> Exchange:
    """`submitSimulatedAction` on a Decision Preview no fixture Gateway holds; every
    request carries the sub-case ID as its Idempotency-Key."""
    body = {
        "entity_id": ACTOR,
        "event_type": event_type,
        "capability": capability,
        "payload": world_action([0.5, 0.25]),
        "observed_seq": 0,
    }
    return Exchange(
        "loopback",
        "POST",
        f"{PREVIEWS_PATH}/{UNKNOWN_PREVIEW}/actions",
        expect,
        actor=actor,
        body=body,
        has_body=True,
    )


# --- Sub-cases, one list per family ---


def intervention(value: int) -> dict:
    return {
        "ordinal": 0,
        "effective_tick": 1,
        "target_entity_id": SOCIETY,
        "field": "signal_a",
        "operation": "set",
        "value_micro": value,
    }


def counterfactual_request(**members) -> dict:
    """The members a `createFork` and a `createEnsemble` body share, then `members`."""
    return {
        "parent_cut": {"timeline_id": "01JC0GATEWAYW90T1ME11NE001", "seq": 1},
        "horizon_ticks": 10,
        "profile_id": "deterministic-local-v1",
        **members,
    }


def create_fork(expect: dict, actor: bool = True, **extra) -> Exchange:
    """`createFork` on an unknown preview; `extra` adds members to the body."""
    body = counterfactual_request(
        label="Ordinary", interventions=[intervention(250000)], **extra
    )
    path = f"{PREVIEWS_PATH}/{UNKNOWN_PREVIEW}/forks"
    return Exchange("loopback", "POST", path, expect, actor=actor, body=body, has_body=True)


def create_ensemble(
    expect: dict, measures: int = 0, replicates: int | None = None, field: str = "pos_x"
) -> Exchange:
    """`createEnsemble` on an unknown preview, naming the same measure of `field` `measures`
    times."""
    conditions = [
        {"label": name, "condition": name, "interventions": [intervention(value)]}
        for name, value in (("ordinary", 250000), ("adversarial", -750000))
    ]
    if replicates is not None:
        conditions[0]["replicates"] = replicates
    measure = {"state_schema_id": "world.body.v1", "entity_id": BODY, "field": field}
    body = counterfactual_request(conditions=conditions, measures=[measure] * measures)
    path = f"{PREVIEWS_PATH}/{UNKNOWN_PREVIEW}/ensembles"
    return Exchange("loopback", "POST", path, expect, actor=True, body=body, has_body=True)


def read_counterfactual(path: str, expect: dict) -> Exchange:
    return Exchange("loopback", "GET", path, expect, actor=True)


def counterfactual_reads(status: int, code: str) -> list[Exchange]:
    """The three reads of an unknown Fork or Ensemble, each answering one problem."""
    fork = f"/v1/forks/{UNKNOWN_FORK}"
    ensemble = f"/v1/ensembles/{UNKNOWN_ENSEMBLE}"
    return [
        read_counterfactual(fork, problem(status, code, FORK_INSTANCE)),
        read_counterfactual(ensemble, problem(status, code, ENSEMBLE_INSTANCE)),
        read_counterfactual(f"{ensemble}/result", problem(status, code, RESULT_INSTANCE)),
    ]


# --- Authoring context, Preference, OptionSpec and evidence requests ---

AUTHORING_PATH = "/v1/authoring-context"
AUTHORING_SCHEMA = "urn:pigloros:gateway:v1:schema:authoring-context"
AUTHORING_DOMAIN = b"PiglorOS.GatewayAuthoringContext.v1\x00"
# The golden `getAuthoringContext` examples of the contract, which pin the release digest of
# each admitted Plugin.
AUTHORING_EXAMPLES = tuple(
    ROOT / f"contracts/gateway/v1/examples/authoring-context-{name}.json"
    for name in ("local", "air-gapped")
)
PREFERENCES_PATH = "/v1/preferences"
OPTION_SPECS_PATH = "/v1/option-specs"
PREFERENCE_INSTANCE = f"{PREFERENCES_PATH}/{{preference_id}}/revisions/{{revision}}"
OPTION_SPEC_INSTANCE = f"{OPTION_SPECS_PATH}/{{option_spec_id}}/revisions/{{revision}}"
EVIDENCE_INSTANCE = f"{PREVIEW_INSTANCE}/evidence"
# A Preference and an OptionSpec ID no fixture Gateway holds.
UNKNOWN_PREFERENCE = "01JC0GATEWAYW9PREF00000099"
UNKNOWN_OPTION_SPEC = "01JC0GATEWAYW9QPT10N000099"
OTHER_MAJOR_PATH = "/v2/session"


def cbor_array(items: list[bytes]) -> bytes:
    return cbor_head(4, len(items)) + b"".join(items)


def authoring_digest(body: dict) -> str:
    """The `provenance.digest` of an `AuthoringContext`, as its schema states it: BLAKE3 of the
    domain tag and the deterministic CBOR array of the disclosed fields."""
    governance = body["governance_record_id"]
    record = cbor_array(
        [
            cbor_text(body["id"]),
            cbor_head(0, body["generation"]),
            cbor_head(0, body["redaction_generation"]),
            cbor_text(body["mode_profile"]["mode_profile_digest"]),
            cbor_head(0, body["mode_profile"]["binding_epoch"]),
            b"\xf6" if governance is None else cbor_text(governance),
            cbor_array(
                [
                    cbor_array(
                        [
                            cbor_text(plugin[name])
                            for name in ("plugin_id", "version", "release_digest")
                        ]
                    )
                    for plugin in body["admitted_plugins"]
                ]
            ),
            cbor_array([cbor_text(entity) for entity in body["world_bodies"]]),
        ]
    )
    return golden.blake3(AUTHORING_DOMAIN + record).hex()


def admitted_plugins() -> list[dict]:
    example = json.loads(AUTHORING_EXAMPLES[0].read_text(encoding="utf-8"))
    return example["response"]["body"]["admitted_plugins"]


def authoring_body(mode_profile_id: str, mode: str) -> dict:
    """The `AuthoringContext` of the `authorized` Principal: no governance record and no world
    body, so its generation is the session generation 1 plus the Plugin catalogue's 1."""
    body = {
        "admitted_plugins": admitted_plugins(),
        "availability": {"state": "available", "withheld": []},
        "execution_profile": {
            "profile_kind": "epf1",
            "reason": "not-installed",
            "state": "unavailable",
        },
        "generation": 2,
        "governance_record_id": None,
        "id": ulid_text(PRINCIPAL_BYTES),
        "mode_profile": {
            "binding_epoch": 1,
            "mode": mode,
            "mode_profile_digest": MODE_PROFILE_DIGESTS[mode_profile_id],
            "mode_profile_id": mode_profile_id,
            "profile_kind": "gateway-mode-v1",
        },
        "redaction_generation": 0,
        "schema_id": AUTHORING_SCHEMA,
        "world_bodies": [],
    }
    body["provenance"] = {"digest": authoring_digest(body), "origin": "host-derived"}
    # The digest covers the Principal ID, which the observation masks.
    body["id"] = "<ulid>"
    return body


def authoring(expect: dict, actor: bool = True) -> Exchange:
    return Exchange("loopback", "GET", AUTHORING_PATH, expect, actor=actor)


def preference_request(version: int = 1, weight: int = 800000) -> dict:
    return {"schema_version": version, "weights": [{"dimension": "nature", "weight_micro": weight}]}


def option_spec_request(version: int = 1, options: int = 2) -> dict:
    alternatives = [
        {"key": "coast", "label": "Move to the coast", "tags": ["nature"]},
        {"key": "city", "label": "Stay in the city", "tags": ["cost"]},
    ]
    return {"schema_version": version, "options": alternatives[:options]}


def create_revision(path: str, body: dict, expect: dict, actor: bool = True) -> Exchange:
    return Exchange("loopback", "POST", path, expect, actor=actor, body=body, has_body=True)


def read_revision(path: str, resource: str, expect: dict, actor: bool = True) -> Exchange:
    return Exchange("loopback", "GET", f"{path}/{resource}/revisions/1", expect, actor=actor)


def revision_exchanges(status: int, code: str, actor: bool = True) -> list[Exchange]:
    """One create and one read of each family, all answered with the same problem."""
    return [
        create_revision(
            PREFERENCES_PATH,
            preference_request(),
            problem(status, code, PREFERENCES_PATH),
            actor,
        ),
        create_revision(
            OPTION_SPECS_PATH,
            option_spec_request(),
            problem(status, code, OPTION_SPECS_PATH),
            actor,
        ),
        read_revision(
            PREFERENCES_PATH,
            UNKNOWN_PREFERENCE,
            problem(status, code, PREFERENCE_INSTANCE),
            actor,
        ),
        read_revision(
            OPTION_SPECS_PATH,
            UNKNOWN_OPTION_SPEC,
            problem(status, code, OPTION_SPEC_INSTANCE),
            actor,
        ),
    ]


def read_evidence(
    expect: dict, actor: bool = True, preview: str = UNKNOWN_PREVIEW, query: str = ""
) -> Exchange:
    path = f"{PREVIEWS_PATH}/{preview}/evidence{query}"
    return Exchange("loopback", "GET", path, expect, actor=actor)


def paging_exchanges() -> list[Exchange]:
    """Two Events read one page at a time: the first page names the second Event's sequence and
    a cursor, the second is exhausted."""
    first = {"events": [signal_view("alice", 1)], "next_cursor": "<cursor>", "next_from_seq": 2}
    last = {"events": [signal_view("bob", 2)], "next_cursor": None, "next_from_seq": None}
    return [
        create("pos-15"),
        signal("alice", observed(201, json_body(signal_view("alice", 1)))),
        signal("bob", observed(201, json_body(signal_view("bob", 2)))),
        poll(observed(200, json_body(first)), "?from_seq=0&limit=1"),
        poll(observed(200, json_body(last)), "?from_seq=2&limit=1"),
    ]


# --- The keyed decision path ---

# The ticks each counterfactual Fork recomputes, after the one simulated action.
KEYED_HORIZON = 3
LOCAL_MODE_PROFILE = {
    "binding_epoch": 1,
    "mode": "local",
    "mode_profile_digest": MODE_PROFILE_DIGESTS["gateway-mode-local-v1"],
    "mode_profile_id": "gateway-mode-local-v1",
    "profile_kind": "gateway-mode-v1",
}
NOT_INSTALLED = {"profile_kind": "epf1", "reason": "not-installed", "state": "unavailable"}
# The installed test execution profile; its digest is captured once, from the preview's receipt.
INSTALLED = {
    "profile_digest": "{profile_digest}",
    "profile_id": "deterministic-local-v1",
    "profile_kind": "epf1",
    "state": "installed",
}
AVAILABLE = {"state": "available", "withheld": []}


def keyed_plugins() -> list[dict]:
    """The four Plugins a Fork's room names, in their canonical order."""
    return [
        {"plugin_id": plugin["plugin_id"], "version": plugin["version"]}
        for plugin in admitted_plugins()
    ]


# The one Event type each room Plugin owns.
KEYED_OWNED = {
    "gateway-world-actions": "world.action.v1",
    "society-area-a": "society.signal.area_a",
    "society-area-b": "society.signal.area_b",
    "society-area-c": "society.signal.area_c",
}


def capability_set_hash(plugin_id: str) -> bytes:
    """The capability-set hash of a Plugin that owns one Event type."""
    return golden.blake3(
        CAPABILITY_SET_TAG
        + (1).to_bytes(8, "little")
        + framed(KEYED_OWNED[plugin_id].encode("ascii"))
    )


def keyed_composition_hash() -> str:
    """The ADR-041 amendment A4 hash of the four Plugins: each owns one Event type."""
    plugins = keyed_plugins()
    record = PLUGIN_COMPOSITION_TAG + len(plugins).to_bytes(8, "little")
    for plugin in plugins:
        record += (
            framed(plugin["plugin_id"].encode("ascii"))
            + framed(plugin["version"].encode("ascii"))
            + capability_set_hash(plugin["plugin_id"])
        )
    return golden.blake3(record).hex()


def keyed_post(
    path: str, body: dict, expect: dict, capture: str | None, key: str
) -> Exchange:
    return Exchange(
        "loopback",
        "POST",
        path,
        expect,
        actor=True,
        body=body,
        has_body=True,
        capture=capture,
        key=key,
    )


def keyed_get(
    path: str, body: dict, until: tuple[str, str] | None = None, capture: str | None = None
) -> Exchange:
    return Exchange(
        "loopback",
        "GET",
        path,
        observed(200, json_body(body)),
        actor=True,
        until=until,
        capture=capture,
    )


def crockford_bytes(ulid: str) -> bytes:
    """The sixteen big-endian bytes of a ULID."""
    number = 0
    for character in ulid:
        number = number * 32 + CROCKFORD.index(character)
    return number.to_bytes(16, "big")


def world_action_view(params: list[float]) -> dict:
    """The committed `world.action.v1` Event as `listEvents` shows it. Its payload is the
    canonical CBOR array of the `WAC1` magic, version 1, the actor and body IDs, the action
    kind, the CBOR actuator pair, scope 0, catalogue version 1 and Tick 1; the JSON view of a
    CBOR byte string is an array of its bytes."""
    action = world_action(params)
    pair = cbor_head(4, len(params)) + b"".join(cbor_float(value) for value in params)
    actor = crockford_bytes(action["actor_entity_id"])
    body = crockford_bytes(action["body_entity_id"])
    items = [
        cbor_head(2, 4) + b"WAC1",
        cbor_head(0, 1),
        cbor_head(2, len(actor)) + actor,
        cbor_head(2, len(body)) + body,
        cbor_text(action["action_kind"]),
        cbor_head(2, len(pair)) + pair,
        cbor_head(0, action["action_scope"]),
        cbor_head(0, action["catalogue_version"]),
        cbor_head(0, action["tick"]),
    ]
    payload = [
        list(b"WAC1"),
        1,
        list(actor),
        list(body),
        action["action_kind"],
        list(pair),
        action["action_scope"],
        action["catalogue_version"],
        action["tick"],
    ]
    return {
        "entity": ACTOR,
        "event_type": "world.action.v1",
        "id": "<ulid>",
        "payload": payload,
        "payload_hex": (cbor_head(4, len(items)) + b"".join(items)).hex(),
        "seq": 1,
    }


def events_page(events: list[dict]) -> dict:
    return {"events": events, "next_cursor": None, "next_from_seq": None}


# The three society areas in the order they are stepped, with the dimension each signals.
AREAS = (("area_a", "trust"), ("area_b", "opinion"), ("area_c", "economy"))
# The Event sequences of a Fork's three Ticks after the factual action at 1; 8 is a checkpoint
# Event that clients do not see.
FORK_SEQUENCES = (2, 3, 4, 5, 6, 7, 9, 10, 11)


def fork_view(assigned: float) -> dict:
    """The society Events of a Fork that assigns `assigned` to `signal_a` from its first Tick:
    area A keeps the assigned value, area B is half of A's and area C three quarters of B's,
    each of the Tick before."""
    ticks = []
    a = b = 0.0
    for _ in range(KEYED_HORIZON):
        a, b, c = assigned, a * 0.5, b * 0.75
        ticks.append((a, b + 0.0, c + 0.0))
    values = [(area, value) for tick in ticks for area, value in zip(AREAS, tick, strict=True)]
    return events_page(
        [
            {
                "entity": SOCIETY,
                "event_type": f"society.signal.{area}",
                "id": "<ulid>",
                "payload": {
                    "dimension": dimension,
                    "object": None,
                    "subject": None,
                    "value": value,
                },
                "payload_hex": signal_payload(dimension, value, None).hex(),
                "seq": seq,
            }
            for seq, ((area, dimension), value) in zip(FORK_SEQUENCES, values, strict=True)
        ]
    )


def timeline_events(slot: str, page: dict, query: str = "") -> Exchange:
    return keyed_get(f"/v1/timelines/{slot}/events{query}", page)


def keyed_room() -> Exchange:
    """A room a Fork can be made of: the four Plugins and one society participant."""
    descriptor = room_descriptor(250000)
    descriptor["plugins"] = keyed_plugins()
    created = room_revision_body(1, 250000, 1)
    created["descriptor"].update(
        {"plugins": keyed_plugins(), "plugin_composition_hash": keyed_composition_hash()}
    )
    created["provenance"] = {"digest": "{room_digest}", "origin": "principal-authored"}
    return keyed_post(
        ROOMS_PATH,
        {"descriptor": descriptor},
        observed(201, json_body(created)),
        "room-ref",
        "keyed-room",
    )


def revision_body(schema: str, slot: str, member: str, entries: list) -> dict:
    """The first revision of the fixture actor's Preference or OptionSpec."""
    return {
        "availability": AVAILABLE,
        "blind": "<hash>",
        "digest": f"{{{slot}_digest}}",
        "execution_profile": NOT_INSTALLED,
        "id": f"{{{slot}}}",
        "mode_profile": LOCAL_MODE_PROFILE,
        "parent_revision": None,
        "provenance": {"digest": "<hash>", "origin": "principal-authored"},
        "revision": 1,
        "schema_id": f"urn:pigloros:gateway:v1:schema:{schema}",
        "schema_version": 1,
        "subject_entity_id": ACTOR,
        member: entries,
    }


def keyed_revisions() -> list[Exchange]:
    """A Preference and an OptionSpec are created and read back."""
    preference = preference_request()
    options = option_spec_request()
    families = (
        (PREFERENCES_PATH, preference, "preference-revision", "preference", "weights"),
        (OPTION_SPECS_PATH, options, "option-spec-revision", "option_spec", "options"),
    )
    exchanges = []
    for path, request, schema, slot, member in families:
        body = revision_body(schema, slot, member, request[member])
        capture = slot.replace("_", "-")
        expect = observed(201, json_body(body))
        exchanges.append(keyed_post(path, request, expect, capture, f"keyed-{capture}"))
        exchanges.append(keyed_get(f"{path}/{{{slot}}}/revisions/1", body))
    return exchanges


def keyed_receipt(key: str, slot: str, collection: str, bound_inputs: dict) -> dict:
    """The `202` admission receipt of the resource captured as `slot`."""
    return observed(
        202,
        json_body(
            {
                "bound_inputs": bound_inputs,
                "idempotency_key_digest": golden.blake3(key.encode("ascii")).hex(),
                "operation_id": f"{{{slot}}}",
                "operation_url": f"/v1/{collection}/<ulid>",
                "request_id": f"{{{slot}}}",
                "schema_id": "urn:pigloros:gateway:v1:schema:admission-receipt",
                "state": "admitted",
            }
        ),
    )


def committed_receipt(seq: int, event_schema_id: str, next_cursor: str | None) -> dict:
    return {
        "event_id": "<ulid>",
        "event_schema_id": event_schema_id,
        "next_cursor": next_cursor,
        "schema_id": "urn:pigloros:gateway:v1:schema:committed-event-receipt",
        "seq": seq,
        "timeline_id": "<ulid>",
    }


def keyed_preview() -> list[Exchange]:
    """A Decision Preview is admitted and read until it commits its Recommendation: the one
    weight, on `nature`, scores the `coast` option alone."""
    references = {
        "scenario_room": {"id": "{room}", "revision": 1, "digest": "{room_digest}"},
        "preference": {"id": "{preference}", "revision": 1, "digest": "{preference_digest}"},
        "option_spec": {"id": "{option_spec}", "revision": 1, "digest": "{option_spec_digest}"},
    }
    request = {"schema_version": 1, "profile_id": "deterministic-local-v1", **references}
    bound = {name: reference["digest"] for name, reference in references.items()}
    bound["execution_profile"] = "{profile_digest}"
    bound["mode_profile"] = MODE_PROFILE_DIGESTS["gateway-mode-local-v1"]
    weight = preference_request()["weights"][0]["weight_micro"]
    committed = {
        "actuation": "none",
        "availability": AVAILABLE,
        "calibration": {"reason": "no-resolved-predictions", "status": "unavailable"},
        "committed": committed_receipt(2, "preview.result.v1", None),
        "execution_profile": INSTALLED,
        "factual_timeline_id": None,
        "failure": None,
        "generation": 2,
        "id": "{preview}",
        "inputs": references,
        "mode_profile": LOCAL_MODE_PROFILE,
        "proposals": "inert",
        "provenance": {"digest": "<hash>", "origin": "host-derived"},
        "recommendation": {
            "margin_micro": weight,
            "option_key": "coast",
            "scores": [
                {"match_score_micro": weight, "option_key": "coast"},
                {"match_score_micro": 0, "option_key": "city"},
            ],
            "status": "computed",
            "toss_up": False,
        },
        "schema_id": "urn:pigloros:gateway:v1:schema:decision-preview",
        "state": "committed",
        "uncertainty": {"status": "unavailable"},
    }
    receipt = keyed_receipt("keyed-preview", "preview", "decision-previews", bound)
    return [
        keyed_post(PREVIEWS_PATH, request, receipt, "preview", "keyed-preview"),
        keyed_get(f"{PREVIEWS_PATH}/{{preview}}", committed, ("/state", "committed")),
    ]


def keyed_action() -> Exchange:
    """One simulated action opens the preview's factual Timeline."""
    body = {
        "entity_id": ACTOR,
        "event_type": "world.action.v1",
        "capability": "world.action.v1.submit",
        "payload": world_action([0.5, 0.25]),
        "observed_seq": 0,
    }
    receipt = committed_receipt(1, "world.action.v1", "<cursor>")
    return keyed_post(
        f"{PREVIEWS_PATH}/{{preview}}/actions",
        body,
        observed(201, json_body(receipt)),
        "action",
        "keyed-action",
    )


def keyed_intervention(value: int) -> dict:
    return {**intervention(value), "effective_tick": 2}


def keyed_cut(**members) -> dict:
    return {
        "parent_cut": {"timeline_id": "{factual}", "seq": 1},
        "horizon_ticks": KEYED_HORIZON,
        "profile_id": "deterministic-local-v1",
        **members,
    }


def keyed_resource(schema: str, slot: str, generation: int) -> dict:
    """The members an ended Fork and an ended Ensemble share."""
    return {
        "availability": AVAILABLE,
        "execution_profile": INSTALLED,
        "generation": generation,
        "horizon_ticks": KEYED_HORIZON,
        "id": f"{{{slot}}}",
        "mode_profile": LOCAL_MODE_PROFILE,
        "parent_cut": {"timeline_id": "<ulid>", "seq": 1},
        "people_after_cut": "absent",
        "preview_id": "{preview}",
        "provenance": {"digest": "<hash>", "origin": "host-derived"},
        "replay_claim": "exact",
        "schema_id": f"urn:pigloros:gateway:v1:schema:{schema}",
        "tier": "strict",
    }


def keyed_member(label: str) -> dict:
    """One completed Fork: the action is Tick 1, so it recomputes Ticks 2 to 4."""
    return {
        "counterfactual_claim": "profile-recomputation",
        "failure": None,
        "fork_generation": 1,
        "label": label,
        "recomputed_through_tick": 1 + KEYED_HORIZON,
        "state": "complete",
        "timeline_id": "<ulid>",
    }


def keyed_ensemble_result(conditions: tuple) -> dict:
    """The result of the launch Ensemble: one run of each condition, no control and no
    measures, and no model served, since the Forks recompute without one."""
    return {
        "availability": AVAILABLE,
        "conditions": [
            {
                "common_random_numbers": True,
                "complete_members": 1,
                "condition": name,
                "condition_index": index,
                "excluded_members": 0,
                "exclusion_rate_differs_from_control": False,
                "label": label,
                "measures": [],
                "mixed_models": False,
                "provider_change": None,
            }
            for index, (label, name, _) in enumerate(conditions)
        ],
        "control_check": None,
        "control_check_recorded": False,
        "execution_profile": INSTALLED,
        "generation": 3,
        "id": "{ensemble}",
        "measures": [],
        "measures_outcome": {"state": "complete"},
        "members": [
            {
                "condition_index": index,
                "control_check": False,
                "counterfactual_claim": "profile-recomputation",
                "failure": None,
                "horizon_bound_ticks": None,
                "measures": [],
                "ordinal": index,
                "reached_tick": 1 + KEYED_HORIZON,
                "replicate_index": 0,
                "served_models": [],
                "state": "complete",
                "stop_reason": None,
            }
            for index in range(len(conditions))
        ],
        "mode_profile": LOCAL_MODE_PROFILE,
        "people_after_cut": "absent",
        "people_withheld": None,
        "preview_id": "{preview}",
        "provenance": {"digest": "<hash>", "origin": "host-derived"},
        "schema_id": "urn:pigloros:gateway:v1:schema:ensemble-result",
        "tier": "strict",
    }


def keyed_counterfactuals() -> list[Exchange]:
    """One Fork, then an ordinary and an adversarial Ensemble, each read until it completes."""
    bound = {"preview": "<hash>", "request": "<hash>", "execution_profile": "{profile_digest}"}
    fork_request = keyed_cut(label="Ordinary", interventions=[keyed_intervention(250000)])
    fork = {
        **keyed_resource("fork", "fork", 2),
        **keyed_member("Ordinary"),
        "correlation_id": "<correlation>",
    }
    conditions = (("Ordinary", "ordinary", 250000), ("Adversarial", "adversarial", -750000))
    ensemble_request = keyed_cut(
        conditions=[
            {"label": label, "condition": name, "interventions": [keyed_intervention(value)]}
            for label, name, value in conditions
        ],
        measures=[],
    )
    ensemble = {
        **keyed_resource("ensemble", "ensemble", 3),
        "counterfactual_claim": "profile-recomputation",
        "forks": [
            {
                **keyed_member(label),
                "condition": name,
                "condition_index": index,
                "control_check": False,
                "ordinal": index,
                "replicate_index": 0,
            }
            for index, (label, name, _) in enumerate(conditions)
        ],
        "state": "complete",
    }
    complete = ("/state", "complete")
    return [
        keyed_post(
            f"{PREVIEWS_PATH}/{{preview}}/forks",
            fork_request,
            keyed_receipt("keyed-fork", "fork", "forks", bound),
            "fork",
            "keyed-fork",
        ),
        keyed_get("/v1/forks/{fork}", fork, complete, "fork-timeline"),
        timeline_events("{fork_timeline}", fork_view(0.25), "?from_seq=2"),
        keyed_post(
            f"{PREVIEWS_PATH}/{{preview}}/ensembles",
            ensemble_request,
            keyed_receipt("keyed-ensemble", "ensemble", "ensembles", bound),
            "ensemble",
            "keyed-ensemble",
        ),
        keyed_get("/v1/ensembles/{ensemble}", ensemble, complete, "ensemble-members"),
        timeline_events("{ordinary_timeline}", fork_view(0.25), "?from_seq=2"),
        timeline_events("{adversarial_timeline}", fork_view(-0.75), "?from_seq=2"),
        Exchange(
            "loopback",
            "GET",
            "/v1/ensembles/{ensemble}/result",
            observed(200, json_body(keyed_ensemble_result(conditions))),
            actor=True,
        ),
    ]


def selected(members: dict) -> dict:
    """An expected body that compares only the members it names, by JSON pointer."""
    return {"selected": members}


def keyed_replay() -> list[Exchange]:
    """The actor exports their events and replays the factual Timeline to a verified-exact
    end. The profile digests, the provenance digests and the result digest cover run-local
    bytes, so each answer compares only the members the contract fixes."""
    volume = {
        "/schema_id": "urn:pigloros:gateway:v1:schema:export",
        "/id": "{export}",
        "/include": ["events"],
        "/state": "exported",
        "/series/volume": 1,
        "/series/next_export_id": None,
        "/series/more": False,
        "/repro_manifest/signature": "signed",
        "/replay_claim": "exact",
    }
    request = {
        "export_id": "{export}",
        "expected_manifest_digest": "{manifest_digest}",
        "timeline_id": "{factual}",
        "reproducibility_class": "recorded-replay",
        "profile_id": "replay-v1",
        "minimum_replay_claim": "exact",
    }
    receipt = {
        "/schema_id": "urn:pigloros:gateway:v1:schema:admission-receipt",
        "/request_id": "{replay}",
        "/operation_id": "{replay}",
        "/state": "admitted",
        "/operation_url": f"{REPLAYS_PATH}/<ulid>",
        "/idempotency_key_digest": golden.blake3(b"keyed-replay").hex(),
        "/bound_inputs/manifest": "{manifest_digest}",
    }
    done = {
        "/schema_id": "urn:pigloros:gateway:v1:schema:replay",
        "/id": "{replay}",
        "/generation": 2,
        "/mode_profile": LOCAL_MODE_PROFILE,
        "/execution_profile/profile_kind": "epf1",
        "/execution_profile/state": "installed",
        "/execution_profile/profile_id": "replay-v1",
        "/availability": AVAILABLE,
        "/export_id": "{export}",
        "/timeline_id": "<ulid>",
        "/state": "complete",
        "/manifest_digest": "{manifest_digest}",
        "/reproducibility_class": "recorded-replay",
        "/verification_outcome": "verified-exact",
        "/replay_claim": "exact",
        "/divergence_report_digest": None,
        "/failure": None,
    }
    return [
        keyed_post(
            EXPORTS_PATH,
            export_request(),
            observed(202, json_body(export_receipt("keyed-export"))),
            "export",
            "keyed-export",
        ),
        Exchange(
            "loopback",
            "GET",
            f"{EXPORTS_PATH}/{{export}}",
            observed(200, selected(volume)),
            actor=True,
            capture="export-manifest",
        ),
        keyed_post(
            REPLAYS_PATH, request, observed(202, selected(receipt)), "replay", "keyed-replay"
        ),
        Exchange(
            "loopback",
            "GET",
            f"{REPLAYS_PATH}/{{replay}}",
            observed(200, selected(done)),
            actor=True,
            until=("/state", "complete"),
        ),
    ]


def keyed_exchanges() -> list[Exchange]:
    """The decision path of a host with person keys and installed execution profiles."""
    listed = [{"consent_ref": "{consent}", "export_permitted": True, "state": "granted"}]
    body = session_body("gateway-mode-local-v1", "local", "denied", KEYED_GRANTS, 3, listed)
    return [
        session(observed(200, json_body(body)), capture="consent"),
        keyed_room(),
        *keyed_revisions(),
        *keyed_preview(),
        keyed_action(),
        timeline_events("{factual}", events_page([world_action_view([0.5, 0.25])])),
        *keyed_counterfactuals(),
        *keyed_replay(),
    ]


def positive_subcases() -> list[SubCase]:
    page = {"events": [signal_view("alice", 1)], "next_cursor": None, "next_from_seq": None}
    return [
        SubCase("pos.1", "the health route answers ok", "open", [health()]),
        SubCase(
            "pos.2",
            "a created Timeline polls an empty exhausted page",
            "open",
            [create("pos-2"), poll(EMPTY_PAGE)],
        ),
        SubCase(
            "pos.3",
            "a committed Society Signal is polled back with its canonical payload",
            "open",
            [
                create("pos-3"),
                signal("alice", observed(201, json_body(signal_view("alice", 1)))),
                poll(observed(200, json_body(page)), "?from_seq=0&limit=1"),
            ],
        ),
        SubCase("pos.4", "the public Prediction Ledger JSON is empty", "open", [ledger()]),
        SubCase(
            "pos.5",
            "the Local Principal's Session discloses its grants and the Local mode",
            "authorized",
            [
                session(
                    observed(
                        200, json_body(session_body("gateway-mode-local-v1", "local", "denied"))
                    )
                )
            ],
        ),
        SubCase(
            "pos.6",
            "on an Air-Gapped store the Session discloses the Air-Gapped mode and no network",
            "authorized-air-gapped",
            [
                session(
                    observed(
                        200,
                        json_body(
                            session_body("gateway-mode-air-gapped-v1", "air-gapped", "absent")
                        ),
                    )
                )
            ],
        ),
        SubCase(
            "pos.7",
            "a revoked consent stops the operation it governs and is revoked exactly once",
            "authorized-consented",
            consent_revocation_exchanges(),
        ),
        SubCase(
            "pos.8",
            "a Scenario Room is created, retried, read and derived to its next revision",
            "authorized-rooms",
            room_exchanges(),
        ),
        SubCase(
            "pos.9",
            "a reused key and a stale parent conflict, and a repeated derive answers the head",
            "authorized-rooms",
            room_conflict_exchanges(),
        ),
        SubCase(
            "pos.10",
            "an erasure is admitted, replayed, refused for another scope and read as submitted",
            "authorized-erasure",
            erasure_exchanges(),
        ),
        SubCase(
            "pos.11",
            "a created Timeline folds to an empty Projection at its Logical Head",
            "authorized-rooms",
            [
                create("pos-11", actor=True),
                read_projection(observed(200, json_body(empty_projection_body()))),
            ],
        ),
        SubCase(
            "pos.12",
            "a subject export is admitted, replayed and read back",
            "authorized-rooms",
            export_exchanges(),
        ),
        SubCase(
            "pos.13",
            "the authoring context discloses the admitted Plugins under the Local mode",
            "authorized",
            [authoring(observed(200, json_body(authoring_body("gateway-mode-local-v1", "local"))))],
        ),
        SubCase(
            "pos.14",
            "on an Air-Gapped store the authoring context discloses the Air-Gapped mode",
            "authorized-air-gapped",
            [
                authoring(
                    observed(
                        200,
                        json_body(authoring_body("gateway-mode-air-gapped-v1", "air-gapped")),
                    )
                )
            ],
        ),
        SubCase(
            "pos.15",
            "committed Events are read one page at a time until the Timeline is exhausted",
            "open",
            paging_exchanges(),
        ),
        SubCase(
            "pos.16",
            "a Preference and OptionSpec give a committed preview, an action, a Fork and an "
            "Ensemble with their Events, and an export replays the factual Timeline",
            "authorized-keyed",
            keyed_exchanges(),
        ),
    ]


REPLAYS_PATH = "/v1/replays"
# The problem `instance` of the getReplay route: its route template.
REPLAY_INSTANCE = f"{REPLAYS_PATH}/{{replay_id}}"
# A Replay ID no fixture Gateway holds.
UNKNOWN_REPLAY = "01JC0GATEWAYW90REP1AY00099"


def create_replay(expect: dict, actor: bool = True, **members) -> Exchange:
    """`createReplay` of an export and a Timeline no fixture Gateway holds."""
    body = {
        "export_id": UNKNOWN_EXPORT,
        "expected_manifest_digest": "5f" * 32,
        "timeline_id": ENTITY,
        "reproducibility_class": "recorded-replay",
        "profile_id": "replay-v1",
        "minimum_replay_claim": "exact",
    }
    return Exchange(
        "loopback",
        "POST",
        REPLAYS_PATH,
        expect,
        actor=actor,
        body=body | members,
        has_body=True,
    )


def read_replay(expect: dict, replay: str = UNKNOWN_REPLAY, actor: bool = True) -> Exchange:
    return Exchange("loopback", "GET", f"{REPLAYS_PATH}/{replay}", expect, actor=actor)


def consent_revocation_exchanges() -> list[Exchange]:
    """#309: the consent governs Timeline creation until it is revoked; the revocation is
    recorded once (`201`), answered with its original on a retry (`200`), and the Session then
    discloses it revoked and no longer lists the operation."""
    # The capturing Session is observed with the slot it fills, so the consent reads `{consent}`.
    granted = [{"consent_ref": "{consent}", "export_permitted": False, "state": "granted"}]
    revoked = [{"consent_ref": "{consent}", "export_permitted": False, "state": "revoked"}]
    ungoverned = [grant for grant in CONSENTED_GRANTS if grant not in CONSENTED_GOVERNED]
    local = ("gateway-mode-local-v1", "local", "denied")
    return [
        session(
            observed(200, json_body(session_body(*local, CONSENTED_GRANTS, 3, granted))),
            capture="consent",
        ),
        create("pos-7", capture=False, actor=True),
        revoke(observed(201, json_body(consent_revocation_body(2)))),
        revoke(observed(200, json_body(consent_revocation_body(2)))),
        create("pos-7", capture=False, actor=True, expect=routed_problem(403, "revoked", "/v1/timelines")),
        session(observed(200, json_body(session_body(*local, ungoverned, 4, revoked)))),
    ]


def denied_subcases() -> list[SubCase]:
    return [
        SubCase(
            "den.1",
            "an action without a host authorizer is unauthorized and commits nothing",
            "open",
            [
                create("den-1"),
                action(routed_problem(401, "unauthenticated", ACTIONS_PATH)),
                poll(EMPTY_PAGE),
            ],
        ),
        SubCase(
            "den.2",
            "an action the fixture authority does not grant is forbidden and commits nothing",
            "authorized",
            [
                create("den-2", actor=True),
                action(routed_problem(403, "unauthorized", ACTIONS_PATH)),
                poll(EMPTY_PAGE, actor=True),
            ],
        ),
        SubCase(
            "den.3",
            "a route whose capability the attempt does not hold is refused before any request",
            "open",
            [Exchange("loopback", "GET", "/v1/ledger", REFUSED)],
        ),
        SubCase(
            "den.4",
            "a read without the actor header on an authorized Gateway is unauthorized",
            "authorized",
            [create("den-4", actor=True), poll(routed_problem(401, "unauthenticated", EVENTS_PATH))],
        ),
        SubCase(
            "den.5",
            "a Session read without the actor header on an authorized Gateway is unauthenticated",
            "authorized",
            [session(routed_problem(401, "unauthenticated", "/v1/session"), actor=False)],
        ),
        SubCase(
            "den.6",
            "a Gateway without a host authorizer has no Principal and no Session to disclose",
            "open",
            [session(routed_problem(401, "unauthenticated", "/v1/session"))],
        ),
        SubCase(
            "den.7",
            "a room naming a consent the Principal does not hold is consent-invalid",
            "authorized-rooms",
            [
                create_room(
                    routed_problem(403, "consent-invalid", ROOMS_PATH),
                    privacy_export_ref=BODY,
                )
            ],
        ),
        SubCase(
            "den.8",
            "a room naming a revoked consent is refused as revoked",
            "authorized-rooms",
            [
                room_session("granted"),
                revoke(observed(201, json_body(consent_revocation_body(2)))),
                create_room(routed_problem(403, "revoked", ROOMS_PATH)),
            ],
        ),
        SubCase(
            "den.9",
            "a room whose persona the grant does not cover is unauthorized",
            "authorized-rooms",
            [
                room_session("granted"),
                create_room(routed_problem(403, "unauthorized", ROOMS_PATH), persona=BODY),
            ],
        ),
        SubCase(
            "den.10",
            "without the erasure grants a request is unauthorized and a read finds nothing",
            "authorized",
            [
                request_erasure(problem(403, "unauthorized", ERASURES_PATH)),
                read_erasure(
                    problem(404, "not-found-or-unavailable", ERASURE_INSTANCE),
                    path=f"{ERASURES_PATH}/{UNKNOWN_ERASURE}",
                ),
                request_erasure(problem(401, "unauthenticated", ERASURES_PATH), actor=False),
            ],
        ),
        SubCase(
            "den.18",
            "without the export grants a request, a status read and a member read are unauthorized",
            "authorized",
            [
                request_export(problem(403, "unauthorized", EXPORTS_PATH)),
                read_export(problem(403, "unauthorized", EXPORT_INSTANCE)),
                read_export(
                    problem(403, "unauthorized", EXPORT_MEMBER_INSTANCE),
                    path=f"{EXPORTS_PATH}/{UNKNOWN_EXPORT}/members/0",
                ),
                request_export(problem(401, "unauthenticated", EXPORTS_PATH), actor=False),
            ],
        ),
        SubCase(
            "den.11",
            "a Gateway without the Local erasure authority serves no erasure",
            "authorized-erasure-closed",
            [
                request_erasure(problem(503, "temporarily-unavailable", ERASURES_PATH)),
                read_erasure(
                    problem(404, "not-found-or-unavailable", ERASURE_INSTANCE),
                    path=f"{ERASURES_PATH}/{UNKNOWN_ERASURE}",
                ),
            ],
        ),
        SubCase(
            "den.12",
            "an expired erasure bundle closes new erasure admissions",
            "authorized-erasure-expired",
            [request_erasure(problem(503, "temporarily-unavailable", ERASURES_PATH))],
        ),
        SubCase(
            "den.13",
            "a Decision Preview without the actor header is unauthenticated",
            "authorized-rooms",
            [create_preview(problem(401, "unauthenticated", PREVIEWS_PATH), actor=False)],
        ),
        SubCase(
            "den.14",
            "without the Decision Preview grant a request is unauthorized",
            "authorized",
            [create_preview(problem(403, "unauthorized", PREVIEWS_PATH))],
        ),
        SubCase(
            "den.15",
            "an unknown Decision Preview is not found",
            "authorized-rooms",
            [read_preview(problem(404, "not-found-or-unavailable", PREVIEW_INSTANCE))],
        ),
        SubCase(
            "den.16",
            "a simulated action without a host authorizer is unauthenticated",
            "open",
            [preview_action(problem(401, "unauthenticated", PREVIEW_ACTIONS_INSTANCE), actor=False)],
        ),
        SubCase(
            "den.17",
            "without the simulated action grant a request is unauthorized",
            "authorized",
            [preview_action(problem(403, "unauthorized", PREVIEW_ACTIONS_INSTANCE))],
        ),
        SubCase(
            "den.23",
            "without the Projection grant a read is unauthorized",
            "authorized",
            [
                create("den-23", actor=True),
                read_projection(routed_problem(403, "unauthorized", PROJECTION_PATH)),
            ],
        ),
        SubCase(
            "den.19",
            "an export request under a consent that permits no export is consent-invalid",
            "authorized-consented",
            [request_export(problem(403, "consent-invalid", EXPORTS_PATH))],
        ),
        SubCase(
            "den.20",
            "an unknown export is not found and a member read without the actor is refused",
            "authorized-rooms",
            [
                read_export(problem(404, "not-found-or-unavailable", EXPORT_INSTANCE)),
                read_export(
                    problem(404, "not-found-or-unavailable", EXPORT_MEMBER_INSTANCE),
                    path=f"{EXPORTS_PATH}/{UNKNOWN_EXPORT}/members/0",
                ),
                read_export(
                    problem(401, "unauthenticated", EXPORT_MEMBER_INSTANCE),
                    path=f"{EXPORTS_PATH}/{UNKNOWN_EXPORT}/members/0",
                    actor=False,
                ),
            ],
        ),
        SubCase(
            "den.21",
            "without the Fork and Ensemble grants every request is unauthorized",
            "authorized",
            [
                create_fork(problem(403, "unauthorized", FORKS_INSTANCE)),
                create_ensemble(problem(403, "unauthorized", ENSEMBLES_INSTANCE)),
                *counterfactual_reads(403, "unauthorized"),
            ],
        ),
        SubCase(
            "den.22",
            "an unknown Fork or Ensemble is not found and a create needs the actor",
            "authorized-rooms",
            [
                *counterfactual_reads(404, "not-found-or-unavailable"),
                create_fork(problem(401, "unauthenticated", FORKS_INSTANCE), actor=False),
            ],
        ),
        SubCase(
            "den.24",
            "an authoring context read without the actor header is unauthenticated",
            "authorized",
            [authoring(problem(401, "unauthenticated", AUTHORING_PATH), actor=False)],
        ),
        SubCase(
            "den.25",
            "without the Preference and OptionSpec grants every request is unauthorized",
            "authorized",
            [
                *revision_exchanges(403, "unauthorized"),
                create_revision(
                    PREFERENCES_PATH,
                    preference_request(),
                    problem(401, "unauthenticated", PREFERENCES_PATH),
                    actor=False,
                ),
            ],
        ),
        SubCase(
            "den.26",
            "an unknown Preference or OptionSpec revision is not found",
            "authorized-rooms",
            [
                read_revision(
                    PREFERENCES_PATH,
                    UNKNOWN_PREFERENCE,
                    problem(404, "not-found-or-unavailable", PREFERENCE_INSTANCE),
                ),
                read_revision(
                    OPTION_SPECS_PATH,
                    UNKNOWN_OPTION_SPEC,
                    problem(404, "not-found-or-unavailable", OPTION_SPEC_INSTANCE),
                ),
            ],
        ),
        SubCase(
            "den.27",
            "without the evidence grant a preview evidence read is unauthorized",
            "authorized",
            [read_evidence(problem(403, "unauthorized", EVIDENCE_INSTANCE))],
        ),
        SubCase(
            "den.28",
            "the evidence of an unknown preview is not found and a read needs the actor",
            "authorized-rooms",
            [
                read_evidence(problem(404, "not-found-or-unavailable", EVIDENCE_INSTANCE)),
                read_evidence(problem(401, "unauthenticated", EVIDENCE_INSTANCE), actor=False),
            ],
        ),
        SubCase(
            "den.29",
            "without the Replay grants a create and a read are unauthorized",
            "authorized",
            [
                create_replay(problem(403, "unauthorized", REPLAYS_PATH)),
                read_replay(problem(403, "unauthorized", REPLAY_INSTANCE)),
                create_replay(problem(401, "unauthenticated", REPLAYS_PATH), actor=False),
            ],
        ),
        SubCase(
            "den.30",
            "an unknown Replay is not found and a read needs the actor",
            "authorized-rooms",
            [
                read_replay(problem(404, "not-found-or-unavailable", REPLAY_INSTANCE)),
                read_replay(problem(401, "unauthenticated", REPLAY_INSTANCE), actor=False),
            ],
        ),
    ]


def malformed_subcases() -> list[SubCase]:
    return [
        SubCase(
            "mal.1",
            "cursor together with from_seq is a bad query",
            "open",
            [
                create("mal-1"),
                poll(routed_problem(400, "invalid-request", EVENTS_PATH), "?from_seq=0&cursor=v1"),
            ],
        ),
        SubCase(
            "mal.2",
            "a page limit above 100 is a bad query",
            "open",
            [
                create("mal-2"),
                poll(routed_problem(400, "invalid-request", EVENTS_PATH), f"?limit={EVENT_LIMIT + 1}"),
            ],
        ),
        SubCase(
            "mal.3",
            "a Timeline ID that is not a ULID is a bad ID",
            "open",
            [
                Exchange(
                    "loopback",
                    "GET",
                    "/v1/timelines/not-a-timeline/events",
                    routed_problem(400, "invalid-request", "/v1/timelines/not-a-timeline/events"),
                )
            ],
        ),
        SubCase(
            "mal.4",
            "integer action params are an invalid typed payload and commit nothing",
            "authorized",
            [
                create("mal-4", actor=True),
                action(routed_problem(422, "admission-rejected", ACTIONS_PATH), params=[1, 2]),
                poll(EMPTY_PAGE, actor=True),
            ],
        ),
        SubCase(
            "mal.5",
            "a room naming a governance record the host does not record is rejected",
            "authorized-rooms",
            [
                room_session("granted"),
                create_room(
                    routed_problem(422, "admission-rejected", ROOMS_PATH), governance_ref=BODY
                ),
            ],
        ),
        SubCase(
            "mal.6",
            "an unacknowledged impact, a retained-only scope and a malformed erasure ID",
            "authorized-erasure",
            [
                request_erasure(problem(400, "invalid-request", ERASURES_PATH), impact=False),
                request_erasure(
                    problem(400, "erasure-scope-retained", ERASURES_PATH), scope="public-record"
                ),
                read_erasure(
                    problem(400, "invalid-request", ERASURE_INSTANCE),
                    path=f"{ERASURES_PATH}/not-an-erasure",
                ),
            ],
        ),
        SubCase(
            "mal.9",
            "an unacknowledged export, a malformed export ID and a malformed member index",
            "authorized",
            [
                request_export(problem(400, "invalid-request", EXPORTS_PATH), acknowledged=False),
                read_export(
                    problem(400, "invalid-request", EXPORT_INSTANCE),
                    path=f"{EXPORTS_PATH}/not-an-export",
                ),
                read_export(
                    problem(400, "invalid-request", EXPORT_MEMBER_INSTANCE),
                    path=f"{EXPORTS_PATH}/{UNKNOWN_EXPORT}/members/1024",
                ),
                request_export(problem(400, "unsupported-version", EXPORTS_PATH), version=2),
            ],
        ),
        SubCase(
            "mal.7",
            "a Decision Preview without a profile or of schema version 2 is refused",
            "authorized-rooms",
            [
                create_preview(problem(400, "invalid-request", PREVIEWS_PATH), profile_id=None),
                create_preview(problem(400, "unsupported-version", PREVIEWS_PATH), version=2),
            ],
        ),
        SubCase(
            "mal.8",
            "a simulated action naming another capability is refused before the authority decision",
            "authorized-rooms",
            [
                preview_action(
                    problem(400, "invalid-request", PREVIEW_ACTIONS_INSTANCE),
                    capability="device.actuate",
                )
            ],
        ),
        SubCase(
            "mal.13",
            "a negative Projection cut is a bad query before the authority decision",
            "authorized",
            [
                create("mal-13", actor=True),
                read_projection(
                    routed_problem(400, "invalid-request", PROJECTION_PATH), "?at_seq=-1"
                ),
            ],
        ),
        SubCase(
            "mal.10",
            "a tier, a duplicated measure and a non-canonical Fork ID are bad requests",
            "authorized-rooms",
            [
                create_fork(problem(400, "invalid-request", FORKS_INSTANCE), tier="recorded"),
                create_ensemble(
                    problem(400, "invalid-request", ENSEMBLES_INSTANCE), measures=2
                ),
                read_counterfactual(
                    "/v1/forks/not-a-ulid", problem(400, "invalid-request", FORK_INSTANCE)
                ),
            ],
        ),
        SubCase(
            "mal.11",
            "an out-of-range weight, a single option and non-canonical revision IDs are refused",
            "authorized-rooms",
            [
                create_revision(
                    PREFERENCES_PATH,
                    preference_request(weight=1500000),
                    problem(400, "invalid-request", PREFERENCES_PATH),
                ),
                create_revision(
                    OPTION_SPECS_PATH,
                    option_spec_request(options=1),
                    problem(400, "invalid-request", OPTION_SPECS_PATH),
                ),
                read_revision(
                    PREFERENCES_PATH,
                    "not-a-preference",
                    problem(400, "invalid-request", PREFERENCE_INSTANCE),
                ),
                read_revision(
                    OPTION_SPECS_PATH,
                    "not-an-option-spec",
                    problem(400, "invalid-request", OPTION_SPEC_INSTANCE),
                ),
            ],
        ),
        SubCase(
            "mal.12",
            "a non-canonical preview ID and an unknown evidence query member are bad requests",
            "authorized-rooms",
            [
                read_evidence(
                    problem(400, "invalid-request", EVIDENCE_INSTANCE), preview="not-a-preview"
                ),
                read_evidence(
                    problem(400, "invalid-request", EVIDENCE_INSTANCE), query="?unknown=1"
                ),
            ],
        ),
        SubCase(
            "mal.14",
            "an unknown reproducibility class and a non-canonical Replay ID are bad requests",
            "authorized",
            [
                create_replay(
                    problem(400, "invalid-request", REPLAYS_PATH),
                    reproducibility_class="live-replay",
                ),
                read_replay(
                    problem(400, "invalid-request", REPLAY_INSTANCE), replay="not-a-replay"
                ),
            ],
        ),
    ]


def resource_subcases() -> list[SubCase]:
    creates = [create(f"res-1-{index:02d}", capture=False) for index in range(1, MAX_TIMELINES + 1)]
    over = create(
        f"res-1-{MAX_TIMELINES + 1}",
        capture=False,
        expect=routed_problem(429, "resource-limit-exceeded", "/v1/timelines"),
    )
    return [
        SubCase(
            "res.1",
            "the 65th root Timeline exceeds the Timeline bound",
            "open",
            creates + [over],
        ),
        SubCase(
            "res.2",
            "a subject with an erasure in progress is refused another until it settles",
            "authorized-erasure-held",
            [
                request_erasure(
                    problem(429, "resource-limit-exceeded", ERASURES_PATH, retryable=True)
                )
            ],
        ),
    ]


CANARY = "synthetic-canary-del-1"


def redaction_subcases() -> list[SubCase]:
    page = {"events": [signal_view(CANARY, 1)], "next_cursor": None, "next_from_seq": None}
    return [
        SubCase(
            "del.1",
            "the public listener serves no Timeline route and no committed payload",
            "open",
            [
                create("del-1"),
                signal(CANARY, observed(201, json_body(signal_view(CANARY, 1)))),
                poll(not_routed(EVENTS_PATH), router="spectator"),
                signal(CANARY, not_routed(SIGNALS_PATH), router="spectator"),
                health("spectator"),
                ledger("spectator"),
                poll(observed(200, json_body(page))),
            ],
            canary=CANARY,
        ),
        SubCase(
            "del.2",
            "the public listener serves no erasure route and discloses no erasure",
            "authorized-erasure",
            erasure_redaction_exchanges(),
        ),
    ]


def erasure_redaction_exchanges() -> list[Exchange]:
    """An erasure admitted on the loopback router is unknown to the public listener."""
    hidden_request = request_erasure(not_routed(ERASURES_PATH))
    hidden_read = read_erasure(not_routed(f"{ERASURES_PATH}/<ulid>"))
    hidden_request.router = hidden_read.router = "spectator"
    return [
        request_erasure(observed(202, json_body(admission_receipt("del.2"))), capture=True),
        hidden_request,
        hidden_read,
        read_erasure(observed(200, json_body(submitted_erasure()))),
    ]


def downgrade_subcases() -> list[SubCase]:
    return [
        SubCase(
            "dgr.1",
            "the legacy world.action event type is refused with no fallback",
            "authorized",
            [
                create("dgr-1", actor=True),
                action(
                    routed_problem(400, "unsupported-version", ACTIONS_PATH), event_type="world.action"
                ),
                poll(EMPTY_PAGE, actor=True),
            ],
        ),
        SubCase(
            "dgr.2",
            "the legacy world.action.submit capability is refused with no fallback",
            "authorized",
            [
                create("dgr-2", actor=True),
                action(
                    routed_problem(403, "unauthorized", ACTIONS_PATH), capability="world.action.submit"
                ),
                poll(EMPTY_PAGE, actor=True),
            ],
        ),
        SubCase(
            "dgr.3",
            "a Decision Preview of a profile with no installed EPF1 is refused with no fallback",
            "authorized-rooms",
            [
                create_preview(problem(409, "incompatible-profile", PREVIEWS_PATH)),
                create_preview(
                    problem(409, "incompatible-profile", PREVIEWS_PATH),
                    profile_id="deterministic-air-gapped-v1",
                ),
            ],
        ),
        SubCase(
            "dgr.4",
            "a simulated action of a host with no installed World catalogue is refused",
            "authorized-rooms",
            [preview_action(problem(409, "incompatible-profile", PREVIEW_ACTIONS_INSTANCE))],
        ),
        SubCase(
            "dgr.5",
            "a simulated action of another world.action version is refused with no fallback",
            "authorized-rooms",
            [
                preview_action(
                    problem(400, "unsupported-version", PREVIEW_ACTIONS_INSTANCE),
                    event_type="world.action.v2",
                )
            ],
        ),
        SubCase(
            "dgr.6",
            "an Ensemble asking for an unmeasured quantity or replicates is refused with no fallback",
            "authorized-rooms",
            [
                create_ensemble(
                    problem(422, "admission-rejected", ENSEMBLES_INSTANCE),
                    measures=1,
                    field="mood",
                ),
                create_ensemble(
                    problem(422, "admission-rejected", ENSEMBLES_INSTANCE), replicates=1
                ),
            ],
        ),
        SubCase(
            "dgr.7",
            "a host without person keys stores no Preference and no OptionSpec, retries included",
            "authorized-rooms",
            keyless_revision_exchanges(),
        ),
        SubCase(
            "dgr.8",
            "a Preference or OptionSpec of schema version 2 is refused with no fallback",
            "authorized-rooms",
            [
                create_revision(
                    PREFERENCES_PATH,
                    preference_request(version=2),
                    problem(400, "unsupported-version", PREFERENCES_PATH),
                ),
                create_revision(
                    OPTION_SPECS_PATH,
                    option_spec_request(version=2),
                    problem(400, "unsupported-version", OPTION_SPECS_PATH),
                ),
            ],
        ),
        SubCase(
            "dgr.10",
            "a host without person keys admits no Replay",
            "authorized-rooms",
            [create_replay(problem(409, "incompatible-profile", REPLAYS_PATH))],
        ),
        SubCase(
            "dgr.9",
            "a request under another API major is an unsupported version",
            "open",
            [
                Exchange(
                    "loopback",
                    "GET",
                    OTHER_MAJOR_PATH,
                    problem(400, "unsupported-version", OTHER_MAJOR_PATH),
                )
            ],
        ),
    ]


def keyless_revision_exchanges() -> list[Exchange]:
    """A refused create records nothing, so its exact retry is refused again."""
    preference = create_revision(
        PREFERENCES_PATH,
        preference_request(),
        problem(409, "incompatible-profile", PREFERENCES_PATH),
    )
    option_spec = create_revision(
        OPTION_SPECS_PATH,
        option_spec_request(),
        problem(409, "incompatible-profile", OPTION_SPECS_PATH),
    )
    return [preference, preference, option_spec, option_spec]


def independent_subcases() -> list[SubCase]:
    return [
        SubCase("ind.1", "the digest of the health exchange", "open", [health()]),
        SubCase(
            "ind.2",
            "the digest of a created Timeline and its empty page",
            "open",
            [create("ind-2"), poll(EMPTY_PAGE)],
        ),
    ]


SUBCASES = {
    "positive": positive_subcases,
    "denied": denied_subcases,
    "malformed": malformed_subcases,
    "resource-exhaustion": resource_subcases,
    "deletion-redaction": redaction_subcases,
    "downgrade": downgrade_subcases,
    "independent-evaluation": independent_subcases,
}


# --- Outputs ---


@dataclass(frozen=True)
class Context:
    case_id: str
    provider_id: str
    contract_version: str
    oracle_kind: str
    code_id: str


@dataclass(frozen=True)
class Outputs:
    payload: bytes
    oracle: bytes
    evidence: bytes


def jcs(value) -> bytes:
    """RFC 8785 canonical JSON of ASCII text, integers, 0.5-style floats, booleans and null."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )


def subcase_payload(sub: SubCase) -> dict:
    value: dict = {
        "id": sub.id,
        "title": sub.title,
        "composition": sub.composition,
        "exchanges": [exchange.payload() for exchange in sub.exchanges],
    }
    if sub.canary is not None:
        value["canary"] = sub.canary
    return value


def subcase_record(family: str, sub: SubCase) -> dict:
    """The record a subject outputs for a sub-case whose every exchange is as expected."""
    exchanges = [exchange.expect for exchange in sub.exchanges]
    record: dict = {"id": sub.id, "exchanges": exchanges}
    if sub.canary is not None:
        record["prohibited_data_present"] = False
    if family == "independent-evaluation":
        record["digest"] = golden.blake3(jcs(exchanges)).hex()
    return record


def execution_result(context: Context, oracle: bytes) -> dict[str, object]:
    """The verifier-accepted result of one family (ADR-062 R8 provider dispatch section 10).

    A family is `executed` when the evaluator passes its case in both the Local and the
    Air-Gapped ExecutionProfile run, both Local-relaxation engineering evidence. A pass means the
    subject output is the exact oracle member (the actual digest is its BLAKE3) or the subject
    failure is the oracle's (the actual error is its code): both follow from the oracle alone.
    `apps/pos-gateway-conformance-adapter/tests/provider_dispatch_public.rs` re-executes every
    family and requires this record.
    """
    if context.oracle_kind == "canonical-output":
        result = {"actual_digest": golden.blake3(oracle).hex()}
    else:
        result = {"actual_error": context.code_id}
    return {
        "evidence": "local-relaxation",
        "modes": [{"mode": mode, "outcome": "pass", **result} for mode in EXECUTION_MODES],
    }


def render_family(family: str, context: Context) -> Outputs:
    subcases = SUBCASES[family]()
    payload_object = {
        "schema": SCHEMA_ID,
        "family": family,
        "subcases": [subcase_payload(sub) for sub in subcases],
    }
    payload = jcs(payload_object) + b"\n"
    if context.oracle_kind == "canonical-output":
        oracle_object = {
            "case_id": context.case_id,
            "claim_layer": CLAIM_LAYER,
            "family": family,
            "oracle": {"kind": "canonical-output"},
            "output": {"subcases": [subcase_record(family, sub) for sub in subcases]},
        }
    else:
        oracle_object = {
            "case_id": context.case_id,
            "claim_layer": CLAIM_LAYER,
            "family": family,
            "oracle": {
                "kind": "namespaced-failure",
                "owner_id": context.provider_id,
                "contract_version": context.contract_version,
                "code_id": context.code_id,
            },
        }
    oracle = jcs(oracle_object) + b"\n"
    evidence_object = {
        "claim_layer": CLAIM_LAYER,
        "case_id": context.case_id,
        "family": family,
        "input_blake3_digest": golden.blake3(payload).hex(),
        "status": "executed",
        "execution_result": execution_result(context, oracle),
        "executed_at": None,
    }
    return Outputs(
        payload=payload,
        oracle=oracle,
        evidence=(json.dumps(evidence_object, indent=2) + "\n").encode("ascii"),
    )


# --- Provider schemas ---


def family_schema(family: str) -> dict:
    observation = {
        "oneOf": [
            {
                "type": "object",
                "additionalProperties": False,
                "required": ["refused"],
                "properties": {"refused": {"const": "capability-denied"}},
            },
            {
                "type": "object",
                "additionalProperties": False,
                "required": ["status", "body"],
                "properties": {
                    "status": {"type": "integer", "minimum": 100, "maximum": 599},
                    "headers": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["cache-control"],
                        "properties": {
                            "cache-control": {"type": "string", "pattern": "^[ -~]{0,256}$"}
                        },
                    },
                    "body": {
                        "oneOf": [
                            {"const": "non-json"},
                            {
                                "type": "object",
                                "additionalProperties": False,
                                "required": ["json"],
                                "properties": {"json": {}},
                            },
                            {
                                "type": "object",
                                "additionalProperties": False,
                                "required": ["selected"],
                                "properties": {
                                    "selected": {
                                        "type": "object",
                                        "minProperties": 1,
                                        "propertyNames": {"pattern": "^/"},
                                    }
                                },
                            },
                        ]
                    },
                },
            },
        ]
    }
    exchange = {
        "type": "object",
        "additionalProperties": False,
        "required": ["router", "method", "path", "expect"],
        "properties": {
            "router": {"enum": ["loopback", "spectator"]},
            "method": {"enum": ["GET", "POST"]},
            "path": {"type": "string", "pattern": "^/[!-~]{0,255}$"},
            "actor": {"const": True},
            "body": {},
            "capture": {"enum": list(CAPTURE_SLOTS)},
            "until": {
                "type": "object",
                "additionalProperties": False,
                "required": ["pointer", "value"],
                "properties": {"pointer": {"type": "string"}, "value": {"type": "string"}},
            },
            "key": {"type": "string", "pattern": "^[!-~]{1,64}$"},
            "expect": {"$ref": "#/$defs/observation"},
        },
    }
    subcase = {
        "type": "object",
        "additionalProperties": False,
        "required": ["id", "title", "composition", "exchanges"],
        "properties": {
            "id": {"type": "string", "pattern": f"^{ID_PREFIX[family]}\\.[0-9]+$"},
            "title": {"type": "string", "pattern": "^[ -~]{1,160}$"},
            "composition": {
                "enum": [
                    "open",
                    "authorized",
                    "authorized-air-gapped",
                    "authorized-consented",
                    "authorized-rooms",
                    "authorized-erasure",
                    "authorized-erasure-held",
                    "authorized-erasure-expired",
                    "authorized-erasure-closed",
                    "authorized-keyed",
                ]
            },
            "exchanges": {
                "type": "array",
                "minItems": 1,
                "maxItems": 128,
                "items": {"$ref": "#/$defs/exchange"},
            },
            "canary": {"type": "string", "pattern": "^[!-~]{1,64}$"},
        },
    }
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"urn:pigloros:gateway-client-conformance:case:v3:{family}",
        "title": f"Gateway client conformance case payload, family {family}",
        "type": "object",
        "additionalProperties": False,
        "required": ["schema", "family", "subcases"],
        "properties": {
            "schema": {"const": SCHEMA_ID},
            "family": {"const": family},
            "subcases": {
                "type": "array",
                "minItems": 1,
                "maxItems": 64,
                "items": {"$ref": "#/$defs/subcase"},
            },
        },
        "$defs": {"observation": observation, "exchange": exchange, "subcase": subcase},
    }


def schema_path(family: str) -> Path:
    return FIXTURES / f"providers/{CLAIM_LAYER}/schemas/{family}.schema.json"


def _type_ok(value: object, name: str) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    return {"string": str, "array": list, "object": dict}[name] is type(value)


def schema_errors(value: object, schema: dict, root: dict, where: str = "$") -> list[str]:
    """The violations of the JSON Schema subset the provider schemas use."""
    if "$ref" in schema:
        target: object = root
        for part in schema["$ref"].removeprefix("#/").split("/"):
            target = target[part]  # type: ignore[index]
        return schema_errors(value, target, root, where)  # type: ignore[arg-type]
    if "oneOf" in schema:
        matching = sum(not schema_errors(value, option, root, where) for option in schema["oneOf"])
        return [] if matching == 1 else [f"{where}: {matching} alternatives match"]
    if "type" in schema and not _type_ok(value, schema["type"]):
        return [f"{where}: wrong type"]
    found: list[str] = []
    if "const" in schema and (value != schema["const"] or type(value) is not type(schema["const"])):
        found.append(f"{where}: not the constant")
    if "enum" in schema and value not in schema["enum"]:
        found.append(f"{where}: not in the enumeration")
    if isinstance(value, str) and "pattern" in schema and not re.search(schema["pattern"], value):
        found.append(f"{where}: pattern")
    if isinstance(value, int) and not isinstance(value, bool):
        if value < schema.get("minimum", value) or value > schema.get("maximum", value):
            found.append(f"{where}: out of range")
    if isinstance(value, list):
        if not schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", len(value)):
            found.append(f"{where}: item count")
        for index, item in enumerate(value):
            if "items" in schema:
                found.extend(schema_errors(item, schema["items"], root, f"{where}[{index}]"))
    if isinstance(value, dict):
        if len(value) < schema.get("minProperties", 0):
            found.append(f"{where}: member count")
        found.extend(f"{where}: missing {key}" for key in schema.get("required", []) if key not in value)
        properties = schema.get("properties", {})
        for key, item in value.items():
            if key in properties:
                found.extend(schema_errors(item, properties[key], root, f"{where}.{key}"))
            elif schema.get("additionalProperties", True) is False:
                found.append(f"{where}: unexpected {key}")
    return found


# --- Self-tests (--check) ---


def check_blake3_vectors() -> None:
    golden.self_test()
    vectors = json.loads(BLAKE3_VECTORS.read_text(encoding="utf-8"))
    for case in vectors["cases"]:
        data = bytes(index % 251 for index in range(case["input_len"]))
        if golden.blake3(data).hex() != case["hash"][:64]:
            raise SystemExit(f"BLAKE3 hash failed for length {case['input_len']}")


def cbor_decode(data: bytes) -> object:
    """An independent decoder of the CBOR subset of the committed payloads: unsigned integers,
    byte and text strings, arrays, maps, null and floats. A byte string is a list of its bytes,
    as the JSON view shows it."""

    def item(pos: int) -> tuple[object, int]:
        initial = data[pos]
        major, info = initial >> 5, initial & 0x1F
        if initial == 0xF6:
            return None, pos + 1
        if initial == 0xF9:
            return struct.unpack(">e", data[pos + 1 : pos + 3])[0], pos + 3
        if initial == 0xFA:
            return struct.unpack(">f", data[pos + 1 : pos + 5])[0], pos + 5
        if initial == 0xFB:
            return struct.unpack(">d", data[pos + 1 : pos + 9])[0], pos + 9
        if info < 24:
            length, pos = info, pos + 1
        elif info == 24:
            length, pos = data[pos + 1], pos + 2
        else:
            length, pos = int.from_bytes(data[pos + 1 : pos + 3], "big"), pos + 3
        if major == 0:
            return length, pos
        if major == 2:
            return list(data[pos : pos + length]), pos + length
        if major == 4:
            items = []
            for _ in range(length):
                element, pos = item(pos)
                items.append(element)
            return items, pos
        if major == 3:
            return data[pos : pos + length].decode("utf-8"), pos + length
        if major == 5:
            value: dict = {}
            for _ in range(length):
                key, pos = item(pos)
                value[key], pos = item(pos)  # type: ignore[index]
            return value, pos
        raise SystemExit(f"unexpected CBOR major type {major}")

    value, end = item(0)
    if end != len(data):
        raise SystemExit("trailing CBOR bytes")
    return value


def every_subcase() -> list[tuple[str, SubCase]]:
    return [(family, sub) for family in FAMILIES for sub in SUBCASES[family]()]


def payload_entity(event_type: str) -> str:
    """The entity a fixture Event of `event_type` is on."""
    if event_type.startswith("society.signal.area_"):
        return SOCIETY
    return ACTOR if event_type == "world.action.v1" else ENTITY


def check_signal_payloads() -> None:
    """Each payload_hex decodes back to its `payload` view."""
    for family, sub in every_subcase():
        for exchange in sub.exchanges:
            body = exchange.expect.get("body")
            views = []
            if isinstance(body, dict) and isinstance(body.get("json"), dict):
                value = body["json"]
                views = value.get("events", [value]) if "events" in value else [value]
            for view in views:
                if not isinstance(view, dict) or "payload_hex" not in view:
                    continue
                decoded = cbor_decode(bytes.fromhex(view["payload_hex"]))
                signal = view["event_type"].startswith("society.signal")
                if signal and list(decoded) != ["dimension", "value", "subject", "object"]:
                    raise SystemExit(f"{sub.id}: the signal keys are not in declaration order")
                if decoded != view["payload"]:
                    raise SystemExit(f"{sub.id}: payload_hex does not decode to the payload view")
                if view["entity"] != payload_entity(view["event_type"]):
                    raise SystemExit(f"{sub.id}: an Event is on another entity")
    if cbor_float(0.5) != b"\xf9\x38\x00" or cbor_float(0.1)[0] != 0xFB:
        raise SystemExit("the shortest-float rule is broken")


# The members whose ULID segments are permitted nondeterministic operational fields.
ULID_KEYS = (
    "id",
    "instance",
    "consent_ref",
    "timeline_id",
    "event_id",
    "request_id",
    "operation_id",
    "operation_url",
)
# The `(schema_id, member, field)` digests a placeholder replaces in an object of that schema:
# a room revision's provenance covers its run-local descriptor hash and Event ID, and an
# erasure's ERS1 state digest and an admission receipt's bundle digest cover the store's own
# erasure identity (#1449), and a Projection's provenance covers its run-local Timeline ID.
MASKED_DIGESTS = (
    (ROOM_REVISION_SCHEMA, "provenance", "digest"),
    ("urn:pigloros:gateway:v1:schema:erasure", "provenance", "digest"),
    ("urn:pigloros:gateway:v1:schema:projection", "provenance", "digest"),
    ("urn:pigloros:gateway:v1:schema:admission-receipt", "bound_inputs", "trust"),
    ("urn:pigloros:gateway:v1:schema:preference-revision", "provenance", "digest"),
    ("urn:pigloros:gateway:v1:schema:option-spec-revision", "provenance", "digest"),
    *(
        (f"urn:pigloros:gateway:v1:schema:{schema}", "provenance", "digest")
        for schema in ("decision-preview", "fork", "ensemble", "ensemble-result")
    ),
    *(
        ("urn:pigloros:gateway:v1:schema:admission-receipt", "bound_inputs", field_name)
        for field_name in ("preview", "request")
    ),
)
# `n` lowercase hex digits, not all zero (the contract's hash and correlation ID patterns).
NONZERO_HEX = "(?!0+$)[0-9a-f]{{{}}}"


def substitute(value: object, captured: dict[str, str]) -> object:
    """Every text value equal to a captured value becomes its slot literal (`{consent}`,
    `{room}`), before the normalization, so an echo of a captured value is pinned."""
    if isinstance(value, dict):
        return {name: substitute(item, captured) for name, item in value.items()}
    if isinstance(value, list):
        return [substitute(item, captured) for item in value]
    if isinstance(value, str):
        return next((slot for slot, text in captured.items() if text == value), value)
    return value


def normalize(value: object, key: str | None = None) -> object:
    """The normalization of the requirements text, on a parsed JSON response value."""
    if isinstance(value, dict):
        members = {name: normalize(item, name) for name, item in value.items()}
        for schema, member, field_name in MASKED_DIGESTS:
            masked = members.get(member)
            if (
                members.get("schema_id") == schema
                and isinstance(masked, dict)
                and isinstance(masked.get(field_name), str)
                and re.fullmatch(NONZERO_HEX.format(64), masked[field_name])
            ):
                members[member] = {**masked, field_name: "<hash>"}
        return members
    if isinstance(value, list):
        return [normalize(item) for item in value]
    if isinstance(value, str):
        if key == "next_cursor" and re.fullmatch(CURSOR_PATTERN, value):
            return "<cursor>"
        if key == "detail":
            return "<message>"
        if key in ULID_KEYS:
            return "/".join(
                "<ulid>" if re.fullmatch(ULID_PATTERN, part) else part for part in value.split("/")
            )
        if key == "correlation_id" and re.fullmatch(NONZERO_HEX.format(32), value):
            return "<correlation>"
        if key in ("blind", "descriptor_hash") and re.fullmatch(NONZERO_HEX.format(64), value):
            return "<hash>"
    return value


def check_normalization() -> None:
    ulid = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
    raw = {
        "events": [{"id": ulid, "entity": ulid, "seq": 1}],
        "next_cursor": f"v1.{'ab' * 32}.{ulid}.2",
        "next_from_seq": 2,
        "detail": "no such Timeline",
        "instance": f"/v1/timelines/{ulid}/events",
    }
    wanted = {
        "events": [{"id": "<ulid>", "entity": ulid, "seq": 1}],
        "next_cursor": "<cursor>",
        "next_from_seq": 2,
        "detail": "<message>",
        "instance": "/v1/timelines/<ulid>/events",
    }
    if normalize(raw) != wanted:
        raise SystemExit("the normalization rules are broken")
    # A value that is not a ULID or a cursor stays raw, so the exchange cannot match.
    if normalize({"id": "8ZZZZZZZZZZZZZZZZZZZZZZZZZ", "next_cursor": "v1.x"}) != {
        "id": "8ZZZZZZZZZZZZZZZZZZZZZZZZZ",
        "next_cursor": "v1.x",
    }:
        raise SystemExit("the normalization accepts a non-ULID")
    room_id, consent = "01ARZ3NDEKTSV4RRFFQ69G5FAW", "01ARZ3NDEKTSV4RRFFQ69G5FAX"
    captured = {"{consent}": consent, "{room}": room_id}
    room = {
        "schema_id": ROOM_REVISION_SCHEMA,
        "id": room_id,
        "descriptor": {
            "room_id": room_id,
            "privacy_export_ref": consent,
            "governance_ref": ulid,
            "correlation_id": "5f" * 16,
            "descriptor_hash": "ab" * 32,
            "rule_set_hash": "ab" * 32,
        },
        "commit": {"timeline_id": ulid, "event_id": ulid},
        "provenance": {"digest": "cd" * 32, "origin": "principal-authored"},
    }
    if normalize(substitute(room, captured)) != {
        "schema_id": ROOM_REVISION_SCHEMA,
        "id": "{room}",
        "descriptor": {
            "room_id": "{room}",
            "privacy_export_ref": "{consent}",
            "governance_ref": ulid,
            "correlation_id": "<correlation>",
            "descriptor_hash": "<hash>",
            "rule_set_hash": "ab" * 32,
        },
        "commit": {"timeline_id": "<ulid>", "event_id": "<ulid>"},
        "provenance": {"digest": "<hash>", "origin": "principal-authored"},
    }:
        raise SystemExit("the room normalization rules are broken")
    # An echo of another room or consent, an all-zero or malformed hash or correlation ID,
    # and a provenance digest outside a room revision stay raw.
    for kept in (
        {"room_id": ulid, "privacy_export_ref": ulid},
        {"correlation_id": "0" * 32, "descriptor_hash": "0" * 64},
        {"correlation_id": "5F" * 16, "descriptor_hash": "ab"},
        {"schema_id": ROOM_REVISION_SCHEMA, "provenance": {"digest": "0" * 64}},
        {"provenance": {"digest": "cd" * 32, "origin": "principal-authored"}},
    ):
        if normalize(substitute(kept, captured)) != kept:
            raise SystemExit(f"the room normalization changes {kept}")
    check_erasure_normalization(ulid)
    for constant in (ACTOR, BODY, ENTITY, ulid_text(PRINCIPAL_BYTES), UNKNOWN_ERASURE, UNKNOWN_PREVIEW):
        if not re.fullmatch(ULID_PATTERN, constant):
            raise SystemExit(f"{constant} is not a ULID")
    if ulid_text(bytes(15) + bytes([33])) != "0" * 24 + "11":
        raise SystemExit("the ULID text encoding is broken")


def check_erasure_normalization(ulid: str) -> None:
    """A captured erasure is pinned, its operation URL and an uncaptured request ID lose their
    ULID, and only an erasure's provenance digest and a receipt's `trust` input are masked."""
    receipt = {
        "schema_id": "urn:pigloros:gateway:v1:schema:admission-receipt",
        "request_id": ulid,
        "operation_id": ulid,
        "operation_url": f"/v1/me/erasures/{ulid}",
        "bound_inputs": {"policy": "ab" * 32, "trust": "cd" * 32, "mode_profile": "ef" * 32},
    }
    if normalize(substitute(receipt, {"{erasure}": ulid})) != {
        **receipt,
        "request_id": "{erasure}",
        "operation_id": "{erasure}",
        "operation_url": "/v1/me/erasures/<ulid>",
        "bound_inputs": {"policy": "ab" * 32, "trust": "<hash>", "mode_profile": "ef" * 32},
    }:
        raise SystemExit("the admission receipt normalization rules are broken")
    erasure = {
        "schema_id": "urn:pigloros:gateway:v1:schema:erasure",
        "provenance": {"digest": "cd" * 32, "origin": "host-derived"},
    }
    if normalize(erasure)["provenance"]["digest"] != "<hash>":
        raise SystemExit("the erasure provenance normalization is broken")
    for kept in (
        {"bound_inputs": {"trust": "cd" * 32}},
        {"schema_id": "urn:pigloros:gateway:v1:schema:erasure", "bound_inputs": {"trust": "cd" * 32}},
        {"schema_id": "urn:pigloros:gateway:v1:schema:admission-receipt", "provenance": {"digest": "cd" * 32}},
    ):
        if normalize(kept) != kept:
            raise SystemExit(f"the erasure normalization changes {kept}")


def check_room_hashes() -> None:
    """The fixture room's plugin composition and rule set hashes, derived here, are the ones
    of the contract's golden `createScenarioRoom` example, which names the same plugin and
    rule."""
    example = json.loads(
        (ROOT / "contracts/gateway/v1/examples/scenario-room-create.json").read_text(
            encoding="utf-8"
        )
    )
    descriptor = example["response"]["body"]["descriptor"]
    if descriptor["plugins"] != [ROOM_PLUGIN] or descriptor["rules"] != room_rules(250000):
        raise SystemExit("the golden room example no longer names the fixture plugin and rule")
    if descriptor["plugin_composition_hash"] != plugin_composition_hash():
        raise SystemExit("the plugin composition hash is not the golden example's")
    if descriptor["rule_set_hash"] != golden.blake3(jcs(room_rules(250000))).hex():
        raise SystemExit("the rule set hash is not the golden example's")


def rotation_chain_heads(checker: str) -> dict[str, str]:
    """The head of each rotation chain the contract checker source declares."""
    for node in ast.parse(checker).body:
        if (
            isinstance(node, ast.Assign)
            and [getattr(target, "id", None) for target in node.targets]
            == ["MODE_PROFILE_ROTATION_CHAINS"]
        ):
            chains = ast.literal_eval(node.value)
            return {identifier: chain[-1] for identifier, chain in chains.items()}
    raise SystemExit("the contract checker declares no MODE_PROFILE_ROTATION_CHAINS")


def check_mode_profile_digests() -> None:
    """The mode-profile digests are the heads of the contract checker's rotation chains."""
    checker = (HERE / "check_gateway_contract.py").read_text(encoding="utf-8")
    if rotation_chain_heads(checker) != MODE_PROFILE_DIGESTS:
        raise SystemExit("the mode-profile digests are not the contract checker's chain heads")


def provider() -> dict:
    return json.loads((FIXTURES / f"providers/{CLAIM_LAYER}/provider.json").read_text())


def check_routes_and_usage() -> None:
    """Routes, captures, capability sets and step and Event usage against the provider."""
    contracts = provider()["fixture_contracts"]
    for family in FAMILIES:
        needed: set[str] = set()
        steps = events = 0
        for sub in SUBCASES[family]():
            captured: set[str] = set()
            for exchange in sub.exchanges:
                route = route_of(exchange.path)
                if route is None:
                    raise SystemExit(f"{sub.id}: {exchange.path} is no Gateway route")
                text = exchange.path + json.dumps(exchange.body)
                for slot in {slot for slots in CAPTURE_SLOTS.values() for slot in slots}:
                    if slot in text and slot not in captured:
                        raise SystemExit(f"{sub.id}: {slot} is used before it is captured")
                if exchange.until is not None and exchange.method != "GET":
                    raise SystemExit(f"{sub.id}: only a GET waits")
                captured.update(CAPTURE_SLOTS.get(exchange.capture, ()))
                if exchange.expect == REFUSED:
                    continue
                needed.add(ROUTE_CAPABILITY[route])
                steps += 1
                if exchange.expect.get("status") == 201:
                    events += COMMITTED_EVENTS.get(route, 0)
            for exchange in sub.exchanges:
                if exchange.expect == REFUSED and ROUTE_CAPABILITY[route_of(exchange.path)] in needed:
                    raise SystemExit(f"{sub.id}: a refused route's capability is held")
        contract = contracts[family]
        if contract["minimum_capability_ids"] != sorted(needed):
            raise SystemExit(f"{family}: the provider capabilities are not {sorted(needed)}")
        budget = contract["deterministic_budget"]
        if steps > budget["execution_steps"] or events > budget["event_count"]:
            raise SystemExit(f"{family}: {steps} steps or {events} Events exceed the budget")
        if contract["network_allowed"] is not False:
            raise SystemExit(f"{family}: the Gateway subject uses no network")


def check_payload_schemas() -> None:
    for family in FAMILIES:
        schema = family_schema(family)
        payload = json.loads(render_family(family, provider_context(family)).payload)
        errors = schema_errors(payload, schema, schema)
        if errors:
            raise SystemExit(f"{family}: the payload violates its schema: {errors[:3]}")


def check_authoring_digests() -> None:
    """This module's encoder reproduces the provenance digest of both golden authoring-context
    examples, which name the same admitted Plugins."""
    for path in AUTHORING_EXAMPLES:
        body = json.loads(path.read_text(encoding="utf-8"))["response"]["body"]
        if authoring_digest(body) != body["provenance"]["digest"]:
            raise SystemExit(f"{path.name}: the authoring-context digest differs")
        if body["admitted_plugins"] != admitted_plugins():
            raise SystemExit(f"{path.name}: the admitted Plugins differ")


def self_test() -> None:
    check_authoring_digests()
    check_blake3_vectors()
    check_signal_payloads()
    check_normalization()
    check_room_hashes()
    check_mode_profile_digests()
    check_routes_and_usage()
    check_payload_schemas()


# --- Command line ---


def provider_context(family: str) -> Context:
    declaration = provider()
    contract = json.loads((FIXTURES / "support/fixture-family-contract.json").read_text())
    entry = next(item for item in contract["families"] if item["name"] == family)
    return Context(
        case_id=f"{CLAIM_LAYER}-{family}",
        provider_id=declaration["provider_id"],
        contract_version=declaration["contract_version"],
        oracle_kind=entry["oracle"]["kind"],
        code_id=entry["oracle"].get("code_id", ""),
    )


def rust_digest_const(name: str, digest: bytes) -> list[str]:
    lines = [f"const {name}: [u8; 32] = ["]
    for start in range(0, 32, 16):
        lines.append("    " + " ".join(f"0x{byte:02x}," for byte in digest[start : start + 16]))
    lines.append("];")
    return lines


def schema_digests_rust() -> str:
    """The subject adapter's pinned digest of each family's schema member."""
    constants: list[str] = []
    for family in FAMILIES:
        name = family.upper().replace("-", "_")
        constants.extend(rust_digest_const(name, golden.blake3(jcs(family_schema(family)) + b"\n")))
    names = "".join(f"    {family.upper().replace('-', '_')},\n" for family in FAMILIES)
    header = """\
// @generated by scripts/generate_gateway_conformance_fixtures.py; do not edit.

//! The pinned digests of the gateway-client-conformance schema members of the seven families
//! (provider contract 3.0.0).
//!
//! The digest of the schema member of an attempt must equal the digest pinned here for its
//! family; a mismatch, such as a schema member of the replaced provider contracts, is a
//! non-executed outcome: there is no reader for 1.0.0 or 2.0.0. The fixture generator writes this file
//! from the checked-in schema members and its `--check` verifies it.

use pos_reference::evaluator_domain::FixtureFamily;

"""
    footer = """\

/// The pinned digests, in the wire order of `FixtureFamily`.
pub(super) const PINNED: [[u8; 32]; 7] = [
"""
    tail = """\
];

/// The pinned digest of the schema member of `family`.
#[must_use]
pub(super) fn pinned_digest(family: FixtureFamily) -> [u8; 32] {
    PINNED[usize::from(family.code())]
}
"""
    return header + "\n".join(constants) + "\n" + footer + names + tail


def outputs_on_disk() -> dict[Path, bytes]:
    wanted: dict[Path, bytes] = {SCHEMA_DIGESTS_RUST: schema_digests_rust().encode("utf-8")}
    for family in FAMILIES:
        wanted[schema_path(family)] = jcs(family_schema(family)) + b"\n"
        outputs = render_family(family, provider_context(family))
        wanted[FIXTURES / f"inputs/{CLAIM_LAYER}/{family}.json"] = outputs.payload
        wanted[FIXTURES / f"oracles/{CLAIM_LAYER}/{family}.json"] = outputs.oracle
        wanted[FIXTURES / f"expected/{CLAIM_LAYER}/{family}.json"] = outputs.evidence
    return wanted


def command_render(arguments: argparse.Namespace) -> int:
    context = Context(
        case_id=arguments.case_id,
        provider_id=arguments.provider_id,
        contract_version=arguments.contract_version,
        oracle_kind=arguments.oracle_kind,
        code_id=arguments.code_id,
    )
    outputs = render_family(arguments.family, context)
    for path, data in (
        (arguments.payload_out, outputs.payload),
        (arguments.oracle_out, outputs.oracle),
        (arguments.evidence_out, outputs.evidence),
    ):
        Path(path).write_bytes(data)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="self-test and verify every output")
    sub = parser.add_subparsers(dest="command")
    render = sub.add_parser("render", help="render the outputs of one family")
    render.add_argument("--family", required=True, choices=FAMILIES)
    render.add_argument("--case-id", required=True)
    render.add_argument("--provider-id", required=True)
    render.add_argument("--contract-version", required=True)
    render.add_argument("--oracle-kind", required=True)
    render.add_argument("--code-id", default="")
    render.add_argument("--payload-out", required=True)
    render.add_argument("--oracle-out", required=True)
    render.add_argument("--evidence-out", required=True)
    arguments = parser.parse_args()
    if arguments.command == "render":
        return command_render(arguments)
    if arguments.check:
        self_test()
        stale = [
            path
            for path, data in outputs_on_disk().items()
            if not path.exists() or path.read_bytes() != data
        ]
        for path in stale:
            print(f"{path} is stale; rerun the generator", file=sys.stderr)
        return 1 if stale else 0
    for path, data in outputs_on_disk().items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
