#!/usr/bin/env python3
"""Rejection tests of `check_gateway_contract.py`: drift in each input fails."""

from __future__ import annotations

import copy
import itertools
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_gateway_contract as checker  # noqa: E402
import generate_gateway_conformance_fixtures as generator  # noqa: E402

DOCUMENT = checker.load(checker.OPENAPI)
REGISTRY = checker.load(checker.PROBLEM_TYPES)


def contract(document: dict | None = None, registry: dict | None = None) -> checker.Contract:
    return checker.Contract(
        copy.deepcopy(DOCUMENT if document is None else document),
        copy.deepcopy(REGISTRY if registry is None else registry),
    )


PROBLEM_CODES = [entry["code"] for entry in REGISTRY["problem_types"]]


def with_problem_code(code: str) -> tuple[dict, dict]:
    document, registry = copy.deepcopy(DOCUMENT), copy.deepcopy(REGISTRY)
    registry["problem_types"].append({
        "code": code,
        "type": checker.PROBLEM_TYPE_PREFIX + code,
        "title": "Quota exhausted",
        "statuses": [429],
        "description": "A new problem type of a later v1 revision.",
    })
    document["components"]["schemas"]["Problem"]["properties"]["code"]["enum"].append(code)
    return document, registry


def problem_code(baseline: dict) -> dict:
    return baseline["components"]["schemas"]["Problem"]["properties"]["code"]


UNROUTED_PATHS = Path(__file__).resolve().parent / "data/gateway_unrouted_paths.json"
TIMELINES = "/v1/timelines"
EVENTS = "/v1/timelines/{timeline_id}/events"
ENSEMBLES = "/v1/decision-previews/{preview_id}/ensembles"
REPLAYS = "/v1/replays"
PREVIEW_EVIDENCE = "/v1/decision-previews/{preview_id}/evidence"


FORK_FAMILY = (
    "createFork", "getFork", "createEnsemble", "getEnsemble", "getEnsembleResult"
)


def activated(*operation_ids: str) -> dict:
    """The document with these Draft operations promoted to served."""
    document = copy.deepcopy(DOCUMENT)
    for item in document["paths"].values():
        promote(item, operation_ids)
    return document


def demoted(*operation_ids: str) -> dict:
    """The document with these served operations back to Draft."""
    document = copy.deepcopy(DOCUMENT)
    for item in document["paths"].values():
        for operation in item.values():
            if operation.get("operationId") in operation_ids:
                operation["x-pigloros-status"] = "draft"
    return document


def drafted_replay() -> dict:
    """The document with the Replay operations and schemas back to Draft."""
    document = demoted("createReplay", "getReplay")
    for path, method in ((REPLAYS, "post"), (f"{REPLAYS}/{{replay_id}}", "get")):
        operation = document["paths"][path][method]
        operation["description"] = f"Draft: {operation['description']}"
    for name in ("CreateReplayRequest", "Replay"):
        document["components"]["schemas"][name]["x-pigloros-maturity"] = "draft"
    return document


def drafted_evidence() -> dict:
    """The document with the preview evidence read back to Draft, its schema and limits too."""
    document = demoted("getPreviewEvidence")
    operation = document["paths"][PREVIEW_EVIDENCE]["get"]
    operation["description"] = f"Draft: {operation['description']}"
    document["components"]["schemas"]["PreviewEvidence"]["x-pigloros-maturity"] = "draft"
    for name, limit in document["x-pigloros-limits"].items():
        if name == "reaction_items" or name.startswith("evidence_"):
            limit["surface"] = "draft"
    return document


def promote(item: dict, operation_ids: tuple[str, ...]) -> None:
    for operation in item.values():
        if operation.get("operationId") in operation_ids:
            operation["x-pigloros-status"] = "served"


def document_node(document: dict, name: str, path: tuple[str, ...]) -> dict:
    node = document["components"]["schemas"][name]
    for part in path:
        node = node[part]
    return node


def example(name: str) -> dict:
    loaded = checker.load(checker.EXAMPLES / f"{name}.json")
    if not isinstance(loaded, dict):
        raise TypeError(f"{name}.json must be a JSON object")
    return loaded


DATA_KEYWORDS = {"enum", "const", "default"}


def without_nonsemantic_contract_metadata(value: object) -> object:
    if isinstance(value, dict):
        is_limit = set(value) == checker.LIMIT_MEMBERS
        return {
            key: (
                item
                if key in DATA_KEYWORDS
                else without_nonsemantic_contract_metadata(item)
            )
            for key, item in value.items()
            if isinstance(item, dict) or (
                key not in checker.ANNOTATIONS and not (is_limit and key == "source")
            )
        }
    if isinstance(value, list):
        return [without_nonsemantic_contract_metadata(item) for item in value]
    return value


# The one request schema widened since it was frozen (rule 9 lets a request accept more).
WIDENED_REQUEST = ("CreateExportRequest", ("properties", "include"))

# The request limits raised since they were frozen, each with its frozen and served values.
RAISED_LIMITS = {
    "export_bytes": (8_388_608, 16_777_216),
    "export_read_bytes": (8_388_608, 16_777_216),
}


LOCAL_MODE = "gateway-mode-local-v1"
LOCAL_HEAD = checker.MODE_PROFILE_ROTATION_CHAINS[LOCAL_MODE][-1]
NEXT_HEAD = "f" * 64


def rotated_local_chain():
    chains = {**checker.MODE_PROFILE_ROTATION_CHAINS}
    chains[LOCAL_MODE] = (*chains[LOCAL_MODE], NEXT_HEAD)
    return mock.patch.dict(checker.MODE_PROFILE_ROTATION_CHAINS, chains)


def problem(status: int, code: str, instance: str = TIMELINES) -> dict:
    title = {entry["code"]: entry["title"] for entry in REGISTRY["problem_types"]}[code]
    return {
        "type": checker.PROBLEM_TYPE_PREFIX + code,
        "title": title,
        "status": status,
        "detail": "detail",
        "instance": instance,
        "code": code,
        "schema_id": "urn:pigloros:gateway:v1:schema:problem",
        "retryable": False,
    }


class CheckGatewayContractTest(unittest.TestCase):
    def operation(self, subject: checker.Contract, method: str, path: str) -> dict:
        return subject.operation_for(method, path)[1]

    def test_the_checked_in_contract_passes(self) -> None:
        subject = contract()
        checker.check_description(subject)
        checker.check_registry(subject)
        self.assertGreater(checker.check_examples(subject), 0)
        self.assertGreater(checker.check_fixtures(subject), 0)

    def test_a_reordered_registry_is_drift(self) -> None:
        registry = copy.deepcopy(REGISTRY)
        registry["problem_types"].reverse()
        with self.assertRaises(checker.ContractError):
            checker.check_registry(contract(registry=registry))

    def test_a_wrong_problem_type_urn_is_drift(self) -> None:
        registry = copy.deepcopy(REGISTRY)
        registry["problem_types"][0]["type"] = "about:blank"
        with self.assertRaises(checker.ContractError):
            checker.check_registry(contract(registry=registry))

    def test_a_failure_answered_as_plain_json_is_drift(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        responses = document["paths"]["/v1/timelines"]["post"]["responses"]
        responses["429"] = {
            "description": "plain",
            "content": {"application/json": {"schema": {"type": "object"}}},
        }
        with self.assertRaises(checker.ContractError):
            checker.check_description(contract(document=document))

    def test_a_duplicate_operation_id_is_drift(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        document["paths"]["/v1/ledger"]["get"]["operationId"] = "getHealth"
        with self.assertRaises(checker.ContractError):
            checker.check_description(contract(document=document))

    def test_an_unresolved_reference_is_drift(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        document["components"]["schemas"]["EventPage"]["properties"]["events"]["items"] = {
            "$ref": "urn:pigloros:gateway:v1:schema:missing"
        }
        with self.assertRaises(checker.ContractError):
            checker.check_description(contract(document=document))

    def test_a_problem_with_an_unregistered_status_is_rejected(self) -> None:
        subject = contract()
        operation = self.operation(subject, "POST", "/v1/timelines")
        self.assertEqual(
            subject.response_errors(
                operation, 429, problem(429, "resource-limit-exceeded"), TIMELINES
            ),
            [],
        )
        self.assertTrue(
            subject.response_errors(operation, 418, problem(418, "unauthorized"), TIMELINES)
        )

    def test_a_problem_whose_status_differs_from_the_http_status_is_rejected(self) -> None:
        subject = contract()
        operation = self.operation(subject, "POST", "/v1/timelines")
        self.assertTrue(
            subject.response_errors(
                operation, 429, problem(413, "resource-limit-exceeded"), TIMELINES
            )
        )

    def test_an_undocumented_member_in_a_served_response_is_rejected(self) -> None:
        subject = contract()
        operation = self.operation(subject, "GET", "/health")
        self.assertEqual(subject.response_errors(operation, 200, {"ok": True}, "/health"), [])
        extra = {"ok": True, "extra": 1}
        self.assertTrue(subject.response_errors(operation, 200, extra, "/health"))

    def test_an_old_error_envelope_is_rejected(self) -> None:
        subject = contract()
        operation = self.operation(subject, "POST", "/v1/timelines")
        self.assertTrue(subject.response_errors(operation, 429, {"error": "limit"}, TIMELINES))

    def test_a_problem_naming_a_concrete_path_is_rejected(self) -> None:
        subject = contract()
        concrete = f"/v1/timelines/{checker.SAMPLE_ULID}/events"
        template, operation = subject.operation_for("GET", concrete)
        self.assertEqual(template, EVENTS)
        invalid = problem(400, "invalid-request", concrete)
        self.assertTrue(subject.response_errors(operation, 400, invalid, template, concrete))
        valid = problem(400, "invalid-request", EVENTS)
        self.assertEqual(subject.response_errors(operation, 400, valid, template, concrete), [])

    def test_only_an_unrouted_not_found_names_its_request_path(self) -> None:
        subject = contract()
        concrete = f"/v1/timelines/{checker.SAMPLE_ULID}/events"
        template, operation = subject.operation_for("GET", concrete)
        unrouted = problem(404, "not-found-or-unavailable", concrete)
        self.assertEqual(subject.response_errors(operation, 404, unrouted, template, concrete), [])
        elsewhere = problem(404, "not-found-or-unavailable", "/v1/timelines/other/events")
        self.assertTrue(subject.response_errors(operation, 404, elsewhere, template, concrete))

    def test_an_unknown_path_names_no_operation(self) -> None:
        with self.assertRaises(checker.ContractError):
            contract().operation_for("GET", "/v1/unknown")

    def test_a_missing_idempotency_key_makes_an_action_request_invalid(self) -> None:
        subject = contract()
        operation = self.operation(subject, "POST", f"/v1/timelines/{checker.SAMPLE_ULID}/actions")
        self.assertTrue(checker.parameter_errors(operation, subject, "header", {}))
        self.assertEqual(
            checker.parameter_errors(operation, subject, "header", {"Idempotency-Key": "k-1"}), []
        )

    def test_an_unknown_query_is_invalid(self) -> None:
        subject = contract()
        operation = self.operation(subject, "GET", f"/v1/timelines/{checker.SAMPLE_ULID}/events")
        self.assertTrue(checker.parameter_errors(operation, subject, "query", {"page": 1}))

    def test_a_draft_document_has_draft_operations_and_limits(self) -> None:
        subject = contract(document=drafted_replay())
        checker.check_description(subject)
        drafts = [
            op for op in subject.operations().values() if op["x-pigloros-status"] == "draft"
        ]
        self.assertGreater(len(drafts), 0)
        self.assertGreater(len(checker.check_limits(subject)), 0)

    def test_a_served_exchange_cannot_reach_a_draft_operation(self) -> None:
        replay = f"/v1/replays/{checker.SAMPLE_ULID}"
        with self.assertRaisesRegex(checker.ContractError, "Draft operation getReplay"):
            contract(document=drafted_replay()).operation_for("GET", replay)
        exchange = {
            "router": "loopback",
            "method": "GET",
            "path": replay,
            "expect": {"status": 401, "body": {"json": problem(401, "unauthenticated")}},
        }
        payload = {"subcases": [{"id": "draft.1", "exchanges": [exchange]}]}
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "draft.json").write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaisesRegex(checker.ContractError, "Draft operation"):
                checker.check_fixtures(contract(document=drafted_replay()), Path(directory))

    def test_a_draft_operation_without_an_example_is_rejected(self) -> None:
        examples = [
            (name, item)
            for name, item in checker.load_examples()
            if item["operation_id"] != "getReplay"
        ]
        with self.assertRaisesRegex(checker.ContractError, "getReplay has no golden example"):
            checker.check_examples(contract(document=drafted_replay()), examples)

    def test_a_draft_family_without_a_fail_closed_example_is_rejected(self) -> None:
        examples = [
            (name, item)
            for name, item in checker.load_examples()
            if item["operation_id"] not in ("createReplay", "getReplay")
            or item["response"]["status"] < 400
        ]
        with self.assertRaisesRegex(checker.ContractError, "family replay"):
            checker.check_examples(contract(document=drafted_replay()), examples)

    def test_a_draft_mutation_without_an_idempotency_key_is_rejected(self) -> None:
        document = drafted_replay()
        document["paths"][REPLAYS]["post"]["parameters"] = []
        with self.assertRaisesRegex(checker.ContractError, "requires Idempotency-Key"):
            checker.check_description(contract(document=document))

    def test_an_admission_that_does_not_answer_the_receipt_is_rejected(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        answer = document["paths"][ENSEMBLES]["post"]["responses"]["202"]["content"]
        answer["application/json"]["schema"] = {"$ref": "#/components/schemas/Ensemble"}
        with self.assertRaisesRegex(checker.ContractError, "admission receipt"):
            checker.check_description(contract(document=document))

    def test_a_draft_operation_must_be_structurally_draft(self) -> None:
        document = drafted_replay()
        document["paths"][REPLAYS]["post"]["x-pigloros-owner"] = "internal-ticket"
        with self.assertRaisesRegex(checker.ContractError, "exposes internal ticket ownership"):
            checker.check_description(contract(document=document))
        document = drafted_replay()
        document["paths"][REPLAYS]["post"]["description"] = "Admit a Replay."
        with self.assertRaisesRegex(checker.ContractError, "does not start with Draft"):
            checker.check_description(contract(document=document))
        document = drafted_replay()
        document["paths"][REPLAYS]["post"]["tags"] = []
        with self.assertRaisesRegex(checker.ContractError, "one family tag"):
            checker.check_description(contract(document=document))

    def test_a_served_operation_has_no_draft_owner(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        document["paths"]["/health"]["get"]["x-pigloros-owner"] = "internal-ticket"
        with self.assertRaisesRegex(checker.ContractError, "exposes internal ticket ownership"):
            checker.check_description(contract(document=document))

    def test_a_draft_read_answers_an_enveloped_resource(self) -> None:
        document = drafted_replay()
        replay = document["paths"]["/v1/replays/{replay_id}"]["get"]
        answer = replay["responses"]["200"]["content"]
        answer["application/json"]["schema"] = {
            "$ref": "#/components/schemas/CommittedEventReceipt"
        }
        with self.assertRaisesRegex(checker.ContractError, "enveloped resource"):
            checker.check_description(contract(document=document))

    def test_a_served_operation_reaching_a_draft_schema_is_rejected(self) -> None:
        document = drafted_replay()
        answer = document["paths"]["/health"]["get"]["responses"]["200"]["content"]
        answer["application/json"]["schema"] = {
            "$ref": "#/components/schemas/Replay"
        }
        with self.assertRaisesRegex(checker.ContractError, "served operations reach the Draft"):
            checker.check_description(contract(document=document))

    def test_a_draft_operation_reaching_an_unmarked_schema_is_rejected(self) -> None:
        document = drafted_replay()
        del document["components"]["schemas"]["CreateReplayRequest"]["x-pigloros-maturity"]
        with self.assertRaisesRegex(checker.ContractError, "neither Draft nor served"):
            checker.check_description(contract(document=document))

    def test_a_limit_must_equal_its_schema_bound(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        plugins = document["components"]["schemas"]["ScenarioRoomInput"]["properties"]["plugins"]
        plugins["maxItems"] = 33
        with self.assertRaisesRegex(checker.ContractError, "does not equal 32"):
            checker.check_description(contract(document=document))
        document = copy.deepcopy(DOCUMENT)
        document["x-pigloros-limits"]["room_plugins"]["value"] = 0
        with self.assertRaisesRegex(checker.ContractError, "positive integer"):
            checker.check_description(contract(document=document))

    def test_a_limit_must_name_its_enforcement(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        limits = document["x-pigloros-limits"]
        limits["request_body_bytes"]["enforced_by"]["runtime"]["status"] = 418
        with self.assertRaisesRegex(checker.ContractError, "not registered"):
            checker.check_description(contract(document=document))
        document = copy.deepcopy(DOCUMENT)
        rules = document["x-pigloros-limits"]["room_rules"]["enforced_by"]["schema"]
        rules.append("/components/schemas/Missing/maxItems")
        with self.assertRaisesRegex(checker.ContractError, "does not resolve"):
            checker.check_description(contract(document=document))
        document = copy.deepcopy(DOCUMENT)
        document["x-pigloros-limits"]["room_rules"]["enforced_by"] = {}
        with self.assertRaisesRegex(checker.ContractError, "neither schema nor runtime"):
            checker.check_description(contract(document=document))
        document = copy.deepcopy(DOCUMENT)
        del document["x-pigloros-limits"]
        with self.assertRaisesRegex(checker.ContractError, "no x-pigloros-limits"):
            checker.check_description(contract(document=document))

    def test_every_draft_array_bound_is_a_stated_limit(self) -> None:
        checker.check_description(contract(document=drafted_evidence()))
        document = drafted_evidence()
        del document["x-pigloros-limits"]["reaction_items"]
        with self.assertRaisesRegex(checker.ContractError, "is not a stated limit"):
            checker.check_description(contract(document=document))

    def test_every_draft_array_string_and_map_is_bounded(self) -> None:
        document = drafted_evidence()
        schemas = document["components"]["schemas"]
        del schemas["PreviewEvidence"]["properties"]["reactions"]["maxItems"]
        del document["x-pigloros-limits"]["reaction_items"]
        with self.assertRaisesRegex(checker.ContractError, "unbounded array"):
            checker.check_description(contract(document=document))
        document = drafted_evidence()
        schemas = document["components"]["schemas"]
        del schemas["PreviewEvidence"]["properties"]["plugins"]["items"]["properties"]["version"][
            "maxLength"
        ]
        with self.assertRaisesRegex(checker.ContractError, "unbounded string"):
            checker.check_description(contract(document=document))
        document = drafted_replay()
        schemas = document["components"]["schemas"]
        schemas["Replay"]["properties"]["labels"] = {
            "type": "object",
            "additionalProperties": {"const": 1},
        }
        with self.assertRaisesRegex(checker.ContractError, "unbounded map"):
            checker.check_description(contract(document=document))

    def test_the_execution_profile_is_epf1_only(self) -> None:
        subject = contract()
        schema = {"$ref": "urn:pigloros:gateway:v1:schema:execution-profile"}
        unavailable = {"profile_kind": "epf1", "state": "unavailable", "reason": "not-installed"}
        installed = {
            "profile_kind": "epf1",
            "state": "installed",
            "profile_id": "live-local-v1",
            "profile_digest": "0" * 64,
        }
        self.assertEqual(subject.schema_errors(unavailable, schema), [])
        self.assertEqual(subject.schema_errors(installed, schema), [])
        for invalid in (
            {**unavailable, "profile_id": "live-local-v1"},
            {**unavailable, "profile_digest": "0" * 64},
            {key: value for key, value in unavailable.items() if key != "reason"},
            {**installed, "reason": "not-installed"},
            {key: value for key, value in installed.items() if key != "profile_digest"},
            {**unavailable, "mode": "local"},
            {**unavailable, "network": "denied"},
            {**unavailable, "profile_kind": "gateway-mode-v1"},
            {**installed, "profile_id": "gateway-mode-local-v1"},
        ):
            self.assertTrue(subject.schema_errors(invalid, schema), invalid)

    def test_profile_identifiers_are_open_but_namespaced(self) -> None:
        subject = contract()
        schema = {"$ref": "#/components/schemas/PreferenceRevision"}
        body = example("preference-get")["response"]["body"]
        self.assertEqual(body["mode_profile"]["mode"], "local")
        self.assertEqual(subject.schema_errors(body, schema), [])
        installed = {"profile_kind": "epf1", "state": "installed", "profile_digest": "0" * 64}
        for profile_id in ("replay-v1", "deterministic-local-v1", "live-local-v1",
                           "deterministic-air-gapped-v1", "live-air-gapped-v1"):
            served = {**body, "execution_profile": {**installed, "profile_id": profile_id}}
            self.assertEqual(subject.schema_errors(served, schema), [], profile_id)
        for profile_id in ("gateway-mode-local-v1", "Live-local-v1", "live-local", "live-v0",
                           "a" * 62 + "-v1"):
            served = {**body, "execution_profile": {**installed, "profile_id": profile_id}}
            self.assertTrue(subject.schema_errors(served, schema), profile_id)
        reason = {"profile_kind": "epf1", "state": "unavailable", "reason": "not-qualified"}
        self.assertEqual(subject.schema_errors({**body, "execution_profile": reason}, schema), [])
        self.assertTrue(subject.schema_errors(
            {**body, "execution_profile": {**reason, "reason": "Not Installed"}}, schema))
        mode = body["mode_profile"]
        self.assertTrue(subject.schema_errors(
            {**body, "mode_profile": {**mode, "mode": "air-gapped"}}, schema))
        self.assertTrue(subject.schema_errors(
            {**body, "mode_profile": {**mode, "mode_profile_id": "deterministic-local-v1"}},
            schema))
        future = {**mode, "mode_profile_id": "gateway-mode-edge-v1", "mode": "edge"}
        self.assertEqual(subject.schema_errors({**body, "mode_profile": future}, schema), [])
        self.assertTrue(checker.mode_profile_errors({**body, "mode_profile": future}))

    def test_the_closed_sets_say_so(self) -> None:
        schemas = DOCUMENT["components"]["schemas"]
        for schema in (schemas["ExecutionProfile"]["properties"]["state"],
                       schemas["ProvenanceReference"]["properties"]["origin"],
                       schemas["SessionModeProfile"]["properties"]["network"]):
            self.assertIn("enum", schema)
            self.assertIn("deliberately closed in v1", schema["description"])

    def test_a_resource_discloses_its_produced_under_mode_profile(self) -> None:
        subject = contract()
        schema = {"$ref": "#/components/schemas/PreferenceRevision"}
        body = example("preference-get")["response"]["body"]
        mode = body["mode_profile"]
        self.assertTrue(subject.schema_errors(
            {key: value for key, value in body.items() if key != "mode_profile"}, schema))
        for invalid in (
            {**mode, "network": "denied"},
            {**mode, "network_grants": []},
            {**mode, "binding_epoch": 0},
            {**mode, "profile_kind": "epf1"},
            {**mode, "mode_profile_id": "deterministic-local-v1"},
            {key: value for key, value in mode.items() if key != "binding_epoch"},
        ):
            self.assertTrue(subject.schema_errors({**body, "mode_profile": invalid}, schema),
                            invalid)

    def test_only_the_session_reports_the_current_network_posture(self) -> None:
        subject = contract()
        schema = {"$ref": "#/components/schemas/Session"}
        local = example("session-local")["response"]["body"]
        air = example("session-air-gapped")["response"]["body"]
        self.assertEqual(subject.schema_errors(local, schema), [])
        self.assertEqual(subject.schema_errors(air, schema), [])
        self.assertEqual(air["mode_profile"]["network"], "absent")
        granted = {**local["mode_profile"], "network": "capability-granted",
                   "network_grants": ["owntracks", "public-read-only"]}
        self.assertEqual(subject.schema_errors({**local, "mode_profile": granted}, schema), [])
        for invalid in (
            {**local["mode_profile"], "network": "absent"},
            {**local["mode_profile"], "network_grants": ["Ledger"]},
            {**local["mode_profile"], "network_grants": [f"grant-{n}" for n in range(17)]},
            {**local["mode_profile"], "network_grants": ["owntracks", "owntracks"]},
            {key: value for key, value in local["mode_profile"].items() if key != "network"},
        ):
            self.assertTrue(subject.schema_errors({**local, "mode_profile": invalid}, schema),
                            invalid)
        for invalid in (
            {**air["mode_profile"], "network": "denied"},
            {**air["mode_profile"], "network_grants": ["owntracks"]},
        ):
            self.assertTrue(subject.schema_errors({**air, "mode_profile": invalid}, schema),
                            invalid)

    def test_an_export_lists_every_produced_under_mode_profile(self) -> None:
        subject = contract()
        schema = {"$ref": "#/components/schemas/Export"}
        body = example("export-exported")["response"]["body"]
        self.assertEqual(subject.schema_errors(body, schema), [])
        self.assertTrue(subject.schema_errors(
            {key: value for key, value in body.items()
             if key != "produced_under_mode_profiles"}, schema))
        entry = body["produced_under_mode_profiles"][0]
        self.assertTrue(subject.schema_errors(
            {**body, "produced_under_mode_profiles": [entry, entry]}, schema))
        self.assertTrue(subject.schema_errors(
            {**body, "produced_under_mode_profiles": [{**entry, "mode": "local"}]}, schema))
        self.assertTrue(subject.schema_errors(
            {**body, "produced_under_mode_profiles": [entry] * 65}, schema))

    def test_a_disclosed_mode_profile_names_its_golden_digest(self) -> None:
        body = example("export-exported")["response"]["body"]
        self.assertEqual(checker.mode_profile_errors(body), [])
        forged = copy.deepcopy(body)
        forged["produced_under_mode_profiles"][0]["mode_profile_digest"] = "0" * 64
        self.assertEqual(len(checker.mode_profile_errors(forged)), 1)
        forged = copy.deepcopy(body)
        forged["mode_profile"]["mode_profile_id"] = "gateway-mode-air-gapped-v1"
        self.assertTrue(checker.mode_profile_errors(forged))
        operations = checker.operations_by_id(contract())
        session = example("session-local")
        session["response"]["body"]["mode_profile"]["mode_profile_digest"] = "1" * 64
        with self.assertRaisesRegex(checker.ContractError, "the head gateway-mode-local-v1"):
            checker.check_example(contract(), operations, "forged", session)
        with self.assertRaisesRegex(checker.ContractError, "rotation-chain gateway-mode-local"):
            checker.check_example(contract(), operations, "forged", session, frozen=True)
        unknown = {"mode_profile_id": "gateway-mode-edge-v1", "mode_profile_digest": LOCAL_HEAD}
        self.assertEqual(len(checker.mode_profile_errors(unknown, frozen=True)), 1)

    def test_a_frozen_example_may_name_any_revision_of_its_rotation_chain(self) -> None:
        subject = contract()
        operations = checker.operations_by_id(subject)
        session = example("session-local")
        self.assertEqual(
            session["response"]["body"]["mode_profile"]["mode_profile_digest"], LOCAL_HEAD
        )
        with rotated_local_chain():
            checker.check_example(subject, operations, "frozen", session, frozen=True)
            with self.assertRaisesRegex(checker.ContractError, "the head gateway-mode-local-v1"):
                checker.check_example(subject, operations, "current", session)
            self.assertGreater(checker.check_compatibility(subject), 0)
            with self.assertRaisesRegex(checker.ContractError, "the head gateway-mode-local-v1"):
                checker.check_examples(subject)
            nested = {"items": [{"mode_profile_id": LOCAL_MODE, "mode_profile_digest": NEXT_HEAD}]}
            self.assertEqual(checker.mode_profile_errors(nested), [])
            nested["items"][0]["mode_profile_digest"] = LOCAL_HEAD
            self.assertEqual(checker.mode_profile_errors(nested, frozen=True), [])
            self.assertEqual(len(checker.mode_profile_errors(nested)), 1)

    def test_the_conformance_inputs_and_oracles_name_the_chain_heads(self) -> None:
        subject = contract()
        self.assertGreater(checker.check_fixtures(subject), 0)
        with rotated_local_chain():
            with self.assertRaisesRegex(checker.ContractError, "oracle deletion-redaction.json: .*head"):
                checker.check_fixtures(subject)
            with tempfile.TemporaryDirectory() as only_head:
                for path in checker.FIXTURE_ORACLES.glob("*.json"):
                    if path.name not in ("deletion-redaction.json", "positive.json"):
                        (Path(only_head) / path.name).write_bytes(path.read_bytes())
                with self.assertRaisesRegex(
                    checker.ContractError, r"^(?!oracle )[\w-]+\.json: .*head"
                ):
                    checker.check_fixtures(subject, oracles=Path(only_head))
        with tempfile.TemporaryDirectory() as empty:
            with self.assertRaisesRegex(checker.ContractError, "no gateway-client-conformance"):
                checker.check_fixtures(subject, oracles=Path(empty))

    def test_an_expected_answer_may_name_only_some_members(self) -> None:
        subject = contract()
        path = "/v1/replays/{replay}"

        def errors(status: int, selected: dict) -> list[str]:
            return checker.selected_errors(subject, "GET", path, status, selected)

        done = {"/state": "complete", "/execution_profile/profile_id": "replay-v1"}
        self.assertEqual(errors(200, done | {"/id": "{replay}"}), [])
        for missing in ("/stat", "/execution_profile/stat", "/state/stat", "state"):
            self.assertIn("lacks a selected member", errors(200, {missing: "complete"})[0])
        self.assertIn("'ended'", errors(200, {"/state": "ended"})[0])
        self.assertEqual(errors(299, done), ["no golden example answers 299"])
        self.assertEqual(errors(200, {}), ["an expected body selects no member"])

    def test_a_payload_may_not_expect_a_body_that_selects_no_member(self) -> None:
        schema = generator.family_schema("positive")
        context = generator.provider_context("positive")
        payload = json.loads(generator.render_family("positive", context).payload)
        exchange = next(
            exchange
            for subcase in payload["subcases"]
            for exchange in subcase["exchanges"]
            if "selected" in exchange["expect"].get("body", {})
        )
        self.assertEqual(generator.schema_errors(payload, schema, schema), [])
        exchange["expect"]["body"] = {"selected": {}}
        self.assertNotEqual(generator.schema_errors(payload, schema, schema), [])

    def test_an_expected_answer_under_another_api_major_is_its_unsupported_version(self) -> None:
        subject = contract()
        body = {
            "code": "unsupported-version",
            "detail": "message",
            "instance": "/v2/session",
            "retryable": False,
            "schema_id": "urn:pigloros:gateway:v1:schema:problem",
            "status": 400,
            "title": "Unsupported version",
            "type": "urn:pigloros:gateway:v1:problem:unsupported-version",
        }

        def errors(status: int, answer: dict) -> list[str]:
            return checker.exchange_errors(subject, "GET", "/v2/session", status, answer)

        self.assertEqual(errors(400, body), [])
        self.assertEqual(errors(404, body), ["/v2/session answers 400 unsupported-version"])
        self.assertTrue(errors(400, body | {"instance": "/v1/session"}))
        self.assertTrue(errors(400, {"code": "unsupported-version"}))

    def test_the_generator_names_the_checker_chain_heads(self) -> None:
        source = (checker.ROOT / "scripts/check_gateway_contract.py").read_text(encoding="utf-8")
        heads = generator.rotation_chain_heads(source)
        self.assertEqual(heads, generator.MODE_PROFILE_DIGESTS)
        self.assertEqual(
            heads,
            {key: chain[-1] for key, chain in checker.MODE_PROFILE_ROTATION_CHAINS.items()},
        )
        generator.check_mode_profile_digests()
        rotated = source.replace(f'"{LOCAL_HEAD}",', f'"{LOCAL_HEAD}",\n        "{NEXT_HEAD}",')
        self.assertEqual(generator.rotation_chain_heads(rotated)[LOCAL_MODE], NEXT_HEAD)
        with mock.patch.object(generator.Path, "read_text", return_value=rotated):
            with self.assertRaisesRegex(SystemExit, "not the contract checker's chain heads"):
                generator.check_mode_profile_digests()
        with self.assertRaisesRegex(SystemExit, "declares no MODE_PROFILE_ROTATION_CHAINS"):
            generator.rotation_chain_heads("MODE_PROFILE_DIGESTS = {}\n")

    def test_the_execution_mode_profile_declaration_is_closed_and_golden(self) -> None:
        declaration = checker.load(checker.MODE_PROFILES)
        schema = checker.load(checker.MODE_PROFILES_SCHEMA)
        self.assertEqual(checker.check_mode_profiles(declaration, schema), 2)
        self.assertEqual(
            [profile["mode_profile_id"] for profile in declaration["profiles"]],
            sorted(checker.MODE_PROFILE_ROTATION_CHAINS),
        )

        def rejected(mutate, message: str = "declaration") -> None:
            changed = copy.deepcopy(declaration)
            mutate(changed)
            with self.assertRaisesRegex(checker.ContractError, message):
                checker.check_mode_profiles(changed, schema)

        rejected(lambda d: d.update(extra=1))
        rejected(lambda d: d["profiles"][0].update(profile_digest="0" * 64))
        rejected(lambda d: d.update(lifecycle="Draft"))
        rejected(lambda d: d.update(magic="EPF1"))
        rejected(lambda d: d["profiles"].append(
            {**d["profiles"][1], "mode_profile_id": "gateway-mode-third-v1"}))
        rejected(lambda d: d["profiles"].pop())
        rejected(lambda d: d["profiles"][0].update(previous_mode_profile_digest="A" * 64))
        rejected(lambda d: d["profiles"][0].update(previous_mode_profile_digest="0" * 63))
        rejected(lambda d: d["profiles"][0].update(semantic_version="01.0.0"))
        rejected(lambda d: d["profiles"][0].update(mode="local"))
        rejected(lambda d: d["profiles"][0].update(network_allowed=True))
        rejected(lambda d: d["profiles"][0].update(
            ingress=["loopback-http", "public-read-only", "fork-admission-socket"]))
        rejected(lambda d: d["profiles"][1].update(ingress=["public-read-only", "loopback-http",
                                                            "fork-admission-socket"]))
        rejected(lambda d: d["profiles"][1].update(revocation_freshness="current-by-construction"))
        rejected(lambda d: d["profiles"][0].update(registration_profile_id="live-local-v1"))
        rejected(lambda d: d["profiles"][1].update(registration_profile_id=None))
        rejected(lambda d: d["profiles"][1].update(startup_predicates=["linux"]))
        rejected(lambda d: d["profiles"][0].update(registration_profile_id=None))
        rejected(lambda d: d["profiles"][0].update(
            startup_predicates=d["profiles"][0]["startup_predicates"][:5]))
        rejected(lambda d: d["profiles"][1].update(
            startup_predicates=[*d["profiles"][1]["startup_predicates"], "air-gapped-no-route"]))
        rejected(lambda d: d["profiles"][0].update(
            startup_predicates=[*d["profiles"][0]["startup_predicates"],
                                "bundle-closure-verified"]))
        rejected(lambda d: d["profiles"][0].update(previous_mode_profile_digest=None),
                 "gateway-mode-air-gapped-v1 does not name its rotation-chain predecessor")
        self.assertEqual(
            declaration["profiles"][0]["previous_mode_profile_digest"],
            checker.MODE_PROFILE_ROTATION_CHAINS["gateway-mode-air-gapped-v1"][-2],
        )
        rejected(lambda d: d["profiles"].reverse(), "not sorted")
        rejected(lambda d: d["profiles"][1].update(
            semantic_version="1.1.0", previous_mode_profile_digest="a" * 64),
            "gateway-mode-local-v1 does not name its rotation-chain predecessor")
        rotation = copy.deepcopy(declaration)
        rotation["profiles"][1].update(
            semantic_version="1.1.0", previous_mode_profile_digest=LOCAL_HEAD)
        with rotated_local_chain():
            self.assertEqual(checker.check_mode_profiles(rotation, schema), 2)
            with self.assertRaisesRegex(checker.ContractError, "local-v1 does not name"):
                checker.check_mode_profiles(declaration, schema)
        middle = "e" * 64
        three = {LOCAL_MODE: (LOCAL_HEAD, middle, NEXT_HEAD)}
        with mock.patch.dict(checker.MODE_PROFILE_ROTATION_CHAINS, three):
            rotation["profiles"][1].update(previous_mode_profile_digest=middle)
            self.assertEqual(checker.check_mode_profiles(rotation, schema), 2)
            rotation["profiles"][1].update(previous_mode_profile_digest=LOCAL_HEAD)
            with self.assertRaisesRegex(checker.ContractError, "local-v1 does not name"):
                checker.check_mode_profiles(rotation, schema)
        for broken in ((), (LOCAL_HEAD, LOCAL_HEAD), (LOCAL_HEAD.upper(),), ("0" * 63,)):
            with mock.patch.dict(checker.MODE_PROFILE_ROTATION_CHAINS, {LOCAL_MODE: broken}):
                with self.assertRaisesRegex(checker.ContractError, "rotation chain is not"):
                    checker.check_mode_profiles(declaration, schema)

    def test_a_resource_has_exactly_one_ordinal_and_no_unknown_member(self) -> None:
        subject = contract()
        session = example("session-local")["response"]["body"]
        schema = {"$ref": "#/components/schemas/Session"}
        self.assertEqual(subject.schema_errors(session, schema), [])
        self.assertTrue(subject.schema_errors({**session, "revision": 1}, schema))
        self.assertTrue(subject.schema_errors({**session, "extra": 1}, schema))
        withheld = {"state": "available", "withheld": [{"member": "/x", "reason": "deleted"}]}
        self.assertTrue(subject.schema_errors({**session, "availability": withheld}, schema))

    def test_the_served_session_accepts_both_contract_versions(self) -> None:
        subject = contract()
        session = example("session-local")["response"]["body"]
        schema = {"$ref": "#/components/schemas/Session"}
        for version in ("1.0.0-draft", "1.0.0"):
            versioned = {**session, "contract": {"api_major": "v1", "contract_version": version}}
            self.assertEqual(subject.schema_errors(versioned, schema), [], version)
        for version in ("1.0.1", "2.0.0", "1.0.0-rc1"):
            versioned = {**session, "contract": {"api_major": "v1", "contract_version": version}}
            self.assertTrue(subject.schema_errors(versioned, schema), version)
        revoked = {"state": "partial", "withheld": [{"member": "/consents", "reason": "revoked"}]}
        self.assertEqual(subject.schema_errors({**session, "availability": revoked}, schema), [])
        operation = subject.operations()[("GET", "/v1/session")]
        self.assertEqual(operation["x-pigloros-status"], "served")
        frozen = checker.load(checker.BASELINE)
        self.assertIn("/v1/session", frozen["paths"])
        self.assertIn("Session", frozen["components"]["schemas"])

    def test_an_admission_receipt_never_claims_a_commit(self) -> None:
        subject = contract()
        receipt = example("decision-preview-admitted")["response"]["body"]
        schema = {"$ref": "#/components/schemas/AdmissionReceipt"}
        self.assertEqual(subject.schema_errors(receipt, schema), [])
        self.assertTrue(subject.schema_errors({**receipt, "state": "committed"}, schema))
        self.assertTrue(subject.schema_errors({**receipt, "seq": 1}, schema))

    def test_a_preview_names_a_commit_exactly_after_committing(self) -> None:
        subject = contract()
        schema = {"$ref": "#/components/schemas/DecisionPreview"}
        committed = example("decision-preview-committed")["response"]["body"]
        admitted = example("decision-preview-admitted-not-committed")["response"]["body"]
        failed = example("decision-preview-failed")["response"]["body"]
        degraded = example("decision-preview-degraded")["response"]["body"]
        for body in (committed, admitted, failed, degraded):
            self.assertEqual(subject.schema_errors(body, schema), [])
        for state in ("admitted", "failed"):
            self.assertTrue(subject.schema_errors({**committed, "state": state}, schema))
        for state in ("committed", "projected", "complete", "exported", "degraded"):
            self.assertTrue(subject.schema_errors({**admitted, "state": state}, schema))
        code = {"code": "input-deleted"}
        self.assertTrue(subject.schema_errors({**failed, "failure": None}, schema))
        self.assertTrue(subject.schema_errors({**admitted, "failure": code}, schema))
        self.assertTrue(subject.schema_errors({**failed, "failure": {"code": "Deleted"}}, schema))
        for member in ("failure", "uncertainty", "calibration"):
            missing = {key: value for key, value in committed.items() if key != member}
            self.assertTrue(subject.schema_errors(missing, schema), member)
        self.assertEqual(degraded["recommendation"], {"status": "withheld"})
        self.assertEqual(
            checker.pointer(
                DOCUMENT,
                "/components/schemas/DecisionPreview/properties/recommendation/oneOf/3"
                "/properties/status/const",
            ),
            "withheld",
        )
        self.assertEqual(
            committed["calibration"], {"status": "unavailable", "reason": "no-resolved-predictions"}
        )

    def test_a_degraded_resource_never_claims_exact(self) -> None:
        subject = contract()
        for name, schema_name in (
            ("ensemble-complete", "Ensemble"),
            ("replay-degraded", "Replay"),
            ("export-exported", "Export"),
        ):
            body = example(name)["response"]["body"]
            schema = {"$ref": f"#/components/schemas/{schema_name}"}
            degraded = {**body, "state": "degraded"}
            redacted = {**degraded, "replay_claim": "exact-authoritative-with-redacted-views"}
            self.assertEqual(subject.schema_errors(redacted, schema), [])
            self.assertTrue(subject.schema_errors({**degraded, "replay_claim": "exact"}, schema))

    def test_a_replay_without_full_evidence_is_never_verified_exact(self) -> None:
        subject = contract()
        schema = {"$ref": "#/components/schemas/Replay"}
        replay = example("replay-degraded")["response"]["body"]
        self.assertEqual(subject.schema_errors(replay, schema), [])
        for claim in ("structural-only", "unverifiable-artifacts-missing", "incompatible-profile"):
            self.assertTrue(subject.schema_errors({**replay, "replay_claim": claim}, schema))
            weaker = {**replay, "replay_claim": claim, "verification_outcome": "diverged"}
            self.assertEqual(subject.schema_errors(weaker, schema), [])

    def test_a_complete_ensemble_has_only_complete_forks(self) -> None:
        subject = contract()
        schema = {"$ref": "#/components/schemas/Ensemble"}
        incomplete = example("ensemble-incomplete")["response"]["body"]
        self.assertTrue(subject.schema_errors({**incomplete, "state": "complete"}, schema))
        unnamed = copy.deepcopy(incomplete)
        unnamed["forks"][1]["failure"] = None
        self.assertTrue(subject.schema_errors(unnamed, schema))
        forking = copy.deepcopy(incomplete)
        forking["forks"][1]["state"] = "forking"
        self.assertTrue(subject.schema_errors(forking, schema))
        forking["forks"][1]["failure"] = None
        self.assertEqual(subject.schema_errors({**forking, "state": "forking"}, schema), [])

    def test_a_generation_is_one_more_than_the_ended_members(self) -> None:
        names = (
            "fork-read-admitted.json",
            "fork-complete.json",
            "ensemble-failed.json",
            "ensemble-result-measures.json",
        )
        for name, offset in itertools.product(names, (-1, 1)):
            with self.subTest(name=name, offset=offset):
                examples = checker.load_examples()
                dict(examples)[name]["response"]["body"]["generation"] += offset
                with self.assertRaisesRegex(checker.ContractError, f"{name}.*generation"):
                    checker.check_examples(contract(), examples)

    def test_a_running_member_does_not_count_in_a_generation(self) -> None:
        examples = checker.load_examples()
        body = dict(examples)["ensemble-incomplete.json"]["response"]["body"]
        body["state"] = "forking"
        body["forks"][1].update(state="forking", failure=None)
        with self.assertRaisesRegex(checker.ContractError, "1 plus the 1 ended"):
            checker.check_examples(contract(), examples)
        body["generation"] = 2
        checker.check_examples(contract(), examples)

    def test_every_missing_evidence_state_has_an_example(self) -> None:
        answers = {}
        for name, item in checker.load_examples():
            if item["operation_id"] != "getPreviewEvidence":
                continue
            body = item["response"]["body"]
            answers[name.removeprefix("evidence-").removesuffix(".json")] = (
                item["response"]["status"], body.get("code"), body.get("retryable")
            )
        for name, status, code, retryable in (
            ("not-found", 404, "not-found-or-unavailable", False),
            ("unauthorized", 403, "unauthorized", False),
            ("events-unauthorized", 200, None, None),
            ("consent-revoked", 403, "revoked", False),
            ("consent-invalid", 403, "consent-invalid", False),
            ("preview-not-ready", 409, "preview-not-ready", True),
            ("preview-failed", 409, "preview-not-ready", False),
            ("deleted", 410, "deleted", False),
            ("input-erased", 200, None, None),
            ("counterfactual-running", 409, "counterfactual-incomplete", True),
            ("counterfactual-incomplete", 409, "counterfactual-incomplete", False),
            ("partial-forks", 200, None, None),
            ("read-limit", 409, "resource-limit-exceeded", False),
            ("read-timeout", 504, "temporarily-unavailable", True),
            ("calibration-unavailable", 200, None, None),
            ("insufficient-calibration", 200, None, None),
        ):
            with self.subTest(name=name):
                self.assertEqual(answers.get(name), (status, code, retryable))

    def assert_evidence_refused(self, change, message: str) -> None:
        examples = checker.load_examples()
        change(dict(examples)["evidence-partial-forks.json"]["response"]["body"])
        with self.assertRaisesRegex(checker.ContractError, message):
            checker.check_examples(contract(), examples)

    def test_evidence_examples_show_only_the_complete_forks(self) -> None:
        self.assert_evidence_refused(
            lambda body: body["forks"][0].update(fork_ordinal=3), "fork ordinals"
        )
        self.assert_evidence_refused(
            lambda body: body["forks"][1].update(included=True), "exactly the complete"
        )
        self.assert_evidence_refused(
            lambda body: body["knowledge"][0].update(fork_ordinal=1), "not shown"
        )

    def test_evidence_examples_keep_their_order_counts_and_claim(self) -> None:
        self.assert_evidence_refused(
            lambda body: body["reactions"].reverse(), "not ordered"
        )
        self.assert_evidence_refused(
            lambda body: body["reactions"][0].update(inputs_total=2), "last 16"
        )
        self.assert_evidence_refused(
            lambda body: body.update(availability={
                "state": "partial",
                "withheld": [{"member": "/reactions", "reason": "deleted"}],
            }),
            "never claims exact",
        )
        self.assert_evidence_refused(
            lambda body: body["knowledge"].reverse(), "knowledge is not ordered"
        )
        self.assert_evidence_refused(
            lambda body: body["knowledge"][0].update(changes_total=2), "last 8"
        )

    def test_a_degraded_member_counts_in_a_generation(self) -> None:
        for name, ended in (("fork-degraded.json", 1), ("ensemble-degraded.json", 2)):
            with self.subTest(name=name):
                examples = checker.load_examples()
                dict(examples)[name]["response"]["body"]["generation"] = ended
                with self.assertRaisesRegex(checker.ContractError, f"1 plus the {ended} ended"):
                    checker.check_examples(contract(), examples)

    def test_fork_ordinals_are_contiguous_in_examples(self) -> None:
        examples = checker.load_examples()
        for _, item in examples:
            if item["operation_id"] == "getEnsemble":
                item["response"]["body"]["forks"][1]["ordinal"] = 0
        with self.assertRaisesRegex(checker.ContractError, "ordinals"):
            checker.check_examples(contract(), examples)

    def assert_freeze_refused(self, document: dict, message: str) -> None:
        with tempfile.TemporaryDirectory() as directory:
            baseline = Path(directory) / "baseline.json"
            with self.assertRaisesRegex(checker.ContractError, message):
                checker.write_baseline(contract(document=document), baseline)
            self.assertFalse(baseline.exists())

    def test_fork_and_ensemble_freeze_with_their_members(self) -> None:
        checker.check_freeze_members(contract(document=activated(*FORK_FAMILY)))

    def test_the_freeze_requires_the_measure_and_result_members(self) -> None:
        for row in (
            ("EnsembleMeasure", (), ("state_schema_id", "entity_id", "field"), ()),
            ("EnsembleResult", (), ("measures", "measures_outcome"), ()),
        ):
            with self.subTest(schema=row[0]):
                self.assertIn(row, checker.FREEZE_MEMBERS)

    def test_a_freeze_without_a_counterfactual_member_is_refused(self) -> None:
        for name, path, required, optional in checker.FREEZE_MEMBERS:
            for member in required + optional:
                with self.subTest(schema=name, member=member):
                    document = activated(*FORK_FAMILY)
                    node = document_node(document, name, path)
                    del node["properties"][member]
                    self.assert_freeze_refused(document, f"lacks the member {member}")

    def test_an_optional_disclosure_is_refused_at_freeze(self) -> None:
        document = activated("getFork")
        document["components"]["schemas"]["Fork"]["required"].remove("tier")
        self.assert_freeze_refused(document, "Fork lacks the member tier")

    def test_an_ensemble_is_frozen_with_its_result_route(self) -> None:
        document = demoted("getEnsembleResult")
        self.assert_freeze_refused(document, "without getEnsembleResult")

    def test_a_draft_fork_family_does_not_hold_back_a_freeze(self) -> None:
        document = demoted(*FORK_FAMILY)
        del document["components"]["schemas"]["Fork"]["properties"]["tier"]
        checker.check_freeze_members(contract(document=document))

    def test_no_request_carries_a_tier(self) -> None:
        subject = contract()
        for name, schema_name in (
            ("fork-admitted", "CreateForkRequest"),
            ("ensemble-admitted", "CreateEnsembleRequest"),
        ):
            schema = {"$ref": f"#/components/schemas/{schema_name}"}
            body = example(name)["request"]["body"]
            self.assertEqual(subject.schema_errors(body, schema), [])
            self.assertTrue(subject.schema_errors({**body, "tier": "strict"}, schema))

    def assert_control_characters_refused(
        self, name: str, body: dict, holder: dict, member: str
    ) -> None:
        subject = contract()
        schema = {"$ref": f"#/components/schemas/{name}"}
        kept = holder.get(member, "label")
        for character in ("\x1f", "\x7f", "\x80", "\x9f"):
            with self.subTest(schema=name, member=member, character=character):
                holder[member] = f"a{character}b"
                self.assertTrue(subject.schema_errors(body, schema))
        holder[member] = kept
        self.assertEqual(subject.schema_errors(body, schema), [])

    def test_no_fork_or_ensemble_label_holds_a_control_character(self) -> None:
        fork = example("fork-admitted")["request"]["body"]
        ensemble = example("ensemble-admitted")["request"]["body"]
        read = example("fork-complete")["response"]["body"]
        for name, body, holder, member in (
            ("CreateForkRequest", fork, fork, "label"),
            ("CreateForkRequest", fork, fork["interventions"][0], "rationale"),
            ("CreateEnsembleRequest", ensemble, ensemble["conditions"][0], "label"),
            ("Fork", read, read, "label"),
        ):
            self.assert_control_characters_refused(name, body, holder, member)

    def test_only_a_first_replicate_is_the_control_check(self) -> None:
        subject = contract()
        schema = {"$ref": "#/components/schemas/Ensemble"}
        body = example("ensemble-complete")["response"]["body"]
        body["forks"][0]["control_check"] = True
        self.assertEqual(subject.schema_errors(body, schema), [])
        body["forks"][0]["replicate_index"] = 1
        self.assertTrue(subject.schema_errors(body, schema))

    def result_errors(self, body: dict) -> list[str]:
        return contract().schema_errors(body, {"$ref": "#/components/schemas/EnsembleResult"})

    def test_a_condition_short_of_members_reports_no_statistics(self) -> None:
        body = example("ensemble-result-measures")["response"]["body"]
        measured = body["conditions"][1]["measures"][0]
        measured["status"] = "insufficient-members"
        self.assertTrue(self.result_errors(body))
        measured.update(distributions=[], paired_differences=[])
        self.assertEqual(self.result_errors(body), [])

    def test_an_empty_partition_has_no_statistics(self) -> None:
        body = example("ensemble-result-measures")["response"]["body"]
        block = body["conditions"][0]["measures"][0]["distributions"][0]
        block["count"] = 0
        self.assertTrue(self.result_errors(body))
        block.update(min=None, max=None, sum=None, quantiles=None)
        self.assertEqual(self.result_errors(body), [])

    def test_only_a_complete_member_has_measures(self) -> None:
        body = example("ensemble-result-measures")["response"]["body"]
        body["members"][1].update(state="failed",
                                  failure={"code": "counterfactual-incomplete", "retryable": False})
        self.assertTrue(self.result_errors(body))
        body["members"][1]["measures"] = []
        self.assertEqual(self.result_errors(body), [])

    def test_failed_measures_report_no_values(self) -> None:
        body = example("ensemble-result-measures")["response"]["body"]
        body["measures_outcome"] = {"state": "failed", "code": "input-deleted", "retryable": False}
        self.assertTrue(self.result_errors(body))
        for item in body["conditions"] + body["members"]:
            item["measures"] = []
        self.assertEqual(self.result_errors(body), [])

    def test_measures_are_absent_only_when_withheld(self) -> None:
        body = example("ensemble-result-withheld")["response"]["body"]
        self.assertEqual(self.result_errors(body), [])
        body["availability"] = {"state": "available", "withheld": []}
        self.assertTrue(self.result_errors(body))

    def test_a_measured_quantity_names_its_entity(self) -> None:
        body = example("ensemble-result-measures")["response"]["body"]
        del body["measures"][0]["entity_id"]
        self.assertTrue(self.result_errors(body))

    def test_a_sum_of_sixteen_maximal_values_is_a_safe_integer(self) -> None:
        schema = DOCUMENT["components"]["schemas"]["EnsembleDistribution"]["properties"]
        self.assertEqual(schema["min"]["minimum"], -schema["max"]["maximum"])
        self.assertLessEqual(16 * schema["max"]["maximum"], schema["sum"]["maximum"])
        self.assertLessEqual(schema["sum"]["maximum"], checker.MAX_SAFE_INTEGER)

    def assert_example_refused(self, name: str, changed: dict, message: str) -> None:
        examples = [
            (file_name, changed if item["name"] == name else item)
            for file_name, item in checker.load_examples()
        ]
        with self.assertRaisesRegex(checker.ContractError, message):
            checker.check_examples(contract(), examples)

    def test_a_removed_name_refuses_its_example(self) -> None:
        for name, path, member in (
            ("fork-complete", [], "suffix_digest"),
            ("ensemble-complete", ["forks", 0], "suffix_digest"),
            ("ensemble-result", ["members", 0], "result_digest"),
            ("fork-admitted", ["bound_inputs"], "fork_plan"),
            ("ensemble-admitted", ["bound_inputs"], "ensemble_plan"),
        ):
            with self.subTest(name=name):
                changed = example(name)
                holder = changed["response"]["body"]
                for step in path:
                    holder = holder[step]
                holder[member] = "0" * 64
                self.assert_example_refused(name, changed, f"{member} is not served")

    def test_an_example_measure_is_inside_the_server_invariant(self) -> None:
        name = "ensemble-measures-admitted"
        changed = example(name)
        changed["request"]["body"]["measures"][0]["field"] = "orient_w"
        self.assert_example_refused(name, changed, "outside the server invariant")
        name = "ensemble-result-measures"
        changed = example(name)
        changed["response"]["body"]["measures"][0]["conversion"] = "measure-micro-v2"
        self.assert_example_refused(name, changed, "outside the server invariant")

    def test_an_example_result_integer_is_json_safe(self) -> None:
        self.assertEqual(checker.unsafe_integers({"a": [checker.MAX_SAFE_INTEGER, True]}), [])
        self.assertEqual(len(checker.unsafe_integers({"a": [-checker.MAX_SAFE_INTEGER - 1]})), 1)

    def test_an_unsafe_result_integer_refuses_its_example(self) -> None:
        name = "ensemble-result-measures"
        changed = example(name)
        measured = changed["response"]["body"]["conditions"][0]["measures"][0]
        measured["distributions"][0]["sum"] = checker.MAX_SAFE_INTEGER + 1
        self.assert_example_refused(name, changed, "is not a JSON-safe integer")

    def test_a_paired_block_counts_its_excluded_pairs(self) -> None:
        body = example("ensemble-result-measures")["response"]["body"]
        del body["conditions"][1]["measures"][0]["paired_differences"][0]["excluded"]
        self.assertTrue(self.result_errors(body))

    def test_people_withheld_follows_people_after_cut(self) -> None:
        body = example("ensemble-result")["response"]["body"]
        body["people_after_cut"] = "held-fixed"
        self.assertTrue(self.result_errors(body))
        body["people_withheld"] = {"count": 1, "from_tick": 4}
        self.assertEqual(self.result_errors(body), [])
        body["people_after_cut"] = "absent"
        self.assertTrue(self.result_errors(body))

    def test_a_result_member_state_matches_its_failure(self) -> None:
        failure = {"code": "counterfactual-incomplete", "retryable": False}
        stopped = {"state": "incomplete", "failure": failure}
        for change in ({"failure": failure}, {**stopped, "failure": None}):
            with self.subTest(change=change):
                body = example("ensemble-result")["response"]["body"]
                body["members"][0].update(change)
                self.assertTrue(self.result_errors(body))
        body = example("ensemble-result")["response"]["body"]
        body["members"][0].update(stopped)
        self.assertEqual(self.result_errors(body), [])

    def test_a_first_non_hit_may_have_no_section(self) -> None:
        body = example("ensemble-result")["response"]["body"]
        body["control_check"] = {
            "through_tick": 4,
            "outcomes": [],
            "first_non_hit": {"slot": "slot", "section": None},
            "tainted_residents": 0,
        }
        self.assertEqual(self.result_errors(body), [])

    def test_an_exported_export_names_its_repro_manifest(self) -> None:
        subject = contract()
        schema = {"$ref": "#/components/schemas/Export"}
        exported = example("export-exported")["response"]["body"]
        self.assertEqual(subject.schema_errors(exported, schema), [])
        self.assertTrue(subject.schema_errors({**exported, "repro_manifest": None}, schema))
        admitted = {**exported, "state": "admitted", "repro_manifest": None}
        self.assertEqual(subject.schema_errors(admitted, schema), [])

    def test_an_export_member_without_evidence_has_no_digest_or_size(self) -> None:
        subject = contract()
        schema = {"$ref": "#/components/schemas/Export"}
        degraded = example("export-degraded")["response"]["body"]
        self.assertEqual(subject.schema_errors(degraded, schema), [])
        missing = degraded["members"][1]
        self.assertEqual((missing["state"], missing["digest"], missing["byte_size"]),
                         ("evidence-missing", None, None))
        for member, change in (
            (1, {"digest": "1" * 64, "byte_size": None}),
            (1, {"digest": None, "byte_size": 8}),
            (0, {"digest": None, "byte_size": None}),
            (0, {"digest": "1" * 64, "byte_size": None}),
            (2, {"byte_size": 8388609}),
        ):
            forged = copy.deepcopy(degraded)
            forged["members"][member].update(change)
            self.assertTrue(subject.schema_errors(forged, schema), (member, change))

    def test_a_cbor_success_body_is_only_a_byte_string_on_a_200(self) -> None:
        member = "/v1/me/exports/{export_id}/members/{member_index}"
        document = copy.deepcopy(DOCUMENT)
        responses = document["paths"][member]["get"]["responses"]
        self.assertEqual(responses["200"]["content"]["application/cbor"]["schema"],
                         checker.CBOR_SCHEMA)
        checker.check_description(contract(document=document))
        widened = copy.deepcopy(document)
        widened["paths"][member]["get"]["responses"]["200"]["content"][
            "application/cbor"]["schema"] = {"type": "object"}
        with self.assertRaisesRegex(checker.ContractError, "a CBOR body is a 200 byte string"):
            checker.check_description(contract(document=widened))
        failing = copy.deepcopy(document)
        failing["paths"][member]["get"]["responses"]["404"]["content"] = responses["200"]["content"]
        with self.assertRaisesRegex(checker.ContractError, "a CBOR body is a 200 byte string"):
            checker.check_description(contract(document=failing))
        created = copy.deepcopy(document)
        created["paths"]["/v1/me/exports"]["post"]["responses"]["202"]["content"][
            "application/cbor"] = {"schema": checker.CBOR_SCHEMA}
        with self.assertRaisesRegex(checker.ContractError, "a CBOR body is a 200 byte string"):
            checker.check_description(contract(document=created))

    def test_a_cbor_example_states_its_bytes_as_lower_case_hex(self) -> None:
        operations = checker.operations_by_id(contract())
        golden = example("export-member-bytes")
        checker.check_example(contract(), operations, "member", golden)
        self.assertEqual(golden["response"]["status"], 200)
        for change, message in (
            ({"body_hex": "8364"[:3]}, "lower-case hex"),
            ({"body_hex": ""}, "lower-case hex"),
            ({"body_hex": "AB"}, "lower-case hex"),
            ({"body_hex": 7}, "states body_hex and no body"),
            ({"body": {"x": 1}}, "states body_hex and no body"),
            ({"body_hex": "00" * (8388608 + 1)}, "exceeds export_member_bytes"),
        ):
            forged = copy.deepcopy(golden)
            forged["response"].update(change)
            with self.assertRaisesRegex(checker.ContractError, message):
                checker.check_example(contract(), operations, "forged", forged)
        limit = "00" * 8388608
        forged = copy.deepcopy(golden)
        forged["response"]["body_hex"] = limit
        checker.check_example(contract(), operations, "limit", forged)
        json_body = copy.deepcopy(golden)
        del json_body["response"]["body_hex"]
        json_body["response"]["body"] = {"x": 1}
        with self.assertRaisesRegex(checker.ContractError, "does not answer application/json"):
            checker.check_example(contract(), operations, "json", json_body)
        hex_on_json = copy.deepcopy(example("export-admitted"))
        hex_on_json["response"]["body_hex"] = "00"
        with self.assertRaisesRegex(checker.ContractError, "does not answer application/cbor"):
            checker.check_example(contract(), operations, "hex", hex_on_json)
        failure = copy.deepcopy(example("export-member-deleted"))
        failure["response"]["body_hex"] = "00"
        with self.assertRaisesRegex(checker.ContractError, "does not answer application/cbor"):
            checker.check_example(contract(), operations, "failure", failure)

    def test_a_frozen_cbor_response_stays_a_byte_string(self) -> None:
        member = "/v1/me/exports/{export_id}/members/{member_index}"
        baseline = checker.load(checker.BASELINE)
        frozen = baseline["paths"][member]["get"]["responses"]["200"]["content"]
        self.assertEqual(frozen["application/cbor"]["schema"], checker.CBOR_SCHEMA)
        self.assertTrue(any(name == "export-member-bytes.json"
                            for name, _ in checker.load_examples(checker.FROZEN_EXAMPLES)))
        document = copy.deepcopy(DOCUMENT)
        responses = document["paths"][member]["get"]["responses"]
        responses["200"]["content"] = {"application/json": {"schema": {"type": "object"}}}
        with self.assertRaises(checker.ContractError):
            checker.check_compatibility(contract(document=document))

    def test_an_identifier_is_ascii_so_its_length_is_its_byte_length(self) -> None:
        subject = contract()
        schema = {"$ref": "urn:pigloros:gateway:v1:schema:domain-key"}
        self.assertEqual(subject.schema_errors("cafe", schema), [])
        self.assertTrue(subject.schema_errors("café", schema))
        enforced = DOCUMENT["x-pigloros-limits"]["label_bytes"]["enforced_by"]
        self.assertEqual(enforced, {"runtime": {"code": "invalid-request", "status": 400}})

    def test_draft_values_are_bounded_integers(self) -> None:
        document = drafted_evidence()
        reactions = document["components"]["schemas"]["PreviewEvidence"]["properties"]["reactions"]
        del reactions["items"]["properties"]["seq"]["maximum"]
        with self.assertRaisesRegex(checker.ContractError, "unbounded integer"):
            checker.check_description(contract(document=document))
        document = drafted_replay()
        replay = document["paths"]["/v1/replays/{replay_id}"]["get"]
        replay["parameters"].append(
            {
                "name": "synthetic_seq",
                "in": "query",
                "required": False,
                "schema": {"type": "integer", "minimum": 0},
            }
        )
        with self.assertRaisesRegex(checker.ContractError, "unbounded integer"):
            checker.check_description(contract(document=document))
        document = drafted_evidence()
        reactions = document["components"]["schemas"]["PreviewEvidence"]["properties"]["reactions"]
        reactions["items"]["properties"]["seq"]["type"] = "number"
        with self.assertRaisesRegex(checker.ContractError, "JSON number"):
            checker.check_description(contract(document=document))
        subject = contract()
        body = example("preference-create")["request"]["body"]
        schema = {"$ref": "#/components/schemas/CreatePreferenceRequest"}
        self.assertEqual(subject.schema_errors(body, schema), [])
        fractional = {
            "schema_version": 1,
            "weights": [{"dimension": "nature", "weight_micro": 0.5}],
        }
        self.assertTrue(subject.schema_errors(fractional, schema))
        operation = DOCUMENT["paths"][
            "/v1/preferences/{preference_id}/revisions/{revision}"
        ]["get"]
        path = {"preference_id": checker.SAMPLE_ULID, "revision": 2**53}
        self.assertTrue(checker.parameter_errors(operation, subject, "path", path))
        self.assertEqual(
            checker.parameter_errors(operation, subject, "path", {**path, "revision": 1}), []
        )

    def test_a_draft_creation_answers_a_closed_or_enveloped_body(self) -> None:
        document = drafted_replay()
        document["paths"][REPLAYS]["post"]["responses"]["201"] = {
            "description": "A synthetic creation answer: no Draft operation answers 201.",
            "content": {
                "application/json": {
                    "schema": {"$ref": "#/components/schemas/ActionRequest"}
                }
            },
        }
        with self.assertRaisesRegex(checker.ContractError, "closed or enveloped"):
            checker.check_description(contract(document=document))

    def test_path_parameters_of_an_example_are_validated(self) -> None:
        subject = contract()
        operation = self.operation(subject, "GET", "/v1/timelines/x/events")
        path = {"timeline_id": checker.SAMPLE_ULID}
        self.assertEqual(checker.parameter_errors(operation, subject, "path", path), [])
        self.assertTrue(checker.parameter_errors(operation, subject, "path", {}))
        self.assertTrue(
            checker.parameter_errors(operation, subject, "path", {**path, "revision": 1})
        )

    def test_an_unrouted_request_answers_by_its_api_major(self) -> None:
        cases = checker.load(UNROUTED_PATHS)["cases"]
        self.assertEqual(
            {case["code"] for case in cases}, {"unsupported-version", "not-found-or-unavailable"}
        )
        for case in cases:
            self.assertEqual(
                checker.unrouted_problem(case["path"]), (case["code"], case["status"]), case
            )

    def test_an_unrouted_example_must_answer_its_negotiation_problem(self) -> None:
        subject = contract()
        operations = checker.operations_by_id(subject)
        major = example("unsupported-version-api-major")
        checker.check_example(subject, operations, "major", major)
        as_not_found = copy.deepcopy(major)
        as_not_found["response"]["status"] = 404
        as_not_found["response"]["body"].update(
            status=404,
            code="not-found-or-unavailable",
            type=checker.PROBLEM_TYPE_PREFIX + "not-found-or-unavailable",
            title="Not found or unavailable",
        )
        with self.assertRaisesRegex(checker.ContractError, "answers 400 unsupported-version"):
            checker.check_example(subject, operations, "major", as_not_found)
        templated = copy.deepcopy(major)
        templated["response"]["body"]["instance"] = "/v1/timelines"
        with self.assertRaisesRegex(checker.ContractError, "is not the route"):
            checker.check_example(subject, operations, "major", templated)
        routed = copy.deepcopy(major)
        routed["request"]["target"] = "/v1/session"
        with self.assertRaisesRegex(checker.ContractError, "is routed"):
            checker.check_example(subject, operations, "routed", routed)
        valid = {**major, "request_valid": True}
        with self.assertRaisesRegex(checker.ContractError, "never valid"):
            checker.check_example(subject, operations, "valid", valid)
        unnamed = copy.deepcopy(major)
        del unnamed["request"]["method"]
        with self.assertRaisesRegex(checker.ContractError, "names its method and query-free"):
            checker.check_example(subject, operations, "unnamed", unnamed)

    def test_a_served_exchange_under_another_major_is_an_unsupported_version(self) -> None:
        subject = contract()
        operation = self.operation(subject, "POST", "/v1/timelines")
        body = problem(400, "unsupported-version", "/v2/timelines")
        self.assertEqual(subject.problem_errors(400, body, TIMELINES, "/v2/timelines"), [])
        self.assertTrue(
            subject.response_errors(operation, 400, body, TIMELINES, "/v1/timelines/x")
        )

    def test_the_checked_in_contract_is_compatible_with_its_frozen_baseline(self) -> None:
        self.assertGreater(checker.check_compatibility(contract()), 0)
        baseline = checker.load(checker.BASELINE)
        self.assertEqual(baseline["window"]["supported_through"], "Wave 10")
        frozen = {name for name, _ in checker.load_examples(checker.FROZEN_EXAMPLES)}
        self.assertIn("unsupported-version-api-major.json", frozen)
        self.assertIn("compatible-unknown-optional-member-ignored.json", frozen)

    def assert_breaking(self, document: dict, message: str) -> None:
        with self.assertRaisesRegex(checker.ContractError, message):
            checker.check_compatibility(contract(document=document))

    def assert_compatible(self, document: dict) -> None:
        self.assertGreater(checker.check_compatibility(contract(document=document)), 0)

    def test_an_added_optional_member_stays_in_v1(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        schemas = document["components"]["schemas"]
        schemas["EventView"]["properties"]["fork_generation"] = {"type": "integer", "minimum": 0}
        schemas["CreateTimelineRequest"]["properties"]["label"] = {"type": "string"}
        self.assert_compatible(document)

    def test_an_added_required_member_is_breaking(self) -> None:
        for name in ("EventView", "CreateTimelineRequest"):
            document = copy.deepcopy(DOCUMENT)
            schema = document["components"]["schemas"][name]
            schema["properties"]["label"] = {"type": "string"}
            schema["required"].append("label")
            self.assert_breaking(document, "added member label is required")

    def test_a_removed_member_is_breaking(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        created = document["components"]["schemas"]["TimelineCreated"]
        del created["properties"]["head"]
        created["required"].remove("head")
        self.assert_breaking(document, "frozen member head was removed")
        document = copy.deepcopy(DOCUMENT)
        del document["components"]["schemas"]["SignalRequest"]["properties"]["subject"]
        self.assert_breaking(document, "frozen member subject was removed")

    def test_requiredness_changes_by_direction(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        document["components"]["schemas"]["SignalRequest"]["required"].append("subject")
        self.assert_breaking(document, "request member subject became required")
        document = copy.deepcopy(DOCUMENT)
        document["components"]["schemas"]["TimelineCreated"]["required"].remove("head")
        self.assert_breaking(document, "response member head is no longer guaranteed")
        document = copy.deepcopy(DOCUMENT)
        document["components"]["schemas"]["SignalRequest"]["required"].remove("value")
        self.assert_compatible(document)

    def test_values_may_widen_only_in_requests(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        dimension = document["components"]["schemas"]["SignalRequest"]["properties"]["dimension"]
        dimension["enum"].remove("economy")
        self.assert_breaking(document, "request enumeration was narrowed")
        document = copy.deepcopy(DOCUMENT)
        dimension = document["components"]["schemas"]["SignalRequest"]["properties"]["dimension"]
        dimension["enum"].append("mobility")
        self.assert_compatible(document)
        document = copy.deepcopy(DOCUMENT)
        event_type = document["components"]["schemas"]["ActionRequest"]["properties"]["event_type"]
        del event_type["const"]
        event_type["enum"] = ["world.action.v1", "world.action.v2"]
        self.assert_breaking(document, "unknown-required-schema-event-type.json: request validity")
        document = copy.deepcopy(DOCUMENT)
        document["components"]["schemas"]["HealthOk"]["properties"]["ok"] = {"type": "boolean"}
        self.assert_breaking(document, "response enumeration was widened")
        document = copy.deepcopy(DOCUMENT)
        seq = document["components"]["schemas"]["EventView"]["properties"]["seq"]
        seq["type"] = ["integer", "null"]
        self.assert_breaking(document, "response type was widened")
        document = copy.deepcopy(DOCUMENT)
        name = document["components"]["schemas"]["CreateTimelineRequest"]["properties"]["name"]
        name["type"] = "integer"
        self.assert_breaking(document, "request type was narrowed")

    def test_bounds_may_loosen_only_in_requests(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        document["components"]["schemas"]["IdempotencyKey"]["maxLength"] = 64
        self.assert_breaking(document, "request bound maxLength was tightened")
        document = copy.deepcopy(DOCUMENT)
        document["components"]["schemas"]["EventPage"]["properties"]["events"]["maxItems"] = 200
        self.assert_breaking(document, "response bound maxItems was loosened")
        document = copy.deepcopy(DOCUMENT)
        del document["components"]["schemas"]["TimelineCreated"]["properties"]["head"]["minimum"]
        self.assert_breaking(document, "response bound minimum was loosened")
        document = copy.deepcopy(DOCUMENT)
        document["components"]["schemas"]["CreateTimelineRequest"]["properties"]["name"][
            "maxLength"
        ] = 64
        self.assert_breaking(document, "request bound maxLength was tightened")
        document = copy.deepcopy(DOCUMENT)
        listing = document["paths"][EVENTS]["get"]["parameters"]
        listing[1]["schema"]["minimum"] = -1
        self.assert_compatible(document)
        document = copy.deepcopy(DOCUMENT)
        document["paths"][EVENTS]["get"]["parameters"][2]["schema"]["maximum"] = 200
        self.assert_breaking(document, "malformed-page-limit.json: request validity")

    def test_unknown_member_handling_and_identity_are_frozen(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        document["components"]["schemas"]["CreateTimelineRequest"]["additionalProperties"] = False
        self.assert_breaking(document, "handling of unknown members changed")
        document = copy.deepcopy(DOCUMENT)
        del document["components"]["schemas"]["EventView"]["additionalProperties"]
        self.assert_breaking(document, "handling of unknown members changed")
        document = copy.deepcopy(DOCUMENT)
        document["components"]["schemas"]["Ulid"]["pattern"] = "^[0-9A-Z]{26}$"
        self.assert_breaking(document, "pattern of a frozen schema changed")
        document = copy.deepcopy(DOCUMENT)
        page = document["components"]["schemas"]["EventPage"]["properties"]["events"]
        page["items"] = {"$ref": "urn:pigloros:gateway:v1:schema:ulid"}
        self.assert_breaking(document, "schema:event became urn:pigloros:gateway:v1:schema:ulid")
        document = copy.deepcopy(DOCUMENT)
        page = document["components"]["schemas"]["EventPage"]["properties"]["events"]
        page["items"] = copy.deepcopy(document["components"]["schemas"]["EventView"])
        self.assert_breaking(document, "inlined or added")
        document = copy.deepcopy(DOCUMENT)
        cursor = document["components"]["schemas"]["EventPage"]["properties"]["next_cursor"]
        cursor["oneOf"].append({"type": "integer"})
        self.assert_breaking(document, "oneOf of a frozen schema changed shape")

    def test_a_frozen_operation_keeps_its_interface(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        del document["paths"]["/v1/bridges/owntracks"]
        self.assert_breaking(document, "frozen operation was removed")
        document = copy.deepcopy(DOCUMENT)
        document["paths"][TIMELINES]["post"]["x-pigloros-status"] = "draft"
        self.assert_breaking(document, "no longer served")
        document = copy.deepcopy(DOCUMENT)
        document["paths"][TIMELINES]["post"]["operationId"] = "makeTimeline"
        self.assert_breaking(document, "operationId of a frozen operation changed")
        document = copy.deepcopy(DOCUMENT)
        document["paths"]["/health"]["get"]["x-pigloros-listeners"] = ["loopback"]
        self.assert_breaking(document, "frozen listener")
        document = copy.deepcopy(DOCUMENT)
        document["paths"][TIMELINES]["post"]["security"] = [{"ownTracksBasic": []}]
        self.assert_breaking(document, "security requirement")
        document = copy.deepcopy(DOCUMENT)
        del document["paths"][TIMELINES]["post"]["responses"]["429"]
        self.assert_breaking(document, "frozen response 429 was removed")
        document = copy.deepcopy(DOCUMENT)
        content = document["paths"][TIMELINES]["post"]["responses"]["201"]["content"]
        content["application/problem+json"] = content.pop("application/json")
        self.assert_breaking(document, "media type application/json was removed")

    def test_a_frozen_operation_keeps_its_parameters_and_body(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        document["paths"][EVENTS]["get"]["parameters"][2]["required"] = True
        self.assert_breaking(document, "optional parameter became required")
        document = copy.deepcopy(DOCUMENT)
        del document["paths"][EVENTS]["get"]["parameters"][3]
        self.assert_breaking(document, "frozen parameter was removed")
        document = copy.deepcopy(DOCUMENT)
        document["paths"][EVENTS]["get"]["parameters"].append(
            {"name": "fork", "in": "query", "required": True, "schema": {"type": "string"}}
        )
        self.assert_breaking(document, "query parameter fork: a new required one")
        document = copy.deepcopy(DOCUMENT)
        document["paths"][EVENTS]["get"]["parameters"].append(
            {"name": "fork", "in": "query", "required": False, "schema": {"type": "string"}}
        )
        self.assert_compatible(document)
        document = copy.deepcopy(DOCUMENT)
        del document["paths"][TIMELINES]["post"]["requestBody"]
        self.assert_breaking(document, "frozen request body was removed")
        document = copy.deepcopy(DOCUMENT)
        document["paths"]["/health"]["get"]["requestBody"] = {
            "required": True,
            "content": {"application/json": {"schema": {"type": "object"}}},
        }
        self.assert_breaking(document, "new required request body")

    def test_the_frozen_problem_registry_and_window_are_kept(self) -> None:
        registry = copy.deepcopy(REGISTRY)
        registry["problem_types"][1]["title"] = "Version unsupported"
        with self.assertRaisesRegex(checker.ContractError, "removed or renamed"):
            checker.check_compatibility(contract(registry=registry))
        registry = copy.deepcopy(REGISTRY)
        registry["problem_types"][0]["statuses"].remove(405)
        with self.assertRaisesRegex(checker.ContractError, "frozen status"):
            checker.check_compatibility(contract(registry=registry))
        baseline = checker.load(checker.BASELINE)
        baseline["window"] = {**baseline["window"], "supported_through": "Wave 9"}
        with self.assertRaisesRegex(checker.ContractError, "does not declare the window"):
            checker.check_compatibility(contract(), baseline=baseline)

    def with_the_frozen_export_request(self, fresh: dict) -> dict:
        """`fresh`, a new freeze, with what `createExport` widened put back to its frozen form.

        Since it was frozen, `createExport` takes one class more: `include` may also name
        `ensemble`, and so holds one item more. Its two byte limits were also raised. It must
        differ in exactly that.
        """
        narrowed = copy.deepcopy(fresh)
        include = document_node(narrowed, *WIDENED_REQUEST)
        frozen = document_node(checker.load(checker.BASELINE), *WIDENED_REQUEST)
        self.assertEqual(frozen["maxItems"], 2)
        self.assertEqual(frozen["items"]["enum"], ["events", "revisions"])
        widened = copy.deepcopy(frozen)
        widened["maxItems"] = 3
        widened["items"]["enum"].append("ensemble")
        self.assertEqual(
            without_nonsemantic_contract_metadata(include),
            without_nonsemantic_contract_metadata(widened),
        )
        include.clear()
        include.update(copy.deepcopy(frozen))
        frozen_limits = checker.load(checker.BASELINE)["x-pigloros-limits"]
        for name, (before, after) in RAISED_LIMITS.items():
            limit = narrowed["x-pigloros-limits"][name]
            self.assertEqual(frozen_limits[name]["value"], before)
            self.assertEqual((limit["value"], limit["direction"]), (after, "request"))
            limit["value"] = before
        return narrowed

    def test_only_the_known_request_widening_is_put_back(self) -> None:
        fresh = checker.freeze(contract(), None)
        baseline = without_nonsemantic_contract_metadata(checker.load(checker.BASELINE))
        self.assertNotEqual(without_nonsemantic_contract_metadata(fresh), baseline)
        for edit in (
            lambda include: include.update(maxItems=4),
            lambda include: include.update(maxItems=2),
            lambda include: include.update(minItems=0),
            lambda include: include.pop("uniqueItems"),
            lambda include: include["items"]["enum"].append("trace"),
            lambda include: include["items"]["enum"].remove("events"),
            lambda include: include["items"]["enum"].remove("ensemble"),
            lambda include: include["items"]["enum"].reverse(),
        ):
            changed = copy.deepcopy(fresh)
            edit(document_node(changed, *WIDENED_REQUEST))
            with self.assertRaises(AssertionError):
                self.with_the_frozen_export_request(changed)
        for name in RAISED_LIMITS:
            changed = copy.deepcopy(fresh)
            changed["x-pigloros-limits"][name]["value"] += 1
            with self.assertRaises(AssertionError):
                self.with_the_frozen_export_request(changed)
        changed = copy.deepcopy(fresh)
        request = document_node(changed, "CreateExportRequest", ("properties",))
        request["external_copy_acknowledged"]["const"] = False
        self.assertNotEqual(
            without_nonsemantic_contract_metadata(
                self.with_the_frozen_export_request(changed)
            ),
            baseline,
        )

    def test_fresh_freeze_matches_without_nonsemantic_contract_metadata(self) -> None:
        fresh = self.with_the_frozen_export_request(checker.freeze(contract(), None))
        baseline = checker.load(checker.BASELINE)
        self.assertEqual(
            without_nonsemantic_contract_metadata(fresh),
            without_nonsemantic_contract_metadata(baseline),
        )
        self.assertEqual(
            without_nonsemantic_contract_metadata(
                {
                    "properties": {"description": {"type": "string"}},
                    "description": "text",
                    "title": "t",
                }
            ),
            {"properties": {"description": {"type": "string"}}},
        )
        self.assertNotEqual(
            without_nonsemantic_contract_metadata({"type": "string"}),
            without_nonsemantic_contract_metadata({"type": "integer"}),
        )
        self.assertNotEqual(
            without_nonsemantic_contract_metadata({"const": {"description": "a"}}),
            without_nonsemantic_contract_metadata({"const": {"description": "b"}}),
        )

    def test_a_new_problem_code_stays_in_v1_and_freezes(self) -> None:
        document, registry = with_problem_code("quota-exhausted")
        current = contract(document=document, registry=registry)
        checker.check_registry(current)
        self.assertGreater(checker.check_compatibility(current), 0)
        baseline = checker.load(checker.BASELINE)
        frozen = checker.freeze(current, baseline)
        self.assertEqual(frozen["problem_types"][-1]["code"], "quota-exhausted")
        codes = frozen["components"]["schemas"]["Problem"]["properties"]["code"]["enum"]
        self.assertEqual(codes, PROBLEM_CODES + ["quota-exhausted"])
        checker.check_appended(baseline, frozen)
        self.assertGreater(checker.check_compatibility(current, baseline=frozen), 0)
        self.assertEqual(checker.freeze(current, frozen), frozen)
        fresh = self.with_the_frozen_export_request(checker.freeze(current, None))
        self.assertEqual(
            without_nonsemantic_contract_metadata(fresh),
            without_nonsemantic_contract_metadata(frozen),
        )
        with self.assertRaisesRegex(checker.ContractError, "quota-exhausted was removed"):
            checker.check_compatibility(contract(), baseline=frozen)

    def test_a_frozen_problem_code_is_never_removed_or_changed(self) -> None:
        for change in ("remove", "rename", "drop-enum"):
            document = copy.deepcopy(DOCUMENT)
            registry = copy.deepcopy(REGISTRY)
            code = document["components"]["schemas"]["Problem"]["properties"]["code"]
            if change == "drop-enum":
                code["type"] = "string"
                del code["enum"]
            else:
                code["enum"].remove("revoked")
            if change == "rename":
                code["enum"].append("withdrawn")
            with self.assertRaisesRegex(checker.ContractError, "frozen problem code was removed"):
                checker.check_compatibility(contract(document=document, registry=registry))
        document, registry = with_problem_code("revoked-v2")
        registry["problem_types"] = [
            entry for entry in registry["problem_types"] if entry["code"] != "revoked"
        ]
        document["components"]["schemas"]["Problem"]["properties"]["code"]["enum"].remove("revoked")
        with self.assertRaisesRegex(checker.ContractError, "revoked was removed or renamed"):
            checker.check_compatibility(contract(document=document, registry=registry))

    def test_a_new_problem_code_is_appended_never_inserted_or_reordered(self) -> None:
        def inserted(codes: list) -> None:
            codes.insert(3, codes.pop())

        def reordered(codes: list) -> None:
            codes[0], codes[1] = codes[1], codes[0]

        for move in (inserted, reordered):
            document, registry = with_problem_code("quota-exhausted")
            move(document["components"]["schemas"]["Problem"]["properties"]["code"]["enum"])
            with self.assertRaisesRegex(checker.ContractError, "code was removed or moved"):
                checker.check_compatibility(contract(document=document, registry=registry))
            move(registry["problem_types"])
            current = contract(document=document, registry=registry)
            checker.check_registry(current)
            with self.assertRaisesRegex(checker.ContractError, "problem type was moved"):
                checker.check_compatibility(current)

    def test_only_the_problem_code_enumeration_may_widen_in_a_response(self) -> None:
        document, registry = with_problem_code("quota-exhausted")
        code = document["components"]["schemas"]["Problem"]["properties"]["code"]
        code["pattern"] = "^[a-z-]+$"
        with self.assertRaisesRegex(checker.ContractError, "pattern of a frozen schema changed"):
            checker.check_compatibility(contract(document=document, registry=registry))
        document = copy.deepcopy(DOCUMENT)
        schema_id = document["components"]["schemas"]["Problem"]["properties"]["schema_id"]
        schema_id["enum"] = [schema_id.pop("const"), "urn:pigloros:gateway:v1:schema:other"]
        self.assert_breaking(document, "schema_id: a response enumeration was widened")
        document = copy.deepcopy(DOCUMENT)
        document["components"]["schemas"]["HealthOk"]["properties"]["ok"] = {"type": "boolean"}
        self.assert_breaking(document, "response enumeration was widened")

    def test_old_supported_fixtures_stay_executable(self) -> None:
        frozen = checker.load_examples(checker.FROZEN_EXAMPLES)
        broken = copy.deepcopy(frozen)
        for _, item in broken:
            if item["operation_id"] == "createTimeline" and item["request_valid"]:
                item["response"]["body"]["head"] = -1
        with self.assertRaisesRegex(checker.ContractError, "response invalid"):
            checker.check_compatibility(contract(), frozen=broken)
        unserved = {**example("replay-degraded"), "operation_id": "describeReplay"}
        drafted = frozen + [("draft.json", unserved)]
        with self.assertRaisesRegex(checker.ContractError, "no served operation"):
            checker.check_compatibility(contract(), frozen=drafted)
        with self.assertRaisesRegex(checker.ContractError, "no frozen compatibility examples"):
            checker.check_compatibility(contract(), frozen=[])

    def test_a_promoted_operation_must_be_frozen_and_freezing_only_appends(self) -> None:
        promoted = contract()
        current = checker.load(checker.BASELINE)
        baseline = copy.deepcopy(current)
        del baseline["paths"]["/v1/replays/{replay_id}"]
        del baseline["components"]["schemas"]["Replay"]
        with self.assertRaisesRegex(
            checker.ContractError,
            "GET /v1/replays/{replay_id}: a served operation is not frozen".replace("{", r"\{"),
        ):
            checker.check_compatibility(promoted, baseline=baseline)
        frozen = checker.freeze(promoted, baseline)
        self.assertEqual(frozen["paths"]["/v1/replays/{replay_id}"]["get"]["operationId"],
                         "getReplay")
        self.assertIn("Replay", frozen["components"]["schemas"])
        self.assertNotIn("Replay", baseline["components"]["schemas"])
        self.assertIn("ResourceEnvelope", frozen["components"]["schemas"])
        for path in baseline["paths"]:
            self.assertEqual(frozen["paths"][path], baseline["paths"][path])
        checker.check_appended(baseline, frozen)
        self.assertGreater(checker.check_compatibility(promoted, baseline=frozen), 0)
        fresh = self.with_the_frozen_export_request(checker.freeze(contract(), None))
        self.assertEqual(
            without_nonsemantic_contract_metadata(fresh),
            without_nonsemantic_contract_metadata(current),
        )
        self.assertEqual(checker.freeze(contract(), current), current)

    def test_freezing_merges_optional_additions_into_frozen_entries(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        schemas = document["components"]["schemas"]
        digest = {"$ref": "urn:pigloros:gateway:v1:schema:digest"}
        schemas["EventView"]["properties"]["fork"] = digest
        listing = document["paths"][EVENTS]["get"]
        listing["parameters"].append(
            {"name": "fork", "in": "query", "required": False, "schema": {"type": "string"}}
        )
        listing["responses"]["504"] = copy.deepcopy(
            document["paths"][TIMELINES]["post"]["responses"]["429"]
        )
        created = document["paths"][TIMELINES]["post"]["responses"]["201"]
        created["headers"]["Location"] = {"schema": {"type": "string"}}
        current = contract(document=document)
        baseline = checker.load(checker.BASELINE)
        frozen = checker.freeze(current, baseline)
        event_view = frozen["components"]["schemas"]["EventView"]
        self.assertIn("fork", event_view["properties"])
        frozen_view = baseline["components"]["schemas"]["EventView"]
        self.assertEqual(event_view["required"], frozen_view["required"])
        self.assertIn("Digest", frozen["components"]["schemas"])
        frozen_listing = frozen["paths"][EVENTS]["get"]
        self.assertEqual(frozen_listing["parameters"][-1]["name"], "fork")
        self.assertIn("504", frozen_listing["responses"])
        self.assertIn("Location", frozen["paths"][TIMELINES]["post"]["responses"]["201"]["headers"])
        checker.check_appended(baseline, frozen)
        self.assertEqual(checker.freeze(current, frozen), frozen)
        self.assertGreater(checker.check_compatibility(current, baseline=frozen), 0)
        del document["components"]["schemas"]["EventView"]["properties"]["fork"]
        with self.assertRaisesRegex(checker.ContractError, "frozen member fork was removed"):
            checker.check_compatibility(contract(document=document), baseline=frozen)

    def test_freezing_never_records_a_breaking_change(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        schemas = document["components"]["schemas"]
        schemas["TimelineCreated"]["properties"]["label"] = {"type": "string"}
        schemas["TimelineCreated"]["required"].append("label")
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "baseline.json"
            target.write_text(checker.BASELINE.read_text(encoding="utf-8"), encoding="utf-8")
            with self.assertRaisesRegex(checker.ContractError, "added member label is required"):
                checker.write_baseline(contract(document=document), target)
            self.assertEqual(checker.load(target), checker.load(checker.BASELINE))

    def test_the_baseline_may_only_gain_entries(self) -> None:
        baseline = checker.load(checker.BASELINE)
        checker.check_appended(baseline, copy.deepcopy(baseline))
        cases = []
        grown = copy.deepcopy(baseline)
        grown["components"]["schemas"]["EventView"]["properties"]["fork"] = {"type": "string"}
        grown["paths"][EVENTS]["get"]["parameters"].append({"name": "x", "in": "query"})
        grown["paths"][EVENTS]["put"] = {"operationId": "x"}
        grown["components"]["schemas"]["Extra"] = {"type": "string"}
        grown["problem_types"].append({"code": "x"})
        grown["x-pigloros-limits"]["extra"] = {"value": 1}
        problem_code(grown)["enum"].append("x")
        checker.check_appended(baseline, grown)
        widened = copy.deepcopy(baseline)
        widened["components"]["schemas"]["SignalRequest"]["properties"]["dimension"][
            "enum"
        ].append("mobility")
        cases.append((widened, "dimension/enum: a frozen list was changed"))
        shrunk = copy.deepcopy(baseline)
        problem_code(shrunk)["enum"].pop()
        cases.append((shrunk, "code/enum: a frozen list was changed"))
        shuffled = copy.deepcopy(baseline)
        problem_code(shuffled)["enum"].insert(0, "x")
        cases.append((shuffled, "code/enum/0: a frozen value changed"))
        loosened = copy.deepcopy(baseline)
        loosened["components"]["schemas"]["IdempotencyKey"]["maxLength"] = 64
        cases.append((loosened, "a frozen value changed"))
        removed = copy.deepcopy(baseline)
        del removed["components"]["schemas"]["TimelineCreated"]["properties"]["head"]
        cases.append((removed, "a frozen entry was removed"))
        required = copy.deepcopy(baseline)
        required["components"]["schemas"]["SignalRequest"]["required"].append("subject")
        cases.append((required, "a frozen list was changed"))
        added = copy.deepcopy(baseline)
        added["components"]["schemas"]["CreateTimelineRequest"]["properties"]["name"][
            "maxLength"
        ] = 8
        cases.append((added, "maxLength was added to a frozen entry"))
        window = copy.deepcopy(baseline)
        window["window"]["supported_through"] = "Wave 9"
        cases.append((window, "a frozen value changed"))
        limit = copy.deepcopy(baseline)
        limit["x-pigloros-limits"]["request_body_bytes"]["value"] = 1
        cases.append((limit, "a frozen value changed"))
        reordered = copy.deepcopy(baseline)
        reordered["problem_types"].reverse()
        cases.append((reordered, "a frozen value changed"))
        dropped = copy.deepcopy(baseline)
        dropped["paths"][EVENTS]["get"]["parameters"].pop()
        cases.append((dropped, "a frozen list was changed"))
        for changed, message in cases:
            with self.assertRaisesRegex(checker.ContractError, message):
                checker.check_appended(baseline, changed)

    def git(self, root: Path, *arguments: str) -> None:
        subprocess.run(
            ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", *arguments],
            check=True,
            capture_output=True,
        )

    def test_the_compatibility_directory_is_append_only_against_the_merge_base(self) -> None:
        relative = checker.COMPATIBILITY.relative_to(checker.ROOT)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.git(root, "init", "-q", "-b", "main")
            target = root / relative
            (target / "examples").mkdir(parents=True)
            baseline = checker.load(checker.BASELINE)
            (target / "baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
            (target / "examples" / "a.json").write_text("{}\n", encoding="utf-8")
            self.git(root, "add", ".")
            self.git(root, "commit", "-q", "-m", "baseline")
            self.git(root, "checkout", "-q", "-b", "change")
            grown = copy.deepcopy(baseline)
            grown["components"]["schemas"]["EventView"]["properties"]["fork"] = {"type": "string"}
            (target / "baseline.json").write_text(json.dumps(grown), encoding="utf-8")
            (target / "examples" / "b.json").write_text("{}\n", encoding="utf-8")
            self.assertEqual(checker.check_append_only("main", root), 2)
            document, registry = with_problem_code("quota-exhausted")
            coded = checker.freeze(contract(document=document, registry=registry), grown)
            (target / "baseline.json").write_text(json.dumps(coded), encoding="utf-8")
            self.assertEqual(checker.check_append_only("main", root), 2)
            loosened = copy.deepcopy(baseline)
            loosened["components"]["schemas"]["IdempotencyKey"]["maxLength"] = 256
            (target / "baseline.json").write_text(json.dumps(loosened), encoding="utf-8")
            with self.assertRaisesRegex(checker.ContractError, "a frozen value changed"):
                checker.check_append_only("main", root)
            (target / "baseline.json").write_text(json.dumps(grown), encoding="utf-8")
            (target / "examples" / "a.json").write_text("[]\n", encoding="utf-8")
            with self.assertRaisesRegex(checker.ContractError, "a.json: a frozen file was changed"):
                checker.check_append_only("main", root)
            (target / "examples" / "a.json").unlink()
            with self.assertRaisesRegex(checker.ContractError, "a.json: a frozen file was removed"):
                checker.check_append_only("main", root)
            with self.assertRaisesRegex(checker.ContractError, "git merge-base"):
                checker.check_append_only("no-such-ref", root)

    def test_freezing_examples_copies_only_served_and_unrouted_ones(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "frozen"
            copied = checker.freeze_examples(contract(), checker.EXAMPLES, target)
            self.assertIn("unsupported-version-api-major.json", copied)
            self.assertIn("positive-create-timeline.json", copied)
            self.assertFalse(any(name.startswith("draft-") for name in copied))
            self.assertEqual(checker.freeze_examples(contract(), checker.EXAMPLES, target), [])
            baseline = Path(directory) / "baseline.json"
            checker.write_baseline(contract(), baseline)
            written = self.with_the_frozen_export_request(checker.load(baseline))
            self.assertEqual(
                without_nonsemantic_contract_metadata(written),
                without_nonsemantic_contract_metadata(checker.load(checker.BASELINE)),
            )

    def test_the_command_line_takes_freeze_or_append_only(self) -> None:
        self.assertEqual(checker.main(["--write"]), 2)
        self.assertEqual(checker.main(["--append-only"]), 2)
        self.assertEqual(checker.main([]), 0)
        self.assertEqual(checker.main(["--append-only", "no-such-ref"]), 1)

    def test_a_frozen_response_header_stays_guaranteed(self) -> None:
        owntracks = "/v1/bridges/owntracks"
        document = copy.deepcopy(DOCUMENT)
        del document["paths"][owntracks]["post"]["responses"]["429"]["headers"]["Retry-After"]
        self.assert_breaking(document, "header Retry-After: a frozen response header was removed")
        document = copy.deepcopy(DOCUMENT)
        headers = document["paths"][owntracks]["post"]["responses"]["429"]["headers"]
        headers["Retry-After"]["schema"]["minimum"] = 0
        self.assert_breaking(document, "response bound minimum was loosened")
        document = copy.deepcopy(DOCUMENT)
        headers = document["paths"][owntracks]["post"]["responses"]["429"]["headers"]
        headers["retry-after"] = headers.pop("Retry-After")
        self.assert_compatible(document)
        baseline = checker.load(checker.BASELINE)
        frozen = baseline["paths"][owntracks]["post"]["responses"]["429"]["headers"]
        frozen["Retry-After"]["required"] = True
        with self.assertRaisesRegex(checker.ContractError, "required response header"):
            checker.check_compatibility(contract(), baseline=baseline)
        frozen["Retry-After"] = {"content": {}}
        with self.assertRaisesRegex(checker.ContractError, "declares no schema"):
            checker.check_compatibility(contract(), baseline=baseline)

    def test_every_response_is_declared_no_store(self) -> None:
        subject = contract()
        header = subject.resolve({"$ref": "#/components/headers/CacheControl"})
        self.assertEqual(
            (header["required"], header["schema"]), (True, {"type": "string", "const": "no-store"})
        )
        for (method, path), operation in subject.operations().items():
            for status, response in operation["responses"].items():
                headers = subject.resolve(response).get("headers", {})
                self.assertEqual(
                    headers.get("Cache-Control"),
                    {"$ref": "#/components/headers/CacheControl"},
                    f"{method} {path} {status}",
                )
        document = copy.deepcopy(DOCUMENT)
        del document["components"]["responses"]["Problem"]["headers"]["Cache-Control"]
        self.assert_breaking(document, "header Cache-Control: a frozen response header was removed")
        document = copy.deepcopy(DOCUMENT)
        document["components"]["headers"]["CacheControl"]["required"] = False
        self.assert_breaking(document, "a required response header became optional")

    def test_the_redaction_generation_is_an_optional_erasure_member(self) -> None:
        subject = contract()
        operation = self.operation(subject, "GET", "/v1/me/erasures/x")
        body = example("client-cache-erasure-redacted")["response"]["body"]
        instance = "/v1/me/erasures/{erasure_id}"
        self.assertEqual(subject.response_errors(operation, 200, body, instance), [])
        without = {key: value for key, value in body.items() if key != "redaction_generation"}
        self.assertEqual(subject.response_errors(operation, 200, without, instance), [])
        for invalid in (-1, "1", 1.5):
            self.assertTrue(
                subject.response_errors(
                    operation, 200, {**body, "redaction_generation": invalid}, instance
                ),
                invalid,
            )

    def test_an_example_states_its_response_headers_exactly(self) -> None:
        subject = contract()
        operations = checker.operations_by_id(subject)
        for name in (
            "client-cache-erasure-redacted",
            "client-cache-frozen-timeline-deleted",
            "client-cache-unrouted-path",
        ):
            stated = example(name)
            checker.check_example(subject, operations, name, stated)
            lower = copy.deepcopy(stated)
            lower["response"]["headers"] = {"cache-control": "no-store"}
            checker.check_example(subject, operations, name, lower)
            silent = copy.deepcopy(stated)
            del silent["response"]["headers"]
            checker.check_example(subject, operations, name, silent)
            for headers, error in (
                ({"Cache-Control": "max-age=60"}, "header cache-control"),
                ({}, "missing required response header cache-control"),
                (
                    {"Cache-Control": "no-store", "Clear-Site-Data": '"cache"'},
                    "undeclared response header clear-site-data",
                ),
                ([], "response headers are not an object"),
            ):
                broken = copy.deepcopy(stated)
                broken["response"]["headers"] = headers
                with self.assertRaisesRegex(checker.ContractError, error):
                    checker.check_example(subject, operations, name, broken)
        response = {"headers": {"Retry-After": {"schema": {"type": "integer", "minimum": 1}}}}
        self.assertEqual(subject.header_errors(response, {}), [])
        self.assertEqual(subject.header_errors(response, {"retry-after": 2}), [])
        self.assertTrue(subject.header_errors(response, {"Retry-After": 0}))

    def test_served_limits_move_only_in_their_direction(self) -> None:
        limits = DOCUMENT["x-pigloros-limits"]
        self.assertEqual(limits["request_body_bytes"]["direction"], "request")
        self.assertEqual(limits["response_body_bytes"]["direction"], "response")
        self.assertEqual(limits["page_items"]["direction"], "both")
        for name, value, message in (
            ("request_body_bytes", 2097152, None),
            ("request_body_bytes", 1024, "request limit moved against its direction"),
            ("response_body_bytes", 1024, None),
            ("response_body_bytes", 2097152, "response limit moved against its direction"),
            ("fork_depth", 32, "request limit moved against its direction"),
        ):
            document = copy.deepcopy(DOCUMENT)
            document["x-pigloros-limits"][name]["value"] = value
            if message is None:
                self.assert_compatible(document)
            else:
                self.assert_breaking(document, message)
        baseline = checker.load(checker.BASELINE)
        frozen = baseline["x-pigloros-limits"]
        self.assertIn("evidence_inputs", frozen)
        current = copy.deepcopy(DOCUMENT["x-pigloros-limits"])
        prefixes = checker.served_pointer_prefixes(contract())
        checker.check_frozen_limits(frozen, current, prefixes)
        for name, member, value, message in (
            ("page_items", "value", 50, "both limit moved against its direction"),
            ("fork_depth", "unit", "links", "frozen unit changed"),
            ("root_timelines", "surface", "draft", "was removed"),
            ("root_timelines", "enforced_by", {"runtime": {"code": "x", "status": 1}},
             "enforcement changed"),
            ("idempotency_key_length", "enforced_by", {"schema": []}, "keyword was dropped"),
        ):
            changed = copy.deepcopy(current)
            changed[name][member] = value
            with self.assertRaisesRegex(checker.ContractError, message):
                checker.check_frozen_limits(frozen, changed, prefixes)
        removed = copy.deepcopy(current)
        del removed["events_per_timeline"]
        with self.assertRaisesRegex(checker.ContractError, "events_per_timeline was removed"):
            checker.check_frozen_limits(frozen, removed, prefixes)
        served_path = "/components/schemas/Export/properties/members/maxItems"
        self.assertIn(served_path, frozen["page_items"]["enforced_by"]["schema"])
        dropped = copy.deepcopy(current)
        dropped["page_items"]["enforced_by"]["schema"].remove(served_path)
        with self.assertRaisesRegex(checker.ContractError, "keyword was dropped"):
            checker.check_frozen_limits(frozen, dropped, prefixes)
        draft_path = "/components/schemas/Unserved/properties/state/maxItems"
        was_draft = copy.deepcopy(frozen)
        was_draft["page_items"]["enforced_by"]["schema"].append(draft_path)
        checker.check_frozen_limits(was_draft, current, prefixes)

    def test_a_limit_declares_its_surface_and_direction(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        document["x-pigloros-limits"]["idempotency_key_length"]["surface"] = "draft"
        with self.assertRaisesRegex(checker.ContractError, "surface is not the surface"):
            checker.check_description(contract(document=document))
        document = copy.deepcopy(DOCUMENT)
        document["x-pigloros-limits"]["evidence_inputs"]["surface"] = "draft"
        with self.assertRaisesRegex(checker.ContractError, "surface is not the surface"):
            checker.check_description(contract(document=document))
        document = copy.deepcopy(DOCUMENT)
        document["x-pigloros-limits"]["room_rules"]["direction"] = "sideways"
        with self.assertRaisesRegex(checker.ContractError, "unknown surface or direction"):
            checker.check_description(contract(document=document))

    def test_a_frozen_security_scheme_is_kept(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        document["components"]["securitySchemes"]["ownTracksBasic"]["scheme"] = "bearer"
        self.assert_breaking(document, "security scheme ownTracksBasic")
        schemes = checker.load(checker.BASELINE)["components"]["securitySchemes"]
        self.assertIn("ownTracksBasic", schemes)

    def test_parameters_are_declared_per_operation_with_a_schema(self) -> None:
        document = copy.deepcopy(DOCUMENT)
        document["paths"][EVENTS]["parameters"] = []
        with self.assertRaisesRegex(checker.ContractError, "not the path"):
            checker.check_description(contract(document=document))
        document = copy.deepcopy(DOCUMENT)
        parameter = document["paths"][EVENTS]["get"]["parameters"][1]
        parameter["content"] = {"application/json": {"schema": parameter.pop("schema")}}
        with self.assertRaisesRegex(checker.ContractError, "declares a schema, not content"):
            checker.check_description(contract(document=document))
        with self.assertRaisesRegex(checker.ContractError, "declares no schema"):
            checker.check_compatibility(contract(document=document))
        document = copy.deepcopy(DOCUMENT)
        document["components"]["parameters"]["TimelineId"]["content"] = {}
        with self.assertRaisesRegex(checker.ContractError, "declares a schema, not content"):
            checker.check_description(contract(document=document))

    def test_a_replay_names_its_minimum_claims_and_its_read_failures(self) -> None:
        request = DOCUMENT["components"]["schemas"]["CreateReplayRequest"]
        self.assertEqual(
            request["properties"]["minimum_replay_claim"]["enum"],
            [
                "exact",
                "exact-authoritative-with-redacted-views",
                "structural-only",
                "unverifiable-artifacts-missing",
            ],
        )
        responses = DOCUMENT["paths"][f"{REPLAYS}/{{replay_id}}"]["get"]["responses"]
        self.assertLessEqual({"500", "504"}, set(responses))

    def test_the_normalization_is_undone_with_valid_samples(self) -> None:
        restored = checker.restore(
            {"id": "<ulid>", "next_cursor": "<cursor>", "detail": "<message>",
             "instance": "/v1/timelines/<ulid>/events"}
        )
        self.assertEqual(restored["id"], checker.SAMPLE_ULID)
        self.assertEqual(restored["next_cursor"], checker.SAMPLE_CURSOR)
        self.assertEqual(restored["instance"], f"/v1/timelines/{checker.SAMPLE_ULID}/events")


if __name__ == "__main__":
    unittest.main()
