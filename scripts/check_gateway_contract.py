#!/usr/bin/env python3
"""Check the Gateway v1 contract, its examples, served fixtures and compatibility.

The canonical contract is `contracts/gateway/v1/openapi.json` (OpenAPI 3.1.1, JSON Schema
2020-12 dialect) with its RFC 9457 problem-type registry `problem-types.json`. This check fails
when the description, the registry, the golden examples or the gateway-client-conformance
fixtures disagree:

1. the description is OpenAPI 3.1.1 with the 2020-12 dialect, every component schema is a valid
   2020-12 schema with a unique `urn:pigloros:gateway:v1:schema:` identifier, every reference
   resolves, every operation has a unique `operationId`, a `x-pigloros-status` and only JSON or
   problem+json content (a `200` may instead be a CBOR byte string, see `CBOR_SCHEMA`), and
   every 4xx/5xx answer is a problem;
2. the registry codes, types and titles are unique, follow the URN rule and equal the `code`
   enumeration of the `Problem` schema in order;
3. every golden example under `contracts/gateway/v1/examples/` names an operation (or an
   unrouted request, see 8), its request
   (headers, query and path) is valid exactly when the example says so, and its response is
   valid for its status; an example that states its response `headers` states every required
   header of that response, each valid for its schema, and no undeclared one;
4. every expected exchange of `fixtures/conformance/inputs/gateway-client-conformance/` is a
   JSON response valid for its served operation and status; one that names only some members
   names members of a golden example that stays valid with their expected values. Those fixtures are executed against
   the served routers by `apps/pos-gateway-conformance-adapter`, so a served response that
   drifts from the description fails one of the two checks. An exchange that reaches a Draft
   operation fails: a Draft operation is never mistaken for a served one;
5. a Draft operation (`x-pigloros-status: draft`) starts its description with `Draft:`, has
   exactly one family tag and at least one golden example, and every Draft family has a
   positive and a fail-closed example. Public contract metadata does not expose internal
   ticket ownership. A Draft mutation requires `Idempotency-Key`, a Draft read answers a
   resource that composes the resource envelope, and every `202` answers the admission receipt;
6. every schema a Draft operation reaches is `x-pigloros-maturity: draft` or shared with a
   served operation, and no served operation reaches a Draft schema. Every array, string and
   map of a Draft schema is bounded;
7. every `x-pigloros-limits` entry has a value, unit, scope, origin, source, surface (the
   surface of the schemas it bounds) and direction, and is enforced
   either by the schema keywords it names (each equal to its value) or by a registered
   problem. Every array bound of a Draft schema is a stated limit unless it is the size of its
   own unique enumeration;
8. a request no route serves answers its request path as `instance`: a path under another API
   major (`/v2/...`) is `400 unsupported-version`, every other one `404
   not-found-or-unavailable`. A golden example with a null `operation_id` names such a request
   by its `method` and query-free request `target`;
9. the contract stays compatible with its frozen v1 baseline
   `contracts/gateway/v1/compatibility/baseline.json` for the declared window: every frozen
   served operation, parameter, response and problem type still exists; a request accepts
   everything it accepted (no new required member or parameter, no narrowed type, enumeration
   or bound); a response guarantees everything it guaranteed (no removed or no longer required
   member, no widened type, enumeration or bound); an added member is optional; the `Problem`
   `code` enumeration is the open problem registry, to which codes are only appended (a client
   handles an unknown code by its HTTP status and `retryable`); schema identities and the
   declared handling of unknown members are unchanged; a frozen response header stays; a frozen
   security scheme is unchanged; a frozen served limit moves only in its direction; and every
   frozen example under `compatibility/examples/` is still valid. Every
   served operation is frozen, and parameters are declared per operation with a `schema`.

10. the Gateway execution-mode profile declaration `execution-mode-profiles.json` is valid
    for its closed schema `execution-mode-profiles.schema.json`; its profiles are sorted by
    identifier bytes; each names its predecessor in the rotation chain; and every
    `mode_profile` or `produced_under_mode_profiles` entry names a digest from that chain.
    The Gateway build recomputes the chain head from the declaration. Golden tests verify
    the head in current examples and conformance inputs and verify prior chain revisions in
    frozen examples under `compatibility/examples/`.

`--append-only <git-ref>` also requires `compatibility/` to have only gained entries since the
merge base of HEAD with `<git-ref>` (CI passes `origin/main`), so a change cannot loosen the
baseline together with the contract.

Every problem body must use a status its registry entry permits. Every measure of an accepted
example request and of an example response is inside the server invariant, and every integer of
an example ensemble result is JSON-safe.

`--freeze` refuses to serve a Fork or ensemble operation while their Draft contract lacks the
tier, claim, people-after-cut, condition and measure members: a required member cannot be added
after the freeze. A served ensemble also serves its result route.

`--freeze` first checks the contract against an existing baseline, then appends every served
operation, optional addition to a frozen one, component, security scheme, served limit, problem
type (to the frozen registry and the frozen `Problem` `code` enumeration) and example the
baseline does not hold yet; it never rewrites a frozen keyword.

Requires the hash-pinned `jsonschema` of `requirements-pinned-dependencies.txt`.

Usage:
    python3 scripts/check_gateway_contract.py
    python3 scripts/check_gateway_contract.py --freeze
    python3 scripts/check_gateway_contract.py --append-only origin/main
"""

from __future__ import annotations

import copy
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

try:
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012
except ImportError:  # pragma: no cover - environment guard
    sys.exit(
        "jsonschema is required; install requirements-pinned-dependencies.txt with "
        "--require-hashes"
    )

ROOT = Path(__file__).resolve().parent.parent
CONTRACT = ROOT / "contracts/gateway/v1"
OPENAPI = CONTRACT / "openapi.json"
PROBLEM_TYPES = CONTRACT / "problem-types.json"
EXAMPLES = CONTRACT / "examples"
FIXTURE_INPUTS = ROOT / "fixtures/conformance/inputs/gateway-client-conformance"
FIXTURE_ORACLES = ROOT / "fixtures/conformance/oracles/gateway-client-conformance"
COMPATIBILITY = CONTRACT / "compatibility"
APPEND = "--append-only"
BASELINE = COMPATIBILITY / "baseline.json"
FROZEN_EXAMPLES = COMPATIBILITY / "examples"
MODE_PROFILES = CONTRACT / "execution-mode-profiles.json"
MODE_PROFILES_SCHEMA = CONTRACT / "execution-mode-profiles.schema.json"
MODE_PROFILE_ROTATION_CHAINS = {
    "gateway-mode-air-gapped-v1": (
        "455883a475edbf5cc24907a03e6e46a476ceec6227ecdb8429999646dac447e5",
        "d1513a3395c47d6a9102f75b575daef58123c7d62306c7c0398709db8c0daebb",
        "09d0fc3872c49eb16de3260541d298292504b484b7e9dde442d8a31643957bd1",
    ),
    "gateway-mode-local-v1": (
        "26d6c7e75b11df673a1ef2d3210733b4ca431648eab0b9ae93bf4a6f6e69da3f",
    ),
}

SCHEMA_ID_PREFIX = "urn:pigloros:gateway:v1:schema:"
PROBLEM_TYPE_PREFIX = "urn:pigloros:gateway:v1:problem:"
DIALECT = "https://json-schema.org/draft/2020-12/schema"
CBOR_MEDIA_TYPE = "application/cbor"
# The only schema of a CBOR success body: the bytes themselves, which a golden example states as
# lower-case hex in `body_hex`.
CBOR_SCHEMA = {"type": "string", "contentMediaType": CBOR_MEDIA_TYPE}
MEDIA_TYPES = {"application/json", "application/problem+json", CBOR_MEDIA_TYPE}
METHODS = ("get", "put", "post", "delete", "patch")
STATUSES = {"served", "draft"}
MUTATIONS = {"POST", "PUT", "PATCH", "DELETE"}
ENVELOPE_ID = SCHEMA_ID_PREFIX + "resource-envelope"
ADMISSION_ID = SCHEMA_ID_PREFIX + "admission-receipt"
PROBLEM_ID = SCHEMA_ID_PREFIX + "problem"
LIMIT_MEMBERS = {
    "value", "unit", "scope", "origin", "source", "surface", "direction", "enforced_by"
}
# `request`: bounds what a client sends, may only grow within v1; `response`: bounds what a
# client receives, may only shrink; `both`: bounds a value that travels both ways, is fixed.
LIMIT_DIRECTIONS = {"request", "response", "both"}
LIMIT_SCOPES = {"structural", "per-input", "per-phase", "operation-wide", "per-principal"}
LIMIT_ORIGINS = {"code", "adr", "new"}
LIMIT_KEYWORDS = {"maxItems", "maxLength", "maximum", "maxProperties"}
SERVED_API_MAJOR = "1"
API_MAJOR = re.compile(r"^/v([0-9]+)(?:/|$)")
WINDOW = {
    "opens": "Wave 9 acceptance",
    "supported_through": "Wave 10",
    "source": "Wave 9 acceptance specification section 11; Redmine #301 and #1314",
}

# Values the conformance normalization replaces, restored to valid samples before validation.
SAMPLE_ULID = "01JC0GATEWAYF1XTVRESAMP1E0"
SAMPLE_CURSOR = f"v1.{'0' * 64}.{SAMPLE_ULID}.1"
PLACEHOLDERS = {
    "<ulid>": SAMPLE_ULID,
    "<cursor>": SAMPLE_CURSOR,
    "<message>": "message",
    "<correlation>": "5f" * 16,
    "<hash>": "ab" * 32,
    # A captured consent, room, erasure or export echoed by a later response.
    "{consent}": SAMPLE_ULID,
    "{room}": SAMPLE_ULID,
    "{erasure}": SAMPLE_ULID,
    "{export}": SAMPLE_ULID,
    # The resources of the keyed decision path, and the digests of its captured revisions.
    "{preference}": SAMPLE_ULID,
    "{option_spec}": SAMPLE_ULID,
    "{preview}": SAMPLE_ULID,
    "{factual}": SAMPLE_ULID,
    "{fork}": SAMPLE_ULID,
    "{ensemble}": SAMPLE_ULID,
    "{fork_timeline}": SAMPLE_ULID,
    "{ordinary_timeline}": SAMPLE_ULID,
    "{adversarial_timeline}": SAMPLE_ULID,
    "{profile_digest}": "ab" * 32,
    "{room_digest}": "ab" * 32,
    "{preference_digest}": "ab" * 32,
    "{option_spec_digest}": "ab" * 32,
    "{replay}": SAMPLE_ULID,
    "{manifest_digest}": "ab" * 32,
}


class ContractError(Exception):
    """One violation of the contract checks."""


def template_pattern(template: str) -> str:
    """The regular expression of the concrete paths an OpenAPI path template matches."""
    return "^" + re.sub(r"\\\{[a-z_]+\\\}", "[^/]+", re.escape(template)) + "$"


def unrouted_problem(path: str) -> tuple[str, int]:
    """The problem code and status of a request no route serves.

    A path under another API major fails closed as `unsupported-version` so that a client can
    tell an unsupported version from a missing resource; any other path is
    `not-found-or-unavailable`, which never reveals whether a resource exists.
    """
    major = API_MAJOR.match(path)
    if major and major.group(1) != SERVED_API_MAJOR:
        return "unsupported-version", 400
    return "not-found-or-unavailable", 404


def load(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


class Contract:
    """The parsed description, its schema registry and its served operations."""

    def __init__(self, document: dict, problem_types: dict) -> None:
        self.document = document
        self.problem_types = problem_types
        self.schemas: dict[str, dict] = document["components"]["schemas"]
        self.names = {schema["$id"]: name for name, schema in self.schemas.items()}
        self.registry = Registry().with_resources(
            (schema["$id"], Resource(contents=schema, specification=DRAFT202012))
            for schema in self.schemas.values()
        )
        self.statuses = {
            entry["code"]: set(entry["statuses"]) for entry in problem_types["problem_types"]
        }
        self.titles = {entry["code"]: entry["title"] for entry in problem_types["problem_types"]}

    def resolve(self, value: dict) -> dict:
        """Follow one document-relative `#/components/...` reference."""
        if "$ref" not in value:
            return value
        target: object = self.document
        for part in value["$ref"].removeprefix("#/").split("/"):
            if not isinstance(target, dict) or part not in target:
                raise ContractError(f"unresolved reference {value['$ref']}")
            target = target[part]
        return self.resolve(target)  # type: ignore[arg-type]

    def schema_errors(self, value: object, schema: dict) -> list[str]:
        if "$ref" in schema and schema["$ref"].startswith("#/components/schemas/"):
            schema = self.resolve(schema)
        validator = Draft202012Validator(schema, registry=self.registry)
        return [
            f"{'/'.join(map(str, error.absolute_path)) or '$'}: {error.message}"
            for error in validator.iter_errors(value)
        ]

    def operations(self) -> dict[tuple[str, str], dict]:
        found: dict[tuple[str, str], dict] = {}
        for path, item in self.document["paths"].items():
            for method in METHODS:
                if method in item:
                    found[(method.upper(), path)] = item[method]
        return found

    def operation_for(self, method: str, path: str) -> tuple[str, dict]:
        """The served operation whose path template matches a concrete request path."""
        base = path.split("?", 1)[0]
        # The first template in document order that matches wins; no two templates overlap.
        for (op_method, template), operation in self.operations().items():
            if op_method == method and re.fullmatch(template_pattern(template), base):
                if operation["x-pigloros-status"] != "served":
                    raise ContractError(
                        f"{method} {base} is the Draft operation {operation['operationId']}; "
                        "a served exchange cannot exercise it"
                    )
                return template, operation
        raise ContractError(f"{method} {base} names no operation of the contract")

    def schema_name(self, reference: str) -> str:
        return reference.rsplit("/", 1)[1] if reference.startswith("#/") else self.names[reference]

    def target(self, reference: str) -> dict:
        """The component schema a `#/components/schemas/` or `$id` reference names."""
        if reference.startswith("#/components/schemas/"):
            name = reference.removeprefix("#/components/schemas/")
        else:
            name = self.names.get(reference, "")
        if name not in self.schemas:
            raise ContractError(f"unresolved schema reference {reference}")
        return self.schemas[name]

    def components(self, value: object) -> set[tuple[str, str]]:
        """The `(kind, name)` components a description fragment reaches through references."""
        found: set[tuple[str, str]] = set()
        stack = [value]
        while stack:
            item = stack.pop()
            if isinstance(item, list):
                stack.extend(item)
                continue
            if not isinstance(item, dict):
                continue
            stack.extend(item.values())
            reference = item.get("$ref")
            if not isinstance(reference, str):
                continue
            if reference.startswith("#/components/"):
                kind, name = reference.removeprefix("#/components/").split("/", 1)
            else:
                kind, name = "schemas", self.names[reference]
            if (kind, name) not in found:
                found.add((kind, name))
                stack.append(self.document["components"][kind][name])
        return found

    def reachable(self, value: object) -> set[str]:
        """The component schemas a description fragment reaches through its references."""
        return {name for kind, name in self.components(value) if kind == "schemas"}

    def routed(self, path: str) -> bool:
        """Whether any operation template, served or Draft, matches a concrete request path."""
        return any(
            re.fullmatch(template_pattern(template), path) for template in self.document["paths"]
        )

    def response_errors(
        self, operation: dict, status: int, body: object, template: str, path: str = ""
    ) -> list[str]:
        """Check a response; a problem names the route template, or its request path if unrouted."""
        responses = operation["responses"]
        response = self.resolve(responses.get(str(status), responses.get("default", {})))
        content = response.get("content")
        if not content:
            return [f"status {status} has no response content"]
        media = "application/problem+json" if status >= 400 else "application/json"
        if media not in content:
            return [f"status {status} does not answer {media}"]
        errors = self.schema_errors(body, content[media]["schema"])
        if not errors and media == "application/problem+json":
            errors = self.problem_errors(status, body, template, path)  # type: ignore[arg-type]
        return errors

    def header_errors(self, response: dict, headers: dict | None) -> list[str]:
        """Check the response `headers` a golden example states against the response it answers.

        An example that states `headers` states every required header of that response, each
        valid for its declared schema, and no undeclared one; header names are
        case-insensitive. An example without `headers` asserts none, so every earlier example,
        frozen ones included, stays valid when a response gains a header.
        """
        if headers is None:
            return []
        if not isinstance(headers, dict):
            return ["response headers are not an object"]
        declared = {
            name.lower(): self.resolve(header)
            for name, header in self.resolve(response).get("headers", {}).items()
        }
        given = {name.lower(): value for name, value in headers.items()}
        errors = [
            f"missing required response header {name}"
            for name, header in sorted(declared.items())
            if header.get("required", False) and name not in given
        ]
        for name, value in sorted(given.items()):
            if name not in declared:
                errors.append(f"undeclared response header {name}")
            else:
                errors.extend(
                    f"header {name}: {error}"
                    for error in self.schema_errors(value, declared[name]["schema"])
                )
        return errors

    def problem_errors(self, status: int, body: dict, template: str, path: str) -> list[str]:
        code = body["code"]
        errors = []
        unrouted = body["instance"] == path and (code, status) == unrouted_problem(path)
        if body["instance"] != template and not unrouted:
            errors.append(f"problem instance {body['instance']} is not the route {template}")
        if body["status"] != status:
            errors.append(f"problem status {body['status']} is not the HTTP status {status}")
        if status not in self.statuses[code]:
            errors.append(f"status {status} is not registered for {code}")
        if body["type"] != PROBLEM_TYPE_PREFIX + code or body["title"] != self.titles[code]:
            errors.append(f"type or title of {code} differs from the registry")
        return errors


def check_description(contract: Contract) -> None:
    document = contract.document
    if document.get("openapi") != "3.1.1" or document.get("jsonSchemaDialect") != DIALECT:
        raise ContractError("the description is not OpenAPI 3.1.1 with the 2020-12 dialect")
    seen_ids: set[str] = set()
    for name, schema in contract.schemas.items():
        Draft202012Validator.check_schema(schema)
        schema_id = schema.get("$id", "")
        if not schema_id.startswith(SCHEMA_ID_PREFIX) or schema_id in seen_ids:
            raise ContractError(f"schema {name} has no unique {SCHEMA_ID_PREFIX} identifier")
        seen_ids.add(schema_id)
    check_references(document, contract, seen_ids)
    check_parameters(contract)
    operation_ids: set[str] = set()
    for (method, path), operation in contract.operations().items():
        where = f"{method} {path}"
        operation_id = operation.get("operationId")
        if not operation_id or operation_id in operation_ids:
            raise ContractError(f"{where}: missing or duplicate operationId")
        operation_ids.add(operation_id)
        if operation.get("x-pigloros-status") not in STATUSES:
            raise ContractError(f"{where}: x-pigloros-status is not one of {sorted(STATUSES)}")
        check_responses(contract, where, operation)
        check_operation_status(contract, method, where, operation)
    check_maturity(contract)
    check_bounded(contract, check_limits(contract))


def check_parameters(contract: Contract) -> None:
    """Parameters are declared per operation, each with a `schema` (never `content`)."""
    for path, item in contract.document["paths"].items():
        if "parameters" in item:
            raise ContractError(f"{path}: declare parameters on each operation, not the path")
    declared = [
        (f"{method} {path}", parameter)
        for (method, path), operation in contract.operations().items()
        for parameter in operation.get("parameters", [])
    ]
    declared += [
        (f"component {name}", parameter)
        for name, parameter in contract.document["components"].get("parameters", {}).items()
    ]
    for where, parameter in declared:
        parameter = contract.resolve(parameter)
        if "schema" not in parameter or "content" in parameter:
            raise ContractError(f"{where}: a parameter declares a schema, not content")


def check_operation_status(contract: Contract, method: str, where: str, operation: dict) -> None:
    """A Draft operation is structurally Draft; every admission answers the admission receipt."""
    for status, response in operation["responses"].items():
        if status == "202" and response_schema_id(contract, response) != ADMISSION_ID:
            raise ContractError(f"{where} 202: an admission answers the admission receipt")
    if "x-pigloros-owner" in operation:
        raise ContractError(f"{where}: public operation metadata exposes internal ticket ownership")
    if operation["x-pigloros-status"] == "served":
        return
    if not operation.get("description", "").startswith("Draft: "):
        raise ContractError(f"{where}: the description does not start with Draft:")
    tags = operation.get("tags")
    if not isinstance(tags, list) or len(tags) != 1:
        raise ContractError(f"{where}: a Draft operation has exactly one family tag")
    parameters = [contract.resolve(parameter) for parameter in operation.get("parameters", [])]
    if method in MUTATIONS and not any(
        parameter["in"] == "header"
        and parameter["name"].lower() == "idempotency-key"
        and parameter.get("required") is True
        for parameter in parameters
    ):
        raise ContractError(f"{where}: a Draft mutation requires Idempotency-Key")
    for status in ("200", "201"):
        if status not in operation["responses"]:
            continue
        schema_id = response_schema_id(contract, operation["responses"][status])
        schema = contract.schemas[contract.names[schema_id]] if schema_id else {}
        enveloped = (
            {"$ref": ENVELOPE_ID} in schema.get("allOf", [])
            and schema.get("unevaluatedProperties") is False
            and schema["properties"].get("schema_id", {}).get("const") == schema_id
        )
        if method == "GET" and not enveloped:
            raise ContractError(f"{where} 200: a Draft read answers a closed enveloped resource")
        if not enveloped and schema.get("additionalProperties") is not False:
            raise ContractError(f"{where} {status}: a Draft answer is closed or enveloped")


def response_schema_id(contract: Contract, response: dict) -> str | None:
    """The `$id` of the referenced JSON schema a response answers, if any."""
    content = contract.resolve(response).get("content", {}).get("application/json", {})
    reference = content.get("schema", {}).get("$ref")
    if not isinstance(reference, str):
        return None
    return contract.schemas[contract.schema_name(reference)]["$id"]


def check_maturity(contract: Contract) -> None:
    """Draft operations reach Draft or shared served schemas; served ones reach no Draft schema."""
    served: set[str] = set()
    drafts: list[tuple[str, set[str]]] = []
    for operation in contract.operations().values():
        reached = contract.reachable(operation)
        if operation["x-pigloros-status"] == "served":
            served |= reached
        else:
            drafts.append((operation["operationId"], reached))
    for name in sorted(served):
        if contract.schemas[name].get("x-pigloros-maturity") == "draft":
            raise ContractError(f"served operations reach the Draft schema {name}")
    for operation_id, reached in drafts:
        for name in sorted(reached - served):
            if contract.schemas[name].get("x-pigloros-maturity") != "draft":
                raise ContractError(f"{operation_id} reaches {name}, neither Draft nor served")


def pointer(document: object, path: str) -> object:
    """Resolve an RFC 6901 JSON Pointer."""
    target = document
    for part in path.removeprefix("/").split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(target, list) and part.isdigit() and int(part) < len(target):
            target = target[int(part)]
        elif isinstance(target, dict) and part in target:
            target = target[part]
        else:
            raise ContractError(f"limit pointer {path} does not resolve")
    return target


def check_limits(contract: Contract) -> set[str]:
    """Every stated limit is enforced; returns the schema keyword pointers that enforce one."""
    limits = contract.document.get("x-pigloros-limits")
    if not isinstance(limits, dict) or not limits:
        raise ContractError("the contract states no x-pigloros-limits")
    pointers: set[str] = set()
    served_prefixes = served_pointer_prefixes(contract)
    for name, limit in limits.items():
        if not isinstance(limit, dict) or set(limit) != LIMIT_MEMBERS:
            raise ContractError(f"limit {name} does not have exactly {sorted(LIMIT_MEMBERS)}")
        value = limit["value"]
        if type(value) is not int or value < 1:
            raise ContractError(f"limit {name} has no positive integer value")
        if limit["scope"] not in LIMIT_SCOPES or limit["origin"] not in LIMIT_ORIGINS:
            raise ContractError(f"limit {name} has an unknown scope or origin")
        if limit["surface"] not in STATUSES or limit["direction"] not in LIMIT_DIRECTIONS:
            raise ContractError(f"limit {name} has an unknown surface or direction")
        if not limit["unit"] or not limit["source"]:
            raise ContractError(f"limit {name} has no unit or source")
        enforced = limit["enforced_by"]
        if set(enforced) == {"schema"} and enforced["schema"]:
            for path in enforced["schema"]:
                if path.rsplit("/", 1)[-1] not in LIMIT_KEYWORDS or path in pointers:
                    raise ContractError(f"limit {name}: {path} is not a unique bound keyword")
                if pointer(contract.document, path) != value:
                    raise ContractError(f"limit {name}: {path} does not equal {value}")
                pointers.add(path)
            served = any(
                path.startswith(served_prefixes) for path in enforced["schema"]
            )
            if served != (limit["surface"] == "served"):
                raise ContractError(f"limit {name}: its surface is not the surface it bounds")
        elif set(enforced) == {"runtime"}:
            problem = enforced["runtime"]
            if problem.get("status") not in contract.statuses.get(problem.get("code"), set()):
                raise ContractError(f"limit {name}: its runtime problem is not registered")
        else:
            raise ContractError(f"limit {name} is enforced by neither schema nor runtime")
    return pointers


def escape_pointer(part: str) -> str:
    return part.replace("~", "~0").replace("/", "~1")


def served_pointer_prefixes(contract: Contract) -> tuple[str, ...]:
    """The JSON Pointer prefixes of the served paths and the schemas they reach."""
    prefixes = []
    for (method, template), operation in contract.operations().items():
        if operation["x-pigloros-status"] == "served":
            prefixes.append(f"/paths/{escape_pointer(template)}/{method.lower()}/")
            prefixes.extend(
                f"/components/schemas/{name}/" for name in contract.reachable(operation)
            )
    return tuple(prefixes)


def check_bounded(contract: Contract, limit_pointers: set[str]) -> None:
    """Every array, string, integer and map of a Draft schema or Draft parameter is bounded.

    Array bounds are stated limits, and a Draft schema has no JSON `number`: values that must
    replay deterministically are integers (micro-units where fractional).
    """
    for name, schema in contract.schemas.items():
        if schema.get("x-pigloros-maturity") == "draft":
            check_bounded_node(schema, f"/components/schemas/{name}", limit_pointers)
    for (method, template), operation in contract.operations().items():
        if operation["x-pigloros-status"] != "draft":
            continue
        for index, parameter in enumerate(operation.get("parameters", [])):
            where = f"{method} {template} parameter {index}"
            check_bounded_node(contract.resolve(parameter)["schema"], where, limit_pointers)


def check_bounded_node(node: object, path: str, limit_pointers: set[str]) -> None:
    if isinstance(node, list):
        for index, item in enumerate(node):
            check_bounded_node(item, f"{path}/{index}", limit_pointers)
        return
    if not isinstance(node, dict):
        return
    kinds = node.get("type")
    kinds = set(kinds) if isinstance(kinds, list) else {kinds}
    if "number" in kinds:
        raise ContractError(f"{path}: a Draft value is a JSON number, not an integer")
    if "integer" in kinds and not {"const", "enum", "maximum"} & set(node):
        raise ContractError(f"{path}: an unbounded integer")
    # Every Draft array declares `type: array`; an untyped `items` only refines one in a branch.
    if "array" in kinds:
        if "maxItems" not in node:
            raise ContractError(f"{path}: an unbounded array")
        items = node.get("items")
        enumerated = (
            node.get("uniqueItems") is True
            and isinstance(items, dict)
            and node["maxItems"] == len(items.get("enum", []))
        )
        if f"{path}/maxItems" not in limit_pointers and not enumerated:
            raise ContractError(f"{path}/maxItems is not a stated limit")
    if "string" in kinds and not {"const", "enum", "maxLength"} & set(node):
        raise ContractError(f"{path}: an unbounded string")
    if isinstance(node.get("additionalProperties"), dict) and "maxProperties" not in node:
        raise ContractError(f"{path}: an unbounded map")
    for key, value in node.items():
        if key not in ("enum", "const"):
            check_bounded_node(value, f"{path}/{key.replace('~', '~0').replace('/', '~1')}",
                               limit_pointers)


def check_references(value: object, contract: Contract, schema_ids: set[str]) -> None:
    if isinstance(value, dict):
        reference = value.get("$ref")
        if isinstance(reference, str):
            if reference.startswith("#/"):
                contract.resolve({"$ref": reference})
            elif reference not in schema_ids:
                raise ContractError(f"unresolved reference {reference}")
        for item in value.values():
            check_references(item, contract, schema_ids)
    elif isinstance(value, list):
        for item in value:
            check_references(item, contract, schema_ids)


def check_responses(contract: Contract, where: str, operation: dict) -> None:
    if "default" not in operation["responses"]:
        raise ContractError(f"{where}: no default problem response")
    for status, response in operation["responses"].items():
        content = contract.resolve(response).get("content", {})
        if set(content) - MEDIA_TYPES:
            raise ContractError(f"{where} {status}: unsupported media type")
        if CBOR_MEDIA_TYPE in content and (
            status != "200" or content[CBOR_MEDIA_TYPE].get("schema") != CBOR_SCHEMA
        ):
            raise ContractError(f"{where} {status}: a CBOR body is a 200 byte string")
        failure = status == "default" or int(status) >= 400
        if failure and set(content) != {"application/problem+json"}:
            raise ContractError(f"{where} {status}: a failure must be a problem body")


def check_registry(contract: Contract) -> None:
    entries = contract.problem_types["problem_types"]
    codes = [entry["code"] for entry in entries]
    if len(set(codes)) != len(codes):
        raise ContractError("duplicate problem code")
    for entry in entries:
        if entry["type"] != PROBLEM_TYPE_PREFIX + entry["code"]:
            raise ContractError(f"{entry['code']}: type is not {PROBLEM_TYPE_PREFIX}<code>")
        if not entry["statuses"] or any(not 400 <= status <= 599 for status in entry["statuses"]):
            raise ContractError(f"{entry['code']}: statuses must be 4xx or 5xx")
    if contract.schemas["Problem"]["properties"]["code"]["enum"] != codes:
        raise ContractError("the Problem code enumeration is not the registry in order")


def parameter_errors(operation: dict, contract: Contract, location: str, values: dict) -> list[str]:
    """Violations of the declared `header`, `query` or `path` parameters.

    Unknown query and path parameters are invalid; undeclared headers are ignored.
    """
    errors = []
    fold = str.lower if location == "header" else str
    given = {fold(name): value for name, value in values.items()}
    declared = set()
    for parameter in operation.get("parameters", []):
        parameter = contract.resolve(parameter)
        if parameter["in"] != location:
            continue
        name = fold(parameter["name"])
        declared.add(name)
        if name not in given:
            if parameter.get("required"):
                errors.append(f"missing {location} {parameter['name']}")
            continue
        errors.extend(contract.schema_errors(given[name], parameter["schema"]))
    if location != "header":
        errors.extend(f"unknown {location} {name}" for name in sorted(set(given) - declared))
    return errors


def load_examples(directory: Path = EXAMPLES) -> list[tuple[str, dict]]:
    paths = sorted(directory.glob("*.json"))
    return [(path.name, load(path)) for path in paths]  # type: ignore[misc]


def check_examples(contract: Contract, examples: list[tuple[str, dict]] | None = None) -> int:
    """Validate the golden examples; the only check a Draft operation has."""
    examples = load_examples() if examples is None else examples
    operations = operations_by_id(contract)
    statuses: dict[str, list[int]] = {}
    for name, example in examples:
        check_example(contract, operations, name, example)
        if example["operation_id"] is not None:
            statuses.setdefault(example["operation_id"], []).append(example["response"]["status"])
    if not examples:
        raise ContractError("no golden examples")
    check_draft_examples(operations, statuses)
    return len(examples)


def operations_by_id(contract: Contract) -> dict[str, tuple[str, dict]]:
    return {
        op["operationId"]: (template, op) for (_, template), op in contract.operations().items()
    }


def check_example(
    contract: Contract,
    operations: dict[str, tuple[str, dict]],
    name: str,
    example: dict,
    frozen: bool = False,
) -> None:
    """One golden example: an exchange of a named operation, or an unrouted request.

    A `frozen` example may name any revision of a mode profile's rotation chain.
    """
    if example["operation_id"] is None:
        check_unrouted_example(contract, name, example)
        return
    if example["operation_id"] not in operations:
        raise ContractError(f"{name}: unknown operation {example['operation_id']}")
    template, operation = operations[example["operation_id"]]
    request = example["request"]
    errors = parameter_errors(operation, contract, "header", request.get("headers", {}))
    errors += parameter_errors(operation, contract, "query", request.get("query", {}))
    if "path" in request:
        errors += parameter_errors(operation, contract, "path", request["path"])
    if "body" in request:
        body_schema = contract.resolve(operation["requestBody"])["content"]["application/json"]
        errors.extend(contract.schema_errors(request["body"], body_schema["schema"]))
    if (not errors) != example["request_valid"]:
        raise ContractError(f"{name}: request validity is not {example['request_valid']}")
    response = example["response"]
    responses = operation["responses"]
    declared = responses.get(str(response["status"]), responses.get("default", {}))
    if "body_hex" in response:
        errors = cbor_body_errors(contract, declared, response)
    else:
        errors = contract.response_errors(
            operation, response["status"], response["body"], template
        )
        errors += fork_ordinal_errors(response["body"])
        errors += mode_profile_errors(response["body"], frozen=frozen)
        errors = errors or evidence_errors(example)
    errors += contract.header_errors(declared, response.get("headers"))
    errors += removed_name_errors(example)
    errors += result_errors(example)
    errors += generation_errors(example)
    if errors:
        raise ContractError(f"{name}: response invalid: {errors[:3]}")


def cbor_body_errors(contract: Contract, declared: dict, response: dict) -> list[str]:
    """Check the `body_hex` of an example whose declared response is a CBOR byte string.

    The bytes are lower-case hex, never empty and within the `export_member_bytes` limit; the
    example states `body_hex` instead of `body`, never both.
    """
    if CBOR_MEDIA_TYPE not in contract.resolve(declared).get("content", {}):
        return [f"status {response['status']} does not answer {CBOR_MEDIA_TYPE}"]
    text = response["body_hex"]
    if "body" in response or not isinstance(text, str):
        return ["a CBOR response states body_hex and no body"]
    if not re.fullmatch(r"(?:[0-9a-f]{2})+", text):
        return ["body_hex is not lower-case hex bytes"]
    if len(text) // 2 > contract.document["x-pigloros-limits"]["export_member_bytes"]["value"]:
        return ["body_hex exceeds export_member_bytes"]
    return []


def check_unrouted_example(contract: Contract, name: str, example: dict) -> None:
    """A request no operation template matches answers the problem `unrouted_problem` names."""
    request = example["request"]
    method, path = request.get("method"), request.get("target")
    if method not in MUTATIONS | {"GET"} or not isinstance(path, str) or "?" in path:
        raise ContractError(f"{name}: an unrouted example names its method and query-free target")
    if contract.routed(path):
        raise ContractError(f"{name}: {path} is routed; name its operation")
    if example["request_valid"] is not False:
        raise ContractError(f"{name}: an unrouted request is never valid")
    response = example["response"]
    status, body = response["status"], response["body"]
    errors = contract.schema_errors(body, {"$ref": "#/components/schemas/Problem"})
    expected = unrouted_problem(path)
    if not errors and (body["code"], status) != expected:
        errors = [f"{path} answers {expected[1]} {expected[0]}"]
    if not errors:
        errors = contract.problem_errors(status, body, path, path)
    errors += contract.header_errors(
        {"$ref": "#/components/responses/Problem"}, response.get("headers")
    )
    if errors:
        raise ContractError(f"{name}: response invalid: {errors[:3]}")


# The measures the server accepts, and the identifiers it answers them with.
MEASURE_INVARIANT = {
    "state_schema_id": {"world.body.v1"},
    "field": {"pos_x", "pos_y", "pos_z", "vel_lin_x", "vel_lin_y", "vel_lin_z"},
    "unit": {"micrometre", "micrometre-per-second"},
    "conversion": {"measure-micro-v1"},
}
MAX_SAFE_INTEGER = 2**53 - 1


def members_of(body: object, name: str) -> list:
    found = body.get(name) if isinstance(body, dict) else None
    return found if isinstance(found, list) else []


def measure_errors(example: dict) -> list[str]:
    """Every measure of an accepted request and of a response is inside the server invariant."""
    measures = list(members_of(example["response"].get("body"), "measures"))
    if example["response"]["status"] < 400:
        measures += members_of(example["request"].get("body"), "measures")
    return [
        f"measures: {name} {value!r} is outside the server invariant"
        for measure in measures
        for name, value in measure.items()
        if value not in MEASURE_INVARIANT.get(name, {value})
    ]


def children(value: object) -> list | None:
    if isinstance(value, dict):
        return list(value.values())
    return value if isinstance(value, list) else None


def unsafe_integer(value: object) -> list[str]:
    if type(value) is int and abs(value) > MAX_SAFE_INTEGER:
        return [f"{value} is not a JSON-safe integer"]
    return []


def unsafe_integers(value: object) -> list[str]:
    """Integers of a body that JSON does not hold exactly."""
    nested = children(value)
    if nested is None:
        return unsafe_integer(value)
    return [error for item in nested for error in unsafe_integers(item)]


# Digests a counterfactual resource does not serve, and the receipt names they had.
REMOVED_NAMES = {
    "createFork": {"fork_plan", "ensemble_plan"},
    "createEnsemble": {"fork_plan", "ensemble_plan"},
    "getFork": {"suffix_digest"},
    "getEnsemble": {"suffix_digest"},
    "getEnsembleResult": {"result_digest"},
}


def member_names(value: object) -> set[str]:
    """The member names of every object inside `value`."""
    own = set(value) if isinstance(value, dict) else set()
    return own.union(*(member_names(item) for item in children(value) or []))


def removed_name_errors(example: dict) -> list[str]:
    removed = REMOVED_NAMES.get(example["operation_id"], set())
    found = removed & member_names(example["response"].get("body"))
    return [f"{name} is not served" for name in sorted(found)]


def result_errors(example: dict) -> list[str]:
    errors = measure_errors(example)
    if example["operation_id"] == "getEnsembleResult":
        errors += unsafe_integers(example["response"].get("body"))
    return errors


# The member list of each resource that has a `generation`; a Fork and a Replay are their own.
RESOURCE_MEMBER_LISTS = {
    "getFork": None,
    "getEnsemble": "forks",
    "getEnsembleResult": "members",
    "getReplay": None,
}
ENDED_STATES = ("complete", "incomplete", "failed", "degraded")


def generation_errors(example: dict) -> list[str]:
    """`generation` of a Fork, an ensemble, its result and a Replay is 1 plus its ended members."""
    operation_id = example["operation_id"]
    response = example["response"]
    if operation_id not in RESOURCE_MEMBER_LISTS or response["status"] != 200:
        return []
    body = response["body"]
    name = RESOURCE_MEMBER_LISTS[operation_id]
    members = [body] if name is None else members_of(body, name)
    ended = sum(member.get("state") in ENDED_STATES for member in members)
    if body.get("generation") == ended + 1:
        return []
    return [f"generation: {body.get('generation')!r} is not 1 plus the {ended} ended members"]


def fork_ordinal_errors(body: object) -> list[str]:
    """Ensemble Forks carry unique ordinals contiguous from 0 in array order.

    JSON Schema cannot state uniqueness of one member, so the examples enforce it.
    """
    forks = body.get("forks") if isinstance(body, dict) else None
    if not isinstance(forks, list) or not all(isinstance(fork, dict) for fork in forks):
        return []
    ordinals = [fork.get("ordinal") for fork in forks]
    if ordinals == list(range(len(forks))) or "ordinal" not in forks[0]:
        return []
    return [f"forks: ordinals {ordinals} are not 0..{len(forks) - 1} in order"]


def evidence_fork_errors(body: dict) -> list[str]:
    """The Forks of preview evidence, and which of them it shows."""
    forks = body["forks"]
    ordinals = [fork["fork_ordinal"] for fork in forks]
    errors = []
    if ordinals != list(range(len(forks))):
        errors.append(f"evidence: fork ordinals {ordinals} are not 0..{len(forks) - 1} in order")
    if any(fork["included"] != (fork["state"] == "complete") for fork in forks):
        errors.append("evidence: exactly the complete Forks are included")
    included = {fork["fork_ordinal"] for fork in forks if fork["included"]}
    named = {entry["fork_ordinal"] for entry in body["reactions"] + body["knowledge"]}
    if named - included - {None}:
        errors.append("evidence: a reaction or knowledge entry names a Fork that is not shown")
    return errors


def evidence_knowledge_errors(knowledge: list) -> list[str]:
    """The order of preview evidence knowledge and the changes each entry lists."""
    errors = []
    order = [(entry["fork_ordinal"], entry["entity_id"], entry["writes"]) for entry in knowledge]
    if order != sorted(order):
        errors.append("evidence: knowledge is not ordered by Fork ordinal, entity_id, then writes")
    if any(entry["changes"] is not None
           and len(entry["changes"]) != min(entry["changes_total"], 8) for entry in knowledge):
        errors.append("evidence: changes are the last 8 of changes_total")
    return errors


def evidence_errors(example: dict) -> list[str]:
    """What the preview evidence schema cannot state about one 200 answer."""
    response = example["response"]
    if example["operation_id"] != "getPreviewEvidence" or response["status"] != 200:
        return []
    body = response["body"]
    errors = evidence_fork_errors(body) + evidence_knowledge_errors(body["knowledge"])
    order = [(entry["fork_ordinal"], entry["seq"]) for entry in body["reactions"]
             if entry["fork_ordinal"] is not None]
    if order != sorted(order):
        errors.append("evidence: reactions are not ordered by Fork ordinal, then seq")
    if any(entry["inputs"] is not None and len(entry["inputs"]) != min(entry["inputs_total"], 16)
           for entry in body["reactions"]):
        errors.append("evidence: inputs are the last 16 of inputs_total")
    deleted = any(item["reason"] == "deleted" for item in body["availability"]["withheld"])
    if deleted and body["claims"]["replay_claim"] == "exact":
        errors.append("evidence: a resource with deleted parts never claims exact")
    return errors


def check_draft_examples(operations: dict, statuses: dict[str, list[int]]) -> None:
    """Every Draft operation has an example; every Draft family a positive and a fail-closed one."""
    families: dict[str, list[int]] = {}
    for operation_id, (_, operation) in operations.items():
        if operation["x-pigloros-status"] != "draft":
            continue
        if operation_id not in statuses:
            raise ContractError(f"the Draft operation {operation_id} has no golden example")
        families.setdefault(operation["tags"][0], []).extend(statuses[operation_id])
    for family, seen in sorted(families.items()):
        if not any(status < 300 for status in seen) or not any(status >= 400 for status in seen):
            raise ContractError(
                f"the Draft family {family} lacks a positive or a fail-closed example"
            )


LOWER_BOUNDS = ("minimum", "exclusiveMinimum", "minLength", "minItems", "minProperties")
UPPER_BOUNDS = ("maximum", "exclusiveMaximum", "maxLength", "maxItems", "maxProperties")
# Keywords that never change what a schema accepts.
ANNOTATIONS = {"description", "title", "examples", "$comment", "deprecated"}
# Keywords compared by a directional rule; every other keyword must stay identical.
DIRECTIONAL = {
    "$ref", "type", "enum", "const", "properties", "required", "items", "prefixItems",
    "allOf", "anyOf", "oneOf", "additionalProperties", "unevaluatedProperties",
    *LOWER_BOUNDS, *UPPER_BOUNDS,
}
REQUEST, RESPONSE = "request", "response"


def covered(kinds: frozenset[str], by: frozenset[str]) -> bool:
    """Whether every JSON type of `kinds` is accepted by `by` (an integer is a number)."""
    return all(kind in by or (kind == "integer" and "number" in by) for kind in kinds)


def accepted_types(node: dict) -> frozenset[str] | None:
    kinds = node.get("type")
    if kinds is None:
        return None
    return frozenset(kinds if isinstance(kinds, list) else [kinds])


def accepted_values(node: dict) -> frozenset[str] | None:
    if "const" in node:
        return frozenset([json.dumps(node["const"], sort_keys=True)])
    if "enum" in node:
        return frozenset(json.dumps(value, sort_keys=True) for value in node["enum"])
    return None


def widens(base: frozenset[str] | None, current: frozenset[str] | None, types: bool) -> bool:
    """Whether `current` accepts a value `base` rejected (None accepts every value)."""
    if base is None:
        return False
    if current is None:
        return True
    return not (covered(current, base) if types else current <= base)


class Compatibility:
    """Compares the current contract with its frozen baseline, direction by direction.

    A request schema must keep accepting every value it accepted; a response schema must keep
    guaranteeing every property it guaranteed. A schema reached from both directions therefore
    keeps its constraints exactly. Members may be added only as optional members. The one
    response enumeration that may widen is the `Problem` `code` of the open problem registry,
    and only by appended codes.
    """

    def __init__(self, baseline: Contract, current: Contract) -> None:
        self.baseline = baseline
        self.current = current
        self.seen: set[tuple[str, str]] = set()

    def operation(self, where: str, base: dict, current: dict) -> None:
        if current["x-pigloros-status"] != "served":
            raise ContractError(f"{where}: a frozen served operation is no longer served")
        if current["operationId"] != base["operationId"]:
            raise ContractError(f"{where}: the operationId of a frozen operation changed")
        listeners = set(current.get("x-pigloros-listeners", []))
        if not set(base.get("x-pigloros-listeners", [])) <= listeners:
            raise ContractError(f"{where}: a frozen listener no longer serves the operation")
        if current.get("security") != base.get("security"):
            raise ContractError(f"{where}: the security requirement of a frozen operation changed")
        self.parameters(where, base, current)
        self.request_body(where, base, current)
        for status, response in base["responses"].items():
            if status not in current["responses"]:
                raise ContractError(f"{where}: the frozen response {status} was removed")
            before = self.baseline.resolve(response)
            after = self.current.resolve(current["responses"][status])
            self.content(f"{where} {status}", before, after, RESPONSE)
            self.headers(f"{where} {status}", before, after)

    def headers(self, where: str, base: dict, current: dict) -> None:
        """A frozen response header stays, as guaranteed as it was (names are case-insensitive)."""
        after = {
            name.lower(): self.current.resolve(header)
            for name, header in current.get("headers", {}).items()
        }
        for name, header in base.get("headers", {}).items():
            header = self.baseline.resolve(header)
            label = f"{where} header {name}"
            if name.lower() not in after:
                raise ContractError(f"{label}: a frozen response header was removed")
            now = after[name.lower()]
            if header.get("required", False) and not now.get("required", False):
                raise ContractError(f"{label}: a required response header became optional")
            self.schema(label, schema_of(label, header), schema_of(label, now), RESPONSE)

    def parameters(self, where: str, base: dict, current: dict) -> None:
        def keyed(contract: Contract, operation: dict) -> dict[tuple[str, str], dict]:
            """Parameters by location and name; header names are case-insensitive."""
            found = {}
            for parameter in map(contract.resolve, operation.get("parameters", [])):
                name = parameter["name"]
                fold = parameter["in"] == "header"
                found[(parameter["in"], name.lower() if fold else name)] = parameter
            return found

        before, after = keyed(self.baseline, base), keyed(self.current, current)
        for key, parameter in before.items():
            label = f"{where} {key[0]} parameter {key[1]}"
            if key not in after:
                raise ContractError(f"{label}: a frozen parameter was removed")
            if after[key].get("required", False) and not parameter.get("required", False):
                raise ContractError(f"{label}: an optional parameter became required")
            before_schema = schema_of(label, parameter)
            self.schema(label, before_schema, schema_of(label, after[key]), REQUEST)
        for location, name in sorted(set(after) - set(before)):
            if after[(location, name)].get("required", False):
                raise ContractError(f"{where} {location} parameter {name}: a new required one")

    def request_body(self, where: str, base: dict, current: dict) -> None:
        before = self.baseline.resolve(base["requestBody"]) if "requestBody" in base else None
        after = self.current.resolve(current["requestBody"]) if "requestBody" in current else None
        if before is None:
            if after is not None and after.get("required", False):
                raise ContractError(f"{where}: a new required request body")
            return
        if after is None:
            raise ContractError(f"{where}: the frozen request body was removed")
        if after.get("required", False) and not before.get("required", False):
            raise ContractError(f"{where}: an optional request body became required")
        self.content(f"{where} request", before, after, REQUEST)

    def content(self, where: str, base: dict, current: dict, direction: str) -> None:
        for media, entry in base.get("content", {}).items():
            if media not in current.get("content", {}):
                raise ContractError(f"{where}: the frozen media type {media} was removed")
            self.schema(f"{where} {media}", entry["schema"], current["content"][media]["schema"],
                        direction)

    def schema(self, where: str, base: object, current: object, direction: str) -> None:
        if not isinstance(base, dict) or not isinstance(current, dict):
            if base != current:
                raise ContractError(f"{where}: a boolean schema changed")
            return
        if "$ref" in base or "$ref" in current:
            self.reference(where, base, current, direction)
        for keyword in sorted((set(base) | set(current)) - DIRECTIONAL - ANNOTATIONS):
            if base.get(keyword) != current.get(keyword):
                raise ContractError(f"{where}: {keyword} of a frozen schema changed")
        self.values(where, base, current, direction)
        self.bounds(where, base, current, direction)
        self.members(where, base, current, direction)
        for keyword in ("additionalProperties", "unevaluatedProperties"):
            before, after = base.get(keyword), current.get(keyword)
            if isinstance(before, dict) and isinstance(after, dict):
                self.schema(f"{where}/{keyword}", before, after, direction)
            elif before != after:
                raise ContractError(f"{where}: the declared handling of unknown members changed")
        for keyword in ("items", "prefixItems", "allOf", "anyOf", "oneOf"):
            before, after = base.get(keyword), current.get(keyword)
            if isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
                for index, (item, other) in enumerate(zip(before, after)):
                    self.schema(f"{where}/{keyword}/{index}", item, other, direction)
            elif isinstance(before, dict) and isinstance(after, dict):
                self.schema(f"{where}/{keyword}", before, after, direction)
            elif before != after:
                raise ContractError(f"{where}: {keyword} of a frozen schema changed shape")

    def reference(self, where: str, base: dict, current: dict, direction: str) -> None:
        if "$ref" not in base or "$ref" not in current:
            raise ContractError(f"{where}: a frozen schema reference was inlined or added")
        before = self.baseline.target(base["$ref"])
        after = self.current.target(current["$ref"])
        if before["$id"] != after["$id"]:
            raise ContractError(f"{where}: {before['$id']} became {after['$id']}")
        if (before["$id"], direction) not in self.seen:
            self.seen.add((before["$id"], direction))
            self.schema(f"{where} -> {before['$id']}", before, after, direction)

    def values(self, where: str, base: dict, current: dict, direction: str) -> None:
        for types, before, after in (
            (True, accepted_types(base), accepted_types(current)),
            (False, accepted_values(base), accepted_values(current)),
        ):
            what = "type" if types else "enumeration"
            if direction == REQUEST and widens(after, before, types):
                raise ContractError(f"{where}: a request {what} was narrowed")
            if direction == RESPONSE and widens(before, after, types):
                raise ContractError(f"{where}: a response {what} was widened")

    def bounds(self, where: str, base: dict, current: dict, direction: str) -> None:
        for keywords, sign in ((LOWER_BOUNDS, 1), (UPPER_BOUNDS, -1)):
            for keyword in keywords:
                before, after = base.get(keyword), current.get(keyword)
                tightened = after is not None and (before is None or sign * (after - before) > 0)
                loosened = before is not None and (after is None or sign * (after - before) < 0)
                if direction == REQUEST and tightened:
                    raise ContractError(f"{where}: the request bound {keyword} was tightened")
                if direction == RESPONSE and loosened:
                    raise ContractError(f"{where}: the response bound {keyword} was loosened")

    def members(self, where: str, base: dict, current: dict, direction: str) -> None:
        before, after = base.get("properties", {}), current.get("properties", {})
        required_before = set(base.get("required", []))
        required_after = set(current.get("required", []))
        for name, schema in before.items():
            if name not in after:
                raise ContractError(f"{where}: the frozen member {name} was removed")
            if base.get("$id") == PROBLEM_ID and name == "code":
                self.problem_code(f"{where}/{name}", schema, after[name], direction)
            else:
                self.schema(f"{where}/{name}", schema, after[name], direction)
        added = sorted((set(after) & required_after) - set(before))
        if added:
            raise ContractError(f"{where}: the added member {added[0]} is required")
        if direction == REQUEST and required_after - required_before:
            name = sorted(required_after - required_before)[0]
            raise ContractError(f"{where}: the request member {name} became required")
        if direction == RESPONSE and required_before - required_after:
            name = sorted(required_before - required_after)[0]
            raise ContractError(f"{where}: the response member {name} is no longer guaranteed")

    def problem_code(self, where: str, base: dict, current: dict, direction: str) -> None:
        """`Problem.code` is the open problem registry: new codes are only appended to it.

        The frozen codes stay in their frozen order, so the baseline `--freeze` writes keeps the
        order of the description. A client handles an unknown code by its HTTP status and
        `retryable`. Every keyword other than the enumeration is compared as usual; the registry
        check keeps each frozen code's type, title and statuses.
        """
        before, after = base["enum"], current.get("enum")
        if not isinstance(after, list) or after[: len(before)] != before:
            raise ContractError(
                f"{where}: a frozen problem code was removed or moved; new codes are appended"
            )
        self.schema(where, without_enum(base), without_enum(current), direction)


def without_enum(schema: dict) -> dict:
    return {keyword: value for keyword, value in schema.items() if keyword != "enum"}


def schema_of(where: str, declaration: dict) -> object:
    """The `schema` of a parameter or header; a `content` declaration is not comparable."""
    if "schema" not in declaration:
        raise ContractError(f"{where}: declares no schema, so it cannot be compared")
    return declaration["schema"]


def check_window(baseline: dict) -> None:
    if baseline.get("window") != WINDOW:
        raise ContractError(f"the compatibility baseline does not declare the window {WINDOW}")


COUNTERFACTUAL_OPERATIONS = {
    "createFork", "getFork", "createEnsemble", "getEnsemble", "getEnsembleResult"
}
ENSEMBLE_DISCLOSED = ("tier", "counterfactual_claim", "people_after_cut")
ITEM_MEMBERS = ("condition_index", "replicate_index", "control_check")
# (schema, path inside it, members it requires, optional members it declares)
FREEZE_MEMBERS = (
    ("CreateEnsembleRequest", (), ("conditions", "measures"), ()),
    (
        "CreateEnsembleRequest",
        ("properties", "conditions", "items"),
        ("label", "condition", "interventions"),
        ("replicates", "reissue_content_mode", "min_complete"),
    ),
    ("EnsembleMeasure", (), ("state_schema_id", "entity_id", "field"), ()),
    ("EnsembleResult", (), ("measures", "measures_outcome"), ()),
    ("ForkMember", (), ("counterfactual_claim",), ()),
    ("Fork", (), ("tier", "people_after_cut"), ()),
    ("Ensemble", (), ENSEMBLE_DISCLOSED, ()),
    ("Ensemble", ("properties", "forks", "items"), ITEM_MEMBERS, ()),
)


def lacking_members(node: dict, required: tuple, optional: tuple) -> list[str]:
    declared = set(node.get("properties", {}))
    kept = declared & set(node.get("required", []))
    lacking = [name for name in required if name not in kept]
    return lacking + [name for name in optional if name not in declared]


def schema_part(contract: Contract, name: str, path: tuple[str, ...]) -> dict:
    node = contract.schemas.get(name, {})
    for part in path:
        node = node.get(part, {})
    return node


def served_ids(contract: Contract) -> set[str]:
    return {
        operation["operationId"]
        for operation in contract.operations().values()
        if operation["x-pigloros-status"] == "served"
    }


def check_member_sets(contract: Contract) -> None:
    for name, path, required, optional in FREEZE_MEMBERS:
        lacking = lacking_members(schema_part(contract, name, path), required, optional)
        if lacking:
            where = "/".join((name, *path))
            raise ContractError(f"freeze: {where} lacks the member {lacking[0]}")


def check_freeze_members(contract: Contract) -> None:
    """Fork and ensemble operations are frozen only with their counterfactual members."""
    served = served_ids(contract)
    if not served & COUNTERFACTUAL_OPERATIONS:
        return
    if served & {"getEnsemble", "getEnsembleResult"} == {"getEnsemble"}:
        raise ContractError("freeze: getEnsemble is served without getEnsembleResult")
    check_member_sets(contract)


def check_compatibility(
    contract: Contract,
    baseline: dict | None = None,
    frozen: list[tuple[str, dict]] | None = None,
    require_frozen: bool = True,
) -> int:
    """The current contract keeps every frozen v1 promise; returns the frozen examples checked.

    `require_frozen` also requires every served operation to be frozen; `--freeze` checks an
    existing baseline without it before it appends.
    """
    if baseline is None:
        if not BASELINE.exists():
            raise ContractError(f"no compatibility baseline {BASELINE.name}; run with --freeze")
        baseline = load(BASELINE)  # type: ignore[assignment]
    frozen = load_examples(FROZEN_EXAMPLES) if frozen is None else frozen
    check_window(baseline)  # type: ignore[arg-type]
    base = Contract(baseline, contract.problem_types)  # type: ignore[arg-type]
    check_references(baseline, base, set(base.names))
    current_types = {entry["code"]: entry for entry in contract.problem_types["problem_types"]}
    for entry in baseline["problem_types"]:  # type: ignore[index]
        now = current_types.get(entry["code"])
        if now is None or (now["type"], now["title"]) != (entry["type"], entry["title"]):
            raise ContractError(f"the frozen problem type {entry['code']} was removed or renamed")
        if not set(entry["statuses"]) <= set(now["statuses"]):
            raise ContractError(f"a frozen status of the problem type {entry['code']} was removed")
    frozen_codes = [entry["code"] for entry in baseline["problem_types"]]  # type: ignore[index]
    if list(current_types)[: len(frozen_codes)] != frozen_codes:
        raise ContractError("a frozen problem type was moved; new problem types are appended")
    schemes = contract.document["components"].get("securitySchemes", {})
    frozen_schemes = baseline["components"].get("securitySchemes", {})  # type: ignore[index]
    for name, scheme in frozen_schemes.items():
        if schemes.get(name) != scheme:
            raise ContractError(f"the frozen security scheme {name} was removed or changed")
    check_frozen_limits(
        baseline.get("x-pigloros-limits", {}),  # type: ignore[union-attr]
        contract.document["x-pigloros-limits"],
        served_pointer_prefixes(contract),
    )
    current = contract.operations()
    comparison = Compatibility(base, contract)
    for (method, path), operation in base.operations().items():
        where = f"{method} {path}"
        if (method, path) not in current:
            raise ContractError(f"{where}: a frozen operation was removed")
        comparison.operation(where, operation, current[(method, path)])
    for (method, path), operation in current.items():
        if (
            require_frozen
            and operation["x-pigloros-status"] == "served"
            and (method, path) not in base.operations()
        ):
            raise ContractError(
                f"{method} {path}: a served operation is not frozen; run with --freeze"
            )
    operations = operations_by_id(contract)
    served = {
        operation_id
        for operation_id, (_, operation) in operations.items()
        if operation["x-pigloros-status"] == "served"
    }
    for name, example in frozen:
        if example["operation_id"] not in served | {None}:
            raise ContractError(f"{name}: a frozen example exercises no served operation")
        check_example(contract, operations, name, example, frozen=True)
    if not frozen:
        raise ContractError("no frozen compatibility examples")
    return len(frozen)


def check_frozen_limits(frozen: dict, current: dict, served: tuple[str, ...]) -> None:
    """A frozen served limit keeps its meaning; its value moves only in its direction.

    A `request` limit may only grow, a `response` limit only shrink, a `both` limit is fixed.
    Its schema keywords on served paths and schemas stay; Draft ones may change.
    """
    for name, limit in frozen.items():
        now = current.get(name)
        if now is None or now["surface"] != "served":
            raise ContractError(f"the frozen served limit {name} was removed")
        for member in ("unit", "scope", "surface", "direction"):
            if now[member] != limit[member]:
                raise ContractError(f"limit {name}: its frozen {member} changed")
        before, after = limit["enforced_by"], now["enforced_by"]
        if set(before) != set(after) or before.get("runtime") != after.get("runtime"):
            raise ContractError(f"limit {name}: its frozen enforcement changed")
        kept = {path for path in before.get("schema", []) if path.startswith(served)}
        if not kept <= set(after.get("schema", [])):
            raise ContractError(f"limit {name}: a frozen enforcing keyword was dropped")
        direction, value = limit["direction"], now["value"]
        if (direction != "request" and value > limit["value"]) or (
            direction != "response" and value < limit["value"]
        ):
            raise ContractError(f"limit {name}: a {direction} limit moved against its direction")


# Maps of a baseline that may gain entries, and the keys a frozen node may gain.
EXTENSIBLE = {
    "paths", "components", "schemas", "parameters", "responses", "securitySchemes",
    "properties", "headers", "x-pigloros-limits",
}
FROZEN_PROBLEM_CODES = "baseline/components/schemas/Problem/properties/code/enum"
BASELINE_COMMENT = (
    "Not a schema: the frozen v1 baseline of the Gateway contract (#1314). Every served "
    "operation, the components it reaches, its security schemes, the served limits and the "
    "problem registry as published. scripts/check_gateway_contract.py fails when the current "
    "contract breaks one of them; --freeze only appends entries, and CI rejects any other edit."
)


def parameter_key(parameter: dict) -> object:
    if "$ref" in parameter:
        return parameter["$ref"]
    folded = parameter["name"].lower() if parameter["in"] == "header" else parameter["name"]
    return (parameter["in"], folded)


def merge(frozen: dict, current: dict) -> None:
    """Add to a frozen node what `current` added to it: new entries of its extensible maps,
    new extensible keys and new parameters. Every frozen keyword stays as it is."""
    for key, value in current.items():
        if key not in frozen:
            if key in EXTENSIBLE:
                frozen[key] = copy.deepcopy(value)
            continue
        old = frozen[key]
        if key in EXTENSIBLE and isinstance(old, dict) and isinstance(value, dict):
            for name, entry in value.items():
                if name not in old:
                    old[name] = copy.deepcopy(entry)
                elif isinstance(old[name], dict) and isinstance(entry, dict):
                    merge(old[name], entry)
        elif key == "parameters" and isinstance(old, list) and isinstance(value, list):
            known = [parameter_key(parameter) for parameter in old]
            old.extend(
                copy.deepcopy(parameter)
                for parameter in value
                if parameter_key(parameter) not in known
            )
        elif isinstance(old, dict) and isinstance(value, dict):
            merge(old, value)
        elif isinstance(old, list) and isinstance(value, list) and len(old) == len(value):
            for item, other in zip(old, value):
                if isinstance(item, dict) and isinstance(other, dict):
                    merge(item, other)


def references(value: object) -> set[str]:
    found: set[str] = set()
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            stack.extend(item.values())
            if isinstance(item.get("$ref"), str):
                found.add(item["$ref"])
    return found


def freeze(contract: Contract, baseline: dict | None) -> dict:
    """Append to the baseline every served operation, component, security scheme, served limit
    and problem type it lacks, and every optional addition to a frozen one.

    A frozen keyword is never rewritten: promotion adds to the window, it never moves it.
    """
    frozen = copy.deepcopy(baseline) if baseline is not None else {
        "$comment": BASELINE_COMMENT,
        "contract": "urn:pigloros:gateway:v1",
        "window": WINDOW,
        "paths": {},
        "components": {"schemas": {}, "parameters": {}, "responses": {}},
        "problem_types": [],
    }
    components = contract.document["components"]
    for section, entries in frozen["components"].items():
        for name, entry in entries.items():
            if name in components.get(section, {}):
                merge(entry, components[section][name])
    for (method, path), operation in contract.operations().items():
        if operation["x-pigloros-status"] != "served":
            continue
        item = frozen["paths"].setdefault(path, {})
        if method.lower() in item:
            merge(item[method.lower()], operation)
        else:
            item[method.lower()] = copy.deepcopy(operation)
        for requirement in operation.get("security", []):
            for name in requirement:
                schemes = frozen["components"].setdefault("securitySchemes", {})
                schemes.setdefault(name, copy.deepcopy(components["securitySchemes"][name]))
    missing = True
    while missing:
        missing = False
        for reference in sorted(references([frozen["paths"], frozen["components"]])):
            if reference.startswith("#/components/"):
                kind, name = reference.removeprefix("#/components/").split("/", 1)
            else:
                kind, name = "schemas", contract.names[reference]
            section = frozen["components"].setdefault(kind, {})
            if name not in section:
                section[name] = copy.deepcopy(components[kind][name])
                missing = True
    frozen_codes = frozen["components"]["schemas"]["Problem"]["properties"]["code"]["enum"]
    frozen_codes.extend(
        code for code in contract.schemas["Problem"]["properties"]["code"]["enum"]
        if code not in frozen_codes
    )
    limits = frozen.setdefault("x-pigloros-limits", {})
    for name, limit in contract.document["x-pigloros-limits"].items():
        if limit["surface"] == "served" and name not in limits:
            limits[name] = copy.deepcopy(limit)
    codes = {entry["code"] for entry in frozen["problem_types"]}
    for entry in contract.problem_types["problem_types"]:
        if entry["code"] not in codes:
            frozen["problem_types"].append(
                {key: copy.deepcopy(entry[key]) for key in ("code", "type", "title", "statuses")}
            )
    frozen["problem_types"] = frozen.pop("problem_types")
    return frozen


def check_appended(old: object, new: object, where: str = "baseline", key: str = "") -> None:
    """`new` is `old` with entries appended only where `freeze` appends them.

    An extensible map may gain entries, a node may gain extensible keys (and a path item new
    methods), `parameters` and `problem_types` lists and the `Problem` `code` enumeration may
    gain trailing items; everything else, including every frozen value, is unchanged.
    """
    if isinstance(old, dict) and isinstance(new, dict):
        for name, value in old.items():
            if name not in new:
                raise ContractError(f"{where}/{name}: a frozen entry was removed")
            if key == "paths":
                child = "path-item"
            elif key in EXTENSIBLE and key != "components":
                child = ""
            else:
                child = name
            check_appended(value, new[name], f"{where}/{name}", child)
        added = set(new) - set(old)
        allowed = EXTENSIBLE | (set(METHODS) if key == "path-item" else set())
        if added and key not in EXTENSIBLE and not added <= allowed:
            extra = sorted(added - allowed)[0]
            raise ContractError(f"{where}: {extra} was added to a frozen entry")
        return
    if isinstance(old, list) and isinstance(new, list):
        appendable = key in ("parameters", "problem_types") or where == FROZEN_PROBLEM_CODES
        if len(new) < len(old) or (len(new) != len(old) and not appendable):
            raise ContractError(f"{where}: a frozen list was changed")
        for index, item in enumerate(old):
            check_appended(item, new[index], f"{where}/{index}")
        return
    if old != new:
        raise ContractError(f"{where}: a frozen value changed")


def check_mode_profiles(declaration: object, schema: dict) -> int:
    """The declaration is valid and sorted, holds the profiles of the rotation chains, and each
    profile names its chain predecessor as `previous_mode_profile_digest`."""
    errors = [
        f"{'/'.join(map(str, error.absolute_path)) or '$'}: {error.message}"
        for error in Draft202012Validator(schema).iter_errors(declaration)
    ]
    if errors:
        raise ContractError(f"execution-mode profile declaration: {errors[:3]}")
    profiles = declaration["profiles"]  # type: ignore[index]
    identifiers = [profile["mode_profile_id"] for profile in profiles]
    if [identifier.encode() for identifier in identifiers] != sorted(
        identifier.encode() for identifier in identifiers
    ):
        raise ContractError("execution-mode profile declaration: profiles are not sorted")
    if set(identifiers) != set(MODE_PROFILE_ROTATION_CHAINS):
        raise ContractError(
            "execution-mode profile declaration: profiles are not the rotation-chain set"
        )
    for identifier, chain in MODE_PROFILE_ROTATION_CHAINS.items():
        if not chain or len(set(chain)) != len(chain) or not all(
            re.fullmatch(r"[0-9a-f]{64}", digest) for digest in chain
        ):
            raise ContractError(
                f"{identifier}: the rotation chain is not unique lower-case 64-hex digests"
            )
    for profile in profiles:
        chain = MODE_PROFILE_ROTATION_CHAINS[profile["mode_profile_id"]]
        predecessor = chain[-2] if len(chain) > 1 else None
        if profile["previous_mode_profile_digest"] != predecessor:
            raise ContractError(
                f"execution-mode profile declaration: {profile['mode_profile_id']} does not "
                "name its rotation-chain predecessor"
            )
    return len(identifiers)


def mode_profile_errors(value: object, where: str = "$", frozen: bool = False) -> list[str]:
    """Every disclosed execution-mode profile of a body names the head of its rotation chain,
    or, in a `frozen` body, any revision of the chain."""
    errors = []
    if isinstance(value, list):
        for index, item in enumerate(value):
            errors += mode_profile_errors(item, f"{where}/{index}", frozen)
    elif isinstance(value, dict):
        identifier = value.get("mode_profile_id")
        if identifier is not None:
            chain = MODE_PROFILE_ROTATION_CHAINS.get(identifier, ())
            if value.get("mode_profile_digest") not in (chain if frozen else chain[-1:]):
                expected = "a rotation-chain" if frozen else "the head"
                errors.append(f"{where}: mode_profile_digest is not {expected} {identifier} digest")
        for key, item in value.items():
            errors += mode_profile_errors(item, f"{where}/{key}", frozen)
    return errors


def git(root: Path, *arguments: str) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(root), *arguments], capture_output=True, check=False
    )
    if result.returncode != 0:
        raise ContractError(f"git {' '.join(arguments)} failed: {result.stderr.decode().strip()}")
    return result.stdout


def check_append_only(reference: str, root: Path = ROOT) -> int:
    """`compatibility/` only gained entries since the merge base of HEAD with `reference`.

    Returns the number of frozen files compared. A frozen example is byte-for-byte unchanged;
    the baseline passes `check_appended`.
    """
    base = git(root, "merge-base", "HEAD", reference).decode().strip()
    relative = COMPATIBILITY.relative_to(ROOT).as_posix()
    listing = git(root, "ls-tree", "-r", "--name-only", base, "--", relative).decode()
    paths = listing.splitlines()
    for path in paths:
        old = git(root, "show", f"{base}:{path}")
        current = root / path
        if not current.is_file():
            raise ContractError(f"{path}: a frozen file was removed")
        if path.endswith("/baseline.json"):
            check_appended(json.loads(old), load(current))
        elif current.read_bytes() != old:
            raise ContractError(f"{path}: a frozen file was changed")
    return len(paths)


def freeze_examples(contract: Contract, source: Path = EXAMPLES,
                    target: Path = FROZEN_EXAMPLES) -> list[str]:
    """Copy each golden example of a served operation or unrouted request not yet frozen."""
    operations = operations_by_id(contract)
    target.mkdir(parents=True, exist_ok=True)
    copied = []
    for name, example in load_examples(source):
        operation_id = example["operation_id"]
        served = operation_id is None or (
            operations[operation_id][1]["x-pigloros-status"] == "served"
        )
        if served and not (target / name).exists():
            shutil.copyfile(source / name, target / name)
            copied.append(name)
    return copied


def restore(value: object, key: str | None = None) -> object:
    """Undo the conformance normalization with valid sample values."""
    if isinstance(value, dict):
        return {name: restore(item, name) for name, item in value.items()}
    if isinstance(value, list):
        return [restore(item) for item in value]
    if isinstance(value, str):
        if key in ("instance", "operation_url"):
            return value.replace("<ulid>", SAMPLE_ULID)
        return PLACEHOLDERS.get(value, value)
    return value


def exchange_errors(
    contract: Contract, method: str, concrete: str, status: int, body: object
) -> list[str]:
    """Check one expected fixture response. A request under another API major has no
    operation: it must answer the unsupported-version problem of its own path."""
    path = concrete.split("?", 1)[0]
    if unrouted_problem(path) != ("unsupported-version", 400):
        template, operation = contract.operation_for(method, concrete)
        return contract.response_errors(operation, status, body, template, path)
    errors = contract.schema_errors(body, {"$ref": "#/components/schemas/Problem"})
    if not errors and (body["code"], status) != unrouted_problem(path):
        errors = [f"{path} answers 400 unsupported-version"]
    return errors or contract.problem_errors(status, body, path, path)


def overlaid(body: object, selected: dict) -> object | None:
    """`body` with each selected member replaced, or None when it lacks one of them."""
    body = copy.deepcopy(body)
    for member, value in selected.items():
        root, *path, name = member.split("/") if member.startswith("/") else ("", member, "")
        target = body
        for part in path:
            target = target.get(part) if isinstance(target, dict) else None
        if not isinstance(target, dict) or name not in target:
            return None
        target[name] = restore(value, name)
    return body


def selected_errors(
    contract: Contract, method: str, concrete: str, status: int, selected: dict
) -> list[str]:
    """Check an expected fixture response that names only some members. Each must be a member of
    a golden example of the operation and status, and the example must stay valid with the
    expected values in place of its own."""
    if not selected:
        return ["an expected body selects no member"]
    template, operation = contract.operation_for(method, concrete)
    failures = []
    for name, example in load_examples():
        response = example["response"]
        answers = (example["operation_id"], response["status"])
        if answers != (operation["operationId"], status):
            continue
        body = overlaid(response.get("body"), selected)
        if body is None:
            failures.append(f"{name} lacks a selected member")
            continue
        errors = contract.response_errors(operation, status, body, template, concrete)
        if not errors:
            return []
        failures.append(f"{name}: {errors[0]}")
    return failures or [f"no golden example answers {status}"]


def check_fixtures(
    contract: Contract, inputs: Path = FIXTURE_INPUTS, oracles: Path = FIXTURE_ORACLES
) -> int:
    """Validate every expected exchange; every input and oracle names the mode-profile heads."""
    oracle_paths = sorted(oracles.glob("*.json"))
    if not oracle_paths:
        raise ContractError("no gateway-client-conformance oracles")
    for path in oracle_paths:
        errors = mode_profile_errors(load(path))
        if errors:
            raise ContractError(f"oracle {path.name}: {errors[:3]}")
    count = 0
    for path in sorted(inputs.glob("*.json")):
        payload = load(path)
        errors = mode_profile_errors(payload)
        if errors:
            raise ContractError(f"{path.name}: {errors[:3]}")
        for subcase in payload["subcases"]:
            for index, exchange in enumerate(subcase["exchanges"], start=1):
                where = f"{path.name} {subcase['id']} exchange {index}"
                expect = exchange["expect"]
                if "refused" in expect:
                    continue
                if not isinstance(expect["body"], dict):
                    raise ContractError(f"{where}: every contract response is JSON")
                concrete = (
                    exchange["path"]
                    .replace("{timeline}", SAMPLE_ULID)
                    .replace("{room}", SAMPLE_ULID)
                    .replace("{erasure}", SAMPLE_ULID)
                    .replace("{export}", SAMPLE_ULID)
                )
                method, status = exchange["method"], expect["status"]
                if "selected" in expect["body"]:
                    chosen = expect["body"]["selected"]
                    errors = selected_errors(contract, method, concrete, status, chosen)
                else:
                    body = restore(expect["body"]["json"])
                    errors = exchange_errors(contract, method, concrete, status, body)
                if errors:
                    raise ContractError(f"{where}: {errors[:3]}")
                count += 1
    if count == 0:
        raise ContractError("no gateway-client-conformance exchanges")
    return count


def write_baseline(contract: Contract, path: Path = BASELINE) -> None:
    """Append the served contract the baseline at `path` does not hold yet.

    An existing baseline must already be kept: freezing never records a breaking change.
    """
    check_freeze_members(contract)
    baseline = load(path) if path.exists() else None
    if baseline is not None:
        check_compatibility(contract, baseline, require_frozen=False)  # type: ignore[arg-type]
    frozen = freeze(contract, baseline)  # type: ignore[arg-type]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(frozen, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    if not (arguments in ([], ["--freeze"]) or (len(arguments) == 2 and arguments[0] == APPEND)):
        print(f"usage: check_gateway_contract.py [--freeze | {APPEND} <git-ref>]", file=sys.stderr)
        return 2
    try:
        contract = Contract(load(OPENAPI), load(PROBLEM_TYPES))  # type: ignore[arg-type]
        check_description(contract)
        check_registry(contract)
        schema = load(MODE_PROFILES_SCHEMA)
        profiles = check_mode_profiles(load(MODE_PROFILES), schema)  # type: ignore[arg-type]
        examples = check_examples(contract)
        exchanges = check_fixtures(contract)
        if arguments == ["--freeze"]:
            write_baseline(contract)
            freeze_examples(contract)
        frozen = check_compatibility(contract)
        compared = check_append_only(arguments[1]) if arguments[:1] == [APPEND] else 0
    except ContractError as error:
        print(f"gateway contract check failed: {error}", file=sys.stderr)
        return 1
    drafts = sum(op["x-pigloros-status"] == "draft" for op in contract.operations().values())
    limits = len(contract.document["x-pigloros-limits"])
    print(
        f"Gateway v1 contract OK: {examples} examples, {exchanges} served exchanges, "
        f"{drafts} Draft operations, {limits} limits, {profiles} execution-mode profiles, "
        f"{frozen} frozen v1 examples, "
        f"{compared} frozen files compared with the merge base."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
