"""Write a copy of the contract as a later, compatible v1 revision might publish it.

Everything added is allowed by README "Compatibility" rule 5: optional members
(in the schemas and in the examples), operations, an optional parameter, a
response and a problem type.
"""
import copy
import glob
import json
import os
import shutil
from pathlib import Path

MEMBER = "added_in_a_later_revision"
NEW_CODE = "added-problem-type"


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write(path, value):
    Path(path).write_text(json.dumps(value), encoding="utf-8")


def add_to_schemas(node):
    """An optional member on every object schema that lists its members."""
    if isinstance(node, list):
        for item in node:
            add_to_schemas(item)
    elif isinstance(node, dict):
        for key, value in node.items():
            # Conditions say when something applies; a new member adds none.
            if key not in ("if", "not", "const", "enum", "default", "examples"):
                add_to_schemas(value)
        if node.get("type") == "object" and node.get("properties"):
            node["properties"][MEMBER] = {"type": "string"}


def add_to_value(node):
    if isinstance(node, list):
        for item in node:
            add_to_value(item)
    elif isinstance(node, dict):
        for key, value in node.items():
            # Schema-less values and open maps are not ours to extend.
            if key not in ("payload", "value", "bound_inputs"):
                add_to_value(value)
        node[MEMBER] = "x"


def make(source, target):
    shutil.copytree(source, target)
    target = Path(target)

    spec = read(target / "openapi.json")
    add_to_schemas(spec["components"]["schemas"])
    spec["components"]["schemas"]["Problem"]["properties"]["code"]["enum"].append(NEW_CODE)
    existing = spec["paths"]["/v1/forks/{fork_id}"]["get"]
    # Listed first, and matching the same requests as an existing template.
    overlapping = {"/v1/forks/{other_name}": {"get": dict(existing, operationId="addedOverlappingRead")}}
    added = {"/v1/added": {"post": dict(existing, operationId="addedOperation")}}
    spec["paths"] = {**overlapping, **spec["paths"], **added}
    for path, item in spec["paths"].items():
        for operation in item.values():
            if operation["operationId"] == "submitAction":
                operation["parameters"].append({"name": "x-added", "in": "header", "required": False,
                                                "schema": {"type": "string"}})
            if operation["operationId"] == "createTimeline":
                operation["responses"]["200"] = copy.deepcopy(operation["responses"]["201"])
    write(target / "openapi.json", spec)

    registry = read(target / "problem-types.json")
    registry["problem_types"].append({"code": NEW_CODE, "type": "urn:pigloros:gateway:v1:problem:" + NEW_CODE,
                                      "title": "Added", "statuses": [409], "description": "Added."})
    write(target / "problem-types.json", registry)

    for path in glob.glob(str(target / "**" / "examples" / "*.json"), recursive=True):
        data = read(path)
        body = data["response"].get("body")
        if isinstance(body, (dict, list)):
            add_to_value(body)
        request = data["request"].get("body")
        if data["request_valid"] and isinstance(request, dict):
            add_to_value(request)
        write(path, data)

    new = read(target / "examples" / "not-found-unrouted-path.json")
    new["name"] = "added-problem"
    new["response"]["status"] = 409
    new["response"]["body"].update(code=NEW_CODE, status=409, type="urn:pigloros:gateway:v1:problem:" + NEW_CODE)
    write(os.path.join(target, "examples", "added-problem.json"), new)
