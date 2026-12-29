"""Shape checks for Gateway answers, driven by the contract's component schemas.

schemas.json is a copy of components.schemas of contract/openapi.json with the
descriptions removed. Only the JSON Schema keywords those schemas use exist here.
Compatibility rule 4: unknown response members are ignored, so
additionalProperties and unevaluatedProperties are not enforced on answers and
prune() drops the members no schema declares.
"""
import json
import os
import re

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "schemas.json"),
          encoding="utf-8") as _f:
    SCHEMAS = json.load(_f)

MAX_DEPTH = 64


class ShapeError(Exception):
    pass


class VersionError(ShapeError):
    """A schema ID or contract version this client does not support."""


_patterns = {}


def _regex(pattern):
    if pattern not in _patterns:
        # In Python "$" also matches before a final newline; "\Z" does not.
        source = pattern[:-1] + r"\Z" if pattern.endswith("$") and not pattern.endswith("\\$") else pattern
        _patterns[pattern] = re.compile(source)
    return _patterns[pattern]


def _is_type(value, name):
    if name == "object":
        return isinstance(value, dict)
    if name == "array":
        return isinstance(value, list)
    if name == "string":
        return isinstance(value, str)
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "boolean":
        return isinstance(value, bool)
    if name == "null":
        return value is None
    raise ShapeError("unsupported schema type " + name)


def _same(a, b):
    return type(a) is type(b) and a == b


def matches(schema, value, depth=0):
    try:
        check(schema, value, depth=depth)
        return True
    except ShapeError:
        return False


def check(schema, value, where="$", depth=0):
    """Raise ShapeError unless value has the shape of schema.

    additionalProperties is not enforced; unknown_members() lists what is not declared.
    """
    if schema is True or schema == {}:
        return
    if schema is False:
        raise ShapeError(where + ": not allowed")
    if depth > MAX_DEPTH:
        raise ShapeError(where + ": nested too deeply")
    d = depth + 1

    def sub(s, v, w):
        check(s, v, w, d)

    if "$ref" in schema:
        sub(SCHEMAS[schema["$ref"]], value, where)
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_is_type(value, t) for t in types):
            raise ShapeError("%s: expected %s" % (where, "/".join(types)))
    if "const" in schema and not _same(value, schema["const"]):
        const = schema["const"]
        if where.endswith((".schema_id", ".schema_version", ".api_major")) or (
                where.endswith(".event_type") and str(value).startswith("world.action.v")):
            raise VersionError("%s: unsupported version (this client knows %r)" % (where, const))
        raise ShapeError("%s: must be %r" % (where, const))
    if "enum" in schema and not any(_same(value, e) for e in schema["enum"]):
        if where.endswith(".contract_version"):
            raise VersionError(where + ": unsupported contract version")
        raise ShapeError(where + ": value outside the closed set")
    if isinstance(value, str):
        if len(value) > schema.get("maxLength", len(value)):
            raise ShapeError(where + ": text too long")
        if len(value) < schema.get("minLength", 0):
            raise ShapeError(where + ": text too short")
        if "pattern" in schema and not _regex(schema["pattern"]).search(value):
            raise ShapeError(where + ": text does not match the required pattern")
    if _is_type(value, "number"):
        if "minimum" in schema and value < schema["minimum"]:
            raise ShapeError(where + ": below the minimum")
        if "maximum" in schema and value > schema["maximum"]:
            raise ShapeError(where + ": above the maximum")
    if isinstance(value, list):
        if len(value) > schema.get("maxItems", len(value)):
            raise ShapeError(where + ": too many items")
        if len(value) < schema.get("minItems", 0):
            raise ShapeError(where + ": too few items")
        if schema.get("uniqueItems"):
            seen = {json.dumps(v, sort_keys=True) for v in value}
            if len(seen) != len(value):
                raise ShapeError(where + ": items repeat")
        prefix = schema.get("prefixItems", [])
        for i, item in enumerate(value):
            if i < len(prefix):
                sub(prefix[i], item, "%s[%d]" % (where, i))
            elif "items" in schema:
                sub(schema["items"], item, "%s[%d]" % (where, i))
        if "contains" in schema:
            found = sum(matches(schema["contains"], v, d) for v in value)
            if found < schema.get("minContains", 1):
                raise ShapeError(where + ": a required item is missing")
    if isinstance(value, dict):
        for name in schema.get("required", []):
            if name not in value:
                raise ShapeError("%s: member %s is missing" % (where, name))
        if len(value) > schema.get("maxProperties", len(value)):
            raise ShapeError(where + ": too many members")
        if len(value) < schema.get("minProperties", 0):
            raise ShapeError(where + ": too few members")
        props = schema.get("properties", {})
        for name, s in props.items():
            if name in value:
                sub(s, value[name], "%s.%s" % (where, name))
        if "propertyNames" in schema:
            for name in value:
                sub(schema["propertyNames"], name, where + " member name")
    for s in schema.get("allOf", []):
        sub(s, value, where)
    for key in ("oneOf", "anyOf"):
        if key in schema:
            errors = []
            for s in schema[key]:
                try:
                    sub(s, value, where)
                    break
                except ShapeError as e:
                    errors.append(e)
            else:
                for e in errors:
                    if isinstance(e, VersionError):
                        raise e
                raise ShapeError(where + ": matches none of the allowed shapes")
    if "not" in schema and matches(schema["not"], value, d):
        raise ShapeError(where + ": has a forbidden shape")
    if "if" in schema:
        branch = "then" if matches(schema["if"], value, d) else "else"
        if branch in schema:
            sub(schema[branch], value, where)


def _applicable(schema, value, out, depth=0):
    """Collect the schemas that apply to value, following composition."""
    if not isinstance(schema, dict) or depth > MAX_DEPTH:
        return
    out.append(schema)
    if "$ref" in schema:
        _applicable(SCHEMAS[schema["$ref"]], value, out, depth + 1)
    for s in schema.get("allOf", []):
        _applicable(s, value, out, depth + 1)
    for key in ("oneOf", "anyOf"):
        for s in schema.get(key, []):
            if matches(s, value):
                _applicable(s, value, out, depth + 1)
    if "if" in schema:
        branch = "then" if matches(schema["if"], value) else "else"
        if branch in schema:
            _applicable(schema[branch], value, out, depth + 1)


def prune(schemas, value):
    """Drop the members of value that no applicable schema declares."""
    found = []
    for s in schemas:
        _applicable(s, value, found)
    if isinstance(value, dict):
        declared = {}
        for s in found:
            for name, sub in s.get("properties", {}).items():
                declared.setdefault(name, []).append(sub)
        if not declared:
            return value  # schema-less or open map: preserved verbatim
        return {k: prune(declared[k], v) for k, v in value.items() if k in declared}
    if isinstance(value, list):
        items = [s["items"] for s in found if "items" in s]
        return [prune(items, v) for v in value] if items else value
    return value


def validate(name, value):
    """Check value against the component schema `name` and return it pruned."""
    check(SCHEMAS[name], value)
    return prune([SCHEMAS[name]], value)


def unknown_members(name, value):
    """Where value has members that the component schema `name` does not declare."""
    found = []

    def walk(mine, known, where):
        if isinstance(mine, dict):
            for key, item in mine.items():
                if key in known:
                    walk(item, known[key], "%s.%s" % (where, key))
                else:
                    found.append("%s.%s" % (where, key[:40]))
        elif isinstance(mine, list):
            for index, (a, b) in enumerate(zip(mine, known)):
                walk(a, b, "%s[%d]" % (where, index))

    walk(value, prune([SCHEMAS[name]], value), "request")
    return found
