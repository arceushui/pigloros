"""The client's tables against the contract's files."""
import glob
import unittest

from pigloros_client import problems, shapes
from pigloros_client.api import OPERATIONS, DRAFT_OPERATIONS

from .stub import CONTRACT, OPENAPI, load


def contract_operations():
    for path, item in OPENAPI["paths"].items():
        for method, operation in item.items():
            if method in ("get", "post"):
                yield method.upper(), path, operation


class OperationTable(unittest.TestCase):
    def test_every_served_and_draft_operation_is_covered(self):
        served = {o["operationId"] for _, _, o in contract_operations() if o["x-pigloros-status"] == "served"}
        draft = {o["operationId"] for _, _, o in contract_operations() if o["x-pigloros-status"] == "draft"}
        self.assertEqual(served, set(OPERATIONS))
        self.assertEqual(draft, set(DRAFT_OPERATIONS))

    def test_actor_header_is_sent_exactly_where_it_is_declared(self):
        for _, _, operation in contract_operations():
            name = operation["operationId"]
            if name in OPERATIONS and not OPERATIONS[name].public:
                declared = any(p.get("name") == "x-piglor-actor-entity" for p in operation.get("parameters", []))
                self.assertEqual(OPERATIONS[name].actor, declared, name)

    def test_method_path_statuses_and_keys(self):
        for method, path, operation in contract_operations():
            name = operation["operationId"]
            if name not in OPERATIONS:
                self.assertEqual(DRAFT_OPERATIONS[name], (method, path))
                continue
            mine = OPERATIONS[name]
            self.assertEqual((mine.method, mine.path), (method, path), name)
            self.assertEqual(set(mine.ok), {int(s) for s in operation["responses"] if s.startswith("2")}, name)
            keyed = any(p.get("$ref", "").endswith("/IdempotencyKey") for p in operation.get("parameters", []))
            self.assertEqual(mine.keyed, keyed, name)
            for status in mine.ok:
                content = operation["responses"][str(status)]["content"]
                self.assertIn(mine.media, content, name)
                if mine.schema:
                    ref = content[mine.media]["schema"]["$ref"]
                    self.assertIn(ref.rsplit("/", 1)[-1].rsplit(":", 1)[-1].replace("-", "").lower(),
                                  (mine.schema.lower(), "eventview" if mine.schema == "EventView" else "event"), name)


class Tables(unittest.TestCase):
    def test_every_problem_type_has_plain_words(self):
        codes = {p["code"] for p in load("problem-types.json")["problem_types"]}
        self.assertEqual(codes, set(problems.MEANINGS))

    def test_schema_copy_matches_the_contract(self):
        published = OPENAPI["components"]["schemas"]
        ids = {schema.get("$id"): name for name, schema in published.items()}

        def strip(node):
            if isinstance(node, list):
                return [strip(x) for x in node]
            if not isinstance(node, dict):
                return node
            out = {}
            for key, value in node.items():
                if key in ("description", "title", "$id", "$comment", "$schema", "examples") or key.startswith("x-"):
                    continue
                if key == "$ref":
                    out[key] = ids.get(value) or value.split("/")[-1]
                elif key in ("properties", "$defs", "patternProperties", "dependentSchemas"):
                    out[key] = {name: strip(sub) for name, sub in value.items()}
                elif key in ("const", "enum", "required", "default"):
                    out[key] = value
                else:
                    out[key] = strip(value)
            return out

        self.assertEqual(shapes.SCHEMAS, {name: strip(schema) for name, schema in published.items()})

    def test_every_example_answer_passes_the_shape_checks(self):
        files = glob.glob(str(CONTRACT / "examples" / "*.json")) + glob.glob(
            str(CONTRACT / "compatibility" / "examples" / "*.json"))
        self.assertGreater(len(files), 200)
        checked = 0
        for path in files:
            data = load(path)
            response, name = data["response"], data["operation_id"]
            if "body" not in response:
                continue
            with self.subTest(path=path):
                if response["status"] >= 400:
                    shapes.check(shapes.SCHEMAS["Problem"], response["body"])
                elif name in OPERATIONS:
                    self.assertEqual(shapes.validate(OPERATIONS[name].schema, response["body"]), response["body"])
                checked += 1
        self.assertGreater(checked, 200)

    def test_unknown_members_are_dropped_and_missing_ones_refused(self):
        body = dict(load("examples/session-local.json")["response"]["body"])
        self.assertNotIn("added_later", shapes.validate("Session", dict(body, added_later=1)))
        del body["grants"]
        with self.assertRaises(shapes.ShapeError):
            shapes.validate("Session", body)

    def test_unavailable_calibration_cannot_carry_a_score(self):
        body = load("examples/decision-preview-committed.json")["response"]["body"]
        hostile = dict(body, calibration=dict(body["calibration"], brier_micro=1, score=0.9))
        self.assertEqual(shapes.validate("DecisionPreview", hostile)["calibration"], body["calibration"])
