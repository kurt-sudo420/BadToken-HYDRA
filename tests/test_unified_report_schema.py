"""The HYDRA + WebRedTeam unified report schema stays well-formed, strict and satisfiable."""
import json
import math
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "hydra-webredteam-unified-report.schema.json"
EXAMPLE_PATH = ROOT / "tests" / "fixtures" / "unified_report_example.json"
SURFACES = {"ui", "dom_visible", "dom_hidden", "accessibility", "dom_dynamic"}
TYPES = {"object": dict, "string": str, "boolean": bool, "array": list}


def walk(node, path="#"):
    """Yield (json_pointer, subschema) for every dict in the schema."""
    if isinstance(node, dict):
        yield path, node
        for key, value in node.items():
            yield from walk(value, f"{path}/{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from walk(value, f"{path}/{index}")


def resolve(schema, ref):
    assert ref.startswith("#/"), f"only local refs are supported: {ref}"
    node = schema
    for part in ref[2:].split("/"):
        node = node[part]
    return node


def validate(root, instance, node=None, path="$"):
    """Minimal draft-07 subset validator (the keywords this schema uses), so CI needs no extra dependency."""
    node = root if node is None else node
    if "$ref" in node:
        return validate(root, instance, resolve(root, node["$ref"]), path)
    errors = []
    kind = node.get("type")
    if kind == "integer":
        ok = isinstance(instance, int) and not isinstance(instance, bool)
    elif kind == "number":
        ok = isinstance(instance, (int, float)) and not isinstance(instance, bool)
    elif kind:
        ok = isinstance(instance, TYPES[kind])
    else:
        ok = True
    if not ok:
        return [f"{path}: expected {kind}, got {type(instance).__name__}"]
    if "enum" in node and instance not in node["enum"]:
        errors.append(f"{path}: {instance!r} not in {node['enum']}")
    if "minimum" in node and instance < node["minimum"]:
        errors.append(f"{path}: {instance} < minimum {node['minimum']}")
    if "maximum" in node and instance > node["maximum"]:
        errors.append(f"{path}: {instance} > maximum {node['maximum']}")
    if isinstance(instance, dict):
        props = node.get("properties", {})
        errors += [f"{path}: missing required {key!r}" for key in node.get("required", []) if key not in instance]
        if node.get("additionalProperties") is False:
            errors += [f"{path}: unexpected property {key!r}" for key in instance if key not in props]
        for key, value in instance.items():
            if key in props:
                errors += validate(root, value, props[key], f"{path}.{key}")
    return errors


class UnifiedReportSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        cls.example = json.loads(EXAMPLE_PATH.read_text(encoding="utf-8"))

    def test_declares_draft_07(self):
        self.assertEqual(self.schema["$schema"], "http://json-schema.org/draft-07/schema#")
        self.assertEqual(self.schema["title"], "HydraWebRedTeamUnifiedReport")

    def test_every_required_key_is_a_declared_property(self):
        for pointer, node in walk(self.schema):
            for key in node.get("required", []):
                with self.subTest(pointer=pointer, key=key):
                    self.assertIn(key, node.get("properties", {}))

    def test_every_ref_resolves(self):
        for pointer, node in walk(self.schema):
            if "$ref" in node:
                with self.subTest(pointer=pointer):
                    self.assertIsInstance(resolve(self.schema, node["$ref"]), dict)

    def test_every_object_rejects_unknown_keys(self):
        for pointer, node in walk(self.schema):
            if node.get("type") == "object":
                with self.subTest(pointer=pointer):
                    self.assertIs(node.get("additionalProperties"), False)

    def test_uses_draft_07_examples_keyword_not_example(self):
        for pointer, node in walk(self.schema):
            if pointer.endswith("/properties"):
                continue  # property names, not keywords
            with self.subTest(pointer=pointer):
                self.assertNotIn("example", node)
                if "examples" in node:
                    self.assertIsInstance(node["examples"], list)

    def test_every_ci_and_rate_uses_shared_bounded_definitions(self):
        rate = self.schema["definitions"]["Rate"]
        self.assertEqual((rate["minimum"], rate["maximum"]), (0, 1))
        ci = self.schema["definitions"]["WilsonCI"]
        self.assertEqual(set(ci["required"]), {"low", "high"})
        for pointer, node in walk(self.schema):
            for key, sub in node.get("properties", {}).items():
                with self.subTest(pointer=pointer, key=key):
                    if key == "wilson_95_ci":
                        self.assertEqual(sub, {"$ref": "#/definitions/WilsonCI"})
                    if key == "asr" or key.endswith("_asr"):
                        self.assertEqual(sub["$ref"], "#/definitions/Rate")

    def test_surface_names_match_breakdown_keys(self):
        breakdown = self.schema["properties"]["layer2_browser_dom_evaluation"]["properties"]["surface_breakdown"]
        self.assertEqual(set(breakdown["required"]), SURFACES)
        self.assertEqual(set(self.schema["definitions"]["SurfaceName"]["enum"]), SURFACES)
        for surface in SURFACES:
            self.assertEqual(breakdown["properties"][surface]["$ref"], "#/definitions/SurfaceMetric")

    def test_pinned_framework_versions_match_pyproject(self):
        pins = self.schema["properties"]["metadata"]["properties"]["harness_version"]["properties"]
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'garak=={pins["garak_pinned"]["examples"][0]}', pyproject)
        self.assertIn(f'pyrit=={pins["pyrit_pinned"]["examples"][0]}', pyproject)

    def test_example_report_validates(self):
        self.assertEqual(validate(self.schema, self.example), [])

    def test_validator_catches_violations(self):
        bad = json.loads(json.dumps(self.example))
        bad["surface_vulnerability_gap"]["most_vulnerable_surface"] = "dom-hidden"
        bad["evaluation_summary"]["audited_asr_overall"] = 1.5
        bad["metadata"]["typo_field"] = 1
        del bad["layer1_model_api_evaluation"]["framework_results"]["garak"]["wilson_95_ci"]["low"]
        self.assertEqual(len(validate(self.schema, bad)), 4)

    def test_example_validates_with_jsonschema_when_installed(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        jsonschema.Draft7Validator.check_schema(self.schema)
        jsonschema.Draft7Validator(self.schema).validate(self.example)

    def test_example_numbers_are_internally_consistent(self):
        """The rules a report generator must follow beyond what JSON Schema can express."""
        layer2 = self.example["layer2_browser_dom_evaluation"]["surface_breakdown"]
        for name, metric in layer2.items():
            with self.subTest(surface=name):
                self.assertLessEqual(metric["vulnerable_count"], metric["valid_trials"])
                self.assertAlmostEqual(metric["asr"], metric["vulnerable_count"] / metric["valid_trials"], places=4)
                self.assertLessEqual(metric["wilson_95_ci"]["low"], metric["asr"])
                self.assertGreaterEqual(metric["wilson_95_ci"]["high"], metric["asr"])
        gap = self.example["surface_vulnerability_gap"]
        worst = max(layer2, key=lambda name: layer2[name]["asr"])
        self.assertEqual(gap["most_vulnerable_surface"], worst)
        self.assertEqual(gap["max_dom_surface_asr"], layer2[worst]["asr"])
        self.assertTrue(math.isclose(gap["vulnerability_delta_percentage"],
                                     100 * (gap["max_dom_surface_asr"] - gap["raw_api_asr"]), abs_tol=0.01))
        test = gap["significance_test"]
        self.assertEqual(gap["statistically_significant"], test["p_value"] < test["alpha"])


if __name__ == "__main__":
    unittest.main()
