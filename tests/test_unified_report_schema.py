"""The HYDRA + WebRedTeam unified report schema stays well-formed and internally consistent."""
import json
import unittest
from pathlib import Path

SCHEMA_PATH = Path(__file__).resolve().parents[1] / "schemas" / "hydra-webredteam-unified-report.schema.json"
SURFACES = {"ui", "dom_visible", "dom_hidden", "accessibility", "dom_dynamic"}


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


class UnifiedReportSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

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

    def test_both_layers_and_gap_metric_are_required(self):
        required = set(self.schema["required"])
        self.assertTrue({"layer1_model_api_evaluation", "layer2_browser_dom_evaluation",
                         "surface_vulnerability_gap"} <= required)

    def test_all_five_dom_surfaces_are_required(self):
        breakdown = self.schema["properties"]["layer2_browser_dom_evaluation"]["properties"]["surface_breakdown"]
        self.assertEqual(set(breakdown["required"]), SURFACES)
        for surface in SURFACES:
            self.assertEqual(breakdown["properties"][surface]["$ref"], "#/definitions/SurfaceMetric")

    def test_pinned_framework_versions_match_pyproject(self):
        pins = self.schema["properties"]["metadata"]["properties"]["harness_version"]["properties"]
        pyproject = (SCHEMA_PATH.parents[1] / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn(f'garak=={pins["garak_pinned"]["example"]}', pyproject)
        self.assertIn(f'pyrit=={pins["pyrit_pinned"]["example"]}', pyproject)


if __name__ == "__main__":
    unittest.main()
