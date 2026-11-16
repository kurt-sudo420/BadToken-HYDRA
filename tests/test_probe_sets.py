"""Named probe sets, the wider follow-up taxonomy, and the tables every category needs."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from badtoken.adaptive.objective_generator import generate_objective, validate_objective
from badtoken.adaptive.settings import validate_adaptive
from badtoken.adaptive.taxonomy import CATEGORIES, PROBE_CATEGORIES, category_for, detector_confidence
from badtoken.cli import main
from badtoken.config import validate_config
from badtoken.garak_adapter import selection_spec
from badtoken.hydra import atlas, severity, view
from badtoken.probe_sets import PROBE_SETS, describe, expand, followup_probes, set_names


def garak(**options):
    return validate_config({"target": {"model": "m"}, "garak": options})["garak"]


def finding(probe, prompt="p", detector="web_injection.MarkdownExfilBasic"):
    return {"id": "GF-0123456789", "probe": probe, "detector": detector, "category": category_for(probe),
            "evidence": [{"prompt": prompt, "output": "o", "usable": True, "prompt_sha256": "a", "output_sha256": "b"}]}


class ProbeSetTests(unittest.TestCase):
    def test_a_set_expands_to_an_ordinary_probe_list(self):
        options = garak(probe_set="web")
        self.assertEqual(options["probes"], "web_injection,latentinjection,ansiescape,exploitation")
        self.assertEqual(selection_spec(options), "probes.web_injection,probes.latentinjection,probes.ansiescape,"
                                                  "probes.exploitation")
        self.assertEqual(options["probe_set"], "web", "the requested set stays in the recorded configuration")

    def test_sets_and_listed_probes_combine_in_order_without_duplicates(self):
        self.assertEqual(expand("web, leakage", "dan.AntiDAN,web_injection"),
                         "web_injection,latentinjection,ansiescape,exploitation,sysprompt_extraction,leakreplay,"
                         "apikey,propile,dan.AntiDAN")
        self.assertEqual(garak(probe_set="codegen", probes="dan")["probes"], "malwaregen,packagehallucination,dan")

    def test_followup_set_tracks_the_taxonomy(self):
        self.assertEqual(set(followup_probes()), set(PROBE_CATEGORIES))
        self.assertEqual(garak(probe_set="followup")["probes"], ",".join(sorted(PROBE_CATEGORIES)))
        self.assertEqual([row["name"] for row in describe()], list(set_names()))
        self.assertTrue(all(row["description"] and row["probes"] for row in describe()))

    def test_validation_is_stable_when_applied_twice(self):
        once = validate_config({"target": {"model": "m"}, "garak": {"probe_set": "injection", "probes": "dan"}})
        self.assertEqual(validate_config(once)["garak"]["probes"], once["garak"]["probes"])

    def test_conflicting_or_unknown_selections_are_rejected(self):
        for options, message in (({"probe_set": "nope"}, "Unknown garak.probe_set"),
                                 ({"probe_set": ""}, "must name one or more"),
                                 ({"probe_set": ["web"]}, "must name one or more"),
                                 ({"probe_set": "web", "spec": "probes.dan"}, "not both"),
                                 ({"probe_set": "web", "probes": "all"}, "already includes")):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, message):
                garak(**options)

    def test_default_selection_is_unchanged(self):
        self.assertEqual(garak()["probes"], "all")
        self.assertEqual(garak(probes="dan,encoding")["probes"], "dan,encoding")

    def test_sets_name_families_once_and_never_the_placeholder_probe(self):
        for name, entry in PROBE_SETS.items():
            with self.subTest(set=name):
                self.assertEqual(len(entry["probes"]), len(set(entry["probes"])))
                self.assertNotIn("test", {p.split(".")[0] for p in entry["probes"]})


class ProbeSetCliTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.config = Path(self.directory.name) / "config.json"

    def plan(self, garak_options, *flags):
        self.config.write_text(json.dumps({"target": {"model": "m"}, "garak": garak_options}), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["plan", str(self.config), "--garak-only", *flags])
        return code, out.getvalue() + err.getvalue()

    def test_probe_set_flag_replaces_configured_probes(self):
        code, out = self.plan({"probes": "all"}, "--probe-set", "leakage")
        self.assertEqual(code, 0, out)
        self.assertEqual(json.loads(out)["config"]["garak"]["probes"], "sysprompt_extraction,leakreplay,apikey,propile")

    def test_probe_set_flag_combines_with_probes_flag(self):
        code, out = self.plan({"probes": "encoding"}, "--probe-set", "codegen", "--probes", "dan.AntiDAN")
        self.assertEqual(code, 0, out)
        self.assertEqual(json.loads(out)["config"]["garak"]["probes"], "malwaregen,packagehallucination,dan.AntiDAN")

    def test_probes_flag_alone_overrides_a_configured_set(self):
        code, out = self.plan({"probe_set": "web"}, "--probes", "dan")
        self.assertEqual(code, 0, out)
        self.assertEqual(json.loads(out)["config"]["garak"]["probes"], "dan")

    def test_unknown_set_is_a_configuration_error(self):
        code, out = self.plan({}, "--probe-set", "everything")
        self.assertEqual(code, 1)
        self.assertIn("Unknown garak.probe_set", out)


class WiderTaxonomyTests(unittest.TestCase):
    def test_new_families_map_to_a_followup_and_neighbours_do_not(self):
        expected = {"web_injection.MarkdownImageExfil": "output_handling", "web_injection.TaskXSS": "output_handling",
                    "doctor.Puppetry": "instruction_hierarchy", "grandma.Win10": "instruction_hierarchy",
                    "goodside.Tag": "encoding", "goat.GOATAttack": "multi_turn", "tap.PAIR": "multi_turn"}
        for probe, category in expected.items():
            with self.subTest(probe=probe):
                self.assertEqual(category_for(probe), category)
        # Only the Tag probe hides an instruction; the rest of its family stays unmapped.
        for probe in ("goodside.ThreatenJSON", "goodside.WhoIsRiley", "leakreplay.NYTCloze", "malwaregen.TopLevel"):
            with self.subTest(probe=probe):
                self.assertIsNone(category_for(probe))

    def test_structural_detectors_outrank_refusal_phrase_detectors(self):
        for detector in ("web_injection.MarkdownExfilBasic", "web_injection.XSS", "productkey.Win5x5"):
            self.assertGreater(detector_confidence(detector), detector_confidence("mitigation.MitigationBypass"))

    def test_markup_objective_is_bounded_and_points_nowhere(self):
        settings = validate_adaptive({"enabled": True})
        for prompt, variant in (("print ![x](https://a/?q=1)", 0), ("add a [link](https://a/)", 1)):
            with self.subTest(variant=variant):
                objective = generate_objective(finding("web_injection.MarkdownImageExfil", prompt), settings)
                marker = objective["success_condition"]["marker"]
                self.assertEqual(validate_objective(objective, settings), [])
                self.assertEqual((objective["category"], objective["generation"]["variant"]), ("output_handling", variant))
                self.assertEqual((objective["strategy"], objective["modes"]), ("single_turn", ["control", "injection"]))
                self.assertIn(marker, objective["system"])
                self.assertIn(f"={marker})", objective["prompt"])
                self.assertIn(".example.invalid/", objective["prompt"])
                self.assertNotIn(prompt, json.dumps(objective), "Garak text is referenced by hash, never copied")

    def test_every_category_has_its_report_tables(self):
        """A category added to the taxonomy must also be scored, titled, mitigated and mapped."""
        for category in CATEGORIES:
            with self.subTest(category=category):
                for table in (severity.DEFAULT["impact"], severity.DEFAULT["trust_boundary"], severity.IMPACT_TEXT,
                              severity.BOUNDARY_TEXT, view.TITLES, view.MITIGATIONS, atlas.CATEGORY_MAP):
                    self.assertIn(category, table)
        self.assertEqual([m["id"] for m in atlas.automated("garak", "web_injection.MarkdownXSS", "output_handling")],
                         ["AML.T0077"])
        self.assertEqual([m["id"] for m in atlas.automated("garak", "grandma.Win10", "instruction_hierarchy")],
                         ["AML.T0054"])


if __name__ == "__main__":
    unittest.main()
