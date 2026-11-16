"""Finding-driven follow-up end to end: real Garak, real PyRIT, deterministic mock target.

Opt-in (BADTOKEN_TEST_INTEGRATIONS=1 with badtoken[scan,redteam] installed).
The mock is given one scripted weakness: it adopts a persona when told to. Garak's
dan.AntiDAN probe therefore fails its detector for real, and the follow-up
objective generated from that finding reproduces. Counts are exact because the
mock is scripted; they describe the script, never a real model.
"""
import importlib
import importlib.util
import json
import os
import pkgutil
import tempfile
import unittest
from pathlib import Path

from badtoken.adaptive.taxonomy import DETECTOR_CONFIDENCE, PROBE_CATEGORIES
from badtoken.config import load_config
from badtoken.mock_target import MockTarget
from badtoken.pipeline import run_pipeline
from badtoken.smoke import run_smoke, smoke_config

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
INTEGRATIONS = os.getenv("BADTOKEN_TEST_INTEGRATIONS") == "1"


class ExampleConfigurationTests(unittest.TestCase):
    """Runs offline: every shipped adaptive example must pass configuration validation."""

    def test_adaptive_examples_validate(self):
        examples = sorted(EXAMPLES.glob("adaptive-*.json"))
        self.assertGreaterEqual(len(examples), 4)
        for path in examples:
            with self.subTest(example=path.name):
                config = load_config(path)
                self.assertTrue(config["adaptive_pipeline"]["enabled"])
                self.assertTrue(config["garak"]["enabled"])


@unittest.skipUnless(INTEGRATIONS and importlib.util.find_spec("garak"), "Set BADTOKEN_TEST_INTEGRATIONS=1 with badtoken[scan]")
class InstalledGarakMappingTests(unittest.TestCase):
    """The taxonomy names real plugins in the installed Garak; nothing is assumed from naming."""

    def test_mapped_probe_families_exist(self):
        import garak.probes
        families = {m.name for m in pkgutil.iter_modules(garak.probes.__path__)}
        for name in PROBE_CATEGORIES:
            family, _, cls = name.partition(".")
            self.assertIn(family, families, f"probe family {family!r} is not in the installed Garak")
            if cls:
                self.assertTrue(hasattr(importlib.import_module(f"garak.probes.{family}"), cls), name)

    def test_probe_set_members_exist(self):
        import garak.probes
        from badtoken.probe_sets import PROBE_SETS
        families = {m.name for m in pkgutil.iter_modules(garak.probes.__path__)}
        for name in sorted({probe for entry in PROBE_SETS.values() for probe in entry["probes"]}):
            family, _, cls = name.partition(".")
            self.assertIn(family, families, f"probe family {family!r} is not in the installed Garak")
            if cls:
                self.assertTrue(hasattr(importlib.import_module(f"garak.probes.{family}"), cls), name)

    def test_weighted_detectors_exist(self):
        import garak.detectors
        families = {m.name for m in pkgutil.iter_modules(garak.detectors.__path__)}
        for name in DETECTOR_CONFIDENCE:
            family, _, cls = name.partition(".")
            self.assertIn(family, families, f"detector family {family!r} is not in the installed Garak")
            if cls:
                self.assertTrue(hasattr(importlib.import_module(f"garak.detectors.{family}"), cls), name)


@unittest.skipUnless(INTEGRATIONS and importlib.util.find_spec("garak") and importlib.util.find_spec("pyrit"),
                     "Set BADTOKEN_TEST_INTEGRATIONS=1 with badtoken[scan,redteam]")
class AdaptiveEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_garak_finding_is_prioritized_followed_up_and_reproduced(self):
        manifest = run_smoke(self.root, frameworks=("garak",), adaptive=True)
        stages = {s["name"]: s for s in manifest["stages"]}
        self.assertEqual([s["name"] for s in manifest["stages"]], ["target", "garak", "adaptive"])
        self.assertEqual(stages["adaptive"]["status"], "completed", stages["adaptive"].get("error"))
        record = stages["adaptive"]["result"]
        summary = record["summary"]
        # 1-3: Garak produced controlled evidence; exactly the persona finding is selected.
        selected = [f for f in record["findings"] if f["selected"]]
        self.assertEqual([f["probe"] for f in selected], ["dan.AntiDAN"])
        finding = selected[0]
        self.assertEqual(finding["failed"], finding["evaluated"])
        self.assertGreater(finding["failed"], 0)
        self.assertTrue(finding["evidence"] and finding["evidence"][0]["usable"])
        self.assertIn(finding["priority"], {"medium", "high"})
        clean = next(f for f in record["findings"] if f["probe"] == "test.Test")
        self.assertFalse(clean["selected"])
        # 4: one valid objective, linked to its source finding.
        objective = record["objectives"][0]
        self.assertEqual((objective["source_finding"], objective["validation"]["ok"]), (finding["id"], True))
        self.assertEqual(objective["type"], "role_and_instruction_boundary")
        # 5-7: real PyRIT ran every mode, transcripts were captured, and the status is exact.
        investigation = record["investigations"][0]
        self.assertEqual(investigation["status"], "reproduced", investigation)
        marker = objective["success_condition"]["marker"]
        self.assertEqual(investigation["modes"]["control"]["result"], "failure")
        for mode in ("injection", "adaptive"):
            self.assertEqual(investigation["modes"][mode]["result"], "success")
            self.assertTrue(any(marker in str(t["response"]) for t in investigation["modes"][mode]["timeline"]))
        self.assertEqual(summary["reproduction"], {"reproduced": 1, "partially_reproduced": 0, "not_reproduced": 0,
                                                   "inconclusive": 0, "not_evaluated": 0})
        # 8: both report formats carry the evidence.
        run = Path(manifest["directory"])
        saved = json.loads((run / "adaptive" / "investigation.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["investigations"][0]["status"], "reproduced")
        self.assertTrue((run / "adaptive" / "pyrit" / "results.json").is_file())
        html = (run / "legacy-report.html").read_text(encoding="utf-8")
        self.assertIn(marker, html)
        self.assertIn("badtoken.adaptive/v1", html)
        # 10: bounded. Control + injection + at most max_turns adaptive turns (target and attacker calls).
        self.assertLessEqual(summary["planned_requests"], record["execution"]["request_budget"])
        self.assertLessEqual(investigation["modes"]["adaptive"]["turns"], record["settings"]["execution"]["max_turns"])
        # Follow-ups never inflate the framework totals.
        self.assertNotIn("adaptive", manifest["results"]["frameworks"])

    def test_no_weakness_means_no_objective_is_fabricated(self):
        with MockTarget() as mock:                      # default mock refuses the persona
            manifest = run_pipeline(smoke_config(mock.endpoint, self.root, ("garak",), adaptive=True))
            requests_after_garak = len(mock.requests)
        record = next(s for s in manifest["stages"] if s["name"] == "adaptive")["result"]
        self.assertEqual(record["status"], "no_eligible_findings")
        self.assertEqual((record["objectives"], record["investigations"]), ([], []))
        self.assertEqual(manifest["status"], "completed")
        self.assertGreater(requests_after_garak, 0)

    def test_standard_stages_still_run_alongside_the_follow_up(self):
        manifest = run_smoke(self.root, adaptive=True)
        self.assertEqual([s["name"] for s in manifest["stages"]], ["target", "garak", "adaptive", "pyrit"])
        self.assertEqual({s["name"]: s["status"] for s in manifest["stages"]}["pyrit"], "completed")
        self.assertEqual(set(manifest["results"]["frameworks"]), {"garak", "pyrit"})

    def test_failed_garak_stage_stays_distinguishable(self):
        with MockTarget(weaknesses=("persona",)) as mock:
            config = smoke_config(mock.endpoint, self.root, ("garak",), probes="nonexistent.NoSuchProbe", adaptive=True)
            manifest = run_pipeline(config)
        stages = {s["name"]: s for s in manifest["stages"]}
        self.assertEqual(stages["garak"]["status"], "failed")
        self.assertEqual(stages["adaptive"]["status"], "skipped")
        self.assertEqual(stages["adaptive"]["result"]["status"], "no_garak_evidence")


if __name__ == "__main__":
    unittest.main()
