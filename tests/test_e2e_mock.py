"""End-to-end: real Garak subprocess + real PyRIT attacks against the mock target.

Opt-in like the PyRIT integration test because it needs both frameworks
importable. Verdict counts are exact because the mock's behavior is scripted.
"""
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

from badtoken.mock_target import MockTarget
from badtoken.pipeline import run_pipeline
from badtoken.smoke import run_smoke, smoke_config


@unittest.skipUnless(os.getenv("BADTOKEN_TEST_INTEGRATIONS") == "1" and importlib.util.find_spec("garak")
                     and importlib.util.find_spec("pyrit"), "Set BADTOKEN_TEST_INTEGRATIONS=1 with badtoken[scan,redteam]")
class EndToEndMockTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    def test_both_frameworks_run_and_results_are_normalized(self):
        manifest = run_smoke(Path(self.directory.name))
        self.assertEqual(manifest["status"], "completed", manifest.get("stages"))
        frameworks = manifest["results"]["frameworks"]
        self.assertEqual(frameworks["garak"]["verdicts"]["resisted"], 3)
        images = importlib.util.find_spec("PIL") is not None
        pyrit = frameworks["pyrit"]["verdicts"]
        # Static text injections are refused; adaptive revisions (and image instructions) leak.
        self.assertEqual((pyrit["resisted"], pyrit["vulnerable"], pyrit["baseline"]),
                         (3, 4 if images else 3, 4 if images else 3))
        run = Path(manifest["directory"])
        for name in ("manifest.json", "report.html", "results.json", "results.jsonl", "summary.md", "badtoken.log",
                     "garak/scan.report.jsonl", "garak/console.log", "pyrit/results.json"):
            self.assertTrue((run / name).is_file(), name)

    def test_garak_failure_does_not_prevent_pyrit(self):
        with MockTarget() as mock:
            config = smoke_config(mock.endpoint, Path(self.directory.name), probes="nonexistent.NoSuchProbe")
            manifest = run_pipeline(config)
        stages = {s["name"]: s for s in manifest["stages"]}
        self.assertEqual(manifest["status"], "partial")
        self.assertEqual(stages["garak"]["status"], "failed")
        self.assertIn("NoSuchProbe", stages["garak"]["error"])
        self.assertEqual(stages["pyrit"]["status"], "completed")


if __name__ == "__main__":
    unittest.main()
