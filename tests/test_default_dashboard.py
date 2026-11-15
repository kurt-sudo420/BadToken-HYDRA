"""The ordinary CLI paths must deliver the dashboard, not the legacy report."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from badtoken.cli import main


class DefaultDashboardTests(unittest.TestCase):
    def test_render_saved_run_defaults_to_dashboard_and_legacy_is_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({"run_id": "saved-run", "status": "completed", "stages": [],
                                             "config": {"target": {"model": "fixture"}}}), encoding="utf-8")
            output = root / "report.html"
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["render", str(manifest), "--output", str(output)]), 0)
            self.assertIn('"schema": "hydra.view/v1"', output.read_text(encoding="utf-8"))
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["render", str(manifest), "--output", str(output), "--legacy"]), 0)
            self.assertNotIn('"schema": "hydra.view/v1"', output.read_text(encoding="utf-8"))

    def test_garak_import_writes_dashboard_and_preserves_native_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, output = root / "scan.jsonl", root / "scan.json"
            source.write_text('\n'.join(json.dumps(r) for r in [
                {"entry_type": "eval", "probe": "test.Test", "detector": "always.Pass", "passed": 3,
                 "fails": 1, "total_evaluated": 4, "nones": 0}, {"entry_type": "completion"}]), encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["report", str(source), "--output", str(output)]), 0)
            self.assertEqual(json.loads(output.read_text())["rows"][0]["failed"], 1)
            self.assertIn('"schema": "hydra.view/v1"', output.with_suffix(".html").read_text(encoding="utf-8"))

    def test_saved_run_can_open_dashboard_without_running_inference(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "manifest.json").write_text(json.dumps({"run_id": "saved", "status": "completed", "stages": []}))
            with patch("webbrowser.open") as opened, redirect_stdout(io.StringIO()):
                self.assertEqual(main(["hydra-report", str(root), "--open"]), 0)
            opened.assert_called_once_with((root / "hydra.html").resolve().as_uri())

    def test_missing_imported_evidence_does_not_produce_a_clear_headline(self):
        from badtoken.hydra.view import headline
        result = headline([{"id": "candidate", "validation_status": "inconclusive"}],
                          {"target": {"model": "fixture"}, "status": "partial"}, [{"verdict": "vulnerable"}])
        self.assertEqual(result["tone"], "review")
        self.assertEqual(result["finding_ids"], ["candidate"])
        self.assertNotIn("No findings", result["title"])


if __name__ == "__main__":
    unittest.main()
