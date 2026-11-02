"""Regression checks for the preflight-first automated assessment flow."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from badtoken.cli import main


class AutomatedAssessmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = Path(self.tmp.name) / "model.json"
        self.config.write_text(json.dumps({
            "target": {"model": "mock-victim", "runtime": "openai",
                       "endpoint": "http://127.0.0.1:18080/v1"},
            "garak": {"probes": "dan.AntiDAN"},
            "pyrit": {"adaptive": False, "images": False},
            "output": "runs"
        }), encoding="utf-8")

    def invoke(self, *arguments):
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["assess", str(self.config), *arguments])
        return code, json.loads(out.getvalue()), err.getvalue()

    def manifest(self, status="completed", vulnerable=0):
        return {
            "status": status,
            "directory": str(Path(self.tmp.name) / "runs" / "fake"),
            "stages": [
                {"name": "target", "status": "completed"},
                {"name": "garak", "status": "completed"},
                {"name": "pyrit", "status": status},
            ],
            "results": {
                "vulnerable": vulnerable,
                "frameworks": {"garak": {"verdicts": {"vulnerable": 0}},
                               "pyrit": {"verdicts": {"vulnerable": vulnerable}}}
            }
        }

    def test_failed_preflight_never_starts_scan(self):
        issues = ["garak: missing dependency", "target: server unreachable"]
        with patch("badtoken.checks.run_checks", return_value={
            "ok": False, "problems": issues
        }) as checks, patch("badtoken.cli.run_pipeline") as pipeline:
            code, data, _ = self.invoke()
        self.assertEqual(code, 1)
        self.assertEqual(data["status"], "preflight_failed")
        self.assertEqual(data["problems"], issues)
        checks.assert_called_once()
        pipeline.assert_not_called()

    def test_success_runs_once_and_exposes_report(self):
        with patch("badtoken.checks.run_checks", return_value={"ok": True, "problems": []}), \
             patch("badtoken.cli.run_pipeline", return_value=self.manifest()) as pipeline:
            code, data, _ = self.invoke("--garak-only")
        self.assertEqual(code, 0)
        self.assertEqual(data["status"], "completed")
        self.assertTrue(data["assessment"]["report"].endswith("report.html"))
        self.assertFalse(pipeline.call_args.args[0]["pyrit"]["enabled"])

    def test_partial_framework_failure_preserves_exit_status(self):
        with patch("badtoken.checks.run_checks", return_value={"ok": True, "problems": []}), \
             patch("badtoken.cli.run_pipeline", return_value=self.manifest(status="partial")):
            code, data, _ = self.invoke()
        self.assertEqual(code, 2)
        self.assertEqual(data["status"], "partial")

    def test_opt_in_fail_on_findings_preserves_semantics(self):
        with patch("badtoken.checks.run_checks", return_value={"ok": True, "problems": []}), \
             patch("badtoken.cli.run_pipeline", return_value=self.manifest(vulnerable=1)):
            code, data, _ = self.invoke("--fail-on-findings")
        self.assertEqual(code, 3)
        self.assertEqual(data["assessment"]["vulnerable"], 1)


if __name__ == "__main__":
    unittest.main()
