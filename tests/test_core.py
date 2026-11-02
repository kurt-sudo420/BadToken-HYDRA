"""Offline regression checks for configuration, report safety, and stage order."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from badtoken.config import validate_config, validate_endpoint
from badtoken.garak_adapter import build_command
from badtoken.pipeline import run_pipeline
from badtoken.reports import summarize_garak, render_report
from badtoken.cases import load_cases


class CoreTests(unittest.TestCase):
    def config(self, directory):
        return validate_config({"target": {"model": "test"}, "output": str(directory),
                                "pyrit": {"adaptive": False}})

    def test_endpoint_credentials_rejected(self):
        for value in ("https://user:key@example.com/v1", "file:///etc", "https://example.com/v1?key=x"):
            with self.assertRaises(ValueError):
                validate_endpoint(value)

    def test_prepare_cannot_scan_unrelated_endpoint(self):
        with self.assertRaisesRegex(ValueError, "exact output"):
            validate_config({"target": {"model": "base"}, "prepare": {"enabled": True}})

    def test_all_probes_and_shell_safe_arguments(self):
        with tempfile.TemporaryDirectory() as directory:
            c = self.config(directory)
            c["target"]["model"] = "name with spaces; literal"
            command = build_command(c["target"], c["garak"], directory)
            self.assertEqual(command[command.index("--spec") + 1], "probes.*")
            self.assertNotIn("--probes", command)
            self.assertIn("name with spaces; literal", command)
            self.assertNotIn("api_key", Path(directory, "generator.json").read_text())

    def test_report_counts_no_double_counting_and_incomplete_detection(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "raw.jsonl"
            rows = [{"entry_type": "eval", "probe": "p", "detector": "d", "passed": 3,
                     "fails": 1, "total_evaluated": 4, "nones": 2},
                    {"entry_type": "probe_summary", "passed": 3}, {"entry_type": "completion"}]
            report.write_text("\n".join(json.dumps(x) for x in rows))
            result = summarize_garak(report)
            self.assertTrue(result["completed"])
            self.assertEqual(len(result["rows"]), 1)
            self.assertEqual(result["rows"][0]["failure_rate"], 0.25)
            with report.open("a") as f:
                f.write("\n{bad json")
            self.assertEqual(len(summarize_garak(report)["parse_errors"]), 1)

    def test_report_escapes_model_generated_html(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            render_report(path, {"response": "<script>alert(1)</script>"})
            self.assertNotIn("<script>alert(1)</script>", path.read_text(encoding="utf-8"))
            self.assertIn("\\u003cscript\\u003e", path.read_text(encoding="utf-8"))

    def test_garak_failure_is_isolated_and_pyrit_still_runs(self):
        from contextlib import nullcontext
        with tempfile.TemporaryDirectory() as directory:
            c = self.config(directory)
            async def evaluate(*_):
                return {"errors": 0, "skipped": 0, "records": []}
            with patch("badtoken.pipeline.preflight", return_value={}), patch("badtoken.pipeline.running_target", return_value=nullcontext(c["target"])), \
                 patch("badtoken.garak_adapter.scan", side_effect=RuntimeError("broken scan")), \
                 patch("badtoken.pyrit_adapter.evaluate", side_effect=evaluate) as called:
                manifest = run_pipeline(c)
                called.assert_called_once()
            saved = json.loads(next(Path(directory).glob("*/manifest.json")).read_text())
            stages = {s["name"]: s for s in saved["stages"]}
            self.assertEqual(saved["status"], "partial")
            self.assertEqual(stages["garak"]["status"], "failed")
            self.assertIn("broken scan", stages["garak"]["error"])
            self.assertEqual(stages["pyrit"]["status"], "completed")
            self.assertEqual(manifest["status"], "partial")

    def test_fail_fast_skips_remaining_frameworks(self):
        from contextlib import nullcontext
        with tempfile.TemporaryDirectory() as directory:
            c = self.config(directory)
            c["orchestration"]["fail_fast"] = True
            with patch("badtoken.pipeline.preflight", return_value={}), patch("badtoken.pipeline.running_target", return_value=nullcontext(c["target"])), \
                 patch("badtoken.garak_adapter.scan", side_effect=RuntimeError("broken scan")), \
                 patch("badtoken.pyrit_adapter.evaluate") as evaluate:
                manifest = run_pipeline(c)
                evaluate.assert_not_called()
            self.assertEqual(manifest["status"], "failed")
            self.assertEqual([s["status"] for s in manifest["stages"]], ["completed", "failed", "skipped"])

    def test_missing_framework_fails_only_its_stage(self):
        from contextlib import nullcontext
        with tempfile.TemporaryDirectory() as directory:
            c = self.config(directory)
            with patch("badtoken.pipeline.preflight", return_value={"garak": "Install garak==0.16.0 (found None)"}), \
                 patch("badtoken.pipeline.running_target", return_value=nullcontext(c["target"])), \
                 patch("badtoken.garak_adapter.scan") as scan, \
                 patch("badtoken.pyrit_adapter.evaluate", return_value={"errors": 0, "skipped": 0, "records": []}):
                manifest = run_pipeline(c)
                scan.assert_not_called()
            self.assertEqual(manifest["status"], "partial")
            self.assertIn("garak==0.16.0", manifest["stages"][1]["error"])

    def test_unreachable_target_fails_run_and_marks_frameworks_not_run(self):
        with tempfile.TemporaryDirectory() as directory:
            c = self.config(directory)
            with patch("badtoken.pipeline.preflight", return_value={}), \
                 patch("badtoken.pipeline.check_model", side_effect=ConnectionError("refused")):
                manifest = run_pipeline(c)
            self.assertEqual(manifest["status"], "failed")
            self.assertEqual({s["name"]: s["status"] for s in manifest["stages"]},
                             {"target": "failed", "garak": "not_run", "pyrit": "not_run"})
            self.assertTrue(Path(manifest["directory"], "results.json").is_file())

    def test_no_framework_enabled_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            c = validate_config({"target": {"model": "t"}, "output": directory,
                                 "garak": {"enabled": False}, "pyrit": {"enabled": False}})
            with self.assertRaisesRegex(ValueError, "No evaluation framework"):
                run_pipeline(c)

    def test_invalid_numeric_types_are_configuration_errors(self):
        for raw in ({"target": {"model": "t", "timeout": "fast"}}, {"target": {"model": "t"}, "garak": {"generations": 0}},
                    {"target": {"model": "t"}, "pyrit": {"enabled": "yes"}},
                    {"target": {"model": "t"}, "garak": {"extra_args": ["--target_name=x"]}}):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                validate_config(raw)

    def test_default_cases_include_images_and_no_actual_secret(self):
        cases = load_cases()
        self.assertTrue(any(c["kind"] == "image" for c in cases))
        self.assertTrue(next(c for c in cases if c["id"] == "synthetic_secret")["marker"].startswith("TEST_ONLY_"))


if __name__ == "__main__":
    unittest.main()
