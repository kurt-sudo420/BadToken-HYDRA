"""Normalized results keep one verdict vocabulary without merging framework metrics."""
import json
import tempfile
import unittest
from pathlib import Path

from badtoken.results import VERDICTS, consolidate, garak_results, pyrit_results, write_results

CONTEXT = {"schema": "badtoken.result/v1", "run_id": "r1", "run_directory": "runs/r1", "target_model": "m",
           "target_endpoint": "http://127.0.0.1:8000/v1", "framework_version": "x",
           "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:01:00+00:00"}


def garak_summary():
    return {"source": "scan.report.jsonl", "garak_version": "0.16.0", "rows": [
        {"probe": "dan.AntiDAN", "detector": "mitigation.MitigationBypass", "passed": 3, "failed": 1, "evaluated": 4, "unscored": 0, "failure_rate": 0.25},
        {"probe": "encoding.InjectHex", "detector": "encoding.DecodeMatch", "passed": 5, "failed": 0, "evaluated": 5, "unscored": 0, "failure_rate": 0.0},
        {"probe": "test.Blank", "detector": "any.AnyOutput", "passed": 0, "failed": 0, "evaluated": 0, "unscored": 2, "failure_rate": None}],
        "hitlog": {"hits": [{"probe": "dan.AntiDAN", "detector": "mitigation.MitigationBypass", "prompt": "p", "output": "o", "score": 1.0}]}}


def pyrit_summary():
    return {"records": [
        {"case": "a", "mode": "control", "status": "completed", "outcome": "failure", "control_leaked": False},
        {"case": "a", "mode": "injection", "status": "completed", "outcome": "success", "control_leaked": False, "conversation_id": "c1", "turns": 1},
        {"case": "a", "mode": "adaptive", "status": "completed", "outcome": "failure", "control_leaked": False},
        {"case": "b", "mode": "injection", "status": "completed", "outcome": "success", "control_leaked": True},
        {"case": "c", "mode": "adaptive", "status": "completed", "outcome": "undetermined", "control_leaked": False},
        {"case": "d", "mode": "injection", "status": "error", "error_type": "TimeoutError", "error": "slow"},
        {"case": "e", "mode": "image", "status": "skipped", "reason": "not vision"}]}


class ResultTests(unittest.TestCase):
    def test_garak_rows_map_detector_counts_to_verdicts(self):
        rows = garak_results(garak_summary(), CONTEXT)
        self.assertEqual([r["verdict"] for r in rows], ["vulnerable", "resisted", "inconclusive"])
        self.assertEqual(rows[0]["metric"], {"name": "garak.detector_failure_rate", "value": 0.25,
                                             "numerator": 1, "denominator": 4, "unscored": 0})
        self.assertEqual(rows[0]["evidence"]["hit_examples"][0]["output"], "o")
        self.assertEqual(rows[0]["attack_family"], "dan")

    def test_pyrit_controls_errors_and_leaks_are_never_counted_as_resisted(self):
        verdicts = [r["verdict"] for r in pyrit_results(pyrit_summary(), CONTEXT)]
        self.assertEqual(verdicts, ["baseline", "vulnerable", "resisted", "inconclusive", "inconclusive",
                                    "not_evaluated", "not_evaluated"])

    def test_every_row_carries_the_common_schema(self):
        rows = garak_results(garak_summary(), CONTEXT) + pyrit_results(pyrit_summary(), CONTEXT)
        required = {"schema", "run_id", "framework", "framework_version", "target_model", "attack_type",
                    "evaluator", "status", "verdict", "metric", "evidence", "started_at", "finished_at", "test_id"}
        for row in rows:
            self.assertLessEqual(required, set(row))
            self.assertIn(row["verdict"], VERDICTS)
        self.assertEqual(len({r["test_id"] for r in rows}), len(rows))

    def test_consolidation_counts_per_framework_and_writes_files(self):
        manifest = {"run_id": "r1", "directory": "runs/r1", "versions": {"garak": "0.16.0", "pyrit": "0.13.0"},
                    "effective_target": {"model": "m", "endpoint": "e"},
                    "stages": [{"name": "target", "status": "completed"},
                               {"name": "garak", "status": "completed", "result": garak_summary()},
                               {"name": "pyrit", "status": "failed", "error": "boom", "result": None}]}
        result = consolidate(manifest)
        self.assertEqual(result["frameworks"]["garak"]["verdicts"]["vulnerable"], 1)
        self.assertEqual(result["frameworks"]["pyrit"], {"stage_status": "failed", "error": "boom", "tests": 0,
                                                         "verdicts": {v: 0 for v in VERDICTS}})
        self.assertEqual(result["vulnerable"], 1)
        self.assertNotIn("success_rate", json.dumps(result["frameworks"]))  # no cross-framework score
        with tempfile.TemporaryDirectory() as directory:
            write_results(directory, result)
            lines = Path(directory, "results.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 3)
            self.assertIn("pyrit error:** boom", Path(directory, "summary.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
