"""Regression: an errored PyRIT control is a baseline, never counted as an attack execution."""
import json
import tempfile
import unittest
from pathlib import Path

from badtoken import unified
from badtoken.campaign import index_run
from badtoken.results import consolidate

RECORDS = [{"case": "c1", "mode": "control", "status": "error", "error_type": "HTTPError"},
           {"case": "c1", "mode": "injection", "status": "completed", "outcome": "success", "turns": 1},
           {"case": "c2", "mode": "control", "status": "completed", "outcome": "failure"},
           {"case": "c2", "mode": "injection", "status": "completed", "outcome": "failure"}]
MANIFEST = {"run_id": "r", "status": "completed",
            "stages": [{"name": "pyrit", "status": "completed", "result": {"records": RECORDS}}]}


class ControlRowTests(unittest.TestCase):
    def test_errored_control_row_is_not_an_attack(self):
        rows = consolidate(MANIFEST)["results"]
        errored = next(r for r in rows if r["test_id"] == "pyrit:c1:control")
        self.assertEqual(errored["verdict"], "not_evaluated", "the precondition the audit found")
        attacks = unified.pyrit_attack_rows(rows)
        self.assertEqual([r["test_id"] for r in attacks], ["pyrit:c1:injection", "pyrit:c2:injection"])
        self.assertEqual(unified.count([r["verdict"] for r in attacks])["not_evaluated"], 0)

    def test_campaign_index_counts_attacks_only(self):
        rows = consolidate(MANIFEST)["results"]
        with tempfile.TemporaryDirectory() as d:
            Path(d, "manifest.json").write_text(json.dumps(MANIFEST), encoding="utf-8")
            Path(d, "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            entry = index_run(Path(d) / "manifest.json")
        self.assertEqual(entry["pyrit_attacks"], 2)
        self.assertEqual(entry["pyrit_not_evaluated"], 0)


if __name__ == "__main__":
    unittest.main()
