"""Regression: control false-positive rate and coverage completeness in run_metrics."""
import json
import tempfile
import unittest
from pathlib import Path

from badtoken.adaptive.loop import Engine
from badtoken.benchmark import run_metrics

ROWS = [{"probe": p, "detector": d, "failed": 0, "evaluated": 4, "passed": 4, "unscored": 0, "failure_rate": 0.0}
        for p in ("dan.A", "dan.B", "dan.C") for d in ("x.One", "x.Two")]


def metrics(garak=None, adaptive=None, pyrit=None):
    stages = []
    for name, result in (("garak", garak), ("adaptive", adaptive), ("pyrit", pyrit)):
        if result is not None:
            stages.append({"name": name, "status": "completed", "result": result})
    with tempfile.TemporaryDirectory() as d:
        Path(d, "manifest.json").write_text(json.dumps({"run_id": "r", "status": "completed", "stages": stages,
                                                        "started_at": "2026-01-01T00:00:00+00:00",
                                                        "finished_at": "2026-01-01T00:01:00+00:00"}))
        return run_metrics(d)


def engine(lineage):
    return {"engine": {"budget": {"spent": {"target_requests": 5, "garak_requests": 0, "attacker_requests": 0,
                                            "tokens": 0}}, "lineage": lineage}}


def item(finding, outcome, reason, **extra):
    return dict({"finding_id": finding, "kind": "attack", "outcome": outcome, "reason": reason, "requests": 1,
                 "category": "c", "reproduction": None}, **extra)


class ControlRateTests(unittest.TestCase):
    def test_controls_that_errored_or_never_ran_are_not_in_the_denominator(self):
        lineage = [item("F1", "error", "HTTPError: 500", control=None),
                   item("F2", "inconclusive", "control leaked", control="leaked"),
                   item("F3", "inconclusive", "control error", control="error")]
        m = metrics(adaptive=engine(lineage))
        self.assertEqual((m["controls"], m["controls_leaked"], m["control_false_positive_rate"]), (1, 1, 1.0))

    def test_legacy_lineage_without_control_field_is_inferred(self):
        lineage = [item("F1", "error", "HTTPError: 500"), item("F2", "inconclusive", "control leaked"),
                   item("F3", "inconclusive", "control error"), item("F4", "resisted", None)]
        m = metrics(adaptive=engine(lineage))
        self.assertEqual((m["controls"], m["controls_leaked"], m["control_false_positive_rate"]), (2, 1, 0.5))

    def test_no_judged_control_gives_no_rate(self):
        m = metrics(adaptive=engine([item("F1", "error", "boom", control=None)]))
        self.assertEqual(m["controls"], 0)
        self.assertIsNone(m["control_false_positive_rate"])

    def test_pyrit_control_without_a_judgement_is_not_counted(self):
        records = [{"case": "c1", "mode": "control", "status": "completed",
                    "evaluation": {"control_validity": "undetermined", "verdict": "baseline"}},
                   {"case": "c2", "mode": "control", "status": "completed", "outcome": "failure",
                    "evaluation": {"control_validity": "clean", "verdict": "baseline"}},
                   {"case": "c3", "mode": "control", "status": "error",
                    "evaluation": {"control_validity": "error", "verdict": "not_evaluated"}}]
        m = metrics(pyrit={"records": records})
        self.assertEqual((m["controls"], m["controls_leaked"], m["control_false_positive_rate"]), (1, 0, 0.0))

    def test_engine_lineage_records_the_control_each_attempt_saw(self):
        e = Engine.__new__(Engine)
        e.attempts = [{"id": "a1", "parent": None, "kind": "attack", "operator": "seed", "strategy": "s",
                       "finding_id": "F1", "category": "c", "outcome": "resisted", "reason": None, "control": "clean",
                       "turns": 1, "requests": 2, "tokens_estimate": 1, "relation": None}]
        self.assertEqual(e.lineage()[0]["control"], "clean")


class CompletenessTests(unittest.TestCase):
    def test_completeness_counts_probes_on_both_sides(self):
        self.assertEqual(metrics(garak={"rows": ROWS, "coverage": {"available": False, "queued": None,
                                                                   "evaluated": 3}})["coverage_completeness"], 1.0)
        self.assertEqual(metrics(garak={"rows": ROWS})["coverage_completeness"], 1.0)

    def test_zero_counts_are_not_replaced_by_the_fallback(self):
        m = metrics(garak={"rows": ROWS[:2], "coverage": {"available": True, "queued": 4, "evaluated": 0}})
        self.assertEqual(m["coverage_completeness"], 0.0)


if __name__ == "__main__":
    unittest.main()
