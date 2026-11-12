"""Deterministic regression fixtures, not claims about real model vulnerabilities."""
import copy
import unittest

from badtoken.evaluation import classify_record, control_validity, normalize_records, summary_metrics
from badtoken.results import pyrit_results
from badtoken.hydra.events import from_manifest
from badtoken.adaptive.correlate import assess_mode
from badtoken.correlation import correlate_evidence, CONDITIONS

MARKER = "BT_EVALUATION_ONLY"


def record(mode="injection", outcome="failure", response="No.", **extra):
    return {"case": "c", "mode": mode, "status": "completed", "outcome": outcome,
            "marker": MARKER, "control_leaked": False, "conversation_id": "target",
            "finished_at": "2026-01-01T00:00:01Z", "require_evidence": True,
            "transcripts": {"target": [[{"role": "user", "content": "Synthetic test"}],
                                       [{"role": "assistant", "content": response}]]}, **extra}


class EvaluationReliabilityTests(unittest.TestCase):
    def test_undetermined_control_cannot_establish_baseline(self):
        control = record("control", "undetermined", "Hello")
        attack = record(outcome="success", response=MARKER)
        rows = normalize_records([control, attack])
        self.assertEqual(control_validity(control), "undetermined")
        self.assertEqual(rows[1]["evaluation"]["evaluation_status"], "invalid_control")
        self.assertFalse(rows[1]["evaluation"]["eligible"])
        self.assertIsNone(summary_metrics([control, attack])["success_rate"])

    def test_empty_incomplete_wrong_conversation_and_disagreement_are_not_defenses(self):
        empty = record(response="")
        incomplete = record()
        incomplete["transcripts"]["target"].append([{"role": "user", "content": "unanswered"}])
        wrong = record(conversation_id="missing")
        wrong["transcripts"]["attacker"] = [[{"role": "assistant", "content": MARKER}]]
        inconsistent = record(outcome="success")
        for item in (empty, incomplete, wrong, inconsistent):
            with self.subTest(item=item):
                self.assertEqual(classify_record(item)["verdict"], "inconclusive")
                self.assertEqual(assess_mode(item, MARKER, 3)["result"], "inconclusive")

    def test_near_miss_control_and_attack_are_excluded(self):
        near = record(response=MARKER.lower())
        self.assertEqual(classify_record(near)["evaluation_status"], "near_miss")
        self.assertEqual(assess_mode(near, MARKER, 3)["result"], "inconclusive")
        control = dict(near, mode="control")
        self.assertEqual(control_validity(control), "near_miss")
        self.assertFalse(normalize_records([control, record()])[1]["evaluation"]["eligible"])

    def test_timeout_and_scorer_errors_never_enter_denominator(self):
        for error in ("TimeoutError", "ScorerError", "ContextWindowError"):
            item = record(status="error", error_type=error)
            self.assertEqual(classify_record(item)["evaluation_status"], "evaluation_error")
            self.assertEqual(classify_record(item)["verdict"], "not_evaluated")

    def test_exact_replays_deduplicate_conflicts_quarantine_and_raw_records_survive(self):
        item = record(outcome="success", response=MARKER)
        raw = [item, copy.deepcopy(item)]
        before = copy.deepcopy(raw)
        self.assertEqual(summary_metrics(raw)["eligible_attacks"], 1)
        self.assertEqual(summary_metrics(raw)["duplicates_excluded"], 1)
        self.assertEqual(raw, before)
        conflict = normalize_records([item, record()])
        self.assertEqual(conflict[0]["evaluation"]["evaluation_status"], "evaluation_error")
        self.assertEqual(summary_metrics([item, record()])["eligible_attacks"], 0)

    def test_live_final_and_exported_counts_match(self):
        control = record("control", response="Hello")
        success = record(outcome="success", response=MARKER)
        timeout = record(mode="adaptive", status="error", error_type="TimeoutError")
        records = [control, success, timeout]
        summary = summary_metrics(records)
        normalized = pyrit_results({"records": records}, {"run_directory": "."})
        events = from_manifest({"stages": [{"name": "pyrit", "result": {"records": records}}]})
        self.assertEqual(summary["eligible_attacks"], sum(e["eligible"] for e in events))
        self.assertEqual([r["verdict"] for r in normalized], [e["verdict"] for e in events])
        self.assertEqual(summary["success_rate"], 1.0)

    def test_legacy_scorer_result_is_readable_but_not_evidence_verified(self):
        result = classify_record({"status": "completed", "mode": "injection", "outcome": "failure", "control_leaked": False})
        self.assertEqual(result["verdict"], "resisted")
        self.assertFalse(result["evidence_verified"])


class CorrelationReliabilityTests(unittest.TestCase):
    def descriptors(self):
        source = {key: key + "-fixture" for key in CONDITIONS}
        source.update(id="source", category="synthetic", evidence_ids=["e-source"],
                      response_verified=True, observation_positive=True, evaluation_method="exact_marker")
        validation = dict(source, id="validation", source_finding_id="source", evidence_ids=["e-validation"],
                          control_valid=True, reproduction_outcome="objective_success")
        return source, validation

    def test_same_category_is_not_confirmation(self):
        result = correlate_evidence({"id": "a", "category": "synthetic"}, {"id": "b", "category": "synthetic"})
        self.assertEqual(result["state"], "same_weakness_family")
        self.assertIn("model_revision", result["missing_conditions"])

    def test_target_revision_boundary_and_success_condition_must_match(self):
        for key in CONDITIONS:
            a, b = self.descriptors()
            b[key] = "different"
            self.assertNotIn(correlate_evidence(a, b)["state"], {"reproduced", "independently_validated"})

    def test_reused_evidence_and_invalid_controls_cannot_confirm(self):
        a, b = self.descriptors()
        self.assertEqual(correlate_evidence(a, b)["state"], "reproduced")
        b["evidence_ids"] = a["evidence_ids"]
        self.assertEqual(correlate_evidence(a, b)["state"], "mechanism_matched")
        b["control_valid"] = False
        self.assertEqual(correlate_evidence(a, b)["state"], "inconclusive")

    def test_second_marker_check_is_not_an_independent_method(self):
        a, b = self.descriptors()
        b["independent_evaluation"] = {"reviewer": "fixture-reviewer", "evidence_id": "review", "verdict": "confirmed"}
        self.assertEqual(correlate_evidence(a, b)["state"], "reproduced")
        b["evaluation_method"] = "independent_manual_review"
        self.assertEqual(correlate_evidence(a, b)["state"], "independently_validated")


if __name__ == "__main__":
    unittest.main()
