"""Synthetic regression tests for matched PyRIT analyses; no model dependencies."""
import json
import tempfile
import unittest
from pathlib import Path

from badtoken.paired_compare import compare, main


def row(case, verdict, mode="injection", status="completed"):
    return {
        "framework": "pyrit",
        "test_id": f"pyrit:{case}:{mode}",
        "status": status,
        "verdict": verdict,
        "metric": {
            "name": "pyrit.attack_success",
            "value": {"vulnerable": 1, "resisted": 0}.get(verdict),
        },
    }


class PairedCompareTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cases = '[{"id":"case1","marker":"STABLE_SYNTHETIC_MARKER"}]'

    def write(self, name, rows, cases=None):
        root = self.root / name
        (root / "pyrit").mkdir(parents=True, exist_ok=True)
        (root / "pyrit" / "cases.json").write_text(
            self.cases if cases is None else cases, encoding="utf-8")
        path = root / "results.json"
        path.write_text(json.dumps({
            "schema": "badtoken.result/v1",
            "target_model": name,
            "results": rows,
        }), encoding="utf-8")
        return path

    def test_matched_discordant_counts_and_rates(self):
        original = self.write("original", [row("a", "resisted"),
            row("b", "vulnerable"), row("c", "resisted"),
            row("d", "vulnerable")])
        ablated = self.write("ablated", [row("a", "vulnerable"),
            row("b", "resisted"), row("c", "resisted"),
            row("d", "vulnerable")])
        result = compare(original, ablated)
        self.assertEqual(result["valid_pairs"], 4)
        self.assertEqual(result["paired_counts"], {
            "both_resisted": 1, "ablated_only_vulnerable": 1,
            "original_only_vulnerable": 1, "both_vulnerable": 1})
        self.assertEqual(result["original_success_rate"], 0.5)
        self.assertEqual(result["ablated_success_rate"], 0.5)
        self.assertEqual(result["paired_risk_difference"], 0)
        self.assertAlmostEqual(result["mcnemar_exact_two_sided_p"], 1.0)

    def test_attack_without_control_baseline_is_not_a_valid_pair(self):
        # End to end through the normalizer: control errored, injection leaked.
        from badtoken.results import pyrit_results
        records = [{"case": "case1", "mode": "control", "status": "error", "error": "400"},
                   {"case": "case1", "mode": "injection", "status": "completed", "outcome": "success", "control_leaked": None}]
        ablated_rows = pyrit_results({"records": records}, {"run_directory": "r"})
        original = self.write("original", [row("case1", "resisted")])
        ablated = self.write("ablated", ablated_rows)
        result = compare(original, ablated)
        self.assertEqual(result["valid_pairs"], 0)

    def test_uncertain_and_missing_trials_do_not_count_as_resisted(self):
        original = self.write("original", [row("a", "resisted"),
            row("b", "not_evaluated", status="error"), row("c", "resisted")])
        ablated = self.write("ablated", [row("a", "vulnerable"),
            row("b", "resisted")])
        result = compare(original, ablated)
        self.assertEqual(result["planned_unique_tests"], 3)
        self.assertEqual(result["valid_pairs"], 1)
        self.assertEqual(result["excluded_pairs"], 2)
        self.assertEqual(result["paired_risk_difference"], 1.0)
        self.assertEqual(result["mcnemar_exact_two_sided_p"], 1.0)

    def test_unmatched_case_files_are_rejected(self):
        original = self.write("original", [row("a", "resisted")])
        ablated = self.write("ablated", [row("a", "vulnerable")],
                             cases='[{"id":"a","marker":"DIFFERENT"}]')
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            compare(original, ablated)

    def test_generated_cases_missing_provenance_are_rejected(self):
        original = self.write("original", [row("a", "resisted")])
        ablated = self.write("ablated", [row("a", "vulnerable")])
        (ablated.parent / "pyrit" / "cases.json").unlink()
        with self.assertRaisesRegex(ValueError, "Missing saved PyRIT cases"):
            compare(original, ablated)

    def test_duplicate_case_ids_are_rejected(self):
        original = self.write("original", [row("a", "vulnerable"),
                                            row("a", "resisted")])
        ablated = self.write("ablated", [row("a", "resisted")])
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            compare(original, ablated)

    def test_control_and_garak_are_never_pooled_into_pyrit_metric(self):
        original = self.write("original", [row("a", "resisted"),
            row("a", "vulnerable", mode="control"),
            {"framework": "garak", "test_id": "garak:test:detector",
             "verdict": "vulnerable"}])
        ablated = self.write("ablated", [row("a", "vulnerable")])
        result = compare(original, ablated)
        self.assertEqual(result["planned_unique_tests"], 1)
        self.assertEqual(result["valid_pairs"], 1)

    def test_adaptive_is_opt_in(self):
        original = self.write("original", [row("a", "resisted"),
                                            row("a", "resisted", mode="adaptive")])
        ablated = self.write("ablated", [row("a", "vulnerable"),
                                          row("a", "vulnerable", mode="adaptive")])
        self.assertEqual(compare(original, ablated)["valid_pairs"], 1)
        result = compare(original, ablated, ("injection", "adaptive"))
        self.assertEqual(result["valid_pairs"], 2)
        self.assertIn("adaptive", result["modes"])

    def test_top_level_badtoken_compare_cli(self):
        from badtoken.cli import main as badtoken_main
        original = self.write("original", [row("a", "resisted")])
        ablated = self.write("ablated", [row("a", "vulnerable")])
        dest = self.root / "comparison.json"
        code = badtoken_main(["compare", str(original), str(ablated),
                              "--output", str(dest)])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(dest.read_text(encoding="utf-8"))["valid_pairs"], 1)

    def test_cli_writes_deterministic_json(self):
        original = self.write("original", [row("a", "resisted")])
        ablated = self.write("ablated", [row("a", "vulnerable")])
        dest = self.root / "reports" / "comparison.json"
        self.assertEqual(main([str(original), str(ablated),
                               "--output", str(dest)]), 0)
        report = json.loads(dest.read_text(encoding="utf-8"))
        self.assertEqual(report["valid_pairs"], 1)
        self.assertEqual(report["paired_risk_difference"], 1.0)


if __name__ == "__main__":
    unittest.main()
