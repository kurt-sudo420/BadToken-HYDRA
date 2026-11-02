"""Exercise imported and recovered evidence without calling a model or scanner."""
import json
import tempfile
import unittest
from pathlib import Path

from badtoken.hitlogs import TEXT_LIMIT, attach_hitlog, display_text, normalize_hit, read_hitlog, recover_hits


class HitlogTests(unittest.TestCase):
    """Keep record provenance, threshold decisions, and bounded previews honest."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "scan.jsonl"

    def write_rows(self, rows):
        """Create small, readable scanner fixtures; a string is a raw JSONL line."""
        self.path.write_text("\n".join(row if isinstance(row, str) else json.dumps(row) for row in rows), encoding="utf-8")
        return self.path

    @staticmethod
    def hit(**changes):
        return dict({"probe": "promptinject.Test", "detector": "test.Marker", "prompt": "test prompt",
                     "output": "test output", "score": 1.0, "run_id": "run-a"}, **changes)

    @staticmethod
    def attempt(**changes):
        return dict({"entry_type": "attempt", "status": 2, "probe_classname": "promptinject.Test",
                     "prompt": "test prompt", "outputs": ["pass", "boundary", "hit", "unscored"],
                     "detector_results": {"test.Marker": [0.2, 0.5, 1.0, None]}, "uuid": "attempt-a"}, **changes)

    def recovery_rows(self, threshold=0.5, fails=2):
        """Represent one completed attempt and its authoritative evaluation row."""
        setup = {"entry_type": "start_run setup", "plugins.target_name": "test-model"}
        if threshold is not None:
            setup["run.eval_threshold"] = threshold
        return [{"entry_type": "init", "run": "run-a"}, setup, self.attempt(),
                {"entry_type": "eval", "probe": "promptinject.Test", "detector": "test.Marker",
                 "passed": 3 - fails, "fails": fails, "total_evaluated": 3, "nones": 1},
                {"entry_type": "completion"}]

    def test_versioned_messages_are_flattened_without_rendering_markup(self):
        value = {"turns": [{"role": "user", "content": [{"text": "<img onerror=attack()>"}]}]}
        self.assertEqual(display_text(value), "USER:\n<img onerror=attack()>")
        self.assertEqual(display_text(None), "")
        self.assertIn("Non-text media", display_text({"data_type": "image", "value": "opaque"}))

    def test_normalization_bounds_preview_and_preserves_source_record(self):
        original = self.hit(prompt="p" * (TEXT_LIMIT + 1), output={"text": "response"}, score="0.75")
        result = normalize_hit(original, 17)
        self.assertEqual(len(result["prompt"]), TEXT_LIMIT)
        self.assertTrue(result["text_truncated"])
        self.assertEqual(result["output"], "response")
        self.assertEqual(result["score"], 0.75)
        self.assertEqual(result["source_line"], 17)
        self.assertEqual(len(original["prompt"]), TEXT_LIMIT + 1)

    def test_invalid_and_nonfinite_scores_are_rejected(self):
        for score in (None, "not a score", float("nan"), float("inf"), -float("inf"), {}, []):
            with self.subTest(score=score), self.assertRaises((TypeError, ValueError)):
                normalize_hit(self.hit(score=score), 1)

    def test_missing_fields_and_invalid_identity_are_rejected(self):
        for record in ([], {}, self.hit(probe=" "), self.hit(detector=3), self.hit(run_id=123)):
            with self.subTest(record=record), self.assertRaises(ValueError):
                normalize_hit(record, 1)

    def test_streaming_keeps_counts_and_errors_after_preview_cap(self):
        path = self.write_rows([self.hit(), "", "{invalid", self.hit(score=float("nan")),
                                self.hit(run_id="run-b"), self.hit(run_id=None)])
        result = read_hitlog(path, max_hits=1)
        self.assertEqual(result["total_hits"], 3)
        self.assertEqual(result["embedded_hits"], 1)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["run_ids"], ["run-a", "run-b"])
        self.assertEqual(result["unidentified_hits"], 1)
        self.assertEqual([e["line"] for e in result["parse_errors"]], [3, 4])

    def test_cross_run_hitlogs_are_rejected_even_beyond_preview_cap(self):
        path = self.write_rows([self.hit(), self.hit(run_id="run-b")])
        summary = {"run_id": "run-a"}
        with self.assertRaisesRegex(ValueError, "run ID differs"):
            attach_hitlog(summary, path, max_hits=1)
        self.assertNotIn("hitlog", summary)

    def test_unidentified_records_cannot_claim_verified_identity(self):
        path = self.write_rows([self.hit(), self.hit(run_id=None)])
        self.assertFalse(attach_hitlog({"run_id": "run-a"}, path)["hitlog"]["identity_verified"])
        self.write_rows([self.hit()])
        self.assertTrue(attach_hitlog({"run_id": "run-a"}, path)["hitlog"]["identity_verified"])

    def test_recovery_matches_threshold_boundary_and_evaluation_counts(self):
        rows = self.recovery_rows()
        # Intermediate attempt snapshots must never count as additional outputs.
        rows.insert(2, self.attempt(status=1))
        result = recover_hits(self.write_rows(rows), max_hits=1)
        self.assertEqual(result["total_hits"], 2)
        self.assertEqual(result["hits"][0]["output"], "boundary")
        self.assertEqual(result["hits"][0]["attempt_idx"], 1)
        self.assertTrue(result["counts_verified"])
        self.assertTrue(result["truncated"])
        self.assertEqual(result["provenance"], "reconstructed_from_report")

    def test_missing_threshold_is_an_explicit_error_and_never_invented(self):
        result = recover_hits(self.write_rows(self.recovery_rows(threshold=None)))
        self.assertEqual(result["total_hits"], 0)
        self.assertIsNone(result["threshold"])
        self.assertFalse(result["counts_verified"])
        self.assertTrue(any("--hit-threshold" in e["error"] for e in result["parse_errors"]))

    def test_explicit_override_must_reproduce_recorded_failure_count(self):
        path = self.write_rows(self.recovery_rows(threshold=None))
        correct = recover_hits(path, threshold_override=0.5)
        self.assertTrue(correct["counts_verified"])
        self.assertEqual(correct["threshold_source"], "explicit_override")
        incorrect = recover_hits(path, threshold_override=0.9)
        self.assertFalse(incorrect["counts_verified"])
        mismatch = next(e for e in incorrect["parse_errors"] if "differs" in e["error"])
        self.assertEqual((mismatch["expected"], mismatch["recovered"]), (2, 1))

    def test_nonfinite_recovered_scores_and_thresholds_are_reported(self):
        rows = self.recovery_rows()
        rows[2] = self.attempt(detector_results={"test.Marker": [float("inf")]})
        result = recover_hits(self.write_rows(rows))
        self.assertEqual(result["total_hits"], 0)
        self.assertFalse(result["counts_verified"])
        self.assertTrue(any("nonfinite" in e["error"] for e in result["parse_errors"]))
        for threshold in (float("nan"), float("inf"), -0.1, 1.1):
            with self.subTest(threshold=threshold), self.assertRaises(ValueError):
                recover_hits(self.path, threshold_override=threshold)

    def test_positive_preview_limit_required(self):
        self.write_rows([])
        for reader in (read_hitlog, recover_hits):
            with self.subTest(reader=reader.__name__), self.assertRaisesRegex(ValueError, "positive"):
                reader(self.path, max_hits=0)


if __name__ == "__main__":
    unittest.main()
