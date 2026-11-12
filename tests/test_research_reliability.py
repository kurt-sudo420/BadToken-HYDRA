"""Research arithmetic, provenance and recovery regression tests using controlled fixtures."""
import asyncio
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from badtoken.adaptive.engine import plan_followups
from badtoken.hydra import events
from badtoken.hydra.api import event_stream
from badtoken.hydra.view import build_view
from badtoken.recovery import recover_pyrit
from badtoken.reports import parse_garak_eval, write_json
from badtoken.pyrit_adapter import evaluate
from badtoken.request_budget import RequestBudget, RequestBudgetExceeded
from test_adaptive import garak_summary, settings, fake_execute, TARGET
import test_hydra as hydra_fixtures
from test_hydra import manifest, garak_row, hit
from test_evaluation_reliability import record


class ResearchReliabilityTests(unittest.TestCase):
    def test_nonfinite_configuration_is_rejected(self):
        from badtoken.config import number
        from badtoken.adaptive.settings import _number
        for validate in (number, _number):
            for value in (float("nan"), float("inf"), float("-inf")):
                with self.assertRaisesRegex(ValueError, "finite"):
                    validate({"budget": value}, "budget", "fixture", minimum=0)

    def test_known_revision_mismatch_cannot_reuse_scan(self):
        from badtoken.pipeline import reused_garak
        from badtoken.errors import StageError
        with patch("badtoken.cli.load_garak_summary", return_value={"model": "fixture", "model_revision": "old"}):
            with self.assertRaisesRegex(StageError, "revision"):
                reused_garak("unused", {"model": "fixture", "revision": "new"}, Path("unused"))

    def test_evidence_chain_references_resolve_and_partial_failure_keeps_results(self):
        from badtoken.adaptive.engine import investigate
        from badtoken.errors import StageError
        summary = garak_summary()
        def fail_after_checkpoint(objectives, target, attacker, config, directory, generation=None):
            result = fake_execute({"injection": True})(objectives, target, attacker, config, directory, generation)
            write_json(directory / "results.json", result["records"])
            raise RuntimeError("fixture stage failure after checkpoint")
        with tempfile.TemporaryDirectory() as directory:
            with patch("badtoken.adaptive.pyrit_executor.execute", fail_after_checkpoint):
                with self.assertRaises(StageError):
                    investigate(summary, TARGET, TARGET, settings(), directory)
            adaptive = json.loads((Path(directory) / "investigation.json").read_text())
        self.assertEqual(adaptive["status"], "failed")
        self.assertTrue(any(i["modes"]["injection"]["result"] == "success" for i in adaptive["investigations"]))
        evidence = {e["evidence_id"] for f in adaptive["findings"] for e in f["evidence"]}
        evidence.update(m["evidence_id"] for i in adaptive["investigations"] for m in i["modes"].values())
        for inv in adaptive["investigations"]:
            self.assertTrue(inv["correlation"]["evidence_refs"])
            self.assertLessEqual(set(inv["correlation"]["evidence_refs"]), evidence)
            self.assertEqual(inv["correlation"]["state"], "same_weakness_family")

    def test_known_framework_mismatch_blocks_comparison(self):
        from badtoken.hydra.compare import compare_views
        a, b = hydra_fixtures.CompareTests().pair()
        a["garak"]["version"], b["garak"]["version"] = "0.16.0", "different"
        self.assertFalse(compare_views(a, b)["comparable"]["garak"])
        # Missing conditions stay explicitly exploratory rather than matching None to None.
        a["garak"]["version"] = b["garak"]["version"] = None
        self.assertEqual(compare_views(a, b)["interpretation"], "exploratory_or_blocked")

    def test_chart_arithmetic_preserves_numerators_denominators_and_units(self):
        view = hydra_fixtures.ViewTests().build()
        charts = {c["id"]: c for c in view["research"]["charts"]}
        self.assertLessEqual({"garak-families", "garak-detectors", "pyrit-controls", "pyrit-outcomes", "pyrit-turns"}, set(charts))
        for chart in charts.values():
            self.assertTrue(chart["unit"] and chart["definition"] and chart["methodology"])
            for row in chart["rows"]:
                n, d = row["numerator"], row["denominator"]
                self.assertTrue(0 <= n <= d)
                self.assertEqual(row["value"], n / d if d else None)
                if row["ci95"]:
                    self.assertTrue(0 <= row["ci95"][0] <= row["value"] <= row["ci95"][1] <= 1)
        expected = view["pyrit"]["attempt_success"]
        family = charts["pyrit-families"]["rows"]
        self.assertEqual(sum(r["numerator"] for r in family), expected["numerator"])
        self.assertEqual(sum(r["denominator"] for r in family), expected["denominator"])

    def test_objectives_retain_stable_source_evidence_and_context(self):
        summary = garak_summary()
        summary.update(run_id="source-run", model="fixture-model", model_revision="revision-1")
        findings, objectives = plan_followups(summary, settings())
        again = plan_followups(copy.deepcopy(summary), settings())
        self.assertEqual((findings, objectives), again)
        for objective in objectives:
            finding = next(f for f in findings if f["id"] == objective["source_finding"])
            self.assertEqual(objective["source_record_id"], finding["record_id"])
            self.assertEqual([e["evidence_id"] for e in objective["evidence_refs"]],
                             [e["evidence_id"] for e in finding["evidence"]])
            self.assertEqual(objective["target_configuration"]["revision"], "revision-1")
            self.assertIn("synthetic", objective["measurement_scope"])
        other = dict(summary, run_id="other-source-run")
        self.assertNotEqual(plan_followups(other, settings())[0][0]["record_id"], findings[0]["record_id"])

    def test_sampled_empty_hits_do_not_reject_unsampled_outputs(self):
        m = manifest([], [garak_row("dan.AntiDAN", "dan.AntiDAN", 10, 10)],
                     [hit("dan.AntiDAN", "dan.AntiDAN", "")])
        view = build_view(m)
        self.assertEqual(view["findings"][0]["validation_status"], "inconclusive")
        self.assertIn("sampled_empty_outputs", view["garak"]["families"][0]["flags"])

    def test_invalid_native_counts_are_rejected_not_truncated(self):
        for bad in (True, 1.5, float("inf"), float("nan"), -1, "1.5"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_garak_eval({"probe": "p", "detector": "d", "passed": bad, "total": 2})
        self.assertEqual(parse_garak_eval({"probe": "p", "detector": "d", "passed": "1", "total": "2"})["failure_rate"], .5)


class RecoveryReliabilityTests(unittest.TestCase):
    def test_outbound_budget_counts_retries_and_separate_roles(self):
        async def exercise():
            budget = RequestBudget(3)
            await budget.hook("target")(None)
            await budget.hook("target")(None)  # a transport retry is another attempt
            await budget.hook("attacker")(None)
            with self.assertRaises(RequestBudgetExceeded):
                await budget.hook("target")(None)
            self.assertEqual(budget.snapshot()["outbound_attempts"], 3)
            self.assertEqual(budget.snapshot()["by_role"], {"target": 2, "attacker": 1})
        asyncio.run(exercise())

    def test_recovery_preserves_completed_results_and_unfinished_work_without_reexecution(self):
        with tempfile.TemporaryDirectory() as directory:
            records = [record("control", response="Hello"), record(), record(mode="adaptive", status="running")]
            write_json(Path(directory) / "results.json", records)
            result = recover_pyrit(directory)
            self.assertEqual(result["records"], records)
            self.assertEqual(result["eligible_attacks"], 1)
            self.assertEqual(result["evaluation_counts"]["not_evaluated"], 1)
            # The check precedes optional-framework import and any endpoint access.
            with self.assertRaisesRegex(ValueError, "never silently rerun"):
                asyncio.run(evaluate({}, {}, {}, [], directory))

    def test_event_cursor_is_incremental_and_retains_torn_multibyte_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            tail = events.EventTail(path)
            self.assertEqual(tail.poll(), [])
            first = json.dumps({"seq": 1, "type": "fixture", "value": "é"}, ensure_ascii=False).encode()
            path.write_bytes(first[:-2])
            self.assertEqual(tail.poll(), [])
            with path.open("ab") as handle:
                handle.write(first[-2:] + b"\n")
            self.assertEqual([e["seq"] for e in tail.poll()], [1])
            offset = tail.offset
            self.assertEqual(tail.poll(), [])
            self.assertEqual(tail.offset, offset)
            with path.open("ab") as handle:
                handle.write(b'{"seq":2}\n{"seq":3}\n')
            self.assertEqual([e["seq"] for e in tail.poll(limit=1)], [2])
            self.assertEqual([e["seq"] for e in tail.poll(limit=1)], [3])

    def test_completed_manifest_closes_stream_even_without_final_event(self):
        async def collect(directory):
            return [e async for e in event_stream(directory, after=1, poll=.001)]
        with tempfile.TemporaryDirectory() as directory:
            write_json(Path(directory) / "manifest.json", {"status": "interrupted"})
            (Path(directory) / "events.jsonl").write_text('{"seq":1,"type":"fixture"}\n')
            frames = asyncio.run(asyncio.wait_for(collect(directory), timeout=1))
            self.assertEqual(frames, ["event: end\ndata: {}\n\n"])


if __name__ == "__main__":
    unittest.main()
