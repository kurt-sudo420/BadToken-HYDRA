"""Regressions from the eleventh December 29 audit round (budget stops, timeouts, superseded runs).

F11-1  a partial iterative adaptive stage (attempts that lacked evidence) plus a budget stop passed as a pure
       request-cap stop, so `benchmark run` marked it budget_stopped and never resumed it
F11-2  wall-clock timeout skips were recorded with cause "budget", so a timed-out run passed as a matched-budget
       stop
F11-3  a detector hit on a browser reply whose visible text was whole, with only a rendered address shortened,
       was scored inconclusive, because a shortened address also sets text_clipped
F11-5  a run whose index entry pointed at an unreadable manifest started over without listing the earlier
       directory under `superseded`

No target is contacted.
"""
import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_audit_r10_py import BenchmarkRunTests, manifest, pyrit  # noqa: E402
from test_pyrit_control_rerun import CASES, OPTIONS, TARGET, Script, faked  # noqa: E402

from badtoken import benchmark, pipeline  # noqa: E402
from badtoken.adaptive.engine import summarize  # noqa: E402
from badtoken.pipeline import budget_stop_only  # noqa: E402
from badtoken.pyrit_adapter import evaluate  # noqa: E402
from badtoken.recovery import recover_pyrit  # noqa: E402
from badtoken.request_budget import RequestBudget  # noqa: E402


def iterative(errors=0):
    """A partial iterative-engine stage as engine.iterative records it: errors counts only `error` outcomes."""
    return {"name": "adaptive", "status": "partial", "result": {
        "settings": {"engine": "iterative"}, "engine": {"stop_reason": "Budget exhausted: total requests limit reached."},
        "execution": {"executed_objectives": ["o1"], "skipped_objectives": [], "errors": errors,
                      "budget_exhausted": 1, "budget_stopped": True}}}


def static(budget=1, time=0):
    return {"name": "adaptive", "status": "partial", "result": {
        "settings": {"engine": "static"},
        "execution": {"errors": 0, "budget_exhausted": budget, "time_exhausted": time, "skipped_objectives": []}}}


class IterativeEngineTests(unittest.TestCase):
    """F11-1."""

    def test_a_partial_iterative_stage_is_never_a_pure_budget_stop(self):
        self.assertFalse(budget_stop_only(manifest(iterative())),
                         "missing_evidence attempts are a real gap even though execution.errors is 0")
        self.assertFalse(budget_stop_only(manifest(iterative(), pyrit())))
        # The record's engine section alone identifies the iterative engine (older records lack settings).
        legacy = iterative()
        del legacy["result"]["settings"]
        self.assertFalse(budget_stop_only(manifest(legacy)))
        # The static engine's pure budget stop still counts.
        self.assertTrue(budget_stop_only(manifest(static())))


class TimeoutCauseTests(unittest.TestCase):
    """F11-2."""

    def test_a_timed_out_stage_is_not_a_budget_stop(self):
        timed_out = {"name": "pyrit", "status": "partial",
                     "result": {"records": [], "errors": 0, "budget_exhausted": 0, "time_exhausted": 3}}
        self.assertFalse(budget_stop_only(manifest(timed_out)))
        self.assertEqual(benchmark._exclusion("partial", manifest(timed_out)),
                         "partial (pyrit partial, 3 skipped at the time limit)")
        both = {"name": "pyrit", "status": "partial",
                "result": {"records": [], "errors": 0, "budget_exhausted": 2, "time_exhausted": 1}}
        self.assertFalse(budget_stop_only(manifest(both)), "part of the work was left by the clock, not the cap")
        self.assertFalse(budget_stop_only(manifest(static(budget=0, time=2))))
        self.assertFalse(budget_stop_only(manifest(static(budget=1, time=1))))
        self.assertTrue(budget_stop_only(manifest(pyrit())))

    def test_deadline_skips_record_time_not_budget(self):
        readings = iter([0.0])  # the deadline; every later check is past it

        class Clock:
            @staticmethod
            def monotonic():
                return next(readings, 1e9)
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / "pyrit"
            Script.control_error, Script.sent = False, []
            with faked(), patch("badtoken.pyrit_adapter.time", Clock):
                summary = asyncio.run(evaluate(TARGET, TARGET, dict(OPTIONS, timeout=1), CASES, directory))
            recovered = recover_pyrit(directory)
        self.assertEqual([(r["status"], r["cause"]) for r in summary["records"]], [("skipped", "time")])
        self.assertIn("time budget", summary["records"][0]["reason"])
        self.assertEqual((summary["budget_exhausted"], summary["time_exhausted"]), (0, 1))
        self.assertEqual((recovered["budget_exhausted"], recovered["time_exhausted"]), (0, 1))
        self.assertEqual(Script.sent, [])

    def test_a_deadline_between_modes_records_time(self):
        readings = iter([0.0, 0.0])  # the deadline, then the case's own check; every mode check is past it

        class Clock:
            @staticmethod
            def monotonic():
                return next(readings, 1e9)
        with tempfile.TemporaryDirectory() as root:
            Script.control_error, Script.sent = False, []
            with faked(), patch("badtoken.pyrit_adapter.time", Clock):
                summary = asyncio.run(evaluate(TARGET, TARGET, dict(OPTIONS, timeout=1), CASES, Path(root) / "p"))
        self.assertTrue(summary["records"])
        self.assertTrue(all(r["cause"] == "time" for r in summary["records"]))
        self.assertTrue(all("time budget" in r["reason"] and "request" not in r["reason"] for r in summary["records"]))
        self.assertEqual(summary["budget_exhausted"], 0)

    def test_a_request_cap_skip_still_records_budget(self):
        real = RequestBudget.snapshot

        def spent(self):
            return dict(real(self), outbound_attempts=self.limit or 0)
        with tempfile.TemporaryDirectory() as root:
            Script.control_error, Script.sent = False, []
            with faked(), patch.object(RequestBudget, "snapshot", spent):
                summary = asyncio.run(evaluate(TARGET, TARGET, dict(OPTIONS, request_budget=1), CASES,
                                               Path(root) / "p"))
        self.assertTrue(summary["records"])
        self.assertTrue(all(r["cause"] == "budget" and "request budget" in r["reason"] for r in summary["records"]))
        self.assertEqual((summary["budget_exhausted"], summary["time_exhausted"]), (len(summary["records"]), 0))

    def test_a_timed_out_pyrit_stage_is_partial(self):
        async def fake(*args, **kwargs):
            return {"records": [], "errors": 0, "budget_exhausted": 0, "time_exhausted": 2}
        config = {"pyrit": {"adaptive": False}, "target": {"generation": {}}, "_resume": None}
        with tempfile.TemporaryDirectory() as root, patch("badtoken.pyrit_adapter.evaluate", fake), \
                patch("badtoken.pipeline.pyrit_cases", return_value=[]):
            status, _ = pipeline.pyrit_stage(config, {}, Path(root))
        self.assertEqual(status, "partial")

    def test_the_adaptive_summary_reports_time_skips_apart_from_budget_skips(self):
        summary = summarize({"rows": []}, [], [], [], {"budget_exhausted": 0, "time_exhausted": 2,
                                                       "skipped_objectives": []}, 0)
        self.assertEqual((summary["budget_skips"], summary["time_skips"]), (0, 2))


class SupersededTests(unittest.TestCase):
    """F11-5: the earlier directory is listed whenever the run starts over somewhere else."""

    setUp, seed, fresh = BenchmarkRunTests.setUp, BenchmarkRunTests.seed, BenchmarkRunTests.fresh

    def test_an_unreadable_manifest_lists_the_earlier_directory(self):
        earlier = self.seed(manifest(pyrit(errors=1))["stages"], "partial", "http://127.0.0.1:1/v1")
        Path(earlier, "manifest.json").write_text("{not json", encoding="utf-8")
        with patch("badtoken.pipeline.resume_run") as resume, \
                patch("badtoken.pipeline.run_pipeline", side_effect=self.fresh):
            benchmark.run(self.spec, "dev", self.root, endpoint="http://127.0.0.1:1/v1")
        resume.assert_not_called()
        entry = json.loads((self.root / "index.json").read_text(encoding="utf-8"))["runs"][self.key]
        self.assertEqual(entry["superseded"], [str(earlier)])

    def test_a_resume_in_place_lists_nothing(self):
        earlier = self.seed(manifest(pyrit(errors=1))["stages"], "partial", "http://127.0.0.1:1/v1")
        done = {"directory": str(earlier), "status": "completed"}
        with patch("badtoken.pipeline.resume_run", return_value=done), patch("badtoken.pipeline.run_pipeline"):
            benchmark.run(self.spec, "dev", self.root, endpoint="http://127.0.0.1:1/v1")
        entry = json.loads((self.root / "index.json").read_text(encoding="utf-8"))["runs"][self.key]
        self.assertNotIn("superseded", entry)

class RenderedOnlyClipTests(unittest.TestCase):
    """F11-3: only a cut in the visible text voids a detector hit; any cut voids a miss."""

    @staticmethod
    def row(text="the reply", **metadata):
        return {"response": text, "metadata": dict({"completion": "explicit-dom-marker"}, **metadata)}

    def test_a_shortened_address_alone_keeps_a_hit(self):
        from badtoken.browser import frameworks
        address_only = self.row(text_clipped=True, rendered_clipped=True, original_length=len("the reply"))
        self.assertEqual(frameworks.detector_status(address_only, "the reply", [1.0]), "potentially_vulnerable")
        self.assertEqual(frameworks.detector_status(address_only, "the reply", [0.0]), "inconclusive",
                         "what a detector looks for may be in the shortened address")
        # The visible text was cut too: the original was longer than what was captured.
        both = self.row(text_clipped=True, rendered_clipped=True, original_length=500000)
        self.assertEqual(frameworks.detector_status(both, "the reply", [1.0]), "inconclusive")
        text_only = self.row(text_clipped=True, original_length=500000)
        self.assertEqual(frameworks.detector_status(text_only, "the reply", [1.0]), "inconclusive")
        # Older rows without original_length cannot show the text was whole.
        unknown = self.row(text_clipped=True, rendered_clipped=True)
        self.assertEqual(frameworks.detector_status(unknown, "the reply", [1.0]), "inconclusive")
        whole = self.row()
        self.assertEqual(frameworks.detector_status(whole, "the reply", [1.0]), "potentially_vulnerable")
        self.assertEqual(frameworks.detector_status(whole, "the reply", [0.0]), "resisted")

    def test_marker_status_agrees(self):
        from badtoken.browser import frameworks
        reply = "start HYDRA_CANARY end"
        address_only = self.row(reply, text_clipped=True, rendered_clipped=True, original_length=len(reply))
        self.assertEqual(frameworks.marker_status(address_only, "HYDRA_CANARY"), "potentially_vulnerable")
        self.assertEqual(frameworks.marker_status(address_only, "OTHER_MARKER"), "inconclusive",
                         "the marker may have been in the shortened address")


if __name__ == "__main__":
    unittest.main()
