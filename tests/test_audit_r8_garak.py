"""Regressions from the eighth December 29 audit round: resuming a Garak scan that exhausted its queue (R8-4).

After Garak crashed on the last queued probe, the scan ends completed with an exhausted block (every probe had its
turn; the crashed one is listed as not evaluated). A resume without --retry-failed owes nothing, so it rebuilt the
summary from Garak's reports, which only show a last segment that never completed: garak/summary.json was rewritten
with completed false and no exhausted block, and garak_compare and `badtoken import` read completed.

No Garak process is started.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_garak_isolation import FakeGarak, report  # noqa: E402

from badtoken.config import validate_config  # noqa: E402
from badtoken.pipeline import garak_stage  # noqa: E402


class GarakExhaustedResumeTests(unittest.TestCase):
    """R8-4: a resume that owes nothing keeps the verdict of a scan that crashed on its last queued probe."""

    def run_stage(self, config, directory, fake):
        with patch("badtoken.garak_adapter.run_logged", side_effect=fake):
            return garak_stage(config, config["target"], directory)

    def test_resume_without_retry_keeps_completed_and_exhausted(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            config = validate_config({"target": {"model": "m"}, "output": root, "garak": {"probes": "a,b,c"}})
            queue = ["a.A", "b.B", "c.C"]
            console = ("probes.c.C:   0%|  | 0/8 [00:00<?, ?it/s]Traceback (most recent call last):\n"
                       "IndexError: boom\n")
            first = FakeGarak(self, {"report": report(queue, ["a.A", "b.B"], False), "console": console, "code": 1})
            status, summary = self.run_stage(config, directory, first)
            self.assertEqual((status, summary["completed"], summary["exhausted"]["stopped_at"]),
                             ("partial", True, "c.C"))
            resumed = dict(config, _resume={"retry_failed": False, "prior": {"garak": status}})
            idle = FakeGarak(self, {"report": report(["c.C"], ["c.C"], True, run="run-2")})
            status, summary = self.run_stage(resumed, directory, idle)
            self.assertEqual(idle.specs, [])  # nothing was owed, so Garak did not run
            saved = json.loads((directory / "garak" / "summary.json").read_text())
            for result in (summary, saved):
                self.assertTrue(result["completed"])
                self.assertEqual(result["exhausted"]["stopped_at"], "c.C")
                self.assertEqual([gap["probe"] for gap in result["coverage"]["not_evaluated"]], ["c.C"])
            self.assertEqual(status, "partial")
            # Resuming again is stable.
            status, again = self.run_stage(resumed, directory, idle)
            self.assertEqual((again["completed"], again["exhausted"]["stopped_at"]), (True, "c.C"))
            # A retry that evaluates the probe clears the exhausted block.
            retried = dict(config, _resume={"retry_failed": True, "prior": {"garak": status}})
            rerun = FakeGarak(self, {"report": report(["c.C"], ["c.C"], True, run="run-2")})
            status, summary = self.run_stage(retried, directory, rerun)
            self.assertEqual((status, summary["completed"], "exhausted" in summary), ("completed", True, False))

    def test_a_summary_without_exhaustion_is_not_upgraded(self):
        from badtoken.garak_adapter import prior_exhaustion
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            summary = {"segments": [{"segment": 1}], "coverage": {"not_evaluated": [
                {"probe": "c.C", "status": "stopped", "segment": 1}]}}
            self.assertIsNone(prior_exhaustion(directory, summary))
            (directory / "summary.json").write_text(json.dumps({"completed": False, "exhausted": {"stopped_at": "c.C"}}))
            self.assertIsNone(prior_exhaustion(directory, summary))
            (directory / "summary.json").write_text(json.dumps({"completed": True, "exhausted": {"stopped_at": "c.C"}}))
            self.assertEqual(prior_exhaustion(directory, summary), {"stopped_at": "c.C"})
            # A different probe stopped the last segment, or a probe was never reached: not the same state.
            summary["coverage"]["not_evaluated"][0]["probe"] = "b.B"
            self.assertIsNone(prior_exhaustion(directory, summary))
            summary["coverage"]["not_evaluated"] = [{"probe": "c.C", "status": "stopped", "segment": 1},
                                                    {"probe": "d.D", "status": "not_reached", "segment": 1}]
            self.assertIsNone(prior_exhaustion(directory, summary))


if __name__ == "__main__":
    unittest.main()
