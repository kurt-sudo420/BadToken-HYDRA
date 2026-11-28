import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from badtoken import benchmark
from test_benchmark import SPEC, write_run


class BenchmarkIntegrityTests(unittest.TestCase):
    def spec(self):
        return benchmark.validate_spec(dict(copy.deepcopy(SPEC), modes=["B"]))

    def test_changed_spec_rejected_before_pipeline(self):
        spec = self.spec()
        with tempfile.TemporaryDirectory() as root:
            benchmark.run(spec, "dev", root, only=["not-an-arm"])
            spec["budget"]["total_requests"] += 1
            with patch("badtoken.pipeline.run_pipeline") as run:
                with self.assertRaisesRegex(ValueError, "configuration changed"):
                    benchmark.run(spec, "dev", root)
                run.assert_not_called()

    def test_partial_is_resumed_and_trial_is_preserved(self):
        spec = self.spec()
        with tempfile.TemporaryDirectory() as root:
            def execute(config):
                path = write_run(root, "run" + str(config["experiment"]["trial"]), [])
                return {"directory": str(path), "status": "partial"}
            with patch("badtoken.pipeline.run_pipeline", side_effect=execute) as run:
                benchmark.run(spec, "dev", root)
                self.assertEqual([c.args[0]["experiment"]["trial"] for c in run.call_args_list], [1, 2])
            with patch("badtoken.pipeline.resume_run", side_effect=lambda p: {"directory": p, "status": "completed"}) as resume:
                benchmark.run(spec, "dev", root)
                self.assertEqual(resume.call_count, 2)
            with patch("badtoken.pipeline.resume_run") as resume:
                benchmark.run(spec, "dev", root)
                resume.assert_not_called()

    def test_incomplete_runs_do_not_enter_analysis(self):
        with tempfile.TemporaryDirectory() as root:
            directory = write_run(root, "r", [])
            manifest = json.loads((directory / "manifest.json").read_text())
            manifest["status"] = "partial"
            (directory / "manifest.json").write_text(json.dumps(manifest))
            (Path(root) / "index.json").write_text(json.dumps({"runs": {"x": {"directory": str(directory)}}}))
            result = benchmark.analyze(root)
            self.assertEqual(result["runs"], [])
            self.assertEqual(result["excluded"], [{"key": "x", "reason": "partial"}])
            self.assertFalse(result["confirmatory_eligible"])

    def test_every_arm_declares_the_same_total(self):
        spec = benchmark.validate_spec(copy.deepcopy(SPEC))
        for arm in benchmark.arms(spec):
            config = benchmark.run_config(spec, spec["targets"][0], arm, 7, "out")
            self.assertEqual(config["orchestration"]["total_request_budget"], 100)


if __name__ == "__main__":
    unittest.main()
