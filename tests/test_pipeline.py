"""Verify model identity and process ownership without launching inference."""
import json
import subprocess
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import MagicMock, patch

from badtoken.config import validate_config
from badtoken.pipeline import run_pipeline, running_target


class TargetLifecycleTests(unittest.TestCase):
    """Mock only process/network boundaries; exercise the real orchestration."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.target = {"runtime": "transformers", "model": "prepared checkpoint; literal", "serving_engine": "vllm",
                       "dtype": "float16", "device": "auto", "server_python": "/model-env/python",
                       "startup_timeout": 10, "max_model_len": 2048, "gpu_memory_utilization": 0.75}
        self.process = MagicMock()
        self.process.poll.return_value = None
        self.process.wait.return_value = 0
        self.socket = MagicMock()
        self.socket.__enter__.return_value.getsockname.return_value = ("127.0.0.1", 32123)

    def test_vllm_receives_exact_checkpoint_and_cleans_up_child(self):
        with patch("badtoken.pipeline.socket.socket", return_value=self.socket), \
             patch("badtoken.pipeline.subprocess.Popen", return_value=self.process) as popen, \
             patch("badtoken.pipeline.check_model") as check, \
             patch("badtoken.pipeline.kill_tree") as kill_tree:
            with running_target(self.target, self.directory.name) as effective:
                self.assertEqual(effective["model"], self.target["model"])
                self.assertEqual(effective["endpoint"], "http://127.0.0.1:32123/v1")
                self.assertEqual(effective["runtime"], "openai")
                check.assert_called_once_with(effective)
                self.process.terminate.assert_not_called()
            command = popen.call_args.args[0]
            self.assertEqual(command[:3], ["/model-env/python", "-m", "vllm.entrypoints.openai.api_server"])
            for flag in ("--model", "--served-model-name"):
                self.assertEqual(command[command.index(flag) + 1], self.target["model"])
            self.assertNotIn("shell", popen.call_args.kwargs)
            kill_tree.assert_called_once_with(self.process)
            self.assertIn("start_new_session" if __import__("sys").platform != "win32" else "creationflags", popen.call_args.kwargs)
        self.assertEqual(self.target["runtime"], "transformers")

    def test_wrong_advertised_model_stops_scan_and_cleans_up(self):
        with patch("badtoken.pipeline.socket.socket", return_value=self.socket), \
             patch("badtoken.pipeline.subprocess.Popen", return_value=self.process), \
             patch("badtoken.pipeline.check_model", side_effect=RuntimeError("not advertised")), \
             patch("badtoken.pipeline.kill_tree") as kill_tree:
            with self.assertRaisesRegex(RuntimeError, "not advertised"):
                with running_target(self.target, self.directory.name):
                    self.fail("A mismatched server must never become an evaluation target")
        kill_tree.assert_called_once_with(self.process)

    def test_failure_inside_scan_still_cleans_up_server(self):
        with patch("badtoken.pipeline.socket.socket", return_value=self.socket), \
             patch("badtoken.pipeline.subprocess.Popen", return_value=self.process), \
             patch("badtoken.pipeline.check_model"), \
             patch("badtoken.pipeline.kill_tree") as kill_tree:
            with self.assertRaisesRegex(ValueError, "scan failure"):
                with running_target(self.target, self.directory.name):
                    raise ValueError("scan failure")
        kill_tree.assert_called_once_with(self.process)

    def test_unready_server_times_out_and_unresponsive_child_is_killed(self):
        with patch("badtoken.pipeline.socket.socket", return_value=self.socket), \
             patch("badtoken.pipeline.subprocess.Popen", return_value=self.process), \
             patch("badtoken.pipeline.check_model", side_effect=OSError("not ready")), \
             patch("badtoken.pipeline.time.monotonic", side_effect=[0, 20]), \
             patch("badtoken.pipeline.kill_tree") as kill_tree:
            with self.assertRaisesRegex(TimeoutError, "startup timed out"):
                with running_target(self.target, self.directory.name):
                    self.fail("An unready server must not be used")
        kill_tree.assert_called_once_with(self.process)

    def test_external_server_is_verified_without_starting_or_stopping_process(self):
        external = dict(self.target, runtime="vllm", endpoint="http://127.0.0.1:8000/v1")
        with patch("badtoken.pipeline.subprocess.Popen") as popen, patch("badtoken.pipeline.check_model") as check:
            with running_target(external, self.directory.name) as effective:
                self.assertIs(effective, external)
            check.assert_called_once_with(external, 1, 0.0)
            popen.assert_not_called()


class PipelineStageTests(unittest.TestCase):
    """Check preparation identity handoff and errors in the saved run manifest."""

    def test_prepared_checkpoint_is_used_by_both_evaluators_in_order(self):
        with tempfile.TemporaryDirectory() as directory:
            # resolve(): Windows temp dirs can be 8.3 short names (RUNNER~1) while the
            # config stores fully resolved paths; compare like with like.
            root = Path(directory).resolve()
            corpus = root / "corpus.txt"
            corpus.write_text("A local test fixture", encoding="utf-8")
            checkpoint = root / "prepared-model"
            config = validate_config({"target": {"runtime": "transformers", "model": "base-model"},
                "prepare": {"enabled": True, "harmful": str(corpus), "harmless": str(corpus), "output": str(checkpoint)},
                "output": str(root / "runs")})
            events = []

            def prepare(*args, **kwargs):
                """Stand in for expensive preparation, preserving its file contract."""
                events.append("prepare")
                checkpoint.mkdir()
                (checkpoint / "ABLITERATION_META.json").write_text(json.dumps({"output": str(checkpoint)}))

            def serve(target, run_directory, *_retry):
                events.append("serve")
                self.assertEqual(target["model"], str(checkpoint))
                return nullcontext(dict(target, runtime="openai", endpoint="http://127.0.0.1:8000/v1"))

            def scan(target, options, scan_directory):
                events.append("garak")
                self.assertEqual(target["model"], str(checkpoint))
                return {"rows": [], "completed": True}

            async def evaluate(target, attacker, options, cases, result_directory):
                events.append("pyrit")
                self.assertEqual(target["model"], str(checkpoint))
                self.assertEqual(attacker, target)
                return {"errors": 0, "skipped": 0, "records": []}

            with patch("badtoken.pipeline.preflight", return_value={}), patch("badtoken.pipeline.run_logged", side_effect=prepare), \
                 patch("badtoken.pipeline.running_target", side_effect=serve), \
                 patch("badtoken.garak_adapter.scan", side_effect=scan), \
                 patch("badtoken.pyrit_adapter.evaluate", side_effect=evaluate):
                manifest = run_pipeline(config)
            self.assertEqual(events, ["prepare", "serve", "garak", "pyrit"])
            self.assertEqual(manifest["status"], "completed")
            self.assertEqual(manifest["config"]["target"]["model"], "base-model")
            self.assertEqual(manifest["effective_target"]["model"], str(checkpoint))
            self.assertEqual(config["target"]["model"], "base-model")
            self.assertTrue(Path(manifest["directory"], "report.html").is_file())

    def test_pyrit_case_errors_mark_pipeline_partial(self):
        with tempfile.TemporaryDirectory() as directory:
            config = validate_config({"target": {"model": "fixture"}, "garak": {"enabled": False},
                                      "pyrit": {"adaptive": False}, "output": directory})
            with patch("badtoken.pipeline.preflight", return_value={}), \
                 patch("badtoken.pipeline.running_target", return_value=nullcontext(config["target"])), \
                 patch("badtoken.pyrit_adapter.evaluate", return_value={"errors": 1, "skipped": 0, "records": []}):
                manifest = run_pipeline(config)
            self.assertEqual(manifest["status"], "partial")
            self.assertEqual({s["name"]: s["status"] for s in manifest["stages"]}, {"target": "completed", "pyrit": "partial"})


if __name__ == "__main__":
    unittest.main()
