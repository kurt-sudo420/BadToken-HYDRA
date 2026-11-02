"""Onboarding regression tests: no credentials, target calls, or overwrites."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from badtoken.cli import main
from badtoken.config import load_config
from badtoken.onboarding import build_config, init_from_args, save_config


class OnboardingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with patch("sys.stdin", new=io.StringIO()), redirect_stdout(out), redirect_stderr(err):
            status = main(list(args))
        return status, out.getvalue(), err.getvalue()

    def test_init_generates_valid_bounded_config(self):
        path = self.root / "new-config.json"
        status, out, err = self.invoke(
            "init", "--runtime", "ollama", "--model", "qwen2.5:1.5b",
            "--config", str(path), "--ack-authorized")
        self.assertEqual(status, 0, err)
        saved = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(saved["garak"]["probes"], "dan.AntiDAN")
        self.assertTrue(saved["garak"]["enabled"])
        self.assertTrue(saved["pyrit"]["enabled"])
        self.assertFalse(saved["pyrit"]["adaptive"])
        self.assertFalse(saved["pyrit"]["images"])
        self.assertEqual(saved["target"]["endpoint"], "http://127.0.0.1:11434/v1")
        self.assertEqual(load_config(path)["target"]["model"], "qwen2.5:1.5b")
        self.assertIn("python -m badtoken check", out)
        self.assertNotIn("api_key\"", path.read_text(encoding="utf-8"))

    def test_fully_specified_flags_never_prompt_even_in_terminal(self):
        output = self.root / "unattended.json"
        with patch("sys.stdin", new=SimpleNamespace(isatty=lambda: True)), \
             patch("builtins.input", side_effect=AssertionError("unexpected prompt")), \
             redirect_stdout(io.StringIO()):
            status = main(["init", "--runtime", "ollama", "--model", "m",
                           "--ack-authorized", "--config", str(output)])
        self.assertEqual(status, 0)
        self.assertTrue(output.is_file())

    def test_existing_configuration_is_not_overwritten(self):
        path = self.root / "config.json"
        path.write_text("preserve this exactly", encoding="utf-8")
        status, _, err = self.invoke("init", "--runtime", "ollama", "--model", "m",
                                      "--config", str(path), "--ack-authorized")
        self.assertEqual(status, 1)
        self.assertEqual(path.read_text(encoding="utf-8"), "preserve this exactly")
        self.assertIn("FileExistsError", err)

    def test_noninteractive_requires_authorization_and_model(self):
        target = self.root / "unauthorized.json"
        status, _, err = self.invoke("init", "--runtime", "ollama", "--model", "m",
                                      "--config", str(target))
        self.assertEqual(status, 1)
        self.assertIn("--ack-authorized", err)
        self.assertFalse(target.exists())
        status, _, err = self.invoke("init", "--ack-authorized", "--config", str(target))
        self.assertEqual(status, 1)
        self.assertIn("--runtime and --model", err)
        self.assertFalse(target.exists())

    def test_research_preset_and_optional_attacker_endpoint(self):
        cfg = build_config(runtime="vllm", model="defender", profile="research",
                           endpoint="http://127.0.0.1:8000/v1",
                           attacker_model="attacker",
                           attacker_endpoint="http://127.0.0.1:8080/v1")
        self.assertTrue(cfg["pyrit"]["adaptive"])
        self.assertEqual(cfg["attacker"]["model"], "attacker")
        self.assertEqual(cfg["attacker"]["endpoint"], "http://127.0.0.1:8080/v1")
        self.assertEqual(cfg["attacker"]["api_key_env"], "BADTOKEN_ATTACKER_KEY")
        self.assertNotEqual(cfg["garak"]["probes"], "all")
        self.assertEqual(cfg["output"], "runs")

    def test_invalid_endpoint_and_credentials_are_rejected(self):
        config = build_config(runtime="openai", model="m",
                              endpoint="https://user:password@example.org/v1")
        path = self.root / "bad.json"
        with self.assertRaisesRegex(ValueError, "credentials"):
            save_config(path, config)
        self.assertFalse(path.exists())
        with self.assertRaisesRegex(ValueError, "requires --attacker-model"):
            build_config(runtime="ollama", model="m", attacker_endpoint="http://127.0.0.1:8000/v1")
        with self.assertRaisesRegex(ValueError, "supported endpoint runtime"):
            build_config(runtime="transformers", model="m")

    def test_init_does_not_call_model_or_framework_pipeline(self):
        path = self.root / "safe.json"
        with patch("badtoken.cli.run_pipeline") as pipeline, \
             patch("badtoken.pipeline.plan") as planner:
            status, _, _ = self.invoke(
                "init", "--runtime", "lmstudio", "--model", "my-model",
                "--config", str(path), "--ack-authorized")
        self.assertEqual(status, 0)
        pipeline.assert_not_called()
        planner.assert_not_called()

    def test_interactive_auth_decline_creates_nothing(self):
        path = self.root / "interactive.json"
        args = SimpleNamespace(config=path, runtime=None, model=None, endpoint=None,
            profile="quick", attacker_model=None, attacker_endpoint=None,
            cases=None, ack_authorized=False)
        with patch("builtins.input", side_effect=[
            "ollama", "model", "", "", "", "NO"
        ]):
            with self.assertRaisesRegex(ValueError, "Authorization not acknowledged"):
                init_from_args(args, interactive=True)
        self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
