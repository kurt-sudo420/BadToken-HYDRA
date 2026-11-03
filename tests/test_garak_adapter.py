"""Garak adapter command construction and failure handling, without running Garak."""
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from badtoken.config import validate_config
from badtoken.errors import StageError
from badtoken.garak_adapter import build_command, scan, selection_spec
from badtoken.process import run_logged

COMPLETE = [{"entry_type": "init", "run": "run-a", "garak_version": "0.16.0"},
            {"entry_type": "eval", "probe": "dan.AntiDAN", "detector": "dan.AntiDAN", "passed": 1, "fails": 0,
             "nones": 0, "total_evaluated": 1},
            {"entry_type": "completion"}]


class GarakAdapterTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name)
        self.config = validate_config({"target": {"model": "m"}, "output": self.directory.name})

    def fake_garak(self, code=0, rows=None):
        """Stand in for the Garak child: optionally write a report, return an exit code."""
        def run(command, log, timeout, env, **_progress):
            self.assertEqual(env["PYTHONUTF8"], "1")
            self.assertIn("OPENAICOMPATIBLE_API_KEY", env)
            Path(log).write_text("garak output\n", encoding="utf-8")
            if rows is not None:
                (self.path / "garak" / "scan.report.jsonl").write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
            return code
        return patch("badtoken.garak_adapter.run_logged", side_effect=run)

    def test_legacy_probe_lists_translate_to_unified_spec(self):
        for probes, spec in (("all", "probes.*"), ("dan, encoding.InjectHex", "probes.dan,probes.encoding.InjectHex")):
            self.assertEqual(selection_spec({"probes": probes}), spec)
        self.assertEqual(selection_spec({"probes": "all", "spec": "tag:owasp:llm01"}), "tag:owasp:llm01")

    def test_native_options_pass_through_and_token_parameter_is_honored(self):
        c = validate_config({"target": {"model": "m", "token_parameter": "max_completion_tokens"},
                             "garak": {"parallel_attempts": 8, "seed": 7, "max_tokens": 64,
                                       "extra_args": ["--detectors", "always.Pass"]}})
        command = build_command(c["target"], c["garak"], self.path)
        for flag, value in (("--parallel_attempts", "8"), ("--seed", "7"), ("--detectors", "always.Pass")):
            self.assertEqual(command[command.index(flag) + 1], value)
        generator = json.loads((self.path / "generator.json").read_text())["openai"]["OpenAICompatible"]
        self.assertEqual(generator["extra_params"], {"max_completion_tokens": 64})
        self.assertEqual(generator["suppressed_params"], ["max_tokens"])

    def test_managed_flags_cannot_be_overridden(self):
        for arg in ("--target_name", "--report_prefix=x", "--probes", "--buffs"):
            with self.subTest(arg=arg), self.assertRaisesRegex(ValueError, "managed"):
                validate_config({"target": {"model": "m"}, "garak": {"extra_args": [arg]}})

    def test_successful_scan_returns_summary(self):
        with self.fake_garak(rows=COMPLETE):
            summary = scan(self.config["target"], self.config["garak"], self.path / "garak")
        self.assertTrue(summary["completed"])
        self.assertTrue((self.path / "garak" / "command.json").is_file())

    def test_nonzero_exit_keeps_partial_evidence_and_log_tail(self):
        with self.fake_garak(code=3, rows=COMPLETE[:2]), self.assertRaisesRegex(StageError, "status 3") as raised:
            scan(self.config["target"], self.config["garak"], self.path / "garak")
        self.assertIn("garak output", str(raised.exception))
        self.assertEqual(len(raised.exception.result["rows"]), 1)

    def test_success_exit_without_report_is_a_failure(self):
        # Garak 0.16.0 exits 0 for an unknown --spec without writing a report.
        with self.fake_garak(code=0, rows=None), self.assertRaisesRegex(StageError, "no report"):
            scan(self.config["target"], self.config["garak"], self.path / "garak")

    def test_incomplete_report_is_a_failure_with_summary(self):
        with self.fake_garak(rows=COMPLETE[:2]), self.assertRaisesRegex(StageError, "complete") as raised:
            scan(self.config["target"], self.config["garak"], self.path / "garak")
        self.assertFalse(raised.exception.result["completed"])

    def test_timeout_kills_child_process_tree(self):
        log = self.path / "child.log"
        code = "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); time.sleep(60)"
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            run_logged([sys.executable, "-c", code], log, timeout=1)
        self.assertLess(time.monotonic() - started, 30)


if __name__ == "__main__":
    unittest.main()
