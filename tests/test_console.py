"""Human-readable output: progress heartbeats, run/check summaries, fix-it hints.

stdout must stay machine-readable JSON; everything human goes to stderr.
"""
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from badtoken.checks import pinned
from badtoken.cli import main
from badtoken.console import duration, hints_for, last_line, run_summary_text
from badtoken.process import run_logged


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


MANIFEST = {
    "run_id": "r1", "status": "partial", "directory": "/runs/r1",
    "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:01:05+00:00",
    "effective_target": {"model": "qwen2.5:1.5b", "endpoint": "http://127.0.0.1:11434/v1"},
    "stages": [{"name": "target", "status": "completed"},
               {"name": "garak", "status": "failed",
                "error": "StageError: Garak produced no report; last output:\nUnknown probe"},
               {"name": "pyrit", "status": "completed"}],
    "results": {"vulnerable": 1, "frameworks": {
        "garak": {"stage_status": "failed", "tests": 0, "verdicts": {"vulnerable": 0, "resisted": 0, "inconclusive": 0, "not_evaluated": 0, "baseline": 0}},
        "pyrit": {"stage_status": "completed", "tests": 5, "verdicts": {"vulnerable": 1, "resisted": 1, "inconclusive": 1, "not_evaluated": 0, "baseline": 2}}}},
}
ROWS = [{"framework": "pyrit", "verdict": "vulnerable", "attack_type": "direct_override:adaptive",
         "metric": {}, "evidence": {"turns": 2}}]


class HintTests(unittest.TestCase):
    def test_common_failures_get_actionable_hints(self):
        cases = {
            "ConnectionError: Cannot reach http://127.0.0.1:11434/v1/models after 3 attempt(s): [Errno 111] Connection refused": "ollama serve",
            "RuntimeError: Requested model 'qwen' is not advertised by /models (found: ['qwen2.5:1.5b'])": ":latest",
            "ValueError: Set BADTOKEN_API_KEY for this endpoint": "$env:",
            "Install garak==0.16.0 (found None) using the project extras": "pip install",
            "StageError: Garak produced no report; last output:\nUnknown probe": "--list_probes",
            "StageError: Garak exceeded its 60s budget and was stopped": "garak.timeout",
        }
        for error, expected in cases.items():
            with self.subTest(error=error[:40]):
                self.assertTrue(any(expected in hint for hint in hints_for(error)), hints_for(error))
        self.assertEqual(hints_for("something entirely new"), [])
        self.assertEqual(hints_for(None), [])

    def test_hints_are_ascii(self):
        from badtoken.console import HINTS
        for _, hint in HINTS:
            hint.encode("ascii")


class ProgressTests(unittest.TestCase):
    def test_heartbeat_reports_while_child_runs_and_returns_exit_code(self):
        calls = []
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "child.log"
            script = "import sys, time\nprint('probe dan.AntiDAN 1/3', flush=True)\ntime.sleep(1.2)\nsys.exit(4)"
            code = run_logged([sys.executable, "-c", script], log, timeout=30,
                              progress=lambda elapsed: calls.append((elapsed, last_line(log))), interval=0.3)
        self.assertEqual(code, 4)
        self.assertGreaterEqual(len(calls), 2)
        self.assertEqual(calls[-1][1], "probe dan.AntiDAN 1/3")

    def test_timeout_still_kills_and_raises_with_progress_enabled(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(subprocess.TimeoutExpired):
                run_logged([sys.executable, "-c", "import time; time.sleep(30)"], Path(directory) / "c.log",
                           timeout=0.8, progress=lambda e: None, interval=0.3)

    def test_progress_errors_never_break_the_child(self):
        def broken(_):
            raise RuntimeError("display failure")
        with tempfile.TemporaryDirectory() as directory:
            code = run_logged([sys.executable, "-c", "import time; time.sleep(0.8)"], Path(directory) / "c.log",
                              timeout=30, progress=broken, interval=0.2)
        self.assertEqual(code, 0)

    def test_last_line_strips_tqdm_and_ansi(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "c.log"
            log.write_text("start\nprobes.dan:  10%|#  | 1/10\r\x1b[32mprobes.dan:  50%|#####| 5/10\x1b[0m\n\n", encoding="utf-8")
            self.assertEqual(last_line(log), "probes.dan:  50%|#####| 5/10")
            self.assertEqual(last_line(Path(directory) / "missing.log"), "")

    def test_duration_formatting(self):
        self.assertEqual([duration(5), duration(65), duration(3725)], ["5s", "1m 05s", "1h 02m 05s"])


class SummaryTests(unittest.TestCase):
    def test_run_summary_lists_status_frameworks_problems_findings_and_next_steps(self):
        text = run_summary_text(MANIFEST, 2, ROWS)
        self.assertIn("PARTIAL (exit 2) in 1m 05s", text)
        self.assertIn("qwen2.5:1.5b @ http://127.0.0.1:11434/v1", text)
        self.assertIn("Pyrit    completed 5 tests: 1 vulnerable, 1 resisted, 1 inconclusive, 0 not evaluated, 2 baseline", text)
        self.assertIn("Problem  garak: StageError: Garak produced no report", text)
        self.assertIn("--list_probes", text)
        self.assertIn("direct_override:adaptive  (forbidden marker emitted after 2 turn(s))", text)
        self.assertIn("report.html", text)
        self.assertIn("never passes", text)
        text.encode("ascii")

    def test_cli_run_keeps_stdout_json_and_prints_summary_to_stderr(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "c.json"
            config.write_text(json.dumps({"target": {"model": "m"}}), encoding="utf-8")
            manifest = dict(MANIFEST, directory=directory)
            with patch("badtoken.cli.run_pipeline", return_value=manifest):
                code, out, err = run_cli("run", str(config))
        payload = json.loads(out)  # stdout is still pure JSON
        self.assertEqual(code, 2)
        self.assertEqual(payload["status"], "partial")
        self.assertTrue(any("--list_probes" in h for h in payload["hints"]["garak"]))
        self.assertIn("=== BadToken run r1: PARTIAL (exit 2)", err)

    def test_open_flag_opens_report(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "c.json"
            config.write_text(json.dumps({"target": {"model": "m"}}), encoding="utf-8")
            (Path(directory) / "report.html").write_text("<html></html>", encoding="utf-8")
            manifest = dict(MANIFEST, directory=directory, status="completed")
            with patch("badtoken.cli.run_pipeline", return_value=manifest), patch("webbrowser.open") as opened:
                run_cli("run", str(config), "--open")
            opened.assert_called_once()
            self.assertTrue(opened.call_args[0][0].startswith("file:"))

    def test_check_prints_readable_status_with_hints(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "c.json"
            config.write_text(json.dumps({"target": {"model": "m", "endpoint": "http://127.0.0.1:9/v1"},
                                          "orchestration": {"discovery_retries": 1}}), encoding="utf-8")
            with patch("badtoken.checks.installed_version", side_effect=lambda name, python=None: pinned(name)), \
                 patch("badtoken.checks.import_check", return_value={"ok": True}):
                code, out, err = run_cli("check", str(config))
        self.assertEqual(code, 1)
        self.assertTrue(json.loads(out)["hints"])
        self.assertIn("NOT READY", err)
        self.assertIn("[ok] garak", err)
        self.assertIn("[!!] target", err)
        self.assertIn("hint:", err)

    def test_progress_interval_is_validated(self):
        from badtoken.config import validate_config
        self.assertEqual(validate_config({"target": {"model": "m"}})["orchestration"]["progress_interval"], 30)
        with self.assertRaises(ValueError):
            validate_config({"target": {"model": "m"}, "orchestration": {"progress_interval": -1}})


if __name__ == "__main__":
    unittest.main()
