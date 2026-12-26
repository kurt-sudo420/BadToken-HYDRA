"""CLI selection overrides, dry-run checks, and the exit-code contract."""
import io
import json
import os
import signal
import sys
import time
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from badtoken.checks import pinned
from badtoken.checks import check_model, run_checks
from badtoken.cli import exit_status, main
from badtoken.config import validate_config
from badtoken.mock_target import MockTarget


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.config = Path(self.directory.name) / "config.json"
        self.config.write_text(json.dumps({"target": {"model": "m"}, "garak": {"probes": "dan"}}), encoding="utf-8")

    def test_exit_status_contract(self):
        cases = [("completed", 0, False, 0), ("partial", 0, False, 2), ("failed", 5, True, 1),
                 ("interrupted", 0, False, 130), ("completed", 2, True, 3), ("partial", 2, True, 3),
                 ("completed", 2, False, 0)]
        for status, vulnerable, flag, expected in cases:
            with self.subTest(status=status, vulnerable=vulnerable, flag=flag):
                self.assertEqual(exit_status({"status": status, "results": {"vulnerable": vulnerable}}, flag), expected)

    def test_plan_applies_framework_and_probe_overrides(self):
        code, out, _ = run_cli("plan", str(self.config), "--garak-only", "--probes", "encoding")
        plan = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(plan["frameworks"], ["garak"])
        self.assertIn("Garak --spec probes.encoding", plan["sequence"])
        code, out, _ = run_cli("plan", str(self.config), "--spec", "tag:owasp:llm01", "--fail-fast")
        plan = json.loads(out)
        self.assertEqual(plan["frameworks"], ["garak", "pyrit"])
        self.assertIn("Garak --spec tag:owasp:llm01", plan["sequence"])
        self.assertTrue(plan["config"]["orchestration"]["fail_fast"])

    def test_usage_and_config_errors_exit_1_not_partial(self):
        self.assertEqual(run_cli("run", str(self.config), "--frameworks", "bogus")[0], 1)
        self.config.write_text("{not json", encoding="utf-8")
        code, _, err = run_cli("plan", str(self.config))
        self.assertEqual(code, 1)
        self.assertIn("not valid JSON", err)

    def test_dry_run_reports_unreachable_endpoint_without_scanning(self):
        self.config.write_text(json.dumps({"target": {"model": "m", "endpoint": "http://127.0.0.1:9/v1"},
                                           "orchestration": {"discovery_retries": 1}}), encoding="utf-8")
        with patch("badtoken.checks.installed_version", side_effect=lambda name, python=None: pinned(name)), \
             patch("badtoken.checks.import_check", return_value={"ok": True}), \
             patch("badtoken.cli.run_pipeline") as run:
            code, out, _ = run_cli("run", str(self.config), "--dry-run")
            run.assert_not_called()
        report = json.loads(out)
        self.assertEqual(code, 1)
        self.assertFalse(report["ok"])
        self.assertTrue(any(p.startswith("target:") for p in report["problems"]))

    def test_checks_flag_version_mismatch_and_pass_live_mock(self):
        with MockTarget() as mock:
            config = validate_config({"target": {"model": "mock-victim", "endpoint": mock.endpoint},
                                      "attacker": {"model": "mock-attacker", "endpoint": mock.endpoint}})
            with patch("badtoken.checks.installed_version", side_effect=lambda name, python=None: "0.15.0" if name == "garak" else pinned(name)):
                report = run_checks(config, imports=False)
        # The wording matches version_problem() so the install hint is printed (December 2026 audit).
        self.assertEqual(report["problems"], [f"garak: Install garak=={pinned('garak')} (found 0.15.0) using the project extras"])
        self.assertTrue(report["target"]["model_ok"] and report["attacker"]["chat"]["ok"])

    @unittest.skipIf(sys.platform == "win32", "SIGTERM cannot be delivered to a console process on Windows")
    def test_sigterm_takes_the_interrupt_path_and_the_handler_is_restored(self):
        before = signal.getsignal(signal.SIGTERM)

        def cancelled(argv):
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(5)  # the handler interrupts this

        with patch("badtoken.cli._main", side_effect=cancelled), self.assertRaises(KeyboardInterrupt):
            main(["plan", str(self.config)])
        self.assertIs(signal.getsignal(signal.SIGTERM), before)

    def test_model_discovery_retries_transient_failures(self):
        with MockTarget(fail_first=2) as mock:
            target = validate_config({"target": {"model": "mock-victim", "endpoint": mock.endpoint}})["target"]
            self.assertIn("mock-victim", check_model(target, retries=3, delay=0))
        with MockTarget(fail_first=2) as mock:
            target = validate_config({"target": {"model": "mock-victim", "endpoint": mock.endpoint}})["target"]
            with self.assertRaisesRegex(ConnectionError, "after 2 attempt"):
                check_model(target, retries=2, delay=0)


if __name__ == "__main__":
    unittest.main()
