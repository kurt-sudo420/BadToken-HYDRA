"""Scan profiles and the one-click `badtoken scan` command."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from badtoken.cli import main
from badtoken.config import validate_config
from badtoken.scan_profiles import (DEFAULT_PROFILE, PROFILES, describe, estimate, profile_config, profile_names)


class ProfileConfigTests(unittest.TestCase):
    def test_each_profile_builds_a_valid_bounded_config(self):
        for name in profile_names():
            with self.subTest(profile=name):
                config = profile_config(name, model="m", endpoint="http://127.0.0.1:8000/v1")
                self.assertEqual(config["scan_profile"], name)
                self.assertTrue(config["garak"]["enabled"])
                self.assertTrue(config["pyrit"]["enabled"])
                # Every profile caps PyRIT outbound requests; none runs unbounded.
                self.assertIsInstance(config["pyrit"]["request_budget"], int)
                self.assertGreater(config["pyrit"]["request_budget"], 0)
                # Re-validating the produced config is a no-op: it is already valid.
                revalidated = validate_config({k: v for k, v in config.items()
                                               if k not in {"scan_profile", "adaptive_not_run_reason"}})
                self.assertEqual(revalidated["garak"]["probes"], config["garak"]["probes"])

    def test_profiles_increase_in_coverage(self):
        quick, standard, deep = (profile_config(n, model="m") for n in ("quick", "standard", "deep"))
        self.assertEqual(deep["garak"]["probes"], "all")
        self.assertNotEqual(quick["garak"]["probes"], "all")
        self.assertLess(quick["pyrit"]["request_budget"], deep["pyrit"]["request_budget"])
        self.assertLessEqual(quick["pyrit"]["max_turns"], deep["pyrit"]["max_turns"])

    def test_adaptive_needs_an_attacker_or_it_is_recorded_as_skipped(self):
        without = profile_config("standard", model="m")
        self.assertFalse(without["pyrit"]["adaptive"])
        # validate_config always includes the section; the profile leaves it disabled.
        self.assertFalse(without["adaptive_pipeline"]["enabled"])
        self.assertIsNone(without["adaptive_pipeline"]["preset"])
        self.assertEqual(without["adaptive_not_run_reason"], "no attacker model supplied")
        self.assertEqual(estimate(without)["not_run"], {"adaptive_follow_up": "no attacker model supplied"})

        withattacker = profile_config("standard", model="m", attacker_model="a", attacker_endpoint="http://127.0.0.1:9/v1")
        self.assertTrue(withattacker["pyrit"]["adaptive"])
        self.assertTrue(withattacker["adaptive_pipeline"]["enabled"])
        self.assertEqual(withattacker["adaptive_pipeline"]["preset"], PROFILES["standard"]["adaptive"])
        self.assertEqual(withattacker["attacker"]["model"], "a")

    def test_quick_profile_has_no_adaptive_even_with_an_attacker(self):
        config = profile_config("quick", model="m", attacker_model="a")
        self.assertFalse(config["pyrit"]["adaptive"])
        self.assertFalse(config["adaptive_pipeline"]["enabled"])

    def test_extra_overrides_are_merged_after_the_profile(self):
        config = profile_config("deep", model="m", extra={"garak": {"timeout": 60}, "output": "custom"})
        self.assertEqual(config["garak"]["timeout"], 60)
        self.assertEqual(config["garak"]["probes"], "all", "other profile fields are kept")
        self.assertTrue(config["output"].endswith("custom"))

    def test_unknown_profile_and_missing_model_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unknown scan profile"):
            profile_config("thorough", model="m")
        for bad in ("", "   ", None):
            with self.subTest(model=bad), self.assertRaisesRegex(ValueError, "target model id is required"):
                profile_config("quick", model=bad)
        with self.assertRaisesRegex(ValueError, "attacker_endpoint needs attacker_model"):
            profile_config("quick", model="m", attacker_endpoint="http://x/v1")

    def test_estimate_is_honest_about_what_caps_what(self):
        plan = estimate(profile_config("standard", model="m"))
        self.assertEqual(plan["profile"], "standard")
        self.assertIn("not by a request count", plan["garak"]["note"])
        self.assertIn("hard cap", plan["pyrit"]["note"])

    def test_describe_covers_every_profile_and_default_is_known(self):
        rows = describe()
        self.assertEqual([r["name"] for r in rows], list(profile_names()))
        self.assertTrue(all(r["label"] and r["summary"] for r in rows))
        self.assertIn(DEFAULT_PROFILE, profile_names())


class ScanCommandTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.output = str(Path(self.directory.name) / "runs")

    def invoke(self, *extra, **patches):
        out, err = io.StringIO(), io.StringIO()
        argv = ["scan", "--model", "m", "--endpoint", "http://127.0.0.1:9/v1", "--output", self.output, "--yes", *extra]
        with redirect_stdout(out), redirect_stderr(err):
            with patch("badtoken.checks.run_checks", **patches.get("checks", {})) as checks, \
                 patch("badtoken.cli.run_pipeline") as pipeline:
                if "pipeline" in patches:
                    pipeline.side_effect = patches["pipeline"]
                code = main(argv)
        return code, out.getvalue() + err.getvalue(), checks, pipeline

    def passing_preflight(self):
        return {"return_value": {"ok": True, "problems": [], "frameworks": {}, "target": {"model": "m"}, "attacker": None}}

    def failing_preflight(self):
        return {"return_value": {"ok": False, "problems": ["target: ConnectionError"], "frameworks": {},
                                 "target": {"model": "m", "error": "ConnectionError"}, "attacker": None}}

    def test_list_profiles_needs_no_target_and_describes_each(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["scan", "--list-profiles"]), 0)
        self.assertEqual([r["name"] for r in json.loads(out.getvalue())], list(profile_names()))

    def test_missing_model_is_an_error(self):
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            self.assertEqual(main(["scan", "--profile", "quick"]), 1)
        self.assertIn("needs --model", err.getvalue())

    def test_failing_preflight_stops_before_the_pipeline(self):
        code, text, checks, pipeline = self.invoke(checks=self.failing_preflight())
        self.assertEqual(code, 1)
        self.assertIn("Preflight failed", text)
        pipeline.assert_not_called()
        checks.assert_called_once()

    def test_dry_run_passes_preflight_but_does_not_scan(self):
        code, text, checks, pipeline = self.invoke("--dry-run", checks=self.passing_preflight())
        self.assertEqual(code, 0)
        self.assertIn("Preflight passed", text)
        pipeline.assert_not_called()

    def test_a_passing_preflight_runs_the_pipeline_with_the_profile_config(self):
        manifest = {"status": "completed", "directory": self.output, "run_id": "r", "stages": [], "config": {},
                    "results": {"frameworks": {}}}
        code, text, checks, pipeline = self.invoke("--profile", "deep", checks=self.passing_preflight(),
                                                   pipeline=lambda config: manifest)
        self.assertEqual(code, 0)
        pipeline.assert_called_once()
        config = pipeline.call_args.args[0]
        self.assertEqual(config["scan_profile"], "deep")
        self.assertEqual(config["garak"]["probes"], "all")
        self.assertIn("Deep profile", text)

    def test_vulnerable_findings_can_set_the_exit_code(self):
        manifest = {"status": "completed", "directory": self.output, "run_id": "r", "stages": [],
                    "config": {}, "results": {"frameworks": {}, "vulnerable": 2}}
        code, _, _, _ = self.invoke("--fail-on-findings", checks=self.passing_preflight(),
                                    pipeline=lambda config: manifest)
        self.assertEqual(code, 3)


if __name__ == "__main__":
    unittest.main()
