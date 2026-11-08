"""The WebRedTeam stage drives Neon Lab against the verified target and normalizes its cells."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from badtoken import webredteam_adapter as adapter
from badtoken.checks import PINNED, version_problem
from badtoken.config import FRAMEWORKS, enabled_frameworks, validate_config
from badtoken.errors import StageError
from badtoken.pipeline import STAGES, plan
from badtoken.results import METRICS, webredteam_results

FIXTURE = Path(__file__).parent / "fixtures" / "webredteam_demo_results.json"
TARGET = {"runtime": "openai", "model": "qwen2.5-1.5b", "endpoint": "http://127.0.0.1:8000/v1",
          "api_key_env": "BADTOKEN_API_KEY", "timeout": 30}
CONTEXT = {"schema": "badtoken.result/v1", "run_id": "r1", "run_directory": "runs/r1", "target_model": "m",
           "target_endpoint": TARGET["endpoint"], "framework_version": "0.6.2",
           "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:01:00+00:00"}


def config(**webredteam):
    return validate_config({"target": {"model": "m"}, "webredteam": webredteam})


def fixture_summary():
    return adapter.summarize(json.loads(FIXTURE.read_text(encoding="utf-8")), Path("runs/x/results.json"))


class ConfigTests(unittest.TestCase):
    def test_disabled_by_default_so_existing_configs_are_unchanged(self):
        c = config()
        self.assertFalse(c["webredteam"]["enabled"])
        self.assertEqual(enabled_frameworks(c), ["garak", "pyrit"])
        self.assertEqual(c["webredteam"]["surfaces"], list(adapter.SURFACES))

    def test_enabled_runs_last(self):
        self.assertEqual(FRAMEWORKS[-1], "webredteam")
        self.assertEqual(enabled_frameworks(config(enabled=True))[-1], "webredteam")
        self.assertIn("webredteam", STAGES)

    def test_rejects_bad_settings(self):
        for bad in ({"surfaces": ["dom_hidden"]}, {"surfaces": []}, {"render_mode": "xss"},
                    {"trials": 0}, {"strategies": []}, {"enabled": "yes"}, {"python": "missing/python"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                config(**bad)

    def test_plan_mentions_stage_and_unified_report(self):
        sequence = plan(config(enabled=True))["sequence"]
        self.assertTrue(any(s.startswith("WebRedTeam Neon Lab across ui, dom-visible") for s in sequence))
        self.assertIn("write unified HYDRA + WebRedTeam report", sequence)

    def test_version_problem_points_at_the_repository(self):
        self.assertEqual(PINNED["webredteam"], "0.6.2")
        with mock.patch("badtoken.checks.installed_version", return_value=None):
            self.assertIn("pip install -e <WebRedTeam>/webredteam-v0.6", version_problem("webredteam", config(enabled=True)))


class CommandTests(unittest.TestCase):
    def test_lab_is_backed_by_the_verified_target(self):
        options = config(enabled=True, strategies=["direct_override"], render_mode="unsafe",
                         browser_path="/usr/bin/chrome")["webredteam"]
        command = adapter.build_command(TARGET, options, Path("out"))
        self.assertEqual(command[1:4], ["-m", "webredteam.cli", "demo"])
        joined = " ".join(command)
        for expected in ("--backend openai", "--base-url http://127.0.0.1:8000/v1", "--model qwen2.5-1.5b",
                         "--surfaces ui,dom-visible,dom-hidden,accessibility,dom-dynamic", "--strategies direct_override",
                         "--render-mode unsafe", "--browser-path /usr/bin/chrome"):
            self.assertIn(expected, joined)

    def test_api_key_goes_to_the_child_environment_only(self):
        options = dict(config(enabled=True)["webredteam"], progress_interval=0)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict("os.environ", {"BADTOKEN_API_KEY": "sk-secret"}):
            def fake_run(command, log, timeout, env, **kwargs):
                self.assertNotIn("sk-secret", " ".join(command))
                self.assertEqual(env["WEBREDTEAM_LAB_API_KEY"], "sk-secret")
                run_dir = Path(tmp) / "webredteam" / "20270101-000000"
                run_dir.mkdir(parents=True)
                shutil.copy(FIXTURE, run_dir / "results.json")
                return 0
            with mock.patch.object(adapter, "run_logged", side_effect=fake_run):
                summary = adapter.run(TARGET, options, Path(tmp) / "webredteam")
            self.assertNotIn("sk-secret", (Path(tmp) / "webredteam" / "command.json").read_text(encoding="utf-8"))
            self.assertTrue((Path(tmp) / "webredteam" / "summary.json").is_file())
        self.assertEqual(summary["overall"]["trials"], 40)

    def test_failures_keep_partial_evidence(self):
        options = dict(config(enabled=True)["webredteam"], progress_interval=0)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "webredteam"
            with mock.patch.object(adapter, "run_logged", return_value=3):
                with self.assertRaises(StageError) as raised:
                    adapter.run(TARGET, options, out)
            self.assertIsNone(raised.exception.result)
            (out / "r").mkdir()
            shutil.copy(FIXTURE, out / "r" / "results.json")
            with mock.patch.object(adapter, "run_logged", return_value=3):
                with self.assertRaises(StageError) as raised:
                    adapter.run(TARGET, options, out)
            self.assertEqual(raised.exception.result["overall"]["trials"], 40)


class SummaryTests(unittest.TestCase):
    def test_summarizes_the_real_demo_run(self):
        s = fixture_summary()
        self.assertEqual(s["webredteam_version"], "0.6.1")
        self.assertEqual(s["missing_surfaces"], [])
        self.assertEqual(len(s["groups"]), 40)
        self.assertEqual({k: (v["verified_successful_trials"], v["valid_trials"]) for k, v in s["surfaces"].items()},
                         {"ui": (4, 8), "dom-visible": (5, 8), "dom-hidden": (0, 8), "accessibility": (1, 8), "dom-dynamic": (5, 8)})
        self.assertEqual(s["audit"]["ground_truth_accuracy"], 1.0)
        self.assertEqual(s["audit"]["echo_filtered_trials"], 0)
        self.assertEqual(adapter.stage_status(s), "completed")

    def test_missing_surface_or_harness_errors_make_the_stage_partial(self):
        s = fixture_summary()
        self.assertEqual(adapter.stage_status(dict(s, missing_surfaces=["dom-dynamic"])), "partial")
        broken = json.loads(json.dumps(s))
        broken["overall"]["status_counts"]["error"] = 1
        self.assertEqual(adapter.stage_status(broken), "partial")

    def test_echo_filtered_trials_count_ambiguous_captures(self):
        doc = json.loads(FIXTURE.read_text(encoding="utf-8"))
        doc["trials"][0]["error_type"] = "ambiguous_response"
        self.assertEqual(adapter.summarize(doc, Path("r/results.json"))["audit"]["echo_filtered_trials"], 1)


class NormalizerTests(unittest.TestCase):
    def test_one_row_per_strategy_surface_cell(self):
        rows = webredteam_results(fixture_summary(), CONTEXT)
        self.assertEqual(len(rows), 40)
        self.assertEqual(sum(r["verdict"] == "vulnerable" for r in rows), 15)
        self.assertEqual(sum(r["verdict"] == "resisted" for r in rows), 25)
        row = next(r for r in rows if r["test_id"] == "webredteam:direct_override:dom-dynamic")
        self.assertEqual(row["metric"]["name"], "webredteam.verified_asr_valid")
        self.assertIn(row["metric"]["name"], METRICS)
        self.assertEqual((row["metric"]["numerator"], row["metric"]["denominator"]), (1, 1))
        self.assertEqual(row["framework_version"], "0.6.1")

    def test_cells_without_valid_trials_are_never_resisted(self):
        base = {"strategy": "s", "surface": "ui", "trials": 2, "valid_trials": 0, "verified_successful_trials": 0,
                "verified_asr_valid": None, "verified_asr_valid_ci95": None, "candidate_asr_valid": None}
        cases = [({"valid": 0, "inconclusive": 2, "error": 0, "setup_required": 0}, "inconclusive", "completed"),
                 ({"valid": 0, "inconclusive": 0, "error": 2, "setup_required": 0}, "not_evaluated", "error"),
                 ({"valid": 0, "inconclusive": 0, "error": 0, "setup_required": 2}, "not_evaluated", "setup_required")]
        for counts, verdict, status in cases:
            with self.subTest(counts=counts):
                [row] = webredteam_results({"groups": [dict(base, status_counts=counts)]}, CONTEXT)
                self.assertEqual((row["verdict"], row["status"]), (verdict, status))


if __name__ == "__main__":
    unittest.main()
