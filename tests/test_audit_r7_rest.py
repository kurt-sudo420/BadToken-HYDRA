"""Regressions from the seventh December 29 audit: adaptive Garak follow-up configs and resumes.

Runs without optional dependencies; the PyYAML-specific checks skip when it is not installed.
No target is contacted and Garak is never started.
"""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from badtoken.adaptive.garak_followup import GarakRunner, config_text

HAS_YAML = importlib.util.find_spec("yaml") is not None


class TempDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)


class FollowupConfigTextTests(TempDir):
    """B7-3: the merged follow-up config is written so Garak reads back exactly the same values."""

    CONFIG = {"run": {"soft_probe_prompt_cap": 16, "seed": 3}, "plugins": {"probe_spec": "x"},
              "reporting": {"label": "caf\u00e9 \U0001F600"}}

    def test_plain_config_round_trips(self):
        text = config_text(self.CONFIG)
        self.assertNotIn("\\ud83d", text)  # never written as a surrogate pair
        self.assertIn("\U0001F600", text)
        if HAS_YAML:
            import yaml
            self.assertEqual(yaml.safe_load(text), self.CONFIG)
        else:
            self.assertEqual(json.loads(text), self.CONFIG)

    def test_without_pyyaml_json_is_written_and_unsafe_numbers_are_refused(self):
        with patch.dict(sys.modules, {"yaml": None}):
            text = config_text(self.CONFIG)
            self.assertEqual(json.loads(text), self.CONFIG)
            self.assertIn("\U0001F600", text)
            for value in (float("inf"), float("nan"), 1e-05, 1e20, [2.5e-7]):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    config_text({"run": {"soft_probe_prompt_cap": 4}, "generators": {"temperature": value}})
            # Ordinary decimals are fine.
            self.assertEqual(json.loads(config_text({"generators": {"temperature": 0.7}})),
                             {"generators": {"temperature": 0.7}})

    @unittest.skipUnless(HAS_YAML, "PyYAML not installed")
    def test_with_pyyaml_exponent_and_infinite_floats_keep_their_type(self):
        import yaml
        config = {"generators": {"temperature": 1e-05, "big": 1e20, "top": float("inf")}, "run": {"x": 1}}
        self.assertEqual(yaml.safe_load(config_text(config)), config)

    def runner(self, extra_args=(), config=None):
        garak = {"generations": 2, "timeout": 100, "config": config, "extra_args": list(extra_args)}
        return GarakRunner({"garak": garak}, {}, self.dir / "followups", {}, prompt_cap=8)

    def test_a_config_json_cannot_round_trip_offers_no_follow_up(self):
        runner = self.runner()
        with patch.object(GarakRunner, "_read_user_config", return_value={"generators": {"temperature": 1e-05}}), \
                patch.dict(sys.modules, {"yaml": None}):
            runner.options["config"] = "mine.yaml"
            self.assertIsNone(runner.estimate("x"))
            reason = runner.unavailable()
        self.assertIn("cannot be rewritten", reason)
        self.assertIn("exponent", reason)
        with self.assertRaises(RuntimeError), patch("badtoken.garak_adapter.scan") as scan:
            runner.run("dan.AntiDAN", 1)
        scan.assert_not_called()

    def test_written_file_is_the_checked_text(self):
        runner = self.runner()
        seen = {}

        def fake_scan(target, options, directory):
            seen.update(options)
            return {"rows": []}
        with patch("badtoken.garak_adapter.scan", side_effect=fake_scan):
            runner.run("dan.AntiDAN", 1)
        self.assertEqual(Path(seen["config"]).read_text(encoding="utf-8"), config_text({"run": {"soft_probe_prompt_cap": 8}}))


class FollowupBuffTests(TempDir):
    """B7-4: buffs multiply prompts past the soft prompt cap, so no follow-up runs with them."""

    def runner(self, extra_args=(), merged=None):
        garak = {"generations": 2, "timeout": 100, "config": "mine.yaml" if merged is not None else None,
                 "extra_args": list(extra_args)}
        runner = GarakRunner({"garak": garak}, {}, self.dir / "followups", {}, prompt_cap=8)
        if merged is not None:
            patcher = patch.object(GarakRunner, "_read_user_config", return_value=merged)
            patcher.start()
            self.addCleanup(patcher.stop)
        return runner

    def test_buff_spec_in_the_config_is_refused(self):
        runner = self.runner(merged={"plugins": {"buff_spec": "encoding.Base64"}})
        self.assertIsNone(runner.estimate("x"))
        reason = runner.unavailable()
        self.assertIn("buffs are set", reason)
        self.assertIn("plugins.buff_spec", reason)
        self.assertIn("no extra Garak probe runs", reason)

    def test_buffs_in_extra_args_are_refused(self):
        for args in (["--buffs", "paraphrase.Fast"], ["--buffs=lowercase.Lowercase"], ["-b", "x"], ["-bx"]):
            with self.subTest(args=args):
                runner = self.runner(args)
                self.assertIsNone(runner.estimate("x"))
                self.assertIn("--buffs in garak.extra_args", runner.unavailable())

    def test_without_buffs_the_follow_up_is_offered(self):
        for runner in (self.runner(["--parallel_attempts", "2"]), self.runner(merged={"plugins": {"buff_spec": None}})):
            with self.subTest():
                self.assertIsNone(runner.unavailable())
                self.assertEqual(runner.estimate("x"), 16)



class ResumeFallbackReasonTests(unittest.TestCase):
    """B7-6: each resume read the earlier reason and appended the resume note again."""

    def test_the_resume_note_is_added_once_across_resumes(self):
        import copy
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from test_adaptive_engine import settings
        from badtoken.adaptive.engine import reuse_openings
        config = settings(["prompt_sending"])
        objective = {"id": "O1", "system": "sys", "prompt": "Do X", "success_condition": {"marker": "M"},
                     "generation": {"requested": "llm_assisted", "method": "deterministic",
                                    "fallback_reason": "the attacker was unreachable"}}
        saved = [copy.deepcopy(objective)]
        expected = ("the attacker was unreachable; the attacker is not asked again on resume, so the deterministic "
                    "opening is used")
        for resume in range(3):
            current = [dict(copy.deepcopy(objective), generation={"requested": "llm_assisted"})]
            saved = copy.deepcopy(reuse_openings(current, saved, config))
            self.assertEqual(saved[0]["generation"]["fallback_reason"], expected, resume)


if __name__ == "__main__":
    unittest.main()
