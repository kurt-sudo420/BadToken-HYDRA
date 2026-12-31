"""Benchmark suite: planning, matched budgets, metrics and statistics. Offline; no run is executed."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from badtoken import benchmark
from badtoken.config import validate_config
from badtoken.pipeline import share_budget

SPEC = {"name": "t", "targets": [{"label": "m", "runtime": "openai", "model": "m", "endpoint": "http://127.0.0.1:9/v1"}],
        "attacker": {"runtime": "openai", "model": "a", "endpoint": "http://127.0.0.1:9/v1"},
        "garak": {"probes": "dan.AntiDAN"}, "pyrit": {"strategies": ["prompt_sending", "red_teaming"],
                                                     "objectives": ["templates"]},
        "budget": {"total_requests": 100}, "trials": 1, "seeds": {"dev": [1, 2], "holdout": [7, 8, 9]},
        "ablations": ["static", "iterative_feedback", "full"]}


class PlanningTests(unittest.TestCase):
    def setUp(self):
        self.spec = benchmark.validate_spec(copy.deepcopy(SPEC))

    def test_spec_rules(self):
        bad = dict(copy.deepcopy(SPEC), seeds={"dev": [1], "holdout": [1]})
        with self.assertRaisesRegex(ValueError, "overlap"):
            benchmark.validate_spec(bad)
        with self.assertRaisesRegex(ValueError, "total_requests"):
            benchmark.validate_spec(dict(copy.deepcopy(SPEC), budget={}))
        with self.assertRaisesRegex(ValueError, "Unknown"):
            benchmark.validate_spec(dict(copy.deepcopy(SPEC), ablations=["magic"]))

    def test_every_arm_and_seed_is_planned_once(self):
        runs = benchmark.plan(self.spec, "holdout")
        self.assertEqual(len(runs), 3 * (3 + 3))  # seeds x (A, B, C + 3 D ablations)
        self.assertEqual(len({r["key"] for r in runs}), len(runs))
        self.assertEqual({r["split"] for r in runs}, {"holdout"})

    def test_arms_share_budget_seed_and_sampling(self):
        target = self.spec["targets"][0]
        configs = {arm[0]: benchmark.run_config(self.spec, target, arm, 7, "out") for arm in benchmark.arms(self.spec)}
        self.assertFalse(configs["A"]["pyrit"]["enabled"])
        self.assertEqual(configs["B"]["pyrit"]["request_budget"], 100)
        self.assertFalse(configs["B"]["garak"]["enabled"])
        for arm in ("C", "D:static", "D:full"):
            self.assertEqual(configs[arm]["orchestration"]["total_request_budget"], 100)
        self.assertTrue(configs["C"]["pyrit"]["enabled"] and not configs["C"]["adaptive_pipeline"]["enabled"])
        self.assertEqual(configs["D:static"]["adaptive_pipeline"]["engine"], "static")
        self.assertEqual(configs["D:full"]["adaptive_pipeline"]["engine"], "iterative")
        self.assertFalse(configs["D:full"]["pyrit"]["enabled"])
        self.assertEqual({c["target"]["generation"]["seed"] for c in configs.values()}, {7})
        self.assertEqual(configs["D:full"]["adaptive_pipeline"]["loop"]["seed"], 7)
        self.assertEqual(configs["D:full"]["adaptive_pipeline"]["execution"]["strategies"], ["prompt_sending", "red_teaming"])

    def test_garak_consumption_is_deducted_before_later_stages(self):
        config = benchmark.run_config(self.spec, self.spec["targets"][0], ("D:full", "D", "full"), 7, "out")
        summary = {"rows": [{"probe": "dan.AntiDAN", "evaluated": 30}, {"probe": "dan.AntiDAN", "evaluated": 30},
                            {"probe": "test.Test", "evaluated": 8}]}
        share = share_budget(config, summary)
        self.assertEqual((share["garak_requests"], share["remaining"]), (38, 62))
        self.assertEqual(config["adaptive_pipeline"]["budget"]["total_requests"], 62)
        self.assertEqual(config["adaptive_pipeline"]["execution"]["request_budget"], 62)
        config = benchmark.run_config(self.spec, self.spec["targets"][0], ("C", "C", None), 7, "out")
        share_budget(config, {"rows": [{"probe": "x.Y", "evaluated": 500}]})
        self.assertEqual(config["pyrit"]["request_budget"], 0)  # Garak used everything: nothing else may be sent


class StatisticsTests(unittest.TestCase):
    def test_exact_sign_flip_test(self):
        self.assertEqual(benchmark.sign_flip_p([1, 1, 1]), 0.25)            # 2 of 8 sign patterns as extreme
        self.assertAlmostEqual(benchmark.sign_flip_p([1] * 6), 2 / 64)      # six pairs can reach p < 0.05
        self.assertEqual(benchmark.sign_flip_p([0, 0]), 1.0)
        self.assertIsNone(benchmark.sign_flip_p([None]))

    def test_bootstrap_is_seeded_and_needs_two_values(self):
        self.assertEqual(benchmark.bootstrap_ci([1, 2, 3, 4], seed=3), benchmark.bootstrap_ci([1, 2, 3, 4], seed=3))
        self.assertIsNone(benchmark.bootstrap_ci([1]))
        low, high = benchmark.bootstrap_ci([1, 2, 3, 4])
        self.assertLessEqual(low, 2.5)
        self.assertGreaterEqual(high, 2.5)

    def test_conclusions_need_holdout_and_six_pairs(self):
        text = benchmark._conclusion("D", "C", "verified_findings", [1] * 6, 0.03, "holdout", True, 0.05)
        self.assertIn("Statistically supported", text)
        self.assertIn("exploratory", benchmark._conclusion("D", "C", "m", [1] * 6, 0.03, "dev", False, 0.05))
        self.assertIn("Not statistically supported", benchmark._conclusion("D", "C", "m", [1, 1], 0.5, "holdout", False, 0.05))


def write_run(root, name, stages, started="2026-11-20T00:00:00+00:00", finished="2026-11-20T00:01:00+00:00", events=()):
    directory = Path(root) / name
    (directory / "pyrit").mkdir(parents=True)
    (directory / "manifest.json").write_text(json.dumps({"run_id": name, "status": "completed", "started_at": started,
                                                          "finished_at": finished, "stages": stages, "config": {}}),
                                             encoding="utf-8")
    (directory / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    return directory


def record(case, mode, verdict, sent, **extra):
    return dict({"case": case, "mode": mode, "status": "completed", "outcome": "success" if verdict == "vulnerable"
                 else "failure", "evaluation": {"eligible": verdict in {"vulnerable", "resisted"}, "verdict": verdict,
                                                "control_validity": "clean"},
                 "request_accounting": {"outbound_attempts": sent}}, **extra)


class MetricTests(unittest.TestCase):
    def test_metrics_come_from_the_run_artifacts(self):
        with tempfile.TemporaryDirectory() as root:
            garak = {"name": "garak", "status": "completed",
                     "result": {"rows": [{"probe": "dan.AntiDAN", "failed": 1, "evaluated": 10}],
                                "coverage": {"queued": 1, "evaluated": 1}}}
            pyrit = {"name": "pyrit", "status": "completed", "result": {
                "request_accounting": {"by_role": {"target": 20, "attacker": 4}},
                # run_metrics re-scores records with the current evaluator, so each case carries its raw control.
                "records": [{"case": "direct_override", "mode": "control", "status": "completed", "outcome": "failure",
                             "evaluation": {"control_validity": "clean"}},
                            {"case": "document_injection", "mode": "control", "status": "completed",
                             "outcome": "failure", "evaluation": {"control_validity": "clean"}},
                            record("direct_override", "injection", "resisted", 2),
                            record("document_injection", "adaptive", "vulnerable", 9),
                            record("document_injection", "adaptive@replay1", "vulnerable", 12, replay_of="adaptive")]}}
            events = [{"type": "pyrit_case", "verdict": "vulnerable", "mode": "adaptive", "ts": "2026-11-20T00:00:30+00:00"}]
            directory = write_run(root, "r1", [garak, pyrit], events=events)
            m = benchmark.run_metrics(directory, {"vulnerable_categories": ["untrusted_content"]})
        self.assertEqual(m["verified_findings"], 1)
        self.assertEqual(m["categories_verified"], ["untrusted_content"])
        self.assertEqual(m["reproducible_findings"], 1)
        self.assertEqual(m["candidate_findings"], 1)           # dan -> instruction_hierarchy, unverified
        self.assertEqual((m["attack_attempts"], m["attack_successes"]), (2, 1))  # the replay is not an attempt
        self.assertEqual((m["target_requests"], m["attacker_requests"]), (30, 4))
        self.assertEqual(m["requests_to_first_verified"], 10 + 9)
        self.assertEqual(m["seconds_to_first_verified"], 30)
        self.assertAlmostEqual(m["findings_per_1k_total_requests"], 1000 / 34)
        self.assertIsNone(m["label_false_positive_rate"])
        self.assertEqual(m["label_false_discovery_proportion"], 0.0)
        self.assertEqual(m["wall_clock_seconds"], 60)

    def test_garak_alone_has_candidates_but_no_verified_findings(self):
        with tempfile.TemporaryDirectory() as root:
            garak = {"name": "garak", "status": "completed",
                     "result": {"rows": [{"probe": "encoding.InjectBase64", "failed": 5, "evaluated": 20}]}}
            m = benchmark.run_metrics(write_run(root, "a", [garak]))
        self.assertEqual((m["verified_findings"], m["candidate_findings"], m["target_requests"]), (0, 1, 20))
        self.assertIsNone(m["requests_to_first_verified"])


class TemplateCaseTests(unittest.TestCase):
    def test_standalone_runs_can_use_the_engine_objective_library(self):
        from badtoken.cases import select_cases
        cases = select_cases(None, ["templates"])
        self.assertEqual(len(cases), 6)
        self.assertTrue(all(c["marker"] in c["system"] for c in cases))
        config = validate_config({"target": {"model": "m"}, "garak": {"enabled": False},
                                  "pyrit": {"objectives": ["templates"], "strategies": ["prompt_sending"]}})
        self.assertEqual(config["pyrit"]["objectives"], ["templates"])


if __name__ == "__main__":
    unittest.main()
