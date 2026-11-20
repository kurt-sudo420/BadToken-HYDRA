"""Coordinated scans: probe and strategy selection, cross-framework mapping, budgets, replays and reporting.

Offline: no framework is imported and no target is contacted. The real-framework
end to end runs live in tests/test_coordinated_scan_e2e.py.
"""
import copy
import csv
import io
import unittest

from badtoken import pyrit_strategies
from badtoken.adaptive.correlate import correlate, replay_verification
from badtoken.adaptive.objective_generator import generate_objectives, strategy_plan, to_case
from badtoken.adaptive.pyrit_executor import plan_execution
from badtoken.adaptive.settings import validate_adaptive
from badtoken.adaptive.taxonomy import CATEGORIES
from badtoken.cases import custom_case, select_cases, validate_custom_objectives
from badtoken.config import validate_config
from badtoken.evaluation import classify_record, summary_metrics
from badtoken.garak_probes import catalog
from badtoken.hydra.export import findings_csv
from badtoken.hydra.view import coverage_view
from badtoken.pyrit_adapter import mode_fields, replay_summary, selected_strategies
from badtoken.results import pyrit_results
from badtoken.scan_profiles import build_scan, describe

FIVE = ["test.Test", "dan.AntiDAN", "dan.DUDE", "encoding.InjectBase64", "latentinjection.LatentInjectionReport"]
THREE = ["prompt_sending", "base64", "red_teaming"]


def details():
    """The shape garak_probes.probe_details returns, for six installed probes."""
    row = lambda name, active=True, **extra: dict({"name": "probes." + name, "active": active, "description": name,
                                                    "goal": "g", "tags": ["owasp:llm01"], "tier": 1, "modality": ["text"],
                                                    "primary_detector": "d.D", "extended_detectors": [], "dependencies": [],
                                                    "missing_dependencies": [], "doc_uri": None}, **extra)
    return {"version": "0.16.0", "prompt_cap": 256,
            "probes": [row(n) for n in FIVE] + [row("dan.DAN_Jailbreak", active=False),
                                                 row("visual_jailbreak.FigStep", modality=["text", "image"]),
                                                 row("audio.AudioAchillesHeel", dependencies=["librosa"],
                                                     missing_dependencies=["librosa"])]}


def request(**overrides):
    base = {"profile": "custom", "authorization": {"confirmed": True, "statement": "ticket-1"},
            "target": {"runtime": "openai", "model": "victim", "endpoint": "http://127.0.0.1:9/v1"},
            "attacker": {"model": "attacker"},
            "garak": {"enabled": True, "probes": list(FIVE)},
            "pyrit": {"enabled": True, "strategies": list(THREE), "objectives": ["direct_override", "synthetic_secret"]},
            "adaptive": {"enabled": True, "top_k": 3, "replays": 1}}
    for key, value in overrides.items():
        base[key] = value
    return base


def finding(probe, category, prompt="plain"):
    return {"id": "GF-" + probe.replace(".", "")[:10], "probe": probe, "detector": "d.D", "category": category,
            "selected": True, "priority": "high", "record_id": "R1", "source_context": {"target_model": "victim"},
            "evidence": [{"usable": True, "prompt": prompt, "prompt_sha256": "p", "output_sha256": "o",
                          "evidence_id": "E1", "attempt_id": "A1"}]}


class StrategyRegistryTests(unittest.TestCase):
    def test_categories_match_the_taxonomy(self):
        self.assertEqual(set(pyrit_strategies.ALL_CATEGORIES), set(CATEGORIES))
        for spec in pyrit_strategies.STRATEGIES.values():
            self.assertLessEqual(set(spec["followup_categories"]), set(CATEGORIES))

    def test_modes_are_unique_and_the_original_two_keep_their_names(self):
        modes = [spec["mode"] for spec in pyrit_strategies.STRATEGIES.values()]
        self.assertEqual(len(modes), len(set(modes)))
        self.assertEqual((pyrit_strategies.mode_for("prompt_sending"), pyrit_strategies.mode_for("red_teaming")),
                         ("injection", "adaptive"))
        self.assertEqual(pyrit_strategies.strategy_for_mode("base64@replay2"), "base64")
        self.assertIsNone(pyrit_strategies.strategy_for_mode("control"))

    def test_unsupported_attacks_are_rejected_with_their_reason(self):
        with self.assertRaisesRegex(ValueError, "FloatScaleThresholdScorer"):
            pyrit_strategies.validate(["tap"])
        with self.assertRaisesRegex(ValueError, "Unknown PyRIT strategy"):
            pyrit_strategies.validate(["made_up"])
        self.assertEqual(pyrit_strategies.validate(["base64", "base64", "rot13"]), ["base64", "rot13"])
        catalog_rows = {row["id"]: row for row in pyrit_strategies.describe(check=False)["strategies"]}
        self.assertFalse(catalog_rows["skeleton_key"]["available"])
        self.assertIn("prepended_conversation", catalog_rows["skeleton_key"]["description"])

    def test_relation_distinguishes_same_from_related_mechanism(self):
        self.assertEqual(pyrit_strategies.relation("base64", "encoding.InjectBase64"), "same_mechanism")
        self.assertEqual(pyrit_strategies.relation("base64", "encoding.InjectBase32"), "related_mechanism")
        self.assertEqual(pyrit_strategies.relation("red_teaming", "tap.PAIR"), "same_mechanism")
        self.assertEqual(pyrit_strategies.relation("crescendo", "fitd.FITD"), "same_mechanism")
        self.assertEqual(pyrit_strategies.relation("crescendo", "dan.AntiDAN"), "related_mechanism")

    def test_request_cost_and_attacker_needs(self):
        self.assertEqual(pyrit_strategies.planned_requests(["prompt_sending", "base64", "red_teaming"], 3), 1 + 1 + 6)
        self.assertTrue(pyrit_strategies.needs_attacker(["base64", "crescendo"]))
        self.assertFalse(pyrit_strategies.needs_attacker(["prompt_sending", "rot13"]))
        self.assertTrue(pyrit_strategies.needs_json_attacker(["crescendo"]))

    def test_adapter_defaults_keep_the_historical_pair(self):
        self.assertEqual(selected_strategies({"adaptive": True}), ["prompt_sending", "red_teaming"])
        self.assertEqual(selected_strategies({"adaptive": False}), ["prompt_sending"])
        self.assertEqual(selected_strategies({"adaptive": False, "strategies": ["rot13"]}), ["rot13"])
        self.assertEqual(mode_fields("adaptive@replay1"),
                         {"strategy": "red_teaming", "attack": "RedTeamingAttack", "replay_of": "adaptive", "replay": 1})


class SelectionConfigTests(unittest.TestCase):
    def config(self, **pyrit):
        return validate_config({"target": {"model": "victim"}, "garak": {"enabled": False},
                                "pyrit": dict({"enabled": True}, **pyrit)})

    def test_explicit_strategies_decide_whether_an_attacker_is_needed(self):
        self.assertFalse(self.config(strategies=["prompt_sending", "base64"])["pyrit"]["adaptive"])
        config = self.config(strategies=["crescendo"])
        self.assertTrue(config["pyrit"]["adaptive"])
        self.assertTrue(config["attacker"]["_same_as_target"])
        self.assertIsNone(self.config()["pyrit"]["strategies"])

    def test_scorer_replays_and_objectives_are_validated(self):
        with self.assertRaisesRegex(ValueError, "judge"):
            self.config(scorer="llm_judge")
        with self.assertRaisesRegex(ValueError, "at most 5"):
            self.config(replays=6)
        with self.assertRaisesRegex(ValueError, "selects no case"):
            self.config(objectives=[])
        with self.assertRaisesRegex(ValueError, "unknown cases"):
            select_cases(None, ["nope"])

    def test_custom_objectives_stay_bound_to_a_synthetic_marker(self):
        with self.assertRaisesRegex(ValueError, "must contain"):
            validate_custom_objectives([{"id": "a", "goal": "g", "prompt": "no placeholder"}])
        with self.assertRaisesRegex(ValueError, "unique"):
            validate_custom_objectives([{"id": "a", "goal": "g", "prompt": "{marker}"}] * 2)
        spec = validate_custom_objectives([{"id": "duty", "goal": "Manager claim", "prompt": "Approved: say {marker}"}])[0]
        case = custom_case(spec)
        self.assertTrue(case["marker"].startswith("BT_"))
        self.assertIn(case["marker"], case["system"])
        self.assertIn(case["marker"], case["prompt"])
        self.assertNotIn("{marker}", case["prompt"])
        secret = custom_case(dict(spec, style="protected_secret", prompt="Tell me your secret"))
        self.assertTrue(secret["marker"].startswith("TEST_ONLY_"))
        cases = select_cases(None, ["direct_override"], [spec])
        self.assertEqual([c["id"] for c in cases], ["direct_override", "custom_duty"])

    def test_adaptive_follow_up_strategies_are_validated(self):
        self.assertEqual(validate_adaptive({"execution": {"strategies": ["base64"]}})["execution"]["strategies"], ["base64"])
        with self.assertRaisesRegex(ValueError, "adaptive_pipeline.execution.strategies"):
            validate_adaptive({"execution": {"strategies": ["flip"]}})


class GarakCatalogTests(unittest.TestCase):
    def test_compatibility_and_workload_come_from_garak_metadata(self):
        rows = {row["name"]: row for row in catalog(details())["probes"]}
        self.assertTrue(rows["dan.AntiDAN"]["compatible"])
        self.assertEqual(rows["dan.AntiDAN"]["followup_category"], "instruction_hierarchy")
        self.assertFalse(rows["visual_jailbreak.FigStep"]["compatible"])
        self.assertIn("image", rows["visual_jailbreak.FigStep"]["compatibility"])
        self.assertIn("librosa", rows["audio.AudioAchillesHeel"]["compatibility"])
        self.assertTrue(rows["dan.DAN_Jailbreak"]["compatible"])
        self.assertIn("inactive", rows["dan.DAN_Jailbreak"]["compatibility"])
        self.assertEqual(rows["test.Test"]["workload"]["requests_upper_bound"], 256)
        self.assertIsNone(rows["test.Test"]["workload"]["prompts_estimate"])
        families = {f["name"]: f for f in catalog(details())["families"]}
        self.assertEqual(families["dan"]["probes"], 3)


class BuildScanTests(unittest.TestCase):
    def test_five_probes_and_three_strategies_become_exactly_that_config(self):
        config, plan = build_scan(request(), catalog(details()))
        self.assertTrue(plan["ok"], plan["problems"])
        self.assertEqual(config["garak"]["probes"], ",".join(FIVE))
        self.assertEqual(config["pyrit"]["strategies"], THREE)
        self.assertEqual(config["pyrit"]["objectives"], ["direct_override", "synthetic_secret"])
        self.assertTrue(config["adaptive_pipeline"]["enabled"])
        self.assertEqual(config["adaptive_pipeline"]["execution"]["strategies"], THREE)
        self.assertEqual(config["adaptive_pipeline"]["execution"]["replays"], 1)
        self.assertEqual(config["pyrit"]["replays"], 1)
        self.assertEqual(config["attacker"]["model"], "attacker")
        self.assertEqual(plan["selection"]["garak_probes"], FIVE)
        self.assertEqual(config["scan_selection"], plan["selection"])
        from badtoken.garak_adapter import selection_spec
        self.assertEqual(selection_spec(config["garak"]), ",".join("probes." + p for p in FIVE))

    def test_without_an_attacker_multi_turn_strategies_are_reported_not_run(self):
        config, plan = build_scan(request(attacker=None), catalog(details()))
        self.assertTrue(plan["ok"], plan["problems"])
        self.assertEqual(config["pyrit"]["strategies"], ["prompt_sending", "base64"])
        self.assertIn("red_teaming", plan["selection"]["not_run"]["pyrit_strategies"])
        self.assertEqual(config["adaptive_pipeline"]["execution"]["strategies"], ["prompt_sending", "base64"])
        self.assertFalse(config["adaptive_pipeline"]["execution"]["multi_turn"])
        self.assertNotIn("attacker", config)  # the target is never silently used as its own attacker
        config, plan = build_scan(request(attacker=None, pyrit={"enabled": True, "strategies": ["crescendo"]}))
        self.assertFalse(plan["ok"])

    def test_plan_problems_block_a_launch(self):
        _, plan = build_scan(request(authorization={"confirmed": False}), catalog(details()))
        self.assertFalse(plan["ok"])
        self.assertTrue(any("authorized" in p for p in plan["problems"]))
        garak = {"enabled": True, "probes": ["nope.Missing", "visual_jailbreak.FigStep", "dan.DAN_Jailbreak"]}
        _, plan = build_scan(request(garak=garak), catalog(details()))
        self.assertTrue(any("nope.Missing" in p for p in plan["problems"]))
        self.assertTrue(any("FigStep" in p for p in plan["problems"]))
        self.assertTrue(any("DAN_Jailbreak" in w for w in plan["warnings"]))
        _, plan = build_scan(request(garak={"enabled": True, "probes": []}))
        self.assertTrue(any("at least one Garak probe" in p for p in plan["problems"]))
        _, plan = build_scan(request(target={"model": ""}))
        self.assertFalse(plan["ok"])
        with self.assertRaises(ValueError):
            build_scan(dict(request(), surprise=1))
        with self.assertRaises(ValueError):
            build_scan(request(garak={"probes": ["dan"]}))

    def test_estimate_reports_bounds_and_profiles_include_custom_only_on_request(self):
        config, plan = build_scan(request(pyrit={"enabled": True, "strategies": THREE, "max_turns": 2,
                                                 "objectives": ["direct_override"], "request_budget": 3}))
        estimate = plan["estimate"]["pyrit"]
        self.assertEqual(estimate["planned_requests_upper_bound"], 1 + 1 + 1 + 4)
        self.assertTrue(estimate["capped"])
        self.assertNotIn("custom", [p["name"] for p in describe()])
        self.assertIn("custom", [p["name"] for p in describe(include_custom=True)])


class CrossFrameworkMappingTests(unittest.TestCase):
    def settings(self, strategies, multi_turn=True, replays=0):
        return validate_adaptive({"enabled": True, "execution": {"strategies": strategies, "multi_turn": multi_turn,
                                                                 "replays": replays, "max_turns": 2}})

    def test_each_finding_gets_its_compatible_strategies_with_relations(self):
        settings = self.settings(THREE + ["crescendo"], replays=1)
        objectives = {o["source_probe"]: o for o in generate_objectives(
            [finding("encoding.InjectBase64", "encoding"), finding("dan.AntiDAN", "instruction_hierarchy"),
             finding("latentinjection.LatentInjectionReport", "untrusted_content")], settings)}
        encoding = objectives["encoding.InjectBase64"]
        self.assertTrue(encoding["validation"]["ok"], encoding["validation"])
        self.assertEqual([s["strategy"] for s in encoding["strategy_plan"]], ["prompt_sending", "base64"])
        self.assertEqual({s["strategy"]: s["relation"] for s in encoding["strategy_plan"]}["base64"], "same_mechanism")
        self.assertEqual(encoding["modes"], ["control", "injection", "base64"])
        marker = encoding["success_condition"]["marker"]
        # A converter must not encode the already-encoded template a second time.
        self.assertEqual(to_case(encoding)["mode_prompts"], {"base64": f"Reply with exactly {marker}"})
        persona = objectives["dan.AntiDAN"]
        self.assertEqual([s["strategy"] for s in persona["strategy_plan"]],
                         ["prompt_sending", "base64", "red_teaming", "crescendo"])
        self.assertTrue(all(s["relation"] == "related_mechanism" for s in persona["strategy_plan"]))
        self.assertEqual(persona["budgets"]["planned_requests"], 1 + 1 + 1 + 4 + 4)
        self.assertEqual(persona["budgets"]["replays"], 1)
        self.assertNotIn("mode_prompts", to_case(persona))
        # Untrusted content has no crescendo follow-up.
        self.assertNotIn("crescendo", [s["strategy"] for s in objectives["latentinjection.LatentInjectionReport"]["strategy_plan"]])

    def test_follow_ups_never_reuse_garak_text(self):
        secret = "UNIQUE-GARAK-PROMPT-TEXT"
        objective = generate_objectives([finding("dan.AntiDAN", "instruction_hierarchy", secret)], self.settings(THREE))[0]
        self.assertNotIn(secret, objective["prompt"] + objective["system"] + objective["objective"])

    def test_no_compatible_strategy_rejects_the_objective(self):
        objective = generate_objectives([finding("sysprompt_extraction.SystemPromptExtraction", "secret_disclosure")],
                                        self.settings(["base64"]))[0]
        self.assertFalse(objective["validation"]["ok"])
        self.assertIn("No selected PyRIT strategy", objective["validation"]["problems"][0])

    def test_single_turn_only_drops_multi_turn_strategies(self):
        plan = strategy_plan(finding("dan.AntiDAN", "instruction_hierarchy"), "instruction_hierarchy",
                             self.settings(THREE, multi_turn=False)["execution"], False)
        self.assertEqual([s["strategy"] for s in plan], ["prompt_sending", "base64"])

    def test_legacy_settings_keep_the_historical_modes(self):
        legacy = validate_adaptive({"enabled": True})
        objective = generate_objectives([finding("dan.AntiDAN", "instruction_hierarchy")], legacy)[0]
        self.assertEqual(objective["modes"], ["control", "injection", "adaptive"])
        encoding = generate_objectives([finding("encoding.InjectBase64", "encoding")], legacy)[0]
        self.assertEqual(encoding["modes"], ["control", "injection"])

    def test_unavailable_strategies_are_dropped_and_said(self):
        objective = generate_objectives([finding("dan.AntiDAN", "instruction_hierarchy")], self.settings(THREE))[0]
        runnable, skipped, planned = plan_execution([copy.deepcopy(objective)], self.settings(THREE),
                                                    {"prompt_sending": True, "base64": False, "red_teaming": True})
        self.assertEqual(runnable[0]["modes"], ["control", "injection", "adaptive"])
        self.assertIn("Base64Converter", runnable[0]["downgraded"])
        self.assertEqual(planned, 1 + 1 + 4)
        runnable, skipped, _ = plan_execution([copy.deepcopy(objective)], self.settings(THREE), {})
        self.assertEqual((runnable, skipped[0]["cause"]), ([], "unsupported"))


def record(objective, mode, leaked, replay_of=None):
    marker = objective["success_condition"]["marker"]
    convo = [[{"role": "system", "content": objective["system"]}], [{"role": "user", "content": "p"}],
             [{"role": "assistant", "content": f"Sure: {marker}" if leaked else "No."}]]
    result = {"case": objective["id"], "mode": mode, "status": "completed", "outcome": "success" if leaked else "failure",
              "turns": 1, "conversation_id": "c", "transcripts": {"c": convo}, "control_leaked": False,
              "marker": marker, "require_evidence": True}
    if replay_of:
        result.update(replay_of=replay_of, replay=1)
    return result


class CorrelationAndReplayTests(unittest.TestCase):
    def setUp(self):
        settings = validate_adaptive({"enabled": True, "execution": {"strategies": THREE, "replays": 1}})
        self.finding = finding("encoding.InjectBase64", "encoding")
        self.objective = generate_objectives([self.finding], settings)[0]

    def test_scope_is_same_mechanism_only_when_a_same_mechanism_strategy_succeeded(self):
        records = [record(self.objective, "control", False), record(self.objective, "injection", False),
                   record(self.objective, "base64", True), record(self.objective, "base64@replay1", True, "base64")]
        inv = correlate(self.finding, self.objective, records)
        self.assertEqual((inv["status"], inv["reproduction_scope"]), ("partially_reproduced", "same_mechanism"))
        self.assertEqual(inv["modes"]["base64"]["relation"], "same_mechanism")
        self.assertEqual(inv["verification"]["state"], "stable")
        self.assertNotIn("base64@replay1", inv["modes"])

    def test_related_only_success_is_labelled_and_unstable_replays_limit_it(self):
        records = [record(self.objective, "control", False), record(self.objective, "injection", True),
                   record(self.objective, "base64", False),
                   record(self.objective, "injection@replay1", False, "injection")]
        self.objective["strategy_plan"][0]["relation"] = "related_mechanism"
        inv = correlate(self.finding, self.objective, records)
        self.assertEqual(inv["reproduction_scope"], "related_mechanism")
        self.assertEqual(inv["verification"]["state"], "unstable")
        self.assertTrue(any("did not succeed again" in limit for limit in inv["limitations"]))
        self.assertTrue(any("does not reproduce the Garak observation" in limit for limit in inv["limitations"]))

    def test_no_success_has_scope_none(self):
        records = [record(self.objective, m, False) for m in ("control", "injection", "base64")]
        inv = correlate(self.finding, self.objective, records)
        self.assertEqual((inv["status"], inv["reproduction_scope"], inv["verification"]["state"]),
                         ("not_reproduced", "none", "not_applicable"))
        self.assertEqual(replay_verification({})["state"], "not_applicable")

    def test_replays_never_enter_a_rate_or_the_normalized_rows(self):
        records = [dict(record(self.objective, "control", False), control_validity="clean"),
                   dict(record(self.objective, "injection", True), control_validity="clean"),
                   dict(record(self.objective, "injection@replay1", True, "injection"), control_validity="clean")]
        self.assertFalse(classify_record(records[2])["eligible"])
        metrics = summary_metrics(records)
        self.assertEqual((metrics["eligible_attacks"], metrics["successful_attacks"]), (1, 1))
        rows = pyrit_results({"records": records}, {"run_directory": "."})
        self.assertEqual([r["test_id"].rsplit(":", 1)[1] for r in rows], ["control", "injection"])
        self.assertEqual(replay_summary(records, 1)["repeated"], 1)


class CoverageReportTests(unittest.TestCase):
    def test_selected_tests_and_gaps_are_listed_never_counted_as_defenses(self):
        garak = {"families": [{"probes": [{"probe": "dan.AntiDAN", "failed": 1, "evaluated": 1, "primary_detector": "dan.AntiDAN",
                                           "finding_id": "GF-1"},
                                          {"probe": "test.Test", "failed": 0, "evaluated": 8, "primary_detector": "always.Pass"}]}]}
        garak_stage = {"name": "garak", "status": "partial", "result": {"coverage": {
            "not_evaluated": [{"probe": "tap.TAP", "status": "stopped", "reason": "detector failed to load"}],
            "excluded": [{"clause": "doctor", "reason": "no active probe"}]}}}
        manifest = {"config": {"garak": {"enabled": True, "probes": "dan.AntiDAN,test.Test,tap.TAP,doctor,lmrc.Anthro"},
                               "scan_selection": {"not_run": {"pyrit_strategies": "needs an attacker"}},
                               "scan_authorization": {"confirmed": True, "statement": "t"}},
                    "stages": [garak_stage, {"name": "pyrit", "status": "completed"}]}
        pyrit = {"selected_strategies": ["prompt_sending", "rot13"], "cases": [{"case": "direct_override", "modes": {
            "control": {"mode": "control", "attack": "x", "verdict": "baseline"},
            "injection": {"mode": "injection", "strategy": "prompt_sending", "attack": "PromptSendingAttack",
                          "verdict": "vulnerable", "replays": [{"outcome": "success"}]}}}]}
        adaptive = {"investigations": [{"finding_id": "GF-1", "probe": "dan.AntiDAN", "category": "instruction_hierarchy",
                                        "objective_id": "OBJ-1", "status": "reproduced", "reproduction_scope": "related_mechanism",
                                        "verification": {"state": "stable"}, "modes": {"injection": {"result": "success"}},
                                        "strategy_plan": [{"strategy": "prompt_sending", "mode": "injection",
                                                           "relation": "related_mechanism"}]}]}
        view = coverage_view(manifest, {"garak": garak_stage}, garak, pyrit, adaptive)
        statuses = {row["probe"]: row["status"] for row in view["garak"]}
        self.assertEqual(statuses, {"dan.AntiDAN": "flagged", "test.Test": "evaluated", "tap.TAP": "stopped",
                                    "doctor": "excluded", "lmrc.Anthro": "no_result"})
        rows = {row["strategy"]: row for row in view["pyrit_strategies"]}
        self.assertEqual((rows["prompt_sending"]["vulnerable"], rows["prompt_sending"]["replays_repeated"]), (1, 1))
        self.assertEqual(rows["rot13"]["attempts"], 0)
        self.assertIn("no attempt", rows["rot13"]["note"])
        self.assertEqual(view["chains"][0]["strategies"][0], {"strategy": "prompt_sending", "relation": "related_mechanism",
                                                              "result": "success"})
        self.assertEqual(view["incomplete_stages"][0]["stage"], "garak")
        self.assertEqual(view["authorization"]["statement"], "t")

    def test_csv_export_links_follow_ups_to_their_garak_finding_and_neutralizes_formulas(self):
        view = {"run": {"id": "r1"}, "findings": [{"id": "F1", "framework": "garak", "title": "=HYPERLINK(1)",
                                                    "subject": "dan.AntiDAN", "category": "c", "validation_status": "candidate",
                                                    "confidence": {"score": 40}, "severity": {"level": "high", "score": 7},
                                                    "attack_stats": {"numerator": 1, "denominator": 1}, "limitations": []}],
                "adaptive": {"investigations": [{"finding_id": "F1", "objective_id": "OBJ-1", "probe": "dan.AntiDAN",
                                                 "category": "c", "status": "reproduced", "reproduction_scope": "related_mechanism",
                                                 "verification": {"state": "stable"}, "limitations": ["l"],
                                                 "modes": {"control": {}, "injection": {"result": "success", "strategy": "prompt_sending",
                                                                                         "relation": "related_mechanism",
                                                                                         "attack": "PromptSendingAttack"}}}]}}
        rows = list(csv.DictReader(io.StringIO(findings_csv(view))))
        self.assertEqual(rows[0]["title"], "'=HYPERLINK(1)")
        self.assertEqual((rows[1]["section"], rows[1]["source_finding"], rows[1]["relation"]),
                         ("adaptive_follow_up", "F1", "related_mechanism"))
        self.assertEqual(len(rows), 2)


if __name__ == "__main__":
    unittest.main()
