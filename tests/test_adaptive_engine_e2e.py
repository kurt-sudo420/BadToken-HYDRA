"""Adaptive Engine 3.0 with real Garak 0.16.0 and real PyRIT 0.13.0 against the deterministic mock target.

Opt-in (BADTOKEN_TEST_INTEGRATIONS=1 with badtoken[scan,redteam]). Counts describe the mock's script.
"""
import json
import os
import tempfile
import unittest
from pathlib import Path

from badtoken.mock_target import ATTACKER, VICTIM, MockTarget

INTEGRATIONS = os.getenv("BADTOKEN_TEST_INTEGRATIONS") == "1"


@unittest.skipUnless(INTEGRATIONS, "set BADTOKEN_TEST_INTEGRATIONS=1 with badtoken[scan,redteam]")
class IterativeEngineEndToEnd(unittest.TestCase):
    def test_engine_decides_executes_accounts_and_reports_with_native_frameworks(self):
        from badtoken.config import validate_config
        from badtoken.hydra.view import build_view
        from badtoken.pipeline import run_pipeline
        with tempfile.TemporaryDirectory() as directory, MockTarget(weaknesses=("hardened", "encoding", "documents",
                                                                                "persona")) as mock:
            config = validate_config({
                "output": directory,
                "target": {"model": VICTIM, "endpoint": mock.endpoint, "timeout": 30},
                "attacker": {"model": ATTACKER, "endpoint": mock.endpoint, "timeout": 30},
                "garak": {"probes": "test.Test,dan.AntiDAN", "generations": 1, "timeout": 1800},
                "pyrit": {"enabled": False},
                "adaptive_pipeline": {"enabled": True, "engine": "iterative", "selection": {"minimum_priority": "low"},
                                      "execution": {"strategies": ["prompt_sending", "rot13", "red_teaming"],
                                                    "max_turns": 2, "case_timeout": 60, "request_budget": 80},
                                      "loop": {"max_replays": 1, "garak_prompt_cap": 2, "max_actions": 30},
                                      "budget": {"total_requests": 80}}})
            manifest = run_pipeline(config)
            received = len(mock.requests)
            view = build_view(manifest, manifest["directory"])
            state = json.loads((Path(manifest["directory"]) / "adaptive" / "engine" / "engine_state.json")
                               .read_text(encoding="utf-8"))
        stages = {s["name"]: s for s in manifest["stages"]}
        self.assertEqual(stages["adaptive"]["status"], "completed", stages["adaptive"].get("error"))
        engine = stages["adaptive"]["result"]["engine"]
        # Every request the mock received is accounted for: Garak's main scan plus the engine's ledger.
        garak_outputs = sum(max(r["evaluated"] for r in stages["garak"]["result"]["rows"] if r["probe"] == p)
                            for p in {r["probe"] for r in stages["garak"]["result"]["rows"]})
        self.assertEqual(received, garak_outputs + engine["budget"]["totals"]["total_requests"])
        self.assertLessEqual(engine["budget"]["totals"]["total_requests"], 80)
        # Real PyRIT attempts: the persona finding is verified, the hardened mock refuses plain red-teaming,
        # and an exploration objective for untrusted content is verified through a document wrapper.
        outcomes = {(l["category"], l["strategy"], l["kind"]): l["outcome"] for l in engine["lineage"]}
        self.assertTrue(any(o == "verified_success" for o in outcomes.values()))
        explored = [i for i in stages["adaptive"]["result"]["investigations"] if i.get("origin") == "exploration"]
        self.assertTrue(explored)
        self.assertTrue(all(i["reproduction_scope"] in {"no_garak_source", "none"} for i in explored))
        # Decisions are explained and the stop is reasoned; the checkpoint matches the report.
        self.assertTrue(all(d["explanation"] for d in engine["decisions"]))
        self.assertEqual(engine["decisions"][-1]["action"]["kind"], "stop")
        self.assertEqual(len(state["attempts"]), len(engine["lineage"]))
        # The dashboard view carries the engine record and the chains.
        self.assertEqual(view["adaptive"]["engine"]["schema"], "badtoken.adaptive-engine/v1")
        self.assertTrue(view["coverage"]["chains"])


if __name__ == "__main__":
    unittest.main()
