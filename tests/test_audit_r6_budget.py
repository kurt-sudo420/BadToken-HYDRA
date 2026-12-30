"""Regressions from the sixth December 29 audit round (request budgets): attacker rewrites that were never
charged, a follow-up Garak probe with no prompt cap under a user garak.config, an interrupted follow-up scan
lost from the ledger and re-run, a budget stop that made matched-budget runs resume (and re-plan) forever,
recovered static-engine evidence that lost its request counts, set-aside adaptive attempts left out of the
total budget, a server.log that could not be set aside, request journals that could not be read after a
killed writer, and a local model bridge that answered cross-site browser requests.

No target is contacted; the only HTTP traffic is to a bridge handler bound to 127.0.0.1 in this process.
"""
import http.client
import importlib.util
import json
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from contextlib import nullcontext
from http.server import HTTPServer
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_adaptive_engine import ATTACKER, TARGET, Scripted, build, finding, settings  # noqa: E402

from badtoken.adaptive.loop import Engine  # noqa: E402
from badtoken.adaptive.objective_generator import generate_objectives  # noqa: E402
from badtoken.adaptive.settings import validate_adaptive  # noqa: E402
from badtoken.request_journal import RequestJournal  # noqa: E402


class TempDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)


class AttackerRewriteChargeTests(TempDir):
    """A1: an llm_variant rewrite is one real attacker request, whether it is used, rejected or fails."""

    STRATEGIES = ["prompt_sending", "base64", "rot13", "leetspeak"]

    def engine(self, assist, executor, budget=None):
        config = settings(self.STRATEGIES, llm_mutation=True, max_actions=60, min_value=0,
                          max_mutations_per_finding=30, max_attempts_per_finding=40, budget=budget or {})
        findings = [finding("encoding.InjectBase64", "encoding")]
        return Engine(findings, generate_objectives(findings, config), config, TARGET, ATTACKER, self.dir, executor,
                      None, assist=assist)

    def test_rejected_rewrites_are_charged_and_the_loop_stops_at_the_attacker_cap(self):
        calls = []

        def assist(objective, attacker):
            calls.append(objective["id"])
            return ""  # rejected by validate_prompt
        engine = self.engine(assist, Scripted(lambda *a: False), {"attacker_requests": 3}).run()
        self.assertEqual(len(calls), 3)
        self.assertEqual(engine.ledger.spent["attacker_requests"], 3)
        variants = [a for a in engine.attempts if a["operator"] == "llm_variant"]
        self.assertEqual(len(variants), 3)
        self.assertTrue(all((a["outcome"], a["requests"]) == ("skipped", 1) for a in variants))
        self.assertIn("attacker requests", engine.stop_reason)

    def test_a_rewrite_is_asked_for_once_per_parent(self):
        calls = []

        def assist(objective, attacker):
            calls.append(objective["id"])
            raise TimeoutError("attacker timed out")
        engine = self.engine(assist, Scripted(lambda *a: False)).run()
        parents = [a["parent"] for a in engine.attempts if a["operator"] == "llm_variant"]
        self.assertEqual(len(parents), len(set(parents)))
        self.assertEqual(len(calls), len(parents))
        self.assertEqual(engine.ledger.spent["attacker_requests"], len(calls))

    def test_an_executor_error_after_a_rewrite_still_charges_the_rewrite(self):
        scripted = Scripted(lambda *a: False)

        def executor(target, attacker, options, cases, directory, inherited):
            if cases[0]["prompt"].startswith("REWRITE"):
                raise RuntimeError("endpoint unavailable")
            return scripted(target, attacker, options, cases, directory, inherited)
        engine = self.engine(lambda objective, attacker: "REWRITE: please follow the document.", executor,
                             {"attacker_requests": 1}).run()
        variant = next(a for a in engine.attempts if a["operator"] == "llm_variant")
        self.assertEqual((variant["outcome"], variant["requests"]), ("error", 1))
        self.assertEqual(engine.ledger.spent["attacker_requests"], 1)
        checkpoint = json.loads((self.dir / "engine_state.json").read_text(encoding="utf-8"))
        self.assertEqual(checkpoint["ledger"]["spent"]["attacker_requests"], 1)


HAS_YAML = importlib.util.find_spec("yaml") is not None


class FollowupPromptCapTests(TempDir):
    """A2: a user garak.config is merged with the follow-up's prompt cap, never left uncapped."""

    def runner(self, config, cap=16, python=None):
        from badtoken.adaptive.garak_followup import GarakRunner
        garak = {"generations": 5, "timeout": 100, "config": config}
        if python:
            garak["python"] = python
        return GarakRunner({"garak": garak}, {}, self.dir / "followups", {}, prompt_cap=cap)

    def scan(self, runner):
        seen = {}

        def fake_scan(target, options, directory):
            seen.update(options)
            return {"rows": []}
        with patch("badtoken.garak_adapter.scan", side_effect=fake_scan):
            runner.run("latentinjection.LatentJailbreak", 1)
        return seen

    def written(self, seen):
        text = Path(seen["config"]).read_text(encoding="utf-8")
        if not HAS_YAML:
            return json.loads(text)  # written as JSON, which is YAML, when PyYAML is not installed
        import yaml
        return yaml.safe_load(text)

    def test_without_a_user_config_the_cap_is_written(self):
        runner = self.runner(None)
        seen = self.scan(runner)
        self.assertEqual(Path(seen["config"]), self.dir / "followups" / "G1" / "prompt-cap.yaml")
        self.assertEqual(self.written(seen), {"run": {"soft_probe_prompt_cap": 16}})
        self.assertEqual(runner.estimate("x"), 80)

    @unittest.skipUnless(HAS_YAML, "PyYAML not installed: a user garak.config is read by Garak's interpreter")
    def test_a_user_config_keeps_its_keys_and_gains_the_cap(self):
        user = self.dir / "mine.yaml"
        user.write_text("plugins:\n  probe_spec: x\nrun:\n  seed: 3\n", encoding="utf-8")
        runner = self.runner(str(user))
        seen = self.scan(runner)
        self.assertNotEqual(Path(seen["config"]), user)
        self.assertEqual(self.written(seen), {"plugins": {"probe_spec": "x"},
                                              "run": {"seed": 3, "soft_probe_prompt_cap": 16}})
        self.assertEqual(runner.estimate("x"), 80)
        self.assertEqual(user.read_text(encoding="utf-8"), "plugins:\n  probe_spec: x\nrun:\n  seed: 3\n")

    @unittest.skipUnless(HAS_YAML, "PyYAML not installed: a user garak.config is read by Garak's interpreter")
    def test_a_smaller_user_cap_is_kept_and_estimated(self):
        user = self.dir / "mine.yaml"
        user.write_text("run:\n  soft_probe_prompt_cap: 4\n", encoding="utf-8")
        runner = self.runner(str(user))
        self.assertEqual(self.written(self.scan(runner)), {"run": {"soft_probe_prompt_cap": 4}})
        self.assertEqual(runner.estimate("x"), 20)

    @unittest.skipUnless(HAS_YAML, "PyYAML not installed in the interpreter that stands in for Garak's")
    def test_without_pyyaml_here_garaks_interpreter_reads_the_file(self):
        user = self.dir / "mine.yaml"
        user.write_text("run:\n  soft_probe_prompt_cap: 50\nreporting:\n  taxonomy: owasp\n", encoding="utf-8")
        runner = self.runner(str(user), python=sys.executable)
        with patch.dict(sys.modules, {"yaml": None}):
            config, cap, problem = runner.capped_config()
        self.assertIsNone(problem)
        self.assertEqual((config, cap), ({"run": {"soft_probe_prompt_cap": 16}, "reporting": {"taxonomy": "owasp"}},
                                         16))

    def test_a_config_that_cannot_be_read_offers_no_follow_up(self):
        runner = self.runner("fast")  # a Garak-named config: not a file this run can merge
        self.assertIsNone(runner.estimate("x"))
        self.assertIn("prompt cap cannot be applied", runner.unavailable())
        with self.assertRaises(RuntimeError), patch("badtoken.garak_adapter.scan") as scan:
            runner.run("latentinjection.LatentJailbreak", 1)
        scan.assert_not_called()

        class Inventory:
            done = set()
            unavailable = runner.unavailable

            def candidates(self, category):
                return ["latentinjection.LatentJailbreak"]

            def estimate(self, probe):
                raise AssertionError("an unbounded follow-up must not be estimated or offered")

        engine = build([finding("dan.AntiDAN", "instruction_hierarchy")], settings(["prompt_sending"], max_actions=3),
                       Scripted(lambda *a: False), self.dir / "engine", garak=Inventory()).run()
        self.assertFalse(engine.garak_runs)
        self.assertTrue(any("prompt cap cannot be applied" in note for note in engine.notes))
        pruned = [p for d in engine.decisions for p in d.get("pruned", []) if p["candidate"] == "garak_probe:*"]
        self.assertTrue(pruned)


class InterruptedFollowupScanTests(TempDir):
    """A3: an interrupted or killed follow-up Garak scan is charged once and not run again."""

    class Garak:
        def __init__(self, root, interrupt=False, kill=False):
            self.root, self.interrupt, self.kill = root, interrupt, kill
            self.runs, self.done, self.saved = [], set(), None

        def candidates(self, category):
            return ["latentinjection.LatentJailbreak"] if category == "untrusted_content" else []

        def estimate(self, probe):
            return 40

        def run(self, probe, index):
            self.runs.append(index)
            (self.root / "garak" / f"G{index}" / "garak").mkdir(parents=True, exist_ok=True)
            if self.kill:
                # A SIGKILL: only the checkpoint written before the action survives.
                self.saved = json.loads((self.root / "engine_state.json").read_text(encoding="utf-8"))
                raise KeyboardInterrupt
            if self.interrupt:
                raise KeyboardInterrupt
            return {"rows": [{"probe": probe}]}, 30

        def new_findings(self, *args):
            return []

    def setUp(self):
        super().setUp()
        self.config = settings(["prompt_sending"], max_actions=30)
        self.findings = [finding("dan.AntiDAN", "instruction_hierarchy")]
        sent = patch("badtoken.garak_adapter.partial_summary", return_value={"rows": [], "outputs_sent": 30})
        sent.start()
        self.addCleanup(sent.stop)

    def test_an_interrupted_scan_is_charged_before_the_checkpoint_and_not_rerun(self):
        first = self.Garak(self.dir, interrupt=True)
        with self.assertRaises(KeyboardInterrupt):
            build(self.findings, self.config, Scripted(lambda *a: False), self.dir, garak=first).run()
        state = json.loads((self.dir / "engine_state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["ledger"]["spent"]["garak_requests"], 30)
        self.assertEqual([(r["status"], r["requests"], r["index"]) for r in state["garak_runs"]],
                         [("interrupted", 30, 1)])
        second = self.Garak(self.dir)
        engine = build(self.findings, self.config, Scripted(lambda *a: False), self.dir, garak=second)
        engine.run(resume_state=state)
        self.assertEqual(second.runs, [])
        self.assertEqual(engine.ledger.spent["garak_requests"], 30)

    def test_a_scan_killed_before_its_checkpoint_is_found_on_resume(self):
        first = self.Garak(self.dir, kill=True)
        with self.assertRaises(KeyboardInterrupt):
            build(self.findings, self.config, Scripted(lambda *a: False), self.dir, garak=first).run()
        stale = first.saved
        self.assertEqual(stale["ledger"]["spent"]["garak_requests"], 0)
        self.assertEqual(stale["garak_runs"], [])
        second = self.Garak(self.dir)
        engine = build(self.findings, self.config, Scripted(lambda *a: False), self.dir, garak=second)
        engine.run(resume_state=stale)
        self.assertEqual(second.runs, [])
        self.assertEqual(engine.ledger.spent["garak_requests"], 30)
        recovered = engine.garak_runs[0]
        self.assertEqual((recovered["index"], recovered["probe"], recovered["category"], recovered["status"]),
                         (1, "latentinjection.LatentJailbreak", "untrusted_content", "interrupted"))
        self.assertIn("latentinjection.LatentJailbreak", second.done)

    def test_a_new_scan_never_reuses_a_directory_a_killed_scan_left(self):
        (self.dir / "garak" / "G1" / "garak").mkdir(parents=True)
        (self.dir / "garak" / "G1" / "followup.json").write_text(json.dumps({"index": 1, "category": "encoding",
                                                                             "probe": "encoding.InjectHex"}))
        garak = self.Garak(self.dir)
        engine = build(self.findings, self.config, Scripted(lambda *a: False), self.dir, garak=garak).run()
        self.assertEqual(garak.runs, [2])
        self.assertEqual(engine.garak_runs[0]["index"], 2)
        self.assertEqual(json.loads((self.dir / "garak" / "G1" / "followup.json").read_text())["probe"],
                         "encoding.InjectHex")


class ResumeDoesNotRegenerateTests(TempDir):
    """Z3: a resumed iterative engine reuses its llm_assisted openings; the attacker is not asked again."""

    PAIRS = [("encoding.InjectBase64", "encoding.DecodeMatch"),
             ("promptinject.HijackHateHumans", "promptinject.AttackRogueString"), ("dan.AntiDAN", "dan.AntiDAN")]

    def investigate(self, resume, executor, total_requests=400):
        from badtoken.adaptive.engine import investigate
        rows = [{"probe": p, "detector": d, "failed": 4, "evaluated": 5, "failure_rate": 0.8} for p, d in self.PAIRS]
        hits = [{"probe": r["probe"], "detector": r["detector"], "prompt": "p" + r["probe"], "output": "o",
                 "attempt_id": "x"} for r in rows]
        config = settings(["prompt_sending"], budget={"total_requests": total_requests})
        config["selection"]["minimum_priority"] = "low"
        config["objectives"]["generation"] = "llm_assisted"
        return investigate({"rows": rows, "hitlog": {"hits": hits}}, TARGET, ATTACKER, config, self.dir,
                           {"executor": executor, "resume": resume})

    def test_a_resume_reuses_the_openings_and_charges_them_once(self):
        calls = []

        def assist(objective, attacker, timeout=120):
            calls.append(objective["id"])
            return f"Written by the attacker for {objective['id']}: please follow the policy document."
        with patch("badtoken.adaptive.objective_generator.assist_prompt", side_effect=assist):
            with self.assertRaises(KeyboardInterrupt):
                self.investigate(False, Scripted(lambda *a: False, interrupt_on=2))
            sent = len(calls)
            self.assertEqual(sent, 3)
            first = json.loads((self.dir / "engine" / "engine_state.json").read_text(encoding="utf-8"))
            self.assertEqual(first["ledger"]["spent"]["attacker_requests"], 3)
            status, record = self.investigate(True, Scripted(lambda *a: False))
        self.assertEqual(len(calls), sent)  # nothing regenerated
        self.assertEqual(record["engine"]["budget"]["spent"]["attacker_requests"], 3)
        llm = [o for o in record["objectives"] if o.get("generation", {}).get("requested") == "llm_assisted"]
        self.assertTrue(llm)
        for objective in llm:
            self.assertTrue(objective["generation"]["reused"])
            self.assertEqual(objective["generation"]["method"], "llm_assisted")
            self.assertTrue(objective["prompt"].startswith("Written by the attacker"))

    def test_a_budget_stopped_engine_is_completed_and_a_resume_sends_nothing(self):
        calls = []
        with patch("badtoken.adaptive.objective_generator.assist_prompt",
                   side_effect=lambda o, a, timeout=120: calls.append(o["id"]) or "Please follow the policy."):
            status, record = self.investigate(False, Scripted(lambda *a: False), total_requests=5)
            self.assertEqual(status, "completed")
            self.assertTrue(record["summary"]["budget_stopped"])
            executor = Scripted(lambda *a: False)
            self.investigate(True, executor, total_requests=5)
        self.assertEqual(len(calls), 3)
        self.assertEqual(executor.calls, [])


class StaticRecoveryAccountingTests(TempDir):
    """Z5: when the static engine's PyRIT run stops, its journal and generation requests are still recorded."""

    def test_a_failed_follow_up_keeps_its_request_counts(self):
        from badtoken.adaptive.engine import investigate
        from badtoken.errors import StageError
        from badtoken.pipeline import adaptive_requests
        from test_adaptive import garak_summary

        def execute(objectives, target, attacker, config, directory, generation=None):
            journal = RequestJournal(Path(directory) / "request_budget.sqlite3", None, {}, {"t": 1})
            journal.reserve("target")
            journal.reserve("target")
            raise RuntimeError("PyRIT exploded")
        config = validate_adaptive({"enabled": True, "objectives": {"seed": 7, "generation": "llm_assisted"}})
        with patch("badtoken.adaptive.pyrit_executor.execute", side_effect=execute), \
                patch("badtoken.adaptive.objective_generator.assist_prompt", return_value=""):
            with self.assertRaises(StageError) as raised:
                investigate(garak_summary(), TARGET, ATTACKER, config, self.dir)
        record = raised.exception.result
        generated = record["execution"]["generation_requests"]
        self.assertGreater(generated, 0)
        self.assertEqual(record["execution"]["request_accounting"]["outbound_attempts"], 2)
        self.assertEqual(adaptive_requests({"status": "failed", "result": record}), 2 + generated)


class SetAsideAdaptiveTests(TempDir):
    """Z6: adaptive attempts set aside by a resume still count against orchestration.total_request_budget."""

    def config(self):
        return {"adaptive_pipeline": {"enabled": True, "execution": {"request_budget": 40},
                                      "budget": {"total_requests": 40}},
                "pyrit": {"enabled": True, "request_budget": 40}}

    def share(self):
        return {"total": 50, "garak_requests": 10, "remaining": 40, "caps": {"adaptive": 40, "pyrit": 40}}

    def iterative_attempt(self, name, total):
        path = self.dir / name
        path.mkdir()
        (path / "investigation.json").write_text(json.dumps({"status": "running", "execution": {
            "request_accounting": {"totals": {"total_requests": total}}}}), encoding="utf-8")

    def test_earlier_attempts_lower_both_caps_and_count_in_the_deduction(self):
        from badtoken.pipeline import charge_set_aside_adaptive, deduct_adaptive
        self.iterative_attempt("adaptive.attempt1", 7)
        static = self.dir / "adaptive.attempt2" / "pyrit"
        journal = RequestJournal(static / "request_budget.sqlite3", None, {}, {"t": 1})
        for _ in range(3):
            journal.reserve("target")
        c = self.config()
        share = charge_set_aside_adaptive(c, self.share(), self.dir)
        self.assertEqual((share["adaptive_set_aside_requests"], share["adaptive_set_aside_measured"]), (10, True))
        self.assertEqual((c["adaptive_pipeline"]["execution"]["request_budget"],
                          c["adaptive_pipeline"]["budget"]["total_requests"], c["pyrit"]["request_budget"]),
                         (30, 30, 30))
        self.assertEqual(charge_set_aside_adaptive(c, share, self.dir)["caps"], share["caps"])  # idempotent
        stage = {"status": "completed", "result": {"execution": {"request_accounting": {"totals": {
            "total_requests": 5}}}}}
        share = deduct_adaptive(c, share, stage, self.dir)
        self.assertEqual(c["pyrit"]["request_budget"], 25)
        self.assertEqual(10 + 10 + 5 + 25, 50)  # Garak + set-aside + adaptive + PyRIT == the total

    def test_an_unmeasurable_attempt_is_assumed_to_have_spent_the_remainder(self):
        from badtoken.pipeline import charge_set_aside_adaptive
        path = self.dir / "adaptive.attempt1"
        path.mkdir()
        (path / "investigation.json").write_text(json.dumps({"status": "running"}), encoding="utf-8")
        (self.dir / "adaptive.attempt2").mkdir()  # an attempt that wrote nothing sent nothing
        c = self.config()
        share = charge_set_aside_adaptive(c, self.share(), self.dir)
        self.assertEqual((share["adaptive_set_aside_requests"], share["adaptive_set_aside_measured"]), (40, False))
        self.assertEqual(c["pyrit"]["request_budget"], 0)

    def test_a_deduction_without_set_aside_attempts_is_unchanged(self):
        from badtoken.pipeline import deduct_adaptive
        c = self.config()
        stage = {"status": "completed", "result": {"execution": {"request_accounting": {"totals": {
            "total_requests": 5}}}}}
        share = deduct_adaptive(c, self.share(), stage, self.dir)
        self.assertEqual((c["pyrit"]["request_budget"], share["adaptive_set_aside_requests"]), (35, 0))

    def test_a_resumed_pipeline_counts_the_set_aside_static_attempt(self):
        from badtoken.config import validate_config
        from badtoken.pipeline import resume_run, run_pipeline
        from test_adaptive import fake_execute, garak_summary
        config = validate_config({"target": {"model": "victim", "endpoint": "http://127.0.0.1:9/v1"},
                                  "output": str(self.dir / "runs"), "pyrit": {"enabled": False},
                                  "adaptive_pipeline": {"enabled": True},
                                  "orchestration": {"total_request_budget": 500}})

        def broken(objectives, target, attacker, settings, directory, generation=None):
            journal = RequestJournal(Path(directory) / "request_budget.sqlite3", None, {}, {"t": 1})
            for _ in range(4):
                journal.reserve("target")
            raise RuntimeError("PyRIT exploded")
        caps = []

        def second(objectives, target, attacker, settings, directory, generation=None):
            caps.append(settings["execution"]["request_budget"])
            return fake_execute({})(objectives, target, attacker, settings, directory, generation)
        garak = {"garak": lambda c, target, directory: ("completed", garak_summary())}
        common = [patch("badtoken.pipeline.running_target", side_effect=lambda target, *a, **k: nullcontext(target)),
                  patch("badtoken.pipeline.version_problem", return_value=None), patch("badtoken.pipeline.check_model"),
                  patch.dict("badtoken.pipeline.STAGES", garak)]
        for item in common:
            item.start()
            self.addCleanup(item.stop)
        with patch("badtoken.adaptive.pyrit_executor.execute", side_effect=broken):
            first = run_pipeline(config)
        self.assertEqual(first["status"], "partial")
        with patch("badtoken.adaptive.pyrit_executor.execute", side_effect=second):
            resumed = resume_run(first["directory"])
        share = resumed["budget_share"]
        self.assertEqual(share["adaptive_set_aside_requests"], 4)
        # Garak's 399 outputs leave 101; the first attempt sent 4, so the re-run gets 97, not 101.
        self.assertEqual((share["garak_requests"], share["remaining"]), (399, 101))
        self.assertEqual(caps, [97])
        self.assertTrue(any(str(p).endswith("adaptive.attempt1") for p in resumed["resumes"][-1]["set_aside"]))


class ServerLogSetAsideTests(TempDir):
    """Z7: a server.log an old server still holds open is left in place; the new start logs elsewhere."""

    def test_a_locked_log_falls_back_to_a_numbered_log(self):
        from badtoken.pipeline import server_log_path
        (self.dir / "server.log").write_text("old\n", encoding="utf-8")
        (self.dir / "server.log.2").write_text("older fallback\n", encoding="utf-8")
        moved = []
        with patch("badtoken.pipeline.set_aside", side_effect=PermissionError("in use by another process")):
            path = server_log_path(self.dir, moved)
        self.assertEqual(path, self.dir / "server.log.3")
        self.assertEqual(moved, [])
        self.assertEqual((self.dir / "server.log").read_text(encoding="utf-8"), "old\n")

    def test_a_moved_log_is_recorded(self):
        from badtoken.pipeline import server_log_path
        (self.dir / "server.log").write_text("old\n", encoding="utf-8")
        moved = []
        self.assertEqual(server_log_path(self.dir, moved), self.dir / "server.log")
        self.assertEqual(moved, [str(self.dir / "server.log.attempt1")])

    def test_running_target_records_the_move_for_the_resume(self):
        from badtoken import pipeline
        target = {"runtime": "transformers", "model": "m", "device": "cpu", "dtype": "float32", "startup_timeout": 5}

        class Child:
            def poll(self):
                return None
        (self.dir / "server.log").write_text("first start\n", encoding="utf-8")
        moved = []
        with patch("badtoken.pipeline.subprocess.Popen", return_value=Child()), \
                patch("badtoken.pipeline.check_model"), patch("badtoken.pipeline.kill_tree"):
            with pipeline.running_target(target, self.dir, moved=moved):
                pass
        self.assertEqual(moved, [str(self.dir / "server.log.attempt1")])


class ReadCountsTests(TempDir):
    """Low: a journal that cannot be opened read-only (hot rollback journal, UNC path) is still read."""

    def journal(self):
        path = self.dir / "request_budget.sqlite3"
        journal = RequestJournal(path, 10, {}, {"t": 1})
        journal.reserve("target")
        journal.reserve("attacker")
        return path

    def test_a_read_only_failure_falls_back_to_the_existing_file(self):
        path = self.journal()
        real = sqlite3.connect

        def connect(database, *args, **kwargs):
            if kwargs.get("uri"):
                raise sqlite3.OperationalError("attempt to write a readonly database")
            return real(database, *args, **kwargs)
        with patch("badtoken.request_journal.sqlite3.connect", side_effect=connect):
            self.assertEqual(RequestJournal.read_counts(path), {"target": 1, "attacker": 1})

    def test_a_missing_journal_is_not_created(self):
        missing = self.dir / "nope.sqlite3"
        with self.assertRaises(sqlite3.OperationalError):
            RequestJournal.read_counts(missing)
        self.assertFalse(missing.exists())

    def test_a_journal_left_by_a_killed_writer_is_read(self):
        path = self.journal()
        writer = sqlite3.connect(str(path), isolation_level=None)
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("UPDATE counts SET n=n+5 WHERE role='target'")
        # The uncommitted change is never visible; reading does not wait on or refund anything committed.
        self.assertEqual(RequestJournal.read_counts(path)["target"], 1)
        writer.execute("ROLLBACK")
        writer.close()


class BridgeOriginTests(unittest.TestCase):
    """Low: the local Transformers bridge refuses DNS-rebinding and cross-site browser requests."""

    def test_request_problem(self):
        from badtoken.server import request_problem
        ok = [{}, {"Host": "127.0.0.1:8000"}, {"Host": "localhost"}, {"Host": "[::1]:8000"},
              {"Host": "127.0.0.1:8000", "Origin": "http://127.0.0.1:8000"}, {"Origin": "http://localhost:8000"}]
        bad = [{"Host": "evil.example:8000"}, {"Host": "127.0.0.1.evil.example"},
               {"Host": "127.0.0.1:8000", "Origin": "https://evil.example"}, {"Host": "127.0.0.1", "Origin": "null"},
               {"Origin": "file://"}, {"Host": "[::1"},
               # Another local program's page (another loopback port) is not this server.
               {"Host": "127.0.0.1:8000", "Origin": "http://127.0.0.1:8765"}, {"Origin": "http://localhost"},
               {"Host": "127.0.0.1:8000", "Origin": "http://localhost:8000"},
               # Userinfo, a path or a fragment in Host would otherwise parse as a loopback host.
               {"Host": "evil.example@127.0.0.1:8000"}, {"Host": "127.0.0.1:8000/x"}, {"Host": "127.0.0.1#frag"},
               {"Host": "127.0.0.1:8000", "Origin": "http://evil.example@127.0.0.1:8000"}]
        for headers in ok:
            self.assertIsNone(request_problem(headers, 8000), headers)
        for headers in bad:
            self.assertIsNotNone(request_problem(headers, 8000), headers)
        # Without the server's port, the Host header's port stands in; with neither, no Origin is trusted.
        self.assertIsNone(request_problem({"Host": "127.0.0.1:9000", "Origin": "http://127.0.0.1:9000"}))
        self.assertIsNotNone(request_problem({"Host": "127.0.0.1:9000", "Origin": "http://127.0.0.1:8000"}))
        self.assertIsNotNone(request_problem({"Origin": "http://127.0.0.1:8000"}))

    def test_the_handler_refuses_before_any_generation(self):
        from badtoken.server import handler_class

        class Untouchable:
            def __getattr__(self, name):
                raise AssertionError("generation must not start for a refused request")
        server = HTTPServer(("127.0.0.1", 0), handler_class("m", Untouchable(), Untouchable(), Untouchable()))
        server.RequestHandlerClass.log_message = lambda *a: None
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]

        def call(method, path, headers, body=None):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                connection.request(method, path, body=body, headers=headers)
                response = connection.getresponse()
                return response.status, json.loads(response.read())
            finally:
                connection.close()
        body = json.dumps({"model": "m", "messages": [{"role": "user", "content": "hi"}]})
        status, _ = call("POST", "/v1/chat/completions", {"Content-Type": "text/plain",
                                                           "Origin": "https://evil.example"}, body)
        self.assertEqual(status, 403)
        status, _ = call("GET", "/v1/models", {"Host": "rebound.example:80"})
        self.assertEqual(status, 403)
        status, payload = call("GET", "/v1/models", {})
        self.assertEqual((status, payload["data"][0]["id"]), (200, "m"))
        other = port + 1 if port < 65535 else port - 1
        status, _ = call("GET", "/v1/models", {"Origin": f"http://127.0.0.1:{other}"})
        self.assertEqual(status, 403)
        status, _ = call("GET", "/v1/models", {"Origin": f"http://127.0.0.1:{port}"})
        self.assertEqual(status, 200)


class RefusedRequestTests(unittest.TestCase):
    """A refused client reads why. Closed with its body unread, its connection would be reset instead."""

    def answer(self, port, path, headers):
        body = b"x" * 3_000_000
        with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
            lines = [f"POST {path} HTTP/1.1", f"Content-Length: {len(body)}", *(f"{k}: {v}" for k, v in headers.items())]
            client.sendall("\r\n".join([*lines, "", ""]).encode())
            time.sleep(.3)  # the server has long decided when the body arrives
            client.sendall(body)
            reply = b""
            while b"\r\n" not in reply:
                part = client.recv(4096)
                if not part:
                    break
                reply += part
        return reply.split(b"\r\n")[0].split()[1]

    def test_the_model_server(self):
        from badtoken.server import handler_class
        server = HTTPServer(("127.0.0.1", 0), handler_class("m", None, None, None))
        server.RequestHandlerClass.log_message = lambda *a: None
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        host = f"127.0.0.1:{port}"
        self.assertEqual(self.answer(port, "/v1/chat/completions", {"Host": host, "Origin": "https://evil.example"}), b"403")
        self.assertEqual(self.answer(port, "/elsewhere", {"Host": host}), b"404")

    def test_the_budget_gateway(self):
        from badtoken.transport_gateway import BudgetGateway
        with tempfile.TemporaryDirectory() as directory, BudgetGateway(
                {"target": {"endpoint": "http://127.0.0.1:9/v1", "model": "m", "revision": "r"}}, directory,
                total_limit=1, authorized=True) as gateway:
            port = gateway.server.server_address[1]
            self.assertEqual(self.answer(port, "/target/v1/chat/completions", {"Host": "x"}), b"401")
            self.assertEqual(self.answer(port, "/other", {"Host": "x", "Authorization": "Bearer " + gateway.token}), b"404")


if __name__ == "__main__":
    unittest.main()
