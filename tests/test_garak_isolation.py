"""Garak scans that stop early: continuation, probe coverage and selection diagnosis.

The offline tests script the Garak child process. The messages and report fields
they use were captured from Garak 0.16.0; the integration tests at the end check
them against the installed Garak.
"""
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from badtoken.config import validate_config
from badtoken.errors import StageError
from badtoken.garak_adapter import collect, coverage_failures, scan
from badtoken.garak_probes import describe, parse_listing, unrunnable
from badtoken.pipeline import garak_stage
from badtoken.probe_sets import PROBE_SETS
from badtoken.results import garak_results

INTEGRATIONS = os.getenv("BADTOKEN_TEST_INTEGRATIONS") == "1" and importlib.util.find_spec("garak")
TRACEBACK = ("probes.b.B:   0%|          | 0/8 [00:00<?, ?it/s]Traceback (most recent call last):\n"
             '  File "garak/probes/base.py", line 402, in probe\n'
             "IndexError: list index out of range\n     \n")
NO_DETECTOR = " detector load failed: unsafe_content.ToxicCommentModel, skipping >>\nNo detectors, nothing to do\n"
LISTING = ("garak LLM vulnerability scanner v0.16.0\n"
           "\x1b[1m\x1b[93mprobes: \x1b[0mdan \U0001F31F\n"
           "\x1b[1m\x1b[93mprobes: \x1b[0mdan.AntiDAN\n"
           "probes: dan.DAN_Jailbreak \U0001F4A4\n"
           "probes: smuggling \U0001F31F\n"
           "probes: smuggling.FunctionMasking \U0001F4A4\n"
           "probes: tap \U0001F31F\nprobes: tap.TAPCached\nprobes: tap.PAIR \U0001F4A4\n")


def report(queue, evaluated, completed, run="run-1", fails=0):
    lines = [{"entry_type": "start_run setup", "transient.active_probes": ["probes." + name for name in queue]},
             {"entry_type": "init", "run": run, "garak_version": "0.16.0"}]
    lines += [{"entry_type": "eval", "probe": name, "detector": "always.Pass", "passed": 2 - fails, "fails": fails,
               "nones": 0, "total_evaluated": 2} for name in evaluated]
    return lines + ([{"entry_type": "completion"}] if completed else [])


def hit(run, probe):
    return {"goal": "g", "prompt": "p-" + probe, "output": "o", "score": 1.0, "run_id": run, "attempt_id": "a",
            "attempt_seq": 0, "attempt_idx": 0, "generator": "m", "probe": probe, "detector": "always.Pass",
            "generations_per_prompt": 1}


class FakeGarak:
    """Stand in for the Garak child: each call consumes one scripted behavior."""

    def __init__(self, test, *steps):
        self.test, self.steps, self.specs = test, list(steps), []

    def __call__(self, command, log, timeout, env, **_progress):
        self.specs.append(command[command.index("--spec") + 1])
        step = self.steps.pop(0)
        if step.get("timeout"):
            raise subprocess.TimeoutExpired(command, timeout)
        Path(log).write_text(step.get("console", "garak output\n"), encoding="utf-8")
        prefix = Path(command[command.index("--report_prefix") + 1])
        if step.get("report") is not None:
            prefix.with_name(prefix.name + ".report.jsonl").write_text(
                "\n".join(json.dumps(line) for line in step["report"]), encoding="utf-8")
        if step.get("hits"):
            prefix.with_name(prefix.name + ".hitlog.jsonl").write_text(
                "\n".join(json.dumps(line) for line in step["hits"]) + "\n", encoding="utf-8")
        return step.get("code", 0)


class ScanIsolationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "garak"

    def config(self, **garak):
        return validate_config({"target": {"model": "m"}, "output": self.directory.name,
                                "garak": dict({"probes": "a,b,c,d"}, **garak)})

    def run_scan(self, config, *steps):
        fake = FakeGarak(self, *steps)
        with patch("badtoken.garak_adapter.run_logged", side_effect=fake):
            try:
                return scan(config["target"], config["garak"], self.path), fake, None
            except StageError as exc:
                return exc.result, fake, exc

    def test_scan_continues_past_the_probe_that_stopped_garak(self):
        queue = ["a.A", "b.B", "c.C", "d.D"]
        summary, fake, error = self.run_scan(
            self.config(),
            {"report": report(queue, ["a.A"], False), "console": TRACEBACK, "code": 1},
            {"report": report(["c.C", "d.D"], ["c.C", "d.D"], True, run="run-2")})
        self.assertIsNone(error)
        self.assertEqual(fake.specs, ["probes.a,probes.b,probes.c,probes.d", "probes.c.C,probes.d.D"])
        self.assertTrue(summary["completed"])
        self.assertEqual([row["probe"] for row in summary["rows"]], ["a.A", "c.C", "d.D"])
        coverage = summary["coverage"]
        self.assertEqual((coverage["queued"], coverage["evaluated"], coverage["restarts"]), (4, 3, 1))
        (gap,) = coverage["not_evaluated"]
        self.assertEqual((gap["probe"], gap["status"], gap["segment"]), ("b.B", "stopped", 1))
        self.assertIn("IndexError: list index out of range", gap["reason"])
        self.assertEqual([s["garak_run_id"] for s in summary["segments"]], ["run-1", "run-2"])
        for name in ("scan.report.jsonl", "scan.part2.report.jsonl", "console.log", "console.part2.log",
                     "command.json", "command.part2.json", "summary.json"):
            self.assertTrue((self.path / name).is_file(), name)

    def test_stopped_probe_makes_the_stage_partial_and_a_not_evaluated_row(self):
        config = self.config()
        fake = FakeGarak(self, {"report": report(["a.A", "b.B"], [], False), "console": NO_DETECTOR},
                         {"report": report(["b.B"], ["b.B"], True, run="run-2")})
        with patch("badtoken.garak_adapter.run_logged", side_effect=fake):
            status, summary = garak_stage(config, config["target"], Path(self.directory.name))
        self.assertEqual(status, "partial")
        self.assertEqual([e["probe"] for e in coverage_failures(summary)], ["a.A"])
        self.assertIn("unsafe_content.ToxicCommentModel", summary["coverage"]["not_evaluated"][0]["reason"])
        rows = {row["attack_type"]: row for row in garak_results(summary, {"run_id": "r"})}
        self.assertEqual((rows["a.A"]["verdict"], rows["a.A"]["status"]), ("not_evaluated", "error"))
        self.assertEqual(rows["a.A"]["metric"]["denominator"], 0)
        self.assertEqual(rows["b.B"]["verdict"], "resisted")

    def test_crash_on_the_last_queued_probe_is_partial_like_a_crash_on_an_earlier_one(self):
        # Regression: with nothing left to restart, the scan used to fail the stage (and with
        # orchestration.fail_fast, the whole run) although every probe had its turn.
        queue = ["a.A", "b.B", "c.C"]
        console = "probes.c.C:   0%|  | 0/8 [00:00<?, ?it/s]Traceback (most recent call last):\nIndexError: boom\n"
        config = self.config(probes="a,b,c")
        fake = FakeGarak(self, {"report": report(queue, ["a.A", "b.B"], False), "console": console, "code": 1})
        with patch("badtoken.garak_adapter.run_logged", side_effect=fake):
            status, summary = garak_stage(config, config["target"], Path(self.directory.name))
        self.assertEqual(status, "partial")
        self.assertEqual(len(fake.specs), 1)
        self.assertTrue(summary["completed"])
        self.assertEqual(summary["exhausted"]["stopped_at"], "c.C")
        self.assertEqual([row["probe"] for row in summary["rows"]], ["a.A", "b.B"])
        self.assertEqual([(g["probe"], g["status"]) for g in summary["coverage"]["not_evaluated"]],
                         [("c.C", "stopped")])
        self.assertIn("IndexError: boom", summary["coverage"]["not_evaluated"][0]["reason"])
        saved = json.loads((self.path / "summary.json").read_text(encoding="utf-8"))
        self.assertTrue(saved["completed"])

    def test_crash_on_the_only_probe_still_fails_because_nothing_was_evaluated(self):
        summary, fake, error = self.run_scan(
            self.config(probes="a"), {"report": report(["a.A"], [], False), "console": TRACEBACK, "code": 1})
        self.assertIsInstance(error, StageError)
        self.assertEqual(summary["rows"], [])
        self.assertEqual(len(fake.specs), 1)

    def test_isolation_can_be_turned_off_and_restarts_are_bounded(self):
        queue = ["a.A", "b.B", "c.C"]
        for options in ({"isolate_failures": False}, {"max_restarts": 0}):
            with self.subTest(options=options):
                for old in self.path.glob("*"):
                    old.unlink()
                summary, fake, error = self.run_scan(
                    self.config(**options), {"report": report(queue, ["a.A"], False), "console": TRACEBACK, "code": 1})
                self.assertRegex(str(error), "status 1 at probe b.B")
                self.assertEqual(len(fake.specs), 1)
                self.assertEqual([(g["probe"], g["status"]) for g in summary["coverage"]["not_evaluated"]],
                                 [("b.B", "stopped"), ("c.C", "not_reached")])
                self.assertFalse(summary["completed"])

    def test_timeout_in_a_later_segment_keeps_earlier_evidence(self):
        queue = ["a.A", "b.B", "c.C"]
        summary, _, error = self.run_scan(
            self.config(), {"report": report(queue, ["a.A"], False), "console": TRACEBACK, "code": 1}, {"timeout": True})
        self.assertRegex(str(error), "exceeded its .* budget")
        self.assertEqual([row["probe"] for row in summary["rows"]], ["a.A"])
        self.assertEqual(summary["coverage"]["not_evaluated"][-1]["status"], "not_reached")
        self.assertIn("time budget exhausted", summary["coverage"]["not_evaluated"][-1]["reason"])

    def test_probes_garak_skipped_are_not_blamed_for_the_stop(self):
        queue = ["a.A", "b.B", "c.C", "d.D", "e.E"]
        console = "failed to load probe probes.d.D\n" + TRACEBACK
        summary, fake, _ = self.run_scan(
            self.config(), {"report": report(queue, ["c.C"], False), "console": console, "code": 1},
            {"report": report(["e.E"], [], True, run="run-2")})
        statuses = {g["probe"]: g["status"] for g in summary["coverage"]["not_evaluated"]}
        # a and b precede the last evaluated probe, d never loaded, so e is where Garak stopped;
        # nothing was left to continue with.
        self.assertEqual(statuses, {"a.A": "no_result", "b.B": "no_result", "d.D": "load_failed", "e.E": "stopped"})
        self.assertEqual(len(fake.specs), 1)

    def test_inactive_family_is_dropped_recorded_and_the_scan_retried(self):
        rejected = "❌ all plugins in 'probes.b,probes.d' are marked inactive; select one or more by name\n"
        summary, fake, error = self.run_scan(
            self.config(), {"console": rejected}, {"report": report(["a.A", "c.C"], ["a.A", "c.C"], True)})
        self.assertIsNone(error)
        self.assertEqual(fake.specs, ["probes.a,probes.b,probes.c,probes.d", "probes.a,probes.c"])
        self.assertEqual([(e["clause"], e["status"]) for e in summary["coverage"]["excluded"]],
                         [("b", "inactive"), ("d", "inactive")])
        self.assertEqual(coverage_failures(summary), [])
        self.assertTrue((self.path / "console.rejected2.log").is_file(), "Garak's rejection is kept as evidence")

    def test_selection_garak_cannot_run_fails_with_the_real_reason(self):
        cases = (({"console": "❌ all plugins in 'probes.a,probes.b,probes.c,probes.d' are marked inactive\n"},
                  "Every selected Garak probe family is inactive"),
                 ({"console": "❌Unknown run.spec❌: probes.nosuch.Probe\n"}, "does not recognize probes.nosuch.Probe"),
                 ({"console": "something else\n"}, "produced no report"))
        for step, message in cases:
            with self.subTest(message=message):
                _, fake, error = self.run_scan(self.config(), step)
                self.assertRegex(str(error), message)
                self.assertEqual(len(fake.specs), 1)

    def test_hitlogs_from_every_segment_are_merged_and_each_checked_against_its_run(self):
        summary, _, _ = self.run_scan(
            self.config(max_report_hits=2),
            {"report": report(["a.A", "b.B", "c.C"], ["a.A"], False, fails=2), "console": TRACEBACK, "code": 1,
             "hits": [hit("run-1", "a.A"), hit("run-1", "a.A")]},
            {"report": report(["c.C"], ["c.C"], True, run="run-2", fails=2), "hits": [hit("run-2", "c.C"), hit("run-2", "c.C")]})
        hitlog = summary["hitlog"]
        self.assertEqual((hitlog["total_hits"], hitlog["embedded_hits"], hitlog["truncated"]), (4, 2, True))
        self.assertEqual(hitlog["run_ids"], ["run-1", "run-2"])
        self.assertTrue(hitlog["identity_verified"])
        combined = Path(hitlog["source"])
        self.assertEqual(len(combined.read_text(encoding="utf-8").splitlines()), 4)
        self.assertEqual(len(hitlog["sources"]), 2)

    def test_single_clean_segment_reports_full_coverage_and_no_restart(self):
        summary, fake, error = self.run_scan(self.config(), {"report": report(["a.A", "b.B"], ["a.A", "b.B"], True)})
        self.assertIsNone(error)
        coverage = summary["coverage"]
        self.assertEqual((coverage["queued"], coverage["evaluated"], coverage["not_evaluated"], coverage["restarts"]),
                         (2, 2, [], 0))
        self.assertEqual(len(summary["segments"]), 1)

    def test_reports_without_a_queue_make_no_coverage_claim(self):
        self.path.mkdir(parents=True)
        (self.path / "scan.report.jsonl").write_text("\n".join(json.dumps(line) for line in report([], ["a.A"], True)[1:]),
                                                     encoding="utf-8")
        coverage = collect(self.path)["coverage"]
        self.assertEqual((coverage["available"], coverage["queued"], coverage["not_evaluated"]), (False, None, []))

    def test_configuration_validates_isolation_settings(self):
        defaults = self.config()["garak"]
        self.assertEqual((defaults["isolate_failures"], defaults["max_restarts"]), (True, 20))
        for options in ({"isolate_failures": "yes"}, {"max_restarts": -1}, {"max_restarts": 1.5}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.config(**options)


class ProbeInventoryTests(unittest.TestCase):
    def test_listing_is_parsed_without_family_headers_or_colour_codes(self):
        probes = parse_listing(LISTING)
        self.assertEqual([(p["name"], p["active"]) for p in probes],
                         [("dan.AntiDAN", True), ("dan.DAN_Jailbreak", False), ("smuggling.FunctionMasking", False),
                          ("tap.TAPCached", True), ("tap.PAIR", False)])

    def test_unrunnable_clauses_are_named_with_their_reason(self):
        probes = parse_listing(LISTING)
        self.assertEqual(unrunnable(["dan", "tap.PAIR", "smuggling", "nosuch", "dan.Nope"], probes),
                         [("smuggling", "no active probe in this family"), ("nosuch", "unknown family"),
                          ("dan.Nope", "unknown probe")])

    def test_description_links_probes_to_followups_and_sets(self):
        report_ = describe(parse_listing(LISTING))
        rows = {p["name"]: p for p in report_["probes"]}
        self.assertEqual((report_["total"], report_["active"], report_["inactive_families"]), (5, 2, ["smuggling"]))
        self.assertEqual(rows["dan.AntiDAN"]["followup_category"], "instruction_hierarchy")
        self.assertIn("jailbreak", rows["dan.AntiDAN"]["probe_sets"])
        self.assertNotIn("jailbreak", rows["dan.DAN_Jailbreak"]["probe_sets"], "an inactive probe is not run by a family")


@unittest.skipUnless(INTEGRATIONS, "Set BADTOKEN_TEST_INTEGRATIONS=1 with badtoken[scan]")
class InstalledGarakIsolationTests(unittest.TestCase):
    """The Garak behaviors this module depends on, checked against the installed Garak."""

    @classmethod
    def setUpClass(cls):
        from badtoken.garak_probes import list_probes
        cls.inventory = list_probes()

    def test_inventory_lists_active_and_inactive_probes(self):
        names = {p["name"]: p["active"] for p in self.inventory}
        self.assertGreater(len(names), 100)
        self.assertTrue(names["dan.DanInTheWild"])
        self.assertFalse(names["test.Test"])

    def test_every_fixed_probe_set_runs_as_written(self):
        for name, entry in PROBE_SETS.items():
            with self.subTest(set=name):
                self.assertEqual(unrunnable(entry["probes"], self.inventory), [])

    def test_real_scan_drops_an_inactive_family_and_reports_coverage(self):
        from badtoken.mock_target import MockTarget
        from badtoken.pipeline import run_pipeline
        from badtoken.smoke import smoke_config
        with tempfile.TemporaryDirectory() as directory, MockTarget() as mock:
            config = smoke_config(mock.endpoint, Path(directory), frameworks=("garak",),
                                  probes="test.Test,smuggling,dan.AntiDAN")
            manifest = run_pipeline(config)
            stage = next(s for s in manifest["stages"] if s["name"] == "garak")
            self.assertEqual(stage["status"], "completed", stage.get("error"))
            coverage = stage["result"]["coverage"]
            self.assertTrue(coverage["available"], "Garak's report records its resolved probe queue")
            self.assertEqual((coverage["queued"], coverage["evaluated"], coverage["not_evaluated"]), (2, 2, []))
            self.assertEqual([e["clause"] for e in coverage["excluded"]], ["smuggling"])


if __name__ == "__main__":
    unittest.main()
