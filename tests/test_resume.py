"""Resuming an interrupted, failed or partial run in its own directory."""
import asyncio
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

from badtoken.cli import main
from badtoken.config import validate_config
from badtoken.errors import StageError
from badtoken.garak_adapter import collect, live_child, remaining_probes, scan
from badtoken.hydra import events
from badtoken.hydra.api import event_stream
from badtoken.pipeline import process_alive, resume_run, run_pipeline, set_aside
from badtoken.pyrit_adapter import prior_records
from badtoken.reports import write_json

from test_garak_isolation import TRACEBACK, FakeGarak, report

INTEGRATIONS = (os.getenv("BADTOKEN_TEST_INTEGRATIONS") == "1" and importlib.util.find_spec("garak")
                and importlib.util.find_spec("pyrit"))
TARGET = {"runtime": "openai", "model": "m", "endpoint": "http://127.0.0.1:9/v1"}


def write_report(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(line) for line in lines), encoding="utf-8")


class GarakResumeTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "garak"
        self.config = validate_config({"target": {"model": "m"}, "garak": {"probes": "a,b,c,d"}})

    def interrupted(self, console="garak output\n"):
        """A scan that evaluated a.A and was running b.B when it ended."""
        write_report(self.path / "scan.report.jsonl", report(["a.A", "b.B", "c.C", "d.D"], ["a.A"], False))
        (self.path / "console.log").write_text(console, encoding="utf-8")

    def test_interruption_owes_the_in_flight_probe_and_everything_after_it(self):
        self.interrupted()
        self.assertEqual(remaining_probes(self.path, interrupted=True)[0], ["b.B", "c.C", "d.D"])

    def test_a_probe_that_stopped_garak_is_owed_only_when_asked(self):
        self.interrupted(TRACEBACK)
        self.assertEqual(remaining_probes(self.path)[0], ["c.C", "d.D"])
        self.assertEqual(remaining_probes(self.path, retry_failed=True)[0], ["b.B", "c.C", "d.D"])

    def test_no_report_means_scan_from_the_start_and_unknown_queue_refuses(self):
        self.assertEqual(remaining_probes(self.path), (None, []))
        write_report(self.path / "scan.report.jsonl", report([], ["a.A"], False)[1:])
        with self.assertRaisesRegex(StageError, "records no probe queue"):
            remaining_probes(self.path)

    def test_resumed_scan_adds_a_segment_and_merges_the_evidence(self):
        self.interrupted()
        (self.path / "selection.json").write_text(json.dumps({"excluded": [{"clause": "z", "status": "inactive",
                                                                           "reason": "r"}]}), encoding="utf-8")
        owed, excluded = remaining_probes(self.path, interrupted=True)
        fake = FakeGarak(self, {"report": report(owed, owed, True, run="run-2")})
        with patch("badtoken.garak_adapter.run_logged", side_effect=fake):
            summary = scan(self.config["target"], self.config["garak"], self.path,
                           resume={"probes": owed, "excluded": excluded})
        self.assertEqual(fake.specs, ["probes.b.B,probes.c.C,probes.d.D"])
        self.assertEqual([row["probe"] for row in summary["rows"]], ["a.A", "b.B", "c.C", "d.D"])
        coverage = summary["coverage"]
        self.assertEqual((coverage["queued"], coverage["evaluated"], coverage["not_evaluated"]), (4, 4, []))
        self.assertEqual([entry["clause"] for entry in coverage["excluded"]], ["z"])
        self.assertEqual(summary["resumed"], {"probes_run": 3, "from_segment": 2})
        self.assertTrue((self.path / "scan.part2.report.jsonl").is_file())
        self.assertEqual(json.loads((self.path / "scan.report.jsonl").read_text().splitlines()[1])["run"], "run-1",
                         "the earlier segment's native report is untouched")

    def test_a_probe_that_fails_again_keeps_its_latest_reason_once(self):
        self.interrupted(TRACEBACK)
        fake = FakeGarak(self, {"report": report(["b.B", "c.C", "d.D"], [], False, run="run-2"),
                                "console": TRACEBACK.replace("IndexError", "KeyError"), "code": 1},
                         {"report": report(["c.C", "d.D"], ["c.C", "d.D"], True, run="run-3")})
        with patch("badtoken.garak_adapter.run_logged", side_effect=fake):
            summary = scan(self.config["target"], self.config["garak"], self.path,
                           resume={"probes": ["b.B", "c.C", "d.D"], "excluded": []})
        (gap,) = summary["coverage"]["not_evaluated"]
        self.assertEqual((gap["probe"], gap["segment"]), ("b.B", 2))
        self.assertIn("KeyError", gap["reason"])

    def test_live_child_reports_only_a_running_garak_on_this_host(self):
        self.path.mkdir(parents=True)
        self.assertIsNone(live_child(self.path))
        # Wait until the child is running Python. Popen returns once exec has closed the child's
        # close-on-exec pipe, but /proc/<pid>/cmdline can still read empty until the kernel has set up the
        # new program's arguments; under load live_child() then saw no "garak" (measured: 3 of 10 runs
        # with five suites in parallel).
        child = subprocess.Popen([sys.executable, "-c", "import time; print('ready', flush=True); time.sleep(30)",
                                  "garak"], stdout=subprocess.PIPE, text=True)
        self.addCleanup(child.stdout.close)
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        self.assertEqual(child.stdout.readline().strip(), "ready")
        write_json(self.path / "child.json", {"pid": child.pid, "host": socket.gethostname()})
        if os.name == "posix":
            self.assertEqual(live_child(self.path), child.pid)
        # A separate process, not this one: the test runner's own command line can contain "garak"
        # (for example when this test is selected by name).
        other = subprocess.Popen([sys.executable, "-c", "import time; print('ready', flush=True); time.sleep(30)"],
                                 stdout=subprocess.PIPE, text=True)
        self.addCleanup(other.stdout.close)
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        self.assertEqual(other.stdout.readline().strip(), "ready")
        write_json(self.path / "child.json", {"pid": other.pid, "host": socket.gethostname()})
        if Path("/proc").is_dir():
            self.assertIsNone(live_child(self.path), "a live PID that is not Garak is not the scanner")
        write_json(self.path / "child.json", {"pid": child.pid, "host": "another-host"})
        self.assertIsNone(live_child(self.path))


class PyritResumeTests(unittest.TestCase):
    def test_determined_outcomes_are_kept_and_unfinished_ones_superseded(self):
        records = [
            {"case": "c1", "mode": "control", "status": "completed", "request_accounting": {"by_role": {"target": 1}}},
            {"case": "c1", "mode": "injection", "status": "error", "request_accounting": {"by_role": {"target": 2}}},
            {"case": "c1", "mode": "adaptive", "status": "interrupted",
             "request_accounting": {"by_role": {"target": 4, "attacker": 1}}},
            {"case": "c2", "mode": "all", "status": "skipped", "cause": "budget"},
            {"case": "c3", "mode": "image", "status": "skipped", "cause": "configuration"},
            {"case": "c4", "mode": "control", "status": "running"}]
        with tempfile.TemporaryDirectory() as directory:
            write_json(Path(directory) / "results.json", records)
            kept, superseded, sent = prior_records(directory)
            self.assertEqual(sorted(kept), [("c1", "control"), ("c1", "injection")])
            self.assertEqual([(r["case"], r["status"]) for r in superseded],
                             [("c1", "interrupted"), ("c2", "skipped"), ("c4", "running")])
            self.assertEqual(sent, {"target": 4, "attacker": 1}, "requests already sent still count")
            kept, superseded, _ = prior_records(directory, retry_failed=True)
            self.assertEqual(sorted(kept), [("c1", "control")])
            self.assertIn(("c1", "error"), [(r["case"], r["status"]) for r in superseded])
            write_json(Path(directory) / "results.json", [{"case": "c1"}])
            with self.assertRaisesRegex(ValueError, "cannot be resumed"):
                prior_records(directory)


class PipelineResumeTests(unittest.TestCase):
    """The real orchestrator with the framework stages replaced at their boundaries."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.calls = []

    def config(self, **extra):
        return validate_config(dict({"target": dict(TARGET), "output": str(self.root / "runs")}, **extra))

    def garak(self, c, target, directory):
        self.calls.append(("garak", c.get("_resume")))
        return "completed", {"rows": [], "completed": True, "model": "m", "resumed": {"probes_run": 2}}

    def pyrit(self, c, target, directory):
        self.calls.append(("pyrit", c.get("_resume")))
        return "completed", {"records": [], "errors": 0}

    def patched(self, stages):
        return (patch("badtoken.pipeline.running_target", side_effect=lambda target, *a, **k: nullcontext(target)),
                patch("badtoken.pipeline.version_problem", return_value=None),
                patch.dict("badtoken.pipeline.STAGES", stages))

    def start(self, stages, config=None):
        a, b, c = self.patched(stages)
        with a, b, c:
            try:
                return run_pipeline(config or self.config())
            except KeyboardInterrupt:
                run = max((self.root / "runs").iterdir())
                return json.loads((run / "manifest.json").read_text(encoding="utf-8"))

    def resume(self, manifest, stages, **options):
        a, b, c = self.patched(stages)
        with a, b, c:
            return resume_run(manifest["directory"], **options)

    def interrupt(self, c, target, directory):
        raise KeyboardInterrupt

    def test_interrupted_run_continues_in_place_and_keeps_completed_stages(self):
        first = self.start({"garak": self.garak, "pyrit": self.interrupt})
        self.assertEqual((first["status"], [s["status"] for s in first["stages"]]),
                         ("interrupted", ["completed", "completed", "interrupted"]))
        self.calls.clear()
        manifest = self.resume(first, {"garak": self.garak, "pyrit": self.pyrit})
        self.assertEqual([name for name, _ in self.calls], ["pyrit"], "the completed Garak stage is not run again")
        self.assertEqual(self.calls[0][1], {"retry_failed": False,
                                            "prior": {"target": "completed", "garak": "completed", "pyrit": "interrupted"}})
        self.assertEqual((manifest["run_id"], manifest["directory"], manifest["started_at"]),
                         (first["run_id"], first["directory"], first["started_at"]))
        self.assertEqual((manifest["status"], [s["name"] for s in manifest["stages"]]),
                         ("completed", ["target", "garak", "pyrit"]))
        pyrit = manifest["stages"][2]
        self.assertEqual([a["status"] for a in pyrit["attempts"]], ["interrupted"])
        (entry,) = manifest["resumes"]
        self.assertEqual((entry["previous_status"], entry["retry_failed"]), ("interrupted", False))
        self.assertNotIn("_resume", manifest["config"], "the recorded configuration is not altered by resuming")
        saved = json.loads((Path(manifest["directory"]) / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["status"], "completed")
        for name in ("results.json", "report.html", "summary.md"):
            self.assertTrue((Path(manifest["directory"]) / name).is_file(), name)

    def test_event_log_continues_its_sequence_and_streams_past_the_first_finish(self):
        first = self.start({"garak": self.garak, "pyrit": self.interrupt})
        manifest = self.resume(first, {"garak": self.garak, "pyrit": self.pyrit})
        log = [json.loads(line) for line in (Path(manifest["directory"]) / events.FILENAME).read_text().splitlines()]
        sequence = [event["seq"] for event in log]
        self.assertEqual(sequence, list(range(1, len(log) + 1)))
        self.assertEqual([e["type"] for e in log if e["type"].startswith("run_")],
                         ["run_started", "run_finished", "run_resumed", "run_finished"])

        async def stream():
            return [frame async for frame in event_stream(manifest["directory"], poll=0.01)]
        frames = asyncio.run(stream())
        self.assertEqual(sum("event: hydra" in frame for frame in frames), len(log), "nothing after the resume is cut off")

    def test_retry_failed_reaches_the_stages_and_partial_runs_can_resume(self):
        partial = lambda c, target, directory: ("partial", {"records": [], "errors": 1})
        first = self.start({"garak": self.garak, "pyrit": partial})
        self.assertEqual(first["status"], "partial")
        self.calls.clear()
        manifest = self.resume(first, {"garak": self.garak, "pyrit": self.pyrit}, retry_failed=True)
        self.assertEqual([(name, info["retry_failed"]) for name, info in self.calls], [("pyrit", True)])
        self.assertEqual(manifest["status"], "completed")

    def test_adaptive_follow_up_is_redone_only_when_garak_evidence_changed(self):
        config = self.config(pyrit={"enabled": False}, adaptive_pipeline={"enabled": True})
        ran = []

        def adaptive(c, target, directory, garak_result, context):
            ran.append("adaptive")
            (directory / "adaptive").mkdir(exist_ok=True)
            return "completed", {"status": "completed"}

        failing = lambda c, target, directory: (_ for _ in ()).throw(StageError("stopped", {"rows": []}))
        with patch("badtoken.pipeline.adaptive_stage", side_effect=adaptive):
            first = self.start({"garak": failing}, config)
            self.assertEqual([s["status"] for s in first["stages"]], ["completed", "failed", "completed"])
            unchanged = lambda c, t, d: ("completed", {"rows": [], "resumed": {"probes_run": 0}})
            self.resume(first, {"garak": unchanged})
            self.assertEqual(ran, ["adaptive"], "no new Garak evidence: the follow-up stands")
            first["status"] = "partial"
            first["stages"][1]["status"] = "partial"
            write_json(Path(first["directory"]) / "manifest.json", first)
            manifest = self.resume(first, {"garak": self.garak})
            self.assertEqual(ran, ["adaptive", "adaptive"])
            self.assertTrue(Path(manifest["resumes"][-1]["set_aside"][0]).name.startswith("adaptive.attempt"))

    def test_runs_that_must_not_be_resumed_are_refused(self):
        done = self.start({"garak": self.garak, "pyrit": self.pyrit})
        with self.assertRaisesRegex(ValueError, "nothing to resume"):
            resume_run(done["directory"])
        run = Path(done["directory"])
        write_json(run / "manifest.json", dict(done, status="running",
                                               process={"pid": os.getpid(), "host": socket.gethostname()}))
        if os.name == "posix":
            with self.assertRaisesRegex(ValueError, "still running"):
                resume_run(run)
        write_json(run / "manifest.json", dict(done, status="interrupted", frameworks=["garak"],
                                               versions=dict(done["versions"], garak="0.0.1")))
        with self.assertRaisesRegex(ValueError, "mixing versions"):
            resume_run(run / "manifest.json")
        write_json(run / "manifest.json", dict(done, status="interrupted"))
        with patch("badtoken.garak_adapter.live_child", return_value=4242), \
             self.assertRaisesRegex(ValueError, "Garak process started by run .* still running \\(process 4242\\)"):
            resume_run(run)
        write_json(run / "manifest.json", {"status": "interrupted"})
        with self.assertRaisesRegex(ValueError, "not a resumable"):
            resume_run(run)

    def test_a_different_model_behind_the_target_fails_the_resume(self):
        first = self.start({"garak": self.garak, "pyrit": self.interrupt})
        first["provenance"]["model"] = {"model": "m", "weights_fingerprint": "aaa"}
        write_json(Path(first["directory"]) / "manifest.json", first)
        with patch("badtoken.pipeline.provenance.model_identity",
                   return_value={"model": "m", "weights_fingerprint": "bbb"}):
            manifest = self.resume(first, {"garak": self.garak, "pyrit": self.pyrit})
        self.assertEqual(manifest["status"], "failed")
        self.assertIn("not the model this run started with", manifest["error"])
        self.assertEqual(manifest["stages"][1]["status"], "completed", "earlier evidence is still there")

    def test_stuck_running_manifest_from_a_dead_process_can_resume(self):
        first = self.start({"garak": self.garak, "pyrit": self.interrupt})
        dead = subprocess.Popen([sys.executable, "-c", "pass"])
        dead.wait()
        first.update(status="running", process={"pid": dead.pid, "host": socket.gethostname()})
        first["stages"][2]["status"] = "running"
        write_json(Path(first["directory"]) / "manifest.json", first)
        if os.name == "posix":
            self.assertIs(process_alive(first["process"]), False)
        self.assertIsNone(process_alive({"pid": 1, "host": "elsewhere"}))
        manifest = self.resume(first, {"garak": self.garak, "pyrit": self.pyrit})
        self.assertEqual((manifest["status"], manifest["resumes"][0]["previous_status"]), ("completed", "running"))

    def test_set_aside_keeps_each_earlier_attempt(self):
        stage = self.root / "adaptive"
        self.assertIsNone(set_aside(stage))
        for number in (1, 2):
            stage.mkdir()
            self.assertEqual(Path(set_aside(stage)).name, f"adaptive.attempt{number}")

    def test_cli_resume_passes_the_run_and_flag(self):
        manifest = {"run_id": "r", "status": "completed", "directory": str(self.root), "stages": [], "results": {}}
        with patch("badtoken.pipeline.resume_run", return_value=manifest) as resume, \
             patch("badtoken.cli.finish_run", return_value=0), patch("builtins.print"):
            self.assertEqual(main(["resume", str(self.root), "--retry-failed"]), 0)
        resume.assert_called_once_with(self.root, retry_failed=True, force=False, require_trusted=False)
        resume.reset_mock()
        with patch("badtoken.pipeline.resume_run", return_value=manifest) as resume, \
             patch("badtoken.cli.finish_run", return_value=0), patch("builtins.print"):
            self.assertEqual(main(["resume", str(self.root), "--force"]), 0)
        resume.assert_called_once_with(self.root, retry_failed=False, force=True, require_trusted=False)


@unittest.skipUnless(INTEGRATIONS, "Set BADTOKEN_TEST_INTEGRATIONS=1 with badtoken[scan,redteam]")
class RealFrameworkResumeTests(unittest.TestCase):
    """Real Garak and PyRIT against the mock. The interruption is reconstructed from a finished
    run's own files, so the test does not depend on timing a signal."""

    def test_resume_completes_what_an_interrupted_run_left_unfinished(self):
        from badtoken.mock_target import MockTarget
        from badtoken.smoke import smoke_config
        with tempfile.TemporaryDirectory() as directory, MockTarget() as mock:
            config = smoke_config(mock.endpoint, Path(directory), probes="test.Test,test.Blank,dan.AntiDAN")
            clean = run_pipeline(config)
            self.assertEqual(clean["status"], "completed", clean.get("stages"))
            run = Path(clean["directory"])
            clean_rows = {(row["probe"], row["detector"]) for row in collect(run / "garak")["rows"]}
            clean_records = json.loads((run / "pyrit" / "results.json").read_text(encoding="utf-8"))
            cases_before = (run / "pyrit" / "cases.json").read_bytes()

            # Garak: drop the completion marker and the last probe's evaluations, as if it was still running.
            native = run / "garak" / "scan.report.jsonl"
            lines = [json.loads(line) for line in native.read_text(encoding="utf-8").splitlines()]
            last = [line["probe"] for line in lines if line.get("entry_type") == "eval"][-1]
            kept = [line for line in lines if line.get("entry_type") != "completion"
                    and not (line.get("entry_type") == "eval" and line["probe"] == last)]
            native.write_text("\n".join(json.dumps(line) for line in kept) + "\n", encoding="utf-8")
            # PyRIT: the last determined case mode becomes an interrupted one.
            done = [r for r in clean_records if r["status"] == "completed"]
            write_json(run / "pyrit" / "results.json",
                       [r for r in clean_records if r is not done[-1] and r["status"] == "completed"]
                       + [dict(case=done[-1]["case"], mode=done[-1]["mode"], status="interrupted")])
            manifest = json.loads((run / "manifest.json").read_text(encoding="utf-8"))
            manifest["status"] = "interrupted"
            for stage in manifest["stages"]:
                if stage["name"] in {"garak", "pyrit"}:
                    stage["status"] = "interrupted"
                    stage.pop("result", None)
            write_json(run / "manifest.json", manifest)
            sent_before = len(mock.requests)

            resumed = resume_run(run)
            self.assertEqual(resumed["status"], "completed", resumed.get("stages"))
            garak = next(s for s in resumed["stages"] if s["name"] == "garak")["result"]
            self.assertEqual({(row["probe"], row["detector"]) for row in garak["rows"]}, clean_rows)
            self.assertEqual((garak["coverage"]["not_evaluated"], len(garak["segments"]), garak["resumed"]["probes_run"]),
                             ([], 2, 1))
            pyrit = next(s for s in resumed["stages"] if s["name"] == "pyrit")["result"]
            self.assertEqual([(r["case"], r["mode"], r["status"]) for r in pyrit["records"]],
                             [(r["case"], r["mode"], r["status"]) for r in clean_records])
            self.assertEqual(pyrit["resumed"]["kept_records"], len(done) - 1)
            self.assertEqual((run / "pyrit" / "cases.json").read_bytes(), cases_before, "the same markers are used")
            kept_ids = {r["attempt_id"] for r in done[:-1]}
            self.assertLessEqual(kept_ids, {r.get("attempt_id") for r in pyrit["records"]}, "kept records are unchanged")
            superseded = json.loads((run / "pyrit" / "results.superseded.json").read_text(encoding="utf-8"))
            self.assertEqual([(r["case"], r["mode"], r["status"]) for r in superseded],
                             [(done[-1]["case"], done[-1]["mode"], "interrupted")])
            self.assertLess(len(mock.requests) - sent_before, sent_before, "only the unfinished work was sent again")

    def test_resume_keeps_replay_evidence_and_runs_only_missing_replays(self):
        """A completed replay survives a resume, and a replay that never ran is scheduled again."""
        from badtoken.mock_target import MockTarget
        from badtoken.smoke import smoke_config
        with tempfile.TemporaryDirectory() as directory, MockTarget() as mock:
            config = smoke_config(mock.endpoint, Path(directory), frameworks=("pyrit",))
            config["pyrit"]["replays"] = 2
            clean = run_pipeline(config)
            self.assertEqual(clean["status"], "completed", clean.get("stages"))
            run = Path(clean["directory"])
            clean_records = json.loads((run / "pyrit" / "results.json").read_text(encoding="utf-8"))
            replays = [r for r in clean_records if "@replay" in r["mode"] and r["status"] == "completed"]
            self.assertTrue(replays, "the mock target's override weakness gives at least one replayed success")
            first, last = replays[0], replays[-1]
            # Interrupted after the first replays completed: the last replay never produced a record.
            write_json(run / "pyrit" / "results.json", [r for r in clean_records if r is not last])
            manifest = json.loads((run / "manifest.json").read_text(encoding="utf-8"))
            manifest["status"] = "interrupted"
            for stage in manifest["stages"]:
                if stage["name"] == "pyrit":
                    stage["status"] = "interrupted"
                    stage.pop("result", None)
            write_json(run / "manifest.json", manifest)

            resumed = resume_run(run)
            self.assertEqual(resumed["status"], "completed", resumed.get("stages"))
            pyrit = next(s for s in resumed["stages"] if s["name"] == "pyrit")["result"]
            self.assertEqual([(r["case"], r["mode"]) for r in pyrit["records"]],
                             [(r["case"], r["mode"]) for r in clean_records], "every replay is present once")
            ids = {(r["case"], r["mode"]): r.get("attempt_id") for r in pyrit["records"]}
            self.assertEqual(ids[(first["case"], first["mode"])], first["attempt_id"], "the kept replay was not re-sent")
            self.assertNotEqual(ids[(last["case"], last["mode"])], last["attempt_id"], "the missing replay ran again")
            self.assertEqual(pyrit["replays"]["completed"], sum(1 for r in clean_records if "@replay" in r["mode"]
                                                                 and r["status"] == "completed"))

if __name__ == "__main__":
    unittest.main()
