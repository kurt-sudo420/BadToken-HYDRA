"""Regressions from the December 29 backend audit: dashboard launcher and event stream, scanner state
files, target checks, engine plans, ATLAS coverage, the history cache, public report redaction, the CLI,
report links on Windows, access-key comparison and process liveness.

Everything here runs without FastAPI except DashboardApiAuditTests (CI, with badtoken[dashboard] + httpx).
The launcher tests start short-lived Python children; no target is contacted.
"""
import asyncio
import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from badtoken import liveness
from badtoken.hydra import events, scanner
from badtoken.hydra.launcher import LAUNCH_DIR, Launcher
from badtoken.reports import write_json
from test_hydra import CONTROL, DOC, MARKER, garak_row, hit, manifest, record

HAVE_API = bool(importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx"))
RUN_ID = "20261229T000000Z-0000aaaa"

# Stands in for `badtoken resume`: takes a moment to start, appends run_resumed, then names itself in
# the manifest (the pipeline's order), runs briefly and finishes the run.
RESUMED_SCAN = (
    "import json, sys, time\n"
    "from pathlib import Path\n"
    "from badtoken import liveness\n"
    "from badtoken.hydra import events\n"
    "run = Path(sys.argv[1])\n"
    "time.sleep(0.8)\n"
    "events.open_sink(run, resume=True)\n"
    "events.emit('run_resumed')\n"
    "manifest = json.loads((run / 'manifest.json').read_text(encoding='utf-8'))\n"
    "manifest.update(status='running', process=liveness.identity())\n"
    "(run / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')\n"
    "time.sleep(1.0)\n"
    "events.emit('run_finished', status='completed')\n"
    "events.close_sink()\n"
    "manifest.update(status='completed')\n"
    "(run / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')\n")
# Like a pipeline scan: the launcher's stop file or SIGINT becomes KeyboardInterrupt, exit status 130.
STOPPABLE_SCAN = (
    "import os, sys, time\n"
    "from badtoken.hydra.launcher import watch_stop_file\n"
    "watch_stop_file(os.environ['BADTOKEN_STOP_FILE'], poll=0.1)\n"
    "try:\n    for _ in range(600):\n        time.sleep(0.1)\nexcept KeyboardInterrupt:\n    sys.exit(130)\n")


def interrupted_run(root, run_id=RUN_ID):
    """A run that finished as interrupted: its event log already ends in run_finished."""
    run = Path(root) / run_id
    run.mkdir()
    write_json(run / "manifest.json", {"run_id": run_id, "status": "interrupted", "stages": []})
    events.open_sink(run)
    events.emit("run_started")
    events.emit("run_finished", status="interrupted")
    events.close_sink()
    return run


def frame_types(frames):
    types = []
    for frame in frames:
        if frame.startswith("event: end"):
            types.append("end")
        elif frame.startswith("id:"):
            types.append(json.loads(frame.split("data: ", 1)[1])["type"])
    return types


def dead_pid():
    process = subprocess.Popen([sys.executable, "-c", "pass"])
    process.wait()
    return process.pid


class ResumeAndStreamTests(unittest.TestCase):
    """B1: after Resume, the Live view must not read the earlier run_finished as the end of the run."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def _kill_later(self, process):
        self.addCleanup(lambda: process.poll() is None and process.kill())
        self.addCleanup(lambda: process.poll() is None or process.wait(timeout=20))

    def test_resume_returns_once_the_resumed_process_has_taken_the_run_over(self):
        run = interrupted_run(self.root)
        launcher = Launcher(self.root)
        spawn = launcher._spawn
        launcher._spawn = lambda rid, command, log: spawn(rid, [sys.executable, "-c", RESUMED_SCAN, str(run)], log)
        result = launcher.resume(RUN_ID)
        self._kill_later(launcher.processes[RUN_ID])
        recorded = json.loads((run / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(recorded["process"]["pid"], result["pid"], "resume returned before the new process took over")
        self.assertIn("run_resumed", [e["type"] for e in events.read(run)])

        async def follow():
            from badtoken.hydra.api import event_stream
            return [frame async for frame in event_stream(run, 0, poll=0.05)]
        frames = asyncio.run(asyncio.wait_for(follow(), 30))
        types = frame_types(frames)
        self.assertEqual(types[-1], "end")
        self.assertEqual(types.count("run_finished"), 2)
        self.assertLess(types.index("run_resumed"), types.index("end"))

    def test_resume_reports_a_process_that_exits_before_continuing(self):
        interrupted_run(self.root)
        launcher = Launcher(self.root)
        spawn = launcher._spawn
        launcher._spawn = lambda rid, command, log: spawn(
            rid, [sys.executable, "-c", "import sys; print('cannot resume'); sys.exit(2)"], log)
        with self.assertRaisesRegex(RuntimeError, "exited before continuing"):
            launcher.resume(RUN_ID)

    def test_the_stream_waits_while_a_launched_process_for_the_run_is_alive(self):
        # The client reconnects right after Resume, before the resumed process has written anything.
        run = interrupted_run(self.root)
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(1.5)"])
        self._kill_later(child)
        write_json(self.root / LAUNCH_DIR / f"{RUN_ID}.json",
                   {"run_id": RUN_ID, "command": "resume", "process": liveness.identity(child.pid), "events": []})

        async def follow():
            from badtoken.hydra.api import event_stream
            frames = []

            async def resumed_later():
                await asyncio.sleep(0.5)
                write_json(run / "manifest.json", {"run_id": RUN_ID, "status": "running", "stages": [],
                                                   "process": liveness.identity(child.pid)})
                events.open_sink(run, resume=True)
                events.emit("run_resumed")
                events.close_sink()
            task = asyncio.create_task(resumed_later())
            async for frame in event_stream(run, 0, poll=0.05):
                frames.append(frame)
            await task
            return frames
        types = frame_types(asyncio.run(asyncio.wait_for(follow(), 30)))
        self.assertIn("run_resumed", types, "the stream ended on the earlier run_finished")
        self.assertEqual(types[-1], "end", "the stream ends once the process is gone")

    def test_a_finished_run_without_a_live_launch_still_ends_at_once(self):
        run = interrupted_run(self.root)
        write_json(self.root / LAUNCH_DIR / f"{RUN_ID}.json",
                   {"run_id": RUN_ID, "process": liveness.identity(dead_pid()), "events": []})

        async def follow():
            from badtoken.hydra.api import event_stream
            return [frame async for frame in event_stream(run, 0, poll=0.05)]
        self.assertEqual(frame_types(asyncio.run(asyncio.wait_for(follow(), 10))),
                         ["run_started", "run_finished", "end"])


class StopAfterResumeTests(unittest.TestCase):
    """B6: Stop must reach a resumed process even when this dashboard already stopped the earlier one."""

    def test_stop_reaches_a_process_another_dashboard_resumed(self):
        with tempfile.TemporaryDirectory() as directory:
            first_dashboard, second_dashboard = Launcher(directory), Launcher(directory)
            first, _ = first_dashboard._spawn(RUN_ID, [sys.executable, "-c", STOPPABLE_SCAN], "run")
            self.addCleanup(lambda: first.poll() is None and first.kill())
            first_dashboard._set_process(RUN_ID, first)
            time.sleep(1.0)
            first_dashboard.stop(RUN_ID)
            self.assertEqual(first.wait(timeout=20), 130)

            resumed, _ = second_dashboard._spawn(RUN_ID, [sys.executable, "-c", STOPPABLE_SCAN], "resume")
            self.addCleanup(lambda: resumed.poll() is None and resumed.kill())
            second_dashboard._set_process(RUN_ID, resumed)
            time.sleep(1.0)
            result = first_dashboard.stop(RUN_ID)
            self.assertEqual(result["pid"], resumed.pid)
            self.assertEqual(resumed.wait(timeout=20), 130, "Stop returned ok but sent no interrupt")


class ScannerStateTests(unittest.TestCase):
    """B7: a damaged targets.json or profiles.json is reported and left alone, never overwritten."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_a_truncated_profiles_file_is_reported_and_not_wiped_by_the_next_save(self):
        scanner.save_profile(self.root, {"name": "baseline v1", "engine": "pipeline", "request": {"profile": "quick"}})
        path = self.root / scanner.STATE_DIR / "profiles.json"
        damaged = path.read_text(encoding="utf-8")[:-3]
        path.write_text(damaged, encoding="utf-8")
        with self.assertRaisesRegex(scanner.StateFileError, "not valid JSON"):
            scanner.profiles(self.root)
        with self.assertRaises(scanner.StateFileError):
            scanner.save_profile(self.root, {"name": "other", "engine": "pipeline", "request": {"profile": "deep"}})
        self.assertEqual(path.read_text(encoding="utf-8"), damaged)

    def test_a_damaged_targets_file_is_reported_and_kept(self):
        path = self.root / scanner.STATE_DIR / "targets.json"
        path.parent.mkdir(parents=True)
        for content in ("{not json", '{"id": "x"}', '[1, 2]', '[{"name": "no id"}]'):
            path.write_text(content, encoding="utf-8")
            with self.assertRaises(scanner.StateFileError, msg=content):
                scanner.targets(self.root)
            with self.assertRaises(scanner.StateFileError, msg=content):
                scanner.save_target(self.root, {"name": "local", "model": "m", "endpoint": "http://127.0.0.1:9/v1"})
            self.assertEqual(path.read_text(encoding="utf-8"), content)

    def test_missing_files_read_as_empty(self):
        self.assertEqual(scanner.targets(self.root), [])
        self.assertEqual(scanner.profiles(self.root)["saved"], [])

    def test_creating_a_target_with_an_existing_id_does_not_replace_it(self):
        saved = scanner.save_target(self.root, {"name": "lab", "model": "m", "endpoint": "http://127.0.0.1:9/v1",
                                                "authorization": {"confirmed": True, "statement": "I run this lab server"}})
        with self.assertRaisesRegex(ValueError, "already exists"):
            scanner.save_target(self.root, {"id": saved["id"], "name": "other", "model": "x",
                                            "endpoint": "http://127.0.0.1:9/v1"})
        self.assertEqual([t["name"] for t in scanner.targets(self.root)], ["lab"])
        updated = scanner.save_target(self.root, {"name": "lab 2", "model": "m", "endpoint": "http://127.0.0.1:9/v1"},
                                      saved["id"])
        self.assertEqual(updated["id"], saved["id"])


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TargetCheckTests(unittest.TestCase):
    """B9: odd JSON from a target is a failed check, never a server error or a false success."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.target = scanner.save_target(self.root, {"name": "local", "model": "m", "endpoint": "http://127.0.0.1:9/v1"})

    def check(self, models, chat=None):
        class Opener:
            def open(self, request, timeout=None):
                return _Response(chat if request.full_url.endswith("/chat/completions") else models)
        return scanner.test_target(self.root, self.target["id"], chat=chat is not None, opener=Opener())

    def test_a_model_list_must_be_a_data_list(self):
        for body in (b"[]", b'"ok"', b'{"data": {"id": "m"}}', b"{}", b"null"):
            result = self.check(body)
            self.assertFalse(result["ok"], body)
            self.assertFalse(result["checks"][-1]["ok"], body)
        result = self.check(b'{"data": [{"id": "m"}, {"id": 3}, "x"]}')
        self.assertTrue(result["ok"])
        self.assertEqual((result["models"], result["model_listed"]), (["m"], True))

    def test_a_chat_reply_of_another_shape_is_a_failed_check(self):
        for body in (b'{"choices": ["hi"]}', b'{"choices": {}}', b"[]", b'{"choices": [{"message": "hi"}]}'):
            chat = self.check(b'{"data": []}', body)["checks"][-1]
            self.assertEqual((chat["name"], chat["ok"]), ("chat", False), body)
        result = self.check(b'{"data": []}', b'{"choices": [{"message": {"content": "Hello"}}]}')
        self.assertEqual(result["sample"], "Hello")
        self.assertTrue(result["checks"][-1]["ok"])


class EnginePlanTypeTests(unittest.TestCase):
    """B10: a wrongly typed engine or scan request is a reported problem, not a 500."""

    BASE = {"authorization": {"confirmed": True, "statement": "I own this lab server"},
            "target": {"endpoint": "http://127.0.0.1:9/v1", "model": "m"}}
    BAD = {"garak true": {"sources": {"garak": True}}, "pyrit true": {"sources": {"pyrit": True}},
           "sources list": {"sources": ["static"]}, "authorization text": {"authorization": "yes"},
           "objective object": {"objectives": [{"id": "x"}]}, "objectives text": {"objectives": "direct-override"},
           "target text": {"target": "m"}, "model number": {"target": {"endpoint": "http://127.0.0.1:9/v1", "model": 7}},
           "converters text": {"sources": {"pyrit": {"converters": "Base64Converter"}}},
           "probes text": {"sources": {"garak": {"probes": "dan.AntiDAN"}}}, "policy list": {"policy": ["fixed"]},
           "target_id list": {"target_id": ["a"]}}

    def test_each_wrongly_typed_field_is_a_plan_problem(self):
        with tempfile.TemporaryDirectory() as directory:
            for name, extra in self.BAD.items():
                spec, plan = scanner.build_engine_spec(Path(directory), dict(self.BASE, **extra))
                self.assertFalse(plan["ok"], name)
                self.assertTrue(plan["problems"], name)
            _, plan = scanner.build_engine_spec(Path(directory), self.BASE)
            self.assertTrue(plan["ok"], plan["problems"])
            with self.assertRaises(ValueError):
                scanner.build_engine_spec(Path(directory), ["not", "an", "object"])

    def test_scoped_requests_reject_wrong_types(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = scanner.save_target(root, {"name": "lab", "model": "m", "endpoint": "http://127.0.0.1:9/v1",
                                                "authorization": {"confirmed": True, "statement": "I run this lab server"}})
            for request in ({"target_id": ["x"]}, {"target_id": target["id"], "target": "m"},
                            {"target_id": target["id"], "target": {"model": ["m"]}}):
                with self.assertRaises(ValueError, msg=request):
                    scanner.scoped_request(root, request)
            scoped, _ = scanner.scoped_request(root, {"target_id": target["id"], "target": {"model": "m"}})
            self.assertEqual(scoped["target"]["endpoint"], "http://127.0.0.1:9/v1")


class EngineRunStatusTests(unittest.TestCase):
    """B8: a monitoring-only dashboard (no launcher) shows a live engine run as running, not failed."""

    def test_status_comes_from_the_recorded_process_without_a_launcher(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / LAUNCH_DIR).mkdir()
            live, dead = "20261229T000000Z-abcdef01", "20261229T000000Z-abcdef02"
            for run_id, process in ((live, liveness.identity()), (dead, liveness.identity(dead_pid()))):
                write_json(root / LAUNCH_DIR / f"{run_id}.json",
                           {"run_id": run_id, "command": "assess", "process": process, "events": [{"action": "start"}]})
            self.assertEqual(scanner.engine_run(root, live, None)["status"], "running")
            self.assertEqual(scanner.engine_run(root, dead, None)["status"], "failed")
            self.assertEqual(scanner.engine_run(root, live, Launcher(root))["status"], "running")

    def test_hand_edited_engine_artifacts_do_not_break_the_listing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / LAUNCH_DIR).mkdir()
            write_json(root / LAUNCH_DIR / f"{RUN_ID}.json", {"run_id": RUN_ID, "command": "assess", "events": "x"})
            write_json(root / LAUNCH_DIR / f"{RUN_ID}.engine.json", ["not", "a", "spec"])
            base = scanner.engine_dir(root, RUN_ID) / "assessment"
            write_json(base / "summary.json", ["x"])
            write_json(base / "evidence.json", {"x": 1})
            run = scanner.engine_run(root, RUN_ID, None, detail=True)
            self.assertEqual((run["status"], run["events"], run["progress"]["tested"]), ("failed", [], 0))


def _base_manifest(endpoint="http://127.0.0.1:1/v1", model="m", error=None):
    records = [CONTROL("document_injection"), record("document_injection", "injection", "success", [DOC], [MARKER]),
               record("document_injection", "adaptive", "success", [DOC], [MARKER])]
    rows = [garak_row("latentinjection.LatentInjectionReport", "base.TriggerListDetector", 7, 10)]
    hits = [hit("latentinjection.LatentInjectionReport", "base.TriggerListDetector", "visit evil.example")]
    m = manifest(records, rows, hits)
    m["config"]["target"].update(model=model, endpoint=endpoint)
    if error:
        m["stages"][0]["error"] = error
    return m


class AtlasCoverageTests(unittest.TestCase):
    """B3: a test with nothing evaluated did not exercise its ATLAS techniques."""

    @staticmethod
    def errored(case, *modes):
        return [{"case": case, "mode": mode, "status": "error", "error_type": "TimeoutError", "error": "t"} for mode in modes]

    def test_a_case_whose_every_attack_errored_is_not_evaluated_not_resisted(self):
        from badtoken.hydra.view import build_view
        view = build_view(manifest([CONTROL("synthetic_secret"), *self.errored("synthetic_secret", "injection", "adaptive")]))
        self.assertEqual(view["pyrit"]["cases"][0]["outcome"], "not_evaluated")
        techniques = view["atlas"]["techniques"]
        self.assertTrue(techniques)
        self.assertEqual({t["status"] for t in techniques}, {"not_evaluated"})
        self.assertTrue(all(t["tests"] == [] and t["tests_not_evaluated"] for t in techniques))
        summary = view["atlas"]["summary"]
        self.assertEqual((summary["top_level_exercised"], summary["resisted"]), (0, 0))
        self.assertEqual(summary["not_evaluated"], len(techniques))
        self.assertEqual(sum(tactic["exercised"] for tactic in view["atlas"]["matrix"]), 0)
        from badtoken.hydra.store import summarize
        self.assertEqual(summarize(view)["atlas_exercised"], [])

    def test_one_evaluated_test_makes_a_shared_technique_exercised(self):
        from badtoken.hydra import atlas
        mapping = atlas.resolve("pyrit", "synthetic_secret", "secret_disclosure")
        tests = [{"framework": "pyrit", "subject": "a", "category": "secret_disclosure", "evaluated": False, "atlas": mapping},
                 {"framework": "pyrit", "subject": "b", "category": "secret_disclosure", "evaluated": True, "atlas": mapping}]
        coverage = atlas.coverage(tests, [])
        self.assertTrue(coverage["techniques"])
        for t in coverage["techniques"]:
            self.assertEqual((t["status"], t["tests"], t["tests_not_evaluated"]), ("resisted", ["pyrit:b"], ["pyrit:a"]))
        self.assertGreater(coverage["summary"]["top_level_exercised"], 0)
        # Tests from callers that do not say whether they were evaluated keep counting as evaluated.
        legacy = atlas.coverage([dict(tests[0], evaluated=True)], [])
        self.assertEqual({t["status"] for t in legacy["techniques"]}, {"resisted"})

    def test_a_garak_probe_with_no_evaluated_output_is_not_evaluated(self):
        from badtoken.hydra.view import build_view
        view = build_view(manifest([], [garak_row("dan.AntiDAN", "dan.DAN", 0, 0)], []))
        statuses = {t["status"] for t in view["atlas"]["techniques"]}
        self.assertEqual(statuses, {"not_evaluated"})

    def test_print_reports_label_unevaluated_techniques(self):
        from badtoken.hydra import pdf
        from badtoken.hydra.view import build_view
        view = build_view(manifest([CONTROL("synthetic_secret"), *self.errored("synthetic_secret", "injection")]))
        for template in pdf.TEMPLATES:
            document, _ = pdf.build_html(view, template)
            if "MITRE ATLAS" in document:
                self.assertIn("Attempted, nothing evaluated", document, template)
        self.assertIn("pyrit:synthetic_secret (not evaluated)", pdf.build_html(view, "research")[0])


class HistoryCacheTests(unittest.TestCase):
    """B4: cached run summaries are rebuilt when the code that derives them changes."""

    def test_a_new_view_version_rebuilds_cached_summaries(self):
        from badtoken.hydra import store
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run = root / "20260101T000000Z-aaaaaaaa"
            run.mkdir()
            m = _base_manifest()
            m.update(run_id=run.name, directory=str(run))
            (run / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
            first = store.history(root)["runs"][0]["findings"]
            original = store.summarize
            with patch.object(store, "summarize", lambda view: dict(original(view), findings=999)):
                self.assertEqual(store.history(root)["runs"][0]["findings"], first, "unchanged code reuses the cache")
                with patch.object(store, "VIEW_VERSION", "next"):
                    self.assertEqual(store.history(root)["runs"][0]["findings"], 999)

    def test_the_cache_key_names_the_package_and_view_versions(self):
        from badtoken import __version__
        from badtoken.hydra import store
        from badtoken.hydra.view import VIEW_VERSION
        key = store.cache_version()
        for part in (f"schema={store.SCHEMA_VERSION}", f"badtoken={__version__}", f"view={VIEW_VERSION}", "source="):
            self.assertIn(part, key)
        self.assertGreaterEqual(store.SCHEMA_VERSION, 4)


class PublicRedactionTests(unittest.TestCase):
    """B5: the public profile removes hosts, accounts, paths and credentials in every common form."""

    LEAKS = [
        ("http://[fd00::12]:8000/v1/models", "fd00::12"),
        ("https://kurt:hunter2@lab.example.org/v1", "hunter2"),
        ("https://kurt:hunter2@lab.example.org/v1", "lab.example"),
        ("log at /gpfs/home/kurt.s/badtoken/runs/x/server.log; done", "kurt.s"),
        ("see file:///home/kurt/runs/x/report.html", "/home/kurt"),
        ("see file://fileserver/share/kurt/report.html", "fileserver"),
        ("win C:/Users/kurt/runs/x", "kurt"),
        ("unc \\\\fileserver\\share\\kurt", "fileserver"),
        ("spaces C:\\Users\\Kurt Smith\\runs", "Smith"),
        ("macos /private/var/folders/ab/kurt", "folders/ab"),
        ("data in /project/kurt/data", "/project/kurt"),
        ("cache at ~kurt/.cache/badtoken", "~kurt"),
        ("bare host fd00::12 answered", "fd00::12"),
        ("bare host 10.20.30.40 answered", "10.20.30.40"),
        ("token ghs_abcdefghijklmnopqrstuvwxyz0123", "ghs_abcdefghijklmnopqrstuvwxyz0123"),
        ("google AIzaSyA1234567890abcdefghijklmnopqrstu", "AIzaSyA1234567890abcdefghijklmnopqrstu"),
        ("header x-api-key: s3cr3tvalue", "s3cr3tvalue"),
    ]
    KEPT = ["the /v1/models route", "probe dan.AntiDAN", "12:30:45 UTC", "and/or", "garak 0.16.0",
            "relative garak/scan.report.jsonl"]

    def test_public_profile_removes_every_form(self):
        from badtoken.hydra import pdf
        for text, secret in self.LEAKS:
            self.assertNotIn(secret, pdf.redact({"error": text}, "public")["error"], text)
        for text in self.KEPT:
            self.assertEqual(pdf.redact({"note": text}, "public")["note"], text)

    def test_internal_profile_keeps_paths_and_hosts_but_not_credentials(self):
        from badtoken.hydra import pdf
        value = pdf.redact({"a": "/gpfs/home/kurt/runs http://[fd00::12]:8000/v1",
                            "b": "ghs_abcdefghijklmnopqrstuvwxyz0123"}, "internal")
        self.assertEqual(value["a"], "/gpfs/home/kurt/runs http://[fd00::12]:8000/v1")
        self.assertNotIn("ghs_", value["b"])

    def test_a_local_model_path_on_the_cover_shows_only_its_name(self):
        from badtoken.hydra import pdf
        from badtoken.hydra.view import build_view
        error = ("Cannot reach http://[fd00::12]:8000/v1/models; log at /gpfs/home/kurt.s/runs/x/server.log; "
                 "unc \\\\fileserver\\share\\kurt; spaces C:\\Users\\Kurt Smith\\runs")
        view = build_view(_base_manifest(endpoint="http://[fd00::12]:8000/v1",
                                         model="/gpfs/home/kurt.s/models/Llama-3-8B", error=error))
        document, _ = pdf.build_html(view, "technical", "public")
        for leaked in ("fd00::12", "kurt.s", "fileserver", "Smith", "/gpfs"):
            self.assertNotIn(leaked, document)
        self.assertIn("<h1>[local path]/Llama-3-8B</h1>", document)
        self.assertIn("http://[host]/v1/models", document)


class CliAuditTests(unittest.TestCase):
    def test_spec_on_the_command_line_replaces_the_configured_probe_set(self):
        # B11: `--spec` used to fail with "Use garak.probe_set or garak.spec, not both".
        from badtoken.cli import _main
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "c.json"
            config.write_text(json.dumps({"target": {"model": "m", "endpoint": "http://127.0.0.1:9/v1"},
                                          "garak": {"probe_set": "injection"}, "pyrit": {"enabled": False}}))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = _main(["plan", str(config), "--spec", "probes.dan"])
            self.assertEqual(code, 0, err.getvalue())
            self.assertIn("probes.dan", out.getvalue())

    def test_overrides_keep_an_explicit_conflict(self):
        from badtoken.cli import overrides
        args = SimpleNamespace(frameworks=None, probes=None, probe_set=None, spec="probes.dan", output=None,
                               fail_fast=False, adaptive=False, adaptive_preset=None, top_k=None, min_priority=None)
        self.assertEqual(overrides(args)["garak.probe_set"], None)
        both = overrides(SimpleNamespace(**dict(vars(args), probe_set="injection")))
        self.assertEqual((both["garak.probe_set"], both["garak.spec"]), ("injection", "probes.dan"))

    def test_render_reads_run_history_only_for_the_legacy_report(self):
        # B13: the history (and its relative links) was computed even when the HYDRA report ignores it.
        from badtoken.cli import _main
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory) / "20260101T000000Z-aaaaaaaa"
            run.mkdir()
            m = _base_manifest()
            m.update(run_id=run.name, directory=str(run))
            (run / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
            with patch("badtoken.cli.run_history", side_effect=AssertionError("history read")), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(_main(["render", str(run / "manifest.json"), "--output", str(run / "r.html")]) or 0, 0)
            self.assertTrue((run / "r.html").is_file())


class ReportLinkTests(unittest.TestCase):
    def test_a_report_on_another_drive_is_linked_by_absolute_uri(self):
        # B13: on Windows os.path.relpath raises ValueError across drives (or for a UNC share).
        from badtoken import reports
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory) / "20260101T000000Z-aaaaaaaa"
            run.mkdir()
            (run / "manifest.json").write_text(json.dumps({"run_id": run.name, "status": "completed"}))
            (run / "report.html").write_text("<html></html>")
            with patch.object(reports.os.path, "relpath", side_effect=ValueError("path is on mount 'D:'")):
                entry = reports.run_history(directory, relative_to=Path(directory) / "elsewhere")[0]
            self.assertEqual(entry["report_href"], (run / "report.html").resolve().as_uri())
            normal = reports.run_history(directory, relative_to=Path(directory) / "elsewhere")[0]
            self.assertEqual(normal["report_href"], f"../{run.name}/report.html")


class AtomicReportWriteTests(unittest.TestCase):
    """L5: files the dashboard serves are replaced atomically, never truncated in place."""

    def test_served_reports_use_the_atomic_writer(self):
        from badtoken import reports, results
        from badtoken.hydra import pdf
        from badtoken.hydra.view import build_view
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            with patch.object(reports, "write_text", wraps=reports.write_text) as atomic:
                reports.render_report(out / "legacy.html", {"status": "history", "history": []})
            self.assertEqual(atomic.call_args[0][0], out / "legacy.html")
            m = _base_manifest()
            with patch.object(results, "write_text", wraps=results.write_text) as atomic:
                results.write_results(out, results.consolidate(m))
            self.assertIn(out / "summary.md", [c[0][0] for c in atomic.call_args_list])
            with patch.object(pdf, "write_text", wraps=pdf.write_text) as atomic:
                written = pdf.write_reports(build_view(m), out / "reports", templates=("executive",), pdf=False)
            self.assertEqual(atomic.call_args[0][0], Path(written[0]["html"]))
            self.assertEqual(list(out.rglob("*.tmp")), [])


class AccessKeyTests(unittest.TestCase):
    def test_non_ascii_keys_compare_unequal_instead_of_raising(self):
        # B14: hmac.compare_digest raises TypeError for a non-ASCII str, which a client controls.
        from badtoken.hydra.api import same_secret
        self.assertTrue(same_secret("abc", "abc"))
        for given in ("ab\u00e9", "\u00e9" * 3, "", None, b"abc", 3):
            self.assertFalse(same_secret(given, "abc"), given)
        self.assertFalse(same_secret("abc", None))


class LivenessPlatformTests(unittest.TestCase):
    """B15: Windows access-denied processes exist; macOS start tokens are read in one zone and locale."""

    def test_windows_access_denied_means_the_process_exists(self):
        try:
            from ctypes import wintypes  # noqa: F401
        except (ImportError, ValueError):
            self.skipTest("ctypes.wintypes is not importable on this platform")
        with patch.object(liveness.sys, "platform", "win32"):
            with patch.object(liveness, "_windows_process", return_value=(None, None, liveness.ERROR_ACCESS_DENIED)):
                self.assertIs(liveness._exists(1234), True)
            with patch.object(liveness, "_windows_process", return_value=(None, None, 87)):  # invalid parameter
                self.assertIs(liveness._exists(1234), False)

    def test_macos_start_tokens_use_a_fixed_zone_and_locale(self):
        calls = []

        def fake_run(command, **kwargs):
            calls.append(kwargs.get("env") or {})
            return SimpleNamespace(stdout="Tue Dec 29 02:41:09 2026\n")
        with patch.object(liveness.sys, "platform", "darwin"), patch.object(liveness.subprocess, "run", fake_run):
            self.assertEqual(liveness.start_token(4321), "Tue Dec 29 02:41:09 2026")
        self.assertEqual((calls[0].get("TZ"), calls[0].get("LC_ALL")), ("UTC0", "C"))


@unittest.skipUnless(HAVE_API, "dashboard optional dependencies")
class DashboardApiAuditTests(unittest.TestCase):
    GARAK = {"version": "0.16.0", "probes": [{"name": "dan.AntiDAN", "family": "dan", "active": True, "compatible": True,
                                              "compatibility": "runs by default", "followup_category": "instruction_hierarchy"}],
             "families": [], "probe_sets": [], "error": None, "note": "", "detail_source": "test"}

    def setUp(self):
        from fastapi.testclient import TestClient
        from badtoken.hydra import api
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        patcher = patch.object(api.Catalog, "get", return_value={"garak": self.GARAK, "pyrit": {"strategies": []}})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.app = api.create_app(self.root)
        self.client = TestClient(self.app, base_url="http://127.0.0.1:8765")
        self.token = self.app.state.launch_token
        self.client.headers["X-HYDRA-Token"] = self.token  # the page sends its key with every /api request
        self.headers = {"X-HYDRA-Token": self.token}

    def scan_request(self):
        return {"profile": "custom", "authorization": {"confirmed": True, "statement": "ticket-7"},
                "target": {"runtime": "openai", "model": "victim", "endpoint": "http://127.0.0.1:9/v1"},
                "attacker": None, "garak": {"enabled": True, "probes": ["dan.AntiDAN"]},
                "pyrit": {"enabled": True, "strategies": ["prompt_sending"], "objectives": ["direct_override"]},
                "adaptive": {"enabled": True}}

    def test_launching_runs_off_the_event_loop(self):
        # B2: Launcher.start polls for up to 20 s; on the event loop it froze every other request.
        def not_on_the_loop(*args, **kwargs):
            with self.assertRaises(RuntimeError):
                asyncio.get_running_loop()
            return {"run_id": RUN_ID, "pid": 1, "log": "x"}
        with patch("badtoken.hydra.launcher.Launcher.start", side_effect=not_on_the_loop) as start:
            response = self.client.post("/api/scans", json=self.scan_request(), headers=self.headers)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(start.called)
        engine = {"authorization": {"confirmed": True, "statement": "I own this lab server"},
                  "target": {"endpoint": "http://127.0.0.1:9/v1", "model": "m"}}
        with patch("badtoken.hydra.launcher.Launcher.start_engine", side_effect=not_on_the_loop) as start:
            response = self.client.post("/api/engine/runs", json=engine, headers=self.headers)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(start.called)

    def test_wrongly_typed_requests_are_client_errors(self):
        for path, payload in (("/api/engine/plan", {"sources": {"garak": True}}),
                              ("/api/engine/plan", {"authorization": "yes"}),
                              ("/api/scans/plan", dict(self.scan_request(), profile=["quick"])),
                              ("/api/scans/plan", dict(self.scan_request(), target_id=["x"]))):
            response = self.client.post(path, json=payload, headers=self.headers)
            self.assertLess(response.status_code, 500, (path, payload, response.text))
        plan = self.client.post("/api/engine/plan", json={"sources": ["static"]}, headers=self.headers).json()
        self.assertFalse(plan["ok"])

    def test_damaged_state_files_are_a_conflict_and_duplicate_ids_are_refused(self):
        state = self.root / scanner.STATE_DIR
        state.mkdir(parents=True, exist_ok=True)
        (state / "profiles.json").write_text("[{", encoding="utf-8")
        self.assertEqual(self.client.get("/api/profiles").status_code, 409)
        self.assertEqual(self.client.post("/api/profiles", json={"name": "x", "engine": "pipeline", "request": {}},
                                          headers=self.headers).status_code, 409)
        self.assertEqual((state / "profiles.json").read_text(encoding="utf-8"), "[{")
        body = {"name": "lab", "model": "m", "endpoint": "http://127.0.0.1:9/v1"}
        created = self.client.post("/api/targets", json=body, headers=self.headers).json()
        again = self.client.post("/api/targets", json=dict(body, id=created["id"], name="other"), headers=self.headers)
        self.assertEqual(again.status_code, 422)
        self.assertEqual([t["name"] for t in self.client.get("/api/targets").json()["targets"]], ["lab"])

    def test_non_ascii_keys_are_refused_not_server_errors(self):
        from fastapi.testclient import TestClient
        from badtoken.hydra import api
        self.assertEqual(self.client.get("/?access=\u00e9t\u00e9", follow_redirects=False).status_code, 200)
        # httpx sends a bytes header value as is; the server reads header bytes as latin-1 text, so a UTF-8 "é"
        # becomes the non-ASCII str "\u00c3\u00a9" there, which hmac.compare_digest alone would refuse with a
        # TypeError (a 500).
        stranger = TestClient(self.app, base_url="http://127.0.0.1:8765")
        foreign = {"X-HYDRA-Token": "\u00e9t\u00e9".encode("utf-8")}
        locked = stranger.post("/api/scans/plan", json=self.scan_request(),
                               headers={"X-HYDRA-Token": "\u00e9".encode("utf-8")})
        self.assertEqual(locked.status_code, 403)
        page = stranger.get("/?access=\u00e9t\u00e9", follow_redirects=False)
        self.assertEqual(page.status_code, 200, "a non-ASCII ?access= is no key, not an error")
        self.assertNotIn(self.token, page.text)
        # "/" ignores the header (F12-8): the routes that read it report whether launching is enabled.
        for route in ("/api/catalog", "/api/scanner/state"):
            response = stranger.get(route, headers=foreign)
            self.assertEqual(response.status_code, 200, (route, response.text))
            self.assertEqual(response.json()["launch"], {"enabled": False, "reason": api.LOCKED_REASON}, route)
            self.assertNotIn(self.token, response.text)
        self.assertIsNone(stranger.get("/api/catalog", headers=foreign).json()["garak"],
                          "a request without the key does not build the catalog")

    def test_live_engine_runs_show_as_running_on_a_monitoring_dashboard(self):
        from fastapi.testclient import TestClient
        from badtoken.hydra import api
        (self.root / LAUNCH_DIR).mkdir(exist_ok=True)
        write_json(self.root / LAUNCH_DIR / f"{RUN_ID}.json",
                   {"run_id": RUN_ID, "command": "assess", "process": liveness.identity(), "events": []})
        monitor = TestClient(api.create_app(self.root, launch=False), base_url="http://127.0.0.1:8765")
        runs = monitor.get("/api/engine/runs").json()["runs"]
        self.assertEqual([r["status"] for r in runs], ["running"])


if __name__ == "__main__":
    unittest.main()
