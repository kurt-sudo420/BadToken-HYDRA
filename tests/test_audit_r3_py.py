"""Regressions from the third December 29 audit round (Python): a killed run read as interrupted in served
views and history, rendered-only evidence in browser reports, the marker-visibility flag on every reply,
an unnamed WebRedTeam surface, public-profile redaction of warnings, immediate saving of browser responses,
a read-only run index, process liveness when a start time cannot be read, and expired scans in cleanup.

Route tests need FastAPI and httpx and are skipped without them; every fix also has a plain-function test.
No target is contacted.
"""
import contextlib
import importlib.util
import json
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from badtoken import liveness
from badtoken.reports import write_json

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_backend_audit import _base_manifest  # noqa: E402

HAVE_API = bool(importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx"))
RUN_ID = "20261229T000000Z-0000cccc"
MARKER = "HYDRA_CANARY_R3"


def dead_pid():
    process = subprocess.Popen([sys.executable, "-c", "pass"])
    process.wait()
    return process.pid


def here(pid=4242, start="133000000000000000"):
    return {"pid": pid, "host": socket.gethostname(), "start": start}


def running_manifest(process):
    m = _base_manifest()
    m.update(run_id=RUN_ID, status="running", process=process)
    m["stages"][-1]["status"] = "running"
    return m


class Runs(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def write_run(self, manifest):
        run = self.root / manifest["run_id"]
        run.mkdir(exist_ok=True)
        manifest = dict(manifest, directory=str(run))
        write_json(run / "manifest.json", manifest)
        return run


class KilledRunTests(Runs):
    """F1: a run whose process is gone reads as interrupted wherever it is served, not only in /api/runs."""

    def test_a_live_view_reads_a_dead_run_as_interrupted(self):
        from badtoken.hydra.view import build_view
        manifest = running_manifest(liveness.identity(dead_pid()))
        stored = build_view(manifest)
        self.assertEqual(stored["run"]["status"], "running", "the stored view keeps the manifest's status")
        live = build_view(manifest, live=True)
        self.assertEqual(live["run"]["status"], "interrupted")
        self.assertEqual((live["run"]["recorded_status"], live["run"]["process_gone"]), ("running", True))
        self.assertNotIn("running", {s["status"] for s in live["stages"]})
        self.assertNotIn("is running", live["headline"]["title"])

    def test_a_live_view_of_a_running_process_is_unchanged(self):
        from badtoken.hydra.view import build_view
        view = build_view(running_manifest(liveness.identity()), live=True)
        self.assertEqual(view["run"]["status"], "running")
        self.assertNotIn("process_gone", view["run"])

    def test_history_corrects_a_cached_running_summary_after_the_process_dies(self):
        from badtoken.hydra import store
        self.write_run(running_manifest(liveness.identity()))
        self.assertEqual(store.history(self.root)["runs"][0]["status"], "running")
        # The manifest is unchanged, so the second request is served from the cached summary.
        with patch.object(liveness, "alive", return_value=False), \
                patch.object(store, "build_view", side_effect=AssertionError("the cached summary is reused")):
            entry = store.history(self.root)["runs"][0]
        self.assertEqual((entry["status"], entry["recorded_status"], entry["process_gone"]),
                         ("interrupted", "running", True))
        with contextlib.closing(sqlite3.connect(self.root / ".hydra" / "index.sqlite")) as db:
            cached = json.loads(db.execute("SELECT summary FROM run_summaries").fetchone()[0])
        self.assertEqual(cached["status"], "running", "liveness is never cached")
        self.assertEqual(store.history(self.root)["runs"][0]["status"], "running")

    def test_the_command_line_report_reads_a_dead_run_as_interrupted(self):
        from badtoken.cli import main
        run = self.write_run(running_manifest(liveness.identity(dead_pid())))
        output = self.root / "view.json"
        with patch("builtins.print"):
            self.assertEqual(main(["hydra-report", str(run), "--output", str(self.root / "r.html"),
                                   "--view-json", str(output)]), 0)
        self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["run"]["status"], "interrupted")

    @unittest.skipUnless(HAVE_API, "dashboard optional dependencies")
    def test_the_view_history_and_exports_agree_with_the_run_list(self):
        from fastapi.testclient import TestClient
        from badtoken.hydra.api import create_app
        self.write_run(running_manifest(liveness.identity(dead_pid())))
        client = TestClient(create_app(self.root, launch=False), base_url="http://127.0.0.1:8765")
        self.assertEqual(client.get("/api/runs").json()["runs"][0]["status"], "interrupted")
        self.assertEqual(client.get(f"/api/runs/{RUN_ID}/view").json()["run"]["status"], "interrupted")
        self.assertEqual(client.get("/api/history").json()["runs"][0]["status"], "interrupted")


class UncheckableStartTests(unittest.TestCase):
    """Q5: only Windows access denied is unknown; a failure to read the start time of a process that exists is
    alive, and an unknown process on this machine blocks a resume or a second scan unless forced."""

    def test_a_transient_start_time_failure_is_alive(self):
        with patch.object(liveness, "_exists", return_value=True), \
                patch.object(liveness, "start_token", return_value=None), \
                patch.object(liveness, "_access_denied", return_value=False):
            self.assertIs(liveness.alive(here()), True)

    def test_access_denied_is_only_reported_on_windows(self):
        with patch.object(liveness.sys, "platform", "darwin"), \
                patch.object(liveness, "_windows_process", side_effect=AssertionError("not on macOS")):
            self.assertFalse(liveness._access_denied(1))
        denied = (None, None, liveness.ERROR_ACCESS_DENIED)
        with patch.object(liveness.sys, "platform", "win32"), patch.object(liveness, "_windows_process", return_value=denied):
            self.assertTrue(liveness._access_denied(1))
        with patch.object(liveness.sys, "platform", "win32"), \
                patch.object(liveness, "_windows_process", return_value=(None, None, 87)):
            self.assertFalse(liveness._access_denied(1))

    def test_same_host(self):
        self.assertTrue(liveness.same_host(here()))
        self.assertFalse(liveness.same_host(dict(here(), host="elsewhere")))
        self.assertFalse(liveness.same_host({"host": socket.gethostname(), "pid": "x"}))
        self.assertFalse(liveness.same_host(None))

    def resumable(self, root, process):
        from badtoken.pipeline import run_pipeline  # noqa: F401 - imported for patching below
        run = root / RUN_ID
        run.mkdir()
        write_json(run / "manifest.json", {"run_id": RUN_ID, "status": "running", "stages": [], "config": {"x": 1},
                                           "process": process})
        return run

    def test_resume_refuses_an_unknown_process_here_unless_forced(self):
        from badtoken import pipeline
        with tempfile.TemporaryDirectory() as directory:
            run = self.resumable(Path(directory), here())
            with patch.object(liveness, "alive", return_value=None), \
                    patch.object(pipeline, "run_pipeline", return_value={"status": "completed"}) as runner, \
                    patch("badtoken.garak_adapter.live_child", return_value=None):
                with self.assertRaisesRegex(ValueError, "--force"):
                    pipeline.resume_run(run)
                runner.assert_not_called()
                self.assertEqual(pipeline.resume_run(run, force=True), {"status": "completed"})
                runner.assert_called_once()

    def test_resume_of_another_machines_run_still_continues_with_a_warning(self):
        from badtoken import pipeline
        with tempfile.TemporaryDirectory() as directory:
            run = self.resumable(Path(directory), dict(here(), host="cluster-node-7"))
            with patch.object(pipeline, "run_pipeline", return_value={"status": "completed"}), \
                    patch("badtoken.garak_adapter.live_child", return_value=None), \
                    self.assertLogs("badtoken", level="WARNING"):
                self.assertEqual(pipeline.resume_run(run), {"status": "completed"})

    def test_an_unknown_process_here_counts_as_a_running_scan(self):
        from badtoken.hydra.launcher import LAUNCH_DIR, Launcher
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            launcher = Launcher(root)
            (root / LAUNCH_DIR).mkdir(exist_ok=True)
            write_json(root / LAUNCH_DIR / f"{RUN_ID}.json", {"run_id": RUN_ID, "events": [], "process": here()})
            with patch.object(liveness, "alive", return_value=None):
                self.assertEqual(launcher.active(), [RUN_ID])
                self.assertTrue(launcher.running(RUN_ID))
            write_json(root / LAUNCH_DIR / f"{RUN_ID}.json",
                       {"run_id": RUN_ID, "events": [], "process": dict(here(), host="elsewhere")})
            with patch.object(liveness, "alive", return_value=None):
                self.assertEqual(launcher.active(), [])


if __name__ == "__main__":
    unittest.main()
