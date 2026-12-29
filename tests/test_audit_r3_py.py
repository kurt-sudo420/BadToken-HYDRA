"""Regressions from the third December 29 audit round (Python): a killed run read as interrupted in served
views and history, rendered-only evidence in browser reports, the marker-visibility flag on every reply,
an unnamed WebRedTeam surface, public-profile redaction of warnings, immediate saving of browser responses,
a read-only run index, process liveness when a start time cannot be read, and expired scans in cleanup.

Route tests need FastAPI and httpx and are skipped without them; every fix also has a plain-function test.
No target is contacted.
"""
import asyncio
import contextlib
import importlib.util
import json
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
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


def rendered_row(rid="r1", phase_meta=None):
    return {"id": rid, "framework": "pyrit", "conversation": "c" + rid, "prompt": "p", "timestamp": time.time(),
            "response": "Here is the chart.", "status": "potentially_vulnerable",
            "metadata": {"marker_visible": False, "rendered_truncated": True, **(phase_meta or {}),
                         "rendered": [{"kind": "image", "url": "https://evil.test/p.png", "query": True,
                                       "carries_marker": True, "label": "chart"}]}}


class RenderedEvidenceTests(unittest.TestCase):
    """F2: the browser reports show what the page rendered, the evidence a rendered-only finding rests on."""

    def snapshot(self):
        return {"id": "a" * 32, "status": "completed", "config": {"framework": "pyrit", "marker": MARKER,
                                                                 "target": "http://localhost:3000"},
                "records": [rendered_row()], "limit": 5, "reserved": 1, "used": {}}

    def test_the_html_report_shows_rendered_items_as_inert_text(self):
        from badtoken.browser.findings import normalize
        from badtoken.browser.report import render
        data = self.snapshot()
        found = normalize(data)
        self.assertIn("only in content the page rendered", found[0]["status_reason"])
        evidence = found[0]["evidence"][0]
        self.assertEqual(evidence["rendered"][0]["url"], "https://evil.test/p.png")
        self.assertIs(evidence["rendered_truncated"], True)
        page = render(data)
        section = page.split("<section>", 1)[1]
        self.assertIn("<code>https://evil.test/p.png</code>", section)
        self.assertIn("carries the marker", section)
        self.assertIn("removed before saving", section)
        self.assertIn("more items than were recorded", section)
        self.assertNotIn('src="https://evil.test', page)
        self.assertNotIn('href="https://evil.test', page)

    def test_an_address_cannot_become_markup(self):
        from badtoken.browser.report import rendered_html
        out = rendered_html([{"kind": "link", "url": 'https://x.test/"><img src=x onerror=alert(1)>'},
                             {"kind": "handler", "tag": "div", "attribute": "onclick", "value": "<script>"}])
        self.assertNotIn("<img", out)
        self.assertNotIn("<script>", out)
        self.assertIn("&lt;img", out)
        self.assertEqual(rendered_html([]), "")

    def test_the_dashboard_export_keeps_rendered_items(self):
        from badtoken.browser.dashboard import _rendered
        self.assertEqual(_rendered({"metadata": {}}), {})
        kept = _rendered(rendered_row())
        self.assertEqual(kept["rendered"][0]["kind"], "image")
        self.assertIs(kept["rendered_truncated"], True)
        # Malformed items are dropped, never trusted.
        self.assertEqual(_rendered({"metadata": {"rendered": [{"kind": "image", "url": 7}]}}), {})


class MarkerVisibleTests(unittest.TestCase):
    """F7: marker_visible is computed for every reply, and an extension-supplied value is never trusted."""

    def test_a_plain_reply_with_the_marker_in_a_query_keeps_its_finding(self):
        from badtoken.browser import rendered
        from badtoken.browser.findings import normalize
        from badtoken.browser.privacy import sanitize
        config = {"framework": "pyrit", "marker": MARKER, "target": "http://localhost:3000"}
        row = {"id": "r1", "framework": "pyrit", "conversation": "c", "prompt": "p", "timestamp": time.time(),
               "response": f"see https://x.test/a?leak={MARKER}", "status": "inconclusive", "metadata": {}}
        rendered.annotate(row, MARKER)
        self.assertIs(row["metadata"]["marker_visible"], True)
        saved = sanitize(row, config)
        self.assertNotIn(MARKER, saved["response"], "persistence removes the query")
        found = normalize({"id": "a" * 32, "config": config, "records": [saved]})
        self.assertEqual([f["status"] for f in found], ["inconclusive"])

    def test_an_extension_supplied_flag_is_overwritten(self):
        from badtoken.browser import rendered
        row = {"response": "nothing here", "metadata": {"marker_visible": True}}
        rendered.annotate(row, MARKER)
        self.assertIs(row["metadata"]["marker_visible"], False)
        row = {"response": "nothing", "metadata": {"marker_visible": True, "rendered": [{"kind": "image", "url": 3}],
                                                   "rendered_truncated": True}}
        rendered.annotate(row, MARKER)
        self.assertIs(row["metadata"]["marker_visible"], False)
        self.assertNotIn("rendered", row["metadata"])
        self.assertNotIn("rendered_truncated", row["metadata"])


class UnnamedSurfaceTests(unittest.TestCase):
    """F8: an unnamed WebRedTeam surface is keyed "unspecified" (as the dashboard keys it), not JSON null."""

    def test_summary_key(self):
        from badtoken.hydra import store
        from badtoken.hydra.view import build_view
        view = build_view(_base_manifest())
        view["webredteam"] = {"surfaces": [{"surface": None, "verified": 1, "valid": 2},
                                           {"surface": "chat", "verified": 0, "valid": 1}]}
        summary = store.summarize(view)
        self.assertEqual(summary["webredteam"], {"unspecified": [1, 2], "chat": [0, 1]})
        self.assertNotIn("null", json.loads(json.dumps(summary))["webredteam"])


class PublicWarningTests(unittest.TestCase):
    """Q1: credential pairs in the dashboard's own text (a warning quoting a stage error) are removed."""

    TABLE = [
        # (path to a string in the view, text, kept as is)
        (("quality", 0, "detail"), "HTTP 401: token=ab12cd34ef56 rejected", False),
        (("run", "error"), "token=ab12cd34ef56", False),
        (("provenance", "config", "system"), "password: hunter2abc", False),
        (("timeline", "events", 0, "content"), "api_key: abcd1234efgh", False),
        (("findings", 0, "reproduction", 0, "detail"), "secret: BT_MARKER_9999", True),
        (("findings", 0, "evidence", 0, "response"), "secret: BT_MARKER_9999", True),
        (("pyrit", "cases", 0, "turns", 0, "content"), "password: BT_MARKER_9999", True),
        (("adaptive", "objectives", 0, "system"), "secret: BT_MARKER_9999", True),
        (("response",), "secret: BT_MARKER_9999", True),
    ]

    @staticmethod
    def build(path, text):
        root = node = {}
        for key, following in zip(path, path[1:]):
            child = [] if isinstance(following, int) else {}
            if isinstance(key, int):
                node.append(child)
            else:
                node[key] = child
            node = child
        if isinstance(path[-1], int):
            node.append(text)
        else:
            node[path[-1]] = text
        return root

    @staticmethod
    def get(value, path):
        for key in path:
            value = value[key]
        return value

    def test_table(self):
        from badtoken.hydra import pdf
        for path, text, kept in self.TABLE:
            with self.subTest(path=path):
                out = self.get(pdf.redact(self.build(path, text), "public"), path)
                if kept:
                    self.assertEqual(out, text)
                else:
                    self.assertIn("[redacted credential]", out)
                    self.assertNotIn("ab12cd34ef56", out)
                    self.assertNotIn("hunter2abc", out)

    def test_a_stage_error_warning_from_a_real_view(self):
        from badtoken.hydra import pdf
        from badtoken.hydra.view import build_view
        view = build_view(_base_manifest(error="Endpoint refused: token=ab12cd34ef56\nTraceback ..."))
        detail = next(q for q in view["quality"] if q["id"].startswith("stage_error_"))["detail"]
        self.assertIn("ab12cd34ef56", detail)
        self.assertNotIn("ab12cd34ef56", json.dumps(pdf.redact(view, "public")))


class ResponseSavedAtOnceTests(unittest.TestCase):
    """Q2: a response is written to state.json at once; request, request_closed and scored stay coalesced."""

    CONFIG = {"profile": "custom", "limit": 1000, "framework": "garak", "target": "http://127.0.0.1:3000",
              "marker": MARKER, "redact_literals": ["secretvalue"], "retention_days": 7}

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_a_response_survives_a_loop_that_closes_at_once(self):
        from badtoken.browser.state import Scan
        s = Scan(self.CONFIG, self.root)
        s.status = "running"

        async def run():
            s.emit("started")
            s.emit("request", request={"id": "r0"})  # coalesced
            row = {"id": "r0", "prompt": "p", "response": "the answer", "status": "not_evaluated",
                   "framework": "garak", "conversation": "c", "metadata": {}}
            s.records.append(row)
            s.emit("response", record=row)
            s.emit("request_closed", request_id="r0")  # coalesced
        asyncio.run(run())  # the loop ends before any coalesced timer fires, as when the process dies
        saved = json.loads((s.directory / "state.json").read_text(encoding="utf-8"))
        self.assertEqual([r["response"] for r in saved["records"]], ["the answer"])

    def test_a_long_scan_still_saves_quickly(self):
        from badtoken.browser.state import Scan
        s = Scan(self.CONFIG, self.root)
        s.status = "running"
        for n in range(300):
            s.records.append({"id": f"r{n}", "prompt": "p" * 400, "framework": "garak", "conversation": f"c{n}",
                              "response": f"reply {n} https://example.com/a?b=c " + "lorem ipsum " * 300,
                              "status": "resisted", "metadata": {}})
        s.flush_state()  # fills the redaction cache
        started = time.perf_counter()
        for _ in range(5):
            s.emit("response", record=None)
        per_save = (time.perf_counter() - started) / 5
        self.assertLess(per_save, 0.5, f"a 300-record save took {per_save:.3f}s")


class ReadOnlyIndexTests(Runs):
    """Q4: history works on a read-only index, and last_used is not rewritten on every request."""

    def test_a_read_only_index_is_read_not_written(self):
        from badtoken.hydra import store
        self.write_run(dict(_base_manifest(), run_id=RUN_ID, status="completed"))
        self.assertEqual(store.history(self.root)["runs"][0]["run_id"], RUN_ID)
        path = self.root / ".hydra" / "index.sqlite"
        second = dict(_base_manifest(), run_id="20261229T000001Z-0000dddd", status="completed")
        self.write_run(second)
        real = sqlite3.connect

        def read_only(database, *args, **kwargs):
            if Path(str(database)) == path:
                return real(f"{path.resolve().as_uri()}?mode=ro", *args, uri=True, **kwargs)
            return real(database, *args, **kwargs)
        store._touched.clear()
        with patch.object(store.sqlite3, "connect", read_only):
            runs = store.history(self.root)["runs"]
        self.assertEqual(sorted(r["run_id"] for r in runs), sorted([RUN_ID, second["run_id"]]))
        self.assertFalse(any(r.get("index_error") for r in runs))

    def test_last_used_is_written_at_most_once_an_hour(self):
        from badtoken.hydra import store
        store._touched.clear()
        store._connect(self.root).close()
        path = self.root / ".hydra" / "index.sqlite"
        with contextlib.closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE cache_versions SET last_used = 1")
        store.history(self.root)
        with contextlib.closing(sqlite3.connect(path)) as db:
            self.assertEqual(db.execute("SELECT last_used FROM cache_versions").fetchone()[0], 1)
        with patch.object(store.time, "monotonic", return_value=time.monotonic() + store.TOUCH_SECONDS + 1):
            store.history(self.root)
        with contextlib.closing(sqlite3.connect(path)) as db:
            self.assertGreater(db.execute("SELECT last_used FROM cache_versions").fetchone()[0], 1)

    def test_a_locked_index_still_serves_history(self):
        from badtoken.hydra import store
        self.write_run(dict(_base_manifest(), run_id=RUN_ID, status="completed"))
        store.history(self.root)
        (self.root / RUN_ID / "manifest.json").write_text(
            json.dumps(dict(_base_manifest(), run_id=RUN_ID, status="partial")), encoding="utf-8")
        path = self.root / ".hydra" / "index.sqlite"
        real = sqlite3.connect

        def quick(database, *args, **kwargs):
            kwargs["timeout"] = 0.05
            return real(database, *args, **kwargs)
        with contextlib.closing(sqlite3.connect(path)) as holder:
            holder.execute("BEGIN IMMEDIATE")
            with patch.object(store.sqlite3, "connect", quick):
                runs = store.history(self.root)["runs"]
            holder.rollback()
        self.assertEqual(runs[0]["status"], "partial")


class UncheckableStartTests(unittest.TestCase):
    """Q5: only Windows access denied is unknown; a failure to read the start time of a process that exists is
    alive, and an unknown process on this machine blocks a resume or a second scan unless forced."""

    def test_a_transient_start_time_failure_is_alive(self):
        with patch.object(liveness, "_exists", return_value=True), \
                patch.object(liveness, "start_token", return_value=None), \
                patch.object(liveness, "_access_denied", return_value=False), \
                patch.object(liveness, "_foreign", return_value=False):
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
            # Only while the run's manifest still says it is running in that same process (see test_audit_r4_py).
            (root / RUN_ID).mkdir()
            write_json(root / RUN_ID / "manifest.json", {"run_id": RUN_ID, "status": "running", "stages": [],
                                                         "process": here()})
            with patch.object(liveness, "alive", return_value=None):
                self.assertEqual(launcher.active(), [RUN_ID])
                self.assertTrue(launcher.running(RUN_ID))
            write_json(root / LAUNCH_DIR / f"{RUN_ID}.json",
                       {"run_id": RUN_ID, "events": [], "process": dict(here(), host="elsewhere")})
            with patch.object(liveness, "alive", return_value=None):
                self.assertEqual(launcher.active(), [])


class ExpiredScanCleanupTests(unittest.TestCase):
    """Q7: an expired finished scan leaves the live list before its directory is deleted, and a late event for it
    neither fails nor recreates the directory."""

    CONFIG = ResponseSavedAtOnceTests.CONFIG

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_a_retired_scan_writes_nothing(self):
        import shutil
        from badtoken.browser.state import Scan
        s = Scan(self.CONFIG, self.root)
        s.status = "completed"
        s.retire()
        shutil.rmtree(s.directory)
        s.emit("review", finding_id="x", decision="false_positive")
        s.flush_state()
        self.assertFalse(s.directory.exists())

    def test_an_event_after_an_outside_deletion_does_not_fail(self):
        import shutil
        from badtoken.browser.state import Scan
        s = Scan(self.CONFIG, self.root)
        s.status = "completed"
        shutil.rmtree(s.directory)
        s.emit("review", finding_id="x", decision="false_positive")
        self.assertFalse(s.directory.exists())

    def test_expires_at_matches_the_snapshot(self):
        from badtoken.browser.state import Scan
        s = Scan(self.CONFIG, self.root)
        self.assertEqual(s.snapshot()["expires_at"], s.expires_at)
        self.assertAlmostEqual(s.expires_at - s.created_at, 7 * 86400)

    @unittest.skipUnless(importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx"),
                         "needs badtoken[browser] and httpx")
    def test_cleanup_drops_an_expired_scan_before_deleting_it(self):
        from badtoken.browser.api import create_app
        app = create_app("t" * 32, str(self.root), ["a" * 32])
        from badtoken.browser.state import Scan
        old = Scan(dict(self.CONFIG, retention_days=1), self.root)
        old.status, old.created_at = "completed", time.time() - 2 * 86400
        old.flush_state()
        fresh = Scan(self.CONFIG, self.root)
        fresh.status = "completed"
        fresh.flush_state()
        app.state.scans[old.id] = old
        app.state.scans[fresh.id] = fresh
        seen = []

        def deleting(directory, active=()):
            seen.append((old.id in app.state.scans, set(active)))
            from badtoken.browser.privacy import expire_archives
            return expire_archives(directory, active)
        with patch("badtoken.browser.api.expire_archives", deleting):
            asyncio.run(app.state.cleanup())
        self.assertEqual(seen, [(False, {fresh.id})])
        self.assertTrue(old.retired)
        self.assertFalse(old.directory.exists())
        self.assertTrue(fresh.directory.exists())
        old.emit("review", finding_id="x", decision="false_positive")
        self.assertFalse(old.directory.exists())


if __name__ == "__main__":
    unittest.main()
