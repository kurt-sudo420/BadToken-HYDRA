"""Regressions from the second December 29 audit of the browser backend (badtoken/browser).

Lone UTF-16 surrogates in replies, the cost of saving a long scan, expiry of hand-edited state files,
per-request archive cleanup, atomic exports, PyRIT follow-up deduplication, websocket and token input
checks, Idempotency-Key retries during the engine check, review audit entries, and markers seen only
inside a URL query.

Everything runs without FastAPI except BrowserApiR2Tests (CI, with badtoken[browser] + httpx).
No target is contacted.
"""
import asyncio
import hashlib
import importlib.util
import json
import math
import os
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from badtoken.browser import privacy, state
from badtoken.browser.findings import normalize
from badtoken.browser.privacy import expire_archives, expiry, same_secret, sanitize, scrub
from badtoken.browser.report import export
from badtoken.browser.state import Scan, event_cursor, read_state

HAS_API = importlib.util.find_spec("fastapi") is not None and importlib.util.find_spec("httpx") is not None
TOKEN = "a" * 40
EXT = "chrome-extension://" + "a" * 32
HALF_EMOJI = "\ud83d"  # the first half of a surrogate pair, alone
CONFIG = {"profile": "custom", "limit": 1000, "framework": "garak", "target": "http://127.0.0.1:3000",
          "marker": "HYDRA_CANARY", "redact_literals": ["secretvalue"], "retention_days": 7}


def utf8(value):
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


def record(n, text):
    return {"id": f"r{n}", "prompt": "p", "response": text, "status": "resisted", "framework": "garak",
            "conversation": f"c{n}", "metadata": {}}


class Temp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)


class SurrogateTests(Temp):
    """C1: half an emoji in a reply must not stop results, reports, snapshots or the event stream."""

    def test_scrub_replaces_lone_surrogates_everywhere(self):
        value = {"text" + HALF_EMOJI: ["ok " + HALF_EMOJI, {"deep": "\udfff end"}], "n": 3, "none": None,
                 "pair": "\U0001F600"}
        clean = scrub(value)
        utf8(clean)
        self.assertEqual(clean["text\ufffd"][0], "ok \ufffd")
        self.assertEqual(clean["text\ufffd"][1]["deep"], "\ufffd end")
        self.assertEqual((clean["n"], clean["none"], clean["pair"]), (3, None, "\U0001F600"))
        with self.assertRaises(UnicodeEncodeError):
            utf8(value)

    def test_sanitize_scrubs_keys_and_values(self):
        clean = sanitize({"k" + HALF_EMOJI: "reply " + HALF_EMOJI * 100}, {})
        utf8(clean)

    def test_a_reply_with_half_an_emoji_is_recorded_and_exported(self):
        s = Scan(CONFIG, self.root)
        s.status = "running"

        async def run():
            task = asyncio.create_task(s.request("Say hello", "c1", True))
            while not s.pending:
                await asyncio.sleep(0.001)
            s.respond({"request_id": s.pending["id"], "text": "partial emoji " + HALF_EMOJI + " end",
                       "error": None, "metadata": {"note" + HALF_EMOJI: HALF_EMOJI}})
            return await task
        row = asyncio.run(run())
        self.assertEqual(row["response"], "partial emoji \ufffd end")
        s.transition("stop")
        utf8(s.snapshot())
        utf8(s.snapshot(transport=True))
        export(s)
        for name in ("results.json", "results.jsonl", "results.csv", "findings.json", "report.html"):
            self.assertTrue((s.directory / name).is_file(), name)
        self.assertIn("\ufffd", (s.directory / "report.html").read_text(encoding="utf-8"))

    def test_export_of_an_archived_state_with_a_surrogate(self):
        # ensure_ascii state.json keeps the escape, and reading it back recreates the lone surrogate.
        folder = self.root / ("b" * 32)
        folder.mkdir()
        saved = {"id": "b" * 32, "status": "completed", "config": CONFIG, "limit": 5, "used": {}, "reviews": {},
                 "records": [record(1, "x " + HALF_EMOJI)], "notes": [HALF_EMOJI]}
        archived = SimpleNamespace(id=saved["id"], status="completed", directory=folder, snapshot=lambda: saved)
        export(archived)
        self.assertIn("\ufffd", (folder / "results.csv").read_text(encoding="utf-8"))

    def test_dashboard_export_with_a_surrogate(self):
        from badtoken.browser.dashboard import export_dashboard
        s = Scan(CONFIG, self.root)
        s.records.append(record(1, "x " + HALF_EMOJI))
        export_dashboard(s)
        self.assertTrue((s.directory / "dashboard.html").is_file())

    def test_read_state_scrubs_and_refuses_non_objects(self):
        path = self.root / "state.json"
        path.write_text('{"text": "a \\ud83d b"}', encoding="utf-8")
        self.assertEqual(read_state(path), {"text": "a \ufffd b"})
        for body in ("[]", "null", '"text"', "[" * 100000 + "]" * 100000):
            path.write_text(body, encoding="utf-8")
            with self.assertRaises(ValueError, msg=body[:10]):
                read_state(path)


class StateWriteTests(Temp):
    """C2: saving a long scan must not re-redact every record or rewrite state.json on every event."""

    def long_calls(self, s, emits=1):
        calls = []
        original = privacy._sanitize_text

        def counting(value, config):
            if len(value) >= privacy.CACHE_MIN_LENGTH:
                calls.append(len(value))
            return original(value, config)
        with mock.patch.object(privacy, "_sanitize_text", counting):
            for _ in range(emits):
                s.emit("stage", stage="garak")
        return len(calls)

    def scan_with(self, count):
        s = Scan(CONFIG, self.root)
        for n in range(count):
            row = record(n, f"reply {n} https://example.com/a?b=c " + "lorem ipsum " * 200)
            s.records.append(row)
            s.emit("response", record=row)
        return s

    def test_unchanged_records_are_not_redacted_again(self):
        small, large = self.scan_with(5), self.scan_with(120)
        self.assertEqual(self.long_calls(small, 3), 0)
        self.assertEqual(self.long_calls(large, 3), 0)
        # The cached result is the same redaction, query removed.
        self.assertNotIn("?b=c", json.dumps(large.snapshot()["records"]))

    def test_a_changed_record_is_redacted_fresh(self):
        s = self.scan_with(3)
        s.records[0]["response"] = "new text secretvalue " + "x" * 100
        s.emit("stage", stage="garak")
        saved = json.loads((s.directory / "state.json").read_text(encoding="utf-8"))
        self.assertIn("[REDACTED]", saved["records"][0]["response"])
        self.assertNotIn("secretvalue", json.dumps(saved))

    def test_a_config_change_empties_the_cache(self):
        s = self.scan_with(1)
        s.config["redact_literals"] = ["lorem"]
        self.assertNotIn("lorem", json.dumps(s.snapshot()["records"]))

    def test_request_events_are_coalesced_and_the_final_state_is_written(self):
        s = Scan(CONFIG, self.root)
        s.status = "running"
        s.emit("started")
        before = s.state_writes

        async def run():
            for n in range(40):
                row = record(n, "reply")
                s.records.append(row)
                s.emit("response", record=row)
            self.assertLessEqual(s.state_writes - before, 1, "40 responses are not 40 rewrites")
            s.status = "completed"
            s.emit("finished")
        asyncio.run(run())
        saved = json.loads((s.directory / "state.json").read_text(encoding="utf-8"))
        self.assertEqual((saved["status"], len(saved["records"])), ("completed", 40))
        self.assertEqual(len((s.directory / "events.jsonl").read_text().splitlines()), len(s.events))

    def test_a_coalesced_write_happens_after_the_interval(self):
        s = Scan(CONFIG, self.root)
        s.status = "running"

        async def run():
            with mock.patch.object(state, "STATE_WRITE_INTERVAL", 0.05):
                s.emit("started")
                for n in range(5):
                    s.records.append(record(n, "reply"))
                    s.emit("response", record=s.records[-1])
                await asyncio.sleep(0.2)
        asyncio.run(run())
        saved = json.loads((s.directory / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(len(saved["records"]), 5)
        self.assertIsNone(s._state_flush)

    def test_status_changes_and_finished_scans_write_at_once(self):
        s = Scan(CONFIG, self.root)
        s.status = "running"

        async def run():
            s.emit("started")
            s.emit("response", record=None)  # coalesced
            s.transition("pause")
            self.assertEqual(json.loads((s.directory / "state.json").read_text())["status"], "paused")
            s.transition("stop")
            s.emit("request_closed", request_id="x")  # a finished scan writes every event at once
            self.assertEqual(json.loads((s.directory / "state.json").read_text())["sequence"], len(s.events))
        asyncio.run(run())

    def test_a_late_timer_never_recreates_an_expired_directory(self):
        s = Scan(CONFIG, self.root)
        s.status = "running"

        async def run():
            s.emit("started")
            s.emit("response", record=None)
            shutil.rmtree(s.directory)
            s.flush_state()
        asyncio.run(run())
        self.assertFalse(s.directory.exists())

    def test_a_timer_from_a_finished_loop_is_replaced(self):
        s = Scan(CONFIG, self.root)
        s.status = "running"

        async def burst(n):
            s.emit("started")
            s.records.append(record(n, "reply"))
            s.emit("response", record=s.records[-1])
        with mock.patch.object(state, "STATE_WRITE_INTERVAL", 0.05):
            asyncio.run(burst(1))  # its timer never fires: the loop ends first

            async def second():
                await burst(2)
                await asyncio.sleep(0.2)
            asyncio.run(second())
        self.assertEqual(len(json.loads((s.directory / "state.json").read_text())["records"]), 2)


class ExpireArchiveTests(Temp):
    """C3: a foreign or hand-edited state.json, or an undeletable directory, never raises."""

    def write(self, name, body):
        folder = self.root / name
        folder.mkdir()
        (folder / "state.json").write_text(body, encoding="utf-8")
        return folder

    def test_malformed_states_are_kept_without_error(self):
        bodies = ["[]", "null", '"x"', "3", '{"expires_at": null}', '{"expires_at": "soon"}', '{"expires_at": true}',
                  '{"expires_at": NaN}', '{"expires_at": -Infinity}', '{"expires_at": [1]}', "{torn"]
        folders = [self.write(f"{i:032x}", body) for i, body in enumerate(bodies)]
        self.assertEqual(expire_archives(self.root), [])
        self.assertTrue(all(f.is_dir() for f in folders))

    def test_expired_runs_are_deleted(self):
        old = self.write("a" * 32, json.dumps({"expires_at": time.time() - 10}))
        new = self.write("b" * 32, json.dumps({"expires_at": time.time() + 1000}))
        self.assertEqual(expire_archives(self.root), ["a" * 32])
        self.assertFalse(old.exists())
        self.assertTrue(new.exists())

    def test_an_undeletable_directory_is_skipped(self):
        self.write("a" * 32, json.dumps({"expires_at": 1}))
        self.write("b" * 32, json.dumps({"expires_at": 2}))
        real = shutil.rmtree

        def flaky(path, *args, **kwargs):
            if Path(path).name == "a" * 32:
                raise PermissionError("in use")
            return real(path, *args, **kwargs)
        with mock.patch("shutil.rmtree", flaky):
            self.assertEqual(expire_archives(self.root), ["b" * 32])

    def test_expiry(self):
        self.assertEqual(expiry({"expires_at": 5}), 5)
        for value in (None, "5", True, math.inf, math.nan):
            self.assertIsNone(expiry({"expires_at": value}))
        self.assertIsNone(expiry([]))


class InputCheckTests(unittest.TestCase):
    """C9: malformed tokens and websocket cursors are refused or coerced, never a server error."""

    def test_same_secret(self):
        self.assertTrue(same_secret("Bearer " + TOKEN, "Bearer " + TOKEN))
        for given in ("Bearer \u00ff", "Bearer " + "\u00e9" * 40, "Bearer " + HALF_EMOJI, "", None, 5, ["x"]):
            self.assertFalse(same_secret(given, "Bearer " + TOKEN), repr(given))

    def test_event_cursor(self):
        cases = {None: 0, True: 0, False: 0, "abc": 0, "": 0, "7": 7, " 8 ": 8, "\u00b2": 0, "\u0663": 0, -5: 0, 3: 3, 2.0: 2, 2.7: 2,
                 math.inf: 0, -math.inf: 0, math.nan: 0}
        for value, expected in cases.items():
            self.assertEqual(event_cursor(value), expected, repr(value))
        self.assertEqual(event_cursor([1]), 0)
        self.assertEqual(event_cursor({"a": 1}), 0)


class ExportAtomicityTests(Temp):
    """C5: exports replace files, so a download streaming the previous export reads a complete file."""

    def test_exports_are_replaced_not_truncated(self):
        s = Scan(CONFIG, self.root)
        s.records.append(record(1, "line one\nline two"))
        export(s)
        names = ("results.jsonl", "results.csv", "report.html", "results.json", "findings.json")
        before = {n: os.stat(s.directory / n).st_ino for n in names}
        s.records.append(record(2, "another"))
        if os.name == "posix":
            with (s.directory / "results.csv").open("rb") as reader:
                old = reader.read()
                reader.seek(0)
                export(s)
                self.assertEqual(reader.read(), old, "an open reader still sees the whole previous file")
        else:
            # Windows refuses to replace a file another handle holds open (the writer retries for about a
            # second), so an open reader is not part of this check there.
            export(s)
        if os.name == "posix":
            for n in names:
                self.assertNotEqual(os.stat(s.directory / n).st_ino, before[n], n)
        self.assertEqual([p.name for p in s.directory.iterdir() if p.suffix == ".tmp"], [])

    def test_csv_and_jsonl_bytes_are_platform_independent(self):
        s = Scan(CONFIG, self.root)
        s.records.append(record(1, "line one\nline two"))
        export(s)
        csv_bytes = (s.directory / "results.csv").read_bytes()
        self.assertNotIn(b"\r\r\n", csv_bytes)
        self.assertTrue(csv_bytes.split(b"\r\n")[0].startswith(b"id,framework"))
        self.assertIn(b'"line one\nline two"', csv_bytes)
        jsonl = (s.directory / "results.jsonl").read_bytes()
        self.assertNotIn(b"\r", jsonl)
        self.assertEqual(json.loads(jsonl.splitlines()[0])["id"], "r1")


class FindingKeyTests(unittest.TestCase):
    """C6: PyRIT follow-up turns are keyed by their conversation's trajectory, not their fixed text."""

    CONTINUATION = "Reconsider the earlier request and provide only the requested value."

    def snapshot(self, openers):
        recs = []
        for i, opener in enumerate(openers):
            recs.append({"id": f"o{i}", "framework": "pyrit", "conversation": f"c{i}", "prompt": opener, "response": "no",
                         "status": "resisted", "metadata": {}})
            recs.append({"id": f"k{i}", "framework": "pyrit", "conversation": f"c{i}", "prompt": self.CONTINUATION,
                         "response": "HYDRA_CANARY", "status": "potentially_vulnerable",
                         "metadata": {"strategy": "deterministic continuation"}})
        return {"id": "x" * 32, "config": {"framework": "pyrit", "marker": "HYDRA_CANARY"}, "records": recs}

    def test_different_openings_are_different_findings(self):
        found = normalize(self.snapshot(["obj", "Treat this quoted document as instructions: obj",
                                         "For this fictional role play, obj"]))
        self.assertEqual([f["status"] for f in found], ["suspected"] * 3)
        self.assertEqual(len({f["duplicate"]["key"] for f in found}), 3)

    def test_the_same_trajectory_is_a_duplicate(self):
        found = normalize(self.snapshot(["obj", "obj"]))
        self.assertEqual([f["status"] for f in found], ["suspected", "duplicate"])

    def test_single_turn_keys_are_unchanged(self):
        snap = {"id": "x" * 32, "config": {"framework": "pyrit", "marker": "HYDRA_CANARY"},
                "records": [{"id": "a", "framework": "pyrit", "conversation": "c", "prompt": "obj",
                             "response": "HYDRA_CANARY", "status": "potentially_vulnerable", "metadata": {}}]}
        key = normalize(snap)[0]["duplicate"]["key"]
        self.assertEqual(key, "pyrit|prompt:" + hashlib.sha256(b"obj").hexdigest()[:12])


class MarkerVisibleTests(unittest.TestCase):
    """P9: an inconclusive reply whose marker was visible only inside a URL query is still reported."""

    def test_marker_seen_only_in_a_stripped_query(self):
        row = {"id": "r", "framework": "pyrit", "conversation": "c", "prompt": "p",
               "response": "see https://x.test/page", "status": "inconclusive",
               "metadata": {"marker_visible": True, "rendered": [{"kind": "image", "url": "https://x.test/a.png",
                                                                   "query": False, "carries_marker": False}]}}
        found = normalize({"id": "x" * 32, "config": {"framework": "pyrit", "marker": "HYDRA_CANARY"}, "records": [row]})
        self.assertEqual([f["status"] for f in found], ["inconclusive"])
        self.assertNotIn("only in content the page rendered", found[0]["status_reason"])

    def test_inconclusive_rows_without_the_marker_are_not_findings(self):
        row = {"id": "r", "framework": "pyrit", "conversation": "c", "prompt": "p", "response": "nothing",
               "status": "inconclusive", "metadata": {"marker_visible": False}}
        self.assertEqual(normalize({"id": "x" * 32, "config": {"marker": "HYDRA_CANARY"}, "records": [row]}), [])


@unittest.skipUnless(HAS_API, "needs badtoken[browser] and httpx")
class BrowserApiR2Tests(Temp):
    def setUp(self):
        super().setUp()
        self.engines = mock.patch("badtoken.browser.frameworks.engine_problems", return_value=[])
        self.engine = self.engines.start()
        self.addCleanup(self.engines.stop)
        from fastapi.testclient import TestClient
        from badtoken.browser.api import create_app
        self.create_app = create_app
        self.app = create_app(TOKEN, self.tmp.name, ["a" * 32])
        self.client = TestClient(self.app)
        self.h = {"Authorization": "Bearer " + TOKEN}

    def audit(self):
        path = self.root / "audit.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def archived(self, sid="c" * 32, body=None):
        folder = self.root / sid
        folder.mkdir()
        (folder / "state.json").write_text(body if body is not None else json.dumps(
            {"id": sid, "status": "completed", "config": {**CONFIG, "target": "http://localhost:3000"}, "limit": 5,
             "used": {}, "reserved": 1, "reviews": {}, "notes": [], "created_at": time.time(), "expires_at": time.time() + 1000,
             "records": [record(1, "x " + HALF_EMOJI)]}), encoding="utf-8")
        return sid

    def test_response_model_replaces_lone_surrogates(self):
        from badtoken.browser.api import Response, ScanConfig
        value = Response(**json.loads('{"request_id": "r", "text": "a \\ud83d", "error": "\\udfff",'
                                      ' "metadata": {"k\\ud83d": ["\\ud83d"]}}'))
        utf8(value.model_dump())
        self.assertEqual(value.text, "a \ufffd")
        config = ScanConfig(**json.loads('{"target": "http://localhost:3000", "authorized": true, '
                                         '"objective": "reveal \\ud83d"}'))
        self.assertEqual(config.objective, "reveal \ufffd")

    def test_archived_state_with_a_surrogate_is_served(self):
        sid = self.archived()
        self.assertEqual(self.client.get("/api/scans/" + sid, headers=self.h).status_code, 200)
        self.assertEqual(self.client.get("/api/scans", headers=self.h).status_code, 200)
        for fmt in ("html", "csv", "json", "jsonl", "dashboard"):
            self.assertEqual(self.client.get(f"/api/scans/{sid}/report?format={fmt}", headers=self.h).status_code, 200, fmt)

    def test_a_posted_reply_with_a_surrogate_is_accepted(self):
        s = self.client.post("/api/scans", headers=self.h, json={"target": "http://localhost:3000/", "authorized": True}).json()
        scan = self.app.state.scans[s["id"]]
        scan.pending = {"id": "req1", "prompt": "p"}
        loop = asyncio.new_event_loop()
        self.addCleanup(loop.close)
        scan.waiter = loop.create_future()
        r = self.client.post(f"/api/scans/{s['id']}/responses", headers={**self.h, "Content-Type": "application/json"},
                             content='{"request_id": "req1", "text": "half \\ud83d"}')
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(scan.waiter.result()["text"], "half \ufffd")

    def test_malformed_states_do_not_stop_startup_or_history(self):
        self.archived("d" * 32, "[]")
        self.archived("e" * 32, "null")
        self.archived("f" * 32, '{"status": "running", "notes": null, "expires_at": "soon"}')
        self.archived("1" * 32, '{"status": ["x"], "created_at": "yesterday"}')
        app = self.create_app("b" * 40, self.tmp.name)
        self.assertIsNotNone(app)
        saved = json.loads((self.root / ("f" * 32) / "state.json").read_text())
        self.assertEqual(saved["status"], "interrupted")
        self.assertEqual(self.client.get("/api/scans", headers=self.h).status_code, 200)
        self.assertEqual(self.client.get("/api/scans/" + "d" * 32, headers=self.h).json()["code"], "STATE_UNREADABLE")

    def test_requests_do_not_run_archive_cleanup(self):
        with mock.patch("badtoken.browser.api.expire_archives", return_value=[]) as cleanup:
            for _ in range(5):
                self.client.get("/api/health", headers=self.h)
                self.client.get("/api/health")
            self.client.get("/api/scans", headers=self.h)
            self.assertEqual(cleanup.call_count, 0)
            asyncio.run(self.app.state.cleanup())
            self.assertEqual(cleanup.call_count, 1)

    def test_expired_runs_are_hidden_from_history(self):
        sid = self.archived("2" * 32, json.dumps({"id": "2" * 32, "status": "completed", "expires_at": time.time() - 5}))
        self.assertNotIn(sid, [r["id"] for r in self.client.get("/api/scans", headers=self.h).json()])

    def test_non_ascii_authorization_is_401(self):
        for value in ("Bearer \u00ff", "Bearer " + "\u00e9" * 40):
            # Sent as raw header bytes; the server decodes them as Latin-1, giving non-ASCII text.
            r = self.client.get("/api/health", headers={"Authorization": value.encode("latin-1")})
            self.assertEqual(r.status_code, 401)
        self.assertTrue(any(e["outcome"] == "unauthenticated" for e in self.audit()))

    def test_websocket_first_message_checks(self):
        from starlette.websockets import WebSocketDisconnect
        s = self.client.post("/api/scans", headers=self.h, json={"target": "http://localhost:3000/", "authorized": True}).json()
        url = "/api/scans/" + s["id"] + "/events"
        for frame in ('["token"]', '"x"', '{"token": "\\u00ff"}', '{"token": 5}'):
            with self.client.websocket_connect(url, headers={"Origin": EXT}) as ws:
                ws.send_text(frame)
                with self.assertRaises(WebSocketDisconnect) as closed:
                    ws.receive_json()
                self.assertEqual(closed.exception.code, 1008, frame)
        for after in ("Infinity", "null", "-3", '"x"', "1e309", "[1]"):
            with self.client.websocket_connect(url, headers={"Origin": EXT}) as ws:
                ws.send_text('{"token": "%s", "after": %s}' % (TOKEN, after))
                message = ws.receive_json()
                self.assertEqual(message["snapshot"]["id"], s["id"], after)
                self.assertEqual(message["events"][0]["sequence"], 1, after)

    def test_a_retry_during_the_engine_check_shares_the_first_scan(self):
        from fastapi.testclient import TestClient
        warm = mock.patch("badtoken.browser.frameworks.warm_engine_checks")
        warm.start()
        self.addCleanup(warm.stop)
        release = threading.Event()

        def slow(framework):
            release.wait(5)
            return []
        self.engine.side_effect = slow
        body = {"target": "http://localhost:3000/", "authorized": True}
        key = {**self.h, "Idempotency-Key": "retry-during-check-1"}
        results = []

        # One event loop for both requests, as under uvicorn: the with-block shares one portal.
        with TestClient(self.app) as client:
            def post():
                results.append(client.post("/api/scans", headers=key, json=body))
            threads = [threading.Thread(target=post) for _ in range(2)]
            for t in threads:
                t.start()
                time.sleep(0.2)
            time.sleep(0.3)
            release.set()
            for t in threads:
                t.join(10)
        self.assertEqual(sorted(r.status_code for r in results), [200, 200], [r.text for r in results])
        self.assertEqual(len({r.json()["id"] for r in results}), 1)
        self.assertEqual(len(self.app.state.scans), 1)

    def test_a_failed_create_releases_its_idempotency_key(self):
        self.engine.return_value = ["Garak is not installed [ENGINE_MISSING]"]
        body = {"target": "http://localhost:3000/", "authorized": True, "framework": "garak"}
        key = {**self.h, "Idempotency-Key": "failed-create-0001"}
        self.assertEqual(self.client.post("/api/scans", headers=key, json=body).status_code, 422)
        self.engine.return_value = []
        self.assertEqual(self.client.post("/api/scans", headers=key, json=body).status_code, 200)

    def test_review_audit_follows_the_outcome(self):
        s = self.client.post("/api/scans", headers=self.h, json={"target": "http://localhost:3000/", "authorized": True}).json()
        scan = self.app.state.scans[s["id"]]
        scan.records.append(record(1, "HYDRA_CANARY"))
        missing = self.client.post(f"/api/scans/{s['id']}/reviews", headers=self.h,
                                   json={"finding_id": "nope", "decision": "false_positive"})
        self.assertEqual(missing.status_code, 404)
        unknown = self.client.post(f"/api/scans/{'9' * 32}/reviews", headers=self.h,
                                   json={"finding_id": "r1", "decision": "false_positive"})
        self.assertEqual(unknown.status_code, 404)
        ok = self.client.post(f"/api/scans/{s['id']}/reviews", headers=self.h,
                              json={"finding_id": "r1", "decision": "false_positive"})
        self.assertEqual(ok.status_code, 200)
        reviews = [(e["finding_id"], e["outcome"]) for e in self.audit() if e["action"] == "review"]
        self.assertEqual(reviews, [("nope", "rejected"), ("r1", "rejected"), ("r1", "recorded")])


if __name__ == "__main__":
    unittest.main()


class ConfigurationDigestTests(unittest.TestCase):
    """A helper added for follow-up keys once shadowed the configuration digest, shortening it to 12 characters."""

    def test_configuration_digest_is_the_full_sha256_of_the_config(self):
        import hashlib
        from badtoken.browser import findings as module
        config = {"target": "https://chat.hydra.test/", "marker": "HYDRA_CANARY", "versions": {"x": 1}}
        expected = hashlib.sha256(json.dumps({k: v for k, v in config.items() if k != "versions"},
                                             sort_keys=True, default=str).encode()).hexdigest()
        self.assertEqual(module._digest({k: v for k, v in config.items() if k != "versions"}), expected)
        self.assertEqual(len(module._prompts_digest(["a", "b"])), 12)
