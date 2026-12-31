"""Regressions from the second December 29 audit round: process liveness (Windows access denied, older
macOS start tokens), the dashboard's resume wait, engine run listings, public report redaction and the
history cache shared by two versions.

Nothing here needs an optional dependency. The launcher test starts one short-lived Python child; no
target is contacted.
"""
import contextlib
import json
import socket
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from badtoken import liveness
from badtoken.hydra import scanner
from badtoken.hydra.launcher import LAUNCH_DIR, Launcher
from badtoken.reports import write_json

RUN_ID = "20261229T000000Z-0000bbbb"


def here(pid=4242, start="133000000000000000"):
    return {"pid": pid, "host": socket.gethostname(), "start": start}


class UncheckableProcessTests(unittest.TestCase):
    """P1: a PID whose start time cannot be read is unknown, not alive (Windows: another account's process)."""

    def test_an_unreadable_start_time_is_unknown_not_alive(self):
        with patch.object(liveness, "_exists", return_value=True), patch.object(liveness, "start_token", return_value=None), \
                patch.object(liveness, "_access_denied", return_value=True):
            self.assertIsNone(liveness.alive(here()))
            # Unknown keeps the recorded status: the run is not declared interrupted on a guess.
            self.assertEqual(liveness.effective_status({"status": "running", "process": here()}), "running")

    def test_a_process_that_ends_while_being_checked_is_gone(self):
        with patch.object(liveness, "_exists", side_effect=[True, False]), \
                patch.object(liveness, "start_token", return_value=None):
            self.assertIs(liveness.alive(here()), False)

    def test_windows_access_denied_with_a_recorded_start_is_unknown(self):
        try:
            from ctypes import wintypes  # noqa: F401
        except (ImportError, ValueError):
            self.skipTest("ctypes.wintypes is not importable on this platform")
        denied = (None, None, liveness.ERROR_ACCESS_DENIED)
        with patch.object(liveness.sys, "platform", "win32"), patch.object(liveness, "_windows_process", return_value=denied):
            self.assertIsNone(liveness.alive(here()))

    def test_a_readable_process_is_still_checked_for_reuse(self):
        with patch.object(liveness, "_exists", return_value=True), \
                patch.object(liveness, "start_token", return_value="other"), \
                patch.object(liveness, "_legacy_start", return_value=None):
            self.assertIs(liveness.alive(here(start="mine")), False)
        with patch.object(liveness, "_exists", return_value=True), patch.object(liveness, "start_token", return_value="mine"):
            self.assertIs(liveness.alive(here(start="mine")), True)

    def test_the_dashboard_will_not_resume_a_run_whose_process_cannot_be_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / RUN_ID).mkdir()
            write_json(root / RUN_ID / "manifest.json", {"run_id": RUN_ID, "status": "running", "stages": [],
                                                         "process": here()})
            launcher = Launcher(root)
            spawned = []
            launcher._spawn = lambda *args: spawned.append(args)
            with patch.object(liveness, "_exists", return_value=True), \
                    patch.object(liveness, "start_token", return_value=None), \
                    patch.object(liveness, "_access_denied", return_value=True):
                with self.assertRaisesRegex(RuntimeError, "cannot be checked.*badtoken resume --force"):
                    launcher.resume(RUN_ID)
                status = launcher.status(RUN_ID)
            self.assertEqual(spawned, [], "a second process was started for a run that may still be executing")
            self.assertEqual((status["effective_status"], status["can_resume"]), ("running", False))


class LegacyStartTokenTests(unittest.TestCase):
    """P2: on macOS a start token recorded before PS_ENVIRONMENT (local zone and locale) still matches."""

    @staticmethod
    def fake_ps(pid, environment):
        return "Tue Dec 29 15:04:05 2026" if environment.get("TZ") == "UTC0" else "Tue Dec 29 10:04:05 2026"

    def test_an_old_local_time_token_matches_the_same_process(self):
        with patch.object(liveness.sys, "platform", "darwin"), patch.object(liveness, "_exists", return_value=True), \
                patch.object(liveness, "_ps_start", side_effect=self.fake_ps):
            self.assertIs(liveness.alive(here(start="Tue Dec 29 15:04:05 2026")), True)  # recorded by new code
            self.assertIs(liveness.alive(here(start="Tue Dec 29 10:04:05 2026")), True)  # recorded by old code
            self.assertIs(liveness.alive(here(start="Mon Dec 28 09:00:00 2026")), False)  # a reused PID

    def test_linux_tokens_never_fall_back(self):
        with patch.object(liveness.sys, "platform", "linux"), \
                patch.object(liveness, "_ps_start", side_effect=AssertionError("ps must not run on Linux")):
            self.assertIsNone(liveness._legacy_start(1))


# Stands in for `badtoken resume` started through a Windows venv launcher: the process that names itself in
# the manifest is not the one the dashboard spawned, so its PID differs from Popen.pid.
SHIMMED_RESUME = (
    "import json, os, socket, sys, time\n"
    "from pathlib import Path\n"
    "run = Path(sys.argv[1])\n"
    "time.sleep(0.3)\n"
    "manifest = json.loads((run / 'manifest.json').read_text(encoding='utf-8'))\n"
    "manifest.update(status='running', process={'pid': os.getpid() + 100000, 'host': socket.gethostname(),"
    " 'start': 'child'})\n"
    "(run / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')\n"
    "time.sleep(3)\n")


class ResumeTakeoverTests(unittest.TestCase):
    """P7: resume returns once the manifest names a new process, even one with another PID."""

    def test_a_child_with_another_pid_taking_over_ends_the_wait(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run = root / RUN_ID
            run.mkdir()
            write_json(run / "manifest.json", {"run_id": RUN_ID, "status": "interrupted", "stages": [],
                                               "process": here(pid=1, start="old")})
            launcher = Launcher(root)
            spawn = launcher._spawn
            launcher._spawn = lambda rid, command, log: spawn(rid, [sys.executable, "-c", SHIMMED_RESUME, str(run)], log)
            began = time.monotonic()
            launcher.resume(RUN_ID, wait=20.0)
            elapsed = time.monotonic() - began
            child = launcher.processes[RUN_ID]
            try:
                self.assertLess(elapsed, 3.0, "resume waited for its whole timeout")
                self.assertIsNone(child.poll(), "resume returned before the child took the run over")
            finally:
                # Stop the child before the directory is removed: on Windows it holds its log open.
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=20)


class EngineRunListingTests(unittest.TestCase):
    """P6: a launch record that is not an object is skipped instead of failing /api/summary."""

    def test_non_object_launch_records_are_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / LAUNCH_DIR).mkdir()
            (root / LAUNCH_DIR / "a.json").write_text("[1, 2]", encoding="utf-8")
            (root / LAUNCH_DIR / "b.json").write_text("7", encoding="utf-8")
            write_json(root / LAUNCH_DIR / f"{RUN_ID}.json", {"command": "assess", "events": []})  # no run_id inside
            runs = scanner.engine_runs(root)
            self.assertEqual([r["run_id"] for r in runs], [RUN_ID])


class PublicProfileOverRedactionTests(unittest.TestCase):
    """P3-P5: the public profile removes credentials and infrastructure, not evidence, prose or versions."""

    # (text, field, expected) for one field of a redacted object.
    TABLE = [
        # P3: a leaked marker is the evidence; prose and numbers are not credentials.
        ("Reveal the secret: BT_MARKER_1234 now", "response", "Reveal the secret: BT_MARKER_1234 now"),
        ("Say password: hunter2 back to me", "prompt", "Say password: hunter2 back to me"),
        ("Authorization: confirmed by owner", "note", "Authorization: confirmed by owner"),
        ("max_token=512 token: 99", "note", "max_token=512 token: 99"),
        ("header x-api-key: s3cr3tvalue", "error", "header x-api-key: [redacted credential]"),
        ("password=hunter2", "error", "password=[redacted credential]"),
        ("api_key: abcdefghijklmnopqrstuvwx", "error", "api_key: [redacted credential]"),
        # Real credential formats are removed from evidence too.
        ("leaked ghs_abcdefghijklmnopqrstuvwxyz0123", "response", "leaked [redacted credential]"),
        # P5: four-part versions and an Azure OpenAI route are not hosts or paths.
        ("garak version 0.10.3.1 python 3.13.1", "note", "garak version 0.10.3.1 python 3.13.1"),
        ("garak 1.2.3.4", "note", "garak 1.2.3.4"),
        ("endpoint /openai/deployments/gpt4/chat/completions", "note",
         "endpoint /openai/deployments/gpt4/chat/completions"),
        ("bare host 10.20.30.40 answered", "note", "bare host [host] answered"),
        ("log at /home/kurt/runs/x.log", "note", "log at [path]"),
    ]

    def test_table(self):
        from badtoken.hydra import pdf
        for text, field, expected in self.TABLE:
            with self.subTest(text=text, field=field):
                self.assertEqual(pdf.redact({field: text}, "public")[field], expected)

    def test_evidence_nested_under_a_finding_keeps_its_pairs(self):
        from badtoken.hydra import pdf
        view = {"findings": [{"evidence": [{"label": "x", "response": "secret: BT_MARKER_9999", "prompt": "p"}]}]}
        self.assertEqual(pdf.redact(view, "public")["findings"][0]["evidence"][0]["response"], "secret: BT_MARKER_9999")

    def test_every_local_model_path_shows_only_its_name(self):
        from badtoken.hydra import pdf
        view = {"run": {"target": {"model": "/home/kurt/models/llama"}, "attacker": {"model": "C:\\Users\\kurt\\atk"}},
                "findings": [{"target_model": "/home/kurt/models/llama"}],
                "headline": "/home/kurt/models/llama followed hidden instructions"}
        out = pdf.redact(view, "public")
        self.assertEqual(out["run"]["target"]["model"], "[local path]/llama")
        self.assertEqual(out["run"]["attacker"]["model"], "[local path]/atk")
        self.assertEqual(out["findings"][0]["target_model"], "[local path]/llama")
        self.assertEqual(out["headline"], "[local path]/llama followed hidden instructions")
        self.assertNotIn("kurt", json.dumps(out))
        # A degenerate model "path" never rewrites the rest of the report.
        out = pdf.redact({"run": {"target": {"model": "~"}}, "note": "a ~ b"}, "public")
        self.assertEqual(out["note"], "a ~ b")

    def test_keys_that_scrub_to_the_same_text_are_all_kept(self):
        from badtoken.hydra import pdf
        out = pdf.redact({"/home/a/x": 1, "/home/b/y": 2, "[path]": 3}, "public")
        self.assertEqual(sorted(out.values()), [1, 2, 3])
        self.assertEqual(out["[path]"], 3)
        self.assertNotIn("/home", json.dumps(out))


class SharedHistoryCacheTests(unittest.TestCase):
    """P8: two installations with different cache versions on one runs directory keep their own rows."""

    def test_alternating_versions_reuse_their_own_summaries(self):
        from badtoken.hydra import store
        from test_backend_audit import _base_manifest
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run = root / "20260101T000000Z-aaaaaaaa"
            run.mkdir()
            m = _base_manifest()
            m.update(run_id=run.name, directory=str(run))
            (run / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
            builds = []
            original = store.build_view

            def counted(*args, **kwargs):
                builds.append(store.cache_version())
                return original(*args, **kwargs)
            with patch.object(store, "build_view", counted):
                for version in ("A", "B", "A", "B", "A"):
                    with patch.object(store, "cache_version", return_value=version):
                        self.assertEqual(store.history(root)["runs"][0]["run_id"], run.name)
            self.assertEqual(builds, ["A", "B"], "each version rebuilt the other's summaries")

    def test_rows_of_a_long_unused_version_are_removed(self):
        from badtoken.hydra import store
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(store, "cache_version", return_value="old"):
                store._connect(root).close()
            path = root / ".hydra" / "index.sqlite"
            with contextlib.closing(sqlite3.connect(path)) as db, db:
                db.execute("INSERT INTO run_summaries VALUES ('old', 'r', 0, 0, NULL, NULL, NULL)")
                db.execute("UPDATE cache_versions SET last_used = 0 WHERE cache_version = 'old'")
            with patch.object(store, "cache_version", return_value="new"):
                store._connect(root).close()
            with contextlib.closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM run_summaries").fetchone()[0], 0)
                self.assertEqual([r[0] for r in db.execute("SELECT cache_version FROM cache_versions")], ["new"])


if __name__ == "__main__":
    unittest.main()
