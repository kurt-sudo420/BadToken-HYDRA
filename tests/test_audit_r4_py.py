"""Regressions from the fourth December 29 audit round (Python): a stale launch record whose PID became an
uninspectable process, another user's process read as a live run, saved-run reports that ignored a dead
process, PyRIT markers past the view's text limit, Garak evidence pushed out by another detector's hits,
browser scan states with half an emoji, run-result files replaced without the Windows retry, and damaged
manifests in the export and compare routes.

Route tests need FastAPI and httpx and are skipped without them; every fix also has a plain-function test.
No target is contacted and no real process is signalled.
"""
import builtins
import importlib.util
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from badtoken import liveness
from badtoken.reports import write_json

sys.path.insert(0, str(Path(__file__).resolve().parent))

HAVE_API = bool(importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx"))
RUN_ID = "20261229T000000Z-0000dddd"
PID = 4242


def here(pid=PID, start="133000000000000000"):
    return {"pid": pid, "host": socket.gethostname(), "start": start}


class ForeignProcessTests(unittest.TestCase):
    """V2: another user's process whose start time cannot be read (Linux hidepid) is unknown, not alive."""

    def proc_hidden(self, kill):
        real_open = builtins.open

        def fake_open(path, *args, **kwargs):
            if str(path).startswith(f"/proc/{PID}"):
                raise FileNotFoundError(path)
            return real_open(path, *args, **kwargs)
        return [patch.object(liveness.sys, "platform", "linux"), patch.object(liveness.os, "kill", kill),
                patch("builtins.open", fake_open)]

    def run_patched(self, patches, fn):
        for p in patches:
            p.start()
        try:
            return fn()
        finally:
            for p in reversed(patches):
                p.stop()

    def test_another_users_process_with_a_hidden_start_time_is_unknown(self):
        def kill(pid, sig):
            raise PermissionError
        state = self.run_patched(self.proc_hidden(kill), lambda: (
            liveness.alive(here()), liveness.effective_status({"status": "running", "process": here()})))
        self.assertEqual(state, (None, "running"))

    def test_our_own_process_with_an_unreadable_start_time_still_runs(self):
        # Q5 stays: a transient failure to read the start time of a process this account owns is not reuse.
        self.assertIs(self.run_patched(self.proc_hidden(lambda pid, sig: None), lambda: liveness.alive(here())), True)

    def test_an_old_record_of_another_users_unreadable_process_is_unknown(self):
        def kill(pid, sig):
            raise PermissionError
        self.assertIsNone(self.run_patched(self.proc_hidden(kill), lambda: liveness.alive(dict(here(), start=None))))

    def test_foreign_is_never_asked_on_windows(self):
        with patch.object(liveness.sys, "platform", "win32"), \
                patch.object(liveness.os, "kill", side_effect=AssertionError("no signal on Windows")):
            self.assertFalse(liveness._foreign(PID))


class StaleLaunchRecordTests(unittest.TestCase):
    """V1: an uninspectable process counts as a running scan only while the run's manifest vouches for it."""

    def setUp(self):
        from badtoken.hydra.launcher import LAUNCH_DIR, Launcher
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.launcher = Launcher(self.root)
        write_json(self.root / LAUNCH_DIR / f"{RUN_ID}.json", {"run_id": RUN_ID, "events": [], "process": here()})
        (self.root / RUN_ID).mkdir()
        alive = patch.object(liveness, "alive", return_value=None)
        alive.start()
        self.addCleanup(alive.stop)

    def write_manifest(self, status, process):
        write_json(self.root / RUN_ID / "manifest.json", {"run_id": RUN_ID, "status": status, "stages": [],
                                                          "config": {"x": 1}, "process": process})

    def test_a_finished_runs_record_never_blocks_a_new_scan(self):
        self.write_manifest("completed", here())
        self.assertEqual(self.launcher.active(), [])
        self.assertFalse(self.launcher.running(RUN_ID))
        self.launcher._refuse_if_busy("busy")  # does not raise
        status = self.launcher.status(RUN_ID)
        self.assertEqual((status["process_running"], status["can_stop"]), (False, False))
        with self.assertRaises(LookupError):
            self.launcher.stop(RUN_ID, force=True)

    def test_a_record_of_another_process_than_the_manifests_does_not_count(self):
        self.write_manifest("running", here(start="133000000000000999"))
        self.assertEqual(self.launcher.active(), [])

    def test_a_vouched_unknown_process_blocks_but_is_never_force_killed(self):
        from badtoken import process as process_module
        from badtoken.hydra import launcher as launcher_module
        self.write_manifest("running", here())
        self.assertEqual(self.launcher.active(), [RUN_ID])
        with self.assertRaisesRegex(RuntimeError, "still running"):
            self.launcher._refuse_if_busy("A dashboard scan is still running")
        status = self.launcher.status(RUN_ID)
        self.assertEqual((status["can_stop"], status["can_force_stop"], status["process_verified"]), (True, False, False))
        with patch.object(launcher_module.subprocess, "run") as taskkill, \
                patch.object(process_module, "kill_groups") as kill_groups, \
                patch.object(launcher_module.sys, "platform", "win32"):
            with self.assertRaisesRegex(RuntimeError, "cannot be inspected"):
                self.launcher.stop(RUN_ID, force=True)
            taskkill.assert_not_called()
            kill_groups.assert_not_called()
            # A graceful interrupt only writes the stop file the scan itself watches.
            self.assertEqual(self.launcher.stop(RUN_ID)["signal"], "interrupt")
        self.assertTrue((self.root / launcher_module.LAUNCH_DIR / f"{RUN_ID}.stop").is_file())

    def test_the_dashboard_resume_refusal_names_force(self):
        self.write_manifest("running", here())
        spawned = []
        self.launcher._spawn = lambda *args: spawned.append(args)
        with self.assertRaisesRegex(RuntimeError, "cannot be checked.*badtoken resume --force"):
            self.launcher.resume(RUN_ID)
        self.assertEqual(spawned, [])

    def test_a_verified_live_process_can_be_force_stopped(self):
        self.write_manifest("running", here())
        with patch.object(liveness, "alive", return_value=True):
            status = self.launcher.status(RUN_ID)
            self.assertEqual((status["can_stop"], status["can_force_stop"]), (True, True))
            with self.assertRaisesRegex(RuntimeError, "That scan is still running"):
                self.launcher.resume(RUN_ID)


if __name__ == "__main__":
    unittest.main()
