"""Regression tests for scan lifecycle defects found in the December 2026 stabilization audit.

Every test runs on Linux and Windows (and macOS) with local processes only; none adds a platform skip.
"""
import _thread
import json
import os
import subprocess
import signal
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from unittest.mock import Mock

from badtoken import liveness
from badtoken.hydra import events
from badtoken.hydra.api import _manifest_done, list_runs
from badtoken.hydra.launcher import LAUNCH_DIR, Launcher
from badtoken.pipeline import process_alive
from badtoken.process import _group_options, kill_tree, run_logged
from badtoken.reports import write_json

ROOT = str(Path(__file__).resolve().parents[1])
SLEEPER = [sys.executable, "-c", "import time; time.sleep(60)"]


def gone(pid, wait=10.0):
    """True once pid no longer runs (an exited zombie counts as gone)."""
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        if liveness._exists(pid) is False:
            return True
        time.sleep(0.1)
    return False


def dead_pid():
    process = subprocess.Popen([sys.executable, "-c", "pass"])
    process.wait()
    return process.pid


class LivenessTests(unittest.TestCase):
    def test_this_process_is_alive_and_an_exited_one_is_not(self):
        self.assertIs(liveness.alive(liveness.identity()), True)
        self.assertIs(liveness.alive(liveness.identity(dead_pid())), False)
        self.assertIs(process_alive(liveness.identity()), True, "the pipeline uses the same check")

    def test_a_reused_pid_is_not_the_recorded_process(self):
        recorded = dict(liveness.identity(), start="a-different-start-time")
        self.assertIs(liveness.alive(recorded), False)

    def test_another_host_or_a_missing_pid_cannot_be_checked(self):
        self.assertIsNone(liveness.alive(dict(liveness.identity(), host="another-machine")))
        self.assertIsNone(liveness.alive({"host": liveness.identity()["host"]}))
        self.assertIsNone(liveness.alive(None))

    def test_a_running_manifest_with_a_dead_process_reads_as_interrupted(self):
        manifest = {"status": "running", "process": liveness.identity(dead_pid())}
        self.assertEqual(liveness.effective_status(manifest), "interrupted")
        self.assertEqual(liveness.effective_status(dict(manifest, process=liveness.identity())), "running")


class ProcessTreeTests(unittest.TestCase):
    def test_kill_tree_reaches_a_worker_in_its_own_session(self):
        """Garak and model servers start their workers in new sessions; a force stop must reach them."""
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / "worker.pid"
            script = textwrap.dedent(f"""
                import sys
                sys.path.insert(0, {ROOT!r})
                from badtoken.process import run_logged
                run_logged({SLEEPER!r}, {str(Path(directory) / "worker.log")!r}, timeout=120,
                           on_start=lambda pid: open({str(pid_file)!r}, "w").write(str(pid)))
            """)
            scan = subprocess.Popen([sys.executable, "-c", script], **_group_options())
            deadline = time.monotonic() + 20
            while not pid_file.exists() or not pid_file.read_text():
                self.assertLess(time.monotonic(), deadline, "the stand-in scan did not start its worker")
                time.sleep(0.05)
            worker = int(pid_file.read_text())
            kill_tree(scan)
            self.assertTrue(gone(worker), "the worker survived the forced stop")

    def test_a_wait_without_progress_can_be_interrupted(self):
        """The prepare stage waits without a progress callback; a stop request must still land promptly."""
        # interrupt_main runs whatever SIGINT handler is installed; an earlier test or an imported library
        # may have replaced Python's default one, which made this test wait out the child on Windows.
        previous = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, previous)
        with tempfile.TemporaryDirectory() as directory:
            started = []
            timer = threading.Timer(1.0, _thread.interrupt_main)
            timer.start()
            clock = time.monotonic()
            try:
                with self.assertRaises(KeyboardInterrupt):
                    run_logged(SLEEPER, Path(directory) / "log.txt", timeout=120, on_start=started.append)
            finally:
                timer.cancel()
            self.assertLess(time.monotonic() - clock, 15, f"SIGINT handler before the test: {previous!r}")
            self.assertTrue(gone(started[0]), "the child is killed when the wait is interrupted")


    def test_a_running_command_is_never_waited_for_with_popen_wait(self):
        """After an interrupt, Popen.wait on Windows with Python 3.10 can wait until the child ends (process._wait)."""
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
                subprocess.Popen, "wait", side_effect=AssertionError("an interrupt could get lost")):
            log = Path(directory) / "log.txt"
            self.assertEqual(run_logged([sys.executable, "-c", "raise SystemExit(3)"], log, timeout=60), 3)
            seen = []
            command = [sys.executable, "-c", "import time; time.sleep(.6)"]
            self.assertEqual(run_logged(command, log, timeout=60, progress=seen.append, interval=.1), 0)
            self.assertGreaterEqual(len(seen), 2)


class LauncherLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.children = []

    def tearDown(self):
        for child in self.children:
            if child.poll() is None:
                kill_tree(child)
        self.directory.cleanup()

    def sleeper(self):
        child = subprocess.Popen(SLEEPER, **_group_options())
        self.children.append(child)
        return child

    def test_a_scan_started_by_another_dashboard_blocks_a_new_start_and_can_be_stopped_here(self):
        other = self.sleeper()
        Launcher(self.root)  # the other dashboard's launch directory
        write_json(self.root / LAUNCH_DIR / "20261226T000000Z-aaaaaaaa.json",
                   {"run_id": "20261226T000000Z-aaaaaaaa", "process": liveness.identity(other.pid), "events": []})
        launcher = Launcher(self.root)  # a second dashboard, or this one after a restart
        self.assertTrue(launcher.running("20261226T000000Z-aaaaaaaa"))
        self.assertEqual(launcher.active(), ["20261226T000000Z-aaaaaaaa"])
        with self.assertRaisesRegex(RuntimeError, "still running"):
            launcher.start({"authorization": "test"}, {})
        self.assertEqual(launcher.stop("20261226T000000Z-aaaaaaaa", force=True)["pid"], other.pid)
        other.wait(timeout=15)
        self.assertFalse(launcher.running("20261226T000000Z-aaaaaaaa"))
        self.assertEqual(launcher.active(), [])

    def test_concurrent_start_requests_launch_one_scan(self):
        launcher = Launcher(self.root)

        def spawn(run_id, command, log_name):
            time.sleep(0.2)  # widen the window between the check and the spawn
            child = self.sleeper()
            launcher.processes[run_id] = child
            return child, self.root / LAUNCH_DIR / f"{run_id}.{log_name}.log"

        launcher._spawn = spawn
        results, barrier = [], threading.Barrier(2)

        def start():
            barrier.wait()
            try:
                results.append(launcher.start({"authorization": "test"}, {}, wait=0)["run_id"])
            except RuntimeError as exc:
                results.append(exc)

        threads = [threading.Thread(target=start) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(sum(isinstance(r, str) for r in results), 1, results)
        self.assertEqual(len(launcher.active()), 1)

    def test_a_running_run_whose_process_died_is_shown_interrupted_and_can_resume(self):
        run_id = "20261226T000000Z-bbbbbbbb"
        (self.root / run_id).mkdir()
        write_json(self.root / run_id / "manifest.json",
                   {"run_id": run_id, "status": "running", "stages": [], "process": liveness.identity(dead_pid())})
        launcher = Launcher(self.root)
        status = launcher.status(run_id)
        self.assertEqual((status["run_status"], status["effective_status"]), ("running", "interrupted"))
        self.assertTrue(status["process_gone"])
        self.assertEqual((status["can_stop"], status["can_resume"]), (False, True))
        self.assertTrue(_manifest_done(self.root / run_id), "the event stream ends instead of waiting forever")
        listed = next(r for r in list_runs(self.root) if r["run_id"] == run_id)
        self.assertEqual((listed["status"], listed["recorded_status"]), ("interrupted", "running"))

        spawned = []
        launcher._spawn = lambda rid, command, log: (spawned.append(command) or Mock(pid=os.getpid(),
                                                                                    **{"poll.return_value": None}),
                                                     self.root / "resume.log")
        launcher.resume(run_id, wait=0)
        self.assertEqual(spawned[0][2:4], ["badtoken", "resume"])

    def test_a_run_on_another_machine_is_not_resumed_from_here(self):
        run_id = "20261226T000000Z-cccccccc"
        (self.root / run_id).mkdir()
        write_json(self.root / run_id / "manifest.json",
                   {"run_id": run_id, "status": "running", "stages": [],
                    "process": dict(liveness.identity(), host="another-machine")})
        launcher = Launcher(self.root)
        self.assertFalse(launcher.status(run_id)["can_resume"])
        with self.assertRaisesRegex(RuntimeError, "cannot be checked"):
            launcher.resume(run_id)

    def test_launch_record_notes_from_two_threads_are_all_kept(self):
        launcher = Launcher(self.root)
        threads = [threading.Thread(target=lambda i=i: [launcher._note("run", f"a{i}-{n}") for n in range(25)])
                   for i in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(launcher.record("run")["events"]), 100)


class AtomicWriteTests(unittest.TestCase):
    def test_two_writers_of_one_file_never_collide(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            errors = []

            def write(n):
                for i in range(100):
                    try:
                        write_json(path, {"writer": n, "i": i})
                    except OSError as exc:
                        errors.append(exc)

            threads = [threading.Thread(target=write, args=(n,)) for n in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(errors, [])
            self.assertIn(json.loads(path.read_text(encoding="utf-8"))["i"], range(100))
            self.assertEqual([p.name for p in Path(directory).iterdir()], ["state.json"], "no temporary file is left")

    def test_a_torn_last_event_does_not_swallow_the_next_one(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / events.FILENAME
            path.write_text('{"seq": 1, "type": "run_started"}\n{"seq": 2, "type": "stage_sta', encoding="utf-8")
            events.open_sink(directory, resume=True)
            try:
                events.emit("run_resumed")
            finally:
                events.close_sink()
            self.assertEqual([(e["seq"], e["type"]) for e in events.read(path)], [(1, "run_started"), (2, "run_resumed")])


if __name__ == "__main__":
    unittest.main()
