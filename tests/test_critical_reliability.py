"""Offline regression tests for run history and dashboard lifecycle."""
import asyncio
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from badtoken.hydra import events
from badtoken.hydra.api import event_stream
from badtoken.hydra.launcher import Launcher
from badtoken.reports import run_history


class CriticalReliabilityTests(unittest.TestCase):
    def test_malformed_manifest_cannot_block_other_runs(self):
        with tempfile.TemporaryDirectory() as root:
            valid = Path(root) / "valid"
            valid.mkdir()
            (valid / "manifest.json").write_text(
                json.dumps({"run_id": "valid", "status": "completed", "stages": []}), encoding="utf-8")
            malformed = Path(root) / "malformed"
            malformed.mkdir()
            (malformed / "manifest.json").write_text(
                json.dumps({"run_id": "malformed", "stages": None}), encoding="utf-8")
            history = {entry["run_id"]: entry for entry in run_history(root)}
            self.assertEqual(history["valid"]["status"], "completed")
            self.assertIn("index_error", history["malformed"])

    def test_stream_drains_resumed_history_across_batch_boundary(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            (directory / "manifest.json").write_text(
                json.dumps({"status": "completed"}), encoding="utf-8")
            events.open_sink(directory)
            try:
                for _ in range(499):
                    events.emit("progress")
                events.emit("run_finished", status="interrupted")
                events.emit("run_resumed")
                events.emit("run_finished", status="completed")
            finally:
                events.close_sink()

            async def collect():
                return [frame async for frame in event_stream(directory, poll=0.001)]

            frames = asyncio.run(collect())
            self.assertEqual([f.splitlines()[0] for f in frames],
                             [f"id: {i}" for i in range(1, 503)] + ["event: end"])

    def test_malformed_event_sequences_are_ignored(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / events.FILENAME
            path.write_text('{"seq":1}\n{"seq":"bad"}\n{"seq":"999"}\n{"seq":null}\n{"seq":true}\n{"seq":2}\n',
                            encoding="utf-8")
            self.assertEqual([e["seq"] for e in events.read(path)], [1, 2])
            self.assertEqual([e["seq"] for e in events.EventTail(path).poll()], [1, 2])
            self.assertEqual(events.last_seq(path), 2)

    def test_normal_stop_does_not_schedule_two_interrupts(self):
        with tempfile.TemporaryDirectory() as root:
            launcher = Launcher(root)
            process = Mock(pid=12345)
            process.poll.return_value = None
            launcher.processes["sample"] = process
            with patch("badtoken.hydra.launcher.sys") as launcher_sys, \
                    patch("badtoken.hydra.launcher.os.killpg", create=True) as send_signal:
                launcher_sys.platform = "linux"
                launcher.stop("sample")
                launcher.stop("sample")  # repeated clicks must not interrupt cleanup
            send_signal.assert_called_once()
            self.assertFalse(launcher._stop_path("sample").exists())

    def test_stop_falls_back_to_watcher_if_signal_fails(self):
        with tempfile.TemporaryDirectory() as root:
            launcher = Launcher(root)
            process = Mock(pid=12345)
            process.poll.return_value = None
            launcher.processes["sample"] = process
            with patch("badtoken.hydra.launcher.sys") as launcher_sys, \
                    patch("badtoken.hydra.launcher.os.killpg", create=True, side_effect=OSError) as send_signal:
                launcher_sys.platform = "linux"
                launcher.stop("sample")
            send_signal.assert_called_once()
            self.assertTrue(launcher._stop_path("sample").exists())

    def test_stop_preserves_slow_interrupt_cleanup(self):
        with tempfile.TemporaryDirectory() as root:
            launcher = Launcher(root)
            ready = Path(root) / "ready"
            finished = Path(root) / "finished"
            script = (
                "import os, sys, time\n"
                "from pathlib import Path\n"
                "from badtoken.hydra.launcher import watch_stop_file\n"
                "watch_stop_file(os.environ['BADTOKEN_STOP_FILE'], poll=0.15)\n"
                "try:\n"
                "    Path(sys.argv[1]).touch()\n"
                "    while True: time.sleep(0.05)\n"
                "except KeyboardInterrupt:\n"
                "    for _ in range(15): time.sleep(0.05)\n"
                "    Path(sys.argv[2]).touch()\n"
                "    sys.exit(130)\n"
            )
            process, _ = launcher._spawn("slow-stop", [sys.executable, "-c", script, str(ready), str(finished)], "run")
            try:
                deadline = time.monotonic() + 5
                while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(ready.exists(), "test child did not start")
                launcher.stop("slow-stop")
                self.assertEqual(process.wait(timeout=10), 130)
                self.assertTrue(finished.exists(), "interrupt cleanup was interrupted")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    unittest.main()
