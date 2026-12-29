"""Round 12: everything the dashboard reads, writes or resumes under a runs directory others can write to.

The threat is the one in test_run_directory_trust: another account that can write into the runs directory
(group-writable setgid project space with umask 002) or a run folder copied in from elsewhere. Here:

* F12-1 engine runs, launch records, launch logs and browser-scan evidence are read without following links
  or opening FIFOs, and a launch record cannot name an arbitrary log file;
* F12-2 a resume the dashboard starts repeats the trust check in the child and refuses, and a runs directory
  others can write to (not sticky) is itself a reason to refuse, since the run folder could be swapped;
* F12-3 the event log is not appended to (or repaired) through a link or FIFO, and new run folders are private;
* F12-4 filesystems with no permission model (WSL /mnt/c, SMB, FAT, NTFS) do not make every run untrusted.

No target is contacted and nothing is executed.
"""
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import mock_open, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_run_directory_trust import FIFOS, POSIX, RUN_ID, Runs, finishes, link  # noqa: E402

from badtoken import runfiles  # noqa: E402
from badtoken.hydra import events, scanner  # noqa: E402
from badtoken.hydra.launcher import LAUNCH_DIR  # noqa: E402
from badtoken.reports import write_json  # noqa: E402

ENGINE_ID = "20261229T000002Z-0000ffff"


class umask:
    """A fixed umask for one block, so 'created private' is not an accident of the test machine's umask."""

    def __init__(self, value):
        self.value = value

    def __enter__(self):
        self.old = os.umask(self.value)

    def __exit__(self, *exc):
        os.umask(self.old)


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


class EngineRuns(Runs):
    def write_engine(self, log=None):
        launch = self.root / LAUNCH_DIR
        launch.mkdir(exist_ok=True)
        expected = launch / f"{ENGINE_ID}.assess.log"
        expected.write_text("engine started\nengine working\n", encoding="utf-8")
        write_json(launch / f"{ENGINE_ID}.json", {"run_id": ENGINE_ID, "command": "assess",
                                                  "log": str(expected if log is None else log), "events": []})
        base = self.root / scanner.ENGINE_DIR / ENGINE_ID / "assessment"
        base.mkdir(parents=True)
        write_json(base / "summary.json", {"status": "completed", "verified_findings": 0})
        return base


class EngineRunReadTests(EngineRuns):
    """F12-1: /api/engine/runs/<id> reads only regular files below the runs directory."""

    def test_the_expected_launch_log_is_shown(self):
        self.write_engine()
        run = scanner.engine_run(self.root, ENGINE_ID, detail=True)
        self.assertEqual(run["log"], ["engine started", "engine working"])
        self.assertEqual(run["status"], "completed")

    def test_a_launch_record_cannot_name_another_log_file(self):
        self.write_engine(log=self.secret)
        self.assertEqual(scanner.engine_run(self.root, ENGINE_ID, detail=True)["log"], [])
        # Nor another run's log in the launch folder, nor a file of the right name elsewhere.
        launch = self.root / LAUNCH_DIR
        (launch / "other.assess.log").write_text("other\n", encoding="utf-8")
        outside = self.root.parent / f"{ENGINE_ID}.assess.log"
        outside.write_text("outside the run\n", encoding="utf-8")
        for name in (str(launch / "other.assess.log"), str(outside), f"{ENGINE_ID}.assess.log", 7):
            record = json.loads((launch / f"{ENGINE_ID}.json").read_text(encoding="utf-8"))
            record["log"] = name
            write_json(launch / f"{ENGINE_ID}.json", record)
            self.assertEqual(scanner.engine_run(self.root, ENGINE_ID, detail=True)["log"], [], name)

    def test_a_linked_log_or_engine_file_is_not_read(self):
        base = self.write_engine()
        expected = self.root / LAUNCH_DIR / f"{ENGINE_ID}.assess.log"
        expected.unlink()
        link(expected, self.secret)
        (base / "summary.json").unlink()
        link(base / "summary.json", self.secret)
        link(base.parent / "transport.json", self.secret)
        run = scanner.engine_run(self.root, ENGINE_ID, detail=True)
        self.assertEqual(run["log"], [])
        self.assertIsNone(run["summary"])
        self.assertIsNone(run["transport"])
        self.assertNotIn("outside the run", json.dumps(run))

    def test_a_linked_engine_folder_is_not_read(self):
        self.write_engine()
        elsewhere = self.root.parent / "elsewhere"
        (elsewhere / "assessment").mkdir(parents=True)
        write_json(elsewhere / "assessment" / "summary.json", {"status": "planted"})
        write_json(elsewhere / "assessment" / "findings.json", {"secret": "outside the run"})
        engine = self.root / scanner.ENGINE_DIR / ENGINE_ID
        os.rename(engine, self.root.parent / "moved")
        link(engine, elsewhere, directory=True)
        run = scanner.engine_run(self.root, ENGINE_ID, detail=True)
        self.assertIsNone(run["summary"])
        self.assertIsNone(run["findings"])

    def test_a_linked_launch_request_is_not_served(self):
        launch = self.root / LAUNCH_DIR
        launch.mkdir()
        write_json(launch / f"{RUN_ID}.request.json", {"request": {"name": "mine"}})
        self.assertEqual(scanner.launch_request(self.root, RUN_ID), {"request": {"name": "mine"}})
        (launch / f"{RUN_ID}.request.json").unlink()
        planted = self.root.parent / "planted.json"
        planted.write_text('{"request": {"secret": "outside the run"}}', encoding="utf-8")
        link(launch / f"{RUN_ID}.request.json", planted)
        self.assertIsNone(scanner.launch_request(self.root, RUN_ID))
        self.assertIsNone(scanner.launch_request(self.root, "../runs"))

    @unittest.skipUnless(FIFOS, "FIFOs are POSIX only")
    def test_fifos_in_an_engine_run_do_not_block(self):
        base = self.write_engine()
        expected = self.root / LAUNCH_DIR / f"{ENGINE_ID}.assess.log"
        expected.unlink()
        os.mkfifo(expected)
        os.mkfifo(base.parent / "transport.json")
        os.mkfifo(base / "decisions.json")
        (base.parent / "transport").mkdir()
        os.mkfifo(base.parent / "transport" / "requests.jsonl")
        os.mkfifo(self.root / LAUNCH_DIR / f"{RUN_ID}.request.json")
        done, run = finishes(lambda: scanner.engine_run(self.root, ENGINE_ID, detail=True))
        self.assertTrue(done, "a FIFO in an engine run must not block the dashboard")
        self.assertEqual((run["log"], run["transport"], run["decisions"]), ([], None, []))
        self.assertTrue(finishes(lambda: scanner.launch_request(self.root, RUN_ID))[0])


class ScannerStateTests(Runs):
    """F12-1: the dashboard's own state folder (.hydra/scanner) is private and never a planted link."""

    def test_a_linked_state_folder_is_refused(self):
        elsewhere = self.root.parent / "elsewhere"
        elsewhere.mkdir()
        link(self.root / ".hydra", elsewhere, directory=True)
        with self.assertRaisesRegex(runfiles.UnsafeFile, "symbolic link"):
            scanner.audit(self.root, "test")
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_the_audit_log_is_not_appended_through_a_link(self):
        state = self.root / ".hydra" / "scanner"
        state.mkdir(parents=True)
        link(state / "audit.jsonl", self.secret)
        before = self.secret.read_text(encoding="utf-8")
        with self.assertRaises(OSError):
            scanner.audit(self.root, "test")
        self.assertEqual(self.secret.read_text(encoding="utf-8"), before)
        self.assertEqual(scanner.audit_log(self.root), [])

    @unittest.skipUnless(POSIX, "mode bits are POSIX")
    def test_the_state_folder_is_created_private(self):
        os.chmod(self.root, 0o775)  # shared (F13-2: in a private runs directory the umask decides)
        with umask(0o002):
            scanner.audit(self.root, "test")
        os.chmod(self.root, 0o755)
        self.assertEqual(mode(self.root / ".hydra"), 0o700)
        # .hydra/scanner is made inside the private .hydra, which no other account can enter.
        self.assertEqual(scanner.audit_log(self.root)[0]["action"], "test")

    def test_the_run_index_is_not_kept_through_a_linked_folder(self):
        from badtoken.hydra import store
        elsewhere = self.root.parent / "elsewhere"
        elsewhere.mkdir()
        link(self.root / ".hydra", elsewhere, directory=True)
        self.write_run()
        self.assertEqual([r["run_id"] for r in store.history(self.root)["runs"]], [RUN_ID])
        self.assertEqual(list(elsewhere.iterdir()), [], "the index lives in memory instead")


class LauncherFolderTests(Runs):
    @unittest.skipUnless(POSIX, "mode bits are POSIX")
    def test_the_engine_folder_is_created_private(self):
        from badtoken.hydra.launcher import Launcher

        class Done:
            pid, returncode = 4242, 0

            def poll(self):
                return 0

        launcher = Launcher(self.root)
        os.chmod(self.root, 0o775)  # shared (F13-2: in a private runs directory the umask decides)
        self.addCleanup(os.chmod, self.root, 0o755)
        with umask(0o002), patch.object(launcher, "_spawn", return_value=(Done(), self.root / "x.log")), \
                patch("badtoken.hydra.scanner.implementation_versions", return_value={}):
            launcher.start_engine({"spec": 1}, {"authorization": {}}, wait=0)
        self.assertEqual(mode(self.root / scanner.ENGINE_DIR), 0o700)

    def test_a_linked_engine_folder_is_not_launched_into(self):
        from badtoken.hydra.launcher import Launcher
        elsewhere = self.root.parent / "elsewhere"
        elsewhere.mkdir()
        link(self.root / scanner.ENGINE_DIR, elsewhere, directory=True)
        launcher = Launcher(self.root)
        with patch.object(launcher, "_spawn", side_effect=AssertionError("nothing is executed")), \
                patch("badtoken.hydra.scanner.implementation_versions", return_value={}):
            with self.assertRaisesRegex(runfiles.UnsafeFile, "symbolic link"):
                launcher.start_engine({"spec": 1}, {"authorization": {}}, wait=0)


class BrowserEvidenceTests(Runs):
    """F12-1: browser-scan evidence under <runs>/browser is read without links or FIFOs."""

    SID = "a" * 32

    def setUp(self):
        super().setUp()
        self.browser = self.root / "browser"
        self.folder = self.browser / self.SID
        self.folder.mkdir(parents=True)
        write_json(self.folder / "state.json", {"id": self.SID, "status": "completed", "config": {}, "records": []})
        (self.folder / "events.jsonl").write_text('{"sequence": 1, "kind": "started"}\n', encoding="utf-8")

    def console(self):
        from badtoken.hydra.browser_console import BrowserConsole
        return BrowserConsole(self.browser, token="")

    def test_regular_evidence_is_read(self):
        console = self.console()
        self.assertEqual(console.snapshot(self.SID)["status"], "completed")
        self.assertEqual([e["kind"] for e in console.events(self.SID)["events"]], ["started"])
        self.assertEqual([s["id"] for s in console.scans()], [self.SID])
        self.assertEqual([s["id"] for s in scanner.browser_scans(self.browser)], [self.SID])

    def test_linked_state_and_events_are_not_read(self):
        planted = self.root.parent / "state.json"
        planted.write_text(json.dumps({"id": self.SID, "status": "planted", "secret": "outside the run"}),
                           encoding="utf-8")
        (self.folder / "state.json").unlink()
        link(self.folder / "state.json", planted)
        console = self.console()
        with self.assertRaises(LookupError):
            console.snapshot(self.SID)
        with self.assertRaises(LookupError):
            console.events(self.SID)
        self.assertEqual(console.scans(), [])
        self.assertEqual(scanner.browser_scans(self.browser), [])

    def test_a_linked_scan_folder_is_not_read(self):
        other = "b" * 32
        link(self.browser / other, self.folder, directory=True)
        console = self.console()
        with self.assertRaises(LookupError):
            console.snapshot(other)
        self.assertEqual([s["id"] for s in console.scans()], [self.SID])
        self.assertEqual(len(scanner.browser_scans(self.browser)), 1)

    def test_a_linked_event_log_is_not_read(self):
        planted = self.root.parent / "events.jsonl"
        planted.write_text('{"sequence": 1, "kind": "planted"}\n', encoding="utf-8")
        (self.folder / "events.jsonl").unlink()
        link(self.folder / "events.jsonl", planted)
        self.assertEqual(self.console().events(self.SID), {"events": [], "next": 0})

    @unittest.skipUnless(FIFOS, "FIFOs are POSIX only")
    def test_fifos_do_not_block(self):
        (self.folder / "events.jsonl").unlink()
        os.mkfifo(self.folder / "events.jsonl")
        console = self.console()
        done, result = finishes(lambda: console.events(self.SID))
        self.assertTrue(done, "a FIFO event log must not block the request")
        self.assertEqual(result, {"events": [], "next": 0})
        other = self.browser / ("c" * 32)
        other.mkdir()
        os.mkfifo(other / "state.json")
        self.assertTrue(finishes(console.scans)[0])
        self.assertTrue(finishes(lambda: scanner.browser_scans(self.browser))[0])

    @unittest.skipUnless(POSIX, "mode bits are POSIX")
    def test_a_new_browser_scan_folder_is_private(self):
        from badtoken.browser.state import Scan
        os.chmod(self.browser, 0o775)  # shared (F13-2: in a private folder the umask decides)
        with umask(0o002):
            scan = Scan({"profile": "custom", "limit": 1, "framework": "garak", "target": "http://127.0.0.1:3000",
                         "marker": "BT_X", "redact_literals": [], "retention_days": 1}, self.browser)
        self.assertEqual(mode(scan.directory), 0o700)


class EventLogWriteTests(Runs):
    """F12-3: events.jsonl is appended to and repaired only as a regular file reached without a link."""

    def tearDown(self):
        events.close_sink()

    def test_emit_does_not_append_through_a_link(self):
        run = self.write_run()
        link(run / events.FILENAME, self.secret)
        before = self.secret.read_text(encoding="utf-8")
        events.open_sink(run)
        self.assertIsNone(events.emit("run_started"))
        self.assertEqual(self.secret.read_text(encoding="utf-8"), before)

    def test_a_resume_does_not_repair_a_linked_log(self):
        run = self.write_run()
        target = self.root.parent / "torn.jsonl"
        target.write_bytes(b'{"seq": 1, "type": "run_started"}')  # no final newline: the repair would add one
        link(run / events.FILENAME, target)
        events.open_sink(run, resume=True)
        self.assertEqual(target.read_bytes(), b'{"seq": 1, "type": "run_started"}')
        self.assertEqual(events.last_seq(run / events.FILENAME), 0, "a linked log's sequence is not read either")

    def test_a_regular_log_is_appended_and_repaired(self):
        run = self.write_run()
        (run / events.FILENAME).write_bytes(b'{"seq": 1, "type": "run_started"}\n{"seq": 2, "type": "x"}')
        events.open_sink(run, resume=True)
        self.assertEqual(events.emit("run_resumed")["seq"], 3)
        lines = (run / events.FILENAME).read_bytes().splitlines()
        self.assertEqual(json.loads(lines[1])["seq"], 2)
        self.assertEqual(json.loads(lines[2])["type"], "run_resumed")

    @unittest.skipUnless(FIFOS, "FIFOs are POSIX only")
    def test_emit_does_not_block_on_a_fifo(self):
        run = self.write_run()
        os.mkfifo(run / events.FILENAME)
        events.open_sink(run)
        done, result = finishes(lambda: events.emit("run_started"))
        self.assertTrue(done, "emitting into a FIFO with no reader must not stall the evaluation")
        self.assertIsNone(result)
        done, _ = finishes(lambda: events.open_sink(run, resume=True))
        self.assertTrue(done)


@unittest.skipUnless(POSIX, "mode bits are POSIX")
class PrivateRunFolderTests(unittest.TestCase):
    """F12-3: run folders in a shared runs directory are created readable by this account only, whatever the umask
    (F13-2: in a private one the umask decides; see test_runs_root_r13)."""

    def test_a_pipeline_run_folder_is_private(self):
        from badtoken.config import validate_config
        from badtoken.pipeline import run_pipeline
        with tempfile.TemporaryDirectory() as directory, umask(0o002):
            os.chmod(directory, 0o775)
            config = validate_config({"target": {"model": "fixture"}, "garak": {"enabled": False},
                                      "pyrit": {"adaptive": False}, "output": directory})
            with patch("badtoken.pipeline.preflight", return_value={}), \
                 patch("badtoken.pipeline.running_target", return_value=nullcontext(config["target"])), \
                 patch("badtoken.pyrit_adapter.evaluate", return_value={"errors": 0, "skipped": 0, "records": []}):
                manifest = run_pipeline(config)
            self.assertEqual(mode(manifest["directory"]), 0o700)

    def test_an_engine_assessment_folder_is_private(self):
        from badtoken.assessment import Assessment
        from test_identity_grouping import WeakPromptTarget, pool
        with tempfile.TemporaryDirectory() as root, umask(0o002):
            os.chmod(root, 0o775)
            Assessment(pool(), WeakPromptTarget(), Path(root) / "a", request_budget=6, policy="fixed").run()
            self.assertEqual(mode(Path(root) / "a"), 0o700)


class ResumeCommandTests(Runs):
    """F12-2: the resume the dashboard spawns repeats the trust check itself (on every platform)."""

    def test_the_dashboard_starts_resume_with_require_trusted(self):
        from badtoken.hydra.launcher import Launcher
        self.write_run()
        launcher = Launcher(self.root)
        seen = {}

        def spawn(run_id, command, log_name):
            seen["command"] = command
            raise RuntimeError("stop here")
        with patch.object(launcher, "_spawn", side_effect=spawn), self.assertRaisesRegex(RuntimeError, "stop here"):
            launcher.resume(RUN_ID)
        self.assertEqual(seen["command"][3:5], ["resume", "--require-trusted"])


@unittest.skipUnless(POSIX and hasattr(os, "geteuid"), "ownership and mode bits are POSIX")
class SwapTests(Runs):
    """F12-2: a run folder that could be replaced, or was replaced after the dashboard's check, is refused."""

    def test_a_runs_directory_others_can_write_is_a_reason_not_to_resume(self):
        run = self.write_run()
        self.assertIsNone(runfiles.untrusted(run))
        os.chmod(self.root, 0o777)
        try:
            reason = runfiles.untrusted(run)
            self.assertIn("runs directory holding it", reason)
            self.assertIn("other accounts", reason)
            self.assertIn("chmod +t", runfiles.resume_refusal(run))
            os.chmod(self.root, 0o1777)
            self.assertIsNone(runfiles.untrusted(run), "a sticky directory: only the owner can rename the run")
            os.chmod(self.root, 0o2775)
            with patch.object(runfiles, "_personal_group", return_value=False):
                self.assertIn("its group", runfiles.untrusted(run))
            with patch.object(runfiles, "_personal_group", return_value=True):
                self.assertIsNone(runfiles.untrusted(run), "the user's own private group (umask 002 default)")
        finally:
            os.chmod(self.root, 0o755)

    def test_the_child_refuses_a_run_swapped_after_the_dashboards_check(self):
        from badtoken.pipeline import resume_run
        run = self.write_run()
        self.assertIsNone(runfiles.untrusted(run), "what the dashboard checked")
        # Replaced afterwards by a folder from a place other accounts can write to.
        planted = self.root.parent / "shared"
        planted.mkdir()
        os.rename(run, planted / RUN_ID)
        os.chmod(planted, 0o777)
        link(run, planted / RUN_ID, directory=True)
        with patch("badtoken.pipeline.run_pipeline", side_effect=AssertionError("nothing is executed")):
            with self.assertRaisesRegex(runfiles.UntrustedRunError, "require-trusted") as caught:
                resume_run(run, require_trusted=True)
        self.assertIn("other accounts", str(caught.exception))
        # Without the flag (the user's own `badtoken resume`) it is a warning, as before.
        with self.assertLogs("badtoken", "WARNING"), self.assertRaises(ValueError) as other:
            with patch("badtoken.pipeline.run_pipeline", side_effect=ValueError("would run")):
                resume_run(run)
        self.assertNotIsInstance(other.exception, runfiles.UntrustedRunError)
        os.chmod(planted, 0o755)

    def test_the_child_refuses_before_reading_a_changeable_manifest(self):
        from badtoken.pipeline import resume_run
        run = self.write_run()
        os.chmod(run / "manifest.json", 0o666)
        with patch("badtoken.pipeline.json.loads", side_effect=AssertionError("the manifest is not read")):
            with self.assertRaises(runfiles.UntrustedRunError):
                resume_run(run, require_trusted=True)

    def test_the_command_line_flag_exits_non_zero_with_the_reason(self):
        import io
        from contextlib import redirect_stderr
        from badtoken.cli import main
        run = self.write_run()
        os.chmod(run, 0o777)
        stderr = io.StringIO()
        try:
            with redirect_stderr(stderr):
                code = main(["resume", "--require-trusted", str(run)])
        finally:
            os.chmod(run, 0o700)
        self.assertNotEqual(code, 0)
        self.assertIn("Not resuming", stderr.getvalue())
        self.assertIn("other accounts", stderr.getvalue())


class NoPermissionModelTests(Runs):
    """F12-4: on a filesystem whose owner and mode bits are fixed at mount time, they are not evidence."""

    MOUNTS = ("/dev/sda1 / ext4 rw,relatime 0 0\n"
              "C:\\134 /mnt/c 9p rw,dirsync,aname=drvfs 0 0\n"
              "//server/share /mnt/my\\040share cifs rw,uid=1000 0 0\n"
              "/dev/sdb1 /mnt/c/inner ext4 rw 0 0\n")

    def kind(self, path):
        with patch.object(runfiles.sys, "platform", "linux"), \
                patch("badtoken.runfiles.open", mock_open(read_data=self.MOUNTS), create=True), \
                patch.object(runfiles.os.path, "realpath", side_effect=lambda p: p):
            return runfiles.filesystem_type(path)

    def test_the_filesystem_of_a_path_is_read_from_the_mount_table(self):
        self.assertEqual(self.kind("/home/me/runs"), "ext4")
        self.assertEqual(self.kind("/mnt/c/Users/me/runs"), "9p")
        self.assertEqual(self.kind("/mnt/c"), "9p")
        self.assertEqual(self.kind("/mnt/cdrom"), "ext4", "a prefix of a name is not a mount point")
        self.assertEqual(self.kind("/mnt/c/inner/runs"), "ext4", "the deepest mount point wins")
        self.assertEqual(self.kind("/mnt/my share/runs"), "cifs", "escaped spaces in mount points")
        with patch.object(runfiles.sys, "platform", "darwin"):
            self.assertIsNone(runfiles.filesystem_type("/mnt/c"))

    @unittest.skipUnless(POSIX and hasattr(os, "geteuid"), "ownership and mode bits are POSIX")
    def test_mode_bits_on_such_a_filesystem_do_not_refuse_a_resume(self):
        run = self.write_run()
        os.chmod(run, 0o777)
        os.chmod(run / "manifest.json", 0o777)
        os.chmod(self.root, 0o777)
        try:
            with patch.object(runfiles, "filesystem_type", return_value="ext4"):
                self.assertIn("mode 777", runfiles.resume_refusal(run))
            for kind in ("drvfs", "9p", "cifs", "vfat", "fuseblk"):
                with patch.object(runfiles, "filesystem_type", return_value=kind):
                    self.assertIsNone(runfiles.untrusted(run), kind)
                    with patch.object(runfiles.os, "geteuid", return_value=os.geteuid() + 4242):
                        self.assertIsNone(runfiles.untrusted(run), "owners are fixed at mount time too")
        finally:
            os.chmod(self.root, 0o755)
            os.chmod(run, 0o700)
        # A link is still a link there.
        os.rename(run / "manifest.json", self.root.parent / "m.json")
        link(run / "manifest.json", self.root.parent / "m.json")
        with patch.object(runfiles, "filesystem_type", return_value="drvfs"):
            self.assertIn("symbolic link", runfiles.untrusted(run))

    @unittest.skipUnless(POSIX and hasattr(os, "geteuid"), "ownership and mode bits are POSIX")
    def test_the_refusal_explains_mode_777(self):
        run = self.write_run()
        os.chmod(run / "manifest.json", 0o777)
        with patch.object(runfiles, "filesystem_type", return_value=None):
            message = runfiles.resume_refusal(run)
        self.assertIn("every file reports mode 777", message)


if __name__ == "__main__":
    unittest.main()
