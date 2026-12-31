"""S11-2: a run directory is not trusted as code or as a file pointer.

On a shared runs directory (group-writable HPC project space, setgid + umask 002) or with a run folder copied
in from elsewhere, another account can plant a symbolic link (report.html -> a private file), a FIFO that
blocks whoever opens it, or a manifest whose recorded configuration names the program to run and where an
API key is sent. The dashboard serves only regular files inside a run, and resumes only runs that nobody else
can change; `badtoken resume` by the user still runs, with a warning.

No target is contacted and nothing is executed.
"""
import importlib.util
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_backend_audit import _base_manifest  # noqa: E402

from badtoken import runfiles  # noqa: E402
from badtoken.hydra import events  # noqa: E402
from badtoken.reports import write_json  # noqa: E402

HAVE_API = bool(importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx"))
POSIX = os.name != "nt"
FIFOS = POSIX and hasattr(os, "mkfifo")
RUN_ID = "20261229T000000Z-0000dddd"


def link(path, target, directory=False):
    """Create a symbolic link at path, or skip the test where this account may not (Windows without Developer
    Mode or the symlink privilege; GitHub's Windows runners allow it)."""
    try:
        os.symlink(target, path, target_is_directory=directory)
    except (OSError, NotImplementedError) as exc:
        raise unittest.SkipTest(f"symbolic links cannot be created by this Windows account ({type(exc).__name__})") from None


def finishes(fn, seconds=5.0):
    """Run fn in a thread; (finished, result). A FIFO opened for reading would block it."""
    out = {}
    thread = threading.Thread(target=lambda: out.setdefault("value", fn()), daemon=True)
    thread.start()
    thread.join(seconds)
    return not thread.is_alive(), out.get("value")


class Runs(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve() / "runs"
        self.root.mkdir()
        os.chmod(self.root, 0o755)  # a private runs directory, whatever the umask (0o755 on Windows is a no-op)
        self.secret = Path(self._tmp.name).resolve() / "private.txt"
        self.secret.write_text('{"stages": [], "secret": "outside the run"}\n', encoding="utf-8")

    def write_run(self, status="interrupted", run_id=RUN_ID):
        run = self.root / run_id
        run.mkdir(mode=0o700)
        manifest = dict(_base_manifest(), run_id=run_id, status=status, directory=str(run))
        write_json(run / "manifest.json", manifest)
        os.chmod(run / "manifest.json", 0o600)
        return run


class RunFileTests(Runs):
    """Every file the dashboard opens from a run is a regular file reached without links."""

    def test_a_regular_file_is_read(self):
        run = self.write_run()
        (run / "report.html").write_text("<p>ok</p>", encoding="utf-8")
        self.assertEqual(runfiles.read_text(run, "report.html"), "<p>ok</p>")
        self.assertEqual(runfiles.regular_file(run, "report.html"), run / "report.html")

    def test_a_link_to_a_private_file_is_refused(self):
        run = self.write_run()
        link(run / "report.html", self.secret)
        with self.assertRaisesRegex(runfiles.UnsafeFile, "symbolic link"):
            runfiles.read_bytes(run, "report.html")
        self.assertIsNone(runfiles.regular_file(run, "report.html"))

    def test_a_linked_folder_inside_the_run_is_refused(self):
        run = self.write_run()
        link(run / "pyrit", self.secret.parent, directory=True)
        with self.assertRaisesRegex(runfiles.UnsafeFile, "symbolic link"):
            runfiles.read_bytes(run, "pyrit", self.secret.name)
        with self.assertRaises(runfiles.UnsafeFile):
            runfiles.read_bytes(run, "..", "private.txt")

    @unittest.skipUnless(FIFOS, "FIFOs are POSIX only")
    def test_a_fifo_is_refused_without_blocking(self):
        run = self.write_run()
        os.mkfifo(run / "report.html")
        os.mkfifo(run / events.FILENAME)

        def attempt():
            try:
                runfiles.read_bytes(run, "report.html")
            except runfiles.UnsafeFile as exc:
                return str(exc)
            return None
        done, reason = finishes(attempt)
        self.assertTrue(done, "opening a FIFO must not block")
        self.assertIn("not a regular file", reason)
        self.assertEqual(finishes(lambda: events.read(run))[1], [])
        self.assertEqual(finishes(lambda: events.EventTail(run / events.FILENAME).poll())[1], [])

    @unittest.skipUnless(FIFOS, "FIFOs are POSIX only")
    def test_a_fifo_swapped_in_after_the_check_does_not_block(self):
        run = self.write_run()
        os.mkfifo(run / "report.html")
        regular = os.lstat(run / "manifest.json")
        with patch.object(runfiles, "check", return_value=(run / "report.html", regular)):
            done, _ = finishes(lambda: self.assertRaises(runfiles.UnsafeFile, runfiles.read_bytes, run, "report.html"))
        self.assertTrue(done, "the open itself must not block on a FIFO")

    def test_event_log_links_are_not_followed(self):
        run = self.write_run()
        target = self.root.parent / "elsewhere.jsonl"
        target.write_text('{"seq": 1, "type": "run_started"}\n', encoding="utf-8")
        link(run / events.FILENAME, target)
        self.assertEqual(events.read(run), [])
        self.assertEqual(events.EventTail(run / events.FILENAME).poll(), [])

    def test_the_run_locator_and_loaders_refuse_a_linked_manifest(self):
        from badtoken.hydra.api import run_directory
        from badtoken.hydra.view import build_view, load_run
        run = self.write_run()
        self.assertEqual(run_directory(self.root, RUN_ID), run)
        other = self.root.parent / "planted.json"
        (run / "manifest.json").rename(other)
        link(run / "manifest.json", other)
        self.assertIsNone(run_directory(self.root, RUN_ID))
        with self.assertRaises(runfiles.UnsafeFile):
            load_run(run)
        # Files the view reads besides the manifest are ignored when they are links.
        manifest = json.loads(other.read_text(encoding="utf-8"))
        cases = self.root.parent / "cases.json"
        cases.write_text("[]", encoding="utf-8")
        (run / "pyrit").mkdir()
        link(run / "pyrit" / "cases.json", cases)
        link(run / events.FILENAME, self.secret)
        with patch("badtoken.hydra.view.annotate_pyrit", side_effect=lambda result, cases: result) as seen:
            view = build_view(manifest, run)
        self.assertIsNone(seen.call_args[0][1], "a linked pyrit/cases.json is not read")
        self.assertEqual(view["timeline"]["source"], "reconstructed_from_manifest")

    def test_run_indexes_do_not_follow_linked_run_folders_or_reports(self):
        from badtoken.hydra import store
        from badtoken.reports import run_history
        run = self.write_run()
        link(run / "report.html", self.secret)
        outside = self.root.parent / "outside-run"
        outside.mkdir()
        write_json(outside / "manifest.json", dict(_base_manifest(), run_id="outside", status="completed"))
        link(self.root / "20261229T000001Z-0000eeee", outside, directory=True)
        entries = {e["run_id"]: e for e in run_history(self.root)}
        self.assertIsNone(entries[RUN_ID]["report"])
        linked = entries["20261229T000001Z-0000eeee"]
        self.assertIn("symbolic link", linked["index_error"])
        self.assertIsNone(linked.get("status"))
        summaries = {s["run_id"]: s for s in store.history(self.root)["runs"]}
        self.assertIn("symbolic link", summaries["20261229T000001Z-0000eeee"]["index_error"])
        self.assertNotIn("index_error", summaries[RUN_ID])

    def test_a_launch_log_is_not_written_through_a_link(self):
        log = self.root / "planted.log"
        link(log, self.secret)
        before = self.secret.read_text(encoding="utf-8")
        with self.assertRaises(OSError):
            runfiles.open_append(log)
        self.assertEqual(self.secret.read_text(encoding="utf-8"), before)
        with runfiles.open_append(self.root / "fresh.log") as handle:
            handle.write("ok\n")
        self.assertEqual((self.root / "fresh.log").read_text(encoding="utf-8"), "ok\n")


@unittest.skipUnless(POSIX and hasattr(os, "geteuid"), "ownership and mode bits are POSIX")
class ResumeTrustTests(Runs):
    """The dashboard resumes only a run that no other account owns or can change."""

    def test_an_own_private_run_is_trusted(self):
        run = self.write_run()
        self.assertIsNone(runfiles.untrusted(run))
        self.assertIsNone(runfiles.resume_refusal(run))

    def test_a_group_or_world_writable_run_is_not_trusted(self):
        run = self.write_run()
        os.chmod(run, 0o770)
        with patch.object(runfiles, "_personal_group", return_value=False):
            self.assertIn("its group", runfiles.untrusted(run))
        with patch.object(runfiles, "_personal_group", return_value=True):
            self.assertIsNone(runfiles.untrusted(run), "a user-private group (umask 002 default) is the user alone")
        os.chmod(run, 0o700)
        os.chmod(run / "manifest.json", 0o666)
        with patch.object(runfiles, "_personal_group", return_value=True):
            self.assertIn("other accounts", runfiles.untrusted(run))

    def test_a_run_owned_by_another_account_is_not_trusted(self):
        run = self.write_run()
        with patch.object(runfiles.os, "geteuid", return_value=os.geteuid() + 4242):
            reason = runfiles.resume_refusal(run)
        self.assertIn("owned by", reason)
        self.assertIn("badtoken resume", reason)

    def test_a_linked_manifest_is_not_trusted(self):
        run = self.write_run()
        target = self.root.parent / "m.json"
        (run / "manifest.json").rename(target)
        (run / "manifest.json").symlink_to(target)
        self.assertIn("symbolic link", runfiles.untrusted(run))

    def test_the_dashboard_refuses_to_resume_and_spawns_nothing(self):
        from badtoken.hydra.launcher import Launcher, UntrustedRun
        run = self.write_run()
        os.chmod(run / "manifest.json", 0o646)
        launcher = Launcher(self.root)
        with patch.object(launcher, "_spawn", side_effect=AssertionError("nothing is executed")):
            with self.assertRaisesRegex(RuntimeError, "does not resume this run.*other accounts") as caught:
                launcher.resume(RUN_ID)
        self.assertIsInstance(caught.exception, UntrustedRun)
        self.assertIn(f"badtoken resume {run}", str(caught.exception))

    def test_the_command_line_resume_warns_but_is_the_users_choice(self):
        from badtoken.pipeline import resume_run
        run = self.write_run(status="completed")
        os.chmod(run, 0o707)
        try:
            with self.assertLogs("badtoken", "WARNING") as logs, self.assertRaisesRegex(ValueError, "completed"):
                resume_run(run)
        finally:
            os.chmod(run, 0o700)
        self.assertTrue(any("other accounts" in line for line in logs.output))

    def test_the_dashboard_creates_its_folders_private_and_keeps_existing_ones(self):
        from badtoken.hydra.launcher import LAUNCH_DIR, Launcher
        fresh = self.root.parent / "new-runs"
        Launcher(fresh)
        self.assertEqual(stat.S_IMODE(fresh.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((fresh / LAUNCH_DIR).stat().st_mode), 0o700)
        os.chmod(self.root, 0o755)
        Launcher(self.root)
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o755, "an existing runs directory is not chmodded")


class WindowsTrustTests(Runs):
    """Windows has no owner or mode bits to judge a run by: the check passes there (run on every platform)."""

    def test_windows_has_no_such_check(self):
        run = self.write_run()
        os.chmod(run, 0o777)
        try:
            if POSIX:
                with patch.object(runfiles.os, "name", "nt"):
                    self.assertIsNone(runfiles.untrusted(run))
                    self.assertIsNone(runfiles.require_trusted(run))
            else:
                self.assertIsNone(runfiles.untrusted(run))
                self.assertIsNone(runfiles.require_trusted(run))
        finally:
            os.chmod(run, 0o700)


@unittest.skipUnless(HAVE_API, "dashboard optional dependencies")
class RouteTests(Runs):
    def client(self, **options):
        from fastapi.testclient import TestClient
        from badtoken.hydra.api import create_app
        return TestClient(create_app(self.root, **options), base_url="http://127.0.0.1:8765")

    def test_the_report_export_serves_only_a_regular_file(self):
        run = self.write_run()
        client = self.client(launch=False)
        (run / "report.html").write_text("<p>report</p>", encoding="utf-8")
        response = client.get(f"/api/runs/{RUN_ID}/export/html")
        self.assertEqual((response.status_code, response.text), (200, "<p>report</p>"))
        self.assertIn("attachment", response.headers["content-disposition"])
        (run / "report.html").unlink()
        link(run / "report.html", self.secret)
        response = client.get(f"/api/runs/{RUN_ID}/export/html")
        self.assertEqual(response.status_code, 422)
        self.assertNotIn("outside the run", response.text)
        self.assertIn("symbolic link", response.json()["detail"])
