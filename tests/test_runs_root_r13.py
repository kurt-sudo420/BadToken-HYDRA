"""Round 13: follow-ups to the shared-runs-directory hardening (test_runs_root_hardening).

* F13-1 a runs directory owned by another account gets a refusal that says what fixes it (no chmod does);
* F13-2 new run, scan and assessment folders are private (0o700) only when made in a folder its group or other
  accounts can write; elsewhere they follow the umask, so a run stays readable by another uid on purpose;
* F13-3 an audit line that cannot be written (a link or FIFO planted at .hydra, .hydra/scanner or audit.jsonl)
  never fails the action it records, and the dashboard answers 409 with the reason instead of a bare 500;
* F13-4 the trust check of a run given as a relative path ("." from inside it) inspects the real runs directory.

No target is contacted and nothing is executed.
"""
import os
import stat
import sys
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_run_directory_trust import FIFOS, HAVE_API, POSIX, RUN_ID, Runs, link  # noqa: E402
from test_runs_root_hardening import ENGINE_ID, mode, umask  # noqa: E402

from badtoken import runfiles  # noqa: E402
from badtoken.hydra import scanner  # noqa: E402

TARGET = {"name": "Lab mock", "runtime": "openai", "endpoint": "http://127.0.0.1:9/v1", "model": "mock-victim",
          "authorization": {"confirmed": True, "statement": "Own lab mock target, test plan TP-1"}}


@unittest.skipUnless(POSIX and hasattr(os, "geteuid"), "ownership and mode bits are POSIX")
class RunsDirectoryOwnerTests(Runs):
    """F13-1: the owner rule has its own advice; "make it sticky" cannot fix a folder someone else owns."""

    def owned_by_someone_else(self):
        real_stat, other = os.stat, os.geteuid() + 4242

        def fake(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            if Path(path) == self.root:
                values = list(info)
                values[stat.ST_UID] = other
                return os.stat_result(values)
            return info
        return patch.object(runfiles.os, "stat", side_effect=fake)

    def test_a_runs_directory_owned_by_another_account_says_how_to_fix_it(self):
        run = self.write_run()
        self.assertIsNone(runfiles.resume_refusal(run))
        with self.owned_by_someone_else():
            message = runfiles.resume_refusal(run)
        self.assertIn("runs directory holding it", message)
        self.assertIn("owned by", message)
        self.assertIn("chowned to you", message)
        self.assertIn("a runs directory you own", message)
        self.assertIn(f"`badtoken resume {run}`", message)
        self.assertNotIn("chmod +t", message, "no mode change helps against the folder's owner")
        self.assertNotIn("writable by you alone", message)

    def test_a_writable_runs_directory_keeps_the_sticky_advice(self):
        run = self.write_run()
        os.chmod(self.root, 0o777)
        try:
            message = runfiles.resume_refusal(run)
        finally:
            os.chmod(self.root, 0o755)
        self.assertIn("chmod +t", message)
        self.assertNotIn("chowned", message)


@unittest.skipUnless(POSIX and hasattr(os, "geteuid"), "ownership and mode bits are POSIX")
class RelativeRunDirectoryTests(Runs):
    """F13-4: "." (resuming from inside the run) is checked against the runs directory, not against itself."""

    def setUp(self):
        super().setUp()
        here = os.getcwd()
        self.addCleanup(os.chdir, here)

    def test_dot_inside_the_run_checks_the_runs_directory(self):
        run = self.write_run()
        os.chdir(run)
        self.assertIsNone(runfiles.untrusted(Path(".")))
        os.chmod(self.root, 0o777)
        try:
            reason = runfiles.untrusted(Path("."))
            refusal = runfiles.resume_refusal(".")
        finally:
            os.chmod(self.root, 0o755)
        self.assertIsNotNone(reason, "the runs directory holding '.' is writable by every account")
        self.assertIn("runs directory holding it", reason)
        self.assertIn(str(self.root), reason)
        self.assertIn("chmod +t", refusal)

    def test_a_relative_path_from_the_runs_directory_is_the_same_run(self):
        run = self.write_run()
        os.chdir(self.root)
        os.chmod(self.root, 0o777)
        try:
            self.assertEqual(runfiles.untrusted(Path(RUN_ID)), runfiles.untrusted(run))
            self.assertEqual(runfiles.untrusted(Path(RUN_ID) / ".." / RUN_ID), runfiles.untrusted(run))
        finally:
            os.chmod(self.root, 0o755)


class SharedParentTests(unittest.TestCase):
    """F13-2: the one decision of whether a new folder is forced private."""

    def test_windows_never_forces_a_mode(self):
        with tempfile.TemporaryDirectory() as parent:
            with patch.object(runfiles.os, "name", "nt"):
                self.assertFalse(runfiles.shared_parent(parent))

    def test_a_parent_that_cannot_be_checked_counts_as_shared(self):
        with patch.object(runfiles.os, "stat", side_effect=PermissionError("denied")), \
                patch.object(runfiles.os, "name", "posix"):
            self.assertTrue(runfiles.shared_parent("/nowhere"))

    @unittest.skipUnless(POSIX, "mode bits are POSIX")
    def test_group_or_other_write_bits_make_a_parent_shared(self):
        with tempfile.TemporaryDirectory() as parent:
            for bits, shared in ((0o700, False), (0o755, False), (0o775, True), (0o2770, True), (0o757, True),
                                 (0o1777, True)):
                os.chmod(parent, bits)
                self.assertEqual(runfiles.shared_parent(parent), shared, oct(bits))
            os.chmod(parent, 0o700)


@unittest.skipUnless(POSIX, "mode bits are POSIX")
class NewFolderModeTests(unittest.TestCase):
    """F13-2: private in a shared parent; the umask's mode anywhere else (readable by another uid on purpose)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.parent = Path(self._tmp.name).resolve() / "runs"
        self.parent.mkdir()

    def folder_modes(self, make):
        """The new folder's mode in a private (0o755) and in a group-writable (0o2775) parent, under umask 022."""
        out = []
        for index, bits in enumerate((0o755, 0o2775)):
            os.chmod(self.parent, bits)
            with umask(0o022):
                out.append(mode(make(self.parent / f"f{index}")) & 0o777)  # setgid is inherited, not chosen
        os.chmod(self.parent, 0o755)
        return out

    def test_make_dir(self):
        self.assertEqual(self.folder_modes(runfiles.make_dir), [0o755, 0o700])
        with umask(0o002):
            self.assertEqual(mode(runfiles.make_dir(self.parent / "g")), 0o775, "parent 0o755: the umask decides")
        with umask(0o022):
            made = runfiles.make_dir(self.parent / "a" / "b" / "c", parents=True)
        self.assertEqual((mode(made), mode(self.parent / "a")), (0o755, 0o755), "missing parents: the umask too")
        with umask(0o002):
            # The missing parents follow the umask (0o775 here), so the last folder's parent is group-writable.
            self.assertEqual(mode(runfiles.make_dir(self.parent / "x" / "y", parents=True)), 0o700)
            runfiles.make_dir(made, exist_ok=True)
            with self.assertRaises(FileExistsError):
                runfiles.make_dir(made)

    def test_the_dashboard_state_folders(self):
        self.assertEqual(self.folder_modes(lambda path: runfiles.own_dir(path.parent, path.name)), [0o755, 0o700])

    def test_a_pipeline_run_folder(self):
        from badtoken.config import validate_config
        from badtoken.pipeline import run_pipeline

        def make(path):
            path.mkdir()
            os.chmod(path, stat.S_IMODE(os.stat(path.parent).st_mode) & 0o777)  # the runs directory: like its parent
            config = validate_config({"target": {"model": "fixture"}, "garak": {"enabled": False},
                                      "pyrit": {"adaptive": False}, "output": str(path)})
            with patch("badtoken.pipeline.preflight", return_value={}), \
                 patch("badtoken.pipeline.running_target", return_value=nullcontext(config["target"])), \
                 patch("badtoken.pyrit_adapter.evaluate", return_value={"errors": 0, "skipped": 0, "records": []}):
                return run_pipeline(config)["directory"]
        self.assertEqual(self.folder_modes(make), [0o755, 0o700])

    def test_a_browser_scan_folder(self):
        from badtoken.browser.state import Scan

        def make(path):
            path.mkdir()
            os.chmod(path, stat.S_IMODE(os.stat(path.parent).st_mode) & 0o777)
            return Scan({"profile": "custom", "limit": 1, "framework": "garak", "target": "http://127.0.0.1:3000",
                         "marker": "BT_X", "redact_literals": [], "retention_days": 1}, path).directory
        self.assertEqual(self.folder_modes(make), [0o755, 0o700])

    def test_an_assessment_folder(self):
        from badtoken.assessment import Assessment
        from test_identity_grouping import WeakPromptTarget, pool

        def make(path):
            Assessment(pool(), WeakPromptTarget(), path, request_budget=6, policy="fixed").run()
            return path
        self.assertEqual(self.folder_modes(make), [0o755, 0o700])


class AuditAfterActionTests(Runs):
    """F13-3: an action that happened is not reported as failed because its audit line could not be added."""

    def test_record_writes_the_line_like_audit(self):
        entry = scanner.record(self.root, "test", detail=1)
        self.assertEqual(entry["action"], "test")
        self.assertEqual(scanner.audit_log(self.root)[0]["detail"], 1)

    def test_record_logs_instead_of_raising_for_a_linked_state_folder(self):
        elsewhere = self.root.parent / "elsewhere"
        elsewhere.mkdir()
        link(self.root / ".hydra", elsewhere, directory=True)
        with self.assertLogs("badtoken", "WARNING") as logs:
            self.assertIsNone(scanner.record(self.root, "scan_stop_requested", run_id=RUN_ID))
        self.assertIn("scan_stop_requested", logs.output[0])
        self.assertIn("symbolic link", logs.output[0])
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_record_logs_instead_of_raising_for_a_linked_audit_log(self):
        state = self.root / ".hydra" / "scanner"
        state.mkdir(parents=True)
        link(state / "audit.jsonl", self.secret)
        before = self.secret.read_text(encoding="utf-8")
        with self.assertLogs("badtoken", "WARNING"):
            self.assertIsNone(scanner.record(self.root, "test"))
        self.assertEqual(self.secret.read_text(encoding="utf-8"), before)

    @unittest.skipUnless(FIFOS, "FIFOs are POSIX only")
    def test_record_does_not_block_or_raise_on_a_fifo(self):
        state = self.root / ".hydra" / "scanner"
        state.mkdir(parents=True)
        os.mkfifo(state / "audit.jsonl")
        with self.assertLogs("badtoken", "WARNING"):
            self.assertIsNone(scanner.record(self.root, "test"))

    def test_a_deleted_target_stays_deleted_when_its_audit_line_fails(self):
        saved = scanner.save_target(self.root, dict(TARGET))
        with patch.object(scanner, "audit", side_effect=runfiles.UnsafeFile("audit.jsonl is a symbolic link")), \
                self.assertLogs("badtoken", "WARNING"):
            scanner.delete_target(self.root, saved["id"])
        self.assertEqual(scanner.targets(self.root), [])


@unittest.skipUnless(HAVE_API, "dashboard optional dependencies")
class AuditRouteTests(Runs):
    """F13-3 through the dashboard: an action is not a 500, and a planted link is a 409 with its reason."""

    def setUp(self):
        super().setUp()
        from fastapi.testclient import TestClient
        from badtoken.hydra.api import create_app
        self.app = create_app(self.root)
        self.client = TestClient(self.app, base_url="http://127.0.0.1:8765")
        self.client.headers["X-HYDRA-Token"] = self.app.state.launch_token

    def test_a_stop_that_happened_is_not_reported_as_failed(self):
        from badtoken.hydra.launcher import Launcher
        state = self.root / ".hydra" / "scanner"
        state.mkdir(parents=True)
        link(state / "audit.jsonl", self.secret)
        before = self.secret.read_text(encoding="utf-8")
        with patch.object(Launcher, "stop", return_value={"run_id": ENGINE_ID, "stopping": True}) as stop, \
                self.assertLogs("badtoken", "WARNING"):
            response = self.client.post(f"/api/engine/runs/{ENGINE_ID}/stop")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), {"run_id": ENGINE_ID, "stopping": True})
        stop.assert_called_once()
        self.assertEqual(self.secret.read_text(encoding="utf-8"), before)

    def test_a_linked_state_folder_is_a_conflict_with_its_reason(self):
        elsewhere = self.root.parent / "elsewhere"
        elsewhere.mkdir()
        link(self.root / ".hydra", elsewhere, directory=True)
        for response in (self.client.get("/api/audit"), self.client.get("/api/targets"),
                         self.client.get("/api/profiles"), self.client.post("/api/targets", json=dict(TARGET))):
            self.assertEqual(response.status_code, 409, response.text)
            self.assertIn("symbolic link", response.json()["detail"])
        self.assertEqual(list(elsewhere.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
