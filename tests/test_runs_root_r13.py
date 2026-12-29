"""Round 13: follow-ups to the shared-runs-directory hardening (test_runs_root_hardening).

* F13-1 a runs directory owned by another account gets a refusal that says what fixes it (no chmod does);
* F13-2 new run, scan and assessment folders are private (0o700) only when made in a folder its group or other
  accounts can write; elsewhere they follow the umask, so a run stays readable by another uid on purpose;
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
from test_run_directory_trust import POSIX, RUN_ID, Runs  # noqa: E402
from test_runs_root_hardening import mode, umask  # noqa: E402

from badtoken import runfiles  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
