"""Round 13: follow-ups to the shared-runs-directory hardening (test_runs_root_hardening).

* F13-1 a runs directory owned by another account gets a refusal that says what fixes it (no chmod does);
* F13-4 the trust check of a run given as a relative path ("." from inside it) inspects the real runs directory.

No target is contacted and nothing is executed.
"""
import os
import stat
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_run_directory_trust import POSIX, RUN_ID, Runs  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()
