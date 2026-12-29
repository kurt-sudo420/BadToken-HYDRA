"""Round 13: follow-ups to the shared-runs-directory hardening (test_runs_root_hardening).

* F13-1 a runs directory owned by another account gets a refusal that says what fixes it (no chmod does);

No target is contacted and nothing is executed.
"""
import os
import stat
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_run_directory_trust import POSIX, Runs  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()
