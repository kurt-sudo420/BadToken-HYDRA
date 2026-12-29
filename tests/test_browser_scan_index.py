"""The scanner console's index of browser-extension scans reports when each scan was created."""
import json
import tempfile
import unittest
from pathlib import Path

from badtoken.hydra import scanner


def _write(directory, sid, **state):
    folder = Path(directory) / sid
    folder.mkdir()
    (folder / "state.json").write_text(json.dumps({"id": sid, "status": "completed", "config": {}, "records": [], **state}),
                                       encoding="utf-8")


class BrowserScanCreatedAtTests(unittest.TestCase):
    def test_created_at_comes_from_the_scan_state_not_the_file_time(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a", created_at=1767225600.5)  # 2026-01-01T00:00:00.5Z
            row = scanner.browser_scans(Path(d))[0]
        self.assertEqual(row["created_at"], "2026-01-01T00:00:00.500000+00:00")
        self.assertNotEqual(row["created_at"], row["modified_at"])

    def test_a_state_without_a_usable_created_time_reports_none(self):
        with tempfile.TemporaryDirectory() as d:
            _write(d, "a")
            _write(d, "b", created_at="yesterday")
            _write(d, "c", created_at=True)
            _write(d, "d", created_at=1e30)
            rows = {r["id"]: r for r in scanner.browser_scans(Path(d))}
        self.assertEqual({k: r["created_at"] for k, r in rows.items()}, {"a": None, "b": None, "c": None, "d": None})
        self.assertTrue(all(r["modified_at"] for r in rows.values()))


if __name__ == "__main__":
    unittest.main()
