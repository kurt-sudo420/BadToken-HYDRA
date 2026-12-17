"""Cross-platform behavior that differs between Windows, Linux and macOS.

These tests run everywhere (they need no optional dependency, network or
browser) so the Windows CI job covers the same ground as Linux: paths with
spaces and non-ASCII characters, UTF-8 file writes, child processes that
read standard input, timeouts that must stop grandchildren, and the
``doctor`` dependency report.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

from badtoken.config import load_config
from badtoken.onboarding import build_config, save_config
from badtoken.process import run_logged
from badtoken.reports import render_report, write_json

ROOT = Path(__file__).resolve().parents[1]
# Spaces, Latin accents, Cyrillic and CJK: each has broken path handling somewhere.
AWKWARD = "Prüfung Ordner/отчёт 2026/日本 語"


def child_env() -> dict[str, str]:
    """Child Pythons write UTF-8 whatever the console code page is."""
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    return env


class AwkwardPathTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / AWKWARD
        self.root.mkdir(parents=True)

    def test_configuration_round_trips_through_a_non_ascii_directory_with_spaces(self):
        cfg = build_config(runtime="ollama", model="qwen2.5:1.5b", endpoint=None)
        path = save_config(self.root / "my config.json", cfg)
        self.assertTrue(path.is_file())
        loaded = load_config(path)
        # Relative output paths are anchored to the configuration file's directory.
        self.assertEqual(Path(loaded["output"]).parent, path.parent.resolve())
        self.assertEqual(loaded["target"]["model"], "qwen2.5:1.5b")
        with self.assertRaises(FileExistsError):
            save_config(path, cfg)

    def test_json_writes_are_utf8_and_leave_no_temporary_file(self):
        target = self.root / "manifest.json"
        write_json(target, {"note": "résumé — 検査"})
        self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"note": "résumé — 検査"})
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["manifest.json"])

    def test_json_write_waits_for_a_reader_that_briefly_holds_the_file(self):
        # Windows refuses to replace a file another thread is reading ([WinError 5]).
        target = self.root / "decisions.json"
        write_json(target, [1])
        real = Path.replace
        calls = []

        def busy_twice(self_, other):
            calls.append(other)
            if len(calls) <= 2:
                raise PermissionError(5, "Access is denied")
            return real(self_, other)

        with mock.patch.object(Path, "replace", busy_twice):
            write_json(target, [1, 2])
        self.assertEqual(len(calls), 3)
        self.assertEqual(json.loads(target.read_text(encoding="utf-8")), [1, 2])
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["decisions.json"])

        with mock.patch.object(Path, "replace", side_effect=PermissionError(5, "Access is denied")):
            with self.assertRaises(PermissionError):
                write_json(target, [3])
        self.assertEqual(json.loads(target.read_text(encoding="utf-8")), [1, 2])

    def test_report_renders_into_a_non_ascii_path_and_keeps_text_intact(self):
        payload = {
            "run_id": "r-ü", "status": "completed", "directory": str(self.root),
            "effective_target": {"model": "模型 ü", "endpoint": "http://127.0.0.1:11434/v1"},
            "stages": [], "results": {"frameworks": {}},
        }
        report = self.root / "report dir" / "report.html"
        render_report(report, payload)
        text = report.read_text(encoding="utf-8")
        self.assertIn("<html", text.lower())
        # Evidence is embedded as ASCII-escaped JSON, never as raw markup.
        self.assertIn("\\u6a21\\u578b \\u00fc", text)
        self.assertNotIn("模型", text)


class ChildProcessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / AWKWARD
        self.root.mkdir(parents=True)

    def test_script_in_a_path_with_spaces_logs_non_ascii_output(self):
        script = self.root / "печать script.py"
        script.write_text("print('ok — 完了')\n", encoding="utf-8")
        log = self.root / "child log.txt"
        code = run_logged([sys.executable, str(script)], log, timeout=60, env=child_env())
        self.assertEqual(code, 0)
        self.assertIn("ok — 完了", log.read_text(encoding="utf-8"))

    def test_children_see_end_of_input_instead_of_waiting_on_the_console(self):
        log = self.root / "stdin.log"
        script = "import sys; data = sys.stdin.read(); print('stdin bytes', len(data))"
        code = run_logged([sys.executable, "-c", script], log, timeout=60, env=child_env())
        self.assertEqual(code, 0)
        self.assertIn("stdin bytes 0", log.read_text(encoding="utf-8"))

    def test_timeout_stops_grandchildren_too(self):
        heartbeat = self.root / "heartbeat.txt"
        grandchild = (
            "import sys, time\n"
            "path = sys.argv[1]\n"
            "while True:\n"
            "    with open(path, 'a', encoding='utf-8') as f:\n"
            "        f.write('.')\n"
            "    time.sleep(0.1)\n"
        )
        parent = (
            "import subprocess, sys, time\n"
            f"subprocess.Popen([sys.executable, '-c', {grandchild!r}, sys.argv[1]])\n"
            "time.sleep(60)\n"
        )
        log = self.root / "tree.log"
        with self.assertRaises(subprocess.TimeoutExpired):
            run_logged([sys.executable, "-c", parent, str(heartbeat)], log, timeout=3, env=child_env())
        # The grandchild may take a moment to die after the tree kill returns.
        deadline = time.monotonic() + 10
        size = -1
        while time.monotonic() < deadline:
            current = heartbeat.stat().st_size if heartbeat.exists() else 0
            if current == size:
                break
            size = current
            time.sleep(1.0)
        self.assertGreater(size, 0, "the grandchild never started, so the test proved nothing")
        time.sleep(1.0)
        self.assertEqual(heartbeat.stat().st_size, size, "the grandchild kept running after the timeout")


class DoctorTests(unittest.TestCase):
    def test_doctor_reports_versions_and_imports_as_json_from_a_non_ascii_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp) / AWKWARD
            cwd.mkdir(parents=True)
            env = child_env()
            env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
            completed = subprocess.run([sys.executable, "-m", "badtoken", "doctor"], cwd=cwd, env=env,
                                       stdin=subprocess.DEVNULL, capture_output=True, timeout=180)
        # 0 when every required framework imports, 2 when one is missing or broken.
        self.assertIn(completed.returncode, (0, 2), completed.stderr.decode("utf-8", "replace")[-2000:])
        report = json.loads(completed.stdout.decode("utf-8"))
        self.assertEqual(set(report) >= {"python", "executable", "packages", "imports", "optional"}, True)
        for name, version in report["packages"].items():
            self.assertTrue(version is None or isinstance(version, str), name)
        for name, result in report["imports"].items():
            if result is not None:
                self.assertIn("ok", result, name)


if __name__ == "__main__":
    unittest.main()
