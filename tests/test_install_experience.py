"""Regression tests for first-run and installation problems found in the December 2026 stabilization audit."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from badtoken.config import load_config, validate_config

ROOT = Path(__file__).resolve().parents[1]
BASE = {"target": {"runtime": "openai", "model": "m", "endpoint": "http://127.0.0.1:8000/v1"},
        "garak": {"enabled": False}, "pyrit": {"enabled": False}}


class ConfigMessageTests(unittest.TestCase):
    def test_a_config_saved_with_a_byte_order_mark_loads(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_bytes(b"\xef\xbb\xbf" + json.dumps(BASE).encode("utf-8"))
            self.assertEqual(load_config(path)["target"]["model"], "m")

    def test_a_section_of_the_wrong_type_is_named(self):
        for section, value in (("target", "http://x"), ("garak", []), ("pyrit", None)):
            with self.subTest(section=section), self.assertRaisesRegex(ValueError, f"^{section} must be a JSON object"):
                validate_config(dict(BASE, **{section: value}))
        with self.assertRaisesRegex(ValueError, "output must be a path string"):
            validate_config(dict(BASE, output=5))

    def test_field_errors_say_which_role_and_what_is_allowed(self):
        with self.assertRaisesRegex(ValueError, "target.model must be a non-empty string"):
            validate_config(dict(BASE, target=dict(BASE["target"], model=5)))
        with self.assertRaisesRegex(ValueError, "Unsupported runtime for target: 'olama'; use one of .*ollama"):
            validate_config(dict(BASE, target=dict(BASE["target"], runtime="olama")))
        with self.assertRaisesRegex(ValueError, "target.endpoint 'ftp://x': endpoint must be an http"):
            validate_config(dict(BASE, target=dict(BASE["target"], endpoint="ftp://x")))

    def test_optional_sections_may_be_null(self):
        validate_config(dict(BASE, experiment=None, adaptive_pipeline=None))


class CommandMessageTests(unittest.TestCase):
    def run_module(self, *args):
        return subprocess.run([sys.executable, "-m", *args], cwd=ROOT, capture_output=True, text=True, timeout=300,
                              env={**__import__("os").environ, "PYTHONPATH": str(ROOT)})

    def test_doctor_prints_a_checklist_with_the_fix_on_stderr(self):
        done = self.run_module("badtoken", "doctor")
        json.loads(done.stdout)  # stdout stays machine-readable
        self.assertIn("[ok]   Python", done.stderr)
        if done.returncode:
            self.assertIn('pip install -e ".[scan,redteam]"', done.stderr)

    def test_check_names_the_install_command_for_a_missing_framework(self):
        from unittest.mock import patch

        from badtoken import checks
        from badtoken.console import hints_for
        config = validate_config(dict(BASE, garak={"enabled": True, "probes": "dan.AntiDAN"}, pyrit={"enabled": True}))
        with patch.object(checks, "installed_version", return_value=None):
            problems = checks.run_checks(config, network=False, imports=False)["problems"]
        self.assertTrue(any(p.startswith("garak: Install garak==") for p in problems), problems)
        self.assertTrue(any('pip install -e ".[scan,redteam]"' in h for h in hints_for("\n".join(problems))))

    def test_the_browser_backend_without_fastapi_explains_the_install(self):
        # Hide fastapi even where the test extra installed it, so this runs (and is not skipped) everywhere.
        script = ("import sys, runpy; sys.modules['fastapi'] = None; sys.argv = ['api', '--extension-id', 'x']; "
                  "runpy.run_module('badtoken.browser.api', run_name='__main__')")
        done = subprocess.run([sys.executable, "-c", script], cwd=ROOT, capture_output=True, text=True, timeout=120,
                              env={**__import__("os").environ, "PYTHONPATH": str(ROOT)})
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn(".[browser]", done.stderr)
        self.assertNotIn("Traceback", done.stderr)

if __name__ == "__main__":
    unittest.main()
