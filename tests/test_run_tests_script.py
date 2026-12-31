"""Tests for scripts/run_tests.py, the categorizing test runner used in CI."""
from __future__ import annotations

import importlib.util
import io
import json
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("badtoken_run_tests", ROOT / "scripts" / "run_tests.py")
run_tests = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(run_tests)


class SkipCategoryTests(unittest.TestCase):
    def test_reasons_seen_in_this_suite_map_to_the_expected_category(self):
        cases = {
            "Browser optional dependencies": "dependency",
            "needs badtoken[browser] and httpx": "dependency",
            "browser extras": "dependency",
            "jsonschema not installed": "dependency",
            "Garak optional dependency": "dependency",
            "Set BADTOKEN_TEST_INTEGRATIONS=1 with badtoken[scan]": "integration",
            "Native Garak/PyRIT integration environment required": "integration",
            "Chrome/Edge not found; set BADTOKEN_BROWSER to enable rendering tests": "browser",
            "no Chromium-family browser available": "browser",
            "Windows standard input isolation": "platform",
            "POSIX process groups only": "platform",
            "needs two free HYDRA ports": "environment",
            "something unexpected": "other",
        }
        for reason, category in cases.items():
            with self.subTest(reason=reason):
                self.assertEqual(run_tests.skip_category(reason), category)


def _sample_case():
    """Build the sample case inside a function so discovery does not run it."""

    class _Sample(unittest.TestCase):
        def test_pass(self):
            pass

        def test_fail(self):
            self.fail("boom")

        def test_error(self):
            raise RuntimeError("bad")

        @unittest.skip("needs optional dependency")
        def test_dep_skip(self):
            pass

        @unittest.skip("Windows only")
        def test_platform_skip(self):
            pass

        @unittest.expectedFailure
        def test_xfail(self):
            self.fail("known")

        @unittest.expectedFailure
        def test_xpass(self):
            pass

    return _Sample


class SummaryTests(unittest.TestCase):
    def run_sample(self):
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(_sample_case())
        runner = unittest.TextTestRunner(stream=io.StringIO(), resultclass=run_tests.RecordingResult)
        return run_tests.summarize(runner.run(suite), 0.0)

    def test_every_outcome_is_counted_separately(self):
        summary = self.run_sample()
        self.assertEqual(
            {k: summary[k] for k in ("run", "passed", "failed", "errors", "skipped",
                                     "expected_failures", "unexpected_successes")},
            {"run": 7, "passed": 1, "failed": 1, "errors": 1, "skipped": 2,
             "expected_failures": 1, "unexpected_successes": 1},
        )
        self.assertEqual(summary["skips_by_category"]["dependency"], 1)
        self.assertEqual(summary["skips_by_category"]["platform"], 1)
        json.dumps(summary)

    def test_skip_budget_reports_only_exceeded_categories(self):
        summary = self.run_sample()
        self.assertEqual(run_tests.budget_problems(summary, {"dependency": 1, "platform": 5}), [])
        problems = run_tests.budget_problems(summary, {"dependency": 0, "total": 1})
        self.assertEqual(len(problems), 2)
        self.assertIn("dependency", problems[0])

    def test_budget_arguments_are_validated(self):
        self.assertEqual(run_tests.parse_budget(["dependency=3", "total=10"]), {"dependency": 3, "total": 10})
        for bad in ("dependency", "nope=1", "dependency=x"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                run_tests.parse_budget([bad])

    def test_markdown_summary_lists_counts_and_budget_problems(self):
        summary = self.run_sample()
        text = run_tests.markdown(summary, "sample", ["1 dependency skips exceeds the budget of 0"])
        self.assertIn("| Unexpected successes | 1 |", text)
        self.assertIn("Skip budget exceeded", text)

    def test_main_writes_json_and_fails_when_a_test_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            tests_dir = Path(tmp) / "t"
            tests_dir.mkdir()
            (tests_dir / "test_one.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n        pass\n"
                "    @unittest.skip('needs extras')\n"
                "    def test_skip(self):\n        pass\n",
                encoding="utf-8",
            )
            out = Path(tmp) / "out" / "r.json"
            with unittest.mock.patch("sys.stderr", io.StringIO()), unittest.mock.patch("sys.stdout", io.StringIO()):
                code = run_tests.main(["-s", str(tests_dir), "--json", str(out)])
                over = run_tests.main(["-s", str(tests_dir), "--max-skips", "dependency=0"])
            self.assertEqual(code, 0)
            self.assertEqual(over, 1)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["skipped"], 1)


class CheckoutImportTests(unittest.TestCase):
    """Without an installed badtoken, the runner imports this checkout (for the tests and their children)."""

    def test_an_uninstalled_checkout_is_put_on_the_path(self):
        import os
        import sys
        with unittest.mock.patch.object(sys, "path", ["elsewhere"]), \
                unittest.mock.patch.dict(os.environ, {"PYTHONPATH": "extra"}), \
                unittest.mock.patch("importlib.util.find_spec", return_value=None):
            run_tests._use_checkout()
            self.assertEqual(sys.path[0], str(ROOT))
            self.assertEqual(os.environ["PYTHONPATH"].split(os.pathsep), [str(ROOT), "extra"])

    def test_an_installed_badtoken_is_left_alone(self):
        import sys
        with unittest.mock.patch.object(sys, "path", ["elsewhere"]), \
                unittest.mock.patch("importlib.util.find_spec", return_value=object()):
            run_tests._use_checkout()
            self.assertEqual(sys.path, ["elsewhere"])


if __name__ == "__main__":
    unittest.main()
