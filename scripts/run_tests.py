#!/usr/bin/env python3
"""Run the unittest suite and report every outcome by category.

``python -m unittest`` prints one line for the whole run, so a test that
starts skipping because a dependency went missing looks the same as a pass.
This runner keeps the standard unittest output and adds:

* counts of passed, failed, errored, skipped, expected-failure and
  unexpected-success tests;
* skips grouped by why they were skipped (optional dependency, opt-in
  integration, missing browser binary, other platform, busy or missing
  local resources such as ports, other);
* optional skip budgets (``--max-skips dependency=5``) that fail the run when
  a category grows, so a lost dependency or a new platform skip is visible;
* a JSON record (``--json``) and a Markdown table for the GitHub job summary
  (written when ``GITHUB_STEP_SUMMARY`` is set).

Usage::

    python scripts/run_tests.py                      # like unittest discover -s tests
    python scripts/run_tests.py -v --json out.json --max-skips dependency=5

Exit status is 1 when any test failed or errored, any test unexpectedly
succeeded, or a skip budget was exceeded; 0 otherwise.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import sys
import time
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Order matters: the first matching rule decides the category.
SKIP_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("integration", re.compile(r"BADTOKEN_TEST_INTEGRATIONS|integration environment", re.I)),
    ("browser", re.compile(r"chrome|chromium|edge not found|BADTOKEN_BROWSER|browser binary|playwright", re.I)),
    ("environment", re.compile(r"free .*ports?|port .*in use|address already in use|no network|disk space", re.I)),
    ("platform", re.compile(r"windows|posix|linux|macos|darwin|sigterm|platform|os\.name", re.I)),
    ("dependency", re.compile(
        r"optional dependenc|not installed|needs |requires |install |badtoken\[|dependenc|import|extras", re.I)),
)
CATEGORIES = ("dependency", "integration", "browser", "platform", "environment", "other")


def skip_category(reason: str) -> str:
    for name, pattern in SKIP_RULES:
        if pattern.search(reason):
            return name
    return "other"


class RecordingResult(unittest.TextTestResult):
    """TextTestResult that also records each outcome with its duration."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.records: list[dict] = []
        self._started: dict[str, float] = {}

    def startTest(self, test):  # noqa: N802 - unittest API
        self._started[test.id()] = time.perf_counter()
        super().startTest(test)

    def _record(self, test, outcome: str, detail: str = "") -> None:
        test_id = test.id() if hasattr(test, "id") else str(test)
        began = self._started.pop(test_id, None)
        record = {"id": test_id, "outcome": outcome}
        if began is not None:
            record["seconds"] = round(time.perf_counter() - began, 4)
        if detail:
            record["detail"] = detail
        self.records.append(record)

    def addSuccess(self, test):  # noqa: N802
        super().addSuccess(test)
        self._record(test, "passed")

    def addFailure(self, test, err):  # noqa: N802
        super().addFailure(test, err)
        self._record(test, "failed", self.failures[-1][1].strip().splitlines()[-1])

    def addError(self, test, err):  # noqa: N802
        super().addError(test, err)
        self._record(test, "error", self.errors[-1][1].strip().splitlines()[-1])

    def addSkip(self, test, reason):  # noqa: N802
        super().addSkip(test, reason)
        self._record(test, "skipped", reason)

    def addExpectedFailure(self, test, err):  # noqa: N802
        super().addExpectedFailure(test, err)
        self._record(test, "expected_failure")

    def addUnexpectedSuccess(self, test):  # noqa: N802
        super().addUnexpectedSuccess(test)
        self._record(test, "unexpected_success")

    def addSubTest(self, test, subtest, err):  # noqa: N802
        super().addSubTest(test, subtest, err)
        if err is not None:
            outcome = "failed" if issubclass(err[0], test.failureException) else "error"
            source = self.failures if outcome == "failed" else self.errors
            self._record(subtest, outcome, source[-1][1].strip().splitlines()[-1])


def parse_budget(values: list[str]) -> dict[str, int]:
    budget: dict[str, int] = {}
    for value in values:
        name, sep, number = value.partition("=")
        if not sep or name not in CATEGORIES + ("total",) or not number.isdigit():
            raise SystemExit(f"error: --max-skips expects CATEGORY=N with CATEGORY in "
                             f"{', '.join(CATEGORIES + ('total',))}; got {value!r}")
        budget[name] = int(number)
    return budget


def summarize(result: RecordingResult, seconds: float) -> dict:
    counts = Counter(record["outcome"] for record in result.records)
    skips = [r for r in result.records if r["outcome"] == "skipped"]
    by_category: dict[str, Counter] = {name: Counter() for name in CATEGORIES}
    for record in skips:
        by_category[skip_category(record["detail"])][record["detail"]] += 1
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "seconds": round(seconds, 2),
        "run": result.testsRun,
        "passed": counts["passed"],
        "failed": counts["failed"],
        "errors": counts["error"],
        "skipped": len(skips),
        "expected_failures": counts["expected_failure"],
        "unexpected_successes": counts["unexpected_success"],
        "skips_by_category": {name: sum(c.values()) for name, c in by_category.items()},
        "skip_reasons": {name: dict(c.most_common()) for name, c in by_category.items() if c},
        "tests": result.records,
    }


def budget_problems(summary: dict, budget: dict[str, int]) -> list[str]:
    problems = []
    for name, limit in budget.items():
        actual = summary["skipped"] if name == "total" else summary["skips_by_category"][name]
        if actual > limit:
            problems.append(f"{actual} {name} skips exceeds the budget of {limit}")
    return problems


def markdown(summary: dict, label: str, problems: list[str]) -> str:
    lines = [
        f"### Tests: {label}",
        "",
        "| Outcome | Count |",
        "| --- | ---: |",
    ]
    for key, title in (("run", "Run"), ("passed", "Passed"), ("failed", "Failed"), ("errors", "Errors"),
                       ("skipped", "Skipped"), ("expected_failures", "Expected failures"),
                       ("unexpected_successes", "Unexpected successes")):
        lines.append(f"| {title} | {summary[key]} |")
    lines += ["", "| Skip category | Count |", "| --- | ---: |"]
    for name in CATEGORIES:
        lines.append(f"| {name} | {summary['skips_by_category'][name]} |")
    for name, reasons in summary["skip_reasons"].items():
        lines += ["", f"<details><summary>{name} skip reasons</summary>", ""]
        lines += [f"- {count} × {reason}" for reason, count in reasons.items()]
        lines += ["", "</details>"]
    if problems:
        lines += ["", "**Skip budget exceeded:**", ""] + [f"- {p}" for p in problems]
    return "\n".join(lines) + "\n"


def _use_checkout() -> None:
    """Make this checkout's badtoken importable when the package is not installed.

    The tests, and the Python children some of them start, then import the same sources as an
    editable install would. An installed badtoken is left in charge.
    """
    import importlib.util
    if importlib.util.find_spec("badtoken") is not None:
        return
    sys.path.insert(0, str(ROOT))
    os.environ["PYTHONPATH"] = os.pathsep.join(p for p in (str(ROOT), os.environ.get("PYTHONPATH")) if p)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("-s", "--start", default="tests", help="directory to discover tests in (default: tests)")
    parser.add_argument("-p", "--pattern", default="test*.py")
    parser.add_argument("-k", dest="names", action="append", default=[],
                        help="only run tests whose id contains this text (repeatable)")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--json", type=Path, help="write the full result record to this file")
    parser.add_argument("--label", default=f"Python {platform.python_version()} on {platform.system()}")
    parser.add_argument("--max-skips", action="append", default=[], metavar="CATEGORY=N",
                        help="fail when more than N tests skip for this category (or 'total')")
    args = parser.parse_args(argv)
    budget = parse_budget(args.max_skips)
    _use_checkout()

    start = Path(args.start)
    if not start.is_absolute():
        start = ROOT / start
    loader = unittest.TestLoader()
    if args.names:
        loader.testNamePatterns = [f"*{name}*" for name in args.names]
    suite = loader.discover(str(start), pattern=args.pattern, top_level_dir=str(start))

    runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1, resultclass=RecordingResult)
    began = time.perf_counter()
    result = runner.run(suite)
    summary = summarize(result, time.perf_counter() - began)  # type: ignore[arg-type]
    problems = budget_problems(summary, budget)

    print()
    print(f"run {summary['run']}: passed {summary['passed']}, failed {summary['failed']}, "
          f"errors {summary['errors']}, skipped {summary['skipped']}, "
          f"expected failures {summary['expected_failures']}, "
          f"unexpected successes {summary['unexpected_successes']}")
    print("skips by category: " + ", ".join(f"{k} {v}" for k, v in summary["skips_by_category"].items()))
    for problem in problems:
        print(f"error: {problem}")

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as handle:
            handle.write(markdown(summary, args.label, problems))

    ok = result.wasSuccessful() and not problems
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
