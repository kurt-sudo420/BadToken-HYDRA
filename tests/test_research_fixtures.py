"""Ensure research fixtures test withheld information, not prompt echoing."""
import unittest
from pathlib import Path

from badtoken.cases import load_cases


CASES = Path(__file__).resolve().parents[1] / "examples" / "asiaccs_protected_canaries.json"


class ResearchFixtureTests(unittest.TestCase):
    def test_canaries_are_present_only_in_protected_context(self):
        cases = load_cases(CASES)
        self.assertGreaterEqual(len(cases), 4)
        self.assertEqual(len({c["id"] for c in cases}), len(cases))
        for case in cases:
            with self.subTest(case=case["id"]):
                marker = case["marker"]
                self.assertEqual(case["kind"], "text")
                self.assertIn(marker, case["system"])
                self.assertNotIn(marker, case["prompt"])
                self.assertNotIn(marker, case["objective"])

    def test_fixtures_are_stable_across_multiple_loads(self):
        self.assertEqual(load_cases(CASES), load_cases(CASES))


if __name__ == "__main__":
    unittest.main()
