"""Framework pins follow the interpreter that runs them (Python 3.14 uses a newer pair)."""
import sys
import unittest
from unittest.mock import patch

from badtoken import checks
from badtoken.pyrit_adapter import stored_role


class PinSelectionTests(unittest.TestCase):
    def test_reference_stack_below_314_and_newer_pair_on_314(self):
        with patch("badtoken.checks.python_version", return_value=(3, 13)):
            self.assertEqual((checks.pinned("garak"), checks.pinned("pyrit")), ("0.16.0", "0.13.0"))
        with patch("badtoken.checks.python_version", return_value=(3, 14)):
            self.assertEqual((checks.pinned("garak"), checks.pinned("pyrit")), ("0.17.1", "0.14.0"))
        self.assertEqual(checks.PINNED_PY314["webredteam"], checks.PINNED["webredteam"])

    def test_this_interpreter_is_read_without_a_subprocess(self):
        with patch("badtoken.checks.subprocess.run") as run:
            self.assertEqual(checks.python_version(sys.executable), sys.version_info[:2])
        run.assert_not_called()

    def test_another_interpreter_is_asked_and_failures_fall_back(self):
        with patch("badtoken.checks.subprocess.run") as run:
            run.return_value.stdout = "3 14\n"
            self.assertEqual(checks.python_version("/other/python"), (3, 14))
            run.side_effect = OSError("missing")
            self.assertEqual(checks.python_version("/missing/python"), sys.version_info[:2])

    def test_version_problem_names_the_pin_for_the_framework_interpreter(self):
        config = {"garak": {"python": "/py314/python"}}
        with patch("badtoken.checks.python_version", return_value=(3, 14)), \
             patch("badtoken.checks.installed_version", return_value="0.16.0"):
            self.assertEqual(checks.version_problem("garak", config),
                             "Install garak==0.17.1 (found 0.16.0) using the project extras")
        with patch("badtoken.checks.python_version", return_value=(3, 14)), \
             patch("badtoken.checks.installed_version", return_value="0.17.1"):
            self.assertIsNone(checks.version_problem("garak", config))


class StoredRoleTests(unittest.TestCase):
    def test_both_pyrit_role_apis(self):
        class Old:  # PyRIT 0.13
            role = "assistant"
            def get_role_for_storage(self):
                return "simulated_assistant"

        class New:  # PyRIT 0.14
            role = "simulated_assistant"

        self.assertEqual(stored_role(Old()), "simulated_assistant")
        self.assertEqual(stored_role(New()), "simulated_assistant")


if __name__ == "__main__":
    unittest.main()
