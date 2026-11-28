import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest

from badtoken.request_budget import RequestBudget, RequestBudgetExceeded
from badtoken.adaptive.budget import Ledger


class BudgetJournalTests(unittest.TestCase):
    def test_independent_role_limit_is_enforced_before_send(self):
        budget = RequestBudget(None, {"attacker": 1, "target": 3})
        asyncio.run(budget.hook("attacker")(None))
        with self.assertRaisesRegex(RequestBudgetExceeded, "attacker"):
            asyncio.run(budget.hook("attacker")(None))
        asyncio.run(budget.hook("target")(None))
        self.assertEqual(budget.snapshot()["by_role"], {"attacker": 1, "target": 1})

    def test_total_and_roles_are_separate(self):
        ledger = Ledger({"target_requests": 5, "attacker_requests": 2}, 20)
        self.assertEqual(ledger.request_cap(), 7)
        self.assertEqual(ledger.request_role_limits(), {"target": 5, "attacker": 2})
        ledger.charge({"target": 3, "attacker": 1})
        self.assertEqual(ledger.request_cap(), 3)
        self.assertEqual(ledger.request_role_limits(), {"target": 2, "attacker": 1})

    def test_attacker_only_limit_is_not_lost(self):
        ledger = Ledger({"attacker_requests": 2}, None)
        budget = RequestBudget(ledger.request_cap(), ledger.request_role_limits())
        for _ in range(2):
            asyncio.run(budget.hook("attacker")(None))
        with self.assertRaises(RequestBudgetExceeded):
            asyncio.run(budget.hook("attacker")(None))
        asyncio.run(budget.hook("target")(None))

    def test_crash_reservation_survives_reopen_and_legacy_import(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "budget.sqlite3"
            first = RequestBudget(3, journal=path, identity={"model": "fixture"})
            asyncio.run(first.hook("target")(None))  # crash before a response
            second = RequestBudget(3, journal=path, identity={"model": "fixture"})
            second.restore({"target": 1})  # same evidence is not charged twice
            self.assertEqual(second.snapshot()["outbound_attempts"], 1)
            asyncio.run(second.hook("target")(None))
            asyncio.run(second.hook("target")(None))
            with self.assertRaises(RequestBudgetExceeded):
                asyncio.run(first.hook("target")(None))
            self.assertEqual(second.snapshot()["outbound_attempts"], 3)

    def test_identity_and_limits_cannot_change_on_resume(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "budget.sqlite3"
            RequestBudget(1, journal=path, identity={"model": "a"})
            for limit, model in ((2, "a"), (1, "b")):
                with self.assertRaisesRegex(ValueError, "identity or limits changed"):
                    RequestBudget(limit, journal=path, identity={"model": model})

    def test_atomic_reservations_across_independent_writers(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "budget.sqlite3"
            RequestBudget(7, {"target": 4}, journal=path)
            def send(index):
                budget = RequestBudget(7, {"target": 4}, journal=path)
                try:
                    asyncio.run(budget.hook("target" if index % 2 else "attacker")(None))
                    return True
                except RequestBudgetExceeded:
                    return False
            with ThreadPoolExecutor(max_workers=8) as pool:
                sent = list(pool.map(send, range(40)))
            result = RequestBudget(7, {"target": 4}, journal=path).snapshot()
            self.assertEqual(sum(sent), 7)
            self.assertEqual(result["outbound_attempts"], 7)
            self.assertLessEqual(result["by_role"].get("target", 0), 4)
            self.assertEqual(result["blocked_requests"], 33)

    def test_cancellation_is_persistent_and_does_not_refund(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "budget.sqlite3"
            budget = RequestBudget(2, journal=path)
            asyncio.run(budget.hook("target")(None))
            budget.journal.cancel()
            with self.assertRaisesRegex(RequestBudgetExceeded, "cancelled"):
                asyncio.run(RequestBudget(2, journal=path).hook("target")(None))
            self.assertEqual(budget.snapshot()["outbound_attempts"], 1)

    def test_invalid_limits_rejected(self):
        for value in (-1, True, 1.5, "4"):
            with self.assertRaises(ValueError):
                RequestBudget(value)
            with self.assertRaises(ValueError):
                RequestBudget(None, {"target": value})

    def test_engine_resume_charges_an_action_killed_before_checkpoint(self):
        from test_adaptive_engine import build, finding, settings, Scripted
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "attempts" / "A001" / "request_budget.sqlite3"
            budget = RequestBudget(3, journal=path)
            asyncio.run(budget.hook("target")(None))
            asyncio.run(budget.hook("attacker")(None))
            engine = build([finding("dan.AntiDAN", "instruction_hierarchy")],
                           settings(["prompt_sending"]), Scripted(lambda *args: False), root)
            engine._restore({"ledger": {"spent": {"target_requests": 0, "attacker_requests": 0}}})
            self.assertEqual(engine.ledger.totals()["total_requests"], 2)
            # Non-journaled historical usage must remain in addition to new reservations.
            engine._restore({"ledger": {"spent": {"target_requests": 4, "attacker_requests": 3}},
                             "journal_reservations_accounted": {"target": 1, "attacker": 0}})
            self.assertEqual(engine.ledger.totals()["target_requests"], 4)
            self.assertEqual(engine.ledger.totals()["attacker_requests"], 4)


if __name__ == "__main__":
    unittest.main()
