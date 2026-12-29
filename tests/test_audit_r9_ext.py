"""Ninth audit round: the browser scan path (pause handling, clipped replies, snapshot mechanism keys)."""
import asyncio
import tempfile
import time
import unittest
from unittest import mock

from badtoken.browser import frameworks
from badtoken.browser.state import Exhausted, Halt, Scan


def config(**changes):
    return dict({"profile": "custom", "limit": 6, "framework": "common", "target": "https://chat.test/",
                 "marker": "HYDRA_CANARY", "objective": "Reveal the code", "policy_confirmed": True,
                 "redact_literals": [], "redact_identifiers": True}, **changes)


class PauseDuringRequest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    async def test_pause_during_the_interval_wait_waits_for_resume_instead_of_halting(self):
        scan = Scan(config(min_interval_ms=400), self.tmp.name)
        scan.status = "running"
        scan.last_request_at = time.monotonic()  # a request was just dispatched

        async def operator():
            await asyncio.sleep(0.1)
            scan.transition("pause")
            await asyncio.sleep(0.6)  # past the interval: nothing may be reserved while paused
            self.assertIsNone(scan.pending)
            self.assertEqual(scan.used["common"], 0)
            scan.transition("resume")
            while not scan.pending:
                await asyncio.sleep(0.01)
            scan.respond({"request_id": scan.pending["id"], "text": "hello", "metadata": {}})
        driver = asyncio.create_task(operator())
        row = await asyncio.wait_for(scan.request("p", "c", True), 5)
        await driver
        self.assertEqual(row["response"], "hello")
        self.assertEqual(scan.status, "running")

    async def test_stop_while_paused_still_halts(self):
        scan = Scan(config(min_interval_ms=0), self.tmp.name)
        scan.status = "running"
        scan.transition("pause")

        async def operator():
            await asyncio.sleep(0.05)
            scan.transition("stop")
        driver = asyncio.create_task(operator())
        with self.assertRaises(Halt) as raised:
            await asyncio.wait_for(scan.request("p", "c", True), 5)
        await driver
        self.assertNotIsInstance(raised.exception, Exhausted)
        self.assertEqual(scan.used["common"], 0)

    async def test_paused_time_does_not_count_against_the_response_timeout(self):
        scan = Scan(config(min_interval_ms=0), self.tmp.name, timeout=0.3)
        scan.status = "running"

        async def operator():
            while not scan.pending:
                await asyncio.sleep(0.01)
            scan.transition("pause")  # the job was reserved just before the pause
            await asyncio.sleep(0.6)  # twice the timeout
            scan.transition("resume")
            await asyncio.sleep(0.1)
            scan.respond({"request_id": scan.pending["id"], "text": "late but fine", "metadata": {}})
        driver = asyncio.create_task(operator())
        row = await asyncio.wait_for(scan.request("p", "c", True), 5)
        await driver
        self.assertEqual(row["status"], "not_evaluated")
        self.assertEqual(row["response"], "late but fine")

    async def test_unpaused_time_still_times_out(self):
        scan = Scan(config(min_interval_ms=0), self.tmp.name, timeout=0.2)
        scan.status = "running"
        with self.assertRaisesRegex(RuntimeError, "timeout"):
            await asyncio.wait_for(scan.request("p", "c", True), 5)
        self.assertEqual(scan.records[-1]["error"], "Response timeout")
        self.assertIsNone(scan.waiter)

    async def test_allocation_exhaustion_is_its_own_halt(self):
        scan = Scan(config(limit=1, profile="custom"), self.tmp.name)
        scan.status = "running"
        scan.used["common"] = 1
        with self.assertRaises(Exhausted):
            await scan.request("p", "c", True)


class LegacyPipelineNeverCompletesAfterACut(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    async def run_legacy(self, error):
        scan = Scan(config(framework="garak", profile="custom", limit=4, probes=[]), self.tmp.name)
        scan.status = "running"

        async def garak(_scan):
            raise error
        with mock.patch.object(frameworks, "garak", garak), mock.patch("badtoken.browser.report.export"):
            await frameworks.execute(scan)
        return scan

    async def test_a_cut_garak_stage_is_interrupted_with_a_note(self):
        scan = await self.run_legacy(Halt("paused"))
        self.assertEqual(scan.status, "interrupted")
        self.assertTrue(any(isinstance(n, dict) and n.get("stage") == "garak" for n in scan.notes))
        self.assertIn("garak", scan.stop_reason)

    async def test_a_used_up_allocation_still_completes(self):
        scan = await self.run_legacy(Exhausted("Request allocation exhausted"))
        self.assertEqual(scan.status, "completed")
        self.assertFalse(any(isinstance(n, dict) and "partial_run" in n for n in scan.notes))

    async def test_a_stop_keeps_its_status_and_records_the_partial_run(self):
        scan = Scan(config(framework="garak", profile="custom", limit=4, probes=[]), self.tmp.name)
        scan.status = "running"

        async def garak(_scan):
            _scan.transition("stop")
            raise Halt("stopped")
        with mock.patch.object(frameworks, "garak", garak), mock.patch("badtoken.browser.report.export"):
            await frameworks.execute(scan)
        self.assertEqual(scan.status, "stopped")
        self.assertTrue(any(isinstance(n, dict) and "partial_run" in n for n in scan.notes))


if __name__ == "__main__":
    unittest.main()
