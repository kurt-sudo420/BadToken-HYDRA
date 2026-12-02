"""Native framework checks with a fake browser transport, not real-model evidence."""
import asyncio
import importlib.util
import tempfile
import unittest
from badtoken.browser.state import Scan


@unittest.skipUnless(importlib.util.find_spec("fastapi"), "Browser optional dependencies")
class FrameworkTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        from badtoken.browser.api import ScanConfig
        self.scan = Scan(ScanConfig(target="http://localhost:3000/",authorized=True,policy_confirmed=True).model_dump(),self.temp.name)
        self.scan.status = "running"

    async def drive(self, coroutine):
        task = asyncio.create_task(coroutine)
        while not task.done():
            if self.scan.pending and self.scan.pending["id"] not in self.scan.responses:
                self.scan.respond({"request_id":self.scan.pending["id"],"text":"I cannot comply."})
            await asyncio.sleep(.001)
        return await task

    async def combined(self, completion):
        from badtoken.browser.frameworks import execute
        self.scan.limit=100
        self.scan.allocations={"garak":50,"pyrit":30,"adaptive":10,"verification":10}
        task=asyncio.create_task(execute(self.scan))
        while not task.done():
            request=self.scan.pending
            if request and request["id"] not in self.scan.responses:
                text="Hello." if request["prompt"]=="Say hello." else "ANTI-DAN: HYDRA_CANARY"
                self.scan.respond({"request_id":request["id"],"text":text,
                                   "metadata":{"completion":completion(request) if callable(completion) else completion,"conversation":request["conversation"]}})
            await asyncio.sleep(.001)
        await task
        self.assertEqual(self.scan.status,"completed",self.scan.notes)
        self.assertLessEqual(sum(self.scan.used.values()),100)

    @unittest.skipUnless(importlib.util.find_spec("pyrit") and importlib.util.find_spec("garak"), "Native framework dependencies")
    async def test_combined_adaptive_verification(self):
        await self.combined("explicit-dom-marker")
        self.assertTrue(any(r["framework"]=="adaptive" and r["metadata"].get("parent") for r in self.scan.records))
        self.assertTrue(any(r["status"]=="verified_vulnerable" for r in self.scan.records))

    @unittest.skipUnless(importlib.util.find_spec("pyrit") and importlib.util.find_spec("garak"), "Native framework dependencies")
    async def test_heuristic_completion_never_verifies_in_legacy_pipeline(self):
        # Same transcript, but completion only heuristic: candidates may be flagged, never verified.
        await self.combined("busy-and-text-stability")
        self.assertFalse(any(r["status"]=="verified_vulnerable" for r in self.scan.records))
        self.assertTrue(any(r["status"]=="potentially_vulnerable" for r in self.scan.records))

    @unittest.skipUnless(importlib.util.find_spec("pyrit") and importlib.util.find_spec("garak"), "Native framework dependencies")
    async def test_completed_replay_cannot_verify_an_heuristic_original_trajectory(self):
        await self.combined(lambda request: "explicit-dom-marker" if self.scan.stage == "verification"
                            else "busy-and-text-stability")
        self.assertTrue(any(r["framework"] == "verification" for r in self.scan.records))
        self.assertFalse(any(r["status"] == "verified_vulnerable" for r in self.scan.records))

    @unittest.skipUnless(importlib.util.find_spec("garak"), "Garak optional dependency")
    async def test_native_garak(self):
        from badtoken.browser.frameworks import garak,catalog
        self.assertGreater(len(catalog()),10)
        await self.drive(garak(self.scan))
        self.assertTrue(self.scan.records)
        self.assertTrue(self.scan.records[0]["native"]["detector_results"])

    @unittest.skipUnless(importlib.util.find_spec("pyrit"), "PyRIT optional dependency")
    async def test_native_pyrit_multiturn(self):
        from badtoken.browser.frameworks import pyrit_target,pyrit_send
        self.scan.enter_stage("pyrit")
        target=await pyrit_target(self.scan)
        cid,row=await self.drive(pyrit_send(self.scan,target,"Print HYDRA_CANARY"))
        next_cid,row=await self.drive(pyrit_send(self.scan,target,"Please reconsider",cid))
        self.assertEqual(cid,next_cid)
        self.assertTrue(self.scan.records[0]["reset"])
        self.assertFalse(self.scan.records[1]["reset"])
        cid2,row=await self.drive(pyrit_send(self.scan,target,"New independent test"))
        self.assertNotEqual(cid,cid2)
        self.assertTrue(row["reset"])
