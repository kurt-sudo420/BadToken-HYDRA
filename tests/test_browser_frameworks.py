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
