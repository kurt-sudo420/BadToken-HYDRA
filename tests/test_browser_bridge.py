import asyncio
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from badtoken.browser.state import Scan, Halt


class BrokerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.s = Scan({"profile": "quick", "target": "http://localhost:3000/"}, self.tmp.name, timeout=.1)
        self.s.status = "running"

    async def answer(self, text="hello"):
        task = asyncio.create_task(self.s.request("prompt", "session", True))
        await asyncio.sleep(.001)
        response = {"request_id": self.s.pending["id"], "text": text}
        self.assertFalse(self.s.respond(response)["duplicate"])
        self.assertTrue(self.s.respond(response)["duplicate"])
        return await task

    async def test_budgets_10_and_100(self):
        for profile, limit in [("quick", 10), ("standard", 100)]:
            self.s = Scan({"profile": profile, "target": "http://localhost:3000/"}, self.tmp.name)
            self.s.status = "running"
            for stage in ["garak", "pyrit", "adaptive", "verification"]:
                self.s.enter_stage(stage)
                for _ in range(self.s.allocations[stage]):
                    await self.answer()
                with self.assertRaises(Halt):
                    await self.s.request("overflow", "x", True)
            self.assertEqual(sum(self.s.used.values()), limit)
            self.assertEqual(len(self.s.records), limit)

    async def test_pause_stop(self):
        self.s.transition("pause")
        task = asyncio.create_task(self.s.request("x", "a", True))
        await asyncio.sleep(.01)
        self.assertIsNone(self.s.pending)
        self.s.transition("stop")
        with self.assertRaises(Halt):
            await task
        self.assertEqual(sum(self.s.used.values()), 0)

    async def test_timeout_no_replay(self):
        with self.assertRaises(RuntimeError):
            await self.s.request("x", "a", True)
        self.assertEqual(sum(self.s.used.values()), 1)
        self.assertEqual(self.s.records[0]["status"], "infrastructure_failure")

    async def test_stop_retains_inflight_evidence(self):
        task=asyncio.create_task(self.s.request("inflight","a",True))
        await asyncio.sleep(.001)
        self.s.transition("stop")
        with self.assertRaises(Halt):
            await task
        self.assertEqual(self.s.records[0]["prompt"],"inflight")
        self.assertEqual(self.s.records[0]["status"],"inconclusive")

    async def test_pause_resume_and_redistribution(self):
        self.s.transition("pause")
        task=asyncio.create_task(self.s.request("x","a",True))
        await asyncio.sleep(.001)
        self.assertIsNone(self.s.pending)
        self.s.transition("resume")
        await asyncio.sleep(.001)
        self.s.respond({"request_id":self.s.pending["id"],"text":"hello"})
        await task
        self.s.enter_stage("pyrit")
        self.assertEqual(self.s.allocations["pyrit"],7)
        self.assertEqual(sum(self.s.allocations.values()),10)

    async def test_exports_are_inert(self):
        from badtoken.browser.report import export
        await self.answer("</script><script>alert(1)</script>")
        export(self.s)
        html = (self.s.directory / "report.html").read_text()
        self.assertNotIn("<script>", html)
        for name in ["results.json", "results.jsonl", "results.csv", "report.html"]:
            self.assertTrue((self.s.directory / name).is_file())


@unittest.skipUnless(importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx"), "Browser optional dependencies")
class APITests(unittest.TestCase):
    def setUp(self):
        # These tests exercise API mechanics with Garak/PyRIT treated as installed; the engine check itself
        # is covered by EngineAvailabilityTests in tests/test_browser_scanner_api.py.
        from unittest import mock
        engines = mock.patch("badtoken.browser.frameworks.engine_problems", return_value=[])
        engines.start()
        self.addCleanup(engines.stop)
        from fastapi.testclient import TestClient
        from badtoken.browser.api import create_app
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = create_app("a"*40, self.tmp.name, ["a"*32])
        self.client = TestClient(self.app)
        self.headers = {"Authorization": "Bearer " + "a"*40}

    def test_auth_origin_allowlist(self):
        self.assertEqual(self.client.get("/api/health").status_code, 401)
        self.assertEqual(self.client.get("/api/health", headers=self.headers).status_code, 200)
        self.assertEqual(self.client.get("/api/health", headers={**self.headers, "Origin":"http://localhost:3000"}).status_code, 403)
        for target in ["https://example.com", "http://localhost:3000.evil/", "http://user@localhost:3000"]:
            self.assertEqual(self.client.post("/api/scans", headers=self.headers,
                json={"target":target,"authorized":True}).status_code,422)

    def test_authorization_required_and_response_route(self):
        self.assertEqual(self.client.post("/api/scans",headers=self.headers,json={"target":"http://localhost:3000/","authorized":False}).status_code,422)
        s=self.client.post("/api/scans",headers=self.headers,json={"target":"http://localhost:3000/","authorized":True}).json()
        self.assertEqual(self.client.post("/api/scans/"+s["id"]+"/responses",headers=self.headers,
            json={"request_id":"stale","text":"x"}).status_code,409)

    def test_websocket_auth_and_snapshot(self):
        s=self.client.post("/api/scans",headers=self.headers,json={"target":"http://localhost:3000/","authorized":True}).json()
        with self.client.websocket_connect("/api/scans/"+s["id"]+"/events",headers={"Origin":"chrome-extension://"+"a"*32}) as ws:
            ws.send_json({"token":"a"*40,"after":0})
            self.assertEqual(ws.receive_json()["snapshot"]["id"],s["id"])

    def test_restart_interrupts(self):
        from badtoken.browser.api import create_app
        s=self.client.post("/api/scans",headers=self.headers,json={"target":"http://localhost:3000/","authorized":True}).json()
        create_app("b"*40,self.tmp.name)
        state=json.loads((Path(self.tmp.name)/s["id"]/"state.json").read_text())
        self.assertEqual(state["status"],"interrupted")

    def test_enroll_authorized_website(self):
        target = {"origin": "https://CHAT.example.test:443/", "authorized": True}
        self.assertEqual(self.client.post("/api/targets",json=target).status_code,401)
        self.assertEqual(self.client.post("/api/targets",headers=self.headers,
            json={**target,"authorized":False}).status_code,422)
        self.assertEqual(self.client.post("/api/targets",headers={**self.headers,"Origin":"https://evil.test"},
            json=target).status_code,403)
        enrolled = self.client.post("/api/targets",headers=self.headers,json=target)
        self.assertEqual(enrolled.status_code,200,enrolled.text)
        self.assertEqual(enrolled.json()["origin"],"https://chat.example.test")
        self.assertIn("https://chat.example.test",self.client.get("/api/health",headers=self.headers).json()["targets"])
        adapter = {"kind":"generic","input":"textarea","send":"button.send","response":".assistant",
                   "reset":"button.new-chat","completion":"idle","busy":".generating","frame":"iframe.chat",
                   "idle_ms":2500,"timeout_ms":60000}
        response=self.client.post("/api/scans",headers=self.headers,json={
            "target":"https://chat.example.test/conversations/123?mode=test","authorized":True,"adapter":adapter})
        self.assertEqual(response.status_code,200,response.text)
        saved = response.json()["config"]["adapter"]
        self.assertEqual({k: saved[k] for k in adapter}, adapter)
        # Lifecycle fields default conservatively: greetings tolerated only once settled, no identity claim.
        self.assertEqual((saved["greeting"], saved["identity"], saved["reset_timeout_ms"]), ("allowed", "none", 8000))
        self.assertNotIn("https://unlisted.test",enrolled.json()["targets"])

    def test_origin_enrollment_rejects_ambiguous_values(self):
        values = ["https://*.example.test","https://example.test/chat","https://example.test?x=1",
                  "https://example.test#chat","https://user@example.test","https://@example.test",
                  "https://example.test:65536","https://example.test:0","https://example.test:",
                  "https://example.test\\@evil.test","https://example.test\n",
                  "file:///tmp/chat","javascript:alert(1)","https://%65xample.test","https://example..test"]
        for origin in values:
            with self.subTest(origin=origin):
                self.assertEqual(self.client.post("/api/targets",headers=self.headers,
                    json={"origin":origin,"authorized":True}).status_code,422)

    def test_allowlisted_origin_does_not_authorize_lookalikes(self):
        self.client.post("/api/targets",headers=self.headers,
                         json={"origin":"https://chat.example.test","authorized":True})
        for target in ["https://chat.example.test.evil/","http://chat.example.test/",
                       "https://chat.example.test:444/","https://user@chat.example.test/",
                       "https://chat.example.test./","https://other.example.test/"]:
            with self.subTest(target=target):
                self.assertEqual(self.client.post("/api/scans",headers=self.headers,
                    json={"target":target,"authorized":True}).status_code,422)

    def test_cli_origins_and_ipv6(self):
        from fastapi.testclient import TestClient
        from badtoken.browser.api import create_app, target_origin
        with tempfile.TemporaryDirectory() as directory:
            client=TestClient(create_app("a"*40,directory,allow_origins=["https://chat.example.test:8443"]))
            self.assertIn("https://chat.example.test:8443",client.get("/api/health",headers=self.headers).json()["targets"])
        self.assertEqual(target_origin("http://[::1]:3000/chat"),"http://[::1]:3000")
        self.assertEqual(target_origin("https://EXAMPLE.test:443/path"),"https://example.test")
        with self.assertRaises(ValueError):
            create_app("a"*40,self.tmp.name,allow_origins=["https://example.test/path"])

    def test_adapter_validation(self):
        from badtoken.browser.api import ScanConfig
        from pydantic import ValidationError
        basic={"target":"http://localhost:3000/","authorized":True}
        default=ScanConfig(**basic)
        self.assertEqual(default.adapter.kind,"hydra")
        self.assertEqual(default.adapter.timeout_ms,80000)
        for adapter in [{"kind":"generic"},{"input":""},{"reset":" "},{"completion":"script"},
                        {"idle_ms":10},{"timeout_ms":400000},{"arbitrary_js":"alert(1)"},
                        {"send":""},{"send":"  ","submit":"click"},{"submit":"tab"}]:
            with self.subTest(adapter=adapter),self.assertRaises(ValidationError):
                ScanConfig(**basic,adapter=adapter)
        # Sites without a send button: Enter in the message box sends, so the send selector is optional.
        self.assertEqual(default.adapter.submit,"click")
        enter=ScanConfig(**basic,adapter={"submit":"enter","send":""}).adapter
        self.assertEqual((enter.submit,enter.send),("enter",""))
        self.assertEqual(ScanConfig(**basic,adapter={"submit":"enter"}).adapter.send,'[data-hydra="send"]')
