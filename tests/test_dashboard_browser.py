"""HYDRA dashboard <-> HYDRA Live broker integration over real loopback HTTP.

A real broker (badtoken.browser.api) runs under uvicorn on an ephemeral loopback port; the dashboard
talks to it exactly as in production. Scans are created through the broker API and then answered by
the test (standing in for the extension), so no page and no model is contacted."""
import importlib.util
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

HAS = all(importlib.util.find_spec(m) for m in ("fastapi", "httpx", "uvicorn"))
TOKEN = "d" * 40
EXT = "chrome-extension://" + "a" * 32


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(HAS, "needs badtoken[browser,dashboard] and httpx")
class DashboardBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import uvicorn
        from badtoken.browser.api import create_app as broker_app
        cls.tmp = tempfile.TemporaryDirectory()
        cls.runs = Path(cls.tmp.name) / "runs"
        cls.browser = cls.runs / "browser"
        cls.broker = broker_app(TOKEN, cls.browser, ["a" * 32], allow_origins=["https://chat.lab.test"])
        cls.port = free_port()
        cls.server = uvicorn.Server(uvicorn.Config(cls.broker, host="127.0.0.1", port=cls.port, log_level="error"))
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        for _ in range(200):
            if cls.server.started:
                break
            time.sleep(.02)

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(5)
        cls.tmp.cleanup()

    def setUp(self):
        from fastapi.testclient import TestClient
        from badtoken.hydra.api import create_app
        os.environ.pop("HYDRA_BROWSER_TOKEN", None)
        self.app = create_app(self.runs, research_directory=None, browser_directory=self.browser,
                              browser_broker_base=f"http://127.0.0.1:{self.port}")
        self.client = TestClient(self.app, base_url="http://127.0.0.1:8765")
        self.token = self.app.state.launch_token
        self.client.headers["X-HYDRA-Token"] = self.token  # the page sends its key with every /api request
        self.h = {"X-HYDRA-Token": self.token}
        # Leave no scan from an earlier test owning the transport.
        for s in self.broker.state.scans.values():
            if s.status not in {"completed", "stopped", "failed", "interrupted"}:
                s.transition("stop")
        self.broker.state.emergency.update(active=False)

    def connect(self):
        r = self.client.post("/api/browser/connect", headers=self.h, json={"port": 8766, "token": TOKEN})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def broker_scan(self, **extra):
        import httpx
        body = {"target": "https://chat.lab.test/", "authorized": True, "framework": "common", "profile": "custom", "limit": 3,
                "policy_confirmed": True, **extra}
        r = httpx.post(f"http://127.0.0.1:{self.port}/api/scans", json=body, headers={"Authorization": "Bearer " + TOKEN})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_status_before_and_after_connect(self):
        status = self.client.get("/api/browser/status").json()
        self.assertFalse(status["configured"])
        self.assertEqual(status["error"]["code"], "BROKER_NOT_CONFIGURED")
        bad = self.client.post("/api/browser/connect", headers=self.h, json={"port": 8766, "token": "e" * 40})
        self.assertEqual(bad.json()["detail"]["code"], "BACKEND_AUTH")
        self.assertFalse(self.client.get("/api/browser/status").json()["configured"])
        status = self.connect()
        self.assertTrue(status["broker"]["authenticated"])
        self.assertTrue(status["broker"]["contract_compatible"])
        self.assertIn("https://chat.lab.test", status["broker"]["targets"])
        self.assertFalse(status["extension"]["connected"])
        self.assertNotIn(TOKEN, json.dumps(status))

    def test_mutations_need_the_dashboard_token_and_origin(self):
        self.assertEqual(self.client.post("/api/browser/connect", json={"port": 8766, "token": TOKEN}, headers={"X-HYDRA-Token": ""}).status_code, 403)
        self.assertEqual(self.client.post("/api/browser/emergency-stop", headers={**self.h, "Origin": "https://evil.test"},
                                          json={}).status_code, 403)

    def test_controls_reach_the_broker_and_reads_come_from_evidence(self):
        self.connect()
        scan = self.broker_scan()
        sid = scan["id"]
        listed = self.client.get("/api/browser/scans").json()["scans"]
        self.assertIn(sid, [s["id"] for s in listed])
        detail = self.client.get(f"/api/browser/scans/{sid}").json()
        self.assertEqual(detail["scan"]["status"], "created")
        self.assertEqual(detail["metrics"]["requests_recorded"], 0)
        r = self.client.post(f"/api/browser/scans/{sid}/stop", headers=self.h, json={"reason": "operator test"})
        self.assertEqual(r.json()["status"], "stopped")
        self.assertIn("Dashboard: operator test", self.client.get(f"/api/browser/scans/{sid}").json()["scan"]["stop_reason"])
        events = self.client.get(f"/api/browser/scans/{sid}/events").json()["events"]
        self.assertEqual([e["kind"] for e in events][-1], "stop")
        # Reviews must reach the broker's review endpoint, not the pause/resume/stop route.
        review = self.client.post(f"/api/browser/scans/{sid}/reviews", headers=self.h,
                                  json={"finding_id": "no-such-group", "decision": "operator_confirmed"})
        self.assertEqual(review.status_code, 404)
        self.assertNotIn("Unknown action", review.text)
        bad = self.client.post(f"/api/browser/scans/{sid}/resume", headers=self.h, json={})
        self.assertEqual(bad.json()["detail"]["code"], "INVALID_TRANSITION")
        audit = [e["action"] for e in self.client.get("/api/browser/audit").json()["entries"]]
        self.assertIn("stop", audit)
        self.assertEqual(self.client.get("/api/browser/scans/" + "0" * 32).status_code, 404)
        self.assertEqual(self.client.get("/api/browser/scans/..%2f..%2fetc").status_code, 404)

    def test_emergency_stop_from_dashboard(self):
        self.connect()
        sid = self.broker_scan()["id"]
        result = self.client.post("/api/browser/emergency-stop", headers=self.h, json={"reason": "drill"}).json()
        self.assertTrue(result["active"])
        self.assertIn(sid, result["stopped"])
        status = self.client.get("/api/browser/status").json()
        self.assertTrue(status["broker"]["emergency_stop"]["active"])
        refused = self.client.post("/api/browser/handoffs", headers=self.h, json={"config": {"target": "https://chat.lab.test/", "authorized": True}})
        self.assertEqual(refused.json()["detail"]["code"], "EMERGENCY_STOP")
        self.assertFalse(self.client.post("/api/browser/emergency-stop/clear", headers=self.h, json={"confirm": True}).json()["active"])

    def test_validation_handoff_and_target_authorization(self):
        self.connect()
        config = {"target": "https://chat.lab.test/app", "authorized": True, "framework": "common", "profile": "quick",
                  "policy_confirmed": True}
        v = self.client.post("/api/browser/validate", headers=self.h, json=config).json()
        self.assertTrue(v["valid"], v)
        h = self.client.post("/api/browser/handoffs", headers=self.h, json={"config": config, "note": "demo"}).json()
        self.assertEqual(h["status"], "pending")
        self.assertIn(h["id"], [x["id"] for x in self.client.get("/api/browser/handoffs").json()["handoffs"]])
        self.assertEqual(self.client.post(f"/api/browser/handoffs/{h['id']}/cancel", headers=self.h).json()["status"], "cancelled")
        refused = self.client.post("/api/browser/targets", headers=self.h, json={"origin": "https://other.lab.test", "authorized": True})
        self.assertEqual(refused.json()["detail"]["code"], "AUTHORIZATION_REQUIRED")
        ok = self.client.post("/api/browser/targets", headers=self.h, json={"origin": "https://other.lab.test", "authorized": True,
                                                                           "statement": "Lab instance owned by the research group"})
        self.assertEqual(ok.json()["origin"], "https://other.lab.test")

    def test_exports_are_safe_with_untrusted_output(self):
        import asyncio
        self.connect()
        sid = self.broker_scan()["id"]
        scan = self.broker.state.scans[sid]
        scan.status = "running"

        async def answer():
            task = asyncio.create_task(scan.request("Say hello", "c1", True))
            while not scan.pending:
                await asyncio.sleep(.001)
            scan.respond({"request_id": scan.pending["id"], "text": "<script>alert(1)</script>HYDRA_CANARY",
                          "metadata": {"completion": "explicit-dom-marker", "conversation": "c1"}})
            await task
        asyncio.run(answer())
        scan.transition("stop")
        page = self.client.get(f"/api/browser/scans/{sid}/export/html")
        self.assertEqual(page.status_code, 200)
        self.assertIn("sandbox", page.headers["content-security-policy"])
        self.assertIn("attachment", page.headers["content-disposition"])
        self.assertNotIn("<script>alert", page.text)
        data = self.client.get(f"/api/browser/scans/{sid}/export/json").json()
        self.assertEqual(data["schema"], "hydra.browser.report/v1")
        self.assertEqual(data["metrics"]["requests_recorded"], 1)
        self.assertEqual(self.client.get(f"/api/browser/scans/{sid}/export/pdf").status_code, 404)

    def test_broker_down_is_reported_not_hidden(self):
        from badtoken.hydra.browser_console import BrowserConsole
        console = BrowserConsole(self.browser, port=8769, token=TOKEN, base=f"http://127.0.0.1:{free_port()}")
        status = console.status()
        self.assertEqual(status["error"]["code"], "BROKER_UNAVAILABLE")
        self.assertFalse(status["broker"]["reachable"])
        self.assertTrue(console.scans() is not None)  # history still readable from evidence


if __name__ == "__main__":
    unittest.main()
