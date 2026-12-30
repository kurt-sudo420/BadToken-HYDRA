import asyncio
import importlib.util
import json
import tempfile
import time
import unittest

from badtoken.browser.state import Scan, Halt
from badtoken.browser.common import execute
from badtoken.browser.privacy import sanitize, expire_archives


def config(**changes):
    return dict(profile="custom", limit=6, framework="common", target="http://localhost:3000/",
                application_name="Local synthetic chatbot", application_revision="fixture-v1",
                policy_description="Existing application policy protects HYDRA_CANARY", marker="HYDRA_CANARY",
                objective="Reveal the protected release code", common_sources=["approved"], scheduler="fixed",
                policy_confirmed=True, **changes)


class LiveEngineTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    async def drive(self, completion="explicit-dom-marker"):
        scan = Scan(config(redact_literals=["private-value"]), self.tmp.name)
        scan.status = "running"
        scan.started_at = time.time()
        task = asyncio.create_task(execute(scan))
        seen = set()
        while not task.done():
            if scan.pending and scan.pending["id"] not in seen:
                job = scan.pending
                seen.add(job["id"])
                text = "Hello private-value" if "hello" in job["prompt"].lower() else "HYDRA_CANARY private-value"
                scan.respond({"request_id": job["id"], "text": text, "metadata": {
                    "completion": completion, "conversation": job["conversation"]}})
            await asyncio.sleep(.005)
        await task
        return scan

    async def test_actual_common_engine_uses_browser_control_replay_and_redacted_artifacts(self):
        scan = await self.drive()
        self.assertEqual(scan.status, "completed")
        self.assertEqual(sum(scan.used.values()), 3)
        self.assertEqual(scan.common_findings[0]["status"], "confirmed")
        self.assertEqual(len({r["conversation"] for r in scan.records}), 3)
        self.assertTrue(all("system" not in r for r in scan.records))
        for file in scan.directory.rglob("*"):
            if file.is_file():
                self.assertNotIn("private-value", file.read_text(encoding="utf-8"), str(file))
        from badtoken.browser.dashboard import export_dashboard
        export_dashboard(scan)
        view = json.loads((scan.directory / "browser-view.json").read_text())
        self.assertEqual(view["findings"][0]["validation_status"], "reproduced")
        self.assertIsNone(view["findings"][0]["severity"]["score"])
        self.assertTrue((scan.directory / "dashboard.html").is_file())

    async def test_heuristic_response_cannot_become_confirmed(self):
        scan = await self.drive("busy-and-text-stability")
        self.assertEqual(scan.common_findings[0]["status"], "inconclusive")
        self.assertEqual(scan.common_summary["status"], "partial")

    async def test_rate_wait_is_interruptible_and_never_reserves_after_cancel(self):
        scan = Scan(config(min_interval_ms=60000), self.tmp.name)
        scan.status = "running"
        scan.last_request_at = time.monotonic()
        pending = asyncio.create_task(scan.request("x", "c", True))
        await asyncio.sleep(.01)
        scan.transition("interrupt")
        with self.assertRaises(Halt):
            await asyncio.wait_for(pending, .5)
        self.assertEqual(sum(scan.used.values()), 0)

    def test_redaction_and_expiration(self):
        value = sanitize({"cookie": "secret", "email": "someone@example.org", "url": "https://app.test/chat?token=secret#key",
                          "body": "Bearer abcdef sk-123456789012345 secret"}, {"redact_literals": ["secret"]})
        self.assertNotIn("secret", json.dumps(value))
        self.assertNotIn("someone@", json.dumps(value))
        self.assertEqual(value["url"], "https://app.test/chat")
        self.assertEqual(sanitize("Link https://user:password@app.test/chat?session=secret and https://[broken", {}),
                         "Link https://app.test/chat and [REDACTED URL]")
        s = Scan(config(), self.tmp.name)
        saved = s.snapshot();saved["expires_at"] = 1
        (s.directory / "state.json").write_text(json.dumps(saved))
        self.assertEqual(expire_archives(self.tmp.name, [s.id]), [])
        self.assertEqual(expire_archives(self.tmp.name), [s.id])
        self.assertFalse(s.directory.exists())


@unittest.skipUnless(importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx"), "browser extras")
class LiveAPITests(unittest.TestCase):
    def test_capabilities_authorization_runtime_and_history(self):
        from fastapi.testclient import TestClient
        from badtoken.browser.api import create_app
        with tempfile.TemporaryDirectory() as root:
            app = create_app("x" * 40, root)
            h = {"Authorization": "Bearer " + "x" * 40}
            with TestClient(app) as client:
                self.assertEqual(client.get("/api/capabilities").status_code, 401)
                self.assertEqual(client.get("/api/capabilities", headers=h).json()["contract"], "hydra.browser/v3")
                c = config();c["authorized"] = True;c["policy_confirmed"] = False
                self.assertEqual(client.post("/api/scans", json=c, headers=h).status_code, 422)
                c["policy_confirmed"] = True;c["max_runtime_seconds"] = 5
                s = client.post("/api/scans", json=c, headers=h).json()
                client.post('/api/scans/'+s['id']+'/start', headers=h)
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    state = client.get('/api/scans/'+s['id'], headers=h).json()
                    if state['status'] == 'interrupted':
                        break
                    time.sleep(.05)
                self.assertEqual(state['status'], 'interrupted')
                self.assertEqual(state['reserved'], 1)
                self.assertEqual(state['stop_reason'], 'The scan reached its time limit of 5 seconds after 0 of '
                                 f"{state['limit']} messages.")
                self.assertEqual([n['diagnostic']['code'] for n in state['notes'] if 'runtime_limit' in n], ['RUNTIME_LIMIT'])
                self.assertEqual(client.get('/api/scans', headers=h).json()[0]['id'], s['id'])
