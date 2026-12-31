"""Dashboard scan builder API: token and origin checks, plan, launch, stop, resume, exports.

Needs FastAPI and httpx (badtoken[dashboard] + httpx); skipped otherwise. No
target is contacted: the launcher and catalog are replaced by fakes, except in
LauncherProcessTests, which starts and interrupts a real child process.
"""
import importlib.util
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

HAVE_API = bool(importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx"))
GARAK = {"version": "0.16.0", "probes": [{"name": "dan.AntiDAN", "family": "dan", "active": True, "compatible": True,
                                          "compatibility": "runs by default", "followup_category": "instruction_hierarchy"}],
         "families": [], "probe_sets": [], "error": None, "note": "", "detail_source": "test"}


def scan_request(**overrides):
    return dict({"profile": "custom", "authorization": {"confirmed": True, "statement": "ticket-7"},
                 "target": {"runtime": "openai", "model": "victim", "endpoint": "http://127.0.0.1:9/v1"},
                 "attacker": None, "garak": {"enabled": True, "probes": ["dan.AntiDAN"]},
                 "pyrit": {"enabled": True, "strategies": ["prompt_sending"], "objectives": ["direct_override"]},
                 "adaptive": {"enabled": True}}, **overrides)


@unittest.skipUnless(HAVE_API, "dashboard optional dependencies")
class ScanApiTests(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        from badtoken.hydra import api
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        patcher = patch.object(api.Catalog, "get", return_value={"garak": GARAK, "pyrit": {"strategies": []}})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.app = api.create_app(self.root)
        self.client = TestClient(self.app, base_url="http://127.0.0.1:8765")
        self.token = self.app.state.launch_token
        self.headers = {"X-HYDRA-Token": self.token}

    def test_state_changing_requests_need_the_page_token_and_the_dashboard_origin(self):
        self.assertEqual(self.client.post("/api/scans/plan", json=scan_request()).status_code, 403)
        wrong = self.client.post("/api/scans/plan", json=scan_request(), headers={"X-HYDRA-Token": "guess"})
        self.assertEqual(wrong.status_code, 403)
        cross = self.client.post("/api/scans/plan", json=scan_request(),
                                 headers=dict(self.headers, Origin="https://evil.example"))
        self.assertEqual(cross.status_code, 403)
        from fastapi.testclient import TestClient
        rebound = TestClient(self.app, base_url="http://attacker.example:8765")
        self.assertEqual(rebound.post("/api/scans/plan", json=scan_request(), headers=self.headers).status_code, 403)
        self.assertEqual(rebound.get("/api/catalog").status_code, 403)
        ok = self.client.post("/api/scans/plan", json=scan_request(),
                              headers=dict(self.headers, Origin="http://127.0.0.1:8765"))
        self.assertEqual(ok.status_code, 200, ok.text)

    def test_rebound_host_cannot_read_run_evidence(self):
        # Regression: read-only routes used to answer any Host header, so a DNS-rebinding page could read runs.
        import asyncio
        import httpx
        from fastapi.testclient import TestClient
        run = self.root / "20261120T000000Z-0000abcd"
        run.mkdir()
        (run / "manifest.json").write_text('{"status": "finished"}', encoding="utf-8")
        rebound = TestClient(self.app, base_url="http://attacker.example:8765")
        for path in ("/", "/api/runs", "/api/history", f"/api/runs/{run.name}/view",
                     f"/api/runs/{run.name}/events", f"/api/runs/{run.name}/export/json"):
            self.assertEqual(rebound.get(path).status_code, 403, path)
        self.assertEqual(self.client.get("/api/runs").status_code, 200)
        async def check_loopback():
            # Use HTTPX's ASGI transport for IPv6: some Starlette TestClient versions
            # split the authority at its first colon and fail before reaching the app.
            for loopback in ("http://localhost:8765", "http://[::1]:8765"):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url=loopback) as client:
                    self.assertEqual((await client.get("/api/runs")).status_code, 200, loopback)
        asyncio.run(check_loopback())

    def test_scan_request_cannot_redirect_the_output_directory(self):
        # Regression: 'output' let a dashboard request write a run outside the directory the dashboard monitors.
        with patch("badtoken.hydra.launcher.Launcher.start") as start:
            for path in ("/api/scans/plan", "/api/scans"):
                response = self.client.post(path, json=dict(scan_request(), output=str(self.root.parent)),
                                            headers=self.headers)
                self.assertEqual(response.status_code, 400, path)
            start.assert_not_called()

    def test_plan_reports_problems_and_never_launches(self):
        with patch("badtoken.hydra.launcher.Launcher.start") as start:
            plan = self.client.post("/api/scans/plan", json=scan_request(authorization={"confirmed": False}),
                                    headers=self.headers).json()
            self.assertFalse(plan["ok"])
            refused = self.client.post("/api/scans", json=scan_request(authorization={"confirmed": False}),
                                       headers=self.headers)
            self.assertEqual(refused.status_code, 422)
            start.assert_not_called()
        bad = self.client.post("/api/scans/plan", json={"profile": "custom", "nope": 1}, headers=self.headers)
        self.assertEqual(bad.status_code, 400)

    def test_start_records_the_authorization_with_the_config(self):
        with patch("badtoken.hydra.launcher.Launcher.start", return_value={"run_id": "r", "pid": 1, "log": "l"}) as start:
            response = self.client.post("/api/scans", json=scan_request(), headers=self.headers)
        self.assertEqual(response.status_code, 200, response.text)
        payload, config = start.call_args.args
        self.assertEqual(config["scan_authorization"], {"confirmed": True, "statement": "ticket-7"})
        self.assertEqual(config["garak"]["probes"], "dan.AntiDAN")
        self.assertEqual(config["output"], str(self.root.resolve()))
        self.assertEqual(payload["target"]["model"], "victim")

    def test_catalog_lists_custom_profile_and_launch_state(self):
        body = self.client.get("/api/catalog", headers=self.headers).json()
        self.assertTrue(body["launch"]["enabled"])
        self.assertIn("custom", [p["name"] for p in body["profiles"]])

    def test_the_access_key_travels_in_the_fragment_and_a_header_never_a_cookie(self):
        # Regression (S11-1): a 127.0.0.1 cookie is sent to every port on 127.0.0.1, so the chatbot being
        # assessed, or another account's tunnelled web app, received the key and could launch scans with it.
        from fastapi.testclient import TestClient
        other = TestClient(self.app, base_url="http://127.0.0.1:8765")  # another local user, same machine
        self.assertEqual(self.app.state.access_path, "/#access=" + self.token)
        page = other.get("/")
        self.assertNotIn(self.token, page.text)
        self.assertNotIn("set-cookie", page.headers)
        self.assertFalse(other.get("/api/catalog").json()["launch"]["enabled"])
        refused = other.post("/api/scans/plan", json=scan_request(), headers={"X-HYDRA-Token": "guess"})
        self.assertEqual(refused.status_code, 403)
        self.assertIn("access key", refused.json()["detail"])
        # A cookie with the right value is not a credential any more.
        cookie_only = other.post("/api/scans/plan", json=scan_request(), headers={"Cookie": "hydra_access=" + self.token})
        self.assertEqual(cookie_only.status_code, 403)
        self.assertTrue(other.get("/api/catalog", headers=self.headers).json()["launch"]["enabled"])
        self.assertEqual(other.get("/?access=guess", follow_redirects=False).status_code, 200)
        # The older ?access= address still works: it moves the key into the fragment and sets no cookie.
        swap = other.get("/?access=" + self.token, follow_redirects=False)
        self.assertEqual((swap.status_code, swap.headers["location"]), (303, "/#access=" + self.token))
        self.assertNotIn("set-cookie", swap.headers)

    def test_a_catalog_request_without_access_does_not_start_garak(self):
        from fastapi.testclient import TestClient
        from badtoken.hydra import api
        app = api.create_app(self.root)
        with patch.object(api.Catalog, "get") as build:
            body = TestClient(app, base_url="http://127.0.0.1:8765").get("/api/catalog").json()
        build.assert_not_called()
        self.assertIsNone(body["garak"])

    def test_a_spoofed_loopback_host_on_a_network_bind_cannot_read_loopback_only_routes(self):
        from fastapi.testclient import TestClient
        from badtoken.hydra import api
        client = TestClient(api.create_app(self.root, host="0.0.0.0"), base_url="http://127.0.0.1:8765")
        self.assertEqual(client.get("/api/targets").status_code, 403)
        self.assertEqual(client.get("/api/runs").status_code, 200, "plain run routes stay readable by design")

    def test_launch_is_disabled_off_loopback_and_with_no_launch(self):
        from fastapi.testclient import TestClient
        from badtoken.hydra import api
        for app in (api.create_app(self.root, host="0.0.0.0"), api.create_app(self.root, launch=False)):
            client = TestClient(app, base_url="http://127.0.0.1:8765")
            self.assertNotIn('name="hydra-launch-token" content=', client.get("/").text)
            self.assertFalse(client.get("/api/catalog").json()["launch"]["enabled"])
            self.assertEqual(client.post("/api/scans", json=scan_request()).status_code, 403)

    def test_exports_read_a_saved_run(self):
        run = self.root / "20261120T000000Z-0000abcd"
        run.mkdir()
        manifest = {"run_id": run.name, "status": "completed", "frameworks": ["garak"], "stages": [],
                    "config": {"target": {"model": "victim"}, "garak": {"enabled": True, "probes": "dan.AntiDAN"}}}
        (run / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        exported = self.client.get(f"/api/runs/{run.name}/export/json").json()
        self.assertEqual(exported["schema"], "hydra.findings-export/v1")
        self.assertEqual(exported["coverage"]["garak"][0]["probe"], "dan.AntiDAN")
        self.assertTrue(self.client.get(f"/api/runs/{run.name}/export/csv").text.startswith("run_id,section"))
        self.assertEqual(self.client.get(f"/api/runs/{run.name}/export/html").status_code, 404)
        self.assertEqual(self.client.get(f"/api/runs/{run.name}/export/exe").status_code, 404)
        self.assertEqual(self.client.get("/api/runs/..%2F..%2Fetc/export/json").status_code, 404)

    def test_stop_and_resume_refuse_runs_this_dashboard_does_not_own(self):
        run = self.root / "20261120T000000Z-0000abcd"
        run.mkdir()
        (run / "manifest.json").write_text(json.dumps({"run_id": run.name, "status": "completed", "stages": []}),
                                           encoding="utf-8")
        self.assertEqual(self.client.post(f"/api/runs/{run.name}/stop", headers=self.headers).status_code, 409)
        self.assertEqual(self.client.post(f"/api/runs/{run.name}/resume", headers=self.headers).status_code, 409)
        control = self.client.get(f"/api/runs/{run.name}/control").json()
        self.assertEqual((control["can_stop"], control["can_resume"]), (False, False))


class LauncherProcessTests(unittest.TestCase):
    """A real child process: stop interrupts it, and a second launch is refused while one runs."""

    def test_stop_interrupts_the_child_and_overlapping_launches_are_refused(self):
        from badtoken.hydra.launcher import Launcher
        with tempfile.TemporaryDirectory() as directory:
            launcher = Launcher(directory)
            # The same watcher badtoken's CLI starts for a launched scan.
            script = ("import os, sys, time\n"
                      "from badtoken.hydra.launcher import watch_stop_file\n"
                      "watch_stop_file(os.environ['BADTOKEN_STOP_FILE'], poll=0.1)\n"
                      # Like the pipeline, wake periodically (Garak heartbeats, PyRIT's event loop).
                      "try:\n    for _ in range(600):\n        time.sleep(0.1)\nexcept KeyboardInterrupt:\n    sys.exit(130)\n")
            process, _ = launcher._spawn("20261120T000000Z-0000abcd", [sys.executable, "-c", script], "run")
            self.addCleanup(lambda: process.poll() is None and process.kill())
            time.sleep(1.0)
            with self.assertRaisesRegex(RuntimeError, "still running"):
                launcher.start({}, {})
            launcher.stop("20261120T000000Z-0000abcd")
            self.assertEqual(process.wait(timeout=20), 130)
            self.assertFalse(launcher.running("20261120T000000Z-0000abcd"))
            with self.assertRaises(LookupError):
                launcher.stop("20261120T000000Z-0000abcd")
            # Force stop terminates a child that ignores the stop request.
            stubborn, _ = launcher._spawn("20261120T000000Z-0000abce",
                                          [sys.executable, "-c", "import time; time.sleep(60)"], "run")
            self.addCleanup(lambda: stubborn.poll() is None and stubborn.kill())
            launcher.stop("20261120T000000Z-0000abce", force=True)
            self.assertIsNotNone(stubborn.wait(timeout=20))


if __name__ == "__main__":
    unittest.main()
