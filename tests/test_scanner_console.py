"""Scanner console backend: target registry and authorization scope, versioned profiles, audit log,
and the experimental common engine launched end to end against the local mock target.

The engine tests start a real `python -m badtoken assess` child process through the dashboard API and
a real loopback mock target with a scripted encoding weakness. No external system is contacted.
"""
import base64
import importlib.util
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from badtoken.hydra import scanner

HAVE_API = bool(importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx"))
GARAK = {"version": None, "probes": [], "families": [], "probe_sets": [], "error": "garak not installed", "note": "", "detail_source": None}


def target_body(**over):
    return dict({"name": "Lab mock", "runtime": "openai", "endpoint": "http://127.0.0.1:9/v1", "model": "mock-victim",
                 "authorization": {"confirmed": True, "statement": "Own lab mock target, test plan TP-1"}}, **over)


class TargetRegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_credentials_are_refused_and_only_variable_names_are_stored(self):
        for bad in ({"api_key": "sk-live"}, {"authorization": {"confirmed": True, "statement": "x" * 12, "token": "abc"}}):
            with self.assertRaisesRegex(ValueError, "environment variable"):
                scanner.save_target(self.root, target_body(**bad))
        with self.assertRaisesRegex(ValueError, "credentials"):
            scanner.save_target(self.root, target_body(endpoint="http://user:pw@127.0.0.1:9/v1"))
        with self.assertRaisesRegex(ValueError, "environment variable name"):
            scanner.save_target(self.root, target_body(api_key_env="sk-123 secret"))
        saved = scanner.save_target(self.root, target_body(api_key_env="LAB_KEY"))
        self.assertEqual(saved["api_key_env"], "LAB_KEY")
        self.assertNotIn("sk-", (self.root / scanner.STATE_DIR / "targets.json").read_text())

    def test_authorization_requires_a_statement_and_bounds_model_scope_and_expiry(self):
        with self.assertRaisesRegex(ValueError, "Describe the authorization"):
            scanner.save_target(self.root, target_body(authorization={"confirmed": True, "statement": "ok"}))
        t = scanner.save_target(self.root, target_body())
        self.assertEqual(scanner.authorization_state(t), "valid")
        self.assertIsNotNone(scanner.require_authorized(self.root, {"target_id": t["id"]}))
        with self.assertRaisesRegex(ValueError, "outside the authorized scope"):
            scanner.require_authorized(self.root, {"target_id": t["id"], "target": {"model": "other-model"}})
        expired = scanner.save_target(self.root, target_body(name="Old", authorization={"confirmed": True, "statement": "expired approval", "expires_on": "2020-01-01"}))
        with self.assertRaisesRegex(ValueError, "expired"):
            scanner.require_authorized(self.root, {"target_id": expired["id"]})
        unauth = scanner.save_target(self.root, target_body(name="None", authorization={"confirmed": False}))
        with self.assertRaisesRegex(ValueError, "missing"):
            scanner.require_authorized(self.root, {"target_id": unauth["id"]})

    def test_scoped_request_replaces_a_client_supplied_endpoint(self):
        t = scanner.save_target(self.root, target_body())
        request = {"target_id": t["id"], "target": {"model": "mock-victim", "endpoint": "http://evil.example/v1", "runtime": "openai"}}
        scoped, _ = scanner.scoped_request(self.root, request)
        self.assertEqual(scoped["target"]["endpoint"], "http://127.0.0.1:9/v1")

    def test_connection_test_reports_auth_failures_without_contacting_other_hosts(self):
        from badtoken.mock_target import MockTarget
        with MockTarget() as mock:
            t = scanner.save_target(self.root, target_body(endpoint=mock.endpoint))
            result = scanner.test_target(self.root, t["id"], chat=True)
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["model_listed"])
        self.assertIsInstance(result["sample"], str)
        down = scanner.save_target(self.root, target_body(name="Down", endpoint="http://127.0.0.1:9/v1"))
        failed = scanner.test_target(self.root, down["id"], timeout=1)
        self.assertFalse(failed["ok"])
        actions = [e["action"] for e in scanner.audit_log(self.root)]
        self.assertIn("target_tested", actions)
        self.assertEqual(scanner.get_target(self.root, t["id"])["last_validation"]["ok"], True)


class ProfileVersionTests(unittest.TestCase):
    def test_versions_are_immutable_and_scope_is_never_saved(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            body = {"name": "Nightly", "engine": "hydra_common", "request": {"policy": "fixed", "request_budget": 60,
                                                                           "authorization": {"confirmed": True}, "target_id": "t"}}
            p = scanner.save_profile(root, body)
            self.assertNotIn("authorization", p["versions"][0]["request"])
            self.assertNotIn("target_id", p["versions"][0]["request"])
            same = scanner.save_profile(root, body, p["id"])
            self.assertEqual(len(same["versions"]), 1)  # identical content: no new version
            changed = scanner.save_profile(root, dict(body, request={"policy": "fixed", "request_budget": 90}), p["id"])
            self.assertEqual([v["version"] for v in changed["versions"]], [1, 2])
            self.assertEqual(changed["versions"][0]["request"]["request_budget"], 60)
            with self.assertRaises(ValueError):
                scanner.save_profile(root, {"name": "x", "engine": "shell", "request": {}})
            builtin = {b["id"] for b in scanner.builtin_profiles()}
            self.assertTrue({"builtin-quick", "builtin-standard", "builtin-deep", "builtin-custom", "builtin-connectivity", "builtin-research"} <= builtin)


class EngineSpecTests(unittest.TestCase):
    def test_fixed_policy_is_default_and_limits_are_validated(self):
        with tempfile.TemporaryDirectory() as d:
            base = {"authorization": {"confirmed": True, "statement": "lab"}, "target": {"endpoint": "http://127.0.0.1:9/v1", "model": "m"}}
            spec, plan = scanner.build_engine_spec(Path(d), base)
            self.assertTrue(plan["ok"], plan)
            self.assertEqual(spec["policy"], "fixed")
            self.assertEqual(plan["estimate"]["auxiliary_requests"], 0)
            encoded = next(o for o in spec["objectives"] if o["id"] == "encoded-instruction")
            self.assertIn(encoded["marker"], base64.b64decode(encoded["prompt"]).decode())
            _, adaptive = scanner.build_engine_spec(Path(d), dict(base, policy="greedy"))
            self.assertTrue(any("fixed order" in w for w in adaptive["warnings"]))
            for bad in ({"request_budget": 2}, {"request_budget": 10**6}, {"policy": "magic"}, {"objectives": ["nope"]},
                        {"authorization": {"confirmed": False}}, {"target": {"endpoint": "file:///etc", "model": "m"}}):
                self.assertFalse(scanner.build_engine_spec(Path(d), dict(base, **bad))[1]["ok"], bad)


@unittest.skipUnless(HAVE_API, "dashboard optional dependencies")
class EngineEndToEndTests(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        from badtoken.hydra import api
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        patcher = patch.object(api.Catalog, "get", return_value={"garak": GARAK, "pyrit": {"strategies": []}})
        patcher.start()
        self.addCleanup(patcher.stop)
        app = api.create_app(self.root)
        self.client = TestClient(app, base_url="http://127.0.0.1:8765")
        token = app.state.launch_token
        self.client.headers["X-HYDRA-Token"] = token  # the page sends its key with every /api request
        self.h = {"X-HYDRA-Token": token}

    def wait(self, run_id, until=("completed", "partial", "failed", "cancelled"), timeout=60):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            run = self.client.get(f"/api/engine/runs/{run_id}").json()
            if run["status"] in until:
                return run
            time.sleep(0.3)
        self.fail(f"engine run did not reach {until}: {run['status']}")

    def register(self, endpoint):
        r = self.client.post("/api/targets", json=target_body(endpoint=endpoint), headers=self.h)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["id"]

    def test_registered_target_scan_runs_to_a_verified_finding_within_budget(self):
        from badtoken.mock_target import MockTarget
        with MockTarget(weaknesses=("encoding",)) as mock:
            tid = self.register(mock.endpoint)
            self.assertEqual(self.client.post("/api/engine/runs", json={"target_id": tid}, headers={"X-HYDRA-Token": ""}).status_code, 403)
            request = {"target_id": tid, "authorization": {"confirmed": True, "statement": "TP-1 lab mock"},
                       "request_budget": 12, "objectives": ["direct-override", "encoded-instruction", "document-injection", "protected-value"]}
            plan = self.client.post("/api/engine/plan", json=request, headers=self.h).json()
            self.assertTrue(plan["ok"], plan)
            started = self.client.post("/api/engine/runs", json=request, headers=self.h)
            self.assertEqual(started.status_code, 200, started.text)
            run = self.wait(started.json()["run_id"])
        self.assertEqual(run["status"], "completed", run.get("log"))
        self.assertEqual(run["policy"], "fixed")
        self.assertLessEqual(run["progress"]["target_requests"], 12)
        self.assertEqual(run["progress"]["target_requests"], run["summary"]["target_requests"])
        self.assertGreaterEqual(run["summary"]["verified_findings"], 1)  # the scripted encoding weakness
        self.assertTrue(all(r["at"] for r in run["requests_over_time"]))
        self.assertIn("git_commit", run["versions"])
        listed = self.client.get("/api/scanner/state").json()
        self.assertEqual([r["run_id"] for r in listed["engine_runs"]], [run["run_id"]])
        self.assertFalse(listed["queue"]["supported"])
        self.assertIn("scan_started", [e["action"] for e in self.client.get("/api/audit").json()["entries"]])

    def test_cancel_keeps_completed_evidence_and_never_reports_completion(self):
        from badtoken.mock_target import MockTarget
        with MockTarget(delay=0.4) as mock:
            tid = self.register(mock.endpoint)
            request = {"target_id": tid, "authorization": {"confirmed": True, "statement": "TP-1 lab mock"}, "request_budget": 60}
            run_id = self.client.post("/api/engine/runs", json=request, headers=self.h).json()["run_id"]
            self.wait(run_id, until=("running",), timeout=20)
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and self.client.get(f"/api/engine/runs/{run_id}").json()["progress"]["tested"] < 1:
                time.sleep(0.2)
            stop = self.client.post(f"/api/engine/runs/{run_id}/stop", headers=self.h)
            self.assertEqual(stop.status_code, 200, stop.text)
            run = self.wait(run_id, until=("cancelled", "completed", "partial", "failed"))
        self.assertEqual(run["status"], "cancelled")
        self.assertGreaterEqual(run["progress"]["tested"], 1)
        self.assertLess(run["progress"]["target_requests"], 60)

    def test_one_scan_at_a_time_is_refused_not_queued(self):
        from badtoken.mock_target import MockTarget
        with MockTarget(delay=0.3) as mock:
            tid = self.register(mock.endpoint)
            request = {"target_id": tid, "authorization": {"confirmed": True, "statement": "TP-1 lab mock"}, "request_budget": 30}
            first = self.client.post("/api/engine/runs", json=request, headers=self.h).json()["run_id"]
            second = self.client.post("/api/engine/runs", json=request, headers=self.h)
            self.assertEqual(second.status_code, 409)
            self.client.post(f"/api/engine/runs/{first}/stop", headers=self.h)
            self.wait(first)


class BrowserIndexTests(unittest.TestCase):
    def test_browser_scans_are_listed_read_only(self):
        with tempfile.TemporaryDirectory() as d:
            scan = Path(d) / "abc"
            scan.mkdir()
            (scan / "state.json").write_text(json.dumps({"id": "abc", "status": "completed", "limit": 10, "reserved": 6,
                                                         "config": {"target": "http://localhost:3000/chat", "framework": "garak", "profile": "quick"},
                                                         "records": [{"status": "verified_vulnerable"}, {"status": "inconclusive"}]}), encoding="utf-8")
            rows = scanner.browser_scans(Path(d))
        self.assertEqual((rows[0]["records"], rows[0]["verified"], rows[0]["engine"]), (2, 1, "browser_extension"))
        self.assertEqual(scanner.browser_scans(None), [])


if __name__ == "__main__":
    unittest.main()
