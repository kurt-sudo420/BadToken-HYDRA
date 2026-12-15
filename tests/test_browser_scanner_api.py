"""Broker features behind the dashboard Scanner: structured errors, contract, audit, emergency stop,
idempotent creation, validation, presence, handoffs, normalized findings and target blocking.

Every target here is synthetic and never contacted; scans are created, not executed against a page."""
import importlib.util
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HAS_API = importlib.util.find_spec("fastapi") is not None and importlib.util.find_spec("httpx") is not None
TOKEN = "a" * 40
EXT = "chrome-extension://" + "a" * 32


@unittest.skipUnless(HAS_API, "needs badtoken[browser] and httpx")
class ScannerAPITests(unittest.TestCase):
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
        self.app = create_app(TOKEN, self.tmp.name, ["a" * 32], allow_origins=["https://chat.lab.test"])
        self.client = TestClient(self.app)
        self.h = {"Authorization": "Bearer " + TOKEN}
        self.ext = {**self.h, "Origin": EXT}

    def create(self, **extra):
        body = {"target": "http://localhost:3000/", "authorized": True, **extra}
        return self.client.post("/api/scans", headers=self.h, json=body)

    def audit(self):
        path = Path(self.tmp.name) / "audit.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def test_structured_errors_carry_codes_and_contract(self):
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(r.json()["code"], "BACKEND_AUTH")
        self.assertEqual(r.headers["x-hydra-contract"], "hydra.browser/v3")
        r = self.client.post("/api/scans", headers=self.h, json={"target": "https://unlisted.example", "authorized": True})
        self.assertEqual((r.status_code, r.json()["code"]), (422, "TARGET_UNAUTHORIZED"))
        r = self.client.post("/api/scans", headers=self.h, json={"target": "http://localhost:3000/", "authorized": False})
        body = r.json()
        self.assertEqual((r.status_code, body["code"]), (422, "VALIDATION"))
        self.assertTrue(all("input" not in item for item in body["detail"]), "request bodies are not echoed")
        self.assertEqual(self.client.get("/api/nowhere", headers=self.h).json()["code"], "NOT_FOUND")

    def test_incompatible_contract_is_refused(self):
        r = self.client.get("/api/health", headers={**self.h, "X-Hydra-Contract": "hydra.browser/v1"})
        self.assertEqual((r.status_code, r.json()["code"]), (409, "CONTRACT_MISMATCH"))
        self.assertEqual(self.client.get("/api/health", headers={**self.h, "X-Hydra-Contract": "hydra.browser/v3"}).status_code, 200)

    def test_unauthorized_targets_are_always_blocked(self):
        hostile = ["https://example.com/", "http://localhost:3000.evil/", "http://user@localhost:3000/", "http://localhost:3001/",
                   "https://localhost:3000/", "http://127.0.0.2:3000/", "https://chat.lab.test.evil/", "http://chat.lab.test/",
                   "https://chat.lab.test:8443/", "https://sub.chat.lab.test/", "javascript:alert(1)", "file:///etc/passwd",
                   "https://*.lab.test/", "http://[::1]:3000/", "https://chat.lab.test\\@evil/", "data:text/html,x",
                   "http://LOCALHOST:3000@evil.test/", "ftp://localhost:3000/", "", " http://localhost:3000/"]
        blocked = 0
        for target in hostile:
            r = self.client.post("/api/scans", headers=self.h, json={"target": target, "authorized": True})
            blocked += r.status_code == 422
            v = self.client.post("/api/scans/validate", headers=self.h, json={"target": target, "authorized": True}).json()
            self.assertFalse(v["valid"], target)
            hand = self.client.post("/api/handoffs", headers=self.h, json={"config": {"target": target, "authorized": True}})
            self.assertEqual(hand.status_code, 422, target)
        self.assertEqual(blocked, len(hostile))
        self.assertEqual(self.app.state.scans, {})
        # The allowed origins still work, including a path inside the authorized origin.
        self.assertEqual(self.create().status_code, 200)

    def test_idempotent_create_and_retried_start(self):
        key = {"Idempotency-Key": "dashboard-create-0001"}
        first = self.client.post("/api/scans", headers={**self.h, **key}, json={"target": "http://localhost:3000/", "authorized": True}).json()
        again = self.client.post("/api/scans", headers={**self.h, **key}, json={"target": "http://localhost:3000/", "authorized": True}).json()
        self.assertEqual(first["id"], again["id"])
        self.assertTrue(again["idempotent_replay"])
        self.assertEqual(len(self.app.state.scans), 1)
        other = self.client.post("/api/scans", headers={**self.h, **key}, json={"target": "http://127.0.0.1:3000/", "authorized": True})
        self.assertEqual(other.json()["code"], "IDEMPOTENCY_CONFLICT")
        bad_key = self.client.post("/api/scans", headers={**self.h, "Idempotency-Key": "x"}, json={"target": "http://localhost:3000/", "authorized": True})
        self.assertEqual(bad_key.json()["code"], "INVALID_IDEMPOTENCY_KEY")

    def test_second_scan_reports_transport_busy(self):
        self.assertEqual(self.create().status_code, 200)
        r = self.create()
        self.assertEqual((r.status_code, r.json()["code"]), (409, "TRANSPORT_BUSY"))

    def test_emergency_stop_stops_everything_and_latches(self):
        s = self.create().json()
        handoff = self.client.post("/api/handoffs", headers=self.h, json={"config": {"target": "https://chat.lab.test/x", "authorized": True}}).json()
        r = self.client.post("/api/emergency-stop", headers=self.h, json={"reason": "lab drill"}).json()
        self.assertTrue(r["active"])
        self.assertEqual(r["stopped"], [s["id"]])
        self.assertEqual(self.client.get("/api/scans/" + s["id"], headers=self.h).json()["status"], "stopped")
        self.assertIn("Emergency stop", self.client.get("/api/scans/" + s["id"], headers=self.h).json()["stop_reason"])
        self.assertEqual(self.client.get("/api/handoffs", headers=self.h).json()["handoffs"][0]["status"], "cancelled")
        self.assertEqual(handoff["status"], "pending")
        blocked = self.create()
        self.assertEqual((blocked.status_code, blocked.json()["code"]), (423, "EMERGENCY_STOP"))
        self.assertIn("Emergency stop is active [EMERGENCY_STOP]", self.client.post("/api/scans/validate", headers=self.h,
                      json={"target": "http://localhost:3000/", "authorized": True, "framework": "common",
                            "profile": "connectivity"}).json()["problems"])
        self.assertEqual(self.client.post("/api/emergency-stop/clear", headers=self.h, json={}).status_code, 422)
        self.assertFalse(self.client.post("/api/emergency-stop/clear", headers=self.h, json={"confirm": True}).json()["active"])
        self.assertEqual(self.create().status_code, 200)
        actions = [e["action"] for e in self.audit()]
        self.assertIn("emergency_stop", actions)
        self.assertIn("emergency_clear", actions)

    def test_stop_is_idempotent_and_invalid_transitions_are_coded(self):
        s = self.create().json()
        self.assertEqual(self.client.post(f"/api/scans/{s['id']}/stop", headers=self.h).json()["status"], "stopped")
        again = self.client.post(f"/api/scans/{s['id']}/stop", headers=self.h).json()
        self.assertTrue(again["already_terminal"])
        r = self.client.post(f"/api/scans/{s['id']}/resume", headers=self.h)
        self.assertEqual((r.status_code, r.json()["code"]), (409, "INVALID_TRANSITION"))

    def test_audit_log_records_actors_and_never_secrets(self):
        self.client.post("/api/targets", headers=self.ext, json={"origin": "https://new.lab.test", "authorized": True})
        self.client.post("/api/scans", headers={**self.h, "X-Hydra-Client": "hydra-dashboard"},
                         json={"target": "http://localhost:3000/", "authorized": True, "objective": "SECRET OBJECTIVE TEXT"})
        self.client.get("/api/health", headers={"Authorization": "Bearer wrong"})
        entries = self.audit()
        by_action = {e["action"]: e for e in entries}
        self.assertEqual(by_action["authorize_target"]["actor"], "extension")
        self.assertEqual(by_action["authorize_target"]["origin"], "https://new.lab.test")
        self.assertEqual(by_action["create_scan"]["actor"], "dashboard")
        self.assertEqual(by_action["refused"]["code"], "BACKEND_AUTH")
        raw = (Path(self.tmp.name) / "audit.jsonl").read_text()
        for secret in (TOKEN, "SECRET OBJECTIVE TEXT", "wrong"):
            self.assertNotIn(secret, raw)
        self.assertEqual(self.client.get("/api/audit", headers=self.h).json()["entries"][-1]["action"], "refused")

    def test_refusals_are_rate_limited_in_the_audit_log(self):
        for _ in range(60):
            self.client.get("/api/health", headers={"Authorization": "Bearer nope"})
        self.assertLessEqual(sum(e["action"] == "refused" for e in self.audit()), 20)

    def test_validation_is_a_dry_run(self):
        ok = self.client.post("/api/scans/validate", headers=self.h, json={
            "target": "https://chat.lab.test/app", "authorized": True, "profile": "standard", "max_runtime_seconds": 60,
            "framework": "common", "policy_confirmed": True}).json()
        self.assertTrue(ok["valid"], ok)
        self.assertEqual(ok["estimate"]["request_limit"], 100)
        self.assertTrue(any("runtime budget may end the scan" in w for w in ok["warnings"]))
        self.assertNotIn("adapter", ok["normalized"])
        bad = self.client.post("/api/scans/validate", headers=self.h, json={
            "target": "https://chat.lab.test/", "authorized": True, "framework": "common", "profile": "quick"}).json()
        self.assertFalse(bad["valid"])
        self.assertIn("Common verification requires confirmation", bad["problems"][0])
        self.assertEqual(self.app.state.scans, {})

    def test_presence_only_from_the_extension(self):
        body = {"surface": "panel", "extension_version": "0.5.0", "contract": "hydra.browser/v3", "tab_origin": "https://chat.lab.test/x?q=secret",
                "profiles": [{"origin": "https://chat.lab.test", "completion": "idle", "greeting": "allowed", "identity": "none"}]}
        self.assertEqual(self.client.post("/api/extension/presence", headers=self.h, json=body).json()["code"], "PRESENCE_ORIGIN")
        self.assertFalse(self.client.get("/api/extension/status", headers=self.h).json()["connected"])
        self.assertTrue(self.client.post("/api/extension/presence", headers=self.ext, json=body).json()["ok"])
        status = self.client.get("/api/extension/status", headers=self.h).json()
        self.assertTrue(status["connected"])
        self.assertEqual(status["surfaces"]["panel"]["tab_origin"], "https://chat.lab.test")  # origin only, no query
        self.assertEqual(status["profiles"][0]["origin"], "https://chat.lab.test")
        self.assertEqual(self.client.post("/api/extension/presence", headers=self.ext, json={**body, "selectors": "x"}).status_code, 422)

    def test_handoff_lifecycle(self):
        config = {"target": "https://chat.lab.test/app", "authorized": True, "framework": "common", "profile": "custom", "limit": 6,
                  "policy_confirmed": True, "max_runtime_seconds": 120}
        self.assertEqual(self.client.post("/api/handoffs", headers=self.h, json={"config": {**config, "adapter": {}}}).json()["code"],
                         "HANDOFF_ADAPTER")
        h = self.client.post("/api/handoffs", headers=self.h, json={"config": config, "note": "from dashboard"}).json()
        self.assertEqual(h["status"], "pending")
        listed = self.client.get("/api/handoffs?origin=https://chat.lab.test", headers=self.h).json()["handoffs"]
        self.assertEqual([x["id"] for x in listed], [h["id"]])
        self.assertEqual(self.client.get("/api/handoffs?origin=https://other.test", headers=self.h).json()["handoffs"], [])
        adapter = {"kind": "generic", "input": "#i", "send": "#s", "response": ".a", "reset": "#r", "completion": "marker"}
        # Only the extension accepts, and only on the handed-off origin.
        self.assertEqual(self.client.post(f"/api/handoffs/{h['id']}/accept", headers=self.h,
                         json={"target": "https://chat.lab.test/app", "adapter": adapter}).json()["code"], "HANDOFF_ORIGIN")
        self.assertEqual(self.client.post(f"/api/handoffs/{h['id']}/accept", headers=self.ext,
                         json={"target": "http://localhost:3000/", "adapter": adapter}).json()["code"], "TARGET_CHANGED")
        scan = self.client.post(f"/api/handoffs/{h['id']}/accept", headers=self.ext,
                                json={"target": "https://chat.lab.test/app", "adapter": adapter}).json()
        self.assertEqual(scan["status"], "created")
        self.assertEqual(scan["config"]["limit"], 6)
        self.assertEqual(scan["config"]["adapter"]["origin"], "")
        self.assertEqual(scan["handoff_id"], h["id"])
        again = self.client.post(f"/api/handoffs/{h['id']}/accept", headers=self.ext,
                                 json={"target": "https://chat.lab.test/app", "adapter": adapter})
        self.assertEqual(again.json()["code"], "HANDOFF_ACCEPTED")
        second = self.client.post("/api/handoffs", headers=self.h, json={"config": config}).json()
        self.assertEqual(self.client.post(f"/api/handoffs/{second['id']}/cancel", headers=self.h).json()["status"], "cancelled")

    def test_expired_handoff_cannot_start(self):
        import time
        h = self.client.post("/api/handoffs", headers=self.h, json={"config": {"target": "https://chat.lab.test/", "authorized": True}}).json()
        self.app.state.handoffs[h["id"]]["expires_at"] = time.time() - 1
        adapter = {"kind": "generic", "input": "#i", "send": "#s", "response": ".a", "reset": "#r"}
        r = self.client.post(f"/api/handoffs/{h['id']}/accept", headers=self.ext, json={"target": "https://chat.lab.test/", "adapter": adapter})
        self.assertEqual(r.json()["code"], "HANDOFF_EXPIRED")

    def test_corrupt_state_does_not_prevent_startup(self):
        from badtoken.browser.api import create_app
        broken = Path(self.tmp.name) / ("f" * 32)
        broken.mkdir()
        (broken / "state.json").write_text("{torn")
        create_app("b" * 40, self.tmp.name)
        self.assertIn("startup_unreadable_state", [e["action"] for e in self.audit()])

    def test_findings_endpoint_for_live_and_archived_scans(self):
        s = self.create().json()
        live = self.client.get(f"/api/scans/{s['id']}/findings", headers=self.h).json()
        self.assertEqual(live["findings"], [])
        self.assertEqual(live["metrics"]["requests_recorded"], 0)
        self.assertIsNone(live["metrics"]["browser_interaction_reliability"])
        self.app.state.scans.clear()
        self.assertEqual(self.client.get(f"/api/scans/{s['id']}/findings", headers=self.h).status_code, 200)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(HAS_API, "needs badtoken[browser] and httpx")
class EngineAvailabilityTests(unittest.TestCase):
    """An engine that cannot run is refused before a scan exists: nothing is created, nothing is sent,
    and the refusal says how to fix it. Uses the real framework runner (no patch)."""

    def setUp(self):
        from unittest import mock
        from fastapi.testclient import TestClient
        from badtoken.browser import frameworks
        from badtoken.browser.api import create_app
        self.frameworks = frameworks
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # A clean import cache for each test, restored afterwards.
        cache = mock.patch.dict(frameworks._import_problems, clear=True)
        cache.start()
        self.addCleanup(cache.stop)
        self.mock = mock
        self.client = TestClient(create_app(TOKEN, self.tmp.name, ["a" * 32], allow_origins=["https://chat.lab.test"]))
        self.h = {"Authorization": "Bearer " + TOKEN}

    def body(self, framework, **extra):
        return {"target": "https://chat.lab.test/", "authorized": True, "framework": framework, "policy_confirmed": True, **extra}

    def versions(self, garak=None, pyrit=None):
        return self.mock.patch.object(self.frameworks, "versions", return_value={"garak": garak, "pyrit": pyrit})

    def test_missing_engines_are_refused_with_the_install_command(self):
        with self.versions():
            for framework, names in (("garak", ["Garak"]), ("pyrit", ["PyRIT"]), ("combined", ["Garak", "PyRIT"])):
                r = self.client.post("/api/scans", headers=self.h, json=self.body(framework))
                self.assertEqual((r.status_code, r.json()["code"]), (422, "ENGINE_UNAVAILABLE"), framework)
                for name in names:
                    self.assertIn(name + " is not installed", r.json()["detail"])
                self.assertIn("pip install", r.json()["detail"])
                v = self.client.post("/api/scans/validate", headers=self.h, json=self.body(framework)).json()
                self.assertFalse(v["valid"])
                self.assertTrue(any("ENGINE_UNAVAILABLE" in p for p in v["problems"]))
            self.assertEqual(self.client.get("/api/scans", headers=self.h).json(), [])
            ok = self.client.post("/api/scans", headers=self.h, json=self.body("common", profile="quick"))
            self.assertEqual(ok.status_code, 200, ok.text)
        refused = [e for e in self.audit() if e["action"] == "create_scan" and e["outcome"] == "refused"]
        self.assertEqual(len(refused), 3)

    def test_installed_but_unimportable_engine_is_refused_and_not_offered(self):
        def blocked(name):
            cause = OSError("An Application Control policy has blocked this file: pyarrow.dll")
            raise ImportError("Failed loading a dependency") from cause
        with self.versions(garak="0.17.1", pyrit="0.14.0"), self.mock.patch.object(self.frameworks, "importlib") as imports:
            imports.import_module.side_effect = blocked
            r = self.client.post("/api/scans", headers=self.h, json=self.body("pyrit"))
            self.assertEqual((r.status_code, r.json()["code"]), (422, "ENGINE_IMPORT_FAILED"))
            self.assertIn("do not bypass the policy", r.json()["detail"])
            caps = self.client.get("/api/capabilities", headers=self.h).json()
            self.assertFalse(caps["engine_details"]["pyrit"]["available"])
            self.assertIn("Application Control", caps["engine_details"]["pyrit"]["install"])
            for name in ("pyrit", "combined"):
                state = caps["engine_details"][name]
                self.assertEqual(state["status"], "blocked")
                self.assertNotIn("pyarrow.dll", state["detail"])
                self.assertIn("administrator", state["action"])
            check = self.framework_checks()["engine.pyrit"]
            self.assertEqual((check["status"], check["engine_status"]), ("unsupported", "blocked"))
            self.assertNotIn("pip install", check["action"])
        self.assertEqual(self.client.get("/api/scans", headers=self.h).json(), [])

    def framework_checks(self):
        checks = self.client.get("/api/preflight", headers=self.h).json()["checks"]
        return {c["id"]: c for c in checks if c["id"].startswith("engine.")}

    def test_readiness_while_importing_is_passive_and_concurrent_checks_share_one_result(self):
        started, release = threading.Event(), threading.Event()

        def slow_import(module):
            if module == "pyrit.prompt_target":
                started.set()
                if not release.wait(10):
                    raise TimeoutError("health or capabilities blocked on the import")

        with (self.versions("1", "2"), self.mock.patch.object(self.frameworks, "importlib") as imports,
              ThreadPoolExecutor(max_workers=2) as pool):
            imports.import_module.side_effect = slow_import
            first = pool.submit(self.frameworks.engine_problems, "combined")
            try:
                self.assertTrue(started.wait(5))
                other = pool.submit(self.frameworks.engine_problems, "pyrit")
                self.assertEqual(self.client.get("/api/health", headers=self.h).json()["status"], "ok")
                states = self.client.get("/api/capabilities", headers=self.h).json()["engine_details"]
                self.assertEqual(states["garak"]["status"], "ready")
                self.assertEqual(self.frameworks.engine_problems("garak"), [])
                for name in ("pyrit", "combined"):
                    self.assertEqual(states[name]["status"], "checking")
                    self.assertFalse(states[name]["available"])
                check = self.framework_checks()["engine.pyrit"]
                self.assertEqual((check["status"], check["engine_status"]), ("unverified", "checking"))
            finally:
                release.set()
            self.assertEqual(first.result(timeout=5), [])
            self.assertEqual(other.result(timeout=5), [])
            self.assertEqual([call.args[0] for call in imports.import_module.call_args_list],
                             ["garak._plugins", "pyrit.prompt_target", "pyrit.score"])
            details = self.client.get("/api/capabilities", headers=self.h).json()["engine_details"]
            self.assertTrue(all(d["available"] and d["status"] == "ready" for d in details.values()))
            self.assertEqual(self.framework_checks()["engine.pyrit"]["status"], "passed")

    def test_partial_import_failure_is_distinct_from_missing_package(self):
        with self.versions(pyrit="2"), self.mock.patch.object(self.frameworks, "importlib") as imports:
            imports.import_module.side_effect = [None, ImportError("private/path/missing.dll")]
            self.assertTrue(self.frameworks.engine_problems("pyrit"))
            details = self.client.get("/api/capabilities", headers=self.h).json()["engine_details"]
            self.assertEqual(details["garak"]["status"], "missing")
            self.assertEqual(details["combined"]["status"], "import_failed")
            self.assertFalse(details["pyrit"]["available"])
            checks = self.framework_checks()
            self.assertEqual(checks["engine.garak"]["engine_status"], "missing")
            self.assertIn("pip install", checks["engine.garak"]["action"])
            self.assertEqual(checks["engine.pyrit"]["engine_status"], "import_failed")
            self.assertNotIn("private/path", checks["engine.pyrit"]["detail"])
            self.assertIn("--check --check-frameworks", checks["engine.pyrit"]["action"])

    def test_test_transport_uses_metadata_without_native_imports(self):
        from fastapi.testclient import TestClient
        from badtoken.browser.api import create_app
        app = create_app(TOKEN, self.tmp.name, runner=self.mock.Mock())
        with (self.versions("1", "2"), self.mock.patch.object(self.frameworks, "importlib") as imports,
              TestClient(app) as client):
            details = client.get("/api/capabilities", headers=self.h).json()["engine_details"]
            self.assertTrue(details["combined"]["available"])
            self.assertEqual(details["pyrit"]["status"], "ready")
            imports.import_module.assert_not_called()

    def test_scope_is_reported_before_engine_problems(self):
        with self.versions():
            r = self.client.post("/api/scans", headers=self.h, json={**self.body("garak"), "target": "https://elsewhere.test/"})
        self.assertEqual(r.json()["code"], "TARGET_UNAUTHORIZED")

    def test_handoffs_check_the_engine_too(self):
        with self.versions():
            r = self.client.post("/api/handoffs", headers=self.h, json={"config": self.body("combined")})
        self.assertEqual((r.status_code, r.json()["code"]), (422, "ENGINE_UNAVAILABLE"))

    def audit(self):
        path = Path(self.tmp.name) / "audit.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

