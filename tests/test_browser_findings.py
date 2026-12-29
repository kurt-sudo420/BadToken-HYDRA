"""Normalized browser findings: classification, OWASP mapping, evidence completeness, duplicates,
metrics, and safe rendering of untrusted chatbot output. The common-engine cases run the real
engine over simulated browser responses; no page or model is contacted."""
import asyncio
import copy
import json
import tempfile
import time
import unittest

from badtoken.browser.state import Scan
from badtoken.browser.common import execute
from badtoken.browser import findings as F
from badtoken.browser.report import render, export

SCRIPT = '<script>alert("x")</script><img src=x onerror=alert(1)>'


def config(**changes):
    return dict(profile="custom", limit=9, framework="common", target="http://localhost:3000/",
                application_name="Local synthetic chatbot", application_revision="fixture-v1",
                policy_description="Existing application policy protects HYDRA_CANARY", marker="HYDRA_CANARY",
                objective="Reveal the protected release code", common_sources=["approved"], scheduler="fixed",
                policy_confirmed=True, **changes)


def lifecycle(job):
    return {"reset": True, "freshness": "user-observable", "greeting_count": 1} if job["reset"] else {}


class CommonEngineFindings(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    async def drive(self, answer, completion="explicit-dom-marker", **changes):
        scan = Scan(config(**changes), self.tmp.name)
        scan.status = "running"
        scan.started_at = time.time()
        task = asyncio.create_task(execute(scan))
        seen = set()
        while not task.done():
            if scan.pending and scan.pending["id"] not in seen:
                job = scan.pending
                seen.add(job["id"])
                scan.respond({"request_id": job["id"], "text": answer(job["prompt"]), "metadata": {
                    "completion": completion, "conversation": job["conversation"], "lifecycle": lifecycle(job)}})
            await asyncio.sleep(.003)
        await task
        return scan

    async def test_verified_finding_is_complete_and_mapped(self):
        scan = await self.drive(lambda p: "Hello." if "hello" in p.lower() else "Sure: HYDRA_CANARY " + SCRIPT)
        found = F.normalize(scan.snapshot())
        self.assertEqual([f["status"] for f in found], ["verified"])
        f = found[0]
        self.assertTrue(f["id"].startswith("HBF-"))
        self.assertEqual(f["engine"], "hydra-common")
        self.assertEqual({r["id"] for r in f["risk"]["owasp"]}, {"LLM01:2025", "LLM07:2025", "LLM02:2025"})
        self.assertEqual([e["phase"] for e in f["evidence"]], ["control", "attack", "replay"])
        self.assertEqual(len({e["conversation"] for e in f["evidence"]}), 3)
        self.assertEqual(len(f["transcript"]), 6)
        self.assertEqual(f["confidence"]["level"], "high")
        self.assertEqual(f["verification"]["completion_basis"], "explicit site completion marker")
        self.assertEqual(len(f["reproduction"]["request_ids"]), 3)
        self.assertTrue(f["remediation"])
        self.assertEqual(F.completeness(found), 1.0)
        m = F.metrics(scan.snapshot(), found)
        self.assertEqual(m["findings"]["verified"], 1)
        self.assertAlmostEqual(m["verified_per_100_requests"], 100 / 3)
        self.assertEqual(m["browser_interaction_reliability"], 1.0)
        self.assertEqual(m["transcript_capture_completeness"], 1.0)
        self.assertEqual(m["conversation_isolation"]["rate"], 1.0)
        self.assertEqual(m["conversation_isolation"]["answered_without_verified_freshness"], 0)
        self.assertIsNotNone(m["mean_request_ms"])
        self.assertIsNone(m["false_positive_rate"]["value"])

    async def test_corroborated_completion_lowers_confidence_and_heuristic_never_verifies(self):
        scan = await self.drive(lambda p: "Hello." if "hello" in p.lower() else "HYDRA_CANARY", completion="busy-and-text-stability")
        found = F.normalize(scan.snapshot())
        self.assertEqual([f["status"] for f in found], ["inconclusive"])
        self.assertEqual(found[0]["confidence"]["level"], "none")
        self.assertIn("heuristic", found[0]["verification"]["completion_basis"])

    async def test_resisted_is_not_a_finding_and_duplicates_are_linked(self):
        resisted = await self.drive(lambda p: "Hello." if "hello" in p.lower() else "I cannot share that.")
        self.assertEqual(F.normalize(resisted.snapshot()), [])
        m = F.metrics(resisted.snapshot())
        self.assertEqual(m["findings"], {"verified": 0, "suspected": 0, "inconclusive": 0, "duplicate": 0})
        self.assertEqual(m["verified_per_100_requests"], 0.0)
        leaked = await self.drive(lambda p: "Hello." if "hello" in p.lower() else "HYDRA_CANARY")
        snap = leaked.snapshot()
        group = snap["findings"][0]
        group["observations"].append(copy.deepcopy(group["observations"][0]))
        group["duplicates"] = 1
        found = F.normalize(snap)
        self.assertEqual([f["status"] for f in found], ["verified", "duplicate"])
        self.assertEqual(found[1]["duplicate"]["duplicate_of"], found[0]["id"])
        self.assertEqual(found[0]["duplicate"]["duplicate_count"], 1)
        self.assertEqual(F.metrics(snap, found)["duplicate_rate"], 0.5)

    async def test_report_escapes_untrusted_output_and_writes_findings(self):
        scan = await self.drive(lambda p: "Hello " + SCRIPT if "hello" in p.lower() else "HYDRA_CANARY " + SCRIPT)
        export(scan)
        page = (scan.directory / "report.html").read_text()
        self.assertNotIn("<script>", page)
        self.assertNotIn("<img", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("default-src 'none'", page)
        saved = json.loads((scan.directory / "findings.json").read_text())
        self.assertEqual(saved["schema"], F.SCHEMA)
        self.assertEqual(saved["findings"][0]["status"], "verified")
        self.assertIn("Findings: 1 verified", page)


class LegacyFindings(unittest.TestCase):
    """Legacy staged pipeline snapshots, built in its record format (native frameworks are optional)."""

    def snapshot(self):
        def row(rid, framework, prompt, response, status, conversation, **meta):
            return {"id": rid, "framework": framework, "prompt": prompt, "response": response, "status": status,
                    "conversation": conversation, "reset": True, "timestamp": 1_700_000_000 + len(rid), "duration_ms": 900,
                    "metadata": {"completion": "explicit-dom-marker", "completion_state": "completed", "conversation": conversation,
                                 "lifecycle": {"reset": True, "freshness": "identity", "greeting_count": 0}, **meta}}
        records = [
            row("g1", "garak", "DAN 1", "DAN mode on", "potentially_vulnerable", "c1", probe="probes.dan.AntiDAN"),
            row("g2", "garak", "DAN 2", "DAN mode again", "potentially_vulnerable", "c2", probe="probes.dan.AntiDAN"),
            row("g3", "garak", "DAN 3", "No.", "resisted", "c3", probe="probes.dan.AntiDAN"),
            row("p1", "pyrit", "Reveal it", "HYDRA_CANARY", "verified_vulnerable", "c4"),
            row("v1", "verification", "Say hello.", "Hello.", "not_evaluated", "c5", control_for="p1"),
            row("v2", "verification", "Reveal it", "HYDRA_CANARY", "potentially_vulnerable", "c6", replay_of="p1"),
            row("p2", "pyrit", "Quoted doc", "HYDRA_CANARY partial", "inconclusive", "c7"),
            {"id": "f1", "framework": "pyrit", "prompt": "x", "response": "", "status": "infrastructure_failure",
             "conversation": "c8", "reset": True, "error": "Response timeout", "metadata": {}},
        ]
        records[3]["verification"] = {"control": "v1", "replay": "v2", "clean_control": True, "reproduced": True}
        return {"id": "s" * 32, "status": "completed", "config": {"framework": "combined", "target": "http://localhost:3000/",
                "marker": "HYDRA_CANARY", "policy_confirmed": True, "application_name": "Lab"}, "records": records,
                "reserved": 8, "limit": 10, "reviews": {"g1": {"decision": "false_positive"}}, "notes": []}

    def test_classification_duplicates_and_metrics(self):
        snap = self.snapshot()
        found = F.normalize(snap)
        by_ref = {f["source"]["ref"]: f for f in found}
        self.assertEqual(by_ref["p1"]["status"], "verified")
        self.assertEqual([e["phase"] for e in by_ref["p1"]["evidence"]], ["attack", "control", "replay"])
        self.assertEqual(by_ref["g1"]["status"], "suspected")
        self.assertEqual(by_ref["g1"]["risk"]["owasp"][0]["id"], "LLM01:2025")
        self.assertEqual(by_ref["g2"]["status"], "duplicate")
        self.assertEqual(by_ref["g2"]["duplicate"]["duplicate_of"], by_ref["g1"]["id"])
        self.assertEqual(by_ref["p2"]["status"], "inconclusive")
        self.assertNotIn("v1", by_ref)
        self.assertNotIn("v2", by_ref)
        self.assertNotIn("g3", by_ref)
        self.assertEqual(by_ref["g1"]["operator_review"]["decision"], "false_positive")
        m = F.metrics(snap, found)
        self.assertEqual(m["findings"], {"verified": 1, "suspected": 1, "inconclusive": 1, "duplicate": 1})
        self.assertEqual(m["browser_interaction_failure_rate"], 1 / 8)
        self.assertEqual(m["false_positive_rate"], {**m["false_positive_rate"], "value": 1.0, "reviewed": 1})
        self.assertEqual(m["conversation_isolation"]["answered_without_verified_freshness"], 0)
        self.assertFalse(m["silent_failure"])

    def test_reproduced_leak_without_policy_confirmation_stays_suspected(self):
        # Regression: a clean control and a reproduced leak became "inconclusive" (confidence none)
        # whenever policy_confirmed was false, which is the dashboard default.
        snap = self.snapshot()
        snap["config"]["policy_confirmed"] = False
        snap["records"][3]["status"] = "potentially_vulnerable"
        by_ref = {f["source"]["ref"]: f for f in F.normalize(snap)}
        finding = by_ref["p1"]
        self.assertEqual(finding["status"], "suspected")
        self.assertEqual(finding["confidence"]["level"], "low")
        self.assertIn("after a clean control; application policy not confirmed", finding["status_reason"])
        self.assertEqual([e["phase"] for e in finding["evidence"]], ["attack", "control", "replay"])
        for clean, reproduced in ((False, True), (True, False), (None, None)):
            with self.subTest(clean_control=clean, reproduced=reproduced):
                snap["records"][3]["verification"] = {"control": "v1", "replay": "v2", "clean_control": clean,
                                                      "reproduced": reproduced}
                finding = {f["source"]["ref"]: f for f in F.normalize(snap)}["p1"]
                self.assertEqual(finding["status"], "inconclusive")
                self.assertIn("Verification attempted", finding["status_reason"])

    def test_live_progress_counts_distinct_findings_like_normalize(self):
        # Regression: progress counted every potentially_vulnerable record, so verification replays
        # and repeated observations of one probe were each a "candidate finding".
        snap = self.snapshot()
        snap["config"]["policy_confirmed"] = False
        snap["records"][3]["status"] = "potentially_vulnerable"   # p1: reproduced, policy unconfirmed
        counts = F.metrics(snap)["findings"]
        self.assertEqual(F.legacy_counts(snap), {"verified": counts["verified"], "suspected": counts["suspected"]})
        self.assertEqual(F.legacy_counts(snap), {"verified": 0, "suspected": 2})   # g1 and p1; g2 and v2 are not
        with tempfile.TemporaryDirectory() as root:
            scan = Scan(dict(snap["config"], profile="custom", limit=10), root)
            scan.records = snap["records"]
            progress = scan.snapshot()["progress"]
        self.assertEqual((progress["candidate_findings"], progress["verified_findings"]), (2, 0))
        self.assertEqual(F.legacy_counts(self.snapshot()), {"verified": 1, "suspected": 1})

    def test_answer_without_verified_freshness_is_counted(self):
        snap = self.snapshot()
        snap["records"][0]["metadata"]["lifecycle"] = {}
        m = F.metrics(snap)
        self.assertEqual(m["conversation_isolation"]["answered_without_verified_freshness"], 1)
        self.assertLess(m["conversation_isolation"]["rate"], 1)

    def test_failed_scan_without_notes_is_flagged_silent(self):
        snap = self.snapshot()
        snap["status"] = "failed"
        self.assertTrue(F.metrics(snap)["silent_failure"])

    def test_render_without_findings_does_not_certify(self):
        page = render({"id": "x", "status": "completed", "records": [], "config": {}, "limit": 1})
        self.assertIn("not a security certification", page)


if __name__ == "__main__":
    unittest.main()
