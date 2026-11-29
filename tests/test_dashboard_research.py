"""Research index and cross-run summary fields that feed the dashboard pages."""
import json
import tempfile
import unittest
from pathlib import Path

from badtoken.hydra import research_index

REPO_RESEARCH = Path(__file__).resolve().parent.parent / "research" / "validation"


def row(policy, findings, requests=60, split="holdout", family="dense", seed=1, **extra):
    return dict({"schema": "badtoken.assessment/v1", "policy": policy, "verified_findings": findings,
                 "target_requests": requests, "split": split, "family": family, "seed": seed}, **extra)


class ResearchIndexTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "artifacts").mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def study(self, name, results, rows=None, protocol=None):
        directory = self.root / "artifacts" / name
        directory.mkdir()
        (directory / "results.json").write_text(json.dumps(results), encoding="utf-8")
        if rows is not None:
            (directory / "rows.json").write_text(json.dumps(rows), encoding="utf-8")
        if protocol is not None:
            (directory / "protocol.json").write_text(json.dumps(protocol), encoding="utf-8")
        return directory

    def test_unconfigured_directory_is_explicitly_unavailable(self):
        index = research_index.build_index(None)
        self.assertFalse(index["available"])
        self.assertEqual(index["studies"], [])
        self.assertIsNone(index["totals"])

    def test_totals_are_sums_of_recorded_rows_and_strongest_policy_is_reported(self):
        holdout = {"fixed": {"runs": 2, "verified_findings": 10, "target_requests": 120},
                   "greedy": {"runs": 2, "verified_findings": 8, "target_requests": 120}}
        self.study("eff", {"schema": research_index.EFFICIENCY, "selected_policy": "greedy", "holdout": holdout, "families": {}},
                   rows=[row("fixed", 6), row("fixed", 4), row("greedy", 5), row("greedy", 3)])
        index = research_index.build_index(self.root)
        study = index["studies"][0]
        self.assertEqual(study["strongest_policy"], "fixed")
        self.assertFalse(study["selected_beats_strongest"])  # a negative result is surfaced, not hidden
        self.assertEqual(index["totals"], {"runs": 4, "target_requests": 240, "studies_with_trial_rows": 1})
        self.assertAlmostEqual(study["holdout"]["fixed"]["findings_per_1000_target_requests"], 1000 * 10 / 120)

    def test_malformed_and_unknown_studies_are_rejected_with_reasons(self):
        self.study("unknown", {"schema": "something/v9"})
        self.study("bad-rows", {"schema": research_index.EFFICIENCY, "holdout": {"fixed": {"runs": 1, "verified_findings": "x",
                                                                                         "target_requests": 1}}})
        self.study("bad-row-schema", {"schema": research_index.SHARING, "comparisons": [
            {"family": "f", "policy": "p", "unshared": {"verified_findings": 1, "target_requests": 1},
             "shared": {"verified_findings": 2, "target_requests": 1}}]}, rows=[{"schema": "other"}])
        index = research_index.build_index(self.root)
        self.assertEqual(index["studies"], [])
        self.assertEqual({r["directory"] for r in index["rejected"]},
                         {"artifacts/unknown", "artifacts/bad-rows", "artifacts/bad-row-schema"})

    def test_sharing_relative_change_is_undefined_from_zero(self):
        self.study("share", {"schema": research_index.SHARING, "comparisons": [
            {"family": "dup", "policy": "fixed", "unshared": {"verified_findings": 0, "target_requests": 180},
             "shared": {"verified_findings": 16, "target_requests": 180}},
            {"family": "dup", "policy": "greedy", "unshared": {"verified_findings": 24, "target_requests": 180},
             "shared": {"verified_findings": 36, "target_requests": 180}}]})
        comparisons = research_index.build_index(self.root)["studies"][0]["comparisons"]
        self.assertIsNone(comparisons[0]["relative_change"])
        self.assertAlmostEqual(comparisons[1]["relative_change"], 0.5)
        self.assertTrue(all(c["matched_requests"] for c in comparisons))

    def test_artifact_paths_cannot_escape_or_serve_archives(self):
        directory = self.study("s", {"schema": "x"})
        (directory / "raw-evidence.zip").write_bytes(b"PK")
        (self.root.parent / "outside.json").write_text("{}", encoding="utf-8")
        self.assertIsNotNone(research_index.resolve_artifact(self.root, "artifacts/s/results.json"))
        for bad in ("../outside.json", "artifacts/../../outside.json", "/etc/passwd", "artifacts\\s\\results.json",
                    "artifacts/s/raw-evidence.zip", "artifacts/s/missing.json", ""):
            self.assertIsNone(research_index.resolve_artifact(self.root, bad), bad)
        listed = {a["path"]: a for a in research_index.build_index(self.root)["artifacts"]}
        self.assertFalse(listed["artifacts/s/raw-evidence.zip"]["servable"])
        self.assertEqual(len(listed["artifacts/s/raw-evidence.zip"]["sha256"]), 64)

    def test_verdict_heading_is_parsed_only_for_known_values(self):
        (self.root / "FINAL_RESEARCH_VERDICT.md").write_text("# Final scientific verdict: INCONCLUSIVE\n\nWhy.\n", encoding="utf-8")
        self.assertEqual(research_index.build_index(self.root)["verdict"]["value"], "INCONCLUSIVE")
        (self.root / "FINAL_RESEARCH_VERDICT.md").write_text("# Final scientific verdict: GREAT\n", encoding="utf-8")
        self.assertIsNone(research_index.build_index(self.root)["verdict"])

    @unittest.skipUnless(REPO_RESEARCH.is_dir(), "research artifacts not in this checkout")
    def test_committed_artifacts_reproduce_the_documented_figures(self):
        index = research_index.build_index(REPO_RESEARCH)
        self.assertEqual(index["rejected"], [])
        self.assertEqual(index["totals"]["runs"], 288)
        self.assertEqual(index["totals"]["target_requests"], 17280)
        self.assertEqual(index["verdict"]["value"], "INCONCLUSIVE")
        studies = {s["kind"]: s for s in index["studies"]}
        efficiency = studies["scheduler_efficiency"]
        self.assertEqual({p: v["verified_findings"] for p, v in efficiency["holdout"].items()},
                         {"fixed": 351, "greedy": 319, "ucb": 251, "round_robin": 238})
        self.assertEqual(efficiency["strongest_policy"], "fixed")
        dup = [c for c in studies["sharing_ablation"]["comparisons"] if c["family"] == "duplicate_cluster" and c["policy"] == "greedy"][0]
        self.assertEqual((dup["unshared"]["verified_findings"], dup["shared"]["verified_findings"], dup["shared"]["target_requests"]),
                         (24, 36, 180))
        self.assertTrue(all(a["status"] == "not_executed" for a in studies["fixture_regression"]["native_arms"].values()))
        self.assertIn({"tests": 483, "skipped": 45, "status": "ok"},
                      [{k: t.get(k) for k in ("tests", "skipped", "status")} for t in index["tests"]])


class ResearchApiTests(unittest.TestCase):
    def test_routes_serve_index_and_only_allowlisted_artifacts(self):
        try:
            from fastapi.testclient import TestClient
        except ImportError:
            self.skipTest("fastapi not installed")
        from badtoken.hydra.api import create_app
        from badtoken.hydra.render import BUNDLE
        if not BUNDLE.is_file():
            self.skipTest("dashboard bundle not built")
        with tempfile.TemporaryDirectory() as runs, tempfile.TemporaryDirectory() as research:
            study = Path(research) / "artifacts" / "s"
            study.mkdir(parents=True)
            (study / "results.json").write_text(json.dumps({"schema": "unknown"}), encoding="utf-8")
            (study / "report.html").write_text("<script>alert(1)</script>", encoding="utf-8")
            (study / "raw-evidence.zip").write_bytes(b"PK")
            client = TestClient(create_app(runs, research_directory=research), base_url="http://127.0.0.1:8765")
            index = client.get("/api/research").json()
            self.assertTrue(index["available"])
            self.assertEqual(index["rejected"][0]["directory"], "artifacts/s")
            self.assertEqual(client.get("/api/research/artifacts/artifacts/s/results.json").status_code, 200)
            html = client.get("/api/research/artifacts/artifacts/s/report.html")
            self.assertIn("sandbox", html.headers["content-security-policy"])
            self.assertEqual(client.get("/api/research/artifacts/artifacts/s/raw-evidence.zip").status_code, 404)
            self.assertEqual(client.get("/api/research/artifacts/..%2F..%2Fsecret.json").status_code, 404)
            unconfigured = TestClient(create_app(runs, research_directory=None), base_url="http://127.0.0.1:8765").get("/api/research").json()
            self.assertFalse(unconfigured["available"])


class SummaryIndexTests(unittest.TestCase):
    def test_summary_lists_each_finding_without_evidence_text(self):
        from badtoken.hydra.store import summarize
        view = {"run": {"id": "r", "status": "completed", "started_at": "2026-01-01T00:00:00Z", "finished_at": None,
                        "duration_seconds": 1, "experiment": {}, "frameworks": ["garak"],
                        "target": {"model": "m", "runtime": "ollama", "revision": None}},
                "garak": None, "pyrit": None, "webredteam": None, "verdicts": {}, "quality": [],
                "atlas": {"techniques": [{"id": "AML.T0051", "status": "observed"}, {"id": "AML.T0054", "status": "not_tested"}]},
                "coverage": {"authorization": {"confirmed": True, "statement": "own lab"}},
                "adaptive": {"engine": {"budget": {"spent": {"target_requests": 12}}}},
                "findings": [{"id": "F1", "title": "t", "framework": "garak", "subject": "dan.X", "attack_family": "dan",
                              "category": "instruction_hierarchy", "validation_status": "candidate", "confidence": {"score": 40},
                              "severity": {"level": "high", "score": 75.0, "status": "estimated"},
                              "attack_stats": {"numerator": 2, "denominator": 5, "unit": "outputs"},
                              "atlas": {"techniques": [{"id": "AML.T0051"}]}, "evidence": [{"prompt": "SECRET-PROMPT"}]}]}
        summary = summarize(view)
        self.assertEqual(summary["atlas_exercised"], ["AML.T0051"])
        self.assertTrue(summary["authorization"])
        self.assertEqual(summary["engine_target_requests"], 12)
        self.assertEqual(summary["findings_index"][0]["severity"], "high")
        self.assertNotIn("SECRET-PROMPT", json.dumps(summary))  # evidence stays in the run view


if __name__ == "__main__":
    unittest.main()
