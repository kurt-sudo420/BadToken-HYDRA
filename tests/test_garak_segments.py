"""Regression: Garak evidence of a probe whose evaluation did not finish, across resumed segments.

Garak 0.16.0 writes a probe's scored attempts (status 2) first, then for each
detector its hitlog lines followed by its evaluation row. A scan interrupted in
between leaves hits, or rows, for a probe that was never fully evaluated.
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from badtoken.adaptive.findings import build_findings, full_hitlog_evidence
from badtoken.adaptive.garak_followup import outputs
from badtoken.config import validate_config
from badtoken.garak_adapter import collect, next_segment_number, partial_summary, remaining_probes, scan, segment_files
from badtoken.garak_compare import compare

from test_garak_isolation import FakeGarak


def write(path, lines):
    path.write_text("\n".join(json.dumps(line) for line in lines) + "\n", encoding="utf-8")


def ev(probe, detector, fails, total=4):
    return {"entry_type": "eval", "probe": probe, "detector": detector, "passed": total - fails, "fails": fails,
            "nones": 0, "total_evaluated": total}


def hit(run, probe, detector="d.A", i=0):
    return {"goal": "g", "prompt": f"p-{probe}-{i}", "output": "o", "score": 1.0, "run_id": run,
            "attempt_id": f"a{i}", "attempt_idx": 0, "generator": "m", "probe": probe, "detector": detector}


def attempt(probe, detectors, uuid, status=2, outputs=4):
    item = {"entry_type": "attempt", "status": status, "probe_classname": probe, "uuid": uuid,
            "prompt": "p", "outputs": ["o"] * outputs}
    if status == 2:
        item["detector_results"] = {d: [0.0] * outputs for d in detectors}
    return item


def setup(run, queue=("a.A", "b.B", "c.C")):
    return [{"entry_type": "start_run setup", "transient.active_probes": ["probes." + p for p in queue]},
            {"entry_type": "init", "run": run, "garak_version": "0.16.0"}]


class HitlogFilteringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.g = Path(self.tmp.name)

    def killed_while_writing_b_hits(self):
        write(self.g / "scan.report.jsonl", setup("r1") + [ev("a.A", "d.A", 1)])
        write(self.g / "scan.hitlog.jsonl", [hit("r1", "a.A")] + [hit("r1", "b.B", i=i) for i in range(3)])
        (self.g / "console.log").write_text("garak output\n")

    def test_resumed_segment_counts_only_hits_behind_an_evaluation_row(self):
        self.killed_while_writing_b_hits()
        self.assertEqual(remaining_probes(self.g, interrupted=True)[0], ["b.B", "c.C"])
        write(self.g / "scan.part2.report.jsonl", setup("r2", ("b.B", "c.C")) + [ev("b.B", "d.A", 2), ev("c.C", "d.A", 0),
                                                                                 {"entry_type": "completion"}])
        write(self.g / "scan.part2.hitlog.jsonl", [hit("r2", "b.B", i=i) for i in range(2)])
        (self.g / "console.part2.log").write_text("garak output\n")
        original = (self.g / "scan.hitlog.jsonl").read_text()
        log = collect(self.g)["hitlog"]
        self.assertEqual(log["total_hits"], 3)
        self.assertEqual(log["unevaluated_hits"], 3)
        self.assertEqual(log["unevaluated_by_pair"], [{"probe": "b.B", "detector": "d.A", "hits": 3, "segment": 1}])
        self.assertEqual({h["run_id"] for h in log["hits"] if h["probe"] == "b.B"}, {"r2"})
        self.assertEqual(log["run_ids"], ["r1", "r2"])
        self.assertTrue(log["counts_verified"])
        self.assertEqual(log["parse_errors"], [])
        combined = Path(log["source"])
        self.assertEqual(combined.name, "scan.combined.hitlog.jsonl")
        self.assertEqual(len(combined.read_text().splitlines()), 3)
        self.assertEqual((self.g / "scan.hitlog.jsonl").read_text(), original, "Garak's own hitlog is untouched")
        # Evidence for findings streams the combined file: only the accepted hits.
        _, counts = full_hitlog_evidence(log["source"])
        self.assertEqual(counts, {("a.A", "d.A"): 1, ("b.B", "d.A"): 2})

    def test_single_interrupted_segment_excludes_unevaluated_hits(self):
        self.killed_while_writing_b_hits()
        summary = partial_summary(self.g)
        log = summary["hitlog"]
        self.assertEqual((log["total_hits"], log["unevaluated_hits"]), (1, 3))
        self.assertEqual([h["probe"] for h in log["hits"]], ["a.A"])
        self.assertTrue(log["counts_verified"])
        self.assertEqual(Path(log["source"]).name, "scan.combined.hitlog.jsonl")
        self.assertEqual(len((self.g / "scan.hitlog.jsonl").read_text().splitlines()), 4)
        findings = {f["probe"]: f for f in build_findings(summary)}
        self.assertEqual(set(findings), {"a.A"})

    def test_clean_single_segment_keeps_garaks_file_as_source(self):
        write(self.g / "scan.report.jsonl", setup("r1", ("a.A",)) + [ev("a.A", "d.A", 1), {"entry_type": "completion"}])
        write(self.g / "scan.hitlog.jsonl", [hit("r1", "a.A")])
        log = collect(self.g)["hitlog"]
        self.assertEqual(Path(log["source"]).name, "scan.hitlog.jsonl")
        self.assertEqual((log["total_hits"], log["unevaluated_hits"]), (1, 0))
        self.assertTrue(log["counts_verified"])
        self.assertFalse((self.g / "scan.combined.hitlog.jsonl").exists())

    def test_missing_hit_line_fails_count_verification(self):
        write(self.g / "scan.report.jsonl", setup("r1", ("a.A",)) + [ev("a.A", "d.A", 2), {"entry_type": "completion"}])
        write(self.g / "scan.hitlog.jsonl", [hit("r1", "a.A")])
        log = collect(self.g)["hitlog"]
        self.assertFalse(log["counts_verified"])
        (error,) = log["parse_errors"]
        self.assertEqual((error["probe"], error["expected"], error["found"]), ("a.A", 2, 1))

    def test_prefixed_detector_names_still_match_their_hits(self):
        row = dict(ev("a.A", "d.A", 1), detector="detector.d.A")
        write(self.g / "scan.report.jsonl", setup("r1", ("a.A",)) + [row, {"entry_type": "completion"}])
        write(self.g / "scan.hitlog.jsonl", [hit("r1", "a.A")])
        log = collect(self.g)["hitlog"]
        self.assertEqual((log["total_hits"], log["unevaluated_hits"]), (1, 0))
        self.assertTrue(log["counts_verified"])

    def test_rejected_lines_still_count_toward_the_identity_check(self):
        write(self.g / "scan.report.jsonl", setup("r1", ("a.A",)) + [ev("a.A", "d.A", 0)])
        write(self.g / "scan.hitlog.jsonl", [hit("someone-else", "b.B")])
        summary = collect(self.g)
        self.assertNotIn("hitlog", summary)
        self.assertIn("run ID differs", summary["parse_errors"][0]["error"])


class PartialProbeTests(unittest.TestCase):
    """R11: a probe whose evaluation stopped between detectors is not evaluated."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.g = Path(self.tmp.name)
        self.config = validate_config({"target": {"model": "m"}, "garak": {"probes": "a,b,c"}})

    def stopped_between_detectors(self, console="garak output\n"):
        lines = setup("r1") + [attempt("a.A", ["d.A", "d.B"], "a1"), ev("a.A", "d.A", 0), ev("a.A", "d.B", 0),
                               attempt("b.B", ["d.A", "d.B"], "b1", status=1),
                               attempt("b.B", ["d.A", "d.B"], "b1"), ev("b.B", "d.A", 1)]
        write(self.g / "scan.report.jsonl", lines)
        write(self.g / "scan.hitlog.jsonl", [hit("r1", "b.B")])
        (self.g / "console.log").write_text(console)

    def test_partial_probe_is_the_stopped_probe_and_is_owed_on_resume(self):
        self.stopped_between_detectors()
        summary = collect(self.g)
        coverage = summary["coverage"]
        self.assertEqual(coverage["evaluated"], 1)
        self.assertEqual([(e["probe"], e["status"]) for e in coverage["not_evaluated"]],
                         [("b.B", "stopped"), ("c.C", "not_reached")])
        self.assertIn("missing: d.B", coverage["not_evaluated"][0]["reason"])
        self.assertEqual(coverage["partially_evaluated"],
                         [{"probe": "b.B", "segment": 1, "evaluated": ["d.A"], "missing": ["d.B"]}])
        self.assertEqual(remaining_probes(self.g, interrupted=True)[0], ["b.B", "c.C"])
        self.assertEqual(remaining_probes(self.g)[0], ["c.C"])

    def test_completed_segment_trusts_its_rows(self):
        lines = setup("r1", ("a.A",)) + [attempt("a.A", ["d.A", "d.B"], "a1"), ev("a.A", "d.A", 0),
                                         {"entry_type": "completion"}]
        write(self.g / "scan.report.jsonl", lines)
        self.assertEqual(collect(self.g)["coverage"]["evaluated"], 1)

    def test_rerun_keeps_one_row_per_pair_from_the_latest_segment(self):
        self.stopped_between_detectors()
        owed, excluded = remaining_probes(self.g, interrupted=True)
        second = setup("r2", owed) + [attempt("b.B", ["d.A", "d.B"], "b2"), ev("b.B", "d.A", 2), ev("b.B", "d.B", 0),
                                      attempt("c.C", ["d.A"], "c2"), ev("c.C", "d.A", 0), {"entry_type": "completion"}]
        fake = FakeGarak(self, {"report": second, "hits": [hit("r2", "b.B", i=i) for i in range(2)]})
        with patch("badtoken.garak_adapter.run_logged", side_effect=fake):
            summary = scan(self.config["target"], self.config["garak"], self.g,
                           resume={"probes": owed, "excluded": excluded})
        pairs = [(r["probe"], r["detector"]) for r in summary["rows"]]
        self.assertEqual(len(pairs), len(set(pairs)), "one row per probe/detector")
        b = {r["detector"]: r["failed"] for r in summary["rows"] if r["probe"] == "b.B"}
        self.assertEqual(b, {"d.A": 2, "d.B": 0})
        self.assertEqual(summary["superseded_rows"], 1)
        coverage = summary["coverage"]
        self.assertEqual((coverage["evaluated"], coverage["not_evaluated"], coverage["partially_evaluated"]), (3, [], []))
        log = summary["hitlog"]
        self.assertEqual((log["total_hits"], log["unevaluated_hits"]), (2, 1))
        self.assertTrue(log["counts_verified"])
        comparison = compare(summary, summary)
        self.assertEqual(comparison["pairs_compared"], 5)
        # Requests: a.A 4 + b.B 4 (segment 1, unfinished) + b.B 4 + c.C 4 (segment 2).
        self.assertEqual(summary["outputs_sent"], 16)
        self.assertEqual(outputs(summary), 16)


class SegmentNumberingTests(unittest.TestCase):
    """R16: an attempt that wrote no report keeps its console log and command."""

    def test_failed_attempt_without_report_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = Path(tmp)
            write(g / "scan.report.jsonl", setup("r1") + [ev("a.A", "d.A", 0)])
            (g / "console.log").write_text("garak output\n")
            (g / "console.part2.log").write_text("connection refused\n")
            (g / "command.part2.json").write_text("[]")
            self.assertEqual(segment_files(g), ["scan"])
            self.assertEqual(next_segment_number(g), 3)
            config = validate_config({"target": {"model": "m"}, "garak": {"probes": "a,b,c"}})
            fake = FakeGarak(self, {"report": setup("r3", ("b.B", "c.C")) + [ev("b.B", "d.A", 0), ev("c.C", "d.A", 0),
                                                                            {"entry_type": "completion"}]})
            with patch("badtoken.garak_adapter.run_logged", side_effect=fake):
                summary = scan(config["target"], config["garak"], g,
                               resume={"probes": ["b.B", "c.C"], "excluded": []})
            self.assertEqual((g / "console.part2.log").read_text(), "connection refused\n")
            self.assertEqual((g / "command.part2.json").read_text(), "[]")
            self.assertTrue((g / "scan.part3.report.jsonl").is_file())
            self.assertEqual(segment_files(g), ["scan", "scan.part3"])
            self.assertEqual([s["segment"] for s in summary["segments"]], [1, 3])
            self.assertTrue(summary["segments"][1]["console"].endswith("console.part3.log"))
            self.assertEqual(summary["resumed"]["from_segment"], 3)
            self.assertEqual(summary["coverage"]["evaluated"], 3)

    def test_in_flight_probe_after_a_numbering_gap_is_owed(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = Path(tmp)
            write(g / "scan.report.jsonl", setup("r1") + [ev("a.A", "d.A", 0)])
            (g / "console.log").write_text("garak output\n")
            (g / "console.part2.log").write_text("connection refused\n")
            write(g / "scan.part3.report.jsonl", setup("r3", ("b.B", "c.C")))
            (g / "console.part3.log").write_text("garak output\n")
            self.assertEqual(remaining_probes(g, interrupted=True)[0], ["b.B", "c.C"])

    def test_fresh_start_keeps_the_log_of_an_attempt_that_wrote_no_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = Path(tmp)
            (g / "console.log").write_text("connection refused\n")
            (g / "command.json").write_text("[]")
            self.assertEqual(remaining_probes(g), (None, []))
            config = validate_config({"target": {"model": "m"}, "garak": {"probes": "a"}})
            fake = FakeGarak(self, {"report": setup("r1", ("a.A",)) + [ev("a.A", "d.A", 0), {"entry_type": "completion"}]})
            with patch("badtoken.garak_adapter.run_logged", side_effect=fake):
                scan(config["target"], config["garak"], g)
            self.assertEqual((g / "console.attempt1.log").read_text(), "connection refused\n")
            self.assertEqual((g / "command.attempt1.json").read_text(), "[]")
            self.assertEqual((g / "console.log").read_text(), "garak output\n")


if __name__ == "__main__":
    unittest.main()


class RunViewHitlogTests(unittest.TestCase):
    def test_run_view_reports_hits_kept_out_of_the_totals(self):
        from badtoken.hydra.view import garak_view
        stage = {"name": "garak", "status": "completed",
                 "result": {"rows": [], "hitlog": {"hits": [], "total_hits": 3, "embedded_hits": 3,
                                                   "unevaluated_hits": 3, "counts_verified": True}}}
        hitlog = garak_view(stage, [])["hitlog"]
        self.assertEqual(hitlog["unevaluated_hits"], 3)
        self.assertIs(hitlog["counts_verified"], True)
