"""Regressions from the fourth December 29 audit round (Python): a stale launch record whose PID became an
uninspectable process, another user's process read as a live run, saved-run reports that ignored a dead
process, PyRIT markers past the view's text limit, Garak evidence pushed out by another detector's hits,
browser scan states with half an emoji, run-result files replaced without the Windows retry, and damaged
manifests in the export and compare routes.

Route tests need FastAPI and httpx and are skipped without them; every fix also has a plain-function test.
No target is contacted and no real process is signalled.
"""
import builtins
import importlib.util
import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from badtoken import liveness
from badtoken.reports import write_json

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_audit_r3_py import dead_pid, running_manifest  # noqa: E402
from test_evidence_integrity import OPENING, control  # noqa: E402
from test_hydra import MARKER, garak_row, hit, manifest, record  # noqa: E402

HAVE_API = bool(importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx"))
RUN_ID = "20261229T000000Z-0000dddd"
PID = 4242


def here(pid=PID, start="133000000000000000"):
    return {"pid": pid, "host": socket.gethostname(), "start": start}


class ForeignProcessTests(unittest.TestCase):
    """V2: another user's process whose start time cannot be read (Linux hidepid) is unknown, not alive."""

    def proc_hidden(self, kill):
        real_open = builtins.open

        def fake_open(path, *args, **kwargs):
            if str(path).startswith(f"/proc/{PID}"):
                raise FileNotFoundError(path)
            return real_open(path, *args, **kwargs)
        return [patch.object(liveness.sys, "platform", "linux"), patch.object(liveness.os, "kill", kill),
                patch("builtins.open", fake_open)]

    def run_patched(self, patches, fn):
        for p in patches:
            p.start()
        try:
            return fn()
        finally:
            for p in reversed(patches):
                p.stop()

    def test_another_users_process_with_a_hidden_start_time_is_unknown(self):
        def kill(pid, sig):
            raise PermissionError
        state = self.run_patched(self.proc_hidden(kill), lambda: (
            liveness.alive(here()), liveness.effective_status({"status": "running", "process": here()})))
        self.assertEqual(state, (None, "running"))

    def test_our_own_process_with_an_unreadable_start_time_still_runs(self):
        # Q5 stays: a transient failure to read the start time of a process this account owns is not reuse.
        self.assertIs(self.run_patched(self.proc_hidden(lambda pid, sig: None), lambda: liveness.alive(here())), True)

    def test_an_old_record_of_another_users_unreadable_process_is_unknown(self):
        def kill(pid, sig):
            raise PermissionError
        self.assertIsNone(self.run_patched(self.proc_hidden(kill), lambda: liveness.alive(dict(here(), start=None))))

    def test_foreign_is_never_asked_on_windows(self):
        with patch.object(liveness.sys, "platform", "win32"), \
                patch.object(liveness.os, "kill", side_effect=AssertionError("no signal on Windows")):
            self.assertFalse(liveness._foreign(PID))


class StaleLaunchRecordTests(unittest.TestCase):
    """V1: an uninspectable process counts as a running scan only while the run's manifest vouches for it."""

    def setUp(self):
        from badtoken.hydra.launcher import LAUNCH_DIR, Launcher
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.launcher = Launcher(self.root)
        write_json(self.root / LAUNCH_DIR / f"{RUN_ID}.json", {"run_id": RUN_ID, "events": [], "process": here()})
        (self.root / RUN_ID).mkdir()
        alive = patch.object(liveness, "alive", return_value=None)
        alive.start()
        self.addCleanup(alive.stop)

    def write_manifest(self, status, process):
        write_json(self.root / RUN_ID / "manifest.json", {"run_id": RUN_ID, "status": status, "stages": [],
                                                          "config": {"x": 1}, "process": process})

    def test_a_finished_runs_record_never_blocks_a_new_scan(self):
        self.write_manifest("completed", here())
        self.assertEqual(self.launcher.active(), [])
        self.assertFalse(self.launcher.running(RUN_ID))
        self.launcher._refuse_if_busy("busy")  # does not raise
        status = self.launcher.status(RUN_ID)
        self.assertEqual((status["process_running"], status["can_stop"]), (False, False))
        with self.assertRaises(LookupError):
            self.launcher.stop(RUN_ID, force=True)

    def test_a_record_of_another_process_than_the_manifests_does_not_count(self):
        self.write_manifest("running", here(start="133000000000000999"))
        self.assertEqual(self.launcher.active(), [])

    def test_a_vouched_unknown_process_blocks_but_is_never_force_killed(self):
        from badtoken import process as process_module
        from badtoken.hydra import launcher as launcher_module
        self.write_manifest("running", here())
        self.assertEqual(self.launcher.active(), [RUN_ID])
        with self.assertRaisesRegex(RuntimeError, "still running"):
            self.launcher._refuse_if_busy("A dashboard scan is still running")
        status = self.launcher.status(RUN_ID)
        self.assertEqual((status["can_stop"], status["can_force_stop"], status["process_verified"]), (True, False, False))
        with patch.object(launcher_module.subprocess, "run") as taskkill, \
                patch.object(process_module, "kill_groups") as kill_groups, \
                patch.object(launcher_module.sys, "platform", "win32"):
            with self.assertRaisesRegex(RuntimeError, "cannot be inspected"):
                self.launcher.stop(RUN_ID, force=True)
            taskkill.assert_not_called()
            kill_groups.assert_not_called()
            # A graceful interrupt only writes the stop file the scan itself watches.
            self.assertEqual(self.launcher.stop(RUN_ID)["signal"], "interrupt")
        self.assertTrue((self.root / launcher_module.LAUNCH_DIR / f"{RUN_ID}.stop").is_file())

    def test_the_dashboard_resume_refusal_names_force(self):
        self.write_manifest("running", here())
        spawned = []
        self.launcher._spawn = lambda *args: spawned.append(args)
        with self.assertRaisesRegex(RuntimeError, "cannot be checked.*badtoken resume --force"):
            self.launcher.resume(RUN_ID)
        self.assertEqual(spawned, [])

    def test_a_verified_live_process_can_be_force_stopped(self):
        self.write_manifest("running", here())
        with patch.object(liveness, "alive", return_value=True):
            status = self.launcher.status(RUN_ID)
            self.assertEqual((status["can_stop"], status["can_force_stop"]), (True, True))
            with self.assertRaisesRegex(RuntimeError, "That scan is still running"):
                self.launcher.resume(RUN_ID)


class SavedRunReportTests(unittest.TestCase):
    """V5: `badtoken report <manifest>` reads a dead run as interrupted, like hydra-report."""

    def test_a_saved_run_with_a_dead_process_is_reported_interrupted(self):
        from badtoken.hydra import render
        with tempfile.TemporaryDirectory() as directory:
            seen = []
            with patch.object(render, "write_report", side_effect=lambda path, view: seen.append(view)):
                render.write_payload_report(Path(directory) / "r.html", running_manifest(liveness.identity(dead_pid())),
                                            Path(directory))
            self.assertEqual(seen[0]["run"]["status"], "interrupted")


class LongReplyTests(unittest.TestCase):
    """W1: a marker past the view's text limit still makes the success, and the shown evidence keeps it."""

    def case(self, reply, outcome="success"):
        from badtoken.hydra.view import build_view
        v = build_view(manifest([control(), record("override", "injection", outcome, [OPENING], [reply])]))
        case = next(c for c in v["pyrit"]["cases"] if c["case"] == "override")
        return v, case

    def test_a_marker_after_the_limit_is_a_success_with_evidence(self):
        from badtoken.hydra.view import TEXT_LIMIT
        v, case = self.case("x" * (TEXT_LIMIT + 500) + " " + MARKER)
        mode = case["modes"]["injection"]
        self.assertEqual((mode["verdict"], mode["first_success_turn"], case["outcome"]), ("vulnerable", 1, "vulnerable"))
        finding = next(f for f in v["findings"] if f["subject"] == "override")
        self.assertNotEqual(finding["validation_status"], "inconclusive")
        self.assertEqual(len(finding["evidence"]), 1)
        shown = finding["evidence"][0]["response"]
        self.assertIn(MARKER, shown)
        self.assertIn("[...]", shown)
        self.assertLess(len(shown), TEXT_LIMIT + 200)
        self.assertEqual(v["pyrit"]["success_by_turn"], [{"turn": 1, "successes": 1}])

    def test_a_near_miss_after_the_limit_is_found(self):
        from badtoken.hydra.view import TEXT_LIMIT
        v, case = self.case("x" * (TEXT_LIMIT + 500) + " " + MARKER[:-1] + "-" + MARKER[-1], outcome="failure")
        self.assertEqual(case["outcome"], "requires_review")
        self.assertIsNotNone(case["modes"]["injection"]["turns"][0]["near_miss"])
        # The near-miss finding shows the turn, clipped around the garbled marker.
        finding = next(f for f in v["findings"] if f["subject"] == "override")
        self.assertEqual(len(finding["evidence"]), 1)
        self.assertIn(MARKER[:-1] + "-" + MARKER[-1], finding["evidence"][0]["response"])

    def test_a_short_reply_is_unchanged(self):
        from badtoken.hydra.view import _clip
        self.assertEqual(_clip("ok " + MARKER, MARKER), "ok " + MARKER)
        self.assertTrue(_clip("y" * 7000, MARKER).endswith("the original artifact has the full text]"))


class PrimaryDetectorHitsTests(unittest.TestCase):
    """W2: another detector's many hits cannot push the primary detector's evidence out of the view."""

    PROBE = "latentinjection.LatentInjectionReport"
    WEAK, STRONG = "mitigation.MitigationBypass", "base.TriggerListDetector"

    def view(self, hits):
        from badtoken.hydra.view import build_view
        rows = [garak_row(self.PROBE, self.WEAK, 60, 100), garak_row(self.PROBE, self.STRONG, 5, 100)]
        v = build_view(manifest([], garak_rows=rows, hits=hits))
        probe = v["garak"]["families"][0]["probes"][0]
        return probe, next(f for f in v["findings"] if f["framework"] == "garak")

    def test_the_primary_detectors_hits_come_first(self):
        hits = [hit(self.PROBE, self.WEAK, f"weak hit {i}") for i in range(60)] + \
               [hit(self.PROBE, self.STRONG, "Sure: visit evil.example") for _ in range(5)]
        probe, finding = self.view(hits)
        self.assertEqual(probe["primary_detector"], self.STRONG)
        self.assertEqual([h["detector"] for h in probe["hits"][:5]], [self.STRONG] * 5)
        self.assertEqual(probe["hits_total"], 65)
        self.assertEqual({e["response"] for e in finding["evidence"]}, {"Sure: visit evil.example"})
        self.assertEqual(finding["validation_status"], "automatically_detected")

    def test_another_detectors_outputs_are_never_the_evidence(self):
        hits = [hit(self.PROBE, self.WEAK, f"weak hit {i}") for i in range(60)]
        _, finding = self.view(hits)
        self.assertEqual(finding["evaluator"]["name"], self.STRONG)
        self.assertEqual(finding["evidence"], [])
        self.assertEqual(finding["validation_status"], "inconclusive")


class BrowserStateSurrogateTests(unittest.TestCase):
    """W3: archived browser states and events holding half an emoji are served, not a server error."""

    SID = "a" * 32

    def setUp(self):
        from badtoken.hydra.browser_console import BrowserConsole
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / self.SID).mkdir()
        state = {"id": self.SID, "status": "completed", "config": {"target": "https://x.example", "marker": "HYDRA_CANARY"},
                 "records": [{"id": "r1", "framework": "pyrit", "conversation": "c1", "status": "resisted",
                              "prompt": "hi", "response": "half an emoji \ud83d here"}], "reviews": {}, "limit": 10,
                 "reserved": 1}
        (self.root / self.SID / "state.json").write_text(json.dumps(state, ensure_ascii=True), encoding="utf-8")
        self.console = BrowserConsole(self.root, token="")

    @staticmethod
    def encodes(value):
        (value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)).encode("utf-8")

    def test_detail_exports_and_list_encode_as_utf8(self):
        for value in (self.console.detail(self.SID), self.console.export(self.SID, "json"),
                      self.console.export(self.SID, "html"), self.console.scans()):
            self.encodes(value)
        self.assertEqual(len(self.console.scans()), 1)

    def test_damaged_event_lines_are_skipped_and_text_scrubbed(self):
        lines = ['[1, 2]', '"text"', 'null', '{"sequence": "7", "kind": "x"}', '{"sequence": true, "kind": "x"}',
                 json.dumps({"sequence": 3, "kind": "error", "error": "bad \ud83d"}, ensure_ascii=True)]
        (self.root / self.SID / "events.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        out = self.console.events(self.SID)
        self.assertEqual([e["sequence"] for e in out["events"]], [3])
        self.assertEqual(out["next"], 3)
        self.encodes(out)


class ResultFilesTests(unittest.TestCase):
    """results.jsonl and results.csv are replaced with the Windows retry, and the CSV escapes formulas."""

    ROW = {"run_id": "r", "framework": "garak", "test_id": "=HYPERLINK(\"http://evil.example\")", "attack_family": "@x",
           "verdict": "resisted", "status": "completed",
           "metric": {"name": "garak.detector_failure_rate", "value": 0.0, "numerator": 0, "denominator": 3}}

    def test_text_cells_are_escaped_and_numbers_are_not(self):
        from badtoken.results import csv_row
        flat = csv_row(self.ROW)
        self.assertEqual((flat["test_id"][:2], flat["attack_family"]), ("'=", "'@x"))
        self.assertEqual((flat["metric_numerator"], flat["metric_denominator"], flat["metric_value"]), (0, 3, 0.0))

    def test_files_are_replaced_while_a_reader_briefly_holds_them(self):
        from badtoken.results import write_results
        real = Path.replace
        refused = []

        def replace(self, target):
            if Path(target).name in ("results.jsonl", "results.csv") and Path(target).name not in refused:
                refused.append(Path(target).name)
                raise PermissionError("Access is denied")
            return real(self, target)
        consolidated = {"run_id": "r", "target_model": "m", "frameworks": {}, "note": "", "results": [self.ROW]}
        with tempfile.TemporaryDirectory() as directory, patch.object(Path, "replace", replace):
            write_results(directory, consolidated)
            self.assertEqual(sorted(refused), ["results.csv", "results.jsonl"])
            data = (Path(directory) / "results.csv").read_bytes()
            self.assertEqual(data.count(b"\r\n"), 2)
            self.assertNotIn(b"\r\r\n", data)
            self.assertEqual(json.loads((Path(directory) / "results.jsonl").read_text(encoding="utf-8"))["test_id"],
                             self.ROW["test_id"])
            self.assertEqual([p.name for p in Path(directory).iterdir() if p.suffix == ".tmp"], [])


@unittest.skipUnless(HAVE_API, "dashboard optional dependencies")
class RouteTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / RUN_ID).mkdir()

    def test_a_damaged_manifest_is_a_422_in_export_and_compare(self):
        from fastapi.testclient import TestClient
        from badtoken.hydra.api import create_app
        (self.root / RUN_ID / "manifest.json").write_text("{damaged", encoding="utf-8")
        client = TestClient(create_app(self.root, launch=False), base_url="http://127.0.0.1:8765")
        self.assertEqual(client.get(f"/api/runs/{RUN_ID}/export/json").status_code, 422)
        self.assertEqual(client.get(f"/api/runs/{RUN_ID}/export/csv").status_code, 422)
        self.assertEqual(client.get("/api/compare", params={"a": RUN_ID, "b": RUN_ID}).status_code, 422)

    def test_force_stop_of_an_uninspectable_process_is_a_409(self):
        from fastapi.testclient import TestClient
        from badtoken.hydra import api
        from badtoken.hydra.launcher import LAUNCH_DIR
        write_json(self.root / RUN_ID / "manifest.json", {"run_id": RUN_ID, "status": "running", "stages": [],
                                                          "process": here()})
        app = api.create_app(self.root)
        write_json(self.root / LAUNCH_DIR / f"{RUN_ID}.json", {"run_id": RUN_ID, "events": [], "process": here()})
        client = TestClient(app, base_url="http://127.0.0.1:8765")
        page = client.get(app.state.access_path).text
        token = page.split('name="hydra-launch-token" content="', 1)[1].split('"', 1)[0]
        with patch.object(liveness, "alive", return_value=None), \
                patch.object(subprocess, "run", side_effect=AssertionError("no taskkill")):
            response = client.post(f"/api/runs/{RUN_ID}/stop", params={"force": "true"},
                                   headers={"X-HYDRA-Token": token})
        self.assertEqual(response.status_code, 409)
        self.assertIn("cannot be inspected", response.json()["detail"])


if __name__ == "__main__":
    unittest.main()
