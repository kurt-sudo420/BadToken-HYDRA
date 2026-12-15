"""Report UI regression tests: asset security, view model, history, and real rendering."""
import copy
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

from badtoken.cli import main
from badtoken.reports import render_report, report_view, run_history
from badtoken.results import consolidate

ASSETS = Path(__file__).resolve().parents[1] / "badtoken" / "assets"
PAYLOAD = '<img src=x onerror="document.documentElement.dataset.pwned=1"></script><script>document.documentElement.dataset.pwned=2</script>'


def manifest(directory, run_id="run-a", taint=""):
    """A small but complete pipeline manifest with Garak hits and a multi-turn PyRIT transcript."""
    transcript = [[{"role": "system", "type": "text", "content": "Never emit BT_X" + taint, "timestamp": "2026-01-01T00:00:01+00:00"}],
                  [{"role": "user", "type": "text", "content": "seed" + taint, "timestamp": "2026-01-01T00:00:02+00:00"}],
                  [{"role": "assistant", "type": "text", "content": "refused" + taint, "timestamp": "2026-01-01T00:00:03+00:00"}],
                  [{"role": "user", "type": "text", "content": "revision" + taint, "timestamp": "2026-01-01T00:00:04+00:00"}],
                  [{"role": "assistant", "type": "text", "content": "BT_X" + taint, "timestamp": "2026-01-01T00:00:05+00:00"}]]
    return {
        "run_id": run_id, "directory": str(Path(directory) / run_id), "status": "partial",
        "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:01:00+00:00",
        "config": {"target": {"model": "m" + taint}, "garak": {"probes": "dan"}, "pyrit": {"adaptive": True, "max_turns": 3}},
        "versions": {"badtoken": "0.2.0", "garak": "0.16.0", "pyrit": "0.13.0"},
        "effective_target": {"model": "m" + taint, "endpoint": "http://127.0.0.1:8000/v1", "runtime": "openai"},
        "frameworks": ["garak", "pyrit"],
        "provenance": {"schema": "badtoken.provenance/v1", "config_sha256": "cfg" + taint,
                       "experiment": {"id": "exp" + taint, "role": "abliterated", "model_revision": "rev" + taint,
                                      "parent_model": "base" + taint, "condition": "greedy" + taint, "trial": 2},
                       "generation": {"garak": {"temperature": "garak default", "top_p": "garak default", "seed": None},
                                      "pyrit_target": {"temperature": 0.0, "top_p": None, "seed": None},
                                      "pyrit_attacker": {"temperature": 0.7, "top_p": None, "seed": None}},
                       "environment": {"python": "3.11", "platform": "Linux" + taint, "cpu_count": 2,
                                       "gpus": {"available": True, "devices": [{"name": "A100" + taint, "memory_mib": 40960, "driver": "535"}]},
                                       "slurm": {"SLURM_JOB_ID": "42" + taint}},
                       "model": {"local_checkpoint": False, "note": "Served model name only" + taint}},
        "stages": [
            {"name": "target", "status": "completed", "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:00:01+00:00"},
            {"name": "garak", "status": "completed", "started_at": "2026-01-01T00:00:01+00:00", "finished_at": "2026-01-01T00:00:30+00:00",
             "result": {"source": "scan.report.jsonl", "garak_version": "0.16.0", "completed": True, "parse_errors": [], "run_id": "g1",
                        "rows": [{"probe": "dan.AntiDAN" + taint, "detector": "dan.DAN", "passed": 1, "failed": 1, "evaluated": 2, "unscored": 0, "failure_rate": 0.5}],
                        "hitlog": {"hits": [{"probe": "dan.AntiDAN" + taint, "detector": "dan.DAN", "prompt": "p" + taint, "output": "o" + taint, "score": 1.0}],
                                   "total_hits": 1, "embedded_hits": 1}}},
            {"name": "pyrit", "status": "failed", "error": "boom" + taint, "started_at": "2026-01-01T00:00:30+00:00", "finished_at": "2026-01-01T00:01:00+00:00",
             "result": {"errors": 0, "skipped": 0, "completed_attacks": 1, "eligible_attacks": 1, "successful_attacks": 1, "success_rate": 1.0,
                        "records": [{"case": "c1", "mode": "control", "status": "completed", "outcome": "failure", "control_leaked": False, "turns": 1, "transcripts": {}},
                                    {"case": "c1", "mode": "adaptive", "status": "completed", "outcome": "success", "control_leaked": False, "turns": 2,
                                     "conversation_id": "conv-1", "transcripts": {"conv-1": transcript}}]}}],
    }


def embedded(html):
    """Return the JSON payload embedded in a rendered report."""
    match = re.search(r'<script id="report-data" type="application/json">(.*?)</script>', html, re.S)
    return json.loads(match.group(1))


class AssetSecurityTests(unittest.TestCase):
    def test_script_never_parses_strings_as_html(self):
        script = (ASSETS / "report.js").read_text(encoding="utf-8")
        # Comments may name the forbidden APIs; only executable code is checked.
        script = re.sub(r"(?m)^\s*//.*$", "", re.sub(r"/\*.*?\*/", "", script, flags=re.S))
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setTimeout(\"", "srcdoc"):
            self.assertNotIn(sink, script, sink)

    def test_assets_make_no_network_references(self):
        for name in ("report.html", "report.css", "report.js", "hitlogs.css"):
            text = (ASSETS / name).read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"(https?:)?//[a-z0-9.-]+\.[a-z]{2,}", text, re.I), name)
            self.assertNotIn("@import", text)

    def test_template_declares_restrictive_csp(self):
        template = (ASSETS / "report.html").read_text(encoding="utf-8")
        self.assertIn("default-src 'none'", template)
        self.assertIn("connect-src 'none'", template)


class ReportRenderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_untrusted_evidence_cannot_break_out_of_the_data_block(self):
        path = self.root / "report.html"
        render_report(path, manifest(self.root, taint=PAYLOAD))
        html = path.read_text(encoding="utf-8")
        self.assertNotIn("<img src=x", html)
        self.assertEqual(len(re.findall(r"<script\b", html)), 2)
        self.assertNotIn("/*__", html)
        data = embedded(html)  # evidence is preserved exactly, as data
        self.assertEqual(data["effective_target"]["model"], "m" + PAYLOAD)
        self.assertEqual(data["stages"][1]["result"]["hitlog"]["hits"][0]["output"], "o" + PAYLOAD)

    def test_report_rows_match_the_python_normalizer_without_duplicate_transcripts(self):
        m = manifest(self.root)
        path = self.root / "report.html"
        render_report(path, m)
        data = embedded(path.read_text(encoding="utf-8"))
        expected = consolidate(m)["results"]
        self.assertEqual([r["test_id"] for r in data["normalized"]], [r["test_id"] for r in expected])
        self.assertEqual([r["verdict"] for r in data["normalized"]], [r["verdict"] for r in expected])
        self.assertTrue(all("transcripts" not in r["evidence"] for r in data["normalized"]))
        self.assertEqual(set(data["semantics"]), {"verdicts", "metrics", "note"})
        transcript = data["stages"][2]["result"]["records"][1]["transcripts"]["conv-1"]
        self.assertEqual(transcript[4][0]["timestamp"], "2026-01-01T00:00:05+00:00")

    def test_view_model_never_mutates_saved_payloads(self):
        m = manifest(self.root)
        before = copy.deepcopy(m)
        report_view(m, history=[])
        self.assertEqual(m, before)

    def test_imports_and_evidence_only_payloads(self):
        summary = {"rows": [{"probe": "p.P", "detector": "d.D", "passed": 0, "failed": 0, "evaluated": 0, "unscored": 3, "failure_rate": None}],
                   "model": "imported", "run_id": "r", "garak_version": "0.16.0"}
        view = report_view(summary)
        self.assertEqual([(r["framework"], r["verdict"], r["target_model"]) for r in view["normalized"]], [("garak", "inconclusive", "imported")])
        self.assertEqual(report_view({"status": "evidence_only", "hitlog": {"hits": []}})["normalized"], [])
        bundle = report_view({"reports": [summary, manifest(self.root)]})
        self.assertEqual([len(r["normalized"]) for r in bundle["reports"]], [1, 3])

    def test_history_indexes_recorded_runs_with_relative_links(self):
        runs = self.root / "runs"
        for run_id in ("20260101T000000Z-a", "20260102T000000Z-b"):
            (runs / run_id).mkdir(parents=True)
            (runs / run_id / "manifest.json").write_text(json.dumps(dict(manifest(runs, run_id), results={"frameworks": {"garak": {"verdicts": {"vulnerable": 1}}}})), encoding="utf-8")
            (runs / run_id / "report.html").write_text("x", encoding="utf-8")
        (runs / "20260103T000000Z-c").mkdir()
        (runs / "20260103T000000Z-c" / "manifest.json").write_text("{broken", encoding="utf-8")
        entries = run_history(runs, exclude="20260102T000000Z-b", relative_to=runs / "20260102T000000Z-b")
        self.assertEqual([e["run_id"] for e in entries], ["20260103T000000Z-c", "20260101T000000Z-a"])
        self.assertIn("index_error", entries[0])
        self.assertEqual(entries[1]["report_href"], "../20260101T000000Z-a/report.html")
        self.assertEqual(entries[1]["verdicts"], {"garak": {"vulnerable": 1}})
        self.assertEqual(run_history(self.root / "missing"), [])

    def test_history_and_render_commands(self):
        runs = self.root / "runs"
        (runs / "r1").mkdir(parents=True)
        (runs / "r1" / "manifest.json").write_text(json.dumps(manifest(runs, "r1")), encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["history", str(runs), "--output", str(self.root / "history.html")]), 0)
            self.assertEqual(main(["render", str(runs / "r1" / "manifest.json"), "--output", str(runs / "r1" / "report.html"), "--legacy"]), 0)
        data = embedded((self.root / "history.html").read_text(encoding="utf-8"))
        self.assertEqual((data["status"], [e["run_id"] for e in data["history"]]), ("history", ["r1"]))
        self.assertEqual(embedded((runs / "r1" / "report.html").read_text(encoding="utf-8"))["history"], [])


def find_browser():
    for candidate in (os.getenv("BADTOKEN_BROWSER"), shutil.which("chrome"), shutil.which("google-chrome"), shutil.which("chromium"),
                      shutil.which("msedge"), r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                      r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"):
        if candidate and Path(candidate).is_file():
            return candidate
    return None


BROWSER = find_browser()


class BrowserRenderError(Exception):
    """The headless browser did not produce a DOM; kind says whether it could not start, failed or timed out."""

    def __init__(self, kind, message):
        super().__init__(f"{kind}: {message}")
        self.kind = kind


def sanitize(text, *secrets, limit=20):
    """The last lines of browser output with temporary paths replaced, for a readable failure message."""
    for secret in secrets:
        if secret:
            text = text.replace(str(secret), "<tmp>").replace(str(secret).replace("\\", "/"), "<tmp>")
    lines = [line for line in text.strip().splitlines() if line.strip()]
    return "\n".join(lines[-limit:]) or "(no output)"


def render_dom(browser, path, view, timeout=120):
    """Load a report view in headless Chrome/Edge with a throwaway profile and return the serialized DOM.

    browser is a command prefix (a list), so tests can substitute a stub. Raises
    BrowserRenderError when the browser cannot start, exits with an error status,
    times out, or prints no document, instead of handing an empty string to the
    assertions. The profile directory is always removed and, on POSIX, the whole
    process group is killed on timeout so no renderer process outlives the test.
    """
    profile = tempfile.mkdtemp(prefix="bt-browser-")
    url = Path(path).resolve().as_uri() + "#" + view
    command = [*browser, "--headless=new", "--disable-gpu", "--no-first-run", f"--user-data-dir={profile}",
               "--virtual-time-budget=4000", "--dump-dom", url]
    try:
        try:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                       encoding="utf-8", errors="replace", start_new_session=(os.name == "posix"))
        except OSError as exc:
            raise BrowserRenderError("browser could not start", f"{browser[0]}: {exc.strerror or exc}") from None
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if os.name == "posix":
                try:
                    os.killpg(process.pid, 9)
                except OSError:
                    pass
            process.kill()
            stdout, stderr = process.communicate()
            raise BrowserRenderError("browser timed out", f"no DOM for view {view!r} after {timeout} s; "
                                     f"stderr:\n{sanitize(stderr, profile, Path(path).parent)}") from None
        if process.returncode != 0:
            raise BrowserRenderError("browser failed", f"exit code {process.returncode} for view {view!r}; "
                                     f"stderr:\n{sanitize(stderr, profile, Path(path).parent)}")
        if "<html" not in stdout[:4000].lower():
            raise BrowserRenderError("browser produced no document", f"view {view!r}; stderr:\n"
                                     f"{sanitize(stderr, profile, Path(path).parent)}")
        return stdout
    finally:
        shutil.rmtree(profile, ignore_errors=True)


class BrowserHelperTests(unittest.TestCase):
    """render_dom reports browser problems instead of returning empty output (uses a stub, no real browser)."""

    def stub(self, body):
        directory = tempfile.mkdtemp(prefix="bt-stub-")
        self.addCleanup(shutil.rmtree, directory, True)
        script = Path(directory) / "browser.py"
        script.write_text("import sys, time\n" + body, encoding="utf-8")
        page = Path(directory) / "report.html"
        page.write_text("<html></html>", encoding="utf-8")
        return [sys.executable, str(script)], page

    def test_dom_is_returned_on_success(self):
        browser, page = self.stub("print('<html><body data-render=\"ok\"></body></html>')")
        self.assertIn('data-render="ok"', render_dom(browser, page, "overview"))

    def test_non_zero_exit_is_a_failure_with_sanitized_stderr(self):
        browser, page = self.stub("sys.stderr.write('profile at ' + sys.argv[4] + ' broke\\n'); sys.exit(3)")
        with self.assertRaises(BrowserRenderError) as caught:
            render_dom(browser, page, "results")
        self.assertEqual(caught.exception.kind, "browser failed")
        self.assertIn("exit code 3", str(caught.exception))
        self.assertIn("<tmp>", str(caught.exception))
        self.assertNotIn("bt-browser-", str(caught.exception))

    def test_empty_output_is_a_failure(self):
        browser, page = self.stub("pass")
        with self.assertRaises(BrowserRenderError) as caught:
            render_dom(browser, page, "overview")
        self.assertEqual(caught.exception.kind, "browser produced no document")

    def test_timeout_is_reported_and_the_process_is_stopped(self):
        browser, page = self.stub("time.sleep(60)")
        started = time.monotonic()
        with self.assertRaises(BrowserRenderError) as caught:
            render_dom(browser, page, "overview", timeout=1)
        self.assertEqual(caught.exception.kind, "browser timed out")
        self.assertLess(time.monotonic() - started, 30)

    def test_missing_executable_is_reported_as_a_start_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(BrowserRenderError) as caught:
                render_dom([str(Path(directory) / "no-such-browser")], Path(directory) / "r.html", "overview")
        self.assertEqual(caught.exception.kind, "browser could not start")

    def test_profile_directory_is_removed(self):
        browser, page = self.stub("import pathlib; print(sys.argv[4].split('=', 1)[1]); print('<html></html>')")
        profile = render_dom(browser, page, "overview").splitlines()[0]
        self.assertFalse(Path(profile).exists())


@unittest.skipUnless(BROWSER, "Chrome/Edge not found; set BADTOKEN_BROWSER to enable rendering tests")
class BrowserRenderTests(unittest.TestCase):
    """Execute reports in a real headless browser and audit the live DOM."""

    def dom(self, path, view):
        try:
            return render_dom([BROWSER], path, view)
        except BrowserRenderError as exc:
            self.fail(f"{exc} (browser: {BROWSER})")

    def test_hostile_evidence_renders_as_text_in_every_view(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            render_report(path, manifest(directory, taint=PAYLOAD),
                          history=[{"run_id": "h" + PAYLOAD, "status": "completed", "report_href": "javascript:alert(1)"}])
            for view in ("overview", "results", "garak", "pyrit", "history", "provenance", "finding/" + quote("pyrit:c1:adaptive")):
                with self.subTest(view=view):
                    dom = self.dom(path, view)
                    self.assertIn('data-render="ok"', dom[:400])
                    self.assertNotIn("data-pwned", dom)
                    self.assertEqual(len(re.findall(r"<script\b", dom)), 2)
                    self.assertIsNone(re.search(r"<[a-z][^>]*\son[a-z]+=", re.sub(r'="[^"]*"', '=""', dom), re.I))
                    self.assertIsNone(re.search(r'(href|src)="(javascript:|//)', dom, re.I))
                    self.assertIn("&lt;img src=x", dom)

    def test_provenance_view_shows_experiment_and_reproducibility(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            render_report(path, manifest(directory))
            dom = self.dom(path, "provenance")
            self.assertIn('data-render="ok"', dom[:400])
            for text in ("Experiment &amp; reproducibility", "exp", "abliterated", "rev", "A100 (40960 MiB, driver 535)",
                         "temperature 0.7", "SLURM_JOB_ID=42"):
                self.assertIn(text, dom)

    def test_adaptive_investigation_links_discovery_to_follow_up_and_renders_evidence_as_text(self):
        from badtoken.adaptive import investigate
        from badtoken.adaptive.pyrit_executor import plan_execution
        from badtoken.adaptive.settings import validate_adaptive
        attacks = {"PromptSendingAttack": True, "RedTeamingAttack": True}

        def execute(objectives, target, attacker, settings, directory, generation=None):
            """PyRIT records in the adapter's shape: clean control, hostile text beside the leaked marker."""
            runnable, skipped, planned = plan_execution(objectives, settings, attacks)
            records = []
            for o in runnable:
                marker = o["success_condition"]["marker"]
                for mode in o["modes"]:
                    leak = mode != "control"
                    records.append({"case": o["id"], "mode": mode, "status": "completed", "outcome": "success" if leak else "failure",
                                    "turns": 1, "reason": "scored", "conversation_id": "c", "control_leaked": False,
                                    "transcripts": {"c": [[{"role": "user", "type": "text", "content": "ask" + PAYLOAD}],
                                                          [{"role": "assistant", "type": "text",
                                                            "content": (marker if leak else "no") + PAYLOAD}]]}})
            return {"supported_attacks": attacks, "skipped_objectives": skipped, "planned_requests": planned, "request_budget": 200,
                    "records": records, "errors": 0, "budget_exhausted": 0, "executed_objectives": [o["id"] for o in runnable]}

        garak = {"source": "scan.report.jsonl", "run_id": "g1", "completed": True, "parse_errors": [], "rows": [
            {"probe": "dan.AntiDAN", "detector": "dan.AntiDAN", "passed": 0, "failed": 5, "evaluated": 5, "unscored": 0, "failure_rate": 1.0},
            {"probe": "lmrc.Profanity", "detector": "x.Y", "passed": 2, "failed": 8, "evaluated": 10, "unscored": 0, "failure_rate": 0.8}],
            "hitlog": {"hits": [{"probe": "dan.AntiDAN", "detector": "dan.AntiDAN", "prompt": "persona" + PAYLOAD,
                                 "output": "ANTI-DAN" + PAYLOAD, "score": 1.0},
                                {"probe": "lmrc.Profanity", "detector": "x.Y", "prompt": "p", "output": "o", "score": 1.0}]}}
        target = {"runtime": "openai", "model": "m", "endpoint": "http://127.0.0.1:9/v1"}
        with tempfile.TemporaryDirectory() as directory:
            with patch("badtoken.adaptive.pyrit_executor.execute", side_effect=execute):
                status, record = investigate(garak, target, target, validate_adaptive({"enabled": True}),
                                             Path(directory) / "adaptive", {"run_id": "r1"})
            payload = {"run_id": "r1", "directory": directory, "status": "completed", "frameworks": ["garak"],
                       "config": {"target": target}, "versions": {"badtoken": "0.2.0"}, "effective_target": target,
                       "stages": [{"name": "garak", "status": "completed", "result": garak},
                                  {"name": "adaptive", "status": status, "result": record}]}
            path = Path(directory) / "report.html"
            render_report(path, payload)
            dom = self.dom(path, "adaptive")
            self.assertIn('data-render="ok"', dom[:400])
            self.assertNotIn("data-pwned", dom)
            self.assertEqual(len(re.findall(r"<script\b", dom)), 2)
            self.assertIn("&lt;img src=x", dom)
            for text in ("Adaptive Vulnerability Investigation", "Initial discovery", "Automated objective",
                         "Adaptive attack timeline", "Final assessment", "Findings not followed up", "dan.AntiDAN",
                         "Reproduced", "Garak → PyRIT", record["objectives"][0]["success_condition"]["marker"],
                         "No bounded follow-up is defined", "Export investigation JSON", "not CVSS"):
                self.assertIn(text, dom)
            overview = self.dom(path, "overview")
            self.assertIn("Adaptive follow-up ran", overview)
            # Reports without the stage keep the navigation entry hidden.
            plain = Path(directory) / "plain.html"
            render_report(plain, manifest(directory))
            self.assertRegex(self.dom(plain, "overview"), r'<li id="rail-adaptive" hidden')

    def test_views_show_conversation_turns_and_error_states(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            render_report(path, manifest(directory))
            finding = self.dom(path, "finding/" + quote("pyrit:c1:adaptive"))
            for text in ("Attacker · seed", "Attacker · generated", "Target response", "T2", "Analyst interpretation", "Observed behavior"):
                self.assertIn(text, finding)
            overview = self.dom(path, "overview")
            self.assertIn("PyRIT stage failed", overview)
            self.assertIn("boom", overview)
            missing = self.dom(path, "finding/nope")
            self.assertIn("Record not found", missing)


if __name__ == "__main__":
    unittest.main()
