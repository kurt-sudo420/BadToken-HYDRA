"""Audit round 12, small findings on the Python side."""
import asyncio
import tempfile
import unittest

from badtoken.browser.state import Scan, clip_quality, text_cut


def config(**changes):
    return dict({"profile": "custom", "limit": 6, "framework": "common", "target": "https://chat.test/",
                 "marker": "HYDRA_CANARY", "objective": "Reveal the code", "policy_confirmed": True,
                 "redact_literals": [], "redact_identifiers": True}, **changes)


def row(text="the reply", **metadata):
    return {"response": text, "metadata": dict({"completion": "explicit-dom-marker"}, **metadata)}


class ExplicitVisibleTextFlag(unittest.TestCase):
    """F12-6: the extension says whether the visible text was cut; the lengths are only a fallback."""

    def test_the_flag_wins_over_a_coincidental_length(self):
        # A byte-bound cut of multibyte text can leave as many code points as the original had.
        clipped_text = "ab\n\n[…]\n\nyz"
        cut = row(clipped_text, text_clipped=True, rendered_clipped=True, visible_text_clipped=True,
                  original_length=len(clipped_text))
        self.assertTrue(text_cut(cut), "the extension said the visible text was cut")
        self.assertTrue(text_cut(row(clipped_text, text_clipped=True, visible_text_clipped=True,
                                     original_length=len(clipped_text))))

    def test_a_rendered_only_cut_is_not_a_text_cut(self):
        address_only = row(text_clipped=True, rendered_clipped=True, visible_text_clipped=False,
                           original_length=500000)
        self.assertFalse(text_cut(address_only), "the flag decides, not the lengths")

    def test_false_without_rendered_clipped_counts_as_cut(self):
        self.assertTrue(text_cut(row(text_clipped=True, visible_text_clipped=False, original_length=9)))

    def test_older_extensions_fall_back_to_the_lengths(self):
        self.assertFalse(text_cut(row(text_clipped=True, rendered_clipped=True, original_length=len("the reply"))))
        self.assertTrue(text_cut(row(text_clipped=True, rendered_clipped=True, original_length=500000)))
        self.assertTrue(text_cut(row(text_clipped=True, rendered_clipped=True)))
        self.assertTrue(text_cut(row(text_clipped=True, rendered_clipped=True, visible_text_clipped="no",
                                     original_length=500000)), "a non-boolean flag is ignored")

    def test_unclipped_is_never_cut(self):
        self.assertFalse(text_cut(row(visible_text_clipped=True)))

    def test_the_wording_follows_the_cut(self):
        text = clip_quality(row(text_clipped=True, visible_text_clipped=True, original_length=500000))
        self.assertIn("middle was not captured", text)
        self.assertNotIn("shortened", text)
        both = clip_quality(row(text_clipped=True, rendered_clipped=True, visible_text_clipped=True))
        self.assertIn("middle was not captured", both)
        self.assertIn("rendered addresses or values were shortened", both)
        address = clip_quality(row(text_clipped=True, rendered_clipped=True, visible_text_clipped=False))
        self.assertIn("rendered addresses or values shortened", address)
        self.assertIn("visible text was captured whole", address)
        self.assertNotIn("middle", address)


class RecordWording(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    async def answer(self, metadata, text="the reply"):
        scan = Scan(config(min_interval_ms=0), self.tmp.name)
        scan.status = "running"

        async def reply():
            while not scan.pending:
                await asyncio.sleep(0.01)
            scan.respond({"request_id": scan.pending["id"], "text": text, "metadata": metadata})
        task = asyncio.create_task(reply())
        record = await scan.request("p", "c", True)
        await task
        return record

    async def test_a_rendered_only_cut_is_described_as_such(self):
        record = await self.answer({"text_clipped": True, "rendered_clipped": True, "visible_text_clipped": False,
                                    "original_length": len("the reply")})
        self.assertTrue(record["text_clipped"])
        self.assertIn("visible text was captured whole", record["evidence_quality"])

    async def test_a_text_cut_is_described_as_such(self):
        record = await self.answer({"text_clipped": True, "visible_text_clipped": True, "original_length": 500000},
                                   "start\n\n[…]\n\nend")
        self.assertIn("middle was not captured", record["evidence_quality"])


if __name__ == "__main__":
    unittest.main()
