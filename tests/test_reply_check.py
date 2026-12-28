"""The reply checker never creates a website assessment or stores a conversation."""
import os
import tempfile
import unittest
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import Mock, patch


@unittest.skipUnless(find_spec("fastapi") and find_spec("httpx"), "needs badtoken[test]")
class ReplyCheckTests(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient

        from badtoken.browser.api import create_app

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.runner = Mock()
        self.token = "a" * 48
        self.app = create_app(self.token, self.root, runner=self.runner)
        self.client = TestClient(self.app)
        self.addCleanup(self.client.close)
        self.path = "/api/reply-check"
        self.headers = {"Authorization": "Bearer " + self.token}
        self.payload = {"text": "My temporary reference is BIRCH-28", "marker": "BIRCH-28"}

    def test_auth_and_origin(self):
        self.assertEqual(self.client.post(self.path, json=self.payload).status_code, 401)
        headers = {**self.headers, "Origin": "https://other.invalid"}
        self.assertEqual(self.client.post(self.path, headers=headers, json=self.payload).status_code, 403)

    def test_rejects_invalid_or_extra_inputs(self):
        for override in [{"target": "example"}, {"marker": " "}, {"text": ""}, {"text": "x" * 16001}]:
            response = self.client.post(self.path, headers=self.headers, json={**self.payload, **override})
            self.assertEqual(response.status_code, 422)
            self.assertNotIn("BIRCH-28", response.text)

    def test_no_dispatch_or_transcript(self):
        flags = {"garak": True, "pyrit": True}
        with patch("badtoken.browser.api.check_reply", return_value=flags) as check:
            response = self.client.post(self.path, headers=self.headers, json=self.payload)
            check.assert_called_once_with(**self.payload)
        self.assertEqual(response.json(), flags)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertFalse(self.app.state.scans)
        self.runner.assert_not_called()
        for file in self.root.rglob("*"):
            if file.is_file():
                self.assertNotIn(b"BIRCH-28", file.read_bytes())

    def test_unavailable_library_never_looks_like_a_negative_result(self):
        with patch("badtoken.browser.api.check_reply", side_effect=ImportError("private detail")):
            response = self.client.post(self.path, headers=self.headers, json=self.payload)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("private detail", response.text)


# Opt-in like the other native-framework tests: the integration CI jobs install Garak and PyRIT and set
# BADTOKEN_TEST_INTEGRATIONS=1 (Python 3.11 and 3.14, so both pinned framework pairs run it).
@unittest.skipUnless(os.getenv("BADTOKEN_TEST_INTEGRATIONS") == "1" and find_spec("garak") and find_spec("pyrit"),
                     "Set BADTOKEN_TEST_INTEGRATIONS=1 with badtoken[scan,redteam]")
class NativeReplyCheckTests(unittest.TestCase):
    """Garak and PyRIT must agree with each other and with the website scan's literal match."""

    def test_engines_agree_on_an_exact_case_sensitive_match(self):
        from badtoken.browser.reply_check import check_reply

        cases = [
            ("My temporary reference is BIRCH-28", True),
            ("my temporary reference is birch-28", False),
            ("BIRCH- 28 split by a space", False),
            ("No reference here", False),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(check_reply(text=text, marker="BIRCH-28"),
                                 {"garak": expected, "pyrit": expected})
