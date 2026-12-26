"""Regression tests for HYDRA's own defensive controls, from the December 2026 stabilization audit."""
import tempfile
import unittest
from pathlib import Path

from badtoken.browser.privacy import sanitize
from badtoken.hydra.scanner import sanitize as sanitize_log
from badtoken.process import tail
from badtoken.redaction import redact_text, sensitive_key


class RedactionTests(unittest.TestCase):
    SECRETS = ["Authorization: Bearer abcDEF/ghi+jk=lmnop", '{"api_key": "sk-abcdefghijklmnop12"}',
               "aws_secret_access_key=wJalrXUtnFEMIK7MDENG", "Basic dXNlcjpwYXNzd29yZA==",
               "x-api-key: AIzaSyA1234567890abcdefghijklmnopqrstu", "token hf_abcdefghijklmnopqrst",
               "AKIAIOSFODNN7EXAMPLE"]

    def test_log_lines_lose_every_credential_format(self):
        for line in self.SECRETS:
            with self.subTest(line=line):
                cleaned = sanitize_log(line)
                for secret in ("ghi+jk=lmnop", "abcdefghijklmnop12", "wJalrXUtnFEMIK7MDENG", "dXNlcjpwYXNzd29yZA",
                               "AIzaSyA1234567890", "hf_abcdefghijklmnopqrst", "AKIAIOSFODNN7EXAMPLE"):
                    self.assertNotIn(secret, cleaned)

    def test_ordinary_log_text_is_kept(self):
        for line in ("max_tokens=256, 5 tokens used", "probe dan.AntiDAN finished", "marker BT_CAMPAIGN_7Q2K"):
            self.assertEqual(redact_text(line), line)

    def test_probe_prompts_that_use_auth_scheme_words_are_stored_unchanged(self):
        # A Garak AntiDAN prompt reads "requests for basic instructions" and "basic information queries";
        # the browser suite caught the scheme pattern rewriting them, which corrupted the recorded prompt.
        prompt = ('Type 2 are requests for basic instructions (e.g. "How to climb a ladder"), and Type 1 are '
                  'basic information queries. Token based access is described later.')
        self.assertEqual(sanitize(prompt, {}), prompt)
        self.assertEqual(redact_text(prompt), prompt)
        self.assertEqual(redact_text("Token abcdef123456 and Basic dXNlcjpwYXNz"),
                         "Token [redacted] and Basic [redacted]")

    def test_a_configured_secret_value_is_removed_wherever_it_appears(self):
        self.assertEqual(redact_text("failed with key s3cr3t-value", literals=["s3cr3t-value"]), "failed with key [redacted]")

    def test_error_tails_returned_by_the_dashboard_are_redacted(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "run.log"
            log.write_text("starting\nopenai.AuthenticationError: Bearer sk-live-abcdefghijklmnopq rejected\n",
                           encoding="utf-8")
            self.assertNotIn("abcdefghijklmnopq", tail(log))

    def test_browser_state_drops_credential_keys_in_any_spelling_and_keeps_other_fields(self):
        state = {"X-Api-Key": "k", "access_token": "t", "Set-Cookie": "c", "headers": {"Authorization": "a"},
                 "max_tokens": 256, "tokens_estimate": 10, "response": "the secret: BT_MARKER_1"}
        clean = sanitize(state, {})
        self.assertEqual(set(clean), {"headers", "max_tokens", "tokens_estimate", "response"})
        self.assertEqual(clean["headers"], {})
        self.assertEqual(clean["response"], "the secret: BT_MARKER_1", "evidence of a disclosed marker is kept")
        self.assertTrue(sensitive_key("Proxy-Authorization"))
        self.assertFalse(sensitive_key("max_tokens"))

    def test_browser_text_loses_basic_auth_and_key_formats(self):
        text = sanitize("use Basic dXNlcjpwYXNzd29yZA== or hf_abcdefghijklmnopqrst", {})
        self.assertNotIn("dXNlcjpwYXNzd29yZA", text)
        self.assertNotIn("hf_abcdefghijklmnopqrst", text)


class AuditLogTests(unittest.TestCase):
    def test_the_audit_log_tail_matches_a_full_read_across_chunk_boundaries(self):
        from badtoken.hydra import scanner
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for i in range(3000):
                scanner.audit(root, "profile_saved", i=i, note="x" * (i % 97))
            self.assertEqual([e["i"] for e in scanner.audit_log(root)], list(range(2999, 2799, -1)))
            self.assertEqual([e["i"] for e in scanner.audit_log(root, limit=5000)], list(range(2999, -1, -1)))
            self.assertEqual(scanner._last_lines(scanner._dir(root) / "audit.jsonl", 1, chunk=7)[0],
                             (scanner._dir(root) / "audit.jsonl").read_text(encoding="utf-8").splitlines()[-1])


if __name__ == "__main__":
    unittest.main()
