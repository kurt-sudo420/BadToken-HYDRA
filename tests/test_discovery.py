"""Read-only model ID discovery using the built-in localhost mock."""
import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from badtoken.cli import main
from badtoken.discovery import discover_models
from badtoken.mock_target import MockTarget


class DiscoveryTests(unittest.TestCase):
    def invoke(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main(list(args))
        return status, stdout.getvalue(), stderr.getvalue()

    def test_local_mock_returns_unique_sorted_model_ids(self):
        with MockTarget(models=("zeta", "alpha", "alpha")) as mock:
            result = discover_models("openai", mock.endpoint)
            self.assertEqual(result["models"], ["alpha", "zeta"])
            self.assertEqual(result["count"], 2)
            self.assertEqual(mock.requests, [])  # model list only; never a chat inference

    def test_cli_prints_human_friendly_and_json_output(self):
        with MockTarget(models=("model-a",)) as mock:
            status, out, err = self.invoke("models", "--runtime", "openai",
                                           "--endpoint", mock.endpoint)
            self.assertEqual(status, 0, err)
            self.assertIn("model-a", out)
            self.assertIn("badtoken init", out)
            status, out, err = self.invoke("models", "--runtime", "openai",
                                           "--endpoint", mock.endpoint, "--json")
            self.assertEqual(status, 0, err)
            self.assertEqual(json.loads(out)["models"], ["model-a"])

    def test_nonlocal_requires_opt_in_without_request(self):
        with self.assertRaisesRegex(ValueError, "--allow-remote"):
            discover_models("openai", "https://some.example/v1")
        status, _, err = self.invoke("models", "--runtime", "openai",
                                     "--endpoint", "https://some.example/v1")
        self.assertEqual(status, 1)
        self.assertIn("--allow-remote", err)

    def test_remote_http_rejected_even_when_opted_in(self):
        with self.assertRaisesRegex(ValueError, "requires HTTPS"):
            discover_models("openai", "http://research.example/v1", allow_remote=True)

    def test_endpoint_userinfo_and_wrong_route_rejected(self):
        with self.assertRaisesRegex(ValueError, "credentials"):
            discover_models("openai", "http://user:secret@127.0.0.1:8080/v1")
        with MockTarget() as mock:
            with self.assertRaisesRegex(ConnectionError, "route /models not found"):
                discover_models("openai", mock.endpoint + "/wrong")

    def test_validates_timeout_and_remote_credential_requirements(self):
        with self.assertRaisesRegex(ValueError, "Timeout"):
            discover_models("openai", timeout=-1)
        with patch.dict(os.environ, {"BADTOKEN_TEST_REMOTE_KEY": ""}):
            with self.assertRaisesRegex(ValueError, "BADTOKEN_TEST_REMOTE_KEY"):
                discover_models("openai", "https://some.example/v1",
                                api_key_env="BADTOKEN_TEST_REMOTE_KEY", allow_remote=True)

    def test_empty_model_list_is_not_fabricated(self):
        with MockTarget(models=()) as mock:
            result = discover_models("openai", mock.endpoint)
            self.assertEqual(result["count"], 0)
            self.assertEqual(result["models"], [])
            status, out, _ = self.invoke("models", "--runtime", "openai",
                                          "--endpoint", mock.endpoint)
            self.assertEqual(status, 0)
            self.assertIn("none advertised", out)


if __name__ == "__main__":
    unittest.main()
