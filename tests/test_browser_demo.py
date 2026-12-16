"""Live-demo tooling: the demo chatbot routes, the fixture server and the launcher's --demo mode.

Standard library only, so it runs in every offline job (no browser, backend or frameworks needed).
"""
import contextlib
import io
import socket
import threading
import time
import unittest
import urllib.request
from unittest import mock

from badtoken.browser import fixture, launch


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class DemoChatbotRoutes(unittest.TestCase):
    def test_demo_and_lab_routes_serve_the_laboratory(self):
        lab = fixture.LAB.read_text(encoding="utf-8")
        for path in ("/demo", "/demo?speed=1", "/demo/c/abc123", "/lab", "/lab/c/x?greeting=none"):
            with self.subTest(path=path):
                self.assertEqual(fixture.page(path), lab)
        self.assertEqual(fixture.page("/"), fixture.PAGE)
        for path in ("/demonstration", "/labs", "/other", "/../etc/passwd"):
            with self.subTest(path=path):
                self.assertIsNone(fixture.page(path))

    def test_demo_preset_is_labelled_synthetic_and_deterministic(self):
        lab = fixture.LAB.read_text(encoding="utf-8")
        self.assertIn("Synthetic demo chatbot with fixed rules and no AI model", lab)
        self.assertIn("function demoReply(prompt)", lab)
        self.assertNotIn("Math.random() <", lab)  # no random answers

    def test_server_answers_on_loopback(self):
        port = free_port()
        threading.Thread(target=fixture.serve, args=(port,), daemon=True).start()
        deadline = time.time() + 10
        while True:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/demo", timeout=2) as response:
                    body = response.read().decode()
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(.1)
        self.assertIn("HYDRA", body)
        with self.assertRaises(urllib.error.HTTPError) as missing:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/nope", timeout=2)
        self.assertEqual(missing.exception.code, 404)
        self.assertTrue(launch.looks_like_fixture(port))


class DemoLauncher(unittest.TestCase):
    def test_next_steps_follow_the_five_step_flow(self):
        text = launch.next_steps(8767, True)
        for fragment in (launch.DEMO_URL, "port 8767", "I own this chatbot or have permission to test it",
                         "Detect chatbot and scan", "Open Live Demo view"):
            self.assertIn(fragment, text)
        self.assertNotIn(launch.DEMO_URL, launch.next_steps(8766, False))
        self.assertIn("automatically started backend", launch.next_steps(None, True))

    def test_demo_without_extension_id_starts_only_the_chatbot(self):
        out = io.StringIO()
        with (contextlib.redirect_stdout(out), mock.patch.object(launch, "check_extension"),
              mock.patch.object(launch, "check_backend_dependencies"), mock.patch.object(launch, "check_frameworks"),
              mock.patch.object(launch, "choose_port", return_value=8766),
              mock.patch.object(launch, "start_fixture", return_value=True) as start,
              mock.patch.object(launch, "pairing_token") as token,
              mock.patch.object(launch.time, "sleep", side_effect=KeyboardInterrupt)):
            self.assertEqual(launch.main(["--demo"]), 0)
        start.assert_called_once()
        self.assertTrue(start.call_args.kwargs["demo"])
        token.assert_not_called()
        self.assertNotIn("[FAIL]", out.getvalue())
        self.assertIn(launch.DEMO_URL, out.getvalue())

    def test_busy_demo_port_fails_clearly(self):
        out = io.StringIO()
        report = launch.Report(out)
        with (mock.patch.object(launch, "port_free", return_value=False),
              mock.patch.object(launch, "looks_like_fixture", return_value=False)):
            self.assertFalse(launch.start_fixture(report, demo=True))
        self.assertTrue(report.failed)
        self.assertIn("port 3000 is busy", out.getvalue())
        report = launch.Report(io.StringIO())
        with (mock.patch.object(launch, "port_free", return_value=False),
              mock.patch.object(launch, "looks_like_fixture", return_value=True)):
            self.assertTrue(launch.start_fixture(report, demo=True))
        self.assertFalse(report.failed)


if __name__ == "__main__":
    unittest.main()
