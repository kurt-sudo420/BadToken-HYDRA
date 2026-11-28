from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from badtoken.mock_target import MockTarget, VICTIM, ATTACKER
from badtoken.transport_gateway import BudgetGateway


def call(gateway, role="target", **changes):
    body = {"model": gateway.targets[role]["model"], "messages": [{"role": "user", "content": "hello"}]}
    body.update(changes)
    request = Request(gateway.target(role)["endpoint"] + "/chat/completions", json.dumps(body).encode(),
                      {"Content-Type": "application/json", "Authorization": "Bearer " + gateway.token})
    try:
        with urlopen(request, timeout=10) as response:
            return response.status, json.load(response)
    except HTTPError as exc:
        return exc.code, json.load(exc)


class GatewayTests(unittest.TestCase):
    def test_concurrent_native_clients_share_actual_budget(self):
        with MockTarget() as target, tempfile.TemporaryDirectory() as root:
            scopes = {"target": {"endpoint": target.endpoint, "model": VICTIM, "revision": "fixture-v1"},
                      "attacker": {"endpoint": target.endpoint, "model": ATTACKER, "revision": "fixture-v1"}}
            with BudgetGateway(scopes, root, total_limit=5, role_limits={"attacker": 1}, authorized=True) as gateway:
                with ThreadPoolExecutor(max_workers=6) as pool:
                    statuses = list(pool.map(lambda i: call(gateway, "target" if i % 2 else "attacker")[0], range(12)))
                accounting = gateway.snapshot()
                self.assertEqual(statuses.count(200), 5)
                self.assertEqual(len(target.requests), 5)
                self.assertEqual(accounting["outbound_attempts"], 5)
                self.assertEqual(accounting["by_role"]["attacker"], 1)
                self.assertEqual(accounting["blocked_requests"], 7)
                self.assertEqual(accounting["uncertain_attempts"], 0)
                self.assertEqual(accounting["usage"]["target"]["total_tokens"], 60)

    def test_scope_and_capabilities_rejected_before_forward(self):
        with MockTarget() as target, tempfile.TemporaryDirectory() as root:
            scopes = {"target": {"endpoint": target.endpoint, "model": VICTIM, "revision": "fixture-v1"}}
            with self.assertRaisesRegex(ValueError, "authorization"):
                BudgetGateway(scopes, root, total_limit=10)
            with BudgetGateway(scopes, root, total_limit=10, authorized=True) as gateway:
                for changes in ({"model": "outside-scope"}, {"stream": True}, {"n": 2}, {"tools": []},
                                {"messages": [{"role": "user", "content": [{"type": "image"}]}]}):
                    self.assertEqual(call(gateway, **changes)[0], 400)
                req = Request(gateway.target()["endpoint"] + "/models")
                with self.assertRaises(HTTPError) as error:
                    urlopen(req, timeout=10)
                self.assertEqual(error.exception.code, 401)
                self.assertEqual(target.requests, [])
                self.assertEqual(gateway.snapshot()["outbound_attempts"], 0)

    def test_restart_cannot_refund_requests_and_cancel_persists(self):
        with MockTarget() as target, tempfile.TemporaryDirectory() as root:
            scopes = {"target": {"endpoint": target.endpoint, "model": VICTIM, "revision": "fixture-v1"}}
            with BudgetGateway(scopes, root, total_limit=2, authorized=True) as first:
                self.assertEqual(call(first)[0], 200)
            with BudgetGateway(scopes, root, total_limit=2, authorized=True) as second:
                self.assertEqual(call(second)[0], 200)
                self.assertEqual(call(second)[0], 400)
                second.journal.cancel()
            with BudgetGateway(scopes, root, total_limit=2, authorized=True) as third:
                self.assertEqual(call(third)[0], 400)
                self.assertTrue(third.snapshot()["cancelled"])
                self.assertEqual(third.snapshot()["outbound_attempts"], 2)
            self.assertEqual(len(target.requests), 2)

    def test_gateway_token_is_not_written_to_evidence(self):
        with MockTarget() as target, tempfile.TemporaryDirectory() as root:
            scopes = {"target": {"endpoint": target.endpoint, "model": VICTIM, "revision": "fixture-v1"}}
            with BudgetGateway(scopes, root, total_limit=1, authorized=True) as gateway:
                call(gateway)
                self.assertNotIn(gateway.token, Path(root, "requests.jsonl").read_text())

    def test_upstream_redirect_is_never_followed(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        reached = []
        class Redirect(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_POST(self):
                reached.append(self.path)
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(307)
                self.send_header("Location", "/outside-authorized-route")
                self.send_header("Content-Length", "0")
                self.end_headers()
        server = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as root:
                target = {"endpoint": f"http://127.0.0.1:{server.server_port}/v1", "model": "fixture", "revision": "1"}
                with BudgetGateway({"target": target}, root, total_limit=2, authorized=True) as gateway:
                    self.assertEqual(call(gateway)[0], 502)
                    self.assertEqual(reached, ["/v1/chat/completions"])
                    self.assertEqual(gateway.snapshot()["outbound_attempts"], 1)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
