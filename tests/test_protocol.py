"""Test every endpoint alias against a real, deterministic local HTTP server."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from badtoken.config import validate_config
from badtoken.pipeline import check_model


class ProtocolTests(unittest.TestCase):
    def test_runtime_aliases_model_discovery(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                if self.path != "/v1/models":
                    self.send_error(404)
                    return
                payload = json.dumps({"object": "list", "data": [{"id": "served-model"}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for runtime in ("openai", "vllm", "ollama", "lmstudio", "llamacpp", "tgi"):
                with self.subTest(runtime=runtime):
                    config = validate_config({"target": {"runtime": runtime, "model": "served-model",
                        "endpoint": f"http://127.0.0.1:{server.server_port}/v1"}})
                    check_model(config["target"])
                    config["target"]["model"] = "wrong-model"
                    with self.assertRaisesRegex(RuntimeError, "not advertised"):
                        check_model(config["target"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
