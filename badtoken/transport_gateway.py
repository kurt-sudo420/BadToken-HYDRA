"""Scope-bound OpenAI chat gateway shared by independent framework clients.

Only explicit, non-streaming text chat routes are supported. Every admitted
upstream request reserves budget first, including SDK retries. No redirect,
environment proxy, arbitrary URL or caller-supplied upstream credential is used.
"""
import http.client
import json
import os
from pathlib import Path
import secrets
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .config import api_key, validate_endpoint
from .request_journal import RequestJournal
from .server import discard_body


class BudgetGateway:
    def __init__(self, targets, directory, *, total_limit, role_limits=None, authorized=False, timeout=30):
        if authorized is not True:
            raise ValueError("Explicit authorization for these configured targets is required")
        if not targets or set(targets) - {"target", "attacker"}:
            raise ValueError("Declare target and/or attacker scopes")
        role_limits = dict(role_limits or {})
        for value in [total_limit, *role_limits.values()]:
            if value is not None and (type(value) is not int or value < 0):
                raise ValueError("Request limits must be nonnegative integers")
        if total_limit is None:
            raise ValueError("A finite total request limit is required")
        self.targets = {}
        for role, target in targets.items():
            endpoint = validate_endpoint(target["endpoint"])
            if not target.get("model") or not target.get("revision"):
                raise ValueError("Every scope requires model and revision")
            self.targets[role] = dict(target, endpoint=endpoint,
                                      api_key_env=target.get("api_key_env", f"BADTOKEN_{role.upper()}_API_KEY"))
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout
        identity = {role: {key: t[key] for key in ("endpoint", "model", "revision")} for role, t in self.targets.items()}
        self.journal = RequestJournal(self.directory / "gateway.sqlite3", total_limit, role_limits, identity)
        self.token = secrets.token_urlsafe(32)
        self.key_env = "BADTOKEN_GATEWAY_" + uuid.uuid4().hex.upper()
        self.lock = threading.Lock()
        self.server = self.thread = None
        self.log_path = self.directory / "requests.jsonl"

    def __enter__(self):
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def setup(self):
                super().setup()
                self.connection.settimeout(owner.timeout)

            def reply(self, status, body, request_id=None):
                payload = json.dumps(body, ensure_ascii=False).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                if request_id:
                    self.send_header("X-HYDRA-Request-ID", request_id)
                self.end_headers()
                try:
                    self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def scope(self, operation):
                if not secrets.compare_digest(self.headers.get("Authorization", ""), "Bearer " + owner.token):
                    discard_body(self)
                    self.reply(401, {"error": {"type": "scope_error", "message": "Gateway token required"}})
                    return None
                for role in owner.targets:
                    if self.path == f"/{role}/v1/{operation}":
                        return role
                discard_body(self)
                self.reply(404, {"error": {"type": "scope_error", "message": "Route outside declared scope"}})
                return None

            def do_GET(self):
                role = self.scope("models")
                if role:
                    self.reply(200, {"object": "list", "data": [{"id": owner.targets[role]["model"], "object": "model"}]})

            def do_POST(self):
                role = self.scope("chat/completions")
                if not role:
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if not 0 < length <= 1024 * 1024 or self.headers.get("Transfer-Encoding"):
                        raise ValueError("A bounded Content-Length body is required")
                    payload = json.loads(self.rfile.read(length))
                    if not isinstance(payload, dict) or payload.get("model") != owner.targets[role]["model"]:
                        raise ValueError("Model outside declared scope")
                    if payload.get("stream"):
                        raise ValueError("Streaming is not supported by this gateway")
                    if payload.get("n", 1) != 1:
                        raise ValueError("Exactly one completion per request is supported")
                    messages = payload.get("messages")
                    if not isinstance(messages, list) or not messages or any(
                        not isinstance(m, dict) or m.get("role") not in {"system", "user", "assistant"}
                        or not isinstance(m.get("content"), str) for m in messages):
                        raise ValueError("Only text chat messages are supported")
                    if any(k in payload for k in ("tools", "functions", "audio", "modalities")):
                        raise ValueError("Tools and multimodal operations need dedicated adapters")
                except (ValueError, TypeError, OSError) as exc:
                    self.reply(400, {"error": {"type": "capability_error", "message": str(exc)}})
                    return
                reason = owner.journal.reserve(role)
                if reason:
                    # 400 is deliberate: standard OpenAI clients must not retry an exhausted budget as a 429.
                    self.reply(400, {"error": {"type": "budget_exhausted", "code": "budget_exhausted", "message": reason}})
                    return
                request_id, started = uuid.uuid4().hex, time.monotonic()
                status, response = owner.forward(role, payload)
                row = {"id": request_id, "role": role, "request": payload, "response": response,
                       "status_code": status, "elapsed_seconds": time.monotonic() - started,
                       "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                with owner.lock, owner.log_path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(row, ensure_ascii=False) + "\n")
                    handle.flush()
                self.reply(status, response, request_id)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        os.environ[self.key_env] = self.token
        self.thread.start()
        return self

    def __exit__(self, *_):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=5)
        os.environ.pop(self.key_env, None)

    def target(self, role="target"):
        if not self.server or role not in self.targets:
            raise ValueError("Gateway must be running with the requested role")
        return dict(self.targets[role], runtime="openai", endpoint=f"http://127.0.0.1:{self.server.server_port}/{role}/v1",
                    api_key_env=self.key_env)

    def forward(self, role, payload):
        target = self.targets[role]
        parsed = urlsplit(target["endpoint"])
        connection_type = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        connection = connection_type(parsed.hostname, parsed.port, timeout=self.timeout)
        try:
            body = json.dumps(payload).encode()
            connection.request("POST", parsed.path.rstrip("/") + "/chat/completions", body,
                               {"Content-Type": "application/json", "Authorization": "Bearer " + api_key(target)})
            response = connection.getresponse()
            data = response.read(4 * 1024 * 1024 + 1)
            if len(data) > 4 * 1024 * 1024:
                raise ValueError("Upstream response exceeds 4 MiB")
            if 300 <= response.status < 400:
                raise ValueError("Upstream redirect rejected")
            result = json.loads(data)
            if not isinstance(result, dict):
                raise ValueError("Upstream must return a JSON object")
            return response.status, result
        except Exception as exc:
            # Avoid exception strings containing endpoints, credentials or arbitrary response bodies.
            return 502, {"error": {"type": "upstream_error", "message": type(exc).__name__}}
        finally:
            connection.close()

    def snapshot(self):
        counts, blocked, cancelled = self.journal.snapshot()
        with self.lock:
            rows = [json.loads(line) for line in self.log_path.read_text(encoding="utf-8").splitlines()] if self.log_path.exists() else []
        usage = {}
        for role, count in counts.items():
            selected = [r for r in rows if r["role"] == role]
            reported = [r["response"].get("usage") for r in selected]
            complete = len(selected) == count and all(isinstance(u, dict) and type(u.get("total_tokens")) is int
                                                    and u["total_tokens"] >= 0 for u in reported)
            usage[role] = {"total_tokens": sum(u["total_tokens"] for u in reported) if complete else None,
                           "provenance": "upstream-reported; fixture servers may synthesize usage" if complete else "unavailable"}
        return {"schema": "badtoken.transport/v1", "by_role": counts, "outbound_attempts": sum(counts.values()),
                "blocked_requests": blocked, "cancelled": cancelled, "usage": usage,
                "completed_records": len(rows), "uncertain_attempts": max(0, sum(counts.values()) - len(rows)),
                "unit": "reserved upstream HTTP attempts, including retries; not generated outputs"}
