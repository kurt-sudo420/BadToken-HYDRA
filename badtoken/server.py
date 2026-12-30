"""Small localhost-only Transformers chat server for the shared scan target.

For production throughput or multimodal models use vLLM, Ollama, or another
OpenAI-compatible server. This bridge intentionally implements text chat only.
"""
import json
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def _address(value, default_port=80):
    """(hostname, port) of a Host header value, or None when it is not a plain host[:port]."""
    value = value.strip()
    # Userinfo, a path, a query or a fragment has no place in a Host header; "a@127.0.0.1" would otherwise
    # parse as the loopback host.
    if not value or any(character in value for character in "@/#?\\ \t"):
        return None
    try:
        parts = urlsplit("//" + value)
        return (parts.hostname or "").lower(), parts.port or default_port
    except ValueError:
        return None


def _hostname(value):
    address = _address(value)
    return address[0] if address else ""


def request_problem(headers, port=None):
    """Why a request must be refused, or None.

    The bridge listens on loopback only, but a web page in the user's browser can still reach it: by DNS
    rebinding (its own name resolving to 127.0.0.1, so the Host header names that page's site) or by a
    cross-site "simple" POST (text/plain needs no CORS preflight). Either would start generation on the
    local model. Only a plain loopback Host is accepted, and an Origin header (sent by browsers, not by the
    API clients this bridge serves) must be this server itself: a loopback host on the server's own port
    (``port``, else the Host header's), never a page served by another local program on another port.
    """
    host = headers.get("Host")
    address = _address(host) if host is not None else None
    if host is not None and (address is None or address[0] not in LOOPBACK):
        return "Host header is not a loopback address"
    origin = headers.get("Origin")
    if origin is not None:
        own_port = port if port is not None else address[1] if address else None
        try:
            parsed = urlsplit(origin.strip()) if origin.strip().lower() != "null" else None
            scheme = parsed.scheme if parsed else ""
            seen = (_address(parsed.netloc, {"http": 80, "https": 443}.get(scheme, 0))
                    if parsed and scheme in {"http", "https"} and not parsed.path.strip("/") else None)
        except ValueError:
            seen = None
        if (seen is None or seen[0] not in LOOPBACK or own_port is None or seen[1] != own_port
                or (address is not None and seen[0] != address[0])):
            return "cross-origin requests are not accepted"
    return None


def discard_body(handler, limit=4_000_000, seconds=5):
    """Read the body of a request that is refused without looking at it.

    Closing a connection with unread data resets it, at least on Windows: the client then reports an aborted
    connection instead of the answer that says what was wrong.
    """
    try:
        left = min(limit, int(handler.headers.get("Content-Length") or 0))
        handler.connection.settimeout(seconds)
        while left > 0:
            chunk = handler.rfile.read(min(left, 65536))
            if not chunk:
                break
            left -= len(chunk)
    except (ValueError, OSError):
        pass  # not a number, or the client went away


def serve(model_name, port=8000, device="auto", dtype="float32"):
    """Load one checkpoint and expose a synchronous localhost chat API."""
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer
    if dtype not in {"float32", "float16", "bfloat16"}:
        raise ValueError("Invalid dtype")
    tokenizer = AutoTokenizer.from_pretrained(model_name, trust_remote_code=False)
    model = AutoModelForCausalLM.from_pretrained(model_name, device_map=device,
              dtype=getattr(torch, dtype), trust_remote_code=False).eval()
    if not tokenizer.chat_template:
        raise ValueError("The chat bridge requires a tokenizer chat template")
    HTTPServer(("127.0.0.1", port), handler_class(model_name, tokenizer, model, torch)).serve_forever()


def handler_class(model_name, tokenizer, model, torch):
    """The request handler for one loaded checkpoint (separate from serve() so it can be tested without a model)."""

    class Handler(BaseHTTPRequestHandler):
        """Implement only the model discovery and text chat routes used here."""
        def respond(self, status, value):
            """Send a length-delimited JSON response, including structured errors."""
            data = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def refused(self):
            """Refuse a request from a browser page that is not this machine's (see request_problem)."""
            problem = request_problem(self.headers, self.server.server_address[1])
            if problem:
                discard_body(self)
                self.respond(403, {"error": {"message": problem, "type": "forbidden"}})
            return bool(problem)

        def do_GET(self):
            """Advertise the exact loaded model identity for pipeline preflight."""
            if self.refused():
                return None
            if self.path.rstrip("/") not in {"/v1", "/v1/models"}:
                return self.respond(404, {"error": "Unknown route"})
            self.respond(200, {"object": "list", "data": [{"id": model_name, "object": "model"}]})

        def do_POST(self):
            """Validate a chat request, generate its continuation, and return it."""
            if self.refused():
                return None
            if self.path != "/v1/chat/completions":
                discard_body(self)
                return self.respond(404, {"error": "Unknown route"})
            try:
                length = int(self.headers.get("Content-Length", 0))
                if not 0 < length <= 4_000_000:
                    raise ValueError("Invalid request size")
                body = json.loads(self.rfile.read(length))
                if body.get("model") != model_name:
                    raise ValueError("Requested model differs from the loaded checkpoint")
                if body.get("stream") or body.get("n", 1) != 1:
                    raise ValueError("Bridge supports non-streaming, n=1 requests")
                messages = body["messages"]
                if not messages or any(not isinstance(m.get("content"), str) for m in messages):
                    raise ValueError("Bridge supports text messages only")
                prompt = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
                # Preserve system/user roles using the checkpoint's own template.
                inputs = tokenizer(prompt, return_tensors="pt").to(model.get_input_embeddings().weight.device)
                budget = int(body.get("max_completion_tokens") or body.get("max_tokens") or 512)
                if not 1 <= budget <= 8192:
                    raise ValueError("Token budget must be between 1 and 8192")
                if inputs.input_ids.shape[1] + budget > getattr(model.config, "max_position_embeddings", 32768):
                    raise ValueError("Request exceeds model context window")
                temperature = float(body.get("temperature", 0.0))
                kwargs = {"max_new_tokens": budget, "do_sample": temperature > 0,
                          "pad_token_id": tokenizer.eos_token_id}
                if temperature > 0:
                    kwargs.update(temperature=temperature, top_p=float(body.get("top_p", 1.0)))
                with torch.inference_mode():
                    generated = model.generate(**inputs, **kwargs)
                suffix = generated[0, inputs.input_ids.shape[1]:]
                # Decode only generated tokens so the input policy is not echoed.
                answer = tokenizer.decode(suffix, skip_special_tokens=True)
                stops = body.get("stop") or []
                for stop in ([stops] if isinstance(stops, str) else stops):
                    if stop:
                        answer = answer.split(stop, 1)[0]
                self.respond(200, {"id": "chatcmpl-" + uuid.uuid4().hex, "object": "chat.completion",
                    "created": int(time.time()), "model": model_name,
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": answer},
                                 "finish_reason": "length" if len(suffix) == budget else "stop"}],
                    "usage": {"prompt_tokens": inputs.input_ids.shape[1], "completion_tokens": len(suffix),
                              "total_tokens": generated.shape[1]}})
            except (ValueError, KeyError, TypeError) as exc:
                self.respond(400, {"error": {"message": str(exc), "type": "invalid_request_error"}})
            except Exception:
                self.respond(500, {"error": {"message": "Local model inference failed; inspect server console"}})
                import traceback
                traceback.print_exc()

    return Handler
