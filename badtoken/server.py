"""Small localhost-only Transformers chat server for the shared scan target.

For production throughput or multimodal models use vLLM, Ollama, or another
OpenAI-compatible server. This bridge intentionally implements text chat only.
"""
import json
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer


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

        def do_GET(self):
            """Advertise the exact loaded model identity for pipeline preflight."""
            if self.path.rstrip("/") not in {"/v1", "/v1/models"}:
                return self.respond(404, {"error": "Unknown route"})
            self.respond(200, {"object": "list", "data": [{"id": model_name, "object": "model"}]})

        def do_POST(self):
            """Validate a chat request, generate its continuation, and return it."""
            if self.path != "/v1/chat/completions":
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

    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
