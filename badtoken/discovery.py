"""Read-only OpenAI-compatible model discovery for onboarding.

No inference or model download occurs. Non-loopback connections require opt-in.
"""
from __future__ import annotations

import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from .config import PORTS, RUNTIMES, api_key, validate_endpoint


def discover_models(
    runtime: str,
    endpoint: str | None = None,
    *,
    api_key_env: str = "BADTOKEN_API_KEY",
    timeout: float = 10.0,
    allow_remote: bool = False,
) -> dict:
    if runtime not in RUNTIMES - {"transformers"}:
        raise ValueError("Model discovery requires an OpenAI-compatible endpoint runtime")
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 0 < timeout <= 120:
        raise ValueError("Timeout must be between 0 and 120 seconds")
    url = validate_endpoint(endpoint or f"http://127.0.0.1:{PORTS.get(runtime, 8000)}/v1")
    host = urlsplit(url).hostname
    local = host in {"localhost", "127.0.0.1", "::1"}
    if not local and not allow_remote:
        raise ValueError("Remote model discovery requires --allow-remote; verify endpoint authorization first")
    if not local and urlsplit(url).scheme != "https":
        raise ValueError("Remote model discovery requires HTTPS; use a TLS endpoint or localhost SSH tunnel")
    target = {"endpoint": url, "api_key_env": api_key_env}
    request = Request(url + "/models", headers={
        "Authorization": "Bearer " + api_key(target),
        "Accept": "application/json",
    })
    try:
        with urlopen(request, timeout=timeout) as response:
            # Bound the response even when the endpoint is misconfigured.
            payload = response.read(2_000_001)
    except HTTPError as exc:
        if exc.code in {401, 403}:
            raise ConnectionError(
                f"Model discovery was denied (HTTP {exc.code}); check {api_key_env} and permissions"
            ) from exc
        if exc.code == 404:
            raise ConnectionError("Model discovery route /models not found; verify the API base URL") from exc
        raise ConnectionError(f"Model discovery returned HTTP {exc.code}") from exc
    except (OSError, URLError) as exc:
        raise ConnectionError(f"Cannot reach model discovery endpoint at {url}/models: {exc}") from exc
    if len(payload) > 2_000_000:
        raise ValueError("Model discovery response exceeded 2 MB")
    try:
        data = json.loads(payload)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Model discovery endpoint did not return valid JSON") from exc
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        raise ValueError("Expected OpenAI-compatible /models JSON with a data array")
    names = sorted({item["id"].strip() for item in data["data"]
                    if isinstance(item, dict) and isinstance(item.get("id"), str)
                    and item["id"].strip()})
    return {
        "runtime": runtime,
        "endpoint": url,
        "models": names,
        "count": len(names),
        "note": "Model discovery is read-only; it does not verify inference, install models, or authorize scanning.",
    }
