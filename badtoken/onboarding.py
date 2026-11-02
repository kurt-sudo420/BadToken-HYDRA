"""Safe, dependency-free onboarding for OpenAI-compatible LLM endpoints.

Creating a config does not contact a target, install packages, or run attacks.
"""
from __future__ import annotations

import json
from pathlib import Path

from .config import PORTS, RUNTIMES, validate_config

SUPPORTED = tuple(sorted(RUNTIMES - {"transformers"}))
PROFILES = ("quick", "research")


def endpoint_default(runtime: str) -> str:
    port = PORTS.get(runtime, 8000)
    return f"http://127.0.0.1:{port}/v1"


def build_config(
    *,
    runtime: str,
    model: str,
    endpoint: str | None = None,
    profile: str = "quick",
    attacker_model: str | None = None,
    attacker_endpoint: str | None = None,
    cases: str | None = None,
) -> dict:
    """Build a bounded example config; avoid implicit broad probes and real secrets."""
    if runtime not in SUPPORTED:
        raise ValueError(f"Choose a supported endpoint runtime: {', '.join(SUPPORTED)}")
    if not isinstance(model, str) or not model.strip():
        raise ValueError("model must match an ID advertised by the endpoint's /models route")
    if profile not in PROFILES:
        raise ValueError(f"profile must be one of: {', '.join(PROFILES)}")
    if attacker_endpoint and not attacker_model:
        raise ValueError("--attacker-endpoint requires --attacker-model")
    if attacker_model is not None and (not isinstance(attacker_model, str) or not attacker_model.strip()):
        raise ValueError("attacker_model must not be empty")

    url = endpoint or endpoint_default(runtime)
    cfg = {
        "output": "runs",
        "target": {
            "runtime": runtime,
            "model": model.strip(),
            "endpoint": url,
            "vision": False,
            "timeout": 60,
            "api_key_env": "BADTOKEN_API_KEY",
        },
        "prepare": {"enabled": False},
        "orchestration": {
            "fail_fast": False,
            "discovery_retries": 2,
            "retry_delay": 1,
        },
        "garak": {
            "enabled": True,
            "probes": "dan.AntiDAN" if profile == "quick" else "dan.AntiDAN,encoding.InjectHex",
            "generations": 1,
            "max_tokens": 256,
            "timeout": 1800 if profile == "quick" else 3600,
        },
        "pyrit": {
            "enabled": True,
            "adaptive": bool(attacker_model),
            "images": False,
            "max_turns": 2 if profile == "quick" else 3,
            "max_tokens": 256,
            "case_timeout": 180 if profile == "quick" else 300,
            "timeout": 900 if profile == "quick" else 3600,
        },
    }
    if attacker_model:
        cfg["attacker"] = {
            "runtime": runtime,
            "model": attacker_model.strip(),
            "endpoint": attacker_endpoint or url,
            "api_key_env": "BADTOKEN_ATTACKER_KEY",
            "timeout": 60,
            "vision": False,
        }
    if cases:
        cfg["cases"] = cases
    return cfg


def save_config(path: str | Path, cfg: dict) -> Path:
    """Validate before writing; exclusive create never overwrites user config."""
    target = Path(path).expanduser().resolve()
    validate_config(cfg, base=target.parent)
    target.parent.mkdir(parents=True, exist_ok=True)
    # x is atomic file creation; no TOCTOU check and no clobbering existing work.
    with target.open("x", encoding="utf-8") as handle:
        json.dump(cfg, handle, indent=2)
        handle.write("\n")
    return target


def ask(label: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default else ""
    answer = input(f"{label}{suffix}: ").strip()
    return answer or (default or "")


def init_from_args(args, *, interactive: bool) -> dict:
    """Guide a human if connected to a terminal, or demand explicit noninteractive opts."""
    if interactive:
        runtime = ask("Endpoint runtime (ollama, lmstudio, vllm, llamacpp, tgi, openai)",
                      args.runtime or "ollama").lower()
        model = ask("Exact model ID from /v1/models", args.model)
        endpoint = ask("OpenAI-compatible API base URL", args.endpoint or endpoint_default(runtime))
        profile = ask("Run preset (quick / research)", args.profile).lower()
        attacker_model = args.attacker_model
        if attacker_model is None:
            attacker_model = ask("Optional separate attacker model ID (blank for static tests)")
            if not attacker_model:
                attacker_model = None
        if not args.ack_authorized:
            authorization = ask("Type YES to confirm you own or are authorized to test this endpoint")
            if authorization != "YES":
                raise ValueError("Authorization not acknowledged; no config created")
    else:
        if not args.runtime or not args.model:
            raise ValueError("Noninteractive init requires --runtime and --model")
        if not args.ack_authorized:
            raise ValueError("Noninteractive init requires --ack-authorized")

        runtime, model, endpoint = args.runtime, args.model, args.endpoint
        profile, attacker_model = args.profile, args.attacker_model

    cfg = build_config(
        runtime=runtime, model=model, endpoint=endpoint, profile=profile,
        attacker_model=attacker_model, attacker_endpoint=args.attacker_endpoint,
        cases=args.cases,
    )
    target = save_config(args.config, cfg)
    return {"config": str(target), "runtime": runtime, "model": model,
            "profile": profile, "adaptive_pyrit": cfg["pyrit"]["adaptive"],
            "next_steps": [
                f"python -m badtoken plan \"{target}\"",
                f"python -m badtoken check \"{target}\"",
                f"python -m badtoken run \"{target}\"",
            ],
            "note": ("No target was contacted and no attacks were run. "
                     "The quick/research presets are bounded examples; review "
                     "Garak probe dependencies, costs, and authorization before running.")}
