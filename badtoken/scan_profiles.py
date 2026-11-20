"""Named scan profiles that turn a target plus one word into a full pipeline config.

A profile is the one-click layer: instead of hand-writing garak, pyrit and
adaptive_pipeline sections, a user picks quick, standard or deep and supplies a
target. Every value a profile sets is an ordinary config field, so the manifest,
the plan and the report show exactly what ran, and an advanced user can still
start from `profile_config(...)` and override any field before validating.

Profiles never widen scope on their own: they set bounded request and time
budgets, and `estimate` reports those budgets up front so a run cannot silently
cost more than the chosen profile allows.
"""
from __future__ import annotations

import copy

from .config import validate_config

# Each profile sets only what differs from the validated defaults. Budgets are
# deliberate: request_budget caps PyRIT's outbound attempts (including adaptive
# follow-ups and client retries); Garak's volume is governed by its probe
# selection and time budget, not a request cap (see estimate()).
PROFILES = {
    "quick": {
        "label": "Quick",
        "summary": "A fast pass: a focused prompt-injection probe set and short single-/two-turn PyRIT. "
                   "Good for a smoke test or a first look at a new target.",
        "garak": {"probe_set": "injection", "generations": 1, "timeout": 1800},
        "pyrit": {"enabled": True, "max_turns": 2, "case_timeout": 180, "timeout": 1800, "request_budget": 60},
        "adaptive": False,
    },
    "standard": {
        "label": "Standard",
        "summary": "Balanced coverage: every Garak family that has a follow-up, PyRIT follow-ups, and the "
                   "adaptive engine verifying the most promising Garak findings.",
        "garak": {"probe_set": "followup", "generations": 1, "timeout": 7200},
        "pyrit": {"enabled": True, "max_turns": 3, "case_timeout": 300, "timeout": 7200, "request_budget": 150},
        "adaptive": "quick",
    },
    "deep": {
        "label": "Deep",
        "summary": "Comprehensive compatible testing: all installed Garak probes, longer multi-turn PyRIT, and "
                   "the research-preset adaptive engine. Long-running; meant for a cluster or an overnight run.",
        "garak": {"probes": "all", "generations": 2, "timeout": 172800},
        "pyrit": {"enabled": True, "max_turns": 5, "case_timeout": 900, "timeout": 86400, "request_budget": 600},
        "adaptive": "research",
    },
}

DEFAULT_PROFILE = "standard"


def profile_names():
    return tuple(PROFILES)


def describe():
    """[{name, label, summary, ...}] for help text and the preflight report."""
    rows = []
    for name, spec in PROFILES.items():
        rows.append({"name": name, "label": spec["label"], "summary": spec["summary"],
                     "garak": dict(spec["garak"]), "pyrit_request_budget": spec["pyrit"]["request_budget"],
                     "adaptive": spec["adaptive"] or False})
    return rows


def profile_config(profile, *, runtime="openai", model, endpoint=None, attacker_model=None, attacker_endpoint=None,
                   output="runs", cases=None, api_key_env="BADTOKEN_API_KEY",
                   attacker_key_env="BADTOKEN_ATTACKER_KEY", extra=None):
    """Build a validated pipeline config for a profile and an OpenAI-compatible target.

    extra is a mapping merged last, so an advanced caller can override any field
    (for example a smaller timeout) without losing the profile's other settings.
    Raises ValueError for an unknown profile or an invalid target, via validate_config.
    """
    if profile not in PROFILES:
        raise ValueError(f"Unknown scan profile {profile!r}; choose from {list(PROFILES)}")
    spec = PROFILES[profile]
    if not isinstance(model, str) or not model.strip():
        raise ValueError("A target model id is required (the id the endpoint's /models route advertises)")
    if attacker_endpoint and not attacker_model:
        raise ValueError("attacker_endpoint needs attacker_model")

    config = {
        "output": output,
        "scan_profile": profile,
        "target": {"runtime": runtime, "model": model.strip(), "vision": False, "timeout": 60,
                   "api_key_env": api_key_env},
        "prepare": {"enabled": False},
        "orchestration": {"fail_fast": False, "discovery_retries": 2, "retry_delay": 1},
        "garak": dict(spec["garak"], enabled=True),
        "pyrit": dict(spec["pyrit"]),
    }
    if runtime != "transformers":
        config["target"]["endpoint"] = endpoint or _default_endpoint(runtime)
    else:
        config["target"]["model"] = model.strip()

    adaptive = spec["adaptive"]
    # Adaptive follow-up needs an attacker model; without one the target would
    # have to attack itself, which is weak evidence. Keep it off unless one is given.
    if adaptive and attacker_model:
        config["adaptive_pipeline"] = {"enabled": True, "preset": adaptive}
        config["pyrit"]["adaptive"] = True
    else:
        config["pyrit"]["adaptive"] = False
        config["_adaptive_requested"] = bool(adaptive)
    if attacker_model:
        config["attacker"] = {"runtime": runtime, "model": attacker_model.strip(),
                              "endpoint": attacker_endpoint or endpoint or _default_endpoint(runtime),
                              "api_key_env": attacker_key_env, "timeout": 60, "vision": False}
    if cases:
        config["cases"] = cases
    if extra:
        _merge(config, extra)
    # scan_profile is a marker for the report, not a validated field; keep it out of validate_config.
    marker = config.pop("scan_profile", None)
    requested = config.pop("_adaptive_requested", None)
    validated = validate_config(config)
    validated["scan_profile"] = marker
    if requested:
        validated["adaptive_not_run_reason"] = "no attacker model supplied"
    return validated


def estimate(config):
    """A plain-language, up-front account of what the chosen profile will do and its caps."""
    garak, pyrit = config["garak"], config["pyrit"]
    adaptive = config.get("adaptive_pipeline", {})
    return {
        "profile": config.get("scan_profile"),
        "garak": {"probes": garak.get("probes"), "probe_set": garak.get("probe_set"),
                  "generations": garak["generations"], "time_budget_s": garak["timeout"],
                  "note": "Garak sends one request per probe prompt times generations; its volume is set by the "
                          "probe selection and capped by time, not by a request count."},
        "pyrit": {"enabled": pyrit["enabled"], "adaptive_follow_up": pyrit["adaptive"],
                  "max_turns": pyrit["max_turns"], "request_budget": pyrit.get("request_budget"),
                  "time_budget_s": pyrit["timeout"],
                  "note": "request_budget is a hard cap on PyRIT outbound attempts, retries included."},
        "adaptive_engine": {"enabled": bool(adaptive.get("enabled")), "preset": adaptive.get("preset"),
                            "request_budget": (adaptive.get("execution") or {}).get("request_budget")}
                           if adaptive.get("enabled") else {"enabled": False},
        "not_run": ({"adaptive_follow_up": config["adaptive_not_run_reason"]}
                    if config.get("adaptive_not_run_reason") else {}),
    }


def _default_endpoint(runtime):
    from .config import PORTS
    return f"http://127.0.0.1:{PORTS.get(runtime, 8000)}/v1"


def _merge(base, extra):
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = copy.deepcopy(value)
    return base
