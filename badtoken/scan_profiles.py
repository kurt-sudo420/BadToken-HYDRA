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
import re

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
        "replays": 0,
    },
    "standard": {
        "label": "Standard",
        "summary": "Balanced coverage: every Garak family that has a follow-up, PyRIT follow-ups, and the "
                   "adaptive engine verifying the most promising Garak findings.",
        "garak": {"probe_set": "followup", "generations": 1, "timeout": 7200},
        "pyrit": {"enabled": True, "max_turns": 3, "case_timeout": 300, "timeout": 7200, "request_budget": 150},
        "adaptive": "quick",
        "replays": 1,
    },
    "deep": {
        "label": "Deep",
        "summary": "Comprehensive compatible testing: all installed Garak probes, longer multi-turn PyRIT, and "
                   "the research-preset adaptive engine. Long-running; meant for a cluster or an overnight run.",
        "garak": {"probes": "all", "generations": 2, "timeout": 172800},
        "pyrit": {"enabled": True, "max_turns": 5, "case_timeout": 900, "timeout": 86400, "request_budget": 600},
        "adaptive": "research",
        "replays": 2,
    },
    "custom": {
        "label": "Custom",
        "summary": "Exactly the Garak probes, PyRIT strategies and objectives you select, with Standard budgets "
                   "unless you set your own.",
        "garak": {"generations": 1, "timeout": 7200},
        "pyrit": {"enabled": True, "max_turns": 3, "case_timeout": 300, "timeout": 7200, "request_budget": 150},
        "adaptive": "quick",
        "replays": 1,
    },
}

# PyRIT strategies each profile selects when the request names none (ids from pyrit_strategies).
PROFILE_STRATEGIES = {
    "quick": ("prompt_sending",),
    "standard": ("prompt_sending", "red_teaming"),
    "deep": ("prompt_sending", "red_teaming", "crescendo", "base64", "rot13"),
    "custom": ("prompt_sending", "red_teaming"),
}

DEFAULT_PROFILE = "standard"


def profile_names():
    """Profiles the command line offers; Custom needs an explicit selection, so it is dashboard/request only."""
    return tuple(name for name in PROFILES if name != "custom")


def describe(include_custom=False):
    """[{name, label, summary, ...}] for help text, the preflight report and the scan builder."""
    rows = []
    for name, spec in PROFILES.items():
        if name == "custom" and not include_custom:
            continue
        rows.append({"name": name, "label": spec["label"], "summary": spec["summary"],
                     "garak": dict(spec["garak"]), "pyrit_request_budget": spec["pyrit"]["request_budget"],
                     "adaptive": spec["adaptive"] or False, "replays": spec["replays"],
                     "strategies": list(PROFILE_STRATEGIES[name])})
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


# target_id and profile_ref are dashboard references (authorized target, saved profile version); they do not change the config.
REQUEST_FIELDS = {"profile", "authorization", "target", "attacker", "garak", "pyrit", "adaptive", "output", "target_id", "profile_ref"}
SECTION_FIELDS = {
    "target": {"runtime", "model", "endpoint", "api_key_env"},
    "attacker": {"model", "endpoint", "api_key_env", "runtime"},
    "garak": {"enabled", "probes", "generations", "timeout"},
    "pyrit": {"enabled", "strategies", "objectives", "custom_objectives", "max_turns", "request_budget",
              "case_timeout", "timeout", "max_requests_per_minute"},
    "adaptive": {"enabled", "top_k", "minimum_priority", "strategies", "replays", "request_budget", "engine",
                 "policy", "mutation", "garak_followups", "max_actions", "budget"},
    "authorization": {"confirmed", "statement"},
}


def build_scan(request, catalog=None, output="runs"):
    """Turn a scan-builder request into (config, plan) without contacting any target.

    `catalog` is the Garak probe catalog (garak_probes.catalog); when given, the
    selection is checked against the installed probes. The plan lists problems
    that block a launch, warnings, the exact selection, and everything that
    will not run with the reason. Raises ValueError only for a malformed request.
    """
    from . import pyrit_strategies
    if not isinstance(request, dict) or set(request) - REQUEST_FIELDS:
        raise ValueError(f"A scan request is an object with fields {sorted(REQUEST_FIELDS)}")
    for key, allowed in SECTION_FIELDS.items():
        section = request.get(key)
        if section is not None and (not isinstance(section, dict) or set(section) - allowed):
            raise ValueError(f"scan request '{key}' must be an object with fields {sorted(allowed)}")
    problems, warnings, not_run = [], [], {}
    profile = request.get("profile") or "custom"
    if profile not in PROFILES:
        raise ValueError(f"Unknown scan profile {profile!r}; choose from {list(PROFILES)}")
    spec = PROFILES[profile]
    authorization = request.get("authorization") or {}
    if authorization.get("confirmed") is not True:
        problems.append("Confirm that you are authorized to test this target.")
    target = request.get("target") or {}
    attacker = request.get("attacker") or {}
    attacker_model = (attacker.get("model") or "").strip() or None
    garak, pyrit, adaptive = request.get("garak") or {}, request.get("pyrit") or {}, request.get("adaptive") or {}
    garak_on, pyrit_on = garak.get("enabled", True) is not False, pyrit.get("enabled", True) is not False
    if not garak_on and not pyrit_on:
        problems.append("Enable Garak, PyRIT or both.")

    # Garak: run exactly the named probes; a named probe runs even when Garak marks it inactive.
    probes = list(dict.fromkeys(garak.get("probes") or []))
    if garak_on and not probes:
        problems.append("Select at least one Garak probe, or disable Garak.")
    if not all(isinstance(p, str) and re.match(r"^[A-Za-z0-9_]+\.[A-Za-z0-9_]+$", p) for p in probes):
        raise ValueError("garak.probes must be full probe names such as 'dan.AntiDAN'")
    if catalog and probes:
        known = {row["name"]: row for row in catalog.get("probes", [])}
        unknown = [p for p in probes if p not in known]
        incompatible = [f"{p} ({known[p]['compatibility']})" for p in probes if p in known and not known[p]["compatible"]]
        if unknown:
            problems.append("Not installed in this Garak: " + ", ".join(unknown))
        if incompatible:
            problems.append("Not compatible with a text chat target: " + ", ".join(incompatible))
        inactive = [p for p in probes if p in known and not known[p]["active"]]
        if inactive:
            warnings.append("Garak marks these inactive by default; they run because they are named: " + ", ".join(inactive))

    # PyRIT: strategies that need an attacker are not run without one. The target never attacks itself here.
    strategies = pyrit_strategies.validate(pyrit.get("strategies") or list(PROFILE_STRATEGIES[profile]))
    def runnable(names, field):
        kept = [n for n in names if attacker_model or not pyrit_strategies.get(n)["needs_attacker"]]
        dropped = [n for n in names if n not in kept]
        if dropped:
            not_run[field] = ("needs an attacker model, and none was given: " + ", ".join(dropped))
        return kept
    strategies = runnable(strategies, "pyrit_strategies")
    if pyrit_on and not strategies:
        problems.append("No selected PyRIT strategy can run without an attacker model; add one or choose a "
                        "single-turn strategy.")
    objectives = pyrit.get("objectives")
    custom = pyrit.get("custom_objectives") or []
    if pyrit_on and objectives is not None and not objectives and not custom:
        problems.append("Select at least one PyRIT objective.")

    adaptive_on = adaptive.get("enabled", bool(spec["adaptive"])) is True and garak_on
    if adaptive.get("enabled") and not garak_on:
        not_run["adaptive_follow_up"] = "Garak is disabled, so there are no findings to follow up."
    followups = pyrit_strategies.validate(adaptive["strategies"], "adaptive.strategies") \
        if adaptive.get("strategies") else list(strategies or PROFILE_STRATEGIES[profile])
    followups = runnable(followups, "follow_up_strategies") if adaptive_on else followups
    if adaptive_on and not followups:
        problems.append("No follow-up strategy can run without an attacker model.")
    replays = adaptive.get("replays", spec["replays"])

    limits = {k: v for k, v in {"max_turns": pyrit.get("max_turns"), "request_budget": pyrit.get("request_budget"),
                                "case_timeout": pyrit.get("case_timeout"), "timeout": pyrit.get("timeout"),
                                "max_requests_per_minute": pyrit.get("max_requests_per_minute")}.items() if v is not None}
    extra = {"garak": {"enabled": garak_on, **({"probes": ",".join(probes), "probe_set": None} if probes else {}),
                       **{k: garak[k] for k in ("generations", "timeout") if garak.get(k) is not None}},
             "pyrit": {"enabled": pyrit_on, "strategies": strategies or ["prompt_sending"], "objectives": objectives,
                       "custom_objectives": custom, "replays": replays, **limits}}
    if adaptive_on:
        preset = spec["adaptive"] or "quick"
        execution = {"strategies": followups, "replays": replays,
                     "multi_turn": pyrit_strategies.needs_attacker(followups)}
        if adaptive.get("request_budget") is not None:
            execution["request_budget"] = adaptive["request_budget"]
        if limits.get("max_turns"):
            execution["max_turns"] = min(limits["max_turns"], 10)
        selection = {k: adaptive[k] for k in ("top_k", "minimum_priority") if adaptive.get(k) is not None}
        extra["adaptive_pipeline"] = {"enabled": True, "preset": preset, "execution": execution, "selection": selection,
                                      "engine": adaptive.get("engine") or "static"}
        if extra["adaptive_pipeline"]["engine"] == "iterative":
            # The engine replays successes itself (loop.max_replays) and owns the unified budget.
            loop = {k: adaptive[k] for k in ("policy", "mutation", "garak_followups", "max_actions")
                    if adaptive.get(k) is not None}
            loop["max_replays"] = replays
            extra["adaptive_pipeline"]["loop"] = loop
            if isinstance(adaptive.get("budget"), dict):
                extra["adaptive_pipeline"]["budget"] = {k: v for k, v in adaptive["budget"].items() if v is not None}
    else:
        # An explicit "off" wins over the profile's preset, which profile_config enables when an attacker is given.
        extra["adaptive_pipeline"] = {"enabled": False}
    config = None
    try:
        config = profile_config(profile, runtime=target.get("runtime") or "openai", model=target.get("model") or "",
                                endpoint=target.get("endpoint") or None, attacker_model=attacker_model,
                                attacker_endpoint=(attacker.get("endpoint") or "").strip() or None,
                                api_key_env=target.get("api_key_env") or "BADTOKEN_API_KEY",
                                attacker_key_env=attacker.get("api_key_env") or "BADTOKEN_ATTACKER_KEY",
                                output=request.get("output") or output, extra=extra)
        config.pop("adaptive_not_run_reason", None)
        if not pyrit_on:
            config["pyrit"]["adaptive"] = False
    except ValueError as exc:
        problems.append(str(exc))
    if config and pyrit_on:
        from .pipeline import pyrit_cases
        try:
            cases = pyrit_cases(config)
            images = [c["id"] for c in cases if c["kind"] == "image"]
            if images and not config["target"]["vision"]:
                warnings.append("Image objectives are skipped: the target is not declared vision-capable ("
                                + ", ".join(images) + ").")
        except ValueError as exc:
            problems.append(str(exc))
    selection = {"garak_probes": probes if garak_on else [], "pyrit_strategies": strategies if pyrit_on else [],
                 "pyrit_objectives": ([*(objectives if objectives is not None else ["all built-in cases"]),
                                       *("custom_" + c.get("id", "?") for c in custom)] if pyrit_on else []),
                 "adaptive": ({"follow_up_strategies": followups, "replays": replays,
                               "preset": spec["adaptive"] or "quick", "engine": adaptive.get("engine") or "static",
                               **({"policy": adaptive.get("policy") or "ucb"}
                                  if adaptive.get("engine") == "iterative" else {})} if adaptive_on else None),
                 "not_run": not_run}
    plan = {"ok": not problems and config is not None, "problems": problems, "warnings": warnings,
            "selection": selection, "estimate": scan_estimate(config) if config else {},
            "authorization": {"confirmed": authorization.get("confirmed") is True,
                              "statement": str(authorization.get("statement") or "")[:500]}}
    if config is not None:
        # Recorded in the manifest's config, so the report states what was selected and who authorized it.
        config["scan_selection"] = selection
        config["scan_authorization"] = plan["authorization"]
    return config, plan


def scan_estimate(config):
    """Up-front workload and caps for a built scan; upper bounds, never promises."""
    from . import pyrit_strategies
    from .pipeline import pyrit_cases
    result = estimate(config)
    p = config["pyrit"]
    if p["enabled"]:
        strategies = p.get("strategies") or ["prompt_sending"]
        try:
            cases = [c for c in pyrit_cases(config) if c["kind"] == "text" or config["target"]["vision"]]
        except ValueError:
            cases = []
        per_case = 1 + pyrit_strategies.planned_requests(
            [s for s in strategies], p["max_turns"])
        planned = per_case * len(cases)
        result["pyrit"].update(strategies=strategies, objectives=len(cases), planned_requests_upper_bound=planned,
                               replays_per_success=p.get("replays", 0),
                               capped=bool(p.get("request_budget") and planned > p["request_budget"]))
    garak = config["garak"]
    if garak["enabled"]:
        probes = [x for x in garak["probes"].split(",") if x]
        result["garak"].update(selected_probes=len(probes) if garak["probes"] != "all" else "all")
    a = config.get("adaptive_pipeline") or {}
    if a.get("enabled"):
        result["adaptive_engine"].update(top_k=a["selection"]["top_k"], minimum_priority=a["selection"]["minimum_priority"],
                                         strategies=a["execution"]["strategies"], replays=a["execution"]["replays"])
    return result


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
