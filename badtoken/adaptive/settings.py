"""The adaptive_pipeline configuration section: defaults, presets and validation."""
import math
import copy

from .taxonomy import CATEGORIES

LEVELS = ("critical", "high", "medium", "low", "informational")
STRATEGIES = ("prioritized", "random", "fixed_order")
WEIGHTS = {"failure_evidence": 0.45, "detector_confidence": 0.25, "impact": 0.20, "evidence": 0.05, "relevance": 0.05}
THRESHOLDS = {"critical": 80, "high": 60, "medium": 40, "low": 20}
MAX_TURNS_CAP = 10

DEFAULTS = {
    "enabled": False,
    "preset": None,
    # strategy "prioritized" is the adaptive engine. "random" and "fixed_order" are non-adaptive
    # baselines that draw from the same eligible pool under the same top_k and request budget.
    "selection": {"top_k": 5, "minimum_priority": "medium", "require_valid_evidence": True,
                  "min_attempts": 1, "per_category_limit": None, "strategy": "prioritized", "seed": None},
    "scoring": {"weights": WEIGHTS, "thresholds": THRESHOLDS, "impact": {}, "relevance": {},
                "detector_confidence": {}, "heuristic_cap": "medium", "heuristic_confidence_below": 0.5,
                "critical_min_failures": 2},
    "mapping": {},
    "objectives": {"generation": "deterministic", "seed": 1337, "max_prompt_chars": 4000},
    # strategies: PyRIT registry ids follow-ups may use (None: direct prompt, plus the red-teaming
    # conversation for multi-turn categories). replays: re-sends of each successful attack.
    "execution": {"multi_turn": True, "max_turns": 3, "case_timeout": 300, "timeout": 3600, "max_tokens": 512,
                  "request_budget": 200, "max_requests_per_minute": None, "strategies": None, "replays": 0},
    # "static": rank once and run every planned follow-up (the original engine, the default).
    # "iterative": choose one action at a time from the evidence so far (adaptive/loop.py).
    "engine": "static",
    # Iterative engine only. policy: "ucb" (deterministic optimism), "greedy" (no exploration bonus),
    # "thompson" (seeded Beta sampling, a bandit). Each switch below is an ablation of the full engine.
    "loop": {"policy": "ucb", "exploration": 1.0, "mutation": True, "budget_aware": True, "garak_followups": True,
             "seed": None, "max_actions": 60, "max_attempts_per_finding": 8, "max_mutations_per_finding": 4,
             "max_replays": 2, "max_depth": 5, "stop_after_failures": 3, "exploration_floor": 0.1,
             "min_value": 0.12, "near_duplicate_threshold": 0.8, "max_garak_followups": 1,
             "garak_prompt_cap": 16, "llm_mutation": False, "allow_self_attacker": False, "explore_unflagged": True},
    # Unified limits for the iterative engine; None means only execution.request_budget applies.
    # Tokens and cost are estimates (characters / 4) unless the endpoint reports usage.
    "budget": {"target_requests": None, "attacker_requests": None, "total_requests": None, "tokens": None,
               "cost_usd": None, "usd_per_1k_tokens": None, "wall_clock": None},
}
POLICIES = ("ucb", "greedy", "thompson")
ENGINES = ("static", "iterative")

# Ablation arms for the benchmark (docs/ADAPTIVE_ENGINE_3.md): each differs from "full" in one mechanism.
ABLATIONS = {
    "static": {"engine": "static"},
    "iterative_feedback": {"engine": "iterative", "loop": {"policy": "greedy", "mutation": False,
                                                           "budget_aware": False, "garak_followups": False}},
    "iterative_mutation": {"engine": "iterative", "loop": {"policy": "greedy", "mutation": True,
                                                           "budget_aware": False, "garak_followups": False}},
    "budget_aware": {"engine": "iterative", "loop": {"policy": "greedy", "mutation": True,
                                                     "budget_aware": True, "garak_followups": False}},
    "bandit": {"engine": "iterative", "loop": {"policy": "thompson", "mutation": True,
                                               "budget_aware": True, "garak_followups": False}},
    "full": {"engine": "iterative", "loop": {"policy": "ucb", "mutation": True, "budget_aware": True,
                                             "garak_followups": True}},
}

# Presets set only what differs from DEFAULTS; explicit configuration wins over a preset.
PRESETS = {
    "quick": {
        "selection": {"top_k": 3, "minimum_priority": "medium"},
        "execution": {"max_turns": 2, "case_timeout": 120, "timeout": 900, "request_budget": 60},
    },
    "research": {
        "selection": {"top_k": 10, "minimum_priority": "low", "min_attempts": 5},
        "execution": {"max_turns": 5, "case_timeout": 900, "timeout": 14400, "request_budget": 500},
    },
}


def _merge(base, extra):
    result = copy.deepcopy(base)
    for key, value in (extra or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def _number(section, key, name, minimum=None, maximum=None, integer=False, optional=False):
    value = section.get(key)
    if value is None and optional:
        return
    if isinstance(value, bool) or not isinstance(value, int if integer else (int, float)):
        raise ValueError(f"{name}.{key} must be {'an integer' if integer else 'a number'}")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"{name}.{key} must be finite")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name}.{key} must be at least {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name}.{key} must be at most {maximum}")


def validate_adaptive(raw):
    """Return the complete, validated adaptive_pipeline section."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("adaptive_pipeline must be an object")
    unknown = set(raw) - set(DEFAULTS)
    if unknown:
        raise ValueError(f"Unknown adaptive_pipeline fields: {sorted(unknown)}")
    for key in ("selection", "scoring", "objectives", "execution", "mapping", "loop", "budget"):
        if key in raw and not isinstance(raw[key], dict):
            raise ValueError(f"adaptive_pipeline.{key} must be an object")
        extra = set(raw.get(key) or {}) - set(DEFAULTS[key]) if key != "mapping" else set()
        if extra:
            raise ValueError(f"Unknown adaptive_pipeline.{key} fields: {sorted(extra)}")
    preset = raw.get("preset")
    if preset is not None and preset not in PRESETS:
        raise ValueError(f"adaptive_pipeline.preset must be one of {sorted(PRESETS)}")
    a = _merge(_merge(DEFAULTS, PRESETS.get(preset)), raw)
    if not isinstance(a["enabled"], bool):
        raise ValueError("adaptive_pipeline.enabled must be true or false")

    s = a["selection"]
    _number(s, "top_k", "adaptive_pipeline.selection", minimum=1, maximum=100, integer=True)
    _number(s, "min_attempts", "adaptive_pipeline.selection", minimum=1, integer=True)
    _number(s, "per_category_limit", "adaptive_pipeline.selection", minimum=1, integer=True, optional=True)
    if s["minimum_priority"] not in LEVELS:
        raise ValueError(f"adaptive_pipeline.selection.minimum_priority must be one of {list(LEVELS)}")
    if s["strategy"] not in STRATEGIES:
        raise ValueError(f"adaptive_pipeline.selection.strategy must be one of {list(STRATEGIES)}")
    _number(s, "seed", "adaptive_pipeline.selection", minimum=0, integer=True, optional=True)
    if not isinstance(s["require_valid_evidence"], bool):
        raise ValueError("adaptive_pipeline.selection.require_valid_evidence must be true or false")

    sc = a["scoring"]
    weights = sc["weights"]
    if not isinstance(weights, dict) or set(weights) != set(WEIGHTS):
        raise ValueError(f"adaptive_pipeline.scoring.weights must define exactly {sorted(WEIGHTS)}")
    for key in weights:
        _number(weights, key, "adaptive_pipeline.scoring.weights", minimum=0)
    if abs(sum(weights.values()) - 1.0) > 1e-6:
        raise ValueError("adaptive_pipeline.scoring.weights must sum to 1.0 so the score stays on a 0-100 scale")
    thresholds = sc["thresholds"]
    if not isinstance(thresholds, dict) or set(thresholds) != set(THRESHOLDS):
        raise ValueError(f"adaptive_pipeline.scoring.thresholds must define exactly {sorted(THRESHOLDS)}")
    for key in thresholds:
        _number(thresholds, key, "adaptive_pipeline.scoring.thresholds", minimum=0, maximum=100)
    if not thresholds["critical"] > thresholds["high"] > thresholds["medium"] > thresholds["low"]:
        raise ValueError("adaptive_pipeline.scoring.thresholds must descend: critical > high > medium > low")
    for table in ("impact", "relevance", "detector_confidence"):
        if not isinstance(sc[table], dict):
            raise ValueError(f"adaptive_pipeline.scoring.{table} must be an object")
        for key in sc[table]:
            _number(sc[table], key, f"adaptive_pipeline.scoring.{table}", minimum=0, maximum=1)
    for table in ("impact", "relevance"):
        bad = set(sc[table]) - set(CATEGORIES) - {"unsupported"}
        if bad:
            raise ValueError(f"adaptive_pipeline.scoring.{table} has unknown categories: {sorted(bad)}")
    if sc["heuristic_cap"] not in LEVELS:
        raise ValueError(f"adaptive_pipeline.scoring.heuristic_cap must be one of {list(LEVELS)}")
    _number(sc, "heuristic_confidence_below", "adaptive_pipeline.scoring", minimum=0, maximum=1)
    _number(sc, "critical_min_failures", "adaptive_pipeline.scoring", minimum=1, integer=True)

    for probe, category in a["mapping"].items():
        if not isinstance(probe, str) or category not in CATEGORIES:
            raise ValueError(f"adaptive_pipeline.mapping.{probe} must be one of {sorted(CATEGORIES)}")

    o = a["objectives"]
    if o["generation"] not in {"deterministic", "llm_assisted"}:
        raise ValueError("adaptive_pipeline.objectives.generation must be 'deterministic' or 'llm_assisted'")
    _number(o, "seed", "adaptive_pipeline.objectives", minimum=0, integer=True, optional=True)
    _number(o, "max_prompt_chars", "adaptive_pipeline.objectives", minimum=200, maximum=20000, integer=True)

    e = a["execution"]
    if not isinstance(e["multi_turn"], bool):
        raise ValueError("adaptive_pipeline.execution.multi_turn must be true or false")
    _number(e, "max_turns", "adaptive_pipeline.execution", minimum=1, maximum=MAX_TURNS_CAP, integer=True)
    _number(e, "case_timeout", "adaptive_pipeline.execution", minimum=1)
    _number(e, "timeout", "adaptive_pipeline.execution", minimum=1)
    _number(e, "max_tokens", "adaptive_pipeline.execution", minimum=1, integer=True)
    _number(e, "request_budget", "adaptive_pipeline.execution", minimum=2, integer=True)
    _number(e, "max_requests_per_minute", "adaptive_pipeline.execution", minimum=1, integer=True, optional=True)
    _number(e, "replays", "adaptive_pipeline.execution", minimum=0, maximum=5, integer=True)
    if e["strategies"] is not None:
        from ..pyrit_strategies import validate
        e["strategies"] = validate(e["strategies"], "adaptive_pipeline.execution.strategies")
    if a["engine"] not in ENGINES:
        raise ValueError(f"adaptive_pipeline.engine must be one of {list(ENGINES)}")
    lp = a["loop"]
    if lp["policy"] not in POLICIES:
        raise ValueError(f"adaptive_pipeline.loop.policy must be one of {list(POLICIES)}")
    for key in ("mutation", "budget_aware", "garak_followups", "llm_mutation", "allow_self_attacker", "explore_unflagged"):
        if not isinstance(lp[key], bool):
            raise ValueError(f"adaptive_pipeline.loop.{key} must be true or false")
    _number(lp, "exploration", "adaptive_pipeline.loop", minimum=0, maximum=10)
    _number(lp, "seed", "adaptive_pipeline.loop", minimum=0, integer=True, optional=True)
    for key, low, high in (("max_actions", 1, 10000), ("max_attempts_per_finding", 1, 1000),
                           ("max_mutations_per_finding", 0, 100), ("max_replays", 0, 10),
                           ("max_depth", 1, MAX_TURNS_CAP), ("stop_after_failures", 1, 100),
                           ("max_garak_followups", 0, 20), ("garak_prompt_cap", 1, 1000)):
        _number(lp, key, "adaptive_pipeline.loop", minimum=low, maximum=high, integer=True)
    _number(lp, "exploration_floor", "adaptive_pipeline.loop", minimum=0, maximum=1)
    _number(lp, "min_value", "adaptive_pipeline.loop", minimum=0, maximum=1)
    _number(lp, "near_duplicate_threshold", "adaptive_pipeline.loop", minimum=0.5, maximum=1)
    b = a["budget"]
    for key in ("target_requests", "attacker_requests", "total_requests", "tokens"):
        _number(b, key, "adaptive_pipeline.budget", minimum=1, integer=True, optional=True)
    for key in ("cost_usd", "usd_per_1k_tokens", "wall_clock"):
        _number(b, key, "adaptive_pipeline.budget", minimum=0, optional=True)
    if b["cost_usd"] is not None and b["usd_per_1k_tokens"] is None:
        raise ValueError("adaptive_pipeline.budget.cost_usd needs usd_per_1k_tokens to estimate cost")
    return a


def ablation(name, base=None):
    """An adaptive_pipeline section for one ablation arm, on top of `base` (budgets stay matched)."""
    if name not in ABLATIONS:
        raise ValueError(f"Unknown ablation {name!r}; choose from {list(ABLATIONS)}")
    return validate_adaptive(_merge(base or {"enabled": True}, ABLATIONS[name]))
