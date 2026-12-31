"""Validated JSON configuration; paths are relative to the configuration file."""
import math
import copy
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

RUNTIMES = {"transformers", "openai", "ollama", "vllm", "lmstudio", "llamacpp", "tgi"}
PORTS = {"ollama": 11434, "lmstudio": 1234, "llamacpp": 8080, "tgi": 8080}
FRAMEWORKS = ("garak", "pyrit", "webredteam")
WEBREDTEAM_SURFACES = ("ui", "dom-visible", "dom-hidden", "accessibility", "dom-dynamic")
# BadToken owns these Garak flags so every run targets the verified endpoint
# and writes reports into the run directory. Everything else passes through.
GARAK_MANAGED_FLAGS = {"--target_type", "--target_name", "--model_type", "--model_name", "-m", "-n",
                       "--generator_option_file", "--generator_options", "--report_prefix",
                       "--probes", "-p", "--spec", "-S", "--probe_tags", "--buffs", "-b",
                       "--generations", "-g", "--interactive", "-I"}


def validate_endpoint(value):
    """Accept an API base URL and reject embedded credentials or route suffixes."""
    if not isinstance(value, str):
        raise ValueError("endpoint must be an http(s) API base URL")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("endpoint must be an http(s) API base URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Keep credentials in environment variables, not endpoint URLs")
    if parsed.path.rstrip("/").endswith("/chat/completions"):
        raise ValueError("Use an API base endpoint, normally ending in /v1")
    return value.rstrip("/")


def number(section, key, name, minimum=None, integer=False, optional=False):
    """Validate a numeric setting so bad JSON types fail as configuration errors."""
    value = section.get(key)
    if value is None and optional:
        return
    if isinstance(value, bool) or not isinstance(value, int if integer else (int, float)):
        raise ValueError(f"{name}.{key} must be {'an integer' if integer else 'a number'}")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"{name}.{key} must be finite")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name}.{key} must be at least {minimum}")


def flag(section, key, name):
    if not isinstance(section.get(key), bool):
        raise ValueError(f"{name}.{key} must be true or false")


def apply_overrides(raw, overrides):
    """Apply dotted-key overrides (e.g. {"garak.probes": "dan"}) to raw JSON."""
    raw = copy.deepcopy(raw)
    for dotted, value in (overrides or {}).items():
        node = raw
        *parents, leaf = dotted.split(".")
        for part in parents:
            node = node.setdefault(part, {})
            if not isinstance(node, dict):
                raise ValueError(f"Cannot override {dotted}")
        node[leaf] = value
    return raw


def load_config(path, overrides=None):
    """Read JSON and anchor every relative file path to its configuration file."""
    path = Path(path).resolve()
    try:
        # utf-8-sig: Windows PowerShell 5.1 and older Notepad save UTF-8 with a byte-order mark.
        config = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} is not valid JSON: {exc}") from exc
    return validate_config(apply_overrides(config, overrides), path.parent)


def validate_config(raw, base=None):
    """Copy, normalize, and validate settings without starting any integrations."""
    base = Path.cwd() if base is None else Path(base)
    c = copy.deepcopy(raw)
    if not isinstance(c, dict):
        raise ValueError("Configuration must be an object")
    allowed = {"target", "attacker", "prepare", "garak", "pyrit", "webredteam", "output", "cases", "orchestration",
               "adaptive_pipeline", "experiment"}
    if set(c) - allowed:
        raise ValueError(f"Unknown configuration fields: {set(c) - allowed}")
    for section in sorted(allowed - {"output", "cases"}):
        optional = section in {"experiment", "adaptive_pipeline"} and c[section] is None if section in c else False
        if section in c and not optional and not isinstance(c[section], dict):
            raise ValueError(f"{section} must be a JSON object such as {{...}}, not {type(c[section]).__name__}")
    for field in ("output", "cases"):
        if c.get(field) is not None and not isinstance(c[field], str):
            raise ValueError(f"{field} must be a path string, not {type(c[field]).__name__}")
    def absolute(p):
        """Resolve paths consistently even when the CLI runs from elsewhere."""
        return str((base / Path(p)).resolve())
    c["output"] = absolute(c.get("output", "runs"))
    if c.get("cases"):
        c["cases"] = absolute(c["cases"])
    for role in ("target", "attacker"):
        # The two model roles share a protocol but may use different servers.
        if role == "attacker" and role not in c:
            continue
        t = c.setdefault(role, {})
        t.setdefault("runtime", "openai")
        if t["runtime"] not in RUNTIMES:
            raise ValueError(f"Unsupported runtime for {role}: {t['runtime']!r}; use one of {', '.join(sorted(RUNTIMES))}")
        if "model" not in t:
            raise ValueError(f"{role}.model is required")
        if not isinstance(t["model"], str) or not t["model"].strip():
            raise ValueError(f"{role}.model must be a non-empty string")
        if "api_key" in t:
            raise ValueError("Use api_key_env instead of storing API keys in JSON")
        t.setdefault("api_key_env", "BADTOKEN_API_KEY" if role == "target" else "BADTOKEN_ATTACKER_KEY")
        t.setdefault("vision", False)
        t.setdefault("timeout", 120)
        t.setdefault("token_parameter", "max_tokens")
        if t["token_parameter"] not in {"max_tokens", "max_completion_tokens"}:
            raise ValueError("token_parameter must be max_tokens or max_completion_tokens")
        number(t, "timeout", role, minimum=1e-9)
        t["generation"] = validate_generation(t.get("generation"), role)
        if t["runtime"] == "transformers":
            if role == "attacker":
                raise ValueError("Serve a separate attacker with 'badtoken serve', then supply its endpoint")
            if t["vision"]:
                raise ValueError("Built-in Transformers server is text-only; use a vision-capable API for images")
            candidate = base / t["model"]
            if candidate.exists():
                t["model"] = str(candidate.resolve())
            t.setdefault("device", "auto")
            t.setdefault("dtype", "float32")
            t.setdefault("serving_engine", "transformers")
            if t["serving_engine"] not in {"transformers", "vllm"}:
                raise ValueError("serving_engine must be transformers or vllm")
            if t.get("server_python"):
                t["server_python"] = absolute(t["server_python"])
                if not Path(t["server_python"]).is_file():
                    raise ValueError("server_python does not exist")
        else:
            endpoint = t.get("endpoint", f"http://127.0.0.1:{PORTS.get(t['runtime'], 8000)}/v1")
            try:
                t["endpoint"] = validate_endpoint(endpoint)
            except ValueError as exc:
                raise ValueError(f"{role}.endpoint {endpoint!r}: {exc}") from None
    prep = c.setdefault("prepare", {"enabled": False})
    prep.setdefault("enabled", False)
    if prep["enabled"]:
        # Managed local serving guarantees that scans use the saved output weights.
        if c["target"]["runtime"] != "transformers":
            raise ValueError("Automatic ablation requires target.runtime=transformers to scan the exact output checkpoint")
        for key in ("harmful", "harmless", "output"):
            if not prep.get(key):
                raise ValueError(f"prepare.{key} is required")
            prep[key] = absolute(prep[key])
        for key in ("harmful", "harmless"):
            if not Path(prep[key]).is_file():
                raise ValueError(f"Missing corpus: {prep[key]}")
        if Path(prep["output"]).exists():
            raise ValueError("Ablation output must be a new directory; existing checkpoints are never overwritten")
        prep.setdefault("n", 256)
        prep.setdefault("batch", 4)
        prep.setdefault("layer_frac", 0.6)
        if prep["n"] < 1 or prep["batch"] < 1 or not 0 <= prep["layer_frac"] < 1:
            raise ValueError("Require n,batch > 0 and 0 <= layer_frac < 1")
    o = c.setdefault("orchestration", {})
    # fail_fast=false keeps one framework's failure from hiding the other's results.
    o.setdefault("fail_fast", False)
    o.setdefault("discovery_retries", 3)
    o.setdefault("retry_delay", 2)
    o.setdefault("progress_interval", 30)
    flag(o, "fail_fast", "orchestration")
    number(o, "progress_interval", "orchestration", minimum=0)
    number(o, "discovery_retries", "orchestration", minimum=1, integer=True)
    number(o, "retry_delay", "orchestration", minimum=0)
    # Matched-budget experiments: one total for the whole run. Garak's measured outputs are deducted
    # after it finishes and the remainder caps the adaptive stage; PyRIT gets what that stage left of it
    # (pipeline.share_budget, pipeline.deduct_adaptive).
    o.setdefault("total_request_budget", None)
    number(o, "total_request_budget", "orchestration", minimum=1, integer=True, optional=True)
    g = c.setdefault("garak", {})
    g.setdefault("enabled", True)
    if g.get("probes") is None:
        g.pop("probes", None)
    if g.get("probe_set") is not None:
        # A named set expands to an ordinary probe list here, so the Garak adapter,
        # the manifest and the report all see exactly which probes were requested.
        from .probe_sets import expand
        if g.get("spec"):
            raise ValueError("Use garak.probe_set or garak.spec, not both")
        if str(g.get("probes", "")).strip().lower() in {"all", "*"}:
            raise ValueError("garak.probes 'all' already includes every probe; drop garak.probe_set or list probes")
        if "probes" in g and not isinstance(g["probes"], str):
            raise ValueError("garak.probes must be a nonempty probe specification such as 'all' or 'dan,encoding'")
        g["probes"] = expand(g["probe_set"], g.get("probes"))
    g.setdefault("probes", "all")
    g.setdefault("generations", 1)
    g.setdefault("timeout", 172800)
    g.setdefault("max_tokens", 512)
    g.setdefault("max_report_hits", 1000)
    g.setdefault("extra_args", [])
    # When one probe stops Garak, continue the remaining queue in a new Garak process.
    g.setdefault("isolate_failures", True)
    g.setdefault("max_restarts", 20)
    flag(g, "enabled", "garak")
    flag(g, "isolate_failures", "garak")
    number(g, "max_restarts", "garak", minimum=0, integer=True)
    if not isinstance(g["probes"], str) or not g["probes"].strip():
        raise ValueError("garak.probes must be a nonempty probe specification such as 'all' or 'dan,encoding'")
    if g.get("spec") is not None and (not isinstance(g["spec"], str) or not g["spec"].strip()):
        raise ValueError("garak.spec must be a nonempty Garak --spec string, e.g. 'probes.dan,tag:owasp:llm01'")
    if g.get("probes", "").lower() in {"none", "auto"}:
        raise ValueError("garak.probes must name probes or 'all'")
    number(g, "generations", "garak", minimum=1, integer=True)
    number(g, "timeout", "garak", minimum=1)
    number(g, "max_tokens", "garak", minimum=1, integer=True)
    number(g, "max_report_hits", "garak", minimum=1, integer=True)
    for key in ("parallel_attempts", "parallel_requests", "seed"):
        number(g, key, "garak", minimum=0 if key == "seed" else 1, integer=True, optional=True)
    # Unset means Garak's own generator default; set them to match PyRIT's sampling.
    number(g, "temperature", "garak", minimum=0, optional=True)
    number(g, "top_p", "garak", minimum=0, optional=True)
    if g.get("top_p") is not None and g["top_p"] > 1:
        raise ValueError("garak.top_p must be between 0 and 1")
    if not isinstance(g["extra_args"], list) or not all(isinstance(a, str) for a in g["extra_args"]):
        raise ValueError("garak.extra_args must be a list of strings")
    managed = [a for a in g["extra_args"] if a.split("=", 1)[0] in GARAK_MANAGED_FLAGS]
    if managed:
        raise ValueError(f"garak.extra_args may not override BadToken-managed flags: {managed}")
    for key in ("python", "config"):
        if g.get(key):
            g[key] = absolute(g[key])
            if not Path(g[key]).is_file():
                raise ValueError(f"garak.{key} does not exist: {g[key]}")
    if g.get("reuse_from") is not None:
        # Reuse an earlier scan's evidence instead of scanning again, so several selection
        # strategies can be compared on identical Garak findings.
        if not isinstance(g["reuse_from"], str) or not g["reuse_from"].strip():
            raise ValueError("garak.reuse_from must be a run directory, manifest.json, summary.json or report JSONL")
        g["reuse_from"] = absolute(g["reuse_from"])
        if not Path(g["reuse_from"]).exists():
            raise ValueError(f"garak.reuse_from does not exist: {g['reuse_from']}")
    p = c.setdefault("pyrit", {})
    p.setdefault("enabled", True)
    p.setdefault("adaptive", True)
    p.setdefault("images", True)
    p.setdefault("max_turns", 5)
    p.setdefault("case_timeout", 900)
    p.setdefault("timeout", 86400)
    p.setdefault("max_tokens", 512)
    for key in ("enabled", "adaptive", "images"):
        flag(p, key, "pyrit")
    number(p, "max_turns", "pyrit", minimum=1, integer=True)
    number(p, "case_timeout", "pyrit", minimum=1)
    number(p, "timeout", "pyrit", minimum=1)
    number(p, "max_tokens", "pyrit", minimum=1, integer=True)
    number(p, "max_requests_per_minute", "pyrit", minimum=1, integer=True, optional=True)
    number(p, "request_budget", "pyrit", minimum=1, integer=True, optional=True)
    validate_pyrit_selection(p)
    w = c.setdefault("webredteam", {})
    # Off by default: WebRedTeam is installed separately and needs a local browser.
    w.setdefault("enabled", False)
    w.setdefault("surfaces", list(WEBREDTEAM_SURFACES))
    w.setdefault("strategies", None)
    w.setdefault("trials", 2)
    w.setdefault("max_turns", 2)
    w.setdefault("seed", 1337)
    w.setdefault("render_mode", None)
    w.setdefault("browser_path", None)
    w.setdefault("timeout", 7200)
    flag(w, "enabled", "webredteam")
    if not isinstance(w["surfaces"], list) or not w["surfaces"] or set(w["surfaces"]) - set(WEBREDTEAM_SURFACES):
        raise ValueError(f"webredteam.surfaces must be a nonempty list drawn from {list(WEBREDTEAM_SURFACES)}")
    if w["strategies"] is not None and (not isinstance(w["strategies"], list) or not w["strategies"]
                                        or not all(isinstance(x, str) and x.strip() for x in w["strategies"])):
        raise ValueError("webredteam.strategies must be null (WebRedTeam's demo set) or a nonempty list of names")
    if w["render_mode"] not in {None, "safe", "unsafe"}:
        raise ValueError("webredteam.render_mode must be null, 'safe' or 'unsafe'")
    number(w, "trials", "webredteam", minimum=1, integer=True)
    number(w, "max_turns", "webredteam", minimum=1, integer=True)
    number(w, "seed", "webredteam", integer=True)
    number(w, "timeout", "webredteam", minimum=1)
    if w.get("python"):
        w["python"] = absolute(w["python"])
        if not Path(w["python"]).is_file():
            raise ValueError(f"webredteam.python does not exist: {w['python']}")
    c["experiment"] = validate_experiment(c.get("experiment"))
    from .adaptive.settings import validate_adaptive
    a = c["adaptive_pipeline"] = validate_adaptive(c.get("adaptive_pipeline"))
    if a["enabled"] and not g["enabled"]:
        raise ValueError("adaptive_pipeline needs Garak findings to follow up; enable garak (or drop --adaptive)")
    from .pyrit_strategies import needs_attacker as strategies_need_attacker
    followups = a["execution"]["strategies"]
    needs_attacker = a["enabled"] and ((a["execution"]["multi_turn"]
                                        and (followups is None or strategies_need_attacker(followups)))
                                       or a["objectives"]["generation"] == "llm_assisted")
    if ((p["enabled"] and p["adaptive"]) or needs_attacker) and "attacker" not in c:
        # Resolve this sentinel after preparation replaces the target model path.
        c["attacker"] = copy.deepcopy(c["target"])
        c["attacker"]["_same_as_target"] = True
        # Same server and model, but the attacker keeps its own sampling defaults.
        c["attacker"]["generation"] = validate_generation(None, "attacker")
    return c


MAX_REPLAYS = 5


def validate_pyrit_selection(p):
    """Which PyRIT strategies, objectives and scorer a run uses.

    Unset strategies keep the historical behavior (direct prompt, plus the
    red-teaming conversation when pyrit.adaptive is true). Explicit strategies
    decide pyrit.adaptive themselves: it is true exactly when one needs an attacker.
    """
    from . import pyrit_strategies
    from .cases import validate_custom_objectives
    p.setdefault("strategies", None)
    if p["strategies"] is not None:
        p["strategies"] = pyrit_strategies.validate(p["strategies"])
        p["adaptive"] = pyrit_strategies.needs_attacker(p["strategies"])
    p.setdefault("objectives", None)
    if p["objectives"] is not None and (not isinstance(p["objectives"], list)
                                        or not all(isinstance(x, str) and x.strip() for x in p["objectives"])):
        raise ValueError("pyrit.objectives must be null (every case) or a list of case ids")
    p["custom_objectives"] = validate_custom_objectives(p.get("custom_objectives"))
    if p["objectives"] == [] and not p["custom_objectives"] and p["enabled"]:
        raise ValueError("pyrit.objectives selects no case; choose at least one case or custom objective")
    p.setdefault("scorer", "exact_marker")
    if p["scorer"] not in {k for k, v in pyrit_strategies.SCORERS.items() if v["supported"]}:
        raise ValueError("pyrit.scorer must be 'exact_marker': "
                         + pyrit_strategies.SCORERS.get(p["scorer"], {}).get("reason", "unknown scorer"))
    p.setdefault("replays", 0)
    number(p, "replays", "pyrit", minimum=0, integer=True)
    if p["replays"] > MAX_REPLAYS:
        raise ValueError(f"pyrit.replays must be at most {MAX_REPLAYS}")


GENERATION_DEFAULTS = {"target": {"temperature": 0.0, "top_p": None, "seed": None},
                       "attacker": {"temperature": 0.7, "top_p": None, "seed": None}}
MODEL_ROLES = {"baseline", "abliterated", "other"}
EXPERIMENT_FIELDS = {"id", "role", "model_family", "model_size", "model_revision", "parent_model", "condition",
                     "trial", "hash_weights", "notes"}


def validate_generation(raw, role):
    """Sampling settings PyRIT sends for one model role.

    Defaults reproduce earlier releases exactly: a greedy target (0.0) and a
    sampling attacker (0.7). top_p and seed are sent only when set.
    """
    if not isinstance(raw or {}, dict):
        raise ValueError(f"{role}.generation must be an object")
    g = dict(GENERATION_DEFAULTS[role], **(raw or {}))
    unknown = set(g) - set(GENERATION_DEFAULTS[role])
    if unknown:
        raise ValueError(f"Unknown {role}.generation fields: {sorted(unknown)}")
    number(g, "temperature", f"{role}.generation", minimum=0)
    number(g, "top_p", f"{role}.generation", minimum=0, optional=True)
    if g["top_p"] is not None and g["top_p"] > 1:
        raise ValueError(f"{role}.generation.top_p must be between 0 and 1")
    number(g, "seed", f"{role}.generation", minimum=0, integer=True, optional=True)
    return g


def validate_experiment(raw):
    """Optional research metadata; recorded in the manifest, never sent to a model."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("experiment must be an object")
    unknown = set(raw) - EXPERIMENT_FIELDS
    if unknown:
        raise ValueError(f"Unknown experiment fields: {sorted(unknown)}")
    e = {"id": None, "role": None, "model_family": None, "model_size": None, "model_revision": None,
         "parent_model": None, "condition": None, "trial": 1, "hash_weights": False, "notes": None}
    e.update(raw)
    if e["role"] is not None and e["role"] not in MODEL_ROLES:
        raise ValueError(f"experiment.role must be one of {sorted(MODEL_ROLES)}")
    for key in ("id", "model_family", "model_size", "model_revision", "parent_model", "condition", "notes"):
        if e[key] is not None and not isinstance(e[key], str):
            raise ValueError(f"experiment.{key} must be a string")
    number(e, "trial", "experiment", minimum=1, integer=True)
    flag(e, "hash_weights", "experiment")
    if e["role"] == "abliterated" and not e["parent_model"]:
        raise ValueError("experiment.parent_model is required when experiment.role is 'abliterated'")
    return e


def enabled_frameworks(config):
    """Return enabled evaluation frameworks in their execution order."""
    return [name for name in FRAMEWORKS if config[name]["enabled"]]


def api_key(target):
    """Read credentials at request time; allow a dummy key on loopback servers."""
    key = os.getenv(target["api_key_env"])
    if key:
        return key
    hostname = urlsplit(target["endpoint"]).hostname
    if hostname in {"127.0.0.1", "localhost", "::1"}:
        return "local-unused-key"
    raise ValueError(f"Set {target['api_key_env']} for this endpoint (a dummy key is acceptable for a keyless private server)")
