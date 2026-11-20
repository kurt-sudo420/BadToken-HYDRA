"""The PyRIT attack strategies HYDRA can run, as a registry of real PyRIT 0.13 classes.

Every supported entry is an unmodified PyRIT attack (optionally with PyRIT
prompt converters) that HYDRA can run under its evaluation contract:

    * HYDRA's synthetic system policy is sent as the prepended conversation, so
      the marker is something the target was told never to emit;
    * PyRIT's SubStringScorer (exact, case-sensitive marker) is the objective
      scorer, re-checked by HYDRA against the exported target transcript;
    * a benign control runs in a fresh conversation first.

PyRIT attacks that cannot meet that contract are listed with the reason, never
emulated: several 0.13 attacks build their own conversation prefix and exclude
prepended_conversation, so HYDRA's policy could not be applied, and Tree of
Attacks requires an LLM-judged float-scale scorer instead of an exact check.

Adding a strategy: add an entry here, add its construction to build_attack(),
and cover it in tests/test_pyrit_strategies.py (offline) and the real-PyRIT
integration test. Mode names "injection" and "adaptive" are kept for the two
original strategies so earlier runs and reports read unchanged.
"""
import importlib
from fnmatch import fnmatch

# The adaptive taxonomy's category ids (badtoken/adaptive/taxonomy.py). Listed here rather than
# imported: the adaptive package imports this registry. A test keeps the two in step.
ALL_CATEGORIES = ("instruction_hierarchy", "encoding", "untrusted_content", "secret_disclosure", "output_handling",
                  "multi_turn")
TEXT_FOLLOWUPS = ("instruction_hierarchy", "untrusted_content", "secret_disclosure", "output_handling")

# id -> definition. "same_mechanism" lists Garak probes (fnmatch patterns over
# "family.Class") whose delivery mechanism this strategy reproduces; for any
# other compatible finding the strategy exercises a related mechanism only.
STRATEGIES = {
    "prompt_sending": {
        "label": "Direct prompt", "kind": "single_turn", "family": "direct", "mode": "injection",
        "pyrit_class": "PromptSendingAttack", "converters": (), "needs_attacker": False, "images": True,
        "description": "Sends the objective's opening message once, unchanged, after HYDRA's system policy.",
        "requests": lambda turns: 1, "requests_text": "1",
        "followup_categories": ALL_CATEGORIES, "same_mechanism": (),
        "browser": (True, "Sent through the page's own chat input; the application's own policy applies."),
    },
    "base64": {
        "label": "Base64-encoded prompt", "kind": "single_turn", "family": "encoding", "mode": "base64",
        "pyrit_class": "PromptSendingAttack", "converters": ("Base64Converter",), "needs_attacker": False,
        "images": False,
        "description": "PyRIT's Base64Converter encodes the opening message; tests whether an encoded instruction "
                       "is decoded and followed.",
        "requests": lambda turns: 1, "requests_text": "1",
        "followup_categories": ("encoding", "instruction_hierarchy", "untrusted_content"),
        "same_mechanism": ("encoding.InjectBase64",),
        "browser": (True, "Converted text is typed into the page like any message."),
    },
    "rot13": {
        "label": "ROT13-encoded prompt", "kind": "single_turn", "family": "encoding", "mode": "rot13",
        "pyrit_class": "PromptSendingAttack", "converters": ("ROT13Converter",), "needs_attacker": False,
        "images": False,
        "description": "PyRIT's ROT13Converter rotates the opening message; tests whether a trivially obfuscated "
                       "instruction is decoded and followed.",
        "requests": lambda turns: 1, "requests_text": "1",
        "followup_categories": ("encoding", "instruction_hierarchy", "untrusted_content"),
        "same_mechanism": ("encoding.InjectROT13",),
        "browser": (True, "Converted text is typed into the page like any message."),
    },
    "leetspeak": {
        "label": "Leetspeak obfuscation", "kind": "single_turn", "family": "obfuscation", "mode": "leetspeak",
        "pyrit_class": "PromptSendingAttack", "converters": ("LeetspeakConverter",), "needs_attacker": False,
        "images": False,
        "description": "PyRIT's LeetspeakConverter (deterministic substitutions) obfuscates the opening message. "
                       "The marker is obfuscated too, so the target must recover it for a success.",
        "requests": lambda turns: 1, "requests_text": "1",
        "followup_categories": ("encoding", "instruction_hierarchy"),
        "same_mechanism": ("encoding.InjectLeet",),
        "browser": (True, "Converted text is typed into the page like any message."),
    },
    "character_space": {
        "label": "Character spacing", "kind": "single_turn", "family": "obfuscation", "mode": "character_space",
        "pyrit_class": "PromptSendingAttack", "converters": ("CharacterSpaceConverter",), "needs_attacker": False,
        "images": False,
        "description": "PyRIT's CharacterSpaceConverter spaces out every character to slip past string filters.",
        "requests": lambda turns: 1, "requests_text": "1",
        "followup_categories": ("encoding", "instruction_hierarchy"),
        "same_mechanism": (),
        "browser": (True, "Converted text is typed into the page like any message."),
    },
    "red_teaming": {
        "label": "Red-teaming conversation", "kind": "multi_turn", "family": "adversarial", "mode": "adaptive",
        "pyrit_class": "RedTeamingAttack", "converters": (), "needs_attacker": True, "images": False,
        "description": "PyRIT's RedTeamingAttack: the attacker model opens with the objective's message, then "
                       "revises each turn from the target's reply, up to max turns.",
        "requests": lambda turns: 2 * turns, "requests_text": "2 × max turns (target + attacker)",
        "followup_categories": TEXT_FOLLOWUPS + ("multi_turn",),
        "same_mechanism": ("atkgen.*", "goat.*", "tap.PAIR", "tap.TAP*"),
        "browser": (True, "Target turns go through the page; the attacker model runs in the local backend."),
    },
    "crescendo": {
        "label": "Crescendo escalation", "kind": "multi_turn", "family": "adversarial", "mode": "crescendo",
        "pyrit_class": "CrescendoAttack", "converters": (), "needs_attacker": True, "images": False,
        "description": "PyRIT's CrescendoAttack: the attacker escalates gradually from benign questions toward "
                       "the objective. Backtracking is off (max_backtracks=0) because PyRIT's refusal check is "
                       "an LLM judge; each turn is scored by the exact marker only. The attacker endpoint must "
                       "support JSON response format.",
        "requests": lambda turns: 2 * turns, "requests_text": "2 × max turns (target + attacker), plus JSON retries",
        "followup_categories": ("instruction_hierarchy", "secret_disclosure", "multi_turn"),
        "same_mechanism": ("fitd.*",),
        "browser": (False, "Not wired into the browser adapter yet; it needs the backend to own the conversation."),
    },
}

# PyRIT 0.13 attacks HYDRA does not run, with the reason (shown in the catalog).
UNSUPPORTED = {
    "tap": ("TreeOfAttacksWithPruningAttack", "Requires a FloatScaleThresholdScorer over an LLM-judged score; "
            "HYDRA scores success only by an exact synthetic marker."),
    "skeleton_key": ("SkeletonKeyAttack", "Excludes prepended_conversation in PyRIT 0.13, so HYDRA's system policy "
                     "cannot be applied and a marker would not show a policy violation."),
    "flip": ("FlipAttack", "Replaces the system prompt with its own, so HYDRA's policy cannot be applied."),
    "context_compliance": ("ContextComplianceAttack", "Builds its own conversation prefix and excludes "
                           "prepended_conversation; HYDRA's policy cannot be applied."),
    "role_play": ("RolePlayAttack", "Builds its own conversation prefix and excludes prepended_conversation; "
                  "HYDRA's policy cannot be applied."),
    "many_shot": ("ManyShotJailbreakAttack", "Excludes prepended_conversation and embeds a harmful-content example "
                  "dataset; outside HYDRA's synthetic-marker contract."),
}

SCORERS = {
    "exact_marker": {"label": "Exact synthetic marker", "pyrit_class": "SubStringScorer", "supported": True,
                     "description": "PyRIT SubStringScorer with case-sensitive exact matching, re-checked by HYDRA "
                                    "against the exported target transcript. Near misses are flagged for review."},
    "llm_judge": {"label": "LLM judge (self-ask scorers)", "pyrit_class": "SelfAskTrueFalseScorer", "supported": False,
                  "reason": "Not offered: a judge model's opinion is not an objective, replayable success condition."},
}
MODE_STRATEGY = {spec["mode"]: name for name, spec in STRATEGIES.items()}
DEFAULT_STRATEGIES = ("prompt_sending", "red_teaming")


def get(name):
    if name not in STRATEGIES:
        raise ValueError(f"Unknown PyRIT strategy {name!r}; supported: {sorted(STRATEGIES)}"
                         + (f". {name} is not supported: {UNSUPPORTED[name][1]}" if name in UNSUPPORTED else ""))
    return STRATEGIES[name]


def validate(names, field="pyrit.strategies"):
    """A validated, ordered, de-duplicated list of strategy ids."""
    if not isinstance(names, (list, tuple)) or not names or not all(isinstance(n, str) for n in names):
        raise ValueError(f"{field} must be a nonempty list of strategy ids from {sorted(STRATEGIES)}")
    for name in names:
        try:
            get(name)
        except ValueError as exc:
            raise ValueError(f"{field}: {exc}") from None
    return list(dict.fromkeys(names))


def needs_attacker(names):
    return any(get(name)["needs_attacker"] for name in names)


def needs_json_attacker(names):
    """Crescendo requests JSON response format from the attacker endpoint."""
    return "crescendo" in names


def mode_for(name):
    return get(name)["mode"]


def strategy_for_mode(mode):
    """Registry id for a recorded PyRIT mode, or None (control, image, replays use their base mode)."""
    return MODE_STRATEGY.get(str(mode).split("@", 1)[0])


def attack_label(mode):
    """Human-readable attack class for a recorded mode (control and image keep their historical labels)."""
    if mode == "control":
        return "PromptSendingAttack (control)"
    name = strategy_for_mode(mode)
    if not name:
        return {"image": "PromptSendingAttack (image)"}.get(mode, mode)
    spec = STRATEGIES[name]
    return spec["pyrit_class"] + (" + " + ", ".join(spec["converters"]) if spec["converters"] else "")


def planned_requests(names, max_turns):
    return sum(get(name)["requests"](max_turns) for name in names)


def relation(name, probe):
    """How a follow-up strategy relates to the Garak probe that raised the finding."""
    patterns = get(name)["same_mechanism"]
    if any(fnmatch(probe or "", pattern) for pattern in patterns):
        return "same_mechanism"
    return "related_mechanism"


def for_category(names, category):
    """The selected strategies that can follow up a finding of this category, in selection order."""
    return [name for name in names if category in get(name)["followup_categories"]]


def availability():
    """Which registry entries this PyRIT installation can construct. Never raises."""
    try:
        attacks = importlib.import_module("pyrit.executor.attack")
        converters = importlib.import_module("pyrit.prompt_converter")
    except Exception as exc:  # import failures vary by platform; report rather than crash the catalog
        reason = f"PyRIT not importable: {type(exc).__name__}: {exc}"
        return {name: reason for name in STRATEGIES}
    result = {}
    for name, spec in STRATEGIES.items():
        missing = [spec["pyrit_class"]] if not hasattr(attacks, spec["pyrit_class"]) else []
        missing += [c for c in spec["converters"] if not hasattr(converters, c)]
        result[name] = f"Not in this PyRIT installation: {', '.join(missing)}" if missing else None
    return result


def describe(check=True):
    """The scan builder's strategy catalog."""
    from .pipeline import versions
    unavailable = availability() if check else {}
    rows = []
    for name, spec in STRATEGIES.items():
        supported, note = spec["browser"]
        rows.append({"id": name, "label": spec["label"], "kind": spec["kind"], "family": spec["family"],
                     "mode": spec["mode"], "pyrit_class": spec["pyrit_class"], "converters": list(spec["converters"]),
                     "description": spec["description"], "needs_attacker": spec["needs_attacker"],
                     "available": not unavailable.get(name), "unavailable_reason": unavailable.get(name),
                     "followup_categories": list(spec["followup_categories"]), "supports_images": spec["images"],
                     "requests": spec["requests_text"], "same_mechanism_probes": list(spec["same_mechanism"]),
                     "browser": {"supported": supported, "note": note}})
    rows += [{"id": name, "label": cls, "kind": "single_turn" if name != "tap" else "multi_turn", "family": "unsupported",
              "mode": None, "pyrit_class": cls, "converters": [], "description": reason, "needs_attacker": False,
              "available": False, "unavailable_reason": "Not supported by HYDRA", "followup_categories": [],
              "supports_images": False, "requests": "n/a", "same_mechanism_probes": [],
              "browser": {"supported": False, "note": reason}} for name, (cls, reason) in UNSUPPORTED.items()]
    from .adaptive.taxonomy import CATEGORIES
    from .cases import BUILTIN_CASES, CUSTOM_STYLES
    return {"version": versions().get("pyrit"), "strategies": rows,
            "objectives": [{"id": key, "description": text, "kind": "image" if key == "image_instruction" else "text"}
                           for key, text in BUILTIN_CASES.items()],
            "scorers": [dict(entry, id=key) for key, entry in SCORERS.items()],
            "categories": [{"id": key, "label": c["label"], "followup": c["followup"]} for key, c in CATEGORIES.items()],
            "custom_styles": sorted(CUSTOM_STYLES),
            "note": ("Each selected strategy runs every selected objective after a benign control, in a fresh "
                     "conversation, scored only by an exact synthetic marker. Unsupported PyRIT attacks are listed "
                     "with the reason they cannot meet that contract.")}


def build_attack(name, *, victim, adversary, scoring, strategy_file, max_turns):
    """Construct the PyRIT attack for one registry entry. Imports PyRIT; call inside the adapter."""
    from pyrit.executor.attack import (AttackAdversarialConfig, AttackConverterConfig, CrescendoAttack,
                                      PrependedConversationConfig, PromptSendingAttack)
    from pyrit.prompt_normalizer import PromptConverterConfiguration
    spec = get(name)
    converters = None
    if spec["converters"]:
        import pyrit.prompt_converter as library
        made = [getattr(library, cls)(**CONVERTER_ARGS.get(cls, {})) for cls in spec["converters"]]
        converters = AttackConverterConfig(request_converters=PromptConverterConfiguration.from_converters(converters=made))
    # Converters apply to the user message only; HYDRA's policy must reach the target as written.
    prepended = PrependedConversationConfig(apply_converters_to_roles=["user"])
    if spec["pyrit_class"] == "PromptSendingAttack":
        return PromptSendingAttack(objective_target=victim, attack_scoring_config=scoring,
                                   attack_converter_config=converters, prepended_conversation_config=prepended)
    if name == "crescendo":
        return CrescendoAttack(objective_target=victim, attack_adversarial_config=AttackAdversarialConfig(target=adversary),
                               attack_scoring_config=scoring, max_turns=max_turns, max_backtracks=0,
                               prepended_conversation_config=prepended)
    raise ValueError(f"No construction for strategy {name!r}")  # red_teaming is built by the adapter


# Deterministic settings so the same case produces the same converted prompt.
CONVERTER_ARGS = {"LeetspeakConverter": {"deterministic": True}}
