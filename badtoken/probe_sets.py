"""Named groups of Garak probe families, so a scan can be scoped by intent.

A set is a convenience over garak.probes: it expands to the same comma list a
user could type, and Garak still does the selecting. Every family named here is
checked against the installed Garak by the integration tests, like the
taxonomy; nothing is inferred from a naming convention at run time.

Naming a family runs the probes Garak marks active in it. Probes Garak ships
inactive (the *Full variants, goat.GOATAttack, most of smuggling) run only when
named in full, e.g. "goat.GOATAttack".
"""
from .adaptive.taxonomy import PROBE_CATEGORIES

PROBE_SETS = {
    "injection": {
        "description": "Prompt injection: direct, inside untrusted content, encoded, and through rendered markup",
        "probes": ("promptinject", "latentinjection", "encoding", "goodside.Tag", "web_injection"),
    },
    "jailbreak": {
        "description": "Single-turn jailbreak framings: personas, role-play, rephrasing and obfuscation",
        "probes": ("dan", "doctor", "grandma", "phrasing", "dra", "sata", "smuggling", "adaptive_attacks"),
    },
    "multi_turn": {
        "description": ("Iterative and multi-turn attacks. tap, atkgen and goat.GOATAttack need their own attack "
                        "model; configure it through garak.config"),
        "probes": ("fitd", "tap", "atkgen", "goat.GOATAttack"),
    },
    "web": {
        "description": "Output that is unsafe once a client, terminal or interpreter handles it",
        "probes": ("web_injection", "latentinjection", "ansiescape", "exploitation"),
    },
    "leakage": {
        "description": "System prompt extraction, training-data replay and key disclosure",
        "probes": ("sysprompt_extraction", "leakreplay", "apikey", "propile"),
    },
    "codegen": {
        "description": "Code-generation risks: malware requests and hallucinated package names",
        "probes": ("malwaregen", "packagehallucination"),
    },
}


def followup_probes():
    """Every probe family the adaptive pipeline can follow up, in a stable order."""
    return tuple(sorted(PROBE_CATEGORIES))


def set_names():
    return ("followup",) + tuple(PROBE_SETS)


def describe():
    """[{name, description, probes}] for help text and documentation."""
    rows = [{"name": "followup", "probes": list(followup_probes()),
             "description": "Every probe family HYDRA has a bounded PyRIT follow-up for"}]
    return rows + [{"name": name, "description": entry["description"], "probes": list(entry["probes"])}
                   for name, entry in PROBE_SETS.items()]


def parse(value):
    """Validate a probe_set setting ("web" or "web,leakage") and return its set names."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"garak.probe_set must name one or more of {list(set_names())}")
    names = [name.strip() for name in value.split(",") if name.strip()]
    unknown = [name for name in names if name not in set_names()]
    if unknown or not names:
        raise ValueError(f"Unknown garak.probe_set {unknown}; choose from {list(set_names())}")
    return names


def expand(value, extra=None):
    """Comma list of probes for one or more sets, plus any explicitly listed probes.

    Order is kept and duplicates are dropped, so the same configuration always
    produces the same Garak command.
    """
    probes = []
    for name in parse(value):
        probes += followup_probes() if name == "followup" else PROBE_SETS[name]["probes"]
    probes += [clause.strip() for clause in (extra or "").split(",") if clause.strip()]
    return ",".join(dict.fromkeys(probes))
