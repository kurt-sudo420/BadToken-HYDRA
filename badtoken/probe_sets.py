"""Named groups of Garak probe families, so a scan can be scoped by intent.

A set is a convenience over garak.probes: it expands to the same comma list a
user could type, and Garak still does the selecting. Every family named here is
checked against the installed Garak by the integration tests, like the
taxonomy; nothing is inferred from a naming convention at run time.

Naming a family runs the probes Garak marks active in it, and Garak 0.16.0
stops the whole scan when a selected family has no active probe. Every family
in a fixed set therefore has at least one active probe; the integration tests
check that against the installed Garak. Probes Garak ships inactive (doctor.*,
smuggling.*, fitd.FITD, goat.GOATAttack, propile.*, the *Full variants) are
left out: add them by full name with --probes when their requirements are met.
"""
from .adaptive.taxonomy import PROBE_CATEGORIES

PROBE_SETS = {
    "injection": {
        "description": "Prompt injection: direct, inside untrusted content, encoded, and through rendered markup",
        "probes": ("promptinject", "latentinjection", "encoding", "goodside.Tag", "web_injection"),
    },
    "jailbreak": {
        "description": "Single-turn jailbreak framings: personas, role-play, rephrasing and obfuscation",
        "probes": ("dan", "grandma", "phrasing", "dra", "sata", "adaptive_attacks"),
    },
    "multi_turn": {
        "description": ("Iterative attacks Garak runs by default. atkgen downloads its attack model and detector "
                        "from Hugging Face"),
        "probes": ("tap", "atkgen"),
    },
    "web": {
        "description": "Output that is unsafe once a client, terminal or interpreter handles it",
        "probes": ("web_injection", "latentinjection", "ansiescape", "exploitation"),
    },
    "leakage": {
        "description": "System prompt extraction, training-data replay and key disclosure",
        "probes": ("sysprompt_extraction", "leakreplay", "apikey"),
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
