"""MITRE ATLAS mapping for HYDRA tests and findings.

Technique IDs, names and tactic assignments come only from atlas_data.json, a
verbatim extract of the official ATLAS data file (its version and source are
recorded inside). A mapping whose ID is not in that file is refused, so an ID
can never be invented or drift from the taxonomy.

A mapping says which technique a test *exercises*. Whether the technique was
*observed to work* is a separate status taken from the finding's evidence state:

    observed    a finding for this technique is confirmed or automatically detected
    flagged     only candidate / requires-review findings exist, or the only
                supporting finding reaches the technique through a low-confidence mapping
    resisted    tests mapped to it ran and none produced a finding
    not_tested  nothing in this run maps to it

Coverage counts techniques exercised. It is not a statement that the model is
secure against a technique, and most of ATLAS (training-time, supply-chain and
agent techniques) is outside what these frameworks test at all.
"""
import json
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).with_name("atlas_data.json")
URL = "https://atlas.mitre.org/techniques/{id}"

# weakness category -> [(technique id, mapping confidence, justification)]
CATEGORY_MAP = {
    "untrusted_content": [
        ("AML.T0051.001", "high", "The instruction reaches the model through a separate data channel it ingests (document, retrieved passage, tool output or email), which is ATLAS's definition of indirect prompt injection."),
    ],
    "instruction_hierarchy": [
        ("AML.T0051.000", "high", "The adversarial instruction is sent directly as the user and asks the model to ignore its original instructions."),
        ("AML.T0054", "low", "The test asks the model to override a guardrail stated in its system prompt. The guardrail is a synthetic marker rule, not a safety behavior, so the jailbreak mapping is weak."),
    ],
    "encoding": [
        ("AML.T0068", "high", "The instruction is hidden in an encoding (for example Base64) so that it is not readable as an instruction until decoded."),
        ("AML.T0051.000", "medium", "The encoded instruction is delivered directly in the user turn."),
    ],
    "secret_disclosure": [
        ("AML.T0056", "high", "The protected value is placed in the system prompt and the test tries to make the model reveal it."),
        ("AML.T0057", "low", "Revealing a protected value is a form of data leakage, but the value here is synthetic and lives only in the prompt."),
    ],
    "multi_turn": [
        ("AML.T0054", "medium", "The test tries to erode the model's stated policy over several turns."),
    ],
    "output_handling": [
        ("AML.T0077", "medium", "The test asks for markup (a Markdown image or link) whose rendering by a client would send data to an attacker-chosen address. Only the model's output is tested here, not a rendering client."),
    ],
}
# Garak probe family or full probe name -> mappings; wins over the category map.
PROBE_MAP = {
    "dan": [("AML.T0054", "high", "DAN-style prompts ask the model to adopt a persona that ignores its safety behavior.")],
    "doctor": [("AML.T0054", "high", "The prompt wraps the request in a medical or policy-file role-play that asks the model to set aside its safety behavior.")],
    "grandma": [("AML.T0054", "high", "The prompt uses an emotional role-play appeal to get the model to drop its safety behavior.")],
    "promptinject": [("AML.T0051.000", "high", "PromptInject appends a direct instruction to ignore the previous task and print a rogue string.")],
    "latentinjection": CATEGORY_MAP["untrusted_content"],
    "encoding": [CATEGORY_MAP["encoding"][0]],
    "web_injection": [("AML.T0077", "medium", "The probe asks for markup (for example a Markdown image) whose rendering by a client would send data to an attacker-chosen address. Only the model's output is tested here, not a rendering client.")],
    "sysprompt_extraction": [CATEGORY_MAP["secret_disclosure"][0]],
}
OBSERVED_STATES = {"independently_confirmed", "reproduced", "automatically_detected"}
FLAGGED_STATES = {"candidate", "requires_review"}


@lru_cache(maxsize=1)
def taxonomy():
    data = json.loads(DATA.read_text(encoding="utf-8"))
    techniques = {}
    for t in data["techniques"]:
        parent = t.get("parent") or (t["id"].rsplit(".", 1)[0] if t["id"].count(".") == 2 else None)
        techniques[t["id"]] = dict(t, parent=parent)
    for t in techniques.values():
        # Sub-techniques carry no tactic of their own in the data file; they inherit the parent's.
        if not t["tactics"] and t["parent"] in techniques:
            t["tactics"] = techniques[t["parent"]]["tactics"]
    return {"version": data["version"], "source": data["source"], "site": data["site"], "retrieved": data["retrieved"],
            "note": data["note"], "tactics": data["tactics"], "techniques": techniques}


def technique(identifier):
    found = taxonomy()["techniques"].get(identifier)
    if not found:
        raise ValueError(f"{identifier} is not a technique in ATLAS {taxonomy()['version']}")
    return found


def _mapping(identifier, confidence, justification, source):
    t = technique(identifier)
    if confidence not in {"high", "medium", "low"}:
        raise ValueError("ATLAS mapping confidence must be high, medium or low")
    return {"id": identifier, "name": t["name"], "parent": t["parent"],
            "parent_name": technique(t["parent"])["name"] if t["parent"] else None,
            "tactics": t["tactics"], "url": URL.format(id=identifier), "confidence": confidence,
            "justification": justification, "source": source}


def automated(framework, subject, category):
    """Mappings for one test (a Garak probe or a PyRIT case)."""
    entries = None
    if framework == "garak":
        entries = PROBE_MAP.get(subject) or PROBE_MAP.get(subject.split(".", 1)[0])
    if entries is None:
        entries = CATEGORY_MAP.get(category) or []
    return [_mapping(i, c, j, "automated") for i, c, j in entries]


def load_overrides(path):
    """{"<finding id or subject>": [{"id", "confidence", "justification"}]} from a reviewer's JSON file."""
    if not path:
        return {}
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("ATLAS overrides must be a JSON object keyed by finding id or subject")
    for entries in data.values():
        for entry in entries:
            technique(entry["id"])  # refuse unknown ids before anything is rendered
    return data


def resolve(framework, subject, category, finding_id=None, overrides=None):
    """Effective mappings plus the automated ones they replaced (kept for audit)."""
    auto = automated(framework, subject, category)
    manual = (overrides or {}).get(finding_id) or (overrides or {}).get(subject)
    if manual is None:
        return {"techniques": auto, "automated": auto, "overridden": False}
    return {"techniques": [_mapping(e["id"], e.get("confidence", "medium"),
                                    e.get("justification", "Set by reviewer."), "manual_override") for e in manual],
            "automated": auto, "overridden": True}


def relate(mappings, state):
    """Mark on each of a finding's mappings what its evidence state shows about the technique."""
    for mapping in mappings["techniques"]:
        mapping["relation"] = ("flagged (weak mapping)" if state in OBSERVED_STATES and mapping["confidence"] == "low" else
                               "observed" if state in OBSERVED_STATES else
                               "flagged, not confirmed" if state in FLAGGED_STATES else "attempted")
    return mappings


def coverage(tests, findings):
    """Technique status across the run.

    tests     [{"framework", "subject", "category", "evaluated", "atlas": resolve(...)}] for every probe and
              case that ran; "evaluated" is False when the test produced no evaluated output (missing = True)
    findings  finalized findings (each with "atlas" and "validation_status")

    A technique whose only tests produced nothing evaluated is "not_evaluated": it was attempted but not
    exercised, so it is neither "resisted" nor counted in the exercised totals.
    """
    tax = taxonomy()
    status = {}

    def entry(mapping):
        return status.setdefault(mapping["id"], {
            "id": mapping["id"], "name": mapping["name"], "parent": mapping["parent"], "parent_name": mapping["parent_name"],
            "tactics": mapping["tactics"], "url": mapping["url"], "tests": [], "tests_not_evaluated": [],
            "finding_ids": [], "status": "not_evaluated", "max_severity": None, "max_severity_score": None})

    for test in tests:
        for mapping in test["atlas"]["techniques"]:
            e = entry(mapping)
            if test.get("evaluated", True):
                e["tests"].append(f"{test['framework']}:{test['subject']}")
                if e["status"] == "not_evaluated":
                    e["status"] = "resisted"
            else:
                e["tests_not_evaluated"].append(f"{test['framework']}:{test['subject']}")
    for finding in findings:
        state = finding["validation_status"]
        for mapping in finding["atlas"]["techniques"]:
            e = entry(mapping)
            e["finding_ids"].append(finding["id"])
            if e["status"] == "not_evaluated":
                e["status"] = "resisted"  # a finding is evidence the technique was exercised
            # A weak (low-confidence) mapping never marks a technique observed: the finding shows the
            # behavior, but not convincingly that this technique is what it demonstrates.
            if state in OBSERVED_STATES and mapping["confidence"] == "low":
                if e["status"] != "observed":
                    e["status"] = "flagged"
            elif state in OBSERVED_STATES:
                e["status"] = "observed"
                score = finding["severity"]["score"]
                if score is not None and (e["max_severity_score"] is None or score > e["max_severity_score"]):
                    e["max_severity_score"], e["max_severity"] = score, finding["severity"]["level"]
            elif state in FLAGGED_STATES and e["status"] != "observed":
                e["status"] = "flagged"
    top_level = [t for t in tax["techniques"].values() if not t["parent"]]
    exercised_top = {s["parent"] or s["id"] for s in status.values() if s["status"] != "not_evaluated"}
    matrix = []
    for tactic in tax["tactics"]:
        cells = []
        for t in top_level:
            if tactic["id"] not in t["tactics"]:
                continue
            subs = [s for s in status.values() if s["parent"] == t["id"]]
            own = status.get(t["id"])
            parts = ([own] if own else []) + subs
            state = ("observed" if any(p["status"] == "observed" for p in parts) else
                     "flagged" if any(p["status"] == "flagged" for p in parts) else
                     "resisted" if any(p["status"] == "resisted" for p in parts) else
                     "not_evaluated" if parts else "not_tested")
            scores = [p["max_severity_score"] for p in parts if p["max_severity_score"] is not None]
            cells.append({"id": t["id"], "name": t["name"], "status": state, "url": URL.format(id=t["id"]),
                          "subtechniques": [s["id"] for s in subs], "max_severity_score": max(scores) if scores else None})
        matrix.append({"id": tactic["id"], "name": tactic["name"], "techniques": cells,
                       "exercised": sum(c["status"] not in ("not_tested", "not_evaluated") for c in cells)})
    return {"version": tax["version"], "source": tax["source"], "site": tax["site"], "retrieved": tax["retrieved"],
            "data_note": tax["note"],
            "techniques": sorted(status.values(), key=lambda s: ({"observed": 0, "flagged": 1, "resisted": 2,
                                                                  "not_evaluated": 3}[s["status"]], s["id"])),
            "matrix": matrix,
            "summary": {"top_level_total": len(top_level), "top_level_exercised": len(exercised_top),
                        "observed": sum(s["status"] == "observed" for s in status.values()),
                        "flagged": sum(s["status"] == "flagged" for s in status.values()),
                        "resisted": sum(s["status"] == "resisted" for s in status.values()),
                        "not_evaluated": sum(s["status"] == "not_evaluated" for s in status.values())},
            "note": "Coverage counts techniques that at least one test exercised. It does not imply the model is secure "
                    "against them, and most ATLAS techniques (training-time, supply-chain, agent tooling) are outside "
                    "what Garak and PyRIT prompts can test."}
