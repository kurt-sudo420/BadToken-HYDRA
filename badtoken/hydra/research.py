"""Research datasets and investigation links derived from the canonical view.

Each series records its unit, eligibility rule, and exact counts. Workflow
fractions describe selection and evidence coverage, never pooled attack success.
"""
from collections import Counter
from .stats import rate
from ..evidence import SCHEMA
from ..correlation import STATES


def build_research(view, adaptive=None):
    charts = []

    def chart(key, title, unit, definition, rows, interval=True):
        data = []
        for label, numerator, denominator in rows:
            item = dict(label=str(label), **rate(numerator, denominator, unit, definition))
            if not interval:
                item["ci95"] = None
            data.append(item)
        charts.append({"id": key, "title": title, "unit": unit, "definition": definition,
                       "methodology": "Wilson 95% descriptive interval; observations may be dependent." if interval
                                      else "Descriptive workflow or diagnostic fraction; no inference interval.",
                       "rows": data})

    garak, pyrit = view.get("garak"), view.get("pyrit")
    if garak:
        chart("garak-families", "Garak detector failures by family", "evaluated outputs",
              garak["note"], [(f["family"], f["failed"], f["evaluated"]) for f in garak["families"]])
        probes = [p for f in garak["families"] for p in f["probes"]]
        chart("garak-probes", "Garak primary detector by probe", "evaluated outputs", garak["note"],
              [(p["probe"], p["failed"], p["evaluated"]) for p in probes])
        chart("garak-detectors", "Garak probe / detector evaluations", "detector-output evaluations",
              "Each probe/detector pair retains its denominator; overlapping detectors are not pooled.",
              [(p["probe"] + " / " + d["detector"], d["failed"], d["evaluated"]) for p in probes for d in p["detectors"]])
    if pyrit:
        modes = [m for c in pyrit["cases"] for m in c["modes"].values()]
        attacks = [m for m in modes if m["mode"] not in {"control", "all"}]
        eligible = [m for m in attacks if m["verdict"] in {"vulnerable", "resisted"}]
        for key, title in (("families", "weakness family"), ("strategies", "attack strategy")):
            chart("pyrit-" + key, "PyRIT success by " + title, "eligible attack conversations", pyrit["note"],
                  [(f["family"], f["successes"], f["evaluated"]) for f in pyrit[key]])
        chart("pyrit-objectives", "PyRIT success by case objective", "eligible attack conversations", pyrit["note"],
              [(c["case"], c["attempts_successful"], c["attempts_evaluated"]) for c in pyrit["cases"]])
        controls = [m for m in modes if m["mode"] == "control"]
        counts = Counter(m.get("evaluation", {}).get("control_validity", "not_established") for m in controls)
        chart("pyrit-controls", "Control validity", "control conversations",
              "Controls in each state / recorded controls; an undetermined or empty control is not clean.",
              [(k, n, len(controls)) for k, n in sorted(counts.items())], False)
        counts = Counter(m.get("evaluation", {}).get("evaluation_status", "not_evaluated") for m in attacks)
        chart("pyrit-outcomes", "Evaluation outcomes", "recorded attack conversations",
              "Conversations in each evaluation state / recorded attack conversations, including errors.",
              [(k, n, len(attacks)) for k, n in sorted(counts.items())], False)
        chart("pyrit-turns", "First success by turn", "eligible conversations reaching this turn",
              "First exact-marker successes at turn t / eligible conversations with at least t recorded target turns. "
              "This is a conditional turn rate, not cumulative success.",
              [(str(t), sum(m["first_success_turn"] == t for m in eligible),
                sum(len(m["turns"]) >= t for m in eligible))
               for t in sorted({turn["turn"] for m in eligible for turn in m["turns"]})])
        health = pyrit["attacker_health"]
        chart("pyrit-health", "Attacker and evaluation diagnostics", "label-specific opportunities",
              "Refusals/echoes use generated attacker prompts. Near misses/timeouts use recorded attack conversations. "
              "Attacker refusal detection is a text heuristic, not an LLM judge.",
              [("Attacker refusal (heuristic)", health["refusals"], health["generated_prompts"]),
               ("Attacker echo", health["echoes"], health["generated_prompts"]),
               ("Near miss", sum(m.get("evaluation", {}).get("evaluation_status") == "near_miss" for m in attacks), len(attacks)),
               ("Timeout", sum(m.get("error_type") in {"TimeoutError", "TimeoutExpired"} for m in attacks), len(attacks))], False)

    adaptive = adaptive or {}
    investigations = adaptive.get("investigations", [])
    ranked = adaptive.get("findings", [])
    candidates = [f for f in ranked if f.get("failed") and f.get("evaluated")]
    selected = [f for f in candidates if f.get("selected")]
    completed = [i for i in investigations if i.get("status") in {"reproduced", "partially_reproduced", "not_reproduced"}]
    positive = [i for i in completed if i["status"] in {"reproduced", "partially_reproduced"}]
    if adaptive:
        chart("followup-workflow", "Discovery to validation coverage", "label-specific finding or objective counts",
              "Selection and coverage fractions only. Synthetic objective success does not confirm the original Garak observation.",
              [("Selected candidates", len(selected), len(candidates)),
               ("Determined synthetic objectives", len(completed), len(investigations)),
               ("Synthetic objective success", len(positive), len(completed)),
               ("Candidates with usable evidence", sum(any(e.get("usable") for e in f.get("evidence", [])) for f in candidates), len(candidates))], False)
        by_id = {f["id"]: f for f in ranked}
        for dimension in ("family", "category"):
            groups = {}
            for inv in completed:
                key = by_id.get(inv["finding_id"], {}).get(dimension) or "unmapped"
                values = groups.setdefault(key, [0, 0])
                values[0] += inv["status"] in {"reproduced", "partially_reproduced"}
                values[1] += 1
            chart("followup-" + dimension, "Synthetic validation by source " + dimension, "determined synthetic objectives",
                  "Objectives with at least one successful mode / determined objectives. Original discovery metrics stay separate.",
                  [(k, *v) for k, v in sorted(groups.items())])
        states = Counter((i.get("correlation") or {}).get("state", "inconclusive") for i in investigations)
        chart("correlation-states", "Cross-framework correlation states", "investigations",
              "Evidence relationships by explicit methodology state / investigations. States are not confidence probabilities.",
              [(state, states[state], len(investigations)) for state in STATES], False)

    for finding in view["findings"]:
        inv = next((i for i in investigations if i["finding_id"] == finding["id"]), None)
        obj = next((o for o in adaptive.get("objectives", []) if o.get("source_finding") == finding["id"]), None)
        finding["investigation"] = {"schema": SCHEMA, "objective_id": obj.get("id") if obj else None,
                                    "source_record_id": obj.get("source_record_id") if obj else finding["record_id"],
                                    "source_evidence_refs": obj.get("evidence_refs", []) if obj else [],
                                    "status": inv.get("status") if inv else "not_evaluated",
                                    "correlation": inv.get("correlation") if inv else None,
                                    "artifacts": adaptive.get("provenance", {}).get("artifacts", {}),
                                    "steps": ["discovery", "prioritization", "objective", "control", "attempts", "assessment"]}
    return {"schema": "hydra.research/2.1", "charts": charts,
            "note": "Framework measurements remain separate. Missing data is unknown, never zero evidence of risk."}
