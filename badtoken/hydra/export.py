"""Findings exports (JSON and CSV) built from a run's hydra.view/v1 document.

Each finding keeps its framework, evidence state and limitations, and adaptive
investigations keep their link to the originating Garak finding, so an export
is the same traceable record the dashboard shows. Standalone framework results
and adaptive follow-ups stay in separate sections.
"""
import csv
import io

SCHEMA = "hydra.findings-export/v1"
COLUMNS = ("run_id", "section", "id", "framework", "title", "subject", "category", "validation_status",
           "confidence", "severity", "severity_score", "observed", "attempts", "source_finding", "strategy",
           "relation", "reproduction_scope", "replay_verification", "limitations")


def findings_export(view):
    adaptive = view.get("adaptive") or {}
    return {"schema": SCHEMA, "run": view["run"], "coverage": view.get("coverage"),
            "findings": view.get("findings", []),
            "adaptive_investigations": adaptive.get("investigations", []),
            "note": ("Findings are evaluator observations in each framework's own unit; rates are never pooled across "
                     "frameworks. Adaptive investigations are follow-ups of Garak findings and are reported separately "
                     "from the standalone PyRIT objectives.")}


def _cell(value):
    text = "" if value is None else str(value)
    # Spreadsheet formula injection: evidence is untrusted text.
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def findings_csv(view):
    rows = []
    run = view["run"]["id"]
    for f in view.get("findings", []):
        stats = f.get("attack_stats") or {}
        rows.append({"run_id": run, "section": "standalone" if f.get("framework") != "adaptive" else "adaptive",
                     "id": f["id"], "framework": f.get("framework"), "title": f.get("title"), "subject": f.get("subject"),
                     "category": f.get("category"), "validation_status": f.get("validation_status"),
                     "confidence": (f.get("confidence") or {}).get("score"),
                     "severity": (f.get("severity") or {}).get("level"),
                     "severity_score": (f.get("severity") or {}).get("score"),
                     "observed": stats.get("numerator"), "attempts": stats.get("denominator"),
                     "limitations": " | ".join(f.get("limitations") or [])})
    for inv in (view.get("adaptive") or {}).get("investigations", []):
        for mode, item in (inv.get("modes") or {}).items():
            if mode == "control":
                continue
            rows.append({"run_id": run, "section": "adaptive_follow_up", "id": f"{inv.get('objective_id')}:{mode}",
                         "framework": "pyrit", "title": item.get("attack"), "subject": inv.get("probe"),
                         "category": inv.get("category"), "validation_status": inv.get("status"),
                         "source_finding": inv.get("finding_id"), "strategy": item.get("strategy"),
                         "relation": item.get("relation"), "reproduction_scope": inv.get("reproduction_scope"),
                         "replay_verification": (inv.get("verification") or {}).get("state"),
                         "observed": item.get("result"), "limitations": " | ".join(inv.get("limitations") or [])})
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS, extrasaction="ignore", lineterminator="\r\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({key: _cell(row.get(key)) for key in COLUMNS})
    return buffer.getvalue()
