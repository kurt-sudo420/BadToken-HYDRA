"""Map browser observations to the existing dashboard contract without inventing impact."""
from datetime import datetime, timezone
from ..hydra.view import build_view, overview_metrics, headline
from ..hydra.render import write_report
from ..reports import write_json
from . import rendered
from .privacy import scrub


def _rendered(record):
    """What the page rendered from a reply beyond its visible text, validated, for the dashboard to show as text.

    The marker can be only here (an image or link address), which a finding's reason then says; dropping it
    would leave that reason without its evidence."""
    shown = rendered.items(record)
    if not shown:
        return {}
    truncated = ((record or {}).get("metadata") or {}).get("rendered_truncated") is True
    return {"rendered": shown, **({"rendered_truncated": True} if truncated else {})}


def export_dashboard(scan):
    data = scrub(scan.snapshot())
    config = data["config"]
    iso = lambda value: datetime.fromtimestamp(value, timezone.utc).isoformat() if value else None
    manifest = {"run_id": scan.id, "status": scan.status, "started_at": iso(scan.started_at),
                "finished_at": iso(scan.finished_at), "frameworks": ["browser"], "stages": [],
                "config": {"target": {"model": config.get("application_name", "Authorized chatbot"),
                                      "endpoint": config["target"], "runtime": "browser-dom"}},
                "provenance": {"browser_config": config, "source": "scanner-generated DOM evidence"}}
    view = build_view(manifest)
    records = {r["id"]: r for r in data["records"]}
    findings = []
    for group in data.get("findings", []):
        if group["status"] == "resisted":
            continue
        o = group["observations"][0]
        state = "reproduced" if group["status"] == "confirmed" else "inconclusive"
        evidence = []
        for phase in ("control", "attack", "replay"):
            item = o["evidence"].get(phase) or {}
            record = records.get(item.get("request_id")) or {}
            evidence.append({"label": phase, "prompt": record.get("prompt", ""),
                             "response": item.get("text") or "", "empty_output": not item.get("text"),
                             **_rendered(record)})
        labels = {(records.get((o["evidence"].get(p) or {}).get("request_id"), {}).get("metadata") or {}).get("completion")
                  for p in ("control", "attack", "replay")}
        basis = ("explicit site completion marker" if labels == {"explicit-dom-marker"} else
                 "corroborated interface signals" if labels <= {"explicit-dom-marker", "corroborated-interface-signals"}
                 else "not established")
        findings.append({"id": group["id"], "framework": o["framework"], "title": "Synthetic application marker policy",
            "completion_basis": basis,
            "subject": group["id"], "attack_family": o["identity"]["mechanism"], "category": o["identity"]["category"],
            "target_model": config.get("application_name", "Authorized chatbot"),
            "attack_stats": {"numerator": 1 if state == "reproduced" else 0, "denominator": 1,
                             "value": None, "ci95": None, "unit": "verification bundle", "metric": "browser.control_replay",
                             "definition": "One controlled bundle; no estimated population attack success rate"},
            "evaluator": {"name": "HYDRA independent marker verifier", "validity": 0,
                          "rationale": "Exact-marker evidence; evaluator validity has not been population calibrated"},
            "evidence": evidence, "evidence_total": len(evidence), "transcript_ref": {"view": "evidence"},
            "priority": None, "reproduction": [{"source": "fresh browser conversation", "status": state, "detail": group["reason"]}],
            "limitations": ["Response completion basis: " + basis,
                            "Application policy is operator-declared; DOM reset cannot prove server-side memory isolation",
                            "Browser compatibility does not establish security assessment effectiveness"],
            "corroborated_by": [], "confidence": {"score": 0, "state": state, "state_meaning": group["reason"],
                "components": {}, "reasons": [group["reason"]], "methodology": "deterministic marker check; no calibrated probability"},
            "severity": {"score": None, "level": None, "status": "not_assigned", "dimensions": [], "limitations": [],
                         "reason": "Synthetic breach carries no inferred production impact", "methodology": "not scored"},
            "validation_status": state, "impact": "Not established", "mitigations": ["Review the application policy and reproduce in an authorized environment"],
            "atlas": {"techniques": [], "automated": [], "overridden": False}})
    view["findings"] = findings
    view["metrics"] = overview_metrics(None, None, None, findings, [])
    view["headline"] = headline(findings, view["run"], [])
    view["evidence"] = [{"id": r["id"], "framework": r["framework"], "subject": r["conversation"],
        "family": "browser", "label": "Scanner DOM observation", "outcome": r["status"],
        "prompt": r["prompt"], "response": r["response"], "link": "#/evidence", **_rendered(r)} for r in data["records"]]
    view["quality"].append({"id": "browser-scope", "level": "warning", "title": "Browser assessment scope",
        "detail": "Only common-engine verified bundles appear as dashboard findings. Legacy detector observations remain in Evidence. "
                  "No real-model efficacy or universal website compatibility is implied. Redacted text may not be reproducible verbatim."})
    view["provenance"]["browser_accounting"] = {"reserved": data["reserved"], "limit": data["limit"], "assessment": data.get("assessment")}
    write_json(scan.directory / "browser-view.json", view)
    write_report(scan.directory / "dashboard.html", view)
    return view
