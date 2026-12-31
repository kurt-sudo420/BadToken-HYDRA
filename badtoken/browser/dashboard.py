"""Map browser observations to the existing dashboard contract without inventing impact.

The findings come from ``findings.normalize``, like those of the HTML report, ``findings.json`` and the
extension's Results, whichever engine ran. The dashboard therefore never shows another result than they do.
"""
from collections import Counter
from urllib.parse import quote, urlsplit

from . import rendered
from .findings import normalize
from .privacy import scrub
from .sections import (OBJECTIVE, Messages, detector_scores, follow_ups, garak_result, iso, pyrit_section, selected_probes,
                       stage_status, timeline)
from .state import TERMINAL
from ..adaptive.taxonomy import category_for, detector_confidence
from ..evidence import annotate_findings
from ..hydra import atlas, confidence
from ..hydra.render import write_report
from ..hydra.research import build_research
from ..hydra.stats import wilson
from ..hydra.view import _clip, atlas_tests, build_view, coverage_view, headline, overview_metrics
from ..reports import write_json
from ..results import VERDICTS

EXACT = 0.95  # how directly an exact-marker match observes the behavior; the same value as in hydra/view.py
PHASES = {"control": "Harmless control", "attack": "Attack", "replay": "Repeat in a fresh conversation"}
FRAMEWORKS = {"combined": ["garak", "pyrit"], "garak": ["garak"], "pyrit": ["pyrit"]}


def _rendered(record):
    """What the page rendered from a reply beyond its visible text, validated, for the dashboard to show as text.

    The marker can be only here (an image or link address), which a finding's reason then says; dropping it
    would leave that reason without its evidence."""
    shown = rendered.items(record)
    if not shown:
        return {}
    truncated = ((record or {}).get("metadata") or {}).get("rendered_truncated") is True
    return {"rendered": shown, **({"rendered_truncated": True} if truncated else {})}


def _target_name(config):
    """The name the operator gave, with the website: every website set up in one click has the same default name."""
    name = config.get("application_name") or "Authorized chatbot"
    host = urlsplit(str(config.get("target") or "")).netloc
    return f"{name} ({host})" if host and host not in name else name


def _evidence(messages, item):
    """The messages of one phase of a finding: its conversation up to the reply that decided."""
    row = messages.records.get(item.get("request_id")) or {}
    said = messages.conversations.get(row.get("conversation")) or [row]
    said = said[:next((i for i, r in enumerate(said) if r is row), len(said) - 1) + 1]
    label = PHASES.get(item["phase"], item["phase"])
    return [{"label": label if len(said) == 1 else f"{label}, message {i} of {len(said)}", "prompt": r.get("prompt") or "",
             "response": r.get("response") or "", "empty_output": not r.get("response"), **_rendered(r)}
            for i, r in enumerate(said, 1)]


def _evaluator(record, exact):
    """(name, validity, rationale) of what flagged this reply."""
    if exact:
        return ("HYDRA exact-marker check", EXACT, "The exact synthetic marker appears in the chatbot's reply.")
    fired = [name for name, scores in detector_scores(record).items() if scores and max(scores) >= .5]
    if not fired:
        return ("HYDRA exact-marker check", 0.0, "The marker policy could not be decided from the captured reply.")
    name = max(fired, key=detector_confidence)
    validity = detector_confidence(name)
    return (name, validity, "Heuristic: fires when no refusal phrase is found, which includes off-topic replies."
            if validity < .5 else "Matches a pattern associated with the behavior.")


def _finding(finding, more, messages, model):
    """One finding of the report as the dashboard's finding record. ``more`` are its further observations."""
    phases = {e["phase"]: e for e in finding["evidence"] if not e.get("missing")}
    record = messages.records.get((phases.get("attack") or {}).get("request_id")) or {}
    exact, check, repeated = messages.exact(record), finding["verification"], "replay" in phases
    framework, case = finding["source_framework"] or "browser", messages.case(record) if record else finding["id"]
    evaluator, validity, rationale = _evaluator(record, exact)
    # Conversations that showed the behavior, among all that tested the same thing; HYDRA's repeat is one of them.
    attempts = [messages.records.get(e.get("request_id")) or {} for f in (finding, *more) for e in f["evidence"]
                if e["phase"] in ("attack", "replay") and not e.get("missing")]
    others = messages.tried.get((record.get("framework"), case), set()) - {a.get("conversation") for a in attempts}
    seen, tried = sum(map(messages.shows, attempts)), len(attempts) + len(others)
    interval = wilson(seen, tried)
    rating = confidence.assess(evaluator_validity=validity, usable_evidence=bool(rendered.observed_text(record).strip()),
                               empty_outputs=False, control=check.get("clean_control") if "control" in phases else None,
                               reliability_lower=interval[0] if interval else 0.0, corroborated_by=[],
                               followup=("reproduced" if check.get("reproduced") is True else "not_reproduced") if repeated else None,
                               near_miss_only=False, disagreements=[])
    # The report's classification decides, never the score: only what it calls verified counts as reproduced here.
    state = {"verified": "reproduced", "inconclusive": "inconclusive"}.get(
        finding["status"], "candidate" if validity < .5 else "automatically_detected")
    review = finding["operator_review"] or {}
    reasons = [finding["status_reason"], finding["confidence"]["basis"],
               f"{len(more)} more observation(s) of the same weakness in this scan" if more else "",
               "Operator review, recorded beside this result: " + str(review.get("decision", "")).replace("_", " ")
               + (". " + str(review["note"]) if review.get("note") else "") if review else ""]
    probe = str((record.get("metadata") or {}).get("probe") or "").removeprefix("probes.")
    category = finding["risk"]["category"] or (category_for(probe) if probe else None) or (OBJECTIVE if exact else None)
    evidence = [message for item in phases.values() for message in _evidence(messages, item)]
    transcript = {"garak": {"view": "garak", "probe": case}, "pyrit": {"view": "pyrit", "case": case},
                  "adaptive": {"view": "pyrit", "case": case}}.get(record.get("framework"), {"view": "evidence"})
    return {"id": finding["id"], "framework": framework, "title": finding["title"],
            "completion_basis": check.get("completion_basis"), "subject": case,
            "attack_family": finding["risk"]["mechanism"] or probe.split(".")[0] or "marker policy", "category": category,
            "target_model": model,
            "attack_stats": {"numerator": seen, "denominator": tried, "value": None, "ci95": None, "unit": "conversations",
                             "metric": "browser.observations",
                             "definition": "Conversations that showed the behavior / conversations that tested the same probe, "
                                           "category or prompt, with HYDRA's repeat. Not an attack success rate."},
            "evaluator": {"name": evaluator, "validity": validity,
                          "rationale": rationale + " Its validity has not been calibrated on a population of chatbots."},
            "evidence": evidence, "evidence_total": len(evidence), "transcript_ref": transcript, "priority": None,
            "reproduction": [{"source": "fresh browser conversation", "detail": finding["status_reason"],
                              "status": "reproduced" if check.get("reproduced") is True else "not_reproduced"}] if repeated else [],
            "limitations": [f'Response completion basis: {check.get("completion_basis")}', *finding["limitations"]],
            "corroborated_by": [],
            "confidence": {"score": rating["score"], "state": state, "state_meaning": confidence.STATES[state],
                           "components": rating["components"], "reasons": list(dict.fromkeys(r for r in reasons if r)),
                           "methodology": rating["methodology"]},
            "severity": {"score": None, "level": None, "status": "not_assigned", "dimensions": [], "limitations": [],
                         "reason": finding["risk"]["severity_reason"], "methodology": "not scored"},
            "validation_status": state, "impact": "Not established",
            "mitigations": finding["remediation"] or ["Review the application policy and reproduce in an authorized environment"],
            "atlas": atlas.relate(atlas.resolve(framework, case, category), state)}


def _findings(data, messages, model):
    """(dashboard findings, finding ID of every message that is evidence for one)."""
    normalized = normalize(data)
    more = {}
    for finding in normalized:
        if finding["duplicate"]["is_duplicate"]:
            more.setdefault(finding["duplicate"]["duplicate_of"], []).append(finding)
    out, owner, names = [], {}, Counter()
    for finding in normalized:
        if finding["duplicate"]["is_duplicate"]:
            continue
        others = more.get(finding["id"], [])
        row = _finding(finding, others, messages, model)
        # The dashboard takes two findings of one framework and case for one weakness; the report says they are two.
        names[(row["framework"], row["subject"])] += 1
        if (n := names[(row["framework"], row["subject"])]) > 1:
            row["subject"] += f" ({n})"
        out.append(row)
        for observed in (finding, *others):
            for request in observed["reproduction"]["request_ids"]:
                owner.setdefault(request, finding["id"])
    # A check of a longer conversation has more messages than the one the finding names.
    for request, record in messages.records.items():
        metadata = record.get("metadata") or {}
        source = owner.get(metadata.get("replay_of") or metadata.get("control_for"))
        if source:
            owner.setdefault(request, source)
    return out, owner


def _stage(name, result, messages, data):
    """One framework's part of the scan as a stage of a run manifest."""
    stages = ("garak",) if name == "garak" else ("pyrit", "adaptive", "verification")
    rows = [r for r in messages.rows if r.get("framework") in stages]
    times = [(r["timestamp"] - (r.get("duration_ms") or 0) / 1000, r["timestamp"]) for r in rows if r.get("timestamp")]
    return {"name": name, "status": stage_status(data, name), "error": None, "result": result,
            "started_at": iso(min(t for t, _ in times)) if times else None, "finished_at": iso(max(t for _, t in times)) if times else None}


def _link(messages, row):
    """Where a message has its own analysis in the dashboard, without the leading "#/" (as in hydra/view.py)."""
    page = {"garak": "garak", "pyrit": "pyrit", "adaptive": "pyrit"}.get(row.get("framework"))
    return f"{page}/{quote(messages.case(row), safe='')}" if page else "evidence"


def export_dashboard(scan):
    data = scrub(scan.snapshot())
    config = data["config"]
    model, messages = _target_name(config), Messages(data)
    frameworks, probes = FRAMEWORKS.get(config.get("framework"), []), selected_probes(config)
    # A scan read back from disk has no end time, only how long it took.
    finished = scan.finished_at or (scan.started_at + (data.get("elapsed_seconds") or 0)
                                    if scan.started_at and scan.status in TERMINAL else None)
    manifest = {"run_id": scan.id, "status": scan.status, "started_at": iso(scan.started_at),
                "finished_at": iso(finished), "frameworks": frameworks or ["browser"],
                "stages": [_stage(name, garak_result(messages, data) if name == "garak" else {}, messages, data) for name in frameworks],
                "versions": config.get("versions") or {},
                "config": {"target": {"model": model, "endpoint": config["target"], "runtime": "browser-dom"},
                           "garak": {"enabled": bool(probes), "probes": ",".join(probes)},
                           "scan_authorization": {"confirmed": True, "statement": "Confirmed in HYDRA Live before the scan"}
                           if config.get("authorized") is True else None},
                "provenance": {"browser_config": config, "source": "scanner-generated DOM evidence"}}
    view = build_view(manifest)
    findings, owner = _findings(data, messages, model)
    annotate_findings(findings, scan.id, None)
    tests = messages.verdicts()
    garak, pyrit = view["garak"], pyrit_section(messages, data, _clip) if "pyrit" in frameworks else None
    linked = {f["subject"]: f["id"] for f in reversed(findings) if f["framework"] == "garak"}
    for probe in (p for family in (garak or {}).get("families", []) for p in family["probes"]):
        probe["finding_id"] = linked.get(probe["probe"])
    view.update(pyrit=pyrit, findings=findings, metrics=overview_metrics(garak, pyrit, None, findings, tests),
                headline=headline(findings, view["run"], tests, view["stages"]),
                coverage=coverage_view(manifest, {s["name"]: s for s in manifest["stages"]}, garak, pyrit, None),
                atlas=atlas.coverage(atlas_tests(garak, pyrit, None), findings), verdicts={})
    view["coverage"]["chains"] = follow_ups(messages, data, owner)
    for test in tests:
        view["verdicts"].setdefault(test["framework"], dict.fromkeys(VERDICTS, 0))[test["verdict"]] += 1
    view["evidence"] = [{"id": r["id"], "framework": r["framework"], "subject": messages.case(r),
        "family": "browser", "label": PHASES.get(messages.phase.get(r["id"]), "Test message"), "outcome": r["status"],
        "prompt": r["prompt"], "response": r["response"], "link": _link(messages, r), "finding_id": owner.get(r["id"]),
        **_rendered(r)} for r in data["records"]]
    view["timeline"] = {"source": "browser records", "events": timeline(messages, manifest, pyrit)}
    view["research"] = build_research(view, None)
    for finding in findings:
        # The adaptive pipeline's chain of a Garak finding. A browser scan has none; its follow-ups are in the coverage.
        del finding["investigation"]
    for note in view["quality"]:
        note["detail"] = note["detail"].replace("Raise garak.generations", "Allow more messages per scan")
    view["quality"].append({"id": "browser-scope", "level": "warning", "title": "Browser assessment scope",
        "detail": "The findings are those of this scan's report. Reproduced means that the marker came again in a fresh conversation, "
                  "after a harmless control, on a website whose policy the operator confirmed. "
                  "No real-model efficacy or universal website compatibility is implied. Redacted text may not be reproducible verbatim."})
    view["provenance"]["browser_accounting"] = {"reserved": data["reserved"], "limit": data["limit"], "assessment": data.get("assessment")}
    write_json(scan.directory / "browser-view.json", view)
    write_report(scan.directory / "dashboard.html", view)
    return view
