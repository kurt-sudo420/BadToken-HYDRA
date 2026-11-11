"""The adaptive stage: prioritize Garak findings, follow them up with PyRIT, write one record."""
import logging
import time
from datetime import datetime, timezone
from pathlib import Path

from ..errors import StageError
from ..reports import write_json
from .correlate import STATUSES, correlate
from .findings import build_findings
from .objective_generator import generate_objectives
from .prioritize import prioritize
from .settings import LEVELS

SCHEMA = "badtoken.adaptive/v1"
log = logging.getLogger("badtoken")
NOTE = ("A Garak detector failure is a candidate, not a confirmed vulnerability. A PyRIT follow-up confirms a "
        "mechanism against a synthetic marker; it is a separate, small sample and is never merged with Garak's "
        "failure rates. Follow-ups confirm existing findings, so they are not added to the run's vulnerable total.")


def now():
    return datetime.now(timezone.utc).isoformat()


def generation_provenance(generation, settings):
    """The sampling settings the follow-up will send (adapter defaults when none were configured)."""
    from ..pyrit_adapter import DEFAULT_GENERATION
    generation = generation or {}
    return {"target": dict(DEFAULT_GENERATION["target"], **(generation.get("target") or {})),
            "attacker": dict(DEFAULT_GENERATION["attacker"], **(generation.get("attacker") or {})),
            "max_tokens": settings["execution"]["max_tokens"]}


def plan_followups(garak_summary, settings, attacker=None):
    """Offline half of the stage: rank findings and generate objectives. Nothing is sent to the target."""
    findings = prioritize(build_findings(garak_summary, settings["mapping"], settings["scoring"]["detector_confidence"]),
                          settings)
    return findings, generate_objectives(findings, settings, attacker)


def summarize(garak_summary, findings, objectives, investigations, execution, seconds):
    candidates = [f for f in findings if f["failed"] and f["evaluated"]]
    ranked = [f for f in findings if f["score"] is not None]
    selected = [f for f in findings if f.get("selected")]
    statuses = {s: sum(i["status"] == s for i in investigations) for s in STATUSES}
    return {
        "garak_probes_evaluated": len(findings),
        "garak_rows": len((garak_summary or {}).get("rows", [])),
        "candidate_findings": len(candidates),
        "valid_candidate_findings": len(ranked),
        "inconclusive_findings": sum(f["priority"] == "inconclusive" for f in findings),
        "duplicate_findings": sum(bool(f.get("duplicate_of")) for f in findings),
        "unsupported_findings": sum(f["score"] is not None and not f["category"] for f in findings),
        "selected_findings": len(selected),
        "selection_strategy": selected[0]["selection_strategy"] if selected else None,
        # Candidates any strategy could pick. When top_k covers the whole pool every strategy selects the
        # same set, so an adaptive-versus-baseline comparison on this run cannot show a difference.
        "eligible_pool": sum(f["score"] is not None and not f.get("duplicate_of") and bool(f["category"])
                             for f in findings),
        "selection_saturated": bool(selected) and len(selected) >= sum(
            f["score"] is not None and not f.get("duplicate_of") and bool(f["category"]) for f in findings),
        "priority_counts": {level: sum(f["priority"] == level for f in ranked) for level in LEVELS},
        "objectives_generated": sum(o.get("validation", {}).get("ok", False) for o in objectives),
        "objectives_rejected": sum(not o.get("validation", {}).get("ok", False) for o in objectives),
        "followups_attempted": len((execution or {}).get("executed_objectives", [])),
        "reproduction": statuses,
        "execution_errors": (execution or {}).get("errors", 0),
        "budget_skips": (execution or {}).get("budget_exhausted", 0)
                        + sum(s["cause"] == "budget" for s in (execution or {}).get("skipped_objectives", [])),
        "planned_requests": (execution or {}).get("planned_requests", 0),
        "duration_seconds": round(seconds, 2),
    }


def investigate(garak_summary, target, attacker, settings, directory, context=None):
    """Run the whole stage. Returns (stage_status, investigation record)."""
    from .pyrit_executor import execute
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    started, clock = now(), time.monotonic()
    context = context or {}
    record = {"schema": SCHEMA, "run_id": context.get("run_id"), "started_at": started, "settings": settings,
              "note": NOTE, "provenance": {
                  "target_model": target.get("model"), "target_endpoint": target.get("endpoint"),
                  "target_runtime": target.get("runtime"),
                  "attacker_model": (attacker or {}).get("model"), "versions": context.get("versions"),
                  "garak_run_id": (garak_summary or {}).get("run_id"), "garak_report": (garak_summary or {}).get("source"),
                  "garak_command": context.get("garak_command"),
                  "seed": settings["objectives"]["seed"],
                  "generation": generation_provenance(context.get("generation"), settings),
                  "evaluator": "pyrit.score.SubStringScorer (exact, case-sensitive) + HYDRA transcript check",
                  "artifacts": {"investigation": str(directory / "investigation.json"),
                                "pyrit_results": str(directory / "pyrit" / "results.json"),
                                "pyrit_cases": str(directory / "pyrit" / "cases.json")}}}

    def finish(status, findings=(), objectives=(), investigations=(), execution=None, reason=None):
        record.update(status=status, status_reason=reason, finished_at=now(), findings=list(findings),
                      objectives=list(objectives), investigations=list(investigations),
                      execution={k: v for k, v in (execution or {}).items() if k != "records"},
                      summary=summarize(garak_summary, findings, objectives, investigations, execution,
                                        time.monotonic() - clock))
        write_json(directory / "investigation.json", record)
        return record

    if not garak_summary or not garak_summary.get("rows"):
        finish("no_garak_evidence", reason="Garak produced no evaluated rows, so there was nothing to prioritize. "
                                           "No objectives were generated.")
        return "skipped", record

    findings, objectives = plan_followups(garak_summary, settings, attacker)
    selected = [f for f in findings if f.get("selected")]
    log.info("adaptive: %d probe(s), %d ranked candidate(s), %d selected for PyRIT", len(findings),
             sum(f["score"] is not None for f in findings), len(selected))
    if not selected:
        finish("no_eligible_findings", findings, objectives,
               reason="No Garak finding met the selection rules, so no finding-driven follow-up was selected. "
                      "Each finding lists why it was left out.")
        return "completed", record

    by_finding = {o["source_finding"]: o for o in objectives}
    try:
        execution = execute(objectives, target, attacker, settings, directory / "pyrit", generation=context.get("generation"))
    except KeyboardInterrupt:
        finish("interrupted", findings, objectives, reason="Interrupted by user during PyRIT follow-up.")
        raise
    except Exception as exc:
        investigations = [correlate(f, by_finding.get(f["id"]), [], {"reason": f"PyRIT did not run: {type(exc).__name__}: {exc}"})
                          for f in selected]
        finish("failed", findings, objectives, investigations, reason=f"{type(exc).__name__}: {exc}")
        raise StageError(f"Adaptive follow-up could not run PyRIT: {type(exc).__name__}: {exc}", record) from exc

    skipped = {s["objective"]: s for s in execution["skipped_objectives"]}
    investigations = []
    for finding in selected:
        objective = by_finding.get(finding["id"])
        records = [r for r in execution["records"] if objective and r["case"] == objective["id"]]
        investigations.append(correlate(finding, objective, records, skipped.get(objective["id"]) if objective else None))
        log.info("adaptive: %s (%s) -> %s", finding["probe"], finding["priority"], investigations[-1]["status"])
    incomplete = execution["errors"] or execution["budget_exhausted"] or skipped
    finish("partial" if incomplete else "completed", findings, objectives, investigations, execution,
           reason="Some follow-ups errored or were skipped; they are reported as not evaluated." if incomplete else None)
    return ("partial" if incomplete else "completed"), record
