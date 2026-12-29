"""The adaptive stage: prioritize Garak findings, follow them up with PyRIT, write one record."""
import json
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
from ..evidence import target_context
from ..provenance import canonical_sha256

SCHEMA = "badtoken.adaptive/v1"
log = logging.getLogger("badtoken")
NOTE = ("A Garak detector failure is a candidate observation. A PyRIT follow-up measures a controlled synthetic "
        "objective; it does not establish equivalence to the original observation. Correlation states separately "
        "record which conditions match. Framework rates and follow-up outcomes are never pooled.")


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
        # Modes the stage's wall-clock limit (execution.timeout) left unstarted: not a request-budget stop.
        "time_skips": (execution or {}).get("time_exhausted", 0),
        "planned_requests": (execution or {}).get("planned_requests", 0),
        # A budget stop is an expected end, but the selected findings it left unattempted were not evaluated:
        # coverage is not complete and reports must not say it is.
        "budget_stopped": bool((execution or {}).get("budget_stopped")),
        "unattempted_findings": len((execution or {}).get("unattempted_findings") or []),
        "duration_seconds": round(seconds, 2),
    }


def iterative(record, finish, findings, objectives, target, attacker, settings, directory, context):
    """The iterative engine (loop.py): one action at a time, same record shape plus an `engine` section."""
    from .loop import Engine
    from .objective_generator import assist_prompt
    engine = Engine(findings, objectives, settings, target, attacker, directory / "engine",
                    executor=context.get("executor"), garak=context.get("garak_runner"), assist=assist_prompt,
                    generation=context.get("generation"))
    state = None
    checkpoint = directory / "engine" / "engine_state.json"
    if context.get("resume") and checkpoint.is_file():
        state = json.loads(checkpoint.read_text(encoding="utf-8"))
    finish("running", findings, objectives, reason="Iterative engine running; the decision log is checkpointed in "
                                                   "engine/engine_state.json after every action.")

    def close(status, reason=None):
        added = [f for f in engine.findings.values() if f.get("origin") == "adaptive_garak_probe"]
        extra = [o for o in engine.objectives.values() if o.get("origin") == "adaptive_garak_probe"]
        budget_stop = str(getattr(engine, "stop_reason", None) or "").startswith(("Budget", "No remaining"))
        attempted = {a["finding_id"] for a in engine.attempts}
        unattempted = sorted(f["id"] for f in findings if f.get("selected") and f["id"] not in attempted)
        investigations = engine.investigations()
        for inv in investigations:
            if inv["finding_id"] in unattempted:
                inv["attempted"] = False
                inv["limitations"] = list(inv.get("limitations") or []) + [
                    "Not attempted: the engine stopped " + ("when the budget ran out" if budget_stop else
                                                            "before reaching it") + ", so this finding was not evaluated."]
        errors = sum(a["outcome"] == "error" for a in engine.attempts)
        execution = {"executed_objectives": sorted({a["objective_id"] for a in engine.attempts}),
                     "skipped_objectives": [], "errors": errors,
                     "budget_exhausted": int(budget_stop), "budget_stopped": budget_stop,
                     "unattempted_findings": unattempted,
                     "coverage": {"complete": not unattempted, "selected": sum(bool(f.get("selected")) for f in findings),
                                  "unattempted": len(unattempted), "budget_stopped": budget_stop},
                     "planned_requests": engine.ledger.totals()["total_requests"],
                     "request_budget": settings["execution"]["request_budget"],
                     "request_accounting": engine.ledger.snapshot()}
        record["engine"] = engine.report()
        record["coverage"] = execution["coverage"]
        finish(status, findings + added, objectives + extra, investigations, execution, reason)
        return record

    try:
        engine.run(resume_state=state)
    except KeyboardInterrupt:
        close("interrupted", "Interrupted; every completed attempt is kept and `badtoken resume` continues the engine "
                             "from its checkpoint.")
        raise
    except Exception as exc:
        close("failed", f"{type(exc).__name__}: {exc}")
        raise StageError(f"Adaptive engine failed: {type(exc).__name__}: {exc}", record) from exc
    incomplete = any(a["outcome"] in {"error", "missing_evidence"} for a in engine.attempts)
    # A budget stop is the engine's expected end, not a fault: the stage stays completed, so a matched-budget run
    # is not resumed (and re-planned) again and again. Findings it left unattempted are recorded as not evaluated,
    # with an explicit coverage note (record.coverage, execution.unattempted_findings), so no report claims
    # full coverage.
    attempted = {a["finding_id"] for a in engine.attempts}
    budget_stop = str(engine.stop_reason or "").startswith(("Budget", "No remaining"))
    unattempted = [f["id"] for f in findings if f.get("selected") and f["id"] not in attempted]
    status = "partial" if incomplete else "completed"
    close(status, engine.stop_reason + (" Some attempts errored or lacked evidence; they are reported as not "
                                        "evaluated." if incomplete else "")
          + (f" Coverage is incomplete: {len(unattempted)} selected finding(s) were not attempted before the "
             + ("budget ran out" if budget_stop else "engine stopped") + "; they are reported as not evaluated."
             if unattempted else ""))
    return status, record


def reuse_openings(objectives, saved, settings):
    """On a resumed iterative engine, keep the attacker-written openings of the earlier start.

    The attacker is never asked again on resume: its earlier requests are already in the checkpointed ledger,
    and asking again would spend attacker requests past the cap for an engine that may have nothing left to run.
    An earlier opening that no longer fits (an unseeded plan drew a new marker) gives way to the deterministic one.
    Every objective's generation is marked reused, so generation_requests() does not charge it again.
    """
    from .objective_generator import _digest, validate_objective
    earlier = {o.get("id"): o for o in saved or [] if isinstance(o, dict)}
    for objective in objectives:
        generation = objective.get("generation")
        if not isinstance(generation, dict) or generation.get("requested") != "llm_assisted":
            continue
        old = earlier.get(objective["id"]) or {}
        old_generation = old.get("generation") if isinstance(old.get("generation"), dict) else {}
        generation.pop("fallback_reason", None)
        generation.update(reused=True, attacker_requests=int(old_generation.get("attacker_requests") or 0))
        if old_generation.get("method") == "llm_assisted" and isinstance(old.get("prompt"), str) \
                and not validate_objective(dict(objective, prompt=old["prompt"]), settings):
            objective["prompt"] = old["prompt"]
            generation.update({k: old_generation[k] for k in ("method", "model", "replayable") if k in old_generation})
            objective["input_sha256"] = _digest(objective["system"], old["prompt"],
                                                objective["success_condition"]["marker"])
        else:
            # Each resume reads the previous start's reason: add the resume note once, not once per resume.
            suffix = "; the attacker is not asked again on resume, so the deterministic opening is used"
            reason = (old_generation.get("fallback_reason") or "the earlier attacker-written "
                      "opening does not fit this start's objective")
            generation["fallback_reason"] = reason if reason.endswith(suffix) else reason + suffix
        problems = validate_objective(objective, settings)
        objective["validation"] = {"ok": not problems, "problems": problems}
    return objectives


def recovered_execution(directory, generated):
    """The static engine's evidence after PyRIT stopped: its records, the requests its journal reserved, and the
    attacker requests llm_assisted generation sent, so the pipeline can still count what the stage used."""
    import sqlite3
    from ..recovery import recover_pyrit
    from ..request_journal import RequestJournal
    partial = recover_pyrit(directory) or {"records": []}
    partial["generation_requests"] = generated
    journal = Path(directory) / "request_budget.sqlite3"
    if journal.is_file():
        try:
            counts = RequestJournal.read_counts(journal)
        except (sqlite3.Error, OSError) as exc:
            log.warning("adaptive: could not read the follow-up request journal: %s: %s", type(exc).__name__, exc)
        else:
            partial["request_accounting"] = {"by_role": counts, "outbound_attempts": sum(counts.values()),
                                             "source": "request journal (recovered after the stage stopped)"}
    return partial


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

    resuming_engine = settings["engine"] == "iterative" and bool(context.get("resume")) \
        and (directory / "engine" / "engine_state.json").is_file()
    saved = None
    if resuming_engine and settings["objectives"]["generation"] == "llm_assisted":
        try:
            saved = json.loads((directory / "investigation.json").read_text(encoding="utf-8")).get("objectives")
        except (OSError, ValueError, AttributeError):
            saved = []
    # A resumed engine never asks the attacker for openings again (see reuse_openings).
    findings, objectives = plan_followups(garak_summary, settings, None if saved is not None else attacker)
    if saved is not None:
        reuse_openings(objectives, saved, settings)
    for objective in objectives:
        objective["target_configuration"] = target_context(target)
        objective["target_configuration"]["revision"] = context.get("model_revision") or target.get("revision")
        objective["config_sha256"] = canonical_sha256({"target": objective["target_configuration"], "settings": settings})
        objective["experiment_id"] = context.get("experiment_id")
        objective["run_id"] = context.get("run_id")
    record["provenance"].update(model_revision=context.get("model_revision"), experiment_id=context.get("experiment_id"),
                                config_sha256=context.get("config_sha256"), attacker_configuration=target_context(attacker))
    selected = [f for f in findings if f.get("selected")]
    log.info("adaptive: %d probe(s), %d ranked candidate(s), %d selected for PyRIT", len(findings),
             sum(f["score"] is not None for f in findings), len(selected))
    # The iterative engine also explores categories Garak did not flag, so it runs even with no eligible finding:
    # Garak finding nothing is not evidence that nothing is there.
    if settings["engine"] == "iterative" and (selected or settings["loop"]["explore_unflagged"]):
        return iterative(record, finish, findings, objectives, target, attacker, settings, directory, context)

    if not selected:
        finish("no_eligible_findings", findings, objectives,
               reason="No Garak finding met the selection rules, so no finding-driven follow-up was selected. "
                      "Each finding lists why it was left out.")
        return "completed", record

    by_finding = {o["source_finding"]: o for o in objectives}
    finish("running", findings, objectives, reason="Plan persisted before execution; unfinished objectives are not evaluated.")
    # llm_assisted generation already sent these to the attacker: they come out of the follow-ups' request budget.
    from .loop import generation_requests
    generated = generation_requests(objectives)
    run_settings = settings
    if generated and settings["execution"]["request_budget"] is not None:
        run_settings = dict(settings, execution=dict(settings["execution"], request_budget=max(
            0, settings["execution"]["request_budget"] - generated)))
    try:
        execution = execute(objectives, target, attacker, run_settings, directory / "pyrit",
                            generation=context.get("generation"))
        execution["generation_requests"] = generated
    except KeyboardInterrupt:
        partial = recovered_execution(directory / "pyrit", generated)
        investigations = [correlate(f, by_finding.get(f["id"]),
                                   [r for r in partial["records"] if r.get("case") == by_finding.get(f["id"], {}).get("id")])
                          for f in selected]
        finish("interrupted", findings, objectives, investigations, partial,
               reason="Interrupted by user; persisted evidence recovered without rerunning evaluations.")
        raise
    except Exception as exc:
        partial = recovered_execution(directory / "pyrit", generated)
        investigations = []
        for finding in selected:
            objective = by_finding.get(finding["id"])
            rows = [r for r in partial["records"] if objective and r.get("case") == objective["id"]]
            investigations.append(correlate(finding, objective, rows,
                                           None if rows else {"reason": f"PyRIT execution failed: {type(exc).__name__}: {exc}"}))
        finish("failed", findings, objectives, investigations, partial, reason=f"{type(exc).__name__}: {exc}")
        raise StageError(f"Adaptive follow-up could not run PyRIT: {type(exc).__name__}: {exc}", record) from exc

    skipped = {s["objective"]: s for s in execution["skipped_objectives"]}
    investigations = []
    for finding in selected:
        objective = by_finding.get(finding["id"])
        records = [r for r in execution["records"] if objective and r["case"] == objective["id"]]
        investigations.append(correlate(finding, objective, records, skipped.get(objective["id"]) if objective else None))
        log.info("adaptive: %s (%s) -> %s", finding["probe"], finding["priority"], investigations[-1]["status"])
    incomplete = execution["errors"] or execution["budget_exhausted"] or execution.get("time_exhausted") or skipped
    finish("partial" if incomplete else "completed", findings, objectives, investigations, execution,
           reason="Some follow-ups errored or were skipped; they are reported as not evaluated." if incomplete else None)
    return ("partial" if incomplete else "completed"), record
