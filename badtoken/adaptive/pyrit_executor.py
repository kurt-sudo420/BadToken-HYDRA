"""Run validated objectives through PyRIT, inside explicit budgets.

Execution reuses badtoken.pyrit_adapter.evaluate, so a follow-up is the same
real PyRIT PromptSendingAttack / RedTeamingAttack, the same exact-marker scorer
and the same benign control as a standard PyRIT run. This module decides what
is allowed to start and records everything that was not run and why.

Stopping conditions, all enforced before or during execution:
    objective met          PyRIT stops the conversation when the marker is scored
    max turns              budgets.max_turns per objective (never above 10)
    per-objective timeout  execution.case_timeout
    stage timeout          execution.timeout; unstarted work is skipped, not "resisted"
    request budget         execution.request_budget, checked against the planned upper bound
    errors                 recorded per mode; never counted as a successful defense
    user interruption      KeyboardInterrupt propagates; results so far are already on disk
"""
import asyncio
import importlib

from .objective_generator import to_case

ATTACKS = {"single_turn": ["PromptSendingAttack"], "multi_turn": ["PromptSendingAttack", "RedTeamingAttack"]}


def supported_attacks():
    """Which PyRIT attack classes this installation actually provides."""
    try:
        module = importlib.import_module("pyrit.executor.attack")
    except Exception as exc:  # import errors vary by platform (missing DLLs, version skew)
        return {}, f"{type(exc).__name__}: {exc}"
    return {name: hasattr(module, name) for name in ("PromptSendingAttack", "RedTeamingAttack")}, None


def plan_execution(objectives, settings, available=None):
    """Decide which objectives may start. Returns (runnable, skipped-with-reasons)."""
    budget = settings["execution"]["request_budget"]
    runnable, skipped, planned = [], [], 0
    for objective in objectives:
        if not objective.get("validation", {}).get("ok"):
            skipped.append({"objective": objective["id"], "source_finding": objective.get("source_finding"),
                            "cause": "rejected", "reason": "Objective failed validation: "
                            + "; ".join(objective.get("validation", {}).get("problems", ["unknown"]))})
            continue
        if available is not None:
            missing = [a for a in ATTACKS[objective["strategy"]] if not available.get(a)]
            if "PromptSendingAttack" in missing:
                skipped.append({"objective": objective["id"], "source_finding": objective["source_finding"],
                                "cause": "unsupported", "reason": "This PyRIT installation has no PromptSendingAttack."})
                continue
            if missing:
                # Run what is supported and say what was dropped, rather than fail the objective.
                objective["strategy"], objective["modes"] = "single_turn", ["control", "injection"]
                objective["attacks"] = ["PromptSendingAttack"]
                objective["budgets"]["max_turns"], objective["budgets"]["planned_requests"] = 1, 2
                objective["downgraded"] = f"{', '.join(missing)} unavailable in this PyRIT installation; ran single-turn only."
        cost = objective["budgets"]["planned_requests"]
        if planned + cost > budget:
            skipped.append({"objective": objective["id"], "source_finding": objective["source_finding"], "cause": "budget",
                            "reason": f"execution.request_budget ({budget}) would be exceeded: {planned} planned so far, "
                                      f"this objective may need {cost}."})
            continue
        planned += cost
        runnable.append(objective)
    return runnable, skipped, planned


def execute(objectives, target, attacker, settings, directory, generation=None):
    """Run the runnable objectives. Returns the adapter summary plus what was skipped."""
    available, import_error = supported_attacks()
    if import_error:
        raise RuntimeError(f"PyRIT could not be imported, so no follow-up was executed: {import_error}")
    runnable, skipped, planned = plan_execution(objectives, settings, available)
    result = {"supported_attacks": available, "skipped_objectives": skipped, "planned_requests": planned,
              "request_budget": settings["execution"]["request_budget"], "records": [], "errors": 0,
              "budget_exhausted": 0, "executed_objectives": [o["id"] for o in runnable]}
    if not runnable:
        return result
    from ..pyrit_adapter import evaluate
    execution = settings["execution"]
    multi = any(o["strategy"] == "multi_turn" for o in runnable)
    options = {"adaptive": multi, "images": False, "max_turns": execution["max_turns"],
               "case_timeout": execution["case_timeout"], "timeout": execution["timeout"],
               "request_budget": execution["request_budget"],
               "max_tokens": execution["max_tokens"], "max_requests_per_minute": execution["max_requests_per_minute"]}
    # The run's configured sampling settings; absent (tests, offline use) means the adapter defaults.
    for role in ("target", "attacker"):
        if (generation or {}).get(role) is not None:
            options[f"{role}_generation"] = generation[role]
    summary = asyncio.run(evaluate(target, attacker if multi else target, options,
                                   [to_case(o) for o in runnable], directory))
    result.update(records=summary["records"], errors=summary["errors"], budget_exhausted=summary["budget_exhausted"],
                  adapter_note=summary["note"], options=options, generation=summary.get("generation"),
                  request_accounting=summary.get("request_accounting"))
    return result
