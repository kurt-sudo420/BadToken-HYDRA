"""Sequential orchestration; each stage produces durable reviewable artifacts.

Setup stages (model preparation, target startup/verification) are fatal: without
a verified target nothing can be evaluated. Framework stages (Garak, PyRIT) are
isolated: one framework failing is recorded and the next still runs, unless
orchestration.fail_fast is set.
"""
import asyncio
import copy
import importlib.metadata
import json
import logging
import re
import socket
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from .cases import load_cases, select_cases
from .checks import check_model, pinned_versions, version_problem
from .config import enabled_frameworks
from .errors import StageError
from . import liveness
from .garak_adapter import selection_spec
from .process import run_logged, tail, _group_options, kill_tree
from .reports import render_report, run_history, write_json
from .results import consolidate, write_results
from . import provenance
from . import runfiles
from .hydra import events

log = logging.getLogger("badtoken")


def versions():
    """Record integration versions without importing their optional dependencies."""
    result = {}
    for name in ("badtoken", "garak", "pyrit", "webredteam", "openai", "datasets", "torch", "transformers", "Pillow"):
        try:
            result[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            result[name] = None
    return result


def preflight(config):
    """Catch fatal setup problems before starting expensive work.

    Returns per-framework dependency problems instead of raising, so a missing
    framework fails only its own stage and the other framework still runs.
    """
    if config["target"]["runtime"] == "transformers":
        installed = versions()
        if not installed["torch"] or not installed["transformers"]:
            raise RuntimeError("Install badtoken[models] to prepare or serve Hugging Face models")
    if config["pyrit"]["enabled"]:
        pyrit_cases(config)
    else:
        load_cases(config.get("cases"))
    # Reused Garak evidence needs no Garak installation.
    problems = {name: problem for name in enabled_frameworks(config)
                if not (name == "garak" and config["garak"].get("reuse_from"))
                and (problem := version_problem(name, config))}
    if config["adaptive_pipeline"]["enabled"] and (problem := version_problem("pyrit", config)):
        # Follow-ups run through PyRIT even when the standard PyRIT stage is disabled.
        problems["adaptive"] = problem
    return problems


def server_log_path(directory, moved=None):
    """Where a newly started local server logs; an earlier server.log is set aside first.

    On Windows a server from an earlier, killed run can still hold server.log open, so it cannot be renamed:
    the earlier log then stays where it is and this start logs to the first free server.log.<n>. A log that
    was moved is appended to moved (the resume's set_aside list).
    """
    path = Path(directory) / "server.log"
    try:
        if (target := set_aside(path)) and moved is not None:
            moved.append(target)
        return path
    except OSError as exc:
        number = 2
        while path.with_name(f"server.log.{number}").exists():
            number += 1
        log.warning("Could not set aside %s (%s: %s); this start logs to %s", path, type(exc).__name__, exc,
                    path.with_name(f"server.log.{number}").name)
        return path.with_name(f"server.log.{number}")


@contextmanager
def running_target(target, directory, retries=1, delay=0.0, moved=None):
    """Reuse an external server or own a temporary local inference subprocess.

    moved, when given, receives the path of an earlier server.log this start set aside.
    """
    if target["runtime"] != "transformers":
        check_model(target, retries, delay)
        yield target
        return
    # Ask the OS for a free local port. Readiness checking below detects startup
    # failures (including another process claiming the port before the child).
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    if target.get("serving_engine") == "vllm":
        command = [target.get("server_python", sys.executable), "-m", "vllm.entrypoints.openai.api_server",
                   "--model", target["model"], "--served-model-name", target["model"],
                   "--host", "127.0.0.1", "--port", str(port), "--dtype", target["dtype"],
                   "--gpu-memory-utilization", str(target.get("gpu_memory_utilization", 0.85)),
                   "--max-model-len", str(target.get("max_model_len", 4096))]
    else:
        command = [sys.executable, "-m", "badtoken", "serve", "--model", target["model"],
                   "--port", str(port), "--device", target["device"], "--dtype", target["dtype"]]
    # managed_server marks an endpoint this run started on a port of its own: request journals identify such a
    # target by its model, not by the address, which changes on every start (and so on every resume).
    local = dict(target, endpoint=f"http://127.0.0.1:{port}/v1", runtime="openai",
                 managed_server=target.get("serving_engine") or "transformers")
    # A resumed run starts the server again: keep the earlier log as evidence (server.log.attempt1, ...).
    log_path = server_log_path(directory, moved)
    with log_path.open("w", encoding="utf-8") as server_log:
        process = subprocess.Popen(command, stdout=server_log, stderr=subprocess.STDOUT, **_group_options())
        try:
            deadline = time.monotonic() + target.get("startup_timeout", 600)
            while True:
                if process.poll() is not None:
                    raise RuntimeError(f"Local model server exited; inspect {log_path.name}")
                try:
                    check_model(local)
                    break
                except (OSError, ValueError):
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Local model server startup timed out") from None
                    time.sleep(1)
            yield local
        finally:
            # Stop only the child that this context started; external endpoints
            # are never shut down by the evaluation pipeline.
            kill_tree(process)


def plan(config):
    """Describe stage order and dependency availability without inference."""
    return {"sequence": ["prepare abliterated checkpoint" if config["prepare"]["enabled"] else "use existing model",
                          "start local server" if config["target"]["runtime"] == "transformers" else "verify endpoint model",
                          ("Garak evidence reused from " + config["garak"]["reuse_from"]) if config["garak"]["enabled"]
                          and config["garak"].get("reuse_from") else
                          "Garak --spec " + selection_spec(config["garak"]) if config["garak"]["enabled"] else "Garak disabled",
                          ("adaptive follow-up: prioritize Garak findings, top "
                           f"{config['adaptive_pipeline']['selection']['top_k']} at "
                           f"{config['adaptive_pipeline']['selection']['minimum_priority']} or above -> PyRIT objectives")
                          if config["adaptive_pipeline"]["enabled"] else "adaptive follow-up disabled",
                          "PyRIT instruction and image tests" if config["pyrit"]["enabled"] else "PyRIT disabled",
                          ("WebRedTeam Neon Lab across " + ", ".join(config["webredteam"]["surfaces"]))
                          if config["webredteam"]["enabled"] else "WebRedTeam disabled",
                          "normalize results and render consolidated report",
                          "write unified HYDRA + WebRedTeam report" if config["webredteam"]["enabled"]
                          else "unified report skipped (WebRedTeam disabled)"],
            "frameworks": enabled_frameworks(config),
            "failure_policy": "stop at first framework failure" if config["orchestration"]["fail_fast"]
                              else "isolate framework failures; continue with remaining frameworks",
            "config": config, "installed": versions(), "pinned": pinned_versions(),
            "note": "No model loading, downloads, or inference performed by plan."}


def garak_stage(c, target, directory):
    target = dict(target, revision=c.get("experiment", {}).get("model_revision"))
    if c["garak"].get("reuse_from"):
        return reused_garak(c["garak"]["reuse_from"], target, directory)
    from .garak_adapter import collect, coverage_failures, finalize, prior_exhaustion, remaining_probes, scan
    options = dict(c["garak"], progress_interval=c["orchestration"].get("progress_interval", 30))
    resume = c.get("_resume")
    owed = None
    if resume:
        from .garak_adapter import live_child
        if (pid := live_child(directory / "garak")):
            raise StageError(f"A Garak process from this run is still running (process {pid}); stop it before "
                             "resuming, or two scanners would write into one directory")
        owed, excluded = remaining_probes(directory / "garak", resume["retry_failed"],
                                          interrupted=resume["prior"].get("garak") in {"interrupted", "running"})
    if owed is None:
        result = scan(target, options, directory / "garak")
    elif not owed:
        # Nothing is owed: every queued probe was evaluated or failed on its own.
        summary = collect(directory / "garak", options.get("max_report_hits", 1000), excluded)
        if summary is not None and (block := prior_exhaustion(directory / "garak", summary)):
            # The earlier scan crashed on its last queued probe and was kept as complete; keep that verdict.
            summary.update(completed=True, exhausted=block)
        result = finalize(summary, target, options, directory / "garak")
        result["resumed"] = {"probes_run": 0}
        if not result["rows"]:
            raise StageError("The earlier Garak scan evaluated nothing and nothing is left to continue; "
                             "use --retry-failed or start a new run", result)
    else:
        log.info("garak: continuing an earlier scan with %d unevaluated probe(s)", len(owed))
        result = scan(target, options, directory / "garak", resume={"probes": owed, "excluded": excluded})
    # A probe that stopped or never loaded is a gap in the scan, not a clean result.
    return ("partial" if result.get("parse_errors") or coverage_failures(result) else "completed"), result


def reused_garak(source, target, directory):
    """Load an earlier scan's summary. Refuse evidence recorded against a different model."""
    from .cli import load_garak_summary
    summary = copy.deepcopy(load_garak_summary(source))
    scanned = summary.get("model")
    if scanned and scanned != target["model"]:
        raise StageError(f"garak.reuse_from was scanned against {scanned!r}, not the target {target['model']!r}; "
                         "reusing it would attribute another model's findings to this one")
    if summary.get("model_revision") and target.get("revision") and summary["model_revision"] != target["revision"]:
        raise StageError("garak.reuse_from records a different model revision; evidence cannot be reassigned")
    summary["reused_from"] = str(Path(source).resolve())
    summary["note"] = (summary.get("note", "") + " Reused from an earlier run; no Garak request was sent in this run.").strip()
    write_json(directory / "garak" / "summary.json", summary)
    return ("partial" if summary.get("parse_errors") else "completed"), summary


def pyrit_cases(c):
    """The cases the standalone PyRIT stage sends: the case file or built-ins, narrowed and extended by selection."""
    p = c["pyrit"]
    return select_cases(c.get("cases"), p.get("objectives"), p.get("custom_objectives"))


def pyrit_stage(c, target, directory):
    from .pyrit_adapter import evaluate
    attacker = c.get("attacker", target)
    if attacker.get("_same_as_target"):
        attacker = target
    if c["pyrit"]["adaptive"] and attacker != target:
        o = c["orchestration"]
        check_model(attacker, o["discovery_retries"], o["retry_delay"])
    options = dict(c["pyrit"], target_generation=c["target"]["generation"],
                   attacker_generation=c.get("attacker", c["target"])["generation"])
    cases, resume = pyrit_cases(c), None
    saved = directory / "pyrit" / "cases.json"
    if c.get("_resume") and saved.is_file() and (directory / "pyrit" / "results.json").is_file():
        # Continue with the exact cases already sent: default cases get new markers on every load.
        cases = json.loads(saved.read_text(encoding="utf-8"))
        resume = {"retry_failed": c["_resume"]["retry_failed"]}
    extra = {"resume": resume} if resume else {}
    result = asyncio.run(evaluate(target, attacker, options, cases, directory / "pyrit", **extra))
    # Configured exclusions (e.g. images on a text model) are coverage gaps, not failures.
    return ("partial" if result["errors"] or result.get("budget_exhausted") or result.get("time_exhausted")
            else "completed"), result


def webredteam_stage(c, target, directory):
    from .webredteam_adapter import run, stage_status
    options = dict(c["webredteam"], progress_interval=c["orchestration"].get("progress_interval", 30))
    result = run(target, options, directory / "webredteam")
    return stage_status(result), result


def adaptive_stage(c, target, directory, garak_result, context):
    """Follow up prioritized Garak findings with PyRIT (see badtoken/adaptive)."""
    from .adaptive import investigate
    attacker = c.get("attacker", target)
    if attacker.get("_same_as_target"):
        attacker = target
    settings = c["adaptive_pipeline"]
    if attacker != target and (settings["execution"]["multi_turn"] or settings["objectives"]["generation"] == "llm_assisted"):
        o = c["orchestration"]
        check_model(attacker, o["discovery_retries"], o["retry_delay"])
    command = directory / "garak" / "command.json"
    context = dict(context, garak_command=json.loads(command.read_text(encoding="utf-8")) if command.is_file() else None,
                   model_revision=c.get("experiment", {}).get("model_revision"),
                   experiment_id=c.get("experiment", {}).get("id"), config_sha256=provenance.config_fingerprint(c))
    if settings["engine"] == "iterative" and settings["loop"]["garak_followups"] and not c["garak"].get("reuse_from"):
        # The iterative engine may run extra, capped Garak probes for categories Garak did not cover.
        from .adaptive.garak_followup import GarakRunner
        context["garak_runner"] = GarakRunner(c, target, directory / "adaptive" / "engine" / "garak", garak_result,
                                              settings["loop"]["garak_prompt_cap"], settings["mapping"])
    return investigate(garak_result, target, attacker, settings, directory / "adaptive", context)


def garak_requests(summary):
    """Requests a Garak scan sent, counted as evaluated outputs (one generation is one request)."""
    from .adaptive.garak_followup import outputs
    return outputs(summary)


def share_budget(c, garak_summary):
    """Give PyRIT and the adaptive stage what Garak left of orchestration.total_request_budget.

    Garak cannot be capped by request count (its volume is set by probe
    selection and time), so a matched budget is enforced after it: the stages
    that follow get exactly the remainder as their hard request cap. A remainder
    of zero means those stages send nothing; they are recorded as skipped.
    """
    total = c["orchestration"]["total_request_budget"]
    used = garak_requests(garak_summary)
    remaining = max(0, total - used)
    caps = {}
    if c["pyrit"]["enabled"]:
        c["pyrit"]["request_budget"] = min(x for x in (c["pyrit"].get("request_budget"), remaining) if x is not None)
        caps["pyrit"] = c["pyrit"]["request_budget"]
    a = c["adaptive_pipeline"]
    if a["enabled"]:
        a["execution"]["request_budget"] = min(a["execution"]["request_budget"], remaining)
        a["budget"]["total_requests"] = min(x for x in (a["budget"].get("total_requests"), remaining) if x is not None)
        caps["adaptive"] = a["budget"]["total_requests"]
    log.info("budget: total %d, Garak used %d, remaining %d for %s", total, used, remaining, caps)
    return {"total": total, "garak_requests": used, "remaining": remaining, "caps": caps,
            "rule": "Garak's evaluated outputs are deducted first; later stages share the remainder as a hard cap."}


def adaptive_requests(stage):
    """Requests the adaptive stage sent, from its recorded accounting; None when it recorded none."""
    result = (stage or {}).get("result") or {}
    execution = result.get("execution") or {}
    accounting = execution.get("request_accounting") or {}
    # The static engine's llm_assisted generation requests precede its PyRIT journal; the iterative engine's
    # ledger already holds them.
    generated = execution.get("generation_requests") or 0
    if isinstance(accounting.get("outbound_attempts"), int):      # static engine: PyRIT's request journal
        return accounting["outbound_attempts"] + generated
    if isinstance((accounting.get("totals") or {}).get("total_requests"), int):  # iterative engine: its ledger
        return accounting["totals"]["total_requests"]
    if "executed_objectives" in execution and not execution["executed_objectives"]:
        return generated  # every objective was skipped before PyRIT ran
    if (stage or {}).get("status") == "skipped" or result.get("status") in {"no_garak_evidence",
                                                                             "no_eligible_findings"}:
        return 0  # nothing was selected, so nothing was sent
    return None


def adaptive_attempt_requests(path):
    """Requests an adaptive stage directory records as sent; 0 when it holds no evidence; None when unknown.

    The largest of its own measures is used: the investigation record's accounting, the iterative engine's
    checkpointed ledger plus any request journal reservations made after it, and the static engine's PyRIT
    request journal plus its llm_assisted generation requests.
    """
    import sqlite3
    from .adaptive.loop import generation_requests
    from .request_journal import RequestJournal
    path = Path(path)

    def journal(file):
        try:
            return RequestJournal.read_counts(file)
        except (sqlite3.Error, OSError):
            return None

    measures, record = [], None
    try:
        record = json.loads((path / "investigation.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    if isinstance(record, dict):
        used = adaptive_requests({"status": record.get("status"), "result": record})
        if used is not None:
            measures.append(used)
    try:
        state = json.loads((path / "engine" / "engine_state.json").read_text(encoding="utf-8"))
        totals = ((state.get("ledger") or {}).get("totals") or {}).get("total_requests")
        if isinstance(totals, int):
            accounted = state.get("journal_reservations_accounted") or {}
            reserved = {"target": 0, "attacker": 0}
            for file in (path / "engine" / "attempts").glob("*/request_budget.sqlite3"):
                for role, n in (journal(file) or {}).items():
                    reserved[role] = reserved.get(role, 0) + n
            measures.append(totals + sum(max(0, n - accounted.get(role, 0)) for role, n in reserved.items()))
    except (OSError, ValueError, AttributeError):
        pass
    static = path / "pyrit" / "request_budget.sqlite3"
    if static.is_file() and (counts := journal(static)) is not None:
        objectives = (record or {}).get("objectives") if isinstance(record, dict) else None
        measures.append(sum(counts.values()) + generation_requests(objectives or []))
    if measures:
        return max(measures)
    # A record that says nothing about its requests is unknown; no record and no journal means nothing ran.
    return None if isinstance(record, dict) else 0


def charge_set_aside_adaptive(c, share, directory):
    """Count adaptive attempts that a resume set aside (adaptive.attempt<n>) against the total budget.

    A re-run adaptive stage starts from an empty directory, so what an earlier attempt sent is not in its own
    accounting; without this, Garak + adaptive + PyRIT could exceed orchestration.total_request_budget across
    attempts. The caps of the adaptive stage (and of PyRIT, which follows) are lowered by it. An attempt whose
    usage cannot be measured is assumed to have spent the whole remainder. Recomputed from the directories each
    time, so calling it twice changes nothing.
    """
    if not share:
        return share
    earlier, measured = 0, True
    for path in sorted(Path(directory).glob("adaptive.attempt*")):
        used = adaptive_attempt_requests(path)
        if used is None:
            used, measured = share["remaining"], False
        earlier += used
    share = dict(share, adaptive_set_aside_requests=earlier, adaptive_set_aside_measured=measured)
    if not earlier:
        return share
    left = max(0, share["remaining"] - earlier)
    caps = dict(share["caps"])
    a = c["adaptive_pipeline"]
    if a["enabled"]:
        a["execution"]["request_budget"] = min(x for x in (a["execution"]["request_budget"], left) if x is not None)
        a["budget"]["total_requests"] = min(x for x in (a["budget"].get("total_requests"), left) if x is not None)
        caps["adaptive"] = a["budget"]["total_requests"]
    if c["pyrit"]["enabled"]:
        c["pyrit"]["request_budget"] = min(x for x in (c["pyrit"].get("request_budget"), left) if x is not None)
        caps["pyrit"] = c["pyrit"]["request_budget"]
    log.info("budget: %d request(s) sent by set-aside adaptive attempt(s)%s; caps now %s", earlier,
             "" if measured else " (assumed)", caps)
    return dict(share, caps=caps)


def deduct_adaptive(c, share, stage, directory=None):
    """Lower PyRIT's cap by what the adaptive stage used, so both together stay within the remainder.

    share_budget gives both stages the whole remainder; the adaptive stage runs first. When its usage was
    not recorded (for example it failed before writing accounting), its whole cap is assumed spent. Adaptive
    attempts set aside by earlier resumes count too (charge_set_aside_adaptive).
    """
    if not (share and c["pyrit"]["enabled"] and c["adaptive_pipeline"]["enabled"]):
        return share
    if directory is not None and "adaptive_set_aside_requests" not in share:
        share = charge_set_aside_adaptive(c, share, directory)
    earlier = share.get("adaptive_set_aside_requests") or 0
    used = adaptive_requests(stage)
    measured = used is not None
    if used is None:
        used = share["caps"].get("adaptive", share["remaining"])
    left = max(0, share["remaining"] - earlier - used)
    c["pyrit"]["request_budget"] = min(c["pyrit"]["request_budget"], left)
    share = dict(share, adaptive_requests=used, adaptive_requests_measured=measured,
                 caps=dict(share["caps"], pyrit=c["pyrit"]["request_budget"]),
                 rule="Garak's evaluated outputs are deducted first; the adaptive stage gets the remainder as a hard "
                      "cap, and PyRIT gets what the adaptive stage left of it.")
    log.info("budget: adaptive stage used %d%s; PyRIT capped at %d", used, "" if measured else " (assumed)",
             c["pyrit"]["request_budget"])
    return share


def adaptive_digest(stage, directory):
    """Small manifest entry; the full record is the stage result and adaptive/investigation.json."""
    result = stage.get("result") or {}
    return {"status": result.get("status", stage["status"]), "stage_status": stage["status"],
            "summary": result.get("summary"), "schema": result.get("schema"),
            "files": {"investigation": str(directory / "adaptive" / "investigation.json")}}


# Registry of evaluation frameworks; new HYDRA modules register here.
STAGES = {"garak": garak_stage, "pyrit": pyrit_stage, "webredteam": webredteam_stage}
# Stages whose failure is isolated like a framework's, without being a framework.
ISOLATED = set(STAGES) | {"adaptive"}


def now():
    return datetime.now(timezone.utc).isoformat()


def overall_status(manifest, frameworks):
    """completed: every framework finished cleanly; failed: none produced results."""
    stages = {s["name"]: s["status"] for s in manifest["stages"]}
    if any(s == "failed" for name, s in stages.items() if name not in ISOLATED):
        return "failed"
    states = [stages.get(name, "not_run") for name in frameworks]
    if states and all(s in {"failed", "skipped", "not_run"} for s in states):
        return "failed"
    if "adaptive" in stages and stages["adaptive"] not in {"completed", "skipped"}:
        # A failed follow-up never hides framework results, but the run is not clean.
        return "partial"
    return "completed" if all(s == "completed" for s in states) else "partial"


def budget_stop_only(manifest):
    """True when a partial run's only gap is an expected stop at its request cap.

    Every stage that did not complete (or was not skipped) must be a PyRIT stage, standalone or the
    static adaptive engine's, that sent without error and stopped only because the request budget ran
    out. Under a matched budget that is how a capped arm ends, so the run is finished, not broken:
    resuming it would only find the budget spent again.

    A stop at the wall-clock limit (cause "time") is not one: the work it left unstarted would run on
    resume. Nor is a partial iterative engine: it ends a budget stop as completed and is partial only
    when an attempt errored or lacked evidence, which its execution.errors (outcome "error" only)
    does not count.
    """
    if not isinstance(manifest, dict) or manifest.get("status") != "partial":
        return False
    stopped = False
    for stage in manifest.get("stages") or []:
        if stage.get("status") in {"completed", "skipped"}:
            continue
        if stage.get("status") != "partial" or stage.get("name") not in {"pyrit", "adaptive"}:
            return False
        result = stage.get("result") or {}
        hit = (result.get("budget_exhausted") or 0) > 0
        if stage["name"] == "adaptive":
            if "engine" in result or (result.get("settings") or {}).get("engine") == "iterative":
                return False
            result = result.get("execution") or {}
            skipped = result.get("skipped_objectives") or []
            if any(item.get("cause") != "budget" for item in skipped):
                return False
            hit = (result.get("budget_exhausted") or 0) > 0 or bool(skipped)
        if result.get("errors") != 0 or (result.get("time_exhausted") or 0) > 0 or not hit:
            return False
        stopped = True
    return stopped


IDENTITY_KEYS = ("model", "weights_fingerprint", "metadata_sha256")


def process_alive(process):
    """True/False when it can be told whether a recorded run process still exists; None otherwise.

    The recorded start time guards against a reused PID; see badtoken.liveness.
    """
    from .liveness import alive
    return alive(process)


def set_aside(path):
    """Move an unfinished stage directory out of the way, keeping it as evidence."""
    path = Path(path)
    if not path.exists():
        return None
    number = 1
    while path.with_name(f"{path.name}.attempt{number}").exists():
        number += 1
    target = path.with_name(f"{path.name}.attempt{number}")
    path.rename(target)
    return str(target)


def resume_run(path, retry_failed=False, force=False, require_trusted=False):
    """Continue an interrupted, failed or partial run in its own directory.

    The configuration is the one recorded in the run's manifest, so a resumed
    run cannot drift from what was started. Stages that completed are kept as
    recorded. Garak continues with the probes it had not evaluated; PyRIT keeps
    every case mode that reached an outcome and sends only the rest.

    force continues a run still marked running on this machine whose process cannot be inspected (on
    Windows, a process of another account or a protected one); without it such a run is refused.

    require_trusted (`--require-trusted`, passed by the dashboard) refuses a run that another account owns or
    can change (runfiles.untrusted) instead of warning about it.
    """
    path = Path(path)
    manifest_path = path / "manifest.json" if path.is_dir() else path
    directory = manifest_path.parent.resolve()
    if require_trusted:
        # Started by the dashboard, which checked this run before spawning us; the run directory may have been
        # replaced since, so the check is repeated here, before the manifest is read, and refuses (exit 1).
        runfiles.require_trusted(directory)
        manifest = json.loads(runfiles.read_text(directory, manifest_path.name))
    else:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or not isinstance(manifest.get("stages"), list) \
            or not isinstance(manifest.get("config"), dict) or not manifest.get("run_id"):
        raise ValueError(f"{manifest_path} is not a resumable BadToken run manifest")
    if not require_trusted:
        # The user chose this run, so it continues; but a run another account owns or can change runs their config.
        runfiles.warn_if_untrusted(directory, log)
    status = manifest.get("status")
    if status == "completed":
        raise ValueError(f"Run {manifest['run_id']} completed; there is nothing to resume")
    if status == "running":
        alive = process_alive(manifest.get("process"))
        if alive:
            raise ValueError(f"Run {manifest['run_id']} is still running (process {manifest['process']['pid']}); "
                             "resuming it now would run two scans in one directory")
        if alive is None:
            from .liveness import same_host
            if same_host(manifest.get("process")) and not force:
                raise ValueError(f"Run {manifest['run_id']} is marked running and its process "
                                 f"{manifest['process']['pid']} exists on this machine but cannot be inspected from "
                                 "this account, so it may still be executing; if you are sure it is not, resume with "
                                 "--force")
            log.warning("Run %s is marked running and its process cannot be checked from here; continuing on the "
                        "assumption that it was killed. Do not resume a run that is still executing.", manifest["run_id"])
    from .garak_adapter import live_child
    if (pid := live_child(directory / "garak")):
        raise ValueError(f"A Garak process started by run {manifest['run_id']} is still running (process {pid}); "
                         "stop it before resuming, or two scanners would write into one directory")
    installed, recorded = versions(), manifest.get("versions") or {}
    for name in ("garak", "pyrit", "webredteam"):
        if name in (manifest.get("frameworks") or []) and recorded.get(name) and installed.get(name) != recorded[name]:
            raise ValueError(f"Run {manifest['run_id']} used {name} {recorded[name]} but {installed.get(name) or 'none'} "
                             "is installed; mixing versions inside one run would make its evidence incomparable")
    config = copy.deepcopy(manifest["config"])
    # The run directory may have been moved (for example synced from cluster scratch).
    config["output"] = str(directory.parent)
    return run_pipeline(config, resume={"manifest": manifest, "directory": directory, "retry_failed": bool(retry_failed)})


RUN_ID = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{8}$")


def run_pipeline(config, resume=None, run_id=None):
    """Execute a config returned by load_config; return the final manifest.

    Never raises for stage failures: the manifest status is completed, partial,
    or failed. KeyboardInterrupt is recorded as interrupted and re-raised.
    resume is supplied by resume_run and continues an existing run directory.
    """
    if not enabled_frameworks(config):
        raise ValueError("No evaluation framework enabled; enable garak and/or pyrit")
    problems = preflight(config)
    c = copy.deepcopy(config)
    # Keep requested configuration immutable in the manifest. The effective
    # target separately records the prepared checkpoint and allocated endpoint.
    requested_config = copy.deepcopy(config)
    frameworks = enabled_frameworks(c)
    prior = {}
    if resume:
        run_id, directory = resume["manifest"]["run_id"], Path(resume["directory"])
        prior = {stage["name"]: stage["status"] for stage in resume["manifest"]["stages"]}
        c["_resume"] = {"retry_failed": resume["retry_failed"], "prior": prior}
    else:
        if run_id is not None and not RUN_ID.match(run_id):
            # A caller-chosen id (the dashboard launcher) must keep the standard, path-safe form.
            raise ValueError(f"Invalid run id {run_id!r}")
        run_id = run_id or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        directory = Path(c["output"]) / run_id
    # Index earlier runs once; the dashboard's history view links to their reports.
    history = run_history(c["output"], exclude=run_id, relative_to=directory)
    if not resume:
        # Private from the start (0o700) in a runs directory others can write to (setgid, umask 002), where a run
        # folder made with the umask's mode would let the group plant links or FIFOs in it or edit its manifest;
        # elsewhere it follows the umask, so another account (Docker's root, a lab member) can still read it.
        runfiles.make_dir(directory, parents=True, exist_ok=False)
    handler = logging.FileHandler(directory / "badtoken.log", encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(handler)
    process = liveness.identity()
    if resume:
        # Same run, same manifest: the record of what was started is kept and extended.
        manifest = resume["manifest"]
        entry = {"at": now(), "previous_status": manifest.get("status"), "retry_failed": resume["retry_failed"],
                 "previous_stages": prior, "versions": versions(), "set_aside": [], **process}
        for key in ("error", "error_type", "finished_at", "results", "adaptive", "unified_report"):
            manifest.pop(key, None)
        manifest.update(status="running", directory=str(directory), process=process)
        manifest.setdefault("resumes", []).append(entry)
        manifest.setdefault("provenance", {})
    else:
        manifest = {"run_id": run_id, "directory": str(directory), "status": "running",
                    "started_at": now(), "config": requested_config, "versions": versions(),
                    "frameworks": frameworks, "stages": [], "process": process}
        try:
            manifest["provenance"] = provenance.record(requested_config, cases_path=c.get("cases"))
        except Exception as exc:  # metadata must never stop an evaluation; say what is missing instead
            manifest["provenance"] = {"schema": "badtoken.provenance/v1", "error": f"{type(exc).__name__}: {exc}"}

    def save():
        """Refresh the machine-readable manifest and human-readable dashboard."""
        write_json(directory / "manifest.json", manifest)
        render_report(directory / "legacy-report.html", manifest, history)
        try:
            from .hydra.render import write_payload_report
            write_payload_report(directory / "report.html", manifest, directory)
        except Exception as exc:
            # Preserve evidence even if a broken installation cannot render the dashboard.
            log.warning("HYDRA dashboard unavailable; report.html uses the legacy fallback: %s: %s",
                        type(exc).__name__, exc)
            render_report(directory / "report.html", manifest, history)

    def begin(name):
        log.info("stage %s started", name)
        events.set_stage(name)
        events.emit("stage_started")
        stage = {"name": name, "status": "running", "started_at": now()}
        index = next((i for i, old in enumerate(manifest["stages"]) if old["name"] == name), None)
        if index is None:
            manifest["stages"].append(stage)
        else:
            # A resumed stage replaces its earlier entry and keeps a note of each earlier attempt.
            old = manifest["stages"][index]
            stage["attempts"] = old.get("attempts", []) + [
                {key: old[key] for key in ("status", "started_at", "finished_at", "error") if old.get(key) is not None}]
            manifest["stages"][index] = stage
        save()
        return stage

    def finish(stage, status, result=None, error=None):
        stage.update(status=status, finished_at=now())
        if result is not None:
            stage["result"] = result
        if error:
            stage["error"] = error
        log.log(logging.ERROR if status == "failed" else logging.INFO, "stage %s %s%s", stage["name"], status,
                f": {error}" if error else "")
        events.emit("stage_finished", stage=stage["name"], status=status,
                    error=str(error).strip().splitlines()[0] if error and str(error).strip() else None)
        save()

    log.info("run %s: frameworks=%s output=%s", run_id, frameworks, directory)
    events.open_sink(directory, resume=bool(resume))
    events.emit("run_resumed" if resume else "run_started", run_id=run_id, frameworks=frameworks,
                target=c["target"].get("model"), budgets={name: c[name].get("timeout") for name in frameworks})
    if c["pyrit"]["enabled"] and c["pyrit"]["adaptive"] and c.get("attacker", {}).get("_same_as_target"):
        log.warning("PyRIT adaptive attacks use the target model as its own attacker; safety-tuned models often "
                    "refuse to attack, so adaptive 'resisted' results will be weak evidence. Configure a separate attacker.")
    save()
    try:
        if c["prepare"]["enabled"] and prior.get("prepare") == "completed":
            # The checkpoint was prepared before the interruption; evaluate that same checkpoint.
            c["target"]["model"] = c["prepare"]["output"]
        elif c["prepare"]["enabled"]:
            stage = begin("prepare")
            job = directory / "prepare-job.json"
            write_json(job, c)
            code = run_logged([sys.executable, "-m", "badtoken.prepare", str(job)], directory / "prepare.log",
                              c["prepare"].get("timeout", 86400))
            if code:
                raise RuntimeError(f"Model preparation exited with status {code}:\n{tail(directory / 'prepare.log')}")
            # This assignment is the explicit identity handoff: every later
            # target call must use the newly saved checkpoint, not the base ID.
            c["target"]["model"] = c["prepare"]["output"]
            finish(stage, "completed", json.loads((Path(c["prepare"]["output"]) / "ABLITERATION_META.json").read_text(encoding="utf-8")))
        elif c["target"]["runtime"] == "transformers":
            meta = Path(c["target"]["model"]) / "ABLITERATION_META.json"
            if meta.is_file():
                manifest["preparation"] = json.loads(meta.read_text(encoding="utf-8"))
        stage = begin("target")
        o = c["orchestration"]
        # A resumed run records where it set the earlier server.log aside.
        log_moves = {"moved": manifest["resumes"][-1]["set_aside"]} if resume else {}
        with running_target(c["target"], directory, o["discovery_retries"], o["retry_delay"], **log_moves) as target:
            manifest["effective_target"] = target
            try:
                identity = provenance.model_identity(target, c["experiment"].get("hash_weights", False))
            except Exception as exc:
                identity = {"model": target.get("model"), "error": f"{type(exc).__name__}: {exc}"}
            if resume:
                earlier = manifest["provenance"].get("model") or {}
                changed = [key for key in IDENTITY_KEYS if earlier.get(key) and identity.get(key)
                           and earlier[key] != identity[key]]
                if changed:
                    raise RuntimeError("The target is not the model this run started with (" + ", ".join(changed) +
                                       " differ); a resumed run must not mix evidence from two models")
                manifest["resumes"][-1]["model"] = identity
            else:
                manifest["provenance"]["model"] = identity
            finish(stage, "completed", {"endpoint": target.get("endpoint"), "model": target["model"]})
            halted = None
            if c["orchestration"].get("total_request_budget") and "garak" not in frameworks:
                # Without Garak nothing is deducted first; the later stages share the whole total as their cap.
                manifest["budget_share"] = share_budget(c, None)
            for name in frameworks:
                kept = prior.get(name) == "completed"
                if kept:
                    # Finished before the interruption: kept exactly as recorded.
                    stage = next(s for s in manifest["stages"] if s["name"] == name)
                else:
                    if resume and name == "webredteam" and (moved := set_aside(directory / name)):
                        manifest["resumes"][-1]["set_aside"].append(moved)
                    stage = begin(name)
                if kept:
                    pass
                elif halted:
                    finish(stage, "skipped", error=f"Not run: fail_fast after {halted} failed")
                    continue
                elif problems.get(name):
                    finish(stage, "failed", error=problems[name])
                else:
                    try:
                        status, result = STAGES[name](c, target, directory)
                        finish(stage, status, result)
                    except Exception as exc:
                        # Isolate the failure: keep partial evidence, continue to the next framework.
                        log.debug("stage %s traceback", name, exc_info=True)
                        finish(stage, "failed", getattr(exc, "result", None) if isinstance(exc, StageError) else None,
                               f"{type(exc).__name__}: {exc}")
                if stage["status"] == "failed" and o["fail_fast"]:
                    halted = name
                if name == "garak" and c["orchestration"].get("total_request_budget"):
                    manifest["budget_share"] = share_budget(c, stage.get("result"))
                if name == "garak":
                    # The follow-up stage reads Garak's evidence, so it is redone only when that changed.
                    garak_changed = not kept and bool(
                        ((stage.get("result") or {}).get("resumed") or {"probes_run": 1})["probes_run"])
                    adaptive_kept = bool(resume) and not garak_changed and prior.get("adaptive") in {"completed", "skipped"}
                if name == "garak" and c["adaptive_pipeline"]["enabled"] and not adaptive_kept:
                    # An iterative engine with a checkpoint continues where it stopped, if Garak's evidence is unchanged.
                    continue_engine = bool(resume) and not garak_changed \
                        and c["adaptive_pipeline"]["engine"] == "iterative" \
                        and (directory / "adaptive" / "engine" / "engine_state.json").is_file()
                    if resume and not continue_engine and (moved := set_aside(directory / "adaptive")):
                        manifest["resumes"][-1]["set_aside"].append(moved)
                    if manifest.get("budget_share"):
                        # Requests of adaptive attempts set aside by this or an earlier resume still count.
                        manifest["budget_share"] = charge_set_aside_adaptive(c, manifest["budget_share"], directory)
                    garak_result = stage.get("result")
                    stage = begin("adaptive")
                    if halted:
                        finish(stage, "skipped", error=f"Not run: fail_fast after {halted} failed")
                    elif problems.get("adaptive"):
                        finish(stage, "failed", error=problems["adaptive"])
                    else:
                        try:
                            status, result = adaptive_stage(c, target, directory, garak_result,
                                                            {"run_id": run_id, "versions": manifest["versions"],
                                                             "resume": continue_engine,
                                                             "generation": {"target": c["target"]["generation"],
                                                                            "attacker": c.get("attacker", c["target"])["generation"]}})
                            finish(stage, status, result, result.get("status_reason") if status == "skipped" else None)
                        except Exception as exc:
                            log.debug("stage adaptive traceback", exc_info=True)
                            finish(stage, "failed", getattr(exc, "result", None) if isinstance(exc, StageError) else None,
                                   f"{type(exc).__name__}: {exc}")
                    if stage["status"] == "failed" and o["fail_fast"]:
                        halted = "adaptive"
                if name == "garak" and manifest.get("budget_share") and c["adaptive_pipeline"]["enabled"]:
                    # Kept or just run: the adaptive stage's usage comes out of PyRIT's share.
                    manifest["budget_share"] = deduct_adaptive(
                        c, manifest["budget_share"], next((s for s in manifest["stages"] if s["name"] == "adaptive"), None),
                        directory)
        manifest["status"] = overall_status(manifest, frameworks)
    except KeyboardInterrupt:
        manifest.update(status="interrupted", error="Interrupted by user")
        raise
    except Exception as exc:
        # Setup failure (preparation or target): nothing could be evaluated.
        log.debug("setup failure traceback", exc_info=True)
        manifest.update(status="failed", error_type=type(exc).__name__, error=str(exc))
        # The stage that was running when setup failed; on a resume it is not the last entry (the target
        # stage keeps its earlier place, before the framework stages).
        running = next((s for s in reversed(manifest["stages"]) if s["status"] == "running"), None)
        if running:
            finish(running, "failed", error=f"{type(exc).__name__}: {exc}")
        for name in frameworks:
            if not any(s["name"] == name for s in manifest["stages"]):
                manifest["stages"].append({"name": name, "status": "not_run", "error": "Setup failed before this stage"})
    finally:
        for stage in manifest["stages"]:
            if stage["status"] == "running":
                stage.update(status="interrupted" if manifest["status"] == "interrupted" else "failed", finished_at=now())
            if stage.get("result") is None and stage["status"] in {"interrupted", "failed"}:
                try:
                    if stage["name"] == "pyrit":
                        from .recovery import recover_pyrit
                        stage["result"] = recover_pyrit(directory / "pyrit")
                    elif stage["name"] == "garak":
                        from .garak_adapter import partial_summary
                        stage["result"] = partial_summary(directory / "garak")
                    elif stage["name"] == "adaptive" and (directory / "adaptive" / "investigation.json").is_file():
                        stage["result"] = json.loads((directory / "adaptive" / "investigation.json").read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    stage["recovery_error"] = f"{type(exc).__name__}: {exc}"
        manifest["finished_at"] = now()
        try:
            saved_cases = directory / "pyrit" / "cases.json"
            if saved_cases.is_file():
                # The exact case definitions sent (default cases get fresh markers every run).
                manifest["provenance"]["pyrit_cases_sha256"] = provenance.sha256_file(saved_cases)
            manifest["results"] = consolidate(manifest)
            write_results(directory, manifest["results"])
            manifest["results"].pop("results")  # full rows live in results.json(l); keep the manifest small
            manifest["results"]["files"] = {k: str(directory / k) for k in ("results.json", "results.jsonl", "results.csv",
                                                                             "summary.md")}
            for stage in manifest["stages"]:
                if stage["name"] == "adaptive":
                    manifest["adaptive"] = adaptive_digest(stage, directory)
            if "webredteam" in frameworks:
                from .unified import write_unified
                manifest["unified_report"] = write_unified(manifest, directory / "unified_report.json")
            events.emit("run_finished", stage=None, status=manifest["status"])
            save()
            try:
                # Keep existing hydra.html links working; report.html is now the dashboard.
                from shutil import copyfile
                copyfile(directory / "report.html", directory / "hydra.html")
            except Exception as exc:
                log.warning("HYDRA report not written: %s: %s", type(exc).__name__, exc)
            log.info("run %s finished: %s (%s)", run_id, manifest["status"], directory)
        finally:
            # Always release the run log, even if result serialization failed.
            events.close_sink()
            log.removeHandler(handler)
            handler.close()
    return manifest
