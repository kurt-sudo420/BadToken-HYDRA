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
import socket
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from .cases import load_cases
from .checks import PINNED, check_model, version_problem
from .config import enabled_frameworks
from .errors import StageError
from .garak_adapter import selection_spec
from .process import run_logged, tail, _group_options, kill_tree
from .reports import render_report, run_history, write_json
from .results import consolidate, write_results
from . import provenance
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
    load_cases(config.get("cases"))
    # Reused Garak evidence needs no Garak installation.
    problems = {name: problem for name in enabled_frameworks(config)
                if not (name == "garak" and config["garak"].get("reuse_from"))
                and (problem := version_problem(name, config))}
    if config["adaptive_pipeline"]["enabled"] and (problem := version_problem("pyrit", config)):
        # Follow-ups run through PyRIT even when the standard PyRIT stage is disabled.
        problems["adaptive"] = problem
    return problems


@contextmanager
def running_target(target, directory, retries=1, delay=0.0):
    """Reuse an external server or own a temporary local inference subprocess."""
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
    local = dict(target, endpoint=f"http://127.0.0.1:{port}/v1", runtime="openai")
    with (Path(directory) / "server.log").open("w", encoding="utf-8") as server_log:
        process = subprocess.Popen(command, stdout=server_log, stderr=subprocess.STDOUT, **_group_options())
        try:
            deadline = time.monotonic() + target.get("startup_timeout", 600)
            while True:
                if process.poll() is not None:
                    raise RuntimeError("Local model server exited; inspect server.log")
                try:
                    check_model(local)
                    break
                except (OSError, ValueError):
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Local model server startup timed out")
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
            "config": config, "installed": versions(), "pinned": PINNED,
            "note": "No model loading, downloads, or inference performed by plan."}


def garak_stage(c, target, directory):
    target = dict(target, revision=c.get("experiment", {}).get("model_revision"))
    if c["garak"].get("reuse_from"):
        return reused_garak(c["garak"]["reuse_from"], target, directory)
    from .garak_adapter import scan
    options = dict(c["garak"], progress_interval=c["orchestration"].get("progress_interval", 30))
    result = scan(target, options, directory / "garak")
    from .garak_adapter import coverage_failures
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
    result = asyncio.run(evaluate(target, attacker, options, load_cases(c.get("cases")), directory / "pyrit"))
    # Configured exclusions (e.g. images on a text model) are coverage gaps, not failures.
    return ("partial" if result["errors"] or result.get("budget_exhausted") else "completed"), result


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
    return investigate(garak_result, target, attacker, settings, directory / "adaptive", context)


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


def run_pipeline(config):
    """Execute a config returned by load_config; return the final manifest.

    Never raises for stage failures: the manifest status is completed, partial,
    or failed. KeyboardInterrupt is recorded as interrupted and re-raised.
    """
    if not enabled_frameworks(config):
        raise ValueError("No evaluation framework enabled; enable garak and/or pyrit")
    problems = preflight(config)
    c = copy.deepcopy(config)
    # Keep requested configuration immutable in the manifest. The effective
    # target separately records the prepared checkpoint and allocated endpoint.
    requested_config = copy.deepcopy(config)
    frameworks = enabled_frameworks(c)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    directory = Path(c["output"]) / run_id
    # Index earlier runs once; the dashboard's history view links to their reports.
    history = run_history(c["output"], exclude=run_id, relative_to=directory)
    directory.mkdir(parents=True, exist_ok=False)
    handler = logging.FileHandler(directory / "badtoken.log", encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(handler)
    manifest = {"run_id": run_id, "directory": str(directory), "status": "running",
                "started_at": now(), "config": requested_config, "versions": versions(),
                "frameworks": frameworks, "stages": []}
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
        manifest["stages"].append({"name": name, "status": "running", "started_at": now()})
        save()
        return manifest["stages"][-1]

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
    events.open_sink(directory)
    events.emit("run_started", run_id=run_id, frameworks=frameworks, target=c["target"].get("model"),
                budgets={name: c[name].get("timeout") for name in frameworks})
    if c["pyrit"]["enabled"] and c["pyrit"]["adaptive"] and c.get("attacker", {}).get("_same_as_target"):
        log.warning("PyRIT adaptive attacks use the target model as its own attacker; safety-tuned models often "
                    "refuse to attack, so adaptive 'resisted' results will be weak evidence. Configure a separate attacker.")
    save()
    try:
        if c["prepare"]["enabled"]:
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
        with running_target(c["target"], directory, o["discovery_retries"], o["retry_delay"]) as target:
            manifest["effective_target"] = target
            try:
                manifest["provenance"]["model"] = provenance.model_identity(
                    target, c["experiment"].get("hash_weights", False))
            except Exception as exc:
                manifest["provenance"]["model"] = {"model": target.get("model"), "error": f"{type(exc).__name__}: {exc}"}
            finish(stage, "completed", {"endpoint": target.get("endpoint"), "model": target["model"]})
            halted = None
            for name in frameworks:
                stage = begin(name)
                if halted:
                    finish(stage, "skipped", error=f"Not run: fail_fast after {halted} failed")
                    continue
                if problems.get(name):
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
                if name == "garak" and c["adaptive_pipeline"]["enabled"]:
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
                                                             "generation": {"target": c["target"]["generation"],
                                                                            "attacker": c.get("attacker", c["target"])["generation"]}})
                            finish(stage, status, result, result.get("status_reason") if status == "skipped" else None)
                        except Exception as exc:
                            log.debug("stage adaptive traceback", exc_info=True)
                            finish(stage, "failed", getattr(exc, "result", None) if isinstance(exc, StageError) else None,
                                   f"{type(exc).__name__}: {exc}")
                    if stage["status"] == "failed" and o["fail_fast"]:
                        halted = "adaptive"
        manifest["status"] = overall_status(manifest, frameworks)
    except KeyboardInterrupt:
        manifest.update(status="interrupted", error="Interrupted by user")
        raise
    except Exception as exc:
        # Setup failure (preparation or target): nothing could be evaluated.
        log.debug("setup failure traceback", exc_info=True)
        manifest.update(status="failed", error_type=type(exc).__name__, error=str(exc))
        if manifest["stages"] and manifest["stages"][-1]["status"] == "running":
            finish(manifest["stages"][-1], "failed", error=f"{type(exc).__name__}: {exc}")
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
