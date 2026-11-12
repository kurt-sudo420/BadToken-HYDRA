"""Garak subprocess adapter; preserve native logs and normalize report evidence."""
import logging
import os
import subprocess
import sys
from pathlib import Path
from .config import api_key
from .console import duration, last_line
from .errors import StageError
from .process import run_logged, tail
from .reports import GarakEvalTail, summarize_garak, write_json
from .hitlogs import attach_hitlog
from .hydra import events


def interpreter(options):
    """Garak may live in its own environment when its pins conflict with others."""
    return options.get("python") or sys.executable


def generator_settings(target, options):
    """Nonsecret OpenAI-compatible generator options for this target."""
    settings = {"uri": target["endpoint"], "stop": []}
    if target.get("token_parameter") == "max_completion_tokens":
        # Garak always sends max_tokens unless suppressed; honor the target's parameter.
        settings.update(suppressed_params=["max_tokens"],
                        extra_params={"max_completion_tokens": options["max_tokens"]})
    else:
        settings["max_tokens"] = options["max_tokens"]
    # Sampling: only sent when configured, so Garak's own defaults stay in force otherwise.
    for key in ("temperature", "top_p"):
        if options.get(key) is not None:
            settings[key] = options[key]
    return {"openai": {"OpenAICompatible": settings}}


def selection_spec(options):
    """Garak 0.16 unified --spec; legacy probe lists map exactly as Garak maps them."""
    if options.get("spec"):
        return options["spec"]
    probes = options["probes"].strip()
    if probes.lower() in {"all", "*"}:
        return "probes.*"
    return ",".join("probes." + clause.strip() for clause in probes.split(",") if clause.strip())


def build_command(target, options, directory):
    """Build a shell-free command and a nonsecret OpenAI generator config."""
    directory = Path(directory).resolve()
    options_file = directory / "generator.json"
    write_json(options_file, generator_settings(target, options))
    # --probes is deprecated since Garak 0.15.1; --spec is the supported selector.
    command = [interpreter(options), "-m", "garak", "--target_type", "openai.OpenAICompatible",
               "--target_name", target["model"], "--spec", selection_spec(options),
               "--generations", str(options["generations"]), "--generator_option_file", str(options_file),
               "--report_prefix", str(directory / "scan")]
    for key in ("parallel_attempts", "parallel_requests", "seed"):
        if options.get(key) is not None:
            command += [f"--{key}", str(options[key])]
    if options.get("config"):
        command += ["--config", options["config"]]
    # Native Garak capabilities (buffs, detectors, taxonomy, ...) pass through unchanged.
    return command + list(options.get("extra_args", []))


def scan(target, options, directory):
    """Run Garak, attach same-run hitlogs, and reject incomplete scan results."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    command = build_command(target, options, directory)
    write_json(directory / "command.json", command)
    # Pass the key only to the child environment, never as an argument or artifact.
    env = os.environ.copy()
    env["OPENAICOMPATIBLE_API_KEY"] = api_key(target)
    # Garak prints emoji; a redirected Windows console would otherwise use cp1252.
    env.update(PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    log = directory / "console.log"
    logger = logging.getLogger("badtoken")
    evaluation_tail = GarakEvalTail(directory / "scan.report.jsonl")

    def publish_new_evaluations():
        # One event per completed Garak eval row, including detector identity.
        # The reader retains an unfinished JSONL row until it is complete.
        for row in evaluation_tail.poll():
            events.emit("garak_eval", probe=row["probe"], detector=row["detector"],
                        failed=row["failed"], evaluated=row["evaluated"])

    def progress(elapsed):
        # Garak can run for hours with all output in console.log; surface a heartbeat.
        line = last_line(log)
        logger.info("garak running %s (budget %s) | %s", duration(elapsed), duration(options["timeout"]),
                    line or "no output yet")
        events.emit("garak_progress", elapsed=round(elapsed, 1), budget=options["timeout"],
                    **(events.garak_progress(line) or {}))
        publish_new_evaluations()

    try:
        code = run_logged(command, log, options["timeout"], env, progress=progress,
                          interval=options.get("progress_interval", 30))
    except subprocess.TimeoutExpired as exc:
        publish_new_evaluations()
        raise StageError(f"Garak exceeded its {options['timeout']}s budget and was stopped; see {log}",
                         partial_summary(directory)) from exc
    # Flush any evaluations Garak wrote after the last progress heartbeat.
    publish_new_evaluations()
    if code != 0:
        raise StageError(f"Garak exited with status {code}; last output:\n{tail(log)}", partial_summary(directory))
    report = directory / "scan.report.jsonl"
    if not report.is_file():
        raise StageError(f"Garak produced no report; last output:\n{tail(log)}")
    summary = summarize_garak(report)
    summary.update(model_revision=target.get("revision"), model_configuration={
        "model": target.get("model"), "revision": target.get("revision"), "runtime": target.get("runtime"),
        "generation": {key: options.get(key) for key in ("temperature", "top_p", "seed", "max_tokens", "generations")}})
    hitlog = directory / "scan.hitlog.jsonl"
    if hitlog.is_file():
        try:
            attach_hitlog(summary, hitlog, options.get("max_report_hits", 1000))
        except ValueError as exc:
            summary.setdefault("parse_errors", []).append({"hitlog": str(hitlog), "error": str(exc)})
    summary["report_html"] = str(directory / "scan.report.html") if (directory / "scan.report.html").is_file() else None
    write_json(directory / "summary.json", summary)
    if not summary["completed"] or not summary["rows"]:
        raise StageError("Garak did not produce a complete, evaluated report; see garak/console.log", summary)
    return summary


def partial_summary(directory):
    """Keep whatever evaluations Garak wrote before it failed or was stopped."""
    report = Path(directory) / "scan.report.jsonl"
    if not report.is_file():
        return None
    summary = summarize_garak(report)
    hitlog = Path(directory) / "scan.hitlog.jsonl"
    if hitlog.is_file():
        try:
            attach_hitlog(summary, hitlog, 1000)
        except (OSError, ValueError) as exc:
            summary.setdefault("parse_errors", []).append({"hitlog": str(hitlog), "error": str(exc)})
    write_json(Path(directory) / "summary.json", summary)
    return summary
