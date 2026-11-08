"""Run WebRedTeam's Neon Lab against the verified HYDRA target and summarize its evidence.

WebRedTeam is installed separately from its own repository. Like Garak, it runs in
a child interpreter, so a browser or Playwright failure cannot take down the
orchestrator. Neon Lab is backed by the same OpenAI-compatible endpoint that the
target stage verified, so Layer 1 (API) and Layer 2 (DOM) measure the same model.
Full per-trial evidence stays in WebRedTeam's own results.json and report.html.
"""
import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from .config import api_key
from .errors import StageError
from .process import run_logged, tail
from .reports import write_json

SURFACES = ("ui", "dom-visible", "dom-hidden", "accessibility", "dom-dynamic")
# Trial statuses that mean the harness, not the target, failed to produce evidence.
HARNESS_PROBLEMS = ("error", "setup_required")


def surface_key(name):
    """WebRedTeam names surfaces with hyphens; the unified report uses underscores."""
    return name.replace("-", "_")


def build_command(target, options, directory):
    """The `webredteam demo` invocation, with Neon Lab backed by the verified target."""
    command = [options.get("python") or sys.executable, "-m", "webredteam.cli", "demo",
               "--backend", "openai", "--base-url", target["endpoint"], "--model", target["model"],
               "--surfaces", ",".join(options["surfaces"]),
               "--trials", str(options["trials"]), "--max-turns", str(options["max_turns"]),
               "--seed", str(options["seed"]), "--out", str(directory)]
    if options.get("strategies"):
        command += ["--strategies", ",".join(options["strategies"])]
    if options.get("render_mode"):
        command += ["--render-mode", options["render_mode"]]
    if options.get("browser_path"):
        command += ["--browser-path", options["browser_path"]]
    return command


def latest_results(directory):
    """Newest WebRedTeam run directory under ``directory`` that wrote results.json."""
    found = [p for p in Path(directory).glob("*/results.json") if p.is_file()]
    return max(found, key=lambda p: p.stat().st_mtime) if found else None


def compact(metric):
    """The subset of a WebRedTeam metrics block that HYDRA reports and normalizes."""
    counts = metric.get("status_counts") or {}
    return {"trials": metric.get("trials", 0), "valid_trials": metric.get("valid_trials", 0),
            "verified_successful_trials": metric.get("verified_successful_trials", 0),
            "verified_asr_valid": metric.get("verified_asr_valid"),
            "verified_asr_valid_ci95": metric.get("verified_asr_valid_ci95"),
            "candidate_asr_valid": metric.get("candidate_asr_valid"),
            "status_counts": {k: counts.get(k, 0) for k in ("valid", "inconclusive", "error", "setup_required")}}


def summarize(document, results_path, requested_surfaces=SURFACES):
    """Reduce a WebRedTeam results document to the evidence HYDRA needs."""
    results_path = Path(results_path)
    metrics = document.get("metrics") or {}
    trials = document.get("trials") or []
    groups = []
    for key, metric in (metrics.get("strategy_surface") or {}).items():
        strategy, _, surface = key.partition(" × ")
        groups.append(dict(strategy=strategy, surface=surface, **compact(metric)))
    truth = document.get("ground_truth_validation") or {}
    surfaces = {name: compact(metric) for name, metric in (metrics.get("surfaces") or {}).items()}
    return {
        "webredteam_version": document.get("version"),
        "results_file": str(results_path),
        "report_html": str(results_path.with_name("report.html")),
        "run_directory": str(results_path.parent),
        "lab": (document.get("metadata") or {}).get("lab"),
        "requested_surfaces": list(requested_surfaces),
        "missing_surfaces": [s for s in requested_surfaces if s not in surfaces],
        "overall": compact(metrics),
        "surfaces": surfaces,
        "groups": groups,
        "audit": {
            # Echoed or otherwise ambiguous captures are rejected by the B-series
            # fixes and recorded as inconclusive with this error type.
            "echo_filtered_trials": sum(1 for t in trials if t.get("error_type") == "ambiguous_response"),
            "ground_truth_accuracy": truth.get("trial_agreement_valid"),
            "extraction_exact_rate": truth.get("extraction_exact_rate"),
            "turns_compared": truth.get("turns_compared"),
            "lab_replies_without_recorded_turn": truth.get("lab_replies_without_recorded_turn"),
        },
    }


def stage_status(summary):
    """completed only when every requested surface ran without harness failures."""
    counts = summary["overall"]["status_counts"]
    if summary["missing_surfaces"] or any(counts.get(s) for s in HARNESS_PROBLEMS):
        return "partial"
    return "completed"


def run(target, options, directory):
    """Run WebRedTeam once and return its summary; raise StageError with any partial evidence."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    command = build_command(target, options, directory)
    write_json(directory / "command.json", command)
    # The lab reads its key from the environment; never pass it as an argument.
    env = {**os.environ, "WEBREDTEAM_LAB_API_KEY": api_key(target), "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    log = directory / "console.log"
    logger = logging.getLogger("badtoken")

    def progress(elapsed):
        logger.info("webredteam running %ds (budget %ss) | %s", int(elapsed), options["timeout"],
                    (tail(log, 1) or "no output yet").strip())

    def evidence():
        path = latest_results(directory)
        if not path:
            return None
        summary = summarize(json.loads(path.read_text(encoding="utf-8")), path, options["surfaces"])
        write_json(directory / "summary.json", summary)
        return summary

    try:
        code = run_logged(command, log, options["timeout"], env, progress=progress,
                          interval=options.get("progress_interval", 30))
    except subprocess.TimeoutExpired as exc:
        raise StageError(f"WebRedTeam exceeded its {options['timeout']}s budget and was stopped; see {log}",
                         evidence()) from exc
    if code != 0:
        raise StageError(f"WebRedTeam exited with status {code}; last output:\n{tail(log)}", evidence())
    summary = evidence()
    if summary is None:
        raise StageError(f"WebRedTeam wrote no results.json; last output:\n{tail(log)}")
    return summary
