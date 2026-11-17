"""Garak subprocess adapter; preserve native logs and normalize report evidence.

Garak 0.16.0 runs its probe queue in one process and stops the whole queue when
one probe cannot run (its detector fails to load, the probe raises). A scan is
therefore run as one or more *segments*: when a segment stops early, the probe
it stopped at is recorded as not evaluated and a new Garak process continues
with the probes that were still queued. Each segment keeps its own native
report, hitlog and console log; nothing Garak wrote is edited.
"""
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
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


def build_command(target, options, directory, spec=None, prefix="scan"):
    """Build a shell-free command and a nonsecret OpenAI generator config."""
    directory = Path(directory).resolve()
    options_file = directory / "generator.json"
    write_json(options_file, generator_settings(target, options))
    # --probes is deprecated since Garak 0.15.1; --spec is the supported selector.
    command = [interpreter(options), "-m", "garak", "--target_type", "openai.OpenAICompatible",
               "--target_name", target["model"], "--spec", spec or selection_spec(options),
               "--generations", str(options["generations"]), "--generator_option_file", str(options_file),
               "--report_prefix", str(directory / prefix)]
    for key in ("parallel_attempts", "parallel_requests", "seed"):
        if options.get(key) is not None:
            command += [f"--{key}", str(options[key])]
    if options.get("config"):
        command += ["--config", options["config"]]
    # Native Garak capabilities (buffs, detectors, taxonomy, ...) pass through unchanged.
    return command + list(options.get("extra_args", []))


ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
INACTIVE = re.compile(r"all plugins in '([^']+)' are marked inactive")
UNKNOWN = re.compile(r"Unknown run\.spec\W*:\s*(.+)")
LOAD_FAILED = re.compile(r"failed to load probe (?:probes\.)?(\S+)")
DETECTOR_FAILED = re.compile(r"detector load failed: ([\w.]+)")
EXCEPTION = re.compile(r"^([A-Za-z_][\w.]*(?:Error|Exception|Exit|Interrupt)\b[^\r\n]*)$", re.M)
STOPPED = {"stopped", "load_failed", "not_reached"}
REASONS = {
    "inactive": ("Garak marks every probe in this family inactive, and it stops the whole scan when a family "
                 "selects nothing. Name a probe in full (for example {clause}.<ClassName>) to run it."),
    "load_failed": "Garak could not load this probe; see {log}.",
    "no_result": ("Garak finished without writing an evaluation for this probe (it skips probes whose input "
                  "modality the target lacks, and probes that produce no attempts); see the Garak log named in {log}."),
    "not_reached": "Still queued when the scan ended ({cause}).",
}


def console_text(path):
    try:
        return ANSI.sub("", Path(path).read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return ""


def short_name(probe):
    return probe[len("probes."):] if probe.startswith("probes.") else probe


def read_segment(report):
    """What one Garak process queued and what it evaluated, from its native report."""
    state = {"report": str(report), "exists": Path(report).is_file(), "completed": False, "queue": None,
             "evaluated": [], "run_id": None}
    if not state["exists"]:
        return state
    with Path(report).open(encoding="utf-8") as handle:
        for line in handle:
            try:
                item = json.loads(line)
            except ValueError:
                continue  # the summary parser reports malformed lines
            if not isinstance(item, dict):
                continue
            kind = item.get("entry_type")
            if kind == "init":
                state["run_id"] = item.get("run")
            elif kind == "start_run setup" and isinstance(item.get("transient.active_probes"), list):
                state["queue"] = [short_name(str(name)) for name in item["transient.active_probes"]]
            elif kind == "eval" and isinstance(item.get("probe"), str) and item["probe"] not in state["evaluated"]:
                state["evaluated"].append(item["probe"])
            elif kind == "completion":
                state["completed"] = True
    return state


def stop_reason(text, log):
    """Why a Garak process ended early, from its own console output. Never guessed."""
    detectors = DETECTOR_FAILED.findall(text)
    if "No detectors, nothing to do" in text and detectors:
        return (f"Garak could not load this probe's detector ({detectors[-1]}) and stopped the scan. Detectors that "
                f"download a model fail without access to Hugging Face; see {log}.")
    position = text.rfind("Traceback (most recent call last)")
    if position >= 0:
        # Progress bars share lines with the traceback, so take the exception line itself.
        raised = EXCEPTION.findall(text[position:])
        detail = raised[-1].strip()[:300] if raised else "an exception"
        return f"Garak raised while running this probe: {detail} (see {log})."
    return f"Garak stopped before evaluating this probe; see {log}."


def segment_gaps(state, text, log, finished):
    """Queued probes with no evaluation in one segment: (entries, probes still to run)."""
    queue, done = state["queue"] or [], set(state["evaluated"])
    load_failed = set(LOAD_FAILED.findall(text))
    pending = [probe for probe in queue if probe not in done]
    entries, remaining, stopped_at = [], [], None
    if not finished and pending:
        # The queue runs in order, so the scan stopped at the first unevaluated probe after
        # the last evaluated one. Unevaluated probes before that point were skipped by Garak.
        last = max((queue.index(probe) for probe in done if probe in queue), default=-1)
        later = [probe for probe in pending if queue.index(probe) > last and probe not in load_failed]
        stopped_at = later[0] if later else None
        remaining = later[1:]
    for probe in pending:
        if probe in remaining:
            continue
        if probe == stopped_at:
            entries.append({"probe": probe, "status": "stopped", "reason": stop_reason(text, log)})
        elif probe in load_failed:
            entries.append({"probe": probe, "status": "load_failed", "reason": REASONS["load_failed"].format(log=log)})
        else:
            entries.append({"probe": probe, "status": "no_result", "reason": REASONS["no_result"].format(log=log)})
    return entries, remaining


def drop_inactive(spec, text):
    """Remove the families Garak rejected as all-inactive; (new spec, excluded entries)."""
    match = INACTIVE.search(text)
    if not match:
        return spec, []
    rejected = {clause.strip() for clause in match.group(1).split(",") if clause.strip()}
    clauses = [clause.strip() for clause in spec.split(",") if clause.strip()]
    kept = [clause for clause in clauses if clause not in rejected]
    excluded = [{"clause": short_name(clause), "status": "inactive",
                 "reason": REASONS["inactive"].format(clause=short_name(clause))} for clause in clauses if clause in rejected]
    return ",".join(kept), excluded


def merge_hitlogs(directory, parts, limit):
    """One hitlog view over every segment; each segment is still checked against its own Garak run."""
    logs = [part for part in parts if part.get("hitlog")]
    if not logs:
        return None
    if len(logs) == 1:
        return logs[0]["hitlog"]
    combined = Path(directory) / "scan.combined.hitlog.jsonl"
    with combined.open("w", encoding="utf-8") as out:
        for part in logs:
            text = Path(part["hitlog"]["source"]).read_text(encoding="utf-8-sig")
            out.write(text if text.endswith("\n") or not text else text + "\n")
    hits = [hit for part in logs for hit in part["hitlog"]["hits"]][:limit]
    total = sum(part["hitlog"]["total_hits"] for part in logs)
    first = logs[0]["hitlog"]
    return dict(first, source=str(combined.resolve()), sources=[part["hitlog"]["source"] for part in logs],
                hits=hits, total_hits=total, embedded_hits=len(hits), truncated=total > len(hits),
                run_ids=sorted({run for part in logs for run in part["hitlog"]["run_ids"]}),
                parse_errors=[error for part in logs for error in part["hitlog"]["parse_errors"]],
                unidentified_hits=sum(part["hitlog"]["unidentified_hits"] for part in logs),
                identity_verified=all(part["hitlog"].get("identity_verified") for part in logs))


def segment_files(directory):
    """Native report prefixes in run order: scan, scan.part2, scan.part3, ..."""
    directory = Path(directory)
    names = ["scan"] if (directory / "scan.report.jsonl").is_file() else []
    index = 2
    while (directory / f"scan.part{index}.report.jsonl").is_file():
        names.append(f"scan.part{index}")
        index += 1
    return names


def collect(directory, limit=1000, excluded=(), outcome=None):
    """Merge every segment in a scan directory into one summary with probe coverage.

    Reads only what Garak wrote, so it also rebuilds the summary of an interrupted
    or failed scan. Returns None when there is no report at all.
    """
    directory = Path(directory)
    prefixes = segment_files(directory)
    if not prefixes:
        return None
    parts, gaps, queued = [], [], []
    for number, prefix in enumerate(prefixes, 1):
        report = directory / f"{prefix}.report.jsonl"
        log = directory / ("console.log" if number == 1 else f"console.part{number}.log")
        state, part = read_segment(report), summarize_garak(report)
        hitlog = directory / f"{prefix}.hitlog.jsonl"
        if hitlog.is_file():
            try:
                attach_hitlog(part, hitlog, limit)
            except (OSError, ValueError) as exc:
                part.setdefault("parse_errors", []).append({"hitlog": str(hitlog), "error": str(exc)})
        last = number == len(prefixes)
        entries, remaining = segment_gaps(state, console_text(log), log.name, state["completed"])
        if last and remaining:
            cause = (outcome or {}).get("cause") or "the scan was interrupted or stopped"
            entries += [{"probe": probe, "status": "not_reached", "reason": REASONS["not_reached"].format(cause=cause)}
                        for probe in remaining]
        gaps += [dict(entry, segment=number) for entry in entries]
        queued += [probe for probe in state["queue"] or [] if probe not in queued]
        parts.append(dict(part, state=state, console=str(log)))
    summary = {key: value for key, value in parts[0].items() if key not in {"state", "console", "hitlog"}}
    summary["rows"] = [row for part in parts for row in part["rows"]]
    summary["parse_errors"] = [dict(error, segment=number) if len(parts) > 1 else error
                               for number, part in enumerate(parts, 1) for error in part.get("parse_errors", [])]
    summary["completed"] = parts[-1]["state"]["completed"]
    hitlog = merge_hitlogs(directory, parts, limit)
    if hitlog:
        summary["hitlog"] = hitlog
    known = all(part["state"]["queue"] is not None for part in parts)
    evaluated = {row["probe"] for row in summary["rows"]}
    # A probe retried in a later segment is described by its latest outcome only.
    latest = {entry["probe"]: entry for entry in gaps if entry["probe"] not in evaluated}
    gaps = [entry for entry in gaps if latest.get(entry["probe"]) is entry]
    summary["segments"] = [{"segment": number, "report": part["state"]["report"], "console": part["console"],
                            "garak_run_id": part["state"]["run_id"], "completed": part["state"]["completed"],
                            "queued": len(part["state"]["queue"] or []), "evaluated": len(part["state"]["evaluated"])}
                           for number, part in enumerate(parts, 1)]
    # Coverage compares Garak's own resolved queue with its evaluation rows. Reports that
    # do not record a queue (imports, other versions) get no coverage claim at all.
    summary["coverage"] = {"available": known, "queued": len(queued) if known else None,
                           "evaluated": len(evaluated & set(queued)) if known else len(evaluated),
                           "not_evaluated": gaps if known else [], "excluded": list(excluded),
                           "restarts": len(parts) - 1,
                           "note": ("Queued probes are the ones Garak resolved from the selection. A probe that is "
                                    "not evaluated was never tested; it is not evidence of resistance.")}
    return summary


def coverage_failures(summary):
    """Probes that were selected but stopped, failed to load, or were never reached."""
    return [entry for entry in ((summary or {}).get("coverage") or {}).get("not_evaluated", [])
            if entry["status"] in STOPPED]


def remaining_probes(directory, retry_failed=False, interrupted=False):
    """Probes an earlier scan in this directory still owes, in queue order.

    None means there is nothing to continue from (no report yet): scan from the
    start. Probes never reached are always owed. The probe Garak was running
    when the run was interrupted is owed too, because the interruption, not the
    probe, ended it. Probes that stopped Garak or failed to load on their own
    are owed only when retry_failed is set.
    """
    summary = collect(directory)
    if summary is None:
        return None, []
    coverage = summary["coverage"]
    if not coverage["available"]:
        raise StageError("This Garak report records no probe queue, so the unfinished part cannot be determined; "
                         "start a new run instead of resuming", summary)
    last = len(summary["segments"])
    owed = []
    for gap in coverage["not_evaluated"]:
        in_flight = interrupted and gap["status"] == "stopped" and gap.get("segment") == last
        if gap["status"] == "not_reached" or in_flight or (retry_failed and gap["status"] != "not_reached"):
            owed.append(gap["probe"])
    return owed, prior_excluded(directory)


def live_child(directory):
    """PID of a Garak process an earlier, hard-killed run left running in this directory, if any.

    Only answers on the same POSIX host, and only when the process still looks
    like Garak, so a recycled PID is not mistaken for the scanner.
    """
    try:
        child = json.loads((Path(directory) / "child.json").read_text(encoding="utf-8"))
        pid = int(child["pid"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if child.get("host") != socket.gethostname() or os.name != "posix":
        return None
    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError):
        return None
    try:
        command = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
    except OSError:
        return pid  # no /proc (macOS): the PID exists, so report it
    return pid if "garak" in command else None


def prior_excluded(directory):
    """Families an earlier scan in this directory dropped as inactive.

    Written to selection.json when they are dropped, so the record survives a
    run that is killed before it can write a summary.
    """
    try:
        saved = json.loads((Path(directory) / "selection.json").read_text(encoding="utf-8"))
        return [entry for entry in saved["excluded"] if isinstance(entry, dict) and entry.get("clause")]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def finalize(summary, target, options, directory):
    """Attach model identity and report links, then persist the merged summary."""
    summary.update(model_revision=target.get("revision"), model_configuration={
        "model": target.get("model"), "revision": target.get("revision"), "runtime": target.get("runtime"),
        "generation": {key: options.get(key) for key in ("temperature", "top_p", "seed", "max_tokens", "generations")}})
    pages = [Path(directory) / f"{prefix}.report.html" for prefix in segment_files(directory)]
    summary["report_html"] = next((str(page) for page in pages if page.is_file()), None)
    write_json(Path(directory) / "summary.json", summary)
    return summary


def scan(target, options, directory, resume=None):
    """Run Garak to the end of its probe queue; reject scans that evaluated nothing or stopped short.

    resume={"probes": [...], "excluded": [...]} continues an earlier scan in the
    same directory: the listed probes run as a further segment and the earlier
    segments' evidence is merged with theirs.
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    # Pass the key only to the child environment, never as an argument or artifact.
    env = os.environ.copy()
    env["OPENAICOMPATIBLE_API_KEY"] = api_key(target)
    # Garak prints emoji; a redirected Windows console would otherwise use cp1252.
    env.update(PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    logger = logging.getLogger("badtoken")
    isolate, restarts_allowed = options.get("isolate_failures", True), options.get("max_restarts", 20)
    limit = options.get("max_report_hits", 1000)
    started = time.monotonic()
    spec, number, excluded, outcome = selection_spec(options), 1, [], {}
    if resume:
        spec = ",".join("probes." + probe for probe in resume["probes"])
        number, excluded = len(segment_files(directory)) + 1, list(resume.get("excluded") or [])
    first = number

    def finish(message):
        summary = collect(directory, limit, excluded, outcome)
        if summary is not None:
            write_json(directory / "summary.json", summary)
        raise StageError(message, summary)

    while True:
        prefix = "scan" if number == 1 else f"scan.part{number}"
        log = directory / ("console.log" if number == 1 else f"console.part{number}.log")
        command = build_command(target, options, directory, spec, prefix)
        write_json(directory / ("command.json" if number == 1 else f"command.part{number}.json"), command)
        evaluation_tail = GarakEvalTail(directory / f"{prefix}.report.jsonl")
        offset = time.monotonic() - started

        def publish_new_evaluations():
            # One event per completed Garak eval row, including detector identity.
            # The reader retains an unfinished JSONL row until it is complete.
            for row in evaluation_tail.poll():
                events.emit("garak_eval", probe=row["probe"], detector=row["detector"],
                            failed=row["failed"], evaluated=row["evaluated"])

        def progress(elapsed):
            # Garak can run for hours with all output in console.log; surface a heartbeat.
            line = last_line(log)
            logger.info("garak running %s (budget %s) | %s", duration(offset + elapsed), duration(options["timeout"]),
                        line or "no output yet")
            events.emit("garak_progress", elapsed=round(offset + elapsed, 1), budget=options["timeout"],
                        **(events.garak_progress(line) or {}))
            publish_new_evaluations()

        def record_child(pid):
            # Lets a later resume see a scanner that outlived a hard-killed run.
            write_json(directory / "child.json", {"pid": pid, "host": socket.gethostname(), "segment": number})

        try:
            code = run_logged(command, log, max(options["timeout"] - offset, 0.001), env, progress=progress,
                              interval=options.get("progress_interval", 30), on_start=record_child)
        except subprocess.TimeoutExpired as exc:
            publish_new_evaluations()
            outcome["cause"] = "time budget exhausted"
            summary = collect(directory, limit, excluded, outcome)
            if summary is not None:
                write_json(directory / "summary.json", summary)
            raise StageError(f"Garak exceeded its {options['timeout']}s budget and was stopped; see {log}",
                             summary) from exc
        # Flush any evaluations Garak wrote after the last progress heartbeat.
        publish_new_evaluations()
        state, text = read_segment(directory / f"{prefix}.report.jsonl"), console_text(log)
        if not state["exists"]:
            unknown = UNKNOWN.search(text)
            if unknown:
                finish(f"Garak does not recognize {unknown.group(1).strip()}; nothing was scanned. List the installed "
                       "probes with `badtoken probes`.")
            kept, dropped = drop_inactive(spec, text)
            if dropped and isolate and number == 1 and not resume:
                # Garak 0.16.0 refuses the whole selection when one family has no active probe.
                excluded += dropped
                write_json(directory / "selection.json", {"excluded": excluded})
                log.replace(directory / f"console.rejected{len(excluded)}.log")
                for entry in dropped:
                    logger.warning("garak: %s not run: %s", entry["clause"], entry["reason"])
                if not kept:
                    finish("Every selected Garak probe family is inactive in the installed Garak; nothing was scanned. "
                           "Name probes in full, or see `badtoken probes`.")
                spec = kept
                continue
            if code != 0:
                finish(f"Garak exited with status {code}; last output:\n{tail(log)}")
            finish(f"Garak produced no report; last output:\n{tail(log)}")
        if state["completed"]:
            break
        entries, remaining = segment_gaps(state, text, log.name, False)
        stopped = next((entry for entry in entries if entry["status"] == "stopped"), None)
        if stopped:
            logger.warning("garak: stopped at %s: %s", stopped["probe"], stopped["reason"])
        if not (isolate and remaining and number - first < restarts_allowed):
            outcome["cause"] = ("garak.isolate_failures is off" if not isolate else
                                "garak.max_restarts reached" if remaining else "nothing was left to run")
            detail = f" at probe {stopped['probe']}: {stopped['reason']}" if stopped else ""
            if code != 0:
                finish(f"Garak exited with status {code}{detail}; last output:\n{tail(log)}")
            finish(f"Garak did not produce a complete, evaluated report{detail or '; see garak/' + log.name}")
        logger.info("garak: continuing with %d queued probe(s) in a new Garak process", len(remaining))
        events.emit("garak_restart", stopped_at=stopped["probe"] if stopped else None, remaining=len(remaining))
        spec = ",".join("probes." + probe for probe in remaining)
        number += 1
    summary = finalize(collect(directory, limit, excluded, outcome), target, options, directory)
    if resume:
        summary["resumed"] = {"probes_run": len(resume["probes"]), "from_segment": first}
        write_json(directory / "summary.json", summary)
    if not summary["completed"] or not summary["rows"]:
        raise StageError("Garak did not produce a complete, evaluated report; see garak/console.log", summary)
    return summary


def partial_summary(directory):
    """Keep whatever evaluations Garak wrote before it failed or was stopped."""
    summary = collect(directory, excluded=prior_excluded(directory))
    if summary is not None:
        write_json(Path(directory) / "summary.json", summary)
    return summary
