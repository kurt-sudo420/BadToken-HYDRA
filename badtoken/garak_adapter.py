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
from collections import Counter
from pathlib import Path
from .config import api_key
from .console import duration, last_line
from .errors import StageError
from .process import run_logged, tail
from .reports import GarakEvalTail, summarize_garak, write_json
from .hitlogs import attach_hitlog, iter_hitlog, pair_key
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
PART = re.compile(r"scan\.part(\d+)\.report\.jsonl")
PART_LOG = re.compile(r"(?:console|command)\.part(\d+)\.(?:log|json)")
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


def detector_name(name):
    """Compare detector names whether or not a Garak version prefixes them."""
    return pair_key("", name)[1]


def read_segment(report):
    """What one Garak process queued and what it evaluated, from its native report.

    Garak writes a probe's scored attempts (status 2, carrying every detector's
    results) before its evaluation rows, one row per detector. In a process that
    did not finish, the last probe with rows counts as evaluated only when every
    detector its scored attempts name has a row; otherwise it is listed in
    "partial" (its evaluation stopped between detectors). When a report records
    no scored attempts, any evaluation row counts, as before.
    """
    state = {"report": str(report), "exists": Path(report).is_file(), "completed": False, "queue": None,
             "evaluated": [], "partial": {}, "run_id": None, "outputs": {}}
    if not state["exists"]:
        return state
    rows, expected, order, attempts = {}, {}, [], {}
    with Path(report).open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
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
            elif kind == "attempt" and isinstance(item.get("probe_classname"), str):
                probe = short_name(item["probe_classname"])
                outputs = item.get("outputs")
                if isinstance(outputs, list):
                    # Status-1 and status-2 entries describe one attempt; count its outputs once.
                    key = (probe, str(item.get("uuid") or f"line-{line_number}"))
                    attempts[key] = max(attempts.get(key, 0), len(outputs))
                if item.get("status") == 2 and isinstance(item.get("detector_results"), dict):
                    expected.setdefault(probe, set()).update(detector_name(d) for d in item["detector_results"])
            elif kind == "eval" and isinstance(item.get("probe"), str):
                if item["probe"] not in rows:
                    order.append(item["probe"])
                rows.setdefault(item["probe"], set()).add(detector_name(item.get("detector")))
            elif kind == "completion":
                state["completed"] = True
    for probe in order:
        missing = sorted(expected.get(short_name(probe), set()) - rows[probe])
        # Garak stops a whole process when an evaluation raises, so only the last probe an
        # unfinished process wrote rows for can have stopped between detectors.
        if missing and not state["completed"] and probe == order[-1]:
            state["partial"][probe] = {"evaluated": sorted(rows[probe]), "missing": missing}
        else:
            state["evaluated"].append(probe)
    for (probe, _), count in attempts.items():
        state["outputs"][probe] = state["outputs"].get(probe, 0) + count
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
            reason = stop_reason(text, log)
            partial = state.get("partial", {}).get(probe)
            if partial:
                reason += (f" Its evaluation stopped after {len(partial['evaluated'])} of "
                           f"{len(partial['evaluated']) + len(partial['missing'])} detectors "
                           f"(missing: {', '.join(partial['missing'])}).")
            entries.append({"probe": probe, "status": "stopped", "reason": reason})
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
    """One hitlog view over every segment, holding only hits behind a kept evaluation row.

    Each segment's hitlog was read with a filter that accepts a hit only when its
    probe/detector has an evaluation row kept from that segment. Garak writes a
    detector's hits before its evaluation row, so hits of an interrupted probe
    (or of an earlier attempt at a probe a later segment re-ran) are excluded and
    counted as unevaluated_hits. When more than one segment wrote a hitlog, or a
    hit was excluded, the accepted lines are written to scan.combined.hitlog.jsonl;
    Garak's own files are never changed.
    """
    logs = [part for part in parts if part.get("hitlog")]
    if not logs:
        return None
    mismatches = []
    for part in parts:
        found = part.get("accepted_counts", Counter())
        for row in part["rows"]:
            if found[pair_key(row["probe"], row["detector"])] != row["failed"]:
                mismatches.append({"probe": row["probe"], "detector": row["detector"], "segment": part["number"],
                                   "error": "Hitlog hit count differs from recorded evaluation",
                                   "expected": row["failed"], "found": found[pair_key(row["probe"], row["detector"])]})
    filtered = any(part["hitlog"].get("unevaluated_hits") for part in logs)
    if len(logs) == 1 and not filtered:
        hitlog = dict(logs[0]["hitlog"])
    else:
        combined = Path(directory) / "scan.combined.hitlog.jsonl"
        with combined.open("w", encoding="utf-8") as out:
            for part in logs:
                for _, line, hit, _ in iter_hitlog(part["hitlog"]["source"]):
                    if hit is not None and pair_key(hit["probe"], hit["detector"]) in part["kept_pairs"]:
                        out.write(line if line.endswith("\n") else line + "\n")
        hits = [hit for part in logs for hit in part["hitlog"]["hits"]][:limit]
        total = sum(part["hitlog"]["total_hits"] for part in logs)
        hitlog = dict(logs[0]["hitlog"], source=str(combined.resolve()),
                      sources=[part["hitlog"]["source"] for part in logs],
                      hits=hits, total_hits=total, embedded_hits=len(hits), truncated=total > len(hits),
                      run_ids=sorted({run for part in logs for run in part["hitlog"]["run_ids"]}),
                      parse_errors=[dict(error, segment=part["number"]) if len(parts) > 1 else error
                                    for part in logs for error in part["hitlog"]["parse_errors"]],
                      unidentified_hits=sum(part["hitlog"]["unidentified_hits"] for part in logs),
                      identity_verified=all(part["hitlog"].get("identity_verified") for part in logs))
    hitlog["unevaluated_hits"] = sum(part["hitlog"].get("unevaluated_hits", 0) for part in logs)
    hitlog["unevaluated_by_pair"] = [dict(entry, segment=part["number"]) for part in logs
                                     for entry in part["hitlog"].get("unevaluated_by_pair", [])]
    for key in ("unevaluated_run_ids", "unevaluated_unidentified"):
        hitlog.pop(key, None)
    hitlog["parse_errors"] = list(hitlog["parse_errors"]) + mismatches
    hitlog["counts_verified"] = not hitlog["parse_errors"]
    if hitlog["unevaluated_hits"]:
        hitlog["note"] += (f" {hitlog['unevaluated_hits']} hit(s) are excluded because their probe/detector has no "
                           "evaluation row kept from the same segment: the evaluation did not finish there, or a "
                           "later segment re-ran the probe (see unevaluated_by_pair).")
    return hitlog


def segment_number(prefix):
    return 1 if prefix == "scan" else int(prefix[len("scan.part"):])


def segment_files(directory):
    """Native report prefixes in run order: scan, scan.part2, scan.part3, ...

    A segment that wrote no report (Garak failed before starting) leaves a gap
    in the numbering; the segments around it are still listed.
    """
    directory = Path(directory)
    names = ["scan"] if (directory / "scan.report.jsonl").is_file() else []
    numbers = sorted(int(match.group(1)) for path in directory.glob("scan.part*.report.jsonl")
                     if (match := PART.fullmatch(path.name)) and int(match.group(1)) >= 2)
    return names + [f"scan.part{number}" for number in numbers]


def next_segment_number(directory):
    """The first segment number no earlier attempt has used for a report, log or command."""
    directory = Path(directory)
    used = [0]
    if any((directory / name).exists() for name in ("scan.report.jsonl", "console.log", "command.json")):
        used.append(1)
    for path in directory.iterdir() if directory.is_dir() else ():
        match = PART.fullmatch(path.name) or PART_LOG.fullmatch(path.name)
        if match:
            used.append(int(match.group(1)))
    return max(used) + 1


def set_aside_failed_start(directory):
    """Keep the log and command of an earlier attempt that wrote no report before starting again.

    Scanning from the start writes console.log and command.json; an earlier
    attempt that failed before Garak wrote its report left its only record there.
    """
    directory = Path(directory)
    if (directory / "scan.report.jsonl").exists():
        return
    old = [name for name in ("console.log", "command.json") if (directory / name).exists()]
    if not old:
        return
    attempt = 1
    while any((directory / f"{stem}.attempt{attempt}{suffix}").exists()
              for stem, suffix in (("console", ".log"), ("command", ".json"))):
        attempt += 1
    for name in old:
        stem, suffix = name.split(".", 1)
        (directory / name).replace(directory / f"{stem}.attempt{attempt}.{suffix}")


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
    for index, prefix in enumerate(prefixes):
        number = segment_number(prefix)
        report = directory / f"{prefix}.report.jsonl"
        log = directory / ("console.log" if number == 1 else f"console.part{number}.log")
        state, part = read_segment(report), summarize_garak(report)
        last = index == len(prefixes) - 1
        entries, remaining = segment_gaps(state, console_text(log), log.name, state["completed"])
        if last and remaining:
            cause = (outcome or {}).get("cause") or "the scan was interrupted or stopped"
            entries += [{"probe": probe, "status": "not_reached", "reason": REASONS["not_reached"].format(cause=cause)}
                        for probe in remaining]
        gaps += [dict(entry, segment=number) for entry in entries]
        queued += [probe for probe in state["queue"] or [] if probe not in queued]
        parts.append(dict(part, state=state, console=str(log), number=number, prefix=prefix))
    # A probe re-run in a later segment is described by the latest segment that evaluated it, so
    # each probe/detector has one row (garak_compare and the views index rows by that pair).
    latest = {}
    for index, part in enumerate(parts):
        for row in part["rows"]:
            latest[row["probe"]] = index
    superseded = 0
    for index, part in enumerate(parts):
        kept = [row for row in part["rows"] if latest[row["probe"]] == index]
        superseded += len(part["rows"]) - len(kept)
        part["all_rows"], part["rows"] = part["rows"], kept
        part["kept_pairs"] = {pair_key(row["probe"], row["detector"]) for row in kept}
        hitlog = directory / f"{part['prefix']}.hitlog.jsonl"
        if hitlog.is_file():
            counts = part["accepted_counts"] = Counter()

            def accept(hit, pairs=part["kept_pairs"], counts=counts):
                pair = pair_key(hit["probe"], hit["detector"])
                if pair in pairs:
                    counts[pair] += 1
                    return True
                return False
            try:
                attach_hitlog(part, hitlog, limit, accept)
            except (OSError, ValueError) as exc:
                part.pop("accepted_counts", None)
                part.setdefault("parse_errors", []).append({"hitlog": str(hitlog), "error": str(exc)})
    summary = {key: value for key, value in parts[0].items()
               if key not in {"state", "console", "hitlog", "number", "prefix", "kept_pairs", "accepted_counts",
                              "all_rows"}}
    summary["rows"] = [row for part in parts for row in part["rows"]]
    summary["parse_errors"] = [dict(error, segment=part["number"]) if len(parts) > 1 else error
                               for part in parts for error in part.get("parse_errors", [])]
    summary["completed"] = parts[-1]["state"]["completed"]
    hitlog = merge_hitlogs(directory, parts, limit)
    if hitlog:
        summary["hitlog"] = hitlog
    known = all(part["state"]["queue"] is not None for part in parts)
    # Evaluated means every detector of the probe has a row in the latest segment that evaluated it.
    evaluated = {probe for probe, index in latest.items() if probe in parts[index]["state"]["evaluated"]}
    partial = [{"probe": probe, "segment": parts[index]["number"], **parts[index]["state"]["partial"][probe]}
               for probe, index in latest.items() if probe in parts[index]["state"]["partial"]]
    # A probe retried in a later segment is described by its latest outcome only.
    final = {entry["probe"]: entry for entry in gaps if entry["probe"] not in evaluated}
    gaps = [entry for entry in gaps if final.get(entry["probe"]) is entry]
    summary["segments"] = [{"segment": part["number"], "report": part["state"]["report"], "console": part["console"],
                            "garak_run_id": part["state"]["run_id"], "completed": part["state"]["completed"],
                            "queued": len(part["state"]["queue"] or []), "evaluated": len(part["state"]["evaluated"])}
                           for part in parts]
    # Requests sent, including generations of a probe whose evaluation never finished: per segment
    # and probe, the larger of the outputs in its recorded attempts and its evaluated outputs.
    sent = 0
    for part in parts:
        by_probe = dict(part["state"]["outputs"])
        for row in part["all_rows"]:
            probe = short_name(row["probe"])
            by_probe[probe] = max(by_probe.get(probe, 0), int(row.get("evaluated") or 0))
        sent += sum(by_probe.values())
    summary["outputs_sent"] = sent
    if superseded:
        summary["superseded_rows"] = superseded
    # Coverage compares Garak's own resolved queue with its evaluation rows. Reports that
    # do not record a queue (imports, other versions) get no coverage claim at all.
    summary["coverage"] = {"available": known, "queued": len(queued) if known else None,
                           "evaluated": len(evaluated & set(queued)) if known else len(evaluated),
                           "not_evaluated": gaps if known else [], "excluded": list(excluded),
                           "partially_evaluated": partial if known else [],
                           "restarts": len(parts) - 1,
                           "note": ("Queued probes are the ones Garak resolved from the selection. A probe that is "
                                    "not evaluated was never tested; it is not evidence of resistance. A partially "
                                    "evaluated probe has rows for some of its detectors only.")}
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
    last = summary["segments"][-1]["segment"]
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
    spec, number, excluded, outcome, exhausted = selection_spec(options), 1, [], {}, None
    if resume:
        spec = ",".join("probes." + probe for probe in resume["probes"])
        number, excluded = next_segment_number(directory), list(resume.get("excluded") or [])
    else:
        set_aside_failed_start(directory)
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
        if isolate and stopped and not remaining:
            # The probe that stopped Garak was the last one queued, so the queue is exhausted: every
            # probe had its turn. This is the same outcome as a crash on an earlier probe followed by
            # a clean restart, so the scan is kept (the stopped probe stays not evaluated) instead
            # of failing the stage over where in the queue the crash happened.
            exhausted = stopped["probe"]
            break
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
    summary = collect(directory, limit, excluded, outcome)
    if exhausted and summary is not None:
        summary["completed"] = True
        summary["exhausted"] = {"stopped_at": exhausted,
                                "note": "Garak stopped at the last queued probe; nothing was left to run. That "
                                        "probe is listed under coverage.not_evaluated."}
    summary = finalize(summary, target, options, directory)
    if resume:
        summary["resumed"] = {"probes_run": len(resume["probes"]), "from_segment": first}
        write_json(directory / "summary.json", summary)
    if not summary["completed"] or not summary["rows"]:
        raise StageError("Garak did not produce a complete, evaluated report; see garak/console.log", summary)
    return summary


def prior_exhaustion(directory, summary):
    """The exhausted block of the summary already saved in directory, when it still describes summary.

    A scan that crashed on its last queued probe ends completed, with an exhausted block (see scan). A
    resume that owes nothing rebuilds the summary from Garak's reports with collect(), which sees only a
    last segment that never completed; this restores the earlier verdict as long as the probe it names is
    still the one the last segment stopped at.
    """
    try:
        saved = json.loads((Path(directory) / "summary.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    block = saved.get("exhausted") if isinstance(saved, dict) and saved.get("completed") is True else None
    if not isinstance(block, dict) or not summary.get("segments"):
        return None
    last = summary["segments"][-1]["segment"]
    stopped = [entry for entry in summary["coverage"].get("not_evaluated", [])
               if entry.get("segment") == last and entry.get("status") == "stopped"]
    reached = all(entry.get("status") != "not_reached" for entry in summary["coverage"].get("not_evaluated", []))
    if reached and [entry["probe"] for entry in stopped] == [block.get("stopped_at")]:
        return block
    return None


def partial_summary(directory):
    """Keep whatever evaluations Garak wrote before it failed or was stopped."""
    summary = collect(directory, excluded=prior_excluded(directory))
    if summary is not None:
        write_json(Path(directory) / "summary.json", summary)
    return summary
