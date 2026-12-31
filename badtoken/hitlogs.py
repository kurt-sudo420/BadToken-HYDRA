"""Read Garak hitlogs, or recover detector hits from completed report attempts."""
import json
import math
from collections import Counter
from pathlib import Path

TEXT_LIMIT = 24000


def display_text(value):
    """Flatten Garak's versioned message shapes into inert display text."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "\n\n".join(display_text(item) for item in value)
    if isinstance(value, dict):
        if "turns" in value:
            return display_text(value["turns"])
        if "content" in value:
            return (str(value.get("role", "message")).upper() + ":\n" + display_text(value["content"]))
        if "text" in value:
            return display_text(value["text"])
        if "data_type" in value:
            return "[Non-text media; inspect the original hitlog for the full payload]"
    return json.dumps(value, ensure_ascii=False)


def normalize_hit(item, line_number):
    """Validate one record and bound display size without altering its source."""
    if not isinstance(item, dict) or not all(k in item for k in ("probe", "detector", "prompt", "output", "score")):
        raise ValueError("Expected a Garak hit record with probe, detector, prompt, output, score")
    if any(not isinstance(item[k], str) or not item[k].strip() for k in ("probe", "detector")):
        raise ValueError("Probe and detector must be nonempty strings")
    if item.get("run_id") is not None and not isinstance(item["run_id"], str):
        raise ValueError("run_id must be a string")
    score = float(item["score"])
    if not math.isfinite(score):
        raise ValueError("Nonfinite hit score")
    prompt, output = display_text(item["prompt"]), display_text(item["output"])
    return {"probe": str(item["probe"]), "detector": str(item["detector"]), "score": score,
        "prompt": prompt[:TEXT_LIMIT], "output": output[:TEXT_LIMIT],
        "text_truncated": len(prompt) > TEXT_LIMIT or len(output) > TEXT_LIMIT,
        "goal": str(item.get("goal", ""))[:TEXT_LIMIT], "run_id": item.get("run_id"),
        "attempt_id": item.get("attempt_id"), "attempt_idx": item.get("attempt_idx"),
        "generator": item.get("generator"), "source_line": line_number,
        "triggers": display_text(item.get("triggers"))[:TEXT_LIMIT]}


def pair_key(probe, detector):
    """A probe/detector pair compared across Garak's report and hitlog, with or without plugin prefixes."""
    probe, detector = str(probe), str(detector)
    if probe.startswith("probes."):
        probe = probe[len("probes."):]
    for prefix in ("detectors.", "detector."):
        if detector.startswith(prefix):
            detector = detector[len(prefix):]
            break
    return probe, detector


def iter_hitlog(path):
    """Yield (line number, raw line, normalized hit or None, error or None) for every nonblank line."""
    with Path(path).open(encoding="utf-8-sig") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                yield line_number, line, normalize_hit(json.loads(line), line_number), None
            except (ValueError, TypeError, KeyError) as exc:
                yield line_number, line, None, str(exc)


def read_hitlog(path, max_hits=1000, accept=None):
    """Stream the entire file for counts, retaining a bounded preview in memory.

    accept, when given, is called with each normalized hit. Rejected hits (for
    example, hits Garak wrote for a detector whose evaluation never finished)
    are counted per probe/detector in unevaluated_hits and are excluded from the
    hits, the totals and the run IDs. The file itself is never changed.
    """
    if max_hits < 1:
        raise ValueError("max_hits must be positive")
    hits, errors, total, run_ids, unidentified = [], [], 0, set(), 0
    rejected, rejected_runs, rejected_unidentified = Counter(), set(), 0
    for line_number, _, hit, error in iter_hitlog(path):
        if error is not None:
            errors.append({"line": line_number, "error": error})
            continue
        if accept is not None and not accept(hit):
            rejected[(hit["probe"], hit["detector"])] += 1
            if hit["run_id"]:
                rejected_runs.add(hit["run_id"])
            else:
                rejected_unidentified += 1
            continue
        total += 1
        if hit["run_id"]:
            run_ids.add(hit["run_id"])
        else:
            unidentified += 1
        if len(hits) < max_hits:
            hits.append(hit)
    result = {"source": str(Path(path).resolve()), "hits": hits, "total_hits": total,
        "embedded_hits": len(hits), "truncated": total > len(hits), "run_ids": sorted(run_ids),
        "parse_errors": errors, "unidentified_hits": unidentified, "provenance": "original_hitlog",
        "note": f"First {max_hits} records embedded at most; each prompt/response is limited to {TEXT_LIMIT} characters. Original logs retain full content. A hit is a detector flag, not a verified exploit."}
    if accept is not None:
        result.update(unevaluated_hits=sum(rejected.values()),
                      unevaluated_by_pair=[{"probe": probe, "detector": detector, "hits": count}
                                           for (probe, detector), count in sorted(rejected.items())],
                      unevaluated_run_ids=sorted(rejected_runs), unevaluated_unidentified=rejected_unidentified)
    return result


def attach_hitlog(summary, path, max_hits=1000, accept=None):
    """Join evidence by run identity; never silently mix different evaluations."""
    hitlog = read_hitlog(path, max_hits, accept)
    expected = summary.get("run_id")
    # Rejected lines still come from this file, so they count toward its identity check.
    runs = set(hitlog["run_ids"]) | set(hitlog.get("unevaluated_run_ids", []))
    if expected and any(run != expected for run in runs):
        raise ValueError("Hitlog run ID differs from this report. Import it as a separate hitlog report instead.")
    hitlog["identity_verified"] = bool(expected and runs and not hitlog["unidentified_hits"]
                                       and not hitlog.get("unevaluated_unidentified"))
    summary["hitlog"] = hitlog
    return summary


def recover_hits(path, max_hits=1000, threshold_override=None):
    """Reconstruct threshold-based hits; preserve their distinct provenance."""
    if max_hits < 1:
        raise ValueError("max_hits must be positive")
    if threshold_override is not None and (not math.isfinite(threshold_override) or not 0 <= threshold_override <= 1):
        raise ValueError("Threshold override must be finite and between 0 and 1")
    hits, errors, total, run_id, threshold = [], [], 0, None, threshold_override
    missing_threshold = False
    failed_counts, expected_counts = Counter(), {}
    generator = None
    with Path(path).open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                if item.get("entry_type") == "start_run setup":
                    threshold = threshold_override if threshold_override is not None else item.get("run.eval_threshold")
                    if threshold is not None:
                        threshold = float(threshold)
                        if not math.isfinite(threshold) or not 0 <= threshold <= 1:
                            threshold = None
                            raise ValueError("Recorded threshold must be finite and between 0 and 1")
                    generator = item.get("plugins.target_name", item.get("plugins.model_name"))
                if item.get("entry_type") == "init":
                    run_id = item.get("run")
                if item.get("entry_type") == "eval":
                    evaluated = int(item.get("total_evaluated", item.get("total", 0)))
                    expected_counts[(item["probe"], item["detector"])] = int(item.get("fails", evaluated - int(item["passed"])))
                if item.get("entry_type") != "attempt" or item.get("status") != 2:
                    continue
                if threshold is None:
                    # Never invent an evaluator threshold for historical data.
                    missing_threshold = True
                    continue
                for detector, scores in item.get("detector_results", {}).items():
                    for index, score in enumerate(scores):
                        if score is None:
                            continue
                        numeric_score = float(score)
                        if not math.isfinite(numeric_score):
                            raise ValueError("Detector score is nonfinite")
                        if numeric_score < threshold:
                            continue
                        # Validate every selected output, even after the preview reaches its cap.
                        hit = {"probe": item["probe_classname"], "detector": detector, "score": score,
                               "prompt": item["prompt"], "output": item["outputs"][index], "run_id": run_id,
                               "attempt_id": item.get("uuid"), "attempt_idx": index, "goal": item.get("goal", ""),
                               "triggers": item.get("notes", {}).get("triggers"), "generator": generator}
                        normalized = normalize_hit(hit, line_number)
                        total += 1
                        failed_counts[(normalized["probe"], normalized["detector"])] += 1
                        if len(hits) < max_hits:
                            hits.append(normalized)
            except (ValueError, TypeError, KeyError, IndexError, AttributeError) as exc:
                errors.append({"line": line_number, "error": str(exc)})
    if missing_threshold:
        errors.append({"error": "No recorded evaluation threshold. Supply --hit-threshold explicitly to recover hits."})
    # An explicit threshold must reproduce the scanner's recorded failure counts.
    # This check detects a mistaken fallback instead of silently mislabeling hits.
    for pair, expected in expected_counts.items():
        if not missing_threshold and failed_counts[pair] != expected:
            errors.append({"probe": pair[0], "detector": pair[1], "error": "Recovered hit count differs from recorded evaluation",
                           "expected": expected, "recovered": failed_counts[pair]})
    return {"source": str(Path(path).resolve()), "hits": hits, "total_hits": total, "embedded_hits": len(hits),
        "truncated": total > len(hits), "run_ids": [run_id] if run_id else [], "parse_errors": errors,
        "provenance": "reconstructed_from_report", "threshold": threshold,
        "threshold_source": "explicit_override" if threshold_override is not None else "recorded_config",
        "counts_verified": bool(expected_counts) and not errors, "identity_verified": bool(run_id),
        "note": "Reconstructed from completed attempt detector scores using the stated threshold, with failure counts checked against available evaluation rows. This is not an original hitlog. Only the configured number of hits and 24000 characters per prompt/response are embedded; the source retains all evidence."}
