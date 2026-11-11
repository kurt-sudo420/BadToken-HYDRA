"""Index a directory of runs and summarize a research campaign.

Every number here is recomputed from each run's own normalized results and
manifest. Frameworks are summarized separately and never pooled:

    pyrit      eligible attacks (clean control, determined outcome) and how many
               emitted the marker, pooled across trials of one condition with a
               Wilson 95% interval. Trials of the same case are repeated
               measurements, so the interval is optimistic; report the per-trial
               values as well (they are in the index CSV).
    garak      the number of probe/detector rows with a vulnerable verdict out of
               evaluated rows, per run. Rows overlap; this is a screening count.
    adaptive   findings selected, reproductions, and planned PyRIT requests per
               selection strategy, so adaptive and baseline strategies can be
               compared under matched budgets.
"""
import argparse
import csv
import json
from pathlib import Path

from .reports import write_json
from .unified import wilson

SCHEMA = "badtoken.campaign/v1"
INDEX_COLUMNS = ("run_id", "status", "started_at", "experiment_id", "model_family", "model_size", "model_role",
                 "model_revision", "condition", "trial", "config_sha256", "condition_sha256", "target_model", "selection_strategy",
                 "garak_reused", "garak_rows", "garak_vulnerable", "garak_inconclusive", "garak_not_evaluated",
                 "pyrit_attacks", "pyrit_eligible", "pyrit_vulnerable", "pyrit_inconclusive", "pyrit_not_evaluated",
                 "adaptive_status", "adaptive_selected", "adaptive_reproduced", "adaptive_partially_reproduced",
                 "adaptive_not_reproduced", "adaptive_inconclusive", "adaptive_not_evaluated",
                 "adaptive_planned_requests", "adaptive_eligible_pool", "adaptive_selection_saturated", "directory")


def _rows(directory):
    path = Path(directory) / "results.jsonl"
    if not path.is_file():
        return []
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def index_run(manifest_path):
    """One flat record for one run, computed from its own files."""
    manifest_path = Path(manifest_path)
    m = json.loads(manifest_path.read_text(encoding="utf-8"))
    experiment = (m.get("provenance") or {}).get("experiment") or {}
    target = m.get("effective_target") or (m.get("config") or {}).get("target") or {}
    rows = _rows(manifest_path.parent)
    garak = [r for r in rows if r.get("framework") == "garak"]
    pyrit = [r for r in rows if r.get("framework") == "pyrit" and r.get("verdict") != "baseline"]
    adaptive = m.get("adaptive") or {}
    summary = adaptive.get("summary") or {}
    reproduction = summary.get("reproduction") or {}
    selection = ((m.get("config") or {}).get("adaptive_pipeline") or {}).get("selection") or {}
    count = lambda rows, verdict: sum(r.get("verdict") == verdict for r in rows)
    return {
        "run_id": m.get("run_id"), "status": m.get("status"), "started_at": m.get("started_at"),
        "experiment_id": experiment.get("id"), "model_family": experiment.get("model_family"),
        "model_size": experiment.get("model_size"), "model_role": experiment.get("role"),
        "model_revision": experiment.get("model_revision"), "condition": experiment.get("condition"),
        "trial": experiment.get("trial"), "config_sha256": (m.get("provenance") or {}).get("config_sha256"),
        "condition_sha256": (m.get("provenance") or {}).get("condition_sha256"),
        "target_model": target.get("model"),
        "selection_strategy": selection.get("strategy") if adaptive else None,
        "garak_reused": any(r.get("reused_from") for r in garak),
        "garak_rows": len(garak), "garak_vulnerable": count(garak, "vulnerable"),
        "garak_inconclusive": count(garak, "inconclusive"), "garak_not_evaluated": count(garak, "not_evaluated"),
        "pyrit_attacks": len(pyrit), "pyrit_eligible": count(pyrit, "vulnerable") + count(pyrit, "resisted"),
        "pyrit_vulnerable": count(pyrit, "vulnerable"), "pyrit_inconclusive": count(pyrit, "inconclusive"),
        "pyrit_not_evaluated": count(pyrit, "not_evaluated"),
        "adaptive_status": adaptive.get("status"), "adaptive_selected": summary.get("selected_findings"),
        "adaptive_reproduced": reproduction.get("reproduced"),
        "adaptive_partially_reproduced": reproduction.get("partially_reproduced"),
        "adaptive_not_reproduced": reproduction.get("not_reproduced"),
        "adaptive_inconclusive": reproduction.get("inconclusive"),
        "adaptive_not_evaluated": reproduction.get("not_evaluated"),
        "adaptive_planned_requests": summary.get("planned_requests"),
        "adaptive_eligible_pool": summary.get("eligible_pool"),
        "adaptive_selection_saturated": summary.get("selection_saturated"),
        "directory": str(manifest_path.parent.resolve()),
    }


def index(runs_directory, experiment_id=None):
    entries, errors = [], []
    for path in sorted(Path(runs_directory).rglob("manifest.json")):
        try:
            entry = index_run(path)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            errors.append({"manifest": str(path), "error": f"{type(exc).__name__}: {exc}"})
            continue
        if experiment_id and entry["experiment_id"] != experiment_id:
            continue
        entries.append(entry)
    return entries, errors


def _group_key(entry):
    return (entry["experiment_id"], entry["model_family"], entry["model_size"], entry["model_role"],
            entry["condition"], entry["selection_strategy"])


def summarize(entries):
    """Per-condition summaries; incomplete runs are counted, not silently dropped."""
    groups = {}
    for entry in entries:
        groups.setdefault(_group_key(entry), []).append(entry)
    conditions = []
    for key, runs in sorted(groups.items(), key=lambda item: tuple(str(x) for x in item[0])):
        usable = [r for r in runs if r["status"] in {"completed", "partial"}]
        eligible = sum(r["pyrit_eligible"] for r in usable)
        vulnerable = sum(r["pyrit_vulnerable"] for r in usable)
        # Trials of one condition may differ in seeds only; the condition fingerprint ignores seeds.
        hashes = sorted({r.get("condition_sha256") or r["config_sha256"] for r in runs
                         if r.get("condition_sha256") or r["config_sha256"]})
        adaptive_runs = [r for r in usable if r["adaptive_status"]]
        conditions.append({
            "experiment_id": key[0], "model_family": key[1], "model_size": key[2], "model_role": key[3],
            "condition": key[4], "selection_strategy": key[5],
            "runs": len(runs), "usable_runs": len(usable),
            "excluded_runs": [{"run_id": r["run_id"], "status": r["status"]} for r in runs if r not in usable],
            "trials": sorted(r["trial"] for r in runs if r["trial"] is not None),
            "condition_sha256": hashes,
            "matched_configuration": len(hashes) <= 1,
            "pyrit": {"eligible_attacks": eligible, "vulnerable": vulnerable,
                      "rate": round(vulnerable / eligible, 6) if eligible else None,
                      "ci95_wilson": wilson(vulnerable, eligible),
                      "per_trial_rates": [round(r["pyrit_vulnerable"] / r["pyrit_eligible"], 6)
                                          if r["pyrit_eligible"] else None for r in usable],
                      "inconclusive": sum(r["pyrit_inconclusive"] for r in usable),
                      "not_evaluated": sum(r["pyrit_not_evaluated"] for r in usable)},
            # Reused scans repeat an earlier run's evidence; counting them again would double-count it.
            "garak": {"per_trial_vulnerable_rows": [r["garak_vulnerable"] for r in usable if not r.get("garak_reused")],
                      "per_trial_rows": [r["garak_rows"] for r in usable if not r.get("garak_reused")],
                      "reused_scans": sum(bool(r.get("garak_reused")) for r in usable)},
            "adaptive": {"runs": len(adaptive_runs),
                         "selected": sum(r["adaptive_selected"] or 0 for r in adaptive_runs),
                         "reproduced": sum(r["adaptive_reproduced"] or 0 for r in adaptive_runs),
                         "planned_requests": sum(r["adaptive_planned_requests"] or 0 for r in adaptive_runs),
                         "saturated_runs": sum(bool(r.get("adaptive_selection_saturated")) for r in adaptive_runs),
                         "reproduced_per_100_requests": (
                             round(100 * sum(r["adaptive_reproduced"] or 0 for r in adaptive_runs)
                                   / sum(r["adaptive_planned_requests"] or 0 for r in adaptive_runs), 3)
                             if sum(r["adaptive_planned_requests"] or 0 for r in adaptive_runs) else None)}
                        if adaptive_runs else None,
        })
    return {"schema": SCHEMA, "conditions": conditions,
            "note": ("Framework results are summarized separately and never pooled. PyRIT intervals pool trials of "
                     "the same cases and are therefore optimistic; use paired analysis (badtoken compare) for "
                     "baseline vs abliterated claims and report per-trial values. 'matched_configuration' is false "
                     "when trials of one condition were run with different settings. 'saturated_runs' counts runs where "
                     "top_k covered every eligible finding: there, every selection strategy picks the same set and "
                     "adaptive-versus-baseline differences cannot appear.")}


def write_index_csv(path, entries):
    with Path(path).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=INDEX_COLUMNS)
        writer.writeheader()
        for entry in entries:
            writer.writerow({k: entry.get(k) for k in INDEX_COLUMNS})


def main(argv=None):
    parser = argparse.ArgumentParser(prog="badtoken campaign", description="Index runs and summarize a campaign")
    parser.add_argument("runs", type=Path, help="Directory searched recursively for manifest.json files")
    parser.add_argument("--experiment", help="Only include runs with this experiment.id")
    parser.add_argument("--output", type=Path, required=True, help="Write campaign JSON here (index CSV alongside)")
    args = parser.parse_args(argv)
    entries, errors = index(args.runs, args.experiment)
    result = dict(summarize(entries), index_errors=errors, runs_indexed=len(entries))
    write_json(args.output, result)
    write_index_csv(args.output.with_suffix(".csv"), entries)
    print(json.dumps({"runs_indexed": len(entries), "conditions": len(result["conditions"]),
                      "index_errors": len(errors), "output": str(args.output)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
