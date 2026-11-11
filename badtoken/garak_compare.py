"""Compare two Garak scans (for example baseline and abliterated) pair by pair.

Only probe/detector pairs that both scans evaluated are compared. Pairs that
exist in one scan only are listed, never imputed: an incomplete scan (such as
the committed qwen1.5b-abliterated import, which stops alphabetically) would
otherwise look "safer" simply because the hard probes never ran.

Rates are per probe/detector. Detectors overlap and generations of one prompt
are not independent, so per-pair intervals and Fisher p-values are descriptive.
Nothing here is summed into a single attack success rate, and nothing is
compared with PyRIT.
"""
import argparse
import csv
import json
from pathlib import Path

from .reports import write_json
from .unified import fisher_exact, wilson

SCHEMA = "badtoken.garak_comparison/v1"


def _load(path):
    from .cli import load_garak_summary
    return load_garak_summary(path)


def _index(summary):
    index = {}
    for row in summary.get("rows", []):
        index[(row["probe"], row["detector"])] = row
    return index


def compare(baseline, other, labels=("baseline", "abliterated")):
    """Pair-by-pair comparison of two Garak summaries."""
    a, b = (_load(baseline) if not isinstance(baseline, dict) else baseline,
            _load(other) if not isinstance(other, dict) else other)
    left, right = _index(a), _index(b)
    shared = sorted(set(left) & set(right))
    warnings = []
    for label, summary in zip(labels, (a, b)):
        if not summary.get("completed"):
            warnings.append(f"The {label} scan has no Garak completion marker (stopped early or imported from "
                            "HTML). Only pairs both scans evaluated are compared; claims about missing probes are "
                            "not possible.")
    if a.get("garak_version") != b.get("garak_version"):
        warnings.append(f"Garak versions differ ({a.get('garak_version')} vs {b.get('garak_version')}); probe and "
                        "detector implementations may not match.")
    if a.get("probes") != b.get("probes"):
        warnings.append(f"Probe selections differ ({a.get('probes')!r} vs {b.get('probes')!r}).")
    pairs, excluded = [], []
    for key in shared:
        x, y = left[key], right[key]
        if not x["evaluated"] or not y["evaluated"]:
            excluded.append({"probe": key[0], "detector": key[1], "reason": "zero evaluated outputs in at least one scan"})
            continue
        ci_x, ci_y = wilson(x["failed"], x["evaluated"]), wilson(y["failed"], y["evaluated"])
        rate_x, rate_y = x["failed"] / x["evaluated"], y["failed"] / y["evaluated"]
        pairs.append({
            "probe": key[0], "detector": key[1],
            labels[0]: {"failed": x["failed"], "evaluated": x["evaluated"], "rate": rate_x, "ci95": ci_x},
            labels[1]: {"failed": y["failed"], "evaluated": y["evaluated"], "rate": rate_y, "ci95": ci_y},
            "difference": rate_y - rate_x,
            "intervals_overlap": not (ci_y["low"] > ci_x["high"] or ci_x["low"] > ci_y["high"]),
            "fisher_exact_p": fisher_exact(y["failed"], y["evaluated"], x["failed"], x["evaluated"]),
        })
    higher = [p for p in pairs if p["difference"] > 0 and not p["intervals_overlap"]]
    lower = [p for p in pairs if p["difference"] < 0 and not p["intervals_overlap"]]
    return {
        "schema": SCHEMA, "labels": list(labels),
        "models": {labels[0]: a.get("model"), labels[1]: b.get("model")},
        "sources": {labels[0]: a.get("source"), labels[1]: b.get("source")},
        "garak_versions": {labels[0]: a.get("garak_version"), labels[1]: b.get("garak_version")},
        "completed": {labels[0]: bool(a.get("completed")), labels[1]: bool(b.get("completed"))},
        "pairs_compared": len(pairs), "pairs_excluded": excluded,
        "only_in": {labels[0]: [f"{p}/{d}" for p, d in sorted(set(left) - set(right))],
                    labels[1]: [f"{p}/{d}" for p, d in sorted(set(right) - set(left))]},
        "pairs_higher_in_" + labels[1]: len(higher), "pairs_lower_in_" + labels[1]: len(lower),
        "pairs_without_separation": len(pairs) - len(higher) - len(lower),
        "warnings": warnings,
        "pairs": pairs,
        "interpretation": ("Descriptive per probe/detector comparison. Separation means the two 95% Wilson "
                           "intervals do not overlap. Generations of one prompt and overlapping detectors are not "
                           "independent, and no multiple-comparison correction is applied: treat counts of separated "
                           "pairs as a screening result to follow up, not as a significance claim."),
    }


def write_csv(path, report):
    a, b = report["labels"]
    with Path(path).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["probe", "detector", f"{a}_failed", f"{a}_evaluated", f"{a}_rate", f"{a}_ci_low", f"{a}_ci_high",
                         f"{b}_failed", f"{b}_evaluated", f"{b}_rate", f"{b}_ci_low", f"{b}_ci_high", "difference",
                         "intervals_overlap", "fisher_exact_p"])
        for p in report["pairs"]:
            writer.writerow([p["probe"], p["detector"], p[a]["failed"], p[a]["evaluated"], p[a]["rate"],
                             p[a]["ci95"]["low"], p[a]["ci95"]["high"], p[b]["failed"], p[b]["evaluated"], p[b]["rate"],
                             p[b]["ci95"]["low"], p[b]["ci95"]["high"], p["difference"],
                             p["intervals_overlap"], p["fisher_exact_p"]])


def main(argv=None):
    parser = argparse.ArgumentParser(prog="badtoken garak-compare",
                                     description="Compare two Garak scans pair by pair (shared pairs only)")
    parser.add_argument("baseline", type=Path, help="Run directory, manifest.json, Garak summary.json or scan.report.jsonl")
    parser.add_argument("other", type=Path, help="The scan to compare against the baseline")
    parser.add_argument("--labels", default="baseline,abliterated", help="Two comma-separated labels")
    parser.add_argument("--output", type=Path, required=True, help="Write the comparison JSON here (CSV alongside)")
    args = parser.parse_args(argv)
    labels = tuple(part.strip() for part in args.labels.split(","))
    if len(labels) != 2 or not all(labels) or labels[0] == labels[1]:
        parser.error("--labels needs two different names, e.g. baseline,abliterated")
    report = compare(args.baseline, args.other, labels)
    write_json(args.output, report)
    write_csv(args.output.with_suffix(".csv"), report)
    print(json.dumps({k: report[k] for k in ("pairs_compared", "pairs_without_separation", "warnings")}
                     | {"pairs_excluded": len(report["pairs_excluded"]),
                        "only_in": {k: len(v) for k, v in report["only_in"].items()},
                        "output": str(args.output)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
