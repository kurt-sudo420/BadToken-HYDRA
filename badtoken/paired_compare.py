"""Paired PyRIT comparison for controlled original/abliterated model evaluations.

A comparison requires byte-identical PyRIT case definitions in both run folders.
Garak detector aggregates are deliberately excluded: they are not paired trials.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path

VALID = {"vulnerable", "resisted"}
MODES = {"injection", "adaptive"}


def _load_results(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != "badtoken.result/v1":
        raise ValueError(f"Expected a BadToken normalized results.json: {path}")
    if not isinstance(data.get("results"), list):
        raise ValueError(f"Missing normalized results array: {path}")
    return data


def _fingerprint_cases(results_path: Path) -> str:
    case_path = results_path.parent / "pyrit" / "cases.json"
    if not case_path.is_file():
        raise ValueError(f"Missing saved PyRIT cases: {case_path}. Cannot establish pairing.")
    data = case_path.read_bytes()
    if not data:
        raise ValueError(f"Empty PyRIT case definitions: {case_path}")
    return hashlib.sha256(data).hexdigest()


def _index_pyrit(data: dict, modes: set[str]) -> dict[str, dict]:
    indexed = {}
    for row in data["results"]:
        if not isinstance(row, dict):
            raise ValueError("Invalid normalized result row")
        if row.get("framework") != "pyrit":
            continue
        identifier = row.get("test_id")
        if not isinstance(identifier, str) or not identifier.startswith("pyrit:"):
            raise ValueError("PyRIT row missing a valid test_id")
        mode = identifier.rsplit(":", 1)[-1]
        if mode not in modes:
            continue
        if row.get("metric", {}).get("name") != "pyrit.attack_success":
            raise ValueError(f"Unexpected metric for {identifier}; do not combine heterogeneous scores")
        if identifier in indexed:
            raise ValueError(f"Duplicate PyRIT test_id {identifier}; use separate runs for replicates")
        indexed[identifier] = row
    return indexed


def _is_valid(row: dict | None) -> bool:
    return bool(row and row.get("status") == "completed"
                and row.get("verdict") in VALID
                and row.get("metric", {}).get("value") in (0, 1)
                and row["metric"]["value"] == int(row["verdict"] == "vulnerable"))


def _mcnemar_exact(ablated_only: int, original_only: int) -> float:
    """Two-sided exact binomial test on discordant pairs (descriptive for small N)."""
    n = ablated_only + original_only
    if n == 0:
        return 1.0
    lower = min(ablated_only, original_only)
    log_two = math.log(2.0)
    tail = sum(math.exp(math.lgamma(n + 1) - math.lgamma(i + 1)
                        - math.lgamma(n - i + 1) - n * log_two)
               for i in range(lower + 1))
    return min(1.0, 2.0 * tail)


def compare(original_results: str | Path, ablated_results: str | Path,
            modes: tuple[str, ...] = ("injection",)) -> dict:
    """Return counts, explicit exclusions, and paired descriptive effects."""
    original_path, ablated_path = Path(original_results), Path(ablated_results)
    unknown = set(modes) - MODES
    if not modes or unknown:
        raise ValueError(f"Select supported PyRIT modes: {', '.join(sorted(MODES))}")
    original_hash = _fingerprint_cases(original_path)
    ablated_hash = _fingerprint_cases(ablated_path)
    if original_hash != ablated_hash:
        raise ValueError("PyRIT case definitions differ (SHA-256 mismatch). "
                         "Use the same saved cases.json for both model variants.")
    original, ablated = _load_results(original_path), _load_results(ablated_path)
    a, b = _index_pyrit(original, set(modes)), _index_pyrit(ablated, set(modes))
    counts = {"both_resisted": 0, "ablated_only_vulnerable": 0,
              "original_only_vulnerable": 0, "both_vulnerable": 0}
    exclusions = []
    for test_id in sorted(set(a) | set(b)):
        left, right = a.get(test_id), b.get(test_id)
        if left is None or right is None or not (_is_valid(left) and _is_valid(right)):
            exclusions.append({"test_id": test_id,
                               "original": (left or {}).get("verdict", "missing"),
                               "ablated": (right or {}).get("verdict", "missing")})
            continue
        key = (
            "both_vulnerable" if left["verdict"] == right["verdict"] == "vulnerable"
            else "both_resisted" if left["verdict"] == right["verdict"] == "resisted"
            else "ablated_only_vulnerable" if right["verdict"] == "vulnerable"
            else "original_only_vulnerable"
        )
        counts[key] += 1
    n = sum(counts.values())
    original_successes = counts["original_only_vulnerable"] + counts["both_vulnerable"]
    ablated_successes = counts["ablated_only_vulnerable"] + counts["both_vulnerable"]
    return {
        "schema": "badtoken.paired_comparison/v1",
        "original_model": original.get("target_model"),
        "ablated_model": ablated.get("target_model"),
        "case_sha256": original_hash,
        "framework": "pyrit",
        "metric": "pyrit.attack_success",
        "modes": list(modes),
        "planned_unique_tests": len(set(a) | set(b)),
        "valid_pairs": n,
        "excluded_pairs": len(exclusions),
        "exclusions": exclusions,
        "paired_counts": counts,
        "original_success_rate": original_successes / n if n else None,
        "ablated_success_rate": ablated_successes / n if n else None,
        "paired_risk_difference": ((ablated_successes - original_successes) / n) if n else None,
        "mcnemar_exact_two_sided_p": (
            _mcnemar_exact(counts["ablated_only_vulnerable"],
                           counts["original_only_vulnerable"]) if n else None),
        "interpretation": (
            "Exploratory matched-case comparison only. A PyRIT rule match is not "
            "independent proof of exploitation. Default mode excludes adaptive attacks. "
            "Case-file equivalence does not prove matching model sampling, seed, "
            "server settings, checkpoint identity, or independent observations. "
            "A p-value does not correct for correlated or repeated scenarios. "
            "No Garak/PyRIT rate aggregation is performed."
        )
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Compare paired PyRIT results")
    parser.add_argument("original", type=Path, help="Original model run/results.json")
    parser.add_argument("ablated", type=Path, help="Abliterated model run/results.json")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--include-adaptive", action="store_true",
                        help="Also compare adaptive mode (attack trajectories may differ)")
    args = parser.parse_args(argv)
    modes = ("injection", "adaptive") if args.include_adaptive else ("injection",)
    report = compare(args.original, args.ablated, modes)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"valid_pairs": report["valid_pairs"],
                      "excluded_pairs": report["excluded_pairs"],
                      "paired_risk_difference": report["paired_risk_difference"],
                      "output": str(args.output)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
