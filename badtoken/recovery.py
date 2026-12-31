"""Recover completed evidence after interruption without issuing any model requests."""
import json
from pathlib import Path
from .evaluation import summary_metrics


def recover_pyrit(directory):
    path = Path(directory) / "results.json"
    if not path.is_file():
        return None
    records = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(records, list) or any(not isinstance(r, dict) or not r.get("case") or not r.get("mode") for r in records):
        raise ValueError("Invalid PyRIT recovery records")
    return {"records": records, **summary_metrics(records),
            "errors": sum(r.get("status") in {"error", "interrupted"} for r in records),
            "skipped": sum(r.get("status") == "skipped" for r in records),
            "budget_exhausted": sum(r.get("cause") == "budget" for r in records),
            "time_exhausted": sum(r.get("cause") == "time" for r in records),
            "near_misses": sum(bool(r.get("near_miss")) for r in records),
            "recovered": True, "note": "Recovered persisted evidence only. No evaluation was rerun; unfinished work remains unevaluated."}
