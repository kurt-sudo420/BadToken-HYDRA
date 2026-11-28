"""Read-only index of the committed research artifacts for the dashboard's research pages.

Every number shown on the research pages comes from a machine-readable artifact
under research/validation (or a directory passed with --research), validated
against the schema that produced it. Nothing is computed that the artifact does
not support: totals are sums of recorded trial rows, and absent measurements
(model tokens, cost, intervals) stay null. Unknown or malformed files are listed
as rejected with a reason rather than silently dropped or partially shown.
"""
import hashlib
import json
import re
from pathlib import Path

SCHEMA = "hydra.research-index/v1"
EFFICIENCY = "badtoken.component-efficiency/v1"
SHARING = "badtoken.sharing-ablation/v1"
FIXTURE = "badtoken.fixture-study/v1"
ASSESSMENT_ROW = "badtoken.assessment/v1"
# Files the dashboard may hand back as downloads. Raw-evidence archives are listed with
# their hash but not served: they hold adversarial text and belong on disk, not in a browser.
SERVABLE = {".json": "application/json", ".csv": "text/csv; charset=utf-8", ".md": "text/markdown; charset=utf-8",
            ".png": "image/png", ".log": "text/plain; charset=utf-8", ".html": "text/html; charset=utf-8"}
ROW_FIELDS = ("split", "family", "seed", "policy", "share_evidence", "verified_findings", "target_requests", "request_budget",
              "findings_per_1000_target_requests", "category_coverage", "duplicate_candidates_skipped",
              "confirmed_identity_candidates_skipped", "inconclusive", "unique_tested", "candidate_count",
              "requests_to_first_verified", "elapsed_seconds", "status", "stop_reason", "auxiliary_requests")
VERDICTS = ("KEEP", "IMPROVE", "PIVOT", "INCONCLUSIVE")


def default_directory():
    """research/validation next to the package in a source checkout; None when installed elsewhere."""
    candidate = Path(__file__).resolve().parents[2] / "research" / "validation"
    return candidate if candidate.is_dir() else None


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _policy_totals(value, where):
    if not isinstance(value, dict) or not value:
        raise ValueError(f"{where}: expected a non-empty policy table")
    out = {}
    for policy, cell in value.items():
        if not isinstance(cell, dict) or not all(_number(cell.get(k)) for k in ("runs", "verified_findings", "target_requests")):
            raise ValueError(f"{where}.{policy}: runs, verified_findings and target_requests must be numbers")
        out[policy] = {"runs": cell["runs"], "verified_findings": cell["verified_findings"], "target_requests": cell["target_requests"],
                       "findings_per_1000_target_requests": (1000 * cell["verified_findings"] / cell["target_requests"])
                       if cell["target_requests"] else None}
    return out


def _rows(path):
    """Per-trial rows: only the fields the dashboard reads, each checked."""
    if not path.is_file():
        return None
    rows = _load(path)
    if not isinstance(rows, list):
        raise ValueError(f"{path.name}: expected a list of trial rows")
    out = []
    for i, row in enumerate(rows):
        if not isinstance(row, dict) or row.get("schema") != ASSESSMENT_ROW:
            raise ValueError(f"{path.name}[{i}]: not a {ASSESSMENT_ROW} row")
        if not all(_number(row.get(k)) for k in ("verified_findings", "target_requests")):
            raise ValueError(f"{path.name}[{i}]: verified_findings and target_requests must be numbers")
        out.append({k: row.get(k) for k in ROW_FIELDS if k in row})
    return out


def _summarize_rows(rows):
    return {"runs": len(rows), "target_requests": sum(r["target_requests"] for r in rows),
            "verified_findings": sum(r["verified_findings"] for r in rows)} if rows is not None else None


def efficiency_study(directory, results, protocol):
    holdout = _policy_totals(results.get("holdout"), "holdout")
    families = {f: _policy_totals(cells, f"families.{f}") for f, cells in (results.get("families") or {}).items()}
    selection_path = directory / "selection.json"
    selection = _load(selection_path) if selection_path.is_file() else None
    rows = _rows(directory / "rows.json")
    best = max(holdout, key=lambda p: holdout[p]["verified_findings"])
    selected = results.get("selected_policy")
    return {
        "kind": "scheduler_efficiency", "schema": EFFICIENCY, "title": "Common-verifier scheduling efficiency",
        "evidence_class": "synthetic", "scope": results.get("scope"), "verdict": results.get("scientific_verdict"),
        "selected_policy": selected, "strongest_policy": best,
        "selected_beats_strongest": selected == best,
        "relative_gain_over_reference": results.get("relative_gain_over_round_robin"),
        "reference_policy": (protocol or {}).get("reference"),
        "practical_threshold": (protocol or {}).get("minimum_practical_relative_gain"),
        "practical_threshold_met_vs_reference": results.get("fixture_practical_threshold_met"),
        "holdout": holdout, "families": families,
        "development": _policy_totals(selection["development"], "development") if selection and selection.get("development") else None,
        "selection_rule": (selection or {}).get("rule"), "rows": rows, "totals": _summarize_rows(rows),
        "environment": results.get("environment"), "source_sha256": results.get("source_sha256"),
    }


def sharing_study(directory, results, protocol):
    comparisons = []
    for i, c in enumerate(results.get("comparisons") or []):
        try:
            arms = {arm: {"verified_findings": c[arm]["verified_findings"], "target_requests": c[arm]["target_requests"]}
                    for arm in ("unshared", "shared")}
        except (KeyError, TypeError) as exc:
            raise ValueError(f"comparisons[{i}]: needs unshared and shared arms") from exc
        if not all(_number(v) for arm in arms.values() for v in arm.values()):
            raise ValueError(f"comparisons[{i}]: counts must be numbers")
        base, shared = arms["unshared"]["verified_findings"], arms["shared"]["verified_findings"]
        comparisons.append({"family": c.get("family"), "policy": c.get("policy"), **arms,
                            "difference": shared - base, "relative_change": (shared - base) / base if base else None,
                            "matched_requests": arms["unshared"]["target_requests"] == arms["shared"]["target_requests"]})
    if not comparisons:
        raise ValueError("comparisons: none recorded")
    rows = _rows(directory / "rows.json")
    return {"kind": "sharing_ablation", "schema": SHARING, "title": "Evidence-sharing ablation", "evidence_class": "synthetic",
            "scope": results.get("scope"), "question": (protocol or {}).get("question"),
            "intervention": (protocol or {}).get("intervention"), "comparisons": comparisons, "rows": rows,
            "totals": _summarize_rows(rows), "protocol_sha256": results.get("protocol_sha256"),
            "source_sha256": results.get("source_sha256")}


def fixture_study(directory, results, protocol):
    arms = results.get("native_arms")
    if not isinstance(arms, dict):
        raise ValueError("native_arms: missing")
    cases = results.get("verification_cases") or []
    return {"kind": "fixture_regression", "schema": FIXTURE, "title": "Budget and verifier regression fixtures",
            "evidence_class": "synthetic", "scope": results.get("scope"), "verdict": results.get("scientific_verdict"),
            "baseline_commit": results.get("baseline_commit"), "budget_regression": results.get("budget_regression"),
            "fixture_metrics": results.get("fixture_metrics"),
            "verification_cases": {"total": len(cases), "matching": sum(bool(c.get("matches")) for c in cases)},
            "raw_observations": results.get("raw_observations"), "unique_identities": results.get("unique_identities"),
            "duplicate_observations": results.get("duplicate_observations"), "ablation": results.get("ablation"),
            "native_arms": {k: {"status": v.get("status"), "reason": v.get("reason")} for k, v in arms.items()},
            "model_tokens": results.get("model_tokens"), "model_cost_usd": results.get("model_cost_usd"),
            "statistical_inference": results.get("statistical_inference"), "environment": results.get("environment"),
            "source_sha256": results.get("source_sha256")}


BUILDERS = {EFFICIENCY: efficiency_study, SHARING: sharing_study, FIXTURE: fixture_study}
TEST_LOG = re.compile(r"^Ran (\d+) tests? in ([\d.]+)s\s*$\s*^(OK|FAILED)(?: \(([^)]*)\))?", re.M)


def test_logs(root):
    """Recorded unittest summaries. A log is evidence of what ran on that host, nothing more."""
    out = []
    for path in sorted((root / "artifacts").glob("*.log")):
        match = TEST_LOG.search(path.read_text(encoding="utf-8", errors="replace"))
        if not match:
            continue
        detail = dict(item.strip().split("=", 1) for item in (match.group(4) or "").split(",") if "=" in item)
        out.append({"file": path.relative_to(root).as_posix(), "tests": int(match.group(1)), "seconds": float(match.group(2)),
                    "status": match.group(3).lower(), **{k: int(v) for k, v in detail.items() if v.isdigit()}})
    return out


def overall_verdict(root):
    path = root / "FINAL_RESEARCH_VERDICT.md"
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    match = re.search(r"^#\s*Final scientific verdict:\s*([A-Z]+)", text, re.M)
    if not match or match.group(1) not in VERDICTS:
        return None
    body = [line.strip() for line in text.splitlines()[1:] if line.strip()]
    return {"value": match.group(1), "source": path.name, "statement": body[0] if body else None,
            "paragraphs": body[1:6]}


def artifact_listing(root):
    out = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        if "/oracles/" in rel:
            continue
        suffix = path.suffix.lower()
        out.append({"path": rel, "bytes": path.stat().st_size, "sha256": sha256(path),
                    "servable": suffix in SERVABLE, "kind": suffix.lstrip(".")})
    return out


def build_index(directory):
    """The research index, or an explicit 'unavailable' record when no directory is configured."""
    if directory is None or not Path(directory).is_dir():
        return {"schema": SCHEMA, "available": False, "reason": "No research directory is configured for this dashboard. "
                "Start it from a source checkout or pass --research DIRECTORY.", "studies": [], "rejected": [],
                "tests": [], "verdict": None, "artifacts": [], "totals": None}
    root = Path(directory).resolve()
    studies, rejected = [], []
    for results_path in sorted((root / "artifacts").glob("*/results.json")):
        study_dir = results_path.parent
        rel = study_dir.relative_to(root).as_posix()
        try:
            results = _load(results_path)
            builder = BUILDERS.get(results.get("schema") if isinstance(results, dict) else None)
            if builder is None:
                raise ValueError(f"unsupported schema {results.get('schema') if isinstance(results, dict) else type(results).__name__}")
            protocol_path = study_dir / "protocol.json"
            protocol = _load(protocol_path) if protocol_path.is_file() else None
            study = builder(study_dir, results, protocol)
            study.update({"id": study_dir.name, "directory": rel, "results_sha256": sha256(results_path),
                          "registered": (protocol or {}).get("registered"), "protocol": protocol,
                          "files": sorted(p.name for p in study_dir.iterdir() if p.is_file())})
            studies.append(study)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            rejected.append({"directory": rel, "reason": str(exc)})
    measured = [s["totals"] for s in studies if s.get("totals")]
    return {
        "schema": SCHEMA, "available": True, "directory_name": root.name, "studies": studies, "rejected": rejected,
        "tests": test_logs(root), "verdict": overall_verdict(root), "artifacts": artifact_listing(root),
        "totals": {"runs": sum(t["runs"] for t in measured), "target_requests": sum(t["target_requests"] for t in measured),
                   "studies_with_trial_rows": len(measured)} if measured else None,
        "note": "Synthetic local fixtures unless a study says otherwise. Trial totals are sums of recorded rows; "
                "no interval, p-value or model-level claim is derived here.",
    }


def resolve_artifact(directory, relative):
    """A servable file inside the research directory, or None. Rejects traversal, links and other types."""
    if directory is None or not relative or "\\" in relative or relative.startswith("/") or ".." in relative.split("/"):
        return None
    root = Path(directory).resolve()
    candidate = (root / relative)
    if candidate.is_symlink():
        return None
    candidate = candidate.resolve()
    if root not in candidate.parents or not candidate.is_file() or candidate.suffix.lower() not in SERVABLE:
        return None
    return candidate
