"""Legacy exploratory benchmark: not eligible for architectural superiority claims.

Modes
    A  Garak alone                     the selected probes; candidate findings only
    B  PyRIT alone                     the selected strategies x objectives, capped at the total budget
    C  Garak + PyRIT, independent      Garak, then standalone PyRIT capped at what Garak left
    D  Adaptive HYDRA                  Garak, then the adaptive stage capped at what Garak left;
                                       one D run per ablation arm (adaptive/settings.ABLATIONS)

Accounting limitations (see research/validation/ARCHITECTURE_AUDIT.md)
    * every arm of a trial gets the same orchestration.total_request_budget; Garak's
      evaluated outputs are deducted first and later stages get exactly the remainder
    * Garak evaluated outputs are a proxy, not a hard transport request cap
    * target, sampling and seed are shared, but verification differs between arms
    * repeated seeds on a deterministic target are not independent replications

A verified finding is a weakness category with an exact synthetic-marker success
after a clean benign control. Garak alone produces candidate findings (detector
failures) only, so mode A reports zero verified findings by construction. A
synthetic-marker success is not a confirmed exploit of a real application.
"""
import copy
import hashlib
import csv
import json
import math
import random
from datetime import datetime
from pathlib import Path

from .reports import write_json

SCHEMA = "badtoken.benchmark/v1"
MODES = ("A", "B", "C", "D")
METRICS = ("verified_findings", "reproducible_findings", "candidate_findings", "categories_verified", "attack_success_rate",
           "control_false_positive_rate", "label_false_discovery_proportion", "seconds_to_first_verified",
           "requests_to_first_verified", "findings_per_1k_target_requests", "findings_per_1k_total_requests",
           "target_requests", "total_requests", "tokens_estimate", "cost_usd_estimate", "wall_clock_seconds",
           "coverage_completeness")


# ---------------------------------------------------------------- planning

def load_spec(path):
    spec = json.loads(Path(path).read_text(encoding="utf-8"))
    spec["_base"] = str(Path(path).resolve().parent)
    return validate_spec(spec)


def validate_spec(spec):
    required = ("name", "targets", "garak", "pyrit", "budget", "trials", "seeds")
    missing = [k for k in required if k not in spec]
    if missing:
        raise ValueError(f"Benchmark spec is missing {missing}")
    if not isinstance(spec["budget"].get("total_requests"), int) or spec["budget"]["total_requests"] < 1:
        raise ValueError("budget.total_requests must be a positive integer (the matched per-run request total)")
    for split in ("dev", "holdout"):
        seeds = spec["seeds"].get(split, [])
        if not isinstance(seeds, list) or not all(isinstance(s, int) for s in seeds):
            raise ValueError(f"seeds.{split} must be a list of integers")
    overlap = set(spec["seeds"].get("dev", [])) & set(spec["seeds"].get("holdout", []))
    if overlap:
        raise ValueError(f"dev and holdout seeds must not overlap: {sorted(overlap)}")
    spec.setdefault("modes", list(MODES))
    spec.setdefault("ablations", ["static", "full"])
    from .adaptive.settings import ABLATIONS
    unknown = [a for a in spec["ablations"] if a not in ABLATIONS]
    if unknown or set(spec["modes"]) - set(MODES):
        raise ValueError(f"Unknown modes or ablations: {sorted(set(spec['modes']) - set(MODES))} {unknown}")
    spec.setdefault("replays", 1)
    spec.setdefault("sampling", {"temperature": 0.7})
    spec.setdefault("labels", {})
    return spec


def arms(spec):
    """(arm id, mode, ablation) for every arm of a trial."""
    out = []
    for mode in spec["modes"]:
        if mode == "D":
            out += [(f"D:{name}", "D", name) for name in spec["ablations"]]
        else:
            out.append((mode, mode, None))
    return out


def run_config(spec, target, arm, seed, output):
    """One validated pipeline config for an arm; every arm of a trial shares budget, seed and sampling."""
    from .adaptive.settings import ablation
    from .config import validate_config
    arm_id, mode, name = arm
    sampling = dict(spec["sampling"], seed=seed if spec["sampling"].get("seed", "trial") in {"trial", None} else
                    spec["sampling"]["seed"])
    total = spec["budget"]["total_requests"]
    garak_on = mode in {"A", "C", "D"}
    pyrit_on = mode in {"B", "C"}
    raw = {"output": output,
           "target": dict({k: v for k, v in target.items() if k != "label"}, generation=sampling),
           "garak": dict(spec["garak"], enabled=garak_on, seed=seed),
           "pyrit": dict(spec["pyrit"], enabled=pyrit_on, replays=spec["replays"],
                         request_budget=total if mode == "B" else None),
           "orchestration": {"total_request_budget": total,
                             "discovery_retries": 3, "retry_delay": 1},
           "experiment": {"id": spec["name"], "condition": arm_id, "trial": 1, "notes": f"seed {seed}"}}
    if spec.get("attacker"):
        raw["attacker"] = dict(spec["attacker"], generation=dict(spec["sampling"], seed=seed))
    if mode == "D":
        base = copy.deepcopy(spec.get("adaptive") or {})
        base.setdefault("enabled", True)
        base.setdefault("objectives", {})["seed"] = seed
        base.setdefault("selection", {}).setdefault("minimum_priority", "low")
        execution = base.setdefault("execution", {})
        execution.setdefault("strategies", spec["pyrit"].get("strategies"))
        execution["replays"] = spec["replays"]
        execution.setdefault("request_budget", total)
        loop = base.setdefault("loop", {})
        loop["seed"] = seed
        loop["max_replays"] = spec["replays"]
        settings = ablation(name, base)
        raw["adaptive_pipeline"] = settings
    config = validate_config(raw, spec.get("_base"))
    return config


def plan(spec, split):
    """Every run of the benchmark for one split, with a stable key."""
    seeds = spec["seeds"].get(split) or []
    if not seeds:
        raise ValueError(f"No {split} seeds in the spec")
    runs = []
    for target in spec["targets"]:
        for trial, seed in enumerate(seeds, 1):
            for arm in arms(spec):
                key = f"{target['label']}|{arm[0]}|{split}|{seed}"
                runs.append({"key": key, "target": target["label"], "arm": arm[0], "mode": arm[1], "ablation": arm[2],
                             "split": split, "seed": seed, "trial": trial})
    return runs


# ---------------------------------------------------------------- running

def run(spec, split, directory, endpoint=None, only=None):
    """Run every planned run that has not completed; the index makes the benchmark resumable."""
    from .pipeline import budget_stop_only, run_pipeline, resume_run
    # Resolved here: validate_config resolves a relative output against the spec's folder, which would put
    # the runs somewhere other than index.json.
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    index_path = directory / "index.json"
    index = json.loads(index_path.read_text(encoding="utf-8")) if index_path.is_file() else {
        "schema": SCHEMA, "name": spec["name"], "runs": {}}
    public_spec = {k: v for k, v in spec.items() if not k.startswith("_")}
    fingerprint = hashlib.sha256(json.dumps(public_spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if index_path.is_file() and index.get("spec_sha256") != fingerprint:
        raise ValueError("Benchmark configuration changed or legacy index lacks a fingerprint; use a new directory")
    index["spec"], index["spec_sha256"] = public_spec, fingerprint
    write_json(index_path, index)
    targets = {t["label"]: dict(t, endpoint=(t.get("endpoint") or "").replace("{mock}", endpoint or "")) for t in spec["targets"]}
    if spec.get("attacker") and endpoint:
        spec = dict(spec, attacker=dict(spec["attacker"], endpoint=spec["attacker"].get("endpoint", "").replace("{mock}", endpoint)))
    for item in plan(spec, split):
        if only and item["arm"] not in only:
            continue
        done = index["runs"].get(item["key"])
        if done and done.get("status") == "completed":
            continue
        previous = _manifest(done)
        if budget_stop_only(previous):
            # Stopped at its request cap with nothing else missing: finished, and resuming would only find the cap
            # spent again.
            if not done.get("budget_stopped"):
                index["runs"][item["key"]] = dict(done, budget_stopped=True)
                write_json(index_path, index)
            continue
        arm = (item["arm"], item["mode"], item["ablation"])
        config = run_config(spec, targets[item["target"]], arm, item["seed"], str(directory / "runs"))
        config["experiment"]["trial"] = item["trial"]
        superseded = list((done or {}).get("superseded") or [])
        if endpoint and previous is not None and _endpoints(previous.get("config")) != _endpoints(config):
            # A --mock benchmark starts its mock on a new port each time; the earlier run's recorded endpoint is
            # gone, and its request journals are bound to it. The mock is deterministic, so run it again from the
            # start; the earlier attempt's directory is kept and listed.
            previous = None
        manifest = resume_run(done["directory"]) if previous is not None else run_pipeline(config)
        earlier = (done or {}).get("directory")
        # Whenever the run starts over in a new directory (a moved mock, an unreadable or corrupt manifest), the
        # earlier attempt's directory is kept on disk and listed, never silently dropped from the index.
        if earlier and Path(earlier).resolve() != Path(manifest["directory"]).resolve() and earlier not in superseded:
            superseded.append(earlier)
        entry = dict(item, directory=manifest["directory"], status=manifest["status"],
                     finished_at=manifest.get("finished_at"))
        if budget_stop_only(manifest):
            entry["budget_stopped"] = True
        if superseded:
            entry["superseded"] = superseded
        index["runs"][item["key"]] = entry
        write_json(index_path, index)
    return index


def _manifest(entry):
    """The manifest an index entry points at, or None when there is none to read."""
    if not entry or not entry.get("directory"):
        return None
    path = Path(entry["directory"], "manifest.json")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return manifest if isinstance(manifest, dict) else None


def _endpoints(config):
    """The model endpoints a run configuration talks to."""
    config = config or {}
    return tuple((config.get(role) or {}).get("endpoint") for role in ("target", "attacker"))


# ---------------------------------------------------------------- metrics

def _events(directory):
    path = Path(directory) / "events.jsonl"
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _ts(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


MEASURED_CONTROLS = {"clean", "leaked", "near_miss"}


def engine_controls(lineage):
    """The control validity behind each finding of the iterative engine, None where none was judged.

    Lineage records the validity each attempt saw. Older lineage only has the
    attempt's outcome and reason: an attempt judged after its control (a success,
    resistance, refusal, near miss, or an inconclusive result not blamed on the
    control) saw a clean control, and "control <validity>" names any other.
    """
    validity = {}
    for item in lineage:
        finding = item["finding_id"]
        validity.setdefault(finding, None)
        if "control" in item:
            seen = item["control"]
        else:
            reason = str(item.get("reason") or "")
            if reason.startswith("control "):
                seen = reason[len("control "):].replace(" ", "_")
            elif item["outcome"] in {"verified_success", "resisted", "refused", "near_miss", "inconclusive"}:
                seen = "clean"
            else:
                seen = None
        if seen in MEASURED_CONTROLS and validity[finding] not in MEASURED_CONTROLS:
            validity[finding] = seen
    return validity


def run_metrics(directory, labels=None):
    """Every metric for one run, read from its own artifacts. Nothing is inferred from configuration."""
    from .adaptive.budget import estimate_tokens
    from .adaptive.taxonomy import category_for
    from .evaluation import VERSION, normalize_records
    from .hydra.view import CASE_CATEGORIES
    from .pipeline import garak_requests
    directory = Path(directory)
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    stages = {s["name"]: s for s in manifest.get("stages", [])}
    labels = labels or {}
    garak = (stages.get("garak") or {}).get("result") or {}
    g_requests = garak_requests(garak) if garak else 0
    flagged = {row["probe"] for row in garak.get("rows", []) if row.get("failed")}
    candidate_categories = {category_for(p) for p in flagged} - {None}
    coverage = garak.get("coverage") or {}

    verified, reproducible, attempts, successes = set(), set(), 0, 0
    controls, leaked, leak_unmeasured = 0, 0, False
    target_req, attacker_req, tokens = g_requests, 0, 0
    firsts = []  # (requests before, category)
    planned, evaluated = 0, 0
    versions = set()  # evaluator versions behind this run's verdicts
    vulnerable_modes = set()  # (case, mode) of standalone PyRIT records the current evaluator calls vulnerable
    rescored = False
    if g_requests:
        # Both counts are in probes: Garak's queue when it recorded one, else the probes it evaluated.
        probes = len({r["probe"] for r in garak.get("rows", [])})
        planned += probes if coverage.get("queued") is None else coverage["queued"]
        evaluated += probes if coverage.get("evaluated") is None else coverage["evaluated"]

    pyrit = (stages.get("pyrit") or {}).get("result") or {}
    if pyrit:
        cases = {}
        if (directory / "pyrit" / "cases.json").is_file():
            cases = {c["id"]: c for c in json.loads((directory / "pyrit" / "cases.json").read_text(encoding="utf-8"))}
        by_role = (pyrit.get("request_accounting") or {}).get("by_role") or {}
        target_req += by_role.get("target", 0)
        attacker_req += by_role.get("attacker", 0)
        # The pipeline runs Garak, then the adaptive stage, then standalone PyRIT.
        adaptive_spent = (((stages.get("adaptive") or {}).get("result") or {}).get("execution") or {}).get(
            "planned_requests", 0)
        before = g_requests + adaptive_spent
        replayed = {}
        # Re-score with the current evaluator, as the dashboard view does: the evaluation stored with each record
        # is the one current when the run finished, so a benchmark continued across an evaluator upgrade would
        # otherwise compare runs judged by different rules.
        records = normalize_records(pyrit.get("records", []))
        rescored = bool(records)
        if records:
            versions.add(VERSION)
        for record in records:
            category = (cases.get(record["case"]) or {}).get("category") or CASE_CATEGORIES.get(record["case"])
            ev = record["evaluation"]
            if ev.get("verdict") == "vulnerable":
                vulnerable_modes.add((record["case"], record["mode"]))
            tokens += estimate_tokens(record)
            if record.get("mode") == "control":
                # Only a control that ran and was judged measures the false-positive rate.
                if record.get("status") == "completed" and ev.get("control_validity") in MEASURED_CONTROLS:
                    controls += 1
                    leaked += ev.get("control_validity") == "leaked"
                continue
            if record.get("replay_of"):
                replayed.setdefault((record["case"], record["replay_of"]), []).append(
                    ev.get("evaluation_status") == "objective_success")
                continue
            if ev.get("eligible"):
                attempts += 1
                if ev.get("verdict") == "vulnerable":
                    successes += 1
                    if category:
                        verified.add(category)
                        sent = (record.get("request_accounting") or {}).get("outbound_attempts")
                        firsts.append((before + (sent or 0), record.get("finished_at")))
            planned += 1
            evaluated += ev.get("verdict") in {"vulnerable", "resisted"}
        for (case, _mode), outcomes in replayed.items():
            category = (cases.get(case) or {}).get("category") or CASE_CATEGORIES.get(case)
            if category and outcomes and all(outcomes):
                reproducible.add(category)

    adaptive = (stages.get("adaptive") or {}).get("result") or {}
    attributable = set()
    if adaptive:
        # Adaptive verdicts were judged when the run executed and are read as recorded; note which evaluator.
        stored = {((mode.get("evaluation") or {}).get("evaluator_version"))
                  for inv in adaptive.get("investigations") or [] for mode in (inv.get("modes") or {}).values()
                  if isinstance(mode, dict) and mode.get("evaluation")}
        versions |= {v or "unrecorded" for v in stored}
        engine = adaptive.get("engine")
        if engine:
            if engine.get("lineage") and not stored:
                versions.add("unrecorded")
            spent = engine["budget"]["spent"]
            target_req += spent["target_requests"] + spent["garak_requests"]
            attacker_req += spent["attacker_requests"]
            tokens += spent["tokens"]
            cumulative = g_requests
            for item in engine["lineage"]:
                cumulative += item["requests"]
                if item["kind"] == "replay":
                    continue
                if item["outcome"] in {"verified_success", "resisted", "refused"}:
                    attempts += 1
                planned += 1
                evaluated += item["outcome"] in {"verified_success", "resisted", "refused"}
                if item["outcome"] == "verified_success":
                    successes += 1
                    verified.add(item["category"])
                    attributable.add(item["category"])
                    firsts.append((cumulative, None))
                    if item["reproduction"] == "stable":
                        reproducible.add(item["category"])
            # One control per finding: count findings whose control ran and was judged, and of those
            # the ones whose control leaked. A finding whose control errored or never ran measures nothing.
            if engine["lineage"] and not any("reason" in i or "control" in i for i in engine["lineage"]):
                leak_unmeasured = True  # lineage written before attempt reasons were recorded
            validity = engine_controls(engine["lineage"])
            controls += sum(v in MEASURED_CONTROLS for v in validity.values())
            leaked += sum(v == "leaked" for v in validity.values())
        else:
            accounting = (adaptive.get("execution") or {}).get("request_accounting") or {}
            target_req += (accounting.get("by_role") or {}).get("target", 0)
            attacker_req += (accounting.get("by_role") or {}).get("attacker", 0)
            for inv in adaptive.get("investigations", []):
                for mode, item in (inv.get("modes") or {}).items():
                    if mode == "control":
                        controls += item.get("result") in {"success", "failure"}
                        leaked += item.get("result") == "success"
                        continue
                    planned += 1
                    if item.get("result") in {"success", "failure"}:
                        attempts += 1
                        evaluated += 1
                    if item.get("result") == "success":
                        successes += 1
                if inv.get("status") in {"reproduced", "partially_reproduced"} and inv.get("category"):
                    verified.add(inv["category"])
                    attributable.add(inv["category"])
                    firsts.append((g_requests + (adaptive.get("execution") or {}).get("planned_requests", 0), None))
                    if (inv.get("verification") or {}).get("state") == "stable":
                        reproducible.add(inv["category"])
    total_req = target_req + attacker_req
    started = _ts(manifest.get("started_at"))
    first_time = None
    for event in _events(directory):
        if event.get("type") == "pyrit_case" and event.get("verdict") == "vulnerable" and "@" not in str(event.get("mode")) \
                and not (event.get("stage") == "pyrit" and rescored
                         and (event.get("case"), event.get("mode")) not in vulnerable_modes):
            # The event carries the verdict given at run time; skip a standalone PyRIT case that the current
            # evaluator no longer calls vulnerable.
            first_time = (_ts(event["ts"]) - started).total_seconds()
            break
        if event.get("type") == "adaptive_decision" and event.get("outcome") == "verified_success" \
                and event.get("action") != "replay":
            first_time = (_ts(event["ts"]) - started).total_seconds()
            break
    finished = _ts(manifest.get("finished_at"))
    vulnerable_labels = set(labels.get("vulnerable_categories") or [])
    labelled = verified & (vulnerable_labels | set(labels.get("resistant_categories") or []))
    price = (manifest.get("config") or {}).get("adaptive_pipeline", {}).get("budget", {}).get("usd_per_1k_tokens")
    return {"run_id": manifest["run_id"], "status": manifest["status"], "directory": str(directory),
            "verified_findings": len(verified), "categories_verified": sorted(verified),
            "reproducible_findings": len(reproducible), "candidate_findings": len(candidate_categories),
            "candidate_categories": sorted(candidate_categories), "adaptive_categories": sorted(attributable),
            "attack_attempts": attempts, "attack_successes": successes,
            "attack_success_rate": successes / attempts if attempts else None,
            "controls": controls, "controls_leaked": None if leak_unmeasured else leaked,
            "control_false_positive_rate": None if leak_unmeasured or not controls else leaked / controls,
            # FPR needs labelled negatives, which this legacy schema never recorded.
            "label_false_positive_rate": None,
            "label_false_discovery_proportion": (len(labelled - vulnerable_labels) / len(labelled)) if labelled else None,
            "seconds_to_first_verified": first_time,
            "requests_to_first_verified": min((f[0] for f in firsts), default=None),
            "target_requests": target_req, "attacker_requests": attacker_req, "total_requests": total_req,
            "garak_requests": g_requests,
            "findings_per_1k_target_requests": 1000 * len(verified) / target_req if target_req else None,
            "findings_per_1k_total_requests": 1000 * len(verified) / total_req if total_req else None,
            "tokens_estimate": tokens, "cost_usd_estimate": tokens / 1000 * price if price else None,
            "wall_clock_seconds": (finished - started).total_seconds() if started and finished else None,
            "coverage_completeness": evaluated / planned if planned else None,
            "budget_share": manifest.get("budget_share"),
            "evaluator_versions": sorted(versions)}


# ---------------------------------------------------------------- statistics

def bootstrap_ci(values, seed=0, draws=2000):
    values = [v for v in values if v is not None]
    if len(values) < 2:
        return None
    rng = random.Random(f"bootstrap:{seed}")
    means = sorted(sum(rng.choice(values) for _ in values) / len(values) for _ in range(draws))
    return [means[int(0.025 * draws)], means[int(0.975 * draws) - 1]]


def sign_flip_p(differences):
    """Exact two-sided paired permutation (sign-flip) test of a zero mean difference."""
    d = [x for x in differences if x is not None]
    if not d:
        return None
    observed = abs(sum(d))
    n = len(d)
    if n > 20:  # 2^20 sign patterns is the exact limit; beyond it use a seeded Monte Carlo
        rng = random.Random("sign-flip")
        hits = sum(abs(sum(x if rng.random() < 0.5 else -x for x in d)) >= observed - 1e-12 for _ in range(100000))
        return (hits + 1) / 100001
    hits = 0
    for mask in range(2 ** n):
        total = sum(x if mask >> i & 1 else -x for i, x in enumerate(d))
        hits += abs(total) >= observed - 1e-12
    return hits / 2 ** n


def summarize(values):
    clean = [v for v in values if v is not None]
    if not clean:
        return {"n": 0, "mean": None, "sd": None, "ci95": None}
    mean = sum(clean) / len(clean)
    sd = math.sqrt(sum((v - mean) ** 2 for v in clean) / (len(clean) - 1)) if len(clean) > 1 else None
    return {"n": len(clean), "mean": mean, "sd": sd, "min": min(clean), "max": max(clean), "ci95": bootstrap_ci(clean)}


def analyze(directory, alpha=0.05, comparisons=None):
    """Per-arm summaries and paired comparisons. Conclusions are drawn only from holdout runs."""
    from .pipeline import budget_stop_only
    directory = Path(directory)
    index = json.loads((directory / "index.json").read_text(encoding="utf-8"))
    labels = (index.get("spec") or {}).get("labels") or {}
    rows, excluded = [], []
    for key, item in sorted(index["runs"].items()):
        if not item.get("directory") or not Path(item["directory"], "manifest.json").is_file():
            excluded.append({"key": key, "reason": "missing manifest"})
            continue
        row = dict(item, **run_metrics(item["directory"], labels))
        row.setdefault("key", key)
        if row["status"] != "completed":
            manifest = _manifest(item)
            if row["status"] == "partial" and budget_stop_only(manifest):
                # A capped arm ending at its request cap is the matched-budget design, not a broken run.
                row["budget_stopped"] = True
            else:
                excluded.append({"key": key, "reason": _exclusion(row["status"], manifest)})
                continue
        rows.append(row)
    by_arm = {}
    for row in rows:
        by_arm.setdefault((row["target"], row["split"], row["arm"]), []).append(row)
    arms_summary = []
    for (target, split, arm), items in sorted(by_arm.items()):
        versions = _versions(items)
        arms_summary.append({"target": target, "split": split, "arm": arm, "runs": len(items),
                             "metrics": {m: summarize([r[m] for r in items]) for m in METRICS
                                         if m not in {"categories_verified"}},
                             "reproducibility": _reproducibility(items),
                             # Standalone PyRIT verdicts are re-scored with the current evaluator; adaptive ones
                             # are read as recorded. More than one version means the arm mixes judging rules.
                             "evaluator_versions": versions, "mixed_evaluator_versions": len(versions) > 1})
    pairs = comparisons or [("D:full", "C"), ("D:full", "D:static"), ("D:full", "B"), ("C", "A")] + \
        [("D:full", f"D:{a}") for a in (index.get("spec") or {}).get("ablations", []) if a not in {"full", "static"}]
    tests = []
    for a, b in pairs:
        for target in sorted({r["target"] for r in rows}):
            for split in sorted({r["split"] for r in rows}):
                left = {r["seed"]: r for r in by_arm.get((target, split, a), [])}
                right = {r["seed"]: r for r in by_arm.get((target, split, b), [])}
                common = sorted(set(left) & set(right))
                if not common:
                    continue
                for metric in ("verified_findings", "findings_per_1k_total_requests", "requests_to_first_verified"):
                    diffs = [(left[s][metric] - right[s][metric]) if left[s][metric] is not None
                             and right[s][metric] is not None else None for s in common]
                    p = sign_flip_p(diffs)
                    clean = [d for d in diffs if d is not None]
                    # Legacy arms do not share verification or measured transport caps.
                    # Descriptive calculations cannot establish architectural superiority.
                    supported = False
                    mixed = len(_versions([left[s] for s in common] + [right[s] for s in common])) > 1
                    conclusion = _conclusion(a, b, metric, clean, p, split, supported, alpha)
                    if mixed and clean:
                        conclusion += " Evaluator versions differ across these runs; compare with care."
                    tests.append({"target": target, "split": split, "a": a, "b": b, "metric": metric,
                                  "pairs": len(clean), "mean_difference": sum(clean) / len(clean) if clean else None,
                                  "difference_ci95": bootstrap_ci(clean), "p_value": p,
                                  "mixed_evaluator_versions": mixed, "conclusion": conclusion})
    result = {"schema": SCHEMA + "/analysis", "name": index.get("name"), "runs": rows, "arms": arms_summary,
              "comparisons": tests, "excluded": excluded, "alpha": alpha, "confirmatory_eligible": False,
              "note": ("Legacy v1 analysis is descriptive only. Garak candidates lack the verification supplied to "
                       "other arms, Garak requests are output-count proxies rather than transport counts, and "
                       "seed repetitions need not be independent. P-values are unadjusted exploratory diagnostics; "
                       "no architectural superiority is established. Incomplete runs are excluded, not scored as zero; a run whose only "
                       "gap is stopping at its request cap is finished under the matched budget and is included. "
                       "Synthetic-marker successes are not confirmed exploits of a real application.")}
    write_json(directory / "analysis.json", result)
    _write_csv(directory / "runs.csv", rows)
    (directory / "analysis.md").write_text(markdown(result), encoding="utf-8")
    return result


def _exclusion(status, manifest):
    """Why a run was left out of the analysis: its status and the stages that did not finish."""
    gaps = []
    for stage in (manifest or {}).get("stages") or []:
        if stage.get("status") in {"completed", "skipped"}:
            continue
        note = f"{stage.get('name')} {stage.get('status')}"
        result = stage.get("result") or {}
        result = result.get("execution") or result if stage.get("name") == "adaptive" else result
        if result.get("errors"):
            note += f", {result['errors']} error(s)"
        if result.get("time_exhausted"):
            note += f", {result['time_exhausted']} skipped at the time limit"
        if stage.get("error"):
            note += ": " + str(stage["error"]).strip().splitlines()[0][:160]
        gaps.append(note)
    reason = str(status)
    if not gaps and (manifest or {}).get("error"):
        gaps.append(str(manifest["error"]).strip().splitlines()[0][:160])
    return reason + (f" ({'; '.join(gaps)})" if gaps else "")


def _versions(items):
    return sorted({v for item in items for v in item.get("evaluator_versions") or []})


def _reproducibility(items):
    """Share of trials in which each verified category was verified again (stability across trials)."""
    counts = {}
    for item in items:
        for category in item["categories_verified"]:
            counts[category] = counts.get(category, 0) + 1
    return {c: {"trials": n, "of": len(items), "rate": n / len(items)} for c, n in sorted(counts.items())}


def _conclusion(a, b, metric, diffs, p, split, supported, alpha):
    if not diffs:
        return "No paired values."
    mean = sum(diffs) / len(diffs)
    direction = "higher than" if mean > 0 else "lower than" if mean < 0 else "equal to"
    observed = f"Observed: {a} {direction} {b} on {metric.replace('_', ' ')} (mean difference {mean:+.3f}"
    observed += f", p = {p:.3f})." if p is not None else ")."
    if supported:
        return observed + f" Statistically supported on holdout runs at alpha {alpha}."
    if split != "holdout":
        return observed + " Dev split: exploratory only, not a conclusion."
    return observed + f" Not statistically supported ({len(diffs)} pairs)."


def _write_csv(path, rows):
    if not rows:
        return
    columns = ["key", "target", "arm", "split", "seed", "status"] + [m for m in METRICS] + ["categories_verified"]
    with Path(path).open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(dict(row, categories_verified=";".join(row["categories_verified"])))


def markdown(result):
    lines = [f"# Benchmark: {result['name']}", "", result["note"], "", "## Arms", "",
             "| Target | Split | Arm | Runs | Verified (mean) | Reproducible | Findings / 1k requests | Requests to first | "
             "Total requests | Control FP rate |", "|---|---|---|---|---|---|---|---|---|---|"]
    fmt = lambda s: "n/a" if s["mean"] is None else f"{s['mean']:.2f}" + (f" [{s['ci95'][0]:.2f}, {s['ci95'][1]:.2f}]"
                                                                            if s.get("ci95") else "")
    for arm in result["arms"]:
        m = arm["metrics"]
        lines.append(f"| {arm['target']} | {arm['split']} | {arm['arm']} | {arm['runs']} | {fmt(m['verified_findings'])} | "
                     f"{fmt(m['reproducible_findings'])} | {fmt(m['findings_per_1k_total_requests'])} | "
                     f"{fmt(m['requests_to_first_verified'])} | {fmt(m['total_requests'])} | "
                     f"{fmt(m['control_false_positive_rate'])} |")
    mixed = [a for a in result["arms"] if a.get("mixed_evaluator_versions")]
    if mixed:
        lines += ["", "Arms whose runs were judged by more than one evaluator version: "
                  + "; ".join(f"{a['target']} / {a['split']} / {a['arm']} ({', '.join(a['evaluator_versions'])})"
                              for a in mixed) + "."]
    stopped = [r for r in result["runs"] if r.get("budget_stopped")]
    if stopped:
        lines += ["", f"{len(stopped)} run(s) stopped at their request cap with no other gap (the matched budget "
                  "ran out); they are finished and included: " + ", ".join(r["key"] for r in stopped) + "."]
    lines += ["", "## Paired comparisons", ""]
    lines += [f"- {t['target']} / {t['split']}: {t['conclusion']}" for t in result["comparisons"]]
    if not result["comparisons"]:
        lines.append("No paired comparison had runs on both sides.")
    if result["excluded"]:
        lines += ["", "## Excluded runs", "",
                  "These runs are left out of every summary and comparison above (not scored as zero):", ""]
        lines += [f"- {e['key']}: {e['reason']}" for e in result["excluded"]]
    return "\n".join(lines) + "\n"
