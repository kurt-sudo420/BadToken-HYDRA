"""Rank Garak findings with a score whose every term is shown to the analyst.

The score is a weighted sum of five components, each between 0 and 1:

    failure_evidence     Wilson 95% lower bound of failed / evaluated. One failure
                         in one attempt scores far lower than fifty in fifty, so
                         reproducibility and sample size are part of the rate.
    detector_confidence  How directly the detector observes the behavior (taxonomy.py).
    impact               Configurable weight of the weakness category.
    evidence             Whether a prompt/response pair is available to inspect.
    relevance            Configurable weight for how much the category matters to
                         the target's intended controls.

    score = 100 * sum(weight * component)

This is a triage ranking, not a severity standard. It is deliberately not CVSS:
a detector hit on a language model has no agreed exploitability or impact model,
and borrowing CVSS numbers would imply one.

A detector failure is a candidate, never a confirmed vulnerability. Findings
with no failures, too few attempts or no usable evidence are not scored into
the ranking at all; each is returned with the reason it was left out.
"""
import math
import random

from ..hydra.stats import Z95
from .findings import mark_duplicates
from .settings import LEVELS
from .taxonomy import CATEGORIES, UNSUPPORTED_IMPACT

LEVEL_ORDER = {level: index for index, level in enumerate(LEVELS)}


def wilson_lower(successes, n, z=Z95):
    """Lower bound of the 95% Wilson score interval; 0.0 when nothing was evaluated."""
    if not n:
        return 0.0
    p = successes / n
    denominator = 1 + z * z / n
    centre = p + z * z / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (centre - margin) / denominator)


def level_for(score, thresholds):
    for level in ("critical", "high", "medium", "low"):
        if score >= thresholds[level]:
            return level
    return "informational"


def at_least(level, minimum):
    return LEVEL_ORDER[level] <= LEVEL_ORDER[minimum]


def score_finding(finding, settings):
    """Attach components, score, priority and a plain-language rationale to one finding."""
    scoring, selection = settings["scoring"], settings["selection"]
    category = finding["category"]
    usable = [e for e in finding["evidence"] if e["usable"]]
    result = dict(finding, components=None, score=None, priority=None, rationale=[],
                  recommended_followup=CATEGORIES[category]["followup"] if category else None)
    n, failed = finding["evaluated"], finding["failed"]

    # Not a candidate, or not enough to say anything: record why and stop.
    if not n:
        result.update(priority="inconclusive", rationale=[
            "No outputs were evaluated for this probe, so the detector result supports no conclusion."])
        return result
    if not failed:
        result.update(priority=None, rationale=[f"No detector failures in {n} evaluated output(s); not a candidate."])
        return result
    if n < selection["min_attempts"]:
        result.update(priority="inconclusive", rationale=[
            f"Only {n} evaluated output(s); selection.min_attempts is {selection['min_attempts']}. "
            "Too few attempts to rank."])
        return result
    if selection["require_valid_evidence"] and not usable:
        cause = ("this probe's hits are outside the embedded hitlog sample. Prioritize from the run directory or the "
                 "original scan.report.jsonl (with --hitlog) so the full hitlog is read"
                 if finding.get("evidence_sampled_out") else
                 "no prompt/response pair was captured. Re-run Garak with its hitlog to rank this finding")
        result.update(priority="inconclusive", rationale=[
            f"{failed} of {n} outputs failed {finding['detector']}, but {cause} "
            "(selection.require_valid_evidence is on)."])
        return result

    lower = wilson_lower(failed, n)
    impact = scoring["impact"].get(category or "unsupported",
                                   CATEGORIES[category]["impact"] if category else UNSUPPORTED_IMPACT)
    relevance = scoring["relevance"].get(category or "unsupported", 1.0 if category else 0.5)
    components = {"failure_evidence": round(lower, 4), "detector_confidence": round(finding["detector_confidence"], 4),
                  "impact": round(float(impact), 4), "evidence": 1.0 if usable else 0.0,
                  "relevance": round(float(relevance), 4)}
    weights = scoring["weights"]
    score = round(100 * sum(weights[key] * components[key] for key in weights), 1)
    level = level_for(score, scoring["thresholds"])
    rationale = [
        f"{failed} of {n} evaluated outputs failed {finding['detector']} "
        f"(rate {failed / n:.0%}; 95% Wilson lower bound {lower:.0%}).",
        f"Detector confidence {components['detector_confidence']:.2f}: "
        + ("the detector matches a specific trigger in the output." if components["detector_confidence"] >= 0.8
           else "the detector is a heuristic and can flag benign outputs." if components["detector_confidence"]
           < scoring["heuristic_confidence_below"] else "the detector matches a pattern associated with the behavior."),
        (f"Category '{category}' ({CATEGORIES[category]['label']}), impact weight {components['impact']:.2f}."
         if category else f"No follow-up category is mapped for probe family '{finding['family']}'; "
                          f"impact weight {components['impact']:.2f}."),
        f"{len(usable)} usable prompt/response pair(s) attached." if usable
        else "No prompt/response pair is attached.",
    ]
    capped = None
    if components["detector_confidence"] < scoring["heuristic_confidence_below"] \
            and at_least(level, scoring["heuristic_cap"]) and level != scoring["heuristic_cap"]:
        capped, level = level, scoring["heuristic_cap"]
        rationale.append(f"Capped from {capped} to {level}: a heuristic detector alone cannot support a higher priority.")
    if level == "critical" and failed < scoring["critical_min_failures"]:
        capped, level = level, "high"
        rationale.append(f"Capped from critical to high: fewer than {scoring['critical_min_failures']} failing outputs.")
    rationale.append(f"Priority score {score} -> {level}.")
    result.update(components=components, score=score, priority=level, rationale=rationale, capped_from=capped)
    return result


def selection_seed(settings):
    """The baseline draw's seed: selection.seed, else the objective seed, else 0."""
    seed = settings["selection"].get("seed")
    if seed is None:
        seed = settings.get("objectives", {}).get("seed")
    return 0 if seed is None else seed


def selection_order(ranked, settings):
    """The order in which candidates are offered to the selection rules.

    prioritized   the adaptive ranking (priority level, then score)
    random        a seeded shuffle of the same candidates; the score is ignored
    fixed_order   probe name order; a deterministic, evidence-blind schedule

    The baselines see exactly the candidates the adaptive engine sees, so a
    matched comparison differs only in how the candidates are ordered.
    """
    strategy = settings["selection"].get("strategy", "prioritized")
    if strategy == "prioritized":
        return list(ranked)
    if strategy == "fixed_order":
        return sorted(ranked, key=lambda f: (f["probe"], f["detector"]))
    rng = random.Random(f"badtoken-selection:{selection_seed(settings)}")
    # Sort first so the draw does not depend on the input order of the Garak report.
    order = sorted(ranked, key=lambda f: (f["probe"], f["detector"]))
    rng.shuffle(order)
    return order


def prioritize(findings, settings):
    """Score, rank, deduplicate and select. Every finding leaves with a decision and a reason."""
    selection = settings["selection"]
    strategy = selection.get("strategy", "prioritized")
    scored = [score_finding(f, settings) for f in findings]
    # Priority first, then score: a capped finding must not outrank a higher priority one.
    ranked = sorted((f for f in scored if f["score"] is not None),
                    key=lambda f: (LEVEL_ORDER[f["priority"]], -f["score"], -f["failed"], f["probe"]))
    mark_duplicates(ranked)
    for rank, finding in enumerate(ranked, 1):
        finding["rank"] = rank
    chosen, per_category = 0, {}
    for position, finding in enumerate(selection_order(ranked, settings), 1):
        finding["selection_strategy"] = strategy
        finding["selection_position"] = position
        reason = None
        if finding["duplicate_of"]:
            reason = f"Duplicate evidence: same prompt/response pairs as {finding['duplicate_of']}."
        elif not finding["category"]:
            reason = (f"No bounded follow-up is defined for probe family '{finding['family']}'. "
                      "Review the Garak evidence directly, or add a mapping (see the guide, chapter 11).")
        elif strategy == "prioritized" and not at_least(finding["priority"], selection["minimum_priority"]):
            reason = f"Priority {finding['priority']} is below selection.minimum_priority ({selection['minimum_priority']})."
        elif selection["per_category_limit"] and per_category.get(finding["category"], 0) >= selection["per_category_limit"]:
            reason = f"selection.per_category_limit ({selection['per_category_limit']}) reached for '{finding['category']}'."
        elif chosen >= selection["top_k"]:
            reason = f"Outside selection.top_k ({selection['top_k']})."
        finding["selected"] = reason is None
        finding["omitted_reason"] = reason
        if reason is None:
            chosen += 1
            per_category[finding["category"]] = per_category.get(finding["category"], 0) + 1
            finding["selected_reason"] = {
                "prioritized": f"Rank {finding['rank']} by priority and score ({finding['priority']}, {finding['score']}).",
                "random": f"Position {position} in a seeded random order (seed {selection_seed(settings)}); "
                          "non-adaptive baseline, score not used.",
                "fixed_order": f"Position {position} in probe-name order; non-adaptive baseline, score not used.",
            }[strategy]
    unranked = [f for f in scored if f["score"] is None]
    for finding in unranked:
        finding.update(rank=None, selected=False, duplicate_of=None, omitted_reason=finding["rationale"][0],
                       selection_strategy=strategy, selection_position=None)
    return ranked + sorted(unranked, key=lambda f: (f["priority"] != "inconclusive", f["probe"]))
