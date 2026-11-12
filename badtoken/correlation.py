"""Conservative relationships between evidence; taxonomy overlap is not confirmation."""
from __future__ import annotations

from typing import Any
from .provenance import canonical_sha256

VERSION = "hydra.correlation/2.1"
STATES = ("unrelated", "potentially_related", "same_weakness_family", "mechanism_matched",
          "reproduced", "independently_validated", "inconclusive")
CONDITIONS = ("target_model", "model_revision", "security_boundary", "mechanism",
              "objective_signature", "success_condition_signature")


def correlate_evidence(source: dict[str, Any], validation: dict[str, Any]) -> dict[str, Any]:
    """Missing conditions never compare equal; the same marker check is not independent."""
    checks = {key: bool(source.get(key)) and source.get(key) == validation.get(key) for key in CONDITIONS}
    missing = [key for key in CONDITIONS if not source.get(key) or not validation.get(key)]
    different = [key for key in CONDITIONS if source.get(key) and validation.get(key) and not checks[key]]
    linked = bool(source.get("id")) and validation.get("source_finding_id") == source.get("id")
    same_family = bool(source.get("category")) and source.get("category") == validation.get("category")
    references = list(dict.fromkeys([*source.get("evidence_ids", []), *validation.get("evidence_ids", [])]))
    review = validation.get("independent_evaluation") or {}
    review_ref = review.get("evidence_id")
    if review_ref:
        references.append(review_ref)
    result = {"schema": VERSION, "id": "COR-" + canonical_sha256([source.get("id"), validation.get("id")])[:16],
              "source_id": source.get("id"), "validation_id": validation.get("id"),
              "evidence_refs": references, "checks": checks, "missing_conditions": missing,
              "different_conditions": different, "source_linked": linked}

    def done(state: str, reason: str) -> dict[str, Any]:
        return dict(result, state=state, justification=reason)

    if "target_model" in different or "model_revision" in different:
        return done("unrelated", "The target model or recorded revision differs.")
    if not linked and not same_family:
        return done("unrelated", "No source evidence link or shared weakness family is recorded.")
    if not all(checks.values()):
        state = "same_weakness_family" if same_family else "potentially_related"
        return done(state, "Related by source link or taxonomy only; equivalence is not established. "
                    + ("Missing: " + ", ".join(missing) + ". " if missing else "")
                    + ("Different: " + ", ".join(different) + "." if different else ""))
    if not source.get("response_verified") or not validation.get("response_verified"):
        return done("inconclusive", "Matched conditions lack verified response evidence on one or both sides.")
    if source.get("observation_positive") is not True:
        return done("inconclusive", "The original observation has not established its declared success condition.")
    if validation.get("control_valid") is not True:
        return done("inconclusive", "The validation control is invalid, absent, or undetermined.")
    if validation.get("reproduction_outcome") != "objective_success":
        return done("mechanism_matched", "Conditions match, but a successful reproduction is not established.")
    if not source.get("evidence_ids") or not validation.get("evidence_ids"):
        return done("inconclusive", "Evidence references are missing.")
    if set(source["evidence_ids"]) & set(validation["evidence_ids"]):
        return done("mechanism_matched", "The same evidence was reused; this is not a new reproduction.")
    independent = (source.get("evaluation_method") and validation.get("evaluation_method")
                   and source["evaluation_method"] != validation["evaluation_method"]
                   and review.get("evidence_id")
                   and review.get("reviewer")
                   and review.get("verdict") == "confirmed")
    if independent:
        return done("independently_validated", "Matched conditions, a valid control, distinct response evidence, "
                    "and an attributed independent evaluation support the relationship.")
    return done("reproduced", "Matched conditions and distinct response evidence reproduce the objective after a valid "
                "control. Independent evaluation has not been established.")
