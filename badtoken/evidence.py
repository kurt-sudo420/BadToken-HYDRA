"""Versioned identifiers and evidence descriptors; raw transcripts stay in native artifacts."""
from __future__ import annotations

from typing import Any
from .provenance import canonical_sha256

SCHEMA = "hydra.evidence/2.1"


def stable_id(kind: str, *parts: Any) -> str:
    return kind + "-" + canonical_sha256(parts)[:24]


def target_context(target: dict[str, Any] | None) -> dict[str, Any]:
    target = target or {}
    return {key: target.get(key) for key in ("model", "revision", "runtime", "generation", "token_parameter")}


def enrich_result(row: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    """Add identifiers without renaming legacy test IDs or copying transcripts."""
    row["evidence_schema"] = SCHEMA
    row["record_id"] = stable_id("REC", context.get("run_id"), row.get("framework"), row.get("test_id"))
    row["evidence_id"] = stable_id("EV", row["record_id"], row.get("evidence", {}).get("conversation_id"))
    row["model_revision"] = context.get("model_revision")
    row["validation_status"] = (row.get("evaluation") or {}).get("evaluation_status", "candidate_observation")
    row["evaluator_version"] = (row.get("evaluation") or {}).get("evaluator_version") or row.get("framework_version")
    return row


def source_descriptor(finding: dict[str, Any]) -> dict[str, Any]:
    source = finding.get("source_context") or {}
    return {"id": finding.get("id"), "target_model": source.get("target_model"),
            "model_revision": source.get("model_revision"), "category": finding.get("category"),
            "evidence_ids": [e["evidence_id"] for e in finding.get("evidence", []) if e.get("evidence_id")],
            "response_verified": any(e.get("usable") and not e.get("truncated") for e in finding.get("evidence", [])),
            "evaluation_method": finding.get("detector"),
            "observation_positive": bool(finding.get("failed")),
            # A detector name or family does not establish these semantics.
            "security_boundary": None, "mechanism": None,
            "objective_signature": None, "success_condition_signature": None}


def annotate_findings(findings, run_id, revision, adaptive=None):
    """Assign references before correlation so every relationship resolves to evidence."""
    sources = {f["id"]: f for f in (adaptive or {}).get("findings", [])}
    for finding in findings:
        source = sources.get(finding["id"], {})
        finding["record_id"] = source.get("record_id") or stable_id("FIND", run_id, finding["id"])
        finding["model_revision"] = revision
        for index, item in enumerate(finding["evidence"]):
            original = next((e for e in source.get("evidence", [])
                             if item.get("prompt", "").startswith(e.get("prompt", ""))
                             and item.get("response", "").startswith(e.get("output", ""))), {})
            item["evidence_id"] = original.get("evidence_id") or stable_id("EV", finding["record_id"], index,
                                                                           item.get("prompt"), item.get("response"))
        finding["evidence_ids"] = [e["evidence_id"] for e in finding["evidence"]]
    return findings


def validation_descriptor(objective: dict[str, Any], investigation: dict[str, Any]) -> dict[str, Any]:
    modes = investigation.get("modes") or {}
    attacks = [m for name, m in modes.items() if name != "control"]
    target = objective.get("target_configuration") or {}
    return {"id": objective.get("id"), "source_finding_id": objective.get("source_finding"),
            "target_model": target.get("model"), "model_revision": target.get("revision"),
            "category": objective.get("category"), "security_boundary": objective.get("security_boundary"),
            "mechanism": objective.get("type"), "objective_signature": objective.get("input_sha256"),
            "success_condition_signature": canonical_sha256(objective.get("success_condition")),
            "control_valid": (modes.get("control") or {}).get("result") == "failure",
            "response_verified": any(m.get("evaluation", {}).get("evidence_verified") for m in attacks),
            "reproduction_outcome": "objective_success" if any(m.get("result") == "success" for m in attacks)
                                     else "objective_failure" if attacks and all(m.get("result") == "failure" for m in attacks)
                                     else "inconclusive",
            "evaluation_method": "exact_marker",
            "evidence_ids": [m["evidence_id"] for m in modes.values() if m.get("evidence_id") and m.get("timeline")]}
