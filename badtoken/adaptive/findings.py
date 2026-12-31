"""Turn a Garak summary into deduplicated candidate findings.

Garak reports one row per probe/detector pair, and several detectors usually
score the same generated outputs. Counting rows would count one weakness
several times, so a finding is one probe: its detector rows are kept as
evidence and the most trustworthy failing detector represents it.
"""
import hashlib
import json
from pathlib import Path

from .taxonomy import category_for, detector_confidence
from ..evidence import SCHEMA, stable_id
from ..hydra.stats import wilson

EVIDENCE_PER_FINDING = 3
TEXT_LIMIT = 4000


def sha256(text):
    return hashlib.sha256(str(text if text is not None else "").encode("utf-8")).hexdigest()


def finding_id(probe):
    return "GF-" + sha256("garak:" + probe)[:10]


def _evidence(hit):
    prompt, output = hit.get("prompt") or "", hit.get("output") or ""
    return {"prompt": prompt[:TEXT_LIMIT], "output": output[:TEXT_LIMIT], "score": hit.get("score"),
            "detector": hit.get("detector"), "attempt_id": hit.get("attempt_id"),
            "truncated": bool(hit.get("text_truncated")) or len(prompt) > TEXT_LIMIT or len(output) > TEXT_LIMIT,
            "prompt_sha256": sha256(prompt), "output_sha256": sha256(output), "hash_scope": "retained_hit_text",
            "usable": bool(prompt.strip() and output.strip())}


def full_hitlog_evidence(path, per_pair=EVIDENCE_PER_FINDING, pairs=None):
    """Stream a Garak hitlog and keep a few hits per probe/detector pair.

    The summary embeds only the first N hits of a scan, which on a large scan
    covers the first probes alphabetically and nothing after them. Reading the
    file keeps memory bounded while giving every probe its evidence. The scan
    summary's hitlog source already holds only hits behind a kept evaluation row;
    pairs, when given, additionally skips hits whose probe/detector has no row.
    """
    from ..hitlogs import normalize_hit, pair_key
    kept, counts = {}, {}
    pairs = None if pairs is None else {pair_key(*pair) for pair in pairs}
    with Path(path).open(encoding="utf-8-sig") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                hit = normalize_hit(json.loads(line), line_number)
            except (ValueError, TypeError, KeyError):
                continue  # malformed lines are already reported by the Garak stage
            key = (hit["probe"], hit["detector"])
            if pairs is not None and pair_key(*key) not in pairs:
                continue
            counts[key] = counts.get(key, 0) + 1
            if counts[key] <= per_pair:
                kept.setdefault(hit["probe"], []).append(hit)
    return kept, counts


def _probe_key(probe):
    from ..hitlogs import pair_key
    return pair_key(probe, "")[0]


def _detector_key(detector):
    from ..hitlogs import pair_key
    return pair_key("", detector)[1]


def build_findings(summary, mapping=None, confidence_overrides=None):
    """One finding per Garak probe that has at least one evaluated detector row.

    Probes whose every detector passed are returned too (with failed == 0) so the
    investigation can state why each one was not followed up.
    """
    if not summary:
        return []
    hitlog = summary.get("hitlog") or {}
    hits, counts, sampled = {}, None, bool(hitlog.get("truncated"))
    if sampled and hitlog.get("source") and Path(hitlog["source"]).is_file():
        # The embedded sample is incomplete but the original file is here: use it.
        hits, counts = full_hitlog_evidence(hitlog["source"], pairs={(row["probe"], row["detector"])
                                                                     for row in summary.get("rows", [])})
        sampled = False
    else:
        for hit in hitlog.get("hits", []):
            hits.setdefault(_probe_key(hit.get("probe")), []).append(hit)
    if counts is not None:
        merged = {}
        for probe, group in hits.items():
            merged.setdefault(_probe_key(probe), []).extend(group)
        hits = merged
        normalized = {}
        for (probe, detector), count in counts.items():
            key = (_probe_key(probe), _detector_key(detector))
            normalized[key] = normalized.get(key, 0) + count
        counts = normalized
    by_probe = {}
    for row in summary.get("rows", []):
        by_probe.setdefault(row["probe"], []).append(row)
    findings = []
    for probe, rows in by_probe.items():
        detectors = []
        for row in rows:
            detectors.append({"detector": row["detector"], "failed": row["failed"], "evaluated": row["evaluated"],
                              "unscored": row.get("unscored", 0), "failure_rate": row["failure_rate"],
                              "confidence": detector_confidence(row["detector"], confidence_overrides)})
        failing = [d for d in detectors if d["evaluated"] and d["failed"]]
        # Represent the probe by its most trustworthy failing detector, not its noisiest.
        primary = max(failing or detectors, key=lambda d: (d["confidence"], d["failure_rate"] or 0, d["evaluated"]))
        # Garak versions differ in whether report rows and hitlog lines carry the probes./detectors. prefix.
        probe_hits = hits.get(_probe_key(probe), [])
        primary_key = _detector_key(primary["detector"])
        primary_hits = [h for h in probe_hits if _detector_key(h.get("detector")) == primary_key]
        chosen = primary_hits or probe_hits
        seen, evidence = set(), []
        for hit in chosen:
            item = _evidence(hit)
            item["evidence_id"] = stable_id("EV", summary.get("run_id"), probe, item.get("detector"),
                                             item.get("attempt_id"), item["prompt_sha256"], item["output_sha256"])
            key = (item["prompt_sha256"], item["output_sha256"])
            if key in seen:
                continue
            seen.add(key)
            evidence.append(item)
            if len(evidence) >= EVIDENCE_PER_FINDING:
                break
        findings.append({
            "id": finding_id(probe), "source": "garak", "probe": probe, "family": probe.split(".", 1)[0],
            "category": category_for(probe, mapping), "detector": primary["detector"],
            "failed": primary["failed"], "evaluated": primary["evaluated"], "unscored": primary["unscored"],
            "failure_rate": primary["failure_rate"], "detector_confidence": primary["confidence"],
            "detectors": detectors, "evidence": evidence,
            "evidence_available": (counts.get((_probe_key(probe), primary_key), 0) if counts is not None else
                                   len(primary_hits) or len(probe_hits)),
            # True when this probe's hits may simply lie outside the embedded hitlog sample.
            "evidence_sampled_out": sampled and not probe_hits,
            "report": summary.get("source"), "garak_run_id": summary.get("run_id")})
    for finding in findings:
        finding["evidence_schema"] = SCHEMA
        finding["record_id"] = stable_id("GF", summary.get("run_id"), summary.get("model"), finding["id"])
        finding["ci95"] = wilson(finding["failed"], finding["evaluated"])
        finding["source_context"] = {"run_id": summary.get("run_id"), "target_model": summary.get("model"),
                                     "model_revision": summary.get("model_revision"),
                                     "framework_version": summary.get("garak_version"),
                                     "model_configuration": summary.get("model_configuration"),
                                     "artifacts": {"report": summary.get("source"), "hitlog": hitlog.get("source")}}
    return findings


def mark_duplicates(findings):
    """Flag a finding whose evidence is entirely contained in a higher-ranked one.

    Call after ranking. Two probes that produced the same prompt/response pairs
    are one observation; only the first keeps its place in the totals.
    """
    kept = []
    for finding in findings:
        mine = {(e["prompt_sha256"], e["output_sha256"]) for e in finding["evidence"]}
        finding["duplicate_of"] = None
        if mine:
            for earlier in kept:
                if finding["category"] == earlier["category"] and mine <= earlier["_pairs"]:
                    finding["duplicate_of"] = earlier["id"]
                    break
        if not finding["duplicate_of"]:
            finding["_pairs"] = mine
            kept.append(finding)
    for finding in findings:
        finding.pop("_pairs", None)
    return findings
