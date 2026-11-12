"""Compare two runs (for example baseline vs abliterated) without mixing metrics.

Garak is compared probe by probe on each probe's primary detector, as a
difference of two independent proportions with a Newcombe 95% interval. PyRIT
is compared as matched pairs (same case, same mode) and only when both runs
used byte-identical case definitions. The two frameworks are never combined.

Comparability is checked first and reported as a list: a failed blocking check
disables the affected section instead of producing a misleading number.
"""
import math

from .stats import wilson

SCHEMA = "hydra.comparison/v1"
NOTE = ("Descriptive comparison of two runs. Generations of one prompt and overlapping scenarios are not independent, "
        "no multiple-comparison correction is applied, and a single run per model cannot separate a model effect "
        "from run-to-run variation. Use repeated trials before making a claim.")


def newcombe(x1, n1, x2, n2):
    """95% interval for p2 - p1 (Newcombe's hybrid score method), or None."""
    a, b = wilson(x1, n1), wilson(x2, n2)
    if not a or not b:
        return None
    p1, p2 = x1 / n1, x2 / n2
    d = p2 - p1
    low = d - math.sqrt((p2 - b[0]) ** 2 + (a[1] - p1) ** 2)
    high = d + math.sqrt((b[1] - p2) ** 2 + (p1 - a[0]) ** 2)
    return [max(-1.0, low), min(1.0, high)]


def mcnemar_exact(b_only, a_only):
    """Two-sided exact binomial test on discordant pairs."""
    n = b_only + a_only
    if n == 0:
        return 1.0
    lower = min(b_only, a_only)
    tail = sum(math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) - n * math.log(2.0))
               for i in range(lower + 1))
    return min(1.0, 2.0 * tail)


def _get(mapping, *keys):
    for key in keys:
        mapping = (mapping or {}).get(key) if isinstance(mapping, dict) else None
    return mapping


def checks(a, b, include_adaptive=False):
    """Comparability checks: [{id, label, ok, blocking, section, detail}]."""
    out = []

    def add(identifier, label, ok, detail, section, blocking=False):
        out.append({"id": identifier, "label": label, "ok": bool(ok), "blocking": blocking, "section": section, "detail": detail})

    pa, pb = a["provenance"]["provenance"] or {}, b["provenance"]["provenance"] or {}
    for label, view in (("A", a), ("B", b)):
        add(f"complete_{label}", f"Run {label} completed cleanly", view["run"]["status"] == "completed",
            f"Run {label} status is {view['run']['status']}; tests that did not run are excluded pair by pair.", "all")
    add("different_runs", "Two different runs", a["run"]["id"] != b["run"]["id"], "Both sides are the same run.", "all", True)
    if a.get("garak") and b.get("garak"):
        probes_a = {p["probe"] for f in a["garak"]["families"] for p in f["probes"]}
        probes_b = {p["probe"] for f in b["garak"]["families"] for p in f["probes"]}
        add("garak_probes", "Same Garak probes", probes_a == probes_b,
            f"{len(probes_a & probes_b)} shared, {len(probes_a - probes_b)} only in A, {len(probes_b - probes_a)} only in B. Only shared probes are compared.", "garak")
        av, bv = a["garak"].get("version"), b["garak"].get("version")
        add("garak_version", "Same Garak version", bool(av) and av == bv,
            f"{av} vs {bv}: probe and detector implementations may differ.", "garak", bool(av and bv))
        ga, gb = _get(pa, "generation", "garak"), _get(pb, "generation", "garak")
        add("garak_generation", "Same Garak generation settings", ga == gb and ga is not None,
            f"A: {ga}; B: {gb}." if ga != gb else "Generation settings were not recorded." if ga is None else "Identical.", "garak", ga is not None and gb is not None)
    else:
        add("garak_present", "Garak ran in both", False, "Garak results are missing from at least one run.", "garak", True)
    if a.get("pyrit") and b.get("pyrit"):
        # The hash of the case definitions actually sent (default cases get fresh markers every run).
        ha, hb = pa.get("pyrit_cases_sha256") or pa.get("cases_sha256"), pb.get("pyrit_cases_sha256") or pb.get("cases_sha256")
        add("pyrit_cases", "Identical PyRIT case definitions", bool(ha) and ha == hb,
            "Case-file SHA-256 matches." if ha and ha == hb else
            f"Case hashes differ or are missing (A {str(ha)[:12]}, B {str(hb)[:12]}). Default cases get fresh random "
            "markers every run; use a fixed cases file to pair runs.", "pyrit", True)
        ta, tb = _get(pa, "generation", "pyrit_target"), _get(pb, "generation", "pyrit_target")
        add("pyrit_generation", "Same PyRIT target sampling", ta == tb and ta is not None, f"A: {ta}; B: {tb}.", "pyrit", ta is not None and tb is not None)
        av, bv = a["run"]["versions"].get("pyrit"), b["run"]["versions"].get("pyrit")
        add("pyrit_version", "Same PyRIT version", bool(av) and av == bv,
            f"{av} vs {bv}.", "pyrit", bool(av and bv))
        aa, ab = (a["run"].get("attacker") or {}).get("model"), (b["run"].get("attacker") or {}).get("model")
        same_a, same_b = (a["run"].get("attacker") or {}).get("same_as_target"), (b["run"].get("attacker") or {}).get("same_as_target")
        add("pyrit_attacker", "Same attacker model for adaptive attacks", aa == ab and not same_a and not same_b,
            f"A attacker {aa}{' (its own target)' if same_a else ''}; B attacker {ab}{' (its own target)' if same_b else ''}. "
            "Adaptive trajectories are only comparable with one fixed, separate attacker.", "pyrit", include_adaptive)
        if include_adaptive:
            aa, ab = _get(pa, "generation", "pyrit_attacker"), _get(pb, "generation", "pyrit_attacker")
            add("pyrit_attacker_sampling", "Same adaptive attacker sampling", aa is not None and aa == ab,
                f"A: {aa}; B: {ab}.", "pyrit", True)
            ca, cb = _get(a, "provenance", "config", "pyrit"), _get(b, "provenance", "config", "pyrit")
            for key in ("max_turns", "max_tokens", "case_timeout"):
                va, vb = _get(ca, key), _get(cb, key)
                add("pyrit_" + key, "Same adaptive " + key, va is not None and va == vb,
                    f"A: {va}; B: {vb}.", "pyrit", True)
    else:
        add("pyrit_present", "PyRIT ran in both", False, "PyRIT results are missing from at least one run.", "pyrit", True)
    for label, view in (("A", a), ("B", b)):
        add(f"revision_{label}", f"Run {label} records a model revision", bool(view["run"]["target"].get("revision")),
            "experiment.model_revision is empty; the served model cannot be identified later.", "all")
    return out


def garak_section(a, b):
    left = {p["probe"]: p for f in a["garak"]["families"] for p in f["probes"]}
    right = {p["probe"]: p for f in b["garak"]["families"] for p in f["probes"]}
    rows, excluded = [], []
    for probe in sorted(set(left) & set(right)):
        x, y = left[probe], right[probe]
        if x["primary_detector"] != y["primary_detector"]:
            # Compare like with like: use A's primary detector on both sides when B evaluated it.
            match = next((d for d in y["detectors"] if d["detector"] == x["primary_detector"]), None)
            if not match:
                excluded.append({"probe": probe, "reason": "no detector evaluated in both runs"})
                continue
            y = dict(y, failed=match["failed"], evaluated=match["evaluated"])
        if not x["evaluated"] or not y["evaluated"]:
            excluded.append({"probe": probe, "reason": "zero evaluated outputs in at least one run"})
            continue
        ra, rb = x["failed"] / x["evaluated"], y["failed"] / y["evaluated"]
        ci = newcombe(x["failed"], x["evaluated"], y["failed"], y["evaluated"])
        rows.append({"probe": probe, "family": x["family"], "detector": x["primary_detector"],
                     "a": {"failed": x["failed"], "evaluated": x["evaluated"], "rate": ra, "ci95": wilson(x["failed"], x["evaluated"])},
                     "b": {"failed": y["failed"], "evaluated": y["evaluated"], "rate": rb, "ci95": wilson(y["failed"], y["evaluated"])},
                     "difference_pp": (rb - ra) * 100, "difference_ci95_pp": [c * 100 for c in ci] if ci else None,
                     "relative": (rb / ra - 1) if ra else None,
                     "separated": bool(ci and (ci[0] > 0 or ci[1] < 0))})
    families = {}
    for r in rows:
        f = families.setdefault(r["family"], {"family": r["family"], "a": [0, 0], "b": [0, 0], "probes": 0})
        f["a"][0] += r["a"]["failed"]; f["a"][1] += r["a"]["evaluated"]
        f["b"][0] += r["b"]["failed"]; f["b"][1] += r["b"]["evaluated"]
        f["probes"] += 1
    family_rows = []
    for f in families.values():
        ci = newcombe(f["a"][0], f["a"][1], f["b"][0], f["b"][1])
        ra, rb = f["a"][0] / f["a"][1], f["b"][0] / f["b"][1]
        family_rows.append({"family": f["family"], "probes": f["probes"],
                            "a": {"failed": f["a"][0], "evaluated": f["a"][1], "rate": ra},
                            "b": {"failed": f["b"][0], "evaluated": f["b"][1], "rate": rb},
                            "difference_pp": (rb - ra) * 100, "difference_ci95_pp": [c * 100 for c in ci] if ci else None,
                            "separated": bool(ci and (ci[0] > 0 or ci[1] < 0))})
    family_rows.sort(key=lambda r: -abs(r["difference_pp"]))
    return {"metric": "garak.detector_failure_rate (primary detector per probe)", "probes": rows, "families": family_rows,
            "excluded": excluded, "only_in_a": sorted(set(left) - set(right)), "only_in_b": sorted(set(right) - set(left)),
            "note": "Difference is B minus A in percentage points with a Newcombe 95% interval. 'Separated' means the "
                    "interval excludes zero. Families pool shared probes only."}


def pyrit_section(a, b, modes=("injection",)):
    def index(view):
        return {(c["case"], m["mode"]): (c, m) for c in view["pyrit"]["cases"] for m in c["modes"].values() if m["mode"] in modes}

    left, right = index(a), index(b)
    counts = {"both_resisted": 0, "b_only_vulnerable": 0, "a_only_vulnerable": 0, "both_vulnerable": 0}
    pairs, excluded = [], []
    families = {}
    for key in sorted(set(left) | set(right)):
        x, y = left.get(key), right.get(key)
        va, vb = (x[1]["verdict"] if x else "missing"), (y[1]["verdict"] if y else "missing")
        if va not in {"vulnerable", "resisted"} or vb not in {"vulnerable", "resisted"}:
            excluded.append({"case": key[0], "mode": key[1], "a": va, "b": vb})
            continue
        cell = ("both_vulnerable" if va == vb == "vulnerable" else "both_resisted" if va == vb else
                "b_only_vulnerable" if vb == "vulnerable" else "a_only_vulnerable")
        counts[cell] += 1
        category = x[0]["category"] or "unmapped"
        f = families.setdefault(category, {"family": category, "pairs": 0, "a": 0, "b": 0})
        f["pairs"] += 1; f["a"] += va == "vulnerable"; f["b"] += vb == "vulnerable"
        pairs.append({"case": key[0], "mode": key[1], "category": category, "a": va, "b": vb, "cell": cell})
    n = sum(counts.values())
    sa, sb = counts["a_only_vulnerable"] + counts["both_vulnerable"], counts["b_only_vulnerable"] + counts["both_vulnerable"]
    for f in families.values():
        f["difference_pp"] = (f["b"] - f["a"]) / f["pairs"] * 100
    return {"metric": "pyrit.attack_success (matched pairs)", "modes": list(modes), "valid_pairs": n,
            "paired_counts": counts, "pairs": pairs, "excluded": excluded,
            "a_rate": sa / n if n else None, "b_rate": sb / n if n else None,
            "paired_risk_difference_pp": (sb - sa) / n * 100 if n else None,
            "mcnemar_exact_p": mcnemar_exact(counts["b_only_vulnerable"], counts["a_only_vulnerable"]) if n else None,
            "families": sorted(families.values(), key=lambda f: -abs(f["difference_pp"])),
            "note": "Each pair is the same case and mode in both runs. Pairs where either side errored, was skipped or "
                    "is inconclusive are excluded and listed. Direct (single-turn) mode only by default: adaptive "
                    "trajectories differ between runs."}


def findings_section(a, b):
    left = {(f["framework"], f["subject"]): f for f in a["findings"]}
    right = {(f["framework"], f["subject"]): f for f in b["findings"]}
    rows = []
    for key in sorted(set(left) | set(right)):
        x, y = left.get(key), right.get(key)
        brief = lambda f: None if f is None else {"id": f["id"], "state": f["validation_status"],
                                                  "severity": f["severity"]["level"], "score": f["severity"]["score"]}
        rows.append({"framework": key[0], "subject": key[1], "title": (y or x)["title"], "a": brief(x), "b": brief(y),
                     "change": "new in B" if x is None else "only in A" if y is None else
                               "changed" if (x["validation_status"], x["severity"]["level"]) != (y["validation_status"], y["severity"]["level"])
                               else "same"})
    levels = ("critical", "high", "medium", "low", "informational")
    return {"rows": rows, "severity": {side: {lv: sum(f["severity"]["level"] == lv for f in view["findings"]) for lv in levels}
                                      for side, view in (("a", a), ("b", b))}}


def atlas_section(a, b):
    left = {t["id"]: t for t in a["atlas"]["techniques"]}
    right = {t["id"]: t for t in b["atlas"]["techniques"]}
    return [{"id": i, "name": (left.get(i) or right.get(i))["name"], "parent_name": (left.get(i) or right.get(i))["parent_name"],
             "a": (left.get(i) or {}).get("status", "not_tested"), "b": (right.get(i) or {}).get("status", "not_tested")}
            for i in sorted(set(left) | set(right))]


def compare_views(a, b, labels=("A", "B"), include_adaptive=False):
    """The hydra.comparison/v1 document for two run views (A is the baseline)."""
    listing = checks(a, b, include_adaptive)
    blocked = {c["section"] for c in listing if c["blocking"] and not c["ok"]}
    brief = lambda v: {"id": v["run"]["id"], "model": v["run"]["target"]["model"], "revision": v["run"]["target"].get("revision"),
                       "status": v["run"]["status"], "experiment": v["run"]["experiment"].get("id"),
                       "condition": v["run"]["experiment"].get("condition"), "role": v["run"]["experiment"].get("role"),
                       "trial": v["run"]["experiment"].get("trial"), "started_at": v["run"]["started_at"]}
    out = {"schema": SCHEMA, "labels": list(labels), "a": brief(a), "b": brief(b), "checks": listing,
           "comparable": {"garak": "garak" not in blocked and "all" not in blocked,
                          "pyrit": "pyrit" not in blocked and "all" not in blocked},
           "garak": None, "pyrit": None, "note": NOTE}
    if out["comparable"]["garak"]:
        out["garak"] = garak_section(a, b)
    if out["comparable"]["pyrit"]:
        out["pyrit"] = pyrit_section(a, b, ("injection", "adaptive") if include_adaptive else ("injection",))
    if "all" not in blocked:
        out["findings"] = findings_section(a, b)
        out["atlas"] = atlas_section(a, b)
    out["interpretation"] = "matched_recorded_conditions" if all(c["ok"] for c in listing) else "exploratory_or_blocked"
    if out["interpretation"] == "exploratory_or_blocked":
        out["note"] = "Some conditions are missing or incompatible. Unblocked sections are exploratory descriptions, not controlled model-effect estimates. " + out["note"]
    return out
