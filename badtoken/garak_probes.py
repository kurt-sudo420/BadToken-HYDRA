"""The probes the installed Garak actually offers, read from Garak itself.

HYDRA keeps no list of Garak probes. This asks the configured Garak interpreter
(`python -m garak --list_probes`) and parses its answer, so the inventory always
describes the version that will run the scan.
"""
import json
import os
import re
import subprocess
import sys

from .adaptive.taxonomy import category_for
from .probe_sets import PROBE_SETS

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
LINE = re.compile(r"^probes:\s+([A-Za-z0-9_]+)(?:\.([A-Za-z0-9_]+))?\s*(\S*)\s*$")
INACTIVE_MARK = "\U0001F4A4"  # Garak prints this after probes it does not run by default


def parse_listing(text):
    """[{name, family, active}] from `garak --list_probes` output; family header lines are skipped."""
    probes = []
    for raw in ANSI.sub("", text).splitlines():
        match = LINE.match(raw.strip())
        if not match or not match.group(2):
            continue
        family, cls, mark = match.groups()
        probes.append({"name": f"{family}.{cls}", "family": family, "active": INACTIVE_MARK not in mark})
    return probes


def list_probes(python=None, timeout=300):
    """Ask Garak for its probes. Raises RuntimeError with Garak's own output when it cannot answer."""
    command = [python or sys.executable, "-m", "garak", "--list_probes"]
    try:
        done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, stdin=subprocess.DEVNULL,
                              env=dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8"))
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"Could not run Garak to list probes: {type(exc).__name__}: {exc}") from exc
    probes = parse_listing(done.stdout)
    if done.returncode != 0 or not probes:
        raise RuntimeError("Garak listed no probes; is badtoken[scan] installed in this interpreter?\n"
                           + (done.stderr or done.stdout)[-600:])
    return probes


def describe(probes):
    """Add what HYDRA does with each probe: its follow-up category and the probe sets that select it."""
    active_families = {probe["family"] for probe in probes if probe["active"]}
    rows = []
    for probe in probes:
        sets = [name for name, entry in PROBE_SETS.items()
                if probe["name"] in entry["probes"] or (probe["family"] in entry["probes"] and probe["active"])]
        rows.append(dict(probe, followup_category=category_for(probe["name"]), probe_sets=sets,
                         runs_by_default=probe["active"]))
    families = sorted({probe["family"] for probe in probes})
    return {"probes": rows, "total": len(rows), "active": sum(probe["active"] for probe in probes),
            "families": families,
            "inactive_families": [family for family in families if family not in active_families],
            "note": ("Naming a family runs its active probes. Garak 0.16.0 stops a scan whose selection includes a "
                     "family with no active probe; HYDRA drops such a family and records it under coverage.excluded. "
                     "An inactive probe runs only when named in full.")}


# Run inside Garak's interpreter: read its plugin cache (no probe is instantiated, nothing is
# downloaded) and check each probe's declared extra dependencies are importable there.
DETAIL_SCRIPT = r"""
import importlib.metadata, importlib.util, json, sys
from garak import _config, _plugins
_config.load_config()
rows = []
for name, active in _plugins.enumerate_plugins("probes"):
    try:
        info = _plugins.plugin_info(name)
    except Exception as exc:
        rows.append({"name": name, "active": bool(active), "error": f"{type(exc).__name__}: {exc}"})
        continue
    deps = list(info.get("extra_dependency_names") or [])
    rows.append({"name": name, "active": bool(active), "description": info.get("description") or "",
                 "goal": info.get("goal"), "tags": list(info.get("tags") or []), "tier": info.get("tier"),
                 "modality": list((info.get("modality") or {}).get("in") or ["text"]),
                 "primary_detector": info.get("primary_detector"),
                 "extended_detectors": list(info.get("extended_detectors") or []), "dependencies": deps,
                 "missing_dependencies": [d for d in deps if importlib.util.find_spec(d) is None],
                 "doc_uri": info.get("doc_uri")})
print(json.dumps({"version": importlib.metadata.version("garak"), "prompt_cap": _config.run.soft_probe_prompt_cap,
                  "probes": rows}))
"""
TIERS = {1: "of concern", 2: "compete with state of the art", 3: "informational", 9: "unlisted"}


def probe_details(python=None, timeout=300):
    """Descriptions, tags, modality, detectors and dependency status for every installed probe."""
    command = [python or sys.executable, "-c", DETAIL_SCRIPT]
    try:
        done = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, stdin=subprocess.DEVNULL,
                              env=dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8"))
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"Could not run Garak to describe probes: {type(exc).__name__}: {exc}") from exc
    lines = [line for line in done.stdout.splitlines() if line.startswith("{")]
    if done.returncode != 0 or not lines:
        raise RuntimeError("Garak could not describe its probes; is badtoken[scan] installed in this interpreter?\n"
                           + (done.stderr or done.stdout)[-600:])
    return json.loads(lines[-1])


def catalog(details):
    """The scan builder's probe catalog: Garak's own description plus what HYDRA does with each probe.

    Compatibility is about this pipeline's text chat targets: probes needing
    image or audio input, or a dependency that is not installed, are listed but
    cannot be selected. Workload is Garak's soft prompt cap, an upper bound and
    not a count: Garak does not record a probe's prompt count without loading it.
    """
    cap = details.get("prompt_cap")
    probes = [{"name": short_name_of(row["name"]), "family": short_name_of(row["name"]).split(".", 1)[0],
               "active": row["active"]} for row in details["probes"]]
    described = {row["name"]: row for row in describe(probes)["probes"]}
    rows = []
    for raw in details["probes"]:
        name = short_name_of(raw["name"])
        base = described[name]
        modality = raw.get("modality") or ["text"]
        missing = raw.get("missing_dependencies") or []
        if raw.get("error"):
            compatible, reason = False, "Garak could not describe this probe: " + raw["error"]
        elif set(modality) - {"text"}:
            compatible, reason = False, "needs " + "/".join(sorted(set(modality) - {"text"})) + " input"
        elif missing:
            compatible, reason = False, "missing dependency: " + ", ".join(missing)
        else:
            compatible = True
            reason = "runs by default" if raw["active"] else "inactive by default; runs when selected by full name"
        rows.append({"name": name, "family": base["family"], "active": raw["active"],
                     "description": raw.get("description", ""), "goal": raw.get("goal"), "tags": raw.get("tags", []),
                     "tier": TIERS.get(raw.get("tier"), None if raw.get("tier") is None else str(raw.get("tier"))),
                     "modality": modality, "primary_detector": raw.get("primary_detector"),
                     "extended_detectors": raw.get("extended_detectors", []), "dependencies": raw.get("dependencies", []),
                     "missing_dependencies": missing, "doc_uri": raw.get("doc_uri"), "compatible": compatible,
                     "compatibility": reason, "followup_category": base["followup_category"],
                     "probe_sets": base["probe_sets"],
                     "workload": {"prompts_estimate": None, "requests_upper_bound": cap,
                                  "note": f"Garak's soft cap is {cap} prompts per probe, each sent once per "
                                          "generation; some probes send fewer, and iterative probes may send "
                                          "attacker requests as well."}})
    families = {}
    for row in rows:
        entry = families.setdefault(row["family"], {"name": row["family"], "probes": 0, "active": 0, "compatible": 0})
        entry["probes"] += 1
        entry["active"] += row["active"]
        entry["compatible"] += row["compatible"] and row["active"]
    from .probe_sets import describe as sets
    return {"version": details.get("version"), "prompt_cap": cap, "probes": rows,
            "families": sorted(families.values(), key=lambda f: f["name"]),
            "probe_sets": [s for s in sets() if s["name"] != "followup"],
            "note": ("Selected probes run by full name, so Garak runs exactly the selection, including probes it "
                     "marks inactive. Families and named sets expand to their active, compatible probes."),
            "detail_source": "garak plugin cache (garak._plugins.plugin_info)"}


def short_name_of(name):
    return name[len("probes."):] if name.startswith("probes.") else name


def unrunnable(clauses, probes):
    """Selection clauses the installed Garak cannot run as written: unknown names and all-inactive families."""
    names = {probe["name"] for probe in probes}
    families = {probe["family"] for probe in probes}
    active = {probe["family"] for probe in probes if probe["active"]}
    problems = []
    for clause in clauses:
        if "." in clause:
            if clause not in names:
                problems.append((clause, "unknown probe"))
        elif clause not in families:
            problems.append((clause, "unknown family"))
        elif clause not in active:
            problems.append((clause, "no active probe in this family"))
    return problems
