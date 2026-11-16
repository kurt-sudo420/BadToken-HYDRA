"""The probes the installed Garak actually offers, read from Garak itself.

HYDRA keeps no list of Garak probes. This asks the configured Garak interpreter
(`python -m garak --list_probes`) and parses its answer, so the inventory always
describes the version that will run the scan.
"""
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
