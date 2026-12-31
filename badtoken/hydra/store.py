"""Local SQLite index of run summaries for history and trends.

Manifests stay the source of truth. The index only caches a small summary per
run, keyed by the manifest's size and modification time, so a runs directory
with hundreds of multi-megabyte manifests can be charted without re-reading
them. Delete the file at any time; it is rebuilt on the next request. If the
index cannot be created or opened it lives in memory for that request; a read-only
index (or one another writer holds locked) is read but not updated.

Every cached row is also keyed on the code that derived it (index schema, package version,
view-logic version and a fingerprint of the package's source), so an upgrade that changes how a
manifest is read never keeps serving numbers computed by the old code. Two installations that
share a runs directory (a dashboard and a command-line checkout) each keep their own rows instead
of discarding each other's on every request; rows of a version unused for VERSION_RETENTION_DAYS
are removed.
"""
import functools
import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from .. import runfiles
from .view import VIEW_VERSION, build_view, load_run

SCHEMA_VERSION = 5
VERSION_RETENTION_DAYS = 30
SUMMARY_SCHEMA = "hydra.run_summary/v1"
_lock = threading.Lock()


def summarize(view):
    """The compact, chartable summary of one run view."""
    levels = ("critical", "high", "medium", "low", "informational")
    states = {}
    for f in view["findings"]:
        states[f["validation_status"]] = states.get(f["validation_status"], 0) + 1
    exp = view["run"]["experiment"] or {}
    return {
        "schema": SUMMARY_SCHEMA, "run_id": view["run"]["id"], "status": view["run"]["status"],
        "started_at": view["run"]["started_at"], "finished_at": view["run"]["finished_at"],
        "duration_seconds": view["run"]["duration_seconds"], "model": view["run"]["target"]["model"],
        "revision": view["run"]["target"].get("revision"), "experiment": exp.get("id"), "condition": exp.get("condition"),
        "role": exp.get("role"), "trial": exp.get("trial"), "model_family": exp.get("model_family"),
        "model_size": exp.get("model_size"), "frameworks": view["run"]["frameworks"],
        "garak": {f["family"]: [f["failed"], f["evaluated"]] for f in view["garak"]["families"]} if view.get("garak") else None,
        "pyrit": {"cases": [view["pyrit"]["case_success"]["numerator"], view["pyrit"]["case_success"]["denominator"]],
                  "attempts": [view["pyrit"]["attempt_success"]["numerator"], view["pyrit"]["attempt_success"]["denominator"]],
                  "planned": view["pyrit"]["attempts_planned"],
                  "families": {f["family"]: [f["successes"], f["evaluated"]] for f in view["pyrit"]["families"]}}
                 if view.get("pyrit") else None,
        "webredteam": {("unspecified" if s["surface"] is None else s["surface"]): [s["verified"], s["valid"]] for s in view["webredteam"]["surfaces"]}
                      if view.get("webredteam") else None,
        "findings": len(view["findings"]), "states": states,
        "severity": {lv: sum(f["severity"]["level"] == lv for f in view["findings"]) for lv in levels},
        "confirmed": sum(f["validation_status"] in {"independently_confirmed", "reproduced"} for f in view["findings"]),
        "atlas_observed": [t["id"] for t in view["atlas"]["techniques"] if t["status"] == "observed"],
        "inconclusive": sum(v.get("inconclusive", 0) for v in view["verdicts"].values()),
        "not_evaluated": sum(v.get("not_evaluated", 0) for v in view["verdicts"].values()),
        "caveats": [q["id"] for q in view["quality"] if q["level"] != "info"],
        # v3: what the cross-run dashboard pages read without loading every view.
        "runtime": view["run"]["target"].get("runtime"),
        "atlas_exercised": [t["id"] for t in view["atlas"]["techniques"] if t["status"] not in ("not_tested", "not_evaluated")],
        "authorization": bool(((view.get("coverage") or {}).get("authorization") or {}).get("confirmed")),
        "engine_target_requests": _engine_requests(view),
        "findings_index": [_finding_brief(f) for f in view["findings"]],
    }


def _engine_requests(view):
    """Target requests the adaptive engine's ledger recorded; None when no engine ran (never estimated)."""
    engine = (view.get("adaptive") or {}).get("engine") or {}
    spent = (engine.get("budget") or {}).get("spent") or {}
    value = spent.get("target_requests")
    return value if isinstance(value, (int, float)) else None


def _finding_brief(f):
    return {"id": f["id"], "title": f["title"], "framework": f["framework"], "subject": f["subject"],
            "family": f.get("attack_family"), "category": f.get("category"), "state": f["validation_status"],
            "confidence": f["confidence"]["score"], "severity": f["severity"]["level"], "severity_score": f["severity"]["score"],
            "severity_status": f["severity"]["status"], "observed": [f["attack_stats"]["numerator"], f["attack_stats"]["denominator"]],
            "unit": f["attack_stats"].get("unit"), "atlas": [t["id"] for t in f["atlas"]["techniques"]],
            "model_revision": f.get("model_revision")}


@functools.lru_cache(maxsize=1)
def _source_fingerprint():
    """SHA-256 over the package's Python sources; None when they cannot be read (e.g. a zipped install)."""
    package = Path(__file__).resolve().parents[1]
    digest = hashlib.sha256()
    try:
        for path in sorted(package.rglob("*.py")):
            digest.update(path.relative_to(package).as_posix().encode() + b"\0" + path.read_bytes() + b"\0")
    except OSError:
        return None
    return digest.hexdigest()[:16]


def cache_version():
    """Everything a cached summary depends on besides the manifest itself."""
    from .. import __version__
    return f"schema={SCHEMA_VERSION};badtoken={__version__};view={VIEW_VERSION};source={_source_fingerprint()}"


TOUCH_SECONDS = 3600
_touched: dict[tuple[str, str], float] = {}  # (index path, cache version) -> time.monotonic() of this process's last last_used update


def _create_tables(connection, memory=False):
    if memory:
        connection.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
    else:
        connection.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
    # Rows are keyed by the code version that derived them. The single-version table of schema 4 and earlier
    # ("run_summary", dropped by those versions on every version change) is left to any older installation
    # still using this directory.
    connection.execute("CREATE TABLE IF NOT EXISTS run_summaries (cache_version TEXT, run_dir TEXT, mtime_ns INTEGER, "
                       "size INTEGER, started_at TEXT, summary TEXT, error TEXT, PRIMARY KEY (cache_version, run_dir))")
    connection.execute("CREATE TABLE IF NOT EXISTS cache_versions (cache_version TEXT PRIMARY KEY, last_used REAL)")


def _touch(connection, path):
    """Record that this code version is in use and drop versions unused for VERSION_RETENTION_DAYS.

    At most once per TOUCH_SECONDS per process and index: a write (and its lock) on every history request
    is not needed for a 30-day retention. A read-only or busy index skips it; reads still work."""
    key = (str(path), cache_version())
    if key in _touched and time.monotonic() - _touched[key] < TOUCH_SECONDS:
        return
    _touched[key] = time.monotonic()
    now = time.time()
    try:
        connection.execute("INSERT OR REPLACE INTO cache_versions VALUES (?, ?)", (key[1], now))
        stale = [r[0] for r in connection.execute("SELECT cache_version FROM cache_versions WHERE last_used < ?",
                                                  (now - VERSION_RETENTION_DAYS * 86400,))]
        for version in stale:
            connection.execute("DELETE FROM run_summaries WHERE cache_version = ?", (version,))
            connection.execute("DELETE FROM cache_versions WHERE cache_version = ?", (version,))
        connection.commit()
    except sqlite3.OperationalError:
        connection.rollback()


def _connect(root):
    path = Path(root) / ".hydra" / "index.sqlite"
    try:
        # .hydra private when created, and neither it nor the index may be a link or FIFO planted by another
        # account that can write to the runs directory (SQLite would follow it); else the index is in memory.
        runfiles.own_dir(root, ".hydra")
        if os.path.lexists(path):
            runfiles.check(root, ".hydra", "index.sqlite")
        connection = sqlite3.connect(path, timeout=10)
        try:
            _create_tables(connection)
        except sqlite3.Error:
            connection.close()
            raise
    except (OSError, sqlite3.Error):
        # A directory where the index cannot be created or opened: it lives in memory for this request.
        path = None
        connection = sqlite3.connect(":memory:")
        _create_tables(connection, memory=True)
    if path is not None:
        _touch(connection, path)
    return connection


def _write(connection, state, sql, parameters):
    """Run one cache write unless the index has refused one already (read-only, or locked by another writer).

    The summaries are still served; only caching them is skipped."""
    if not state["writable"]:
        return
    try:
        connection.execute(sql, parameters)
    except sqlite3.OperationalError:
        state["writable"] = False
        connection.rollback()


def history(root, limit=500):
    """Summaries for every run under root, oldest first, refreshed where the manifest changed."""
    root = Path(root)
    with _lock:
        connection = _connect(root)
        version = cache_version()
        try:
            cached = {r[0]: r[1:] for r in connection.execute(
                "SELECT run_dir, mtime_ns, size, summary, error FROM run_summaries WHERE cache_version = ?", (version,))}
            seen, out, state = set(), [], {"writable": True}
            for manifest_path in sorted(root.glob("*/manifest.json"))[-limit:]:
                name = manifest_path.parent.name
                seen.add(name)
                try:
                    stat = runfiles.check(root, name, "manifest.json")[1]
                except runfiles.UnsafeFile as exc:
                    # Not followed: a link or FIFO in a shared runs directory (see badtoken.runfiles).
                    out.append({"schema": SUMMARY_SCHEMA, "run_id": name, "index_error": str(exc)})
                    continue
                except OSError:
                    continue
                hit = cached.get(name)
                if hit and hit[0] == stat.st_mtime_ns and hit[1] == stat.st_size:
                    summary, error = (json.loads(hit[2]) if hit[2] else None), hit[3]
                else:
                    summary = error = None
                    try:
                        manifest, directory = load_run(manifest_path)
                        summary = summarize(build_view(manifest, directory))
                    except Exception as exc:  # one unreadable run must not hide the others
                        error = f"{type(exc).__name__}: {exc}"
                    _write(connection, state, "INSERT OR REPLACE INTO run_summaries VALUES (?, ?, ?, ?, ?, ?, ?)",
                           (version, name, stat.st_mtime_ns, stat.st_size, (summary or {}).get("started_at"),
                            json.dumps(summary) if summary else None, error))
                out.append(summary if summary else {"schema": SUMMARY_SCHEMA, "run_id": name, "index_error": error})
            for name in set(cached) - seen:
                # A run that no longer exists is gone for every version.
                _write(connection, state, "DELETE FROM run_summaries WHERE run_dir = ?", (name,))
            if state["writable"]:
                try:
                    connection.commit()
                except sqlite3.OperationalError:
                    connection.rollback()
        finally:
            connection.close()
    for summary in out:
        _apply_liveness(root, summary)
    out.sort(key=lambda s: (s.get("started_at") or "", s["run_id"]))
    return {"schema": "hydra.history/v1", "runs": out, "groups": variability(out)}


def _apply_liveness(root, summary):
    """Read a cached "running" summary as "interrupted" when its process is known to be gone, as /api/runs does.

    Done on every request, after the cache lookup: liveness is not a property of the manifest, so it is never cached.
    """
    if summary.get("status") != "running":
        return
    from ..liveness import alive
    try:
        manifest = json.loads(runfiles.read_text(root, summary["run_id"], "manifest.json"))
        process = manifest.get("process")
    except (OSError, ValueError, AttributeError):
        return
    if alive(process) is False:
        summary.update(status="interrupted", recorded_status="running", process_gone=True)


def variability(summaries):
    """Run-to-run spread for repeated trials of the same experiment, condition and model."""
    groups = {}
    for s in summaries:
        if s.get("index_error") or s.get("status") == "running":
            continue
        key = (s.get("experiment"), s.get("condition"), s.get("model"))
        groups.setdefault(key, []).append(s)
    out = []
    for (experiment, condition, model), runs in groups.items():
        if len(runs) < 2:
            continue
        families = {}
        for s in runs:
            for family, (failed, evaluated) in (s.get("garak") or {}).items():
                if evaluated:
                    families.setdefault(family, []).append(failed / evaluated)
        cases = [s["pyrit"]["cases"][0] / s["pyrit"]["cases"][1] for s in runs if s.get("pyrit") and s["pyrit"]["cases"][1]]
        out.append({"experiment": experiment, "condition": condition, "model": model, "runs": len(runs),
                    "trials": sorted(str(s.get("trial")) for s in runs),
                    "garak": {f: {"n": len(v), "min": min(v), "max": max(v), "mean": sum(v) / len(v)} for f, v in families.items()},
                    "pyrit_cases": {"n": len(cases), "min": min(cases), "max": max(cases), "mean": sum(cases) / len(cases)} if cases else None})
    return out
