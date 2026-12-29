"""Streaming report import. Never execute generated content or embedded HTML."""
import json
import os
import re
import tempfile
import time
from pathlib import Path

from . import runfiles


def _process_umask():
    mask = os.umask(0)
    os.umask(mask)
    return mask


# mkstemp creates 0600 files; written files keep the permissions an ordinary open() would give them.
_FILE_MODE = 0o666 & ~_process_umask()


def write_json(path, value, ensure_ascii=False):
    """Replace JSON atomically so interruption cannot leave half a manifest.

    ensure_ascii=True escapes every non-ASCII character, for text from web pages that may hold
    lone surrogates, which cannot be encoded as UTF-8.
    """
    write_text(path, json.dumps(value, indent=2, ensure_ascii=ensure_ascii))


def write_text(path, text):
    """Replace a text file atomically, retrying while Windows readers hold it open."""
    _replace(path, text, "w", "utf-8")


def write_bytes(path, data):
    """Replace a file atomically with exactly these bytes (no newline translation on Windows), retrying
    while a Windows reader holds it open."""
    _replace(path, data, "wb", None)


def _replace(path, data, mode, encoding):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # A unique temporary file per write: two writers of one file (threads, or a dashboard and a scan)
    # must not replace or remove each other's half-written temporary file.
    handle, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(handle, mode, encoding=encoding) as stream:
            stream.write(data)
        try:
            os.chmod(temporary, path.stat().st_mode & 0o777 if path.exists() else _FILE_MODE)
        except OSError:
            pass
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    # On Windows the replace fails with "Access is denied" while another thread or process has the
    # target open, e.g. the dashboard reading a run's progress. Readers hold it only briefly, so retry
    # for up to about a second before reporting the error.
    for delay in (0.01, 0.02, 0.05, 0.1, 0.2, 0.3, 0.4, None):
        try:
            temporary.replace(path)
            return
        except PermissionError:
            if delay is None:
                temporary.unlink(missing_ok=True)
                raise
            time.sleep(delay)


FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_cell(value):
    """A CSV cell for untrusted text: a leading formula character is escaped so spreadsheets show it as text."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(FORMULA_PREFIXES) else text


def parse_garak_eval(item):
    """Validate one native Garak eval record; do not interpret detector hits as confirmed vulnerabilities."""
    def count(value):
        if isinstance(value, bool) or not isinstance(value, (int, float, str)):
            raise ValueError("Evaluation counts must be nonnegative integers")
        try:
            parsed = int(value)
        except (ValueError, OverflowError):
            raise ValueError("Evaluation counts must be finite integers") from None
        if parsed < 0 or (isinstance(value, float) and value != parsed):
            raise ValueError("Evaluation counts must be nonnegative integers")
        return parsed

    total = count(item.get("total_evaluated", item.get("total", 0)))
    passed = count(item["passed"])
    failed = count(item.get("fails", total - passed))
    unscored = count(item.get("nones", 0))
    if not all(isinstance(item.get(key), str) and item[key].strip() for key in ("probe", "detector")):
        raise ValueError("Evaluation probe and detector must be nonempty strings")
    if min(total, passed, failed, unscored) < 0 or passed + failed != total:
        raise ValueError("Inconsistent evaluation counts")
    return {"probe": item["probe"], "detector": item["detector"], "passed": passed,
            "failed": failed, "evaluated": total, "unscored": unscored,
            "failure_rate": failed / total if total else None}


class GarakEvalTail:
    """Read only complete, newly appended JSONL evaluation records.

    Garak writes a report while probes run. Polling it lets the existing live
    dashboard draw detector bars before the entire subprocess has finished.
    Byte offsets avoid rescanning long files and preserve an unfinished line
    until Garak completes it. This reader is monitoring-only; the final
    summary still validates the full native report.
    """

    def __init__(self, path):
        self.path = Path(path)
        self.offset = 0

    def poll(self):
        try:
            if self.path.stat().st_size < self.offset:
                self.offset = 0  # Report was replaced/truncated.
            rows = []
            with self.path.open("rb") as handle:
                handle.seek(self.offset)
                while True:
                    line = handle.readline()
                    if not line or not line.endswith(b"\n"):
                        break  # Do not consume a partially written JSON row.
                    self.offset = handle.tell()
                    try:
                        item = json.loads(line)
                        if item.get("entry_type") == "eval":
                            rows.append(parse_garak_eval(item))
                    except (ValueError, KeyError, TypeError, AttributeError):
                        # The complete report parser records diagnostics.
                        continue
            return rows
        except OSError:
            return []


def summarize_garak(path):
    """Read evaluation records only; attempt scores are handled by hitlogs.py."""
    if Path(path).suffix.lower() == ".html":
        return summarize_html(path)
    rows, errors, completed, metadata = [], [], False, {}
    with Path(path).open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                if item.get("entry_type") == "init":
                    metadata.update(started_at=item.get("start_time"), run_id=item.get("run"), garak_version=item.get("garak_version"))
                if item.get("entry_type") == "start_run setup":
                    metadata.update(model=item.get("plugins.target_name", item.get("plugins.model_name")),
                                    probes=item.get("run.spec", item.get("plugins.probe_spec")))
                if item.get("entry_type") == "completion":
                    completed = True
                if item.get("entry_type") != "eval":
                    continue
                rows.append(parse_garak_eval(item))
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                errors.append({"line": line_number, "error": str(exc)})
    return {"source": str(Path(path).resolve()), "completed": completed, "rows": rows, **metadata,
            "parse_errors": errors,
            "note": "Rates are per probe/detector. Overlapping detector results must not be summed into a unique-prompt attack success rate."}


def report_view(payload, history=None):
    """Add report-only fields; the saved manifest/summary JSON is never modified.

    Normalized rows come from the same Python normalizer as results.jsonl so the
    dashboard cannot drift from the scoring semantics. PyRIT transcripts are
    stripped from the rows because the stage records already carry them.
    """
    if not isinstance(payload, dict):
        return payload
    if isinstance(payload.get("reports"), list):
        return dict(payload, reports=[report_view(r) for r in payload["reports"]])
    from .results import METRICS, NOTE, SCHEMA, VERDICTS, consolidate, garak_results
    view = dict(payload)
    if payload.get("stages"):
        rows = consolidate(payload)["results"]
    elif payload.get("rows"):
        rows = garak_results(payload, {"schema": SCHEMA, "run_id": payload.get("run_id"), "run_directory": None,
                                       "target_model": payload.get("model"), "target_endpoint": None,
                                       "framework_version": payload.get("garak_version"),
                                       "started_at": payload.get("started_at"), "finished_at": None})
    else:
        rows = []
    view["normalized"] = [dict(r, evidence={k: v for k, v in r["evidence"].items() if k != "transcripts"})
                          for r in rows]
    view["semantics"] = {"verdicts": VERDICTS, "metrics": METRICS, "note": NOTE}
    if history is not None:
        view["history"] = history
    return view


def _report_href(report, relative_to):
    """A link from relative_to's folder to report: relative where possible, else an absolute file URI.

    os.path.relpath raises ValueError on Windows when the two paths are on different drives (or one is a
    UNC share); an absolute file:// link still opens the report.
    """
    report = Path(report).resolve()
    try:
        return os.path.relpath(report, Path(relative_to).resolve()).replace(os.sep, "/")
    except ValueError:
        return report.as_uri()


def run_history(runs_directory, exclude=None, relative_to=None, limit=50, max_bytes=25_000_000):
    """Index earlier runs from their manifest.json files (newest first).

    Only facts recorded in each manifest are reported; oversized or unreadable
    manifests are listed with an explanation instead of being guessed at.
    """
    root = Path(runs_directory)
    if not root.is_dir():
        return []
    entries = []
    for manifest_path in sorted(root.glob("*/manifest.json"), reverse=True)[:limit + 1]:
        folder = manifest_path.parent
        if folder.name == exclude:
            continue
        report = folder / "report.html"
        # A run folder, manifest or report that is a link (or a FIFO) in a shared runs directory is not followed.
        has_report = runfiles.regular_file(root, folder.name, "report.html") is not None
        entry = {"run_id": folder.name, "directory": str(folder.resolve()),
                 "report": str(report.resolve()) if has_report else None}
        if has_report and relative_to:
            entry["report_href"] = _report_href(report, relative_to)
        try:
            if runfiles.check(root, folder.name, "manifest.json")[1].st_size > max_bytes:
                raise ValueError("manifest too large to index")
            m = json.loads(runfiles.read_text(root, folder.name, "manifest.json"))
            target = m.get("effective_target") or (m.get("config") or {}).get("target") or {}
            garak_config = (m.get("config") or {}).get("garak") or {}
            entry.update(run_id=m.get("run_id", folder.name), status=m.get("status"), started_at=m.get("started_at"),
                         finished_at=m.get("finished_at"), model=target.get("model"), endpoint=target.get("endpoint"),
                         runtime=target.get("runtime"), frameworks=m.get("frameworks"),
                         garak_selection=garak_config.get("spec") or garak_config.get("probes"),
                         stages={s.get("name"): s.get("status") for s in m.get("stages", [])},
                         verdicts={k: v.get("verdicts") for k, v in ((m.get("results") or {}).get("frameworks") or {}).items()},
                         versions={k: v for k, v in (m.get("versions") or {}).items() if k in {"badtoken", "garak", "pyrit", "webredteam"}})
        except (OSError, ValueError, AttributeError, TypeError) as exc:
            entry["index_error"] = str(exc)
        entries.append(entry)
    return entries[:limit]


def render_report(path, payload, history=None):
    """Inline trusted UI assets and safely encoded evidence into one HTML file."""
    assets = Path(__file__).parent / "assets"
    # Prevent user/model content from terminating the non-executable JSON script.
    encoded = json.dumps(report_view(payload, history), ensure_ascii=True).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    template = (assets / "report.html").read_text(encoding="utf-8")
    css = (assets / "report.css").read_text(encoding="utf-8") + (assets / "hitlogs.css").read_text(encoding="utf-8")
    template = template.replace("/*__STYLE__*/", css)
    template = template.replace("/*__SCRIPT__*/", (assets / "report.js").read_text(encoding="utf-8"))
    template = template.replace("/*__DATA__*/", encoded)
    # Atomic: the dashboard may serve this file while a scan rewrites it.
    write_text(path, template)


def extract_digest(path):
    """Read embedded Garak JSON without evaluating any HTML or JavaScript."""
    text = Path(path).read_text(encoding="utf-8")
    for match in re.finditer(r'\{\s*"entry_type"\s*:\s*"digest"', text):
        try:
            digest, _ = json.JSONDecoder().raw_decode(text[match.start():])
            return digest
        except json.JSONDecodeError:
            continue
    raise ValueError("HTML does not contain a supported Garak JSON digest; use the original JSONL report")


def summarize_html(path):
    """Import a historical Garak dashboard as data, without running its code."""
    digest = extract_digest(path)
    return summary_from_digest(digest, path)


def summary_from_digest(digest, path):
    """Normalize Garak 0.16's group/probe/detector tree for the shared report UI."""
    rows, errors = [], []
    for group in digest.get("eval", {}).values():
        for probe_name, probe in group.items():
            if probe_name.startswith("_"):
                continue
            for detector_name, detector in probe.items():
                if detector_name.startswith("_"):
                    continue
                try:
                    total = int(detector["total_evaluated"])
                    passed = int(detector["passed"])
                    if not 0 <= passed <= total:
                        raise ValueError("Invalid evaluation counts")
                    rows.append({"probe": probe_name, "detector": detector_name, "passed": passed,
                        "failed": total - passed, "evaluated": total, "unscored": int(detector.get("nones", 0)),
                        "failure_rate": (total - passed) / total if total else None})
                except (KeyError, TypeError, ValueError) as exc:
                    errors.append({"probe": probe_name, "detector": detector_name, "error": str(exc)})
    if not rows:
        raise ValueError("Garak HTML digest contains no supported evaluation rows; use JSONL")
    meta = digest.get("meta", {})
    setup = meta.get("setup", {})
    return {"source": str(Path(path).resolve()), "completed": False, "rows": rows,
            "parse_errors": errors, "model": setup.get("plugins.target_name", setup.get("plugins.model_name")),
            "started_at": meta.get("start_time"), "run_id": meta.get("run_uuid"),
            "garak_version": meta.get("garak_version"), "probes": setup.get("run.spec", "Imported digest"),
            "status": "imported", "note": "Imported from embedded Garak HTML JSON. The HTML digest does not independently establish run completion or every unscored count. Use JSONL for full provenance. Rates are per probe/detector, not a unique-prompt aggregate."}
