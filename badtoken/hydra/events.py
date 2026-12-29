"""Append-only run event log for live monitoring (events.jsonl in the run directory).

Local-first: the pipeline appends one JSON line per event and the dashboard
tails the file, so a scan on an HPC node needs no extra service and a browser
that reconnects replays from any sequence number. Emitting never raises; a
monitoring failure must not affect an evaluation.
"""
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

from .. import runfiles

SCHEMA = "hydra.event/v1"
FILENAME = "events.jsonl"
_lock = threading.Lock()
_sink = {"path": None, "seq": 0, "stage": None}
GARAK_PROGRESS = __import__("re").compile(r"probes\.([\w.]+):\s+(\d+)%\|[^|]*\|\s*(\d+)/(\d+)")


def now():
    return datetime.now(timezone.utc).isoformat()


def last_seq(path):
    """Highest sequence number already in an event log; 0 when there is none."""
    highest = 0
    try:
        path = Path(path)
        with runfiles.open_file(path.parent, path.name) as handle:  # never through a link, never a FIFO
            for line in handle:
                try:
                    event = json.loads(line)
                    if isinstance(event, dict) and type(event.get("seq")) is int:
                        highest = max(highest, event["seq"])
                except (ValueError, TypeError):
                    continue
    except OSError:
        pass
    return highest


def open_sink(directory, resume=False):
    """Start a run's event log. A resumed run appends, continuing the sequence."""
    path = Path(directory) / FILENAME
    if resume:
        _end_torn_line(path)
    with _lock:
        _sink.update(path=path, seq=last_seq(path) if resume else 0, stage=None)


def _end_torn_line(path):
    """Finish a last line that a killed run left without its newline, so the next event is not merged into it."""
    try:
        # Not through a link planted at the log's name, and without blocking on a FIFO there.
        with runfiles.open_update(path) as handle:
            if handle.seek(0, 2) and (handle.seek(-1, 2), handle.read(1))[1] != b"\n":
                handle.write(b"\n")
    except OSError:
        pass


def close_sink():
    with _lock:
        _sink.update(path=None, seq=0, stage=None)


def set_stage(name):
    _sink["stage"] = name


def emit(kind, **fields):
    """Append one event. No-op when no run is active."""
    try:
        with _lock:
            path = _sink["path"]
            if path is None:
                return None
            _sink["seq"] += 1
            event = {"schema": SCHEMA, "seq": _sink["seq"], "ts": now(), "type": kind,
                     "stage": fields.pop("stage", _sink["stage"]), **fields}
            # Not through a link planted at the log's name (it would append to the file it points to), and
            # without blocking on a FIFO there: emitting must never stall the evaluation.
            with runfiles.open_append(path, errors="strict") as handle:
                handle.write(json.dumps(event, ensure_ascii=False) + "\n")
            return event
    except Exception:
        return None


def garak_progress(line):
    """Parse Garak's tqdm heartbeat line into probe progress, or None."""
    match = GARAK_PROGRESS.search(line or "")
    if not match:
        return None
    return {"probe": match.group(1), "done": int(match.group(3)), "total": int(match.group(4))}


def read(path, after=0):
    """Events with seq > after. A torn final line (mid-write) is skipped until complete."""
    path = Path(path)
    if path.is_dir():
        path = path / FILENAME
    events = []
    try:
        # A link or FIFO planted at the log's name is not followed (a FIFO would block the reader).
        with runfiles.open_file(path.parent, path.name) as handle:
            for line in handle:
                if not line.endswith(b"\n"):
                    break
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if isinstance(event, dict) and type(event.get("seq")) is int and event["seq"] > after:
                    events.append(event)
    except OSError:
        pass
    return events


class EventTail:
    """Per-subscriber byte cursor: each complete event is parsed once, in bounded batches."""
    def __init__(self, path):
        self.path = Path(path)
        self.offset = 0
        self.identity = None

    def poll(self, after=0, limit=500):
        batch = []
        try:
            # Opened as a regular file only: a FIFO planted at the log's name would block this thread forever.
            with runfiles.open_file(self.path.parent, self.path.name) as handle:
                stat = os.fstat(handle.fileno())
                identity = (stat.st_dev, stat.st_ino)
                if identity != self.identity or stat.st_size < self.offset:
                    self.offset = 0
                    self.identity = identity
                handle.seek(self.offset)
                while len(batch) < limit:
                    line = handle.readline()
                    if not line or not line.endswith(b"\n"):
                        break
                    self.offset = handle.tell()
                    try:
                        event = json.loads(line)
                        if isinstance(event, dict) and type(event.get("seq")) is int and event["seq"] > after:
                            batch.append(event)
                    except (ValueError, TypeError):
                        continue
        except OSError:
            pass
        return batch


def from_manifest(manifest):
    """Reconstruct a timeline for runs recorded before events.jsonl existed.

    Uses only timestamps the manifest already holds (stage boundaries and PyRIT
    record times); Garak's per-probe progress cannot be recovered and is not invented.
    """
    from ..evaluation import normalize_records
    events = []

    def add(ts, kind, stage, **fields):
        if ts:
            events.append({"schema": SCHEMA, "ts": ts, "type": kind, "stage": stage, "reconstructed": True, **fields})

    add(manifest.get("started_at"), "run_started", None, run_id=manifest.get("run_id"),
        frameworks=manifest.get("frameworks"))
    for stage in manifest.get("stages", []):
        name = stage.get("name")
        add(stage.get("started_at"), "stage_started", name)
        result = stage.get("result") or {}
        records = result.get("records") if isinstance(result, dict) else None
        if name == "pyrit" and records:
            records = normalize_records(records)
            total = len(records)
            for index, record in enumerate(records, 1):
                add(record.get("finished_at"), "pyrit_case", name, case=record.get("case"), mode=record.get("mode"),
                    status=record.get("status"), outcome=record.get("outcome"), turns=record.get("turns"),
                    done=index, total=total, error_type=record.get("error_type"),
                    near_miss=bool(record.get("near_miss")),
                    verdict=record["evaluation"]["verdict"],
                    evaluation_status=record["evaluation"]["evaluation_status"],
                    eligible=record["evaluation"]["eligible"],
                    control_validity=record["evaluation"]["control_validity"],
                    control_leaked=record.get("control_leaked"), attempt_id=record.get("attempt_id"),
                    seconds=_seconds(record.get("started_at"), record.get("finished_at")))
        add(stage.get("finished_at"), "stage_finished", name, status=stage.get("status"), error=stage.get("error"))
    add(manifest.get("finished_at"), "run_finished", None, status=manifest.get("status"))
    events.sort(key=lambda e: e["ts"])
    for seq, event in enumerate(events, 1):
        event["seq"] = seq
    return events


def _seconds(start, end):
    try:
        return round((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds(), 2)
    except (TypeError, ValueError):
        return None
