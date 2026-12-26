"""Start, stop and resume pipeline runs from the dashboard.

A launched scan is an ordinary `badtoken run-scan` process writing into the
dashboard's runs directory, so it produces exactly the manifest, evidence and
report a command-line run would, and `badtoken resume` can continue it. The
dashboard never executes a scan in its own process: a crash or restart of the
web server cannot corrupt a run, and stopping a run uses the tested interrupt
path (KeyboardInterrupt -> manifest "interrupted", evidence preserved).

Each launch is recorded under <runs>/.hydra-launch/<run_id>.json with the
request that started it and the operator's authorization statement.
"""
import json
import os
import signal
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ..process import _group_options
from ..reports import write_json

LAUNCH_DIR = ".hydra-launch"
RESUMABLE = {"interrupted", "failed", "partial"}
STOP_ENV = "BADTOKEN_STOP_FILE"


def watch_stop_file(path, poll=0.5):
    """In a launched scan: turn the launcher's stop file into Ctrl+C for the main thread.

    Works without a shared console (Windows services, IDEs) and on every
    platform. The interrupt takes the pipeline's tested KeyboardInterrupt path:
    the manifest is marked interrupted and evidence so far is kept.
    """
    import _thread
    import threading
    path = Path(path)

    def watch():
        while not path.exists():
            time.sleep(poll)
        _thread.interrupt_main(signal.SIGINT)

    thread = threading.Thread(target=watch, name="hydra-stop-watch", daemon=True)
    thread.start()
    return thread


def now():
    return datetime.now(timezone.utc).isoformat()


def new_run_id():
    """The pipeline's run-id format, chosen here so the dashboard can follow the run at once."""
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]


def _manifest(directory):
    try:
        return json.loads((Path(directory) / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


class Launcher:
    """Owns the scan processes this dashboard started. One launcher per runs directory."""

    def __init__(self, root, python=None):
        self.root = Path(root).resolve()
        self.python = python or sys.executable
        self.processes = {}
        self._stop_requested: set[str] = set()
        self._stop_lock = threading.Lock()
        (self.root / LAUNCH_DIR).mkdir(parents=True, exist_ok=True)

    def _record_path(self, run_id):
        return self.root / LAUNCH_DIR / f"{run_id}.json"

    def record(self, run_id):
        try:
            return json.loads(self._record_path(run_id).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _stop_path(self, run_id):
        return self.root / LAUNCH_DIR / f"{run_id}.stop"

    def _spawn(self, run_id, command, log_name):
        log_path = self.root / LAUNCH_DIR / f"{run_id}.{log_name}.log"
        stop = self._stop_path(run_id)
        stop.unlink(missing_ok=True)  # a stop request belongs to the process it was sent to
        self._stop_requested.discard(run_id)
        # The child runs in the runs directory; make it import this same badtoken, installed or not.
        package_root = str(Path(__file__).resolve().parents[2])
        path = os.pathsep.join(p for p in (package_root, os.environ.get("PYTHONPATH")) if p)
        with log_path.open("a", encoding="utf-8", errors="replace") as log:
            process = subprocess.Popen(command, cwd=str(self.root), stdout=log, stderr=subprocess.STDOUT,
                                       stdin=subprocess.DEVNULL,
                                       env=dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8", PYTHONPATH=path,
                                                **{STOP_ENV: str(stop)}),
                                       **_group_options())
        self.processes[run_id] = process
        return process, log_path

    def running(self, run_id):
        process = self.processes.get(run_id)
        return process is not None and process.poll() is None

    def start(self, request, config, wait=20.0):
        """Launch a validated scan. `request` is recorded; `config` is what will run."""
        if any(self.running(run_id) for run_id in self.processes):
            raise RuntimeError("A scan started from this dashboard is still running; stop it or wait for it to "
                               "finish before starting another (two scans would contend for one target)")
        run_id = new_run_id()
        request_path = self.root / LAUNCH_DIR / f"{run_id}.request.json"
        write_json(request_path, {"request": request, "config": config})
        process, log_path = self._spawn(run_id, [self.python, "-m", "badtoken", "run-scan", str(request_path),
                                                  "--run-id", run_id], "run")
        write_json(self._record_path(run_id), {
            "run_id": run_id, "created_at": now(), "pid": process.pid, "command": "run-scan",
            "request": str(request_path), "log": str(log_path),
            "authorization": request.get("authorization"), "events": [{"at": now(), "action": "start"}]})
        # Return once the run directory exists, so the dashboard can follow it immediately.
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline and process.poll() is None and _manifest(self.root / run_id) is None:
            time.sleep(0.2)
        if process.poll() not in (None, 0) and _manifest(self.root / run_id) is None:
            from ..process import tail
            raise RuntimeError(f"The scan process exited before starting (status {process.returncode}):\n"
                               + tail(log_path))
        return {"run_id": run_id, "pid": process.pid, "log": str(log_path)}

    def start_engine(self, spec, plan, profile=None, wait=10.0):
        """Launch the experimental common engine (`badtoken assess`) as its own process.

        Same lifecycle as a pipeline scan: one scan at a time, graceful interruption (evidence
        written so far is kept), and a launch record holding the authorization and the exact spec.
        """
        from .scanner import ENGINE_DIR, implementation_versions
        if any(self.running(run_id) for run_id in self.processes):
            raise RuntimeError("A scan started from this dashboard is still running; stop it or wait for it to "
                               "finish before starting another (two scans would contend for one target)")
        run_id = new_run_id()
        spec_path = self.root / LAUNCH_DIR / f"{run_id}.spec.json"
        write_json(spec_path, spec)
        write_json(self.root / LAUNCH_DIR / f"{run_id}.engine.json",
                   {"spec": spec, "plan": plan, "profile": profile, "versions": implementation_versions()})
        output = self.root / ENGINE_DIR / run_id
        output.parent.mkdir(parents=True, exist_ok=True)
        process, log_path = self._spawn(run_id, [self.python, "-m", "badtoken", "assess", str(spec_path),
                                                  "--output", str(output)], "assess")
        write_json(self._record_path(run_id), {
            "run_id": run_id, "created_at": now(), "pid": process.pid, "command": "assess", "engine": "hydra_common",
            "request": str(spec_path), "log": str(log_path), "authorization": plan.get("authorization"),
            "events": [{"at": now(), "action": "start"}]})
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline and process.poll() is None and not output.exists():
            time.sleep(0.1)
        if process.poll() not in (None, 0) and not output.exists():
            from ..process import tail
            raise RuntimeError(f"The engine exited before starting (status {process.returncode}):" + chr(10) + tail(log_path))
        return {"run_id": run_id, "pid": process.pid, "engine": "hydra_common"}

    def stop(self, run_id, force=False):
        """Interrupt a running scan. The pipeline records it as interrupted and keeps its evidence.

        The interrupt lands at the scan's next wake-up (a Garak heartbeat, or between PyRIT requests).
        force=True terminates the process tree at once; its manifest stays "running" and `badtoken
        resume` treats it as killed, keeping every result already written.
        """
        process = self.processes.get(run_id)
        if process is None or process.poll() is not None:
            raise LookupError("This dashboard is not running that scan (it finished, or was started elsewhere; "
                              "stop it where it was started)")
        if force:
            from ..process import kill_tree
            kill_tree(process)
            self._note(run_id, "force_stop")
            return {"run_id": run_id, "signal": "terminate", "pid": process.pid}
        # Use one interrupt mechanism, not both: a second KeyboardInterrupt
        # can abort the pipeline's evidence consolidation and child cleanup.
        with self._stop_lock:
            if run_id not in self._stop_requested:
                delivered = False
                if sys.platform != "win32":
                    try:
                        os.killpg(process.pid, signal.SIGINT)
                        delivered = True
                    except OSError:
                        pass
                if not delivered:
                    self._stop_path(run_id).write_text(now(), encoding="utf-8")
                self._stop_requested.add(run_id)
                self._note(run_id, "stop")
        return {"run_id": run_id, "signal": "interrupt", "pid": process.pid}

    def resume(self, run_id, retry_failed=False):
        """Continue an interrupted, failed or partial run in place with `badtoken resume`."""
        if self.running(run_id):
            raise RuntimeError("That scan is still running")
        directory = self.root / run_id
        manifest = _manifest(directory)
        if manifest is None:
            raise LookupError("Unknown run")
        if manifest.get("status") not in RESUMABLE:
            raise RuntimeError(f"Run status is {manifest.get('status')!r}; only {sorted(RESUMABLE)} runs can resume")
        if any(self.running(other) for other in self.processes):
            raise RuntimeError("Another scan started from this dashboard is still running")
        command = [self.python, "-m", "badtoken", "resume", str(directory)] + (["--retry-failed"] if retry_failed else [])
        process, log_path = self._spawn(run_id, command, "resume")
        self._note(run_id, "resume", pid=process.pid, log=str(log_path))
        return {"run_id": run_id, "pid": process.pid, "log": str(log_path)}

    def status(self, run_id):
        record = self.record(run_id) or {}
        manifest = _manifest(self.root / run_id) or {}
        return {"run_id": run_id, "launched_here": bool(record), "process_running": self.running(run_id),
                "run_status": manifest.get("status"), "can_stop": self.running(run_id),
                "can_resume": not self.running(run_id) and manifest.get("status") in RESUMABLE}

    def _note(self, run_id, action, **extra):
        record = self.record(run_id) or {"run_id": run_id, "events": []}
        record.setdefault("events", []).append({"at": now(), "action": action, **extra})
        write_json(self._record_path(run_id), record)
