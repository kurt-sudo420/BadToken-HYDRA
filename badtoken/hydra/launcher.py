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

from .. import liveness, runfiles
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
        return json.loads(runfiles.read_text(directory, "manifest.json"))
    except (OSError, ValueError):
        return None


def _manifest_process(directory):
    manifest = _manifest(directory)
    process = manifest.get("process") if isinstance(manifest, dict) else None
    return process if isinstance(process, dict) else None


def _same_process(a, b):
    """Whether two recorded process identities name one process (host, PID and start token)."""
    return (a.get("host") == b.get("host") and str(a.get("pid")) == str(b.get("pid"))
            and a.get("start") == b.get("start"))


_UNSET = object()


class UntrustedRun(RuntimeError):
    """A run the dashboard will not resume: another account owns or can change its directory or manifest."""


def _taken_over(directory, pid, before=_UNSET):
    """Whether the run's manifest names a new process as the one executing it.

    That is process `pid`, or any process record other than `before` (the one the manifest held before the
    resume was spawned): on Windows a virtual environment's python.exe is a launcher that starts the real
    interpreter as a child with another PID, and that child is what writes itself into the manifest.
    """
    process = _manifest_process(directory)
    if process is None:
        return False
    return process.get("pid") == pid or (before is not _UNSET and process != before)


class Launcher:
    """Starts, stops and resumes dashboard scans in one runs directory.

    The processes this dashboard started are held as Popen objects. A scan that
    another dashboard on the same directory started, or that survived a restart of
    this one, is found through its launch record, which stores the scan process's
    identity (PID, host and start time). Either kind counts as running, so two
    scans never contend for one target, and either kind can be stopped here.
    """

    def __init__(self, root, python=None):
        self.root = Path(root).resolve()
        self.python = python or sys.executable
        self.processes = {}
        # Interrupts already sent, keyed by (run_id, pid, start token): a second interrupt to the same
        # process can abort its evidence consolidation, but a resumed run is a different process.
        self._stop_requested: set = set()
        self._stop_lock = threading.Lock()
        # Check-then-spawn must be atomic: request handlers run in a thread pool.
        self._launch_lock = threading.Lock()
        self._record_lock = threading.RLock()
        # Created private when missing (an existing directory keeps its mode): on a shared node, launch records,
        # logs and run folders must not be writable by the group a setgid project space would grant.
        runfiles.private_dir(self.root)
        runfiles.private_dir(self.root / LAUNCH_DIR)

    def _record_path(self, run_id):
        return self.root / LAUNCH_DIR / f"{run_id}.json"

    def record(self, run_id):
        try:
            return json.loads(runfiles.read_text(self.root / LAUNCH_DIR, f"{run_id}.json"))
        except (OSError, ValueError):
            return None

    def _stop_path(self, run_id):
        return self.root / LAUNCH_DIR / f"{run_id}.stop"

    def _spawn(self, run_id, command, log_name):
        log_path = self.root / LAUNCH_DIR / f"{run_id}.{log_name}.log"
        stop = self._stop_path(run_id)
        stop.unlink(missing_ok=True)  # a stop request belongs to the process it was sent to
        with self._stop_lock:
            self._stop_requested = {key for key in self._stop_requested if key[0] != run_id}
        # The child runs in the runs directory; make it import this same badtoken, installed or not.
        package_root = str(Path(__file__).resolve().parents[2])
        path = os.pathsep.join(p for p in (package_root, os.environ.get("PYTHONPATH")) if p)
        with runfiles.open_append(log_path) as log:  # never through a link planted at the log's name
            process = subprocess.Popen(command, cwd=str(self.root), stdout=log, stderr=subprocess.STDOUT,
                                       stdin=subprocess.DEVNULL,
                                       env=dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8", PYTHONPATH=path,
                                                **{STOP_ENV: str(stop)}),
                                       **_group_options())
        self.processes[run_id] = process
        return process, log_path

    def _own(self, run_id):
        process = self.processes.get(run_id)
        return process if process is not None and process.poll() is None else None

    def _vouched(self, run_id, identity):
        """Whether run_id's manifest still says "running" and names the same process as its launch record.

        Launch records are kept after a scan ends, so a record alone proves nothing about a process that
        cannot be inspected: its PID may since have been reused by another account's program.
        """
        if not liveness.same_host(identity):
            return False
        manifest = _manifest(self.root / run_id)
        if not isinstance(manifest, dict) or manifest.get("status") != "running":
            return False
        process = manifest.get("process")
        return isinstance(process, dict) and _same_process(process, identity)

    def _recorded(self, run_id):
        """(identity, state) of the scan process in run_id's launch record that may still be running, else (None, None).

        state is True for a process known to be alive, None for one on this machine that cannot be inspected
        (another account's, or on Windows a protected one). An unknown process counts only while the run's
        manifest still says it is running in that same process (see _vouched): then a second scan must not
        start beside it, nor a resume into it. A finished run's stale record never blocks anything. An engine
        run (`badtoken assess`) has no manifest process, so an unknown engine process never counts.
        """
        identity = (self.record(run_id) or {}).get("process")
        state = liveness.alive(identity)
        if state:
            return identity, True
        if state is None and self._vouched(run_id, identity):
            return identity, None
        return None, None

    def _recorded_process(self, run_id):
        """The identity of a scan process recorded for run_id that may still be running, or None."""
        return self._recorded(run_id)[0]

    def running(self, run_id):
        return self._own(run_id) is not None or self._recorded_process(run_id) is not None

    def active(self):
        """Run IDs with a live scan process: this dashboard's, and any other recorded in this directory."""
        found = {run_id for run_id in self.processes if self._own(run_id) is not None}
        for path in (self.root / LAUNCH_DIR).glob("*.json"):
            run_id = path.name[:-len(".json")]
            if "." not in run_id and run_id not in found and self._recorded_process(run_id) is not None:
                found.add(run_id)
        return sorted(found)

    def _refuse_if_busy(self, message):
        busy = self.active()
        if busy:
            raise RuntimeError(f"{message} ({busy[0]}); stop it or wait for it to finish before starting another "
                               "(two scans would contend for one target)")

    def _set_process(self, run_id, process):
        with self._record_lock:
            record = self.record(run_id) or {"run_id": run_id, "events": []}
            record["process"] = liveness.identity(process.pid)
            write_json(self._record_path(run_id), record)

    def start(self, request, config, wait=20.0):
        """Launch a validated scan. `request` is recorded; `config` is what will run."""
        with self._launch_lock:
            self._refuse_if_busy("A dashboard scan is still running")
            run_id = new_run_id()
            request_path = self.root / LAUNCH_DIR / f"{run_id}.request.json"
            write_json(request_path, {"request": request, "config": config})
            process, log_path = self._spawn(run_id, [self.python, "-m", "badtoken", "run-scan", str(request_path),
                                                      "--run-id", run_id], "run")
            write_json(self._record_path(run_id), {
                "run_id": run_id, "created_at": now(), "pid": process.pid, "process": liveness.identity(process.pid),
                "command": "run-scan", "request": str(request_path), "log": str(log_path),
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
        with self._launch_lock:
            self._refuse_if_busy("A dashboard scan is still running")
            run_id = new_run_id()
            spec_path = self.root / LAUNCH_DIR / f"{run_id}.spec.json"
            write_json(spec_path, spec)
            write_json(self.root / LAUNCH_DIR / f"{run_id}.engine.json",
                       {"spec": spec, "plan": plan, "profile": profile, "versions": implementation_versions()})
            output = self.root / ENGINE_DIR / run_id
            runfiles.own_dir(self.root, ENGINE_DIR)  # private when created; never a link planted at its name
            process, log_path = self._spawn(run_id, [self.python, "-m", "badtoken", "assess", str(spec_path),
                                                      "--output", str(output)], "assess")
            write_json(self._record_path(run_id), {
                "run_id": run_id, "created_at": now(), "pid": process.pid, "process": liveness.identity(process.pid),
                "command": "assess", "engine": "hydra_common", "request": str(spec_path), "log": str(log_path),
                "authorization": plan.get("authorization"), "events": [{"at": now(), "action": "start"}]})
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
        force=True terminates the process tree at once, including scanner workers started in their own
        sessions; its manifest stays "running", which status() and `badtoken resume` read as interrupted
        once the process is gone, keeping every result already written.

        A scan this dashboard did not start (another dashboard on this directory, or this one before a
        restart) is stopped through the process identity in its launch record.
        """
        process = self._own(run_id)
        identity, state = (None, None) if process is not None else self._recorded(run_id)
        if process is None and identity is None:
            raise LookupError("No scan process is running for that run (it finished, or was started outside the "
                              "dashboard; stop it where it was started)")
        pid = process.pid if process is not None else int(identity["pid"])
        if force and process is None and state is not True:
            # Terminating a whole process tree by a PID that cannot be verified could kill another program.
            raise RuntimeError(f"The scan's process {pid} cannot be inspected from this account, so it cannot be "
                               "confirmed to be the scan and is not force-stopped; stop it without force (a graceful "
                               "interrupt), or stop it where it was started")
        if force:
            from ..process import kill_tree, kill_groups
            if process is not None:
                kill_tree(process)
            elif sys.platform == "win32":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            else:
                try:
                    kill_groups(pid)
                except OSError:
                    pass  # it ended on its own
            self._note(run_id, "force_stop")
            return {"run_id": run_id, "signal": "terminate", "pid": pid}
        # Use one interrupt mechanism, not both: a second KeyboardInterrupt
        # can abort the pipeline's evidence consolidation and child cleanup.
        start = identity.get("start") if identity is not None else liveness.start_token(pid)
        key = (run_id, pid, start)
        with self._stop_lock:
            if key not in self._stop_requested:
                delivered = False
                if sys.platform != "win32":
                    try:
                        os.killpg(pid, signal.SIGINT)
                        delivered = True
                    except OSError:
                        pass
                if not delivered:
                    self._stop_path(run_id).write_text(now(), encoding="utf-8")
                self._stop_requested.add(key)
                self._note(run_id, "stop")
        return {"run_id": run_id, "signal": "interrupt", "pid": pid}

    def resume(self, run_id, retry_failed=False, wait=20.0):
        """Continue an interrupted, failed or partial run in place with `badtoken resume`.

        A run still marked "running" whose process is known to be gone (killed, out of memory, a reboot)
        is resumable too: `badtoken resume` checks the same process identity before it continues.

        Like start(), this returns once the resumed process has taken the run over (its manifest names
        the new process, which happens after it has appended run_resumed to the event log), so a
        dashboard that reconnects to the event stream at once does not read the earlier run_finished
        as the end of the run.
        """
        with self._launch_lock:
            directory = self.root / run_id
            identity, state = (None, True) if self._own(run_id) is not None else self._recorded(run_id)
            if state:
                raise RuntimeError("That scan is still running")
            if identity is not None:
                raise RuntimeError(f"That scan is marked running and its process {identity.get('pid')} cannot be checked "
                                   "from here (a process this account cannot inspect), so it may still be executing; if "
                                   f"it is no longer running, continue it with `badtoken resume --force {directory}`")
            manifest = _manifest(directory)
            if manifest is None:
                raise LookupError("Unknown run")
            refusal = runfiles.resume_refusal(directory)
            if refusal:
                raise UntrustedRun(refusal)
            status = liveness.effective_status(manifest)
            if status not in RESUMABLE:
                detail = ""
                if manifest.get("status") == "running":
                    # Still "running" after effective_status: its process is alive, or cannot be checked from
                    # this machine or account (another host, or a Windows process this account cannot open).
                    force = " --force" if liveness.same_host(manifest.get("process")) else ""
                    detail = (" and its process cannot be checked from here (another machine, or a process this "
                              "account cannot inspect); if it is no longer running, continue it with "
                              f"`badtoken resume{force} {directory}`")
                raise RuntimeError(f"Run status is {manifest.get('status')!r}{detail}; only {sorted(RESUMABLE)} runs "
                                   "can resume")
            self._refuse_if_busy("Another scan is still running")
            before = _manifest_process(directory)
            # --require-trusted: the child repeats the trust check itself and refuses, since another account that
            # can write to the runs directory could replace the run directory between this check and the spawn.
            command = ([self.python, "-m", "badtoken", "resume", "--require-trusted", str(directory)]
                       + (["--retry-failed"] if retry_failed else []))
            process, log_path = self._spawn(run_id, command, "resume")
            self._set_process(run_id, process)
            self._note(run_id, "resume", pid=process.pid, log=str(log_path))
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline and process.poll() is None and not _taken_over(directory, process.pid, before):
            time.sleep(0.1)
        if process.poll() not in (None, 0) and not _taken_over(directory, process.pid, before):
            from ..process import tail
            raise RuntimeError(f"The resume process exited before continuing the run (status {process.returncode}):\n"
                               + tail(log_path))
        return {"run_id": run_id, "pid": process.pid, "log": str(log_path)}

    def status(self, run_id):
        record = self.record(run_id) or {}
        manifest = _manifest(self.root / run_id) or {}
        own = self._own(run_id) is not None
        identity, state = (None, True) if own else self._recorded(run_id)
        running = identity is not None or own
        effective = liveness.effective_status(manifest)
        gone = manifest.get("status") == "running" and not running and effective == "interrupted"
        # A process that cannot be inspected may get a graceful interrupt, never a forced kill (see stop()).
        return {"run_id": run_id, "launched_here": bool(record), "process_running": running,
                "process_verified": bool(running and state), "run_status": manifest.get("status"),
                "effective_status": effective, "process_gone": gone, "can_stop": running,
                "can_force_stop": bool(running and state), "can_resume": not running and effective in RESUMABLE}

    def _note(self, run_id, action, **extra):
        with self._record_lock:
            record = self.record(run_id) or {"run_id": run_id, "events": []}
            record.setdefault("events", []).append({"at": now(), "action": action, **extra})
            write_json(self._record_path(run_id), record)
