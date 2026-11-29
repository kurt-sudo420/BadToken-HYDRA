"""Shell-free child processes with logged output and whole-tree cleanup."""
import os
import signal
import subprocess
import sys
import time
from pathlib import Path


def _group_options():
    """Start children in their own group so timeouts can stop grandchildren too."""
    if sys.platform == "win32":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def kill_tree(process):
    """Terminate a child and everything it spawned (e.g. Garak parallel workers)."""
    if process.poll() is not None:
        return
    try:
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        else:
            os.killpg(process.pid, signal.SIGKILL)
    except OSError:
        process.kill()
    process.wait()


def run_logged(command, log_path, timeout, env=None, progress=None, interval=30, on_start=None):
    """Run a command, stream stdout/stderr to a log file, and return its exit code.

    Raises subprocess.TimeoutExpired after killing the process tree. Interrupts
    also kill the tree before propagating so no orphaned scanner keeps running.
    When ``progress`` is given it is called as ``progress(elapsed_seconds)``
    every ``interval`` seconds while the child runs (0 disables it). ``on_start``
    is called once with the child's process ID.
    """
    started = time.monotonic()
    with Path(log_path).open("w", encoding="utf-8", errors="replace") as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=env,
                                   stdin=subprocess.DEVNULL, **_group_options())
        try:
            if on_start:
                on_start(process.pid)
            if not progress or not interval or interval <= 0:
                return process.wait(timeout=timeout)
            deadline = None if timeout is None else started + timeout
            while True:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                try:
                    return process.wait(timeout=interval if remaining is None else min(interval, remaining))
                except subprocess.TimeoutExpired:
                    if deadline is not None and time.monotonic() >= deadline:
                        raise subprocess.TimeoutExpired(command, timeout) from None
                    log.flush()
                    try:
                        progress(time.monotonic() - started)
                    except Exception:
                        pass  # progress output must never break a scan
        except BaseException:
            kill_tree(process)
            raise


def tail(path, lines=20):
    """Return the last lines of a log for actionable error messages."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return "\n".join(text.splitlines()[-lines:])
