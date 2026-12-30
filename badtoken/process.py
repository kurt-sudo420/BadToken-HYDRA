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


def _process_table():
    """{pid: (ppid, pgid)} for every process this user can see on a POSIX system, or {} when unknown."""
    table = {}
    proc = Path("/proc")
    if proc.is_dir():
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                fields = (entry / "stat").read_text(encoding="utf-8", errors="replace").rsplit(")", 1)[1].split()
                table[int(entry.name)] = (int(fields[1]), int(fields[2]))
            except (OSError, IndexError, ValueError):
                continue
        return table
    try:
        listing = subprocess.run(["ps", "-A", "-o", "pid=,ppid=,pgid="], capture_output=True, text=True,
                                 timeout=10, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    for line in listing.splitlines():
        try:
            pid, ppid, pgid = (int(value) for value in line.split())
        except ValueError:
            continue
        table[pid] = (ppid, pgid)
    return table


def descendant_groups(pid):
    """Process groups of every descendant of pid, deepest first.

    Scanners start their own workers in new sessions (Garak, a model server), so
    killing the scan's own process group does not reach them.
    """
    table = _process_table()
    children = {}
    for child, (parent, _group) in table.items():
        children.setdefault(parent, []).append(child)
    order, queue = [], [pid]
    while queue:
        current = queue.pop(0)
        for child in children.get(current, []):
            order.append(child)
            queue.append(child)
    own = os.getpgrp()
    groups = []
    for child in reversed(order):
        group = table[child][1]
        if group not in (pid, own) and group not in groups:
            groups.append(group)
    return groups


def kill_tree(process):
    """Terminate a child and everything it spawned (e.g. Garak parallel workers)."""
    if process.poll() is not None:
        return
    try:
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        else:
            kill_groups(process.pid)
    except OSError:
        process.kill()
    process.wait()


def kill_groups(pid):
    """SIGKILL the process group led by pid and the groups of its descendants (POSIX)."""
    groups = descendant_groups(pid)
    os.killpg(pid, signal.SIGKILL)
    for group in groups:
        try:
            os.killpg(group, signal.SIGKILL)
        except OSError:
            pass  # already gone


def _wait(process, seconds):
    """``process.wait(timeout=seconds)``, except that an interrupt always ends it at once.

    ``Popen.wait`` answers an interrupt by giving the child a moment longer. On Windows an interrupt is noticed when
    the wait is over, so what is left of its time can be just below zero, and Python 3.10 takes that for "forever":
    a stop request then waited until the child had finished.
    """
    end, pause = time.monotonic() + seconds, 0.005
    while True:
        code = process.poll()
        if code is not None:
            return code
        left = end - time.monotonic()
        if left <= 0:
            raise subprocess.TimeoutExpired(process.args, seconds)
        time.sleep(min(left, pause))
        pause = min(pause * 2, 0.1)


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
                progress, interval = None, 1
            deadline = None if timeout is None else started + timeout
            while True:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                try:
                    return _wait(process, interval if remaining is None else min(interval, remaining))
                except subprocess.TimeoutExpired:
                    if deadline is not None and time.monotonic() >= deadline:
                        raise subprocess.TimeoutExpired(command, timeout) from None
                    log.flush()
                    if progress is None:
                        continue
                    try:
                        progress(time.monotonic() - started)
                    except Exception:
                        pass  # progress output must never break a scan
        except BaseException:
            kill_tree(process)
            raise


def tail(path, lines=20):
    """Return the last lines of a log for actionable error messages, with credential-shaped values removed."""
    from .redaction import redact_text
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return redact_text("\n".join(text.splitlines()[-lines:]))
