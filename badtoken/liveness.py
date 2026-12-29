"""Whether a recorded scan process still exists, on Linux, macOS and Windows.

A run manifest records the process that is executing it. When that process is
killed (a force stop, an out-of-memory kill, a reboot), the manifest is left
saying "running". These helpers let the dashboard and `badtoken resume` tell a
live run from a dead one without trusting a bare PID: PIDs are reused, so the
process start time is recorded too and compared.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
from typing import Any

STILL_ACTIVE = 259
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
ERROR_ACCESS_DENIED = 5
# `ps -o lstart` prints local time in the locale's words; a fixed zone and locale make the same
# process give the same start token to every caller (a dashboard, a resume, another account's shell).
PS_ENVIRONMENT = {"TZ": "UTC0", "LC_ALL": "C"}


def _windows_process(pid: int):
    """(handle, kernel32, error) for a process on Windows; handle is None when it cannot be opened.

    error is the Windows error code from OpenProcess (ERROR_ACCESS_DENIED for a process that exists but
    belongs to another account or is protected), or 0.
    """
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    error = 0 if handle else ctypes.get_last_error()  # type: ignore[attr-defined]
    return handle or None, kernel32, error


def _windows_start(pid: int) -> str | None:
    import ctypes
    from ctypes import wintypes
    handle, kernel32, _ = _windows_process(pid)
    if handle is None:
        return None
    try:
        times = [wintypes.FILETIME() for _ in range(4)]
        if not kernel32.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
            return None
        created = times[0]
        return str((created.dwHighDateTime << 32) | created.dwLowDateTime)
    finally:
        kernel32.CloseHandle(handle)


def start_token(pid: int) -> str | None:
    """An opaque value that is the same for the life of one process and differs for a reused PID."""
    try:
        if sys.platform == "win32":
            return _windows_start(pid)
        if sys.platform.startswith("linux"):
            with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as handle:
                stat = handle.read()
            # Field 22 (start time in clock ticks); the command name in field 2 may contain spaces.
            return stat.rsplit(")", 1)[1].split()[19]
        return _ps_start(pid, dict(os.environ, **PS_ENVIRONMENT))
    except (OSError, IndexError, ValueError, subprocess.SubprocessError):
        return None


def _ps_start(pid: int, environment: dict[str, str]) -> str | None:
    result = subprocess.run(["ps", "-o", "lstart=", "-p", str(pid)], capture_output=True, text=True,
                            timeout=5, check=False, env=environment)
    return result.stdout.strip() or None


def _legacy_start(pid: int) -> str | None:
    """The start token as recorded before PS_ENVIRONMENT existed: `ps` in the caller's own zone and locale."""
    if sys.platform == "win32" or sys.platform.startswith("linux"):
        return None  # these platforms' tokens never depended on the environment
    try:
        return _ps_start(pid, dict(os.environ))
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def identity(pid: int | None = None) -> dict[str, Any]:
    """What a manifest or launch record stores about the process running a scan."""
    pid = os.getpid() if pid is None else pid
    return {"pid": pid, "host": socket.gethostname(), "start": start_token(pid)}


def _exists(pid: int) -> bool | None:
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        handle, kernel32, error = _windows_process(pid)
        if handle is None:
            # Access denied means the process exists (another account's, or a protected one).
            return True if error == ERROR_ACCESS_DENIED else False
        try:
            code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return None
            return code.value == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # it exists, owned by someone else
    except OSError:
        return None
    try:
        # A zombie has exited and only waits to be reaped (common in containers without an init).
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as handle:
            state = handle.read().rsplit(")", 1)[1].split()[0]
        return state != "Z"
    except (OSError, IndexError):
        return True


def _access_denied(pid: int) -> bool:
    """Whether Windows refuses to open the process for this account (it exists, but cannot be inspected)."""
    if sys.platform != "win32":
        return False
    try:
        handle, kernel32, error = _windows_process(pid)
    except (OSError, AttributeError, ValueError):
        return False
    if handle is not None:
        kernel32.CloseHandle(handle)
        return False
    return error == ERROR_ACCESS_DENIED


def _foreign(pid: int) -> bool:
    """Whether this account may not signal the process (POSIX): it exists but belongs to another user.

    Such a process is often unreadable too (Linux hidepid hides its /proc entry), so its start time cannot be
    compared with a record's; a dead run's PID reused by another user's process looks exactly like this.
    """
    if sys.platform == "win32":
        return False  # Windows reports the same case as access denied (see _access_denied)
    try:
        os.kill(pid, 0)
    except PermissionError:
        return True
    except OSError:
        return False
    return False


def same_host(process: Any) -> bool:
    """Whether a recorded process belongs to this machine and names a usable PID."""
    if not isinstance(process, dict) or process.get("host") != socket.gethostname():
        return False
    try:
        return int(process["pid"]) > 0
    except (KeyError, TypeError, ValueError):
        return False


def _looks_like_badtoken(pid: int) -> bool | None:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as handle:
            command = handle.read().replace(b"\0", b" ").decode("utf-8", "replace")
    except OSError:
        return None
    command = command.lower()
    return "badtoken" in command or "python" in command


def alive(process: Any) -> bool | None:
    """True/False when it can be told whether a recorded process still runs; None when it cannot.

    None means another machine, a record without a usable PID, or a process of another account
    (Windows: one this account may not open; Linux and macOS: one it may not signal) whose start
    time could not be read and therefore cannot be compared. A PID that now
    belongs to a different process (start time differs) counts as not alive.
    """
    if not isinstance(process, dict) or process.get("host") != socket.gethostname():
        return None
    try:
        pid = int(process["pid"])
    except (KeyError, TypeError, ValueError):
        return None
    if pid <= 0:
        return None
    exists = _exists(pid)
    if not exists:
        return exists
    recorded = process.get("start")
    if recorded:
        current = start_token(pid)
        if current is None:
            if _exists(pid) is False:
                return False  # it ended while being checked
            if _access_denied(pid) or _foreign(pid):
                # A process of another account (or, on Windows, a protected one), which is what a crashed run's
                # reused PID usually becomes. Whether it is still the recorded process cannot be told.
                return None
            # A process of this account exists and only reading its start time failed (a `ps` timeout on macOS,
            # a /proc entry that could not be read): a transient failure says nothing about reuse, so it runs.
            return True
        if current != recorded and _legacy_start(pid) != recorded:
            # A record written before tokens were read in a fixed zone and locale (macOS) still matches the
            # same process read the old way; any other difference means the PID was reused.
            return False
        return True
    # Older records have no start time: on Linux, a PID that is not even a Python process was reused.
    looks = _looks_like_badtoken(pid)
    if looks is None:
        return None if _foreign(pid) else True
    return looks


def effective_status(manifest: Any) -> str | None:
    """A manifest's status, reading "running" as "interrupted" when its process is known to be gone."""
    if not isinstance(manifest, dict):
        return None
    status = manifest.get("status")
    if status == "running" and alive(manifest.get("process")) is False:
        return "interrupted"
    return status
