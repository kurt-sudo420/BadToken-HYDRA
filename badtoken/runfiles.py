"""Reading run directories without trusting their layout or who wrote them.

A runs directory can be shared: group-writable project space on an HPC node (setgid, umask 002), or a run
folder copied in from elsewhere. Another account that can write there can plant a symbolic link
(report.html -> ~/.ssh/id_ed25519), a FIFO that blocks whoever opens it, or a manifest whose recorded
configuration names the program to run and where an API key is sent. So:

* files are read from a run directory only when every part of the path below it is a real directory or a
  regular file (never a symbolic link, FIFO or device), opened without following links and without blocking;
* the dashboard resumes a run only when the run directory and its manifest belong to the current account and
  no one else can write to them (POSIX; Windows has no such mode bits).
"""
import os
import stat
import sys
from pathlib import Path

_MOUNT_POINT = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)


class UnsafeFile(OSError):
    """A path inside a run directory that is not a plain file or folder (a link, FIFO, device ...)."""


def _parts(parts):
    out = []
    for part in parts:
        for piece in Path(part).parts:
            if piece in ("", ".", "..") or os.path.isabs(piece):
                raise UnsafeFile(f"{part!r} is not a plain path inside the run directory")
            out.append(piece)
    if not out:
        raise UnsafeFile("no file named")
    return out


def check(directory, *parts):
    """The path directory/parts and its lstat, if it is a regular file reached through real directories only.

    `directory` itself is trusted (the caller has already located it); every part below it is checked with
    lstat, so no symbolic link (or Windows junction) is followed. Raises UnsafeFile, or OSError if missing.
    """
    path = Path(directory)
    pieces = _parts(parts)
    for index, piece in enumerate(pieces):
        path = path / piece
        info = os.lstat(path)
        mode = info.st_mode
        if stat.S_ISLNK(mode) or getattr(info, "st_reparse_tag", 0) == _MOUNT_POINT:
            raise UnsafeFile(f"{piece} is a symbolic link; only regular files inside the run directory are read")
        if index < len(pieces) - 1:
            if not stat.S_ISDIR(mode):
                raise UnsafeFile(f"{piece} is not a directory")
        elif not stat.S_ISREG(mode):
            raise UnsafeFile(f"{piece} is not a regular file (a FIFO, device or directory); only regular files "
                             "inside the run directory are read")
    return path, info


def regular_file(directory, *parts):
    """directory/parts if it is a regular file reached without links, else None (missing, link, FIFO ...)."""
    try:
        return check(directory, *parts)[0]
    except (OSError, ValueError):
        return None


def open_file(directory, *parts):
    """Open directory/parts for binary reading, refusing links, FIFOs and devices without blocking on them."""
    path, before = check(directory, *parts)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    handle = os.open(path, flags)
    try:
        after = os.fstat(handle)
        swapped = os.name != "nt" and (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
        if not stat.S_ISREG(after.st_mode) or swapped:
            raise UnsafeFile(f"{path.name} changed while it was opened; not read")
        return os.fdopen(handle, "rb")
    except BaseException:
        os.close(handle)
        raise


def read_bytes(directory, *parts):
    with open_file(directory, *parts) as handle:
        return handle.read()


def read_text(directory, *parts, encoding="utf-8"):
    return read_bytes(directory, *parts).decode(encoding)


def open_append(path, encoding="utf-8", errors="replace"):
    """Open a log for appending without following a link planted at its name, nor writing into a FIFO."""
    flags = (os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_BINARY", 0))
    handle = os.open(path, flags, 0o666)
    try:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise UnsafeFile(f"{Path(path).name} is not a regular file; not written")
        return os.fdopen(handle, "a", encoding=encoding, errors=errors)
    except BaseException:
        os.close(handle)
        raise


def private_dir(path):
    """Create path (and missing parents) with the last folder readable by this account only; keep an existing one as it is."""
    path = Path(path)
    if not path.exists():
        try:
            path.mkdir(mode=0o700, parents=True)
        except FileExistsError:
            pass
    return path


def _owner(uid):
    try:
        import pwd
        return f"{pwd.getpwuid(uid).pw_name} (uid {uid})"
    except (ImportError, KeyError):
        return f"uid {uid}"


def _group(gid):
    try:
        import grp
        return grp.getgrgid(gid).gr_name
    except (ImportError, KeyError):
        return f"gid {gid}"


def _personal_group(gid, uid):
    """Whether gid is this account's own user-private group (Debian/Ubuntu/Fedora default, used with umask 002)."""
    try:
        import grp
        import pwd
        user = pwd.getpwuid(uid)
        group = grp.getgrgid(gid)
    except (ImportError, KeyError):
        return False
    return group.gr_name == user.pw_name and set(group.gr_mem) <= {user.pw_name}


def untrusted(directory):
    """Why a run directory should not be resumed without the user's explicit say-so, or None (POSIX only).

    Resuming executes the configuration recorded in manifest.json: the programs it names and the endpoint an
    API key is sent to. That is safe only when nobody but the current account can have written it.
    """
    if os.name == "nt" or not hasattr(os, "geteuid"):
        return None
    me = os.geteuid()
    directory = Path(directory)
    problems = []
    for label, path in (("run directory", directory), ("manifest.json", directory / "manifest.json")):
        try:
            info = os.lstat(path)
        except OSError as exc:
            problems.append(f"its {label} cannot be checked ({type(exc).__name__})")
            continue
        if stat.S_ISLNK(info.st_mode):
            problems.append(f"its {label} is a symbolic link")
            continue
        if info.st_uid != me:
            problems.append(f"its {label} is owned by {_owner(info.st_uid)}, not by you ({_owner(me)})")
        writable = info.st_mode & 0o022
        if writable == 0o020 and _personal_group(info.st_gid, me):
            writable = 0  # group-writable, but the group is the user's own private group: nobody else is in it
        if writable:
            who = " and ".join(w for w, bit in ((f"its group ({_group(info.st_gid)})", 0o020),
                                                ("other accounts", 0o002)) if writable & bit)
            problems.append(f"its {label} can be changed by {who} (mode {stat.S_IMODE(info.st_mode):o})")
    if not problems:
        return None
    return "; ".join(problems)


def resume_refusal(directory):
    """The dashboard's refusal message for a run it should not resume, or None."""
    reason = untrusted(directory)
    if reason is None:
        return None
    return (f"The dashboard does not resume this run: {reason}. Resuming runs the configuration recorded in its "
            "manifest (the programs it names and the endpoint an API key is sent to), so a run another account can "
            "change is not resumed from here. If you trust it, check manifest.json and continue it from a shell "
            f"with `badtoken resume {directory}`.")


def warn_if_untrusted(directory, log=None):
    """For `badtoken resume`: the user chose this run, so it continues, but say what is unusual about it."""
    reason = untrusted(directory)
    if reason is None:
        return None
    message = (f"Resuming {directory} although {reason}. Resuming runs the configuration recorded in its manifest "
               "(programs and the endpoint an API key is sent to); continue only if you trust everyone who can "
               "write there.")
    if log is not None:
        log.warning(message)
    else:
        print(f"badtoken: {message}", file=sys.stderr)
    return message
