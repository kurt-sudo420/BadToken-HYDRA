"""Reading run directories without trusting their layout or who wrote them.

A runs directory can be shared: group-writable project space on an HPC node (setgid, umask 002), or a run
folder copied in from elsewhere. Another account that can write there can plant a symbolic link
(report.html -> ~/.ssh/id_ed25519), a FIFO that blocks whoever opens it, or a manifest whose recorded
configuration names the program to run and where an API key is sent. So:

* files are read from a run directory only when every part of the path below it is a real directory or a
  regular file (never a symbolic link, FIFO or device), opened without following links and without blocking;
* the dashboard resumes a run only when the run directory and its manifest belong to the current account and
  no one else can write to them, nor swap the run directory for another (its parent, the runs directory, is not
  writable by other accounts unless it is sticky). POSIX only: Windows has no such mode bits, and filesystems
  without a permission model of their own (WSL's /mnt/c, CIFS/SMB, FAT, NTFS through FUSE) report every file
  as 0777, so their mode bits and owners are not taken as evidence either way.
"""
import os
import re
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


def _refuse_link_without_nofollow(path):
    """Where os.open cannot refuse a link itself (Windows has no O_NOFOLLOW), check the name first."""
    if hasattr(os, "O_NOFOLLOW"):
        return
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) == _MOUNT_POINT:
        raise UnsafeFile(f"{Path(path).name} is a symbolic link; not written through")


def open_append(path, encoding="utf-8", errors="replace"):
    """Open a log for appending without following a link planted at its name, nor writing into a FIFO."""
    _refuse_link_without_nofollow(path)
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


def open_update(path):
    """Open an existing file for binary read and write without following a link at its name or blocking on a FIFO."""
    _refuse_link_without_nofollow(path)
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    handle = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise UnsafeFile(f"{Path(path).name} is not a regular file; not written")
        return os.fdopen(handle, "rb+")
    except BaseException:
        os.close(handle)
        raise


def shared_parent(parent):
    """Whether a folder made in parent should be made private (0o700) instead of following the umask (POSIX).

    Only where parent is writable by its group or by other accounts (group-writable project space, setgid with
    umask 002, or a sticky /tmp): there a folder made with the umask's mode would let those accounts plant links
    or FIFOs in it or edit its files. Elsewhere a new folder follows the umask as any other program's would, so a
    run stays readable as the umask allows (Docker running as root into a bind mount read by the host account,
    lab members sharing a project space on purpose). Windows has no such mode bits (a new folder inherits its
    parent's access list instead), so there it is never forced. A parent that cannot be checked counts as
    shared.
    """
    if os.name == "nt":
        return False
    try:
        return bool(os.stat(parent).st_mode & 0o022)
    except OSError:
        return True


def make_dir(path, parents=False, exist_ok=False):
    """Path.mkdir for a run, scan or assessment folder: private (0o700) when its parent is shared (see
    shared_parent), else made with the umask's mode. Missing parents are made with the umask's mode, as
    Path.mkdir(parents=True) makes them."""
    path = Path(path)
    if parents:
        path.parent.mkdir(parents=True, exist_ok=True)
    if shared_parent(path.parent):
        path.mkdir(mode=0o700, exist_ok=exist_ok)
    else:
        path.mkdir(exist_ok=exist_ok)
    return path


def own_dir(root, *parts):
    """root/parts as a real folder, each missing part created as make_dir does (private in a shared parent).

    An existing part is kept as it is, but must be a real directory: a symbolic link (or junction) planted at
    the name of a folder the dashboard writes into would send its files elsewhere. Raises UnsafeFile.
    """
    path = Path(root)
    for piece in _parts(parts):
        path = path / piece
        try:
            make_dir(path)
        except FileExistsError:
            pass
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) == _MOUNT_POINT:
            raise UnsafeFile(f"{piece} is a symbolic link; the dashboard does not write through it")
        if not stat.S_ISDIR(info.st_mode):
            raise UnsafeFile(f"{piece} is not a directory")
    return path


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


# Filesystems with no POSIX permission model of their own: every file reports a fixed owner and mode (often
# 0777) set at mount time, so the bits say nothing about who can write (WSL drvfs/9p for /mnt/c, SMB, FAT,
# exFAT, NTFS through ntfs-3g or the kernel driver).
NO_PERMISSION_MODEL = frozenset({"drvfs", "9p", "cifs", "smb3", "smbfs", "vfat", "msdos", "exfat", "ntfs", "ntfs3",
                                 "fuseblk"})


def _unescape_mount(field):
    """A /proc/self/mounts path field: spaces, tabs, newlines and backslashes are written as octal escapes."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def filesystem_type(path):
    """The type of the filesystem holding path, from /proc/self/mounts (Linux), or None when unknown."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        with open("/proc/self/mounts", encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return None
    target = os.path.realpath(path)
    best, kind = None, None
    for line in lines:
        fields = line.split()
        if len(fields) < 3:
            continue
        point = _unescape_mount(fields[1])
        inside = target == point or target.startswith(point.rstrip("/") + "/")
        # The longest mount point wins; of two at the same point, the later one is mounted over the earlier.
        if inside and (best is None or len(point) >= len(best)):
            best, kind = point, fields[2]
    return kind


def _who_can_write(info, me):
    """Who besides this account can change entries of info's file or folder ("" for nobody)."""
    writable = info.st_mode & 0o022
    if writable == 0o020 and _personal_group(info.st_gid, me):
        writable = 0  # group-writable, but the group is the user's own private group: nobody else is in it
    return " and ".join(w for w, bit in ((f"its group ({_group(info.st_gid)})", 0o020),
                                         ("other accounts", 0o002)) if writable & bit)


_OWNER_CAN_REPLACE = "who can replace the run directory whatever its mode"


def untrusted(directory):
    """Why a run directory should not be resumed without the user's explicit say-so, or None (POSIX only).

    Resuming executes the configuration recorded in manifest.json: the programs it names and the endpoint an
    API key is sent to. That is safe only when nobody but the current account can have written it, and nobody
    else can replace the run directory between this check and the resume reading it: the directory holding the
    run (the runs directory) must not be writable by another account unless it is sticky (like /tmp, where only
    an entry's owner can rename or remove it).
    """
    if os.name == "nt" or not hasattr(os, "geteuid"):
        return None
    me = os.geteuid()
    directory = Path(directory)
    no_model = filesystem_type(directory) in NO_PERMISSION_MODEL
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
        if no_model:
            continue  # a fixed owner and mode set at mount time (see NO_PERMISSION_MODEL)
        if info.st_uid != me:
            problems.append(f"its {label} is owned by {_owner(info.st_uid)}, not by you ({_owner(me)})")
        who = _who_can_write(info, me)
        if who:
            problems.append(f"its {label} can be changed by {who} (mode {stat.S_IMODE(info.st_mode):o})")
    if not no_model:
        try:
            # Resolved first: the parent of "." (or of "run/..") is not the runs directory until the path is
            # absolute. The run directory's own lstat above still sees a link at its name.
            parent = directory.resolve().parent
            info = os.stat(parent)
        except (OSError, RuntimeError) as exc:  # RuntimeError: a symbolic-link loop before Python 3.13
            problems.append(f"the runs directory holding it cannot be checked ({type(exc).__name__})")
        else:
            who = "" if info.st_mode & stat.S_ISVTX else _who_can_write(info, me)
            if info.st_uid not in (me, 0):
                problems.append(f"the runs directory holding it ({parent}) is owned by {_owner(info.st_uid)}, "
                                + _OWNER_CAN_REPLACE)
            elif who:
                problems.append(f"the runs directory holding it ({parent}) can be changed by {who} (mode "
                                f"{stat.S_IMODE(info.st_mode):o}, not sticky), who could replace the run directory "
                                "with another one")
    if not problems:
        return None
    return "; ".join(problems)


def resume_refusal(directory):
    """The dashboard's refusal message for a run it should not resume, or None."""
    reason = untrusted(directory)
    if reason is None:
        return None
    hints = ""
    if _OWNER_CAN_REPLACE in reason:
        # Owned by another account: that account can change the folder whatever its mode, so no chmod helps.
        hints += (" A runs directory owned by another account stays in that account's control whatever its mode: "
                  "use a runs directory you own, or have this one chowned to you.")
    elif "the runs directory holding it" in reason:
        hints += (" A shared runs directory is safe for resuming once it is sticky (chmod +t) or writable by you "
                  "alone.")
    if "mode 777" in reason:
        hints += (" On a filesystem without a permission model of its own (a Windows drive or network share mounted "
                  "with fixed permissions) every file reports mode 777; that is the mount's setting, not a change "
                  "made by another account.")
    return (f"The dashboard does not resume this run: {reason}. Resuming runs the configuration recorded in its "
            "manifest (the programs it names and the endpoint an API key is sent to), so a run another account can "
            f"change is not resumed from here.{hints} If you trust it, check manifest.json and continue it from a "
            f"shell with `badtoken resume {directory}`.")


class UntrustedRunError(ValueError):
    """`badtoken resume --require-trusted` (as the dashboard starts it) refused a run another account can change."""


def require_trusted(directory):
    """For a resume the dashboard started: repeat its trust check in this process, and refuse instead of warning.

    The dashboard checked the run before starting this process, but another account that can write to the
    runs directory could have replaced the run directory since; this check is the one that counts.
    """
    reason = untrusted(directory)
    if reason is None:
        return
    raise UntrustedRunError(f"Not resuming {directory}: {reason}. This resume was started by the dashboard "
                            "(--require-trusted), which resumes only runs no other account can change; if you "
                            f"trust it, check manifest.json and run `badtoken resume {directory}` yourself.")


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
