"""Browser-owned HYDRA Live backend. The native channel only supports 'ensure'."""
import json
import os
import queue
import secrets
import socket
import struct
import sys
import threading
import time
from contextlib import contextmanager

from . import launch
from .ports import PORTS

HOST_NAME = "org.badtoken.hydra_live"
_LENGTH = struct.Struct("=I")


class _Error(Exception):
    """Only fixed protocol codes may be exposed to the extension."""


def _registered_id(root, origin):
    extension_id = origin.removeprefix("chrome-extension://").removesuffix("/")
    canonical = f"chrome-extension://{extension_id}/"
    if not launch.valid_extension_id(extension_id) or origin not in (canonical, canonical[:-1]):
        raise _Error("ORIGIN_DENIED")
    try:
        manifest = json.loads((root / (HOST_NAME + ".json")).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise _Error("ORIGIN_DENIED") from exc
    if (not isinstance(manifest, dict) or manifest.get("name") != HOST_NAME
            or not isinstance(manifest.get("allowed_origins"), list)
            or canonical not in manifest["allowed_origins"]):
        raise _Error("ORIGIN_DENIED")
    return extension_id


def _read(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


def _ensure(stream):
    header = _read(stream, _LENGTH.size)
    if not header:
        return False
    if len(header) != _LENGTH.size:
        raise _Error("INVALID_REQUEST")
    size, = _LENGTH.unpack(header)
    if not 0 < size <= 1024:
        raise _Error("INVALID_REQUEST")
    data = _read(stream, size)
    if len(data) != size:
        raise _Error("INVALID_REQUEST")
    try:
        message = json.loads(data.decode("utf-8"), object_pairs_hook=lambda pairs: dict(pairs) if len(pairs) == 2 else None)
    except (ValueError, RecursionError) as exc:
        raise _Error("INVALID_REQUEST") from exc
    if message != {"type": "ensure", "version": 1} or type(message["version"]) is not int:
        raise _Error("INVALID_REQUEST")
    return True


def _reply(stream, **message):
    body = json.dumps(message, separators=(",", ":")).encode("utf-8")
    stream.write(_LENGTH.pack(len(body)) + body)
    stream.flush()


@contextmanager
def _reports(root):
    # create_app marks unfinished runs interrupted. Only one owner may open this store.
    with (root / "reports.lock").open("a+b") as lock:
        try:
            if sys.platform == "win32":
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise _Error("BACKEND_BUSY") from exc
        yield root / "reports"


def _listener():
    for port in PORTS:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if sys.platform == "win32":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            sock.bind(("127.0.0.1", port))
            sock.listen()
            return sock
        except OSError:
            sock.close()
    raise _Error("NO_FREE_PORT")


def _read_next(stream, requests):
    # Pipe reads can block indefinitely, including when the local server has died.
    try:
        while _ensure(stream):
            requests.put("ensure")
        requests.put("closed")
    except (_Error, OSError):
        requests.put("invalid")


def _serve(extension_id, directory, sock, source, sink):
    import uvicorn
    from .api import create_app

    token = secrets.token_urlsafe(32)
    port = sock.getsockname()[1]
    app = create_app(token, directory, [extension_id])
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None, access_log=False)
    server = uvicorn.Server(config)
    worker = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    worker.start()
    try:
        deadline = time.monotonic() + 20
        while not server.started:
            if not worker.is_alive() or time.monotonic() >= deadline:
                raise _Error("BACKEND_UNAVAILABLE")
            time.sleep(0.025)
        requests: queue.Queue[str] = queue.Queue(maxsize=1)
        threading.Thread(target=_read_next, args=(source, requests), daemon=True).start()
        event = "ensure"
        while worker.is_alive():
            if event == "ensure":
                _reply(sink, ok=True, port=port, token=token)
            elif event == "closed":
                return
            elif event == "invalid":
                raise _Error("INVALID_REQUEST")
            try:
                event = requests.get(timeout=0.25)
            except queue.Empty:
                event = "waiting"
        raise _Error("BACKEND_UNAVAILABLE")
    finally:
        server.should_exit = True
        worker.join(timeout=10)


def run(origin, source, sink):
    root = launch.token_directory() / "native"
    try:
        extension_id = _registered_id(root, origin)
        if _ensure(source):
            with _reports(root) as directory, _listener() as sock:
                _serve(extension_id, directory, sock, source, sink)
        return 0
    except _Error as exc:
        code = str(exc)
    except Exception:
        code = "BACKEND_UNAVAILABLE"
    _reply(sink, ok=False, error=code)
    return 1


def _browser_input():
    fd = sys.stdin.fileno()
    if sys.platform == "win32":
        import msvcrt
        msvcrt.setmode(fd, os.O_BINARY)
        # An idle read on Windows standard input can stall NumPy's initialization
        # during the PyRIT import. Only the protocol reader should see this pipe.
        pipe = os.dup(fd)
        with open(os.devnull, "rb") as empty:
            os.dup2(empty.fileno(), fd, inheritable=False)
        fd = pipe
    # The process owns the pipe. Closing it from another thread with a pending
    # read can block shutdown when the server fails before the browser exits.
    return os.fdopen(fd, "rb", buffering=0, closefd=False)


def main():
    origin = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        if sys.stderr is None:
            # A browser opened from the taskbar or a desktop icon can have no error stream to pass on. Open one
            # first: the first progress bar of a framework needs it, and the protocol pipe must not take its number.
            sys.stderr = open(os.devnull, "w", encoding="utf-8")
        if sys.platform == "win32":
            import msvcrt
            msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
        source = _browser_input()
        # Preserve the protocol pipe and redirect incidental writes from app imports.
        with os.fdopen(os.dup(sys.stdout.fileno()), "wb") as sink:
            os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
            return run(origin, source, sink)
    except OSError:
        return 1


if __name__ == "__main__":
    sys.exit(main())
