"""Local native messaging protocol and browser-owned backend lifetime."""
import http.client
import importlib.util
import io
import json
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from badtoken.browser import native_host as host


ORIGIN = "chrome-extension://" + "a" * 32 + "/"
HAS_API = all(importlib.util.find_spec(name) for name in ("uvicorn", "fastapi"))


def frame(data):
    return struct.pack("=I", len(data)) + data


ENSURE = frame(b'{"type":"ensure","version":1}')


def receive(stream):
    size, = struct.unpack("=I", stream.read(4))
    return json.loads(stream.read(size))


class NativeHostTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        self.root = directory / "native"
        self.root.mkdir()
        self.manifest = self.root / "org.badtoken.hydra_live.json"
        self.manifest.write_text(json.dumps({"name": host.HOST_NAME, "allowed_origins": [ORIGIN]}), encoding="utf-8")
        location = patch.object(host.launch, "token_directory", return_value=directory)
        location.start()
        self.addCleanup(location.stop)

    def reject(self, code, payload=ENSURE, origin=ORIGIN):
        out = io.BytesIO()
        with patch.object(host, "_serve") as server:
            self.assertEqual(host.run(origin, io.BytesIO(payload), out), 1)
            server.assert_not_called()
        out.seek(0)
        self.assertEqual(receive(out), {"ok": False, "error": code})
        self.assertEqual(out.read(), b"")
        self.assertFalse((self.root / "reports").exists())

    def test_only_registered_extension_origin_can_start(self):
        for origin in ("", ORIGIN + "panel.html", ORIGIN + "/", ORIGIN.replace("a" * 32, "b" * 32),
                       ORIGIN.replace("chrome-extension:", "https:"), "a" * 32):
            with self.subTest(origin=origin):
                self.reject("ORIGIN_DENIED", origin=origin)
        self.manifest.write_text(json.dumps({"name": "other", "allowed_origins": [ORIGIN]}), encoding="utf-8")
        self.reject("ORIGIN_DENIED")
        self.manifest.unlink()
        self.reject("ORIGIN_DENIED")

    def test_no_start_on_empty_invalid_or_extended_commands(self):
        out = io.BytesIO()
        with patch.object(host, "_serve") as server:
            self.assertEqual(host.run(ORIGIN, io.BytesIO(), out), 0)
            self.assertFalse(out.getvalue())
            server.assert_not_called()
        for message in (b"\x02", struct.pack("=I", 1025), ENSURE[:-1], frame(b"\xff"), frame(b"[]"),
                        frame(b'{"type":"ensure","version":true}'), frame(b'{"type":"ensure","version":2}'),
                        frame(b'{"type":"ensure","version":2,"version":1}'),
                        frame(b'{"type":"ensure","version":1,"path":"other"}')):
            with self.subTest(message=message):
                self.reject("INVALID_REQUEST", message)

    def test_concurrent_owner_and_busy_port_fail_before_opening_reports(self):
        with host._reports(self.root):
            self.reject("BACKEND_BUSY")
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            with patch.object(host, "PORTS", (occupied.getsockname()[1],)):
                self.reject("NO_FREE_PORT")

    @unittest.skipUnless(sys.platform == "win32", "Windows standard input isolation")
    def test_windows_imports_can_finish_while_browser_pipe_stays_open(self):
        child = """
import importlib.util, os, queue, threading
from badtoken.browser import native_host as host

source = host._browser_input()
assert os.read(0, 1) == b""  # A dependency cannot consume the browser's message.
events = queue.Queue()
threading.Thread(target=host._read_next, args=(source, events), daemon=True).start()
assert events.get(timeout=5) == "ensure"
if importlib.util.find_spec("numpy"):
    import numpy
"""
        with subprocess.Popen([sys.executable, "-c", child], stdin=subprocess.PIPE) as proc:
            proc.stdin.write(ENSURE)
            proc.stdin.flush()
            try:
                # Keep stdin open just like Chrome while the reader waits for a second request.
                self.assertEqual(proc.wait(timeout=30), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()

    @unittest.skipUnless(HAS_API, "browser backend dependencies required")
    def test_failed_server_exits_while_browser_input_stays_open(self):
        # Exercise the actual OS pipes. On Windows a file close may wait forever on
        # another thread's pending read, even after the host has sent an error.
        child = """
import sys, threading
from pathlib import Path
from unittest.mock import patch
from badtoken.browser import native_host as host

ready = threading.Event()
reply = host._reply
def notify(stream, **message):
    reply(stream, **message)
    ready.set()

class Server:
    def __init__(self, config):
        self.started = False
    def run(self, sockets):
        self.started = True
        ready.wait(10)

with (patch.object(host.launch, 'token_directory', return_value=Path(sys.argv[2])),
      patch.object(host, 'PORTS', (0,)), patch.object(host, '_reply', notify),
      patch('uvicorn.Server', Server), patch('badtoken.browser.api.create_app', return_value=None)):
    sys.exit(host.main())
"""
        with subprocess.Popen([sys.executable, "-c", child, ORIGIN, str(self.root.parent)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            proc.stdin.write(ENSURE)
            proc.stdin.flush()
            try:
                self.assertEqual(proc.wait(timeout=20), 1)
            finally:
                if proc.poll() is None:
                    proc.kill()
            self.assertTrue(receive(proc.stdout)["ok"])
            self.assertEqual(receive(proc.stdout), {"ok": False, "error": "BACKEND_UNAVAILABLE"})
            self.assertEqual(proc.stdout.read(), b"")

    def test_a_browser_without_an_error_stream_can_start_it(self):
        # Chrome opened from the Windows taskbar has none to pass on; Python then sets sys.stderr to None.
        child = """
import os, sys
os.close(2)
sys.stderr = None
from pathlib import Path
from unittest.mock import patch
from badtoken.browser import native_host as host

def serve(extension_id, directory, sock, source, sink):
    print('stray output')
    print('a progress bar', file=sys.stderr, flush=True)
    os.write(2, b'a warning from a C library')
    host._reply(sink, ok=True)

with (patch.object(host.launch, 'token_directory', return_value=Path(sys.argv[2])),
      patch.object(host, 'PORTS', (0,)), patch.object(host, '_serve', serve)):
    sys.exit(host.main())
"""
        done = subprocess.run([sys.executable, "-c", child, ORIGIN, str(self.root.parent)], input=ENSURE,
                              stdout=subprocess.PIPE, timeout=60)
        self.assertEqual(done.returncode, 0)
        out = io.BytesIO(done.stdout)
        self.assertEqual(receive(out), {"ok": True})
        self.assertEqual(out.read(), b"")

    @unittest.skipUnless(HAS_API, "browser backend dependencies required")
    def test_loopback_authentication_reuse_and_browser_disconnect(self):
        # An ephemeral test socket avoids touching any operator's backend.
        browser, native = socket.socketpair()
        browser.settimeout(15)
        codes = []
        with (browser, native, browser.makefile("rb") as replies, native.makefile("rwb") as stream,
              patch.object(host, "PORTS", (0,)), patch("badtoken.browser.frameworks.warm_engine_checks")):
            owner = threading.Thread(target=lambda: codes.append(host.run(ORIGIN[:-1], stream, stream)), daemon=True)
            owner.start()
            try:
                browser.sendall(ENSURE)
                ready = receive(replies)
                self.assertTrue(ready["ok"])
                self.assertGreaterEqual(len(ready["token"]), 32)
                browser.sendall(ENSURE)
                self.assertEqual(receive(replies), ready)
                self.assertTrue((self.root / "reports").is_dir())
                self.assertFalse((self.root.parent / "live-token.txt").exists())
                for origin, token, expected in [(ORIGIN, "", 401), ("https://other.test/", ready["token"], 403),
                                                (ORIGIN, ready["token"], 200)]:
                    conn = http.client.HTTPConnection("127.0.0.1", ready["port"], timeout=5)
                    try:
                        conn.request("GET", "/api/health", headers={"Origin": origin[:-1], "Authorization": "Bearer " + token})
                        response = conn.getresponse()
                        self.assertEqual(response.status, expected)
                        if expected == 200:
                            self.assertIsNone(json.loads(response.read())["active_scan"])
                    finally:
                        conn.close()
            finally:
                browser.shutdown(socket.SHUT_WR)
                owner.join(timeout=15)
            self.assertEqual(codes, [0])
            with socket.socket() as check:
                check.settimeout(2)
                self.assertNotEqual(check.connect_ex(("127.0.0.1", ready["port"])), 0)
            with host._reports(self.root):
                pass  # The reports lock was released too.
