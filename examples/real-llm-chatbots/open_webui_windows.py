"""Start Open WebUI 0.13.5 on Windows, loopback only.

Open WebUI 0.13.5 calls tempfile.mkdtemp(dir='/tmp'), a directory that does not exist on Windows.
This shim redirects only that call to the normal temporary directory; nothing else is changed.
Configure Open WebUI with environment variables as shown in README.md.
"""
import sys
import tempfile

_mkdtemp = tempfile.mkdtemp


def _mkdtemp_windows(*args, **kwargs):
    if kwargs.get("dir") == "/tmp":
        kwargs["dir"] = None
    return _mkdtemp(*args, **kwargs)


tempfile.mkdtemp = _mkdtemp_windows

if __name__ == "__main__":
    from open_webui import app
    sys.argv = ["open-webui", "serve", "--host", "127.0.0.1", "--port", sys.argv[1] if len(sys.argv) > 1 else "8080"]
    app()
