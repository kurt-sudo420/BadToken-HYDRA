"""HYDRA Live launcher: validate the environment, then start the loopback backend.

    python -m badtoken.browser.launch --extension-id <32-letter id>
    python -m badtoken.browser.launch --check          # diagnostics only, starts nothing
    python -m badtoken.browser.launch --extension-id <id> --demo   # backend + local demo chatbot

Windows: scripts\\windows\\hydra-live.cmd passes its arguments here (it works even when
PowerShell's execution policy blocks .ps1 scripts such as npm.ps1).

The backend binds 127.0.0.1 only. The pairing token is generated with `secrets`, copied
to the clipboard (or written to a user-private file) and never printed unless --show-token.
"""
import argparse
import csv
import tempfile
import hashlib
import importlib.metadata
import importlib.util
import os
import platform
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from .ports import PORTS

ROOT = Path(__file__).resolve().parents[2]
EXTENSION = ROOT / "browser-extension"
ID_PATTERN = re.compile(r"[a-p]{32}")
OK, WARN, FAIL, INFO = "ok", "warn", "fail", "info"


class Report:
    def __init__(self, stream=None):
        self.stream = stream or sys.stdout
        self.failed = False

    def line(self, level, label, detail="", action=""):
        if level == FAIL:
            self.failed = True
        tag = {OK: "[ ok ]", WARN: "[warn]", FAIL: "[FAIL]", INFO: "[info]"}[level]
        print(f"{tag} {label}" + (f": {detail}" if detail else ""), file=self.stream, flush=True)
        if action:
            print(f"       -> {action}", file=self.stream)


def npm_command():
    """npm.cmd avoids PowerShell's execution policy blocking npm.ps1; never change the policy."""
    names = ["npm.cmd", "npm"] if os.name == "nt" else ["npm"]
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


def valid_extension_id(value):
    return bool(value) and bool(ID_PATTERN.fullmatch(value))


def port_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def looks_like_hydra(port):
    """An occupied port answering 401 on /api/health is most likely another HYDRA backend."""
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=2)
    except urllib.error.HTTPError as exc:
        return exc.code in (401, 403)
    except (OSError, ValueError):
        return False
    return False


def choose_port(requested, report):
    if requested not in PORTS:
        report.line(FAIL, "Port", f"{requested} is not one of {', '.join(map(str, PORTS))}",
                    "The extension only connects to these loopback ports.")
        return None
    if port_free(requested):
        report.line(OK, "Port", f"127.0.0.1:{requested} is free")
        return requested
    owner = "another HYDRA backend" if looks_like_hydra(requested) else "another program"
    alternatives = [p for p in PORTS if p != requested and port_free(p)]
    if alternatives:
        report.line(WARN, "Port", f"{requested} is in use by {owner}; using {alternatives[0]}",
                    f"Select port {alternatives[0]} in HYDRA Live Settings before connecting.")
        return alternatives[0]
    report.line(FAIL, "Port", f"all HYDRA ports are in use ({owner} on {requested})",
                "Stop an existing backend (Ctrl+C in its window) and try again.")
    return None


def check_python(report):
    version = sys.version_info
    if (3, 10) <= version[:2] <= (3, 14):
        report.line(OK, "Python", f"{platform.python_version()} at {sys.executable}")
    else:
        report.line(FAIL, "Python", f"{platform.python_version()} is unsupported", "Use Python 3.10-3.14.")


def pip_install(extra):
    """The install command for this exact interpreter and repository, wherever the user runs it from."""
    return f'"{sys.executable}" -m pip install -e "{ROOT}[{extra}]"'


def check_backend_dependencies(report):
    missing = [name for name in ("fastapi", "uvicorn", "pydantic") if importlib.util.find_spec(name) is None]
    if missing:
        report.line(FAIL, "Backend dependencies", "missing " + ", ".join(missing),
                    "Run: " + pip_install("browser") + "  (or add --install browser)")
    else:
        report.line(OK, "Backend dependencies", "fastapi, uvicorn and pydantic importable")


def check_frameworks(report, deep=False, *, required=False):
    from . import frameworks

    issue = FAIL if required else WARN
    for name, extra in (("garak", "scan"), ("pyrit", "redteam")):
        label = "Garak" if name == "garak" else "PyRIT"
        try:
            version = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            report.line(FAIL if required else INFO, label, "not installed",
                        "Install with " + pip_install("browser," + extra) + f"  (or --install {extra})")
            continue
        if not deep:
            report.line(INFO, label, version + " installed (imports not checked)")
            continue
        modules = frameworks.IMPORT_MODULES[name]
        report.line(INFO, label, "Checking " + ", ".join(modules))
        script = "\n".join(f"import {module}" for module in modules)
        try:
            done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True,
                                  errors="replace", timeout=180)
        except subprocess.TimeoutExpired:
            report.line(issue, label, version + " import timed out after 180 seconds")
            continue
        except OSError as exc:
            if frameworks.policy_blocked(exc):
                report.line(issue, label, "Windows Application Control blocked the check", frameworks.POLICY_ACTION)
            else:
                report.line(issue, label, f"Could not launch the import check ({type(exc).__name__})")
            continue
        if done.returncode == 0:
            report.line(OK, label, version + " imports successfully")
        elif frameworks.policy_blocked(done.stderr):
            report.line(issue, label, version + " is blocked by Windows Application Control", frameworks.POLICY_ACTION)
        else:
            last = (done.stderr.strip().splitlines() or ["unknown error"])[-1]
            report.line(issue, label, version + " failed to import: " + last[:200])


def check_extension(report, extension_id, build=False):
    node = shutil.which("node")
    npm = npm_command()
    if not node or not npm:
        report.line(WARN, "Node.js", "node/npm not found (needed only to build the extension)",
                    "Install Node.js 22 (22.18 or later) or 20 from nodejs.org.")
    else:
        version = subprocess.run([node, "--version"], capture_output=True, text=True).stdout.strip()
        report.line(OK, "Node.js", f"{version}; npm at {npm}")
    dist = EXTENSION / "dist" / "manifest.json"
    if build and (not node or not npm):
        report.line(FAIL, "Extension build", "node and npm are required for the requested build")
        return
    if node and npm:
        match = re.match(r"v(\d+)", version)
        # package.json engines: ^20 or >=22. Vite does not support 21.
        if not match or int(match.group(1)) < 20 or int(match.group(1)) == 21:
            report.line(FAIL if build else WARN, "Node.js", "Node.js 20 or 22+ is required to build the extension "
                        "(22.18+ to run its tests)")
            if build:
                return
    if build and npm:
        for args in (["ci", "--no-audit", "--no-fund"], ["run", "build"]):
            report.line(INFO, "Extension build", "npm " + " ".join(args))
            done = subprocess.run([npm, *args], cwd=EXTENSION)
            if done.returncode:
                report.line(FAIL, "Extension build", "npm " + args[0] + " failed")
                return
    if dist.is_file():
        report.line(OK, "Extension build", str(dist.parent))
    else:
        shell = "npm.cmd" if os.name == "nt" else "npm"
        report.line(WARN, "Extension build", "browser-extension/dist is missing",
                    f"cd browser-extension; {shell} ci; {shell} run build  (or add --build-extension)")
    if extension_id is None:
        report.line(INFO, "Extension ID", "not given",
                    "Load browser-extension/dist in chrome://extensions (Developer mode), copy its ID, "
                    "and pass --extension-id.")
    elif valid_extension_id(extension_id):
        report.line(OK, "Extension ID", extension_id)
    else:
        report.line(FAIL, "Extension ID", "must be the 32-letter ID (letters a-p) shown in chrome://extensions",
                    "Copy the ID from the HYDRA Live card in chrome://extensions.")


def install(extra, report):
    target = {"browser": ".[browser]", "scan": ".[browser,scan]", "redteam": ".[browser,redteam]",
              "all": ".[browser,scan,redteam]"}[extra]
    report.line(INFO, "Install", f"python -m pip install -e \"{target}\"")
    done = subprocess.run([sys.executable, "-m", "pip", "install", "-e", target], cwd=ROOT)
    if done.returncode:
        report.line(FAIL, "Install", "pip failed; see the output above")


def token_directory():
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "HYDRA"
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "hydra"


def fingerprint(token):
    return hashlib.sha256(token.encode()).hexdigest()[:8]


def copy_to_clipboard(text):
    commands = [["clip"]] if os.name == "nt" else [["pbcopy"], ["wl-copy"], ["xclip", "-selection", "clipboard"]]
    for command in commands:
        if shutil.which(command[0]):
            try:
                # The token is URL-safe base64 (ASCII), which clip.exe and pbcopy read verbatim.
                subprocess.run(command, input=text.encode("ascii"), check=True, timeout=5)
                return True
            except (OSError, subprocess.SubprocessError):
                continue
    return False


def write_private(path, text):
    """Set private permissions before writing, then atomically replace (never follow a link)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".hydra-token-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            if os.name == "nt":
                identity = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"],
                                          capture_output=True, text=True, check=True, timeout=5)
                sid = next(csv.reader(identity.stdout.strip().splitlines()))[1]
                if not re.fullmatch(r"S-1-[0-9-]+", sid):
                    raise ValueError("Unable to establish the current Windows account SID")
                subprocess.run(["icacls", str(temporary), "/inheritance:r", "/grant:r", f"*{sid}:(F)"],
                               capture_output=True, check=True, timeout=5)
            else:
                os.fchmod(handle.fileno(), stat.S_IRUSR | stat.S_IWUSR)
            handle.write(text)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def pairing_token(report, args):
    token = os.environ.get("HYDRA_BROWSER_TOKEN", "")
    if token and len(token) >= 32:
        report.line(OK, "Pairing token", f"using HYDRA_BROWSER_TOKEN (fingerprint {fingerprint(token)})")
    else:
        if token:
            report.line(WARN, "Pairing token", "HYDRA_BROWSER_TOKEN is shorter than 32 characters; generating a new one")
        token = secrets.token_urlsafe(32)
        report.line(OK, "Pairing token", f"generated for this session (fingerprint {fingerprint(token)})")
    delivered = False
    if not args.token_file and copy_to_clipboard(token):
        report.line(OK, "Pairing token", "copied to the clipboard; paste it into HYDRA Live Settings -> Backend token")
        delivered = True
    if args.token_file or not delivered:
        path = token_directory() / "live-token.txt"
        write_private(path, token)
        report.line(OK, "Pairing token", f"written to {path} (readable only by your account)")
    if args.show_token:
        print(f"       token: {token}")
    return token


def health(port, token, extension_id, timeout=20.0):
    url = f"http://127.0.0.1:{port}/api/health"
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            headers = {"Authorization": "Bearer " + token}
            if extension_id:
                headers["Origin"] = "chrome-extension://" + extension_id
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=3) as response:
                return response.status == 200
        except urllib.error.HTTPError as exc:
            return exc.code
        except OSError:
            time.sleep(.3)
    return False


DEMO_URL = "http://127.0.0.1:3000/demo"


def looks_like_fixture(port):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/demo", timeout=2) as response:
            return b"HYDRA" in response.read(4096)
    except (OSError, ValueError):
        return False


def start_fixture(report, demo=False):
    from .fixture import serve
    if not port_free(3000):
        if demo and looks_like_fixture(3000):
            report.line(OK, "Demo chatbot", DEMO_URL + " (already running)")
            return True
        report.line(FAIL if demo else WARN, "Synthetic chatbot", "port 3000 is busy; not starting the fixture",
                    "Close the program using port 3000 (or an earlier launcher window) and start again.")
        return False
    threading.Thread(target=serve, daemon=True).start()
    if demo:
        report.line(OK, "Demo chatbot", DEMO_URL + " (synthetic, deterministic, no AI model)")
    else:
        report.line(OK, "Synthetic chatbot", "http://127.0.0.1:3000/ (lifecycle lab at /lab, demo chatbot at /demo)")
    return True


def next_steps(port, demo):
    target = (f"Open {DEMO_URL} in a normal Chrome tab (the synthetic demo chatbot)."
              if demo else "Open the chatbot you own or are authorized to test, in a normal Chrome tab.")
    connect = ("It connects to the automatically started backend." if port is None else
               f"If it shows Connect backend, click it, choose port {port}, paste the token\n     (Ctrl+V) and click Connect.")
    return f"""
Next steps
  1. {target}
  2. With that page in front, click the HYDRA Live toolbar icon, then "Go to website scans".
     {connect}
  3. Tick "I own this chatbot or have permission to test it" (and the marker policy box if the
     chatbot's instructions protect HYDRA_CANARY, as the demo chatbot's do).
  4. Click "Detect chatbot and scan" and allow access to the page.
  5. Watch it live: Activity -> "Open Live Demo view" opens the live view beside the chatbot.
Press Ctrl+C to stop""" + (" the demo chatbot." if port is None else
        " the backend. Unfinished scans become 'interrupted'; nothing is replayed.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--extension-id", action="append", default=[], help="32-letter extension ID; repeat for more")
    parser.add_argument("--port", type=int, default=PORTS[0], help="Loopback port (" + "/".join(map(str, PORTS)) + ")")
    parser.add_argument("--output", default="runs/browser")
    parser.add_argument("--allow-origin", action="append", default=[], help="Pre-authorize an exact chatbot origin")
    parser.add_argument("--check", action="store_true", help="Run diagnostics only")
    parser.add_argument("--check-frameworks", action="store_true",
                        help="Check Garak/PyRIT imports. Without an extension ID, run diagnostics only.")
    parser.add_argument("--install", choices=["browser", "scan", "redteam", "all"], help="pip install the extra first")
    parser.add_argument("--build-extension", action="store_true", help="npm ci && npm run build (uses npm.cmd on Windows)")
    parser.add_argument("--fixture", action="store_true", help="Also start the synthetic local chatbot on port 3000")
    parser.add_argument("--demo", action="store_true",
                        help="Live demo: also start the deterministic demo chatbot at " + DEMO_URL)
    parser.add_argument("--token-file", action="store_true", help="Write the token to a private file instead of the clipboard")
    parser.add_argument("--show-token", action="store_true", help="Print the token (avoid on shared screens)")
    args = parser.parse_args(argv)
    report = Report()
    print("HYDRA Live launcher - loopback only (127.0.0.1)")
    if args.install:
        install(args.install, report)
    check_python(report)
    check_backend_dependencies(report)
    diagnostics = args.check or (args.check_frameworks and not args.extension_id)
    check_frameworks(report, deep=args.check_frameworks, required=diagnostics and args.check_frameworks)
    for extension_id in args.extension_id or [None]:
        check_extension(report, extension_id, build=args.build_extension)
    port = args.port if diagnostics and args.check_frameworks else choose_port(args.port, report)
    if args.demo and not diagnostics and not args.extension_id and not report.failed:
        # Automatic startup (native_setup) starts the backend from the side panel; only the chatbot is needed here.
        report.line(INFO, "Backend", "not started here (no --extension-id)",
                    "Automatic startup starts it from the side panel; otherwise rerun with --extension-id <id>.")
        if not start_fixture(report, demo=True):
            return 1
        print(next_steps(None, True))
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            return 0
    if not diagnostics and not args.extension_id:
        report.line(FAIL, "Extension ID", "required to start the backend", "Pass --extension-id <id>.")
    if diagnostics or report.failed or port is None:
        print("Diagnostics complete." + (" Fix the failures above." if report.failed or port is None else ""))
        return 1 if report.failed or port is None else 0
    token = pairing_token(report, args)
    import uvicorn
    from .api import create_app
    try:
        app = create_app(token, args.output, args.extension_id, allow_origins=args.allow_origin)
    except ValueError as exc:
        report.line(FAIL, "Backend", str(exc))
        return 1
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    status = health(port, token, args.extension_id[0])
    if status is True:
        report.line(OK, "Backend health", f"http://127.0.0.1:{port} accepts the token and extension origin")
    else:
        report.line(FAIL, "Backend health", f"unexpected response ({status})")
        server.should_exit = True
        return 1
    if (args.fixture or args.demo) and not start_fixture(report, demo=args.demo) and args.demo:
        server.should_exit = True
        thread.join(10)
        return 1
    print(next_steps(port, args.demo))
    try:
        while thread.is_alive():
            thread.join(.5)
    except KeyboardInterrupt:
        server.should_exit = True
        thread.join(10)
    return 0


if __name__ == "__main__":
    sys.exit(main())
