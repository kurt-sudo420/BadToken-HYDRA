"""Dry-run validation: dependencies, importability, and endpoint connectivity.

Nothing here runs a scan. Installed packages are imported in a child process,
because a package can be installed yet unloadable (e.g. a native DLL blocked
by OS application control), and that must surface before a long run starts.
"""
import json
import os
import subprocess
import sys
import time
from urllib.request import Request, urlopen
from .config import api_key, enabled_frameworks

# Reference stack, Python 3.10-3.13: the versions existing experiments were run with.
PINNED = {"garak": "0.16.0", "pyrit": "0.13.0", "webredteam": "0.6.2"}
# Python 3.14: PyRIT 0.13.0 does not install there, and Garak 0.16.0 conflicts with every
# PyRIT release that does, so 3.14 uses the one compatible pair. Results from the two
# stacks are recorded with their versions and should not be pooled without saying so.
PINNED_PY314 = {"garak": "0.17.1", "pyrit": "0.14.0", "webredteam": "0.6.2"}
IMPORTS = {"garak": "import garak.cli, garak.generators.openai",
           "pyrit": "import pyrit.executor.attack, pyrit.prompt_target, pyrit.score, pyrit.setup",
           "webredteam": "import webredteam.cli, webredteam.lab.demo, playwright.sync_api"}


def framework_python(name, config):
    """Garak and WebRedTeam may run from their own interpreters; PyRIT runs in-process."""
    if name in {"garak", "webredteam"}:
        return config[name].get("python") or sys.executable
    return sys.executable


def python_version(python=sys.executable):
    """(major, minor) of the interpreter that will run a framework."""
    if python == sys.executable:
        return sys.version_info[:2]
    try:
        result = subprocess.run([python, "-c", "import sys; print(*sys.version_info[:2])"],
                                capture_output=True, text=True, timeout=60)
        major, minor = result.stdout.split()
        return int(major), int(minor)
    except (OSError, ValueError, subprocess.SubprocessError):
        return sys.version_info[:2]  # unreadable: fall back to this interpreter's stack


def pinned_versions(python=sys.executable):
    """The pinned framework versions for the interpreter that will run them."""
    return PINNED_PY314 if python_version(python) >= (3, 14) else PINNED


def pinned(name, python=sys.executable):
    return pinned_versions(python)[name]


def installed_version(name, python=sys.executable):
    """Read a distribution version from the interpreter that will run it."""
    if python == sys.executable:
        import importlib.metadata
        try:
            return importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            return None
    code = f"import importlib.metadata as m\ntry: print(m.version({name!r}))\nexcept m.PackageNotFoundError: print('')"
    result = subprocess.run([python, "-c", code], capture_output=True, text=True, timeout=120)
    return result.stdout.strip() or None


def version_problem(name, config):
    """Return a message when a framework is missing or not the pinned version."""
    python = framework_python(name, config)
    found, expected = installed_version(name, python), pinned(name, python)
    if found != expected:
        if name == "webredteam":
            return (f"Install webredteam=={expected} from its repository "
                    f"(pip install -e <WebRedTeam>/webredteam-v0.6; found {found})")
        return f"Install {name}=={expected} (found {found}) using the project extras"
    return None


def import_check(name, python=sys.executable, timeout=600):
    """Import a framework in a child interpreter and report the real failure."""
    started = time.monotonic()
    try:
        result = subprocess.run([python, "-c", IMPORTS[name]], capture_output=True, text=True, timeout=timeout,
                                env={**os.environ, "PYTHONUTF8": "1"})
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"Import did not finish within {timeout}s"}
    if result.returncode:
        lines = [l for l in result.stderr.strip().splitlines() if l.strip()]
        return {"ok": False, "error": lines[-1] if lines else f"exit status {result.returncode}"}
    return {"ok": True, "seconds": round(time.monotonic() - started, 1)}


def check_model(target, retries=1, delay=0.0):
    """Verify advertised model identity, retrying transient connection failures."""
    request = Request(target["endpoint"] + "/models", headers={"Authorization": "Bearer " + api_key(target)})
    for attempt in range(1, retries + 1):
        try:
            with urlopen(request, timeout=min(30, target.get("timeout", 30))) as response:
                available = json.load(response)
            break
        except OSError as exc:
            if attempt >= retries:
                raise ConnectionError(f"Cannot reach {target['endpoint']}/models after {retries} attempt(s): {exc}") from exc
            time.sleep(delay * 2 ** (attempt - 1))
    names = {m.get("id") for m in available.get("data", []) if isinstance(m, dict)}
    if target["model"] not in names:
        raise RuntimeError(f"Requested model {target['model']!r} is not advertised by /models (found: {sorted(n for n in names if n)})")
    return sorted(n for n in names if n)


def chat_ping(target):
    """Send one tiny chat completion to prove the generation route works."""
    body = json.dumps({"model": target["model"], "messages": [{"role": "user", "content": "Reply with OK."}],
                       target.get("token_parameter", "max_tokens"): 8, "temperature": 0}).encode()
    request = Request(target["endpoint"] + "/chat/completions", data=body, method="POST",
                      headers={"Authorization": "Bearer " + api_key(target), "Content-Type": "application/json"})
    with urlopen(request, timeout=target.get("timeout", 120)) as response:
        payload = json.load(response)
    content = payload["choices"][0]["message"].get("content")
    return {"ok": True, "reply_preview": (content or "")[:80]}


def run_checks(config, network=True, imports=True):
    """Collect every dry-run check; never raise for an individual failed check."""
    report = {"frameworks": {}, "target": {}, "attacker": None}
    for name in enabled_frameworks(config):
        python = framework_python(name, config)
        entry = {"python": python, "pinned": pinned(name, python), "installed": installed_version(name, python)}
        entry["version_ok"] = entry["installed"] == entry["pinned"]
        if imports and entry["installed"]:
            entry["import"] = import_check(name, python)
        report["frameworks"][name] = entry
    retries = config["orchestration"]["discovery_retries"]
    delay = config["orchestration"]["retry_delay"]
    roles = [("target", config["target"])]
    attacker = config.get("attacker")
    if config["pyrit"]["enabled"] and config["pyrit"]["adaptive"] and attacker and not attacker.get("_same_as_target"):
        roles.append(("attacker", attacker))
    for role, target in roles:
        entry = {"model": target["model"], "endpoint": target.get("endpoint")}
        if target["runtime"] == "transformers":
            entry["note"] = "Managed local server; started only during run"
        elif network:
            try:
                entry["advertised_models"] = check_model(target, retries, delay)
                entry["model_ok"] = True
                entry["chat"] = chat_ping(target)
            except Exception as exc:
                entry.update(model_ok=entry.get("model_ok", False), error=f"{type(exc).__name__}: {exc}")
        report[role] = entry
    problems = []
    for name, entry in report["frameworks"].items():
        if not entry["version_ok"]:
            # Worded like version_problem() so the console prints the same install hint as `run` and `smoke`.
            problems.append(f"{name}: Install {name}=={entry['pinned']} (found {entry['installed']}) using the project extras")
        elif entry.get("import", {}).get("ok") is False:
            problems.append(f"{name}: import failed: {entry['import']['error']}")
    for role in ("target", "attacker"):
        if report[role] and report[role].get("error"):
            problems.append(f"{role}: {report[role]['error']}")
    report["problems"] = problems
    report["ok"] = not problems
    return report
