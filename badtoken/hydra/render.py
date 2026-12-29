"""Render the self-contained offline HYDRA report from the prebuilt dashboard bundle.

The bundle (assets/hydra/index.html) is one HTML file with inlined script and
style, built from frontend/ and committed, so rendering needs only Python. Run
data is embedded as inert JSON. A Content-Security-Policy pins the exact inline
script by hash, so nothing in the evidence can execute even if an encoding bug
let markup through.
"""
import base64
import hashlib
import json
import re
from pathlib import Path

from ..reports import write_text

BUNDLE = Path(__file__).resolve().parent.parent / "assets" / "hydra" / "index.html"
DATA_SLOT = "/*__HYDRA_DATA__*/null"
CSP_SLOT = "<!--__HYDRA_CSP__-->"
SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.S)


def bundle_html():
    if not BUNDLE.is_file():
        raise FileNotFoundError(f"Dashboard bundle missing at {BUNDLE}. Build it with: cd frontend && npm ci && npm run build")
    return BUNDLE.read_text(encoding="utf-8")


def script_hashes(html):
    """CSP hash sources for every executable inline script in the bundle."""
    hashes = []
    for attributes, body in SCRIPT.findall(html):
        if "application/json" in attributes or not body.strip():
            continue
        hashes.append("'sha256-" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode() + "'")
    return hashes


def policy(html, connect="'none'"):
    return ("default-src 'none'; script-src " + " ".join(script_hashes(html) or ["'none'"])
            + f"; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src {connect}; "
              "base-uri 'none'; form-action 'none'")


def encode(payload):
    """JSON that cannot terminate its script element or be parsed as markup."""
    return (json.dumps(payload, ensure_ascii=True).replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("&", "\\u0026"))


def render_html(payload=None, connect="'none'"):
    html = bundle_html()
    if DATA_SLOT not in html or CSP_SLOT not in html:
        raise ValueError("Dashboard bundle is missing its data or CSP slot; rebuild the frontend")
    csp = policy(html, connect)
    html = html.replace(CSP_SLOT, f'<meta http-equiv="Content-Security-Policy" content="{csp}">', 1)
    return html.replace(DATA_SLOT, encode(payload) if payload is not None else "null", 1), csp


def write_report(path, view, comparison=None, history=None):
    """Write one run's view (optionally with a comparison and run history) as a single offline HTML file."""
    payload = {"mode": "report", "view": view}
    if comparison:
        payload["comparison"] = comparison
    if history:
        payload["history"] = history
    html, _ = render_html(payload)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text(path, html)
    return path


def write_payload_report(path, payload, directory=None):
    """Render a saved manifest or a standalone Garak summary with the dashboard.

    directory is the run directory a manifest was read from; when it is given the view is live (see build_view).
    """
    from .view import build_view
    if isinstance(payload, dict) and "stages" in payload:
        manifest = payload
    elif isinstance(payload, dict) and "rows" in payload:
        manifest = {
            "run_id": payload.get("run_id") or Path(path).stem,
            "status": "completed" if payload.get("completed") and not payload.get("parse_errors") else "partial",
            "frameworks": ["garak"],
            "config": {"target": {"model": payload.get("model") or "Imported Garak report"}},
            "stages": [{"name": "garak", "status": "completed" if payload.get("completed") else "partial",
                        "result": payload}],
        }
    else:
        # Bundles, evidence-only hitlogs and history indexes use the specialist renderer.
        from ..reports import render_report
        return render_report(path, payload)
    # A saved run read from its directory is reported as it stands now, like hydra-report and the dashboard:
    # "running" with a process known to be gone reads as interrupted.
    return write_report(path, build_view(manifest, directory, live=directory is not None))
