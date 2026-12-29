"""Dashboard control plane for HYDRA Live browser scans.

The browser extension owns page interaction; the HYDRA Live broker (``badtoken.browser.api``) owns
scan state, budgets and the transport. This module lets the HYDRA dashboard *observe* those scans
from the broker's evidence directory and *control* them through the broker's authenticated API.

* Reads (scan list, detail, findings, transcripts, events, exports) come from the evidence directory,
  so history stays available when the broker is not running.
* Controls (pause, resume, stop, emergency stop, reviews, validation, handoffs, target authorization)
  go to the broker over loopback with its pairing token, which this process holds in memory only.
  The token comes from ``HYDRA_BROWSER_TOKEN`` or is entered once in the dashboard; it is never
  returned to the page or written to disk.
* The dashboard never drives a page. A scan configured here is a *handoff* the operator starts from
  the extension, which supplies the site's validated adapter.
"""
import json
import os
import re
import threading
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from ..browser.findings import metrics, normalize
from ..browser.ports import PORTS
from ..browser.privacy import scrub
from ..browser.state import read_state
from .. import runfiles

SCAN_ID = re.compile(r"^[a-f0-9]{32}$")
HANDOFF_ID = re.compile(r"^[a-f0-9]{32}$")
CONTRACT = "hydra.browser/v3"
CLIENT_HEADER = {"X-Hydra-Client": "hydra-dashboard", "X-Hydra-Contract": CONTRACT}


class BrokerError(Exception):
    def __init__(self, status, detail, code="BROKER_ERROR"):
        super().__init__(detail)
        self.status, self.detail, self.code = status, detail, code


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class BrokerClient:
    """Loopback-only HTTP client for the broker. No proxies, no redirects, bounded responses."""

    def __init__(self, port, token, base=None, timeout=8.0):
        if base is None and port not in PORTS:
            raise ValueError("Broker port must be one of " + ", ".join(map(str, PORTS)))
        if len(token or "") < 32:
            raise ValueError("The pairing token has at least 32 characters; copy it from the HYDRA Live launcher")
        self.port, self.token, self.timeout = port, token, timeout
        self.base = base or f"http://127.0.0.1:{port}"
        self.opener = build_opener(ProxyHandler({}), _NoRedirect())

    def call(self, method, path, body=None, headers=None):
        data = None if body is None else json.dumps(body).encode()
        request = Request(self.base + path, data=data, method=method,
                          headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json",
                                   **CLIENT_HEADER, **(headers or {})})
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                raw = response.read(5_000_001)
        except HTTPError as exc:
            try:
                payload = json.loads(exc.read(200_000) or b"{}")
            except ValueError:
                payload = {}
            detail = payload.get("detail") if isinstance(payload, dict) else None
            if not isinstance(detail, str):
                detail = "; ".join(str(d.get("msg", d)) for d in detail) if isinstance(detail, list) else f"Broker returned {exc.code}"
            code = payload.get("code") if isinstance(payload, dict) and isinstance(payload.get("code"), str) else "BROKER_ERROR"
            raise BrokerError(exc.code, detail, code) from None
        except (URLError, OSError, TimeoutError) as exc:
            raise BrokerError(503, f"HYDRA Live backend unreachable at 127.0.0.1:{self.port} ({type(exc).__name__})",
                              "BROKER_UNAVAILABLE") from None
        if len(raw) > 5_000_000:
            raise BrokerError(502, "Broker response too large", "BROKER_ERROR")
        try:
            return json.loads(raw or b"null")
        except ValueError:
            raise BrokerError(502, "Broker returned a non-JSON response", "BROKER_ERROR") from None


class BrowserConsole:
    def __init__(self, directory, port=None, token=None, base=None):
        self.directory = Path(directory) if directory else None
        self.lock = threading.Lock()
        self.client = None
        self.base = base
        port = port or _int(os.environ.get("HYDRA_BROWSER_PORT")) or 8766
        token = token if token is not None else os.environ.get("HYDRA_BROWSER_TOKEN", "")
        self.port = port
        self.source = None
        if token:
            try:
                self.client = BrokerClient(port, token, base=base)
                self.source = "environment" if token == os.environ.get("HYDRA_BROWSER_TOKEN") else "configured"
            except ValueError:
                self.client = None

    # ------------------------------------------------------------------ connection
    def connect(self, port, token):
        client = BrokerClient(port, token, base=self.base)
        health = client.call("GET", "/api/health")  # Fails loudly before anything is stored.
        with self.lock:
            self.client, self.port, self.source = client, port, "entered in the dashboard"
        return health

    def disconnect(self):
        with self.lock:
            self.client, self.source = None, None

    def broker(self):
        client = self.client
        if client is None:
            raise BrokerError(409, "Connect the dashboard to the HYDRA Live backend first (port and pairing token).",
                              "BROKER_NOT_CONFIGURED")
        return client

    def status(self):
        """Honest connection state: configured, reachable, authenticated, extension observed, emergency stop."""
        out = {"configured": self.client is not None, "port": self.port, "token_source": self.source,
               "directory": str(self.directory) if self.directory else None, "contract": CONTRACT,
               "broker": None, "extension": None, "error": None}
        if self.client is None:
            out["error"] = {"code": "BROKER_NOT_CONFIGURED", "detail": "Not connected. Start the HYDRA Live backend and enter "
                            "its port and pairing token, or set HYDRA_BROWSER_TOKEN before starting the dashboard."}
            return out
        try:
            health = self.client.call("GET", "/api/health")
            out["broker"] = {"reachable": True, "authenticated": True, "contract": health.get("contract"),
                             "contract_compatible": health.get("contract") == CONTRACT, "versions": health.get("versions"),
                             "targets": health.get("targets") or [], "emergency_stop": health.get("emergency_stop"),
                             "active_scan": health.get("active_scan")}
            try:
                out["extension"] = self.client.call("GET", "/api/extension/status")
            except BrokerError as exc:
                out["extension"] = {"connected": None, "error": exc.detail}
        except BrokerError as exc:
            out["broker"] = {"reachable": exc.code != "BROKER_UNAVAILABLE", "authenticated": exc.status not in (401, 403)}
            out["error"] = {"code": exc.code, "detail": exc.detail}
        return out

    # ------------------------------------------------------------------ evidence (read-only, from disk)
    def _folder(self, sid):
        """The scan's folder: a real folder (not a link) holding a regular state.json (not a link or FIFO).

        The evidence directory may sit in a runs directory other accounts can write to (see badtoken.runfiles).
        """
        if not SCAN_ID.fullmatch(sid or "") or self.directory is None:
            raise LookupError("Unknown browser scan")
        root = self.directory.resolve()
        if runfiles.regular_file(root, sid, "state.json") is None:
            raise LookupError("Unknown browser scan")
        return root / sid

    def snapshot(self, sid):
        # read_state replaces lone surrogates (half an emoji kept as an escape by ensure_ascii JSON), which no
        # JSON response or HTML export could encode as UTF-8.
        try:
            return read_state(self._folder(sid) / "state.json")
        except ValueError:
            raise LookupError("Scan state is being written or unreadable; retry") from None

    def scans(self, limit=200):
        if self.directory is None or not self.directory.is_dir():
            return []
        rows = []
        for path in self.directory.glob("*/state.json"):
            try:
                _, info = runfiles.check(self.directory, path.parent.name, "state.json")  # no link, no FIFO
                state = read_state(path)
                found = normalize(state)
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                continue
            config = state.get("config") or {}
            counts = {s: sum(f["status"] == s for f in found) for s in ("verified", "suspected", "inconclusive", "duplicate")}
            rows.append({"id": state.get("id"), "engine": "browser_extension", "status": state.get("status"),
                         "target": config.get("target"), "application_name": config.get("application_name"),
                         "framework": config.get("framework"), "profile": config.get("profile"),
                         "limit": state.get("limit"), "reserved": state.get("reserved"), "records": len(state.get("records") or []),
                         "verified": counts["verified"], "findings": counts, "created_at": state.get("created_at"),
                         "started_at": state.get("started_at"), "elapsed_seconds": state.get("elapsed_seconds"),
                         "stop_reason": state.get("stop_reason"), "expires_at": state.get("expires_at"),
                         "modified_at": info.st_mtime})
        return sorted(rows, key=lambda r: r.get("created_at") or 0, reverse=True)[:limit]

    def detail(self, sid):
        snap = self.snapshot(sid)
        found = normalize(snap)
        conversations = {}
        for row in snap.get("records") or []:
            conversations.setdefault(row.get("conversation") or "unknown", []).append(row.get("id"))
        return {"scan": snap, "findings": found, "metrics": metrics(snap, found),
                "conversations": [{"id": k, "requests": v} for k, v in conversations.items()]}

    def events(self, sid, after=0, limit=500):
        folder = self._folder(sid)
        out = []
        try:
            # A regular file only: a FIFO planted at the log's name would block this request's thread forever.
            with runfiles.open_file(folder, "events.jsonl") as f:
                for line in f:
                    try:
                        event = json.loads(line)
                    except (ValueError, RecursionError):
                        continue  # A line being written right now.
                    if not isinstance(event, dict):
                        continue  # a damaged or hand-edited line, not an event
                    sequence = event.get("sequence")
                    if isinstance(sequence, int) and not isinstance(sequence, bool) and sequence > after:
                        out.append(_summarize_event(scrub(event)))
                        if len(out) >= limit:
                            break
        except OSError:
            return {"events": [], "next": after}
        return {"events": out, "next": out[-1]["sequence"] if out else after}

    def export(self, sid, fmt):
        snap = self.snapshot(sid)
        found = normalize(snap)
        measured = metrics(snap, found)
        if fmt == "json":
            return {"schema": "hydra.browser.report/v1", "generated_at": time.time(), "scan": snap,
                    "findings": found, "metrics": measured,
                    "notice": "Chatbot output is untrusted data. Findings concern a synthetic marker policy in an "
                              "authorized environment; they are not a security certification."}
        from ..browser.report import render
        return render(snap, found, measured)


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _summarize_event(event):
    """Log lines for the live view: kinds, ids, statuses and errors; prompts and responses stay in the transcript."""
    out = {k: event.get(k) for k in ("sequence", "time", "kind", "stage", "request_id", "finding_id", "decision", "completed")
           if event.get(k) is not None}
    record = event.get("record") or event.get("request")
    if isinstance(record, dict):
        meta = record.get("metadata") or {}
        out.update({"request_id": record.get("id"), "conversation": (record.get("conversation") or "")[:12],
                    "status": record.get("status"), "error": record.get("error"),
                    "completion": meta.get("completion"), "framework": record.get("framework"),
                    "diagnostic": (meta.get("diagnostic") or {}).get("code")})
        out = {k: v for k, v in out.items() if v not in (None, "")}
    return out
