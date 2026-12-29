"""Local dashboard API (FastAPI). Install with: pip install "badtoken[dashboard]".

Serves the prebuilt dashboard, run views and a Server-Sent Events stream that
tails a run's events.jsonl. Binds to 127.0.0.1 by default: evidence contains
adversarial text and synthetic secrets, and HPC compute nodes should be reached
through an SSH tunnel rather than an open port.

The scan builder (catalog, plan, start, stop, resume) is enabled on a loopback
bind only. Every state-changing request must carry the per-server token the
dashboard page was served with and come from the dashboard's own origin, so a
web page open in the same browser cannot launch a scan (CSRF, DNS rebinding).
"""
import asyncio
import hmac
import json
import re
import secrets
import threading
from pathlib import Path

from . import events
from .. import runfiles
from .render import render_html
from .view import build_view, load_run

RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
POLL_SECONDS = 1.0
HEARTBEAT_SECONDS = 15.0


def run_directory(root, run_id):
    """Resolve a run id inside root; reject anything that could leave it."""
    if not RUN_ID.match(run_id or "") or ".." in run_id:
        return None
    root = Path(root).resolve()
    candidate = (root / run_id).resolve()
    if candidate.parent != root or runfiles.regular_file(candidate, "manifest.json") is None:
        return None
    return candidate


def list_runs(root, limit=200):
    from ..reports import run_history
    from ..liveness import alive
    entries = run_history(root, limit=limit)
    runs = [{k: e.get(k) for k in ("run_id", "status", "started_at", "finished_at", "model", "frameworks", "stages",
                                   "verdicts", "index_error")} for e in entries]
    for run, entry in zip(runs, entries):
        # A run whose process is known to be gone is not running, whatever its manifest says.
        if run["status"] != "running":
            continue
        try:
            process = json.loads(runfiles.read_text(entry["directory"], "manifest.json")).get("process")
        except (OSError, ValueError, AttributeError):
            continue
        if alive(process) is False:
            run.update(status="interrupted", recorded_status="running", process_gone=True)
    return runs


def sse(event):
    return f"id: {event['seq']}\nevent: hydra\ndata: {json.dumps(event, ensure_ascii=True)}\n\n"


async def event_stream(directory, after=0, poll=POLL_SECONDS, heartbeat=HEARTBEAT_SECONDS, is_disconnected=None):
    """Yield SSE frames: everything after `after`, then new events until the run finishes."""
    path = Path(directory) / events.FILENAME
    reader = events.EventTail(path)
    idle = 0.0
    finished = False
    while True:
        batch = await asyncio.to_thread(reader.poll, after)
        for event in batch:
            after = event["seq"]
            # A resumed run appends after its earlier run_finished; keep streaming past it.
            finished = event.get("type") != "run_resumed" and (finished or event.get("type") == "run_finished")
            yield sse(event)
        if batch:
            idle = 0.0
            # A previous run_finished may sit at the end of this bounded batch.
            # Drain all available events before deciding a resumed log is terminal.
            if is_disconnected is not None and await is_disconnected():
                return
            continue
        if (finished or _manifest_done(directory)) and not await asyncio.to_thread(_launch_alive, directory):
            yield "event: end\ndata: {}\n\n"
            return
        if is_disconnected is not None and await is_disconnected():
            return
        await asyncio.sleep(poll)
        idle += poll
        if idle >= heartbeat:
            idle = 0.0
            yield ": keep-alive\n\n"


def _launch_alive(directory):
    """Whether a dashboard-launched process for this run (a scan or a resume) is still running.

    A resume appends to the same event log after the earlier run_finished; until the resumed process has
    written run_resumed, the log and the manifest both still read as finished. While the launch record's
    process is alive the run is not over, so the stream keeps waiting instead of ending early.
    """
    from ..liveness import alive
    from .launcher import LAUNCH_DIR
    directory = Path(directory)
    record = directory.parent / LAUNCH_DIR / f"{directory.name}.json"
    try:
        process = json.loads(runfiles.read_text(record.parent, record.name)).get("process")
    except (OSError, ValueError, AttributeError):
        return False
    return alive(process) is True


def _manifest_done(directory):
    from ..liveness import effective_status
    try:
        manifest = json.loads(runfiles.read_text(directory, "manifest.json"))
    except (OSError, ValueError):
        return False
    # A run whose process is gone will never write another event, even though it still says "running".
    return effective_status(manifest) in ("completed", "partial", "failed", "interrupted")


def same_secret(given, expected):
    """Constant-time comparison of a client-supplied key with the server's.

    hmac.compare_digest raises TypeError for a str with non-ASCII characters, which a client controls
    (a header or ?access=), so both sides are compared as UTF-8 bytes.
    """
    if not isinstance(given, str) or not isinstance(expected, str):
        return False
    return hmac.compare_digest(given.encode("utf-8", "surrogateescape"), expected.encode("utf-8", "surrogateescape"))


LOOPBACK = {"127.0.0.1", "localhost", "::1"}
LOCKED_REASON = ("Launching and changes need the dashboard's access key. Open the address printed in the terminal when "
                 "`badtoken dashboard` started (it ends in #access=...); viewing runs works without it.")


class Catalog:
    """The installed Garak probes and PyRIT strategies, computed once and refreshed on request."""

    def __init__(self, garak_python=None):
        self.garak_python, self.value, self.lock = garak_python, None, threading.Lock()

    def get(self, refresh=False):
        with self.lock:
            if self.value is None or refresh:
                from ..garak_probes import catalog, probe_details
                from ..pyrit_strategies import describe as pyrit_catalog
                try:
                    garak = catalog(probe_details(self.garak_python))
                    garak["error"] = None
                except RuntimeError as exc:
                    garak = {"version": None, "probes": [], "families": [], "probe_sets": [], "error": str(exc),
                             "note": "", "detail_source": None, "generated_at": None}
                self.value = {"garak": garak, "pyrit": pyrit_catalog()}
            return self.value


def create_app(runs_directory, launch=True, garak_python=None, host="127.0.0.1", research_directory="auto", browser_directory="auto",
               browser_broker_base=None, browser_port=None):
    from fastapi import FastAPI, HTTPException, Request
    from fastapi.responses import (FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse,
                                   Response, StreamingResponse)

    from . import research_index, scanner
    root = Path(runs_directory).resolve()
    research_root = research_index.default_directory() if research_directory == "auto" else research_directory
    browser_root = (root / "browser") if browser_directory == "auto" else browser_directory
    app = FastAPI(title="BadToken HYDRA", docs_url=None, redoc_url=None, openapi_url=None)
    page, csp = render_html(None, connect="'self'")
    token = secrets.token_urlsafe(32)
    launch_reason = None
    if not launch:
        launch_reason = "This dashboard was started with --no-launch; it monitors runs but cannot start them."
    elif host not in LOOPBACK:
        launch_reason = ("Launching scans is available only when the dashboard binds to a loopback address. Reach a "
                         "remote node through an SSH tunnel and bind to 127.0.0.1.")
    launcher = None
    if launch_reason is None:
        from .launcher import Launcher
        launcher = Launcher(root)
    # Anyone who can reach loopback (every account on a shared node) can load "/", so the page never carries
    # the access key. The address printed at startup carries it in the fragment (#access=...), which a browser
    # never sends to a server; the page keeps it in this origin's storage and sends it as the X-HYDRA-Token
    # header. It is deliberately not a cookie: browsers send a 127.0.0.1 cookie to every port on 127.0.0.1,
    # so any other local web server the researcher opens (the chatbot being assessed, another user's tunnelled
    # app) would receive it. Storage, unlike cookies, is separate for each port.
    app.state.launch_token = token if launcher is not None else None
    app.state.access_path = f"/#access={token}" if launcher is not None else "/"
    catalog = Catalog(garak_python)
    headers = {"Content-Security-Policy": csp + "; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff",
               "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}

    if host in LOOPBACK:
        # DNS rebinding: a page on another origin can resolve its own name to 127.0.0.1 and then read run
        # evidence through the read-only routes. On a loopback bind, only a loopback Host header is genuine.
        @app.middleware("http")
        async def loopback_host_only(request, call_next):
            if (request.url.hostname or "").strip("[]") not in LOOPBACK:
                return PlainTextResponse("Unknown host", status_code=403, headers={"Cache-Control": "no-store"})
            return await call_next(request)

    def same_site(request):
        """The request names this server on a loopback host, and any Origin is that same server."""
        hostname = (request.url.hostname or "").strip("[]")
        if hostname not in LOOPBACK:
            return False
        if host not in LOOPBACK and (request.client is None or request.client.host not in LOOPBACK):
            # On a network bind the Host header is the client's to choose: "loopback-only" routes also
            # need the connection itself to come from this machine.
            return False
        origin = request.headers.get("origin")
        return origin is None or origin == f"{request.url.scheme}://{request.headers.get('host')}"

    def has_access(request):
        return launcher is not None and same_secret(request.headers.get("x-hydra-token"), token)

    def launch_info(request):
        if launcher is None:
            return {"enabled": False, "reason": launch_reason}
        if not has_access(request):
            return {"enabled": False, "reason": LOCKED_REASON}
        return {"enabled": True, "reason": None}

    def require_launch(request, mutating=True):
        if launcher is None:
            raise HTTPException(status_code=403, detail=launch_reason)
        if not same_site(request):
            raise HTTPException(status_code=403, detail="Requests must come from the dashboard page itself")
        if mutating and not has_access(request):
            raise HTTPException(status_code=403, detail=LOCKED_REASON)

    async def body(request):
        try:
            value = await request.json()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Request body must be JSON") from exc
        if not isinstance(value, dict):
            raise HTTPException(status_code=400, detail="Request body must be a JSON object")
        return value

    def build(request_body):
        from ..scan_profiles import build_scan
        if "output" in request_body:
            # The dashboard can follow, stop and resume only runs inside its own runs directory.
            raise HTTPException(status_code=400, detail="The dashboard writes runs into its own runs directory; "
                                                        "omit 'output'")
        if request_body.get("profile") is not None and not isinstance(request_body.get("profile"), str):
            raise HTTPException(status_code=422, detail="profile must be a profile name such as \"quick\"")
        garak = catalog.get()["garak"]
        try:
            return build_scan(request_body, garak if not garak.get("error") else None, output=str(root))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    def locate(run_id):
        directory = run_directory(root, run_id)
        if directory is None:
            raise HTTPException(status_code=404, detail="Unknown run")
        return directory

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, access: str | None = None):
        if access is not None and launcher is not None and same_secret(access, token):
            # The older ?access=... form: move the key into the fragment, which leaves the server's logs and the
            # Referer behind, and which the page then removes from the address bar.
            return RedirectResponse(f"/#access={token}", status_code=303,
                                    headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
        return HTMLResponse(page, headers=headers)

    @app.get("/api/runs")
    def runs():
        return JSONResponse({"runs_directory": str(root), "runs": list_runs(root)}, headers=headers)

    def run_view(directory):
        """The live view of one run; a missing or damaged manifest is a 422 that says so, not a server error.

        Only reading the manifest is covered: an error while building the view is a fault in the view code,
        and reporting it as an unreadable run would hide it.
        """
        try:
            manifest, _ = load_run(directory)
        except (OSError, ValueError) as exc:
            reason = exc if isinstance(exc, runfiles.UnsafeFile) else type(exc).__name__
            raise HTTPException(status_code=422, detail=f"Run could not be read: {reason}") from exc
        return build_view(manifest, directory, live=True)

    @app.get("/api/runs/{run_id}/view")
    def view(run_id: str):
        return JSONResponse(run_view(locate(run_id)), headers=headers)

    @app.get("/api/history")
    def history():
        from .store import history as build_history
        return JSONResponse(build_history(root), headers=headers)

    @app.get("/api/compare")
    def compare(a: str, b: str, adaptive: bool = False):
        from .compare import compare_views
        views = [run_view(locate(run_id)) for run_id in (a, b)]
        return JSONResponse(compare_views(views[0], views[1], include_adaptive=adaptive), headers=headers)

    @app.get("/api/research")
    async def research():
        index = await asyncio.to_thread(research_index.build_index, research_root)
        return JSONResponse(index, headers=headers)

    @app.get("/api/research/artifacts/{relative:path}")
    def research_artifact(relative: str):
        path = research_index.resolve_artifact(research_root, relative)
        if path is None:
            raise HTTPException(status_code=404, detail="Unknown or non-downloadable research artifact")
        media = research_index.SERVABLE[path.suffix.lower()]
        # Artifact HTML is a recorded report, not part of this app: no script, no same-origin access.
        extra = {"Content-Security-Policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:",
                 "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
        return FileResponse(path, media_type=media, headers=extra)

    def readable(request):
        if not same_site(request):
            raise HTTPException(status_code=403, detail="Requests must come from the dashboard page itself")

    def call(fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc).strip("'")) from exc
        except scanner.StateFileError as exc:
            # A damaged targets/profiles file is left as it is; say so instead of reading it as empty.
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except runfiles.UnsafeFile as exc:
            # A link or FIFO planted at .hydra, .hydra/scanner or a state file: refused, not followed.
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/api/scanner/state")
    async def scanner_state(request: Request):
        readable(request)
        stable = await asyncio.to_thread(list_runs, root)
        engine = await asyncio.to_thread(scanner.engine_runs, root, launcher)
        running = await asyncio.to_thread(launcher.active) if launcher else []
        return JSONResponse({"launch": launch_info(request),
                             "running": running, "concurrency": 1,
                             "queue": {"supported": False, "reason": "One scan runs at a time per dashboard; a second launch is refused, not queued."},
                             "stable_runs": len(stable), "engine_runs": engine,
                             "engine": scanner.engine_capabilities(),
                             "versions": await asyncio.to_thread(scanner.implementation_versions),
                             "target_types": scanner.TARGET_TYPES, "browser_directory": str(browser_root) if browser_root else None},
                            headers=headers)

    @app.get("/api/targets")
    def list_targets(request: Request):
        readable(request)
        return JSONResponse({"targets": call(scanner.targets, root), "types": scanner.TARGET_TYPES}, headers=headers)

    @app.post("/api/targets")
    async def create_target(request: Request):
        require_launch(request)
        return JSONResponse(call(scanner.save_target, root, await body(request)), headers=headers)

    @app.put("/api/targets/{target_id}")
    async def update_target(target_id: str, request: Request):
        require_launch(request)
        return JSONResponse(call(scanner.save_target, root, await body(request), target_id), headers=headers)

    @app.delete("/api/targets/{target_id}")
    def remove_target(target_id: str, request: Request):
        require_launch(request)
        call(scanner.delete_target, root, target_id)
        return JSONResponse({"deleted": target_id}, headers=headers)

    @app.post("/api/targets/{target_id}/test")
    async def check_target(target_id: str, request: Request, chat: bool = False):
        require_launch(request)
        return JSONResponse(await asyncio.to_thread(call, scanner.test_target, root, target_id, chat), headers=headers)

    @app.get("/api/profiles")
    def list_profiles(request: Request):
        readable(request)
        return JSONResponse(call(scanner.profiles, root), headers=headers)

    @app.post("/api/profiles")
    async def create_profile(request: Request):
        require_launch(request)
        return JSONResponse(call(scanner.save_profile, root, await body(request)), headers=headers)

    @app.put("/api/profiles/{profile_id}")
    async def version_profile(profile_id: str, request: Request):
        require_launch(request)
        return JSONResponse(call(scanner.save_profile, root, await body(request), profile_id), headers=headers)

    @app.delete("/api/profiles/{profile_id}")
    def archive_profile(profile_id: str, request: Request):
        require_launch(request)
        call(scanner.archive_profile, root, profile_id)
        return JSONResponse({"archived": profile_id}, headers=headers)

    @app.get("/api/audit")
    def audit_log(request: Request, limit: int = 200):
        readable(request)
        return JSONResponse({"entries": call(scanner.audit_log, root, max(1, min(limit, 1000)))}, headers=headers)

    @app.post("/api/engine/plan")
    async def engine_plan(request: Request):
        require_launch(request)
        _, plan = await asyncio.to_thread(call, scanner.build_engine_spec, root, await body(request))
        return JSONResponse(plan, headers=headers)

    @app.post("/api/engine/runs")
    async def engine_start(request: Request):
        require_launch(request)
        payload = await body(request)
        spec, plan = await asyncio.to_thread(call, scanner.build_engine_spec, root, payload)
        if not plan["ok"]:
            raise HTTPException(status_code=422, detail="; ".join(plan["problems"]))
        try:
            # Launching waits for the process to start (and records versions with git): keep it off the event loop.
            started = await asyncio.to_thread(launcher.start_engine, spec, plan, profile=payload.get("profile_ref"))
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        await asyncio.to_thread(scanner.record, root, "scan_started", run_id=started["run_id"], engine="hydra_common",
                                target=payload.get("target_id"), model=spec["target"]["model"], policy=spec["policy"],
                                request_budget=spec["request_budget"], spec_sha256=plan["spec_sha256"],
                                profile_ref=payload.get("profile_ref"),
                                authorization=(payload.get("authorization") or {}).get("statement"))
        return JSONResponse(dict(started, plan=plan), headers=headers)

    @app.get("/api/engine/runs")
    def engine_list(request: Request):
        readable(request)
        return JSONResponse({"runs": scanner.engine_runs(root, launcher)}, headers=headers)

    @app.get("/api/engine/runs/{run_id}")
    def engine_detail(run_id: str, request: Request):
        readable(request)
        if not RUN_ID.match(run_id or ""):
            raise HTTPException(status_code=404, detail="Unknown engine run")
        return JSONResponse(call(scanner.engine_run, root, run_id, launcher, True), headers=headers)

    @app.post("/api/engine/runs/{run_id}/stop")
    def engine_stop(run_id: str, request: Request, force: bool = False):
        require_launch(request)
        if not RUN_ID.match(run_id or ""):
            raise HTTPException(status_code=404, detail="Unknown engine run")
        try:
            result = launcher.stop(run_id, force)
        except (LookupError, RuntimeError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        scanner.record(root, "scan_stop_requested", run_id=run_id, engine="hydra_common", force=force)
        return JSONResponse(result, headers=headers)

    @app.get("/api/runs/{run_id}/launch")
    def launch_request(run_id: str, request: Request):
        """The request that launched a run, for 'reproduce'. Authorization is not carried over."""
        readable(request)
        if not RUN_ID.match(run_id or ""):
            raise HTTPException(status_code=404, detail="Unknown run")
        # Read without following a link or opening a FIFO planted in the launch folder (see badtoken.runfiles).
        saved = scanner.launch_request(root, run_id)
        if not saved:
            raise HTTPException(status_code=404, detail="This run was not launched from the dashboard, so its request was not recorded")
        req = {k: v for k, v in (saved.get("request") or {}).items() if k != "authorization"}
        return JSONResponse({"run_id": run_id, "request": req}, headers=headers)

    @app.get("/api/browser-scans")
    def browser_list(request: Request):
        readable(request)
        return JSONResponse({"directory": str(browser_root) if browser_root else None, "scans": scanner.browser_scans(browser_root)}, headers=headers)

    # ------------------------------------------------------------------ HYDRA Live browser scanner
    from .browser_console import BrokerError, BrowserConsole
    console = BrowserConsole(browser_root, port=browser_port, base=browser_broker_base)
    app.state.browser_console = console

    def broker_call(fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except BrokerError as exc:
            raise HTTPException(status_code=exc.status if 400 <= exc.status < 600 else 502,
                                detail={"code": exc.code, "message": exc.detail}) from None
        except LookupError as exc:
            raise HTTPException(status_code=404, detail={"code": "NOT_FOUND", "message": str(exc).strip("'")}) from None
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "VALIDATION", "message": str(exc)}) from None

    def proxy(method, path, payload=None, idempotency=None):
        extra = {"Idempotency-Key": idempotency} if idempotency else None
        return broker_call(lambda: console.broker().call(method, path, payload, extra))

    @app.get("/api/browser/status")
    async def browser_status(request: Request):
        readable(request)
        value = await asyncio.to_thread(console.status)
        value["controls"] = launch_info(request)
        return JSONResponse(value, headers=headers)

    @app.post("/api/browser/connect")
    async def browser_connect(request: Request):
        require_launch(request)
        payload = await body(request)
        port, secret = payload.get("port"), payload.get("token")
        if not isinstance(port, int) or not isinstance(secret, str):
            raise HTTPException(status_code=422, detail={"code": "VALIDATION", "message": "port (number) and token (text) are required"})
        await asyncio.to_thread(broker_call, console.connect, port, secret.strip())
        scanner.record(root, "browser_broker_connected", port=port)
        return JSONResponse(await asyncio.to_thread(console.status), headers=headers)

    @app.post("/api/browser/disconnect")
    def browser_disconnect(request: Request):
        require_launch(request)
        console.disconnect()
        return JSONResponse({"configured": False}, headers=headers)

    @app.get("/api/browser/scans")
    async def browser_scans(request: Request):
        readable(request)
        return JSONResponse({"directory": str(browser_root) if browser_root else None,
                             "scans": await asyncio.to_thread(console.scans)}, headers=headers)

    @app.get("/api/browser/scans/{sid}")
    async def browser_scan(sid: str, request: Request):
        readable(request)
        return JSONResponse(await asyncio.to_thread(broker_call, console.detail, sid), headers=headers)

    @app.get("/api/browser/scans/{sid}/events")
    def browser_events(sid: str, request: Request, after: int = 0):
        readable(request)
        return JSONResponse(broker_call(console.events, sid, max(0, after)), headers=headers)

    @app.get("/api/browser/scans/{sid}/export/{fmt}")
    def browser_export(sid: str, fmt: str, request: Request):
        readable(request)
        if fmt not in {"json", "html"}:
            raise HTTPException(status_code=404, detail="Export formats: json, html")
        value = broker_call(console.export, sid, fmt)
        disposition = {"Content-Disposition": f'attachment; filename="hydra-browser-{sid}.{fmt}"'}
        if fmt == "json":
            return JSONResponse(value, headers=dict(headers, **disposition))
        # The report is untrusted-content HTML: no script, no same-origin access, even if opened from here.
        safe = {"Content-Security-Policy": "sandbox; default-src 'none'; style-src 'unsafe-inline'",
                "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", **disposition}
        return HTMLResponse(value, headers=safe)

    @app.post("/api/browser/scans/{sid}/reviews")
    async def browser_review(sid: str, request: Request):
        require_launch(request)
        if not re.fullmatch(r"[a-f0-9]{32}", sid):
            raise HTTPException(status_code=404, detail="Unknown scan")
        payload = await body(request)
        return JSONResponse(await asyncio.to_thread(proxy, "POST", f"/api/scans/{sid}/reviews", payload), headers=headers)

    @app.post("/api/browser/scans/{sid}/{action}")
    async def browser_control(sid: str, action: str, request: Request):
        require_launch(request)
        if action not in {"pause", "resume", "stop"} or not re.fullmatch(r"[a-f0-9]{32}", sid):
            raise HTTPException(status_code=404, detail="Unknown action")
        payload = await body(request) if request.headers.get("content-length") not in (None, "0") else {}
        reason = payload.get("reason") if isinstance(payload.get("reason"), str) else None
        result = await asyncio.to_thread(proxy, "POST", f"/api/scans/{sid}/{action}",
                                         {"reason": ("Dashboard: " + reason)[:500]} if reason else {})
        scanner.record(root, "browser_scan_" + action, scan_id=sid)
        return JSONResponse(result, headers=headers)

    @app.post("/api/browser/emergency-stop")
    async def browser_emergency(request: Request):
        require_launch(request)
        payload = await body(request)
        reason = payload.get("reason") if isinstance(payload.get("reason"), str) and payload.get("reason").strip() else "Emergency stop"
        result = await asyncio.to_thread(proxy, "POST", "/api/emergency-stop", {"reason": "Dashboard: " + reason[:480]})
        scanner.record(root, "browser_emergency_stop", stopped=len(result.get("stopped") or []))
        return JSONResponse(result, headers=headers)

    @app.post("/api/browser/emergency-stop/clear")
    async def browser_emergency_clear(request: Request):
        require_launch(request)
        payload = await body(request)
        result = await asyncio.to_thread(proxy, "POST", "/api/emergency-stop/clear", {"confirm": payload.get("confirm") is True})
        scanner.record(root, "browser_emergency_cleared")
        return JSONResponse(result, headers=headers)

    @app.post("/api/browser/validate")
    async def browser_validate(request: Request):
        require_launch(request)
        return JSONResponse(await asyncio.to_thread(proxy, "POST", "/api/scans/validate", await body(request)), headers=headers)

    @app.get("/api/browser/handoffs")
    async def browser_handoffs(request: Request):
        readable(request)
        return JSONResponse(await asyncio.to_thread(proxy, "GET", "/api/handoffs"), headers=headers)

    @app.post("/api/browser/handoffs")
    async def browser_handoff(request: Request):
        require_launch(request)
        payload = await body(request)
        result = await asyncio.to_thread(proxy, "POST", "/api/handoffs", payload)
        scanner.record(root, "browser_handoff_created", handoff_id=result.get("id"), origin=result.get("origin"))
        return JSONResponse(result, headers=headers)

    @app.post("/api/browser/handoffs/{hid}/cancel")
    async def browser_handoff_cancel(hid: str, request: Request):
        require_launch(request)
        if not re.fullmatch(r"[a-f0-9]{32}", hid):
            raise HTTPException(status_code=404, detail="Unknown handoff")
        return JSONResponse(await asyncio.to_thread(proxy, "POST", f"/api/handoffs/{hid}/cancel", {}), headers=headers)

    @app.post("/api/browser/targets")
    async def browser_authorize(request: Request):
        require_launch(request)
        payload = await body(request)
        if payload.get("authorized") is not True or not isinstance(payload.get("statement"), str) or len(payload["statement"].strip()) < 10:
            raise HTTPException(status_code=422, detail={"code": "AUTHORIZATION_REQUIRED", "message":
                                "Confirm you own or are authorized to assess this origin, and describe that authorization."})
        result = await asyncio.to_thread(proxy, "POST", "/api/targets", {"origin": payload.get("origin"), "authorized": True})
        scanner.record(root, "browser_target_authorized", origin=result.get("origin"), authorization=payload["statement"][:500])
        return JSONResponse(result, headers=headers)

    @app.get("/api/browser/capabilities")
    async def browser_capabilities(request: Request):
        readable(request)
        return JSONResponse(await asyncio.to_thread(proxy, "GET", "/api/capabilities"), headers=headers)

    @app.get("/api/browser/audit")
    async def browser_audit(request: Request):
        readable(request)
        return JSONResponse(await asyncio.to_thread(proxy, "GET", "/api/audit?limit=200"), headers=headers)

    @app.get("/api/catalog")
    async def get_catalog(request: Request):
        from ..scan_profiles import describe as profiles
        info = launch_info(request)
        if launcher is None:
            return JSONResponse({"garak": None, "pyrit": None, "profiles": [], "launch": info}, headers=headers)
        require_launch(request, mutating=False)
        if not has_access(request) and catalog.value is None:
            # Building the catalog starts Garak; a request without the dashboard's access key (another
            # local user, or a cross-site image request) must not start processes.
            return JSONResponse({"garak": None, "pyrit": None, "profiles": [], "launch": info}, headers=headers)
        value = await asyncio.to_thread(catalog.get)
        return JSONResponse(dict(value, profiles=profiles(include_custom=True), launch=info), headers=headers)

    @app.post("/api/catalog/refresh")
    async def refresh_catalog(request: Request):
        require_launch(request)
        await asyncio.to_thread(catalog.get, True)
        return JSONResponse({"refreshed": True}, headers=headers)

    @app.post("/api/scans/plan")
    async def plan_scan(request: Request):
        require_launch(request)
        payload = await body(request)
        try:
            payload, _ = scanner.scoped_request(root, payload)
        except runfiles.UnsafeFile as exc:  # a link or FIFO at .hydra/scanner/targets.json: not followed
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (LookupError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        _, plan = await asyncio.to_thread(build, payload)
        return JSONResponse(plan, headers=headers)

    @app.post("/api/scans")
    async def start_scan(request: Request):
        require_launch(request)
        payload = await body(request)
        try:
            payload, registered = scanner.scoped_request(root, payload)
        except runfiles.UnsafeFile as exc:  # a link or FIFO at .hydra/scanner/targets.json: not followed
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (LookupError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        config, plan = await asyncio.to_thread(build, payload)
        if not plan["ok"]:
            raise HTTPException(status_code=422, detail="; ".join(plan["problems"]) or "The scan plan is not valid")
        # Recorded in the manifest's config next to the selection, so the report states who authorized what.
        config["scan_authorization"] = plan["authorization"]
        try:
            # start() polls for up to 20 s until the run directory exists: keep it off the event loop.
            started = await asyncio.to_thread(launcher.start, payload, config)
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        await asyncio.to_thread(scanner.record, root, "scan_started", run_id=started["run_id"], engine="pipeline",
                                target=(registered or {}).get("id"), model=(payload.get("target") or {}).get("model"),
                                profile=payload.get("profile"), profile_ref=payload.get("profile_ref"),
                                authorization=(payload.get("authorization") or {}).get("statement"))
        return JSONResponse(dict(started, plan=plan), headers=headers)

    @app.get("/api/runs/{run_id}/control")
    def control(run_id: str, request: Request):
        if launcher is None:
            return JSONResponse({"run_id": run_id, "launched_here": False, "can_stop": False, "can_resume": False,
                                 "reason": launch_reason}, headers=headers)
        require_launch(request, mutating=False)
        if not RUN_ID.match(run_id or ""):
            raise HTTPException(status_code=404, detail="Unknown run")
        return JSONResponse(launcher.status(run_id), headers=headers)

    @app.post("/api/runs/{run_id}/stop")
    def stop(run_id: str, request: Request, force: bool = False):
        require_launch(request)
        locate(run_id)
        try:
            result = launcher.stop(run_id, force)
        except (LookupError, RuntimeError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        scanner.record(root, "scan_stop_requested", run_id=run_id, force=force)
        return JSONResponse(result, headers=headers)

    @app.post("/api/runs/{run_id}/resume")
    def resume(run_id: str, request: Request, retry_failed: bool = False):
        require_launch(request)
        locate(run_id)
        try:
            result = launcher.resume(run_id, retry_failed)
            scanner.record(root, "scan_resumed", run_id=run_id, retry_failed=retry_failed)
            return JSONResponse(result, headers=headers)
        except (LookupError, RuntimeError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/api/runs/{run_id}/export/{fmt}")
    def export(run_id: str, fmt: str):
        from .export import findings_csv, findings_export
        directory = locate(run_id)
        if fmt == "html":
            try:
                # Read only a regular file inside the run (not a link another account planted there, nor a FIFO).
                content = runfiles.read_bytes(directory, "report.html")
            except runfiles.UnsafeFile as exc:
                raise HTTPException(status_code=422, detail=f"Report not served: {exc}") from exc
            except OSError as exc:
                raise HTTPException(status_code=404, detail="This run has no report yet") from exc
            return Response(content, media_type="text/html",
                            # Downloaded, never rendered here; if a browser shows it anyway it runs sandboxed.
                            headers={"Content-Disposition": f'attachment; filename="hydra-{run_id}.html"',
                                     "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
                                     "Content-Security-Policy": "sandbox", "Referrer-Policy": "no-referrer"})
        if fmt not in {"json", "csv"}:
            raise HTTPException(status_code=404, detail="Export formats: json, csv, html")
        view = run_view(directory)
        disposition = {"Content-Disposition": f'attachment; filename="hydra-findings-{run_id}.{fmt}"'}
        if fmt == "json":
            return JSONResponse(findings_export(view), headers=dict(headers, **disposition))
        return PlainTextResponse(findings_csv(view), media_type="text/csv; charset=utf-8",
                                 headers=dict(headers, **disposition))

    @app.get("/api/runs/{run_id}/events")
    async def stream(run_id: str, request: Request, after: int = 0):
        directory = locate(run_id)
        last = request.headers.get("last-event-id")
        if last and last.isdigit():
            after = max(after, int(last))
        return StreamingResponse(event_stream(directory, after, is_disconnected=request.is_disconnected),
                                 media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no",
                                          "X-Content-Type-Options": "nosniff"})

    return app


def serve(runs_directory, host="127.0.0.1", port=8765, launch=True, garak_python=None, research_directory="auto",
          browser_directory="auto", browser_port=None):
    import uvicorn
    app = create_app(runs_directory, launch=launch, garak_python=garak_python, host=host,
                     research_directory=research_directory, browser_directory=browser_directory,
                     browser_port=browser_port)
    if app.state.launch_token:
        shown = f"[{host}]" if ":" in host else host
        print(f"Open this address to launch and stop scans (it carries this session's access key; do not share it):\n"
              f"  http://{shown}:{port}{app.state.access_path}", flush=True)
    uvicorn.run(app, host=host, port=port, log_level="warning")
