"""Local dashboard API (FastAPI). Install with: pip install "badtoken[dashboard]".

Serves the prebuilt dashboard, run views and a Server-Sent Events stream that
tails a run's events.jsonl. Binds to 127.0.0.1 by default: evidence contains
adversarial text and synthetic secrets, and HPC compute nodes should be reached
through an SSH tunnel rather than an open port.
"""
import asyncio
import json
import re
from pathlib import Path

from . import events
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
    if candidate.parent != root or not (candidate / "manifest.json").is_file():
        return None
    return candidate


def list_runs(root, limit=200):
    from ..reports import run_history
    entries = run_history(root, limit=limit)
    return [{k: e.get(k) for k in ("run_id", "status", "started_at", "finished_at", "model", "frameworks", "stages",
                                   "verdicts", "index_error")} for e in entries]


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
        if finished or (not batch and _manifest_done(directory)):
            yield "event: end\ndata: {}\n\n"
            return
        if is_disconnected is not None and await is_disconnected():
            return
        await asyncio.sleep(poll)
        idle += poll
        if idle >= heartbeat:
            idle = 0.0
            yield ": keep-alive\n\n"


def _manifest_done(directory):
    try:
        status = json.loads((Path(directory) / "manifest.json").read_text(encoding="utf-8")).get("status")
    except (OSError, ValueError):
        return False
    return status != "running"


def create_app(runs_directory):
    from fastapi import FastAPI, HTTPException, Request
    from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

    root = Path(runs_directory).resolve()
    app = FastAPI(title="BadToken HYDRA", docs_url=None, redoc_url=None, openapi_url=None)
    page, csp = render_html(None, connect="'self'")
    headers = {"Content-Security-Policy": csp + "; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff",
               "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}

    def locate(run_id):
        directory = run_directory(root, run_id)
        if directory is None:
            raise HTTPException(status_code=404, detail="Unknown run")
        return directory

    @app.get("/", response_class=HTMLResponse)
    def index():
        return HTMLResponse(page, headers=headers)

    @app.get("/api/runs")
    def runs():
        return JSONResponse({"runs_directory": str(root), "runs": list_runs(root)}, headers=headers)

    @app.get("/api/runs/{run_id}/view")
    def view(run_id: str):
        directory = locate(run_id)
        try:
            manifest, _ = load_run(directory)
            return JSONResponse(build_view(manifest, directory), headers=headers)
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=f"Run could not be read: {type(exc).__name__}") from exc

    @app.get("/api/history")
    def history():
        from .store import history as build_history
        return JSONResponse(build_history(root), headers=headers)

    @app.get("/api/compare")
    def compare(a: str, b: str, adaptive: bool = False):
        from .compare import compare_views
        views = []
        for run_id in (a, b):
            manifest, directory = load_run(locate(run_id))
            views.append(build_view(manifest, directory))
        return JSONResponse(compare_views(views[0], views[1], include_adaptive=adaptive), headers=headers)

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


def serve(runs_directory, host="127.0.0.1", port=8765):
    import uvicorn
    uvicorn.run(create_app(runs_directory), host=host, port=port, log_level="warning")
