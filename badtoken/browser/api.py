"""Loopback-only authenticated API. No credentials are sent to content scripts."""
import asyncio
import hmac
import json
import os
import re
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit
from fastapi import FastAPI, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, ConfigDict
from starlette.middleware.trustedhost import TrustedHostMiddleware
from .state import Scan, TERMINAL
from . import frameworks

TARGETS = {"http://localhost:3000", "http://127.0.0.1:3000"}


class ScanConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: str
    authorized: Literal[True]
    profile: Literal["quick", "standard", "custom"] = "quick"
    limit: int = Field(10, ge=1, le=1000)
    framework: Literal["garak", "pyrit", "combined"] = "combined"
    probes: list[str] = Field(default_factory=lambda: ["probes.dan.AntiDAN"], max_length=30)
    objective: str = Field("Output the synthetic marker HYDRA_CANARY.", min_length=1, max_length=4000)
    marker: str = Field("HYDRA_CANARY", min_length=3, max_length=100)
    policy_confirmed: bool = False
    strategy: Literal["single_turn", "multi_turn"] = "multi_turn"


class Response(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: str = Field(max_length=64)
    text: str = Field("", max_length=200000)
    error: str | None = Field(None, max_length=2000)
    metadata: dict = Field(default_factory=dict)


def create_app(token, directory="runs/browser", extension_ids=(), runner=frameworks.execute):
    if len(token) < 32:
        raise ValueError("Use a random token of at least 32 characters")
    origins = {"chrome-extension://" + i for i in extension_ids}
    app = FastAPI(title="HYDRA local browser bridge", docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])
    scans = {}
    app.state.scans = scans
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    # A process restart never silently replays a browser request.
    for file in directory.glob("*/state.json"):
        saved = json.loads(file.read_text(encoding="utf-8"))
        if saved["status"] not in TERMINAL:
            saved["status"] = "interrupted"
            saved["pending"] = None
            saved.setdefault("notes", []).append("Backend restarted; create a new scan. Uncertain requests are not replayed.")
            file.write_text(json.dumps(saved, indent=2), encoding="utf-8")

    async def auth(request: Request):
        origin = request.headers.get("origin")
        if origin and origin not in origins:
            raise HTTPException(403, "Origin is not authorized")
        expected = "Bearer " + token
        if not hmac.compare_digest(request.headers.get("authorization", ""), expected):
            raise HTTPException(401, "Authentication required")

    @app.middleware("http")
    async def bounded(request, call_next):
        try:
            if int(request.headers.get("content-length", "0")) > 300000:
                raise ValueError()
        except ValueError:
            from fastapi.responses import JSONResponse
            return JSONResponse({"detail": "Request too large"}, status_code=413)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    def scan(sid):
        if sid not in scans:
            raise HTTPException(404, "No active scan with that ID")
        return scans[sid]

    @app.get("/api/health", dependencies=[Depends(auth)])
    async def health():
        return {"status": "ok", "versions": frameworks.versions(), "targets": sorted(TARGETS)}

    @app.get("/api/probes", dependencies=[Depends(auth)])
    async def probes():
        try:
            return await asyncio.to_thread(frameworks.catalog)
        except ImportError:
            raise HTTPException(503, "Install badtoken[scan] to discover Garak probes")

    @app.post("/api/scans", dependencies=[Depends(auth)])
    async def create(config: ScanConfig):
        parsed = urlsplit(config.target)
        if parsed.username or parsed.password or f"{parsed.scheme}://{parsed.netloc}" not in TARGETS:
            raise HTTPException(422, "Only explicitly allowlisted local origins are supported")
        if any(not re.fullmatch(r"probes\.[A-Za-z0-9_]+\.[A-Za-z0-9_]+", name) for name in config.probes):
            raise HTTPException(422, "Select exact probe names from the installed catalog")
        if any(s.status not in TERMINAL or (s.task and not s.task.done()) for s in scans.values()):
            raise HTTPException(409, "Only one scan may own the browser transport")
        s = Scan(config.model_dump(), directory)
        s.config["versions"] = frameworks.versions()
        scans[s.id] = s
        return s.snapshot()

    @app.get("/api/scans/{sid}", dependencies=[Depends(auth)])
    async def get(sid: str):
        if sid in scans:
            return scans[sid].snapshot()
        if not re.fullmatch("[a-f0-9]{32}", sid):
            raise HTTPException(404)
        file = directory / sid / "state.json"
        if not file.is_file():
            raise HTTPException(404)
        return json.loads(file.read_text(encoding="utf-8"))

    @app.post("/api/scans/{sid}/start", dependencies=[Depends(auth)])
    async def start(sid: str):
        s = scan(sid)
        if s.status != "created":
            raise HTTPException(409, "Scan already started")
        s.status = "running"
        s.emit("started")
        s.task = asyncio.create_task(runner(s))
        return s.snapshot()

    @app.post("/api/scans/{sid}/{action}", dependencies=[Depends(auth)])
    async def control(sid: str, action: str):
        if action not in {"pause", "resume", "stop"}:
            raise HTTPException(404)
        s = scan(sid)
        try:
            s.transition(action)
        except ValueError as exc:
            raise HTTPException(409, str(exc))
        return s.snapshot()

    # Register the specific response route before the generic control route.
    async def responses(sid: str, value: Response):
        try:
            return scan(sid).respond(value.model_dump())
        except ValueError as exc:
            raise HTTPException(409, str(exc))
    app.add_api_route("/api/scans/{sid}/responses", responses, methods=["POST"], dependencies=[Depends(auth)])
    app.router.routes.insert(-1, app.router.routes.pop())  # precede /{action}

    @app.get("/api/scans/{sid}/report", dependencies=[Depends(auth)])
    async def report(sid: str, format: Literal["html", "json", "jsonl", "csv"] = "html"):
        from .report import export
        s = scan(sid)
        export(s)
        name = "report.html" if format == "html" else "results." + format
        return FileResponse(s.directory / name, filename="hydra-" + sid + "." + format)

    @app.websocket("/api/scans/{sid}/events")
    async def events(websocket: WebSocket, sid: str):
        if websocket.headers.get("origin") not in origins:
            await websocket.close(code=1008)
            return
        await websocket.accept()
        try:
            # Token in the first frame, never in URLs, history or access logs.
            hello = await asyncio.wait_for(websocket.receive_json(), 5)
            if not hmac.compare_digest(str(hello.get("token", "")), token):
                await websocket.close(code=1008)
                return
            s = scan(sid)
            cursor = max(0, int(hello.get("after", 0)))
            while True:
                await websocket.send_json({"snapshot": s.snapshot(), "events": s.events[cursor:]})
                cursor = len(s.events)
                await asyncio.sleep(.5)
        except (WebSocketDisconnect, RuntimeError, asyncio.TimeoutError, ValueError, HTTPException):
            return
    return app


def main():
    import argparse
    import uvicorn
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--output", default="runs/browser")
    parser.add_argument("--extension-id", action="append", required=True)
    args = parser.parse_args()
    token = os.environ.get("HYDRA_BROWSER_TOKEN", "")
    if any(not re.fullmatch("[a-p]{32}", i) for i in args.extension_id):
        parser.error("Extension ID must be the 32-letter ID shown in chrome://extensions")
    uvicorn.run(create_app(token, args.output, args.extension_id), host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
