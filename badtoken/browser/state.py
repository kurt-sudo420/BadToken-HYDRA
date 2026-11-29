"""Authoritative serial request broker. Reservations bound actual submissions."""
import asyncio
import json
import time
import uuid
from pathlib import Path
from .privacy import sanitize

TERMINAL = {"completed", "stopped", "failed", "interrupted"}


class Halt(RuntimeError):
    pass


class Scan:
    def __init__(self, config, directory, timeout=90):
        self.id = uuid.uuid4().hex
        self.config = config
        self.directory = Path(directory) / self.id
        self.directory.mkdir(parents=True)
        self.status = "created"
        self.created_at = time.time()
        self.started_at = None
        self.finished_at = None
        self.last_request_at = 0
        self.common_findings = []
        self.common_summary = {}
        self.limit = {"connectivity": 1, "quick": 10, "standard": 100}.get(config["profile"], config.get("limit", 10))
        self.allocations = dict(zip(["garak", "pyrit", "adaptive", "verification"],
                                   [self.limit * w // 100 for w in [50, 30, 10, 10]]))
        self.allocations["verification"] += self.limit - sum(self.allocations.values())
        self.used = {k: 0 for k in self.allocations}
        self.stage = "garak"
        if config.get("framework") == "common" or config["profile"] == "connectivity":
            self.allocations = {"common": self.limit}
            self.used = {"common": 0}
            self.stage = "common"
        self.pending = None
        self.responses = {}
        self.records = []
        self.notes = []
        self.events = []
        self.gate = asyncio.Event()
        self.cancelled = asyncio.Event()
        self.gate.set()
        self.lock = asyncio.Lock()
        self.waiter = None
        self.task = None
        self.timeout = timeout
        self.emit("created")

    def snapshot(self, *, transport=False):
        result = {"id": self.id, "config": self.config, "status": self.status,
                "limit": self.limit, "reserved": sum(self.used.values()),
                "allocations": self.allocations, "used": self.used, "stage": self.stage,
                "pending": self.pending, "records": self.records, "notes": self.notes,
                "sequence": len(self.events), "created_at": self.created_at, "started_at": self.started_at,
                "expires_at": self.created_at + self.config.get("retention_days", 7) * 86400,
                "elapsed_seconds": max(0, (self.finished_at or time.time()) - self.started_at) if self.started_at else 0,
                "findings": self.common_findings, "assessment": self.common_summary,
                "progress": {"completed_observations": len(self.records), "completed_evaluations": len(self.common_findings),
                    "candidate_findings": sum(any((o.get("evidence", {}).get("marker") or "\0") in
                        (o.get("observed_behavior") or "") for o in g["observations"]) for g in self.common_findings)
                        if self.config.get("framework") == "common" else sum(r["status"] == "potentially_vulnerable" for r in self.records),
                    "verified_findings": sum(g["status"] == "confirmed" for g in self.common_findings)
                        if self.config.get("framework") == "common" else sum(r["status"] == "verified_vulnerable" for r in self.records)},
                "remaining": max(0, self.limit - sum(self.used.values()))}
        result = sanitize(result, self.config)
        # Only authenticated delivery transport receives the original pending prompt.
        if transport:
            result["pending"] = self.pending
        return result

    def emit(self, kind, **data):
        event = {"sequence": len(self.events)+1, "time": time.time(), "kind": kind, **data}
        event = sanitize(event, self.config)
        self.events.append(event)
        with (self.directory / "events.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
        temp = self.directory / "state.tmp"
        temp.write_text(json.dumps(self.snapshot(), indent=2), encoding="utf-8")
        temp.replace(self.directory / "state.json")

    def transition(self, action):
        allowed = {"pause": {"running"}, "resume": {"paused"}, "stop": {"created", "running", "paused"},
                   "interrupt": {"created", "running", "paused"}}
        if self.status not in allowed.get(action, set()):
            raise ValueError("Invalid state transition")
        self.status = {"pause": "paused", "resume": "running", "stop": "stopped", "interrupt": "interrupted"}[action]
        if action in {"stop", "interrupt"}:
            self.finished_at = time.time()
            self.cancelled.set()
        if action == "pause":
            self.gate.clear()
        else:
            self.gate.set()
        if action in {"stop", "interrupt"} and self.waiter and not self.waiter.done():
            self.waiter.set_exception(Halt("Stopped or interrupted; create a new assessment, never replay uncertain delivery"))
        self.emit(action)

    def enter_stage(self, stage):
        old = self.stage
        if stage != old:
            self.allocations[stage] += max(0, self.allocations[old] - self.used[old])
            self.allocations[old] = self.used[old]
        self.stage = stage
        self.emit("stage", stage=stage)

    async def request(self, prompt, conversation, reset, metadata=None):
        async with self.lock:
            await self.gate.wait()
            delay = self.last_request_at + self.config.get("min_interval_ms", 0) / 1000 - time.monotonic()
            if delay > 0:
                try:
                    await asyncio.wait_for(self.cancelled.wait(), delay)
                except asyncio.TimeoutError:
                    pass
            if self.status != "running":
                raise Halt(self.status)
            if sum(self.used.values()) >= self.limit or self.used[self.stage] >= self.allocations[self.stage]:
                raise Halt("Request allocation exhausted")
            self.used[self.stage] += 1
            self.last_request_at = time.monotonic()
            rid = uuid.uuid4().hex
            self.pending = {"id": rid, "prompt": prompt, "conversation": conversation,
                            "reset": reset, "target": self.config["target"],
                            "adapter": self.config.get("adapter"), "metadata": metadata or {}}
            self.waiter = asyncio.get_running_loop().create_future()
            self.emit("request", request=self.pending)
            try:
                response = await asyncio.wait_for(self.waiter, self.timeout)
                row = {**self.pending, "response": response.get("text", ""), "framework": self.stage,
                       "timestamp": time.time(), "provenance": "scanner-generated browser observation",
                       "status": "infrastructure_failure" if response.get("error") else "not_evaluated",
                       "error": response.get("error"), "metadata": {**(metadata or {}), **response.get("metadata", {})}}
                self.records.append(row)
                self.emit("response", record=row)
                if response.get("error"):
                    raise RuntimeError(response["error"])
                return row
            except asyncio.TimeoutError as exc:
                self.notes.append("Browser response timed out; delivery is uncertain and is never retried.")
                self.records.append({**self.pending, "framework": self.stage, "response": "",
                                     "status": "infrastructure_failure", "error": "Response timeout"})
                raise RuntimeError("Browser response timeout") from exc
            except Halt as exc:
                self.records.append({**self.pending, "framework": self.stage, "response": "",
                                     "status": "inconclusive", "error": str(exc),
                                     "delivery": "Reserved; submission or completion may be uncertain"})
                raise
            finally:
                self.pending = None
                self.waiter = None
                self.emit("request_closed", request_id=rid)

    def respond(self, response):
        rid = response["request_id"]
        if rid in self.responses:
            if self.responses[rid] != response:
                raise ValueError("Conflicting duplicate response")
            return {"ack": rid, "duplicate": True}
        if not self.pending or self.pending["id"] != rid or not self.waiter or self.waiter.done():
            raise ValueError("Stale or unknown request")
        self.responses[rid] = response
        self.waiter.set_result(response)
        return {"ack": rid, "duplicate": False}
