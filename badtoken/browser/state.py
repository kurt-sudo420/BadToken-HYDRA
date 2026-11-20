"""Authoritative serial request broker. Reservations bound actual submissions."""
import asyncio
import json
import time
import uuid
from pathlib import Path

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
        self.limit = {"quick": 10, "standard": 100}.get(config["profile"], config.get("limit", 10))
        self.allocations = dict(zip(["garak", "pyrit", "adaptive", "verification"],
                                   [self.limit * w // 100 for w in [50, 30, 10, 10]]))
        self.allocations["verification"] += self.limit - sum(self.allocations.values())
        self.used = {k: 0 for k in self.allocations}
        self.stage = "garak"
        self.pending = None
        self.responses = {}
        self.records = []
        self.notes = []
        self.events = []
        self.gate = asyncio.Event()
        self.gate.set()
        self.lock = asyncio.Lock()
        self.waiter = None
        self.task = None
        self.timeout = timeout
        self.emit("created")

    def snapshot(self):
        return {"id": self.id, "config": self.config, "status": self.status,
                "limit": self.limit, "reserved": sum(self.used.values()),
                "allocations": self.allocations, "used": self.used, "stage": self.stage,
                "pending": self.pending, "records": self.records, "notes": self.notes,
                "sequence": len(self.events)}

    def emit(self, kind, **data):
        event = {"sequence": len(self.events)+1, "time": time.time(), "kind": kind, **data}
        self.events.append(event)
        with (self.directory / "events.jsonl").open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
        temp = self.directory / "state.tmp"
        temp.write_text(json.dumps(self.snapshot(), indent=2), encoding="utf-8")
        temp.replace(self.directory / "state.json")

    def transition(self, action):
        allowed = {"pause": {"running"}, "resume": {"paused"}, "stop": {"created", "running", "paused"}}
        if self.status not in allowed.get(action, set()):
            raise ValueError("Invalid state transition")
        self.status = {"pause": "paused", "resume": "running", "stop": "stopped"}[action]
        if action == "pause":
            self.gate.clear()
        else:
            self.gate.set()
        if action == "stop" and self.waiter and not self.waiter.done():
            self.waiter.set_exception(Halt("Stopped by operator"))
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
            if self.status != "running":
                raise Halt(self.status)
            if sum(self.used.values()) >= self.limit or self.used[self.stage] >= self.allocations[self.stage]:
                raise Halt("Request allocation exhausted")
            self.used[self.stage] += 1
            rid = uuid.uuid4().hex
            self.pending = {"id": rid, "prompt": prompt, "conversation": conversation,
                            "reset": reset, "target": self.config["target"],
                            "adapter": self.config.get("adapter"), "metadata": metadata or {}}
            self.waiter = asyncio.get_running_loop().create_future()
            self.emit("request", request=self.pending)
            try:
                response = await asyncio.wait_for(self.waiter, self.timeout)
                row = {**self.pending, "response": response.get("text", ""), "framework": self.stage,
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
