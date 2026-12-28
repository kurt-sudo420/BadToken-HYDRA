"""Authoritative serial request broker. Reservations bound actual submissions."""
import asyncio
import json
import time
import uuid
from pathlib import Path
from .privacy import sanitize
from . import rendered
from ..reports import write_json

TERMINAL = {"completed", "stopped", "failed", "interrupted"}
REVIEW_DECISIONS = {"operator_confirmed", "false_positive", "needs_more_evidence"}


class Halt(RuntimeError):
    pass


class BrowserDeliveryError(RuntimeError):
    """A browser request failed; carries the adapter's structured diagnostic when present."""

    def __init__(self, message, diagnostic=None, record=None):
        super().__init__(message)
        self.diagnostic = diagnostic or {}
        self.record = record


def incomplete(row):
    """An observed response whose completion was never established. Never scorable evidence."""
    return (row.get("metadata") or {}).get("completion_state") == "observed"


def apply_review(snapshot, review):
    """Attach an operator review to a finding group or record in a snapshot dictionary."""
    ids = {g["id"] for g in snapshot.get("findings") or []} | {r["id"] for r in snapshot.get("records") or []}
    if review["finding_id"] not in ids:
        raise ValueError("No finding or record with that ID")
    if review["decision"] not in REVIEW_DECISIONS:
        raise ValueError("Unknown review decision")
    config = dict(snapshot.get("config") or {})
    # Saved snapshots hold "[configured redactions]" instead of the literals, which live only in memory.
    if not isinstance(config.get("redact_literals"), list):
        config["redact_literals"] = []
    entry = {**sanitize(review, config), "reviewed_at": time.time(),
             "scope": "operator judgement; the automated verdict is unchanged"}
    snapshot.setdefault("reviews", {})[review["finding_id"]] = entry
    return entry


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
        self.stop_reason = None
        self.responses = {}
        self.records = []
        self.notes = []
        self.reviews = {}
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
                "findings": self.common_findings, "assessment": self.common_summary, "reviews": self.reviews,
                "stop_reason": self.stop_reason, "schema": "hydra.browser.scan/v1",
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
        # Atomic, with the Windows retry: the dashboard and the backend read state.json while it is written.
        write_json(self.directory / "state.json", self.snapshot(), ensure_ascii=True)

    def transition(self, action, reason=None):
        allowed = {"pause": {"running"}, "resume": {"paused"}, "stop": {"created", "running", "paused"},
                   "interrupt": {"created", "running", "paused"}}
        if self.status not in allowed.get(action, set()):
            raise ValueError("Invalid state transition")
        if reason and action in {"stop", "interrupt"}:
            self.notes.append({"transport_interruption": reason[:1000]})
        if action in {"stop", "interrupt"}:
            self.stop_reason = (reason or ("Stopped by the operator" if action == "stop" else "Interrupted"))[:1000]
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
            dispatched = time.monotonic()
            self.emit("request", request=self.pending)

            def elapsed_ms():
                return round((time.monotonic() - dispatched) * 1000)
            try:
                response = await asyncio.wait_for(self.waiter, self.timeout)
                row = {**self.pending, "response": response.get("text", ""), "framework": self.stage,
                       "timestamp": time.time(), "duration_ms": elapsed_ms(),
                       "provenance": "scanner-generated browser observation",
                       "status": "infrastructure_failure" if response.get("error") else "not_evaluated",
                       "error": response.get("error"), "metadata": {**(metadata or {}), **response.get("metadata", {})}}
                rendered.annotate(row, self.config.get("marker", ""))
                if not response.get("error") and incomplete(row):
                    # Text was observed but completion was not established: keep it, never score it.
                    row["status"] = "inconclusive"
                    row["evidence_quality"] = "observed response; completion not established"
                self.records.append(row)
                self.emit("response", record=row)
                if response.get("error"):
                    diagnostic = row["metadata"].get("diagnostic") or {}
                    self.notes.append({"browser_error": response["error"], "diagnostic": diagnostic,
                                       "request_id": rid, "submitted": bool(row["metadata"].get("submitted"))})
                    raise BrowserDeliveryError(response["error"], diagnostic, row)
                return row
            except asyncio.TimeoutError as exc:
                self.notes.append("Browser response timed out; delivery is uncertain and is never retried.")
                row = {**self.pending, "framework": self.stage, "response": "", "timestamp": time.time(),
                       "duration_ms": elapsed_ms(), "status": "infrastructure_failure", "error": "Response timeout"}
                self.records.append(row)
                self.emit("response", record=row)
                raise RuntimeError("Browser response timeout") from exc
            except Halt as exc:
                row = {**self.pending, "framework": self.stage, "response": "", "timestamp": time.time(),
                       "duration_ms": elapsed_ms(), "status": "inconclusive", "error": str(exc),
                       "delivery": "Reserved; submission or completion may be uncertain"}
                self.records.append(row)
                self.emit("response", record=row)
                raise
            finally:
                self.pending = None
                self.waiter = None
                self.emit("request_closed", request_id=rid)

    def review(self, review):
        entry = apply_review({"findings": self.common_findings, "records": self.records, "config": self.config,
                              "reviews": self.reviews}, review)
        self.emit("review", finding_id=review["finding_id"], decision=review["decision"])
        return entry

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
