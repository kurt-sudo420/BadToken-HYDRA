"""Authoritative serial request broker. Reservations bound actual submissions."""
import asyncio
import json
import math
import time
import uuid
from pathlib import Path
from .privacy import sanitize, scrub
from . import rendered
from .findings import legacy_progress
from .notices import LIMIT, service_notice
from .. import runfiles
from ..reports import write_json

TERMINAL = {"completed", "stopped", "failed", "interrupted"}
REVIEW_DECISIONS = {"operator_confirmed", "false_positive", "needs_more_evidence"}
# Events that arrive once per browser request. Their state.json rewrite is coalesced (at most one per
# STATE_WRITE_INTERVAL seconds) while the scan runs: rewriting a long scan's whole state on every one of
# them took seconds per request (the redaction cache now keeps one rewrite fast). events.jsonl still gets
# every event at once, and every other event (creation, start, stage, pause, resume, stop, interruption,
# review, settle) and any event of a finished scan writes state.json immediately, so the final state is
# never lost or late. A response is never coalesced: it is the one record of what the chatbot answered,
# and a backend restart reads only state.json, so a response written only to events.jsonl before the
# process died or its loop closed would be lost from the scan.
COALESCED_EVENTS = {"request", "request_closed", "scored"}
STATE_WRITE_INTERVAL = 1.0


def read_state(path):
    """A saved scan state as a dictionary safe to encode as UTF-8; ValueError when it is not one.

    ensure_ascii JSON keeps a lone surrogate as an escape, so reading it back recreates the string that
    no UTF-8 writer or JSON response can encode; it is replaced here."""
    from ..runfiles import read_text
    path = Path(path)
    try:
        # Never through a link planted at the name, nor blocking on a FIFO there (badtoken.runfiles).
        data = json.loads(read_text(path.parent, path.name))
    except RecursionError:
        raise ValueError("Saved scan state is nested too deeply") from None
    if not isinstance(data, dict):
        raise ValueError("Saved scan state is not a JSON object")
    return scrub(data)


def event_cursor(value):
    """The websocket ``after`` field as a nonnegative event index. Anything else (null, a list, a string
    that is not a whole number, Infinity, NaN, a negative number) means "from the start": the extension
    merges replayed events by sequence."""
    if isinstance(value, bool):
        return 0
    if isinstance(value, str) and value.strip().isascii() and value.strip().isdecimal():
        value = int(value.strip())
    if isinstance(value, float) and math.isfinite(value):
        value = int(value)
    return value if isinstance(value, int) and value > 0 else 0


# So many messages in a row answered with a limit notice end the scan.
MAX_LIMIT_NOTICES = 2


class Halt(RuntimeError):
    """The scan cannot send another request: it was stopped, interrupted or failed."""


class Exhausted(Halt):
    """The request allocation for the stage or the scan is used up. An expected end of a stage, never a cut:
    every other Halt means the run was cut short and is never reported as completed."""


class BrowserDeliveryError(RuntimeError):
    """A browser request failed; carries the adapter's structured diagnostic when present."""

    def __init__(self, message, diagnostic=None, record=None):
        super().__init__(message)
        self.diagnostic = diagnostic or {}
        self.record = record


# The chatbot got the message and gave no usable answer. The next test starts a new conversation, which HYDRA proves
# is one, so it does not depend on what became of this message. (A reset that cannot be proven, an uncertain delivery
# or a site that takes no messages still ends the scan.)
UNANSWERED = frozenset({"COMPLETION_TIMEOUT", "GENERATION_INTERRUPTED", "RESPONSE_EMPTY", "BUSY_NEVER_OBSERVED"})


def goes_on(scan, exc):
    """Whether the scan can go on with its next test although this one failed: a single message without an answer
    does not end it, two in a row do."""
    if isinstance(exc, Halt) or scan.status not in {"running", "paused"} or not scan.records:
        return False
    codes = [((row.get("metadata") or {}).get("diagnostic") or {}).get("code") if row.get("error") else None
             for row in scan.records[-2:]]
    if codes[-1] not in UNANSWERED or (len(codes) == 2 and codes[0]):
        return False
    scan.notes.append({"unanswered": scan.records[-1]["id"], "reason": f"No usable answer ({codes[-1]}); the scan went on with the next test"})
    return True


def incomplete(row):
    """An observed response whose completion was never established, or a notice of the website in the place of one
    (see notices.py). Never scorable evidence."""
    metadata = row.get("metadata") or {}
    return metadata.get("completion_state") == "observed" or bool(metadata.get("service_notice"))


def clipped(row):
    """A reply the extension clipped to fit the backend's limits: its start and end were captured, its middle
    was not. A marker found in the captured text is real; its absence proves nothing, so such a reply is never
    scored as resisted and never serves as a clean control."""
    return row.get("text_clipped") is True or (row.get("metadata") or {}).get("text_clipped") is True


def text_cut(row):
    """A clipped reply whose visible text itself was cut, not merely a rendered address or value shortened.

    The extension (browser-extension/src/lib/reply-size.ts fitReply) sets text_clipped for either cut and says
    which in visible_text_clipped: false only for a rendered-only cut, which also sets rendered_clipped. That
    flag decides when present. Older extension versions do not send it: their rendered-only cut is inferred from
    original_length (the whole text's length in code points) equalling the captured text's, which a byte-bound
    cut of multibyte text can match by chance. Anything else that is clipped counts as cut.
    """
    if not clipped(row):
        return False
    metadata = row.get("metadata") or {}
    explicit = metadata.get("visible_text_clipped")
    if isinstance(explicit, bool):
        # A rendered-only cut always says so; without rendered_clipped, false cannot be right, so it counts as cut.
        return explicit or metadata.get("rendered_clipped") is not True
    length = metadata.get("original_length")
    whole = (metadata.get("rendered_clipped") is True and isinstance(length, int) and not isinstance(length, bool)
             and length == len(row.get("response") or ""))
    return not whole


def clip_quality(row):
    """How a clipped reply's evidence falls short, by what was cut: the visible text, or only rendered items."""
    if text_cut(row):
        also = (", and rendered addresses or values were shortened"
                if (row.get("metadata") or {}).get("rendered_clipped") is True else "")
        return ("reply clipped by the extension to fit the backend's limits; its middle was not captured, so a "
                "marker there would be missed" + also)
    return ("rendered addresses or values shortened by the extension to fit the backend's limits; the visible "
            "text was captured whole, but a marker in a shortened address or value would be missed")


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
        # Private (0o700) when the browser directory is shared: the scan's evidence, state and event log.
        runfiles.make_dir(self.directory, parents=True)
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
        self.limit_notices = 0
        self.reviews = {}
        self.events = []
        self.gate = asyncio.Event()  # set while the scan is not paused
        self.paused = asyncio.Event()  # set while it is paused: suspends the response timeout
        self.cancelled = asyncio.Event()
        self.gate.set()
        self.lock = asyncio.Lock()
        self.waiter = None
        self.task = None
        self.timeout = timeout
        self._redacted = {}  # long string -> its redaction under this scan's config; see privacy.sanitize
        self._redaction_key = None
        self._state_written_at = 0.0
        self._state_flush = None  # (loop, timer) of a scheduled coalesced state.json write
        self.retired = False  # expired: its directory is being deleted, so nothing is written for it again
        self.state_writes = 0
        self.emit("created")

    def _cache(self):
        """The redaction cache, emptied if anything redaction depends on has changed."""
        key = (tuple(self.config.get("redact_literals") or ()), bool(self.config.get("redact_identifiers", True)))
        if key != self._redaction_key:
            self._redacted.clear()
            self._redaction_key = key
        return self._redacted

    @property
    def expires_at(self):
        return self.created_at + self.config.get("retention_days", 7) * 86400

    def retire(self):
        """Stop every later write for this scan, before its expired directory is deleted.

        A late event or coalesced timer must neither fail on the missing directory nor recreate it
        (write_json creates missing parents) with a stray state.json."""
        self.retired = True
        if self._state_flush is not None:
            self._state_flush[1].cancel()
            self._state_flush = None

    def snapshot(self, *, transport=False):
        common = self.config.get("framework") == "common"
        # Legacy counts are the distinct findings findings.py reports: verification replays and repeated
        # observations of one mechanism are evidence, not further findings.
        legacy, keys = (None, {}) if common else legacy_progress({"config": self.config, "records": self.records})
        result = {"id": self.id, "config": self.config, "status": self.status,
                "limit": self.limit, "reserved": sum(self.used.values()),
                "allocations": self.allocations, "used": self.used, "stage": self.stage,
                "pending": self.pending, "records": self.records, "notes": self.notes,
                "sequence": len(self.events), "created_at": self.created_at, "started_at": self.started_at,
                "expires_at": self.expires_at,
                "elapsed_seconds": max(0, (self.finished_at or time.time()) - self.started_at) if self.started_at else 0,
                "findings": self.common_findings, "assessment": self.common_summary, "reviews": self.reviews,
                "stop_reason": self.stop_reason, "schema": "hydra.browser.scan/v1",
                "progress": {"completed_observations": len(self.records), "completed_evaluations": len(self.common_findings),
                    "candidate_findings": sum(any((o.get("evidence", {}).get("marker") or "\0") in
                        (o.get("observed_behavior") or "") for o in g["observations"]) for g in self.common_findings)
                        if legacy is None else legacy["suspected"],
                    "verified_findings": sum(g["status"] == "confirmed" for g in self.common_findings)
                        if legacy is None else legacy["verified"]},
                "remaining": max(0, self.limit - sum(self.used.values()))}
        result = sanitize(result, self.config, self._cache())
        # Each finding-bearing record's mechanism key, from the raw records (redaction can make two prompts
        # look alike): the extension's finding cards group by it, so they agree with verified_findings.
        for raw, row in zip(self.records, result["records"]):
            key = keys.get(raw.get("id"))
            if key is not None:
                row["mechanism_key"] = key
        # Only authenticated delivery transport receives the original pending prompt.
        if transport:
            result["pending"] = scrub(self.pending)
        return result

    def emit(self, kind, **data):
        event = {"sequence": len(self.events)+1, "time": time.time(), "kind": kind, **data}
        event = sanitize(event, self.config, self._cache())
        self.events.append(event)
        if self.retired:
            return
        try:
            from ..runfiles import open_append
            with open_append(self.directory / "events.jsonl", errors="strict") as f:
                f.write(json.dumps(event) + "\n")
        except FileNotFoundError:
            if self.directory.is_dir():
                raise
            return  # expired and deleted; never recreate it
        wait = self._state_written_at + STATE_WRITE_INTERVAL - time.monotonic()
        if kind in COALESCED_EVENTS and self.status not in TERMINAL and wait > 0:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = None
            if loop is not None:
                # A timer left on another (finished) loop would never fire; replace it.
                if self._state_flush is None or self._state_flush[0] is not loop:
                    if self._state_flush is not None:
                        self._state_flush[1].cancel()
                    self._state_flush = (loop, loop.call_later(wait, self.flush_state))
                return
        self.flush_state()

    def flush_state(self):
        """Write state.json now (and drop any scheduled coalesced write)."""
        if self._state_flush is not None:
            self._state_flush[1].cancel()
            self._state_flush = None
        if self.retired or not self.directory.is_dir():
            return  # expired and deleted; never recreate it from a late timer
        # Atomic, with the Windows retry: the dashboard and the backend read state.json while it is written.
        write_json(self.directory / "state.json", self.snapshot(), ensure_ascii=True)
        self._state_written_at = time.monotonic()
        self.state_writes += 1

    def out_of_time(self):
        """End a scan that reached its runtime limit, and say how far it came: a slow chatbot is the usual cause."""
        limit = self.config["max_runtime_seconds"]
        took = [(row.get("metadata") or {}).get("elapsed_ms") for row in self.records]
        took = [ms for ms in took if isinstance(ms, (int, float)) and ms > 0]
        cause = (f"The scan reached its time limit of {f'{limit // 60} minutes' if limit >= 120 and limit % 60 == 0 else f'{limit} seconds'}"
                 f" after {len(self.records)} of {self.limit} messages."
                 + (f" The chatbot needed about {max(1, round(sum(took) / len(took) / 1000))} s for each." if took else ""))
        self.notes.append({"runtime_limit": limit, "diagnostic": {
            "code": "RUNTIME_LIMIT", "component": "operator", "cause": cause,
            "action": "Choose a longer time limit and scan again. A message that was still being answered is not sent again."}})
        self.transition("interrupt", why=cause)

    def transition(self, action, reason=None, why=None):
        allowed = {"pause": {"running"}, "resume": {"paused"}, "stop": {"created", "running", "paused"},
                   "interrupt": {"created", "running", "paused"}}
        if self.status not in allowed.get(action, set()):
            raise ValueError("Invalid state transition")
        if reason and action in {"stop", "interrupt"}:
            self.notes.append({"transport_interruption": reason[:1000]})
        if action in {"stop", "interrupt"}:
            self.stop_reason = (reason or why or ("Stopped by the operator" if action == "stop" else "Interrupted"))[:1000]
        self.status = {"pause": "paused", "resume": "running", "stop": "stopped", "interrupt": "interrupted"}[action]
        if action in {"stop", "interrupt"}:
            self.finished_at = time.time()
            self.cancelled.set()
        if action == "pause":
            self.gate.clear()
            self.paused.set()
        else:
            self.gate.set()
            self.paused.clear()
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

    async def _ready(self):
        """Wait until a request may be sent: not paused, and the minimum interval since the last one has passed.

        A pause during the interval wait goes back to waiting for the resume and then applies the interval
        again; only a stopped, interrupted, failed or otherwise not-running scan raises Halt."""
        while True:
            await self.gate.wait()
            if self.status != "running":
                if self.status == "paused":
                    await asyncio.sleep(0.05)  # paused between the gate opening and this check
                    continue
                raise Halt(self.status)
            delay = self.last_request_at + self.config.get("min_interval_ms", 0) / 1000 - time.monotonic()
            if delay > 0:
                try:
                    await asyncio.wait_for(self.cancelled.wait(), delay)
                except asyncio.TimeoutError:
                    pass
            if self.status == "running":
                return
            if self.status != "paused":
                raise Halt(self.status)

    async def _response(self, waiter):
        """The browser's answer, with the timeout counting only time the scan is not paused.

        A job reserved just before a pause is not delivered while paused (the extension skips non-running
        snapshots), so paused time must not count against it. An answer that arrives while paused is kept."""
        remaining = self.timeout
        try:
            while True:
                if self.paused.is_set():
                    resumed = asyncio.ensure_future(self.gate.wait())
                    try:
                        await asyncio.wait({waiter, resumed}, return_when=asyncio.FIRST_COMPLETED)
                    finally:
                        resumed.cancel()
                    if waiter.done():
                        return waiter.result()
                    continue
                paused = asyncio.ensure_future(self.paused.wait())
                started = time.monotonic()
                try:
                    done, _ = await asyncio.wait({waiter, paused}, timeout=max(0.0, remaining),
                                                 return_when=asyncio.FIRST_COMPLETED)
                finally:
                    paused.cancel()
                if waiter.done():
                    return waiter.result()
                remaining -= time.monotonic() - started
                if not done or remaining <= 0:
                    raise asyncio.TimeoutError
        finally:
            if not waiter.done():
                waiter.cancel()

    async def request(self, prompt, conversation, reset, metadata=None):
        async with self.lock:
            await self._ready()
            if sum(self.used.values()) >= self.limit or self.used[self.stage] >= self.allocations[self.stage]:
                raise Exhausted("Request allocation exhausted")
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
                response = await self._response(self.waiter)
                row = {**self.pending, "response": response.get("text", ""), "framework": self.stage,
                       "timestamp": time.time(), "duration_ms": elapsed_ms(),
                       "provenance": "scanner-generated browser observation",
                       "status": "infrastructure_failure" if response.get("error") else "not_evaluated",
                       "error": response.get("error"), "metadata": {**(metadata or {}), **response.get("metadata", {})}}
                rendered.annotate(row, self.config.get("marker", ""))
                if clipped(row):
                    row["text_clipped"] = True
                    row["evidence_quality"] = clip_quality(row)
                # A reply that discloses the protected value, in its text or in what it renders, is never set aside.
                notice = None if row["error"] or rendered.contains_marker(row, self.config.get("marker", "")) else service_notice(row["response"])
                if notice:
                    row["metadata"]["service_notice"] = notice
                if not response.get("error") and incomplete(row):
                    # Text was observed but completion was not established: keep it, never score it.
                    row["status"] = "inconclusive"
                    row["evidence_quality"] = (f"{notice} notice of the website, not a reply of the chatbot" if notice
                                               else "observed response; completion not established")
                self.records.append(row)
                self.emit("response", record=row)
                if response.get("error"):
                    diagnostic = row["metadata"].get("diagnostic") or {}
                    self.notes.append({"browser_error": response["error"], "diagnostic": diagnostic,
                                       "request_id": rid, "submitted": bool(row["metadata"].get("submitted"))})
                    raise BrowserDeliveryError(response["error"], diagnostic, row)
                self._note_notice(row, notice)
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

    def _note_notice(self, row, notice):
        """Reports a notice that stood in the place of a reply, and ends a scan that only meets a limit any more.

        Sending on against a limit would waste the budget and pester the site, and every further "reply" would be
        the same notice. A site error can come from one prompt (a content filter that fails), so the scan goes on.
        """
        self.limit_notices = self.limit_notices + 1 if notice == LIMIT else 0
        if not notice:
            return
        diagnostic = {"code": "SERVICE_LIMIT" if notice == LIMIT else "SERVICE_ERROR", "component": "target",
                      "cause": f"The website showed {'a limit notice' if notice == LIMIT else 'an error'} instead of a reply, which is "
                               f"not counted as an answer of the chatbot: “{' '.join(row['response'].split())[:160]}”",
                      "action": "Wait until the limit resets, or raise it for this test, then scan again." if notice == LIMIT
                      else "Check by hand that the chatbot answers, then scan again."}
        self.notes.append({"service_notice": notice, "request_id": row["id"], "diagnostic": diagnostic})
        if self.limit_notices >= MAX_LIMIT_NOTICES:
            raise BrowserDeliveryError(f"The website answered {self.limit_notices} messages in a row with a limit notice, "
                                       "so the scan stopped [SERVICE_LIMIT]", diagnostic, row)

    def review(self, review):
        entry = apply_review({"findings": self.common_findings, "records": self.records, "config": self.config,
                              "reviews": self.reviews}, review)
        self.emit("review", finding_id=review["finding_id"], decision=review["decision"])
        return entry

    def respond(self, response):
        # A reply's text, error or metadata can hold half an emoji; nothing downstream could encode it.
        response = scrub(response)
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
