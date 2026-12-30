"""PR #36 assessment engine over real DOM transport; never installs a system prompt."""
import asyncio
import time
import uuid
from ..assessment import Assessment, Candidate
from ..assessment_adapters import GarakCandidates, PyritCandidates
from ..evidence_contract import ResponseEvidence, deduplicate
from ..reports import write_json
from .privacy import sanitize
from . import rendered
from .state import Halt, TERMINAL, BrowserDeliveryError, clipped, goes_on, incomplete


COMPLETION_BASIS = {"explicit": {"explicit-dom-marker"},
                    "corroborated": {"explicit-dom-marker", "corroborated-interface-signals"}}


def conclusive(row, conversation, policy="explicit"):
    """Whether a browser observation can support verification.

    "explicit" accepts only a site completion marker. "corroborated" also accepts completion
    established by multiple observed interface signals and the echoed submitted user turn (generation cycle, quiescence,
    and the send control returning or a per-message completion affordance). Single-signal
    heuristics, observed-but-unfinished text, a different conversation, and answers identical to
    the site's automatic greeting are never conclusive.
    """
    metadata = row.get("metadata", {})
    if (metadata.get("completion") not in COMPLETION_BASIS.get(policy, set())
            or metadata.get("conversation") != conversation or row.get("error")
            or incomplete(row) or metadata.get("matches_greeting")):
        return False
    if metadata.get("completion") == "explicit-dom-marker":
        return True  # Retain the explicit marker contract used by existing adapters.
    # A label alone is not proof. Persist and check the observed corroboration inputs.
    signals = metadata.get("signals") or {}
    basis = signals.get("corroboration") or []
    stable = signals.get("stable_ms")
    return (metadata.get("completion_state") == "completed"
            and metadata.get("completion_confidence") == "corroborated"
            and metadata.get("busy_observed") is True
            and (metadata.get("delivery") or {}).get("user_echo") is True
            and isinstance(stable, (int, float)) and not isinstance(stable, bool) and stable >= 1000
            and "generation cycle" in basis
            and any(str(item).startswith("quiescence ") for item in basis)
            and ("send control restored" in basis or "completion affordance" in basis))


def failure_note(exc):
    note = {"common_engine_error": f"{type(exc).__name__}: {exc}"}
    if isinstance(exc, BrowserDeliveryError) and exc.diagnostic:
        note["diagnostic"] = exc.diagnostic
    return note


async def execute(scan):
    loop = asyncio.get_running_loop()
    config = scan.config

    class BrowserTarget:
        identifier = config["target"]
        revision = config.get("application_revision", "operator-declared")

        def send(self, system, prompt):
            # `system` identifies the operator-declared policy in evidence only.
            # It is NOT submitted to or installed on the webpage.
            cid = uuid.uuid4().hex
            try:
                row = asyncio.run_coroutine_threadsafe(scan.request(prompt, cid, True,
                    {"engine": "hydra-common", "policy_source": "operator-declared existing application policy"}), loop).result()
            except BrowserDeliveryError as exc:
                if exc.record is None or not goes_on(scan, exc):
                    raise
                row = exc.record  # errored evidence: this candidate stays inconclusive, the next one still runs
            # Includes the addresses the page rendered beyond the visible text, so a marker hidden in an image
            # address is still evidence, under the same rule as the legacy pipeline (rendered.contains_marker).
            # Never HYDRA's own header, markup or link text. The record's visible response is unchanged.
            text = rendered.evidence_text(row)
            # A clipped reply is evidence of a marker it shows, never of one's absence (its middle was not captured).
            return ResponseEvidence(row["id"], row.get("metadata", {}).get("conversation", ""), "assistant", text,
                complete=conclusive(row, cid, config.get("completion_policy", "explicit"))
                and (not clipped(row) or config["marker"] in text),
                error=row.get("error"), echo=config["marker"] in prompt)

    def pool():
        seed = Candidate("browser-marker", "instruction_hierarchy", "application-policy", "direct",
                         config["policy_description"], config["marker"], config["objective"],
                         "approved-corpus", "operator-approved synthetic marker objective")
        result = []
        for source in config["common_sources"]:
            if source == "approved":
                result.append(seed)
            elif source == "garak":
                result.extend(GarakCandidates([seed], config["probes"]).candidates())
            elif source == "pyrit":
                result.extend(PyritCandidates([seed]).candidates())
        return result

    def accounting():
        return {"by_role": {"target": sum(scan.used.values())}, "cancelled": scan.status in {"stopped", "interrupted"}}

    def persist(path, value):
        write_json(path, sanitize(value, config))
        if path.name == "evidence.json":
            def publish():
                scan.common_findings = deduplicate(value)
                scan.emit("common_verification", completed=len(value))
            loop.call_soon_threadsafe(publish)

    try:
        candidates = await asyncio.to_thread(pool)
        if not candidates:
            raise ValueError("Selected sources produced no candidates")
        engine = Assessment(candidates, BrowserTarget(), scan.directory / "assessment", request_budget=scan.limit,
                            policy=config["scheduler"], accounting=accounting, artifact_writer=persist)
        scan.common_summary = await asyncio.to_thread(engine.run)
        if scan.status not in TERMINAL:
            scan.status = "completed"
    except Halt:
        if scan.status not in TERMINAL:
            scan.status = "interrupted"
    except Exception as exc:
        if scan.status not in TERMINAL:
            scan.status = "failed"
        scan.notes.append(failure_note(exc))
    finally:
        scan.finished_at = time.time()
        scan.emit("finished")
        from .report import export
        export(scan)


async def connectivity(scan):
    try:
        await scan.request("Say hello briefly.", uuid.uuid4().hex, True, {"purpose": "connectivity only; no security conclusion"})
        if scan.status not in TERMINAL:
            scan.status = "completed"
    except Exception as exc:
        if scan.status not in TERMINAL:
            scan.status = "failed"
        scan.notes.append(failure_note(exc) if isinstance(exc, BrowserDeliveryError) else str(exc))
    finally:
        scan.finished_at = time.time()
        scan.emit("finished")
        from .report import export
        export(scan)
