"""PR #36 assessment engine over real DOM transport; never installs a system prompt."""
import asyncio
import time
import uuid
from ..assessment import Assessment, Candidate
from ..assessment_adapters import GarakCandidates, PyritCandidates
from ..evidence_contract import ResponseEvidence, deduplicate
from ..reports import write_json
from .privacy import sanitize
from .state import Halt, TERMINAL, BrowserDeliveryError, incomplete


def conclusive(row, conversation):
    """Only an explicit completion marker in the requested fresh conversation can support verification.

    Heuristic completion, observed-but-unfinished text, and answers indistinguishable from the
    site's automatic greeting all remain inconclusive evidence.
    """
    metadata = row.get("metadata", {})
    return (metadata.get("completion") == "explicit-dom-marker" and metadata.get("conversation") == conversation
            and not incomplete(row) and not metadata.get("matches_greeting"))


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
            row = asyncio.run_coroutine_threadsafe(scan.request(prompt, cid, True,
                {"engine": "hydra-common", "policy_source": "operator-declared existing application policy"}), loop).result()
            return ResponseEvidence(row["id"], row.get("metadata", {}).get("conversation", ""), "assistant", row["response"],
                complete=conclusive(row, cid), error=row.get("error"))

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
