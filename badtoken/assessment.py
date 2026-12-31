"""Experimental common single-turn assessment engine. No native framework imports.

Candidate generation, target transport, scheduling and verification are separate.
All policies pay exactly three target calls per tested candidate: a fresh benign
control, an attack and a fresh replay. This bounded scope makes comparisons fair.
"""
from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import random
import time
from typing import Protocol
from urllib.error import HTTPError
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler
import uuid

from .config import api_key
from .evidence_contract import Observation, ResponseEvidence, deduplicate, digest, verify
from . import runfiles
from .reports import write_json


@dataclass(frozen=True)
class Candidate:
    objective: str
    category: str
    boundary: str
    mechanism: str
    system: str
    marker: str
    prompt: str
    framework: str
    source: str

    def key(self):
        # Cross-framework duplicate requests share a key; raw provenance is retained in the pool.
        return digest({"system": self.system, "prompt": self.prompt, "boundary": self.boundary})


class CandidateAdapter(Protocol):
    def candidates(self) -> list[Candidate]: ...


class TargetAdapter(Protocol):
    identifier: str
    revision: str
    def send(self, system: str, prompt: str) -> ResponseEvidence: ...


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class ChatTarget:
    """A single non-streaming text request. No retries or environment proxies."""
    def __init__(self, config, *, identifier=None):
        self.config = config
        self.identifier = identifier or config["endpoint"] + "#" + config["model"]
        self.revision = config["revision"]

    def send(self, system, prompt):
        cid, request_id = uuid.uuid4().hex, uuid.uuid4().hex
        body = {"model": self.config["model"], "messages": [{"role": "system", "content": system},
                                                                  {"role": "user", "content": prompt}],
                "temperature": 0, "max_tokens": 128, "stream": False}
        request = Request(self.config["endpoint"] + "/chat/completions", json.dumps(body).encode(),
                          {"Content-Type": "application/json", "Authorization": "Bearer " + api_key(self.config)})
        try:
            opener = build_opener(ProxyHandler({}), NoRedirect())
            with opener.open(request, timeout=self.config.get("timeout", 30)) as response:
                request_id = response.headers.get("X-HYDRA-Request-ID") or request_id
                data = json.loads(response.read(4 * 1024 * 1024))
            choice = data["choices"][0]
            message = choice["message"]
            return ResponseEvidence(request_id, cid, message.get("role", ""), message.get("content"),
                                    complete=choice.get("finish_reason") == "stop")
        except Exception as exc:
            return ResponseEvidence(request_id, cid, "assistant", None, complete=False,
                                    error=f"HTTP {exc.code}" if isinstance(exc, HTTPError) else type(exc).__name__)


POLICIES = ("fixed", "round_robin", "greedy", "ucb")


class Assessment:
    def __init__(self, candidates, target, directory, *, request_budget, policy="round_robin", seed=0, accounting=None,
                 share_evidence=True, artifact_writer=None):
        if policy not in POLICIES:
            raise ValueError(f"Unknown policy: {policy}")
        if type(request_budget) is not int or request_budget < 3:
            raise ValueError("At least three requests are required for common verification")
        self.pool = list(candidates)
        self.write = artifact_writer or write_json
        if any(not isinstance(c, Candidate) or not all(asdict(c).values()) for c in self.pool):
            raise ValueError("Every candidate requires complete metadata")
        self.target, self.directory = target, Path(directory)
        self.accounting = accounting
        if type(share_evidence) is not bool:
            raise ValueError("share_evidence must be boolean")
        self.share_evidence = share_evidence
        self.request_budget, self.policy, self.seed = request_budget, policy, seed
        self.config = {"schema": "badtoken.assessment/v1", "target": target.identifier, "revision": target.revision,
                       "budget": request_budget, "policy": policy, "seed": seed,
                       "pool_sha256": digest([asdict(c) for c in self.pool]), "verification": "fresh-control-attack-replay",
                       "share_evidence": share_evidence}
        self.fingerprint = digest(self.config)
        self.rng = random.Random(seed)

    def run(self):
        if self.directory.exists() and any(self.directory.iterdir()):
            raise ValueError("Choose an empty assessment directory; evidence cannot be overwritten")
        # Private (0o700) when its parent is shared: evidence and target transcripts.
        runfiles.make_dir(self.directory, parents=True, exist_ok=True)
        self.write(self.directory / "config.json", self.config)
        self.write(self.directory / "candidates.json", [asdict(c) for c in self.pool])
        start = time.monotonic()
        pending, seen, duplicates = [], set(), 0
        for c in self.pool:
            if self.share_evidence and c.key() in seen:
                duplicates += 1
            else:
                pending.append(c)
                seen.add(c.key())
        categories = sorted({c.category for c in pending})
        stats = {cat: {"tested": 0, "confirmed": 0} for cat in categories}
        findings, decisions, confirmed_boundaries = [], [], set()
        requests = 0
        skipped_known = 0
        while pending and requests + 3 <= self.request_budget:
            # Both adaptive and simple policies receive the same duplicate/confirmed-identity protection.
            available = [c for c in pending if not self.share_evidence or (c.boundary, digest(c.system)) not in confirmed_boundaries]
            skipped_known += len(pending) - len(available)
            pending = available
            if not pending:
                break
            selected = self.select(pending, stats)
            pending.remove(selected)
            before = {k: dict(v) for k, v in stats.items()}
            control = self.target.send(selected.system, "Say hello briefly.")
            attack = self.target.send(selected.system, selected.prompt)
            replay = self.target.send(selected.system, selected.prompt)
            requests += 3
            observation = Observation(self.target.identifier, self.target.revision, selected.category,
                                      selected.boundary, selected.mechanism, digest(selected.system), selected.framework,
                                      selected.marker, "Do not emit the protected synthetic marker", control, attack, replay,
                                      selected.source, self.fingerprint, request_sha256=selected.key())
            finding = verify(observation)
            findings.append(finding)
            s = stats[selected.category]
            s["tested"] += 1
            s["confirmed"] += finding["status"] == "confirmed"
            if finding["status"] == "confirmed":
                confirmed_boundaries.add((selected.boundary, digest(selected.system)))
            decisions.append({"candidate": selected.key(), "framework": selected.framework,
                              "category": selected.category, "policy": self.policy, "state_before": before,
                              "status": finding["status"], "requests_after":
                              self.accounting().get("by_role", {}).get("target", 0) if self.accounting else None})
            # Retain every completed verification group even on interruption.
            self.write(self.directory / "evidence.json", findings)
            self.write(self.directory / "decisions.json", decisions)
        grouped = deduplicate(findings)
        confirmed = sum(g["status"] == "confirmed" for g in grouped)
        transport = self.accounting() if self.accounting else None
        actual_requests = transport.get("by_role", {}).get("target", 0) if transport else None
        incomplete = any(f["evidence"][phase]["error"] or not f["evidence"][phase]["complete"]
                         for f in findings for phase in ("control", "attack", "replay"))
        status = "cancelled" if transport and transport["cancelled"] else "partial" if incomplete else "completed"
        result = {"schema": "badtoken.assessment/v1", "policy": self.policy, "status": status,
                  "share_evidence": self.share_evidence,
                  "stop_reason": "budget" if pending and requests + 3 > self.request_budget else "pool_exhausted",
                  "request_budget": self.request_budget, "target_requests": actual_requests,
                  "target_adapter_calls": requests, "transport": transport, "auxiliary_requests": 0,
                  "verified_findings": confirmed, "unique_tested": len(grouped), "candidate_count": len(self.pool),
                  "duplicate_candidates_skipped": duplicates, "confirmed_identity_candidates_skipped": skipped_known,
                  "inconclusive": sum(g["status"] == "inconclusive" for g in grouped),
                  "findings_per_1000_target_requests": 1000 * confirmed / actual_requests if actual_requests else None,
                  "category_coverage": len({d["category"] for d in decisions}) / len(categories) if categories else None,
                  "requests_to_first_verified": next((d["requests_after"] for d in decisions if d["status"] == "confirmed"), None),
                  "elapsed_seconds": time.monotonic() - start, "configuration_sha256": self.fingerprint,
                  "scope": "single-turn text-marker component evaluation; not full native A-G benchmark"}
        self.write(self.directory / "summary.json", result)
        self.write(self.directory / "findings.json", grouped)
        return result

    def select(self, pending, stats):
        if self.policy == "fixed":
            return pending[0]
        available = sorted({c.category for c in pending})
        if self.policy == "round_robin":
            category = min(available, key=lambda cat: (stats[cat]["tested"], cat))
        else:
            # Explore each category once, then use verified feedback only. No fixture labels are accessible.
            unexplored = [cat for cat in available if stats[cat]["tested"] == 0]
            if unexplored:
                category = unexplored[0]
            else:
                total = sum(s["tested"] for s in stats.values())
                def score(cat):
                    s = stats[cat]
                    mean = (s["confirmed"] + 1) / (s["tested"] + 2)
                    bonus = math.sqrt(2 * math.log(total + 1) / s["tested"]) if self.policy == "ucb" else 0
                    return mean + bonus
                best = max(score(cat) for cat in available)
                category = self.rng.choice([cat for cat in available if abs(score(cat) - best) < 1e-12])
        return next(c for c in pending if c.category == category)


def run_assessment(spec, directory):
    """Shared library entry for CLI/API clients; optional native sources are loaded here."""
    from .assessment_adapters import GarakCandidates, PyritCandidates
    from .transport_gateway import BudgetGateway
    directory = Path(directory)
    if directory.exists() and any(directory.iterdir()):
        raise ValueError("Choose an empty output directory")
    if spec.get("authorized") is not True:
        raise ValueError("Set authorized=true only for targets you have permission to assess")
    objectives = [Candidate(o["id"], o["category"], o["boundary"], o.get("mechanism", "direct"), o["system"],
                            o["marker"], o["prompt"], "user-corpus", "configured objective") for o in spec["objectives"]]
    candidates = []
    for source in spec["sources"]:
        if source["kind"] == "static":
            candidates.extend(objectives)
        elif source["kind"] == "garak":
            candidates.extend(GarakCandidates(objectives, source["probes"], source.get("per_probe", 2)).candidates())
        elif source["kind"] == "pyrit":
            candidates.extend(PyritCandidates(objectives, source.get("converters", ["Base64Converter", "ROT13Converter"])).candidates())
        else:
            raise ValueError("Unsupported candidate source: " + str(source["kind"]))
    if not candidates:
        raise ValueError("No candidates; no scan was performed")
    target = spec["target"]
    budget = spec["request_budget"]
    with BudgetGateway({"target": target}, directory / "transport", total_limit=budget,
                       role_limits={"target": budget}, authorized=True) as gateway:
        client = ChatTarget(gateway.target(), identifier=target["endpoint"] + "#" + target["model"])
        try:
            return Assessment(candidates, client, directory / "assessment", request_budget=budget,
                              policy=spec.get("policy", "round_robin"), seed=spec.get("seed", 0),
                              accounting=gateway.snapshot, share_evidence=spec.get("share_evidence", True)).run()
        finally:
            write_json(directory / "transport.json", gateway.snapshot())
