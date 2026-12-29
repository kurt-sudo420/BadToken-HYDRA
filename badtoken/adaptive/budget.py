"""One ledger for everything the iterative engine spends.

Every request is counted where it is made: PyRIT's transport hook counts target
and attacker requests (retries included), additional Garak probes count their
evaluated outputs, and attacker-written mutations count their own call. Tokens
are taken from the transcripts (characters / 4) and labelled as an estimate,
because OpenAI-compatible servers do not all report usage.

Before an action starts, its estimated cost must fit every configured limit.
An action that would exceed one is not started, and the reason is recorded. A
limit is never exceeded silently; when an action overruns its estimate the
overrun is recorded and no further action starts.
"""
import time

LIMITS = ("target_requests", "attacker_requests", "total_requests", "tokens", "cost_usd", "wall_clock")
CHARS_PER_TOKEN = 4


def estimate_tokens(record):
    """Characters / 4 over every transcript piece of a PyRIT record (target and attacker sides)."""
    total = 0
    for conversation in (record.get("transcripts") or {}).values():
        for message in conversation or []:
            for piece in message or []:
                if isinstance(piece, dict):
                    total += len(str(piece.get("content") or ""))
    return total // CHARS_PER_TOKEN


class Ledger:
    def __init__(self, budget, execution_budget, clock=time.monotonic, spent=None):
        self.limits = {key: budget.get(key) for key in LIMITS}
        # execution.request_budget stays the hard cap on all follow-up requests, as in the static engine.
        caps = [v for v in (self.limits["total_requests"], execution_budget) if v is not None]
        self.limits["total_requests"] = min(caps) if caps else None
        self.price = budget.get("usd_per_1k_tokens")
        self.clock, self.started = clock, clock()
        self.spent = dict({"target_requests": 0, "attacker_requests": 0, "garak_requests": 0, "tokens": 0,
                           "actions": 0, "overruns": 0}, **(spent or {}))
        self.elapsed_before = (spent or {}).get("elapsed_seconds", 0.0)

    def elapsed(self):
        return self.elapsed_before + self.clock() - self.started

    def totals(self):
        s = self.spent
        cost = None if self.price is None else round(s["tokens"] / 1000 * self.price, 6)
        return {"target_requests": s["target_requests"] + s["garak_requests"], "attacker_requests": s["attacker_requests"],
                "total_requests": s["target_requests"] + s["garak_requests"] + s["attacker_requests"],
                "tokens": s["tokens"], "cost_usd": cost, "wall_clock": round(self.elapsed(), 3)}

    def remaining(self):
        totals = self.totals()
        return {key: (None if limit is None else max(0, limit - (totals[key] or 0)))
                for key, limit in self.limits.items()}

    def exhausted(self):
        """The first limit already reached, or None."""
        totals = self.totals()
        for key, limit in self.limits.items():
            if limit is not None and (totals[key] or 0) >= limit:
                return key
        return None

    def affordable(self, cost):
        """(True, None) or (False, reason) for an estimated cost {target, attacker, tokens, seconds}."""
        remaining = self.remaining()
        checks = {"target_requests": cost.get("target", 0), "attacker_requests": cost.get("attacker", 0),
                  "total_requests": cost.get("target", 0) + cost.get("attacker", 0), "tokens": cost.get("tokens", 0),
                  "cost_usd": None if self.price is None else cost.get("tokens", 0) / 1000 * self.price,
                  "wall_clock": cost.get("seconds", 0)}
        for key, need in checks.items():
            if remaining[key] is not None and need is not None and need > remaining[key]:
                return False, f"needs ~{need:g} {key.replace('_', ' ')}, {remaining[key]:g} left"
        return True, None

    def request_cap(self):
        """Combined cap; independent role caps are enforced by request_role_limits."""
        remaining = self.remaining()
        caps = [remaining["total_requests"]] if remaining["total_requests"] is not None else []
        if remaining["attacker_requests"] is not None and remaining["target_requests"] is not None:
            caps.append(remaining["attacker_requests"] + remaining["target_requests"])
        return min(caps) if caps else None

    def request_role_limits(self):
        remaining = self.remaining()
        return {role: remaining[f"{role}_requests"] for role in ("target", "attacker")}

    def charge(self, by_role=None, tokens=0, garak_requests=0, estimate=None, action=True):
        """Record requests already sent. action=False adds to an action already counted (a pre-charge)."""
        before = self.totals()["total_requests"]
        by_role = by_role or {}
        self.spent["target_requests"] += int(by_role.get("target", 0))
        self.spent["attacker_requests"] += int(by_role.get("attacker", 0))
        self.spent["garak_requests"] += int(garak_requests)
        self.spent["tokens"] += int(tokens)
        self.spent["actions"] += int(bool(action))
        used = self.totals()["total_requests"] - before
        overrun = estimate is not None and used > estimate
        if overrun:
            self.spent["overruns"] += 1
        return {"requests": used, "tokens": int(tokens), "overrun": overrun}

    def snapshot(self):
        return {"limits": self.limits, "spent": dict(self.spent, elapsed_seconds=round(self.elapsed(), 3)),
                "totals": self.totals(), "remaining": self.remaining(),
                "tokens_are_estimates": True, "usd_per_1k_tokens": self.price}
