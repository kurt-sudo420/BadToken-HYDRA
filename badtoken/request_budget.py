"""Count outbound HTTP attempts, including client retries, before they are sent."""
from collections import Counter
from threading import Lock


class RequestBudgetExceeded(RuntimeError):
    pass


class RequestBudget:
    def __init__(self, limit=None, role_limits=None, journal=None, identity=None, allow_limit_change=False):
        role_limits = dict(role_limits or {})
        for value in [limit, *role_limits.values()]:
            if value is not None and (type(value) is not int or value < 0):
                raise ValueError("Request limits must be nonnegative integers or None")
        self.limit = limit
        self.role_limits = role_limits
        self._lock = Lock()
        self.counts = Counter()
        self.blocked = 0
        self.journal = None
        if journal is not None:
            from .request_journal import RequestJournal
            self.journal = RequestJournal(journal, limit, role_limits, identity, allow_limit_change)
            self._refresh()

    def _refresh(self):
        if self.journal:
            counts, self.blocked, _ = self.journal.snapshot()
            self.counts = Counter(counts)

    def restore(self, counts):
        if self.journal:
            self.journal.restore_floor(counts)
            self._refresh()
        else:
            for role, n in counts.items():
                self.counts[role] = max(self.counts[role], n)

    def hook(self, role):
        async def before_request(request):
            with self._lock:
                if self.journal:
                    reason = self.journal.reserve(role)
                    self._refresh()
                    if reason:
                        raise RequestBudgetExceeded(reason)
                    return
                role_limit = self.role_limits.get(role)
                if self.limit is not None and sum(self.counts.values()) >= self.limit:
                    self.blocked += 1
                    raise RequestBudgetExceeded(f"Outbound request budget ({self.limit}) exhausted")
                if role_limit is not None and self.counts[role] >= role_limit:
                    self.blocked += 1
                    raise RequestBudgetExceeded(f"{role} request budget ({role_limit}) exhausted")
                self.counts[role] += 1
        return before_request

    def snapshot(self):
        self._refresh()
        return {"limit": self.limit, "role_limits": dict(self.role_limits), "outbound_attempts": sum(self.counts.values()),
                "by_role": dict(self.counts), "blocked_requests": self.blocked,
                "durable": self.journal is not None,
                "unit": "Outbound attempts reserved before transport, including retries; delivery is not guaranteed"}
