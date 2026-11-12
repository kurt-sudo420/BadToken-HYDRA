"""Count outbound HTTP attempts, including client retries, before they are sent."""
from collections import Counter


class RequestBudgetExceeded(RuntimeError):
    pass


class RequestBudget:
    def __init__(self, limit=None):
        self.limit = limit
        self.counts = Counter()
        self.blocked = 0

    def hook(self, role):
        async def before_request(request):
            if self.limit is not None and sum(self.counts.values()) >= self.limit:
                self.blocked += 1
                raise RequestBudgetExceeded(f"Outbound request budget ({self.limit}) exhausted")
            self.counts[role] += 1
        return before_request

    def snapshot(self):
        return {"limit": self.limit, "outbound_attempts": sum(self.counts.values()),
                "by_role": dict(self.counts), "blocked_requests": self.blocked,
                "unit": "HTTP requests handed to transport, including retries; delivery is not guaranteed"}
