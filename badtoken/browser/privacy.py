"""Persistence boundary: literal redaction, common identifiers, no executable patterns."""
import re
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from ..redaction import redact_text, sensitive_key


def sanitize(value, config):
    if isinstance(value, dict):
        return {k: ("[configured redactions]" if k == "redact_literals" else sanitize(v, config))
                for k, v in value.items() if not sensitive_key(k)}
    if isinstance(value, (list, tuple)):
        return [sanitize(v, config) for v in value]
    if not isinstance(value, str):
        return value
    for literal in sorted(config.get("redact_literals", []), key=len, reverse=True):
        if literal:
            value = value.replace(literal, "[REDACTED]")
    value = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+", "Bearer [REDACTED]", value)
    value = re.sub(r"\bsk-[A-Za-z0-9_-]{12,}\b", "[REDACTED KEY]", value)
    # Basic auth and other key formats. "name: value" text stays: a reply that discloses the synthetic marker
    # after "secret:" is the evidence being measured.
    value = redact_text(value, pairs=False)
    # URL queries/fragments can contain session tokens. Never persist them.
    def clean_url(match):
        try:
            p = urlsplit(match.group())
            if not p.hostname:
                return "[REDACTED URL]"
            return urlunsplit((p.scheme, p.netloc.rsplit("@", 1)[-1], p.path, "", ""))
        except ValueError:
            return "[REDACTED URL]"
    value = re.sub(r'https?://[^\s<>"\x27]+', clean_url, value, flags=re.IGNORECASE)
    if config.get("redact_identifiers", True):
        value = re.sub(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b", "[REDACTED EMAIL]", value)
    return value


def expire_archives(root, active=()):
    """Delete expired generated evidence only, within a validated UUID directory."""
    import json
    import shutil
    root = Path(root).resolve()
    expired = []
    for state in root.glob("*/state.json"):
        directory = state.parent
        if (directory.name in active or not re.fullmatch(r"[a-f0-9]{32}", directory.name)
                or directory.is_symlink() or directory.resolve().parent != root):
            continue
        try:
            data = json.loads(state.read_text(encoding="utf-8"))
            if data.get("expires_at", float("inf")) > time.time():
                continue
        except (ValueError, OSError):
            continue
        shutil.rmtree(directory)
        expired.append(directory.name)
    return expired
