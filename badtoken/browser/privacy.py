"""Persistence boundary: literal redaction, common identifiers, no executable patterns."""
import functools
import hmac
import math
import re
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from ..redaction import redact_text, sensitive_key

# Half of a UTF-16 surrogate pair. JSON text may carry one ("\ud83d", half an emoji cut by a page or a
# truncation); Python accepts it, but UTF-8 cannot encode it, so every file write and HTTP or websocket
# reply that met one would fail. It is replaced by U+FFFD wherever data enters or leaves.
SURROGATE = re.compile("[\ud800-\udfff]")
# Strings at least this long are redacted once per scan and the result reused (Scan keeps the cache):
# a snapshot holds every record, and re-running every pattern over every reply on each event made
# saving a long scan take seconds.
CACHE_MIN_LENGTH = 64
CACHE_LIMIT = 20000
_sensitive = functools.lru_cache(maxsize=4096)(sensitive_key)


def scrub_text(value):
    """``value`` with every lone surrogate replaced by U+FFFD (ASCII text is returned unchanged)."""
    if value.isascii():
        return value
    return SURROGATE.sub("\ufffd", value)


def scrub(value):
    """A copy of JSON-like data whose strings, keys included, are all encodable as UTF-8."""
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, dict):
        return {(scrub_text(k) if isinstance(k, str) else k): scrub(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(v) for v in value]
    return value


def same_secret(given, expected):
    """Constant-time comparison of a presented secret. Compares bytes: hmac.compare_digest refuses str
    with non-ASCII characters (TypeError), which turned a malformed header into a server error."""
    if not isinstance(given, str) or not isinstance(expected, str):
        return False
    return hmac.compare_digest(given.encode("utf-8", "surrogatepass"), expected.encode("utf-8", "surrogatepass"))


def sanitize(value, config, cache=None):
    """Redacted copy of ``value`` for persistence. ``cache`` (a dict owned by one scan, whose config does
    not change) remembers redacted long strings so unchanged records are not redacted again."""
    if isinstance(value, dict):
        return {(scrub_text(k) if isinstance(k, str) else k):
                ("[configured redactions]" if k == "redact_literals" else sanitize(v, config, cache))
                for k, v in value.items() if not _sensitive(k)}
    if isinstance(value, (list, tuple)):
        return [sanitize(v, config, cache) for v in value]
    if not isinstance(value, str):
        return value
    if cache is None or len(value) < CACHE_MIN_LENGTH:
        return _sanitize_text(value, config)
    hit = cache.get(value)
    if hit is None:
        hit = _sanitize_text(value, config)
        if len(cache) >= CACHE_LIMIT:
            cache.clear()
        cache[value] = hit
    return hit


def _sanitize_text(value, config):
    value = scrub_text(value)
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


def expiry(data):
    """The saved ``expires_at`` as a finite number, or None when it is missing or not a number.

    A run whose state does not say when it expires is kept: deleting evidence on a guess is worse than
    keeping it."""
    if not isinstance(data, dict):
        return None
    value = data.get("expires_at")
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return value


def expire_archives(root, active=()):
    """Delete expired generated evidence only, within a validated UUID directory.

    Never raises for one run's state: a hand-edited or foreign state.json (a list, null, a string expiry)
    or a directory that cannot be removed (open on Windows, permissions) is skipped, so it cannot stop the
    backend from starting or end the periodic sweep."""
    import json
    import shutil
    root = Path(root).resolve()
    expired = []
    now = time.time()
    for state in root.glob("*/state.json"):
        directory = state.parent
        try:
            if (directory.name in active or not re.fullmatch(r"[a-f0-9]{32}", directory.name)
                    or directory.is_symlink() or directory.resolve().parent != root):
                continue
            when = expiry(json.loads(state.read_text(encoding="utf-8")))
        except (ValueError, OSError, RecursionError):
            continue
        if when is None or when > now:
            continue
        try:
            shutil.rmtree(directory)
        except OSError:
            continue
        expired.append(directory.name)
    return expired
