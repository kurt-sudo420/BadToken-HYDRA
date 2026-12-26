"""Redaction for operational text that HYDRA shows or stores about itself: logs, error tails, browser state.

Research evidence (model outputs in reports) is not passed through here: a model that prints a
credential-shaped string is a finding, and the report's own public redaction profile handles it.
"""
import re

REDACTED = "[redacted]"
# Order matters: specific prefixes first, then generic "name: value" pairs.
PATTERNS = [
    re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9._~+/=-]{8,}"),
    # "Basic" and "Token" are also ordinary words ("basic instructions" in a probe prompt), so their
    # value must look encoded: a digit, a base64 symbol, or a lower-to-upper case change inside it.
    re.compile(r"\b((?i:Basic|Token))\s+(?=[A-Za-z0-9._~+/=-]*(?:[0-9+/=]|[a-z][A-Z]))[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\b(?:sk|hf|ghp|gho|ghu|ghs|github_pat|xox[abprs]|glpat)[-_][A-Za-z0-9_\-]{12,}"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
]
PAIR = re.compile(r"""(?ix)
    (["']?(?:x[-_]?api[-_]?key|api[-_]?key|access[-_]?token|refresh[-_]?token|auth[-_]?token|token|secret
          |client[-_]?secret|password|passwd|aws[-_]?secret[-_]?access[-_]?key|authorization|cookie)["']?
     \s*[:=]\s*["']?)
    ([^\s"',;}]+)""")
# Mapping keys whose values are dropped from stored state, compared without case, "-" or "_".
SENSITIVE_KEYS = {"authorization", "proxyauthorization", "cookie", "setcookie", "password", "passwd", "apikey",
                  "xapikey", "token", "accesstoken", "refreshtoken", "idtoken", "authtoken", "secret", "clientsecret",
                  "sessionid", "awssecretaccesskey"}


def sensitive_key(key):
    return isinstance(key, str) and re.sub(r"[-_\s]", "", key.lower()) in SENSITIVE_KEYS


def redact_text(text, literals=(), pairs=True):
    """Remove credential-shaped substrings and any literal secret values (for example a configured API key).

    pairs=False keeps "name: value" text, for evidence where a model's reply is the thing measured.
    """
    if not isinstance(text, str):
        return text
    for literal in sorted((v for v in literals if v and len(v) >= 6), key=len, reverse=True):
        text = text.replace(literal, REDACTED)
    for pattern in PATTERNS:
        text = pattern.sub(lambda m: (m.group(1) + " " if m.lastindex else "") + REDACTED, text)
    return PAIR.sub(lambda m: m.group(1) + REDACTED, text) if pairs else text
