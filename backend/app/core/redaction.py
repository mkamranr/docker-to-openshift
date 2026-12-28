"""Sensitive-value classification, masking and fingerprinting.

Classification is deliberately conservative (prefers false positives): a value
flagged as sensitive is masked in the UI, excluded from AI prompts and stored
encrypted. Users can reclassify through the API (audited).
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
from collections import Counter

MASK = "********"

_SENSITIVE_NAME_RE = re.compile(
    r"(PASS(WORD|WD)?|PWD|SECRET|TOKEN|API[_-]?KEY|APIKEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|"
    r"CREDENTIAL|AUTH|SESSION[_-]?KEY|SIGNING[_-]?KEY|ENCRYPTION[_-]?KEY|CLIENT[_-]?SECRET|"
    r"SALT|COOKIE|DSN|CONN(ECTION)?[_-]?STR(ING)?|LICENSE[_-]?KEY|WEBHOOK)",
    re.IGNORECASE,
)
# Cookie flags (COOKIE_SECURE, SESSION_COOKIE_HTTPONLY, ..._SAMESITE) hold settings, not secrets.
_NON_SENSITIVE_SUFFIX_RE = re.compile(r"(_FILE|_PATH|_DIR|_ENABLED|_USER(NAME)?|_HEADER|_SECURE|_HTTPONLY|_SAMESITE)$",
                                      re.I)
_URL_WITH_CREDS_RE = re.compile(r"[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@", re.IGNORECASE)
_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*$")
_PEM_RE = re.compile(r"-----BEGIN [A-Z ]*(PRIVATE KEY|CERTIFICATE)-----")
_AWS_KEY_RE = re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def is_sensitive_name(name: str) -> bool:
    if _NON_SENSITIVE_SUFFIX_RE.search(name):
        return False
    return bool(_SENSITIVE_NAME_RE.search(name))


def is_sensitive_value(value: str | None) -> bool:
    if not value:
        return False
    if _URL_WITH_CREDS_RE.search(value) or _JWT_RE.match(value) or _PEM_RE.search(value):
        return True
    if _AWS_KEY_RE.search(value):
        return True
    # Long, random-looking tokens.
    if len(value) >= 32 and " " not in value and "/" not in value and _entropy(value) >= 4.0:
        return True
    return False


def classify(name: str, value: str | None) -> bool:
    return is_sensitive_name(name) or is_sensitive_value(value)


def mask(value: str | None, sensitive: bool) -> str | None:
    if value is None:
        return None
    return MASK if sensitive else value


def fingerprint(value: str, key: bytes) -> str:
    """Non-reversible keyed fingerprint for change detection."""
    digest = hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{digest[:32]}"


def redact_url_credentials(text: str) -> str:
    return re.sub(r"(://[^/\s:@]+:)[^/\s@]+@", r"\1" + MASK + "@", text)


def redact_env_list(env: list[str]) -> list[str]:
    """Redact a Docker ``Config.Env`` style list of ``KEY=VALUE`` strings."""
    out: list[str] = []
    for item in env:
        key, sep, value = item.partition("=")
        if sep and classify(key, value):
            out.append(f"{key}={MASK}")
        else:
            out.append(redact_url_credentials(item))
    return out
