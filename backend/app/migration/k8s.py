"""Kubernetes naming and quantity helpers (pure functions, no I/O).

Conversions are exact or refuse: a value that cannot be converted without guessing returns None,
and the caller records a planner note instead of inventing a value.
"""

from __future__ import annotations

import re

DNS1123_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
DNS1123_SUBDOMAIN = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
ENV_KEY = re.compile(r"^[-._a-zA-Z0-9]+$")  # valid ConfigMap/Secret data key
PORT_NAME = re.compile(r"^[a-z0-9]([-a-z0-9]{0,13}[a-z0-9])?$")  # IANA_SVC_NAME: <= 15 chars
_BINARY = {"": 1, "b": 1, "k": 1024, "kb": 1024, "m": 1024 ** 2, "mb": 1024 ** 2, "g": 1024 ** 3, "gb": 1024 ** 3,
           "t": 1024 ** 4, "tb": 1024 ** 4}
_DURATION_PART = re.compile(r"(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)")
_DURATION_UNIT = {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "ms": 1e-3, "s": 1.0, "m": 60.0, "h": 3600.0}


def dns_label(name: str, max_len: int = 63) -> str:
    """Lowercase DNS-1123 label derived from a Compose name (`my_api` -> `my-api`)."""
    s = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")
    s = re.sub(r"-{2,}", "-", s)[:max_len].strip("-")
    return s or "x"


def is_label(name: str | None) -> bool:
    return bool(name) and bool(DNS1123_LABEL.match(name or ""))


def memory_quantity(value: str | int | None) -> str | None:
    """Compose memory (`512m`, `1g`, `1073741824`) -> Kubernetes quantity (`512Mi`, `1Gi`). Units are binary."""
    if value is None:
        return None
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([a-zA-Z]*)\s*", str(value))
    if not m or m.group(2).lower() not in _BINARY:
        return None
    total = float(m.group(1)) * _BINARY[m.group(2).lower()]
    if total <= 0 or total != int(total):
        return None
    n = int(total)
    for suffix, factor in (("Ti", 1024 ** 4), ("Gi", 1024 ** 3), ("Mi", 1024 ** 2), ("Ki", 1024)):
        if n % factor == 0:
            return f"{n // factor}{suffix}"
    return str(n)


def cpu_quantity(value: str | int | float | None) -> str | None:
    """Compose CPUs (`0.5`, `2`) -> Kubernetes CPU (`500m`, `2`)."""
    if value is None:
        return None
    try:
        cpus = float(str(value).strip())
    except ValueError:
        return None
    if cpus <= 0:
        return None
    milli = round(cpus * 1000)
    if milli == 0:
        return None
    return str(milli // 1000) if milli % 1000 == 0 else f"{milli}m"


def duration_seconds(value: str | None) -> int | None:
    """Compose/Go duration (`30s`, `1m30s`, `500ms`) -> whole seconds (rounded up, min 1)."""
    if not value:
        return None
    s = str(value).strip()
    pos, total = 0, 0.0
    for m in _DURATION_PART.finditer(s):
        if m.start() != pos:
            return None
        total += float(m.group(1)) * _DURATION_UNIT[m.group(2)]
        pos = m.end()
    if pos != len(s) or pos == 0:
        return None
    whole = int(total)
    return max(1, whole + (1 if total > whole else 0))


def port_name(port: int, protocol: str) -> str:
    return f"{protocol.lower()}-{port}"[:15]
