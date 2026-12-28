"""Compose-specification-aware merging of service definitions.

Implements the rules of the Compose "merge" specification rather than a naive
recursive dict update:

* Mappings are merged recursively.
* Sequences are appended (with de-duplication for set-like attributes).
* ``command``, ``entrypoint`` and ``healthcheck.test`` are replaced.
* ``ports``, ``volumes``, ``secrets``, ``configs`` and ``devices`` are merged by
  their unique key (target path / port definition).
* ``environment``, ``labels``, ``annotations``, ``extra_hosts``, ``sysctls``,
  ``depends_on`` and ``networks`` accept list or mapping syntax and are merged
  as mappings.
* ``!reset`` removes an inherited value; ``!override`` replaces it.
"""

from __future__ import annotations

import copy
from typing import Any

from .yaml_loader import LocDict, LocList, Override, Reset

REPLACE_KEYS = {"command", "entrypoint"}
SET_LIKE_SEQUENCES = {
    "cap_add", "cap_drop", "dns", "dns_opt", "dns_search", "env_file", "expose",
    "external_links", "group_add", "links", "profiles", "security_opt", "tmpfs",
}
KEYED_SEQUENCES = {"ports", "volumes", "secrets", "configs", "devices"}
MAPPING_LIKE = {"environment", "labels", "annotations", "extra_hosts", "sysctls", "depends_on", "networks"}


def scalar_to_str(value: Any) -> str | None:
    """Convert a YAML scalar into the string Compose would pass on."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def to_plain(value: Any) -> Any:
    """Strip location metadata and tag wrappers, producing JSON-friendly data."""
    if isinstance(value, Override):
        return to_plain(value.value)
    if isinstance(value, Reset):
        return None
    if isinstance(value, dict):
        return {str(k): to_plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [to_plain(v) for v in value]
    return value


def normalize_mapping_like(key: str, value: Any) -> LocDict:
    """Convert list syntax to mapping syntax, keeping per-entry line numbers."""
    out = LocDict()
    if isinstance(value, dict):
        out.line = getattr(value, "line", None)
        lines = getattr(value, "key_lines", {})
        for k, v in value.items():
            if key in ("environment", "labels", "annotations", "extra_hosts", "sysctls"):
                out[str(k)] = scalar_to_str(v) if not isinstance(v, (Reset, Override)) else v
            else:
                out[str(k)] = v
            out.key_lines[str(k)] = lines.get(k)
        return out
    if isinstance(value, list):
        out.line = getattr(value, "line", None)
        item_lines = getattr(value, "item_lines", [])
        for idx, item in enumerate(value):
            line = item_lines[idx] if idx < len(item_lines) else None
            item_s = scalar_to_str(item) or ""
            if key in ("depends_on", "networks"):
                out[item_s] = None if key == "networks" else LocDict({"condition": "service_started"})
            elif key == "extra_hosts":
                sep = "=" if "=" in item_s else ":"
                host, _, ip = item_s.partition(sep)
                out[host] = ip
            else:
                name, sep, val = item_s.partition("=")
                out[name] = val if sep else None
            out.key_lines[list(out.keys())[-1]] = line
        return out
    if value is None:
        return out
    raise ValueError(f"'{key}' must be a mapping or a list")


def _port_key(item: Any) -> str:
    if isinstance(item, dict):
        return "|".join(
            str(item.get(k, "")) for k in ("host_ip", "published", "target", "protocol", "mode")
        )
    s = str(item)
    if "/" not in s:
        s += "/tcp"
    return s


def _split_volume(s: str) -> list[str]:
    # Avoid splitting Windows drive letters like C:\data:/data
    parts = s.split(":")
    if len(parts) >= 2 and len(parts[0]) == 1 and parts[1].startswith(("\\", "/")):
        parts = [parts[0] + ":" + parts[1], *parts[2:]]
    return parts


def _target_key(attr: str, item: Any) -> str:
    if isinstance(item, dict):
        return str(item.get("target") or item.get("source") or item)
    s = str(item)
    if attr in ("secrets", "configs"):
        return s
    parts = _split_volume(s)
    return parts[1] if len(parts) >= 2 else parts[0]


def unique_key(attr: str, item: Any) -> str:
    if attr == "ports":
        return _port_key(item)
    return _target_key(attr, item)


def _as_list(value: Any) -> LocList:
    if isinstance(value, list):
        return value if isinstance(value, LocList) else LocList(value)
    out = LocList([value])
    out.item_lines = [None]
    return out


def merge_values(attr: str, base: Any, override: Any, path: str = "") -> Any:
    """Merge ``override`` onto ``base`` for attribute ``attr`` (spec rules)."""
    full = f"{path}.{attr}" if path else attr
    if isinstance(override, Reset):
        return Reset()
    if isinstance(override, Override):
        return copy.deepcopy(override.value)
    if base is None or isinstance(base, Reset):
        return copy.deepcopy(override)

    if attr in REPLACE_KEYS or full == "healthcheck.test":
        return copy.deepcopy(override)

    if attr in MAPPING_LIKE and not path:
        merged = normalize_mapping_like(attr, base)
        ov = normalize_mapping_like(attr, override)
        for k, v in ov.items():
            if isinstance(v, Reset):
                merged.pop(k, None)
                continue
            if attr in ("depends_on", "networks") and isinstance(merged.get(k), dict) and isinstance(v, dict):
                merged[k] = merge_mapping(merged[k], v, full)
            else:
                merged[k] = v.value if isinstance(v, Override) else v
            merged.key_lines[k] = ov.key_lines.get(k)
        return merged

    if attr == "build" and not path:
        b = LocDict({"context": base}) if isinstance(base, str) else base
        o = LocDict({"context": override}) if isinstance(override, str) else override
        return merge_mapping(b, o, full)

    if isinstance(base, dict) and isinstance(override, dict):
        return merge_mapping(base, override, full)

    if attr in KEYED_SEQUENCES and not path:
        b, o = _as_list(base), _as_list(override)
        result = LocList()
        index: dict[str, int] = {}
        for src in (b, o):
            for i, item in enumerate(src):
                line = src.item_lines[i] if i < len(src.item_lines) else None
                key = unique_key(attr, item)
                if key in index:
                    result[index[key]] = copy.deepcopy(item)
                    result.item_lines[index[key]] = line
                else:
                    index[key] = len(result)
                    result.append(copy.deepcopy(item))
                    result.item_lines.append(line)
        return result

    if isinstance(base, list) or isinstance(override, list) or attr in SET_LIKE_SEQUENCES:
        b, o = _as_list(base), _as_list(override)
        result = LocList()
        seen: set[str] = set()
        dedupe = attr in SET_LIKE_SEQUENCES
        for src in (b, o):
            for i, item in enumerate(src):
                marker = repr(to_plain(item))
                if dedupe and marker in seen:
                    continue
                seen.add(marker)
                result.append(copy.deepcopy(item))
                result.item_lines.append(src.item_lines[i] if i < len(src.item_lines) else None)
        return result

    return copy.deepcopy(override)


def merge_mapping(base: dict, override: dict, path: str = "") -> LocDict:
    result = LocDict()
    result.line = getattr(base, "line", None)
    base_lines = getattr(base, "key_lines", {})
    ov_lines = getattr(override, "key_lines", {})
    for k, v in base.items():
        result[k] = copy.deepcopy(v)
        result.key_lines[k] = base_lines.get(k)
    for k, v in override.items():
        if k in result:
            merged = merge_values(k, result[k], v, path)
        else:
            merged = copy.deepcopy(v.value) if isinstance(v, Override) else copy.deepcopy(v)
        if isinstance(merged, Reset):
            result.pop(k, None)
            result.key_lines.pop(k, None)
            continue
        result[k] = merged
        result.key_lines[k] = ov_lines.get(k)
    return result
