"""Parser for Compose ``.env`` / ``env_file`` files (dotenv format).

Rules (aligned with Compose's dotenv implementation):

* Blank lines and lines starting with ``#`` are ignored.
* Optional ``export`` prefix.
* ``KEY=VAL``; whitespace around ``=`` and the unquoted value is trimmed.
* Unquoted values: inline comment starts at `` #``; interpolation applies.
* Single-quoted values are literal (no escapes, no interpolation).
* Double-quoted values support ``\\n \\r \\t \\\\ \\" \\$`` escapes and
  interpolation; they may span multiple lines.
* ``KEY`` with no ``=`` is a *bare key*: its value is taken from the lookup
  environment, or the key is omitted when not found.
* ``KEY=`` yields an empty string (set but empty).

Interpolation within a file sees keys defined earlier in the same file first,
then the provided fallback lookup.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .interpolation import InterpolationIssue, LookupHit, Lookup, VariableReference, interpolate

_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]*$")


@dataclass
class EnvFileEntry:
    key: str
    raw_value: str | None  # None for bare keys
    value: str | None  # None when a bare key could not be resolved
    line: int
    quote: str | None  # "'", '"' or None
    is_bare: bool = False
    bare_source: str | None = None
    references: list[VariableReference] = field(default_factory=list)
    issues: list[InterpolationIssue] = field(default_factory=list)


@dataclass
class EnvFileParseError:
    line: int
    message: str


@dataclass
class ParsedEnvFile:
    path: str
    entries: list[EnvFileEntry]
    errors: list[EnvFileParseError]

    def as_dict(self) -> dict[str, str]:
        """Last definition wins within a single file (dotenv semantics)."""
        out: dict[str, str] = {}
        for e in self.entries:
            if e.value is not None:
                out[e.key] = e.value
        return out


_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "$": "$$"}


def _unescape_double(s: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s) and s[i + 1] in _ESCAPES:
            out.append(_ESCAPES[s[i + 1]])
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def parse_env_file(path: str, text: str, fallback: Lookup | None = None) -> ParsedEnvFile:
    entries: list[EnvFileEntry] = []
    errors: list[EnvFileParseError] = []
    local: dict[str, tuple[str, int]] = {}

    def lookup(name: str) -> LookupHit | None:
        if name in local:
            val, ln = local[name]
            return LookupHit(val, f"{path}:{ln}")
        return fallback(name) if fallback else None

    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        line_no = idx + 1
        raw = lines[idx]
        idx += 1
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export ") or stripped.startswith("export\t"):
            stripped = stripped[len("export") :].lstrip()

        if "=" not in stripped:
            key = stripped.split("#", 1)[0].strip()
            if not _KEY_RE.match(key):
                errors.append(EnvFileParseError(line_no, f"invalid line: {stripped[:40]!r}"))
                continue
            hit = fallback(key) if fallback else None
            entries.append(
                EnvFileEntry(
                    key=key,
                    raw_value=None,
                    value=hit.value if hit else None,
                    line=line_no,
                    quote=None,
                    is_bare=True,
                    bare_source=hit.source if hit else None,
                )
            )
            if hit:
                local[key] = (hit.value, line_no)
            continue

        key, _, rest = stripped.partition("=")
        key = key.strip()
        if not _KEY_RE.match(key):
            errors.append(EnvFileParseError(line_no, f"invalid variable name {key!r}"))
            continue
        rest = rest.lstrip()
        quote: str | None = None
        if rest[:1] in ("'", '"'):
            quote = rest[0]
            body = rest[1:]
            # Find closing quote, possibly on later lines.
            collected = body
            while True:
                close = _find_close(collected, quote)
                if close >= 0:
                    raw_value = collected[:close]
                    break
                if idx >= len(lines):
                    errors.append(EnvFileParseError(line_no, f"unterminated quoted value for {key}"))
                    raw_value = None
                    break
                collected += "\n" + lines[idx]
                idx += 1
            if raw_value is None:
                continue
        else:
            value_part = rest
            comment = re.search(r"\s#", value_part)
            if comment:
                value_part = value_part[: comment.start()]
            raw_value = value_part.strip()

        if quote == "'":
            entry = EnvFileEntry(key, raw_value, raw_value, line_no, quote)
        else:
            text_value = _unescape_double(raw_value) if quote == '"' else raw_value
            res = interpolate(text_value, lookup)
            entry = EnvFileEntry(
                key, raw_value, res.value, line_no, quote, references=res.references, issues=res.issues
            )
        entries.append(entry)
        local[key] = (entry.value or "", line_no)

    return ParsedEnvFile(path=path, entries=entries, errors=errors)


def _find_close(s: str, quote: str) -> int:
    i = 0
    while i < len(s):
        if quote == '"' and s[i] == "\\":
            i += 2
            continue
        if s[i] == quote:
            return i
        i += 1
    return -1
