"""Compose-specification variable interpolation.

Supported forms: ``$VAR``, ``${VAR}``, ``${VAR:-default}``, ``${VAR-default}``,
``${VAR:?err}``, ``${VAR?err}``, ``${VAR:+alt}``, ``${VAR+alt}`` and the ``$$``
escape. Defaults/alternatives may themselves contain interpolation.

Every lookup is recorded so callers can report provenance and unresolved
variables instead of silently substituting blanks.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


@dataclass(frozen=True)
class LookupHit:
    value: str
    source: str  # human-readable origin, e.g. ".env:3" or "invocation override"


Lookup = Callable[[str], "LookupHit | None"]


@dataclass
class VariableReference:
    name: str
    operator: str | None  # None, ":-", "-", ":?", "?", ":+", "+"
    found: bool
    source: str | None
    used_fallback: bool


@dataclass
class InterpolationIssue:
    kind: str  # "unset" | "required" | "syntax"
    variable: str | None
    message: str


@dataclass
class InterpolationResult:
    value: str
    references: list[VariableReference] = field(default_factory=list)
    issues: list[InterpolationIssue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not any(i.kind in ("required", "syntax") for i in self.issues)


def _find_closing_brace(text: str, start: int) -> int:
    """Return index of the ``}`` matching the ``${`` whose body starts at ``start``."""
    depth = 1
    i = start
    while i < len(text):
        if text.startswith("$$", i):
            i += 2
            continue
        if text.startswith("${", i):
            depth += 1
            i += 2
            continue
        if text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def interpolate(text: str, lookup: Lookup) -> InterpolationResult:
    result = InterpolationResult(value="")
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch != "$":
            out.append(ch)
            i += 1
            continue
        if i + 1 >= n:
            out.append("$")
            i += 1
            continue
        nxt = text[i + 1]
        if nxt == "$":
            out.append("$")
            i += 2
            continue
        if nxt == "{":
            end = _find_closing_brace(text, i + 2)
            if end < 0:
                result.issues.append(
                    InterpolationIssue("syntax", None, f"unterminated '${{' in {text!r}")
                )
                out.append(text[i:])
                break
            out.append(_expand_braced(text[i + 2 : end], lookup, result))
            i = end + 1
            continue
        m = _NAME_RE.match(text, i + 1)
        if m:
            name = m.group(0)
            out.append(_expand_simple(name, None, None, lookup, result))
            i = m.end()
            continue
        # A lone '$' followed by something that is not a name: keep literally.
        out.append("$")
        i += 1
    result.value = "".join(out)
    return result


def _expand_braced(body: str, lookup: Lookup, result: InterpolationResult) -> str:
    m = _NAME_RE.match(body)
    if not m:
        result.issues.append(InterpolationIssue("syntax", None, f"invalid substitution '${{{body}}}'"))
        return ""
    name = m.group(0)
    rest = body[m.end() :]
    if not rest:
        return _expand_simple(name, None, None, lookup, result)
    for op in (":-", ":?", ":+", "-", "?", "+"):
        if rest.startswith(op):
            return _expand_simple(name, op, rest[len(op) :], lookup, result)
    result.issues.append(InterpolationIssue("syntax", name, f"invalid substitution '${{{body}}}'"))
    return ""


def _expand_simple(
    name: str,
    op: str | None,
    word: str | None,
    lookup: Lookup,
    result: InterpolationResult,
) -> str:
    hit = lookup(name)
    is_set = hit is not None
    value = hit.value if hit else ""
    non_empty = is_set and value != ""

    def expand_word() -> str:
        sub = interpolate(word or "", lookup)
        result.references.extend(sub.references)
        result.issues.extend(sub.issues)
        return sub.value

    ref = VariableReference(name, op, is_set, hit.source if hit else None, used_fallback=False)
    result.references.append(ref)

    if op is None:
        if not is_set:
            result.issues.append(
                InterpolationIssue("unset", name, f"variable {name} is not set; defaults to blank")
            )
        return value
    if op in (":-", "-"):
        use_default = (not non_empty) if op == ":-" else (not is_set)
        if use_default:
            ref.used_fallback = True
            return expand_word()
        return value
    if op in (":?", "?"):
        missing = (not non_empty) if op == ":?" else (not is_set)
        if missing:
            ref.used_fallback = True
            msg = expand_word() or f"required variable {name} is missing a value"
            result.issues.append(InterpolationIssue("required", name, msg))
            return ""
        return value
    # ":+" / "+"
    use_alt = non_empty if op == ":+" else is_set
    if use_alt:
        ref.used_fallback = True
        return expand_word()
    return ""
