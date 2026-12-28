from __future__ import annotations

import pytest

from app.compose.dotenv import parse_env_file
from app.compose.interpolation import LookupHit, interpolate


def env(**values: str):
    return lambda n: LookupHit(values[n], "test") if n in values else None


@pytest.mark.parametrize(
    ("text", "values", "expected"),
    [
        ("$A", {"A": "x"}, "x"),
        ("${A}", {"A": "x"}, "x"),
        ("pre-${A}-post", {"A": "x"}, "pre-x-post"),
        ("${A:-d}", {}, "d"),
        ("${A:-d}", {"A": ""}, "d"),
        ("${A-d}", {"A": ""}, ""),
        ("${A-d}", {}, "d"),
        ("${A:+alt}", {"A": "x"}, "alt"),
        ("${A:+alt}", {"A": ""}, ""),
        ("${A+alt}", {"A": ""}, "alt"),
        ("$$A", {"A": "x"}, "$A"),
        ("${A:-${B:-deep}}", {}, "deep"),
        ("${A:-${B}}", {"B": "b"}, "b"),
        ("cost $5", {}, "cost $5"),
    ],
)
def test_interpolation_forms(text, values, expected):
    assert interpolate(text, env(**values)).value == expected


def test_unset_variable_is_reported_not_silent():
    r = interpolate("${MISSING}", env())
    assert r.value == ""
    assert [i.kind for i in r.issues] == ["unset"]
    assert r.references[0].found is False


@pytest.mark.parametrize("text", ["${A:?must be set}", "${A?must be set}"])
def test_required_variable_error(text):
    r = interpolate(text, env())
    assert not r.ok
    assert r.issues[0].kind == "required"
    assert "must be set" in r.issues[0].message


def test_required_colon_rejects_empty_but_plain_accepts_empty():
    assert not interpolate("${A:?x}", env(A="")).ok
    assert interpolate("${A?x}", env(A="")).ok


def test_syntax_error():
    assert interpolate("${A", env()).issues[0].kind == "syntax"
    assert interpolate("${1A}", env()).issues[0].kind == "syntax"


def test_dotenv_parsing_rules():
    text = (
        "# comment\n"
        "\n"
        "export A=1\n"
        "B = spaced value  # trailing comment\n"
        "C='literal ${A} #notcomment'\n"
        'D="double ${A}\\nnext"\n'
        "E=\n"
        "F\n"
        "G=${A}-${UNKNOWN:-dflt}\n"
        'H="multi\n'
        'line"\n'
        "A=2\n"
    )
    parsed = parse_env_file("x.env", text, env(F="from-shell"))
    by = {e.key: e for e in parsed.entries}
    assert by["B"].value == "spaced value"
    assert by["C"].value == "literal ${A} #notcomment"
    assert by["D"].value == "double 1\nnext"
    assert by["E"].value == ""
    assert by["F"].is_bare and by["F"].value == "from-shell"
    assert by["G"].value == "1-dflt"
    assert by["H"].value == "multi\nline"
    assert by["H"].line == 10
    assert parsed.as_dict()["A"] == "2"  # last wins within one file
    assert by["B"].line == 4
    assert not parsed.errors


def test_dotenv_bare_key_missing_is_unresolved():
    parsed = parse_env_file("x.env", "ONLY_IN_SHELL\n", env())
    assert parsed.entries[0].value is None


def test_dotenv_invalid_line_reported():
    parsed = parse_env_file("x.env", "not valid line here\n1BAD=x\n", env())
    assert len(parsed.errors) == 2
