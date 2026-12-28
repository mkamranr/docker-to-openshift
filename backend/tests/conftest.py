from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from app.compose.sourcefs import SourceFS

FIXTURES = Path(__file__).resolve().parents[2] / "shared" / "fixtures"


def load_fixture_dir(name: str) -> dict[str, bytes]:
    root = FIXTURES / name
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


@pytest.fixture
def demo_fs() -> SourceFS:
    return SourceFS(load_fixture_dir("demo-project"))


def make_fs(files: dict[str, str]) -> SourceFS:
    return SourceFS({k: textwrap.dedent(v).lstrip("\n") for k, v in files.items()})
