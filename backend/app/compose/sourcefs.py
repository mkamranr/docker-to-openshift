"""Immutable, in-memory view of a source snapshot.

The same Compose resolver is used for uploaded files and for files read from a
Docker host through the source connector, so file access is abstracted here.
Paths are POSIX strings. Relative snapshot paths are rooted at "" (the upload
root); snapshots read from a remote host may use absolute paths.
"""

from __future__ import annotations

import posixpath
from collections.abc import Mapping


class PathOutsideRootError(ValueError):
    """Raised when a path escapes the snapshot root (path traversal)."""


def normalize_path(path: str) -> str:
    """Normalize a user/archive supplied path to a canonical POSIX form.

    Rejects traversal outside the root for relative paths.
    """
    if "\x00" in path:
        raise PathOutsideRootError("NUL byte in path")
    p = path.replace("\\", "/")
    absolute = p.startswith("/")
    norm = posixpath.normpath(p)
    if norm == ".":
        return ""
    if not absolute and (norm == ".." or norm.startswith("../")):
        raise PathOutsideRootError(f"path escapes snapshot root: {path!r}")
    return norm


class SourceFS:
    """Read-only file snapshot keyed by normalized POSIX path."""

    def __init__(self, files: Mapping[str, bytes | str]):
        self._files: dict[str, bytes] = {}
        for path, content in files.items():
            data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
            self._files[normalize_path(path)] = data

    def paths(self) -> list[str]:
        return sorted(self._files)

    def exists(self, path: str) -> bool:
        return path in self._files

    def read_bytes(self, path: str) -> bytes:
        return self._files[path]

    def read_text(self, path: str) -> str:
        return self._files[path].decode("utf-8-sig")

    @staticmethod
    def dirname(path: str) -> str:
        return posixpath.dirname(path)

    @staticmethod
    def join(base_dir: str, rel: str) -> str:
        """Resolve ``rel`` against ``base_dir``. Raises on traversal outside a relative root."""
        rel = rel.replace("\\", "/")
        if rel.startswith("/"):
            return normalize_path(rel)
        if base_dir.startswith("/"):
            return posixpath.normpath(posixpath.join(base_dir, rel))
        return normalize_path(posixpath.join(base_dir, rel) if base_dir else rel)
