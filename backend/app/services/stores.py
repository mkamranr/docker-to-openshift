"""Encrypted secret store and content-addressed, encrypted artifact store."""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

from sqlalchemy.orm import Session

from app.core.redaction import fingerprint
from app.core.security import Crypto
from app.models.entities import SecretValue


class SecretStore:
    """Stores sensitive values encrypted; returns opaque references."""

    def __init__(self, db: Session, crypto: Crypto, project_id: uuid.UUID | None):
        self.db = db
        self.crypto = crypto
        self.project_id = project_id

    def put(self, context: str, value: str) -> str:
        row = SecretValue(
            project_id=self.project_id,
            context=context[:512],
            ciphertext=self.crypto.encrypt(value.encode("utf-8")),
            fingerprint=fingerprint(value, self.crypto.fingerprint_key),
        )
        self.db.add(row)
        self.db.flush()
        return str(row.id)

    __call__ = put  # usable directly as an ADM SecretSink

    def get(self, ref: str) -> str:
        row = self.db.get(SecretValue, uuid.UUID(ref))
        if row is None or (self.project_id and row.project_id != self.project_id):
            raise KeyError(ref)
        return self.crypto.decrypt(row.ciphertext).decode("utf-8")


class ArtifactStore:
    """Content-addressed store. Every blob is encrypted at rest because source
    files (Compose, .env, inspect output) can contain credentials."""

    def __init__(self, root: Path, crypto: Crypto):
        self.root = Path(root)
        self.crypto = crypto

    def _path(self, digest: str) -> Path:
        return self.root / digest[:2] / digest[2:4] / f"{digest}.enc"

    def put(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        path = self._path(digest)
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_bytes(self.crypto.encrypt(data))
            tmp.replace(path)
        return digest

    def get(self, digest: str) -> bytes:
        data = self.crypto.decrypt(self._path(digest).read_bytes())
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"artifact {digest} failed integrity check")
        return data
