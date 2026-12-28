"""Runs the deterministic compatibility rules over an ADM snapshot (spec §9)."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from typing import Any

from app.adm import schema as adm

from .rules import RULES, Hit, ServiceContext, check_service


def finding_fingerprint(hit: Hit) -> str:
    """Stable identity of a finding across re-analysis (status carries over)."""
    return hashlib.sha256(f"{hit.rule_id}|{hit.component}|{hit.discriminator}".encode()).hexdigest()


def volume_users(model: adm.ApplicationModel) -> dict[str, list[str]]:
    users: dict[str, list[str]] = defaultdict(list)
    for name, svc in model.services.items():
        if not svc.enabled:
            continue
        for v in svc.volumes:
            if v.type == "volume" and v.source and name not in users[v.source]:
                users[v.source].append(name)
    return dict(users)


def analyze(model: adm.ApplicationModel, containers_by_service: dict[str, list[dict[str, Any]]] | None = None,
            *, target_architecture: str = "amd64") -> list[Hit]:
    """Analyze every enabled service. ``containers_by_service`` holds redacted runtime evidence."""
    containers_by_service = containers_by_service or {}
    shared = volume_users(model)
    hits: list[Hit] = []
    for name in sorted(model.services):
        svc = model.services[name]
        if not svc.enabled:
            continue
        ctx = ServiceContext(model=model, service=svc, containers=containers_by_service.get(name, []),
                             target_architecture=target_architecture, volume_users=shared)
        hits.extend(check_service(ctx))
    # Deduplicate identical identities (e.g. a capability declared twice).
    unique: dict[str, Hit] = {}
    for h in hits:
        assert h.rule_id in RULES, h.rule_id
        unique.setdefault(finding_fingerprint(h), h)
    return list(unique.values())
