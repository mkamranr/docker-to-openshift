"""Migration state machine (spec §14.2). The only code allowed to change `Migration.state`.

Transitions not listed in TRANSITIONS raise TransitionError, whatever the caller (UI action, job,
API). Every transition is appended to `state_history` with the actor and reason.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

FORWARD = [
    "DRAFT", "SOURCE_IMPORTED", "SOURCE_ANALYZED", "CONFIGURATION_REVIEW", "COMPATIBILITY_REVIEW", "PLAN_READY",
    "MANIFESTS_GENERATED", "VALIDATED", "AWAITING_APPROVAL", "APPROVED", "IMAGE_TRANSFER", "IMAGE_VERIFIED",
    "DEPLOYING", "VERIFYING", "COMPLETED",
]
ALTERNATIVE = ["BLOCKED", "FAILED", "CANCELLED", "ROLLBACK_PENDING", "ROLLED_BACK"]
STATES = FORWARD + ALTERNATIVE
TERMINAL = {"COMPLETED", "CANCELLED", "ROLLED_BACK"}
# States in which the plan/manifests may still change; evidence regressions are applied automatically here.
PLANNING = FORWARD[:FORWARD.index("APPROVED")]
_RANK = {s: i for i, s in enumerate(FORWARD)}

TRANSITIONS: dict[str, set[str]] = {s: set() for s in STATES}
for a, b in zip(FORWARD, FORWARD[1:]):
    TRANSITIONS[a].add(b)
# Evidence regressions while planning: approval revoked, findings reopened, plan edited, manifests stale.
for s in PLANNING[PLANNING.index("COMPATIBILITY_REVIEW"):]:
    TRANSITIONS[s].add("CONFIGURATION_REVIEW")
for s in PLANNING[PLANNING.index("PLAN_READY"):]:
    TRANSITIONS[s].add("COMPATIBILITY_REVIEW")
for s in PLANNING[PLANNING.index("VALIDATED"):]:
    TRANSITIONS[s].add("MANIFESTS_GENERATED")  # regenerated manifests need validation again
for s in PLANNING:
    TRANSITIONS[s].add("BLOCKED")
TRANSITIONS["BLOCKED"] |= {"SOURCE_IMPORTED"}  # rebase onto the newest snapshot
TRANSITIONS["AWAITING_APPROVAL"] |= {"VALIDATED"}  # approval rejected or withdrawn
# Execution failures and rollback (Phases 4-6 drive these).
for s in ("IMAGE_TRANSFER", "IMAGE_VERIFIED", "DEPLOYING", "VERIFYING"):
    TRANSITIONS[s] |= {"FAILED", "ROLLBACK_PENDING"}
TRANSITIONS["FAILED"] |= {"ROLLBACK_PENDING", "APPROVED"}
TRANSITIONS["ROLLBACK_PENDING"] |= {"ROLLED_BACK", "FAILED"}
for s in STATES:
    if s not in TERMINAL:
        TRANSITIONS[s].add("CANCELLED")


class TransitionError(Exception):
    def __init__(self, current: str, target: str):
        super().__init__(f"transition {current} -> {target} is not allowed")
        self.current, self.target = current, target


def rank(state: str) -> int:
    """Position in the forward chain (-1 for alternative states)."""
    return _RANK.get(state, -1)


def can(current: str, target: str) -> bool:
    return target in TRANSITIONS.get(current, set())


def transition(migration: Any, target: str, *, actor: str | None, reason: str) -> dict[str, Any]:
    current = migration.state
    if not can(current, target):
        raise TransitionError(current, target)
    entry = {"at": datetime.now(timezone.utc).isoformat(), "from": current, "to": target, "by": actor,
             "reason": reason}
    migration.state = target
    migration.state_history = [*(migration.state_history or []), entry]
    if target != "BLOCKED":
        migration.blocked_reason = None
    return entry
