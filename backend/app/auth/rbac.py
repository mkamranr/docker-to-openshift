"""Role-based access control (spec §3). Enforced in backend dependencies."""

from __future__ import annotations

from enum import Enum


class Role(str, Enum):
    PLATFORM_ADMIN = "platform_admin"
    MIGRATION_ENGINEER = "migration_engineer"
    REVIEWER = "reviewer"
    DEPLOYMENT_OPERATOR = "deployment_operator"
    AUDITOR = "auditor"
    VIEWER = "viewer"


class Perm(str, Enum):
    PROJECT_READ = "project:read"
    PROJECT_CREATE = "project:create"
    PROJECT_WRITE = "project:write"
    SOURCE_WRITE = "source:write"
    ENV_REVIEW = "environment:review"
    ENV_APPROVE = "environment:approve"
    MIGRATION_APPROVE = "migration:approve"
    SECRET_CLASSIFY = "secret:classify"
    AUDIT_READ = "audit:read"
    ADMIN_USERS = "admin:users"
    SOURCE_SERVER_MANAGE = "source_server:manage"
    SOURCE_SERVER_DISCOVER = "source_server:discover"
    DEPLOY_EXECUTE = "deploy:execute"
    LLM_ADMIN = "llm:admin"
    SETTINGS_ADMIN = "settings:admin"


ROLE_PERMISSIONS: dict[Role, frozenset[Perm]] = {
    Role.PLATFORM_ADMIN: frozenset(Perm),
    Role.MIGRATION_ENGINEER: frozenset(
        {Perm.PROJECT_READ, Perm.PROJECT_CREATE, Perm.PROJECT_WRITE, Perm.SOURCE_WRITE, Perm.ENV_REVIEW,
         Perm.SECRET_CLASSIFY, Perm.SOURCE_SERVER_DISCOVER}
    ),
    Role.REVIEWER: frozenset({Perm.PROJECT_READ, Perm.ENV_REVIEW, Perm.ENV_APPROVE, Perm.MIGRATION_APPROVE,
                                Perm.SECRET_CLASSIFY}),
    Role.DEPLOYMENT_OPERATOR: frozenset({Perm.PROJECT_READ, Perm.DEPLOY_EXECUTE}),
    Role.AUDITOR: frozenset({Perm.PROJECT_READ, Perm.AUDIT_READ}),
    Role.VIEWER: frozenset({Perm.PROJECT_READ}),
}


def has_permission(role: str, perm: Perm) -> bool:
    try:
        return perm in ROLE_PERMISSIONS[Role(role)]
    except ValueError:
        return False
