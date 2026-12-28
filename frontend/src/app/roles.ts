import type { Role } from "../services/types";

/** Role names and plain-language summaries (mirrors backend/app/auth/rbac.py; the backend always enforces). */
export const ROLE_INFO: Record<Role, { label: string; description: string }> = {
  platform_admin: {
    label: "Platform admin",
    description: "Everything, including users, Active Directory, AI providers and platform settings.",
  },
  migration_engineer: {
    label: "Migration engineer",
    description: "Discovers source servers, creates projects and runs migrations.",
  },
  reviewer: {
    label: "Reviewer",
    description: "Reviews environment findings and approves generated manifests.",
  },
  deployment_operator: {
    label: "Deployment operator",
    description: "Runs approved deployments; reads the projects they belong to.",
  },
  auditor: {
    label: "Auditor",
    description: "Reads every project and the audit log; cannot change anything.",
  },
  viewer: {
    label: "Viewer",
    description: "Reads the projects they belong to. Default for new directory users.",
  },
};

export const ROLES = Object.keys(ROLE_INFO) as Role[];

export const roleLabel = (r: string) => ROLE_INFO[r as Role]?.label ?? r;
