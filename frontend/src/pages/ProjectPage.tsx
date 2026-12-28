import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useAuth } from "../app/auth";
import { ErrorBanner, Icon, PageHeader, Spinner, Tabs, useLoad } from "../components/ui";
import { CompatibilityTab } from "../features/analysis/CompatibilityTab";
import { RuntimeComparisonTab } from "../features/analysis/RuntimeComparisonTab";
import { EnvironmentTab } from "../features/environment/EnvironmentTab";
import { AuditTab } from "../features/projects/AuditTab";
import { ContainersTab } from "../features/projects/ContainersTab";
import { InvocationsTab } from "../features/projects/InvocationsTab";
import { MigrationsTab } from "../features/migrations/MigrationsTab";
import { JobsTab } from "../features/projects/JobsTab";
import { SourcesTab } from "../features/sources/SourcesTab";
import { api } from "../services/api";
import type { Project } from "../services/types";

type Tab = "sources" | "invocations" | "environment" | "containers" | "runtime" | "compatibility" | "migrations" | "jobs" | "audit";

export function ProjectPage() {
  const { projectId = "" } = useParams();
  const { can } = useAuth();
  const [tab, setTab] = useState<Tab>("sources");
  const { data: project, error, loading } = useLoad(() => api.get<Project>(`/projects/${projectId}`), [projectId]);

  if (loading) return <Spinner />;
  if (!project) return <ErrorBanner error={error} />;

  const tabs: { id: Tab; label: string }[] = [
    { id: "sources", label: "Source files" },
    { id: "invocations", label: "Compose invocations" },
    { id: "environment", label: "Environment" },
    { id: "containers", label: "Containers & groups" },
    { id: "runtime", label: "Runtime vs declared" },
    { id: "compatibility", label: "Compatibility" },
    { id: "migrations", label: "Migrations" },
    { id: "jobs", label: "Jobs" },
    ...(can("audit:read") ? [{ id: "audit" as Tab, label: "Audit" }] : []),
  ];

  return (
    <div>
      <PageHeader title={project.name} description={project.description || undefined}
        eyebrow={<><Link to="/projects" className="hover:text-indigo-600">Projects</Link>
          <Icon name="chevronRight" className="h-3 w-3 text-slate-400" /><span className="text-slate-700">{project.name}</span></>} />
      <Tabs tabs={tabs} active={tab} onChange={setTab} />
      {tab === "sources" && <SourcesTab projectId={projectId} />}
      {tab === "invocations" && <InvocationsTab projectId={projectId} />}
      {tab === "environment" && <EnvironmentTab projectId={projectId} />}
      {tab === "containers" && <ContainersTab projectId={projectId} />}
      {tab === "runtime" && <RuntimeComparisonTab projectId={projectId} />}
      {tab === "compatibility" && <CompatibilityTab projectId={projectId} />}
      {tab === "migrations" && <MigrationsTab projectId={projectId} />}
      {tab === "jobs" && <JobsTab projectId={projectId} />}
      {tab === "audit" && <AuditTab projectId={projectId} />}
    </div>
  );
}
