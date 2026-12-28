import { useState } from "react";
import { useAuth } from "../../app/auth";
import { JobProgress } from "../../components/JobProgress";
import { Badge, Button, Card, ErrorBanner, Spinner, Table, useLoad } from "../../components/ui";
import { api } from "../../services/api";
import type { Job } from "../../services/types";

const TONE: Record<Job["status"], string> = {
  queued: "draft", running: "needs_review", succeeded: "ok", failed: "failed", cancelled: "exited",
};

/** Persistent job journal for the project: inspect, follow, cancel and retry (spec acceptance #19). */
export function JobsTab({ projectId }: { projectId: string }) {
  const { can } = useAuth();
  const jobs = useLoad(() => api.get<Job[]>(`/projects/${projectId}/jobs?limit=100`), [projectId]);
  const [selected, setSelected] = useState<Job | null>(null);

  return (
    <div className="space-y-4">
      <Card title="Background jobs" actions={<Button variant="ghost" onClick={() => void jobs.reload()}>Refresh</Button>}>
        <ErrorBanner error={jobs.error} />
        {jobs.loading ? <Spinner /> : (
          <Table head={["Job", "Status", "Progress", "Submitted", "Finished", "Details", ""]} empty="No jobs yet">
            {(jobs.data ?? []).map((j) => (
              <tr key={j.id} className={selected?.id === j.id ? "bg-indigo-50/50" : ""}>
                <td className="px-2 py-1.5">{j.title}{j.retry_of && <span className="ml-1 text-xs text-slate-500">(retry)</span>}</td>
                <td className="px-2 py-1.5"><Badge tone={TONE[j.status]}>{j.status}</Badge></td>
                <td className="px-2 py-1.5 text-xs">{j.progress}%</td>
                <td className="px-2 py-1.5 text-xs">{j.created_at ? new Date(j.created_at).toLocaleString() : "—"}</td>
                <td className="px-2 py-1.5 text-xs">{j.finished_at ? new Date(j.finished_at).toLocaleString() : "—"}</td>
                <td className="px-2 py-1.5 text-xs text-slate-600">{j.status === "failed" ? `${j.error_code}: ${j.error_message}` : j.message}</td>
                <td className="px-2 py-1.5"><Button variant="ghost" onClick={() => setSelected(j)}>Open</Button></td>
              </tr>
            ))}
          </Table>
        )}
      </Card>
      {selected && (
        <Card title="Job detail" actions={<Button variant="ghost" onClick={() => setSelected(null)}>Close</Button>}>
          <JobProgress key={selected.id} job={selected} canControl={can("source:write")}
            onFinished={() => void jobs.reload()}
            onRetried={(j) => { setSelected(j); void jobs.reload(); }} />
          {selected.result && selected.status === "succeeded" && (
            <details className="mt-2">
              <summary className="cursor-pointer text-xs text-slate-600">Result</summary>
              <pre className="mt-1 max-h-64 overflow-auto rounded bg-slate-50 p-2 text-xs">{JSON.stringify(selected.result, null, 2)}</pre>
            </details>
          )}
        </Card>
      )}
    </div>
  );
}
