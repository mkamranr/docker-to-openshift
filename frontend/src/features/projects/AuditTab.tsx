import { Badge, Card, ErrorBanner, Spinner, Table, useLoad } from "../../components/ui";
import { api } from "../../services/api";
import type { Page } from "../../services/types";

interface AuditItem {
  id: string;
  timestamp: string;
  username: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  result: string;
  correlation_id: string | null;
  details: unknown;
}

export function AuditTab({ projectId }: { projectId: string }) {
  const { data, error, loading } = useLoad(() => api.get<Page<AuditItem>>(`/projects/${projectId}/audit?limit=200`), [projectId]);
  return (
    <Card title={`Audit log${data ? ` (${data.total})` : ""}`}>
      <ErrorBanner error={error} />
      {loading ? <Spinner /> : (
        <Table head={["Time", "User", "Action", "Result", "Details"]} empty="No audit events">
          {(data?.items ?? []).map((a) => (
            <tr key={a.id}>
              <td className="whitespace-nowrap px-2 py-1.5 text-xs">{new Date(a.timestamp).toLocaleString()}</td>
              <td className="px-2 py-1.5">{a.username}</td>
              <td className="px-2 py-1.5 font-mono text-xs">{a.action}</td>
              <td className="px-2 py-1.5"><Badge tone={a.result === "success" ? "ok" : "failed"}>{a.result}</Badge></td>
              <td className="px-2 py-1.5"><code className="break-all text-xs text-slate-600">{JSON.stringify(a.details)}</code></td>
            </tr>
          ))}
        </Table>
      )}
    </Card>
  );
}
