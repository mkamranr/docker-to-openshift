import { useCallback, useState } from "react";
import { useAuth } from "../../app/auth";
import { JobProgress } from "../../components/JobProgress";
import { Badge, Button, Card, ErrorBanner, Notice, Spinner, Table, useAction, useLoad } from "../../components/ui";
import { api } from "../../services/api";
import { isTerminal, submitJob } from "../../services/jobs";
import type { CheckRowStatus, CheckStatus, ComposeConfigCheck, Job } from "../../services/types";

const CHECK_TONE: Record<CheckStatus, string> = {
  match: "match", differences: "needs_review", partial: "needs_review", unavailable: "info", failed: "failed",
};
const ROW_TONE: Record<CheckRowStatus, string> = {
  match: "match", differs: "unresolved", platform_only: "needs_review", cli_only: "needs_review", expected_override: "info",
};
const ROW_LABEL: Record<CheckRowStatus, string> = {
  match: "match", differs: "differs", platform_only: "platform only", cli_only: "CLI only", expected_override: "expected (override)",
};

function show(v: unknown): string {
  if (v === null || v === undefined) return "—";
  return typeof v === "string" ? v : JSON.stringify(v);
}

/**
 * `docker compose config` cross-check (spec §5.4): available for invocations discovered on a source host.
 * The CLI output is compared on the server; only attribute names, statuses and non-sensitive values are shown.
 */
export function ComposeCheckCard({ invocationId, available }: { invocationId: string; available: boolean }) {
  const { can } = useAuth();
  const checks = useLoad(
    () => api.get<{ available: boolean; checks: ComposeConfigCheck[] }>(`/compose-invocations/${invocationId}/compose-config-checks`),
    [invocationId],
  );
  const [job, setJob] = useState<Job | null>(null);
  const action = useAction();
  const run = async () => {
    const j = await action.run(() => submitJob("compose.config_check", { invocation_id: invocationId }));
    if (j) setJob(j);
  };
  const onFinished = useCallback((j: Job) => {
    setJob(j);
    void checks.reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [invocationId]);
  const latest = checks.data?.checks[0];
  const canRun = available && can("source:write") && can("source_server:discover");

  return (
    <Card title="Cross-check with docker compose config"
      actions={canRun && (
        <Button variant="secondary" disabled={action.busy || (!!job && !isTerminal(job))} onClick={() => void run()}>Run cross-check</Button>
      )}>
      {!available ? (
        <p className="text-sm text-slate-500">
          Available for invocations discovered on a source host: the platform runs <code>docker compose config</code> there
          (read-only) and compares the normalised result with its own resolution.
        </p>
      ) : (
        <p className="mb-2 text-xs text-slate-500">
          Runs read-only on the source host. Values are compared on the server; secrets only by fingerprint.
          The CLI uses the connector's shell environment, which may differ from the one used to start the application.
        </p>
      )}
      <ErrorBanner error={action.error ?? checks.error} />
      {job && <div className="mb-3"><JobProgress job={job} compact onFinished={onFinished} onRetried={setJob} /></div>}
      {checks.loading ? <Spinner /> : latest ? <CheckReport check={latest} /> : available && <p className="text-sm text-slate-500">Not run yet.</p>}
    </Card>
  );
}

export function CheckReport({ check }: { check: ComposeConfigCheck }) {
  const r = check.report;
  return (
    <div className="space-y-2 text-sm" data-testid="compose-check-report">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={CHECK_TONE[check.status]}>{check.status}</Badge>
        <span className="text-xs text-slate-500">
          snapshot v{check.snapshot_version}{check.compose_version ? ` · Compose ${check.compose_version}` : ""}
          {check.created_at ? ` · ${new Date(check.created_at).toLocaleString()}` : ""}
        </span>
      </div>
      {r.message && <Notice tone={check.status === "failed" ? "warn" : "info"}>{r.message}</Notice>}
      {r.project_name_mismatch && (
        <Notice tone="warn">Project name differs: platform <code>{r.project_name_mismatch.platform}</code>, CLI <code>{r.project_name_mismatch.cli}</code></Notice>
      )}
      {!!r.unset_in_connector_environment?.length && (
        <Notice tone="warn">Unset in the connector environment (treated as empty by the CLI): {r.unset_in_connector_environment.join(", ")}</Notice>
      )}
      {!!r.platform_overrides_not_applied_by_cli?.length && (
        <p className="text-xs text-slate-600">Platform overrides the CLI did not see: {r.platform_overrides_not_applied_by_cli.join(", ")}</p>
      )}
      {r.services?.map((s) => (
        <div key={s.service}>
          <div className="mb-1 flex items-center gap-2">
            <span className="font-medium">{s.service}</span><Badge tone={ROW_TONE[s.status]}>{ROW_LABEL[s.status]}</Badge>
            {s.note && <span className="text-xs text-slate-500">{s.note}</span>}
          </div>
          {s.differences.length > 0 && (
            <Table head={["Attribute", "Platform resolution", "docker compose config", "Status", "Note"]}>
              {s.differences.map((d) => (
                <tr key={d.attribute}>
                  <td className="px-2 py-1 font-mono text-xs">{d.attribute}</td>
                  <td className="px-2 py-1"><code className={d.sensitive ? "rounded bg-slate-800 px-1 text-xs text-slate-100" : "break-all text-xs"}>{show(d.platform)}</code></td>
                  <td className="px-2 py-1"><code className={d.sensitive ? "rounded bg-slate-800 px-1 text-xs text-slate-100" : "break-all text-xs"}>{show(d.cli)}</code></td>
                  <td className="px-2 py-1"><Badge tone={ROW_TONE[d.status]}>{ROW_LABEL[d.status]}</Badge></td>
                  <td className="px-2 py-1 text-xs text-slate-600">{d.note}</td>
                </tr>
              ))}
            </Table>
          )}
        </div>
      ))}
      {r.notes?.map((n, i) => <p key={i} className="text-xs text-slate-500">{n}</p>)}
      {r.files && (
        <details>
          <summary className="cursor-pointer text-xs text-slate-600">Files and command</summary>
          <ul className="mt-1 font-mono text-xs">{r.files.map((f) => <li key={f.path}>{f.path}{f.real_path !== f.path ? ` → ${f.real_path}` : ""}</li>)}</ul>
          {r.command && <code className="mt-1 block break-all text-xs">{r.command.join(" ")}</code>}
        </details>
      )}
    </div>
  );
}
