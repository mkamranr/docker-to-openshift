import { FormEvent, useEffect, useState } from "react";
import { useAuth } from "../../app/auth";
import { Badge, Button, Card, ErrorBanner, Field, inputCls, Modal, Notice, Spinner, Table, useAction, useLoad } from "../../components/ui";
import { api } from "../../services/api";
import type { DiffStatus, Invocation, RuntimeComparison, RuntimeDiff } from "../../services/types";
import { ComposeCheckCard } from "./ComposeCheckCard";

const DIFF_TONE: Record<DiffStatus, string> = {
  match: "match", differs: "unresolved", declared_only: "needs_review", runtime_only: "needs_review", unknown: "info",
};
const DIFF_LABEL: Record<DiffStatus, string> = {
  match: "match", differs: "differs", declared_only: "declared only", runtime_only: "runtime only", unknown: "unknown",
};

function show(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "string") return v;
  return JSON.stringify(v);
}

/**
 * Declared (Compose) vs observed (runtime) configuration, per service (spec §5.8).
 * Neither side is assumed authoritative: where they differ, a reviewer selects the migration baseline.
 * Sensitive values are compared by fingerprint server-side and arrive masked.
 */
export function RuntimeComparisonTab({ projectId }: { projectId: string }) {
  const invs = useLoad(() => api.get<Invocation[]>(`/projects/${projectId}/compose-invocations`), [projectId]);
  const [invocationId, setInvocationId] = useState("");
  useEffect(() => {
    if (!invocationId && invs.data?.length) setInvocationId(invs.data[0].id);
  }, [invs.data, invocationId]);

  return (
    <div className="space-y-4">
      <Card title="Runtime vs declared configuration">
        <p className="mb-3 text-xs text-slate-500">
          Compares the resolved Compose model with containers discovered read-only on the source host. Where they
          differ, select which side is the intended migration baseline; undecided services are flagged during validation.
        </p>
        <ErrorBanner error={invs.error} />
        {invs.loading ? <Spinner /> : (invs.data ?? []).length === 0 ? (
          <p className="text-sm text-slate-500">No compose invocations yet.</p>
        ) : (
          <select aria-label="Invocation" className={`${inputCls} max-w-xs`} value={invocationId} onChange={(e) => setInvocationId(e.target.value)}>
            {(invs.data ?? []).map((i) => <option key={i.id} value={i.id}>{i.name}</option>)}
          </select>
        )}
      </Card>
      {invocationId && <Comparison invocationId={invocationId} />}
      {invocationId && (
        <ComposeCheckCard invocationId={invocationId}
          available={!!invs.data?.find((i) => i.id === invocationId)?.source_server_id} />
      )}
    </div>
  );
}

function Comparison({ invocationId }: { invocationId: string }) {
  const { can } = useAuth();
  const cmp = useLoad(() => api.get<RuntimeComparison>(`/compose-invocations/${invocationId}/runtime-comparison`), [invocationId]);
  const [choosing, setChoosing] = useState<string | null>(null);

  if (cmp.loading) return <Spinner />;
  if (!cmp.data) return <ErrorBanner error={cmp.error} />;
  const data = cmp.data;
  const undecided = data.services.filter((s) => s.enabled && s.baseline_required).map((s) => s.service);

  return (
    <>
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span>Compose project <code>{data.compose_project ?? "—"}</code> · snapshot v{data.snapshot_version}</span>
        <Button variant="ghost" onClick={() => void cmp.reload()}>Refresh</Button>
      </div>
      {undecided.length > 0 && (
        <Notice tone="warn">Baseline not selected for: {undecided.join(", ")}. Validation will list this as a review item.</Notice>
      )}
      {data.unmatched_runtime_containers.length > 0 && (
        <Notice>Runtime containers of this Compose project with no matching declared service: {data.unmatched_runtime_containers.join(", ")}</Notice>
      )}
      {data.services.map((s) => (
        <Card key={s.service}
          title={<span className="flex items-center gap-2">{s.service}
            {!s.enabled && <Badge tone="draft">disabled</Badge>}
            {!s.has_runtime_evidence ? <Badge tone="info">no runtime evidence</Badge>
              : s.has_differences ? <Badge tone="needs_review">differences</Badge> : <Badge tone="match">matches</Badge>}
            {s.baseline && <Badge tone="approved">{`baseline: ${s.baseline.baseline}`}</Badge>}
          </span>}
          actions={s.has_differences && can("source:write") && (
            <Button variant="secondary" onClick={() => setChoosing(s.service)}>{s.baseline ? "Change baseline" : "Select baseline"}</Button>
          )}>
          {s.baseline && (
            <p className="mb-2 text-xs text-slate-600">
              Baseline <strong>{s.baseline.baseline}</strong> selected by {s.baseline.selected_by}
              {s.baseline.selected_at ? ` on ${new Date(s.baseline.selected_at).toLocaleString()}` : ""} — {s.baseline.reason}
            </p>
          )}
          {!s.has_runtime_evidence && <p className="text-sm text-slate-500">No discovered container is labelled with this service.</p>}
          {s.containers.map((c) => (
            <div key={c.container} className="mb-3">
              <div className="mb-1 flex flex-wrap items-center gap-2 text-xs text-slate-600">
                <code className="text-sm text-slate-800">{c.container}</code>
                {c.state && <Badge>{c.state}</Badge>}
                {c.source_host && <span>on {c.source_host}</span>}
                {c.observed_at && <span>· observed {new Date(c.observed_at).toLocaleString()}</span>}
                {Object.entries(c.status_counts).map(([k, n]) => (
                  <Badge key={k} tone={DIFF_TONE[k as DiffStatus]}>{`${DIFF_LABEL[k as DiffStatus] ?? k}: ${n}`}</Badge>
                ))}
              </div>
              <DiffTable diffs={c.differences} />
              {c.matching_attributes.length > 0 && (
                <p className="mt-1 text-xs text-slate-500">Matching: {c.matching_attributes.join(", ")}</p>
              )}
            </div>
          ))}
        </Card>
      ))}
      {choosing && (
        <BaselineForm invocationId={invocationId} service={choosing}
          current={data.services.find((s) => s.service === choosing)?.baseline?.baseline}
          onClose={() => setChoosing(null)} onSaved={() => { setChoosing(null); void cmp.reload(); }} />
      )}
    </>
  );
}

export function DiffTable({ diffs }: { diffs: RuntimeDiff[] }) {
  return (
    <Table head={["Attribute", "Declared (Compose)", "Observed (runtime)", "Status", "Note"]} empty="No differences">
      {diffs.map((d) => (
        <tr key={d.attribute}>
          <td className="px-2 py-1.5 font-mono text-xs">{d.attribute}</td>
          <td className="px-2 py-1.5"><code className={d.sensitive ? "rounded bg-slate-800 px-1 text-xs text-slate-100" : "break-all text-xs"}>{show(d.declared)}</code></td>
          <td className="px-2 py-1.5"><code className={d.sensitive ? "rounded bg-slate-800 px-1 text-xs text-slate-100" : "break-all text-xs"}>{show(d.observed)}</code></td>
          <td className="px-2 py-1.5"><Badge tone={DIFF_TONE[d.status]}>{DIFF_LABEL[d.status]}</Badge></td>
          <td className="px-2 py-1.5 text-xs text-slate-600">{d.sensitive ? "sensitive — compared by fingerprint" : ""}{d.sensitive && d.note ? "; " : ""}{d.note}</td>
        </tr>
      ))}
    </Table>
  );
}

function BaselineForm({ invocationId, service, current, onClose, onSaved }: {
  invocationId: string; service: string; current?: "declared" | "runtime"; onClose: () => void; onSaved: () => void;
}) {
  const [baseline, setBaseline] = useState<"declared" | "runtime">(current ?? "declared");
  const [reason, setReason] = useState("");
  const action = useAction();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = await action.run(() => api.put(`/compose-invocations/${invocationId}/baselines/${encodeURIComponent(service)}`,
      { baseline, reason: reason.trim() }));
    if (r) onSaved();
  };
  return (
    <Modal title={`Migration baseline for ${service}`} onClose={onClose}>
      <form onSubmit={submit} className="space-y-3 text-sm">
        <p className="text-slate-600">Choose which configuration the migration should reproduce. This decision is audited.</p>
        <fieldset className="space-y-1">
          <label className="flex items-start gap-2">
            <input type="radio" name="baseline" checked={baseline === "declared"} onChange={() => setBaseline("declared")} />
            <span><strong>Declared</strong> — the Compose files are the intended configuration; runtime drift is not carried over.</span>
          </label>
          <label className="flex items-start gap-2">
            <input type="radio" name="baseline" checked={baseline === "runtime"} onChange={() => setBaseline("runtime")} />
            <span><strong>Runtime</strong> — the running containers reflect the intended configuration; the Compose files are out of date.</span>
          </label>
        </fieldset>
        <Field label="Reason" hint="required (at least 3 characters)">
          <input className={inputCls} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={2000} />
        </Field>
        <ErrorBanner error={action.error} />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
          <Button type="submit" disabled={action.busy || reason.trim().length < 3}>Save baseline</Button>
        </div>
      </form>
    </Modal>
  );
}
