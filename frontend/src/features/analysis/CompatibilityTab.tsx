import { FormEvent, useCallback, useMemo, useState } from "react";
import { useAuth } from "../../app/auth";
import { JobProgress } from "../../components/JobProgress";
import { submitJob } from "../../services/jobs";
import { Badge, Button, Card, ErrorBanner, Field, inputCls, Modal, Notice, Spinner, Table, useAction, useLoad } from "../../components/ui";
import { api } from "../../services/api";
import type {
  AIExplanation, AIStatus, AnalysisSummary, CompatibilityFinding, FindingList, FindingStatus, Invocation, Job,
} from "../../services/types";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const STATUS_LABEL: Record<FindingStatus, string> = {
  open: "open",
  resolved_pending_validation: "resolved (pending validation)",
  accepted_risk: "accepted risk",
  not_applicable: "not applicable",
  fixed: "fixed (validated)",
};

type Filters = { severity: string; service: string; category: string; status: string; file: string };
const NO_FILTERS: Filters = { severity: "", service: "", category: "", status: "", file: "" };

/** Deterministic compatibility findings (spec §9). AI explanations are optional and shown separately. */
export function CompatibilityTab({ projectId }: { projectId: string }) {
  const { can } = useAuth();
  const invs = useLoad(() => api.get<Invocation[]>(`/projects/${projectId}/compose-invocations`), [projectId]);
  const [invocationId, setInvocationId] = useState("");
  const [includeUndetected, setIncludeUndetected] = useState(false);
  const [filters, setFilters] = useState<Filters>(NO_FILTERS);
  const [summary, setSummary] = useState<AnalysisSummary | null>(null);
  const [selected, setSelected] = useState<CompatibilityFinding | null>(null);
  const action = useAction();
  const aiStatus = useLoad(() => api.get<AIStatus>("/ai/status"), []);

  const query = new URLSearchParams();
  if (invocationId) query.set("invocation_id", invocationId);
  if (includeUndetected) query.set("include_undetected", "true");
  const findings = useLoad(
    () => api.get<FindingList>(`/projects/${projectId}/compatibility-findings?${query}`),
    [projectId, invocationId, includeUndetected],
  );

  const all = findings.data?.findings ?? [];
  const options = useMemo(() => ({
    service: [...new Set(all.map((f) => f.component))].sort(),
    category: [...new Set(all.map((f) => f.category))].sort(),
    file: [...new Set(all.map((f) => f.source_reference.file).filter((f): f is string => !!f))].sort(),
  }), [all]);
  const shown = all.filter((f) =>
    (!filters.severity || f.severity === filters.severity) && (!filters.service || f.component === filters.service)
    && (!filters.category || f.category === filters.category) && (!filters.status || f.status === filters.status)
    && (!filters.file || f.source_reference.file === filters.file));

  const [job, setJob] = useState<Job | null>(null);
  const analyze = async (inv: Invocation) => {
    const j = await action.run(() => submitJob("compatibility.analyze", { invocation_id: inv.id }));
    if (j) {
      setSummary(null);
      setJob(j);
    }
  };
  const onJobFinished = useCallback((j: Job) => {
    setJob(j);
    if (j.status === "succeeded") {
      if (j.result) setSummary(j.result as AnalysisSummary);
      void findings.reload();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const aiAvailable = !!aiStatus.data?.tasks?.compatibility_explanation;
  const invName = (id: string) => invs.data?.find((i) => i.id === id)?.name ?? id.slice(0, 8);
  const setF = (k: keyof Filters) => (e: { target: { value: string } }) => setFilters((f) => ({ ...f, [k]: e.target.value }));

  return (
    <div className="space-y-4">
      <Card title="Run compatibility analysis">
        <p className="mb-3 text-xs text-slate-500">
          Deterministic rules over the resolved application model and redacted runtime evidence. Re-running keeps
          existing decisions; a finding marked resolved that is still detected is reopened.
        </p>
        <ErrorBanner error={action.error ?? invs.error} />
        {invs.loading ? <Spinner /> : (
          <div className="flex flex-wrap gap-2">
            {(invs.data ?? []).length === 0 && <span className="text-sm text-slate-500">No compose invocations yet.</span>}
            {(invs.data ?? []).map((inv) => (
              <Button key={inv.id} variant="secondary"
                disabled={!can("source:write") || action.busy || !inv.latest_snapshot_version || (!!job && !["succeeded", "failed", "cancelled"].includes(job.status))}
                title={inv.latest_snapshot_version ? undefined : "resolve the invocation first"}
                onClick={() => void analyze(inv)}>
                Analyze {inv.name}
              </Button>
            ))}
          </div>
        )}
        {job && <div className="mt-3"><JobProgress job={job} compact onFinished={onJobFinished} onRetried={setJob} /></div>}
        {summary && (
          <div className="mt-3 flex flex-wrap items-center gap-2 text-sm" data-testid="analysis-summary">
            <span>{invName(summary.invocation_id)} · snapshot v{summary.snapshot_version}:</span>
            <span>{summary.detected} detected, {summary.new} new, {summary.reopened} reopened,
              {" "}{summary.no_longer_detected} no longer detected</span>
            {Object.entries(summary.severity_counts).map(([s, n]) => <Badge key={s} tone={s}>{`${s}: ${n}`}</Badge>)}
            {summary.services_with_runtime_evidence.length > 0 && (
              <span className="text-xs text-slate-500">runtime evidence: {summary.services_with_runtime_evidence.join(", ")}</span>
            )}
          </div>
        )}
      </Card>

      <Card title={`Compatibility findings${findings.data ? ` (${shown.length} of ${findings.data.total})` : ""}`}>
        <div className="mb-3 grid grid-cols-2 gap-2 md:grid-cols-7">
          <select aria-label="Invocation" className={inputCls} value={invocationId} onChange={(e) => setInvocationId(e.target.value)}>
            <option value="">All invocations</option>
            {(invs.data ?? []).map((i) => <option key={i.id} value={i.id}>{i.name}</option>)}
          </select>
          <select aria-label="Severity" className={inputCls} value={filters.severity} onChange={setF("severity")}>
            <option value="">All severities</option>
            {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
          </select>
          <select aria-label="Service" className={inputCls} value={filters.service} onChange={setF("service")}>
            <option value="">All services</option>
            {options.service.map((s) => <option key={s}>{s}</option>)}
          </select>
          <select aria-label="Category" className={inputCls} value={filters.category} onChange={setF("category")}>
            <option value="">All categories</option>
            {options.category.map((s) => <option key={s}>{s}</option>)}
          </select>
          <select aria-label="Source file" className={inputCls} value={filters.file} onChange={setF("file")}>
            <option value="">All files</option>
            {options.file.map((s) => <option key={s}>{s}</option>)}
          </select>
          <select aria-label="Status" className={inputCls} value={filters.status} onChange={setF("status")}>
            <option value="">All statuses</option>
            {Object.entries(STATUS_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <label className="flex items-center gap-1 text-xs text-slate-600">
            <input type="checkbox" checked={includeUndetected} onChange={(e) => setIncludeUndetected(e.target.checked)} />
            include no longer detected
          </label>
        </div>
        <ErrorBanner error={findings.error} />
        {findings.loading ? <Spinner /> : (
          <Table head={["Severity", "Rule", "Service", "Finding", "Source", "Status", ""]}
            empty={findings.data?.total ? "No findings match the filters" : "No findings — run the analysis"}>
            {shown.map((f) => (
              <tr key={f.id} className={f.detected ? "" : "opacity-60"}>
                <td className="px-2 py-1.5"><Badge>{f.severity}</Badge></td>
                <td className="px-2 py-1.5 font-mono text-xs">{f.rule_id}</td>
                <td className="px-2 py-1.5">{f.component}</td>
                <td className="px-2 py-1.5">{f.title}{!f.detected && <span className="ml-1 text-xs text-slate-500">(no longer detected)</span>}</td>
                <td className="px-2 py-1.5 font-mono text-xs">
                  {f.source_reference.file}{f.source_reference.line ? `:${f.source_reference.line}` : ""}
                </td>
                <td className="px-2 py-1.5"><Badge tone={f.status === "open" ? "needs_review" : "resolved"}>{STATUS_LABEL[f.status]}</Badge></td>
                <td className="px-2 py-1.5"><Button variant="ghost" onClick={() => setSelected(f)}>Details</Button></td>
              </tr>
            ))}
          </Table>
        )}
      </Card>

      {selected && (
        <FindingDetail finding={selected} aiAvailable={aiAvailable} canReview={can("environment:review")}
          onClose={() => setSelected(null)}
          onUpdated={(f) => { setSelected(f); void findings.reload(); }} />
      )}
    </div>
  );
}

function FindingDetail({ finding, aiAvailable, canReview, onClose, onUpdated }: {
  finding: CompatibilityFinding; aiAvailable: boolean; canReview: boolean;
  onClose: () => void; onUpdated: (f: CompatibilityFinding) => void;
}) {
  const [status, setStatus] = useState<FindingStatus>(finding.status === "fixed" ? "open" : finding.status);
  const [reason, setReason] = useState("");
  const [explanation, setExplanation] = useState<AIExplanation | null>(null);
  const save = useAction();
  const explain = useAction();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = await save.run(() => api.patch<CompatibilityFinding>(`/compatibility-findings/${finding.id}`,
      { status, reason: reason.trim() || null }));
    if (r) {
      setReason("");
      onUpdated(r);
    }
  };

  const runExplain = async () => {
    const r = await explain.run(() => api.post<AIExplanation>(`/compatibility-findings/${finding.id}/explain`));
    if (r) setExplanation(r);
  };

  return (
    <Modal title={`${finding.rule_id} · ${finding.title}`} onClose={onClose} wide>
      <div className="space-y-4 text-sm">
        <section>
          <div className="mb-2 flex flex-wrap items-center gap-2">
            <Badge>{finding.severity}</Badge>
            <span>Service <strong>{finding.component}</strong></span>
            <span className="text-slate-500">· {finding.category}</span>
            {finding.source_reference.file && (
              <code className="text-xs">{finding.source_reference.file}{finding.source_reference.line ? `:${finding.source_reference.line}` : ""}</code>
            )}
            {finding.requires_approval && <Badge tone="needs_review">requires approval</Badge>}
          </div>
          <p className="mb-2">{finding.description}</p>
          <p className="mb-2"><span className="font-medium">Recommendation:</span> {finding.recommendation}</p>
          {Object.keys(finding.evidence).length > 0 && (
            <details>
              <summary className="cursor-pointer text-xs text-slate-600">Evidence (redacted)</summary>
              <pre className="mt-1 max-h-48 overflow-auto rounded bg-slate-50 p-2 text-xs">{JSON.stringify(finding.evidence, null, 2)}</pre>
            </details>
          )}
        </section>

        <section className="rounded-md border border-slate-200 p-3">
          <h4 className="mb-2 font-medium">Decision</h4>
          <p className="mb-2">Current status: <strong>{STATUS_LABEL[finding.status]}</strong>
            {finding.resolution_reason && <span className="text-slate-600"> — {finding.resolution_reason}</span>}</p>
          {finding.status === "fixed" && <Notice>Marked fixed by validation; it cannot be changed manually.</Notice>}
          {canReview && finding.status !== "fixed" && (
            <form onSubmit={submit} className="grid gap-2 md:grid-cols-[14rem_1fr_auto] md:items-end">
              <Field label="New status">
                <select className={inputCls} value={status} onChange={(e) => setStatus(e.target.value as FindingStatus)}>
                  {(["open", "resolved_pending_validation", "accepted_risk", "not_applicable"] as FindingStatus[])
                    .map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
                </select>
              </Field>
              <Field label="Reason" hint={status === "open" ? "optional when reopening" : "required (at least 3 characters)"}>
                <input className={inputCls} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={2000} />
              </Field>
              <Button type="submit" disabled={save.busy || (status !== "open" && reason.trim().length < 3)}>Save</Button>
            </form>
          )}
          <ErrorBanner error={save.error} />
          {finding.history.length > 0 && (
            <ul className="mt-2 space-y-0.5 text-xs text-slate-600">
              {finding.history.map((h, i) => (
                <li key={i}>{new Date(h.at).toLocaleString()} · {h.user}: {h.from} → {h.to}{h.reason ? ` — ${h.reason}` : ""}</li>
              ))}
            </ul>
          )}
        </section>

        {canReview && (
          <section className="rounded-md border border-violet-200 bg-violet-50/40 p-3" aria-label="AI assistance">
            <div className="mb-2 flex items-center justify-between">
              <h4 className="font-medium">AI assistance <span className="text-xs font-normal text-slate-500">(optional)</span></h4>
              <Button variant="secondary" disabled={!aiAvailable || explain.busy} onClick={() => void runExplain()}
                title={aiAvailable ? undefined : "AI assistance is disabled or no provider is configured"}>
                {explain.busy ? "Asking…" : "Explain with AI"}
              </Button>
            </div>
            {!aiAvailable && <p className="text-xs text-slate-500">AI assistance is not available. The deterministic finding above is complete without it.</p>}
            <ErrorBanner error={explain.error} />
            {explanation && <ExplanationView e={explanation} />}
          </section>
        )}
      </div>
    </Modal>
  );
}

function ExplanationView({ e }: { e: AIExplanation }) {
  return (
    <div data-testid="ai-suggestion" className="space-y-2">
      <div className="rounded bg-violet-100 px-2 py-1 text-xs font-medium text-violet-900">{e.label}</div>
      <p>{e.suggestion.explanation}</p>
      {e.suggestion.risks.length > 0 && (
        <div><span className="font-medium">Risks</span>
          <ul className="ml-5 list-disc">{e.suggestion.risks.map((r, i) => <li key={i}>{r}</li>)}</ul></div>
      )}
      {e.suggestion.suggested_actions.length > 0 && (
        <div><span className="font-medium">Suggested actions</span>
          <ul className="ml-5 list-disc">{e.suggestion.suggested_actions.map((r, i) => <li key={i}>{r}</li>)}</ul></div>
      )}
      {e.warnings.map((w, i) => <Notice key={i} tone="warn">{w}</Notice>)}
      <p className="text-xs text-slate-500">
        {e.provider} · {e.model ?? "model unknown"} · confidence {e.suggestion.confidence} · thinking mode {e.thinking.mode}
        {" "}({e.thinking.request === "requested" ? "request accepted" : e.thinking.request.replace(/_/g, " ")})
      </p>
    </div>
  );
}
