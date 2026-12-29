import { FormEvent, ReactNode, useEffect, useState } from "react";
import { useAuth } from "../../app/auth";
import { Badge, Button, Card, ErrorBanner, Field, inputCls, inputSized, Modal, Notice, Spinner, Table, useAction, useLoad, Value } from "../../components/ui";
import { api } from "../../services/api";
import type { EnvRow, Invocation, ServiceRef } from "../../services/types";

export const VIEWS = [
  { id: "by_service", label: "By service" },
  { id: "by_file", label: "By source file" },
  { id: "duplicates", label: "Duplicate names" },
  { id: "overrides", label: "Overrides" },
  { id: "unresolved", label: "Unresolved" },
  { id: "sensitive", label: "Sensitive" },
  { id: "target_mappings", label: "Target mappings" },
] as const;
type View = (typeof VIEWS)[number]["id"];

interface TargetMapping {
  variable_name: string;
  default_target: string;
  default_resource: string;
  target_kind: string;
  user_override: boolean;
  reference_name: string | null;
  reference_key: string | null;
  value: string | null;
  reason: string | null;
}

export function EnvironmentTab({ projectId }: { projectId: string }) {
  const invs = useLoad(() => api.get<Invocation[]>(`/projects/${projectId}/compose-invocations`), [projectId]);
  const [invId, setInvId] = useState<string>("");
  useEffect(() => {
    if (!invId && invs.data?.length) setInvId(invs.data[0].id);
  }, [invs.data, invId]);
  const current = invs.data?.find((i) => i.id === invId);

  return (
    <div className="space-y-4">
      <ErrorBanner error={invs.error} />
      {invs.loading ? <Spinner /> : !invs.data?.length ? (
        <Notice>No Compose invocations yet. Define and resolve one on the Compose invocations tab.</Notice>
      ) : (
        <>
          <div className="flex items-center gap-2 text-sm">
            <span className="font-medium">Invocation</span>
            <select aria-label="invocation" className={inputSized("w-72")} value={invId} onChange={(e) => setInvId(e.target.value)}>
              {invs.data.map((i) => <option key={i.id} value={i.id}>{i.name}{i.latest_snapshot_version ? "" : " (not resolved)"}</option>)}
            </select>
            {current && <Badge>{current.approval_status}</Badge>}
          </div>
          {current && (current.latest_snapshot_version
            ? <InvocationEnvironment key={current.id} invocationId={current.id} />
            : <Notice>This invocation has not been resolved yet.</Notice>)}
        </>
      )}
      <ApprovalCard projectId={projectId} onChange={() => void invs.reload()} />
    </div>
  );
}

function InvocationEnvironment({ invocationId }: { invocationId: string }) {
  const [view, setView] = useState<View>("by_service");
  const [service, setService] = useState("");
  const services = useLoad(() => api.get<ServiceRef[]>(`/compose-invocations/${invocationId}/services`), [invocationId]);
  const env = useLoad(() => api.get<Record<string, any>>(
    `/compose-invocations/${invocationId}/environment?view=${view}${service ? `&service=${encodeURIComponent(service)}` : ""}`),
  [invocationId, view, service]);
  const [classifying, setClassifying] = useState<EnvRow | null>(null);
  const [overriding, setOverriding] = useState<{ service: string; mapping: TargetMapping } | null>(null);
  const serviceId = (name: string) => services.data?.find((s) => s.name === name)?.id;

  return (
    <Card title={`Environment — snapshot v${env.data?.snapshot_version ?? "?"}`} actions={
      <select aria-label="service filter" className={inputSized("w-48")} value={service} onChange={(e) => setService(e.target.value)}>
        <option value="">All services</option>
        {(services.data ?? []).map((s) => <option key={s.id} value={s.name}>{s.name}</option>)}
      </select>}>
      <div className="mb-3 flex flex-wrap gap-1">
        {VIEWS.map((v) => (
          <Button key={v.id} variant={view === v.id ? "primary" : "secondary"} onClick={() => setView(v.id)}>{v.label}</Button>
        ))}
      </div>
      <ErrorBanner error={env.error} />
      {env.loading ? <Spinner /> : env.data && env.data.view === view && (
        <ViewBody view={view} data={env.data} onClassify={setClassifying}
          onOverride={(svc, mapping) => setOverriding({ service: svc, mapping })} />
      )}
      {classifying && <ClassifyModal row={classifying} onClose={() => setClassifying(null)}
        onDone={() => { setClassifying(null); void env.reload(); }} />}
      {overriding && (
        <TargetOverrideModal serviceName={overriding.service} serviceId={serviceId(overriding.service)} mapping={overriding.mapping}
          onClose={() => setOverriding(null)} onDone={() => { setOverriding(null); void env.reload(); }} />
      )}
    </Card>
  );
}

function ViewBody({ view, data, onClassify, onOverride }: {
  view: View; data: Record<string, any>; onClassify: (r: EnvRow) => void; onOverride: (svc: string, m: TargetMapping) => void;
}) {
  switch (view) {
    case "by_service":
      return (
        <div className="space-y-4">
          {Object.entries(data.services as Record<string, EnvRow[]>).map(([svc, rows]) => (
            <Section key={svc} title={`Service ${svc}`}><EnvTable rows={rows} onClassify={onClassify} /></Section>
          ))}
          {(data.interpolation as EnvRow[]).length > 0 && (
            <Section title="Interpolation variables (used to render the Compose files, not passed to containers)">
              <EnvTable rows={data.interpolation} onClassify={onClassify} />
            </Section>
          )}
        </div>
      );
    case "by_file":
      return (
        <div className="space-y-4">
          {Object.entries(data.files as Record<string, EnvRow[]>).map(([f, rows]) => (
            <Section key={f} title={f}><EnvTable rows={rows} onClassify={onClassify} showService /></Section>
          ))}
        </div>
      );
    case "duplicates": {
      const vars = data.variables as Record<string, { services: EnvRow[]; distinct_values: number }>;
      return (
        <div className="space-y-4">
          <p className="text-xs text-slate-500">The same name in several services is informational — each service keeps its own value.</p>
          {Object.entries(vars).map(([n, v]) => (
            <Section key={n} title={`${n} — ${v.distinct_values} distinct value(s)`}>
              <EnvTable rows={v.services} onClassify={onClassify} showService />
            </Section>
          ))}
          {Object.keys(vars).length === 0 && <p className="text-sm text-slate-500">No duplicate names.</p>}
        </div>
      );
    }
    case "overrides": {
      const list = data.overrides as { service_name: string; variable_name: string; definitions: EnvRow[] }[];
      return (
        <div className="space-y-4">
          {list.map((o) => (
            <Section key={`${o.service_name}/${o.variable_name}`} title={`${o.service_name} · ${o.variable_name}`}>
              <EnvTable rows={o.definitions} onClassify={onClassify} showEffective />
            </Section>
          ))}
          {list.length === 0 && <p className="text-sm text-slate-500">No overridden variables.</p>}
        </div>
      );
    }
    case "unresolved":
    case "sensitive":
      return <EnvTable rows={data.variables as EnvRow[]} onClassify={onClassify} showService />;
    case "target_mappings":
      return (
        <div className="space-y-4">
          {Object.entries(data.services as Record<string, TargetMapping[]>).map(([svc, maps]) => (
            <Section key={svc} title={`Service ${svc}`}>
              <Table head={["Variable", "Default", "Target", "Reference / value", "Reason", ""]}>
                {maps.map((m) => (
                  <tr key={m.variable_name}>
                    <td className="px-2 py-1.5 font-mono text-xs">{m.variable_name}</td>
                    <td className="px-2 py-1.5 text-xs">{m.default_target} → {m.default_resource}</td>
                    <td className="px-2 py-1.5"><Badge tone={m.user_override ? "needs_review" : "info"}>{m.target_kind}</Badge></td>
                    <td className="px-2 py-1.5 text-xs">
                      {m.reference_name ? `${m.reference_name}${m.reference_key ? `/${m.reference_key}` : ""}`
                        : m.value !== null ? <Value value={m.value} /> : ""}
                    </td>
                    <td className="px-2 py-1.5 text-xs text-slate-500">{m.reason}</td>
                    <td className="px-2 py-1.5"><Button variant="ghost" onClick={() => onOverride(svc, m)}>Set target</Button></td>
                  </tr>
                ))}
              </Table>
            </Section>
          ))}
        </div>
      );
  }
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div>
      <h3 className="mb-1 text-sm font-semibold text-slate-700">{title}</h3>
      {children}
    </div>
  );
}

export function EnvTable({ rows, onClassify, showService, showEffective }: {
  rows: EnvRow[]; onClassify?: (r: EnvRow) => void; showService?: boolean; showEffective?: boolean;
}) {
  const { can } = useAuth();
  const head = [
    ...(showService ? ["Service"] : []), "Variable", "Value", "Source", "Status", ...(showEffective ? ["Effective"] : []), "",
  ];
  return (
    <Table head={head} empty="No variables">
      {rows.map((r) => (
        <tr key={r.id} className={showEffective && !r.is_effective ? "text-slate-400" : ""}>
          {showService && <td className="px-2 py-1.5 text-xs">{r.service_name ?? "(interpolation)"}</td>}
          <td className="px-2 py-1.5 font-mono text-xs">{r.variable_name}</td>
          <td className="px-2 py-1.5">
            <Value value={r.value} sensitive={r.is_sensitive} />
            {r.is_interpolation && r.raw_value !== r.value && (
              <div className="mt-0.5 text-xs text-slate-500">from <code>{r.raw_value}</code></div>
            )}
          </td>
          <td className="px-2 py-1.5 text-xs">
            <span className="text-slate-500">{r.source_type}</span>{" "}
            <span className="font-mono">{r.source_file ?? ""}{r.source_line ? `:${r.source_line}` : ""}</span>
          </td>
          <td className="px-2 py-1.5">
            <Badge>{r.variable_status}</Badge>
            {r.is_sensitive && <> <Badge tone="high">secret</Badge></>}
            {r.note && <div className="mt-0.5 text-xs text-slate-500">{r.note}</div>}
          </td>
          {showEffective && <td className="px-2 py-1.5 text-xs">{r.is_effective ? "yes" : "overridden"}</td>}
          <td className="px-2 py-1.5">
            {onClassify && can("secret:classify") && (
              <Button variant="ghost" onClick={() => onClassify(r)}>{r.is_sensitive ? "Mark not secret" : "Mark secret"}</Button>
            )}
          </td>
        </tr>
      ))}
    </Table>
  );
}

function ClassifyModal({ row, onClose, onDone }: { row: EnvRow; onClose: () => void; onDone: () => void }) {
  const [reason, setReason] = useState("");
  const action = useAction();
  const target = !row.is_sensitive;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = await action.run(() => api.post(`/environment-definitions/${row.id}/classify-secret`, { is_sensitive: target, reason }));
    if (r) onDone();
  };
  return (
    <Modal title={`${target ? "Mark as secret" : "Mark as not secret"}: ${row.variable_name}`} onClose={onClose}>
      <form onSubmit={submit} className="space-y-3">
        <ErrorBanner error={action.error} />
        <p className="text-sm text-slate-600">The classification is audited and applies on the next resolution of this invocation.</p>
        <Field label="Reason"><textarea className={inputCls} value={reason} onChange={(e) => setReason(e.target.value)} required minLength={3} /></Field>
        <Button type="submit" disabled={action.busy}>Save</Button>
      </form>
    </Modal>
  );
}

const KINDS = ["configmap", "secret", "existing_secret", "existing_configmap", "override", "omit"] as const;

function TargetOverrideModal({ serviceName, serviceId, mapping, onClose, onDone }: {
  serviceName: string; serviceId?: string; mapping: TargetMapping; onClose: () => void; onDone: () => void;
}) {
  const [kind, setKind] = useState<string>(mapping.target_kind);
  const [value, setValue] = useState("");
  const [refName, setRefName] = useState(mapping.reference_name ?? "");
  const [refKey, setRefKey] = useState(mapping.reference_key ?? "");
  const [reason, setReason] = useState(mapping.reason ?? "");
  const action = useAction();
  const needsRef = kind === "existing_secret" || kind === "existing_configmap";
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!serviceId) return;
    const r = await action.run(() => api.post(`/services/${serviceId}/environment/overrides`, {
      variable_name: mapping.variable_name, target_kind: kind,
      value: kind === "override" ? value : null,
      reference_name: needsRef ? refName : null, reference_key: needsRef ? refKey || null : null,
      reason: reason || null,
    }));
    setValue("");
    if (r) onDone();
  };
  return (
    <Modal title={`Target mapping: ${serviceName} · ${mapping.variable_name}`} onClose={onClose}>
      <form onSubmit={submit} className="space-y-3">
        <ErrorBanner error={action.error} />
        <p className="text-xs text-slate-500">Target overrides never modify the source snapshot.</p>
        <Field label="Target kind">
          <select className={inputCls} value={kind} onChange={(e) => setKind(e.target.value)}>
            {KINDS.map((k) => <option key={k}>{k}</option>)}
          </select>
        </Field>
        {kind === "override" && (
          <Field label="Target value" hint="Stored encrypted when the variable is sensitive">
            <input className={inputCls} type="password" autoComplete="off" value={value} onChange={(e) => setValue(e.target.value)} />
          </Field>
        )}
        {needsRef && <>
          <Field label="Existing resource name"><input className={inputCls} value={refName} onChange={(e) => setRefName(e.target.value)} required /></Field>
          <Field label="Key"><input className={inputCls} value={refKey} onChange={(e) => setRefKey(e.target.value)} /></Field>
        </>}
        <Field label="Reason"><input className={inputCls} value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
        <Button type="submit" disabled={action.busy || !serviceId}>Save</Button>
      </form>
    </Modal>
  );
}

interface ValidationReport {
  valid: boolean;
  invocations: {
    invocation_id: string; name: string; resolved: boolean; snapshot_version?: number;
    blocking: { code: string; message: string }[]; review: { code: string; message: string; severity: string }[];
  }[];
}

function ApprovalCard({ projectId, onChange }: { projectId: string; onChange: () => void }) {
  const { can } = useAuth();
  const [report, setReport] = useState<ValidationReport | null>(null);
  const [ack, setAck] = useState(false);
  const [reason, setReason] = useState("");
  const [approved, setApproved] = useState<string | null>(null);
  const action = useAction();
  const hasReview = !!report?.invocations.some((i) => i.review.length);

  const validate = async () => {
    setApproved(null);
    const r = await action.run(() => api.post<ValidationReport>(`/projects/${projectId}/environment/validate`));
    if (r) setReport(r);
  };
  const approve = async () => {
    const r = await action.run(() => api.post<{ approved: unknown[] }>(`/projects/${projectId}/environment/approve`,
      { acknowledge_findings: ack, reason: reason || null }));
    if (r) {
      setApproved(`Approved ${r.approved.length} invocation snapshot(s).`);
      onChange();
    }
  };

  return (
    <Card title="Validate & approve environment"
      actions={<Button variant="secondary" onClick={() => void validate()} disabled={action.busy}>Validate</Button>}>
      <ErrorBanner error={action.error} />
      {approved && <Notice>{approved}</Notice>}
      {!report ? <p className="text-sm text-slate-500">Run validation to see blocking findings and items needing review.</p> : (
        <div className="space-y-3">
          {report.invocations.map((i) => (
            <div key={i.invocation_id} className="rounded border border-slate-200 p-2 text-sm">
              <div className="font-medium">{i.name} {i.snapshot_version && <span className="text-slate-500">v{i.snapshot_version}</span>}</div>
              {i.blocking.map((f, k) => <div key={k}><Badge tone="critical">blocking</Badge> <code className="text-xs">{f.code}</code> {f.message}</div>)}
              {i.review.map((f, k) => <div key={k}><Badge tone={f.severity}>{f.severity}</Badge> <code className="text-xs">{f.code}</code> {f.message}</div>)}
              {!i.blocking.length && !i.review.length && <span className="text-emerald-700">No blocking or review findings.</span>}
            </div>
          ))}
          {can("environment:approve") && report.valid && (
            <div className="space-y-2 border-t pt-3">
              {hasReview && <>
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /> I have reviewed the findings above
                </label>
                <Field label="Reason"><input className={inputCls} value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
              </>}
              <Button onClick={() => void approve()} disabled={action.busy || (hasReview && (!ack || !reason))}>Approve</Button>
            </div>
          )}
          {!report.valid && <Notice tone="warn">Blocking findings must be resolved before approval.</Notice>}
        </div>
      )}
    </Card>
  );
}
