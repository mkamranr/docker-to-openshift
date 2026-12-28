import { useEffect, useMemo, useState } from "react";
import { Badge, Button, Card, ErrorBanner, Field, inputCls, Notice, Spinner, Table, useAction, useLoad } from "../../components/ui";
import { api, ApiError } from "../../services/api";
import type {
  Migration, MigrationPlan, PlanIssue, PlanProbe, PlanResponse, RegistryMapping, ServicePlan, WorkloadKind,
} from "../../services/types";

const KINDS: WorkloadKind[] = ["Deployment", "StatefulSet", "Job", "CronJob"];
const NOTE_TONE = { info: "info", warning: "needs_review", review: "needs_review" } as const;
const nul = (v: string) => (v.trim() === "" ? null : v.trim());

/** Migration planner (spec §15.7): reviewed structure that the deterministic renderer turns into manifests. */
export function PlanEditor({ migration, canEdit, onChanged }: { migration: Migration; canEdit: boolean; onChanged: () => void }) {
  const loaded = useLoad<PlanResponse | null>(async () => {
    try {
      return await api.get<PlanResponse>(`/migrations/${migration.id}/plan`);
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) return null;
      throw e;
    }
  }, [migration.id, migration.plan_revision]);
  const [draft, setDraft] = useState<MigrationPlan | null>(null);
  const [result, setResult] = useState<PlanResponse | null>(null);
  const action = useAction();

  useEffect(() => {
    setDraft(loaded.data ? structuredClone(loaded.data.plan) : null);
    setResult(loaded.data);
  }, [loaded.data]);

  const editable = canEdit && !["DRAFT", "BLOCKED"].includes(migration.state);
  const dirty = useMemo(() => !!draft && !!result && JSON.stringify(draft) !== JSON.stringify(result.plan), [draft, result]);

  if (loaded.loading && !loaded.data) return <Spinner />;
  if (loaded.error) return <ErrorBanner error={loaded.error} />;
  if (!result || !draft) {
    return <CreatePlan migration={migration} editable={editable} onCreated={(r) => { setResult(r); setDraft(structuredClone(r.plan)); onChanged(); }} />;
  }

  const update = (fn: (p: MigrationPlan) => void) => setDraft((d) => {
    const next = structuredClone(d!);
    fn(next);
    return next;
  });
  const apply = (r: PlanResponse | undefined) => {
    if (r) { setResult(r); setDraft(structuredClone(r.plan)); onChanged(); }
  };
  const save = async () => apply(await action.run(() => api.put<PlanResponse>(`/migrations/${migration.id}/plan`, { plan: draft })));
  const reset = async () => {
    if (!window.confirm("Discard all plan edits and regenerate the default plan from the snapshot?")) return;
    apply(await action.run(() => api.post<PlanResponse>(`/migrations/${migration.id}/plan`, { reset: true })));
  };
  const errors = result.validation?.errors ?? [];
  const warnings = result.validation?.warnings ?? [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span>Plan revision {result.revision}</span>
        {errors.length === 0 ? <Badge tone="ok">valid</Badge> : <Badge tone="failed">{`${errors.length} error(s)`}</Badge>}
        {dirty && <Badge tone="needs_review">unsaved changes</Badge>}
        {editable && <>
          <Button disabled={!dirty || action.busy} onClick={() => void save()}>Save plan</Button>
          <Button variant="secondary" disabled={!dirty || action.busy} onClick={() => setDraft(structuredClone(result.plan))}>Discard changes</Button>
          <Button variant="ghost" disabled={action.busy} onClick={() => void reset()}>Regenerate default</Button>
        </>}
      </div>
      <ErrorBanner error={action.error} />
      {migration.state === "BLOCKED" && <Notice tone="warn">The migration is blocked; rebase it before editing the plan.</Notice>}
      <Issues title="Errors (must be fixed before manifests can be generated)" items={errors} tone="warn" />
      <Issues title="Warnings" items={warnings} tone="info" />

      <Card title="Target">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <TextField label="Namespace" value={draft.namespace} disabled={!editable} onChange={(v) => update((p) => { p.namespace = v.trim(); })} />
          <TextField label="Application name" hint="app.kubernetes.io/part-of" value={draft.app_name} disabled={!editable}
            onChange={(v) => update((p) => { p.app_name = v.trim(); })} />
          <TextField label="Default storage class" hint="empty = cluster default" value={draft.default_storage_class ?? ""} disabled={!editable}
            onChange={(v) => update((p) => { p.default_storage_class = nul(v); })} />
          <TextField label="Image pull secret" hint="existing Secret name" value={draft.image_pull_secret ?? ""} disabled={!editable}
            onChange={(v) => update((p) => { p.image_pull_secret = nul(v); })} />
          <TextField label="Service account" hint="rendered as a new ServiceAccount" value={draft.service_account ?? ""} disabled={!editable}
            onChange={(v) => update((p) => { p.service_account = nul(v); })} />
        </div>
        <RegistryMappings mappings={draft.registry_mappings} disabled={!editable}
          onChange={(m) => update((p) => { p.registry_mappings = m; })} />
        {editable && (
          <p className="mt-1 text-xs text-slate-500">
            Mapping changes apply to images when you regenerate the default plan; otherwise edit the service images directly.
          </p>
        )}
      </Card>

      {Object.entries(draft.services).sort(([a], [b]) => a.localeCompare(b)).map(([key, s]) => (
        <ServiceCard key={key} service={s} disabled={!editable}
          issues={[...errors, ...warnings].filter((i) => i.service === key)}
          onChange={(fn) => update((p) => fn(p.services[key]))} />
      ))}
    </div>
  );
}

function CreatePlan({ migration, editable, onCreated }: {
  migration: Migration; editable: boolean; onCreated: (r: PlanResponse) => void;
}) {
  const [mappings, setMappings] = useState<RegistryMapping[]>([]);
  const action = useAction();
  const create = async () => {
    const r = await action.run(() => api.post<PlanResponse>(`/migrations/${migration.id}/plan`, {
      registry_mappings: mappings.filter((m) => m.source_prefix.trim() && m.target_prefix.trim()),
    }));
    if (r) onCreated(r);
  };
  return (
    <div className="space-y-3 text-sm">
      <p className="text-slate-600">
        No plan yet. The default plan is derived deterministically from snapshot v{migration.snapshot_version ?? "—"}: workload
        kinds, images, ports, probes (only from healthchecks), resources and storage. Anything the source does not state is
        marked for review instead of guessed.
      </p>
      {migration.state === "DRAFT" && <Notice tone="warn">Resolve the Compose invocation first.</Notice>}
      <RegistryMappings mappings={mappings} disabled={!editable} onChange={setMappings} />
      <ErrorBanner error={action.error} />
      {editable && <Button disabled={action.busy} onClick={() => void create()}>Generate default plan</Button>}
    </div>
  );
}

function RegistryMappings({ mappings, disabled, onChange }: {
  mappings: RegistryMapping[]; disabled: boolean; onChange: (m: RegistryMapping[]) => void;
}) {
  const set = (i: number, patch: Partial<RegistryMapping>) => onChange(mappings.map((m, j) => (j === i ? { ...m, ...patch } : m)));
  return (
    <div className="mt-3">
      <h4 className="mb-1 text-sm font-medium">Registry mappings</h4>
      <p className="mb-2 text-xs text-slate-500">
        Longest matching prefix wins, on whole path segments; tags and digests are kept. Images are never rebuilt.
      </p>
      {mappings.map((m, i) => (
        <div key={i} className="mb-1 flex items-center gap-2">
          <input aria-label={`Source prefix ${i + 1}`} className={inputCls} placeholder="registry.internal:5000" value={m.source_prefix}
            disabled={disabled} onChange={(e) => set(i, { source_prefix: e.target.value })} />
          <span aria-hidden>→</span>
          <input aria-label={`Target prefix ${i + 1}`} className={inputCls} placeholder="image-registry.openshift-image-registry.svc:5000/team"
            value={m.target_prefix} disabled={disabled} onChange={(e) => set(i, { target_prefix: e.target.value })} />
          {!disabled && <Button variant="ghost" onClick={() => onChange(mappings.filter((_, j) => j !== i))}>Remove</Button>}
        </div>
      ))}
      {!disabled && (
        <Button variant="ghost" onClick={() => onChange([...mappings, { source_prefix: "", target_prefix: "" }])}>Add mapping</Button>
      )}
    </div>
  );
}

function Issues({ title, items, tone }: { title: string; items: PlanIssue[]; tone: "warn" | "info" }) {
  if (!items.length) return null;
  return (
    <Notice tone={tone}>
      <strong>{title}</strong>
      <ul className="mt-1 list-disc pl-5">
        {items.map((i, n) => <li key={n}>{i.service ? <code>{i.service}</code> : "plan"} · {i.field}: {i.message}</li>)}
      </ul>
    </Notice>
  );
}

function TextField({ label, hint, value, disabled, onChange }: {
  label: string; hint?: string; value: string; disabled: boolean; onChange: (v: string) => void;
}) {
  return (
    <Field label={label} hint={hint}>
      <input aria-label={label} className={inputCls} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)} />
    </Field>
  );
}

export function probeText(p: PlanProbe): string {
  const target = p.type === "exec" ? (p.command ?? []).join(" ") : p.type === "http" ? `GET ${p.path} :${p.port}` : `tcp :${p.port}`;
  const timing = [p.period_seconds && `every ${p.period_seconds}s`, p.timeout_seconds && `timeout ${p.timeout_seconds}s`,
    p.failure_threshold && `${p.failure_threshold} failures`, p.initial_delay_seconds && `delay ${p.initial_delay_seconds}s`]
    .filter(Boolean).join(", ");
  return `${p.type}: ${target}${timing ? ` (${timing})` : ""}`;
}

function ServiceCard({ service: s, disabled, issues, onChange }: {
  service: ServicePlan; disabled: boolean; issues: PlanIssue[]; onChange: (fn: (s: ServicePlan) => void) => void;
}) {
  const review = s.notes.filter((n) => n.severity === "review").length;
  const off = disabled || !s.include;
  const svc = s.source_service;
  return (
    <Card title={<span className="flex flex-wrap items-center gap-2">{svc}
      {s.name !== svc && <span className="text-xs text-slate-500">→ {s.name}</span>}
      {s.include ? <Badge tone="info">{s.kind}</Badge> : <Badge tone="draft">excluded</Badge>}
      {review > 0 && <Badge tone="needs_review">{`${review} to review`}</Badge>}
      {issues.length > 0 && <Badge tone="failed">{`${issues.length} issue(s)`}</Badge>}
    </span>}>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" aria-label={`Include ${svc}`} checked={s.include} disabled={disabled}
            onChange={(e) => onChange((x) => { x.include = e.target.checked; })} /> Include in migration
        </label>
        <Field label="Workload kind">
          <select aria-label={`Kind ${svc}`} className={inputCls} value={s.kind} disabled={off}
            onChange={(e) => onChange((x) => { x.kind = e.target.value as WorkloadKind; })}>
            {KINDS.map((k) => <option key={k}>{k}</option>)}
          </select>
        </Field>
        {(s.kind === "Deployment" || s.kind === "StatefulSet") && (
          <Field label="Replicas">
            <input aria-label={`Replicas ${svc}`} type="number" min={0} max={100} className={inputCls} value={s.replicas} disabled={off}
              onChange={(e) => onChange((x) => { x.replicas = Math.max(0, Math.min(100, Number(e.target.value) || 0)); })} />
          </Field>
        )}
        {s.kind === "CronJob" && (
          <Field label="Schedule" hint="cron, e.g. 0 2 * * *">
            <input aria-label={`Schedule ${svc}`} className={inputCls} value={s.schedule ?? ""} disabled={off}
              onChange={(e) => onChange((x) => { x.schedule = nul(e.target.value); })} />
          </Field>
        )}
        <Field label="Resource name">
          <input aria-label={`Name ${svc}`} className={inputCls} value={s.name} disabled={off}
            onChange={(e) => onChange((x) => { x.name = e.target.value.trim(); })} />
        </Field>
      </div>
      <div className="mt-3">
        <Field label="Target image" hint={s.source_image ? `source: ${s.source_image}` : "source declares no image"}>
          <input aria-label={`Image ${svc}`} className={inputCls} value={s.image ?? ""} disabled={off}
            onChange={(e) => onChange((x) => { x.image = nul(e.target.value); })} />
        </Field>
      </div>
      {(s.command || s.args) && (
        <p className="mt-2 text-xs text-slate-600">
          {s.command && <>command <code>{JSON.stringify(s.command)}</code> </>}{s.args && <>args <code>{JSON.stringify(s.args)}</code></>}
        </p>
      )}

      <h4 className="mb-1 mt-3 text-sm font-medium">Ports and exposure</h4>
      {s.ports.length === 0 ? <p className="text-xs text-slate-500">No ports — no Service is created.</p> : (
        <p className="text-xs">{s.ports.map((p) => `${p.name} ${p.port}/${p.protocol}`).join(" · ")}</p>
      )}
      {s.ports.length > 0 && (s.kind === "Deployment" || s.kind === "StatefulSet") && (
        <div className="mt-2 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" aria-label={`Route ${svc}`} checked={s.route.enabled} disabled={off}
              onChange={(e) => onChange((x) => { x.route.enabled = e.target.checked; })} /> Expose with a Route
          </label>
          {s.route.enabled && <>
            <Field label="Route port">
              <select aria-label={`Route port ${svc}`} className={inputCls} value={s.route.port_name ?? s.ports[0].name} disabled={off}
                onChange={(e) => onChange((x) => { x.route.port_name = e.target.value; })}>
                {s.ports.map((p) => <option key={p.name}>{p.name}</option>)}
              </select>
            </Field>
            <Field label="Host" hint="empty = generated">
              <input aria-label={`Route host ${svc}`} className={inputCls} value={s.route.host ?? ""} disabled={off}
                onChange={(e) => onChange((x) => { x.route.host = nul(e.target.value); })} />
            </Field>
            <Field label="TLS termination">
              <select aria-label={`TLS ${svc}`} className={inputCls} value={s.route.tls_termination ?? "none"} disabled={off}
                onChange={(e) => onChange((x) => {
                  x.route.tls_termination = e.target.value === "none" ? null : e.target.value as "edge" | "reencrypt" | "passthrough";
                })}>
                {["edge", "reencrypt", "passthrough", "none"].map((t) => <option key={t}>{t}</option>)}
              </select>
            </Field>
          </>}
        </div>
      )}

      <h4 className="mb-1 mt-3 text-sm font-medium">Probes</h4>
      {!s.probes.readiness && !s.probes.liveness && !s.probes.startup
        ? <p className="text-xs text-slate-500">None configured — probes are only derived from source healthchecks, never invented.</p>
        : (["readiness", "liveness", "startup"] as const).map((k) => s.probes[k] && (
          <p key={k} className="text-xs"><strong>{k}</strong> {probeText(s.probes[k]!)}{" "}
            <span className="text-slate-500">— {s.probes[k]!.evidence}</span></p>
        ))}

      <h4 className="mb-1 mt-3 text-sm font-medium">Resources</h4>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {(["cpu_request", "cpu_limit", "memory_request", "memory_limit"] as const).map((f) => (
          <Field key={f} label={f.replace("_", " ")}>
            <input aria-label={`${f} ${svc}`} className={inputCls} value={s.resources[f] ?? ""} disabled={off}
              placeholder={f.startsWith("cpu") ? "500m" : "512Mi"} onChange={(e) => onChange((x) => { x.resources[f] = nul(e.target.value); })} />
          </Field>
        ))}
      </div>

      {s.storage.length > 0 && <>
        <h4 className="mb-1 mt-3 text-sm font-medium">Storage</h4>
        <Table head={["Mount", "Source", "Target", "Claim", "Size", "Storage class", "Access"]}>
          {s.storage.map((st, i) => (
            <tr key={st.mount_path}>
              <td className="px-2 py-1 font-mono text-xs">{st.mount_path}{st.read_only && " (ro)"}</td>
              <td className="px-2 py-1 text-xs">{st.source_type}{st.source && <> <code>{st.source}</code></>}</td>
              <td className="px-2 py-1">
                <select aria-label={`Storage kind ${st.mount_path}`} className={inputCls} value={st.kind} disabled={off}
                  onChange={(e) => onChange((x) => { x.storage[i].kind = e.target.value as "pvc" | "emptyDir" | "omit"; })}>
                  {["pvc", "emptyDir", "omit"].map((k) => <option key={k}>{k}</option>)}
                </select>
                {st.kind === "omit" && (
                  <input aria-label={`Omit reason ${st.mount_path}`} className={`${inputCls} mt-1`} placeholder="reason (required)"
                    value={st.reason ?? ""} disabled={off} onChange={(e) => onChange((x) => { x.storage[i].reason = nul(e.target.value); })} />
                )}
              </td>
              {st.kind === "pvc" ? <>
                <td className="px-2 py-1"><input aria-label={`Claim ${st.mount_path}`} className={inputCls} value={st.claim_name ?? ""}
                  disabled={off} onChange={(e) => onChange((x) => { x.storage[i].claim_name = nul(e.target.value); })} /></td>
                <td className="px-2 py-1"><input aria-label={`Size ${st.mount_path}`} className={inputCls} value={st.size ?? ""}
                  disabled={off} onChange={(e) => onChange((x) => { x.storage[i].size = nul(e.target.value); })} /></td>
                <td className="px-2 py-1"><input aria-label={`Storage class ${st.mount_path}`} className={inputCls} value={st.storage_class ?? ""}
                  placeholder="plan default" disabled={off} onChange={(e) => onChange((x) => { x.storage[i].storage_class = nul(e.target.value); })} /></td>
                <td className="px-2 py-1">
                  <select aria-label={`Access ${st.mount_path}`} className={inputCls} value={st.access_mode} disabled={off}
                    onChange={(e) => onChange((x) => { x.storage[i].access_mode = e.target.value as "ReadWriteOnce"; })}>
                    {["ReadWriteOnce", "ReadWriteMany", "ReadOnlyMany", "ReadWriteOncePod"].map((a) => <option key={a}>{a}</option>)}
                  </select>
                </td>
              </> : (
                <td colSpan={4} className="px-2 py-1 text-xs text-slate-500">
                  {st.kind === "emptyDir" ? `emptyDir${st.memory_medium ? " (memory)" : ""} — not persistent` : st.reason}
                </td>
              )}
            </tr>
          ))}
        </Table>
      </>}

      {s.notes.length > 0 && (
        <details className="mt-3" open={review > 0}>
          <summary className="cursor-pointer text-sm font-medium">Planner notes ({s.notes.length})</summary>
          <ul className="mt-1 space-y-1 text-xs">
            {s.notes.map((n, i) => (
              <li key={i} className="flex items-start gap-2"><Badge tone={NOTE_TONE[n.severity]}>{n.severity}</Badge>
                <span>{n.field && <code className="mr-1">{n.field}</code>}{n.message}</span></li>
            ))}
          </ul>
        </details>
      )}
    </Card>
  );
}
