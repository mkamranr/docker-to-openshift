/**
 * Simple flow: pick discovered containers -> one namespace -> OpenShift YAML.
 * Step 1 select containers, step 2 name + namespace, step 3 confirm, step 4 result.
 * The detailed project view stays available ("Open advanced view").
 */
import { useCallback, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../app/auth";
import { JobProgress } from "../components/JobProgress";
import {
  Badge, Button, Card, cx, EmptyState, ErrorBanner, Field, Icon, inputCls, Notice, PageHeader, Spinner, useAction, useLoad,
} from "../components/ui";
import { ManifestExplorer } from "../features/migrations/ManifestExplorer";
import type { PlatformSettings } from "./AdminSettingsPage";
import { api, ApiError, download } from "../services/api";
import { isTerminal, submitJob } from "../services/jobs";
import type { CompatibilityFinding, DiscoveredContainer, Job, Migration, SourceServer, ValidationReport } from "../services/types";

interface ReviewService {
  name: string; container: string | null; state: string | null; image: string | null; kind: string | null;
  replicas: number | null; ports: string[];
  storage: { mount_path: string; kind: string; size: string | null; reason: string | null; claim?: string | null; read_only?: boolean }[];
  target_image?: string | null; scc?: string | null; access?: "route" | "loadbalancer" | null;
  wait_for?: string[]; probes?: string[];
  config_vars: string[]; secret_vars: string[]; notes: { severity: string; field: string | null; message: string }[];
}
export interface QuickReview {
  migration: Migration; project_id: string; namespace: string; services: ReviewService[];
  findings: CompatibilityFinding[]; blocking_findings: number;
  plan_errors: { service: string | null; field: string; message: string }[];
  plan_warnings: { service: string | null; field: string; message: string }[];
}
interface QuickResult {
  manifest_set: { version: number; digest: string; files: Record<string, string> };
  validation: ValidationReport; state: string;
}

const IP_RE = /^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)$/;
const SIZE_RE = /^[1-9]\d{0,5}(Mi|Gi|Ti)$/;
const NS_RE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
export const toLabel = (s: string) => s.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/-{2,}/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);

const STEPS = ["Select containers", "Name & namespace", "Review", "OpenShift YAML"];

function Steps({ step }: { step: number }) {
  return (
    <ol className="mb-5 flex flex-wrap gap-2" aria-label="Progress">
      {STEPS.map((s, i) => (
        <li key={s} aria-current={i === step ? "step" : undefined}
          className={cx("flex items-center gap-2 rounded-full px-3 py-1 text-xs font-medium ring-1 ring-inset",
            i < step ? "bg-emerald-50 text-emerald-700 ring-emerald-600/20"
              : i === step ? "bg-indigo-600 text-white ring-indigo-600" : "bg-white text-slate-500 ring-slate-200")}>
          <span>{i < step ? "✓" : i + 1}</span>{s}
        </li>
      ))}
    </ol>
  );
}

export function MigratePage() {
  const [step, setStep] = useState(0);
  const [server, setServer] = useState<SourceServer | null>(null);
  const [selected, setSelected] = useState<DiscoveredContainer[]>([]);
  const [review, setReview] = useState<QuickReview | null>(null);
  const [result, setResult] = useState<QuickResult | null>(null);
  const restart = () => { setStep(0); setSelected([]); setReview(null); setResult(null); };

  return (
    <div>
      <PageHeader title="Migrate containers to OpenShift"
        description="Pick running containers, choose one namespace, review, and get ready-to-apply OpenShift YAML. Configuration is taken from the running containers; secrets become placeholders you fill in on the cluster." />
      <Steps step={step} />
      {step === 0 && (
        <SelectStep server={server} onServer={(s) => { setServer(s); setSelected([]); }} selected={selected}
          onSelected={setSelected} onNext={() => setStep(1)} />
      )}
      {step === 1 && server && (
        <NameStep server={server} selected={selected} onBack={() => setStep(0)}
          onReview={(r) => { setReview(r); setStep(2); }} />
      )}
      {step === 2 && review && (
        <ReviewStep review={review} onBack={() => setStep(1)} onGenerated={(r) => { setResult(r); setStep(3); }} />
      )}
      {step === 3 && review && result && <ResultStep review={review} result={result} onRestart={restart} />}
    </div>
  );
}

// ------------------------------------------------------------------------------------------ step 1
function SelectStep({ server, onServer, selected, onSelected, onNext }: {
  server: SourceServer | null; onServer: (s: SourceServer | null) => void;
  selected: DiscoveredContainer[]; onSelected: (c: DiscoveredContainer[]) => void; onNext: () => void;
}) {
  const { can } = useAuth();
  const servers = useLoad(() => api.get<SourceServer[]>("/source-servers"), []);
  const [q, setQ] = useState("");
  const [includeStopped, setIncludeStopped] = useState(false);
  const containers = useLoad(() => (server ? api.get<DiscoveredContainer[]>(`/source-servers/${server.id}/containers`)
    : Promise.resolve([] as DiscoveredContainer[])), [server?.id]);
  const [job, setJob] = useState<Job | null>(null);
  const action = useAction();
  const discover = async () => {
    if (!server) return;
    const j = await action.run(() => submitJob("source.discover", { source_server_id: server.id, include_stopped: includeStopped }));
    if (j) setJob(j);
  };
  const onDiscovered = useCallback((j: Job) => {
    setJob(j);
    if (j.status === "succeeded") { onSelected([]); void containers.reload(); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [containers.reload]);

  const rows = useMemo(() => {
    const t = q.trim().toLowerCase();
    return (containers.data ?? []).filter((c) => !t || [c.name, c.image_reference, c.compose_project, c.compose_service]
      .some((v) => (v ?? "").toLowerCase().includes(t)));
  }, [containers.data, q]);
  const ids = new Set(selected.map((c) => c.id));
  const toggle = (c: DiscoveredContainer) => onSelected(ids.has(c.id) ? selected.filter((x) => x.id !== c.id) : [...selected, c]);
  const allShown = rows.length > 0 && rows.every((c) => ids.has(c.id));
  const toggleAll = () => onSelected(allShown ? selected.filter((c) => !rows.some((r) => r.id === c.id))
    : [...selected, ...rows.filter((r) => !ids.has(r.id))]);

  if (servers.loading && !servers.data) return <Spinner />;
  if ((servers.data ?? []).length === 0) {
    return (
      <EmptyState icon="server" title="No Docker host registered yet"
        action={can("source_server:manage") && <Link to="/source-servers"><Button><Icon name="plus" />Register a server</Button></Link>}>
        Register the Docker host that runs your containers (SSH, read-only). The registration dialog explains how to
        create the account and key.
      </EmptyState>
    );
  }
  return (
    <Card title="1. Select the containers to migrate">
      <ErrorBanner error={servers.error ?? containers.error ?? action.error} />
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Docker host">
          <select className={inputCls + " w-72"} value={server?.id ?? ""}
            onChange={(e) => onServer(servers.data?.find((s) => s.id === e.target.value) ?? null)}>
            <option value="">choose a server…</option>
            {(servers.data ?? []).map((s) => <option key={s.id} value={s.id}>{s.name} ({s.host})</option>)}
          </select>
        </Field>
        {server && (
          <>
            <label className="mb-2 flex items-center gap-1 text-xs text-slate-600">
              <input type="checkbox" checked={includeStopped} onChange={(e) => setIncludeStopped(e.target.checked)} /> include stopped
            </label>
            <Button variant="secondary" className="mb-0.5" onClick={() => void discover()}
              disabled={action.busy || (!!job && !isTerminal(job)) || !server.enabled}>
              <Icon name="refresh" />{containers.data?.length ? "Discover again" : "Discover containers"}
            </Button>
            <input className={inputCls + " mb-0.5 ml-auto w-56"} placeholder="filter by name, image, project" aria-label="filter containers"
              value={q} onChange={(e) => setQ(e.target.value)} />
          </>
        )}
      </div>
      {job && <div className="mt-3"><JobProgress job={job} compact onFinished={onDiscovered} onRetried={setJob} /></div>}
      {server && !server.host_key_fingerprint && (
        <Notice tone="warn">The host key of this server is not registered yet. Open <Link className="underline" to="/source-servers">Source servers</Link> → Scan host key first.</Notice>
      )}
      {server && (containers.loading && !containers.data ? <Spinner /> : (
        <div className="mt-3 overflow-x-auto rounded-lg border border-slate-200">
          <table className="min-w-full text-left text-sm">
            <thead className="bg-slate-50 text-xs font-medium uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-3 py-2"><input type="checkbox" aria-label="select all shown" checked={allShown} onChange={toggleAll} /></th>
                <th className="px-3 py-2">Container</th><th className="px-3 py-2">State</th><th className="px-3 py-2">Image</th>
                <th className="px-3 py-2">Compose project / service</th><th className="px-3 py-2">Ports</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {rows.length === 0 && (
                <tr><td colSpan={6} className="px-3 py-6 text-center text-slate-500">
                  {containers.data?.length ? "No container matches the filter." : "No containers discovered yet — click Discover containers."}
                </td></tr>
              )}
              {rows.map((c) => (
                <tr key={c.id} className={cx("cursor-pointer hover:bg-slate-50", ids.has(c.id) && "bg-indigo-50/60")} onClick={() => toggle(c)}>
                  <td className="px-3 py-2" onClick={(e) => e.stopPropagation()}>
                    <input type="checkbox" aria-label={`select ${c.name}`} checked={ids.has(c.id)} onChange={() => toggle(c)} />
                  </td>
                  <td className="px-3 py-2 font-medium text-slate-900">{c.name}</td>
                  <td className="px-3 py-2"><Badge tone={c.state === "running" ? "ok" : "exited"}>{c.state ?? "?"}</Badge></td>
                  <td className="px-3 py-2 font-mono text-xs">{c.image_reference}</td>
                  <td className="px-3 py-2 text-xs text-slate-600">{c.compose_project ? `${c.compose_project} / ${c.compose_service ?? ""}` : "—"}</td>
                  <td className="px-3 py-2 text-xs">{(c.ports ?? []).map((p) => p.raw).join(", ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
      <div className="mt-4 flex items-center justify-between">
        <span className="text-sm text-slate-600">{selected.length} container(s) selected</span>
        <Button onClick={onNext} disabled={!server || selected.length === 0}>Next</Button>
      </div>
    </Card>
  );
}

// ------------------------------------------------------------------------------------------ step 2
function NameStep({ server, selected, onBack, onReview }: {
  server: SourceServer; selected: DiscoveredContainer[]; onBack: () => void; onReview: (r: QuickReview) => void;
}) {
  const suggested = selected.find((c) => c.compose_project)?.compose_project ?? selected[0]?.name ?? "app";
  const [name, setName] = useState(toLabel(suggested) || "app");
  const [namespace, setNamespace] = useState(toLabel(suggested) || "app");
  const registry = useLoad(() => api.get<PlatformSettings>("/settings"), []);
  const { can } = useAuth();
  const [access, setAccess] = useState<"route" | "loadbalancer" | "none">("route");
  const [lbIp, setLbIp] = useState("");
  const [lbPort, setLbPort] = useState("80");
  const action = useAction();
  const nsOk = NS_RE.test(namespace);
  const ipOk = !lbIp.trim() || IP_RE.test(lbIp.trim());
  const portOk = access !== "loadbalancer" || (/^\d{1,5}$/.test(lbPort) && +lbPort >= 1 && +lbPort <= 65535);
  const submit = async () => {
    const r = await action.run(() => api.post<QuickReview>("/quick-migrations", {
      source_server_id: server.id, container_ids: selected.map((c) => c.id), name: name.trim(), target_namespace: namespace,
      external_access: access,
      load_balancer_ip: access === "loadbalancer" && lbIp.trim() ? lbIp.trim() : null,
      ...(access === "loadbalancer" ? { load_balancer_port: +lbPort } : {}),
    }));
    if (r) onReview(r);
  };
  return (
    <Card title="2. Name the application and choose the namespace">
      <p className="mb-4 text-sm text-slate-600">
        All {selected.length} selected container(s) are deployed into one OpenShift namespace:{" "}
        <span className="font-medium text-slate-800">{selected.map((c) => c.name).join(", ")}</span>.
      </p>
      <div className="grid max-w-2xl gap-4 sm:grid-cols-2">
        <Field label="Application name" hint="Used for labels and the project name">
          <input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="OpenShift namespace" hint={nsOk ? "lowercase letters, digits and '-'" : <span className="text-red-600">lowercase letters, digits and '-' only (max 63)</span>}>
          <input className={inputCls + " font-mono"} value={namespace} onChange={(e) => setNamespace(e.target.value)} />
        </Field>
        <div className="sm:col-span-2" aria-label="Image registry">
          <div className="text-sm font-medium text-slate-700">Images</div>
          {registry.data ? (
            <p className="mt-1 text-sm text-slate-600">
              {registry.data.label}: <code className="text-xs">{registry.data.pattern.replace("{namespace}", namespace || "<namespace>")}</code>
              <span className="text-slate-500"> — set by an administrator{can("settings:admin") && <> in <Link className="text-indigo-600 hover:underline" to="/admin/settings">Settings</Link></>}.
              Push the images there before deploying.</span>
            </p>
          ) : <ErrorBanner error={registry.error} />}
        </div>
        <Field label="External access" hint="for containers that publish a port on the Docker host (databases are never exposed)">
          <select className={inputCls} value={access} onChange={(e) => setAccess(e.target.value as typeof access)}>
            <option value="route">OpenShift Route (HTTPS)</option>
            <option value="loadbalancer">LoadBalancer with a fixed IP (MetalLB)</option>
            <option value="none">None — inside the cluster only</option>
          </select>
        </Field>
        {access === "loadbalancer" && (
          <Field label="MetalLB IP" hint={ipOk ? "optional — leave empty to fill it in the YAML later" : <span className="text-red-600">not an IPv4 address</span>}>
            <input className={inputCls + " font-mono"} value={lbIp} placeholder="10.0.0.50" onChange={(e) => setLbIp(e.target.value)} />
          </Field>
        )}
        {access === "loadbalancer" && (
          <Field label="Port on the external IP" hint={portOk ? "the app's published port is reached on this port (e.g. 80 → 8000)" : <span className="text-red-600">1–65535</span>}>
            <input className={inputCls + " font-mono"} value={lbPort} inputMode="numeric" onChange={(e) => setLbPort(e.target.value.trim())} />
          </Field>
        )}
      </div>
      <ErrorBanner error={action.error} />
      <div className="mt-5 flex justify-between">
        <Button variant="secondary" onClick={onBack} disabled={action.busy}>Back</Button>
        <Button onClick={() => void submit()} disabled={action.busy || !nsOk || !name.trim() || !ipOk || !portOk}>
          {action.busy ? <><Spinner /> Analysing…</> : "Review"}
        </Button>
      </div>
    </Card>
  );
}

// ------------------------------------------------------------------------------------------ step 3
function VarList({ names, secret }: { names: string[]; secret?: boolean }) {
  if (names.length === 0) return <span className="text-slate-400">none</span>;
  return (
    <details>
      <summary className="cursor-pointer text-slate-700">{names.length} {secret ? "secret" : "setting"}{names.length === 1 ? "" : "s"}</summary>
      <div className="mt-1 flex flex-wrap gap-1">
        {names.map((n) => <code key={n} className={cx("rounded px-1.5 py-0.5 text-[11px]", secret ? "bg-amber-50 text-amber-800" : "bg-slate-100")}>{n}</code>)}
      </div>
    </details>
  );
}

function ReviewStep({ review, onBack, onGenerated }: { review: QuickReview; onBack: () => void; onGenerated: (r: QuickResult) => void }) {
  const [reason, setReason] = useState("");
  const action = useAction();
  const blocking = review.blocking_findings;
  const secrets = review.services.reduce((n, s) => n + s.secret_vars.length, 0);
  // One row per PVC claim (a claim can be mounted by several services), size editable before generating.
  const volumes = new Map<string, { size: string; mounts: string[]; code: boolean }>();
  for (const s of review.services) {
    for (const v of s.storage) {
      if (v.kind !== "pvc" || !v.claim) continue;
      const row = volumes.get(v.claim) ?? { size: v.size ?? "10Gi", mounts: [], code: !!v.read_only };
      row.mounts.push(`${s.name}:${v.mount_path}`);
      volumes.set(v.claim, row);
    }
  }
  const [sizes, setSizes] = useState<Record<string, string>>(() =>
    Object.fromEntries([...volumes].map(([claim, v]) => [claim, v.size])));
  const sizesOk = Object.values(sizes).every((v) => SIZE_RE.test(v.trim()));
  const generate = async () => {
    const chosen = Object.fromEntries(Object.entries(sizes).map(([k, v]) => [k, v.trim()]));
    const r = await action.run(() => api.post<QuickResult>(`/quick-migrations/${review.migration.id}/generate`,
      { accept_reason: reason.trim() || null, ...(Object.keys(chosen).length ? { sizes: chosen } : {}) }));
    if (r) onGenerated(r);
  };
  const forbidden = action.error instanceof ApiError && action.error.code === "approval_required";
  return (
    <div className="space-y-4">
      <Card title={`3. Review — namespace ${review.namespace}`}>
        <div className="overflow-x-auto rounded-lg border border-slate-200">
          <table className="min-w-full text-left text-sm">
            <thead className="bg-slate-50 text-xs font-medium uppercase tracking-wide text-slate-500">
              <tr><th className="px-3 py-2">Service</th><th className="px-3 py-2">Image</th><th className="px-3 py-2">Workload</th>
                <th className="px-3 py-2">Ports</th><th className="px-3 py-2">Storage</th><th className="px-3 py-2">Settings</th><th className="px-3 py-2">Secrets</th></tr>
            </thead>
            <tbody className="divide-y divide-slate-100 align-top">
              {review.services.map((s) => (
                <tr key={s.name}>
                  <td className="px-3 py-2"><div className="font-medium text-slate-900">{s.name}</div><div className="text-xs text-slate-500">from {s.container}</div></td>
                  <td className="px-3 py-2 font-mono text-xs">{s.image}
                    {s.target_image && s.target_image !== s.image && <div className="text-slate-500">→ {s.target_image}</div>}</td>
                  <td className="px-3 py-2 text-xs">{s.kind}{s.replicas != null && ` × ${s.replicas}`}
                    {s.scc === "anyuid" && <div className="text-amber-700">needs the anyuid SCC</div>}
                    {s.wait_for?.map((w) => <div key={w} className="text-slate-500">waits for {w}</div>)}
                    {s.probes?.map((p) => <div key={p} className="truncate text-slate-500" title={p}>{p}</div>)}</td>
                  <td className="px-3 py-2 text-xs">{s.ports.join(", ") || "—"}
                    {s.access && <div className="text-slate-500">{s.access === "route" ? "Route (HTTPS)" : "LoadBalancer"}</div>}</td>
                  <td className="px-3 py-2 text-xs">{s.storage.length === 0 ? "—" : s.storage.map((v) => (
                    <div key={v.mount_path}><code>{v.mount_path}</code> → {v.claim ? <>PVC <code>{v.claim}</code></> : v.kind}{v.size ? ` ${v.size}` : ""}</div>))}</td>
                  <td className="px-3 py-2 text-xs"><VarList names={s.config_vars} /></td>
                  <td className="px-3 py-2 text-xs"><VarList names={s.secret_vars} secret /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {volumes.size > 0 && (
          <div className="mt-4" role="group" aria-label="Volume sizes">
            <div className="mb-1 text-sm font-medium text-slate-700">Volume sizes</div>
            <p className="mb-2 text-xs text-slate-500">Set each PVC to the data you will copy plus growth (e.g. 500Mi, 10Gi, 1Ti).</p>
            <div className="grid max-w-2xl gap-2">
              {[...volumes].map(([claim, v]) => {
                const ok = SIZE_RE.test((sizes[claim] ?? "").trim());
                return (
                  <label key={claim} className="flex items-center gap-3 text-sm">
                    <code className="w-40 shrink-0 truncate" title={claim}>{claim}</code>
                    <input aria-label={`size of ${claim}`} className={cx(inputCls, "w-28 font-mono", !ok && "border-red-400")}
                      value={sizes[claim] ?? ""} onChange={(e) => setSizes({ ...sizes, [claim]: e.target.value })} />
                    <span className="truncate text-xs text-slate-500">{v.code ? "code (read-only) · " : ""}{v.mounts.join(", ")}</span>
                  </label>
                );
              })}
            </div>
          </div>
        )}
        {secrets > 0 && (
          <Notice><Icon name="key" /> {secrets} secret value(s) are never written to the YAML. They go into one Secret,
            created once from a template with <code>__CMP_PLACEHOLDER__</code> values, before the first deployment.</Notice>
        )}
        {review.plan_errors.length > 0 && (
          <Notice tone="warn">{review.plan_errors.map((e, i) => <div key={i}>{e.service ? `${e.service}: ` : ""}{e.message}</div>)}</Notice>
        )}
      </Card>

      <Card title={`Things to check (${review.findings.length})`}>
        {review.findings.length === 0 ? <p className="text-sm text-slate-600">No compatibility issues found.</p> : (
          <ul className="divide-y divide-slate-100">
            {review.findings.map((f) => (
              <li key={f.id} className="flex gap-3 py-2 text-sm">
                <Badge tone={f.severity}>{f.severity}</Badge>
                <div><div className="font-medium text-slate-800">{f.title} <span className="font-normal text-slate-500">· {f.component}</span></div>
                  <div className="text-slate-600">{f.description}</div>
                  {f.recommendation && <div className="text-xs text-slate-500">→ {f.recommendation}</div>}</div>
              </li>
            ))}
          </ul>
        )}
        {blocking > 0 && (
          <div className="mt-3 rounded-lg border border-orange-200 bg-orange-50 p-3">
            <Field label={`Reason for accepting the ${blocking} critical/high issue(s)`}>
              <textarea className={inputCls + " h-16"} value={reason} onChange={(e) => setReason(e.target.value)}
                placeholder="e.g. reviewed; will run with an elevated SCC in the test namespace" />
            </Field>
          </div>
        )}
      </Card>

      <ErrorBanner error={forbidden ? null : action.error} />
      {forbidden && <Notice tone="warn">Your role cannot confirm a migration. Ask a reviewer or platform admin to open
        <Link className="mx-1 underline" to={`/projects/${review.project_id}`}>this project</Link>and generate it.</Notice>}
      <div className="flex justify-between">
        <Button variant="secondary" onClick={onBack} disabled={action.busy}>Back</Button>
        <Button onClick={() => void generate()} disabled={action.busy || review.plan_errors.length > 0 || !sizesOk || (blocking > 0 && reason.trim().length < 3)}>
          {action.busy ? <><Spinner /> Generating…</> : <><Icon name="check" />Confirm and generate YAML</>}
        </Button>
      </div>
      <p className="text-right text-xs text-slate-500">Confirming is recorded in the audit log as the approval of this configuration.</p>
    </div>
  );
}

function saveText(filename: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/yaml" }));
  const a = document.createElement("a");
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

// ------------------------------------------------------------------------------------------ step 4
function ResultStep({ review, result, onRestart }: { review: QuickReview; result: QuickResult; onRestart: () => void }) {
  const migration = useLoad(() => api.get<Migration>(`/migrations/${review.migration.id}`), [review.migration.id]);
  const action = useAction();
  const [saved, setSaved] = useState<string | null>(null);
  const v = result.validation;
  // The applyable file first, then the Secret template and helper files.
  const yamlFiles = Object.entries(result.manifest_set.files ?? {})
    .filter(([p]) => p.startsWith("openshift/") && p.endsWith(".yaml"))
    .sort(([a], [b]) => a.length - b.length || a.localeCompare(b));
  const pkg = async () => {
    const r = await action.run(() => download(`/migrations/${review.migration.id}/package`));
    if (!r) return;
    const url = URL.createObjectURL(r.blob);
    const a = document.createElement("a");
    a.href = url; a.download = r.filename; a.click();
    URL.revokeObjectURL(url);
    setSaved(r.filename);
  };
  return (
    <div className="space-y-4">
      <Card title={`4. OpenShift YAML for namespace ${review.namespace}`}>
        <div className="flex flex-wrap items-center gap-3">
          <Badge tone={v.passed ? "ok" : "failed"}>{v.passed ? "validation passed" : "validation failed"}</Badge>
          <span className="text-sm text-slate-600">{v.summary.errors} error(s), {v.summary.warnings} warning(s), {v.summary.resources} resources</span>
          <div className="ml-auto flex flex-wrap gap-2">
            <Button onClick={() => void pkg()} disabled={action.busy || !v.passed}><Icon name="download" />Download package (.tar.gz)</Button>
            <Link to={`/projects/${review.project_id}`}><Button variant="secondary">Open advanced view</Button></Link>
            <Button variant="ghost" onClick={onRestart}>Migrate other containers</Button>
          </div>
        </div>
        {yamlFiles.length > 0 && (
          <div className="mt-4 flex flex-wrap items-center gap-2" role="group" aria-label="YAML files">
            <span className="text-sm text-slate-600">YAML files:</span>
            {yamlFiles.map(([path, text]) => (
              <Button key={path} variant="secondary" onClick={() => saveText(path.split("/").pop() || path, text)}>
                <Icon name="file" />{path.split("/").pop()}
              </Button>
            ))}
          </div>
        )}
        <p className="mt-3 text-sm text-slate-600">
          Read the comments at the top of <code>{yamlFiles[0]?.[0].split("/").pop() ?? "the main file"}</code>: they list the steps
          (namespace, images, the Secret, SCC, IP) before <code>oc apply -f</code>.
        </p>
        <ErrorBanner error={action.error} />
        {saved && <Notice tone="success">Saved {saved}. The README in the package lists the deployment steps.</Notice>}
        {!v.passed && <Notice tone="warn">Open the advanced view → Migrations → Validation to see the errors.</Notice>}
      </Card>
      {migration.data ? <ManifestExplorer migration={migration.data} canGenerate={false} onChanged={() => void migration.reload()} /> : <Spinner />}
    </div>
  );
}
