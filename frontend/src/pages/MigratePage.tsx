/**
 * Guided migration of one application, in six steps:
 * 1 Select source (server + Compose application) -> 2 Analyze (compatibility score and findings) ->
 * 3 Configure target (access, volumes) -> 4 Generate manifests -> 5 Validate -> 6 Export.
 * The detailed project view stays available ("Open advanced view").
 */
import { ReactNode, useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../app/auth";
import { JobProgress } from "../components/JobProgress";
import {
  Badge, Button, Card, cx, EmptyState, ErrorBanner, Field, Icon, inputCls, inputSized, Notice, PageHeader, ScoreRing, Spinner, StatTile,
  StatusDot, Stepper, useAction, useLoad,
} from "../components/ui";
import { ManifestExplorer } from "../features/migrations/ManifestExplorer";
import type { PlatformSettings } from "./AdminSettingsPage";
import { api, ApiError, download } from "../services/api";
import { isTerminal, submitJob } from "../services/jobs";
import type { CompatibilityFinding, DiscoveredContainer, Job, Migration, SourceServer, ValidationIssue, ValidationReport } from "../services/types";

interface ReviewService {
  name: string; container: string | null; state: string | null; image: string | null; kind: string | null;
  replicas: number | null; ports: string[];
  storage: { mount_path: string; kind: string; size: string | null; reason: string | null; claim?: string | null; read_only?: boolean }[];
  target_image?: string | null; scc?: string | null; access?: "route" | "loadbalancer" | null;
  wait_for?: string[]; probes?: string[];
  config_vars: string[]; secret_vars: string[]; notes: { severity: string; field: string | null; message: string }[];
}
export interface QuickReview {
  migration: Migration; project_id: string; namespace: string; layout?: Layout; services: ReviewService[];
  findings: CompatibilityFinding[]; blocking_findings: number;
  compatibility?: { score: number; checks: number; passed: number; warnings: number; blockers: number };
  plan_errors: { service: string | null; field: string; message: string }[];
  plan_warnings: { service: string | null; field: string; message: string }[];
}
interface QuickResult {
  manifest_set: { version: number; digest: string; files: Record<string, string> };
  validation: ValidationReport; state: string;
}
type Access = "route" | "loadbalancer" | "none";
// steps: numbered files in deployment order (01-namespace, 02-pvc, ...); single: one file to `oc apply -f`
type Layout = "steps" | "single";
interface Target { access: Access; lbIp: string; lbPort: string; layout: Layout }

const IP_RE = /^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)$/;
const SIZE_RE = /^[1-9]\d{0,5}(Mi|Gi|Ti)$/;
const NS_RE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
export const toLabel = (s: string) => s.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/-{2,}/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);

const STEPS = ["Select Source", "Analyze", "Configure Target", "Generate Manifests", "Validate", "Export"];
const DEFAULT_TARGET: Target = { access: "route", lbIp: "", lbPort: "80", layout: "steps" };

/** PVC claims of the review (a claim can be mounted by several services). */
function claimsOf(review: QuickReview) {
  const volumes = new Map<string, { size: string; mounts: string[]; code: boolean }>();
  for (const s of review.services) {
    for (const v of s.storage) {
      if (v.kind !== "pvc" || !v.claim) continue;
      const row = volumes.get(v.claim) ?? { size: v.size ?? "10Gi", mounts: [], code: !!v.read_only };
      row.mounts.push(`${s.name}:${v.mount_path}`);
      volumes.set(v.claim, row);
    }
  }
  return volumes;
}

export function MigratePage() {
  const [step, setStep] = useState(0);
  const [review, setReview] = useState<QuickReview | null>(null);
  const [target, setTarget] = useState<Target>(DEFAULT_TARGET);
  const [sizes, setSizes] = useState<Record<string, string>>({});
  const [result, setResult] = useState<QuickResult | null>(null);
  const restart = () => { setStep(0); setReview(null); setResult(null); setTarget(DEFAULT_TARGET); setSizes({}); };
  const onReview = (r: QuickReview) => {
    setReview(r);
    setSizes((old) => Object.fromEntries([...claimsOf(r)].map(([claim, v]) => [claim, old[claim] ?? v.size])));
  };
  const jump = (i: number) => {
    if (i > 0) setStep(i);
    else if (window.confirm("Start over with another application?")) restart();
  };

  return (
    <div>
      <PageHeader title="New migration"
        eyebrow={<Link to="/" className="flex items-center gap-1 hover:text-slate-800"><Icon name="arrowLeft" className="h-3.5 w-3.5" />Dashboard</Link>}
        description="Move one application from a Docker server to OpenShift: analyze it, choose how it is exposed, and get validated, ready-to-apply YAML. Secrets become placeholders you fill in on the cluster." />
      <Card className="mb-5"><Stepper steps={STEPS} current={step} onSelect={jump} /></Card>
      {step === 0 && <SelectStep onReview={(r) => { onReview(r); setResult(null); setTarget(DEFAULT_TARGET); setStep(1); }} />}
      {step === 1 && review && <AnalyzeStep review={review} onBack={restart} onNext={() => setStep(2)} />}
      {step === 2 && review && (
        <ConfigureStep review={review} target={target} sizes={sizes} onSizes={setSizes} onBack={() => setStep(1)}
          onNext={(r, t) => { if (r) { onReview(r); setResult(null); } setTarget(t); setStep(3); }} />
      )}
      {step === 3 && review && (
        <GenerateStep review={review} target={target} sizes={sizes} onBack={() => setStep(2)}
          onGenerated={(r) => { setResult(r); setStep(4); }} />
      )}
      {step === 4 && review && result && <ValidateStep review={review} result={result} onBack={() => setStep(2)} onNext={() => setStep(5)} />}
      {step === 5 && review && result && <ExportStep review={review} result={result} onRestart={restart} />}
    </div>
  );
}

function StepFooter({ onBack, back = "Back", children }: { onBack?: () => void; back?: string; children: ReactNode }) {
  return (
    <div className="mt-5 flex items-center justify-between gap-3 border-t border-slate-100 pt-4">
      {onBack ? <Button variant="secondary" onClick={onBack}><Icon name="arrowLeft" />{back}</Button> : <span />}
      <div className="flex items-center gap-2">{children}</div>
    </div>
  );
}

// ------------------------------------------------------------------------------------------ 1. select source
type AppChoice = { key: string; label: string; containers: DiscoveredContainer[]; name: string };

function SelectStep({ onReview }: { onReview: (r: QuickReview) => void }) {
  const { can } = useAuth();
  const servers = useLoad(() => api.get<SourceServer[]>("/source-servers"), []);
  const [serverId, setServerId] = useState("");
  const server = servers.data?.find((s) => s.id === serverId) ?? null;
  const containers = useLoad(() => (server ? api.get<DiscoveredContainer[]>(`/source-servers/${server.id}/containers`)
    : Promise.resolve([] as DiscoveredContainer[])), [server?.id]);
  const [appKey, setAppKey] = useState("");
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [q, setQ] = useState("");
  const [name, setName] = useState("");
  const [namespace, setNamespace] = useState("");
  const [includeStopped, setIncludeStopped] = useState(false);
  const [job, setJob] = useState<Job | null>(null);
  const action = useAction();

  // Pre-select the only server.
  useEffect(() => {
    if (!serverId && servers.data?.length === 1) setServerId(servers.data[0].id);
  }, [servers.data, serverId]);

  const apps = useMemo<AppChoice[]>(() => {
    const all = containers.data ?? [];
    const byProject = new Map<string, DiscoveredContainer[]>();
    for (const c of all) if (c.compose_project) byProject.set(c.compose_project, [...(byProject.get(c.compose_project) ?? []), c]);
    const compose = [...byProject].sort(([a], [b]) => a.localeCompare(b))
      .map(([p, cs]) => ({ key: `p:${p}`, label: `${p} (${cs.length} container${cs.length === 1 ? "" : "s"})`, containers: cs, name: p }));
    const standalone = all.filter((c) => !c.compose_project).sort((a, b) => a.name.localeCompare(b.name))
      .map((c) => ({ key: `c:${c.id}`, label: c.name, containers: [c], name: c.name }));
    return [...compose, ...standalone];
  }, [containers.data]);
  const app = apps.find((a) => a.key === appKey) ?? null;
  const custom = appKey === "*";
  const pool = useMemo(() => (custom ? (containers.data ?? []) : app?.containers ?? []), [custom, containers.data, app]);
  const shown = useMemo(() => {
    const t = q.trim().toLowerCase();
    return pool.filter((c) => !t || [c.name, c.image_reference, c.compose_project, c.compose_service].some((v) => (v ?? "").toLowerCase().includes(t)));
  }, [pool, q]);
  const selected = (containers.data ?? []).filter((c) => picked.has(c.id));

  const chooseApp = (key: string) => {
    setAppKey(key);
    setQ("");
    const a = apps.find((x) => x.key === key);
    setPicked(new Set(a ? a.containers.map((c) => c.id) : []));
    if (a) { setName(toLabel(a.name) || "app"); setNamespace(toLabel(a.name) || "app"); }
  };
  const toggle = (id: string) => setPicked((s) => {
    const n = new Set(s);
    if (n.has(id)) n.delete(id); else n.add(id);
    return n;
  });

  const discover = async () => {
    if (!server) return;
    const j = await action.run(() => submitJob("source.discover", { source_server_id: server.id, include_stopped: includeStopped }));
    if (j) setJob(j);
  };
  const onDiscovered = useCallback((j: Job) => {
    setJob(j);
    if (j.status === "succeeded") { setAppKey(""); setPicked(new Set()); void containers.reload(); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [containers.reload]);

  const nsOk = NS_RE.test(namespace);
  const analyze = async () => {
    if (!server) return;
    const r = await action.run(() => api.post<QuickReview>("/quick-migrations", {
      source_server_id: server.id, container_ids: selected.map((c) => c.id), name: name.trim() || namespace,
      target_namespace: namespace, external_access: "route", layout: DEFAULT_TARGET.layout,
    }));
    if (r) onReview(r);
  };

  if (servers.loading && !servers.data) return <Spinner />;
  if ((servers.data ?? []).length === 0) {
    return (
      <EmptyState icon="server" title="No Docker servers yet"
        action={can("source_server:manage") && <Link to="/source-servers"><Button><Icon name="plus" />Add a server</Button></Link>}>
        Add the server that runs your containers. You get one command to run on it, and it connects itself to the platform.
      </EmptyState>
    );
  }
  const health = !server ? "unknown" : !server.enabled || (server.last_test_status && server.last_test_status !== "ok") ? "bad"
    : server.last_test_status === "ok" || server.last_discovery_at ? "ok" : "unknown";
  const composeApps = apps.filter((a) => a.key.startsWith("p:"));
  const standaloneApps = apps.filter((a) => a.key.startsWith("c:"));

  return (
    <Card title="1. Select source" subtitle="Choose a Docker server and the application to migrate.">
      <ErrorBanner error={servers.error ?? containers.error ?? action.error} />
      <div className="grid gap-4 lg:grid-cols-2">
        <Field label="Docker server *">
          <div className="relative">
            <span className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2"><StatusDot tone={health} /></span>
            <select className={inputCls + " pl-7"} value={serverId}
              onChange={(e) => { setServerId(e.target.value); setAppKey(""); setPicked(new Set()); setJob(null); }}>
              <option value="">choose a server…</option>
              {(servers.data ?? []).map((s) => <option key={s.id} value={s.id}>{s.name} ({s.host})</option>)}
            </select>
          </div>
        </Field>
        <Field label="Compose application *">
          <select className={inputCls} value={appKey} onChange={(e) => chooseApp(e.target.value)}
            disabled={!server || (containers.loading && !containers.data)}>
            <option value="">{!server ? "choose a server first" : apps.length ? "choose an application…" : "no containers discovered yet"}</option>
            {composeApps.length > 0 && (
              <optgroup label="Compose applications">
                {composeApps.map((a) => <option key={a.key} value={a.key}>{a.label}</option>)}
              </optgroup>
            )}
            {standaloneApps.length > 0 && (
              <optgroup label="Standalone containers">
                {standaloneApps.map((a) => <option key={a.key} value={a.key}>{a.label}</option>)}
              </optgroup>
            )}
            {apps.length > 0 && <option value="*">Choose containers myself…</option>}
          </select>
        </Field>
      </div>

      {server && (
        <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-slate-600">
          <span>{containers.data?.length ?? 0} container(s) discovered on {server.name}
            {server.last_discovery_at && ` · last discovery ${new Date(server.last_discovery_at).toLocaleString()}`}</span>
          <label className="flex items-center gap-1"><input type="checkbox" checked={includeStopped} onChange={(e) => setIncludeStopped(e.target.checked)} /> include stopped</label>
          <Button variant="ghost" onClick={() => void discover()} disabled={action.busy || (!!job && !isTerminal(job)) || !server.enabled}>
            <Icon name="refresh" />{containers.data?.length ? "Discover again" : "Discover containers"}
          </Button>
        </div>
      )}
      {job && <div className="mt-2"><JobProgress job={job} compact onFinished={onDiscovered} onRetried={setJob} /></div>}
      {server && !server.host_key_fingerprint && (
        <Notice tone="warn">The host key of this server is not registered yet. Open <Link className="underline" to="/source-servers">Docker servers</Link> → Scan host key first.</Notice>
      )}

      {(app || custom) && (
        <div className="mt-4">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <span className="text-sm font-medium text-slate-700">Containers to migrate</span>
            {custom && (
              <input className={inputSized("w-60")} placeholder="filter by name, image, project" aria-label="filter containers"
                value={q} onChange={(e) => setQ(e.target.value)} />
            )}
          </div>
          <ul className="max-h-72 divide-y divide-slate-100 overflow-y-auto rounded-lg border border-slate-200">
            {shown.length === 0 && <li className="px-3 py-4 text-center text-sm text-slate-500">No container matches the filter.</li>}
            {shown.map((c) => (
              <li key={c.id}>
                <label className={cx("flex cursor-pointer items-center gap-3 px-3 py-2 text-sm hover:bg-slate-50", picked.has(c.id) && "bg-indigo-50/50")}>
                  <input type="checkbox" aria-label={`select ${c.name}`} checked={picked.has(c.id)} onChange={() => toggle(c.id)} />
                  <span className="font-medium text-slate-900">{c.name}</span>
                  <Badge tone={c.state === "running" ? "running" : "exited"}>{c.state ?? "?"}</Badge>
                  <span className="truncate font-mono text-xs text-slate-500">{c.image_reference}</span>
                  <span className="ml-auto hidden text-xs text-slate-500 sm:block">
                    {c.compose_project ? `${c.compose_project} / ${c.compose_service ?? ""}` : ""}
                    {c.ports.length ? ` · ${c.ports.map((p) => p.raw).join(", ")}` : ""}
                  </span>
                </label>
              </li>
            ))}
          </ul>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <Field label="Application name" hint="Used for labels and the project name">
              <input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field label="Target OpenShift namespace *"
              hint={nsOk ? "lowercase letters, digits and '-'" : <span className="text-red-600">lowercase letters, digits and '-' only (max 63)</span>}>
              <input className={inputCls + " font-mono"} value={namespace} onChange={(e) => setNamespace(e.target.value)} />
            </Field>
          </div>
        </div>
      )}

      <StepFooter>
        <span className="text-sm text-slate-600">{selected.length} container(s) selected</span>
        <Button onClick={() => void analyze()} disabled={action.busy || !server || selected.length === 0 || !nsOk}>
          {action.busy ? <><Spinner /> Analyzing…</> : <>Analyze compatibility<Icon name="arrowRight" /></>}
        </Button>
      </StepFooter>
    </Card>
  );
}

// ------------------------------------------------------------------------------------------ 2. analyze
const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

function AnalyzeStep({ review, onBack, onNext }: { review: QuickReview; onBack: () => void; onNext: () => void }) {
  const c = review.compatibility ?? { score: 100, checks: 0, passed: 0, warnings: 0, blockers: review.blocking_findings };
  const findings = [...review.findings].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  const attention = c.blockers > 0 || c.warnings > 0;
  return (
    <Card title="2. Compatibility analysis" subtitle={`${review.services.length} service(s) checked against the OpenShift rules`}
      actions={attention ? <Badge tone="warning">Needs attention</Badge> : <Badge tone="ok">Ready</Badge>}>
      <div className="flex flex-wrap items-center gap-8">
        <ScoreRing score={c.score} />
        <ul className="space-y-2 text-sm" aria-label="Analysis summary">
          <li className="flex items-center gap-2"><Icon name="check" className="h-5 w-5 text-emerald-600" /><span className="w-8 font-semibold tabular-nums">{c.passed}</span>Passed</li>
          <li className="flex items-center gap-2"><Icon name="alert" className="h-5 w-5 text-amber-500" /><span className="w-8 font-semibold tabular-nums">{c.warnings}</span>Warnings</li>
          <li className="flex items-center gap-2"><Icon name="x" className="h-5 w-5 text-red-600" /><span className="w-8 font-semibold tabular-nums">{c.blockers}</span>Blockers</li>
        </ul>
        <p className="max-w-md text-sm text-slate-600">
          {c.blockers > 0 ? `${c.blockers} critical/high finding(s) must be fixed or accepted with a reason before generating.`
            : attention ? "No blockers. Review the warnings; they are noted in the generated YAML." : "No compatibility issues found."}
        </p>
      </div>
      {findings.length > 0 && (
        <ul className="mt-5 divide-y divide-slate-100 rounded-lg border border-slate-200">
          {findings.map((f) => (
            <li key={f.id}>
              <details className="group">
                <summary className="flex cursor-pointer list-none items-center before:hidden gap-3 px-3 py-2.5 hover:bg-slate-50">
                  <span className="w-16"><Badge tone={f.severity}>{f.severity}</Badge></span>
                  <span className="min-w-0 flex-1">
                    <span className="block text-sm font-medium text-slate-900">{f.title}</span>
                    <span className="block truncate text-xs text-slate-500">
                      {f.component}{f.source_reference?.file && ` · ${f.source_reference.file}${f.source_reference.line ? `:${f.source_reference.line}` : ""}`}
                    </span>
                  </span>
                  <Icon name="chevronRight" className="text-slate-400 transition-transform group-open:rotate-90" />
                </summary>
                <div className="space-y-1 px-3 pb-3 pl-[5.25rem] text-sm">
                  <p className="text-slate-700">{f.description}</p>
                  {f.recommendation && <p className="text-xs text-slate-500">→ {f.recommendation}</p>}
                </div>
              </details>
            </li>
          ))}
        </ul>
      )}
      <StepFooter onBack={onBack} back="Choose another application">
        <Button onClick={onNext}>Configure target<Icon name="arrowRight" /></Button>
      </StepFooter>
    </Card>
  );
}

// ------------------------------------------------------------------------------------------ 3. configure target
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

function ConfigureStep({ review, target, sizes, onSizes, onBack, onNext }: {
  review: QuickReview; target: Target; sizes: Record<string, string>; onSizes: (s: Record<string, string>) => void;
  onBack: () => void; onNext: (r: QuickReview | null, t: Target) => void;
}) {
  const { can } = useAuth();
  const registry = useLoad(() => api.get<PlatformSettings>("/settings"), []);
  const [t, setT] = useState<Target>(target);
  const action = useAction();
  const volumes = claimsOf(review);
  const secrets = review.services.reduce((n, s) => n + s.secret_vars.length, 0);
  const ipOk = !t.lbIp.trim() || IP_RE.test(t.lbIp.trim());
  const portOk = t.access !== "loadbalancer" || (/^\d{1,5}$/.test(t.lbPort) && +t.lbPort >= 1 && +t.lbPort <= 65535);
  const sizesOk = Object.values(sizes).every((v) => SIZE_RE.test(v.trim()));
  const changed = t.access !== target.access || t.layout !== target.layout
    || (t.access === "loadbalancer" && (t.lbIp.trim() !== target.lbIp.trim() || t.lbPort !== target.lbPort));

  const next = async () => {
    if (!changed) { onNext(null, t); return; }
    const r = await action.run(() => api.patch<QuickReview>(`/quick-migrations/${review.migration.id}/target`, {
      external_access: t.access, layout: t.layout,
      load_balancer_ip: t.access === "loadbalancer" && t.lbIp.trim() ? t.lbIp.trim() : null,
      ...(t.access === "loadbalancer" ? { load_balancer_port: +t.lbPort } : {}),
    }));
    if (r) onNext(r, { ...t, lbIp: t.lbIp.trim() });
  };

  return (
    <Card title="3. Configure target" subtitle={<>Namespace <code>{review.namespace}</code> · {review.services.length} service(s)</>}>
      <div className="grid gap-4 lg:grid-cols-3">
        <Field label="YAML files" hint={t.layout === "steps" ? "one file per deployment step, applied in order" : "everything except the namespace in one file"}>
          <select className={inputCls} value={t.layout} onChange={(e) => setT({ ...t, layout: e.target.value as Layout })}>
            <option value="steps">Step by step: numbered files (01-namespace … app-service)</option>
            <option value="single">One file to oc apply -f</option>
          </select>
        </Field>
        <Field label="External access" hint="for containers that publish a port on the Docker host (databases are never exposed)">
          <select className={inputCls} value={t.access} onChange={(e) => setT({ ...t, access: e.target.value as Access })}>
            <option value="route">OpenShift Route (HTTPS)</option>
            <option value="loadbalancer">LoadBalancer with a fixed IP (MetalLB)</option>
            <option value="none">None — inside the cluster only</option>
          </select>
        </Field>
        {t.access === "loadbalancer" && (
          <Field label="MetalLB IP" hint={ipOk ? "optional — leave empty to fill it in the YAML later" : <span className="text-red-600">not an IPv4 address</span>}>
            <input className={inputCls + " font-mono"} value={t.lbIp} placeholder="10.0.0.50" onChange={(e) => setT({ ...t, lbIp: e.target.value })} />
          </Field>
        )}
        {t.access === "loadbalancer" && (
          <Field label="Port on the external IP" hint={portOk ? "the app's published port is reached on this port (e.g. 80 → 8000)" : <span className="text-red-600">1–65535</span>}>
            <input className={inputCls + " font-mono"} value={t.lbPort} inputMode="numeric" onChange={(e) => setT({ ...t, lbPort: e.target.value.trim() })} />
          </Field>
        )}
      </div>

      <div className="mt-4" aria-label="Image registry">
        <div className="text-sm font-medium text-slate-700">Images</div>
        {registry.data ? (
          <p className="mt-1 text-sm text-slate-600">
            {registry.data.label}: <code className="text-xs">{registry.data.pattern.replace("{namespace}", review.namespace)}</code>
            <span className="text-slate-500"> — set by an administrator{can("settings:admin") && <> in <Link className="text-indigo-600 hover:underline" to="/admin/settings">Settings</Link></>}.
              Push the images there before deploying.</span>
          </p>
        ) : <ErrorBanner error={registry.error} />}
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
                  <input aria-label={`size of ${claim}`} className={cx(inputCls, "w-28 font-mono", !ok && "ring-red-400")}
                    value={sizes[claim] ?? ""} onChange={(e) => onSizes({ ...sizes, [claim]: e.target.value })} />
                  <span className="truncate text-xs text-slate-500">{v.code ? "code (read-only) · " : ""}{v.mounts.join(", ")}</span>
                </label>
              );
            })}
          </div>
        </div>
      )}

      <div className="mt-5 overflow-x-auto rounded-lg border border-slate-200">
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
                  <div key={v.mount_path}><code>{v.mount_path}</code> → {v.claim ? <>PVC <code>{v.claim}</code></> : v.kind}
                    {v.claim && sizes[v.claim] ? ` ${sizes[v.claim]}` : v.size ? ` ${v.size}` : ""}</div>))}</td>
                <td className="px-3 py-2 text-xs"><VarList names={s.config_vars} /></td>
                <td className="px-3 py-2 text-xs"><VarList names={s.secret_vars} secret /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {secrets > 0 && (
        <div className="mt-3"><Notice><Icon name="key" /> {secrets} secret value(s) are never written to the YAML. They go into one Secret,
          created once from a template with <code>__CMP_PLACEHOLDER__</code> values, before the first deployment.</Notice></div>
      )}
      {review.plan_errors.length > 0 && (
        <Notice tone="warn">{review.plan_errors.map((e, i) => <div key={i}>{e.service ? `${e.service}: ` : ""}{e.message}</div>)}</Notice>
      )}
      <ErrorBanner error={action.error} />
      <StepFooter onBack={onBack}>
        <Button onClick={() => void next()} disabled={action.busy || !ipOk || !portOk || !sizesOk}>
          {action.busy ? <><Spinner /> Saving…</> : <>Continue<Icon name="arrowRight" /></>}
        </Button>
      </StepFooter>
    </Card>
  );
}

// ------------------------------------------------------------------------------------------ 4. generate
function GenerateStep({ review, target, sizes, onBack, onGenerated }: {
  review: QuickReview; target: Target; sizes: Record<string, string>; onBack: () => void; onGenerated: (r: QuickResult) => void;
}) {
  const [reason, setReason] = useState("");
  const action = useAction();
  const blocking = review.blocking_findings;
  const secrets = review.services.reduce((n, s) => n + s.secret_vars.length, 0);
  const generate = async () => {
    const chosen = Object.fromEntries(Object.entries(sizes).map(([k, v]) => [k, v.trim()]));
    const r = await action.run(() => api.post<QuickResult>(`/quick-migrations/${review.migration.id}/generate`,
      { accept_reason: reason.trim() || null, ...(Object.keys(chosen).length ? { sizes: chosen } : {}) }));
    if (r) onGenerated(r);
  };
  const forbidden = action.error instanceof ApiError && action.error.code === "approval_required";
  const access = target.access === "route" ? "OpenShift Route (HTTPS)"
    : target.access === "loadbalancer" ? `LoadBalancer ${target.lbIp || "(IP set in the YAML)"} : ${target.lbPort}` : "inside the cluster only";
  const rows: [string, ReactNode][] = [
    ["Namespace", <code key="ns">{review.namespace}</code>],
    ["Services", review.services.map((s) => s.name).join(", ")],
    ["External access", access],
    ["YAML files", target.layout === "steps" ? "step by step, numbered files" : "one file"],
    ["Volumes", Object.keys(sizes).length ? Object.entries(sizes).map(([k, v]) => `${k} ${v.trim()}`).join(", ") : "none"],
    ["Secrets", secrets ? `${secrets} value(s), as placeholders` : "none"],
    ["Findings", `${review.findings.length} (${blocking} blocking)`],
  ];
  return (
    <Card title="4. Generate manifests" subtitle="Confirm the configuration. The platform writes the OpenShift YAML and validates it.">
      <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
        {rows.map(([k, v]) => <div key={k} className="contents"><dt className="text-slate-500">{k}</dt><dd className="text-slate-900">{v}</dd></div>)}
      </dl>
      {blocking > 0 && (
        <div className="mt-4 rounded-lg border border-orange-200 bg-orange-50 p-3">
          <Field label={`Reason for accepting the ${blocking} critical/high issue(s)`}>
            <textarea className={inputCls + " h-16"} value={reason} onChange={(e) => setReason(e.target.value)}
              placeholder="e.g. reviewed; will run with an elevated SCC in the test namespace" />
          </Field>
        </div>
      )}
      <div className="mt-3"><ErrorBanner error={forbidden ? null : action.error} /></div>
      {forbidden && <Notice tone="warn">Your role cannot confirm a migration. Ask a reviewer or platform admin to open
        <Link className="mx-1 underline" to={`/projects/${review.project_id}`}>this project</Link>and generate it.</Notice>}
      <StepFooter onBack={onBack}>
        <span className="hidden text-xs text-slate-500 sm:block">Recorded in the audit log as the approval of this configuration.</span>
        <Button onClick={() => void generate()} disabled={action.busy || review.plan_errors.length > 0 || (blocking > 0 && reason.trim().length < 3)}>
          {action.busy ? <><Spinner /> Generating…</> : <><Icon name="check" />Generate manifests</>}
        </Button>
      </StepFooter>
    </Card>
  );
}

// ------------------------------------------------------------------------------------------ 5. validate
const ISSUE_ORDER = ["error", "warning", "info"];

function IssueList({ issues }: { issues: ValidationIssue[] }) {
  if (issues.length === 0) return null;
  return (
    <ul className="mt-4 divide-y divide-slate-100 rounded-lg border border-slate-200 text-sm">
      {issues.slice(0, 50).map((i, n) => (
        <li key={n} className="flex gap-3 px-3 py-2">
          <Badge tone={i.severity === "error" ? "failed" : i.severity === "warning" ? "warning" : "info"}>{i.severity}</Badge>
          <div className="min-w-0">
            <div className="text-slate-800">{i.message}</div>
            <div className="truncate text-xs text-slate-500">{[i.kind, i.name, i.file, i.field].filter(Boolean).join(" · ")}</div>
          </div>
        </li>
      ))}
    </ul>
  );
}

function ValidateStep({ review, result, onBack, onNext }: { review: QuickReview; result: QuickResult; onBack: () => void; onNext: () => void }) {
  const migration = useLoad(() => api.get<Migration>(`/migrations/${review.migration.id}`), [review.migration.id]);
  const v = result.validation;
  const issues = [...(v.schema?.issues ?? []), ...(v.security?.issues ?? [])]
    .sort((a, b) => ISSUE_ORDER.indexOf(a.severity) - ISSUE_ORDER.indexOf(b.severity));
  return (
    <div className="space-y-4">
      <Card title="5. Validate" subtitle={`Manifest version ${result.manifest_set.version} for namespace ${review.namespace}`}
        actions={<Badge tone={v.passed ? "ok" : "failed"}>{v.passed ? "validation passed" : "validation failed"}</Badge>}>
        <div className="grid gap-3 sm:grid-cols-4">
          <StatTile label="Resources" value={v.summary.resources} />
          <StatTile label="Errors" value={v.summary.errors} tone={v.summary.errors ? "bad" : "ok"} />
          <StatTile label="Warnings" value={v.summary.warnings} tone={v.summary.warnings ? "warn" : "neutral"} />
          <StatTile label="Security policy" value={<span className="text-base">{v.security?.policy ?? "—"}</span>} />
        </div>
        <IssueList issues={issues} />
        {!v.passed && <div className="mt-3"><Notice tone="warn">Fix the errors (back in Configure target, or in the advanced view), then generate again.</Notice></div>}
        <StepFooter onBack={onBack} back="Back to configuration">
          <Button onClick={onNext}>Export<Icon name="arrowRight" /></Button>
        </StepFooter>
      </Card>
      {migration.data ? <ManifestExplorer migration={migration.data} canGenerate={false} onChanged={() => void migration.reload()} /> : <Spinner />}
    </div>
  );
}

// ------------------------------------------------------------------------------------------ 6. export
function saveText(filename: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/yaml" }));
  const a = document.createElement("a");
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

function ExportStep({ review, result, onRestart }: { review: QuickReview; result: QuickResult; onRestart: () => void }) {
  const action = useAction();
  const [saved, setSaved] = useState<string | null>(null);
  const v = result.validation;
  const base = (p?: string) => p?.split("/").pop();
  const all = Object.entries(result.manifest_set.files ?? {}).filter(([p]) => p.startsWith("openshift/") && p.endsWith(".yaml"));
  // Step layout: numbered files, in order, each with the title of its "# Step N of M: ..." header line.
  const steps = all.filter(([p]) => /^\d{2}-/.test(base(p) ?? "")).sort(([a], [b]) => a.localeCompare(b))
    .map(([path, text]) => ({ path, text, title: /^# Step \d+ of \d+: (.*)/.exec(text)?.[1] ?? "" }));
  // One-file layout: the applyable file first, then the Secret template and helper files.
  const yamlFiles = steps.length ? [] : all.sort(([a], [b]) => a.length - b.length || a.localeCompare(b));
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
    <Card title="6. Export" subtitle={`OpenShift YAML for namespace ${review.namespace}`}>
      <div className="flex flex-wrap items-center gap-3">
        <Button onClick={() => void pkg()} disabled={action.busy || !v.passed}><Icon name="download" />Download package (.tar.gz)</Button>
        <Link to={`/projects/${review.project_id}`}><Button variant="secondary">Open advanced view</Button></Link>
      </div>
      {steps.length > 0 && (
        <ol className="mt-4 divide-y divide-slate-100 rounded-lg border border-slate-200" aria-label="Deployment steps">
          {steps.map((st, i) => (
            <li key={st.path} className="flex items-center gap-3 px-3 py-2 text-sm">
              <span className="w-6 shrink-0 text-right font-semibold text-slate-400">{i + 1}</span>
              <Button variant="secondary" onClick={() => saveText(base(st.path) || st.path, st.text)}>
                <Icon name="file" />{base(st.path)}
              </Button>
              <span className="min-w-0 text-slate-600">{st.title}</span>
            </li>
          ))}
        </ol>
      )}
      {steps.length > 0 && (
        <p className="mt-3 text-sm text-slate-600">Apply the files in order. The comments at the top of each file have the
          exact command and what to check before the next step.</p>
      )}
      {yamlFiles.length > 0 && (
        <div className="mt-4 flex flex-wrap items-center gap-2" role="group" aria-label="YAML files">
          <span className="text-sm text-slate-600">YAML files:</span>
          {yamlFiles.map(([path, text]) => (
            <Button key={path} variant="secondary" onClick={() => saveText(base(path) || path, text)}>
              <Icon name="file" />{base(path)}
            </Button>
          ))}
        </div>
      )}
      {yamlFiles.length > 0 && <ol className="mt-5 list-inside list-decimal space-y-1 text-sm text-slate-600">
        <li>Push the images to the registry shown in Configure target.</li>
        <li>Create the Secret from <code>{base(yamlFiles.find(([p]) => p.includes("secret"))?.[0]) ?? "the Secret template"}</code> with the real values.</li>
        <li>Read the comments at the top of <code>{base(yamlFiles[0]?.[0]) ?? "the main file"}</code> (namespace, SCC, IP), then run <code>oc apply -f</code>.</li>
      </ol>}
      <div className="mt-3"><ErrorBanner error={action.error} /></div>
      {saved && <Notice tone="success">Saved {saved}. The README in the package lists the deployment steps.</Notice>}
      {!v.passed && <Notice tone="warn">The package can be downloaded once validation passes.</Notice>}
      <StepFooter>
        <Button variant="secondary" onClick={onRestart}><Icon name="plus" />Migrate another application</Button>
      </StepFooter>
    </Card>
  );
}
