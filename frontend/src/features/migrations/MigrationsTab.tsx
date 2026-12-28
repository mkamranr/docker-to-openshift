import { FormEvent, ReactNode, useEffect, useState } from "react";
import { useAuth } from "../../app/auth";
import {
  Badge, Button, Card, cx, EmptyState, ErrorBanner, Field, Icon, inputCls, Modal, Notice, Spinner, Table, Tabs, useAction,
  useLoad,
} from "../../components/ui";
import { api } from "../../services/api";
import type { Invocation, Migration, MigrationState } from "../../services/types";
import { ManifestExplorer } from "./ManifestExplorer";
import { PlanEditor } from "./PlanEditor";
import { ApprovalPanel, ValidationPanel } from "./ValidationApproval";

/** Forward lifecycle shown as a stepper (spec §14.2); later states are driven by Phases 4–6. */
export const LIFECYCLE: MigrationState[] = [
  "DRAFT", "SOURCE_IMPORTED", "SOURCE_ANALYZED", "CONFIGURATION_REVIEW", "COMPATIBILITY_REVIEW", "PLAN_READY",
  "MANIFESTS_GENERATED", "VALIDATED", "AWAITING_APPROVAL", "APPROVED", "IMAGE_TRANSFER", "IMAGE_VERIFIED",
  "DEPLOYING", "VERIFYING", "COMPLETED",
];

export function stateTone(s: MigrationState): string {
  if (s === "BLOCKED" || s === "FAILED") return "failed";
  if (s === "CANCELLED" || s === "ROLLED_BACK") return "exited";
  if (s === "APPROVED" || s === "COMPLETED") return "approved";
  if (s === "PLAN_READY" || s === "MANIFESTS_GENERATED" || s === "VALIDATED") return "progress";
  return "needs_review";
}

export const stateLabel = (s: string) => s.toLowerCase().replace(/_/g, " ");

export function MigrationsTab({ projectId }: { projectId: string }) {
  const { can } = useAuth();
  const list = useLoad(() => api.get<Migration[]>(`/projects/${projectId}/migrations`), [projectId]);
  const [selected, setSelected] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  useEffect(() => {
    if (!selected && list.data?.length) setSelected(list.data[list.data.length - 1].id);
  }, [list.data, selected]);

  return (
    <div className="space-y-4">
      <Card title="Migrations"
        subtitle="One resolved Compose invocation to one target namespace; each step advances only on evidence."
        actions={<div className="flex gap-2">
          <Button variant="ghost" onClick={() => void list.reload()}><Icon name="refresh" />Refresh</Button>
          {can("project:write") && <Button onClick={() => setCreating(true)}><Icon name="plus" />New migration</Button>}
        </div>}>
        <ErrorBanner error={list.error} />
        {list.loading ? <Spinner /> : !list.data?.length ? (
          <EmptyState icon="cube" title="No migrations yet">
            Resolve a Compose invocation and run the compatibility analysis, then create a migration to plan, generate,
            validate and approve OpenShift manifests.
          </EmptyState>
        ) : (
          <Table head={["Name", "Invocation", "Namespace", "State", "Snapshot", "Manifests", ""]} empty="No migrations yet">
            {(list.data ?? []).map((m) => (
              <tr key={m.id} className={selected === m.id ? "bg-indigo-50/60" : ""}>
                <td className="px-2 py-1.5 font-medium">{m.name}</td>
                <td className="px-2 py-1.5 text-xs">{m.invocation_name}</td>
                <td className="px-2 py-1.5"><code className="text-xs">{m.target_namespace}</code></td>
                <td className="px-2 py-1.5"><Badge tone={stateTone(m.state)}>{stateLabel(m.state)}</Badge></td>
                <td className="px-2 py-1.5 text-xs">v{m.snapshot_version ?? "—"}</td>
                <td className="px-2 py-1.5 text-xs">{m.latest_manifest_version ? `v${m.latest_manifest_version}` : "—"}</td>
                <td className="px-2 py-1.5"><Button variant="ghost" onClick={() => setSelected(m.id)}>Open</Button></td>
              </tr>
            ))}
          </Table>
        )}
      </Card>
      {selected && <MigrationDetail key={selected} migrationId={selected} onChanged={() => void list.reload()} />}
      {creating && (
        <CreateMigration projectId={projectId} onClose={() => setCreating(false)}
          onCreated={(m) => { setCreating(false); setSelected(m.id); void list.reload(); }} />
      )}
    </div>
  );
}

function CreateMigration({ projectId, onClose, onCreated }: {
  projectId: string; onClose: () => void; onCreated: (m: Migration) => void;
}) {
  const invs = useLoad(() => api.get<Invocation[]>(`/projects/${projectId}/compose-invocations`), [projectId]);
  const [name, setName] = useState("");
  const [invocationId, setInvocationId] = useState("");
  const [namespace, setNamespace] = useState("");
  const [cluster, setCluster] = useState("");
  const action = useAction();
  useEffect(() => {
    if (!invocationId && invs.data?.length) setInvocationId(invs.data[0].id);
  }, [invs.data, invocationId]);
  const nsValid = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/.test(namespace);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const m = await action.run(() => api.post<Migration>(`/projects/${projectId}/migrations`, {
      name: name.trim(), invocation_id: invocationId, target_namespace: namespace, target_cluster: cluster.trim() || null,
    }));
    if (m) onCreated(m);
  };
  return (
    <Modal title="New migration" onClose={onClose}>
      <form onSubmit={submit} className="space-y-3 text-sm">
        <Field label="Name"><input aria-label="Name" className={inputCls} value={name} onChange={(e) => setName(e.target.value)} maxLength={200} /></Field>
        <Field label="Compose invocation">
          <select aria-label="Compose invocation" className={inputCls} value={invocationId} onChange={(e) => setInvocationId(e.target.value)}>
            {(invs.data ?? []).map((i) => <option key={i.id} value={i.id}>{i.name}</option>)}
          </select>
        </Field>
        <Field label="Target namespace" hint="DNS-1123 label, e.g. team-a-demo">
          <input aria-label="Target namespace" className={inputCls} value={namespace}
            onChange={(e) => setNamespace(e.target.value.trim())} maxLength={63} />
        </Field>
        <Field label="Target cluster" hint="optional label; cluster connections arrive with the bastion agent">
          <input aria-label="Target cluster" className={inputCls} value={cluster} onChange={(e) => setCluster(e.target.value)} maxLength={255} />
        </Field>
        <ErrorBanner error={action.error} />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
          <Button type="submit" disabled={action.busy || !name.trim() || !invocationId || !nsValid}>Create</Button>
        </div>
      </form>
    </Modal>
  );
}

type DetailTab = "overview" | "plan" | "manifests" | "validation" | "approval";

function MigrationDetail({ migrationId, onChanged }: { migrationId: string; onChanged: () => void }) {
  const { can } = useAuth();
  const m = useLoad(() => api.get<Migration>(`/migrations/${migrationId}`), [migrationId]);
  const [tab, setTab] = useState<DetailTab>("overview");
  const [cancelling, setCancelling] = useState(false);
  const action = useAction();

  const act = async (path: string, body?: unknown) => {
    const r = await action.run(() => api.post<Migration>(`/migrations/${migrationId}/${path}`, body));
    if (r) { m.setData(r); onChanged(); }
  };
  const reload = () => { void m.reload(); onChanged(); };

  if (m.loading && !m.data) return <Spinner />;
  if (!m.data) return <ErrorBanner error={m.error} />;
  const mig = m.data;
  const writable = can("project:write") && !["CANCELLED", "COMPLETED", "ROLLED_BACK"].includes(mig.state);

  return (
    <Card title={<span className="flex items-center gap-2">{mig.name}
      <Badge tone={stateTone(mig.state)}>{stateLabel(mig.state)}</Badge></span>}
      actions={writable && <div className="flex gap-2">
        <Button variant="ghost" disabled={action.busy} onClick={() => void act("refresh")}>Re-check gates</Button>
        {mig.state === "BLOCKED" && (
          <Button disabled={action.busy} onClick={() => void act("rebase")}>Rebase on v{mig.latest_snapshot_version}</Button>
        )}
        <Button variant="secondary" onClick={() => setCancelling(true)}>Cancel migration</Button>
      </div>}>
      <dl className="mb-4 grid grid-cols-2 gap-3 rounded-lg bg-slate-50 px-4 py-3 text-sm sm:grid-cols-5">
        <Meta label="Invocation">{mig.invocation_name}</Meta>
        <Meta label="Snapshot">v{mig.snapshot_version ?? "—"}
          {mig.latest_snapshot_version && mig.snapshot_version !== mig.latest_snapshot_version &&
            <span className="text-amber-700"> (latest v{mig.latest_snapshot_version})</span>}</Meta>
        <Meta label="Namespace"><code>{mig.target_namespace}</code></Meta>
        <Meta label="Cluster">{mig.target_cluster || <span className="text-slate-400">not set</span>}</Meta>
        <Meta label="Plan / manifests">r{mig.plan_revision} · {mig.latest_manifest_version ? `v${mig.latest_manifest_version}` : "—"}
          {mig.latest_validation && <> · <Badge tone={mig.latest_validation.passed ? "ok" : "failed"}>
            {mig.latest_validation.passed ? "valid" : "invalid"}</Badge></>}</Meta>
      </dl>
      <ErrorBanner error={action.error} />
      {mig.blocked_reason && <Notice tone="warn">{mig.blocked_reason}</Notice>}
      <Tabs tabs={[{ id: "overview" as DetailTab, label: "Lifecycle" }, { id: "plan" as DetailTab, label: "Plan" },
        { id: "manifests" as DetailTab, label: "Manifests" }, { id: "validation" as DetailTab, label: "Validation" },
        { id: "approval" as DetailTab, label: "Approval & package" }]} active={tab} onChange={setTab} />
      {tab === "overview" && <Lifecycle migration={mig} />}
      {tab === "plan" && <PlanEditor migration={mig} canEdit={writable} onChanged={reload} />}
      {tab === "manifests" && <ManifestExplorer migration={mig} canGenerate={writable} onChanged={reload} />}
      {tab === "validation" && <ValidationPanel migration={mig} canRun={writable} onChanged={reload} />}
      {tab === "approval" && <ApprovalPanel migration={mig} onUpdated={(x) => { m.setData(x); onChanged(); }} />}
      {cancelling && <CancelForm onClose={() => setCancelling(false)}
        onSubmit={async (reason) => { await act("cancel", { reason }); setCancelling(false); }} />}
    </Card>
  );
}

function Meta({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] font-medium uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className="truncate text-slate-800">{children}</dd>
    </div>
  );
}

export function Lifecycle({ migration }: { migration: Migration }) {
  const current = LIFECYCLE.indexOf(migration.state);
  const gate = new Map(migration.gates.map((g) => [g.state, g]));
  return (
    <div className="space-y-4">
      <ol className="flex flex-wrap items-center gap-1.5 text-xs" aria-label="Migration lifecycle">
        {LIFECYCLE.map((s, i) => (
          <li key={s} aria-current={s === migration.state ? "step" : undefined}
            className={cx("flex items-center rounded-full px-2.5 py-1 font-medium",
              s === migration.state ? "bg-indigo-600 text-white shadow-sm ring-2 ring-indigo-200"
                : current >= 0 && i < current ? "bg-emerald-50 text-emerald-700 ring-1 ring-inset ring-emerald-600/20"
                  : "bg-slate-100 text-slate-500")}>
            {current >= 0 && i < current && <Icon name="check" className="mr-1 h-3 w-3" />}
            {stateLabel(s)}
          </li>
        ))}
      </ol>
      <div>
        <h4 className="mb-2 text-sm font-semibold text-slate-900">Evidence checks</h4>
        <ul className="divide-y divide-slate-100 rounded-lg border border-slate-200 bg-white text-sm" data-testid="gates">
          {LIFECYCLE.filter((s) => gate.has(s)).map((s) => {
            const g = gate.get(s)!;
            return (
              <li key={s} className="flex items-start gap-3 px-4 py-2">
                <span aria-hidden className={cx("mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full",
                  g.ok ? "bg-emerald-50 text-emerald-600" : "bg-amber-50 text-amber-600")}>
                  <Icon name={g.ok ? "check" : "clock"} className="h-3.5 w-3.5" />
                </span>
                <span><strong className="font-medium">{stateLabel(s)}</strong> <span className="text-slate-600">— {g.message}</span></span>
              </li>
            );
          })}
          <li className="flex items-start gap-3 px-4 py-2 text-slate-600">
            <span aria-hidden className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-slate-100 text-slate-500">
              <Icon name="users" className="h-3.5 w-3.5" />
            </span>
            <span><strong className="font-medium">approved</strong> — submit on the “Approval &amp; package” tab; a reviewer
              other than the submitter decides</span>
          </li>
        </ul>
      </div>
      <details>
        <summary className="cursor-pointer text-sm text-slate-600">State history ({migration.state_history.length})</summary>
        <Table head={["When", "From", "To", "By", "Reason"]} empty="No transitions yet">
          {[...migration.state_history].reverse().map((h, i) => (
            <tr key={i}>
              <td className="px-2 py-1 text-xs">{new Date(h.at).toLocaleString()}</td>
              <td className="px-2 py-1 text-xs">{stateLabel(h.from)}</td>
              <td className="px-2 py-1 text-xs">{stateLabel(h.to)}</td>
              <td className="px-2 py-1 text-xs">{h.by ?? "system"}</td>
              <td className="px-2 py-1 text-xs text-slate-600">{h.reason}</td>
            </tr>
          ))}
        </Table>
      </details>
    </div>
  );
}

function CancelForm({ onClose, onSubmit }: { onClose: () => void; onSubmit: (reason: string) => Promise<void> }) {
  const [reason, setReason] = useState("");
  return (
    <Modal title="Cancel migration" onClose={onClose}>
      <form className="space-y-3 text-sm" onSubmit={(e) => { e.preventDefault(); void onSubmit(reason.trim()); }}>
        <p className="text-slate-600">Cancelling is final. Generated manifest versions are kept for audit.</p>
        <Field label="Reason" hint="required">
          <input aria-label="Reason" className={inputCls} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={onClose}>Keep</Button>
          <Button type="submit" disabled={reason.trim().length < 3}>Cancel migration</Button>
        </div>
      </form>
    </Modal>
  );
}
