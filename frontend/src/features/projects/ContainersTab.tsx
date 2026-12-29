import { FormEvent, useCallback, useState } from "react";
import { useAuth } from "../../app/auth";
import { JobProgress } from "../../components/JobProgress";
import { Badge, Button, Card, ErrorBanner, Field, inputCls, Modal, Notice, Spinner, Table, useAction, useLoad } from "../../components/ui";
import { isTerminal, submitJob } from "../../services/jobs";
import { api, ApiError } from "../../services/api";
import type { ComposeDiscoveryReport, ContainerGroup, DiscoveredContainer, ImageComparisonRow, Job } from "../../services/types";

export function ContainersTab({ projectId }: { projectId: string }) {
  const { can } = useAuth();
  const containers = useLoad(() => api.get<DiscoveredContainer[]>(`/projects/${projectId}/source-containers`), [projectId]);
  const groups = useLoad(() => api.get<ContainerGroup[]>(`/projects/${projectId}/container-groups`), [projectId]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [creating, setCreating] = useState(false);
  const toggle = (id: string) => setSelected((s) => {
    const n = new Set(s);
    if (n.has(id)) n.delete(id); else n.add(id);
    return n;
  });
  const byId = new Map((containers.data ?? []).map((c) => [c.id, c]));

  return (
    <div className="space-y-4">
      <Card title="Source containers in this project" actions={can("source:write") &&
        <Button disabled={selected.size === 0} onClick={() => setCreating(true)}>Create group from {selected.size} selected</Button>}>
        <p className="mb-3 text-xs text-slate-500">Add containers from the Docker servers page. Containers are read-only observations.</p>
        <ErrorBanner error={containers.error} />
        {containers.loading ? <Spinner /> : (
          <ContainerTable rows={containers.data ?? []} selected={selected} onToggle={toggle} />
        )}
      </Card>
      <Card title="Container groups">
        <ErrorBanner error={groups.error} />
        {groups.loading ? <Spinner /> : (groups.data ?? []).length === 0 ? <p className="text-sm text-slate-500">No groups yet.</p> : (
          <div className="space-y-3">
            {(groups.data ?? []).map((g) => <GroupPanel key={g.id} group={g} names={g.container_ids.map((id) => byId.get(id)?.name ?? id)} />)}
          </div>
        )}
      </Card>
      {creating && (
        <CreateGroup projectId={projectId} containerIds={[...selected]} containers={byId}
          onClose={() => setCreating(false)}
          onCreated={() => { setCreating(false); setSelected(new Set()); void groups.reload(); }} />
      )}
    </div>
  );
}

export function ContainerTable({ rows, selected, onToggle }: {
  rows: DiscoveredContainer[]; selected?: Set<string>; onToggle?: (id: string) => void;
}) {
  return (
    <Table head={[...(onToggle ? [""] : []), "Name", "State", "Compose project", "Service", "Image", "Ports", "Networks"]} empty="No containers">
      {rows.map((c) => (
        <tr key={c.id}>
          {onToggle && <td className="px-2 py-1.5"><input type="checkbox" aria-label={`select ${c.name}`} checked={selected?.has(c.id) ?? false} onChange={() => onToggle(c.id)} /></td>}
          <td className="px-2 py-1.5 font-medium">{c.name}</td>
          <td className="px-2 py-1.5"><Badge>{c.state ?? "?"}</Badge></td>
          <td className="px-2 py-1.5">{c.compose_project ?? <span className="text-slate-400">—</span>}</td>
          <td className="px-2 py-1.5">{c.compose_service ?? ""}</td>
          <td className="px-2 py-1.5 font-mono text-xs">{c.image_reference}</td>
          <td className="px-2 py-1.5 text-xs">{c.ports.map((p) => p.raw).join(", ")}</td>
          <td className="px-2 py-1.5 text-xs">{Object.keys(c.networks ?? {}).join(", ")}</td>
        </tr>
      ))}
    </Table>
  );
}

function CreateGroup({ projectId, containerIds, containers, onClose, onCreated }: {
  projectId: string; containerIds: string[]; containers: Map<string, DiscoveredContainer>; onClose: () => void; onCreated: () => void;
}) {
  const projects = [...new Set(containerIds.map((id) => containers.get(id)?.compose_project ?? "(no compose label)"))];
  const [name, setName] = useState(projects.length === 1 ? projects[0] : "");
  const [namespace, setNamespace] = useState("");
  const [cluster, setCluster] = useState("");
  const [notes, setNotes] = useState("");
  const [confirmMixed, setConfirmMixed] = useState(false);
  const action = useAction();
  const mixed = projects.length > 1;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = await action.run(() => api.post<ContainerGroup>(`/projects/${projectId}/container-groups`, {
      name, container_ids: containerIds, target_namespace: namespace || null, target_cluster: cluster || null,
      notes: notes || null, confirm_mixed_projects: confirmMixed,
    }));
    if (r) onCreated();
  };
  const mixedRejected = action.error instanceof ApiError && action.error.code === "mixed_compose_projects";
  return (
    <Modal title="Create container group" onClose={onClose}>
      <form onSubmit={submit} className="space-y-3">
        <ErrorBanner error={action.error} />
        <p className="text-sm">{containerIds.length} container(s) from Compose project(s): {projects.join(", ")}</p>
        {(mixed || mixedRejected) && (
          <Notice tone="warn">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={confirmMixed} onChange={(e) => setConfirmMixed(e.target.checked)} />
              These containers come from different Compose projects. I confirm they should be migrated together.
            </label>
          </Notice>
        )}
        <Field label="Group name"><input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} required /></Field>
        <Field label="Target namespace" hint="DNS-1123 label, e.g. demo-app">
          <input className={inputCls} value={namespace} onChange={(e) => setNamespace(e.target.value)} />
        </Field>
        <Field label="Target cluster"><input className={inputCls} value={cluster} onChange={(e) => setCluster(e.target.value)} /></Field>
        <Field label="Notes"><textarea className={inputCls} value={notes} onChange={(e) => setNotes(e.target.value)} /></Field>
        <Button type="submit" disabled={action.busy || (mixed && !confirmMixed)}>Create group</Button>
      </form>
    </Modal>
  );
}

function GroupPanel({ group, names }: { group: ContainerGroup; names: string[] }) {
  const { can } = useAuth();
  const action = useAction();
  const [report, setReport] = useState<ComposeDiscoveryReport | null>(null);
  const [comparison, setComparison] = useState<ImageComparisonRow[] | null>(null);
  const [job, setJob] = useState<Job | null>(null);
  const discover = async () => {
    const j = await action.run(() => submitJob("group.discover_compose", { group_id: group.id }));
    if (j) setJob(j);
  };
  const onDiscovered = useCallback((j: Job) => {
    setJob(j);
    if (j.status !== "succeeded") return;
    const r = j.result as ComposeDiscoveryReport | null;
    if (!r) return;
    setReport(r);
    setComparison(r.image_comparison ?? null);
  }, []);
  const compare = async () => {
    const r = await action.run(() => api.get<{ containers: ImageComparisonRow[] } | ImageComparisonRow[]>(`/container-groups/${group.id}/image-comparison`));
    if (r) setComparison(Array.isArray(r) ? r : r.containers);
  };
  return (
    <div className="rounded border border-slate-200 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{group.name}</span>
        {group.target_namespace && <Badge>ns: {group.target_namespace}</Badge>}
        {group.mixed_projects_confirmed && <Badge tone="needs_review">mixed projects (confirmed)</Badge>}
        <span className="text-xs text-slate-500">{names.join(", ")}</span>
        <div className="ml-auto flex gap-2">
          {can("source:write") && can("source_server:discover") &&
            <Button variant="secondary" disabled={action.busy || (!!job && !isTerminal(job))} onClick={() => void discover()}>Discover Compose files</Button>}
          <Button variant="ghost" disabled={action.busy} onClick={() => void compare()}>Image comparison</Button>
          {action.busy && <Spinner />}
        </div>
      </div>
      <ErrorBanner error={action.error} />
      {job && <div className="mt-2"><JobProgress job={job} compact onFinished={onDiscovered} onRetried={setJob} /></div>}
      {report && <DiscoveryReport report={report} />}
      {comparison && <ImageComparison rows={comparison} />}
    </div>
  );
}

function DiscoveryReport({ report }: { report: ComposeDiscoveryReport }) {
  return (
    <div className="mt-3 space-y-2">
      {report.projects.map((p) => (
        <div key={p.compose_project} className="rounded bg-slate-50 p-2 text-sm">
          <div className="flex items-center gap-2">
            <span className="font-medium">{p.compose_project}</span> <Badge>{p.status}</Badge>
            {p.invocation_id && <span className="text-xs text-slate-500">invocation created{p.snapshot_version ? `, resolved as v${p.snapshot_version}` : ""} — see the Compose invocations tab</span>}
          </div>
          <div className="text-xs text-slate-500">working dir <code>{p.working_dir}</code></div>
          <ul className="mt-1 text-xs">
            {p.files.map((f) => (
              <li key={f.path}><Badge tone={f.status === "ok" ? "ok" : "needs_review"}>{f.status}</Badge> <code>{f.path}</code>{f.message ? ` — ${f.message}` : ""}</li>
            ))}
          </ul>
          {p.problems.map((x, i) => <div key={i} className="text-xs text-amber-800">{x.code}: {x.message} {x.path && <code>{x.path}</code>}</div>)}
        </div>
      ))}
      {report.unlabelled_containers.length > 0 && (
        <Notice tone="warn">No Compose labels on: {report.unlabelled_containers.join(", ")}. Upload their Compose files manually.</Notice>
      )}
    </div>
  );
}

function ImageComparison({ rows }: { rows: ImageComparisonRow[] }) {
  return (
    <div className="mt-3">
      <h4 className="mb-1 text-sm font-semibold">Declared vs runtime images (images are never rebuilt)</h4>
      <Table head={["Container", "Service", "Declared", "Runtime", "Digests", "Status"]}>
        {rows.map((r) => (
          <tr key={r.container}>
            <td className="px-2 py-1.5">{r.container}</td>
            <td className="px-2 py-1.5 text-xs">{r.compose_project}/{r.service}</td>
            <td className="px-2 py-1.5 font-mono text-xs">{r.declared_reference ?? "—"}</td>
            <td className="px-2 py-1.5 font-mono text-xs">{r.runtime_reference}</td>
            <td className="px-2 py-1.5 font-mono text-xs">{r.repo_digests.map((d) => d.split("@")[1]?.slice(0, 19)).join(", ")}</td>
            <td className="px-2 py-1.5"><Badge>{r.status}</Badge><div className="text-xs text-slate-500">{r.note}</div></td>
          </tr>
        ))}
      </Table>
    </div>
  );
}
