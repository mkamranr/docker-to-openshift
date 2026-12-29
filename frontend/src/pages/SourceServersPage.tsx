import { useCallback, useState } from "react";
import { useAuth } from "../app/auth";
import { JobProgress } from "../components/JobProgress";
import { Badge, Button, Card, EmptyState, ErrorBanner, Icon, inputCls, Notice, PageHeader, Spinner, useAction, useLoad } from "../components/ui";
import { AddServerDialog } from "../features/sources/AddServerDialog";
import { RegisterServer } from "../features/sources/RegisterServer";
import { isTerminal, submitJob } from "../services/jobs";
import { ContainerTable } from "../features/projects/ContainersTab";
import { api } from "../services/api";
import type { DiscoveredContainer, Job, Page, Project, SourceServer } from "../services/types";

export function SourceServersPage() {
  const { can } = useAuth();
  const servers = useLoad(() => api.get<SourceServer[]>("/source-servers"), []);
  const [adding, setAdding] = useState<"one-command" | "own-key" | null>(null);
  const [removed, setRemoved] = useState<string | null>(null);
  const [activeId, setActiveId] = useState<string | null>(null);
  const active = servers.data?.find((s) => s.id === activeId) ?? null;

  return (
    <div className="space-y-4">
      <PageHeader title="Docker servers"
        description={<>The servers whose containers you want to migrate, including the server this platform runs on. The platform
          connects to each one over SSH and only reads: <code>docker version/ps/inspect</code> and Compose files in the allowed directories.</>}
        actions={can("source_server:manage") && <Button onClick={() => setAdding("one-command")}><Icon name="plus" />Add server</Button>} />
      <ErrorBanner error={servers.error} />
      {removed && <Notice>{removed}</Notice>}
      {/* Spinner only on the first load: reloading must not unmount rows (their job progress and messages). */}
      {servers.loading && !servers.data ? <Spinner /> : servers.data?.length === 0 ? (
        <EmptyState icon="server" title="No Docker servers yet"
          action={can("source_server:manage") && <Button onClick={() => setAdding("one-command")}><Icon name="plus" />Add server</Button>}>
          Add each server that runs containers you want to migrate. You get one command to run on the server; it connects
          itself to the platform.
        </EmptyState>
      ) : (
        <div className="space-y-3">
          {(servers.data ?? []).map((s) => (
            <ServerRow key={s.id} server={s} active={s.id === activeId} onSelect={() => setActiveId(s.id)} onChanged={() => void servers.reload()}
              onRemoved={(note) => { setRemoved(note); if (s.id === activeId) setActiveId(null); void servers.reload(); }} />
          ))}
        </div>
      )}
      {active && <ServerContainers key={active.id} server={active} />}
      {adding === "one-command" && (
        <AddServerDialog onClose={() => setAdding(null)} onSaved={() => void servers.reload()} onAdvanced={() => setAdding("own-key")} />
      )}
      {adding === "own-key" && <RegisterServer onClose={() => setAdding(null)} onSaved={() => { setAdding(null); void servers.reload(); }} />}
    </div>
  );
}

interface ScanResult { key_type: string; presented_fingerprint: string; registered_fingerprint: string | null; matches_registered: boolean; note: string }

function ServerRow({ server, active, onSelect, onChanged, onRemoved }: {
  server: SourceServer; active: boolean; onSelect: () => void; onChanged: () => void; onRemoved: (note: string) => void;
}) {
  const { can } = useAuth();
  const action = useAction();
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [includeStopped, setIncludeStopped] = useState(false);
  const manage = can("source_server:manage");

  const doScan = async () => {
    const r = await action.run(() => api.post<ScanResult>(`/source-servers/${server.id}/host-key-scan`));
    if (r) setScan(r);
  };
  const register = async (fp: string) => {
    const r = await action.run(() => api.patch(`/source-servers/${server.id}`, { host_key_fingerprint: fp }));
    if (r) { setScan(null); onChanged(); }
  };
  const test = async () => {
    const r = await action.run(() => api.post<{ status: string; message?: string; docker_server_version?: string }>(`/source-servers/${server.id}/test`));
    if (r) { setMessage(r.status === "ok" ? `Connection OK — Docker ${r.docker_server_version ?? "?"}` : `Test failed: ${r.message}`); onChanged(); }
  };
  const [job, setJob] = useState<Job | null>(null);
  const discover = async () => {
    setMessage(null);
    const j = await action.run(() => submitJob("source.discover", { source_server_id: server.id, include_stopped: includeStopped }));
    if (j) setJob(j);
  };
  const onDiscovered = useCallback((j: Job) => {
    setJob(j);
    if (j.status !== "succeeded") return;
    const r = j.result as { containers: number; images: number; missing_images?: string[] } | null;
    const missing = r?.missing_images?.length ?? 0;
    setMessage(r ? `Discovered ${r.containers} container(s), ${r.images} image(s)${missing ? `; ${missing} image(s) not inspectable` : ""}.`
      : "Discovery finished.");
    onChanged();
    onSelect();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const discovering = !!job && !isTerminal(job);
  const [roots, setRoots] = useState<string | null>(null);  // null = not editing
  const saveRoots = async () => {
    const list = (roots ?? "").split("\n").map((x) => x.trim()).filter(Boolean);
    const r = await action.run(() => api.patch(`/source-servers/${server.id}`, { allowed_roots: list }));
    if (r) { setRoots(null); setMessage(`Allowed roots updated: ${list.join(", ") || "none"}.`); onChanged(); }
  };
  const remove = async () => {
    if (!window.confirm(`Remove ${server.name}? The platform forgets the server and deletes its SSH key.`)) return;
    const r = await action.run(() => api.del<{ cleanup_command: string }>(`/source-servers/${server.id}`));
    if (r) onRemoved(`${server.name} was removed. To also delete its account on the server, run there: ${r.cleanup_command}`);
  };
  const toggleEnabled = async () => {
    const r = await action.run(() => api.patch(`/source-servers/${server.id}`, { enabled: !server.enabled }));
    if (r) onChanged();
  };

  return (
    <div className={`rounded-xl border bg-white p-4 shadow-card ${active ? "border-indigo-400 ring-1 ring-indigo-200" : "border-slate-200"}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-100 text-slate-600"><Icon name="server" /></span>
        <button className="font-semibold text-slate-900 hover:text-indigo-700" onClick={onSelect}>{server.name}</button>
        <span className="font-mono text-xs text-slate-600">{server.username}@{server.host}:{server.port}</span>
        {!server.enabled && <Badge tone="failed">disabled</Badge>}
        {server.last_test_status && <Badge tone={server.last_test_status}>{server.last_test_status}</Badge>}
        {!server.host_key_fingerprint && <Badge tone="needs_review">host key not registered</Badge>}
        <div className="ml-auto flex flex-wrap items-center gap-2">
          {manage && <Button variant="ghost" onClick={() => void doScan()} disabled={action.busy}>Scan host key</Button>}
          <Button variant="secondary" onClick={() => void test()} disabled={action.busy || !server.enabled}>Test</Button>
          <label className="flex items-center gap-1 text-xs"><input type="checkbox" checked={includeStopped} onChange={(e) => setIncludeStopped(e.target.checked)} /> include stopped</label>
          <Button onClick={() => void discover()} disabled={action.busy || discovering || !server.enabled}>Discover</Button>
          {manage && <Button variant="ghost" onClick={() => setRoots(server.allowed_roots.join("\n"))} disabled={action.busy || roots !== null}>Edit roots</Button>}
          {manage && <Button variant="ghost" onClick={() => void toggleEnabled()} disabled={action.busy}>{server.enabled ? "Disable" : "Enable"}</Button>}
          {manage && <Button variant="ghost" onClick={() => void remove()} disabled={action.busy}>Remove</Button>}
          {action.busy && <Spinner />}
        </div>
      </div>
      <div className="mt-1 text-xs text-slate-500">
        Host key: <code>{server.host_key_fingerprint ?? "—"}</code> · Allowed roots: {server.allowed_roots.join(", ") || "none (file reads disabled)"}
        {server.use_sudo && " · sudo -n"}
        {server.last_discovery_at && ` · Last discovery ${new Date(server.last_discovery_at).toLocaleString()}`}
        {server.last_test_message && ` · ${server.last_test_message}`}
      </div>
      {roots !== null && (
        <div className="mt-3 rounded-lg border border-slate-200 bg-slate-50 p-3">
          <label className="block text-sm">
            <span className="mb-1 block font-medium text-slate-700">Allowed roots (one absolute directory per line)</span>
            <textarea className={inputCls + " h-20 font-mono text-xs"} value={roots} onChange={(e) => setRoots(e.target.value)}
              placeholder={"/opt/webapp\n/srv/apps"} />
          </label>
          <p className="mt-1 text-xs text-slate-500">
            Compose and env files are read only inside these directories (after resolving symlinks); <code>/</code> is not allowed.
            The account also needs read permission there, e.g. <code>sudo setfacl -R -m u:{server.username}:rX /opt/webapp</code>.
          </p>
          <div className="mt-2 flex gap-2">
            <Button onClick={() => void saveRoots()} disabled={action.busy}>Save roots</Button>
            <Button variant="secondary" onClick={() => setRoots(null)} disabled={action.busy}>Cancel</Button>
          </div>
        </div>
      )}
      <ErrorBanner error={action.error} />
      {job && <div className="mt-2"><JobProgress job={job} compact onFinished={onDiscovered} onRetried={setJob} /></div>}
      {message && <Notice>{message}</Notice>}
      {scan && (
        <Notice tone="warn">
          <div>Presented {scan.key_type} key: <code>{scan.presented_fingerprint}</code></div>
          <div>{scan.matches_registered ? "Matches the registered fingerprint." : scan.registered_fingerprint ? "DOES NOT MATCH the registered fingerprint!" : "No fingerprint registered yet."}</div>
          <div className="mt-1">{scan.note}</div>
          {!scan.matches_registered && (
            <Button className="mt-2" variant={scan.registered_fingerprint ? "danger" : "primary"} onClick={() => void register(scan.presented_fingerprint)}>
              I verified it out-of-band — register this fingerprint
            </Button>
          )}
        </Notice>
      )}
    </div>
  );
}

function ServerContainers({ server }: { server: SourceServer }) {
  const [filters, setFilters] = useState({ compose_project: "", service: "", image: "", state: "", q: "" });
  const qs = new URLSearchParams(Object.entries(filters).filter(([, v]) => v)).toString();
  const containers = useLoad(() => api.get<DiscoveredContainer[]>(`/source-servers/${server.id}/containers${qs ? `?${qs}` : ""}`), [server.id, qs]);
  const projects = useLoad(() => api.get<Page<Project>>("/projects?limit=200"), []);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [projectId, setProjectId] = useState("");
  const [added, setAdded] = useState<{ containers: DiscoveredContainer[]; related_suggestions: DiscoveredContainer[]; note: string } | null>(null);
  const action = useAction();
  const toggle = (id: string) => setSelected((s) => {
    const n = new Set(s);
    if (n.has(id)) n.delete(id); else n.add(id);
    return n;
  });
  const add = async (ids: string[]) => {
    const r = await action.run(() => api.post<typeof added>(`/projects/${projectId}/source-containers`, {
      source_server_id: server.id, container_ids: ids,
    }));
    if (r) { setAdded(r); setSelected(new Set()); void containers.reload(); }
  };
  const f = (k: keyof typeof filters, label: string) => (
    <input className={inputCls + " w-36"} placeholder={label} aria-label={label} value={filters[k]}
      onChange={(e) => setFilters({ ...filters, [k]: e.target.value })} />
  );

  return (
    <Card title={`Discovered containers on ${server.name}`}>
      <div className="mb-3 flex flex-wrap gap-2">
        {f("q", "search")}{f("compose_project", "compose project")}{f("service", "service")}{f("image", "image")}
        <select className={inputCls + " w-32"} aria-label="state" value={filters.state} onChange={(e) => setFilters({ ...filters, state: e.target.value })}>
          <option value="">any state</option><option>running</option><option>exited</option><option>paused</option><option>created</option>
        </select>
      </div>
      <ErrorBanner error={containers.error ?? action.error} />
      {containers.loading ? <Spinner /> : <ContainerTable rows={containers.data ?? []} selected={selected} onToggle={toggle} />}
      <div className="mt-3 flex flex-wrap items-center gap-2 border-t pt-3 text-sm">
        <span>Add {selected.size} selected to project</span>
        <select aria-label="target project" className={inputCls + " w-60"} value={projectId} onChange={(e) => setProjectId(e.target.value)}>
          <option value="">choose a project…</option>
          {(projects.data?.items ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
        <Button disabled={!projectId || selected.size === 0 || action.busy} onClick={() => void add([...selected])}>Add to project</Button>
      </div>
      {added && (
        <Notice>
          Added {added.containers.length} container(s). Create container groups from the project's “Containers &amp; groups” tab.
          {added.related_suggestions.length > 0 && (
            <div className="mt-2">
              <div>{added.note}</div>
              <ul className="mt-1 list-inside list-disc">
                {added.related_suggestions.map((c) => <li key={c.id}>{c.name} <span className="text-slate-500">({c.compose_project}/{c.compose_service}, {c.state})</span></li>)}
              </ul>
              <Button className="mt-2" variant="secondary" onClick={() => void add(added.related_suggestions.map((c) => c.id))}>Add suggested containers too</Button>
            </div>
          )}
        </Notice>
      )}
    </Card>
  );
}
