import { useCallback, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../app/auth";
import { JobProgress } from "../components/JobProgress";
import { Badge, Button, Card, cx, EmptyState, ErrorBanner, Icon, inputCls, inputSized, Notice, PageHeader, Spinner, useAction, useLoad } from "../components/ui";
import { AddServerDialog } from "../features/sources/AddServerDialog";
import { RegisterServer } from "../features/sources/RegisterServer";
import { isTerminal, submitJob } from "../services/jobs";
import { api } from "../services/api";
import type { DiscoveredContainer, Job, Page, Project, SourceServer } from "../services/types";

export function SourceServersPage() {
  const { can } = useAuth();
  const servers = useLoad(() => api.get<SourceServer[]>("/source-servers"), []);
  const [adding, setAdding] = useState<"one-command" | "own-key" | null>(null);
  const [removed, setRemoved] = useState<string | null>(null);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const active = servers.data?.find((s) => s.id === activeId) ?? servers.data?.[0] ?? null;

  return (
    <div className="space-y-4">
      <PageHeader title="Docker servers"
        description={<>Manage your Docker hosts and discover their containers, including the server this platform runs on. The platform
          connects over SSH and only reads: <code>docker version/ps/inspect</code> and Compose files in the allowed directories.</>}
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
            <ServerRow key={s.id} server={s} active={s.id === active?.id}
              onSelect={() => { setActiveId(s.id); setRefreshKey((k) => k + 1); }} onChanged={() => void servers.reload()}
              onRemoved={(note) => { setRemoved(note); if (s.id === activeId) setActiveId(null); void servers.reload(); }} />
          ))}
        </div>
      )}
      {active && <ServerContainers key={active.id} server={active} refreshKey={refreshKey} />}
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
  const connected = server.enabled && server.last_test_status === "ok";
  const more: [string, () => void][] = [
    ["Scan host key", () => void doScan()],
    ["Edit roots", () => setRoots(server.allowed_roots.join("\n"))],
    [server.enabled ? "Disable" : "Enable", () => void toggleEnabled()],
    ["Remove", () => void remove()],
  ];

  return (
    <div className={cx("rounded-xl border bg-white shadow-card transition-shadow",
      active ? "border-indigo-400 ring-1 ring-indigo-200" : "border-slate-200 hover:shadow-md")}>
      <div className="flex flex-wrap items-center gap-4 p-4">
        <button type="button" onClick={onSelect} aria-label={`show containers of ${server.name}`}
          className="flex h-12 w-12 items-center justify-center rounded-xl bg-indigo-50 text-indigo-600">
          <Icon name="server" className="h-6 w-6" />
        </button>
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <button className="text-base font-semibold text-slate-900 hover:text-indigo-700" onClick={onSelect}>{server.name}</button>
            {!server.enabled ? <Badge tone="failed">Disabled</Badge>
              : connected ? <Badge tone="ok">Connected</Badge>
                : server.last_test_status ? <Badge tone="failed">Connection failed</Badge> : <Badge tone="draft">Not tested</Badge>}
            {!server.host_key_fingerprint && <Badge tone="needs_review">host key not registered</Badge>}
          </div>
          <div className="mt-0.5 font-mono text-xs text-slate-500">
            {server.username}@{server.host}:{server.port}{server.use_sudo && " · sudo -n"}
          </div>
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          {action.busy && <Spinner />}
          <label className="flex items-center gap-1 text-xs text-slate-600">
            <input type="checkbox" checked={includeStopped} onChange={(e) => setIncludeStopped(e.target.checked)} /> include stopped
          </label>
          <Button variant="secondary" onClick={() => void test()} disabled={action.busy || !server.enabled}><Icon name="play" />Test</Button>
          <Button onClick={() => void discover()} disabled={action.busy || discovering || !server.enabled}><Icon name="search" />Discover</Button>
          {manage && (
            <details className="relative">
              <summary className="flex cursor-pointer list-none items-center before:hidden rounded-md px-2 py-1.5 text-sm font-medium text-slate-600 hover:bg-slate-100">
                More<Icon name="chevronRight" className="ml-0.5 rotate-90" />
              </summary>
              <div className="absolute right-0 z-20 mt-1 w-44 overflow-hidden rounded-lg bg-white py-1 text-sm shadow-xl ring-1 ring-slate-900/10">
                {more.map(([label, fn]) => (
                  <button key={label} type="button" disabled={action.busy}
                    onClick={(e) => { (e.currentTarget.closest("details") as HTMLDetailsElement).open = false; fn(); }}
                    className={cx("block w-full px-3 py-1.5 text-left hover:bg-slate-50", label === "Remove" ? "text-red-600" : "text-slate-700")}>
                    {label}
                  </button>
                ))}
              </div>
            </details>
          )}
        </div>
      </div>
      <div className="grid gap-3 border-t border-slate-100 px-4 py-3 text-xs sm:grid-cols-2">
        <div className="flex min-w-0 items-start gap-2">
          <Icon name="fingerprint" className="mt-0.5 text-slate-400" />
          <div className="min-w-0">
            <div className="font-medium text-slate-700">SSH fingerprint</div>
            <code className="block truncate text-slate-500" title={server.host_key_fingerprint ?? undefined}>
              {server.host_key_fingerprint ?? "not registered"}
            </code>
          </div>
        </div>
        <div className="flex min-w-0 items-start gap-2">
          <Icon name="folder" className="mt-0.5 text-slate-400" />
          <div className="min-w-0">
            <div className="font-medium text-slate-700">Allowed roots</div>
            <div className="truncate text-slate-500">{server.allowed_roots.join(", ") || "none (file reads disabled)"}</div>
          </div>
        </div>
      </div>
      <div className="px-4 empty:hidden">
        {roots !== null && (
          <div className="mb-3 rounded-lg border border-slate-200 bg-slate-50 p-3">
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
        {job && <div className="mb-3"><JobProgress job={job} compact onFinished={onDiscovered} onRetried={setJob} /></div>}
        {message ? <Notice tone={message.startsWith("Test failed") ? "warn" : "success"}>{message}</Notice>
          : connected && server.last_discovery_at ? (
            <Notice tone="success">
              <span className="flex flex-wrap justify-between gap-2">
                <span>Connection successful.</span>
                <span className="text-xs">Last discovery: {new Date(server.last_discovery_at).toLocaleString()}</span>
              </span>
            </Notice>
          ) : server.last_test_status && !connected && server.last_test_message ? (
            <Notice tone="warn">{server.last_test_message}</Notice>
          ) : null}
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
    </div>
  );
}

const PAGE = 10;

function Pager({ page, pages, onPage }: { page: number; pages: number; onPage: (p: number) => void }) {
  const items = Array.from({ length: pages }, (_, i) => i)
    .filter((i) => pages <= 7 || i === 0 || i === pages - 1 || Math.abs(i - page) <= 1);
  return (
    <nav className="flex items-center gap-1" aria-label="Pages">
      <button className="rounded p-1 hover:bg-slate-100 disabled:opacity-40" aria-label="previous page" disabled={page === 0}
        onClick={() => onPage(page - 1)}><Icon name="chevronLeft" /></button>
      {items.map((i, k) => (
        <span key={i} className="flex items-center gap-1">
          {k > 0 && i - items[k - 1] > 1 && <span aria-hidden>…</span>}
          <button onClick={() => onPage(i)} aria-current={i === page ? "page" : undefined}
            className={cx("min-w-[1.75rem] rounded px-1.5 py-1 font-medium", i === page ? "bg-indigo-600 text-white" : "hover:bg-slate-100")}>
            {i + 1}
          </button>
        </span>
      ))}
      <button className="rounded p-1 hover:bg-slate-100 disabled:opacity-40" aria-label="next page" disabled={page >= pages - 1}
        onClick={() => onPage(page + 1)}><Icon name="chevronRight" /></button>
    </nav>
  );
}

function ServerContainers({ server, refreshKey }: { server: SourceServer; refreshKey: number }) {
  const containers = useLoad(() => api.get<DiscoveredContainer[]>(`/source-servers/${server.id}/containers`), [server.id, refreshKey]);
  const projects = useLoad(() => api.get<Page<Project>>("/projects?limit=200"), []);
  const [q, setQ] = useState("");
  const [state, setState] = useState("");
  const [compose, setCompose] = useState("");
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [projectId, setProjectId] = useState("");
  const [added, setAdded] = useState<{ containers: DiscoveredContainer[]; related_suggestions: DiscoveredContainer[]; note: string } | null>(null);
  const action = useAction();

  const all = useMemo(() => containers.data ?? [], [containers.data]);
  const composeProjects = useMemo(() => [...new Set(all.map((c) => c.compose_project).filter((p): p is string => !!p))].sort(), [all]);
  const states = useMemo(() => [...new Set(all.map((c) => c.state).filter((s): s is string => !!s))].sort(), [all]);
  const rows = useMemo(() => {
    const t = q.trim().toLowerCase();
    return all.filter((c) => (!state || c.state === state)
      && (!compose || (compose === "-" ? !c.compose_project : c.compose_project === compose))
      && (!t || [c.name, c.image_reference, c.compose_project, c.compose_service].some((v) => (v ?? "").toLowerCase().includes(t))));
  }, [all, q, state, compose]);
  const pages = Math.max(1, Math.ceil(rows.length / PAGE));
  const current = Math.min(page, pages - 1);
  const shown = rows.slice(current * PAGE, current * PAGE + PAGE);

  const toggle = (id: string) => setSelected((s) => {
    const n = new Set(s);
    if (n.has(id)) n.delete(id); else n.add(id);
    return n;
  });
  const allShown = shown.length > 0 && shown.every((c) => selected.has(c.id));
  const toggleAll = () => setSelected((s) => {
    const n = new Set(s);
    shown.forEach((c) => (allShown ? n.delete(c.id) : n.add(c.id)));
    return n;
  });
  const add = async (ids: string[]) => {
    const r = await action.run(() => api.post<typeof added>(`/projects/${projectId}/source-containers`, {
      source_server_id: server.id, container_ids: ids,
    }));
    if (r) { setAdded(r); setSelected(new Set()); void containers.reload(); }
  };
  const filter = (fn: () => void) => { fn(); setPage(0); };

  return (
    <Card title="Discovered containers" subtitle={`on ${server.name}`} padded={false}>
      <div className="flex flex-wrap items-center gap-2 px-5 pt-4">
        <div className="relative">
          <Icon name="search" className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-400" />
          <input className={inputSized("w-60") + " pl-8"} placeholder="Search containers…" aria-label="search containers" value={q}
            onChange={(e) => filter(() => setQ(e.target.value))} />
        </div>
        <select className={inputSized("w-36")} aria-label="state" value={state} onChange={(e) => filter(() => setState(e.target.value))}>
          <option value="">All states</option>
          {states.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <select className={inputSized("w-44")} aria-label="compose project" value={compose} onChange={(e) => filter(() => setCompose(e.target.value))}>
          <option value="">All projects</option>
          {composeProjects.map((p) => <option key={p} value={p}>{p}</option>)}
          <option value="-">No Compose project</option>
        </select>
        <Button variant="secondary" aria-label="Refresh containers" onClick={() => void containers.reload()} disabled={containers.loading}>
          <Icon name="refresh" />
        </Button>
      </div>
      <div className="p-5">
        <ErrorBanner error={containers.error ?? action.error} />
        {containers.loading && !containers.data ? <Spinner /> : (
          <div className="overflow-x-auto rounded-lg border border-slate-200">
            <table className="min-w-full text-left text-sm">
              <thead className="bg-slate-50 text-xs font-medium uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="w-8 px-3 py-2.5"><input type="checkbox" aria-label="select all shown" checked={allShown} onChange={toggleAll} /></th>
                  {["Name", "State", "Compose project", "Service", "Image", "Ports", "Networks"].map((h) => (
                    <th key={h} className="px-3 py-2.5 font-medium">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 bg-white">
                {shown.length === 0 && (
                  <tr><td colSpan={8} className="px-3 py-8 text-center text-slate-500">
                    {all.length ? "No container matches the filters." : "No containers discovered yet: click Discover."}
                  </td></tr>
                )}
                {shown.map((c) => (
                  <tr key={c.id} className={cx("hover:bg-slate-50/70", selected.has(c.id) && "bg-indigo-50/50")}>
                    <td className="px-3 py-2">
                      <input type="checkbox" aria-label={`select ${c.name}`} checked={selected.has(c.id)} onChange={() => toggle(c.id)} />
                    </td>
                    <td className="px-3 py-2 font-medium text-slate-900">{c.name}</td>
                    <td className="px-3 py-2"><Badge tone={c.state === "running" ? "running" : "exited"}>{c.state ?? "?"}</Badge></td>
                    <td className="px-3 py-2 text-slate-600">{c.compose_project ?? <span className="text-slate-400">—</span>}</td>
                    <td className="px-3 py-2 text-slate-600">{c.compose_service ?? ""}</td>
                    <td className="px-3 py-2 font-mono text-xs">{c.image_reference}</td>
                    <td className="px-3 py-2 text-xs">{c.ports.map((p) => p.raw).join(", ")}</td>
                    <td className="px-3 py-2 text-xs">{Object.keys(c.networks ?? {}).join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
          <span>{rows.length > 0 && `Showing ${current * PAGE + 1}-${Math.min(rows.length, (current + 1) * PAGE)} of ${rows.length} containers`}</span>
          {pages > 1 && <Pager page={current} pages={pages} onPage={setPage} />}
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-slate-100 pt-4 text-sm">
          <span className="text-slate-600">Add {selected.size} selected to project</span>
          <select aria-label="target project" className={inputSized("w-60")} value={projectId} onChange={(e) => setProjectId(e.target.value)}>
            <option value="">choose a project…</option>
            {(projects.data?.items ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
          <Button variant="secondary" disabled={!projectId || selected.size === 0 || action.busy} onClick={() => void add([...selected])}>
            Add to project
          </Button>
          <span className="ml-auto text-xs text-slate-500">
            or <Link className="font-medium text-indigo-600 hover:underline" to="/migrate">migrate an application</Link> in a few steps
          </span>
        </div>
        {added && (
          <Notice>
            Added {added.containers.length} container(s). Create container groups from the project's “Containers &amp; groups” tab.
            {added.related_suggestions.length > 0 && (
              <div className="mt-2">
                <div>{added.note}</div>
                <ul className="mt-1 list-inside list-disc">
                  {added.related_suggestions.map((c) => (
                    <li key={c.id}>{c.name} <span className="text-slate-500">({c.compose_project}/{c.compose_service}, {c.state})</span></li>
                  ))}
                </ul>
                <Button className="mt-2" variant="secondary" onClick={() => void add(added.related_suggestions.map((c) => c.id))}>
                  Add suggested containers too
                </Button>
              </div>
            )}
          </Notice>
        )}
      </div>
    </Card>
  );
}
