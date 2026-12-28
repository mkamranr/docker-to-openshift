import { FormEvent, useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../app/auth";
import {
  Button, EmptyState, ErrorBanner, Field, Icon, inputCls, Modal, PageHeader, Spinner, useAction, useLoad,
} from "../components/ui";
import { api } from "../services/api";
import type { Page, Project } from "../services/types";

export function ProjectsPage() {
  const { can } = useAuth();
  const { data, error, loading, reload } = useLoad(() => api.get<Page<Project>>("/projects?limit=200"), []);
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState<Project | null>(null);
  const [q, setQ] = useState("");
  const items = (data?.items ?? []).filter((p) => !q || `${p.name} ${p.description ?? ""}`.toLowerCase().includes(q.toLowerCase()));
  const newButton = can("project:create") && (
    <Button onClick={() => setCreating(true)}><Icon name="plus" />New project</Button>
  );

  return (
    <div>
      <PageHeader title="Migration projects"
        description="A project groups the Compose sources, environment review, compatibility analysis and migrations of one application."
        actions={newButton} />
      <ErrorBanner error={error} />
      {loading ? <Spinner /> : !data?.items.length ? (
        <EmptyState title="No projects yet" action={newButton || undefined}>
          Create a project, then upload a Compose project or discover running containers on a source server.
        </EmptyState>
      ) : (
        <>
          <div className="mb-4 max-w-xs">
            <input className={inputCls} placeholder="Filter projects…" aria-label="Filter projects" value={q}
              onChange={(e) => setQ(e.target.value)} />
          </div>
          <ul className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
            {items.map((p) => (
              <li key={p.id} className="relative">
                {can("project:write") && (
                  <button type="button" onClick={() => setDeleting(p)} aria-label={`delete ${p.name}`} title="Delete project"
                    className="absolute bottom-3 right-3 z-10 rounded-md p-1.5 text-slate-400 hover:bg-red-50 hover:text-red-600">
                    <Icon name="trash" className="h-4 w-4" />
                  </button>
                )}
                <Link to={`/projects/${p.id}`}
                  className="group flex h-full flex-col rounded-xl border border-slate-200 bg-white p-5 shadow-card transition hover:border-indigo-300 hover:shadow-md">
                  <div className="flex items-start gap-3">
                    <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-indigo-50 text-indigo-600">
                      <Icon name="folder" className="h-5 w-5" />
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-semibold text-slate-900 group-hover:text-indigo-700">{p.name}</div>
                      <p className="mt-0.5 line-clamp-2 text-sm text-slate-500">{p.description || "No description"}</p>
                    </div>
                    <Icon name="chevronRight" className="mt-1 text-slate-300 group-hover:text-indigo-500" />
                  </div>
                  <div className="mt-4 flex items-center gap-1.5 text-xs text-slate-400">
                    <Icon name="clock" className="h-3.5 w-3.5" />Created {new Date(p.created_at).toLocaleDateString()}
                  </div>
                </Link>
              </li>
            ))}
            {items.length === 0 && <li className="text-sm text-slate-500">No project matches “{q}”.</li>}
          </ul>
        </>
      )}
      {creating && <CreateProject onClose={() => setCreating(false)} onCreated={() => { setCreating(false); void reload(); }} />}
      {deleting && <DeleteProject project={deleting} onClose={() => setDeleting(null)}
        onDeleted={() => { setDeleting(null); void reload(); }} />}
    </div>
  );
}

function DeleteProject({ project, onClose, onDeleted }: { project: Project; onClose: () => void; onDeleted: () => void }) {
  const { busy, error, run } = useAction();
  const remove = async () => {
    const r = await run(async () => { await api.del(`/projects/${project.id}`); return true; });
    if (r) onDeleted();
  };
  return (
    <Modal title={`Delete project “${project.name}”?`} onClose={onClose}
      description="The project, its migrations and generated YAML disappear from the list. The audit trail is kept.">
      <ErrorBanner error={error} />
      <div className="flex justify-end gap-2">
        <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
        <Button type="button" variant="danger" disabled={busy} onClick={() => void remove()}>Delete project</Button>
      </div>
    </Modal>
  );
}

function CreateProject({ onClose, onCreated }: { onClose: () => void; onCreated: () => void }) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const { busy, error, run } = useAction();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = await run(() => api.post<Project>("/projects", { name, description: description || null }));
    if (r) onCreated();
  };
  return (
    <Modal title="New project" description="You can add sources and team members afterwards." onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <ErrorBanner error={error} />
        <Field label="Name"><input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} required autoFocus /></Field>
        <Field label="Description"><textarea className={inputCls} rows={3} value={description} onChange={(e) => setDescription(e.target.value)} /></Field>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
          <Button type="submit" disabled={busy}>Create project</Button>
        </div>
      </form>
    </Modal>
  );
}
