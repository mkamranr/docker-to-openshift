import { FormEvent, useState } from "react";
import { useAuth } from "../../app/auth";
import { Badge, Button, Card, ErrorBanner, Field, inputCls, Modal, Spinner, Table, useAction, useLoad } from "../../components/ui";
import { api } from "../../services/api";
import type { Invocation, ResolveResult, SourceFile } from "../../services/types";

export function InvocationsTab({ projectId }: { projectId: string }) {
  const { can } = useAuth();
  const invs = useLoad(() => api.get<Invocation[]>(`/projects/${projectId}/compose-invocations`), [projectId]);
  const [editing, setEditing] = useState<Invocation | "new" | null>(null);
  const [results, setResults] = useState<Record<string, ResolveResult>>({});
  const action = useAction();
  const writable = can("source:write");

  const resolve = async (inv: Invocation) => {
    const r = await action.run(() => api.post<ResolveResult>(`/compose-invocations/${inv.id}/resolve`));
    if (r) {
      setResults((m) => ({ ...m, [inv.id]: r }));
      void invs.reload();
    }
  };

  return (
    <div className="space-y-4">
      <Card title="Compose invocations" actions={writable && <Button onClick={() => setEditing("new")}>New invocation</Button>}>
        <p className="mb-3 text-xs text-slate-500">
          Each invocation is one <code>docker compose</code> command: ordered files, project directory, env files and profiles.
          Environments are resolved per invocation and per service — never merged project-wide.
        </p>
        <ErrorBanner error={action.error ?? invs.error} />
        {invs.loading ? <Spinner /> : (
          <Table head={["Name", "Equivalent command", "Snapshot", "Status", ""]} empty="No invocations defined">
            {(invs.data ?? []).map((inv) => (
              <tr key={inv.id}>
                <td className="px-2 py-2 font-medium">{inv.name}</td>
                <td className="px-2 py-2"><code className="break-all text-xs">{inv.equivalent_command.join(" ")}</code></td>
                <td className="px-2 py-2">{inv.latest_snapshot_version ? `v${inv.latest_snapshot_version}` : "—"}</td>
                <td className="px-2 py-2"><Badge>{inv.approval_status}</Badge></td>
                <td className="whitespace-nowrap px-2 py-2">
                  {writable && <>
                    <Button variant="secondary" disabled={action.busy} onClick={() => void resolve(inv)}>Resolve</Button>{" "}
                    <Button variant="ghost" onClick={() => setEditing(inv)}>Edit</Button>
                  </>}
                </td>
              </tr>
            ))}
          </Table>
        )}
      </Card>
      {Object.entries(results).map(([id, r]) => {
        const inv = invs.data?.find((i) => i.id === id);
        return <ResolveReport key={id} name={inv?.name ?? id} result={r} />;
      })}
      {editing && (
        <InvocationForm projectId={projectId} invocation={editing === "new" ? null : editing}
          onClose={() => setEditing(null)} onSaved={() => { setEditing(null); void invs.reload(); }} />
      )}
    </div>
  );
}

export function ResolveReport({ name, result }: { name: string; result: ResolveResult }) {
  return (
    <Card title={`Resolution of ${name} — snapshot v${result.version}`}>
      <div className="mb-3 flex flex-wrap gap-2 text-sm">
        <span>Project name <code>{result.project_name}</code></span>
        <span>· Services: {result.services.join(", ") || "none"}</span>
        {Object.entries(result.finding_counts).map(([sev, n]) => <Badge key={sev} tone={sev}>{`${sev}: ${n}`}</Badge>)}
      </div>
      <Table head={["Severity", "Code", "Message", "Location"]} empty="No findings">
        {result.findings.map((f, i) => (
          <tr key={i}>
            <td className="px-2 py-1.5"><Badge>{f.severity}</Badge></td>
            <td className="px-2 py-1.5 font-mono text-xs">{f.code}</td>
            <td className="px-2 py-1.5">{f.message}</td>
            <td className="px-2 py-1.5 font-mono text-xs">
              {f.source_reference?.file}{f.source_reference?.line ? `:${f.source_reference.line}` : ""}
            </td>
          </tr>
        ))}
      </Table>
      <details className="mt-3 text-xs text-slate-600">
        <summary>Files read ({result.files_read.length})</summary>
        <ul className="mt-1 font-mono">{result.files_read.map((f) => <li key={f.path}>{f.path} <span className="text-slate-400">{f.sha256.slice(0, 12)}</span></li>)}</ul>
      </details>
    </Card>
  );
}

const lines = (s: string) => s.split("\n").map((x) => x.trim()).filter(Boolean);
const MASKED = "********";

interface OverrideRow { name: string; value: string; sensitive: boolean; existing: boolean }

function InvocationForm({ projectId, invocation, onClose, onSaved }: {
  projectId: string; invocation: Invocation | null; onClose: () => void; onSaved: () => void;
}) {
  const sources = useLoad(() => api.get<SourceFile[]>(`/projects/${projectId}/source-files`), [projectId]);
  const [name, setName] = useState(invocation?.name ?? "");
  const [files, setFiles] = useState((invocation?.compose_files ?? []).join("\n"));
  const [projectDir, setProjectDir] = useState(invocation?.project_directory ?? "");
  const [useEnvFiles, setUseEnvFiles] = useState(invocation?.env_files != null);
  const [envFiles, setEnvFiles] = useState((invocation?.env_files ?? []).join("\n"));
  const [profiles, setProfiles] = useState((invocation?.profiles ?? []).join(", "));
  const [projectName, setProjectName] = useState(invocation?.project_name ?? "");
  const initialOverrides: OverrideRow[] = Object.entries(invocation?.overrides ?? {})
    .map(([k, v]) => ({ name: k, value: v.value ?? "", sensitive: v.sensitive, existing: true }));
  const [overrides, setOverrides] = useState<OverrideRow[]>(initialOverrides);
  const action = useAction();

  const composeFiles = (sources.data ?? []).filter((f) => f.role === "compose");
  const envCandidates = (sources.data ?? []).filter((f) => f.role === "env");
  const update = (i: number, patch: Partial<OverrideRow>) =>
    setOverrides(overrides.map((x, j) => (j === i ? { ...x, ...patch } : x)));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const body: Record<string, unknown> = {
      name,
      compose_files: lines(files),
      project_directory: projectDir || null,
      env_files: useEnvFiles ? lines(envFiles) : null,
      profiles: profiles.split(",").map((p) => p.trim()).filter(Boolean),
      project_name: projectName || null,
    };
    const overridesChanged = JSON.stringify(overrides) !== JSON.stringify(initialOverrides);
    if (!invocation || overridesChanged) {
      // The API never returns stored secret values, so they cannot be round-tripped.
      if (overrides.some((o) => o.name && o.sensitive && o.value === MASKED)) {
        action.setError(new Error("Re-enter the values of masked secret overrides (or remove them) before saving override changes."));
        return;
      }
      body.overrides = Object.fromEntries(overrides.filter((o) => o.name)
        .map((o) => [o.name, { value: o.value, sensitive: o.sensitive ? true : null }]));
    }
    const r = await action.run(() => invocation
      ? api.patch<Invocation>(`/compose-invocations/${invocation.id}`, body)
      : api.post<Invocation>(`/projects/${projectId}/compose-invocations`, body));
    if (r) onSaved();
  };

  return (
    <Modal title={invocation ? `Edit ${invocation.name}` : "New Compose invocation"} onClose={onClose} wide>
      <form onSubmit={submit} className="grid gap-3 md:grid-cols-2">
        <div className="md:col-span-2"><ErrorBanner error={action.error ?? sources.error} /></div>
        <Field label="Name"><input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} required /></Field>
        <Field label="Project name (-p)" hint="Optional; defaults to the project directory name">
          <input className={inputCls} value={projectName} onChange={(e) => setProjectName(e.target.value)} />
        </Field>
        <Field label="Compose files, in order (-f)"
          hint={`One per line. Available: ${composeFiles.map((f) => f.path).join(", ") || "none — set file roles on the Source files tab"}`}>
          <textarea className={inputCls + " h-28 font-mono text-xs"} value={files} onChange={(e) => setFiles(e.target.value)} required />
        </Field>
        <div className="space-y-3">
          <Field label="Project directory (--project-directory)" hint="Defaults to the directory of the first Compose file">
            <input className={inputCls} value={projectDir} onChange={(e) => setProjectDir(e.target.value)} />
          </Field>
          <Field label="Profiles" hint="Comma-separated">
            <input className={inputCls} value={profiles} onChange={(e) => setProfiles(e.target.value)} />
          </Field>
        </div>
        <div className="md:col-span-2">
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={useEnvFiles} onChange={(e) => setUseEnvFiles(e.target.checked)} />
            Use explicit <code>--env-file</code> list (replaces the default project-directory <code>.env</code>)
          </label>
          {useEnvFiles && (
            <textarea className={inputCls + " mt-2 h-20 font-mono text-xs"} value={envFiles} onChange={(e) => setEnvFiles(e.target.value)}
              placeholder={envCandidates.map((f) => f.path).join("\n")} />
          )}
        </div>
        <div className="md:col-span-2">
          <div className="mb-1 flex items-center justify-between text-sm font-medium">
            Invocation-time variable overrides (shell environment)
            <Button type="button" variant="ghost"
              onClick={() => setOverrides([...overrides, { name: "", value: "", sensitive: false, existing: false }])}>+ add</Button>
          </div>
          {overrides.map((o, i) => (
            <div key={i} className="mb-1 flex gap-2">
              <input className={inputCls} placeholder="NAME" value={o.name} aria-label="override name"
                onChange={(e) => update(i, { name: e.target.value })} />
              <input className={inputCls} placeholder="value" value={o.value} aria-label="override value"
                type={o.sensitive ? "password" : "text"} autoComplete="off" onChange={(e) => update(i, { value: e.target.value })} />
              <label className="flex items-center gap-1 whitespace-nowrap text-xs">
                <input type="checkbox" checked={o.sensitive} onChange={(e) => update(i, { sensitive: e.target.checked })} /> secret
              </label>
              <Button type="button" variant="ghost" onClick={() => setOverrides(overrides.filter((_, j) => j !== i))}>✕</Button>
            </div>
          ))}
        </div>
        <div className="md:col-span-2"><Button type="submit" disabled={action.busy}>Save</Button></div>
      </form>
    </Modal>
  );
}
