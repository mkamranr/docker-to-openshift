import { ChangeEvent, useState } from "react";
import { useAuth } from "../../app/auth";
import { Badge, Button, Card, ErrorBanner, inputSized, Modal, Notice, Spinner, Table, useAction, useLoad } from "../../components/ui";
import { api } from "../../services/api";
import type { SourceFile } from "../../services/types";

const ROLES: SourceFile["role"][] = ["compose", "env", "inspect", "other", "unassigned"];

/** Build multipart form data, preserving directory-relative paths (webkitRelativePath). */
export function buildUploadForm(files: File[], acceptSuggested: boolean): FormData {
  const fd = new FormData();
  for (const f of files) {
    fd.append("files", f, f.name);
    fd.append("paths", (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name);
  }
  fd.append("extract_archives", "true");
  fd.append("accept_suggested_roles", String(acceptSuggested));
  return fd;
}

export function SourcesTab({ projectId }: { projectId: string }) {
  const { can } = useAuth();
  const [history, setHistory] = useState(false);
  const files = useLoad(() => api.get<SourceFile[]>(`/projects/${projectId}/source-files?include_history=${history}`), [projectId, history]);
  const action = useAction();
  const [acceptSuggested, setAcceptSuggested] = useState(true);
  const [result, setResult] = useState<{ created: SourceFile[]; unchanged: string[] } | null>(null);
  const [viewing, setViewing] = useState<SourceFile | null>(null);
  const writable = can("source:write");

  const upload = async (e: ChangeEvent<HTMLInputElement>) => {
    const list = Array.from(e.target.files ?? []);
    e.target.value = "";
    if (!list.length) return;
    const r = await action.run(() => api.post<{ created: SourceFile[]; unchanged: string[] }>(
      `/projects/${projectId}/sources/upload`, buildUploadForm(list, acceptSuggested)));
    if (r) {
      setResult(r);
      void files.reload();
    }
  };

  const setRole = async (f: SourceFile, role: string) => {
    const r = await action.run(() => api.patch<SourceFile>(`/source-files/${f.id}`, { role }));
    if (r) void files.reload();
  };

  return (
    <Card title="Source files" actions={
      <label className="flex items-center gap-1 text-xs text-slate-600">
        <input type="checkbox" checked={history} onChange={(e) => setHistory(e.target.checked)} /> show history
      </label>}>
      {writable && (
        <div className="mb-4 flex flex-wrap items-center gap-3 rounded-md border border-dashed border-slate-300 p-3 text-sm">
          <label className="cursor-pointer rounded-md bg-indigo-600 px-3 py-1.5 font-medium text-white hover:bg-indigo-700">
            Upload files / archives
            <input type="file" multiple className="hidden" onChange={upload} data-testid="upload-files" />
          </label>
          <label className="cursor-pointer rounded-md border border-slate-300 bg-white px-3 py-1.5 font-medium hover:bg-slate-50">
            Upload directory
            <input type="file" multiple className="hidden" onChange={upload}
              {...({ webkitdirectory: "", directory: "" } as Record<string, string>)} />
          </label>
          <label className="flex items-center gap-1 text-slate-600">
            <input type="checkbox" checked={acceptSuggested} onChange={(e) => setAcceptSuggested(e.target.checked)} />
            accept suggested roles
          </label>
          {action.busy && <Spinner />}
          <span className="text-xs text-slate-500">.zip / .tar / .tar.gz archives are expanded; directory structure is preserved.</span>
        </div>
      )}
      <ErrorBanner error={action.error ?? files.error} />
      {result && (
        <Notice>
          Uploaded {result.created.length} new file version(s)
          {result.unchanged.length > 0 && `; ${result.unchanged.length} unchanged (${result.unchanged.join(", ")})`}.
        </Notice>
      )}
      {files.loading ? <Spinner /> : (
        <Table head={["Path", "Version", "Role", "Suggested", "Origin", "Size", ""]} empty="No files uploaded">
          {(files.data ?? []).map((f) => (
            <tr key={f.id} className={f.is_current ? "" : "text-slate-400"}>
              <td className="px-2 py-1.5 font-mono text-xs">{f.path}</td>
              <td className="px-2 py-1.5">v{f.version}{!f.is_current && " (old)"}</td>
              <td className="px-2 py-1.5">
                {writable && f.is_current ? (
                  <select aria-label={`role for ${f.path}`} className={inputSized("w-32")} value={f.role}
                    onChange={(e) => void setRole(f, e.target.value)}>
                    {ROLES.map((r) => <option key={r}>{r}</option>)}
                  </select>
                ) : <Badge>{f.role}</Badge>}
              </td>
              <td className="px-2 py-1.5 text-xs text-slate-500">{f.suggested_role}</td>
              <td className="px-2 py-1.5 text-xs">{f.origin}</td>
              <td className="px-2 py-1.5 text-xs">{f.size} B</td>
              <td className="px-2 py-1.5"><Button variant="ghost" onClick={() => setViewing(f)}>View</Button></td>
            </tr>
          ))}
        </Table>
      )}
      {viewing && <FileViewer file={viewing} onClose={() => setViewing(null)} />}
    </Card>
  );
}

function FileViewer({ file, onClose }: { file: SourceFile; onClose: () => void }) {
  const { data, error, loading } = useLoad(
    () => api.get<{ content: string | null; binary: boolean; masked: boolean }>(`/source-files/${file.id}/content`), [file.id]);
  return (
    <Modal title={`${file.path} (v${file.version})`} onClose={onClose} wide>
      <ErrorBanner error={error} />
      {loading ? <Spinner /> : data?.binary ? <p className="text-sm">Binary file — not displayed.</p> : (
        <>
          <p className="mb-2 text-xs text-slate-500">Values that look sensitive are masked server-side.</p>
          <pre className="max-h-[70vh] overflow-auto rounded bg-slate-900 p-3 text-xs text-slate-100">{data?.content}</pre>
        </>
      )}
    </Modal>
  );
}
