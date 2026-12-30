import { useEffect, useMemo, useState } from "react";
import { Badge, Button, copyText, cx, ErrorBanner, Notice, Spinner, useAction, useLoad } from "../../components/ui";
import { api } from "../../services/api";
import type { ManifestDiffFile, ManifestSet, ManifestSetSummary, Migration } from "../../services/types";

const GENERATABLE = ["PLAN_READY", "MANIFESTS_GENERATED", "VALIDATED", "AWAITING_APPROVAL"];

function CopyButton({ text }: { text: string }) {
  const [label, setLabel] = useState("Copy");
  const copy = async () => {
    setLabel(await copyText(text) ? "Copied" : "Copy failed: use Download");
    setTimeout(() => setLabel("Copy"), 2000);
  };
  return <Button variant="ghost" onClick={() => void copy()}>{label}</Button>;
}

function download(name: string, content: string) {
  const url = URL.createObjectURL(new Blob([content], { type: "text/plain;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Manifest explorer (spec §15.8): versions, file tree, YAML view, diff between versions, per-file download. */
export function ManifestExplorer({ migration, canGenerate, onChanged }: {
  migration: Migration; canGenerate: boolean; onChanged: () => void;
}) {
  const versions = useLoad(() => api.get<ManifestSetSummary[]>(`/migrations/${migration.id}/manifests`),
    [migration.id, migration.latest_manifest_version]);
  const [version, setVersion] = useState<number | null>(null);
  const action = useAction();
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (versions.data?.length && (version === null || !versions.data.some((v) => v.version === version))) {
      setVersion(versions.data[0].version);
    }
  }, [versions.data, version]);

  const generate = async () => {
    setNotice(null);
    const r = await action.run(() =>
      api.post<{ created: boolean; manifest_set: ManifestSetSummary }>(`/migrations/${migration.id}/generate`));
    if (r) {
      setNotice(r.created ? `Generated manifest set v${r.manifest_set.version}.`
        : `Nothing changed — manifest set v${r.manifest_set.version} is already current (same digest).`);
      setVersion(r.manifest_set.version);
      void versions.reload();
    }
    onChanged();  // the state may also have moved back while the gates were checked
  };

  const canRun = canGenerate && GENERATABLE.includes(migration.state);
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        {canGenerate && (
          <Button disabled={!canRun || action.busy} onClick={() => void generate()}>
            {migration.latest_manifest_version ? "Regenerate manifests" : "Generate manifests"}
          </Button>
        )}
        {!GENERATABLE.includes(migration.state) && (
          <span className="text-xs text-slate-500">Available once the plan is ready (see the Lifecycle tab).</span>
        )}
        {migration.latest_manifest_version && !migration.manifests_current && (
          <Badge tone="needs_review">plan or snapshot changed since the latest version</Badge>
        )}
      </div>
      <ErrorBanner error={action.error} />
      {notice && <Notice>{notice}</Notice>}
      <ErrorBanner error={versions.error} />
      {versions.loading && !versions.data ? <Spinner /> : !versions.data?.length ? (
        <p className="text-sm text-slate-500">No manifests generated yet.</p>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <label htmlFor="manifest-version">Version</label>
            <select id="manifest-version" className="rounded-md border border-slate-300 px-2 py-1 text-sm" value={version ?? ""}
              onChange={(e) => setVersion(Number(e.target.value))}>
              {versions.data.map((v) => (
                <option key={v.version} value={v.version}>
                  {`v${v.version} · plan r${v.plan_revision} · snapshot v${v.snapshot_version}`}
                  {v.created_at ? ` · ${new Date(v.created_at).toLocaleString()}` : ""}
                </option>
              ))}
            </select>
          </div>
          {version !== null && (
            <VersionView key={version} migrationId={migration.id} version={version}
              previous={versions.data.find((v) => v.version < version)?.version ?? null} />
          )}
        </>
      )}
    </div>
  );
}

function VersionView({ migrationId, version, previous }: { migrationId: string; version: number; previous: number | null }) {
  const set = useLoad(() => api.get<ManifestSet>(`/migrations/${migrationId}/manifests/${version}`), [migrationId, version]);
  const [path, setPath] = useState<string | null>(null);
  const [showDiff, setShowDiff] = useState(false);
  const tree = useMemo(() => {
    const groups = new Map<string, string[]>();
    for (const p of set.data?.paths ?? []) {
      const dir = p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : ".";
      groups.set(dir, [...(groups.get(dir) ?? []), p]);
    }
    return [...groups.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [set.data]);

  useEffect(() => {
    if (set.data && !path) setPath(set.data.paths.find((p) => p.includes("/workloads/")) ?? set.data.paths[0]);
  }, [set.data, path]);

  if (set.loading) return <Spinner />;
  if (!set.data) return <ErrorBanner error={set.error} />;
  const ms = set.data;
  const placeholders = ms.warnings.filter((w) => w.code === "SECRET_PLACEHOLDER");
  const other = ms.warnings.filter((w) => w.code !== "SECRET_PLACEHOLDER");

  return (
    <div className="space-y-3">
      <p className="text-xs text-slate-600">
        {ms.file_count} files · digest <code title={ms.digest}>{ms.digest.slice(0, 16)}…</code> — identical input always produces
        the same digest. <code>openshift/namespace/</code> is not part of the kustomization (creating a namespace needs cluster
        permissions).
      </p>
      {placeholders.length > 0 && (
        <Notice tone="warn">
          Secret manifests contain placeholders only ({placeholders.map((w) => w.service).join(", ")}). Real values are never
          written to manifests or downloads; they are provisioned from the platform secret store at deployment.
        </Notice>
      )}
      {other.length > 0 && (
        <details>
          <summary className="cursor-pointer text-sm">Generation warnings ({other.length})</summary>
          <ul className="mt-1 list-disc pl-5 text-xs">
            {other.map((w, i) => <li key={i}><code>{w.code}</code> {w.service && <strong>{w.service}</strong>} {w.message}</li>)}
          </ul>
        </details>
      )}
      {previous !== null && (
        <Button variant="ghost" onClick={() => setShowDiff((d) => !d)}>{showDiff ? "Hide" : "Show"} changes since v{previous}</Button>
      )}
      {showDiff && previous !== null && <DiffView migrationId={migrationId} version={version} against={previous} />}
      <div className="grid gap-3 md:grid-cols-[18rem_1fr]">
        <nav aria-label="Manifest files" className="max-h-[32rem] overflow-auto rounded border border-slate-200 p-2 text-xs">
          {tree.map(([dir, files]) => (
            <div key={dir} className="mb-2">
              <div className="font-semibold text-slate-600">{dir}/</div>
              {files.map((p) => (
                <button key={p} type="button" onClick={() => setPath(p)}
                  className={cx("block w-full truncate rounded px-2 py-0.5 text-left",
                    p === path ? "bg-indigo-100 text-indigo-900" : "hover:bg-slate-100")}>
                  {p.slice(dir === "." ? 0 : dir.length + 1)}
                </button>
              ))}
            </div>
          ))}
        </nav>
        {path && (
          <div>
            <div className="mb-1 flex items-center gap-2 text-xs">
              <code className="font-semibold">{path}</code>
              <Button variant="ghost" onClick={() => download(path.split("/").pop()!, ms.files[path])}>Download</Button>
              <CopyButton text={ms.files[path]} />
            </div>
            <pre data-testid="manifest-content" className="max-h-[32rem] overflow-auto rounded bg-slate-900 p-3 text-xs leading-5 text-slate-100">
              {ms.files[path]}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}

function DiffView({ migrationId, version, against }: { migrationId: string; version: number; against: number }) {
  const diff = useLoad(
    () => api.get<{ files: ManifestDiffFile[] }>(`/migrations/${migrationId}/manifests/${version}/diff?against=${against}`),
    [migrationId, version, against]);
  if (diff.loading) return <Spinner />;
  if (!diff.data) return <ErrorBanner error={diff.error} />;
  const files = diff.data.files;
  if (!files.length) return <p className="text-sm text-slate-500">No file changes.</p>;
  return (
    <div className="space-y-2" data-testid="manifest-diff">
      {files.map((f) => (
        <details key={f.path} open={files.length <= 3}>
          <summary className="cursor-pointer text-sm">
            <Badge tone={f.status === "removed" ? "failed" : f.status === "added" ? "ok" : "needs_review"}>{f.status}</Badge>{" "}
            <code>{f.path}</code>
          </summary>
          <pre className="mt-1 max-h-80 overflow-auto rounded bg-slate-50 p-2 text-xs leading-5">
            {f.diff.split("\n").map((line, i) => (
              <div key={i} className={line.startsWith("+") && !line.startsWith("+++") ? "bg-emerald-50 text-emerald-800"
                : line.startsWith("-") && !line.startsWith("---") ? "bg-red-50 text-red-800" : ""}>{line || " "}</div>
            ))}
          </pre>
        </details>
      ))}
    </div>
  );
}
