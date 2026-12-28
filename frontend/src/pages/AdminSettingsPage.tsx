import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Button, Card, ErrorBanner, Field, inputCls, Notice, PageHeader, Spinner, Tabs, useAction, useLoad } from "../components/ui";
import { useAuth } from "../app/auth";
import { DirectorySettingsPanel } from "../features/settings/DirectorySettingsPanel";
import { api } from "../services/api";

export interface PlatformSettings {
  image_registry: string; label: string; pattern: string; updated_at: string | null; updated_by: string | null;
}

type Mode = "internal" | "source" | "custom";
const REGISTRY_RE = /^[a-z0-9][a-z0-9.-]*(:\d+)?(\/([a-z0-9._-]+|\{namespace\}))*\/?$/;

type Tab = "registry" | "directory";

export function AdminSettingsPage() {
  const { can } = useAuth();
  const [params, setParams] = useSearchParams();
  const tab: Tab = params.get("tab") === "directory" ? "directory" : "registry";
  return (
    <div>
      <PageHeader title="Settings" description="Platform-wide settings. Every change is recorded in the audit log." />
      {can("settings:admin") ? (
        <>
          <Tabs<Tab> active={tab} onChange={(t) => setParams(t === "registry" ? {} : { tab: t }, { replace: true })}
            tabs={[{ id: "registry", label: "Image registry" }, { id: "directory", label: "Active Directory" }]} />
          {tab === "registry" ? <RegistrySettings /> : <DirectorySettingsPanel />}
        </>
      ) : <RegistrySettings />}
    </div>
  );
}

function RegistrySettings() {
  const current = useLoad(() => api.get<PlatformSettings>("/settings"), []);
  const [mode, setMode] = useState<Mode>("internal");
  const [prefix, setPrefix] = useState("");
  const [saved, setSaved] = useState(false);
  const action = useAction();
  const { can } = useAuth();

  useEffect(() => {
    const r = current.data?.image_registry;
    if (!r) return;
    setMode(r === "internal" || r === "source" ? r : "custom");
    setPrefix(r === "internal" || r === "source" ? "" : r);
  }, [current.data]);

  const prefixOk = mode !== "custom" || REGISTRY_RE.test(prefix.trim());
  const example = mode === "internal" ? "image-registry.openshift-image-registry.svc:5000/<namespace>/postgres:16"
    : mode === "source" ? "postgres:16 (unchanged)"
      : `${(prefix.trim() || "<prefix>").replace(/\/$/, "").replace("{namespace}", "<namespace>")}/postgres:16`;
  const save = async () => {
    setSaved(false);
    const r = await action.run(() => api.patch<PlatformSettings>("/admin/settings",
      { image_registry: mode === "custom" ? prefix.trim() : mode }));
    if (r) { setSaved(true); void current.reload(); }
  };

  return (
    <div>
      <ErrorBanner error={current.error} />
      {!can("settings:admin") ? (
        <Notice tone="warn">Only a platform administrator can change settings.
          {current.data && <> Image registry: {current.data.label} (<code>{current.data.pattern}</code>).</>}</Notice>
      ) : current.loading && !current.data ? <Spinner /> : (
        <Card title="Image registry" subtitle="Where migrated workloads pull their images from. The Migrate wizard always uses this registry.">
          <div className="grid max-w-2xl gap-4">
            <Field label="Registry" hint="images are copied to this registry, never rebuilt">
              <select className={inputCls} value={mode} onChange={(e) => { setMode(e.target.value as Mode); setSaved(false); }}>
                <option value="internal">OpenShift internal registry (per namespace)</option>
                <option value="source">Keep the Docker image references</option>
                <option value="custom">Other registry (mirror)…</option>
              </select>
            </Field>
            {mode === "custom" && (
              <Field label="Registry prefix" hint={prefixOk
                ? <>e.g. <code>mirror.local:5000/apps</code>; <code>{"{namespace}"}</code> is replaced by the target namespace</>
                : <span className="text-red-600">lowercase host[:port]/path, e.g. mirror.local:5000/apps</span>}>
                <input className={inputCls + " font-mono"} value={prefix} placeholder="mirror.local:5000/{namespace}"
                  onChange={(e) => { setPrefix(e.target.value); setSaved(false); }} />
              </Field>
            )}
            <p className="text-sm text-slate-600">Example: <code>postgres:16</code> → <code>{example}</code></p>
          </div>
          <ErrorBanner error={action.error} />
          {saved && <Notice tone="success">Saved. New migrations use this registry; existing YAML is not changed.</Notice>}
          <div className="mt-4 flex items-center gap-3">
            <Button onClick={() => void save()} disabled={action.busy || !prefixOk || (mode === "custom" && !prefix.trim())}>Save</Button>
            {current.data?.updated_by && (
              <span className="text-xs text-slate-500">last changed by {current.data.updated_by}
                {current.data.updated_at && ` on ${new Date(current.data.updated_at).toLocaleString()}`}</span>
            )}
          </div>
        </Card>
      )}
    </div>
  );
}
