import { FormEvent, useState } from "react";
import { Badge, Button, Card, ErrorBanner, Field, inputCls, Modal, Notice, Spinner, Table, useAction, useLoad } from "../components/ui";
import { api } from "../services/api";
import type {
  AIInteraction, ConnectionTestResult, LLMDefaults, LLMProvider, ProviderThinkingMode, ProviderType, ThinkingConfig,
  ThinkingMode, ThinkingParam, ThinkingTestResult,
} from "../services/types";

const MODES: ThinkingMode[] = ["auto", "enabled", "disabled"];
const TYPE_LABEL: Record<ProviderType, string> = { vllm: "vLLM", ollama: "Ollama", openai_compatible: "Generic OpenAI-compatible" };

/** Whether an explicit thinking mode can be requested, and whether a request was ever accepted (§11.6). */
export function thinkingState(p: LLMProvider, mode: ThinkingMode): "default" | "unsupported" | "fallback" | "unverified" | "accepted" | "rejected" {
  if (mode === "auto") return "default";
  if (!p.thinking_config?.[mode]) return p.thinking_config?.fallback === "omit_with_warning" ? "fallback" : "unsupported";
  const t = p.last_thinking_tests?.[mode];
  if (!t) return "unverified";
  return t.request_accepted ? "accepted" : "rejected";
}

const STATE_TONE: Record<string, string> = {
  default: "info", unsupported: "error", fallback: "needs_review", unverified: "needs_review", accepted: "ok", rejected: "error",
};
const STATE_LABEL: Record<string, string> = {
  default: "provider default", unsupported: "not supported", fallback: "falls back to default",
  unverified: "configured, not tested", accepted: "request accepted", rejected: "request rejected",
};

export function LlmSettingsPage() {
  const providers = useLoad(() => api.get<LLMProvider[]>("/admin/llm/providers"), []);
  const defaults = useLoad(() => api.get<LLMDefaults>("/admin/llm/defaults"), []);
  const [editing, setEditing] = useState<LLMProvider | "new" | null>(null);
  const [testing, setTesting] = useState<LLMProvider | null>(null);

  const reloadAll = () => { void providers.reload(); void defaults.reload(); };

  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">AI / LLM providers</h1>
      <Notice>
        AI assistance is optional. Deterministic analysis, validation and reports work without it. Requests contain
        redacted, minimised context only; secret values are never sent. Hidden model reasoning is discarded and never shown.
      </Notice>
      {defaults.data && <DefaultsCard defaults={defaults.data} providers={providers.data ?? []} onSaved={reloadAll} />}
      <ErrorBanner error={defaults.error} />

      <Card title="Providers" actions={<Button onClick={() => setEditing("new")}>Add provider</Button>}>
        <ErrorBanner error={providers.error} />
        {providers.loading ? <Spinner /> : (
          <Table head={["Name", "Type", "Endpoint", "Model", "Credential", "Thinking mode", "Last test", ""]} empty="No providers configured">
            {(providers.data ?? []).map((p) => (
              <tr key={p.id}>
                <td className="px-2 py-2 font-medium">
                  {p.name} {p.is_default && <Badge tone="approved">default</Badge>} {!p.enabled && <Badge tone="draft">disabled</Badge>}
                </td>
                <td className="px-2 py-2 text-xs">{TYPE_LABEL[p.provider_type]}<br /><span className="text-slate-500">{p.api_style}</span></td>
                <td className="px-2 py-2"><code className="break-all text-xs">{p.base_url}</code>
                  {!p.tls_verify && <div><Badge tone="error">TLS verification off</Badge></div>}</td>
                <td className="px-2 py-2 font-mono text-xs">{p.model}</td>
                <td className="px-2 py-2 text-xs">{p.has_credential ? "stored (encrypted)" : "none"}</td>
                <td className="px-2 py-2 text-xs">
                  <div className="mb-1">{p.thinking_mode}</div>
                  {(["enabled", "disabled"] as ThinkingMode[]).map((m) => {
                    const st = thinkingState(p, m);
                    return <div key={m}>{m}: <Badge tone={STATE_TONE[st]}>{STATE_LABEL[st]}</Badge></div>;
                  })}
                </td>
                <td className="px-2 py-2">
                  {p.last_test ? <Badge tone={p.last_test.status === "ok" ? "ok" : "failed"}>{p.last_test.status}</Badge>
                    : <span className="text-xs text-slate-500">not tested</span>}
                </td>
                <td className="whitespace-nowrap px-2 py-2">
                  <Button variant="secondary" onClick={() => setTesting(p)}>Test</Button>{" "}
                  <Button variant="ghost" onClick={() => setEditing(p)}>Edit</Button>
                </td>
              </tr>
            ))}
          </Table>
        )}
      </Card>

      <InteractionsCard />

      {editing && (
        <ProviderForm provider={editing === "new" ? null : editing} onClose={() => setEditing(null)}
          onSaved={() => { setEditing(null); reloadAll(); }} />
      )}
      {testing && (
        <TestPanel provider={testing} onClose={() => { setTesting(null); void providers.reload(); }} />
      )}
    </div>
  );
}

function DefaultsCard({ defaults, providers, onSaved }: { defaults: LLMDefaults; providers: LLMProvider[]; onSaved: () => void }) {
  const action = useAction();
  const patch = async (body: Record<string, unknown>) => {
    if (await action.run(() => api.patch<LLMDefaults>("/admin/llm/defaults", body))) onSaved();
  };
  const def = providers.find((p) => p.id === defaults.default_provider_id);
  const modeState = def ? thinkingState(def, defaults.default_thinking_mode) : "default";
  return (
    <Card title="Defaults">
      <ErrorBanner error={action.error} />
      <div className="grid gap-4 md:grid-cols-3">
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={defaults.ai_enabled} disabled={action.busy}
            onChange={(e) => void patch({ ai_enabled: e.target.checked })} />
          <span className="font-medium">AI assistance enabled</span>
        </label>
        <Field label="Default provider">
          <select className={inputCls} value={defaults.default_provider_id ?? ""} disabled={action.busy}
            onChange={(e) => e.target.value && void patch({ default_provider_id: e.target.value })}>
            <option value="">— none —</option>
            {providers.filter((p) => p.enabled).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
        </Field>
        <Field label="Default thinking mode" hint="Used by providers whose own mode is 'inherit'. Auto sends no override.">
          <select className={inputCls} value={defaults.default_thinking_mode} disabled={action.busy}
            onChange={(e) => void patch({ default_thinking_mode: e.target.value })}>
            {MODES.map((m) => <option key={m}>{m}</option>)}
          </select>
        </Field>
      </div>
      {def && def.thinking_mode === "inherit" && ["unsupported", "unverified", "rejected"].includes(modeState) && (
        <div className="mt-3"><Notice tone="warn">
          Default provider {def.name}: thinking mode “{defaults.default_thinking_mode}” is {STATE_LABEL[modeState]}.
          {modeState === "unsupported" && " AI requests will fail until a parameter mapping is configured."}
        </Notice></div>
      )}
      <div className="mt-4">
        <div className="mb-1 text-sm font-medium text-slate-700">AI tasks</div>
        <div className="flex flex-wrap gap-4">
          {Object.entries(defaults.tasks).map(([task, t]) => (
            <label key={task} className="flex items-center gap-1 text-sm">
              <input type="checkbox" checked={t.enabled} disabled={action.busy}
                onChange={(e) => void patch({ task_enabled: { [task]: e.target.checked } })} />
              {t.label}
            </label>
          ))}
        </div>
        <p className="mt-1 text-xs text-slate-500">Only the compatibility explanation assistant is implemented so far; the other tasks are placeholders.</p>
      </div>
    </Card>
  );
}

// ------------------------------------------------------------------ form
type ParamDraft = { on: boolean; location: ThinkingParam["location"]; param: string; value: string };
const emptyParam = (): ParamDraft => ({ on: false, location: "body", param: "", value: "" });
const toDraft = (p?: ThinkingParam | null): ParamDraft =>
  p ? { on: true, location: p.location, param: p.param, value: String(p.value) } : emptyParam();

/** Parse the mapping value as boolean, number, or string (in that order). */
export function parseParamValue(v: string): boolean | number | string {
  const t = v.trim();
  if (t === "true") return true;
  if (t === "false") return false;
  if (t !== "" && !Number.isNaN(Number(t))) return Number(t);
  return t;
}

const PRESETS: Record<string, { label: string; cfg: ThinkingConfig }> = {
  vllm_template: {
    label: "vLLM chat template: enable_thinking",
    cfg: { enabled: { location: "chat_template_kwargs", param: "enable_thinking", value: true },
           disabled: { location: "chat_template_kwargs", param: "enable_thinking", value: false } },
  },
  ollama_think: {
    label: "Ollama: think",
    cfg: { enabled: { location: "body", param: "think", value: true }, disabled: { location: "body", param: "think", value: false } },
  },
};

function ProviderForm({ provider, onClose, onSaved }: { provider: LLMProvider | null; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState({
    name: provider?.name ?? "",
    provider_type: (provider?.provider_type ?? "vllm") as ProviderType,
    api_style: provider?.api_style ?? "ollama_native",
    base_url: provider?.base_url ?? "",
    model: provider?.model ?? "",
    timeout_seconds: String(provider?.timeout_seconds ?? 120),
    max_tokens: String(provider?.max_tokens ?? 4096),
    temperature: provider?.temperature == null ? "" : String(provider.temperature),
    top_p: provider?.top_p == null ? "" : String(provider.top_p),
    tls_verify: provider?.tls_verify ?? true,
    structured_output: provider?.structured_output ?? "none",
    thinking_mode: (provider?.thinking_mode ?? "inherit") as ProviderThinkingMode,
    fallback: provider?.thinking_config?.fallback ?? "fail",
    notes: provider?.thinking_config?.notes ?? "",
    enabled: provider?.enabled ?? true,
    is_default: provider?.is_default ?? false,
  });
  const [enabledP, setEnabledP] = useState<ParamDraft>(toDraft(provider?.thinking_config?.enabled));
  const [disabledP, setDisabledP] = useState<ParamDraft>(toDraft(provider?.thinking_config?.disabled));
  // Secrets: held only in this form's state until submitted; never persisted in the browser.
  const [apiKey, setApiKey] = useState("");
  const [clearKey, setClearKey] = useState(false);
  const [caPem, setCaPem] = useState("");
  const action = useAction();
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF((s) => ({ ...s, [k]: e.target.value }));
  const isOllama = f.provider_type === "ollama";
  const style = isOllama ? f.api_style : "openai";

  const buildBody = () => {
    const param = (d: ParamDraft): ThinkingParam | null =>
      d.on ? { location: d.location, param: d.param.trim(), value: parseParamValue(d.value) } : null;
    const thinking_config: ThinkingConfig = {
      enabled: param(enabledP), disabled: param(disabledP), fallback: f.fallback as ThinkingConfig["fallback"],
      notes: f.notes.trim() || null,
    };
    const full: Record<string, unknown> = {
      name: f.name.trim(), base_url: f.base_url.trim(), model: f.model.trim(),
      timeout_seconds: Number(f.timeout_seconds), max_tokens: Number(f.max_tokens),
      temperature: f.temperature === "" ? null : Number(f.temperature), top_p: f.top_p === "" ? null : Number(f.top_p),
      tls_verify: f.tls_verify, structured_output: f.structured_output, thinking_mode: f.thinking_mode,
      enabled: f.enabled, is_default: f.is_default, thinking_config,
      ...(isOllama ? { api_style: f.api_style } : {}),
    };
    if (!provider) return { ...full, provider_type: f.provider_type };
    // PATCH: send only what changed so test results are kept when nothing relevant changed.
    const before: Record<string, unknown> = {
      ...provider, thinking_config: {
        enabled: provider.thinking_config?.enabled ?? null, disabled: provider.thinking_config?.disabled ?? null,
        fallback: provider.thinking_config?.fallback ?? "fail", notes: provider.thinking_config?.notes ?? null,
      },
    };
    return Object.fromEntries(Object.entries(full).filter(([k, v]) => JSON.stringify(v) !== JSON.stringify(before[k])));
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const body: Record<string, unknown> = buildBody();
    if (apiKey) body.api_key = apiKey;
    if (clearKey) body.clear_api_key = true;
    if (caPem.trim()) body.ca_cert_pem = caPem;
    const r = await action.run(() => provider
      ? api.patch<LLMProvider>(`/admin/llm/providers/${provider.id}`, body)
      : api.post<LLMProvider>("/admin/llm/providers", body));
    setApiKey("");
    if (r) onSaved();
  };

  const explicitUnsupported = (["enabled", "disabled"] as const).filter(
    (m) => f.thinking_mode === m && !(m === "enabled" ? enabledP : disabledP).on);

  return (
    <Modal title={provider ? `Edit provider ${provider.name}` : "Add LLM provider"} onClose={onClose} wide>
      <form onSubmit={submit} className="space-y-4 text-sm" autoComplete="off">
        <div className="grid gap-3 md:grid-cols-3">
          <Field label="Name"><input className={inputCls} value={f.name} onChange={set("name")} required maxLength={200} /></Field>
          <Field label="Provider type">
            <select className={inputCls} value={f.provider_type} onChange={set("provider_type")} disabled={!!provider}>
              {Object.entries(TYPE_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          </Field>
          <Field label="API style" hint={isOllama ? "native /api/chat, or the OpenAI-compatible /v1 API" : "OpenAI-compatible"}>
            <select className={inputCls} value={style} onChange={set("api_style")} disabled={!isOllama}>
              <option value="openai">OpenAI-compatible</option>
              {isOllama && <option value="ollama_native">Ollama native</option>}
            </select>
          </Field>
          <Field label="Base URL" hint={style === "openai" ? "including /v1, e.g. http://vllm.internal:8000/v1" : "e.g. http://ollama.internal:11434"}>
            <input className={inputCls} value={f.base_url} onChange={set("base_url")} required />
          </Field>
          <Field label="Model"><input className={inputCls} value={f.model} onChange={set("model")} required /></Field>
          <Field label="API key" hint={provider?.has_credential ? "a key is stored (encrypted); leave blank to keep it" : "optional; stored encrypted, never shown again"}>
            <input type="password" className={inputCls} value={apiKey} onChange={(e) => setApiKey(e.target.value)}
              autoComplete="new-password" disabled={clearKey} />
            {provider?.has_credential && (
              <label className="mt-1 flex items-center gap-1 text-xs">
                <input type="checkbox" checked={clearKey} onChange={(e) => setClearKey(e.target.checked)} /> remove stored key
              </label>
            )}
          </Field>
          <Field label="Timeout (s)"><input type="number" min={1} max={600} className={inputCls} value={f.timeout_seconds} onChange={set("timeout_seconds")} /></Field>
          <Field label="Max tokens"><input type="number" min={1} max={65536} className={inputCls} value={f.max_tokens} onChange={set("max_tokens")} /></Field>
          <Field label="Structured output">
            <select className={inputCls} value={f.structured_output} onChange={set("structured_output")}>
              <option value="none">none (prompted JSON)</option>
              <option value="json_object">json_object</option>
              <option value="json_schema">json_schema</option>
            </select>
          </Field>
          <Field label="Temperature"><input type="number" step="0.05" min={0} max={2} className={inputCls} value={f.temperature} onChange={set("temperature")} /></Field>
          <Field label="Top-p"><input type="number" step="0.05" min={0} max={1} className={inputCls} value={f.top_p} onChange={set("top_p")} /></Field>
          <div className="space-y-1 pt-5">
            <label className="flex items-center gap-1"><input type="checkbox" checked={f.tls_verify} onChange={(e) => setF((s) => ({ ...s, tls_verify: e.target.checked }))} /> verify TLS</label>
            <label className="flex items-center gap-1"><input type="checkbox" checked={f.enabled} onChange={(e) => setF((s) => ({ ...s, enabled: e.target.checked }))} /> enabled</label>
            <label className="flex items-center gap-1"><input type="checkbox" checked={f.is_default} onChange={(e) => setF((s) => ({ ...s, is_default: e.target.checked }))} /> default provider</label>
          </div>
        </div>
        {!f.tls_verify && <Notice tone="warn">TLS verification is off. Prefer adding the internal CA certificate below.</Notice>}
        <Field label="Internal CA certificate (PEM)" hint={provider?.has_ca_cert ? "a CA bundle is stored; paste a new one to replace it" : "optional"}>
          <textarea className={`${inputCls} h-20 font-mono text-xs`} value={caPem} onChange={(e) => setCaPem(e.target.value)} />
        </Field>

        <fieldset className="rounded-md border border-slate-200 p-3">
          <legend className="px-1 font-medium">Thinking mode</legend>
          <div className="grid gap-3 md:grid-cols-3">
            <Field label="Mode for this provider" hint="inherit uses the platform default; auto sends no override">
              <select className={inputCls} value={f.thinking_mode} onChange={set("thinking_mode")}>
                {(["inherit", ...MODES] as ProviderThinkingMode[]).map((m) => <option key={m}>{m}</option>)}
              </select>
            </Field>
            <Field label="If a mode has no mapping">
              <select className={inputCls} value={f.fallback} onChange={set("fallback")}>
                <option value="fail">fail the request</option>
                <option value="omit_with_warning">send without override, with a warning</option>
              </select>
            </Field>
            <Field label="Apply preset">
              <select className={inputCls} value="" onChange={(e) => {
                const p = PRESETS[e.target.value];
                if (p) { setEnabledP(toDraft(p.cfg.enabled)); setDisabledP(toDraft(p.cfg.disabled)); }
              }}>
                <option value="">—</option>
                {Object.entries(PRESETS).map(([k, p]) => <option key={k} value={k}>{p.label}</option>)}
              </select>
            </Field>
          </div>
          <p className="my-2 text-xs text-slate-500">
            The parameter that switches reasoning differs per model and server version; verify it against your model's
            documentation and use “Test thinking mode”. Presets are common conventions, not guarantees.
          </p>
          {([["enabled", enabledP, setEnabledP], ["disabled", disabledP, setDisabledP]] as const).map(([mode, d, setD]) => (
            <div key={mode} className="mb-2 grid items-end gap-2 md:grid-cols-[8rem_12rem_1fr_1fr]">
              <label className="flex items-center gap-1 pb-2">
                <input type="checkbox" checked={d.on} onChange={(e) => setD({ ...d, on: e.target.checked })} /> {mode}
              </label>
              <Field label="Location">
                <select className={inputCls} value={d.location} disabled={!d.on}
                  onChange={(e) => setD({ ...d, location: e.target.value as ThinkingParam["location"] })}>
                  <option value="body">request body</option>
                  {style === "openai" && <option value="chat_template_kwargs">chat_template_kwargs</option>}
                  {style === "ollama_native" && <option value="options">options</option>}
                </select>
              </Field>
              <Field label="Parameter"><input className={inputCls} value={d.param} disabled={!d.on} onChange={(e) => setD({ ...d, param: e.target.value })} /></Field>
              <Field label="Value" hint="true/false, a number, or text"><input className={inputCls} value={d.value} disabled={!d.on} onChange={(e) => setD({ ...d, value: e.target.value })} /></Field>
            </div>
          ))}
          <Field label="Notes"><input className={inputCls} value={f.notes} onChange={set("notes")} maxLength={1000} /></Field>
          {explicitUnsupported.length > 0 && (
            <div className="mt-2"><Notice tone="warn">
              Mode “{explicitUnsupported[0]}” is selected but has no parameter mapping —
              {f.fallback === "fail" ? " AI requests will fail." : " requests will be sent without an override and flagged with a warning."}
            </Notice></div>
          )}
        </fieldset>

        <ErrorBanner error={action.error} />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
          <Button type="submit" disabled={action.busy}>{provider ? "Save" : "Add provider"}</Button>
        </div>
      </form>
    </Modal>
  );
}

// ------------------------------------------------------------------ tests
function TestPanel({ provider, onClose }: { provider: LLMProvider; onClose: () => void }) {
  const [conn, setConn] = useState<ConnectionTestResult | null>(provider.last_test);
  const [thinking, setThinking] = useState<Partial<Record<ThinkingMode, ThinkingTestResult>>>(provider.last_thinking_tests ?? {});
  const action = useAction();

  const testConn = async () => {
    const r = await action.run(() => api.post<ConnectionTestResult>(`/admin/llm/providers/${provider.id}/test`));
    if (r) setConn(r);
  };
  const testMode = async (mode: ThinkingMode) => {
    const r = await action.run(() => api.post<ThinkingTestResult>(`/admin/llm/providers/${provider.id}/test-thinking-mode`, { mode }));
    if (r) setThinking((t) => ({ ...t, [mode]: r }));
  };

  return (
    <Modal title={`Test ${provider.name}`} onClose={onClose} wide>
      <div className="space-y-4 text-sm">
        <ErrorBanner error={action.error} />
        <section>
          <div className="mb-2 flex items-center justify-between">
            <h4 className="font-medium">Connection</h4>
            <Button variant="secondary" disabled={action.busy} onClick={() => void testConn()}>Test connection</Button>
          </div>
          {conn ? (
            <div data-testid="connection-result">
              <p className="mb-1"><Badge tone={conn.status === "ok" ? "ok" : "failed"}>{conn.status}</Badge> {conn.message}
                {conn.code && <code className="ml-1 text-xs">({conn.code})</code>}</p>
              {conn.model_listed === false && <Notice tone="warn">Model “{provider.model}” is not in the endpoint's model list.</Notice>}
              <ul className="ml-5 list-disc text-xs text-slate-600">
                {conn.steps.map((s, i) => (
                  <li key={i}>{s.step}: {s.ok ? "ok" : `failed${s.code ? ` (${s.code})` : ""}`}{s.message ? ` — ${s.message}` : ""}
                    {s.latency_ms != null ? ` · ${s.latency_ms} ms` : ""}</li>
                ))}
              </ul>
            </div>
          ) : <p className="text-slate-500">Not tested yet.</p>}
        </section>
        <section>
          <h4 className="mb-2 font-medium">Thinking mode</h4>
          <Table head={["Mode", "Mapping", "Result", ""]}>
            {MODES.map((m) => {
              const t = thinking[m];
              const st = thinkingState({ ...provider, last_thinking_tests: thinking }, m);
              return (
                <tr key={m}>
                  <td className="px-2 py-1.5">{m}</td>
                  <td className="px-2 py-1.5 text-xs">
                    {m === "auto" ? "no override sent" : provider.thinking_config?.[m]
                      ? <code>{`${provider.thinking_config[m]!.location}.${provider.thinking_config[m]!.param} = ${JSON.stringify(provider.thinking_config[m]!.value)}`}</code>
                      : <Badge tone={STATE_TONE[st]}>{STATE_LABEL[st]}</Badge>}
                  </td>
                  <td className="px-2 py-1.5 text-xs" data-testid={`thinking-${m}`}>
                    {t ? <>
                      <Badge tone={t.request_accepted ? "ok" : "failed"}>{t.request_accepted ? "request accepted" : "not accepted"}</Badge>
                      {" "}{t.request_accepted ? t.warning ?? "" : `${t.code ?? ""} ${t.message ?? ""}`}
                    </> : "not tested"}
                  </td>
                  <td className="px-2 py-1.5"><Button variant="ghost" disabled={action.busy} onClick={() => void testMode(m)}>Test</Button></td>
                </tr>
              );
            })}
          </Table>
          <p className="mt-2 text-xs text-slate-500">
            “Request accepted” means the endpoint accepted the configured parameter. It does not prove the model actually
            enabled or suppressed its internal reasoning.
          </p>
        </section>
      </div>
    </Modal>
  );
}

function InteractionsCard() {
  const rows = useLoad(() => api.get<AIInteraction[]>("/admin/llm/interactions?limit=50"), []);
  return (
    <Card title="Recent AI interactions" actions={<Button variant="ghost" onClick={() => void rows.reload()}>Refresh</Button>}>
      <ErrorBanner error={rows.error} />
      {rows.loading ? <Spinner /> : (
        <Table head={["When", "Task", "Model", "Thinking", "Status", "Latency", "Config"]} empty="No AI requests yet">
          {(rows.data ?? []).map((i) => (
            <tr key={i.id}>
              <td className="px-2 py-1.5 text-xs">{i.created_at ? new Date(i.created_at).toLocaleString() : "—"}</td>
              <td className="px-2 py-1.5 text-xs">{i.task}</td>
              <td className="px-2 py-1.5 font-mono text-xs">{i.model}</td>
              <td className="px-2 py-1.5 text-xs">{i.thinking_mode}{i.thinking_request ? ` (${i.thinking_request.replace(/_/g, " ")})` : ""}</td>
              <td className="px-2 py-1.5 text-xs"><Badge tone={i.status === "ok" ? "ok" : "failed"}>{i.status}</Badge>
                {i.error_code && <span className="ml-1">{i.error_code}</span>}</td>
              <td className="px-2 py-1.5 text-xs">{i.latency_ms != null ? `${i.latency_ms} ms` : "—"}</td>
              <td className="px-2 py-1.5 font-mono text-xs" title={i.adapter_config_id}>{i.adapter_config_id.slice(0, 10)}</td>
            </tr>
          ))}
        </Table>
      )}
    </Card>
  );
}
