import { FormEvent, ReactNode, useEffect, useState } from "react";
import { ROLE_INFO, ROLES } from "../../app/roles";
import { Button, Card, cx, ErrorBanner, Field, Icon, inputCls, Modal, Notice, Spinner, useAction, useLoad } from "../../components/ui";
import { api } from "../../services/api";
import type { DirectorySecurity, DirectorySettings, DirectoryTestResult, Role } from "../../services/types";

/** Editable form state (strings for text inputs; converted to the API body on save/test). */
interface Form {
  enabled: boolean;
  hosts: string;
  security: DirectorySecurity;
  port: string;
  allow_plain: boolean;
  ca_cert_pem: string;
  domain: string;
  netbios: string;
  base_dn: string;
  default_role: Role;
  timeout_seconds: string;
}

const EMPTY: Form = {
  enabled: false, hosts: "", security: "ldaps", port: "", allow_plain: false, ca_cert_pem: "", domain: "", netbios: "",
  base_dn: "", default_role: "viewer", timeout_seconds: "10",
};

const MODES: { id: DirectorySecurity; title: string; port: number; text: string }[] = [
  { id: "ldaps", title: "LDAPS", port: 636, text: "Encrypted from the first byte. Recommended." },
  { id: "starttls", title: "LDAP + StartTLS", port: 389, text: "Starts plain, then upgrades to TLS before the password is sent." },
  { id: "plain", title: "Plain LDAP", port: 389, text: "Passwords cross the network unencrypted. Avoid." },
];

const HOST_RE = /^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$/;
const DOMAIN_RE = /^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;

function toForm(s: DirectorySettings): Form {
  return {
    enabled: s.enabled, hosts: s.hosts.join("\n"), security: s.security, port: s.port ? String(s.port) : "",
    allow_plain: s.allow_plain, ca_cert_pem: s.ca_cert_pem ?? "", domain: s.domain ?? "", netbios: s.netbios ?? "",
    base_dn: s.base_dn ?? "", default_role: s.default_role, timeout_seconds: String(s.timeout_seconds ?? 10),
  };
}

function toBody(f: Form) {
  return {
    enabled: f.enabled,
    hosts: f.hosts.split(/[\s,;]+/).map((h) => h.trim()).filter(Boolean),
    security: f.security,
    port: f.port.trim() ? Number(f.port) : null,
    allow_plain: f.security === "plain" && f.allow_plain,
    ca_cert_pem: f.ca_cert_pem.trim() || null,
    domain: f.domain.trim().toLowerCase(),
    netbios: f.netbios.trim() || null,
    base_dn: f.base_dn.trim() || null,
    default_role: f.default_role,
    timeout_seconds: Number(f.timeout_seconds) || 10,
  };
}

/** Same rules as the backend (validate_config), so problems show while typing. */
export function problems(f: Form): string[] {
  const b = toBody(f);
  const out: string[] = [];
  if (b.hosts.length === 0) out.push("Enter at least one domain controller.");
  b.hosts.filter((h) => !HOST_RE.test(h)).forEach((h) => out.push(`“${h}” is not a host name.`));
  if (!DOMAIN_RE.test(b.domain)) out.push("Domain must look like corp.example.com.");
  if (b.security === "plain" && !b.allow_plain) out.push("Confirm that plain LDAP may send passwords unencrypted.");
  if (b.port !== null && !(Number.isInteger(b.port) && b.port >= 1 && b.port <= 65535)) out.push("Port must be 1–65535.");
  if (b.ca_cert_pem && !b.ca_cert_pem.includes("-----BEGIN CERTIFICATE-----")) out.push("The CA certificate must be PEM (-----BEGIN CERTIFICATE-----).");
  if (b.netbios && !/^[A-Za-z0-9-]{1,15}$/.test(b.netbios)) out.push("NetBIOS name: up to 15 letters, digits or “-”.");
  if (!(b.timeout_seconds >= 2 && b.timeout_seconds <= 60)) out.push("Timeout must be 2–60 seconds.");
  return out;
}

function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <div className="grid gap-4 border-t border-slate-100 py-5 first:border-t-0 first:pt-0 md:grid-cols-[13rem_minmax(0,1fr)]">
      <div className="flex items-start gap-2.5">
        <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-indigo-50 text-xs font-semibold text-indigo-700">{n}</span>
        <h3 className="pt-0.5 text-sm font-semibold text-slate-800">{title}</h3>
      </div>
      <div className="grid max-w-2xl gap-4">{children}</div>
    </div>
  );
}

export function DirectorySettingsPanel() {
  const current = useLoad(() => api.get<DirectorySettings>("/admin/directory"), []);
  const [form, setForm] = useState<Form>(EMPTY);
  const [dirty, setDirty] = useState(false);
  const [saved, setSaved] = useState(false);
  const [testing, setTesting] = useState(false);
  const save = useAction();

  useEffect(() => {
    if (current.data) { setForm(toForm(current.data)); setDirty(false); }
  }, [current.data]);

  const set = <K extends keyof Form>(k: K, v: Form[K]) => { setForm((f) => ({ ...f, [k]: v })); setDirty(true); setSaved(false); };
  const issues = problems(form);
  const mode = MODES.find((m) => m.id === form.security) ?? MODES[0];
  const domainUser = form.domain.trim() ? `jsmith@${form.domain.trim().toLowerCase()}` : "jsmith@corp.example.com";

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = await save.run(() => api.put<DirectorySettings>("/admin/directory", toBody(form)));
    if (r) { current.setData(r); setSaved(true); }
  };

  if (current.loading && !current.data) return <Spinner />;

  return (
    <>
    <form onSubmit={submit}>
      <ErrorBanner error={current.error} />
      <Card title="Active Directory sign-in"
        subtitle="Users sign in with their own Windows account. No service account or AD administrator is needed: the platform checks the password by signing in to AD as that user, and never stores it."
        actions={
          <span className={cx("inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium",
            current.data?.enabled ? "bg-emerald-50 text-emerald-700" : "bg-slate-100 text-slate-600")}>
            <span className={cx("h-1.5 w-1.5 rounded-full", current.data?.enabled ? "bg-emerald-500" : "bg-slate-400")} />
            {current.data?.enabled ? "Enabled" : "Off"}
          </span>
        }>
        <Step n={1} title="Domain controllers">
          <Field label="Host names" hint="One per line, tried in order. Use the DNS name on the controller's certificate, not an IP address.">
            <textarea className={cx(inputCls, "font-mono")} rows={3} value={form.hosts} spellCheck={false}
              placeholder={"dc01.corp.example.com\ndc02.corp.example.com"} onChange={(e) => set("hosts", e.target.value)} />
          </Field>
          <fieldset>
            <legend className="mb-1 text-sm font-medium text-slate-700">Connection</legend>
            <div className="grid gap-2 sm:grid-cols-3">
              {MODES.map((m) => (
                <label key={m.id} className={cx("cursor-pointer rounded-lg border p-3 text-sm transition-colors",
                  form.security === m.id ? "border-indigo-500 bg-indigo-50/60 ring-1 ring-indigo-500" : "border-slate-200 hover:border-slate-300")}>
                  <span className="flex items-center gap-2">
                    <input type="radio" name="security" value={m.id} checked={form.security === m.id}
                      onChange={() => set("security", m.id)} className="accent-indigo-600" />
                    <span className="font-medium text-slate-900">{m.title}</span>
                    <span className="ml-auto text-xs text-slate-500">{m.port}</span>
                  </span>
                  <span className={cx("mt-1 block text-xs", m.id === "plain" ? "text-amber-700" : "text-slate-500")}>{m.text}</span>
                </label>
              ))}
            </div>
          </fieldset>
          {form.security === "plain" && (
            <Notice tone="warn">
              <label className="flex items-start gap-2">
                <input type="checkbox" checked={form.allow_plain} onChange={(e) => set("allow_plain", e.target.checked)}
                  className="mt-0.5 accent-amber-600" />
                <span>I understand that with plain LDAP every user's password is sent across the network <strong>unencrypted</strong>.</span>
              </label>
            </Notice>
          )}
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Port" hint={`Empty = ${mode.port}`}>
              <input className={inputCls} inputMode="numeric" value={form.port} placeholder={String(mode.port)}
                onChange={(e) => set("port", e.target.value.replace(/\D/g, ""))} />
            </Field>
            <Field label="Timeout (seconds)">
              <input className={inputCls} inputMode="numeric" value={form.timeout_seconds}
                onChange={(e) => set("timeout_seconds", e.target.value.replace(/\D/g, ""))} />
            </Field>
          </div>
          {form.security !== "plain" && (
            <Field label="CA certificate (PEM)"
              hint="The root CA that issued the domain controllers' certificates. Leave empty if the server already trusts it. Certificates are always verified.">
              <textarea className={cx(inputCls, "font-mono text-xs")} rows={4} value={form.ca_cert_pem} spellCheck={false}
                placeholder={"-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----"}
                onChange={(e) => set("ca_cert_pem", e.target.value)} />
            </Field>
          )}
        </Step>

        <Step n={2} title="Domain">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Domain name" hint={<>Users can sign in as <code>jsmith</code> or <code>{domainUser}</code></>}>
              <input className={inputCls} value={form.domain} placeholder="corp.example.com" spellCheck={false}
                onChange={(e) => set("domain", e.target.value)} />
            </Field>
            <Field label="NetBIOS name (optional)" hint={<>Also allows <code>{(form.netbios.trim() || "CORP").toUpperCase()}\jsmith</code></>}>
              <input className={inputCls} value={form.netbios} placeholder="CORP" spellCheck={false}
                onChange={(e) => set("netbios", e.target.value)} />
            </Field>
          </div>
          <Field label="Search base (optional)" hint="Where user accounts are looked up. Empty = the whole domain.">
            <input className={cx(inputCls, "font-mono")} value={form.base_dn} spellCheck={false}
              placeholder={current.data?.search_base ?? "DC=corp,DC=example,DC=com"}
              onChange={(e) => set("base_dn", e.target.value)} />
          </Field>
        </Step>

        <Step n={3} title="New users">
          <Field label="Role on first sign-in" hint={`${ROLE_INFO[form.default_role].description} Change individual users later in Users.`}>
            <select className={inputCls} value={form.default_role} onChange={(e) => set("default_role", e.target.value as Role)}>
              {ROLES.map((r) => <option key={r} value={r}>{ROLE_INFO[r].label}</option>)}
            </select>
          </Field>
        </Step>

        <Step n={4} title="Test and enable">
          <div className="flex flex-wrap items-center gap-3">
            <Button type="button" variant="secondary" disabled={issues.length > 0} onClick={() => setTesting(true)}>
              <Icon name="check" /> Test connection
            </Button>
            <span className="text-xs text-slate-500">Signs in with your AD account using the settings above. Nothing is saved.</span>
          </div>
          {issues.length > 0 && (
            <ul className="list-disc space-y-0.5 pl-5 text-sm text-amber-800" aria-label="problems">
              {issues.map((p) => <li key={p}>{p}</li>)}
            </ul>
          )}
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" checked={form.enabled} onChange={(e) => set("enabled", e.target.checked)} className="mt-0.5 accent-indigo-600" />
            <span>
              <span className="font-medium text-slate-800">Allow sign-in with Active Directory accounts</span>
              <span className="block text-xs text-slate-500">Local accounts (such as the first administrator) keep working, also when AD is unreachable.</span>
            </span>
          </label>
        </Step>

        <ErrorBanner error={save.error} />
        {saved && (
          <Notice tone="success">
            Saved. {current.data?.enabled ? "Users can now sign in with their Active Directory account." : "Active Directory sign-in is off."}
          </Notice>
        )}
        <div className="flex flex-wrap items-center gap-3 border-t border-slate-100 pt-4">
          <Button type="submit" disabled={save.busy || !dirty || (form.enabled && issues.length > 0)}>
            {save.busy ? "Saving…" : "Save"}
          </Button>
          {dirty && <span className="text-xs text-amber-700">Unsaved changes</span>}
          {current.data?.updated_by && !dirty && (
            <span className="text-xs text-slate-500">last changed by {current.data.updated_by}
              {current.data.updated_at && ` on ${new Date(current.data.updated_at).toLocaleString()}`}</span>
          )}
        </div>
      </Card>
    </form>
    {testing && <TestDialog form={form} onClose={() => setTesting(false)} />}
    </>
  );
}

const HINTS: Record<string, string> = {
  unavailable: "Check the host names, DNS, the port and the firewall between this server and the domain controllers.",
  tls_error: "Paste the AD root CA certificate, and use the controller's DNS name exactly as on its certificate.",
  invalid_credentials: "Wrong user name or password, or the account is locked, expired or outside the search base.",
  invalid_username: "Type the user name as jsmith, jsmith@domain or NETBIOS\\jsmith.",
  refused: "The domain controller refused the request; see the message above.",
};

function TestDialog({ form, onClose }: { form: Form; onClose: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [result, setResult] = useState<DirectoryTestResult | null>(null);
  const action = useAction();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setResult(null);
    const r = await action.run(() => api.post<DirectoryTestResult>("/admin/directory/test",
      { settings: toBody(form), username: username.trim(), password }));
    setPassword("");
    if (r) setResult(r);
  };

  return (
    <Modal title="Test Active Directory connection" onClose={onClose}
      description="Use your own AD account. The password is sent once to the domain controller and is not stored or logged.">
      <form onSubmit={submit} className="space-y-4">
        <ErrorBanner error={action.error} />
        {result && (result.ok ? (
          <Notice tone="success">
            <div className="font-medium">Connection works — {result.message}.</div>
            {result.user && (
              <div className="mt-1 text-xs">
                {result.user.display_name && <>Name: {result.user.display_name}<br /></>}
                {result.user.email && <>E-mail: {result.user.email}</>}
              </div>
            )}
          </Notice>
        ) : (
          <Notice tone="warn">
            <div className="font-medium">{result.message}</div>
            {result.code && HINTS[result.code] && <div className="mt-1 text-xs">{HINTS[result.code]}</div>}
          </Notice>
        ))}
        <Field label="AD user name">
          <input className={inputCls} value={username} onChange={(e) => setUsername(e.target.value)} autoFocus required
            autoComplete="username" spellCheck={false} />
        </Field>
        <Field label="AD password">
          <input className={inputCls} type="password" value={password} onChange={(e) => setPassword(e.target.value)} required
            autoComplete="current-password" />
        </Field>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={onClose}>Close</Button>
          <Button type="submit" disabled={action.busy || !username.trim() || !password}>
            {action.busy ? "Testing…" : "Run test"}
          </Button>
        </div>
      </form>
    </Modal>
  );
}
