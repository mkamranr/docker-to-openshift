import { FormEvent, useEffect, useState } from "react";
import { useAuth } from "../app/auth";
import { Button, ErrorBanner, Field, Icon, inputCls, Logo, useAction } from "../components/ui";
import { api } from "../services/api";

interface AuthOptions { directory_enabled: boolean; domain: string | null }

const POINTS = [
  { icon: "shield", title: "Secrets stay protected", text: "Encrypted at rest, masked in every view, placeholders in manifests." },
  { icon: "cube", title: "Images are never rebuilt", text: "Existing images are copied to the target registry as they are." },
  { icon: "check", title: "Evidence-gated lifecycle", text: "Every step is backed by analysis, validation and approval." },
];

export function LoginPage() {
  const { login } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [options, setOptions] = useState<AuthOptions | null>(null);
  const { busy, error, run } = useAction();

  useEffect(() => {
    let live = true;
    api.get<AuthOptions>("/auth/options")
      .then((o) => { if (live) setOptions(o); })
      .catch(() => { /* older server or offline: plain sign-in form */ });
    return () => { live = false; };
  }, []);

  const directory = !!options?.directory_enabled;
  const domain = options?.domain ?? "";

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(() => login(username.trim(), password));
  };

  return (
    <div className="flex min-h-screen bg-white">
      <div className="relative hidden w-[44%] flex-col justify-between overflow-hidden bg-slate-900 p-10 lg:flex">
        <div className="pointer-events-none absolute -right-24 -top-24 h-96 w-96 rounded-full bg-indigo-500/20 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-32 -left-16 h-96 w-96 rounded-full bg-sky-500/10 blur-3xl" />
        <div className="relative flex items-center gap-3">
          <Logo className="h-10 w-10" />
          <span className="text-lg font-semibold text-white">Container Migration Platform</span>
        </div>
        <div className="relative">
          <h2 className="max-w-md text-3xl font-semibold leading-tight tracking-tight text-white">
            Move Docker Compose workloads to OpenShift — reviewably.
          </h2>
          <ul className="mt-8 space-y-5">
            {POINTS.map((p) => (
              <li key={p.title} className="flex gap-3">
                <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-white/10 text-indigo-200">
                  <Icon name={p.icon} />
                </span>
                <div>
                  <div className="text-sm font-medium text-white">{p.title}</div>
                  <div className="text-sm text-slate-400">{p.text}</div>
                </div>
              </li>
            ))}
          </ul>
        </div>
        <p className="relative text-xs text-slate-500">Runs fully offline. No telemetry.</p>
      </div>

      <div className="flex flex-1 items-center justify-center bg-slate-50 px-6 py-12">
        <form onSubmit={submit} className="w-full max-w-sm">
          <div className="mb-8 flex items-center gap-3 lg:hidden">
            <Logo className="h-9 w-9" />
            <span className="font-semibold">Container Migration Platform</span>
          </div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Sign in</h1>
          <p className="mt-1 text-sm text-slate-500">
            {directory
              ? <>Use your {domain ? <strong className="font-medium text-slate-700">{domain}</strong> : "company"} Windows account.</>
              : "Use your platform account."}
          </p>
          <div className="mt-6 space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-card">
            <ErrorBanner error={error} />
            <Field label="Username" hint={directory ? <>e.g. <code>jsmith</code>{domain && <> or <code>jsmith@{domain}</code></>}</> : undefined}>
              <input className={inputCls} value={username} onChange={(e) => setUsername(e.target.value)}
                autoComplete="username" autoFocus required spellCheck={false} autoCapitalize="none" />
            </Field>
            <Field label="Password">
              <input className={inputCls} type="password" value={password} onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password" required />
            </Field>
            <Button type="submit" disabled={busy} className="w-full py-2">{busy ? "Signing in…" : "Sign in"}</Button>
          </div>
          {directory && (
            <p className="mt-4 flex items-start gap-1.5 text-xs text-slate-500">
              <Icon name="shield" className="mt-px h-3.5 w-3.5" />
              Your password is checked by Active Directory and is never stored by this application.
            </p>
          )}
        </form>
      </div>
    </div>
  );
}
