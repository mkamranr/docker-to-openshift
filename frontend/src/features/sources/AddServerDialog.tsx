/**
 * Add a Docker server with one command. The platform generates the SSH key and a single-use token; the admin
 * runs one command on the server, which prepares it and reports back. No keys to create or copy by hand.
 */
import { FormEvent, useEffect, useState } from "react";
import { Button, cx, ErrorBanner, Field, Icon, inputCls, Modal, Notice, Spinner, useAction } from "../../components/ui";
import { api } from "../../services/api";
import type { SourceServer } from "../../services/types";
import { Code } from "./RegisterServer";

export interface Enrollment {
  id: string; name: string; status: "pending" | "completed" | "expired"; message: string | null;
  host_override: string | null; allowed_roots: string[]; restrict_from_ip: string | null; username: string;
  server_id: string | null; expires_at: string;
  commands?: { script_url: string; curl: string; wget: string };
}

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;
const POLL_MS = 2000;

export function AddServerDialog({ onClose, onSaved, onAdvanced }: {
  onClose: () => void; onSaved: () => void; onAdvanced: () => void;
}) {
  const platformHost = window.location.hostname;
  const platformIsIp = IPV4.test(platformHost);
  const [f, setF] = useState({ name: "", roots: "", host: "", restrict: platformIsIp });
  const [enrollment, setEnrollment] = useState<Enrollment | null>(null);
  const action = useAction();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = await action.run(() => api.post<Enrollment>("/source-servers/enrollments", {
      name: f.name.trim(), platform_url: window.location.origin,
      allowed_roots: f.roots.split("\n").map((x) => x.trim()).filter(Boolean),
      host: f.host.trim() || null, restrict_from_ip: f.restrict && platformIsIp ? platformHost : null,
    }));
    if (r) setEnrollment(r);
  };

  return (
    <Modal title="Add a Docker server" onClose={onClose} wide={!!enrollment}
      description="Connect a server whose containers you want to migrate, including the server this platform runs on.">
      {!enrollment ? (
        <form onSubmit={submit} className="space-y-4">
          <ErrorBanner error={action.error} />
          <Field label="Name" hint="A label for this server, e.g. docker-prod-02">
            <input className={inputCls} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required autoFocus />
          </Field>
          <Field label="Compose directories" hint="Where the docker-compose files live on that server, one per line, e.g. /srv/apps. Optional.">
            <textarea className={inputCls + " h-16 font-mono text-xs"} value={f.roots} placeholder="/srv/apps"
              onChange={(e) => setF({ ...f, roots: e.target.value })} />
          </Field>
          <Field label="Server address (optional)"
            hint="Leave empty to use the address the server connects from. Set it if the platform reaches the server by another name or IP.">
            <input className={inputCls} value={f.host} placeholder="10.20.30.42 or docker-prod-02.example.com"
              onChange={(e) => setF({ ...f, host: e.target.value })} />
          </Field>
          {platformIsIp && (
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-1" checked={f.restrict} onChange={(e) => setF({ ...f, restrict: e.target.checked })} />
              <span>
                Only accept the platform's key from <code>{platformHost}</code>
                <span className="block text-xs text-slate-500">Recommended. Untick if the platform reaches servers from a different address (for example through NAT).</span>
              </span>
            </label>
          )}
          <div className="flex items-center justify-between gap-2 border-t border-slate-100 pt-4">
            <button type="button" className="text-xs text-slate-500 underline hover:text-slate-800" onClick={onAdvanced}>
              Advanced: use my own SSH key
            </button>
            <div className="flex gap-2">
              <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
              <Button type="submit" disabled={action.busy || !f.name.trim()}>Get the command</Button>
            </div>
          </div>
        </form>
      ) : (
        <RunCommand enrollment={enrollment} onClose={onClose} onSaved={onSaved} />
      )}
    </Modal>
  );
}

function RunCommand({ enrollment, onClose, onSaved }: { enrollment: Enrollment; onClose: () => void; onSaved: () => void }) {
  const [tool, setTool] = useState<"curl" | "wget">("curl");
  const [state, setState] = useState<Enrollment>(enrollment);
  const [paste, setPaste] = useState(false);
  const [code, setCode] = useState("");
  const [host, setHost] = useState(enrollment.host_override ?? "");
  const action = useAction();
  const commands = enrollment.commands!;
  const done = state.status === "completed";

  useEffect(() => {
    if (state.status !== "pending") return;
    const t = setInterval(() => {
      api.get<Enrollment>(`/source-servers/enrollments/${enrollment.id}`).then((s) => {
        setState((prev) => ({ ...prev, ...s }));
        if (s.status === "completed") onSaved();
      }).catch(() => undefined);
    }, POLL_MS);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state.status, enrollment.id]);

  const submitCode = async () => {
    const r = await action.run(() => api.post<{ status: string; message: string; server: SourceServer }>(
      `/source-servers/enrollments/${enrollment.id}/code`, { code: code.trim(), host: host.trim() || null }));
    if (r) { setState((s) => ({ ...s, status: "completed", message: r.message })); onSaved(); }
  };

  if (done) {
    return (
      <div className="space-y-4 py-2 text-center">
        <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-emerald-100 text-emerald-700">
          <Icon name="check" className="h-6 w-6" />
        </span>
        <div>
          <div className="text-base font-semibold text-slate-900">{state.name} is connected</div>
          <div className="mt-1 text-sm text-slate-600">{state.message}</div>
        </div>
        <Button onClick={onClose}>Done</Button>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div>
        <div className="mb-1 text-sm font-medium text-slate-800">Run this once on <strong>{state.name}</strong>, as a user who can use sudo:</div>
        <div className="flex gap-1 text-xs font-medium" role="tablist" aria-label="Download tool">
          {(["curl", "wget"] as const).map((t) => (
            <button key={t} type="button" role="tab" aria-selected={tool === t} onClick={() => setTool(t)}
              className={cx("rounded px-2 py-1", tool === t ? "bg-slate-900 text-white" : "text-slate-600 hover:bg-slate-100")}>{t}</button>
          ))}
        </div>
        <Code>{commands[tool]}</Code>
        <p className="text-xs text-slate-500">
          It creates the read-only account <code>{state.username}</code>, gives it docker access, installs this platform's key and
          reports the server's SSH host keys back, so the connection is verified. Safe to run again. The command works once and
          expires at {new Date(state.expires_at).toLocaleTimeString()}.{" "}
          <a className="underline" href={commands.script_url} download>Download the script</a> to review it first.
        </p>
      </div>

      {window.location.protocol === "http:" && (
        <Notice tone="warn">
          This platform is served over plain HTTP, so the script could be altered on its way to the server. Prefer HTTPS
          (put a certificate in <code>certs/</code> and re-run <code>install.sh</code>), or download and check the script first.
        </Notice>
      )}

      {state.status === "expired" ? (
        <Notice tone="warn">This command expired. Close this dialog and add the server again.</Notice>
      ) : (
        <div className="flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2.5 text-sm text-slate-700">
          <Spinner /> Waiting for {state.name} to connect…
        </div>
      )}
      {state.message && state.status === "pending" && (
        <Notice tone="warn"><strong>Last attempt:</strong> {state.message}</Notice>
      )}

      <div className="border-t border-slate-100 pt-3">
        <button type="button" className="text-xs text-slate-600 underline hover:text-slate-900" onClick={() => setPaste(!paste)}>
          Server cannot reach the platform?
        </button>
        {paste && (
          <div className="mt-2 space-y-2">
            <p className="text-xs text-slate-500">
              Download the script, copy it to the server and run <code>sudo bash enroll-{state.name}.sh</code>. When it cannot
              reach the platform it prints an enrollment code. Paste it here.
            </p>
            <ErrorBanner error={action.error} />
            <Field label="Enrollment code">
              <textarea className={inputCls + " h-20 font-mono text-[11px]"} value={code} onChange={(e) => setCode(e.target.value)}
                spellCheck={false} />
            </Field>
            <Field label="Server address" hint="The IP or DNS name the platform uses to reach this server over SSH.">
              <input className={inputCls} value={host} onChange={(e) => setHost(e.target.value)} />
            </Field>
            <Button onClick={() => void submitCode()} disabled={action.busy || code.trim().length < 10}>Finish connecting</Button>
          </div>
        )}
      </div>
    </div>
  );
}
