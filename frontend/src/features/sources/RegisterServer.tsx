/**
 * Register a Docker source server, with an inline setup guide: account, SSH key (OpenSSH/PEM), authorized_keys,
 * Docker access and host-key fingerprint. Key material lives in component state only (never browser storage)
 * and is cleared after submission.
 */
import { ChangeEvent, FormEvent, ReactNode, useRef, useState } from "react";
import { Badge, Button, copyText, cx, ErrorBanner, Field, Icon, inputCls, Modal, useAction } from "../../components/ui";
import { api } from "../../services/api";
import type { SourceServer } from "../../services/types";

export interface KeyCheck { label: string; ok: boolean; hint?: string }

/** Client-side format hint only; the server validates the key authoritatively. */
export function detectKey(text: string): KeyCheck | null {
  const t = text.trim();
  if (!t) return null;
  if (t.startsWith("PuTTY-User-Key-File")) {
    return { label: "PuTTY .ppk", ok: false, hint: "Convert it first: PuTTYgen → Conversions → Export OpenSSH key." };
  }
  if (/^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-)/.test(t) || t.includes("PUBLIC KEY")) {
    return { label: "Public key", ok: false, hint: "This is the public key (.pub). Paste the private key file instead." };
  }
  if (t.includes("BEGIN DSA PRIVATE KEY")) return { label: "DSA", ok: false, hint: "DSA is not supported; use ed25519, ECDSA or RSA." };
  const encrypted = /ENCRYPTED/.test(t.slice(0, 400));
  const kinds: [RegExp, string][] = [
    [/BEGIN OPENSSH PRIVATE KEY/, "OpenSSH private key"], [/BEGIN RSA PRIVATE KEY/, "RSA private key (PEM)"],
    [/BEGIN EC PRIVATE KEY/, "ECDSA private key (PEM)"], [/BEGIN (ENCRYPTED )?PRIVATE KEY/, "PKCS#8 private key (PEM)"],
  ];
  const kind = kinds.find(([re]) => re.test(t));
  if (!kind) return { label: "Unrecognised", ok: false, hint: "A private key starts with -----BEGIN … PRIVATE KEY-----." };
  if (!/-----END [A-Z ]*PRIVATE KEY-----\s*$/.test(t)) {
    return { label: kind[1], ok: false, hint: "The END line is missing — copy the whole file." };
  }
  return { label: kind[1], ok: true, hint: encrypted ? "Encrypted — enter the passphrase below." : undefined };
}

export function Code({ children }: { children: string }) {
  const [status, setStatus] = useState<"idle" | "copied" | "manual">("idle");
  const pre = useRef<HTMLPreElement>(null);
  const copy = async () => {
    if (await copyText(children)) {
      setStatus("copied");
      setTimeout(() => setStatus("idle"), 1500);
      return;
    }
    // The browser refused clipboard access: select the command so Ctrl+C copies it.
    const sel = window.getSelection();
    if (pre.current && sel) {
      const range = document.createRange();
      range.selectNodeContents(pre.current);
      sel.removeAllRanges();
      sel.addRange(range);
    }
    setStatus("manual");
  };
  return (
    <div className="group relative my-2">
      <pre ref={pre} className="overflow-x-auto whitespace-pre rounded-md bg-slate-900 px-3 py-2.5 pr-10 font-mono text-[12px] leading-5 text-slate-100">
        {children}
      </pre>
      <button type="button" onClick={() => void copy()} aria-label="Copy command" title="Copy"
        className={cx("absolute right-1.5 top-1.5 rounded p-1 transition hover:bg-white/10 hover:text-white group-hover:opacity-100 focus:opacity-100",
          status === "copied" ? "text-emerald-400 opacity-100" : "text-slate-400 opacity-60")}>
        <Icon name={status === "copied" ? "check" : "copy"} className="h-3.5 w-3.5" />
      </button>
      <span role="status" className="sr-only">{status === "copied" ? "Copied" : ""}</span>
      {status === "manual" && (
        <p className="mt-1 text-xs text-amber-700">Selected. Press Ctrl+C (⌘C on a Mac) to copy.</p>
      )}
    </div>
  );
}

type Step = "account" | "key" | "authorize" | "docker" | "hostkey";
type Os = "unix" | "windows" | "putty";
const STEPS: { id: Step; label: string }[] = [
  { id: "account", label: "Account" }, { id: "key", label: "SSH key" }, { id: "authorize", label: "Authorize" },
  { id: "docker", label: "Docker access" }, { id: "hostkey", label: "Host key" },
];

function P({ children }: { children: ReactNode }) {
  return <p className="text-[13px] leading-5 text-slate-600">{children}</p>;
}

export function SetupGuide({ user, host }: { user: string; host: string }) {
  const [step, setStep] = useState<Step>("key");
  const [os, setOs] = useState<Os>("unix");
  const idx = STEPS.findIndex((s) => s.id === step);
  const keyPath = os === "windows" ? String.raw`$env:USERPROFILE\.ssh\cmp-discovery` : "~/.ssh/cmp-discovery";
  return (
    <div className="flex h-full flex-col">
      <div className="mb-3 flex items-center gap-2">
        <Icon name="info" className="text-indigo-500" />
        <h4 className="text-sm font-semibold text-slate-900">Setup guide</h4>
      </div>
      <ol className="mb-4 grid grid-cols-5 gap-1" aria-label="Setup steps">
        {STEPS.map((s, i) => (
          <li key={s.id}>
            <button type="button" onClick={() => setStep(s.id)} aria-current={s.id === step ? "step" : undefined}
              className={cx("flex w-full flex-col items-center gap-1 rounded-md px-1 py-1.5 text-[11px] font-medium transition",
                s.id === step ? "bg-white text-indigo-700 shadow-sm ring-1 ring-indigo-200" : "text-slate-500 hover:text-slate-800")}>
              <span className={cx("flex h-5 w-5 items-center justify-center rounded-full text-[11px]",
                s.id === step ? "bg-indigo-600 text-white" : i < idx ? "bg-emerald-100 text-emerald-700" : "bg-slate-200 text-slate-600")}>
                {i + 1}
              </span>
              {s.label}
            </button>
          </li>
        ))}
      </ol>

      <div className="flex-1 space-y-2 overflow-y-auto pr-1">
        {step === "account" && (
          <>
            <P>On the <strong>Docker server</strong>, create a dedicated account for discovery. The platform only runs
              fixed read-only commands as this user.</P>
            <Code>{`sudo useradd -m -s /bin/bash ${user}\nsudo install -d -m 700 -o ${user} -g ${user} /home/${user}/.ssh`}</Code>
            <P>Use this account name as <strong>Username</strong> in the form.</P>
          </>
        )}

        {step === "key" && (
          <>
            <P>Create a key pair on <strong>your own computer</strong> (not on the Docker server). You paste the
              <strong> private</strong> key here; the <strong>public</strong> key (<code>.pub</code>) goes to the Docker server.</P>
            <div className="flex gap-1 rounded-md bg-slate-200/60 p-0.5 text-xs font-medium" role="tablist" aria-label="Operating system">
              {([["unix", "Linux / macOS"], ["windows", "Windows"], ["putty", "PuTTY"]] as [Os, string][]).map(([id, label]) => (
                <button key={id} type="button" role="tab" aria-selected={os === id} onClick={() => setOs(id)}
                  className={cx("flex-1 rounded px-2 py-1", os === id ? "bg-white text-slate-900 shadow-sm" : "text-slate-600")}>
                  {label}
                </button>
              ))}
            </div>
            {os === "unix" && (
              <>
                <P><strong>Recommended — ed25519 (OpenSSH format):</strong></P>
                <Code>{`ssh-keygen -t ed25519 -C ${user} -f ${keyPath}`}</Code>
                <P><strong>If your policy requires PEM:</strong> RSA in PEM format.</P>
                <Code>{`ssh-keygen -t rsa -b 4096 -m PEM -C ${user} -f ${keyPath}`}</Code>
                <P>Show the private key, then copy <em>everything</em> including the BEGIN/END lines:</P>
                <Code>{`cat ${keyPath}`}</Code>
              </>
            )}
            {os === "windows" && (
              <>
                <P>Windows 10/11 include the OpenSSH client. In <strong>PowerShell</strong>:</P>
                <Code>{`ssh-keygen -t ed25519 -C ${user} -f ${keyPath}`}</Code>
                <P>PEM instead (if required):</P>
                <Code>{`ssh-keygen -t rsa -b 4096 -m PEM -C ${user} -f ${keyPath}`}</Code>
                <P>Copy the private key to the clipboard:</P>
                <Code>{`Get-Content ${keyPath} -Raw | Set-Clipboard`}</Code>
              </>
            )}
            {os === "putty" && (
              <>
                <P>PuTTY <code>.ppk</code> files must be converted:</P>
                <ol className="list-decimal space-y-1 pl-5 text-[13px] text-slate-600">
                  <li>Open <strong>PuTTYgen</strong> → <em>Load</em> your <code>.ppk</code> (or <em>Generate</em> an EdDSA/Ed25519 key).</li>
                  <li><em>Conversions</em> → <strong>Export OpenSSH key</strong> → save as <code>cmp-discovery</code>.</li>
                  <li>Copy the text in “Public key for pasting into OpenSSH authorized_keys” for step 3.</li>
                </ol>
                <P>Command-line equivalent:</P>
                <Code>{"puttygen key.ppk -O private-openssh -o cmp-discovery\nputtygen key.ppk -O public-openssh -o cmp-discovery.pub"}</Code>
              </>
            )}
            <div className="rounded-md border border-slate-200 bg-white p-2.5 text-[12px] leading-5 text-slate-600">
              <div className="mb-1 font-medium text-slate-800">Accepted formats</div>
              <ul className="space-y-0.5">
                <li><Badge tone="ok">ok</Badge> <code>BEGIN OPENSSH PRIVATE KEY</code> — ed25519, ECDSA, RSA</li>
                <li><Badge tone="ok">ok</Badge> <code>BEGIN RSA / EC PRIVATE KEY</code> — PEM</li>
                <li><Badge tone="ok">ok</Badge> <code>BEGIN PRIVATE KEY</code> — PKCS#8 PEM</li>
                <li><Badge tone="failed">no</Badge> PuTTY <code>.ppk</code>, DSA, public keys</li>
              </ul>
              <div className="mt-1.5">Passphrase-protected keys work — enter the passphrase in the form. To convert an existing
                RSA/ECDSA key to PEM in place (keep a copy first): <code>ssh-keygen -p -m PEM -f {keyPath}</code></div>
            </div>
          </>
        )}

        {step === "authorize" && (
          <>
            <P>The public key (<code>cmp-discovery.pub</code>) is on the machine where you ran <code>ssh-keygen</code>,
              not on the source host. Print it there and copy the single line it shows:</P>
            <Code>{"cat cmp-discovery.pub"}</Code>
            <P>Then, <strong>on the source host</strong>, append that line to the account's
              <code> authorized_keys</code> (paste it in place of the example line):</P>
            <Code>{`sudo tee -a /home/${user}/.ssh/authorized_keys <<'EOF'\nssh-ed25519 AAAA…paste-the-whole-line… ${user}\nEOF\nsudo chown ${user}: /home/${user}/.ssh/authorized_keys\nsudo chmod 600 /home/${user}/.ssh/authorized_keys`}</Code>
            <P>Alternatively copy the file first (<code>scp cmp-discovery.pub admin@source-host:/tmp/</code>) and run
              <code> sudo tee -a /home/{user}/.ssh/authorized_keys &lt; /tmp/cmp-discovery.pub</code>.</P>
            <P><strong>Recommended:</strong> restrict the key to the platform server by prefixing its line:</P>
            <Code>{`from="<platform-server-ip>",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty ssh-ed25519 AAAA… ${user}`}</Code>
            <P>Check from your own computer that the login works:</P>
            <Code>{`ssh -i ${keyPath} ${user}@${host} docker version`}</Code>
          </>
        )}

        {step === "docker" && (
          <>
            <P><strong>Option A — docker group</strong> (simplest). Docker socket access is root-equivalent on that host;
              protect the private key accordingly.</P>
            <Code>{`sudo usermod -aG docker ${user}\n# read access to the Compose project directories:\nsudo setfacl -R -m u:${user}:rX /srv/apps`}</Code>
            <P><strong>Option B — <code>sudo -n</code></strong>: tick “Use non-interactive sudo” and allow, without a password,
              <code> docker version</code>, <code>docker ps</code>, <code>docker inspect</code>, <code>docker image inspect</code>,
              <code> realpath -e</code>, <code>head -c</code> (and optionally <code>docker compose … config</code>).</P>
            <P>Set <strong>Allowed roots</strong> to the directories holding the Compose projects (e.g. <code>/srv/apps</code>).
              Files outside them are never read; <code>/</code> is refused.</P>
          </>
        )}

        {step === "hostkey" && (
          <>
            <P>Host keys are verified strictly. On the <strong>source host</strong> (console or an already trusted session),
              print its fingerprints:</P>
            <Code>{"for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf \"$f\"; done"}</Code>
            <P>Output looks like <code>256 SHA256:Xq3…f0 root@host (ED25519)</code>. Paste the <code>SHA256:…</code> value into
              <strong> Host key fingerprint</strong> — or leave it empty, register, click <strong>Scan host key</strong> and
              compare the presented value with this output before confirming.</P>
          </>
        )}
      </div>

      <div className="mt-3 flex justify-between border-t border-slate-200 pt-3">
        <Button type="button" variant="ghost" disabled={idx === 0} onClick={() => setStep(STEPS[idx - 1].id)}>Back</Button>
        <Button type="button" variant="secondary" disabled={idx === STEPS.length - 1} onClick={() => setStep(STEPS[idx + 1].id)}>
          Next step
        </Button>
      </div>
    </div>
  );
}

function Section({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <fieldset className="space-y-3">
      <legend className="mb-1 flex items-center gap-2 text-sm font-semibold text-slate-900">
        <span className="flex h-5 w-5 items-center justify-center rounded-full bg-indigo-50 text-[11px] font-semibold text-indigo-700">{n}</span>
        {title}
      </legend>
      {children}
    </fieldset>
  );
}

const MAX_KEY_BYTES = 16 * 1024;

export function RegisterServer({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState({ name: "", host: "", port: "22", username: "", private_key: "", private_key_passphrase: "",
    host_key_fingerprint: "", allowed_roots: "", use_sudo: false });
  const [fileError, setFileError] = useState<string | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const action = useAction();
  const check = detectKey(f.private_key);
  const fpValid = !f.host_key_fingerprint || /^SHA256:[A-Za-z0-9+/]{43}=?$/.test(f.host_key_fingerprint.trim());

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const r = await action.run(() => api.post<SourceServer>("/source-servers", {
      name: f.name, host: f.host.trim(), port: Number(f.port), username: f.username.trim(),
      private_key: f.private_key, private_key_passphrase: f.private_key_passphrase || null,
      host_key_fingerprint: f.host_key_fingerprint.trim() || null,
      allowed_roots: f.allowed_roots.split("\n").map((x) => x.trim()).filter(Boolean), use_sudo: f.use_sudo,
    }));
    // Clear key material from component state regardless of outcome.
    setF((s) => ({ ...s, private_key: "", private_key_passphrase: "" }));
    if (r) onSaved();
  };
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });

  const loadFile = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    setFileError(null);
    if (!file) return;
    if (file.size > MAX_KEY_BYTES) { setFileError("That file is too large to be a private key."); return; }
    const reader = new FileReader();
    reader.onload = () => setF((s) => ({ ...s, private_key: String(reader.result ?? "") }));
    reader.onerror = () => setFileError("The file could not be read.");
    reader.readAsText(file);
  };

  return (
    <Modal title="Add a Docker server with your own SSH key" wide onClose={onClose}
      description="Advanced: for when you manage the SSH account and key yourself. Usually “Add server” with one command is easier.">
      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_25rem]">
        <form onSubmit={submit} className="space-y-6">
          <ErrorBanner error={action.error} />
          <Section n={1} title="Connection">
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Name" hint="A label for this server, e.g. legacy-app-01">
                <input className={inputCls} value={f.name} onChange={set("name")} required autoFocus />
              </Field>
              <Field label="Host" hint="DNS name or IP reachable from the platform">
                <input className={inputCls} value={f.host} onChange={set("host")} required />
              </Field>
              <Field label="Port"><input className={inputCls} type="number" min={1} max={65535} value={f.port} onChange={set("port")} required /></Field>
              <Field label="Username" hint="The dedicated discovery account (guide step 1)">
                <input className={inputCls} value={f.username} onChange={set("username")} required placeholder="cmp-discovery" />
              </Field>
            </div>
          </Section>

          <Section n={2} title="Authentication">
            <Field label="Private key (OpenSSH/PEM)"
              hint="Paste the whole private key file, including the BEGIN/END lines (guide step 2). Stored encrypted on the server; never shown again.">
              <textarea className={inputCls + " h-32 font-mono text-[12px] leading-4"} value={f.private_key} onChange={set("private_key")}
                required autoComplete="off" spellCheck={false}
                placeholder={"-----BEGIN OPENSSH PRIVATE KEY-----\n…\n-----END OPENSSH PRIVATE KEY-----"} />
            </Field>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <input ref={fileInput} type="file" className="hidden" onChange={loadFile} aria-label="Private key file" />
              <Button type="button" variant="secondary" onClick={() => fileInput.current?.click()}>
                <Icon name="file" />Load key file…
              </Button>
              {check && <Badge tone={check.ok ? "ok" : "failed"}>{check.label}</Badge>}
              {check?.hint && <span className={check.ok ? "text-slate-600" : "text-red-700"}>{check.hint}</span>}
              {fileError && <span className="text-red-700">{fileError}</span>}
            </div>
            <Field label="Key passphrase" hint="Only if the key is passphrase-protected">
              <input className={inputCls + " sm:max-w-xs"} type="password" value={f.private_key_passphrase}
                onChange={set("private_key_passphrase")} autoComplete="off" />
            </Field>
          </Section>

          <Section n={3} title="Host verification and access">
            <Field label="Host key fingerprint"
              hint={fpValid ? "SHA256:… from the source host (guide step 5) — or leave empty and use “Scan host key” after registering"
                : "Expected the form SHA256: followed by 43 base64 characters"}>
              <input className={cx(inputCls, "font-mono text-xs", !fpValid && "ring-red-400")} value={f.host_key_fingerprint}
                onChange={set("host_key_fingerprint")} placeholder="SHA256:…" />
            </Field>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Allowed roots for file reads" hint="One absolute path per line, e.g. /srv/apps. '/' is not allowed.">
                <textarea className={inputCls + " h-20 font-mono text-xs"} value={f.allowed_roots} onChange={set("allowed_roots")} />
              </Field>
              <label className="flex items-start gap-2 self-start rounded-md border border-slate-200 p-3 text-sm">
                <input type="checkbox" className="mt-1" checked={f.use_sudo} onChange={(e) => setF({ ...f, use_sudo: e.target.checked })} />
                <span>
                  <span className="font-medium text-slate-800">Use non-interactive sudo (<code>sudo -n</code>)</span>
                  <span className="block text-xs text-slate-500">Only when the account is not in the docker group (guide step 4).</span>
                </span>
              </label>
            </div>
          </Section>

          <div className="flex justify-end gap-2 border-t border-slate-100 pt-4">
            <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
            <Button type="submit" disabled={action.busy || !fpValid || (check !== null && !check.ok)}>Register</Button>
          </div>
        </form>

        <aside className="rounded-lg border border-slate-200 bg-slate-50 p-4 lg:max-h-[42rem]">
          <SetupGuide user={f.username.trim() || "cmp-discovery"} host={f.host.trim() || "<source-host>"} />
        </aside>
      </div>
    </Modal>
  );
}
