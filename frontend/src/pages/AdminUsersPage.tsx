import { FormEvent, useMemo, useState } from "react";
import { useAuth } from "../app/auth";
import { ROLE_INFO, ROLES, roleLabel } from "../app/roles";
import {
  Badge, Button, Card, cx, EmptyState, ErrorBanner, Field, Icon, inputCls, Modal, Notice, PageHeader, Spinner, Table,
  useAction, useLoad,
} from "../components/ui";
import { api } from "../services/api";
import type { Role, User } from "../services/types";

const fmt = (iso?: string | null) =>
  (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "never");

export function AdminUsersPage() {
  const { user: me } = useAuth();
  const users = useLoad(() => api.get<User[]>("/admin/users"), []);
  const action = useAction();
  const [notice, setNotice] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [creating, setCreating] = useState(false);
  const [resetting, setResetting] = useState<User | null>(null);
  const [disabling, setDisabling] = useState<User | null>(null);

  const list = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (users.data ?? [])
      .filter((u) => !q || u.username.toLowerCase().includes(q) || (u.display_name ?? "").toLowerCase().includes(q))
      .sort((a, b) => Number(b.is_active) - Number(a.is_active) || a.username.localeCompare(b.username));
  }, [users.data, query]);

  const patch = async (u: User, body: Partial<Pick<User, "role" | "is_active">>, message: string) => {
    setNotice(null);
    const updated = await action.run(() => api.patch<User>(`/admin/users/${u.id}`, body));
    if (updated) {
      users.setData((cur) => (cur ?? []).map((x) => (x.id === updated.id ? updated : x)));
      setNotice(message);
    }
    return updated;
  };

  const all = users.data ?? [];
  const adCount = all.filter((u) => u.auth_source === "ad").length;
  const inactive = all.filter((u) => !u.is_active).length;

  return (
    <div>
      <PageHeader title="Users"
        description="Change roles, deactivate accounts and manage local accounts. Active Directory users appear here after their first sign-in."
        actions={<Button onClick={() => setCreating(true)}><Icon name="plus" /> Add local user</Button>} />

      <div className="grid gap-6 2xl:grid-cols-[minmax(0,1fr)_20rem]">
        <Card padded={false}
          title={<>All users <span className="ml-1 font-normal text-slate-500">{all.length}</span></>}
          subtitle={`${adCount} from Active Directory · ${inactive} deactivated`}
          actions={
            <input className={cx(inputCls, "w-56")} placeholder="Search name or user name" aria-label="Search users"
              value={query} onChange={(e) => setQuery(e.target.value)} />
          }>
          <div className="p-4">
            <ErrorBanner error={users.error} />
            <ErrorBanner error={action.error} />
            {notice && <Notice tone="success">{notice}</Notice>}
            {users.loading && !users.data ? <Spinner /> : all.length === 0 ? (
              <EmptyState icon="users" title="No users yet" />
            ) : (
              <Table head={["User", "Sign-in", "Role", "Status", "Last sign-in", ""]} empty="No user matches the search">
                {list.map((u) => {
                  const self = u.id === me?.id;
                  const directory = u.auth_source === "ad";
                  return (
                    <tr key={u.id}>
                      <td className="py-2.5">
                        <div className={cx("whitespace-nowrap font-medium", u.is_active ? "text-slate-900" : "text-slate-500")}>
                          {u.display_name || u.username}
                          {self && <span className="ml-1.5 rounded bg-indigo-50 px-1.5 py-0.5 text-[11px] font-medium text-indigo-700">you</span>}
                        </div>
                        {u.display_name && <div className="text-xs text-slate-500">{u.username}</div>}
                      </td>
                      <td>{directory ? <Badge tone="progress">Active Directory</Badge> : <Badge>Local</Badge>}</td>
                      <td>
                        <select className={cx(inputCls, "min-w-[11rem] py-1")} value={u.role} aria-label={`role of ${u.username}`}
                          title={self ? "You cannot change your own role" : ROLE_INFO[u.role]?.description}
                          disabled={self || action.busy}
                          onChange={(e) => {
                            const role = e.target.value as Role;
                            void patch(u, { role },
                              `${u.display_name || u.username} is now ${roleLabel(role)}. Their open sessions were signed out.`);
                          }}>
                          {ROLES.map((r) => <option key={r} value={r}>{ROLE_INFO[r].label}</option>)}
                        </select>
                      </td>
                      <td>{u.is_active ? <Badge tone="ok">Active</Badge> : <Badge tone="exited">Deactivated</Badge>}</td>
                      <td className="whitespace-nowrap text-xs text-slate-500">{fmt(u.last_login_at)}</td>
                      <td className="whitespace-nowrap text-right">
                        {!directory && (
                          <Button variant="ghost" className="px-2" onClick={() => setResetting(u)} title="Reset password"
                            aria-label={`reset password of ${u.username}`}><Icon name="key" /></Button>
                        )}
                        {!self && (u.is_active ? (
                          <Button variant="ghost" className="px-2 text-red-600 hover:text-red-700" onClick={() => setDisabling(u)}
                            aria-label={`deactivate ${u.username}`}>Deactivate</Button>
                        ) : (
                          <Button variant="ghost" className="px-2" disabled={action.busy}
                            onClick={() => void patch(u, { is_active: true }, `${u.username} can sign in again.`)}
                            aria-label={`activate ${u.username}`}>Activate</Button>
                        ))}
                      </td>
                    </tr>
                  );
                })}
              </Table>
            )}
          </div>
        </Card>

        <Card title="Roles" subtitle="What each role can do">
          <dl className="grid gap-x-8 gap-y-3 text-sm sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-1">
            {ROLES.map((r) => (
              <div key={r}>
                <dt className="font-medium text-slate-800">{ROLE_INFO[r].label}</dt>
                <dd className="text-slate-500">{ROLE_INFO[r].description}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-4 border-t border-slate-100 pt-3 text-xs text-slate-500">
            Active Directory users change their password in Active Directory, not here.
            The role for new directory users is set in Settings → Active Directory.
          </p>
        </Card>
      </div>

      {creating && (
        <CreateUserDialog onClose={() => setCreating(false)}
          onCreated={(u) => { setCreating(false); setNotice(`Local user ${u.username} created.`); void users.reload(); }} />
      )}
      {resetting && (
        <ResetPasswordDialog user={resetting} onClose={() => setResetting(null)}
          onDone={() => {
            setNotice(`Password of ${resetting.username} was reset. Their open sessions were signed out.`);
            setResetting(null);
          }} />
      )}
      {disabling && (
        <Modal title={`Deactivate ${disabling.display_name || disabling.username}?`} onClose={() => setDisabling(null)}>
          <p className="text-sm text-slate-600">
            They are signed out now and cannot sign in
            {disabling.auth_source === "ad" ? " (even with a valid Active Directory password)" : ""} until an administrator
            activates the account again. Their history is kept.
          </p>
          <div className="mt-5 flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setDisabling(null)}>Cancel</Button>
            <Button variant="danger" disabled={action.busy} onClick={async () => {
              const u = disabling;
              setDisabling(null);
              await patch(u, { is_active: false }, `${u.username} was deactivated.`);
            }}>Deactivate</Button>
          </div>
        </Modal>
      )}
    </div>
  );
}

function CreateUserDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (u: User) => void }) {
  const [form, setForm] = useState({ username: "", display_name: "", password: "", role: "viewer" as Role });
  const action = useAction();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const u = await action.run(() => api.post<User>("/admin/users", { ...form, display_name: form.display_name || null }));
    if (u) onCreated(u);
  };
  return (
    <Modal title="Add local user" onClose={onClose}
      description="For people without an Active Directory account, or a break-glass administrator. Directory users do not need to be added.">
      <form onSubmit={submit} className="space-y-4">
        <ErrorBanner error={action.error} />
        <Field label="User name" hint="letters, digits and . _ @ -">
          <input className={inputCls} value={form.username} required minLength={3} autoFocus
            onChange={(e) => setForm({ ...form, username: e.target.value })} />
        </Field>
        <Field label="Display name">
          <input className={inputCls} value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} />
        </Field>
        <Field label="Initial password" hint="At least 12 characters. Ask the user to change it after the first sign-in.">
          <input className={inputCls} type="password" autoComplete="new-password" value={form.password} required minLength={12}
            onChange={(e) => setForm({ ...form, password: e.target.value })} />
        </Field>
        <Field label="Role" hint={ROLE_INFO[form.role].description}>
          <select className={inputCls} value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as Role })}>
            {ROLES.map((r) => <option key={r} value={r}>{ROLE_INFO[r].label}</option>)}
          </select>
        </Field>
        <div className="flex justify-end gap-2 pt-1">
          <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
          <Button type="submit" disabled={action.busy}>Create user</Button>
        </div>
      </form>
    </Modal>
  );
}

function ResetPasswordDialog({ user, onClose, onDone }: { user: User; onClose: () => void; onDone: () => void }) {
  const [password, setPassword] = useState("");
  const action = useAction();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (await action.run(() => api.patch<User>(`/admin/users/${user.id}`, { password }))) onDone();
  };
  return (
    <Modal title={`Reset password of ${user.username}`} onClose={onClose}
      description="Give the new password to the user through a secure channel. Their open sessions are signed out.">
      <form onSubmit={submit} className="space-y-4">
        <ErrorBanner error={action.error} />
        <Field label="New password" hint="At least 12 characters">
          <input className={inputCls} type="password" autoComplete="new-password" value={password} required minLength={12} autoFocus
            onChange={(e) => setPassword(e.target.value)} />
        </Field>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
          <Button type="submit" disabled={action.busy || password.length < 12}>Reset password</Button>
        </div>
      </form>
    </Modal>
  );
}
