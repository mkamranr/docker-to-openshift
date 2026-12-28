import { FormEvent, useState } from "react";
import { api } from "../services/api";
import { Button, ErrorBanner, Field, inputCls, Modal, Notice, useAction } from "./ui";

const MIN = 12;

/** Change your own password (local accounts only; directory accounts change it in Active Directory). */
export function ChangePasswordDialog({ onClose }: { onClose: () => void }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [done, setDone] = useState(false);
  const action = useAction();

  const tooShort = next.length > 0 && next.length < MIN;
  const mismatch = confirm.length > 0 && confirm !== next;
  const valid = current.length > 0 && next.length >= MIN && next === confirm;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!valid) return;
    const ok = await action.run(async () => {
      await api.post("/auth/password", { current_password: current, new_password: next });
      return true;
    });
    if (ok) {
      setCurrent(""); setNext(""); setConfirm("");
      setDone(true);
    }
  };

  return (
    <Modal title="Change password" onClose={onClose}
      description="Other signed-in sessions of your account are signed out; this one stays.">
      {done ? (
        <div>
          <Notice tone="success">Your password was changed.</Notice>
          <div className="flex justify-end"><Button onClick={onClose}>Close</Button></div>
        </div>
      ) : (
        <form onSubmit={submit} className="space-y-4">
          <ErrorBanner error={action.error} />
          <Field label="Current password">
            <input className={inputCls} type="password" autoComplete="current-password" value={current}
              onChange={(e) => setCurrent(e.target.value)} autoFocus required />
          </Field>
          <Field label="New password" hint={tooShort
            ? <span className="text-red-600">At least {MIN} characters</span> : `At least ${MIN} characters`}>
            <input className={inputCls} type="password" autoComplete="new-password" value={next}
              onChange={(e) => setNext(e.target.value)} required />
          </Field>
          <Field label="Confirm new password" hint={mismatch ? <span className="text-red-600">Does not match</span> : undefined}>
            <input className={inputCls} type="password" autoComplete="new-password" value={confirm}
              onChange={(e) => setConfirm(e.target.value)} required />
          </Field>
          <div className="flex justify-end gap-2 pt-1">
            <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
            <Button type="submit" disabled={!valid || action.busy}>{action.busy ? "Saving…" : "Change password"}</Button>
          </div>
        </form>
      )}
    </Modal>
  );
}
