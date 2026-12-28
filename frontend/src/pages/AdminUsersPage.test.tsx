import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../app/App";
import { AuthProvider } from "../app/auth";
import { setToken } from "../services/api";

afterEach(() => {
  vi.unstubAllGlobals();
  setToken(null);
});

const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status });

const ADMIN = { id: "u1", username: "admin", display_name: "Admin", role: "platform_admin", is_active: true,
  auth_source: "local", last_login_at: "2026-12-28T08:00:00Z" };
const ALICE = { id: "u2", username: "alice", display_name: "Alice Smith", role: "viewer", is_active: true,
  auth_source: "ad", last_login_at: "2026-12-27T08:00:00Z" };
const BOB = { id: "u3", username: "bob", display_name: null, role: "migration_engineer", is_active: true,
  auth_source: "local", last_login_at: null };

function start(me: Record<string, unknown> = ADMIN, path = "/admin/users") {
  const sent: { method: string; path: string; body: unknown }[] = [];
  let users = [ADMIN, ALICE, BOB].map((u) => ({ ...u }));
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
    const p = url.replace(/^\/api\/v1/, "").split("?")[0];
    const method = init.method ?? "GET";
    const body = typeof init.body === "string" ? JSON.parse(init.body) : undefined;
    if (method !== "GET") sent.push({ method, path: p, body });
    if (p === "/auth/options") return json({ directory_enabled: true, domain: "corp.example.com" });
    if (p === "/auth/login") return json({ access_token: "t" });
    if (p === "/auth/me") return json(me);
    if (p === "/auth/password") {
      return body.current_password === "old-password!" ? new Response(null, { status: 204 })
        : json({ error: { code: "wrong_password", message: "the current password is not correct" } }, 400);
    }
    if (p === "/admin/users" && method === "GET") return json(users);
    const m = /^\/admin\/users\/(\w+)$/.exec(p);
    if (m && method === "PATCH") {
      users = users.map((u) => (u.id === m[1] ? { ...u, ...(body.password ? {} : body) } : u));
      return json(users.find((u) => u.id === m[1]));
    }
    return json({ items: [], total: 0, limit: 200, offset: 0 });
  }));
  render(<MemoryRouter initialEntries={[path]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
  return sent;
}

async function signIn() {
  fireEvent.change(await screen.findByLabelText(/^Username/), { target: { value: "admin" } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
}

describe("User management", () => {
  it("shows the sign-in source and changes a role", async () => {
    const sent = start();
    await signIn();
    const row = (await screen.findByText("Alice Smith")).closest("tr")!;
    expect(within(row).getByText("Active Directory")).toBeInTheDocument();
    // AD users have no password here: no reset button.
    expect(within(row).queryByRole("button", { name: /reset password/ })).toBeNull();
    expect(screen.getByRole("button", { name: "reset password of bob" })).toBeInTheDocument();

    fireEvent.change(within(row).getByLabelText("role of alice"), { target: { value: "reviewer" } });
    await waitFor(() => expect(sent).toContainEqual({ method: "PATCH", path: "/admin/users/u2", body: { role: "reviewer" } }));
    expect(await screen.findByText(/Alice Smith is now Reviewer/)).toBeInTheDocument();
    // Roles are explained next to the table.
    expect(screen.getByText(/Reviews environment findings and approves generated manifests/)).toBeInTheDocument();
  });

  it("does not let an admin change their own role or deactivate themselves", async () => {
    start();
    await signIn();
    const row = (await screen.findByText("you")).closest("tr")!;
    expect(within(row).getByLabelText("role of admin")).toBeDisabled();
    expect(within(row).queryByRole("button", { name: /deactivate/ })).toBeNull();
  });

  it("deactivates a user after confirmation", async () => {
    const sent = start();
    await signIn();
    fireEvent.click(await screen.findByRole("button", { name: "deactivate alice" }));
    expect(screen.getByText(/even with a valid Active Directory password/)).toBeInTheDocument();
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Deactivate" }));
    await waitFor(() => expect(sent).toContainEqual({ method: "PATCH", path: "/admin/users/u2", body: { is_active: false } }));
    expect(await screen.findByRole("button", { name: "activate alice" })).toBeInTheDocument();
  });

  it("resets a local user's password", async () => {
    const sent = start();
    await signIn();
    fireEvent.click(await screen.findByRole("button", { name: "reset password of bob" }));
    fireEvent.change(screen.getByLabelText(/^New password/), { target: { value: "a-new-long-password" } });
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Reset password" }));
    await waitFor(() => expect(sent).toContainEqual(
      { method: "PATCH", path: "/admin/users/u3", body: { password: "a-new-long-password" } }));
    expect(await screen.findByText(/Password of bob was reset/)).toBeInTheDocument();
  });
});

describe("Account menu", () => {
  it("lets a local user change their password", async () => {
    const sent = start(ADMIN, "/projects");
    await signIn();
    fireEvent.click((await screen.findAllByRole("button", { name: "Account menu" }))[0]);
    fireEvent.click(screen.getByRole("menuitem", { name: /Change password/ }));
    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "wrong" } });
    fireEvent.change(screen.getByLabelText(/^New password/), { target: { value: "brand-new-password" } });
    fireEvent.change(screen.getByLabelText(/^Confirm new password/), { target: { value: "brand-new-passwor" } });
    expect(screen.getByRole("button", { name: "Change password" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/^Confirm new password/), { target: { value: "brand-new-password" } });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByText("the current password is not correct")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Current password"), { target: { value: "old-password!" } });
    fireEvent.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByText("Your password was changed.")).toBeInTheDocument();
    expect(sent.filter((s) => s.path === "/auth/password")).toHaveLength(2);
  });

  it("offers no password change to an Active Directory user", async () => {
    start({ ...ALICE }, "/projects");
    await signIn();
    fireEvent.click((await screen.findAllByRole("button", { name: "Account menu" }))[0]);
    expect(screen.getByText(/Your password is managed in Active Directory/)).toBeInTheDocument();
    expect(screen.queryByRole("menuitem", { name: /Change password/ })).toBeNull();
    expect(screen.getByRole("menuitem", { name: /Sign out/ })).toBeInTheDocument();
  });

  it("tells users on the sign-in page which domain account to use", async () => {
    start();
    expect(await screen.findByText("corp.example.com")).toBeInTheDocument();
    expect(screen.getByText(/never stored by this application/)).toBeInTheDocument();
  });
});
