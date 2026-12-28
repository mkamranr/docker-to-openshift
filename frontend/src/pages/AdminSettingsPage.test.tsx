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

function start(role: string) {
  const patches: unknown[] = [];
  let registry = "internal";
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
    const path = url.replace(/^\/api\/v1/, "").split("?")[0];
    if (path === "/auth/login") return json({ access_token: "t" });
    if (path === "/auth/me") return json({ id: "u1", username: "admin", display_name: null, role, is_active: true });
    if (path === "/admin/settings" && init.method === "PATCH") {
      const body = JSON.parse(String(init.body));
      patches.push(body);
      registry = body.image_registry;
    }
    if (path === "/settings" || path === "/admin/settings") {
      return json({ image_registry: registry, label: "x", pattern: "x", updated_at: null, updated_by: "admin" });
    }
    if (path === "/source-servers") return json([]);
    return json({ items: [], total: 0, limit: 200, offset: 0 });
  }));
  render(<MemoryRouter initialEntries={["/admin/settings"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
  fireEvent.change(screen.getByLabelText("Username"), { target: { value: "admin" } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  return patches;
}

describe("Settings (image registry)", () => {
  it("lets an administrator set a mirror registry prefix", async () => {
    const patches = start("platform_admin");
    const select = await screen.findByLabelText(/^Registry/);
    expect((select as HTMLSelectElement).value).toBe("internal");
    fireEvent.change(select, { target: { value: "custom" } });
    const prefix = screen.getByLabelText(/^Registry prefix/);
    fireEvent.change(prefix, { target: { value: "Not A Registry" } });
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    fireEvent.change(prefix, { target: { value: "mirror.local:5000/{namespace}" } });
    expect(screen.getByText("mirror.local:5000/<namespace>/postgres:16")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(patches).toEqual([{ image_registry: "mirror.local:5000/{namespace}" }]));
    expect(await screen.findByText(/New migrations use this registry/)).toBeInTheDocument();
  });

  it("is not in the navigation for other roles", async () => {
    start("migration_engineer");
    expect(await screen.findByText(/Only a platform administrator can change settings/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Settings" })).toBeNull();
  });
});

describe("Settings (Active Directory)", () => {
  const DIR = {
    enabled: false, hosts: [], port: null, effective_port: 636, security: "ldaps", allow_plain: false, ca_cert_pem: null,
    domain: "", netbios: null, base_dn: null, search_base: null, default_role: "viewer", timeout_seconds: 10, problems: [],
    updated_at: null, updated_by: null,
  };

  function startDirectory() {
    const sent: { method: string; path: string; body: any }[] = [];
    let saved: any = { ...DIR };
    vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
      const path = url.replace(/^\/api\/v1/, "").split("?")[0];
      const method = init.method ?? "GET";
      const body = typeof init.body === "string" ? JSON.parse(init.body) : undefined;
      if (method !== "GET") sent.push({ method, path, body });
      if (path === "/auth/login") return json({ access_token: "t" });
      if (path === "/auth/me") return json({ id: "u1", username: "admin", display_name: null, role: "platform_admin", is_active: true });
      if (path === "/admin/directory/test") {
        return json(body.password === "right"
          ? { ok: true, message: "signed in as alice", user: { username: "alice", display_name: "Alice Smith", email: "alice@corp.example.com" } }
          : { ok: false, code: "tls_error", message: "the domain controller certificate is not trusted" });
      }
      if (path === "/admin/directory" && method === "PUT") {
        saved = { ...DIR, ...body, updated_by: "admin", updated_at: "2026-12-28T10:00:00Z" };
        return json(saved);
      }
      if (path === "/admin/directory") return json(saved);
      if (path === "/settings") return json({ image_registry: "internal", label: "x", pattern: "x", updated_at: null, updated_by: null });
      return json({ items: [], total: 0, limit: 200, offset: 0 });
    }));
    render(<MemoryRouter initialEntries={["/admin/settings?tab=directory"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "admin" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    return sent;
  }

  it("configures, tests and enables AD sign-in without a service account", async () => {
    const sent = startDirectory();
    const hosts = await screen.findByLabelText(/^Host names/);
    expect(screen.getByRole("button", { name: /Test connection/ })).toBeDisabled();  // nothing entered yet
    fireEvent.change(hosts, { target: { value: "dc01.corp.example.com\ndc02.corp.example.com" } });
    fireEvent.change(screen.getByLabelText(/^Domain name/), { target: { value: "Corp.Example.com" } });
    fireEvent.change(screen.getByLabelText(/^CA certificate/), { target: { value: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----" } });
    fireEvent.change(screen.getByLabelText(/^Role on first sign-in/), { target: { value: "migration_engineer" } });

    // Test with the unsaved settings: a failure explains what to fix, a success shows who signed in.
    fireEvent.click(screen.getByRole("button", { name: /Test connection/ }));
    const dialog = screen.getByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("AD user name"), { target: { value: "alice" } });
    fireEvent.change(within(dialog).getByLabelText("AD password"), { target: { value: "wrong" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Run test" }));
    expect(await within(dialog).findByText(/Paste the AD root CA certificate/)).toBeInTheDocument();
    expect((within(dialog).getByLabelText("AD password") as HTMLInputElement).value).toBe("");  // not kept
    fireEvent.change(within(dialog).getByLabelText("AD password"), { target: { value: "right" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Run test" }));
    expect(await within(dialog).findByText(/Connection works — signed in as alice/)).toBeInTheDocument();
    const test = sent.find((s) => s.path === "/admin/directory/test")!;
    expect(test.body.settings).toMatchObject({ hosts: ["dc01.corp.example.com", "dc02.corp.example.com"],
      domain: "corp.example.com", security: "ldaps", default_role: "migration_engineer" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Close" }));

    fireEvent.click(screen.getByLabelText(/Allow sign-in with Active Directory accounts/));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(sent.some((s) => s.method === "PUT")).toBe(true));
    const put = sent.find((s) => s.method === "PUT")!;
    expect(put.body).toMatchObject({ enabled: true, hosts: ["dc01.corp.example.com", "dc02.corp.example.com"],
      domain: "corp.example.com", port: null, allow_plain: false, default_role: "migration_engineer" });
    // No bind account / service password anywhere in what is saved.
    expect(Object.keys(put.body).some((k) => /bind|service|password/i.test(k))).toBe(false);
    expect(await screen.findByText(/Users can now sign in with their Active Directory account/)).toBeInTheDocument();
  });

  it("requires explicit confirmation for plain LDAP", async () => {
    startDirectory();
    fireEvent.change(await screen.findByLabelText(/^Host names/), { target: { value: "dc01.corp.example.com" } });
    fireEvent.change(screen.getByLabelText(/^Domain name/), { target: { value: "corp.example.com" } });
    fireEvent.click(screen.getByLabelText(/Allow sign-in with Active Directory accounts/));
    fireEvent.click(screen.getByRole("radio", { name: /Plain LDAP/ }));
    expect(screen.getByText(/Confirm that plain LDAP may send passwords unencrypted/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    fireEvent.click(screen.getByLabelText(/sent across the network/));
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
  });
});
