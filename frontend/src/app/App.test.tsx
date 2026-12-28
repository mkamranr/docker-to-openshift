import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { setToken } from "../services/api";
import { App } from "./App";
import { AuthProvider } from "./auth";

type Route = [method: string, path: string, status: number, body: unknown];

function mockApi(routes: Route[]) {
  const calls: { method: string; path: string; body?: unknown }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
    const method = init.method ?? "GET";
    const path = url.replace(/^\/api\/v1/, "");
    calls.push({ method, path, body: typeof init.body === "string" ? JSON.parse(init.body) : init.body });
    const r = routes.find(([m, p]) => m === method && p === path);
    if (!r) return new Response(JSON.stringify({ error: { code: "not_found", message: `no mock for ${method} ${path}` } }), { status: 404 });
    return new Response(r[3] === undefined ? null : JSON.stringify(r[3]), { status: r[2] });
  }));
  return calls;
}

const ADMIN = { id: "u1", username: "admin", display_name: "Admin", role: "platform_admin", is_active: true };

function renderApp(path = "/projects") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AuthProvider><App /></AuthProvider>
    </MemoryRouter>,
  );
}

function signIn(user: string, pw: string) {
  fireEvent.change(screen.getByLabelText("Username"), { target: { value: user } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: pw } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
}

afterEach(() => {
  vi.unstubAllGlobals();
  setToken(null);
});

describe("App", () => {
  it("shows the login form, signs in, and lists projects", async () => {
    const calls = mockApi([
      ["POST", "/auth/login", 200, { access_token: "t", token_type: "bearer", expires_at: "2027-01-01T00:00:00Z" }],
      ["GET", "/auth/me", 200, ADMIN],
      ["GET", "/projects?limit=200", 200, {
        items: [{ id: "p1", name: "demo-migration", description: "Demo", created_at: "2026-12-01T00:00:00Z",
          updated_at: "2026-12-01T00:00:00Z", archived_at: null }],
        total: 1, limit: 200, offset: 0,
      }],
    ]);
    renderApp();
    signIn("admin", "pw");
    expect(await screen.findByText("demo-migration")).toBeInTheDocument();
    expect(screen.getByText("Source servers")).toBeInTheDocument();
    expect(screen.getByText("Users")).toBeInTheDocument();
    expect(calls.find((c) => c.path === "/auth/login")).toEqual({ method: "POST", path: "/auth/login", body: { username: "admin", password: "pw" } });
    // Only the session token, only in this tab's sessionStorage (survives a reload, not a closed tab).
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(1);
    expect(sessionStorage.getItem("cmp.session")).toBe("t");
  });

  it("stays signed in after a reload (Ctrl+F5)", async () => {
    setToken("t");  // what the previous page load left in sessionStorage
    const calls = mockApi([
      ["GET", "/auth/me", 200, ADMIN],
      ["GET", "/projects?limit=200", 200, { items: [], total: 0, limit: 200, offset: 0 }],
    ]);
    renderApp();
    expect(screen.getByRole("status")).toHaveTextContent("Restoring your session");
    expect(await screen.findByText("Users")).toBeInTheDocument();
    expect(screen.queryByLabelText("Password")).toBeNull();
    expect(calls[0]).toMatchObject({ method: "GET", path: "/auth/me" });
  });

  it("shows the login page when the saved session has expired, and forgets it", async () => {
    setToken("expired");
    mockApi([["GET", "/auth/me", 401, { error: { code: "unauthorized", message: "session expired" } }]]);
    renderApp();
    expect(await screen.findByLabelText("Password")).toBeInTheDocument();
    expect(sessionStorage.getItem("cmp.session")).toBeNull();
  });

  it("deletes a project after confirmation", async () => {
    const calls = mockApi([
      ["POST", "/auth/login", 200, { access_token: "t" }],
      ["GET", "/auth/me", 200, ADMIN],
      ["GET", "/projects?limit=200", 200, {
        items: [{ id: "p1", name: "logistics-inventory", description: null, created_at: "2026-12-01T00:00:00Z",
          updated_at: "2026-12-01T00:00:00Z", archived_at: null }],
        total: 1, limit: 200, offset: 0,
      }],
      ["DELETE", "/projects/p1", 204, undefined],
    ]);
    renderApp();
    signIn("admin", "pw");
    fireEvent.click(await screen.findByRole("button", { name: "delete logistics-inventory" }));
    expect(screen.getByText(/Delete project “logistics-inventory”\?/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Delete project" }));
    await waitFor(() => expect(calls.some((c) => c.method === "DELETE" && c.path === "/projects/p1")).toBe(true));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Delete project" })).toBeNull());
  });

  it("shows a login error", async () => {
    mockApi([["POST", "/auth/login", 401, { error: { code: "invalid_credentials", message: "invalid username or password" } }]]);
    renderApp();
    signIn("x", "y");
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid username or password");
  });

  it("hides admin navigation for a viewer", async () => {
    mockApi([
      ["POST", "/auth/login", 200, { access_token: "t" }],
      ["GET", "/auth/me", 200, { ...ADMIN, role: "viewer" }],
      ["GET", "/projects?limit=200", 200, { items: [], total: 0, limit: 200, offset: 0 }],
    ]);
    renderApp();
    signIn("v", "p");
    await waitFor(() => expect(screen.getByText("No projects yet")).toBeInTheDocument());
    expect(screen.queryByText("Source servers")).toBeNull();
    expect(screen.queryByText("Users")).toBeNull();
    expect(screen.queryByRole("button", { name: "New project" })).toBeNull();
  });
});
