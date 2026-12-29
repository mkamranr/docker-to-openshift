import { fireEvent, render, screen, within } from "@testing-library/react";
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

const DASHBOARD = {
  stats: { servers: 2, servers_healthy: 1, discovered_containers: 48, migrations: 4, ready: 3, blockers: 2, attention: 0 },
  pipeline: [
    { key: "discovered", label: "Discovered", count: 48 }, { key: "analyzed", label: "Analyzed", count: 1 },
    { key: "manifests", label: "Manifests generated", count: 0 }, { key: "validated", label: "Validated", count: 3 },
    { key: "deploying", label: "Deploying", count: 0 }, { key: "completed", label: "Completed", count: 0 },
  ],
  activity: [{ id: "a1", at: "2026-12-29T10:24:00Z", user: "admin", action: "source_server.discover", kind: "source_server",
    text: "discovered containers on docker-prod-01" }],
  servers: [
    { id: "s1", name: "docker-prod-01", host: "192.168.1.10", health: "healthy", last_test_message: null,
      last_discovery_at: "2026-12-29T10:24:00Z", containers: 40 },
    { id: "s2", name: "docker-dev", host: "192.168.1.12", health: "error", last_test_message: "SSH failed",
      last_discovery_at: null, containers: 8 },
  ],
  recent_migrations: [{ id: "m1", name: "webapp", state: "VALIDATED", project_id: "p1", namespace: "webapp" }],
  can_see_servers: true,
};

function signIn(role: string, dashboard: unknown) {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    const path = url.replace(/^\/api\/v1/, "").split("?")[0];
    if (path === "/auth/login") return json({ access_token: "t", token_type: "bearer", expires_at: "2027-01-01T00:00:00Z" });
    if (path === "/auth/me") return json({ id: "u1", username: "admin", display_name: null, role, is_active: true });
    if (path === "/dashboard") return json(dashboard);
    return json({ error: { code: "not_found", message: path } }, 404);
  }));
  render(<MemoryRouter initialEntries={["/"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
  fireEvent.change(screen.getByLabelText("Username"), { target: { value: "admin" } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
}

describe("Dashboard", () => {
  it("is the home page and summarizes servers, pipeline, activity and health", async () => {
    signIn("platform_admin", DASHBOARD);
    expect(await screen.findByRole("heading", { name: "Dashboard" })).toBeInTheDocument();
    expect(await screen.findByText("Migration-ready workloads")).toBeInTheDocument();
    expect(screen.getByText("open critical/high findings")).toBeInTheDocument();
    expect(screen.getByRole("progressbar", { name: "Migrations ready" })).toHaveAttribute("aria-valuenow", "75");
    expect(screen.getByText("discovered containers on docker-prod-01")).toBeInTheDocument();
    expect(screen.getByText("Healthy")).toBeInTheDocument();
    expect(screen.getByText("Error")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /webapp/ })).toHaveAttribute("href", "/projects/p1");
    expect(within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: "Dashboard" }))
      .toHaveAttribute("aria-current", "page");
  });

  it("hides server cards for roles that cannot see servers", async () => {
    signIn("viewer", { ...DASHBOARD, servers: [], can_see_servers: false,
      stats: { ...DASHBOARD.stats, servers: 0, discovered_containers: 0 } });
    expect(await screen.findByText("Migration-ready workloads")).toBeInTheDocument();
    expect(screen.queryByText("Discovered containers")).toBeNull();
    expect(screen.queryByText("Server health")).toBeNull();
  });
});
