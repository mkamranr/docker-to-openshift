import { fireEvent, render, screen } from "@testing-library/react";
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

const SERVER = {
  id: "s1", name: "legacy-01", host: "50.50.234.145", port: 22, username: "cmp-discovery", enabled: true, use_sudo: false,
  host_key_fingerprint: "SHA256:abc", allowed_roots: ["/srv/apps"], last_test_status: "ok", last_test_message: null,
  last_discovery_at: null, created_at: "2026-12-24T09:00:00Z",
};

const JOB = {
  id: "j1", type: "source.discover", title: "Discover containers", project_id: null, source_server_id: "s1",
  params: {}, status: "queued", progress: 0, message: null, result: null, error_code: null, error_message: null,
  attempts: 0, cancel_requested: false, retry_of: null, created_by: "u1", created_at: null, started_at: null,
  finished_at: null, retryable: false,
};

const CONTAINER = {
  id: "c1", container_id: "abc", name: "web", state: "running", compose_project: "shop", compose_service: "web",
  compose_working_dir: "/srv/apps/shop", compose_config_files: [], image_reference: "nginx:1.27", image_id: "sha256:1",
  repo_digests: [], ports: [{ raw: "8080:80/tcp" }], mounts: [], networks: { shop_default: [] }, restart_policy: null,
  created: null, started_at: null, command: null, entrypoint: null, source_host: "50.50.234.145", observed_at: "2026-12-24T09:41:00Z",
};

describe("Source servers: discover", () => {
  it("shows the result and the containers when the discover job finishes", async () => {
    const errors: unknown[] = [];
    const onErr = (e: ErrorEvent) => errors.push(e.error);
    window.addEventListener("error", onErr);
    vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
      const path = url.replace(/^\/api\/v1/, "").split("?")[0];
      const method = init.method ?? "GET";
      if (path === "/auth/login") return json({ access_token: "t", token_type: "bearer", expires_at: "2027-01-01T00:00:00Z" });
      if (path === "/auth/me") return json({ id: "u1", username: "admin", display_name: null, role: "platform_admin", is_active: true });
      if (path === "/source-servers") return json([SERVER]);
      if (path === "/jobs" && method === "POST") return json(JOB, 202);
      if (path === "/jobs/j1/stream") {
        const done = { ...JOB, status: "succeeded", progress: 100, message: "done",
          result: { containers: 1, images: 1, missing_images: [], include_stopped: false } };
        // Same order as the backend (app/jobs/core.py): a terminal `status` event precedes `end`,
        // and only `end` carries the job's result.
        const ev = (id: number, kind: string, message: string, progress: number | null, data: unknown) =>
          `id: ${id}\nevent: ${kind}\ndata: ${JSON.stringify({ id, at: null, kind, level: "info", message, progress, data })}\n\n`;
        const chunks = ["retry: 3000\n\n",
          ev(1, "status", "running", null, { status: "running" }),
          ev(2, "progress", "connecting", 5, null),
          ev(3, "status", "succeeded", 100, { status: "succeeded" }),
          `event: end\ndata: ${JSON.stringify(done)}\n\n`];
        const enc = new TextEncoder();
        // Deliver events in separate network chunks, as a real server does.
        const stream = new ReadableStream<Uint8Array>({
          async start(c) {
            for (const chunk of chunks) {
              c.enqueue(enc.encode(chunk));
              await new Promise((r) => setTimeout(r, 50));
            }
            c.close();
          },
        });
        return new Response(stream, { status: 200, headers: { "Content-Type": "text/event-stream" } });
      }
      if (path === "/jobs/j1/events") {
        return json({ job: { ...JOB, status: "succeeded", progress: 100, message: "done",
          result: { containers: 1, images: 1, missing_images: [], include_stopped: false } }, events: [] });
      }
      if (path === "/source-servers/s1/containers") return json([CONTAINER]);
      if (path === "/projects") return json({ items: [], total: 0, limit: 200, offset: 0 });
      return json({ error: { code: "not_found", message: `no mock for ${method} ${path}` } }, 404);
    }));

    render(<MemoryRouter initialEntries={["/source-servers"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "admin" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    fireEvent.click(await screen.findByRole("button", { name: "Discover" }));

    expect(await screen.findByRole("heading", { name: "Discovered containers" }, { timeout: 8000 })).toBeInTheDocument();
    expect(screen.getByText("on legacy-01")).toBeInTheDocument();
    expect(await screen.findByText("nginx:1.27")).toBeInTheDocument();
    // The job must finish with its result (from the `end` event), not with the earlier status event.
    expect(await screen.findByText("Discovered 1 container(s), 1 image(s).", {}, { timeout: 8000 })).toBeInTheDocument();
    window.removeEventListener("error", onErr);
    expect(errors).toEqual([]);
  }, 15000);

  it("edits the allowed roots of an existing server", async () => {
    let server = { ...SERVER };
    const patches: unknown[] = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
      const path = url.replace(/^\/api\/v1/, "").split("?")[0];
      if (path === "/auth/login") return json({ access_token: "t", token_type: "bearer", expires_at: "2027-01-01T00:00:00Z" });
      if (path === "/auth/me") return json({ id: "u1", username: "admin", display_name: null, role: "platform_admin", is_active: true });
      if (path === "/source-servers") return json([server]);
      if (path === "/source-servers/s1" && init.method === "PATCH") {
        const body = JSON.parse(String(init.body));
        patches.push(body);
        server = { ...server, ...body };
        return json(server);
      }
      return json({ error: { code: "not_found", message: path } }, 404);
    }));
    render(<MemoryRouter initialEntries={["/source-servers"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "admin" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    fireEvent.click(await screen.findByText("More"));
    fireEvent.click(await screen.findByRole("button", { name: "Edit roots" }));
    const box = screen.getByLabelText(/^Allowed roots/) as HTMLTextAreaElement;
    expect(box.value).toBe("/srv/apps");
    fireEvent.change(box, { target: { value: "/srv/apps\n /opt/webapp \n" } });
    fireEvent.click(screen.getByRole("button", { name: "Save roots" }));
    expect(await screen.findByText(/Allowed roots updated: \/srv\/apps, \/opt\/webapp/)).toBeInTheDocument();
    expect(patches).toEqual([{ allowed_roots: ["/srv/apps", "/opt/webapp"] }]);
    expect(await screen.findByText("/srv/apps, /opt/webapp")).toBeInTheDocument();
  });
});
