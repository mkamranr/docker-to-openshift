import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../app/App";
import { AuthProvider } from "../app/auth";
import { setToken } from "../services/api";
import { parseSSE, watchJob } from "../services/jobs";
import type { ComposeConfigCheck, Job, JobEvent } from "../services/types";
import { CheckReport } from "./analysis/ComposeCheckCard";

const JOB: Job = {
  id: "j1", type: "compatibility.analyze", title: "Compatibility analysis", project_id: "p1", source_server_id: null,
  params: { invocation_id: "i1" }, status: "queued", progress: 0, message: "queued", result: null, error_code: null,
  error_message: null, attempts: 0, cancel_requested: false, retry_of: null, created_by: "u1",
  created_at: "2026-12-24T10:00:00Z", started_at: null, finished_at: null, retryable: false,
};

function ev(id: number, kind: JobEvent["kind"], message: string, extra: Partial<JobEvent> = {}): JobEvent {
  return { id, at: "2026-12-24T10:00:01Z", kind, level: "info", message, progress: null, data: null, ...extra };
}

function sse(event: string, data: unknown, id?: number) {
  return `${id !== undefined ? `id: ${id}\n` : ""}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

/** A streaming Response whose body arrives in the given chunks. */
function streamResponse(chunks: string[]) {
  const enc = new TextEncoder();
  const body = new ReadableStream<Uint8Array>({
    start(c) {
      chunks.forEach((ch) => c.enqueue(enc.encode(ch)));
      c.close();
    },
  });
  return new Response(body, { status: 200, headers: { "Content-Type": "text/event-stream" } });
}

afterEach(() => {
  vi.unstubAllGlobals();
  setToken(null);
});

describe("parseSSE", () => {
  it("parses complete blocks, ignores comments and keeps partial input", () => {
    const { events, rest } = parseSSE("retry: 3000\n\n: keepalive\n\nid: 4\nevent: progress\ndata: {\"a\":1}\n\nid: 5\nevent: lo");
    expect(events).toEqual([{ event: "progress", id: "4", data: "{\"a\":1}" }]);
    expect(rest).toBe("id: 5\nevent: lo");
  });
});

describe("watchJob", () => {
  it("streams events across chunk boundaries with the bearer token and ends with the final job", async () => {
    setToken("tok");
    const body = sse("status", ev(1, "status", "running", { data: { status: "running" } }), 1)
      + sse("progress", ev(2, "progress", "analysing", { progress: 10 }), 2)
      + sse("end", { ...JOB, status: "succeeded", progress: 100 });
    const fetchMock = vi.fn(async () => streamResponse([body.slice(0, 37), body.slice(37, 120), body.slice(120)]));
    vi.stubGlobal("fetch", fetchMock);
    const got: JobEvent[] = [];
    const final = await new Promise<Job>((resolve, reject) => {
      watchJob("j1", { onEvent: (e) => got.push(e), onEnd: resolve, onError: reject });
    });
    expect(got.map((e) => e.message)).toEqual(["running", "analysing"]);
    expect(final.status).toBe("succeeded");
    const init = (fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1];
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer tok");
  });
});

describe("Compatibility analysis as a job", () => {
  it("submits a job, follows its progress and shows the summary when it finishes", async () => {
    const summary = { invocation_id: "i1", snapshot_version: 1, compose_project: "demo", services_with_runtime_evidence: [],
      detected: 7, new: 7, reopened: 0, no_longer_detected: 0, severity_counts: { high: 2, medium: 5 } };
    const calls: { method: string; path: string; body?: unknown }[] = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
      const method = init.method ?? "GET";
      const path = url.replace(/^\/api\/v1/, "");
      calls.push({ method, path, body: typeof init.body === "string" ? JSON.parse(init.body) : undefined });
      const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status });
      if (path === "/auth/login") return json({ access_token: "t", token_type: "bearer", expires_at: "2027-01-01T00:00:00Z" });
      if (path === "/auth/me") return json({ id: "u1", username: "eng", display_name: "Eng", role: "migration_engineer", is_active: true });
      if (path === "/projects/p1") return json({ id: "p1", name: "demo", description: null, created_at: "2026-12-01T00:00:00Z" });
      if (path === "/projects/p1/compose-invocations") return json([{ id: "i1", name: "default", latest_snapshot_version: 1 }]);
      if (path === "/ai/status") return json({ ai_enabled: false, provider_configured: false, tasks: {} });
      if (path.startsWith("/projects/p1/compatibility-findings")) return json({ findings: [], severity_counts: {}, total: 0 });
      if (path === "/jobs" && method === "POST") return json(JOB, 202);
      if (path === "/jobs/j1/stream") {
        return streamResponse([
          sse("status", ev(1, "status", "running", { data: { status: "running" } }), 1),
          sse("progress", ev(2, "progress", "analysing invocation default", { progress: 10 }), 2),
          sse("end", { ...JOB, status: "succeeded", progress: 100, result: summary }),
        ]);
      }
      return json({ error: { code: "not_found", message: `no mock for ${method} ${path}` } }, 404);
    }));
    render(<MemoryRouter initialEntries={["/projects/p1"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "eng" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    fireEvent.click(await screen.findByRole("button", { name: "Compatibility" }));
    fireEvent.click(await screen.findByRole("button", { name: "Analyze default" }));

    expect(await screen.findByTestId("analysis-summary")).toHaveTextContent("7 detected, 7 new");
    expect(calls.find((c) => c.path === "/jobs")?.body).toEqual({ type: "compatibility.analyze", params: { invocation_id: "i1" } });
    expect(screen.getByRole("progressbar", { name: /Compatibility analysis/ })).toHaveAttribute("aria-valuenow", "100");
    expect(screen.getByText(/analysing invocation default/)).toBeInTheDocument();
    // Findings were reloaded after the job finished.
    await waitFor(() => expect(calls.filter((c) => c.path.startsWith("/projects/p1/compatibility-findings")).length).toBeGreaterThan(1));
  });
});

describe("CheckReport", () => {
  it("shows masked sensitive differences, unset variables and the CLI caveat", () => {
    const check: ComposeConfigCheck = {
      id: "c1", invocation_id: "i1", snapshot_version: 2, source_server_id: "s1", status: "differences",
      compose_version: "2.27.0", created_at: "2026-12-24T10:00:00Z",
      report: {
        status: "differences", differing_services: ["api"], project_name_mismatch: null,
        unset_in_connector_environment: ["FEATURE_FLAG"], platform_overrides_not_applied_by_cli: [],
        notes: ["The CLI resolves variables from the connector's non-interactive shell environment."],
        services: [{ service: "api", status: "differs", matching_attributes: ["ports"], differences: [
          { attribute: "image", platform: "app:1.4.2", cli: "app:1.4.3", status: "differs", sensitive: false, note: null },
          { attribute: "environment.DATABASE_URL", platform: "********", cli: "********", status: "differs", sensitive: true, note: "compared by fingerprint" },
        ] }],
      },
    };
    render(<CheckReport check={check} />);
    expect(screen.getByText("app:1.4.3")).toBeInTheDocument();
    expect(screen.getAllByText("********")).toHaveLength(2);
    expect(screen.getByText(/FEATURE_FLAG/)).toBeInTheDocument();
    expect(screen.getByText(/non-interactive shell environment/)).toBeInTheDocument();
  });
});
