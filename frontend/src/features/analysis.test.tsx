import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../app/App";
import { AuthProvider } from "../app/auth";
import { parseParamValue, thinkingState } from "../pages/LlmSettingsPage";
import { setToken } from "../services/api";
import type { CompatibilityFinding, LLMProvider } from "../services/types";
import { DiffTable } from "./analysis/RuntimeComparisonTab";

type Route = [method: string, path: string, status: number, body: unknown];

function mockApi(routes: Route[]) {
  const calls: { method: string; path: string; body?: unknown }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
    const method = init.method ?? "GET";
    const path = url.replace(/^\/api\/v1/, "");
    calls.push({ method, path, body: typeof init.body === "string" ? JSON.parse(init.body) : init.body });
    const r = routes.find(([m, p]) => m === method && p === path);
    if (!r) return new Response(JSON.stringify({ error: { code: "not_found", message: `no mock for ${method} ${path}` } }), { status: 404 });
    return new Response(JSON.stringify(r[3]), { status: r[2] });
  }));
  return calls;
}

afterEach(() => {
  vi.unstubAllGlobals();
  setToken(null);
});

describe("DiffTable", () => {
  it("shows declared vs observed, masks sensitive values and labels statuses", () => {
    render(<DiffTable diffs={[
      { attribute: "image", declared: "registry/app:1.2", observed: "registry/app:1.3", status: "differs", sensitive: false, note: null },
      { attribute: "environment.DB_PASSWORD", declared: "********", observed: "********", status: "differs", sensitive: true, note: null },
      { attribute: "user", declared: null, observed: "1000", status: "runtime_only", sensitive: false, note: "not declared; set by the image" },
    ]} />);
    expect(screen.getByText("registry/app:1.3")).toBeInTheDocument();
    expect(screen.getAllByText("********")).toHaveLength(2);
    expect(screen.getByText("sensitive — compared by fingerprint")).toBeInTheDocument();
    expect(screen.getByText("runtime only")).toBeInTheDocument();
    expect(screen.getByText("not declared; set by the image")).toBeInTheDocument();
  });
});

describe("thinking mode helpers", () => {
  const base = { thinking_config: {}, last_thinking_tests: {} } as unknown as LLMProvider;
  const param = { location: "chat_template_kwargs" as const, param: "enable_thinking", value: true };

  it("distinguishes unsupported, fallback, unverified, accepted and rejected", () => {
    expect(thinkingState(base, "auto")).toBe("default");
    expect(thinkingState(base, "enabled")).toBe("unsupported");
    expect(thinkingState({ ...base, thinking_config: { fallback: "omit_with_warning" } }, "enabled")).toBe("fallback");
    const mapped = { ...base, thinking_config: { enabled: param } };
    expect(thinkingState(mapped, "enabled")).toBe("unverified");
    expect(thinkingState({ ...mapped, last_thinking_tests: { enabled: { mode: "enabled", note: "", request_accepted: true } } }, "enabled")).toBe("accepted");
    expect(thinkingState({ ...mapped, last_thinking_tests: { enabled: { mode: "enabled", note: "", request_accepted: false } } }, "enabled")).toBe("rejected");
  });

  it("parses mapping values", () => {
    expect(parseParamValue("true")).toBe(true);
    expect(parseParamValue("false")).toBe(false);
    expect(parseParamValue("0.5")).toBe(0.5);
    expect(parseParamValue(" low ")).toBe("low");
  });
});

const FINDING: CompatibilityFinding = {
  id: "f1", invocation_id: "i1", snapshot_version: 1, rule_id: "HC-001", title: "No health check", category: "health",
  severity: "medium", component: "api", source_reference: { file: "docker-compose.yml", line: 12 },
  description: "Service api defines no health check.", recommendation: "Define readiness and liveness probes.",
  evidence: {}, auto_fix_allowed: false, requires_approval: false, status: "open", resolution_reason: null,
  resolved_at: null, detected: true, history: [], first_seen_at: null, last_seen_at: null,
};

const SESSION: Route[] = [
  ["POST", "/auth/login", 200, { access_token: "t", token_type: "bearer", expires_at: "2027-01-01T00:00:00Z" }],
  ["GET", "/auth/me", 200, { id: "u1", username: "eng", display_name: "Eng", role: "migration_engineer", is_active: true }],
  ["GET", "/projects/p1", 200, { id: "p1", name: "demo", description: null, created_at: "2026-12-01T00:00:00Z" }],
  ["GET", "/projects/p1/compose-invocations", 200, []],
  ["GET", "/projects/p1/compatibility-findings?", 200, { findings: [FINDING], severity_counts: { medium: 1 }, total: 1 }],
];

async function openCompatibilityTab() {
  render(<MemoryRouter initialEntries={["/projects/p1"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
  fireEvent.change(screen.getByLabelText("Username"), { target: { value: "eng" } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  fireEvent.click(await screen.findByRole("button", { name: "Compatibility" }));
}

describe("CompatibilityTab", () => {
  it("lists findings, records a decision with a reason, and keeps AI output labelled and separate", async () => {
    const calls = mockApi([
      ...SESSION,
      ["GET", "/ai/status", 200, { ai_enabled: true, provider_configured: true, tasks: { compatibility_explanation: true } }],
      ["PATCH", "/compatibility-findings/f1", 200, { ...FINDING, status: "accepted_risk", resolution_reason: "internal only" }],
      ["POST", "/compatibility-findings/f1/explain", 200, {
        ai_generated: true, label: "AI suggestion — not an approved configuration; the deterministic finding is unchanged",
        interaction_id: "x", provider: "vllm-main", model: "m", thinking: { mode: "disabled", request: "requested" },
        warnings: ["removed 1 item(s) containing command-like content"],
        suggestion: { explanation: "Without a probe OpenShift cannot tell readiness.", risks: [], suggested_actions: ["Add an HTTP probe"], confidence: "medium" },
      }],
    ]);
    await openCompatibilityTab();
    expect(await screen.findByText("No health check")).toBeInTheDocument();
    expect(screen.getByText("docker-compose.yml:12")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Details" }));
    const dialog = await screen.findByRole("dialog");

    // A reason is required before a non-open status can be saved.
    fireEvent.change(within(dialog).getByLabelText("New status"), { target: { value: "accepted_risk" } });
    const save = within(dialog).getByRole("button", { name: "Save" });
    expect(save).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText(/^Reason/), { target: { value: "internal only" } });
    fireEvent.click(save);
    await waitFor(() => expect(calls.some((c) => c.method === "PATCH")).toBe(true));
    expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ status: "accepted_risk", reason: "internal only" });

    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Explain with AI" }));
    const ai = await screen.findByTestId("ai-suggestion");
    expect(within(ai).getByText(/AI suggestion — not an approved configuration/)).toBeInTheDocument();
    expect(within(ai).getByText("Add an HTTP probe")).toBeInTheDocument();
    expect(within(ai).getByText(/command-like content/)).toBeInTheDocument();
    expect(within(ai).getByText(/thinking mode disabled \(request accepted\)/)).toBeInTheDocument();
    // The deterministic finding text stays outside the AI section.
    expect(within(ai).queryByText("Service api defines no health check.")).toBeNull();
  });

  it("disables AI explanation when AI is unavailable", async () => {
    mockApi([
      ...SESSION,
      ["GET", "/ai/status", 200, { ai_enabled: false, provider_configured: false, tasks: { compatibility_explanation: false } }],
    ]);
    await openCompatibilityTab();
    fireEvent.click(await screen.findByRole("button", { name: "Details" }));
    expect(within(await screen.findByRole("dialog")).getByRole("button", { name: "Explain with AI" })).toBeDisabled();
    expect(screen.getByText(/complete without it/)).toBeInTheDocument();
  });
});
