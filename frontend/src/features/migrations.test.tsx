import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../app/App";
import { AuthProvider } from "../app/auth";
import { setToken } from "../services/api";
import type { ManifestSet, Migration, MigrationPlan, PlanResponse } from "../services/types";

const PLAN: MigrationPlan = {
  schema_version: "plan/v1", namespace: "demo", app_name: "demo", registry_mappings: [], image_pull_secret: null,
  service_account: null, default_storage_class: null,
  services: {
    api: {
      source_service: "api", name: "api", include: true, kind: "Deployment", replicas: 1, schedule: null,
      image: "quay.internal/demo/demo-api:1.4.2", source_image: "registry.internal:5000/demo-api:1.4.2", command: null,
      args: null, working_dir: null, ports: [{ name: "tcp-8080", port: 8080, target_port: 8080, protocol: "TCP" }],
      route: { enabled: false, port_name: null, host: null, path: null, tls_termination: "edge", insecure_policy: "Redirect" },
      probes: { readiness: null, liveness: null, startup: null },
      resources: { cpu_request: null, cpu_limit: null, memory_request: null, memory_limit: null }, storage: [],
      notes: [{ severity: "review", field: "probes", message: "no usable healthcheck in the source: no probes are configured." }],
    },
  },
};

function migration(over: Partial<Migration> = {}): Migration {
  return {
    id: "m1", project_id: "p1", invocation_id: "i1", invocation_name: "default", name: "demo to OCP", state: "PLAN_READY",
    snapshot_version: 1, latest_snapshot_version: 1, target_cluster: null, target_namespace: "demo", plan_revision: 1,
    has_plan: true, blocked_reason: null, latest_manifest_version: null, manifests_current: false,
    state_history: [{ at: "2026-12-24T10:00:00Z", from: "DRAFT", to: "SOURCE_IMPORTED", by: "eng", reason: "snapshot v1 pinned" }],
    gates: [
      { state: "SOURCE_IMPORTED", ok: true, message: "snapshot v1 pinned" },
      { state: "SOURCE_ANALYZED", ok: true, message: "compatibility analysis ran on the pinned snapshot" },
      { state: "CONFIGURATION_REVIEW", ok: true, message: "configuration review" },
      { state: "COMPATIBILITY_REVIEW", ok: true, message: "environment configuration approved" },
      { state: "PLAN_READY", ok: true, message: "plan is valid and no blocking findings are open" },
    ],
    created_at: "2026-12-24T10:00:00Z", updated_at: "2026-12-24T10:00:00Z", ...over,
  };
}

const MANIFESTS: ManifestSet = {
  id: "ms1", version: 1, snapshot_version: 1, plan_revision: 2, digest: "a".repeat(64), file_count: 3,
  paths: ["migration-metadata.json", "openshift/secret-templates/api-secret.yaml", "openshift/workloads/api-deployment.yaml"],
  warnings: [{ code: "SECRET_PLACEHOLDER", service: "api", message: "placeholders" }], created_at: "2026-12-24T10:05:00Z",
  files: {
    "migration-metadata.json": "{}\n",
    "openshift/secret-templates/api-secret.yaml": "kind: Secret\nstringData:\n  API_SECRET_KEY: __CMP_PLACEHOLDER__\n",
    "openshift/workloads/api-deployment.yaml": "apiVersion: apps/v1\nkind: Deployment\nspec:\n  replicas: 2\n",
  },
};

afterEach(() => {
  vi.unstubAllGlobals();
  setToken(null);
});

describe("Migrations tab", () => {
  it("shows the evidence gates, saves plan edits and explores generated manifests", async () => {
    let current = migration();
    let generated = false;
    const calls: { method: string; path: string; body?: unknown }[] = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
      const method = init.method ?? "GET";
      const path = url.replace(/^\/api\/v1/, "");
      const body = typeof init.body === "string" ? JSON.parse(init.body) : undefined;
      calls.push({ method, path, body });
      const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status });
      if (path === "/auth/login") return json({ access_token: "t", token_type: "bearer", expires_at: "2027-01-01T00:00:00Z" });
      if (path === "/auth/me") return json({ id: "u1", username: "eng", display_name: "Eng", role: "migration_engineer", is_active: true });
      if (path === "/projects/p1") return json({ id: "p1", name: "demo", description: null, created_at: "2026-12-01T00:00:00Z" });
      if (path === "/projects/p1/migrations") return json([current]);
      if (path === "/migrations/m1") return json(current);
      if (path === "/migrations/m1/plan" && method === "GET") {
        return json({ revision: current.plan_revision, plan: PLAN, validation: { errors: [], warnings: [] }, state: current.state });
      }
      if (path === "/migrations/m1/plan" && method === "PUT") {
        current = migration({ plan_revision: 2 });
        const r: PlanResponse = { revision: 2, plan: (body as { plan: MigrationPlan }).plan,
          validation: { errors: [], warnings: [] }, state: "PLAN_READY" };
        return json(r);
      }
      if (path === "/migrations/m1/generate") {
        generated = true;
        current = migration({ plan_revision: 2, state: "MANIFESTS_GENERATED", latest_manifest_version: 1, manifests_current: true });
        return json({ created: true, manifest_set: { ...MANIFESTS, files: undefined }, state: "MANIFESTS_GENERATED" });
      }
      if (path === "/migrations/m1/manifests") return json(generated ? [{ ...MANIFESTS, files: undefined }] : []);
      if (path === "/migrations/m1/manifests/1") return json(MANIFESTS);
      return json({ error: { code: "not_found", message: `no mock for ${method} ${path}` } }, 404);
    }));

    render(<MemoryRouter initialEntries={["/projects/p1"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "eng" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    fireEvent.click(await screen.findByRole("button", { name: "Migrations" }));

    // Lifecycle: current state highlighted, evidence messages listed.
    const stepper = await screen.findByRole("list", { name: "Migration lifecycle" });
    expect(within(stepper).getByText("plan ready")).toHaveAttribute("aria-current", "step");
    expect(screen.getByTestId("gates")).toHaveTextContent("environment configuration approved");

    // Plan: review notes visible; editing replicas sends the full plan with the change.
    fireEvent.click(screen.getByRole("button", { name: "Plan" }));
    expect(await screen.findByText(/no usable healthcheck/)).toBeInTheDocument();
    expect(screen.getByText(/never invented/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Replicas api"), { target: { value: "2" } });
    expect(screen.getByText("unsaved changes")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Save plan" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    const put = calls.find((c) => c.method === "PUT")!.body as { plan: MigrationPlan };
    expect(put.plan.services.api.replicas).toBe(2);
    expect(put.plan.services.api.image).toBe("quay.internal/demo/demo-api:1.4.2");

    // Manifests: generate, then browse files; secrets are placeholders.
    fireEvent.click(screen.getByRole("button", { name: "Manifests" }));
    fireEvent.click(await screen.findByRole("button", { name: "Generate manifests" }));
    expect(await screen.findByText(/Generated manifest set v1/)).toBeInTheDocument();
    expect(await screen.findByTestId("manifest-content")).toHaveTextContent("kind: Deployment");
    expect(screen.getByText(/contain placeholders only/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "api-secret.yaml" }));
    expect(screen.getByTestId("manifest-content")).toHaveTextContent("__CMP_PLACEHOLDER__");
  });
});
