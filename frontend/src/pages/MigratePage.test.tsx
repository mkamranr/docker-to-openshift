import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../app/App";
import { AuthProvider } from "../app/auth";
import { setToken } from "../services/api";
import { toLabel } from "./MigratePage";

afterEach(() => {
  vi.unstubAllGlobals();
  setToken(null);
});

const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status });

const SERVER = {
  id: "s1", name: "legacy-01", host: "50.50.234.145", port: 22, username: "cmp-discovery", enabled: true, use_sudo: false,
  host_key_fingerprint: "SHA256:abc", allowed_roots: [], last_test_status: "ok", last_test_message: null,
  last_discovery_at: null, created_at: "2026-12-24T09:00:00Z",
};
const container = (id: string, name: string, image: string, project: string | null, service: string | null) => ({
  id, container_id: id, name, state: "running", compose_project: project, compose_service: service, compose_working_dir: null,
  compose_config_files: [], image_reference: image, image_id: null, repo_digests: [], ports: [], mounts: [], networks: {},
  restart_policy: null, created: null, started_at: null, command: null, entrypoint: null, source_host: null, observed_at: "2026-12-24T09:41:00Z",
});
const CONTAINERS = [
  container("c1", "webapp-web-1", "webapp/web:2.1", "webapp", "web"),
  container("c2", "webapp-db-1", "postgres:16", "webapp", "db"),
  container("c3", "metrics", "prom/prometheus:v2", null, null),
];
const MIGRATION = {
  id: "m1", project_id: "p1", invocation_id: "i1", invocation_name: "webapp", name: "webapp", state: "VALIDATED",
  snapshot_version: 1, latest_snapshot_version: 1, target_cluster: null, target_namespace: "webapp-test", plan_revision: 1,
  has_plan: true, blocked_reason: null, latest_manifest_version: 1, manifests_current: true, state_history: [], gates: [],
  created_at: null, updated_at: null, latest_validation: null, approval: null,
};
const REVIEW = {
  migration: { ...MIGRATION, state: "CONFIGURATION_REVIEW", latest_manifest_version: null }, project_id: "p1", namespace: "webapp-test",
  layout: "steps",
  services: [
    { name: "web", container: "webapp-web-1", state: "running", image: "webapp/web:2.1", kind: "Deployment", replicas: 1,
      ports: ["8080/TCP"], storage: [], wait_for: ["db:5432"], probes: ["readiness: HTTP GET /health :8080"], config_vars: ["APP_MODE"], secret_vars: ["DB_PASSWORD"], notes: [] },
    { name: "db", container: "webapp-db-1", state: "running", image: "postgres:16", kind: "StatefulSet", replicas: 1,
      ports: ["5432/TCP"], storage: [{ mount_path: "/var/lib/postgresql/data", kind: "pvc", size: "10Gi", reason: null, claim: "db-data" }],
      config_vars: [], secret_vars: ["POSTGRES_PASSWORD"], notes: [] },
  ],
  findings: [{ id: "f1", invocation_id: "i1", snapshot_version: 1, rule_id: "RUN_AS_ROOT", title: "Runs as root", category: "security",
    severity: "high", component: "db", source_reference: { file: null, line: null }, description: "the container runs as UID 0",
    recommendation: "use an image that runs as non-root", evidence: {}, auto_fix_allowed: false, requires_approval: true,
    status: "open", resolution_reason: null, resolved_at: null, detected: true, history: [], first_seen_at: null, last_seen_at: null }],
  blocking_findings: 1, plan_errors: [], plan_warnings: [],
  compatibility: { score: 82, checks: 52, passed: 51, warnings: 0, blockers: 1 },
};
const step = (n: number, title: string, kind: string) => `# Step ${n} of 5: ${title}\n---\nkind: ${kind}\n`;
// Deliberately not in order: the export lists them by number.
const STEP_FILES = {
  "openshift/03-secret.yaml": step(3, "create the application Secret `webapp-env` (once)", "Secret"),
  "openshift/01-namespace.yaml": step(1, "create the namespace and make the images available to the cluster", "Namespace"),
  "openshift/05-deployment.yaml": step(5, "deploy the application", "Deployment"),
  "openshift/02-pvc.yaml": step(2, "create the persistent volume claims", "PersistentVolumeClaim"),
  "openshift/04-db.yaml": step(4, "start the database(s)", "Deployment"),
  "migration-metadata.json": "{}",
};
const ONE_FILE = {
  "openshift/webapp.yaml": "# steps\n---\nkind: Deployment\n", "openshift/webapp-secret.yaml": "kind: Secret\n",
  "migration-metadata.json": "{}",
};
const result = (files: Record<string, string>) => ({
  manifest_set: { version: 1, digest: "d".repeat(64), state: "VALIDATED", files }, state: "VALIDATED",
  validation: { validator: "cmp-validator/1", passed: true, summary: { errors: 0, warnings: 2, info: 1, resources: 12 },
    schema: { engines: [], issues: [], kubeconform: null }, security: { policy: "restricted-v2", issues: [] },
    cluster: { status: "not_configured", message: "" }, resources: [] },
});

/** Stubs the API and signs in; returns the bodies of every POST/PATCH (except sign-in), in order. */
function stubApi(files: Record<string, string>) {
  const posts: { path: string; body: unknown }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
    const path = url.replace(/^\/api\/v1/, "").split("?")[0];
    if ((init.method === "POST" || init.method === "PATCH") && path !== "/auth/login") posts.push({ path, body: JSON.parse(String(init.body ?? "null")) });
    if (path === "/auth/login") return json({ access_token: "t", token_type: "bearer", expires_at: "2027-01-01T00:00:00Z" });
    if (path === "/auth/me") return json({ id: "u1", username: "admin", display_name: null, role: "platform_admin", is_active: true });
    if (path === "/source-servers") return json([SERVER]);
    if (path === "/settings") return json({ image_registry: "mirror.local:5000/{namespace}", label: "Registry prefix",
      pattern: "mirror.local:5000/{namespace}/<name>:<tag>", updated_at: null, updated_by: null });
    if (path === "/source-servers/s1/containers") return json(CONTAINERS);
    if (path === "/quick-migrations") return json(REVIEW, 201);
    if (path === "/quick-migrations/m1/generate") return json(result(files));
    if (path === "/quick-migrations/m1/target") {
      const body = JSON.parse(String(init.body ?? "{}"));
      return json({ ...REVIEW, layout: body.layout,
        services: REVIEW.services.map((x) => (x.name === "web" ? { ...x, access: body.external_access } : x)) });
    }
    if (path === "/migrations/m1") return json(MIGRATION);
    if (path === "/migrations/m1/manifests") {
      return json([{ id: "ms1", version: 1, digest: "d".repeat(64), snapshot_version: 1, plan_revision: 1, warnings: [],
        created_at: null, file_count: 1, paths: ["openshift/workloads/web-deployment.yaml"], validation_summary: null }]);
    }
    if (path === "/migrations/m1/manifests/1") {
      return json({ id: "ms1", version: 1, digest: "d".repeat(64), snapshot_version: 1, plan_revision: 1, warnings: [],
        created_at: null, file_count: 1, paths: ["openshift/workloads/web-deployment.yaml"], validation_summary: null,
        files: { "openshift/workloads/web-deployment.yaml": "kind: Deployment\nmetadata:\n  namespace: webapp-test\n" } });
    }
    return json({ error: { code: "not_found", message: path } }, 404);
  }));
  render(<MemoryRouter initialEntries={["/migrate"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
  fireEvent.change(screen.getByLabelText("Username"), { target: { value: "admin" } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  return posts;
}

async function selectAndAnalyze() {
  const app = await screen.findByLabelText(/^Compose application/) as HTMLSelectElement;
  await waitFor(() => expect(within(app).getByRole("option", { name: "webapp (2 containers)" })).toBeInTheDocument());
  fireEvent.change(app, { target: { value: "p:webapp" } });
  fireEvent.change(screen.getByLabelText(/^Target OpenShift namespace/), { target: { value: "webapp-test" } });
  fireEvent.click(screen.getByRole("button", { name: /Analyze compatibility/ }));
  expect(await screen.findByRole("heading", { name: "2. Compatibility analysis" })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /Configure target/ }));
  expect(await screen.findByText("mirror.local:5000/webapp-test/<name>:<tag>")).toBeInTheDocument();
}

async function generateValidateExport() {
  fireEvent.change(screen.getByLabelText(/^Reason for accepting/), { target: { value: "test namespace, reviewed" } });
  fireEvent.click(screen.getByRole("button", { name: /Generate manifests/ }));
  expect(await screen.findByRole("heading", { name: "5. Validate" })).toBeInTheDocument();
  await waitFor(() => expect(screen.getAllByText(/web-deployment\.yaml/).length).toBeGreaterThan(0));
  fireEvent.click(screen.getByRole("button", { name: /^Export/ }));
  expect(await screen.findByRole("heading", { name: "6. Export" })).toBeInTheDocument();
}

describe("Migrate wizard", () => {
  it("derives DNS-1123 labels", () => {
    expect(toLabel("My_App  Prod")).toBe("my-app-prod");
    expect(toLabel("--webapp--")).toBe("webapp");
  });

  it("selects an application, analyzes, configures the target, generates, validates and exports", async () => {
    const posts = stubApi(STEP_FILES);

    // 1. Select source: the only server is preselected; picking the Compose application ticks its containers.
    expect(await screen.findByRole("heading", { name: "New migration" })).toBeInTheDocument();
    const app = await screen.findByLabelText(/^Compose application/) as HTMLSelectElement;
    await waitFor(() => expect(within(app).getByRole("option", { name: "webapp (2 containers)" })).toBeInTheDocument());
    expect(within(app).getByRole("option", { name: "metrics" })).toBeInTheDocument();
    fireEvent.change(app, { target: { value: "p:webapp" } });
    expect((screen.getByLabelText("select webapp-web-1") as HTMLInputElement).checked).toBe(true);
    expect((screen.getByLabelText("select webapp-db-1") as HTMLInputElement).checked).toBe(true);
    expect(screen.getByText("2 container(s) selected")).toBeInTheDocument();
    const ns = screen.getByLabelText(/^Target OpenShift namespace/) as HTMLInputElement;
    expect(ns.value).toBe("webapp");
    const analyze = screen.getByRole("button", { name: /Analyze compatibility/ });
    fireEvent.change(ns, { target: { value: "WEBAPP_test" } });
    expect(analyze).toBeDisabled();
    fireEvent.change(ns, { target: { value: "webapp-test" } });
    fireEvent.click(analyze);

    // 2. Analyze: score, counts and findings. Step-by-step files are the default.
    expect(await screen.findByRole("heading", { name: "2. Compatibility analysis" })).toBeInTheDocument();
    expect(posts[0]).toEqual({ path: "/quick-migrations", body: {
      source_server_id: "s1", container_ids: ["c1", "c2"], name: "webapp", target_namespace: "webapp-test", external_access: "route",
      layout: "steps" } });
    expect(screen.getByRole("img", { name: "Compatibility score: 82 out of 100" })).toBeInTheDocument();
    expect(screen.getByText("Needs attention")).toBeInTheDocument();
    expect(screen.getByText("Runs as root")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Configure target/ }));

    // 3. Configure target: the registry is the administrator's setting; MetalLB with a fixed IP.
    expect(await screen.findByText("mirror.local:5000/webapp-test/<name>:<tag>")).toBeInTheDocument();
    expect((screen.getByLabelText(/^YAML files/) as HTMLSelectElement).value).toBe("steps");
    expect(screen.getByText("waits for db:5432")).toBeInTheDocument();
    expect(screen.getByText(/2 secret value\(s\) are never written to the YAML/)).toBeInTheDocument();
    const cont = screen.getByRole("button", { name: /^Continue/ });
    fireEvent.change(screen.getByLabelText(/^External access/), { target: { value: "loadbalancer" } });
    fireEvent.change(screen.getByLabelText(/^MetalLB IP/), { target: { value: "10.0.0.300" } });
    expect(cont).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/^MetalLB IP/), { target: { value: "10.0.0.50" } });
    const lbPort = screen.getByLabelText(/^Port on the external IP/) as HTMLInputElement;
    expect(lbPort.value).toBe("80");
    fireEvent.change(lbPort, { target: { value: "99999" } });
    expect(cont).toBeDisabled();
    fireEvent.change(lbPort, { target: { value: "80" } });
    // PVC sizes can be changed; an invalid size blocks continuing.
    const size = screen.getByLabelText("size of db-data") as HTMLInputElement;
    expect(size.value).toBe("10Gi");
    fireEvent.change(size, { target: { value: "lots" } });
    expect(cont).toBeDisabled();
    fireEvent.change(size, { target: { value: "20Gi" } });
    fireEvent.click(cont);

    // 4. Generate: the new target was saved; a high finding needs a reason.
    expect(await screen.findByRole("heading", { name: "4. Generate manifests" })).toBeInTheDocument();
    expect(posts[1]).toEqual({ path: "/quick-migrations/m1/target", body: {
      external_access: "loadbalancer", layout: "steps", load_balancer_ip: "10.0.0.50", load_balancer_port: 80 } });
    expect(screen.getByText("LoadBalancer 10.0.0.50 : 80")).toBeInTheDocument();
    expect(screen.getByText("step by step, numbered files")).toBeInTheDocument();
    const generate = screen.getByRole("button", { name: /Generate manifests/ });
    expect(generate).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/^Reason for accepting/), { target: { value: "test namespace, reviewed" } });
    fireEvent.click(generate);

    // 5. Validate.
    expect(await screen.findByRole("heading", { name: "5. Validate" })).toBeInTheDocument();
    expect(posts[2]).toEqual({ path: "/quick-migrations/m1/generate", body: { accept_reason: "test namespace, reviewed",
      sizes: { "db-data": "20Gi" } } });
    expect(screen.getByText("validation passed")).toBeInTheDocument();
    await waitFor(() => expect(screen.getAllByText(/web-deployment\.yaml/).length).toBeGreaterThan(0));
    fireEvent.click(screen.getByRole("button", { name: /^Export/ }));

    // 6. Export: the numbered files in order, each with what its step does.
    expect(await screen.findByRole("heading", { name: "6. Export" })).toBeInTheDocument();
    const steps = within(screen.getByRole("list", { name: "Deployment steps" })).getAllByRole("listitem");
    expect(steps.map((li) => within(li).getByRole("button").textContent)).toEqual(
      ["01-namespace.yaml", "02-pvc.yaml", "03-secret.yaml", "04-db.yaml", "05-deployment.yaml"]);
    expect(steps[3]).toHaveTextContent("start the database(s)");
    expect(screen.getByText(/Apply the files in order/)).toBeInTheDocument();
    expect(screen.queryByRole("group", { name: "YAML files" })).toBeNull();
    expect(within(screen.getByRole("navigation", { name: "Main" })).getByText("Workspace")).toBeInTheDocument();
  });

  it("can produce one file instead of the numbered steps", async () => {
    const posts = stubApi(ONE_FILE);
    await selectAndAnalyze();
    fireEvent.change(screen.getByLabelText(/^YAML files/), { target: { value: "single" } });
    fireEvent.click(screen.getByRole("button", { name: /^Continue/ }));
    expect(await screen.findByRole("heading", { name: "4. Generate manifests" })).toBeInTheDocument();
    expect(posts[1]).toEqual({ path: "/quick-migrations/m1/target", body: { external_access: "route", layout: "single",
      load_balancer_ip: null } });
    expect(screen.getByText("one file")).toBeInTheDocument();
    await generateValidateExport();
    // The applyable file first, then the Secret template.
    const fileButtons = within(screen.getByRole("group", { name: "YAML files" })).getAllByRole("button")
      .map((b) => b.textContent);
    expect(fileButtons).toEqual(["webapp.yaml", "webapp-secret.yaml"]);
    expect(screen.queryByRole("list", { name: "Deployment steps" })).toBeNull();
  });
});
