import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../app/App";
import { AuthProvider } from "../app/auth";
import { setToken } from "../services/api";
import type { Migration, ValidationReport } from "../services/types";
import { detectKey, RegisterServer } from "./sources/RegisterServer";

afterEach(() => {
  vi.unstubAllGlobals();
  setToken(null);
});

const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status });

const REPORT: ValidationReport = {
  validator: "cmp-validator/1", passed: true, summary: { errors: 0, warnings: 1, info: 1, resources: 9 },
  schema: { engines: ["cmp-schema/1"], issues: [], kubeconform: null },
  security: { policy: "restricted-v2", issues: [
    { severity: "warning", rule: "SEC_NO_MEMORY_LIMIT", file: "openshift/workloads/api-deployment.yaml", kind: "Deployment",
      name: "api", field: null, message: "container `api` has no memory limit" },
    { severity: "info", rule: "SEC_PROVISION_SECRET", file: "openshift/secret-templates/api-secret.yaml", kind: "Secret",
      name: "api-secret", field: null, message: "provision Secret `api-secret` (API_SECRET_KEY) in the namespace before deploying" },
  ] },
  cluster: { status: "not_configured", message: "server-side dry run needs the bastion agent" },
  resources: [],
};

function migration(over: Partial<Migration> = {}): Migration {
  return {
    id: "m1", project_id: "p1", invocation_id: "i1", invocation_name: "default", name: "demo", state: "MANIFESTS_GENERATED",
    snapshot_version: 1, latest_snapshot_version: 1, target_cluster: null, target_namespace: "demo", plan_revision: 1,
    has_plan: true, blocked_reason: null, latest_manifest_version: 1, manifests_current: true, state_history: [],
    gates: [], created_at: null, updated_at: null, latest_validation: null, approval: null, ...over,
  };
}

describe("Validation, approval and package", () => {
  it("validates, submits, enforces four-eyes in the UI and downloads the package", async () => {
    let current = migration();
    let validated = false;
    const calls: { method: string; path: string; body?: unknown }[] = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
      const method = init.method ?? "GET";
      const path = url.replace(/^\/api\/v1/, "");
      calls.push({ method, path, body: typeof init.body === "string" ? JSON.parse(init.body) : undefined });
      if (path === "/auth/login") return json({ access_token: "t", token_type: "bearer", expires_at: "2027-01-01T00:00:00Z" });
      if (path === "/auth/me") return json({ id: "u1", username: "lead", display_name: "Lead", role: "platform_admin", is_active: true });
      if (path === "/projects/p1") return json({ id: "p1", name: "demo", description: null, created_at: "2026-12-01T00:00:00Z" });
      if (path === "/projects/p1/migrations") return json([current]);
      if (path === "/migrations/m1") return json(current);
      if (path === "/migrations/m1/manifests/1/validation") {
        return validated ? json({ report: REPORT, validated_at: "2026-12-24T10:00:00Z" })
          : json({ error: { code: "not_validated", message: "x" } }, 404);
      }
      if (path === "/migrations/m1/validate") {
        validated = true;
        current = migration({ state: "VALIDATED",
          latest_validation: { manifest_version: 1, passed: true, summary: REPORT.summary, validated_at: "2026-12-24T10:00:00Z" } });
        return json({ manifest_version: 1, report: REPORT, state: "VALIDATED" });
      }
      if (path === "/migrations/m1/submit") {
        current = migration({ ...current, state: "AWAITING_APPROVAL", approval: {
          submitted_by: "lead", submitted_at: "2026-12-24T10:05:00Z", manifest_version: 1, digest: "a".repeat(64),
          comment: "ready", decision: null, decided_by: null, decided_at: null, reason: null } });
        return json(current);
      }
      if (path === "/migrations/m1/package") {
        return new Response(new Blob(["tgz"]), { status: 200, headers: {
          "Content-Disposition": 'attachment; filename="migration-package-demo-v1.tar.gz"', "X-Package-SHA256": "b".repeat(64) } });
      }
      return json({ error: { code: "not_found", message: `no mock for ${method} ${path}` } }, 404);
    }));
    const createObjectURL = vi.fn(() => "blob:pkg");
    URL.createObjectURL = createObjectURL;
    URL.revokeObjectURL = vi.fn();

    render(<MemoryRouter initialEntries={["/projects/p1"]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "lead" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    fireEvent.click(await screen.findByRole("button", { name: "Migrations" }));

    fireEvent.click(await screen.findByRole("button", { name: "Validation" }));
    expect(await screen.findByText(/has not been validated/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Validate manifests/ }));
    const summary = await screen.findByTestId("validation-summary");
    expect(within(summary).getByText("Passed")).toBeInTheDocument();
    expect(screen.getByText(/OpenShift restricted-v2/)).toBeInTheDocument();
    expect(screen.getByText(/no memory limit/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Errors" }));
    expect(screen.getByText(/No error issues in this view/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Approval & package" }));
    fireEvent.click(await screen.findByRole("button", { name: "Submit for approval" }));
    const dialog = await screen.findByRole("dialog", { name: "Submit for approval" });
    fireEvent.change(within(dialog).getByLabelText(/^Comment for the reviewer/), { target: { value: "ready" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Submit" }));
    await waitFor(() => expect(screen.getByTestId("approval-status")).toHaveTextContent("awaiting approval"));
    expect(calls.find((c) => c.path === "/migrations/m1/submit")?.body).toEqual({ comment: "ready" });
    // Four-eyes in the UI: the submitter's own Approve button is disabled (the backend enforces it too).
    expect(screen.getByRole("button", { name: "Approve" })).toBeDisabled();
    expect(screen.getByText(/another reviewer must approve your request/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Download package/ }));
    expect(await screen.findByText(/migration-package-demo-v1.tar.gz/)).toBeInTheDocument();
    expect(createObjectURL).toHaveBeenCalled();
    const pkg = vi.mocked(fetch).mock.calls.find(([u]) => String(u).endsWith("/migrations/m1/package"));
    expect((pkg?.[1] as RequestInit).headers).toEqual({ Authorization: "Bearer t" });
  });
});

describe("Register source server", () => {
  it("recognises key formats", () => {
    expect(detectKey("")).toBeNull();
    expect(detectKey("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"))
      .toMatchObject({ ok: true, label: "OpenSSH private key" });
    expect(detectKey("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nAAAA\n-----END RSA PRIVATE KEY-----"))
      .toMatchObject({ ok: true, hint: expect.stringMatching(/passphrase/) });
    expect(detectKey("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"))
      .toMatchObject({ ok: true, label: "PKCS#8 private key (PEM)" });
    expect(detectKey("ssh-ed25519 AAAAC3 me@host")).toMatchObject({ ok: false, label: "Public key" });
    expect(detectKey("PuTTY-User-Key-File-3: ssh-ed25519")).toMatchObject({ ok: false, label: "PuTTY .ppk" });
    expect(detectKey("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA")).toMatchObject({ ok: false, hint: expect.stringMatching(/END line/) });
  });

  it("guides key creation with the entered account and clears the key after submit", async () => {
    const posted: Record<string, unknown>[] = [];
    vi.stubGlobal("fetch", vi.fn(async (_url: string, init: RequestInit = {}) => {
      posted.push(JSON.parse(String(init.body)));
      return json({ error: { code: "invalid_private_key", message: "invalid private key, or wrong passphrase" } }, 422);
    }));
    render(<RegisterServer onClose={() => undefined} onSaved={() => undefined} />);
    fireEvent.change(screen.getByLabelText(/^Username/), { target: { value: "svc-scan" } });
    expect(screen.getByText(/ssh-keygen -t ed25519 -C svc-scan/)).toBeInTheDocument();
    expect(screen.getByText(/ssh-keygen -t rsa -b 4096 -m PEM/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Windows" }));
    expect(screen.getByText(/Set-Clipboard/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Host key/ }));
    expect(screen.getByText(/ssh-keygen -lf/)).toBeInTheDocument();

    const key = screen.getByLabelText(/^Private key \(OpenSSH\/PEM\)/) as HTMLTextAreaElement;
    fireEvent.change(key, { target: { value: "ssh-ed25519 AAAA me@host" } });
    expect(screen.getByText(/This is the public key/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Register" })).toBeDisabled();

    fireEvent.change(key, { target: { value: "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n" } });
    fireEvent.change(screen.getByLabelText(/^Name/), { target: { value: "legacy-01" } });
    fireEvent.change(screen.getByLabelText(/^Host(?! key)/),{ target: { value: "10.0.0.5" } });
    fireEvent.click(screen.getByRole("button", { name: "Register" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/wrong passphrase/);
    expect(posted[0]).toMatchObject({ name: "legacy-01", host: "10.0.0.5", username: "svc-scan", host_key_fingerprint: null });
    expect(key.value).toBe("");  // key material cleared from state after the attempt
  });
});
