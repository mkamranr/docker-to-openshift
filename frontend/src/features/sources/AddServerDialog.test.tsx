import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { setToken } from "../../services/api";
import { AddServerDialog } from "./AddServerDialog";

afterEach(() => {
  vi.unstubAllGlobals();
  setToken(null);
});

const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status });

const ENROLLMENT = {
  id: "e1", name: "docker-prod-02", status: "pending", message: null, host_override: null, allowed_roots: ["/srv/apps"],
  restrict_from_ip: null, username: "cmp-discovery", server_id: null, expires_at: "2026-12-29T10:30:00Z",
  commands: {
    script_url: "http://localhost:3000/api/v1/enroll/tok/script",
    curl: "curl -sSL http://localhost:3000/api/v1/enroll/tok/script | sudo bash",
    wget: "wget -qO- --content-on-error http://localhost:3000/api/v1/enroll/tok/script | sudo bash",
  },
};

type Call = { url: string; method: string; body: Record<string, unknown> | null };

function stubApi(statusAfter: (n: number) => Record<string, unknown>) {
  const calls: Call[] = [];
  let polls = 0;
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
    const method = init.method ?? "GET";
    calls.push({ url, method, body: init.body ? JSON.parse(String(init.body)) : null });
    if (method === "POST" && url.endsWith("/source-servers/enrollments")) return json(ENROLLMENT, 201);
    if (method === "POST" && url.endsWith("/code")) {
      return json({ status: "completed", message: "Connected: docker-prod-02, Docker 26.1.4", server: {} });
    }
    if (method === "GET" && url.includes("/source-servers/enrollments/e1")) return json({ ...ENROLLMENT, ...statusAfter(++polls) });
    return json({}, 404);
  }));
  return calls;
}

function fillAndSubmit() {
  fireEvent.change(screen.getByLabelText(/^Name/), { target: { value: "docker-prod-02" } });
  fireEvent.change(screen.getByLabelText(/^Compose directories/), { target: { value: "/srv/apps\n" } });
  fireEvent.click(screen.getByRole("button", { name: "Get the command" }));
}

describe("Add a Docker server with one command", () => {
  it("creates an enrollment for this platform's address and shows one command", async () => {
    const calls = stubApi(() => ({}));
    render(<AddServerDialog onClose={() => undefined} onSaved={() => undefined} onAdvanced={() => undefined} />);
    fillAndSubmit();
    expect(await screen.findByText(ENROLLMENT.commands.curl)).toBeInTheDocument();
    expect(calls[0].body).toMatchObject({
      name: "docker-prod-02", platform_url: window.location.origin, allowed_roots: ["/srv/apps"], host: null,
    });
    fireEvent.click(screen.getByRole("tab", { name: "wget" }));
    expect(screen.getByText(ENROLLMENT.commands.wget)).toBeInTheDocument();
    expect(screen.getByText(/Waiting for docker-prod-02 to connect/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Download the script" })).toHaveAttribute("href", ENROLLMENT.commands.script_url);
  });

  it("polls until the server has connected", async () => {
    stubApi((n) => (n < 2 ? {} : { status: "completed", server_id: "s1", message: "Connected: docker-prod-02, Docker 26.1.4" }));
    const onSaved = vi.fn();
    render(<AddServerDialog onClose={() => undefined} onSaved={onSaved} onAdvanced={() => undefined} />);
    fillAndSubmit();
    await screen.findByText(ENROLLMENT.commands.curl);
    expect(await screen.findByText("docker-prod-02 is connected", {}, { timeout: 6000 })).toBeInTheDocument();
    expect(onSaved).toHaveBeenCalled();
  }, 10000);

  it("shows the reason of a failed attempt while still waiting", async () => {
    stubApi(() => ({ message: "the platform cannot reach 10.0.0.9:22 over SSH" }));
    render(<AddServerDialog onClose={() => undefined} onSaved={() => undefined} onAdvanced={() => undefined} />);
    fillAndSubmit();
    expect(await screen.findByText(/cannot reach 10.0.0.9:22/, {}, { timeout: 4000 })).toBeInTheDocument();
  });

  it("finishes with a pasted enrollment code when the server cannot reach the platform", async () => {
    const calls = stubApi(() => ({}));
    render(<AddServerDialog onClose={() => undefined} onSaved={() => undefined} onAdvanced={() => undefined} />);
    fillAndSubmit();
    await screen.findByText(ENROLLMENT.commands.curl);
    fireEvent.click(screen.getByRole("button", { name: "Server cannot reach the platform?" }));
    fireEvent.change(screen.getByLabelText(/^Enrollment code/), { target: { value: "eyJob3N0X2tleXMiOltdfQ==" } });
    fireEvent.change(screen.getByLabelText(/^Server address/), { target: { value: "10.0.0.9" } });
    fireEvent.click(screen.getByRole("button", { name: "Finish connecting" }));
    expect(await screen.findByText("docker-prod-02 is connected")).toBeInTheDocument();
    await waitFor(() => expect(calls.some((c) => c.url.endsWith("/source-servers/enrollments/e1/code"))).toBe(true));
    expect(calls.find((c) => c.url.endsWith("/code"))!.body).toEqual({ code: "eyJob3N0X2tleXMiOltdfQ==", host: "10.0.0.9" });
  });

  it("copies the command on a plain-HTTP page, where navigator.clipboard does not exist", async () => {
    stubApi(() => ({}));
    vi.stubGlobal("isSecureContext", false);
    vi.stubGlobal("navigator", { ...navigator, clipboard: undefined });
    let copied = "";
    const exec = vi.fn(() => { copied = (document.activeElement as HTMLTextAreaElement).value; return true; });
    document.execCommand = exec;
    render(<AddServerDialog onClose={() => undefined} onSaved={() => undefined} onAdvanced={() => undefined} />);
    fillAndSubmit();
    await screen.findByText(ENROLLMENT.commands.curl);
    fireEvent.click(screen.getByRole("button", { name: "Copy command" }));
    await waitFor(() => expect(exec).toHaveBeenCalledWith("copy"));
    expect(copied).toBe(ENROLLMENT.commands.curl);
    expect(await screen.findByRole("status")).toHaveTextContent("Copied");
    expect(document.querySelector("textarea[readonly]")).toBeNull();  // the helper textarea is removed again
  });

  it("uses the Clipboard API on a secure page", async () => {
    stubApi(() => ({}));
    const writeText = vi.fn(async () => undefined);
    vi.stubGlobal("isSecureContext", true);
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    render(<AddServerDialog onClose={() => undefined} onSaved={() => undefined} onAdvanced={() => undefined} />);
    fillAndSubmit();
    await screen.findByText(ENROLLMENT.commands.curl);
    fireEvent.click(screen.getByRole("button", { name: "Copy command" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(ENROLLMENT.commands.curl));
  });

  it("selects the command and asks for Ctrl+C when the browser refuses to copy", async () => {
    stubApi(() => ({}));
    vi.stubGlobal("isSecureContext", false);
    vi.stubGlobal("navigator", { ...navigator, clipboard: undefined });
    document.execCommand = vi.fn(() => false);
    render(<AddServerDialog onClose={() => undefined} onSaved={() => undefined} onAdvanced={() => undefined} />);
    fillAndSubmit();
    await screen.findByText(ENROLLMENT.commands.curl);
    fireEvent.click(screen.getByRole("button", { name: "Copy command" }));
    expect(await screen.findByText(/Press Ctrl\+C/)).toBeInTheDocument();
    expect(window.getSelection()?.toString()).toBe(ENROLLMENT.commands.curl);
  });

  it("offers the own-key form as an advanced option", () => {
    const onAdvanced = vi.fn();
    render(<AddServerDialog onClose={() => undefined} onSaved={() => undefined} onAdvanced={onAdvanced} />);
    fireEvent.click(screen.getByRole("button", { name: "Advanced: use my own SSH key" }));
    expect(onAdvanced).toHaveBeenCalled();
  });
});
