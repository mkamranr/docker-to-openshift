import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, errorMessage, hasToken, setToken } from "./api";

function mockFetch(status: number, body: unknown) {
  const fn = vi.fn(async () => new Response(body === undefined ? null : JSON.stringify(body), {
    status, headers: { "Content-Type": "application/json" },
  }));
  vi.stubGlobal("fetch", fn);
  return fn;
}

afterEach(() => {
  vi.unstubAllGlobals();
  setToken(null);
  localStorage.clear();
  sessionStorage.clear();
});

describe("api client", () => {
  it("sends the bearer token; keeps it only in this tab's sessionStorage, never localStorage", async () => {
    const fetchFn = mockFetch(200, { ok: true });
    setToken("tok-123");
    await api.get("/auth/me");
    const [url, init] = fetchFn.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/auth/me");
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer tok-123");
    expect(hasToken()).toBe(true);
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.getItem("cmp.session")).toBe("tok-123");
    setToken(null);  // sign-out / 401
    expect(hasToken()).toBe(false);
    expect(sessionStorage.length).toBe(0);
  });

  it("parses the backend error schema", async () => {
    mockFetch(409, { error: { code: "mixed_compose_projects", message: "confirm mixing", correlation_id: "abcdef1234567890" } });
    const err = (await api.post("/x", {}).catch((e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(409);
    expect(err.code).toBe("mixed_compose_projects");
    expect(errorMessage(err)).toBe("confirm mixing (ref abcdef12)");
  });

  it("formats validation details", async () => {
    mockFetch(422, { error: { code: "validation_error", message: "Invalid request", details: [{ loc: ["body", "host"], msg: "invalid host" }] } });
    const err = (await api.post("/x", {}).catch((e: unknown) => e)) as ApiError;
    expect(errorMessage(err)).toContain("host: invalid host");
  });

  it("sends FormData without a JSON content type", async () => {
    const fetchFn = mockFetch(201, { created: [] });
    const fd = new FormData();
    fd.append("files", new Blob(["x"]), "a.yml");
    await api.post("/projects/p/sources/upload", fd);
    const init = (fetchFn.mock.calls[0] as unknown as [string, RequestInit])[1];
    expect(init.body).toBe(fd);
    expect((init.headers as Record<string, string>)["Content-Type"]).toBeUndefined();
  });
});
