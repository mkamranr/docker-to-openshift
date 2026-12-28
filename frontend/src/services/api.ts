/**
 * Thin typed client for the backend REST API (/api/v1).
 *
 * The session token is kept in memory and in sessionStorage (this browser tab only, cleared when the tab
 * closes, on sign-out and on any 401), so a reload (F5 / Ctrl+F5) keeps the user signed in. Never localStorage.
 * The server still expires the session (CMP_SESSION_TTL_MINUTES) and revokes it on sign-out.
 */

const SESSION_KEY = "cmp.session";

function readStored(): string | null {
  try {
    return typeof sessionStorage !== "undefined" ? sessionStorage.getItem(SESSION_KEY) : null;
  } catch {
    return null; // storage disabled: memory only
  }
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public details?: unknown,
    public correlationId?: string,
  ) {
    super(message);
  }
}

let token: string | null = readStored();
let onUnauthorized: (() => void) | null = null;

export function setToken(t: string | null) {
  token = t;
  try {
    if (t) sessionStorage.setItem(SESSION_KEY, t);
    else sessionStorage.removeItem(SESSION_KEY);
  } catch {
    /* storage disabled: memory only */
  }
}
export function hasToken() {
  return token !== null;
}
/** Authorization header for raw fetches (e.g. SSE streams). */
export function authHeaders(): Record<string, string> {
  return token ? { Authorization: `Bearer ${token}` } : {};
}
export function setUnauthorizedHandler(fn: (() => void) | null) {
  onUnauthorized = fn;
}

export async function parseError(res: Response): Promise<ApiError> {
  let body: any = null;
  try {
    body = await res.json();
  } catch {
    /* non-JSON error body */
  }
  const e = body?.error;
  return new ApiError(
    res.status,
    e?.code ?? "http_error",
    e?.message ?? res.statusText ?? "Request failed",
    e?.details,
    e?.correlation_id ?? res.headers.get("X-Correlation-ID") ?? undefined,
  );
}

export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (token) headers["Authorization"] = `Bearer ${token}`;
  let payload: BodyInit | undefined;
  if (body instanceof FormData) payload = body;
  else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const res = await fetch(`/api/v1${path}`, { method, headers, body: payload });
  if (res.status === 401 && path !== "/auth/login") onUnauthorized?.();
  if (!res.ok) throw await parseError(res);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

/** Download a binary response (e.g. a migration package) with the in-memory token; returns blob + filename. */
export async function download(path: string): Promise<{ blob: Blob; filename: string; sha256: string | null }> {
  const res = await fetch(`/api/v1${path}`, { headers: authHeaders() });
  if (res.status === 401) onUnauthorized?.();
  if (!res.ok) throw await parseError(res);
  const cd = res.headers.get("Content-Disposition") ?? "";
  const filename = /filename="([^"]+)"/.exec(cd)?.[1] ?? "download";
  return { blob: await res.blob(), filename, sha256: res.headers.get("X-Package-SHA256") };
}

export const api = {
  get: <T>(p: string) => request<T>("GET", p),
  post: <T>(p: string, b?: unknown) => request<T>("POST", p, b),
  patch: <T>(p: string, b?: unknown) => request<T>("PATCH", p, b),
  put: <T>(p: string, b?: unknown) => request<T>("PUT", p, b),
  del: <T>(p: string) => request<T>("DELETE", p),
};

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) {
    const details = Array.isArray(e.details)
      ? " — " + (e.details as any[]).map((d) => `${(d.loc ?? []).slice(1).join(".")}: ${d.msg}`).join("; ")
      : "";
    return `${e.message}${details}${e.correlationId ? ` (ref ${e.correlationId.slice(0, 8)})` : ""}`;
  }
  return e instanceof Error ? e.message : String(e);
}
