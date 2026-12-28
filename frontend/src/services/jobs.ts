/**
 * Background jobs: submission and live progress over SSE.
 *
 * EventSource cannot send an Authorization header and the session token is kept in memory
 * only (no cookies), so the stream is read with fetch() and parsed here. The stream resumes
 * with Last-Event-ID after a dropped connection and falls back to polling if streaming is
 * unavailable.
 */
import { api, authHeaders, parseError } from "./api";
import type { Job, JobEvent } from "./types";

export const TERMINAL: Job["status"][] = ["succeeded", "failed", "cancelled"];
export const isTerminal = (j: Pick<Job, "status">) => TERMINAL.includes(j.status);

export function submitJob(type: string, params: Record<string, unknown>): Promise<Job> {
  return api.post<Job>("/jobs", { type, params });
}

export interface WatchHandlers {
  onEvent: (ev: JobEvent) => void;
  onEnd: (job: Job) => void;
  onError?: (e: unknown) => void;
}

/** Parse complete SSE blocks from a buffer; returns the parsed events and the unconsumed remainder. */
export function parseSSE(buffer: string): { events: { event: string; id?: string; data: string }[]; rest: string } {
  const events: { event: string; id?: string; data: string }[] = [];
  const blocks = buffer.split(/\r?\n\r?\n/);
  const rest = blocks.pop() ?? "";
  for (const block of blocks) {
    let event = "message";
    let id: string | undefined;
    const data: string[] = [];
    for (const line of block.split(/\r?\n/)) {
      if (!line || line.startsWith(":")) continue;
      const idx = line.indexOf(":");
      const field = idx < 0 ? line : line.slice(0, idx);
      const value = idx < 0 ? "" : line.slice(idx + 1).replace(/^ /, "");
      if (field === "event") event = value;
      else if (field === "id") id = value;
      else if (field === "data") data.push(value);
    }
    if (data.length) events.push({ event, id, data: data.join("\n") });
  }
  return { events, rest };
}

/** Follow a job until it finishes. Returns a function that stops watching. */
export function watchJob(jobId: string, h: WatchHandlers): () => void {
  const ctrl = new AbortController();
  let lastId = 0;
  let stopped = false;
  const stop = () => {
    stopped = true;
    ctrl.abort();
  };

  const poll = async () => {
    while (!stopped) {
      const r = await api.get<{ job: Job; events: JobEvent[] }>(`/jobs/${jobId}/events?after=${lastId}`);
      for (const ev of r.events) {
        lastId = ev.id;
        h.onEvent(ev);
      }
      if (isTerminal(r.job)) return h.onEnd(r.job);
      await new Promise((res) => setTimeout(res, 1000));
    }
  };

  const stream = async (attempt: number): Promise<void> => {
    const res = await fetch(`/api/v1/jobs/${jobId}/stream${lastId ? `?after=${lastId}` : ""}`, {
      headers: { ...authHeaders(), Accept: "text/event-stream" }, signal: ctrl.signal,
    });
    if (!res.ok) throw await parseError(res);
    if (!res.body || typeof res.body.getReader !== "function") return poll();
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const parsed = parseSSE(buffer);
      buffer = parsed.rest;
      for (const e of parsed.events) {
        if (e.event === "end") return h.onEnd(JSON.parse(e.data) as Job);
        const ev = JSON.parse(e.data) as JobEvent;
        lastId = ev.id;
        h.onEvent(ev);
      }
    }
    // Connection closed before `end` (proxy timeout, network): resume from the last event.
    if (!stopped && attempt < 5) {
      await new Promise((res) => setTimeout(res, 1000 * (attempt + 1)));
      return stream(attempt + 1);
    }
    if (!stopped) return poll();
  };

  stream(0).catch((e) => {
    if (!stopped && (e as Error)?.name !== "AbortError") h.onError?.(e);
  });
  return stop;
}
