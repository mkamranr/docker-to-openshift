import { useEffect, useRef, useState } from "react";
import { api } from "../services/api";
import { isTerminal, watchJob } from "../services/jobs";
import type { Job, JobEvent } from "../services/types";
import { Badge, Button, ErrorBanner, useAction } from "./ui";

const STATUS_TONE: Record<Job["status"], string> = {
  queued: "draft", running: "needs_review", succeeded: "ok", failed: "failed", cancelled: "exited",
};

/** Follow a job over SSE; returns the latest job state and its events. */
export function useJob(initial: Job | null) {
  const [job, setJob] = useState<Job | null>(initial);
  const [events, setEvents] = useState<JobEvent[]>([]);
  const [error, setError] = useState<unknown>(null);
  const id = initial?.id;

  useEffect(() => {
    setJob(initial);
    setEvents([]);
    setError(null);
    if (!initial || isTerminal(initial)) {
      if (initial) {
        api.get<{ job: Job; events: JobEvent[] }>(`/jobs/${initial.id}/events`)
          .then((r) => setEvents(r.events)).catch(setError);
      }
      return;
    }
    return watchJob(initial.id, {
      onEvent: (ev) => {
        setEvents((list) => (list.some((e) => e.id === ev.id) ? list : [...list, ev]));
        // Only non-terminal statuses come from events. The terminal state (with `result`) is taken
        // solely from the authoritative job snapshot in onEnd: the backend emits a `succeeded` status
        // event before the `end` event, and finishing early would hand callers a job with result=null.
        const next = ev.kind === "status" && typeof ev.data?.status === "string" ? ev.data.status as Job["status"] : null;
        setJob((j) => j && ({
          ...j,
          progress: ev.progress ?? j.progress,
          message: ev.message || j.message,
          status: next && !isTerminal({ status: next }) ? next : j.status,
        }));
      },
      onEnd: (final) => setJob(final),
      onError: setError,
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);
  return { job, events, error };
}

/**
 * Live job card: status, progress bar, recent log lines, cancel / retry.
 * `onFinished` fires once when the job reaches a terminal state.
 */
export function JobProgress({ job: initial, onFinished, onRetried, canControl = true, compact }: {
  job: Job; onFinished?: (job: Job) => void; onRetried?: (job: Job) => void; canControl?: boolean; compact?: boolean;
}) {
  const { job, events, error } = useJob(initial);
  const action = useAction();
  const notified = useRef<string | null>(null);

  useEffect(() => {
    if (job && isTerminal(job) && notified.current !== job.id) {
      notified.current = job.id;
      onFinished?.(job);
    }
  }, [job, onFinished]);

  if (!job) return null;
  const active = !isTerminal(job);
  const cancel = () => action.run(() => api.post<Job>(`/jobs/${job.id}/cancel`));
  const retry = async () => {
    const r = await action.run(() => api.post<Job>(`/jobs/${job.id}/retry`));
    if (r) onRetried?.(r);
  };
  const logLines = events.filter((e) => e.kind !== "status" || e.level === "error").slice(compact ? -3 : -50);

  return (
    <div className="rounded-md border border-slate-200 bg-slate-50 p-2 text-sm" data-testid="job-progress" aria-live="polite">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{job.title}</span>
        <Badge tone={STATUS_TONE[job.status]}>{job.status}</Badge>
        {job.cancel_requested && active && <span className="text-xs text-slate-500">cancelling…</span>}
        <span className="truncate text-xs text-slate-600">{job.status === "failed" ? job.error_message : job.message}</span>
        <div className="ml-auto flex gap-1">
          {canControl && active && <Button variant="ghost" disabled={action.busy} onClick={() => void cancel()}>Cancel</Button>}
          {canControl && job.retryable && onRetried && <Button variant="secondary" disabled={action.busy} onClick={() => void retry()}>Retry</Button>}
        </div>
      </div>
      <div className="mt-1 h-1.5 w-full overflow-hidden rounded bg-slate-200" role="progressbar"
        aria-valuemin={0} aria-valuemax={100} aria-valuenow={job.progress} aria-label={`${job.title} progress`}>
        <div className={`h-full ${job.status === "failed" ? "bg-red-500" : job.status === "succeeded" ? "bg-emerald-500" : "bg-indigo-500"}`}
          style={{ width: `${Math.max(job.progress, active ? 5 : 0)}%` }} />
      </div>
      {logLines.length > 0 && (
        <ul className="mt-1 space-y-0.5 font-mono text-xs text-slate-600">
          {logLines.map((e) => (
            <li key={e.id} className={e.level === "error" ? "text-red-700" : e.level === "warning" ? "text-amber-700" : ""}>
              {e.at ? new Date(e.at).toLocaleTimeString() : ""} {e.message}
            </li>
          ))}
        </ul>
      )}
      <ErrorBanner error={action.error ?? error} />
    </div>
  );
}
