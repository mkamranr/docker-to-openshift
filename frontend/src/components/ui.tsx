/** Small, consistent component set (no external UI library; works offline). */
import { ButtonHTMLAttributes, ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { errorMessage } from "../services/api";

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

// ----------------------------------------------------------------------------------- icons
/** Inline stroke icons (24px grid, currentColor). Decorative: always aria-hidden. */
const ICONS: Record<string, string> = {
  folder: "M3 7.5A1.5 1.5 0 0 1 4.5 6h4.38a1.5 1.5 0 0 1 1.06.44L11.5 8h8A1.5 1.5 0 0 1 21 9.5v8a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5z",
  server: "M4 5h16v5H4zM4 14h16v5H4zM7.5 7.5h.01M7.5 16.5h.01",
  users: "M16 19v-1a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v1M9.5 10a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM21 19v-1a4 4 0 0 0-3-3.87M15.5 3.13a3.5 3.5 0 0 1 0 6.75",
  sparkles: "M12 3l1.6 4.4L18 9l-4.4 1.6L12 15l-1.6-4.4L6 9l4.4-1.6zM19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8z",
  logout: "M15 17l5-5-5-5M20 12H9M12 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h7",
  check: "M5 12.5l4.5 4.5L19 7.5",
  x: "M6 6l12 12M18 6L6 18",
  alert: "M12 9v4M12 17h.01M10.3 3.9L2.4 17.6A2 2 0 0 0 4.1 20.6h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z",
  info: "M12 16v-4M12 8h.01M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z",
  download: "M12 4v11M7 10.5l5 5 5-5M5 20h14",
  shield: "M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6z",
  key: "M15.5 8.5a3 3 0 1 1-6 0 3 3 0 0 1 6 0zM12.5 11.5L4 20M7 17l2 2M9.5 14.5l2 2",
  copy: "M8 8h11v11H8zM5 16V5h11",
  refresh: "M20 11a8 8 0 0 0-14.9-3.9M4 4v4h4M4 13a8 8 0 0 0 14.9 3.9M20 20v-4h-4",
  plus: "M12 5v14M5 12h14",
  cog: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 13a7.5 7.5 0 0 0 0-2l2-1.6-2-3.4-2.4 1a7.5 7.5 0 0 0-1.7-1L15 3.5h-4l-.4 2.5a7.5 7.5 0 0 0-1.7 1l-2.4-1-2 3.4L6.6 11a7.5 7.5 0 0 0 0 2l-2 1.6 2 3.4 2.4-1a7.5 7.5 0 0 0 1.7 1l.4 2.5h4l.4-2.5a7.5 7.5 0 0 0 1.7-1l2.4 1 2-3.4z",
  trash: "M4 7h16M10 11v6M14 11v6M6 7l1 12.5A1.5 1.5 0 0 0 8.5 21h7a1.5 1.5 0 0 0 1.5-1.5L18 7M9 7V4.5A1.5 1.5 0 0 1 10.5 3h3A1.5 1.5 0 0 1 15 4.5V7",
  chevronRight: "M9 6l6 6-6 6",
  cube: "M12 3l8 4.5v9L12 21l-8-4.5v-9zM12 12l8-4.5M12 12v9M12 12L4 7.5",
  terminal: "M4 5h16v14H4zM7.5 9.5l3 2.5-3 2.5M12.5 15h4",
  file: "M14 3H6.5A1.5 1.5 0 0 0 5 4.5v15A1.5 1.5 0 0 0 6.5 21h11a1.5 1.5 0 0 0 1.5-1.5V8zM14 3v5h5",
  clock: "M12 7v5l3 2M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z",
  home: "M4 10.5L12 4l8 6.5V19a1 1 0 0 1-1 1h-4.5v-5.5h-5V20H5a1 1 0 0 1-1-1z",
  search: "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM20 20l-4-4",
  play: "M8 5.5v13l10-6.5z",
  arrowRight: "M5 12h14M13 6l6 6-6 6",
  arrowLeft: "M19 12H5M11 6l-6 6 6 6",
  chevronLeft: "M15 6l-6 6 6 6",
  fingerprint: "M12 11v3.5M8.5 7.5a5 5 0 0 1 8.5 3.5v2M7 11a5 5 0 0 1 .3-1.7M7 14v-3M17 16.5a12 12 0 0 1-.6 3M10 21a12 12 0 0 1-1-5v-5a3 3 0 0 1 6 0v3",
  activity: "M3 12h4l3-8 4 16 3-8h4",
  rocket: "M5 15c-1.5 1.5-2 4.5-2 6 1.5 0 4.5-.5 6-2M9 15l-3-3 3-4.5C11 5 15 3 21 3c0 6-2 10-4.5 12L12 18zM15 9h.01",
};

export function Icon({ name, className }: { name: keyof typeof ICONS | string; className?: string }) {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.7}
      strokeLinecap="round" strokeLinejoin="round" className={cx("h-4 w-4 shrink-0", className)}>
      <path d={ICONS[name] ?? ICONS.info} />
    </svg>
  );
}

/** Product mark: a container moving into a cluster (inline SVG, no asset fetch). */
export function Logo({ className }: { className?: string }) {
  return (
    <svg aria-hidden="true" viewBox="0 0 32 32" className={cx("h-8 w-8", className)}>
      <rect width="32" height="32" rx="8" fill="url(#cmp-g)" />
      <path d="M9 12.5l7-4 7 4v7l-7 4-7-4z" fill="none" stroke="white" strokeWidth="1.8" strokeLinejoin="round" />
      <path d="M9 12.5l7 4 7-4M16 16.5v7" fill="none" stroke="white" strokeWidth="1.8" strokeLinejoin="round" opacity=".75" />
      <defs>
        <linearGradient id="cmp-g" x1="0" y1="0" x2="32" y2="32" gradientUnits="userSpaceOnUse">
          <stop stopColor="#6366f1" /><stop offset="1" stopColor="#0ea5e9" />
        </linearGradient>
      </defs>
    </svg>
  );
}

// --------------------------------------------------------------------------------- buttons
type Variant = "primary" | "secondary" | "danger" | "ghost";
const VARIANTS: Record<Variant, string> = {
  primary: "bg-indigo-600 text-white shadow-sm hover:bg-indigo-500 active:bg-indigo-700 disabled:bg-indigo-300 disabled:shadow-none",
  secondary: "bg-white text-slate-700 shadow-sm ring-1 ring-inset ring-slate-300 hover:bg-slate-50 disabled:text-slate-400 disabled:shadow-none",
  danger: "bg-red-600 text-white shadow-sm hover:bg-red-500 active:bg-red-700 disabled:bg-red-300",
  ghost: "text-slate-600 hover:bg-slate-100 hover:text-slate-900 disabled:text-slate-400 disabled:hover:bg-transparent",
};

export function Button({
  variant = "primary", className, ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant }) {
  return (
    <button
      className={cx("inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md px-3 py-1.5 text-sm",
        "font-medium transition-colors disabled:cursor-not-allowed", VARIANTS[variant], className)}
      {...props}
    />
  );
}

// ---------------------------------------------------------------------------------- layout
export function PageHeader({ title, description, actions, eyebrow }: {
  title: ReactNode; description?: ReactNode; actions?: ReactNode; eyebrow?: ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        {eyebrow && <div className="mb-1 flex items-center gap-1 text-xs font-medium text-slate-500">{eyebrow}</div>}
        <h1 className="truncate text-xl font-semibold tracking-tight text-slate-900">{title}</h1>
        {description && <p className="mt-1 max-w-3xl text-sm text-slate-600">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Card({ title, subtitle, actions, children, className, padded = true }: {
  title?: ReactNode; subtitle?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; padded?: boolean;
}) {
  return (
    <section className={cx("rounded-xl border border-slate-200 bg-white shadow-card", className)}>
      {(title || actions) && (
        <header className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 px-5 py-3">
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-slate-900">{title}</h2>
            {subtitle && <p className="text-xs text-slate-500">{subtitle}</p>}
          </div>
          <div className="flex flex-wrap items-center gap-2">{actions}</div>
        </header>
      )}
      <div className={padded ? "p-5" : undefined}>{children}</div>
    </section>
  );
}

export function StatTile({ label, value, tone = "neutral", hint }: {
  label: string; value: ReactNode; tone?: "neutral" | "ok" | "warn" | "bad"; hint?: ReactNode;
}) {
  const color = { neutral: "text-slate-900", ok: "text-emerald-700", warn: "text-amber-700", bad: "text-red-700" }[tone];
  return (
    <div className="rounded-lg border border-slate-200 bg-white px-4 py-3">
      <div className="text-xs font-medium uppercase tracking-wide text-slate-500">{label}</div>
      <div className={cx("mt-1 text-2xl font-semibold tabular-nums", color)}>{value}</div>
      {hint && <div className="mt-0.5 text-xs text-slate-500">{hint}</div>}
    </div>
  );
}

export function EmptyState({ icon = "folder", title, children, action }: {
  icon?: string; title: string; children?: ReactNode; action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-300 px-6 py-10 text-center">
      <span className="mb-3 flex h-10 w-10 items-center justify-center rounded-full bg-slate-100 text-slate-500">
        <Icon name={icon} className="h-5 w-5" />
      </span>
      <p className="text-sm font-medium text-slate-800">{title}</p>
      {children && <div className="mt-1 max-w-md text-sm text-slate-500">{children}</div>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

// ----------------------------------------------------------------------------- status/badges
const BADGE: Record<string, string> = {
  critical: "bg-red-50 text-red-700 ring-red-600/20", high: "bg-orange-50 text-orange-700 ring-orange-600/20",
  medium: "bg-amber-50 text-amber-800 ring-amber-600/20", low: "bg-sky-50 text-sky-700 ring-sky-600/20",
  info: "bg-slate-50 text-slate-600 ring-slate-500/20", ok: "bg-emerald-50 text-emerald-700 ring-emerald-600/20",
  resolved: "bg-emerald-50 text-emerald-700 ring-emerald-600/20", match: "bg-emerald-50 text-emerald-700 ring-emerald-600/20",
  complete: "bg-emerald-50 text-emerald-700 ring-emerald-600/20", approved: "bg-emerald-50 text-emerald-700 ring-emerald-600/20",
  running: "bg-emerald-50 text-emerald-700 ring-emerald-600/20", empty: "bg-slate-50 text-slate-600 ring-slate-500/20",
  unresolved: "bg-red-50 text-red-700 ring-red-600/20", error: "bg-red-50 text-red-700 ring-red-600/20",
  failed: "bg-red-50 text-red-700 ring-red-600/20", warning: "bg-amber-50 text-amber-800 ring-amber-600/20",
  needs_review: "bg-amber-50 text-amber-800 ring-amber-600/20", incomplete: "bg-amber-50 text-amber-800 ring-amber-600/20",
  mismatch_requires_confirmation: "bg-amber-50 text-amber-800 ring-amber-600/20", draft: "bg-slate-50 text-slate-600 ring-slate-500/20",
  exited: "bg-slate-100 text-slate-600 ring-slate-500/20", progress: "bg-indigo-50 text-indigo-700 ring-indigo-600/20",
};

export function Badge({ children, tone }: { children: ReactNode; tone?: string }) {
  const key = tone ?? (typeof children === "string" ? children : "");
  return (
    <span className={cx("inline-flex items-center whitespace-nowrap rounded-md px-1.5 py-0.5 text-xs font-medium ring-1 ring-inset",
      BADGE[key] ?? "bg-slate-50 text-slate-600 ring-slate-500/20")}>
      {children}
    </span>
  );
}

export function ErrorBanner({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <div role="alert" className="mb-3 flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800">
      <Icon name="alert" className="mt-0.5 text-red-500" />
      <span>{errorMessage(error)}</span>
    </div>
  );
}

const NOTICE = {
  info: { box: "border-sky-200 bg-sky-50 text-sky-900", icon: "info", iconCls: "text-sky-500" },
  warn: { box: "border-amber-200 bg-amber-50 text-amber-900", icon: "alert", iconCls: "text-amber-500" },
  success: { box: "border-emerald-200 bg-emerald-50 text-emerald-900", icon: "check", iconCls: "text-emerald-600" },
};

export function Notice({ children, tone = "info" }: { children: ReactNode; tone?: "info" | "warn" | "success" }) {
  const t = NOTICE[tone];
  return (
    <div className={cx("mb-3 flex items-start gap-2 rounded-lg border px-3 py-2 text-sm", t.box)}>
      <Icon name={t.icon} className={cx("mt-0.5", t.iconCls)} />
      <div className="min-w-0 flex-1">{children}</div>
    </div>
  );
}

export function Spinner() {
  return <span className="inline-block h-4 w-4 animate-spin rounded-full border-2 border-slate-200 border-t-indigo-600" aria-label="loading" />;
}

// ---------------------------------------------------------------------------------- forms
export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="block text-sm">
      <span className="mb-1 block font-medium text-slate-700">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-slate-500">{hint}</span>}
    </label>
  );
}

export const inputCls = "w-full rounded-md border-0 bg-white px-2.5 py-1.5 text-sm text-slate-900 shadow-sm ring-1 ring-inset " +
  "ring-slate-300 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-inset focus:ring-indigo-500 " +
  "disabled:bg-slate-50 disabled:text-slate-500";

/** inputCls with a fixed width (appending "w-36" to inputCls loses to its w-full in the generated CSS). */
export const inputSized = (width: string) => inputCls.replace("w-full", width);

/**
 * Copy text to the clipboard. `navigator.clipboard` exists only on secure pages (HTTPS or localhost); the platform
 * is often opened over plain HTTP on an IP address, so fall back to a hidden textarea and `execCommand("copy")`.
 * Resolves to false when the browser refuses both, so the caller can ask the user to press Ctrl+C.
 */
export async function copyText(text: string): Promise<boolean> {
  if (window.isSecureContext && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch { /* fall through to the legacy path */ }
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.top = "0";
  ta.style.left = "0";
  ta.style.opacity = "0";
  // Inside a modal dialog, focus is trapped in the dialog: append the textarea there or it cannot be selected.
  const host = (document.activeElement?.closest("dialog, [role=dialog]") as HTMLElement | null) ?? document.body;
  host.appendChild(ta);
  const previous = document.activeElement as HTMLElement | null;
  ta.focus();
  ta.select();
  ta.setSelectionRange(0, text.length);
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  host.removeChild(ta);
  previous?.focus?.();
  return ok;
}

// --------------------------------------------------------------------------------- tables
export function Table({ head, children, empty }: { head: ReactNode[]; children: ReactNode; empty?: string }) {
  const hasRows = Array.isArray(children) ? children.length > 0 : !!children;
  return (
    <div className="overflow-x-auto rounded-lg border border-slate-200">
      <table className="min-w-full text-left text-sm">
        <thead className="bg-slate-50 text-xs font-medium uppercase tracking-wide text-slate-500">
          <tr>{head.map((h, i) => <th key={i} className="px-3 py-2.5 font-medium">{h}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-slate-100 bg-white [&_td]:px-3 [&_tr:hover]:bg-slate-50/70">
          {hasRows ? children : (
            <tr><td colSpan={head.length} className="px-3 py-8 text-center text-slate-500">{empty ?? "Nothing to show"}</td></tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

// ---------------------------------------------------------------------------------- dialog
export function Modal({ title, onClose, children, wide, description }: {
  title: string; onClose: () => void; children: ReactNode; wide?: boolean; description?: ReactNode;
}) {
  const panel = useRef<HTMLDivElement>(null);
  const close = useRef(onClose);
  close.current = onClose;  // callers pass inline handlers; keep the effect mount-only so focus is not stolen
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") close.current(); };
    document.addEventListener("keydown", onKey);
    const overflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    if (!panel.current?.contains(document.activeElement)) panel.current?.focus();
    return () => { document.removeEventListener("keydown", onKey); document.body.style.overflow = overflow; };
  }, []);
  return (
    <div className="fixed inset-0 z-40 flex items-start justify-center overflow-y-auto bg-slate-900/50 p-4 backdrop-blur-[2px] sm:p-8"
      role="dialog" aria-modal="true" aria-label={title}
      onMouseDown={(e) => { if (e.target === e.currentTarget) close.current(); }}>
      <div ref={panel} tabIndex={-1}
        className={cx("w-full rounded-xl bg-white shadow-2xl ring-1 ring-slate-900/5 focus:outline-none", wide ? "max-w-6xl" : "max-w-xl")}>
        <header className="flex items-start justify-between gap-4 border-b border-slate-100 px-5 py-4">
          <div>
            <h3 className="text-base font-semibold text-slate-900">{title}</h3>
            {description && <p className="mt-0.5 text-sm text-slate-500">{description}</p>}
          </div>
          <button onClick={onClose} className="rounded-md p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700" aria-label="close">
            <Icon name="x" />
          </button>
        </header>
        <div className="p-5">{children}</div>
      </div>
    </div>
  );
}

/** Masked values come pre-masked from the API; this only renders them distinctly. */
export function Value({ value, sensitive }: { value: string | null; sensitive?: boolean }) {
  if (value === null) return <span className="italic text-slate-400">unset</span>;
  if (value === "") return <span className="italic text-slate-400">(empty)</span>;
  return <code className={cx("rounded px-1 py-0.5 text-xs", sensitive ? "bg-slate-800 text-slate-100" : "bg-slate-100 text-slate-800")}>{value}</code>;
}

export function Tabs<T extends string>({ tabs, active, onChange }: {
  tabs: { id: T; label: string; count?: number }[]; active: T; onChange: (t: T) => void;
}) {
  return (
    <nav className="scrollbar-thin -mx-1 mb-5 flex gap-1 overflow-x-auto border-b border-slate-200 px-1">
      {tabs.map((t) => (
        <button key={t.id} onClick={() => onChange(t.id)} aria-current={active === t.id ? "page" : undefined}
          className={cx("-mb-px whitespace-nowrap border-b-2 px-3 pb-2.5 pt-1.5 text-sm transition-colors",
            active === t.id ? "border-indigo-600 font-semibold text-indigo-700"
              : "border-transparent font-medium text-slate-500 hover:border-slate-300 hover:text-slate-800")}>
          {t.label}
          {t.count !== undefined && (
            <span className="ml-1.5 rounded-full bg-slate-100 px-1.5 text-xs font-medium text-slate-600">{t.count}</span>
          )}
        </button>
      ))}
    </nav>
  );
}

/** Load data with loading/error state and a reload function. */
export function useLoad<T>(loader: () => Promise<T>, deps: unknown[]) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const load = useCallback(loader, deps);
  const reload = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await load());
    } catch (e) {
      setError(e);
    } finally {
      setLoading(false);
    }
  }, [load]);
  useEffect(() => {
    void reload();
  }, [reload]);
  return { data, error, loading, reload, setData };
}

/** Wrap an async action with busy/error state. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const run = useCallback(async <T,>(fn: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true);
    setError(null);
    try {
      return await fn();
    } catch (e) {
      setError(e);
      return undefined;
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, run, setError };
}


// ------------------------------------------------------------------------------- wizard bits
/** Numbered steps joined by a line: done (check), current (ring), upcoming (grey). */
export function Stepper({ steps, current, onSelect }: {
  steps: string[]; current: number; onSelect?: (i: number) => void;
}) {
  return (
    <ol className="flex items-start" aria-label="Progress">
      {steps.map((label, i) => {
        const done = i < current;
        const active = i === current;
        const clickable = done && !!onSelect;
        return (
          <li key={label} aria-current={active ? "step" : undefined} className="relative flex flex-1 flex-col items-center text-center">
            {i > 0 && <span aria-hidden className={cx("absolute right-1/2 top-4 h-0.5 w-full -translate-y-1/2",
              i <= current ? "bg-indigo-500" : "bg-slate-200")} />}
            <button type="button" disabled={!clickable} onClick={() => onSelect?.(i)} aria-label={`Step ${i + 1}: ${label}`}
              className={cx("relative z-10 flex h-8 w-8 items-center justify-center rounded-full text-sm font-semibold ring-2 transition-colors",
                done ? "bg-indigo-600 text-white ring-indigo-600" : active ? "bg-white text-indigo-700 ring-indigo-600"
                  : "bg-white text-slate-400 ring-slate-200", clickable && "hover:bg-indigo-500")}>
              {done ? <Icon name="check" /> : i + 1}
            </button>
            <span className={cx("mt-2 max-w-[7rem] text-xs font-medium leading-tight",
              active ? "text-indigo-700" : done ? "text-slate-700" : "text-slate-400")}>{label}</span>
          </li>
        );
      })}
    </ol>
  );
}

/** Circular 0-100 score. Colour follows the value: green >= 80, amber >= 50, red below. */
export function ScoreRing({ score, label = "Compatibility score", size = 128 }: { score: number; label?: string; size?: number }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  const v = Math.max(0, Math.min(100, Math.round(score)));
  const color = v >= 80 ? "#059669" : v >= 50 ? "#d97706" : "#dc2626";
  return (
    <div className="relative shrink-0" style={{ width: size, height: size }} role="img" aria-label={`${label}: ${v} out of 100`}>
      <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
        <circle cx="60" cy="60" r={r} fill="none" stroke="#e2e8f0" strokeWidth="10" />
        <circle cx="60" cy="60" r={r} fill="none" stroke={color} strokeWidth="10" strokeLinecap="round"
          strokeDasharray={`${(v / 100) * c} ${c}`} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-2xl font-semibold tabular-nums text-slate-900">{v}<span className="text-sm font-medium text-slate-400"> / 100</span></span>
        <span className="mt-0.5 max-w-[60%] text-center text-[9px] font-medium uppercase leading-tight tracking-wide text-slate-500">{label}</span>
      </div>
    </div>
  );
}

/** Coloured status dot (healthy / warning / error / unknown). */
export function StatusDot({ tone }: { tone: "ok" | "warn" | "bad" | "unknown" }) {
  const c = { ok: "bg-emerald-500", warn: "bg-amber-500", bad: "bg-red-500", unknown: "bg-slate-300" }[tone];
  return <span aria-hidden className={cx("inline-block h-2.5 w-2.5 shrink-0 rounded-full", c)} />;
}
