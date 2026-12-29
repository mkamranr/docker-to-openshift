/** Home: what is connected, what has been discovered, where the migrations are, and what needs attention. */
import { Link } from "react-router-dom";
import { useAuth } from "../app/auth";
import { Badge, Button, Card, cx, EmptyState, ErrorBanner, Icon, PageHeader, Spinner, StatusDot, useLoad } from "../components/ui";
import { api } from "../services/api";

export interface Dashboard {
  stats: { servers: number; servers_healthy: number; discovered_containers: number; migrations: number; ready: number;
    blockers: number; attention: number };
  pipeline: { key: string; label: string; count: number }[];
  activity: { id: string; at: string; user: string | null; action: string; kind: string; text: string }[];
  servers: { id: string; name: string; host: string; health: "healthy" | "unknown" | "error"; last_test_message: string | null;
    last_discovery_at: string | null; containers: number }[];
  recent_migrations: { id: string; name: string; state: string; project_id: string; namespace: string | null }[];
  can_see_servers: boolean;
}

const STAT_TONE = {
  indigo: "bg-indigo-50 text-indigo-600", violet: "bg-violet-50 text-violet-600",
  emerald: "bg-emerald-50 text-emerald-600", red: "bg-red-50 text-red-600", slate: "bg-slate-100 text-slate-500",
};

function Stat({ icon, tone, value, label, hint, to }: {
  icon: string; tone: keyof typeof STAT_TONE; value: number; label: string; hint?: string; to?: string;
}) {
  const body = (
    <div className="h-full rounded-xl border border-slate-200 bg-white p-4 shadow-card transition-shadow hover:shadow-md">
      <span className={cx("flex h-10 w-10 items-center justify-center rounded-lg", STAT_TONE[tone])}><Icon name={icon} className="h-5 w-5" /></span>
      <div className="mt-3 text-3xl font-semibold tabular-nums text-slate-900">{value}</div>
      <div className="text-sm font-medium text-slate-600">{label}</div>
      {hint && <div className="mt-1 text-xs text-slate-500">{hint}</div>}
    </div>
  );
  return to ? <Link to={to} className="block">{body}</Link> : body;
}

const time = (iso: string) => {
  const d = new Date(iso);
  const today = new Date().toDateString() === d.toDateString();
  return today ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
    : d.toLocaleDateString([], { month: "short", day: "numeric" });
};

const KIND_DOT: Record<string, string> = {
  source_server: "bg-sky-500", quick_migration: "bg-indigo-500", migration: "bg-violet-500", project: "bg-emerald-500",
};

export function DashboardPage() {
  const { can } = useAuth();
  const d = useLoad(() => api.get<Dashboard>("/dashboard"), []);
  const data = d.data;

  return (
    <div className="space-y-5">
      <PageHeader title="Dashboard" description="Overview of your Docker to OpenShift migration environment"
        actions={<>
          <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-50 px-2.5 py-1 text-xs font-medium text-emerald-700 ring-1 ring-inset ring-emerald-600/20">
            <StatusDot tone="ok" />Online
          </span>
          <Button variant="secondary" aria-label="Refresh" onClick={() => void d.reload()} disabled={d.loading}><Icon name="refresh" /></Button>
          {can("source_server:discover") && <Link to="/migrate"><Button><Icon name="plus" />New migration</Button></Link>}
        </>} />
      <ErrorBanner error={d.error} />
      {!data ? (d.loading ? <Spinner /> : null) : (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            {data.can_see_servers && (
              <Stat icon="server" tone="indigo" value={data.stats.servers} label="Docker servers" to="/source-servers"
                hint={data.stats.servers ? `${data.stats.servers_healthy} healthy` : "add your first server"} />
            )}
            {data.can_see_servers && (
              <Stat icon="cube" tone="violet" value={data.stats.discovered_containers} label="Discovered containers" to="/source-servers"
                hint="not yet in a migration" />
            )}
            <Stat icon="check" tone="emerald" value={data.stats.ready} label="Migration-ready workloads"
              hint={data.stats.migrations ? `of ${data.stats.migrations} migration(s): validated or further` : "no migrations yet"} />
            <Stat icon="alert" tone={data.stats.blockers ? "red" : "slate"} value={data.stats.blockers} label="Blockers"
              hint={data.stats.blockers ? "open critical/high findings" : "nothing blocking"} />
          </div>

          <Pipeline data={data} />

          <div className={cx("grid gap-5", data.can_see_servers && "lg:grid-cols-2")}>
            <Card title="Recent activity">
              {data.activity.length === 0 ? <p className="text-sm text-slate-500">No activity yet.</p> : (
                <ol className="relative space-y-4 border-l border-slate-200 pl-5">
                  {data.activity.map((a) => (
                    <li key={a.id} className="relative">
                      <span aria-hidden className={cx("absolute -left-[25px] top-1 h-2.5 w-2.5 rounded-full ring-4 ring-white",
                        KIND_DOT[a.kind] ?? "bg-slate-400")} />
                      <div className="flex gap-3 text-sm">
                        <time className="w-16 shrink-0 text-xs tabular-nums text-slate-500" dateTime={a.at}>{time(a.at)}</time>
                        <div className="min-w-0 text-slate-700">
                          {a.user && <span className="font-medium text-slate-900">{a.user} </span>}{a.text}
                        </div>
                      </div>
                    </li>
                  ))}
                </ol>
              )}
            </Card>
            {data.can_see_servers && (
              <Card title="Server health" actions={<Link className="text-xs font-medium text-indigo-600 hover:underline" to="/source-servers">View all →</Link>}>
                {data.servers.length === 0 ? (
                  <EmptyState icon="server" title="No Docker servers yet"
                    action={can("source_server:manage") && <Link to="/source-servers"><Button><Icon name="plus" />Add server</Button></Link>}>
                    One command on each server connects it to the platform.
                  </EmptyState>
                ) : (
                  <ul className="divide-y divide-slate-100">
                    {data.servers.map((s) => (
                      <li key={s.id} className="flex items-center gap-3 py-2.5">
                        <span className={cx("flex h-7 w-7 items-center justify-center rounded-full",
                          s.health === "healthy" ? "bg-emerald-50 text-emerald-600" : s.health === "error" ? "bg-red-50 text-red-600" : "bg-slate-100 text-slate-400")}>
                          <Icon name={s.health === "healthy" ? "check" : s.health === "error" ? "alert" : "clock"} />
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-sm font-medium text-slate-900">{s.name}</div>
                          <div className="truncate text-xs text-slate-500" title={s.last_test_message ?? undefined}>
                            {s.host} · {s.containers} container(s)
                            {s.last_discovery_at ? ` · discovered ${time(s.last_discovery_at)}` : " · not discovered yet"}
                          </div>
                        </div>
                        <Badge tone={s.health === "healthy" ? "ok" : s.health === "error" ? "failed" : "draft"}>
                          {s.health === "healthy" ? "Healthy" : s.health === "error" ? "Error" : "Not checked"}
                        </Badge>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
            )}
          </div>

          {data.recent_migrations.length > 0 && (
            <Card title="Recent migrations" padded={false}>
              <ul className="divide-y divide-slate-100">
                {data.recent_migrations.map((m) => (
                  <li key={m.id}>
                    <Link to={`/projects/${m.project_id}`} className="flex items-center gap-3 px-5 py-2.5 text-sm hover:bg-slate-50">
                      <Icon name="cube" className="text-slate-400" />
                      <span className="font-medium text-slate-900">{m.name}</span>
                      {m.namespace && <code className="text-xs text-slate-500">{m.namespace}</code>}
                      <span className="ml-auto"><Badge tone={stateTone(m.state)}>{m.state.replace(/_/g, " ").toLowerCase()}</Badge></span>
                      <Icon name="chevronRight" className="text-slate-300" />
                    </Link>
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </>
      )}
    </div>
  );
}

function stateTone(state: string) {
  if (["VALIDATED", "APPROVED", "COMPLETED", "AWAITING_APPROVAL"].includes(state)) return "ok";
  if (["BLOCKED", "FAILED", "ROLLBACK_PENDING"].includes(state)) return "failed";
  return "progress";
}

function Pipeline({ data }: { data: Dashboard }) {
  const total = data.stats.migrations;
  const pct = total ? Math.round((100 * data.stats.ready) / total) : 0;
  return (
    <Card title="Migration pipeline" subtitle="Where your applications are, from discovery to OpenShift"
      actions={<Link className="text-xs font-medium text-indigo-600 hover:underline" to="/projects">View details →</Link>}>
      <ol className="flex items-start" aria-label="Migration pipeline">
        {data.pipeline.map((s, i) => {
          const reached = s.count > 0;
          return (
            <li key={s.key} className="relative flex flex-1 flex-col items-center text-center">
              {i > 0 && <span aria-hidden className={cx("absolute right-1/2 top-5 h-0.5 w-full -translate-y-1/2",
                reached ? "bg-emerald-400" : "bg-slate-200")} />}
              <span className={cx("relative z-10 flex h-10 w-10 items-center justify-center rounded-full text-sm font-semibold tabular-nums ring-2",
                reached ? "bg-emerald-500 text-white ring-emerald-500" : "bg-white text-slate-400 ring-slate-200")}>{s.count}</span>
              <span className="mt-2 text-xs font-medium text-slate-700">{s.label}</span>
              <span className="text-[11px] text-slate-400">{s.key === "discovered" ? "containers" : s.count === 1 ? "migration" : "migrations"}</span>
            </li>
          );
        })}
      </ol>
      {data.stats.attention > 0 && (
        <p className="mt-4 text-sm text-red-700"><Icon name="alert" className="mr-1 inline" />{data.stats.attention} migration(s) blocked or failed.</p>
      )}
      <div className="mt-5 flex items-center gap-3">
        <div className="h-2 flex-1 overflow-hidden rounded-full bg-slate-100" role="progressbar" aria-valuenow={pct} aria-valuemin={0}
          aria-valuemax={100} aria-label="Migrations ready">
          <div className="h-full rounded-full bg-indigo-600 transition-all" style={{ width: `${pct}%` }} />
        </div>
        <span className="w-24 text-right text-sm font-semibold tabular-nums text-indigo-700">{pct}% ready</span>
      </div>
    </Card>
  );
}
