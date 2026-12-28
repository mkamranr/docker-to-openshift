/** Validation report (schema, references, security policy), approval with four-eyes, migration package (spec §18). */
import { FormEvent, ReactNode, useMemo, useState } from "react";
import { useAuth } from "../../app/auth";
import {
  Badge, Button, cx, EmptyState, ErrorBanner, Field, Icon, inputCls, Modal, Notice, Spinner, StatTile, useAction, useLoad,
} from "../../components/ui";
import { api, download } from "../../services/api";
import type { Migration, ValidationIssue, ValidationReport } from "../../services/types";

const VALIDATABLE = ["MANIFESTS_GENERATED", "VALIDATED", "AWAITING_APPROVAL"];
type Category = "all" | "schema" | "security";
type Severity = "all" | "error" | "warning" | "info";

export function ValidationPanel({ migration, canRun, onChanged }: {
  migration: Migration; canRun: boolean; onChanged: () => void;
}) {
  const version = migration.latest_manifest_version;
  const report = useLoad(async () => {
    if (!version) return null;
    try {
      return await api.get<{ report: ValidationReport; validated_at: string | null }>(
        `/migrations/${migration.id}/manifests/${version}/validation`);
    } catch {
      return null;  // not validated yet
    }
  }, [migration.id, version, migration.latest_validation?.validated_at]);
  const action = useAction();
  const [category, setCategory] = useState<Category>("all");
  const [severity, setSeverity] = useState<Severity>("all");

  const run = async () => {
    const r = await action.run(() => api.post<{ report: ValidationReport }>(`/migrations/${migration.id}/validate`));
    if (r) void report.reload();
    onChanged();
  };

  const data = report.data?.report;
  const issues = useMemo(() => {
    if (!data) return [];
    const all: (ValidationIssue & { category: Category })[] = [
      ...data.schema.issues.map((i) => ({ ...i, category: "schema" as Category })),
      ...data.security.issues.map((i) => ({ ...i, category: "security" as Category })),
    ];
    return all.filter((i) => (category === "all" || i.category === category) && (severity === "all" || i.severity === severity));
  }, [data, category, severity]);

  const enabled = canRun && VALIDATABLE.includes(migration.state) && migration.manifests_current;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        {canRun && (
          <Button disabled={!enabled || action.busy} onClick={() => void run()}>
            <Icon name="shield" />{data ? "Re-run validation" : "Validate manifests"}
          </Button>
        )}
        {action.busy && <Spinner />}
        {!VALIDATABLE.includes(migration.state) && (
          <span className="text-xs text-slate-500">Available after manifests are generated for the current plan.</span>
        )}
        {VALIDATABLE.includes(migration.state) && !migration.manifests_current && (
          <span className="text-xs text-amber-700">The plan changed — regenerate the manifests first.</span>
        )}
      </div>
      <ErrorBanner error={action.error} />
      {report.loading && !report.data ? <Spinner /> : !data ? (
        <EmptyState icon="shield" title={version ? `Manifest set v${version} has not been validated` : "No manifests yet"}>
          Validation checks every manifest against the built-in Kubernetes/OpenShift structure, cross-references
          (selectors, ports, ConfigMaps, Secrets, PVCs) and the OpenShift <code>restricted-v2</code> security policy — offline.
        </EmptyState>
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4" data-testid="validation-summary">
            <StatTile label="Result" value={data.passed ? "Passed" : "Failed"} tone={data.passed ? "ok" : "bad"}
              hint={`manifest set v${version}${report.data?.validated_at ? ` · ${new Date(report.data.validated_at).toLocaleString()}` : ""}`} />
            <StatTile label="Errors" value={data.summary.errors} tone={data.summary.errors ? "bad" : "neutral"} hint="block approval" />
            <StatTile label="Warnings" value={data.summary.warnings} tone={data.summary.warnings ? "warn" : "neutral"} hint="review before approval" />
            <StatTile label="Resources" value={data.summary.resources} hint={`${data.summary.info} note(s)`} />
          </div>
          <div className="flex flex-wrap gap-x-6 gap-y-1 text-xs text-slate-600">
            <span><strong>Schema:</strong> {data.schema.engines.join(" + ")}
              {data.schema.engines.length === 1 && " (built-in structural schema; kubeconform not configured)"}</span>
            <span><strong>Policy:</strong> OpenShift {data.security.policy}</span>
            <span><strong>Cluster dry run:</strong> {data.cluster.status.replace("_", " ")}</span>
          </div>
          {data.cluster.status === "not_configured" && <Notice>{data.cluster.message}</Notice>}
          <div className="flex flex-wrap items-center gap-2">
            <Segmented value={category} onChange={setCategory} label="Category"
              options={[["all", "All"], ["schema", "Schema & references"], ["security", "Security"]]} />
            <Segmented value={severity} onChange={setSeverity} label="Severity"
              options={[["all", "Any"], ["error", "Errors"], ["warning", "Warnings"], ["info", "Notes"]]} />
          </div>
          {issues.length === 0 ? (
            <p className="rounded-lg border border-slate-200 bg-white px-4 py-6 text-center text-sm text-slate-500">
              No {severity === "all" ? "" : `${severity} `}issues in this view.
            </p>
          ) : (
            <ul className="divide-y divide-slate-100 overflow-hidden rounded-lg border border-slate-200 bg-white" data-testid="validation-issues">
              {issues.map((i, n) => (
                <li key={n} className="flex items-start gap-3 px-4 py-2.5 text-sm">
                  <Badge tone={i.severity}>{i.severity}</Badge>
                  <div className="min-w-0 flex-1">
                    <div className="text-slate-800">{i.message}</div>
                    <div className="mt-0.5 flex flex-wrap gap-x-3 text-xs text-slate-500">
                      <code>{i.rule}</code>
                      <span>{i.file}</span>
                      {i.kind && <span>{i.kind}{i.name ? `/${i.name}` : ""}</span>}
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </div>
  );
}

function Segmented<T extends string>({ value, onChange, options, label }: {
  value: T; onChange: (v: T) => void; options: [T, string][]; label: string;
}) {
  return (
    <div className="inline-flex rounded-md bg-slate-100 p-0.5 text-xs font-medium" role="group" aria-label={label}>
      {options.map(([v, l]) => (
        <button key={v} type="button" onClick={() => onChange(v)} aria-pressed={value === v}
          className={cx("rounded px-2.5 py-1", value === v ? "bg-white text-slate-900 shadow-sm" : "text-slate-600 hover:text-slate-900")}>
          {l}
        </button>
      ))}
    </div>
  );
}

// -------------------------------------------------------------------------------- approval
type Decision = "submit" | "approve" | "reject" | "withdraw";

export function ApprovalPanel({ migration, onUpdated }: { migration: Migration; onUpdated: (m: Migration) => void }) {
  const { can, user } = useAuth();
  const action = useAction();
  const [dialog, setDialog] = useState<Decision | null>(null);
  const [downloaded, setDownloaded] = useState<{ name: string; sha256: string | null } | null>(null);
  const a = migration.approval;
  const pending = migration.state === "AWAITING_APPROVAL";
  const mine = pending && a?.submitted_by === user?.username;
  const validated = !!migration.latest_validation?.passed;

  const decide = async (kind: Decision, text: string) => {
    const body = kind === "submit" ? { comment: text || null } : { reason: text };
    const r = await action.run(() => api.post<Migration>(`/migrations/${migration.id}/${kind}`, body));
    if (r) { onUpdated(r); setDialog(null); }
  };
  const getPackage = async () => {
    const r = await action.run(() => download(`/migrations/${migration.id}/package`));
    if (!r) return;
    const url = URL.createObjectURL(r.blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = r.filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setDownloaded({ name: r.filename, sha256: r.sha256 });
  };

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <section className="rounded-lg border border-slate-200 bg-white p-5">
        <h4 className="flex items-center gap-2 text-sm font-semibold text-slate-900"><Icon name="check" />Approval</h4>
        <p className="mt-1 text-xs text-slate-500">
          Approval binds to one validated manifest digest. The submitter cannot approve their own request; any plan,
          environment or snapshot change withdraws a pending request.
        </p>
        <div className="mt-3"><ErrorBanner error={action.error} /></div>
        <dl className="mt-2 space-y-2 text-sm" data-testid="approval-status">
          <Row label="State"><Badge tone={migration.state === "APPROVED" ? "approved" : pending ? "needs_review" : "draft"}>
            {migration.state.toLowerCase().replace(/_/g, " ")}</Badge></Row>
          {a && (
            <>
              <Row label="Submitted">{a.submitted_by} · {new Date(a.submitted_at).toLocaleString()} · manifest set v{a.manifest_version}</Row>
              <Row label="Digest"><code className="text-xs" title={a.digest}>{a.digest.slice(0, 16)}…</code></Row>
              {a.comment && <Row label="Comment">{a.comment}</Row>}
              {a.decision && (
                <Row label="Decision">
                  <Badge tone={a.decision === "approved" ? "approved" : a.decision === "rejected" ? "failed" : "exited"}>{a.decision}</Badge>
                  {" "}{a.decided_by ?? "system"}{a.decided_at && ` · ${new Date(a.decided_at).toLocaleString()}`}
                  {a.reason && <div className="mt-0.5 text-xs text-slate-600">{a.reason}</div>}
                </Row>
              )}
            </>
          )}
        </dl>
        <div className="mt-4 flex flex-wrap gap-2 border-t border-slate-100 pt-4">
          {can("project:write") && migration.state === "VALIDATED" && (
            <Button onClick={() => setDialog("submit")} disabled={action.busy}>Submit for approval</Button>
          )}
          {can("migration:approve") && pending && (
            <>
              <Button onClick={() => setDialog("approve")} disabled={action.busy || mine}
                title={mine ? "You submitted this request; another reviewer must approve it" : undefined}>Approve</Button>
              <Button variant="danger" onClick={() => setDialog("reject")} disabled={action.busy}>Reject</Button>
            </>
          )}
          {can("project:write") && pending && (
            <Button variant="secondary" onClick={() => setDialog("withdraw")} disabled={action.busy}>Withdraw</Button>
          )}
          {!validated && migration.state !== "APPROVED" && (
            <span className="self-center text-xs text-slate-500">Validate the current manifests to submit them for approval.</span>
          )}
          {mine && can("migration:approve") && (
            <span className="self-center text-xs text-amber-700">Four-eyes: another reviewer must approve your request.</span>
          )}
        </div>
      </section>

      <section className="rounded-lg border border-slate-200 bg-white p-5">
        <h4 className="flex items-center gap-2 text-sm font-semibold text-slate-900"><Icon name="download" />Migration package</h4>
        <p className="mt-1 text-xs text-slate-500">
          Self-contained archive for manual execution: manifests, Secret templates (placeholders only), source metadata,
          application model, image transfer list, validation reports and scripts (preflight, image copy, dry run, deploy,
          verify, rollback). It never contains credentials or raw Compose/.env files.
        </p>
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <Button variant={migration.state === "APPROVED" ? "primary" : "secondary"} disabled={action.busy || !migration.latest_validation}
            onClick={() => void getPackage()}>
            <Icon name="download" />Download package{migration.latest_manifest_version ? ` (v${migration.latest_manifest_version})` : ""}
          </Button>
          {migration.state !== "APPROVED" && migration.latest_validation && (
            <Badge tone="needs_review">not approved — review copy</Badge>
          )}
        </div>
        {!migration.latest_validation && <p className="mt-2 text-xs text-slate-500">Available once the manifests are validated.</p>}
        {downloaded && (
          <div className="mt-3">
            <Notice tone="success">
              Downloaded <code>{downloaded.name}</code>{downloaded.sha256 && <> · sha256 <code className="break-all">{downloaded.sha256}</code></>}.
              After extracting, verify with <code>sha256sum -c SHA256SUMS</code>.
            </Notice>
          </div>
        )}
        <p className="mt-3 text-xs text-slate-500">
          The scripts are generated and syntax-checked; they have not been run against a live cluster by the platform.
        </p>
      </section>

      {dialog && <DecisionDialog kind={dialog} busy={action.busy} onClose={() => setDialog(null)}
        onSubmit={(text) => void decide(dialog, text)} />}
    </div>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[6.5rem_1fr] gap-2">
      <dt className="text-xs font-medium uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className="text-slate-800">{children}</dd>
    </div>
  );
}

const DIALOG: Record<Decision, { title: string; label: string; button: string; optional?: boolean }> = {
  submit: { title: "Submit for approval", label: "Comment for the reviewer", button: "Submit", optional: true },
  approve: { title: "Approve migration", label: "Reason", button: "Approve" },
  reject: { title: "Reject migration", label: "Reason", button: "Reject" },
  withdraw: { title: "Withdraw approval request", label: "Reason", button: "Withdraw" },
};

function DecisionDialog({ kind, busy, onClose, onSubmit }: {
  kind: Decision; busy: boolean; onClose: () => void; onSubmit: (text: string) => void;
}) {
  const d = DIALOG[kind];
  const [text, setText] = useState("");
  const valid = d.optional || text.trim().length >= 3;
  const submit = (e: FormEvent) => { e.preventDefault(); if (valid) onSubmit(text.trim()); };
  return (
    <Modal title={d.title} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <Field label={d.label} hint={d.optional ? "optional" : "required, recorded in the audit log"}>
          <textarea className={inputCls} rows={3} value={text} onChange={(e) => setText(e.target.value)} autoFocus />
        </Field>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
          <Button type="submit" variant={kind === "reject" ? "danger" : "primary"} disabled={!valid || busy}>{d.button}</Button>
        </div>
      </form>
    </Modal>
  );
}
