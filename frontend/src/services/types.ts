export type Role =
  | "platform_admin"
  | "migration_engineer"
  | "reviewer"
  | "deployment_operator"
  | "auditor"
  | "viewer";

export interface User {
  id: string;
  username: string;
  display_name: string | null;
  role: Role;
  is_active: boolean;
  /** "local" = platform password; "ad" = Active Directory (password managed in AD, never stored here). */
  auth_source?: "local" | "ad";
  last_login_at?: string | null;
  created_at?: string | null;
}

export type DirectorySecurity = "ldaps" | "starttls" | "plain";

export interface DirectorySettings {
  enabled: boolean;
  hosts: string[];
  port: number | null;
  effective_port: number;
  security: DirectorySecurity;
  allow_plain: boolean;
  ca_cert_pem: string | null;
  domain: string;
  netbios: string | null;
  base_dn: string | null;
  search_base: string | null;
  default_role: Role;
  timeout_seconds: number;
  problems: string[];
  updated_at: string | null;
  updated_by: string | null;
}

export interface DirectoryTestResult {
  ok: boolean;
  code?: string;
  message: string;
  user?: { username: string; display_name: string | null; email: string | null };
}

export interface Project {
  id: string;
  name: string;
  description: string | null;
  created_at: string;
  updated_at: string;
  archived_at: string | null;
}

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface SourceFile {
  id: string;
  path: string;
  version: number;
  is_current: boolean;
  sha256: string;
  size: number;
  role: "compose" | "env" | "inspect" | "other" | "unassigned";
  suggested_role: string | null;
  logical_name: string | null;
  origin: string;
  created_at: string;
}

export interface Invocation {
  id: string;
  project_id: string;
  name: string;
  compose_files: string[];
  project_directory: string | null;
  env_files: string[] | null;
  profiles: string[];
  project_name: string | null;
  overrides: Record<string, { value: string | null; sensitive: boolean }>;
  approval_status: string;
  equivalent_command: string[];
  latest_snapshot_version: number | null;
  source_server_id?: string | null;
}

export interface Finding {
  code: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  message: string;
  source_reference: { file: string | null; line: number | null };
  service: string | null;
  variable: string | null;
}

export interface ResolveResult {
  snapshot_id: string;
  version: number;
  project_name: string;
  services: string[];
  finding_counts: Record<string, number>;
  findings: Finding[];
  files_read: { path: string; sha256: string }[];
}

export interface EnvRow {
  id: string;
  service_name: string | null;
  variable_name: string;
  scope: string;
  source_type: string;
  source_file: string | null;
  source_line: number | null;
  value: string | null;
  raw_value: string | null;
  fingerprint: string | null;
  is_sensitive: boolean;
  sensitivity_source: string;
  is_interpolation: boolean;
  is_effective: boolean;
  resolution_status: string;
  variable_status: string;
  precedence: number;
  overridden_by_definition_id: string | null;
  references: string[];
  note: string | null;
}

export interface ServiceRef {
  id: string;
  name: string;
  enabled: boolean;
  declared_image: string | null;
  has_build: boolean;
  snapshot_version: number;
}

export interface SourceServer {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  has_credential: boolean;
  host_key_fingerprint: string | null;
  allowed_roots: string[];
  use_sudo: boolean;
  enabled: boolean;
  last_test_status: string | null;
  last_test_message: string | null;
  last_discovery_at: string | null;
}

export interface DiscoveredContainer {
  id: string;
  container_id: string;
  name: string;
  state: string | null;
  compose_project: string | null;
  compose_service: string | null;
  compose_working_dir: string | null;
  compose_config_files: string[];
  image_reference: string | null;
  image_id: string | null;
  repo_digests: string[];
  ports: { raw: string }[];
  mounts: { source: string | null; target: string; type: string }[];
  networks: Record<string, string[]>;
  restart_policy: string | null;
  created: string | null;
  started_at: string | null;
  command: string[] | null;
  entrypoint: string[] | null;
  source_host: string | null;
  observed_at: string;
}

export interface ContainerGroup {
  id: string;
  project_id: string;
  name: string;
  source_server_id: string | null;
  container_ids: string[];
  compose_projects: string[];
  invocation_ids: string[];
  target_cluster: string | null;
  target_namespace: string | null;
  mixed_projects_confirmed: boolean;
  notes: string | null;
}

export interface ImageComparisonRow {
  container: string;
  compose_project: string | null;
  service: string | null;
  declared_reference: string | null;
  runtime_reference: string | null;
  runtime_image_id: string | null;
  repo_tags: string[];
  repo_digests: string[];
  local_image_available: boolean;
  status: "match" | "mismatch_requires_confirmation" | "build_without_image_reference" | "no_compose_service";
  note: string;
}

export interface ComposeDiscoveryReport {
  projects: {
    compose_project: string;
    working_dir: string | null;
    config_files: string[];
    files: { path: string; real_path: string | null; status: string; message: string | null }[];
    problems: { code: string; path?: string; message: string | null }[];
    status: "complete" | "incomplete";
    invocation_id: string | null;
    snapshot_version?: number;
  }[];
  unlabelled_containers: string[];
  image_comparison: ImageComparisonRow[];
}

// ---------------------------------------------------------------- Phase 2
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingStatus = "open" | "resolved_pending_validation" | "accepted_risk" | "not_applicable" | "fixed";

export interface CompatibilityFinding {
  id: string;
  invocation_id: string;
  snapshot_version: number;
  rule_id: string;
  title: string;
  category: string;
  severity: Severity;
  component: string;
  source_reference: { file: string | null; line: number | null };
  description: string;
  recommendation: string;
  evidence: Record<string, unknown>;
  auto_fix_allowed: boolean;
  requires_approval: boolean;
  status: FindingStatus;
  resolution_reason: string | null;
  resolved_at: string | null;
  detected: boolean;
  history: { at: string; from: string; to: string; user: string; reason: string | null }[];
  first_seen_at: string | null;
  last_seen_at: string | null;
}

export interface FindingList {
  findings: CompatibilityFinding[];
  severity_counts: Record<string, number>;
  total: number;
}

export interface AnalysisSummary {
  invocation_id: string;
  snapshot_version: number;
  compose_project: string | null;
  services_with_runtime_evidence: string[];
  detected: number;
  new: number;
  reopened: number;
  no_longer_detected: number;
  severity_counts: Record<string, number>;
}

export interface AIStatus {
  ai_enabled: boolean;
  provider_configured: boolean;
  tasks: Record<string, boolean>;
}

export interface AIExplanation {
  ai_generated: true;
  label: string;
  interaction_id: string;
  provider: string;
  model: string | null;
  thinking: { mode: string; request: string };
  warnings: string[];
  suggestion: { explanation: string; risks: string[]; suggested_actions: string[]; confidence: "low" | "medium" | "high" };
}

export type DiffStatus = "match" | "differs" | "declared_only" | "runtime_only" | "unknown";

export interface RuntimeDiff {
  attribute: string;
  declared: unknown;
  observed: unknown;
  status: DiffStatus;
  sensitive: boolean;
  note: string | null;
}

export interface BaselineChoice {
  baseline: "declared" | "runtime";
  reason: string;
  selected_by: string;
  selected_at?: string;
}

export interface RuntimeComparison {
  compose_project: string | null;
  snapshot_version: number;
  unmatched_runtime_containers: string[];
  services: {
    service: string;
    enabled: boolean;
    has_runtime_evidence: boolean;
    has_differences: boolean;
    baseline: BaselineChoice | null;
    baseline_required: boolean;
    containers: {
      container: string;
      state: string | null;
      source_host: string | null;
      observed_at: string | null;
      status_counts: Record<string, number>;
      differences: RuntimeDiff[];
      matching_attributes: string[];
    }[];
  }[];
}

export type ProviderType = "vllm" | "ollama" | "openai_compatible";
export type ApiStyle = "openai" | "ollama_native";
export type ThinkingMode = "auto" | "enabled" | "disabled";
export type ProviderThinkingMode = "inherit" | ThinkingMode;

export interface ThinkingParam {
  location: "body" | "chat_template_kwargs" | "options";
  param: string;
  value: boolean | number | string;
}

export interface ThinkingConfig {
  enabled?: ThinkingParam | null;
  disabled?: ThinkingParam | null;
  fallback?: "fail" | "omit_with_warning";
  notes?: string | null;
}

export interface ThinkingTestResult {
  mode: ThinkingMode;
  note: string;
  request_accepted: boolean;
  code?: string;
  message?: string;
  http_status?: number | null;
  thinking_request?: string;
  parameter?: string | null;
  warning?: string | null;
  reasoning_fields_in_response?: boolean;
}

export interface ConnectionTestResult {
  status: "ok" | "failed";
  code?: string;
  message: string;
  model_listed: boolean | null;
  steps: { step: string; ok: boolean; code?: string; message: string | null; models?: string[]; latency_ms?: number }[];
}

export interface LLMProvider {
  id: string;
  name: string;
  provider_type: ProviderType;
  api_style: ApiStyle;
  base_url: string;
  model: string;
  has_credential: boolean;
  timeout_seconds: number;
  max_tokens: number;
  temperature: number | null;
  top_p: number | null;
  tls_verify: boolean;
  has_ca_cert: boolean;
  structured_output: "none" | "json_object" | "json_schema";
  thinking_mode: ProviderThinkingMode;
  thinking_config: ThinkingConfig;
  thinking_support: Record<"enabled" | "disabled", string>;
  enabled: boolean;
  is_default: boolean;
  last_test: (ConnectionTestResult & { tested_at?: string }) | null;
  last_thinking_tests: Partial<Record<ThinkingMode, ThinkingTestResult & { tested_at?: string }>>;
  adapter_config_id: string;
}

export interface LLMDefaults {
  ai_enabled: boolean;
  default_thinking_mode: ThinkingMode;
  default_provider_id: string | null;
  tasks: Record<string, { label: string; enabled: boolean }>;
}

export interface AIInteraction {
  id: string;
  project_id: string | null;
  provider_id: string | null;
  task: string;
  target_type: string | null;
  target_id: string | null;
  model: string | null;
  adapter_config_id: string;
  thinking_mode: string;
  thinking_request: string | null;
  status: string;
  error_code: string | null;
  error_message: string | null;
  latency_ms: number | null;
  output: unknown;
  created_at: string | null;
}

// ---------------------------------------------------------------- jobs
export type JobStatus = "queued" | "running" | "succeeded" | "failed" | "cancelled";

export interface Job {
  id: string;
  type: string;
  title: string;
  project_id: string | null;
  source_server_id: string | null;
  params: Record<string, unknown>;
  status: JobStatus;
  progress: number;
  message: string | null;
  result: any;
  error_code: string | null;
  error_message: string | null;
  attempts: number;
  cancel_requested: boolean;
  retry_of: string | null;
  created_by: string | null;
  created_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  retryable: boolean;
  deduplicated?: boolean;
}

export interface JobEvent {
  id: number;
  at: string | null;
  kind: "status" | "progress" | "log";
  level: "info" | "warning" | "error";
  message: string;
  progress: number | null;
  data: Record<string, unknown> | null;
}

export type CheckStatus = "match" | "differences" | "partial" | "unavailable" | "failed";
export type CheckRowStatus = "match" | "differs" | "platform_only" | "cli_only" | "expected_override";

export interface ComposeConfigCheck {
  id: string;
  invocation_id: string;
  snapshot_version: number;
  source_server_id: string | null;
  status: CheckStatus;
  compose_version: string | null;
  created_at: string | null;
  report: {
    code?: string;
    message?: string;
    status?: CheckStatus;
    services?: {
      service: string;
      status: CheckRowStatus;
      note?: string;
      differences: { attribute: string; platform: unknown; cli: unknown; status: CheckRowStatus; sensitive: boolean; note: string | null }[];
      matching_attributes: string[];
    }[];
    differing_services?: string[];
    project_name_mismatch?: { platform: string; cli: string } | null;
    unset_in_connector_environment?: string[];
    platform_overrides_not_applied_by_cli?: string[];
    notes?: string[];
    files?: { path: string; real_path: string }[];
    command?: string[];
  };
}

// ---------------------------------------------------------------- migrations (Phase 3)
export type MigrationState =
  | "DRAFT" | "SOURCE_IMPORTED" | "SOURCE_ANALYZED" | "CONFIGURATION_REVIEW" | "COMPATIBILITY_REVIEW" | "PLAN_READY"
  | "MANIFESTS_GENERATED" | "VALIDATED" | "AWAITING_APPROVAL" | "APPROVED" | "IMAGE_TRANSFER" | "IMAGE_VERIFIED"
  | "DEPLOYING" | "VERIFYING" | "COMPLETED" | "BLOCKED" | "FAILED" | "CANCELLED" | "ROLLBACK_PENDING" | "ROLLED_BACK";

export interface MigrationGate { state: MigrationState; ok: boolean; message: string }
export interface StateHistoryEntry { at: string; from: string; to: string; by: string | null; reason: string }

export interface Migration {
  id: string; project_id: string; invocation_id: string; invocation_name: string | null; name: string;
  state: MigrationState; snapshot_version: number | null; latest_snapshot_version: number | null;
  target_cluster: string | null; target_namespace: string | null; plan_revision: number; has_plan: boolean;
  blocked_reason: string | null; latest_manifest_version: number | null; manifests_current: boolean;
  state_history: StateHistoryEntry[]; gates: MigrationGate[]; created_at: string | null; updated_at: string | null;
  latest_validation?: { manifest_version: number; passed: boolean; summary: ValidationSummary; validated_at: string | null } | null;
  approval?: MigrationApproval | null;
}

export interface MigrationApproval {
  submitted_by: string; submitted_at: string; manifest_version: number; digest: string; comment: string | null;
  decision: "approved" | "rejected" | "withdrawn" | null; decided_by: string | null; decided_at: string | null;
  reason: string | null;
}

export interface ValidationSummary { errors: number; warnings: number; info: number; resources: number }
export interface ValidationIssue {
  severity: "error" | "warning" | "info"; rule: string; file: string; kind: string | null; name: string | null;
  field: string | null; message: string;
}
export interface ValidationReport {
  validator: string; passed: boolean; summary: ValidationSummary;
  schema: { engines: string[]; issues: ValidationIssue[]; kubeconform: { status: string; summary: unknown } | null };
  security: { policy: string; issues: ValidationIssue[] };
  cluster: { status: string; message: string };
  resources: { file: string; kind: string; name: string | null }[];
}

export interface PlanNote { severity: "info" | "warning" | "review"; field: string | null; message: string }
export interface PlanProbe {
  type: "exec" | "http" | "tcp"; command: string[] | null; path: string | null; port: number | string | null;
  period_seconds: number | null; timeout_seconds: number | null; failure_threshold: number | null;
  initial_delay_seconds: number | null; evidence: string;
}
export interface PlanPort { name: string; port: number; target_port: number; protocol: "TCP" | "UDP" | "SCTP" }
export interface PlanRoute {
  enabled: boolean; port_name: string | null; host: string | null; path: string | null;
  tls_termination: "edge" | "reencrypt" | "passthrough" | null; insecure_policy: "Redirect" | "Allow" | "None";
}
export interface PlanStorage {
  mount_path: string; source: string | null; source_type: string; kind: "pvc" | "emptyDir" | "omit";
  claim_name: string | null; size: string | null; storage_class: string | null;
  access_mode: "ReadWriteOnce" | "ReadWriteMany" | "ReadOnlyMany" | "ReadWriteOncePod"; read_only: boolean;
  memory_medium: boolean; reason: string | null;
}
export interface PlanResources {
  cpu_request: string | null; cpu_limit: string | null; memory_request: string | null; memory_limit: string | null;
}
export type WorkloadKind = "Deployment" | "StatefulSet" | "Job" | "CronJob";
export interface ServicePlan {
  source_service: string; name: string; include: boolean; kind: WorkloadKind; replicas: number;
  schedule: string | null; image: string | null; source_image: string | null; command: string[] | null;
  args: string[] | null; working_dir: string | null; ports: PlanPort[]; route: PlanRoute;
  probes: { readiness: PlanProbe | null; liveness: PlanProbe | null; startup: PlanProbe | null };
  resources: PlanResources; storage: PlanStorage[]; notes: PlanNote[];
}
export interface RegistryMapping { source_prefix: string; target_prefix: string }
export interface MigrationPlan {
  schema_version: "plan/v1"; namespace: string; app_name: string; registry_mappings: RegistryMapping[];
  image_pull_secret: string | null; service_account: string | null; default_storage_class: string | null;
  services: Record<string, ServicePlan>;
}
export interface PlanIssue { service: string | null; field: string; message: string }
export interface PlanResponse {
  revision: number; plan: MigrationPlan; validation: { errors: PlanIssue[]; warnings: PlanIssue[] } | null;
  state: MigrationState;
}
export interface RenderWarning { code: string; service: string | null; message: string }
export interface ManifestSetSummary {
  id: string; version: number; snapshot_version: number; plan_revision: number; digest: string;
  warnings: RenderWarning[]; file_count: number; paths: string[]; created_at: string | null;
  validation_summary?: ({ passed: boolean } & ValidationSummary) | null;
}
export interface ManifestSet extends ManifestSetSummary { files: Record<string, string> }
export interface ManifestDiffFile { path: string; status: "added" | "removed" | "changed"; diff: string }
