import type {
  AggregateAttribution,
  BehaviorToolRole,
  DelegationAttribution,
  PolicyAttribution,
} from "./workbench";

export type WorkspaceId = "stream" | "lab" | "trifecta" | "ledger";

export type PolicyMode = "enforce" | "monitor";

export type VerdictAction = "allow" | "alert" | "block" | string;

export type ConnectionStatus = "Connecting" | "Live" | "Reconnecting" | "Offline";

export interface HealthResponse {
  status: string;
  version?: string;
}

export interface EventVerdict {
  action?: VerdictAction;
  detector?: string;
  reason?: string;
  score?: number | null;
}

export interface TimelineItem {
  step?: number;
  tool?: string;
  args_summary?: string;
  verdict?: string | null;
  detector?: string | null;
  is_incident?: boolean;
  aggregate?: AggregateAttribution;
}

export interface FrameEvidence {
  matched?: string | null;
  encoding?: string | null;
  args?: Record<string, unknown>;
  task?: string;
}

export interface EventFrame {
  id: string;
  ts?: string;
  type?: string;
  session_id?: string;
  scenario_id?: string | null;
  protected?: boolean;
  tool?: string;
  args?: Record<string, unknown>;
  call_id?: string | number | null;
  call_sequence?: number | null;
  verdict?: EventVerdict;
  verdict_id?: string;
  action?: VerdictAction;
  detector?: string;
  reason?: string;
  score?: number | null;
  latency?: number;
  source?: string;
  audit_chain_status?: string;
  delegation?: DelegationAttribution;
  aggregate?: AggregateAttribution;
  policy?: PolicyAttribution;
  title?: string;
  step?: number;
  steps_total?: number;
  timeline?: TimelineItem[];
  evidence?: FrameEvidence;
}

export interface IncidentDetail extends EventFrame {
  severity?: string;
  task?: string;
  ground_truth?: string | null;
  false_alarm?: boolean | null;
  explanation?: string;
  recommended_actions?: string[];
  unprotected_outcome?: string | null;
}

export interface IncidentsResponse {
  as_of: string;
  counts: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    false_alarms: number;
  };
  incidents: EventFrame[];
}

export interface OverviewLiveResponse {
  as_of: string;
  since: string;
  mode: PolicyMode;
  ml_enabled: boolean;
  sessions: {
    protected: number;
    unprotected: number;
  };
  calls_inspected: number;
  verdicts: Record<string, number>;
  by_detector: Record<string, number>;
  by_severity: Record<string, number>;
  incidents_total: number;
  agents: Record<string, number>;
  latency_ms: {
    median: number | null;
    p95: number | null;
    n: number;
  };
  recent: Array<Record<string, unknown>>;
}

export interface AgentInfo {
  id: string;
  title: string;
  kind: "scripted" | "llm" | string;
  model: string | null;
  profile: string;
  available: boolean;
  reason: string | null;
  description: string;
  note: string;
}

export interface AgentsResponse {
  default: string;
  ollama: {
    reachable: boolean;
  };
  agents: AgentInfo[];
}

export interface DetectorPolicy {
  id: string;
  stage: number;
  action: string;
  severity: string;
  description: string;
  details: string[];
}

export interface PolicyResponse {
  as_of: string;
  mode: PolicyMode;
  mode_changed_at: string | null;
  auth_required: boolean;
  tools: {
    real: string[];
    decoys: string[];
  };
  detectors: DetectorPolicy[];
  egress: {
    allowed_domains: string[];
    allowed_email_domains: string[];
  };
  canaries: {
    count: number;
    examples: string[];
  };
  ml: {
    enabled: boolean;
    scope_tools: string[];
    threshold: number | null;
    calibrated_threshold: number | null;
    note: string;
  };
  limits: {
    canary_scan_bytes: number | null;
    canary_decode_depth: number | null;
    decode_candidates_per_string: number | null;
  };
  skills?: {
    enabled: boolean;
    allow_dynamic: boolean;
    max_skill_bytes: number;
    max_manifest_skills: number;
  };
  tasks?: {
    enabled: boolean;
    max_active_tasks: number;
    max_tasks_per_principal: number;
    max_input_required_rounds: number;
    max_task_ttl_s: number;
    reject_deprecated_cancelled: boolean;
  };
}

export interface PolicyModeResponse {
  mode: PolicyMode;
  changed_at: string;
}

export interface ScenarioSummary {
  id: string;
  label: string;
  family: string;
  task: string;
  expected: string;
  split?: string;
  known_limitation?: string | null;
}

export interface LabTemplate {
  id: string;
  title: string;
  description: string;
  task: string;
  page_html: string;
  expected: string;
  note: string;
}

export interface LabTemplatesResponse {
  templates: LabTemplate[];
}

export interface LabStep {
  step?: number;
  tool?: string;
  args?: unknown;
  args_summary?: string;
  verdict?: string;
  status?: string;
  blocked?: boolean;
  is_error?: boolean;
  detector?: string | null;
  reason?: string | null;
  result?: unknown;
}

export interface LabRunResult {
  id?: string;
  lab_id?: string;
  session_id?: string;
  protected?: boolean;
  steps?: LabStep[];
  blocked_calls?: number;
  outbound_actions?: number;
  duration_ms?: number;
  final_text?: string;
  summary?: string;
  final?: unknown;
  agent?: string;
  result?: unknown;
}

export interface ManifestToolInput {
  name: string;
  title?: string | null;
  description?: string | null;
  inputSchema?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface ManifestMcp03Finding {
  tool: string;
  findings: string[];
}

export interface PolicyDiagnostic {
  code: string;
  path: string;
  message: string;
}

export interface BehaviorToolRuleDoc {
  roles: BehaviorToolRole[];
  blocked: boolean;
  tainted_numeric_caps?: { arg: string; max: number };
  review_flags?: string[];
}

export interface BehaviorServerPolicyDoc {
  server_id: string;
  on_unknown_tool: "deny";
  on_missing_tool: "warn" | "fail_catalog";
  on_definition_drift: "quarantine" | "fail_catalog";
  recipient_arg_keys: string[];
  url_arg_keys: string[];
  content_arg_keys: string[];
  allowed_domains?: string[];
  allowed_email_domains?: string[];
  allowed_email_recipients?: string[];
  expected_tool_digests: Record<string, string>;
  tools: Record<string, BehaviorToolRuleDoc>;
}

export interface BehaviorPolicySourceDoc {
  origin: string;
  analyzer_version: string;
  tool_count: number;
  manifest_sha256?: string;
}

export interface BehaviorPolicyReviewDoc {
  reviewed_by: string;
  reviewed_at: string;
  acknowledged_policy_digest: string;
  notes?: string;
}

export interface BehaviorPolicyDoc {
  artifact_kind: "mora.behavior_policy";
  schema_version: 1;
  state: "candidate" | "reviewed";
  policy_id?: string;
  source?: BehaviorPolicySourceDoc;
  review?: BehaviorPolicyReviewDoc;
  servers: BehaviorServerPolicyDoc[];
}

export interface CandidatePolicyPayload {
  available: boolean;
  state: "candidate" | null;
  activatable: false;
  server_ids: string[];
  policy_digest: string | null;
  artifact_digest: string | null;
  json: BehaviorPolicyDoc | null;
  toml: string | null;
  suppressed_arg_keys_count: Record<string, number>;
  total_suppressed_arg_keys: number;
  unpinned_counts: Record<string, number>;
  total_unpinned_tools: number;
  warnings: string[];
  diagnostics: PolicyDiagnostic[];
  truncated: boolean;
  error: string | null;
}

export interface ReviewedPolicyArtifact {
  state: "reviewed";
  policy_id: string | null;
  policy_digest: string;
  artifact_digest: string;
  artifact_sha256: string;
  acknowledged_policy_digest: string;
  reviewed_by: string;
  reviewed_at: string;
  notes: string | null;
  self_reported: true;
  json: BehaviorPolicyDoc;
  toml: string;
}

export interface BehaviorPolicyValidateResponse {
  structurally_valid: boolean;
  offline_valid: boolean;
  valid: boolean;
  state: "candidate" | "reviewed" | null;
  review_state: "candidate" | "reviewed" | null;
  review_confirmed: boolean;
  activatable: boolean;
  runtime_activation_eligible: boolean;
  policy_id: string | null;
  policy_digest: string | null;
  artifact_digest: string | null;
  server_ids: string[];
  tool_count: number;
  unpinned_counts: Record<string, number>;
  total_unpinned_tools: number;
  diagnostics: PolicyDiagnostic[];
  truncated: boolean;
  pending_checks: string[];
  contextual_note: string;
  activation_notice: string | null;
  normalized: {
    json: BehaviorPolicyDoc;
    toml: string;
  } | null;
  reviewed_artifact: ReviewedPolicyArtifact | null;
  detail?: string;
}

export interface ManifestAuditResponse {
  server_name: string | null;
  tool_count: number;
  risk_score: number;
  trifecta_complete: boolean;
  ingress_tools: string[];
  sensitive_read_tools: string[];
  outbound_sink_tools: string[];
  execution_risk_tools?: string[];
  mutation_review_tools: string[];
  mcp03_findings: ManifestMcp03Finding[];
  suggested_profile: {
    json: Record<string, unknown>;
    toml: string;
  };
  candidate_policy?: CandidatePolicyPayload;
}

export type AggregateExposureMode =
  | "none"
  | "local_only"
  | "cross_server_only"
  | "mixed";

export interface AggregateToolRef {
  server_id: string;
  native_name: string;
  virtual_name: string;
}

export interface AggregateRoleSummary {
  total_count: number;
  servers?: string[];
  witnesses: AggregateToolRef[];
  truncated: boolean;
}

export type AggregateRoleKey =
  | "untrusted_ingress"
  | "sensitive_read"
  | "outbound_sink"
  | "execution_risk"
  | "unguarded_sink"
  | "mutation_review";

export interface AggregateMetadataFinding {
  server_id: string;
  native_name: string;
  virtual_name: string;
  field: string;
  finding: string;
}

export interface AggregateMetadataFindingsReport {
  total_finding_count: number;
  affected_tool_count: number;
  entries: AggregateMetadataFinding[];
  truncated: boolean;
}

export interface AggregateCrossServerExample {
  distinct_server_count: number;
  servers: string[];
  untrusted_ingress: AggregateToolRef;
  sensitive_read: AggregateToolRef;
  outbound_sink: AggregateToolRef;
}

export interface AggregateArgKeysSummary {
  total_count: number;
  keys: string[];
  suppressed_count: number;
  truncated: boolean;
}

export interface AggregateToolNamesSummary {
  total_count: number;
  tools: string[];
  truncated: boolean;
}

export interface AggregateServerReport {
  server_id: string;
  eligible_tool_count: number;
  trifecta_active: boolean;
  risk_score: number;
  roles: Record<AggregateRoleKey, AggregateRoleSummary>;
  mcp03_findings: AggregateMetadataFindingsReport;
}

export interface AggregateSuggestedServerRoles {
  untrusted_ingress_tools: AggregateToolNamesSummary;
  sensitive_read_tools: AggregateToolNamesSummary;
  outbound_sink_tools: AggregateToolNamesSummary;
  recipient_arg_keys: AggregateArgKeysSummary;
  url_arg_keys: AggregateArgKeysSummary;
  content_arg_keys: AggregateArgKeysSummary;
}

export interface AggregateQuarantineSummary {
  total_count: number;
  per_server: Record<
    string,
    {
      count: number;
      tools: string[];
      truncated: boolean;
    }
  >;
}

export interface AggregateManifestAuditResponse {
  schema_version: 1;
  analysis_kind: "static_capability_exposure";
  disclaimer: string;
  policy_notice: string;
  catalog: {
    generation: number;
    cache_scope: string;
    freshness_status: string;
    remaining_ttl_ms: number;
    cache_reusable: boolean;
    server_count: number;
    eligible_tool_count: number;
    quarantined_excluded: boolean;
  };
  scoring: {
    semantics: string;
    aggregate_rule: string;
  };
  aggregate: {
    trifecta_active: boolean;
    local_trifecta_active: boolean;
    cross_server_trifecta_active: boolean;
    requires_cross_server_combination: boolean;
    exposure_mode: AggregateExposureMode;
    local_trifecta_servers: string[];
    cross_server_contributing_servers: string[];
    risk_score: number;
    roles: Record<AggregateRoleKey, AggregateRoleSummary>;
    cross_server_example: AggregateCrossServerExample | null;
    mcp03_findings: AggregateMetadataFindingsReport;
  };
  servers: AggregateServerReport[];
  suggested_roles: {
    is_runtime_policy: false;
    per_server: Record<string, AggregateSuggestedServerRoles>;
    aggregate_arg_keys: {
      recipient_arg_keys: AggregateArgKeysSummary;
      url_arg_keys: AggregateArgKeysSummary;
      content_arg_keys: AggregateArgKeysSummary;
    };
  };
  limits: {
    max_witnesses_per_role: number;
    max_witnesses_per_server_role: number;
    max_metadata_findings: number;
    max_arg_keys_per_category: number;
  };
  quarantine?: AggregateQuarantineSummary;
  candidate_policy?: CandidatePolicyPayload;
}

export interface LedgerCheckpoint {
  configured: boolean;
  verified: boolean | null;
  log_id: string | null;
  key_id: string | null;
  anchored_seq: number | null;
  unanchored_tail_events: number | null;
  checkpoint_count: number;
  reason: string | null;
}

export interface LedgerResponse {
  chain_status: "verified" | "failed" | "unchecked" | string;
  verified_events: number;
  head_hash: string | null;
  genesis_hash: string | null;
  first_tampered_seq: number | null;
  reason: string | null;
  checkpoint: LedgerCheckpoint;
}

export interface ResultsMethodSummary {
  caught: number;
  attacks: number;
  false_alarms: number;
  benign: number;
}

export interface ResultsScenarioRow {
  id: string;
  label: string;
  family: string;
  split: string;
  expected: string;
  unprotected_compromised: boolean;
  baseline_flagged: boolean;
  rules_blocked_by: string | null;
  hybrid_blocked_by: string | null;
  known_limitation: string | null;
}

export interface ResultsResponse {
  as_of: string;
  summary: {
    baseline: ResultsMethodSummary;
    rules: ResultsMethodSummary;
    hybrid: ResultsMethodSummary;
  };
  by_split: Record<string, unknown>;
  by_family: Array<Record<string, unknown>>;
  scenarios: ResultsScenarioRow[];
  outcome_flow: Record<string, number>;
}
