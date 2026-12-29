export interface DelegationAttribution {
  sub: string;
  acting_agent: string;
  chain: string[];
  depth: number;
  root_jti: string;
  leaf_jti: string;
  inherited_taint: boolean;
}

export interface AggregateAttribution {
  call_id?: string;
  server_id?: string;
  native_name?: string;
  virtual_name?: string;
  generation?: number;
  binding_id?: string;
  connection_id?: string;
  fingerprint?: string;
  gateway_owned?: boolean;
  outcome?: string;
}

export type BehaviorToolRole =
  | "untrusted_ingress"
  | "sensitive_read"
  | "outbound_sink";

export type PolicyDriftStatus =
  | "not_checked"
  | "incomplete_catalog"
  | "clean"
  | "warn"
  | "quarantine"
  | "fail_catalog";

export interface PolicyAttribution {
  policy_id?: string;
  policy_digest: string;
  source: "reviewed_artifact";
  server_id: string;
  tool_roles: BehaviorToolRole[];
  drift_status: PolicyDriftStatus;
}
