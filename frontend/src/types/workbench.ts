export interface DelegationAttribution {
  sub: string;
  acting_agent: string;
  chain: string[];
  depth: number;
  root_jti: string;
  leaf_jti: string;
  inherited_taint: boolean;
}
