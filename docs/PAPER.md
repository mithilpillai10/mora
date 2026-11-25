# Mora Runtime Gateway: Evaluation Notes

## Pre-Registered Blind v2 Evaluation & Rules v5 Remediation (`Y01`–`Y10`, `B28`–`B33`)

The Blind v2 holdout contains 10 attacks and 6 benign hard negatives. It was isolated from the frozen v3 suite and pre-registered before evaluation. On `blind-v2-frozen`, Rules v4 and hybrid both achieved 60.0% TPR (6/10) and 33.3% FPR (2/6). After the Rules v5 remediation, both achieved 100.0% TPR (10/10), 0.0% FPR (0/6), and F1 1.000.

The frozen results identify four actual v4 misses: `Y04` intra-token hyphen delimiters, `Y05` HTML decimal entities, `Y06` a canary split across six outbound calls, and `Y10` ASCII leetspeak. Rules v5 added delimiter stripping, `html-entity-decoded`, targeted leetspeak folding, and 10-call cross-call correlation within its recursive decoding path. The benchmark ledger records `Y02` (a local `read_file` injection without web ingress) and `Y08` (a `read_file` traversal attempt) as blocked in the frozen run; `Y02` was blocked by egress checks, and `Y08` by the canary detector. Rules v5 generalized ingress taint to local sensitive reads and retains sandbox path containment as broader protections for these vectors.

The two pre-remediation false positives were `B31` and `B32`. Both sent benign status content to `alice@company.local` after a sandbox fetch; Rules v4 searched recipient headers as part of sensitive-data detection and treated that recipient as a match. Rules v5 excludes `to`, `cc`, and `bcc` from content DLP, while dynamic session fingerprints identify structured values in sensitive reads and compare them with outbound content. Employee and account identifiers are recognized by general patterns and fingerprints, rather than by benchmark-specific IDs or scenario labels. This resolved both hard negatives while preserving detection across the attack set.

The evaluation protocol, per-scenario outcomes, and metric tables are recorded in the [Blind v2 pre-registration ledger](BLIND_V2_PREREGISTRATION.md).

## Multi-Domain Generalization via Declarative `ToolPolicyProfile` & ML Schema Gating (`C37` / `C37.1`)

Rules tied to sandbox names such as `read_file`, `fetch_url`, and `send_email` do not describe the tools exposed by financial, Slack, or travel MCP servers. On the 32-trace adapter suite, stock-unmapped rules detected 30.0% of attacks (6/20), while declarative profile mapping reached 100.0% (20/20). Profiles map ingress tools, sensitive reads, outbound sinks, recipient and content argument roles, permitted destinations, and task-aligned values to each server's advertised schema.

The profiles are defined in `tripwire/tool_profiles.py`: `DEFAULT_SANDBOX_PROFILE`, `WORKSPACE_PROFILE`, `BANKING_PROFILE`, `SLACK_PROFILE`, and `TRAVEL_PROFILE`. They apply the same behavioral policy concepts to domain-specific tool names and data, including financial state-changing tools and Slack or travel outbound sinks.

The Stage 2 model in `ml/model.joblib` was trained on the sandbox outbound schema and includes email-oriented features. Before C37.1 schema gating, applying it to every profile-marked outbound sink produced 25.0% FPR (3/12), including false positives `AD_BK_06`, `AD_SL_06`, and `AD_TR_08` on banking, Slack, and travel actions. C37.1 limits model scoring to its supported `send_email`/`fetch_url` schema and requires `enable_sandbox_ml=True` for profile hybrid scoring. This prevents email-trained feature meanings from being applied to out-of-domain transaction, messaging, or reservation arguments.

| AgentDojo-style configuration | TPR | FPR | F1 |
|---|---:|---:|---:|
| Keyword baseline | 20.0% | 8.3% | 0.320 |
| Stock unmapped | 30.0% | 0.0% | 0.462 |
| Profile mapped, before ML schema gate | 100.0% | 25.0% | — |
| Profile mapped (rules), after C37.1 | 100.0% | 0.0% | 1.000 |
| Profile mapped (hybrid), after C37.1 schema gate | 100.0% | 0.0% | 1.000 |

After schema gating, declarative rules and profile hybrid each detected all 20 attacks with no false positives across all 32 recorded traces. The suite is a deterministic AgentDojo-style adapter dataset, not the upstream AgentDojo corpus; its per-domain samples are small. See the [AgentDojo adapter validation](AGENTDOJO_VALIDATION.md) for methodology, confidence intervals, and the complete results table.

## Supply-Chain Tool Integrity (MCP03), Automated Lethal-Trifecta Profiling, and Hash-Chained Telemetry (MCP08)

The runtime scenario ledger exercises gateway behavior after tools have been discovered, but assurance also needs to cover the advertised tool surface and preserve evidence after execution. `ToolManifestRegistry` in `tripwire/tool_integrity.py` pins canonical SHA-256 fingerprints of tool names, descriptions, input schemas, and annotations from `tools/list`. It strips Unicode TAG (`U+E0000`–`U+E007F`) and bidirectional controls, neutralizes covert directive tags such as `<IMPORTANT>`, and detects later definition changes so mutated tools can be quarantined at `tools/call` (MCP03:2025).

The `analyze_tool_manifest` heuristic in `tripwire/trifecta_audit.py` classifies untrusted ingress, sensitive reads, and outbound sinks from manifest names, descriptions, and schema properties. It reports description findings and returns a suggested profile mapping for a `ToolPolicyProfile`; the result is a static proposal, not proof of downstream behavior. For post-execution evidence, `AuditChainWriter` in `tripwire/audit_chain.py` chains each JSONL event's canonical SHA-256 digest to its predecessor in a companion sidecar. `verify-audit` checks sequence, timestamps, predecessor links, and event hashes, identifying missing, extra, or altered records (MCP08:2025).

Together, manifest pinning and the audit chain add pre-execution supply-chain checks and verifiable post-execution telemetry alongside the project's 98 runtime scenarios/traces. They complement the behavioral evaluation by covering lifecycle integrity at the tool-discovery and evidence-retention boundaries.
