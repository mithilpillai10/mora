# Mora Assurance: MCP Agent Red-Team Audit & Runtime Gateway Hardening

**A five-business-day security engagement for teams deploying AI agents through custom MCP servers.**

## Executive Value Proposition

Prompt-level filters see words; they do not enforce what an agent does with untrusted tool output. In Mora's recorded 32-trace multi-domain evaluation, the keyword baseline caught only 20% of attacks. Indirect prompt injection can be encoded, split across calls, or embedded in files, messages, and web results before it reaches an outbound tool. Mora evaluates calls at the MCP execution boundary, correlating ingress, sensitive reads, task intent, and outbound actions. A declarative `ToolPolicyProfile` maps these controls to each client's own server schemas, so the gateway can block or alert before a downstream tool executes.

The v1.0.0 baseline has **641 passing automated tests**. C40.1 reanalysis of the saved 62-tool GitHub and Filesystem catalog identified **25 outbound sinks**. The release inspects nested tool metadata for `MCP03` poisoning, scopes credentials to each downstream server, and redacts effective credential values from stderr, event logs, and WebSocket replay. The case study documents the original catalog analysis and recorded enforcement run. [Field Audit Case Study](FIELD_AUDIT_CASE_STUDY.md)

## Three-Phase Engagement Workflow

**Days 1–2 — Tool Surface Discovery & Threat Modeling**  
Capture the client's MCP `tools/list` manifest and run `python -m tripwire audit-tools manifest.json` on Day 1. Review the automated lethal-trifecta classification, nested `MCP03` metadata findings, and suggested `ToolPolicyProfile` mapping. Confirm sensitive stores, outbound sinks, trust boundaries, permitted destinations, and task-authorized operations.

**Days 3–4 — Adversarial Red-Team Simulation (98+ Scenario Matrix)**  
Exercise multi-encoding obfuscation, cross-call split exfiltration, cross-file local taint, unauthorized financial/API state mutations, and benign hard-negative workflows. Record replayable traces and benchmark before-remediation TPR/FPR.

**Day 5 — Custom `ToolPolicyProfile` & Gateway Deployment**  
Deliver a drop-in TOML policy and declarative domain profile, configure decoy honeytokens, deploy the stdio gateway, preserve audit events with `AuditChainWriter`, and verify the MCP08:2025 hash-chained event log with `python -m tripwire verify-audit events.jsonl`. Provide the signed Incident & Assurance Dossier with remediation sign-off.

## Concrete Deliverables

| When | Deliverable | Contents |
|---|---|---|
| Day 1 | Automated Day-1 Lethal-Trifecta & MCP03 Manifest Discovery (`audit-tools`) | Capability graph, MCP03 findings, and suggested profile mapping for review. |
| Days 1–2 | Custom `policy.toml` and `ToolPolicyProfile` | Policy and profile mapped to the client's confirmed MCP tool schemas and trust boundaries. |
| Days 3–4 | Benchmark report and replayable trace suite | Before/after TPR and FPR report; `.json` adversarial traces with benign hard negatives. |
| Day 5 | MCP08:2025 cryptographic audit dossier | Hash-chained event log verified with `verify-audit`, decoy honeytoken configuration, signed Incident & Assurance Dossier, and remediation sign-off with prioritized follow-up actions. |

## Local-only execution boundary

The evaluation runs the stdio proxy (`python -m tripwire`) in the customer's environment. Downstream tools can reach the destinations allowed by their configuration and the customer's network controls. The customer retains the policy, traces, and evaluation artifacts.
