# Mora Assurance: MCP Agent Red-Team Audit & Runtime Gateway Hardening

**A five-business-day security engagement for teams deploying AI agents through custom MCP servers.**

## Executive Value Proposition

Prompt-level filters see words; they do not enforce what an agent does with untrusted tool output. In Mora's recorded 32-trace multi-domain evaluation, the keyword baseline caught only 20% of attacks. Indirect prompt injection can be encoded, split across calls, or embedded in files, messages, and web results before it reaches an outbound tool. Mora evaluates calls at the MCP execution boundary, correlating ingress, sensitive reads, task intent, and outbound actions. A declarative `ToolPolicyProfile` maps these controls to each client's own server schemas, so the gateway can block or alert before a downstream tool executes.

## Three-Phase Engagement Workflow

**Days 1–2 — Tool Surface Discovery & Threat Modeling**  
Inventory the client's MCP `tools/list`; identify untrusted ingress sources, sensitive read stores, and high-consequence outbound sinks. Map trust boundaries, allowed destinations, and task-authorized operations.

**Days 3–4 — Adversarial Red-Team Simulation (98+ Scenario Matrix)**  
Exercise multi-encoding obfuscation, cross-call split exfiltration, cross-file local taint, unauthorized financial/API state mutations, and benign hard-negative workflows. Record replayable traces and benchmark before-remediation TPR/FPR.

**Day 5 — Custom `ToolPolicyProfile` & Gateway Deployment**  
Deliver a drop-in TOML policy and declarative domain profile, configure decoy honeytokens, deploy the stdio gateway, and provide a signed Incident & Assurance Dossier with remediation sign-off.

## Concrete Deliverables

- Custom `policy.toml` and `ToolPolicyProfile` for the client's MCP tool schemas
- Before/after TPR and FPR benchmark report
- Replayable adversarial trace suite (`.json`) with benign hard negatives
- Decoy honeytoken configuration and signed Incident & Assurance Dossier
- Remediation Sign-Off with prioritized follow-up actions

## Zero-Exfiltration Privacy Guarantee

All evaluation runs locally inside the customer boundary through the stdio proxy (`python -m tripwire`). Client prompts, credentials, and tool payloads do not leave the customer boundary. The customer retains the policy, traces, and evaluation artifacts.
