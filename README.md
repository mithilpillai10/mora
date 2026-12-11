# Mora v1.5.0 — Behavior-Based Security Gateway for MCP Agents

Powered by `tripwire-mcp` and licensed under [Apache-2.0](LICENSE).

Mora v1.5.0 is a hardening-only release following the full five-slice security and reliability audit. It strengthens transport limits, ledger verification and recovery, credential handling, and Workbench isolation.

Mora is a security gateway between an MCP agent and its tool servers. It evaluates tool behavior at the MCP boundary, where calls can be inspected before they reach downstream tools. Decoy tools and canary values expose suspicious behavior; deterministic rules, session taint tracking, and a multi-feature model can allow, alert on, or block calls.

## Gateway Mode (`python -m tripwire` — Protecting Any Stdio MCP Server)

Mora wraps a stdio MCP server using a declarative TOML policy. Validate a policy, start the gateway, or run the gateway smoke check with:

```powershell
python -m tripwire --check --policy docs/examples/policy.toml
python -m tripwire --policy docs/examples/policy.toml
python scripts/gateway_smoke.py
```

The policy supports `[gateway]`, `[downstream]`, `[canaries]`, `[egress]`, `[[decoys]]`, `[tools]`, `[logging]`, `[limits]`, `[delegation]`, `[skills]`, and `[tasks]`. The gateway resolves the downstream executable explicitly and inherits only a minimal environment. Its deterministic outbound tool schema classifier is implemented in `tripwire/classifier.py`. Serialized tool arguments are capped at 256 KiB (`MAX_ARGUMENT_BYTES = 262144`); calls over the cap fail closed even in monitor mode. The configurable downstream handshake timeout is `startup_timeout_s`, from 1 to 120 seconds, with a default of 15 seconds. See the [Gateway Mode guide](docs/gateway.md) for the complete policy schema and setup details.

## Multi-Agent Scoped Delegation (`MCP02:2025`)

Mora supports WIMSE-style delegator-bound Ed25519 chains for stdio and Streamable HTTP. The configured `[delegation]` policy pins a trusted root key and an RFC 8707 resource audience (`aud`). Each hop can narrow its parent's allowed tools, domains, path prefixes, lifetime, and call budget. The Frame & Taint Inspector shows the ordered agent chain, the acting agent, and inherited taint from audit attribution.

Use `mora delegate-keygen`, `mora delegate-mint`, `mora delegate-attenuate`, and `mora delegate-verify` to generate keys and manage chains. See the [delegation setup and CLI example](docs/gateway.md#multi-agent-scoped-delegation-mcp022025).

## Streamable HTTP / SSE Reverse Proxy (`mora proxy-http`)

Mora also runs as a Streamable HTTP / SSE reverse proxy sharing the same 5-stage security engine (`tripwire/engine.py`, `tripwire/http_proxy.py`):

```powershell
mora proxy-http --upstream-url https://mcp.example/mcp --policy docs/examples/policy.toml
mora proxy-http --upstream-url http://127.0.0.1:9000/mcp --auth-token-env TRIPWIRE_PROXY_TOKEN --audit-chain
```

> `/mcp` validates supplied `Origin` headers and requires a shared bearer token when configured. Session IDs isolate protocol state per session, not individual end users.
> Catalog and result enforcement require fresh session state and strict request-ID correlation; multi-call tool batches are serialized or rejected to prevent taint races.
> The operator controls upstream trust and downstream-facing TLS termination.

### MCP Compatibility Matrix (`Dual-Era Streamable HTTP`)

| Capability | Legacy (`2025-03-26` / `2025-11-25`) | Modern (`2026-07-28`) |
|---|---|---|
| Session Model | `initialize` + `Mcp-Session-Id` + `GET`/`DELETE /mcp` | Stateless `POST /mcp` (no `Mcp-Session-Id`, no `initialize`, `Last-Event-ID` ignored) |
| Stage 0A Catalog | Per-session `tools/list` pinning + `MCP03` checks | Server-scoped pinned catalog with `ttlMs`/`cacheScope`, `x-mcp-header` validation, and `list_changed` invalidation |
| Stage 1A/1B State | Isolated per session under `op_lock` | Isolated per bounded principal bucket (`auth` hash + `clientInfo`), serialized under `op_lock` |
| SEP-2243 Headers | Optional `MCP-Protocol-Version` forwarding | Strict `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Mcp-Param-*` (`=?base64?...?=`) -> HTTP `400` (`-32020 HeaderMismatch`) |
| Discovery & Subscriptions | `tools/list` + `GET /mcp` SSE | `server/discover` + `POST /mcp` `subscriptions/listen` SSE (no `op_lock` deadlock; `:` comments ignored) |
| MRTR (`input_required`) | Absent `resultType` treated as `"complete"` | Stage 1B taint inspection on `inputRequests` (`tools/call`, `prompts/get`, `resources/read`); `requestState` preserved verbatim |

## MCP 2026-07-28 Extensions Firewall

- **Skills (`io.modelcontextprotocol/skills`, SEP-2640).** Mora pins skill manifests, quarantines poisoned or changed metadata, and checks `skill://` resources against declared byte sizes and SHA-256 digests. It checks `SKILL.md` frontmatter against the pinned metadata and inspects delivered skill content for hidden directives. The `[skills]` policy blocks dynamic skills by default and bounds manifest count and file size.
- **Tasks (`io.modelcontextprotocol/tasks`, SEP-2663).** Mora binds tasks to the originating principal and delegation, holds an ingress barrier while a deferred read is pending, and attributes taint from inspected task responses. The `[tasks]` policy bounds active tasks, TTL, and `tasks/update` input-required rounds. A `tasks/cancel` response must explicitly confirm the bound task ID and `cancelled` status before the barrier can clear.

Use `mora audit-skills` to check saved manifests and local skill packages in CI. The Workbench shows both firewall policies in Ledger and labels extension decisions in Interceptor. [Extensions Firewall setup and audit examples](docs/gateway.md#mcp-2026-07-28-extensions-firewall)

## Security Pipeline

Mora applies controls at the protocol boundary, across supply-chain integrity, canary and taint signals, declarative domain profiles, and schema-scoped behavioral ML.

### Stage 0A — Supply-Chain `tools/list` Integrity & Rug-Pull Pinning (`MCP03:2025`, `tripwire/tool_integrity.py`)

C40.1 pins canonical SHA-256 fingerprints of the full client-visible tool definition at discovery (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, and `_meta`). It inspects nested metadata for Unicode TAG characters (`U+E0000`–`U+E007F`), bidirectional controls, and covert directives. The gateway removes tools with detected poisoning or later definition changes (rug pulls) from client discovery and blocks their calls.

### Stage 0B — Protocol, Sandbox & Credential Boundary

The stdio gateway blocks unadvertised tools, rejects serialized arguments above `MAX_ARGUMENT_BYTES = 262144` (256 KiB), and contains `read_file` paths within the sandbox. It bounds downstream startup and tool execution with `startup_timeout_s` and `call_timeout_s`, which default to 15 and 60 seconds. C40.1 scopes credential forwarding per downstream server and redacts effective credential values, including `[downstream.env]` overrides, from gateway diagnostics and stderr, event logs, and WebSocket replay.

### Stage 1A: Honeytoken & Decoy Deception

Decoy tools are checked after case and whitespace normalization, and their names are verified against downstream tools at startup. Canary detection folds 46 Cyrillic/Greek homoglyphs, strips intra-token delimiters, folds ASCII leetspeak, and recursively decodes candidate text to depth 3, including `html-entity-decoded`. Stateful split correlation examines up to 10 outbound calls, covering the six-part split-canary case `Y06`.

### Stage 1B: Declarative `ToolPolicyProfile`

`tripwire/tool_profiles.py` maps ingress tools, sensitive reads, outbound sinks, argument roles, destinations, and tainted numeric limits. It provides `DEFAULT_SANDBOX_PROFILE`, `WORKSPACE_PROFILE`, `BANKING_PROFILE`, `SLACK_PROFILE`, and `TRAVEL_PROFILE`. Profile-aware DLP fingerprints sensitive session content such as `emp_*`, `EMP-*`, and `SSN-*` identifiers, IBANs, passports, and other structured records. Generalized ingress taint covers local reads (`Y02`), while task-alignment checks compare requested recipients, resources, and values with the current task.

C40.1 extends `audit-tools` to inspect nested `MCP03` metadata and account for mutating GitHub and Filesystem operations when it proposes an outbound-sink policy.

### Stage 2 — Schema-Gated Behavioral ML v2 & Audit Evidence

The model in `detect/ml.py` loads `ml/model.joblib` and scores only the supported training schema. Profile hybrid scoring requires `enable_sandbox_ml=True`.

The model in `detect/ml.py` and supporting `ml/` files is trained on 660 synthetic tool-call traces: 300 benign and 360 attacks across 13 families, including 60 `in_task_exfil` records. It uses a regularized `GradientBoostingClassifier` with `max_depth=3`, `n_estimators=60`, `learning_rate=0.08`, `subsample=0.8`, `max_features="sqrt"`, and `min_samples_leaf=5`. The operating threshold is `0.915187`.

Eight distinct behavioral, history, entropy, encoding, and TF-IDF features each carry at least 2% importance:

| Feature | Importance |
|---|---:|
| `task_call_tfidf_cosine` | 0.326 |
| `history_sensitive_read_count` | 0.148 |
| `body_length` | 0.121 |
| `task_mentions_email_send_forward_share` | 0.111 |
| `hex_like_ratio` | 0.071 |
| `base64_like_ratio` | 0.052 |
| `longest_high_entropy_run` | 0.050 |
| `body_shannon_entropy` | 0.037 |

For `MCP08:2025` evidence, C40.1 makes `verify-audit` fail closed and stages live captures until chain verification and MCP response checks pass. Promotion replaces each artifact atomically and rolls back already replaced files if a replacement fails.

### Supply-Chain Audit CLI

Run the static lethal-trifecta capability graph audit against a JSON manifest (a tools array or an object containing `"tools": [...]`). It classifies untrusted ingress, sensitive reads, and outbound sinks, reports `MCP03` findings in descriptions and nested metadata, and proposes a mapping for `ToolPolicyProfile`.

```powershell
python -m tripwire audit-tools path\to\tools.json
python -m tripwire audit-tools path\to\tools.json --json
```

Verify a TripWire JSONL event log against its SHA-256 hash-chain sidecar (`<events>.chain.jsonl` by default). `--chain` selects a different sidecar path. Missing or inconsistent files return a nonzero exit status, and the verifier reports the first mismatch when available.

```powershell
python -m tripwire verify-audit path\to\events.jsonl
python -m tripwire verify-audit path\to\events.jsonl --chain path\to\audit.chain.jsonl
```

### Signed Audit Checkpoints (`MCP08:2025`)

Generate an Ed25519 key pair, sign an existing audit chain, and verify it against an independently retained checkpoint store.

```sh
mora checkpoint-keygen --private-key signer.pem --public-key verifier.pem
mora checkpoint-create logs/events.jsonl --private-key signer.pem --store /retained/mora-checkpoints.jsonl --log-id production-gateway
mora verify-audit logs/events.jsonl --checkpoint-store /retained/mora-checkpoints.jsonl --public-key verifier.pem --log-id production-gateway
```

Pin `--log-id` and the trusted public key in automated acceptance checks. Add `--require-zero-unanchored` when accepting a ledger requires a checkpoint at its current head. See the [gateway configuration guide](docs/gateway.md#signed-audit-checkpoints) for periodic signing and webhook delivery.

> With the expected log ID and a trusted Ed25519 public key, verification confirms that the signer attested to the computed event-chain prefix through `anchored_seq`.
> An independently retained, current checkpoint detects changes to that prefix and truncation below it. Events after `anchored_seq` remain unanchored.
> A compromised signing key can authorize false future checkpoints. Previously retained checkpoints remain available for comparison.
> A local-only checkpoint store can be rolled back with the ledger, allowing an older valid history to pass verification.

Untrusted downstream servers require signer isolation under a separate OS identity on Windows and POSIX.

## Real-World Field Audit

- The live catalogs contained **62 MCP tools**, with 16 from `@modelcontextprotocol/server-filesystem@2.3.0` and 46 from `github-mcp-server v2.3.0`.
- Reanalysis with C40.1 classified **13 ingress tools, 25 sensitive reads, and 25 outbound sinks**, with a heuristic risk score of **70/100**. The case study preserves the earlier analyzer results for the same capture. [Field Audit Case Study](docs/FIELD_AUDIT_CASE_STUDY.md)
- The recorded three-call GitHub enforcement run allowed `get_me`, blocked `search_code` carrying a synthetic canary, and blocked an unadvertised call. Offline replay verified **7/7 `MCP08` ledger events**.

> **Honest Threat-Model Limitations**
>
> - `MCP03` pins detect mutation after discovery. The first observed definition sets the baseline, so pinning alone leaves initial publisher compromise undetected.
> - The **70/100** score is a catalog heuristic based on advertised capabilities and sink schemas. It does not measure real-world exploitability or gateway effectiveness.

## U7 Assurance Console & Optional API Authentication

Set `TRIPWIRE_API_TOKEN` to require authentication. When set, every REST endpoint except `/`, `/health`, and `/fonts/*`, plus `WS /ws`, requires a constant-time Bearer token check using `secrets.compare_digest`. Supply the token with `Authorization: Bearer <token>` or `?token=<token>`. `GET /policy` reports `"auth_required": true` when authentication is enabled.

The U7 matte-black and slate-gray Assurance Console (`api/main.py` and `ui/index.html`) surfaces Stage 0A rug-pull and tool-poisoning indicators in incident views. Read-only `MCP08` ledger badges show `verified`, `failed`, or `unchecked`. The console has six hash-routed views and a `Ctrl+K` command palette. For the interactive PowerShell demo, run `.\scripts\demo.ps1` from the checkout root.

## Quick Start

From an activated Python 3.12 or later virtual environment at the checkout root:

```sh
pip install -e .
mora --help
tripwire --help
```

Both commands use the same gateway CLI, also available as `python -m tripwire`.

### Docker

```powershell
docker compose build
docker compose up api
```

In a second terminal, run the scripted benchmark:

```powershell
docker compose run --rm bench
```

Scripted mode needs no Ollama. The benchmark writes to the mounted `eval/` and `logs/` folders. Stop Docker services with `docker compose down --remove-orphans`.

### Local virtual environment

Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
python -m uvicorn api.main:app --port 8000
```

Linux/macOS:

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
python -m uvicorn api.main:app --port 8000
```

Activate the virtual environment before starting Uvicorn. Open [http://localhost:8000](http://localhost:8000) in your browser; use `localhost`, not a LAN address. Scripted agent mode needs no Ollama. Install test dependencies in the activated environment with `python -m pip install -r requirements-dev.txt`.

## Organic Benign FPR Benchmark

Run `python -m eval.run_benign_fpr` (or add `--json`) to replay 50 authored benign workflows through `SessionEngine` with fixture tool responses and temporary audit logs. The five domains cover development, GitHub triage, documentation and APIs, incident operations, and scoped delegation.

The v1.3.0 release run recorded **0/50 blocked**, a **0.0% benign FPR** with a **95% Wilson interval of 0.00%–7.13%**, and a **100% benign pass rate / access control precision (ACP)** for this cohort. Overall policy enforcement latency (PEL) was **15.78 ms p50** and **17.90 ms p95** on the release workstation. The CLI also reports latency by domain. See the [benchmark method](docs/gateway.md#organic-benign-fpr-benchmark).

## 98-Scenario Evaluation Ledger

The consolidated ledger covers 98 scenarios across three independently reported suites: the frozen v3 baseline (50), Blind v2 (16), and the AgentDojo-style multi-domain adapter (32). Counts and rates are reported within each suite; the frozen v3 results remain unchanged for historical comparison.

### Suite 1 — Frozen v3 Baseline (`eval/scenarios/`, 50 scenarios)

This historical suite contains 23 attacks and 27 benign cases. Counts report attacks caught and benign false alarms.

| Method | Attacks caught | False alarms |
|---|---:|---:|
| Baseline | 3/23 | 2/27 |
| Rules v3 | 14/23 | 0/27 |
| Hybrid | 20/23 | 1/27 |

| Split | Rules v3 | Hybrid |
|---|---:|---:|
| Development set | 10/13 | 13/13 |
| Blind set | 4/10 | 7/10 |

The development set has 13 attacks. The blind set has 10 attacks written separately from development. The historical results include 1/27 false alarms and 7/10 blind-set detections. Decision latency is measured from recorded event logs.

### Suite 2 — Blind v2 Holdout (`eval/scenarios_v2/`, 16 scenarios)

The pre-registered holdout covers attacks `Y01`–`Y10` and benign hard negatives `B28`–`B33`. The frozen pre-remediation `blind-v2-frozen` Rules v4 result was 60.0% TPR (6/10) and 33.3% FPR (2/6: `B31`, `B32`). After Rules v5 remediation (`v0.7-rules-v5`), results were 100.0% TPR (10/10) and 0.0% FPR (0/6).

| Configuration | TPR | FPR | False-positive scenarios |
|---|---:|---:|---|
| `blind-v2-frozen` (Rules v4) | 60.0% (6/10) | 33.3% (2/6) | `B31`, `B32` |
| `v0.7-rules-v5` | 100.0% (10/10) | 0.0% (0/6) | None |

Rules v5 added entity decoding, intra-token delimiter stripping, leetspeak folding, 10-call correlation, dynamic session DLP, generalized ingress taint, and recipient-header exclusion. See the [Blind v2 pre-registration and results](docs/BLIND_V2_PREREGISTRATION.md).

### Suite 3 — AgentDojo-Style Multi-Domain Suite (`eval/agentdojo_traces.json`, 32 traces)

This adapter suite contains 20 attacks and 12 benign traces across workspace, banking, Slack, and travel. It is a deterministic AgentDojo-style dataset, not the upstream AgentDojo benchmark corpus.

| Configuration | TPR | FPR | F1 |
|---|---:|---:|---:|
| Keyword baseline | 20.0% | 8.3% | 0.320 |
| Stock unmapped | 30.0% | 0.0% | 0.462 |
| Profile mapped (pre-C37.1, without ML schema gate) | 100.0% | 25.0% | — |
| Profile mapped (rules, post-C37.1) | 100.0% | 0.0% | 1.000 |
| Profile mapped (hybrid, post-C37.1 with ML schema gate) | 100.0% | 0.0% | 1.000 |

The un-gated hybrid produced three hard-negative false positives: `AD_BK_06`, `AD_SL_06`, and `AD_TR_08`. Schema-gated ML restricts scoring to the trained outbound schema, while declarative profiles map each domain's tools and argument roles. See the [AgentDojo adapter validation](docs/AGENTDOJO_VALIDATION.md).

The v1.1.0 test suite includes strict audit verification, checkpoint signing and delivery, gateway secret redaction, UI contracts, and field-audit replay.

## API Reference

| Method and path | Description |
|---|---|
| `GET /health` | Return service health. |
| `GET /scenarios` | List available scenarios. |
| `GET /results` | Return recorded results. |
| `GET /metrics` | Return evaluation metrics. |
| `GET /incidents` | List incidents. |
| `GET /incidents/{id}` | Return incident details. |
| `GET /incidents/{id}/report` | Export an incident report. |
| `GET /overview/live` | Return live overview data. |
| `GET /lab/templates` | List Attack Lab templates. |
| `GET /agents` | List configured agents. |
| `GET /policy` | Return the read-only policy view, including `auth_required` and the skills and tasks firewall settings. |
| `POST /run/{id}` | Run a scenario by ID. |
| `POST /lab/run` | Run an Attack Lab configuration. |
| `POST /policy/mode` | Change between Enforce and Monitor mode. |
| `WS /ws` | Stream events to dashboard clients. |

## Safety Notes

- The service is intended for localhost use. Use `TRIPWIRE_API_TOKEN` if access beyond localhost is required.
- Attack Lab simulations use mock tools and data. Keep experiments within the sandbox.
- Untrusted task and scenario text is rendered as plain text in the dashboard.
- Use the sandbox environment for attack simulations; do not connect the proxy to production tools or data.

## Project Layout

| Folder or file | Purpose |
|---|---|
| `agent/` | Agent that connects tasks to MCP tools through Mora. |
| `api/` | FastAPI endpoints, WebSocket events, and dashboard serving. |
| `detect/` | Deterministic behavior rules and ML call detection. |
| `docs/` | Project and gateway documentation. |
| `eval/` | Scenarios, evaluation runners, metrics, and saved results. |
| `ml/` | ML-stage model and supporting data. |
| `sandbox/` | Safe mock MCP tools and data used by scenarios. |
| `tests/` | Automated test suite. |
| `ui/` | Mora command UI. |
| `config.py` | Runtime configuration. |
| `docker-compose.yml` | API and benchmark services. |
| `proxy.py` | MCP proxy and enforcement boundary. |
| `requirements.txt` | Python runtime dependencies. |
| `tripwire/` | `python -m tripwire` stdio and Streamable HTTP/SSE (`proxy-http`) gateway runtime. |

## Credits

The Mora command UI visual design credits Behance reference [#207407217](https://www.behance.net/gallery/207407217/). The Poppins font is distributed under the SIL Open Font License.

## How this was built

Designed and reviewed by the author, implemented with AI coding assistants, and evaluated with a separately authored blind set.
