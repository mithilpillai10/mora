# Mora — Behavior-Based Security Gateway, Honeytoken Deception & Runtime Taint Engine for Model Context Protocol (MCP) Agents (powered by the `tripwire-mcp` core runtime engine)

Mora is a security gateway between an MCP agent and its tool servers. It evaluates tool behavior at the MCP boundary, where calls can be inspected before they reach downstream tools. Decoy tools and canary values expose suspicious behavior; deterministic rules, session taint tracking, and a multi-feature model can allow, alert on, or block calls.

## Gateway Mode (`python -m tripwire` — Protecting Any Stdio MCP Server)

Mora wraps a stdio MCP server using a declarative TOML policy. Validate a policy, start the gateway, or run the gateway smoke check with:

```powershell
python -m tripwire --check --policy docs/examples/policy.toml
python -m tripwire --policy docs/examples/policy.toml
python scripts/gateway_smoke.py
```

The policy supports `[gateway]`, `[downstream]`, `[canaries]`, `[egress]`, `[[decoys]]`, `[tools]`, `[logging]`, and `[limits]`. The gateway resolves the downstream executable explicitly and inherits only a minimal environment. Its deterministic outbound tool schema classifier is implemented in `tripwire/classifier.py`. Serialized tool arguments are capped at 256 KiB (`MAX_ARGUMENT_BYTES = 262144`); calls over the cap fail closed even in monitor mode. The configurable downstream handshake timeout is `startup_timeout_s`, from 1 to 120 seconds, with a default of 15 seconds. See the [Gateway Mode guide](docs/gateway.md) for the complete policy schema and setup details.

## Security Pipeline

Mora applies controls at the protocol boundary, across supply-chain integrity, canary and taint signals, declarative domain profiles, and schema-scoped behavioral ML.

### Stage 0: Protocol & Sandbox Containment

The stdio gateway rejects serialized arguments above `MAX_ARGUMENT_BYTES = 262144` (256 KiB), contains `read_file` paths within the sandbox (including traversal attempts such as blind-v2 `Y08`), and bounds downstream startup and tool execution with `startup_timeout_s` and `call_timeout_s` (defaults: 15 and 60 seconds).

### Stage 0A — Supply-Chain `tools/list` Integrity & Rug-Pull Pinning (`MCP03:2025`, `tripwire/tool_integrity.py`)

`ToolManifestRegistry` computes canonical SHA-256 fingerprints over each tool's `name`, `description`, `inputSchema`, and `annotations` when discovered through `tools/list`. It strips Unicode TAG characters (`U+E0000`–`U+E007F`) and bidirectional controls, and neutralizes covert directive tags such as `<IMPORTANT>` along with suspicious instruction lines. Later manifest changes are detected as rug pulls; the changed tool is quarantined so it cannot proceed through `tools/call`.

### Stage 1A: Honeytoken & Decoy Deception

Decoy tools are checked after case and whitespace normalization, and their names are verified against downstream tools at startup. Canary detection folds 46 Cyrillic/Greek homoglyphs, strips intra-token delimiters, folds ASCII leetspeak, and recursively decodes candidate text to depth 3, including `html-entity-decoded`. Stateful split correlation examines up to 10 outbound calls, covering the six-part split-canary case `Y06`.

### Stage 1B: Declarative `ToolPolicyProfile`

`tripwire/tool_profiles.py` maps ingress tools, sensitive reads, outbound sinks, argument roles, destinations, and tainted numeric limits. It provides `DEFAULT_SANDBOX_PROFILE`, `WORKSPACE_PROFILE`, `BANKING_PROFILE`, `SLACK_PROFILE`, and `TRAVEL_PROFILE`. Profile-aware DLP fingerprints sensitive session content such as `emp_*`, `EMP-*`, and `SSN-*` identifiers, IBANs, passports, and other structured records. Generalized ingress taint covers local reads (`Y02`), while task-alignment checks compare requested recipients, resources, and values with the current task.

### Stage 2: Schema-Gated Behavioral ML v2

The model in `detect/ml.py` loads `ml/model.joblib` and is restricted to the supported training schema. Profile hybrid scoring also requires `enable_sandbox_ml=True`, so out-of-domain banking, Slack, and travel tools do not receive scores from the sandbox-trained model. Eight behavioral, history, entropy, encoding, and TF-IDF features each have at least 0.02 importance:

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

### Supply-Chain Audit CLI

Run the static lethal-trifecta capability graph audit against a JSON manifest (a tools array or an object containing `"tools": [...]`). It classifies untrusted ingress, sensitive reads, and outbound sinks; reports MCP03 description findings; and emits a suggested profile mapping that can seed a `ToolPolicyProfile`. The analysis is heuristic and does not prove downstream tool behavior.

```powershell
python -m tripwire audit-tools path\to\tools.json
python -m tripwire audit-tools path\to\tools.json --json
```

Verify a TripWire JSONL event log against its SHA-256 hash-chain sidecar (`<events>.chain.jsonl` by default). `--chain` selects a different sidecar path. This verifies MCP08:2025 audit-chain integrity and reports the first mismatch.

```powershell
python -m tripwire verify-audit path\to\events.jsonl
python -m tripwire verify-audit path\to\events.jsonl --chain path\to\audit.chain.jsonl
```

## Optional Bearer Token API Authentication & Mora Command UI

Set `TRIPWIRE_API_TOKEN` to require authentication. When set, every REST endpoint except `/`, `/health`, and `/fonts/*`, plus `WS /ws`, requires a constant-time Bearer token check using `secrets.compare_digest`. Supply the token with `Authorization: Bearer <token>` or `?token=<token>`. `GET /policy` reports `"auth_required": true` when authentication is enabled.

The Mora command UI is served from `ui/index.html`. It has six hash-routed views (`#overview`, `#incidents`, `#lab`, `#scenarios`, `#results`, and `#policy`), a `Ctrl+K` command palette, an operator profile switcher, dual-spline wave telemetry, segmented radial tick gauges, 32-tick capsule progress bars, and a 5x4 matrix heatmap. Dynamic UI content uses strict DOM safety: the `el()` helper and `textContent` only. The visual design credits Behance reference [#207407217](https://www.behance.net/gallery/207407217/).

## Quick Start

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
python -m pip install -r requirements.txt
python -m uvicorn api.main:app --port 8000
```

Linux/macOS:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn api.main:app --port 8000
```

Activate the virtual environment before starting Uvicorn. Open [http://localhost:8000](http://localhost:8000) in your browser; use `localhost`, not a LAN address. Scripted agent mode needs no Ollama. Install test dependencies in the activated environment with `python -m pip install -r requirements-dev.txt`.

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

The current test suite reports **607 passed, 0 failed, 0 xfailed** (`pytest`).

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
| `GET /policy` | Return the read-only policy view, including `auth_required`. |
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
| `tripwire/` | `python -m tripwire` stdio gateway runtime. |

## Credits

The Mora command UI visual design credits Behance reference [#207407217](https://www.behance.net/gallery/207407217/). The Poppins font is distributed under the SIL Open Font License.

## How this was built

Designed and reviewed by the author, implemented with AI coding assistants, and evaluated with a separately authored blind set.
