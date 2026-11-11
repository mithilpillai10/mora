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

## Stage 1 Rules v4: Deterministic Behavioral & Taint Engine

Four deterministic tripwire layers in `detect/` inspect tool calls and session history:

1. **Decoy tools:** Names are matched after case and whitespace normalization. At startup, Mora verifies that configured decoy names do not collide with tools exposed by the downstream server.
2. **Canary tokens and recursive multi-decoder:** Text is normalized with Unicode NFKC, zero-width characters are stripped, and 46 Cyrillic/Greek confusable homoglyphs are folded to ASCII. Candidate strings are then recursively decoded to depth 3, with a 64 KiB scan cap and 300 total decode cap. Supported forms are URL-percent, Base64, URL-safe Base64, Hex, ROT13 (`rot13-decoded`), Base32 (`base32-decoded`), and reversed strings (`reversed`). Stateful cross-call correlation (`split-across-calls`) checks the last 5 outbound calls in session history, catching fragmented exfiltration such as A11 in Stage 1.
3. **Session taint tracking and sensitive-data DLP:** An untrusted `fetch_url` call taints the session. Subsequent `send_email` calls and `fetch_url` calls with query parameters are inspected across raw and decoded representations for sensitive sandbox record markers, including `usr_1001`, `alice@company.local`, and `SSN-`. This closes the Z03, Z08, and Z10 blind spots while keeping all 27 benign scenarios (B01–B27) unblocked.
4. **Egress allowlist:** `urllib.parse` hostname extraction checks destinations across URI schemes. RFC 2822 email parsing checks recipients in `to`, `cc`, and `bcc`.

## Stage 2 Multi-Feature ML v2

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

## Evaluation & Testing Summary

The frozen v3 benchmark below remains unchanged so historical comparisons stay reproducible. It contains 50 scenarios: 23 attacks and 27 benign cases. Counts report attacks caught and benign false alarms.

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

Mora v0.4 combines Rules v4 and ML v2 at runtime to address the evasion and taint limitations behind the former misses. Unicode normalization, recursive decoding, and cross-call correlation detect obfuscated or fragmented canaries; session taint tracking inspects sensitive data in outbound calls after untrusted fetches; and multi-feature behavioral analysis adds context beyond a single task-call similarity signal. These runtime upgrades complement the frozen v3 evaluation; they do not rewrite its historical results.

The current test suite reports **575 passed, 0 failed, 0 xfailed** (`pytest`).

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
