# TripWire-MCP

Research prototype. Not production-ready; runs against sandboxed mock tools.

## 1. Overview

TripWire is a security proxy between an LLM agent and MCP tool servers. It detects indirect prompt injection through the agent's behavior at the MCP boundary, where tool calls can be observed before they reach real tools. The stack-canary idea is to expose decoy tools and canary values that should not be used by a legitimate task; an agent acting on hostile instructions may touch those decoys or send protected data out. TripWire combines these signals with an outbound-call similarity model and can allow, alert on, or block calls. The stack uses Python 3.12, official MCP SDK (stdio), FastAPI, scikit-learn (TF-IDF features plus a small gradient boosting model), optional local Ollama models, Docker.

## Screenshots

<!-- add docs/img/overview.png, incidents.png, attack-lab.png -->

## 2. Architecture

```mermaid
flowchart LR
  U[User task] --> A[Agent]
  A --> P[TripWire proxy]
  subgraph Detection stages
    R[Rules stage] --> M[ML stage]
  end
  P --> R --> T[Real MCP tools]
  P --> E[Events]
  E --> J[JSONL]
  J --> API[API / WebSocket]
  API --> D[Dashboard]
```

## 3. Quick start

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

## 4. Dashboard guide

- **Overview:** Switch between **Live** activity and a **Recorded benchmark** view.
- **Incidents:** Live incidents appear first. Benchmark incidents are opt-in. Select an incident to open its detail panel, then export its report.
- **Attack Lab:** Choose from **Templates**, the **Scenario library**, or the **Custom builder**. The builder supports hidden instructions and presets. Select among four agents and toggle the ML stage. The scripted agent is a worst-case simulation that follows injected instructions. LLM agents require a local Ollama model and may refuse injected instructions.
- **Scenarios:** Browse the available attack and benign scenarios and their definitions.
- **Results:** Review recorded evaluation outcomes and detection summaries.
- **Policy:** View the current read-only policy settings.
- **Enforce | Monitor:** This header switch controls the proxy mode. In **Monitor** mode, flagged calls are forwarded and alerts are logged. In **Enforce** mode, TripWire applies blocking decisions.

## 5. How detection works

The rules stage checks for calls to injected decoy tools, use of canary values (including decoded forms), and outbound destinations outside the egress allowlist. The ML stage compares the task with the call using one task-call similarity feature and runs on outbound calls. The proxy fails closed when it cannot safely complete its checks, so an unchecked call is not forwarded as though it were allowed.

## 6. Evaluation

The evaluation contains 50 scenarios: 23 attacks + 27 benign. Counts below report attacks caught and benign false alarms.

| Method | Attacks caught | False alarms |
|---|---:|---:|
| Baseline | 3/23 | 2/27 |
| Rules v3 | 14/23 | 0/27 |
| Hybrid | 20/23 | 1/27 |

| Split | Rules v3 | Hybrid |
|---|---:|---:|
| Development set | 10/13 | 13/13 |
| Blind set | 4/10 | 7/10 |

The development set has 13 attacks. The blind set has 10 attacks written separately from development. Known misses are Z03, Z08, and Z10. B14 is a known false alarm. Decision latency is measured from recorded event logs.

## 7. API reference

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
| `GET /policy` | Return the read-only policy view. |
| `POST /run/{id}` | Run a scenario by ID. |
| `POST /lab/run` | Run an Attack Lab configuration. |
| `POST /policy/mode` | Change between Enforce and Monitor mode. |
| `WS /ws` | Stream events to dashboard clients. |

## 8. Safety notes

- The service is intended for localhost use. It has no authentication; do not expose it to a network.
- Attack Lab simulations use mock tools and data. Keep experiments within the sandbox.
- Untrusted task and scenario text is rendered as plain text in the dashboard.
- Use the sandbox environment for all attack simulations; do not connect the proxy to production tools or data.

## 9. Project layout

| Folder or file | Purpose |
|---|---|
| `agent/` | Agent that connects tasks to MCP tools through TripWire. |
| `api/` | FastAPI endpoints, WebSocket events, and dashboard serving. |
| `detect/` | Behavior-based rules for MCP tool calls. |
| `docs/` | Project documentation. |
| `eval/` | Scenarios, evaluation runners, metrics, and saved results. |
| `ml/` | ML-stage model and supporting data. |
| `sandbox/` | Safe mock MCP tools and data used by scenarios. |
| `tests/` | Automated test suite. |
| `ui/` | Dashboard interface. |
| `config.py` | Runtime configuration. |
| `docker-compose.yml` | API and benchmark services. |
| `proxy.py` | MCP proxy and enforcement boundary. |
| `requirements.txt` | Python runtime dependencies. |

## 10. Testing

With the virtual environment activated and test dependencies installed, run:

```powershell
python -m pytest tests -q --timeout=120
```

All tests pass; 17 documented limitations are marked as expected failures.

## 11. Demo-day checklist

1. Activate `.venv` in PowerShell.
2. Clear `logs\events.jsonl` if the dashboard should start without prior events.
3. Start the API with `python -m uvicorn api.main:app --port 8000`.
4. Optionally start Ollama and configure a local model for LLM agent runs.
5. Open `http://localhost:8000` and hard refresh the page.
6. Use the scripted agent by default for repeatable worst-case simulation.

## 12. Limitations

The scripted victim follows injected instructions, while LLM agents may resist them. The ML stage uses one task-call similarity feature trained on synthetic data, and the evaluation samples are small. Known gaps include rot13, Base32, reversed text, and split emails. The service has no authentication. Known evaluation misses are Z03, Z08, and Z10; B14 is a known false alarm.

## 13. Future work

- Add data-flow tracking.
- Add sensitive-data fingerprinting.
- Validate externally on public agent-attack traces.
- Evaluate against adaptive attackers.

## 14. Credits

The dashboard UI visual style is inspired by the Behance concept “Cyber Security Investigation & AI Analytics Dashboard.” The Poppins font is distributed under the SIL Open Font License.

## How this was built

Designed and reviewed by the author, implemented with AI coding assistants, tests-first for security-critical parts, and evaluated with a separately authored blind set.

## Gateway Mode (Protecting Any MCP Server)

TripWire can wrap any stdio MCP server using a declarative TOML policy file (`[gateway]`, `[downstream]`, `[canaries]`, `[egress]`, `[[decoys]]`, `[tools]`, `[logging]`, `[limits]`):

```powershell
# Validate policy and print a masked summary (no secret values disclosed)
python -m tripwire --check --policy docs/examples/policy.toml

# Launch the gateway over stdio
python -m tripwire --policy docs/examples/policy.toml

# Run the end-to-end gateway smoke test
python scripts/gateway_smoke.py
```

See [`docs/gateway.md`](docs/gateway.md) for the complete TOML schema, outbound tool classifier rules, and MCP client configuration examples.
