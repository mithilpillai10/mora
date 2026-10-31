# TripWire-MCP

TripWire is a stack canary for LLM agents: it detects indirect prompt injection through agent behavior at the MCP boundary, where tool calls can be observed and checked before they reach real tools.

## Architecture

```mermaid
flowchart LR
  U[User task] --> A[Agent] --> P[TripWire proxy]
  P --> R[Rules stage] --> M[ML stage] --> T[Real MCP tools]
  P --> E[Events] --> J[JSONL] --> API[API / WebSocket] --> D[Dashboard]
```

## Quick start

### Docker

```powershell
docker compose build
docker compose up api
docker compose run --rm bench
```

The bench runs in scripted mode by default and needs no Ollama. Results are
written to the mounted `eval/` and `logs/` folders. Stop the services with:

```powershell
docker compose down --remove-orphans
```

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

Scripted mode needs no Ollama. To install test dependencies as well, run
`python -m pip install -r requirements-dev.txt` in the activated environment.

## Using the dashboard

Open [http://localhost:8000](http://localhost:8000) in your browser. Use
`localhost`, not a LAN IP: other origins are rejected, and the page silently
falls back to demo data. Pick a scenario and press **Run attack**. Each run
takes about 20-40 seconds.

The left panel shows the scenario and its attack or task activity. The right
panel shows TripWire's observed tool calls and detection results, including
the verdicts and event details.

## How detection works

Detection has two stages. Stage one applies rules for decoy tools, canaries
(including decoded forms), and the egress allowlist. Stage two applies ML only
to calls that can send data outbound. The model is a one-feature task-call
similarity detector.

## What is included

| Folder or file | Purpose |
|---|---|
| `agent/` | Agent that connects tasks to MCP tools through TripWire. |
| `api/` | FastAPI and WebSocket endpoints for events and the dashboard. |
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

## Evaluation results

The evaluation contains 50 scenarios: 23 attacks and 27 benign cases. Counts below report caught attacks and benign false alarms.

| Method | Attacks caught | False alarms |
|---|---:|---:|
| Baseline | 3/23 | 2/27 |
| Rules v3 | 14/23 | 0/27 |
| Hybrid | 20/23 | 1/27 |

| Split | Rules v3 | Hybrid |
|---|---:|---:|
| Development set (13 attacks) | 10/13 | 13/13 |
| Blind set (10 attacks written separately) | 4/10 | 7/10 |

## Limitations

The scripted victim follows injected instructions; `llama3.2:3b` resisted 12/12 injections. The ML model is effectively one feature: task-call TF-IDF similarity. Training data is synthetic, and sample sizes are small. Known misses include Z03, Z08, and Z10; B14 is a false alarm. The API has no authentication and must stay on localhost.

## Future work

- Data-flow and taint tracking.
- Sensitive-data fingerprinting.
- External validation on public agent-attack traces.
- Testing against adaptive attackers.

## Testing

With the virtual environment activated and test dependencies installed, run:

```powershell
python -m pytest tests -q --timeout=120
```

Expected result: `222 passed, 17 xfailed`.


