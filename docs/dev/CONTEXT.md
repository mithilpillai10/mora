# TripWire-MCP
Security proxy between an LLM agent and MCP tool servers. Detects indirect
prompt injection via behavior, not text filters.

Stack: Python 3.12, official `mcp` SDK (stdio transport), FastAPI,
scikit-learn (TF-IDF features plus a small gradient boosting model), optional
local Ollama models, Docker.

Data flow:
  user task -> Agent(Ollama) -> TripWire proxy -> real MCP tools_server
Proxy: (1) injects decoy tools into tools/list, (2) checks every tools/call
with rules (decoy, canary, egress), then ML stage, (3) emits events (JSONL +
WebSocket). Verdicts: allow | alert | block.

RULES FOR YOU:
1. Do NOT change schemas/events.schema.json or docs/dev/INTERFACES.md signatures.
   If a change is needed, say so and stop.
2. Only edit files you own for this task.
3. MCP SDK APIs change across versions: read the installed package's
   docs/source before coding. Do not rely on memory.
4. Type hints + docstrings. No hardcoded secrets/paths. Config in config.py.
5. Deadline is hard. Simple and working beats clever.
6. PYTHON: use the active Python 3.12 virtual environment interpreter for
   Python commands and package installation.
