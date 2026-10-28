# TripWire-MCP
Security proxy between an LLM agent and MCP tool servers. Detects indirect
prompt injection via behavior, not text filters.

Stack: Python 3.11, official `mcp` SDK (stdio transport), FastAPI, scikit-learn,
sentence-transformers (MiniLM), Ollama (local victim model), Docker.

Data flow:
  user task -> Agent(Ollama) -> TripWire proxy -> real MCP tools_server
Proxy: (1) injects decoy tools into tools/list, (2) checks every tools/call
with rules (decoy, canary, egress), then ML stage, (3) emits events (JSONL +
WebSocket). Verdicts: allow | alert | block.

RULES FOR YOU:
1. Do NOT change schemas/events.schema.json or INTERFACES.md signatures.
   If a change is needed, say so and stop.
2. Only edit files you own for this task.
3. MCP SDK APIs change across versions: read the installed package's
   docs/source before coding. Do not rely on memory.
4. Type hints + docstrings. No hardcoded secrets/paths. Config in config.py.
5. Deadline is hard. Simple and working beats clever.
6.  PYTHON: always run `.venv\Scripts\python.exe`
  (e.g. `.venv\Scripts\python.exe -m pytest tests -v`). Never use bare
  `python` or `pip`; use `.venv\Scripts\python.exe -m pip`.