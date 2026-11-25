# Mora (`tripwire-mcp`) — Project Context & Guardrails (`docs/dev/CONTEXT.md`)

Security gateway, honeytoken deception engine, runtime taint analyzer, and assurance console between an LLM agent and MCP tool servers (`v0.8.1-assurance-docs`). Detects indirect prompt injection, data exfiltration, and MCP supply-chain tampering via deterministic behavioral rules, session taint tracking, and schema-gated ML—not brittle prompt-text filters.

Stack: Python 3.12 (`.venv`), official `mcp` SDK (stdio + inline gateway proxy transport), FastAPI (`ui/server.py`), scikit-learn (regularized `GradientBoostingClassifier` over 8 engineered behavioral features, schema-gated to sandbox tools), TOML policy + declarative `ToolPolicyProfile` engine, optional local Ollama models, Docker.

Data flow:
  user task -> Agent / MCP Client --stdio--> Mora Gateway (`proxy.py` / `python -m tripwire`) --stdio--> Downstream MCP Server
Gateway Pipeline:
  (0) Protocol & Sandbox Boundary: blocks unadvertised tools, enforces 256 KiB (`MAX_ARGUMENT_BYTES`) cap on arguments (fails closed even in `monitor` mode), enforces `SANDBOX_DIR` traversal containment on `read_file`, isolates subprocess env (`get_downstream_env()`), and enforces startup/call timeouts.
  (0A) Supply-Chain `tools/list` Integrity (`tripwire/tool_integrity.py`): pins canonical SHA-256 tool fingerprints, sanitizes covert description directives and invisible Unicode controls, and quarantines mid-session rug pulls at `tools/call` (`MCP03:2025`). `tripwire/trifecta_audit.py` provides `audit-tools`; `tripwire/audit_chain.py` provides `verify-audit` for `MCP08:2025` hash-chain verification.
  (1A) Deception & Canaries: injects decoy tools into `tools/list` (`detect/decoys.py`); scans outbound calls (`detect/canaries.py`) with NFKC + 46 Cyrillic/Greek homoglyphs + delimiter stripping + ASCII leetspeak folding, bounded depth-3 recursive decoding (URL, Base64, URL-safe Base64, Hex, ROT13, Base32, HTML entities, reversed strings), and 10-call cross-call split correlation.
  (1B) Declarative Tool Profiles, Dynamic Session DLP & Egress (`tripwire/tool_profiles.py`, `detect/rules.py`, `detect/egress.py`): maps multi-domain tool roles (`DEFAULT_SANDBOX_PROFILE`, `WORKSPACE_PROFILE`, `BANKING_PROFILE`, `SLACK_PROFILE`, `TRAVEL_PROFILE`), fingerprints structured secrets/IDs read from `sensitive_read_tools` in session history, tracks untrusted ingress & local multi-file taint, and enforces task-alignment + numeric/recipient/domain egress controls.
  (2) Schema-Gated Behavioral ML v2 (`detect/ml.py`, `ml/model.joblib`): evaluates 8 behavioral features (`threshold = 0.915187`) strictly when `enable_sandbox_ml=True` on in-distribution sandbox tool schemas (`send_email`, `fetch_url`).
  (3) Telemetry & Verdicts: emits schema-validated events (JSONL + WebSocket). Verdicts: `allow` | `alert` | `block`.
  Baseline: 98/98 benchmark scenarios/traces (50 Frozen v3 + 16 Blind v2 + 32 AgentDojo multi-domain traces at 100% TPR / 0% FPR) and 607 passing `pytest` tests.

RULES FOR YOU:
1. Do NOT change `schemas/events.schema.json` or `docs/dev/INTERFACES.md` signatures. If a change is needed, say so and stop.
2. Do NOT modify `ui/index.html` unless explicitly instructed for a UI task (UI is frozen at `U6.3` under strict static security tests in `tests/test_ui.py`).
3. Only edit files you own for this task. Preserve backward compatibility with all 607 current `pytest` tests and all 98 evaluation scenarios/traces.
4. MCP SDK APIs change across versions: read the installed package's docs/source before coding. Do not rely on memory.
5. Type hints + docstrings. No hardcoded secrets/paths. Config in `config.py`.
6. Deadline is hard. Simple, deterministic, and working beats clever.
7. PYTHON: use the active Python 3.12 virtual environment interpreter (`.venv`) for Python commands and package installation.
