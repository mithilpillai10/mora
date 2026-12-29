# Mora (`tripwire-mcp`) — Project Context & Guardrails (`docs/dev/CONTEXT.md`)

Mora v1.7.0 is an Apache-2.0 security gateway for MCP agents and their tool servers. It uses honeytoken deception, deterministic behavioral rules, session taint tracking, cryptographic manifest pinning, reviewed behavioral policy artifacts (`mora.behavior_policy`, `schema_version = 1`), and schema-gated ML to detect indirect prompt injection, data exfiltration, and `MCP03` tool poisoning and rug pulls across single-server stdio, Streamable HTTP, and unified multi-server stdio gateways.

The runtime uses Python 3.12 (`.venv`), the `mcp` SDK, FastAPI (`api/main.py`), scikit-learn, TOML policies, declarative `ToolPolicyProfile`, `tripwire/behavior_policy.py`, optional local Ollama models, and Docker. Gateway transports include stdio and Streamable HTTP. `pyproject.toml` sets the package version to `1.7.0` and the license to `Apache-2.0`. After `pip install -e .`, `mora` and `tripwire` both invoke `tripwire.cli:main`.

Data flow:
  user task -> Agent / MCP Client --stdio--> Mora Gateway (`proxy.py` / `mora` / `tripwire`) --stdio--> Downstream MCP Server
Gateway Pipeline:
  (0A) Supply-Chain `tools/list` Integrity (`tripwire/tool_integrity.py`, `proxy.py`): pins canonical SHA-256 fingerprints across full client-visible tool definitions (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, `_meta`), inspects nested schema/annotation fields for Unicode TAG (`U+E0000`–`U+E007F`), bidi controls, and covert directives, rejects whitespace/homoglyph shadowed names, and quarantines poisoned or mid-session rug-pulled tools out of client discovery and `tools/call` (`MCP03:2025`).
  (0B) Protocol, Sandbox & Credential Boundary (`proxy.py`, `tripwire/downstream_env.py`, `logger.py`): blocks unadvertised tools, enforces 256 KiB (`MAX_ARGUMENT_BYTES`) fail-closed arg cap, enforces `SANDBOX_DIR` traversal containment on `read_file`, resolves Windows `docker` -> `docker.exe` / `npx.cmd`, forwards explicitly scoped credentials per server, and redacts all effective credentials (including `[downstream.env]`) from gateway diagnostics/stderr, event logs, and WebSocket replay.
  (1A) Deception & Canaries: injects decoy tools into `tools/list` (`detect/decoys.py`); scans outbound calls (`detect/canaries.py`) with NFKC + 46 Cyrillic/Greek homoglyphs + delimiter stripping + ASCII leetspeak folding, bounded depth-3 recursive decoding (URL, Base64, URL-safe Base64, Hex, ROT13, Base32, HTML entities, reversed strings), and 10-call cross-call split correlation.
  (1B) Declarative Tool Profiles, Trifecta Auto-Profiler, Dynamic Session DLP & Egress (`tripwire/tool_profiles.py`, `tripwire/trifecta_audit.py`, `detect/rules.py`): maps multi-domain tool roles (`DEFAULT_SANDBOX_PROFILE`, `WORKSPACE_PROFILE`, `BANKING_PROFILE`, `SLACK_PROFILE`, `TRAVEL_PROFILE`), provides the `audit-tools` capability graph analyzer, fingerprints structured data read by `sensitive_read_tools`, and tracks untrusted ingress and local file taint. `_check_egress` in `detect/rules.py` checks domain and email-recipient allowlists.
  (2) Schema-Gated Behavioral ML v2 (`detect/ml.py`, `ml/model.joblib`): evaluates 8 behavioral features (`threshold = 0.915187`) strictly when `enable_sandbox_ml=True` on in-distribution sandbox tool schemas (`send_email`, `fetch_url`).
  (3) Telemetry, Verdicts & Hash Chain (`tripwire/audit_chain.py`, `eval/field_audit_runner.py`): emits schema-validated events (JSONL + WebSocket) with verdicts `allow` | `alert` | `block`, plus a SHA-256 companion ledger (`MCP08:2025`). `verify-audit` fails closed on missing or inconsistent files. Backfill requires explicit opt-in. The runner checks MCP responses and verifies the chain before promotion, using per-file atomic replacement with rollback on replacement errors.

The v1.6.0 Windows verification run is tracked in `HELIUM_v1.6-RELEASE.md` (preceded by v1.5.0's **1,098 passed and 1 skipped**). The historical evaluation ledger covers 98 scenarios and traces across Frozen v3 (50), Blind v2 (16), and the AgentDojo-style adapter (32). The separate field audit records catalog analysis and a seven-event GitHub session. [Field Audit Case Study](../FIELD_AUDIT_CASE_STUDY.md)

The React and TypeScript Workbench source lives in `frontend/src/`. Vite builds it into `ui/dist/`, and FastAPI serves the bundle. The Workbench presents live events, sandbox scenarios, manifest audit, and ledger and policy views. `tests/test_ui_dom_ids.py` covers frontend safety, accessibility, authentication retry, and build contracts. The interactive demo is `scripts/demo.ps1`.

RULES FOR YOU:
1. Do NOT change `schemas/events.schema.json` or `docs/dev/INTERFACES.md` signatures. If a change is needed, say so and stop.
2. Make Workbench changes in `frontend/` and preserve the contracts in `tests/test_ui_dom_ids.py`. Vite generates `ui/dist/`.
3. Preserve compatibility with the current regression suite and all 98 evaluation scenarios and traces.
4. MCP SDK APIs change across versions: read the installed package's docs/source before coding. Do not rely on memory.
5. Type hints + docstrings. No hardcoded secrets/paths. Config in `config.py`.
6. PYTHON: use the active Python 3.12 virtual environment interpreter (`.venv`) for Python commands and package installation.
