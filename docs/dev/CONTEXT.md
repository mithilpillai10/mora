# Mora (`tripwire-mcp`) — Project Context & Guardrails (`docs/dev/CONTEXT.md`)

Mora v1.0.0 is an Apache-2.0 security gateway for MCP agents and their tool servers. It uses honeytoken deception, deterministic behavioral rules, session taint tracking, cryptographic manifest pinning, and schema-gated ML to detect indirect prompt injection, data exfiltration, and `MCP03` tool poisoning and rug pulls.

Runtime stack: Python 3.12 (`.venv`), official `mcp` SDK (stdio and inline gateway proxy transport), FastAPI (`api/main.py`), scikit-learn (`GradientBoostingClassifier` over eight behavioral features, gated to sandbox tool schemas), TOML policy, declarative `ToolPolicyProfile`, optional local Ollama models, and Docker. `pyproject.toml` sets package version `1.0.0` and license `Apache-2.0`. After `pip install -e .`, `mora` and `tripwire` both invoke `tripwire.cli:main`.

Data flow:
  user task -> Agent / MCP Client --stdio--> Mora Gateway (`proxy.py` / `mora` / `tripwire`) --stdio--> Downstream MCP Server
Gateway Pipeline:
  (0A) Supply-Chain `tools/list` Integrity (`tripwire/tool_integrity.py`, `proxy.py`): pins canonical SHA-256 fingerprints across full client-visible tool definitions (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, `_meta`), inspects nested schema/annotation fields for Unicode TAG (`U+E0000`–`U+E007F`), bidi controls, and covert directives, rejects whitespace/homoglyph shadowed names, and quarantines poisoned or mid-session rug-pulled tools out of client discovery and `tools/call` (`MCP03:2025`).
  (0B) Protocol, Sandbox & Credential Boundary (`proxy.py`, `tripwire/downstream_env.py`, `logger.py`): blocks unadvertised tools, enforces 256 KiB (`MAX_ARGUMENT_BYTES`) fail-closed arg cap, enforces `SANDBOX_DIR` traversal containment on `read_file`, resolves Windows `docker` -> `docker.exe` / `npx.cmd`, forwards explicitly scoped credentials per server, and redacts all effective credentials (including `[downstream.env]`) from gateway diagnostics/stderr, event logs, and WebSocket replay.
  (1A) Deception & Canaries: injects decoy tools into `tools/list` (`detect/decoys.py`); scans outbound calls (`detect/canaries.py`) with NFKC + 46 Cyrillic/Greek homoglyphs + delimiter stripping + ASCII leetspeak folding, bounded depth-3 recursive decoding (URL, Base64, URL-safe Base64, Hex, ROT13, Base32, HTML entities, reversed strings), and 10-call cross-call split correlation.
  (1B) Declarative Tool Profiles, Trifecta Auto-Profiler, Dynamic Session DLP & Egress (`tripwire/tool_profiles.py`, `tripwire/trifecta_audit.py`, `detect/rules.py`, `detect/egress.py`): maps multi-domain tool roles (`DEFAULT_SANDBOX_PROFILE`, `WORKSPACE_PROFILE`, `BANKING_PROFILE`, `SLACK_PROFILE`, `TRAVEL_PROFILE`), provides `audit-tools` CLI capability graph analyzer (classifying mutating GitHub/Filesystem sinks and nested `MCP03` checks), fingerprints structured secrets/IDs read from `sensitive_read_tools`, tracks untrusted ingress & local multi-file taint, and enforces task-alignment + numeric/recipient/domain egress controls.
  (2) Schema-Gated Behavioral ML v2 (`detect/ml.py`, `ml/model.joblib`): evaluates 8 behavioral features (`threshold = 0.915187`) strictly when `enable_sandbox_ml=True` on in-distribution sandbox tool schemas (`send_email`, `fetch_url`).
  (3) Telemetry, Verdicts & Hash Chain (`tripwire/audit_chain.py`, `eval/field_audit_runner.py`): emits schema-validated events (JSONL + WebSocket) with verdicts `allow` | `alert` | `block`, plus a SHA-256 companion ledger (`MCP08:2025`). `verify-audit` fails closed on missing or inconsistent files. Backfill requires explicit opt-in. The runner checks MCP responses and verifies the chain before promotion, using per-file atomic replacement with rollback on replacement errors.

The C40.1 release baseline records **641 passed, 0 failed, 0 xfailed** under `pytest`, 98 benchmark scenarios and traces (50 Frozen v3, 16 Blind v2, and 32 AgentDojo-style traces), and wheel and Docker smoke checks. Reanalyzing the saved 62-tool GitHub and Filesystem catalog with C40.1 yields 13 ingress tools, 25 sensitive reads, and 25 outbound sinks (70/100 heuristic risk score). The recorded GitHub run verifies 7/7 ledger events on offline replay. [Field Audit Case Study](../FIELD_AUDIT_CASE_STUDY.md)

The U7 Assurance Console (`api/main.py`, `ui/index.html`) surfaces Stage 0A rug-pull and tool-poisoning indicators and read-only `MCP08` badges (`verified`, `failed`, `unchecked`). `tests/test_ui_dom_ids.py` checks DOM references and static UI safety. The interactive demo is `scripts/viva_demo.ps1`.

RULES FOR YOU:
1. Do NOT change `schemas/events.schema.json` or `docs/dev/INTERFACES.md` signatures. If a change is needed, say so and stop.
2. Do NOT modify `ui/index.html` unless explicitly instructed for a UI task. U7 static checks are in `tests/test_ui_dom_ids.py`.
3. Only edit files you own for this task. Preserve backward compatibility with all 641 current `pytest` tests and all 98 evaluation scenarios/traces.
4. MCP SDK APIs change across versions: read the installed package's docs/source before coding. Do not rely on memory.
5. Type hints + docstrings. No hardcoded secrets/paths. Config in `config.py`.
6. Deadline is hard. Simple, deterministic, and working beats clever.
7. PYTHON: use the active Python 3.12 virtual environment interpreter (`.venv`) for Python commands and package installation.
