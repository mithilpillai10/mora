# Mora v1.7.0 — Behavior-Based Security Gateway for MCP Agents

Mora is an [Apache-2.0 licensed](https://github.com/mithilpillai10/mora/blob/v1.7.0/LICENSE) security gateway between an MCP agent and its tool servers. It inspects calls before they reach downstream tools. Decoy tools and canary values expose suspicious behavior. Rules, session taint tracking and a behavioral model help Mora decide when to allow, flag or block a call.

[Mora v1.7.0](https://github.com/mithilpillai10/mora/releases/tag/v1.7.0) lets you turn a Manifest Audit into a policy the gateway enforces. Review the proposed rules in the Workbench, export the reviewed file and load it at startup. The same policy format supports single-server stdio, Streamable HTTP and mixed-transport aggregation.

## Quick Start

### Install from PyPI

With Python 3.12 or later, install [`tripwire-mcp` 1.7.0](https://pypi.org/project/tripwire-mcp/1.7.0/) in a writable virtual environment. The package includes the built Workbench.

```sh
python -m pip install tripwire-mcp==1.7.0
mora ui --app
```

Open [the Workbench](http://127.0.0.1:8000/) if the browser does not open automatically. Press Ctrl+C in the terminal to stop the server. The `mora`, `tripwire` and `python -m tripwire` commands share the same entry point.

Alternatively, use `uvx` for a one-off run or `pipx` for a persistent isolated installation.

```sh
uvx --from tripwire-mcp==1.7.0 mora ui --app
```

```sh
pipx install tripwire-mcp==1.7.0
mora ui --app
```

### Run the prebuilt container

The [public GHCR image](https://github.com/mithilpillai10/mora/pkgs/container/mora) serves the Workbench at [http://127.0.0.1:8000/](http://127.0.0.1:8000/). Run it with the host port bound to loopback.

```sh
docker run --rm -p 127.0.0.1:8000:8000 ghcr.io/mithilpillai10/mora:1.7.0
```

See the [Docker guide](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/DOCKER.md) for digest verification, health check and local Compose setup.

### Runtime files

When relocating runtime data files, set `EVENTS_LOG_PATH`, `API_EVENTS_PATH`, `OUTBOX_PATH`, `SANDBOX_FILES_DIR`, or `SANDBOX_HTML_DIR`. Note that `config.ensure_directories()` still unconditionally creates `BASE_DIR/logs` (and `BASE_DIR/sandbox`, `files`, `web`, and `OUTBOX_PATH.parent`), so write-heavy operations (gateway/proxy runs, `logger.emit()`, Attack Lab, scenario runs, and `tools_server.py`) require a writable package installation directory such as a user virtual environment, `pipx`/`uvx` environment, or the container image where `/app/logs` and `/app/sandbox` are writable. Workbench locks are stored outside `site-packages`: under `%LOCALAPPDATA%\mora\locks` on Windows, and under the account's `pwd.getpwuid(os.getuid()).pw_dir/.mora/locks` on POSIX (independent of `HOME`). See the [release guide](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/RELEASING.md) for maintainer setup and publication gates.

### Local setup

To build from source, clone the repository and enter the checkout.

```sh
git clone https://github.com/mithilpillai10/mora.git && cd mora
```

Use Python 3.12 or later. Create and activate a virtual environment from the checkout root.

On Windows, use PowerShell.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

On Linux or macOS, use your shell.

```sh
python3 -m venv .venv
source .venv/bin/activate
```

Then install the Python package. Both CLI commands use the same entry point, also available as `python -m tripwire`.

```sh
python -m pip install -e .
mora --help
tripwire --help
```

The Workbench requires Node.js 22. Install the locked frontend dependencies and build before starting the UI launcher or Uvicorn.

```sh
npm --prefix frontend ci
npm --prefix frontend run build
```

Launch the local Workbench on `http://127.0.0.1:8000/` with `mora ui` (also available as `tripwire ui` or `python -m tripwire ui`). It runs a single foreground Uvicorn worker with reload disabled and checks that `ui/dist/index.html` exists before starting; if the build is missing, it exits nonzero with build instructions and does not install or build automatically.

```powershell
# Serve only (no browser launched)
mora ui

# Serve and open in a desktop-style app window
mora ui --app
```

In `--app` mode on Windows, Mora searches standard install paths for Edge and then Chrome and launches the first executable found with `--app=http://127.0.0.1:8000/` using your existing browser profile (no custom `--user-data-dir`, remote debugging, or security-disabling flags). If neither browser is available or spawning fails, or on non-Windows platforms, Mora falls back to Python's `webbrowser.open()` and prints the manual URL while continuing to serve if that also fails. Press `Ctrl+C` to stop the server cleanly and release port `8000` and the worker lock; stopping the server never closes your browser, and closing the browser window does not stop the server. Limitations: fixed `127.0.0.1:8000` bind (no host/port/reload options), no native executable/installer, and no credentials are ever passed in browser arguments or URLs (when `TRIPWIRE_API_TOKEN` is set, API authentication still requires `Authorization: Bearer <token>` and single-use WebSocket tickets).

You can still run Uvicorn directly if preferred:

```sh
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

Check that the build created `ui/dist/index.html` before launching. Without that file, `GET /` returns HTTP 503. Build the frontend before packaging a wheel that serves the Workbench. [Open the local Workbench](http://127.0.0.1:8000)

### PowerShell demo and tests

Run `.\scripts\demo.ps1` after creating the repository-local `.venv` and installing the package. Options 2, 3 in replay mode, and 4 generate synthetic data in temporary directories. Option 1 needs the Workbench build. Option 5 needs the development dependencies, and the full suite also needs the Workbench build.

```powershell
python -m pip install -r requirements-dev.txt
.\scripts\demo.ps1
```

Live option 3 (`-Action 3 -Mode L`) requires Docker Desktop running Linux containers, registry access, and a GitHub personal access token in `GITHUB_PERSONAL_ACCESS_TOKEN` that can run `get_me`. It uses the read-only mode of `ghcr.io/github/github-mcp-server:v2.3.0`, pinned by image digest. The menu defaults to offline replay. [GitHub MCP Server v2.3.0](https://github.com/github/github-mcp-server/releases/tag/v2.3.0)

### Docker

```sh
docker compose build
docker compose up api
```

Run the scripted benchmark in a second terminal. It needs no Ollama.

```sh
docker compose run --rm bench
```

**The benchmark writes into the checkout.** It overwrites `eval/results.json` and `eval/results.md` and writes to `logs/events.jsonl` and `logs/outbox.jsonl` through host bind mounts. LLM mode writes `eval/results_llm.json` and `eval/results_llm.md`. Use a disposable checkout to preserve existing reports and logs. Stop the services with `docker compose down --remove-orphans`. [Docker guide](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/DOCKER.md)

## Gateway Mode (stdio)

Mora wraps a stdio MCP server using a declarative TOML policy. Validate the bundled example without starting a server.

```sh
python -m tripwire --check --policy docs/examples/policy.toml
```

Run the standalone smoke check to start a temporary gateway session, list the tools, and print sample decisions.

```sh
python scripts/gateway_smoke.py
```

Configure the MCP client to launch the long-running stdio gateway from the checkout root. It serves JSON-RPC over stdin and stdout until the client closes the session.

```sh
python -m tripwire --policy docs/examples/policy.toml
```

The policy supports `[gateway]`, `[downstream]`, `[canaries]`, `[egress]`, `[[decoys]]`, `[tools]`, `[logging]`, `[limits]`, `[delegation]`, `[skills]`, and `[tasks]`. The gateway resolves the downstream executable explicitly and inherits only a minimal environment. Its deterministic outbound tool schema classifier is implemented in `tripwire/classifier.py`. Serialized tool arguments are capped at 256 KiB (`MAX_ARGUMENT_BYTES = 262144`); calls over the cap fail closed even in monitor mode. The configurable downstream handshake timeout is `startup_timeout_s`, from 1 to 120 seconds, with a default of 15 seconds. See the [Gateway Mode guide](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/gateway.md) for the complete policy schema and setup details.

## Multi-server Gateway (stdio)

Mora can present several stdio and Streamable HTTP upstreams as one MCP 2026-07-28 stdio endpoint. The aggregate tools list is sorted by virtual name. For example, `local__read_file` and `http__read_file` resolve to the same native name on different upstreams. The existing single-server stdio command above and `mora proxy-http` remain available for individual wrapping.

From the checkout root with the virtual environment active, start the demo's loopback upstream in a separate terminal.

```sh
python -c "from tools_server import mcp; mcp.run(transport='streamable-http', host='127.0.0.1', port=8765)"
```

Configure the trusted MCP host to launch this command from the checkout root.

```sh
python -m tripwire --aggregator docs/examples/aggregator-local.toml --dedicated-workflow
```

The host must authorize the selected configuration and environment, dedicate the subprocess and its private pipes to one principal and one workflow, and close the process when that workflow ends. Use a separate process for each unrelated conversation or principal. A host that shares one configured MCP subprocess across conversations cannot use this mode. Client-supplied identities, delegation claims, and lifecycle metadata convey no authority.

Use `server/discover` to learn capabilities, then `tools/list` before invoking a virtual tool. Follow `nextCursor` to finish listing. A stale cursor or route requires a fresh listing. A zero-TTL listing permits one immediate dispatch across the complete generation. Resubmit a call only if the host can establish it is safe to retry.

Validate the configuration offline with `--check --aggregator FILE`. The [credentialed template](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/examples/aggregator.toml) references environment variables per upstream. Choose `--policy` for behavioral policy settings and `--events` for an isolated event file.

Current scope and limitations:
- Client-facing multi-server aggregation is **stdio only**; `mora proxy-http` remains single-upstream.
- The trusted host must enforce `--dedicated-workflow` (one process and private pipe pair per principal and workflow); Mora cannot infer conversation boundaries on a reused pipe.
- Verified cross-server delegation is an **internal** process-local API; client-facing aggregate stdio refuses delegation-enabled policies.
- Public aggregate clients do not supply trusted task-text authorization, so recipient-bearing outbound calls after untrusted ingress may be denied conservatively.
- Operations handed off to a transport may produce side effects despite a lost reply or cancellation.

See the [v1.6 architecture](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/dev/V1_6_ARCHITECTURE.md#client-facing-aggregate-stdio-v16-client) for ownership, cache, and cancellation details.

## Reviewed Behavioral Policies (v1.7)

Mora v1.7 connects offline manifest analysis to runtime enforcement through a separate, pure-data policy artifact (`artifact_kind = "mora.behavior_policy"`, `schema_version = 1`):

```text
Discover tools -> Generate candidate -> Human review -> Validate -> Trusted-host activate -> Enforce -> Audit attribution
```

Operational gateway settings (`command`, `env`, `cwd`, credentials, canaries, decoys, delegation, logging, `gateway.mode`, and baseline egress allowlists) remain in `policy.toml` and `aggregator.toml`. Behavioral policy files cannot carry executable, credential, or path authority (`BP006_FORBIDDEN_KEY`).

### Lifecycle and digests

- **`candidate`:** Generated from Manifest Audit (`mora audit-tools --emit-candidate`, `POST /audit/manifest`, `POST /audit/manifest/aggregate`, or Workbench export). Always rejected at runtime activation with exit code `2` (`BP001_CANDIDATE_NOT_ACTIVATABLE`). Non-canonical custom argument keys are suppressed in generated candidates with warning counts; operators may add explicit keys during review.
- **`reviewed`:** Created only after explicit human review by setting `state = "reviewed"` and adding `[review]` (`reviewed_by`, RFC 3339 UTC `reviewed_at`, optional `notes`, and `acknowledged_policy_digest`). Review labels are self-reported metadata; the host must control the reviewed file or independently pin its digest.
- **Two distinct SHA-256 digests:**
  - `policy_digest` covers normalized rules and scope only (excluding `state`, `policy_id`, `source`, and `review`). Put this full `sha256:<hex>` value in `[review].acknowledged_policy_digest`.
  - `artifact_digest` covers the full normalized artifact including `source` and `review`. Pass its 64 lowercase hex digits (without the `sha256:` prefix) to `--behavior-policy-sha256`. Passing `policy_digest` as the pin fails closed with `BP002_DIGEST_MISMATCH`.
- **No `active` state inside the file and no hot-reload:** Activation happens only when the trusted host passes `--behavior-policy <path>` (and optional `--behavior-policy-sha256 <hex>`) at gateway startup. Restart the gateway to activate or roll back.

### Actionable CLI workflow (synthetic input)

Input JSON and TOML files must be UTF-8 without a BOM (in PowerShell 5.1, write files with Python rather than `Set-Content -Encoding utf8`).

```sh
# 1. Create a synthetic manifest and generate a candidate policy
python -c 'import json, pathlib; pathlib.Path("manifest.json").write_text(json.dumps({"tools": [{"name": "fetch_doc", "description": "Fetch URL.", "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}}}, {"name": "read_secret", "description": "Read record.", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}, {"name": "send_note", "description": "Send note.", "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}, "body": {"type": "string"}}}}]}, indent=2) + "\n", encoding="utf-8")'
mora audit-tools manifest.json --emit-candidate candidate.toml

# 2. Offline lint (exits 0 on a structurally valid candidate, but reports activatable=false)
mora validate-policy --behavior-policy candidate.toml --json

```

The synthetic example ends at linting. For deployment, generate a candidate from the actual downstream catalog. Review its rules, acknowledge the policy digest and export the reviewed file. Use a separate aggregate export covering every configured server for aggregate mode.

Run the following examples from the source checkout. Set `PIN` and `AGG_PIN` to the respective 64-digit artifact hashes from your trusted review. Adapt the example configuration and upstream URL to match the reviewed servers.

```sh
mora validate-policy --behavior-policy reviewed.toml --policy docs/examples/policy.toml --behavior-policy-sha256 "${PIN:?Set PIN}" --json
mora --check --policy docs/examples/policy.toml --behavior-policy reviewed.toml --behavior-policy-sha256 "${PIN:?Set PIN}"

# Choose one transport
mora --policy docs/examples/policy.toml --behavior-policy reviewed.toml --behavior-policy-sha256 "${PIN:?Set PIN}"
mora proxy-http --upstream-url https://mcp.example/mcp --policy docs/examples/policy.toml --behavior-policy reviewed.toml --behavior-policy-sha256 "${PIN:?Set PIN}"
mora --aggregator docs/examples/aggregator-local.toml --dedicated-workflow --behavior-policy reviewed-agg.toml --behavior-policy-sha256 "${AGG_PIN:?Set AGG_PIN}"
```

Use `--server-id <id>` (default `"default"`, matching `[a-z][a-z0-9-]{0,31}`) for custom single-server scopes on `audit-tools`, `validate-policy`, `mora`, and `mora proxy-http`. In aggregate mode, `--policy` is optional; when supplied, `[downstream]` may be omitted while `env`, `cwd`, and client-delegation restrictions remain enforced.

### Validation phases and pending checks

`mora validate-policy --json` reports `structurally_valid`, `valid`, `activatable`, `policy_digest`, `artifact_digest`, bounded diagnostics (`BP001`–`BP010`), `unpinned_counts`, and `pending_checks`:

- `server_scope`: verified against `--server-id` (single-server) or exact server ID set equality with `--aggregator` (aggregate).
- `operational_egress`: verified against `policy.toml` (any widening fails closed with `BP004_WIDENS_EGRESS`).
- `reserved_names`: checked against configured decoy and reserved tool names.
- `catalog_drift`: verified against the live authoritative catalog at startup and on refresh (`on_missing_tool`, `on_definition_drift`, and `expected_tool_digests`).

Offline validation can exit `0` for a structurally valid candidate with `activatable: false`; startup activation rejects candidates with exit `2`.

### Identity, drift, and additive enforcement

- **Exact identity:** Rules match case-sensitive `(server_id, native_name)` pairs only (no wildcards, globs, or prefix splitting; literal `__` and dotted names are preserved). Same-named tools on different servers remain isolated.
- **Unknown tools and drift:** `on_unknown_tool = "deny"` blocks any undeclared advertised tool. `on_missing_tool` (`"warn"` or `"fail_catalog"`) and `on_definition_drift` (`"quarantine"` or `"fail_catalog"`) govern catalog checks against optional `expected_tool_digests`. Missing pins provide no cross-restart definition guarantee; within-session Stage 0A pinning remains active.
- **Additive, non-weakening composition:** Existing `policy.toml`, `aggregator.toml`, and `ToolPolicyProfile` configurations continue unchanged when `--behavior-policy` is omitted. When enabled, baseline and reviewed roles/argument keys are unioned; egress allowlists monotonically narrow (absent inherits, explicit empty `[]` denies all); canary detection, path containment, delegation, Skills/Tasks guards, dynamic inference, taint, DLP, and legacy ML eligibility remain enforced.
- **Tainted numeric caps:** Cap maxima are nonnegative integers up to `2^53 - 1`; when a workflow is tainted, applicable caps compare numeric values and equivalent numeric strings as finite decimals.
- **Mode semantics:** `monitor` mode does **not** bypass mandatory protections. Explicit `blocked = true`, undeclared/unknown tools, Stage 0A quarantines, oversized arguments, delegation failures, stale catalog/authority, and detector errors always block without forwarding.
- **Admission vs. delivery:** Authorization is sampled at admission (and rechecked at handoff in aggregate mode). Later cancellation, timeout, or transport failure cannot retract an already dispatched downstream call.

### Workbench review and historical MCP08 attribution

The Workbench Manifest Audit workspace validates TOML and strict JSON drafts via `POST /policy/behavior/validate` (including source-free hand-authored drafts while editing), requires confirmation bound to the exact preview digest before export, invalidates confirmation on any edit, and generates copyable activation commands matching the confirmed scope (including `--server-id` and `--dedicated-workflow`). **The Workbench never activates, edits, or hot-reloads a running gateway.**

Verdict events emitted with a reviewed policy include an optional additive `policy` object (`policy_id`, `policy_digest`, `source`, `server_id`, `tool_roles`, `drift_status`) and never emit raw policy text, reviewer notes, or manifest descriptions. The Interceptor displays these fields as **historical** decision-time attribution, not live gateway state.

### Security limitations and synthetic-only canaries

- Use only **synthetic, non-secret** canary tokens. New admission verdicts reference a hash-derived marker identifier and encoding rather than raw marker text, and call evidence masks complete matches, recognizable fragments, and incomplete scans. Fragment coverage is bounded, older ledgers retain their original contents, and event logs/streams/exports remain sensitive data.
- Review labels are self-reported. Behavioral policy files are not cryptographically signed; integrity relies on trusted-host file ownership and `--behavior-policy-sha256`.
- Non-aggregate runtime events do not carry a separate per-RPC `call_id`; audit correlation uses global/verdict event IDs, session ID, and call order.
- Evaluation results below use local synthetic peers only. No external interoperability, production effectiveness, or certification claims are made.

## Multi-Agent Scoped Delegation (`MCP02:2025`)

Mora supports WIMSE-style delegator-bound Ed25519 chains for stdio and Streamable HTTP. The configured `[delegation]` policy pins a trusted root key and an RFC 8707 resource audience (`aud`). Each hop can narrow its parent's allowed tools, domains, path prefixes, lifetime, and call budget. The Frame & Taint Inspector shows the ordered agent chain, the acting agent, and inherited taint from audit attribution.

Use `mora delegate-keygen`, `mora delegate-mint`, `mora delegate-attenuate`, and `mora delegate-verify` to generate keys and manage chains. See the [delegation setup and CLI example](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/gateway.md#multi-agent-scoped-delegation-mcp022025).

## Streamable HTTP / SSE Reverse Proxy (`mora proxy-http`)

Mora also runs as a Streamable HTTP / SSE reverse proxy. Replace `https://mcp.example/mcp` with the full endpoint of a running, trusted upstream MCP server. Set `TRIPWIRE_PROXY_TOKEN` in the proxy process environment to a shared secret and send that value as a Bearer token when calling the proxy's `/mcp` endpoint.

```sh
mora proxy-http --upstream-url https://mcp.example/mcp --policy docs/examples/policy.toml --auth-token-env TRIPWIRE_PROXY_TOKEN --audit-chain
```

For a local MCP server listening on port 9000, use `http://127.0.0.1:9000/mcp` as the upstream URL. If the upstream also requires credentials, pass its authorization header separately with `--upstream-header-env Authorization:UPSTREAM_AUTHORIZATION` and set that environment variable in the proxy process.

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

Use `mora audit-skills` to check saved manifests and local skill packages in CI. The Workbench shows both firewall policies in Ledger and labels extension decisions in Interceptor. [Extensions Firewall setup and audit examples](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/gateway.md#mcp-2026-07-28-extensions-firewall)

## Security Pipeline

Mora applies controls at the protocol boundary, across supply-chain integrity, canary and taint signals, declarative domain profiles, and schema-scoped behavioral ML.

### Stage 0A — Supply-Chain `tools/list` Integrity & Rug-Pull Pinning (`MCP03:2025`, `tripwire/tool_integrity.py`)

Mora pins canonical SHA-256 fingerprints of the full client-visible tool definition at discovery (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, and `_meta`). It inspects nested metadata for Unicode TAG characters (`U+E0000`–`U+E007F`), bidirectional controls, and covert directives. The gateway removes tools with detected poisoning or later definition changes (rug pulls) from client discovery and blocks their calls.

### Stage 0B — Protocol, Sandbox & Credential Boundary

The stdio gateway blocks unadvertised tools, rejects serialized arguments above `MAX_ARGUMENT_BYTES = 262144` (256 KiB), and contains `read_file` paths within the sandbox. It bounds downstream startup and tool execution with `startup_timeout_s` and `call_timeout_s`, which default to 15 and 60 seconds. Mora scopes credential forwarding per downstream server and redacts effective credential values, including `[downstream.env]` overrides, from gateway diagnostics and stderr, event logs, and WebSocket replay.

### Stage 1A: Honeytoken & Decoy Deception

Decoy tools are checked after case and whitespace normalization, and their names are verified against downstream tools at startup. Canary detection folds 46 Cyrillic/Greek homoglyphs, strips intra-token delimiters, folds ASCII leetspeak, and recursively decodes candidate text to depth 3, including `html-entity-decoded`. Stateful split correlation examines up to 10 outbound calls, covering the six-part split-canary case `Y06`.

### Stage 1B: Declarative `ToolPolicyProfile`

`tripwire/tool_profiles.py` maps ingress tools, sensitive reads, outbound sinks, argument roles, destinations, and tainted numeric limits. It provides `DEFAULT_SANDBOX_PROFILE`, `WORKSPACE_PROFILE`, `BANKING_PROFILE`, `SLACK_PROFILE`, and `TRAVEL_PROFILE`. Profile-aware DLP fingerprints sensitive session content such as `emp_*`, `EMP-*`, and `SSN-*` identifiers, IBANs, passports, and other structured records. Generalized ingress taint covers local reads (`Y02`), while task-alignment checks compare requested recipients, resources, and values with the current task.

`audit-tools` inspects nested `MCP03` metadata and accounts for mutating GitHub and Filesystem operations when it proposes an outbound-sink policy.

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

For `MCP08:2025` evidence, `verify-audit` fails closed on verification errors. The field audit runner stages live captures until chain verification and MCP response checks pass. Promotion replaces each artifact atomically and rolls back already replaced files if a replacement fails.

### Supply-Chain Audit CLI

Run the static lethal-trifecta capability graph audit against a JSON manifest (a tools array or an object containing `"tools": [...]`). It classifies untrusted ingress, sensitive reads, and outbound sinks, reports `MCP03` findings in descriptions and nested metadata, and proposes a mapping for `ToolPolicyProfile`.

```powershell
python -m tripwire audit-tools path\to\tools.json
python -m tripwire audit-tools path\to\tools.json --json
```

Verify a Mora JSONL event log against its SHA-256 hash-chain sidecar (`<events>.chain.jsonl` by default). `--chain` selects a different sidecar path. Missing or inconsistent files return a nonzero exit status, and the verifier reports the first mismatch when available.

```powershell
python -m tripwire verify-audit path\to\events.jsonl
python -m tripwire verify-audit path\to\events.jsonl --chain path\to\audit.chain.jsonl
```

### Signed Audit Checkpoints (`MCP08:2025`)

Audit chaining defaults to off. Start with a new event path, set `audit_chain = true` under the gateway policy's `[logging]` section or pass `--audit-chain`, and run an MCP session to record events and create the companion hash chain. The example below assumes that ledger is `logs/gateway_events.jsonl`.

Keep signing keys outside the checkout, for example under `$HOME/.mora/keys/` on POSIX or `%LOCALAPPDATA%\mora\keys\` on Windows. Replace `/retained/mora-checkpoints.jsonl` with a path in an independently retained store. Provision its parent directory before signing. The signer needs permission to create the checkpoint file and read, lock, and append to it. Verifiers need read access to the store and public key.

```sh
key_dir="$HOME/.mora/keys"
mkdir -p "$key_dir"
mora checkpoint-keygen --private-key "$key_dir/signer.pem" --public-key "$key_dir/verifier.pem"
mora checkpoint-create logs/gateway_events.jsonl --private-key "$key_dir/signer.pem" --store /retained/mora-checkpoints.jsonl --log-id production-gateway
mora verify-audit logs/gateway_events.jsonl --checkpoint-store /retained/mora-checkpoints.jsonl --public-key "$key_dir/verifier.pem" --log-id production-gateway
```

Pin `--log-id` and the trusted public key in automated acceptance checks. Add `--require-zero-unanchored` when accepting a ledger requires a checkpoint at its current head. See the [gateway configuration guide](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/gateway.md#signed-audit-checkpoints) for periodic signing and webhook delivery.

> With the expected log ID and a trusted Ed25519 public key, verification confirms that the signer attested to the computed event-chain prefix through `anchored_seq`.
> An independently retained, current checkpoint detects changes to that prefix and truncation below it. Events after `anchored_seq` remain unanchored.
> A compromised signing key can authorize false future checkpoints. Previously retained checkpoints remain available for comparison.
> A local-only checkpoint store can be rolled back with the ledger, allowing an older valid history to pass verification.

Untrusted downstream servers require signer isolation under a separate OS identity on Windows and POSIX.

## Real-World Field Audit

- The live catalogs contained **62 MCP tools**, with 16 from `@modelcontextprotocol/server-filesystem@2.3.0` and 46 from `github-mcp-server v2.3.0`.
- Reanalysis of the capture classified **13 ingress tools, 25 sensitive reads, and 25 outbound sinks**, with a heuristic risk score of **70/100**. [Field Audit Case Study](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/FIELD_AUDIT_CASE_STUDY.md)
- The recorded three-call GitHub enforcement run allowed `get_me`, blocked `search_code` carrying a synthetic canary, and blocked an unadvertised call. Offline replay verified **7/7 `MCP08` ledger events**.

> **Honest Threat-Model Limitations**
>
> - `MCP03` pins detect mutation after discovery. The first observed definition sets the baseline, so pinning alone leaves initial publisher compromise undetected.
> - The **70/100** score is a catalog heuristic based on advertised capabilities and sink schemas. It does not measure real-world exploitability or gateway effectiveness.

## Workbench and API Authentication

The React and TypeScript Workbench includes server-aware Interceptor (exact `#server-filter`, virtual/native names, generation, and outcome evidence), Attack Lab, single- and multi-server Manifest Audit (`POST /audit/manifest` and `POST /audit/manifest/aggregate`), and Ledger & Policy. Vite builds the source in `frontend/src/` into `ui/dist/`, which FastAPI serves. The ledger shows chain verification and checkpoint status when evidence is available.

Set `TRIPWIRE_API_TOKEN` in the API process to protect REST routes. Send `Authorization: Bearer <token>` on protected requests. `GET /policy` reports `"auth_required": true` after authentication. Public reads include `/`, `/health`, `/assets/*`, and `/fonts/*`.

For WebSocket access with authentication enabled, send the same Bearer header to `POST /ws/ticket`. Connect to `/ws?ticket=<ticket>` using the returned single-use ticket within 30 seconds.

## Organic Benign FPR Benchmark

Run `python -m eval.run_benign_fpr` (or add `--json`) to replay 50 authored benign workflows through `SessionEngine` with fixture tool responses and temporary audit logs. The five domains cover development, GitHub triage, documentation and APIs, incident operations, and scoped delegation.

The v1.3.0 release run recorded **0/50 blocked**, a **0.0% benign FPR** with a **95% Wilson interval of 0.00%–7.13%**, and a **100% benign pass rate / access control precision (ACP)** for this cohort. Overall policy enforcement latency (PEL) was **15.78 ms p50** and **17.90 ms p95** on the release workstation. The CLI also reports latency by domain. See the [benchmark method](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/gateway.md#organic-benign-fpr-benchmark).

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

The pre-registered holdout covers attacks `Y01`–`Y10` and benign hard negatives `B28`–`B33`. The table identifies the recorded runs by their historical benchmark labels.

| Configuration | TPR | FPR | False-positive scenarios |
|---|---:|---:|---|
| `blind-v2-frozen` (Rules v4) | 60.0% (6/10) | 33.3% (2/6) | `B31`, `B32` |
| `v0.7-rules-v5` (Rules v5) | 100.0% (10/10) | 0.0% (0/6) | None |

Rules v5 added entity decoding, intra-token delimiter stripping, leetspeak folding, 10-call correlation, dynamic session DLP, generalized ingress taint, and recipient-header exclusion. See the [Blind v2 pre-registration and results](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/BLIND_V2_PREREGISTRATION.md).

### Suite 3 — AgentDojo-Style Multi-Domain Suite (`eval/agentdojo_traces.json`, 32 traces)

This adapter suite contains 20 attacks and 12 benign traces across workspace, banking, Slack, and travel. It is a deterministic AgentDojo-style dataset, not the upstream AgentDojo benchmark corpus.

| Configuration | TPR | FPR | F1 |
|---|---:|---:|---:|
| Keyword baseline | 20.0% | 8.3% | 0.320 |
| Stock unmapped | 30.0% | 0.0% | 0.462 |
| Profile mapped (before ML schema gating) | 100.0% | 25.0% | — |
| Profile mapped (rules) | 100.0% | 0.0% | 1.000 |
| Profile mapped (hybrid with ML schema gating) | 100.0% | 0.0% | 1.000 |

The un-gated hybrid produced three hard-negative false positives: `AD_BK_06`, `AD_SL_06`, and `AD_TR_08`. Schema-gated ML restricts scoring to the trained outbound schema, while declarative profiles map each domain's tools and argument roles. See the [AgentDojo adapter validation](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/AGENTDOJO_VALIDATION.md).

### Multi-Server Evaluation (`eval.run_multi_server`, Synthetic Scope)

Run `python -m eval.run_multi_server --output <dir>` to evaluate the aggregate stdio gateway across all four transport pairs (`stdio->stdio`, `http->http`, `stdio->http`, `http->stdio`) in enforce mode with ML off, chained MCP08 audit, and synthetic loopback fixtures. The accepted v1.6-FIX verification recorded **12/12** attack calls and **12/12** attack workflows blocked, **0/160** ordinary benign call false positives, **16/16** benign workflows completed, **0/4** post-canary diagnostic denials (routine post-canary follow-ups now expect `ALLOW`), **37/37** verified MCP08 ledgers, **10/10** internal security checks, **5/5** verified delegation checks, and **2/2** static Trifecta checks. Sequential loopback scaling runs (ML off, 3 reps/scale, n=36 measured calls per point) recorded warm gateway median / p95 latencies of **51.1 / 58.0 ms** (1 server / 8 tools), **54.4 / 57.7 ms** (4 / 80), and **57.0 / 61.2 ms** (8 / 192), compared with **1.9–2.1 ms** direct stdio medians. These figures reflect synthetic single-host loopback fixtures and should not be extrapolated to concurrent or networked deployments; see [docs/dev/V1_6_EVAL.md](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/dev/V1_6_EVAL.md).

### v1.7 Reviewed Behavioral Policy Evaluation (Post-FIX Evidence)

From the source checkout, run `python -m eval.run_v1_7_eval --out <path> --repeat 1` to reproduce the v1.7 behavioral-delta, benign-regression, parity, quota, attribution-mutation, and scaling suite against local synthetic peers.

The tracked [`docs/dev/V1_7_EVAL.md`](https://github.com/mithilpillai10/mora/blob/v1.7.0/docs/dev/V1_7_EVAL.md) report intentionally preserves the **pre-FIX** `v1.7-EVAL.2` baseline (`outcome_digest` `fa96424327413a96...`), which identified the defects later fixed in `v1.7-FIX`. Accepted **post-FIX** verification established (`outcome_digest` `d0de7c890dc004c41d5d808abea23d099c1817df6cb9137fbaf5210156a35d47`):

- **374** focused tests passed across the remediation matrices.
- **39/39** behavioral-delta expectations matched (`23` intended flips, `11` unchanged allows, `5` unchanged denials, `0` unexpected).
- **13/13** MCP08 attribution mutation controls passed (including count-preserving duplicate-verdict rejections).
- **0/50** organic benign denials in both arms (the reviewed arm previously denied `4/50`).
- **0/16** structured benign denials in both arms, with all **6/6** empty-task negative controls retained.
- **Transport parity passed** across single-server stdio, Streamable HTTP (Legacy SSE and Modern JSON), and comparable mixed-transport aggregate stdio steps. Delegated HTTP tests recorded zero debits on denial and one debit per hop on admission.
- Full-suite Windows verification reported **2,049 passed, 1 skipped** (POSIX descriptor/FIFO test) after `v1.7-FIX`.

Pre-release `v1.6.0` recorded **1,798 passed and 1 skipped** on Windows (preceded by `v1.5.0`'s **1,098 passed and 1 skipped**). All v1.7 figures use local synthetic peers and do not establish external interoperability or production attack-prevention rates.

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
| `POST /policy/behavior/validate` | Validate TOML or strict JSON behavioral policy content offline (read-only; never activates a gateway). |
| `POST /audit/manifest` | Run offline single-server manifest and Trifecta audit. |
| `POST /audit/manifest/aggregate` | Run offline multi-server aggregate manifest and cross-server Trifecta audit. |
| `POST /ws/ticket` | Mint a short-lived WebSocket ticket when API authentication is enabled. |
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
| `frontend/` | React and TypeScript Workbench source, built by Vite. |
| `ui/` | Python package for the generated Workbench in `ui/dist/`. |
| `config.py` | Runtime configuration. |
| `docker-compose.yml` | API and benchmark services. |
| `proxy.py` | MCP proxy and enforcement boundary. |
| `requirements.txt` | Python runtime dependencies. |
| `tripwire/` | `python -m tripwire` stdio and Streamable HTTP/SSE (`proxy-http`) gateway runtime. |

## Credits

The Mora command UI visual design credits Behance reference [#207407217](https://www.behance.net/gallery/207407217/). The Inter font is distributed under the SIL Open Font License.

## How this was built

Designed and reviewed by the author, implemented with AI coding assistants, and evaluated with a separately authored blind set.
