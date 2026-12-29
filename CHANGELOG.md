# Changelog

All notable changes to Mora (`tripwire-mcp`) are documented here.
Dates and publication digests are recorded only after an official release is published.

## [1.7.0](https://github.com/mithilpillai10/mora/releases/tag/v1.7.0)

### Added

- **Reviewed behavioral policy lifecycle (`mora.behavior_policy`, `schema_version = 1`):** Pure-data TOML and strict JSON policy artifact separating behavioral rules from operational gateway configuration (`policy.toml`, `aggregator.toml`). Forbids executable, credential, and path fields (`BP006_FORBIDDEN_KEY`).
- **Candidate generation and validation CLI:** Added `mora audit-tools <manifest> --emit-candidate <path>` (with optional `--server-id`) and `mora validate-policy --behavior-policy <file>` (with `--behavior-policy-sha256`, `--server-id`, `--policy`, `--aggregator`, and `--json`), reporting structured diagnostics (`BP001`–`BP010`), `unpinned_counts`, and `pending_checks`.
- **Two distinct digests:** `policy_digest` (normalized rules and scope) for `[review].acknowledged_policy_digest`, and `artifact_digest` (full normalized artifact including `source` and `review`) for trusted-host `--behavior-policy-sha256` pinning.
- **Explicit trusted-host activation across all transports:** Wired `--behavior-policy`, `--behavior-policy-sha256`, and `--server-id` into single-server stdio (`mora` / `tripwire`), Streamable HTTP (`mora proxy-http`), and mixed-transport aggregate stdio (`--aggregator ... --dedicated-workflow`). `--policy` is now optional in aggregate mode, and `[downstream]` may be omitted when supplied.
- **Exact identity, drift checks, and additive enforcement:** Enforces case-sensitive `(server_id, native_name)` matching, `on_unknown_tool = "deny"`, `on_missing_tool` (`"warn"` / `"fail_catalog"`), `on_definition_drift` (`"quarantine"` / `"fail_catalog"`), and optional `expected_tool_digests`. Unions baseline and reviewed roles/argument keys, monotonically narrows egress allowlists (`BP004_WIDENS_EGRESS`), and preserves Stage 0A, taint, DLP, delegation, Skills/Tasks guards, and legacy ML eligibility.
- **Workbench review, export, and historical attribution:** Added offline `POST /policy/behavior/validate`, `candidate_policy` generation on manifest audit endpoints (suppressing non-canonical custom argument keys with warnings), digest-bound review confirmation, source-free draft editing support, scope-aware activation command guidance, and read-only historical `policy` attribution display in the Interceptor (`policy_id`, `policy_digest`, `source`, `server_id`, `tool_roles`, `drift_status`).
- **PyPI README refresh:** Removes the stale pre-publication notice that remained in the published `tripwire-mcp` 1.6.0 PyPI long description (previously fixed on `main` after v1.6.0 publication).

### Security and reliability fixes (from `v1.7-AUDIT` / `v1.7-FIX`)

- **STD-01 (High):** Retained verified delegation holder-proof timestamps and rechecked proof age, expiry, cascading revocation, and catalog generations after waits and at synchronous pre-debit stdio admission.
- **D1 (High):** Stopped promoting trusted ingress single static HTTP(S) locator reads to outbound task-target authorization, restoring `0/50` organic benign denials while keeping dynamic inference, egress narrowing, DLP, and sink task checks active.
- **AUD-01 (Medium):** Finalized admission verdicts and local/root history atomically across stdio and aggregate dispatch fences; prevented premature optimistic verdicts, stopped delivery on failed verdict writes without spending quota, and excluded blocked attempts from outbound split correlation.
- **F-BC15 (Medium):** Handled numeric and equivalent textual `amount` values consistently as finite decimals across clean/tainted checks and nested MRTR payloads while preserving explicit target authorization and numeric caps.
- **O3 (Medium):** Routed aggregate CLI `--events` consistently for both plain JSONL and chained audit logging.
- **RT-CANARY (Low):** Reported hash-derived marker IDs and encodings in new verdicts and masked complete matches, recognizable fragments, and incomplete scans in call evidence while retaining synthetic-only configuration guidance.
- **WB-01 / WB-02 (Low):** Preserved editable source-free reviewed drafts in the Workbench without fabricating provenance and included custom `--server-id` / `--dedicated-workflow` flags in generated activation commands.
- **EV-01 (Low):** Narrowed `BD-31` wording in fresh evaluation runs and added dedicated workflow-level outbound inference verification.

### Evaluation (accepted post-FIX evidence, local synthetic peers)

- Tracked `docs/dev/V1_7_EVAL.md` intentionally retains pre-FIX `v1.7-EVAL.2` measurements (`outcome_digest` `fa96424327413a96...`).
- Accepted post-FIX functional digest: `d0de7c890dc004c41d5d808abea23d099c1817df6cb9137fbaf5210156a35d47`.
- `374` focused remediation tests passed; `39/39` behavioral-delta expectations matched; `13/13` MCP08 attribution mutation controls passed; `0/50` organic benign denials in both arms; `0/16` structured benign denials in both arms (`6/6` empty-task negative controls retained); transport parity passed across stdio, Streamable HTTP (Legacy SSE and Modern JSON), and comparable aggregate steps; full-suite Windows verification reported `2,049` passed and `1` POSIX-only skip.

### Compatibility and known limitations

- Existing `policy.toml`, `aggregator.toml`, and `ToolPolicyProfile` configurations remain compatible when `--behavior-policy` is omitted.
- Candidates never activate automatically; no hot-reload; Workbench never controls a running gateway; monitor mode never bypasses mandatory protections.
- Review labels are self-reported and behavioral policy files are not cryptographically signed; rely on trusted-host file ownership and `--behavior-policy-sha256`.
- Authorization is sampled at admission (and handoff in aggregate mode); later cancellation, timeout, or transport failure cannot retract a dispatched downstream call.
- Non-aggregate runtime events lack a dedicated per-RPC `call_id`.
- Canary tokens must be synthetic and non-secret; fragment masking is bounded, older ledgers retain original bytes, and logs/streams/exports remain sensitive.
- `on_unknown_tool = "restrict"` is deferred; signed negative finite amounts remain bounded only by the nonnegative integer maximum (`O1`); offline `mora validate-policy --json` can return `0` with `activatable: false` for a valid candidate. Startup checks reject candidates with exit code `2`.

## [1.6.0] — 2026-12-24 (Published)

- Published from commit `9f7749cf9bef00efed016e75aa51a64eae79fb6f` (`v1.6.0`).
- Added unified multi-server MCP 2026-07-28 stdio gateway over mixed stdio and Streamable HTTP upstreams, cross-server behavioral checks and Trifecta analysis, server-aware Workbench monitoring, offline manifest auditing, `mora ui --app`, and PyPI/GHCR distribution workflows.
- PyPI `tripwire-mcp` `1.6.0` retained a pre-publication README notice (corrected subsequently on `main` in PR #9; preserved unchanged on published `1.6.0` artifacts).
