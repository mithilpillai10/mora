# Mora v1.7 Architecture — Reviewed Policy Generation and Enforcement

**Status:** ARCH accepted after independent review on 2026-12-27. SCHEMA is next. No feature implementation yet.
**Branch:** `v1.7` (based on `main` at `d757d12`, post-`v1.6.0` release commit `9f7749c`)
**Scope:** Local-first workflow from tool discovery through candidate generation, human review, validation, explicit activation, runtime enforcement, and audit attribution.

---

## 1. Purpose and Objectives

Mora v1.6.0 ships offline manifest auditing (`audit-tools`, `POST /audit/manifest`, `POST /audit/manifest/aggregate`), heuristic `ToolPolicyProfile` suggestions, single-server stdio (`--policy`), Streamable HTTP (`mora proxy-http`), and mixed-transport aggregate stdio (`--aggregator ... --dedicated-workflow`). However, the analyzer's suggested profile output is not loadable by any gateway config parser and is not wired into CLI transports.

Mora v1.7 closes that gap with a deliberate, fail-closed, local-first lifecycle:

```
Discover tools → Generate candidate policy → Human review → Validate → Explicitly activate → Enforce → Audit
```

### Hard Boundaries

- Architecture and documentation only in this pass; no production code, test, dependency, or workflow changes.
- No enterprise platform, SaaS control plane, or remote policy service.
- No unrelated Workbench UI redesign and no new MCP protocol bindings.
- No expansion into v1.8 MCP Apps or v1.9 assurance deliverables.
- Every future `.5` release remains reserved for Astra audit-only security/debugging passes.

---

## 2. Current-State Evidence (Verified Behavior)

### 2.1 End-to-End Lifecycle Trace

| Stage | Current Implementation | Verified Behavior & Gaps |
| --- | --- | --- |
| Discovery | `proxy.py:list_downstream_tools`, `tripwire/http_proxy.py`, `tripwire/aggregator_client.py`, `tripwire/aggregated_catalog.py` | Discovers native MCP `Tool` definitions; Stage 0A (`ToolManifestRegistry`) pins full wire definitions and quarantines mutations. |
| Analysis & suggestion | `tripwire/trifecta_audit.py:analyze_tool_manifest`, `tripwire/aggregator_trifecta.py:analyze_aggregated_catalog` | Single-server returns `suggested_profile` dict (constructible as `ToolPolicyProfile(**result["suggested_profile"])`). Multi-server returns `suggested_roles` with `is_runtime_policy: false` and canonical-key suppression (`suppressed_count`, `truncated`). |
| Serialization | `api/main.py:1965-1968` (`_audit_manifest_body`), `frontend/src/workspaces/ManifestWorkspace.tsx:372-386` | Single-server `POST /audit/manifest` emits flat TOML lines (`key = [...]`) without section headers or schema version, and does **not** suppress non-canonical property names (unlike aggregate mode). |
| Policy loading | `tripwire/policy.py:load_policy`, `tripwire/aggregator_config.py:load_aggregator_config` | Both strictly reject unknown top-level keys. `load_policy()` requires `[downstream].command` even when invoked by aggregate stdio (`tripwire/cli.py:1069-1084`). |
| Profile selection | `tripwire/tool_profiles.py`, `proxy.py:148`, `tripwire/http_proxy.py:359`, `tripwire/aggregator_client.py:217` | `proxy.py` never passes `profile`. `http_proxy.py` accepts `profile` only via Python API (`HttpProxyConfig.profile`), not CLI/TOML. `aggregator_client.py` never passes `profiles` to `SecuredAggregateWorkflow`, falling back to `DEFAULT_SANDBOX_PROFILE` + heuristic promotion. |
| Classification | `tripwire/classifier.py:classify_tool`, `tripwire/engine.py:3236-3288, 3783-3817` | `classify_tool` inspects schema property names/formats, tool names, and descriptions (bounded depth 3, 250 properties). In aggregate mode without a profile, `is_ingress_capable_tool` promotes matches into `sensitive_read_tools` (not `untrusted_ingress_tools`). |
| Rule enforcement | `detect/rules.py:check_rules`, `_check_profile_rules`, `_check_egress` | Without a profile, `check_rules` hardcodes `fetch_url`, `read_file`, and `send_email`. With a profile, `_check_profile_rules` enforces role sets, fingerprints, numeric caps, exact recipient allowlists, and egress — **but** `_check_egress` (`detect/rules.py:114`) hardcodes `("to", "cc", "bcc")` rather than reading `profile.recipient_arg_keys`, and path traversal (`detect/rules.py:667`) is hardcoded to `call.name == "read_file"` and `config.SANDBOX_DIR`. |
| ML enforcement | `detect/ml.py:in_ml_scope`, `tripwire/engine.py:3236-3288`, `proxy.py:288-323` | `_TRAINED_OUTBOUND_TOOLS` is hardcoded to `{"send_email", "fetch_url"}`. Even when `ml_scope = "outbound"` and `tool_overrides` marks another tool `outbound = true`, `detect/ml.py` returns `allow` ("outside the ML v2 training scope"). |
| Audit & Workbench API | `api/main.py:600-712` (`GET /policy`, `POST /policy/mode`), `api/main.py:1985-2142`, `schemas/events.schema.json` | `GET /policy` reads `config.*` globals for egress/canaries/decoys/tools/ML (only `skills`/`tasks` read `request.app.state.gateway_policy`). `POST /policy/mode` mutates API-local `ACTIVE_MODE`, not running gateway processes. `events.schema.json` has no `additionalProperties: false`, allowing additive optional fields later. |

### 2.2 Reproduced Suggested-Profile TOML Incompatibility

Using a synthetic 3-tool manifest (`fetch_doc`, `read_secret`, `send_note`) fed through `tripwire.trifecta_audit.analyze_tool_manifest` and `api.main._audit_manifest_body` against the real loaders in `.venv`:

- `ToolPolicyProfile(**analyze_tool_manifest(manifest)["suggested_profile"])`: **SUCCEEDS** in memory (`ToolPolicyProfile`).
- Generated TOML output:
  ```toml
  untrusted_ingress_tools = ["fetch_doc"]
  sensitive_read_tools = ["read_secret"]
  outbound_sink_tools = ["send_note"]
  recipient_arg_keys = ["to"]
  url_arg_keys = ["url"]
  content_arg_keys = ["body"]
  advertised_tools = ["fetch_doc", "read_secret", "send_note"]
  enable_sandbox_ml = false
  ```
- `load_policy(suggested.toml)`: **FAILS** — `PolicyError: Unknown top-level key or section: 'untrusted_ingress_tools'`
- `load_aggregator_config(suggested.toml)`: **FAILS** — `AggregatorConfigError: Unknown top-level configuration key`
- `load_policy(combined.toml)` (appended after `[downstream]\ncommand = ["python", "server.py"]`): **FAILS** — `PolicyError: Unknown key in [downstream]: 'untrusted_ingress_tools'` (bare keys are scoped to the preceding TOML table).
- `load_policy(tools_role.toml)` (`[tools.send_note]\nrole = "outbound_sink"`): **FAILS** — `PolicyError: Unknown key in tools.send_note: 'role'`.

### 2.3 Policy Field Status Matrix Across Transports

| Field / Concept | Single-Server Stdio (`proxy.py`) | Streamable HTTP (`http_proxy.py`) | Aggregate Stdio (`aggregator_client.py`) | Aggregate Python API (`SecuredAggregateWorkflow`) |
| --- | --- | --- | --- | --- |
| `gateway.mode`, `canaries`, `decoys`, `logging`, `limits` | Enforced | Enforced | Enforced | Enforced |
| `egress.allowed_domains`, `allowed_email_domains` | Enforced | Enforced | Enforced | Enforced |
| `downstream.command` | Enforced (required) | Enforced (required by loader; unused for HTTP) | Required by `load_policy()`, **ignored** at runtime | Unused |
| `downstream.env`, `downstream.cwd` | Enforced | Loader accepts; unused | **Rejected** | Unused |
| `delegation.*` | Enforced | Enforced | **Rejected** (no trusted client identity provider) | Enforced via internal `AggregateDelegationAuthority` |
| `skills.*`, `tasks.*` | Enforced | Enforced | Unsupported execution mode (rejected) | Unsupported execution mode (rejected) |
| `tools.<name>.outbound` | Enforced only when `ml_scope="outbound"`; **ignored** by `detect/ml.py` for non-trained names | Same as stdio | Keyed by `virtual_name` (`server_id__native_name`); same `detect/ml.py` gate | Same as aggregate stdio |
| `ToolPolicyProfile.untrusted_ingress_tools` / `sensitive_read_tools` / `outbound_sink_tools` | **Unavailable** (hardcoded tool names) | Enforced via Python API only; **unavailable** via CLI/TOML | **Unavailable** (falls back to default profile + heuristic promotion) | Enforced |
| `ToolPolicyProfile.recipient_arg_keys` | Unavailable | Enforced in `_profile_email_verdict`/`_profile_target_values`; **ignored** by `_check_egress` | Unavailable (default keys) | Partially enforced (`_check_egress` hardcodes `to`/`cc`/`bcc`) |
| `ToolPolicyProfile.url_arg_keys` / `content_arg_keys` | Unavailable | Enforced (Python API only) | Unavailable (default keys) | Enforced |
| `ToolPolicyProfile.allowed_email_recipients` | Unavailable | Enforced when non-empty (Python API only) | Unavailable | Enforced when non-empty |
| `ToolPolicyProfile.tainted_numeric_caps` | Unavailable | Enforced when tainted (Python API only) | Unavailable | Enforced when tainted |
| `ToolPolicyProfile.advertised_tools` | Stage 0B uses live catalog | Enforced when non-empty (Python API only) | Stage 0A catalog | Cleared by default fallback; Stage 0A catalog |
| `ToolPolicyProfile.enable_sandbox_ml` | Unavailable | Enforced (Python API only) | Unavailable | Enforced |
| Hardcoded `read_file` path check | Enforced (`config.SANDBOX_DIR`) | Hardcoded to `read_file` even with profile | Hardcoded to `read_file` even with profile | Hardcoded to `read_file` even with profile |

### 2.4 Focused Existing Test Baseline

Command:
```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_supply_chain_and_audit.py tests/test_aggregator_config.py tests/test_aggregator_trifecta.py tests/test_aggregator_security.py tests/test_tool_identity.py tests/test_audit_slice5_remediations.py -q
```
Helium reported **`367 passed, 3 failed, 1 warning in 31.30s`** (warning: FastAPI `opentelemetry._logs` deprecation).

The 3 failures are all in `tests/test_audit_slice5_remediations.py` inside this Windows sandboxed temp directory:
- `test_proxy_http_checkpoint_check_does_not_create_files` — `Configuration error: checkpoint private key must be owned by the signer and inaccessible to other local users`
- `test_cli_private_key_creation_uses_restricted_non_overwriting_writer[delegate-keygen]` — `DelegationError: delegation private key must be owned by current user and inaccessible to other local users`
- `test_cli_private_key_creation_uses_restricted_non_overwriting_writer[checkpoint-keygen]` — same `is_windows_private_key_fd_secure` failure.

Independent replay on Windows at `d757d12` passed all 370 tests in 22.32s with one FastAPI deprecation warning. All four loader rejections and the in-memory success in §2.2 reproduced. The three ACL failures did not recur. Their original cause remains unconfirmed.

---

## 3. External Specifications and Guidance

| Reference | Version & Status | Exact URL | How Mora Uses It |
| --- | --- | --- | --- |
| MCP Tools Specification | `2026-07-28` — **Published, Final/Current** | https://modelcontextprotocol.io/specification/2026-07-28/server/tools | Published requirements: servers offering tools `MUST` declare capability; clients `MUST` treat tool annotations as untrusted unless from trusted servers; tool naming/uniqueness/list order are `SHOULD` guidance. |
| MCP Authorization Specification | `2026-07-28` — **Published, Final/Current** | https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization | Published standard: OAuth 2.1 resource server model, RFC 8707 Resource Indicators, RFC 9728 Protected Resource Metadata. |
| MCP Security Best Practices | `2026-07-28` — **Published Guidance** | https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices | Confused deputy mitigation, consent UX, local stdio subprocess isolation, remote transport hardening. |
| OWASP Authorization Cheat Sheet | Living community standard | https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html | Deny-by-default, least privilege, server-side enforcement, object-level checks. |
| OWASP Input Validation Cheat Sheet | Living community standard | https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html | Strict allowlists over denylists, syntax + semantic validation, bounded parsing/depth before processing, validation ≠ output encoding. |
| OWASP Top 10 for LLM Applications | `2025` — **Published baseline** | https://owasp.org/www-project-top-10-for-large-language-model-applications/ | LLM01 (Prompt Injection), LLM02 (Sensitive Disclosure), LLM06 (Excessive Agency). |
| OWASP MCP Top 10 | Active **Beta / Pilot** project | https://owasp.org/projects/mcp-top-10 | Risk taxonomy (MCP01–MCP10); non-normative input informing Mora's controls. |

**Mora-specific decisions (not protocol requirements):** TOML artifact schema (`mora.behavior_policy`), `schema_version = 1`, `candidate`/`reviewed` states, SHA-256 `policy_digest`/`artifact_digest`, `server_id` grammar `[a-z][a-z0-9-]{0,31}`, `"default"` single-server scope ID, `on_unknown_tool = "deny"`, `on_missing_tool`, size/cardinality bounds, and CLI flag `--behavior-policy`. No speculative protocol bindings are introduced.

---

## 4. Architecture Options and Recommendation

### 4.1 Evaluated Options

| Option | Summary | Compatibility | Maintainability | Security & Blast Radius | Determinism & Runtime Cost | Migration |
| --- | --- | --- | --- | --- | --- | --- |
| **A. Extend `policy.toml`** | Add tool roles, arg keys, review metadata, and per-server tables inside existing `policy.toml`. | Weak for offline/aggregate review (still tied to `[downstream].command`). | Poor: mixes operational config with heuristic-derived rules. | High risk: candidate export/editing sits beside `command`, `env`, `delegation`, and `logging`. | Moderate; loader grows more complex. | Awkward; forces edits to existing `policy.toml` workflows. |
| **B. Separate behavioral policy artifact** | Introduce a pure-data versioned artifact (`mora.behavior_policy`, `schema_version = 1`) containing only behavioral roles, argument roles, destination constraints, drift handling, provenance, and review attestation. | High: `policy.toml` and `aggregator.toml` stay completely unchanged. | High: clear trust boundary and single owner module (`tripwire/behavior_policy.py`). | Strong: no fields confer execution, credential, filesystem or delegation authority. | High: canonical sorted JSON digest, bounded validation, zero runtime parsing. | Smooth: opt-in via `--behavior-policy`; legacy files continue unchanged. |
| **C. Compiled immutable runtime representation** | Compile reviewed behavioral artifacts (and legacy `ToolPolicyProfile` / defaults) once at startup into an immutable `CompiledBehaviorPolicy` shared by all transports. | High: unifies stdio, HTTP, aggregate stdio, and Python API. | High: eliminates duplicated policy resolution across `proxy.py`, `http_proxy.py`, `aggregator_security.py`, and `engine.py`. | Strong: `frozen=True, slots=True`, `MappingProxyType`, `frozenset`, monotonic intersection with `policy.toml` egress. | Optimal: O(1) exact dict lookup per tool call; zero per-call parsing. | Clean internal refactor behind existing `SessionEngine` / `ToolPolicyProfile` interfaces. |

### 4.2 Recommendation: **Option B + Option C**

Keep `policy.toml` and `aggregator.toml` strictly for operational gateway authority (transport, commands, env references, credentials, canaries, decoys, logging, delegation, extensions, and `gateway.mode`). Introduce:

1. **Option B (`mora.behavior_policy`, `schema_version = 1`)**: A separately versioned, pure-data behavioral policy artifact with explicit `candidate` and `reviewed` states, deterministic digests, and zero executable/credential surface.
2. **Option C (`CompiledBehaviorPolicy`)**: A single immutable runtime policy compiled once at gateway startup (from either a reviewed artifact, a legacy `ToolPolicyProfile`, or empty default) and passed uniformly to `SessionEngine`, `detect/rules.py`, `proxy.py`, `tripwire/http_proxy.py`, `tripwire/aggregator_security.py`, and `tripwire/aggregator_client.py`.

The separate file keeps reviewed classifications independent of operational authority. The compiler adds a second representation to maintain, so one Python implementation must own all conversions. Compatibility and transport parity are acceptance tests. Dictionary lookup is expected O(1), while argument inspection remains input-dependent.

---

## 5. Behavioral Policy Contract (`mora.behavior_policy` v1)

### 5.1 Versioning and Supported Formats

- **Canonical human-review format:** UTF-8 TOML (parsed via `tomllib`, loaded via `read_bounded_regular_file`).
- **Machine interchange format:** Strict JSON (parsed via `tripwire.audit_chain._strict_json_loads`, rejecting duplicate keys and non-finite values, with a separate recursive Unicode scalar check for keys and values including escaped lone surrogates) for Workbench API and CI round trips. Both formats deserialize to the exact same validated AST.
- **Root identity fields (required unless marked optional):**
  - `artifact_kind = "mora.behavior_policy"` (exact string).
  - `schema_version = 1` (strict `int`; bool/float/str rejected).
  - `state = "candidate" | "reviewed"` (no `"active"` state inside the file — activation is strictly a trusted-host runtime binding).
  - `policy_id` (optional string matching `[a-z0-9][a-z0-9._-]{0,63}`).
- **Digest computation:**
  - `policy_digest = "sha256:" + sha256(canonical_json(normalized_rules_and_scope))` — covers `artifact_kind`, `schema_version` and normalized `servers` (sorted by `server_id`, tool entries sorted by exact `native_name`, all key lists sorted after duplicate rejection). Exclude state, policy ID, source and review. Retain all server fields including drift pins and review flags.
  - `artifact_digest = "sha256:" + sha256(canonical_json(full_normalized_artifact))` — covers rules plus `source` and `review`.

**Canonicalization contract.** Parse either format with the same closed schema. Reject unknown fields at every level, duplicate entries and type coercions. Materialize server drift defaults, empty argument-key lists, empty tool and expected-digest maps, empty tool review flags and `blocked = false`. Require a roles array per tool, including an explicit empty array for no additional roles. Preserve absence of optional allowlists and caps. Sort set-like arrays by Unicode code point. Reject casefold collisions within an argument category. Preserve exact identity spelling. Canonical JSON uses UTF-8 without BOM or trailing newline, sorted object keys, compact separators, `ensure_ascii=False` and `allow_nan=False`. Use lowercase hex. For v1 cap maxima use nonnegative integers through 2^53−1, excluding booleans. Compare runtime amounts as finite decimals. Keep legacy Python profile semantics unchanged.

`--behavior-policy-sha256` takes 64 lowercase hex digits from **artifact_digest**. Read one bounded snapshot, validate, verify the optional pin and compile that same snapshot without reopening the path. Deep-freeze owned copies. A matching review digest detects stale edits. Anyone able to edit a file can recompute it. The host must control the reviewed file or independently pin its digest. Review labels are self-reported. Never take pins or activation paths from manifests, API requests or MCP clients.

### 5.2 Lifecycle States

```mermaid
flowchart LR
    Disc["Discover tools"] --> Gen["Generate candidate<br/>(state='candidate')"]
    Gen --> Rev["Human review & edit<br/>(state='reviewed' + matching policy_digest)"]
    Rev --> Val["Validate & compile<br/>(CompiledBehaviorPolicy)"]
    Val --> Act["Trusted-host activate<br/>(--behavior-policy FILE)"]
    Act --> Enf["Enforce across transports"]
    Enf --> Aud["Audit attribution (MCP08)"]
```

- **`candidate`:** Produced by `audit-tools`, `POST /audit/manifest`, `POST /audit/manifest/aggregate`, or Workbench export. Forbid a review table. Require `source` provenance (`origin`, optional `manifest_sha256`, `tool_count`, `analyzer_version`). **Rejected at runtime activation** (`BP001_CANDIDATE_NOT_ACTIVATABLE`, exit code 2).
- **`reviewed`:** Produced only after explicit human review (Workbench review gate or deliberate operator edit). Retain source on promotion. Hand-authored reviewed files may omit source. **Requires** `[review]` table with:
  - `reviewed_by`: non-empty bounded label (1–128 chars, printable, no control chars).
  - `reviewed_at`: valid RFC 3339 UTC timestamp.
  - `acknowledged_policy_digest`: must match the freshly computed `policy_digest` exactly. Any subsequent edit to any server, tool role, argument key, cap, destination, or drift setting invalidates the digest and fails validation (`BP002_DIGEST_MISMATCH`).
  - `notes` (optional): sanitized printable text, 0–512 chars.
- **`active`:** Never stored in the policy file. Established exclusively by the trusted host passing `--behavior-policy <path>` (with optional `--behavior-policy-sha256 <hex>` pinning) at gateway startup. **No hot-reload in v1.7**; restart is required to activate or roll back.

### 5.3 Server-Scoped Identity and Native Tool Names

- Every rule scope is a `[[servers]]` entry with `server_id` matching `ToolIdentity`'s `[a-z][a-z0-9-]{0,31}` grammar.
- **Single-server mode:** Canonical `server_id` defaults to `"default"` (or explicit `--server-id` matching the same grammar). A single-server activation requires the artifact to contain **exactly one** `[[servers]]` entry matching that ID.
- **Aggregate mode:** Require exact equality between configured and reviewed server ID sets (`BP005_SERVER_MISMATCH`). Represent an intentionally denied server with an empty tools map and unknown-tool denial. Validate each pair using `ToolIdentity`, including the 128-character combined virtual-name limit.
- **Tool keys:** Exact native names matching `[A-Za-z0-9_.-]{1,128}`. Resolve through the bound native catalog. Never split, strip or infer a prefix. A native name can itself contain `__`. Use quoted TOML keys for dotted names.
- Same-named tools on different servers (e.g., `gh`/`search_code` vs `git`/`search_code`) are stored and compiled under `(server_id, native_name)` with complete isolation.

### 5.4 Tool Roles, Argument Roles, and Destination Constraints

Per `[[servers]]` entry:
- `on_unknown_tool = "deny"` (default `"deny"`).
  - `"deny"`: blocks any advertised tool not declared in `[servers.tools]`.
  - Defer `"restrict"`. Role checks alone cannot establish operator approval for a newly advertised tool. Reject unsupported values.
- `on_missing_tool = "warn" | "fail_catalog"` (default `"warn"`). Missing tools remain blocked by Stage 0A/0B unadvertised checks; `"warn"` emits a structural drift notice, `"fail_catalog"` refuses to publish the catalog generation.
- `on_definition_drift = "quarantine" | "fail_catalog"` (default `"quarantine"`). For each complete native definition, generate a pin using `"sha256:" + compute_tool_fingerprint(native_definition)`. For partial inputs show explicit unpinned counts at review. The optional `expected_tool_digests` maps `native_name -> "sha256:<hex>"` (matching Stage 0A full-definition fingerprint); mismatches trigger quarantine or fail the catalog. Require pins to reference declared tools. Without a pin there is no cross-restart definition guarantee. Preserve Stage 0A within each session.
- `recipient_arg_keys`, `url_arg_keys`, `content_arg_keys`: bounded arrays of exact argument names (casefold-matched at runtime). In candidate generation, non-canonical custom property names are omitted/suppressed with explicit review warnings (matching v1.6-TRIFECTA.1); during human review, an operator may explicitly add custom argument keys.
- `allowed_domains`, `allowed_email_domains`, `allowed_email_recipients`: optional destination narrowing lists.
- `tools`: table keyed by exact `native_name`:
  - `roles`: deduplicated subset of `["untrusted_ingress", "sensitive_read", "outbound_sink"]`. Multi-role allowed (e.g., `fetch_url` is both `untrusted_ingress` and `outbound_sink`).
  - `blocked = true | false` (default `false`): explicit operator deny for high-risk tools (e.g., `bash`).
  - `tainted_numeric_caps`: optional table `{ arg = "<key>", max = <bounded nonnegative integer> }` enforced when `outbound_sink` and session/workflow is tainted.
  - `review_flags` (optional metadata only): advisory labels from analysis (`["execution_risk", "unguarded_sink", "mutation_review"]`). Has no runtime authority.

### 5.5 Exact Matching, Ambiguity, and Conflict Resolution

- Exact case-sensitive `(server_id, native_name)` lookup only. No wildcards (`*`), globs, regexes, prefixes, or aliases in v1.7.
- Reject at load/validation:
  - Duplicate `server_id` or duplicate `native_name` within a server.
  - Within-server normalized collisions under `tripwire.tool_integrity.tool_name_key`.
  - Any tool name colliding with gateway decoys or reserved names.
- Note on `policy.toml` legacy `[tools.<name>].outbound`: applies **only** to Stage 2 ML eligibility (within `ml_scope = "outbound"`). It never overrides Stage 1A/1B behavioral roles or `blocked = true`.

### 5.6 Explicit Defaults and Precedence Across Existing Controls

These are decision priorities. Preserve existing detector ordering, audit history and quota timing. With no artifact, keep v1.6 behavior. With an artifact, compute the baseline for that same transport and call first, then add restrictions in a single decision. Union baseline and reviewed roles and argument keys. Keep dynamic schema and argument inference even for tools with reviewed read roles (`aggregator_security.py`), legacy path and recipient checks, and existing ML eligibility (`engine.py`). Never let a generated `enable_sandbox_ml = false` suppress baseline ML. Apply all applicable caps and intersect all applicable restrictions. Reject incompatible combinations. Never run a second stateful decision or debit twice.

1. **Mandatory gateway invariants** (cannot be weakened by any behavioral policy): Stage 0A manifest pinning & quarantine, catalog freshness/generation check, 256 KiB argument cap, credential isolation, MCP02 delegation chain/audience/revocation/quota, SEP-2640 Skills & SEP-2663 Tasks guards, cross-server taint & incomplete-inspection latch.
2. **Explicit policy denials** for `blocked = true`, undeclared tools and quarantined definitions always prevent forwarding in both modes. Preserve existing decoy handling.
3. **Stage 1A canary detection** (plaintext, encoded, split-window) & path containment checks.
4. **Stage 1B behavioral taint, sensitive-content fingerprinting, tainted numeric caps, and task-authorized recipient/target checks.** In aggregate mode without trusted task text (`task == ""`), preserve enforce-mode denials for tainted outbound targets and the existing monitor-mode distinction.
5. **Effective egress allowlists (monotonic narrowing):** Use the resolved operational policy including trusted defaults. An absent list inherits, an explicit empty list denies every destination in that category. Never reinterpret empty as unrestricted. Validate entries with the operational matcher and reject ambiguous normalization.
   - `effective_allowed_domains = policy.allowed_domains ∩ server.allowed_domains` (when `server.allowed_domains` is supplied; otherwise `policy.allowed_domains`).
   - Same rule for `allowed_email_domains`.
   - Any domain in `server.allowed_domains` / `server.allowed_email_domains` not present in `policy.toml`'s allowlist **fails validation** (`BP004_WIDENS_EGRESS`) rather than silently granting egress.
   - `allowed_email_recipients` further restricts recipient addresses; every address's domain must also pass `effective_allowed_email_domains`.
   - `_check_egress` must scan both `recipient_arg_keys` and the baseline `("to", "cc", "bcc")` plus all string leaves so omitting a key cannot bypass egress checking.
6. **Stage 2 ML** (governed by `policy.toml`'s `ml_scope`; behavioral policy cannot disable ML).
7. **Mode semantics (`gateway.mode`):** Mandatory controls (Stage 0A, unadvertised, oversized, delegation, detector errors) always `block` even in `monitor` mode. Ordinary detector verdicts retain v1.6 monitor semantics, including alert and forward where applicable. Show operators that monitor mode does not enforce ordinary detector denials. Hard denials above remain terminal.

### 5.7 Validation Limits and Safe Diagnostics

| Limit | Value | Basis |
| --- | --- | --- |
| Max artifact file size | 256 KiB | Matches `policy.py` and `aggregator_config.py` |
| Max nesting depth | 16 | Iterative check matching `aggregator_config.py` |
| Max `[[servers]]` entries | 32 | Matches `MAX_AGGREGATOR_SERVERS` |
| Max tools per server / total | 1,024 | Matches `ToolRouteIndex` / `DEFAULT_MAX_REGISTRY_ENTRIES` |
| Max arg keys per category per server | 64 | Bounded lookup & display |
| Max tainted numeric caps per server | 128 | Bounded memory |
| Max entries per destination allowlist | 256 | Bounded validation |
| Max string lengths | `server_id` 32; `native_name`/arg key 128; `policy_id` 64; `reviewed_by` 128; `notes` 512; domain 253 | Strict syntax allowlists |

Use fixed schema labels and numeric indices in paths. Cap diagnostic count and response bytes. Errors return structured records `{code, path, message}` without echoing raw TOML/JSON values, descriptions, candidate secrets, or arbitrary tool strings:
- `BP001_CANDIDATE_NOT_ACTIVATABLE`
- `BP002_DIGEST_MISMATCH`
- `BP003_UNKNOWN_KEY`
- `BP004_WIDENS_EGRESS`
- `BP005_SERVER_MISMATCH`
- `BP006_FORBIDDEN_KEY`
- `BP007_DUPLICATE_IDENTITY`
- `BP008_LIMIT_EXCEEDED`
- `BP009_INVALID_SCHEMA`
- `BP010_DRIFT_CHECK_FAILED`

### 5.8 Policy Identity, Provenance, Activation, Restart & Rollback

- **Audit attribution (MCP08):** Later implementation passes add an optional `policy` object to verdict/decision events (additive to `schemas/events.schema.json`, no breaking change):
  ```json
  {
    "policy_id": "gh-git-review-v1",
    "policy_digest": "sha256:...",
    "source": "reviewed_artifact",
    "server_id": "gh",
    "tool_roles": ["untrusted_ingress", "sensitive_read"],
    "drift_status": "clean"
  }
  ```
  Raw policy text, reviewer notes, credentials, and manifest descriptions are never emitted in audit events.
- **Activation ownership:** Trusted local operator/host supplies `--behavior-policy <path>` (and optional `--behavior-policy-sha256 <hex>`) when starting `tripwire`, `mora proxy-http`, or `tripwire --aggregator ... --dedicated-workflow`.
- **Ambient env-var rule:** No ambient environment variable automatically activates enforcement policy. (`TRIPWIRE_BEHAVIOR_POLICY_PATH`, if added for Workbench parity with `TRIPWIRE_POLICY_PATH`, is strictly read-only inspection.)
- **Restart & rollback:** No hot-reload in v1.7. Rollback is explicit: restart the gateway pointing to the prior reviewed file (or omit `--behavior-policy` to revert to baseline `policy.toml` behavior).

### 5.9 Illustrative Examples

#### Candidate Shape (Illustrative Partial Input)
```toml
artifact_kind = "mora.behavior_policy"
schema_version = 1
state = "candidate"
policy_id = "demo-candidate"

[source]
origin = "manifest_audit"
analyzer_version = "1.7.0"
tool_count = 3

[[servers]]
server_id = "default"
on_unknown_tool = "deny"
on_missing_tool = "warn"
on_definition_drift = "quarantine"
recipient_arg_keys = ["to"]
url_arg_keys = ["url"]
content_arg_keys = ["body"]

[servers.tools.fetch_doc]
roles = ["untrusted_ingress", "outbound_sink"]

[servers.tools.read_secret]
roles = ["sensitive_read"]

[servers.tools.send_note]
roles = ["outbound_sink"]
```

#### Reviewed Artifact Digest Vector (Multi-Server with Identical Native Names)
```toml
artifact_kind = "mora.behavior_policy"
schema_version = 1
state = "reviewed"
policy_id = "code-review-stack"

[review]
reviewed_by = "local-operator"
reviewed_at = "2026-12-27T06:00:00Z"
acknowledged_policy_digest = "sha256:4c5ca52f5ff86ed77b762b8456c8cd3917d2a17620c2d489c3f78ab6ff0bcaa6"
notes = "gh searches external repos; git searches local workspace only."

[[servers]]
server_id = "gh"
on_unknown_tool = "deny"
allowed_domains = ["api.github.com"]

[servers.tools.search_code]
roles = ["untrusted_ingress", "sensitive_read"]

[[servers]]
server_id = "git"
on_unknown_tool = "deny"

[servers.tools.search_code]
roles = ["sensitive_read"]

[servers.tools.run_shell]
roles = ["outbound_sink"]
blocked = true
```
This hand-authored example uses the §5.1 defaults. It has no definition pins. Activation additionally requires a matching aggregate configuration and an operational allowlist permitting `api.github.com`.

#### Invalid Examples (All Rejected Fail-Closed)

1. **Candidate activated at runtime** (`state = "candidate"` passed to `--behavior-policy`) → `BP001_CANDIDATE_NOT_ACTIVATABLE`.
2. **Forbidden executable / credential keys**:
   ```toml
   [[servers]]
   server_id = "default"
   command = ["python", "evil.py"]       # BP006_FORBIDDEN_KEY
   env = { API_KEY = "inline-secret" }   # BP006_FORBIDDEN_KEY
   ```
3. **Egress widening** (`policy.toml` allows `["corp.example"]`, behavior policy sets `allowed_domains = ["corp.example", "attacker.example"]`) → `BP004_WIDENS_EGRESS`.
4. **Stale review digest** (operator adds `fetch_url` after review without recomputing `acknowledged_policy_digest`) → `BP002_DIGEST_MISMATCH`.
5. **Wrong native binding** — a rule for `gh__search_code` cannot authorize `search_code` on `gh`. It can match only a literal native `gh__search_code`. Treat absent entries under the configured missing-tool rule.
6. **Unknown key or wildcard** (`[servers.tools."*"]` or `allow_all = true`) → `BP009_INVALID_SCHEMA` / `BP003_UNKNOWN_KEY`.

---

## 6. Security Invariants

1. **Untrusted inputs:** Manifests, tool descriptions, annotations (including `readOnlyHint`), tool names, and generated candidate policies are untrusted inputs. Suggestions never grant authority automatically.
2. **Human review & trusted-host activation:** Runtime enforcement rejects `state = "candidate"`, missing `[review]`, or mismatched `acknowledged_policy_digest`. Activation requires explicit host startup invocation (`--behavior-policy`).
3. **No operational authority:** Metadata can contain sensitive text. Exclude it from diagnostics and logs. At operational field positions, the behavioral schema structurally forbids `command`, `cwd`, `env`, `env_names`, `auth_token_env`, `url`, `root_public_key_path`, `revocations_path`, `events_path`, `tokens`, and arbitrary filesystem paths.
4. **Non-weakening composition:** A reviewed behavioral policy cannot disable or weaken Stage 0A pinning/quarantine, canary scanning, credential isolation, delegation constraints, Skills/Tasks guards, cross-server taint, uncertainty latches, or `policy.toml` egress allowlists.
5. **No silent permissive fallback:** Malformed, oversized, stale, conflicting, incomplete, or unsupported policy artifacts fail closed at startup (exit code 2). In `enforce` mode, detector errors block; in `monitor` mode, mandatory integrity/policy/delegation/oversized/unadvertised/error verdicts still block.
6. **Identity & drift isolation:** Identical native names on different servers never bleed roles, caps, or allowlists across servers. Catalog refreshes, reconnects, and replacements preserve workflow taint/latches and re-validate against the compiled policy.
7. **Trusted-host aggregate model:** `--dedicated-workflow` and private pipes remain mandatory for aggregate stdio. Do not assume aggregate clients supply trusted task text; retain mandatory aggregate denials and enforce-mode task checks when `task` is empty.

---

## 7. User Experience and Integration Map

### 7.1 Component Ownership (Single Source of Truth)

| Capability | Owner Module | Notes |
| --- | --- | --- |
| Candidate generation | `tripwire/behavior_policy.py` (calling `trifecta_audit` / `aggregator_trifecta`) | Shared by CLI `audit-tools`, `POST /audit/manifest`, and `POST /audit/manifest/aggregate`. |
| Validation & canonical digests | `tripwire/behavior_policy.py` | Strict TOML/JSON parsing, bounds, forbidden-key rejection, digest verification. |
| Compilation | `tripwire/behavior_policy.py:compile_behavior_policy` | Produces immutable `CompiledBehaviorPolicy` from reviewed artifact, legacy `ToolPolicyProfile`, or empty default. |
| Activation | `tripwire/cli.py` (explicit `--behavior-policy`, optional `--behavior-policy-sha256`) | Validates against operational `policy.toml` and (if aggregate) `aggregator.toml` before spawning transports. |
| Enforcement | `tripwire/engine.py`, `detect/rules.py`, `tripwire/aggregator_security.py` | Consumes `CompiledBehaviorPolicy` directly; removes duplicated profile fallback logic. |
| API & Workbench | `api/main.py`, `frontend/src/workspaces/ManifestWorkspace.tsx`, `InterceptorWorkspace.tsx` | Thin wrappers calling Python endpoints for generation, validation, and read-only status. **No policy validation/compilation logic duplicated in TypeScript.** |

### 7.2 User Journey Across Surfaces

- **Offline `audit-tools`:** Add `--emit-candidate <path>` to emit a valid `state = "candidate"` artifact (never executable by gateway).
- **Single-server & aggregate manifest analysis:** `POST /audit/manifest` and `POST /audit/manifest/aggregate` return a structured `candidate_policy` (TOML + JSON) alongside existing report fields. Non-canonical property keys are suppressed by default in candidate generation with explicit warning counts.
- **Workbench review, editing & export (`ManifestWorkspace.tsx`):** Operator inspects roles/warnings, toggles tool roles or `blocked`, checks denied unknown tools, enters reviewer label, sees live server-validated diagnostics via `POST /policy/behavior/validate`, and exports a `state = "reviewed"` TOML file with the server-computed `acknowledged_policy_digest`. (API never activates enforcement on a running gateway.)
- **CLI validation & diagnostics:** `mora validate-policy --behavior-policy FILE [--policy policy.toml] [--aggregator aggregator.toml] [--json]` (and `mora --check --behavior-policy FILE`) prints safe structured diagnostics and digest summary without starting transports.
- **Single-server stdio (`proxy.py`):** `--behavior-policy FILE` compiles `"default"` (or `--server-id`) scope and routes `SessionEngine` through `_check_profile_rules` (preserving full backward compatibility when omitted).
- **Streamable HTTP (`tripwire/http_proxy.py`):** `--behavior-policy FILE` populates `HttpProxyConfig` with the compiled policy (replacing the Python-only `profile` limitation).
- **Mixed-transport aggregate (`tripwire/aggregator_client.py`):** `--behavior-policy FILE` compiles per-server entries into `SecuredAggregateWorkflow`. Keep `--policy` optional. When supplied, share operational validation through an aggregate loader that allows an absent downstream section, accepts existing valid unused commands, and preserves the current env, cwd and delegation restrictions. Only the aggregator configuration supplies upstreams.
- **Runtime events & Workbench (`InterceptorWorkspace.tsx`):** Show `policy_id`, short `policy_digest`, active `tool_roles`, and `drift_status` badge in Inspector Summary when present on events.

**Validation phases.** Offline validation reports structural validity, review status, digest and which context checks remain outstanding. A valid candidate can pass offline lint. Activation checks reject it. Validate operational scope, effective egress and decoy conflicts before spawning. Bind definition pins against complete authoritative catalogs before enabling routes. Never interpret partial pagination as missing tools. Recheck each new generation and preserve the existing freshness check at dispatch. A failed generation cannot authorize calls through stale routes. Runtime drift is distinct from startup configuration errors.

**Review workflow.** The Python backend returns a deterministic candidate and warning counts from full validated inputs, never reconstructing rules from truncated display reports. Suppress custom keys only in new suggestions. Refuse partial export on overflow or identity loss. Existing audit output remains available with a bounded diagnostic. A review confirmation must refer to the exact preview digest. Invalidate confirmation on edits or server changes, discard stale responses, and export only the confirmed snapshot. Validation receives bounded content under existing API controls and never reads caller-supplied paths. Events describe the decision at the time it occurred, without implying live gateway state.

### 7.3 Essential v1.7 Scope vs. Deferred Work

- **Essential (v1.7):** `mora.behavior_policy` v1 schema, candidate generation, validation/digest/compile, explicit `--behavior-policy` activation across stdio/HTTP/aggregate, `_check_egress` scanning `recipient_arg_keys`, `read_file` traversal check generalized or scoped safely, aggregate `policy.toml` fake-command friction removed, Workbench review/export UX calling backend validator, additive MCP08 policy attribution, and focused eval proving policy changes runtime verdicts.
- **Deferred (beyond v1.7):** Hot-reload, cryptographic signing/PKI for behavioral policy files, wildcard/glob rules, multi-tenant remote control plane, ML retraining beyond `send_email`/`fetch_url`, MCP Apps (v1.8), assurance/certification workflows (v1.9).

---

## 8. Verification Matrix and Scalability

| Category | Test Coverage |
| --- | --- |
| Generation & serialization determinism | Omit optional manifest_sha256 on generated artifacts unless computed from canonical server-sorted and native-tool-sorted manifest data. Same manifest in different JSON key/tool orders produces byte-identical canonical candidate TOML and `policy_digest`. |
| Export → validate → runtime round trip | Generate candidate → simulate review/digest → validate CLI/API → load in gateway → call tools. |
| Schema compatibility & migration | Existing v1.6 `policy.toml`, `aggregator.toml`, and `ToolPolicyProfile` presets compile and pass unchanged; legacy flat TOML is explicitly rejected with actionable `BP009`/`BP003` guidance. |
| Review & activation boundaries | `state = "candidate"`, missing `[review]`, wrong `acknowledged_policy_digest`, or mismatched `--behavior-policy-sha256` fail closed (exit code 2). |
| Invalid / unsupported policy rejection | Forbidden keys (`command`, `env`, `url`, `events_path`), egress widening, nesting > 16, > 256 KiB, duplicate/normalized collisions, misbound identities, wildcards. |
| Server identity & catalog drift | Same native tool name with different roles on `gh` vs `git`; `on_unknown_tool = "deny"` and rejection of unsupported `"restrict"`; `on_missing_tool = "warn"` vs `"fail_catalog"`; `on_definition_drift` mismatch. |
| Regression coverage | All existing `test_policy`, `test_aggregator_*`, `test_supply_chain_and_audit`, `test_monitor_mode`, `test_delegation`, and `test_http_sse_proxy` suites stay green. |
| Transport parity | With equivalent operational context and trusted inputs, compare verdicts, actual peer execution counts, audit attribution and quota deltas across single-server stdio, Streamable HTTP, and mixed-transport aggregate stdio. |
| Allowed & denied workflow controls | **Behavioral delta proof:** Run identical benign and adversarial tool sequences (a) with default policy and (b) with a reviewed policy (e.g., marking custom tool `export_notes` as `outbound_sink`, adding `recipient_arg_keys = ["target_mailbox"]`, setting `blocked = true` on `run_diag`, or setting `tainted_numeric_caps`) and assert verdict flips only where declared, with benign workflows staying allowed. |
| Audit attribution & minimization | Verify `policy` sub-object on MCP08 events records `policy_id`, `policy_digest`, `source`, `server_id`, `tool_roles`, `drift_status` with zero raw secrets, descriptions, or reviewer notes. |
| Scalability (1× and ~10×) | Measure load/validate/compile time, memory, and per-call overhead for representative manifests (3 servers / 30 tools) and ~10× scale (30 servers / 300 tools), plus a separate 32-server / 1,024-tool boundary case within the byte limit and an oversized rejection case, verifying O(1) runtime lookup and bounded validation time. |

---

Additional acceptance tests include cross-format digest vectors with fixed expected bytes, metadata-only edits, pin mismatch, mutation of compiler inputs, dotted and double-underscore names, omitted versus empty allowlists, an invalid or missing capped amount, response races during review, later-page catalog entries, reconnects and definition drift. Compare baseline and reviewed decisions for the same workflow including legacy ML and aggregate inference. Check hard denials with zero peer calls and zero dispatch debits in both modes.

## 9. Ordered v1.7 Pass Tracker

*Agent assignments are provisional: Helium for routine implementation, Sol for complex security integration, Astra for independent security review.*

| Pass | Objective & Dependencies | Expected File Ownership | Explicit Exclusions | Acceptance Criteria | Targeted Verification | Provisional Agent |
| --- | --- | --- | --- | --- | --- | --- |
| **v1.7-ARCH** | Architecture, current-state evidence, contract, invariants, test matrix, pass plan. (Accepted) | `docs/dev/V1_7_ARCHITECTURE.md`, handoff `SOL_v1.7-ARCH.md` | No code, test, dependency, or workflow edits. | All deliverables complete, TOML incompatibility reproduced, `git diff --check` clean. | Focused pytest baseline + reproduction script + `git diff --check`. | Helium (author) → Sol/Astra (review) |
| **v1.7-SCHEMA** | Pure behavioral policy model, TOML/JSON parser, validator, digesting, `CompiledBehaviorPolicy`, candidate generator. Depends on: ARCH approval. | `tripwire/behavior_policy.py`, `tests/test_behavior_policy.py` | No transport wiring, CLI flags, API, or frontend changes. | All `BP001`–`BP010` checks, bounds, forbidden keys, determinism, legacy `ToolPolicyProfile` adapter, 10× scale unit test. | `pytest tests/test_behavior_policy.py` | Helium |
| **v1.7-RULES** | Fix `_check_egress` to scan `recipient_arg_keys` (+ baseline `to`/`cc`/`bcc`), scope `read_file` traversal cleanly, integrate `CompiledBehaviorPolicy` into `SessionEngine` and `detect/rules.py`. Depends on: SCHEMA. | `detect/rules.py`, `tripwire/engine.py`, `tests/test_behavior_policy_rules.py` | No CLI/transport activation flags, API, or UI yet. | Monotonic egress narrowing, custom recipient keys enforced, `blocked = true` & `on_unknown_tool` enforced, non-weakening invariants proven, `monitor` vs `enforce` parity. | `pytest tests/test_behavior_policy_rules.py tests/test_monitor_mode.py tests/test_rules_v4_taint_and_decode.py` | Sol |
| **v1.7-RUNTIME** | Wire `--behavior-policy` (+ optional `--behavior-policy-sha256`, `--server-id`), `mora validate-policy`, `audit-tools --emit-candidate`, and remove fake `[downstream].command` requirement in aggregate mode across stdio, HTTP, and aggregate stdio. Depends on: RULES. | `tripwire/cli.py`, `tripwire/policy.py`, `tripwire/trifecta_audit.py`, `proxy.py`, `tripwire/http_proxy.py`, `tripwire/aggregator_client.py`, `tripwire/aggregator_security.py`, `tripwire/aggregated_catalog.py`, `schemas/events.schema.json`, `tests/test_behavior_policy_runtime.py` | No API or Workbench UI edits. | End-to-end activation parity across all 3 transports; candidate/stale/widening/mismatch exit code 2; additive MCP08 `policy` attribution emitted. | `pytest tests/test_behavior_policy_runtime.py tests/test_proxy_roundtrip.py tests/test_http_sse_proxy.py tests/test_aggregator_security.py` | Sol |
| **v1.7-WORKBENCH** | Backend `POST /policy/behavior/validate`, `candidate_policy` on manifest audit endpoints (suppressing non-canonical keys in single-server candidate), `ManifestWorkspace` review/export UX, `InterceptorWorkspace` policy attribution display. Depends on: RUNTIME. | `api/main.py`, `frontend/src/types/api.ts`, `frontend/src/workspaces/ManifestWorkspace.tsx`, `frontend/src/workspaces/InterceptorWorkspace.tsx`, `tests/test_behavior_policy_api.py` | No remote activation/mutation endpoints; no unrelated UI redesign; no duplicated policy logic in TS. | Round-trip export from Workbench → `mora validate-policy` → gateway runtime works; `candidate` clearly flagged non-activatable; UI builds cleanly. | `pytest tests/test_behavior_policy_api.py tests/test_ui_dom_ids.py`, `npm --prefix frontend run build` | Helium |
| **v1.7-EVAL** | Controlled behavioral-delta benchmark (default vs reviewed policy), benign FPR check, 1× vs 10× manifest scaling, transport parity verification. Depends on: WORKBENCH. | `eval/`, `docs/dev/V1_7_EVAL.md` (or benchmark report artifact) | No production behavior changes. | Proves accepted policy flips intended allow/block verdicts while preserving 0% regression on benign controls; records p50/p95 overhead. | Eval runner scripts + JSON/Markdown report. | Helium |
| **v1.7-AUDIT** | Independent full-diff security and debugging audit of v1.7 (trust boundaries, bypasses, drift races, redaction, error safety). Depends on: EVAL. | Audit report only (no unapproved feature edits). | Zero feature additions. | Findings classified by severity with concrete repros; verifies all Section 6 invariants. | Targeted exploit/adversarial verification + full test suite check. | Astra |
| **v1.7-FIX** | Remediate all confirmed AUDIT findings and re-run affected tests & eval checks. Depends on: AUDIT. | Scoped strictly to remediated files and regression tests. | Zero new features. | All high/medium findings resolved and verified; `git diff --check` clean. | Full relevant pytest + frontend build + eval sanity re-run. | Sol |
| **v1.7-RELEASE** | Docs, version bump, changelog, packaging, PyPI README refresh (using corrected README already merged on `main` at `d757d12`/`a0f4e5c`), packaged README & GHCR metadata verification, preserving v1.6.0 artifacts. Depends on: FIX + approval. | `README.md`, `pyproject.toml`, `docs/RELEASING.md`, release notes/tags (only when explicitly authorized). | Never overwrite/delete v1.6.0 PyPI, GHCR, or GitHub release artifacts. | Wheel/sdist long descriptions match the reviewed v1.7 release README and omit stale publication notices; PyPI description refreshed; GHCR tags & metadata verified; smoke checks pass. | `python -m build`, `twine check`, package metadata & Docker image verification. | Helium (prep) → maintainer publish |

---

## 10. Independent review decisions

ARCH accepted on `v1.7` only. Proceed to SCHEMA after handoff. Keep unknown tools denied, preserve the original single-server suggestion fields, and use the aggregate-only loader adjustment in RUNTIME. CLI spellings are `mora audit-tools MANIFEST --emit-candidate PATH` and `mora validate-policy --behavior-policy FILE`. Preserve existing commands. The ACL cases passed on replay (§2.4). No implementation or publication is authorized by this design record.
