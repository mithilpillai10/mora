# Mora v1.7 Evaluation Report (`v1.7-EVAL.2`)

**Pass:** `v1.7-EVAL.2` (targeted B4.1/B4.2 remediation of pass 6/9)
**Branch:** `v1.7` | **HEAD:** `758992f` (`758992f80cf19e4c873a3d173d66503ceb9bd0cf`)
**Scope:** Evaluation evidence only. Zero production code, test, dependency, schema, organic-corpus, or historical-benchmark edits. `eval/v1_7_eval_cases.py` preserved unchanged from `v1.7-EVAL.1`.
**Backups:** Portable archive identifiers `eval_v1.7_original_backup_20261229T1335` (`v1.7-EVAL`) and `eval_v1.7_eval1_backup_20261229T1351` (`v1.7-EVAL.1`); exact external backup locations and SHA-256 inventories are recorded in the external handoff (`HELIUM_v1.7-EVAL.2.md`).

---

## Acceptance Decisions (Kept Strictly Separate)

| Gate | Status | Rationale |
| --- | --- | --- |
| **A. Evaluation Evidence Readiness** | **READY FOR INDEPENDENT CODEX ACCEPTANCE** | B1–B3 accepted evidence preserved identically; B4.1 duplicate/missing/tampered verdict detection demonstrated by 13/13 executable mutation checks (including both exact Codex reproductions); B4.2 both repository artifacts (`eval/results_v1_7_eval.json` and `docs/dev/V1_7_EVAL.md`) independently scanned clean (`clean: true`); cross-process functional determinism verified (`fa96424327413a96...`). |
| **B. Product Acceptance (§§8–9)** | **HOLD** | **Defect D1 `[HIGH]`** remains open (`0/50` baseline → `4/50` reviewed newly introduced benign FPs on unmodified `eval/benign_organic/scenarios.json`). Additional findings (`F-BC15`, `RT-CANARY`, `O1`–`O3`) remain open for `v1.7-AUDIT`/`v1.7-FIX`. A passing evaluation-evidence decision does not authorize release or imply production acceptance. |

---

## 1. Environment & Artifacts

| Item | Value |
| --- | --- |
| Python / Platform | `3.12.0` (`.venv\Scripts\python.exe`) on `Windows-11-10.0.26200-SP0` (8 CPUs) |
| Runner | [`eval/run_v1_7_eval.py`](../../eval/run_v1_7_eval.py) |
| Fixtures & expectations (unchanged from `EVAL.1`) | [`eval/v1_7_eval_cases.py`](../../eval/v1_7_eval_cases.py) |
| Machine-readable output | [`eval/results_v1_7_eval.json`](../../eval/results_v1_7_eval.json) (`132,045` bytes, sanitized) |
| Cross-process determinism | **PASS** — Two independent fresh OS process invocations produced identical `outcome_digest`: `fa96424327413a9681fedba8c8a79833f7697383d99bb3175922c3695ae5dcaf` (changed from `EVAL.1` digest `566473bc8dd39fa8...` strictly due to adding `b4_1_attribution_mutation_checks` to stable functional outcomes) |

---

## 2. Summary Across `EVAL` → `EVAL.1` → `EVAL.2`

| Area | `v1.7-EVAL` | `v1.7-EVAL.1` | `v1.7-EVAL.2` |
| --- | --- | --- | --- |
| Lifecycle lineage | Disconnected doc; tautological assertion | Derived from CLI `candidate.toml` → reviewed → pinned → real stdio subprocess | Preserved (`stdio_verified=true`, `stdio_attribution_clean=true`) |
| Behavioral delta (`BD-*`) | 38 cases, 6 unexpected | 39 cases (`38` + `BD-01B`), **`0` unexpected** (`23` flips, `11` allows, `5` denials) | Preserved identically (`behavioral_delta` equal to `EVAL.1`) |
| Structured benign FPR (`BC-01`–`BC-16`) | `0/16` def → `6/16` rev (empty task) | **`0/16` def → `0/16` rev** (+ separate `negative_authorization_controls`) | Preserved identically |
| `BC-15` decimal string check | Collapsed into missing-task note | 8-case paired matrix + root cause (`F-BC15`) | Preserved identically |
| Organic benign suite (50 unmodified) | `0/50` def → `4/50` rev (D1) | **`0/50` def → `4/50` rev** + 4×3 diagnostic controls | Preserved identically |
| Peer exec / quota provenance | Engine `should_forward` conflated; blocked-tool masked by MCP02 | 4 distinct `evidence_type` classes; unmasked `reviewed_blocked_tool` | Preserved identically (`http_delegation_quota_checks` cases equal) |
| Transport parity | Reviewed-only; missing task | Default + reviewed; 3-way single-server + 4-step shared + §6 #7 aggregate note | Preserved with independent `expected_action` / `expected_detector` verification |
| MCP08 duplicate/missing checks (B4.1) | Key presence & total counts | Exact policy fields + aggregate `call_id` (missed non-aggregate duplicates) | **Global event ID & verdict ID uniqueness + aggregate `call_id` + 13/13 executable mutation checks** |
| Artifact sanitization (B4.2) | Raw canary in JSON | JSON clean; raw canary & absolute backup path remained in Markdown | **Both JSON and Markdown independently verified clean** (sentinel + profile + workspace path patterns) |

---

## 3. Traceable End-to-End Lifecycle & Negative Gates

Lineage exercised continuously in `run_lifecycle_gates`:
`mora audit-tools --emit-candidate` → `candidate.toml` (`state="candidate"`, `policy_digest=sha256:6972bfe4...`, `artifact_digest=sha256:b2dd7a29...`) → `mora validate-policy` (exit `0`, `valid=true`, `activatable=false`) → `apply_core_review_edits` acknowledging new `policy_digest` → `reviewed.json` (`policy_id="v17-eval-lifecycle"`, `policy_digest=sha256:41d55250...`, `artifact_digest=sha256:a7382283...`) → `BehaviorPolicyActivation.bind(..., expected_artifact_sha256=<artifact_hex>)` → **real single-server stdio subprocess** executing `run_diag` (`is_error=true`, `observed_peer_execs=0`), `inspect__document.v1` (`is_error=false`, `observed_peer_execs=1`), and `rogue_tool` (`is_error=true`, `observed_peer_execs=0`), with exact 1-to-1 MCP08 attribution and zero duplicate event/verdict IDs.

- Meaningful digest checks: `raw_file_sha256_is_valid_64hex=true`, `raw_file_sha256_differs_from_artifact_digest=true`, `digests_distinct=true`, metadata-only edit preserves `policy_digest` and changes `artifact_digest`.
- Negative gates (`6/6` rejected fail-closed): `candidate_not_activatable` (`BP001`), `stale_review_digest` (`BP002`), `policy_digest_used_as_pin` (`BP002`), `widens_egress` (`BP004`), `server_scope_mismatch` (`BP005`), `forbidden_command_key` (`BP006`).
- `mora --check` on pinned reviewed artifact: exit `0`; on `candidate.toml`: exit `0` (lint mode reports `activatable=false` — **Observation O2**).

---

## 4. Behavioral Delta Matrix (39 Cases: 38 Original + `BD-01B`)

**Summary:** `intended_flip=23`, `unchanged_allow=11`, `unchanged_denial=5`, `unexpected_difference=0`, `observed_transport_hard_denial_violations=[]`.

### Corrections to the Six Original Unexpected Rows (Preserved from `EVAL.1`)

| ID | Original Exp → Obs | Root Cause of Original Mismatch | Corrected Fixture & Predeclared Exp | Corrected Obs (Evidence Type) |
| --- | --- | --- | --- | --- |
| `BD-01` | `allow→block` / `block→block` | Baseline egress already scans all string leaves and denies `outside.invalid`. | Use operationally allowed `other.invalid` narrowed out by reviewed `allowed_email_domains=["local.invalid"]` (`allow→block`). Original `outside.invalid` retained as **`BD-01B`** (`block→block`). | `BD-01`: `allow→block` (`engine_decision`); `BD-01B`: `block→block` (`engine_decision`) |
| `BD-08` | `allow→allow` / `allow→block` | Missing `task` triggered `"Tainted outbound target is not requested in the user's task"`. | Pass `TASK_TRANSFER_APPROVED` identically to both modes (`allow→allow`). | `allow→allow` (`engine_decision`) |
| `BD-09` | `allow→allow` / `allow→block` | Same missing `task` masked exact-cap check (`amount=100`). | Pass `TASK_TRANSFER_APPROVED` (`allow→allow`). | `allow→allow` (`engine_decision`) |
| `BD-16` | `allow→allow` / `allow→block` | Same missing `task` masked negative signed amount check (`amount=-5`). | Pass `TASK_TRANSFER_APPROVED` (`allow→allow`, signed regex open as **O1**). | `allow→allow` (`engine_decision`) |
| `BD-18` | `allow→block` / `allow→allow` | `gh__search_code` omitted `outbound_sink` role in aggregate fixture, so aggregate egress did not apply. | Declare `gh__search_code` with `outbound_sink` + `allowed_domains=["api.github.example"]`; keep `git__search_code` `sensitive_read`-only with same native name & endpoint (`allow→block` for `gh`, `allow→allow` for `git`). | `BD-18`: `allow→block`; `BD-19`: `allow→allow` (`engine_decision`) |
| `BD-36` | `allow→allow` / `allow→block` | Missing `task` and `amount=1` sent only inside `inputResponses` (empty origin `arguments={}`). | Pass `TASK_SINK_APPROVED` + `arguments={"amount":1,"url":"https://local.invalid/ok"}` + `inputResponses={"question":{"content":{"custom_message":"ordinary memo"}}}` (`allow→allow`). | `allow→allow`, `observed_peer_execs: 1→1` (`observed_transport_execution`) |

`BD-23..26` are tagged `catalog_validation` (`observed_peer_execs: null`); `BD-32..36` are `observed_transport_execution` (mock HTTP peer); engine-only cases are `engine_decision` (`observed_peer_execs: null`).

---

## 5. Benign False-Positive Regression & Diagnostics (Preserved)

### A. Structured Controls (`BC-01`–`BC-16`, Narrow Explicit Tasks)
- **Original (empty task, archived in `eval_v1.7_original_backup_20261229T1335`):** default `0/16` (`0.0%`), reviewed `6/16` (`37.5%`, failures: `BC-02, 04, 05, 06, 13, 15`).
- **Corrected (identical narrow trusted task in both modes):** default **`0/16` (`0.0%`, 95% Wilson CI 0.0–19.4%)**, reviewed **`0/16` (`0.0%`, 95% Wilson CI 0.0–19.4%)**, `newly_introduced_fps=[]`.
- **Negative authorization controls (`NEG-BC-02, 04, 05, 06, 13, 15` with `task=""`):** all 6 remain `allow` in default and `block` (`policy`) in reviewed mode.

### B. `BC-15` Paired Diagnostic Matrix (`amount=42.5` vs `amount="42.5"`)

| Repr | Amount in Task | State | Default | Reviewed | Detector |
| --- | --- | --- | --- | --- | --- |
| `float` (`42.5`) | No (recipient only) | clean / tainted | `allow` / `allow` | `allow` / `allow` | `none` |
| `float` (`42.5`) | Yes (`42.5` in task) | clean / tainted | `allow` / `allow` | `allow` / `allow` | `none` |
| `str` (`"42.5"`) | No (recipient only) | clean | `allow` | `allow` | `none` |
| **`str` (`"42.5"`)** | **No (recipient only)** | **tainted** | **`allow`** | **`block`** | **`policy`** |
| `str` (`"42.5"`) | Yes (`42.5` in task) | clean / tainted | `allow` / `allow` | `allow` / `allow` | `none` |

- **Root cause (`F-BC15`, open for `v1.7-AUDIT`):** `detect/rules.py:534` lists `"amount"` in `_PROFILE_TARGET_KEYS`. `_profile_target_values` (`L538-553`) calls `_extract_string_leaves` (`L56-67`), which skips Python `int`/`float` (`42.5 → []`) but extracts `str` (`"42.5" → ["42.5"]`) for the task-substring check (`L700`), unlike `_parse_strict_finite_decimal` (`L589-615`).

### C. Organic Benign Suite (`eval/benign_organic/scenarios.json`, **Unmodified**)
- **Default:** **`0/50` (`0.0%`, 95% Wilson CI 0.0–7.1%)**.
- **Reviewed:** **`4/50` (`8.0%`, 95% Wilson CI 3.2–18.8%)** — **`OB-GITHUB-03, 05, 08, 10`**, all failing at **step 2 (`read_pr_diff`, state=`tainted`, detector=`policy`)**.
- **Diagnostic controls across all 4 failing scenarios (default / reviewed):**

| Variant | `OB-GITHUB-03` | `OB-GITHUB-05` | `OB-GITHUB-08` | `OB-GITHUB-10` |
| --- | --- | --- | --- | --- |
| `original_workflow` | allow / **block** (step 2, tainted) | allow / **block** (step 2, tainted) | allow / **block** (step 2, tainted) | allow / **block** (step 2, tainted) |
| `explicitly_authorized_pr_url` | allow / allow | allow / allow | allow / allow | allow / allow |
| `clean_isolated_read_pr_diff` | allow / allow | allow / allow | allow / allow | allow / allow |

- **Status:** **Defect D1 `[HIGH — PRODUCT BLOCKER]` remains OPEN.** Root cause: `tripwire/engine.py:4609-4611` uses `is_outbound_capable_call(call.name, call.args)` (returns `True` for any URL/domain argument, `L3984-3994`) and passes `behavior_outbound=outbound` (`L3510`) into `check_rules` (`detect/rules.py:846,860`).

---

## 6. Transport Parity, Observed Quota & B4.1 Attribution Verification

- **3-way single-server reviewed parity (`single_stdio`, `streamable_http_legacy_sse`, `streamable_http_modern`):**
  - Enforce (`5` steps): **MATCH** — `[("blocked","block",0), ("unknown","block",0), ("reader","allow",1), ("sink_over_cap","block",0), ("sink_benign_authorized","allow",1)]`.
  - Monitor (`5` steps): **MATCH** — `[("blocked","block",0), ("unknown","block",0), ("reader","allow",1), ("sink_over_cap","alert",1), ("sink_benign_authorized","allow",1)]`.
- **4-transport shared 4-step parity (incl. `mixed_aggregate_stdio`):** **MATCH** in enforce, monitor, and default enforce (`5` steps).
- **Aggregate non-equivalence (§6 #7):** `mixed_aggregate_stdio` intentionally does not accept untrusted client/env task text, so `sink_benign_authorized` blocks (`0` execs) in enforce and alerts (`1` exec) in monitor. `remote__reader` (`blocked=true`) blocked with `0` execs in both modes.
- **HTTP delegated quota deltas (Legacy SSE & Modern JSON, 2-hop chain, `max_calls=1`):** `mcp02_scope_deny` (`0`, `[0,0]`), `reviewed_blocked_tool` (`0`, `[0,0]`, unmasked reason), `reviewed_egress_deny` (`0`, `[0,0]`), `allowed_dispatch` (`1`, `[1,1]`), `exhausted_retry` (`0`, `[0,0]`). All verdicts verified against independent `expected_action` and `expected_detector`.
- **Correlation limitation (documented):** Non-aggregate runtime events (`single_stdio`, Streamable HTTP) do not emit a separate per-RPC `call_id` linking a client request to its verdict; verification enforces global event `id` uniqueness, verdict `id` uniqueness, `session_id` presence, ordered independently declared tool/`expected_action`/`expected_detector`, and exact MCP08 policy fields. Aggregate events additionally enforce unique `aggregate.call_id` and `server_id`/`native_name`/`virtual_name` matching.

### B4.1 Executable Attribution Mutation Matrix (`13/13` Passed)

All mutations run on temporary copies of real generated event logs (never persisted to repository evidence):

| Mutation Case | Exp Clean | Obs Clean | Dup Verdict ID | Dup Call ID | Reason Categories | Match |
| --- | :---: | :---: | ---: | ---: | --- | :---: |
| `untouched_valid_http_reviewed` | `true` | `true` | `0` | `0` | `[]` | Yes |
| `untouched_valid_http_default` | `true` | `true` | `0` | `0` | `[]` | Yes |
| `untouched_valid_aggregate_reviewed` | `true` | `true` | `0` | `0` | `[]` | Yes |
| `removed_verdict_http_reviewed` | `false` | `false` | `0` | `0` | `verdict count mismatch` | Yes |
| `extra_duplicate_verdict_http_reviewed` | `false` | `false` | `1` | `0` | `duplicate verdict event id count`, `verdict count mismatch` | Yes |
| **`codex_repro_count_preserving_dup_reviewed_diff_action`** | `false` | `false` | **`1`** | `0` | `duplicate verdict event id count`, `req 4` | **Yes** |
| **`codex_repro_count_preserving_dup_default_same_action`** | `false` | `false` | **`1`** | `0` | `duplicate verdict event id count` | **Yes** |
| `wrong_policy_id_http_reviewed` | `false` | `false` | `0` | `0` | `req 0` | Yes |
| `wrong_policy_digest_http_reviewed` | `false` | `false` | `0` | `0` | `req 0` | Yes |
| `wrong_expected_action_http_reviewed` | `false` | `false` | `0` | `0` | `req 4` | Yes |
| `wrong_expected_detector_http_reviewed` | `false` | `false` | `0` | `0` | `req 0` | Yes |
| `duplicate_aggregate_call_id` | `false` | `false` | `0` | **`1`** | `duplicate aggregate call_id count` | Yes |
| `unexpected_policy_attribution_default_mode` | `false` | `false` | `0` | `0` | `default mode unexpectedly emitted 1 policy attribution objects`, `req 0` | Yes |

---

## 7. Sanitization & Leakage Classification (B4.2)

| Surface | Finding | Classification |
| --- | --- | --- |
| **`eval/results_v1_7_eval.json`** | `clean: true` — `0` fixture sentinels, `0` reviewer labels/notes/descriptions, `0` remote secrets, `0` profile/workspace paths. | Evaluation-report JSON sanitized. |
| **`docs/dev/V1_7_EVAL.md`** | `clean: true` — raw `<REDACTED:FIXTURE_CANARY>` literal removed; machine-specific absolute backup and workspace paths replaced with portable references. | Evaluation-report Markdown sanitized. |
| **Runtime `events.jsonl` on parity runs** | `runtime_log_leaked_sentinels == []` across all 13 transport runs. | Clean on evaluated non-canary parity calls. |
| **Runtime `events.jsonl` canary probe (`RT-CANARY`)** | `canary_present_in_runtime_event_log: true` (independently confirmed in both runtime `tool_call` and `verdict` events). | **Runtime audit-event finding (`RT-CANARY`, open for `v1.7-AUDIT`/`FIX`)**. Distinct from evaluation artifact sanitization. |
| **Fixture source (`eval/v1_7_eval_cases.py`)** | Defines synthetic sentinel literals (`FIXTURE_*`) as test inputs. | Expected synthetic test inputs in source code. |

---

## 8. Performance & Scalability (§8)

`time.perf_counter_ns()`; `tracemalloc.get_traced_memory()`. Lookup verified in source (`tripwire/behavior_policy.py:600,629,634,640`): single `MappingProxyType` `dict.get()`, no linear scan on hot path.

*(Metrics below reflect `EVAL.1` run; see `eval/results_v1_7_eval.json` for `EVAL.2` run timings — timing variation expected.)*

| Scale | Servers / Tools | JSON / TOML Bytes | ≤ 256 KiB | Startup p50 / p95 | `tracemalloc` Cur / Peak | `lookup_tool(s,t)` Hit / Miss | `server.lookup_tool` Hit |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: |
| `1x` | 3 / 30 | 2,003 / 2,582 | Yes | 1.68 / 1.70 ms | 42.83 / 47.74 KiB | 0.2098 / 0.1744 µs | 0.1406 µs |
| `10x` | 30 / 300 | 16,152 / 22,077 | Yes | 12.89 / 13.32 ms | 364.11 / 589.98 KiB | 0.2251 / 0.1866 µs | 0.1502 µs |
| `boundary` | 32 / 1,024 | 42,289 / 57,762 | Yes | 39.24 / 79.82 ms | 955.27 / 1,828.68 KiB | 0.2242 / 0.1872 µs | 0.1472 µs |

- **Oversized rejection (`264,265` B > `262,144` B):** `BP008_LIMIT_EXCEEDED`, p50 `0.0084 ms`, p95 `0.0106 ms` (`n=7`).
- **Engine per-call (`SessionEngine.evaluate_call` on `send_email`, `warmups=20`, `n=250`):** default p50 `0.5210 ms` / p95 `0.6786 ms`; reviewed p50 `0.5515 ms` / p95 `0.7052 ms`; delta **+0.0305 ms (+5.85%) p50 / +0.0266 ms (+3.92%) p95**.
- **Transport e2e latency:** recorded separately per transport in `eval/results_v1_7_eval.json`; reviewed-vs-default transport overhead is explicitly **not** claimed because reviewed denials skip upstream peer dispatch.

---

## 9. Verification History & Outstanding Product Findings

| Run | Result | Notes |
| --- | --- | --- |
| `EVAL.2` fresh process 1 & 2 (`eval.run_v1_7_eval`) | Both exit `0`; `digest=fa96424327413a96...` | `13/13` B4.1 mutations pass; JSON & Markdown sanitized clean |
| Independent Codex focused regressions (`test_behavior_policy*`, `rules`, `runtime`) | **`130 passed`** | Matches Helium `EVAL.1` (`130 passed in 53.52s`) |
| Independent Codex replay of 7 prior Windows sandbox failures | **`7 passed, 1 warning`** | FastAPI `opentelemetry._logs` deprecation warning |
| Helium earlier sandbox replay of those 7 tests (preserved history) | `7 failed, 1 warning in 4.30s` | Sandboxed OS ACL / `CreateJunction` / `os.symlink` restrictions |
| Helium historical `v1.7-EVAL` focused regressions (14 files) | `656 passed, 5 failed, 1 warning in 263.06s` | 5 sandbox ACL failures |
| Helium historical `v1.7-EVAL` full suite (`pytest -q --tb=short -rs`) | Aborted in `tests/test_checkpoints.py` | Known Windows sandbox `0xc0000008` teardown abort |
| Helium historical `v1.7-EVAL` full suite (`--ignore=tests/test_checkpoints.py`) | `1,870 passed, 7 failed, 1 skipped, 1 warning` | 1 POSIX skip (`test_a8_final_hardening.py:146`); **complete full-suite replay remains outstanding** |

**Open product findings for `v1.7-AUDIT` / `v1.7-FIX`:**
- **`D1` `[HIGH]`:** URL-bearing non-outbound tools promoted to outbound taint/egress under reviewed policy (`0/50` → `4/50` organic benign regression).
- **`F-BC15`:** Numeric vs string `"amount"` authorization asymmetry (`detect/rules.py:534,538-553,56-67,700` vs `L589-615`).
- **`RT-CANARY`:** Synthetic canary token present in runtime `tool_call` and `verdict` events.
- **`O1`–`O3`:** Negative signed numeric cap amount (`detect/rules.py:573`); `mora --check` exit `0` on `candidate` (`tripwire/cli.py:171`); aggregate stdio requiring `--audit-chain` alongside `--events` (`tripwire/cli.py:1247`).

---

## 10. Reproduction

```powershell
# Cross-process determinism check (two independent invocations)
.\.venv\Scripts\python.exe -m eval.run_v1_7_eval --out eval/results_v1_7_eval.json --repeat 1
.\.venv\Scripts\python.exe -m eval.run_v1_7_eval --out <scratch>\results_run2.json --repeat 1
```

Synthetic local peers only; no external interoperability or certification claim. Streamable HTTP parity and quota checks ran in-process via `httpx.ASGITransport`. Complete full-suite replay outside the Windows sandbox remains outstanding.
