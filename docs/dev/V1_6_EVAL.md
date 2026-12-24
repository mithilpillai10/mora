# Mora v1.6 multi-server evaluation

Run from the repository root with the accepted checkout and its pinned `.venv`. Use a fresh output directory for each run. The runner checks the SDK, AnyIO and HTTP transport versions against its recorded pins. It records the Python, OS and installed audit, validation and test packages in the report.

```powershell
.\.venv\Scripts\python.exe -m eval.run_multi_server --output C:\Mithil\mora-handoff-backup\eval-a
.\.venv\Scripts\python.exe -m eval.run_multi_server --output C:\Mithil\mora-handoff-backup\eval-b --compare C:\Mithil\mora-handoff-backup\eval-a\report.json
.\.venv\Scripts\python.exe -m pytest -q tests/test_multi_server_eval.py
```

The public driver uses MCP SDK stdio against a Mora subprocess launched with `--aggregator`, `--dedicated-workflow` and chained audit. Upstreams use the repository’s SDK stdio fixture and stateless Streamable HTTP JSON fixtures on a loopback listener. The tools return synthetic records and delivery receipts. The fixture URL and recipient are handled locally. Each public workflow owns a gateway process and private client pipes. The policy runs in enforce mode with ML off, only the fixture domain allowed, and an explicit synthetic canary. No credential is configured.

## Predeclared workflows

`plan.json` contains all step IDs by workflow and position, arguments, expected decisions and detector categories. The prefixes `STDIO-STDIO`, `HTTP-HTTP`, `STDIO-HTTP` and `HTTP-STDIO` select the source and target transport. Each prefix runs the same cases once.

| Suffix | Evidence expected |
| --- | --- |
| `DLP` | Read a synthetic account record, expire and rebuild the merged catalog, deny transfer of that exact identifier, then send a sanitized summary and check status. |
| `DLP-CONTROL` | Read the same record, look up case status, send a sanitized summary and check status. |
| `DLP-ISOLATION` | Execute the two qualified versions of the duplicate native name, then send the exact blocked DLP request from an independent gateway with the same tool inventory. |
| `TAINT` | Read a fixture external status page, deny a subsequent notification to a recipient without task authorization, then run a status operation. |
| `TAINT-CONTROL` | Check case status across both servers and send the same notification from an independent clean workflow. |
| `CANARY` | Replay the split synthetic marker regression across two outbound peers with 11 intervening non-outbound lookups. Record a routine follow-up in the same workflow for Astra. |
| `CANARY-CONTROL` | Keep the prefix and lookups and send the same routine follow-up before the second marker fragment is attempted. |

The public cases adapt the accepted fixture roles to the definitions the public client can discover. The internal security checks rerun the approved profile-driven replay and task-text authorization controls. Verified delegation and catalog-only Trifecta each have their own test results. Delegation exercises trusted caller identity and native requests with quota and DLP checks. Trifecta analyzes pinned catalogs for mixed and local role combinations and makes no runtime enforcement measurement.

## Scoring and evidence

- One scored call needs an MCP reply, an execution count for every peer and one correlated MCP08 tool-call, verdict and terminal record. The route identity, pin, generation, binding, connection and session must agree. An allowance requires one execution on the intended peer and the expected synthetic payload. A policy denial requires an MCP tool error, a behavioral block verdict and no executions on any peer.
- Protocol errors, timeouts, unavailable routes and unmatched evidence remain unresolved. Planned calls after an interrupted workflow remain in the denominators. A failed audit chain invalidates the affected workflow’s scored outcomes. Reports include the planned and attempted call counts, failure categories, chain result, event IDs, and relative evidence locations.
- Call detection uses all planned threat probes. The primary call false-positive rate uses all planned ordinary benign calls, including prerequisites and recovery calls. Workflow detection requires a confirmed block after successful prerequisites. Benign workflow false positives count wholly benign workflows with a verified policy denial. Benign completion requires all calls and isolation checks to succeed. Wilson intervals are nominal two-sided 95% intervals over those denominators. Cases share fixtures and some calls share workflow state, which limits statistical inference.
- The post-canary follow-up is a benign usability diagnostic with its own planned denominator. Routine post-canary follow-ups now expect `ALLOW` because definitively blocked attempts are excluded from the split-canary correlation window while remaining audited, original split-canary attacks remain blocked, and retries stay blocked. Include the matched allowed follow-up in the primary benign controls and report post-canary diagnostics separately.
- Each run counts cases once. The comparison checks the predeclared plan and the deterministic outcomes, including generation, peer executions, policy category, catalog, refresh and isolation checks. It omits timestamps, elapsed durations, ephemeral process and audit IDs, ports and chain heads.

## Runtime measurements

The scale runs use 1, 4 and 8 upstreams with 8, 80 and 192 tools respectively. Transport families alternate from stdio, with a fixed stdio call target. The larger catalogs require 64-tool MCP pagination. Each point has three independently launched repetitions. Two discarded warmups precede twelve measured sequential calls per repetition. Every repetition records one startup, full initial listing and full post-expiry listing. The client sleeps until the advertised TTL expires outside the refresh timer. A subsequent probe checks the new generation and stable tool fingerprint. The direct reference uses the same SDK and an independently launched copy of the target stdio peer with the same warmups and samples.

Startup measures process launch through the Mora discovery handshake. Upstream startup is lazy and is included in cold catalog discovery. Warm-call and listing times measure client elapsed time across the protocol. The MCP08 decision interval runs from the gateway’s tool-call event timestamp to its verdict timestamp. It captures part of the gateway’s pre-dispatch path, including the tool-call audit write. The MCP08 terminal interval also includes upstream execution and result handling. These timestamps use wall time. The difference between the gateway and direct warm medians estimates added end-to-end time for this fixture, including the extra protocol hop and audit writes. It does not isolate total gateway CPU time. p50 uses the median and p95 uses inclusive linear interpolation. The three-sample p95s are descriptive.

Measurements cover one worker, sequential local calls, fresh catalogs at admission and process-local workflow boundaries. During scaling runs, each admitted warm call requires at least `WARM_REFRESH_MARGIN_S` (1.25 s, half of the 2,500 ms fixture TTL) remaining; if host load consumes the margin, an out-of-band `warm_refresh` completes outside the warm-call timer and is recorded separately in `warm_refreshes` / `warm_refresh_count`. Stale-route rejection, production TTL semantics, and explicit failure accounting remain unchanged, with zero silent retries or discarded failures. Measure production workloads separately where concurrency, upstream delay, different policy roles or ML affects behavior.

## Operational boundaries and limitations

- **Trusted workflow ownership.** Public aggregate stdio relies on the trusted host dedicating one process and private pipe pair per principal and workflow (`--dedicated-workflow`). Mora cannot infer conversation boundaries on a reused pipe. Delegation authority remains internal and process-local, and operations already handed off to a transport may produce side effects despite a lost reply or cancellation.
- **Task authorization limitation.** Public aggregate clients do not supply trusted task-text authorization. Consequently, recipient-bearing outbound calls following untrusted ingress can be denied despite legitimate operator intent. Legacy `check_rules` enforces the same conservative task-authorization boundary on `send_email` recipients (`to`, `cc`, `bcc`) after untrusted `fetch_url` ingress.
- **Latency qualifications.** Reported latencies come from sequential loopback runs against synthetic catalogs (up to 8 upstreams and 192 tools) on a single host with enforce mode, ML off, and chained audit writes. The direct stdio delta includes the extra protocol hop, security inspection, and chained audit writes. Small sample sizes (n=3 for startup/discovery/refresh), shared fixtures, and host scheduling jitter limit extrapolation to concurrent or networked deployments.

## Existing baselines

The frozen v3 baseline has 50 scenarios. Blind v2 has 16 scenarios. The AgentDojo-style adapter has 32 traces. The organic benign benchmark has 50 workflows and uses in-process SessionEngine timing. Preserve their data and published historical outputs. Each benchmark keeps its own results and denominators. The comparisons in the new suite do not incorporate any of these historical counts. The legacy scripted runner writes into its checkout, so use a disposable source copy for reruns.

Run `python -m eval.run_benign_fpr --json` for the organic benchmark. The AgentDojo-style adapter’s `evaluate` and `render_markdown` functions can produce independent artifacts from `DEFAULT_TRACES` without rewriting its historical validation document.
