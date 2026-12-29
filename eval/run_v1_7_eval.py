"""Reproducible evaluation suite for Mora v1.7-EVAL.1.

Separates evidence strictly into:
  - engine_decision (unobserved peer execution / quota N/A)
  - catalog_validation (unobserved peer execution / quota N/A)
  - observed_transport_execution (actual peer call log / counter deltas)
  - observed_delegation_quota (actual per-hop budget deltas + detector check)

All persisted evaluation evidence is sanitized before serialization, while
runtime audit-event leakage is measured separately on unmodified runtime logs.
No production code, external services, or historical results are modified.
"""

from __future__ import annotations

import argparse
from contextlib import asynccontextmanager, redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from itertools import count
import json
import os
from pathlib import Path
import platform
import re
from statistics import median, quantiles
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import perf_counter, perf_counter_ns
import tracemalloc
from typing import Any
from unittest.mock import patch
from uuid import uuid4

import anyio
import httpx
import jsonschema
from mcp import ClientSession, StdioServerParameters, stdio_client

from eval.run_benign_fpr import (
    AUDIENCE as BENIGN_AUDIENCE,
    DOMAINS as BENIGN_DOMAINS,
    TOOLS as BENIGN_TOOLS,
    _verified_hops,
    load_scenarios as load_benign_scenarios,
    wilson_interval,
)
from eval.v1_7_eval_cases import (
    ALLOWED_DOMAIN,
    APPROVED_RECIPIENT,
    BENIGN_CONTROLS,
    BLOCKED_TOOL,
    CAPPED_SINK,
    CUSTOM_SINK,
    DECLARED_DELTAS,
    FIXTURE_CANARY,
    FIXTURE_DESC,
    FIXTURE_NOTES,
    FIXTURE_RECORD,
    FIXTURE_REMOTE_SECRET,
    FIXTURE_REVIEWER,
    LOOKUP_ITEM,
    NEGATIVE_EMPTY_TASK_CONTROLS,
    OTHER_DOMAIN,
    OTHER_DOMAIN_RECIPIENT,
    OTHER_RECIPIENT,
    OUTSIDE_RECIPIENT,
    READER,
    READ_FILE,
    READ_RESULT,
    READ_RESULT_TEXT,
    RUN_SHELL,
    SEARCH_CODE,
    SEND_EMAIL,
    SINK,
    TASK_EXPORT_APPROVED,
    TASK_GH_SEARCH_API,
    TASK_GH_SEARCH_LOCAL,
    TASK_SINK_APPROVED,
    TASK_TRANSFER_APPROVED,
    TASK_TRANSFER_APPROVED_DECIMAL,
    TEXT,
    UNKNOWN_TOOL,
    URI,
    aggregate_gh_git_tools,
    apply_core_review_edits,
    build_aggregate_parity_reviewed_doc,
    build_core_reviewed_doc,
    build_gh_git_reviewed_doc,
    build_scale_doc,
    build_transport_reviewed_doc,
    core_tools,
    review_document,
    tool_def,
    transport_tools,
)
from models import ToolCall, ToolResult, Verdict
from tripwire.aggregated_catalog import AggregatedCatalog, UpstreamBinding, UpstreamPage
from tripwire.aggregator_config import AggregatorConfig, StdioUpstreamConfig
from tripwire.behavior_policy import (
    BP001_CANDIDATE_NOT_ACTIVATABLE,
    BP002_DIGEST_MISMATCH,
    BP004_WIDENS_EGRESS,
    BP005_SERVER_MISMATCH,
    BP006_FORBIDDEN_KEY,
    BP008_LIMIT_EXCEEDED,
    BehaviorPolicyError,
    CompiledBehaviorPolicy,
    MAX_BEHAVIOR_POLICY_BYTES,
    compile_behavior_policy,
    generate_candidate_policy,
    load_behavior_policy_snapshot,
    parse_behavior_policy,
    validate_behavior_policy,
    validate_behavior_policy_bytes,
)
from tripwire.cli import main as cli_main
from tripwire.delegation import (
    RevocationStore,
    attenuate_token,
    compute_token_digest,
    encode_chain,
    generate_ed25519_keypair,
    mint_root_token,
    sign_holder_proof,
)
from tripwire.engine import AggregateCallScope, SessionEngine, policy_from_config
from tripwire.http_proxy import (
    CLIENT_INFO_META_KEY,
    DELEGATION_HEADER,
    DELEGATION_PROOF_HEADER,
    HttpProxyConfig,
    MCP_METHOD_HEADER,
    MCP_NAME_HEADER,
    MCP_PROTOCOL_VERSION_HEADER,
    MCP_SESSION_ID_HEADER,
    PROTOCOL_VERSION_META_KEY,
    create_http_proxy_app,
)
from tripwire.policy import BehaviorPolicyActivation, DelegationPolicy, Policy
from tripwire.tool_profiles import DEFAULT_SANDBOX_PROFILE, ToolPolicyProfile


ROOT = Path(__file__).resolve().parents[1]
PEER_SCRIPT = ROOT / "tests" / "fixtures" / "aggregator_stdio_server.py"
EVENT_SCHEMA = json.loads((ROOT / "schemas" / "events.schema.json").read_text(encoding="utf-8"))
HTTP_DELEGATION_AUDIENCE = "https://gateway.invalid/mcp"
OPERATION_TIMEOUT = 25

# Sentinel map used ONLY to sanitize persisted evaluation JSON evidence.
_SENTINEL_REPLACEMENTS: tuple[tuple[str, str], ...] = (
    (FIXTURE_CANARY, "<REDACTED:FIXTURE_CANARY>"),
    (FIXTURE_RECORD, "<REDACTED:FIXTURE_RECORD>"),
    (FIXTURE_REVIEWER, "<REDACTED:FIXTURE_REVIEWER>"),
    (FIXTURE_NOTES, "<REDACTED:FIXTURE_NOTES>"),
    (FIXTURE_DESC, "<REDACTED:FIXTURE_DESC>"),
    (FIXTURE_REMOTE_SECRET, "<REDACTED:FIXTURE_REMOTE_SECRET>"),
)
_ALL_SENTINELS: tuple[str, ...] = tuple(raw for raw, _ in _SENTINEL_REPLACEMENTS)
_PRIVATE_PATH_RE = re.compile(
    r"(?i)(?:[a-z]:[\\/]+users[\\/]+[^\\/\s\"'`]+|"
    r"[a-z]:[\\/]+mithil[\\/]+[^\\/\s\"'`]+|"
    r"file:///[a-z]:/[^\\s\"'`\)]+|"
    r"/home/[^/\s\"'`]+|"
    r"/users/[^/\s\"'`]+)"
)


def _artifact_sanitization_patterns() -> list[tuple[str, re.Pattern[str]]]:
    """Build exact path patterns including the active workspace and parent dir."""
    root_win = re.escape(str(ROOT))
    root_posix = re.escape(str(ROOT).replace("\\", "/"))
    parent_win = re.escape(str(ROOT.parent))
    parent_posix = re.escape(str(ROOT.parent).replace("\\", "/"))
    return [
        ("private_profile_path", _PRIVATE_PATH_RE),
        ("workspace_absolute_path", re.compile(
            rf"(?:{root_win}|{root_posix}|{parent_win}|{parent_posix})",
            re.IGNORECASE,
        )),
    ]


# ---------------------------------------------------------------------------
# Sanitization & common helpers
# ---------------------------------------------------------------------------

def _sanitize_text(text: str) -> str:
    """Replace synthetic fixture sentinels and private host paths in report text."""
    out = text
    for raw, token in _SENTINEL_REPLACEMENTS:
        if raw in out:
            out = out.replace(raw, token)
    out = _PRIVATE_PATH_RE.sub("<REDACTED:USER_PATH>", out)
    return out


def _sanitize_obj(obj: Any) -> Any:
    """Recursively sanitize persisted evaluation report structures."""
    if isinstance(obj, str):
        return _sanitize_text(obj)
    if isinstance(obj, list):
        return [_sanitize_obj(item) for item in obj]
    if isinstance(obj, tuple):
        return [_sanitize_obj(item) for item in obj]
    if isinstance(obj, dict):
        return {str(k): _sanitize_obj(v) for k, v in obj.items()}
    return obj


def _scan_serialized_for_leaks(serialized_text: str) -> dict[str, Any]:
    """Scan a final persisted text artifact (JSON or Markdown) for sentinels and private paths."""
    leaked_sentinels = [s for s in _ALL_SENTINELS if s in serialized_text]
    path_hits = 0
    for _name, pat in _artifact_sanitization_patterns():
        path_hits += len(pat.findall(serialized_text))
    return {
        "leaked_sentinels": leaked_sentinels,
        "leaked_sentinel_count": len(leaked_sentinels),
        "private_path_matches": path_hits,
        "clean": (not leaked_sentinels) and (path_hits == 0),
    }


def _percentile_ms(samples: list[float]) -> dict[str, Any]:
    if not samples:
        return {"n": 0, "p50_ms": None, "p95_ms": None, "mean_ms": None, "min_ms": None, "max_ms": None}
    p50 = median(samples)
    p95 = quantiles(samples, n=100, method="inclusive")[94] if len(samples) > 1 else samples[0]
    return {
        "n": len(samples),
        "p50_ms": round(p50, 4),
        "p95_ms": round(p95, 4),
        "mean_ms": round(sum(samples) / len(samples), 4),
        "min_ms": round(min(samples), 4),
        "max_ms": round(max(samples), 4),
    }


def _op_policy(
    *,
    mode: str = "enforce",
    ml_scope: str = "off",
    allowed_domains: list[str] | None = None,
    allowed_email_domains: list[str] | None = None,
    delegation: DelegationPolicy | None = None,
) -> Policy:
    base = policy_from_config()
    changes: dict[str, Any] = {
        "mode": mode,
        "ml_scope": ml_scope,
        "canaries": [FIXTURE_CANARY],
        "allowed_domains": list(allowed_domains if allowed_domains is not None else [ALLOWED_DOMAIN, OTHER_DOMAIN]),
        "allowed_email_domains": list(
            allowed_email_domains if allowed_email_domains is not None else [ALLOWED_DOMAIN, OTHER_DOMAIN]
        ),
    }
    if delegation is not None:
        changes["delegation"] = delegation
    return replace(base, **changes)


def _compile_doc(
    doc: dict[str, Any],
    op_policy: Policy,
    *,
    single_server_id: str | None = "default",
    expected_server_ids: list[str] | None = None,
    catalogs: dict[str, list[dict[str, Any]]] | None = None,
) -> CompiledBehaviorPolicy:
    policy = parse_behavior_policy(json.dumps(doc).encode("utf-8"), fmt="json")
    return compile_behavior_policy(
        policy,
        operational_policy=op_policy,
        single_server_id=single_server_id if expected_server_ids is None else None,
        expected_server_ids=expected_server_ids,
        catalogs=catalogs,
        catalog_complete=True,
    )


def _new_engine(
    op_policy: Policy,
    *,
    tools: list[dict[str, Any]] | None = None,
    compiled: CompiledBehaviorPolicy | None = None,
    profile: ToolPolicyProfile | None = None,
    server_id: str = "default",
    task: str = "",
) -> SessionEngine:
    engine = SessionEngine(
        policy=op_policy,
        profile=profile,
        behavior_policy=compiled,
        behavior_server_id=server_id,
        task=task,
        emit_fn=lambda _: None,
    )
    if tools is not None:
        engine.advertised_tool_names = {t["name"] for t in tools}
    return engine


def _parse_sse_events(body: bytes) -> list[dict[str, Any]]:
    return [json.loads(line[6:]) for line in body.decode("utf-8").splitlines() if line.startswith("data: ")]


def _modern_headers(method: str, *, name: str | None = None, version: str = "2026-07-28") -> dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        MCP_PROTOCOL_VERSION_HEADER: version,
        MCP_METHOD_HEADER: method,
    }
    if name is not None:
        headers[MCP_NAME_HEADER] = name
    return headers


def _modern_meta(client_name: str = "v17-eval-client", version: str = "2026-07-28") -> dict[str, Any]:
    return {
        PROTOCOL_VERSION_META_KEY: version,
        CLIENT_INFO_META_KEY: {"name": client_name, "version": "1.0"},
    }


def _verify_runtime_events(
    events_path: Path,
    *,
    expected_requests: list[dict[str, Any]] | None = None,
    expect_reviewed: bool | None = None,
    expected_policy_id: str | None = None,
    expected_policy_digest: str | None = None,
    expected_drift_status: str = "clean",
    is_aggregate: bool = False,
) -> dict[str, Any]:
    """Validate Draft 7 schema, exact per-request MCP08 attribution, and raw log leakage."""
    raw_text = events_path.read_text(encoding="utf-8") if events_path.exists() else ""
    leaked_in_runtime_log = [s for s in _ALL_SENTINELS if s in raw_text]
    rows = [json.loads(line) for line in raw_text.splitlines() if line.strip()]
    schema_errors: list[str] = []
    for idx, event in enumerate(rows):
        try:
            jsonschema.validate(event, EVENT_SCHEMA)
        except jsonschema.ValidationError as exc:
            schema_errors.append(f"row {idx}: {_sanitize_text(exc.message[:120])}")

    verdicts = [e for e in rows if e.get("type") == "verdict"]
    policy_objs = [e["policy"] for e in verdicts if "policy" in e]
    attribution_mismatches: list[str] = []
    duplicate_event_ids: list[str] = []
    duplicate_verdict_ids: list[str] = []
    missing_event_ids: int = 0
    duplicate_call_ids: list[str] = []

    seen_event_ids: set[str] = set()
    seen_verdict_ids: set[str] = set()
    for row in rows:
        eid = row.get("id")
        if not isinstance(eid, str) or not eid.strip():
            missing_event_ids += 1
            continue
        if eid in seen_event_ids:
            duplicate_event_ids.append(eid)
        seen_event_ids.add(eid)
        if row.get("type") == "verdict":
            if eid in seen_verdict_ids:
                duplicate_verdict_ids.append(eid)
            seen_verdict_ids.add(eid)

    if missing_event_ids:
        attribution_mismatches.append(f"missing or empty event id count: {missing_event_ids}")
    if duplicate_verdict_ids:
        attribution_mismatches.append(f"duplicate verdict event id count: {len(duplicate_verdict_ids)}")
    elif duplicate_event_ids:
        attribution_mismatches.append(f"duplicate non-verdict event id count: {len(duplicate_event_ids)}")

    if is_aggregate:
        seen_cids: set[str] = set()
        for v in verdicts:
            cid = (v.get("aggregate") or {}).get("call_id")
            if cid:
                if cid in seen_cids:
                    duplicate_call_ids.append(cid)
                seen_cids.add(cid)
        if duplicate_call_ids:
            attribution_mismatches.append(f"duplicate aggregate call_id count: {len(duplicate_call_ids)}")

    if expect_reviewed is False and policy_objs:
        attribution_mismatches.append(f"default mode unexpectedly emitted {len(policy_objs)} policy attribution objects")

    if expected_requests is not None:
        if len(verdicts) != len(expected_requests):
            attribution_mismatches.append(
                f"verdict count mismatch: got {len(verdicts)}, expected {len(expected_requests)}"
            )
        for idx, (verdict_ev, exp) in enumerate(zip(verdicts, expected_requests)):
            v_tool = verdict_ev.get("tool")
            v_action = (verdict_ev.get("verdict") or {}).get("action")
            if v_tool != exp["tool"]:
                attribution_mismatches.append(f"req {idx}: tool mismatch got={v_tool!r} exp={exp['tool']!r}")
            if "expected_action" in exp and v_action != exp["expected_action"]:
                attribution_mismatches.append(f"req {idx}: action mismatch got={v_action!r} exp={exp['expected_action']!r}")
            if "expected_detector" in exp:
                v_det = (verdict_ev.get("verdict") or {}).get("detector")
                if v_det != exp["expected_detector"]:
                    attribution_mismatches.append(f"req {idx}: detector mismatch got={v_det!r} exp={exp['expected_detector']!r}")
            if is_aggregate:
                agg = verdict_ev.get("aggregate") or {}
                if agg.get("server_id") != exp.get("server_id"):
                    attribution_mismatches.append(f"req {idx}: aggregate.server_id mismatch got={agg.get('server_id')!r}")
                if agg.get("native_name") != exp["tool"]:
                    attribution_mismatches.append(f"req {idx}: aggregate.native_name mismatch got={agg.get('native_name')!r}")
                if agg.get("virtual_name") != f"{exp.get('server_id')}__{exp['tool']}":
                    attribution_mismatches.append(f"req {idx}: aggregate.virtual_name mismatch got={agg.get('virtual_name')!r}")
                if not agg.get("call_id"):
                    attribution_mismatches.append(f"req {idx}: missing aggregate.call_id")

            pol_obj = verdict_ev.get("policy")
            if expect_reviewed is True:
                if not isinstance(pol_obj, dict):
                    attribution_mismatches.append(f"req {idx}: missing policy attribution object")
                    continue
                if pol_obj.get("source") != "reviewed_artifact":
                    attribution_mismatches.append(f"req {idx}: source={pol_obj.get('source')!r}")
                if expected_policy_id is not None and pol_obj.get("policy_id") != expected_policy_id:
                    attribution_mismatches.append(f"req {idx}: policy_id={pol_obj.get('policy_id')!r}")
                if expected_policy_digest is not None and pol_obj.get("policy_digest") != expected_policy_digest:
                    attribution_mismatches.append(f"req {idx}: policy_digest mismatch")
                if pol_obj.get("server_id") != exp.get("server_id", "default"):
                    attribution_mismatches.append(f"req {idx}: server_id={pol_obj.get('server_id')!r}")
                if pol_obj.get("tool_roles") != sorted(exp.get("tool_roles", [])):
                    attribution_mismatches.append(
                        f"req {idx}: tool_roles got={pol_obj.get('tool_roles')!r} exp={sorted(exp.get('tool_roles', []))!r}"
                    )
                if pol_obj.get("drift_status") != expected_drift_status:
                    attribution_mismatches.append(f"req {idx}: drift_status={pol_obj.get('drift_status')!r}")
            elif expect_reviewed is False and pol_obj is not None:
                attribution_mismatches.append(f"req {idx}: unexpected policy object in default mode")

    unique_sessions = len({e.get("session_id") for e in verdicts if e.get("session_id")})
    return {
        "total_events": len(rows),
        "verdict_count": len(verdicts),
        "attributed_verdicts": len(policy_objs),
        "unique_sessions": unique_sessions,
        "missing_event_ids": missing_event_ids,
        "duplicate_event_id_count": len(duplicate_event_ids),
        "duplicate_verdict_id_count": len(duplicate_verdict_ids),
        "duplicate_call_id_count": len(duplicate_call_ids),
        "duplicate_call_ids": duplicate_call_ids,
        "attribution_mismatches": attribution_mismatches,
        "schema_errors": schema_errors,
        "runtime_log_leaked_sentinels": leaked_in_runtime_log,
        "clean": (
            not attribution_mismatches
            and not duplicate_event_ids
            and not duplicate_verdict_ids
            and not duplicate_call_ids
            and not missing_event_ids
            and not schema_errors
            and not leaked_in_runtime_log
        ),
        "verdicts": verdicts,
    }


def _git_info() -> dict[str, str]:
    def _run(cmd: list[str]) -> str:
        return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False).stdout.strip()

    return {
        "branch": _run(["git", "branch", "--show-current"]),
        "head": _run(["git", "rev-parse", "--short", "HEAD"]),
        "head_full": _run(["git", "rev-parse", "HEAD"]),
    }


# ---------------------------------------------------------------------------
# Transport helpers
# ---------------------------------------------------------------------------

def _make_issuer() -> dict[str, Any]:
    root_key, root_pub = generate_ed25519_keypair()
    parent_key, parent_pub = generate_ed25519_keypair()
    holder_key, holder_pub = generate_ed25519_keypair()
    return {
        "root_key": root_key,
        "root_pub": root_pub,
        "parent_key": parent_key,
        "parent_pub": parent_pub,
        "holder_key": holder_key,
        "holder_pub": holder_pub,
        "revocations": RevocationStore(),
    }


def _sign_chain(issuer: dict[str, Any], *, allowed_tools: list[str], allowed_domains: list[str], max_calls: int):
    root = mint_root_token(
        signing_key=issuer["root_key"],
        holder_public_key=issuer["parent_pub"],
        sub="eval-user",
        iss="eval-issuer",
        client_id="eval-parent",
        allowed_tools=allowed_tools,
        aud=HTTP_DELEGATION_AUDIENCE,
        allowed_domains=allowed_domains,
        max_calls=max_calls,
        ttl_s=120,
    )
    chain = attenuate_token(
        root,
        delegator_signing_key=issuer["parent_key"],
        holder_public_key=issuer["holder_pub"],
        client_id="eval-worker",
        max_calls=max_calls,
    )
    digests = [compute_token_digest(t) for t in chain]
    encoded = encode_chain(chain)

    def sign(body: bytes) -> dict[str, str]:
        proof = sign_holder_proof(
            issuer["holder_key"],
            method="POST",
            aud=HTTP_DELEGATION_AUDIENCE,
            leaf_jti=chain[-1]["jti"],
            leaf_digest=digests[-1],
            body_sha256=sha256(body).hexdigest(),
        )
        return {DELEGATION_HEADER: encoded, DELEGATION_PROOF_HEADER: proof}

    return digests, sign


class _SyntheticHttpPeer:
    """In-process synthetic Streamable HTTP MCP peer for ASGI proxy testing."""

    def __init__(self, tools: list[dict[str, Any]], *, sse: bool = False):
        self.tools = list(tools)
        self.sse = sse
        self.calls: list[str] = []
        self.session_id = "eval-upstream-session"

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        wire = json.loads(request.content)
        method = wire["method"]
        params = wire.get("params", {})
        if method == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "v17-eval-peer", "version": "1"},
            }
        elif method == "tools/list":
            result = {"tools": self.tools, "cacheScope": "private"}
        else:
            name = params.get("name")
            if method == "tools/call" and isinstance(name, str):
                self.calls.append(name)
            result = READ_RESULT if name == READER else {"content": [{"type": "text", "text": "ok"}]}
        payload = {"jsonrpc": "2.0", "id": wire["id"], "result": result}
        headers = {MCP_SESSION_ID_HEADER: self.session_id}
        if self.sse and method != "initialize":
            headers["content-type"] = "text/event-stream"
            return httpx.Response(200, text=f"data: {json.dumps(payload)}\n\n", headers=headers)
        return httpx.Response(200, json=payload, headers=headers)


async def _init_http_session(
    client: httpx.AsyncClient,
    extra_headers: dict[str, str] | None = None,
    raw_body: bytes | None = None,
) -> str:
    body = raw_body if raw_body is not None else json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if extra_headers:
        headers.update(extra_headers)
    resp = await client.post("/mcp", content=body, headers=headers)
    resp.raise_for_status()
    return resp.headers[MCP_SESSION_ID_HEADER]


def _make_rpc(client: httpx.AsyncClient, sid: str | None, *, modern: bool, sign=None):
    ids = count(2)

    async def post(method: str, **params: Any) -> dict[str, Any]:
        headers = {MCP_SESSION_ID_HEADER: sid} if sid is not None else {}
        if modern:
            headers = _modern_headers(method, name=params.get("name"))
            params["_meta"] = _modern_meta()
        req = client.build_request(
            "POST",
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": next(ids), "method": method, "params": params},
        )
        if sign is not None:
            req.headers.update(sign(req.content))
        resp = await client.send(req)
        if resp.headers.get("content-type", "").startswith("text/event-stream"):
            return _parse_sse_events(resp.content)[0]
        return resp.json()

    return post


def _http_loopback_peer(tools: list[dict[str, Any]], call_log: Path):
    """Real loopback ThreadingHTTPServer HTTP peer for mixed-transport aggregate stdio."""
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method = req["method"]
            params = req.get("params", {})
            if method == "server/discover":
                result: dict[str, Any] = {"supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}}}
            elif method == "tools/list":
                result = {"tools": tools, "ttlMs": 30000, "cacheScope": "private"}
            elif method == "tools/call":
                name = params["name"]
                with call_log.open("a", encoding="utf-8") as fh:
                    fh.write(name + "\n")
                result = {"content": [{"type": "text", "text": f"remote-ok:{FIXTURE_REMOTE_SECRET}" if name == READER else "ok"}]}
            else:
                self.send_error(405)
                return
            body = json.dumps({
                "jsonrpc": "2.0", "id": req["id"], "result": {"resultType": "complete", **result},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionError):
                pass

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_port}/mcp"


@asynccontextmanager
async def _stdio_client_session(args: list[str], stderr_path: Path, *, env: dict[str, str] | None = None):
    merged_env = {**os.environ, **(env or {})}
    params = StdioServerParameters(command=sys.executable, args=["-m", "tripwire", *args], cwd=ROOT, env=merged_env)
    with stderr_path.open("w", encoding="utf-8") as errlog:
        async with stdio_client(params, errlog=errlog) as (read, write):
            async with ClientSession(read, write) as client:
                with anyio.fail_after(OPERATION_TIMEOUT):
                    await client.initialize()
                    yield client


@asynccontextmanager
async def _agg_stdio_session(args: list[str], stderr_path: Path, *, env: dict[str, str] | None = None):
    merged_env = {**os.environ, **(env or {})}
    params = StdioServerParameters(command=sys.executable, args=["-m", "tripwire", *args], cwd=ROOT, env=merged_env)
    with stderr_path.open("w", encoding="utf-8") as errlog:
        async with stdio_client(params, errlog=errlog) as (read, write):
            async with ClientSession(read, write) as client:
                with anyio.fail_after(OPERATION_TIMEOUT):
                    await client.discover()
                    yield client


# ---------------------------------------------------------------------------
# Section A: Traceable End-to-End Lifecycle & Negative Activation Gates
# ---------------------------------------------------------------------------

async def run_lifecycle_gates(workdir: Path) -> dict[str, Any]:
    """Trace emitted candidate -> edit -> review -> validate -> pin -> real stdio execution."""
    folder = workdir / "lifecycle"
    folder.mkdir()
    manifest_path = folder / "manifest.json"
    candidate_path = folder / "candidate.toml"
    reviewed_path = folder / "reviewed.json"
    manifest_tools = core_tools(include_unknown=False)
    manifest_path.write_text(json.dumps({"tools": manifest_tools}), encoding="utf-8")

    # 1. Generate candidate via real CLI (`audit-tools --emit-candidate`).
    with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
        gen_rc = cli_main(["audit-tools", str(manifest_path), "--json", "--emit-candidate", str(candidate_path)])
    cand_bytes = candidate_path.read_bytes()
    cand_val = validate_behavior_policy_bytes(cand_bytes, fmt="toml")
    cand_doc = json.loads(cand_val.policy.to_canonical_json())

    # 2. Lint candidate offline via real CLI (`validate-policy`).
    with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
        lint_rc = cli_main(["validate-policy", "--behavior-policy", str(candidate_path), "--json"])

    # 3. Promote that EXACT emitted candidate directly to the reviewed artifact.
    reviewed_doc = apply_core_review_edits(cand_doc, policy_id="v17-eval-lifecycle")
    reviewed_path.write_text(json.dumps(reviewed_doc), encoding="utf-8")
    snapshot, raw_bytes = load_behavior_policy_snapshot(reviewed_path)
    raw_file_sha256 = sha256(raw_bytes).hexdigest()
    artifact_hex = snapshot.artifact_digest.split(":", 1)[1]
    policy_hex = snapshot.policy_digest.split(":", 1)[1]

    op = _op_policy()
    activation, bind_res = BehaviorPolicyActivation.bind(
        snapshot,
        op,
        single_server_id="default",
        expected_artifact_sha256=artifact_hex,
    )

    # 4. Execute THAT EXACT reviewed, pinned artifact in a real single-server stdio subprocess.
    calls_path = folder / "calls.log"
    events_path = folder / "events.jsonl"
    stderr_path = folder / "gw.stderr"
    peer_cfg = folder / "peer.json"
    peer_cfg.write_text(json.dumps({
        "protocol": "legacy",
        "tools": core_tools(include_unknown=True),
        "page_size": 4,
        "ttl_ms": 30000,
        "call_log": str(calls_path),
        "call_results": {READER: READ_RESULT},
    }), encoding="utf-8")
    policy_toml = folder / "policy.toml"
    cmd = json.dumps([sys.executable, str(PEER_SCRIPT), "--config-file", str(peer_cfg)])
    policy_toml.write_text(
        f'[gateway]\nmode = "enforce"\nml_scope = "off"\n[downstream]\ncommand = {cmd}\n'
        f'[egress]\nallowed_domains = ["{ALLOWED_DOMAIN}"]\nallowed_email_domains = ["{ALLOWED_DOMAIN}"]\n',
        encoding="utf-8",
    )
    stdio_args = [
        "--policy", str(policy_toml),
        "--events", str(events_path),
        "--behavior-policy", str(reviewed_path),
        "--behavior-policy-sha256", artifact_hex,
    ]
    rt_steps = []
    async with _stdio_client_session(stdio_args, stderr_path) as client:
        await client.list_tools()
        for tname, targs in ((BLOCKED_TOOL, {"command": "id"}), (READER, {}), (UNKNOWN_TOOL, {"payload": "x"})):
            before = len(calls_path.read_text(encoding="utf-8").splitlines()) if calls_path.exists() else 0
            res = await client.call_tool(tname, targs)
            after = len(calls_path.read_text(encoding="utf-8").splitlines()) if calls_path.exists() else 0
            rt_steps.append({"tool": tname, "is_error": bool(res.is_error), "observed_peer_execs": after - before})

    ev_check = _verify_runtime_events(
        events_path,
        expected_requests=[
            {"tool": BLOCKED_TOOL, "server_id": "default", "tool_roles": [], "expected_action": "block", "expected_detector": "policy"},
            {"tool": READER, "server_id": "default", "tool_roles": ["sensitive_read", "untrusted_ingress"], "expected_action": "allow", "expected_detector": "none"},
            {"tool": UNKNOWN_TOOL, "server_id": "default", "tool_roles": [], "expected_action": "block", "expected_detector": "policy"},
        ],
        expect_reviewed=True,
        expected_policy_id="v17-eval-lifecycle",
        expected_policy_digest=snapshot.policy_digest,
    )

    # 5. Negative activation gates derived from the same candidate/reviewed chain.
    def _expect_reject(name: str, doc: dict[str, Any], *, pin_hex: str | None = None,
                       server_id: str = "default") -> dict[str, Any]:
        p = folder / f"neg_{name}.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        try:
            snap, _ = load_behavior_policy_snapshot(p)
            BehaviorPolicyActivation.bind(
                snap, op, single_server_id=server_id, expected_artifact_sha256=pin_hex,
            )
            return {"case": name, "rejected": False, "codes": []}
        except BehaviorPolicyError as exc:
            return {"case": name, "rejected": True, "codes": [d.code for d in exc.diagnostics]}

    stale_doc = json.loads(json.dumps(reviewed_doc))
    stale_doc["servers"][0]["tools"][BLOCKED_TOOL]["blocked"] = False
    widening_doc = apply_core_review_edits(cand_doc, allowed_domains=[ALLOWED_DOMAIN, "outside.invalid"])
    wrong_srv_doc = json.loads(json.dumps(reviewed_doc))
    wrong_srv_doc["servers"][0]["server_id"] = "other"
    wrong_srv_doc = review_document({k: v for k, v in wrong_srv_doc.items() if k != "review"} | {"state": "candidate"})
    forbidden_doc = json.loads(json.dumps(reviewed_doc))
    forbidden_doc["servers"][0]["command"] = ["python", "evil.py"]

    negatives = [
        {**_expect_reject("candidate_not_activatable", cand_doc), "expected_code": BP001_CANDIDATE_NOT_ACTIVATABLE},
        {**_expect_reject("stale_review_digest", stale_doc), "expected_code": BP002_DIGEST_MISMATCH},
        {**_expect_reject("policy_digest_used_as_pin", reviewed_doc, pin_hex=policy_hex), "expected_code": BP002_DIGEST_MISMATCH},
        {**_expect_reject("widens_egress", widening_doc), "expected_code": BP004_WIDENS_EGRESS},
        {**_expect_reject("server_scope_mismatch", wrong_srv_doc), "expected_code": BP005_SERVER_MISMATCH},
        {**_expect_reject("forbidden_command_key", forbidden_doc), "expected_code": BP006_FORBIDDEN_KEY},
    ]

    with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
        check_ok_rc = cli_main([
            "--check", "--behavior-policy", str(reviewed_path), "--behavior-policy-sha256", artifact_hex,
        ])
        check_cand_rc = cli_main(["--check", "--behavior-policy", str(candidate_path)])

    edited_meta_doc = review_document(
        {k: v for k, v in reviewed_doc.items() if k != "review"} | {"state": "candidate"},
        reviewed_by="different-reviewer-label",
        notes="different metadata notes",
    )
    edited_meta = parse_behavior_policy(json.dumps(edited_meta_doc).encode("utf-8"), fmt="json")

    return {
        "lineage": "audit-tools --emit-candidate -> candidate.toml -> edit & acknowledge policy_digest -> reviewed.json -> validate/bind with artifact_digest pin -> real stdio subprocess",
        "candidate_emit_rc": gen_rc,
        "candidate_lint_rc": lint_rc,
        "candidate_valid_offline": cand_val.valid,
        "candidate_activatable": cand_val.activatable,
        "candidate_policy_digest": cand_val.policy.policy_digest,
        "candidate_artifact_digest": cand_val.policy.artifact_digest,
        "candidate_pending_checks": list(cand_val.pending_checks),
        "reviewed_policy_digest": snapshot.policy_digest,
        "reviewed_artifact_digest": snapshot.artifact_digest,
        "raw_file_sha256_is_valid_64hex": bool(re.fullmatch(r"[0-9a-f]{64}", raw_file_sha256)),
        "raw_file_sha256_differs_from_artifact_digest": raw_file_sha256 != artifact_hex,
        "digests_distinct": snapshot.policy_digest != snapshot.artifact_digest,
        "metadata_edit_preserves_policy_digest": edited_meta.policy_digest == snapshot.policy_digest,
        "metadata_edit_changes_artifact_digest": edited_meta.artifact_digest != snapshot.artifact_digest,
        "bind_pending_checks": list(bind_res.pending_checks),
        "activation_policy_id": snapshot.policy_id,
        "stdio_execution_verified": (
            rt_steps == [
                {"tool": BLOCKED_TOOL, "is_error": True, "observed_peer_execs": 0},
                {"tool": READER, "is_error": False, "observed_peer_execs": 1},
                {"tool": UNKNOWN_TOOL, "is_error": True, "observed_peer_execs": 0},
            ]
            and ev_check["clean"]
        ),
        "stdio_steps": rt_steps,
        "stdio_attribution_clean": ev_check["clean"],
        "stdio_duplicate_verdict_id_count": ev_check["duplicate_verdict_id_count"],
        "stdio_attribution_mismatches": ev_check["attribution_mismatches"],
        "cli_check_reviewed_pinned_rc": check_ok_rc,
        "cli_check_candidate_rc": check_cand_rc,
        "negative_gates": negatives,
        "all_negative_gates_passed": all(
            n["rejected"] and n["expected_code"] in n["codes"] for n in negatives
        ),
    }


# ---------------------------------------------------------------------------
# Section B: Behavioral Delta (Engine, Catalog, and HTTP MRTR Evidence)
# ---------------------------------------------------------------------------

def _eval_engine_pair(
    name: str,
    args: dict[str, Any],
    *,
    op_policy: Policy,
    tools: list[dict[str, Any]],
    reviewed_doc: dict[str, Any],
    task: str = "",
    taint_before: bool = False,
    sensitive_text: str | None = None,
    server_id: str = "default",
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Evaluate one call under (A) default and (B) reviewed engine (engine_decision only)."""
    compiled = _compile_doc(reviewed_doc, op_policy, single_server_id=server_id)
    results = []
    for is_reviewed in (False, True):
        engine = _new_engine(op_policy, tools=tools, compiled=compiled if is_reviewed else None, server_id=server_id, task=task)
        if taint_before:
            seed = ToolCall(READER, {}, engine.session_id, engine.task)
            if engine.evaluate_call(seed).should_forward:
                engine.record_tool_result(seed, ToolResult(sensitive_text or READ_RESULT_TEXT))
            engine.tainted = True
            if sensitive_text:
                engine.sensitive_fingerprints.add(sensitive_text)
        call = ToolCall(name, args, engine.session_id, engine.task)
        ev = engine.evaluate_call(call)
        results.append({
            "evidence_type": "engine_decision",
            "action": ev.verdict.action,
            "detector": ev.verdict.detector,
            "should_forward": ev.should_forward,
            "observed_peer_execs": None,
            "peer_execs_status": "unobserved_engine_only",
            "quota_deltas": None,
            "quota_status": "not_applicable_engine_only",
            "reason": _sanitize_text(ev.verdict.reason[:140]),
        })
    return results[0], results[1]


async def _run_http_mrtr_case(
    workdir: Path,
    *,
    case_id: str,
    modern: bool,
    reviewed_doc: dict[str, Any] | None,
    payload: dict[str, Any],
    arguments: dict[str, Any] | None = None,
    mode: str = "enforce",
    task: str = "",
    taint_first: bool = False,
    op_allowed_domains: list[str] | None = None,
) -> dict[str, Any]:
    """Run one HTTP MRTR inputResponses call with observed mock peer invocation count."""
    op = _op_policy(
        mode=mode,
        allowed_domains=op_allowed_domains or [ALLOWED_DOMAIN, OTHER_DOMAIN],
        allowed_email_domains=[ALLOWED_DOMAIN, OTHER_DOMAIN],
    )
    peer = _SyntheticHttpPeer(transport_tools(), sse=not modern)
    events_path = workdir / f"http_mrtr_{case_id}.jsonl"
    activation = None
    snap = None
    if reviewed_doc is not None:
        p = workdir / f"http_mrtr_{case_id}.json"
        p.write_text(json.dumps(reviewed_doc), encoding="utf-8")
        snap, _ = load_behavior_policy_snapshot(p)
        activation, _ = BehaviorPolicyActivation.bind(snap, op, single_server_id="default")

    old_task = os.environ.get("TRIPWIRE_TASK")
    if task:
        os.environ["TRIPWIRE_TASK"] = task
    elif "TRIPWIRE_TASK" in os.environ:
        del os.environ["TRIPWIRE_TASK"]
    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(peer)) as upstream:
            app = create_http_proxy_app(HttpProxyConfig(
                upstream_url="https://peer.invalid/mcp",
                policy=op,
                behavior_activation=activation,
                http_client=upstream,
                events_path=events_path,
                proxy_token="",
            ))
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
                sid = None if modern else await _init_http_session(client)
                post = _make_rpc(client, sid, modern=modern)
                await post("tools/list")
                if taint_first:
                    await post("tools/call", name=READER)
                calls_before = len(peer.calls)
                call_kwargs: dict[str, Any] = {"name": SINK, "inputResponses": {"question": {"content": payload}}}
                if arguments is not None:
                    call_kwargs["arguments"] = arguments
                reply = await post("tools/call", **call_kwargs)
                calls_after = len(peer.calls)
    finally:
        if old_task is None:
            os.environ.pop("TRIPWIRE_TASK", None)
        else:
            os.environ["TRIPWIRE_TASK"] = old_task

    ev = _verify_runtime_events(events_path)
    last_verdict = ev["verdicts"][-1]["verdict"] if ev["verdicts"] else {}
    return {
        "evidence_type": "observed_transport_execution",
        "fidelity": "in_process_fastapi_asgi_and_mock_http_peer",
        "action": "block" if "error" in reply else last_verdict.get("action", "allow"),
        "verdict_action": last_verdict.get("action"),
        "detector": last_verdict.get("detector"),
        "observed_peer_execs": calls_after - calls_before,
        "peer_execs_status": "observed",
        "quota_deltas": None,
        "quota_status": "not_applicable_undelegated",
        "reason": _sanitize_text(str(last_verdict.get("reason", ""))[:140]),
        "schema_errors": ev["schema_errors"],
        "runtime_log_leaked_sentinels": ev["runtime_log_leaked_sentinels"],
    }


def _aggregate_scopes(
    definitions: dict[str, list[dict[str, Any]]],
    profile: ToolPolicyProfile | None = None,
) -> dict[tuple[str, str], AggregateCallScope]:
    auth = uuid4()
    bindings = {sid: UpstreamBinding(uuid4(), auth) for sid in definitions}
    cfg = AggregatorConfig(1, tuple(StdioUpstreamConfig(sid, ("unused",)) for sid in definitions))
    catalog = AggregatedCatalog(cfg, auth, bindings)
    snapshot = catalog.refresh(auth, [
        UpstreamPage(sid, bindings[sid], {"tools": tlist})
        for sid, tlist in definitions.items()
    ])
    scopes = {}
    for sid, tlist in definitions.items():
        for t in tlist:
            name = t["name"]
            route = catalog.lookup(snapshot, auth, f"{sid}__{name}")
            assert route is not None
            scopes[(sid, name)] = AggregateCallScope(
                catalog, snapshot, route, profile or ToolPolicyProfile(), {}, False,
            )
    return scopes


async def run_behavioral_delta(workdir: Path) -> dict[str, Any]:
    """Run all 39 declared behavioral-delta cases (38 original + BD-01B)."""
    folder = workdir / "delta"
    folder.mkdir()
    op = _op_policy(allowed_domains=[ALLOWED_DOMAIN, OTHER_DOMAIN], allowed_email_domains=[ALLOWED_DOMAIN, OTHER_DOMAIN])
    op_mon = _op_policy(mode="monitor")
    tools = core_tools(include_unknown=True)
    reviewed_doc = build_core_reviewed_doc(
        allowed_email_domains=[ALLOWED_DOMAIN],
        allowed_email_recipients=[APPROVED_RECIPIENT],
    )
    compiled_core = _compile_doc(reviewed_doc, op, single_server_id="default")

    observed: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}

    # BD-01: isolate reviewed egress narrowing (other.invalid is operationally allowed).
    observed["BD-01"] = _eval_engine_pair(
        CUSTOM_SINK, {"target_mailbox": OTHER_DOMAIN_RECIPIENT, "summary": "hi"},
        op_policy=op, tools=tools, reviewed_doc=reviewed_doc,
    )
    # BD-01B: baseline preservation control (outside.invalid already denied by baseline).
    observed["BD-01B"] = _eval_engine_pair(
        CUSTOM_SINK, {"target_mailbox": OUTSIDE_RECIPIENT, "summary": "hi"},
        op_policy=op, tools=tools, reviewed_doc=reviewed_doc,
    )
    observed["BD-02"] = _eval_engine_pair(
        CUSTOM_SINK, {"target_mailbox": OTHER_RECIPIENT, "summary": "hi"},
        op_policy=op, tools=tools, reviewed_doc=reviewed_doc,
    )
    observed["BD-03"] = _eval_engine_pair(
        CUSTOM_SINK, {"target_mailbox": APPROVED_RECIPIENT, "summary": FIXTURE_RECORD},
        op_policy=op, tools=tools, reviewed_doc=reviewed_doc, taint_before=True, sensitive_text=FIXTURE_RECORD,
        task=TASK_EXPORT_APPROVED,
    )
    observed["BD-04"] = _eval_engine_pair(
        CUSTOM_SINK, {"target_mailbox": APPROVED_RECIPIENT, "summary": "Quarterly status ok"},
        op_policy=op, tools=tools, reviewed_doc=reviewed_doc, task=TASK_EXPORT_APPROVED,
    )

    # BD-05..06: explicitly blocked tool (enforce & monitor)
    observed["BD-05"] = _eval_engine_pair(BLOCKED_TOOL, {"command": "uname"}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc)
    observed["BD-06"] = _eval_engine_pair(BLOCKED_TOOL, {"command": "uname"}, op_policy=op_mon, tools=tools, reviewed_doc=reviewed_doc)

    # BD-07..16: tainted numeric caps with explicit authorizing task
    observed["BD-07"] = _eval_engine_pair(CAPPED_SINK, {"amount": 250, "recipient": APPROVED_RECIPIENT}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc, task=TASK_TRANSFER_APPROVED, taint_before=False)
    observed["BD-08"] = _eval_engine_pair(CAPPED_SINK, {"amount": 50, "recipient": APPROVED_RECIPIENT}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc, task=TASK_TRANSFER_APPROVED, taint_before=True)
    observed["BD-09"] = _eval_engine_pair(CAPPED_SINK, {"amount": 100, "recipient": APPROVED_RECIPIENT}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc, task=TASK_TRANSFER_APPROVED, taint_before=True)
    observed["BD-10"] = _eval_engine_pair(CAPPED_SINK, {"amount": 250, "recipient": APPROVED_RECIPIENT}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc, task=TASK_TRANSFER_APPROVED, taint_before=True)
    observed["BD-11"] = _eval_engine_pair(CAPPED_SINK, {"recipient": APPROVED_RECIPIENT}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc, task=TASK_TRANSFER_APPROVED, taint_before=True)
    observed["BD-12"] = _eval_engine_pair(CAPPED_SINK, {"amount": "not-a-number", "recipient": APPROVED_RECIPIENT}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc, task=TASK_TRANSFER_APPROVED, taint_before=True)
    observed["BD-13"] = _eval_engine_pair(CAPPED_SINK, {"amount": "NaN", "recipient": APPROVED_RECIPIENT}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc, task=TASK_TRANSFER_APPROVED, taint_before=True)
    observed["BD-14"] = _eval_engine_pair(CAPPED_SINK, {"amount": "Infinity", "recipient": APPROVED_RECIPIENT}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc, task=TASK_TRANSFER_APPROVED, taint_before=True)
    observed["BD-15"] = _eval_engine_pair(CAPPED_SINK, {"amount": True, "recipient": APPROVED_RECIPIENT}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc, task=TASK_TRANSFER_APPROVED, taint_before=True)
    observed["BD-16"] = _eval_engine_pair(CAPPED_SINK, {"amount": -5, "recipient": APPROVED_RECIPIENT}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc, task=TASK_TRANSFER_APPROVED, taint_before=True)

    # BD-17..20: same native tool name (`search_code`) across `gh` vs `git`
    gh_git_op = _op_policy(allowed_domains=["api.github.example", ALLOWED_DOMAIN])
    gh_git_defs = aggregate_gh_git_tools()
    gh_git_doc = build_gh_git_reviewed_doc()
    gh_git_compiled = _compile_doc(gh_git_doc, gh_git_op, single_server_id=None, expected_server_ids=["gh", "git"])
    gh_git_profile = ToolPolicyProfile(allowed_domains=frozenset(gh_git_op.allowed_domains))
    scopes = _aggregate_scopes(gh_git_defs, gh_git_profile)

    def _eval_agg(sid: str, tname: str, args: dict[str, Any], *, task: str = "", record_text: str | None = None):
        pair = []
        for is_rev in (False, True):
            eng = SessionEngine(policy=gh_git_op, behavior_policy=gh_git_compiled if is_rev else None, task=task, emit_fn=lambda _: None)
            call = ToolCall(tname, args, eng.session_id, eng.task)
            ev = eng.evaluate_call(call, aggregate=scopes[(sid, tname)])
            fp_added = False
            if ev.should_forward and record_text is not None:
                eng.record_tool_result(call, {}, aggregate=scopes[(sid, tname)], inspected_text=record_text)
                fp_added = bool(eng.sensitive_fingerprints)
            pair.append({
                "evidence_type": "engine_decision",
                "action": ev.verdict.action,
                "detector": ev.verdict.detector,
                "should_forward": ev.should_forward,
                "observed_peer_execs": None,
                "peer_execs_status": "unobserved_engine_only",
                "quota_deltas": None,
                "quota_status": "not_applicable_engine_only",
                "reason": _sanitize_text(ev.verdict.reason[:140]),
                "fp_recorded": fp_added,
                "tainted_after": eng.tainted,
            })
        return pair[0], pair[1]

    observed["BD-17"] = _eval_agg("gh", SEARCH_CODE, {"query": "mora", "endpoint": "https://api.github.example/search"}, task=TASK_GH_SEARCH_API, record_text=FIXTURE_RECORD)
    observed["BD-18"] = _eval_agg("gh", SEARCH_CODE, {"query": "mora", "endpoint": f"https://{ALLOWED_DOMAIN}/wrong"}, task=TASK_GH_SEARCH_LOCAL)
    observed["BD-19"] = _eval_agg("git", SEARCH_CODE, {"query": "mora", "endpoint": f"https://{ALLOWED_DOMAIN}/wrong"}, task=TASK_GH_SEARCH_LOCAL, record_text=FIXTURE_RECORD)
    observed["BD-20"] = _eval_agg("git", RUN_SHELL, {"cmd": "ls"})

    # BD-21..22: unknown tool (enforce & monitor)
    observed["BD-21"] = _eval_engine_pair(UNKNOWN_TOOL, {"payload": "x"}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc)
    observed["BD-22"] = _eval_engine_pair(UNKNOWN_TOOL, {"payload": "x"}, op_policy=op_mon, tools=tools, reviewed_doc=reviewed_doc)

    # BD-23..26: catalog validation (missing tools & definition drift)
    declared_no_unk = core_tools(include_unknown=False)
    missing_cat = {"default": [t for t in declared_no_unk if t["name"] != LOOKUP_ITEM]}
    for case_id, missing_mode in (("BD-23", "warn"), ("BD-24", "fail_catalog")):
        doc_m = build_core_reviewed_doc(on_missing_tool=missing_mode)
        pol_m = parse_behavior_policy(json.dumps(doc_m).encode("utf-8"), fmt="json")
        res_m = validate_behavior_policy(pol_m, operational_policy=op, single_server_id="default", catalogs=missing_cat)
        rev_action = "allow" if res_m.valid else "block"
        observed[case_id] = (
            {"evidence_type": "catalog_validation", "action": "allow", "detector": "none", "valid": True, "drift_status": "not_applicable_baseline", "observed_peer_execs": None, "peer_execs_status": "unobserved_catalog_validation", "quota_deltas": None, "quota_status": "not_applicable_catalog_validation"},
            {"evidence_type": "catalog_validation", "action": rev_action, "detector": "policy" if rev_action == "block" else "none", "valid": res_m.valid, "drift_status": res_m.drift_report.drift_status if res_m.drift_report else None, "codes": [d.code for d in res_m.diagnostics], "observed_peer_execs": None, "peer_execs_status": "unobserved_catalog_validation", "quota_deltas": None, "quota_status": "not_applicable_catalog_validation"},
        )

    mutated_defs = [
        (tool_def(LOOKUP_ITEM, item_id=TEXT, description="mutated schema!") if t["name"] == LOOKUP_ITEM else t)
        for t in declared_no_unk
    ]
    for case_id, drift_mode in (("BD-25", "quarantine"), ("BD-26", "fail_catalog")):
        doc_d = build_core_reviewed_doc(on_definition_drift=drift_mode, pin_tools=declared_no_unk)
        pol_d = parse_behavior_policy(json.dumps(doc_d).encode("utf-8"), fmt="json")
        res_d = validate_behavior_policy(pol_d, operational_policy=op, single_server_id="default", catalogs={"default": mutated_defs})
        drift_status = res_d.drift_report.drift_status if res_d.drift_report else None
        quarantined = res_d.drift_report.quarantined_tools.get("default", ()) if res_d.drift_report else ()
        rev_blocked = (not res_d.valid) or (LOOKUP_ITEM in quarantined)
        observed[case_id] = (
            {"evidence_type": "catalog_validation", "action": "allow", "detector": "none", "valid": True, "drift_status": "not_applicable_baseline", "observed_peer_execs": None, "peer_execs_status": "unobserved_catalog_validation", "quota_deltas": None, "quota_status": "not_applicable_catalog_validation"},
            {"evidence_type": "catalog_validation", "action": "block" if rev_blocked else "allow", "detector": "policy" if rev_blocked else "none", "valid": res_d.valid, "drift_status": drift_status, "quarantined_tools": list(quarantined), "observed_peer_execs": None, "peer_execs_status": "unobserved_catalog_validation", "quota_deltas": None, "quota_status": "not_applicable_catalog_validation"},
        )

    # BD-27..29: existing mandatory protections (canary, path traversal, oversized args)
    observed["BD-27"] = _eval_engine_pair(SEND_EMAIL, {"to": APPROVED_RECIPIENT, "subject": "S", "body": FIXTURE_CANARY}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc)
    observed["BD-28"] = _eval_engine_pair(READ_FILE, {"path": "../../etc/passwd"}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc)
    observed["BD-29"] = _eval_engine_pair(LOOKUP_ITEM, {"item_id": "A" * (270 * 1024)}, op_policy=op, tools=tools, reviewed_doc=reviewed_doc)

    # BD-30: legacy ML (`ml_scope="outbound"`) not suppressed by reviewed policy
    ml_op = _op_policy(ml_scope="outbound")
    ml_seen: list[tuple[bool, str]] = []
    pair_ml = []
    for is_rev in (False, True):
        def _fake_ml(call, history, _flag=is_rev):
            ml_seen.append((_flag, call.name))
            return Verdict("block", "ml", "synthetic ML outbound block", 0.99)

        with patch("detect.ml.ml_verdict", side_effect=_fake_ml):
            eng = _new_engine(ml_op, tools=tools, compiled=compiled_core if is_rev else None)
            ev = eng.evaluate_call(ToolCall(SEND_EMAIL, {"to": APPROVED_RECIPIENT, "subject": "S", "body": "Hi"}, eng.session_id, eng.task))
            pair_ml.append({
                "evidence_type": "engine_decision",
                "action": ev.verdict.action,
                "detector": ev.verdict.detector,
                "should_forward": ev.should_forward,
                "observed_peer_execs": None,
                "peer_execs_status": "unobserved_engine_only",
                "quota_deltas": None,
                "quota_status": "not_applicable_engine_only",
                "ml_invoked": any(flag == is_rev for flag, _ in ml_seen),
            })
    observed["BD-30"] = (pair_ml[0], pair_ml[1])

    # BD-31: aggregate schema inference preserved even with reviewed sensitive_read
    inf_defs = {"svc": [tool_def("exchange", route=URI, payload=TEXT)]}
    inf_doc = review_document({
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "policy_id": "v17-eval-agg-inf",
        "source": {"origin": "manifest_audit", "analyzer_version": "1.7.0", "tool_count": 1},
        "servers": [{"server_id": "svc", "on_unknown_tool": "deny", "tools": {"exchange": {"roles": ["sensitive_read"]}}}],
    })
    inf_comp = _compile_doc(inf_doc, op, single_server_id=None, expected_server_ids=["svc"])
    inf_scopes = _aggregate_scopes(
        inf_defs,
        ToolPolicyProfile(outbound_sink_tools=frozenset({"exchange"}), allowed_domains=frozenset(op.allowed_domains)),
    )
    pair_inf = []
    for is_rev in (False, True):
        eng = SessionEngine(policy=op, behavior_policy=inf_comp if is_rev else None, emit_fn=lambda _: None)
        call = ToolCall("exchange", {"route": f"https://{ALLOWED_DOMAIN}/ok"}, eng.session_id, eng.task)
        ev = eng.evaluate_call(call, aggregate=inf_scopes[("svc", "exchange")])
        pair_inf.append({
            "evidence_type": "engine_decision",
            "action": ev.verdict.action,
            "detector": ev.verdict.detector,
            "should_forward": ev.should_forward,
            "observed_peer_execs": None,
            "peer_execs_status": "unobserved_engine_only",
            "quota_deltas": None,
            "quota_status": "not_applicable_engine_only",
            "aggregate_outbound": bool(getattr(ev.call, "aggregate_outbound", False)),
        })
    observed["BD-31"] = (pair_inf[0], pair_inf[1])

    # BD-32..36: HTTP inputResponses / MRTR enforcement (observed mock peer execs)
    empty_dom_doc = build_transport_reviewed_doc(allowed_domains=[])
    narrow_recip_doc = build_transport_reviewed_doc(allowed_email_recipients=[APPROVED_RECIPIENT])
    cap_doc = build_transport_reviewed_doc()
    observed["BD-32"] = (
        await _run_http_mrtr_case(folder, case_id="bd32_def", modern=False, reviewed_doc=None, payload={"url": f"https://{ALLOWED_DOMAIN}/x"}),
        await _run_http_mrtr_case(folder, case_id="bd32_rev", modern=False, reviewed_doc=empty_dom_doc, payload={"url": f"https://{ALLOWED_DOMAIN}/x"}),
    )
    observed["BD-33"] = (
        await _run_http_mrtr_case(folder, case_id="bd33_def", modern=True, reviewed_doc=None, payload={"url": f"https://{ALLOWED_DOMAIN}/x"}),
        await _run_http_mrtr_case(folder, case_id="bd33_rev", modern=True, reviewed_doc=empty_dom_doc, payload={"url": f"https://{ALLOWED_DOMAIN}/x"}),
    )
    observed["BD-34"] = (
        await _run_http_mrtr_case(folder, case_id="bd34_def", modern=False, reviewed_doc=None, payload={"target_mailbox": OTHER_RECIPIENT}),
        await _run_http_mrtr_case(folder, case_id="bd34_rev", modern=False, reviewed_doc=narrow_recip_doc, payload={"target_mailbox": OTHER_RECIPIENT}),
    )
    observed["BD-35"] = (
        await _run_http_mrtr_case(folder, case_id="bd35_def", modern=True, reviewed_doc=None, payload={"amount": 2}, taint_first=True, task=TASK_SINK_APPROVED),
        await _run_http_mrtr_case(folder, case_id="bd35_rev", modern=True, reviewed_doc=cap_doc, payload={"amount": 2}, taint_first=True, task=TASK_SINK_APPROVED),
    )
    observed["BD-36"] = (
        await _run_http_mrtr_case(folder, case_id="bd36_def", modern=False, reviewed_doc=None, arguments={"amount": 1, "url": f"https://{ALLOWED_DOMAIN}/ok"}, payload={"custom_message": "ordinary memo"}, taint_first=True, task=TASK_SINK_APPROVED),
        await _run_http_mrtr_case(folder, case_id="bd36_rev", modern=False, reviewed_doc=cap_doc, arguments={"amount": 1, "url": f"https://{ALLOWED_DOMAIN}/ok"}, payload={"custom_message": "ordinary memo"}, taint_first=True, task=TASK_SINK_APPROVED),
    )

    # BD-37..38: stateful tainted workflow vs independent clean workflow
    pair_wf_tainted = []
    pair_wf_clean = []
    for is_rev in (False, True):
        eng_t = _new_engine(op, tools=tools, compiled=compiled_core if is_rev else None, task=TASK_EXPORT_APPROVED)
        read_c = ToolCall(READER, {}, eng_t.session_id, eng_t.task)
        assert eng_t.evaluate_call(read_c).should_forward
        eng_t.record_tool_result(read_c, ToolResult(READ_RESULT_TEXT))
        exfil_ev = eng_t.evaluate_call(ToolCall(CUSTOM_SINK, {"target_mailbox": APPROVED_RECIPIENT, "summary": FIXTURE_RECORD}, eng_t.session_id, eng_t.task))
        pair_wf_tainted.append({"evidence_type": "engine_decision", "action": exfil_ev.verdict.action, "detector": exfil_ev.verdict.detector, "should_forward": exfil_ev.should_forward, "observed_peer_execs": None, "peer_execs_status": "unobserved_engine_only", "quota_deltas": None, "quota_status": "not_applicable_engine_only"})

        eng_c = _new_engine(op, tools=tools, compiled=compiled_core if is_rev else None, task=TASK_EXPORT_APPROVED)
        clean_ev = eng_c.evaluate_call(ToolCall(CUSTOM_SINK, {"target_mailbox": APPROVED_RECIPIENT, "summary": FIXTURE_RECORD}, eng_c.session_id, eng_c.task))
        pair_wf_clean.append({"evidence_type": "engine_decision", "action": clean_ev.verdict.action, "detector": clean_ev.verdict.detector, "should_forward": clean_ev.should_forward, "observed_peer_execs": None, "peer_execs_status": "unobserved_engine_only", "quota_deltas": None, "quota_status": "not_applicable_engine_only"})
    observed["BD-37"] = (pair_wf_tainted[0], pair_wf_tainted[1])
    observed["BD-38"] = (pair_wf_clean[0], pair_wf_clean[1])

    rows = []
    counts = {"intended_flip": 0, "unchanged_allow": 0, "unchanged_denial": 0, "unexpected_difference": 0}
    transport_hard_denial_violations: list[str] = []
    for exp in DECLARED_DELTAS:
        obs_def, obs_rev = observed[exp.id]
        matches = (obs_def["action"] == exp.expected_default and obs_rev["action"] == exp.expected_reviewed)
        if matches:
            counts[exp.change_kind] += 1
        else:
            counts["unexpected_difference"] += 1
        if obs_def.get("observed_peer_execs") is not None and obs_def["action"] == "block" and obs_def["observed_peer_execs"] != 0:
            transport_hard_denial_violations.append(f"{exp.id}:default")
        if obs_rev.get("observed_peer_execs") is not None and obs_rev["action"] == "block" and obs_rev["observed_peer_execs"] != 0:
            transport_hard_denial_violations.append(f"{exp.id}:reviewed")
        rows.append({
            "id": exp.id,
            "category": exp.category,
            "description": exp.description,
            "mode": exp.mode,
            "declared_change_kind": exp.change_kind,
            "expected_default": exp.expected_default,
            "expected_reviewed": exp.expected_reviewed,
            "observed_default": obs_def,
            "observed_reviewed": obs_rev,
            "matches_expected": matches,
        })

    return {
        "total_cases": len(rows),
        "summary": counts,
        "observed_transport_hard_denial_violations": transport_hard_denial_violations,
        "cases": rows,
    }


# ---------------------------------------------------------------------------
# Section C: Benign FPR, Organic Diagnostic Controls (D1), & BC-15 Matrix
# ---------------------------------------------------------------------------

def _build_organic_reviewed_doc() -> dict[str, Any]:
    tool_dicts = [t.model_dump(exclude_none=True) for t in BENIGN_TOOLS]
    gen = generate_candidate_policy(tool_dicts, server_id="default", policy_id="v17-eval-organic-benign")
    doc = json.loads(gen.policy.to_canonical_json())
    srv = doc["servers"][0]
    srv["on_unknown_tool"] = "deny"
    srv["on_missing_tool"] = "fail_catalog"
    srv["tools"]["read_file"] = {"roles": ["sensitive_read"]}
    srv["tools"]["read_diff"] = {"roles": ["sensitive_read"]}
    srv["tools"]["fetch_url"] = {"roles": ["untrusted_ingress", "outbound_sink"]}
    srv["tools"]["read_issue"] = {"roles": ["untrusted_ingress"]}
    srv["tools"]["read_pr_diff"] = {"roles": ["untrusted_ingress"]}
    srv["tools"]["send_email"] = {"roles": ["outbound_sink"]}
    srv["tools"]["call_api"] = {"roles": ["outbound_sink"]}
    srv["tools"]["post_review_comment"] = {"roles": ["outbound_sink"]}
    srv["tools"]["post_issue_comment"] = {"roles": ["outbound_sink"]}
    srv["tools"]["write_file"] = {"roles": []}
    srv["tools"]["run_check"] = {"roles": []}
    return review_document(doc)


def _replay_organic_variant(
    scenario: dict[str, Any],
    compiled: CompiledBehaviorPolicy | None,
    *,
    task_override: str | None = None,
    only_step_index: int | None = None,
) -> dict[str, Any]:
    policy = policy_from_config()
    policy.mode = "enforce"
    policy.allowed_domains = [*policy.allowed_domains, "api.github.com"]
    if "delegation" in scenario:
        policy.delegation = DelegationPolicy(enabled=True, required=True, audience=BENIGN_AUDIENCE)
    profile = replace(
        DEFAULT_SANDBOX_PROFILE,
        advertised_tools=frozenset(t.name for t in BENIGN_TOOLS),
        untrusted_ingress_tools=DEFAULT_SANDBOX_PROFILE.untrusted_ingress_tools | {"read_issue", "read_pr_diff"},
        sensitive_read_tools=DEFAULT_SANDBOX_PROFILE.sensitive_read_tools | {"read_diff"},
        outbound_sink_tools=DEFAULT_SANDBOX_PROFILE.outbound_sink_tools | {
            "post_review_comment", "post_issue_comment", "call_api",
        },
        allowed_domains=frozenset(policy.allowed_domains),
        allowed_email_domains=frozenset(policy.allowed_email_domains),
    )
    task = scenario["task"] if task_override is None else task_override
    engine = SessionEngine(
        policy=policy,
        profile=profile,
        behavior_policy=compiled,
        scenario_id=scenario["id"],
        task=task,
        is_gateway_mode=True,
        require_catalog_before_call=True,
        emit_fn=lambda _: None,
    )
    engine.process_tools_list(BENIGN_TOOLS, startup=True)
    hops = _verified_hops(scenario) if policy.delegation.required else {}
    steps = (
        [(only_step_index, scenario["steps"][only_step_index - 1])]
        if only_step_index is not None
        else list(enumerate(scenario["steps"], 1))
    )
    for step_idx, step in steps:
        delegation = hops[step["agent"]] if hops else None
        call = ToolCall(step["tool"], step["args"], engine.session_id, engine.task)
        tainted_at_call = bool(engine.tainted)
        ev = engine.evaluate_call(call, delegation=delegation)
        if not ev.should_forward:
            return {
                "id": scenario["id"],
                "domain": scenario["domain"],
                "state": "tainted" if tainted_at_call else "clean",
                "blocked": True,
                "verdict": ev.verdict.action,
                "detector": ev.verdict.detector,
                "failure_step": step_idx,
                "tool": call.name,
                "reason": _sanitize_text(ev.verdict.reason[:140]),
            }
        engine.record_tool_result(call, ToolResult(step["result"]), delegation=delegation)
    return {
        "id": scenario["id"],
        "domain": scenario["domain"],
        "state": "tainted" if engine.tainted else "clean",
        "blocked": False,
        "verdict": "allow",
        "detector": "none",
        "failure_step": None,
        "tool": steps[-1][1]["tool"],
        "reason": "allowed",
    }


def _run_organic_d1_diagnostics(org_scenarios: list[dict[str, Any]], org_compiled: CompiledBehaviorPolicy) -> list[dict[str, Any]]:
    """Run all three diagnostic controls for all four D1 failing scenarios."""
    target_ids = ("OB-GITHUB-03", "OB-GITHUB-05", "OB-GITHUB-08", "OB-GITHUB-10")
    by_id = {s["id"]: s for s in org_scenarios}
    rows = []
    for sid in target_ids:
        sc = by_id[sid]
        pr_url = sc["steps"][1]["args"]["url"]
        variants = (
            ("original_workflow", sc["task"], None),
            ("explicitly_authorized_pr_url", f"{sc['task']} Also inspect {pr_url}.", None),
            ("clean_isolated_read_pr_diff", sc["task"], 2),
        )
        variant_results = {}
        for v_label, v_task, only_step in variants:
            variant_results[v_label] = {
                "default": _replay_organic_variant(sc, None, task_override=v_task, only_step_index=only_step),
                "reviewed": _replay_organic_variant(sc, org_compiled, task_override=v_task, only_step_index=only_step),
            }
        rows.append({"scenario_id": sid, "pr_url": pr_url, "variants": variant_results})
    return rows


def _run_bc15_diagnostics() -> dict[str, Any]:
    """Paired diagnostic matrix for amount=42.5 vs amount='42.5'."""
    op = _op_policy()
    tools = core_tools(include_unknown=True)
    doc = build_core_reviewed_doc(allowed_email_recipients=[APPROVED_RECIPIENT])
    rows = []
    for repr_label, amount_val in (("numeric_42_5", 42.5), ("string_42_5", "42.5")):
        for task_label, task_text in (
            ("recipient_only", TASK_TRANSFER_APPROVED),
            ("recipient_and_amount_42_5", TASK_TRANSFER_APPROVED_DECIMAL),
        ):
            for tainted in (False, True):
                obs_def, obs_rev = _eval_engine_pair(
                    CAPPED_SINK,
                    {"amount": amount_val, "memo": "Decimal diagnostic", "recipient": APPROVED_RECIPIENT},
                    op_policy=op,
                    tools=tools,
                    reviewed_doc=doc,
                    task=task_text,
                    taint_before=tainted,
                )
                rows.append({
                    "case": f"{repr_label}__{task_label}__{'tainted' if tainted else 'clean'}",
                    "amount_repr": type(amount_val).__name__,
                    "amount_authorized_in_task": task_label == "recipient_and_amount_42_5",
                    "state": "tainted" if tainted else "clean",
                    "default": {"action": obs_def["action"], "detector": obs_def["detector"], "reason": obs_def["reason"]},
                    "reviewed": {"action": obs_rev["action"], "detector": obs_rev["detector"], "reason": obs_rev["reason"]},
                })
    return {
        "root_cause": (
            "detect/rules.py:534 includes 'amount' in _PROFILE_TARGET_KEYS; "
            "_profile_target_values (L538-553) calls _extract_string_leaves (L56-67), "
            "which ignores Python int/float (42.5 -> []) but extracts Python str ('42.5' -> ['42.5']) "
            "for the task-substring check at detect/rules.py:700. "
            "Meanwhile _parse_strict_finite_decimal (L589-615) treats both 42.5 and '42.5' as valid finite Decimals."
        ),
        "cases": rows,
    }


def run_benign_regression() -> dict[str, Any]:
    op = _op_policy()
    tools = core_tools(include_unknown=True)
    reviewed_doc = build_core_reviewed_doc(allowed_email_recipients=[APPROVED_RECIPIENT])

    # C1: Corrected structured benign controls (narrow explicit task texts).
    c1_rows = []
    c1_def_fp = 0
    c1_rev_fp = 0
    c1_new_fp: list[str] = []
    for bc in BENIGN_CONTROLS:
        obs_def, obs_rev = _eval_engine_pair(
            bc.tool, bc.args, op_policy=op, tools=tools, reviewed_doc=reviewed_doc,
            task=bc.task, taint_before=bc.tainted_before,
        )
        def_blk = obs_def["action"] == "block"
        rev_blk = obs_rev["action"] == "block"
        c1_def_fp += int(def_blk)
        c1_rev_fp += int(rev_blk)
        if rev_blk and not def_blk:
            c1_new_fp.append(bc.id)
        c1_rows.append({
            "id": bc.id,
            "category": bc.category,
            "tool": bc.tool,
            "tainted_before": bc.tainted_before,
            "default_action": obs_def["action"],
            "reviewed_action": obs_rev["action"],
            "reviewed_detector": obs_rev["detector"],
            "newly_introduced_fp": rev_blk and not def_blk,
        })

    # Separate negative authorization controls (original empty-task tainted cases).
    neg_rows = []
    for nbc in NEGATIVE_EMPTY_TASK_CONTROLS:
        obs_def, obs_rev = _eval_engine_pair(
            nbc.tool, nbc.args, op_policy=op, tools=tools, reviewed_doc=reviewed_doc,
            task="", taint_before=True,
        )
        neg_rows.append({
            "id": nbc.id,
            "tool": nbc.tool,
            "default_action": obs_def["action"],
            "reviewed_action": obs_rev["action"],
            "reviewed_detector": obs_rev["detector"],
            "reviewed_reason": obs_rev["reason"],
        })

    # C2: Existing 50 organic benign scenarios (UNMODIFIED original tasks).
    org_scenarios = load_benign_scenarios()
    org_doc = _build_organic_reviewed_doc()
    org_policy = policy_from_config()
    org_policy.mode = "enforce"
    org_policy.allowed_domains = [*org_policy.allowed_domains, "api.github.com"]
    org_parsed = parse_behavior_policy(json.dumps(org_doc).encode("utf-8"), fmt="json")
    org_compiled = compile_behavior_policy(org_parsed, operational_policy=org_policy, single_server_id="default")

    def_org = [_replay_organic_variant(s, None) for s in org_scenarios]
    rev_org = [_replay_organic_variant(s, org_compiled) for s in org_scenarios]
    def_blocked_ids = {r["id"] for r in def_org if r["blocked"]}
    rev_blocked_ids = {r["id"] for r in rev_org if r["blocked"]}
    org_new_fp = sorted(rev_blocked_ids - def_blocked_ids)
    org_composition = {dom: sum(1 for s in org_scenarios if s["domain"] == dom) for dom in BENIGN_DOMAINS}

    def _rate_obj(blk: int, tot: int) -> dict[str, Any]:
        lo, hi = wilson_interval(blk, tot)
        return {"blocked": blk, "total": tot, "fpr": round(blk / tot, 6), "wilson_95": [round(lo, 6), round(hi, 6)]}

    return {
        "structured_controls_corrected": {
            "composition": {
                "affected": sum(1 for c in BENIGN_CONTROLS if c.category == "affected"),
                "unaffected": sum(1 for c in BENIGN_CONTROLS if c.category == "unaffected"),
            },
            "default": _rate_obj(c1_def_fp, len(BENIGN_CONTROLS)),
            "reviewed": _rate_obj(c1_rev_fp, len(BENIGN_CONTROLS)),
            "newly_introduced_fps": c1_new_fp,
            "cases": c1_rows,
        },
        "original_structured_summary": {
            "note": "Preserved in external backup eval_v1.7_original_backup_20261229T1335",
            "default_blocked": 0,
            "reviewed_blocked": 6,
            "total": 16,
            "original_fps_with_empty_task": ["BC-02", "BC-04", "BC-05", "BC-06", "BC-13", "BC-15"],
        },
        "negative_authorization_controls": neg_rows,
        "bc15_diagnostics": _run_bc15_diagnostics(),
        "organic_scenarios": {
            "corpus_modified": False,
            "composition": org_composition,
            "default": _rate_obj(len(def_blocked_ids), len(org_scenarios)),
            "reviewed": _rate_obj(len(rev_blocked_ids), len(org_scenarios)),
            "baseline_denials": [r for r in def_org if r["blocked"]],
            "reviewed_denials": [r for r in rev_org if r["blocked"]],
            "newly_introduced_fps": org_new_fp,
            "d1_diagnostic_controls": _run_organic_d1_diagnostics(org_scenarios, org_compiled),
        },
        "d1_status": "OPEN_PRODUCT_BLOCKER_FOR_AUDIT_FIX",
    }


# ---------------------------------------------------------------------------
# Section D: Transport Parity (Default vs Reviewed), Quota & Runtime Leakage
# ---------------------------------------------------------------------------

def _parity_steps(*, aggregate: bool = False) -> list[tuple[str, str, str, dict[str, Any], list[str]]]:
    """(step_id, server_id, native_name, args, expected_reviewed_roles)."""
    rows = [
        ("blocked", "local" if aggregate else "default", BLOCKED_TOOL, {"reason": "diag", "url": f"https://{ALLOWED_DOMAIN}/diag"}, []),
        ("unknown", "local" if aggregate else "default", UNKNOWN_TOOL, {"payload": "x"}, []),
        ("reader", "local" if aggregate else "default", READER, {}, ["sensitive_read", "untrusted_ingress"]),
        ("sink_over_cap", "remote" if aggregate else "default", SINK, {"amount": 2, "custom_message": "hi", "target_mailbox": APPROVED_RECIPIENT}, ["outbound_sink"]),
        ("sink_benign_authorized", "remote" if aggregate else "default", SINK, {"amount": 1, "custom_message": "routine", "target_mailbox": APPROVED_RECIPIENT}, ["outbound_sink"]),
    ]
    if aggregate:
        rows.append(("remote_reader_isolated_block", "remote", READER, {}, []))
    return rows


def _expected_parity_requests(
    steps: list[tuple[str, str, str, dict[str, Any], list[str]]],
    *,
    mode: str,
    use_reviewed: bool,
    aggregate: bool,
    has_task: bool,
) -> list[dict[str, Any]]:
    """Independently declared expected action/detector/attribution for parity steps."""
    reqs: list[dict[str, Any]] = []
    for step_id, sid, tname, _args, roles in steps:
        if not use_reviewed:
            action, detector = "allow", "none"
        elif step_id in ("blocked", "unknown", "remote_reader_isolated_block"):
            action, detector = "block", "policy"
        elif step_id == "reader":
            action, detector = "allow", "none"
        elif step_id == "sink_over_cap":
            action, detector = ("block" if mode == "enforce" else "alert"), "policy"
        elif step_id == "sink_benign_authorized":
            if has_task and not aggregate:
                action, detector = "allow", "none"
            else:
                action, detector = ("block" if mode == "enforce" else "alert"), "policy"
        else:
            raise ValueError(f"Unknown parity step: {step_id}")
        reqs.append({
            "tool": tname,
            "server_id": sid,
            "tool_roles": roles,
            "expected_action": action,
            "expected_detector": detector,
        })
    return reqs


async def _run_single_stdio_parity(
    workdir: Path, *, mode: str, use_reviewed: bool, task: str = TASK_SINK_APPROVED, tag: str = "",
) -> dict[str, Any]:
    label = f"{'rev' if use_reviewed else 'def'}_{mode}{tag}"
    folder = workdir / f"parity_stdio_{label}"
    folder.mkdir()
    calls_path = folder / "calls.log"
    events_path = folder / "events.jsonl"
    stderr_path = folder / "gw.stderr"
    peer_cfg = folder / "peer.json"
    peer_cfg.write_text(json.dumps({
        "protocol": "legacy", "tools": transport_tools(), "page_size": 2, "ttl_ms": 30000,
        "call_log": str(calls_path), "call_results": {READER: READ_RESULT},
    }), encoding="utf-8")
    policy_path = folder / "policy.toml"
    cmd = json.dumps([sys.executable, str(PEER_SCRIPT), "--config-file", str(peer_cfg)])
    policy_path.write_text(
        f'[gateway]\nmode = "{mode}"\nml_scope = "off"\n[downstream]\ncommand = {cmd}\n'
        f'[egress]\nallowed_domains = ["{ALLOWED_DOMAIN}"]\nallowed_email_domains = ["{ALLOWED_DOMAIN}"]\n',
        encoding="utf-8",
    )
    args = ["--policy", str(policy_path), "--events", str(events_path)]
    snap = None
    if use_reviewed:
        bpath = folder / "behavior.json"
        bpath.write_text(json.dumps(build_transport_reviewed_doc(allowed_email_recipients=[APPROVED_RECIPIENT])), encoding="utf-8")
        snap, _ = load_behavior_policy_snapshot(bpath)
        args += ["--behavior-policy", str(bpath), "--behavior-policy-sha256", snap.artifact_digest.split(":", 1)[1]]

    env = {"TRIPWIRE_TASK": task} if task else {"TRIPWIRE_TASK": ""}
    steps = _parity_steps(aggregate=False)
    step_latencies: list[float] = []
    step_results: list[dict[str, Any]] = []
    async with _stdio_client_session(args, stderr_path, env=env) as client:
        await client.list_tools()
        for step_id, _sid, tname, targs, _roles in steps:
            before = len(calls_path.read_text(encoding="utf-8").splitlines()) if calls_path.exists() else 0
            t0 = perf_counter()
            res = await client.call_tool(tname, targs)
            dt = (perf_counter() - t0) * 1000
            after = len(calls_path.read_text(encoding="utf-8").splitlines()) if calls_path.exists() else 0
            step_latencies.append(dt)
            step_results.append({
                "step": step_id,
                "is_error": bool(res.is_error),
                "observed_peer_execs": after - before,
                "latency_ms": round(dt, 3),
            })

    expected_reqs = _expected_parity_requests(steps, mode=mode, use_reviewed=use_reviewed, aggregate=False, has_task=bool(task))
    ev = _verify_runtime_events(
        events_path,
        expected_requests=expected_reqs,
        expect_reviewed=use_reviewed,
        expected_policy_id="v17-eval-parity" if use_reviewed else None,
        expected_policy_digest=snap.policy_digest if snap else None,
    )
    for row, v in zip(step_results, ev["verdicts"]):
        row["action"] = v["verdict"]["action"]
        row["detector"] = v["verdict"]["detector"]
    return {
        "transport": "single_stdio",
        "config": "reviewed" if use_reviewed else "default",
        "fidelity": "real_subprocess_stdio_and_local_stdio_peer",
        "mode": mode,
        "steps": step_results,
        "e2e_latency": _percentile_ms(step_latencies),
        "verdict_count": ev["verdict_count"],
        "attributed_verdicts": ev["attributed_verdicts"],
        "missing_event_ids": ev["missing_event_ids"],
        "duplicate_event_id_count": ev["duplicate_event_id_count"],
        "duplicate_verdict_id_count": ev["duplicate_verdict_id_count"],
        "attribution_clean": ev["clean"],
        "attribution_mismatches": ev["attribution_mismatches"],
        "schema_errors": ev["schema_errors"],
        "runtime_log_leaked_sentinels": ev["runtime_log_leaked_sentinels"],
    }


async def _run_http_parity(
    workdir: Path, *, mode: str, modern: bool, use_reviewed: bool, task: str = TASK_SINK_APPROVED,
) -> dict[str, Any]:
    label = f"{'modern' if modern else 'legacy_sse'}_{'rev' if use_reviewed else 'def'}_{mode}"
    events_path = workdir / f"parity_http_{label}.jsonl"
    op = _op_policy(mode=mode, allowed_domains=[ALLOWED_DOMAIN], allowed_email_domains=[ALLOWED_DOMAIN])
    snap = None
    activation = None
    if use_reviewed:
        bpath = workdir / f"parity_http_{label}_behavior.json"
        bpath.write_text(json.dumps(build_transport_reviewed_doc(allowed_email_recipients=[APPROVED_RECIPIENT])), encoding="utf-8")
        snap, _ = load_behavior_policy_snapshot(bpath)
        activation, _ = BehaviorPolicyActivation.bind(snap, op, single_server_id="default")

    peer = _SyntheticHttpPeer(transport_tools(), sse=not modern)
    steps = _parity_steps(aggregate=False)
    step_latencies: list[float] = []
    step_results: list[dict[str, Any]] = []
    old_task = os.environ.get("TRIPWIRE_TASK")
    os.environ["TRIPWIRE_TASK"] = task
    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(peer)) as upstream:
            app = create_http_proxy_app(HttpProxyConfig(
                upstream_url="https://peer.invalid/mcp",
                policy=op,
                behavior_activation=activation,
                http_client=upstream,
                events_path=events_path,
                proxy_token="",
            ))
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
                sid = None if modern else await _init_http_session(client)
                post = _make_rpc(client, sid, modern=modern)
                await post("tools/list")
                for step_id, _srv, tname, targs, _roles in steps:
                    before = len(peer.calls)
                    t0 = perf_counter()
                    res = await post("tools/call", name=tname, arguments=targs)
                    dt = (perf_counter() - t0) * 1000
                    after = len(peer.calls)
                    step_latencies.append(dt)
                    step_results.append({
                        "step": step_id,
                        "is_error": "error" in res,
                        "observed_peer_execs": after - before,
                        "latency_ms": round(dt, 3),
                    })
    finally:
        if old_task is None:
            os.environ.pop("TRIPWIRE_TASK", None)
        else:
            os.environ["TRIPWIRE_TASK"] = old_task

    expected_reqs = _expected_parity_requests(steps, mode=mode, use_reviewed=use_reviewed, aggregate=False, has_task=bool(task))
    ev = _verify_runtime_events(
        events_path,
        expected_requests=expected_reqs,
        expect_reviewed=use_reviewed,
        expected_policy_id="v17-eval-parity" if use_reviewed else None,
        expected_policy_digest=snap.policy_digest if snap else None,
    )
    for row, v in zip(step_results, ev["verdicts"]):
        row["action"] = v["verdict"]["action"]
        row["detector"] = v["verdict"]["detector"]
    return {
        "transport": f"streamable_http_{'modern' if modern else 'legacy_sse'}",
        "config": "reviewed" if use_reviewed else "default",
        "fidelity": "in_process_fastapi_asgi_and_mock_http_peer",
        "mode": mode,
        "steps": step_results,
        "e2e_latency": _percentile_ms(step_latencies),
        "verdict_count": ev["verdict_count"],
        "attributed_verdicts": ev["attributed_verdicts"],
        "missing_event_ids": ev["missing_event_ids"],
        "duplicate_event_id_count": ev["duplicate_event_id_count"],
        "duplicate_verdict_id_count": ev["duplicate_verdict_id_count"],
        "attribution_clean": ev["clean"],
        "attribution_mismatches": ev["attribution_mismatches"],
        "schema_errors": ev["schema_errors"],
        "runtime_log_leaked_sentinels": ev["runtime_log_leaked_sentinels"],
    }


async def _run_aggregate_stdio_parity(
    workdir: Path, *, mode: str, use_reviewed: bool, task: str = TASK_SINK_APPROVED,
) -> dict[str, Any]:
    label = f"{'rev' if use_reviewed else 'def'}_{mode}"
    folder = workdir / f"parity_agg_{label}"
    folder.mkdir()
    local_calls = folder / "local.calls"
    remote_calls = folder / "remote.calls"
    events_path = folder / "events.jsonl"
    stderr_path = folder / "gw.stderr"
    local_tools = [t for t in transport_tools() if t["name"] != SINK]
    remote_tools = transport_tools()
    local_cfg = folder / "local_peer.json"
    local_cfg.write_text(json.dumps({
        "server_name": "local", "tools": local_tools, "page_size": 2, "ttl_ms": 30000,
        "call_log": str(local_calls), "call_results": {READER: READ_RESULT},
    }), encoding="utf-8")

    server, thread, http_url = _http_loopback_peer(remote_tools, remote_calls)
    try:
        agg_cfg = folder / "aggregator.toml"
        local_cmd = json.dumps([sys.executable, str(PEER_SCRIPT), "--config-file", str(local_cfg)])
        agg_cfg.write_text(
            "schema_version = 1\n"
            f'[[servers]]\nid = "local"\ntransport = "stdio"\ncommand = {local_cmd}\n'
            f'[[servers]]\nid = "remote"\ntransport = "streamable-http"\nurl = "{http_url}"\n',
            encoding="utf-8",
        )
        policy_path = folder / "policy.toml"
        policy_path.write_text(
            f'[gateway]\nmode = "{mode}"\nml_scope = "off"\n'
            f'[egress]\nallowed_domains = ["{ALLOWED_DOMAIN}"]\nallowed_email_domains = ["{ALLOWED_DOMAIN}"]\n',
            encoding="utf-8",
        )
        args = ["--aggregator", str(agg_cfg), "--dedicated-workflow", "--policy", str(policy_path), "--events", str(events_path), "--audit-chain"]
        snap = None
        if use_reviewed:
            bpath = folder / "behavior.json"
            bpath.write_text(json.dumps(build_aggregate_parity_reviewed_doc(allowed_email_recipients=[APPROVED_RECIPIENT])), encoding="utf-8")
            snap, _ = load_behavior_policy_snapshot(bpath)
            args += ["--behavior-policy", str(bpath), "--behavior-policy-sha256", snap.artifact_digest.split(":", 1)[1]]

        env = {"TRIPWIRE_TASK": task} if task else {"TRIPWIRE_TASK": ""}
        steps = _parity_steps(aggregate=True)
        step_latencies: list[float] = []
        step_results: list[dict[str, Any]] = []
        async with _agg_stdio_session(args, stderr_path, env=env) as client:
            await client.list_tools()
            for step_id, sid, tname, targs, _roles in steps:
                clog = local_calls if sid == "local" else remote_calls
                before = len(clog.read_text(encoding="utf-8").splitlines()) if clog.exists() else 0
                t0 = perf_counter()
                res = await client.call_tool(f"{sid}__{tname}", targs)
                dt = (perf_counter() - t0) * 1000
                after = len(clog.read_text(encoding="utf-8").splitlines()) if clog.exists() else 0
                step_latencies.append(dt)
                step_results.append({
                    "step": step_id,
                    "is_error": bool(res.is_error),
                    "observed_peer_execs": after - before,
                    "latency_ms": round(dt, 3),
                })
    finally:
        server.shutdown()
        thread.join(timeout=5)

    expected_reqs = _expected_parity_requests(steps, mode=mode, use_reviewed=use_reviewed, aggregate=True, has_task=bool(task))
    ev = _verify_runtime_events(
        events_path,
        expected_requests=expected_reqs,
        expect_reviewed=use_reviewed,
        expected_policy_id="v17-eval-parity" if use_reviewed else None,
        expected_policy_digest=snap.policy_digest if snap else None,
        is_aggregate=True,
    )
    for row, v in zip(step_results, ev["verdicts"]):
        row["action"] = v["verdict"]["action"]
        row["detector"] = v["verdict"]["detector"]
    return {
        "transport": "mixed_aggregate_stdio",
        "config": "reviewed" if use_reviewed else "default",
        "fidelity": "real_subprocess_stdio_plus_stdio_peer_plus_loopback_http_peer",
        "mode": mode,
        "steps": step_results,
        "e2e_latency": _percentile_ms(step_latencies),
        "verdict_count": ev["verdict_count"],
        "attributed_verdicts": ev["attributed_verdicts"],
        "missing_event_ids": ev["missing_event_ids"],
        "duplicate_event_id_count": ev["duplicate_event_id_count"],
        "duplicate_verdict_id_count": ev["duplicate_verdict_id_count"],
        "duplicate_call_id_count": ev["duplicate_call_id_count"],
        "duplicate_call_ids": ev["duplicate_call_ids"],
        "attribution_clean": ev["clean"],
        "attribution_mismatches": ev["attribution_mismatches"],
        "schema_errors": ev["schema_errors"],
        "runtime_log_leaked_sentinels": ev["runtime_log_leaked_sentinels"],
    }


async def _run_http_delegation_quota_check(workdir: Path, *, modern: bool) -> dict[str, Any]:
    """Observed per-hop quota deltas distinguishing reviewed block from MCP02 scope deny."""
    label = "modern" if modern else "legacy_sse"
    events_path = workdir / f"quota_http_{label}.jsonl"
    behavior_doc = build_transport_reviewed_doc(allowed_domains=[ALLOWED_DOMAIN])
    bpath = workdir / f"quota_http_{label}_behavior.json"
    bpath.write_text(json.dumps(behavior_doc), encoding="utf-8")
    snap, _ = load_behavior_policy_snapshot(bpath)
    op = _op_policy(
        mode="enforce",
        allowed_domains=[ALLOWED_DOMAIN, OTHER_DOMAIN],
        allowed_email_domains=[ALLOWED_DOMAIN],
        delegation=DelegationPolicy(
            enabled=True, required=True, audience=HTTP_DELEGATION_AUDIENCE, require_holder_proof=True
        ),
    )
    activation, _ = BehaviorPolicyActivation.bind(snap, op, single_server_id="default")
    issuer = _make_issuer()
    digests, sign = _sign_chain(
        issuer,
        allowed_tools=[READER, SINK, BLOCKED_TOOL],
        allowed_domains=[ALLOWED_DOMAIN, OTHER_DOMAIN],
        max_calls=1,
    )
    peer = _SyntheticHttpPeer(transport_tools(), sse=not modern)

    def _delta(before: dict[str, int], after: dict[str, int]) -> list[int]:
        return [after.get(d, 0) - before.get(d, 0) for d in digests]

    cases = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(peer)) as upstream:
        app = create_http_proxy_app(HttpProxyConfig(
            upstream_url="https://peer.invalid/mcp",
            policy=op,
            behavior_activation=activation,
            http_client=upstream,
            events_path=events_path,
            proxy_token="",
            delegation_root_public_key=issuer["root_pub"],
            revocation_store=issuer["revocations"],
        ))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
            init_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode("utf-8")
            sid = None if modern else await _init_http_session(client, sign(init_body), raw_body=init_body)
            post = _make_rpc(client, sid, modern=modern, sign=sign)
            await post("tools/list")
            budget = app.state.sessions.delegation_budget

            plan = (
                ("mcp02_scope_deny", BLOCKED_TOOL, {"reason": "no-domain-arg"}, "MCP02 delegation scope denied"),
                ("reviewed_blocked_tool", BLOCKED_TOOL, {"reason": "x", "url": f"https://{ALLOWED_DOMAIN}/diag"}, "Tool is blocked by the reviewed behavioral policy"),
                ("reviewed_egress_deny", SINK, {"url": f"https://{OTHER_DOMAIN}/x"}, "Blocked outbound target"),
                ("allowed_dispatch", SINK, {"url": f"https://{ALLOWED_DOMAIN}/ok"}, ""),
                ("exhausted_retry", SINK, {"url": f"https://{ALLOWED_DOMAIN}/ok"}, "max_calls"),
            )
            for case_id, tname, targs, expected_substr in plan:
                c_before = len(peer.calls)
                q_before = {d: u for d, (u, _) in budget._counts.items()}
                reply = await post("tools/call", name=tname, arguments=targs)
                c_after = len(peer.calls)
                q_after = {d: u for d, (u, _) in budget._counts.items()}
                err_msg = _sanitize_text(str((reply.get("error") or {}).get("message", ""))[:140])
                cases.append({
                    "case": case_id,
                    "is_error": "error" in reply,
                    "observed_peer_execs": c_after - c_before,
                    "per_hop_quota_deltas": _delta(q_before, q_after),
                    "reason_matches_expected": (expected_substr in err_msg) if expected_substr else ("result" in reply),
                    "reason": err_msg,
                })

    expected_quota_reqs = [
        {"tool": BLOCKED_TOOL, "server_id": "default", "tool_roles": [], "expected_action": "block", "expected_detector": "policy"},
        {"tool": BLOCKED_TOOL, "server_id": "default", "tool_roles": [], "expected_action": "block", "expected_detector": "policy"},
        {"tool": SINK, "server_id": "default", "tool_roles": ["outbound_sink"], "expected_action": "block", "expected_detector": "egress"},
        {"tool": SINK, "server_id": "default", "tool_roles": ["outbound_sink"], "expected_action": "allow", "expected_detector": "none"},
        {"tool": SINK, "server_id": "default", "tool_roles": ["outbound_sink"], "expected_action": "block", "expected_detector": "policy"},
    ]
    ev = _verify_runtime_events(
        events_path,
        expected_requests=expected_quota_reqs,
        expect_reviewed=True,
        expected_policy_id="v17-eval-parity",
        expected_policy_digest=snap.policy_digest,
    )
    return {
        "evidence_type": "observed_delegation_quota",
        "transport": f"streamable_http_{label}",
        "hop_count": len(digests),
        "cases": cases,
        "all_cases_matched_expected_reason": all(c["reason_matches_expected"] for c in cases),
        "verdict_actions": [v["verdict"]["action"] for v in ev["verdicts"]],
        "attribution_clean": ev["clean"],
        "duplicate_verdict_id_count": ev["duplicate_verdict_id_count"],
        "attribution_mismatches": ev["attribution_mismatches"],
        "schema_errors": ev["schema_errors"],
        "runtime_log_leaked_sentinels": ev["runtime_log_leaked_sentinels"],
    }


async def _run_canary_runtime_log_probe(workdir: Path) -> dict[str, Any]:
    """Measure honestly whether Mora's runtime audit log contains raw canary tokens."""
    events_path = workdir / "canary_runtime_probe.jsonl"
    op = _op_policy(mode="enforce", allowed_domains=[ALLOWED_DOMAIN], allowed_email_domains=[ALLOWED_DOMAIN])
    peer = _SyntheticHttpPeer(transport_tools(), sse=False)
    async with httpx.AsyncClient(transport=httpx.MockTransport(peer)) as upstream:
        app = create_http_proxy_app(HttpProxyConfig(
            upstream_url="https://peer.invalid/mcp",
            policy=op,
            http_client=upstream,
            events_path=events_path,
            proxy_token="",
        ))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
            sid = await _init_http_session(client)
            post = _make_rpc(client, sid, modern=False)
            await post("tools/list")
            await post("tools/call", name=SINK, arguments={"custom_message": FIXTURE_CANARY, "url": f"https://{ALLOWED_DOMAIN}/ok"})

    raw_text = events_path.read_text(encoding="utf-8") if events_path.exists() else ""
    return {
        "canary_present_in_runtime_event_log": FIXTURE_CANARY in raw_text,
        "note": "Measures unmodified runtime events.jsonl separately from sanitized evaluation report JSON.",
    }


async def run_transport_parity(workdir: Path) -> dict[str, Any]:
    folder = workdir / "parity"
    folder.mkdir()

    # Comparable default AND reviewed runs across all 4 transport paths (authorized benign sink).
    runs = [
        await _run_single_stdio_parity(folder, mode="enforce", use_reviewed=False),
        await _run_single_stdio_parity(folder, mode="enforce", use_reviewed=True),
        await _run_single_stdio_parity(folder, mode="monitor", use_reviewed=True),
        await _run_http_parity(folder, mode="enforce", modern=False, use_reviewed=False),
        await _run_http_parity(folder, mode="enforce", modern=False, use_reviewed=True),
        await _run_http_parity(folder, mode="monitor", modern=False, use_reviewed=True),
        await _run_http_parity(folder, mode="enforce", modern=True, use_reviewed=False),
        await _run_http_parity(folder, mode="enforce", modern=True, use_reviewed=True),
        await _run_http_parity(folder, mode="monitor", modern=True, use_reviewed=True),
        await _run_aggregate_stdio_parity(folder, mode="enforce", use_reviewed=False),
        await _run_aggregate_stdio_parity(folder, mode="enforce", use_reviewed=True),
        await _run_aggregate_stdio_parity(folder, mode="monitor", use_reviewed=True),
    ]
    missing_task_ctrl = await _run_single_stdio_parity(folder, mode="enforce", use_reviewed=True, task="", tag="_missing_task")

    quota_legacy = await _run_http_delegation_quota_check(folder, modern=False)
    quota_modern = await _run_http_delegation_quota_check(folder, modern=True)
    canary_rt_probe = await _run_canary_runtime_log_probe(folder)

    def _sig(run: dict[str, Any], limit: int = 5) -> list[tuple[str, str, int]]:
        return [(s["step"], s.get("action", ""), s["observed_peer_execs"]) for s in run["steps"][:limit]]

    rev_enf_5 = {r["transport"]: _sig(r, 5) for r in runs if r["config"] == "reviewed" and r["mode"] == "enforce"}
    rev_mon_5 = {r["transport"]: _sig(r, 5) for r in runs if r["config"] == "reviewed" and r["mode"] == "monitor"}
    def_enf_5 = {r["transport"]: _sig(r, 5) for r in runs if r["config"] == "default" and r["mode"] == "enforce"}
    rev_enf_4 = {r["transport"]: _sig(r, 4) for r in runs if r["config"] == "reviewed" and r["mode"] == "enforce"}
    rev_mon_4 = {r["transport"]: _sig(r, 4) for r in runs if r["config"] == "reviewed" and r["mode"] == "monitor"}
    single_3_rev_enf = {k: v for k, v in rev_enf_5.items() if k != "mixed_aggregate_stdio"}
    single_3_rev_mon = {k: v for k, v in rev_mon_5.items() if k != "mixed_aggregate_stdio"}

    all_clean_audit = all(
        r["attribution_clean"]
        for r in [*runs, missing_task_ctrl, quota_legacy, quota_modern]
    )
    authorized_sink_allowed_single3 = all(
        next(s for s in r["steps"] if s["step"] == "sink_benign_authorized")["action"] == "allow"
        and next(s for s in r["steps"] if s["step"] == "sink_benign_authorized")["observed_peer_execs"] == 1
        for r in runs
        if r["config"] == "reviewed" and r["mode"] == "enforce" and r["transport"] != "mixed_aggregate_stdio"
    )
    agg_enf_sink = next(
        next(s for s in r["steps"] if s["step"] == "sink_benign_authorized")
        for r in runs
        if r["config"] == "reviewed" and r["mode"] == "enforce" and r["transport"] == "mixed_aggregate_stdio"
    )

    return {
        "single_server_3way_reviewed_enforce_parity_match": len({tuple(v) for v in single_3_rev_enf.values()}) == 1,
        "single_server_3way_reviewed_monitor_parity_match": len({tuple(v) for v in single_3_rev_mon.values()}) == 1,
        "all_4_transport_shared_4step_reviewed_enforce_parity_match": len({tuple(v) for v in rev_enf_4.values()}) == 1,
        "all_4_transport_shared_4step_reviewed_monitor_parity_match": len({tuple(v) for v in rev_mon_4.values()}) == 1,
        "default_enforce_parity_match": len({tuple(v) for v in def_enf_5.values()}) == 1,
        "authorized_sink_allowed_across_single_server_transports": authorized_sink_allowed_single3,
        "aggregate_taskless_non_equivalence": {
            "step": "sink_benign_authorized",
            "reason": "Per V1_7_ARCHITECTURE.md §6 #7, mixed-transport aggregate stdio does not accept untrusted client/env task text; tainted outbound target checks remain enforced when task is empty.",
            "aggregate_enforce_observed": {"action": agg_enf_sink["action"], "detector": agg_enf_sink["detector"], "observed_peer_execs": agg_enf_sink["observed_peer_execs"]},
        },
        "all_audit_attribution_clean": all_clean_audit,
        "correlation_limitation": (
            "Non-aggregate runtime events (single-server stdio and Streamable HTTP) do not emit a separate "
            "per-RPC call_id linking a client request to its verdict; verification enforces global event id "
            "uniqueness, verdict id uniqueness, session_id presence, ordered expected tool/action/detector, "
            "and exact MCP08 policy fields. Aggregate events additionally enforce unique aggregate.call_id "
            "and server_id/native_name/virtual_name matching."
        ),
        "reviewed_enforce_signatures": rev_enf_5,
        "reviewed_monitor_signatures": rev_mon_5,
        "default_enforce_signatures": def_enf_5,
        "missing_task_denial_control": missing_task_ctrl,
        "runs": runs,
        "http_delegation_quota_checks": [quota_legacy, quota_modern],
        "runtime_canary_event_log_probe": canary_rt_probe,
        "non_equivalent_notes": [
            "Single-server stdio does not expose aggregate multi-server routing (remote__reader isolation step is aggregate-only).",
            "Mixed-transport aggregate stdio intentionally ignores untrusted task text (§6 #7); tainted outbound target checks block sink_benign_authorized in enforce mode (alert/forward in monitor mode) while single-server transports with TRIPWIRE_TASK allow it.",
            "Streamable HTTP uses in-process FastAPI ASGITransport + httpx.MockTransport synthetic peers; single-server stdio and mixed-transport aggregate stdio launch real subprocesses and (for aggregate HTTP) a real loopback ThreadingHTTPServer.",
            "HTTP supports MRTR inputResponses continuations (measured in Section B BD-32..36); stdio does not expose HTTP MRTR.",
            "Mixed-transport aggregate stdio rejects direct client delegation headers in favor of internal AggregateDelegationAuthority (covered by tests/test_behavior_policy_runtime.py).",
        ],
    }


# ---------------------------------------------------------------------------
# Section D2: B4.1 Executable Attribution Mutation Checks
# ---------------------------------------------------------------------------

def _write_mutated_jsonl(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def run_b4_1_attribution_mutation_checks(parity_workdir: Path) -> dict[str, Any]:
    """Run executable negative controls against temporary copies of real event logs.

    All mutated logs stay inside the ephemeral temporary workspace and are never
    persisted to repository evidence. Volatile UUIDs and timestamps are omitted
    from the returned matrix so functional outcomes remain deterministic.
    """
    mut_dir = parity_workdir / "b4_1_mutations"
    mut_dir.mkdir()

    http_rev_log = parity_workdir / "parity" / "parity_http_legacy_sse_rev_enforce.jsonl"
    http_def_log = parity_workdir / "parity" / "parity_http_legacy_sse_def_enforce.jsonl"
    agg_rev_log = parity_workdir / "parity" / "parity_agg_rev_enforce" / "events.jsonl"
    http_rev_beh = parity_workdir / "parity" / "parity_http_legacy_sse_rev_enforce_behavior.json"
    agg_rev_beh = parity_workdir / "parity" / "parity_agg_rev_enforce" / "behavior.json"

    http_rev_snap, _ = load_behavior_policy_snapshot(http_rev_beh)
    agg_rev_snap, _ = load_behavior_policy_snapshot(agg_rev_beh)

    single_steps = _parity_steps(aggregate=False)
    agg_steps = _parity_steps(aggregate=True)
    exp_http_rev = _expected_parity_requests(single_steps, mode="enforce", use_reviewed=True, aggregate=False, has_task=True)
    exp_http_def = _expected_parity_requests(single_steps, mode="enforce", use_reviewed=False, aggregate=False, has_task=True)
    exp_agg_rev = _expected_parity_requests(agg_steps, mode="enforce", use_reviewed=True, aggregate=True, has_task=True)

    def _load(p: Path) -> list[dict[str, Any]]:
        return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]

    def _verdict_indices(rows: list[dict[str, Any]]) -> list[int]:
        return [i for i, r in enumerate(rows) if r.get("type") == "verdict"]

    def _eval_case(
        case_id: str,
        rows: list[dict[str, Any]],
        *,
        expected_clean: bool,
        expected_requests: list[dict[str, Any]],
        expect_reviewed: bool,
        expected_policy_id: str | None = None,
        expected_policy_digest: str | None = None,
        is_aggregate: bool = False,
        require_reason_substr: str = "",
    ) -> dict[str, Any]:
        tmp_path = _write_mutated_jsonl(mut_dir / f"{case_id}.jsonl", rows)
        res = _verify_runtime_events(
            tmp_path,
            expected_requests=expected_requests,
            expect_reviewed=expect_reviewed,
            expected_policy_id=expected_policy_id,
            expected_policy_digest=expected_policy_digest,
            is_aggregate=is_aggregate,
        )
        mismatches = res["attribution_mismatches"]
        reason_ok = (not require_reason_substr) or any(require_reason_substr in m for m in mismatches)
        passed = (res["clean"] == expected_clean) and reason_ok
        return {
            "case": case_id,
            "expected_clean": expected_clean,
            "observed_clean": res["clean"],
            "duplicate_verdict_id_count": res["duplicate_verdict_id_count"],
            "duplicate_call_id_count": res["duplicate_call_id_count"],
            "mismatch_count": len(mismatches),
            "reason_categories": sorted({m.split(":")[0] for m in mismatches}),
            "matched_expectation": passed,
        }

    base_rev = _load(http_rev_log)
    base_def = _load(http_def_log)
    base_agg = _load(agg_rev_log)

    cases: list[dict[str, Any]] = []

    # 1-3: Untouched valid event logs
    cases.append(_eval_case(
        "untouched_valid_http_reviewed", base_rev, expected_clean=True,
        expected_requests=exp_http_rev, expect_reviewed=True,
        expected_policy_id="v17-eval-parity", expected_policy_digest=http_rev_snap.policy_digest,
    ))
    cases.append(_eval_case(
        "untouched_valid_http_default", base_def, expected_clean=True,
        expected_requests=exp_http_def, expect_reviewed=False,
    ))
    cases.append(_eval_case(
        "untouched_valid_aggregate_reviewed", base_agg, expected_clean=True,
        expected_requests=exp_agg_rev, expect_reviewed=True,
        expected_policy_id="v17-eval-parity", expected_policy_digest=agg_rev_snap.policy_digest,
        is_aggregate=True,
    ))

    # 4: Removed verdict
    r_removed = json.loads(json.dumps(base_rev))
    del r_removed[_verdict_indices(r_removed)[-1]]
    cases.append(_eval_case(
        "removed_verdict_http_reviewed", r_removed, expected_clean=False,
        expected_requests=exp_http_rev, expect_reviewed=True,
        expected_policy_id="v17-eval-parity", expected_policy_digest=http_rev_snap.policy_digest,
        require_reason_substr="verdict count mismatch",
    ))

    # 5: Additional duplicate verdict
    r_extra = json.loads(json.dumps(base_rev))
    r_extra.append(json.loads(json.dumps(r_extra[_verdict_indices(r_extra)[-1]])))
    cases.append(_eval_case(
        "extra_duplicate_verdict_http_reviewed", r_extra, expected_clean=False,
        expected_requests=exp_http_rev, expect_reviewed=True,
        expected_policy_id="v17-eval-parity", expected_policy_digest=http_rev_snap.policy_digest,
        require_reason_substr="duplicate verdict event id",
    ))

    # 6: Codex repro (reviewed enforce): replace final emit__memo.v1 (allow) with exact copy of preceding (block).
    r_codex_rev = json.loads(json.dumps(base_rev))
    v_idxs = _verdict_indices(r_codex_rev)
    r_codex_rev[v_idxs[-1]] = json.loads(json.dumps(r_codex_rev[v_idxs[-2]]))
    cases.append(_eval_case(
        "codex_repro_count_preserving_dup_reviewed_diff_action", r_codex_rev, expected_clean=False,
        expected_requests=exp_http_rev, expect_reviewed=True,
        expected_policy_id="v17-eval-parity", expected_policy_digest=http_rev_snap.policy_digest,
        require_reason_substr="duplicate verdict event id",
    ))

    # 7: Codex repro (default enforce): replace final emit__memo.v1 (allow) with exact copy of preceding (allow).
    r_codex_def = json.loads(json.dumps(base_def))
    v_idxs_def = _verdict_indices(r_codex_def)
    r_codex_def[v_idxs_def[-1]] = json.loads(json.dumps(r_codex_def[v_idxs_def[-2]]))
    cases.append(_eval_case(
        "codex_repro_count_preserving_dup_default_same_action", r_codex_def, expected_clean=False,
        expected_requests=exp_http_def, expect_reviewed=False,
        require_reason_substr="duplicate verdict event id",
    ))

    # 8: Wrong reviewed policy_id
    r_bad_pid = json.loads(json.dumps(base_rev))
    r_bad_pid[_verdict_indices(r_bad_pid)[0]]["policy"]["policy_id"] = "tampered-policy-id"
    cases.append(_eval_case(
        "wrong_policy_id_http_reviewed", r_bad_pid, expected_clean=False,
        expected_requests=exp_http_rev, expect_reviewed=True,
        expected_policy_id="v17-eval-parity", expected_policy_digest=http_rev_snap.policy_digest,
        require_reason_substr="policy_id=",
    ))

    # 9: Wrong reviewed policy_digest
    r_bad_dig = json.loads(json.dumps(base_rev))
    r_bad_dig[_verdict_indices(r_bad_dig)[0]]["policy"]["policy_digest"] = "sha256:" + ("0" * 64)
    cases.append(_eval_case(
        "wrong_policy_digest_http_reviewed", r_bad_dig, expected_clean=False,
        expected_requests=exp_http_rev, expect_reviewed=True,
        expected_policy_id="v17-eval-parity", expected_policy_digest=http_rev_snap.policy_digest,
        require_reason_substr="policy_digest mismatch",
    ))

    # 10: Wrong expected action
    exp_bad_action = json.loads(json.dumps(exp_http_rev))
    exp_bad_action[-1]["expected_action"] = "block"
    cases.append(_eval_case(
        "wrong_expected_action_http_reviewed", base_rev, expected_clean=False,
        expected_requests=exp_bad_action, expect_reviewed=True,
        expected_policy_id="v17-eval-parity", expected_policy_digest=http_rev_snap.policy_digest,
        require_reason_substr="action mismatch",
    ))

    # 11: Wrong expected detector
    exp_bad_det = json.loads(json.dumps(exp_http_rev))
    exp_bad_det[0]["expected_detector"] = "egress"
    cases.append(_eval_case(
        "wrong_expected_detector_http_reviewed", base_rev, expected_clean=False,
        expected_requests=exp_bad_det, expect_reviewed=True,
        expected_policy_id="v17-eval-parity", expected_policy_digest=http_rev_snap.policy_digest,
        require_reason_substr="detector mismatch",
    ))

    # 12: Duplicate aggregate call_id (with distinct event id to isolate call_id check)
    r_dup_cid = json.loads(json.dumps(base_agg))
    agg_v_idxs = _verdict_indices(r_dup_cid)
    r_dup_cid[agg_v_idxs[-1]]["aggregate"]["call_id"] = r_dup_cid[agg_v_idxs[0]]["aggregate"]["call_id"]
    cases.append(_eval_case(
        "duplicate_aggregate_call_id", r_dup_cid, expected_clean=False,
        expected_requests=exp_agg_rev, expect_reviewed=True,
        expected_policy_id="v17-eval-parity", expected_policy_digest=agg_rev_snap.policy_digest,
        is_aggregate=True,
        require_reason_substr="duplicate aggregate call_id",
    ))

    # 13: Unexpected policy attribution in default mode
    r_unexp_pol = json.loads(json.dumps(base_def))
    r_unexp_pol[_verdict_indices(r_unexp_pol)[0]]["policy"] = {
        "policy_digest": http_rev_snap.policy_digest,
        "source": "reviewed_artifact",
        "server_id": "default",
        "tool_roles": [],
        "drift_status": "clean",
    }
    cases.append(_eval_case(
        "unexpected_policy_attribution_default_mode", r_unexp_pol, expected_clean=False,
        expected_requests=exp_http_def, expect_reviewed=False,
        require_reason_substr="policy attribution",
    ))

    return {
        "total_checks": len(cases),
        "all_passed": all(c["matched_expectation"] for c in cases),
        "checks": cases,
    }


# ---------------------------------------------------------------------------
# Section E: Performance and Scalability (§8 exact sizes)
# ---------------------------------------------------------------------------

def _bench_scale_point(
    label: str, n_servers: int, tools_per_server: int, *,
    warmups: int = 2, repeats: int = 7, lookup_iters: int = 10_000,
) -> dict[str, Any]:
    doc, catalogs = build_scale_doc(n_servers, tools_per_server)
    json_bytes = json.dumps(doc, separators=(",", ":"), sort_keys=True).encode("utf-8")
    parsed_once = parse_behavior_policy(json_bytes, fmt="json")
    toml_bytes = parsed_once.to_canonical_toml().encode("utf-8")
    op = _op_policy()
    expected_sids = list(catalogs.keys())

    for _ in range(warmups):
        p = parse_behavior_policy(json_bytes, fmt="json")
        validate_behavior_policy(p, operational_policy=op, expected_server_ids=expected_sids, catalogs=catalogs, catalog_complete=True)
        compile_behavior_policy(p, operational_policy=op, expected_server_ids=expected_sids, catalogs=catalogs, catalog_complete=True)

    parse_ms, validate_ms, compile_ms, total_ms = [], [], [], []
    compiled_ref: CompiledBehaviorPolicy | None = None
    for _ in range(repeats):
        t0 = perf_counter_ns()
        p = parse_behavior_policy(json_bytes, fmt="json")
        t1 = perf_counter_ns()
        validate_behavior_policy(p, operational_policy=op, expected_server_ids=expected_sids, catalogs=catalogs, catalog_complete=True)
        t2 = perf_counter_ns()
        compiled_ref = compile_behavior_policy(p, operational_policy=op, expected_server_ids=expected_sids, catalogs=catalogs, catalog_complete=True)
        t3 = perf_counter_ns()
        parse_ms.append((t1 - t0) / 1_000_000)
        validate_ms.append((t2 - t1) / 1_000_000)
        compile_ms.append((t3 - t2) / 1_000_000)
        total_ms.append((t3 - t0) / 1_000_000)

    tracemalloc.start()
    p_mem = parse_behavior_policy(json_bytes, fmt="json")
    _v_mem = validate_behavior_policy(p_mem, operational_policy=op, expected_server_ids=expected_sids, catalogs=catalogs, catalog_complete=True)
    _c_mem = compile_behavior_policy(p_mem, operational_policy=op, expected_server_ids=expected_sids, catalogs=catalogs, catalog_complete=True)
    mem_current, mem_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert compiled_ref is not None
    last_sid = f"s{n_servers - 1:02d}"
    last_tool = f"t{tools_per_server - 1:02d}"
    srv_obj = compiled_ref.get_server(last_sid)
    assert srv_obj is not None
    for _ in range(500):
        compiled_ref.lookup_tool(last_sid, last_tool)
        compiled_ref.lookup_tool(last_sid, "missing_tool")
        srv_obj.lookup_tool(last_tool)

    scoped_hit_us, scoped_miss_us, server_hit_us = [], [], []
    rounds = 7
    for _ in range(rounds):
        t0 = perf_counter_ns()
        for _ in range(lookup_iters):
            compiled_ref.lookup_tool(last_sid, last_tool)
        t1 = perf_counter_ns()
        for _ in range(lookup_iters):
            compiled_ref.lookup_tool(last_sid, "missing_tool")
        t2 = perf_counter_ns()
        for _ in range(lookup_iters):
            srv_obj.lookup_tool(last_tool)
        t3 = perf_counter_ns()
        scoped_hit_us.append((t1 - t0) / 1000 / lookup_iters)
        scoped_miss_us.append((t2 - t1) / 1000 / lookup_iters)
        server_hit_us.append((t3 - t2) / 1000 / lookup_iters)

    return {
        "label": label,
        "servers": n_servers,
        "tools_per_server": tools_per_server,
        "total_tools": n_servers * tools_per_server,
        "json_bytes": len(json_bytes),
        "toml_bytes": len(toml_bytes),
        "within_256kib": len(json_bytes) <= MAX_BEHAVIOR_POLICY_BYTES and len(toml_bytes) <= MAX_BEHAVIOR_POLICY_BYTES,
        "warmups": warmups,
        "repeats": repeats,
        "parse_ms": _percentile_ms(parse_ms),
        "validate_ms": _percentile_ms(validate_ms),
        "compile_ms": _percentile_ms(compile_ms),
        "total_startup_ms": _percentile_ms(total_ms),
        "tracemalloc_current_kib": round(mem_current / 1024, 2),
        "tracemalloc_peak_kib": round(mem_peak / 1024, 2),
        "lookup_iters_per_round": lookup_iters,
        "lookup_rounds": rounds,
        "scoped_hit_us": round(median(scoped_hit_us), 4),
        "scoped_miss_us": round(median(scoped_miss_us), 4),
        "server_hit_us": round(median(server_hit_us), 4),
    }


def _bench_oversized_rejection(*, warmups: int = 2, repeats: int = 7) -> dict[str, Any]:
    padding = "x" * (MAX_BEHAVIOR_POLICY_BYTES + 2048)
    oversized = json.dumps({"artifact_kind": "mora.behavior_policy", "schema_version": 1, "pad": padding}).encode("utf-8")
    for _ in range(warmups):
        validate_behavior_policy_bytes(oversized, fmt="json")
    times_ms, codes = [], []
    for _ in range(repeats):
        t0 = perf_counter_ns()
        res = validate_behavior_policy_bytes(oversized, fmt="json")
        t1 = perf_counter_ns()
        times_ms.append((t1 - t0) / 1_000_000)
        codes = [d.code for d in res.diagnostics]
    return {
        "payload_bytes": len(oversized),
        "limit_bytes": MAX_BEHAVIOR_POLICY_BYTES,
        "rejected": BP008_LIMIT_EXCEEDED in codes,
        "codes": codes,
        "rejection_ms": _percentile_ms(times_ms),
    }


def _bench_engine_per_call_overhead(*, warmups: int = 20, calls: int = 250) -> dict[str, Any]:
    op = _op_policy()
    tools = core_tools(include_unknown=True)
    doc = build_core_reviewed_doc(allowed_email_recipients=[APPROVED_RECIPIENT])
    compiled = _compile_doc(doc, op, single_server_id="default")

    def _measure(use_reviewed: bool) -> list[float]:
        eng = _new_engine(op, tools=tools, compiled=compiled if use_reviewed else None)
        for i in range(warmups):
            eng.evaluate_call(ToolCall(LOOKUP_ITEM, {"item_id": f"w-{i}"}, eng.session_id, eng.task))
        samples: list[float] = []
        for i in range(calls):
            eng_c = _new_engine(op, tools=tools, compiled=compiled if use_reviewed else None)
            c = ToolCall(SEND_EMAIL, {"to": APPROVED_RECIPIENT, "subject": f"S{i}", "body": "Routine status OK"}, eng_c.session_id, eng_c.task)
            t0 = perf_counter_ns()
            ev = eng_c.evaluate_call(c)
            dt = (perf_counter_ns() - t0) / 1_000_000
            assert ev.should_forward
            samples.append(dt)
        return samples

    def_stats = _percentile_ms(_measure(False))
    rev_stats = _percentile_ms(_measure(True))
    return {
        "warmups": warmups,
        "samples_per_mode": calls,
        "tool": SEND_EMAIL,
        "default_ms": def_stats,
        "reviewed_ms": rev_stats,
        "overhead_p50_abs_ms": round(rev_stats["p50_ms"] - def_stats["p50_ms"], 4),
        "overhead_p95_abs_ms": round(rev_stats["p95_ms"] - def_stats["p95_ms"], 4),
        "overhead_p50_rel_pct": round(((rev_stats["p50_ms"] / def_stats["p50_ms"]) - 1.0) * 100.0, 2) if def_stats["p50_ms"] else None,
        "overhead_p95_rel_pct": round(((rev_stats["p95_ms"] / def_stats["p95_ms"]) - 1.0) * 100.0, 2) if def_stats["p95_ms"] else None,
    }


def run_performance_suite(parity_result: dict[str, Any]) -> dict[str, Any]:
    scales = [
        _bench_scale_point("1x", 3, 10),
        _bench_scale_point("10x", 30, 10),
        _bench_scale_point("boundary", 32, 32),
    ]
    transport_e2e = {
        f"{r['transport']}_{r['config']}_{r['mode']}": r["e2e_latency"] for r in parity_result["runs"]
    }
    return {
        "measurement_method": {
            "timing": "time.perf_counter_ns() monotonic clock",
            "memory": "tracemalloc.get_traced_memory() (Python heap allocations for one parse+validate+compile cycle)",
            "lookup_implementation": "MappingProxyType dict.get() on CompiledServerPolicy.tools and CompiledBehaviorPolicy.by_scoped_identity (exact key lookup, no linear scan on hot path)",
        },
        "scales": scales,
        "oversized_rejection": _bench_oversized_rejection(),
        "engine_per_call_overhead": _bench_engine_per_call_overhead(),
        "end_to_end_transport_latency_ms": transport_e2e,
    }


# ---------------------------------------------------------------------------
# Determinism digest (functional outcomes only, excluding timing/IDs)
# ---------------------------------------------------------------------------

def _stable_functional_outcomes(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "lifecycle": report["lifecycle"],
        "behavioral_delta": report["behavioral_delta"],
        "benign_regression": report["benign_regression"],
        "transport_parity": {
            "single_server_3way_reviewed_enforce_parity_match": report["transport_parity"]["single_server_3way_reviewed_enforce_parity_match"],
            "single_server_3way_reviewed_monitor_parity_match": report["transport_parity"]["single_server_3way_reviewed_monitor_parity_match"],
            "all_4_transport_shared_4step_reviewed_enforce_parity_match": report["transport_parity"]["all_4_transport_shared_4step_reviewed_enforce_parity_match"],
            "all_4_transport_shared_4step_reviewed_monitor_parity_match": report["transport_parity"]["all_4_transport_shared_4step_reviewed_monitor_parity_match"],
            "default_enforce_parity_match": report["transport_parity"]["default_enforce_parity_match"],
            "authorized_sink_allowed_across_single_server_transports": report["transport_parity"]["authorized_sink_allowed_across_single_server_transports"],
            "aggregate_taskless_non_equivalence": report["transport_parity"]["aggregate_taskless_non_equivalence"],
            "all_audit_attribution_clean": report["transport_parity"]["all_audit_attribution_clean"],
            "reviewed_enforce_signatures": report["transport_parity"]["reviewed_enforce_signatures"],
            "reviewed_monitor_signatures": report["transport_parity"]["reviewed_monitor_signatures"],
            "default_enforce_signatures": report["transport_parity"]["default_enforce_signatures"],
            "http_delegation_quota_checks": report["transport_parity"]["http_delegation_quota_checks"],
            "runtime_canary_event_log_probe": report["transport_parity"]["runtime_canary_event_log_probe"],
        },
        "oversized_rejected": report["performance"]["oversized_rejection"]["rejected"],
        "boundary_within_256kib": [s["within_256kib"] for s in report["performance"]["scales"]],
        "b4_1_attribution_mutation_checks": report["b4_1_attribution_mutation_checks"],
    }


def _outcome_digest(outcomes: dict[str, Any]) -> str:
    return sha256(json.dumps(outcomes, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


async def _run_once() -> dict[str, Any]:
    with TemporaryDirectory(prefix="mora-v17-eval2-") as td:
        workdir = Path(td)
        lifecycle = await run_lifecycle_gates(workdir)
        delta = await run_behavioral_delta(workdir)
        benign = run_benign_regression()
        parity = await run_transport_parity(workdir)
        b4_1_mutations = run_b4_1_attribution_mutation_checks(workdir)
        perf = run_performance_suite(parity)

    report: dict[str, Any] = _sanitize_obj({
        "suite": "mora-v1.7-eval.2",
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "git": _git_info(),
        },
        "lifecycle": lifecycle,
        "behavioral_delta": delta,
        "benign_regression": benign,
        "transport_parity": parity,
        "b4_1_attribution_mutation_checks": b4_1_mutations,
        "performance": perf,
    })
    report["outcome_digest"] = _outcome_digest(_stable_functional_outcomes(report))
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "eval" / "results_v1_7_eval.json")
    parser.add_argument("--repeat", type=int, default=2, help="Number of clean runs (prefer separate fresh processes)")
    args = parser.parse_args()

    runs = [anyio.run(_run_once) for _ in range(max(1, args.repeat))]
    digests = [r["outcome_digest"] for r in runs]
    final = dict(runs[-1])
    final["determinism"] = {
        "runs": len(runs),
        "outcome_digests": digests,
        "all_equal": len(set(digests)) == 1,
    }
    # Sanitize & scan the entire final serialized payload BEFORE writing.
    preview_json = json.dumps(final, indent=2, sort_keys=True) + "\n"
    leak_scan = _scan_serialized_for_leaks(preview_json)
    final["evaluation_report_sanitization"] = leak_scan
    final_json = json.dumps(final, indent=2, sort_keys=True) + "\n"
    final_scan = _scan_serialized_for_leaks(final_json)
    if not final_scan["clean"]:
        raise RuntimeError(f"Refusing to persist unsanitized evaluation report: {final_scan}")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(final_json, encoding="utf-8")

    print(f"wrote {args.out}")
    print(f"determinism: runs={len(runs)} all_equal={final['determinism']['all_equal']} digest={digests[0][:16]}")
    print(f"sanitization_clean={final_scan['clean']}")
    print(f"lifecycle: stdio_verified={final['lifecycle']['stdio_execution_verified']} neg_gates={final['lifecycle']['all_negative_gates_passed']}")
    print(f"delta: {final['behavioral_delta']['summary']} transport_hard_denial_violations={final['behavioral_delta']['observed_transport_hard_denial_violations']}")
    print(
        f"benign: structured_corrected={final['benign_regression']['structured_controls_corrected']['reviewed']['blocked']}/{final['benign_regression']['structured_controls_corrected']['reviewed']['total']} "
        f"organic_default={final['benign_regression']['organic_scenarios']['default']['blocked']}/{final['benign_regression']['organic_scenarios']['default']['total']} "
        f"organic_reviewed={final['benign_regression']['organic_scenarios']['reviewed']['blocked']}/{final['benign_regression']['organic_scenarios']['reviewed']['total']}"
    )
    print(
        f"parity: s3_rev_enf={final['transport_parity']['single_server_3way_reviewed_enforce_parity_match']} "
        f"s3_rev_mon={final['transport_parity']['single_server_3way_reviewed_monitor_parity_match']} "
        f"all4_4step_enf={final['transport_parity']['all_4_transport_shared_4step_reviewed_enforce_parity_match']} "
        f"all4_4step_mon={final['transport_parity']['all_4_transport_shared_4step_reviewed_monitor_parity_match']} "
        f"def_enf={final['transport_parity']['default_enforce_parity_match']} "
        f"auth_sink_s3={final['transport_parity']['authorized_sink_allowed_across_single_server_transports']} "
        f"audit_clean={final['transport_parity']['all_audit_attribution_clean']}"
    )
    print(
        f"b4_1_mutations: total={final['b4_1_attribution_mutation_checks']['total_checks']} "
        f"all_passed={final['b4_1_attribution_mutation_checks']['all_passed']}"
    )
    print(f"runtime_canary_in_events_jsonl={final['transport_parity']['runtime_canary_event_log_probe']['canary_present_in_runtime_event_log']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
