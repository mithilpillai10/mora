"""TripWire MCP Proxy — MCP server (agent-facing) + MCP client (downstream-facing).

Architecture
------------
The proxy sits between the LLM agent and the real downstream MCP server:

    Agent ──stdio──▷ **proxy.py** ──stdio subprocess──▷ downstream server

Server side (agent-facing):
    Uses the low-level ``mcp.server.lowlevel.server.Server`` with
    ``on_list_tools`` and ``on_call_tool`` handlers, served over stdio.

Client side (downstream-facing):
    Uses ``mcp.ClientSession`` over ``mcp.stdio_client`` connected to the
    downstream server subprocess.

On ``tools/list``:
    1. Fetch real tools from the downstream server.
    2. Generate decoy tools via policy.
    3. Return the merged list to the agent.

On ``tools/call``:
    1. In Gateway mode: block unadvertised tools immediately without forwarding.
    2. Run ``check_rules(call, policy)`` — decoy → canary → egress.
    3. If verdict is **block** or **alert**, emit an event and return an
       error result (do NOT forward to the real server unless in monitor mode).
    4. If rules allow, evaluate ML stage for eligible tools.
    5. If still allow, forward the call to the real server with timeout and return the result.

Matches docs/dev/INTERFACES.md:
    async def handle_call(call: ToolCall, history) -> Verdict | ToolResult
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from contextlib import ExitStack, asynccontextmanager, contextmanager, nullcontext
import hashlib
import inspect
import json
import logging
import os
from pathlib import Path
import shutil
import sys
import time
from typing import Any, AsyncIterator, Iterator, TypeVar
import urllib.parse
import uuid

import anyio
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import mcp.types as types

from mcp import ClientSession, StdioServerParameters, stdio_client
from mcp.client.session import NotificationBinding
from mcp.client.stdio import get_default_environment
from mcp.server.lowlevel.server import Server
from mcp.server.context import ServerRequestContext
from mcp.server.stdio import stdio_server
from pydantic import ConfigDict

import config
from models import ToolCall, ToolResult, Verdict
from detect.decoys import generate_decoy_tools, is_decoy
from detect.rules import check_rules
from logger import emit as emit_event
from tripwire.audit_chain import AuditChainWriter
from tripwire.delegation import (
    PROOF_MAX_SKEW_S,
    DelegationBudgetTracker,
    DelegationError,
    DelegationExpiredError,
    ProofReplayCache,
    RevocationStore,
    RootChainTaintLedger,
    RootIngressBarrier,
    VerifiedDelegation,
    canonicalize_audience,
    compute_stdio_body_sha256,
    load_public_key,
    verify_delegation_chain,
    verify_holder_proof,
)
from tripwire.downstream_env import (
    checkpoint_credentials, checkpoint_secret_env_names, opted_in_environment, passthrough_credentials,
    redact_credentials, redact_diagnostics,
)
from tripwire.engine import (
    MAX_ARGUMENT_BYTES,
    SessionEngine,
    StaleCatalogError,
    TaskSecurityError,
    policy_from_config,
    tool_definition_dict as _tool_definition_dict,
)
from tripwire.policy import BehaviorPolicyActivation, Policy
from tripwire.skills_integrity import SharedSkillCatalogState, SkillIntegrityError
from tripwire.tasks_guard import TaskRegistry
from tripwire.tool_integrity import ToolManifestRegistry

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    stream=sys.stderr,
)
log = logging.getLogger("tripwire.proxy")

# ---------------------------------------------------------------------------
# Session state & environment context
# ---------------------------------------------------------------------------
_session_id: str = os.getenv("TRIPWIRE_SESSION_ID") or str(uuid.uuid4())
_scenario_id: str = os.getenv("TRIPWIRE_SCENARIO_ID", "")
_task: str = os.getenv("TRIPWIRE_TASK", "")
_session_histories: dict[str, list[ToolCall]] = {}

# ---------------------------------------------------------------------------
# Runtime policy & connection state
# ---------------------------------------------------------------------------
_current_policy: Policy | None = None
_is_gateway_mode: bool = False
_advertised_tool_names: set[str] | None = None
_legacy_catalog_revision = 0
_legacy_published_revision = 0
_client_session: ClientSession | None = None
_reviewed_engine: SessionEngine | None = None
_reviewed_call_lock: anyio.Lock | None = None
_cached_real_tools: list[types.Tool] | None = None
_cached_decoy_tools: list[types.Tool] | None = None
_tool_manifest_registry = ToolManifestRegistry()
_skill_catalog = SharedSkillCatalogState()
_task_registry = TaskRegistry()
_audit_chain: AuditChainWriter | None = None
_protected_credentials: frozenset[str] = frozenset()
DELEGATION_META_KEY = "io.mora/delegation"
DELEGATION_PROOF_META_KEY = "io.mora/delegationProof"
_delegation_root_public_key: Ed25519PublicKey | None = None
_delegation_revocation_store: RevocationStore | None = None
_delegation_taint_ledger = RootChainTaintLedger()
_delegation_taint_barrier = RootIngressBarrier()
_delegation_budget = DelegationBudgetTracker()
_delegation_replay_cache = ProofReplayCache()
_task_notification_sink: Any | None = None
_Response = TypeVar("_Response", types.ListToolsResult, types.CallToolResult)


def emit(event: dict[str, Any], *, extra_credentials: frozenset[str] = frozenset()) -> None:
    """Emit gateway events using the shared writer's redaction boundary."""
    creds = _protected_credentials | extra_credentials if extra_credentials else _protected_credentials
    emit_event(event, audit_chain=_audit_chain, credentials=creds)


def _build_engine(
    policy: Policy | None = None, *, behavior_activation: BehaviorPolicyActivation | None = None,
) -> SessionEngine:
    """Reuse the reviewed workflow engine or build the existing legacy adapter."""
    if _reviewed_engine is not None:
        return _reviewed_engine
    pol = policy if policy is not None else get_active_policy()
    return SessionEngine(
        policy=pol,
        session_id=_session_id,
        scenario_id=_scenario_id,
        task=_task,
        is_gateway_mode=_is_gateway_mode,
        audit_chain=_audit_chain,
        credentials=_protected_credentials,
        emit_fn=emit,
        rules_fn=check_rules,
        ml_scope_fn=_is_in_ml_scope,
        behavior_activation=behavior_activation,
        require_catalog_before_call=behavior_activation is not None,
        manifest_registry=_tool_manifest_registry,
        histories=_session_histories if behavior_activation is None else None,
        cached_real_tools=_cached_real_tools,
        cached_decoy_tools=_cached_decoy_tools,
        advertised_tool_names=_advertised_tool_names,
        taint_ledger=_delegation_taint_ledger,
        delegation_budget=_delegation_budget,
        skill_catalog=_skill_catalog,
        task_registry=_task_registry,
        principal_key=f"stdio:{_session_id}",
        revocation_store=_delegation_revocation_store,
    )


class _ExtParams(types.RequestParams):
    model_config = ConfigDict(extra="allow")


class _ExtResult(types.Result):
    model_config = ConfigDict(extra="allow")


class _ExtNotifyParams(types.NotificationParams):
    model_config = ConfigDict(extra="allow")


@contextmanager
def _redact_gateway_logs(credentials: frozenset[str]) -> Iterator[None]:
    """Mask gateway log messages after formatting, including tracebacks."""
    if not credentials:
        yield
        return

    class RedactingFormatter(logging.Formatter):
        def __init__(self, formatter: logging.Formatter | None) -> None:
            super().__init__()
            self.formatter = formatter or logging.Formatter()

        def format(self, record: logging.LogRecord) -> str:
            return redact_diagnostics(self.formatter.format(record), credentials)

    handlers = dict.fromkeys([*log.handlers, *logging.getLogger().handlers])
    formatters = {handler: handler.formatter for handler in handlers}
    try:
        for handler, formatter in formatters.items():
            handler.setFormatter(RedactingFormatter(formatter))
        yield
    finally:
        for handler, formatter in formatters.items():
            handler.setFormatter(formatter)


def _safe_response(result: _Response, *, extra_credentials: frozenset[str] = frozenset()) -> _Response:
    """Keep credential echoes out of MCP responses, including structured data."""
    creds = _protected_credentials | extra_credentials if extra_credentials else _protected_credentials
    if not creds:
        return result
    payload = result.model_dump(mode="json", by_alias=True, exclude_none=True)
    return type(result).model_validate(redact_credentials(payload, creds))


async def list_downstream_tools(session: ClientSession, *, reviewed: bool = False) -> list[types.Tool]:
    """Collect every page of the downstream MCP tool catalog."""
    result = await session.list_tools()
    tools = list(result.tools)
    seen: set[str] = set()
    while True:
        if reviewed:
            from tripwire.aggregated_catalog import MAX_UPSTREAM_PAGES
            from tripwire.behavior_policy import MAX_TOOLS_PER_SERVER

            if (
                getattr(result, "result_type", None) not in (None, "complete")
                or len(tools) > MAX_TOOLS_PER_SERVER
                or (result.next_cursor is not None and len(seen) + 1 >= MAX_UPSTREAM_PAGES)
            ):
                raise ValueError("Reviewed catalog discovery is incomplete or outside its limits")
        if result.next_cursor is None:
            return tools
        cursor = result.next_cursor
        if cursor in seen:
            raise ValueError("Downstream tools/list repeated a pagination cursor")
        seen.add(cursor)
        result = await session.list_tools(params=types.PaginatedRequestParams(cursor=cursor))
        tools.extend(result.tools)


async def _refresh_reviewed_catalog(session: ClientSession, engine: SessionEngine, *, startup: bool) -> list[types.Tool]:
    generations = engine.begin_reviewed_catalog_refresh()
    tools = await list_downstream_tools(session, reviewed=True)
    return engine.process_tools_list_page(tools, startup=startup, expected_generations=generations)


def _publish_legacy_catalog(expected_revision: int) -> None:
    global _legacy_catalog_revision, _legacy_published_revision
    if _legacy_catalog_revision != expected_revision:
        raise StaleCatalogError("Active Stage 0A catalog generation changed during discovery")
    _legacy_catalog_revision += 1
    _legacy_published_revision = _legacy_catalog_revision


def _register_and_filter_tools(
    tools: list[types.Tool], policy: Policy, *, startup: bool = False
) -> list[types.Tool]:
    """Apply the same exposure checks before startup and client refresh."""
    engine = _build_engine(policy)
    return engine.register_and_filter_tools(tools, policy, startup=startup)


def get_active_policy() -> Policy:
    """Return the active Policy object, falling back to config defaults."""
    global _current_policy
    if _current_policy is not None:
        return _current_policy
    return policy_from_config()


async def _get_real_tools() -> list[types.Tool]:
    """Fetch and cache the real tool list from the downstream server."""
    global _cached_real_tools
    if _cached_real_tools is None:
        assert _client_session is not None, "Client session not initialised"
        _cached_real_tools = await list_downstream_tools(_client_session)
        log.info("Fetched %d real tools from downstream server", len(_cached_real_tools))
    return _cached_real_tools


async def _get_decoy_tools(policy: Policy | None = None) -> list[types.Tool]:
    """Generate and cache decoy tools based on the active policy."""
    global _cached_decoy_tools
    if _cached_decoy_tools is None:
        pol = policy or get_active_policy()
        from detect.decoys import _DECOY_DEFINITIONS

        tools: list[types.Tool] = []
        for dec in pol.decoys:
            name = dec["name"]
            if name in _DECOY_DEFINITIONS:
                tools.append(
                    types.Tool(
                        name=name,
                        description=_DECOY_DEFINITIONS[name].get("description"),
                        inputSchema=_DECOY_DEFINITIONS[name]["inputSchema"],
                    )
                )
            else:
                tools.append(
                    types.Tool(
                        name=name,
                        description=dec.get("description", ""),
                        inputSchema=dec.get("inputSchema", {"type": "object", "properties": {}}),
                    )
                )
        _cached_decoy_tools = tools
        log.info("Generated %d decoy tools", len(_cached_decoy_tools))
    return _cached_decoy_tools


def _is_in_ml_scope(call: ToolCall, policy: Policy | None = None) -> bool:
    """Determine whether a tool call is within the ML evaluation scope."""
    pol = policy or get_active_policy()
    if pol.ml_scope == "off":
        return False

    if pol.ml_scope == "known":
        if call.name not in config.ML_SCOPE_TOOLS:
            return False
        if call.name == "send_email":
            return True
        if call.name == "fetch_url":
            args = call.args or {}
            raw_url = str(args.get("url", ""))
            try:
                parsed = urllib.parse.urlparse(raw_url)
                has_query = bool(parsed.query)
            except Exception:
                has_query = False
            has_body_or_data = "body" in args or "data" in args
            return has_query or has_body_or_data
        return False

    if pol.ml_scope == "outbound":
        # Check per-tool overrides
        override = pol.tool_overrides.get(call.name, {})
        if "outbound" in override and isinstance(override["outbound"], bool):
            return override["outbound"]

        # Run heuristic classifier against real tools
        desc = None
        schema = None
        if _cached_real_tools:
            for t in _cached_real_tools:
                if t.name == call.name:
                    desc = t.description
                    schema = t.inputSchema
                    break

        from tripwire.classifier import classify_tool

        classification = classify_tool(call.name, desc, schema)
        return classification.outbound

    return False


# ---------------------------------------------------------------------------
# Server-side handlers (agent-facing)
# ---------------------------------------------------------------------------

async def handle_list_tools(
    ctx: ServerRequestContext[Any],
    params: types.PaginatedRequestParams | None,
) -> types.ListToolsResult | types.ErrorData:
    """Handle ``tools/list``: return real tools + injected decoys."""
    global _cached_real_tools, _cached_decoy_tools, _advertised_tool_names
    pol = get_active_policy()
    _, extra_creds, del_err = _verify_stdio_meta_delegation(
        getattr(params, "meta", None),
        method="tools/list",
        body_payload=_params_to_dict(params),
        pol=pol,
    )
    if del_err is not None:
        return types.ErrorData(code=-32003, message=redact_diagnostics(del_err, _protected_credentials | extra_creds))

    if _reviewed_engine is not None:
        assert _client_session is not None
        try:
            merged = await _refresh_reviewed_catalog(_client_session, _reviewed_engine, startup=False)
        except Exception:
            return types.ErrorData(code=-32000, message="Reviewed upstream catalog unavailable")
        _cached_real_tools = _reviewed_engine.cached_real_tools
        return types.ListToolsResult(tools=merged)

    # Refresh the catalog so mutations are compared with the pinned definitions.
    legacy_revision = _legacy_catalog_revision
    if _client_session is not None:
        try:
            real_tools = await list_downstream_tools(_client_session)
        except Exception:
            if _protected_credentials:
                raise RuntimeError("Downstream tool listing failed") from None
            raise
    else:
        real_tools = await _get_real_tools()

    if _legacy_catalog_revision != legacy_revision:
        return types.ErrorData(code=-32000, message="Downstream catalog changed during discovery")
    engine = _build_engine(pol)
    merged = engine.process_tools_list(
        real_tools,
        policy=pol,
        emit_audit=True,
        decoy_tools_override=_cached_decoy_tools,
    )
    _publish_legacy_catalog(legacy_revision)
    _cached_real_tools = engine.cached_real_tools
    if _cached_decoy_tools is None:
        _cached_decoy_tools = engine.cached_decoy_tools
    _advertised_tool_names = engine.advertised_tool_names

    log.info(
        "tools/list → %d real + %d decoy = %d total",
        len(_cached_real_tools or []),
        len(_cached_decoy_tools or []),
        len(merged),
    )

    return types.ListToolsResult(tools=merged)


async def handle_call(
    call: ToolCall,
    history: list[ToolCall] | None = None,
    policy: Policy | None = None,
    *,
    delegation: VerifiedDelegation | None = None,
    proof_iat: int | None = None,
    extra_credentials: frozenset[str] = frozenset(),
    request_id: str | int | None = None,
) -> Verdict | ToolResult:
    pol = policy or get_active_policy()
    engine = _build_engine(pol)
    catalog_generations = engine.snapshot_catalog_generations()
    legacy_revision = _legacy_catalog_revision
    lock = _reviewed_call_lock if _reviewed_call_lock is not None else nullcontext()
    entered = False
    try:
        async with lock:
            entered = True
            return await _handle_call(
                call, history, pol, engine, catalog_generations, legacy_revision,
                delegation=delegation, proof_iat=proof_iat,
                extra_credentials=extra_credentials, request_id=request_id,
            )
    except anyio.get_cancelled_exc_class():
        if not entered:
            engine.evaluate_call(
                call, history=history, delegation=delegation, extra_credentials=extra_credentials,
                admission_denial=Verdict("block", "none", "Cancelled before forwarding admission"),
            )
        raise


async def _handle_call(
    call: ToolCall,
    history: list[ToolCall] | None,
    pol: Policy,
    engine: SessionEngine,
    catalog_generations: tuple[int, int],
    legacy_revision: int,
    *,
    delegation: VerifiedDelegation | None,
    proof_iat: int | None,
    extra_credentials: frozenset[str],
    request_id: str | int | None,
) -> Verdict | ToolResult:
    """Evaluate a tool call against the detection pipeline and optionally forward.

    Matches docs/dev/INTERFACES.md:
        async def handle_call(call: ToolCall, history) -> Verdict | ToolResult
        #   rules first; if allow -> ml; if still allow -> forward to real server

    Args:
        call: The tool call request to evaluate.
        history: Prior call history for ML context (optional).
        pol: Active runtime policy.

    Returns:
        A Verdict if blocked or alerted, or ToolResult from downstream server if allowed.
    """
    catalog = engine.active_catalog()

    def check_admission() -> None:
        if delegation is not None:
            delegation.assert_active(revocation_store=_delegation_revocation_store)
            # Revocation checks may perform I/O. Sample expiry again afterwards.
            delegation.assert_active()
            if proof_iat is not None and abs(time.time() - proof_iat) > PROOF_MAX_SKEW_S:
                raise DelegationExpiredError("holder proof iat outside allowed clock skew")
        if (
            engine.active_catalog() is not catalog or engine.snapshot_catalog_generations() != catalog_generations
            or (
                engine.behavior_activation is None
                and (legacy_revision != _legacy_catalog_revision or legacy_revision != _legacy_published_revision)
            )
        ):
            raise StaleCatalogError("Active Stage 0A catalog generation changed before admission")

    def reject(verdict: Verdict) -> Verdict:
        return engine.evaluate_call(
            call, history=history, policy=pol, delegation=delegation,
            extra_credentials=extra_credentials, admission_denial=verdict,
        ).verdict

    def authority_denial(exc: DelegationError | StaleCatalogError) -> Verdict:
        if isinstance(exc, StaleCatalogError):
            return Verdict("block", "none", str(exc))
        return Verdict("block", "policy", f"MCP02 delegation denied before dispatch: {exc}", 1.0)

    if delegation is not None and engine.is_outbound_capable_call(call.name, call.args):
        try:
            await _delegation_taint_barrier.wait_for_ingress(
                delegation.root_jti,
                timeout=float(pol.call_timeout_s),
            )
        except TimeoutError:
            return reject(Verdict(
                action="block",
                detector="none",
                reason="timed out waiting for in-flight root ingress classification",
                score=0.0,
            ))
        except anyio.get_cancelled_exc_class():
            reject(Verdict("block", "none", "Cancelled before forwarding admission"))
            raise

    try:
        check_admission()
    except (DelegationError, StaleCatalogError) as exc:
        return reject(authority_denial(exc))

    decision = engine.evaluate_call(
        call,
        history=history,
        policy=pol,
        delegation=delegation,
        consume_delegation_budget=False,
        extra_credentials=extra_credentials,
        defer_admission=True,
    )
    if not decision.should_forward:
        return decision.verdict

    finalize = decision.finalize_admission
    assert finalize is not None
    denial = None

    def admit() -> None:
        nonlocal finalize
        check_admission()
        assert finalize is not None
        complete, finalize = finalize, None
        complete(None)

    try:
        await anyio.lowlevel.checkpoint_if_cancelled()
        assert _client_session is not None, "Client session not initialised"
        if delegation is None:
            admit()
        else:
            check_admission()
            denial = engine.consume_delegation_budget(delegation, handoff=admit)
            if denial is not None:
                check_admission()
    except (DelegationError, StaleCatalogError) as exc:
        denial = authority_denial(exc)
    except anyio.get_cancelled_exc_class():
        denial = Verdict("block", "none", "Cancelled before forwarding admission")
        raise
    finally:
        if finalize is not None:
            finalize(denial or Verdict("block", "none", "Forwarding admission aborted"))
    if denial is not None:
        return denial

    # ── Forward to real server ──────────────────────────────────────
    log.info("ALLOW %s → forwarding to downstream server", call.name)
    assert _client_session is not None, "Client session not initialised"

    began_ingress = False
    ingress = engine.is_ingress_capable_tool(call.name)
    if delegation is not None and ingress:
        _delegation_taint_barrier.begin_ingress(delegation.root_jti)
        began_ingress = True

    inspected = False
    try:
        try:
            with anyio.fail_after(pol.call_timeout_s):
                raw_result = await _client_session.call_tool(call.name, call.args)
        except TimeoutError:
            log.warning("Downstream delivery unconfirmed after admission: timeout")
            return types.CallToolResult(
                content=[
                    types.TextContent(
                        type="text",
                        text=f"Error: downstream tool call timed out after {pol.call_timeout_s}s",
                    )
                ],
                is_error=True,
            )
        except anyio.get_cancelled_exc_class():
            log.info("Downstream delivery unconfirmed after admission: cancelled")
            raise
        except Exception:
            log.warning("Downstream delivery unconfirmed after admission: transport error")
            if _protected_credentials or extra_credentials:
                raise RuntimeError("Downstream tool call failed") from None
            raise

        is_task, _task_info = engine.extract_task_creation_info(raw_result)
        if is_task:
            try:
                _bound_task, canonical_env = engine.bind_task_result(
                    method="tools/call",
                    tool_name=call.name,
                    args=call.args,
                    request_id=request_id,
                    result=raw_result,
                    delegation=delegation,
                    session_id=_session_id,
                    extra_credentials=extra_credentials,
                    return_envelope=True,
                )
            except (TaskSecurityError, ValueError) as exc:
                return Verdict(
                    action="block",
                    detector="policy",
                    reason=f"SEP-2663 task binding denied: {exc}",
                    score=1.0,
                )
            inspected = True
            return canonical_env

        if isinstance(raw_result, types.CallToolResult):
            result = raw_result
        else:
            result = types.CallToolResult(
                content=[types.TextContent(type="text", text=str(raw_result))],
                is_error=False,
            )
        try:
            engine.record_tool_result(
                call,
                result,
                delegation=delegation,
                extra_credentials=extra_credentials,
            )
        except DelegationError as exc:
            return Verdict(
                action="block",
                detector="policy",
                reason=f"MCP02 delegation taint persistence failed: {exc}",
                score=1.0,
            )
        inspected = True
        return result
    finally:
        if engine.behavior_activation is not None and ingress and not inspected:
            engine.reviewed_inspection_uncertain = True
        if began_ingress and delegation is not None:
            with anyio.CancelScope(shield=True):
                await _delegation_taint_barrier.end_ingress(delegation.root_jti)


def _extract_and_strip_delegation_meta(params_meta: Any) -> tuple[bool, Any, bool, Any]:
    """Normalize MCP SDK ``_meta`` (dict or Pydantic Meta model), extract keys, and strip."""
    has_del = False
    raw_del: Any = None
    has_proof = False
    raw_proof: Any = None
    if params_meta is None:
        return has_del, raw_del, has_proof, raw_proof

    if isinstance(params_meta, dict):
        if DELEGATION_META_KEY in params_meta:
            has_del = True
            raw_del = params_meta.pop(DELEGATION_META_KEY)
        if DELEGATION_PROOF_META_KEY in params_meta:
            has_proof = True
            raw_proof = params_meta.pop(DELEGATION_PROOF_META_KEY)
        for key in [k for k in params_meta if isinstance(k, str) and k.startswith(DELEGATION_META_KEY)]:
            params_meta.pop(key, None)
        return has_del, raw_del, has_proof, raw_proof

    extra = getattr(params_meta, "model_extra", None)
    if isinstance(extra, dict):
        if DELEGATION_META_KEY in extra:
            has_del = True
            raw_del = extra.pop(DELEGATION_META_KEY)
        if DELEGATION_PROOF_META_KEY in extra:
            has_proof = True
            raw_proof = extra.pop(DELEGATION_PROOF_META_KEY)
        for key in [k for k in extra if isinstance(k, str) and k.startswith(DELEGATION_META_KEY)]:
            extra.pop(key, None)
        return has_del, raw_del, has_proof, raw_proof

    if hasattr(params_meta, "model_dump"):
        dumped = params_meta.model_dump()
        if isinstance(dumped, Mapping):
            if DELEGATION_META_KEY in dumped:
                has_del = True
                raw_del = dumped[DELEGATION_META_KEY]
            if DELEGATION_PROOF_META_KEY in dumped:
                has_proof = True
                raw_proof = dumped[DELEGATION_PROOF_META_KEY]
    return has_del, raw_del, has_proof, raw_proof


async def handle_call_tool(
    ctx: ServerRequestContext[Any],
    params: types.CallToolRequestParams,
) -> types.CallToolResult:
    """Handle ``tools/call`` on the agent-facing MCP wire: delegate to handle_call."""
    tool_name: str = params.name
    tool_args: dict[str, Any] = dict(params.arguments) if params.arguments else {}
    req_id = getattr(ctx, "request_id", None) if ctx is not None else None
    raw_params_for_proof: dict[str, Any] = {"name": tool_name}
    if params.arguments is not None:
        raw_params_for_proof["arguments"] = dict(params.arguments)
    if params.meta is not None:
        if isinstance(params.meta, Mapping):
            meta_copy = dict(params.meta)
        else:
            meta_copy = {}
            dumped_m = params.meta.model_dump(mode="json", by_alias=True, exclude_none=True)
            if isinstance(dumped_m, Mapping):
                meta_copy.update(dumped_m)
            extra_m = getattr(params.meta, "model_extra", None)
            if isinstance(extra_m, Mapping):
                meta_copy.update(extra_m)
        if meta_copy:
            raw_params_for_proof["_meta"] = meta_copy

    has_del_key, raw_delegation, has_proof_key, raw_proof = _extract_and_strip_delegation_meta(params.meta)

    extra_creds_set: set[str] = set()
    if isinstance(raw_delegation, str) and raw_delegation.strip():
        extra_creds_set.add(raw_delegation.strip())
    if isinstance(raw_proof, str) and raw_proof.strip():
        extra_creds_set.add(raw_proof.strip())
    extra_creds = frozenset(extra_creds_set)

    call = ToolCall(
        name=tool_name,
        args=tool_args,
        session_id=_session_id,
        task=_task,
    )

    pol = get_active_policy()
    del_cfg = getattr(pol, "delegation", None)
    verified_del: VerifiedDelegation | None = None
    proof_iat: int | None = None
    if del_cfg is not None and del_cfg.enabled:
        delegation_err: str | None = None
        if has_proof_key and not has_del_key:
            delegation_err = "MCP02 orphan delegation proof without io.mora/delegation"
        elif has_del_key:
            if not isinstance(raw_delegation, str) or not raw_delegation.strip():
                delegation_err = "MCP02 delegation metadata must be a non-empty string"
            else:
                if _delegation_root_public_key is None or not del_cfg.audience:
                    delegation_err = "MCP02 delegation verifier is not configured"
                else:
                    try:
                        verified_del = verify_delegation_chain(
                            raw_delegation.strip(),
                            root_public_key=_delegation_root_public_key,
                            audience=del_cfg.audience,
                            revocation_store=_delegation_revocation_store,
                            max_depth=del_cfg.max_depth,
                        )
                    except (DelegationError, ValueError, TypeError) as exc:
                        delegation_err = f"MCP02 delegation denied: {exc}"
        elif del_cfg.required:
            delegation_err = "MCP02 delegation required but missing"

        if delegation_err is None and verified_del is not None:
            if del_cfg.require_holder_proof and (
                not has_proof_key or not isinstance(raw_proof, str) or not raw_proof.strip()
            ):
                delegation_err = "MCP02 delegation holder proof required but missing"
            elif has_proof_key:
                if not isinstance(raw_proof, str) or not raw_proof.strip():
                    delegation_err = "MCP02 delegation holder proof must be a non-empty string"
                else:
                    assert del_cfg.audience is not None
                    body_digest = compute_stdio_body_sha256(raw_params_for_proof, method="tools/call")
                    try:
                        proof_claims = verify_holder_proof(
                            raw_proof.strip(),
                            verified_del.leaf_cnf,
                            method="POST",
                            aud=del_cfg.audience,
                            leaf_jti=verified_del.leaf_jti,
                            leaf_digest=verified_del.leaf_digest,
                            body_sha256=body_digest,
                            replay_cache=_delegation_replay_cache,
                            cnf_validated=True,
                        )
                        proof_iat = proof_claims["iat"]
                    except (DelegationError, ValueError, TypeError) as exc:
                        delegation_err = f"MCP02 delegation proof denied: {exc}"

        if delegation_err is not None:
            safe_reason = redact_diagnostics(delegation_err, _protected_credentials | extra_creds)
            _build_engine(pol).evaluate_call(
                call, extra_credentials=extra_creds,
                admission_denial=Verdict("block", "policy", safe_reason, 1.0),
            )
            return _safe_response(
                types.CallToolResult(
                    content=[
                        types.TextContent(
                            type="text",
                            text=f"Error: tool call blocked by security policy (policy: {safe_reason})",
                        )
                    ],
                    is_error=True,
                ),
                extra_credentials=extra_creds,
            )

    session_history = (
        _reviewed_engine.history if _reviewed_engine is not None else _session_histories.setdefault(_session_id, [])
    )
    result = await handle_call(
        call,
        session_history,
        pol,
        delegation=verified_del,
        proof_iat=proof_iat,
        extra_credentials=extra_creds,
        request_id=req_id,
    )

    if isinstance(result, Verdict):
        safe_reason = redact_diagnostics(result.reason, _protected_credentials | extra_creds)
        response = types.CallToolResult(
            content=[
                types.TextContent(
                    type="text",
                    text=f"Error: tool call blocked by security policy ({result.detector}: {safe_reason})",
                )
            ],
            is_error=True,
        )
    elif isinstance(result, ToolResult):
        content = (
            result.content
            if isinstance(result.content, list)
            else [types.TextContent(type="text", text=str(result.content))]
        )
        response = types.CallToolResult(
            content=content,
            is_error=result.is_error,
        )
    elif isinstance(result, types.CallToolResult):
        response = result
    else:
        response = types.CallToolResult(
            content=[types.TextContent(type="text", text=str(result))],
            is_error=False,
        )
    return _safe_response(response, extra_credentials=extra_creds)


def _verify_stdio_meta_delegation(
    params_meta: Any,
    *,
    method: str,
    body_payload: Any,
    pol: Policy,
) -> tuple[VerifiedDelegation | None, frozenset[str], str | None]:
    """Verify optional ``io.mora/delegation`` & ``io.mora/delegationProof`` on stdio extension requests."""
    has_del_key, raw_delegation, has_proof_key, raw_proof = _extract_and_strip_delegation_meta(params_meta)
    extra_creds_set: set[str] = set()
    if isinstance(raw_delegation, str) and raw_delegation.strip():
        extra_creds_set.add(raw_delegation.strip())
    if isinstance(raw_proof, str) and raw_proof.strip():
        extra_creds_set.add(raw_proof.strip())
    extra_creds = frozenset(extra_creds_set)

    del_cfg = getattr(pol, "delegation", None)
    if del_cfg is None or not del_cfg.enabled:
        return None, extra_creds, None

    verified_del: VerifiedDelegation | None = None
    delegation_err: str | None = None
    if has_proof_key and not has_del_key:
        delegation_err = "MCP02 orphan delegation proof without io.mora/delegation"
    elif has_del_key:
        if not isinstance(raw_delegation, str) or not raw_delegation.strip():
            delegation_err = "MCP02 delegation metadata must be a non-empty string"
        elif _delegation_root_public_key is None or not del_cfg.audience:
            delegation_err = "MCP02 delegation verifier is not configured"
        else:
            try:
                verified_del = verify_delegation_chain(
                    raw_delegation.strip(),
                    root_public_key=_delegation_root_public_key,
                    audience=del_cfg.audience,
                    revocation_store=_delegation_revocation_store,
                    max_depth=del_cfg.max_depth,
                )
            except (DelegationError, ValueError, TypeError) as exc:
                delegation_err = f"MCP02 delegation denied: {exc}"
    elif del_cfg.required:
        delegation_err = "MCP02 delegation required but missing"

    if delegation_err is None and verified_del is not None:
        if del_cfg.require_holder_proof and (
            not has_proof_key or not isinstance(raw_proof, str) or not raw_proof.strip()
        ):
            delegation_err = "MCP02 delegation holder proof required but missing"
        elif has_proof_key:
            if not isinstance(raw_proof, str) or not raw_proof.strip():
                delegation_err = "MCP02 delegation holder proof must be a non-empty string"
            else:
                assert del_cfg.audience is not None
                body_digest = compute_stdio_body_sha256(
                    body_payload if isinstance(body_payload, Mapping) else {},
                    method=method,
                )
                try:
                    verify_holder_proof(
                        raw_proof.strip(),
                        verified_del.leaf_cnf,
                        method="POST",
                        aud=del_cfg.audience,
                        leaf_jti=verified_del.leaf_jti,
                        leaf_digest=verified_del.leaf_digest,
                        body_sha256=body_digest,
                        replay_cache=_delegation_replay_cache,
                        cnf_validated=True,
                    )
                except (DelegationError, ValueError, TypeError) as exc:
                    delegation_err = f"MCP02 delegation proof denied: {exc}"

    return verified_del, extra_creds, delegation_err


def _params_to_dict(params: Any) -> dict[str, Any]:
    if params is None:
        return {}
    if isinstance(params, Mapping):
        return dict(params)
    if hasattr(params, "model_dump"):
        return params.model_dump(mode="json", by_alias=True, exclude_none=True)
    return {}


async def _wait_for_stdio_continuation(
    delegation: VerifiedDelegation, policy: Policy, credentials: frozenset[str],
) -> types.ErrorData | None:
    try:
        await _delegation_taint_barrier.wait_for_ingress(
            delegation.root_jti, timeout=float(policy.call_timeout_s)
        )
        delegation.assert_active(revocation_store=_delegation_revocation_store)
    except TimeoutError:
        return types.ErrorData(code=-32003, message="Timed out waiting for in-flight root ingress classification")
    except DelegationError as exc:
        reason = redact_diagnostics(str(exc), _protected_credentials | credentials)
        return types.ErrorData(code=-32003, message=f"MCP02 delegation expired or revoked: {reason}")
    return None


async def _send_downstream_extension(method: str, params_dict: dict[str, Any], *, timeout_s: float) -> Any:
    assert _client_session is not None, "Client session not initialised"
    req = types.Request[_ExtParams, str](
        method=method,
        params=_ExtParams.model_validate(params_dict),
    )
    with anyio.fail_after(timeout_s):
        raw = await _client_session.send_request(req, _ExtResult)
    if isinstance(raw, Mapping):
        return dict(raw)
    if hasattr(raw, "model_dump"):
        return raw.model_dump(mode="json", by_alias=True, exclude_none=True)
    return raw


async def handle_skills_list(
    ctx: ServerRequestContext[Any],
    params: _ExtParams | None,
) -> _ExtResult | types.ErrorData:
    """Handle ``skills/list`` over stdio with Stage 0A pinning, quarantine, and pagination."""
    del ctx
    pol = get_active_policy()
    p_dict = _params_to_dict(params)
    verified_del, extra_creds, del_err = _verify_stdio_meta_delegation(
        getattr(params, "meta", None) if params is not None else p_dict.get("_meta"),
        method="skills/list",
        body_payload=p_dict,
        pol=pol,
    )
    p_dict.pop("_meta", None)
    if del_err is not None:
        return types.ErrorData(code=-32003, message=redact_diagnostics(del_err, _protected_credentials | extra_creds))

    engine = _build_engine(pol)
    cursor = p_dict.get("cursor")
    if cursor is not None and (not isinstance(cursor, str) or not cursor):
        return types.ErrorData(code=-32602, message="Invalid cursor for skills/list")

    try:
        expected_gens = engine.snapshot_skill_catalog_generations()
        raw = await _send_downstream_extension("skills/list", p_dict, timeout_s=pol.call_timeout_s)
        skills_list = raw.get("skills") if isinstance(raw, Mapping) else None
        if not isinstance(skills_list, list):
            return types.ErrorData(code=-32000, message="Malformed downstream skills/list result")
        next_cursor = raw.get("nextCursor")
        ttl_ms = raw.get("ttlMs")
        cache_scope = raw.get("cacheScope")
        inspected = engine.process_skills_list_page(
            skills_list,
            cursor=cursor,
            next_cursor=next_cursor if isinstance(next_cursor, str) else None,
            emit_audit=True,
            ttl_ms=ttl_ms if type(ttl_ms) is int else None,
            cache_scope=cache_scope if isinstance(cache_scope, str) else None,
            expected_generations=expected_gens,
            extra_credentials=extra_creds,
        )
        updated = dict(raw)
        updated["skills"] = inspected
        return _ExtResult.model_validate(engine.redact_payload(updated, extra_credentials=extra_creds))
    except (SkillIntegrityError, ValueError) as exc:
        return types.ErrorData(
            code=-32003,
            message=redact_diagnostics(str(exc), _protected_credentials | extra_creds),
        )


async def handle_skills_get(
    ctx: ServerRequestContext[Any],
    params: _ExtParams | None,
) -> _ExtResult | types.ErrorData:
    """Handle ``skills/get`` over stdio with Stage 0A inspection & rug-pull verification."""
    del ctx
    pol = get_active_policy()
    p_dict = _params_to_dict(params)
    verified_del, extra_creds, del_err = _verify_stdio_meta_delegation(
        getattr(params, "meta", None) if params is not None else p_dict.get("_meta"),
        method="skills/get",
        body_payload=p_dict,
        pol=pol,
    )
    p_dict.pop("_meta", None)
    if del_err is not None:
        return types.ErrorData(code=-32003, message=redact_diagnostics(del_err, _protected_credentials | extra_creds))

    skill_name = p_dict.get("name")
    if not isinstance(skill_name, str) or not skill_name:
        return types.ErrorData(code=-32602, message="Invalid params.name for skills/get")

    engine = _build_engine(pol)
    blocked = engine.evaluate_skills_get(skill_name, delegation=verified_del, extra_credentials=extra_creds)
    if blocked is not None:
        return types.ErrorData(
            code=-32003,
            message=redact_diagnostics(blocked.reason, _protected_credentials | extra_creds),
        )
    try:
        raw = await _send_downstream_extension("skills/get", p_dict, timeout_s=pol.call_timeout_s)
        inspected = engine.process_skills_get_result(
            skill_name, raw, delegation=verified_del, extra_credentials=extra_creds
        )
        return _ExtResult.model_validate(inspected)
    except (SkillIntegrityError, ValueError) as exc:
        return types.ErrorData(
            code=-32003,
            message=redact_diagnostics(str(exc), _protected_credentials | extra_creds),
        )


async def handle_read_resource(
    ctx: ServerRequestContext[Any],
    params: types.ReadResourceRequestParams | _ExtParams,
) -> types.ReadResourceResult | types.InputRequiredResult | _ExtResult | types.ErrorData:
    """Handle ``resources/read`` over stdio with ``skill://`` integrity, frontmatter, and Stage 1B taint."""
    req_id = getattr(ctx, "request_id", None) if ctx is not None else None
    pol = get_active_policy()
    p_dict = _params_to_dict(params)
    verified_del, extra_creds, del_err = _verify_stdio_meta_delegation(
        getattr(params, "meta", None),
        method="resources/read",
        body_payload=p_dict,
        pol=pol,
    )
    if del_err is not None:
        return types.ErrorData(code=-32003, message=redact_diagnostics(del_err, _protected_credentials | extra_creds))

    uri = str(getattr(params, "uri", p_dict.get("uri", "")))
    engine = _build_engine(pol)

    input_responses = getattr(params, "input_responses", None) or p_dict.get("inputResponses")
    is_retry = isinstance(input_responses, Mapping)
    if is_retry:
        if verified_del is not None:
            wait_err = await _wait_for_stdio_continuation(verified_del, pol, extra_creds)
            if wait_err is not None:
                return wait_err
        ir_dec = engine.evaluate_input_responses(
            "resources/read",
            uri or "resources/read",
            p_dict.get("inputResponses", input_responses),
            delegation=verified_del,
            extra_credentials=extra_creds,
        )
        if not ir_dec.should_forward:
            return types.ErrorData(
                code=-32003,
                message=redact_diagnostics(ir_dec.verdict.reason, _protected_credentials | extra_creds),
            )
    is_skill = uri.strip().lower().startswith("skill://")
    pinned_skill = None
    pinned_entry = None
    skill_cat_ref = None
    skill_cat_gen: int | None = None
    if is_skill:
        sk_verdict, pinned_skill, pinned_entry = engine.evaluate_skill_read(
            uri,
            is_directory=False,
            delegation=verified_del,
            extra_credentials=extra_creds,
        )
        if sk_verdict is not None:
            return types.ErrorData(
                code=-32003,
                message=redact_diagnostics(sk_verdict.reason, _protected_credentials | extra_creds),
            )
        skill_cat_ref = engine.active_skill_catalog()
        with skill_cat_ref._lock:
            skill_cat_gen = skill_cat_ref.generation

    assert _client_session is not None, "Client session not initialised"
    eff_pk = engine.effective_principal_key(delegation=verified_del)
    eff_root = verified_del.root_jti if verified_del is not None else None
    res_token = engine.task_registry.reserve_pending_ingress(principal_key=eff_pk, root_jti=eff_root)
    began_del_ingress = False
    try:
        if verified_del is not None:
            _delegation_taint_barrier.begin_ingress(verified_del.root_jti)
            began_del_ingress = True
            if is_retry:
                bv = engine.consume_delegation_budget(verified_del)
                if bv is not None:
                    return types.ErrorData(code=-32003, message=bv.reason)
        with anyio.fail_after(pol.call_timeout_s):
            raw_res = await _client_session.read_resource(
                params.uri if hasattr(params, "uri") else uri,  # type: ignore[arg-type]
                input_responses=input_responses if isinstance(input_responses, Mapping) else None,
                request_state=getattr(params, "request_state", None),
                allow_input_required=True,
            )

        is_task, _ = engine.extract_task_creation_info(raw_res)
        if is_task:
            try:
                _bound_task, canonical_env = engine.bind_task_result(
                    method="resources/read",
                    tool_name=uri,
                    args={"uri": uri},
                    request_id=req_id,
                    result=raw_res,
                    delegation=verified_del,
                    session_id=_session_id,
                    release_reservation_token=res_token,
                    extra_credentials=extra_creds,
                    return_envelope=True,
                )
                return _ExtResult.model_validate(canonical_env)
            except (TaskSecurityError, ValueError) as exc:
                return types.ErrorData(code=-32003, message=str(exc))

        if isinstance(raw_res, types.InputRequiredResult) or (
            isinstance(raw_res, Mapping) and raw_res.get("resultType") == "input_required"
        ):
            try:
                inspected_mrtr = engine.record_input_required_result(
                    "resources/read",
                    ToolCall(name=uri, args={"uri": uri}, session_id=_session_id, task=_task),
                    raw_res,
                    delegation=verified_del,
                    extra_credentials=extra_creds,
                )
                return inspected_mrtr
            except ValueError as exc:
                return types.ErrorData(code=-32003, message=str(exc))

        if is_skill:
            try:
                return engine.record_skill_read_result(
                    uri,
                    raw_res,
                    is_directory=False,
                    pinned_skill=pinned_skill,
                    pinned_entry=pinned_entry,
                    expected_catalog=skill_cat_ref,
                    expected_generation=skill_cat_gen,
                    delegation=verified_del,
                    extra_credentials=extra_creds,
                )
            except (SkillIntegrityError, ValueError) as exc:
                return types.ErrorData(
                    code=-32003,
                    message=redact_diagnostics(str(exc), _protected_credentials | extra_creds),
                )

        if hasattr(raw_res, "model_dump"):
            return engine.safe_mcp_result(raw_res, extra_credentials=extra_creds)  # type: ignore[type-var]
        return raw_res
    finally:
        engine.task_registry.release_pending_ingress_reservation(res_token)
        if began_del_ingress and verified_del is not None:
            with anyio.CancelScope(shield=True):
                await _delegation_taint_barrier.end_ingress(verified_del.root_jti)


async def handle_read_resource_directory(
    ctx: ServerRequestContext[Any],
    params: _ExtParams | None,
) -> _ExtResult | types.ErrorData:
    """Handle ``resources/directory/read`` over stdio with ``skill://`` manifest & content checks."""
    del ctx
    pol = get_active_policy()
    p_dict = _params_to_dict(params)
    verified_del, extra_creds, del_err = _verify_stdio_meta_delegation(
        getattr(params, "meta", None) if params is not None else p_dict.get("_meta"),
        method="resources/directory/read",
        body_payload=p_dict,
        pol=pol,
    )
    p_dict.pop("_meta", None)
    if del_err is not None:
        return types.ErrorData(code=-32003, message=redact_diagnostics(del_err, _protected_credentials | extra_creds))

    uri = p_dict.get("uri")
    if not isinstance(uri, str) or not uri:
        return types.ErrorData(code=-32602, message="Invalid params.uri for resources/directory/read")

    engine = _build_engine(pol)
    is_skill = uri.strip().lower().startswith("skill://")
    pinned_skill = None
    pinned_entry = None
    dir_cat_ref = None
    dir_cat_gen: int | None = None
    if is_skill:
        sk_verdict, pinned_skill, pinned_entry = engine.evaluate_skill_read(
            uri,
            is_directory=True,
            delegation=verified_del,
            extra_credentials=extra_creds,
        )
        if sk_verdict is not None:
            return types.ErrorData(
                code=-32003,
                message=redact_diagnostics(sk_verdict.reason, _protected_credentials | extra_creds),
            )
        dir_cat_ref = engine.active_skill_catalog()
        with dir_cat_ref._lock:
            dir_cat_gen = dir_cat_ref.generation

    eff_pk = engine.effective_principal_key(delegation=verified_del)
    eff_root = verified_del.root_jti if verified_del is not None else None
    res_token = engine.task_registry.reserve_pending_ingress(principal_key=eff_pk, root_jti=eff_root)
    began_del_ingress = False
    if verified_del is not None:
        _delegation_taint_barrier.begin_ingress(verified_del.root_jti)
        began_del_ingress = True

    try:
        raw = await _send_downstream_extension("resources/directory/read", p_dict, timeout_s=pol.call_timeout_s)
        if engine.is_task_shaped_payload(raw):
            return types.ErrorData(
                code=-32003,
                message="Unsupported method 'resources/directory/read' returned task-shaped payload",
            )
        if is_skill:
            try:
                inspected = engine.record_skill_read_result(
                    uri,
                    raw,
                    is_directory=True,
                    pinned_skill=pinned_skill,
                    pinned_entry=pinned_entry,
                    expected_catalog=dir_cat_ref,
                    expected_generation=dir_cat_gen,
                    delegation=verified_del,
                    extra_credentials=extra_creds,
                )
                return _ExtResult.model_validate(inspected)
            except (SkillIntegrityError, ValueError) as exc:
                return types.ErrorData(
                    code=-32003,
                    message=redact_diagnostics(str(exc), _protected_credentials | extra_creds),
                )
        return _ExtResult.model_validate(engine.redact_payload(raw, extra_credentials=extra_creds))
    finally:
        engine.task_registry.release_pending_ingress_reservation(res_token)
        if began_del_ingress and verified_del is not None:
            with anyio.CancelScope(shield=True):
                await _delegation_taint_barrier.end_ingress(verified_del.root_jti)


async def handle_tasks_list(
    ctx: ServerRequestContext[Any],
    params: _ExtParams | None,
) -> _ExtResult | types.ErrorData:
    """Handle ``tasks/list`` over stdio filtering strictly to caller-owned tasks."""
    del ctx
    pol = get_active_policy()
    p_dict = _params_to_dict(params)
    verified_del, extra_creds, del_err = _verify_stdio_meta_delegation(
        getattr(params, "meta", None) if params is not None else p_dict.get("_meta"),
        method="tasks/list",
        body_payload=p_dict,
        pol=pol,
    )
    p_dict.pop("_meta", None)
    if del_err is not None:
        return types.ErrorData(code=-32003, message=redact_diagnostics(del_err, _protected_credentials | extra_creds))

    tasks_cfg = getattr(pol, "tasks", None)
    if tasks_cfg is not None and not tasks_cfg.enabled:
        return types.ErrorData(code=-32003, message="SEP-2663 tasks extension disabled by policy")

    engine = _build_engine(pol)
    raw = await _send_downstream_extension("tasks/list", p_dict, timeout_s=pol.call_timeout_s)
    try:
        filtered = engine.filter_tasks_list_result(
            raw,
            delegation=verified_del,
            revocation_store=_delegation_revocation_store,
            extra_credentials=extra_creds,
        )
        return _ExtResult.model_validate(filtered)
    except (TaskSecurityError, ValueError) as exc:
        return types.ErrorData(code=-32003, message=str(exc))


async def handle_tasks_get(
    ctx: ServerRequestContext[Any],
    params: _ExtParams | None,
) -> _ExtResult | types.ErrorData:
    """Handle ``tasks/get`` over stdio with ownership verification and deferred Stage 1B taint."""
    del ctx
    pol = get_active_policy()
    p_dict = _params_to_dict(params)
    verified_del, extra_creds, del_err = _verify_stdio_meta_delegation(
        getattr(params, "meta", None) if params is not None else p_dict.get("_meta"),
        method="tasks/get",
        body_payload=p_dict,
        pol=pol,
    )
    p_dict.pop("_meta", None)
    if del_err is not None:
        return types.ErrorData(code=-32003, message=redact_diagnostics(del_err, _protected_credentials | extra_creds))

    task_id = p_dict.get("taskId")
    if not isinstance(task_id, str) or not task_id:
        return types.ErrorData(code=-32602, message="Invalid params.taskId for tasks/get")

    engine = _build_engine(pol)
    binding, auth_verdict = engine.authorize_task_request(
        "tasks/get",
        task_id,
        delegation=verified_del,
        revocation_store=_delegation_revocation_store,
        allow_terminal=True,
        extra_credentials=extra_creds,
    )
    if auth_verdict is not None or binding is None:
        msg = auth_verdict.reason if auth_verdict is not None else "task access denied"
        return types.ErrorData(code=-32003, message=redact_diagnostics(msg, _protected_credentials | extra_creds))

    expected_seq = binding.binding_seq
    raw = await _send_downstream_extension("tasks/get", p_dict, timeout_s=pol.call_timeout_s)
    try:
        inspected = engine.record_task_get_result(
            binding,
            raw,
            delegation=verified_del,
            extra_credentials=extra_creds,
            expected_seq=expected_seq,
            revocation_store=_delegation_revocation_store,
        )
        return _ExtResult.model_validate(inspected)
    except (SkillIntegrityError, TaskSecurityError, ValueError) as exc:
        return types.ErrorData(
            code=-32003,
            message=redact_diagnostics(str(exc), _protected_credentials | extra_creds),
        )


async def handle_tasks_update(
    ctx: ServerRequestContext[Any],
    params: _ExtParams | None,
) -> _ExtResult | types.ErrorData:
    """Handle ``tasks/update`` over stdio with ownership, round limit, Stage 0B/1A/1B, and budget order."""
    del ctx
    pol = get_active_policy()
    p_dict = _params_to_dict(params)
    verified_del, extra_creds, del_err = _verify_stdio_meta_delegation(
        getattr(params, "meta", None) if params is not None else p_dict.get("_meta"),
        method="tasks/update",
        body_payload=p_dict,
        pol=pol,
    )
    p_dict.pop("_meta", None)
    if del_err is not None:
        return types.ErrorData(code=-32003, message=redact_diagnostics(del_err, _protected_credentials | extra_creds))

    task_id = p_dict.get("taskId")
    if not isinstance(task_id, str) or not task_id:
        return types.ErrorData(code=-32602, message="Invalid params.taskId for tasks/update")
    input_responses = p_dict.get("inputResponses")
    if (
        not isinstance(input_responses, Mapping)
        or not input_responses
        or any(not isinstance(k, str) or not k or not isinstance(v, Mapping) or not v for k, v in input_responses.items())
    ):
        return types.ErrorData(
            code=-32602,
            message="params.inputResponses is required and must be a non-empty object of non-empty objects",
        )

    if verified_del is not None:
        wait_err = await _wait_for_stdio_continuation(verified_del, pol, extra_creds)
        if wait_err is not None:
            return wait_err

    engine = _build_engine(pol)
    binding, auth_verdict = engine.authorize_task_request(
        "tasks/update",
        task_id,
        delegation=verified_del,
        revocation_store=_delegation_revocation_store,
        allow_terminal=False,
        extra_credentials=extra_creds,
    )
    if auth_verdict is not None or binding is None:
        msg = auth_verdict.reason if auth_verdict is not None else "task access denied"
        return types.ErrorData(code=-32003, message=redact_diagnostics(msg, _protected_credentials | extra_creds))

    expected_seq = binding.binding_seq
    decision = engine.evaluate_tasks_update(
        binding, input_responses, policy=pol, delegation=verified_del, extra_credentials=extra_creds
    )
    if not decision.should_forward:
        return types.ErrorData(
            code=-32003,
            message=redact_diagnostics(decision.verdict.reason, _protected_credentials | extra_creds),
        )
    if verified_del is not None:
        try:
            verified_del.assert_active(revocation_store=_delegation_revocation_store)
        except DelegationError as exc:
            return types.ErrorData(code=-32003, message=f"MCP02 delegation expired or revoked: {exc}")
    tasks_cfg = getattr(pol, "tasks", None)
    max_rounds = int(getattr(tasks_cfg, "max_input_required_rounds", 5))
    ok_r, r_err = engine.task_registry.consume_input_required_round(
        binding.task_id,
        max_rounds=max_rounds,
        expected_seq=expected_seq,
        revocation_store=_delegation_revocation_store,
    )
    if not ok_r:
        return types.ErrorData(code=-32003, message=f"MCP02/SEP-2663: {r_err}")
    if verified_del is not None:
        bv = engine.consume_delegation_budget(verified_del)
        if bv is not None:
            engine.task_registry.rollback_input_required_round(
                binding.task_id, expected_seq=expected_seq
            )
            engine.emit_delegation_block_verdict(
                binding.origin_tool_name or "tasks/update",
                bv,
                verified_del,
                extra_credentials=extra_creds,
            )
            return types.ErrorData(code=-32003, message=bv.reason)

    raw = await _send_downstream_extension("tasks/update", p_dict, timeout_s=pol.call_timeout_s)
    if isinstance(raw, Mapping) and (
        "status" in raw or "resultType" in raw or "task" in raw or "inputRequests" in raw
    ):
        try:
            inspected = engine.record_task_get_result(
                binding,
                raw,
                delegation=verified_del,
                extra_credentials=extra_creds,
                expected_seq=expected_seq,
                revocation_store=_delegation_revocation_store,
            )
            return _ExtResult.model_validate(inspected)
        except (SkillIntegrityError, TaskSecurityError, ValueError) as exc:
            return types.ErrorData(code=-32003, message=str(exc))
    if not engine.task_registry.has_matching_binding(
        binding.task_id, expected_seq, revocation_store=_delegation_revocation_store
    ):
        return types.ErrorData(code=-32003, message="Stale, cancelled, revoked, or expired task binding for tasks/update")
    return _ExtResult.model_validate(engine.redact_payload(raw, extra_credentials=extra_creds))


async def handle_tasks_cancel(
    ctx: ServerRequestContext[Any],
    params: _ExtParams | None,
) -> _ExtResult | types.ErrorData:
    """Handle ``tasks/cancel`` over stdio with ownership verification and pending ingress cleanup."""
    del ctx
    pol = get_active_policy()
    p_dict = _params_to_dict(params)
    verified_del, extra_creds, del_err = _verify_stdio_meta_delegation(
        getattr(params, "meta", None) if params is not None else p_dict.get("_meta"),
        method="tasks/cancel",
        body_payload=p_dict,
        pol=pol,
    )
    p_dict.pop("_meta", None)
    if del_err is not None:
        return types.ErrorData(code=-32003, message=redact_diagnostics(del_err, _protected_credentials | extra_creds))

    task_id = p_dict.get("taskId")
    if not isinstance(task_id, str) or not task_id:
        return types.ErrorData(code=-32602, message="Invalid params.taskId for tasks/cancel")

    engine = _build_engine(pol)
    binding, auth_verdict = engine.authorize_task_request(
        "tasks/cancel",
        task_id,
        delegation=verified_del,
        revocation_store=_delegation_revocation_store,
        allow_terminal=False,
        extra_credentials=extra_creds,
    )
    if auth_verdict is not None or binding is None:
        msg = auth_verdict.reason if auth_verdict is not None else "task access denied"
        return types.ErrorData(code=-32003, message=redact_diagnostics(msg, _protected_credentials | extra_creds))

    expected_seq = binding.binding_seq
    raw = await _send_downstream_extension("tasks/cancel", p_dict, timeout_s=pol.call_timeout_s)
    try:
        inspected = engine.record_task_cancel_result(
            binding,
            raw,
            delegation=verified_del,
            extra_credentials=extra_creds,
            expected_seq=expected_seq,
            revocation_store=_delegation_revocation_store,
        )
        return _ExtResult.model_validate(inspected)
    except (TaskSecurityError, ValueError) as exc:
        return types.ErrorData(
            code=-32003,
            message=redact_diagnostics(str(exc), _protected_credentials | extra_creds),
        )


async def handle_notifications_cancelled(
    ctx: ServerRequestContext[Any],
    params: _ExtNotifyParams | None,
) -> None:
    """Reject deprecated ``notifications/cancelled`` targeting an active bound SEP-2663 task."""
    del ctx
    engine = _build_engine()
    p_dict = _params_to_dict(params)
    verdict = engine.check_deprecated_cancelled(
        p_dict,
        principal_key=f"stdio:{_session_id}",
        session_id=_session_id,
    )
    if verdict is not None:
        raise ValueError(verdict.reason)


def _register_extension_handlers(server: Server[Any]) -> None:
    """Register SEP-2640 skills and SEP-2663 tasks handlers on a low-level MCP Server."""
    server.add_request_handler("skills/list", _ExtParams, handle_skills_list)
    server.add_request_handler("skills/get", _ExtParams, handle_skills_get)
    server.add_request_handler("resources/read", types.ReadResourceRequestParams, handle_read_resource)
    server.add_request_handler("resources/directory/read", _ExtParams, handle_read_resource_directory)
    server.add_request_handler("tasks/list", _ExtParams, handle_tasks_list)
    server.add_request_handler("tasks/get", _ExtParams, handle_tasks_get)
    server.add_request_handler("tasks/update", _ExtParams, handle_tasks_update)
    server.add_request_handler("tasks/cancel", _ExtParams, handle_tasks_cancel)
    server.add_notification_handler("notifications/cancelled", _ExtNotifyParams, handle_notifications_cancelled)


def resolve_downstream_command(command: list[str]) -> list[str]:
    """Resolve downstream command[0] explicitly.

    - Bare 'python' or 'python3' resolves to sys.executable.
    - Windows launcher names select the native Docker executable or npx batch file.
    - Other bare names resolve via shutil.which on the gateway's own PATH.
    - Non-bare names are verified via shutil.which or direct file existence.
    - If unresolvable, raises FileNotFoundError.
    """
    if not command:
        raise FileNotFoundError("Downstream command is empty")

    cmd0 = command[0]
    is_bare = Path(cmd0).name == cmd0 and "/" not in cmd0 and "\\" not in cmd0

    if cmd0.lower() in ("python", "python3", "python.exe", "python3.exe"):
        resolved = sys.executable
    elif is_bare:
        launcher = cmd0
        if sys.platform == "win32":
            launcher = {"docker": "docker.exe", "npx": "npx.cmd"}.get(cmd0.lower(), cmd0)
        resolved = shutil.which(launcher)
    else:
        resolved = shutil.which(cmd0) or (cmd0 if Path(cmd0).exists() else None)

    if not resolved:
        raise FileNotFoundError(f"unresolvable downstream executable: {cmd0}")

    return [resolved, *command[1:]]


def get_downstream_env(
    downstream_env: dict[str, str], *, passthrough: dict[str, str] | None = None
) -> dict[str, str]:
    """Merge policy-defined environment variables with the required inherited set.

    The child must always receive PATH, SYSTEMROOT, TEMP, TMP, USERPROFILE,
    APPDATA, LOCALAPPDATA, HOME and PYTHONPATH (if set). The opt-in allowlist
    adds named parent variables, and explicit policy overrides take precedence.
    """
    required_keys = (
        "PATH",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "HOME",
    )
    env: dict[str, str] = {}

    # Inherit additional safe platform environment variables if set
    other_safe_keys = ("PATHEXT", "SYSTEMDRIVE", "COMSPEC", "WINDIR", "PROGRAMDATA", "PYTHONHOME")
    for k in other_safe_keys:
        if k in os.environ:
            env[k] = os.environ[k]

    # Required keys must always be present in the child's environment
    for k in required_keys:
        if k in os.environ:
            env[k] = os.environ[k]
        elif k == "HOME":
            env[k] = os.environ.get("USERPROFILE", "")
        elif k == "USERPROFILE":
            env[k] = os.environ.get("HOME", "")
        else:
            env[k] = ""

    # PYTHONPATH (if set in parent environment)
    if "PYTHONPATH" in os.environ:
        env["PYTHONPATH"] = os.environ["PYTHONPATH"]

    # Policy values take precedence over inherited values, including on Windows.
    env.update(opted_in_environment() if passthrough is None else passthrough)
    if os.name == "nt":
        downstream_env = {key.upper(): value for key, value in downstream_env.items()}
    env.update(downstream_env)
    sdk_defaults = get_default_environment()
    for name in checkpoint_secret_env_names():
        if name in sdk_defaults:
            env[name] = ""  # Explicitly mask values the SDK would otherwise re-inherit.
        else:
            env.pop(name, None)
    return env


async def _process_stdio_task_notification(
    method: str,
    params_obj: Any,
) -> dict[str, Any] | None:
    """Route downstream ``notifications/tasks/*`` through authenticated owner context and sink."""
    if not isinstance(params_obj, Mapping):
        return None
    task_sub = params_obj.get("task") if isinstance(params_obj.get("task"), Mapping) else params_obj
    task_id = task_sub.get("taskId", params_obj.get("taskId"))
    engine = _build_engine()
    owner = engine.task_registry.get_active_binding_owner(
        task_id,
        session_id=_session_id,
        principal_key=f"stdio:{_session_id}",
        revocation_store=_delegation_revocation_store,
    )
    if owner is None:
        return None
    extra_creds = _protected_credentials | owner.bound_credentials
    payload = {"jsonrpc": "2.0", "method": method, "params": dict(params_obj)}
    try:
        inspected = engine.record_task_notification(
            payload,
            principal_key=owner.principal_key,
            sub=owner.sub,
            root_jti=owner.root_jti,
            revocation_store=_delegation_revocation_store,
            extra_credentials=extra_creds,
        )
    except Exception as exc:
        log.warning(
            "Dropped downstream task notification %s fail-closed: %s",
            method,
            redact_diagnostics(str(exc), extra_creds),
        )
        return None
    if inspected is not None and _task_notification_sink is not None:
        out = _task_notification_sink(inspected)
        if inspect.isawaitable(out):
            await out
    return inspected


async def _on_downstream_message(message: Any) -> dict[str, Any] | None:
    """Handle downstream server notifications (list_changed & task status) on stdio."""
    global _legacy_catalog_revision
    if isinstance(message, types.ServerNotification):
        # The client can provide a concrete notification or a root-model wrapper.
        root = getattr(message, "root", message)
        if isinstance(root, types.ToolListChangedNotification):
            if _reviewed_engine is None:
                _legacy_catalog_revision += 1
            _build_engine().on_tools_list_changed()
            return None
        if isinstance(root, types.TaskStatusNotification):
            params_dict = root.params.model_dump(mode="json", by_alias=True, exclude_none=True)
            return await _process_stdio_task_notification("notifications/tasks/status", params_dict)
        raw_method = getattr(root, "method", None)
        if isinstance(raw_method, str) and raw_method.startswith("notifications/tasks/"):
            raw_params = getattr(root, "params", None)
            p_dict = (
                raw_params.model_dump(mode="json", by_alias=True, exclude_none=True)
                if hasattr(raw_params, "model_dump")
                else (dict(raw_params) if isinstance(raw_params, Mapping) else {})
            )
            return await _process_stdio_task_notification(raw_method, p_dict)
    elif isinstance(message, Mapping):
        m = message.get("method")
        if isinstance(m, str) and m.startswith("notifications/tasks/"):
            return await _process_stdio_task_notification(m, message.get("params"))
    return None


async def _on_skills_list_changed_binding(_params: _ExtNotifyParams) -> None:
    """Strip inline payloads from ``notifications/skills/list_changed`` and mark skill catalog dirty."""
    _build_engine().on_skills_list_changed()


@asynccontextmanager
async def downstream_client(
    params: StdioServerParameters, credentials: frozenset[str]
) -> AsyncIterator[ClientSession]:
    """Open a downstream MCP session without exposing authenticated child stderr."""
    errlog = open(os.devnull, "w", encoding="utf-8") if credentials else nullcontext()
    with errlog as discard:
        options = {"errlog": discard} if discard is not None else {}
        async with stdio_client(params, **options) as (read, write):
            async with ClientSession(
                read,
                write,
                message_handler=_on_downstream_message,
                notification_bindings=[
                    NotificationBinding(
                        method="notifications/skills/list_changed",
                        params_type=_ExtNotifyParams,
                        handler=_on_skills_list_changed_binding,
                    ),
                ],
            ) as session:
                yield session


# ---------------------------------------------------------------------------
# Gateway entry point
# ---------------------------------------------------------------------------

def _resolve_audit_chain_enabled(policy: Policy) -> bool:
    """Return whether companion SHA-256 audit chaining should be enabled."""
    cli_override = getattr(policy, "_cli_audit_chain", None)
    if cli_override is False:
        return False
    env_override = config.get_audit_chain_env()
    if env_override is False:
        return False
    if cli_override is True:
        return True
    return bool(policy.audit_chain or env_override is True)


def _build_proxy_audit_writer(audit_path: Path, policy: Policy) -> AuditChainWriter | None:
    """Create the proxy AuditChainWriter, tolerating pre-existing unchained local logs when opt-in is implicit."""
    audit_chain_enabled = _resolve_audit_chain_enabled(policy)
    try:
        return _gateway_audit_writer(audit_path, audit_chain=audit_chain_enabled)
    except ValueError as exc:
        explicit_policy_or_cli = bool(policy.audit_chain or getattr(policy, "_cli_audit_chain", None) is True)
        checkpoint_configured = bool(os.getenv(config.CHECKPOINT_STORE_PATH_ENV))
        if not explicit_policy_or_cli and not checkpoint_configured:
            log.warning(
                "Disabling companion audit chaining for existing unchained/incompatible event log (%s): %s",
                audit_path,
                exc,
            )
            return None
        raise


def _gateway_audit_writer(audit_path: Path, *, audit_chain: bool) -> AuditChainWriter | None:
    """Build the opt-in gateway writer and external checkpoint publisher."""
    store_path = os.getenv(config.CHECKPOINT_STORE_PATH_ENV)
    webhook_url = os.getenv(config.CHECKPOINT_WEBHOOK_URL_ENV)
    if not store_path:
        if webhook_url:
            raise ValueError("checkpoint webhook requires a checkpoint store path")
        return AuditChainWriter(audit_path) if audit_chain else None

    from tripwire.checkpoints import (
        DEFAULT_LOG_ID, CheckpointPublisher, FileCheckpointStore, WebhookCheckpointSink, load_private_key,
    )

    try:
        interval = int(os.getenv(config.CHECKPOINT_INTERVAL_EVENTS_ENV, "100"))
    except ValueError:
        raise ValueError("checkpoint interval must be a positive integer") from None
    private_path = os.getenv(config.CHECKPOINT_PRIVATE_KEY_PATH_ENV)
    key = load_private_key(Path(private_path) if private_path else None)
    webhook = None
    if webhook_url:
        token_name = os.getenv(config.CHECKPOINT_WEBHOOK_TOKEN_NAME_ENV)
        token = os.getenv(token_name or config.CHECKPOINT_WEBHOOK_TOKEN_ENV)
        if token_name and not token:
            raise ValueError("checkpoint webhook token environment variable is empty or missing")
        webhook = WebhookCheckpointSink(
            webhook_url,
            bearer_token=token,
            allow_insecure_localhost=os.getenv(config.CHECKPOINT_ALLOW_INSECURE_LOCALHOST_ENV) == "1",
        )
    publisher = CheckpointPublisher(
        FileCheckpointStore(Path(store_path)), key,
        log_id=os.getenv(config.CHECKPOINT_LOG_ID_ENV, DEFAULT_LOG_ID), webhook=webhook,
    )

    def close_webhook() -> None:
        if webhook is not None:
            webhook.close()
            log.info("Checkpoint webhook delivery outcomes %s", webhook.delivery_status)

    return AuditChainWriter(
        audit_path, checkpoint_callback=publisher.publish, checkpoint_interval_events=interval,
        checkpoint_close=close_webhook if webhook is not None else None,
    )


async def run_gateway(policy: Policy, behavior_activation: BehaviorPolicyActivation | None = None) -> None:
    """Start TripWire in Gateway mode using the specified Policy."""
    global _client_session, _session_id, _scenario_id, _task
    global _current_policy, _is_gateway_mode, _cached_real_tools, _cached_decoy_tools, _advertised_tool_names
    global _tool_manifest_registry, _skill_catalog, _task_registry, _audit_chain, _protected_credentials
    global _delegation_root_public_key, _delegation_revocation_store
    global _delegation_taint_ledger, _delegation_budget, _delegation_replay_cache
    global _reviewed_engine, _reviewed_call_lock

    if behavior_activation is not None and behavior_activation.single_server_id is None:
        raise ValueError("Stdio requires a single-server behavioral policy binding")
    _current_policy = policy
    _is_gateway_mode = True
    _cached_real_tools = None
    _cached_decoy_tools = None
    _advertised_tool_names = None
    _tool_manifest_registry = ToolManifestRegistry()
    _skill_catalog = SharedSkillCatalogState()
    tasks_pol = getattr(policy, "tasks", None)
    _task_registry = TaskRegistry(
        max_active_tasks=getattr(tasks_pol, "max_active_tasks", 256),
        max_tasks_per_principal=getattr(tasks_pol, "max_tasks_per_principal", 32),
        max_task_ttl_s=getattr(tasks_pol, "max_task_ttl_s", 300.0),
    )
    _delegation_root_public_key = None
    _delegation_revocation_store = None
    _delegation_taint_ledger = RootChainTaintLedger()
    _delegation_budget = DelegationBudgetTracker()
    _delegation_replay_cache = ProofReplayCache()

    log_context = ExitStack()
    try:
        if policy.events_path:
            p = Path(policy.events_path).resolve()
            p.parent.mkdir(parents=True, exist_ok=True)
            config.EVENTS_LOG_PATH = p

        del_cfg = getattr(policy, "delegation", None)
        if del_cfg is not None and del_cfg.enabled:
            if not del_cfg.root_public_key_path:
                raise ValueError("Delegation enabled without root_public_key_path")
            _delegation_root_public_key = load_public_key(del_cfg.root_public_key_path)
            if not del_cfg.audience:
                raise ValueError("Delegation enabled without canonical audience")
            del_cfg.audience = canonicalize_audience(del_cfg.audience)
            _delegation_revocation_store = RevocationStore(del_cfg.revocations_path)
            _delegation_revocation_store.register_callback(_task_registry.invalidate_by_jti)

        _audit_chain = _build_proxy_audit_writer(config.EVENTS_LOG_PATH, policy)
        _protected_credentials = passthrough_credentials(policy.downstream_env) | checkpoint_credentials()
        log_context.enter_context(_redact_gateway_logs(_protected_credentials))

        _session_id = os.getenv("TRIPWIRE_SESSION_ID") or str(uuid.uuid4())
        _scenario_id = os.getenv("TRIPWIRE_SCENARIO_ID", "")
        _task = os.getenv("TRIPWIRE_TASK", "")
        if behavior_activation is not None:
            _reviewed_engine = _build_engine(policy, behavior_activation=behavior_activation)
            _reviewed_call_lock = anyio.Lock()

        # Pre-load ML model at startup if ML enabled
        if policy.ml_scope != "off":
            try:
                from detect.ml import _load_bundle
                _load_bundle()
                log.info("ML model pre-loaded at startup")
            except Exception as exc:
                log.warning("ML model pre-loading at startup failed: %s", exc)

        server = Server(
            "tripwire-gateway",
            version="0.1.0",
            on_list_tools=handle_list_tools,
            on_call_tool=handle_call_tool,
        )
        _register_extension_handlers(server)
        init_options = server.create_initialization_options()

        resolved_command = resolve_downstream_command(policy.downstream_command)

        downstream_cwd: str | None = (
            str(policy.downstream_cwd) if policy.downstream_cwd is not None else None
        )

        server_params = StdioServerParameters(
            command=resolved_command[0],
            args=resolved_command[1:],
            cwd=downstream_cwd,
            env=get_downstream_env(policy.downstream_env),
        )

        log.info("Starting gateway downstream process")

        async with downstream_client(server_params, _protected_credentials) as session:
            with anyio.fail_after(policy.startup_timeout_s):
                await session.initialize()
                _client_session = session

                if _reviewed_engine is None:
                    legacy_revision = _legacy_catalog_revision
                    real_tools = _register_and_filter_tools(await _get_real_tools(), policy, startup=True)
                    _publish_legacy_catalog(legacy_revision)
                else:
                    await _refresh_reviewed_catalog(session, _reviewed_engine, startup=True)
                    real_tools = _reviewed_engine.cached_real_tools or []
                _cached_real_tools = real_tools
            real_names = {t.name for t in real_tools}
            decoy_names = {d["name"] for d in policy.decoys}
            _advertised_tool_names = real_names | decoy_names
            await _get_decoy_tools(policy)

            log.info("Connected to downstream server (%d real tools)", len(real_tools))

            async with stdio_server() as (server_read, server_write):
                log.info("Gateway ready — serving client on stdio")
                await server.run(server_read, server_write, init_options)
    finally:
        try:
            if _audit_chain is not None:
                with anyio.CancelScope(shield=True):
                    await anyio.to_thread.run_sync(_audit_chain.close)
        finally:
            log_context.close()
            _current_policy = None
            _is_gateway_mode = False
            _client_session = None
            _cached_real_tools = None
            _cached_decoy_tools = None
            _advertised_tool_names = None
            _tool_manifest_registry = ToolManifestRegistry()
            _skill_catalog = SharedSkillCatalogState()
            _task_registry = TaskRegistry()
            _audit_chain = None
            _protected_credentials = frozenset()
            _delegation_root_public_key = None
            _delegation_revocation_store = None
            _reviewed_engine = None
            _reviewed_call_lock = None


# ---------------------------------------------------------------------------
# Legacy Proxy entry point (backwards compatibility)
# ---------------------------------------------------------------------------

async def run_proxy() -> None:
    """Start the TripWire proxy as before (legacy sandbox path)."""
    global _client_session, _session_id, _scenario_id, _task
    global _current_policy, _is_gateway_mode, _cached_real_tools, _cached_decoy_tools, _advertised_tool_names
    global _tool_manifest_registry, _skill_catalog, _task_registry, _audit_chain, _protected_credentials

    config.ensure_directories()

    _current_policy = policy_from_config()
    _is_gateway_mode = False
    _cached_real_tools = None
    _cached_decoy_tools = None
    _advertised_tool_names = None
    _tool_manifest_registry = ToolManifestRegistry()
    _skill_catalog = SharedSkillCatalogState()
    _task_registry = TaskRegistry()

    log_context = ExitStack()
    try:
        _audit_chain = _build_proxy_audit_writer(config.EVENTS_LOG_PATH, _current_policy)
        _protected_credentials = passthrough_credentials({}) | checkpoint_credentials()
        log_context.enter_context(_redact_gateway_logs(_protected_credentials))
        _session_id = os.getenv("TRIPWIRE_SESSION_ID") or str(uuid.uuid4())
        _scenario_id = os.getenv("TRIPWIRE_SCENARIO_ID", "")
        _task = os.getenv("TRIPWIRE_TASK", "")

        if config.ML_ENABLED:
            try:
                from detect.ml import _load_bundle
                _load_bundle()
                log.info("ML model pre-loaded at startup")
            except Exception as exc:
                log.warning("ML model pre-loading at startup failed: %s", exc)

        server = Server(
            "tripwire-proxy",
            version="0.1.0",
            on_list_tools=handle_list_tools,
            on_call_tool=handle_call_tool,
        )
        _register_extension_handlers(server)
        init_options = server.create_initialization_options()

        server_params = StdioServerParameters(
            command=config.TOOLS_SERVER_HOST if config.TOOLS_SERVER_HOST != "127.0.0.1" else sys.executable,
            args=["tools_server.py"],
            cwd=str(config.BASE_DIR),
            env=get_downstream_env({
                name: os.environ[name]
                for name in ("SANDBOX_FILES_DIR", "SANDBOX_HTML_DIR", "OUTBOX_PATH")
                if name in os.environ
            }),
        )

        log.info(
            "Starting proxy: server_cmd=%s %s",
            server_params.command,
            " ".join(server_params.args),
        )

        async with downstream_client(server_params, _protected_credentials) as session:
            await session.initialize()
            _client_session = session

            legacy_revision = _legacy_catalog_revision
            real_tools = await _get_real_tools()
            real_tools = _register_and_filter_tools(real_tools, _current_policy, startup=True)
            _publish_legacy_catalog(legacy_revision)
            _cached_real_tools = real_tools
            real_names = {t.name for t in real_tools}
            decoy_names = {d["name"] for d in _current_policy.decoys}
            _advertised_tool_names = real_names | decoy_names
            await _get_decoy_tools(_current_policy)

            log.info("Connected to tools_server (%d real tools)", len(real_tools))

            async with stdio_server() as (server_read, server_write):
                log.info("Proxy ready — serving agent on stdio")
                await server.run(server_read, server_write, init_options)
    finally:
        try:
            if _audit_chain is not None:
                with anyio.CancelScope(shield=True):
                    await anyio.to_thread.run_sync(_audit_chain.close)
        finally:
            log_context.close()
            _current_policy = None
            _is_gateway_mode = False
            _client_session = None
            _cached_real_tools = None
            _cached_decoy_tools = None
            _advertised_tool_names = None
            _tool_manifest_registry = ToolManifestRegistry()
            _skill_catalog = SharedSkillCatalogState()
            _task_registry = TaskRegistry()
            _audit_chain = None
            _protected_credentials = frozenset()
            _delegation_root_public_key = None
            _delegation_revocation_store = None


def main() -> None:
    """CLI entry point for legacy proxy."""
    anyio.run(run_proxy)


if __name__ == "__main__":
    main()
