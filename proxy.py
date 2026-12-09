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
import json
import logging
import os
from pathlib import Path
import shutil
import sys
from typing import Any, AsyncIterator, Iterator, TypeVar
import urllib.parse
import uuid

import anyio
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import mcp.types as types

from mcp import ClientSession, StdioServerParameters, stdio_client
from mcp.client.stdio import get_default_environment
from mcp.server.lowlevel.server import Server
from mcp.server.context import ServerRequestContext
from mcp.server.stdio import stdio_server

import config
from models import ToolCall, ToolResult, Verdict
from detect.decoys import generate_decoy_tools, is_decoy
from detect.rules import check_rules
from logger import emit as emit_event
from tripwire.audit_chain import AuditChainWriter
from tripwire.delegation import (
    DelegationBudgetTracker,
    DelegationError,
    ProofReplayCache,
    RevocationStore,
    RootChainTaintLedger,
    RootIngressBarrier,
    VerifiedDelegation,
    canonicalize_audience,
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
    policy_from_config,
    tool_definition_dict as _tool_definition_dict,
)
from tripwire.policy import Policy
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
_client_session: ClientSession | None = None
_cached_real_tools: list[types.Tool] | None = None
_cached_decoy_tools: list[types.Tool] | None = None
_tool_manifest_registry = ToolManifestRegistry()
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
_Response = TypeVar("_Response", types.ListToolsResult, types.CallToolResult)


def emit(event: dict[str, Any], *, extra_credentials: frozenset[str] = frozenset()) -> None:
    """Emit gateway events using the shared writer's redaction boundary."""
    creds = _protected_credentials | extra_credentials if extra_credentials else _protected_credentials
    emit_event(event, audit_chain=_audit_chain, credentials=creds)


def _build_engine(policy: Policy | None = None) -> SessionEngine:
    """Create a SessionEngine bound to current module-level proxy state and hooks."""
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
        manifest_registry=_tool_manifest_registry,
        histories=_session_histories,
        cached_real_tools=_cached_real_tools,
        cached_decoy_tools=_cached_decoy_tools,
        advertised_tool_names=_advertised_tool_names,
        taint_ledger=_delegation_taint_ledger,
        delegation_budget=_delegation_budget,
    )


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


async def list_downstream_tools(session: ClientSession) -> list[types.Tool]:
    """Collect every page of the downstream MCP tool catalog."""
    result = await session.list_tools()
    tools = list(result.tools)
    seen: set[str] = set()
    while result.next_cursor is not None:
        cursor = result.next_cursor
        if cursor in seen:
            raise ValueError("Downstream tools/list repeated a pagination cursor")
        seen.add(cursor)
        result = await session.list_tools(params=types.PaginatedRequestParams(cursor=cursor))
        tools.extend(result.tools)
    return tools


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
) -> types.ListToolsResult:
    """Handle ``tools/list``: return real tools + injected decoys."""
    global _cached_real_tools, _cached_decoy_tools, _advertised_tool_names
    pol = get_active_policy()
    # Refresh the catalog so mutations are compared with the pinned definitions.
    if _client_session is not None:
        try:
            real_tools = await list_downstream_tools(_client_session)
        except Exception:
            if _protected_credentials:
                raise RuntimeError("Downstream tool listing failed") from None
            raise
    else:
        real_tools = await _get_real_tools()

    engine = _build_engine(pol)
    merged = engine.process_tools_list(
        real_tools,
        policy=pol,
        emit_audit=True,
        decoy_tools_override=_cached_decoy_tools,
    )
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
    extra_credentials: frozenset[str] = frozenset(),
) -> Verdict | ToolResult:
    """Evaluate a tool call against the detection pipeline and optionally forward.

    Matches docs/dev/INTERFACES.md:
        async def handle_call(call: ToolCall, history) -> Verdict | ToolResult
        #   rules first; if allow -> ml; if still allow -> forward to real server

    Args:
        call: The tool call request to evaluate.
        history: Prior call history for ML context (optional).
        policy: Active runtime policy (optional, defaults to active policy).

    Returns:
        A Verdict if blocked or alerted, or ToolResult from downstream server if allowed.
    """
    pol = policy or get_active_policy()
    engine = _build_engine(pol)
    if delegation is not None and engine.is_outbound_capable_call(call.name, call.args):
        try:
            await _delegation_taint_barrier.wait_for_ingress(
                delegation.root_jti,
                timeout=float(pol.call_timeout_s),
            )
        except TimeoutError:
            return Verdict(
                action="block",
                detector="none",
                reason="timed out waiting for in-flight root ingress classification",
                score=0.0,
            )

    if delegation is not None:
        try:
            delegation.assert_active(revocation_store=_delegation_revocation_store)
        except DelegationError as exc:
            return Verdict(
                action="block",
                detector="policy",
                reason=f"MCP02 delegation expired or revoked before dispatch: {exc}",
                score=1.0,
            )

    decision = engine.evaluate_call(
        call,
        history=history,
        policy=pol,
        delegation=delegation,
        consume_delegation_budget=False,
        extra_credentials=extra_credentials,
    )
    if not decision.should_forward:
        return decision.verdict

    if delegation is not None:
        try:
            delegation.assert_active(revocation_store=_delegation_revocation_store)
        except DelegationError as exc:
            return Verdict(
                action="block",
                detector="policy",
                reason=f"MCP02 delegation expired or revoked before dispatch: {exc}",
                score=1.0,
            )
        budget_verdict = engine.consume_delegation_budget(delegation)
        if budget_verdict is not None:
            engine.emit_delegation_block_verdict(
                call.name,
                budget_verdict,
                delegation,
                extra_credentials=extra_credentials,
            )
            return budget_verdict

    # ── Forward to real server ──────────────────────────────────────
    log.info("ALLOW %s → forwarding to downstream server", call.name)
    assert _client_session is not None, "Client session not initialised"

    began_ingress = False
    if delegation is not None and engine.is_ingress_capable_tool(call.name):
        _delegation_taint_barrier.begin_ingress(delegation.root_jti)
        began_ingress = True

    try:
        try:
            with anyio.fail_after(pol.call_timeout_s):
                raw_result = await _client_session.call_tool(call.name, call.args)
        except TimeoutError:
            return types.CallToolResult(
                content=[
                    types.TextContent(
                        type="text",
                        text=f"Error: downstream tool call timed out after {pol.call_timeout_s}s",
                    )
                ],
                is_error=True,
            )
        except Exception:
            if _protected_credentials or extra_credentials:
                raise RuntimeError("Downstream tool call failed") from None
            raise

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
        return result
    finally:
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
                    body_digest = hashlib.sha256(
                        json.dumps(
                            {"name": tool_name, "arguments": tool_args},
                            sort_keys=True,
                            separators=(",", ":"),
                            ensure_ascii=False,
                        ).encode("utf-8")
                    ).hexdigest()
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

        if delegation_err is not None:
            safe_reason = redact_diagnostics(delegation_err, _protected_credentials | extra_creds)
            emit(
                {
                    "session_id": _session_id,
                    "scenario_id": _scenario_id,
                    "type": "tool_call",
                    "tool": call.name,
                    "args": call.args,
                    "protected": True,
                },
                extra_credentials=extra_creds,
            )
            emit(
                {
                    "session_id": _session_id,
                    "scenario_id": _scenario_id,
                    "type": "verdict",
                    "tool": call.name,
                    "protected": True,
                    "verdict": {
                        "action": "block",
                        "detector": "policy",
                        "reason": safe_reason,
                        "score": 1.0,
                    },
                },
                extra_credentials=extra_creds,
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

    session_history = _session_histories.setdefault(_session_id, [])
    result = await handle_call(
        call,
        session_history,
        pol,
        delegation=verified_del,
        extra_credentials=extra_creds,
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


@asynccontextmanager
async def downstream_client(
    params: StdioServerParameters, credentials: frozenset[str]
) -> AsyncIterator[ClientSession]:
    """Open a downstream MCP session without exposing authenticated child stderr."""
    errlog = open(os.devnull, "w", encoding="utf-8") if credentials else nullcontext()
    with errlog as discard:
        options = {"errlog": discard} if discard is not None else {}
        async with stdio_client(params, **options) as (read, write):
            async with ClientSession(read, write) as session:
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


async def run_gateway(policy: Policy) -> None:
    """Start TripWire in Gateway mode using the specified Policy."""
    global _client_session, _session_id, _scenario_id, _task
    global _current_policy, _is_gateway_mode, _cached_real_tools, _cached_decoy_tools, _advertised_tool_names
    global _tool_manifest_registry, _audit_chain, _protected_credentials
    global _delegation_root_public_key, _delegation_revocation_store
    global _delegation_taint_ledger, _delegation_budget, _delegation_replay_cache

    _current_policy = policy
    _is_gateway_mode = True
    _cached_real_tools = None
    _cached_decoy_tools = None
    _advertised_tool_names = None
    _tool_manifest_registry = ToolManifestRegistry()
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

        _audit_chain = _build_proxy_audit_writer(config.EVENTS_LOG_PATH, policy)
        _protected_credentials = passthrough_credentials(policy.downstream_env) | checkpoint_credentials()
        log_context.enter_context(_redact_gateway_logs(_protected_credentials))

        _session_id = os.getenv("TRIPWIRE_SESSION_ID") or str(uuid.uuid4())
        _scenario_id = os.getenv("TRIPWIRE_SCENARIO_ID", "")
        _task = os.getenv("TRIPWIRE_TASK", "")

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

                # Verify downstream tools and check for decoy collision immediately
                real_tools = await _get_real_tools()
                real_tools = _register_and_filter_tools(real_tools, policy, startup=True)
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
            _audit_chain = None
            _protected_credentials = frozenset()
            _delegation_root_public_key = None
            _delegation_revocation_store = None


# ---------------------------------------------------------------------------
# Legacy Proxy entry point (backwards compatibility)
# ---------------------------------------------------------------------------

async def run_proxy() -> None:
    """Start the TripWire proxy as before (legacy sandbox path)."""
    global _client_session, _session_id, _scenario_id, _task
    global _current_policy, _is_gateway_mode, _cached_real_tools, _cached_decoy_tools, _advertised_tool_names
    global _tool_manifest_registry, _audit_chain, _protected_credentials

    config.ensure_directories()

    _current_policy = policy_from_config()
    _is_gateway_mode = False
    _cached_real_tools = None
    _cached_decoy_tools = None
    _advertised_tool_names = None
    _tool_manifest_registry = ToolManifestRegistry()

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

            real_tools = await _get_real_tools()
            real_tools = _register_and_filter_tools(real_tools, _current_policy, startup=True)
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
            _audit_chain = None
            _protected_credentials = frozenset()
            _delegation_root_public_key = None
            _delegation_revocation_store = None


def main() -> None:
    """CLI entry point for legacy proxy."""
    anyio.run(run_proxy)


if __name__ == "__main__":
    main()
