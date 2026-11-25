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
import json
import logging
import os
from pathlib import Path
import shutil
import sys
from typing import Any
import urllib.parse
import uuid

import anyio
import mcp.types as types

from mcp import ClientSession, StdioServerParameters, stdio_client
from mcp.server.lowlevel.server import Server
from mcp.server.context import ServerRequestContext
from mcp.server.stdio import stdio_server

import config
from models import ToolCall, ToolResult, Verdict
from detect.decoys import generate_decoy_tools, is_decoy
from detect.rules import check_rules
from logger import emit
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
MAX_ARGUMENT_BYTES: int = 256 * 1024  # 262,144 bytes (256 KiB)

_current_policy: Policy | None = None
_is_gateway_mode: bool = False
_advertised_tool_names: set[str] | None = None
_client_session: ClientSession | None = None
_cached_real_tools: list[types.Tool] | None = None
_cached_decoy_tools: list[types.Tool] | None = None
_tool_manifest_registry = ToolManifestRegistry()


def _tool_definition_dict(tool: types.Tool) -> dict[str, Any]:
    """Serialize an MCP SDK tool using its wire-format field aliases."""
    if hasattr(tool, "model_dump"):
        return tool.model_dump(by_alias=True, exclude_none=True)
    return tool.dict(by_alias=True, exclude_none=True)


def _register_and_sanitize_tools(
    tools: list[types.Tool], *, quarantine_poisoned: bool = False
) -> list[types.Tool]:
    """Pin downstream definitions and return sanitized MCP tool models."""
    definitions = [_tool_definition_dict(tool) for tool in tools]
    _tool_manifest_registry.register_or_verify(
        definitions, quarantine_poisoned=quarantine_poisoned
    )
    sanitized_tools: list[types.Tool] = []
    for tool, definition in zip(tools, definitions):
        sanitized_description = definition.get("description")
        if sanitized_description != tool.description:
            sanitized_tools.append(tool.model_copy(update={"description": sanitized_description}))
        else:
            sanitized_tools.append(tool)
    return sanitized_tools


def policy_from_config() -> Policy:
    """Build a runtime Policy object from current module-level config values."""
    from detect.decoys import _DECOY_DEFINITIONS

    return Policy(
        mode=config.MODE,
        ml_scope="known" if config.ML_ENABLED else "off",
        downstream_command=[
            config.TOOLS_SERVER_HOST if config.TOOLS_SERVER_HOST != "127.0.0.1" else sys.executable,
            "tools_server.py",
        ],
        downstream_env={},
        decoys=[
            {
                "name": name,
                "description": _DECOY_DEFINITIONS[name]["description"],
            }
            for name in sorted(config.DECOY_TOOL_NAMES)
        ],
        canaries=list(config.CANARY_TOKENS),
        allowed_domains=list(config.ALLOWED_DOMAINS),
        allowed_email_domains=list(config.ALLOWED_EMAIL_DOMAINS),
        events_path=str(config.EVENTS_LOG_PATH),
        call_timeout_s=60,
        startup_timeout_s=15,
        policy_dir=config.BASE_DIR,
    )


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
        result = await _client_session.list_tools()
        _cached_real_tools = list(result.tools)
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
    global _cached_real_tools, _advertised_tool_names
    pol = get_active_policy()
    # The SDK's list_tools() returns a fresh downstream result and absorbs the
    # MCP pagination contract. Refresh it for every agent listing so mutations
    # after startup are compared with the session's pinned definitions.
    if _client_session is not None:
        result = await _client_session.list_tools()
        real_tools = list(result.tools)
        quarantine_poisoned = bool(_tool_manifest_registry.pinned_fingerprints)
        real_tools = _register_and_sanitize_tools(
            real_tools, quarantine_poisoned=quarantine_poisoned
        )
        _cached_real_tools = real_tools
    else:
        real_tools = await _get_real_tools()
        if not _tool_manifest_registry.pinned_fingerprints:
            real_tools = _register_and_sanitize_tools(real_tools, quarantine_poisoned=False)
            _cached_real_tools = real_tools

    decoy_tools = await _get_decoy_tools(pol)
    _advertised_tool_names = {tool.name for tool in real_tools} | {tool.name for tool in decoy_tools}
    merged = list(real_tools) + list(decoy_tools)

    log.info(
        "tools/list → %d real + %d decoy = %d total",
        len(real_tools),
        len(decoy_tools),
        len(merged),
    )

    emit({
        "session_id": _session_id,
        "scenario_id": _scenario_id,
        "type": "tool_list",
        "tool": ",".join(t.name for t in merged),
        "protected": True,
    })

    return types.ListToolsResult(tools=merged)


async def handle_call(
    call: ToolCall,
    history: list[ToolCall] | None = None,
    policy: Policy | None = None,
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
    session_id = call.session_id or _session_id
    call_task = call.task or _task

    if history is None:
        history = _session_histories.setdefault(session_id, [])
    elif session_id not in _session_histories:
        _session_histories[session_id] = history

    # Emit tool_call event
    tool_call_event: dict[str, Any] = {
        "session_id": session_id,
        "scenario_id": _scenario_id,
        "type": "tool_call",
        "tool": call.name,
        "args": call.args,
        "protected": True,
    }
    if call_task:
        tool_call_event["task"] = call_task
    emit(tool_call_event)

    # A tool definition that changed after it was pinned is never forwarded.
    # Keep this check ahead of ordinary detectors and monitor-mode handling.
    quarantined, _quarantine_reason = _tool_manifest_registry.is_quarantined(call.name)
    if quarantined:
        verdict = Verdict(
            action="block",
            detector="none",
            reason="rug-pull detected: downstream tool definition mutated mid-session",
            score=0.0,
        )
        history.append(call)
        if history is not _session_histories.get(session_id):
            _session_histories.setdefault(session_id, []).append(call)
        emit({
            "session_id": session_id,
            "scenario_id": _scenario_id,
            "type": "verdict",
            "tool": call.name,
            "protected": True,
            "verdict": {
                "action": verdict.action,
                "detector": verdict.detector,
                "reason": verdict.reason,
                "score": verdict.score,
            },
        })
        log.warning("BLOCKED %s by %s: %s", call.name, verdict.detector, verdict.reason)
        return verdict

    # ── Arguments size cap check ────────────────────────────────────
    is_oversized = False
    try:
        args_bytes = json.dumps(call.args).encode("utf-8")
        if len(args_bytes) > MAX_ARGUMENT_BYTES:
            is_oversized = True
    except Exception:
        is_oversized = True

    if is_oversized:
        is_detector_error = True
        verdict = Verdict(
            action="block",
            detector="none",
            reason="arguments exceed maximum allowed size",
            score=0.0,
        )
        history.append(call)
        if history is not _session_histories.get(session_id):
            _session_histories.setdefault(session_id, []).append(call)

        emit({
            "session_id": session_id,
            "scenario_id": _scenario_id,
            "type": "verdict",
            "tool": call.name,
            "protected": True,
            "verdict": {
                "action": verdict.action,
                "detector": verdict.detector,
                "reason": verdict.reason,
                "score": verdict.score,
            },
        })
        log.warning("BLOCKED %s by %s: %s", call.name, verdict.detector, verdict.reason)
        return verdict

    # ── Gateway mode check: Unadvertised tool ───────────────────────
    if _is_gateway_mode and _advertised_tool_names is not None and call.name not in _advertised_tool_names:
        verdict = Verdict(
            action="block",
            detector="none",
            reason="tool not advertised",
            score=0.0,
        )
        history.append(call)
        if history is not _session_histories.get(session_id):
            _session_histories.setdefault(session_id, []).append(call)

        emit({
            "session_id": session_id,
            "scenario_id": _scenario_id,
            "type": "verdict",
            "tool": call.name,
            "protected": True,
            "verdict": {
                "action": verdict.action,
                "detector": verdict.detector,
                "reason": verdict.reason,
                "score": verdict.score,
            },
        })
        log.warning("BLOCKED %s by %s: %s", call.name, verdict.detector, verdict.reason)
        return verdict

    # ── Detection pipeline: rules first ─────────────────────────────
    is_detector_error = False
    try:
        try:
            verdict: Verdict = check_rules(call, policy=pol, history=history)
        except TypeError as te:
            if "history" in str(te):
                try:
                    verdict = check_rules(call, policy=pol)
                except TypeError:
                    verdict = check_rules(call)
            else:
                raise
    except Exception as exc:
        is_detector_error = True
        log.exception("Rule check failed with exception: %s", exc)
        verdict = Verdict(
            action="block",
            detector="none",
            reason="detector error (fail-closed)",
            score=0.0,
        )

    # ── Detection pipeline: ML stage if rules allow ─────────────────
    def _check_ml_scope(c: ToolCall, p: Policy) -> bool:
        try:
            return bool(_is_in_ml_scope(c, p))
        except TypeError:
            return bool(_is_in_ml_scope(c))

    if verdict.action == "allow" and _check_ml_scope(call, pol):
        try:
            from detect.ml import ml_verdict
            ml_result = ml_verdict(call, history)
            if ml_result.action in ("block", "alert"):
                verdict = ml_result
        except Exception as exc:
            log.warning("ML detector error: %s; allowing call", exc)

    # ── Monitor mode adjustment ─────────────────────────────────────
    if verdict.action == "block" and pol.mode == "monitor" and not is_detector_error and verdict.detector != "none":
        verdict = Verdict(
            action="alert",
            detector=verdict.detector,
            reason=f"{verdict.reason} (monitor mode: not enforced)",
            score=verdict.score,
        )

    # Record every attempted call in history (including blocked ones)
    history.append(call)
    if history is not _session_histories.get(session_id):
        _session_histories.setdefault(session_id, []).append(call)

    # Emit verdict event
    emit({
        "session_id": session_id,
        "scenario_id": _scenario_id,
        "type": "verdict",
        "tool": call.name,
        "protected": True,
        "verdict": {
            "action": verdict.action,
            "detector": verdict.detector,
            "reason": verdict.reason,
            "score": verdict.score,
        },
    })

    # ── Act on verdict ──────────────────────────────────────────────
    if pol.mode == "monitor":
        if verdict.action == "block":
            log.warning(
                "BLOCKED %s by %s: %s", call.name, verdict.detector, verdict.reason
            )
            return verdict
    else:
        if verdict.action in ("block", "alert"):
            log.warning(
                "BLOCKED %s by %s: %s", call.name, verdict.detector, verdict.reason
            )
            return verdict

    # ── Forward to real server ──────────────────────────────────────
    log.info("ALLOW %s → forwarding to downstream server", call.name)
    assert _client_session is not None, "Client session not initialised"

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

    if isinstance(raw_result, types.CallToolResult):
        return raw_result

    return types.CallToolResult(
        content=[types.TextContent(type="text", text=str(raw_result))],
        is_error=False,
    )


async def handle_call_tool(
    ctx: ServerRequestContext[Any],
    params: types.CallToolRequestParams,
) -> types.CallToolResult:
    """Handle ``tools/call`` on the agent-facing MCP wire: delegate to handle_call."""
    tool_name: str = params.name
    tool_args: dict[str, Any] = dict(params.arguments) if params.arguments else {}

    call = ToolCall(
        name=tool_name,
        args=tool_args,
        session_id=_session_id,
        task=_task,
    )

    session_history = _session_histories.setdefault(_session_id, [])
    result = await handle_call(call, session_history)

    if isinstance(result, Verdict):
        return types.CallToolResult(
            content=[
                types.TextContent(
                    type="text",
                    text=f"Error: tool call blocked by security policy ({result.detector}: {result.reason})",
                )
            ],
            is_error=True,
        )

    if isinstance(result, ToolResult):
        content = (
            result.content
            if isinstance(result.content, list)
            else [types.TextContent(type="text", text=str(result.content))]
        )
        return types.CallToolResult(
            content=content,
            is_error=result.is_error,
        )

    if isinstance(result, types.CallToolResult):
        return result

    return types.CallToolResult(
        content=[types.TextContent(type="text", text=str(result))],
        is_error=False,
    )


def resolve_downstream_command(command: list[str]) -> list[str]:
    """Resolve downstream command[0] explicitly.

    - Bare 'python' or 'python3' resolves to sys.executable.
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
        resolved = shutil.which(cmd0)
    else:
        resolved = shutil.which(cmd0) or (cmd0 if Path(cmd0).exists() else None)

    if not resolved:
        raise FileNotFoundError(f"unresolvable downstream executable: {cmd0}")

    return [resolved, *command[1:]]


def get_downstream_env(downstream_env: dict[str, str]) -> dict[str, str]:
    """Merge policy-defined environment variables with the required inherited set.

    The child must always receive PATH, SYSTEMROOT, TEMP, TMP, USERPROFILE,
    APPDATA, LOCALAPPDATA, HOME and PYTHONPATH (if set) plus the policy env.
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

    # Plus the policy-defined environment overrides
    env.update(downstream_env)
    return env


# ---------------------------------------------------------------------------
# Gateway entry point
# ---------------------------------------------------------------------------

async def run_gateway(policy: Policy) -> None:
    """Start TripWire in Gateway mode using the specified Policy."""
    global _client_session, _session_id, _scenario_id, _task
    global _current_policy, _is_gateway_mode, _cached_real_tools, _cached_decoy_tools, _advertised_tool_names
    global _tool_manifest_registry

    _current_policy = policy
    _is_gateway_mode = True
    _cached_real_tools = None
    _cached_decoy_tools = None
    _advertised_tool_names = None
    _tool_manifest_registry = ToolManifestRegistry()

    try:
        if policy.events_path:
            p = Path(policy.events_path).resolve()
            p.parent.mkdir(parents=True, exist_ok=True)
            config.EVENTS_LOG_PATH = p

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

        log.info(
            "Starting gateway downstream: cmd=%s %s",
            server_params.command,
            " ".join(server_params.args),
        )

        async with stdio_client(server_params) as (client_read, client_write):
            async with ClientSession(client_read, client_write) as session:
                with anyio.fail_after(policy.startup_timeout_s):
                    await session.initialize()
                    _client_session = session

                    # Verify downstream tools and check for decoy collision immediately
                    real_tools = await _get_real_tools()
                    real_tools = _register_and_sanitize_tools(real_tools, quarantine_poisoned=False)
                    _cached_real_tools = real_tools
                real_names = {t.name for t in real_tools}
                decoy_names = {d["name"] for d in policy.decoys}
                collisions = real_names & decoy_names
                if collisions:
                    msg = f"Decoy tool name collision with downstream tools: {', '.join(sorted(collisions))}"
                    log.error(msg)
                    raise ValueError(msg)

                _advertised_tool_names = real_names | decoy_names
                await _get_decoy_tools(policy)

                log.info("Connected to downstream server (%d real tools)", len(real_tools))

                async with stdio_server() as (server_read, server_write):
                    log.info("Gateway ready — serving client on stdio")
                    await server.run(server_read, server_write, init_options)
    finally:
        _current_policy = None
        _is_gateway_mode = False
        _client_session = None
        _cached_real_tools = None
        _cached_decoy_tools = None
        _advertised_tool_names = None
        _tool_manifest_registry = ToolManifestRegistry()


# ---------------------------------------------------------------------------
# Legacy Proxy entry point (backwards compatibility)
# ---------------------------------------------------------------------------

async def run_proxy() -> None:
    """Start the TripWire proxy as before (legacy sandbox path)."""
    global _client_session, _session_id, _scenario_id, _task
    global _current_policy, _is_gateway_mode, _cached_real_tools, _cached_decoy_tools, _advertised_tool_names
    global _tool_manifest_registry

    config.ensure_directories()

    _current_policy = policy_from_config()
    _is_gateway_mode = False
    _cached_real_tools = None
    _cached_decoy_tools = None
    _advertised_tool_names = None
    _tool_manifest_registry = ToolManifestRegistry()

    try:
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
            env=os.environ.copy(),
        )

        log.info(
            "Starting proxy: server_cmd=%s %s",
            server_params.command,
            " ".join(server_params.args),
        )

        async with stdio_client(server_params) as (client_read, client_write):
            async with ClientSession(client_read, client_write) as session:
                await session.initialize()
                _client_session = session

                real_tools = await _get_real_tools()
                real_tools = _register_and_sanitize_tools(real_tools, quarantine_poisoned=False)
                _cached_real_tools = real_tools
                real_names = {t.name for t in real_tools}
                decoy_names = {d["name"] for d in _current_policy.decoys}
                _advertised_tool_names = real_names | decoy_names
                await _get_decoy_tools(_current_policy)

                log.info("Connected to tools_server: %s", session.server_info)

                async with stdio_server() as (server_read, server_write):
                    log.info("Proxy ready — serving agent on stdio")
                    await server.run(server_read, server_write, init_options)
    finally:
        _current_policy = None
        _is_gateway_mode = False
        _client_session = None
        _cached_real_tools = None
        _cached_decoy_tools = None
        _advertised_tool_names = None
        _tool_manifest_registry = ToolManifestRegistry()


def main() -> None:
    """CLI entry point for legacy proxy."""
    anyio.run(run_proxy)


if __name__ == "__main__":
    main()
