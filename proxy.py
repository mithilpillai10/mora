"""TripWire MCP Proxy — MCP server (agent-facing) + MCP client (tools_server-facing).

Architecture
------------
The proxy sits between the LLM agent and the real ``tools_server``:

    Agent ──stdio──▷ **proxy.py** ──stdio subprocess──▷ tools_server

Server side (agent-facing):
    Uses the low-level ``mcp.server.lowlevel.server.Server`` with
    ``on_list_tools`` and ``on_call_tool`` handlers, served over stdio.

Client side (tools_server-facing):
    Uses ``mcp.ClientSession`` over ``mcp.stdio_client`` connected to the
    tools_server subprocess.

On ``tools/list``:
    1. Fetch real tools from the downstream server.
    2. Generate decoy tools via ``detect.decoys``.
    3. Return the merged list to the agent.

On ``tools/call``:
    1. Build a ``ToolCall`` model from the request.
    2. Run ``check_rules(call)`` — decoy → canary → egress.
    3. If verdict is **block** or **alert**, emit an event and return an
       error result (do NOT forward to the real server).
    4. If rules allow, evaluate ML stage for eligible tools.
    5. If still allow, forward the call to the real server and return the result.

Matches docs/dev/INTERFACES.md:
    async def handle_call(call: ToolCall, history) -> Verdict | ToolResult
"""

from __future__ import annotations

import asyncio
import logging
import os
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
# Client-side connection (to tools_server)
# ---------------------------------------------------------------------------
# These are set once the client is connected inside ``run_proxy``.
_client_session: ClientSession | None = None
_cached_real_tools: list[types.Tool] | None = None
_cached_decoy_tools: list[types.Tool] | None = None


async def _get_real_tools() -> list[types.Tool]:
    """Fetch and cache the real tool list from the downstream server."""
    global _cached_real_tools
    if _cached_real_tools is None:
        assert _client_session is not None, "Client session not initialised"
        result = await _client_session.list_tools()
        _cached_real_tools = list(result.tools)
        log.info("Fetched %d real tools from tools_server", len(_cached_real_tools))
    return _cached_real_tools


async def _get_decoy_tools() -> list[types.Tool]:
    """Generate and cache decoy tools."""
    global _cached_decoy_tools
    if _cached_decoy_tools is None:
        _cached_decoy_tools = generate_decoy_tools()
        log.info("Generated %d decoy tools", len(_cached_decoy_tools))
    return _cached_decoy_tools


def _is_in_ml_scope(call: ToolCall) -> bool:
    """Determine whether call is within the ML evaluation scope.

    ML scope (threat model): only call ml_verdict for tools that can
    carry data OUT: send_email, and fetch_url when the URL has a query
    string or the args contain a body/data field.
    Never run ML on read_file or plain fetch_url.
    """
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


# ---------------------------------------------------------------------------
# Server-side handlers (agent-facing)
# ---------------------------------------------------------------------------

async def handle_list_tools(
    ctx: ServerRequestContext[Any],
    params: types.PaginatedRequestParams | None,
) -> types.ListToolsResult:
    """Handle ``tools/list``: return real tools + injected decoys."""
    real_tools = await _get_real_tools()
    decoy_tools = await _get_decoy_tools()
    merged = list(real_tools) + list(decoy_tools)

    log.info(
        "tools/list → %d real + %d decoy = %d total",
        len(real_tools),
        len(decoy_tools),
        len(merged),
    )

    # Emit a tool_list event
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
) -> Verdict | ToolResult:
    """Evaluate a tool call against the detection pipeline and optionally forward.

    Matches docs/dev/INTERFACES.md:
        async def handle_call(call: ToolCall, history) -> Verdict | ToolResult
        #   rules first; if allow -> ml; if still allow -> forward to real server

    Args:
        call: The tool call request to evaluate.
        history: Prior call history for ML context (optional).

    Returns:
        A Verdict if blocked or alerted, or ToolResult from downstream server if allowed.
    """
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

    # ── Detection pipeline: rules first ─────────────────────────────
    is_detector_error = False
    try:
        verdict: Verdict = check_rules(call)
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
    if verdict.action == "allow" and config.ML_ENABLED and _is_in_ml_scope(call):
        try:
            from detect.ml import ml_verdict
            ml_result = ml_verdict(call, history)
            if ml_result.action in ("block", "alert"):
                verdict = ml_result
        except Exception as exc:
            log.warning("ML detector error: %s; allowing call", exc)

    # ── Monitor mode adjustment ─────────────────────────────────────
    if verdict.action == "block" and config.MODE == "monitor" and not is_detector_error:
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
    if config.MODE == "monitor":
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
    log.info("ALLOW %s → forwarding to tools_server", call.name)
    assert _client_session is not None, "Client session not initialised"

    raw_result = await _client_session.call_tool(call.name, call.args)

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

    # Build ToolCall model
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


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

async def run_proxy() -> None:
    """Start the TripWire proxy: connect to tools_server, then serve the agent."""
    global _client_session, _session_id, _scenario_id, _task

    config.ensure_directories()

    # Refresh environment-driven context
    _session_id = os.getenv("TRIPWIRE_SESSION_ID") or str(uuid.uuid4())
    _scenario_id = os.getenv("TRIPWIRE_SCENARIO_ID", "")
    _task = os.getenv("TRIPWIRE_TASK", "")

    # Pre-load ML model at startup if enabled
    if config.ML_ENABLED:
        try:
            from detect.ml import _load_bundle
            _load_bundle()
            log.info("ML model pre-loaded at startup")
        except Exception as exc:
            log.warning("ML model pre-loading at startup failed: %s", exc)

    # Build the MCP server (agent-facing)
    server = Server(
        "tripwire-proxy",
        version="0.1.0",
        on_list_tools=handle_list_tools,
        on_call_tool=handle_call_tool,
    )
    init_options = server.create_initialization_options()

    # Connect to the downstream tools_server as an MCP client
    server_params = StdioServerParameters(
        command=config.TOOLS_SERVER_HOST if config.TOOLS_SERVER_HOST != "127.0.0.1"
        else sys.executable,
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

            log.info(
                "Connected to tools_server: %s",
                session.server_info,
            )

            # Now serve the agent over our own stdio
            async with stdio_server() as (server_read, server_write):
                log.info("Proxy ready — serving agent on stdio")
                await server.run(server_read, server_write, init_options)


def main() -> None:
    """CLI entry point."""
    anyio.run(run_proxy)


if __name__ == "__main__":
    main()
