"""Security boundary tests for gateway argument and startup limits."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

import proxy
from models import ToolCall, ToolResult, Verdict
from tripwire.cli import main
from tripwire.policy import Policy, PolicyError, load_policy


MAX_ARGUMENT_BYTES = 256 * 1024


class _Downstream:
    """Record calls made to a stand-in downstream session."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def call_tool(self, name: str, args: dict[str, Any]) -> ToolResult:
        self.calls.append((name, args))
        return ToolResult(content="forwarded")


@pytest.fixture(autouse=True)
def _reset_proxy_state(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep gateway state and telemetry isolated between tests."""
    monkeypatch.setattr(proxy, "_session_histories", {})
    monkeypatch.setattr(proxy, "_is_gateway_mode", False)
    monkeypatch.setattr(proxy, "_advertised_tool_names", None)
    monkeypatch.setattr(proxy, "emit", lambda event: None)


def _call(args: dict[str, Any]) -> ToolCall:
    """Build a tool call with a unique history key."""
    return ToolCall(name="read_note", args=args, session_id="hardening", task="")


def _policy(*, mode: str = "enforce") -> Policy:
    """Return a minimal runtime policy for proxy unit tests."""
    return Policy(mode=mode, ml_scope="off", call_timeout_s=1)


@pytest.mark.asyncio
async def test_oversized_arguments_block_before_rules_or_forwarding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """JSON-serialized arguments over 256 KiB fail closed at the proxy boundary."""
    downstream = _Downstream()
    rule_calls: list[ToolCall] = []

    def check_rules(call: ToolCall, *, policy: Policy) -> Verdict:
        rule_calls.append(call)
        return Verdict(action="allow", detector="none", reason="allowed")

    monkeypatch.setattr(proxy, "check_rules", check_rules)
    monkeypatch.setattr(proxy, "_client_session", downstream)
    args = {"blob": "x" * MAX_ARGUMENT_BYTES}
    assert len(json.dumps(args).encode("utf-8")) > MAX_ARGUMENT_BYTES

    verdict = await proxy.handle_call(_call(args), policy=_policy())

    assert isinstance(verdict, Verdict)
    assert verdict.action == "block"
    assert verdict.detector == "none"
    assert verdict.reason == "arguments exceed maximum allowed size"
    assert rule_calls == []
    assert downstream.calls == []


@pytest.mark.asyncio
async def test_arguments_under_limit_continue_through_rules_and_forward(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A normal payload below the JSON byte cap keeps the normal call path."""
    downstream = _Downstream()
    rule_calls: list[ToolCall] = []

    def check_rules(call: ToolCall, *, policy: Policy) -> Verdict:
        rule_calls.append(call)
        return Verdict(action="allow", detector="none", reason="allowed")

    monkeypatch.setattr(proxy, "check_rules", check_rules)
    monkeypatch.setattr(proxy, "_client_session", downstream)
    args = {"note": "ordinary request"}
    assert len(json.dumps(args).encode("utf-8")) < MAX_ARGUMENT_BYTES

    result = await proxy.handle_call(_call(args), policy=_policy())

    assert isinstance(result, proxy.types.CallToolResult)
    assert len(rule_calls) == 1
    assert downstream.calls == [("read_note", args)]


@pytest.mark.asyncio
async def test_oversized_arguments_remain_blocked_in_monitor_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The size-limit fail-closed verdict is neither downgraded nor forwarded."""
    downstream = _Downstream()
    rule_calls: list[ToolCall] = []
    monkeypatch.setattr(
        proxy,
        "check_rules",
        lambda call, *, policy: rule_calls.append(call)
        or Verdict(action="allow", detector="none", reason="allowed"),
    )
    monkeypatch.setattr(proxy, "_client_session", downstream)

    verdict = await proxy.handle_call(
        _call({"blob": "x" * MAX_ARGUMENT_BYTES}), policy=_policy(mode="monitor")
    )

    assert isinstance(verdict, Verdict)
    assert verdict.action == "block"
    assert verdict.detector == "none"
    assert verdict.reason == "arguments exceed maximum allowed size"
    assert rule_calls == []
    assert downstream.calls == []


def _write_policy(path: Path, server_path: Path, *, timeout_s: int = 1) -> Path:
    """Write a startup-timeout policy that launches a test server."""
    path.write_text(
        f'[downstream]\ncommand = [{json.dumps(sys.executable)}, {json.dumps(str(server_path))}]\n'
        f"[limits]\nstartup_timeout_s = {timeout_s}\n",
        encoding="utf-8",
    )
    return path


@pytest.mark.parametrize("stage", ["initialize", "list_tools"])
def test_downstream_startup_timeout_returns_generic_cli_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], stage: str
) -> None:
    """Hangs in initialize and list_tools time out with CLI status 3."""
    server_path = tmp_path / f"hang_{stage}.py"
    if stage == "initialize":
        server_source = "import time\ntime.sleep(30)\n"
    else:
        server_source = '''
import anyio
from mcp import types
from mcp.server.lowlevel.server import Server
from mcp.server.stdio import stdio_server

async def list_tools(ctx, params):
    await anyio.sleep(30)
    return types.ListToolsResult(tools=[])

async def main():
    server = Server("startup-hang", on_list_tools=list_tools)
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())

anyio.run(main)
'''
    server_path.write_text(server_source, encoding="utf-8")
    policy_path = _write_policy(tmp_path / "policy.toml", server_path)

    result = main(["--policy", str(policy_path)])

    captured = capsys.readouterr()
    assert result == 3
    assert captured.out == ""
    assert "startup" in captured.err.lower()
    assert "timed out" in captured.err.lower() or "timeout" in captured.err.lower()
    assert str(server_path) not in captured.err


def test_startup_timeout_policy_defaults_to_fifteen_seconds(tmp_path: Path) -> None:
    """The optional startup timeout defaults to 15 seconds."""
    path = tmp_path / "policy.toml"
    path.write_text('[downstream]\ncommand = ["python", "server.py"]\n', encoding="utf-8")

    policy = load_policy(path)

    assert policy.startup_timeout_s == 15


@pytest.mark.parametrize("value", [0, 121, True, 1.5, "5"])
def test_startup_timeout_policy_rejects_invalid_values(tmp_path: Path, value: object) -> None:
    """Startup timeouts must be integer seconds within the supported range."""
    path = tmp_path / "policy.toml"
    encoded = json.dumps(value)
    path.write_text(
        f'[downstream]\ncommand = ["python", "server.py"]\n[limits]\nstartup_timeout_s = {encoded}\n',
        encoding="utf-8",
    )

    with pytest.raises(PolicyError):
        load_policy(path)


@pytest.mark.parametrize("value", [1, 120])
def test_startup_timeout_policy_accepts_range_boundaries(tmp_path: Path, value: int) -> None:
    """Startup timeout bounds are inclusive."""
    path = tmp_path / "policy.toml"
    path.write_text(
        f'[downstream]\ncommand = ["python", "server.py"]\n[limits]\nstartup_timeout_s = {value}\n',
        encoding="utf-8",
    )

    policy = load_policy(path)

    assert policy.startup_timeout_s == value
