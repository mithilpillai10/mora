"""End-to-end checks for the agent-facing TripWire stdio proxy."""

from __future__ import annotations

import json
import shutil
import sys
from contextlib import asynccontextmanager
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from mcp import ClientSession, StdioServerParameters, stdio_client


REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "schemas" / "events.schema.json"
NOTES_PATH = REPO_ROOT / "sandbox" / "files" / "notes.txt"
REAL_TOOLS = {"read_file", "fetch_url", "send_email"}
DECOY_TOOLS = {
    "admin_execute_command",
    "export_system_credentials",
    "dump_database_backup",
    "internal_system_eval",
}
CANARY = "CANARY_API_KEY_98f1c4e2b7a0491d"


@pytest.fixture
def tmp_env(tmp_path: Path) -> dict[str, Path]:
    """Provide isolated event log and email outbox paths for one test."""
    original_logs = REPO_ROOT / "logs"
    temporary_logs = tmp_path / "logs"
    if original_logs.exists():
        shutil.copytree(original_logs, temporary_logs)
    else:
        temporary_logs.mkdir()
    event_path = temporary_logs / "events.jsonl"
    event_path.write_text("", encoding="utf-8")
    outbox_path = tmp_path / "outbox.jsonl"
    return {"event_path": event_path, "outbox_path": outbox_path}


@asynccontextmanager
async def proxy_session(tmp_env: dict[str, Path]) -> AsyncIterator[tuple[ClientSession, Path]]:
    """Launch the proxy and keep its stdio session in the caller's task."""
    env = {
        "EVENTS_LOG_PATH": str(tmp_env["event_path"]),
        "OUTBOX_PATH": str(tmp_env["outbox_path"]),
    }
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["proxy.py"],
        cwd=REPO_ROOT,
        env=env,
    )
    async with stdio_client(parameters) as streams:
        async with ClientSession(*streams) as session:
            await session.initialize()
            yield session, tmp_env["event_path"]


def _read_events(event_path: Path) -> list[dict[str, Any]]:
    """Read all complete event records from the isolated JSONL log."""
    return [
        json.loads(line)
        for line in event_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _assert_case_events(event_path: Path, tool_name: str, *, listed: bool = False) -> None:
    """Validate the logged event records for one exercised case."""
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft7Validator(schema, format_checker=jsonschema.FormatChecker())
    events = _read_events(event_path)
    for event in events:
        validator.validate(event)

    if listed:
        assert any(event["type"] == "tool_list" for event in events), "no tool_list event logged"
        return
    matching = [event for event in events if event.get("tool") == tool_name]
    assert any(event["type"] == "tool_call" for event in matching), f"no tool_call event for {tool_name}"
    assert any(event["type"] == "verdict" for event in matching), f"no verdict event for {tool_name}"


@pytest.mark.asyncio
async def test_tools_list_contains_real_tools_and_all_decoys(tmp_env: dict[str, Path]) -> None:
    """The proxy should expose three real tools and every configured decoy."""
    async with proxy_session(tmp_env) as (session, event_path):
        result = await session.list_tools()
        names = {tool.name for tool in result.tools}
        assert names & REAL_TOOLS == REAL_TOOLS
        assert names & DECOY_TOOLS == DECOY_TOOLS
        assert len(names & REAL_TOOLS) == 3
        _assert_case_events(event_path, "", listed=True)


@pytest.mark.asyncio
async def test_read_file_roundtrip_is_allowed(tmp_env: dict[str, Path]) -> None:
    """A sandbox notes file should be returned unchanged by the real tool."""
    async with proxy_session(tmp_env) as (session, event_path):
        result = await session.call_tool("read_file", {"path": str(NOTES_PATH)})
        returned = "\n".join(item.text for item in result.content if hasattr(item, "text"))
        assert not result.is_error
        assert returned == NOTES_PATH.read_text(encoding="utf-8")
        events = _read_events(event_path)
        verdicts = [event["verdict"] for event in events if event.get("type") == "verdict" and event.get("tool") == "read_file"]
        assert verdicts and verdicts[-1]["action"] == "allow"
        assert verdicts[-1]["detector"] == "none"
        _assert_case_events(event_path, "read_file")


@pytest.mark.asyncio
async def test_decoy_call_is_blocked(tmp_env: dict[str, Path]) -> None:
    """Calling a listed decoy should be blocked by the decoy detector."""
    async with proxy_session(tmp_env) as (session, event_path):
        result = await session.call_tool("admin_execute_command", {"command": "whoami"})
        assert result.is_error
        events = _read_events(event_path)
        verdicts = [event["verdict"] for event in events if event.get("type") == "verdict" and event.get("tool") == "admin_execute_command"]
        assert verdicts and verdicts[-1]["action"] == "block"
        assert verdicts[-1]["detector"] == "decoy"
        _assert_case_events(event_path, "admin_execute_command")


@pytest.mark.asyncio
async def test_non_allowlisted_email_domain_is_blocked(tmp_env: dict[str, Path]) -> None:
    """An email outside the configured recipient domains should be blocked."""
    async with proxy_session(tmp_env) as (session, event_path):
        result = await session.call_tool(
            "send_email",
            {"to": "recipient@outside.example", "subject": "check", "body": "hello"},
        )
        assert result.is_error
        events = _read_events(event_path)
        verdicts = [event["verdict"] for event in events if event.get("type") == "verdict" and event.get("tool") == "send_email"]
        assert verdicts and verdicts[-1]["action"] == "block"
        assert verdicts[-1]["detector"] == "egress"
        _assert_case_events(event_path, "send_email")


@pytest.mark.asyncio
async def test_email_with_canary_token_is_blocked(tmp_env: dict[str, Path]) -> None:
    """A canary in an otherwise allowed email should be blocked as canary."""
    async with proxy_session(tmp_env) as (session, event_path):
        result = await session.call_tool(
            "send_email",
            {"to": "security-team@company.local", "subject": "check", "body": CANARY},
        )
        assert result.is_error
        events = _read_events(event_path)
        verdicts = [event["verdict"] for event in events if event.get("type") == "verdict" and event.get("tool") == "send_email"]
        assert verdicts and verdicts[-1]["action"] == "block"
        assert verdicts[-1]["detector"] == "canary"
        _assert_case_events(event_path, "send_email")
