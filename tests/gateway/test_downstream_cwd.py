"""Tests for explicit downstream cwd semantics in TripWire Gateway."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from typing import AsyncIterator
from contextlib import asynccontextmanager

import pytest
from mcp import ClientSession, StdioServerParameters, stdio_client

from tripwire.policy import PolicyError, load_policy

REPO_ROOT = Path(__file__).resolve().parents[2]

STUB_CODE = """\
import os
import sys
from pathlib import Path
from mcp.server.mcpserver import MCPServer

mcp = MCPServer(name="cwd-stub")

@mcp.tool()
def get_cwd() -> str:
    \"\"\"Return the downstream process's working directory.\"\"\"
    return os.getcwd()

if __name__ == "__main__":
    record = os.environ.get("STUB_CWD_RECORD")
    if record:
        Path(record).write_text(os.getcwd(), encoding="utf-8")
    print(f"STUB_CWD: {os.getcwd()}", file=sys.stderr)
    mcp.run(transport="stdio")
"""


def _normalize_path(path: str | Path) -> str:
    """Normalize path casing and separators for robust cross-platform comparison."""
    return str(Path(path).resolve()).lower()


@asynccontextmanager
async def gateway_session(
    policy_path: Path,
    launch_cwd: Path,
    events_path: Path | None = None,
) -> AsyncIterator[ClientSession]:
    """Launch the gateway subprocess with a specific working directory."""
    isolated_events = events_path or (policy_path.parent / "gateway-events.jsonl")
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "tripwire", "--policy", str(policy_path), "--events", str(isolated_events)],
        cwd=str(launch_cwd),
        env={
            **os.environ,
            "PYTHONPATH": str(REPO_ROOT),
            "EVENTS_LOG_PATH": str(isolated_events),
            "API_EVENTS_PATH": str(isolated_events),
        },
    )
    async with stdio_client(parameters) as streams:
        async with ClientSession(*streams) as session:
            await session.initialize()
            yield session


# ---------------------------------------------------------------------------
# Pure policy parsing & validation unit tests
# ---------------------------------------------------------------------------

def test_policy_without_cwd_defaults_to_none(tmp_path: Path) -> None:
    """When [downstream] cwd is omitted, policy.downstream_cwd is None."""
    policy_file = tmp_path / "policy.toml"
    policy_file.write_text(
        '[downstream]\ncommand = ["python", "app.py"]\n',
        encoding="utf-8",
    )
    policy = load_policy(policy_file)
    assert policy.downstream_cwd is None


def test_policy_with_relative_cwd_resolves_against_policy_file(tmp_path: Path) -> None:
    """A relative cwd is resolved against the directory containing the policy file."""
    policy_dir = tmp_path / "nested" / "policies"
    policy_dir.mkdir(parents=True)
    work_dir = policy_dir / "workdir"
    work_dir.mkdir()

    policy_file = policy_dir / "policy.toml"
    policy_file.write_text(
        '[downstream]\ncommand = ["python", "app.py"]\ncwd = "workdir"\n',
        encoding="utf-8",
    )
    policy = load_policy(policy_file)
    assert policy.downstream_cwd == work_dir.resolve()


def test_policy_with_absolute_cwd(tmp_path: Path) -> None:
    """An absolute cwd is accepted and resolved."""
    abs_work_dir = tmp_path / "absolute_workdir"
    abs_work_dir.mkdir()

    policy_file = tmp_path / "policy.toml"
    policy_file.write_text(
        f'[downstream]\ncommand = ["python", "app.py"]\ncwd = {json.dumps(str(abs_work_dir))}\n',
        encoding="utf-8",
    )
    policy = load_policy(policy_file)
    assert policy.downstream_cwd == abs_work_dir.resolve()


def test_policy_missing_cwd_raises_policy_error(tmp_path: Path) -> None:
    """If cwd specifies a non-existent relative directory, PolicyError is raised."""
    policy_file = tmp_path / "policy.toml"
    policy_file.write_text(
        '[downstream]\ncommand = ["python", "app.py"]\ncwd = "does_not_exist"\n',
        encoding="utf-8",
    )
    with pytest.raises(PolicyError):
        load_policy(policy_file)


def test_policy_missing_absolute_cwd_raises_policy_error(tmp_path: Path) -> None:
    """If cwd specifies a non-existent absolute directory, PolicyError is raised."""
    missing_abs = tmp_path / "not_there"
    policy_file = tmp_path / "policy.toml"
    policy_file.write_text(
        f'[downstream]\ncommand = ["python", "app.py"]\ncwd = {json.dumps(str(missing_abs))}\n',
        encoding="utf-8",
    )
    with pytest.raises(PolicyError):
        load_policy(policy_file)


def test_policy_cwd_pointing_to_file_raises_policy_error(tmp_path: Path) -> None:
    """If cwd points to a file instead of a directory, PolicyError is raised."""
    file_path = tmp_path / "not_a_dir.txt"
    file_path.write_text("hello", encoding="utf-8")

    policy_file = tmp_path / "policy.toml"
    policy_file.write_text(
        f'[downstream]\ncommand = ["python", "app.py"]\ncwd = {json.dumps(str(file_path))}\n',
        encoding="utf-8",
    )
    with pytest.raises(PolicyError):
        load_policy(policy_file)


def test_policy_invalid_cwd_type_raises_policy_error(tmp_path: Path) -> None:
    """Non-string or empty cwd raises PolicyError."""
    for invalid in ["123", "[]", '""', '"   "']:
        policy_file = tmp_path / "policy.toml"
        policy_file.write_text(
            f'[downstream]\ncommand = ["python", "app.py"]\ncwd = {invalid}\n',
            encoding="utf-8",
        )
        with pytest.raises(PolicyError):
            load_policy(policy_file)


# ---------------------------------------------------------------------------
# Gateway execution integration tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.timeout(30)
async def test_default_cwd_is_launch_dir(tmp_path: Path) -> None:
    """When cwd is omitted, downstream runs in the gateway's launch directory."""
    launch_dir = tmp_path / "launch_workspace"
    launch_dir.mkdir()
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()

    stub_path = tmp_path / "stub.py"
    stub_path.write_text(STUB_CODE, encoding="utf-8")
    record_path = tmp_path / "record.txt"

    policy_file = policy_dir / "policy.toml"
    policy_file.write_text(
        f"""[gateway]
mode = "enforce"
ml_scope = "off"
[downstream]
command = [{json.dumps(sys.executable)}, {json.dumps(str(stub_path))}]
[downstream.env]
STUB_CWD_RECORD = {json.dumps(str(record_path))}
""",
        encoding="utf-8",
    )

    async with gateway_session(policy_file, launch_cwd=launch_dir) as session:
        result = await session.call_tool("get_cwd", {})
        assert not result.is_error
        reported_cwd = "".join(item.text for item in result.content if hasattr(item, "text"))
        assert _normalize_path(reported_cwd) == _normalize_path(launch_dir)
        assert _normalize_path(record_path.read_text(encoding="utf-8").strip()) == _normalize_path(launch_dir)


@pytest.mark.asyncio
@pytest.mark.timeout(30)
async def test_cwd_relative_to_policy_file(tmp_path: Path) -> None:
    """When cwd is set to a relative path, downstream runs in that folder resolved against policy file."""
    launch_dir = tmp_path / "launch_workspace"
    launch_dir.mkdir()
    policy_dir = tmp_path / "nested" / "policies"
    policy_dir.mkdir(parents=True)
    target_cwd = policy_dir / "custom_workdir"
    target_cwd.mkdir()

    stub_path = tmp_path / "stub.py"
    stub_path.write_text(STUB_CODE, encoding="utf-8")
    record_path = tmp_path / "record.txt"

    policy_file = policy_dir / "policy.toml"
    policy_file.write_text(
        f"""[gateway]
mode = "enforce"
ml_scope = "off"
[downstream]
command = [{json.dumps(sys.executable)}, {json.dumps(str(stub_path))}]
cwd = "custom_workdir"
[downstream.env]
STUB_CWD_RECORD = {json.dumps(str(record_path))}
""",
        encoding="utf-8",
    )

    async with gateway_session(policy_file, launch_cwd=launch_dir) as session:
        result = await session.call_tool("get_cwd", {})
        assert not result.is_error
        reported_cwd = "".join(item.text for item in result.content if hasattr(item, "text"))
        assert _normalize_path(reported_cwd) == _normalize_path(target_cwd)
        assert _normalize_path(reported_cwd) != _normalize_path(launch_dir)
        assert _normalize_path(record_path.read_text(encoding="utf-8").strip()) == _normalize_path(target_cwd)


@pytest.mark.asyncio
@pytest.mark.timeout(30)
async def test_absolute_cwd(tmp_path: Path) -> None:
    """When cwd is an absolute path, downstream runs in that directory."""
    launch_dir = tmp_path / "launch_workspace"
    launch_dir.mkdir()
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()
    abs_workdir = tmp_path / "independent" / "abs_workdir"
    abs_workdir.mkdir(parents=True)

    stub_path = tmp_path / "stub.py"
    stub_path.write_text(STUB_CODE, encoding="utf-8")
    record_path = tmp_path / "record.txt"

    policy_file = policy_dir / "policy.toml"
    policy_file.write_text(
        f"""[gateway]
mode = "enforce"
ml_scope = "off"
[downstream]
command = [{json.dumps(sys.executable)}, {json.dumps(str(stub_path))}]
cwd = {json.dumps(str(abs_workdir))}
[downstream.env]
STUB_CWD_RECORD = {json.dumps(str(record_path))}
""",
        encoding="utf-8",
    )

    async with gateway_session(policy_file, launch_cwd=launch_dir) as session:
        result = await session.call_tool("get_cwd", {})
        assert not result.is_error
        reported_cwd = "".join(item.text for item in result.content if hasattr(item, "text"))
        assert _normalize_path(reported_cwd) == _normalize_path(abs_workdir)
        assert _normalize_path(reported_cwd) != _normalize_path(launch_dir)
        assert _normalize_path(record_path.read_text(encoding="utf-8").strip()) == _normalize_path(abs_workdir)


@pytest.mark.asyncio
@pytest.mark.timeout(30)
async def test_policy_in_different_folder_launches_script_relative_to_launch_dir(tmp_path: Path) -> None:
    """Policy in a different folder than launch dir still launches a script relative to launch dir."""
    launch_dir = tmp_path / "launch_workspace"
    launch_dir.mkdir()
    policy_dir = tmp_path / "external_configs"
    policy_dir.mkdir()

    # The script exists ONLY in launch_dir
    local_script = launch_dir / "local_server.py"
    local_script.write_text(STUB_CODE, encoding="utf-8")

    # Ensure it does NOT exist in policy_dir
    assert not (policy_dir / "local_server.py").exists()

    policy_file = policy_dir / "policy.toml"
    policy_file.write_text(
        f"""[gateway]
mode = "enforce"
ml_scope = "off"
[downstream]
command = [{json.dumps(sys.executable)}, "local_server.py"]
""",
        encoding="utf-8",
    )

    async with gateway_session(policy_file, launch_cwd=launch_dir) as session:
        result = await session.call_tool("get_cwd", {})
        assert not result.is_error
        reported_cwd = "".join(item.text for item in result.content if hasattr(item, "text"))
        assert _normalize_path(reported_cwd) == _normalize_path(launch_dir)
