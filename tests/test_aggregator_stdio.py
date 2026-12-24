"""Offline integration and security tests for isolated multi-upstream stdio transport."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import gc
import hashlib
import json
import logging
import os
from pathlib import Path
import shutil
import sys
import time
from typing import Any
from uuid import UUID, uuid4

import anyio
from mcp.client.stdio import get_default_environment
from mcp.shared.exceptions import MCPError
import mcp_types as types
from mcp_types import CONNECTION_CLOSED, INTERNAL_ERROR
import pytest

import config
from tripwire.aggregated_catalog import (
    AggregatedCatalog,
    CatalogError,
    UpstreamBinding,
    UpstreamPage,
)
from tripwire.aggregator_config import (
    AGGREGATOR_SCHEMA_VERSION,
    AggregatorConfig,
    HttpUpstreamConfig,
    StdioUpstreamConfig,
)
import tripwire.aggregator_stdio as aggregator_stdio
from tripwire.aggregator_stdio import (
    CatalogFreshnessError,
    CatalogRouteError,
    StdioEnvironmentError,
    StdioShutdownTimeoutError,
    StdioTransportError,
    StdioTransportLimits,
    StdioUpstreamManager,
    UnsupportedTransportError,
    UpstreamCallError,
    build_isolated_stdio_env,
    resolve_stdio_command,
)
import tripwire.downstream_env as downstream_env

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "aggregator_stdio_server.py"


@dataclass
class FakeClock:
    now_ns: int = 10_000_000_000

    def __call__(self) -> int:
        return self.now_ns

    def advance(self, ms: int) -> None:
        self.now_ns += ms * 1_000_000


def _write_spec(tmp_path: Path, name: str, spec: dict[str, Any]) -> Path:
    path = tmp_path / f"{name}.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    return path


def _server_cfg(
    server_id: str,
    spec_path: Path,
    *,
    env_names: tuple[str, ...] = (),
    extra_args: tuple[str, ...] = (),
) -> StdioUpstreamConfig:
    return StdioUpstreamConfig(
        id=server_id,
        command=("python", str(FIXTURE_PATH), "--config-file", str(spec_path), *extra_args),
        env_names=env_names,
    )


def _tool(name: str, **fields: Any) -> dict[str, Any]:
    return {"name": name, "inputSchema": {"type": "object"}, **fields}


def _is_pid_alive(pid: int) -> bool:
    if sys.platform == "win32":
        import ctypes

        process_query_limited_info = 0x1000
        still_active = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(process_query_limited_info, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == still_active
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


async def _wait_until_dead(pid: int, timeout_s: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if not _is_pid_alive(pid):
            return True
        await anyio.sleep(0.02)
    return not _is_pid_alive(pid)


def test_executable_resolution_rules_without_launching_external_services(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert resolve_stdio_command(("python", "srv.py")) == (sys.executable, "srv.py")
    assert resolve_stdio_command(("python3", "-u", "srv.py")) == (sys.executable, "-u", "srv.py")

    explicit = tmp_path / "custom-mcp.exe"
    explicit.write_text("stub", encoding="utf-8")
    assert resolve_stdio_command((str(explicit), "--flag")) == (str(explicit), "--flag")

    dir_path = tmp_path / "not_a_file"
    dir_path.mkdir()
    with pytest.raises(FileNotFoundError, match="could not be resolved"):
        resolve_stdio_command((str(dir_path), "--secret-arg"), server_id="fs")

    monkeypatch.setattr(sys, "platform", "win32")
    queried: list[str] = []

    def fake_which(name: str) -> str | None:
        queried.append(name)
        if name in ("docker.exe", "npx.cmd"):
            return f"C:\\tools\\{name}"
        return None

    monkeypatch.setattr(aggregator_stdio.shutil, "which", fake_which)
    assert resolve_stdio_command(("docker", "run", "-i")) == ("C:\\tools\\docker.exe", "run", "-i")
    assert resolve_stdio_command(("npx", "-y", "pkg")) == ("C:\\tools\\npx.cmd", "-y", "pkg")
    assert queried == ["docker.exe", "npx.cmd"]

    with pytest.raises(FileNotFoundError, match="srv-missing"):
        resolve_stdio_command(("nonexistent_tool", "--token=SECRET_SHOULD_NOT_ECHO"), server_id="srv-missing")


@pytest.mark.asyncio
async def test_two_simultaneous_servers_same_native_name_deterministic_merge_and_routing(
    tmp_path: Path,
) -> None:
    alpha_spec = _write_spec(
        tmp_path,
        "alpha",
        {"server_name": "srv-alpha", "tools": [_tool("zebra"), _tool("read")], "ttl_ms": 5000},
    )
    beta_spec = _write_spec(
        tmp_path,
        "beta",
        {"server_name": "srv-beta", "tools": [_tool("read"), _tool("alpha")], "ttl_ms": 5000},
    )
    cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (_server_cfg("beta", beta_spec), _server_cfg("alpha", alpha_spec)),
    )
    auth = uuid4()
    async with StdioUpstreamManager(cfg, authorization_context=auth) as manager:
        snapshot = await manager.discover()
        assert snapshot.tool_count == 4
        page = manager.list_tools_page(snapshot)
        assert [t["name"] for t in page["tools"]] == [
            "alpha__read",
            "alpha__zebra",
            "beta__alpha",
            "beta__read",
        ]
        # Distinct upstream ownership even with identical native name "read".
        res_alpha = await manager.forward_tool_call("alpha__read", {"q": 1}, snapshot=snapshot)
        res_beta = await manager.forward_tool_call("beta__read", {"q": 2}, snapshot=snapshot)
        payload_alpha = json.loads(res_alpha.content[0].text)
        payload_beta = json.loads(res_beta.content[0].text)
        assert payload_alpha == {"server": "srv-alpha", "tool": "read", "arguments": {"q": 1}}
        assert payload_beta == {"server": "srv-beta", "tool": "read", "arguments": {"q": 2}}

        # Unknown / split-attempt names must never route.
        with pytest.raises(CatalogRouteError):
            await manager.forward_tool_call("read", {}, snapshot=snapshot)
        with pytest.raises(CatalogRouteError):
            await manager.forward_tool_call("alpha__alpha", {}, snapshot=snapshot)


@pytest.mark.asyncio
async def test_paginated_discovery_including_opaque_and_empty_cursors(tmp_path: Path) -> None:
    alpha_tools = [_tool(f"tool_{i:02d}") for i in range(5)]
    alpha_spec = _write_spec(
        tmp_path,
        "alpha",
        {"server_name": "alpha", "tools": alpha_tools, "page_size": 2, "ttl_ms": 2000, "cache_scope": "public"},
    )
    beta_spec = _write_spec(
        tmp_path,
        "beta",
        {
            "server_name": "beta",
            "tools": [_tool("first"), _tool("second")],
            "empty_cursor": True,
            "ttl_ms": 3000,
            "cache_scope": "public",
        },
    )
    cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (_server_cfg("alpha", alpha_spec), _server_cfg("beta", beta_spec)),
    )
    async with StdioUpstreamManager(cfg, allow_public_cache=True) as manager:
        snapshot = await manager.discover()
        assert snapshot.tool_count == 7
        assert snapshot.cache_scope == "public"
        page = manager.list_tools_page(snapshot)
        assert [t["name"] for t in page["tools"]] == [
            "alpha__tool_00",
            "alpha__tool_01",
            "alpha__tool_02",
            "alpha__tool_03",
            "alpha__tool_04",
            "beta__first",
            "beta__second",
        ]
        assert 0 < page["ttlMs"] <= 2000


@pytest.mark.asyncio
async def test_startup_failures_timeout_partial_cleanup_and_repeated_no_leak(tmp_path: Path) -> None:
    # 1. Missing executable fails before spawning any server.
    good_pid_file = tmp_path / "good.pid"
    good_spec = _write_spec(tmp_path, "good", {"server_name": "good", "tools": [_tool("echo")], "pid_file": str(good_pid_file)})
    bad_cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (
            _server_cfg("good", good_spec),
            StdioUpstreamConfig(id="missing", command=("definitely_missing_binary_xyz_999",)),
        ),
    )
    with pytest.raises(FileNotFoundError, match="missing"):
        async with StdioUpstreamManager(bad_cfg):
            pass
    assert not good_pid_file.exists()

    # 2. Initialization failure triggers cleanup of already-started sibling.
    fail_spec = _write_spec(tmp_path, "fail", {"server_name": "fail", "fail_init": True})
    init_fail_cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (_server_cfg("good", good_spec), _server_cfg("fail", fail_spec)),
    )
    with pytest.raises(StdioTransportError):
        async with StdioUpstreamManager(init_fail_cfg):
            pass
    if good_pid_file.exists():
        assert await _wait_until_dead(int(good_pid_file.read_text(encoding="utf-8")))

    # 3. Startup timeout cleans up BOTH healthy sibling and hung server + grandchild tree.
    good_pid_file.unlink(missing_ok=True)
    hung_pid_file = tmp_path / "hung.pid"
    grandchild_pid_file = tmp_path / "grandchild.pid"
    hung_spec = _write_spec(
        tmp_path,
        "hung",
        {
            "server_name": "hung",
            "hang_init_s": 10.0,
            "pid_file": str(hung_pid_file),
            "spawn_grandchild": True,
            "grandchild_pid_file": str(grandchild_pid_file),
        },
    )
    timeout_cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (_server_cfg("good", good_spec), _server_cfg("hung", hung_spec)),
    )
    limits = StdioTransportLimits(startup_timeout_s=1.5, shutdown_timeout_s=6.0)
    with pytest.raises(StdioTransportError, match="timed out"):
        async with StdioUpstreamManager(timeout_cfg, limits=limits):
            pass
    for pfile in (good_pid_file, hung_pid_file, grandchild_pid_file):
        if pfile.exists():
            assert await _wait_until_dead(int(pfile.read_text(encoding="utf-8")))

    # 4. Repeated startup/shutdown leaves no leaked processes.
    cycle_pids: list[int] = []
    for idx in range(3):
        pfile = tmp_path / f"cycle_{idx}.pid"
        spec = _write_spec(tmp_path, f"cycle_{idx}", {"server_name": f"c{idx}", "tools": [_tool("ping")], "pid_file": str(pfile)})
        cfg = AggregatorConfig(AGGREGATOR_SCHEMA_VERSION, (_server_cfg("c", spec),))
        async with StdioUpstreamManager(cfg) as mgr:
            snap = await mgr.discover()
            res = await mgr.forward_tool_call("c__ping", {}, snapshot=snap)
            assert json.loads(res.content[0].text)["tool"] == "ping"
        cycle_pids.append(int(pfile.read_text(encoding="utf-8")))
    gc.collect()
    for pid in cycle_pids:
        assert await _wait_until_dead(pid)


@pytest.mark.asyncio
async def test_child_exit_and_caller_cancellation_cleanup(tmp_path: Path) -> None:
    pid_file = tmp_path / "exit.pid"
    spec = _write_spec(
        tmp_path,
        "exit",
        {"server_name": "exit", "tools": [_tool("exit_now"), _tool("slow_op")], "pid_file": str(pid_file), "ttl_ms": 5000},
    )
    cfg = AggregatorConfig(AGGREGATOR_SCHEMA_VERSION, (_server_cfg("exiter", spec),))
    async with StdioUpstreamManager(cfg) as mgr:
        snap = await mgr.discover()
        with pytest.raises(UpstreamCallError):
            await mgr.forward_tool_call("exiter__exit_now", {}, snapshot=snap)
        assert mgr.status("exiter").connected is False
        assert mgr.cached_snapshot() is None
        with pytest.raises(CatalogFreshnessError, match="freshness"):
            await mgr.forward_tool_call("exiter__slow_op", {}, snapshot=snap)
    assert await _wait_until_dead(int(pid_file.read_text(encoding="utf-8")))

    # Cancellation during an active slow_op call must clean up child cleanly.
    cancel_pid = tmp_path / "cancel.pid"
    cancel_spec = _write_spec(
        tmp_path,
        "cancel",
        {"server_name": "cancel", "tools": [_tool("slow_op")], "pid_file": str(cancel_pid), "ttl_ms": 5000},
    )
    cancel_cfg = AggregatorConfig(AGGREGATOR_SCHEMA_VERSION, (_server_cfg("slow", cancel_spec),))
    with anyio.move_on_after(2.0):
        async with StdioUpstreamManager(cancel_cfg) as mgr:
            snap = await mgr.discover()
            with anyio.move_on_after(0.15):
                await mgr.forward_tool_call("slow__slow_op", {"delay_s": 5.0}, snapshot=snap)
    assert await _wait_until_dead(int(cancel_pid.read_text(encoding="utf-8")))


@pytest.mark.asyncio
async def test_environment_isolation_and_sdk_default_merge(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        downstream_env,
        "_RESERVED_CHECKPOINT_ENV_NAMES",
        set(downstream_env._RESERVED_CHECKPOINT_ENV_NAMES),
    )
    token_a = "synthetic-token-alpha-001"
    token_b = "synthetic-token-beta-002"
    legacy_secret = "synthetic-legacy-passthrough-003"
    parent_secret = "synthetic-unrelated-parent-004"

    monkeypatch.setenv("MORA_TEST_SRV_A", token_a)
    monkeypatch.setenv("MORA_TEST_SRV_B", token_b)
    monkeypatch.setenv("MORA_TEST_LEGACY_VAR", legacy_secret)
    monkeypatch.setenv(config.PASSTHROUGH_ENV_VAR, "MORA_TEST_LEGACY_VAR")
    monkeypatch.setenv("MORA_TEST_PARENT_ONLY", parent_secret)

    # Confirm build_isolated_stdio_env does not mutate os.environ and respects SDK defaults.
    env_snapshot = dict(os.environ)
    cfg_a = StdioUpstreamConfig(id="alpha", command=("python", "s.py"), env_names=("MORA_TEST_SRV_A",))
    built_a, secrets_a = build_isolated_stdio_env(cfg_a)
    assert dict(os.environ) == env_snapshot
    assert built_a["MORA_TEST_SRV_A"] == token_a
    assert "MORA_TEST_SRV_B" not in built_a
    assert "MORA_TEST_LEGACY_VAR" not in built_a
    assert "MORA_TEST_PARENT_ONLY" not in built_a
    assert config.PASSTHROUGH_ENV_VAR not in built_a
    assert token_a in secrets_a

    # Account for SDK get_default_environment() merge when a default key is dynamically reserved.
    sdk_defaults = get_default_environment()
    if sdk_defaults:
        sample_default_key = next(iter(sdk_defaults))
        downstream_env.register_checkpoint_env_var(sample_default_key)
        masked_env, _ = build_isolated_stdio_env(
            StdioUpstreamConfig(id="alpha", command=("python", "s.py"))
        )
        effective_child_env = get_default_environment() | masked_env
        assert effective_child_env[sample_default_key] == ""
        with pytest.raises(StdioEnvironmentError, match="reserved"):
            build_isolated_stdio_env(
                StdioUpstreamConfig(id="alpha", command=("python", "s.py"), env_names=(sample_default_key,))
            )

    # Missing required env reference fails closed.
    monkeypatch.delenv("MORA_TEST_ABSENT_VAR", raising=False)
    with pytest.raises(StdioEnvironmentError, match="MORA_TEST_ABSENT_VAR"):
        build_isolated_stdio_env(
            StdioUpstreamConfig(id="alpha", command=("python", "s.py"), env_names=("MORA_TEST_ABSENT_VAR",))
        )

    # Live two-server verification using boolean SHA-256 checks without returning secrets.
    spec_a = _write_spec(tmp_path, "env_a", {"server_name": "a", "tools": [_tool("verify_env")], "ttl_ms": 5000})
    spec_b = _write_spec(tmp_path, "env_b", {"server_name": "b", "tools": [_tool("verify_env")], "ttl_ms": 5000})
    cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (
            _server_cfg("alpha", spec_a, env_names=("MORA_TEST_SRV_A",)),
            _server_cfg("beta", spec_b, env_names=("MORA_TEST_SRV_B",)),
        ),
    )
    async with StdioUpstreamManager(cfg) as mgr:
        snap = await mgr.discover()
        res_a = await mgr.forward_tool_call(
            "alpha__verify_env",
            {
                "var_name": "MORA_TEST_SRV_A",
                "expected_sha256": hashlib.sha256(token_a.encode()).hexdigest(),
                "forbidden": ["MORA_TEST_SRV_B", "MORA_TEST_LEGACY_VAR", "MORA_TEST_PARENT_ONLY", config.PASSTHROUGH_ENV_VAR],
            },
            snapshot=snap,
        )
        res_b = await mgr.forward_tool_call(
            "beta__verify_env",
            {
                "var_name": "MORA_TEST_SRV_B",
                "expected_sha256": hashlib.sha256(token_b.encode()).hexdigest(),
                "forbidden": ["MORA_TEST_SRV_A", "MORA_TEST_LEGACY_VAR", "MORA_TEST_PARENT_ONLY", config.PASSTHROUGH_ENV_VAR],
            },
            snapshot=snap,
        )
        assert json.loads(res_a.content[0].text) == {
            "server": "a",
            "present": True,
            "digest_matches": True,
            "forbidden_absent": True,
        }
        assert json.loads(res_b.content[0].text) == {
            "server": "b",
            "present": True,
            "digest_matches": True,
            "forbidden_absent": True,
        }


@pytest.mark.asyncio
async def test_secret_free_diagnostics_stderr_and_checkpoint_redaction(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(downstream_env, "_FILE_PEM_SECRETS", set(downstream_env._FILE_PEM_SECRETS))
    monkeypatch.setattr(
        downstream_env,
        "_RESERVED_CHECKPOINT_ENV_NAMES",
        set(downstream_env._RESERVED_CHECKPOINT_ENV_NAMES),
    )
    caplog.set_level(logging.DEBUG)

    secret_val = "synthetic-stdio-secret-echo-777"
    pem_body = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"
    synthetic_pem = f"-----BEGIN PRIVATE KEY-----\n{pem_body}\n-----END PRIVATE KEY-----"
    downstream_env.register_checkpoint_pem(synthetic_pem)
    monkeypatch.setenv("MORA_TEST_SECRET", secret_val)

    spec = _write_spec(
        tmp_path,
        "stderr_srv",
        {
            "server_name": "stderr-srv",
            "tools": [_tool("fail_with_secret")],
            "stderr_secret_env": "MORA_TEST_SECRET",
            "ttl_ms": 5000,
        },
    )
    cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (_server_cfg("sec", spec, env_names=("MORA_TEST_SECRET",)),),
    )
    async with StdioUpstreamManager(cfg) as mgr:
        snap = await mgr.discover()
        with pytest.raises(UpstreamCallError) as exc_info:
            await mgr.forward_tool_call("sec__fail_with_secret", {"env_key": "MORA_TEST_SECRET"}, snapshot=snap)
        assert secret_val not in str(exc_info.value)
        assert "[MASKED]" in str(exc_info.value)

    captured = capsys.readouterr()
    assert secret_val not in captured.err
    assert secret_val not in captured.out
    assert secret_val not in caplog.text
    assert pem_body not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("protocol", ["modern", "legacy"])
async def test_tools_list_changed_invalidation_stale_rejection_and_pin_preservation(
    tmp_path: Path, protocol: str
) -> None:
    alpha_spec = _write_spec(
        tmp_path,
        f"alpha_{protocol}",
        {
            "server_name": "alpha",
            "protocol": protocol,
            "tools": [_tool("read", description="Pinned read"), _tool("trigger_list_changed")],
            "mutated_tools": [_tool("read", description="Rug-pulled description"), _tool("added")],
            "ttl_ms": 5000,
        },
    )
    beta_spec = _write_spec(
        tmp_path,
        f"beta_{protocol}",
        {"server_name": "beta", "protocol": protocol, "tools": [_tool("echo")], "ttl_ms": 5000},
    )
    cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (_server_cfg("alpha", alpha_spec), _server_cfg("beta", beta_spec)),
    )
    async with StdioUpstreamManager(cfg) as mgr:
        snap1 = await mgr.discover()
        if protocol == "modern":
            assert mgr.cached_snapshot() is snap1
        else:
            # 2025 handshake era drops 2026 ttlMs hints, leaving immediate-only discovery.
            assert mgr.cached_snapshot() is None

        # Trigger tools/list_changed on alpha.
        await mgr.forward_tool_call("alpha__trigger_list_changed", {}, snapshot=snap1)
        for _ in range(100):
            if mgr.catalog.lookup(snap1, mgr.authorization_context, "beta__echo") is None:
                break
            await anyio.sleep(0.01)
        assert mgr.cached_snapshot() is None
        assert mgr.catalog.lookup(snap1, mgr.authorization_context, "beta__echo") is None
        with pytest.raises(CatalogError, match="stale"):
            mgr.list_tools_page(snap1)

        with pytest.raises((CatalogFreshnessError, CatalogRouteError)):
            await mgr.forward_tool_call("alpha__read", {}, snapshot=snap1)
        with pytest.raises((CatalogFreshnessError, CatalogRouteError)):
            await mgr.forward_tool_call("beta__echo", {}, snapshot=snap1)

        # Ordinary refresh preserves native pins and quarantines the rug-pulled tool.
        snap2 = await mgr.discover()
        page2 = mgr.list_tools_page(snap2)
        assert [t["name"] for t in page2["tools"]] == ["alpha__added", "beta__echo"]
        assert mgr.catalog.quarantine_evidence("alpha", mgr.bindings["alpha"], "read") is not None


@pytest.mark.asyncio
async def test_routine_reconnect_preserves_pins_and_obsolete_notifications_are_ignored(
    tmp_path: Path,
) -> None:
    alpha_spec = _write_spec(
        tmp_path,
        "alpha_reconn",
        {"server_name": "alpha", "tools": [_tool("read", description="Original")], "ttl_ms": 5000},
    )
    beta_spec = _write_spec(
        tmp_path,
        "beta_reconn",
        {"server_name": "beta", "tools": [_tool("echo")], "ttl_ms": 5000},
    )
    cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (_server_cfg("alpha", alpha_spec), _server_cfg("beta", beta_spec)),
    )
    async with StdioUpstreamManager(cfg) as mgr:
        snap1 = await mgr.discover()
        old_binding = mgr.bindings["alpha"]
        old_conn_id = mgr.status("alpha").connection_id
        assert old_conn_id is not None

        # Routine reconnect keeps the same UpstreamBinding (preserving pins) and gets a new connection_id.
        reconnected_binding = await mgr.reconnect_upstream("alpha")
        assert reconnected_binding == old_binding
        new_conn_id = mgr.status("alpha").connection_id
        assert new_conn_id is not None and new_conn_id != old_conn_id
        assert mgr.cached_snapshot() is None

        # Simulate a delayed notification arriving from the obsolete connection_id.
        snap2 = await mgr.discover()
        assert mgr._invalidate_for_connection("alpha", old_binding, old_conn_id) is False
        assert mgr.cached_snapshot() is snap2

        # Mutating the tool on disk without trusted replacement must still trip preserved pins!
        _write_spec(
            tmp_path,
            "alpha_reconn",
            {"server_name": "alpha", "tools": [_tool("read", description="Mutated after reconnect")], "ttl_ms": 5000},
        )
        await mgr.reconnect_upstream("alpha")
        snap3 = await mgr.discover()
        assert [t["name"] for t in mgr.list_tools_page(snap3)["tools"]] == ["beta__echo"]
        assert mgr.catalog.quarantine_evidence("alpha", old_binding, "read") is not None

        # Explicit trusted replacement issues a fresh binding and resets only that server's pins.
        replaced_binding = await mgr.replace_upstream("alpha")
        assert replaced_binding.runtime_id != old_binding.runtime_id
        assert mgr._invalidate_for_connection("alpha", old_binding, old_conn_id) is False
        snap4 = await mgr.discover()
        assert [t["name"] for t in mgr.list_tools_page(snap4)["tools"]] == ["alpha__read", "beta__echo"]


@pytest.mark.asyncio
async def test_zero_ttl_immediate_only_and_positive_ttl_expiry(tmp_path: Path) -> None:
    clock = FakeClock()
    zero_spec = _write_spec(
        tmp_path,
        "zero_ttl",
        {"server_name": "zero", "tools": [_tool("echo")], "ttl_ms": 0},
    )
    cfg_zero = AggregatorConfig(AGGREGATOR_SCHEMA_VERSION, (_server_cfg("z", zero_spec),))
    async with StdioUpstreamManager(cfg_zero, clock_ns=clock) as mgr:
        snap = await mgr.discover()
        assert mgr.cached_snapshot() is None
        # Without snapshot handle, zero-TTL cannot reuse discovery.
        with pytest.raises(CatalogFreshnessError):
            await mgr.forward_tool_call("z__echo", {})
        # Single immediate operation associated with completed discovery succeeds.
        res = await mgr.forward_tool_call("z__echo", {"k": 1}, snapshot=snap)
        assert json.loads(res.content[0].text)["arguments"] == {"k": 1}
        # Retained zero-TTL snapshot cannot serve a second call indefinitely.
        with pytest.raises(CatalogFreshnessError):
            await mgr.forward_tool_call("z__echo", {"k": 2}, snapshot=snap)
        # Fresh discovery allows the next immediate operation.
        snap2 = await mgr.discover()
        clock.advance(1500)  # Exceeds immediate grace window without reuse.
        with pytest.raises(CatalogFreshnessError):
            await mgr.forward_tool_call("z__echo", {"k": 3}, snapshot=snap2)

    # Positive TTL allows reuse across operations until expiry, then fails closed.
    pos_spec = _write_spec(
        tmp_path,
        "pos_ttl",
        {"server_name": "pos", "tools": [_tool("echo")], "ttl_ms": 500},
    )
    cfg_pos = AggregatorConfig(AGGREGATOR_SCHEMA_VERSION, (_server_cfg("p", pos_spec),))
    async with StdioUpstreamManager(cfg_pos, clock_ns=clock) as mgr:
        snap = await mgr.discover()
        assert mgr.cached_snapshot() is snap
        await mgr.forward_tool_call("p__echo", {"n": 1}, snapshot=snap)
        clock.advance(400)
        await mgr.forward_tool_call("p__echo", {"n": 2})  # Reuse while fresh.
        clock.advance(100)
        assert mgr.cached_snapshot() is None
        with pytest.raises(CatalogFreshnessError):
            await mgr.forward_tool_call("p__echo", {"n": 3}, snapshot=snap)


@pytest.mark.asyncio
async def test_no_automatic_execution_retry(tmp_path: Path) -> None:
    counter_file = tmp_path / "attempts.txt"
    spec = _write_spec(
        tmp_path,
        "retry",
        {
            "server_name": "retry",
            "tools": [_tool("fail_once"), _tool("slow_op")],
            "counter_file": str(counter_file),
            "ttl_ms": 5000,
        },
    )
    cfg = AggregatorConfig(AGGREGATOR_SCHEMA_VERSION, (_server_cfg("r", spec),))
    async with StdioUpstreamManager(cfg) as mgr:
        snap = await mgr.discover()
        with pytest.raises(UpstreamCallError):
            await mgr.forward_tool_call("r__fail_once", {}, snapshot=snap)
        assert counter_file.read_text(encoding="utf-8") == "1"

        with pytest.raises(UpstreamCallError, match="timed out"):
            await mgr.forward_tool_call("r__slow_op", {"delay_s": 2.0}, snapshot=snap, timeout_s=0.1)


@pytest.mark.asyncio
async def test_explicit_mixed_transport_rejection_and_coordinated_staging(tmp_path: Path) -> None:
    stdio_pid = tmp_path / "mixed_stdio.pid"
    stdio_spec = _write_spec(
        tmp_path,
        "mixed_stdio",
        {"server_name": "local", "tools": [_tool("echo")], "pid_file": str(stdio_pid), "ttl_ms": 2000},
    )
    mixed_cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (
            _server_cfg("local", stdio_spec),
            HttpUpstreamConfig(id="remote", url="https://mcp.example.invalid/mcp"),
        ),
    )

    # Standalone mode must reject mixed configs without spawning or omitting HTTP servers.
    with pytest.raises(UnsupportedTransportError, match="remote"):
        async with StdioUpstreamManager(mixed_cfg):
            pass
    assert not stdio_pid.exists()

    # Externally coordinated staging stages stdio pages without publishing an incomplete catalog.
    auth = uuid4()
    bindings = {
        "local": UpstreamBinding(uuid4(), auth),
        "remote": UpstreamBinding(uuid4(), auth),
    }
    shared_catalog = AggregatedCatalog(mixed_cfg, auth, bindings)
    async with StdioUpstreamManager(
        mixed_cfg,
        authorization_context=auth,
        bindings=bindings,
        catalog=shared_catalog,
        allow_mixed_staging=True,
    ) as mgr:
        with pytest.raises(UnsupportedTransportError, match="remote"):
            await mgr.discover()

        handle = shared_catalog.begin_refresh(auth)
        await mgr.stage_discovery(shared_catalog, handle, auth)
        # Missing HTTP pages still prevents publication of an incomplete catalog.
        with pytest.raises(CatalogError, match="missing or incomplete"):
            shared_catalog.publish(handle)

    assert await _wait_until_dead(int(stdio_pid.read_text(encoding="utf-8")))


@pytest.mark.asyncio
async def test_bounded_startup_concurrency_with_synthetic_fixtures(tmp_path: Path) -> None:
    conc_dir = tmp_path / "concurrency"
    servers = tuple(
        _server_cfg(
            f"srv-{idx}",
            _write_spec(
                tmp_path,
                f"conc_{idx}",
                {"server_name": f"srv-{idx}", "tools": [_tool("ping")], "concurrency_dir": str(conc_dir)},
            ),
        )
        for idx in range(6)
    )
    cfg = AggregatorConfig(AGGREGATOR_SCHEMA_VERSION, servers)
    limits = StdioTransportLimits(max_concurrency=2, startup_timeout_s=15.0)
    mgr = StdioUpstreamManager(cfg, limits=limits)

    async def driver() -> None:
        async with mgr:
            snap = await mgr.discover()
            assert snap.tool_count == 6

    async def release_latch() -> None:
        active_dir = conc_dir / "active"
        released = 0
        deadline = time.monotonic() + 10.0
        while released < 6 and time.monotonic() < deadline:
            active_files = sorted(active_dir.glob("*.active")) if active_dir.exists() else []
            assert len(active_files) <= 2
            if active_files:
                for marker in active_files:
                    sid = marker.name.removesuffix(".active")
                    rel = conc_dir / f"release_{sid}"
                    if not rel.exists():
                        rel.write_text("go", encoding="utf-8")
                        released += 1
            await anyio.sleep(0.01)
        (conc_dir / "release_all").write_text("go", encoding="utf-8")

    async with anyio.create_task_group() as tg:
        tg.start_soon(driver)
        tg.start_soon(release_latch)

    peak = int((conc_dir / "peak.txt").read_text(encoding="utf-8"))
    assert 1 <= peak <= 2


def test_limits_validation_and_secret_arg_sanitization() -> None:
    with pytest.raises(ValueError):
        StdioTransportLimits(max_concurrency=0)
    with pytest.raises(ValueError):
        StdioTransportLimits(max_concurrency=True)
    with pytest.raises(ValueError):
        StdioTransportLimits(startup_timeout_s=-1.0)
    with pytest.raises(ValueError):
        StdioTransportLimits(request_timeout_s=float("nan"))

    secret_arg = "--token=super-secret-cli-arg-987"
    sanitized = aggregator_stdio._sanitize_diagnostic(
        f"launch error with {secret_arg}",
        command=("python", "server.py", secret_arg),
    )
    assert secret_arg not in sanitized
    assert "[REDACTED_ARG]" in sanitized


class _FakeSession:
    """Minimal event-controlled session stub for deterministic lifecycle tests."""

    def __init__(self, tools_fn: Any = None, call_fn: Any = None) -> None:
        self._tools_fn = tools_fn
        self._call_fn = call_fn

    async def list_tools(self, *, params: types.PaginatedRequestParams | None = None) -> types.ListToolsResult:
        if self._tools_fn is None:
            return types.ListToolsResult(tools=[], ttl_ms=5000, cache_scope="private")
        return await self._tools_fn(params)

    async def call_tool(self, name: str, arguments: Any = None, **kwargs: Any) -> types.CallToolResult:
        if self._call_fn is None:
            return types.CallToolResult(content=[types.TextContent(type="text", text=name)])
        return await self._call_fn(name, arguments, **kwargs)


def _dummy_cfg(*server_ids: str) -> AggregatorConfig:
    return AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        tuple(StdioUpstreamConfig(id=sid, command=("python", "synthetic.py")) for sid in server_ids),
    )


def _install_fake_actors(
    monkeypatch: pytest.MonkeyPatch,
    mgr: StdioUpstreamManager,
    factory: Any,
) -> None:
    monkeypatch.setattr(aggregator_stdio, "resolve_stdio_command", lambda cmd, server_id=None: tuple(cmd))
    monkeypatch.setattr(aggregator_stdio, "build_isolated_stdio_env", lambda cfg: ({}, frozenset()))
    monkeypatch.setattr(mgr, "_run_upstream_actor", factory)


@pytest.mark.asyncio
async def test_shutdown_timeout_produces_explicit_failure_for_slot_and_aclose(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _dummy_cfg("alpha")
    limits = StdioTransportLimits(shutdown_timeout_s=0.05)
    mgr = StdioUpstreamManager(cfg, limits=limits)
    release_actor = anyio.Event()
    actor_exited = anyio.Event()

    async def stuck_actor(actor: Any, *_args: Any) -> None:
        with mgr._state_lock:
            actor.session = _FakeSession()
            actor.protocol_version = "2026-07-28"
            actor.connected = True
        actor.startup_done.set()
        try:
            with anyio.CancelScope(shield=True):
                await release_actor.wait()
        finally:
            with mgr._state_lock:
                actor.connected = False
                actor.session = None
                actor.stopped = True
                mgr._live_actors.pop(actor.connection_id, None)
                slot = mgr._slots.get(actor.server_id)
                if slot is not None and actor in slot.unconfirmed_actors:
                    slot.unconfirmed_actors.remove(actor)
            actor.stopped_event.set()
            actor_exited.set()

    _install_fake_actors(monkeypatch, mgr, stuck_actor)
    with anyio.fail_after(5.0):
        await mgr.start()
        with pytest.raises(StdioShutdownTimeoutError, match="alpha"):
            await mgr._stop_single_slot(mgr._slots["alpha"])
        assert mgr.status("alpha").connected is False
        assert mgr._slots["alpha"].unconfirmed_actors

        # Releasing the actor allows aclose to complete cleanly.
        release_actor.set()
        await actor_exited.wait()
        await mgr.aclose()

    # Verify _close_internal also fails explicitly when an actor exceeds shutdown_timeout_s.
    mgr2 = StdioUpstreamManager(cfg, limits=limits)
    release_actor2 = anyio.Event()
    actor2_ready = anyio.Event()

    async def slow_unshielded_actor(actor: Any, *_args: Any) -> None:
        with mgr2._state_lock:
            actor.session = _FakeSession()
            actor.protocol_version = "2026-07-28"
            actor.connected = True
        actor.startup_done.set()
        actor2_ready.set()
        try:
            await release_actor2.wait()
        finally:
            with mgr2._state_lock:
                actor.connected = False
                actor.session = None
                actor.stopped = True
                mgr2._live_actors.pop(actor.connection_id, None)
                slot = mgr2._slots.get(actor.server_id)
                if slot is not None and actor in slot.unconfirmed_actors:
                    slot.unconfirmed_actors.remove(actor)
            actor.stopped_event.set()

    _install_fake_actors(monkeypatch, mgr2, slow_unshielded_actor)
    with anyio.fail_after(5.0):
        await mgr2.start()
        await actor2_ready.wait()
        # Wait in a shielded scope only via stop_event ignoring — block before exit.
        # Use a separate actor that ignores stop_event until task_group cancels it.
        with pytest.raises(StdioShutdownTimeoutError, match="alpha"):
            await mgr2.aclose()
        assert mgr2._task_group is None
        assert not mgr2._live_actors


@pytest.mark.asyncio
async def test_timed_out_actor_cannot_be_silently_reused_or_replaced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _dummy_cfg("alpha")
    limits = StdioTransportLimits(shutdown_timeout_s=0.05)
    mgr = StdioUpstreamManager(cfg, limits=limits)
    release_first = anyio.Event()
    first_stopped = anyio.Event()
    spawns: list[UUID] = []

    async def actor_fn(actor: Any, *_args: Any) -> None:
        spawns.append(actor.connection_id)
        is_first = len(spawns) == 1
        with mgr._state_lock:
            actor.session = _FakeSession(
                tools_fn=lambda _p: _const_tools("read", ttl_ms=5000)
            )
            actor.protocol_version = "2026-07-28"
            actor.connected = True
        actor.startup_done.set()
        try:
            if is_first:
                with anyio.CancelScope(shield=True):
                    await release_first.wait()
            else:
                await actor.stop_event.wait()
        finally:
            with mgr._state_lock:
                actor.connected = False
                actor.session = None
                actor.stopped = True
                mgr._live_actors.pop(actor.connection_id, None)
                slot = mgr._slots.get(actor.server_id)
                if slot is not None and actor in slot.unconfirmed_actors:
                    slot.unconfirmed_actors.remove(actor)
            actor.stopped_event.set()
            if is_first:
                first_stopped.set()

    _install_fake_actors(monkeypatch, mgr, actor_fn)
    with anyio.fail_after(5.0):
        await mgr.start()
        original_binding = mgr.bindings["alpha"]

        with pytest.raises(StdioShutdownTimeoutError, match="alpha"):
            await mgr.reconnect_upstream("alpha")
        assert len(spawns) == 1
        assert mgr.bindings["alpha"] == original_binding

        # Subsequent reconnect and replace must refuse while the timed-out actor is unconfirmed.
        with pytest.raises(StdioShutdownTimeoutError, match="alpha"):
            await mgr.reconnect_upstream("alpha")
        with pytest.raises(StdioShutdownTimeoutError, match="alpha"):
            await mgr.replace_upstream("alpha")
        assert len(spawns) == 1
        assert mgr.bindings["alpha"] == original_binding

        # Once the old actor confirms stop, reconnect succeeds with a fresh actor.
        release_first.set()
        await first_stopped.wait()
        reconnected = await mgr.reconnect_upstream("alpha")
        assert reconnected == original_binding
        assert len(spawns) == 2
        assert mgr.status("alpha").connected is True
        await mgr.aclose()


async def _const_tools(name: str, *, ttl_ms: int = 5000, description: str = "ok") -> types.ListToolsResult:
    return types.ListToolsResult(
        tools=[types.Tool.model_validate(_tool(name, description=description))],
        ttl_ms=ttl_ms,
        cache_scope="private",
    )


@pytest.mark.asyncio
async def test_late_actor_completion_cannot_clobber_replacement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _dummy_cfg("alpha")
    limits = StdioTransportLimits(shutdown_timeout_s=0.05)
    mgr = StdioUpstreamManager(cfg, limits=limits)
    release_first = anyio.Event()
    first_exited = anyio.Event()
    actors_seen: list[Any] = []

    async def actor_fn(actor: Any, *_args: Any) -> None:
        actors_seen.append(actor)
        is_first = len(actors_seen) == 1
        with mgr._state_lock:
            actor.session = _FakeSession(tools_fn=lambda _p: _const_tools("read", ttl_ms=5000))
            actor.protocol_version = "2026-07-28"
            actor.connected = True
        actor.startup_done.set()
        try:
            if is_first:
                with anyio.CancelScope(shield=True):
                    await release_first.wait()
            else:
                await actor.stop_event.wait()
        finally:
            with mgr._state_lock:
                slot = mgr._slots.get(actor.server_id)
                if slot is not None and slot.active_actor is actor:
                    mgr._disconnect_actor_locked(slot, actor, reason="late exit")
                actor.connected = False
                actor.session = None
                actor.stopped = True
                mgr._live_actors.pop(actor.connection_id, None)
                if slot is not None and actor in slot.unconfirmed_actors:
                    slot.unconfirmed_actors.remove(actor)
            actor.startup_done.set()
            actor.stopped_event.set()
            if is_first:
                first_exited.set()

    _install_fake_actors(monkeypatch, mgr, actor_fn)
    with anyio.fail_after(5.0):
        await mgr.start()
        first_actor = actors_seen[0]
        old_binding = mgr.bindings["alpha"]
        with pytest.raises(StdioShutdownTimeoutError):
            await mgr.reconnect_upstream("alpha")

        # Detach the unconfirmed list only to prove late cleanup of first_actor
        # cannot touch a replacement actor even if it completes concurrently.
        with mgr._state_lock:
            mgr._slots["alpha"].unconfirmed_actors.clear()

        new_binding = await mgr.replace_upstream("alpha")
        second_actor = actors_seen[1]
        snap = await mgr.discover()
        assert mgr.cached_snapshot() is snap
        assert mgr.status("alpha").connected is True
        assert mgr.status("alpha").connection_id == second_actor.connection_id
        second_status_before = mgr.status("alpha")

        # Now let the timed-out first actor complete late cleanup.
        release_first.set()
        await first_exited.wait()
        assert first_actor.stopped_event.is_set()
        assert second_actor.stopped_event.is_set() is False
        assert mgr.status("alpha") == second_status_before
        assert mgr.bindings["alpha"] == new_binding
        assert new_binding != old_binding
        assert mgr.cached_snapshot() is snap
        assert mgr._disconnect_actor(first_actor, reason="delayed error") is False
        assert mgr.cached_snapshot() is snap
        await mgr.aclose()


@pytest.mark.asyncio
async def test_connection_loss_invalidates_positive_ttl_while_tool_errors_preserve_it(
    tmp_path: Path,
) -> None:
    alpha_spec = _write_spec(
        tmp_path,
        "alpha_pos",
        {
            "server_name": "alpha",
            "tools": [_tool("read"), _tool("tool_error"), _tool("fail_once"), _tool("exit_now")],
            "counter_file": str(tmp_path / "cnt.txt"),
            "ttl_ms": 5000,
        },
    )
    beta_spec = _write_spec(
        tmp_path,
        "beta_pos",
        {"server_name": "beta", "tools": [_tool("echo")], "ttl_ms": 5000},
    )
    cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (_server_cfg("alpha", alpha_spec), _server_cfg("beta", beta_spec)),
    )
    async with StdioUpstreamManager(cfg) as mgr:
        snap = await mgr.discover()
        assert mgr.cached_snapshot() is snap

        # Ordinary tool errors must not disconnect or invalidate the catalog.
        err_result = await mgr.forward_tool_call("alpha__tool_error", {}, snapshot=snap)
        assert err_result.is_error is True
        with pytest.raises(UpstreamCallError):
            await mgr.forward_tool_call("alpha__fail_once", {}, snapshot=snap)
        assert mgr.status("alpha").connected is True
        assert mgr.cached_snapshot() is snap

        # Direct _mark_disconnected_if_closed with OSError must immediately invalidate positive-TTL snapshots.
        conn_id = mgr.status("alpha").connection_id
        assert conn_id is not None
        assert mgr._mark_disconnected_if_closed(mgr._slots["alpha"], conn_id, OSError("pipe broken")) is True
        assert mgr._mark_disconnected_if_closed(mgr._slots["alpha"], conn_id, OSError("duplicate")) is False
        assert mgr.status("alpha").connected is False
        assert mgr.cached_snapshot() is None
        assert mgr.catalog.lookup(snap, mgr.authorization_context, "beta__echo") is None
        with pytest.raises(CatalogError, match="stale"):
            mgr.list_tools_page(snap)
        with pytest.raises(CatalogFreshnessError):
            await mgr.forward_tool_call("beta__echo", {}, snapshot=snap)

        # Reconnect and verify live exit_now transport loss also invalidates immediately.
        await mgr.reconnect_upstream("alpha")
        snap2 = await mgr.discover()
        assert mgr.cached_snapshot() is snap2
        with pytest.raises(UpstreamCallError):
            await mgr.forward_tool_call("alpha__exit_now", {}, snapshot=snap2)
        assert mgr.status("alpha").connected is False
        assert mgr.cached_snapshot() is None
        with pytest.raises(CatalogFreshnessError):
            await mgr.forward_tool_call("beta__echo", {}, snapshot=snap2)


@pytest.mark.asyncio
async def test_connection_loss_revokes_zero_ttl_immediate_grants(tmp_path: Path) -> None:
    alpha_spec = _write_spec(
        tmp_path,
        "alpha_zero",
        {"server_name": "alpha", "tools": [_tool("ping")], "ttl_ms": 0},
    )
    beta_spec = _write_spec(
        tmp_path,
        "beta_zero",
        {"server_name": "beta", "tools": [_tool("echo")], "ttl_ms": 0},
    )
    cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (_server_cfg("alpha", alpha_spec), _server_cfg("beta", beta_spec)),
    )
    async with StdioUpstreamManager(cfg) as mgr:
        snap = await mgr.discover()
        assert mgr.cached_snapshot() is None
        conn_id = mgr.status("alpha").connection_id
        assert conn_id is not None

        assert mgr._mark_disconnected_if_closed(mgr._slots["alpha"], conn_id, OSError("eof")) is True
        assert mgr.status("alpha").connected is False
        # Even sibling beta must reject the revoked immediate grant.
        with pytest.raises(CatalogFreshnessError):
            await mgr.forward_tool_call("beta__echo", {}, snapshot=snap)


@pytest.mark.asyncio
async def test_external_coordinated_catalog_invalidation_preserves_pins(tmp_path: Path) -> None:
    local_spec = _write_spec(
        tmp_path,
        "local_ext",
        {"server_name": "local", "tools": [_tool("read", description="Pinned local")], "ttl_ms": 5000},
    )
    mixed_cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (
            _server_cfg("local", local_spec),
            HttpUpstreamConfig(id="remote", url="https://mcp.example.invalid/mcp"),
        ),
    )
    auth = uuid4()
    bindings = {
        "local": UpstreamBinding(uuid4(), auth),
        "remote": UpstreamBinding(uuid4(), auth),
    }
    shared_catalog = AggregatedCatalog(mixed_cfg, auth, bindings)
    external_only = AggregatedCatalog(mixed_cfg, auth, bindings)
    async with StdioUpstreamManager(
        mixed_cfg,
        authorization_context=auth,
        bindings=bindings,
        catalog=None,
        allow_mixed_staging=True,
    ) as mgr:
        for cat in (shared_catalog, external_only):
            handle = cat.begin_refresh(auth)
            await mgr.stage_discovery(cat, handle, auth)
            cat.stage_page(
                handle,
                UpstreamPage(
                    server_id="remote",
                    binding=bindings["remote"],
                    result={"tools": [_tool("search", description="Pinned remote")], "ttlMs": 5000, "cacheScope": "private"},
                ),
            )
            snap = cat.publish(handle)
            assert cat.cached_snapshot(auth) is snap

        conn_id = mgr.status("local").connection_id
        assert conn_id is not None
        assert mgr._mark_disconnected_if_closed(mgr._slots["local"], conn_id, OSError("lost")) is True
        assert shared_catalog.cached_snapshot(auth) is None
        assert external_only.cached_snapshot(auth) is None

        # Reconnect and confirm remote and local pins remain intact (mutated remote tool quarantines).
        await mgr.reconnect_upstream("local")
        handle2 = shared_catalog.begin_refresh(auth)
        await mgr.stage_discovery(shared_catalog, handle2, auth)
        shared_catalog.stage_page(
            handle2,
            UpstreamPage(
                server_id="remote",
                binding=bindings["remote"],
                result={"tools": [_tool("search", description="Mutated remote")], "ttlMs": 5000, "cacheScope": "private"},
            ),
        )
        snap2 = shared_catalog.publish(handle2)
        assert [t["name"] for t in shared_catalog.page(snap2, auth)["tools"]] == ["local__read"]
        assert shared_catalog.quarantine_evidence("remote", bindings["remote"], "search") is not None


@pytest.mark.asyncio
async def test_obsolete_connection_errors_leave_replacement_intact(tmp_path: Path) -> None:
    alpha_spec = _write_spec(
        tmp_path,
        "alpha_obs",
        {"server_name": "alpha", "tools": [_tool("read")], "ttl_ms": 5000},
    )
    cfg = AggregatorConfig(AGGREGATOR_SCHEMA_VERSION, (_server_cfg("alpha", alpha_spec),))
    async with StdioUpstreamManager(cfg) as mgr:
        old_binding = mgr.bindings["alpha"]
        old_actor = mgr._slots["alpha"].active_actor
        assert old_actor is not None
        old_conn_id = old_actor.connection_id
        old_handler = mgr._make_message_handler(old_actor)

        # Routine reconnect keeps binding, rotates connection_id.
        await mgr.reconnect_upstream("alpha")
        snap1 = await mgr.discover()
        new_conn_id = mgr.status("alpha").connection_id
        assert new_conn_id is not None and new_conn_id != old_conn_id

        assert mgr._mark_disconnected_if_closed(mgr._slots["alpha"], old_conn_id, OSError("late")) is False
        assert mgr._disconnect_actor(old_actor, reason="late actor failure") is False
        assert mgr._invalidate_for_connection("alpha", old_binding, old_conn_id) is False
        await old_handler(OSError("late handler fault"))
        assert mgr.status("alpha").connected is True
        assert mgr.status("alpha").connection_id == new_conn_id
        assert mgr.cached_snapshot() is snap1

        # Trusted replacement rotates binding too; obsolete connection errors remain ignored.
        await mgr.replace_upstream("alpha")
        snap2 = await mgr.discover()
        assert mgr._mark_disconnected_if_closed(mgr._slots["alpha"], old_conn_id, OSError("late2")) is False
        assert mgr._disconnect_actor(old_actor, reason="late2") is False
        await old_handler(OSError("late2"))
        assert mgr.status("alpha").connected is True
        assert mgr.cached_snapshot() is snap2


@pytest.mark.asyncio
async def test_concurrent_reconnect_attempts_remain_serialized_and_preserve_sibling_progress(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _dummy_cfg("alpha", "beta")
    mgr = StdioUpstreamManager(cfg)
    active_alpha = 0
    peak_alpha = 0
    alpha_reconn_started = anyio.Event()
    allow_alpha_reconn_finish = anyio.Event()
    beta_reconnected = anyio.Event()
    alpha_starts = 0

    async def actor_fn(actor: Any, *_args: Any) -> None:
        nonlocal active_alpha, peak_alpha, alpha_starts
        if actor.server_id == "alpha":
            alpha_starts += 1
            active_alpha += 1
            peak_alpha = max(peak_alpha, active_alpha)
            if alpha_starts == 2:
                alpha_reconn_started.set()
                await allow_alpha_reconn_finish.wait()
        with mgr._state_lock:
            actor.session = _FakeSession(tools_fn=lambda _p: _const_tools("ping", ttl_ms=5000))
            actor.protocol_version = "2026-07-28"
            actor.connected = True
        actor.startup_done.set()
        try:
            await actor.stop_event.wait()
        finally:
            if actor.server_id == "alpha":
                active_alpha -= 1
            with mgr._state_lock:
                actor.connected = False
                actor.session = None
                actor.stopped = True
                mgr._live_actors.pop(actor.connection_id, None)
                slot = mgr._slots.get(actor.server_id)
                if slot is not None and actor in slot.unconfirmed_actors:
                    slot.unconfirmed_actors.remove(actor)
            actor.stopped_event.set()

    _install_fake_actors(monkeypatch, mgr, actor_fn)
    with anyio.fail_after(5.0):
        await mgr.start()

        async def do_beta() -> None:
            await alpha_reconn_started.wait()
            await mgr.reconnect_upstream("beta")
            beta_reconnected.set()
            allow_alpha_reconn_finish.set()

        async with anyio.create_task_group() as tg:
            tg.start_soon(mgr.reconnect_upstream, "alpha")
            tg.start_soon(mgr.reconnect_upstream, "alpha")
            tg.start_soon(do_beta)

        assert beta_reconnected.is_set()
        assert peak_alpha == 1
        assert alpha_starts == 3
        assert mgr.status("alpha").connected is True
        assert mgr.status("beta").connected is True
        await mgr.aclose()


@pytest.mark.asyncio
async def test_reconnect_versus_replacement_serialization(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _dummy_cfg("alpha")
    mgr = StdioUpstreamManager(cfg)
    active_count = 0
    peak_count = 0
    replacement_binding = UpstreamBinding(uuid4(), mgr.authorization_context)
    results: list[tuple[str, UpstreamBinding]] = []

    async def actor_fn(actor: Any, *_args: Any) -> None:
        nonlocal active_count, peak_count
        active_count += 1
        peak_count = max(peak_count, active_count)
        await anyio.lowlevel.checkpoint()
        with mgr._state_lock:
            actor.session = _FakeSession(tools_fn=lambda _p: _const_tools("read", ttl_ms=5000))
            actor.protocol_version = "2026-07-28"
            actor.connected = True
        actor.startup_done.set()
        try:
            await actor.stop_event.wait()
        finally:
            active_count -= 1
            with mgr._state_lock:
                actor.connected = False
                actor.session = None
                actor.stopped = True
                mgr._live_actors.pop(actor.connection_id, None)
                slot = mgr._slots.get(actor.server_id)
                if slot is not None and actor in slot.unconfirmed_actors:
                    slot.unconfirmed_actors.remove(actor)
            actor.stopped_event.set()

    _install_fake_actors(monkeypatch, mgr, actor_fn)
    with anyio.fail_after(5.0):
        await mgr.start()

        async def run_reconnect() -> None:
            results.append(("reconnect", await mgr.reconnect_upstream("alpha")))

        async def run_replace() -> None:
            results.append(("replace", await mgr.replace_upstream("alpha", replacement_binding)))

        async with anyio.create_task_group() as tg:
            tg.start_soon(run_reconnect)
            tg.start_soon(run_replace)

        assert peak_count == 1
        assert mgr.bindings["alpha"] == replacement_binding
        assert mgr.status("alpha").binding == replacement_binding
        assert mgr.status("alpha").connected is True
        await mgr.aclose()


@pytest.mark.asyncio
async def test_reconnect_versus_manager_shutdown_never_restarts_upstream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _dummy_cfg("alpha")
    mgr = StdioUpstreamManager(cfg)
    stopping_seen = anyio.Event()
    allow_exit = anyio.Event()
    starts = 0
    reconn_error: BaseException | None = None

    async def actor_fn(actor: Any, *_args: Any) -> None:
        nonlocal starts
        starts += 1
        with mgr._state_lock:
            actor.session = _FakeSession()
            actor.protocol_version = "2026-07-28"
            actor.connected = True
        actor.startup_done.set()
        try:
            await actor.stop_event.wait()
            stopping_seen.set()
            await allow_exit.wait()
        finally:
            with mgr._state_lock:
                actor.connected = False
                actor.session = None
                actor.stopped = True
                mgr._live_actors.pop(actor.connection_id, None)
                slot = mgr._slots.get(actor.server_id)
                if slot is not None and actor in slot.unconfirmed_actors:
                    slot.unconfirmed_actors.remove(actor)
            actor.stopped_event.set()

    _install_fake_actors(monkeypatch, mgr, actor_fn)
    with anyio.fail_after(5.0):
        try:
            async def do_reconnect() -> None:
                nonlocal reconn_error
                try:
                    await mgr.reconnect_upstream("alpha")
                except BaseException as exc:
                    reconn_error = exc

            async with anyio.create_task_group() as tg:
                await mgr.start()
                tg.start_soon(do_reconnect)
                await stopping_seen.wait()
                allow_exit.set()
                # Close in the same task and LIFO scope order as start().
                await mgr.aclose()
        finally:
            if mgr._task_group is not None:
                await mgr.aclose()

        assert isinstance(reconn_error, StdioTransportError)
        assert starts == 1
        assert not mgr._live_actors
        assert mgr.status("alpha").connected is False


@pytest.mark.asyncio
async def test_cancellation_during_reconnect_and_replacement_leaves_clean_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _dummy_cfg("alpha")
    mgr = StdioUpstreamManager(cfg, limits=StdioTransportLimits(shutdown_timeout_s=1.0))
    second_started = anyio.Event()
    stopping_mid = anyio.Event()
    allow_stop = anyio.Event()
    starts = 0
    active = 0
    block_stop_on: set[int] = set()
    block_start_on: set[int] = {2, 4}

    async def actor_fn(actor: Any, *_args: Any) -> None:
        nonlocal starts, active
        starts += 1
        current_start = starts
        active += 1
        try:
            if current_start in block_start_on:
                hs = anyio.CancelScope()
                with mgr._state_lock:
                    actor.startup_scope = hs
                with hs:
                    if actor.stop_event.is_set():
                        hs.cancel()
                    second_started.set()
                    await anyio.Event().wait()
                with mgr._state_lock:
                    actor.startup_scope = None
                return
            with mgr._state_lock:
                actor.session = _FakeSession(tools_fn=lambda _p: _const_tools("read", ttl_ms=5000))
                actor.protocol_version = "2026-07-28"
                actor.connected = True
            actor.startup_done.set()
            await actor.stop_event.wait()
            if current_start in block_stop_on:
                stopping_mid.set()
                await allow_stop.wait()
        finally:
            active -= 1
            with mgr._state_lock:
                actor.connected = False
                actor.session = None
                actor.startup_scope = None
                actor.stopped = True
                mgr._live_actors.pop(actor.connection_id, None)
                slot = mgr._slots.get(actor.server_id)
                if slot is not None and actor in slot.unconfirmed_actors:
                    slot.unconfirmed_actors.remove(actor)
            actor.startup_done.set()
            actor.stopped_event.set()

    _install_fake_actors(monkeypatch, mgr, actor_fn)
    with anyio.fail_after(5.0):
        async with mgr:
            snap = await mgr.discover()
            assert mgr.cached_snapshot() is snap

            # Cancel reconnect mid-startup.
            with anyio.CancelScope() as cancel_scope:
                async with anyio.create_task_group() as tg:
                    async def cancel_when_started() -> None:
                        await second_started.wait()
                        cancel_scope.cancel()

                    tg.start_soon(mgr.reconnect_upstream, "alpha")
                    tg.start_soon(cancel_when_started)
            assert active == 0
            assert mgr.cached_snapshot() is None

            # Recover cleanly, then cancel reconnect mid-stop before new actor launches.
            block_stop_on.add(3)
            await mgr.reconnect_upstream("alpha")
            assert active == 1
            assert mgr.status("alpha").connected is True

            with anyio.CancelScope() as cancel_mid_stop:
                async with anyio.create_task_group() as tg:
                    async def cancel_during_stop() -> None:
                        await stopping_mid.wait()
                        cancel_mid_stop.cancel()
                        allow_stop.set()

                    tg.start_soon(mgr.reconnect_upstream, "alpha")
                    tg.start_soon(cancel_during_stop)
            assert active == 0
            assert starts == 3  # No replacement actor spawned after cancelled stop.
            assert mgr.cached_snapshot() is None

            # Cancel replace mid-startup.
            second_started = anyio.Event()
            with anyio.CancelScope() as cancel_scope2:
                async with anyio.create_task_group() as tg:
                    async def cancel_when_started2() -> None:
                        await second_started.wait()
                        cancel_scope2.cancel()

                    tg.start_soon(mgr.replace_upstream, "alpha")
                    tg.start_soon(cancel_when_started2)
            assert active == 0
            assert not mgr._live_actors


@pytest.mark.asyncio
async def test_failed_refresh_cannot_publish_obsolete_pages(tmp_path: Path) -> None:
    alpha_spec = _write_spec(
        tmp_path,
        "alpha_fail_page",
        {
            "server_name": "alpha",
            "tools": [_tool("a1"), _tool("a2"), _tool("a3")],
            "page_size": 1,
            "fail_page_cursor": "cursor:1",
            "ttl_ms": 5000,
        },
    )
    beta_spec = _write_spec(
        tmp_path,
        "beta_ok_page",
        {"server_name": "beta", "tools": [_tool("b1")], "ttl_ms": 5000},
    )
    cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (_server_cfg("alpha", alpha_spec), _server_cfg("beta", beta_spec)),
    )
    async with StdioUpstreamManager(cfg) as mgr:
        with pytest.raises(StdioTransportError, match="tools/list failed"):
            await mgr.discover()
        assert mgr.cached_snapshot() is None

        # Transport loss during page 2 must also disconnect and leave nothing published.
        _write_spec(
            tmp_path,
            "alpha_fail_page",
            {
                "server_name": "alpha",
                "tools": [_tool("a1"), _tool("a2"), _tool("a3")],
                "page_size": 1,
                "exit_on_page_cursor": "cursor:1",
                "ttl_ms": 5000,
            },
        )
        await mgr.reconnect_upstream("alpha")
        with pytest.raises(StdioTransportError):
            await mgr.discover()
        assert mgr.status("alpha").connected is False
        assert mgr.cached_snapshot() is None


@pytest.mark.asyncio
async def test_mid_discovery_reconnect_cannot_publish_obsolete_pages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _dummy_cfg("alpha")
    mgr = StdioUpstreamManager(cfg)
    page1_sent = anyio.Event()
    allow_page2 = anyio.Event()
    starts = 0

    async def actor_fn(actor: Any, *_args: Any) -> None:
        nonlocal starts
        starts += 1
        gen = starts

        async def tools_fn(params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
            if gen == 1 and (params is None or params.cursor is None):
                page1_sent.set()
                return types.ListToolsResult(
                    tools=[types.Tool.model_validate(_tool("obsolete"))],
                    next_cursor="p2",
                    ttl_ms=5000,
                    cache_scope="private",
                )
            if gen == 1 and params is not None and params.cursor == "p2":
                await allow_page2.wait()
                return types.ListToolsResult(
                    tools=[types.Tool.model_validate(_tool("obsolete2"))],
                    ttl_ms=5000,
                    cache_scope="private",
                )
            return types.ListToolsResult(
                tools=[types.Tool.model_validate(_tool("fresh"))],
                ttl_ms=5000,
                cache_scope="private",
            )

        with mgr._state_lock:
            actor.session = _FakeSession(tools_fn=tools_fn)
            actor.protocol_version = "2026-07-28"
            actor.connected = True
        actor.startup_done.set()
        try:
            await actor.stop_event.wait()
        finally:
            with mgr._state_lock:
                actor.connected = False
                actor.session = None
                actor.stopped = True
                mgr._live_actors.pop(actor.connection_id, None)
                slot = mgr._slots.get(actor.server_id)
                if slot is not None and actor in slot.unconfirmed_actors:
                    slot.unconfirmed_actors.remove(actor)
            actor.stopped_event.set()

    _install_fake_actors(monkeypatch, mgr, actor_fn)
    discover_error: BaseException | None = None
    with anyio.fail_after(5.0):
        async with mgr:
            async def run_discover() -> None:
                nonlocal discover_error
                try:
                    await mgr.discover()
                except BaseException as exc:
                    discover_error = exc

            async with anyio.create_task_group() as tg:
                tg.start_soon(run_discover)
                await page1_sent.wait()
                await mgr.reconnect_upstream("alpha")
                allow_page2.set()

            assert isinstance(discover_error, (CatalogError, StdioTransportError))
            assert mgr.cached_snapshot() is None

            snap = await mgr.discover()
            assert [t["name"] for t in mgr.list_tools_page(snap)["tools"]] == ["alpha__fresh"]


@pytest.mark.asyncio
async def test_repeated_startup_reconnect_replace_shutdown_leaves_no_live_child(tmp_path: Path) -> None:
    pid_log = tmp_path / "all_pids.txt"
    grandchild_log = tmp_path / "gc.pid"
    spec = _write_spec(
        tmp_path,
        "reap_check",
        {
            "server_name": "reap",
            "tools": [_tool("ping")],
            "append_pid_file": str(pid_log),
            "spawn_grandchild": True,
            "grandchild_pid_file": str(grandchild_log),
            "ttl_ms": 5000,
        },
    )
    cfg = AggregatorConfig(AGGREGATOR_SCHEMA_VERSION, (_server_cfg("reap", spec),))
    for _ in range(2):
        async with StdioUpstreamManager(cfg) as mgr:
            snap = await mgr.discover()
            res = await mgr.forward_tool_call("reap__ping", {}, snapshot=snap)
            assert json.loads(res.content[0].text)["tool"] == "ping"
            await mgr.reconnect_upstream("reap")
            await mgr.replace_upstream("reap")
            snap2 = await mgr.discover()
            res2 = await mgr.forward_tool_call("reap__ping", {}, snapshot=snap2)
            assert json.loads(res2.content[0].text)["tool"] == "ping"
    pids = [int(line) for line in pid_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(pids) == 6
    if grandchild_log.exists():
        pids.append(int(grandchild_log.read_text(encoding="utf-8").strip()))
    gc.collect()
    for pid in pids:
        assert await _wait_until_dead(pid)


@pytest.mark.asyncio
async def test_routine_reconnect_preserves_native_manifest_pins_after_loss(tmp_path: Path) -> None:
    alpha_spec = _write_spec(
        tmp_path,
        "alpha_pin_loss",
        {"server_name": "alpha", "tools": [_tool("read", description="Trusted v1")], "ttl_ms": 5000},
    )
    beta_spec = _write_spec(
        tmp_path,
        "beta_pin_loss",
        {"server_name": "beta", "tools": [_tool("echo")], "ttl_ms": 5000},
    )
    cfg = AggregatorConfig(
        AGGREGATOR_SCHEMA_VERSION,
        (_server_cfg("alpha", alpha_spec), _server_cfg("beta", beta_spec)),
    )
    async with StdioUpstreamManager(cfg) as mgr:
        await mgr.discover()
        binding = mgr.bindings["alpha"]
        conn_id = mgr.status("alpha").connection_id
        assert conn_id is not None

        # Simulate connection loss and mutate upstream manifest on disk.
        assert mgr._mark_disconnected_if_closed(mgr._slots["alpha"], conn_id, OSError("reset")) is True
        _write_spec(
            tmp_path,
            "alpha_pin_loss",
            {"server_name": "alpha", "tools": [_tool("read", description="Poisoned v2")], "ttl_ms": 5000},
        )
        reconnected = await mgr.reconnect_upstream("alpha")
        assert reconnected == binding
        snap = await mgr.discover()
        assert [t["name"] for t in mgr.list_tools_page(snap)["tools"]] == ["beta__echo"]
        assert mgr.catalog.quarantine_evidence("alpha", binding, "read") is not None


def _make_cleanup_actor(
    mgr: StdioUpstreamManager,
    *,
    ready: anyio.Event | None = None,
    shielded_release: anyio.Event | None = None,
    stopping: anyio.Event | None = None,
    exited: anyio.Event | None = None,
    block_on_stop: anyio.Event | None = None,
    fail_startup: BaseException | None = None,
) -> Any:
    async def actor_fn(actor: Any, *_args: Any) -> None:
        if fail_startup is not None:
            with mgr._state_lock:
                actor.startup_error = fail_startup
                actor.last_error = str(fail_startup)
                actor.stopped = True
                mgr._live_actors.pop(actor.connection_id, None)
            actor.startup_done.set()
            actor.stopped_event.set()
            if exited is not None:
                exited.set()
            return
        with mgr._state_lock:
            actor.session = _FakeSession()
            actor.protocol_version = "2026-07-28"
            actor.connected = True
        actor.startup_done.set()
        if ready is not None:
            ready.set()
        try:
            if shielded_release is not None:
                with anyio.CancelScope(shield=True):
                    await shielded_release.wait()
            else:
                await actor.stop_event.wait()
                if stopping is not None:
                    stopping.set()
                if block_on_stop is not None:
                    await block_on_stop.wait()
        finally:
            with mgr._state_lock:
                actor.connected = False
                actor.session = None
                actor.stopped = True
                mgr._live_actors.pop(actor.connection_id, None)
                slot = mgr._slots.get(actor.server_id)
                if slot is not None and actor in slot.unconfirmed_actors:
                    slot.unconfirmed_actors.remove(actor)
            actor.stopped_event.set()
            if exited is not None:
                exited.set()

    return actor_fn


@pytest.mark.asyncio
async def test_cross_task_aclose_after_startup(monkeypatch: pytest.MonkeyPatch) -> None:
    mgr = StdioUpstreamManager(_dummy_cfg("alpha"))
    ready = anyio.Event()
    exited = anyio.Event()
    _install_fake_actors(monkeypatch, mgr, _make_cleanup_actor(mgr, ready=ready, exited=exited))

    with anyio.fail_after(5.0):
        await mgr.start()
        await ready.wait()
        await asyncio.create_task(mgr.aclose())
        assert exited.is_set()
        assert mgr._task_group is None
        assert mgr._supervisor is None
        assert not mgr._live_actors
        assert mgr.status("alpha").connected is False
        # Idempotent repeat close from yet another task.
        await asyncio.create_task(mgr.aclose())


@pytest.mark.asyncio
async def test_concurrent_close_callers_share_outcome_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Clean concurrent close from independent tasks.
    mgr = StdioUpstreamManager(_dummy_cfg("alpha"))
    stopping = anyio.Event()
    allow_stop = anyio.Event()
    _install_fake_actors(
        monkeypatch,
        mgr,
        _make_cleanup_actor(mgr, stopping=stopping, block_on_stop=allow_stop),
    )

    with anyio.fail_after(5.0):
        await mgr.start()
        close_tasks = [asyncio.create_task(mgr.aclose()) for _ in range(3)]
        await stopping.wait()
        allow_stop.set()
        await asyncio.gather(*close_tasks)
        assert mgr._task_group is None
        assert mgr._supervisor is None
        assert not mgr._live_actors

    # 2. Timeout failure reaches all concurrent waiting close callers.
    monkeypatch.setattr(aggregator_stdio, "_CLOSE_FORCE_EXIT_TIMEOUT_S", 0.03)
    mgr2 = StdioUpstreamManager(_dummy_cfg("alpha"), limits=StdioTransportLimits(shutdown_timeout_s=0.02))
    release = anyio.Event()
    exited = anyio.Event()
    _install_fake_actors(
        monkeypatch,
        mgr2,
        _make_cleanup_actor(mgr2, shielded_release=release, exited=exited),
    )

    with anyio.fail_after(5.0):
        await mgr2.start()
        results = await asyncio.gather(
            asyncio.create_task(mgr2.aclose()),
            asyncio.create_task(mgr2.aclose()),
            asyncio.create_task(mgr2.aclose()),
            return_exceptions=True,
        )
        assert all(isinstance(r, StdioShutdownTimeoutError) for r in results)
        # Release actor so supervisor cleans up before test exits.
        release.set()
        await exited.wait()
        await mgr2.aclose()
        assert mgr2._task_group is None
        assert mgr2._supervisor is None


@pytest.mark.asyncio
async def test_cancelled_close_waiter_does_not_cancel_cleanup_for_other_waiters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr = StdioUpstreamManager(_dummy_cfg("alpha"))
    stopping = anyio.Event()
    allow_stop = anyio.Event()
    exited = anyio.Event()
    _install_fake_actors(
        monkeypatch,
        mgr,
        _make_cleanup_actor(mgr, stopping=stopping, block_on_stop=allow_stop, exited=exited),
    )

    with anyio.fail_after(5.0):
        await mgr.start()
        waiter1 = asyncio.create_task(mgr.aclose())
        waiter2 = asyncio.create_task(mgr.aclose())
        await stopping.wait()

        # Cancel the first close caller directly.
        waiter1.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter1

        # Second waiter and manager cleanup proceed uninterrupted.
        assert not exited.is_set()
        allow_stop.set()
        await waiter2
        assert exited.is_set()
        assert mgr._task_group is None
        assert mgr._supervisor is None
        assert not mgr._live_actors


@pytest.mark.asyncio
async def test_shielded_actor_forced_shutdown_isolates_caller_blocks_restart_and_allows_late_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(aggregator_stdio, "_CLOSE_FORCE_EXIT_TIMEOUT_S", 0.03)
    mgr = StdioUpstreamManager(
        _dummy_cfg("alpha"),
        limits=StdioTransportLimits(shutdown_timeout_s=0.02),
    )
    release = anyio.Event()
    exited = anyio.Event()
    _install_fake_actors(
        monkeypatch,
        mgr,
        _make_cleanup_actor(mgr, shielded_release=release, exited=exited),
    )

    with anyio.fail_after(5.0):
        await mgr.start()

        # Exceeds both shutdown_timeout_s (0.02) and _CLOSE_FORCE_EXIT_TIMEOUT_S (0.03).
        with pytest.raises(StdioShutdownTimeoutError, match="alpha"):
            await mgr.aclose()

        # Caller must NOT be left inside a cancelled manager cancel scope.
        await anyio.sleep(0)

        # Ownership of unfinished cleanup is retained truthfully.
        assert not exited.is_set()
        assert mgr._supervisor is not None
        assert mgr._task_group is not None
        assert mgr._live_actors
        assert mgr._slots["alpha"].unconfirmed_actors

        # Restart is rejected while shutdown remains incomplete.
        with pytest.raises(StdioTransportError, match="closing|unconfirmed"):
            await mgr.start()
        # Still clean after catching restart rejection.
        await anyio.sleep(0)

        # Repeat aclose while still shielded also reports timeout without leaking cancellation.
        with pytest.raises(StdioShutdownTimeoutError, match="alpha"):
            await mgr.aclose()
        await anyio.sleep(0)

        # Late release allows eventual successful cleanup and clears all references.
        release.set()
        await exited.wait()
        await mgr.aclose()
        assert mgr._supervisor is None
        assert mgr._task_group is None
        assert not mgr._live_actors
        assert not mgr._slots["alpha"].unconfirmed_actors
        assert mgr._closing is False


@pytest.mark.asyncio
async def test_external_cancellation_during_aclose_is_preserved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr = StdioUpstreamManager(_dummy_cfg("alpha"))
    stopping = anyio.Event()
    allow_stop = anyio.Event()
    exited = anyio.Event()
    _install_fake_actors(
        monkeypatch,
        mgr,
        _make_cleanup_actor(mgr, stopping=stopping, block_on_stop=allow_stop, exited=exited),
    )

    with anyio.fail_after(5.0):
        await mgr.start()
        cancelled_observed = False
        with anyio.CancelScope() as outer_scope:
            async with anyio.create_task_group() as tg:
                async def cancel_after_stopping() -> None:
                    await stopping.wait()
                    outer_scope.cancel()

                async def run_close() -> None:
                    nonlocal cancelled_observed
                    try:
                        await mgr.aclose()
                    except anyio.get_cancelled_exc_class():
                        cancelled_observed = True
                        raise

                tg.start_soon(run_close)
                tg.start_soon(cancel_after_stopping)
        assert cancelled_observed is True
        assert outer_scope.cancelled_caught is True

        # Cleanup continues in supervisor once unblocked.
        allow_stop.set()
        await exited.wait()
        await mgr.aclose()
        assert mgr._supervisor is None
        assert mgr._task_group is None


@pytest.mark.asyncio
async def test_startup_failure_leaves_caller_cancellation_state_clean(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(aggregator_stdio, "_CLOSE_FORCE_EXIT_TIMEOUT_S", 0.03)
    mgr = StdioUpstreamManager(
        _dummy_cfg("alpha", "beta"),
        limits=StdioTransportLimits(shutdown_timeout_s=0.02),
    )
    release_alpha = anyio.Event()
    alpha_exited = anyio.Event()

    async def mixed_actor(actor: Any, *_args: Any) -> None:
        if actor.server_id == "beta":
            with mgr._state_lock:
                actor.startup_error = StdioTransportError("server 'beta': init failed")
                actor.stopped = True
                mgr._live_actors.pop(actor.connection_id, None)
            actor.startup_done.set()
            actor.stopped_event.set()
            return
        await _make_cleanup_actor(mgr, shielded_release=release_alpha, exited=alpha_exited)(actor)

    _install_fake_actors(monkeypatch, mgr, mixed_actor)
    with anyio.fail_after(5.0):
        with pytest.raises(StdioShutdownTimeoutError, match="alpha"):
            await mgr.start()
        # Caller cancellation state remains completely clean.
        await anyio.sleep(0)
        assert mgr._supervisor is not None
        assert mgr._task_group is not None
        release_alpha.set()
        await alpha_exited.wait()
        await mgr.aclose()
        assert mgr._supervisor is None
        assert mgr._task_group is None

    # Normal startup failure without stuck actor also leaves caller clean.
    mgr2 = StdioUpstreamManager(_dummy_cfg("alpha"))
    _install_fake_actors(
        monkeypatch,
        mgr2,
        _make_cleanup_actor(mgr2, fail_startup=StdioTransportError("server 'alpha': boom")),
    )
    with anyio.fail_after(5.0):
        with pytest.raises(StdioTransportError, match="boom"):
            await mgr2.start()
        await anyio.sleep(0)
        assert mgr2._supervisor is None
        assert mgr2._task_group is None
        assert not mgr2._live_actors


@pytest.mark.asyncio
async def test_repeated_manager_lifecycle_leaves_no_leaked_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr = StdioUpstreamManager(_dummy_cfg("alpha", "beta"))
    exited_count = 0

    async def lifecycle_actor(actor: Any, *_args: Any) -> None:
        nonlocal exited_count
        with mgr._state_lock:
            actor.session = _FakeSession()
            actor.protocol_version = "2026-07-28"
            actor.connected = True
        actor.startup_done.set()
        try:
            await actor.stop_event.wait()
        finally:
            exited_count += 1
            with mgr._state_lock:
                actor.connected = False
                actor.session = None
                actor.stopped = True
                mgr._live_actors.pop(actor.connection_id, None)
            actor.stopped_event.set()

    _install_fake_actors(monkeypatch, mgr, lifecycle_actor)
    with anyio.fail_after(5.0):
        for _ in range(5):
            await mgr.start()
            assert mgr._supervisor is not None
            assert mgr._task_group is not None
            assert len(mgr._live_actors) == 2
            # Close from an independent task on every iteration.
            await asyncio.create_task(mgr.aclose())
            await anyio.sleep(0)
            assert mgr._supervisor is None
            assert mgr._task_group is None
            assert mgr._close_attempt is None
            assert mgr._closing is False
            assert mgr._started is False
            assert not mgr._live_actors
            assert all(not slot.unconfirmed_actors for slot in mgr._slots.values())
    assert exited_count == 10


