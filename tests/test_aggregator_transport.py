"""Mixed transport publication, routing, and ownership regressions."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any
from uuid import uuid4

import anyio
from anyio.streams.memory import MemoryObjectSendStream
import httpx2
from mcp.shared.exceptions import MCPError
from mcp_types import PaginatedRequestParams
import pytest

from fixtures.aggregator_http_server import SyntheticHttpServer
from tripwire.aggregated_catalog import CatalogError
from tripwire.aggregator_config import AggregatorConfig, HttpUpstreamConfig, StdioUpstreamConfig
from tripwire.aggregator_http import HttpTransportError, HttpTransportLimits, _Connection
from tripwire.aggregator_stdio import CatalogFreshnessError, CatalogRouteError, UpstreamCallError, _StdioDispatchWriter
from tripwire.aggregator_transport import AggregateTransportError, AggregatorTransport


@dataclass
class Clock:
    now_ns: int = 5_000_000_000

    def __call__(self) -> int:
        return self.now_ns


def stdio_config(
    tmp_path: Path, *, ttl_ms: int, tools: tuple[str, ...] = ("shared",), **options: Any,
) -> StdioUpstreamConfig:
    fixture = Path(__file__).parent / "fixtures" / "aggregator_stdio_server.py"
    spec = tmp_path / "stdio.json"
    spec.write_text(json.dumps({
        "ttl_ms": ttl_ms,
        "tools": [{"name": name, "inputSchema": {"type": "object"}} for name in tools],
        "call_log": str(tmp_path / "stdio-calls.txt"),
        **options,
    }), encoding="utf-8")
    return StdioUpstreamConfig("local", ("python", str(fixture), "--config-file", str(spec)))


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["stdio", "http", "mixed"])
async def test_one_generation_exact_routes_and_authorization(tmp_path: Path, kind: str) -> None:
    stdio = stdio_config(tmp_path, ttl_ms=15000)
    http = HttpUpstreamConfig("web", "https://example.invalid/mcp")
    configs = {"stdio": (stdio,), "http": (http,), "mixed": (stdio, http)}[kind]
    peer = SyntheticHttpServer()
    clock = Clock()
    async with AggregatorTransport(
        AggregatorConfig(1, configs), clock_ns=clock, http_transport_factory=lambda _: httpx2.MockTransport(peer),
    ) as transport:
        snapshot = await transport.discover()
        auth = transport.authorization_context
        names = {item["name"] for item in transport.list_tools_page(snapshot)["tools"]}
        assert names == {f"{cfg.id}__shared" for cfg in configs}
        for name in names:
            route = transport.catalog.lookup(snapshot, auth, name)
            assert route is not None and route.identity.native_name == "shared"
            with pytest.raises(CatalogError):
                await transport.forward_tool_call(name, authorization_context=uuid4())
            assert (await transport.forward_tool_call(name)).content
        new = await transport.discover()
        assert new.generation > snapshot.generation
        with pytest.raises((CatalogRouteError, CatalogFreshnessError)):
            await transport.forward_tool_call(next(iter(names)), snapshot=snapshot)
        clock.now_ns += 15_000_000_000
        with pytest.raises((CatalogRouteError, CatalogFreshnessError)):
            await transport.forward_tool_call(next(iter(names)), snapshot=new)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["stdio", "http"])
async def test_standalone_zero_ttl_grant(tmp_path: Path, kind: str) -> None:
    stdio = stdio_config(tmp_path, ttl_ms=0)
    http = HttpUpstreamConfig("web", "https://example.invalid/mcp")
    configs = (stdio,) if kind == "stdio" else (http,)
    peer = SyntheticHttpServer(ttl_ms=0)
    clock = Clock()
    async with AggregatorTransport(
        AggregatorConfig(1, configs), clock_ns=clock, http_transport_factory=lambda _: httpx2.MockTransport(peer),
    ) as transport:
        name = f"{configs[0].id}__shared"
        with pytest.raises(CatalogFreshnessError):
            await transport.forward_tool_call(name)
        snapshot = await transport.discover()
        await transport.forward_tool_call(name, snapshot=snapshot)
        with pytest.raises(CatalogFreshnessError):
            await transport.forward_tool_call(name, snapshot=snapshot)
        snapshot = await transport.discover()
        clock.now_ns += 2_000_000_000
        with pytest.raises((CatalogFreshnessError, CatalogRouteError)):
            await transport.forward_tool_call(name, snapshot=snapshot)


@pytest.mark.asyncio
async def test_failed_mixed_page_does_not_publish_partial_generation(tmp_path: Path) -> None:
    peer = SyntheticHttpServer(paginated=True)
    fail = False

    async def server(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        if fail and body.get("params", {}).get("cursor") == "":
            return httpx2.Response(200, json={
                "jsonrpc": "2.0", "id": body["id"], "error": {"code": -32602, "message": "fixture error"},
            })
        return await peer(request)

    config = AggregatorConfig(1, (stdio_config(tmp_path, ttl_ms=15000), HttpUpstreamConfig("web", "https://example.invalid/mcp")))
    async with AggregatorTransport(config, http_transport_factory=lambda _: httpx2.MockTransport(server)) as transport:
        snapshot = await transport.discover()
        assert snapshot.tool_count == 3
        fail = True
        with pytest.raises(HttpTransportError):
            await transport.discover()
        assert transport.catalog.cached_snapshot(transport.authorization_context) is None
        with pytest.raises(CatalogError):
            transport.list_tools_page(snapshot)
        fail = False
        retry = await transport.discover()
        assert retry.tool_count == 3 and retry.generation > snapshot.generation


@pytest.mark.asyncio
async def test_partial_mixed_start_closes_stdio(tmp_path: Path) -> None:
    config = AggregatorConfig(1, (stdio_config(tmp_path, ttl_ms=0), HttpUpstreamConfig("web", "https://example.invalid/mcp")))
    transport = AggregatorTransport(
        config, http_transport_factory=lambda _: httpx2.MockTransport(lambda _: httpx2.Response(401)),
    )
    with pytest.raises(HttpTransportError):
        await transport.start()
    assert not transport.status("local").connected
    assert not transport.status("web").connected


@pytest.mark.asyncio
async def test_twenty_upstreams_bounded_and_credentials_resolved_per_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    peer = SyntheticHttpServer()
    active = {"server/discover": 0, "tools/list": 0}
    peak = dict(active)
    configs = tuple(HttpUpstreamConfig(f"server{i}", "https://example.invalid/mcp", f"FIXTURE_ENV_{i}") for i in range(20))
    expected = {f"server{i}": f"Bearer fixture-{i}" for i in range(20)}
    for i, config in enumerate(configs):
        monkeypatch.setenv(config.auth_token_env, f"fixture-{i}")
    monkeypatch.setenv("HTTPS_PROXY", "http://unused.invalid:7777")
    monkeypatch.setenv("SSL_CERT_FILE", "C:/unused-fixture-ca.pem")

    def factory(config: HttpUpstreamConfig) -> httpx2.AsyncBaseTransport:
        async def server(request: httpx2.Request) -> httpx2.Response:
            body: dict[str, Any] = json.loads(request.content)
            method = body["method"]
            assert request.headers.get("authorization") == expected[config.id]
            assert "proxy-authorization" not in request.headers and "cookie" not in request.headers
            if method in active:
                active[method] += 1
                peak[method] = max(peak[method], active[method])
            try:
                await anyio.sleep(0.01)
                response = await peer(request)
                response.headers["set-cookie"] = "fixture=ignored"
                return response
            finally:
                if method in active:
                    active[method] -= 1

        return httpx2.MockTransport(server)

    async with AggregatorTransport(AggregatorConfig(1, configs), http_transport_factory=factory) as transport:
        monkeypatch.setenv("FIXTURE_ENV_0", "fixture-rotated")
        assert (await transport.discover()).tool_count == 20
        expected["server0"] = "Bearer fixture-rotated"
        await transport.reconnect_upstream("server0")
        assert (await transport.discover()).tool_count == 20
    assert peak == {"server/discover": 4, "tools/list": 4}


def mixed_transport(
    local: StdioUpstreamConfig,
    peer: Any,
    clock: Clock,
    *,
    grace_s: float = 1,
) -> AggregatorTransport:
    config = AggregatorConfig(1, (local, HttpUpstreamConfig("web", "https://example.invalid/mcp")))
    return AggregatorTransport(
        config, clock_ns=clock, limits=HttpTransportLimits(immediate_grace_s=grace_s),
        http_transport_factory=lambda _: httpx2.MockTransport(peer),
    )


def stdio_calls(tmp_path: Path) -> list[str]:
    path = tmp_path / "stdio-calls.txt"
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


_DISPATCH_DENIED = (CatalogFreshnessError, CatalogRouteError)


@pytest.mark.asyncio
@pytest.mark.parametrize(("stdio_ttl", "http_ttl"), [(0, 0), (0, 15000), (15000, 0)])
async def test_b1_one_mixed_grant_per_generation(tmp_path: Path, stdio_ttl: int, http_ttl: int) -> None:
    local = stdio_config(tmp_path, ttl_ms=stdio_ttl)
    peer = SyntheticHttpServer(ttl_ms=http_ttl)
    clock = Clock()
    async with mixed_transport(local, peer, clock) as transport:
        first = await transport.discover()
        assert transport.list_tools_page(first)["ttlMs"] == 0
        assert transport.catalog.cached_snapshot(transport.authorization_context) is None
        with pytest.raises(CatalogFreshnessError):
            await transport.forward_tool_call("local__shared")
        with pytest.raises(CatalogError):
            await transport.forward_tool_call("local__shared", snapshot=first, authorization_context=uuid4())
        with pytest.raises(CatalogRouteError):
            await transport.forward_tool_call("local__unknown", snapshot=first)
        assert transport._stdio is not None
        with pytest.raises(CatalogFreshnessError):
            await transport._stdio.forward_tool_call("local__shared", snapshot=first)
        result = await transport.forward_tool_call("local__shared", snapshot=first)
        assert json.loads(result.content[0].text)["tool"] == "shared"
        for target in ("local__shared", "web__shared"):
            with pytest.raises(_DISPATCH_DENIED):
                await transport.forward_tool_call(target, snapshot=first)

        second = await transport.discover()
        with pytest.raises(_DISPATCH_DENIED):
            await transport.forward_tool_call("web__shared", snapshot=first)
        result = await transport.forward_tool_call("web__shared", snapshot=second)
        assert result.content[0].text == "shared"
        for target in ("local__shared", "web__shared"):
            with pytest.raises(_DISPATCH_DENIED):
                await transport.forward_tool_call(target, snapshot=second)
        assert stdio_calls(tmp_path) == ["shared"]
        assert peer.methods().count("tools/call") == 1


def dispatch_gate(monkeypatch: pytest.MonkeyPatch, *families: str) -> tuple[dict[str, anyio.Event], anyio.Event]:
    """Pause selected SDK calls after route selection and before final authorization."""
    entered = {family: anyio.Event() for family in families}
    release = anyio.Event()
    stdio_send = _StdioDispatchWriter.send
    http_check = _Connection.check_destination

    async def pause_stdio(self: _StdioDispatchWriter, item: Any) -> None:
        if "local" in entered and getattr(item.message, "method", None) == "tools/call":
            entered["local"].set()
            await release.wait()
        await stdio_send(self, item)

    async def pause_http(self: _Connection, request: httpx2.Request) -> None:
        if "web" in entered and request.headers.get("mcp-method") == "tools/call":
            entered["web"].set()
            await release.wait()
        await http_check(self, request)

    monkeypatch.setattr(_StdioDispatchWriter, "send", pause_stdio)
    monkeypatch.setattr(_Connection, "check_destination", pause_http)
    return entered, release


@pytest.mark.asyncio
async def test_b1_concurrent_cross_family_race_dispatches_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    local = stdio_config(tmp_path, ttl_ms=0)
    peer = SyntheticHttpServer(ttl_ms=0)
    entered, release = dispatch_gate(monkeypatch, "local", "web")
    async with mixed_transport(local, peer, Clock()) as transport:
        snapshot = await transport.discover()
        winners = []

        async def call(family: str) -> None:
            try:
                await transport.forward_tool_call(f"{family}__shared", snapshot=snapshot)
            except _DISPATCH_DENIED:
                return
            winners.append(family)

        async with anyio.create_task_group() as tasks:
            for family in entered:
                tasks.start_soon(call, family)
            with anyio.fail_after(5):
                for event in entered.values():
                    await event.wait()
            release.set()
        assert len(winners) == 1
        assert len(stdio_calls(tmp_path)) == (winners[0] == "local")
        assert peer.methods().count("tools/call") == (winners[0] == "web")


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["local", "web"])
@pytest.mark.parametrize("event", ["invalidation", "positive-expiry", "grace-boundary", "rollback"])
async def test_b1_pending_dispatch_rechecks_generation_and_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, family: str, event: str,
) -> None:
    local = stdio_config(tmp_path, ttl_ms=0)
    peer = SyntheticHttpServer(ttl_ms=100 if event == "positive-expiry" else 0)
    clock = Clock()
    entered, release = dispatch_gate(monkeypatch, family)
    async with mixed_transport(local, peer, clock) as transport:
        snapshot = await transport.discover()

        async def call() -> None:
            with pytest.raises(CatalogRouteError):
                await transport.forward_tool_call(f"{family}__shared", snapshot=snapshot)

        async with anyio.create_task_group() as tasks:
            tasks.start_soon(call)
            with anyio.fail_after(5):
                await entered[family].wait()
            if event == "invalidation":
                transport.catalog.invalidate_upstream("web", transport.status("web").binding)
            elif event == "positive-expiry":
                clock.now_ns += 100_000_000
            elif event == "grace-boundary":
                clock.now_ns += 1_000_000_000
            else:
                clock.now_ns -= 1
            release.set()
        assert stdio_calls(tmp_path) == []
        assert peer.methods().count("tools/call") == 0
        if event == "rollback":
            clock.now_ns += 1
            with pytest.raises(_DISPATCH_DENIED):
                await transport.forward_tool_call("web__shared", snapshot=snapshot)


@pytest.mark.asyncio
async def test_b1_grace_excludes_boundary_and_zero(tmp_path: Path) -> None:
    local = stdio_config(tmp_path, ttl_ms=0)
    peer = SyntheticHttpServer(ttl_ms=0)
    clock = Clock()
    async with mixed_transport(local, peer, clock, grace_s=0) as transport:
        snapshot = await transport.discover()
        for target in ("local__shared", "web__shared"):
            with pytest.raises(_DISPATCH_DENIED):
                await transport.forward_tool_call(target, snapshot=snapshot)
    async with mixed_transport(local, peer, clock) as transport:
        snapshot = await transport.discover()
        clock.now_ns += 999_999_999
        await transport.forward_tool_call("local__shared", snapshot=snapshot)
    assert stdio_calls(tmp_path) == ["shared"]
    assert peer.methods().count("tools/call") == 0


@pytest.mark.asyncio
async def test_b1_positive_generations_expire_at_earliest_receipt(tmp_path: Path) -> None:
    local = stdio_config(tmp_path, ttl_ms=15000)
    peer = SyntheticHttpServer(ttl_ms=100)
    clock = Clock()
    async with mixed_transport(local, peer, clock) as transport:
        snapshot = await transport.discover()
        clock.now_ns += 99_999_999
        for _ in range(2):
            for target in ("local__shared", "web__shared"):
                await transport.forward_tool_call(target, snapshot=snapshot)
        clock.now_ns += 1
        with pytest.raises(_DISPATCH_DENIED):
            await transport.forward_tool_call("web__shared", snapshot=snapshot)
        clock.now_ns -= 1
        with pytest.raises(_DISPATCH_DENIED):
            await transport.forward_tool_call("local__shared", snapshot=snapshot)
        assert stdio_calls(tmp_path) == ["shared", "shared"]
        assert peer.methods().count("tools/call") == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [False, True])
async def test_b1_refresh_initiation_failure_and_cancellation_revoke(tmp_path: Path, cancel: bool) -> None:
    local = stdio_config(tmp_path, ttl_ms=0)
    peer = SyntheticHttpServer(ttl_ms=0)
    entered, release = anyio.Event(), anyio.Event()
    refresh = False

    async def server(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        if refresh and body.get("method") == "tools/list":
            entered.set()
            await release.wait()
            return httpx2.Response(200, json={
                "jsonrpc": "2.0", "id": body["id"], "error": {"code": -32602, "message": "fixture failure"},
            })
        return await peer(request)

    async with mixed_transport(local, server, Clock()) as transport:
        snapshot = await transport.discover()
        refresh = True

        async def rebuild() -> None:
            if cancel:
                await transport.discover()
            else:
                with pytest.raises(HttpTransportError):
                    await transport.discover()

        async with anyio.create_task_group() as tasks:
            tasks.start_soon(rebuild)
            with anyio.fail_after(5):
                await entered.wait()
            with pytest.raises(_DISPATCH_DENIED):
                await transport.forward_tool_call("local__shared", snapshot=snapshot)
            if cancel:
                tasks.cancel_scope.cancel()
            else:
                release.set()
        for target in ("local__shared", "web__shared"):
            with pytest.raises(_DISPATCH_DENIED):
                await transport.forward_tool_call(target, snapshot=snapshot)
        assert stdio_calls(tmp_path) == []
        assert peer.methods().count("tools/call") == 0
        refresh = False
        await transport.forward_tool_call("web__shared", snapshot=await transport.discover())


@pytest.mark.asyncio
@pytest.mark.parametrize("event", ["stdio-notification", "http-notification", "loss", "reconnect", "replace", "shutdown"])
async def test_b1_lifecycle_revokes_outstanding_grant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, event: str,
) -> None:
    local = stdio_config(tmp_path, ttl_ms=0, tools=("shared", "trigger_list_changed"))
    peer = SyntheticHttpServer(ttl_ms=0, list_changed=event == "http-notification")
    async with mixed_transport(local, peer, Clock()) as transport:
        snapshot = await transport.discover()
        invalidated = anyio.Event()
        invalidate = transport.catalog.invalidate_upstream

        def observe_change(*args: Any) -> bool:
            changed = invalidate(*args)
            if changed:
                invalidated.set()
            return changed

        monkeypatch.setattr(transport.catalog, "invalidate_upstream", observe_change)
        old_binding = transport.status("web").binding
        old_stdio_binding = transport.status("local").binding
        http = transport._http
        stdio = transport._stdio
        assert http is not None and stdio is not None
        old = http._slots["web"].connection
        assert old is not None
        if event == "stdio-notification":
            actor = stdio._slots["local"].active_actor
            assert actor is not None and actor.session is not None
            await actor.session.call_tool("trigger_list_changed")
        elif event == "http-notification":
            assert peer.change is not None
            peer.change.set()
        elif event == "loss":
            old.lost(old)
        elif event == "reconnect":
            assert await transport.reconnect_upstream("web") == old_binding
        elif event == "replace":
            assert await transport.replace_upstream(local) != old_stdio_binding
        else:
            await transport.aclose()
        with anyio.fail_after(5):
            await invalidated.wait()
        for target in ("local__shared", "web__shared"):
            with pytest.raises((*_DISPATCH_DENIED, AggregateTransportError)):
                await transport.forward_tool_call(target, snapshot=snapshot)
        assert "shared" not in stdio_calls(tmp_path)
        assert peer.methods().count("tools/call") == 0
        if event == "reconnect":
            refreshed = await transport.discover()
            old.changed(old)
            old.lost(old)
            await transport.forward_tool_call("web__shared", snapshot=refreshed)


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["local", "web"])
async def test_b1_ambiguous_execution_cannot_replay(tmp_path: Path, family: str) -> None:
    local = stdio_config(tmp_path, ttl_ms=0, tools=("shared", "exit_now"))
    peer = SyntheticHttpServer(ttl_ms=0)

    async def server(request: httpx2.Request) -> httpx2.Response:
        response = await peer(request)
        if request.headers.get("mcp-method") == "tools/call":
            raise httpx2.ReadError("fixture lost reply")
        return response

    async with mixed_transport(local, server, Clock()) as transport:
        snapshot = await transport.discover()
        target = "local__exit_now" if family == "local" else "web__shared"
        with pytest.raises((UpstreamCallError, HttpTransportError)):
            await transport.forward_tool_call(target, snapshot=snapshot)
        for target in ("local__exit_now", "web__shared"):
            with pytest.raises(_DISPATCH_DENIED):
                await transport.forward_tool_call(target, snapshot=snapshot)
        assert stdio_calls(tmp_path) == (["exit_now"] if family == "local" else [])
        assert peer.methods().count("tools/call") == (family == "web")


@pytest.mark.asyncio
async def test_b1_expired_positive_discovery_creates_no_grant(tmp_path: Path) -> None:
    local = stdio_config(tmp_path, ttl_ms=100)
    peer = SyntheticHttpServer(ttl_ms=15000)
    clock = Clock()

    async def server(request: httpx2.Request) -> httpx2.Response:
        if request.headers.get("mcp-method") == "tools/list":
            clock.now_ns += 100_000_000
        return await peer(request)

    async with mixed_transport(local, server, clock) as transport:
        snapshot = await transport.discover()
        assert transport.catalog.cached_snapshot(transport.authorization_context) is None
        for target in ("local__shared", "web__shared"):
            with pytest.raises(_DISPATCH_DENIED):
                await transport.forward_tool_call(target, snapshot=snapshot)
        assert stdio_calls(tmp_path) == []
        assert peer.methods().count("tools/call") == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["local", "web"])
async def test_b1_tool_error_spends_grant_without_invalidating_catalog(tmp_path: Path, family: str) -> None:
    local = stdio_config(tmp_path, ttl_ms=0, tools=("shared", "tool_error"))
    peer = SyntheticHttpServer(ttl_ms=0)

    async def server(request: httpx2.Request) -> httpx2.Response:
        response = await peer(request)
        if request.headers.get("mcp-method") != "tools/call":
            return response
        body = response.json()
        body["result"]["isError"] = True
        return httpx2.Response(200, json=body)

    async with mixed_transport(local, server, Clock()) as transport:
        snapshot = await transport.discover()
        target = "local__tool_error" if family == "local" else "web__shared"
        assert (await transport.forward_tool_call(target, snapshot=snapshot)).is_error
        assert transport.catalog.lookup(snapshot, transport.authorization_context, target) is not None
        for name in ("local__tool_error", "web__shared"):
            with pytest.raises(CatalogFreshnessError):
                await transport.forward_tool_call(name, snapshot=snapshot)
        assert stdio_calls(tmp_path) == (["tool_error"] if family == "local" else [])
        assert peer.methods().count("tools/call") == (family == "web")


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["local", "web"])
@pytest.mark.parametrize("event", [
    "invalidate", "notify", "expire", "rediscover", "refresh-fails", "refresh-cancels",
    "disconnect", "reconnect", "replace", "shutdown",
])
async def test_b2_pending_reusable_dispatch_is_revoked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, family: str, event: str,
) -> None:
    local = stdio_config(
        tmp_path, ttl_ms=15000, notify_on_page_cursor="fixture-notify", exit_on_page_cursor="fixture-disconnect",
    )
    peer = SyntheticHttpServer(list_changed=event == "notify" and family == "local")
    clock = Clock()
    entered, release = dispatch_gate(monkeypatch, family)
    refresh_entered = anyio.Event()
    invalidated = anyio.Event()
    http_listing = "normal"

    async def server(request: httpx2.Request) -> httpx2.Response:
        if request.headers.get("mcp-method") == "tools/list":
            if http_listing == "disconnect":
                raise httpx2.ReadError("fixture connection lost")
            if http_listing == "fail":
                body = json.loads(request.content)
                return httpx2.Response(200, json={
                    "jsonrpc": "2.0", "id": body["id"], "error": {"code": -32602, "message": "fixture failure"},
                })
            if http_listing == "cancel":
                refresh_entered.set()
                await anyio.sleep_forever()
        return await peer(request)

    async with mixed_transport(local, server, clock) as transport:
        snapshot = await transport.discover()
        auth = transport.authorization_context
        name = f"{family}__shared"
        other = "web" if family == "local" else "local"
        assert transport.catalog.cached_snapshot(auth) is snapshot
        assert transport.catalog.lookup(snapshot, auth, name) is not None
        assert transport._grant is None

        invalidate = transport.catalog.invalidate_upstream

        def record_invalidation(*args: Any) -> bool:
            changed = invalidate(*args)
            if changed:
                invalidated.set()
            return changed

        monkeypatch.setattr(transport.catalog, "invalidate_upstream", record_invalidation)
        assert transport._http is not None and transport._stdio is not None
        old_http = transport._http._slots["web"].connection
        old_stdio = transport._stdio._slots["local"].active_actor
        assert old_http is not None and old_stdio is not None and old_stdio.session is not None
        denied = False

        async def forward() -> None:
            nonlocal denied
            try:
                # Exercise both explicit and implicit reusable snapshot selection.
                kwargs = {"snapshot": snapshot} if family == "local" else {}
                await transport.forward_tool_call(name, **kwargs)
            except (*_DISPATCH_DENIED, UpstreamCallError, HttpTransportError):
                denied = True

        async with anyio.create_task_group() as tasks:
            tasks.start_soon(forward)
            with anyio.fail_after(5):
                await entered[family].wait()
                if event == "invalidate":
                    transport.catalog.invalidate_upstream(other, transport.status(other).binding)
                elif event == "notify":
                    if family == "local":
                        assert peer.change is not None
                        peer.change.set()
                    else:
                        await old_stdio.session.list_tools(params=PaginatedRequestParams(cursor="fixture-notify"))
                    await invalidated.wait()
                elif event == "expire":
                    clock.now_ns += 15_000_000_000
                elif event == "rediscover":
                    replacement = await transport.discover()
                    assert replacement.generation > snapshot.generation
                elif event == "refresh-fails":
                    http_listing = "fail"
                    with pytest.raises(HttpTransportError):
                        await transport.discover()
                elif event == "refresh-cancels":
                    http_listing = "cancel"
                    async with anyio.create_task_group() as refresh:
                        refresh.start_soon(transport.discover)
                        await refresh_entered.wait()
                        assert transport.catalog.lookup(snapshot, auth, name) is None
                        refresh.cancel_scope.cancel()
                elif event == "disconnect":
                    with pytest.raises(MCPError):
                        if other == "web":
                            http_listing = "disconnect"
                            await old_http.session.list_tools()
                        else:
                            await old_stdio.session.list_tools(params=PaginatedRequestParams(cursor="fixture-disconnect"))
                    await invalidated.wait()
                elif event == "reconnect":
                    binding = transport.status(other).binding
                    assert await transport.reconnect_upstream(other) == binding
                elif event == "replace":
                    binding = transport.status(other).binding
                    config = local if other == "local" else HttpUpstreamConfig("web", "https://example.invalid/mcp")
                    assert await transport.replace_upstream(config) != binding
                else:
                    await transport.aclose()
                assert transport.catalog.lookup(snapshot, auth, name) is None
                release.set()
        assert (denied, len(stdio_calls(tmp_path)), peer.methods().count("tools/call")) == (True, 0, 0)

        if event in ("reconnect", "replace"):
            fresh = await transport.discover()
            if other == "web":
                old_http.changed(old_http)
                old_http.lost(old_http)
            else:
                assert not transport._stdio._invalidate_for_connection("local", old_stdio.binding, old_stdio.connection_id)
                assert not transport._stdio._disconnect_actor(old_stdio, reason="obsolete fixture")
            assert transport.catalog.lookup(fresh, auth, name) is not None
            await transport.forward_tool_call(name, snapshot=fresh)
            assert len(stdio_calls(tmp_path)) == (family == "local")
            assert peer.methods().count("tools/call") == (family == "web")


@pytest.mark.asyncio
async def test_b2_reusable_calls_can_use_either_snapshot_mode_and_rediscover(tmp_path: Path) -> None:
    local = stdio_config(tmp_path, ttl_ms=15000)
    peer = SyntheticHttpServer(ttl_ms=5000)
    clock = Clock()
    async with mixed_transport(local, peer, clock) as transport:
        snapshot = await transport.discover()
        clock.now_ns += 4_999_999_999
        for target in ("local__shared", "web__shared"):
            await transport.forward_tool_call(target, snapshot=snapshot)
            await transport.forward_tool_call(target)
        assert transport._grant is None
        clock.now_ns += 1
        for target in ("local__shared", "web__shared"):
            with pytest.raises(_DISPATCH_DENIED):
                await transport.forward_tool_call(target, snapshot=snapshot)
            with pytest.raises(_DISPATCH_DENIED):
                await transport.forward_tool_call(target)
        fresh = await transport.discover()
        assert fresh.generation > snapshot.generation
        await transport.forward_tool_call("local__shared", snapshot=fresh)
        await transport.forward_tool_call("web__shared")
        assert stdio_calls(tmp_path) == ["shared"] * 3
        assert peer.methods().count("tools/call") == 3
        assert transport._grant is None


@pytest.mark.asyncio
@pytest.mark.parametrize("revoke_while_busy", [False, True])
async def test_b2_reusable_stdio_waits_for_busy_writer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, revoke_while_busy: bool,
) -> None:
    local = stdio_config(tmp_path, ttl_ms=15000)
    peer = SyntheticHttpServer()
    clock = Clock()
    writer: MemoryObjectSendStream[Any] | None = None
    busy = True
    entered = 0
    both_entered = anyio.Event()
    observed = anyio.Event()
    probed = False
    succeeded: list[int] = []
    denied: list[int] = []
    send = _StdioDispatchWriter.send
    statistics = MemoryObjectSendStream.statistics

    async def record_send(self: _StdioDispatchWriter, item: Any) -> None:
        nonlocal writer, entered
        if getattr(item.message, "method", None) == "tools/call":
            writer = self._stream
            entered += 1
            if entered == 2:
                both_entered.set()
        await send(self, item)

    def simulate_full_rendezvous(self: MemoryObjectSendStream[Any]) -> Any:
        nonlocal probed
        stats = statistics(self)
        if self is writer and busy:
            probed = True
            observed.set()
            return stats._replace(tasks_waiting_receive=0)
        return stats

    monkeypatch.setattr(_StdioDispatchWriter, "send", record_send)
    monkeypatch.setattr(MemoryObjectSendStream, "statistics", simulate_full_rendezvous)
    async with mixed_transport(local, peer, clock) as transport:
        snapshot = await transport.discover()

        async def forward(call_id: int) -> None:
            try:
                await transport.forward_tool_call("local__shared", {"call_id": call_id}, snapshot=snapshot)
            except _DISPATCH_DENIED:
                denied.append(call_id)
            else:
                succeeded.append(call_id)
            finally:
                observed.set()

        async with anyio.create_task_group() as tasks:
            tasks.start_soon(forward, 1)
            tasks.start_soon(forward, 2)
            with anyio.fail_after(5):
                await both_entered.wait()
                await observed.wait()
            assert probed
            assert not succeeded and not denied
            assert stdio_calls(tmp_path) == []
            if revoke_while_busy:
                clock.now_ns += 15_000_000_000
                assert transport.catalog.lookup(snapshot, transport.authorization_context, "local__shared") is None
            busy = False
        if revoke_while_busy:
            assert sorted(denied) == [1, 2]
            assert succeeded == []
        else:
            assert sorted(succeeded) == [1, 2]
            assert denied == []
        assert stdio_calls(tmp_path) == ["shared"] * len(succeeded)
        assert peer.methods().count("tools/call") == 0
        assert transport._grant is None
