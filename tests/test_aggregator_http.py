"""Regression coverage for the isolated aggregate HTTP upstream boundary."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
import json
import logging
from typing import Any

import anyio
import httpx2
import pytest

from fixtures.aggregator_http_server import SyntheticHttpServer
from tripwire.aggregator_config import AggregatorConfig, HttpUpstreamConfig
from tripwire.aggregator_http import HttpShutdownTimeoutError, HttpTransportError, HttpTransportLimits
from tripwire.aggregator_stdio import CatalogFreshnessError, CatalogRouteError
from tripwire.aggregator_transport import AggregatorTransport


def make_transport(
    server: Callable[..., Any],
    *,
    token_env: str | None = None,
    limits: HttpTransportLimits | None = None,
    clock_ns: Callable[[], int] | None = None,
) -> AggregatorTransport:
    config = AggregatorConfig(1, (HttpUpstreamConfig("web", "https://example.invalid/mcp", token_env),))
    options = {"clock_ns": clock_ns} if clock_ns is not None else {}
    return AggregatorTransport(
        config, limits=limits, http_transport_factory=lambda _: httpx2.MockTransport(server), **options,
    )


def first_name(transport: AggregatorTransport, snapshot: Any) -> str:
    return transport.list_tools_page(snapshot)["tools"][0]["name"]


@pytest.mark.asyncio
@pytest.mark.parametrize("legacy", [None, "2025-03-26", "2025-06-18", "2025-11-25"])
@pytest.mark.parametrize("sse", [False, True])
async def test_sdk_negotiation_json_sse_and_era_headers(legacy: str | None, sse: bool) -> None:
    peer = SyntheticHttpServer(legacy=legacy, sse=sse, paginated=True)
    async with make_transport(peer) as transport:
        assert transport.status("web").protocol_version == (legacy or "2026-07-28")
        snapshot = await transport.discover()
        assert snapshot.tool_count == 2
        first = first_name(transport, snapshot)
        result = await transport.forward_tool_call(first, {"zone": "north"}, snapshot=snapshot)
        assert result.content[0].text == first.rsplit("__", 1)[-1]
        listings = [(request, body) for request, body in peer.requests if body.get("method") == "tools/list"]
        assert listings[1][1]["params"]["cursor"] == ""
        request, body = peer.requests[-1]
        assert request.headers["mcp-protocol-version"] == (legacy or "2026-07-28")
        assert "authorization" not in request.headers
        if legacy:
            assert request.headers["mcp-session-id"] == "fixture-session"
            assert "mcp-name" not in request.headers and "mcp-method" not in request.headers
            init = next(request for request, body in peer.requests if body.get("method") == "initialize")
            assert "mcp-protocol-version" not in init.headers
        else:
            assert request.headers["mcp-name"] == body["params"]["name"]
            assert request.headers["mcp-method"] == "tools/call"
            assert request.headers["mcp-param-zone"] == "north"
            assert "mcp-session-id" not in request.headers
    assert ("GET" in peer.methods()) == bool(legacy)
    assert ("DELETE" in peer.methods()) == bool(legacy)
    assert all(stream.closed for stream in peer.streams)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [301, 302, 307, 308, 401, 403, 407])
@pytest.mark.parametrize("location", ["/different", "http://example.invalid/mcp", "https://other.invalid/mcp"])
async def test_no_redirect_or_auth_downgrade(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, status: int, location: str,
) -> None:
    monkeypatch.setenv("TEST_HTTP_TOKEN", "fixture-token-sensitive")
    seen: list[httpx2.Request] = []

    def server(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(
            status, headers={"location": location},
            json={"jsonrpc": "2.0", "id": 0, "error": {"code": -32601, "message": "sensitive-reply"}},
        )

    with caplog.at_level(logging.DEBUG), pytest.raises(HttpTransportError):
        await make_transport(server, token_env="TEST_HTTP_TOKEN").start()
    assert len(seen) == 1
    assert str(seen[0].url) == "https://example.invalid/mcp"
    assert seen[0].headers["authorization"] == "Bearer fixture-token-sensitive"
    assert "fixture-token-sensitive" not in caplog.text
    assert "sensitive-reply" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["json-bytes", "sse-event", "mismatched-id", "boolean-id", "duplicate", "encoding"])
async def test_bad_response_invalidates_without_replay(mode: str) -> None:
    peer = SyntheticHttpServer()
    sent = 0

    class Chunks(httpx2.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            for _ in range(3):
                yield b"x" * 200

    async def server(request: httpx2.Request) -> httpx2.Response:
        nonlocal sent
        body = json.loads(request.content)
        if body["method"] != "tools/call":
            return await peer(request)
        sent += 1
        if mode == "json-bytes":
            return httpx2.Response(200, headers={"content-type": "application/json"}, stream=Chunks())
        if mode == "sse-event":
            return peer.stream({"jsonrpc": "2.0", "id": body["id"], "result": {"x": "y" * 200}})
        if mode == "encoding":
            return httpx2.Response(200, headers={"content-encoding": "gzip"}, content=b"mixed")
        if mode == "duplicate":
            return httpx2.Response(200, headers={"content-type": "application/json"}, content=b'{"id":2,"id":2}')
        return httpx2.Response(200, json={
            "jsonrpc": "2.0", "id": True if mode == "boolean-id" else str(body["id"]),
            "result": {"content": []},
        })

    async with make_transport(server, limits=HttpTransportLimits(max_json_bytes=1024 if mode != "json-bytes" else 512,
                                                               max_event_bytes=100)) as transport:
        snapshot = await transport.discover()
        name = first_name(transport, snapshot)
        with pytest.raises(HttpTransportError):
            await transport.forward_tool_call(name)
        assert sent == 1
        assert transport.catalog.cached_snapshot(transport.authorization_context) is None
        assert not transport.status("web").connected


@pytest.mark.asyncio
@pytest.mark.parametrize("legacy", [None, "2025-11-25"])
async def test_notifications_reconnect_and_rotation(legacy: str | None) -> None:
    peer = SyntheticHttpServer(legacy=legacy, list_changed=True)
    async with make_transport(peer) as transport:
        snapshot = await transport.discover()
        original = transport.status("web")
        old_actor = transport._http._slots["web"].connection
        peer.change.set()
        with anyio.fail_after(2):
            while transport.catalog.lookup(snapshot, transport.authorization_context, "web__shared") is not None:
                await anyio.sleep(0)
        name = "web__shared"
        with pytest.raises((CatalogFreshnessError, CatalogRouteError)):
            await transport.forward_tool_call(name, snapshot=snapshot)
        peer.change = anyio.Event()
        await transport.reconnect_upstream("web")
        new = transport.status("web")
        assert new.connection_id != original.connection_id and new.binding == original.binding
        current = await transport.discover()
        assert old_actor is not None
        old_actor.changed(old_actor)
        old_actor.lost(old_actor)
        assert transport.catalog.lookup(current, transport.authorization_context, name) is not None
        peer.description = "Changed definition"
        assert (await transport.discover()).tool_count == 0
        replacement = await transport.replace_upstream(HttpUpstreamConfig("web", "https://example.invalid/mcp"))
        assert replacement != new.binding
        assert (await transport.discover()).tool_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["start", "list", "call"])
async def test_cancelled_operations_and_cross_task_close(phase: str) -> None:
    peer = SyntheticHttpServer()
    entered, exited = anyio.Event(), anyio.Event()
    wait_for = {"start": "server/discover", "list": "tools/list", "call": "tools/call"}[phase]
    count = 0

    async def server(request: httpx2.Request) -> httpx2.Response:
        nonlocal count
        if json.loads(request.content)["method"] == wait_for:
            count += 1
            entered.set()
            try:
                await anyio.sleep_forever()
            finally:
                exited.set()
        return await peer(request)

    transport = make_transport(server)
    if phase == "start":
        launch = transport.start
    elif phase == "list":
        await asyncio.create_task(transport.start())
        launch = transport.discover
    else:
        await asyncio.create_task(transport.start())
        snapshot = await transport.discover()
        name = first_name(transport, snapshot)

        async def launch() -> Any:
            return await transport.forward_tool_call(name)

    async with anyio.create_task_group() as group:
        group.start_soon(launch)
        with anyio.fail_after(2):
            await entered.wait()
        group.cancel_scope.cancel()
    with anyio.fail_after(2):
        await exited.wait()
        await asyncio.create_task(transport.aclose())
    assert count == 1


@pytest.mark.asyncio
async def test_forced_timeout_blocks_restart_until_actor_stops() -> None:
    peer = SyntheticHttpServer()
    release, closing = anyio.Event(), anyio.Event()

    class StalledClose(httpx2.MockTransport):
        async def aclose(self) -> None:
            closing.set()
            await release.wait()

    config = AggregatorConfig(1, (HttpUpstreamConfig("web", "https://example.invalid/mcp"),))
    transport = AggregatorTransport(
        config, limits=HttpTransportLimits(shutdown_timeout_s=0.03),
        http_transport_factory=lambda _: StalledClose(peer),
    )
    await transport.start()
    try:
        with pytest.raises(HttpShutdownTimeoutError):
            await transport.reconnect_upstream("web")
        assert closing.is_set()
        with pytest.raises(HttpShutdownTimeoutError):
            await transport.reconnect_upstream("web")
        assert peer.methods() == ["server/discover"]
    finally:
        release.set()
        await transport.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("code", [-32024, -32602, -32603])
async def test_rpc_policy_or_invalid_probe_does_not_fall_back(code: int) -> None:
    methods = []

    def server(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        methods.append(body["method"])
        return httpx2.Response(400, json={
            "jsonrpc": "2.0", "id": body["id"], "error": {"code": code, "message": "fixture denial"},
        })

    with pytest.raises(HttpTransportError):
        await make_transport(server).start()
    assert methods == ["server/discover"]


@pytest.mark.asyncio
async def test_sdk_corrective_probe_after_legacy_handshake_rejected() -> None:
    peer = SyntheticHttpServer()
    observed = []

    async def server(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        observed.append(body["method"])
        reply = {"jsonrpc": "2.0", "id": body["id"]}
        if len(observed) == 1:
            return httpx2.Response(404, json={**reply, "error": {"code": -32601, "message": "missing"}})
        if len(observed) == 2:
            return httpx2.Response(400, json={**reply, "error": {
                "code": -32022, "message": "unsupported",
                "data": {"supported": ["2026-07-28"], "requested": "2025-11-25"},
            }})
        return await peer(request)

    async with make_transport(server) as transport:
        assert transport.status("web").protocol_version == "2026-07-28"
        assert observed == ["server/discover", "initialize", "server/discover"]


@pytest.mark.asyncio
async def test_real_loopback_json_http_client(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    """Exercise the production httpx2 client on an ephemeral local socket."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            incoming = json.loads(self.rfile.read(int(self.headers["content-length"])))
            seen.append(incoming["method"])
            if incoming["method"] == "server/discover":
                result = {"supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}}}
            else:
                result = {
                    "tools": [{"name": "local", "inputSchema": {"type": "object"}}],
                    "resultType": "complete", "ttlMs": 1000, "cacheScope": "private",
                }
            reply = json.dumps({"jsonrpc": "2.0", "id": incoming["id"], "result": result}).encode()
            assert self.headers["authorization"] == "Bearer loopback-secret-fixture"
            self.send_response(200, "loopback-sensitive-reason")
            self.send_header("x-fixture-echo", self.headers["authorization"])
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, _format: str, *args: Any) -> None:
            pass

    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setenv("FIXTURE_LOOPBACK_AUTH", "loopback-secret-fixture")
    with caplog.at_level(logging.DEBUG), ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        try:
            cfg = HttpUpstreamConfig("web", f"http://localhost:{server.server_port}/mcp", "FIXTURE_LOOPBACK_AUTH")
            async with AggregatorTransport(AggregatorConfig(1, (cfg,))) as transport:
                assert (await transport.discover()).tool_count == 1
        finally:
            server.shutdown()
            thread.join(timeout=2)
    assert seen == ["server/discover", "tools/list"]
    assert "loopback-secret-fixture" not in caplog.text
    assert "loopback-sensitive-reason" not in caplog.text


@pytest.mark.asyncio
async def test_one_immediate_call_under_concurrency() -> None:
    peer = SyntheticHttpServer(ttl_ms=0)
    async with make_transport(peer) as transport:
        snapshot = await transport.discover()

        async def call() -> bool:
            try:
                await transport.forward_tool_call("web__shared", snapshot=snapshot)
                return True
            except (CatalogFreshnessError, CatalogRouteError):
                return False

        assert sorted(await asyncio.gather(call(), call(), call(), call())) == [False, False, False, True]
        assert peer.methods().count("tools/call") == 1


@pytest.mark.asyncio
async def test_invalidation_after_route_selection_prevents_wire_send(monkeypatch: pytest.MonkeyPatch) -> None:
    from tripwire.aggregator_http import _Connection

    peer = SyntheticHttpServer()
    selected, resume = anyio.Event(), anyio.Event()
    check = _Connection.check_destination

    async def pause_at_wire(self: _Connection, request: httpx2.Request) -> None:
        if request.headers.get("mcp-method") == "tools/call":
            selected.set()
            await resume.wait()
        await check(self, request)

    monkeypatch.setattr(_Connection, "check_destination", pause_at_wire)
    async with make_transport(peer) as transport:
        await transport.discover()

        async def call() -> None:
            with pytest.raises(CatalogRouteError, match="changed before dispatch"):
                await transport.forward_tool_call("web__shared")

        async with anyio.create_task_group() as tasks:
            tasks.start_soon(call)
            with anyio.fail_after(2):
                await selected.wait()
                await transport.discover()
                resume.set()
        assert "tools/call" not in peer.methods()
