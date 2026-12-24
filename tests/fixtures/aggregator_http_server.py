"""Deterministic, credential-free Streamable HTTP peer for aggregate tests."""

from __future__ import annotations

from collections.abc import AsyncIterator
import json
from typing import Any

import anyio
import httpx2
from mcp.shared.subscriptions import SUBSCRIPTION_ID_META_KEY


class EventStream(httpx2.AsyncByteStream):
    """SSE body that optionally remains open for a controlled list change."""

    def __init__(self, *frames: dict[str, Any], changed: anyio.Event | None = None, listen_id: str | None = None):
        self.frames = frames
        self.changed = changed
        self.listen_id = listen_id
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for frame in self.frames:
            yield b"data: " + json.dumps(frame).encode() + b"\n\n"
        if self.changed is not None:
            await self.changed.wait()
            params = {"_meta": {SUBSCRIPTION_ID_META_KEY: self.listen_id}} if self.listen_id is not None else {}
            yield b"data: " + json.dumps({
                "jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": params,
            }).encode() + b"\n\n"
            await anyio.sleep_forever()

    async def aclose(self) -> None:
        self.closed = True


class SyntheticHttpServer:
    """One synthetic endpoint with configurable era, pages, and reply framing."""

    def __init__(
        self, *, legacy: str | None = None, sse: bool = False, ttl_ms: int = 15000,
        paginated: bool = False, list_changed: bool = False,
    ) -> None:
        self.legacy = legacy
        self.sse = sse
        self.ttl_ms = ttl_ms
        self.paginated = paginated
        self.change = anyio.Event() if list_changed else None
        self.description = "Synthetic tool"
        self.requests: list[tuple[httpx2.Request, dict[str, Any]]] = []
        self.streams: list[EventStream] = []

    def methods(self) -> list[str]:
        return [body.get("method", request.method) for request, body in self.requests]

    def stream(self, *frames: dict[str, Any], **kwargs: Any) -> httpx2.Response:
        stream = EventStream(*frames, **kwargs)
        self.streams.append(stream)
        return httpx2.Response(200, headers={"content-type": "text/event-stream"}, stream=stream)

    async def __call__(self, request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.content else {}
        self.requests.append((request, body))
        if request.method == "GET":
            return self.stream(changed=self.change) if self.change is not None else httpx2.Response(405)
        if request.method == "DELETE":
            return httpx2.Response(200)
        method = body.get("method")
        if method in ("notifications/initialized", "notifications/cancelled"):
            return httpx2.Response(202)
        reply = {"jsonrpc": "2.0", "id": body["id"]}
        capabilities = {"tools": {"listChanged": self.change is not None}}
        headers: dict[str, str] = {}
        if method == "server/discover":
            if self.legacy:
                return httpx2.Response(404, json={**reply, "error": {"code": -32601, "message": "missing"}})
            result = {"supportedVersions": ["2026-07-28"], "capabilities": capabilities}
        elif method == "initialize":
            headers["mcp-session-id"] = "fixture-session"
            result = {
                "protocolVersion": self.legacy, "capabilities": capabilities,
                "serverInfo": {"name": "fixture", "version": "1"},
            }
        elif method == "tools/list":
            cursor = body.get("params", {}).get("cursor")
            result = {"tools": [{
                "name": "second" if cursor is not None else "shared", "description": self.description,
                "inputSchema": {"type": "object", "properties": {"zone": {"type": "string", "x-mcp-header": "Zone"}}},
            }]}
            if not self.legacy:
                result.update(ttlMs=self.ttl_ms, cacheScope="private", resultType="complete")
            if self.paginated and cursor is None:
                result["nextCursor"] = ""
        elif method == "tools/call":
            result = {"content": [{"type": "text", "text": body["params"]["name"]}]}
            if not self.legacy:
                result["resultType"] = "complete"
        elif method == "subscriptions/listen":
            ack = {
                "jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
                "params": {
                    "_meta": {SUBSCRIPTION_ID_META_KEY: body["id"]},
                    "notifications": {"toolsListChanged": True},
                },
            }
            return self.stream(ack, changed=self.change, listen_id=body["id"])
        else:
            return httpx2.Response(404)
        reply["result"] = result
        if self.sse and method != "initialize":
            return self.stream(reply)
        return httpx2.Response(200, json=reply, headers=headers)
