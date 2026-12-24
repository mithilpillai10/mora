"""Isolated upstream Streamable HTTP for the internal aggregate transport."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable, Iterator, Mapping, Sequence
from contextlib import aclosing, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import logging
import os
import re
from time import monotonic_ns
from types import MappingProxyType, TracebackType
from typing import Any, Self
from uuid import UUID, uuid4

import anyio
from anyio.abc import TaskGroup, TaskStatus
import httpx2
from mcp.client.session import ClientSession
from mcp.client.subscriptions import listen
from mcp.shared.exceptions import MCPError
from mcp.shared.inbound import (
    MCP_METHOD_HEADER,
    MCP_NAME_HEADER,
    MCP_PROTOCOL_VERSION_HEADER,
    mcp_param_headers,
    validate_mcp_param_headers,
    classify_inbound_request,
    InboundLadderRejection,
    x_mcp_header_map,
)
from mcp.shared.message import ClientMessageMetadata, SessionMessage
from mcp.shared.subscriptions import SUBSCRIPTION_ID_META_KEY
import mcp_types as types
from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS, LATEST_MODERN_VERSION, MODERN_PROTOCOL_VERSIONS

from tripwire.aggregated_catalog import (
    MAX_UPSTREAM_PAGES,
    AggregatedCatalog,
    CatalogError,
    CatalogRefresh,
    CatalogRoute,
    UpstreamBinding,
    UpstreamPage,
)
from tripwire.aggregator_config import AGGREGATOR_SCHEMA_VERSION, AggregatorConfig, HttpUpstreamConfig
from tripwire.aggregator_stdio import (
    CatalogRouteError,
    StdioTransportLimits,
    UpstreamRuntimeStatus,
    _secured_call_params,
    _unwrap_exception,
)
from tripwire.audit_chain import _strict_json_loads
from tripwire.downstream_env import checkpoint_secret_env_names
from tripwire.http_proxy import MAX_UPSTREAM_JSON_BYTES, _is_valid_session_id, _iter_bounded_sse_frames

_SESSION_HEADER = "mcp-session-id"
_EVENT_LIMIT = 1024 * 1024
_BEARER = re.compile(r"[A-Za-z0-9._~+/-]+=*")
_CHANGED = "notifications/tools/list_changed"
_LISTEN = "subscriptions/listen"
_ACK = "notifications/subscriptions/acknowledged"
_BEFORE_SEND = "mora.before_send"


class HttpTransportError(RuntimeError):
    """A bounded, secret-free upstream HTTP failure."""


class HttpShutdownTimeoutError(HttpTransportError):
    """An upstream actor or supervisor has yet to confirm shutdown."""


@dataclass(frozen=True, slots=True)
class HttpTransportLimits(StdioTransportLimits):
    """Operational deadlines, concurrency, and per-message HTTP byte caps."""

    max_json_bytes: int = MAX_UPSTREAM_JSON_BYTES
    max_event_bytes: int = _EVENT_LIMIT

    def __post_init__(self) -> None:
        StdioTransportLimits.__post_init__(self)
        for value, maximum in (
            (self.max_json_bytes, MAX_UPSTREAM_JSON_BYTES),
            (self.max_event_bytes, _EVENT_LIMIT),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("invalid upstream HTTP payload bound")


@dataclass(slots=True)
class _Dispatch:
    route: CatalogRoute
    authorize: Callable[[Any, bool, Callable[[], None] | None], None]
    on_sent: Callable[[], None]
    pinned_result: bool
    rejection: CatalogRouteError | None = None
    sent: bool = False


_dispatch: ContextVar[_Dispatch | None] = ContextVar("aggregate_http_dispatch", default=None)
_private_diagnostics = ContextVar("aggregate_http_private_diagnostics", default=False)


def _allow_library_log(_record: logging.LogRecord) -> bool:
    return not _private_diagnostics.get()


@contextmanager
def _protect_diagnostics() -> Iterator[None]:
    # httpcore2 traces peer-controlled headers and the SDK can log untrusted schema details.
    # Logger filters run in the emitting task, with other clients' diagnostics intact.
    for name in ("httpx2", "httpcore2.connection", "httpcore2.http11", "client", "mcp.shared.jsonrpc_dispatcher"):
        logging.getLogger(name).addFilter(_allow_library_log)
    token = _private_diagnostics.set(True)
    try:
        yield
    finally:
        _private_diagnostics.reset(token)


@dataclass(slots=True)
class _Post:
    scope: anyio.CancelScope = field(default_factory=anyio.CancelScope)
    issued: bool = False


class _Connection:
    """One endpoint, SDK session writer, credential, and set of request streams."""

    def __init__(
        self,
        config: HttpUpstreamConfig,
        binding: UpstreamBinding,
        limits: HttpTransportLimits,
        lost: Callable[[_Connection], None],
        changed: Callable[[_Connection], None],
    ) -> None:
        self.config = config
        self.binding = binding
        self.limits = limits
        self.lost = lost
        self.changed = changed
        self.id = uuid4()
        self.ready = anyio.Event()
        self.stopped = anyio.Event()
        self.scope = anyio.CancelScope()
        self.connected = False
        self.error: str | None = None
        self.cleanup_failed = False
        self.version: str | None = None
        self.session_id: str | None = None
        self.session: ClientSession
        self.client: httpx2.AsyncClient
        self.tasks: TaskGroup
        self.reader, self.incoming = anyio.create_memory_object_stream[SessionMessage | Exception](0)
        self.posts: dict[types.RequestId, _Post] = {}
        self.endpoint = httpx2.URL(config.url)
        # Keep plaintext localhost local even if the host resolver is misconfigured.
        if self.endpoint.scheme == "http" and self.endpoint.host == "localhost":
            self.endpoint = self.endpoint.copy_with(host="127.0.0.1")
        self.closing = False

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close the SDK writer; actor ownership governs client and stream cleanup."""
        self.closing = True

    def credential(self) -> str | None:
        """Resolve the sole configured bearer value once for this incarnation."""
        name = self.config.auth_token_env
        if name is None:
            return None
        if name.upper() in {key.upper() for key in checkpoint_secret_env_names()}:
            raise HttpTransportError("upstream bearer credential targets a reserved environment variable")
        value = os.environ.get(name)
        if not value or len(value) > 8192 or _BEARER.fullmatch(value) is None:
            raise HttpTransportError("upstream bearer credential is missing or invalid")
        return f"Bearer {value}"

    async def check_destination(self, request: httpx2.Request) -> None:
        """Enforce the exact canonical endpoint immediately before HTTP dispatch."""
        if request.url != self.endpoint or request.method not in ("POST", "GET", "DELETE"):
            raise HttpTransportError("upstream HTTP destination rejected")
        # httpx2 maintains a cookie jar even on an otherwise isolated client.
        request.headers.pop("cookie", None)
        request.headers.pop("proxy-authorization", None)
        before_send = request.extensions.pop(_BEFORE_SEND, None)
        if before_send is not None:
            before_send(request)

    async def check_response(self, response: httpx2.Response) -> None:
        """Reject redirects before any client redirect machinery can use Location."""
        if 300 <= response.status_code < 400:
            raise HttpTransportError("upstream HTTP redirect rejected")
        if response.status_code in (401, 403, 407):
            raise HttpTransportError("upstream HTTP authorization rejected")
        if response.headers.get("content-encoding", "identity").lower() != "identity":
            raise HttpTransportError("unsupported upstream HTTP content encoding")

    def headers(self) -> dict[str, str]:
        """Build the transport-owned headers for the current protocol era."""
        headers = {"accept": "application/json, text/event-stream", "accept-encoding": "identity"}
        if self.version:
            headers[MCP_PROTOCOL_VERSION_HEADER] = self.version
        if self.session_id:
            headers[_SESSION_HEADER] = self.session_id
        return headers

    async def send(self, item: SessionMessage, /) -> None:
        """Accept SDK-stamped messages and start exactly one bounded HTTP exchange."""
        if self.closing or self.scope.cancel_called:
            raise anyio.ClosedResourceError
        message = item.message
        if isinstance(message, types.JSONRPCRequest):
            attempt = _dispatch.get() if message.method == "tools/call" else None
            post = _Post()
            self.posts[message.id] = post
            self.tasks.start_soon(self.run_post, item, post, attempt)
            return
        if isinstance(message, types.JSONRPCNotification) and message.method == "notifications/cancelled":
            request_id = (message.params or {}).get("requestId")
            if type(request_id) not in (int, str) or (post := self.posts.get(request_id)) is None:
                return
            post.scope.cancel()
            if self.version in MODERN_PROTOCOL_VERSIONS or not post.issued:
                return
        elif self.version in MODERN_PROTOCOL_VERSIONS:
            raise HttpTransportError("unexpected modern outbound message")
        if isinstance(message, types.JSONRPCNotification) and message.method == "notifications/initialized":
            self.version = self.session.protocol_version
        try:
            with anyio.fail_after(self.limits.request_timeout_s):
                async with self.client.stream("POST", self.endpoint, headers=self.headers(), json=self.body(item)) as r:
                    if r.status_code not in (200, 202, 204):
                        raise HttpTransportError("upstream HTTP notification rejected")
                    self.check_session(r)
        except Exception:
            self.lost(self)
            raise HttpTransportError("upstream HTTP notification failed") from None

    @staticmethod
    def body(item: SessionMessage) -> dict[str, Any]:
        """Serialize only SDK-generated JSON-RPC fields."""
        return item.message.model_dump(mode="json", by_alias=True, exclude_unset=True)

    def check_session(self, response: httpx2.Response, *, initialize: bool = False) -> None:
        """Validate legacy session IDs and refuse unexpected session assignment."""
        values = response.headers.get_list(_SESSION_HEADER)
        if not values:
            return
        if len(values) != 1 or not _is_valid_session_id(values[0]):
            raise HttpTransportError("invalid upstream session identifier")
        if not initialize and values[0] != self.session_id:
            raise HttpTransportError("unexpected upstream session identifier")

    def request_headers(self, item: SessionMessage, attempt: _Dispatch | None) -> dict[str, str]:
        """Keep only era-appropriate SDK fields and cross-check the pinned call definition."""
        message = item.message
        assert isinstance(message, types.JSONRPCRequest)
        headers = self.headers()
        sdk_headers = item.metadata.headers if isinstance(item.metadata, ClientMessageMetadata) else None
        supplied = {key.lower(): value for key, value in (sdk_headers or {}).items()}
        version = supplied.get(MCP_PROTOCOL_VERSION_HEADER, self.version)
        if message.method == "initialize":
            return headers
        if version is not None:
            headers[MCP_PROTOCOL_VERSION_HEADER] = version
        if version not in MODERN_PROTOCOL_VERSIONS:
            return headers
        if self.session_id is not None or (self.version is not None and self.version != version):
            raise HttpTransportError("unexpected upstream protocol version")
        for key in (MCP_NAME_HEADER, MCP_METHOD_HEADER):
            if key in supplied:
                headers[key] = supplied[key]
        if isinstance(classify_inbound_request(self.body(item), headers=headers), InboundLadderRejection):
            raise HttpTransportError("invalid upstream MCP routing headers")
        if attempt is not None:
            schema = attempt.route.native_definition.get("inputSchema")
            arguments = (message.params or {}).get("arguments") or {}
            headers.update(mcp_param_headers(x_mcp_header_map(schema), arguments))
            if validate_mcp_param_headers(schema, arguments, headers) is not None:
                raise CatalogRouteError("invalid pinned MCP parameter headers")
        return headers

    async def run_post(self, item: SessionMessage, post: _Post, attempt: _Dispatch | None) -> None:
        """Run one request, correlate its reply, and sanitize all transport errors."""
        message = item.message
        assert isinstance(message, types.JSONRPCRequest)
        reply: types.JSONRPCMessage
        transport_lost = False
        try:
            with post.scope:
                if message.method == _LISTEN:
                    reply = await self.exchange(item, post, attempt)
                else:
                    with anyio.fail_after(self.limits.request_timeout_s):
                        reply = await self.exchange(item, post, attempt)
            if post.scope.cancel_called:
                return
        except CatalogRouteError as exc:
            if attempt is not None:
                attempt.rejection = exc
            reply = self.error_reply(message.id, types.INVALID_REQUEST)
        except (TimeoutError, httpx2.TimeoutException):
            reply = self.error_reply(message.id, types.REQUEST_TIMEOUT)
        except Exception:
            transport_lost = True
            reply = self.error_reply(message.id, types.CONNECTION_CLOSED)
        finally:
            self.posts.pop(message.id, None)
        if transport_lost:
            self.lost(self)
            return
        await self.reader.send(SessionMessage(reply))

    @staticmethod
    def error_reply(
        request_id: types.RequestId, code: int, data: dict[str, Any] | None = None,
    ) -> types.JSONRPCError:
        """Build a reply that cannot leak remote error messages or data."""
        return types.JSONRPCError(
            jsonrpc="2.0", id=request_id, error=types.ErrorData(code=code, message="Upstream MCP request failed", data=data),
        )

    async def exchange(
        self, item: SessionMessage, post: _Post, attempt: _Dispatch | None,
    ) -> types.JSONRPCResponse | types.JSONRPCError:
        """Send once and parse a bounded JSON or request-scoped SSE response."""
        message = item.message
        assert isinstance(message, types.JSONRPCRequest)
        headers = self.request_headers(item, attempt)
        def before_send(request: httpx2.Request) -> None:
            if message.method == "tools/call":
                outgoing = (
                    _strict_json_loads(request.content, max_bytes=2 * 1024 * 1024)
                    if attempt is not None and attempt.pinned_result
                    else self.body(item)
                )
                params = outgoing.get("params") or {}
                if (
                    attempt is None or attempt.sent or outgoing.get("method") != "tools/call"
                    or params.get("name") != attempt.route.identity.native_name
                    or (attempt.pinned_result and not _secured_call_params(params))
                ):
                    raise CatalogRouteError("missing or invalid internal dispatch authorization")
                if attempt.pinned_result and self.version in MODERN_PROTOCOL_VERSIONS:
                    schema = attempt.route.native_definition["inputSchema"]
                    if validate_mcp_param_headers(schema, params.get("arguments") or {}, request.headers) is not None:
                        raise CatalogRouteError("evaluated MCP parameter headers changed before dispatch")
                attempt.authorize(params.get("arguments"), True, None)
                attempt.sent = True
                attempt.on_sent()
            post.issued = True
        long_lived = message.method == _LISTEN
        timeout = httpx2.Timeout(self.limits.request_timeout_s, read=None) if long_lived else self.limits.request_timeout_s
        async with self.client.stream(
            "POST", self.endpoint, headers=headers, json=self.body(item), timeout=timeout,
            extensions={_BEFORE_SEND: before_send},
        ) as response:
            status = response.status_code
            if self.session_id and status == 404:
                raise HttpTransportError("upstream session ended")
            media = response.headers.get("content-type", "").partition(";")[0].strip().lower()
            initialize = message.method == "initialize" and 200 <= status < 300
            self.check_session(response, initialize=initialize)
            if media == "text/event-stream" and status == 200:
                async with aclosing(self.events(response)) as events:
                    async for rpc in events:
                        if isinstance(rpc, types.JSONRPCResponse | types.JSONRPCError):
                            return self.finish_reply(rpc, message, response)
                        await self.receive_event(rpc, message)
                raise HttpTransportError("upstream SSE ended before its response")
            if media == "application/json":
                raw = await self.read_json(response)
                if raw:
                    return self.finish_reply(self.parse(raw), message, response)
            elif message.method == "server/discover" and status in (400, 404):
                # Legacy HTTP servers may reject the probe before parsing JSON-RPC.
                if not (await self.read_json(response)).strip():
                    return self.error_reply(message.id, types.METHOD_NOT_FOUND)
            if message.method == "server/discover" and status in (400, 404) and media == "application/json":
                return self.error_reply(message.id, types.METHOD_NOT_FOUND)
            raise HttpTransportError("invalid upstream HTTP response")

    def finish_reply(
        self, rpc: types.JSONRPCMessage, request: types.JSONRPCRequest, response: httpx2.Response,
    ) -> types.JSONRPCResponse | types.JSONRPCError:
        reply = self.correlate(rpc, request, response.status_code)
        if request.method == "initialize" and isinstance(reply, types.JSONRPCResponse):
            self.session_id = response.headers.get(_SESSION_HEADER)
        return reply

    async def read_json(self, response: httpx2.Response) -> bytes:
        """Bound the body before collecting it, even without Content-Length."""
        maximum = self.limits.max_json_bytes
        length = response.headers.get("content-length")
        if length is not None and (not length.isascii() or not length.isdecimal() or len(length) > 10 or int(length) > maximum):
            raise HttpTransportError("invalid or oversized upstream JSON response")
        body = bytearray()
        async for chunk in response.aiter_bytes():
            if len(chunk) > maximum - len(body):
                raise HttpTransportError("oversized upstream JSON response")
            body.extend(chunk)
        return bytes(body)

    def parse(self, raw: bytes) -> types.JSONRPCMessage:
        """Reject duplicate keys, ambiguous envelopes and non-finite JSON values."""
        body = _strict_json_loads(raw, max_bytes=max(self.limits.max_json_bytes, self.limits.max_event_bytes))
        if not isinstance(body, dict) or sum(key in body for key in ("method", "result", "error")) != 1:
            raise HttpTransportError("invalid upstream JSON-RPC envelope")
        if "params" in body and ("method" not in body or not isinstance(body["params"], dict)):
            raise HttpTransportError("invalid upstream JSON-RPC params")
        if "id" in body and body["id"] is not None and type(body["id"]) not in (int, str):
            raise HttpTransportError("invalid upstream JSON-RPC identifier")
        return types.jsonrpc_message_adapter.validate_python(body, by_name=False)

    def correlate(
        self, rpc: types.JSONRPCMessage, request: types.JSONRPCRequest, status: int,
    ) -> types.JSONRPCResponse | types.JSONRPCError:
        """Require exact wire identity and keep only safe negotiation error fields."""
        if not isinstance(rpc, types.JSONRPCResponse | types.JSONRPCError):
            raise HttpTransportError("upstream HTTP response has no RPC reply")
        preparse_error = (
            isinstance(rpc, types.JSONRPCError) and rpc.id is None and status in (400, 404)
            and request.method == "server/discover"
            and rpc.error.code in (types.METHOD_NOT_FOUND, types.UNSUPPORTED_PROTOCOL_VERSION)
        )
        if not preparse_error and (type(rpc.id) is not type(request.id) or rpc.id != request.id):
            raise HttpTransportError("upstream reply identifier mismatch")
        if isinstance(rpc, types.JSONRPCResponse):
            if status != 200:
                raise HttpTransportError("unexpected upstream HTTP reply status")
            return rpc
        code = rpc.error.code
        if status not in (200, 400, 404):
            raise HttpTransportError("upstream HTTP request rejected")
        data = None
        if request.method in ("server/discover", "initialize") and code == types.UNSUPPORTED_PROTOCOL_VERSION:
            versions = types.UnsupportedProtocolVersionErrorData.model_validate(rpc.error.data)
            data = versions.model_dump(mode="json")
        return self.error_reply(request.id, code, data)

    async def events(
        self, response: httpx2.Response,
    ) -> AsyncIterator[types.JSONRPCMessage]:
        """Decode complete bounded SSE frames, with no stream resumption or replay."""
        async for frame in _iter_bounded_sse_frames(
            response.aiter_bytes(), self.limits.max_event_bytes,
        ):
            if frame.event not in (None, "", "message"):
                continue
            if frame.data_lines:
                yield self.parse("\n".join(frame.data_lines).encode("utf-8"))

    async def receive_event(self, rpc: types.JSONRPCMessage, request: types.JSONRPCRequest | None) -> None:
        """Process catalog invalidation in receive order and route subscription control to the SDK."""
        if isinstance(rpc, types.JSONRPCRequest) and self.version in HANDSHAKE_PROTOCOL_VERSIONS:
            # Callbacks are the SDK's disabled/default capability handlers.
            await self.reader.send(SessionMessage(rpc))
            return
        if not isinstance(rpc, types.JSONRPCNotification) or self.version is None:
            raise HttpTransportError("unexpected upstream SSE message")
        params = rpc.params or {}
        if self.version in MODERN_PROTOCOL_VERSIONS:
            if rpc.method not in (_ACK, _CHANGED, "notifications/cancelled"):
                return
            if request is None or request.method != _LISTEN:
                if rpc.method != "notifications/cancelled":
                    raise HttpTransportError("unexpected catalog subscription message")
                return
            if rpc.method != "notifications/cancelled":
                meta = params.get("_meta")
                if not isinstance(meta, dict) or meta.get(SUBSCRIPTION_ID_META_KEY) != request.id:
                    raise HttpTransportError("subscription identifier mismatch")
            if rpc.method == _ACK:
                types.SubscriptionFilter.model_validate(params.get("notifications"))
            if rpc.method == _CHANGED:
                self.changed(self)
            # The SDK consumes acknowledgments and cancellation for its listen route.
            if rpc.method != _CHANGED:
                await self.reader.send(SessionMessage(rpc))
        elif rpc.method == _CHANGED:
            self.changed(self)

    async def legacy_events(self, *, task_status: TaskStatus[None] = anyio.TASK_STATUS_IGNORED) -> None:
        """Open the legacy optional GET stream once and invalidate on observed loss."""
        try:
            headers = self.headers()
            headers["accept"] = "text/event-stream"
            async with self.client.stream(
                "GET", self.endpoint, headers=headers, timeout=httpx2.Timeout(self.limits.request_timeout_s, read=None),
            ) as response:
                self.check_session(response)
                if response.status_code == 405:
                    task_status.started()
                    return
                if response.status_code != 200 or response.headers.get("content-type", "").partition(";")[0].lower() != "text/event-stream":
                    raise HttpTransportError("legacy upstream event stream rejected")
                task_status.started()
                async with aclosing(self.events(response)) as events:
                    async for rpc in events:
                        await self.receive_event(rpc, None)
            self.lost(self)
        except Exception:
            self.lost(self)

    async def modern_events(self, *, task_status: TaskStatus[None] = anyio.TASK_STATUS_IGNORED) -> None:
        """Own one SDK tools-list subscription for this modern incarnation."""
        try:
            async with listen(self.session, tools_list_changed=True) as subscription:
                if not subscription.honored.tools_list_changed:
                    raise HttpTransportError("upstream did not honor the tools subscription")
                task_status.started()
                async for _ in subscription:
                    pass
        except Exception:
            pass
        self.lost(self)

    async def negotiate(self) -> None:
        """Keep SDK probing/adoption, with fallback restricted to explicit legacy evidence."""
        try:
            raw = await self.session.send_discover(LATEST_MODERN_VERSION)
        except MCPError as exc:
            if exc.code == types.UNSUPPORTED_PROTOCOL_VERSION:
                versions = types.UnsupportedProtocolVersionErrorData.model_validate(exc.error.data).supported
                mutual = [version for version in MODERN_PROTOCOL_VERSIONS if version in versions]
                if mutual:
                    result = types.DiscoverResult.model_validate(await self.session.send_discover(mutual[-1]))
                    self.session.adopt(result)
                elif any(version in HANDSHAKE_PROTOCOL_VERSIONS for version in versions):
                    await self.initialize_legacy()
                else:
                    raise
            elif exc.code == types.METHOD_NOT_FOUND:
                await self.initialize_legacy()
            else:
                raise
        else:
            result = types.DiscoverResult.model_validate(raw)
            if any(version in MODERN_PROTOCOL_VERSIONS for version in result.supported_versions):
                self.session.adopt(result)
            elif any(version in HANDSHAKE_PROTOCOL_VERSIONS for version in result.supported_versions):
                await self.initialize_legacy()
            else:
                raise HttpTransportError("no mutually supported upstream protocol")
        self.version = self.session.protocol_version

    async def initialize_legacy(self) -> None:
        """Allow the SDK's corrective re-probe when a handshake reports modern support."""
        try:
            await self.session.initialize()
        except MCPError as exc:
            if exc.code != types.UNSUPPORTED_PROTOCOL_VERSION:
                raise
            versions = types.UnsupportedProtocolVersionErrorData.model_validate(exc.error.data).supported
            mutual = [version for version in MODERN_PROTOCOL_VERSIONS if version in versions]
            if not mutual:
                raise
            result = types.DiscoverResult.model_validate(await self.session.send_discover(mutual[-1]))
            self.session.adopt(result)

    async def shutdown(self) -> None:
        """Terminate an assigned legacy session and close the client on the owner task."""
        self.closing = True
        try:
            if self.session_id is not None:
                with anyio.move_on_after(self.limits.shutdown_timeout_s / 2, shield=True):
                    async with self.client.stream("DELETE", self.endpoint, headers=self.headers()):
                        pass
        except Exception:
            pass
        finally:
            with anyio.CancelScope(shield=True):
                await self.client.aclose()


@dataclass(slots=True)
class _Slot:
    config: HttpUpstreamConfig
    binding: UpstreamBinding
    lock: anyio.Lock = field(default_factory=anyio.Lock)
    connection: _Connection | None = None


@dataclass(slots=True)
class _Supervisor:
    ready: anyio.Event = field(default_factory=anyio.Event)
    stop: anyio.Event = field(default_factory=anyio.Event)
    done: anyio.Event = field(default_factory=anyio.Event)
    tasks: TaskGroup | None = None
    error: HttpTransportError | None = None


class HttpUpstreamManager:
    """Own HTTP actors for one catalog and one fixed authorization context."""

    def __init__(
        self,
        configs: Sequence[HttpUpstreamConfig],
        *,
        catalog: AggregatedCatalog,
        bindings: Mapping[str, UpstreamBinding],
        authorization_context: UUID,
        limits: HttpTransportLimits | None = None,
        clock_ns: Callable[[], int] = monotonic_ns,
        transport_factory: Callable[[HttpUpstreamConfig], httpx2.AsyncBaseTransport] | None = None,
        check_credentials: Callable[[HttpUpstreamConfig, frozenset[str]], None] | None = None,
    ) -> None:
        if type(authorization_context) is not UUID or type(catalog) is not AggregatedCatalog:
            raise ValueError("invalid HTTP catalog or authorization context")
        if any(type(cfg) is not HttpUpstreamConfig for cfg in configs):
            raise ValueError("expected validated HTTP upstream configurations")
        AggregatorConfig(AGGREGATOR_SCHEMA_VERSION, tuple(configs))
        if any(
            type(bindings.get(cfg.id)) is not UpstreamBinding or bindings[cfg.id].authorization_context != authorization_context
            for cfg in configs
        ) or len({bindings[cfg.id].runtime_id for cfg in configs}) != len(configs):
            raise ValueError("invalid HTTP upstream bindings")
        self._catalog = catalog
        self._auth = authorization_context
        self._limits = limits or HttpTransportLimits()
        self._clock_ns = clock_ns
        self._transport_factory = transport_factory
        self._check_credentials = check_credentials
        self._slots = {cfg.id: _Slot(cfg, bindings[cfg.id]) for cfg in configs}
        self._operations = anyio.Semaphore(self._limits.max_concurrency)
        self._supervisor: _Supervisor | None = None
        self._task: asyncio.Task[None] | None = None
        self._running = False

    @property
    def bindings(self) -> Mapping[str, UpstreamBinding]:
        """Return the current HTTP binding for each configured server."""
        return MappingProxyType({server_id: slot.binding for server_id, slot in self._slots.items()})

    def status(self, server_id: str) -> UpstreamRuntimeStatus:
        """Return sanitized transport status without exposing a client or credential."""
        slot = self._slot(server_id)
        conn = slot.connection
        return UpstreamRuntimeStatus(
            server_id, slot.binding, conn.id if conn else None, bool(conn and conn.connected),
            conn.version if conn else None, conn.error if conn else None,
        )

    def _protected_credentials(self) -> frozenset[str]:
        """Read live transport secrets for the aggregate's redaction boundary."""
        values = set()
        for slot in self._slots.values():
            conn = slot.connection
            if conn is None:
                continue
            if conn.session_id:
                values.add(conn.session_id)
            client = getattr(conn, "client", None)
            if client is not None and (header := client.headers.get("authorization")):
                values.add(header.removeprefix("Bearer "))
        return frozenset(values)

    async def __aenter__(self) -> Self:
        return await self.start()

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    def _slot(self, server_id: str) -> _Slot:
        slot = self._slots.get(server_id)
        if slot is None:
            raise CatalogRouteError("unknown HTTP upstream")
        return slot

    def _group(self) -> TaskGroup:
        sup = self._supervisor
        if not self._running or sup is None or sup.stop.is_set() or sup.tasks is None:
            raise HttpTransportError("HTTP upstream manager is not running")
        return sup.tasks

    async def start(self) -> Self:
        """Start all HTTP actors, cleaning up every partial startup on failure."""
        if self._supervisor is not None:
            raise HttpTransportError("HTTP upstream manager already started or closing")
        self._confirm_cleanup()
        sup = self._supervisor = _Supervisor()
        self._task = asyncio.get_running_loop().create_task(self._supervise(sup), name="mora-http-supervisor")
        try:
            await sup.ready.wait()
            if sup.error is not None:
                raise sup.error
            if sup.stop.is_set() or not self._running:
                raise HttpTransportError("HTTP upstream startup stopped")
            return self
        except BaseException:
            with anyio.CancelScope(shield=True):
                await self.aclose()
            raise

    async def _supervise(self, sup: _Supervisor) -> None:
        try:
            async with anyio.create_task_group() as tasks:
                sup.tasks = tasks
                initial = [] if sup.stop.is_set() else [
                    self._spawn(slot, tasks) for slot in self._slots.values()
                ]
                try:
                    with anyio.fail_after(self._limits.startup_timeout_s):
                        async with anyio.create_task_group() as waiting:
                            for conn in initial:
                                waiting.start_soon(self._wait_ready, conn)
                    if not all(conn.connected and self._current(conn) for conn in initial):
                        raise HttpTransportError("HTTP upstream disconnected during startup")
                except Exception as exc:
                    root = _unwrap_exception(exc)
                    sup.error = root if isinstance(root, HttpTransportError) else HttpTransportError("HTTP upstream startup failed or timed out")
                    sup.ready.set()
                    raise
                if not sup.stop.is_set():
                    self._running = True
                sup.ready.set()
                await sup.stop.wait()
                tasks.cancel_scope.cancel()
        except BaseExceptionGroup as exc:
            root = _unwrap_exception(exc)
            sup.error = root if isinstance(root, HttpTransportError) else HttpTransportError("HTTP supervisor failed")
        finally:
            self._running = False
            sup.ready.set()
            sup.done.set()
            if self._supervisor is sup:
                self._supervisor = None
                self._task = None

    def _spawn(self, slot: _Slot, tasks: TaskGroup) -> _Connection:
        conn = _Connection(slot.config, slot.binding, self._limits, self._lost, self._changed)
        slot.connection = conn
        with _protect_diagnostics():
            tasks.start_soon(self._run_actor, conn)
        return conn

    @staticmethod
    async def _wait_ready(conn: _Connection) -> None:
        await conn.ready.wait()
        if not conn.connected:
            raise HttpTransportError(f"HTTP upstream '{conn.config.id}' failed to connect")

    def _confirm_cleanup(self) -> None:
        if any(slot.connection and slot.connection.cleanup_failed for slot in self._slots.values()):
            raise HttpShutdownTimeoutError("HTTP upstream client cleanup is unconfirmed")

    async def aclose(self) -> None:
        """Signal owner-task cleanup and bound the caller's shutdown wait."""
        sup = self._supervisor
        if sup is None:
            self._confirm_cleanup()
            return
        sup.stop.set()
        self._running = False
        for slot in self._slots.values():
            if slot.connection is not None and not slot.connection.stopped.is_set():
                self._lost(slot.connection)
        with anyio.move_on_after(self._limits.shutdown_timeout_s, shield=True) as timeout:
            await sup.done.wait()
        if timeout.cancelled_caught:
            raise HttpShutdownTimeoutError("HTTP supervisor shutdown is unconfirmed")
        await anyio.lowlevel.checkpoint_if_cancelled()
        self._confirm_cleanup()

    def _current(self, conn: _Connection) -> bool:
        slot = self._slots[conn.config.id]
        return slot.connection is conn and slot.binding == conn.binding and not conn.scope.cancel_called

    def _changed(self, conn: _Connection) -> None:
        if self._current(conn):
            self._catalog.invalidate_upstream(conn.config.id, conn.binding)

    def _lost(self, conn: _Connection) -> None:
        if self._current(conn):
            conn.connected = False
            self._catalog.invalidate_upstream(conn.config.id, conn.binding)
            conn.scope.cancel()

    async def _run_actor(self, conn: _Connection) -> None:
        initialized_client = False
        try:
            with conn.scope:
                async with anyio.create_task_group() as tasks, conn.reader, conn.incoming:
                    conn.tasks = tasks
                    await self._operations.acquire()
                    startup_slot = True
                    try:
                        with anyio.fail_after(self._limits.startup_timeout_s):
                            auth = conn.credential()
                            if self._check_credentials is not None:
                                values = frozenset() if auth is None else frozenset({auth.removeprefix("Bearer ")})
                                self._check_credentials(conn.config, values)
                            transport = self._transport_factory(conn.config) if self._transport_factory else None
                            conn.client = httpx2.AsyncClient(
                                transport=transport, verify=True, trust_env=False, follow_redirects=False,
                                timeout=self._limits.request_timeout_s,
                                limits=httpx2.Limits(max_connections=self._limits.max_concurrency + 2),
                                headers={"authorization": auth} if auth is not None else {},
                                event_hooks={"request": [conn.check_destination], "response": [conn.check_response]},
                            )
                            initialized_client = True
                        # The SDK task group is entered and exited by this same actor.
                        session = ClientSession(
                            conn.incoming, conn, read_timeout_seconds=self._limits.request_timeout_s,
                        )
                        async with session:
                            conn.session = session
                            with anyio.fail_after(self._limits.startup_timeout_s):
                                await conn.negotiate()
                                capabilities = session.server_capabilities
                                list_changed = bool(capabilities and capabilities.tools and capabilities.tools.list_changed)
                                if conn.version in MODERN_PROTOCOL_VERSIONS:
                                    if list_changed:
                                        await tasks.start(conn.modern_events)
                                elif conn.session_id or list_changed:
                                    await tasks.start(conn.legacy_events)
                                conn.connected = True
                                conn.ready.set()
                            self._operations.release()
                            startup_slot = False
                            await anyio.sleep_forever()
                    finally:
                        if startup_slot:
                            self._operations.release()
                        tasks.cancel_scope.cancel()
        except Exception:
            conn.error = "HTTP upstream connection failed"
        finally:
            self._lost(conn)
            conn.ready.set()
            try:
                if initialized_client:
                    await conn.shutdown()
            except Exception:
                conn.cleanup_failed = True
                conn.error = "HTTP upstream client cleanup is unconfirmed"
            finally:
                conn.stopped.set()

    async def stage_discovery(self, handle: CatalogRefresh, authorization_context: UUID) -> None:
        """Stage complete paginated native listings in the manager's bound catalog."""
        self._group()
        if authorization_context != self._auth:
            raise CatalogError("catalog authorization context mismatch")
        try:
            with anyio.fail_after(self._limits.discovery_timeout_s):
                async with anyio.create_task_group() as tasks:
                    for slot in self._slots.values():
                        tasks.start_soon(self._stage, slot, handle)
        except TimeoutError:
            raise HttpTransportError("HTTP catalog discovery timed out") from None
        except BaseExceptionGroup as exc:
            raise _unwrap_exception(exc) from None

    async def _stage(self, slot: _Slot, handle: CatalogRefresh) -> None:
        async with self._operations:
            conn = slot.connection
            if conn is None or not conn.connected or not self._current(conn):
                raise HttpTransportError("HTTP upstream is disconnected")
            cursor = None
            for _ in range(MAX_UPSTREAM_PAGES):
                params = types.PaginatedRequestParams(cursor=cursor) if cursor is not None else None
                try:
                    with _protect_diagnostics():
                        result = await conn.session.list_tools(params=params)
                except Exception:
                    raise HttpTransportError("upstream HTTP tools/list failed") from None
                received_ns = self._clock_ns()
                if not conn.connected or not self._current(conn):
                    raise HttpTransportError("HTTP connection changed during discovery")
                self._catalog.stage_page(handle, UpstreamPage(slot.config.id, conn.binding, result, cursor, received_ns))
                cursor = result.next_cursor
                if cursor is None:
                    return
            raise CatalogError("upstream page capacity exceeded")

    async def _forward_route(
        self,
        route: CatalogRoute,
        arguments: dict[str, Any] | None,
        authorize: Callable[[Any, bool, Callable[[], None] | None], None],
        *,
        on_sent: Callable[[], None],
        connection_id: UUID,
        pinned_result: bool,
    ) -> types.CallToolResult:
        """Dispatch one prepared route after the coordinator's final authorization check."""
        self._group()
        slot = self._slot(route.identity.server_id)
        attempt = _Dispatch(route, authorize, on_sent, pinned_result)
        token = _dispatch.set(attempt)
        try:
            with anyio.fail_after(self._limits.request_timeout_s):
                async with self._operations:
                    conn = slot.connection
                    if (
                        conn is None or not conn.connected or conn.binding != route.binding
                        or conn.id != connection_id or not self._current(conn)
                    ):
                        raise CatalogRouteError("HTTP upstream connection or binding changed")
                    def check_connection() -> None:
                        if not conn.connected or not self._current(conn) or conn.binding != route.binding:
                            raise CatalogRouteError("HTTP upstream connection or binding changed")

                    def recheck(
                        wire_arguments: Any, ready: bool, _handoff: Callable[[], None] | None,
                    ) -> None:
                        check_connection()
                        authorize(wire_arguments, ready, check_connection)

                    attempt.authorize = recheck
                    with _protect_diagnostics():
                        if pinned_result:
                            request = types.CallToolRequest(params=types.CallToolRequestParams(
                                name=route.identity.native_name, arguments=arguments,
                            ))
                            result = await conn.session.send_request(request, types.CallToolResult)
                        else:
                            result = await conn.session.call_tool(route.identity.native_name, arguments=arguments)
        except CatalogRouteError:
            raise
        except Exception:
            if attempt.rejection is not None:
                raise attempt.rejection from None
            raise HttpTransportError("upstream HTTP tool call failed") from None
        finally:
            _dispatch.reset(token)
        if not isinstance(result, types.CallToolResult):
            raise HttpTransportError("unexpected upstream HTTP tool result")
        return result

    async def reconnect_upstream(self, server_id: str) -> UpstreamBinding:
        """Reconnect one upstream while preserving its trusted binding and pins."""
        return await self._restart(server_id, None)

    async def replace_upstream(self, server_id: str, config: HttpUpstreamConfig) -> UpstreamBinding:
        """Replace one trusted upstream configuration and rotate its binding."""
        if type(config) is not HttpUpstreamConfig or config.id != server_id:
            raise ValueError("replacement must be a validated HTTP config for the same server")
        return await self._restart(server_id, config)

    async def _restart(self, server_id: str, config: HttpUpstreamConfig | None) -> UpstreamBinding:
        slot = self._slot(server_id)
        self._group()
        async with slot.lock:
            self._group()
            old = slot.connection
            if old is not None:
                self._lost(old)
                with anyio.move_on_after(self._limits.shutdown_timeout_s, shield=True) as timeout:
                    await old.stopped.wait()
                if timeout.cancelled_caught or old.cleanup_failed:
                    raise HttpShutdownTimeoutError("previous HTTP upstream shutdown is unconfirmed")
            await anyio.lowlevel.checkpoint_if_cancelled()
            tasks = self._group()
            if config is not None:
                replacement = UpstreamBinding(uuid4(), self._auth)
                self._catalog.replace_upstream(server_id, slot.binding, replacement)
                slot.config, slot.binding = config, replacement
            conn = self._spawn(slot, tasks)
            try:
                with anyio.fail_after(self._limits.startup_timeout_s):
                    await self._wait_ready(conn)
            except BaseException:
                self._lost(conn)
                with anyio.move_on_after(self._limits.shutdown_timeout_s, shield=True):
                    await conn.stopped.wait()
                raise
            return slot.binding
