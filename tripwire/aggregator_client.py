"""One host-owned aggregate workflow over a private MCP stdio channel."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from contextlib import AsyncExitStack, contextmanager, suppress
from functools import partial
import os
from queue import SimpleQueue
import sys
from threading import Thread
from time import monotonic
from typing import TextIO, TypeVar
from pathlib import Path
from uuid import uuid4

import anyio
from mcp.os.win32.utilities import rebind_std_handle_to_fd
from mcp.server import Server
from mcp.server.context import ServerRequestContext
from mcp.server.stdio import stdio_server
from mcp.shared.dispatcher import coerce_request_id
from mcp.shared.exceptions import MCPError
from mcp.shared.jsonrpc_dispatcher import cancelled_request_id_from_params
from mcp.shared.message import ServerMessageMetadata, SessionMessage
import mcp_types as types

from tripwire.aggregated_catalog import CatalogError, CatalogSnapshot
from tripwire.aggregator_config import AggregatorConfig
from tripwire.aggregator_http import HttpTransportLimits
from tripwire.aggregator_security import SecuredAggregateWorkflow
from tripwire.aggregator_transport import AggregateTransportError
from tripwire.audit_chain import AuditChainWriter
from tripwire.policy import BehaviorPolicyActivation, Policy

MAX_FRAME_BYTES = 1024 * 1024
MAX_PENDING_REQUESTS = 8
WRITE_TIMEOUT_S = 5.0
_UNAVAILABLE = -32000
_PROTOCOL_META = {
    types.PROTOCOL_VERSION_META_KEY, types.CLIENT_INFO_META_KEY, types.CLIENT_CAPABILITIES_META_KEY,
    types.LOG_LEVEL_META_KEY, "progressToken",
}
_T = TypeVar("_T")


class _ChannelClosed(RuntimeError):
    """The client violated a framing or concurrent-request limit."""


class _PipeWorker:
    """Own one blocking pipe operation at a time, even during host failure."""

    def __init__(self) -> None:
        self._jobs: SimpleQueue[Callable[[], None] | None] = SimpleQueue()
        # A stalled host may keep one pipe syscall blocked until process exit.
        # Unlike AnyIO worker threads, these workers cannot hold up process exit.
        Thread(target=self._work, name="Mora stdio pipe", daemon=True).start()

    def _work(self) -> None:
        while (job := self._jobs.get()) is not None:
            job()

    async def run(self, operation: Callable[[], _T]) -> _T:
        loop = asyncio.get_running_loop()
        outcome: asyncio.Future[_T] = loop.create_future()

        def finish(deliver: Callable[[], None]) -> None:
            if not outcome.done():
                deliver()

        def perform() -> None:
            try:
                value = operation()
            except Exception as exc:
                deliver = partial(outcome.set_exception, exc)
            else:
                deliver = partial(outcome.set_result, value)
            with suppress(RuntimeError):  # The event loop can close during a stalled pipe operation.
                loop.call_soon_threadsafe(finish, deliver)

        self._jobs.put(perform)
        return await outcome

    def close(self) -> None:
        self._jobs.put(None)


class _Stdin(anyio.AsyncFile[bytes]):
    def __init__(self, fd: int, worker: _PipeWorker) -> None:
        super().__init__(os.fdopen(os.dup(fd), "rb"))
        self._worker = worker

    async def readline(self) -> bytes:
        line = await self._worker.run(partial(self.wrapped.readline, MAX_FRAME_BYTES + 1))
        if line and (len(line) > MAX_FRAME_BYTES or not line.endswith(b"\n")):
            raise _ChannelClosed("invalid aggregate stdio frame")
        return line


class _Stdout(anyio.AsyncFile[str]):
    def __init__(self, pipe: TextIO, worker: _PipeWorker) -> None:
        super().__init__(pipe)
        self._worker = worker

    async def write(self, data: str) -> int:
        # Flush in the same worker as the write. A host that stops draining the
        # pipe cannot strand the workflow or keep the process alive.
        def write_frame() -> int:
            written = self.wrapped.write(data)
            self.wrapped.flush()
            return written

        with anyio.fail_after(WRITE_TIMEOUT_S):
            return await self._worker.run(write_frame)

    async def flush(self) -> None:
        pass


@contextmanager
def _protocol_stdout() -> Iterator[TextIO]:
    """Give the protocol its own descriptor before loading any upstreams."""
    sys.stdout.flush()
    fd = sys.stdout.fileno()
    restore_fd = os.dup(fd)
    try:
        wire = os.fdopen(os.dup(fd), "w", encoding="utf-8", newline="\n")
        os.dup2(sys.stderr.fileno(), fd)
        if sys.platform == "win32":
            rebind_std_handle_to_fd(fd)
        yield wire
    finally:
        try:
            # Windows may lock a descriptor for the duration of a pipe write.
            # Restore from the unused duplicate and leave the worker's file to it.
            os.dup2(restore_fd, fd)
            if sys.platform == "win32":
                rebind_std_handle_to_fd(fd)
        finally:
            os.close(restore_fd)


@contextmanager
def _stdio_pipes() -> Iterator[tuple[_Stdin, _Stdout]]:
    with _protocol_stdout() as stdout:
        reader = _PipeWorker()
        writer = _PipeWorker()
        try:
            yield _Stdin(sys.stdin.fileno(), reader), _Stdout(stdout, writer)
        finally:
            reader.close()
            writer.close()


async def _serve(server: Server) -> None:
    """Bound admission before the SDK creates concurrent request tasks."""
    with _stdio_pipes() as (stdin, stdout):
        async with stdio_server(stdin, stdout) as (read, write):
            send_in, receive_in = anyio.create_memory_object_stream[SessionMessage](0)
            send_out, receive_out = anyio.create_memory_object_stream[SessionMessage](0)
            pending: dict[types.RequestId, str | None] = {}

            async def release(request_id: types.RequestId) -> None:
                pending.pop(request_id, None)

            async def receive_frames() -> None:
                initialized_seen = False
                async with send_in:
                    async for frame in read:
                        if isinstance(frame, Exception):
                            continue
                        msg = frame.message
                        if isinstance(msg, types.JSONRPCRequest):
                            key = coerce_request_id(msg.id)
                            if key in pending or len(pending) >= MAX_PENDING_REQUESTS:
                                raise _ChannelClosed("aggregate stdio request limit exceeded")
                            pending[key] = msg.method
                            frame.metadata = ServerMessageMetadata(
                                on_request_unanswered=partial(release, key), can_send_request=False,
                            )
                        elif isinstance(msg, types.JSONRPCNotification):
                            if msg.method == "notifications/cancelled":
                                rid = cancelled_request_id_from_params(msg.params)
                                if rid is None:
                                    continue
                                key = coerce_request_id(rid)
                                if pending.get(key) in {None, "initialize", "server/discover"}:
                                    continue
                                pending[key] = None  # Keep the slot until the SDK settles cancellation.
                            elif msg.method == "notifications/initialized" and not initialized_seen:
                                initialized_seen = True
                            else:
                                continue
                        else:
                            continue
                        await send_in.send(frame)

            async def send_frames() -> None:
                async with receive_out, write:
                    async for frame in receive_out:
                        await write.send(frame)
                        msg = frame.message
                        if isinstance(msg, (types.JSONRPCResponse, types.JSONRPCError)) and msg.id is not None:
                            pending.pop(coerce_request_id(msg.id), None)

            async with anyio.create_task_group() as tasks:
                tasks.start_soon(receive_frames)
                tasks.start_soon(send_frames)
                await server.run(receive_in, send_out, server.create_initialization_options())


def _has_extra_metadata(ctx: ServerRequestContext) -> bool:
    return bool((ctx.meta or {}).keys() - _PROTOCOL_META)


async def run_aggregate_client(
    config: AggregatorConfig, policy: Policy, audit_writer: AuditChainWriter | None,
    behavior_activation: BehaviorPolicyActivation | None = None,
    events_path: Path | None = None,
) -> None:
    """Serve a single workflow after the launcher has established pipe ownership."""
    auth = uuid4()
    limits = HttpTransportLimits(
        startup_timeout_s=policy.startup_timeout_s, request_timeout_s=policy.call_timeout_s,
    )
    workflow = SecuredAggregateWorkflow(
        config, authorization_context=auth, policy=policy, limits=limits, audit_chain=audit_writer,
        behavior_activation=behavior_activation, events_path=events_path,
    )
    server = Server("Mora", instructions="List tools before calling them. Restart listing if the catalog is stale.")
    listing = anyio.Lock()
    snapshot: CatalogSnapshot | None = None
    continuation_deadline = 0.0
    startup_attempted = False
    started = False

    async with AsyncExitStack() as lifetime:
        async def list_tools(ctx: ServerRequestContext, params: types.PaginatedRequestParams) -> types.ListToolsResult:
            nonlocal snapshot, startup_attempted, started, continuation_deadline
            if _has_extra_metadata(ctx) or (ctx.params or {}).keys() - {"_meta", "cursor"}:
                raise MCPError(code=types.INVALID_PARAMS, message="Unsupported aggregate list parameters")
            try:
                listing.acquire_nowait()
            except anyio.WouldBlock:
                raise MCPError(code=_UNAVAILABLE, message="Aggregate discovery is busy") from None
            try:
                if params.cursor is not None:
                    if snapshot is None or monotonic() >= continuation_deadline:
                        raise CatalogError("aggregate pagination has expired")
                    current = snapshot
                else:
                    if not startup_attempted:
                        startup_attempted = True
                        await lifetime.enter_async_context(workflow)
                        started = True
                    if not started:
                        raise AggregateTransportError("aggregate startup failed")
                    current = workflow.cached_snapshot(auth)
                    if current is None:
                        snapshot = None
                        current = await workflow.discover(auth)
                page = workflow.list_tools_page(current, params.cursor, authorization_context=auth)
                # Required-task tools are pinned upstream, but cannot be
                # offered as synchronous tools by this endpoint.
                page["tools"] = [
                    tool for tool in page["tools"] if (tool.get("execution") or {}).get("taskSupport") != "required"
                ]
                result = types.ListToolsResult.model_validate(page)
                if params.cursor is None:
                    snapshot = current
                    # Positive receipts are independently checked on every
                    # page. Bound explicit pagination of all-zero generations
                    # without retaining a reusable cache or renewing a grant.
                    continuation_deadline = monotonic() + max(
                        limits.immediate_grace_s, result.ttl_ms / 1000,
                    )
                return result
            except CatalogError:
                if params.cursor is not None:
                    raise MCPError(code=types.INVALID_PARAMS, message="Invalid or stale aggregate cursor") from None
                raise MCPError(code=_UNAVAILABLE, message="Aggregate catalog unavailable") from None
            except Exception:
                raise MCPError(code=_UNAVAILABLE, message="Aggregate catalog unavailable") from None
            finally:
                listing.release()

        async def call_tool(ctx: ServerRequestContext, params: types.CallToolRequestParams) -> types.CallToolResult:
            raw = ctx.params or {}
            unsupported = _has_extra_metadata(ctx) or raw.keys() - {"_meta", "name", "arguments"}
            try:
                return await workflow.call_tool(
                    params.name, params.arguments, authorization_context=auth, snapshot=snapshot,
                    meta=True if unsupported else None,
                )
            except Exception:
                raise MCPError(code=_UNAVAILABLE, message="Aggregate tool call unavailable") from None

        server.add_request_handler("tools/list", types.PaginatedRequestParams, list_tools)
        server.add_request_handler("tools/call", types.CallToolRequestParams, call_tool)
        await _serve(server)
