"""Coordinate one authorization-bound catalog across stdio and HTTP upstreams."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from time import monotonic_ns
from types import TracebackType
from typing import Any, Self
from uuid import UUID, uuid4

import anyio
import httpx2
from mcp_types import CallToolResult

from tripwire.aggregated_catalog import AggregatedCatalog, CatalogError, CatalogRoute, CatalogSnapshot, UpstreamBinding
from tripwire.aggregator_config import AggregatorConfig, HttpUpstreamConfig, StdioUpstreamConfig, UpstreamServerConfig
from tripwire.aggregator_http import HttpTransportLimits, HttpUpstreamManager
from tripwire.aggregator_stdio import (
    CatalogFreshnessError,
    CatalogRouteError,
    StdioUpstreamManager,
    UpstreamRuntimeStatus,
)
from tripwire.policy import BehaviorPolicyActivation


class AggregateTransportError(RuntimeError):
    """The internal aggregate transport cannot complete an operation."""


@dataclass(frozen=True, slots=True)
class _PreparedCall:
    snapshot: CatalogSnapshot
    route: CatalogRoute
    connection_id: UUID
    reusable: bool
    grant: tuple[CatalogSnapshot, int] | None


class AggregatorTransport:
    """Own stdio and HTTP transports for one effective authorization context."""

    def __init__(
        self,
        config: AggregatorConfig,
        *,
        authorization_context: UUID | None = None,
        reserved_names: Iterable[str] = (),
        allow_public_cache: bool = False,
        limits: HttpTransportLimits | None = None,
        clock_ns: Callable[[], int] = monotonic_ns,
        http_transport_factory: Callable[[HttpUpstreamConfig], httpx2.AsyncBaseTransport] | None = None,
        check_credentials: Callable[[UpstreamServerConfig, frozenset[str]], None] | None = None,
        behavior_activation: BehaviorPolicyActivation | None = None,
    ) -> None:
        if type(config) is not AggregatorConfig:
            raise ValueError("expected a validated aggregate configuration")
        self._auth = uuid4() if authorization_context is None else authorization_context
        self._limits = limits or HttpTransportLimits()
        self._clock_ns = clock_ns
        self._config = config
        bindings = {cfg.id: UpstreamBinding(uuid4(), self._auth) for cfg in config.servers}
        self._catalog = AggregatedCatalog(
            config, self._auth, bindings, reserved_names=reserved_names,
            allow_public_cache=allow_public_cache, clock_ns=clock_ns,
            behavior_activation=behavior_activation,
        )
        http_configs = tuple(cfg for cfg in config.servers if isinstance(cfg, HttpUpstreamConfig))
        self._http = HttpUpstreamManager(
            http_configs, catalog=self._catalog, bindings=bindings, authorization_context=self._auth,
            limits=self._limits, clock_ns=clock_ns, transport_factory=http_transport_factory,
            check_credentials=check_credentials,
        ) if http_configs else None
        self._stdio = StdioUpstreamManager(
            config, catalog=self._catalog, bindings=bindings, authorization_context=self._auth,
            limits=self._limits, clock_ns=clock_ns, allow_mixed_staging=True, check_credentials=check_credentials,
        ) if len(http_configs) < len(config.servers) else None
        self._refresh_lock = anyio.Lock()
        self._operations = anyio.Semaphore(self._limits.max_concurrency)
        self._state = "idle"
        self._grant: tuple[CatalogSnapshot, int] | None = None
        self._last_dispatch_ns: int | None = None

    @property
    def authorization_context(self) -> UUID:
        """The opaque context associated with all upstream credentials and routes."""
        return self._auth

    @property
    def catalog(self) -> AggregatedCatalog:
        """The single aggregate catalog used for discovery and route validation."""
        return self._catalog

    def status(self, server_id: str) -> UpstreamRuntimeStatus:
        """Return the current connection identity and binding for a configured server."""
        manager = self._manager(server_id)
        status = manager.status(server_id)
        assert isinstance(status, UpstreamRuntimeStatus)
        return status

    def _manager(self, server_id: str) -> HttpUpstreamManager | StdioUpstreamManager:
        config = self._config.get_server(server_id)
        manager = self._http if isinstance(config, HttpUpstreamConfig) else self._stdio
        if config is None or manager is None:
            raise CatalogRouteError("unknown aggregate upstream")
        return manager

    def _route_config(self, prepared: _PreparedCall) -> UpstreamServerConfig:
        server_id = prepared.route.identity.server_id
        slot = self._manager(server_id)._slots[server_id]
        if slot.binding != prepared.route.binding:
            raise CatalogRouteError("aggregate upstream authority changed")
        return slot.config

    def _check_auth(self, authorization_context: UUID | None) -> UUID:
        if authorization_context is not None and (
            type(authorization_context) is not UUID or authorization_context != self._auth
        ):
            raise CatalogError("catalog authorization context mismatch")
        return self._auth

    def _require_running(self) -> None:
        if self._state != "running":
            raise AggregateTransportError("aggregate transport is not running")

    def _dispatch_time(self) -> int:
        """Reject a clock rollback without restoring an outstanding grant."""
        now_ns = self._clock_ns()
        if self._last_dispatch_ns is not None and now_ns < self._last_dispatch_ns:
            self._grant = None
            raise CatalogRouteError("aggregate dispatch clock moved backwards")
        self._last_dispatch_ns = now_ns
        return now_ns

    async def __aenter__(self) -> Self:
        return await self.start()

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def start(self) -> Self:
        """Start both families under one concurrency budget and clean up partial startup."""
        if self._state != "idle":
            raise AggregateTransportError("aggregate transport already started or closing")
        self._state = "starting"
        try:
            for manager in (self._stdio, self._http):
                if manager is not None:
                    if self._state != "starting":
                        raise AggregateTransportError("aggregate transport startup stopped")
                    await manager.start()
            if self._state != "starting":
                raise AggregateTransportError("aggregate transport startup stopped")
            self._state = "running"
            return self
        except BaseException:
            with anyio.CancelScope(shield=True):
                await self.aclose()
            raise

    async def aclose(self) -> None:
        """Revoke dispatch immediately and request shutdown of both owner tasks."""
        if self._state == "idle":
            return
        self._state = "closing"
        self._grant = None
        failures: list[Exception] = []

        async def close(manager: StdioUpstreamManager | HttpUpstreamManager) -> None:
            try:
                await manager.aclose()
            except Exception as exc:
                failures.append(exc)

        with anyio.CancelScope(shield=True):
            async with anyio.create_task_group() as tasks:
                for manager in (self._stdio, self._http):
                    if manager is not None:
                        tasks.start_soon(close, manager)
            if not failures:
                # A concurrent start cannot continue from an idle state.
                self._state = "closed"
        await anyio.lowlevel.checkpoint_if_cancelled()
        if failures:
            raise AggregateTransportError("aggregate transport shutdown is unconfirmed") from None

    async def discover(self, authorization_context: UUID | None = None) -> CatalogSnapshot:
        """Stage and publish one generation only after every upstream completes."""
        auth = self._check_auth(authorization_context)
        self._require_running()
        async with self._refresh_lock:
            self._require_running()
            self._grant = None
            handle = self._catalog.begin_refresh(auth)
            try:
                # Families stage sequentially so their independent concurrency limits
                # cannot overlap. A failure in either family cancels this same build.
                with anyio.fail_after(self._limits.discovery_timeout_s):
                    if self._stdio is not None:
                        await self._stdio.stage_discovery(self._catalog, handle, auth)
                    if self._http is not None:
                        await self._http.stage_discovery(handle, auth)
                self._require_running()
                snapshot = self._catalog.publish(handle)
            except TimeoutError:
                self._catalog.cancel(handle)
                raise AggregateTransportError("aggregate discovery timed out") from None
            except BaseException:
                self._catalog.cancel(handle)
                raise
            issued_ns = self._clock_ns()
            previous_ns = self._last_dispatch_ns
            self._last_dispatch_ns = issued_ns if previous_ns is None else max(previous_ns, issued_ns)
            # A stale aggregate can contain a zero-TTL page or an expired
            # positive page. Only the former can receive immediate authorization.
            positive_expiry = snapshot._positive_expiry_ns
            if (
                snapshot.tool_count
                and self._limits.immediate_grace_s > 0
                and issued_ns == self._last_dispatch_ns
                and snapshot._fresh_until_ns <= issued_ns
                and (positive_expiry is None or issued_ns < positive_expiry)
            ):
                self._grant = snapshot, issued_ns
            return snapshot

    def list_tools_page(
        self, snapshot: CatalogSnapshot, cursor: str | None = None, *, authorization_context: UUID | None = None,
    ) -> dict[str, Any]:
        """Read one current page with a generation- and context-bound cursor."""
        self._require_running()
        return self._catalog.page(
            snapshot, self._check_auth(authorization_context), cursor, require_live_positive=True,
        )

    async def forward_tool_call(
        self,
        virtual_name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        snapshot: CatalogSnapshot | None = None,
        authorization_context: UUID | None = None,
    ) -> CallToolResult:
        """Forward once internally; callers own the pending security-engine decision."""
        auth = self._check_auth(authorization_context)
        if arguments is not None and not isinstance(arguments, Mapping):
            raise TypeError("tool arguments must be a mapping or None")
        prepared = self._prepare_call(virtual_name, snapshot, auth)
        return await self._send_prepared(prepared, dict(arguments) if arguments is not None else None)

    def _prepare_call(self, virtual_name: str, snapshot: CatalogSnapshot | None, auth: UUID) -> _PreparedCall:
        """Resolve the exact route and connection without consuming a one-use grant."""
        self._require_running()
        if type(virtual_name) is not str or not virtual_name or len(virtual_name) > 128:
            raise CatalogRouteError("invalid aggregate tool name")
        if snapshot is not None and type(snapshot) is not CatalogSnapshot:
            raise CatalogRouteError("invalid catalog snapshot handle")
        now_ns = self._dispatch_time()
        current = self._catalog.cached_snapshot(auth)
        target = snapshot if snapshot is not None else current
        if target is None:
            raise CatalogFreshnessError("fresh aggregate discovery is required")
        reusable = now_ns < target._fresh_until_ns and current is target
        grant = None if reusable else self._grant
        if not reusable and (snapshot is None or grant is None or grant[0] is not target):
            raise CatalogFreshnessError("aggregate generation has no reusable or immediate authorization")
        route = self._catalog.lookup(target, auth, virtual_name)
        if route is None:
            raise CatalogRouteError("unknown, stale, or expired aggregate route")
        status = self.status(route.identity.server_id)
        if not status.connected or status.connection_id is None or status.binding != route.binding:
            raise CatalogRouteError("aggregate connection or binding changed")
        return _PreparedCall(target, route, status.connection_id, reusable, grant)

    def _protected_credentials(self) -> frozenset[str]:
        stdio = self._stdio._all_protected_secrets() if self._stdio is not None else frozenset()
        http = self._http._protected_credentials() if self._http is not None else frozenset()
        return stdio | http

    async def _send_prepared(
        self, prepared: _PreparedCall, args: dict[str, Any] | None, *,
        check_security: Callable[[Any], None] | None = None, on_sent: Callable[[], None] | None = None,
        admit: Callable[[], None] | None = None,
        commit_dispatch: Callable[[Any, Callable[[], None]], None] | None = None,
        refresh_revocations: Callable[[], None] | None = None,
        check_dispatch_activity: Callable[[], None] | None = None,
    ) -> CallToolResult:
        target, route = prepared.snapshot, prepared.route
        auth = self._auth
        manager = self._manager(route.identity.server_id)

        def check_deadlines() -> None:
            dispatch_ns = self._dispatch_time()
            if target._positive_expiry_ns is not None and dispatch_ns >= target._positive_expiry_ns:
                if self._grant is not None and self._grant[0] is target:
                    self._grant = None
                raise CatalogRouteError("aggregate route expired before dispatch")
            if prepared.reusable:
                if dispatch_ns >= target._fresh_until_ns:
                    raise CatalogRouteError("aggregate freshness changed before dispatch")
            else:
                grant = prepared.grant
                if grant is None or self._grant is not grant:
                    raise CatalogRouteError("aggregate freshness changed before dispatch")
                grace_ns = int(self._limits.immediate_grace_s * 1_000_000_000)
                if not 0 <= dispatch_ns - grant[1] < grace_ns:
                    self._grant = None
                    raise CatalogRouteError("immediate authorization expired before dispatch")

        def check_route(current_route: CatalogRoute | None) -> None:
            # Routes within a snapshot are immutable. Recheck its identity after
            # the final authority checks without acquiring another catalog lock.
            if (self._state != "running" or current_route is not route
                    or not self._catalog._is_current(target, auth)):
                raise CatalogRouteError("aggregate route changed before dispatch")

        def authorize(
            wire_arguments: Any, ready: bool, handoff: Callable[[], None] | None = None,
        ) -> None:
            current_route = self._catalog.lookup(target, auth, route.identity.virtual_name)
            check_deadlines()
            check_route(current_route)
            if not ready:
                return

            def revalidate() -> None:
                # Finish revocation I/O and the route lookup before sampling
                # either deadline for the handoff. Expiration is observed even
                # if delegation denies, so a clock rollback cannot revive a grant.
                try:
                    if refresh_revocations is not None:
                        refresh_revocations()
                    current_route = self._catalog.lookup(target, auth, route.identity.virtual_name)
                    if check_dispatch_activity is not None:
                        check_dispatch_activity()
                finally:
                    check_deadlines()
                check_route(current_route)

            def dispatch() -> None:
                revalidate()
                if admit is not None:
                    admit()
                    # An audit write can take time. Keep the transport fence at handoff.
                    revalidate()
                if handoff is not None:
                    handoff()
                if not prepared.reusable:
                    self._grant = None

            if commit_dispatch is not None:
                commit_dispatch(wire_arguments, dispatch)
            else:
                if check_security is not None:
                    check_security(wire_arguments)
                dispatch()

        def sent() -> None:
            if on_sent is not None:
                on_sent()

        with anyio.fail_after(self._limits.request_timeout_s):
            async with self._operations:
                self._require_running()
                if isinstance(manager, StdioUpstreamManager):
                    return await manager._forward_route(
                        route, args, authorize, reusable=prepared.reusable, on_sent=sent,
                        connection_id=prepared.connection_id, pinned_result=check_security is not None,
                    )
                return await manager._forward_route(
                    route, args, authorize, on_sent=sent, connection_id=prepared.connection_id,
                    pinned_result=check_security is not None,
                )

    async def reconnect_upstream(self, server_id: str) -> UpstreamBinding:
        """Refresh a connection incarnation while retaining its trusted manifest pins."""
        self._require_running()
        self._grant = None
        async with self._operations:
            return await self._manager(server_id).reconnect_upstream(server_id)

    async def replace_upstream(self, config: UpstreamServerConfig) -> UpstreamBinding:
        """Replace a configured endpoint using a new trusted binding."""
        self._require_running()
        manager = self._manager(config.id)
        self._grant = None
        async with self._operations:
            if isinstance(manager, HttpUpstreamManager) and type(config) is HttpUpstreamConfig:
                return await manager.replace_upstream(config.id, config)
            if isinstance(manager, StdioUpstreamManager) and type(config) is StdioUpstreamConfig:
                return await manager.replace_upstream(config.id, new_config=config)
            raise ValueError("replacement must preserve the configured transport type")
