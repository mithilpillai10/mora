"""Offline, authorization-bound staging and publication of MCP tool catalogs."""

from __future__ import annotations

import hmac
import json
import logging
import secrets
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from threading import Lock
from time import monotonic_ns
from types import MappingProxyType
from typing import Any, Literal
from uuid import UUID

from mcp.types import ListToolsResult, Tool
from pydantic import BaseModel, ValidationError

from tripwire.aggregator_config import AggregatorConfig
from tripwire.policy import BehaviorPolicyActivation
from tripwire.tool_identity import ToolIdentity, ToolIdentityError, ToolRouteIndex
from tripwire.tool_integrity import (
    DEFAULT_MAX_REGISTRY_ENTRIES,
    ToolManifestRegistry,
    ToolRegistryCapacityError,
    compute_tool_fingerprint,
    tool_name_key,
)

MAX_UPSTREAM_PAGES = 64
MAX_AGGREGATE_ROUTES = 1024
MAX_PAGE_BYTES = 512 * 1024
MAX_AGGREGATE_BYTES = 2 * 1024 * 1024
MAX_UPSTREAM_CURSOR_BYTES = 1024
MAX_CATALOG_TTL_MS = 300_000
DOWNSTREAM_PAGE_SIZE = 64
_MAX_JSON_DEPTH = 32
_NS_PER_MS = 1_000_000

CacheScope = Literal["private", "public"]
log = logging.getLogger(__name__)


class CatalogError(ValueError):
    """A catalog input, refresh, or cursor failed validation."""


@dataclass(frozen=True, slots=True)
class UpstreamBinding:
    """Trusted runtime/configuration incarnation and upstream authorization IDs."""

    runtime_id: UUID
    authorization_context: UUID

    def __post_init__(self) -> None:
        if type(self.runtime_id) is not UUID or type(self.authorization_context) is not UUID:
            raise CatalogError("upstream binding requires opaque UUIDs")


@dataclass(frozen=True, slots=True)
class UpstreamPage:
    """A supplied tools/list result, request cursor, and optional monotonic receipt time."""

    server_id: str
    binding: UpstreamBinding
    result: ListToolsResult | dict[str, Any] = field(repr=False)
    cursor: str | None = field(default=None, repr=False)
    received_ns: int | None = None


@dataclass(frozen=True, slots=True, eq=False)
class CatalogRefresh:
    """Handle for one in-progress discovery in the issuing manager."""

    generation: int


@dataclass(frozen=True, slots=True)
class QuarantineEvidence:
    """Bounded evidence for the first quarantine of an exact native name."""

    reason: str
    fingerprint: str
    findings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CatalogRoute:
    """An immutable destination and its original, pinned tool definition."""

    identity: ToolIdentity
    binding: UpstreamBinding
    fingerprint: str
    _native_json: bytes = field(repr=False)

    @property
    def native_definition(self) -> dict[str, Any]:
        """Return a detached copy of the complete native wire definition."""
        return json.loads(self._native_json)


@dataclass(frozen=True, slots=True)
class _PageReceipt:
    received_ns: int
    ttl_ms: int
    scope: CacheScope

    @property
    def expires_ns(self) -> int:
        return self.received_ns + self.ttl_ms * _NS_PER_MS


@dataclass(frozen=True, slots=True, eq=False)
class CatalogSnapshot:
    """Published discovery handle. Use the manager for listing and dispatch lookup."""

    generation: int
    authorization_context: UUID
    cache_scope: CacheScope
    tool_count: int
    _fresh_until_ns: int = field(repr=False)
    _positive_expiry_ns: int | None = field(repr=False)
    _index: ToolRouteIndex = field(repr=False)
    _routes: Mapping[str, CatalogRoute] = field(repr=False)
    _ordered_names: tuple[str, ...] = field(repr=False)
    _cursors: tuple[str, ...] = field(repr=False)
    behavior_drift_status: str = "not_checked"
    _reviewed_quarantined: Mapping[str, ToolIdentity] | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True, eq=False)
class CatalogAnalysisView:
    """Atomic, authorization-bound read-only view of eligible routes for static analysis.

    Exposes ``server_id``, ``native_name``, ``virtual_name``, and detached native
    definitions without rewriting names or revealing authorization IDs or cursors.
    """

    generation: int
    cache_scope: CacheScope
    remaining_ttl_ms: int
    cache_reusable: bool
    server_ids: tuple[str, ...]
    routes: tuple[CatalogRoute, ...]


def _new_registry() -> ToolManifestRegistry:
    return ToolManifestRegistry(quarantine_poisoned=True, max_entries=DEFAULT_MAX_REGISTRY_ENTRIES)


@dataclass(slots=True)
class _UpstreamState:
    binding: UpstreamBinding
    registry: ToolManifestRegistry = field(default_factory=_new_registry)
    quarantine: dict[str, QuarantineEvidence] = field(default_factory=dict)


@dataclass(slots=True)
class _UpstreamStage:
    registry: ToolManifestRegistry
    retained_names: set[str]
    pinned_names: dict[str, str]
    quarantined_keys: set[str]
    identities: dict[str, ToolIdentity] = field(default_factory=dict)
    routes: dict[str, CatalogRoute] = field(default_factory=dict)
    receipts: list[_PageReceipt] = field(default_factory=list)
    cursors: set[str] = field(default_factory=set)
    expected_cursor: str | None = None
    has_quarantine: bool = False
    behavior_definitions: list[dict[str, Any]] = field(default_factory=list)


@dataclass(slots=True)
class _Build:
    handle: CatalogRefresh
    upstreams: dict[str, _UpstreamStage]
    tool_count: int = 0
    bytes_used: int = 0


@dataclass(slots=True)
class _PageBudget:
    remaining: int

    def charge(self, size: int) -> None:
        self.remaining -= size
        if self.remaining < 0:
            raise CatalogError("tools/list page or aggregate byte budget exceeded")


def _model_fields(model: BaseModel) -> dict[str, Any]:
    """Read SDK wire aliases without dumping an unchecked nested object."""
    fields = dict(model.model_extra or {})
    for name, definition in type(model).model_fields.items():
        value = getattr(model, name, None)
        if value is not None:
            fields[definition.serialization_alias or name] = value
    return fields


def _copy_json(value: Any, budget: _PageBudget, depth: int = 0, path_length: int = 0) -> Any:
    """Charge compact ASCII JSON and repeated paths used in metadata inspection."""
    if depth > _MAX_JSON_DEPTH:
        raise CatalogError("tools/list JSON nesting limit exceeded")
    budget.charge(path_length)
    if isinstance(value, BaseModel):
        budget.charge(len(value.model_extra or {}))
        value = _model_fields(value)
    if type(value) is dict:
        budget.charge(2 + 2 * len(value))  # Braces and per-member punctuation.
        result = {}
        for key, child in value.items():
            if type(key) is not str:
                raise CatalogError("tools/list JSON keys must be strings")
            _copy_json(key, budget, depth + 1)
            result[key] = _copy_json(child, budget, depth + 1, path_length + len(key) + 1)
        return result
    if type(value) is list:
        budget.charge(2 + len(value))
        return [
            _copy_json(child, budget, depth + 1, path_length + len(str(index)) + 2)
            for index, child in enumerate(value)
        ]
    if type(value) is str and len(value) + 2 > budget.remaining:
        budget.charge(len(value) + 2)
    if type(value) is int and value.bit_length() > 4096:
        raise CatalogError("tools/list JSON integer exceeds the supported size")
    if value is not None and type(value) not in (str, int, float, bool):
        raise CatalogError("tools/list contains a non-JSON value")
    try:
        size = len(json.dumps(value, allow_nan=False))
    except ValueError:
        raise CatalogError("tools/list contains an invalid JSON number") from None
    budget.charge(size)
    return value


def _validate_cursor(cursor: Any) -> None:
    if cursor is None:
        return
    if type(cursor) is not str or len(cursor) > MAX_UPSTREAM_CURSOR_BYTES:
        raise CatalogError("invalid upstream pagination cursor")
    try:
        size = len(cursor.encode("utf-8"))
    except UnicodeEncodeError:
        raise CatalogError("invalid upstream pagination cursor") from None
    if size > MAX_UPSTREAM_CURSOR_BYTES:
        raise CatalogError("invalid upstream pagination cursor")


def _quarantine(
    state: _UpstreamState, name: str, reason: str, fingerprint: str,
    findings: tuple[str, ...] | list[str] = (),
) -> None:
    # Stage admission counts the union of persistent pins and evidence first.
    state.quarantine.setdefault(
        name, QuarantineEvidence(reason, fingerprint, tuple(item[:160] for item in findings[:8]))
    )


def _stage_tool(
    state: _UpstreamState, stage: _UpstreamStage, server_id: str, native: dict[str, Any],
) -> None:
    if "inputSchema" not in native or any(
        alias in native for alias in ("input_schema", "output_schema", "meta")
    ):
        raise CatalogError("tool definition must use MCP wire fields")
    try:
        Tool.model_validate(native, strict=True)
    except ValidationError:
        raise CatalogError("invalid native tool definition") from None
    name = native["name"]
    if len(name) > 128:
        raise CatalogError("native tool name exceeds 128 characters")
    key = tool_name_key(name)
    if name not in stage.retained_names:
        if len(stage.retained_names) >= DEFAULT_MAX_REGISTRY_ENTRIES:
            raise CatalogError("upstream registry retained entry capacity exceeded")
        stage.retained_names.add(name)

    fingerprint = compute_tool_fingerprint(native)
    prior = stage.identities.get(key)
    if prior is not None:
        reason = "invalid, duplicate, or shadowed tool identifier"
        route = stage.routes.get(prior.native_name)
        if route is not None:
            _quarantine(state, prior.native_name, reason, route.fingerprint)
        _quarantine(state, name, reason, fingerprint)
        raise CatalogError("duplicate or normalized native name collision")

    stage.registry.register_or_verify([native])
    quarantined, reason = stage.registry.is_quarantined(name)
    if quarantined:
        _quarantine(state, name, reason, fingerprint, stage.registry.last_findings.get(name, []))
    pinned_name = stage.pinned_names.get(key)
    if pinned_name is not None and pinned_name != name:
        raise CatalogError("native name shadows a previously pinned or quarantined identifier")
    if pinned_name is None and key in stage.quarantined_keys and name not in state.quarantine:
        raise CatalogError("native name shadows a previously pinned or quarantined identifier")
    identity = ToolIdentity(server_id, name)
    stage.identities[key] = identity
    if name in state.quarantine:
        stage.has_quarantine = True
        return
    encoded = json.dumps(native, separators=(",", ":"), allow_nan=False).encode("ascii")
    stage.routes[name] = CatalogRoute(identity, state.binding, fingerprint, encoded)


class AggregatedCatalog:
    """Manage one effective authorization view with one active refresh at a time."""

    def __init__(
        self,
        config: AggregatorConfig,
        authorization_context: UUID,
        bindings: Mapping[str, UpstreamBinding],
        *,
        reserved_names: Iterable[str] = (),
        allow_public_cache: bool = False,
        clock_ns: Callable[[], int] = monotonic_ns,
        behavior_activation: BehaviorPolicyActivation | None = None,
    ) -> None:
        """Bind validated configuration and locally assigned, non-credential IDs."""
        if type(config) is not AggregatorConfig or type(authorization_context) is not UUID:
            raise CatalogError("catalog requires a validated config and an opaque authorization UUID")
        if len(bindings) != len(config.server_ids) or any(
            type(bindings.get(server_id)) is not UpstreamBinding for server_id in config.server_ids
        ):
            raise CatalogError("catalog requires one binding for each configured upstream")
        if type(allow_public_cache) is not bool:
            raise CatalogError("public cache policy must be explicit and boolean")
        names: list[str] = []

        def record_reservations() -> Iterable[str]:
            for name in reserved_names:
                names.append(name)
                yield name

        ToolRouteIndex((), reserved_names=record_reservations())
        self._reserved_names = tuple(names)
        self._behavior_activation = behavior_activation
        self._authorization_context = authorization_context
        self._allow_public = allow_public_cache
        self._clock_ns = clock_ns
        self._upstreams = {
            server_id: _UpstreamState(bindings[server_id]) for server_id in config.server_ids
        }
        self._current: CatalogSnapshot | None = None
        self._build: _Build | None = None
        self._generation = 0
        self._cursor_key = secrets.token_bytes(32)
        self._lock = Lock()

    def begin_refresh(self, authorization_context: UUID) -> CatalogRefresh:
        """Revoke the previous generation and reserve a fresh discovery handle."""
        with self._lock:
            if authorization_context != self._authorization_context:
                raise CatalogError("catalog authorization context mismatch")
            self._invalidate()
            handle = CatalogRefresh(self._generation)
            upstreams = {}
            for server_id, state in self._upstreams.items():
                pinned = state.registry.pinned_fingerprints
                upstreams[server_id] = _UpstreamStage(
                    state.registry.clone_for_probe(),
                    pinned.keys() | state.quarantine.keys(),
                    {tool_name_key(name): name for name in pinned},
                    {tool_name_key(name) for name in state.quarantine},
                )
            self._build = _Build(handle, upstreams)
            return handle

    def _require_build(self, handle: CatalogRefresh) -> _Build:
        if self._build is None or self._build.handle is not handle:
            raise CatalogError("stale or foreign catalog refresh")
        return self._build

    def stage_page(self, handle: CatalogRefresh, page: UpstreamPage) -> None:
        """Validate one supplied page at receipt and abort this refresh on failure."""
        with self._lock:
            build = self._require_build(handle)
            try:
                self._stage_page(build, page, self._clock_ns())
            except (ToolIdentityError, ToolRegistryCapacityError) as exc:
                self._build = None
                raise CatalogError(str(exc)) from None
            except BaseException:
                self._build = None
                raise

    def _stage_page(self, build: _Build, page: UpstreamPage, now_ns: int) -> None:
        if type(page) is not UpstreamPage or type(page.server_id) is not str:
            raise CatalogError("invalid upstream page input")
        received_ns = page.received_ns if page.received_ns is not None else now_ns
        if type(received_ns) is not int or received_ns > now_ns:
            raise CatalogError("invalid upstream page receipt time")
        state = self._upstreams.get(page.server_id)
        if state is None or state.binding != page.binding:
            raise CatalogError("unconfigured upstream or mismatched upstream binding")
        stage = build.upstreams[page.server_id]
        if len(stage.receipts) >= MAX_UPSTREAM_PAGES:
            raise CatalogError("upstream page capacity exceeded")
        _validate_cursor(page.cursor)
        if page.cursor != stage.expected_cursor or (stage.receipts and page.cursor is None):
            raise CatalogError("unexpected upstream pagination cursor or page after completion")

        allowance = min(MAX_PAGE_BYTES, MAX_AGGREGATE_BYTES - build.bytes_used)
        budget = _PageBudget(allowance)
        result = page.result
        if type(result) is ListToolsResult:
            budget.charge(len(result.model_extra or {}))
            result = _model_fields(result)
        if type(result) is not dict or type(result.get("tools")) is not list:
            raise CatalogError("invalid tools/list page")
        remaining_routes = MAX_AGGREGATE_ROUTES - build.tool_count
        tools = result["tools"][:remaining_routes + 1]
        if len(tools) > remaining_routes:
            raise CatalogError("aggregate route capacity exceeded")
        if any(alias in result for alias in ("next_cursor", "result_type", "ttl_ms", "cache_scope", "meta")):
            raise CatalogError("tools/list page must use MCP wire fields")

        budget.charge(11 + len(tools))  # Tools key, list delimiters and separators.
        budget.charge(len(result))
        envelope = _copy_json({key: value for key, value in result.items() if key != "tools"}, budget)
        if envelope.get("resultType", "complete") != "complete":
            raise CatalogError("tools/list page is not a complete result")
        if envelope.get("_meta") is not None and type(envelope["_meta"]) is not dict:
            raise CatalogError("invalid tools/list result metadata")
        next_cursor = envelope.get("nextCursor")
        _validate_cursor(next_cursor)
        if next_cursor is not None and next_cursor in stage.cursors:
            raise CatalogError("repeated upstream pagination cursor")
        scope = envelope.get("cacheScope", "private")
        if scope not in ("private", "public") or (stage.receipts and scope != stage.receipts[0].scope):
            raise CatalogError("invalid or inconsistent upstream cacheScope")
        ttl = envelope.get("ttlMs", 0)
        if type(ttl) is not int:
            raise CatalogError("invalid upstream ttlMs")

        for tool in tools:
            if type(tool) not in (Tool, dict):
                raise CatalogError("invalid native tool definition")
            native = _copy_json(tool, budget, depth=2)
            _stage_tool(state, stage, page.server_id, native)
            if self._behavior_activation is not None:
                stage.behavior_definitions.append(native)
        build.bytes_used += allowance - budget.remaining
        build.tool_count += len(tools)
        stage.receipts.append(_PageReceipt(received_ns, min(max(0, ttl), MAX_CATALOG_TTL_MS), scope))
        stage.expected_cursor = next_cursor
        if next_cursor is not None:
            stage.cursors.add(next_cursor)

    def publish(self, handle: CatalogRefresh) -> CatalogSnapshot:
        """Publish all required upstreams and their new pins in one transition."""
        with self._lock:
            build = self._require_build(handle)
            try:
                snapshot, registries = self._prepare_snapshot(build)
            except (ToolIdentityError, ToolRegistryCapacityError) as exc:
                raise CatalogError(str(exc)) from None
            finally:
                self._build = None
            for server_id, registry in registries.items():
                self._upstreams[server_id].registry = registry
            self._current = snapshot
            return snapshot

    def _prepare_snapshot(
        self, build: _Build,
    ) -> tuple[CatalogSnapshot, dict[str, ToolManifestRegistry]]:
        if any(not stage.receipts or stage.expected_cursor is not None for stage in build.upstreams.values()):
            raise CatalogError("required upstream discovery is missing or incomplete")
        # Reject name collisions even when one of the colliding candidates was quarantined.
        ToolRouteIndex(
            (identity for stage in build.upstreams.values() for identity in stage.identities.values()),
            reserved_names=self._reserved_names,
            capacity=MAX_AGGREGATE_ROUTES,
        )
        drift_status = "not_checked"
        reviewed_quarantined = {}
        if self._behavior_activation is not None:
            from tripwire.behavior_policy import BehaviorPolicyError

            try:
                drift = self._behavior_activation.validate_catalog({
                    server_id: stage.behavior_definitions for server_id, stage in build.upstreams.items()
                })
            except BehaviorPolicyError:
                raise CatalogError("Reviewed behavioral policy rejected the complete aggregate catalog") from None
            drift_status = drift.drift_status
            for warning in drift.warnings:
                log.warning("%s", warning)
            for server_id, names in drift.quarantined_tools.items():
                stage = build.upstreams[server_id]
                for name in names:
                    identity = stage.identities[tool_name_key(name)]
                    reviewed_quarantined[identity.virtual_name] = identity
        routes = {
            route.identity.virtual_name: route
            for stage in build.upstreams.values() for route in stage.routes.values()
            if route.identity.virtual_name not in reviewed_quarantined
        }
        index = ToolRouteIndex((route.identity for route in routes.values()), capacity=MAX_AGGREGATE_ROUTES)
        names = tuple(identity.virtual_name for identity in index)
        receipts = [receipt for stage in build.upstreams.values() for receipt in stage.receipts]
        scope: CacheScope = "private"
        # Continuations are usable only in the authorization context that received them.
        if len(names) <= DOWNSTREAM_PAGE_SIZE and self._allow_public and all(
            receipt.scope == "public" for receipt in receipts
        ):
            scope = "public"
        cursors = tuple(
            hmac.digest(
                self._cursor_key,
                f"{build.handle.generation}:{self._authorization_context.hex}:{offset}".encode("ascii"),
                "sha256",
            ).hex()
            for offset in range(DOWNSTREAM_PAGE_SIZE, len(names), DOWNSTREAM_PAGE_SIZE)
        )
        snapshot = CatalogSnapshot(
            build.handle.generation, self._authorization_context, scope, len(names),
            min(receipt.expires_ns for receipt in receipts),
            min((receipt.expires_ns for receipt in receipts if receipt.ttl_ms), default=None),
            index, MappingProxyType(routes), names, cursors,
            drift_status, MappingProxyType(reviewed_quarantined) if reviewed_quarantined else None,
        )
        registries = {}
        for server_id, stage in build.upstreams.items():
            registry = stage.registry
            if stage.has_quarantine:
                # Only bounded evidence survives for excluded candidates. Keep original pins
                # and replay eligible definitions without retaining untrusted finding paths.
                registry = self._upstreams[server_id].registry.clone_for_probe()
                registry.register_or_verify([route.native_definition for route in stage.routes.values()])
            registries[server_id] = registry
        return snapshot, registries

    def reviewed_quarantine_identity(
        self, snapshot: CatalogSnapshot | None, authorization_context: UUID, virtual_name: str,
    ) -> ToolIdentity | None:
        """Return a verified identity for audit without granting a quarantined route."""
        with self._lock:
            now = self._clock_ns()
            if snapshot is None and self._current is not None and now < self._current._fresh_until_ns:
                snapshot = self._current
            if (
                type(virtual_name) is not str or snapshot is None or not self._is_current(snapshot, authorization_context)
                or (snapshot._positive_expiry_ns is not None and now >= snapshot._positive_expiry_ns)
                or snapshot._reviewed_quarantined is None
            ):
                return None
            return snapshot._reviewed_quarantined.get(virtual_name)

    def refresh(self, authorization_context: UUID, pages: Iterable[UpstreamPage]) -> CatalogSnapshot:
        """Consume pages incrementally and publish only after the input ends normally."""
        handle = self.begin_refresh(authorization_context)
        try:
            for page in pages:
                self.stage_page(handle, page)
            return self.publish(handle)
        finally:
            self.cancel(handle)

    def cancel(self, handle: CatalogRefresh) -> None:
        """Discard this refresh while retaining quarantine evidence already observed."""
        with self._lock:
            if self._build is not None and self._build.handle is handle:
                self._build = None

    def _invalidate(self) -> None:
        self._generation += 1
        self._current = None
        self._build = None

    def invalidate_upstream(self, server_id: str, binding: UpstreamBinding) -> bool:
        """Revoke discovery and dispatch after an event from a current upstream binding."""
        with self._lock:
            state = self._upstreams.get(server_id)
            if state is None or state.binding != binding:
                return False
            self._invalidate()
            return True

    def replace_upstream(
        self, server_id: str, expected: UpstreamBinding, replacement: UpstreamBinding,
    ) -> None:
        """Give a configured server a fresh incarnation without transferring its pins."""
        with self._lock:
            state = self._upstreams.get(server_id)
            if state is None or state.binding != expected:
                raise CatalogError("cannot replace an unconfigured or stale upstream binding")
            if type(replacement) is not UpstreamBinding or replacement.runtime_id == expected.runtime_id:
                raise CatalogError("replacement requires a fresh runtime identity")
            self._invalidate()
            self._upstreams[server_id] = _UpstreamState(replacement)

    def quarantine_evidence(
        self, server_id: str, binding: UpstreamBinding, native_name: str,
    ) -> QuarantineEvidence | None:
        """Return evidence owned by the exact current upstream binding."""
        with self._lock:
            state = self._upstreams.get(server_id)
            return state.quarantine.get(native_name) if state is not None and state.binding == binding else None

    def quarantine_summary(
        self, snapshot: CatalogSnapshot, authorization_context: UUID,
    ) -> dict[str, tuple[str, ...]]:
        """Return sorted quarantined native tool names per server for this generation."""
        with self._lock:
            if (
                type(snapshot) is not CatalogSnapshot
                or type(authorization_context) is not UUID
                or not self._is_current(snapshot, authorization_context)
            ):
                raise CatalogError("stale or foreign catalog snapshot")
            return {
                server_id: tuple(sorted(self._upstreams[server_id].quarantine))
                for server_id in sorted(self._upstreams)
            }

    def cached_snapshot(self, authorization_context: UUID) -> CatalogSnapshot | None:
        """Return a reusable snapshot while every contributing page is fresh."""
        with self._lock:
            current = self._current
            if (current is not None and authorization_context == self._authorization_context
                    and self._clock_ns() < current._fresh_until_ns):
                return current
            return None

    def lookup(
        self, snapshot: CatalogSnapshot, authorization_context: UUID, virtual_name: str,
    ) -> CatalogRoute | None:
        """Resolve an exact route for the current generation and effective authorization view."""
        with self._lock:
            if not self._is_current(snapshot, authorization_context):
                return None
            if snapshot._positive_expiry_ns is not None and self._clock_ns() >= snapshot._positive_expiry_ns:
                return None
            identity = snapshot._index.lookup_virtual(virtual_name)
            return snapshot._routes[identity.virtual_name] if identity is not None else None

    def _is_current(self, snapshot: CatalogSnapshot, authorization_context: UUID) -> bool:
        return snapshot is not None and snapshot is self._current and authorization_context == self._authorization_context

    def snapshot_routes(
        self, snapshot: CatalogSnapshot, authorization_context: UUID,
    ) -> CatalogAnalysisView:
        """Return an atomic read-only view of eligible routes for static analysis.

        Existing public methods are insufficient because ``page()`` rewrites tool
        names to virtual names without exposing ``server_id`` or ``native_name``,
        and per-tool ``lookup()`` cannot distinguish absence from staleness or
        capture an entire generation under one lock. This accessor preserves
        existing freshness and zero-TTL semantics without consuming grants or
        authorizing execution.
        """
        with self._lock:
            if (
                type(snapshot) is not CatalogSnapshot
                or type(authorization_context) is not UUID
                or not self._is_current(snapshot, authorization_context)
            ):
                raise CatalogError("stale or foreign catalog snapshot")
            now_ns = self._clock_ns()
            if snapshot._positive_expiry_ns is not None and now_ns >= snapshot._positive_expiry_ns:
                raise CatalogError("catalog snapshot has expired")
            return CatalogAnalysisView(
                generation=snapshot.generation,
                cache_scope=snapshot.cache_scope,
                remaining_ttl_ms=max(0, (snapshot._fresh_until_ns - now_ns) // _NS_PER_MS),
                cache_reusable=now_ns < snapshot._fresh_until_ns,
                server_ids=tuple(sorted(self._upstreams)),
                routes=tuple(snapshot._routes[name] for name in snapshot._ordered_names),
            )

    def page(
        self, snapshot: CatalogSnapshot, authorization_context: UUID, cursor: str | None = None,
        *, require_live_positive: bool = False,
    ) -> dict[str, Any]:
        """Read a discovery page using a handle from publish or an authorized cache hit."""
        with self._lock:
            if not self._is_current(snapshot, authorization_context):
                raise CatalogError("stale or foreign catalog snapshot")
            page_index = 0
            if cursor is not None:
                if type(cursor) is not str or len(cursor) != 64 or cursor not in snapshot._cursors:
                    raise CatalogError("invalid or foreign catalog cursor")
                page_index = snapshot._cursors.index(cursor) + 1
            start = page_index * DOWNSTREAM_PAGE_SIZE
            tools = []
            for name in snapshot._ordered_names[start:start + DOWNSTREAM_PAGE_SIZE]:
                definition = snapshot._routes[name].native_definition
                definition["name"] = name
                tools.append(definition)
            now_ns = self._clock_ns()
            if require_live_positive and snapshot._positive_expiry_ns is not None and now_ns >= snapshot._positive_expiry_ns:
                raise CatalogError("catalog snapshot has expired")
            result = {
                "resultType": "complete", "tools": tools,
                "ttlMs": max(0, (snapshot._fresh_until_ns - now_ns) // _NS_PER_MS),
                "cacheScope": snapshot.cache_scope,
            }
            if page_index < len(snapshot._cursors):
                result["nextCursor"] = snapshot._cursors[page_index]
            return result
