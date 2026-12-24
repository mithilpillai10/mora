"""Isolated multi-upstream stdio transport, live discovery, and internal forwarding for Mora v1.6."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import logging
import math
import os
from pathlib import Path
import shutil
import sys
from threading import Lock
from time import monotonic_ns
from types import MappingProxyType, TracebackType
from typing import Any
from uuid import UUID, uuid4
from weakref import WeakSet

import anyio
from anyio.streams.memory import MemoryObjectSendStream
from mcp import ClientSession, StdioServerParameters, stdio_client
from mcp.client.stdio import get_default_environment
from mcp.client.subscriptions import SubscriptionLost, listen
from mcp.shared.exceptions import MCPError
from mcp.shared.message import SessionMessage
import mcp_types as types
from mcp_types import CONNECTION_CLOSED, METHOD_NOT_FOUND, REQUEST_TIMEOUT, UNSUPPORTED_PROTOCOL_VERSION
from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS, MODERN_PROTOCOL_VERSIONS
from pydantic import ValidationError
from typing_extensions import Self

from tripwire.aggregated_catalog import (
    MAX_UPSTREAM_PAGES,
    AggregatedCatalog,
    CatalogError,
    CatalogRefresh,
    CatalogRoute,
    CatalogSnapshot,
    UpstreamBinding,
    UpstreamPage,
)
from tripwire.aggregator_config import (
    AGGREGATOR_SCHEMA_VERSION,
    RESERVED_MORA_ENV_NAMES,
    RESERVED_MORA_ENV_PREFIXES,
    AggregatorConfig,
    StdioUpstreamConfig,
)
from tripwire.downstream_env import (
    checkpoint_credentials,
    checkpoint_secret_env_names,
    redact_diagnostics,
)

logger = logging.getLogger("tripwire.aggregator_stdio")

DEFAULT_STARTUP_TIMEOUT_S = 15.0
DEFAULT_DISCOVERY_TIMEOUT_S = 15.0
DEFAULT_REQUEST_TIMEOUT_S = 60.0
DEFAULT_SHUTDOWN_TIMEOUT_S = 10.0
DEFAULT_MAX_CONCURRENCY = 4
DEFAULT_IMMEDIATE_GRACE_S = 1.0

_MAX_DIAGNOSTIC_LEN = 240
_NS_PER_S = 1_000_000_000
_CLOSE_FORCE_EXIT_TIMEOUT_S = 5.0
_CALL_META_KEYS = frozenset({
    types.PROTOCOL_VERSION_META_KEY, types.CLIENT_INFO_META_KEY, types.CLIENT_CAPABILITIES_META_KEY,
    types.LOG_LEVEL_META_KEY, "traceparent", "tracestate",
})


def _secured_call_params(params: dict[str, Any]) -> bool:
    """Accept only the native tool envelope and SDK-generated protocol metadata."""
    meta = params.get("_meta", {})
    return not (params.keys() - {"name", "arguments", "_meta"}) and (
        isinstance(meta, dict) and not (meta.keys() - _CALL_META_KEYS)
    )

_WIN_REQUIRED_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "HOME",
)
_WIN_SAFE_OPTIONAL_ENV_KEYS: tuple[str, ...] = (
    "PATHEXT",
    "SYSTEMDRIVE",
    "COMSPEC",
    "WINDIR",
    "PROGRAMDATA",
    "PYTHONHOME",
    "PYTHONPATH",
)
_POSIX_REQUIRED_ENV_KEYS: tuple[str, ...] = ("PATH", "HOME")
_POSIX_SAFE_OPTIONAL_ENV_KEYS: tuple[str, ...] = (
    "LOGNAME",
    "SHELL",
    "TERM",
    "USER",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TEMP",
    "TMP",
    "PYTHONHOME",
    "PYTHONPATH",
)


class StdioTransportError(RuntimeError):
    """Base failure for multi-upstream stdio transport lifecycle and forwarding."""


class StdioEnvironmentError(StdioTransportError):
    """Required upstream environment variable is missing or targets a reserved Mora secret."""


class UnsupportedTransportError(StdioTransportError, ValueError):
    """Configured transports include non-stdio servers without external coordination."""


class CatalogFreshnessError(StdioTransportError):
    """Catalog snapshot lacks reusable freshness or has already used its immediate grant."""


class CatalogRouteError(StdioTransportError):
    """Exact catalog route lookup failed or the target upstream binding is unavailable."""


class UpstreamCallError(StdioTransportError):
    """Single-attempt upstream tool execution failed without automatic retry."""


class StdioShutdownTimeoutError(StdioTransportError):
    """Upstream actor shutdown did not confirm completion within the bounded timeout."""


_StdioHandoff = Callable[[MemoryObjectSendStream[SessionMessage], SessionMessage], bool]
_coordinated_send: ContextVar[tuple[_StdioHandoff, bool] | None] = ContextVar("coordinated_stdio_send", default=None)
_WRITER_READINESS_RECHECK_S = 0.005


_private_stdio_diagnostics = ContextVar("aggregate_stdio_private_diagnostics", default=False)


def _allow_stdio_log(_record: logging.LogRecord) -> bool:
    return not _private_stdio_diagnostics.get()


@contextmanager
def _protect_stdio_diagnostics() -> Iterator[None]:
    for name in ("mcp.client.stdio", "mcp.shared.jsonrpc_dispatcher", "client"):
        logging.getLogger(name).addFilter(_allow_stdio_log)
    token = _private_stdio_diagnostics.set(True)
    try:
        yield
    finally:
        _private_stdio_diagnostics.reset(token)


class _StdioDispatchWriter:
    """Pass SDK traffic through and guard the synchronous mixed-tool handoff."""

    def __init__(self, stream: MemoryObjectSendStream[SessionMessage]) -> None:
        self._stream = stream
        self._reusable_writer_lock = anyio.Lock()

    async def send(self, item: SessionMessage, /) -> None:
        coordinated = _coordinated_send.get()
        if coordinated is None or not isinstance(item.message, types.JSONRPCRequest) or item.message.method != "tools/call":
            await self._stream.send(item)
            return

        handoff, reusable = coordinated
        await anyio.lowlevel.checkpoint_if_cancelled()
        if not reusable:
            if not handoff(self._stream, item):
                raise UpstreamCallError("stdio upstream writer is busy")
            return

        # The SDK exposes a zero-buffer stream without a writer-readiness event.
        # Only one reusable caller probes at a time, under its existing deadline.
        async with self._reusable_writer_lock:
            while not handoff(self._stream, item):
                await anyio.sleep(_WRITER_READINESS_RECHECK_S)

    async def aclose(self) -> None:
        await self._stream.aclose()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None,
    ) -> None:
        await self.aclose()


def _validate_positive_timeout(value: float, name: str, *, maximum: float) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or value <= 0 or value > maximum:
        raise ValueError(f"{name} must be a finite number in (0, {maximum}]")
    return float(value)


@dataclass(frozen=True, slots=True)
class StdioTransportLimits:
    """Bounded operational timeouts and concurrency limits for stdio upstreams."""

    startup_timeout_s: float = DEFAULT_STARTUP_TIMEOUT_S
    discovery_timeout_s: float = DEFAULT_DISCOVERY_TIMEOUT_S
    request_timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S
    shutdown_timeout_s: float = DEFAULT_SHUTDOWN_TIMEOUT_S
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY
    immediate_grace_s: float = DEFAULT_IMMEDIATE_GRACE_S

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "startup_timeout_s",
            _validate_positive_timeout(self.startup_timeout_s, "startup_timeout_s", maximum=120.0),
        )
        object.__setattr__(
            self,
            "discovery_timeout_s",
            _validate_positive_timeout(self.discovery_timeout_s, "discovery_timeout_s", maximum=120.0),
        )
        object.__setattr__(
            self,
            "request_timeout_s",
            _validate_positive_timeout(self.request_timeout_s, "request_timeout_s", maximum=600.0),
        )
        object.__setattr__(
            self,
            "shutdown_timeout_s",
            _validate_positive_timeout(self.shutdown_timeout_s, "shutdown_timeout_s", maximum=60.0),
        )
        if type(self.max_concurrency) is not int or not 1 <= self.max_concurrency <= 32:
            raise ValueError("max_concurrency must be an integer between 1 and 32")
        if (
            type(self.immediate_grace_s) not in (int, float)
            or not math.isfinite(self.immediate_grace_s)
            or self.immediate_grace_s < 0
            or self.immediate_grace_s > 30.0
        ):
            raise ValueError("immediate_grace_s must be a finite number in [0, 30.0]")
        object.__setattr__(self, "immediate_grace_s", float(self.immediate_grace_s))


@dataclass(frozen=True, slots=True)
class UpstreamRuntimeStatus:
    """Bounded, secret-free diagnostic status for a single configured stdio upstream."""

    server_id: str
    binding: UpstreamBinding
    connection_id: UUID | None
    connected: bool
    protocol_version: str | None
    last_error: str | None = None


@dataclass(slots=True)
class _ImmediateGrant:
    generation: int
    issued_ns: int
    consumed: bool = False


@dataclass(slots=True)
class _ActorHandle:
    """Independent lifecycle and cancellation ownership for one upstream actor task."""

    server_id: str
    config: StdioUpstreamConfig
    binding: UpstreamBinding
    connection_id: UUID
    secrets: frozenset[str] = field(default_factory=frozenset)
    session: ClientSession | None = None
    protocol_version: str | None = None
    connected: bool = False
    last_error: str | None = None
    startup_done: anyio.Event = field(default_factory=anyio.Event)
    startup_error: BaseException | None = None
    stop_event: anyio.Event = field(default_factory=anyio.Event)
    stopped_event: anyio.Event = field(default_factory=anyio.Event)
    startup_scope: anyio.CancelScope | None = None
    listen_scope: anyio.CancelScope | None = None
    actor_scope: anyio.CancelScope | None = None
    stopping: bool = False
    stopped: bool = False
    invalidated: bool = False


@dataclass(slots=True)
class _CloseAttempt:
    """Shared completion handle for overlapping manager shutdown calls."""

    deadline: float
    event: anyio.Event = field(default_factory=anyio.Event)
    error: str | None = None
    exit_error: BaseException | None = None


@dataclass(slots=True)
class _SupervisorHandle:
    """Owns one manager task-group lifetime and bounded shutdown inside a dedicated task."""

    task: asyncio.Task[None] | None = None
    ready_event: anyio.Event = field(default_factory=anyio.Event)
    stop_event: anyio.Event = field(default_factory=anyio.Event)
    done_event: anyio.Event = field(default_factory=anyio.Event)
    abort_event: anyio.Event = field(default_factory=anyio.Event)
    task_group: anyio.abc.TaskGroup | None = None
    actors: list[_ActorHandle] = field(default_factory=list)
    startup_error: BaseException | None = None
    shutdown_timeout_msg: str | None = None
    exit_error: BaseException | None = None
    force_cancelled: bool = False
    timeout_reported: bool = False
    exited: bool = False
    close_attempt: _CloseAttempt | None = None


@dataclass(slots=True)
class _UpstreamSlot:
    config: StdioUpstreamConfig
    binding: UpstreamBinding
    last_error: str | None = None
    secrets: frozenset[str] = field(default_factory=frozenset)
    lifecycle_lock: anyio.Lock = field(default_factory=anyio.Lock)
    active_actor: _ActorHandle | None = None
    unconfirmed_actors: list[_ActorHandle] = field(default_factory=list)

    @property
    def connection_id(self) -> UUID | None:
        return self.active_actor.connection_id if self.active_actor is not None else None

    @property
    def session(self) -> ClientSession | None:
        return self.active_actor.session if self.active_actor is not None else None

    @property
    def protocol_version(self) -> str | None:
        return self.active_actor.protocol_version if self.active_actor is not None else None

    @property
    def connected(self) -> bool:
        return bool(self.active_actor.connected) if self.active_actor is not None else False

    @property
    def stopped_event(self) -> anyio.Event:
        if self.active_actor is not None:
            return self.active_actor.stopped_event
        if self.unconfirmed_actors:
            return self.unconfirmed_actors[-1].stopped_event
        done = anyio.Event()
        done.set()
        return done


def _is_reserved_mora_env_name(name: str, dynamic_reserved_upper: frozenset[str]) -> bool:
    upper = name.upper()
    if upper in RESERVED_MORA_ENV_NAMES or upper in dynamic_reserved_upper:
        return True
    return any(upper.startswith(prefix) for prefix in RESERVED_MORA_ENV_PREFIXES)


def _sanitize_diagnostic(
    text: str,
    *,
    secrets: Collection[str] = (),
    command: Sequence[str] = (),
) -> str:
    """Mask protected secrets and command arguments, and bound diagnostic length."""
    protected = set(checkpoint_credentials()) | {val for val in secrets if isinstance(val, str) and val}
    masked = redact_diagnostics(text, protected)
    for arg in command[1:]:
        if isinstance(arg, str) and len(arg) >= 4:
            masked = masked.replace(arg, "[REDACTED_ARG]")
    cleaned = " ".join(masked.splitlines()).strip()
    if len(cleaned) > _MAX_DIAGNOSTIC_LEN:
        return cleaned[: _MAX_DIAGNOSTIC_LEN - 3] + "..."
    return cleaned


def resolve_stdio_command(command: Sequence[str], *, server_id: str | None = None) -> tuple[str, ...]:
    """Resolve executable path for a validated stdio command tuple without shell expansion.

    Preserves Mora's existing executable resolution rules:
    - Bare python/python3/python.exe/python3.exe resolves to sys.executable.
    - Bare Windows 'docker' and 'npx' resolve to 'docker.exe' and 'npx.cmd'.
    - Other bare names resolve via shutil.which on the gateway PATH.
    - Qualified or explicit paths resolve via shutil.which or direct regular-file existence.
    """
    if not command or any(type(part) is not str for part in command):
        prefix = f"server '{server_id}': " if server_id else ""
        raise FileNotFoundError(f"{prefix}downstream command is empty or invalid")

    cmd0 = command[0]
    if not cmd0.strip():
        prefix = f"server '{server_id}': " if server_id else ""
        raise FileNotFoundError(f"{prefix}downstream executable is blank")

    is_bare = Path(cmd0).name == cmd0 and "/" not in cmd0 and "\\" not in cmd0
    if cmd0.lower() in ("python", "python3", "python.exe", "python3.exe"):
        resolved: str | None = sys.executable
    elif is_bare:
        launcher = cmd0
        if sys.platform == "win32":
            launcher = {"docker": "docker.exe", "npx": "npx.cmd"}.get(cmd0.lower(), cmd0)
        resolved = shutil.which(launcher)
    else:
        resolved = shutil.which(cmd0)
        if not resolved:
            candidate = Path(cmd0)
            resolved = str(candidate) if candidate.is_file() else None

    if not resolved:
        prefix = f"server '{server_id}': " if server_id else ""
        raise FileNotFoundError(f"{prefix}downstream executable could not be resolved")

    return (resolved, *command[1:])


def _lookup_env_value(source: Mapping[str, str], name: str) -> str | None:
    if name in source:
        return source[name]
    if os.name == "nt":
        target = name.upper()
        for key, value in source.items():
            if key.upper() == target:
                return value
    return None


def build_isolated_stdio_env(
    upstream: StdioUpstreamConfig,
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[dict[str, str], frozenset[str]]:
    """Build an isolated child environment for one stdio upstream without mutating os.environ.

    Includes required safe platform variables and only this upstream's explicitly configured
    ``env_names``, ignoring legacy global passthrough settings and excluding all static and
    dynamically registered Mora credentials. Also masks any reserved variable names present in
    the SDK's ``get_default_environment()`` merge set.
    """
    source = os.environ if environ is None else environ
    dynamic_reserved_upper = frozenset(name.upper() for name in checkpoint_secret_env_names())
    env: dict[str, str] = {}

    if os.name == "nt":
        for key in _WIN_SAFE_OPTIONAL_ENV_KEYS:
            if not _is_reserved_mora_env_name(key, dynamic_reserved_upper):
                val = _lookup_env_value(source, key)
                if val is not None:
                    env[key] = val
        for key in _WIN_REQUIRED_ENV_KEYS:
            if _is_reserved_mora_env_name(key, dynamic_reserved_upper):
                continue
            val = _lookup_env_value(source, key)
            if val is not None:
                env[key] = val
            elif key == "HOME":
                fallback = _lookup_env_value(source, "USERPROFILE")
                env[key] = "" if (fallback is None or _is_reserved_mora_env_name("USERPROFILE", dynamic_reserved_upper)) else fallback
            elif key == "USERPROFILE":
                fallback = _lookup_env_value(source, "HOME")
                env[key] = "" if (fallback is None or _is_reserved_mora_env_name("HOME", dynamic_reserved_upper)) else fallback
            else:
                env[key] = ""
    else:
        for key in _POSIX_SAFE_OPTIONAL_ENV_KEYS:
            if not _is_reserved_mora_env_name(key, dynamic_reserved_upper):
                val = _lookup_env_value(source, key)
                if val is not None:
                    env[key] = val
        for key in _POSIX_REQUIRED_ENV_KEYS:
            if _is_reserved_mora_env_name(key, dynamic_reserved_upper):
                continue
            val = _lookup_env_value(source, key)
            env[key] = "" if val is None else val

    upstream_secrets: set[str] = set()
    for raw_name in upstream.env_names:
        if _is_reserved_mora_env_name(raw_name, dynamic_reserved_upper):
            raise StdioEnvironmentError(
                f"server '{upstream.id}': environment reference targets a reserved Mora credential variable"
            )
        val = _lookup_env_value(source, raw_name)
        if val is None:
            raise StdioEnvironmentError(
                f"server '{upstream.id}': required environment variable '{raw_name}' is not set"
            )
        target_key = raw_name.upper() if os.name == "nt" else raw_name
        env[target_key] = val
        if val:
            upstream_secrets.add(val)

    sdk_defaults = get_default_environment()
    for sdk_key in sdk_defaults:
        if _is_reserved_mora_env_name(sdk_key, dynamic_reserved_upper):
            env[sdk_key] = ""

    return env, frozenset(upstream_secrets)


def _has_handshake_fallback(exc: MCPError) -> bool:
    try:
        data = types.UnsupportedProtocolVersionErrorData.model_validate(exc.error.data)
    except ValidationError:
        return True
    return any(version in HANDSHAKE_PROTOCOL_VERSIONS for version in data.supported)


async def _negotiate_session(session: ClientSession) -> str:
    """Negotiate modern 2026-07-28 via discover() or fall back to legacy initialize()."""
    try:
        await session.discover()
    except MCPError as exc:
        if exc.code in (CONNECTION_CLOSED, REQUEST_TIMEOUT):
            raise
        if exc.code == UNSUPPORTED_PROTOCOL_VERSION and not _has_handshake_fallback(exc):
            raise
        await session.initialize()
    except (ValidationError, RuntimeError):
        await session.initialize()

    version = session.protocol_version
    if version is None:
        raise StdioTransportError("MCP session negotiation completed without a protocol version")
    return version


def _unwrap_exception(exc: BaseException) -> BaseException:
    if isinstance(exc, BaseExceptionGroup):
        for inner in exc.exceptions:
            unwrapped = _unwrap_exception(inner)
            if not isinstance(unwrapped, anyio.get_cancelled_exc_class()):
                return unwrapped
        return exc.exceptions[0]
    return exc


def _is_transport_loss_error(exc: BaseException) -> bool:
    """Return True for transport/connection loss errors, excluding ordinary tool/RPC errors."""
    return isinstance(
        exc,
        (OSError, anyio.BrokenResourceError, anyio.ClosedResourceError, anyio.EndOfStream),
    ) or (isinstance(exc, MCPError) and exc.code == CONNECTION_CLOSED)


class StdioUpstreamManager:
    """Lifecycle, isolated environment, discovery, and forwarding manager for stdio upstreams.

    Owns one independent child process, MCP ``ClientSession``, credential environment,
    ``UpstreamBinding``, and cancellation/cleanup actor per configured stdio server.
    """

    def __init__(
        self,
        config: AggregatorConfig | Sequence[StdioUpstreamConfig],
        *,
        authorization_context: UUID | None = None,
        bindings: Mapping[str, UpstreamBinding] | None = None,
        catalog: AggregatedCatalog | None = None,
        reserved_names: Iterable[str] = (),
        allow_public_cache: bool = False,
        limits: StdioTransportLimits | None = None,
        clock_ns: Callable[[], int] = monotonic_ns,
        allow_mixed_staging: bool = False,
        check_credentials: Callable[[StdioUpstreamConfig, frozenset[str]], None] | None = None,
    ) -> None:
        if isinstance(config, AggregatorConfig):
            validated_config = config
        else:
            if not isinstance(config, Sequence) or isinstance(config, (str, bytes)):
                raise ValueError("config must be an AggregatorConfig or sequence of StdioUpstreamConfig")
            if any(type(item) is not StdioUpstreamConfig for item in config):
                raise ValueError("stdio server sequence must contain only StdioUpstreamConfig instances")
            validated_config = AggregatorConfig(AGGREGATOR_SCHEMA_VERSION, tuple(config))

        if authorization_context is None:
            auth_ctx = uuid4()
        elif type(authorization_context) is UUID:
            auth_ctx = authorization_context
        else:
            raise ValueError("authorization_context must be an opaque UUID")

        if type(allow_mixed_staging) is not bool:
            raise ValueError("allow_mixed_staging must be boolean")

        self._config = validated_config
        self._authorization_context = auth_ctx
        self._limits = limits or StdioTransportLimits()
        self._clock_ns = clock_ns
        self._allow_mixed_staging = allow_mixed_staging
        self._check_credentials = check_credentials
        self._stdio_configs: tuple[StdioUpstreamConfig, ...] = tuple(
            srv for srv in validated_config.servers if isinstance(srv, StdioUpstreamConfig)
        )
        self._unsupported_ids: tuple[str, ...] = tuple(
            srv.id for srv in validated_config.servers if not isinstance(srv, StdioUpstreamConfig)
        )

        if bindings is not None:
            if len(bindings) != len(validated_config.server_ids):
                raise ValueError("bindings must contain one UpstreamBinding per configured server")
            resolved_bindings: dict[str, UpstreamBinding] = {}
            seen_runtime_ids: set[UUID] = set()
            for server_id in validated_config.server_ids:
                binding = bindings.get(server_id)
                if type(binding) is not UpstreamBinding:
                    raise ValueError(f"missing or invalid UpstreamBinding for server '{server_id}'")
                if binding.authorization_context != auth_ctx:
                    raise ValueError(f"server '{server_id}' binding authorization_context mismatch")
                if binding.runtime_id in seen_runtime_ids:
                    raise ValueError(f"duplicate runtime_id across upstream bindings")
                seen_runtime_ids.add(binding.runtime_id)
                resolved_bindings[server_id] = binding
        else:
            resolved_bindings = {
                server_id: UpstreamBinding(uuid4(), auth_ctx)
                for server_id in validated_config.server_ids
            }

        self._bindings = resolved_bindings

        if catalog is not None:
            if type(catalog) is not AggregatedCatalog:
                raise ValueError("catalog must be an AggregatedCatalog instance")
            self._catalog: AggregatedCatalog | None = catalog
        elif not self._unsupported_ids:
            self._catalog = AggregatedCatalog(
                validated_config,
                auth_ctx,
                resolved_bindings,
                reserved_names=reserved_names,
                allow_public_cache=allow_public_cache,
                clock_ns=clock_ns,
            )
        else:
            self._catalog = None

        self._external_catalog: AggregatedCatalog | None = None
        self._external_catalogs: WeakSet[AggregatedCatalog] = WeakSet()
        self._state_lock = Lock()
        self._discover_lock = anyio.Lock()
        self._started = False
        self._closing = False
        self._close_attempt: _CloseAttempt | None = None
        self._supervisor: _SupervisorHandle | None = None
        self._task_group: anyio.abc.TaskGroup | None = None
        self._slots: dict[str, _UpstreamSlot] = {
            cfg.id: _UpstreamSlot(config=cfg, binding=resolved_bindings[cfg.id])
            for cfg in self._stdio_configs
        }
        self._live_actors: dict[UUID, _ActorHandle] = {}
        self._immediate_grant: _ImmediateGrant | None = None

    @property
    def authorization_context(self) -> UUID:
        """Return the opaque authorization UUID bound to this manager."""
        return self._authorization_context

    @property
    def catalog(self) -> AggregatedCatalog | None:
        """Return the managed AggregatedCatalog, or None if externally coordinated without one."""
        return self._catalog

    @property
    def bindings(self) -> Mapping[str, UpstreamBinding]:
        """Return a read-only view of current per-server UpstreamBindings."""
        with self._state_lock:
            return MappingProxyType(dict(self._bindings))

    @property
    def limits(self) -> StdioTransportLimits:
        """Return the immutable operational deadlines and concurrency limits."""
        return self._limits

    def _slot_status_locked(self, slot: _UpstreamSlot) -> UpstreamRuntimeStatus:
        actor = slot.active_actor
        last_error = actor.last_error if (actor is not None and actor.last_error is not None) else slot.last_error
        return UpstreamRuntimeStatus(
            server_id=slot.config.id,
            binding=slot.binding,
            connection_id=actor.connection_id if actor is not None else None,
            connected=bool(actor.connected) if actor is not None else False,
            protocol_version=actor.protocol_version if actor is not None else None,
            last_error=last_error,
        )

    def status(self, server_id: str | None = None) -> UpstreamRuntimeStatus | Mapping[str, UpstreamRuntimeStatus]:
        """Return secret-free runtime status for one or all configured stdio upstreams."""
        with self._state_lock:
            if server_id is not None:
                slot = self._slots.get(server_id)
                if slot is None:
                    raise CatalogRouteError(f"unknown stdio server '{server_id}'")
                return self._slot_status_locked(slot)
            return MappingProxyType({
                sid: self._slot_status_locked(slot)
                for sid, slot in self._slots.items()
            })

    def _all_protected_secrets(self, extra: Collection[str] = ()) -> frozenset[str]:
        secrets_acc = set(checkpoint_credentials()) | {s for s in extra if s}
        with self._state_lock:
            for slot in self._slots.values():
                secrets_acc.update(slot.secrets)
            for actor in self._live_actors.values():
                secrets_acc.update(actor.secrets)
        return frozenset(secrets_acc)

    def _scoped_env(self, config: StdioUpstreamConfig) -> tuple[dict[str, str], frozenset[str]]:
        env, secrets = build_isolated_stdio_env(config)
        if self._check_credentials is not None:
            self._check_credentials(config, secrets)
        return env, secrets

    def _ensure_stdio_only(self, operation: str) -> None:
        if self._unsupported_ids:
            joined = ", ".join(self._unsupported_ids)
            raise UnsupportedTransportError(
                f"{operation}: non-stdio upstreams ({joined}) are not supported by standalone stdio transport"
            )

    def _require_started(self) -> None:
        with self._state_lock:
            if not self._started or self._closing or self._task_group is None or self._supervisor is None:
                raise StdioTransportError("stdio upstream manager is not running")

    def _check_auth(self, authorization_context: UUID | None) -> UUID:
        if authorization_context is None:
            return self._authorization_context
        if type(authorization_context) is not UUID or authorization_context != self._authorization_context:
            raise CatalogError("catalog authorization context mismatch")
        return authorization_context

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self._close_internal(exc_type, exc_val, exc_tb)

    async def start(self) -> Self:
        """Validate executables and environments, then start stdio upstreams with bounded concurrency."""
        if not self._allow_mixed_staging:
            self._ensure_stdio_only("start")
        if not self._stdio_configs:
            raise UnsupportedTransportError("no stdio upstreams configured")

        with self._state_lock:
            if self._started:
                raise StdioTransportError("stdio upstream manager is already started")
            if (
                self._closing
                or self._task_group is not None
                or self._supervisor is not None
                or self._live_actors
                or any(slot.unconfirmed_actors for slot in self._slots.values())
            ):
                raise StdioTransportError("stdio upstream manager is closing or has unconfirmed actors")

        # Pre-resolve executables and isolated environments before spawning any subprocess.
        prepared: dict[str, tuple[tuple[str, ...], dict[str, str], frozenset[str]]] = {}
        for cfg in self._stdio_configs:
            resolved_cmd = resolve_stdio_command(cfg.command, server_id=cfg.id)
            env, secrets = self._scoped_env(cfg)
            prepared[cfg.id] = (resolved_cmd, env, secrets)

        loop = asyncio.get_running_loop()
        sup = _SupervisorHandle()
        with self._state_lock:
            if (
                self._started
                or self._closing
                or self._task_group is not None
                or self._supervisor is not None
                or self._live_actors
                or any(slot.unconfirmed_actors for slot in self._slots.values())
            ):
                raise StdioTransportError("stdio upstream manager is already started or closing")
            self._supervisor = sup

        try:
            sup.task = loop.create_task(
                self._run_supervisor(sup, prepared),
                name="mora-stdio-supervisor",
            )
        except BaseException:
            with self._state_lock:
                if self._supervisor is sup:
                    self._supervisor = None
            raise

        try:
            await sup.ready_event.wait()
            with self._state_lock:
                startup_error = sup.startup_error or sup.exit_error
                closing = self._closing or sup.stop_event.is_set()
                actors = list(sup.actors)
            if startup_error is not None:
                raise startup_error
            if closing:
                raise StdioTransportError("stdio upstream manager is closing")

            await self._await_startup(actors, sup.abort_event)
            return self
        except BaseException as exc:
            is_cancelled = isinstance(exc, anyio.get_cancelled_exc_class())
            try:
                if is_cancelled:
                    await self._close_internal(type(exc), exc, exc.__traceback__)
                else:
                    await self.aclose()
            except StdioShutdownTimeoutError as close_exc:
                with self._state_lock:
                    has_unconfirmed = (
                        self._supervisor is not None
                        or self._task_group is not None
                        or bool(self._live_actors)
                        or any(slot.unconfirmed_actors for slot in self._slots.values())
                    )
                if has_unconfirmed:
                    raise close_exc from None
                logger.warning("%s", close_exc)
            raise

    def _collect_unstopped_actors_locked(self, sup: _SupervisorHandle | None = None) -> list[_ActorHandle]:
        """Caller holds self._state_lock. Collect all tracked actors not yet confirmed stopped."""
        actors: list[_ActorHandle] = []
        seen: set[int] = set()
        for actor in self._live_actors.values():
            if id(actor) not in seen and not actor.stopped and not actor.stopped_event.is_set():
                actors.append(actor)
                seen.add(id(actor))
        for slot in self._slots.values():
            for actor in slot.unconfirmed_actors:
                if id(actor) not in seen and not actor.stopped and not actor.stopped_event.is_set():
                    actors.append(actor)
                    seen.add(id(actor))
        if sup is not None:
            for actor in sup.actors:
                if id(actor) not in seen and not actor.stopped and not actor.stopped_event.is_set():
                    actors.append(actor)
                    seen.add(id(actor))
        return actors

    async def _run_supervisor(
        self,
        sup: _SupervisorHandle,
        prepared: Mapping[str, tuple[tuple[str, ...], dict[str, str], frozenset[str]]],
    ) -> None:
        """Own the manager's complete task-group enter/exit lifetime and bounded shutdown."""
        try:
            async with anyio.create_task_group() as task_group:
                with self._state_lock:
                    sup.task_group = task_group
                    if self._supervisor is not sup or self._closing or sup.stop_event.is_set():
                        sup.ready_event.set()
                        return
                    self._task_group = task_group
                    self._started = True
                    semaphore = anyio.Semaphore(self._limits.max_concurrency)
                    for cfg in self._stdio_configs:
                        resolved_cmd, env, secrets = prepared[cfg.id]
                        slot = self._slots[cfg.id]
                        slot.secrets = secrets
                        slot.last_error = None
                        actor = _ActorHandle(
                            server_id=cfg.id,
                            config=cfg,
                            binding=slot.binding,
                            connection_id=uuid4(),
                            secrets=secrets,
                        )
                        slot.active_actor = actor
                        self._live_actors[actor.connection_id] = actor
                        sup.actors.append(actor)
                        task_group.start_soon(
                            self._run_upstream_actor,
                            actor,
                            resolved_cmd,
                            env,
                            semaphore,
                            sup.abort_event,
                        )
                sup.ready_event.set()

                await sup.stop_event.wait()

                with self._state_lock:
                    actors_to_wait = self._collect_unstopped_actors_locked(sup)

                if actors_to_wait:
                    with anyio.move_on_after(self._limits.shutdown_timeout_s) as close_scope:
                        for actor in actors_to_wait:
                            await actor.stopped_event.wait()

                    if close_scope.cancelled_caught:
                        timed_out_ids = sorted({
                            actor.server_id
                            for actor in actors_to_wait
                            if not actor.stopped_event.is_set()
                        })
                        if timed_out_ids:
                            timeout_msg = f"shutdown timed out for upstream(s): {', '.join(timed_out_ids)}"
                            actor_scopes_to_cancel: list[anyio.CancelScope] = []
                            with self._state_lock:
                                sup.shutdown_timeout_msg = timeout_msg
                                sup.force_cancelled = True
                                for actor in actors_to_wait:
                                    if not actor.stopped_event.is_set():
                                        actor.connected = False
                                        msg_one = f"server '{actor.server_id}': shutdown timed out"
                                        actor.last_error = msg_one
                                        slot = self._slots.get(actor.server_id)
                                        if slot is not None:
                                            if slot.active_actor is None:
                                                slot.last_error = msg_one
                                            if not actor.stopped and actor not in slot.unconfirmed_actors:
                                                slot.unconfirmed_actors.append(actor)
                                        if actor.actor_scope is not None:
                                            actor_scopes_to_cancel.append(actor.actor_scope)
                            for scope in actor_scopes_to_cancel:
                                scope.cancel()
                            task_group.cancel_scope.cancel()
        except BaseException as exc:
            with self._state_lock:
                if not sup.ready_event.is_set():
                    sup.startup_error = exc
                sup.exit_error = exc
            if isinstance(exc, anyio.get_cancelled_exc_class()):
                raise
        finally:
            wake_attempt = False
            with self._state_lock:
                sup.exited = True
                if self._supervisor is sup:
                    self._supervisor = None
                if self._task_group is sup.task_group:
                    self._task_group = None
                self._started = False
                self._closing = False
                self._immediate_grant = None
                self._close_attempt = None
                for slot in self._slots.values():
                    slot.active_actor = None
                    slot.unconfirmed_actors = [a for a in slot.unconfirmed_actors if not a.stopped]
                attempt = sup.close_attempt
                sup.close_attempt = None
                if attempt is not None and not attempt.event.is_set():
                    if sup.shutdown_timeout_msg is not None and not sup.timeout_reported:
                        attempt.error = sup.shutdown_timeout_msg
                        sup.timeout_reported = True
                    elif sup.exit_error is not None:
                        attempt.exit_error = sup.exit_error
                    wake_attempt = True
            if wake_attempt and attempt is not None:
                attempt.event.set()
            sup.ready_event.set()
            sup.done_event.set()

    async def _await_startup(self, actors: Sequence[_ActorHandle], abort_event: anyio.Event) -> None:
        async def wait_all() -> None:
            async with anyio.create_task_group() as wait_tg:
                async def wait_workers() -> None:
                    try:
                        async with anyio.create_task_group() as workers_tg:
                            for actor in actors:
                                workers_tg.start_soon(actor.startup_done.wait)
                    finally:
                        wait_tg.cancel_scope.cancel()

                async def watch_abort() -> None:
                    await abort_event.wait()
                    wait_tg.cancel_scope.cancel()

                wait_tg.start_soon(wait_workers)
                wait_tg.start_soon(watch_abort)

        await wait_all()
        for actor in actors:
            with self._state_lock:
                startup_error = actor.startup_error
                connected = actor.connected
            if startup_error is not None:
                raise startup_error
            if not connected:
                raise StdioTransportError(f"server '{actor.server_id}': failed to complete startup")

    async def aclose(self) -> None:
        """Stop all running stdio upstreams cleanly inside their owning tasks."""
        await self._close_internal(None, None, None)

    def _begin_close_locked(self, sup: _SupervisorHandle) -> list[anyio.CancelScope]:
        """Caller holds self._state_lock. Transition manager to closing and signal actors."""
        scopes_to_cancel: list[anyio.CancelScope] = []
        already_closing = self._closing
        self._closing = True
        self._started = False
        self._immediate_grant = None
        if not already_closing:
            actors = list(self._live_actors.values())
            for slot in self._slots.values():
                if slot.active_actor is not None:
                    self._disconnect_actor_locked(
                        slot,
                        slot.active_actor,
                        reason=f"server '{slot.config.id}': shutting down",
                        clear_active=True,
                    )
                else:
                    self._invalidate_catalogs_locked(slot.config.id, slot.binding)
            for actor in actors:
                actor.stopping = True
                actor.stop_event.set()
                if actor.startup_scope is not None:
                    scopes_to_cancel.append(actor.startup_scope)
                if actor.listen_scope is not None:
                    scopes_to_cancel.append(actor.listen_scope)
        sup.stop_event.set()
        return scopes_to_cancel

    async def _close_internal(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        del exc_type, exc_tb
        force_timeout = _CLOSE_FORCE_EXIT_TIMEOUT_S
        now = anyio.current_time()
        with self._state_lock:
            sup = self._supervisor
            if sup is None or sup.exited:
                self._started = False
                self._closing = False
                self._immediate_grant = None
                self._close_attempt = None
                self._supervisor = None
                self._task_group = None
                return
            scopes_to_cancel = self._begin_close_locked(sup)
            attempt = self._close_attempt
            if attempt is None:
                budget = (
                    force_timeout
                    if sup.force_cancelled
                    else self._limits.shutdown_timeout_s + force_timeout
                )
                attempt = _CloseAttempt(deadline=now + budget)
                self._close_attempt = attempt
                sup.close_attempt = attempt
        for scope in scopes_to_cancel:
            scope.cancel()

        remaining = max(0.0, attempt.deadline - anyio.current_time())
        shield_unwind = exc_val is not None and isinstance(exc_val, anyio.get_cancelled_exc_class())
        with anyio.move_on_after(remaining, shield=shield_unwind) as wait_scope:
            await attempt.event.wait()

        if wait_scope.cancelled_caught and not attempt.event.is_set():
            wake_attempt = False
            with self._state_lock:
                if attempt.event.is_set():
                    msg: str | None = attempt.error
                    exit_error: BaseException | None = attempt.exit_error
                else:
                    still_alive = sorted({
                        actor.server_id
                        for actor in self._collect_unstopped_actors_locked(sup)
                    })
                    msg = (
                        f"shutdown timed out for upstream(s): {', '.join(still_alive)}"
                        if still_alive
                        else "stdio upstream manager shutdown timed out"
                    )
                    attempt.error = msg
                    sup.timeout_reported = True
                    if self._close_attempt is attempt:
                        self._close_attempt = None
                    if sup.close_attempt is attempt:
                        sup.close_attempt = None
                    exit_error = None
                    wake_attempt = True
            if wake_attempt:
                attempt.event.set()
            if msg is not None:
                if exc_val is None:
                    raise StdioShutdownTimeoutError(msg)
                logger.warning("%s", msg)
            if exit_error is not None:
                if exc_val is None:
                    raise exit_error
                logger.warning("stdio upstream manager exit error: %s", type(exit_error).__name__)
            return

        with self._state_lock:
            msg = attempt.error
            exit_error = attempt.exit_error
        if msg is not None:
            if exc_val is None:
                raise StdioShutdownTimeoutError(msg)
            logger.warning("%s", msg)
            return
        if exit_error is not None:
            if exc_val is None:
                raise exit_error
            logger.warning("stdio upstream manager exit error: %s", type(exit_error).__name__)

    def _collect_catalogs_locked(self) -> list[AggregatedCatalog]:
        """Caller holds self._state_lock. Return distinct managed and external catalogs."""
        catalogs: list[AggregatedCatalog] = []
        seen_ids: set[int] = set()
        if self._catalog is not None:
            catalogs.append(self._catalog)
            seen_ids.add(id(self._catalog))
        if self._external_catalog is not None and id(self._external_catalog) not in seen_ids:
            catalogs.append(self._external_catalog)
            seen_ids.add(id(self._external_catalog))
        for ext in self._external_catalogs:
            if id(ext) not in seen_ids:
                catalogs.append(ext)
                seen_ids.add(id(ext))
        return catalogs

    def _invalidate_catalogs_locked(self, server_id: str, binding: UpstreamBinding) -> bool:
        """Caller holds self._state_lock. Lock order is strictly _state_lock -> catalog._lock."""
        invalidated = False
        for catalog in self._collect_catalogs_locked():
            if catalog.invalidate_upstream(server_id, binding):
                invalidated = True
        return invalidated

    def _disconnect_actor_locked(
        self,
        slot: _UpstreamSlot,
        actor: _ActorHandle,
        *,
        reason: str,
        clear_active: bool = False,
    ) -> bool:
        """Caller holds self._state_lock. Mark current actor lost and invalidate catalogs atomically."""
        if slot.active_actor is not actor or slot.binding != actor.binding:
            return False
        already_invalidated = actor.invalidated
        actor.connected = False
        actor.invalidated = True
        actor.last_error = reason
        slot.last_error = reason
        if clear_active:
            slot.active_actor = None
        self._immediate_grant = None
        if already_invalidated:
            return False
        self._invalidate_catalogs_locked(slot.config.id, actor.binding)
        return True

    def _disconnect_actor(self, actor: _ActorHandle, *, reason: str) -> bool:
        """Idempotently disconnect and invalidate catalogs only if actor is still current."""
        with self._state_lock:
            slot = self._slots.get(actor.server_id)
            if slot is None:
                return False
            return self._disconnect_actor_locked(slot, actor, reason=reason)

    def _invalidate_for_connection(self, server_id: str, binding: UpstreamBinding, connection_id: UUID) -> bool:
        """Invalidate only if the notification belongs to the exact live connection and binding."""
        with self._state_lock:
            slot = self._slots.get(server_id)
            if slot is None:
                return False
            actor = slot.active_actor
            if (
                actor is None
                or actor.connection_id != connection_id
                or actor.binding != binding
                or slot.binding != binding
            ):
                return False
            self._immediate_grant = None
            return self._invalidate_catalogs_locked(server_id, binding)

    def _is_actor_current_locked(
        self,
        slot: _UpstreamSlot,
        actor: _ActorHandle,
        connection_id: UUID,
        binding: UpstreamBinding,
    ) -> bool:
        return (
            not self._closing
            and self._started
            and slot.active_actor is actor
            and actor.connected
            and not actor.invalidated
            and actor.connection_id == connection_id
            and actor.binding == binding
            and slot.binding == binding
        )

    def _actors_still_current_locked(
        self,
        contributing: Sequence[tuple[str, _ActorHandle, UUID, UpstreamBinding]],
    ) -> bool:
        if len(contributing) != len(self._stdio_configs):
            return False
        for server_id, actor, conn_id, binding in contributing:
            slot = self._slots.get(server_id)
            if slot is None or not self._is_actor_current_locked(slot, actor, conn_id, binding):
                return False
        return True

    def _make_message_handler(
        self, actor: _ActorHandle
    ) -> Callable[[types.ServerNotification | Exception], Any]:
        server_id = actor.server_id
        binding = actor.binding
        connection_id = actor.connection_id

        async def handler(message: types.ServerNotification | Exception) -> None:
            if isinstance(message, Exception):
                with self._state_lock:
                    slot = self._slots.get(server_id)
                    if slot is not None and slot.active_actor is actor:
                        reason = _sanitize_diagnostic(
                            f"{type(message).__name__}: {message}",
                            secrets=actor.secrets,
                            command=actor.config.command,
                        )
                        if _is_transport_loss_error(message):
                            self._disconnect_actor_locked(slot, actor, reason=reason)
                        else:
                            actor.last_error = reason
                            slot.last_error = reason
            elif isinstance(message, types.ToolListChangedNotification) or isinstance(
                getattr(message, "root", None), types.ToolListChangedNotification
            ):
                self._invalidate_for_connection(server_id, binding, connection_id)
            await anyio.lowlevel.checkpoint()

        return handler

    async def _run_upstream_actor(
        self,
        actor: _ActorHandle,
        resolved_command: tuple[str, ...],
        env: dict[str, str],
        semaphore: anyio.Semaphore,
        abort_event: anyio.Event,
    ) -> None:
        """Own one upstream's stdio_client and ClientSession across enter, idle, and exit."""
        server_id = actor.server_id
        binding = actor.binding
        connection_id = actor.connection_id

        if actor.stop_event.is_set():
            with self._state_lock:
                actor.stopped = True
                actor.connected = False
                actor.session = None
                self._live_actors.pop(connection_id, None)
                slot = self._slots.get(server_id)
                if slot is not None and actor in slot.unconfirmed_actors:
                    slot.unconfirmed_actors.remove(actor)
            actor.startup_done.set()
            actor.stopped_event.set()
            return

        actor_scope = anyio.CancelScope()
        pre_scope = anyio.CancelScope()
        with self._state_lock:
            actor.actor_scope = actor_scope
            actor.startup_scope = pre_scope
        acquired = False
        released = False
        try:
            with actor_scope:
                with pre_scope:
                    if actor.stop_event.is_set():
                        pre_scope.cancel()
                    await semaphore.acquire()
                    acquired = True
                with self._state_lock:
                    actor.startup_scope = None

                if pre_scope.cancelled_caught or actor.stop_event.is_set():
                    raise StdioTransportError(f"server '{server_id}': startup cancelled")

                params = StdioServerParameters(
                    command=resolved_command[0],
                    args=list(resolved_command[1:]),
                    env=env,
                )

                with _protect_stdio_diagnostics(), open(os.devnull, "w", encoding="utf-8") as devnull:
                    async with stdio_client(params, errlog=devnull) as (read_stream, write_stream):
                        async with ClientSession(
                            read_stream,
                            _StdioDispatchWriter(write_stream) if self._allow_mixed_staging else write_stream,
                            read_timeout_seconds=self._limits.request_timeout_s,
                            message_handler=self._make_message_handler(actor),
                        ) as session:
                            async with anyio.create_task_group() as idle_tg:
                                handshake_scope = anyio.CancelScope()
                                with self._state_lock:
                                    actor.listen_scope = idle_tg.cancel_scope
                                    actor.startup_scope = handshake_scope
                                try:
                                    with handshake_scope:
                                        if actor.stop_event.is_set():
                                            handshake_scope.cancel()
                                        with anyio.fail_after(self._limits.startup_timeout_s):
                                            version = await _negotiate_session(session)
                                            caps = session.server_capabilities
                                            listen_enabled = (
                                                version in MODERN_PROTOCOL_VERSIONS
                                                and caps is not None
                                                and caps.tools is not None
                                                and bool(caps.tools.list_changed)
                                            )
                                            if listen_enabled:
                                                listen_ready = anyio.Event()
                                                idle_tg.start_soon(
                                                    self._watch_subscriptions,
                                                    actor,
                                                    session,
                                                    listen_ready,
                                                )
                                                await listen_ready.wait()
                                finally:
                                    with self._state_lock:
                                        actor.startup_scope = None
                                    if acquired and not released:
                                        semaphore.release()
                                        released = True

                                if handshake_scope.cancelled_caught or actor.stop_event.is_set():
                                    raise StdioTransportError(f"server '{server_id}': startup cancelled")

                                with self._state_lock:
                                    slot = self._slots.get(server_id)
                                    should_abort = (
                                        slot is None
                                        or actor.stop_event.is_set()
                                        or self._closing
                                        or not self._started
                                        or slot.active_actor is not actor
                                        or slot.binding != binding
                                    )
                                    if not should_abort and slot is not None:
                                        actor.session = session
                                        actor.protocol_version = version
                                        actor.connected = True
                                        actor.last_error = None
                                        slot.last_error = None
                                if should_abort:
                                    raise StdioTransportError(f"server '{server_id}': startup cancelled")
                                actor.startup_done.set()

                                await actor.stop_event.wait()
                                idle_tg.cancel_scope.cancel()

        except BaseException as raw_exc:
            exc = _unwrap_exception(raw_exc)
            if isinstance(exc, anyio.get_cancelled_exc_class()) and actor.stop_event.is_set():
                sanitized: BaseException = StdioTransportError(f"server '{server_id}': shutdown")
            elif isinstance(exc, (FileNotFoundError, StdioTransportError)):
                sanitized = exc
            elif isinstance(exc, TimeoutError):
                sanitized = StdioTransportError(f"server '{server_id}': startup timed out")
            else:
                detail = _sanitize_diagnostic(
                    str(exc),
                    secrets=self._all_protected_secrets(actor.secrets),
                    command=actor.config.command,
                )
                suffix = f": {detail}" if detail else ""
                sanitized = StdioTransportError(
                    f"server '{server_id}': connection failed ({type(exc).__name__}){suffix}"
                )
            with self._state_lock:
                slot = self._slots.get(server_id)
                if not actor.startup_done.is_set():
                    actor.startup_error = sanitized
                    actor.last_error = str(sanitized)
                    if slot is not None and slot.active_actor is actor:
                        slot.last_error = str(sanitized)
                    abort_event.set()
                elif slot is not None and slot.active_actor is actor and not actor.stop_event.is_set():
                    self._disconnect_actor_locked(slot, actor, reason=str(sanitized))
                actor.connected = False
                actor.session = None
        finally:
            if acquired and not released:
                semaphore.release()
            with self._state_lock:
                slot = self._slots.get(server_id)
                if (
                    slot is not None
                    and slot.active_actor is actor
                    and not actor.stop_event.is_set()
                    and actor.startup_done.is_set()
                ):
                    self._disconnect_actor_locked(
                        slot,
                        actor,
                        reason=actor.last_error or f"server '{server_id}': connection closed",
                    )
                actor.connected = False
                actor.session = None
                actor.startup_scope = None
                actor.listen_scope = None
                actor.actor_scope = None
                actor.stopped = True
                self._live_actors.pop(connection_id, None)
                if slot is not None and actor in slot.unconfirmed_actors:
                    slot.unconfirmed_actors.remove(actor)
            actor.startup_done.set()
            actor.stopped_event.set()

    async def _watch_subscriptions(
        self,
        actor: _ActorHandle,
        session: ClientSession,
        ready: anyio.Event,
    ) -> None:
        """Listen for 2026-07-28 tools/list_changed events on one connection."""
        server_id = actor.server_id
        binding = actor.binding
        connection_id = actor.connection_id

        async def on_event(event: Any) -> None:
            if getattr(event, "kind", None) == "tools_list_changed" or type(event).__name__ == "ToolsListChanged":
                self._invalidate_for_connection(server_id, binding, connection_id)

        try:
            async with listen(session, tools_list_changed=True, on_event=on_event) as sub:
                ready.set()
                async for _ in sub:
                    pass
            if not actor.stop_event.is_set():
                self._invalidate_for_connection(server_id, binding, connection_id)
        except MCPError as exc:
            if exc.code != METHOD_NOT_FOUND and not actor.stop_event.is_set():
                reason = _sanitize_diagnostic(
                    f"subscription error ({type(exc).__name__})",
                    secrets=actor.secrets,
                )
                if exc.code == CONNECTION_CLOSED:
                    self._disconnect_actor(actor, reason=reason)
                else:
                    self._invalidate_for_connection(server_id, binding, connection_id)
                    with self._state_lock:
                        slot = self._slots.get(server_id)
                        if slot is not None and slot.active_actor is actor:
                            actor.last_error = reason
                            slot.last_error = reason
        except SubscriptionLost:
            if not actor.stop_event.is_set():
                self._disconnect_actor(actor, reason=f"server '{server_id}': subscription stream lost")
        except BaseException as exc:
            if not isinstance(exc, anyio.get_cancelled_exc_class()) and not actor.stop_event.is_set():
                reason = _sanitize_diagnostic(
                    f"subscription closed ({type(exc).__name__})",
                    secrets=actor.secrets,
                )
                if _is_transport_loss_error(exc):
                    self._disconnect_actor(actor, reason=reason)
                else:
                    self._invalidate_for_connection(server_id, binding, connection_id)
                    with self._state_lock:
                        slot = self._slots.get(server_id)
                        if slot is not None and slot.active_actor is actor:
                            actor.last_error = reason
                            slot.last_error = reason
        finally:
            ready.set()

    async def _stop_actors(self, actors: Sequence[_ActorHandle]) -> None:
        """Stop one or more actors with a single bounded wait; raise explicitly on timeout."""
        unique: list[_ActorHandle] = []
        seen: set[int] = set()
        for actor in actors:
            if id(actor) not in seen:
                seen.add(id(actor))
                unique.append(actor)
        if not unique:
            return

        pending: list[_ActorHandle] = []
        scopes_to_cancel: list[anyio.CancelScope] = []
        with self._state_lock:
            for actor in unique:
                slot = self._slots.get(actor.server_id)
                if actor.stopped or actor.stopped_event.is_set():
                    if slot is not None and actor in slot.unconfirmed_actors:
                        slot.unconfirmed_actors.remove(actor)
                    continue
                if slot is not None:
                    if slot.active_actor is actor:
                        self._disconnect_actor_locked(
                            slot,
                            actor,
                            reason=f"server '{actor.server_id}': stopping",
                            clear_active=True,
                        )
                    if actor not in slot.unconfirmed_actors:
                        slot.unconfirmed_actors.append(actor)
                actor.stopping = True
                actor.stop_event.set()
                if actor.startup_scope is not None:
                    scopes_to_cancel.append(actor.startup_scope)
                if actor.listen_scope is not None:
                    scopes_to_cancel.append(actor.listen_scope)
                pending.append(actor)

        for scope in scopes_to_cancel:
            scope.cancel()
        if not pending:
            return

        with anyio.move_on_after(self._limits.shutdown_timeout_s, shield=True) as stop_scope:
            for actor in pending:
                await actor.stopped_event.wait()

        if stop_scope.cancelled_caught:
            unstopped = [actor for actor in pending if not actor.stopped_event.is_set()]
            if unstopped:
                server_ids = sorted({actor.server_id for actor in unstopped})
                msg = (
                    f"server '{server_ids[0]}': shutdown timed out after {self._limits.shutdown_timeout_s}s"
                    if len(server_ids) == 1
                    else f"shutdown timed out for upstream(s) after {self._limits.shutdown_timeout_s}s: {', '.join(server_ids)}"
                )
                actor_scopes: list[anyio.CancelScope] = []
                with self._state_lock:
                    for actor in unstopped:
                        actor.connected = False
                        actor.last_error = f"server '{actor.server_id}': shutdown timed out"
                        slot = self._slots.get(actor.server_id)
                        if slot is not None:
                            if slot.active_actor is None:
                                slot.last_error = actor.last_error
                            if not actor.stopped and actor not in slot.unconfirmed_actors:
                                slot.unconfirmed_actors.append(actor)
                        if actor.actor_scope is not None:
                            actor_scopes.append(actor.actor_scope)
                for actor_scope in actor_scopes:
                    actor_scope.cancel()
                raise StdioShutdownTimeoutError(msg)

        with self._state_lock:
            for actor in pending:
                slot = self._slots.get(actor.server_id)
                if slot is not None and actor in slot.unconfirmed_actors:
                    slot.unconfirmed_actors.remove(actor)

    async def _stop_single_slot(self, target: _ActorHandle | _UpstreamSlot) -> None:
        """Tear down one upstream's actor task(s) in their owning task without stopping siblings."""
        if isinstance(target, _ActorHandle):
            await self._stop_actors((target,))
            return
        with self._state_lock:
            actors: list[_ActorHandle] = []
            if target.active_actor is not None:
                actors.append(target.active_actor)
            actors.extend(target.unconfirmed_actors)
        await self._stop_actors(actors)

    async def _start_single_slot(
        self,
        slot: _UpstreamSlot,
        resolved_cmd: tuple[str, ...] | None = None,
        env: dict[str, str] | None = None,
        secrets: frozenset[str] | None = None,
    ) -> _ActorHandle:
        """Launch a fresh independent actor for one slot on the running manager task group."""
        if resolved_cmd is None or env is None or secrets is None:
            resolved_cmd = resolve_stdio_command(slot.config.command, server_id=slot.config.id)
            env, secrets = self._scoped_env(slot.config)

        semaphore = anyio.Semaphore(1)
        abort_event = anyio.Event()
        with self._state_lock:
            task_group = self._task_group
            if task_group is None or not self._started or self._closing:
                raise StdioTransportError("stdio upstream manager is not running")
            if slot.unconfirmed_actors:
                raise StdioShutdownTimeoutError(
                    f"server '{slot.config.id}': previous actor shutdown is unconfirmed"
                )
            if slot.active_actor is not None and not slot.active_actor.stopped:
                raise StdioTransportError(
                    f"server '{slot.config.id}': cannot start duplicate actor while active actor exists"
                )
            slot.secrets = secrets
            slot.last_error = None
            actor = _ActorHandle(
                server_id=slot.config.id,
                config=slot.config,
                binding=slot.binding,
                connection_id=uuid4(),
                secrets=secrets,
            )
            slot.active_actor = actor
            self._live_actors[actor.connection_id] = actor
            task_group.start_soon(
                self._run_upstream_actor,
                actor,
                resolved_cmd,
                env,
                semaphore,
                abort_event,
            )

        try:
            await actor.startup_done.wait()
        except BaseException:
            await self._stop_actors((actor,))
            raise

        with self._state_lock:
            startup_error = actor.startup_error
            connected = actor.connected
            active_is_actor = slot.active_actor is actor
        if startup_error is not None:
            await self._stop_actors((actor,))
            raise startup_error
        if not connected or not active_is_actor:
            await self._stop_actors((actor,))
            raise StdioTransportError(f"server '{slot.config.id}': failed to reconnect")
        return actor

    async def reconnect_upstream(self, server_id: str) -> UpstreamBinding:
        """Reconnect a stdio upstream routinely while preserving its UpstreamBinding and pins."""
        self._require_started()
        with self._state_lock:
            slot = self._slots.get(server_id)
            if slot is None:
                raise CatalogRouteError(f"unknown stdio server '{server_id}'")

        async with slot.lifecycle_lock:
            self._require_started()
            with self._state_lock:
                config_to_use = slot.config
                binding = slot.binding
            resolved_cmd = resolve_stdio_command(config_to_use.command, server_id=server_id)
            env, secrets = self._scoped_env(config_to_use)

            with self._state_lock:
                self._immediate_grant = None
                actors_to_stop: list[_ActorHandle] = []
                if slot.active_actor is not None:
                    old_actor = slot.active_actor
                    self._disconnect_actor_locked(
                        slot,
                        old_actor,
                        reason=f"server '{server_id}': reconnecting",
                        clear_active=True,
                    )
                    if not old_actor.stopped:
                        if old_actor not in slot.unconfirmed_actors:
                            slot.unconfirmed_actors.append(old_actor)
                        actors_to_stop.append(old_actor)
                else:
                    self._invalidate_catalogs_locked(server_id, binding)
                for unconfirmed in slot.unconfirmed_actors:
                    if unconfirmed not in actors_to_stop:
                        actors_to_stop.append(unconfirmed)

            await self._stop_actors(actors_to_stop)
            await anyio.lowlevel.checkpoint_if_cancelled()
            self._require_started()
            await self._start_single_slot(slot, resolved_cmd, env, secrets)
            return binding

    async def replace_upstream(
        self,
        server_id: str,
        replacement: UpstreamBinding | None = None,
        *,
        new_config: StdioUpstreamConfig | None = None,
    ) -> UpstreamBinding:
        """Explicitly replace an upstream incarnation, resetting pins only on trusted replacement."""
        self._require_started()
        if new_config is not None:
            if type(new_config) is not StdioUpstreamConfig or new_config.id != server_id:
                raise ValueError("replacement config must match the target stdio server_id")
        if replacement is not None:
            if type(replacement) is not UpstreamBinding:
                raise ValueError("replacement must be an UpstreamBinding")
            if replacement.authorization_context != self._authorization_context:
                raise ValueError("replacement binding authorization_context mismatch")

        with self._state_lock:
            slot = self._slots.get(server_id)
            if slot is None:
                raise CatalogRouteError(f"unknown stdio server '{server_id}'")

        async with slot.lifecycle_lock:
            self._require_started()
            with self._state_lock:
                old_binding = slot.binding
                new_binding = (
                    replacement
                    if replacement is not None
                    else UpstreamBinding(uuid4(), self._authorization_context)
                )
                if new_binding.runtime_id == old_binding.runtime_id:
                    raise ValueError("replacement requires a fresh runtime_id")
                if any(
                    sid != server_id and existing.runtime_id == new_binding.runtime_id
                    for sid, existing in self._bindings.items()
                ):
                    raise ValueError("duplicate runtime_id across upstream bindings")
                target_config = new_config if new_config is not None else slot.config

            resolved_cmd = resolve_stdio_command(target_config.command, server_id=server_id)
            env, secrets = self._scoped_env(target_config)

            with self._state_lock:
                self._immediate_grant = None
                actors_to_stop: list[_ActorHandle] = []
                if slot.active_actor is not None:
                    old_actor = slot.active_actor
                    self._disconnect_actor_locked(
                        slot,
                        old_actor,
                        reason=f"server '{server_id}': replacing",
                        clear_active=True,
                    )
                    if not old_actor.stopped:
                        if old_actor not in slot.unconfirmed_actors:
                            slot.unconfirmed_actors.append(old_actor)
                        actors_to_stop.append(old_actor)
                else:
                    self._invalidate_catalogs_locked(server_id, old_binding)
                for unconfirmed in slot.unconfirmed_actors:
                    if unconfirmed not in actors_to_stop:
                        actors_to_stop.append(unconfirmed)

            await self._stop_actors(actors_to_stop)
            await anyio.lowlevel.checkpoint_if_cancelled()

            with self._state_lock:
                if self._task_group is None or not self._started or self._closing:
                    raise StdioTransportError("stdio upstream manager is not running")
                if slot.unconfirmed_actors:
                    raise StdioShutdownTimeoutError(
                        f"server '{server_id}': previous actor shutdown is unconfirmed"
                    )
                if slot.binding != old_binding:
                    raise StdioTransportError(f"server '{server_id}': binding changed during replacement")
                if self._catalog is not None:
                    self._catalog.replace_upstream(server_id, old_binding, new_binding)
                self._bindings[server_id] = new_binding
                slot.binding = new_binding
                slot.config = target_config
                slot.secrets = secrets
                slot.last_error = None
                if new_config is not None:
                    self._stdio_configs = tuple(
                        new_config if cfg.id == server_id else cfg for cfg in self._stdio_configs
                    )

            await self._start_single_slot(slot, resolved_cmd, env, secrets)
            return new_binding

    async def discover(self, authorization_context: UUID | None = None) -> CatalogSnapshot:
        """Execute atomic live discovery across all stdio upstreams and publish a snapshot."""
        self._ensure_stdio_only("discover")
        self._require_started()
        if self._catalog is None:
            raise StdioTransportError("standalone discovery requires a managed AggregatedCatalog")
        auth_ctx = self._check_auth(authorization_context)

        async with self._discover_lock:
            self._require_started()
            with self._state_lock:
                self._immediate_grant = None

            handle = self._catalog.begin_refresh(auth_ctx)
            try:
                contributing = await self._stage_all_stdio(self._catalog, handle)
                with self._state_lock:
                    if self._closing or not self._started or not self._actors_still_current_locked(contributing):
                        raise StdioTransportError("upstream connection changed during discovery")
                    snapshot = self._catalog.publish(handle)
            except BaseException as exc:
                self._catalog.cancel(handle)
                if isinstance(exc, (CatalogError, StdioTransportError, anyio.get_cancelled_exc_class())):
                    raise
                detail = _sanitize_diagnostic(str(exc), secrets=self._all_protected_secrets())
                raise StdioTransportError(f"discovery failed ({type(exc).__name__}): {detail}") from None

            if self._catalog.cached_snapshot(auth_ctx) is None:
                with self._state_lock:
                    if self._closing or not self._started or not self._actors_still_current_locked(contributing):
                        raise StdioTransportError("catalog invalidated during discovery")
                    try:
                        page = self._catalog.page(snapshot, auth_ctx)
                    except CatalogError:
                        raise StdioTransportError("catalog invalidated during discovery") from None
                    tools = page.get("tools") or ()
                    if tools and self._catalog.lookup(snapshot, auth_ctx, tools[0]["name"]) is not None:
                        self._immediate_grant = _ImmediateGrant(
                            generation=snapshot.generation,
                            issued_ns=self._clock_ns(),
                        )
            return snapshot

    async def stage_discovery(
        self,
        catalog: AggregatedCatalog,
        handle: CatalogRefresh,
        authorization_context: UUID,
    ) -> None:
        """Stage paginated stdio tools/list pages into an externally coordinated refresh."""
        self._require_started()
        if type(catalog) is not AggregatedCatalog or type(handle) is not CatalogRefresh:
            raise ValueError("stage_discovery requires an AggregatedCatalog and CatalogRefresh handle")
        self._check_auth(authorization_context)
        with self._state_lock:
            self._external_catalog = catalog
            if catalog is not self._catalog:
                self._external_catalogs.add(catalog)
        await self._stage_all_stdio(catalog, handle)

    async def _stage_all_stdio(
        self, catalog: AggregatedCatalog, handle: CatalogRefresh
    ) -> list[tuple[str, _ActorHandle, UUID, UpstreamBinding]]:
        semaphore = anyio.Semaphore(self._limits.max_concurrency)
        contributing: list[tuple[str, _ActorHandle, UUID, UpstreamBinding]] = []
        configs = self._stdio_configs

        async def fetch_upstream(cfg: StdioUpstreamConfig) -> None:
            async with semaphore:
                with self._state_lock:
                    slot = self._slots[cfg.id]
                    actor = slot.active_actor
                    if (
                        actor is None
                        or not actor.connected
                        or actor.invalidated
                        or actor.session is None
                        or slot.binding != actor.binding
                    ):
                        raise StdioTransportError(f"server '{cfg.id}': upstream session is disconnected")
                    session = actor.session
                    binding = actor.binding
                    conn_id = actor.connection_id

                cursor: str | None = None
                seen_cursors: set[str] = set()
                for _ in range(MAX_UPSTREAM_PAGES):
                    with self._state_lock:
                        if not self._is_actor_current_locked(slot, actor, conn_id, binding):
                            raise StdioTransportError(f"server '{cfg.id}': upstream connection changed during discovery")
                    params = types.PaginatedRequestParams(cursor=cursor) if cursor is not None else None
                    try:
                        result = await session.list_tools(params=params)
                    except (
                        MCPError,
                        OSError,
                        anyio.BrokenResourceError,
                        anyio.ClosedResourceError,
                        anyio.EndOfStream,
                    ) as exc:
                        self._mark_actor_disconnected_if_closed(actor, exc)
                        detail = _sanitize_diagnostic(
                            str(exc),
                            secrets=self._all_protected_secrets(actor.secrets),
                            command=actor.config.command,
                        )
                        raise StdioTransportError(
                            f"server '{cfg.id}': tools/list failed ({type(exc).__name__}): {detail}"
                        ) from None
                    received_ns = self._clock_ns()
                    with self._state_lock:
                        if not self._is_actor_current_locked(slot, actor, conn_id, binding):
                            raise StdioTransportError(f"server '{cfg.id}': upstream connection changed during discovery")
                    catalog.stage_page(
                        handle,
                        UpstreamPage(
                            server_id=cfg.id,
                            binding=binding,
                            result=result,
                            cursor=cursor,
                            received_ns=received_ns,
                        ),
                    )
                    next_cursor = result.next_cursor
                    if next_cursor is None:
                        with self._state_lock:
                            if not self._is_actor_current_locked(slot, actor, conn_id, binding):
                                raise StdioTransportError(
                                    f"server '{cfg.id}': upstream connection changed during discovery"
                                )
                            contributing.append((cfg.id, actor, conn_id, binding))
                        return
                    if next_cursor in seen_cursors:
                        raise CatalogError("repeated upstream pagination cursor")
                    seen_cursors.add(next_cursor)
                    cursor = next_cursor
                raise CatalogError("upstream page capacity exceeded")

        try:
            with anyio.fail_after(self._limits.discovery_timeout_s):
                async with anyio.create_task_group() as tg:
                    for cfg in configs:
                        tg.start_soon(fetch_upstream, cfg)
        except TimeoutError:
            raise StdioTransportError("stdio discovery timed out") from None
        except BaseExceptionGroup as eg:
            raise _unwrap_exception(eg) from None
        return contributing

    def _mark_actor_disconnected_if_closed(self, actor: _ActorHandle, exc: BaseException) -> bool:
        if not _is_transport_loss_error(exc):
            return False
        return self._disconnect_actor(actor, reason=f"server '{actor.server_id}': connection closed")

    def _mark_disconnected_if_closed(
        self, slot: _UpstreamSlot, connection_id: UUID, exc: BaseException
    ) -> bool:
        if not _is_transport_loss_error(exc):
            return False
        with self._state_lock:
            actor = slot.active_actor
            if actor is None or actor.connection_id != connection_id:
                return False
            return self._disconnect_actor_locked(
                slot,
                actor,
                reason=f"server '{slot.config.id}': connection closed",
            )

    def cached_snapshot(self, authorization_context: UUID | None = None) -> CatalogSnapshot | None:
        """Return the active reusable snapshot if all contributing pages remain fresh."""
        if self._catalog is None:
            return None
        auth_ctx = self._check_auth(authorization_context)
        return self._catalog.cached_snapshot(auth_ctx)

    def list_tools_page(
        self,
        snapshot: CatalogSnapshot,
        authorization_context: UUID | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """Read a deterministic virtual tools/list page from the current catalog snapshot."""
        if self._catalog is None:
            raise StdioTransportError("standalone listing requires a managed AggregatedCatalog")
        auth_ctx = self._check_auth(authorization_context)
        return self._catalog.page(snapshot, auth_ctx, cursor=cursor)

    def _authorize_forwarding_route(
        self,
        virtual_name: str,
        *,
        snapshot: CatalogSnapshot | None,
        authorization_context: UUID,
    ) -> tuple[CatalogRoute, ClientSession, _ActorHandle]:
        """Verify freshness, exact catalog lookup, and upstream binding immediately before dispatch."""
        if self._catalog is None:
            raise StdioTransportError("internal forwarding requires a managed AggregatedCatalog")

        with self._state_lock:
            if not self._started or self._closing:
                raise StdioTransportError("stdio upstream manager is not running")
            reusable = self._catalog.cached_snapshot(authorization_context)
            if snapshot is None:
                if reusable is None:
                    raise CatalogFreshnessError(
                        "no reusable fresh catalog snapshot; fresh discovery is required"
                    )
                target_snapshot = reusable
            else:
                if type(snapshot) is not CatalogSnapshot:
                    raise CatalogRouteError("invalid catalog snapshot handle")
                if reusable is snapshot:
                    target_snapshot = snapshot
                else:
                    grant = self._immediate_grant
                    now_ns = self._clock_ns()
                    grace_ns = int(self._limits.immediate_grace_s * _NS_PER_S)
                    if (
                        grant is None
                        or grant.generation != snapshot.generation
                        or grant.consumed
                        or now_ns < grant.issued_ns
                        or now_ns - grant.issued_ns > grace_ns
                    ):
                        raise CatalogFreshnessError(
                            "catalog snapshot lacks reusable freshness; fresh discovery is required"
                        )
                    grant.consumed = True
                    target_snapshot = snapshot

            route = self._catalog.lookup(target_snapshot, authorization_context, virtual_name)
            if route is None:
                raise CatalogRouteError("unknown, stale, or expired catalog route")

            slot = self._slots.get(route.identity.server_id)
            if slot is None:
                raise CatalogRouteError(f"upstream '{route.identity.server_id}' is not a live stdio server")
            actor = slot.active_actor
            if actor is None or not actor.connected or actor.invalidated or actor.session is None:
                raise CatalogRouteError(f"upstream '{route.identity.server_id}' is disconnected")
            if slot.binding != route.binding or actor.binding != route.binding:
                raise CatalogRouteError(f"upstream '{route.identity.server_id}' binding mismatch")

            return route, actor.session, actor

    async def forward_tool_call(
        self,
        virtual_name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        snapshot: CatalogSnapshot | None = None,
        authorization_context: UUID | None = None,
        timeout_s: float | None = None,
        progress_callback: Any | None = None,
        meta: types.RequestParamsMeta | None = None,
    ) -> types.CallToolResult:
        """Forward one native tool call to its owning upstream session without automatic retry.

        Security boundary note: this is an internal transport primitive only. Behavioral rules,
        taint tracking, delegation verification, and task enforcement remain mandatory in the
        higher-level security engine integration before invoking this method.
        """
        self._require_started()
        if type(virtual_name) is not str or not virtual_name:
            raise CatalogRouteError("virtual_name must be a non-empty string")
        if arguments is not None and not isinstance(arguments, Mapping):
            raise TypeError("arguments must be a mapping or None")
        auth_ctx = self._check_auth(authorization_context)
        call_timeout = (
            _validate_positive_timeout(timeout_s, "timeout_s", maximum=600.0)
            if timeout_s is not None
            else self._limits.request_timeout_s
        )

        route, session, actor = self._authorize_forwarding_route(
            virtual_name,
            snapshot=snapshot,
            authorization_context=auth_ctx,
        )
        call_args = dict(arguments) if arguments is not None else None

        return await self._call_native(route, session, actor, call_args, call_timeout, progress_callback, meta)

    async def _forward_route(
        self,
        route: CatalogRoute,
        arguments: dict[str, Any] | None,
        authorize: Callable[[Any, bool, Callable[[], None] | None], None],
        *,
        reusable: bool,
        on_sent: Callable[[], None],
        connection_id: UUID,
        pinned_result: bool,
    ) -> types.CallToolResult:
        """Hand off one call under the coordinator's final authorization."""
        if not self._allow_mixed_staging:
            raise CatalogRouteError("coordinated dispatch requires an aggregate stdio manager")
        with self._state_lock:
            slot = self._slots.get(route.identity.server_id)
            actor = slot.active_actor if slot is not None else None
            if (
                slot is None or actor is None or actor.session is None
                or actor.connection_id != connection_id
                or not self._is_actor_current_locked(slot, actor, actor.connection_id, route.binding)
            ):
                raise CatalogRouteError("stdio upstream connection or binding changed")
            session = actor.session

        dispatched = False

        def handoff(writer: MemoryObjectSendStream[SessionMessage], item: SessionMessage) -> bool:
            nonlocal dispatched
            message = item.message
            if (
                dispatched or not isinstance(message, types.JSONRPCRequest)
                or (message.params or {}).get("name") != route.identity.native_name
                or (pinned_result and not _secured_call_params(message.params or {}))
            ):
                raise CatalogRouteError("invalid coordinated stdio dispatch")
            with self._state_lock:
                if not self._is_actor_current_locked(slot, actor, actor.connection_id, route.binding):
                    raise CatalogRouteError("stdio upstream connection or binding changed")
                stats = writer.statistics()
                if not stats.open_send_streams:
                    raise anyio.ClosedResourceError
                if not stats.open_receive_streams:
                    raise anyio.BrokenResourceError
                ready = stats.tasks_waiting_receive > 0
                if not ready and not reusable:
                    return False
                if not ready:
                    authorize((message.params or {}).get("arguments"), False, None)
                    return False

                def accept() -> None:
                    if not self._is_actor_current_locked(slot, actor, actor.connection_id, route.binding):
                        raise CatalogRouteError("stdio upstream connection or binding changed")
                    writer.send_nowait(item)

                try:
                    authorize((message.params or {}).get("arguments"), True, accept)
                except anyio.WouldBlock:
                    return False
                dispatched = True
                on_sent()
                return True

        token = _coordinated_send.set((handoff, reusable))
        try:
            return await self._call_native(
                route, session, actor, arguments, self._limits.request_timeout_s, pinned_result=pinned_result,
            )
        finally:
            _coordinated_send.reset(token)

    async def _call_native(
        self,
        route: CatalogRoute,
        session: ClientSession,
        actor: _ActorHandle,
        call_args: dict[str, Any] | None,
        call_timeout: float,
        progress_callback: Any | None = None,
        meta: types.RequestParamsMeta | None = None,
        *,
        pinned_result: bool = False,
    ) -> types.CallToolResult:
        try:
            with _protect_stdio_diagnostics(), anyio.fail_after(call_timeout):
                if pinned_result:
                    request = types.CallToolRequest(params=types.CallToolRequestParams(
                        name=route.identity.native_name, arguments=call_args,
                    ))
                    result = await session.send_request(
                        request, types.CallToolResult, request_read_timeout_seconds=call_timeout,
                    )
                else:
                    result = await session.call_tool(
                        route.identity.native_name,
                        arguments=call_args,
                        read_timeout_seconds=call_timeout,
                        progress_callback=progress_callback,
                        meta=meta,
                    )
        except (CatalogRouteError, UpstreamCallError):
            raise
        except TimeoutError:
            raise UpstreamCallError(
                f"server '{route.identity.server_id}': tool call timed out after {call_timeout}s"
            ) from None
        except (
            MCPError,
            OSError,
            anyio.BrokenResourceError,
            anyio.ClosedResourceError,
            anyio.EndOfStream,
            RuntimeError,
        ) as exc:
            self._mark_actor_disconnected_if_closed(actor, exc)
            detail = _sanitize_diagnostic(
                str(exc),
                secrets=self._all_protected_secrets(actor.secrets),
                command=actor.config.command,
            )
            raise UpstreamCallError(
                f"server '{route.identity.server_id}': tool call failed ({type(exc).__name__}): {detail}"
            ) from None

        if not isinstance(result, types.CallToolResult):
            raise UpstreamCallError(
                f"server '{route.identity.server_id}': unexpected tool result type {type(result).__name__}"
            )
        return result
