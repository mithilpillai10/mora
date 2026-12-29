"""Streamable HTTP / SSE reverse-proxy transport for Mora / TripWire."""

from __future__ import annotations

import asyncio
import base64
import binascii
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
import hashlib
import hmac
import inspect
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import re
import secrets
import threading
import time
from typing import Any
import urllib.parse

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import anyio
import httpx
from mcp.types import CallToolResult
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from models import ToolCall, Verdict
from tripwire.audit_chain import MAX_JSON_NESTING_DEPTH, AuditChainWriter, _check_json_nesting_depth
from tripwire.delegation import (
    DelegationBudgetTracker,
    DelegationError,
    DelegationExpiredError,
    PROOF_MAX_SKEW_S,
    ProofReplayCache,
    RevocationStore,
    RootChainTaintLedger,
    RootIngressBarrier,
    VerifiedDelegation,
    canonicalize_audience,
    ed25519_key_id,
    load_public_key,
    validate_ed25519_public_key_bytes,
    verify_delegation_chain,
    verify_holder_proof,
)
from tripwire.downstream_env import (
    checkpoint_credentials,
    passthrough_credentials,
    redact_credentials,
    redact_diagnostics,
)
from tripwire.engine import (
    MAX_ARGUMENT_BYTES,
    SessionEngine,
    SharedCatalogState,
    StaleCatalogError,
    TaskSecurityError,
    policy_from_config,
)
from tripwire.policy import BehaviorPolicyActivation, Policy
from tripwire.skills_integrity import SharedSkillCatalogState, SkillIntegrityError
from tripwire.tasks_guard import TaskBinding, TaskRegistry
from tripwire.tool_integrity import x_mcp_header_map
from tripwire.tool_profiles import ToolPolicyProfile

log = logging.getLogger("tripwire.http_proxy")

MCP_SESSION_ID_HEADER = "Mcp-Session-Id"
MCP_PROTOCOL_VERSION_HEADER = "Mcp-Protocol-Version"
MCP_METHOD_HEADER = "Mcp-Method"
MCP_NAME_HEADER = "Mcp-Name"
MCP_PARAM_HEADER_PREFIX = "Mcp-Param-"
LAST_EVENT_ID_HEADER = "Last-Event-ID"
DELEGATION_HEADER = "X-Mora-Delegation"
DELEGATION_PROOF_HEADER = "X-Mora-Delegation-Proof"
_DELEGATION_META_PREFIX = "io.mora/delegation"
_STRIPPED_DELEGATION_HEADERS = frozenset({
    DELEGATION_HEADER.lower(),
    DELEGATION_PROOF_HEADER.lower(),
})
MODERN_PROTOCOL_VERSION = "2026-07-28"
JSONRPC_HEADER_MISMATCH = -32020
PROTOCOL_VERSION_META_KEY = "io.modelcontextprotocol/protocolVersion"
CLIENT_INFO_META_KEY = "io.modelcontextprotocol/clientInfo"
SUBSCRIPTION_ID_META_KEY = "io.modelcontextprotocol/subscriptionId"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_MAX_SESSIONS = 256
DEFAULT_MAX_STREAMS_PER_PRINCIPAL = 4
DEFAULT_SESSION_TTL_S = 1800.0
DEFAULT_MAX_SSE_FRAME_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_STREAM_TIMEOUT_S = 300.0
MAX_UPSTREAM_JSON_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_LEGACY_BATCH_ITEMS = 64
_MAX_SESSION_POST_WAITERS = 16
MAX_LEGACY_BATCH_RESPONSE_BYTES = MAX_UPSTREAM_JSON_BYTES
MAX_PENDING_REQUESTS = 1024

_SESSION_ID_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z_]{1,128}$")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_PROTOCOL_VERSION_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_B64_SENTINEL_RE = re.compile(r"^=\?base64\?(?P<payload>.*)\?=$")
_CANONICAL_DECIMAL_RE = re.compile(r"^-?[0-9]+(\.[0-9]+)?$")
_NAME_BEARING_METHODS: dict[str, str] = {
    "tools/call": "name",
    "resources/read": "uri",
    "prompts/get": "name",
}
_OPTIONAL_NAME_BEARING_METHODS: dict[str, str] = {
    "skills/get": "name",
    "resources/directory/read": "uri",
    "tasks/get": "taskId",
    "tasks/update": "taskId",
    "tasks/cancel": "taskId",
}
_MRTR_SUPPORTED_METHODS = frozenset({"tools/call", "prompts/get", "resources/read"})
_INPUT_RESPONSES_METHODS = _MRTR_SUPPORTED_METHODS | frozenset({"tasks/update"})


class HttpProxyConfigError(ValueError):
    """Raised when HTTP proxy configuration fails security validation."""


class SessionCapacityError(RuntimeError):
    """Raised when active session capacity is exhausted."""


class SSEInspectionError(RuntimeError):
    """Raised when an upstream SSE frame violates size, framing, or correlation limits."""


class _InvalidUpstreamVariant(SSEInspectionError):
    pass


class SSEPolicyBlockError(SSEInspectionError):
    """Raised when upstream inspection blocks an extension response under security policy."""

    def __init__(self, reason: str, *, req_id: Any = None) -> None:
        super().__init__(reason)
        self.req_id = req_id


class _LegacyBatchResponseTooLarge(RuntimeError):
    pass


class _LegacyBatchResponses:
    def __init__(self, deadline: float, engine: SessionEngine, credentials: frozenset[str]) -> None:
        self.deadline = deadline
        self.engine = engine
        self.credentials = credentials
        self.parts: list[bytes] = []
        self.size = 2  # JSON array brackets

    def remaining(self) -> float:
        return max(0.0, self.deadline - anyio.current_time())

    def check_deadline(self) -> None:
        if self.remaining() <= 0:
            raise TimeoutError("Legacy batch exceeded deadline")

    def add(self, payload: dict[str, Any] | list[dict[str, Any]] | None) -> None:
        if payload is None:
            return
        for item in payload if isinstance(payload, list) else [payload]:
            self.check_deadline()
            safe_item = self.engine.redact_payload(item, extra_credentials=self.credentials)
            part = JSONResponse(safe_item).body
            self.size += len(part) + bool(self.parts)
            if self.size > MAX_LEGACY_BATCH_RESPONSE_BYTES:
                raise _LegacyBatchResponseTooLarge
            self.parts.append(part)

    def response(self, headers: dict[str, str]) -> Response:
        self.check_deadline()
        if not self.parts:
            return Response(status_code=202, headers=headers)
        body = b"[" + b",".join(self.parts) + b"]"
        self.check_deadline()
        return Response(body, media_type="application/json", headers=headers)


class _NoOpCookies(httpx.Cookies):
    """Stateless cookie jar that never persists or emits cookies across requests."""

    def extract_cookies(self, response: httpx.Response) -> None:
        return None

    def set_cookie_header(self, request: httpx.Request) -> None:
        return None


def _is_loopback_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    clean = hostname.strip().lower().strip("[]")
    if clean == "localhost":
        return True
    try:
        address = ipaddress.ip_address(clean)
    except ValueError:
        return False
    # Python versions differ on whether mapped IPv4 addresses inherit loopback status.
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return False
    return address.is_loopback


def validate_upstream_url(url: str, *, allow_insecure_upstream: bool = False) -> str:
    """Validate upstream MCP URL scheme, syntax, and plaintext-HTTP policy."""
    if not isinstance(url, str) or not url.strip():
        raise HttpProxyConfigError("upstream_url must be a non-empty URL")
    if _CONTROL_CHARS_RE.search(url):
        raise HttpProxyConfigError("upstream_url contains invalid control characters")
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise HttpProxyConfigError("upstream_url is malformed") from exc
    if parsed.scheme.lower() not in ("http", "https"):
        raise HttpProxyConfigError("upstream_url scheme must be http or https")
    if not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise HttpProxyConfigError("upstream_url must include a valid host without credentials or fragment")
    if port == 0:
        raise HttpProxyConfigError("upstream_url port must be non-zero")
    if parsed.scheme.lower() == "http" and not allow_insecure_upstream and not _is_loopback_host(parsed.hostname):
        raise HttpProxyConfigError(
            "Plaintext http:// upstream to a non-loopback host is forbidden without --allow-insecure-upstream"
        )
    return url


def _normalize_origin(origin: str) -> tuple[str, str, int | None] | None:
    if not isinstance(origin, str):
        return None
    cleaned = origin.strip()
    if not cleaned or cleaned.lower() == "null" or _CONTROL_CHARS_RE.search(cleaned):
        return None
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        return None
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return None
    if parsed.path == "/" and cleaned.endswith("/"):
        return None
    return scheme, parsed.hostname.lower().strip("[]"), port


def is_origin_allowed(origin: str, allowed_origins: tuple[str, ...] | list[str]) -> bool:
    """Validate an Origin header against loopback defaults and explicit allowlist."""
    parsed = _normalize_origin(origin)
    if parsed is None:
        return False
    scheme, host, port = parsed
    if _is_loopback_host(host):
        return True
    for candidate in allowed_origins:
        norm = _normalize_origin(candidate)
        if norm is not None and norm == (scheme, host, port):
            return True
    return False


def validate_upstream_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Validate operator-configured upstream headers without exposing values."""
    validated: dict[str, str] = {}
    if not headers:
        return validated
    for key, value in headers.items():
        if not isinstance(key, str) or not _HEADER_NAME_RE.fullmatch(key):
            raise HttpProxyConfigError("Invalid upstream header name")
        if not isinstance(value, str) or _CONTROL_CHARS_RE.search(value):
            raise HttpProxyConfigError(f"Invalid value for upstream header {key}")
        validated[key] = value
    return validated


def _strict_json_loads(raw_bytes: bytes) -> Any:
    """Parse strict UTF-8 JSON rejecting non-finite constants and deep nesting."""
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Payload is not valid UTF-8") from exc
    _check_json_nesting_depth(raw_text, MAX_JSON_NESTING_DEPTH)

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"Non-finite JSON constant rejected: {token}")

    def _finite_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise ValueError("Non-finite float rejected")
        return val

    try:
        return json.loads(
            raw_text,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting exceeds parser limit") from exc


def _is_valid_rpc_id(req_id: Any) -> bool:
    """Allow strictly JSON-RPC string or integer IDs (reject bool, float, list, dict, None)."""
    return type(req_id) is str or type(req_id) is int


def _request_key(req_id: Any) -> tuple[str, str | int]:
    if not _is_valid_rpc_id(req_id):
        raise ValueError("JSON-RPC id must be a string or integer")
    return (type(req_id).__name__, req_id)


def _jsonrpc_error_obj(
    req_id: Any,
    code: int,
    message: str,
    *,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    safe_id = req_id if _is_valid_rpc_id(req_id) else None
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": safe_id, "error": err}


def _is_valid_session_id(session_id: str) -> bool:
    return bool(isinstance(session_id, str) and _SESSION_ID_RE.fullmatch(session_id))


@dataclass
class HttpProxyConfig:
    """Validated runtime configuration for the Streamable HTTP / SSE reverse proxy."""

    upstream_url: str
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    policy: Policy | None = None
    profile: ToolPolicyProfile | None = None
    events_path: Path | None = None
    audit_chain: bool = False
    audit_writer: AuditChainWriter | None = None
    allowed_origins: tuple[str, ...] = ()
    upstream_headers: dict[str, str] = field(default_factory=dict)
    proxy_token: str | None = None
    allow_insecure_upstream: bool = False
    max_sessions: int = DEFAULT_MAX_SESSIONS
    max_streams_per_principal: int = DEFAULT_MAX_STREAMS_PER_PRINCIPAL
    max_active_streams: int | None = None
    session_ttl_s: float = DEFAULT_SESSION_TTL_S
    max_argument_bytes: int = MAX_ARGUMENT_BYTES
    max_sse_frame_bytes: int = DEFAULT_MAX_SSE_FRAME_BYTES
    connect_timeout_s: float = 10.0
    read_timeout_s: float | None = None
    request_timeout_s: float | None = None
    stream_timeout_s: float = DEFAULT_STREAM_TIMEOUT_S
    revocation_poll_interval_s: float = 0.25
    http_client: httpx.AsyncClient | None = None
    delegation_root_public_key: Ed25519PublicKey | None = None
    revocation_store: RevocationStore | None = None
    behavior_activation: BehaviorPolicyActivation | None = None

    def __post_init__(self) -> None:
        self.upstream_url = validate_upstream_url(
            self.upstream_url, allow_insecure_upstream=self.allow_insecure_upstream
        )
        self.upstream_headers = validate_upstream_headers(self.upstream_headers)
        for origin in self.allowed_origins:
            if _normalize_origin(origin) is None:
                raise HttpProxyConfigError(f"Invalid allowed origin: {origin!r}")
        if type(self.max_sessions) is not int or self.max_sessions < 1:
            raise HttpProxyConfigError("max_sessions must be a positive integer")
        if type(self.max_streams_per_principal) is not int or self.max_streams_per_principal < 1:
            raise HttpProxyConfigError("max_streams_per_principal must be a positive integer")
        if self.max_active_streams is None:
            self.max_active_streams = self.max_sessions
        elif type(self.max_active_streams) is not int or self.max_active_streams < 1:
            raise HttpProxyConfigError("max_active_streams must be a positive integer")
        if not math.isfinite(self.session_ttl_s) or self.session_ttl_s <= 0:
            raise HttpProxyConfigError("session_ttl_s must be positive and finite")
        if type(self.max_argument_bytes) is not int or self.max_argument_bytes < 1:
            raise HttpProxyConfigError("max_argument_bytes must be a positive integer")
        if type(self.max_sse_frame_bytes) is not int or self.max_sse_frame_bytes < 1024:
            raise HttpProxyConfigError("max_sse_frame_bytes must be at least 1024 bytes")
        if not math.isfinite(self.connect_timeout_s) or self.connect_timeout_s <= 0:
            raise HttpProxyConfigError("connect_timeout_s must be positive and finite")
        if not math.isfinite(self.stream_timeout_s) or self.stream_timeout_s <= 0:
            raise HttpProxyConfigError("stream_timeout_s must be positive and finite")
        if not math.isfinite(self.revocation_poll_interval_s) or self.revocation_poll_interval_s <= 0:
            raise HttpProxyConfigError("revocation_poll_interval_s must be positive and finite")
        if self.proxy_token is None:
            env_token = os.getenv("TRIPWIRE_PROXY_TOKEN", "").strip()
            self.proxy_token = env_token or None
        elif self.proxy_token == "":
            self.proxy_token = None
        if self.proxy_token is not None and _CONTROL_CHARS_RE.search(self.proxy_token):
            raise HttpProxyConfigError("proxy_token contains invalid control characters")
        if self.policy is None:
            self.policy = policy_from_config()
        if self.events_path is None and self.policy.events_path:
            self.events_path = Path(self.policy.events_path)
        if self.read_timeout_s is None:
            self.read_timeout_s = float(getattr(self.policy, "call_timeout_s", 60))
        if self.request_timeout_s is None:
            self.request_timeout_s = float(self.read_timeout_s)
        if not math.isfinite(self.request_timeout_s) or self.request_timeout_s <= 0:
            raise HttpProxyConfigError("request_timeout_s must be positive and finite")
        del_cfg = getattr(self.policy, "delegation", None)
        if del_cfg is not None and del_cfg.enabled:
            if self.delegation_root_public_key is None:
                if not del_cfg.root_public_key_path:
                    raise HttpProxyConfigError("Delegation enabled without root_public_key_path")
                try:
                    self.delegation_root_public_key = load_public_key(del_cfg.root_public_key_path)
                except DelegationError as exc:
                    raise HttpProxyConfigError(str(exc)) from None
            else:
                try:
                    validate_ed25519_public_key_bytes(self.delegation_root_public_key.public_bytes_raw())
                except DelegationError as exc:
                    raise HttpProxyConfigError(str(exc)) from None
            if not del_cfg.audience:
                raise HttpProxyConfigError("Delegation enabled without canonical audience")
            try:
                del_cfg.audience = canonicalize_audience(del_cfg.audience)
            except DelegationError as exc:
                raise HttpProxyConfigError(str(exc)) from None
            if self.revocation_store is None:
                try:
                    self.revocation_store = RevocationStore(del_cfg.revocations_path)
                except DelegationError as exc:
                    raise HttpProxyConfigError(str(exc)) from None

    def protected_credentials(self) -> frozenset[str]:
        """Collect all secrets that must be masked across logs, events, and responses."""
        creds: set[str] = set(
            passthrough_credentials(self.policy.downstream_env if self.policy else {})
            | checkpoint_credentials()
        )
        if self.proxy_token:
            creds.add(self.proxy_token)
        for val in self.upstream_headers.values():
            if val:
                creds.add(val)
                if val.lower().startswith("bearer "):
                    bare = val[7:].strip()
                    if bare:
                        creds.add(bare)
        return frozenset(creds)


class _IngressBarrierLease:
    """Idempotent single-release ownership handle for an in-flight ``RootIngressBarrier`` count."""

    def __init__(self, barrier: RootIngressBarrier, root_jti: str) -> None:
        self.barrier = barrier
        self.root_jti = root_jti
        self._lock = threading.Lock()
        self._released = False

    def _claim(self) -> str | None:
        with self._lock:
            if self._released:
                return None
            self._released = True
            return self.root_jti

    def release_sync(self) -> None:
        root = self._claim()
        if root:
            self.barrier.end_ingress_sync(root)

    async def release_async(self) -> None:
        root = self._claim()
        if root:
            with anyio.CancelScope(shield=True):
                await self.barrier.end_ingress(root)


class _ManagedStreamingResponse(StreamingResponse):
    """StreamingResponse guaranteeing idempotent cleanup even if stream startup fails before iteration."""

    def __init__(
        self,
        content: Any,
        *,
        on_finalize: Callable[[], Awaitable[None]],
        **kwargs: Any,
    ) -> None:
        super().__init__(content, **kwargs)
        self._on_finalize = on_finalize

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            with anyio.CancelScope(shield=True):
                await self._on_finalize()


@dataclass
class PendingRequest:
    """Tracked outbound JSON-RPC request awaiting upstream correlation."""

    method: str
    call: ToolCall | None = None
    cursor: str | None = None
    expected_generations: tuple[int, int] | None = None
    delegation: VerifiedDelegation | None = None
    extra_credentials: frozenset[str] = frozenset()
    ingress_lease: _IngressBarrierLease | None = None
    req_id: str | int | None = None
    task_binding: TaskBinding | None = None
    task_binding_seq: int | None = None
    skill_pinned: Any = None
    skill_file_entry: Any = None
    skill_catalog_ref: Any = None
    skill_generation: int | None = None
    target_name: str | None = None
    principal_key: str | None = None
    resume_expiry: asyncio.TimerHandle | None = None
    reviewed_ingress_in_flight: bool = False
    call_catalog: SharedCatalogState | None = None
    call_generation: int | None = None
    finalize_call_admission: Callable[[Verdict | None], None] | None = None
    original_tool_args: dict[str, Any] | None = None


@dataclass
class SessionState:
    """Isolated per-client-session or Modern principal state for HTTP / SSE proxy."""

    proxy_session_id: str
    engine: SessionEngine
    upstream_session_id: str | None = None
    is_modern: bool = False
    active_streams: int = 0
    op_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    op_lock_waiters: int = 0  # Owned by the proxy event loop.
    pending_lock: threading.RLock = field(default_factory=threading.RLock)
    pending_requests: dict[tuple[str, str | int], PendingRequest] = field(default_factory=dict)
    completed_ingress_leases: list[_IngressBarrierLease] = field(default_factory=list)
    active_scopes: set[anyio.CancelScope] = field(default_factory=set)
    scope_jtis: dict[int, tuple[str, ...]] = field(default_factory=dict)
    _scope_by_id: dict[int, anyio.CancelScope] = field(default_factory=dict)
    drained_event: asyncio.Event = field(default_factory=asyncio.Event)
    delegation_pinned: bool = False
    pinned_is_delegated: bool = False
    pinned_sub: str | None = None
    pinned_acting_agent: str | None = None
    pinned_root_jti: str | None = None
    pinned_leaf_jti: str | None = None
    pinned_leaf_digest: str | None = None
    pinned_leaf_cnf_id: str | None = None
    pinned_jtis: tuple[str, ...] = ()
    pinned_exp: int = 0
    bound_jtis: set[str] = field(default_factory=set)
    principal_key: str = ""
    principal_reused: bool = False
    revoked: bool = False
    closed: bool = False

    def __post_init__(self) -> None:
        self.drained_event.set()

    def effective_task_identity(
        self, delegation: VerifiedDelegation | None = None
    ) -> tuple[str, str | None, str | None]:
        """Return ``(principal_key, sub, root_jti)`` for task ownership enforcement."""
        pk = self.principal_key or self.proxy_session_id
        if delegation is not None:
            return pk, delegation.sub, delegation.root_jti
        if not self.is_modern and self.pinned_is_delegated:
            return pk, self.pinned_sub, self.pinned_root_jti
        return pk, None, None

    def bind_delegation(self, delegation: VerifiedDelegation) -> None:
        if self.is_modern:
            return
        with self.pending_lock:
            self.bound_jtis.update(delegation.jtis)

    def pin_legacy_delegation(self, delegation: VerifiedDelegation | None) -> None:
        """Pin initial delegation binding for a Legacy session (created delegated or undelegated)."""
        with self.pending_lock:
            if self.delegation_pinned:
                return
            self.delegation_pinned = True
            if delegation is None:
                self.pinned_is_delegated = False
                return
            self.pinned_is_delegated = True
            self.pinned_sub = delegation.sub
            self.pinned_acting_agent = delegation.acting_agent
            self.pinned_root_jti = delegation.root_jti
            self.pinned_leaf_jti = delegation.leaf_jti
            self.pinned_leaf_digest = delegation.leaf_digest
            self.pinned_leaf_cnf_id = ed25519_key_id(delegation.leaf_cnf)
            self.pinned_jtis = delegation.jtis
            self.pinned_exp = delegation.expires_at
            self.bound_jtis.update(delegation.jtis)

    def matches_pinned_delegation(self, delegation: VerifiedDelegation | None) -> bool:
        """Return True iff the incoming request credentials match this Legacy session's pinned binding."""
        with self.pending_lock:
            if not self.delegation_pinned or self.is_modern:
                return True
            if not self.pinned_is_delegated:
                return delegation is None
            if delegation is None:
                return False
            if (
                not hmac.compare_digest(delegation.sub.encode("utf-8"), (self.pinned_sub or "").encode("utf-8"))
                or not hmac.compare_digest(
                    delegation.acting_agent.encode("utf-8"),
                    (self.pinned_acting_agent or "").encode("utf-8"),
                )
                or not hmac.compare_digest(
                    delegation.root_jti.encode("utf-8"),
                    (self.pinned_root_jti or "").encode("utf-8"),
                )
                or not hmac.compare_digest(
                    delegation.leaf_jti.encode("utf-8"),
                    (self.pinned_leaf_jti or "").encode("utf-8"),
                )
                or not hmac.compare_digest(
                    delegation.leaf_digest.encode("utf-8"),
                    (self.pinned_leaf_digest or "").encode("utf-8"),
                )
            ):
                return False
            cand_cnf_id = ed25519_key_id(delegation.leaf_cnf)
            if not hmac.compare_digest(cand_cnf_id.encode("utf-8"), (self.pinned_leaf_cnf_id or "").encode("utf-8")):
                return False
            if delegation.expires_at < self.pinned_exp or self.pinned_exp == 0:
                self.pinned_exp = delegation.expires_at
            return True

    def register_pending(self, key: tuple[str, str | int], entry: PendingRequest) -> bool:
        with self.pending_lock:
            if self.closed or key in self.pending_requests or len(self.pending_requests) >= MAX_PENDING_REQUESTS:
                return False
            self.pending_requests[key] = entry
            return True

    def retain_pending_for_resume(self, entry: PendingRequest, ttl_s: float) -> None:
        assert not self.is_modern and entry.req_id is not None
        key = _request_key(entry.req_id)

        def expire() -> None:
            self.discard_pending(entry)

        with self.pending_lock:
            if self.pending_requests.get(key) is entry and entry.resume_expiry is None:
                if entry.delegation is not None:
                    ttl_s = min(ttl_s, max(0.0, entry.delegation.expires_at - time.time()))
                entry.resume_expiry = asyncio.get_running_loop().call_later(ttl_s, expire)

    def get_pending(self, key: tuple[str, str | int]) -> PendingRequest | None:
        with self.pending_lock:
            return self.pending_requests.get(key)

    def pop_pending(
        self, key: tuple[str, str | int], *, expected: PendingRequest | None = None
    ) -> PendingRequest | None:
        with self.pending_lock:
            entry = self.pending_requests.get(key)
            if entry is None or (expected is not None and entry is not expected):
                return None
            del self.pending_requests[key]
            if entry.resume_expiry is not None:
                entry.resume_expiry.cancel()
            return entry

    def discard_pending(self, entry: PendingRequest) -> None:
        assert entry.req_id is not None
        removed = self.pop_pending(_request_key(entry.req_id), expected=entry)
        if removed is not None:
            if removed.reviewed_ingress_in_flight:
                self.engine.reviewed_inspection_uncertain = True
            if removed.ingress_lease is not None:
                removed.ingress_lease.release_sync()

    def stage_completed_lease(self, lease: _IngressBarrierLease | None) -> None:
        if lease is None:
            return
        with self.pending_lock:
            self.completed_ingress_leases.append(lease)

    async def flush_completed_leases(self) -> None:
        with self.pending_lock:
            leases = list(self.completed_ingress_leases)
            self.completed_ingress_leases.clear()
        for lease in leases:
            await lease.release_async()

    def release_all_ingress_leases_sync(self) -> None:
        with self.pending_lock:
            for entry in self.pending_requests.values():
                if entry.resume_expiry is not None:
                    entry.resume_expiry.cancel()
            pending_leases = [
                entry.ingress_lease
                for entry in self.pending_requests.values()
                if entry.ingress_lease is not None
            ]
            staged = list(self.completed_ingress_leases)
            self.completed_ingress_leases.clear()
            self.pending_requests.clear()
        for lease in (*pending_leases, *staged):
            lease.release_sync()

    def enter_scope(
        self,
        scope: anyio.CancelScope,
        *,
        bound_jtis: tuple[str, ...] = (),
    ) -> bool:
        if self.closed:
            scope.cancel()
            return False
        self.active_scopes.add(scope)
        if bound_jtis:
            with self.pending_lock:
                sid = id(scope)
                self.scope_jtis[sid] = tuple(bound_jtis)
                self._scope_by_id[sid] = scope
        self.drained_event.clear()
        return True

    def exit_scope(self, scope: anyio.CancelScope) -> None:
        self.active_scopes.discard(scope)
        with self.pending_lock:
            sid = id(scope)
            self.scope_jtis.pop(sid, None)
            self._scope_by_id.pop(sid, None)
        if not self.active_scopes:
            self.drained_event.set()

    def cancel_scopes_for_jti(self, revoked_jti: str) -> bool:
        """Cancel active scopes bound to ``revoked_jti``. Returns True if any Legacy pinned binding matched."""
        legacy_match = False
        to_cancel: list[anyio.CancelScope] = []
        with self.pending_lock:
            if not self.is_modern and (
                revoked_jti in self.pinned_jtis or revoked_jti in self.bound_jtis
            ):
                legacy_match = True
                to_cancel.extend(self.active_scopes)
            else:
                for sid, jtis in list(self.scope_jtis.items()):
                    if revoked_jti in jtis:
                        sc = self._scope_by_id.get(sid)
                        if sc is not None:
                            to_cancel.append(sc)
        if legacy_match:
            self.revoked = True
            self.closed = True
            self.release_all_ingress_leases_sync()
        for sc in to_cancel:
            sc.cancel()
        return legacy_match

    def cancel_delegated_scopes(self) -> None:
        to_cancel: list[anyio.CancelScope] = []
        release_leases = False
        with self.pending_lock:
            if self.pinned_is_delegated or self.bound_jtis:
                self.revoked = True
                self.closed = True
                release_leases = True
                to_cancel.extend(self.active_scopes)
            else:
                for sid, jtis in list(self.scope_jtis.items()):
                    if jtis:
                        sc = self._scope_by_id.get(sid)
                        if sc is not None:
                            to_cancel.append(sc)
        if release_leases:
            self.release_all_ingress_leases_sync()
        for sc in to_cancel:
            sc.cancel()

    def cancel_active_scopes(self) -> None:
        self.closed = True
        self.release_all_ingress_leases_sync()
        for scope in list(self.active_scopes):
            scope.cancel()


class SessionManager:
    """Thread-safe bounded registry of Legacy sessions and Modern principal buckets with idle TTL eviction."""

    def __init__(
        self,
        cfg: HttpProxyConfig,
        *,
        audit_writer: AuditChainWriter | None,
        credentials: frozenset[str],
    ) -> None:
        self._cfg = cfg
        self._behavior_activation = cfg.behavior_activation
        if self._behavior_activation is not None and self._behavior_activation.single_server_id is None:
            raise HttpProxyConfigError("HTTP requires a single-server behavioral policy binding")
        self._audit_writer = audit_writer
        self._credentials = credentials
        self._lock = threading.RLock()
        self._sessions: dict[str, SessionState] = {}
        self._principals: dict[str, SessionState] = {}
        self._active_streams: int = 0
        self.modern_catalog = SharedCatalogState()
        self.modern_skill_catalog = SharedSkillCatalogState()
        tasks_pol = getattr(cfg.policy, "tasks", None)
        self.task_registry = TaskRegistry(
            max_active_tasks=getattr(tasks_pol, "max_active_tasks", 256),
            max_tasks_per_principal=getattr(tasks_pol, "max_tasks_per_principal", 32),
            max_task_ttl_s=getattr(tasks_pol, "max_task_ttl_s", 300.0),
        )
        self.taint_ledger = RootChainTaintLedger()
        self.delegation_budget = DelegationBudgetTracker()
        self.taint_barrier = RootIngressBarrier()
        self.proof_replay_cache = ProofReplayCache()
        self.revocation_store: RevocationStore | None = cfg.revocation_store
        self._watcher_task: asyncio.Task[None] | None = None
        self._watcher_holders: int = 0
        self._lifespan_watcher: bool = False
        if self.revocation_store is not None:
            self.revocation_store.register_callback(self.on_jti_revoked)

    def on_jti_revoked(self, revoked_jti: str) -> None:
        """Immediately terminate active sessions/streams and tasks bound to a revoked jti."""
        self.task_registry.invalidate_by_jti(revoked_jti)
        with self._lock:
            all_states = list(self._sessions.values()) + list(self._principals.values())
        for state in all_states:
            state.cancel_scopes_for_jti(revoked_jti)

    def cancel_all_delegated_scopes(self) -> None:
        """Fail closed by cancelling all active delegated streams/requests and tasks."""
        self.task_registry.invalidate_all_delegated()
        with self._lock:
            all_states = list(self._sessions.values()) + list(self._principals.values())
        for state in all_states:
            state.cancel_delegated_scopes()

    def are_jtis_revoked(self, jtis: tuple[str, ...]) -> bool:
        """Return True (fail-closed on reload error) if any jti in ``jtis`` is revoked."""
        if not jtis or self.revocation_store is None:
            return False
        try:
            return self.revocation_store.first_revoked_jti(jtis) is not None
        except DelegationError:
            return True

    def poll_revocations(self) -> None:
        """Reload revocation file if modified; trigger revocation callbacks or fail-closed."""
        if self.revocation_store is None or self.revocation_store.path is None:
            return
        try:
            self.revocation_store.first_revoked_jti(())
        except DelegationError as exc:
            log.warning("Revocation store reload failed; failing closed: %s", exc)
            self.cancel_all_delegated_scopes()

    def _ensure_watcher_locked(self) -> None:
        if self.revocation_store is None or self.revocation_store.path is None:
            return
        if self._watcher_task is not None and not self._watcher_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return

        async def _watch_loop() -> None:
            try:
                while True:
                    self.poll_revocations()
                    await asyncio.sleep(self._cfg.revocation_poll_interval_s)
            except asyncio.CancelledError:
                return

        self._watcher_task = loop.create_task(_watch_loop())

    def acquire_watcher(self, *, lifespan: bool = False) -> None:
        with self._lock:
            if lifespan:
                self._lifespan_watcher = True
            else:
                self._watcher_holders += 1
            self._ensure_watcher_locked()

    async def release_watcher(self, *, lifespan: bool = False) -> None:
        task_to_stop: asyncio.Task[None] | None = None
        with self._lock:
            if lifespan:
                self._lifespan_watcher = False
            else:
                self._watcher_holders = max(0, self._watcher_holders - 1)
            if not self._lifespan_watcher and self._watcher_holders == 0 and self._watcher_task is not None:
                task_to_stop = self._watcher_task
                self._watcher_task = None
        if task_to_stop is not None:
            task_to_stop.cancel()
            try:
                await task_to_stop
            except asyncio.CancelledError:
                pass

    def is_session_revoked(self, session: SessionState) -> bool:
        """Check whether any Legacy-pinned jti bound to this session has been revoked."""
        if session.revoked:
            return True
        if self.revocation_store is None:
            return False
        if session.is_modern:
            return False
        with session.pending_lock:
            jtis = session.pinned_jtis or tuple(session.bound_jtis)
        if not jtis:
            return False
        try:
            revoked = self.revocation_store.first_revoked_jti(jtis) is not None
        except DelegationError:
            revoked = True
        if revoked:
            session.revoked = True
            return True
        return False

    def is_session_id_revoked(self, session_id: str) -> bool:
        """Check whether a Legacy session ID belongs to a revoked session."""
        with self._lock:
            state = self._sessions.get(session_id)
        if state is None:
            return False
        return self.is_session_revoked(state)

    def _evict_expired_locked(self, now: float) -> None:
        ttl = self._cfg.session_ttl_s
        for registry in (self._sessions, self._principals):
            expired = [
                key for key, state in registry.items()
                if (now - state.engine.last_activity) > ttl
            ]
            for key in expired:
                state = registry.get(key)
                if state is not None:
                    state.cancel_active_scopes()
                    registry.pop(key, None)

    def active_count(self) -> int:
        with self._lock:
            self._evict_expired_locked(time.monotonic())
            return len(self._sessions) + len(self._principals)

    def create_session(self) -> SessionState:
        now = time.monotonic()
        with self._lock:
            self._evict_expired_locked(now)
            if len(self._sessions) + len(self._principals) >= self._cfg.max_sessions:
                raise SessionCapacityError("Maximum active proxy sessions reached")
            proxy_sid = secrets.token_urlsafe(32)
            assert self._cfg.policy is not None
            engine = SessionEngine(
                policy=self._cfg.policy,
                profile=self._cfg.profile,
                behavior_activation=self._behavior_activation,
                session_id=proxy_sid,
                scenario_id=os.getenv("TRIPWIRE_SCENARIO_ID", ""),
                task=os.getenv("TRIPWIRE_TASK", ""),
                is_gateway_mode=True,
                require_catalog_before_call=True,
                audit_chain=self._audit_writer,
                credentials=self._credentials,
                events_path=self._cfg.events_path,
                taint_ledger=self.taint_ledger,
                delegation_budget=self.delegation_budget,
                task_registry=self.task_registry,
                principal_key=proxy_sid,
                revocation_store=self.revocation_store,
            )
            state = SessionState(
                proxy_session_id=proxy_sid,
                engine=engine,
                is_modern=False,
                principal_key=proxy_sid,
            )
            self._sessions[proxy_sid] = state
            return state

    def get_or_create_principal(self, principal_key: str) -> tuple[SessionState, bool]:
        """Return or allocate a bounded principal bucket sharing the server-scoped Modern Stage 0A catalog."""
        now = time.monotonic()
        with self._lock:
            self._evict_expired_locked(now)
            existing = self._principals.get(principal_key)
            if existing is not None and not existing.closed:
                existing.principal_reused = True
                existing.engine.touch()
                return existing, False
            if len(self._sessions) + len(self._principals) >= self._cfg.max_sessions:
                raise SessionCapacityError("Maximum active proxy sessions reached")
            principal_sid = f"modern-{hashlib.sha256(principal_key.encode('utf-8')).hexdigest()[:24]}"
            assert self._cfg.policy is not None
            engine = SessionEngine(
                policy=self._cfg.policy,
                profile=self._cfg.profile,
                behavior_activation=self._behavior_activation,
                session_id=principal_sid,
                scenario_id=os.getenv("TRIPWIRE_SCENARIO_ID", ""),
                task=os.getenv("TRIPWIRE_TASK", ""),
                is_gateway_mode=True,
                require_catalog_before_call=True,
                audit_chain=self._audit_writer,
                credentials=self._credentials,
                events_path=self._cfg.events_path,
                catalog=self.modern_catalog,
                taint_ledger=self.taint_ledger,
                delegation_budget=self.delegation_budget,
                skill_catalog=self.modern_skill_catalog,
                task_registry=self.task_registry,
                principal_key=principal_key,
                revocation_store=self.revocation_store,
            )
            state = SessionState(
                proxy_session_id=principal_sid,
                engine=engine,
                is_modern=True,
                principal_key=principal_key,
            )
            self._principals[principal_key] = state
            return state, True

    def release_principal(self, principal_key: str, *, expected: SessionState) -> None:
        """Immediately cancel and remove a principal bucket (e.g. failed initial POST)."""
        with self._lock:
            if self._principals.get(principal_key) is expected and not expected.principal_reused:
                del self._principals[principal_key]
                expected.cancel_active_scopes()

    def cancel_all_active_scopes(self) -> None:
        """Cancel all active SSE/request scopes across Legacy sessions and Modern principals."""
        with self._lock:
            for state in list(self._sessions.values()) + list(self._principals.values()):
                state.cancel_active_scopes()

    def acquire_stream_permit(self, session: SessionState) -> tuple[bool, int, str]:
        """Atomically acquire a bounded per-principal and global SSE stream permit."""
        with self._lock:
            if session.closed:
                return False, 404, "Session terminated"
            if session.active_streams >= self._cfg.max_streams_per_principal:
                return False, 429, "Too many concurrent SSE streams for principal"
            assert self._cfg.max_active_streams is not None
            if self._active_streams >= self._cfg.max_active_streams:
                return False, 503, "Maximum concurrent SSE streams reached"
            session.active_streams += 1
            self._active_streams += 1
            return True, 200, ""

    def release_stream_permit(self, session: SessionState) -> None:
        """Release a previously acquired SSE stream permit."""
        with self._lock:
            if session.active_streams > 0:
                session.active_streams -= 1
            if self._active_streams > 0:
                self._active_streams -= 1

    def invalidate_all_modern_catalogs(self) -> None:
        """Invalidate both the shared Modern catalog and every principal's private catalog."""
        with self._lock:
            self.modern_catalog.on_tools_list_changed()
            for state in list(self._principals.values()):
                state.engine.on_tools_list_changed()

    def invalidate_all_modern_skill_catalogs(self) -> None:
        """Invalidate both the shared Modern skill catalog and every principal's private skill catalog."""
        with self._lock:
            self.modern_skill_catalog.on_skills_list_changed()
            for state in list(self._principals.values()):
                state.engine.on_skills_list_changed()

    def get_session(self, session_id: str) -> SessionState | None:
        if not _is_valid_session_id(session_id):
            raise ValueError("Invalid Mcp-Session-Id header")
        now = time.monotonic()
        with self._lock:
            self._evict_expired_locked(now)
            state = self._sessions.get(session_id)
            if state is not None:
                if state.closed:
                    return None
                state.engine.touch()
            return state

    def begin_delete_session(self, session_id: str) -> SessionState | None:
        """Mark session closed and cancel active tasks without releasing its slot yet."""
        if not _is_valid_session_id(session_id):
            raise ValueError("Invalid Mcp-Session-Id header")
        now = time.monotonic()
        with self._lock:
            self._evict_expired_locked(now)
            state = self._sessions.get(session_id)
            if state is None or state.closed:
                return None
            state.cancel_active_scopes()
            return state

    def finish_delete_session(self, session_id: str) -> SessionState | None:
        """Release the session slot once active streams have drained."""
        with self._lock:
            return self._sessions.pop(session_id, None)

    def release_session(self, session_id: str) -> SessionState | None:
        """Immediately cancel and remove a session slot (e.g. failed initial POST)."""
        with self._lock:
            state = self._sessions.pop(session_id, None)
            if state is not None:
                state.cancel_active_scopes()
            return state


def _validate_caching_metadata(result: Mapping[str, Any]) -> tuple[int | None, str | None]:
    """Validate optional 2026-07-28 ``ttlMs`` and ``cacheScope`` fields on cacheable results."""
    ttl_ms: int | None = None
    if "ttlMs" in result and result["ttlMs"] is not None:
        raw_ttl = result["ttlMs"]
        if type(raw_ttl) is not int or raw_ttl < 0:
            raise SSEInspectionError("Invalid ttlMs in upstream result")
        ttl_ms = raw_ttl
    cache_scope: str | None = None
    if "cacheScope" in result and result["cacheScope"] is not None:
        raw_scope = result["cacheScope"]
        if raw_scope not in ("public", "private"):
            raise SSEInspectionError("Invalid cacheScope in upstream result")
        cache_scope = raw_scope
    return ttl_ms, cache_scope


def _extract_stream_credentials(
    request: Request,
    base_credentials: Collection[str] = (),
) -> frozenset[str]:
    """Collect authorization, delegation chain, and PoP header values bound to an SSE/GET stream."""
    secrets_out: set[str] = {s for s in base_credentials if isinstance(s, str) and s}
    for hdr_name in ("authorization", "proxy-authorization", DELEGATION_HEADER, DELEGATION_PROOF_HEADER):
        for val in request.headers.getlist(hdr_name):
            if not isinstance(val, str):
                continue
            stripped = val.strip()
            if not stripped:
                continue
            secrets_out.add(stripped)
            if hdr_name in ("authorization", "proxy-authorization") and stripped.lower().startswith("bearer "):
                tok = stripped[7:].strip()
                if tok:
                    secrets_out.add(tok)
    return frozenset(secrets_out)


def _inspect_upstream_jsonrpc_item(
    msg: Any,
    session: SessionState,
    *,
    dispatch: PendingRequest | None,
    allow_resume: bool,
    sessions: SessionManager | None = None,
    stream_identity: tuple[str, str | None, str | None] | None = None,
    stream_credentials: frozenset[str] = frozenset(),
) -> Any:
    """Apply Stage 0A / Stage 1B / list_changed / MRTR / skills / tasks correlation to an upstream message."""
    if not isinstance(msg, dict):
        raise SSEInspectionError("Upstream JSON-RPC message must be an object")

    has_method = "method" in msg
    has_result = "result" in msg
    has_error = "error" in msg
    if sum((has_method, has_result, has_error)) != 1:
        raise _InvalidUpstreamVariant("Upstream JSON-RPC message requires exactly one of method, result, or error")

    method = msg.get("method")
    if method == "notifications/tools/list_changed":
        if session.is_modern and sessions is not None:
            sessions.invalidate_all_modern_catalogs()
        else:
            session.engine.on_tools_list_changed(msg)
        canonical: dict[str, Any] = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
        params = msg.get("params")
        if isinstance(params, Mapping):
            meta = params.get("_meta")
            if isinstance(meta, Mapping) and SUBSCRIPTION_ID_META_KEY in meta:
                sub_id = meta[SUBSCRIPTION_ID_META_KEY]
                if _is_valid_rpc_id(sub_id):
                    canonical["params"] = {"_meta": {SUBSCRIPTION_ID_META_KEY: sub_id}}
        return canonical

    if method == "notifications/skills/list_changed":
        if session.is_modern and sessions is not None:
            sessions.invalidate_all_modern_skill_catalogs()
        else:
            session.engine.on_skills_list_changed(msg)
        canonical = {"jsonrpc": "2.0", "method": "notifications/skills/list_changed"}
        params = msg.get("params")
        if isinstance(params, Mapping):
            meta = params.get("_meta")
            if isinstance(meta, Mapping) and SUBSCRIPTION_ID_META_KEY in meta:
                sub_id = meta[SUBSCRIPTION_ID_META_KEY]
                if _is_valid_rpc_id(sub_id):
                    canonical["params"] = {"_meta": {SUBSCRIPTION_ID_META_KEY: sub_id}}
        return canonical

    if isinstance(method, str) and method.startswith("notifications/tasks/"):
        pk, sub, root_jti = (
            stream_identity
            if stream_identity is not None
            else session.effective_task_identity(None)
        )
        rev_store = sessions.revocation_store if sessions is not None else None
        try:
            return session.engine.record_task_notification(
                msg,
                principal_key=pk,
                sub=sub,
                root_jti=root_jti,
                revocation_store=rev_store,
                extra_credentials=stream_credentials,
            )
        except (SkillIntegrityError, TaskSecurityError, ValueError) as exc:
            raise SSEPolicyBlockError(str(exc)) from exc

    if has_result or has_error:
        req_id = msg.get("id")
        if not _is_valid_rpc_id(req_id):
            raise SSEInspectionError("Upstream response contains invalid or missing JSON-RPC id")
        key = _request_key(req_id)
        if not (allow_resume and not session.is_modern) and (
            dispatch is None or key != _request_key(dispatch.req_id)
        ):
            raise SSEInspectionError("Upstream JSON-RPC response id does not match the POST dispatch")
        pending = session.pop_pending(key, expected=dispatch)
        if pending is None:
            raise SSEInspectionError("Unmatched or duplicate upstream JSON-RPC response id")

        try:
            if has_result:
                result = msg["result"]
                rev_store = sessions.revocation_store if sessions is not None else None
                if pending.method == "tasks/get":
                    if pending.task_binding is None:
                        raise SSEInspectionError("Missing task binding for tasks/get response")
                    try:
                        inspected_task = session.engine.record_task_get_result(
                            pending.task_binding,
                            result,
                            delegation=pending.delegation,
                            extra_credentials=pending.extra_credentials,
                            expected_seq=pending.task_binding_seq,
                            revocation_store=rev_store,
                        )
                    except (SkillIntegrityError, TaskSecurityError, ValueError) as exc:
                        raise SSEPolicyBlockError(str(exc), req_id=req_id) from exc
                    msg = {**msg, "result": inspected_task}
                elif pending.method == "tasks/list":
                    try:
                        filtered_tasks = session.engine.filter_tasks_list_result(
                            result,
                            delegation=pending.delegation,
                            principal_key=pending.principal_key,
                            revocation_store=rev_store,
                            extra_credentials=pending.extra_credentials,
                        )
                    except (TaskSecurityError, ValueError) as exc:
                        raise SSEInspectionError(str(exc)) from exc
                    msg = {**msg, "result": filtered_tasks}
                elif pending.method == "tasks/cancel":
                    if pending.task_binding is None:
                        raise SSEInspectionError("Missing task binding for tasks/cancel response")
                    try:
                        inspected_cancel = session.engine.record_task_cancel_result(
                            pending.task_binding,
                            result,
                            delegation=pending.delegation,
                            extra_credentials=pending.extra_credentials,
                            expected_seq=pending.task_binding_seq,
                            revocation_store=rev_store,
                        )
                    except (TaskSecurityError, ValueError) as exc:
                        raise SSEPolicyBlockError(str(exc), req_id=req_id) from exc
                    msg = {**msg, "result": inspected_cancel}
                elif pending.method == "tasks/update":
                    if pending.task_binding is None:
                        raise SSEInspectionError("Missing task binding for tasks/update response")
                    if isinstance(result, Mapping) and (
                        "status" in result
                        or "resultType" in result
                        or "task" in result
                        or "inputRequests" in result
                    ):
                        try:
                            inspected_upd = session.engine.record_task_get_result(
                                pending.task_binding,
                                result,
                                delegation=pending.delegation,
                                extra_credentials=pending.extra_credentials,
                                expected_seq=pending.task_binding_seq,
                                revocation_store=rev_store,
                            )
                        except (SkillIntegrityError, TaskSecurityError, ValueError) as exc:
                            raise SSEPolicyBlockError(str(exc), req_id=req_id) from exc
                        msg = {**msg, "result": inspected_upd}
                    elif pending.task_binding_seq is not None and not session.engine.task_registry.has_matching_binding(
                        pending.task_binding.task_id,
                        pending.task_binding_seq,
                        revocation_store=rev_store,
                    ):
                        raise SSEPolicyBlockError(
                            "Stale, cancelled, revoked, or expired task binding for tasks/update",
                            req_id=req_id,
                        )
                else:
                    if isinstance(result, dict):
                        raw_result_type = result.get("resultType")
                        if raw_result_type is not None and not isinstance(raw_result_type, str):
                            raise SSEInspectionError("Invalid resultType in upstream result")
                        result_type = raw_result_type if raw_result_type is not None else "complete"
                        if result_type == "input_required":
                            if pending.method not in _MRTR_SUPPORTED_METHODS:
                                raise SSEInspectionError(
                                    f"Unsupported method {pending.method!r} returned resultType 'input_required'"
                                )
                            input_reqs = result.get("inputRequests")
                            req_state = result.get("requestState")
                            if input_reqs is None and req_state is None:
                                raise SSEInspectionError("input_required result must carry inputRequests or requestState")
                            if input_reqs is not None and not isinstance(input_reqs, dict):
                                raise SSEInspectionError("Malformed inputRequests in input_required result")
                            if req_state is not None and not isinstance(req_state, str):
                                raise SSEInspectionError("Malformed requestState in input_required result")
                            if (
                                req_state is not None
                                and (session.engine.credentials or pending.extra_credentials)
                                and session.engine.redact_payload(req_state, extra_credentials=pending.extra_credentials) != req_state
                            ):
                                raise SSEInspectionError(
                                    "Upstream requestState contains protected credential material"
                                )
                            try:
                                inspected_mrtr = session.engine.record_input_required_result(
                                    pending.method,
                                    pending.call,
                                    result,
                                    delegation=pending.delegation,
                                    extra_credentials=pending.extra_credentials,
                                )
                            except ValueError as exc:
                                raise SSEInspectionError(str(exc)) from exc
                            msg = {**msg, "result": inspected_mrtr}
                            pending.reviewed_ingress_in_flight = False
                            return session.engine.redact_payload(msg, extra_credentials=pending.extra_credentials)

                    if pending.method == "resources/directory/read" and session.engine.is_task_shaped_payload(result):
                        raise SSEPolicyBlockError(
                            "Unsupported method 'resources/directory/read' returned task-shaped payload",
                            req_id=req_id,
                        )

                    is_task_resp = False
                    if pending.method in ("tools/call", "prompts/get", "resources/read"):
                        is_task_resp, _task_info = session.engine.extract_task_creation_info(result)
                    if is_task_resp:
                        tool_name = (
                            pending.call.name
                            if pending.call is not None
                            else (pending.target_name or pending.method)
                        )
                        if pending.call is not None:
                            tool_args = (
                                pending.original_tool_args if pending.original_tool_args is not None else pending.call.args
                            )
                        elif pending.method in ("resources/read", "resources/directory/read") and pending.target_name:
                            tool_args = {"uri": pending.target_name}
                        else:
                            tool_args = {}
                        pk = pending.principal_key or session.effective_task_identity(pending.delegation)[0]
                        try:
                            _bound_task, canonical_task_env = session.engine.bind_task_result(
                                method=pending.method,
                                tool_name=tool_name,
                                args=tool_args,
                                request_id=pending.req_id if pending.req_id is not None else req_id,
                                result=result,
                                delegation=pending.delegation,
                                principal_key=pk,
                                session_id=session.proxy_session_id,
                                extra_credentials=pending.extra_credentials,
                                return_envelope=True,
                            )
                        except (TaskSecurityError, ValueError) as exc:
                            raise SSEPolicyBlockError(str(exc), req_id=req_id) from exc
                        msg = {**msg, "result": canonical_task_env}
                        pending.reviewed_ingress_in_flight = False
                        return session.engine.redact_payload(msg, extra_credentials=pending.extra_credentials)

                    if pending.method == "tools/list":
                        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                            raise SSEInspectionError("Malformed upstream tools/list result")
                        if session.engine.behavior_activation is not None and result.get("resultType") not in (None, "complete"):
                            raise SSEInspectionError("Incomplete upstream tools/list result")
                        next_cursor = result.get("nextCursor")
                        if next_cursor is not None and not isinstance(next_cursor, str):
                            raise SSEInspectionError("Invalid nextCursor in upstream tools/list result")
                        ttl_ms, cache_scope = _validate_caching_metadata(result)
                        try:
                            inspected_tools = session.engine.process_tools_list_page(
                                result["tools"],
                                cursor=pending.cursor,
                                next_cursor=next_cursor,
                                emit_audit=True,
                                ttl_ms=ttl_ms,
                                cache_scope=cache_scope,
                                expected_generations=pending.expected_generations,
                            )
                        except ValueError as exc:
                            raise SSEInspectionError(str(exc)) from exc
                        updated_result = dict(result)
                        updated_result["tools"] = inspected_tools
                        msg = {**msg, "result": updated_result}
                    elif pending.method == "skills/list":
                        if not isinstance(result, dict) or not isinstance(result.get("skills"), list):
                            raise SSEInspectionError("Malformed upstream skills/list result")
                        next_cursor = result.get("nextCursor")
                        if next_cursor is not None and not isinstance(next_cursor, str):
                            raise SSEInspectionError("Invalid nextCursor in upstream skills/list result")
                        ttl_ms, cache_scope = _validate_caching_metadata(result)
                        try:
                            inspected_skills = session.engine.process_skills_list_page(
                                result["skills"],
                                cursor=pending.cursor,
                                next_cursor=next_cursor,
                                emit_audit=True,
                                ttl_ms=ttl_ms,
                                cache_scope=cache_scope,
                                expected_generations=pending.expected_generations,
                                extra_credentials=pending.extra_credentials,
                            )
                        except SkillIntegrityError as exc:
                            raise SSEPolicyBlockError(str(exc), req_id=req_id) from exc
                        except ValueError as exc:
                            raise SSEInspectionError(str(exc)) from exc
                        updated_result = dict(result)
                        updated_result["skills"] = inspected_skills
                        msg = {**msg, "result": updated_result}
                    elif pending.method == "skills/get":
                        try:
                            inspected_skill = session.engine.process_skills_get_result(
                                pending.target_name,
                                result,
                                delegation=pending.delegation,
                                extra_credentials=pending.extra_credentials,
                            )
                        except SkillIntegrityError as exc:
                            raise SSEPolicyBlockError(str(exc), req_id=req_id) from exc
                        msg = {**msg, "result": inspected_skill}
                    elif pending.method in ("resources/read", "resources/directory/read") and pending.skill_pinned is not None:
                        assert pending.target_name is not None
                        try:
                            inspected_skill_res = session.engine.record_skill_read_result(
                                pending.target_name,
                                result,
                                is_directory=(pending.method == "resources/directory/read"),
                                pinned_skill=pending.skill_pinned,
                                pinned_entry=pending.skill_file_entry,
                                expected_catalog=pending.skill_catalog_ref,
                                expected_generation=pending.skill_generation,
                                delegation=pending.delegation,
                                extra_credentials=pending.extra_credentials,
                            )
                        except (SkillIntegrityError, ValueError) as exc:
                            raise SSEPolicyBlockError(str(exc), req_id=req_id) from exc
                        msg = {**msg, "result": inspected_skill_res}
                    elif pending.method == "tools/call":
                        if pending.call is None:
                            raise SSEInspectionError("Missing call context for tools/call response")
                        try:
                            if pending.reviewed_ingress_in_flight:
                                CallToolResult.model_validate(result, strict=True)
                            inspected_result = session.engine.record_tool_result(
                                pending.call,
                                result,
                                delegation=pending.delegation,
                                extra_credentials=pending.extra_credentials,
                            )
                        except ValueError as exc:
                            raise SSEInspectionError(str(exc)) from exc
                        msg = {**msg, "result": inspected_result}
                        pending.reviewed_ingress_in_flight = False
                    elif pending.method == "server/discover":
                        if not isinstance(result, dict):
                            raise SSEInspectionError("Malformed upstream server/discover result")
                        _validate_caching_metadata(result)
                        supported_vers = result.get("supportedVersions")
                        if supported_vers is not None and (
                            not isinstance(supported_vers, list)
                            or not all(isinstance(v, str) for v in supported_vers)
                        ):
                            raise SSEInspectionError("Malformed supportedVersions in upstream server/discover result")

            return session.engine.redact_payload(msg, extra_credentials=pending.extra_credentials)
        finally:
            if pending.reviewed_ingress_in_flight:
                session.engine.reviewed_inspection_uncertain = True
            if pending.ingress_lease is not None:
                session.stage_completed_lease(pending.ingress_lease)

    return session.engine.redact_payload(msg)


def _inspect_upstream_payload(
    payload: Any,
    session: SessionState,
    *,
    dispatch: PendingRequest | None = None,
    allow_resume: bool = False,
    sessions: SessionManager | None = None,
    stream_identity: tuple[str, str | None, str | None] | None = None,
    stream_credentials: frozenset[str] = frozenset(),
) -> Any:
    if isinstance(payload, list):
        if not payload:
            raise SSEInspectionError("Upstream returned an empty JSON-RPC batch")
        out: list[Any] = []
        for item in payload:
            inspected = _inspect_upstream_jsonrpc_item(
                item,
                session,
                dispatch=dispatch,
                allow_resume=allow_resume,
                sessions=sessions,
                stream_identity=stream_identity,
                stream_credentials=stream_credentials,
            )
            if inspected is not None:
                out.append(inspected)
        return out or None
    return _inspect_upstream_jsonrpc_item(
        payload,
        session,
        dispatch=dispatch,
        allow_resume=allow_resume,
        sessions=sessions,
        stream_identity=stream_identity,
        stream_credentials=stream_credentials,
    )


@dataclass
class _SSEFrame:
    event: str | None = None
    event_id: str | None = None
    retry: str | None = None
    data_lines: list[str] = field(default_factory=list)


def _render_inspected_sse_frame(
    frame: _SSEFrame,
    session: SessionState,
    *,
    dispatch: PendingRequest | None = None,
    allow_resume: bool = False,
    sessions: SessionManager | None = None,
    stream_identity: tuple[str, str | None, str | None] | None = None,
    stream_credentials: frozenset[str] = frozenset(),
) -> bytes | None:
    """Inspect a parsed SSE frame's JSON-RPC data and re-serialize safely."""
    if not frame.data_lines:
        return None
    raw_data = "\n".join(frame.data_lines)
    if not raw_data.strip():
        return None
    parsed = _strict_json_loads(raw_data.encode("utf-8"))
    inspected = _inspect_upstream_payload(
        parsed,
        session,
        dispatch=dispatch,
        allow_resume=allow_resume,
        sessions=sessions,
        stream_identity=stream_identity,
        stream_credentials=stream_credentials,
    )
    if inspected is None:
        return None
    serialized = json.dumps(inspected, ensure_ascii=False, allow_nan=False)

    parts: list[str] = []
    if frame.event_id is not None:
        safe_id = str(session.engine.redact_payload(frame.event_id)).replace("\r", "").replace("\n", "")
        parts.append(f"id: {safe_id}")
    if frame.event is not None:
        safe_event = str(session.engine.redact_payload(frame.event)).replace("\r", "").replace("\n", "")
        parts.append(f"event: {safe_event}")
    if frame.retry is not None and _ASCII_DIGITS_RE.fullmatch(frame.retry):
        parts.append(f"retry: {frame.retry}")
    parts.append(f"data: {serialized}")
    return ("\n".join(parts) + "\n\n").encode("utf-8")


async def _iter_bounded_sse_frames(
    byte_iter: AsyncIterator[bytes],
    max_frame_bytes: int,
    *,
    deadline: float | None = None,
    max_comment_bytes: int | None = None,
) -> AsyncIterator[_SSEFrame]:
    """Incrementally parse CR/LF/CRLF SSE lines with strict per-line, per-frame, comment, and deadline caps.

    Incomplete trailing events at EOF without a terminating blank line are discarded.
    """
    line_buf = bytearray()
    frame = _SSEFrame()
    frame_bytes = 0
    has_frame_content = False
    pending_cr = False
    consecutive_comment_bytes = 0
    comment_cap = max_comment_bytes if max_comment_bytes is not None else max_frame_bytes * 8

    def _consume_line(raw_line: bytes) -> _SSEFrame | None:
        nonlocal frame, frame_bytes, has_frame_content, consecutive_comment_bytes
        if not raw_line:
            if has_frame_content:
                completed = frame
                frame = _SSEFrame()
                frame_bytes = 0
                has_frame_content = False
                consecutive_comment_bytes = 0
                return completed
            frame_bytes = 0
            return None

        try:
            text = raw_line.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SSEInspectionError("SSE frame contains invalid UTF-8") from exc

        if text.startswith(":"):
            consecutive_comment_bytes += len(raw_line) + 1
            if consecutive_comment_bytes > comment_cap:
                raise SSEInspectionError("Upstream SSE comment stream exceeded maximum buffer size")
            frame_bytes = max(0, frame_bytes - len(raw_line) - 1)
            return None
        has_frame_content = True
        if ":" in text:
            field_name, value = text.split(":", 1)
            if value.startswith(" "):
                value = value[1:]
        else:
            field_name, value = text, ""

        if field_name == "event":
            frame.event = value
        elif field_name == "data":
            frame.data_lines.append(value)
        elif field_name == "id" and "\x00" not in value:
            frame.event_id = value
        elif field_name == "retry":
            frame.retry = value
        return None

    async for chunk in byte_iter:
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("Upstream SSE stream exceeded deadline")
        if not chunk:
            continue
        pos = 0
        chunk_len = len(chunk)
        if pending_cr:
            pending_cr = False
            if chunk[0] == 10:  # \n following trailing \r
                pos = 1

        while pos < chunk_len:
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("Upstream SSE stream exceeded deadline")
            b = chunk[pos]
            if b == 13 or b == 10:  # \r or \n
                frame_bytes += 1
                if frame_bytes > max_frame_bytes:
                    raise SSEInspectionError("Upstream SSE frame exceeded maximum buffer size")
                completed = _consume_line(bytes(line_buf))
                line_buf.clear()
                if completed is not None:
                    yield completed
                if b == 13:
                    if pos + 1 < chunk_len:
                        if chunk[pos + 1] == 10:
                            pos += 1
                    else:
                        pending_cr = True
                pos += 1
                continue

            next_cr = chunk.find(b"\r", pos)
            next_lf = chunk.find(b"\n", pos)
            if next_cr == -1 and next_lf == -1:
                end = chunk_len
            elif next_cr == -1:
                end = next_lf
            elif next_lf == -1:
                end = next_cr
            else:
                end = min(next_cr, next_lf)

            segment_len = end - pos
            if len(line_buf) + segment_len > max_frame_bytes:
                raise SSEInspectionError("Upstream SSE line exceeded maximum buffer size")
            frame_bytes += segment_len
            if frame_bytes > max_frame_bytes:
                raise SSEInspectionError("Upstream SSE frame exceeded maximum buffer size")
            line_buf.extend(chunk[pos:end])
            pos = end


def _check_security_headers(request: Request, cfg: HttpProxyConfig) -> Response | None:
    """Enforce Origin DNS-rebinding defense and optional constant-time Bearer auth."""
    security_headers = {b"origin", b"authorization", b"mcp-session-id"}
    seen: set[bytes] = set()
    for name, _ in request.scope["headers"]:
        name = name.lower()
        if name in security_headers:
            if name in seen:
                return JSONResponse({"error": f"Duplicate {name.decode('ascii')} header"}, status_code=400)
            seen.add(name)

    origin = request.headers.get("origin")
    if origin is not None and not is_origin_allowed(origin, cfg.allowed_origins):
        return JSONResponse(
            {"error": "Forbidden: Origin not allowed"},
            status_code=403,
        )

    if cfg.proxy_token is not None:
        auth_header = request.headers.get("authorization")
        authorized = False
        if auth_header:
            parts = auth_header.split(" ", 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                candidate = parts[1].strip()
                if hmac.compare_digest(candidate.encode("utf-8"), cfg.proxy_token.encode("utf-8")):
                    authorized = True
        if not authorized:
            return JSONResponse(
                {"error": "Unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
    return None


async def _read_bounded_body(request: Request, max_bytes: int, timeout_s: float) -> bytes:
    """Read raw request body failing closed with 413 if it exceeds max_bytes."""
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            length_val = int(content_length)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length_val < 0:
            raise ValueError("Negative Content-Length header")
        if length_val > max_bytes:
            raise OverflowError("Request body exceeds maximum allowed size")

    chunks = bytearray()
    with anyio.fail_after(timeout_s) as scope:
        async for chunk in request.stream():
            if anyio.current_time() >= scope.deadline:
                raise TimeoutError("Request body read timed out")
            if len(chunks) + len(chunk) > max_bytes:
                raise OverflowError("Request body exceeds maximum allowed size")
            chunks.extend(chunk)
    return bytes(chunks)


def _validate_jsonrpc_message(item: Any) -> tuple[bool, str]:
    if not isinstance(item, dict):
        return False, "JSON-RPC message must be an object"
    if item.get("jsonrpc") != "2.0":
        return False, "jsonrpc version must be '2.0'"

    has_id = "id" in item
    req_id = item.get("id")
    if "method" in item:
        method = item.get("method")
        if not isinstance(method, str) or not method:
            return False, "JSON-RPC method must be a non-empty string"
        if method in (
            "tools/list",
            "tools/call",
            "server/discover",
            "subscriptions/listen",
            "skills/list",
            "skills/get",
            "resources/read",
            "resources/directory/read",
            "tasks/get",
            "tasks/update",
            "tasks/cancel",
            "tasks/list",
        ):
            if not has_id or not _is_valid_rpc_id(req_id):
                return False, f"{method} requires a non-null string or integer JSON-RPC id"
        elif has_id and not _is_valid_rpc_id(req_id):
            return False, "JSON-RPC id must be a string or integer"
        return True, ""

    if "result" in item or "error" in item:
        if not has_id or not _is_valid_rpc_id(req_id):
            return False, "JSON-RPC response requires a string or integer id"
        return True, ""

    return False, "JSON-RPC message missing method or response payload"


def _is_modern_protocol_version(value: Any) -> bool:
    return isinstance(value, str) and bool(_PROTOCOL_VERSION_RE.fullmatch(value)) and value >= MODERN_PROTOCOL_VERSION


def _is_modern_request(request: Request, items: list[dict[str, Any]]) -> bool:
    """Detect whether a POST /mcp request targets Modern (2026-07-28+) or Legacy MCP."""
    for val in request.headers.getlist(MCP_PROTOCOL_VERSION_HEADER):
        if _is_modern_protocol_version(val):
            return True
    for item in items:
        params = item.get("params")
        if isinstance(params, dict):
            meta = params.get("_meta")
            if isinstance(meta, dict) and _is_modern_protocol_version(meta.get(PROTOCOL_VERSION_META_KEY)):
                return True
    return False


def _decode_sep2243_header_value(raw: str) -> tuple[bool, str | None]:
    """Decode plain or ``=?base64?...?=`` SEP-2243 header value, rejecting invalid Base64 and controls."""
    if not isinstance(raw, str) or _CONTROL_CHARS_RE.search(raw):
        return False, None
    if raw.lower().startswith("=?base64?"):
        match = _B64_SENTINEL_RE.fullmatch(raw)
        if match is None:
            return False, None
        payload = match.group("payload")
        try:
            decoded_bytes = base64.b64decode(payload, validate=True)
        except (binascii.Error, ValueError):
            return False, None
        if base64.b64encode(decoded_bytes).decode("ascii") != payload:
            return False, None
        try:
            decoded_text = decoded_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return False, None
        if _CONTROL_CHARS_RE.search(decoded_text):
            return False, None
        return True, decoded_text
    return True, raw


def _render_header_scalar(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if not isinstance(value, (str, int, float)):
        return None
    try:
        return str(value)
    except ValueError:
        return None


def _mcp_param_matches(prop_type: str | None, arg_val: Any, rendered: str, decoded: str) -> bool:
    if (
        prop_type == "integer"
        and not isinstance(arg_val, bool)
        and (isinstance(arg_val, int) or (isinstance(arg_val, float) and arg_val.is_integer()))
        and _CANONICAL_DECIMAL_RE.fullmatch(decoded) is not None
    ):
        whole, _, fraction = decoded.partition(".")
        if fraction and set(fraction) != {"0"}:
            return False
        try:
            return int(whole) == int(arg_val)
        except ValueError:
            return False
    return decoded == rendered


def _value_at_path(arguments: Mapping[str, Any], path: tuple[str, ...]) -> Any:
    node: Any = arguments
    for key in path:
        if not isinstance(node, Mapping):
            return None
        node = node.get(key)
    return node


def _header_mismatch_response(req_id: Any, reason: str) -> JSONResponse:
    return JSONResponse(
        _jsonrpc_error_obj(
            req_id,
            JSONRPC_HEADER_MISMATCH,
            f"HeaderMismatch: {reason}",
            data={"error": "HeaderMismatch", "reason": reason},
        ),
        status_code=400,
    )


@dataclass(frozen=True)
class _ParsedModernHeaders:
    base_headers: dict[str, str]
    raw_param_values: dict[str, str]
    decoded_param_values: dict[str, str]
    param_header_names: dict[str, str]


def _validate_modern_standard_headers(
    request: Request,
    item: dict[str, Any],
) -> tuple[_ParsedModernHeaders | None, JSONResponse | None]:
    """Validate SEP-2243 routing headers, MRTR retry structure, and raw ``Mcp-Param-*`` syntax."""
    req_id = item.get("id")
    method = item.get("method")
    params = item.get("params")

    proto_vals = request.headers.getlist(MCP_PROTOCOL_VERSION_HEADER)
    if len(proto_vals) != 1:
        return None, _header_mismatch_response(req_id, "Missing or duplicate MCP-Protocol-Version header")
    proto_ver = proto_vals[0]
    if _CONTROL_CHARS_RE.search(proto_ver) or not _is_modern_protocol_version(proto_ver):
        return None, _header_mismatch_response(req_id, "Invalid MCP-Protocol-Version header")

    if isinstance(params, Mapping):
        meta = params.get("_meta")
        if isinstance(meta, Mapping) and PROTOCOL_VERSION_META_KEY in meta:
            if meta[PROTOCOL_VERSION_META_KEY] != proto_ver:
                return None, _header_mismatch_response(
                    req_id, "MCP-Protocol-Version does not match params._meta protocolVersion"
                )

    method_vals = request.headers.getlist(MCP_METHOD_HEADER)
    if len(method_vals) != 1:
        return None, _header_mismatch_response(req_id, "Missing or duplicate Mcp-Method header")
    hdr_method = method_vals[0]
    if _CONTROL_CHARS_RE.search(hdr_method) or hdr_method != method:
        return None, _header_mismatch_response(req_id, "Mcp-Method header does not match JSON-RPC method")

    name_vals = request.headers.getlist(MCP_NAME_HEADER)
    if len(name_vals) > 1:
        return None, _header_mismatch_response(req_id, "Duplicate Mcp-Name header")

    validated_headers: dict[str, str] = {
        MCP_PROTOCOL_VERSION_HEADER: proto_ver,
        MCP_METHOD_HEADER: hdr_method,
    }

    name_key = _NAME_BEARING_METHODS.get(method) if isinstance(method, str) else None
    raw_name = name_vals[0] if name_vals else None
    if name_key is not None:
        if raw_name is None:
            return None, _header_mismatch_response(req_id, f"Mcp-Name header is required for {method}")
        ok_name, decoded_name = _decode_sep2243_header_value(raw_name)
        if not ok_name or decoded_name is None:
            return None, _header_mismatch_response(req_id, "Malformed Mcp-Name header")
        expected_name = params.get(name_key) if isinstance(params, Mapping) else None
        if not isinstance(expected_name, str) or not expected_name or decoded_name != expected_name:
            return None, _header_mismatch_response(
                req_id, f"Mcp-Name header does not match params.{name_key}"
            )
        validated_headers[MCP_NAME_HEADER] = raw_name
    elif raw_name is not None:
        ok_name, decoded_name = _decode_sep2243_header_value(raw_name)
        if not ok_name or decoded_name is None:
            return None, _header_mismatch_response(req_id, "Malformed Mcp-Name header")
        opt_key = _OPTIONAL_NAME_BEARING_METHODS.get(method) if isinstance(method, str) else None
        if opt_key is not None:
            expected_opt = params.get(opt_key) if isinstance(params, Mapping) else None
            if not isinstance(expected_opt, str) or not expected_opt or decoded_name != expected_opt:
                return None, _header_mismatch_response(
                    req_id, f"Mcp-Name header does not match params.{opt_key}"
                )
        validated_headers[MCP_NAME_HEADER] = raw_name

    # Validate MRTR retry payload shapes early (fail closed with 400).
    if isinstance(params, Mapping):
        if "inputResponses" in params and params["inputResponses"] is not None:
            if method not in _INPUT_RESPONSES_METHODS:
                return None, JSONResponse(
                    _jsonrpc_error_obj(req_id, -32602, f"inputResponses not supported for method {method!r}"),
                    status_code=400,
                )
            ir = params["inputResponses"]
            if not isinstance(ir, Mapping) or not ir:
                return None, JSONResponse(
                    _jsonrpc_error_obj(req_id, -32602, "params.inputResponses must be a non-empty object"),
                    status_code=400,
                )
            for ir_key, ir_val in ir.items():
                if not isinstance(ir_key, str) or not ir_key or not isinstance(ir_val, Mapping) or not ir_val:
                    return None, JSONResponse(
                        _jsonrpc_error_obj(req_id, -32602, "Each params.inputResponses entry must be a non-empty object"),
                        status_code=400,
                    )
        if "requestState" in params and params["requestState"] is not None:
            if method not in _INPUT_RESPONSES_METHODS or not isinstance(params["requestState"], str):
                return None, JSONResponse(
                    _jsonrpc_error_obj(req_id, -32602, "Invalid params.requestState"),
                    status_code=400,
                )

    # Collect and decode all Mcp-Param-* headers case-insensitively while detecting duplicates.
    raw_param_values: dict[str, str] = {}
    decoded_param_values: dict[str, str] = {}
    param_header_names: dict[str, str] = {}
    for raw_k, raw_v in request.headers.raw:
        k_str = raw_k.decode("latin-1")
        v_str = raw_v.decode("latin-1")
        if k_str.lower().startswith("mcp-param-"):
            suffix = k_str[len("mcp-param-"):]
            suffix_lower = suffix.lower()
            if not suffix or not _HEADER_NAME_RE.fullmatch(suffix):
                return None, _header_mismatch_response(req_id, f"Invalid header name {k_str}")
            if suffix_lower in raw_param_values:
                return None, _header_mismatch_response(req_id, f"Duplicate {k_str} header")
            ok_param, decoded_param = _decode_sep2243_header_value(v_str)
            if not ok_param or decoded_param is None:
                return None, _header_mismatch_response(req_id, f"Malformed {k_str} header")
            raw_param_values[suffix_lower] = v_str
            decoded_param_values[suffix_lower] = decoded_param
            param_header_names[suffix_lower] = suffix

    if method != "tools/call" and raw_param_values:
        return None, _header_mismatch_response(
            req_id, "Mcp-Param-* headers are only valid on tools/call requests"
        )

    return _ParsedModernHeaders(
        base_headers=validated_headers,
        raw_param_values=raw_param_values,
        decoded_param_values=decoded_param_values,
        param_header_names=param_header_names,
    ), None


def _validate_modern_param_headers(
    item: dict[str, Any],
    parsed_headers: _ParsedModernHeaders,
    catalog: SharedCatalogState,
) -> tuple[int, dict[str, str] | None, JSONResponse | None]:
    """Cross-check ``Mcp-Param-*`` headers against pinned schema & body inside ``op_lock``."""
    req_id = item.get("id")
    params = item.get("params")
    tool_name = params.get("name") if isinstance(params, Mapping) else None
    raw_args = params.get("arguments") if isinstance(params, Mapping) else None
    if raw_args is None:
        arguments: dict[str, Any] = {}
    elif isinstance(raw_args, Mapping):
        arguments = dict(raw_args)
    else:
        arguments = {}

    cat_gen, pinned_schema = (
        catalog.get_tool_schema_with_generation(tool_name)
        if isinstance(tool_name, str)
        else (catalog.generation, None)
    )
    annotated = x_mcp_header_map(pinned_schema) if pinned_schema is not None else {}
    checked_param_keys: set[str] = set()
    param_headers: dict[str, str] = {}

    for prop_path, (token, prop_type) in annotated.items():
        key_lower = token.lower()
        checked_param_keys.add(key_lower)
        arg_val = _value_at_path(arguments, prop_path)
        raw_hdr = parsed_headers.raw_param_values.get(key_lower)
        decoded_hdr = parsed_headers.decoded_param_values.get(key_lower)
        header_wire_name = f"{MCP_PARAM_HEADER_PREFIX}{token}"

        if arg_val is None:
            if raw_hdr is not None:
                return cat_gen, None, _header_mismatch_response(
                    req_id, f"{header_wire_name} header present for absent argument"
                )
            continue

        rendered = _render_header_scalar(arg_val)
        if rendered is None or raw_hdr is None or decoded_hdr is None:
            return cat_gen, None, _header_mismatch_response(
                req_id, f"{header_wire_name} header missing or unrenderable for argument"
            )
        if not _mcp_param_matches(prop_type, arg_val, rendered, decoded_hdr):
            return cat_gen, None, _header_mismatch_response(
                req_id, f"{header_wire_name} header value does not match argument"
            )
        param_headers[header_wire_name] = raw_hdr

    # Reject ambiguous case-colliding or ungrounded Mcp-Param-* headers.
    lowered_arg_keys: dict[str, list[str]] = {}
    for k in arguments:
        if isinstance(k, str):
            lowered_arg_keys.setdefault(k.lower(), []).append(k)

    for suffix_lower, decoded_hdr in parsed_headers.decoded_param_values.items():
        if suffix_lower in checked_param_keys:
            continue
        orig_suffix = parsed_headers.param_header_names[suffix_lower]
        candidates = lowered_arg_keys.get(suffix_lower, [])
        if len(candidates) > 1:
            return cat_gen, None, _header_mismatch_response(
                req_id, f"Ambiguous case-colliding body arguments for Mcp-Param-{orig_suffix}"
            )
        if len(candidates) != 1:
            return cat_gen, None, _header_mismatch_response(
                req_id, f"Mcp-Param-{orig_suffix} header does not match any body argument"
            )
        matched_key = candidates[0]
        arg_val = arguments.get(matched_key)
        rendered = _render_header_scalar(arg_val)
        if arg_val is None or rendered is None or decoded_hdr != rendered:
            return cat_gen, None, _header_mismatch_response(
                req_id, f"Mcp-Param-{orig_suffix} header does not match body argument {matched_key!r}"
            )
        param_headers[f"{MCP_PARAM_HEADER_PREFIX}{matched_key}"] = parsed_headers.raw_param_values[suffix_lower]

    return cat_gen, param_headers, None


def _derive_modern_principal_key(
    verified_proxy_token: str | None,
    delegation: VerifiedDelegation | None = None,
) -> str:
    """Derive a principal bucket key strictly from verified identity."""
    if delegation is not None:
        identity_bytes = json.dumps(
            [delegation.sub, delegation.acting_agent, delegation.root_jti],
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return f"deleg:{hashlib.sha256(identity_bytes).hexdigest()}"
    if verified_proxy_token is not None:
        auth_hash = hashlib.sha256(verified_proxy_token.encode("utf-8")).hexdigest()
        return f"auth:{auth_hash}"
    return "anonymous"


def _build_upstream_headers(
    request: Request,
    cfg: HttpProxyConfig,
    session: SessionState,
    *,
    accept: str,
    content_type: str | None = None,
    extra_headers: Mapping[str, str] | None = None,
) -> dict[str, str]:
    headers: dict[str, str] = {
        "Accept": accept,
        "Accept-Encoding": "identity",
    }
    if content_type is not None:
        headers["Content-Type"] = content_type
    if session.is_modern:
        # Modern 2026-07-28: forward validated SEP-2243 headers; never forward Mcp-Session-Id or Last-Event-ID.
        if extra_headers:
            for k, v in extra_headers.items():
                if k.lower() not in _STRIPPED_DELEGATION_HEADERS:
                    headers[k] = v
    else:
        proto_ver = request.headers.get(MCP_PROTOCOL_VERSION_HEADER)
        if proto_ver and not _CONTROL_CHARS_RE.search(proto_ver):
            headers[MCP_PROTOCOL_VERSION_HEADER] = proto_ver
        last_event_id = request.headers.get(LAST_EVENT_ID_HEADER)
        if last_event_id and not _CONTROL_CHARS_RE.search(last_event_id):
            headers[LAST_EVENT_ID_HEADER] = last_event_id
        if session.upstream_session_id:
            headers[MCP_SESSION_ID_HEADER] = session.upstream_session_id
    # Operator-configured upstream headers take precedence; never inherit client Authorization, Cookie, or Mora delegation.
    for k, v in cfg.upstream_headers.items():
        if k.lower() not in _STRIPPED_DELEGATION_HEADERS:
            headers[k] = v
    return headers


def _check_upstream_content_encoding(upstream_resp: httpx.Response) -> bool:
    """Return True if upstream response Content-Encoding is safe (empty or identity)."""
    ce = (upstream_resp.headers.get("content-encoding") or "").strip().lower()
    return ce in ("", "identity")


def _strip_delegation_meta_from_container(container: Any) -> None:
    if isinstance(container, dict):
        meta = container.get("_meta")
        if isinstance(meta, dict):
            for key in [k for k in meta if isinstance(k, str) and k.startswith(_DELEGATION_META_PREFIX)]:
                del meta[key]


def _strip_reserved_delegation_meta(item: dict[str, Any]) -> None:
    """Remove all reserved ``io.mora/delegation*`` keys from every protocol metadata container."""
    _strip_delegation_meta_from_container(item)
    _strip_delegation_meta_from_container(item.get("params"))
    _strip_delegation_meta_from_container(item.get("result"))


def create_http_proxy_app(cfg: HttpProxyConfig) -> Starlette:
    """Create the ASGI Starlette app for the Mora Streamable HTTP / SSE proxy."""
    credentials = cfg.protected_credentials()

    audit_writer = cfg.audit_writer
    if audit_writer is None and cfg.audit_chain and cfg.events_path is not None:
        audit_writer = AuditChainWriter(cfg.events_path)
    writer_closed = False

    def _close_audit_writer_sync() -> None:
        nonlocal writer_closed
        if audit_writer is not None and not writer_closed:
            writer_closed = True
            audit_writer.close()

    sessions = SessionManager(cfg, audit_writer=audit_writer, credentials=credentials)

    owns_client = cfg.http_client is None
    timeout = httpx.Timeout(
        connect=cfg.connect_timeout_s,
        read=cfg.read_timeout_s,
        write=cfg.connect_timeout_s,
        pool=cfg.connect_timeout_s,
    )
    client = cfg.http_client or httpx.AsyncClient(
        follow_redirects=False,
        trust_env=False,
        cookies=_NoOpCookies(),
        timeout=timeout,
    )

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        sessions.acquire_watcher(lifespan=True)
        try:
            yield
        finally:
            await sessions.release_watcher(lifespan=True)
            sessions.cancel_all_active_scopes()
            if owns_client:
                await client.aclose()
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(_close_audit_writer_sync)

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    async def _forward_single_upstream(
        request: Request,
        session: SessionState,
        upstream_request: httpx.Request,
        dispatch: PendingRequest | None,
        *,
        batch: _LegacyBatchResponses | None,
        release_lock_on_return: bool,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: frozenset[str] = frozenset(),
        on_stream_close: Any | None = None,
        stream_identity: tuple[str, str | None, str | None] | None = None,
    ) -> Response | None:
        """Forward one validated JSON-RPC message upstream and inspect the response."""
        resp_headers = {} if session.is_modern else {MCP_SESSION_ID_HEADER: session.proxy_session_id}
        assert cfg.request_timeout_s is not None
        stream_creds = _extract_stream_credentials(request, extra_credentials)

        try:
            with anyio.fail_after(cfg.request_timeout_s):
                if dispatch is not None and dispatch.call_catalog is not None and dispatch.call is not None:
                    dispatch.reviewed_ingress_in_flight = session.engine.is_ingress_capable_tool(dispatch.call.name)
                upstream_resp = await client.send(upstream_request, stream=True, follow_redirects=False)
        except TimeoutError:
            return JSONResponse({"error": "upstream_timeout"}, status_code=504, headers=resp_headers)
        except httpx.HTTPError as exc:
            safe_err = redact_diagnostics(str(exc), credentials)
            log.warning("Upstream POST failed: %s", safe_err)
            return JSONResponse(
                _jsonrpc_error_obj(None, -32000, f"Upstream request failed: {safe_err}"),
                status_code=502,
                headers=resp_headers,
            )

        cleanup_needed = True
        resume_on_close = False
        try:
            client.cookies.clear()
            if 300 <= upstream_resp.status_code < 400:
                return JSONResponse(
                    {"error": "upstream_error", "upstream_status": upstream_resp.status_code},
                    status_code=502,
                    headers=resp_headers,
                )

            if upstream_resp.status_code >= 400:
                if (
                    upstream_resp.status_code == 404 and session.upstream_session_id is not None
                    and session.engine.behavior_activation is not None
                ):
                    session.engine.on_tools_list_changed()
                return JSONResponse(
                    {"error": "upstream_error", "upstream_status": upstream_resp.status_code},
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                )

            if not _check_upstream_content_encoding(upstream_resp):
                return JSONResponse(
                    {"error": "upstream_error", "reason": "Unsupported upstream Content-Encoding"},
                    status_code=502,
                    headers=resp_headers,
                )

            if not session.is_modern:
                upstream_sid = upstream_resp.headers.get(MCP_SESSION_ID_HEADER)
                if upstream_sid and _is_valid_session_id(upstream_sid):
                    if (
                        session.engine.behavior_activation is not None
                        and session.upstream_session_id not in (None, upstream_sid)
                    ):
                        session.engine.on_tools_list_changed()
                    session.upstream_session_id = upstream_sid

            content_type = (upstream_resp.headers.get("content-type") or "").split(";", 1)[0].strip().lower()

            if upstream_resp.status_code in (202, 204):
                return Response(status_code=upstream_resp.status_code, headers=resp_headers)

            if content_type == "text/event-stream":
                # If the downstream caller disconnects while we are still reading the
                # first SSE frame, the authorized Legacy GET may resume this dispatch.
                resume_on_close = batch is None and not session.is_modern and dispatch is not None
                stream_limit_s = cfg.stream_timeout_s
                if delegation is not None:
                    stream_limit_s = min(stream_limit_s, max(0.0, float(delegation.expires_at) - time.time()))
                elif session.pinned_is_delegated and session.pinned_exp > 0:
                    stream_limit_s = min(stream_limit_s, max(0.0, float(session.pinned_exp) - time.time()))
                deadline = time.monotonic() + stream_limit_s
                frame_iter = _iter_bounded_sse_frames(
                    upstream_resp.aiter_bytes(),
                    cfg.max_sse_frame_bytes,
                    deadline=deadline,
                ).__aiter__()

                if batch is not None:
                    try:
                        while True:
                            batch.check_deadline()
                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                raise TimeoutError("Upstream SSE stream exceeded deadline")
                            with anyio.fail_after(remaining):
                                frame = await frame_iter.__anext__()
                            if not frame.data_lines:
                                continue
                            raw_data = "\n".join(frame.data_lines)
                            if not raw_data.strip():
                                continue
                            parsed_evt = _strict_json_loads(raw_data.encode("utf-8"))
                            inspected_evt = _inspect_upstream_payload(
                                parsed_evt,
                                session,
                                sessions=sessions,
                                dispatch=dispatch,
                                stream_identity=stream_identity,
                                stream_credentials=stream_creds,
                            )
                            await session.flush_completed_leases()
                            batch.add(inspected_evt)
                    except StopAsyncIteration:
                        pass
                    except TimeoutError:
                        resume_on_close = False
                        return JSONResponse({"error": "upstream_timeout"}, status_code=504, headers=resp_headers)
                    except (SSEInspectionError, ValueError, httpx.HTTPError) as exc:
                        resume_on_close = isinstance(exc, _InvalidUpstreamVariant)
                        safe_err = redact_diagnostics(str(exc), credentials)
                        return JSONResponse(
                            _jsonrpc_error_obj(None, -32000, f"Upstream SSE error: {safe_err}"),
                            status_code=502,
                            headers=resp_headers,
                        )
                    finally:
                        await session.flush_completed_leases()
                    resume_on_close = dispatch is not None
                    return None

                initial_chunks: list[bytes] = []
                try:
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError("Upstream SSE stream exceeded deadline")
                        with anyio.fail_after(remaining):
                            first_frame = await frame_iter.__anext__()
                        rendered = _render_inspected_sse_frame(
                            first_frame,
                            session,
                            sessions=sessions,
                            dispatch=dispatch,
                            stream_identity=stream_identity,
                            stream_credentials=stream_creds,
                        )
                        await session.flush_completed_leases()
                        if rendered is not None:
                            initial_chunks.append(rendered)
                            break
                except StopAsyncIteration:
                    pass
                except TimeoutError:
                    resume_on_close = False
                    return JSONResponse({"error": "upstream_timeout"}, status_code=504, headers=resp_headers)
                except (SSEInspectionError, ValueError, httpx.HTTPError) as exc:
                    resume_on_close = not session.is_modern and isinstance(exc, _InvalidUpstreamVariant)
                    safe_err = redact_diagnostics(str(exc), credentials)
                    log.warning("Upstream SSE inspection failed closed: %s", safe_err)
                    return JSONResponse(
                        _jsonrpc_error_obj(None, -32000, f"Upstream SSE error: {safe_err}"),
                        status_code=502,
                        headers=resp_headers,
                    )

                stream_scope = anyio.CancelScope()
                active_jtis = delegation.jtis if delegation is not None else session.pinned_jtis
                sessions.acquire_watcher()
                watcher_acquired = True
                stream_finalized = False

                async def _finalize_stream_once() -> None:
                    nonlocal stream_finalized, watcher_acquired
                    if stream_finalized:
                        return
                    stream_finalized = True
                    with anyio.CancelScope(shield=True):
                        if dispatch is not None:
                            if session.is_modern:
                                session.discard_pending(dispatch)
                            else:
                                session.retain_pending_for_resume(dispatch, cfg.session_ttl_s)
                        try:
                            with anyio.move_on_after(cfg.request_timeout_s):
                                await upstream_resp.aclose()
                        except Exception as exc:
                            log.warning(
                                "Upstream SSE stream close error: %s",
                                redact_diagnostics(str(exc), credentials),
                            )
                        finally:
                            try:
                                await session.flush_completed_leases()
                            except Exception:
                                pass
                            session.exit_scope(stream_scope)
                            if watcher_acquired:
                                watcher_acquired = False
                                try:
                                    await sessions.release_watcher()
                                except Exception:
                                    pass
                            if release_lock_on_return and session.op_lock.locked():
                                session.op_lock.release()
                            if on_stream_close is not None:
                                res = on_stream_close()
                                if inspect.isawaitable(res):
                                    await res

                async def sse_generator() -> AsyncIterator[bytes]:
                    try:
                        with stream_scope:
                            session.enter_scope(stream_scope, bound_jtis=active_jtis)
                            for chunk in initial_chunks:
                                if sessions.is_session_revoked(session) or (
                                    active_jtis and sessions.are_jtis_revoked(active_jtis)
                                ):
                                    raise SSEInspectionError("Delegation token revoked mid-stream")
                                yield chunk
                            while True:
                                if sessions.is_session_revoked(session) or (
                                    active_jtis and sessions.are_jtis_revoked(active_jtis)
                                ):
                                    raise SSEInspectionError("Delegation token revoked mid-stream")
                                remaining = deadline - time.monotonic()
                                if remaining <= 0:
                                    raise TimeoutError("Upstream SSE stream exceeded deadline")
                                with anyio.fail_after(remaining):
                                    try:
                                        frame = await frame_iter.__anext__()
                                    except StopAsyncIteration:
                                        break
                                if sessions.is_session_revoked(session) or (
                                    active_jtis and sessions.are_jtis_revoked(active_jtis)
                                ):
                                    raise SSEInspectionError("Delegation token revoked mid-stream")
                                rendered_chunk = _render_inspected_sse_frame(
                                    frame,
                                    session,
                                    sessions=sessions,
                                    dispatch=dispatch,
                                    stream_identity=stream_identity,
                                    stream_credentials=stream_creds,
                                )
                                await session.flush_completed_leases()
                                if rendered_chunk is not None:
                                    yield rendered_chunk
                        if stream_scope.cancel_called and (
                            sessions.is_session_revoked(session)
                            or (active_jtis and sessions.are_jtis_revoked(active_jtis))
                        ):
                            err_event = _jsonrpc_error_obj(None, -32000, "Delegation token revoked mid-stream")
                            yield f"event: error\ndata: {json.dumps(err_event, ensure_ascii=False)}\n\n".encode("utf-8")
                    except TimeoutError:
                        err_event = _jsonrpc_error_obj(None, -32000, "Upstream SSE stream timed out")
                        yield f"event: error\ndata: {json.dumps(err_event, ensure_ascii=False)}\n\n".encode("utf-8")
                    except (SSEInspectionError, ValueError, httpx.HTTPError) as exc:
                        safe_err = redact_diagnostics(str(exc), credentials)
                        log.warning("Upstream SSE stream failed closed mid-stream: %s", safe_err)
                        err_event = _jsonrpc_error_obj(None, -32000, f"SSE stream failed closed: {safe_err}")
                        yield f"event: error\ndata: {json.dumps(err_event, ensure_ascii=False)}\n\n".encode("utf-8")
                    finally:
                        await _finalize_stream_once()

                cleanup_needed = False
                return _ManagedStreamingResponse(
                    sse_generator(),
                    on_finalize=_finalize_stream_once,
                    status_code=upstream_resp.status_code,
                    media_type="text/event-stream",
                    headers=resp_headers,
                )

            # Non-SSE JSON response under absolute request deadline.
            raw_resp = bytearray()
            try:
                with anyio.fail_after(cfg.request_timeout_s):
                    async for chunk in upstream_resp.aiter_bytes():
                        if batch is not None:
                            batch.check_deadline()
                        raw_resp.extend(chunk)
                        if len(raw_resp) > MAX_UPSTREAM_JSON_BYTES:
                            return JSONResponse(
                                _jsonrpc_error_obj(None, -32000, "Upstream JSON response exceeds maximum allowed size"),
                                status_code=502,
                                headers=resp_headers,
                            )
            except TimeoutError:
                return JSONResponse({"error": "upstream_timeout"}, status_code=504, headers=resp_headers)
            except httpx.HTTPError as exc:
                safe_err = redact_diagnostics(str(exc), credentials)
                return JSONResponse(
                    _jsonrpc_error_obj(None, -32000, f"Upstream read failed: {safe_err}"),
                    status_code=502,
                    headers=resp_headers,
                )

            try:
                resp_json = _strict_json_loads(bytes(raw_resp))
                inspected = _inspect_upstream_payload(
                    resp_json,
                    session,
                    sessions=sessions,
                    dispatch=dispatch,
                    stream_identity=stream_identity,
                    stream_credentials=stream_creds,
                )
            except SSEPolicyBlockError as exc:
                safe_err = redact_diagnostics(str(exc), credentials | extra_credentials)
                return JSONResponse(
                    _jsonrpc_error_obj(
                        exc.req_id,
                        -32003,
                        safe_err,
                        data={"action": "block", "detector": "policy", "reason": safe_err},
                    ),
                    status_code=502,
                    headers=resp_headers,
                )
            except (SSEInspectionError, ValueError) as exc:
                resume_on_close = not session.is_modern and isinstance(exc, _InvalidUpstreamVariant)
                safe_err = redact_diagnostics(str(exc), credentials | extra_credentials)
                return JSONResponse(
                    _jsonrpc_error_obj(None, -32000, f"Upstream inspection failed: {safe_err}"),
                    status_code=502,
                    headers=resp_headers,
                )
            finally:
                await session.flush_completed_leases()

            if batch is None:
                return JSONResponse(
                    session.engine.redact_payload(inspected, extra_credentials=extra_credentials),
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                )
            batch.add(inspected)
            return None
        finally:
            if cleanup_needed:
                if resume_on_close and dispatch is not None:
                    session.retain_pending_for_resume(dispatch, cfg.session_ttl_s)
                close_timeout = cfg.request_timeout_s if batch is None else batch.remaining()
                with anyio.move_on_after(close_timeout, shield=True):
                    try:
                        await upstream_resp.aclose()
                    except Exception as exc:
                        log.warning(
                            "Upstream POST stream cleanup error: %s",
                            redact_diagnostics(str(exc), credentials),
                        )

    def _blocked_rpc_error(
        session: SessionState,
        req_id: Any,
        verdict: Verdict,
        *,
        extra_credentials: frozenset[str] = frozenset(),
    ) -> dict[str, Any]:
        safe_reason = session.engine.redact_payload(verdict.reason, extra_credentials=extra_credentials)
        return _jsonrpc_error_obj(
            req_id,
            -32003,
            f"Error: tool call blocked by security policy ({verdict.detector}: {safe_reason})",
            data={
                "action": verdict.action,
                "detector": verdict.detector,
                "reason": safe_reason,
            },
        )

    def _item_requires_delegation_budget(item: Mapping[str, Any]) -> bool:
        """Return True when dispatching ``item`` must consume a delegation max_calls slot."""
        method = item.get("method")
        if method == "tools/call":
            return True
        if method in ("prompts/get", "resources/read", "tasks/update"):
            params = item.get("params")
            if isinstance(params, Mapping) and isinstance(params.get("inputResponses"), Mapping):
                return True
        return False

    def _budget_audit_label(item: Mapping[str, Any]) -> str:
        """Extract the target tool/prompt/resource label for dispatch-time budget audits."""
        method = str(item.get("method") or "unknown")
        params = item.get("params")
        if isinstance(params, Mapping):
            if method in ("tools/call", "prompts/get") and isinstance(params.get("name"), str) and params["name"]:
                return params["name"]
            if method == "resources/read" and isinstance(params.get("uri"), str) and params["uri"]:
                return params["uri"]
            if method == "tasks/update" and isinstance(params.get("taskId"), str):
                binding = sessions.task_registry._tasks.get(params["taskId"])
                if binding is not None and binding.origin_tool_name:
                    return binding.origin_tool_name
        return method

    def _prepare_item(
        session: SessionState,
        item: dict[str, Any],
        *,
        expected_catalog: SharedCatalogState | None = None,
        expected_generation: int | None = None,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: frozenset[str] = frozenset(),
    ) -> tuple[dict[str, Any] | None, int, tuple[str, str | int] | None]:
        """Run Stage 0A/0B/1A/1B/2 pre-forwarding checks for one validated JSON-RPC item."""
        method = item.get("method")
        req_id = item.get("id")
        has_id = "id" in item and req_id is not None
        pending_key = _request_key(req_id) if has_id else None
        eff_pk, _eff_sub, _eff_root = session.effective_task_identity(delegation)

        if method == "notifications/cancelled":
            params = item.get("params")
            cancel_verdict = session.engine.check_deprecated_cancelled(
                params if isinstance(params, Mapping) else None,
                delegation=delegation,
                principal_key=eff_pk,
                session_id=session.proxy_session_id,
                extra_credentials=extra_credentials,
            )
            if cancel_verdict is not None:
                return _blocked_rpc_error(
                    session, req_id, cancel_verdict, extra_credentials=extra_credentials
                ), 400, None

        if method == "tools/call":
            params = item.get("params")
            if not isinstance(params, dict) or not isinstance(params.get("name"), str) or not params.get("name"):
                return _jsonrpc_error_obj(req_id, -32602, "Invalid params for tools/call"), 400, None
            raw_args = params.get("arguments")
            if raw_args is None:
                tool_args: dict[str, Any] = {}
            elif isinstance(raw_args, dict):
                tool_args = dict(raw_args)
            else:
                return _jsonrpc_error_obj(req_id, -32602, "tools/call arguments must be an object"), 400, None

            input_responses = params.get("inputResponses")
            has_input_responses = isinstance(input_responses, Mapping)
            call = ToolCall(
                name=params["name"],
                args=tool_args,
                session_id=session.engine.session_id,
                task=session.engine.task,
            )
            reviewed = session.engine.behavior_activation is not None
            reviewed_ingress_pending = False
            if reviewed:
                if expected_catalog is None:
                    expected_catalog = session.engine.active_catalog()
                    expected_generation, _ = expected_catalog.get_tool_schema_with_generation(call.name)
                with session.pending_lock:
                    reviewed_ingress_pending = any(
                        entry.reviewed_ingress_in_flight for entry in session.pending_requests.values()
                    )
            decision = session.engine.evaluate_call(
                call,
                expected_catalog=expected_catalog,
                expected_generation=expected_generation,
                delegation=delegation,
                consume_delegation_budget=False,
                extra_credentials=extra_credentials,
                reviewed_ingress_pending=reviewed_ingress_pending,
                input_responses=input_responses if reviewed and has_input_responses else None,
                defer_admission=reviewed,
            )
            if not decision.should_forward:
                return _blocked_rpc_error(
                    session, req_id, decision.verdict, extra_credentials=extra_credentials
                ), 200, None

            if has_input_responses and not reviewed:
                assert isinstance(input_responses, Mapping)
                try:
                    combined_bytes = len(
                        json.dumps({"arguments": tool_args, "inputResponses": dict(input_responses)}).encode("utf-8")
                    )
                except Exception:
                    combined_bytes = MAX_ARGUMENT_BYTES + 1
                ir_decision = session.engine.evaluate_input_responses(
                    "tools/call",
                    call.name,
                    input_responses,
                    original_args=tool_args,
                    combined_args_bytes=combined_bytes,
                    delegation=delegation,
                    extra_credentials=extra_credentials,
                )
                if not ir_decision.should_forward:
                    return _blocked_rpc_error(
                        session, req_id, ir_decision.verdict, extra_credentials=extra_credentials
                    ), 200, None

            assert pending_key is not None
            if not session.register_pending(
                pending_key,
                PendingRequest(
                    method="tools/call",
                    req_id=req_id,
                    call=call,
                    delegation=delegation,
                    extra_credentials=extra_credentials,
                    principal_key=eff_pk,
                    call_catalog=expected_catalog if reviewed else None,
                    call_generation=expected_generation if reviewed else None,
                    finalize_call_admission=decision.finalize_admission,
                    original_tool_args=tool_args if reviewed and has_input_responses else None,
                ),
            ):
                if decision.finalize_admission is not None:
                    decision.finalize_admission(Verdict("block", "none", "Unable to register pending request", 0.0))
                raise ValueError("Duplicate or excessive outstanding JSON-RPC request id")
            return None, 200, pending_key

        if method == "skills/list":
            skills_cfg = getattr(session.engine.policy, "skills", None)
            if skills_cfg is not None and not skills_cfg.enabled:
                v = Verdict(action="block", detector="policy", reason="MCP03 skills extension disabled by policy", score=1.0)
                return _blocked_rpc_error(session, req_id, v, extra_credentials=extra_credentials), 200, None
            params = item.get("params")
            cursor: str | None = None
            if params is not None:
                if not isinstance(params, dict):
                    return _jsonrpc_error_obj(req_id, -32602, "Invalid params for skills/list"), 400, None
                raw_cursor = params.get("cursor")
                if raw_cursor is not None:
                    if not isinstance(raw_cursor, str) or not raw_cursor:
                        return _jsonrpc_error_obj(req_id, -32602, "Invalid cursor for skills/list"), 400, None
                    cursor = raw_cursor
            assert pending_key is not None
            expected_gens = session.engine.snapshot_skill_catalog_generations()
            if not session.register_pending(
                pending_key,
                PendingRequest(
                    method="skills/list",
                    req_id=req_id,
                    cursor=cursor,
                    expected_generations=expected_gens,
                    delegation=delegation,
                    extra_credentials=extra_credentials,
                    principal_key=eff_pk,
                ),
            ):
                raise ValueError("Duplicate or excessive outstanding JSON-RPC request id")
            return None, 200, pending_key

        if method == "skills/get":
            params = item.get("params")
            if not isinstance(params, dict) or not isinstance(params.get("name"), str) or not params.get("name"):
                return _jsonrpc_error_obj(req_id, -32602, "Invalid params for skills/get"), 400, None
            skill_name = params["name"]
            sk_verdict = session.engine.evaluate_skills_get(
                skill_name,
                delegation=delegation,
                extra_credentials=extra_credentials,
            )
            if sk_verdict is not None:
                return _blocked_rpc_error(
                    session, req_id, sk_verdict, extra_credentials=extra_credentials
                ), 200, None
            assert pending_key is not None
            if not session.register_pending(
                pending_key,
                PendingRequest(
                    method="skills/get",
                    req_id=req_id,
                    target_name=skill_name,
                    delegation=delegation,
                    extra_credentials=extra_credentials,
                    principal_key=eff_pk,
                ),
            ):
                raise ValueError("Duplicate or excessive outstanding JSON-RPC request id")
            return None, 200, pending_key

        if method in ("prompts/get", "resources/read", "resources/directory/read"):
            params = item.get("params")
            target_name: str | None = None
            if isinstance(params, Mapping):
                target_name = params.get("name") if method == "prompts/get" else params.get("uri")
                input_responses = params.get("inputResponses")
                if isinstance(input_responses, Mapping):
                    ir_decision = session.engine.evaluate_input_responses(
                        method,
                        str(target_name or method),
                        input_responses,
                        delegation=delegation,
                        extra_credentials=extra_credentials,
                    )
                    if not ir_decision.should_forward:
                        return _blocked_rpc_error(
                            session, req_id, ir_decision.verdict, extra_credentials=extra_credentials
                        ), 200, None
            if method in ("resources/read", "resources/directory/read") and isinstance(params, Mapping):
                uri_val = params.get("uri")
                if method == "resources/directory/read" and (not isinstance(uri_val, str) or not uri_val):
                    return _jsonrpc_error_obj(req_id, -32602, "Invalid uri for resources/directory/read"), 400, None
                if isinstance(uri_val, str) and uri_val.strip().lower().startswith("skill://"):
                    sk_verdict, p_skill, p_entry = session.engine.evaluate_skill_read(
                        uri_val,
                        is_directory=(method == "resources/directory/read"),
                        delegation=delegation,
                        extra_credentials=extra_credentials,
                    )
                    if sk_verdict is not None:
                        return _blocked_rpc_error(
                            session, req_id, sk_verdict, extra_credentials=extra_credentials
                        ), 200, None
                    cat_ref = session.engine.active_skill_catalog()
                    with cat_ref._lock:
                        cat_gen = cat_ref.generation
                    assert pending_key is not None
                    if not session.register_pending(
                        pending_key,
                        PendingRequest(
                            method=method,
                            req_id=req_id,
                            target_name=uri_val,
                            skill_pinned=p_skill,
                            skill_file_entry=p_entry,
                            skill_catalog_ref=cat_ref,
                            skill_generation=cat_gen,
                            delegation=delegation,
                            extra_credentials=extra_credentials,
                            principal_key=eff_pk,
                        ),
                    ):
                        raise ValueError("Duplicate or excessive outstanding JSON-RPC request id")
                    return None, 200, pending_key
            if pending_key is not None:
                if not session.register_pending(
                    pending_key,
                    PendingRequest(
                        method=method,
                        req_id=req_id,
                        target_name=target_name if isinstance(target_name, str) else None,
                        delegation=delegation,
                        extra_credentials=extra_credentials,
                        principal_key=eff_pk,
                    ),
                ):
                    raise ValueError("Duplicate or excessive outstanding JSON-RPC request id")
            return None, 200, pending_key

        if method == "tasks/list":
            tasks_cfg = getattr(session.engine.policy, "tasks", None)
            if tasks_cfg is not None and not tasks_cfg.enabled:
                v = Verdict(action="block", detector="policy", reason="SEP-2663 tasks extension disabled by policy", score=1.0)
                return _blocked_rpc_error(session, req_id, v, extra_credentials=extra_credentials), 200, None
            params = item.get("params")
            if params is not None and not isinstance(params, dict):
                return _jsonrpc_error_obj(req_id, -32602, "Invalid params for tasks/list"), 400, None
            assert pending_key is not None
            if not session.register_pending(
                pending_key,
                PendingRequest(
                    method="tasks/list",
                    req_id=req_id,
                    delegation=delegation,
                    extra_credentials=extra_credentials,
                    principal_key=eff_pk,
                ),
            ):
                raise ValueError("Duplicate or excessive outstanding JSON-RPC request id")
            return None, 200, pending_key

        if method in ("tasks/get", "tasks/cancel"):
            params = item.get("params")
            if not isinstance(params, dict) or not isinstance(params.get("taskId"), str) or not params.get("taskId"):
                return _jsonrpc_error_obj(req_id, -32602, f"Invalid params.taskId for {method}"), 400, None
            binding, auth_verdict = session.engine.authorize_task_request(
                method,
                params["taskId"],
                delegation=delegation,
                principal_key=eff_pk,
                revocation_store=sessions.revocation_store,
                allow_terminal=(method == "tasks/get"),
                extra_credentials=extra_credentials,
            )
            if auth_verdict is not None:
                return _blocked_rpc_error(
                    session, req_id, auth_verdict, extra_credentials=extra_credentials
                ), 403, None
            assert pending_key is not None
            if not session.register_pending(
                pending_key,
                PendingRequest(
                    method=method,
                    req_id=req_id,
                    task_binding=binding,
                    task_binding_seq=binding.binding_seq if binding is not None else None,
                    delegation=delegation,
                    extra_credentials=extra_credentials,
                    principal_key=eff_pk,
                ),
            ):
                raise ValueError("Duplicate or excessive outstanding JSON-RPC request id")
            return None, 200, pending_key

        if method == "tasks/update":
            params = item.get("params")
            if not isinstance(params, dict) or not isinstance(params.get("taskId"), str) or not params.get("taskId"):
                return _jsonrpc_error_obj(req_id, -32602, "Invalid params.taskId for tasks/update"), 400, None
            ir = params.get("inputResponses")
            if (
                not isinstance(ir, Mapping)
                or not ir
                or any(
                    not isinstance(k, str) or not k or not isinstance(v, Mapping) or not v
                    for k, v in ir.items()
                )
            ):
                return _jsonrpc_error_obj(
                    req_id,
                    -32602,
                    "params.inputResponses is required and must be a non-empty object of non-empty objects",
                ), 400, None
            if "requestState" in params and params["requestState"] is not None and not isinstance(params["requestState"], str):
                return _jsonrpc_error_obj(req_id, -32602, "Invalid params.requestState"), 400, None

            binding, auth_verdict = session.engine.authorize_task_request(
                "tasks/update",
                params["taskId"],
                delegation=delegation,
                principal_key=eff_pk,
                revocation_store=sessions.revocation_store,
                allow_terminal=False,
                extra_credentials=extra_credentials,
            )
            if auth_verdict is not None:
                return _blocked_rpc_error(
                    session, req_id, auth_verdict, extra_credentials=extra_credentials
                ), 403, None
            assert binding is not None

            upd_decision = session.engine.evaluate_tasks_update(
                binding,
                ir,
                delegation=delegation,
                extra_credentials=extra_credentials,
            )
            if not upd_decision.should_forward:
                return _blocked_rpc_error(
                    session, req_id, upd_decision.verdict, extra_credentials=extra_credentials
                ), 200, None

            assert pending_key is not None
            if not session.register_pending(
                pending_key,
                PendingRequest(
                    method="tasks/update",
                    req_id=req_id,
                    task_binding=binding,
                    task_binding_seq=binding.binding_seq,
                    delegation=delegation,
                    extra_credentials=extra_credentials,
                    principal_key=eff_pk,
                ),
            ):
                raise ValueError("Duplicate or excessive outstanding JSON-RPC request id")
            return None, 200, pending_key

        if method == "tools/list":
            params = item.get("params")
            cursor = None
            if params is not None:
                if not isinstance(params, dict):
                    return _jsonrpc_error_obj(req_id, -32602, "Invalid params for tools/list"), 400, None
                raw_cursor = params.get("cursor")
                if raw_cursor is not None:
                    if not isinstance(raw_cursor, str) or not raw_cursor:
                        return _jsonrpc_error_obj(req_id, -32602, "Invalid cursor for tools/list"), 400, None
                    cursor = raw_cursor
            assert pending_key is not None
            if cursor is None and session.engine.behavior_activation is not None:
                expected_gens = session.engine.begin_reviewed_catalog_refresh()
            else:
                expected_gens = session.engine.snapshot_catalog_generations()
            if not session.register_pending(
                pending_key,
                PendingRequest(
                    method="tools/list",
                    req_id=req_id,
                    cursor=cursor,
                    expected_generations=expected_gens,
                    delegation=delegation,
                    extra_credentials=extra_credentials,
                    principal_key=eff_pk,
                ),
            ):
                raise ValueError("Duplicate or excessive outstanding JSON-RPC request id")
            return None, 200, pending_key

        if method and pending_key is not None:
            if not session.register_pending(
                pending_key,
                PendingRequest(
                    method=method,
                    req_id=req_id,
                    delegation=delegation,
                    extra_credentials=extra_credentials,
                    principal_key=eff_pk,
                ),
            ):
                raise ValueError("Duplicate or excessive outstanding JSON-RPC request id")
        return None, 200, pending_key

    async def handle_mcp_post_with_session(
        request: Request,
        session: SessionState,
        items: list[dict[str, Any]],
        outbound_payloads: list[bytes],
        *,
        is_batch: bool,
        request_deadline: float,
        parsed_modern_headers: _ParsedModernHeaders | None = None,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: frozenset[str] = frozenset(),
    ) -> Response:
        resp_headers = {} if session.is_modern else {MCP_SESSION_ID_HEADER: session.proxy_session_id}
        is_subscription = session.is_modern and items[0].get("method") == "subscriptions/listen"
        post_scope = anyio.CancelScope()
        lock_acquired = False
        permit_acquired = False
        stream_handed_off = False

        async def acquire_post_lock() -> None:
            nonlocal lock_acquired
            await session.op_lock.acquire()
            lock_acquired = True

        def release_permit() -> None:
            nonlocal permit_acquired
            if permit_acquired:
                permit_acquired = False
                sessions.release_stream_permit(session)

        def assert_delegation_active(*, check_proof_age: bool = False) -> None:
            assert delegation is not None
            try:
                delegation.assert_active(revocation_store=sessions.revocation_store)
            except DelegationError:
                raise
            except (ValueError, TypeError) as exc:
                raise DelegationError(str(exc)) from exc
            proof_iat = getattr(request.state, "delegation_proof_iat", None)
            if check_proof_age and proof_iat is not None and abs(time.time() - proof_iat) > PROOF_MAX_SKEW_S:
                raise DelegationExpiredError("holder proof iat outside allowed clock skew")

        def delegation_error(exc: Exception) -> JSONResponse:
            return JSONResponse(
                {"error": "Delegation forbidden", "reason": redact_diagnostics(str(exc), credentials | extra_credentials)},
                status_code=403,
                headers=resp_headers,
            )

        def assert_dispatch_catalog(dispatch: PendingRequest | None) -> None:
            if dispatch is not None and dispatch.call_catalog is not None:
                active_catalog = session.engine.active_catalog()
                active_catalog.enforce_ttl()
                if active_catalog is not dispatch.call_catalog or active_catalog.generation != dispatch.call_generation:
                    raise StaleCatalogError("Tool catalog changed before dispatch")

        try:
            remaining_for_batch = max(0.0, request_deadline - asyncio.get_running_loop().time())
            with post_scope, anyio.fail_after(remaining_for_batch if is_batch else None) as deadline_scope:
                if not is_subscription and session.op_lock_waiters >= _MAX_SESSION_POST_WAITERS:
                    return JSONResponse({"error": "Session POST queue is full"}, status_code=429, headers=resp_headers)
                if not session.enter_scope(post_scope, bound_jtis=delegation.jtis if delegation else ()):
                    return JSONResponse({"error": "Session not found"}, status_code=404)
                if is_subscription:
                    ok, status, message = sessions.acquire_stream_permit(session)
                    if not ok:
                        return JSONResponse({"error": message}, status_code=status)
                    permit_acquired = True
                else:
                    session.op_lock_waiters += 1
                    try:
                        remaining = request_deadline - asyncio.get_running_loop().time()
                        if remaining <= 0:
                            raise TimeoutError("Request deadline exceeded")
                        await asyncio.wait_for(acquire_post_lock(), timeout=remaining)
                    finally:
                        session.op_lock_waiters -= 1

                if session.closed:
                    return JSONResponse({"error": "Session terminated"}, status_code=404)
                batch = (
                    _LegacyBatchResponses(deadline_scope.deadline, session.engine, extra_credentials)
                    if is_batch else None
                )

                # Reject duplicate IDs before dispatching any batch item.
                seen_ids: set[tuple[str, str | int]] = set()
                with session.pending_lock:
                    for item in items:
                        if item.get("id") is None:
                            continue
                        key = _request_key(item["id"])
                        if key in seen_ids or key in session.pending_requests:
                            return JSONResponse(
                                _jsonrpc_error_obj(item["id"], -32600, "Duplicate outstanding JSON-RPC request id"),
                                status_code=400,
                                headers=resp_headers,
                            )
                        seen_ids.add(key)

                for item, body in zip(items, outbound_payloads, strict=True):
                    if batch is not None:
                        batch.check_deadline()
                    method = item.get("method")
                    params = item["params"] if isinstance(item.get("params"), Mapping) else {}
                    name = params.get("name")
                    if delegation is not None:
                        is_continuation = (
                            method in _INPUT_RESPONSES_METHODS and isinstance(params.get("inputResponses"), Mapping)
                        )
                        is_outbound_tool = (
                            method == "tools/call"
                            and isinstance(name, str)
                            and session.engine.is_outbound_capable_call(
                                name, params["arguments"] if isinstance(params.get("arguments"), Mapping) else None
                            )
                        )
                        if is_continuation or is_outbound_tool:
                            await sessions.taint_barrier.wait_for_ingress(
                                delegation.root_jti, timeout=cfg.request_timeout_s
                            )
                        try:
                            assert_delegation_active()
                        except (DelegationError, ValueError, TypeError) as exc:
                            return delegation_error(exc)

                    extra_headers = dict(parsed_modern_headers.base_headers) if parsed_modern_headers else {}
                    try:
                        if parsed_modern_headers is not None and method == "tools/call":
                            for _attempt in range(2):
                                active_cat = session.engine.active_catalog()
                                cat_gen, param_headers, mismatch = _validate_modern_param_headers(
                                    item, parsed_modern_headers, active_cat
                                )
                                if mismatch is not None:
                                    return mismatch
                                assert param_headers is not None
                                try:
                                    err, err_status, pending_key = _prepare_item(
                                        session, item,
                                        expected_catalog=active_cat, expected_generation=cat_gen,
                                        delegation=delegation, extra_credentials=extra_credentials,
                                    )
                                except StaleCatalogError:
                                    continue
                                extra_headers.update(param_headers)
                                break
                            else:
                                return _header_mismatch_response(
                                    item.get("id"), "Catalog changed concurrently during header validation"
                                )
                        else:
                            err, err_status, pending_key = _prepare_item(
                                session, item, delegation=delegation, extra_credentials=extra_credentials
                            )
                    except ValueError as exc:
                        return JSONResponse(
                            _jsonrpc_error_obj(item.get("id"), -32600, str(exc)),
                            status_code=400,
                            headers=resp_headers,
                        )

                    if err is not None:
                        if batch is None:
                            return JSONResponse(
                                session.engine.redact_payload(err, extra_credentials=extra_credentials),
                                status_code=err_status,
                                headers=resp_headers,
                            )
                        batch.add(err)
                        continue

                    dispatch = session.get_pending(pending_key) if pending_key is not None else None
                    finalize_admission = dispatch.finalize_call_admission if dispatch is not None else None
                    admission_denial = None
                    keep_pending = False

                    def complete_reviewed_admission() -> None:
                        nonlocal finalize_admission
                        if finalize_admission is not None:
                            assert dispatch is not None
                            finalize, finalize_admission = finalize_admission, None
                            dispatch.finalize_call_admission = None
                            finalize(None)

                    try:
                        if batch is not None:
                            batch.check_deadline()
                        try:
                            upstream_request = client.build_request(
                                "POST", cfg.upstream_url, content=body,
                                headers=_build_upstream_headers(
                                    request, cfg, session, accept="application/json, text/event-stream",
                                    content_type="application/json", extra_headers=extra_headers,
                                ),
                            )
                        except (ValueError, TypeError, httpx.HTTPError):
                            admission_denial = Verdict("block", "none", "Unable to prepare upstream request", 0.0)
                            return JSONResponse(
                                _jsonrpc_error_obj(item.get("id"), -32600, "Unable to prepare upstream request"),
                                status_code=400,
                                headers=resp_headers,
                            )

                        if delegation is not None:
                            assert_delegation_active(check_proof_age=finalize_admission is not None)
                        if batch is not None:
                            batch.check_deadline()

                        assert_dispatch_catalog(dispatch)

                        if (
                            dispatch is not None and delegation is not None
                            and method == "tools/call" and isinstance(name, str)
                            and session.engine.is_ingress_capable_tool(name)
                        ):
                            with session.pending_lock:
                                if session.closed:
                                    return JSONResponse({"error": "Session terminated"}, status_code=404)
                                sessions.taint_barrier.begin_ingress(delegation.root_jti)
                                dispatch.ingress_lease = _IngressBarrierLease(sessions.taint_barrier, delegation.root_jti)

                        round_task_id = None
                        round_seq = None
                        verdict = None
                        if method == "tasks/update":
                            tasks_cfg = getattr(session.engine.policy, "tasks", None)
                            max_rounds = int(getattr(tasks_cfg, "max_input_required_rounds", 5))
                            round_task_id = str(params["taskId"])
                            round_seq = dispatch.task_binding_seq if dispatch is not None else None
                            ok, reason = session.engine.task_registry.consume_input_required_round(
                                round_task_id, max_rounds=max_rounds, expected_seq=round_seq,
                                revocation_store=sessions.revocation_store,
                            )
                            if not ok:
                                verdict = Verdict(
                                    action="block", detector="policy", reason=f"MCP02/SEP-2663: {reason}", score=1.0
                                )
                        if verdict is None and delegation is not None and _item_requires_delegation_budget(item):
                            def admit_reviewed_call() -> None:
                                assert_dispatch_catalog(dispatch)
                                assert_delegation_active(check_proof_age=True)
                                # Audit failure aborts both the debit and dispatch.
                                complete_reviewed_admission()

                            verdict = (
                                session.engine.consume_delegation_budget(delegation, handoff=admit_reviewed_call)
                                if finalize_admission is not None
                                else session.engine.consume_delegation_budget(delegation)
                            )
                            if verdict is not None:
                                if round_task_id is not None:
                                    session.engine.task_registry.rollback_input_required_round(
                                        round_task_id, expected_seq=round_seq
                                    )
                                if finalize_admission is None:
                                    session.engine.emit_delegation_block_verdict(
                                        _budget_audit_label(item), verdict, delegation,
                                        extra_credentials=extra_credentials,
                                        tool_call=method == "tools/call",
                                    )
                        if verdict is not None:
                            admission_denial = verdict
                            err = _blocked_rpc_error(
                                session, item.get("id"), verdict, extra_credentials=extra_credentials
                            )
                            if batch is None:
                                return JSONResponse(
                                    session.engine.redact_payload(err, extra_credentials=extra_credentials),
                                    status_code=200,
                                    headers=resp_headers,
                                )
                            batch.add(err)
                            continue

                        complete_reviewed_admission()
                        outcome = await _forward_single_upstream(
                            request, session, upstream_request, dispatch,
                            batch=batch, release_lock_on_return=lock_acquired,
                            delegation=delegation, extra_credentials=extra_credentials,
                            on_stream_close=release_permit if permit_acquired else None,
                            stream_identity=session.effective_task_identity(delegation),
                        )
                        if isinstance(outcome, StreamingResponse):
                            keep_pending = True
                            stream_handed_off = True
                            return outcome
                        if (
                            dispatch is not None and not session.is_modern
                            and outcome is not None and outcome.status_code in (202, 204)
                        ):
                            session.retain_pending_for_resume(dispatch, cfg.session_ttl_s)
                        if batch is None or isinstance(outcome, JSONResponse):
                            assert outcome is not None
                            return outcome
                    except StaleCatalogError as exc:
                        admission_denial = Verdict("block", "none", str(exc), 0.0)
                        return JSONResponse(
                            _jsonrpc_error_obj(item.get("id"), -32003, str(exc)),
                            status_code=200, headers=resp_headers,
                        )
                    except DelegationError as exc:
                        admission_denial = Verdict("block", "policy", f"MCP02 delegation forbidden: {exc}", 1.0)
                        return delegation_error(exc)
                    finally:
                        if finalize_admission is not None:
                            finalize_admission(admission_denial or Verdict("block", "none", "Forwarding admission aborted", 0.0))
                        if dispatch is not None and not keep_pending and dispatch.resume_expiry is None:
                            session.discard_pending(dispatch)

                assert batch is not None
                return batch.response(resp_headers)
        except TimeoutError:
            return JSONResponse({"error": "upstream_timeout"}, status_code=504, headers=resp_headers)
        except _LegacyBatchResponseTooLarge:
            return JSONResponse(
                _jsonrpc_error_obj(None, -32000, "Upstream batch response exceeds maximum allowed size"),
                status_code=502,
                headers=resp_headers,
            )
        finally:
            session.exit_scope(post_scope)
            if not stream_handed_off:
                if lock_acquired:
                    session.op_lock.release()
                release_permit()

        return JSONResponse({"error": "Session terminated"}, status_code=499)

    async def handle_mcp_get(
        request: Request,
        session: SessionState,
        *,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: frozenset[str] = frozenset(),
    ) -> Response:
        upstream_headers = _build_upstream_headers(
            request,
            cfg,
            session,
            accept="text/event-stream",
        )
        resp_headers = {MCP_SESSION_ID_HEADER: session.proxy_session_id}
        active_jtis = delegation.jtis if delegation is not None else session.pinned_jtis
        get_stream_creds = _extract_stream_credentials(request, extra_credentials)
        get_scope = anyio.CancelScope()
        permit_held = False
        stream_handed_off = False

        def release_permit() -> None:
            nonlocal permit_held
            if permit_held:
                permit_held = False
                sessions.release_stream_permit(session)

        with get_scope:
            if not session.enter_scope(get_scope, bound_jtis=active_jtis):
                return JSONResponse({"error": "Session not found"}, status_code=404)
            try:
                ok, status, message = sessions.acquire_stream_permit(session)
                if not ok:
                    return JSONResponse({"error": message}, status_code=status, headers=resp_headers)
                permit_held = True
                try:
                    stream_ctx = client.stream(
                        "GET",
                        cfg.upstream_url,
                        headers=upstream_headers,
                        follow_redirects=False,
                    )
                    assert cfg.request_timeout_s is not None
                    with anyio.fail_after(cfg.request_timeout_s):
                        upstream_resp = await stream_ctx.__aenter__()
                except TimeoutError:
                    return JSONResponse({"error": "upstream_timeout"}, status_code=504, headers=resp_headers)
                except httpx.HTTPError as exc:
                    safe_err = redact_diagnostics(str(exc), credentials)
                    return JSONResponse(
                        _jsonrpc_error_obj(None, -32000, f"Upstream GET SSE failed: {safe_err}"),
                        status_code=502,
                        headers=resp_headers,
                    )

                cleanup_needed = True
                try:
                    client.cookies.clear()
                    if 300 <= upstream_resp.status_code < 400:
                        return JSONResponse(
                            {"error": "upstream_error", "upstream_status": upstream_resp.status_code},
                            status_code=502,
                            headers=resp_headers,
                        )
                    if upstream_resp.status_code >= 400:
                        return JSONResponse(
                            {"error": "upstream_error", "upstream_status": upstream_resp.status_code},
                            status_code=upstream_resp.status_code,
                            headers=resp_headers,
                        )
                    if not _check_upstream_content_encoding(upstream_resp):
                        return JSONResponse(
                            {"error": "upstream_error", "reason": "Unsupported upstream Content-Encoding"},
                            status_code=502,
                            headers=resp_headers,
                        )

                    stream_limit_s = cfg.stream_timeout_s
                    if delegation is not None:
                        stream_limit_s = min(
                            stream_limit_s, max(0.0, float(delegation.expires_at) - time.time())
                        )
                    elif session.pinned_is_delegated and session.pinned_exp > 0:
                        stream_limit_s = min(
                            stream_limit_s, max(0.0, float(session.pinned_exp) - time.time())
                        )
                    deadline = time.monotonic() + stream_limit_s
                    frame_iter = _iter_bounded_sse_frames(
                        upstream_resp.aiter_bytes(),
                        cfg.max_sse_frame_bytes,
                        deadline=deadline,
                    ).__aiter__()

                    stream_scope = anyio.CancelScope()
                    sessions.acquire_watcher()
                    get_watcher_acquired = True
                    get_stream_finalized = False

                    async def _finalize_get_stream_once() -> None:
                        nonlocal get_stream_finalized, get_watcher_acquired
                        if get_stream_finalized:
                            return
                        get_stream_finalized = True
                        with anyio.CancelScope(shield=True):
                            try:
                                with anyio.move_on_after(cfg.request_timeout_s):
                                    await stream_ctx.__aexit__(None, None, None)
                            except Exception as exc:
                                log.warning(
                                    "Upstream GET SSE stream close error: %s",
                                    redact_diagnostics(str(exc), credentials),
                                )
                            finally:
                                try:
                                    await session.flush_completed_leases()
                                except Exception:
                                    pass
                                session.exit_scope(stream_scope)
                                release_permit()
                                if get_watcher_acquired:
                                    get_watcher_acquired = False
                                    try:
                                        await sessions.release_watcher()
                                    except Exception:
                                        pass

                    async def sse_get_generator() -> AsyncIterator[bytes]:
                        try:
                            with stream_scope:
                                session.enter_scope(stream_scope, bound_jtis=active_jtis)
                                while True:
                                    if sessions.is_session_revoked(session) or (
                                        active_jtis and sessions.are_jtis_revoked(active_jtis)
                                    ):
                                        raise SSEInspectionError("Delegation token revoked mid-stream")
                                    remaining = deadline - time.monotonic()
                                    if remaining <= 0:
                                        raise TimeoutError("Upstream GET SSE stream exceeded deadline")
                                    with anyio.fail_after(remaining):
                                        try:
                                            frame = await frame_iter.__anext__()
                                        except StopAsyncIteration:
                                            break
                                    if sessions.is_session_revoked(session) or (
                                        active_jtis and sessions.are_jtis_revoked(active_jtis)
                                    ):
                                        raise SSEInspectionError("Delegation token revoked mid-stream")
                                    rendered = _render_inspected_sse_frame(
                                        frame,
                                        session,
                                        sessions=sessions,
                                        allow_resume=True,
                                        stream_identity=session.effective_task_identity(delegation),
                                        stream_credentials=get_stream_creds,
                                    )
                                    await session.flush_completed_leases()
                                    if rendered is not None:
                                        yield rendered
                            if stream_scope.cancel_called and (
                                sessions.is_session_revoked(session)
                                or (active_jtis and sessions.are_jtis_revoked(active_jtis))
                            ):
                                err_event = _jsonrpc_error_obj(
                                    None, -32000, "Delegation token revoked mid-stream"
                                )
                                yield f"event: error\ndata: {json.dumps(err_event, ensure_ascii=False)}\n\n".encode(
                                    "utf-8"
                                )
                        except TimeoutError:
                            err_event = _jsonrpc_error_obj(None, -32000, "Upstream GET SSE stream timed out")
                            yield f"event: error\ndata: {json.dumps(err_event, ensure_ascii=False)}\n\n".encode("utf-8")
                        except (SSEInspectionError, ValueError, httpx.HTTPError) as exc:
                            safe_err = redact_diagnostics(str(exc), credentials)
                            log.warning("Upstream GET SSE failed closed: %s", safe_err)
                            err_event = _jsonrpc_error_obj(None, -32000, f"SSE stream failed closed: {safe_err}")
                            yield f"event: error\ndata: {json.dumps(err_event, ensure_ascii=False)}\n\n".encode("utf-8")
                        finally:
                            await _finalize_get_stream_once()

                    response = _ManagedStreamingResponse(
                        sse_get_generator(),
                        on_finalize=_finalize_get_stream_once,
                        status_code=upstream_resp.status_code,
                        media_type="text/event-stream",
                        headers=resp_headers,
                    )
                    cleanup_needed = False
                    stream_handed_off = True
                    return response
                finally:
                    if cleanup_needed:
                        with anyio.move_on_after(cfg.request_timeout_s, shield=True):
                            try:
                                await stream_ctx.__aexit__(None, None, None)
                            except Exception as exc:
                                log.warning("Upstream GET SSE close failed: %s", redact_diagnostics(str(exc), credentials))
            finally:
                session.exit_scope(get_scope)
                if not stream_handed_off:
                    release_permit()

        return JSONResponse({"error": "Session terminated"}, status_code=499)

    async def handle_mcp_delete(request: Request, session_id: str) -> Response:
        try:
            closing = sessions.begin_delete_session(session_id)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        if closing is None:
            return JSONResponse({"error": "Session not found"}, status_code=404)

        try:
            # Cancel active streams/tasks and wait for cleanup BEFORE releasing the session slot.
            with anyio.move_on_after(2.0):
                await closing.drained_event.wait()
            if closing.upstream_session_id:
                upstream_headers = _build_upstream_headers(
                    request,
                    cfg,
                    closing,
                    accept="application/json",
                )
                assert cfg.request_timeout_s is not None
                try:
                    with anyio.fail_after(cfg.request_timeout_s):
                        async with client.stream(
                            "DELETE",
                            cfg.upstream_url,
                            headers=upstream_headers,
                            follow_redirects=False,
                        ) as resp:
                            client.cookies.clear()
                            if 300 <= resp.status_code < 400:
                                return JSONResponse(
                                    {"error": "upstream_error", "upstream_status": resp.status_code},
                                    status_code=502,
                                )
                            if resp.status_code >= 400:
                                return JSONResponse(
                                    {"error": "upstream_error", "upstream_status": resp.status_code},
                                    status_code=502,
                                )
                except TimeoutError:
                    return JSONResponse({"error": "upstream_timeout"}, status_code=504)
                except httpx.HTTPError as exc:
                    safe_err = redact_diagnostics(str(exc), credentials)
                    log.warning("Upstream DELETE failed: %s", safe_err)
                    return JSONResponse({"error": f"Upstream DELETE failed: {safe_err}"}, status_code=502)

            return JSONResponse({"status": "terminated", "session_id": closing.proxy_session_id}, status_code=200)
        finally:
            sessions.finish_delete_session(session_id)

    async def _verify_request_delegation(
        request: Request,
        *,
        body_bytes: bytes = b"",
        force_require_delegation: bool = False,
    ) -> tuple[VerifiedDelegation | None, frozenset[str], JSONResponse | None]:
        raw_del_list = request.headers.getlist(DELEGATION_HEADER)
        raw_proof_list = request.headers.getlist(DELEGATION_PROOF_HEADER)
        req_secrets = frozenset(
            val.strip()
            for val in (*raw_del_list, *raw_proof_list)
            if isinstance(val, str) and val.strip()
        )
        del_cfg = getattr(cfg.policy, "delegation", None) if cfg.policy is not None else None
        if del_cfg is None or not del_cfg.enabled:
            return None, req_secrets, None

        if len(raw_del_list) > 1 or len(raw_proof_list) > 1:
            return None, req_secrets, JSONResponse(
                {"error": "Delegation forbidden", "reason": "Duplicate delegation header"},
                status_code=403,
            )

        has_del_header = bool(raw_del_list)
        has_proof_header = bool(raw_proof_list)
        raw_del = raw_del_list[0].strip() if has_del_header and isinstance(raw_del_list[0], str) else ""
        raw_proof = raw_proof_list[0].strip() if has_proof_header and isinstance(raw_proof_list[0], str) else ""

        if has_del_header and not raw_del:
            return None, req_secrets, JSONResponse(
                {"error": "Delegation forbidden", "reason": "Empty X-Mora-Delegation header"},
                status_code=403,
            )
        if has_proof_header and not has_del_header:
            return None, req_secrets, JSONResponse(
                {
                    "error": "Delegation proof forbidden",
                    "reason": "Orphan X-Mora-Delegation-Proof header without X-Mora-Delegation",
                },
                status_code=403,
            )
        if has_proof_header and not raw_proof:
            return None, req_secrets, JSONResponse(
                {"error": "Delegation proof forbidden", "reason": "Empty X-Mora-Delegation-Proof header"},
                status_code=403,
            )

        if not has_del_header:
            if del_cfg.required or force_require_delegation:
                return None, req_secrets, JSONResponse(
                    {"error": "Delegation required"},
                    status_code=401,
                )
            return None, req_secrets, None

        assert cfg.delegation_root_public_key is not None
        assert del_cfg.audience is not None
        root_pub_key = cfg.delegation_root_public_key
        expected_aud = del_cfg.audience
        max_depth = del_cfg.max_depth
        try:
            verified = await anyio.to_thread.run_sync(
                lambda: verify_delegation_chain(
                    raw_del,
                    root_public_key=root_pub_key,
                    audience=expected_aud,
                    revocation_store=sessions.revocation_store,
                    max_depth=max_depth,
                    root_key_validated=True,
                )
            )
        except (DelegationError, ValueError, TypeError) as exc:
            safe_reason = redact_diagnostics(str(exc), credentials | req_secrets)
            return None, req_secrets, JSONResponse(
                {"error": "Delegation forbidden", "reason": safe_reason},
                status_code=403,
            )

        if del_cfg.require_holder_proof and not raw_proof:
            return None, req_secrets, JSONResponse(
                {"error": "Delegation holder proof required"},
                status_code=401,
            )

        if raw_proof:
            body_sha256 = hashlib.sha256(body_bytes).hexdigest()
            try:
                proof = await anyio.to_thread.run_sync(
                    lambda: verify_holder_proof(
                        raw_proof,
                        verified.leaf_cnf,
                        method=request.method,
                        aud=expected_aud,
                        leaf_jti=verified.leaf_jti,
                        leaf_digest=verified.leaf_digest,
                        body_sha256=body_sha256,
                        replay_cache=sessions.proof_replay_cache,
                        cnf_validated=True,
                    )
                )
                request.state.delegation_proof_iat = proof["iat"]
            except (DelegationError, ValueError, TypeError) as exc:
                safe_reason = redact_diagnostics(str(exc), credentials | req_secrets)
                return None, req_secrets, JSONResponse(
                    {"error": "Delegation proof forbidden", "reason": safe_reason},
                    status_code=403,
                )

        return verified, req_secrets, None

    async def mcp_endpoint(request: Request) -> Response:
        denied = _check_security_headers(request, cfg)
        if denied is not None:
            return denied

        req_session_id = request.headers.get(MCP_SESSION_ID_HEADER)

        if request.method == "DELETE":
            if any(_is_modern_protocol_version(v) for v in request.headers.getlist(MCP_PROTOCOL_VERSION_HEADER)):
                return JSONResponse(
                    _jsonrpc_error_obj(None, -32600, "Mixed-era request: DELETE is not valid for MCP 2026-07-28+"),
                    status_code=400,
                )
            if not req_session_id:
                return JSONResponse({"error": f"{MCP_SESSION_ID_HEADER} header is required"}, status_code=400)
            try:
                session = sessions.get_session(req_session_id)
            except ValueError as exc:
                return JSONResponse({"error": str(exc)}, status_code=400)
            if session is None:
                if sessions.is_session_id_revoked(req_session_id):
                    return JSONResponse({"error": "Delegation revoked"}, status_code=403)
                return JSONResponse({"error": "Session not found"}, status_code=404)
            if sessions.is_session_revoked(session):
                session.cancel_active_scopes()
                return JSONResponse({"error": "Delegation revoked"}, status_code=403)
            verified_del, _req_secrets, del_err = await _verify_request_delegation(
                request,
                body_bytes=b"",
                force_require_delegation=session.pinned_is_delegated,
            )
            if del_err is not None:
                return del_err
            if not session.matches_pinned_delegation(verified_del):
                return JSONResponse(
                    {"error": "Delegation forbidden", "reason": "Delegation chain does not match session binding"},
                    status_code=403,
                )
            return await handle_mcp_delete(request, req_session_id)

        if request.method == "GET":
            if any(_is_modern_protocol_version(v) for v in request.headers.getlist(MCP_PROTOCOL_VERSION_HEADER)):
                return JSONResponse(
                    _jsonrpc_error_obj(None, -32600, "Mixed-era request: GET is not valid for MCP 2026-07-28+"),
                    status_code=400,
                )
            if not req_session_id:
                return JSONResponse({"error": f"{MCP_SESSION_ID_HEADER} header is required"}, status_code=400)
            try:
                session = sessions.get_session(req_session_id)
            except ValueError as exc:
                return JSONResponse({"error": str(exc)}, status_code=400)
            if session is None:
                if sessions.is_session_id_revoked(req_session_id):
                    return JSONResponse({"error": "Delegation revoked"}, status_code=403)
                return JSONResponse({"error": "Session not found"}, status_code=404)
            if sessions.is_session_revoked(session):
                session.cancel_active_scopes()
                return JSONResponse({"error": "Delegation revoked"}, status_code=403)
            verified_del, get_req_secrets, del_err = await _verify_request_delegation(
                request,
                body_bytes=b"",
                force_require_delegation=session.pinned_is_delegated,
            )
            if del_err is not None:
                return del_err
            if not session.matches_pinned_delegation(verified_del):
                return JSONResponse(
                    {"error": "Delegation forbidden", "reason": "Delegation chain does not match session binding"},
                    status_code=403,
                )
            return await handle_mcp_get(
                request,
                session,
                delegation=verified_del,
                extra_credentials=get_req_secrets,
            )

        if request.method == "POST":
            # Validate Content-Encoding, body size, JSON syntax, and JSON-RPC envelopes
            # BEFORE creating/reserving a session slot.
            ce = (request.headers.get("content-encoding") or "").strip().lower()
            if ce and ce != "identity":
                return JSONResponse(
                    _jsonrpc_error_obj(None, -32600, "Unsupported Content-Encoding"),
                    status_code=415,
                )

            try:
                assert cfg.request_timeout_s is not None
                request_deadline = asyncio.get_running_loop().time() + cfg.request_timeout_s
                raw_body = await _read_bounded_body(request, cfg.max_argument_bytes, cfg.request_timeout_s)
            except TimeoutError:
                return JSONResponse({"error": "request_body_timeout"}, status_code=408)
            except OverflowError:
                return JSONResponse(
                    _jsonrpc_error_obj(None, -32600, "Payload exceeds maximum argument size"),
                    status_code=413,
                )
            except ValueError as exc:
                return JSONResponse(
                    _jsonrpc_error_obj(None, -32600, str(exc)),
                    status_code=400,
                )

            verified_del, req_secrets, del_err = await _verify_request_delegation(
                request, body_bytes=raw_body
            )
            if del_err is not None:
                return del_err

            if not raw_body.strip():
                return JSONResponse(
                    _jsonrpc_error_obj(None, -32700, "Empty request body"),
                    status_code=400,
                )

            try:
                parsed = _strict_json_loads(raw_body)
            except ValueError as exc:
                return JSONResponse(
                    _jsonrpc_error_obj(
                        None,
                        -32700,
                        f"Malformed JSON: {redact_diagnostics(str(exc), credentials | req_secrets)}",
                    ),
                    status_code=400,
                )

            is_batch = isinstance(parsed, list)
            if is_batch:
                if len(parsed) == 0:
                    return JSONResponse(
                        _jsonrpc_error_obj(None, -32600, "Empty JSON-RPC batch"),
                        status_code=400,
                    )
                items = parsed
            elif isinstance(parsed, dict):
                items = [parsed]
            else:
                return JSONResponse(
                    _jsonrpc_error_obj(None, -32600, "JSON-RPC payload must be an object or array"),
                    status_code=400,
                )

            if is_batch and len(items) > MAX_LEGACY_BATCH_ITEMS:
                return JSONResponse(
                    _jsonrpc_error_obj(None, -32600, "JSON-RPC batch exceeds maximum item count"),
                    status_code=400,
                )

            outbound_payloads: list[bytes] = []
            for item in items:
                ok, err_msg = _validate_jsonrpc_message(item)
                if not ok:
                    return JSONResponse(
                        _jsonrpc_error_obj(
                            item.get("id") if isinstance(item, dict) else None,
                            -32600,
                            err_msg,
                        ),
                        status_code=400,
                    )
                _strip_reserved_delegation_meta(item)
                try:
                    outbound_payloads.append(json.dumps(item, ensure_ascii=False, allow_nan=False).encode("utf-8"))
                except (ValueError, TypeError):
                    return JSONResponse(
                        _jsonrpc_error_obj(None, -32600, "JSON-RPC message cannot be encoded as UTF-8 JSON"),
                        status_code=400,
                    )

            if _is_modern_request(request, items):
                if req_session_id is not None:
                    first_id = items[0].get("id") if items and isinstance(items[0], dict) else None
                    return JSONResponse(
                        _jsonrpc_error_obj(
                            first_id,
                            -32600,
                            "Mixed-era request: Mcp-Session-Id cannot be combined with MCP 2026-07-28+",
                        ),
                        status_code=400,
                    )
                if is_batch:
                    return JSONResponse(
                        _jsonrpc_error_obj(
                            None, -32600, "JSON-RPC batches are not supported in MCP 2026-07-28"
                        ),
                        status_code=400,
                    )
                item = items[0]
                parsed_modern, mismatch_resp = _validate_modern_standard_headers(request, item)
                if mismatch_resp is not None:
                    return mismatch_resp
                assert parsed_modern is not None
                # The security header check has already verified the configured token, if enabled.
                principal_key = _derive_modern_principal_key(cfg.proxy_token, verified_del)
                try:
                    session, created_new = sessions.get_or_create_principal(principal_key)
                except SessionCapacityError as exc:
                    return JSONResponse({"error": str(exc)}, status_code=503)
                if verified_del is not None and sessions.are_jtis_revoked(verified_del.jtis):
                    return JSONResponse({"error": "Delegation revoked"}, status_code=403)

                response = await handle_mcp_post_with_session(
                    request,
                    session,
                    items,
                    outbound_payloads,
                    is_batch=False,
                    request_deadline=request_deadline,
                    parsed_modern_headers=parsed_modern,
                    delegation=verified_del,
                    extra_credentials=req_secrets,
                )
                if created_new and response.status_code >= 400:
                    sessions.release_principal(principal_key, expected=session)
                return response

            for item in items:
                if item.get("method") == "subscriptions/listen":
                    return JSONResponse(
                        _jsonrpc_error_obj(item.get("id"), -32600, "subscriptions/listen requires MCP 2026-07-28+"),
                        status_code=400,
                    )

            created_new = False
            if req_session_id is not None:
                try:
                    session = sessions.get_session(req_session_id)
                except ValueError as exc:
                    return JSONResponse({"error": str(exc)}, status_code=400)
                if session is None:
                    if sessions.is_session_id_revoked(req_session_id):
                        return JSONResponse({"error": "Delegation revoked"}, status_code=403)
                    return JSONResponse({"error": "Session not found"}, status_code=404)
                if sessions.is_session_revoked(session):
                    session.cancel_active_scopes()
                    return JSONResponse({"error": "Delegation revoked"}, status_code=403)
                if session.pinned_is_delegated and verified_del is None:
                    return JSONResponse({"error": "Delegation required"}, status_code=401)
                if not session.matches_pinned_delegation(verified_del):
                    return JSONResponse(
                        {
                            "error": "Delegation forbidden",
                            "reason": "Delegation chain does not match session binding",
                        },
                        status_code=403,
                    )
            else:
                try:
                    session = sessions.create_session()
                    created_new = True
                except SessionCapacityError as exc:
                    return JSONResponse({"error": str(exc)}, status_code=503)
                session.pin_legacy_delegation(verified_del)

            response = await handle_mcp_post_with_session(
                request,
                session,
                items,
                outbound_payloads,
                is_batch=is_batch,
                request_deadline=request_deadline,
                delegation=verified_del,
                extra_credentials=req_secrets,
            )
            if created_new and response.status_code >= 400:
                sessions.release_session(session.proxy_session_id)
            return response

        return JSONResponse({"error": "Method not allowed"}, status_code=405)

    app = Starlette(
        routes=[
            Route("/health", health, methods=["GET"]),
            Route("/mcp", mcp_endpoint, methods=["GET", "POST", "DELETE"]),
        ],
        lifespan=lifespan,
    )
    app.state.sessions = sessions
    app.state.revocation_store = sessions.revocation_store
    return app
