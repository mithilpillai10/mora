"""Streamable HTTP / SSE reverse-proxy transport for Mora / TripWire."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
import hmac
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

import anyio
import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from models import ToolCall, Verdict
from tripwire.audit_chain import MAX_JSON_NESTING_DEPTH, AuditChainWriter, _check_json_nesting_depth
from tripwire.downstream_env import (
    checkpoint_credentials,
    passthrough_credentials,
    redact_diagnostics,
)
from tripwire.engine import MAX_ARGUMENT_BYTES, SessionEngine, policy_from_config
from tripwire.policy import Policy
from tripwire.tool_profiles import ToolPolicyProfile

log = logging.getLogger("tripwire.http_proxy")

MCP_SESSION_ID_HEADER = "Mcp-Session-Id"
MCP_PROTOCOL_VERSION_HEADER = "Mcp-Protocol-Version"
LAST_EVENT_ID_HEADER = "Last-Event-ID"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_MAX_SESSIONS = 256
DEFAULT_SESSION_TTL_S = 1800.0
DEFAULT_MAX_SSE_FRAME_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_STREAM_TIMEOUT_S = 300.0
MAX_UPSTREAM_JSON_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_PENDING_REQUESTS = 1024

_SESSION_ID_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z_]{1,128}$")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")


class HttpProxyConfigError(ValueError):
    """Raised when HTTP proxy configuration fails security validation."""


class SessionCapacityError(RuntimeError):
    """Raised when active session capacity is exhausted."""


class SSEInspectionError(RuntimeError):
    """Raised when an upstream SSE frame violates size, framing, or correlation limits."""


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
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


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
    session_ttl_s: float = DEFAULT_SESSION_TTL_S
    max_argument_bytes: int = MAX_ARGUMENT_BYTES
    max_sse_frame_bytes: int = DEFAULT_MAX_SSE_FRAME_BYTES
    connect_timeout_s: float = 10.0
    read_timeout_s: float | None = None
    request_timeout_s: float | None = None
    stream_timeout_s: float = DEFAULT_STREAM_TIMEOUT_S
    http_client: httpx.AsyncClient | None = None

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


@dataclass(frozen=True)
class PendingRequest:
    """Tracked outbound JSON-RPC request awaiting upstream correlation."""

    method: str
    call: ToolCall | None = None
    cursor: str | None = None


@dataclass
class SessionState:
    """Isolated per-client-session state for HTTP / SSE proxy."""

    proxy_session_id: str
    engine: SessionEngine
    upstream_session_id: str | None = None
    op_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    pending_lock: threading.RLock = field(default_factory=threading.RLock)
    pending_requests: dict[tuple[str, str | int], PendingRequest] = field(default_factory=dict)
    active_scopes: set[anyio.CancelScope] = field(default_factory=set)
    drained_event: asyncio.Event = field(default_factory=asyncio.Event)
    closed: bool = False

    def __post_init__(self) -> None:
        self.drained_event.set()

    def register_pending(self, key: tuple[str, str | int], entry: PendingRequest) -> bool:
        with self.pending_lock:
            if key in self.pending_requests or len(self.pending_requests) >= MAX_PENDING_REQUESTS:
                return False
            self.pending_requests[key] = entry
            return True

    def pop_pending(self, key: tuple[str, str | int]) -> PendingRequest | None:
        with self.pending_lock:
            return self.pending_requests.pop(key, None)

    def enter_scope(self, scope: anyio.CancelScope) -> bool:
        if self.closed:
            scope.cancel()
            return False
        self.active_scopes.add(scope)
        self.drained_event.clear()
        return True

    def exit_scope(self, scope: anyio.CancelScope) -> None:
        self.active_scopes.discard(scope)
        if not self.active_scopes:
            self.drained_event.set()

    def cancel_active_scopes(self) -> None:
        self.closed = True
        for scope in list(self.active_scopes):
            scope.cancel()


class SessionManager:
    """Thread-safe bounded registry of isolated MCP sessions with idle TTL eviction."""

    def __init__(
        self,
        cfg: HttpProxyConfig,
        *,
        audit_writer: AuditChainWriter | None,
        credentials: frozenset[str],
    ) -> None:
        self._cfg = cfg
        self._audit_writer = audit_writer
        self._credentials = credentials
        self._lock = threading.RLock()
        self._sessions: dict[str, SessionState] = {}

    def _evict_expired_locked(self, now: float) -> None:
        ttl = self._cfg.session_ttl_s
        expired = [
            sid for sid, state in self._sessions.items()
            if (now - state.engine.last_activity) > ttl
        ]
        for sid in expired:
            state = self._sessions.get(sid)
            if state is not None:
                state.cancel_active_scopes()
                self._sessions.pop(sid, None)

    def active_count(self) -> int:
        with self._lock:
            self._evict_expired_locked(time.monotonic())
            return len(self._sessions)

    def create_session(self) -> SessionState:
        now = time.monotonic()
        with self._lock:
            self._evict_expired_locked(now)
            if len(self._sessions) >= self._cfg.max_sessions:
                raise SessionCapacityError("Maximum active proxy sessions reached")
            proxy_sid = secrets.token_urlsafe(32)
            assert self._cfg.policy is not None
            engine = SessionEngine(
                policy=self._cfg.policy,
                profile=self._cfg.profile,
                session_id=proxy_sid,
                scenario_id=os.getenv("TRIPWIRE_SCENARIO_ID", ""),
                task=os.getenv("TRIPWIRE_TASK", ""),
                is_gateway_mode=True,
                require_catalog_before_call=True,
                audit_chain=self._audit_writer,
                credentials=self._credentials,
                events_path=self._cfg.events_path,
            )
            state = SessionState(proxy_session_id=proxy_sid, engine=engine)
            self._sessions[proxy_sid] = state
            return state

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


def _inspect_upstream_jsonrpc_item(
    msg: Any,
    session: SessionState,
) -> Any:
    """Apply Stage 0A / Stage 1B / list_changed / typed correlation to an upstream message."""
    if not isinstance(msg, dict):
        raise SSEInspectionError("Upstream JSON-RPC message must be an object")

    method = msg.get("method")
    if method == "notifications/tools/list_changed":
        session.engine.on_tools_list_changed(msg)
        return {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}

    has_result = "result" in msg
    has_error = "error" in msg
    if has_result or has_error:
        req_id = msg.get("id")
        if not _is_valid_rpc_id(req_id):
            raise SSEInspectionError("Upstream response contains invalid or missing JSON-RPC id")
        pending = session.pop_pending(_request_key(req_id))
        if pending is None:
            raise SSEInspectionError("Unmatched or duplicate upstream JSON-RPC response id")

        if has_result and not has_error:
            result = msg["result"]
            if pending.method == "tools/list":
                if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                    raise SSEInspectionError("Malformed upstream tools/list result")
                next_cursor = result.get("nextCursor")
                if next_cursor is not None and not isinstance(next_cursor, str):
                    raise SSEInspectionError("Invalid nextCursor in upstream tools/list result")
                inspected_tools = session.engine.process_tools_list_page(
                    result["tools"],
                    cursor=pending.cursor,
                    next_cursor=next_cursor,
                    emit_audit=True,
                )
                updated_result = dict(result)
                updated_result["tools"] = inspected_tools
                msg = {**msg, "result": updated_result}
            elif pending.method == "tools/call":
                if pending.call is None:
                    raise SSEInspectionError("Missing call context for tools/call response")
                inspected_result = session.engine.record_tool_result(pending.call, result)
                msg = {**msg, "result": inspected_result}

    return session.engine.redact_payload(msg)


def _inspect_upstream_payload(
    payload: Any,
    session: SessionState,
) -> Any:
    if isinstance(payload, list):
        if not payload:
            raise SSEInspectionError("Upstream returned an empty JSON-RPC batch")
        return [_inspect_upstream_jsonrpc_item(item, session) for item in payload]
    return _inspect_upstream_jsonrpc_item(payload, session)


@dataclass
class _SSEFrame:
    event: str | None = None
    event_id: str | None = None
    retry: str | None = None
    data_lines: list[str] = field(default_factory=list)


def _render_inspected_sse_frame(
    frame: _SSEFrame,
    session: SessionState,
) -> bytes | None:
    """Inspect a parsed SSE frame's JSON-RPC data and re-serialize safely."""
    if not frame.data_lines:
        return None
    raw_data = "\n".join(frame.data_lines)
    if not raw_data.strip():
        return None
    parsed = _strict_json_loads(raw_data.encode("utf-8"))
    inspected = _inspect_upstream_payload(parsed, session)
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
) -> AsyncIterator[_SSEFrame]:
    """Incrementally parse CR/LF/CRLF SSE lines with a strict per-frame byte cap.

    Incomplete trailing events at EOF without a terminating blank line are discarded.
    """
    line_buf = bytearray()
    frame = _SSEFrame()
    frame_bytes = 0
    has_frame_content = False
    pending_cr = False

    def _consume_line(raw_line: bytes) -> _SSEFrame | None:
        nonlocal frame, frame_bytes, has_frame_content
        if not raw_line:
            if has_frame_content:
                completed = frame
                frame = _SSEFrame()
                frame_bytes = 0
                has_frame_content = False
                return completed
            frame_bytes = 0
            return None

        try:
            text = raw_line.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SSEInspectionError("SSE frame contains invalid UTF-8") from exc

        has_frame_content = True
        if text.startswith(":"):
            return None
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
        if not chunk:
            continue
        pos = 0
        chunk_len = len(chunk)
        if pending_cr:
            pending_cr = False
            if chunk[0] == 10:  # \n following trailing \r
                pos = 1

        while pos < chunk_len:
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
            frame_bytes += segment_len
            if frame_bytes > max_frame_bytes:
                raise SSEInspectionError("Upstream SSE frame exceeded maximum buffer size")
            line_buf.extend(chunk[pos:end])
            pos = end


def _check_security_headers(request: Request, cfg: HttpProxyConfig) -> Response | None:
    """Enforce Origin DNS-rebinding defense and optional constant-time Bearer auth."""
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


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes:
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
    async for chunk in request.stream():
        if not chunk:
            continue
        chunks.extend(chunk)
        if len(chunks) > max_bytes:
            raise OverflowError("Request body exceeds maximum allowed size")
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
        if method in ("tools/list", "tools/call"):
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


def _build_upstream_headers(
    request: Request,
    cfg: HttpProxyConfig,
    session: SessionState,
    *,
    accept: str,
    content_type: str | None = None,
) -> dict[str, str]:
    headers: dict[str, str] = {
        "Accept": accept,
        "Accept-Encoding": "identity",
    }
    if content_type is not None:
        headers["Content-Type"] = content_type
    proto_ver = request.headers.get(MCP_PROTOCOL_VERSION_HEADER)
    if proto_ver and not _CONTROL_CHARS_RE.search(proto_ver):
        headers[MCP_PROTOCOL_VERSION_HEADER] = proto_ver
    last_event_id = request.headers.get(LAST_EVENT_ID_HEADER)
    if last_event_id and not _CONTROL_CHARS_RE.search(last_event_id):
        headers[LAST_EVENT_ID_HEADER] = last_event_id
    if session.upstream_session_id:
        headers[MCP_SESSION_ID_HEADER] = session.upstream_session_id
    # Operator-configured upstream headers take precedence; never inherit client Authorization or Cookie.
    for k, v in cfg.upstream_headers.items():
        headers[k] = v
    return headers


def _check_upstream_content_encoding(upstream_resp: httpx.Response) -> bool:
    """Return True if upstream response Content-Encoding is safe (empty or identity)."""
    ce = (upstream_resp.headers.get("content-encoding") or "").strip().lower()
    return ce in ("", "identity")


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
        try:
            yield
        finally:
            if owns_client:
                await client.aclose()
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(_close_audit_writer_sync)

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    async def _forward_single_upstream(
        request: Request,
        session: SessionState,
        item: dict[str, Any],
        pending_key: tuple[str, str | int] | None,
        *,
        allow_streaming_response: bool,
        release_lock_on_return: bool,
    ) -> Response | dict[str, Any] | list[dict[str, Any]] | None:
        """Forward one validated JSON-RPC message upstream and inspect the response."""
        forward_bytes = json.dumps(item, ensure_ascii=False, allow_nan=False).encode("utf-8")
        upstream_headers = _build_upstream_headers(
            request,
            cfg,
            session,
            accept="application/json, text/event-stream",
            content_type="application/json",
        )
        resp_headers = {MCP_SESSION_ID_HEADER: session.proxy_session_id}
        assert cfg.request_timeout_s is not None

        def _cleanup_pending() -> None:
            if pending_key is not None:
                session.pop_pending(pending_key)

        try:
            stream_ctx = client.stream(
                "POST",
                cfg.upstream_url,
                content=forward_bytes,
                headers=upstream_headers,
                follow_redirects=False,
            )
            with anyio.fail_after(cfg.request_timeout_s):
                upstream_resp = await stream_ctx.__aenter__()
        except TimeoutError:
            _cleanup_pending()
            return JSONResponse({"error": "upstream_timeout"}, status_code=504, headers=resp_headers)
        except httpx.HTTPError as exc:
            _cleanup_pending()
            safe_err = redact_diagnostics(str(exc), credentials)
            log.warning("Upstream POST failed: %s", safe_err)
            return JSONResponse(
                _jsonrpc_error_obj(None, -32000, f"Upstream request failed: {safe_err}"),
                status_code=502,
                headers=resp_headers,
            )

        cleanup_needed = True
        try:
            client.cookies.clear()
            if 300 <= upstream_resp.status_code < 400:
                _cleanup_pending()
                return JSONResponse(
                    {"error": "upstream_error", "upstream_status": upstream_resp.status_code},
                    status_code=502,
                    headers=resp_headers,
                )

            if upstream_resp.status_code >= 400:
                _cleanup_pending()
                return JSONResponse(
                    {"error": "upstream_error", "upstream_status": upstream_resp.status_code},
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                )

            if not _check_upstream_content_encoding(upstream_resp):
                _cleanup_pending()
                return JSONResponse(
                    {"error": "upstream_error", "reason": "Unsupported upstream Content-Encoding"},
                    status_code=502,
                    headers=resp_headers,
                )

            upstream_sid = upstream_resp.headers.get(MCP_SESSION_ID_HEADER)
            if upstream_sid and _is_valid_session_id(upstream_sid):
                session.upstream_session_id = upstream_sid

            content_type = (upstream_resp.headers.get("content-type") or "").split(";", 1)[0].strip().lower()

            if upstream_resp.status_code in (202, 204):
                # Keep pending_key registered for resumed GET /mcp correlation.
                return Response(status_code=upstream_resp.status_code, headers=resp_headers)

            if content_type == "text/event-stream":
                deadline = time.monotonic() + cfg.stream_timeout_s
                frame_iter = _iter_bounded_sse_frames(
                    upstream_resp.aiter_bytes(), cfg.max_sse_frame_bytes
                ).__aiter__()

                if not allow_streaming_response:
                    inspected_events: list[dict[str, Any]] = []
                    try:
                        while True:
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
                            inspected_evt = _inspect_upstream_payload(parsed_evt, session)
                            if isinstance(inspected_evt, list):
                                inspected_events.extend(inspected_evt)
                            elif isinstance(inspected_evt, dict):
                                inspected_events.append(inspected_evt)
                    except StopAsyncIteration:
                        pass
                    except TimeoutError:
                        _cleanup_pending()
                        return JSONResponse({"error": "upstream_timeout"}, status_code=504, headers=resp_headers)
                    except (SSEInspectionError, ValueError, httpx.HTTPError) as exc:
                        _cleanup_pending()
                        safe_err = redact_diagnostics(str(exc), credentials)
                        return JSONResponse(
                            _jsonrpc_error_obj(None, -32000, f"Upstream SSE error: {safe_err}"),
                            status_code=502,
                            headers=resp_headers,
                        )
                    return inspected_events[0] if len(inspected_events) == 1 else (inspected_events or None)

                initial_chunks: list[bytes] = []
                try:
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError("Upstream SSE stream exceeded deadline")
                        with anyio.fail_after(remaining):
                            first_frame = await frame_iter.__anext__()
                        rendered = _render_inspected_sse_frame(first_frame, session)
                        if rendered is not None:
                            initial_chunks.append(rendered)
                            break
                except StopAsyncIteration:
                    pass
                except TimeoutError:
                    _cleanup_pending()
                    return JSONResponse({"error": "upstream_timeout"}, status_code=504, headers=resp_headers)
                except (SSEInspectionError, ValueError, httpx.HTTPError) as exc:
                    _cleanup_pending()
                    safe_err = redact_diagnostics(str(exc), credentials)
                    log.warning("Upstream SSE inspection failed closed: %s", safe_err)
                    return JSONResponse(
                        _jsonrpc_error_obj(None, -32000, f"Upstream SSE error: {safe_err}"),
                        status_code=502,
                        headers=resp_headers,
                    )

                async def sse_generator() -> AsyncIterator[bytes]:
                    stream_scope = anyio.CancelScope()
                    try:
                        with stream_scope:
                            session.enter_scope(stream_scope)
                            for chunk in initial_chunks:
                                yield chunk
                            while True:
                                remaining = deadline - time.monotonic()
                                if remaining <= 0:
                                    raise TimeoutError("Upstream SSE stream exceeded deadline")
                                with anyio.fail_after(remaining):
                                    try:
                                        frame = await frame_iter.__anext__()
                                    except StopAsyncIteration:
                                        break
                                rendered_chunk = _render_inspected_sse_frame(frame, session)
                                if rendered_chunk is not None:
                                    yield rendered_chunk
                    except TimeoutError:
                        _cleanup_pending()
                        err_event = _jsonrpc_error_obj(None, -32000, "Upstream SSE stream timed out")
                        yield f"event: error\ndata: {json.dumps(err_event, ensure_ascii=False)}\n\n".encode("utf-8")
                    except (SSEInspectionError, ValueError, httpx.HTTPError) as exc:
                        _cleanup_pending()
                        safe_err = redact_diagnostics(str(exc), credentials)
                        log.warning("Upstream SSE stream failed closed mid-stream: %s", safe_err)
                        err_event = _jsonrpc_error_obj(None, -32000, f"SSE stream failed closed: {safe_err}")
                        yield f"event: error\ndata: {json.dumps(err_event, ensure_ascii=False)}\n\n".encode("utf-8")
                    finally:
                        session.exit_scope(stream_scope)
                        with anyio.CancelScope(shield=True):
                            await stream_ctx.__aexit__(None, None, None)
                        if release_lock_on_return and session.op_lock.locked():
                            session.op_lock.release()

                cleanup_needed = False
                return StreamingResponse(
                    sse_generator(),
                    status_code=upstream_resp.status_code,
                    media_type="text/event-stream",
                    headers=resp_headers,
                )

            # Non-SSE JSON response under absolute request deadline.
            raw_resp = bytearray()
            try:
                with anyio.fail_after(cfg.request_timeout_s):
                    async for chunk in upstream_resp.aiter_bytes():
                        raw_resp.extend(chunk)
                        if len(raw_resp) > MAX_UPSTREAM_JSON_BYTES:
                            _cleanup_pending()
                            return JSONResponse(
                                _jsonrpc_error_obj(None, -32000, "Upstream JSON response exceeds maximum allowed size"),
                                status_code=502,
                                headers=resp_headers,
                            )
            except TimeoutError:
                _cleanup_pending()
                return JSONResponse({"error": "upstream_timeout"}, status_code=504, headers=resp_headers)
            except httpx.HTTPError as exc:
                _cleanup_pending()
                safe_err = redact_diagnostics(str(exc), credentials)
                return JSONResponse(
                    _jsonrpc_error_obj(None, -32000, f"Upstream read failed: {safe_err}"),
                    status_code=502,
                    headers=resp_headers,
                )

            try:
                resp_json = _strict_json_loads(bytes(raw_resp))
                inspected = _inspect_upstream_payload(resp_json, session)
            except (SSEInspectionError, ValueError) as exc:
                _cleanup_pending()
                safe_err = redact_diagnostics(str(exc), credentials)
                return JSONResponse(
                    _jsonrpc_error_obj(None, -32000, f"Upstream inspection failed: {safe_err}"),
                    status_code=502,
                    headers=resp_headers,
                )

            if allow_streaming_response:
                return JSONResponse(
                    session.engine.redact_payload(inspected),
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                )
            return inspected
        finally:
            if cleanup_needed:
                with anyio.CancelScope(shield=True):
                    await stream_ctx.__aexit__(None, None, None)

    def _prepare_item(
        session: SessionState, item: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, tuple[str, str | int] | None, dict[str, Any] | None]:
        """Run Stage 0A/0B/1A/1B/2 pre-forwarding checks for one validated JSON-RPC item."""
        method = item.get("method")
        req_id = item.get("id")
        has_id = "id" in item and req_id is not None
        pending_key = _request_key(req_id) if has_id else None

        if method == "tools/call":
            params = item.get("params")
            if not isinstance(params, dict) or not isinstance(params.get("name"), str) or not params.get("name"):
                return _jsonrpc_error_obj(req_id, -32602, "Invalid params for tools/call"), None, None
            raw_args = params.get("arguments")
            if raw_args is None:
                tool_args: dict[str, Any] = {}
            elif isinstance(raw_args, dict):
                tool_args = dict(raw_args)
            else:
                return _jsonrpc_error_obj(req_id, -32602, "tools/call arguments must be an object"), None, None

            call = ToolCall(
                name=params["name"],
                args=tool_args,
                session_id=session.engine.session_id,
                task=session.engine.task,
            )
            decision = session.engine.evaluate_call(call)
            if not decision.should_forward:
                verdict: Verdict = decision.verdict
                return (
                    _jsonrpc_error_obj(
                        req_id,
                        -32003,
                        f"Error: tool call blocked by security policy ({verdict.detector}: {verdict.reason})",
                        data={
                            "action": verdict.action,
                            "detector": verdict.detector,
                            "reason": session.engine.redact_payload(verdict.reason),
                        },
                    ),
                    None,
                    None,
                )
            assert pending_key is not None
            if not session.register_pending(pending_key, PendingRequest(method="tools/call", call=call)):
                raise ValueError("Duplicate or excessive outstanding JSON-RPC request id")
            return None, pending_key, item

        if method == "tools/list":
            params = item.get("params")
            cursor: str | None = None
            if params is not None:
                if not isinstance(params, dict):
                    return _jsonrpc_error_obj(req_id, -32602, "Invalid params for tools/list"), None, None
                raw_cursor = params.get("cursor")
                if raw_cursor is not None:
                    if not isinstance(raw_cursor, str) or not raw_cursor:
                        return _jsonrpc_error_obj(req_id, -32602, "Invalid cursor for tools/list"), None, None
                    cursor = raw_cursor
            assert pending_key is not None
            if not session.register_pending(pending_key, PendingRequest(method="tools/list", cursor=cursor)):
                raise ValueError("Duplicate or excessive outstanding JSON-RPC request id")
            return None, pending_key, item

        if method and pending_key is not None:
            if not session.register_pending(pending_key, PendingRequest(method=method)):
                raise ValueError("Duplicate or excessive outstanding JSON-RPC request id")
        return None, pending_key, item

    async def handle_mcp_post_with_session(
        request: Request,
        session: SessionState,
        items: list[dict[str, Any]],
        *,
        is_batch: bool,
    ) -> Response:
        resp_headers = {MCP_SESSION_ID_HEADER: session.proxy_session_id}
        post_scope = anyio.CancelScope()
        lock_acquired = False
        lock_handed_off = False

        with post_scope:
            if not session.enter_scope(post_scope):
                return JSONResponse({"error": "Session not found"}, status_code=404)
            try:
                await session.op_lock.acquire()
                lock_acquired = True
                if session.closed:
                    return JSONResponse({"error": "Session terminated"}, status_code=404)

                # Reject duplicate IDs within the same payload or against outstanding requests first.
                seen_ids: set[tuple[str, str | int]] = set()
                with session.pending_lock:
                    for item in items:
                        if "id" in item and item["id"] is not None:
                            key = _request_key(item["id"])
                            if key in seen_ids or key in session.pending_requests:
                                return JSONResponse(
                                    _jsonrpc_error_obj(
                                        item["id"], -32600, "Duplicate outstanding JSON-RPC request id"
                                    ),
                                    status_code=400,
                                    headers=resp_headers,
                                )
                            seen_ids.add(key)

                if not is_batch:
                    item = items[0]
                    try:
                        err_obj, pending_key, to_forward = _prepare_item(session, item)
                    except ValueError as exc:
                        return JSONResponse(
                            _jsonrpc_error_obj(item.get("id"), -32600, str(exc)),
                            status_code=400,
                            headers=resp_headers,
                        )
                    if err_obj is not None:
                        return JSONResponse(
                            session.engine.redact_payload(err_obj),
                            status_code=200,
                            headers=resp_headers,
                        )
                    assert to_forward is not None
                    result = await _forward_single_upstream(
                        request,
                        session,
                        to_forward,
                        pending_key,
                        allow_streaming_response=True,
                        release_lock_on_return=True,
                    )
                    if isinstance(result, StreamingResponse):
                        lock_handed_off = True
                        return result
                    assert isinstance(result, Response)
                    return result

                # Batch execution: strictly sequential under session.op_lock so Stage 1B taint
                # and Stage 0A catalog updates apply before the next item is evaluated.
                batch_responses: list[dict[str, Any]] = []
                for item in items:
                    try:
                        err_obj, pending_key, to_forward = _prepare_item(session, item)
                    except ValueError as exc:
                        return JSONResponse(
                            _jsonrpc_error_obj(item.get("id"), -32600, str(exc)),
                            status_code=400,
                            headers=resp_headers,
                        )
                    if err_obj is not None:
                        batch_responses.append(err_obj)
                        continue
                    assert to_forward is not None
                    outcome = await _forward_single_upstream(
                        request,
                        session,
                        to_forward,
                        pending_key,
                        allow_streaming_response=False,
                        release_lock_on_return=False,
                    )
                    if isinstance(outcome, JSONResponse):
                        return outcome
                    if isinstance(outcome, Response):
                        if outcome.status_code >= 400:
                            return outcome
                        continue
                    if isinstance(outcome, list):
                        batch_responses.extend(outcome)
                    elif isinstance(outcome, dict):
                        batch_responses.append(outcome)

                if not batch_responses:
                    return Response(status_code=202, headers=resp_headers)
                return JSONResponse(
                    session.engine.redact_payload(batch_responses),
                    status_code=200,
                    headers=resp_headers,
                )
            finally:
                session.exit_scope(post_scope)
                if lock_acquired and not lock_handed_off and session.op_lock.locked():
                    session.op_lock.release()

        return JSONResponse({"error": "Session terminated"}, status_code=499)

    async def handle_mcp_get(request: Request, session: SessionState) -> Response:
        upstream_headers = _build_upstream_headers(
            request,
            cfg,
            session,
            accept="text/event-stream",
        )
        resp_headers = {MCP_SESSION_ID_HEADER: session.proxy_session_id}
        get_scope = anyio.CancelScope()

        with get_scope:
            if not session.enter_scope(get_scope):
                return JSONResponse({"error": "Session not found"}, status_code=404)
            try:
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

                    deadline = time.monotonic() + cfg.stream_timeout_s
                    frame_iter = _iter_bounded_sse_frames(
                        upstream_resp.aiter_bytes(), cfg.max_sse_frame_bytes
                    ).__aiter__()

                    async def sse_get_generator() -> AsyncIterator[bytes]:
                        stream_scope = anyio.CancelScope()
                        try:
                            with stream_scope:
                                session.enter_scope(stream_scope)
                                while True:
                                    remaining = deadline - time.monotonic()
                                    if remaining <= 0:
                                        raise TimeoutError("Upstream GET SSE stream exceeded deadline")
                                    with anyio.fail_after(remaining):
                                        try:
                                            frame = await frame_iter.__anext__()
                                        except StopAsyncIteration:
                                            break
                                    rendered = _render_inspected_sse_frame(frame, session)
                                    if rendered is not None:
                                        yield rendered
                        except TimeoutError:
                            err_event = _jsonrpc_error_obj(None, -32000, "Upstream GET SSE stream timed out")
                            yield f"event: error\ndata: {json.dumps(err_event, ensure_ascii=False)}\n\n".encode("utf-8")
                        except (SSEInspectionError, ValueError, httpx.HTTPError) as exc:
                            safe_err = redact_diagnostics(str(exc), credentials)
                            log.warning("Upstream GET SSE failed closed: %s", safe_err)
                            err_event = _jsonrpc_error_obj(None, -32000, f"SSE stream failed closed: {safe_err}")
                            yield f"event: error\ndata: {json.dumps(err_event, ensure_ascii=False)}\n\n".encode("utf-8")
                        finally:
                            session.exit_scope(stream_scope)
                            with anyio.CancelScope(shield=True):
                                await stream_ctx.__aexit__(None, None, None)

                    cleanup_needed = False
                    return StreamingResponse(
                        sse_get_generator(),
                        status_code=upstream_resp.status_code,
                        media_type="text/event-stream",
                        headers=resp_headers,
                    )
                finally:
                    if cleanup_needed:
                        with anyio.CancelScope(shield=True):
                            await stream_ctx.__aexit__(None, None, None)
            finally:
                session.exit_scope(get_scope)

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

    async def mcp_endpoint(request: Request) -> Response:
        denied = _check_security_headers(request, cfg)
        if denied is not None:
            return denied

        req_session_id = request.headers.get(MCP_SESSION_ID_HEADER)

        if request.method == "DELETE":
            if not req_session_id:
                return JSONResponse({"error": f"{MCP_SESSION_ID_HEADER} header is required"}, status_code=400)
            return await handle_mcp_delete(request, req_session_id)

        if request.method == "GET":
            if not req_session_id:
                return JSONResponse({"error": f"{MCP_SESSION_ID_HEADER} header is required"}, status_code=400)
            try:
                session = sessions.get_session(req_session_id)
            except ValueError as exc:
                return JSONResponse({"error": str(exc)}, status_code=400)
            if session is None:
                return JSONResponse({"error": "Session not found"}, status_code=404)
            return await handle_mcp_get(request, session)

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
                raw_body = await _read_bounded_body(request, cfg.max_argument_bytes)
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

            if not raw_body.strip():
                return JSONResponse(
                    _jsonrpc_error_obj(None, -32700, "Empty request body"),
                    status_code=400,
                )

            try:
                parsed = _strict_json_loads(raw_body)
            except ValueError as exc:
                return JSONResponse(
                    _jsonrpc_error_obj(None, -32700, f"Malformed JSON: {redact_diagnostics(str(exc), credentials)}"),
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

            created_new = False
            if req_session_id is not None:
                try:
                    session = sessions.get_session(req_session_id)
                except ValueError as exc:
                    return JSONResponse({"error": str(exc)}, status_code=400)
                if session is None:
                    return JSONResponse({"error": "Session not found"}, status_code=404)
            else:
                try:
                    session = sessions.create_session()
                    created_new = True
                except SessionCapacityError as exc:
                    return JSONResponse({"error": str(exc)}, status_code=503)

            response = await handle_mcp_post_with_session(request, session, items, is_batch=is_batch)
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
    return app
