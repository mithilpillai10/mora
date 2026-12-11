"""Schema-validated JSONL logger and async event bus for TripWire-MCP."""

import asyncio
from collections import deque
from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
from typing import Any, Dict, List, Optional
import uuid

import jsonschema

import config
from tripwire.audit_chain import (
    MAX_JSON_NESTING_DEPTH,
    AuditChainWriter,
    _bounded_jsonl_lines,
    _check_json_nesting_depth,
    _check_jsonl_size,
    _strict_json_loads,
    interprocess_file_lock,
)
from tripwire.downstream_env import checkpoint_credentials, redact_credentials


@dataclass
class _SubscriberState:
    queue: asyncio.Queue
    capacity: int
    pending_callbacks: int = 0


class EventBus:
    """In-memory async event bus for broadcasting events to subscribers."""

    DEFAULT_MAX_QUEUE_SIZE = 1024

    def __init__(self, *, max_queue_size: int = DEFAULT_MAX_QUEUE_SIZE) -> None:
        if type(max_queue_size) is not int or max_queue_size < 1:
            raise ValueError("max_queue_size must be a positive integer")
        self._max_queue_size = max_queue_size
        self._subscribers: Dict[asyncio.Queue, _SubscriberState] = {}
        self._lock = threading.Lock()

    def subscribe(self, maxsize: int | None = None) -> asyncio.Queue:
        """Subscribe to event stream and receive a bounded queue."""
        cap = self._max_queue_size if maxsize is None else maxsize
        if type(cap) is not int or cap < 1:
            raise ValueError("maxsize must be a positive integer")
        with self._lock:
            q: asyncio.Queue = asyncio.Queue(maxsize=cap)
            self._subscribers[q] = _SubscriberState(queue=q, capacity=cap)
            return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        """Unsubscribe a queue from the event stream."""
        with self._lock:
            self._subscribers.pop(q, None)

    def _deliver_on_loop(self, q: asyncio.Queue, state: _SubscriberState, event: Dict[str, Any]) -> None:
        with self._lock:
            state.pending_callbacks = max(0, state.pending_callbacks - 1)
            if q not in self._subscribers:
                return
        try:
            q.put_nowait(event)
        except Exception:
            with self._lock:
                self._subscribers.pop(q, None)

    def publish(self, event: Dict[str, Any]) -> None:
        """Publish event to all active subscriber queues without unbounded backlog."""
        scheduled: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue, _SubscriberState]] = []
        with self._lock:
            for q, state in list(self._subscribers.items()):
                if q.qsize() + state.pending_callbacks >= state.capacity:
                    self._subscribers.pop(q, None)
                    continue
                loop = getattr(q, "_loop", None)
                if loop and loop.is_running():
                    state.pending_callbacks += 1
                    scheduled.append((loop, q, state))
                else:
                    try:
                        q.put_nowait(event)
                    except Exception:
                        self._subscribers.pop(q, None)

        for loop, q, state in scheduled:
            try:
                loop.call_soon_threadsafe(self._deliver_on_loop, q, state, event)
            except Exception:
                with self._lock:
                    state.pending_callbacks = max(0, state.pending_callbacks - 1)
                    self._subscribers.pop(q, None)

    def clear(self) -> None:
        """Clear all active subscribers."""
        with self._lock:
            self._subscribers.clear()


# Global event bus instance
_EVENT_BUS = EventBus()
_LOG_LOCK = threading.Lock()
_SCHEMA_CACHE: Optional[Dict[str, Any]] = None


def get_event_bus() -> EventBus:
    """Return the global async event bus instance."""
    return _EVENT_BUS


def _get_schema() -> Dict[str, Any]:
    """Load and cache the event JSON schema."""
    global _SCHEMA_CACHE
    if _SCHEMA_CACHE is None:
        schema_path = config.EVENTS_SCHEMA_PATH
        if not schema_path.is_file():
            raise FileNotFoundError(f"Schema file not found at {schema_path}")
        with open(schema_path, "r", encoding="utf-8") as f:
            _SCHEMA_CACHE = json.load(f)
    return _SCHEMA_CACHE


_ALLOWED_DELEGATION_AUDIT_KEYS = frozenset({
    "sub",
    "acting_agent",
    "chain",
    "depth",
    "root_jti",
    "leaf_jti",
    "inherited_taint",
})


def _sanitize_delegation_audit(value: Any) -> Any:
    """Keep only non-secret MCP02 attribution fields in emitted audit events."""
    if not isinstance(value, dict):
        return value
    return {k: v for k, v in value.items() if k in _ALLOWED_DELEGATION_AUDIT_KEYS}


def _redact_event_fields(event: dict, schema: dict, credentials: Collection[str]) -> dict:
    """Mask event data while keeping schema-defined keys, enums, and scalar numeric/bool fields intact."""
    properties = schema.get("properties", {})
    redacted = {}
    for key, value in event.items():
        field = properties.get(key)
        if key == "delegation" and isinstance(value, dict):
            value = _sanitize_delegation_audit(value)
        if field is None:
            key = redact_credentials(key, credentials)
        elif "enum" in field or field.get("type") in ("number", "integer", "boolean"):
            redacted[key] = value
            continue
        elif "properties" in field and isinstance(value, dict):
            redacted[key] = _redact_event_fields(value, field, credentials)
            continue
        redacted[key] = redact_credentials(value, credentials)
    return redacted


def emit(
    event: dict,
    *,
    audit_chain: AuditChainWriter | None = None,
    credentials: Collection[str] = (),
    events_path: Path | None = None,
) -> None:
    """Validate event against schema, append to JSONL log, and push to event bus.

    Args:
        event: Dictionary conforming to schemas/events.schema.json
        audit_chain: Optional writer for the companion event hash chain.
        credentials: Explicit downstream credentials to mask on all event outputs.
        events_path: Optional explicit JSONL path overriding config.EVENTS_LOG_PATH.

    Raises:
        jsonschema.ValidationError: If the event does not conform to the schema.
    """
    config.ensure_directories()
    if audit_chain is not None:
        writer_path = Path(audit_chain.audit_path)
        if events_path is not None:
            if Path(events_path).resolve() != writer_path.resolve():
                raise ValueError("events_path does not match audit_chain.audit_path")
            target_path = Path(events_path)
        else:
            target_path = writer_path
    else:
        target_path = Path(events_path) if events_path is not None else config.EVENTS_LOG_PATH

    # Populate defaults if missing
    if "id" not in event:
        event["id"] = str(uuid.uuid4())
    if "ts" not in event:
        event["ts"] = datetime.now(timezone.utc).isoformat()

    # Validate against JSON schema
    schema = _get_schema()
    if checkpoint_secrets := checkpoint_credentials():
        credentials = checkpoint_secrets.union(credentials)
    if credentials:
        event = _redact_event_fields(event, schema, credentials)
    elif isinstance(event.get("delegation"), dict):
        event = {**event, "delegation": _sanitize_delegation_audit(event["delegation"])}
    jsonschema.validate(instance=event, schema=schema)

    # Pre-validate depth and serialized byte size before touching any file
    raw_json = json.dumps(event, ensure_ascii=False, allow_nan=False)
    _check_json_nesting_depth(raw_json, MAX_JSON_NESTING_DEPTH)
    line = (raw_json + os.linesep).encode("utf-8")
    _check_jsonl_size(line)

    target_path.parent.mkdir(parents=True, exist_ok=True)
    with _LOG_LOCK:
        if audit_chain is not None:
            audit_chain.emit_event(event, line)
        else:
            with interprocess_file_lock(Path(f"{target_path}.lock")):
                with target_path.open("ab") as stream:
                    stream.write(line)
                    stream.flush()
                    os.fsync(stream.fileno())

    # Push to async event bus
    _EVENT_BUS.publish(event)


def read_events(limit: Optional[int] = None) -> List[Dict[str, Any]]:
    """Read logged events from the JSONL log file.

    Args:
        limit: Optional maximum number of recent events to return.

    Returns:
        List of event dictionaries.
    """
    if limit is not None and (type(limit) is not int or limit < 0):
        raise ValueError("limit must be a non-negative integer")
    if not config.EVENTS_LOG_PATH.is_file() or limit == 0:
        return []

    buffer: deque[Dict[str, Any]] | List[Dict[str, Any]] = (
        deque(maxlen=limit) if limit is not None else []
    )
    with _LOG_LOCK, interprocess_file_lock(Path(f"{config.EVENTS_LOG_PATH}.lock")):
        with open(config.EVENTS_LOG_PATH, "rb") as f:
            for line_no, raw_line in _bounded_jsonl_lines(f):
                obj = _strict_json_loads(raw_line)
                if not isinstance(obj, dict):
                    raise ValueError(f"event on line {line_no} is not a JSON object")
                buffer.append(obj)

    return list(buffer)


def clear_events() -> None:
    """Clear all logged events from file."""
    with _LOG_LOCK:
        if config.EVENTS_LOG_PATH.is_file():
            config.EVENTS_LOG_PATH.unlink()
