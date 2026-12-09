"""Schema-validated JSONL logger and async event bus for TripWire-MCP."""

import asyncio
from collections.abc import Collection
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
from typing import Any, Dict, List, Optional, Set
import uuid

import jsonschema

import config
from tripwire.audit_chain import AuditChainWriter, _check_jsonl_size
from tripwire.downstream_env import checkpoint_credentials, redact_credentials


class EventBus:
    """In-memory async event bus for broadcasting events to subscribers."""

    def __init__(self) -> None:
        self._subscribers: Set[asyncio.Queue] = set()
        self._lock = threading.Lock()

    def subscribe(self) -> asyncio.Queue:
        """Subscribe to event stream and receive a queue."""
        with self._lock:
            q: asyncio.Queue = asyncio.Queue()
            self._subscribers.add(q)
            return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        """Unsubscribe a queue from the event stream."""
        with self._lock:
            self._subscribers.discard(q)

    def publish(self, event: Dict[str, Any]) -> None:
        """Publish event to all active subscriber queues."""
        with self._lock:
            subscribers = list(self._subscribers)

        for q in subscribers:
            try:
                loop = getattr(q, "_loop", None)
                if loop and loop.is_running():
                    loop.call_soon_threadsafe(q.put_nowait, event)
                else:
                    q.put_nowait(event)
            except Exception:
                # Discard failed queue delivery
                pass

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
    """Mask event data while keeping schema-defined keys and enums intact."""
    properties = schema.get("properties", {})
    redacted = {}
    for key, value in event.items():
        field = properties.get(key)
        if key == "delegation" and isinstance(value, dict):
            value = _sanitize_delegation_audit(value)
        if field is None:
            key = redact_credentials(key, credentials)
        elif "enum" in field:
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
    target_path.parent.mkdir(parents=True, exist_ok=True)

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

    # Append to JSONL log
    line = (json.dumps(event, ensure_ascii=False, allow_nan=False) + os.linesep).encode("utf-8")
    _check_jsonl_size(line)
    with _LOG_LOCK:
        with target_path.open("ab") as stream:
            stream.write(line)
            stream.flush()
            os.fsync(stream.fileno())
        if audit_chain is not None:
            audit_chain.append(event)

    # Push to async event bus
    _EVENT_BUS.publish(event)


def read_events(limit: Optional[int] = None) -> List[Dict[str, Any]]:
    """Read logged events from the JSONL log file.

    Args:
        limit: Optional maximum number of recent events to return.

    Returns:
        List of event dictionaries.
    """
    if not config.EVENTS_LOG_PATH.is_file():
        return []

    events: List[Dict[str, Any]] = []
    with _LOG_LOCK:
        with open(config.EVENTS_LOG_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

    if limit is not None and limit > 0:
        return events[-limit:]
    return events


def clear_events() -> None:
    """Clear all logged events from file."""
    with _LOG_LOCK:
        if config.EVENTS_LOG_PATH.is_file():
            config.EVENTS_LOG_PATH.unlink()
