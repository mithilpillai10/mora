"""Schema-validated JSONL logger and async event bus for TripWire-MCP."""

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import threading
from typing import Any, Dict, List, Optional, Set
import uuid

import jsonschema

import config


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


def emit(event: dict) -> None:
    """Validate event against schema, append to JSONL log, and push to event bus.

    Args:
        event: Dictionary conforming to schemas/events.schema.json

    Raises:
        jsonschema.ValidationError: If the event does not conform to the schema.
    """
    config.ensure_directories()

    # Populate defaults if missing
    if "id" not in event:
        event["id"] = str(uuid.uuid4())
    if "ts" not in event:
        event["ts"] = datetime.now(timezone.utc).isoformat()

    # Validate against JSON schema
    schema = _get_schema()
    jsonschema.validate(instance=event, schema=schema)

    # Append to JSONL log
    line = json.dumps(event, ensure_ascii=False)
    with _LOG_LOCK:
        with open(config.EVENTS_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")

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
