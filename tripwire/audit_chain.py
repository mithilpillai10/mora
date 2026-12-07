"""Tamper-evident hash-chained verification for TripWire JSONL audit logs."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import hashlib
import json
import math
import os
from pathlib import Path
import threading
from typing import Any, BinaryIO


GENESIS_HASH = "0" * 64
MAX_JSON_NESTING_DEPTH = 64
_MAX_JSONL_RECORD_BYTES = 8 * 1024 * 1024


class AuditReadLimitError(ValueError):
    """An audit input exceeded the caller's byte limit."""


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _reject_json_constant(_: str) -> None:
    raise ValueError("non-finite JSON number")


def _finite_json_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        _reject_json_constant(token)
    return value


def _bounded_jsonl_lines(stream: BinaryIO, *, max_bytes: int | None = None) -> Iterator[tuple[int, bytes]]:
    """Yield nonblank lines, reading at most one byte beyond the record limit."""
    remaining = max_bytes

    def read_line() -> bytes:
        nonlocal remaining
        if remaining is None:
            return stream.readline(_MAX_JSONL_RECORD_BYTES + 1)
        line = stream.readline(min(_MAX_JSONL_RECORD_BYTES, remaining) + 1)
        remaining -= len(line)
        if remaining < 0:
            raise AuditReadLimitError("audit input exceeds the verification byte limit")
        return line

    lines = iter(read_line, b"")
    for line_no, line in enumerate(lines, 1):
        if len(line) > _MAX_JSONL_RECORD_BYTES or line.strip():
            yield line_no, line


def _check_jsonl_size(line: bytes) -> None:
    if len(line) > _MAX_JSONL_RECORD_BYTES:
        raise ValueError("JSONL record exceeds the 8 MiB limit")


def _check_json_nesting_depth(raw: str, max_depth: int = MAX_JSON_NESTING_DEPTH) -> None:
    """Bound container nesting before parsing, ignoring brackets inside strings."""
    depth = 0
    in_string = False
    escape = False
    for char in raw:
        if in_string:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting exceeds maximum depth of {max_depth}")
        elif char in "]}":
            depth -= 1


def _strict_json_loads(line: bytes) -> Any:
    """Decode UTF-8 without accepting ambiguous or non-finite JSON values."""
    _check_jsonl_size(line)
    raw = line.decode("utf-8")
    _check_json_nesting_depth(raw)
    try:
        return json.loads(
            raw, object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant, parse_float=_finite_json_float,
        )
    except RecursionError:
        raise ValueError("JSON nesting exceeds parser limit") from None


def compute_chain_hash(prev_hash: str, event: dict[str, Any]) -> str:
    """Hash a canonical event together with its predecessor digest."""
    payload = f"{prev_hash}\n{_canonical_json(event)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def companion_chain_path(events_path: Path) -> Path:
    """Return the companion filename specified for an audit JSONL path."""
    path = Path(events_path)
    return Path(f"{path}.chain.jsonl")


def _read_jsonl(path: Path, *, max_bytes: int | None = None) -> tuple[list[Any], tuple[int, str] | None]:
    values: list[Any] = []
    try:
        if not path.is_file():
            return values, (1, f"audit file missing or not a regular file: {path}")
        with path.open("rb") as stream:
            for line_no, line in _bounded_jsonl_lines(stream, max_bytes=max_bytes):
                try:
                    values.append(_strict_json_loads(line))
                except ValueError as exc:
                    # Sequence numbers count non-empty JSONL records.
                    return values, (len(values) + 1, f"invalid JSON on line {line_no} of {path}: {exc}")
    except OSError as exc:
        return values, (len(values) + 1, f"cannot read {path}: {exc}")
    return values, None


def verify_audit_chain(
    events_path: Path, chain_path: Path | None = None
) -> tuple[bool, dict[str, Any]]:
    """Verify every event and companion chain record from the genesis hash."""
    return _verify_audit_chain(events_path, chain_path)


def _verify_audit_chain(
    events_path: Path, chain_path: Path | None, *, hashes: list[str] | None = None, max_bytes: int | None = None
) -> tuple[bool, dict[str, Any]]:
    """Optionally collect the digests from the same verified snapshot."""
    events_path = Path(events_path)
    chain_path = Path(chain_path) if chain_path is not None else companion_chain_path(events_path)
    events, event_error = _read_jsonl(events_path, max_bytes=max_bytes)
    records, chain_error = _read_jsonl(chain_path, max_bytes=max_bytes)
    previous = GENESIS_HASH
    verified = 0
    result: dict[str, Any] = {
        "verified_events": 0,
        "first_tampered_seq": None,
        "head_hash": GENESIS_HASH,
        "reason": "",
    }

    if event_error:
        result["first_tampered_seq"], result["reason"] = event_error
        return False, result
    if chain_error:
        result["first_tampered_seq"], result["reason"] = chain_error
        return False, result

    max_records = max(len(events), len(records))
    for index in range(max_records):
        seq = index + 1
        if index >= len(events):
            result.update(
                verified_events=verified,
                first_tampered_seq=seq,
                head_hash=previous,
                reason=f"chain contains an extra record at sequence {seq}",
            )
            return False, result
        if index >= len(records):
            result.update(
                verified_events=verified,
                first_tampered_seq=seq,
                head_hash=previous,
                reason=f"chain record missing at sequence {seq}",
            )
            return False, result

        event = events[index]
        record = records[index]
        if not isinstance(event, dict):
            reason = f"event at sequence {seq} is not a JSON object"
        elif not isinstance(record, dict):
            reason = f"chain record at sequence {seq} is not a JSON object"
        elif type(record.get("seq")) is not int or record["seq"] != seq:
            reason = f"sequence number mismatch at sequence {seq}: expected integer {seq}"
        else:
            try:
                expected_hash = compute_chain_hash(previous, event)
                timestamp_matches = record.get("ts") == event.get("ts")
            except (ValueError, RecursionError):
                result.update(verified_events=verified, first_tampered_seq=seq, head_hash=previous,
                              reason=f"record at sequence {seq} exceeds JSON verification limits")
                return False, result
            if record.get("prev_hash") != previous:
                reason = f"previous hash mismatch at sequence {seq}"
            elif not timestamp_matches:
                reason = f"timestamp mismatch at sequence {seq}"
            elif record.get("event_hash") != expected_hash:
                reason = f"event hash mismatch at sequence {seq}"
            else:
                previous = expected_hash
                verified += 1
                if hashes is not None:
                    hashes.append(previous)
                continue

        result.update(
            verified_events=verified,
            first_tampered_seq=seq,
            head_hash=previous,
            reason=reason,
        )
        return False, result

    result.update(verified_events=verified, head_hash=previous, reason="audit chain verified")
    return True, result


class AuditChainWriter:
    """Append a chain record for each already-logged audit event.

    Historical event logs require explicit permission to backfill a sidecar.
    An existing invalid sidecar raises ``ValueError``.
    """

    def __init__(
        self,
        audit_path: Path,
        *,
        allow_backfill: bool = False,
        checkpoint_callback: Callable[[Path, Path], object] | None = None,
        checkpoint_interval_events: int = 100,
        checkpoint_close: Callable[[], None] | None = None,
    ) -> None:
        if checkpoint_callback is not None and (
            type(checkpoint_interval_events) is not int or checkpoint_interval_events < 1
        ):
            raise ValueError("checkpoint interval must be a positive integer")
        self.audit_path = Path(audit_path)
        self.chain_path = companion_chain_path(self.audit_path)
        self._lock = threading.RLock()
        self._seq = 0
        self._head_hash = GENESIS_HASH
        self._checkpoint_callback = checkpoint_callback
        self._checkpoint_close = checkpoint_close
        self._checkpoint_interval = checkpoint_interval_events
        self._last_checkpoint_seq = 0
        self.chain_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_from_existing(allow_backfill)
        self._checkpoint_interval_start = self._seq

    def _initialize_from_existing(self, allow_backfill: bool) -> None:
        if self.chain_path.exists():
            ok, info = verify_audit_chain(self.audit_path, self.chain_path)
            if not ok:
                raise ValueError(f"cannot append to invalid audit chain: {info['reason']}")
            self._seq = int(info["verified_events"])
            self._head_hash = str(info["head_hash"])
            return

        if not self.audit_path.exists():
            return
        events, error = _read_jsonl(self.audit_path)
        if error:
            raise ValueError(f"cannot initialize audit chain: {error[1]}")
        if events and not allow_backfill:
            raise ValueError("cannot initialize audit chain for existing events without allow_backfill=True")
        previous = GENESIS_HASH
        lines: list[bytes] = []
        for seq, event in enumerate(events, 1):
            if not isinstance(event, dict):
                raise ValueError(f"cannot initialize audit chain: event {seq} is not an object")
            current = compute_chain_hash(previous, event)
            record = {
                "seq": seq,
                "ts": event.get("ts"),
                "prev_hash": previous,
                "event_hash": current,
            }
            line = (_canonical_json(record) + "\n").encode("ascii")
            _check_jsonl_size(line)
            lines.append(line)
            previous = current
        if lines:
            with self.chain_path.open("wb") as stream:
                stream.writelines(lines)
                stream.flush()
                os.fsync(stream.fileno())
        self._seq = len(lines)
        self._head_hash = previous

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        """Append and return one chain record for an emitted event."""
        with self._lock:
            next_seq = self._seq + 1
            event_hash = compute_chain_hash(self._head_hash, event)
            record = {
                "seq": next_seq,
                "ts": event.get("ts"),
                "prev_hash": self._head_hash,
                "event_hash": event_hash,
            }
            line = (_canonical_json(record) + "\n").encode("ascii")
            _check_jsonl_size(line)
            with self.chain_path.open("ab") as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
            self._seq = next_seq
            self._head_hash = event_hash
            if self._checkpoint_callback is not None and (
                self._seq - self._checkpoint_interval_start >= self._checkpoint_interval
            ):
                self.flush()
            return record

    def flush(self) -> None:
        """Checkpoint the current head once, retrying if local publication failed."""
        with self._lock:
            if self._checkpoint_callback is None or self._seq <= self._last_checkpoint_seq:
                return
            for path in (self.audit_path, self.chain_path):
                with path.open("r+b") as stream:
                    os.fsync(stream.fileno())
            self._checkpoint_callback(self.audit_path, self.chain_path)
            self._last_checkpoint_seq = self._seq
            self._checkpoint_interval_start = self._seq

    def close(self) -> None:
        """Publish any remaining checkpoint and drain delivery outside the writer lock."""
        try:
            self.flush()
        finally:
            if self._checkpoint_close is not None:
                self._checkpoint_close()

