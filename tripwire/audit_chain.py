"""Tamper-evident hash-chained verification for TripWire JSONL audit logs."""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
import errno
import hashlib
from io import BytesIO
import json
import math
import os
from pathlib import Path
import secrets
import threading
import time
from typing import Any, BinaryIO
from weakref import WeakValueDictionary


GENESIS_HASH = "0" * 64
MAX_JSON_NESTING_DEPTH = 64
DEFAULT_MAX_ACTIVE_LEDGER_BYTES = 32 * 1024 * 1024
_MAX_JSONL_RECORD_BYTES = 8 * 1024 * 1024
# Each of the two records expands to four bytes per three input bytes.
_MAX_JOURNAL_BYTES = 2 * (4 * ((_MAX_JSONL_RECORD_BYTES + 2) // 3)) + 65536
_HEX64_CHARS = frozenset("0123456789abcdefABCDEF")


class _PathLock:
    """Re-entrant per-path process lock wrapper supporting weak references."""

    def __init__(self) -> None:
        self.rlock = threading.RLock()
        self.depth = 0


_PROCESS_LOCKS_GUARD = threading.Lock()
_PROCESS_LOCKS: WeakValueDictionary[str, _PathLock] = WeakValueDictionary()


def _get_process_lock(lock_path: Path) -> _PathLock:
    key = os.path.abspath(str(lock_path))
    with _PROCESS_LOCKS_GUARD:
        lock = _PROCESS_LOCKS.get(key)
        if lock is None:
            lock = _PathLock()
            _PROCESS_LOCKS[key] = lock
        return lock


@contextmanager
def interprocess_file_lock(lock_path: Path, *, timeout: float = 10.0) -> Iterator[None]:
    """Serialize access across threads and OS processes using a dedicated lockfile."""
    path = Path(lock_path)
    path_lock = _get_process_lock(path)
    with path_lock.rlock:
        if path_lock.depth > 0:
            path_lock.depth += 1
            try:
                yield
            finally:
                path_lock.depth -= 1
            return

        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a+b") as stream:
            fd = stream.fileno()
            if os.name == "nt":
                import msvcrt

                deadline = time.monotonic() + max(0.0, timeout)
                while True:
                    os.lseek(fd, 0, os.SEEK_SET)
                    try:
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        break
                    except OSError as exc:
                        if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK, 13, 36):
                            raise
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError(f"timed out acquiring file lock {path}") from None
                        time.sleep(min(0.01, max(0.001, remaining)))
                try:
                    path_lock.depth = 1
                    yield
                finally:
                    path_lock.depth = 0
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    path_lock.depth = 1
                    yield
                finally:
                    path_lock.depth = 0
                    fcntl.flock(fd, fcntl.LOCK_UN)


class AuditChainError(ValueError):
    """Fail-closed audit chain integrity or capacity error."""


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


def _strict_json_loads(line: bytes, *, max_bytes: int = _MAX_JSONL_RECORD_BYTES) -> Any:
    """Decode UTF-8 without accepting ambiguous or non-finite JSON values."""
    if max_bytes == _MAX_JSONL_RECORD_BYTES:
        _check_jsonl_size(line)
    elif len(line) > max_bytes:
        raise ValueError("JSON input exceeds its byte limit")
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


def _read_jsonl(
    path: Path, *, max_bytes: int | None = None, data: bytes | None = None,
) -> tuple[list[Any], tuple[int, str] | None]:
    values: list[Any] = []
    try:
        if data is None and not path.is_file():
            return values, (1, f"audit file missing or not a regular file: {path}")
        with (path.open("rb") if data is None else BytesIO(data)) as stream:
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
    events_path: Path, chain_path: Path | None, *, hashes: list[str] | None = None,
    max_bytes: int | None = None, contents: tuple[bytes, bytes] | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Optionally collect the digests from the same verified snapshot."""
    events_path = Path(events_path)
    chain_path = Path(chain_path) if chain_path is not None else companion_chain_path(events_path)
    event_bytes, chain_bytes = contents if contents is not None else (None, None)
    events, event_error = _read_jsonl(events_path, max_bytes=max_bytes, data=event_bytes)
    records, chain_error = _read_jsonl(chain_path, max_bytes=max_bytes, data=chain_bytes)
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


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX64_CHARS for ch in value)


def _read_slice(path: Path, offset: int, length: int) -> bytes:
    if not path.exists():
        return b""
    with path.open("rb") as stream:
        stream.seek(offset)
        return stream.read(length)


def _truncate_fsync(path: Path, size: int) -> None:
    with path.open("r+b") as stream:
        stream.truncate(size)
        stream.flush()
        os.fsync(stream.fileno())


def _truncate_and_append_fsync(path: Path, offset: int, data: bytes) -> None:
    mode = "r+b" if path.exists() else "wb"
    with path.open(mode) as stream:
        stream.truncate(offset)
        stream.seek(offset)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _append_fsync(path: Path, data: bytes) -> None:
    with path.open("ab") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _fsync_file(path: Path) -> None:
    with path.open("r+b") as stream:
        os.fsync(stream.fileno())


def _fsync_dir(directory: Path) -> None:
    if os.name == "posix":
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _fsync_parent_dirs(*paths: Path) -> None:
    seen: set[Path] = set()
    for path in paths:
        parent = path.parent
        if parent not in seen:
            seen.add(parent)
            _fsync_dir(parent)


def _remove_journal(journal_path: Path) -> None:
    journal_path.unlink()
    _fsync_dir(journal_path.parent)


def _write_atomic_journal(journal_path: Path, payload: dict[str, Any]) -> None:
    raw = (_canonical_json(payload) + "\n").encode("ascii")
    tmp = journal_path.parent / f".{journal_path.name}.{secrets.token_hex(8)}.tmp"
    try:
        with tmp.open("wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, journal_path)
        _fsync_dir(journal_path.parent)
    finally:
        tmp.unlink(missing_ok=True)


@dataclass
class _LedgerPrefix:
    offset: int = 0
    digest: Any = field(default_factory=hashlib.sha256)

    def extend(self, data: bytes) -> None:
        self.offset += len(data)
        self.digest.update(data)

    def verify(self, stream: BinaryIO) -> _LedgerPrefix:
        prefix = _LedgerPrefix()
        while prefix.offset < self.offset:
            chunk = stream.read(min(self.offset - prefix.offset, 1024 * 1024))
            if not chunk:
                raise ValueError("audit ledger shrank unexpectedly; failing closed")
            prefix.extend(chunk)
        if prefix.digest.digest() != self.digest.digest():
            raise ValueError("audit ledger prefix changed; failing closed")
        return prefix


def _read_jsonl_suffix(path: Path, trusted: _LedgerPrefix) -> tuple[list[tuple[int, bytes, Any]], _LedgerPrefix]:
    """Verify the trusted bytes and parse the remaining records from the same open file."""
    items: list[tuple[int, bytes, Any]] = []
    try:
        if not path.is_file():
            raise ValueError(f"audit file missing or not a regular file: {path}")
        with path.open("rb") as stream:
            prefix = trusted.verify(stream)

            for line_no, line in enumerate(iter(lambda: stream.readline(_MAX_JSONL_RECORD_BYTES + 1), b""), 1):
                line_start = prefix.offset
                prefix.extend(line)
                if len(line) > _MAX_JSONL_RECORD_BYTES or line.strip():
                    try:
                        obj = _strict_json_loads(line)
                    except ValueError as exc:
                        raise ValueError(f"invalid JSON on line {line_no} of {path}: {exc}") from exc
                    items.append((line_start, line, obj))
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc
    return items, prefix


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
        max_active_ledger_bytes: int = DEFAULT_MAX_ACTIVE_LEDGER_BYTES,
    ) -> None:
        if checkpoint_callback is not None and (
            type(checkpoint_interval_events) is not int or checkpoint_interval_events < 1
        ):
            raise ValueError("checkpoint interval must be a positive integer")
        if type(max_active_ledger_bytes) is not int or max_active_ledger_bytes < 1:
            raise ValueError("max_active_ledger_bytes must be a positive integer")
        self.audit_path = Path(audit_path)
        self.chain_path = companion_chain_path(self.audit_path)
        self._lock_path = Path(f"{self.audit_path}.lock")
        self._journal_path = Path(f"{self.audit_path}.journal")
        self.max_active_ledger_bytes = max_active_ledger_bytes
        self._lock = threading.RLock()
        self._seq = 0
        self._head_hash = GENESIS_HASH
        self._halted_reason: str | None = None
        self._events_prefix = _LedgerPrefix()
        self._chain_prefix = _LedgerPrefix()
        self._checkpoint_callback = checkpoint_callback
        self._checkpoint_close = checkpoint_close
        self._checkpoint_interval = checkpoint_interval_events
        self._last_checkpoint_seq = 0
        self.chain_path.parent.mkdir(parents=True, exist_ok=True)
        with self._ledger_lock():
            self._recover_journal_locked()
            self._initialize_from_existing(allow_backfill)
        self._checkpoint_interval_start = self._seq

    @contextmanager
    def _ledger_lock(self) -> Iterator[None]:
        with self._lock, interprocess_file_lock(self._lock_path):
            yield

    def _recover_journal_locked(self) -> bool:
        if not self._journal_path.exists():
            return False
        try:
            with self._journal_path.open("rb") as stream:
                raw = stream.read(_MAX_JOURNAL_BYTES + 1)
        except OSError as exc:
            raise ValueError(f"cannot read audit journal: {exc}") from None
        if len(raw) > _MAX_JOURNAL_BYTES:
            raise ValueError("audit journal exceeds maximum size; failing closed")
        try:
            journal = _strict_json_loads(raw, max_bytes=_MAX_JOURNAL_BYTES)
        except ValueError as exc:
            raise ValueError(f"corrupt audit journal; failing closed: {exc}") from None

        if not isinstance(journal, dict):
            raise ValueError("corrupt audit journal; failing closed")
        mode = journal.get("mode")
        seq = journal.get("seq")
        prev_hash = journal.get("prev_hash")
        event_hash = journal.get("event_hash")
        e_off = journal.get("events_offset")
        c_off = journal.get("chain_offset")
        event_b64 = journal.get("event_line_b64")
        chain_b64 = journal.get("chain_line_b64")
        event_sha = journal.get("event_sha256")
        chain_sha = journal.get("chain_sha256")
        if (
            journal.get("v") != 1
            or mode not in ("pair", "chain")
            or type(seq) is not int or seq < 1
            or not _is_hex64(prev_hash) or not _is_hex64(event_hash)
            or type(e_off) is not int or e_off < 0
            or type(c_off) is not int or c_off < 0
            or not isinstance(event_b64, str) or not isinstance(chain_b64, str)
            or not _is_hex64(event_sha) or not _is_hex64(chain_sha)
        ):
            raise ValueError("corrupt audit journal metadata; failing closed")

        try:
            event_line = base64.b64decode(event_b64.encode("ascii"), validate=True)
            chain_line = base64.b64decode(chain_b64.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError):
            raise ValueError("corrupt audit journal payload; failing closed") from None
        _check_jsonl_size(event_line)
        _check_jsonl_size(chain_line)

        if (
            hashlib.sha256(event_line).hexdigest() != event_sha
            or hashlib.sha256(chain_line).hexdigest() != chain_sha
        ):
            raise ValueError("audit journal digest mismatch; failing closed")

        try:
            parsed_record = _strict_json_loads(chain_line)
            if event_line:
                parsed_event = _strict_json_loads(event_line)
            else:
                parsed_event = None
        except ValueError as exc:
            raise ValueError(f"corrupt audit journal record; failing closed: {exc}") from None

        if not isinstance(parsed_record, dict) or parsed_record.get("seq") != seq:
            raise ValueError("corrupt audit journal chain record; failing closed")
        if parsed_record.get("prev_hash") != prev_hash or parsed_record.get("event_hash") != event_hash:
            raise ValueError("corrupt audit journal chain link; failing closed")
        if parsed_event is not None:
            if not isinstance(parsed_event, dict) or compute_chain_hash(prev_hash, parsed_event) != event_hash:
                raise ValueError("corrupt audit journal event hash; failing closed")
            if parsed_record.get("ts") != parsed_event.get("ts"):
                raise ValueError("corrupt audit journal timestamp; failing closed")

        for path, prefix, offset in (
            (self.audit_path, self._events_prefix, e_off), (self.chain_path, self._chain_prefix, c_off),
        ):
            if offset < prefix.offset:
                raise ValueError("audit journal overlaps a verified ledger prefix; failing closed")
            if prefix.offset:
                with path.open("rb") as stream:
                    prefix.verify(stream)

        cur_events_size = self.audit_path.stat().st_size if self.audit_path.exists() else 0
        cur_chain_size = self.chain_path.stat().st_size if self.chain_path.exists() else 0

        if mode == "pair":
            if not (e_off <= cur_events_size <= e_off + len(event_line)):
                raise ValueError("audit events modified outside recorded pending journal; failing closed")
            if not (c_off <= cur_chain_size <= c_off + len(chain_line)):
                raise ValueError("audit chain modified outside recorded pending journal; failing closed")
            tail_event = _read_slice(self.audit_path, e_off, len(event_line) + 1)
            tail_chain = _read_slice(self.chain_path, c_off, len(chain_line) + 1)
            if not event_line.startswith(tail_event) or not chain_line.startswith(tail_chain):
                raise ValueError("audit files diverged from recorded pending journal; failing closed")
            if tail_event == event_line and tail_chain == chain_line:
                pass
            elif tail_event == event_line and len(tail_chain) < len(chain_line):
                _truncate_and_append_fsync(self.chain_path, c_off, chain_line)
            elif len(tail_event) < len(event_line) and len(tail_chain) == 0:
                if e_off == 0 and cur_events_size > 0:
                    self.audit_path.unlink(missing_ok=True)
                elif cur_events_size > e_off:
                    _truncate_fsync(self.audit_path, e_off)
            else:
                raise ValueError("audit chain ahead of events in pending journal; failing closed")
        else:
            # mode == "chain": caller wrote event_line before calling append()
            if event_line:
                if cur_events_size != e_off + len(event_line):
                    raise ValueError("audit events modified outside recorded pending journal; failing closed")
                if _read_slice(self.audit_path, e_off, len(event_line) + 1) != event_line:
                    raise ValueError("audit events diverged from recorded pending journal; failing closed")
            if not (c_off <= cur_chain_size <= c_off + len(chain_line)):
                raise ValueError("audit chain modified outside recorded pending journal; failing closed")
            tail_chain = _read_slice(self.chain_path, c_off, len(chain_line) + 1)
            if not chain_line.startswith(tail_chain):
                raise ValueError("audit chain diverged from recorded pending journal; failing closed")
            if tail_chain != chain_line:
                _truncate_and_append_fsync(self.chain_path, c_off, chain_line)

        for path in (self.audit_path, self.chain_path):
            if path.exists():
                _fsync_file(path)
        _fsync_parent_dirs(self.audit_path, self.chain_path)
        _remove_journal(self._journal_path)
        return True

    def _initialize_from_existing(self, allow_backfill: bool) -> None:
        if self.chain_path.exists():
            self._refresh_head_locked()
            return

        if not self.audit_path.exists():
            return
        events, events_prefix = _read_jsonl_suffix(self.audit_path, self._events_prefix)
        if events and not allow_backfill:
            raise ValueError("cannot initialize audit chain for existing events without allow_backfill=True")
        previous = GENESIS_HASH
        lines: list[bytes] = []
        for seq, (_, _, event) in enumerate(events, 1):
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
            _fsync_dir(self.chain_path.parent)
        self._seq = len(lines)
        self._head_hash = previous
        self._events_prefix = events_prefix
        for line in lines:
            self._chain_prefix.extend(line)

    def _verify_incremental_tail_locked(
        self,
        *,
        allow_trailing_event: dict[str, Any] | None = None,
    ) -> tuple[int, bytes] | None:
        try:
            new_events, events_prefix = _read_jsonl_suffix(self.audit_path, self._events_prefix)
            if self.chain_path.exists():
                new_records, chain_prefix = _read_jsonl_suffix(self.chain_path, self._chain_prefix)
            else:
                new_records, chain_prefix = [], self._chain_prefix
        except ValueError as exc:
            raise ValueError(f"cannot append to invalid audit chain: {exc}") from exc

        trailing: tuple[int, bytes] | None = None
        if allow_trailing_event is None:
            if len(new_events) != len(new_records):
                if len(new_events) > len(new_records):
                    raise ValueError("audit chain record missing; failing closed")
                raise ValueError("audit chain contains an extra record; failing closed")
        else:
            if len(new_events) == len(new_records) + 1:
                t_off, t_line, t_obj = new_events[-1]
                if not isinstance(t_obj, dict) or _canonical_json(t_obj) != _canonical_json(allow_trailing_event):
                    raise ValueError("trailing audit event does not match appended record; failing closed")
                trailing = (t_off, t_line)
                new_events = new_events[:-1]
            elif len(new_events) != len(new_records):
                raise ValueError("audit events and companion chain out of sync; failing closed")

        seq = self._seq
        previous = self._head_hash
        for (_, _, event), (_, _, record) in zip(new_events, new_records, strict=True):
            seq += 1
            if not isinstance(event, dict):
                raise ValueError(f"cannot append to invalid audit chain: event at sequence {seq} is not an object")
            if not isinstance(record, dict):
                raise ValueError(f"cannot append to invalid audit chain: chain record at sequence {seq} is not an object")
            if type(record.get("seq")) is not int or record["seq"] != seq:
                raise ValueError(f"cannot append to invalid audit chain: sequence mismatch at sequence {seq}")
            expected_hash = compute_chain_hash(previous, event)
            if record.get("prev_hash") != previous:
                raise ValueError(f"cannot append to invalid audit chain: previous hash mismatch at sequence {seq}")
            if record.get("ts") != event.get("ts"):
                raise ValueError(f"cannot append to invalid audit chain: timestamp mismatch at sequence {seq}")
            if record.get("event_hash") != expected_hash:
                raise ValueError(f"cannot append to invalid audit chain: event hash mismatch at sequence {seq}")
            previous = expected_hash
        self._seq = seq
        self._head_hash = previous
        self._events_prefix = events_prefix
        self._chain_prefix = chain_prefix
        return trailing

    def _refresh_head_locked(
        self, *, allow_trailing_event: dict[str, Any] | None = None
    ) -> tuple[int, bytes] | None:
        events_exists = self.audit_path.exists()
        chain_exists = self.chain_path.exists()

        if not events_exists and not chain_exists:
            if self._events_prefix.offset or self._chain_prefix.offset:
                raise ValueError("audit ledger files missing; failing closed")
            return None

        if events_exists and not chain_exists:
            if self._chain_prefix.offset or (
                allow_trailing_event is None and self.audit_path.stat().st_size != 0
            ):
                raise ValueError("audit chain missing while events log exists; failing closed")

        if not events_exists and chain_exists:
            raise ValueError("audit events log missing while chain exists; failing closed")

        return self._verify_incremental_tail_locked(allow_trailing_event=allow_trailing_event)

    def _validate_pre_write(self, event: dict[str, Any], event_line: bytes | None = None) -> None:
        if self._halted_reason is not None:
            raise ValueError(self._halted_reason)
        if not isinstance(event, dict):
            raise ValueError("audit event must be a JSON object")
        canonical = _canonical_json(event)
        _check_json_nesting_depth(canonical, MAX_JSON_NESTING_DEPTH)
        _check_jsonl_size((canonical + "\n").encode("utf-8"))
        if event_line is not None:
            _check_jsonl_size(event_line)
            _check_json_nesting_depth(event_line.decode("utf-8"), MAX_JSON_NESTING_DEPTH)

    def _build_chain_record_and_line(self, event: dict[str, Any]) -> tuple[int, str, dict[str, Any], bytes]:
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
        return next_seq, event_hash, record, line

    def _check_active_ledger_bounds_locked(
        self,
        *,
        extra_events_bytes: int = 0,
        extra_chain_bytes: int = 0,
    ) -> None:
        events_size = self.audit_path.stat().st_size if self.audit_path.exists() else 0
        if events_size + extra_events_bytes > self.max_active_ledger_bytes:
            raise AuditChainError(
                f"active audit ledger {self.audit_path} exceeds max_active_ledger_bytes "
                f"({self.max_active_ledger_bytes}); rotation is required"
            )
        chain_size = self.chain_path.stat().st_size if self.chain_path.exists() else 0
        if chain_size + extra_chain_bytes > self.max_active_ledger_bytes:
            raise AuditChainError(
                f"active audit sidecar {self.chain_path} exceeds max_active_ledger_bytes "
                f"({self.max_active_ledger_bytes}); rotation is required"
            )

    def emit_event(self, event: dict[str, Any], event_line: bytes) -> dict[str, Any]:
        """Atomically journal and append both the event JSONL line and its companion chain record."""
        self._validate_pre_write(event, event_line)
        with self._ledger_lock():
            if self._halted_reason is not None:
                raise ValueError(self._halted_reason)
            self._recover_journal_locked()
            self._check_active_ledger_bounds_locked()
            self._refresh_head_locked()
            next_seq, event_hash, record, chain_line = self._build_chain_record_and_line(event)
            self._check_active_ledger_bounds_locked(
                extra_events_bytes=len(event_line),
                extra_chain_bytes=len(chain_line),
            )
            events_offset = self._events_prefix.offset
            chain_offset = self._chain_prefix.offset
            journal_payload = {
                "v": 1,
                "mode": "pair",
                "seq": next_seq,
                "prev_hash": self._head_hash,
                "event_hash": event_hash,
                "events_offset": events_offset,
                "chain_offset": chain_offset,
                "event_line_b64": base64.b64encode(event_line).decode("ascii"),
                "chain_line_b64": base64.b64encode(chain_line).decode("ascii"),
                "event_sha256": hashlib.sha256(event_line).hexdigest(),
                "chain_sha256": hashlib.sha256(chain_line).hexdigest(),
            }
            _write_atomic_journal(self._journal_path, journal_payload)
            try:
                _append_fsync(self.audit_path, event_line)
                _append_fsync(self.chain_path, chain_line)
                _fsync_parent_dirs(self.audit_path, self.chain_path)
                _remove_journal(self._journal_path)
            except BaseException as exc:
                self._halted_reason = f"audit chain writer halted after failed append: {exc}"
                raise
            self._seq = next_seq
            self._head_hash = event_hash
            self._events_prefix.extend(event_line)
            self._chain_prefix.extend(chain_line)
            if self._checkpoint_callback is not None and (
                self._seq - self._checkpoint_interval_start >= self._checkpoint_interval
            ):
                self.flush()
            return record

    def append(self, event: dict[str, Any]) -> dict[str, Any]:
        """Append and return one chain record for an already-logged audit event."""
        self._validate_pre_write(event)
        with self._ledger_lock():
            if self._halted_reason is not None:
                raise ValueError(self._halted_reason)
            self._recover_journal_locked()
            trusted = self._seq, self._head_hash, self._events_prefix, self._chain_prefix
            try:
                self._check_active_ledger_bounds_locked()
                trailing = self._refresh_head_locked(allow_trailing_event=event)
                if trailing is None:
                    raise ValueError("no trailing audit event for sidecar append")
                events_offset, event_line = trailing
                chain_offset = self._chain_prefix.offset
                next_seq, event_hash, record, chain_line = self._build_chain_record_and_line(event)
                self._check_active_ledger_bounds_locked(extra_chain_bytes=len(chain_line))
                journal_payload = {
                    "v": 1,
                    "mode": "chain",
                    "seq": next_seq,
                    "prev_hash": self._head_hash,
                    "event_hash": event_hash,
                    "events_offset": events_offset,
                    "chain_offset": chain_offset,
                    "event_line_b64": base64.b64encode(event_line).decode("ascii"),
                    "chain_line_b64": base64.b64encode(chain_line).decode("ascii"),
                    "event_sha256": hashlib.sha256(event_line).hexdigest(),
                    "chain_sha256": hashlib.sha256(chain_line).hexdigest(),
                }
                _write_atomic_journal(self._journal_path, journal_payload)
            except BaseException:
                self._seq, self._head_hash, self._events_prefix, self._chain_prefix = trusted
                raise
            try:
                _fsync_file(self.audit_path)
                _append_fsync(self.chain_path, chain_line)
                _fsync_parent_dirs(self.audit_path, self.chain_path)
                _remove_journal(self._journal_path)
            except BaseException as exc:
                self._halted_reason = f"audit chain writer halted after failed sidecar append: {exc}"
                raise
            self._seq = next_seq
            self._head_hash = event_hash
            self._chain_prefix.extend(chain_line)
            if self._checkpoint_callback is not None and (
                self._seq - self._checkpoint_interval_start >= self._checkpoint_interval
            ):
                self.flush()
            return record

    def flush(self) -> None:
        """Checkpoint the current head once, retrying if local publication failed."""
        with self._ledger_lock():
            if self._halted_reason is not None:
                raise ValueError(self._halted_reason)
            if self._checkpoint_callback is None or self._seq <= self._last_checkpoint_seq:
                return
            for path in (self.audit_path, self.chain_path):
                _fsync_file(path)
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

