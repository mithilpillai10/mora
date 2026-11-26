"""Tamper-evident hash-chained verification for TripWire JSONL audit logs."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import threading
from typing import Any


GENESIS_HASH = "0" * 64


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def compute_chain_hash(prev_hash: str, event: dict[str, Any]) -> str:
    """Hash a canonical event together with its predecessor digest."""
    payload = f"{prev_hash}\n{_canonical_json(event)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def companion_chain_path(events_path: Path) -> Path:
    """Return the companion filename specified for an audit JSONL path."""
    path = Path(events_path)
    return Path(f"{path}.chain.jsonl")


def _read_jsonl(path: Path) -> tuple[list[Any], tuple[int, str] | None]:
    values: list[Any] = []
    if not path.is_file():
        return values, (1, f"audit file missing or not a regular file: {path}")
    try:
        with path.open("r", encoding="utf-8") as stream:
            for line_no, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                try:
                    values.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    # Sequence numbers count non-empty JSONL records.
                    return values, (len(values) + 1, f"invalid JSON on line {line_no}: {exc.msg}")
    except (OSError, UnicodeError) as exc:
        return values, (len(values) + 1, f"cannot read {path}: {exc}")
    return values, None


def verify_audit_chain(
    events_path: Path, chain_path: Path | None = None
) -> tuple[bool, dict[str, Any]]:
    """Verify every event and companion chain record from the genesis hash."""
    events_path = Path(events_path)
    chain_path = Path(chain_path) if chain_path is not None else companion_chain_path(events_path)
    events, event_error = _read_jsonl(events_path)
    records, chain_error = _read_jsonl(chain_path)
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
        else:
            expected_hash = compute_chain_hash(previous, event)
            expected_ts = event.get("ts")
            if record.get("seq") != seq:
                reason = f"sequence number mismatch at sequence {seq}"
            elif record.get("prev_hash") != previous:
                reason = f"previous hash mismatch at sequence {seq}"
            elif record.get("ts") != expected_ts:
                reason = f"timestamp mismatch at sequence {seq}"
            elif record.get("event_hash") != expected_hash:
                reason = f"event hash mismatch at sequence {seq}"
            else:
                previous = expected_hash
                verified += 1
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

    def __init__(self, audit_path: Path, *, allow_backfill: bool = False) -> None:
        self.audit_path = Path(audit_path)
        self.chain_path = companion_chain_path(self.audit_path)
        self._lock = threading.RLock()
        self._seq = 0
        self._head_hash = GENESIS_HASH
        self.chain_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_from_existing(allow_backfill)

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
        records: list[dict[str, Any]] = []
        for seq, event in enumerate(events, 1):
            if not isinstance(event, dict):
                raise ValueError(f"cannot initialize audit chain: event {seq} is not an object")
            current = compute_chain_hash(previous, event)
            records.append({
                "seq": seq,
                "ts": event.get("ts"),
                "prev_hash": previous,
                "event_hash": current,
            })
            previous = current
        if records:
            with self.chain_path.open("w", encoding="utf-8", newline="\n") as stream:
                for record in records:
                    stream.write(_canonical_json(record) + "\n")
        self._seq = len(records)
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
            with self.chain_path.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(_canonical_json(record) + "\n")
            self._seq = next_seq
            self._head_hash = event_hash
            return record

