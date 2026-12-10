"""Stage 0B/1B ownership, isolation, and deferred-taint guard for MCP tasks (SEP-2663)."""

from __future__ import annotations

from collections.abc import Mapping
import copy
from dataclasses import dataclass, field
from datetime import datetime
import hmac
import math
import re
import threading
import time
from typing import Any

DEFAULT_MAX_ACTIVE_TASKS: int = 256
DEFAULT_MAX_TASKS_PER_PRINCIPAL: int = 32
DEFAULT_MAX_INPUT_REQUIRED_ROUNDS: int = 5
DEFAULT_MAX_TASK_TTL_S: float = 300.0

_TASK_ID_RE = re.compile(r"^[\x21-\x7e]{1,128}$")
ACTIVE_TASK_STATUSES = frozenset({"working", "input_required"})
TERMINAL_TASK_STATUSES = frozenset({"completed", "failed", "cancelled"})
VALID_TASK_STATUSES = ACTIVE_TASK_STATUSES | TERMINAL_TASK_STATUSES
_ALLOWED_STATUS_TRANSITIONS: dict[str, frozenset[str]] = {
    "working": frozenset({"working", "input_required", "completed", "failed", "cancelled"}),
    "input_required": frozenset({"working", "input_required", "completed", "failed", "cancelled"}),
    "completed": frozenset({"completed"}),
    "failed": frozenset({"failed"}),
    "cancelled": frozenset(),
}
_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:\d{2})$"
)
_ALLOWED_TASKS_LIST_KEYS = frozenset(
    {"taskId", "status", "statusMessage", "createdAt", "lastUpdatedAt", "ttl", "pollInterval"}
)


def is_valid_rfc3339_timestamp(value: Any) -> bool:
    """Return True iff ``value`` is a strict RFC 3339 timestamp string."""
    if not isinstance(value, str) or len(value) > 64 or not _RFC3339_RE.fullmatch(value):
        return False
    normalized = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    dot_idx = normalized.find(".")
    if dot_idx != -1:
        tz_idx = max(normalized.find("+", dot_idx), normalized.find("-", dot_idx))
        frac = normalized[dot_idx + 1 : tz_idx]
        normalized = f"{normalized[: dot_idx + 1]}{frac[:6].ljust(6, '0')}{normalized[tz_idx:]}"
    try:
        datetime.fromisoformat(normalized)
    except ValueError:
        return False
    return True


def is_valid_task_duration(value: Any) -> bool:
    """Check wire durations in milliseconds within the JSON safe integer range."""
    max_duration_ms = (1 << 53) - 1
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return 0 <= value <= max_duration_ms
    return isinstance(value, float) and math.isfinite(value) and 0 <= value <= max_duration_ms


def sanitize_task_list_entry(entry: Mapping[str, Any]) -> dict[str, Any] | None:
    """Rebuild a ``tasks/list`` entry strictly from validated SEP-2663 status metadata fields."""
    tid, err = validate_task_id(entry.get("taskId"))
    if tid is None or err:
        return None
    raw_status = entry.get("status")
    if not isinstance(raw_status, str):
        return None
    norm_status = raw_status.strip().lower()
    if norm_status not in VALID_TASK_STATUSES:
        return None
    out: dict[str, Any] = {"taskId": tid, "status": norm_status}
    status_msg = entry.get("statusMessage")
    if isinstance(status_msg, str):
        out["statusMessage"] = status_msg
    for key in ("createdAt", "lastUpdatedAt"):
        val = entry.get(key)
        if is_valid_rfc3339_timestamp(val):
            out[key] = val
    for key in ("ttl", "pollInterval"):
        val = entry.get(key)
        if is_valid_task_duration(val):
            out[key] = val
    return out


def validate_task_id(task_id: Any) -> tuple[str | None, str]:
    """Validate that ``taskId`` is a bounded printable-ASCII identifier."""
    if not isinstance(task_id, str) or not task_id:
        return None, "taskId must be a non-empty string"
    if not _TASK_ID_RE.fullmatch(task_id):
        return None, "taskId contains invalid or non-ASCII characters or exceeds 128 bytes"
    return task_id, ""


@dataclass
class TaskBinding:
    """Authoritative ownership, delegation, origin, and deferred-taint binding for a task."""

    task_id: str
    principal_key: str
    sub: str | None
    root_jti: str | None
    leaf_digest: str | None
    bound_jtis: tuple[str, ...]
    origin_method: str
    origin_tool_name: str
    origin_args: dict[str, Any]
    origin_request_id: str | int | None
    is_ingress: bool
    created_at: float
    expires_at: float
    binding_seq: int = 0
    root_exp: int = 0
    origin_session_id: str = ""
    status: str = "working"
    input_required_rounds: int = 0
    pending_ingress_active: bool = False
    invalidated: bool = False
    taint_latched: bool = False
    bound_credentials: frozenset[str] = field(default_factory=frozenset, repr=False)


class TaskRegistry:
    """Thread-safe bounded registry enforcing strict task ownership, TTL, and pending ingress."""

    def __init__(
        self,
        *,
        max_active_tasks: int = DEFAULT_MAX_ACTIVE_TASKS,
        max_tasks_per_principal: int = DEFAULT_MAX_TASKS_PER_PRINCIPAL,
        max_task_ttl_s: float = DEFAULT_MAX_TASK_TTL_S,
    ) -> None:
        self._max_active_tasks = max(1, int(max_active_tasks))
        self._max_tasks_per_principal = max(1, int(max_tasks_per_principal))
        self._max_task_ttl_s = float(max_task_ttl_s)
        self._max_stored_entries = max(self._max_active_tasks * 4, 1024)
        self._lock = threading.RLock()
        self._tasks: dict[str, TaskBinding] = {}
        self._next_binding_seq: int = 0
        self._next_reservation_seq: int = 0
        self._in_flight_reservations: dict[str, tuple[str, str | None]] = {}

    def reserve_pending_ingress(self, *, principal_key: str, root_jti: str | None) -> str:
        """Reserve pre-await pending ingress before dispatching a potentially async resource read."""
        with self._lock:
            self._next_reservation_seq += 1
            token = f"res-{self._next_reservation_seq}"
            self._in_flight_reservations[token] = (principal_key, root_jti)
            return token

    def release_pending_ingress_reservation(self, token: str | None) -> None:
        """Idempotently release a pre-await pending ingress reservation."""
        if not token:
            return
        with self._lock:
            self._in_flight_reservations.pop(token, None)

    def _bump_seq_invalidate_locked(self, entry: TaskBinding) -> None:
        self._next_binding_seq += 1
        entry.binding_seq = self._next_binding_seq
        entry.invalidated = True
        entry.status = "cancelled"
        entry.pending_ingress_active = False
        entry.bound_credentials = frozenset()

    @staticmethod
    def _normalize_and_validate_status(status: Any) -> str | None:
        if not isinstance(status, str):
            return None
        norm = status.strip().lower()
        return norm if norm in VALID_TASK_STATUSES else None

    @staticmethod
    def _can_transition_locked(current_status: str, target_status: str) -> bool:
        allowed = _ALLOWED_STATUS_TRANSITIONS.get(current_status)
        if allowed is None:
            return False
        return target_status in allowed

    def _validate_binding_commit_locked(
        self,
        task_id: Any,
        *,
        expected_seq: int | None = None,
        allow_terminal: bool = False,
        revocation_store: Any = None,
        now: float | None = None,
    ) -> TaskBinding | None:
        clean_id, err = validate_task_id(task_id)
        if clean_id is None or err:
            return None
        current_now = time.time() if now is None else float(now)
        self._prune_expired_locked(current_now)
        binding = self._tasks.get(clean_id)
        if binding is None:
            return None
        if expected_seq is not None and binding.binding_seq != expected_seq:
            return None
        if binding.invalidated or binding.expires_at <= current_now:
            return None
        if self._is_entry_revoked(binding, revocation_store):
            self._bump_seq_invalidate_locked(binding)
            return None
        if not allow_terminal and binding.status in TERMINAL_TASK_STATUSES:
            return None
        return binding

    def has_matching_binding(
        self,
        task_id: str,
        expected_seq: int,
        *,
        allow_terminal: bool = True,
        revocation_store: Any = None,
        now: float | None = None,
    ) -> bool:
        """Atomically verify exact ``expected_seq``, validity, expiry, and non-revocation."""
        with self._lock:
            return (
                self._validate_binding_commit_locked(
                    task_id,
                    expected_seq=expected_seq,
                    allow_terminal=allow_terminal,
                    revocation_store=revocation_store,
                    now=now,
                )
                is not None
            )

    def _prune_expired_locked(self, now: float) -> None:
        expired = [tid for tid, entry in self._tasks.items() if entry.expires_at <= now]
        for tid in expired:
            entry = self._tasks.pop(tid)
            entry.pending_ingress_active = False
            entry.bound_credentials = frozenset()

    @staticmethod
    def _is_entry_revoked(entry: TaskBinding, revocation_store: Any) -> bool:
        if revocation_store is None:
            return False
        jtis = list(entry.bound_jtis)
        if entry.leaf_digest and entry.leaf_digest not in jtis:
            jtis.append(entry.leaf_digest)
        if not jtis:
            return False
        try:
            return revocation_store.first_revoked_jti(jtis) is not None
        except Exception:
            return True

    def _invalidate_revoked_locked(self, revocation_store: Any) -> None:
        if revocation_store is None:
            return
        for entry in self._tasks.values():
            if not entry.invalidated and self._is_entry_revoked(entry, revocation_store):
                self._bump_seq_invalidate_locked(entry)

    def rollback_task(self, task_id: str, *, expected_seq: int) -> bool:
        """Atomically remove an unpublished/rejected task creation matching ``expected_seq``."""
        with self._lock:
            binding = self._tasks.get(task_id)
            if binding is None or binding.binding_seq != expected_seq:
                return False
            self._bump_seq_invalidate_locked(binding)
            self._tasks.pop(task_id, None)
            return True

    def get_active_binding_owner(
        self,
        task_id: Any,
        *,
        session_id: str | None = None,
        principal_key: str | None = None,
        revocation_store: Any = None,
        now: float | None = None,
    ) -> TaskBinding | None:
        """Look up an active, non-expired, unrevoked task binding snapshot for notification routing."""
        with self._lock:
            binding = self._validate_binding_commit_locked(
                task_id,
                allow_terminal=True,
                revocation_store=revocation_store,
                now=now,
            )
            if binding is None:
                return None
            if session_id is not None and binding.origin_session_id != session_id:
                return None
            if principal_key is not None and not hmac.compare_digest(
                binding.principal_key.encode("utf-8"), principal_key.encode("utf-8")
            ):
                return None
            return copy.copy(binding)

    def _is_active_entry(self, entry: TaskBinding) -> bool:
        return not entry.invalidated and entry.status not in TERMINAL_TASK_STATUSES

    def bind_task(
        self,
        *,
        task_id: Any,
        principal_key: str,
        sub: str | None,
        root_jti: str | None,
        leaf_digest: str | None,
        bound_jtis: tuple[str, ...],
        origin_method: str,
        origin_tool_name: str,
        origin_args: Mapping[str, Any] | None,
        origin_request_id: str | int | None,
        is_ingress: bool,
        requested_ttl_ms: int | float | None = None,
        leaf_exp: int | None = None,
        root_exp: int | None = None,
        origin_session_id: str = "",
        release_reservation_token: str | None = None,
        bound_credentials: frozenset[str] = frozenset(),
        status: str = "working",
        max_active_tasks: int | None = None,
        max_tasks_per_principal: int | None = None,
        max_task_ttl_s: float | None = None,
        now: float | None = None,
    ) -> tuple[TaskBinding | None, str]:
        """Bind a new ``taskId`` to caller principal + delegation identity (fail closed on collision/cap)."""
        clean_id, id_err = validate_task_id(task_id)
        if clean_id is None:
            return None, id_err

        norm_status = self._normalize_and_validate_status("working" if status is None else status)
        if norm_status is None:
            return None, f"invalid initial task status {status!r}"

        current_now = time.time() if now is None else float(now)
        eff_max_active = max(1, int(max_active_tasks)) if max_active_tasks is not None else self._max_active_tasks
        eff_max_principal = (
            max(1, int(max_tasks_per_principal))
            if max_tasks_per_principal is not None
            else self._max_tasks_per_principal
        )
        eff_max_ttl = float(max_task_ttl_s) if max_task_ttl_s is not None else self._max_task_ttl_s

        if requested_ttl_ms is not None:
            if not is_valid_task_duration(requested_ttl_ms) or requested_ttl_ms <= 0:
                return None, "invalid task ttl value"
            bounded_ttl = min(float(requested_ttl_ms) / 1000.0, eff_max_ttl)
        else:
            bounded_ttl = eff_max_ttl

        expires_at = current_now + bounded_ttl
        if leaf_exp is not None and leaf_exp > 0:
            expires_at = min(expires_at, float(leaf_exp))
        if expires_at <= current_now:
            return None, "task delegation already expired"

        stored_root_exp = 0
        if root_exp is not None and root_exp > 0:
            stored_root_exp = int(root_exp)
        elif leaf_exp is not None and leaf_exp > 0:
            stored_root_exp = int(leaf_exp)

        with self._lock:
            self._prune_expired_locked(current_now)
            if clean_id in self._tasks:
                return None, f"taskId collision or overwrite attempt rejected for {clean_id!r}"
            if len(self._tasks) >= self._max_stored_entries:
                return None, "task registry storage capacity reached (fail-closed)"

            active_total = sum(1 for entry in self._tasks.values() if self._is_active_entry(entry))
            if active_total >= eff_max_active:
                return None, "maximum active tasks capacity reached (fail-closed)"

            active_for_principal = 0
            retained_for_principal = 0
            principal_bytes = principal_key.encode("utf-8")
            for entry in self._tasks.values():
                if hmac.compare_digest(entry.principal_key.encode("utf-8"), principal_bytes):
                    retained_for_principal += 1
                    if self._is_active_entry(entry):
                        active_for_principal += 1
            if active_for_principal >= eff_max_principal:
                return None, "maximum active tasks per principal reached (fail-closed)"
            eff_max_retained_principal = min(
                eff_max_principal * 4,
                max(1, self._max_stored_entries // 2),
            )
            if retained_for_principal >= eff_max_retained_principal:
                return None, "maximum retained tasks per principal reached (fail-closed)"

            is_active = norm_status in ACTIVE_TASK_STATUSES
            self._next_binding_seq += 1
            binding = TaskBinding(
                task_id=clean_id,
                principal_key=principal_key,
                sub=sub,
                root_jti=root_jti,
                leaf_digest=leaf_digest,
                bound_jtis=tuple(bound_jtis),
                origin_method=origin_method,
                origin_tool_name=origin_tool_name,
                origin_args=copy.deepcopy(dict(origin_args or {})),
                origin_request_id=origin_request_id,
                is_ingress=bool(is_ingress),
                created_at=current_now,
                expires_at=expires_at,
                binding_seq=self._next_binding_seq,
                root_exp=stored_root_exp,
                origin_session_id=str(origin_session_id or ""),
                status=norm_status,
                pending_ingress_active=bool(is_ingress and is_active),
                bound_credentials=frozenset(bound_credentials) if is_active else frozenset(),
            )
            self._tasks[clean_id] = binding
            if release_reservation_token:
                self._in_flight_reservations.pop(release_reservation_token, None)
            return binding, ""

    def authorize_task(
        self,
        task_id: Any,
        *,
        principal_key: str,
        sub: str | None,
        root_jti: str | None,
        revocation_store: Any = None,
        allow_terminal: bool = True,
        now: float | None = None,
    ) -> tuple[TaskBinding | None, str]:
        """Verify caller principal + delegation identity owns ``task_id`` and is active."""
        clean_id, id_err = validate_task_id(task_id)
        if clean_id is None:
            return None, id_err

        current_now = time.time() if now is None else float(now)
        with self._lock:
            self._prune_expired_locked(current_now)
            binding = self._tasks.get(clean_id)
            if binding is None:
                return None, f"unknown or expired taskId {clean_id!r}"
            if binding.invalidated:
                return None, f"taskId {clean_id!r} has been cancelled or invalidated"
            if self._is_entry_revoked(binding, revocation_store):
                self._bump_seq_invalidate_locked(binding)
                return None, f"delegation revoked for taskId {clean_id!r}"

            if not hmac.compare_digest(binding.principal_key.encode("utf-8"), principal_key.encode("utf-8")):
                return None, f"taskId {clean_id!r} belongs to another principal"
            if binding.sub != sub or binding.root_jti != root_jti:
                return None, f"taskId {clean_id!r} delegation identity mismatch"
            if not allow_terminal and binding.status in TERMINAL_TASK_STATUSES:
                return None, f"taskId {clean_id!r} is already in terminal state {binding.status!r}"
            return binding, ""

    def list_owned_task_snapshots(
        self,
        *,
        principal_key: str,
        sub: str | None,
        root_jti: str | None,
        revocation_store: Any = None,
        now: float | None = None,
    ) -> dict[str, tuple[TaskBinding, int]]:
        """Atomically snapshot owned non-expired, unrevoked ``taskId -> (TaskBinding, binding_seq)``."""
        current_now = time.time() if now is None else float(now)
        with self._lock:
            self._prune_expired_locked(current_now)
            self._invalidate_revoked_locked(revocation_store)
            owned: dict[str, tuple[TaskBinding, int]] = {}
            for tid, entry in self._tasks.items():
                if entry.invalidated or entry.expires_at <= current_now:
                    continue
                if (
                    hmac.compare_digest(entry.principal_key.encode("utf-8"), principal_key.encode("utf-8"))
                    and entry.sub == sub
                    and entry.root_jti == root_jti
                ):
                    owned[tid] = (copy.copy(entry), entry.binding_seq)
            return owned

    def list_owned_task_ids(
        self,
        *,
        principal_key: str,
        sub: str | None,
        root_jti: str | None,
        revocation_store: Any = None,
        now: float | None = None,
    ) -> set[str]:
        """Return all non-expired, non-invalidated ``taskId`` values owned by caller."""
        return set(
            self.list_owned_task_snapshots(
                principal_key=principal_key,
                sub=sub,
                root_jti=root_jti,
                revocation_store=revocation_store,
                now=now,
            ).keys()
        )

    def has_pending_ingress(
        self,
        *,
        principal_key: str | None,
        root_jti: str | None,
        revocation_store: Any = None,
        exclude_task_id: str | None = None,
        now: float | None = None,
    ) -> bool:
        """Return True if an unresolved ingress-capable task or pre-await read exists for principal or ``root_jti``."""
        current_now = time.time() if now is None else float(now)
        with self._lock:
            self._prune_expired_locked(current_now)
            self._invalidate_revoked_locked(revocation_store)
            for res_pk, res_root in self._in_flight_reservations.values():
                if root_jti is not None and res_root == root_jti:
                    return True
                if principal_key is not None and hmac.compare_digest(
                    res_pk.encode("utf-8"), principal_key.encode("utf-8")
                ):
                    return True
            for entry in self._tasks.values():
                if entry.invalidated or not entry.pending_ingress_active:
                    continue
                if exclude_task_id is not None and entry.task_id == exclude_task_id:
                    continue
                if root_jti is not None and entry.root_jti == root_jti:
                    return True
                if principal_key is not None and hmac.compare_digest(
                    entry.principal_key.encode("utf-8"), principal_key.encode("utf-8")
                ):
                    return True
            return False

    def check_input_required_round(
        self,
        task_id: str,
        *,
        max_rounds: int,
        expected_seq: int | None = None,
        revocation_store: Any = None,
        now: float | None = None,
    ) -> tuple[bool, str]:
        """Return ``(True, '')`` iff ``task_id`` is valid, unrevoked, unexpired, and below ``max_rounds``."""
        with self._lock:
            binding = self._validate_binding_commit_locked(
                task_id,
                expected_seq=expected_seq,
                allow_terminal=False,
                revocation_store=revocation_store,
                now=now,
            )
            if binding is None:
                return False, f"unknown, expired, revoked, or stale taskId {task_id!r}"
            if binding.input_required_rounds >= max_rounds:
                return False, f"taskId {task_id!r} exceeded max_input_required_rounds ({max_rounds})"
            return True, ""

    def consume_input_required_round(
        self,
        task_id: str,
        *,
        max_rounds: int,
        expected_seq: int | None = None,
        revocation_store: Any = None,
        now: float | None = None,
    ) -> tuple[bool, str]:
        """Atomically increment ``input_required_rounds`` if valid, unrevoked, unexpired, and seq matches."""
        with self._lock:
            ok, err = self.check_input_required_round(
                task_id,
                max_rounds=max_rounds,
                expected_seq=expected_seq,
                revocation_store=revocation_store,
                now=now,
            )
            if not ok:
                return False, err
            binding = self._tasks[task_id]
            binding.input_required_rounds += 1
            return True, ""

    def rollback_input_required_round(
        self,
        task_id: str,
        *,
        expected_seq: int | None = None,
    ) -> bool:
        """Roll back a reserved round increment matching ``expected_seq`` if downstream/budget fails."""
        with self._lock:
            binding = self._tasks.get(task_id)
            if binding is None:
                return False
            if expected_seq is not None and binding.binding_seq != expected_seq:
                return False
            if binding.input_required_rounds > 0:
                binding.input_required_rounds -= 1
                return True
            return False

    def release_pending_ingress(
        self,
        task_id: str,
        *,
        status: str | None = None,
        taint_latched: bool | None = None,
        expected_seq: int | None = None,
        allow_terminal: bool = True,
        revocation_store: Any = None,
        now: float | None = None,
    ) -> bool:
        """Release pending async ingress atomically verifying seq, active state, expiry, revocation, and status transition."""
        norm_status: str | None = None
        if status is not None:
            norm_status = self._normalize_and_validate_status(status)
            if norm_status is None:
                return False
        with self._lock:
            binding = self._validate_binding_commit_locked(
                task_id,
                expected_seq=expected_seq,
                allow_terminal=allow_terminal,
                revocation_store=revocation_store,
                now=now,
            )
            if binding is None:
                return False
            if norm_status is not None and not self._can_transition_locked(binding.status, norm_status):
                return False
            binding.pending_ingress_active = False
            if taint_latched is not None:
                binding.taint_latched = taint_latched
            if norm_status is not None:
                if norm_status == "cancelled":
                    self._bump_seq_invalidate_locked(binding)
                else:
                    binding.status = norm_status
                    if norm_status in TERMINAL_TASK_STATUSES:
                        binding.bound_credentials = frozenset()
            return True

    def mark_input_required(
        self,
        task_id: str,
        *,
        expected_seq: int | None = None,
        taint_latched: bool | None = None,
        revocation_store: Any = None,
        now: float | None = None,
    ) -> bool:
        """Record ``input_required`` state atomically checking seq, active state, expiry, and revocation."""
        with self._lock:
            binding = self._validate_binding_commit_locked(
                task_id,
                expected_seq=expected_seq,
                allow_terminal=False,
                revocation_store=revocation_store,
                now=now,
            )
            if binding is None or not self._can_transition_locked(binding.status, "input_required"):
                return False
            binding.status = "input_required"
            if taint_latched is not None:
                binding.taint_latched = taint_latched
            return True

    def update_status(
        self,
        task_id: str,
        status: str,
        *,
        expected_seq: int | None = None,
        revocation_store: Any = None,
        now: float | None = None,
    ) -> bool:
        """Atomically validate and apply a monotonic MCP task status transition."""
        norm_status = self._normalize_and_validate_status(status)
        if norm_status is None:
            return False
        with self._lock:
            binding = self._validate_binding_commit_locked(
                task_id,
                expected_seq=expected_seq,
                allow_terminal=True,
                revocation_store=revocation_store,
                now=now,
            )
            if binding is None or not self._can_transition_locked(binding.status, norm_status):
                return False
            if norm_status == "cancelled":
                self._bump_seq_invalidate_locked(binding)
            else:
                if norm_status == "failed":
                    binding.pending_ingress_active = False
                binding.status = norm_status
                if norm_status in TERMINAL_TASK_STATUSES:
                    binding.bound_credentials = frozenset()
            return True

    def revalidate_list_entry(
        self,
        task_id: str,
        *,
        status: str,
        expected_seq: int | None = None,
        revocation_store: Any = None,
        now: float | None = None,
    ) -> bool:
        """Atomically verify commit-time validity, non-revocation, and monotonic transition for ``tasks/list``."""
        norm_status = self._normalize_and_validate_status(status)
        if norm_status is None:
            return False
        with self._lock:
            binding = self._validate_binding_commit_locked(
                task_id,
                expected_seq=expected_seq,
                allow_terminal=True,
                revocation_store=revocation_store,
                now=now,
            )
            if binding is None:
                return False
            return self._can_transition_locked(binding.status, norm_status)

    def cancel_task(
        self,
        task_id: str,
        *,
        expected_seq: int | None = None,
        allow_terminal: bool = False,
        revocation_store: Any = None,
        now: float | None = None,
    ) -> TaskBinding | None:
        """Cancel/invalidate a bound task atomically verifying seq, active state, expiry, and revocation."""
        with self._lock:
            binding = self._validate_binding_commit_locked(
                task_id,
                expected_seq=expected_seq,
                allow_terminal=allow_terminal,
                revocation_store=revocation_store,
                now=now,
            )
            if binding is None or not self._can_transition_locked(binding.status, "cancelled"):
                return None
            self._bump_seq_invalidate_locked(binding)
            return binding

    def invalidate_by_jti(self, revoked_jti: str) -> int:
        """Invalidate all tasks bound to a revoked JTI or leaf digest and bump their sequences."""
        if not revoked_jti:
            return 0
        count = 0
        with self._lock:
            for binding in self._tasks.values():
                if binding.invalidated:
                    continue
                if (
                    binding.root_jti == revoked_jti
                    or binding.leaf_digest == revoked_jti
                    or revoked_jti in binding.bound_jtis
                ):
                    self._bump_seq_invalidate_locked(binding)
                    count += 1
        return count

    def invalidate_all_delegated(self) -> int:
        """Fail closed by invalidating all delegated tasks and bumping their sequences."""
        count = 0
        with self._lock:
            for binding in self._tasks.values():
                if not binding.invalidated and binding.root_jti is not None:
                    self._bump_seq_invalidate_locked(binding)
                    count += 1
        return count

    def find_active_by_cancelled_params(
        self,
        params: Mapping[str, Any] | None,
        *,
        session_id: str | None = None,
        principal_key: str | None = None,
        now: float | None = None,
    ) -> TaskBinding | None:
        """Return an active bound task targeted by ``notifications/cancelled`` scoped to session/principal."""
        if not isinstance(params, Mapping):
            return None
        current_now = time.time() if now is None else float(now)
        with self._lock:
            self._prune_expired_locked(current_now)
            raw_tid = params.get("taskId")
            if isinstance(raw_tid, str) and raw_tid:
                binding = self._tasks.get(raw_tid)
                if binding is not None and self._is_active_entry(binding):
                    if principal_key is None or hmac.compare_digest(
                        binding.principal_key.encode("utf-8"), principal_key.encode("utf-8")
                    ):
                        return binding
            if "requestId" in params and params["requestId"] is not None:
                req_id = params["requestId"]
                for binding in self._tasks.values():
                    if not self._is_active_entry(binding):
                        continue
                    if session_id is not None and binding.origin_session_id != session_id:
                        continue
                    if principal_key is not None and not hmac.compare_digest(
                        binding.principal_key.encode("utf-8"), principal_key.encode("utf-8")
                    ):
                        continue
                    orig_id = binding.origin_request_id
                    if orig_id is not None and type(orig_id) is type(req_id) and orig_id == req_id:
                        return binding
        return None
