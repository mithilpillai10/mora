"""Sign, publish, and verify external Ed25519 audit checkpoints."""

from __future__ import annotations

import base64
import binascii
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
import hashlib
from io import BytesIO
from itertools import pairwise
import json
import math
import os
from os import name as _OS_NAME
from pathlib import Path
import re
import stat
from threading import Condition, Event, Lock, Thread
from time import monotonic
from typing import Any, BinaryIO
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
import httpx

from tripwire.audit_chain import (
    AuditReadLimitError, _bounded_jsonl_lines, _check_jsonl_size, _strict_json_loads, _verify_audit_chain,
    companion_chain_path,
)
from tripwire.downstream_env import (
    is_windows_private_key_fd_secure,
    register_checkpoint_env_var,
    register_checkpoint_pem,
    write_key_file,
)


_DOMAIN = b"tripwire-mcp08-checkpoint-v1\n"
_BODY_FIELDS = {"version", "log_id", "genesis_hash", "seq", "head_hash", "ts", "key_id"}
_ENVELOPE_FIELDS = _BODY_FIELDS | {"sig_alg", "signature_b64"}
_UTC_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)", re.ASCII)
DEFAULT_LOG_ID = "default"


class CheckpointError(ValueError):
    """A checkpoint, signing key, or local ledger is invalid."""


class CheckpointStoreError(CheckpointError):
    """The external checkpoint store could not be read or updated safely."""


class CheckpointDeliveryError(CheckpointError):
    """A checkpoint webhook rejected delivery or could not be reached."""


class _RetryableDeliveryError(CheckpointDeliveryError):
    """A transient error that may clear within the delivery deadline."""


def _canonical_json(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def ed25519_key_id(public_key: Ed25519PublicKey) -> str:
    """Derive the checkpoint key identifier from the raw Ed25519 public key."""
    if not isinstance(public_key, Ed25519PublicKey):
        raise CheckpointError("checkpoint public key must be Ed25519")
    return hashlib.sha256(public_key.public_bytes_raw()).hexdigest()[:16]


def _write_key(path: Path, pem: bytes, mode: int, *, overwrite: bool) -> None:
    write_key_file(path, pem, mode, overwrite=overwrite, private=(mode == 0o600))


def _same_file(left: Path, right: Path) -> bool:
    return left.resolve() == right.resolve() or (
        left.exists() and right.exists() and left.samefile(right)
    )


def generate_ed25519_keypair(
    private_key_path: Path, public_key_path: Path, *, force: bool = False
) -> str:
    """Write an unencrypted Ed25519 PKCS#8/SPKI PEM keypair and return its key ID."""
    private_path, public_path = Path(private_key_path), Path(public_key_path)
    try:
        if _same_file(private_path, public_path):
            raise CheckpointError("checkpoint private and public key paths must differ")
        key = Ed25519PrivateKey.generate()
        public_key = key.public_key()
        private_pem = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        public_pem = public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        # Publish the public key first so a failed public write leaves the private key intact.
        previous_public = public_path.read_bytes() if force and public_path.exists() else None
        _write_key(public_path, public_pem, 0o644, overwrite=force)
        try:
            _write_key(private_path, private_pem, 0o600, overwrite=force)
        except OSError:
            if previous_public is None:
                public_path.unlink(missing_ok=True)
            else:
                _write_key(public_path, previous_public, 0o644, overwrite=True)
            raise
    except FileExistsError:
        raise CheckpointError("checkpoint key file already exists; use --force to replace the pair") from None
    except OSError:
        raise CheckpointError("cannot write checkpoint key pair") from None
    return ed25519_key_id(public_key)


def load_private_key(
    path: Path | None = None, env_var: str = "TRIPWIRE_CHECKPOINT_PRIVATE_KEY_PEM"
) -> Ed25519PrivateKey:
    """Load an unencrypted Ed25519 PEM private key from a path or environment variable."""
    if path is None:
        register_checkpoint_env_var(env_var)
    try:
        if path is None:
            pem = os.environ.get(env_var, "").encode("utf-8")
        else:
            key_path = Path(path)
            if _OS_NAME == "posix":
                fd = os.open(key_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                opener = os.fdopen(fd, "rb")
            else:
                opener = key_path.open("rb")
            with opener as stream:
                if _OS_NAME == "posix":
                    attributes = os.fstat(stream.fileno())
                    if (
                        not stat.S_ISREG(attributes.st_mode)
                        or attributes.st_mode & 0o077
                        or attributes.st_uid != os.geteuid()
                    ):
                        raise CheckpointError(
                            "checkpoint private key must be owned by the signer and inaccessible to group and other users"
                        )
                elif _OS_NAME == "nt":
                    if not is_windows_private_key_fd_secure(stream.fileno()):
                        raise CheckpointError(
                            "checkpoint private key must be owned by the signer and inaccessible to other local users"
                        )
                pem = stream.read()
        key = serialization.load_pem_private_key(pem, password=None)
    except CheckpointError:
        raise
    except (OSError, TypeError, ValueError, UnsupportedAlgorithm):
        raise CheckpointError("cannot load checkpoint private key as unencrypted PEM") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise CheckpointError("checkpoint private key must be Ed25519")
    register_checkpoint_pem(pem.decode("utf-8", errors="replace"))
    return key


def load_public_key(path: Path, *, max_bytes: int | None = None, pem: bytes | None = None) -> Ed25519PublicKey:
    """Load an Ed25519 PEM public key."""
    try:
        if pem is None:
            with Path(path).open("rb") as stream:
                pem = stream.read(max_bytes + 1 if max_bytes is not None else -1)
        if max_bytes is not None and len(pem) > max_bytes:
            raise AuditReadLimitError("audit input exceeds the verification byte limit")
        key = serialization.load_pem_public_key(pem)
    except AuditReadLimitError:
        raise
    except (OSError, ValueError, UnsupportedAlgorithm):
        raise CheckpointError("cannot load checkpoint public key as PEM") from None
    if not isinstance(key, Ed25519PublicKey):
        raise CheckpointError("checkpoint public key must be Ed25519")
    return key


def _validate_body(body: dict[str, Any]) -> None:
    if not isinstance(body, dict) or body.keys() != _BODY_FIELDS:
        raise CheckpointError("checkpoint body contains missing or unexpected fields")
    if type(body["version"]) is not int or body["version"] != 1:
        raise CheckpointError("unsupported checkpoint version")
    if type(body["seq"]) is not int or body["seq"] < 1:
        raise CheckpointError("checkpoint sequence must be a positive integer")
    if not isinstance(body["log_id"], str) or not body["log_id"].strip():
        raise CheckpointError("checkpoint log ID must be a nonempty string")
    try:
        body["log_id"].encode("utf-8")
    except UnicodeError:
        raise CheckpointError("checkpoint log ID must be valid UTF-8") from None
    for field, pattern in (("genesis_hash", r"[0-9a-fA-F]{64}"), ("head_hash", r"[0-9a-fA-F]{64}"),
                           ("key_id", r"[0-9a-f]{16}")):
        if not isinstance(body[field], str) or not re.fullmatch(pattern, body[field]):
            raise CheckpointError(f"invalid checkpoint {field}")
    ts = body["ts"]
    if not isinstance(ts, str) or not _UTC_TIMESTAMP.fullmatch(ts):
        raise CheckpointError("checkpoint timestamp must be UTC ISO-8601")
    try:
        datetime.fromisoformat(ts)
    except ValueError:
        raise CheckpointError("invalid checkpoint timestamp") from None


def _validate_envelope(checkpoint: dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    if not isinstance(checkpoint, dict) or checkpoint.keys() != _ENVELOPE_FIELDS:
        raise CheckpointError("checkpoint envelope contains missing or unexpected fields")
    body = {field: checkpoint[field] for field in _BODY_FIELDS}
    _validate_body(body)
    if checkpoint["sig_alg"] != "ed25519":
        raise CheckpointError("unsupported checkpoint signature algorithm")
    encoded = checkpoint["signature_b64"]
    if not isinstance(encoded, str) or len(encoded) != 88:
        raise CheckpointError("invalid checkpoint signature encoding")
    try:
        signature = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise CheckpointError("invalid checkpoint signature encoding") from None
    if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != encoded:
        raise CheckpointError("invalid checkpoint signature encoding")
    return body, signature


def sign_checkpoint(body: dict[str, Any], private_key: Ed25519PrivateKey) -> dict[str, Any]:
    """Validate and sign the versioned checkpoint body."""
    _validate_body(body)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise CheckpointError("checkpoint private key must be Ed25519")
    if body["key_id"] != ed25519_key_id(private_key.public_key()):
        raise CheckpointError("checkpoint key ID mismatch")
    signature = private_key.sign(_DOMAIN + _canonical_json(body))
    return {**body, "sig_alg": "ed25519", "signature_b64": base64.b64encode(signature).decode("ascii")}


def verify_checkpoint(checkpoint: dict[str, Any], public_key: Ed25519PublicKey) -> None:
    """Raise CheckpointError unless the envelope authenticates under the supplied public key."""
    body, signature = _validate_envelope(checkpoint)
    if body["key_id"] != ed25519_key_id(public_key):
        raise CheckpointError("checkpoint key ID mismatch")
    try:
        public_key.verify(signature, _DOMAIN + _canonical_json(body))
    except InvalidSignature:
        raise CheckpointError("checkpoint signature verification failed") from None


@contextmanager
def _store_lock(stream: BinaryIO, *, exclusive: bool) -> Iterator[None]:
    """Serialize store reads and check-and-append across processes."""
    if os.name == "nt":
        import msvcrt

        os.lseek(stream.fileno(), 0, os.SEEK_SET)
        msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK if exclusive else msvcrt.LK_RLCK, 1)
        try:
            yield
        finally:
            os.lseek(stream.fileno(), 0, os.SEEK_SET)
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        try:
            yield
        finally:
            fcntl.flock(stream, fcntl.LOCK_UN)


def _read_store(stream: BinaryIO, *, max_bytes: int | None = None) -> list[dict[str, Any]]:
    stream.seek(0)
    checkpoints = []
    for line_no, line in _bounded_jsonl_lines(stream, max_bytes=max_bytes):
        try:
            record = _strict_json_loads(line)
            _validate_envelope(record)
        except ValueError as exc:
            raise CheckpointStoreError(f"invalid checkpoint record on store line {line_no}: {exc}") from None
        checkpoints.append(record)
    return checkpoints


def _check_progress(previous: dict[str, Any], current: dict[str, Any]) -> None:
    if current["seq"] < previous["seq"]:
        raise CheckpointStoreError("checkpoint store sequence rollback detected")
    if current["seq"] == previous["seq"] and current["head_hash"].lower() != previous["head_hash"].lower():
        raise CheckpointStoreError("checkpoint store equivocation detected")


class FileCheckpointStore:
    """An append-only JSONL file on an independently retained path or volume."""

    def __init__(self, store_path: Path) -> None:
        self.path = Path(store_path)

    def load_all(self, *, max_bytes: int | None = None) -> list[dict[str, Any]]:
        """Load all records or raise CheckpointStoreError on the first invalid line."""
        try:
            with self.path.open("rb") as stream, _store_lock(stream, exclusive=False):
                return _read_store(stream, max_bytes=max_bytes)
        except OSError:
            raise CheckpointStoreError("cannot read checkpoint store") from None

    def append(
        self,
        checkpoint: dict[str, Any],
        *,
        validate_existing: Callable[[list[dict[str, Any]]], None] | None = None,
    ) -> None:
        """Append a checkpoint after checking store order and any publisher precondition."""
        _validate_envelope(checkpoint)
        line = _canonical_json(checkpoint) + b"\n"
        try:
            _check_jsonl_size(line)
        except ValueError as exc:
            raise CheckpointStoreError(str(exc)) from None
        try:
            with self.path.open("a+b") as stream, _store_lock(stream, exclusive=True):
                records = _read_store(stream)
                latest: dict[tuple[str, str], dict[str, Any]] = {}
                for record in (*records, checkpoint):
                    identity = (record["log_id"], record["genesis_hash"].lower())
                    if identity in latest:
                        _check_progress(latest[identity], record)
                    latest[identity] = record
                if validate_existing is not None:
                    validate_existing(records)
                if stream.seek(0, os.SEEK_END):
                    stream.seek(-1, os.SEEK_END)
                    if stream.read(1) != b"\n":
                        stream.write(b"\n")
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
        except OSError:
            raise CheckpointStoreError("cannot append to checkpoint store") from None


_MAX_WEBHOOK_TIMEOUT_INPUT_S = 86_400


def _validate_webhook_seconds(value: Any, *, positive: bool, message: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CheckpointDeliveryError(message)
    if isinstance(value, int):
        if (value <= 0 if positive else value < 0) or value > _MAX_WEBHOOK_TIMEOUT_INPUT_S:
            raise CheckpointDeliveryError(message)
        return float(value)
    if not math.isfinite(value) or (value <= 0 if positive else value < 0) or value > _MAX_WEBHOOK_TIMEOUT_INPUT_S:
        raise CheckpointDeliveryError(message)
    return float(value)


class WebhookCheckpointSink:
    """Dispatch signed envelopes with bounded queueing, retries, and shutdown."""

    def __init__(
        self,
        url: str,
        timeout: float = 5.0,
        bearer_token: str | None = None,
        allow_insecure_localhost: bool = False,
        *,
        trust_env_proxies: bool = True,
        queue_capacity: int = 64,
        drain_timeout: float = 1.0,
    ) -> None:
        try:
            parsed = urlsplit(url)
            port = parsed.port
        except ValueError:
            raise CheckpointDeliveryError("invalid checkpoint webhook URL") from None
        if (not parsed.hostname or parsed.username is not None or parsed.fragment
                or port == 0 or re.search(r"[\x00-\x20\x7f]", url)):
            raise CheckpointDeliveryError("invalid checkpoint webhook URL")
        is_local_http = parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"}
        if parsed.scheme != "https" and not (allow_insecure_localhost and is_local_http):
            raise CheckpointDeliveryError("checkpoint webhook requires HTTPS or explicitly allowed localhost HTTP")
        timeout_val = _validate_webhook_seconds(
            timeout, positive=True, message="checkpoint webhook timeout must be positive and finite"
        )
        if type(queue_capacity) is not int or queue_capacity < 1:
            raise CheckpointDeliveryError("checkpoint webhook queue capacity must be a positive integer")
        drain_val = _validate_webhook_seconds(
            drain_timeout, positive=False, message="checkpoint webhook drain timeout must be finite and nonnegative"
        )
        if bearer_token is not None and not re.fullmatch(r"[\x21-\x7e]+", bearer_token):
            raise CheckpointDeliveryError("invalid checkpoint webhook bearer token")
        self._url = url
        self._timeout = min(timeout_val, 10.0)
        self._drain_timeout = drain_val
        self._headers = {"Content-Type": "application/json"}
        if bearer_token is not None:
            self._headers["Authorization"] = f"Bearer {bearer_token}"
        # Disable proxy routing for the explicitly allowed plaintext loopback endpoint.
        self._trust_env_proxies = bool(trust_env_proxies and not is_local_http)
        self._uses_tls = not is_local_http
        self._ready = Condition()
        self._pending: deque[bytes] = deque()
        self._queue_capacity = queue_capacity
        self._closing = False
        self._transport_stopped = False
        self._worker: Thread | None = None
        self._request: Thread | None = None
        self._client_lock = Lock()
        self._active_clients: set[httpx.Client] = set()
        self._active_cancels: set[Event] = set()
        self._outcomes: dict[str, Any] = {"delivered": 0, "failed": 0, "dropped": 0, "last_error": None}

    def _create_client(self, timeout: float) -> httpx.Client:
        return httpx.Client(
            trust_env=self._trust_env_proxies,
            # Plaintext loopback never uses a CA bundle. Loading it here can
            # consume a short delivery deadline before the request starts.
            verify=self._uses_tls,
            follow_redirects=False,
            headers=self._headers,
            timeout=httpx.Timeout(timeout),
        )

    @property
    def delivery_status(self) -> dict[str, Any]:
        """Return a snapshot of delivery counters and the latest sanitized error."""
        with self._ready:
            return self._outcomes.copy()

    def enqueue(self, checkpoint: dict[str, Any]) -> None:
        """Queue a durable envelope without waiting for HTTP, dropping the newest on overflow."""
        _validate_envelope(checkpoint)
        payload = _canonical_json(checkpoint)
        with self._ready:
            if self._closing or len(self._pending) >= self._queue_capacity:
                self._outcomes["dropped"] += 1
                self._outcomes["last_error"] = (
                    "checkpoint webhook dispatcher closed" if self._closing else "checkpoint webhook queue full"
                )
                return
            if self._worker is None:
                worker = Thread(target=self._dispatch, name="checkpoint-webhook", daemon=True)
                try:
                    worker.start()
                except (OSError, RuntimeError):
                    self._outcomes["dropped"] += 1
                    self._outcomes["last_error"] = "cannot start checkpoint webhook dispatcher"
                    return
                self._worker = worker
            self._pending.append(payload)
            self._ready.notify()

    def _dispatch(self) -> None:
        while True:
            with self._ready:
                self._ready.wait_for(lambda: self._pending or self._closing)
                if not self._pending:
                    return
                payload = self._pending.popleft()
            self._record_delivery(self._deliver(payload, queued=True))

    def _cancel_active_io(self) -> None:
        with self._client_lock:
            for ev in self._active_cancels:
                ev.set()
            clients = list(self._active_clients)
            self._active_clients.clear()
        for client in clients:
            with suppress(Exception):
                client.close()

    def close(self) -> None:
        """Stop accepting envelopes, wait up to drain_timeout, and cancel any active I/O."""
        with self._ready:
            self._closing = True
            self._ready.notify_all()
            worker = self._worker
        if worker is not None:
            worker.join(self._drain_timeout)
        with self._ready:
            self._transport_stopped = True
            if self._pending:
                self._outcomes["dropped"] += len(self._pending)
                self._outcomes["last_error"] = "checkpoint webhook drain deadline exceeded"
                self._pending.clear()
        self._cancel_active_io()

    def _record_delivery(self, error: str | None) -> None:
        with self._ready:
            if error is None:
                self._outcomes["delivered"] += 1
            else:
                self._outcomes["failed"] += 1
                self._outcomes["last_error"] = error

    def append(self, checkpoint: dict[str, Any]) -> None:
        """Deliver a one-shot checkpoint, reporting HTTP failure to the CLI caller."""
        _validate_envelope(checkpoint)
        error = self._deliver(_canonical_json(checkpoint))
        self._record_delivery(error)
        if error is not None:
            raise CheckpointDeliveryError(error)

    def _deliver(self, payload: bytes, *, queued: bool = False) -> str | None:
        cancel_event = Event()
        deadline = monotonic() + self._timeout

        client: httpx.Client | None = None
        error: str | None = "checkpoint webhook delivery failed"

        def attempt_delivery() -> None:
            nonlocal client, error
            try:
                client = self._create_client(self._timeout)
                with self._client_lock:
                    if not cancel_event.is_set():
                        self._active_clients.add(client)
                self._post_with_retries(client, payload, deadline, cancel_event)
                error = None
            except CheckpointDeliveryError as exc:
                error = str(exc)
            except Exception:
                # Connector exceptions can include credentials or request details.
                error = "checkpoint webhook delivery failed"
            finally:
                with self._client_lock:
                    if client is not None:
                        self._active_clients.discard(client)
                    self._active_cancels.discard(cancel_event)
                if client is not None:
                    with suppress(Exception):
                        client.close()

        request = Thread(target=attempt_delivery, name="checkpoint-webhook-http", daemon=True)
        while True:
            with self._ready:
                if self._transport_stopped or (self._closing and not queued):
                    return "checkpoint webhook dispatcher closed"
                remaining = deadline - monotonic()
                if remaining <= 0:
                    return "checkpoint webhook delivery deadline exceeded"
                previous = self._request
                if previous is None or not previous.is_alive():
                    with self._client_lock:
                        self._active_cancels.add(cancel_event)
                    try:
                        request.start()
                    except (OSError, RuntimeError):
                        with self._client_lock:
                            self._active_cancels.discard(cancel_event)
                        return "cannot start checkpoint webhook request"
                    self._request = request
                    break
            # A timed-out caller leaves its request thread holding the slot until it exits.
            previous.join(remaining)

        request.join(max(0.0, deadline - monotonic()))
        if request.is_alive():
            with self._client_lock:
                cancel_event.set()
                active_client = client if client in self._active_clients else None
                if active_client is not None:
                    self._active_clients.discard(active_client)
            if active_client is not None:
                with suppress(Exception):
                    active_client.close()
            return "checkpoint webhook delivery deadline exceeded"
        return error

    def _post_with_retries(
        self, client: httpx.Client, payload: bytes, deadline: float, cancel_event: Event
    ) -> None:
        for attempt in range(3):
            if cancel_event.is_set():
                raise CheckpointDeliveryError("checkpoint webhook delivery cancelled")
            remaining = deadline - monotonic()
            if remaining <= 0:
                break
            try:
                self._post(client, payload, remaining)
            except _RetryableDeliveryError:
                if cancel_event.is_set():
                    raise CheckpointDeliveryError("checkpoint webhook delivery cancelled") from None
                if attempt == 2 and monotonic() < deadline:
                    raise
            else:
                if monotonic() < deadline and not cancel_event.is_set():
                    return
                break
        raise CheckpointDeliveryError("checkpoint webhook delivery deadline exceeded")

    def _post(self, client: httpx.Client, payload: bytes, timeout: float) -> None:
        try:
            with client.stream("POST", self._url, content=payload, timeout=httpx.Timeout(timeout)) as response:
                status = response.status_code
        except (httpx.HTTPError, OSError):
            raise _RetryableDeliveryError("checkpoint webhook delivery failed") from None
        except ValueError:
            raise CheckpointDeliveryError("checkpoint webhook delivery failed") from None
        if 300 <= status < 400:
            raise CheckpointDeliveryError("checkpoint webhook rejected delivery")
        if status in (408, 429) or 500 <= status < 600:
            raise _RetryableDeliveryError("checkpoint webhook temporarily rejected delivery")
        if not 200 <= status < 300:
            raise CheckpointDeliveryError("checkpoint webhook rejected delivery")


def _select_checkpoints(
    records: list[dict[str, Any]], public_key: Ed25519PublicKey, log_id: str | None
) -> list[dict[str, Any]]:
    for record in records:
        verify_checkpoint(record, public_key)
    if log_id is None and len({record["log_id"] for record in records}) > 1:
        raise CheckpointError("multiple checkpoint log IDs found; specify --log-id to disambiguate")
    return [record for record in records if log_id is None or record["log_id"] == log_id]


def _check_anchored_history(records: list[dict[str, Any]], hashes: list[str]) -> None:
    for previous, current in pairwise(records):
        _check_progress(previous, current)
    if any(record["genesis_hash"].lower() != hashes[0] for record in records):
        raise CheckpointError("history replacement / fork detected: checkpoint genesis hash mismatch")
    if records and len(hashes) < records[-1]["seq"]:
        raise CheckpointError("tail truncation / rollback detected: local audit chain ends before latest checkpoint")
    for record in records:
        seq = record["seq"]
        if record["head_hash"].lower() != hashes[seq - 1]:
            raise CheckpointError(f"history replacement / fork detected at checkpoint sequence {seq}")


def verify_audit_chain_with_checkpoints(
    events_path: Path,
    chain_path: Path | None = None,
    checkpoint_store_path: Path | None = None,
    public_key_path: Path | None = None,
    *,
    log_id: str | None = None,
    require_zero_unanchored: bool = False,
) -> tuple[bool, dict[str, Any]]:
    """Verify the local chain and compare its history to an external checkpoint store."""
    hashes: list[str] = []
    ok, report = _verify_audit_chain(events_path, chain_path, hashes=hashes)
    if not ok:
        report.update(_empty_checkpoint_report(log_id))
        return False, report
    checkpoint_ok, checkpoint_report = verify_audit_checkpoints(
        hashes, checkpoint_store_path, public_key_path, log_id=log_id,
        require_zero_unanchored=require_zero_unanchored,
    )
    report.update(checkpoint_report)
    return checkpoint_ok, report


def _empty_checkpoint_report(log_id: str | None) -> dict[str, Any]:
    return dict(
        checkpoint_verified=False, log_id=log_id, key_id=None, anchored_seq=None,
        anchored_head_hash=None, unanchored_tail_events=None, checkpoint_count=0,
    )


def verify_audit_checkpoints(
    hashes: list[str],
    checkpoint_store_path: Path | None,
    public_key_path: Path | None,
    *,
    log_id: str | None = None,
    require_zero_unanchored: bool = False,
    max_bytes: int | None = None,
    contents: tuple[bytes, bytes] | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Compare verified local event digests to the independently retained checkpoints."""
    report = _empty_checkpoint_report(log_id)
    if not hashes:
        report["reason"] = "local audit chain has no verified events"
        return False, report
    try:
        if checkpoint_store_path is None or public_key_path is None:
            raise CheckpointError("checkpoint store and public key are both required")
        if contents is None:
            key = load_public_key(public_key_path, max_bytes=max_bytes)
            stored = FileCheckpointStore(checkpoint_store_path).load_all(max_bytes=max_bytes)
        else:
            store_bytes, key_bytes = contents
            key = load_public_key(public_key_path, max_bytes=max_bytes, pem=key_bytes)
            with BytesIO(store_bytes) as stream:
                stored = _read_store(stream, max_bytes=max_bytes)
        records = _select_checkpoints(stored, key, log_id)
        if not records:
            raise CheckpointError("no checkpoints match the requested audit log")
        latest = records[-1]
        report.update(log_id=latest["log_id"], key_id=latest["key_id"], checkpoint_count=len(records))
        _check_anchored_history(records, hashes)
        unanchored = len(hashes) - latest["seq"]
        report.update(
            checkpoint_verified=True, anchored_seq=latest["seq"], anchored_head_hash=latest["head_hash"],
            unanchored_tail_events=unanchored,
        )
        if require_zero_unanchored and unanchored:
            raise CheckpointError("audit chain contains unanchored tail events")
    except CheckpointError as exc:
        report["reason"] = str(exc)
        return False, report
    report["reason"] = "audit chain and checkpoints verified"
    return True, report


class CheckpointPublisher:
    """Verify the local history and publish its signed head to the configured sinks."""

    def __init__(
        self,
        store: FileCheckpointStore,
        private_key: Ed25519PrivateKey,
        *,
        log_id: str = DEFAULT_LOG_ID,
        webhook: WebhookCheckpointSink | None = None,
    ) -> None:
        self.store = store
        self.log_id = log_id
        self._private_key = private_key
        self._public_key = private_key.public_key()
        self._webhook = webhook

    def publish(self, events_path: Path, chain_path: Path | None = None) -> dict[str, Any]:
        """Verify before signing and retain the local anchor before optional webhook delivery."""
        events_path = Path(events_path)
        chain_path = Path(chain_path) if chain_path is not None else companion_chain_path(events_path)
        try:
            if _same_file(self.store.path, events_path) or _same_file(self.store.path, chain_path):
                raise CheckpointError("checkpoint store must be separate from the local audit files")
        except OSError:
            raise CheckpointError("cannot resolve checkpoint store path") from None

        hashes: list[str] = []
        ok, report = _verify_audit_chain(events_path, chain_path, hashes=hashes)
        if not ok:
            raise CheckpointError(f"cannot checkpoint an invalid local audit chain: {report['reason']}")
        if not hashes:
            raise CheckpointError("cannot checkpoint an empty local audit chain")
        checkpoint = sign_checkpoint({
            "version": 1, "log_id": self.log_id, "genesis_hash": hashes[0],
            "seq": len(hashes), "head_hash": hashes[-1],
            "ts": datetime.now(timezone.utc).isoformat(), "key_id": ed25519_key_id(self._public_key),
        }, self._private_key)

        def validate_existing(records: list[dict[str, Any]]) -> None:
            matching = _select_checkpoints(records, self._public_key, self.log_id)
            _check_anchored_history(matching, hashes)

        self.store.append(checkpoint, validate_existing=validate_existing)
        if self._webhook is not None:
            self._webhook.enqueue(checkpoint)
        return checkpoint
