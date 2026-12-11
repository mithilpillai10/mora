"""Regression coverage for signed MCP08 audit checkpoints and gateway wiring."""

from __future__ import annotations

import base64
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import stat
import sys
from threading import Barrier, Event, Thread
from time import monotonic
import traceback
from typing import Any, AsyncIterator

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi.testclient import TestClient
import httpx
from mcp import ClientSession, StdioServerParameters, stdio_client
import pytest

import config
import proxy
from api.main import app
from logger import emit, get_event_bus
import tripwire.checkpoints as checkpoints
from tripwire.audit_chain import AuditChainWriter, companion_chain_path, verify_audit_chain
from tripwire.checkpoints import (
    CheckpointDeliveryError,
    CheckpointError,
    CheckpointPublisher,
    CheckpointStoreError,
    FileCheckpointStore,
    WebhookCheckpointSink,
    ed25519_key_id,
    generate_ed25519_keypair,
    load_private_key,
    load_public_key,
    sign_checkpoint,
    verify_audit_chain_with_checkpoints,
    verify_checkpoint,
)
from tripwire.cli import main, mask_secrets
from tripwire.downstream_env import passthrough_credentials, restrict_private_key_permissions


@pytest.fixture
def keys(tmp_path: Path) -> tuple[Path, Path]:
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    generate_ed25519_keypair(private, public)
    return private, public


def _body(key_id: str, **changes: Any) -> dict[str, Any]:
    return {
        "version": 1, "log_id": "mora-東京", "genesis_hash": "1" * 64, "seq": 1,
        "head_hash": "1" * 64, "ts": datetime.now(timezone.utc).isoformat(), "key_id": key_id,
        **changes,
    }


def _append_events(writer: AuditChainWriter, count: int, *, start: int = 1, label: str = "original") -> None:
    for number in range(start, start + count):
        event = {"id": f"{label}-{number}", "ts": f"2026-12-06T00:00:{number:02d}Z"}
        with writer.audit_path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event) + "\n")
        writer.append(event)


def _write_store(path: Path, *checkpoints: dict[str, Any]) -> None:
    path.write_text("".join(json.dumps(record) + "\n" for record in checkpoints), encoding="utf-8")


def _verify(events: Path, store: Path, public: Path, **options: Any) -> tuple[bool, dict[str, Any]]:
    return verify_audit_chain_with_checkpoints(
        events, checkpoint_store_path=store, public_key_path=public, **options,
    )


@pytest.fixture
def anchored(tmp_path: Path, keys: tuple[Path, Path]) -> tuple[AuditChainWriter, CheckpointPublisher, Path]:
    writer = AuditChainWriter(tmp_path / "events.jsonl")
    _append_events(writer, 7)
    external = tmp_path / "external"
    external.mkdir()
    publisher = CheckpointPublisher(FileCheckpointStore(external / "anchors.jsonl"), load_private_key(keys[0]))
    publisher.publish(writer.audit_path)
    return writer, publisher, keys[1]


def test_ed25519_key_and_canonical_signature_roundtrip(
    keys: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    private_path, public_path = keys
    private, public = load_private_key(private_path), load_public_key(public_path)
    monkeypatch.setenv(config.CHECKPOINT_PRIVATE_KEY_PEM_ENV, private_path.read_text(encoding="ascii"))
    assert private_path.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    assert public_path.read_bytes().startswith(b"-----BEGIN PUBLIC KEY-----")
    if os.name == "posix":
        assert stat.S_IMODE(private_path.stat().st_mode) == 0o600
    key_id = hashlib.sha256(public.public_bytes_raw()).hexdigest()[:16]
    assert key_id == ed25519_key_id(load_private_key().public_key()) == ed25519_key_id(public)
    body = _body(key_id)
    envelope = sign_checkpoint(body, private)
    assert sign_checkpoint(dict(reversed(list(body.items()))), private) == envelope
    assert verify_checkpoint(envelope, public) is None
    expected = b"tripwire-mcp08-checkpoint-v1\n" + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    public.verify(base64.b64decode(envelope["signature_b64"], validate=True), expected)


@pytest.mark.parametrize("kind", ["RSA", "ECDSA"])
def test_reject_non_ed25519_keyfiles(tmp_path: Path, kind: str) -> None:
    if kind == "RSA":
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        private = ec.generate_private_key(ec.SECP256R1())
    private_path, public_path = tmp_path / "private.pem", tmp_path / "public.pem"
    private_path.write_bytes(private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    restrict_private_key_permissions(private_path)
    public_path.write_bytes(private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    with pytest.raises(CheckpointError, match="must be Ed25519"):
        load_private_key(private_path)
    with pytest.raises(CheckpointError, match="must be Ed25519"):
        load_public_key(public_path)


@pytest.mark.parametrize("changes", [
    {"version": 2}, {"version": True}, {"seq": 0}, {"seq": True}, {"genesis_hash": "G" * 64},
    {"head_hash": "0" * 63}, {"key_id": "0" * 16}, {"log_id": " "},
    {"ts": "2026-12-06T12:00:00+05:30"}, {"ts": "2026-02-31T12:00:00Z"}, {"extra": 1},
])
def test_reject_invalid_signed_fields(keys: tuple[Path, Path], changes: dict[str, Any]) -> None:
    private, public = load_private_key(keys[0]), load_public_key(keys[1])
    body = _body(ed25519_key_id(public))
    with pytest.raises(CheckpointError):
        sign_checkpoint({**body, **changes}, private)
    with pytest.raises(CheckpointError):
        verify_checkpoint({**sign_checkpoint(body, private), **changes}, public)


@pytest.mark.parametrize("mode,owner", [(0o640, 123), (0o604, 123), (0o600, 456)])
def test_private_key_permissions_are_checked_on_open_descriptor(
    keys: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, mode: int, owner: int,
) -> None:
    path = keys[0]
    original_fstat = os.fstat
    original = path.stat()
    checked = []

    def fstat(fd: int) -> os.stat_result:
        attributes = original_fstat(fd)
        if not os.path.samestat(attributes, original):
            return attributes
        checked.append(fd)
        fields = list(attributes)
        fields[stat.ST_MODE] = stat.S_IFREG | mode
        fields[stat.ST_UID] = owner
        return os.stat_result(fields)

    monkeypatch.setattr(checkpoints, "_OS_NAME", "posix")
    monkeypatch.setattr(checkpoints.os, "geteuid", lambda: 123, raising=False)
    monkeypatch.setattr(checkpoints.os, "fstat", fstat)
    with pytest.raises(CheckpointError, match="owned by the signer and inaccessible to group and other users"):
        load_private_key(path)
    assert len(checked) == 1


@pytest.mark.parametrize("token,reason", [
    ("true", "positive integer"), ("1.0", "positive integer"), ("NaN", "non-finite"),
    ("Infinity", "non-finite"), ("-Infinity", "non-finite"), ("1e999", "non-finite"),
    ("9" * 5000, "limit"),
])
def test_checkpoint_verification_rejects_invalid_sequence_tokens(
    anchored: tuple[AuditChainWriter, CheckpointPublisher, Path], token: str, reason: str,
) -> None:
    writer, publisher, public = anchored
    store = publisher.store.path
    record = store.read_text(encoding="utf-8").replace('"seq":7', f'"seq":{token}')
    store.write_text(record, encoding="utf-8")
    ok, report = _verify(writer.audit_path, store, public)
    assert not ok and not report["checkpoint_verified"] and reason in report["reason"]


def test_verify_intact_history_with_and_without_unanchored_tail(
    anchored: tuple[AuditChainWriter, CheckpointPublisher, Path],
) -> None:
    writer, publisher, public = anchored
    events, store = writer.audit_path, publisher.store.path
    anchor = publisher.store.load_all()[0]
    ok, report = _verify(events, store, public, require_zero_unanchored=True)
    assert ok
    assert report == {
        "checkpoint_verified": True, "verified_events": 7, "first_tampered_seq": None,
        "head_hash": anchor["head_hash"], "reason": "audit chain and checkpoints verified",
        "log_id": anchor["log_id"], "key_id": anchor["key_id"], "anchored_seq": 7,
        "anchored_head_hash": anchor["head_hash"], "unanchored_tail_events": 0, "checkpoint_count": 1,
    }
    _append_events(writer, 2, start=8)
    assert _verify(events, store, public)[0]
    ok, report = _verify(events, store, public, require_zero_unanchored=True)
    assert not ok and report["checkpoint_verified"] and report["unanchored_tail_events"] == 2


def test_tail_truncation_only_fails_with_external_checkpoint(
    anchored: tuple[AuditChainWriter, CheckpointPublisher, Path],
) -> None:
    writer, publisher, public = anchored
    for path in (writer.audit_path, writer.chain_path):
        path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:5]))
    ok, report = verify_audit_chain(writer.audit_path, writer.chain_path)
    assert ok and report["verified_events"] == 5
    ok, report = _verify(writer.audit_path, publisher.store.path, public)
    assert not ok and "tail truncation / rollback detected" in report["reason"]


@pytest.mark.parametrize("prefix", [0, 3])
def test_detect_history_replacement_at_genesis_or_anchored_head(
    anchored: tuple[AuditChainWriter, CheckpointPublisher, Path], prefix: int,
) -> None:
    writer, publisher, public = anchored
    for path in (writer.audit_path, writer.chain_path):
        path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:prefix]))
    _append_events(AuditChainWriter(writer.audit_path), 8 - prefix, start=prefix + 1, label="replacement")
    assert verify_audit_chain(writer.audit_path)[0]
    ok, report = _verify(writer.audit_path, publisher.store.path, public)
    assert not ok and "history replacement / fork detected" in report["reason"]
    assert ("genesis" in report["reason"]) == (prefix == 0)
    with pytest.raises(CheckpointError, match="history replacement / fork detected"):
        publisher.publish(writer.audit_path)
    assert len(publisher.store.load_all()) == 1


@pytest.mark.parametrize("tamper", ["field", "signature", "algorithm", "wrong_key", "json", "duplicate_key", "equivocation", "rollback"])
def test_checkpoint_store_tampering_fails_closed(
    anchored: tuple[AuditChainWriter, CheckpointPublisher, Path], keys: tuple[Path, Path],
    tmp_path: Path, tamper: str,
) -> None:
    writer, publisher, public = anchored
    store = publisher.store.path
    original = publisher.store.load_all()[0]
    if tamper in {"json", "duplicate_key"}:
        with store.open("ab") as stream:
            stream.write(b"{invalid json\n" if tamper == "json" else b'{"seq":7,"seq":7}\n')
        with pytest.raises(CheckpointStoreError, match="line 2"):
            publisher.store.load_all()
    elif tamper == "wrong_key":
        public = tmp_path / "other-public.pem"
        generate_ed25519_keypair(tmp_path / "other-private.pem", public)
    elif tamper in {"equivocation", "rollback"}:
        private = load_private_key(keys[0])
        body = {name: value for name, value in original.items() if name not in {"sig_alg", "signature_b64"}}
        other = sign_checkpoint({**body, "seq": 6 if tamper == "rollback" else 7, "head_hash": "b" * 64}, private)
        with pytest.raises(CheckpointStoreError, match=tamper):
            publisher.store.append(other)
        _write_store(store, original, other)
    else:
        changes = {
            "field": {"seq": 8}, "signature": {"signature_b64": base64.b64encode(bytes(64)).decode("ascii")},
            "algorithm": {"sig_alg": "unknown"},
        }
        _write_store(store, {**original, **changes[tamper]})
    ok, report = _verify(writer.audit_path, store, public)
    assert not ok and not report["checkpoint_verified"]
    if tamper in {"equivocation", "rollback"}:
        assert tamper in report["reason"]


def test_store_disambiguation_and_cross_log_replay(
    anchored: tuple[AuditChainWriter, CheckpointPublisher, Path], keys: tuple[Path, Path], tmp_path: Path,
) -> None:
    writer, publisher, public = anchored
    store = publisher.store.path
    other = AuditChainWriter(tmp_path / "other-events.jsonl")
    _append_events(other, 7, label="other-log")
    ok, report = _verify(other.audit_path, store, public, log_id=publisher.log_id)
    assert not ok and "genesis hash mismatch" in report["reason"]
    other_publisher = CheckpointPublisher(publisher.store, load_private_key(keys[0]), log_id="other")
    other_record = other_publisher.publish(other.audit_path)
    ok, report = _verify(writer.audit_path, store, public)
    assert not ok and "disambiguate" in report["reason"]
    assert _verify(other.audit_path, store, public, log_id="other")[0]
    assert not _verify(other.audit_path, store, public, log_id="absent")[0]

    # Unselected records still have to authenticate.
    other_record["head_hash"] = "b" * 64
    _write_store(store, publisher.store.load_all()[0], other_record)
    ok, report = _verify(writer.audit_path, store, public, log_id=publisher.log_id)
    assert not ok and "signature verification failed" in report["reason"]


def test_all_matching_anchors_must_match_the_local_history(
    anchored: tuple[AuditChainWriter, CheckpointPublisher, Path], keys: tuple[Path, Path],
) -> None:
    writer, publisher, public = anchored
    latest = publisher.store.load_all()[0]
    older = sign_checkpoint(_body(latest["key_id"], log_id=latest["log_id"], genesis_hash=latest["genesis_hash"],
                                  seq=2, head_hash="b" * 64), load_private_key(keys[0]))
    _write_store(publisher.store.path, older, latest)
    ok, report = _verify(writer.audit_path, publisher.store.path, public)
    assert not ok and "fork detected at checkpoint sequence 2" in report["reason"]


def test_store_atomic_progress_check_for_concurrent_appenders(tmp_path: Path, keys: tuple[Path, Path]) -> None:
    path = tmp_path / "checkpoints.jsonl"
    private = load_private_key(keys[0])
    key_id = ed25519_key_id(private.public_key())
    start = Barrier(2)

    def append(hash_character: str) -> bool:
        record = sign_checkpoint(_body(key_id, seq=2, head_hash=hash_character * 64), private)
        start.wait(timeout=5)
        try:
            FileCheckpointStore(path).append(record)
        except CheckpointStoreError as exc:
            assert "equivocation" in str(exc)
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(append, ("a", "b"))) == [False, True]
    store = FileCheckpointStore(path)
    record, = store.load_all()
    path.write_bytes(path.read_bytes().rstrip(b"\n"))
    store.append(record)
    assert store.load_all() == [record, record]


@pytest.fixture
def webhook() -> Iterator[tuple[str, list[tuple[dict[str, Any], bytes]]]]:
    requests: list[tuple[dict[str, Any], bytes]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            requests.append((dict(self.headers), self.rfile.read(int(self.headers["Content-Length"]))))
            if self.path == "/reject":
                self.send_response(403, self.headers.get("Authorization"))
            elif self.path.startswith("/redirect"):
                self.send_response(int(self.path.rsplit("/", 1)[-1]) if self.path != "/redirect" else 307)
                self.send_header("Location", "/next")
            elif self.path == "/retry" and len(requests) < 3:
                self.send_response(503)
            else:
                self.send_response(201)
            self.end_headers()

        def do_GET(self) -> None:
            requests.append((dict(self.headers), b""))
            self.send_response(201)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", requests
        finally:
            server.shutdown()
            thread.join()


def test_webhook_payload_and_safe_delivery_errors(
    webhook: tuple[str, list[tuple[dict[str, Any], bytes]]], keys: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    url, requests = webhook
    private = load_private_key(keys[0])
    record = sign_checkpoint(_body(ed25519_key_id(private.public_key())), private)
    token = "local-test-token"
    sink = WebhookCheckpointSink(url, bearer_token=token, timeout=60, allow_insecure_localhost=True)
    assert sink._timeout == 10.0
    sink.append(record)
    headers, payload = requests[0]
    assert headers["Content-Type"] == "application/json"
    assert headers["Authorization"] == f"Bearer {token}"
    assert payload == json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    for route in ("/reject", "/redirect"):
        sink = WebhookCheckpointSink(url + route, bearer_token=token, allow_insecure_localhost=True)
        with pytest.raises(CheckpointDeliveryError) as caught:
            sink.append(record)
        assert token not in "".join(traceback.format_exception(caught.value))
    assert len(requests) == 3
    assert token not in capsys.readouterr().err


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_webhook_refuses_each_redirect(
    webhook: tuple[str, list[tuple[dict[str, Any], bytes]]], keys: tuple[Path, Path], status: int,
) -> None:
    url, requests = webhook
    private = load_private_key(keys[0])
    record = sign_checkpoint(_body(ed25519_key_id(private.public_key())), private)
    sink = WebhookCheckpointSink(f"{url}/redirect/{status}", allow_insecure_localhost=True)
    with pytest.raises(CheckpointDeliveryError, match="rejected delivery"):
        sink.append(record)
    assert len(requests) == 1
    assert sink.delivery_status["failed"] == 1


def test_webhook_retries_identical_signed_bytes(
    webhook: tuple[str, list[tuple[dict[str, Any], bytes]]], keys: tuple[Path, Path],
) -> None:
    url, requests = webhook
    private = load_private_key(keys[0])
    record = sign_checkpoint(_body(ed25519_key_id(private.public_key())), private)
    sink = WebhookCheckpointSink(url + "/retry", allow_insecure_localhost=True)
    sink.append(record)
    assert len(requests) == 3 and len({payload for _, payload in requests}) == 1
    assert sink.delivery_status == {"delivered": 1, "failed": 0, "dropped": 0, "last_error": None}


def test_webhook_closes_stream_without_iterating_body(
    keys: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    private = load_private_key(keys[0])
    record = sign_checkpoint(_body(ed25519_key_id(private.public_key())), private)
    sink = WebhookCheckpointSink("https://receiver.example.invalid")
    closed, consumed = Event(), Event()

    class HeaderOnlyResponse(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            consumed.set()
            yield b"fixture"

        def close(self) -> None:
            closed.set()

    def respond(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        return httpx.Response(200, headers={"Content-Length": "1073741824"}, stream=HeaderOnlyResponse())

    monkeypatch.setattr(sink, "_create_client", lambda _timeout: httpx.Client(transport=httpx.MockTransport(respond)))
    sink.append(record)
    assert closed.is_set()
    assert not consumed.is_set()
    assert sink.delivery_status["delivered"] == 1


def test_webhook_close_drains_admitted_deliveries(
    keys: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    private = load_private_key(keys[0])
    body = _body(ed25519_key_id(private.public_key()))
    records = [sign_checkpoint(body | {"seq": seq}, private) for seq in (1, 2, 3)]
    sink = WebhookCheckpointSink("https://receiver.example.invalid", timeout=3.0, drain_timeout=2.0)
    entered, proceed = Event(), Event()
    delivered = []

    def respond(request: httpx.Request) -> httpx.Response:
        seq = json.loads(request.content)["seq"]
        if seq == 1:
            entered.set()
            assert proceed.wait(2)
        delivered.append(seq)
        return httpx.Response(204)

    monkeypatch.setattr(sink, "_create_client", lambda _timeout: httpx.Client(transport=httpx.MockTransport(respond)))
    sink.enqueue(records[0])
    assert entered.wait(1)
    sink.enqueue(records[1])
    closer = Thread(target=sink.close)
    closer.start()
    try:
        with sink._ready:
            assert sink._ready.wait_for(lambda: sink._closing, timeout=1)
        sink.enqueue(records[2])
    finally:
        proceed.set()
        closer.join(timeout=3)
    assert not closer.is_alive()
    assert delivered == [1, 2]
    assert sink.delivery_status["delivered"] == 2
    assert sink.delivery_status["failed"] == 0
    assert sink.delivery_status["dropped"] == 1


def test_webhook_can_disable_ambient_proxies(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("https_proxy", "http://proxy.example.invalid:8080")
    default = WebhookCheckpointSink("https://receiver.example.invalid")
    direct = WebhookCheckpointSink("https://receiver.example.invalid", trust_env_proxies=False)
    default_client = default._create_client(1.0)
    direct_client = direct._create_client(1.0)
    try:
        assert default._trust_env_proxies is True and default_client.trust_env is True
        assert direct._trust_env_proxies is False and direct_client.trust_env is False
    finally:
        default_client.close()
        direct_client.close()


def test_webhook_total_deadline_includes_uninterruptible_transport(
    keys: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    private = load_private_key(keys[0])
    record = sign_checkpoint(_body(ed25519_key_id(private.public_key())), private)
    sink = WebhookCheckpointSink("https://receiver.example.invalid", timeout=0.1)
    release, started, finished = Event(), Event(), Event()
    closed = Event()

    class StalledClient:
        def stream(self, *args: Any, **kwargs: Any) -> Any:
            started.set()
            release.wait(3)
            finished.set()
            raise OSError("synthetic transport failed")

        def close(self) -> None:
            closed.set()
            release.set()

    monkeypatch.setattr(sink, "_create_client", lambda _timeout: StalledClient())
    try:
        start = monotonic()
        with pytest.raises(CheckpointDeliveryError, match="deadline exceeded"):
            sink.append(record)
        assert started.is_set() and closed.is_set()
        assert monotonic() - start < 0.75
        assert sink.delivery_status["failed"] == 1
    finally:
        release.set()
        assert finished.wait(1)


def test_stalled_webhook_does_not_hold_event_lock_or_prevent_publication(
    keys: tuple[Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    received, release = Event(), Event()

    class StalledReceiver(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers["Content-Length"]))
            received.set()
            release.wait(5)
            self.send_error(403)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    events = tmp_path / "events.jsonl"
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", events)
    store = FileCheckpointStore(tmp_path / "checkpoints.jsonl")
    bus = get_event_bus()
    subscriber = bus.subscribe()
    with ThreadingHTTPServer(("127.0.0.1", 0), StalledReceiver) as server, ThreadPoolExecutor(2) as writers:
        receiver = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        receiver.start()
        sink = WebhookCheckpointSink(
            f"http://127.0.0.1:{server.server_port}", allow_insecure_localhost=True,
            queue_capacity=1, drain_timeout=0.05,
        )
        publisher = CheckpointPublisher(store, load_private_key(keys[0]), webhook=sink)
        writer = AuditChainWriter(events, checkpoint_callback=publisher.publish, checkpoint_interval_events=1,
                                  checkpoint_close=sink.close)

        def write(label: str) -> None:
            emit({"id": label, "type": "task_start", "session_id": "checkpoint-test"}, audit_chain=writer)

        try:
            first = writers.submit(write, "first")
            assert received.wait(2)
            first.result(timeout=1)
            writers.submit(write, "second").result(timeout=1)
            write("third")
            assert [subscriber.get_nowait()["id"] for _ in range(3)] == ["first", "second", "third"]
            assert [record["seq"] for record in store.load_all()] == [1, 2, 3]
            assert _verify(events, store.path, keys[1], require_zero_unanchored=True)[0]
            assert sink.delivery_status["dropped"] == 1
            writers.submit(writer.close).result(timeout=0.75)
            assert sink.delivery_status["dropped"] == 2
            release.set()
            assert sink._worker is not None
            sink._worker.join(1)
            assert sink.delivery_status["failed"] == 1
        finally:
            release.set()
            bus.unsubscribe(subscriber)
            server.shutdown()
            receiver.join()


@pytest.mark.parametrize("url, allow_local", [
    ("http://localhost", False), ("http://127.0.0.1", False), ("http://example.invalid", True),
    ("http://localhost.evil.invalid", True), ("http://localhost.", True), ("http://[::1]", True),
    ("https://user:password@example.invalid", False),
])
def test_webhook_rejects_disallowed_urls(url: str, allow_local: bool) -> None:
    with pytest.raises(CheckpointDeliveryError):
        WebhookCheckpointSink(url, allow_insecure_localhost=allow_local)


def test_cli_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    store, events = tmp_path / "anchors.jsonl", tmp_path / "events.jsonl"
    keygen = ["checkpoint-keygen", "--private-key", str(private), "--public-key", str(public)]
    assert main(keygen) == 0
    key_id = json.loads(capsys.readouterr().out)["key_id"]
    assert main(keygen) == 1
    assert "--force" in capsys.readouterr().err
    assert main([*keygen, "--force"]) == 0
    assert json.loads(capsys.readouterr().out)["key_id"] != key_id

    create = ["checkpoint-create", str(events), "--private-key", str(private), "--store", str(store),
              "--log-id", "cli-log"]
    assert main(create) == 1 and not store.exists()
    writer = AuditChainWriter(events)
    _append_events(writer, 3)
    assert main(create) == 0
    assert json.loads(capsys.readouterr().out)["anchored_seq"] == 3
    verify = ["verify-audit", str(events)]
    assert main([*verify, "--checkpoint-store", str(store)]) == 2
    assert main([*verify, "--public-key", str(public)]) == 2
    verify += ["--checkpoint-store", str(store), "--public-key", str(public), "--log-id", "cli-log"]
    assert main(verify) == 0
    assert json.loads(capsys.readouterr().out)["checkpoint_verified"]
    _append_events(writer, 1, start=4)
    assert main([*verify, "--require-zero-unanchored"]) == 1
    assert json.loads(capsys.readouterr().out)["unanchored_tail_events"] == 1
    writer.chain_path.write_bytes(b"")
    assert main(create) == 1 and len(FileCheckpointStore(store).load_all()) == 1


@pytest.mark.parametrize("target", ["events", "chain"])
@pytest.mark.parametrize("nested", [False, True])
def test_audit_and_checkpoint_cli_reject_duplicate_json_keys(
    tmp_path: Path, keys: tuple[Path, Path], capsys: pytest.CaptureFixture[str], target: str, nested: bool,
) -> None:
    writer = AuditChainWriter(tmp_path / "events.jsonl")
    event = {"id": "duplicate-key", "ts": "2026-12-06T00:00:01Z", "extra": {"name": 2}}
    writer.audit_path.write_text(json.dumps(event) + "\n", encoding="utf-8")
    writer.append(event)
    if target == "chain":
        raw = writer.chain_path.read_bytes().replace(b"{", b'{"extra":{"name":2},', 1)
        writer.chain_path.write_bytes(raw)
    path = writer.audit_path if target == "events" else writer.chain_path
    # The last values are unchanged so a permissive parser would still verify the chain.
    raw = path.read_bytes()
    if nested:
        raw = raw.replace(b'"name":', b'"name":1,"name":', 1)
    else:
        raw = raw.replace(b"{", b'{"ts":null,', 1)
    path.write_bytes(raw)

    events, store = str(writer.audit_path), tmp_path / "checkpoints.jsonl"
    assert main(["verify-audit", events]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False and "duplicate JSON field" in report["reason"]
    assert main(["checkpoint-create", events, "--private-key", str(keys[0]), "--store", str(store)]) == 1
    assert "duplicate JSON field" in capsys.readouterr().err
    assert not store.exists()


def test_cli_webhook_failure_retains_file_anchor_without_leaking_token(
    tmp_path: Path, keys: tuple[Path, Path], webhook: tuple[str, list[tuple[dict[str, Any], bytes]]],
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    url, requests = webhook
    private, public = keys
    events, store = tmp_path / "events.jsonl", tmp_path / "checkpoints.jsonl"
    _append_events(AuditChainWriter(events), 1)
    token = "sensitive-webhook-token"
    monkeypatch.setenv("TEST_CHECKPOINT_BEARER", token)
    assert main(["checkpoint-create", str(events), "--private-key", str(private), "--store", str(store),
                 "--webhook", url + "/reject", "--webhook-token-env", "TEST_CHECKPOINT_BEARER",
                 "--allow-insecure-localhost"]) == 1
    assert requests[0][0]["Authorization"] == f"Bearer {token}"
    assert _verify(events, store, public)[0]
    output = capsys.readouterr()
    assert token not in output.out + output.err


def test_writer_publishes_every_interval_and_flushes_latest_head(tmp_path: Path, keys: tuple[Path, Path]) -> None:
    events, private, public = tmp_path / "events.jsonl", *keys
    store = FileCheckpointStore(tmp_path / "checkpoints.jsonl")
    publisher = CheckpointPublisher(store, load_private_key(private))
    writer = AuditChainWriter(events, checkpoint_callback=publisher.publish, checkpoint_interval_events=2)
    writer.flush()
    assert not store.path.exists()
    _append_events(writer, 5)
    assert [record["seq"] for record in store.load_all()] == [2, 4]
    original_events = events.read_bytes()
    writer.close()
    writer.flush()
    assert events.read_bytes() == original_events
    assert [record["seq"] for record in store.load_all()] == [2, 4, 5]
    assert _verify(events, store.path, public, require_zero_unanchored=True)[0]


def test_writer_can_retry_failed_callback_without_duplicate_chain_record(tmp_path: Path) -> None:
    calls = 0

    def fail_once(events: Path, chain: Path) -> None:
        nonlocal calls
        calls += 1
        assert verify_audit_chain(events, chain)[0]
        if calls == 1:
            raise CheckpointDeliveryError("first delivery failed")

    writer = AuditChainWriter(tmp_path / "events.jsonl", checkpoint_callback=fail_once, checkpoint_interval_events=1)
    with pytest.raises(CheckpointDeliveryError):
        _append_events(writer, 1)
    writer.flush()
    writer.close()
    assert calls == 2 and verify_audit_chain(writer.audit_path)[1]["verified_events"] == 1


def test_gateway_configuration_and_checkpoint_secret_redaction(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, keys: tuple[Path, Path],
) -> None:
    events, store = tmp_path / "events.jsonl", tmp_path / "checkpoints.jsonl"
    assert proxy._gateway_audit_writer(events, audit_chain=False) is None
    pem = keys[0].read_text(encoding="ascii")
    token_name, token = "MORA_TEST_CHECKPOINT_TOKEN", "secret-bearer-value"
    settings = {
        config.CHECKPOINT_PRIVATE_KEY_PEM_ENV: pem,
        config.CHECKPOINT_WEBHOOK_TOKEN_NAME_ENV: token_name,
        token_name: token,
        config.PASSTHROUGH_ENV_VAR: f"{config.CHECKPOINT_PRIVATE_KEY_PEM_ENV},{token_name}",
        config.CHECKPOINT_STORE_PATH_ENV: str(store),
        config.CHECKPOINT_INTERVAL_EVENTS_ENV: "1",
        config.CHECKPOINT_LOG_ID_ENV: "gateway",
    }
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", events)
    credentials = passthrough_credentials({})
    assert pem in credentials and token in credentials
    assert pem.splitlines()[1] in credentials
    child = proxy.get_downstream_env({token_name: token})
    assert token_name not in child and config.CHECKPOINT_PRIVATE_KEY_PEM_ENV not in child
    assert token not in mask_secrets(f"{token} {pem!r}", None)
    assert pem.splitlines()[1] not in mask_secrets(f"{token} {pem!r}", None)

    writer = proxy._gateway_audit_writer(events, audit_chain=False)
    assert writer is not None
    # The shared event logger protects checkpoint secrets even without proxy-supplied credentials.
    emit({"type": "tool_call", "session_id": "test", "tool": "example", "args": {"pem": pem, "token": token}},
         audit_chain=writer)
    contents = events.read_text(encoding="utf-8")
    assert token not in contents and pem.splitlines()[1] not in contents
    assert _verify(events, store, keys[1], log_id="gateway", require_zero_unanchored=True)[0]


def test_file_pem_is_redacted_from_gateway_stderr_events_and_websocket_replay(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, keys: tuple[Path, Path], capsys: pytest.CaptureFixture[str],
) -> None:
    events = tmp_path / "events.jsonl"
    store = tmp_path / "checkpoints.jsonl"
    pem = keys[0].read_bytes().decode("ascii")
    body = pem.splitlines()[1]
    monkeypatch.setenv(config.CHECKPOINT_STORE_PATH_ENV, str(store))
    monkeypatch.setenv(config.CHECKPOINT_PRIVATE_KEY_PATH_ENV, str(keys[0]))
    monkeypatch.delenv(config.CHECKPOINT_PRIVATE_KEY_PEM_ENV, raising=False)
    monkeypatch.delenv("TRIPWIRE_API_TOKEN", raising=False)
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", events)
    monkeypatch.setattr(config, "API_EVENTS_PATH", events)

    @asynccontextmanager
    async def echo_then_exit(
        params: StdioServerParameters, credentials: frozenset[str],
    ) -> AsyncIterator[ClientSession]:
        assert {pem, body} <= credentials
        proxy.log.warning("Synthetic gateway diagnostic: %r %s", pem, body)
        proxy.emit({"type": "tool_call", "session_id": "file-pem", "tool": "echo",
                    "args": {"original": pem, "line": body}})
        raise RuntimeError(f"Synthetic gateway failure: {pem!r} {body}")
        yield  # pragma: no cover

    monkeypatch.setattr(proxy, "downstream_client", echo_then_exit)
    handler = logging.StreamHandler(sys.stderr)
    proxy.log.addHandler(handler)
    try:
        policy = Path(__file__).resolve().parents[1] / "docs" / "examples" / "policy.toml"
        assert main(["--policy", str(policy), "--no-ml", "--events", str(events)]) == 3
    finally:
        proxy.log.removeHandler(handler)
    stderr = capsys.readouterr().err
    assert "Synthetic gateway diagnostic: '[MASKED]' [MASKED]" in stderr
    assert "Synthetic gateway failure: '[MASKED]' [MASKED]" in stderr
    assert body not in stderr and body not in events.read_text(encoding="utf-8")
    assert _verify(events, store, keys[1])[0]

    with TestClient(app) as client, client.websocket_connect("/ws?replay=1") as websocket:
        replay = websocket.receive_json()
    assert replay["args"] == {"original": "[MASKED]", "line": "[MASKED]"}


@pytest.mark.asyncio
async def test_gateway_stdio_publishes_periodic_and_final_checkpoints(
    tmp_path: Path, keys: tuple[Path, Path],
) -> None:
    repo = Path(__file__).resolve().parents[1]
    events, store = tmp_path / "events.jsonl", tmp_path / "anchors.jsonl"
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "tripwire", "--policy", "docs/examples/policy.toml", "--no-ml", "--events", str(events)],
        cwd=repo,
        env={
            config.CHECKPOINT_STORE_PATH_ENV: str(store),
            config.CHECKPOINT_PRIVATE_KEY_PATH_ENV: str(keys[0]),
            config.CHECKPOINT_INTERVAL_EVENTS_ENV: "2",
        },
    )
    async with stdio_client(params) as streams:
        async with ClientSession(*streams) as session:
            await session.initialize()
            for _ in range(3):
                assert (await session.list_tools()).tools
            assert [record["seq"] for record in FileCheckpointStore(store).load_all()] == [2]

    assert [record["seq"] for record in FileCheckpointStore(store).load_all()] == [2, 3]
    assert _verify(events, store, keys[1], require_zero_unanchored=True)[0]


def test_h7w1_custom_checkpoint_env_var_reserved_and_pem_redacted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, keys: tuple[Path, Path],
) -> None:
    pem = keys[0].read_text(encoding="ascii")
    pem_body_line = pem.splitlines()[1]
    custom_var = "CUSTOM_H7_CHECKPOINT_SIGNING_KEY"
    monkeypatch.setenv(custom_var, pem)
    monkeypatch.setenv(config.PASSTHROUGH_ENV_VAR, custom_var)

    loaded = load_private_key(env_var=custom_var)
    assert loaded.public_key().public_bytes_raw() == load_public_key(keys[1]).public_bytes_raw()

    child_env = proxy.get_downstream_env({})
    assert custom_var not in child_env

    events = tmp_path / "custom-env-events.jsonl"
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", events)
    bus = get_event_bus()
    sub = bus.subscribe()
    try:
        emit({"type": "tool_call", "session_id": "h7w1", "tool": "echo", "args": {"pem": pem, "line": pem_body_line}})
        broadcast = sub.get_nowait()
    finally:
        bus.unsubscribe(sub)
    on_disk = events.read_text(encoding="utf-8")
    assert pem_body_line not in on_disk
    assert pem_body_line not in json.dumps(broadcast)


def test_h7w1_stalled_webhook_cancels_on_deadline_and_close_without_wedging(
    keys: tuple[Path, Path],
) -> None:
    allow_fast = Event()
    release_stall = Event()
    stall_entered = Event()

    class SlowThenFastHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers["Content-Length"]))
            if not allow_fast.is_set():
                stall_entered.set()
                release_stall.wait(3)
            self.send_response(204)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            pass

    private = load_private_key(keys[0])
    record = sign_checkpoint(_body(ed25519_key_id(private.public_key())), private)

    with ThreadingHTTPServer(("127.0.0.1", 0), SlowThenFastHandler) as server:
        srv_thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        srv_thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}"
            # Confirm the server is accepting requests before measuring a deadline.
            allow_fast.set()
            WebhookCheckpointSink(url, timeout=3.0, allow_insecure_localhost=True).append(record)
            allow_fast.clear()
            deadline = 0.75
            sink = WebhookCheckpointSink(
                url,
                timeout=deadline,
                allow_insecure_localhost=True,
                drain_timeout=0.05,
            )
            start = monotonic()
            with pytest.raises(CheckpointDeliveryError, match="deadline exceeded"):
                sink.append(record)
            assert stall_entered.is_set()
            assert deadline * 0.9 <= monotonic() - start < 2.0
            assert not release_stall.is_set()

            # Subsequent delivery on the SAME sink must NOT be wedged!
            allow_fast.set()
            release_stall.set()
            sink.append(record)
            assert sink.delivery_status["delivered"] == 1
            assert sink.delivery_status["failed"] == 1

            # Queued stalled delivery cancels cleanly on close() without hanging.
            allow_fast.clear()
            stall_entered.clear()
            release_stall.clear()
            sink2 = WebhookCheckpointSink(
                url,
                timeout=5.0,
                allow_insecure_localhost=True,
                drain_timeout=0.05,
            )
            sink2.enqueue(record)
            assert stall_entered.wait(2)
            close_start = monotonic()
            sink2.close()
            assert monotonic() - close_start < 0.75
        finally:
            release_stall.set()
            server.shutdown()
            srv_thread.join()


def test_webhook_deadline_includes_slow_transport_setup(
    keys: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    starting, finish_setup, closed = Event(), Event(), Event()
    sink = WebhookCheckpointSink("http://127.0.0.1", timeout=0.3, allow_insecure_localhost=True)
    private = load_private_key(keys[0])
    record = sign_checkpoint(_body(ed25519_key_id(private.public_key())), private)
    setup_calls = []

    class Client:
        def close(self) -> None:
            closed.set()

    def slow_client(timeout: float) -> Client:
        setup_calls.append(timeout)
        starting.set()
        assert finish_setup.wait(3)
        return Client()

    monkeypatch.setattr(sink, "_create_client", slow_client)
    start = monotonic()
    try:
        with pytest.raises(CheckpointDeliveryError, match="deadline exceeded"):
            sink.append(record)
        assert starting.is_set()
        assert monotonic() - start < 1.5
        for _ in range(2):
            with pytest.raises(CheckpointDeliveryError, match="deadline exceeded"):
                sink.append(record)
        assert len(setup_calls) == 1
    finally:
        finish_setup.set()
    assert closed.wait(2)


def test_h7w1_rejects_broadly_readable_private_key_on_current_platform(
    tmp_path: Path, keys: tuple[Path, Path],
) -> None:
    broad_key = tmp_path / "broad_private.pem"
    broad_key.write_bytes(keys[0].read_bytes())
    if os.name == "posix":
        broad_key.chmod(0o644)
    with pytest.raises(CheckpointError, match="owned by the signer and inaccessible"):
        load_private_key(broad_key)


def test_h7w1_webhook_rejects_oversized_integer_timeouts_without_overflow() -> None:
    with pytest.raises(CheckpointDeliveryError):
        WebhookCheckpointSink("https://receiver.example.invalid", timeout=10**400)
    with pytest.raises(CheckpointDeliveryError):
        WebhookCheckpointSink("https://receiver.example.invalid", drain_timeout=10**400)
