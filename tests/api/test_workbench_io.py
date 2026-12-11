"""Regression coverage for Workbench ingress, log reads, and worker admission."""

from collections.abc import AsyncIterator
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Event, Thread, get_ident

from fastapi.testclient import TestClient
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx
import pytest

from api import main, workbench_io
import config
from tripwire.audit_chain import AuditChainWriter
from tripwire.checkpoints import CheckpointPublisher, FileCheckpointStore


@pytest.fixture(autouse=True)
def tokenless(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "API_TOKEN", "")
    monkeypatch.delenv("TRIPWIRE_API_TOKEN", raising=False)


@pytest.mark.parametrize("path", ["/run/B01?protected=false&agent=scripted", "/lab/run?protected=false"])
def test_run_origin_rejected_before_payload_validation(path: str) -> None:
    response = TestClient(main.app).post(path, headers={"Origin": "https://foreign.example"})
    assert response.status_code == 403
    assert response.json() == {"detail": "Origin not allowed"}


@pytest.mark.asyncio
@pytest.mark.parametrize(("path", "limit_name"), [
    ("/run/B01?protected=false&agent=scripted", "_MAX_RUN_BODY_BYTES"),
    ("/lab/run?protected=false", "_MAX_LAB_BODY_BYTES"),
])
async def test_run_stream_size_limit_precedes_parsing_and_lock(
    monkeypatch: pytest.MonkeyPatch, path: str, limit_name: str,
) -> None:
    monkeypatch.setattr(main, limit_name, 32)
    def unexpected_parse(*args: object) -> None:
        pytest.fail("Oversized body reached JSON parsing")

    monkeypatch.setattr(main, "_strict_json_loads", unexpected_parse)
    async def oversized() -> AsyncIterator[bytes]:
        yield b"x" * 32
        yield b"1"
        pytest.fail("The server read past the first overflowing chunk")

    async with main._RUN_LOCK:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
            assert (await client.post(path, content=oversized())).status_code == 413
            response = await client.post(path, content=b"{}", headers={"Content-Length": "33"})
            assert response.status_code == 413


@pytest.mark.parametrize(("path", "body"), [
    ("/run/B01?protected=false&agent=scripted", {"unexpected": True}),
    ("/lab/run?protected=false", {"task": "Check", "page_html": "<p>Check</p>", "unexpected": True}),
])
def test_run_body_rejects_extra_fields(path: str, body: dict[str, object]) -> None:
    assert TestClient(main.app).post(path, json=body).status_code == 422


@pytest.mark.asyncio
async def test_events_reads_recent_matches_with_byte_and_record_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    config.API_EVENTS_PATH.write_bytes(
        b'{"scenario_id":"old","n":0}\n' + b'{"scenario_id":"padding","n":1}\n' * 200
        + b'{"scenario_id":"new","n":2}\n{"scenario_id":"other","n":3}\n'
    )
    monkeypatch.setattr(config, "MAX_OVERVIEW_LOG_BYTES", 512)
    original = main._parse_log_event
    parsed = []
    event_loop_thread = get_ident()

    def parse(record: bytes) -> dict | None:
        assert get_ident() != event_loop_thread
        parsed.append(record)
        return original(record)

    monkeypatch.setattr(main, "_parse_log_event", parse)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
        response = await client.get("/events?scenario_id=new&limit=1")
        assert response.json() == [{"scenario_id": "new", "n": 2}]
        assert len(parsed) == 2
        assert (await client.get("/events?scenario_id=old")).json() == []
        monkeypatch.setattr(config, "MAX_OVERVIEW_LOG_LINES", 1)
        assert (await client.get("/events")).json() == [{"scenario_id": "other", "n": 3}]


def test_tail_reads_replacement_from_start_and_drains_oversized_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(workbench_io, "LOG_CHUNK_BYTES", 16)
    monkeypatch.setattr(workbench_io, "MAX_EVENT_RECORD_BYTES", 24)
    path = tmp_path / "events.jsonl"
    path.write_bytes(b'{"id":"old"}\n')
    tail = workbench_io.EventLogTail(path)
    assert tail.poll() == []

    replacement = tmp_path / "replacement.jsonl"
    replacement.write_bytes(b'{"id":"new"}\n')
    replacement.replace(path)
    assert tail.poll() == [b'{"id":"new"}']

    # A same-inode rewrite also resets the cursor when the prefix changes.
    path.write_bytes(b'{"id":"next"}\n' + b" " * 100)
    assert tail.poll() == [b'{"id":"next"}']
    while tail.offset < path.stat().st_size:
        before = tail.offset
        assert tail.poll() == []
        assert 0 < tail.offset - before <= workbench_io.LOG_CHUNK_BYTES
        assert len(tail.partial) <= workbench_io.MAX_EVENT_RECORD_BYTES
    assert not tail.partial
    with path.open("ab") as stream:
        stream.write(b'\n{"id":"end"}\n')
    assert tail.poll() == [b'{"id":"end"}']


def test_incident_cache_reuses_index_and_chain_verification(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(config, "HYBRID_EVENTS_PATH", tmp_path / "missing.jsonl")
    writer = AuditChainWriter(config.API_EVENTS_PATH)
    event = {
        "id": "abcdef01-0000-4000-8000-000000000000", "type": "verdict",
        "protected": True, "session_id": "cache-test", "tool": "read_document",
        "verdict": {"action": "block", "detector": "policy", "reason": "fixture"},
    }
    writer.audit_path.write_text(json.dumps(event) + "\n", encoding="utf-8")
    writer.append(event)
    private = Ed25519PrivateKey.generate()
    key_path = tmp_path / "verify.pem"
    key_path.write_bytes(private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    store = FileCheckpointStore(tmp_path / "checkpoints.jsonl")
    CheckpointPublisher(store, private).publish(writer.audit_path)
    monkeypatch.setenv(config.CHECKPOINT_STORE_PATH_ENV, str(store.path))
    monkeypatch.setenv(config.CHECKPOINT_PUBLIC_KEY_PATH_ENV, str(key_path))

    calls = {"index": 0, "verify": 0}
    def track(name, original):
        def tracked(*args, **kwargs):
            calls[name] += 1
            return original(*args, **kwargs)
        return tracked

    monkeypatch.setattr(main, "_extract_incidents_from_events", track("index", main._extract_incidents_from_events))
    monkeypatch.setattr(main, "_verify_audit_chain", track("verify", main._verify_audit_chain))
    client = TestClient(main.app)
    assert client.get("/incidents/INC-abcdef01").json()["audit_chain_status"] == "verified"
    assert client.get("/incidents/INC-abcdef01/report?format=md").status_code == 200
    audit = client.get("/audit/ledger").json()
    assert audit["chain_status"] == "verified"
    assert audit["checkpoint"]["verified"] is True
    assert calls == {"index": 1, "verify": 1}

    original = writer.audit_path.stat()
    with writer.audit_path.open("r+b") as stream:
        raw = stream.read()
        stream.seek(0)
        assert stream.write(raw.replace(b"fixture", b"changed")) == original.st_size
    os.utime(writer.audit_path, ns=(original.st_atime_ns, original.st_mtime_ns))
    revision = writer.audit_path.stat()
    assert (revision.st_ino, revision.st_size, revision.st_mtime_ns) == (
        original.st_ino, original.st_size, original.st_mtime_ns,
    )
    response = client.get("/incidents/INC-abcdef01").json()
    assert response["audit_chain_status"] == "failed"
    assert response["reason"] == "changed"
    audit = client.get("/audit/ledger").json()
    assert audit["chain_status"] == "failed"
    assert audit["checkpoint"]["verified"] is False
    assert calls == {"index": 2, "verify": 2}


def test_workbench_worker_lock_is_shared_across_temp_and_runtime_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    ledger = tmp_path / "ledger" / "events.jsonl"
    first_temp = tmp_path / "first-temp"
    second_temp = tmp_path / "second-temp"
    first_runtime = tmp_path / "first-runtime"
    second_runtime = tmp_path / "second-runtime"
    for directory in (first_temp, second_temp, first_runtime, second_runtime):
        directory.mkdir()
    for var in ("TMPDIR", "TEMP", "TMP"):
        monkeypatch.setenv(var, str(first_temp))
    monkeypatch.setenv("TRIPWIRE_RUNTIME_DIR", str(first_runtime))

    expected_lock = workbench_io._workbench_lock_path(ledger)
    assert expected_lock.parent != ledger.parent
    assert expected_lock.parent != first_runtime
    assert expected_lock.parent != first_temp

    other_env = (
        os.environ
        | dict.fromkeys(("TMPDIR", "TEMP", "TMP"), str(second_temp))
        | {"TRIPWIRE_RUNTIME_DIR": str(second_runtime)}
    )
    probe = [sys.executable, "-c", """
from pathlib import Path
import sys
from api.workbench_io import single_workbench_worker
with single_workbench_worker(Path(sys.argv[1])):
    print('lock acquired')
""", str(ledger)]
    with workbench_io.single_workbench_worker(ledger):
        assert expected_lock.exists()
        assert not ledger.parent.exists()
        secondary = subprocess.run(probe, env=other_env, capture_output=True, text=True, timeout=20)
        assert "The Workbench requires one worker per event log" in secondary.stderr
    secondary = subprocess.run(probe, env=other_env, capture_output=True, text=True, timeout=20, check=True)
    assert secondary.stdout.strip() == "lock acquired"
    assert not ledger.parent.exists()


def test_workbench_worker_lock_does_not_write_inside_readonly_ledger_dir(tmp_path: Path) -> None:
    ro_dir = tmp_path / "readonly_ledger"
    ro_dir.mkdir()
    ledger = ro_dir / "events.jsonl"
    ledger.write_text("", encoding="utf-8")
    if os.name != "nt":
        ro_dir.chmod(0o555)
    try:
        with workbench_io.single_workbench_worker(ledger):
            lock_path = workbench_io._workbench_lock_path(ledger)
            assert lock_path.exists()
            assert lock_path.parent != ro_dir
            assert list(ro_dir.glob("*.lock")) == []
    finally:
        if os.name != "nt":
            ro_dir.chmod(0o755)


def test_workbench_refuses_second_worker_and_serializes_run_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    entered = Event()
    release = Event()

    def run(*args, **kwargs):
        entered.set()
        assert release.wait(10)
        return {"final": "ok"}

    monkeypatch.setattr(main, "_run_scripted_victim", run)
    with TestClient(main.app) as client:
        secondary = subprocess.run(
            [sys.executable, "-c", """
from fastapi.testclient import TestClient
from api.main import app
with TestClient(app):
    pass
"""],
            capture_output=True, text=True, timeout=20,
        )
        assert secondary.returncode != 0
        assert "The Workbench requires one worker per event log" in secondary.stderr
        response = client.post("/policy/mode", json={"mode": "monitor"})
        assert response.json()["mode"] == "monitor"
        assert client.get("/policy").json()["mode"] == "monitor"

        result = []
        runner = Thread(target=lambda: result.append(client.post("/run/B01?protected=false")))
        runner.start()
        try:
            assert entered.wait(5)
            lab = client.post("/lab/run", json={"task": "Check", "page_html": "<p>Check</p>"})
            assert lab.status_code == 409
        finally:
            release.set()
            runner.join(10)
        assert result and result[0].status_code == 200


def test_report_keeps_user_text_literal() -> None:
    task = "Start\n````\n# Sample heading\n![sample](https://example.invalid/image.png)"
    evidence = {"task": task, "matched": "[sample](#anchor)", "args": {"text": task}}
    report = main._generate_markdown_report({
        "id": "INC-abcdef01", "title": task, "ts": "", "severity": "medium", "session_id": "fixture",
        "task": task, "evidence": evidence, "timeline": [{"args_summary": "left|right\n" + task}],
    })
    assert report.startswith("# Incident Report: Start &#96;")
    assert f"`````\n{task}\n`````" in report
    assert "\n`````json\n" in report
    assert "left&#124;right" in report
    assert "&#91;sample&#93;&#40;&#35;anchor&#41;" in report
