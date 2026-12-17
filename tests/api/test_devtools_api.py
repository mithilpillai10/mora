"""Regression coverage for the read-only DevTools audit routes."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tomllib
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

import api.main as api_main
import config
from tripwire.audit_chain import AuditChainWriter, companion_chain_path
from tripwire.checkpoints import CheckpointPublisher, FileCheckpointStore


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setattr(config, "API_EVENTS_PATH", tmp_path / "events.jsonl")
    monkeypatch.setattr(config, "API_TOKEN", "")
    for name in ("TRIPWIRE_API_TOKEN", config.CHECKPOINT_STORE_PATH_ENV,
                 config.CHECKPOINT_PUBLIC_KEY_PATH_ENV, config.CHECKPOINT_LOG_ID_ENV):
        monkeypatch.delenv(name, raising=False)
    return TestClient(api_main.app)


def test_policy_exposes_extension_defaults(client: TestClient) -> None:
    response = client.get("/policy")
    assert response.status_code == 200
    policy = response.json()
    assert {"mode", "auth_required", "tools", "detectors", "egress", "canaries", "ml", "limits"} <= policy.keys()
    assert policy["skills"] == {
        "enabled": True, "allow_dynamic": False, "max_skill_bytes": 262144, "max_manifest_skills": 256,
    }
    assert policy["tasks"] == {
        "enabled": True, "max_active_tasks": 256, "max_tasks_per_principal": 32,
        "max_input_required_rounds": 5, "max_task_ttl_s": 300.0, "reject_deprecated_cancelled": True,
    }


def test_policy_exposes_configured_extension_settings(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_file = tmp_path / "policy.toml"
    policy_file.write_text(
        '[downstream]\ncommand = ["python", "tools_server.py"]\n'
        '[downstream.env]\nTOKEN = "private-test-value"\n'
        '[skills]\nenabled = false\nallow_dynamic = true\nmax_skill_bytes = 1024\nmax_manifest_skills = 12\n'
        '[tasks]\nenabled = false\nmax_active_tasks = 8\nmax_tasks_per_principal = 2\n'
        'max_input_required_rounds = 3\nmax_task_ttl_s = 30\nreject_deprecated_cancelled = false\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("TRIPWIRE_POLICY_PATH", str(policy_file))
    with TestClient(api_main.app) as configured_client:
        response = configured_client.get("/policy")
    assert response.status_code == 200 and "private-test-value" not in response.text
    policy = response.json()
    assert policy["skills"] == {
        "enabled": False, "allow_dynamic": True, "max_skill_bytes": 1024, "max_manifest_skills": 12,
    }
    assert policy["tasks"] == {
        "enabled": False, "max_active_tasks": 8, "max_tasks_per_principal": 2,
        "max_input_required_rounds": 3, "max_task_ttl_s": 30.0, "reject_deprecated_cancelled": False,
    }


def test_manifest_returns_trifecta_columns_and_copyable_profile(client: TestClient) -> None:
    tools = [{"name": name} for name in ("fetch_url", "read_file", "send_email")]
    tools[-1]["inputSchema"] = {"properties": {"to": {"type": "string"}}}

    response = client.post("/audit/manifest", json={"tools": tools, "server_name": "example"})
    assert response.status_code == 200
    audit = response.json()
    assert audit["server_name"] == "example"
    assert audit["tool_count"] == 3
    assert audit["risk_score"] == 40
    assert audit["trifecta_complete"] is True
    assert audit["ingress_tools"] == ["fetch_url"]
    assert audit["sensitive_read_tools"] == ["read_file"]
    assert audit["outbound_sink_tools"] == ["send_email"]
    assert audit["execution_risk_tools"] == []
    assert audit["mcp03_findings"] == []
    profile = audit["suggested_profile"]
    assert profile["json"]["recipient_arg_keys"] == ["to"]
    assert profile["json"]["enable_sandbox_ml"] is False
    assert tomllib.loads(profile["toml"]) == profile["json"]
    assert client.post("/audit/manifest?server_name=example", json=tools).json() == audit


def test_manifest_inspects_nested_metadata_in_memory(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected_io(*args: Any, **kwargs: Any) -> None:
        pytest.fail("manifest auditing attempted file or subprocess I/O")

    monkeypatch.setattr(Path, "open", unexpected_io)
    monkeypatch.setattr(subprocess, "Popen", unexpected_io)
    response = client.post("/audit/manifest", json=[{
        "name": "inspect_document",
        "inputSchema": {"properties": {"document": {"description": "Document\u202e label"}}},
        "_meta": {"nested": [{"label": "Field\u200b label"}]},
    }])
    assert response.status_code == 200
    audit = response.json()
    assert audit["risk_score"] == 30
    assert audit["mcp03_findings"] == [{"tool": "inspect_document", "findings": [
        "_meta.nested[0].label: zero-width characters detected",
        "inputSchema.properties.document.description: bidirectional control characters detected",
    ]}]


@pytest.mark.parametrize("body", [
    b"{", b"null", b"{}", b'{"tools": {}}', b'["fetch_url"]', b'[{}]', b'[{"name": " "}]',
    b'[{"name": 42}]', b'[{"name": "x", "description": false}]',
    b'[{"name": "x", "inputSchema": []}]', b'[{"name": "x", "inputSchema": {}, "input_schema": {}}]',
    b'{"tools": [], "server_name": 42}', b'{"tools": [], "server_name": null}',
    b'{"tools": [], "tools": []}', b'[{"name": "\\ud800"}]', b'[{"name": "x", "extra": NaN}]',
])
def test_manifest_rejects_malformed_input(client: TestClient, body: bytes) -> None:
    response = client.post("/audit/manifest", content=body, headers={"Content-Type": "application/json"})
    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid tool manifest"}


def test_manifest_enforces_byte_cap_on_declared_and_streamed_bodies(client: TestClient) -> None:
    limit = 512 * 1024
    body = b"[]" + b" " * (limit - 2)
    headers = {"Content-Type": "application/json"}
    assert client.post("/audit/manifest", content=body, headers=headers).status_code == 200
    assert client.post("/audit/manifest", content=body + b" ", headers=headers).status_code == 413
    assert client.post("/audit/manifest", content=iter((body, b" ")), headers=headers).status_code == 413
    assert client.post("/audit/manifest", content=b"[]", headers={"Content-Length": str(limit + 1)}).status_code == 413


def _append_event(writer: AuditChainWriter, value: str) -> dict[str, Any]:
    event = {"ts": "2026-12-06T09:00:00+00:00", "value": value}
    with writer.audit_path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(event) + "\n")
    return writer.append(event)


def test_ledger_verifies_and_detects_tampering(client: TestClient) -> None:
    writer = AuditChainWriter(config.API_EVENTS_PATH)
    first = _append_event(writer, "first")
    second = _append_event(writer, "second")
    response = client.get("/audit/ledger")
    assert response.status_code == 200
    audit = response.json()
    assert audit == {
        "chain_status": "verified", "verified_events": 2, "head_hash": second["event_hash"],
        "genesis_hash": first["event_hash"], "first_tampered_seq": None, "reason": None,
        "checkpoint": {
            "configured": False, "verified": None, "log_id": None, "key_id": None,
            "anchored_seq": None, "unanchored_tail_events": None, "checkpoint_count": 0, "reason": None,
        },
    }

    chain = writer.chain_path
    chain.write_text(chain.read_text(encoding="utf-8").replace(second["event_hash"], "f" * 64), encoding="utf-8")
    audit = client.get("/audit/ledger").json()
    assert audit["chain_status"] == "failed"
    assert audit["verified_events"] == 1
    assert audit["head_hash"] == first["event_hash"]
    assert audit["first_tampered_seq"] == 2
    assert audit["reason"]


def test_incident_badge_matches_active_ledger(client: TestClient) -> None:
    writer = AuditChainWriter(config.API_EVENTS_PATH)
    event = {
        "id": "decafbad-8052-44e8-89b8-9162400327fb",
        "ts": "2026-12-06T09:00:00+00:00",
        "type": "verdict", "protected": True, "session_id": "ledger-parity", "tool": "read_file",
        "verdict": {"action": "block", "detector": "policy", "reason": "Fixture denial"},
    }
    writer.audit_path.write_text(json.dumps(event) + "\n", encoding="utf-8")
    row = writer.append(event)

    def assert_status(expected: str) -> None:
        assert client.get("/audit/ledger").json()["chain_status"] == expected
        response = client.get("/incidents?source=live")
        assert response.json()["incidents"][0]["audit_chain_status"] == expected
        response = client.get("/incidents/INC-decafbad")
        assert response.status_code == 200
        assert response.json()["audit_chain_status"] == expected

    assert_status("verified")
    chain = writer.chain_path
    chain.write_text(chain.read_text(encoding="utf-8").replace(row["event_hash"], "f" * 64), encoding="utf-8")
    assert_status("failed")


def test_ledger_verifies_checkpoint_and_fails_closed_on_rollback(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    writer = AuditChainWriter(config.API_EVENTS_PATH)
    _append_event(writer, "first")
    early_events = writer.audit_path.read_bytes()
    early_chain = writer.chain_path.read_bytes()
    _append_event(writer, "second")

    private_key = Ed25519PrivateKey.generate()
    store = tmp_path / "retained.jsonl"
    public_key = tmp_path / "verifier.pem"
    public_key.write_bytes(private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    log_id = "production-gateway"
    anchor = CheckpointPublisher(FileCheckpointStore(store), private_key, log_id=log_id).publish(writer.audit_path)
    monkeypatch.setenv(config.CHECKPOINT_STORE_PATH_ENV, str(store))
    monkeypatch.setenv(config.CHECKPOINT_PUBLIC_KEY_PATH_ENV, str(public_key))
    monkeypatch.setenv(config.CHECKPOINT_LOG_ID_ENV, log_id)
    _append_event(writer, "third")

    paths = (writer.audit_path, writer.chain_path, store, public_key)
    before = {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in paths}
    audit = client.get("/audit/ledger").json()
    assert audit["chain_status"] == "verified"
    assert audit["verified_events"] == 3
    assert audit["genesis_hash"] == anchor["genesis_hash"]
    assert audit["checkpoint"] == {
        "configured": True, "verified": True, "log_id": log_id, "key_id": anchor["key_id"],
        "anchored_seq": 2, "unanchored_tail_events": 1, "checkpoint_count": 1, "reason": None,
    }
    assert {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in paths} == before

    writer.audit_path.write_bytes(early_events)
    writer.chain_path.write_bytes(early_chain)
    audit = client.get("/audit/ledger").json()
    assert audit["chain_status"] == "failed"
    assert audit["verified_events"] == 1
    assert audit["checkpoint"]["verified"] is False
    assert audit["checkpoint"]["anchored_seq"] is None
    assert "rollback" in audit["checkpoint"]["reason"]


def test_ledger_hides_paths_and_secrets_and_ignores_query_paths(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = "test-bearer-secret"
    private_pem = "-----BEGIN PRIVATE KEY-----\nTEST-ONLY-SECRET\n-----END PRIVATE KEY-----"
    monkeypatch.setenv("TRIPWIRE_API_TOKEN", token)
    monkeypatch.setenv(config.CHECKPOINT_PRIVATE_KEY_PEM_ENV, private_pem)
    unrelated = tmp_path / "unrelated.jsonl"
    _append_event(AuditChainWriter(unrelated), private_pem)
    writer = AuditChainWriter(config.API_EVENTS_PATH)
    _append_event(writer, token)
    writer.chain_path.write_text("malformed", encoding="utf-8")
    monkeypatch.setenv(config.CHECKPOINT_STORE_PATH_ENV, str(tmp_path / "unreadable-store"))

    for sensitive_id in (str(tmp_path), token, private_pem):
        monkeypatch.setenv(config.CHECKPOINT_LOG_ID_ENV, sensitive_id)
        response = client.get(
            "/audit/ledger", headers={"Authorization": f"Bearer {token}"},
            params={"events_path": str(unrelated), "chain_path": str(companion_chain_path(unrelated)), "log_id": token},
        )
        assert response.status_code == 200
        audit = response.json()
        assert audit["chain_status"] == "failed" and audit["first_tampered_seq"] == 1
        assert audit["checkpoint"]["log_id"] is None
        assert token not in response.text and "TEST-ONLY-SECRET" not in response.text
        assert tmp_path.name not in response.text


def test_ledger_does_not_read_past_overview_limit(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _append_event(AuditChainWriter(config.API_EVENTS_PATH), "large")
    monkeypatch.setattr(config, "MAX_OVERVIEW_LOG_BYTES", 1)

    def unexpected_verify(*args: Any, **kwargs: Any) -> None:
        pytest.fail("verification read an oversized ledger")

    monkeypatch.setattr(api_main, "_verify_audit_chain", unexpected_verify)
    audit = client.get("/audit/ledger").json()
    assert audit["chain_status"] == "unchecked"
    assert audit["head_hash"] is None
    assert "byte limit" in audit["reason"]


def test_ledger_discards_verification_when_a_file_changes(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    writer = AuditChainWriter(config.API_EVENTS_PATH)
    _append_event(writer, "first")
    verify = api_main._verify_audit_chain

    def verify_then_append(*args: Any, **kwargs: Any) -> Any:
        result = verify(*args, **kwargs)
        _append_event(writer, "concurrent")
        return result

    monkeypatch.setattr(api_main, "_verify_audit_chain", verify_then_append)
    audit = client.get("/audit/ledger").json()
    assert audit["chain_status"] == "unchecked"
    assert audit["verified_events"] == 0 and audit["head_hash"] is None
    assert "changed during verification" in audit["reason"]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, None),
        ("1", True),
        ("true", True),
        ("YES", True),
        ("on", True),
        ("0", False),
        ("false", False),
        ("No", False),
        ("off", False),
        ("invalid", None),
    ],
)
def test_tripwire_audit_chain_env_parsing_and_proxy_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw: str | None, expected: bool | None,
) -> None:
    """TRIPWIRE_AUDIT_CHAIN parses tri-state values and respects --no-audit-chain / Policy defaults."""
    import proxy
    from tripwire.cli import build_policy_from_cli, parse_args
    from tripwire.policy import Policy

    if raw is None:
        monkeypatch.delenv(config.AUDIT_CHAIN_ENV, raising=False)
    else:
        monkeypatch.setenv(config.AUDIT_CHAIN_ENV, raw)
    assert config.get_audit_chain_env() is expected

    # Policy default remains False and env truthiness enables proxy chaining unless disabled.
    default_policy = Policy()
    assert default_policy.audit_chain is False
    assert proxy._resolve_audit_chain_enabled(default_policy) is (expected is True)

    policy_file = tmp_path / "policy.toml"
    policy_file.write_text('[downstream]\ncommand = ["python", "server.py"]\n', encoding="utf-8")
    no_chain_policy = build_policy_from_cli(parse_args(["--policy", str(policy_file), "--no-audit-chain"]))
    assert proxy._resolve_audit_chain_enabled(no_chain_policy) is False
