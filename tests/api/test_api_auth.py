"""Acceptance tests for optional bearer-token authentication in the REST API."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import api.main as api_main
import config

TOKEN = "tw-secret-test-token"
FONT_PATH = "/fonts/InterVariable.woff2"


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Create a TestClient with isolated events and authentication disabled by default."""
    event_path = tmp_path / "events.jsonl"
    event_path.write_text("", encoding="utf-8")
    monkeypatch.setattr(config, "API_EVENTS_PATH", event_path)
    monkeypatch.setattr(config, "API_TOKEN", "", raising=False)
    monkeypatch.delenv("TRIPWIRE_API_TOKEN", raising=False)
    with TestClient(api_main.app) as test_client:
        yield test_client


def _enable_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    """Set the configured and environment token to the test-only secret."""
    monkeypatch.setattr(config, "API_TOKEN", TOKEN, raising=False)
    monkeypatch.setenv("TRIPWIRE_API_TOKEN", TOKEN)


@pytest.mark.parametrize("path", ["/health", "/policy", "/scenarios", "/overview/live"])
def test_default_mode_allows_unauthenticated_reads(client: TestClient, path: str) -> None:
    """With no configured token, the specified read endpoints remain public."""
    assert client.get(path).status_code == 200


def test_default_policy_reports_auth_not_required(client: TestClient) -> None:
    """The policy response explicitly describes the default unauthenticated mode."""
    response = client.get("/policy")
    assert response.status_code == 200
    assert response.json().get("auth_required") is False


def test_health_root_and_font_are_public_when_auth_enabled(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Health and static dashboard assets stay public while API auth is enabled."""
    _enable_auth(monkeypatch)
    for path in ("/health", "/", FONT_PATH):
        assert client.get(path).status_code == 200, path


def test_split_dashboard_assets_are_public_reads(
    client: TestClient, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Serve built SPA assets without credentials while keeping other requests protected."""
    _enable_auth(monkeypatch)
    dist_assets = config.UI_DIR / "dist" / "assets"
    built_files = sorted(dist_assets.glob("*"))
    assert any(p.suffix == ".js" for p in built_files), "Expected built JS asset in ui/dist/assets"
    assert any(p.suffix == ".css" for p in built_files), "Expected built CSS asset in ui/dist/assets"

    for asset in built_files:
        path = f"/assets/{asset.name}"
        get_resp = client.get(path)
        assert get_resp.status_code == 200 and len(get_resp.content) > 0, path
        head_resp = client.head(path)
        assert head_resp.status_code == 200 and head_resp.content == b"", path
        assert client.post(path).status_code == 401, path

    font_response = client.get(FONT_PATH)
    assert font_response.status_code == 200 and font_response.content.startswith(b"wOF2")
    assert font_response.headers["content-type"] == "font/woff2"
    font_head = client.head(FONT_PATH)
    assert font_head.status_code == 200 and font_head.content == b""
    assert font_head.headers["content-type"] == "font/woff2"
    assert client.post(FONT_PATH).status_code == 401

    assert client.get("/assets-private/index.js").status_code == 401
    assert client.get("/assets/%2e%2e/index.html").status_code == 401
    assert client.get("/fonts/%2e%2e/index.html").status_code == 401


@pytest.mark.parametrize("authorization", [None, "Bearer wrong-token", "Basic dXNlcjpwYXNz", "Bearer"])
@pytest.mark.parametrize("method,path,json_body", [
    ("GET", "/policy", None),
    ("GET", "/scenarios", None),
    ("GET", "/metrics", None),
    ("GET", "/results", None),
    ("GET", "/incidents", None),
    ("GET", "/overview/live", None),
    ("GET", "/agents", None),
    ("POST", "/policy/mode", {"mode": "monitor"}),
    ("POST", "/policy/behavior/validate", {"format": "toml", "content": ""}),
    ("POST", "/run/A01?protected=true", None),
    ("POST", "/lab/run", {"task": "auth test", "page_html": "<p>test</p>"}),
    ("POST", "/audit/manifest", {"tools": []}),
    ("POST", "/audit/manifest/aggregate", {"servers": [{"server_id": "a", "tools": []}]}),
    ("GET", "/audit/ledger", None),
])
def test_protected_rest_endpoints_reject_missing_wrong_and_malformed_tokens(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    authorization: str | None,
    method: str,
    path: str,
    json_body: dict[str, Any] | None,
) -> None:
    """Every protected route returns the same 401 contract for invalid credentials."""
    _enable_auth(monkeypatch)
    monkeypatch.setattr(api_main, "_run_victim", lambda *args, **kwargs: {"status": "stubbed"})
    headers = {"Authorization": authorization} if authorization is not None else {}
    response = client.request(method, path, headers=headers, json=json_body)
    assert response.status_code == 401
    assert response.json() == {"detail": "Unauthorized"}
    assert response.headers.get("www-authenticate") == "Bearer"


def test_audit_routes_accept_bearer_headers(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _enable_auth(monkeypatch)
    for method, path, body in (("POST", "/audit/manifest", []), ("GET", "/audit/ledger", None)):
        assert client.request(method, path, json=body, params={"token": TOKEN}).status_code == 401
        response = client.request(method, path, headers={"Authorization": f"Bearer {TOKEN}"}, json=body)
        assert response.status_code == 200
        assert TOKEN not in response.text


def test_valid_bearer_token_authorizes_policy_without_leaking_secret(
    client: TestClient, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A valid bearer token authorizes the API and is never echoed by policy."""
    _enable_auth(monkeypatch)
    response = client.get("/policy", headers={"Authorization": f"Bearer {TOKEN}"})
    assert response.status_code == 200
    assert response.json().get("auth_required") is True
    assert TOKEN not in response.text


def test_incident_report_requires_bearer_header(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _enable_auth(monkeypatch)
    monkeypatch.setattr(api_main, "_find_incident", lambda incident_id: {"id": incident_id})
    monkeypatch.setattr(api_main, "_generate_markdown_report", lambda incident: "report")
    path = "/incidents/INC-1234abcd/report?format=md"
    assert client.get(path, params={"token": TOKEN}).status_code == 401
    response = client.get(path, headers={"Authorization": f"Bearer {TOKEN}"})
    assert response.status_code == 200
    assert response.text == "report"
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("query", ["", f"?token={TOKEN}", f"?ticket={TOKEN}"])
def test_websocket_requires_one_time_ticket(client: TestClient, monkeypatch: pytest.MonkeyPatch, query: str) -> None:
    _enable_auth(monkeypatch)
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(f"/ws{query}"):
            pass
    assert exc_info.value.code == 1008


def test_websocket_accepts_ticket_once(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _enable_auth(monkeypatch)
    assert client.post("/ws/ticket", params={"token": TOKEN}).status_code == 401
    response = client.post("/ws/ticket", headers={"Authorization": f"Bearer {TOKEN}"})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    ticket = response.json()["ticket"]
    assert ticket != TOKEN
    with client.websocket_connect(f"/ws?ticket={ticket}"):
        pass
    with pytest.raises(WebSocketDisconnect) as rejected:
        with client.websocket_connect(f"/ws?ticket={ticket}"):
            pass
    assert rejected.value.code == 1008 and rejected.value.reason == "Unauthorized"


def test_websocket_ticket_store_expires_and_evicts(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _enable_auth(monkeypatch)
    monkeypatch.setattr(api_main, "_MAX_WS_TICKETS", 2)
    monkeypatch.setattr(api_main, "time", type("Clock", (), {"monotonic": staticmethod(lambda: now)}))
    now = 10.0
    headers = {"Authorization": f"Bearer {TOKEN}"}
    first, second, third = [client.post("/ws/ticket", headers=headers).json()["ticket"] for _ in range(3)]
    assert tuple(api_main._WS_TICKETS) == (second, third)
    assert not api_main._consume_websocket_ticket(first, TOKEN)
    now += api_main._WS_TICKET_TTL
    assert not api_main._consume_websocket_ticket(second, TOKEN)
    fresh = client.post("/ws/ticket", headers=headers).json()["ticket"]
    assert tuple(api_main._WS_TICKETS) == (fresh,)


@pytest.mark.parametrize("path", ["/", "/policy", FONT_PATH])
def test_workbench_security_headers(client: TestClient, path: str) -> None:
    response = client.get(path)
    assert response.status_code == 200
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert "default-src 'self'" in response.headers["content-security-policy"]
    if path == "/policy":
        assert response.headers["cache-control"] == "no-store"
