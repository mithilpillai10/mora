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
    for path in ("/health", "/", "/fonts/Poppins-Regular.ttf"):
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

    font_head = client.head("/fonts/Poppins-Regular.ttf")
    assert font_head.status_code == 200 and font_head.content == b""
    assert client.post("/fonts/Poppins-Regular.ttf").status_code == 401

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
    ("POST", "/run/A01?protected=true", None),
    ("POST", "/lab/run", {"task": "auth test", "page_html": "<p>test</p>"}),
    ("POST", "/audit/manifest", {"tools": []}),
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


def test_valid_query_token_authorizes_incident_report(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """The incident report accepts the documented query-token alternative."""
    _enable_auth(monkeypatch)
    monkeypatch.setattr(api_main, "_load_all_incidents", lambda source: [{"id": "INC-1234abcd"}])
    monkeypatch.setattr(api_main, "_generate_markdown_report", lambda incident: "report")
    response = client.get(f"/incidents/INC-1234abcd/report?format=md&token={TOKEN}")
    assert response.status_code == 200
    assert response.text == "report"


def test_websocket_requires_token_when_auth_enabled(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """WebSocket clients without a query token are closed with policy code 1008."""
    _enable_auth(monkeypatch)
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws"):
            pass
    assert exc_info.value.code == 1008


def test_websocket_accepts_valid_query_token(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """A valid query token permits the WebSocket handshake."""
    _enable_auth(monkeypatch)
    with client.websocket_connect(f"/ws?token={TOKEN}"):
        pass
