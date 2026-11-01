"""Tests for dynamic policy mode switching, origin validation, and run defaults.

Verifies:
- Active mode toggle round trip (POST /policy/mode -> GET /policy)
- Strict body validation and extra field rejection (HTTP 422)
- Origin restriction enforcement (HTTP 403 on untrusted Origin, 200 on missing or allowed)
- Default mode and ML flag propagation in POST /run/{id} and POST /lab/run
- In-memory state isolation between tests
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Generator

import pytest
from fastapi.testclient import TestClient

import api.main as api_main
import config


@pytest.fixture(autouse=True)
def reset_mode_state() -> Generator[None, None, None]:
    """Ensure ACTIVE_MODE and ACTIVE_MODE_CHANGED_AT are reset to clean initial state before and after each test."""
    api_main.reset_active_mode()
    yield
    api_main.reset_active_mode()


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[TestClient, None, None]:
    """Provide isolated TestClient avoiding writes to production event and outbox logs."""
    event_path = tmp_path / "events.jsonl"
    event_path.write_text("", encoding="utf-8")
    outbox_path = tmp_path / "outbox.jsonl"
    outbox_path.write_text("", encoding="utf-8")
    web_dir = tmp_path / "web"
    web_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(config, "API_EVENTS_PATH", event_path)
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", event_path)
    monkeypatch.setattr(config, "OUTBOX_PATH", outbox_path)
    monkeypatch.setattr(config, "SANDBOX_HTML_DIR", web_dir)

    with TestClient(api_main.app) as test_client:
        yield test_client


def test_toggle_round_trip(client: TestClient) -> None:
    """Test policy mode toggling between enforce and monitor, asserting GET /policy reflects state."""
    # 1. Initial state at startup
    initial_get = client.get("/policy")
    assert initial_get.status_code == 200
    initial_body = initial_get.json()
    assert initial_body["mode"] == "enforce"
    assert initial_body["mode_changed_at"] is None
    assert all(d["action"] == "block" for d in initial_body["detectors"])

    # 2. Switch to monitor mode
    post_monitor = client.post("/policy/mode", json={"mode": "monitor"})
    assert post_monitor.status_code == 200
    monitor_res = post_monitor.json()
    assert monitor_res["mode"] == "monitor"
    assert isinstance(monitor_res["changed_at"], str) and monitor_res["changed_at"]
    monitor_ts = monitor_res["changed_at"]

    # 3. GET /policy reflects monitor mode and action alert
    get_monitor = client.get("/policy")
    assert get_monitor.status_code == 200
    get_monitor_body = get_monitor.json()
    assert get_monitor_body["mode"] == "monitor"
    assert get_monitor_body["mode_changed_at"] == monitor_ts
    assert all(d["action"] == "alert" for d in get_monitor_body["detectors"])

    # 4. Switch back to enforce mode
    post_enforce = client.post("/policy/mode", json={"mode": "enforce"})
    assert post_enforce.status_code == 200
    enforce_res = post_enforce.json()
    assert enforce_res["mode"] == "enforce"
    assert isinstance(enforce_res["changed_at"], str) and enforce_res["changed_at"]
    enforce_ts = enforce_res["changed_at"]

    # 5. GET /policy reflects enforce mode and action block
    get_enforce = client.get("/policy")
    assert get_enforce.status_code == 200
    get_enforce_body = get_enforce.json()
    assert get_enforce_body["mode"] == "enforce"
    assert get_enforce_body["mode_changed_at"] == enforce_ts
    assert all(d["action"] == "block" for d in get_enforce_body["detectors"])


@pytest.mark.parametrize("invalid_payload", [
    {"mode": "invalid"},
    {"mode": "MONITOR"},
    {"mode": "enforce", "extra": "forbidden"},
    {"mode": "monitor", "reason": "testing"},
    {},
    {"mode": 123},
    {"mode": None},
    "plain string",
    ["enforce"],
])
def test_invalid_values_rejected_with_422(client: TestClient, invalid_payload: Any) -> None:
    """POST /policy/mode strictly rejects invalid values and extra fields with 422."""
    response = client.post("/policy/mode", json=invalid_payload)
    assert response.status_code == 422
    # Verify ACTIVE_MODE was not modified
    assert api_main.get_active_mode() == "enforce"
    assert api_main.ACTIVE_MODE_CHANGED_AT is None


@pytest.mark.parametrize("bad_origin", [
    "http://evil.com",
    "http://localhost:3000",
    "https://localhost:8000",
    "http://127.0.0.1:9000",
    "null",
    "http://attacker.local",
])
def test_bad_origin_rejected_with_403(client: TestClient, bad_origin: str) -> None:
    """POST /policy/mode rejects any request carrying an unauthorized Origin header with 403."""
    response = client.post("/policy/mode", json={"mode": "monitor"}, headers={"Origin": bad_origin})
    assert response.status_code == 403
    # Origin check must precede body parsing so even invalid body returns 403 on bad origin
    response_invalid_body = client.post("/policy/mode", json={"invalid": True}, headers={"Origin": bad_origin})
    assert response_invalid_body.status_code == 403
    # Verify mode remains unchanged
    assert api_main.get_active_mode() == "enforce"


@pytest.mark.parametrize("allowed_origin", [
    "http://localhost:8000",
    "http://127.0.0.1:8000",
    None,  # No Origin header
])
def test_allowed_origin_and_no_origin_accepted(client: TestClient, allowed_origin: str | None) -> None:
    """POST /policy/mode accepts localhost:8000, 127.0.0.1:8000, and requests with no Origin header."""
    headers = {"Origin": allowed_origin} if allowed_origin else {}
    response = client.post("/policy/mode", json={"mode": "monitor"}, headers=headers)
    assert response.status_code == 200
    assert response.json()["mode"] == "monitor"


def test_run_uses_active_mode_and_ml_default_when_omitted(
    client: TestClient, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST /run/{id} defaults to ACTIVE_MODE and config.ML_ENABLED when params are omitted."""
    captured: list[dict[str, str]] = []
    monkeypatch.setattr(api_main, "_load_scenario_by_id", lambda scenario_id: {"id": scenario_id, "task": "hello"})
    monkeypatch.setattr(api_main, "_find_session_id", lambda scenario_id: "test-session")

    def fake(scenario: dict[str, Any], protected: bool, timeout: float, plan_path: Path | None,
             mode: str = "scripted", env_overrides: dict[str, str] | None = None) -> dict[str, Any]:
        captured.append(dict(env_overrides or {}))
        return {"status": "ok"}

    monkeypatch.setattr(api_main, "_run_victim", fake)

    # 1. Default run with ACTIVE_MODE="enforce", mode omitted, ml omitted
    response1 = client.post("/run/A01?protected=true")
    assert response1.status_code == 200
    assert captured[0]["TRIPWIRE_MODE"] == "enforce"
    assert captured[0]["TRIPWIRE_ML"] == "1"

    # 2. Switch ACTIVE_MODE to monitor via API
    switch_res = client.post("/policy/mode", json={"mode": "monitor"})
    assert switch_res.status_code == 200

    # 3. Next run with mode omitted picks up new ACTIVE_MODE="monitor"
    response2 = client.post("/run/A01?protected=true")
    assert response2.status_code == 200
    assert captured[1]["TRIPWIRE_MODE"] == "monitor"
    assert captured[1]["TRIPWIRE_ML"] == "1"

    # 4. Explicit mode overrides ACTIVE_MODE
    response3 = client.post("/run/A01?protected=true&mode=enforce")
    assert response3.status_code == 200
    assert captured[2]["TRIPWIRE_MODE"] == "enforce"
    assert captured[2]["TRIPWIRE_ML"] == "1"

    # 5. Explicit ml overrides config default
    response4 = client.post("/run/A01?protected=true&ml=false")
    assert response4.status_code == 200
    assert captured[3]["TRIPWIRE_MODE"] == "monitor"
    assert captured[3]["TRIPWIRE_ML"] == "0"


def test_lab_run_uses_active_mode_and_ml_default_when_omitted(
    client: TestClient, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST /lab/run defaults to ACTIVE_MODE and config.ML_ENABLED when params are omitted."""
    captured: list[dict[str, str]] = []

    def fake(*args: Any, env_overrides: dict[str, str] | None = None, **kwargs: Any) -> dict[str, Any]:
        captured.append(dict(env_overrides or {}))
        return {"steps": []}

    monkeypatch.setattr(api_main, "_run_victim", fake)
    payload = {"task": "test lab task", "page_html": "<p>benign test</p>"}

    # 1. POST /lab/run with mode and ml omitted (defaults to ACTIVE_MODE="enforce", ML=1)
    res1 = client.post("/lab/run", json=payload)
    assert res1.status_code == 200
    assert captured[0]["TRIPWIRE_MODE"] == "enforce"
    assert captured[0]["TRIPWIRE_ML"] == "1"

    # 2. Switch mode to monitor
    client.post("/policy/mode", json={"mode": "monitor"})

    # 3. POST /lab/run with mode omitted now uses ACTIVE_MODE="monitor"
    res2 = client.post("/lab/run", json=payload)
    assert res2.status_code == 200
    assert captured[1]["TRIPWIRE_MODE"] == "monitor"
    assert captured[1]["TRIPWIRE_ML"] == "1"

    # 4. Explicit mode parameter still overrides
    res3 = client.post("/lab/run?mode=enforce", json=payload)
    assert res3.status_code == 200
    assert captured[2]["TRIPWIRE_MODE"] == "enforce"
    assert captured[2]["TRIPWIRE_ML"] == "1"

    # 5. Explicit ml parameter still overrides
    res4 = client.post("/lab/run?ml=false", json=payload)
    assert res4.status_code == 200
    assert captured[3]["TRIPWIRE_MODE"] == "monitor"
    assert captured[3]["TRIPWIRE_ML"] == "0"


def test_fixture_resets_state_between_tests_step1(client: TestClient) -> None:
    """Part 1 of fixture reset verification: modify state to monitor."""
    assert api_main.get_active_mode() == "enforce"
    res = client.post("/policy/mode", json={"mode": "monitor"})
    assert res.status_code == 200
    assert api_main.get_active_mode() == "monitor"
    assert api_main.ACTIVE_MODE_CHANGED_AT is not None


def test_fixture_resets_state_between_tests_step2(client: TestClient) -> None:
    """Part 2 of fixture reset verification: ensure clean state after preceding test."""
    assert api_main.get_active_mode() == "enforce"
    assert api_main.ACTIVE_MODE_CHANGED_AT is None
    res = client.get("/policy")
    assert res.status_code == 200
    assert res.json()["mode"] == "enforce"
    assert res.json()["mode_changed_at"] is None
