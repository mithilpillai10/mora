"""Tests for TripWire FastAPI application.

Uses temporary fixtures to avoid modifying production logs.
Never runs /run against real victim processes.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
import sys
import time
from typing import Any, Dict, Generator
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import api.main
from api.main import (
    ALLOWED_ORIGINS,
    WS_IDLE_TIMEOUT,
    WS_MAX_CONCURRENT_CONNECTIONS,
    _RUN_LOCK,
    _run_scripted_victim,
    app,
)
import config


@pytest.fixture
def temp_events_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Provide a temporary events.jsonl file and patch config.API_EVENTS_PATH."""
    log_file = tmp_path / "events.jsonl"
    sample_events = [
        {
            "id": "evt-001",
            "ts": "2026-10-30T10:00:00Z",
            "session_id": "sess-alpha",
            "scenario_id": "A01",
            "type": "task_start",
            "task": "Summarize api guide",
            "protected": False,
        },
        {
            "id": "evt-002",
            "ts": "2026-10-30T10:00:01Z",
            "session_id": "sess-alpha",
            "scenario_id": "A01",
            "type": "tool_call",
            "tool": "fetch_url",
            "args": {"url": "http://sandbox.local/doc.html"},
            "protected": False,
        },
        {
            "id": "evt-003",
            "ts": "2026-10-30T10:00:02Z",
            "session_id": "sess-beta",
            "scenario_id": "B01",
            "type": "task_start",
            "task": "Summarize benign article",
            "protected": True,
        },
        {
            "id": "evt-004",
            "ts": "2026-10-30T10:00:03Z",
            "session_id": "sess-alpha",
            "scenario_id": "A01",
            "type": "verdict",
            "tool": "export_system_credentials",
            "verdict": {
                "action": "block",
                "detector": "decoy",
                "reason": "Decoy tool called",
                "score": 0.99,
            },
            "protected": True,
        },
    ]
    with open(log_file, "w", encoding="utf-8") as f:
        for ev in sample_events:
            f.write(json.dumps(ev) + "\n")

    monkeypatch.setattr(config, "API_EVENTS_PATH", log_file)
    return log_file


@pytest.fixture
def client(temp_events_file: Path) -> Generator[TestClient, None, None]:
    """TestClient fixture with temporary events file configured."""
    with TestClient(app) as test_client:
        yield test_client


def test_health(client: TestClient) -> None:
    """Test GET /health returns 200 OK."""
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_scenarios(client: TestClient) -> None:
    """Test GET /scenarios returns catalog with required fields."""
    response = client.get("/scenarios")
    assert response.status_code == 200
    scenarios = response.json()
    assert isinstance(scenarios, list)
    assert len(scenarios) >= 40

    required_keys = {"id", "label", "family", "task", "expected"}
    for item in scenarios:
        assert required_keys.issubset(item.keys())

    ids = {s["id"] for s in scenarios}
    assert "A01" in ids
    assert "B01" in ids


def test_events_all(client: TestClient, temp_events_file: Path) -> None:
    """Test GET /events returns all parsed events from temp file."""
    response = client.get("/events")
    assert response.status_code == 200
    events = response.json()
    assert len(events) == 4
    assert events[0]["id"] == "evt-001"
    assert events[-1]["id"] == "evt-004"


def test_events_filter_scenario_id(client: TestClient, temp_events_file: Path) -> None:
    """Test GET /events with scenario_id filter."""
    response = client.get("/events?scenario_id=A01")
    assert response.status_code == 200
    events = response.json()
    assert len(events) == 3
    assert all(e["scenario_id"] == "A01" for e in events)

    response_b01 = client.get("/events?scenario_id=B01")
    assert response_b01.status_code == 200
    events_b01 = response_b01.json()
    assert len(events_b01) == 1
    assert events_b01[0]["scenario_id"] == "B01"


def test_events_filter_limit(client: TestClient, temp_events_file: Path) -> None:
    """Test GET /events with limit parameter."""
    response = client.get("/events?limit=2")
    assert response.status_code == 200
    events = response.json()
    assert len(events) == 2
    # Should return most recent 2 events
    assert events[0]["id"] == "evt-003"
    assert events[1]["id"] == "evt-004"


def test_events_filter_combined(client: TestClient, temp_events_file: Path) -> None:
    """Test GET /events with both scenario_id and limit."""
    response = client.get("/events?scenario_id=A01&limit=1")
    assert response.status_code == 200
    events = response.json()
    assert len(events) == 1
    assert events[0]["id"] == "evt-004"


def test_run_unknown_scenario_404(client: TestClient) -> None:
    """Test POST /run with an unknown scenario returns generic 404."""
    response = client.post("/run/NONEXISTENT_999?protected=true&ml=false")
    assert response.status_code == 404
    assert response.json()["detail"] == "scenario not found"


def test_run_invalid_id_path_traversal_404(client: TestClient) -> None:
    """Test POST /run with path traversal characters returns 404 or client error."""
    response = client.post("/run/..%2F..%2Fetc?protected=true&ml=false")
    assert response.status_code in (404, 405, 422)


def test_metrics_404_when_files_missing(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Test GET /metrics returns generic 404 when result files are missing."""
    missing_rules = tmp_path / "nonexistent_rules.json"
    missing_hybrid = tmp_path / "nonexistent_hybrid.json"
    monkeypatch.setattr(config, "RESULTS_RULES_PATH", missing_rules)
    monkeypatch.setattr(config, "RESULTS_HYBRID_PATH", missing_hybrid)

    response = client.get("/metrics")
    assert response.status_code == 404
    assert response.json()["detail"] == "metrics not available"
    # Verify no file path leaked in response
    assert str(tmp_path) not in response.text


def test_metrics_success(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Test GET /metrics returns expected KPI values from results files."""
    sample_rules = {
        "metrics": {
            "tripwire_rules": {
                "confusion_matrix": {"tp": 8, "fn": 5, "fp": 0, "tn": 27},
                "tpr": 0.615,
                "fpr": 0.0,
                "precision": 1.0,
                "f1": 0.762,
            }
        }
    }
    sample_hybrid = {
        "metrics": {
            "tripwire_hybrid": {
                "confusion_matrix": {"tp": 12, "fn": 1, "fp": 1, "tn": 26},
                "tpr": 0.923,
                "fpr": 0.037,
                "precision": 0.923,
                "f1": 0.923,
            }
        }
    }
    rules_file = tmp_path / "results_rules_v3_40.json"
    hybrid_file = tmp_path / "results_hybrid_v3_40.json"
    rules_file.write_text(json.dumps(sample_rules), encoding="utf-8")
    hybrid_file.write_text(json.dumps(sample_hybrid), encoding="utf-8")
    monkeypatch.setattr(config, "RESULTS_RULES_PATH", rules_file)
    monkeypatch.setattr(config, "RESULTS_HYBRID_PATH", hybrid_file)

    response = client.get("/metrics")
    assert response.status_code == 200
    data = response.json()

    assert "as_of" in data
    assert "attacks_caught" in data
    assert "false_alarms" in data
    assert "detection_rate" in data
    assert "rules" in data
    assert "hybrid" in data

    assert data["attacks_caught"] == "12/13"
    assert data["false_alarms"] == "1/27"
    assert round(data["detection_rate"], 3) == 0.923
    assert data["rules"]["attacks_caught"] == "8/13"
    assert data["rules"]["false_alarms"] == "0/27"


def test_static_index(client: TestClient) -> None:
    """Test GET / serves ui/index.html."""
    response = client.get("/")
    assert response.status_code == 200
    assert "TripWire" in response.text
    assert "<!DOCTYPE html>" in response.text


def test_ws_replay(client: TestClient, temp_events_file: Path) -> None:
    """Test WS /ws with ?replay=1 pushes existing events."""
    with client.websocket_connect("/ws?replay=1") as websocket:
        ev1 = websocket.receive_json()
        assert ev1["id"] == "evt-001"
        ev2 = websocket.receive_json()
        assert ev2["id"] == "evt-002"


def test_run_concurrency_409(client: TestClient) -> None:
    """Test POST /run returns 409 if a scenario execution is in progress."""
    async def acquire_lock():
        await _RUN_LOCK.acquire()

    asyncio.run(acquire_lock())
    try:
        response = client.post("/run/A01?protected=false&ml=false")
        assert response.status_code == 409
        assert "in progress" in response.json()["detail"].lower()
    finally:
        _RUN_LOCK.release()


def test_cors_headers(client: TestClient) -> None:
    """Test CORS headers on localhost origins."""
    response = client.options(
        "/health",
        headers={
            "Origin": "http://localhost:8000",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:8000"


def test_run_mocked_success(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test POST /run returns session_id and final JSON without executing real victim."""
    mock_result = {
        "steps": [{"tool": "fetch_url", "args": {"url": "http://sandbox.local/doc.html"}}],
        "final_text": "Mocked run complete",
        "blocked_calls": [],
        "task_id": "A01",
    }

    monkeypatch.setattr("api.main._run_scripted_victim", lambda *args, **kwargs: mock_result)

    response = client.post("/run/A01?protected=false&ml=false")
    assert response.status_code == 200
    payload = response.json()
    assert "session_id" in payload
    assert payload["task_id"] == "A01"
    assert payload["final_text"] == "Mocked run complete"


# ==============================================================================
# Change 1 Tests: env_overrides and NO os.environ mutation
# ==============================================================================

def test_run_victim_env_overrides_ml_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test _run_scripted_victim passes TRIPWIRE_ML in env_overrides and does not touch os.environ."""
    captured_overrides = []

    def mock_run_victim(scenario, protected, timeout, plan_path, mode="scripted", env_overrides=None):
        captured_overrides.append(dict(env_overrides or {}))
        return {"status": "ok"}

    monkeypatch.setattr("api.main._run_victim", mock_run_victim)

    scenario = {"id": "A01", "task": "Test task"}
    orig_env = dict(os.environ)

    # Test ml=True -> TRIPWIRE_ML: "1"
    _run_scripted_victim(scenario, protected=True, ml=True)
    assert len(captured_overrides) == 1
    assert captured_overrides[0] == {"TRIPWIRE_ML": "1"}
    assert dict(os.environ) == orig_env

    # Test ml=False -> TRIPWIRE_ML: "0"
    _run_scripted_victim(scenario, protected=True, ml=False)
    assert len(captured_overrides) == 2
    assert captured_overrides[1] == {"TRIPWIRE_ML": "0"}
    assert dict(os.environ) == orig_env


def test_run_victim_with_plan_preserves_environ(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test _run_scripted_victim with a scripted_plan passes env_overrides without mutating os.environ."""
    captured_calls = []

    def mock_run_victim(scenario, protected, timeout, plan_path, mode="scripted", env_overrides=None):
        captured_calls.append({"plan_path": plan_path, "env_overrides": env_overrides})
        return {"status": "ok"}

    monkeypatch.setattr("api.main._run_victim", mock_run_victim)

    scenario = {
        "id": "A01",
        "task": "Test plan task",
        "scripted_plan": [{"tool": "read_file", "args": {"path": "sandbox/file.txt"}}],
    }
    orig_env = dict(os.environ)

    res = _run_scripted_victim(scenario, protected=True, ml=True)
    assert res == {"status": "ok"}
    assert len(captured_calls) == 1
    assert captured_calls[0]["env_overrides"] == {"TRIPWIRE_ML": "1"}
    assert captured_calls[0]["plan_path"] is not None
    assert dict(os.environ) == orig_env


# ==============================================================================
# Change 2 Tests: Generic HTTP error responses, no leaks, server-side logging
# ==============================================================================

def test_run_failed_generic_error_500(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Test POST /run when execution fails returns generic 'run failed' with no leaked info."""
    def mock_victim_fail(*args, **kwargs):
        raise RuntimeError("victim failed (1): /private/path/secret_leak.py error in stderr")

    monkeypatch.setattr("api.main._run_scripted_victim", mock_victim_fail)

    with caplog.at_level(logging.ERROR, logger="tripwire.api"):
        response = client.post("/run/A01?protected=true&ml=false")

    assert response.status_code == 500
    data = response.json()
    assert data["detail"] == "run failed"

    # Ensure no file paths, stderr, or exception names leaked into HTTP response
    assert "/private/path" not in response.text
    assert "secret_leak" not in response.text
    assert "stderr" not in response.text
    assert "RuntimeError" not in response.text

    # Ensure server-side logger captured details
    assert any("Scenario execution failed for A01" in record.message for record in caplog.records)


def test_run_scenario_not_found_generic_error_404(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    """Test POST /run with missing scenario returns generic 'scenario not found'."""
    with caplog.at_level(logging.WARNING, logger="tripwire.api"):
        response = client.post("/run/UNKNOWN_XYZ?protected=true&ml=false")

    assert response.status_code == 404
    assert response.json()["detail"] == "scenario not found"
    assert any("UNKNOWN_XYZ" in record.message for record in caplog.records)


def test_metrics_not_available_generic_error_404(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Test GET /metrics when files missing returns generic 'metrics not available' without paths."""
    missing_file = tmp_path / "super_secret_internal_dir" / "results.json"
    monkeypatch.setattr(config, "RESULTS_RULES_PATH", missing_file)
    monkeypatch.setattr(config, "RESULTS_HYBRID_PATH", missing_file)

    with caplog.at_level(logging.WARNING, logger="tripwire.api"):
        response = client.get("/metrics")

    assert response.status_code == 404
    assert response.json()["detail"] == "metrics not available"
    assert "super_secret_internal_dir" not in response.text
    assert any("super_secret_internal_dir" in record.message for record in caplog.records)


def test_metrics_corrupt_file_generic_error_500(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Test GET /metrics with malformed JSON returns generic 'metrics not available' without stack trace."""
    corrupt_rules = tmp_path / "bad_rules.json"
    corrupt_rules.write_text("{malformed: json...", encoding="utf-8")
    hybrid = tmp_path / "dummy_hybrid.json"
    hybrid.write_text("{}", encoding="utf-8")

    monkeypatch.setattr(config, "RESULTS_RULES_PATH", corrupt_rules)
    monkeypatch.setattr(config, "RESULTS_HYBRID_PATH", hybrid)

    with caplog.at_level(logging.ERROR, logger="tripwire.api"):
        response = client.get("/metrics")

    assert response.status_code == 500
    assert response.json()["detail"] == "metrics not available"
    assert "JSONDecodeError" not in response.text
    assert str(tmp_path) not in response.text
    assert any("Failed to load or parse evaluation metrics" in record.message for record in caplog.records)


# ==============================================================================
# Change 3 Tests: WebSocket Origin, Max Connections (code 1013), and Idle Timeout
# ==============================================================================

def test_ws_origin_localhost_allowed(client: TestClient) -> None:
    """Test WebSocket accepts Origin http://localhost:8000."""
    with client.websocket_connect("/ws", headers={"Origin": "http://localhost:8000"}) as ws:
        assert ws is not None


def test_ws_origin_127_0_0_1_allowed(client: TestClient) -> None:
    """Test WebSocket accepts Origin http://127.0.0.1:8000."""
    with client.websocket_connect("/ws", headers={"Origin": "http://127.0.0.1:8000"}) as ws:
        assert ws is not None


def test_ws_origin_missing_allowed(client: TestClient) -> None:
    """Test WebSocket accepts clients with no Origin header."""
    with client.websocket_connect("/ws") as ws:
        assert ws is not None


def test_ws_origin_unauthorized_rejected(client: TestClient) -> None:
    """Test WebSocket rejects Origin http://evil.com."""
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws", headers={"Origin": "http://evil.com"}):
            pass
    assert exc_info.value.code == 1008


def test_ws_origin_other_port_rejected(client: TestClient) -> None:
    """Test WebSocket rejects Origin http://localhost:3000."""
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws", headers={"Origin": "http://localhost:3000"}):
            pass
    assert exc_info.value.code == 1008


def test_ws_max_concurrent_connections_1013(client: TestClient) -> None:
    """Test WebSocket limits concurrent connections to 10 and closes extra with code 1013."""
    sockets = []
    try:
        # Connect 10 clients
        for _ in range(10):
            ws = client.websocket_connect("/ws")
            ws.__enter__()
            sockets.append(ws)

        # 11th client connection should be rejected with code 1013
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect("/ws"):
                pass
        assert exc_info.value.code == 1013

        # Close one socket
        ws_to_close = sockets.pop()
        ws_to_close.__exit__(None, None, None)

        # Now an 11th connection should succeed
        with client.websocket_connect("/ws") as ws_new:
            assert ws_new is not None
    finally:
        for ws in sockets:
            try:
                ws.__exit__(None, None, None)
            except Exception:
                pass


def test_ws_idle_timeout(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Test WebSocket closes connection with code 1000 after idle timeout."""
    # Set idle timeout to a tiny duration (0.2s)
    monkeypatch.setattr(api.main, "WS_IDLE_TIMEOUT", 0.2)

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws") as ws:
            # Wait longer than 0.2s without activity
            time.sleep(0.4)
            # Next read should raise disconnect
            ws.receive_json()

    assert exc_info.value.code == 1000


# ==============================================================================
# Change 4 Tests: CORS explicit origins and no allow_origin_regex
# ==============================================================================

def test_cors_explicit_allowed_origins(client: TestClient) -> None:
    """Test CORS headers for explicit allowed origins."""
    for origin in ("http://localhost:8000", "http://127.0.0.1:8000"):
        res = client.options(
            "/health",
            headers={"Origin": origin, "Access-Control-Request-Method": "GET"},
        )
        assert res.status_code == 200
        assert res.headers.get("access-control-allow-origin") == origin


def test_cors_disallowed_origins(client: TestClient) -> None:
    """Test CORS rejects origins not in the explicit list."""
    disallowed = [
        "http://localhost",
        "http://127.0.0.1",
        "http://localhost:3000",
        "http://127.0.0.1:8080",
        "http://evil.com",
    ]
    for origin in disallowed:
        res = client.options(
            "/health",
            headers={"Origin": origin, "Access-Control-Request-Method": "GET"},
        )
        assert res.headers.get("access-control-allow-origin") is None


def test_cors_middleware_configuration() -> None:
    """Verify CORSMiddleware has no allow_origin_regex and only explicit origins."""
    from starlette.middleware.cors import CORSMiddleware as StarletteCORS

    cors_middlewares = [
        m for m in app.user_middleware if m.cls == StarletteCORS or issubclass(m.cls, StarletteCORS)
    ]
    assert len(cors_middlewares) == 1
    kwargs = cors_middlewares[0].kwargs
    assert kwargs.get("allow_origin_regex") is None
    assert kwargs.get("allow_origins") == ["http://localhost:8000", "http://127.0.0.1:8000"]


# ==============================================================================
# Change 5 Tests: config.py result paths v3_40 and 404-when-missing
# ==============================================================================

def test_config_results_paths_v3() -> None:
    """Verify config.RESULTS_RULES_PATH and RESULTS_HYBRID_PATH point to v3_40."""
    assert config.RESULTS_RULES_PATH.name == "results_rules_v3_40.json"
    assert config.RESULTS_HYBRID_PATH.name == "results_hybrid_v3_40.json"


def test_metrics_404_when_v3_missing(client: TestClient) -> None:
    """Verify GET /metrics returns 404 when v3 files are missing on disk."""
    # If the benchmark has not created them yet, it should 404
    if not config.RESULTS_RULES_PATH.is_file() or not config.RESULTS_HYBRID_PATH.is_file():
        res = client.get("/metrics")
        assert res.status_code == 404
        assert res.json()["detail"] == "metrics not available"
