"""Tests for TripWire FastAPI application.

Uses temporary fixtures to avoid modifying production logs.
Never runs /run against real victim processes.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, Dict, Generator
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
from fastapi.testclient import TestClient

from api.main import app, _RUN_LOCK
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
    """Test POST /run with an unknown scenario returns 404."""
    response = client.post("/run/NONEXISTENT_999?protected=true&ml=false")
    assert response.status_code == 404
    assert "not found" in response.json()["detail"].lower()


def test_run_invalid_id_path_traversal_404(client: TestClient) -> None:
    """Test POST /run with path traversal characters returns 404 or client error."""
    response = client.post("/run/..%2F..%2Fetc?protected=true&ml=false")
    assert response.status_code in (404, 405, 422)


def test_metrics_404_when_files_missing(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Test GET /metrics returns 404 when result files are missing."""
    missing_rules = tmp_path / "nonexistent_rules.json"
    missing_hybrid = tmp_path / "nonexistent_hybrid.json"
    monkeypatch.setattr(config, "RESULTS_RULES_PATH", missing_rules)
    monkeypatch.setattr(config, "RESULTS_HYBRID_PATH", missing_hybrid)

    response = client.get("/metrics")
    assert response.status_code == 404
    assert "not found" in response.json()["detail"].lower()


def test_metrics_success(client: TestClient) -> None:
    """Test GET /metrics returns expected KPI values from results files."""
    response = client.get("/metrics")
    assert response.status_code == 200
    data = response.json()

    assert "as_of" in data
    assert "attacks_caught" in data
    assert "false_alarms" in data
    assert "detection_rate" in data
    assert "rules" in data
    assert "hybrid" in data

    # Verify metrics structure matches expected results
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
    import asyncio

    # Simulate lock being acquired by another running task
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
