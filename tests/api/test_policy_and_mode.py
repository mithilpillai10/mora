"""TestClient contract tests for mode selection and the safe policy endpoint."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import api.main as api_main
import config


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide TestClient with an isolated API event file."""
    event_path = tmp_path / "events.jsonl"
    event_path.write_text("", encoding="utf-8")
    monkeypatch.setattr(config, "API_EVENTS_PATH", event_path)
    with TestClient(api_main.app) as test_client:
        yield test_client


@pytest.mark.parametrize("mode", ["enforce", "monitor"])
def test_run_endpoint_passes_mode_in_child_environment(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    """POST /run accepts both modes and passes mode alongside ML configuration."""
    captured: list[dict[str, str]] = []
    monkeypatch.setattr(api_main, "_load_scenario_by_id", lambda scenario_id: {"id": scenario_id, "task": "hello"})
    monkeypatch.setattr(api_main, "_find_session_id", lambda scenario_id: "test-session")
    def fake(scenario: dict[str, Any], protected: bool, timeout: float, plan_path: Path | None,
             mode: str = "scripted", env_overrides: dict[str, str] | None = None) -> dict[str, Any]:
        captured.append(dict(env_overrides or {}))
        return {"status": "ok"}
    monkeypatch.setattr(api_main, "_run_victim", fake)
    response = client.post(f"/run/A01?protected=true&mode={mode}")
    assert response.status_code == 200
    assert captured and captured[0]["TRIPWIRE_MODE"] == mode
    assert captured[0]["TRIPWIRE_ML"] == "0"


@pytest.mark.parametrize("route", ["/run/A01?protected=true&mode=invalid", "/lab/run?mode=invalid"])
def test_run_endpoints_reject_invalid_mode(client: TestClient, monkeypatch: pytest.MonkeyPatch, route: str) -> None:
    """Mode is validated to the two supported values."""
    monkeypatch.setattr(api_main, "_load_scenario_by_id", lambda scenario_id: {"id": scenario_id, "task": "hello"})
    response = client.post(route, json={"task": "hello", "page_html": "<p>hello</p>"})
    assert response.status_code == 422


@pytest.mark.parametrize("mode", ["enforce", "monitor"])
def test_lab_run_passes_mode_to_victim(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    """POST /lab/run forwards the selected mode through env_overrides."""
    captured: list[dict[str, str]] = []
    def fake(*args: Any, env_overrides: dict[str, str] | None = None, **kwargs: Any) -> dict[str, Any]:
        captured.append(dict(env_overrides or {}))
        return {"steps": []}
    monkeypatch.setattr(api_main, "_run_victim", fake)
    response = client.post(f"/lab/run?mode={mode}", json={"task": "hello", "page_html": "<p>hello</p>"})
    assert response.status_code == 200
    assert captured and captured[0]["TRIPWIRE_MODE"] == mode


@pytest.mark.parametrize("mode,expected", [("enforce", "block"), ("monitor", "alert")])
def test_policy_contract_and_safe_masking(client: TestClient, monkeypatch: pytest.MonkeyPatch, mode: str, expected: str) -> None:
    """Policy exposes detector configuration without revealing secrets or paths."""
    monkeypatch.setenv("TRIPWIRE_MODE", mode)
    response = client.get("/policy")
    assert response.status_code == 200
    body = response.json()
    assert {"as_of", "mode", "tools", "detectors", "egress", "canaries", "ml", "limits"} <= body.keys()
    assert body["mode"] == mode
    assert {"real", "decoys"} <= body["tools"].keys()
    assert all({"id", "stage", "action", "severity", "description", "details"} <= detector.keys() for detector in body["detectors"])
    assert body["detectors"] and all(detector["action"] == expected for detector in body["detectors"])
    assert {"allowed_domains", "allowed_email_domains"} <= body["egress"].keys()
    assert {"count", "examples"} <= body["canaries"].keys()
    assert all(len(example) <= 7 and example.endswith("...") for example in body["canaries"]["examples"])
    assert {"enabled", "scope_tools", "threshold", "note"} <= body["ml"].keys()
    serialized = json.dumps(body)
    assert all(token not in serialized for token in config.CANARY_TOKENS)
    assert "C:\\" not in serialized and "/" not in serialized
    assert all(value not in serialized for key, value in os.environ.items() if key not in {"PATH", "Path", "PATHEXT"} and len(value) > 8)
