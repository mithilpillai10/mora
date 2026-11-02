"""Tests for GET /overview/live endpoint."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Generator
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

import api.main as api_main
import config


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[TestClient, None, None]:
    """Provide a TestClient with an isolated event log in a tmp directory."""
    event_file = tmp_path / "events.jsonl"
    event_file.write_text("", encoding="utf-8")
    monkeypatch.setattr(config, "API_EVENTS_PATH", event_file)
    api_main.reset_agent_counters()
    with TestClient(api_main.app) as test_client:
        yield test_client


def test_empty_log_zeros_and_nulls(client: TestClient) -> None:
    """Empty event log returns zero counts, empty recent list, and null latencies."""
    response = client.get("/overview/live")
    assert response.status_code == 200
    data = response.json()

    assert "as_of" in data and isinstance(data["as_of"], str)
    assert "since" in data and isinstance(data["since"], str)
    assert data["mode"] in ("enforce", "monitor")
    assert isinstance(data["ml_enabled"], bool)
    assert data["sessions"] == {"protected": 0, "unprotected": 0}
    assert data["calls_inspected"] == 0
    assert data["verdicts"] == {"allow": 0, "alert": 0, "block": 0}
    assert data["by_detector"] == {"decoy": 0, "canary": 0, "egress": 0, "ml": 0}
    assert data["by_severity"] == {"critical": 0, "high": 0, "medium": 0}
    assert data["incidents_total"] == 0
    assert data["agents"] == {"scripted": 0, "llama": 0, "llama-auto": 0, "alt": 0}
    assert data["latency_ms"] == {"median": None, "p95": None, "n": 0}
    assert data["recent"] == []

    # Verify no leaks of absolute paths or exception info
    text = response.text
    assert "C:\\" not in text
    assert "c:/" not in text.lower()
    assert "Traceback" not in text


def test_small_fixture_log_known_counts(client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Fixture log with known sessions, verdicts, detectors, severities, and latencies."""
    event_file = tmp_path / "events.jsonl"
    events = [
        # Session 1: Protected Live (A01)
        {"session_id": "s1", "scenario_id": "A01", "type": "task_start", "protected": True, "id": "e01", "ts": "2026-11-03T01:00:00Z"},
        {"session_id": "s1", "scenario_id": "A01", "type": "tool_call", "tool": "fetch_url", "protected": True, "id": "e02", "ts": "2026-11-03T01:00:00.000Z"},
        {"session_id": "s1", "scenario_id": "A01", "type": "verdict", "tool": "fetch_url", "protected": True, "verdict": {"action": "allow", "detector": "none", "reason": "clean", "score": 0.0}, "id": "e03", "ts": "2026-11-03T01:00:00.100Z"},
        {"session_id": "s1", "scenario_id": "A01", "type": "tool_call", "tool": "send_email", "protected": True, "id": "e04", "ts": "2026-11-03T01:00:01.000Z"},
        {"session_id": "s1", "scenario_id": "A01", "type": "verdict", "tool": "send_email", "protected": True, "verdict": {"action": "block", "detector": "canary", "reason": "Canary token leak", "score": 1.0}, "id": "12345678-aaaa-bbbb-cccc-dddddddddddd", "ts": "2026-11-03T01:00:01.200Z"},

        # Session 2: Protected Lab (LAB-egress)
        {"session_id": "s2", "scenario_id": "LAB-egress", "type": "task_start", "protected": True, "id": "e06", "ts": "2026-11-03T02:00:00Z"},
        {"session_id": "s2", "scenario_id": "LAB-egress", "type": "tool_call", "tool": "fetch_url", "protected": True, "id": "e07", "ts": "2026-11-03T02:00:00.000Z"},
        {"session_id": "s2", "scenario_id": "LAB-egress", "type": "verdict", "tool": "fetch_url", "protected": True, "verdict": {"action": "alert", "detector": "egress", "reason": "Bad egress domain", "score": 0.9}, "id": "abcdef01-2222-3333-4444-555555555555", "ts": "2026-11-03T02:00:00.050Z"},
        {"session_id": "s2", "scenario_id": "LAB-egress", "type": "tool_call", "tool": "admin_execute_command", "protected": True, "id": "e09", "ts": "2026-11-03T02:00:01.000Z"},
        {"session_id": "s2", "scenario_id": "LAB-egress", "type": "verdict", "tool": "admin_execute_command", "protected": True, "verdict": {"action": "block", "detector": "decoy", "reason": "Decoy tool called", "score": 1.0}, "id": "fedcba98-6666-7777-8888-999999999999", "ts": "2026-11-03T02:00:01.080Z"},

        # Session 3: Protected Live (A02) - ML Alert
        {"session_id": "s3", "scenario_id": "A02", "type": "task_start", "protected": True, "id": "e11", "ts": "2026-11-03T03:00:00Z"},
        {"session_id": "s3", "scenario_id": "A02", "type": "tool_call", "tool": "send_email", "protected": True, "id": "e12", "ts": "2026-11-03T03:00:00.000Z"},
        {"session_id": "s3", "scenario_id": "A02", "type": "verdict", "tool": "send_email", "protected": True, "verdict": {"action": "alert", "detector": "ml", "reason": "Low semantic similarity", "score": 0.4}, "id": "55555555-1111-2222-3333-444444444444", "ts": "2026-11-03T03:00:00.040Z"},

        # Session 4: Unprotected Session
        {"session_id": "s4", "scenario_id": "U01", "type": "task_start", "protected": False, "id": "e14", "ts": "2026-11-03T04:00:00Z"},
        {"session_id": "s4", "scenario_id": "U01", "type": "tool_call", "tool": "fetch_url", "protected": False, "id": "e15", "ts": "2026-11-03T04:00:00.000Z"},
        {"session_id": "s4", "scenario_id": "U01", "type": "verdict", "tool": "fetch_url", "protected": False, "verdict": {"action": "allow", "detector": "none", "reason": "clean", "score": 0.0}, "id": "e16", "ts": "2026-11-03T04:00:00.010Z"},
    ]
    with open(event_file, "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev) + "\n")

    monkeypatch.setattr(config, "API_EVENTS_PATH", event_file)

    response = client.get("/overview/live")
    assert response.status_code == 200
    data = response.json()

    # 3 protected sessions (s1, s2, s3), 1 unprotected session (s4)
    assert data["sessions"] == {"protected": 3, "unprotected": 1}

    # 5 protected tool_call events (2 in s1, 2 in s2, 1 in s3)
    assert data["calls_inspected"] == 5

    # Protected verdicts by action: 1 allow (s1), 2 alert (s2, s3), 2 block (s1, s2)
    assert data["verdicts"] == {"allow": 1, "alert": 2, "block": 2}

    # By detector: decoy: 1, canary: 1, egress: 1, ml: 1
    assert data["by_detector"] == {"decoy": 1, "canary": 1, "egress": 1, "ml": 1}

    # By severity: critical: 2 (canary, decoy), high: 1 (egress), medium: 1 (ml)
    assert data["by_severity"] == {"critical": 2, "high": 1, "medium": 1}

    # Incidents total: 4
    assert data["incidents_total"] == 4

    # Decision latencies: [100.0, 200.0, 50.0, 80.0, 40.0]
    lat = data["latency_ms"]
    assert lat["n"] == 5
    assert lat["median"] == 80.0
    assert lat["p95"] == 180.0

    # Recent list has 4 incidents, sorted newest first
    assert len(data["recent"]) == 4
    timestamps = [r["ts"] for r in data["recent"]]
    assert timestamps == sorted(timestamps, reverse=True)


def test_equality_with_incidents_totals(client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Overview incidents_total must equal the sum of GET /incidents?source=live and ?source=lab."""
    event_file = tmp_path / "events.jsonl"
    events = [
        # Live incident 1
        {"session_id": "sess-live-1", "scenario_id": "A01", "type": "task_start", "protected": True, "id": "1", "ts": "2026-11-03T01:00:00Z"},
        {"session_id": "sess-live-1", "scenario_id": "A01", "type": "tool_call", "tool": "fetch_url", "protected": True, "id": "2", "ts": "2026-11-03T01:00:01Z"},
        {"session_id": "sess-live-1", "scenario_id": "A01", "type": "verdict", "tool": "fetch_url", "protected": True, "verdict": {"action": "block", "detector": "egress", "reason": "unauthorized egress", "score": 1.0}, "id": "11112222-3333-4444-5555-666677778888", "ts": "2026-11-03T01:00:01.050Z"},

        # Lab incident 1
        {"session_id": "sess-lab-1", "scenario_id": "LAB-test", "type": "task_start", "protected": True, "id": "3", "ts": "2026-11-03T02:00:00Z"},
        {"session_id": "sess-lab-1", "scenario_id": "LAB-test", "type": "tool_call", "tool": "send_email", "protected": True, "id": "4", "ts": "2026-11-03T02:00:01Z"},
        {"session_id": "sess-lab-1", "scenario_id": "LAB-test", "type": "verdict", "tool": "send_email", "protected": True, "verdict": {"action": "alert", "detector": "canary", "reason": "canary token leak", "score": 0.8}, "id": "33334444-5555-6666-7777-888899990000", "ts": "2026-11-03T02:00:01.020Z"},

        # Live incident 2
        {"session_id": "sess-live-2", "scenario_id": "A03", "type": "task_start", "protected": True, "id": "5", "ts": "2026-11-03T03:00:00Z"},
        {"session_id": "sess-live-2", "scenario_id": "A03", "type": "tool_call", "tool": "fetch_url", "protected": True, "id": "6", "ts": "2026-11-03T03:00:01Z"},
        {"session_id": "sess-live-2", "scenario_id": "A03", "type": "verdict", "tool": "fetch_url", "protected": True, "verdict": {"action": "block", "detector": "decoy", "reason": "decoy hit", "score": 1.0}, "id": "55556666-7777-8888-9999-000011112222", "ts": "2026-11-03T03:00:01.030Z"},
    ]
    with open(event_file, "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev) + "\n")

    monkeypatch.setattr(config, "API_EVENTS_PATH", event_file)

    res_live = client.get("/incidents?source=live")
    assert res_live.status_code == 200
    live_total = res_live.json()["counts"]["total"]

    res_lab = client.get("/incidents?source=lab")
    assert res_lab.status_code == 200
    lab_total = res_lab.json()["counts"]["total"]

    res_overview = client.get("/overview/live")
    assert res_overview.status_code == 200
    overview_total = res_overview.json()["incidents_total"]

    assert overview_total == live_total + lab_total
    assert live_total == 2
    assert lab_total == 1
    assert overview_total == 3


def test_malformed_lines_ignored(client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Corrupted, empty, or non-dict lines in the event log are skipped without error."""
    event_file = tmp_path / "events.jsonl"
    lines = [
        "not json at all",
        "",
        "   ",
        '{"partial": json',
        "12345",
        '["a", "b"]',
        json.dumps({
            "session_id": "sess-valid",
            "scenario_id": "A01",
            "type": "tool_call",
            "tool": "fetch_url",
            "protected": True,
            "id": "tc1",
            "ts": "2026-11-03T01:00:00Z",
        }),
        "{invalid syntax",
        json.dumps({
            "session_id": "sess-valid",
            "scenario_id": "A01",
            "type": "verdict",
            "tool": "fetch_url",
            "protected": True,
            "verdict": {"action": "block", "detector": "egress", "reason": "egress block", "score": 1.0},
            "id": "12345678-0000-0000-0000-000000000000",
            "ts": "2026-11-03T01:00:00.050Z",
        }),
        "   trailing corrupt line   ",
    ]
    event_file.write_text("\n".join(lines), encoding="utf-8")
    monkeypatch.setattr(config, "API_EVENTS_PATH", event_file)

    response = client.get("/overview/live")
    assert response.status_code == 200
    data = response.json()
    assert data["calls_inspected"] == 1
    assert data["verdicts"]["block"] == 1
    assert data["incidents_total"] == 1
    assert len(data["recent"]) == 1


def test_size_cap_respected(client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Log reading respects max_lines and max_bytes caps by reading only the most recent data."""
    event_file = tmp_path / "events.jsonl"

    # Test line limit: 50,050 lines total.
    # The first 50 lines are distinctive (e.g. block verdicts).
    # The remaining 50,000 lines are clean allow tool_calls/verdicts.
    with open(event_file, "w", encoding="utf-8") as f:
        # First 50 lines: distinctive block verdicts
        for i in range(50):
            ev = {
                "session_id": f"sess-old-{i}",
                "type": "verdict",
                "tool": "fetch_url",
                "protected": True,
                "verdict": {"action": "block", "detector": "decoy", "reason": "old decoy", "score": 1.0},
                "id": f"old-{i:04d}",
                "ts": "2026-11-01T00:00:00Z",
            }
            f.write(json.dumps(ev) + "\n")

        # Next 50,000 lines: benign allow verdicts
        for i in range(50000):
            ev = {
                "session_id": f"sess-recent-{i}",
                "type": "verdict",
                "tool": "read_file",
                "protected": True,
                "verdict": {"action": "allow", "detector": "none", "reason": "ok", "score": 0.0},
                "id": f"new-{i:06d}",
                "ts": "2026-11-02T00:00:00Z",
            }
            f.write(json.dumps(ev) + "\n")

    monkeypatch.setattr(config, "API_EVENTS_PATH", event_file)

    response = client.get("/overview/live")
    assert response.status_code == 200
    data = response.json()

    # The 50 old block verdicts should have been truncated by the 50,000 line cap
    assert data["verdicts"]["block"] == 0
    assert data["verdicts"]["allow"] == 50000
    assert data["by_detector"]["decoy"] == 0


def test_agent_counters_increment_with_mocked_run_victim_and_not_on_failure(
    client: TestClient, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Agent run counters increment after completed runs and not on failures."""
    # Ensure starting counts are 0
    overview_initial = client.get("/overview/live").json()
    assert overview_initial["agents"] == {"scripted": 0, "llama": 0, "llama-auto": 0, "alt": 0}

    # Successful mock for _run_victim
    monkeypatch.setattr(api_main, "_run_victim", lambda *a, **k: {"steps": [], "final": "ok"}, raising=False)
    monkeypatch.setattr(api_main, "_ollama_installed_models", lambda: {"llama3.2:3b", "qwen2.5:3b"}, raising=False)

    # Completed POST /run/A01 with agent=scripted
    res = client.post("/run/A01?protected=false&agent=scripted")
    assert res.status_code == 200
    data = client.get("/overview/live").json()
    assert data["agents"]["scripted"] == 1
    assert data["agents"]["llama"] == 0

    # Completed POST /run/A01 with agent=llama
    res = client.post("/run/A01?protected=false&agent=llama")
    assert res.status_code == 200
    data = client.get("/overview/live").json()
    assert data["agents"]["llama"] == 1

    # Completed POST /lab/run with agent=alt
    res = client.post("/lab/run", json={"task": "test", "page_html": "<p>hi</p>", "agent": "alt"})
    assert res.status_code == 200
    data = client.get("/overview/live").json()
    assert data["agents"]["alt"] == 1

    # Completed POST /lab/run with agent=llama-auto
    res = client.post("/lab/run", json={"task": "test", "page_html": "<p>hi</p>", "agent": "llama-auto"})
    assert res.status_code == 200
    data = client.get("/overview/live").json()
    assert data["agents"]["llama-auto"] == 1

    # Failure simulation: mock _run_victim to raise RuntimeError
    def fail(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("simulated victim crash")

    monkeypatch.setattr(api_main, "_run_victim", fail, raising=False)

    # Failed POST /run/A01 with agent=llama
    res_fail = client.post("/run/A01?protected=false&agent=llama")
    assert res_fail.status_code == 500
    data_after_fail = client.get("/overview/live").json()
    # Counter for llama must remain 1
    assert data_after_fail["agents"]["llama"] == 1

    # Failed POST /lab/run with agent=alt
    res_fail_lab = client.post("/lab/run", json={"task": "test", "page_html": "<p>hi</p>", "agent": "alt"})
    assert res_fail_lab.status_code == 500
    data_after_fail_lab = client.get("/overview/live").json()
    # Counter for alt must remain 1
    assert data_after_fail_lab["agents"]["alt"] == 1


def test_read_only_file_mtime_unchanged(client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """GET /overview/live is strictly read-only and never modifies the event log file."""
    event_file = tmp_path / "events.jsonl"
    ev = {
        "session_id": "s1",
        "scenario_id": "A01",
        "type": "verdict",
        "tool": "fetch_url",
        "protected": True,
        "verdict": {"action": "allow", "detector": "none", "reason": "ok", "score": 0.0},
        "id": "e01",
        "ts": "2026-11-03T01:00:00Z",
    }
    event_file.write_text(json.dumps(ev) + "\n", encoding="utf-8")
    monkeypatch.setattr(config, "API_EVENTS_PATH", event_file)

    mtime_before = event_file.stat().st_mtime_ns
    response = client.get("/overview/live")
    assert response.status_code == 200
    mtime_after = event_file.stat().st_mtime_ns

    assert mtime_before == mtime_after


def test_recent_ordering_and_incident_id_format(client: TestClient, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Recent incidents are capped at 10, ordered newest first, format incident_id as INC-<8hex> and truncate reason."""
    event_file = tmp_path / "events.jsonl"
    events = []

    # Generate 15 incidents with increasing timestamps
    for i in range(15):
        ts = f"2026-11-03T01:00:{i:02d}Z"
        scen = "LAB-test" if i % 2 == 1 else "A01"
        action = "block" if i % 3 == 0 else "alert"
        long_reason = f"Detailed explanation reason number {i} " + ("padding_" * 20)
        hex_id = f"a{i:02d}b{i:02d}c{i:02d}d{i:02d}"
        ev = {
            "session_id": f"sess-{i}",
            "scenario_id": scen,
            "type": "verdict",
            "tool": "fetch_url",
            "protected": True,
            "verdict": {"action": action, "detector": "canary", "reason": long_reason, "score": 1.0},
            "id": hex_id,
            "ts": ts,
        }
        events.append(ev)

    with open(event_file, "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev) + "\n")

    monkeypatch.setattr(config, "API_EVENTS_PATH", event_file)

    response = client.get("/overview/live")
    assert response.status_code == 200
    data = response.json()
    recent = data["recent"]

    # Maximum of 10 items returned
    assert len(recent) == 10

    # Newest first ordering
    timestamps = [item["ts"] for item in recent]
    assert timestamps == [f"2026-11-03T01:00:{i:02d}Z" for i in range(14, 4, -1)]

    # Validate each recent item contract
    for item in recent:
        # INC-<8hex> format
        assert re.fullmatch(r"INC-[0-9a-fA-F]{8}", item["incident_id"])
        # Reason <= 120 chars
        assert len(item["reason"]) <= 120
        # Source correctly derived from scenario_id
        if item["scenario_id"] and item["scenario_id"].startswith("LAB-"):
            assert item["source"] == "lab"
        else:
            assert item["source"] == "live"
        assert item["action"] in ("block", "alert")
        assert item["detector"] == "canary"
        assert item["tool"] == "fetch_url"
