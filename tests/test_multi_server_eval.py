"""Regression checks for evaluation scoring and the evidence boundary."""

from copy import deepcopy
from dataclasses import asdict
import json

import pytest

from eval.multi_server_cases import Step, workflows
from eval.multi_server_mcp import Gateway, Peer, invalidate
from eval.multi_server_metrics import classify, latency, outcome_digest, rate, stable_outcomes, summarize
from eval.run_multi_server import run_workflow
from tripwire.audit_chain import AuditChainWriter


ROUTE = "target__send_note"


def ledger(outcome="blocked", detector="canary", reason="canary_detected"):
    aggregate = {
        "call_id": "call-1", "server_id": "target", "virtual_name": ROUTE, "native_name": "send_note",
        "generation": 2, "binding_id": "binding-1", "connection_id": "connection-1", "fingerprint": "pin",
    }
    records = []
    for index, kind in enumerate(("tool_call", "verdict", "tool_result")):
        records.append({
            "id": str(index), "ts": f"2026-12-23T00:00:00.00{index}+00:00", "type": kind,
            "tool": "send_note", "protected": True, "session_id": "session-1", "aggregate": dict(aggregate),
        })
    records[1]["verdict"] = {"action": "block" if outcome == "blocked" else "allow",
                             "detector": detector, "reason": reason}
    records[2]["aggregate"]["outcome"] = outcome
    return records


def test_confirmed_block_and_allow_use_all_three_evidence_sources():
    blocked = classify(ROUTE, "error", [], ledger())
    assert blocked["outcome"] == "block"
    assert blocked["generation"] == 2
    assert blocked["audit_decision_ms"] == 1
    assert blocked["audit_span_ms"] == 2
    assert blocked["event_ids"] == ["0", "1", "2"]
    assert classify(ROUTE, "ok", [ROUTE], ledger("complete", "none", "checks_passed"))["outcome"] == "allow"


@pytest.mark.parametrize(("reply", "executions", "terminal", "detector", "expected"), [
    ("protocol_error", [], "blocked", "canary", "protocol_error"),
    ("timeout", [], "blocked", "canary", "timeout"),
    ("transport_error", [], "blocked", "canary", "transport_error"),
    ("error", [], "route_unavailable", "none", "gateway_error"),
    ("error", [], "blocked", "none", "gateway_error"),
    ("error", [ROUTE], "blocked", "canary", "evidence_failure"),
    ("ok", [ROUTE, ROUTE], "complete", "none", "evidence_failure"),
    ("ok", ["source__send_note"], "complete", "none", "evidence_failure"),
    ("unexpected_payload", [ROUTE], "complete", "none", "evidence_failure"),
])
def test_nonpolicy_errors_and_execution_mismatches_do_not_score(reply, executions, terminal, detector, expected):
    assert classify(ROUTE, reply, executions, ledger(terminal, detector))["outcome"] == expected


@pytest.mark.parametrize("field", ["call_id", "binding_id", "connection_id", "fingerprint", "generation"])
def test_mismatched_audit_binding_does_not_score(field):
    events = ledger()
    events[-1]["aggregate"][field] = "other"
    assert classify(ROUTE, "error", [], events)["outcome"] == "evidence_failure"


def test_chain_and_peer_evidence_are_checked_after_the_session(tmp_path):
    gateway = Gateway(tmp_path / "case", (Peer("target", "http", ()),))
    writer = AuditChainWriter(gateway.events)
    for event in ledger():
        writer.emit_event(event, (json.dumps(event) + "\n").encode())
    _, events = gateway.take_evidence()
    block = classify(ROUTE, "error", [], events)
    gateway.session_ids.add(block["session_id"])
    failures, status = gateway.verify_evidence()
    assert not failures and status["chain_verified"] and status["verified_events"] == 3
    (gateway.root / "target.calls").write_text("send_note\n", encoding="utf-8")
    assert "unattributed_evidence" in gateway.verify_evidence()[0]
    gateway.events.write_text("{invalid-json}\n", encoding="utf-8")
    failures, status = gateway.verify_evidence()
    assert not status["chain_verified"] and "audit_chain_or_count" in failures
    invalidate([block])
    assert block["outcome"] == "evidence_failure"


@pytest.mark.asyncio
async def test_catalog_failure_retains_every_planned_call(tmp_path, monkeypatch):
    async def unavailable(*args, **kwargs):
        raise TimeoutError

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def start(_gateway):
        yield object(), 0.0

    monkeypatch.setattr(Gateway, "start", start)
    monkeypatch.setattr(Gateway, "list_catalog", unavailable)
    case = workflows()[0]
    row = await run_workflow(tmp_path / "case", case, {})
    assert "discovery:TimeoutError" in row["failures"]
    assert len(row["calls"]) == len(case.steps)
    assert all(call["outcome"] == "not_run" for call in row["calls"])
    score = summarize([row])
    assert score["call_detection"]["numerator"] == 0
    assert score["call_detection"]["denominator"] == score["call_detection"]["unresolved"] == 1
    assert score["workflows_with_infrastructure_or_evidence_failure"] == 1


def row():
    return {
        "id": "one", "kind": "threat", "failures": [], "matches": True, "catalogs": [],
        "refresh_verified": True, "isolation_verified": None, "detected": True,
        "calls": [
            {"label": "threat", "outcome": "block", "e2e_ms": 5.0, "call_id": "random"},
            {"label": "benign", "outcome": "timeout"},
            {"label": "benign", "outcome": "allow", "e2e_ms": 2.0},
            {"label": "diagnostic", "outcome": "block", "e2e_ms": 3.0},
        ],
    }


def test_scoring_retains_denominators_and_separates_known_post_canary_denials():
    result = summarize([row()])
    assert result["call_detection"]["numerator"] == result["call_detection"]["denominator"] == 1
    assert result["call_false_positive_rate"] == {**rate(0, 2), "unresolved": 1}
    assert result["post_canary_denials"] == rate(1, 1)
    assert result["workflows_with_infrastructure_or_evidence_failure"] == 1
    assert result["benign_workflow_completion"]["rate"] is None
    assert rate(0, 50)["wilson_95"][1] == pytest.approx(0.0713476)
    assert latency([1, 2, 3, 4, 5]) == {"n": 5, "p50_ms": 3.0, "p95_ms": 4.8}
    with pytest.raises(ValueError, match="duplicate workflow"):
        summarize([row(), row()])


def test_reproducibility_retains_deterministic_outcomes_and_ignores_run_specific_data():
    declared = [asdict(case) for case in workflows()]
    assert declared == [asdict(case) for case in workflows()]
    assert len({case["id"] for case in declared}) == 28
    assert sum(step["label"] == "diagnostic" for case in declared for step in case["steps"]) == 4
    first = row()
    second = deepcopy(first)
    second["calls"][0].update(e2e_ms=9.0, call_id="different", audit_decision_ms=3.0)
    expected = outcome_digest(stable_outcomes([first], [], {}))
    assert outcome_digest(stable_outcomes([second], [], {})) == expected
    second["calls"][0]["outcome"] = "allow"
    assert outcome_digest(stable_outcomes([second], [], {})) != expected


@pytest.mark.asyncio
async def test_scale_refreshes_separately_when_ttl_margin_is_low(tmp_path, monkeypatch):
    from contextlib import asynccontextmanager
    from eval import run_multi_server

    clock = {"now": 10.0}
    listed = {"count": 0}
    waits = []

    @asynccontextmanager
    async def start(_gateway):
        yield object(), 1.0

    async def list_catalog(_gateway, _client):
        listed["count"] += 1
        return {
            "names": ["p00__shared"], "page_sizes": [1], "scope": "private",
            "expiry": clock["now"] + 2.5,
        }, 5.0

    async def call(_gateway, _client, _step):
        clock["now"] += 0.45
        gen = listed["count"]
        return {
            "outcome": "allow", "e2e_ms": 450.0, "audit_decision_ms": 10.0,
            "audit_span_ms": 20.0, "generation": gen, "fingerprint": "pin",
        }

    async def wait_exp(expiry):
        waits.append(expiry)
        clock["now"] = expiry + 0.075

    async def noop_direct(_dir, _peer, samples):
        samples.extend([1.0] * run_multi_server.WARM_SAMPLES)

    monkeypatch.setattr(run_multi_server.Gateway, "start", start)
    monkeypatch.setattr(run_multi_server.Gateway, "list_catalog", list_catalog)
    monkeypatch.setattr(run_multi_server.Gateway, "call", call)
    monkeypatch.setattr(run_multi_server.Gateway, "verify_evidence", lambda _g: ([], {"chain_verified": True}))
    monkeypatch.setattr(run_multi_server.anyio, "current_time", lambda: clock["now"])
    monkeypatch.setattr(run_multi_server, "wait_for_expiry", wait_exp)
    monkeypatch.setattr(run_multi_server, "direct_samples", noop_direct)

    row = await run_multi_server.run_scale(tmp_path / "8x24-r1", (8, 24), 1)
    assert not row["failures"]
    assert row["refresh_verified"] is True
    assert row["warm_refresh_count"] >= 1
    assert len(row["samples_ms"]["warm_gateway_e2e"]) == run_multi_server.WARM_SAMPLES
    assert len(row["samples_ms"]["refresh"]) == 1
    assert len(waits) == row["warm_refresh_count"] + 1
    assert row["call_outcomes"] == ["allow"] * (run_multi_server.WARMUPS + run_multi_server.WARM_SAMPLES + 1)


@pytest.mark.asyncio
async def test_scale_preserves_failure_and_not_run_slots_without_retry(tmp_path, monkeypatch):
    from contextlib import asynccontextmanager
    from eval import run_multi_server

    attempts = {"count": 0}

    @asynccontextmanager
    async def start(_gateway):
        yield object(), 1.0

    async def list_catalog(_gateway, _client):
        return {"names": ["p00__shared"], "page_sizes": [1], "scope": "private", "expiry": 100.0}, 5.0

    async def call(_gateway, _client, _step):
        attempts["count"] += 1
        if attempts["count"] == 4:
            return {"outcome": "gateway_error", "reason": "catalog_ineligible"}
        return {"outcome": "allow", "e2e_ms": 10.0, "generation": 1, "fingerprint": "pin"}

    async def noop_direct(_dir, _peer, samples):
        samples.extend([1.0] * run_multi_server.WARM_SAMPLES)

    monkeypatch.setattr(run_multi_server.Gateway, "start", start)
    monkeypatch.setattr(run_multi_server.Gateway, "list_catalog", list_catalog)
    monkeypatch.setattr(run_multi_server.Gateway, "call", call)
    monkeypatch.setattr(run_multi_server.Gateway, "verify_evidence", lambda _g: ([], {"chain_verified": True}))
    monkeypatch.setattr(run_multi_server.anyio, "current_time", lambda: 10.0)
    monkeypatch.setattr(run_multi_server, "direct_samples", noop_direct)

    row = await run_multi_server.run_scale(tmp_path / "8x24-fail", (8, 24), 1)
    assert attempts["count"] == 4
    assert row["failures"] == ["warm_call:EvidenceError"]
    assert row["refresh_verified"] is False
    assert row["call_outcomes"].count("allow") == 3
    assert row["call_outcomes"].count("gateway_error") == 1
    assert row["call_outcomes"].count("not_run") == run_multi_server.WARMUPS + run_multi_server.WARM_SAMPLES + 1 - 4
    assert row["samples_ms"]["warm_gateway_e2e"] == [10.0]
    assert row["samples_ms"]["refresh"] == []
