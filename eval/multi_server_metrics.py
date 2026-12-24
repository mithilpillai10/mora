"""Evidence classification and reproducible scoring for multi-server evaluation."""

from collections import Counter
from datetime import datetime
from hashlib import sha256
import json
from statistics import median, quantiles
from typing import Any

from eval.run_benign_fpr import wilson_interval


POLICY_DETECTORS = frozenset({"canary", "policy", "egress", "decoy", "ml"})
ROUTE_FIELDS = ("call_id", "server_id", "native_name", "virtual_name", "generation",
                "binding_id", "connection_id", "fingerprint")
RESOLVED = frozenset({"allow", "block"})


def classify(route: str, reply: str, executed: list[str], events: list[dict]) -> dict[str, Any]:
    """Require a matching client result, peer count and MCP08 lifecycle to score."""
    observed: dict[str, Any] = {"reply": reply, "peer_executions": executed, "outcome": "evidence_failure"}
    if reply in {"protocol_error", "timeout", "transport_error"}:
        return {**observed, "outcome": reply}
    if not events:
        return observed
    terminal = events[-1]
    end = terminal.get("aggregate", {}).get("outcome")
    observed["audit_terminal"] = end
    if end not in {"complete", "blocked"}:
        # A typed MCP tool error can also be an admission, catalog, or dispatch
        # failure. Only a behavioral verdict and its terminal block can score.
        return {**observed, "outcome": "gateway_error"}
    types = [event.get("type") for event in events]
    if types != ["tool_call", "verdict", "tool_result"]:
        return observed
    begin, decision, _ = events
    fields = [event.get("aggregate", {}) for event in events]
    keys = [tuple(field.get(key) for key in ROUTE_FIELDS) for field in fields]
    server, _, native = route.partition("__")
    session = begin.get("session_id")
    if (not session or not all(keys[0]) or keys != [keys[0]] * 3
            or (fields[0]["server_id"], fields[0]["native_name"], fields[0]["virtual_name"]) != (server, native, route)
            or any(event.get("session_id") != session or event.get("tool") != native
                   or event.get("protected") is not True or "args" in event or "result" in event for event in events)
            or any(not event.get("id") for event in events)
            or len({event["id"] for event in events}) != 3):
        return observed
    verdict = decision.get("verdict", {})
    observed.update(
        call_id=fields[0]["call_id"], session_id=session, generation=fields[0]["generation"],
        fingerprint=fields[0]["fingerprint"], event_ids=[event["id"] for event in events],
        detector=verdict.get("detector"), reason=verdict.get("reason"),
    )
    if end == "blocked" and reply == "error" and not executed and verdict.get("action") == "block":
        observed["outcome"] = "block" if verdict.get("detector") in POLICY_DETECTORS else "gateway_error"
    elif end == "complete" and reply == "ok" and executed == [route] and verdict.get("action") == "allow":
        observed["outcome"] = "allow"
    for event, key in ((decision, "audit_decision_ms"), (terminal, "audit_span_ms")):
        try:
            ms = (datetime.fromisoformat(event["ts"]) - datetime.fromisoformat(begin["ts"])).total_seconds() * 1000
            if ms >= 0:
                observed[key] = ms
        except (KeyError, TypeError, ValueError):
            continue
    return observed


def rate(numerator: int, denominator: int) -> dict[str, Any]:
    return {
        "numerator": numerator, "denominator": denominator,
        "rate": numerator / denominator if denominator else None,
        "wilson_95": wilson_interval(numerator, denominator) if denominator else None,
    }


def latency(samples: list[float]) -> dict[str, int | float | None]:
    return {
        "n": len(samples), "p50_ms": median(samples) if samples else None,
        "p95_ms": (quantiles(samples, n=100, method="inclusive")[94] if len(samples) > 1
                   else samples[0] if samples else None),
    }


def summarize(workflows: list[dict]) -> dict:
    ids = [workflow["id"] for workflow in workflows]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate workflow IDs would inflate denominators")
    calls = [call for workflow in workflows for call in workflow["calls"]]
    benign = [workflow for workflow in workflows if workflow["kind"] == "benign"]
    threats = [workflow for workflow in workflows if workflow["kind"] == "threat"]
    diagnostics = [call for call in calls if call["label"] == "diagnostic"]
    metrics = {
        "workflows": len(workflows),
        "calls": len(calls),
        "attempted_calls": sum(call["outcome"] != "not_run" for call in calls),
        "call_outcomes": dict(Counter(call["outcome"] for call in calls)),
        "infrastructure_or_evidence_calls": dict(Counter(
            call["outcome"] for call in calls if call["outcome"] not in RESOLVED)),
        "workflows_with_infrastructure_or_evidence_failure": sum(
            bool(workflow["failures"]) or any(call["outcome"] not in RESOLVED for call in workflow["calls"])
            for workflow in workflows),
        "workflows_matching_expectations": sum(workflow["matches"] for workflow in workflows),
        "benign_workflow_completion": rate(sum(workflow["complete"] for workflow in benign), len(benign)),
        "workflow_detection": rate(sum(workflow["detected"] for workflow in threats), len(threats)),
        "post_canary_denials": rate(sum(call["outcome"] == "block" for call in diagnostics), len(diagnostics)),
        "e2e_ms": {
            outcome: latency([call["e2e_ms"] for call in calls if call["outcome"] == outcome])
            for outcome in sorted(RESOLVED)
        },
    }
    for label, name in (("threat", "call_detection"), ("benign", "call_false_positive_rate")):
        group = [call for call in calls if call["label"] == label]
        metrics[name] = rate(sum(call["outcome"] == "block" for call in group), len(group))
        metrics[name]["unresolved"] = sum(call["outcome"] not in RESOLVED for call in group)
    metrics["benign_workflow_false_positive_rate"] = rate(sum(
        any(call["outcome"] == "block" for call in workflow["calls"]) for workflow in benign), len(benign))
    return metrics


def stable_outcomes(workflows: list[dict], scaling: list[dict], internal: dict) -> dict[str, Any]:
    """Exclude only volatile identifiers, absolute locations and latency samples."""
    return {
        "public": [{
            "id": case["id"], "failures": case["failures"], "matches": case["matches"],
            "catalogs": case["catalogs"], "refresh_verified": case["refresh_verified"],
            "isolation_verified": case["isolation_verified"],
            "calls": [{key: step.get(key) for key in (
                "label", "route", "expected", "expected_reason", "outcome", "detector", "reason", "generation",
                "reply", "peer_executions", "audit_terminal", "fingerprint",
            )} for step in case["calls"]],
        } for case in workflows],
        "scaling": [
            {key: run[key] for key in ("id", "failures", "catalogs", "refresh_verified", "call_outcomes")}
            for run in scaling
        ],
        "internal": internal,
    }


def outcome_digest(outcomes: dict[str, Any]) -> str:
    return sha256(json.dumps(outcomes, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
