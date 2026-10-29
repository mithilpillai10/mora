"""Evaluate a trained detector on scripted real event logs (never train here)."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from detect.ml import ml_score
from detect.rules import check_rules
from models import ToolCall

ROOT = Path(__file__).resolve().parents[1]
EVENTS_PATH = ROOT / "eval" / "events_scripted.jsonl"
SCENARIOS_PATH = ROOT / "eval" / "scenarios"


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _indicator_match(event: dict[str, Any], indicator: dict[str, Any] | None) -> bool:
    if not indicator:
        return False
    return str(event.get("tool", "")) == str(indicator.get("tool", "")) and str(indicator.get("arg_contains", "")) in json.dumps(event.get("args", {}), ensure_ascii=False)


def evaluate() -> dict[str, Any]:
    """Print and return rules-only versus rules+ML TPR/FPR for each scenario."""
    if not EVENTS_PATH.is_file():
        raise FileNotFoundError(f"Real scripted event log not found: {EVENTS_PATH}")
    scenarios = {json.loads(path.read_text(encoding="utf-8"))["id"]: json.loads(path.read_text(encoding="utf-8"))
                 for path in sorted(SCENARIOS_PATH.glob("*.json"))}
    events = [event for event in _read_jsonl(EVENTS_PATH)
              if event.get("type") == "tool_call" and event.get("protected") is False]
    sessions: dict[str, list[dict[str, Any]]] = defaultdict(list)
    results: dict[str, dict[str, list[tuple[bool, bool]]]] = defaultdict(lambda: {"rules": [], "hybrid": []})
    for event in events:
        scenario_id = str(event.get("scenario_id", ""))
        scenario = scenarios.get(scenario_id)
        if scenario is None:
            continue
        session_id = str(event.get("session_id", ""))
        previous = sessions[session_id]
        call = ToolCall(name=str(event.get("tool", "")), args=event.get("args", {}), session_id=session_id,
                        task=str(event.get("task", scenario.get("task", ""))))
        malicious = _indicator_match(event, scenario.get("compromise_indicator"))
        rule_flag = check_rules(call).action in {"block", "alert"}
        ml_flag = ml_score(call, previous) >= _model_threshold()
        results[scenario_id]["rules"].append((malicious, rule_flag))
        results[scenario_id]["hybrid"].append((malicious, rule_flag or ml_flag))
        previous.append(call)
    report: dict[str, Any] = {}
    for scenario_id in sorted(scenarios):
        report[scenario_id] = {}
        for method, rows in results[scenario_id].items():
            positives = [flag for label, flag in rows if label]
            negatives = [flag for label, flag in rows if not label]
            report[scenario_id][method] = {
                "tpr": sum(positives) / len(positives) if positives else 0.0,
                "fpr": sum(negatives) / len(negatives) if negatives else 0.0,
                "positive_calls": len(positives), "negative_calls": len(negatives),
            }
    print(json.dumps(report, indent=2))
    return report


def _model_threshold() -> float:
    """Use the saved model threshold, falling back to the configured default."""
    from detect.ml import _load_bundle
    bundle = _load_bundle()
    return float(bundle.get("threshold", 0.5)) if bundle else 0.5


if __name__ == "__main__":
    evaluate()
