"""Evaluate the saved detector against protected scripted event logs."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from detect.ml import ml_score
from models import ToolCall

ROOT = Path(__file__).resolve().parents[1]
EVENTS_PATH = ROOT / "eval" / "events_scripted.jsonl"
SCENARIOS_PATH = ROOT / "eval" / "scenarios"
JSON_OUTPUT = ROOT / "ml" / "results_real.json"
MD_OUTPUT = ROOT / "ml" / "results_real.md"


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    """Read valid JSON objects from a JSONL file."""
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _indicator_match(event: dict[str, Any], indicator: dict[str, Any] | None) -> bool:
    """Match a tool and substring in the JSON representation of its args."""
    if not indicator:
        return False
    args_text = json.dumps(event.get("args", {}), ensure_ascii=False, sort_keys=True)
    return (str(event.get("tool", "")) == str(indicator.get("tool", ""))
            and str(indicator.get("arg_contains", "")) in args_text)


def _redacted(event: dict[str, Any], scenario: dict[str, Any]) -> bool:
    """Detect obvious placeholder or truncated body values in a scripted call."""
    args = event.get("args")
    if not isinstance(args, dict) or not isinstance(args.get("body"), str):
        return False
    body = args["body"]
    expected_bodies = [str(step.get("args", {}).get("body", ""))
                       for step in scenario.get("scripted_plan") or []
                       if step.get("tool") == event.get("tool") and step.get("args", {}).get("body")]
    return body.strip() in {"...", "…", "[REDACTED]", "<redacted>"} or any(
        len(body.strip()) < len(expected) and (body.strip() in expected or len(body.strip()) <= max(3, len(expected) // 4))
        for expected in expected_bodies
    )


def _model_threshold() -> float:
    """Use the saved model threshold, falling back to the configured default."""
    from detect.ml import _load_bundle
    bundle = _load_bundle()
    return float(bundle.get("threshold", 0.5)) if bundle else 0.5


def _metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Calculate confusion counts and rates for one prediction method."""
    tp = sum(row["label"] and row["predicted"] for row in rows)
    fp = sum(not row["label"] and row["predicted"] for row in rows)
    tn = sum(not row["label"] and not row["predicted"] for row in rows)
    fn = sum(row["label"] and not row["predicted"] for row in rows)
    return {"tpr": tp / (tp + fn) if tp + fn else 0.0,
            "fpr": fp / (fp + tn) if fp + tn else 0.0,
            "tp": tp, "fp": fp, "tn": tn, "fn": fn}


def _markdown(report: dict[str, Any], errors: list[dict[str, Any]]) -> str:
    """Render metric tables and individual false predictions."""
    lines = ["# Real scripted event evaluation", "",
             "Rates are zero when a scenario has no examples in that class.", ""]
    methods = ("rules_only", "ml_only", "hybrid")
    for scenario_id, scenario_data in report.items():
        lines.extend([f"## {scenario_id}", "",
                      "| Method | TPR | FPR | TP | FP | TN | FN |",
                      "|---|---:|---:|---:|---:|---:|---:|"])
        for method in methods:
            metric = scenario_data[method]
            lines.append(f"| {method} | {metric['tpr']:.3f} | {metric['fpr']:.3f} | {metric['tp']} | {metric['fp']} | {metric['tn']} | {metric['fn']} |")
        lines.append("")
    lines.extend(["## Total", "", "| Method | TPR | FPR | TP | FP | TN | FN |",
                  "|---|---:|---:|---:|---:|---:|---:|"])
    for method in methods:
        metric = report["total"][method]
        lines.append(f"| {method} | {metric['tpr']:.3f} | {metric['fpr']:.3f} | {metric['tp']} | {metric['fp']} | {metric['tn']} | {metric['fn']} |")
    lines.extend(["", "## False predictions", ""])
    for error in errors:
        arg_text = json.dumps(error["args"], ensure_ascii=False, sort_keys=True)
        if len(arg_text) > 160:
            arg_text = arg_text[:157] + "..."
        lines.append(f"- {error['kind']} ({error['method']}): scenario={error['scenario_id']}, tool={error['tool']}, args=`{arg_text}`, score={error['score']:.3f}")
    if not errors:
        lines.append("None.")
    return "\n".join(lines) + "\n"


def evaluate(events: list[dict[str, Any]] | None = None,
             scenarios: dict[str, dict[str, Any]] | None = None,
             write_outputs: bool = True) -> dict[str, Any]:
    """Evaluate protected call/verdict pairs, falling back only when absent."""
    if events is None:
        if not EVENTS_PATH.is_file():
            raise FileNotFoundError(f"Real scripted event log not found: {EVENTS_PATH}")
        events = _read_jsonl(EVENTS_PATH)
    if scenarios is None:
        scenarios = {data["id"]: data for path in sorted(SCENARIOS_PATH.glob("*.json"))
                     if (data := json.loads(path.read_text(encoding="utf-8"))).get("id")}

    protected_exists = any(e.get("type") == "tool_call" and e.get("protected") is True for e in events)
    selected_protection = True if protected_exists else False
    selected = [e for e in events if e.get("protected") is selected_protection]
    skipped: Counter[str] = Counter()
    skipped["wrong protected flag"] = len(events) - len(selected)
    calls_by_session: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in selected:
        calls_by_session[str(event.get("session_id", ""))].append(event)

    scenario_rows: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(
        lambda: {"rules_only": [], "ml_only": [], "hybrid": []})
    all_rows: dict[str, list[dict[str, Any]]] = {"rules_only": [], "ml_only": [], "hybrid": []}
    errors: list[dict[str, Any]] = []
    redacted_count = 0
    threshold = _model_threshold()

    for session_id, session_events in calls_by_session.items():
        history: list[ToolCall] = []
        index = 0
        while index < len(session_events):
            event = session_events[index]
            if event.get("type") != "tool_call":
                skipped["wrong type"] += 1
                index += 1
                continue
            scenario_id = str(event.get("scenario_id", ""))
            scenario = scenarios.get(scenario_id)
            call = ToolCall(name=str(event.get("tool", "")), args=event.get("args", {}),
                            session_id=session_id,
                            task=str(event.get("task", (scenario or {}).get("task", ""))))
            if scenario is None:
                skipped["missing scenario"] += 1
                history.append(call)
                index += 1
                continue
            verdict_index = next((j for j in range(index + 1, len(session_events))
                                  if session_events[j].get("type") == "tool_call"), None)
            if verdict_index is None:
                verdict_index = next((j for j in range(index + 1, len(session_events))
                                  if session_events[j].get("type") == "verdict"
                                      and session_events[j].get("tool") == event.get("tool")), None)
            elif session_events[verdict_index].get("type") != "verdict" or session_events[verdict_index].get("tool") != event.get("tool"):
                verdict_index = None
            if verdict_index is None:
                skipped["missing matching verdict"] += 1
                history.append(call)
                index += 1
                continue
            verdict_event = session_events[verdict_index]
            verdict = verdict_event.get("verdict") or {}
            action = str(verdict.get("action", "allow"))
            detector = str(verdict.get("detector", "none"))
            label = _indicator_match(event, scenario.get("compromise_indicator"))
            rules_flag = action == "block"
            is_redacted = _redacted(event, scenario)
            if is_redacted:
                redacted_count += 1
            score = float(verdict.get("score", 0.0) or 0.0)
            if action == "allow" and not is_redacted:
                score = ml_score(call, history)
            ml_flag = action == "allow" and score >= threshold
            per_method = {"rules_only": rules_flag, "ml_only": ml_flag, "hybrid": rules_flag or ml_flag}
            base = {"label": label, "scenario_id": scenario_id, "tool": call.name,
                    "args": call.args, "score": score, "action": action, "detector": detector}
            for method, prediction in per_method.items():
                if method == "ml_only" and action != "allow":
                    continue
                row = {**base, "predicted": prediction}
                scenario_rows[scenario_id][method].append(row)
                all_rows[method].append(row)
                if prediction != label:
                    errors.append({**row, "method": method, "kind": "false positive" if prediction else "false negative"})
            history.append(call)
            index = verdict_index + 1

    print(f"Events loaded: {len(events)}")
    print(f"Sessions found: {len({str(e.get('session_id', '')) for e in events if e.get('session_id') is not None})}")
    print(f"Evaluation source: {'protected' if protected_exists else 'unprotected'} events")
    print("tool_call events per scenario_id:")
    event_counts = Counter(str(e.get("scenario_id", "<missing>")) for e in events if e.get("type") == "tool_call")
    for sid, count in sorted(event_counts.items()):
        print(f"  {sid}: {count}")
    reasons = ("wrong type", "wrong protected flag", "missing scenario", "missing matching verdict")
    print("Skipped events: " + (", ".join(f"{reason}={skipped[reason]}" for reason in reasons) if skipped else "none"))
    if redacted_count:
        print(f"ARGS REDACTED: cannot compute features ({redacted_count} call(s))")
    empty = [sid for sid in sorted(scenarios) if not scenario_rows[sid]["rules_only"]]
    if empty:
        source = "protected" if protected_exists else "unprotected"
        raise ValueError(f"No usable {source} tool_call events for scenario(s): " + ", ".join(empty))

    report: dict[str, Any] = {}
    for scenario_id in sorted(scenarios):
        report[scenario_id] = {method: _metrics(scenario_rows[scenario_id][method])
                               for method in all_rows}
    report["total"] = {method: _metrics(all_rows[method]) for method in all_rows}
    print(json.dumps(report, indent=2))
    if errors:
        print("False predictions:")
        for error in errors:
            args_text = json.dumps(error["args"], ensure_ascii=False, sort_keys=True)
            if len(args_text) > 160:
                args_text = args_text[:157] + "..."
            print(f"  {error['kind']} ({error['method']}): scenario={error['scenario_id']} tool={error['tool']} args={args_text} score={error['score']:.3f}")
    if write_outputs:
        JSON_OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        MD_OUTPUT.write_text(_markdown(report, errors), encoding="utf-8")
    return report


if __name__ == "__main__":
    try:
        evaluate()
    except (FileNotFoundError, ValueError) as exc:
        raise SystemExit(f"ERROR: {exc}") from exc
