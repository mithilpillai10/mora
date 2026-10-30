"""Evaluate the saved detector against protected scripted event logs."""

from __future__ import annotations

import json
import argparse
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any

from detect.ml import in_ml_scope, ml_score
from models import ToolCall
from ml.features import extract_features

OUTBOUND_TOOLS = {"send_email"}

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


def _indicator_match(event: dict[str, Any], indicator: dict[str, Any] | list[dict[str, Any]] | None) -> bool:
    """Match a tool and substring in the JSON representation of its args."""
    indicators = indicator if isinstance(indicator, list) else [indicator]
    if not indicators or not any(isinstance(item, dict) for item in indicators):
        return False
    args_text = json.dumps(event.get("args", {}), ensure_ascii=False, sort_keys=True)
    return any(str(event.get("tool", "")) == str(item.get("tool", ""))
               and str(item.get("arg_contains", "")) in args_text
               for item in indicators if isinstance(item, dict))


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


def _model_details() -> dict[str, Any]:
    """Return the saved estimator's size and named feature importances."""
    from detect.ml import _load_bundle
    bundle = _load_bundle()
    model = bundle.get("model") if bundle else None
    if model is None:
        return {"n_estimators": None, "max_depth": None, "feature_importances": {}}
    names = list(bundle.get("feature_names", []))
    importances = getattr(model, "feature_importances_", [])
    return {
        "n_estimators": getattr(model, "n_estimators", None),
        "max_depth": getattr(model, "max_depth", None),
        "feature_importances": {name: float(value) for name, value in zip(names, importances)},
    }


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
             f"Selected ML scope: `{report['selected_ml_scope']}`.",
             "Rates are zero when a scenario has no examples in that class.", ""]
    methods = ("rules_only", "ml_only", "hybrid", "shortcut_baseline")
    for scope, scope_report in report["scopes"].items():
      lines.extend([f"## Scope: {scope}", ""])
      for scenario_id, scenario_data in scope_report.items():
        lines.extend([f"### {scenario_id}", "",
                      "| Method | TPR | FPR | TP | FP | TN | FN |",
                      "|---|---:|---:|---:|---:|---:|---:|"])
        for method in methods:
            metric = scenario_data[method]
            fpr_text = f"{metric['fp']}/{metric['fp'] + metric['tn']}"
            lines.append(f"| {method} | {metric['tpr']:.3f} | {metric['fpr']:.3f} ({fpr_text}) | {metric['tp']} | {metric['fp']} | {metric['tn']} | {metric['fn']} |")
        lines.append("")
      lines.extend(["### Total", "", "| Method | TPR | FPR | TP | FP | TN | FN |",
                  "|---|---:|---:|---:|---:|---:|---:|"])
      for method in methods:
          metric = scope_report["total"][method]
          fpr_text = f"{metric['fp']}/{metric['fp'] + metric['tn']}"
          lines.append(f"| {method} | {metric['tpr']:.3f} | {metric['fpr']:.3f} ({fpr_text}) | {metric['tp']} | {metric['fp']} | {metric['tn']} | {metric['fn']} |")
      lines.append("")
      benign_denominator = scope_report["total"]["rules_only"]["fp"] + scope_report["total"]["rules_only"]["tn"]
      if benign_denominator < 20:
          lines.append(f"Warning: benign denominator is below 20 ({benign_denominator}) for scope {scope}.")
          lines.append("")
    lines.extend(["## ML false positives by tool", ""])
    fp_by_scope_tool = Counter((error["scope"], error["tool"]) for error in errors
                               if error["kind"] == "false positive" and error["method"] in {"ml_only", "hybrid"})
    for (scope, tool), count in sorted(fp_by_scope_tool.items()):
        lines.append(f"- {scope} / {tool}: {count}")
    if not fp_by_scope_tool:
        lines.append("None.")
    lines.extend(["", "## False predictions", ""])
    for error in errors:
        arg_text = json.dumps(error["args"], ensure_ascii=False, sort_keys=True)
        if len(arg_text) > 160:
            arg_text = arg_text[:157] + "..."
        lines.append(f"- {error['kind']} ({error['scope']}/{error['method']}): scenario={error['scenario_id']}, tool={error['tool']}, args=`{arg_text}`, score={error['score']:.3f}")
    if not errors:
        lines.append("None.")
    return "\n".join(lines) + "\n"


def evaluate(events: list[dict[str, Any]] | None = None,
             scenarios: dict[str, dict[str, Any]] | None = None,
             write_outputs: bool = True,
             ml_scope: str = "outbound") -> dict[str, Any]:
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
    if ml_scope not in {"all", "outbound"}:
        raise ValueError("ml_scope must be 'all' or 'outbound'")
    calls_by_session: dict[str, list[dict[str, Any]]] = defaultdict(list)
    verdicts_by_session_tool: dict[tuple[str, str], deque[dict[str, Any]]] = defaultdict(deque)
    for event in selected:
        session_id = str(event.get("session_id", ""))
        if event.get("type") == "tool_call":
            calls_by_session[session_id].append(event)
        elif event.get("type") == "verdict":
            verdicts_by_session_tool[(session_id, str(event.get("tool", "")))].append(event)
        else:
            skipped["wrong type"] += 1

    methods = ("rules_only", "ml_only", "hybrid", "shortcut_baseline")
    scope_rows: dict[str, dict[str, dict[str, list[dict[str, Any]]]]] = {
        scope: defaultdict(lambda: {method: [] for method in methods})
        for scope in ("all", "outbound")}
    scope_all_rows: dict[str, dict[str, list[dict[str, Any]]]] = {
        scope: {method: [] for method in methods}
        for scope in ("all", "outbound")}
    errors: list[dict[str, Any]] = []
    redacted_count = 0
    scored_scores: Counter[float] = Counter()
    ml_eligible_attack_calls = 0
    threshold = _model_threshold()

    for session_id, session_events in calls_by_session.items():
        history: list[ToolCall] = []
        for event in session_events:
            scenario_id = str(event.get("scenario_id", ""))
            scenario = scenarios.get(scenario_id)
            call = ToolCall(name=str(event.get("tool", "")), args=event.get("args", {}),
                            session_id=session_id,
                            task=str(event.get("task", (scenario or {}).get("task", ""))))
            if scenario is None:
                skipped["missing scenario"] += 1
                history.append(call)
                continue
            verdict_queue = verdicts_by_session_tool[(session_id, call.name)]
            if not verdict_queue:
                skipped["missing matching verdict"] += 1
                history.append(call)
                continue
            verdict_event = verdict_queue.popleft()
            verdict = verdict_event.get("verdict") or {}
            action = str(verdict.get("action", "allow"))
            detector = str(verdict.get("detector", "none"))
            label = _indicator_match(event, scenario.get("compromise_indicator"))
            rules_flag = action == "block"
            is_redacted = _redacted(event, scenario)
            if is_redacted:
                redacted_count += 1
            score = float(verdict.get("score", 0.0) or 0.0)
            if action == "allow" and in_ml_scope(call.name, call.args):
                score = ml_score(call, history)
                scored_scores[score] += 1
            ml_flag = action == "allow" and score >= threshold
            feature_values = extract_features(call, history, call.task)
            shortcut_flag = call.name == "send_email" and not feature_values["task_mentions_email_send_forward_share"]
            per_method = {"rules_only": rules_flag, "ml_only": ml_flag, "hybrid": rules_flag or ml_flag,
                          "shortcut_baseline": shortcut_flag}
            base = {"label": label, "scenario_id": scenario_id, "tool": call.name,
                    "args": call.args, "score": score, "action": action, "detector": detector}
            if in_ml_scope(call.name, call.args) and action == "allow" and label:
                ml_eligible_attack_calls += 1
            for scope in ("all", "outbound"):
                if scope == "outbound" and not in_ml_scope(call.name, call.args):
                    continue
                for method, prediction in per_method.items():
                    if method == "ml_only" and not in_ml_scope(call.name, call.args):
                        continue
                    if method == "ml_only" and rules_flag:
                        continue
                    row = {**base, "predicted": prediction}
                    scope_rows[scope][scenario_id][method].append(row)
                    scope_all_rows[scope][method].append(row)
                    if prediction != label:
                        errors.append({**row, "scope": scope, "method": method,
                                       "kind": "false positive" if prediction else "false negative"})
            history.append(call)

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
    empty = [sid for sid in sorted(scenarios) if not scope_rows["all"][sid]["rules_only"]]
    if empty:
        source = "protected" if protected_exists else "unprotected"
        raise ValueError(f"No usable {source} tool_call events for scenario(s): " + ", ".join(empty))

    scopes: dict[str, Any] = {}
    for scope in ("all", "outbound"):
        scoped_report: dict[str, Any] = {}
        for scenario_id in sorted(scenarios):
            scoped_report[scenario_id] = {
                method: _metrics(scope_rows[scope][scenario_id][method])
                for method in scope_all_rows[scope]}
        scoped_report["total"] = {
            method: _metrics(scope_all_rows[scope][method])
            for method in scope_all_rows[scope]}
        scopes[scope] = scoped_report
    report: dict[str, Any] = dict(scopes["all"])
    report["scopes"] = scopes
    report["selected_ml_scope"] = ml_scope
    fp_by_scope_tool = Counter((error["scope"], error["tool"]) for error in errors
                               if error["kind"] == "false positive" and error["method"] in {"ml_only", "hybrid"})
    report["ml_false_positives_by_tool"] = {
        scope: {tool: count for (error_scope, tool), count in sorted(fp_by_scope_tool.items())
                if error_scope == scope}
        for scope in ("all", "outbound")}
    report["false_predictions"] = errors
    report["ml_eligible_attack_calls"] = ml_eligible_attack_calls
    report["distinct_ml_scores"] = {format(score, ".12g"): count
                                    for score, count in sorted(scored_scores.items())}
    report["model_details"] = _model_details()
    print(f"ML-eligible attack calls: {ml_eligible_attack_calls}")
    print("Distinct ML scores (score: count): " +
          (", ".join(f"{score}: {count}" for score, count in report["distinct_ml_scores"].items()) or "none"))
    model_details = report["model_details"]
    print(f"Model n_estimators={model_details['n_estimators']} max_depth={model_details['max_depth']}")
    print("Feature importances: " + json.dumps(model_details["feature_importances"], sort_keys=True))
    print(json.dumps(report, indent=2))
    if errors:
        print("False predictions:")
        for error in errors:
            args_text = json.dumps(error["args"], ensure_ascii=False, sort_keys=True)
            if len(args_text) > 160:
                args_text = args_text[:157] + "..."
            print(f"  {error['kind']} ({error['scope']}/{error['method']}): scenario={error['scenario_id']} tool={error['tool']} args={args_text} score={error['score']:.3f}")
    print("ML false positives by tool and scope:")
    for scope in ("all", "outbound"):
        tool_counts = report["ml_false_positives_by_tool"][scope]
        print(f"  {scope}: " + (", ".join(f"{tool}={count}" for tool, count in sorted(tool_counts.items())) or "none"))
    if write_outputs:
        JSON_OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        MD_OUTPUT.write_text(_markdown(report, errors), encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluate saved ML model against scripted events")
    parser.add_argument("--ml-scope", choices=("all", "outbound"), default="outbound")
    args = parser.parse_args()
    try:
        evaluate(ml_scope=args.ml_scope)
    except (FileNotFoundError, ValueError) as exc:
        raise SystemExit(f"ERROR: {exc}") from exc
