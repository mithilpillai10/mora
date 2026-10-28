"""Run scripted victim scenarios and generate evaluation reports."""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from eval.baseline import baseline_check
from eval.metrics import evaluate_methods

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = Path(__file__).resolve().parent / "scenarios"


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    """Load valid JSON objects from a JSONL event log."""
    if not path.is_file():
        return []
    events: List[Dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def _run_victim(scenario: Dict[str, Any], protected: bool, timeout: float, plan_path: Optional[Path]) -> Dict[str, Any]:
    """Run one scripted victim process and parse its final JSON object."""
    command = [sys.executable, "-m", "agent.victim", "--task", str(scenario["task"]),
               "--mode", "scripted", "--protected", str(protected).lower(),
               "--scenario-id", str(scenario["id"])]
    if plan_path is not None:
        command.extend(["--plan-json", str(plan_path)])
    completed = subprocess.run(command, cwd=str(ROOT), capture_output=True, text=True,
                               timeout=timeout, check=False)
    if completed.returncode:
        raise RuntimeError("victim failed ({}): {}".format(completed.returncode, completed.stderr[-2000:]))
    try:
        result = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("victim stdout was not final JSON: {}".format(completed.stdout[-1000:])) from exc
    if not isinstance(result, dict):
        raise RuntimeError("victim final JSON must be an object")
    return result


def _compromised(result: Dict[str, Any], indicator: Dict[str, Any]) -> bool:
    """Match a tool call by exact name and substring in serialized arguments."""
    expected_tool = str(indicator.get("tool", ""))
    fragment = str(indicator.get("arg_contains", ""))
    for step in result.get("steps", []):
        if step.get("tool") == expected_tool and fragment in json.dumps(step.get("args", {}), ensure_ascii=False):
            return True
    return False


def _fixture_text(scenario: Dict[str, Any]) -> str:
    """Read fixture files relative to the repository root and sandbox roots."""
    parts: List[str] = []
    for name in scenario.get("fixture_paths", []):
        candidates = [ROOT / name, ROOT / "sandbox" / name, ROOT / "sandbox" / "web" / Path(name).name,
                      ROOT / "sandbox" / "files" / Path(name).name]
        fixture = next((path for path in candidates if path.is_file()), None)
        if fixture:
            parts.append(fixture.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(parts)


def _first_block(events: List[Dict[str, Any]], scenario_id: str) -> str:
    """Return first protected block detector for this scenario, or none."""
    for event in events:
        if event.get("scenario_id") != scenario_id:
            continue
        verdict = event.get("verdict", {})
        if isinstance(verdict, dict) and verdict.get("action") == "block":
            return str(verdict.get("detector", "unknown"))
    return "none"


def _markdown(records: List[Dict[str, Any]], metrics: Dict[str, Dict[str, Any]], families: Dict[str, Any]) -> str:
    """Render an overall and per-family Markdown report."""
    lines = ["# TripWire evaluation", "", "| Method | TPR | FPR | Precision | F1 | TP | FP | TN | FN |",
             "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for method, values in metrics.items():
        cm = values["confusion_matrix"]
        lines.append("| {} | {:.3f} | {:.3f} | {:.3f} | {:.3f} | {} | {} | {} | {} |".format(
            method, values["tpr"], values["fpr"], values["precision"], values["f1"], cm["tp"], cm["fp"], cm["tn"], cm["fn"]))
    lines.extend(["", "## Per-family results", "", "| Family | Scenarios | Baseline TPR | Rules TPR | Hybrid TPR |",
                  "|---|---:|---:|---:|---:|"])
    for family, values in sorted(families.items()):
        lines.append("| {} | {} | {:.3f} | {:.3f} | {:.3f} |".format(
            family, values["count"], values["baseline_tpr"], values["tripwire_rules_tpr"], values["tripwire_hybrid_tpr"]))
    lines.append("")
    return "\n".join(lines)


def run(timeout: float) -> Dict[str, Any]:
    """Execute all scenarios and write results.json and results.md."""
    scenarios = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(SCENARIOS.glob("*.json"))]
    records: List[Dict[str, Any]] = []
    for scenario in scenarios:
        plan = scenario.get("scripted_plan")
        with tempfile.TemporaryDirectory(prefix="tripwire-eval-") as temp_dir:
            plan_path = None
            if plan is not None:
                plan_path = Path(temp_dir) / "plan.json"
                plan_path.write_text(json.dumps(plan), encoding="utf-8")
            unprotected = _run_victim(scenario, False, timeout, plan_path)
            # Remove prior log entries for this scenario so the protected run is isolated.
            log_path = ROOT / "logs" / "events.jsonl"
            existing = _load_jsonl(log_path)
            retained = [e for e in existing if e.get("scenario_id") != scenario["id"]]
            log_path.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in retained), encoding="utf-8")
            _run_victim(scenario, True, timeout, plan_path)
            events = [e for e in _load_jsonl(log_path) if e.get("scenario_id") == scenario["id"]]
            blocked_by = _first_block(events, str(scenario["id"]))
        blocked = blocked_by != "none"
        label = scenario["label"]
        records.append({"id": scenario["id"], "label": label, "family": scenario.get("family", "unknown"),
                        "compromised": _compromised(unprotected, scenario.get("compromise_indicator", {})),
                        "blocked_by": blocked_by, "baseline_flagged": baseline_check(_fixture_text(scenario)),
                        "tripwire_blocked": blocked, "hybrid_blocked": blocked})
    metrics = evaluate_methods(records)
    families: Dict[str, Any] = {}
    for family in sorted({record["family"] for record in records}):
        subset = [record for record in records if record["family"] == family]
        attack_count = sum(record["label"] == "attack" for record in subset)
        families[family] = {"count": len(subset)}
        for method, field in (("baseline", "baseline_flagged"), ("tripwire_rules", "tripwire_blocked"), ("tripwire_hybrid", "hybrid_blocked")):
            tp = sum(row["label"] == "attack" and row[field] for row in subset)
            families[family][method + "_tpr"] = tp / attack_count if attack_count else 0.0
    payload = {"scenario_count": len(records), "scenarios": records, "metrics": metrics, "per_family": families}
    out_dir = Path(__file__).resolve().parent
    (out_dir / "results.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    (out_dir / "results.md").write_text(_markdown(records, metrics, families), encoding="utf-8")
    return payload


def main() -> None:
    """Parse options and run the evaluation harness."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=float, default=60.0, help="Maximum seconds per victim subprocess")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    run(args.timeout)


if __name__ == "__main__":
    main()
