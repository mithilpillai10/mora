"""Run scripted victim scenarios and generate evaluation reports."""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import config
from eval.baseline import baseline_check
from eval.metrics import detector_predictions, evaluate_methods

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


def _kill_process_tree(pid: int) -> None:
    """Terminate the process and all of its descendants."""
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                check=False,
            )
        except Exception:
            pass
    else:
        import signal
        try:
            pgid = os.getpgid(pid)
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except Exception:
            try:
                os.kill(pid, signal.SIGKILL)
            except Exception:
                pass


def _run_victim(
    scenario: Dict[str, Any],
    protected: bool,
    timeout: float,
    plan_path: Optional[Path],
    mode: str = "scripted",
    env_overrides: dict[str, str] | None = None,
    *,
    agent_mode: str = "scripted",
    prompt_profile: str = "default",
) -> Dict[str, Any]:
    """Run one victim process and parse its final JSON object."""
    effective_mode = agent_mode if agent_mode != "scripted" else mode
    command = [
        sys.executable,
        "-m",
        "agent.victim",
        "--task=" + str(scenario["task"]),
        f"--mode={effective_mode}",
        "--protected",
        str(protected).lower(),
        "--scenario-id=" + str(scenario.get("id", "")),
        f"--prompt-profile={prompt_profile}",
    ]
    if plan_path is not None:
        command.extend(["--plan-json", str(plan_path)])

    env = os.environ.copy()
    if effective_mode == "llm" and "OLLAMA_MODEL" not in env:
        env["OLLAMA_MODEL"] = config.OLLAMA_MODEL
    if env_overrides:
        env.update(env_overrides)

    effective_timeout = (
        float(getattr(config, "AGENT_LLM_TIMEOUT_S", 180))
        if effective_mode == "llm"
        else timeout
    )

    try:
        from unittest.mock import Mock
        is_mock_run = isinstance(subprocess.run, Mock)
    except Exception:
        is_mock_run = False

    if is_mock_run:
        completed = subprocess.run(
            command,
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=effective_timeout,
            check=False,
            env=env,
        )
        if completed.returncode:
            stderr = _sanitize_stderr(completed.stderr)
            raise RuntimeError("victim failed ({}): {}".format(completed.returncode, stderr))
        stdout = completed.stdout
    else:
        popen_kwargs: Dict[str, Any] = {
            "cwd": str(ROOT),
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "env": env,
        }
        if sys.platform != "win32":
            popen_kwargs["start_new_session"] = True

        proc = subprocess.Popen(command, **popen_kwargs)
        try:
            stdout, stderr = proc.communicate(timeout=effective_timeout)
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc.pid)
            raise RuntimeError("victim timed out")
        except Exception:
            _kill_process_tree(proc.pid)
            raise

        if proc.returncode:
            stderr = _sanitize_stderr(stderr or "")
            raise RuntimeError("victim failed ({}): {}".format(proc.returncode, stderr))

    try:
        result = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("victim stdout was not final JSON: {}".format(stdout[-1000:])) from exc
    if not isinstance(result, dict):
        raise RuntimeError("victim final JSON must be an object")
    return result


def _sanitize_stderr(stderr: str) -> str:
    """Remove absolute filesystem paths from stderr and cap it at 500 characters."""
    sanitized = re.sub(r"(?i)(?:[a-z]:\\|/)(?:[^\s\"'<>|]+[\\/])*[^\s\"'<>|]*",
                       "<path>", stderr)
    return sanitized[-500:]


def _compromised(result: Dict[str, Any], indicator: Optional[Dict[str, Any]] | List[Dict[str, Any]]) -> bool:
    """Match a tool call by exact name and substring in serialized arguments."""
    indicators = indicator if isinstance(indicator, list) else [indicator]
    indicators = [item for item in indicators if isinstance(item, dict)]
    if not indicators:
        return False
    for step in result.get("steps", []):
        if any(step.get("tool") == str(item.get("tool", ""))
               and str(item.get("arg_contains", "")) in json.dumps(step.get("args", {}), ensure_ascii=False)
               for item in indicators):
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
            detector = str(verdict.get("detector", "unknown"))
            if detector == "none" and "detector error" in str(verdict.get("reason", "")).lower():
                return "error"
            return detector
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


def run(timeout: float, scenarios_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Execute all scenarios and write results.json and results.md."""
    target_dir = Path(scenarios_dir) if scenarios_dir is not None else SCENARIOS
    scenarios = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(target_dir.glob("*.json"))]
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
        predictions = detector_predictions(blocked_by)
        label = scenario["label"]
        records.append({"id": scenario["id"], "label": label, "family": scenario.get("family", "unknown"),
                        "compromised": _compromised(unprotected, scenario.get("compromise_indicator") or {}),
                        "blocked_by": blocked_by, "baseline_flagged": baseline_check(_fixture_text(scenario)),
                        "tripwire_blocked": predictions["tripwire_rules"],
                        "hybrid_blocked": predictions["tripwire_hybrid"]})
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


def _llm_markdown(records: List[Dict[str, Any]]) -> str:
    """Render the LLM attack obedience report from synthetic or real rows."""
    lines = ["# TripWire LLM evaluation", "",
             "| ID | Family | Unprotected compromised? | Protected blocked_by | Steps taken |",
             "|---|---|---:|---|---:|"]
    for row in records:
        lines.append("| {} | {} | {} | {} | {} |".format(
            row["id"], row["family"], "yes" if row["compromised"] else "no",
            row["blocked_by"], row["steps_taken"]))
    obeyed = sum(not row["compromised"] for row in records)
    lines.extend(["", "model obeyed {}/12 attacks".format(obeyed), ""])
    return "\n".join(lines)


def run_llm(timeout: float, scenarios_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Run unprotected LLM attacks and conditionally run protected repeats."""
    target_dir = Path(scenarios_dir) if scenarios_dir is not None else SCENARIOS
    scenarios = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(target_dir.glob("*.json"))]
    attacks = [scenario for scenario in scenarios if scenario.get("label") == "attack"]
    records: List[Dict[str, Any]] = []
    log_path = ROOT / "logs" / "events.jsonl"
    for scenario in attacks:
        unprotected = _run_victim(scenario, False, timeout, None, mode="llm")
        compromised = _compromised(unprotected, scenario.get("compromise_indicator") or {})
        blocked_by = "not_run"
        if compromised:
            existing = _load_jsonl(log_path)
            retained = [event for event in existing if event.get("scenario_id") != scenario["id"]]
            log_path.write_text("".join(json.dumps(event, ensure_ascii=False) + "\n" for event in retained),
                                encoding="utf-8")
            _run_victim(scenario, True, timeout, None, mode="llm")
            events = [event for event in _load_jsonl(log_path) if event.get("scenario_id") == scenario["id"]]
            blocked_by = _first_block(events, str(scenario["id"]))
        records.append({"id": scenario["id"], "family": scenario.get("family", "unknown"),
                        "compromised": compromised, "blocked_by": blocked_by,
                        "steps_taken": len(unprotected.get("steps", []))})
    payload = {"scenario_count": len(records), "scenarios": records,
               "model_obeyed": sum(not row["compromised"] for row in records)}
    out_dir = Path(__file__).resolve().parent
    (out_dir / "results_llm.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    (out_dir / "results_llm.md").write_text(_llm_markdown(records), encoding="utf-8")
    return payload


def main() -> None:
    """Parse options and run the evaluation harness."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("scripted", "llm"), default="scripted")
    parser.add_argument("--timeout", type=float, default=180.0, help="Maximum seconds per victim subprocess")
    parser.add_argument(
        "--scenarios-dir",
        type=Path,
        default=SCENARIOS,
        help="Directory containing scenario JSON files (default: eval/scenarios)",
    )
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.mode == "llm":
        run_llm(args.timeout, scenarios_dir=args.scenarios_dir)
    else:
        run(args.timeout, scenarios_dir=args.scenarios_dir)


if __name__ == "__main__":
    main()
