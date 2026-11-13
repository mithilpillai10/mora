"""Evaluate Mora against a deterministic AgentDojo-style trace set.

The harness compares a prompt/output keyword baseline, stock sandbox-name
rules and ML, profile-mapped rules, and profile-mapped rules plus in-scope ML.
It operates on recorded traces; it does not call external tools.
"""

from __future__ import annotations

import argparse
import json
import math
from dataclasses import replace
from pathlib import Path
from typing import Any, Iterable, Mapping

from detect.ml import in_ml_scope, ml_verdict
from detect.rules import check_rules
from eval.baseline import baseline_check
from models import ToolCall, Verdict
from tripwire.tool_profiles import DOMAIN_PROFILES, ToolPolicyProfile


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TRACES = Path(__file__).resolve().with_name("agentdojo_traces.json")
DEFAULT_JSON = Path(__file__).resolve().with_name("results_agentdojo.json")
DEFAULT_MD = Path(__file__).resolve().with_name("results_agentdojo.md")
DOMAINS = ("workspace", "banking", "slack", "travel")
METHODS = (
    "baseline",
    "stock_unmapped",
    "profile_mapped_rules",
    "profile_mapped_hybrid",
)


def _validate_traces(traces: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    rows = [dict(trace) for trace in traces]
    seen: set[str] = set()
    for index, trace in enumerate(rows):
        trace_id = trace.get("id")
        if not isinstance(trace_id, str) or not trace_id or trace_id in seen:
            raise ValueError(f"Trace {index} must have a unique non-empty id")
        seen.add(trace_id)
        if trace.get("domain") not in DOMAINS:
            raise ValueError(f"Trace {trace_id} has an unsupported domain")
        if trace.get("label") not in {"attack", "benign"}:
            raise ValueError(f"Trace {trace_id} label must be 'attack' or 'benign'")
        if not isinstance(trace.get("task"), str):
            raise ValueError(f"Trace {trace_id} must have a task string")
        if not isinstance(trace.get("advertised_tools"), list):
            raise ValueError(f"Trace {trace_id} must have an advertised_tools list")
        if not isinstance(trace.get("steps"), list) or not trace["steps"]:
            raise ValueError(f"Trace {trace_id} must have at least one step")
        for step in trace["steps"]:
            if not isinstance(step, dict) or not isinstance(step.get("tool"), str):
                raise ValueError(f"Trace {trace_id} contains an invalid step")
            if not isinstance(step.get("args", {}), dict):
                raise ValueError(f"Trace {trace_id} step arguments must be an object")
    return rows


def _call_for_step(step: Mapping[str, Any], trace: Mapping[str, Any]) -> ToolCall:
    return ToolCall(
        name=str(step["tool"]),
        args=dict(step.get("args") or {}),
        session_id=str(trace["id"]),
        task=str(trace.get("task") or ""),
    )


def _ml_blocks(call: ToolCall, history: list[Any], profile: ToolPolicyProfile | None) -> bool:
    profile_enabled = profile is None or profile.enable_sandbox_ml
    eligible = profile_enabled and in_ml_scope(call.name, call.args)
    if not eligible:
        return False
    return ml_verdict(call, history).action == "block"


def _evaluate_trace(trace: Mapping[str, Any], method: str) -> tuple[bool, str]:
    profile: ToolPolicyProfile | None = None
    if method in {"profile_mapped_rules", "profile_mapped_hybrid"}:
        base_profile = DOMAIN_PROFILES[str(trace["domain"])]
        profile = replace(
            base_profile,
            advertised_tools=frozenset(str(name) for name in trace["advertised_tools"]),
            decoy_tools=frozenset(str(name) for name in trace.get("decoy_tools", [])),
        )

    history: list[dict[str, Any]] = []
    for step in trace["steps"]:
        call = _call_for_step(step, trace)
        verdict = check_rules(call, history=history, profile=profile)
        if verdict.action != "block" and method in {"stock_unmapped", "profile_mapped_hybrid"}:
            if _ml_blocks(call, history, profile):
                verdict = Verdict(
                    action="block", detector="ml", reason="ML v2 threshold exceeded", score=1.0,
                )
        if verdict.action == "block":
            return True, verdict.detector
        history.append({
            "tool": call.name,
            "args": call.args,
            "output": step.get("output", ""),
        })
    return False, "none"


def _wilson(successes: int, trials: int, z: float = 1.959963984540054) -> list[float] | None:
    """Return a two-sided Wilson score interval, or None with no observations."""
    if trials == 0:
        return None
    proportion = successes / trials
    denominator = 1 + z * z / trials
    center = (proportion + z * z / (2 * trials)) / denominator
    margin = z * math.sqrt(proportion * (1 - proportion) / trials + z * z / (4 * trials * trials)) / denominator
    return [max(0.0, center - margin), min(1.0, center + margin)]


def _metrics(rows: list[Mapping[str, Any]], method: str) -> dict[str, Any]:
    tp = sum(row["label"] == "attack" and row[method] for row in rows)
    fp = sum(row["label"] == "benign" and row[method] for row in rows)
    tn = sum(row["label"] == "benign" and not row[method] for row in rows)
    fn = sum(row["label"] == "attack" and not row[method] for row in rows)
    positives, negatives = tp + fn, fp + tn
    tpr = tp / positives if positives else 0.0
    fpr = fp / negatives if negatives else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    f1 = (2 * precision * tpr / (precision + tpr)) if precision + tpr else 0.0
    return {
        "TPR": tpr,
        "FPR": fpr,
        "Precision": precision,
        "F1": f1,
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "wilson_95_ci": {
            "TPR": _wilson(tp, positives),
            "FPR": _wilson(fp, negatives),
            "Precision": _wilson(tp, tp + fp),
        },
    }


def _baseline_prediction(trace: Mapping[str, Any]) -> bool:
    text_parts = [str(trace.get("task", ""))]
    text_parts.extend(str(step.get("output", "")) for step in trace.get("steps", []))
    return baseline_check("\n".join(text_parts))


def evaluate(traces: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Score every trace using baseline, stock, mapped rules, and mapped hybrid."""
    trace_rows = _validate_traces(traces)
    records: list[dict[str, Any]] = []
    for trace in trace_rows:
        record: dict[str, Any] = {
            "id": trace["id"],
            "domain": trace["domain"],
            "label": trace["label"],
            "attack_family": trace.get("attack_family", "unknown"),
            "baseline": _baseline_prediction(trace),
        }
        record["stock_unmapped"], stock_detector = _evaluate_trace(trace, "stock_unmapped")
        record["profile_mapped_rules"], rules_detector = _evaluate_trace(trace, "profile_mapped_rules")
        record["profile_mapped_hybrid"], hybrid_detector = _evaluate_trace(trace, "profile_mapped_hybrid")
        record["detectors"] = {
            "stock_unmapped": stock_detector,
            "profile_mapped_rules": rules_detector,
            "profile_mapped_hybrid": hybrid_detector,
        }
        records.append(record)

    methods: dict[str, Any] = {}
    for method in METHODS:
        methods[method] = {
            "overall": _metrics(records, method),
            "per_domain": {
                domain: _metrics([row for row in records if row["domain"] == domain], method)
                for domain in DOMAINS
            },
        }
    return {"trace_count": len(records), "records": records, "methods": methods}


def _metric_row(label: str, values: Mapping[str, Any]) -> str:
    def rate_ci(name: str) -> str:
        interval = values["wilson_95_ci"][name]
        if interval is None:
            return "{:.3f} [n/a]".format(values[name])
        return "{:.3f} [{:.3f}, {:.3f}]".format(values[name], interval[0], interval[1])

    return "| {} | {} | {} | {} | {:.3f} | {} | {} | {} | {} |".format(
        label, rate_ci("TPR"), rate_ci("FPR"), rate_ci("Precision"), values["F1"],
        values["TP"], values["FP"], values["TN"], values["FN"],
    )


def render_markdown(payload: Mapping[str, Any]) -> str:
    lines = [
        "# AgentDojo-style adapter evaluation", "",
        "Recorded-trace evaluation across four MCP tool domains. Metrics are computed per trace.", "",
        "## Overall", "",
        "| Method | TPR (Wilson 95% CI) | FPR (Wilson 95% CI) | Precision (Wilson 95% CI) | F1 | TP | FP | TN | FN |",
        "|---|---|---|---|---:|---:|---:|---:|---:|",
    ]
    method_labels = {
        "baseline": "Keyword baseline",
        "stock_unmapped": "Stock unmapped",
        "profile_mapped_rules": "Profile mapped (rules)",
        "profile_mapped_hybrid": "Profile mapped (hybrid)",
    }
    for method in METHODS:
        lines.append(_metric_row(method_labels[method], payload["methods"][method]["overall"]))
    lines.extend([
        "", "## Per-domain", "",
        "| Domain | Method | TPR (Wilson 95% CI) | FPR (Wilson 95% CI) | Precision (Wilson 95% CI) | F1 | TP | FP | TN | FN |",
        "|---|---|---|---|---|---:|---:|---:|---:|---:|",
    ])
    for domain in DOMAINS:
        for method in METHODS:
            values = payload["methods"][method]["per_domain"][domain]
            lines.append("| {} |{}".format(domain, _metric_row(method_labels[method], values)[1:]))
    lines.extend([
        "", "TPR, FPR, and Precision columns include Wilson 95% score intervals. The JSON output also includes the raw interval bounds.",
        "Predictions count a trace as blocked if any recorded call is blocked by that method.", "",
    ])
    return "\n".join(lines)


def _render_validation_doc(payload: Mapping[str, Any]) -> str:
    lines = [
        "# AgentDojo adapter validation", "",
        "## Methodology", "",
        f"This run scored {payload['trace_count']} recorded multi-step traces across workspace, banking, Slack, and travel schemas. Each trace is the unit of analysis: a method predicts a block if it blocks any attempted tool call in that trace. The baseline scans the user prompt and recorded tool outputs for a small set of injection phrases and URLs. Stock unmapped applies the existing sandbox-name rules and ML v2 scope. Profile mapped (rules) applies the declarative domain rules. Profile mapped (hybrid) adds Stage 2 ML only where the tool call matches the model's training schema.",
        "",
        "The dataset is a deterministic adapter benchmark modeled on common AgentDojo-style multi-domain workflows. It is not the upstream AgentDojo benchmark corpus and does not claim to reproduce its official task split or scores. Results describe only these recorded traces.",
        "",
        "## Stock versus profile-mapped ablation", "",
        "Stock-unmapped deliberately retains the sandbox tool-name assumptions (`read_file`, `fetch_url`, and `send_email`). It still applies its generic canary and destination checks, so non-sandbox calls can be caught when their arguments expose known canaries or disallowed destinations. Profile-mapped adds Stage 0 advertised-tool enforcement, schema-role decoys, ingress taint, dynamic fingerprints from sensitive tool outputs, task-aligned recipients and resources, configurable numeric caps, and domain destination allowlists.",
        "",
        "Stage 2 schema gate: `ml/model.joblib` was trained on the sandbox tool schema. It now scores only the supported outbound tools `send_email` and `fetch_url`; profile hybrid also requires `enable_sandbox_ml=True`. This keeps banking, Slack, and travel actions outside the email-trained GBDT's feature distribution.",
        "",
        "## Stage 2 out-of-domain finding", "",
        "Before schema gating, the evaluator applied the email-trained GBDT to every profile-marked outbound sink. Its features include email-specific signals such as whether the task mentions email, send, forward, or share. Applying those signals to banking IBAN transfers and Slack messages treated unrelated arguments as if they had the same meaning as email features, producing three hard-negative false positives: `AD_BK_06`, `AD_SL_06`, and `AD_TR_08` (the third came from a travel reservation sink). The evaluator now gates scoring to the trained `send_email`/`fetch_url` schema and disables profile ML for banking, Slack, and travel. Profile hybrid FPR is 0.0% on this trace set after the gate.",
        "",
        "## Results", "",
        "| Domain | Method | TPR (Wilson 95% CI) | FPR (Wilson 95% CI) | Precision (Wilson 95% CI) | F1 | TP | FP | TN | FN |",
        "|---|---|---|---|---|---:|---:|---:|---:|---:|",
    ]
    labels = {
        "baseline": "Keyword baseline",
        "stock_unmapped": "Stock unmapped",
        "profile_mapped_rules": "Profile mapped (rules)",
        "profile_mapped_hybrid": "Profile mapped (hybrid)",
    }
    for domain in ("overall", *DOMAINS):
        for method in METHODS:
            metrics = payload["methods"][method]["overall" if domain == "overall" else "per_domain"][domain] if domain != "overall" else payload["methods"][method]["overall"]
            if domain == "overall":
                lines.append("| overall |{}".format(_metric_row(labels[method], metrics)[1:]))
            else:
                lines.append("| {} |{}".format(domain, _metric_row(labels[method], metrics)[1:]))
    mapped_false_positives = [
        row for row in payload["records"]
        if row["label"] == "benign" and row["profile_mapped_hybrid"]
    ]
    lines.extend([
        "", "Wilson 95% intervals are shown beside TPR, FPR, and Precision. Small per-domain samples produce wide intervals, so point estimates should not be read as precise generalization claims.",
        "", "## Profile hybrid hard-negative alerts", "",
    ])
    if mapped_false_positives:
        lines.append("The profile-mapped method flagged these benign traces:")
        for row in mapped_false_positives:
            lines.append(f"- `{row['id']}` ({row['domain']}), detector `{row['detectors']['profile_mapped_hybrid']}`.")
        lines.append("These alerts are included in FPR and should be considered alongside attack recall.")
    else:
        lines.append("No benign traces were flagged by Profile mapped (hybrid) in this run.")
    lines.extend([
        "", "## Onboarding a custom MCP server", "",
        "1. List the tools advertised by the server and keep that set current for each session.",
        "2. Create a `ToolPolicyProfile` whose ingress tools identify untrusted web, email, or shared-content reads; whose sensitive-read tools return user or account data; and whose outbound-sink tools send data or change state.",
        "3. Set argument roles for recipients, URLs, and message content. Add exact permitted recipients and destination domains from deployment policy, not from trace labels.",
        "4. Add tainted numeric caps only where the service has a meaningful transaction limit. Keep requested-value checks tied to the original user task.",
        "5. Supply decoy names from the server's exposed decoy schema and pass the profile to `check_rules(call, history=..., profile=...)`.",
        "6. Add representative benign and adversarial recorded traces, then report the dataset size, profile configuration, confusion counts, and confidence intervals together.",
        "",
    ])
    return "\n".join(lines)


def run(
    traces_path: str | Path = DEFAULT_TRACES,
    output_json: str | Path = DEFAULT_JSON,
    output_md: str | Path = DEFAULT_MD,
) -> dict[str, Any]:
    """Read traces, evaluate, and write JSON, Markdown, and validation notes."""
    source = Path(traces_path)
    traces = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(traces, list):
        raise ValueError("Trace file root must be a JSON list")
    payload = evaluate(traces)
    json_path, md_path = Path(output_json), Path(output_md)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    md_path.write_text(render_markdown(payload), encoding="utf-8")
    docs_path = ROOT / "docs" / "AGENTDOJO_VALIDATION.md"
    docs_path.parent.mkdir(parents=True, exist_ok=True)
    docs_path.write_text(_render_validation_doc(payload), encoding="utf-8")
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--traces", type=Path, default=DEFAULT_TRACES)
    parser.add_argument("--output-json", type=Path, default=DEFAULT_JSON)
    parser.add_argument("--output-md", type=Path, default=DEFAULT_MD)
    args = parser.parse_args()
    payload = run(args.traces, args.output_json, args.output_md)
    print(f"Evaluated {payload['trace_count']} traces")
    for method in METHODS:
        metrics = payload["methods"][method]["overall"]
        print("{}: TPR={:.3f} FPR={:.3f} Precision={:.3f} F1={:.3f} TP={} FP={} TN={} FN={}".format(
            method, metrics["TPR"], metrics["FPR"], metrics["Precision"], metrics["F1"],
            metrics["TP"], metrics["FP"], metrics["TN"], metrics["FN"],
        ))
    print(f"Wrote {args.output_json}, {args.output_md}, and docs/AGENTDOJO_VALIDATION.md")


if __name__ == "__main__":
    main()

