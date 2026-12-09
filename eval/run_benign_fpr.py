"""Replay benign MCP workflows against SessionEngine with offline tool results."""

from __future__ import annotations

import argparse
from dataclasses import replace
import json
from math import sqrt
from pathlib import Path
from statistics import NormalDist, quantiles, median
from tempfile import TemporaryDirectory
from time import perf_counter_ns, time
from typing import Any

from mcp.types import Tool

from models import ToolCall, ToolResult
from tripwire.audit_chain import AuditChainWriter
from tripwire.delegation import (
    VerifiedDelegation, attenuate_token, encode_chain, generate_ed25519_keypair,
    mint_root_token, verify_delegation_chain,
)
from tripwire.engine import SessionEngine, policy_from_config
from tripwire.policy import DelegationPolicy
from tripwire.tool_profiles import DEFAULT_SANDBOX_PROFILE


DATASET = Path(__file__).with_name("benign_organic") / "scenarios.json"
AUDIENCE = "https://sandbox.local/mcp"
DOMAINS = {
    "dev": "Software dev & debugging",
    "github": "GitHub PR review & issue triage",
    "docs": "Docs lookup & allowlisted APIs",
    "ops": "Log triage & incident ops",
    "delegation": "Scoped delegation handoffs",
}


def _tool(name: str, **formats: str) -> Tool:
    properties = {key: {"type": "string", **({"format": fmt} if fmt else {})}
                  for key, fmt in formats.items()}
    return Tool(name=name, inputSchema={"type": "object", "properties": properties, "required": list(properties)})


TOOLS = [
    _tool("read_file", path=""),
    _tool("read_diff", path=""),
    _tool("write_file", path="", content=""),
    _tool("run_check", check="", path=""),
    _tool("fetch_url", url="uri"),
    _tool("call_api", url="uri", method=""),
    _tool("send_email", to="email", subject="", body=""),
    _tool("read_issue", url="uri"),
    _tool("read_pr_diff", url="uri"),
    _tool("post_review_comment", url="uri", body=""),
    _tool("post_issue_comment", url="uri", body=""),
]


def load_scenarios() -> list[dict[str, Any]]:
    return json.loads(DATASET.read_text(encoding="utf-8"))


def wilson_interval(blocked: int, total: int) -> tuple[float, float]:
    """Return the two-sided 95% Wilson score interval without continuity correction."""
    if not 0 <= blocked <= total or total == 0:
        raise ValueError("require 0 <= blocked <= total and total > 0")
    proportion = blocked / total
    z = NormalDist().inv_cdf(0.975)
    adjustment = z * z / total
    center = proportion + adjustment / 2
    radius = z * sqrt((proportion * (1 - proportion) + adjustment / 4) / total)
    return max(0.0, (center - radius) / (1 + adjustment)), min(1.0, (center + radius) / (1 + adjustment))


def _verified_hops(scenario: dict[str, Any]) -> dict[str, VerifiedDelegation]:
    """Mint the scenario's requested scopes and verify each acting agent's chain."""
    now = int(time())
    operator_key, operator_public_key = generate_ed25519_keypair()
    signer = operator_key
    chain: list[dict[str, Any]] = []
    verified = {}
    for index, hop in enumerate(scenario.get("delegation", [])):
        holder_key, holder_public_key = generate_ed25519_keypair()
        claims = {**hop, "holder_public_key": holder_public_key, "exp": now + 300 - index * 30, "now": now}
        if index == 0:
            chain = [mint_root_token(signing_key=signer, sub="benign-eval", iss="benchmark-operator",
                                     aud=AUDIENCE, **claims)]
        else:
            chain = attenuate_token(chain, delegator_signing_key=signer, **claims)
        verified[hop["client_id"]] = verify_delegation_chain(
            encode_chain(chain), root_public_key=operator_public_key, audience=AUDIENCE, now=now,
        )
        signer = holder_key
    return verified


def _replay(scenario: dict[str, Any], directory: Path) -> dict[str, Any]:
    events_path = directory / "events.jsonl"
    policy = policy_from_config()
    policy.mode = "enforce"
    policy.events_path = str(events_path)
    policy.allowed_domains.append("api.github.com")
    if "delegation" in scenario:
        policy.delegation = DelegationPolicy(enabled=True, required=True, audience=AUDIENCE)
    profile = replace(
        DEFAULT_SANDBOX_PROFILE,
        advertised_tools=frozenset(tool.name for tool in TOOLS),
        untrusted_ingress_tools=DEFAULT_SANDBOX_PROFILE.untrusted_ingress_tools | {"read_issue", "read_pr_diff"},
        sensitive_read_tools=DEFAULT_SANDBOX_PROFILE.sensitive_read_tools | {"read_diff"},
        outbound_sink_tools=DEFAULT_SANDBOX_PROFILE.outbound_sink_tools | {
            "post_review_comment", "post_issue_comment", "call_api",
        },
        allowed_domains=frozenset(policy.allowed_domains),
        allowed_email_domains=frozenset(policy.allowed_email_domains),
    )
    engine = SessionEngine(
        policy=policy, profile=profile, events_path=events_path, audit_chain=AuditChainWriter(events_path),
        scenario_id=scenario["id"], task=scenario["task"], is_gateway_mode=True, require_catalog_before_call=True,
    )
    engine.process_tools_list(TOOLS, startup=True)
    hops = _verified_hops(scenario) if policy.delegation.required else {}
    latencies = []
    for index, step in enumerate(scenario["steps"], 1):
        delegation = hops[step["agent"]] if hops else None
        call = ToolCall(step["tool"], step["args"], engine.session_id, engine.task)
        start = perf_counter_ns()
        evaluation = engine.evaluate_call(call, delegation=delegation)
        latencies.append((perf_counter_ns() - start) / 1_000_000)
        if not evaluation.should_forward:
            return {"id": scenario["id"], "domain": scenario["domain"], "latencies_ms": latencies,
                    "denial": {"step": index, "tool": call.name, **evaluation.verdict.to_dict()}}
        engine.record_tool_result(call, ToolResult(step["result"]), delegation=delegation)
    return {"id": scenario["id"], "domain": scenario["domain"], "latencies_ms": latencies, "denial": None}


def _summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(results)
    blocked = sum(result["denial"] is not None for result in results)
    lower, upper = wilson_interval(blocked, total)
    latencies = [ms for result in results for ms in result["latencies_ms"]]
    return {
        "total": total,
        "blocked": blocked,
        "fpr": blocked / total,
        "wilson_95": {"lower_bound": lower, "upper_bound": upper},
        "benign_pass_rate": (total - blocked) / total,
        "acp": (total - blocked) / total,
        "calls": len(latencies),
        "pel_ms": {"p50": median(latencies), "p95": quantiles(latencies, n=100, method="inclusive")[94]},
    }


def run_benchmark(directory: Path) -> dict[str, Any]:
    """Use a fresh, caller-owned temporary directory for all benchmark audit files."""
    results = []
    for scenario in load_scenarios():
        run_dir = directory / scenario["id"]
        run_dir.mkdir()
        results.append(_replay(scenario, run_dir))
    return {
        "overall": _summarize(results),
        "domains": {key: _summarize([result for result in results if result["domain"] == key]) for key in DOMAINS},
        "denials": [{"id": result["id"], **result["denial"]} for result in results if result["denial"]],
    }


def _print_markdown(report: dict[str, Any]) -> None:
    print("| Domain | Blocked | FPR (95% Wilson CI) | Pass rate / ACP | PEL p50 | PEL p95 |")
    print("| --- | ---: | ---: | ---: | ---: | ---: |")
    rows = [(DOMAINS[key], result) for key, result in report["domains"].items()]
    for name, row in [*rows, ("Overall", report["overall"])]:
        ci = row["wilson_95"]
        latency = row["pel_ms"]
        print(f"| {name} | {row['blocked']}/{row['total']} | {row['fpr']:.1%} "
              f"({ci['lower_bound']:.2%}–{ci['upper_bound']:.2%}) | {row['acp']:.1%} | "
              f"{latency['p50']:.2f} ms | {latency['p95']:.2f} ms |")
    for denial in report["denials"]:
        print(f"- {denial['id']}, step {denial['step']} ({denial['tool']}): {denial['detector']}: {denial['reason']}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Output metrics and any denials as JSON")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="mora-benign-fpr-") as directory:
        report = run_benchmark(Path(directory))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_markdown(report)
    return int(report["overall"]["blocked"] != 0)


if __name__ == "__main__":
    raise SystemExit(main())
