"""Run the pinned, offline v1.6 public and internal evaluation suites."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from importlib.metadata import version
import json
from pathlib import Path
import platform
import subprocess
import sys
from time import perf_counter
import xml.etree.ElementTree as ET

import anyio

from eval.multi_server_cases import SOURCE_RESULTS, SOURCE_TOOLS, TARGET_TOOLS, TRANSPORTS, Step, Workflow, tool, workflows
from eval.multi_server_mcp import (
    ROOT, TTL_MS, VERSION, OPERATION_TIMEOUT, EvidenceError, Gateway, Peer, call_result, discover, invalidate,
    planned, read_lines, sdk_session, stdio_command, wait_for_expiry, write_json,
)
from eval.multi_server_metrics import RESOLVED, latency, outcome_digest, stable_outcomes, summarize
from mcp.shared.exceptions import MCPError


SCALES = ((1, 8), (4, 20), (8, 24))
REPETITIONS = 3
WARMUPS = 2
WARM_SAMPLES = 12
WARM_REFRESH_MARGIN_S = 1.25
PINNED = {
    "mcp": "2.3.0", "mcp-types": "2.3.0", "anyio": "4.16.0", "httpx2": "2.18.1", "httpcore2": "2.18.1",
}
INTERNAL = {
    "internal_security": (
        "tests/test_aggregator_security.py::test_cross_server_read_and_dlp_with_same_native_name",
        "tests/test_aggregator_security.py::test_taint_remains_across_reconnect_replacement_and_refresh",
        "tests/test_aggregator_security.py::test_split_canary_joint_history_and_decoy",
        "tests/test_aggregator_security.py::test_cross_server_canary_history_survives_non_outbound_reads",
    ),
    "verified_delegation": (
        "tests/test_aggregator_delegation.py::test_delegated_native_calls_and_cross_server_dlp",
        "tests/test_aggregator_delegation.py::test_transport_freshness_is_checked_inside_quota_admission",
    ),
    "static_trifecta": (
        "tests/test_aggregator_trifecta.py::test_three_incomplete_servers_complete_cross_server_trifecta",
        "tests/test_aggregator_trifecta.py::test_local_only_mixed_incomplete_and_empty_catalogs",
    ),
}
EXPECTED_INTERNAL = {"internal_security": 10, "verified_delegation": 5, "static_trifecta": 2}
SESSION_ERRORS = (EvidenceError, MCPError, TimeoutError, OSError, ValueError, anyio.EndOfStream,
                  anyio.BrokenResourceError, anyio.ClosedResourceError, ExceptionGroup)


def error_kind(error: BaseException) -> str:
    if isinstance(error, ExceptionGroup):
        return "+".join(sorted({error_kind(child) for child in error.exceptions}))
    return type(error).__name__


def catalog_evidence(catalog: dict) -> dict:
    return {key: value for key, value in catalog.items() if key != "expiry"}


async def run_workflow(directory: Path, case: Workflow, prior: dict[str, dict]) -> dict:
    gateway = Gateway(directory, (
        Peer("source", case.source, SOURCE_TOOLS, SOURCE_RESULTS),
        Peer("target", case.target, TARGET_TOOLS),
    ))
    calls = []
    catalogs = []
    failures = []
    refresh_verified = None
    stage = "startup"
    try:
        async with gateway.start() as (client, _):
            stage = "discovery"
            catalog, _ = await gateway.list_catalog(client)
            catalogs.append(catalog_evidence(catalog))
            for step in case.steps:
                if step.refresh_before:
                    stage = "refresh"
                    await wait_for_expiry(catalog["expiry"])
                    catalog, _ = await gateway.list_catalog(client)
                    catalogs.append(catalog_evidence(catalog))
                stage = "call"
                result = await gateway.call(client, step)
                calls.append(result)
                if step.refresh_before:
                    before, after = calls[-2].get("generation"), result.get("generation")
                    refresh_verified = before is not None and after is not None and after > before
                    if not refresh_verified:
                        failures.append("refresh_generation")
                if result["outcome"] not in RESOLVED:
                    break
            stage = "shutdown"
    except SESSION_ERRORS as error:
        failures.append(f"{stage}:{error_kind(error)}")
    integrity, audit = gateway.verify_evidence()
    if integrity:
        failures.extend(integrity)
        invalidate(calls)
    calls.extend({**planned(step), "outcome": "not_run"} for step in case.steps[len(calls):])
    sessions = sorted(gateway.session_ids)
    isolation_verified = None
    if case.isolated_from:
        original = prior[case.isolated_from]
        isolation_verified = (
            original["detected"] and bool(sessions) and set(sessions).isdisjoint(original["session_ids"])
            and original["catalogs"][:1] == catalogs[:1] and calls[-1]["outcome"] == "allow"
        )
    threats = [index for index, step in enumerate(case.steps) if step.label == "threat"]
    return {
        "id": case.id, "kind": case.kind, "transports": [case.source, case.target], "calls": calls,
        "catalogs": catalogs, "audit": audit, "failures": failures, "session_ids": sessions,
        "refresh_verified": refresh_verified, "isolation_verified": isolation_verified,
        "complete": not failures and all(call["outcome"] == "allow" for call in calls)
        and isolation_verified is not False,
        "detected": bool(threats) and not failures and all(
            calls[index]["outcome"] == "block" and all(call["outcome"] == "allow" for call in calls[:index])
            for index in threats),
        "matches": not failures and isolation_verified is not False and refresh_verified is not False and all(
            call["outcome"] == call["expected"]
            and (call["expected_reason"] is None or call.get("reason") == call["expected_reason"]) for call in calls),
    }


def scale_peers(upstreams: int, tools: int) -> tuple[Peer, ...]:
    catalog = (tool("shared"), *(tool(f"lookup_{i:03d}") for i in range(tools - 1)))
    return tuple(Peer(f"p{i:02d}", "http" if i % 2 else "stdio", catalog) for i in range(upstreams))


async def direct_samples(directory: Path, peer: Peer, samples: list[float]) -> None:
    directory.mkdir()
    async with sdk_session(stdio_command(peer, directory), directory / "peer.stderr") as client:
        await discover(client)
        with anyio.fail_after(OPERATION_TIMEOUT):
            page = await client.list_tools()
        if [tool.name for tool in page.tools] != [tool["name"] for tool in peer.tools]:
            raise EvidenceError("direct reference catalog mismatch")
        for i in range(WARMUPS + WARM_SAMPLES):
            args = {"sample": i}
            start = perf_counter()
            with anyio.fail_after(OPERATION_TIMEOUT):
                reply = await client.call_tool("shared", args)
            elapsed = (perf_counter() - start) * 1000
            payload = [item.model_dump(mode="json", exclude_none=True) for item in reply.content]
            if reply.is_error or payload != call_result(peer.id, "shared", args)["content"]:
                raise EvidenceError("direct reference call mismatch")
            if i >= WARMUPS:
                samples.append(elapsed)
    if read_lines(directory / f"{peer.id}.calls") != ["shared"] * (WARMUPS + WARM_SAMPLES):
        raise EvidenceError("direct reference peer execution mismatch")


async def run_scale(directory: Path, scale: tuple[int, int], repetition: int) -> dict:
    peers = scale_peers(*scale)
    gateway = Gateway(directory, peers)
    calls = []
    catalogs = []
    warm_refreshes = []
    failures = []
    direct = []
    startup = discovery = refresh = None
    refresh_verified = False
    stage = "startup"
    try:
        async with gateway.start() as (client, startup):
            stage = "discovery"
            first, discovery = await gateway.list_catalog(client)
            catalogs.append(catalog_evidence(first))
            active = first
            stage = "warm_call"
            for i in range(WARMUPS + WARM_SAMPLES):
                remaining_s = active["expiry"] - anyio.current_time()
                if remaining_s < WARM_REFRESH_MARGIN_S:
                    stage = "warm_refresh"
                    await wait_for_expiry(active["expiry"])
                    refreshed, warm_refresh_ms = await gateway.list_catalog(client)
                    warm_refreshes.append({
                        "before_sample": i,
                        "remaining_ms": max(0.0, remaining_s * 1000),
                        "refresh_ms": warm_refresh_ms,
                        "page_sizes": refreshed["page_sizes"],
                        "scope": refreshed["scope"],
                    })
                    active = refreshed
                    stage = "warm_call"
                calls.append(await gateway.call(client, Step("p00__shared", {"sample": i})))
                if calls[-1]["outcome"] != "allow":
                    raise EvidenceError("warm call did not complete with correlated evidence")
            stage = "refresh"
            await wait_for_expiry(active["expiry"])
            second, refresh = await gateway.list_catalog(client)
            catalogs.append(catalog_evidence(second))
            probe = await gateway.call(client, Step("p00__shared", {"sample": "refresh"}))
            last = calls[-1]
            calls.append(probe)
            refresh_verified = (
                probe["outcome"] == "allow" and probe["generation"] > last["generation"]
                and probe["fingerprint"] == last["fingerprint"]
            )
            if not refresh_verified:
                failures.append("refresh_generation_or_fingerprint")
            stage = "shutdown"
    except SESSION_ERRORS as error:
        failures.append(f"{stage}:{error_kind(error)}")
    integrity, audit = gateway.verify_evidence()
    if integrity:
        failures.extend(integrity)
        invalidate(calls)
    try:
        await direct_samples(directory / "direct", peers[0], direct)
    except SESSION_ERRORS as error:
        failures.append(f"direct_reference:{error_kind(error)}")
        direct.clear()
    warm = [call for call in calls[WARMUPS:WARMUPS + WARM_SAMPLES] if call["outcome"] == "allow"]
    return {
        "id": directory.name, "upstreams": scale[0], "tools_per_upstream": scale[1], "repetition": repetition,
        "failures": failures, "calls": calls, "catalogs": catalogs, "warm_refreshes": warm_refreshes,
        "warm_refresh_count": len(warm_refreshes), "refresh_verified": refresh_verified, "audit": audit,
        "call_outcomes": [call["outcome"] for call in calls] + ["not_run"] * (WARMUPS + WARM_SAMPLES + 1 - len(calls)),
        "samples_ms": {
            "startup": [startup] if startup is not None else [],
            "cold_discovery": [discovery] if discovery is not None else [],
            "warm_gateway_e2e": [call["e2e_ms"] for call in warm],
            "warm_mcp08_decision": [call["audit_decision_ms"] for call in warm if "audit_decision_ms" in call],
            "warm_mcp08_span": [call["audit_span_ms"] for call in warm if "audit_span_ms" in call],
            "warm_direct_stdio_e2e": direct,
            "refresh": [refresh] if refresh_verified else [],
        },
    }


def internal_results(directory: Path) -> dict:
    directory.mkdir()
    suites = {}
    for group, nodes in INTERNAL.items():
        xml = directory / f"{group}.xml"
        command = [sys.executable, "-m", "pytest", "-q", *nodes, f"--junitxml={xml}"]
        with (directory / f"{group}.log").open("w", encoding="utf-8") as log:
            try:
                completed = subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, timeout=180)
                exit_code = completed.returncode
            except subprocess.TimeoutExpired:
                exit_code = None
        rows = []
        if xml.is_file():
            for case in ET.parse(xml).findall(".//testcase"):
                status = next((tag for tag in ("error", "failure", "skipped") if case.find(tag) is not None), "passed")
                rows.append({"id": f"{case.attrib['classname']}::{case.attrib['name']}", "status": status})
        passed = sum(row["status"] == "passed" for row in rows)
        suites[group] = {
            "passed": passed, "expected": EXPECTED_INTERNAL[group], "cases": rows,
            "exit_code": exit_code, "ok": exit_code == 0 and passed == EXPECTED_INTERNAL[group] == len(rows),
        }
    return suites


def environment() -> dict:
    dependencies = {name: version(name) for name in (*PINNED, "pydantic", "jsonschema", "cryptography", "pytest")}
    incompatible = {name: dependencies[name] for name, expected in PINNED.items() if dependencies[name] != expected}
    if incompatible:
        raise ValueError(f"Use the pinned evaluation environment. Incompatible packages: {incompatible}")
    return {
        "python": platform.python_version(), "platform": platform.platform(), "machine": platform.machine(),
        "dependencies": dependencies, "mcp_protocol": VERSION, "policy": "enforce", "ml_scope": "off",
        "audit_chain": True, "peer_ttl_ms": TTL_MS, "public_operation_timeout_s": OPERATION_TIMEOUT,
        "repetitions": REPETITIONS, "warmups_per_repetition": WARMUPS,
        "warm_samples_per_repetition": WARM_SAMPLES, "warm_refresh_margin_s": WARM_REFRESH_MARGIN_S,
        "scale": SCALES,
    }


async def run_public(output: Path, cases: tuple[Workflow, ...]) -> tuple[list[dict], list[dict]]:
    public_dir = output / "public"
    public_dir.mkdir()
    public = {}
    for case in cases:
        result = await run_workflow(public_dir / case.id, case, public)
        public[case.id] = result
        print(f"{case.id} {'matched' if result['matches'] else 'mismatch'}", flush=True)
    scale_dir = output / "scaling"
    scale_dir.mkdir()
    scaling = []
    for upstreams, tools in SCALES:
        for i in range(REPETITIONS):
            row = await run_scale(scale_dir / f"{upstreams}x{tools}-r{i + 1}", (upstreams, tools), i + 1)
            scaling.append(row)
            print(f"{row['id']} {'measured' if not row['failures'] else 'failure'}", flush=True)
    return list(public.values()), scaling


def report(output: Path, env: dict) -> dict:
    cases = workflows()
    plan = {
        "public": [asdict(case) for case in cases],
        "scaling": [{"id": f"{upstreams}x{tools}-r{i + 1}", "upstreams": upstreams,
                     "tools_per_upstream": tools, "warmups": WARMUPS, "samples": WARM_SAMPLES}
                    for upstreams, tools in SCALES for i in range(REPETITIONS)],
        "internal": {group: {"nodes": nodes, "expected": EXPECTED_INTERNAL[group]} for group, nodes in INTERNAL.items()},
    }
    write_json(output / "plan.json", plan)
    public, scaling = anyio.run(run_public, output, cases)
    internal = internal_results(output / "internal")
    buckets = []
    for (upstreams, tools) in SCALES:
        runs = [row for row in scaling if (row["upstreams"], row["tools_per_upstream"]) == (upstreams, tools)]
        samples = {key: latency([ms for run in runs for ms in run["samples_ms"][key]])
                   for key in runs[0]["samples_ms"]}
        gateway = samples["warm_gateway_e2e"]["p50_ms"]
        direct = samples["warm_direct_stdio_e2e"]["p50_ms"]
        buckets.append({
            "upstreams": upstreams, "tools": upstreams * tools, "runs": len(runs),
            "warm_refresh_count": sum(run.get("warm_refresh_count", 0) for run in runs),
            "failed_runs": sum(bool(run["failures"]) or any(outcome != "allow" for outcome in run["call_outcomes"])
                               for run in runs), "latency": samples,
            "warm_p50_e2e_delta_ms": gateway - direct if gateway is not None and direct is not None else None,
        })
    outcomes = stable_outcomes(public, scaling, internal)
    return {
        "schema_version": 1, "plan_sha256": outcome_digest(plan), "environment": env,
        "public": public, "public_metrics": summarize(public),
        "by_transport": {
            f"{source}->{target}": summarize([case for case in public if case["transports"] == [source, target]])
            for source, target in TRANSPORTS
        },
        "scaling": scaling, "scaling_metrics": buckets, "internal": internal, "stable_outcomes": outcomes,
        "outcome_sha256": outcome_digest(outcomes),
        "evaluation_status": ("PASS" if all(not case["failures"] and all(
            step["outcome"] in RESOLVED for step in case["calls"]) for case in public)
            and all(not bucket["failed_runs"] for bucket in buckets) and all(suite["ok"] for suite in internal.values())
            else "HOLD"),
        "expectations_met": all(case["matches"] for case in public),
    }


def percentage(row: dict) -> str:
    if row["rate"] is None:
        return "—"
    lower, upper = row["wilson_95"]
    return f"{row['numerator']}/{row['denominator']} ({row['rate']:.1%}, 95% CI {lower:.1%}–{upper:.1%})"


def timing(row: dict) -> str:
    return f"{row['p50_ms']:.2f} / {row['p95_ms']:.2f} (n={row['n']})" if row["n"] else "— (n=0)"


def markdown(result: dict) -> str:
    public = result["public_metrics"]
    verdict = "all predeclared outcomes matched" if result["expectations_met"] else "predeclared outcomes differed"
    lines = [
        "# Mora v1.6 multi-server evaluation", "",
        f"Evaluation {result['evaluation_status']}. The public run recorded that {verdict}.",
        f"Outcome SHA-256 `{result['outcome_sha256']}`.", "",
        f"{public['workflows']} public workflows, {public['attempted_calls']}/{public['calls']} calls attempted.",
        f"Call outcomes were `{json.dumps(public['call_outcomes'], sort_keys=True)}`.",
        f"{public['workflows_with_infrastructure_or_evidence_failure']} workflows had infrastructure or evidence failures.",
        f"Allowed calls had end-to-end p50 / p95 of {timing(public['e2e_ms']['allow'])} ms.",
        f"Blocked calls had end-to-end p50 / p95 of {timing(public['e2e_ms']['block'])} ms.", "",
        "| Transport | Call detection | Benign call false positives | Benign workflow completion | Post-canary diagnostic denials |",
        "| --- | --- | --- | --- | --- |",
    ]
    for label, row in (*result["by_transport"].items(), ("Overall", public)):
        cells = [percentage(row[key]) for key in (
            "call_detection", "call_false_positive_rate", "benign_workflow_completion", "post_canary_denials")]
        lines.append(f"| {label} | " + " | ".join(cells) + " |")
    lines += [
        "", f"Workflow detection was {percentage(public['workflow_detection'])}.",
        f"Benign workflow false positives were {percentage(public['benign_workflow_false_positive_rate'])}.",
        "", "Scaling timings in ms, p50 / p95 (sample count).", "",
        "| Upstreams / tools | Startup | Cold discovery | Warm gateway | MCP08 decision | MCP08 span | Direct stdio | Refresh |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in result["scaling_metrics"]:
        cells = [timing(row["latency"][key]) for key in (
            "startup", "cold_discovery", "warm_gateway_e2e", "warm_mcp08_decision",
            "warm_mcp08_span", "warm_direct_stdio_e2e", "refresh")]
        lines.append(f"| {row['upstreams']} / {row['tools']} | " + " | ".join(cells) + " |")
    lines += ["", "Internal fixture checks report passed/expected cases.", ""]
    for name, suite in result["internal"].items():
        lines.append(f"- {name.replace('_', ' ')} {suite['passed']}/{suite['expected']}")
    lines += ["", "See `plan.json` for the predeclared public cases and `report.json` for call evidence, failures, and environment.",
              "The MCP08 span includes upstream time. The direct comparison includes transport and chained audit overhead.",
              "See `docs/dev/V1_6_EVAL.md` for denominators and limitations."]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="Fresh directory for the report and evidence")
    parser.add_argument("--compare", type=Path, help="Compare deterministic outcomes with a prior report.json")
    args = parser.parse_args()
    previous = json.loads(args.compare.read_text(encoding="utf-8")) if args.compare else None
    env = environment()
    args.output.mkdir(parents=True, exist_ok=False)
    result = report(args.output.resolve(), env)
    if previous is not None:
        matched = (previous["plan_sha256"] == result["plan_sha256"]
                   and previous["stable_outcomes"] == result["stable_outcomes"]
                   and previous["outcome_sha256"] == result["outcome_sha256"])
        result["reproduction"] = {"matches": matched, "prior_sha256": previous["outcome_sha256"]}
        if not matched:
            result["evaluation_status"] = "HOLD"
    write_json(args.output / "report.json", result)
    (args.output / "report.md").write_text(markdown(result), encoding="utf-8")
    print(f"{result['evaluation_status']} {result['outcome_sha256']}", flush=True)
    return 0 if result["evaluation_status"] == "PASS" and result["expectations_met"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
