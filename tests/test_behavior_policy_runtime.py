"""Reviewed policy lifecycle and execution across the gateway's wire transports."""

from __future__ import annotations

from contextlib import asynccontextmanager, closing
import base64
import hashlib
from itertools import count
import json
from pathlib import Path
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import anyio
import httpx
import config
import jsonschema
from mcp import ClientSession, StdioServerParameters, stdio_client
import mcp.types as mcp_types
from mcp.shared.exceptions import MCPError
import pytest

import proxy
from api import main as workbench_api
from detect.canaries import canary_marker_id
from logger import get_event_bus
from models import Verdict
from test_aggregator_client import Gateway, REMOTE_SECRET, http_peer
from test_aggregator_delegation import Issuer, invoke
from test_aggregator_security import CANARY, Harness, configured_policy, tool
from test_http_sse_proxy import _init_session, _modern_headers, _modern_meta, _parse_sse_events
from tripwire.aggregated_catalog import CatalogError
from tripwire.audit_chain import AuditChainWriter, companion_chain_path
from tripwire.behavior_policy import load_behavior_policy_snapshot, parse_behavior_policy
from tripwire.cli import main
from tripwire.delegation import (
    PROOF_MAX_SKEW_S, ProofReplayCache, RevocationStore, VerifiedDelegation, attenuate_token, compute_stdio_body_sha256,
    compute_token_digest, encode_chain, generate_ed25519_keypair, mint_root_token, sign_holder_proof,
)
from tripwire.engine import SessionEngine
from tripwire.http_proxy import (
    DELEGATION_HEADER, DELEGATION_PROOF_HEADER, HttpProxyConfig, MCP_SESSION_ID_HEADER, create_http_proxy_app,
)
import tripwire.http_proxy as http_proxy_module
from tripwire.policy import BehaviorPolicyActivation, DelegationPolicy, load_policy
from tripwire.tool_integrity import compute_tool_fingerprint


ROOT = Path(__file__).resolve().parents[1]
PEER = ROOT / "tests" / "fixtures" / "aggregator_stdio_server.py"
SCHEMA = json.loads((ROOT / "schemas" / "events.schema.json").read_text(encoding="utf-8"))
READER = "inspect__document.v1"
SINK = "emit__memo.v1"
BLOCKED = "deny__this.v1"
UNKNOWN = "new__tool.v1"
REVIEWER = "fixture-reviewer-private"
REVIEW_NOTES = "fixture-notes-private"
MANIFEST_DESCRIPTION = "Fixture definition text only visible in catalog."
RECORD = "REC-83165"
CAP = {"tainted_numeric_caps": {"arg": "amount", "max": 1}}
READ_RESULT = {"content": [{"type": "text", "text": f"Account identifier {RECORD}."}]}


def scope(server_id="default", **settings):
    return {
        "server_id": server_id,
        "tools": {
            READER: {"roles": ["untrusted_ingress", "sensitive_read"]},
            SINK: {"roles": ["outbound_sink"], **CAP},
            BLOCKED: {"roles": [], "blocked": True},
        },
        "content_arg_keys": ["custom_message"],
        **settings,
    }


def reviewed(document):
    candidate = parse_behavior_policy(json.dumps(document).encode(), fmt="json")
    return {
        **document,
        "state": "reviewed",
        "review": {
            "reviewed_by": REVIEWER, "reviewed_at": "2026-12-27T07:00:00Z",
            "acknowledged_policy_digest": candidate.policy_digest, "notes": REVIEW_NOTES,
        },
    }


def write_policy_artifact(path, *servers, candidate=False):
    document = {
        "artifact_kind": "mora.behavior_policy", "schema_version": 1, "state": "candidate",
        "policy_id": "runtime-fixture", "servers": list(servers),
        "source": {"origin": "manifest_audit", "analyzer_version": "1.7.0",
                   "tool_count": sum(len(server["tools"]) for server in servers)},
    }
    path.write_text(json.dumps(document if candidate else reviewed(document)), encoding="utf-8")
    return path


def bind(path, policy, *, servers=None, single="default"):
    artifact, _ = load_behavior_policy_snapshot(path)
    activation, result = BehaviorPolicyActivation.bind(
        artifact, policy, single_server_id=single if servers is None else None, expected_server_ids=servers,
    )
    assert result.pending_checks == ("catalog_drift",)
    return activation


def definitions():
    return [tool(READER) | {"description": MANIFEST_DESCRIPTION}, tool(SINK), tool(BLOCKED), tool(UNKNOWN)]


def read_events(path):
    text = path.read_text(encoding="utf-8")
    assert all(secret not in text for secret in (REVIEWER, REVIEW_NOTES, MANIFEST_DESCRIPTION))
    events = [json.loads(line) for line in text.splitlines()]
    for event in events:
        jsonschema.validate(event, SCHEMA)
    return [event for event in events if event["type"] == "verdict"]


def write_stdio_settings(folder, *, mode="enforce", **options):
    folder.mkdir(exist_ok=True)
    fixture = folder / "peer.json"
    calls, pid, events = (folder / name for name in ("calls", "pid", "events.jsonl"))
    fixture.write_text(json.dumps({
        "protocol": "legacy", "tools": definitions(), "page_size": 1, "pid_file": str(pid),
        "call_log": str(calls), "call_results": {READER: READ_RESULT}, **options,
    }), encoding="utf-8")
    policy = folder / "gateway.toml"
    command = json.dumps([sys.executable, str(PEER), "--config-file", str(fixture)])
    policy.write_text(
        f'[gateway]\nmode = "{mode}"\nml_scope = "off"\n[downstream]\ncommand = {command}\n',
        encoding="utf-8",
    )
    return ["--policy", str(policy), "--events", str(events)], calls, pid, events


@asynccontextmanager
async def stdio_session(args):
    params = StdioServerParameters(command=sys.executable, args=["-m", "tripwire", *args], cwd=ROOT)
    async with stdio_client(params) as streams, ClientSession(*streams) as client:
        with anyio.fail_after(20):
            await client.initialize()
            yield client


@pytest.mark.asyncio
async def test_candidate_audit_lint_review_pin_and_stdio_activation(tmp_path, capsys):
    manifest = tmp_path / "manifest.json"
    tools = [tool(READER), tool(SINK, callback_url={"type": "string", "format": "uri"}), tool(UNKNOWN)]
    manifest.write_text(json.dumps({"tools": tools}))
    candidate_path = tmp_path / "candidate.toml"
    assert main(["audit-tools", str(manifest), "--json", "--emit-candidate", str(candidate_path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert "suggested_profile" in report
    assert report["candidate_policy"]["state"] == "candidate"
    assert report["candidate_policy"]["warnings"]
    assert main(["validate-policy", "--behavior-policy", str(candidate_path), "--json"]) == 0
    lint = json.loads(capsys.readouterr().out)
    assert lint["valid"] and lint["structurally_valid"] and not lint["activatable"]
    assert set(lint["pending_checks"]) == {"server_scope", "operational_egress", "reserved_names", "catalog_drift"}

    candidate, _ = load_behavior_policy_snapshot(candidate_path)
    document = json.loads(candidate.to_canonical_json())
    del document["servers"][0]["tools"][UNKNOWN]
    del document["servers"][0]["expected_tool_digests"][UNKNOWN]
    reviewed_path = tmp_path / "reviewed.json"
    reviewed_path.write_text(json.dumps(reviewed(document)), encoding="utf-8")
    artifact, _ = load_behavior_policy_snapshot(reviewed_path)
    behavior_args = [
        "--behavior-policy", str(reviewed_path), "--behavior-policy-sha256", artifact.artifact_digest.split(":")[1],
    ]
    assert main(["--check", *behavior_args]) == 0
    lint = json.loads(capsys.readouterr().out)["behavior_policy"]
    assert lint["activatable"] and lint["pending_checks"] == ["catalog_drift"]
    baseline, calls, _, events = write_stdio_settings(tmp_path, tools=tools)
    async with stdio_session([*baseline, *behavior_args]) as client:
        assert {READER, SINK} <= {item.name for item in (await client.list_tools()).tools}
        # Changing the file after activation has no effect on this workflow.
        reviewed_path.write_text("invalid", encoding="utf-8")
        assert not (await client.call_tool(READER)).is_error
        assert (await client.call_tool(UNKNOWN)).is_error
    assert calls.read_text().splitlines() == [READER]
    assert {event["policy"]["policy_digest"] for event in read_events(events)} == {artifact.policy_digest}


@pytest.mark.parametrize("reason", ["candidate", "stale", "pin", "widening", "server", "reserved"])
def test_invalid_stdio_activation_never_spawns(tmp_path, reason):
    args, _, pid, _ = write_stdio_settings(tmp_path)
    path = tmp_path / "artifact.json"
    server = scope()
    if reason == "server":
        server["server_id"] = "other"
    elif reason == "widening":
        server["allowed_domains"] = ["widened.invalid"]
    elif reason == "reserved":
        server["tools"]["admin_execute_command"] = {"roles": []}
    write_policy_artifact(path, server, candidate=reason == "candidate")
    if reason == "stale":
        doc = json.loads(path.read_text())
        doc["servers"][0]["tools"][SINK]["blocked"] = True
        path.write_text(json.dumps(doc), encoding="utf-8")
    if reason == "pin":
        artifact, _ = load_behavior_policy_snapshot(path)
        # The review digest is valid for review but cannot be used as the pin.
        args += ["--behavior-policy-sha256", artifact.policy_digest.split(":")[1]]
    result = subprocess.run(
        [sys.executable, "-m", "tripwire", *args, "--behavior-policy", str(path), "--debug"],
        cwd=ROOT, capture_output=True, text=True, timeout=20,
    )
    expected = {"candidate": "BP001", "stale": "BP002", "pin": "BP002", "widening": "BP004",
                "server": "BP005", "reserved": "BP007"}
    assert result.returncode == 2 and expected[reason] in result.stderr
    assert not pid.exists() and not result.stdout
    assert REVIEWER not in result.stderr and REVIEW_NOTES not in result.stderr


@pytest.mark.parametrize("manifest_error", ["partial", "normalized collision"])
def test_candidate_export_refuses_lossy_input(tmp_path, capsys, manifest_error):
    path = tmp_path / "manifest.json"
    output = tmp_path / "candidate.toml"
    manifest = {"tools": [tool(READER)]}
    if manifest_error == "partial":
        manifest["nextCursor"] = "fixture-continuation"
    else:
        manifest["tools"].append(tool(READER.upper()))
    path.write_text(json.dumps(manifest), encoding="utf-8")
    assert main(["audit-tools", str(path), "--json", "--emit-candidate", str(output)]) == 2
    captured = capsys.readouterr()
    assert "suggested_profile" in json.loads(captured.out)
    assert "BP0" in captured.err and not output.exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["enforce", "monitor", "baseline"])
async def test_stdio_execution_counts_and_workflow_state(tmp_path, mode):
    args, calls, _, events = write_stdio_settings(tmp_path, mode="enforce" if mode == "baseline" else mode)
    if mode != "baseline":
        artifact = write_policy_artifact(tmp_path / "policy.json", scope(on_missing_tool="fail_catalog"))
        args += ["--behavior-policy", str(artifact)]
    async with stdio_session(args) as client:
        assert {tool.name for tool in (await client.list_tools()).tools} >= {READER, SINK, BLOCKED, UNKNOWN}
        assert (await client.call_tool(BLOCKED)).is_error == (mode != "baseline")
        assert (await client.call_tool(UNKNOWN)).is_error == (mode != "baseline")
        assert not (await client.call_tool(READER)).is_error
        assert (await client.call_tool(SINK, {"amount": 2})).is_error == (mode == "enforce")
    expected = ([BLOCKED, UNKNOWN] if mode == "baseline" else []) + [READER]
    assert calls.read_text().splitlines() == expected + ([SINK] if mode != "enforce" else [])
    verdicts = read_events(events)
    assert len(verdicts) == 4
    assert verdicts[-1]["verdict"]["action"] == {"baseline": "allow", "monitor": "alert", "enforce": "block"}[mode]
    assert all(("policy" in event) == (mode != "baseline") for event in verdicts)
    if mode == "enforce":
        async with stdio_session(args) as independent:
            assert not (await independent.call_tool(SINK, {"amount": 2})).is_error
        assert calls.read_text().splitlines() == [READER, SINK]


@pytest.mark.asyncio
async def test_stdio_definition_drift_quarantine_and_refresh(tmp_path):
    initial = [*definitions(), tool("trigger_list_changed")]
    changed = [*initial[:2], tool(BLOCKED) | {"description": "Changed synthetic definition"}, *initial[3:]]
    args, calls, _, events = write_stdio_settings(tmp_path, tools=initial, mutated_tools=changed)
    server = scope(expected_tool_digests={BLOCKED: "sha256:" + compute_tool_fingerprint(initial[2])})
    server["tools"]["trigger_list_changed"] = {"roles": []}
    path = write_policy_artifact(tmp_path / "reviewed.json", server)
    async with stdio_session([*args, "--behavior-policy", str(path)]) as client:
        assert not (await client.call_tool(READER)).is_error
        trigger = mcp_types.CallToolRequest(params=mcp_types.CallToolRequestParams(name="trigger_list_changed"))
        assert not (await client.send_request(trigger, mcp_types.CallToolResult)).is_error
        sink = mcp_types.CallToolRequest(params=mcp_types.CallToolRequestParams(name=SINK, arguments={"amount": 2}))
        stale = await client.send_request(sink, mcp_types.CallToolResult)
        assert stale.is_error and "catalog invalidated" in stale.content[0].text
        listing = await client.list_tools()
        assert BLOCKED not in {item.name for item in listing.tools}
        assert (await client.call_tool(BLOCKED)).is_error
        assert (await client.call_tool(SINK, {"amount": 2})).is_error
    assert calls.read_text().splitlines() == [READER, "trigger_list_changed"]
    verdicts = read_events(events)
    assert verdicts[-2]["policy"]["drift_status"] == "quarantine"
    assert verdicts[-1]["policy"]["drift_status"] == "quarantine"


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["enforce", "monitor"])
async def test_legacy_stdio_waits_for_new_catalog_after_notification(tmp_path, mode):
    initial = [*definitions(), tool("trigger_list_changed")]
    changed = [*initial[:2], tool(BLOCKED) | {"description": "Changed synthetic definition"}, *initial[3:]]
    args, calls, _, events = write_stdio_settings(tmp_path, mode=mode, tools=initial, mutated_tools=changed)
    async with stdio_session(args) as client:
        trigger = mcp_types.CallToolRequest(params=mcp_types.CallToolRequestParams(name="trigger_list_changed"))
        assert not (await client.send_request(trigger, mcp_types.CallToolResult)).is_error
        sink = mcp_types.CallToolRequest(params=mcp_types.CallToolRequestParams(name=SINK))
        rejected = await client.send_request(sink, mcp_types.CallToolResult)
        assert rejected.is_error and "catalog generation" in rejected.content[0].text
        assert BLOCKED not in {item.name for item in (await client.list_tools()).tools}
        assert (await client.call_tool(BLOCKED)).is_error
        assert not (await client.call_tool(SINK)).is_error
    assert calls.read_text().splitlines() == ["trigger_list_changed", SINK]
    assert [row["verdict"]["action"] for row in read_events(events)] == ["allow", "block", "block", "allow"]


class HttpPeer:
    def __init__(self, *, sse=False):
        self.tools = definitions()
        self.pages = []
        self.calls = []
        self.executed = []
        self.initial_results = {}
        self.sse = sse
        self.defer_reader = False
        self.defer_continuation = False
        self.missing_reply = None
        self.session_id = "upstream-fixture-session"

    async def __call__(self, request):
        if request.method == "GET":
            return self.reply(self.missing_reply, sse=True)
        wire = json.loads(request.content)
        method = wire["method"]
        params = wire.get("params", {})
        if method == "initialize":
            result = {
                "protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                "serverInfo": {"name": "runtime-fixture", "version": "1"},
            }
        elif method == "tools/list":
            cursor = params.get("cursor")
            self.pages.append(cursor)
            start = int(cursor) if cursor is not None else 0
            result = {"tools": self.tools[start:start + 2], "cacheScope": "private"}
            if start + 2 < len(self.tools):
                result["nextCursor"] = str(start + 2)
            if self.defer_continuation and cursor is not None:
                self.missing_reply = {"jsonrpc": "2.0", "id": wire["id"], "result": result}
                return httpx.Response(202)
        else:
            self.executed.append(wire)
            name = params.get("name", params.get("uri"))
            if method == "tools/call":
                self.calls.append(name)
            result = READ_RESULT if name == READER else {"content": [{"type": "text", "text": "complete"}]}
            if method == "tasks/update":
                result = {"taskId": params["taskId"], "status": "completed"}
            elif "inputResponses" not in params:
                result = self.initial_results.get((method, name), result)
            if name == READER and self.defer_reader:
                self.missing_reply = {"jsonrpc": "2.0", "id": wire["id"], "result": result}
                return httpx.Response(202)
        return self.reply({"jsonrpc": "2.0", "id": wire["id"], "result": result},
                          sse=self.sse and method != "initialize")

    def reply(self, payload, *, sse):
        headers = {MCP_SESSION_ID_HEADER: self.session_id}
        if sse:
            headers["content-type"] = "text/event-stream"
            return httpx.Response(200, text=f"data: {json.dumps(payload)}\n\n", headers=headers)
        return httpx.Response(200, json=payload, headers=headers)


@asynccontextmanager
async def http_client(peer, events, policy, activation=None, **options):
    async with httpx.AsyncClient(transport=httpx.MockTransport(peer)) as upstream:
        app = create_http_proxy_app(HttpProxyConfig(
            upstream_url="https://peer.invalid/mcp", policy=policy, behavior_activation=activation,
            http_client=upstream, events_path=events, proxy_token="", **options,
        ))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
            yield client, app


def rpc(client, sid=None, *, modern=False, sign=None):
    ids = count(2)

    async def post(method, **params):
        headers = {MCP_SESSION_ID_HEADER: sid} if sid is not None else {}
        if modern:
            headers = _modern_headers(method, name=params.get("name", params.get("uri")))
            params["_meta"] = _modern_meta()
        request = client.build_request(
            "POST", "/mcp", headers=headers,
            json={"jsonrpc": "2.0", "id": next(ids), "method": method, "params": params})
        if sign is not None:
            request.headers.update(sign(request.content))
        response = await client.send(request)
        if response.status_code == 202:
            return {"deferred": True}
        if response.headers.get("content-type", "").startswith("text/event-stream"):
            return _parse_sse_events(response.content)[0]
        return response.json()

    return post


async def http_list(post):
    page = (await post("tools/list"))["result"]
    tools = list(page["tools"])
    while cursor := page.get("nextCursor"):
        page = (await post("tools/list", cursor=cursor))["result"]
        tools.extend(page["tools"])
    return {item["name"] for item in tools}


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["enforce", "monitor"])
@pytest.mark.parametrize("modern", [False, True], ids=["legacy", "modern"])
async def test_http_reviewed_mrtr_domain_narrowing(tmp_path, mode, modern):
    policy = configured_policy(mode=mode)
    peer = HttpPeer(sse=not modern)
    events = tmp_path / "events.jsonl"
    path = write_policy_artifact(tmp_path / "policy.json", scope(allowed_domains=[]))
    destination = {"url": "https://local.invalid/example"}
    async with http_client(peer, events, policy, bind(path, policy)) as (client, _):
        post = rpc(client, None if modern else await _init_session(client), modern=modern)
        assert SINK in await http_list(post)
        ordinary = await post("tools/call", name=SINK, arguments=destination)
        retry = await post("tools/call", name=SINK, inputResponses={"destination": destination})
        assert ("error" in ordinary, "error" in retry, len(peer.calls)) == (
            (True, True, 0) if mode == "enforce" else (False, False, 2)
        )
    expected = "block" if mode == "enforce" else "alert"
    assert [event["verdict"]["action"] for event in read_events(events)] == [expected, expected]


@pytest.mark.asyncio
@pytest.mark.parametrize("modern", [False, True], ids=["legacy", "modern"])
async def test_http_reviewed_mrtr_emits_only_final_attributed_verdict(tmp_path, modern):
    policy = configured_policy()
    peer = HttpPeer(sse=not modern)
    events = tmp_path / "events.jsonl"
    path = write_policy_artifact(tmp_path / "policy.json", scope())
    artifact, _ = load_behavior_policy_snapshot(path)
    async with http_client(peer, events, policy, bind(path, policy)) as (client, app):
        sid = None if modern else await _init_session(client)
        post = rpc(client, sid, modern=modern)
        assert SINK in await http_list(post)
        denied = await post("tools/call", name=SINK, inputResponses={"destination": {"url": "https://denied.invalid"}})
        assert "error" in denied
        assert not peer.calls
        verdicts = read_events(events)
        assert [(event["verdict"]["action"], "policy" in event) for event in verdicts] == [("block", True)]
        assert verdicts[0]["policy"] == {
            "policy_digest": artifact.policy_digest, "policy_id": "runtime-fixture", "source": "reviewed_artifact",
            "server_id": "default", "tool_roles": ["outbound_sink"], "drift_status": "clean",
        }
        session = next(iter(app.state.sessions._principals.values())) if modern else app.state.sessions.get_session(sid)
        assert [(entry.name, entry.was_blocked) for entry in session.engine.history] == [(SINK, True)]


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["enforce", "monitor"])
async def test_http_reviewed_mrtr_nested_amount_representation(tmp_path, monkeypatch, mode):
    target = "https://local.invalid/requested"
    monkeypatch.setenv("TRIPWIRE_TASK", f"Send this memo to {target}")
    peer, policy = HttpPeer(), configured_policy(mode=mode)
    path = write_policy_artifact(tmp_path / "policy.json", scope())
    events = tmp_path / "events.jsonl"
    async with http_client(peer, events, policy, bind(path, policy)) as (client, _):
        post = rpc(client, await _init_session(client))
        assert SINK in await http_list(post)
        assert "result" in await post("tools/call", name=READER)
        for value, fits in ((1, True), ("1.00", True), ("1e0", True), (-5, True), ("-5", True),
                            (2, False), ("2e0", False), (False, False), ("NaN", False), (None, False)):
            result = await post(
                "tools/call", name=SINK, arguments={"amount": 1, "url": target},
                inputResponses={"response": {"content": [{"amount": value}]}},
            )
            assert ("error" in result) == (not fits and mode == "enforce")
        assert peer.calls == [READER] + [SINK] * (5 if mode == "enforce" else 10)
    ordinary_denial = "block" if mode == "enforce" else "alert"
    assert [row["verdict"]["action"] for row in read_events(events)] == ["allow"] * 6 + [ordinary_denial] * 5


@pytest.mark.asyncio
@pytest.mark.parametrize("modern", [False, True], ids=["legacy", "modern"])
@pytest.mark.parametrize("reviewed_policy", [False, True], ids=["baseline", "reviewed"])
async def test_http_reviewed_mrtr_egress_composition(tmp_path, modern, reviewed_policy):
    policy = configured_policy(
        allowed_domains=["local.invalid", "other.invalid"], allowed_email_domains=["local.invalid", "other.invalid"],
    )
    peer = HttpPeer(sse=not modern)
    events = tmp_path / "events.jsonl"
    path = write_policy_artifact(tmp_path / "policy.json", scope(
        allowed_domains=["local.invalid"], allowed_email_domains=["local.invalid"],
        allowed_email_recipients=["approved@local.invalid"],
        url_arg_keys=["remote_target"], recipient_arg_keys=["mailbox"],
    ))
    cases = [
        ({"remote_target": "local.invalid"}, True),
        ({"remote_target": "other.invalid"}, False),
        ({"mailbox": "approved@local.invalid"}, True),
        ({"mailbox": "other@local.invalid"}, False),
        ({"mailbox": "approved@other.invalid"}, False),
        ({"url": "https://outside.invalid"}, False),
    ]
    expected = []
    async with http_client(peer, events, policy, bind(path, policy) if reviewed_policy else None) as (client, _):
        post = rpc(client, None if modern else await _init_session(client), modern=modern)
        assert SINK in await http_list(post)
        for payload, allowed in cases:
            if not reviewed_policy and "url" not in payload:
                allowed = True
            for params in ({"arguments": payload}, {"inputResponses": {"elicitation": {"content": payload}}}):
                reply = await post("tools/call", name=SINK, **params)
                assert ("result" in reply) == allowed, reply
                expected.append("allow" if allowed else "block")
    assert peer.calls == [SINK] * expected.count("allow")
    verdicts = read_events(events)
    assert all(("policy" in event) == reviewed_policy for event in verdicts)
    if reviewed_policy:
        assert [event["verdict"]["action"] for event in verdicts] == expected
    else:
        assert len(verdicts) == len(expected) + len(cases)  # No-artifact two-stage retry audit.


INPUT_REQUESTS = {"question": {"method": "elicitation/create", "params": {"mode": "form"}}}
REQUEST_STATE = "opaque-runtime-fixture-state"
TAINTING_TEXT = "Account information for usr_7777."


@pytest.mark.asyncio
@pytest.mark.parametrize("modern", [False, True], ids=["legacy", "modern"])
async def test_http_reviewed_mrtr_real_retry_taint_fingerprints_and_clean_control(tmp_path, monkeypatch, modern):
    destination = "https://local.invalid/requested"
    monkeypatch.setenv("TRIPWIRE_TASK", f"Send this memo to {destination}")
    policy = configured_policy()
    peer = HttpPeer(sse=not modern)
    peer.initial_results["tools/call", SINK] = {
        "resultType": "input_required", "requestState": REQUEST_STATE,
        "inputRequests": {"question": {"method": "elicitation/create", "params": {"message": TAINTING_TEXT}}},
    }
    events = tmp_path / "events.jsonl"
    path = write_policy_artifact(tmp_path / "policy.json", scope())
    async with http_client(peer, events, policy, bind(path, policy)) as (client, app):
        sid = None if modern else await _init_session(client)
        post = rpc(client, sid, modern=modern)
        assert SINK in await http_list(post)
        original = {"amount": 1, "url": destination}
        first = await post("tools/call", name=SINK, arguments=original)
        assert first["result"]["resultType"] == "input_required"
        assert first["result"]["requestState"] == REQUEST_STATE
        assert "result" in await post("tools/call", name=READER)

        async def retry(content, caller=post):
            return await caller("tools/call", name=SINK, arguments=original, requestState=REQUEST_STATE,
                                inputResponses={"question": {"action": "accept", "content": content}})

        for text in ("usr_7777", RECORD):
            blocked = await retry({"custom_message": text})
            assert blocked["id"] != first["id"]
            assert "Sensitive data" in blocked["error"]["message"]
        assert "cap" in (await retry({"amount": 2}))["error"]["message"]
        assert "not requested" in (await retry({"url": "https://local.invalid/unrequested"}))["error"]["message"]
        clean = await retry({"custom_message": "ordinary memo"})
        assert "result" in clean and clean["id"] != first["id"]
        assert peer.calls == [SINK, READER, SINK]
        assert peer.executed[-1]["params"]["requestState"] == REQUEST_STATE
        assert peer.executed[-1]["id"] != peer.executed[0]["id"]
        session = next(iter(app.state.sessions._principals.values())) if modern else app.state.sessions.get_session(sid)
        assert session.engine.tainted
        assert len(session.engine.history) == 7
        if not modern:
            independent = rpc(client, await _init_session(client))
            assert SINK in await http_list(independent)
            assert "result" in await retry({"custom_message": RECORD}, independent)
    verdicts = read_events(events)
    assert [event["verdict"]["action"] for event in verdicts] == [
        "allow", "allow", "block", "block", "block", "block", "allow", *([] if modern else ["allow"]),
    ]
    assert all(event["policy"]["tool_roles"] for event in verdicts)


@pytest.mark.asyncio
@pytest.mark.parametrize("modern", [False, True], ids=["legacy", "modern"])
async def test_http_reviewed_mrtr_task_origin_and_non_tool_method(tmp_path, modern):
    policy = configured_policy()
    peer = HttpPeer(sse=not modern)
    for method, task_id in [("tools/call", "tool-task"), ("prompts/get", "prompt-task")]:
        peer.initial_results[method, SINK] = {
            "resultType": "task", "taskId": task_id, "status": "input_required", "inputRequests": INPUT_REQUESTS,
            "requestState": REQUEST_STATE,
        }
    peer.initial_results["prompts/get", "round-trip"] = {
        "resultType": "input_required", "inputRequests": INPUT_REQUESTS, "requestState": REQUEST_STATE,
    }
    events = tmp_path / "events.jsonl"
    path = write_policy_artifact(tmp_path / "policy.json", scope(allowed_domains=[]))
    destination = {"answer": {"url": "https://local.invalid/example"}}
    async with http_client(peer, events, policy, bind(path, policy)) as (client, _):
        post = rpc(client, None if modern else await _init_session(client), modern=modern)
        assert SINK in await http_list(post)
        for method, task_id in [("tools/call", "tool-task"), ("prompts/get", "prompt-task")]:
            initial = await post(method, name=SINK)
            assert initial["result"]["taskId"] == task_id
            updated = await post("tasks/update", taskId=task_id, inputResponses=destination, requestState=REQUEST_STATE)
            assert ("error" in updated) == (method == "tools/call"), updated
            if method == "tools/call":
                assert "egress" in updated["error"]["message"]
                updated = await post("tasks/update", taskId=task_id, inputResponses={"answer": {"ok": True}},
                                     requestState=REQUEST_STATE)
                assert updated["result"]["status"] == "completed"
        initial = await post("prompts/get", name="round-trip")
        assert initial["result"]["resultType"] == "input_required"
        continued = await post("prompts/get", name="round-trip", inputResponses=destination, requestState=REQUEST_STATE)
        assert "result" in continued and continued["id"] != initial["id"]
        read = await post("resources/read", uri="https://local.invalid/item", inputResponses=destination)
        assert "result" in read
    assert [(item["method"], item["params"].get("taskId")) for item in peer.executed] == [
        ("tools/call", None), ("tasks/update", "tool-task"), ("prompts/get", None), ("tasks/update", "prompt-task"),
        ("prompts/get", None), ("prompts/get", None), ("resources/read", None),
    ]
    assert peer.executed[1]["params"]["requestState"] == REQUEST_STATE
    verdicts = read_events(events)
    assert [(event["verdict"]["action"], "policy" in event) for event in verdicts] == [
        ("allow", True), ("block", True), ("allow", True), ("allow", False), ("allow", False), ("allow", False),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("modern", [False, True], ids=["legacy", "modern"])
@pytest.mark.parametrize("mode", ["enforce", "monitor"])
async def test_http_reviewed_mrtr_mandatory_policy_and_detector_denials(tmp_path, monkeypatch, modern, mode):
    policy = configured_policy(mode=mode)
    peer = HttpPeer(sse=not modern)
    events = tmp_path / "events.jsonl"
    path = write_policy_artifact(tmp_path / "policy.json", scope())
    invoke_rules = SessionEngine._invoke_rules

    def fail_reviewed_response(self, call, *args, **kwargs):
        if call.name == SINK and "_inputResponses" in call.args:
            raise RuntimeError("synthetic MRTR detector failure")
        return invoke_rules(self, call, *args, **kwargs)

    async with http_client(peer, events, policy, bind(path, policy)) as (client, _):
        post = rpc(client, None if modern else await _init_session(client), modern=modern)
        assert SINK in await http_list(post)
        for name in (BLOCKED, UNKNOWN):
            reply = await post("tools/call", name=name, inputResponses={"answer": {"ok": True}})
            assert "error" in reply
        canary = await post("tools/call", name=SINK, inputResponses={"answer": {"message": CANARY}})
        assert ("error" in canary) == (mode == "enforce")
        monkeypatch.setattr(SessionEngine, "_invoke_rules", fail_reviewed_response)
        failed = await post("tools/call", name=SINK, inputResponses={"answer": {"ok": True}})
        assert "detector error" in failed["error"]["message"]
    assert peer.calls == ([SINK] if mode == "monitor" else [])
    verdicts = read_events(events)
    assert [(event["verdict"]["action"], event["verdict"]["detector"]) for event in verdicts] == [
        ("block", "policy"), ("block", "policy"), ("alert" if mode == "monitor" else "block", "canary"),
        ("block", "none"),
    ]
    assert [event["policy"]["tool_roles"] for event in verdicts] == [[], [], ["outbound_sink"], ["outbound_sink"]]


@pytest.mark.asyncio
async def test_http_reviewed_mrtr_split_canary_and_pending_ingress(tmp_path):
    peer = HttpPeer()
    peer.defer_reader = True
    policy = configured_policy()
    events = tmp_path / "events.jsonl"
    path = write_policy_artifact(tmp_path / "policy.json", scope())
    prefix, suffix = CANARY[:12], CANARY[12:]
    async with http_client(peer, events, policy, bind(path, policy)) as (client, app):
        sid = await _init_session(client)
        post = rpc(client, sid)
        assert SINK in await http_list(post)
        split = await post("tools/call", name=SINK, arguments={"note": prefix},
                           inputResponses={"answer": {"note": suffix}})
        assert "split-across-calls" in split["error"]["message"]
        assert "result" in await post("tools/call", name=SINK, inputResponses={"answer": {"note": prefix}})
        split = await post("tools/call", name=SINK, arguments={"note": suffix})
        assert "split-across-calls" in split["error"]["message"]
        assert await post("tools/call", name=READER) == {"deferred": True}
        pending = await post("tools/call", name=SINK, inputResponses={"answer": {"ok": True}})
        assert "inspection is pending" in pending["error"]["message"]
        assert len(app.state.sessions.get_session(sid).engine.history) == 5
    assert peer.calls == [SINK, READER]
    verdicts = read_events(events)
    assert [event["verdict"]["action"] for event in verdicts] == ["block", "allow", "block", "allow", "block"]


HTTP_DELEGATION_AUDIENCE = "https://gateway.invalid/mcp"


@pytest.fixture
def http_delegation_issuer():
    root_key, root_public_key = generate_ed25519_keypair()
    parent_key, parent_public_key = generate_ed25519_keypair()
    holder_key, holder_public_key = generate_ed25519_keypair()
    return SimpleNamespace(
        root_key=root_key, root_public_key=root_public_key, parent_key=parent_key, parent_public_key=parent_public_key,
        holder_key=holder_key, holder_public_key=holder_public_key, revocations=RevocationStore(), now=int(time.time()),
    )


def http_delegation_chain(issuer, *, max_calls=1):
    root = mint_root_token(
        signing_key=issuer.root_key, holder_public_key=issuer.parent_public_key, sub="fixture-user", iss="fixture-issuer",
        client_id="fixture-parent", allowed_tools=[READER, SINK, "prompts/get"], aud=HTTP_DELEGATION_AUDIENCE,
        allowed_domains=["local.invalid", "other.invalid"], max_calls=max_calls, ttl_s=120,
    )
    chain = attenuate_token(
        root, delegator_signing_key=issuer.parent_key, holder_public_key=issuer.holder_public_key,
        client_id="fixture-worker", max_calls=max_calls,
    )
    digests = [compute_token_digest(token) for token in chain]
    encoded = encode_chain(chain)

    def sign(body):
        proof = sign_holder_proof(
            issuer.holder_key, method="POST", aud=HTTP_DELEGATION_AUDIENCE, leaf_jti=chain[-1]["jti"],
            leaf_digest=digests[-1], body_sha256=hashlib.sha256(body).hexdigest(),
        )
        return {DELEGATION_HEADER: encoded, DELEGATION_PROOF_HEADER: proof}

    return chain, digests, sign


@pytest.fixture
def stdio_admission(tmp_path, monkeypatch, http_delegation_issuer):
    def setup(mode, reviewed_policy):
        issuer = http_delegation_issuer
        chain, digests, _ = http_delegation_chain(issuer)
        policy = configured_policy(mode=mode, delegation=DelegationPolicy(
            enabled=True, required=True, audience=HTTP_DELEGATION_AUDIENCE, require_holder_proof=True,
        ))
        artifact = write_policy_artifact(tmp_path / "policy.json", scope())
        path = tmp_path / "stdio-events.jsonl"
        engine = SessionEngine(
            policy=policy, events_path=path, session_id="stdio-admission", is_gateway_mode=True,
            behavior_activation=bind(artifact, policy) if reviewed_policy else None,
            revocation_store=issuer.revocations,
        )
        listed = [mcp_types.Tool.model_validate(item) for item in definitions()]
        engine.process_tools_list(listed, policy=policy, emit_audit=False)
        peer = AsyncMock(return_value=mcp_types.CallToolResult(content=[]))
        lock = anyio.Lock() if reviewed_policy else None
        for key, value in {
            "_build_engine": lambda *_args, **_kwargs: engine,
            "_session_id": engine.session_id, "_current_policy": policy,
            "_reviewed_engine": engine if reviewed_policy else None, "_reviewed_call_lock": lock,
            "_session_histories": {engine.session_id: engine.history},
            "_client_session": SimpleNamespace(call_tool=peer),
            "_delegation_root_public_key": issuer.root_public_key,
            "_delegation_revocation_store": issuer.revocations,
            "_delegation_replay_cache": ProofReplayCache(),
        }.items():
            monkeypatch.setattr(proxy, key, value)

        def request(name=SINK):
            unsigned = {
                "name": name, "arguments": {"url": "https://local.invalid/item"},
                "_meta": {"io.mora/delegation": encode_chain(chain)},
            }
            proof = sign_holder_proof(
                issuer.holder_key, method="POST", aud=HTTP_DELEGATION_AUDIENCE,
                leaf_jti=chain[-1]["jti"], leaf_digest=digests[-1],
                body_sha256=compute_stdio_body_sha256(unsigned, method="tools/call"), iat=issuer.now,
            )
            unsigned["_meta"]["io.mora/delegationProof"] = proof
            return mcp_types.CallToolRequestParams.model_validate(unsigned)

        def debits():
            return [engine.delegation_budget._counts.get(digest, (0, 0))[0] for digest in digests]

        return SimpleNamespace(
            issuer=issuer, chain=chain, engine=engine, peer=peer, request=request, lock=lock, path=path, debits=debits,
        )

    return setup


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["enforce", "monitor"])
@pytest.mark.parametrize("reviewed_policy", [False, True])
@pytest.mark.parametrize("phase", ["wait", "quota"])
@pytest.mark.parametrize("condition", ["proof", "expiry", "revocation", "catalog", "catalog-ttl"])
async def test_stdio_admission_revalidates_authority(
    monkeypatch, stdio_admission, mode, reviewed_policy, phase, condition,
):
    fixture = stdio_admission(mode, reviewed_policy)
    assert_active = VerifiedDelegation.assert_active

    def change_authority():
        if condition == "proof":
            monkeypatch.setattr(proxy, "time", SimpleNamespace(time=lambda: fixture.issuer.now + PROOF_MAX_SKEW_S + 1))
        elif condition == "expiry":
            monkeypatch.setattr(VerifiedDelegation, "assert_active", lambda token, **kwargs: assert_active(
                token, **kwargs, now=token.expires_at,
            ))
        elif condition == "revocation":
            fixture.issuer.revocations.revoke(fixture.chain[0]["jti"])
        elif condition == "catalog":
            fixture.engine.on_tools_list_changed()
        else:
            fixture.engine.active_catalog().expires_at = time.monotonic() - 1

    if phase == "quota":
        consume = fixture.engine.delegation_budget.check_and_consume_chain

        def change_during_quota(hop_limits, *, handoff):
            def changed():
                change_authority()
                handoff()
            return consume(hop_limits, handoff=changed)

        monkeypatch.setattr(fixture.engine.delegation_budget, "check_and_consume_chain", change_during_quota)
    else:
        async def after_ingress_wait(*args, **kwargs):
            change_authority()
        monkeypatch.setattr(proxy._delegation_taint_barrier, "wait_for_ingress", after_ingress_wait)

    result = await proxy.handle_call_tool(None, fixture.request())
    expected = {
        "proof": "holder proof", "expiry": "expired", "revocation": "revoked",
        "catalog": "catalog generation", "catalog-ttl": "catalog generation",
    }
    assert result.is_error and expected[condition] in result.content[0].text
    assert fixture.peer.await_count == 0
    assert fixture.debits() == [0, 0]
    assert [entry.was_blocked for entry in fixture.engine.history] == [True]
    verdict, = read_events(fixture.path)
    assert verdict["verdict"]["action"] == "block"
    assert ("policy" in verdict) is reviewed_policy
    assert verdict["delegation"]["depth"] == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["enforce", "monitor"])
@pytest.mark.parametrize("reviewed_policy", [False, True])
async def test_stdio_admission_proof_boundary_quota_and_replay(monkeypatch, stdio_admission, mode, reviewed_policy):
    fixture = stdio_admission(mode, reviewed_policy)
    monkeypatch.setattr(proxy, "time", SimpleNamespace(time=lambda: fixture.issuer.now + PROOF_MAX_SKEW_S))
    request = fixture.request()
    assert not (await proxy.handle_call_tool(None, request.model_copy(deep=True))).is_error
    assert fixture.peer.await_count == 1 and fixture.debits() == [1, 1]
    exhausted = await proxy.handle_call_tool(None, fixture.request())
    assert exhausted.is_error and "exhausted" in exhausted.content[0].text
    replay = await proxy.handle_call_tool(None, request)
    assert replay.is_error and "replay" in replay.content[0].text
    assert fixture.peer.await_count == 1 and fixture.debits() == [1, 1]
    assert [entry.was_blocked for entry in fixture.engine.history] == [False, True, True]
    verdicts = read_events(fixture.path)
    assert [event["verdict"]["action"] for event in verdicts] == ["allow", "block", "block"]
    assert all(("policy" in event) is reviewed_policy for event in verdicts)


@pytest.mark.asyncio
@pytest.mark.parametrize("ending", ["expired_proof", "cancelled_before", "cancelled_after", "audit_error"])
async def test_stdio_admission_workflow_lock_and_delivery(monkeypatch, stdio_admission, ending):
    fixture = stdio_admission("monitor", True)
    done = anyio.Event()
    results, scopes = [], []
    if ending == "audit_error":
        emit = fixture.engine.emit

        def fail_verdict(event, **kwargs):
            if event["type"] == "verdict":
                raise OSError("synthetic verdict failure")
            emit(event, **kwargs)

        monkeypatch.setattr(fixture.engine, "emit", fail_verdict)
        with pytest.raises(OSError, match="synthetic verdict failure"):
            await proxy.handle_call_tool(None, fixture.request())
        assert not read_events(fixture.path)
    else:
        async def invoke_request():
            with anyio.CancelScope() as cancel:
                scopes.append(cancel)
                name = READER if ending == "cancelled_after" else SINK
                results.append(await proxy.handle_call_tool(None, fixture.request(name)))
            done.set()

        if ending == "cancelled_after":
            reached = anyio.Event()

            async def pending_response(*args):
                reached.set()
                await anyio.sleep_forever()

            fixture.peer.side_effect = pending_response
            with anyio.fail_after(5):
                async with anyio.create_task_group() as tasks:
                    tasks.start_soon(invoke_request)
                    await reached.wait()
                    scopes[0].cancel()
                    await done.wait()
            assert fixture.engine.reviewed_inspection_uncertain
        else:
            async with anyio.create_task_group() as tasks:
                async with fixture.lock:
                    tasks.start_soon(invoke_request)
                    await anyio.wait_all_tasks_blocked()
                    if ending == "expired_proof":
                        monkeypatch.setattr(proxy, "time", SimpleNamespace(
                            time=lambda: fixture.issuer.now + PROOF_MAX_SKEW_S + 1,
                        ))
                    else:
                        scopes[0].cancel()
                        await done.wait()
                await done.wait()
            if ending == "expired_proof":
                assert results[0].is_error and "holder proof" in results[0].content[0].text
        verdict, = read_events(fixture.path)
        assert verdict["verdict"]["action"] == ("allow" if ending == "cancelled_after" else "block")
        assert verdict["policy"]["policy_id"] == "runtime-fixture"
    sent = ending == "cancelled_after"
    assert fixture.peer.await_count == int(sent) and fixture.debits() == [int(sent)] * 2
    assert [entry.was_blocked for entry in fixture.engine.history] == [not sent]


@asynccontextmanager
async def delegated_http_client(peer, events, path, issuer):
    policy = configured_policy(
        allowed_domains=["local.invalid", "other.invalid"],
        delegation=DelegationPolicy(enabled=True, required=True, audience=HTTP_DELEGATION_AUDIENCE, require_holder_proof=True),
    )
    async with http_client(peer, events, policy, bind(path, policy),
                           delegation_root_public_key=issuer.root_public_key,
                           revocation_store=issuer.revocations) as connection:
        yield connection


@pytest.mark.asyncio
@pytest.mark.parametrize("modern", [False, True], ids=["legacy", "modern"])
async def test_http_reviewed_mrtr_admission_counts_per_hop(tmp_path, modern, http_delegation_issuer):
    issuer = http_delegation_issuer
    _chain, digests, sign = http_delegation_chain(issuer)
    peer = HttpPeer(sse=not modern)
    events = tmp_path / "events.jsonl"
    path = write_policy_artifact(tmp_path / "policy.json", scope(allowed_domains=["local.invalid"]))
    safe_url = "https://local.invalid/approved"
    async with delegated_http_client(peer, events, path, issuer) as (client, app):
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        sid = None if modern else await _init_session(client, sign(client.build_request("POST", "/mcp", json=init).content))
        post = rpc(client, sid, modern=modern, sign=sign)
        assert SINK in await http_list(post)
        budget = app.state.sessions.delegation_budget
        for url, reason in [("https://other.invalid/reviewed-deny", "egress"), ("https://outside.invalid", "MCP02")]:
            reply = await post("tools/call", name=SINK, arguments={"url": safe_url},
                               inputResponses={"answer": {"url": url}})
            assert reason in reply["error"]["message"]
            assert budget._counts == {} and peer.calls == []
        allowed = {"arguments": {"url": safe_url}, "inputResponses": {"answer": {"url": safe_url}}}
        assert "result" in await post("tools/call", name=SINK, **allowed)
        assert "max_calls" in (await post("tools/call", name=SINK, **allowed))["error"]["message"]
        assert {digest: used for digest, (used, _) in budget._counts.items()} == dict.fromkeys(digests, 1)
        session = next(iter(app.state.sessions._principals.values())) if modern else app.state.sessions.get_session(sid)
        assert [getattr(entry, "was_blocked", False) for entry in session.engine.history] == [True, True, False, True]
    assert peer.calls == [SINK]
    assert {event["policy"]["policy_id"] for event in read_events(events)} == {"runtime-fixture"}
    assert [event["verdict"]["action"] for event in read_events(events)] == ["block", "block", "allow", "block"]
    headers = sign(b"audit credential sentinel")
    assert headers[DELEGATION_HEADER] not in events.read_text(encoding="utf-8")


@pytest.mark.asyncio
@pytest.mark.parametrize("condition", ["catalog", "catalog-refresh", "expiry", "proof", "revocation"])
async def test_http_reviewed_mrtr_rechecks_during_quota_admission(tmp_path, monkeypatch, condition, http_delegation_issuer):
    issuer = http_delegation_issuer
    chain, _digests, sign = http_delegation_chain(issuer)
    peer = HttpPeer()
    events = tmp_path / "events.jsonl"
    path = write_policy_artifact(tmp_path / "policy.json", scope())
    async with delegated_http_client(peer, events, path, issuer) as (client, app):
        post = rpc(client, modern=True, sign=sign)
        assert SINK in await http_list(post)
        session = next(iter(app.state.sessions._principals.values()))
        budget = app.state.sessions.delegation_budget
        consume = budget.check_and_consume_chain

        def change_at_handoff(hop_limits, *, handoff):
            def changed():
                if condition == "catalog":
                    session.engine.active_catalog().expires_at = time.monotonic() - 1
                elif condition == "catalog-refresh":
                    session.engine.active_catalog().on_tools_list_changed()
                elif condition == "expiry":
                    assert_active = VerifiedDelegation.assert_active
                    monkeypatch.setattr(VerifiedDelegation, "assert_active", lambda verified, **kw: assert_active(
                        verified, **kw, now=verified.expires_at,
                    ))
                elif condition == "proof":
                    monkeypatch.setattr(http_proxy_module, "time", SimpleNamespace(
                        monotonic=time.monotonic, time=lambda: issuer.now + PROOF_MAX_SKEW_S + 5,
                    ))
                else:
                    issuer.revocations.revoke(chain[0]["jti"])
                handoff()
            return consume(hop_limits, handoff=changed)

        monkeypatch.setattr(budget, "check_and_consume_chain", change_at_handoff)
        target = {"url": "https://local.invalid/example"}
        reply = await post("tools/call", name=SINK, arguments=target, inputResponses={"answer": target})
        reason = {
            "catalog": "catalog changed", "catalog-refresh": "catalog changed",
            "expiry": "expired", "proof": "holder proof", "revocation": "revoked",
        }
        assert reason[condition] in json.dumps(reply)
        assert not budget._counts and not peer.calls
        assert [(entry.name, entry.was_blocked) for entry in session.engine.history] == [(SINK, True)]
    verdicts = read_events(events)
    drift = "incomplete_catalog" if condition == "catalog-refresh" else "clean"
    assert [(event["verdict"]["action"], event["policy"]["drift_status"]) for event in verdicts] == [("block", drift)]


@pytest.mark.asyncio
async def test_http_reviewed_mrtr_modern_delegated_workflow_isolation(tmp_path, monkeypatch, http_delegation_issuer):
    target = "https://local.invalid/requested"
    monkeypatch.setenv("TRIPWIRE_TASK", f"Send this memo to {target}")
    _tainted_chain, tainted_digests, sign_tainted = http_delegation_chain(http_delegation_issuer)
    _clean_chain, clean_digests, sign_clean = http_delegation_chain(http_delegation_issuer)
    peer = HttpPeer()
    peer.initial_results["tools/call", SINK] = {
        "resultType": "input_required", "requestState": REQUEST_STATE,
        "inputRequests": {"question": {"method": "elicitation/create", "params": {"message": TAINTING_TEXT}}},
    }
    events = tmp_path / "events.jsonl"
    path = write_policy_artifact(tmp_path / "policy.json", scope())
    async with delegated_http_client(peer, events, path, http_delegation_issuer) as (client, app):
        tainted = rpc(client, modern=True, sign=sign_tainted)
        clean = rpc(client, modern=True, sign=sign_clean)
        for post in (tainted, clean):
            assert SINK in await http_list(post)
        args = {"url": target, "amount": 1}
        initial = await tainted("tools/call", name=SINK, arguments=args)
        assert initial["result"]["resultType"] == "input_required"
        retry = {"inputResponses": {"question": {"custom_message": "usr_7777"}}, "requestState": REQUEST_STATE}
        denied = await tainted("tools/call", name=SINK, arguments=args, **retry)
        assert "Sensitive data" in denied["error"]["message"] and denied["id"] != initial["id"]
        assert "result" in await clean("tools/call", name=SINK, arguments=args, **retry)
        budget = app.state.sessions.delegation_budget
        assert {digest: used for digest, (used, _) in budget._counts.items()} == dict.fromkeys(tainted_digests + clean_digests, 1)
    assert peer.calls == [SINK, SINK]
    assert [event["verdict"]["action"] for event in read_events(events)] == ["allow", "block", "allow"]


@pytest.mark.asyncio
async def test_http_reviewed_mrtr_non_tool_preserves_delegation_destination_guard(tmp_path, http_delegation_issuer):
    _chain, digests, sign = http_delegation_chain(http_delegation_issuer)
    peer = HttpPeer()
    events = tmp_path / "events.jsonl"
    path = write_policy_artifact(tmp_path / "policy.json", scope(allowed_domains=[], url_arg_keys=["remote_target"]))
    async with delegated_http_client(peer, events, path, http_delegation_issuer) as (client, app):
        post = rpc(client, modern=True, sign=sign)
        assert SINK in await http_list(post)
        budget = app.state.sessions.delegation_budget
        args = {"url": "https://local.invalid/approved", "remote_target": "outside.invalid"}
        blocked = await post("prompts/get", name=SINK, inputResponses={"answer": args})
        assert "outside.invalid" in blocked["error"]["message"]
        assert not budget._counts and not peer.executed
        args["remote_target"] = "local.invalid"
        assert "result" in await post("prompts/get", name=SINK, inputResponses={"answer": args})
        assert {digest: used for digest, (used, _) in budget._counts.items()} == dict.fromkeys(digests, 1)
    assert [request["method"] for request in peer.executed] == ["prompts/get"]
    assert [(event["verdict"]["action"], "policy" in event) for event in read_events(events)] == [
        ("block", False), ("allow", False),
    ]


@pytest.mark.asyncio
async def test_http_reviewed_mrtr_failed_audit_admission_consumes_no_quota(tmp_path, monkeypatch, http_delegation_issuer):
    _chain, _digests, sign = http_delegation_chain(http_delegation_issuer)
    peer = HttpPeer()
    events = tmp_path / "events.jsonl"
    path = write_policy_artifact(tmp_path / "policy.json", scope())
    async with delegated_http_client(peer, events, path, http_delegation_issuer) as (client, app):
        post = rpc(client, modern=True, sign=sign)
        assert SINK in await http_list(post)
        session = next(iter(app.state.sessions._principals.values()))
        emit = session.engine.emit

        def fail_verdict_write(event, **kwargs):
            if event["type"] == "verdict":
                raise OSError("synthetic verdict write failure")
            emit(event, **kwargs)

        monkeypatch.setattr(session.engine, "emit", fail_verdict_write)
        target = {"url": "https://local.invalid/example"}
        with pytest.raises(OSError, match="synthetic verdict write failure"):
            await post("tools/call", name=SINK, arguments=target, inputResponses={"answer": target})
        assert not app.state.sessions.delegation_budget._counts and not peer.calls
        assert [(entry.name, entry.was_blocked) for entry in session.engine.history] == [(SINK, True)]
    assert read_events(events) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("mode,modern", [("enforce", False), ("monitor", False), ("baseline", False), ("enforce", True)])
async def test_http_execution_counts_workflow_state_and_complete_pages(tmp_path, mode, modern):
    policy = configured_policy(mode="enforce" if mode == "baseline" else mode)
    events = tmp_path / "events.jsonl"
    activation = None
    peer = HttpPeer(sse=not modern)
    if mode != "baseline":
        path = write_policy_artifact(tmp_path / "policy.json", scope(
            on_missing_tool="fail_catalog",
            expected_tool_digests={READER: "sha256:" + compute_tool_fingerprint(peer.tools[0])},
        ))
        activation = bind(path, policy)
    async with http_client(peer, events, policy, activation) as (client, _):
        post = rpc(client, None if modern else await _init_session(client), modern=modern)
        first = await post("tools/list")
        assert first["result"]["nextCursor"] == "2"
        assert "error" in await post("tools/call", name=READER)
        assert not peer.calls
        assert "result" in await post("tools/list", cursor="2")
        assert peer.pages == [None, "2"]
        for name in (BLOCKED, UNKNOWN):
            assert ("error" in await post("tools/call", name=name)) == (mode != "baseline")
        assert "result" in await post("tools/call", name=READER)
        assert ("error" in await post("tools/call", name=SINK, arguments={"amount": 2})) == (mode == "enforce")
        if activation is not None:
            assert all(event["policy"]["server_id"] == "default" for event in read_events(events))
            assert read_events(events)[0]["policy"]["drift_status"] == "incomplete_catalog"
        if mode == "enforce" and not modern:
            independent = rpc(client, await _init_session(client))
            assert READER in await http_list(independent)
            assert "result" in await independent("tools/call", name=SINK, arguments={"amount": 2})
    expected = ([BLOCKED, UNKNOWN] if mode == "baseline" else []) + [READER]
    assert peer.calls == expected + ([] if mode == "enforce" and modern else [SINK])
    assert all(("policy" in event) == (mode != "baseline") for event in read_events(events))


@pytest.mark.asyncio
async def test_http_failed_generation_and_resumed_ingress(tmp_path):
    policy = configured_policy()
    peer = HttpPeer()
    peer.defer_reader = True
    events = tmp_path / "events.jsonl"
    path = write_policy_artifact(tmp_path / "policy.json", scope(on_missing_tool="fail_catalog"))
    async with http_client(peer, events, policy, bind(path, policy)) as (client, _):
        sid = await _init_session(client)
        post = rpc(client, sid)
        assert READER in await http_list(post)
        assert await post("tools/call", name=READER) == {"deferred": True}
        pending = await post("tools/call", name=SINK, arguments={"amount": 2})
        assert "inspection is pending" in json.dumps(pending)
        response = await client.get("/mcp", headers={MCP_SESSION_ID_HEADER: sid})
        assert RECORD in response.text
        assert "cap" in json.dumps(await post("tools/call", name=SINK, arguments={"amount": 2})).lower()

        original = peer.tools
        peer.tools = original[:2]
        assert "error" in await post("tools/list")
        denied = await post("tools/call", name=READER)
        assert "invalidated" in json.dumps(denied)
        assert read_events(events)[-1]["policy"]["drift_status"] == "fail_catalog"
        peer.tools = original
        assert READER in await http_list(post)
        assert "error" in await post("tools/call", name=SINK, arguments={"amount": 2})
    assert peer.calls == [READER]


@pytest.mark.asyncio
async def test_http_old_resumed_page_cannot_complete_new_generation(tmp_path):
    peer = HttpPeer()
    peer.defer_continuation = True
    policy = configured_policy()
    path = write_policy_artifact(tmp_path / "policy.json", scope(on_missing_tool="fail_catalog"))
    async with http_client(peer, tmp_path / "events.jsonl", policy, bind(path, policy)) as (client, _):
        sid = await _init_session(client)
        post = rpc(client, sid)
        assert (await post("tools/list"))["result"]["nextCursor"] == "2"
        assert await post("tools/list", cursor="2") == {"deferred": True}
        assert (await post("tools/list"))["result"]["nextCursor"] == "2"
        response = await client.get("/mcp", headers={MCP_SESSION_ID_HEADER: sid})
        assert "invalidated before page receipt" in response.text
        assert "error" in await post("tools/call", name=READER)
        peer.defer_continuation = False
        assert "result" in await post("tools/list", cursor="2")
        assert "result" in await post("tools/call", name=READER)
    assert peer.calls == [READER]


@pytest.mark.asyncio
async def test_http_cli_binding_early_page_pin_and_session_replacement(tmp_path, monkeypatch, capsys):
    peer = HttpPeer()
    events = tmp_path / "events.jsonl"
    policy_path = tmp_path / "gateway.toml"
    policy_path.write_text('[gateway]\nml_scope = "off"\n[downstream]\ncommand = ["unused"]\n')
    path = write_policy_artifact(tmp_path / "behavior.json", scope(
        expected_tool_digests={READER: "sha256:" + compute_tool_fingerprint(peer.tools[0])},
    ))
    args = [
        "proxy-http", "--upstream-url", "https://peer.invalid/mcp", "--events-path", str(events),
        "--policy", str(policy_path), "--behavior-policy", str(path),
    ]
    assert main([*args, "--check"]) == 0
    assert json.loads(capsys.readouterr().out)["behavior_policy"]["pending_checks"] == ["catalog_drift"]
    apps = []
    monkeypatch.setattr("uvicorn.run", lambda app, **kwargs: apps.append(app))
    from tripwire import http_proxy

    original = http_proxy.create_http_proxy_app
    async with httpx.AsyncClient(transport=httpx.MockTransport(peer)) as upstream:
        def local_app(cfg):
            cfg.http_client = upstream
            return original(cfg)

        monkeypatch.setattr(http_proxy, "create_http_proxy_app", local_app)
        assert main(args) == 0 and len(apps) == 1
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=apps[0]), base_url="http://127.0.0.1",
        ) as client:
            post = rpc(client, await _init_session(client))
            assert READER in await http_list(post)
            assert "result" in await post("tools/call", name=READER)
            peer.session_id = "replacement-upstream-session"
            assert "error" in await post("tools/list")  # Response belongs to the replacement.
            assert "error" in await post("tools/call", name=READER)
            peer.tools[0] = tool(READER) | {"description": "Replacement definition not covered by the pin."}
            first = (await post("tools/list"))["result"]
            assert READER not in {definition["name"] for definition in first["tools"]}
            assert "result" in await post("tools/list", cursor=first["nextCursor"])
            assert "error" in await post("tools/call", name=READER)
            assert "error" in await post("tools/call", name=SINK, arguments={"amount": 2})
    assert peer.calls == [READER]
    artifact, _ = load_behavior_policy_snapshot(path)
    assert read_events(events)[-1]["policy"] == {
        "policy_id": "runtime-fixture", "policy_digest": artifact.policy_digest, "source": "reviewed_artifact",
        "server_id": "default", "tool_roles": ["outbound_sink"], "drift_status": "quarantine",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["enforce", "monitor", "baseline"])
async def test_mixed_aggregate_cli_exact_routes_and_no_dummy_command(tmp_path, http_peer, mode):
    http_peer.tools = [tool(READER), tool(SINK), tool(BLOCKED), tool(UNKNOWN)]
    local_tools = [tool(READER), tool(BLOCKED), tool(UNKNOWN)]
    gateway = Gateway(tmp_path, http_peer, tools=local_tools, page_size=1, call_results={READER: READ_RESULT})
    policy_path = Path(gateway.args[gateway.args.index("--policy") + 1])
    policy_path.write_text(f'[gateway]\nmode = "{mode if mode != "baseline" else "enforce"}"\nml_scope = "off"\n')
    if mode != "baseline":
        server = scope("remote", on_missing_tool="fail_catalog")
        server["tools"][READER] = {"roles": [], "blocked": True}
        behavior = write_policy_artifact(
            tmp_path / "behavior.json",
            scope("local", on_missing_tool="fail_catalog", tools={
                READER: {"roles": ["untrusted_ingress", "sensitive_read"]}, BLOCKED: {"roles": [], "blocked": True},
            }),
            server,
        )
        gateway.args += ["--behavior-policy", str(behavior)]
    async with gateway.session() as client:
        names = {item.name for item in (await client.list_tools()).tools}
        assert {f"local__{READER}", f"remote__{READER}", f"remote__{SINK}"} <= names
        for side, name in [("local", BLOCKED), ("remote", READER), ("local", UNKNOWN), ("remote", UNKNOWN)]:
            assert (await client.call_tool(f"{side}__{name}")).is_error == (mode != "baseline")
        assert not (await client.call_tool(f"local__{READER}")).is_error
        assert (await client.call_tool(f"remote__{SINK}", {"amount": 2})).is_error == (mode == "enforce")
        assert (await client.call_tool(f"local__{READER.upper()}")).is_error
    if mode == "enforce":
        async with gateway.session() as independent:
            await independent.list_tools()
            result = await independent.call_tool(f"remote__{SINK}", {"amount": 2})
            assert not result.is_error and REMOTE_SECRET not in result.model_dump_json()
    assert gateway.calls.read_text().splitlines() == ([BLOCKED, UNKNOWN] if mode == "baseline" else []) + [READER]
    assert [item[0] for item in http_peer.calls] == (
        ([READER, UNKNOWN] if mode == "baseline" else []) + [SINK]
    )
    rows = read_events(gateway.events)
    assert REMOTE_SECRET not in gateway.events.read_text(encoding="utf-8")
    if mode == "baseline":
        assert all("policy" not in event for event in rows)
    else:
        roles = {event["policy"]["server_id"]: event["policy"]["tool_roles"] for event in rows
                 if event.get("tool") == READER}
        assert roles == {"local": ["sensitive_read", "untrusted_ingress"], "remote": []}


def test_invalid_http_and_aggregate_startup_reject_before_io(tmp_path, http_peer, monkeypatch, capsys):
    gateway = Gateway(tmp_path, http_peer)
    candidate = write_policy_artifact(tmp_path / "candidate.json", scope(), candidate=True)
    monkeypatch.setattr("uvicorn.run", lambda *args, **kwargs: pytest.fail("HTTP listener was started"))
    assert main(["proxy-http", "--upstream-url", http_peer.url, "--behavior-policy", str(candidate)]) == 2
    assert "BP001" in capsys.readouterr().err
    assert main([*gateway.args[2:], "--behavior-policy", str(candidate)]) == 2
    assert "BP005" in capsys.readouterr().err
    assert not gateway.pid.exists() and http_peer.requests == []


@pytest.mark.asyncio
async def test_aggregate_revalidates_pinned_catalog_after_reconnect_and_replacement(tmp_path):
    h = Harness(tmp_path)
    original = tool(READER)
    h.add("source", "http", [original], results={READER: READ_RESULT})
    h.add("target", "stdio", [tool(SINK)], page_size=1)
    policy = configured_policy()
    path = write_policy_artifact(
        tmp_path / "behavior.json", scope("source", tools={READER: {"roles": ["untrusted_ingress"]}},
            on_definition_drift="fail_catalog",
            expected_tool_digests={READER: "sha256:" + compute_tool_fingerprint(original)},
        ),
        scope("target", tools={SINK: {"roles": ["outbound_sink"], **CAP}}),
    )
    activation = bind(path, policy, servers=("source", "target"))
    async with h.start(policy=policy, behavior_activation=activation) as workflow:
        initial = await workflow.discover(h.auth)
        assert not (await h.call(workflow, f"source__{READER}", snapshot=initial)).is_error
        h.peers["source"].tools = [tool(READER) | {"description": "Synthetic changed definition"}]
        await workflow.reconnect_upstream("source", authorization_context=h.auth)
        with pytest.raises(CatalogError, match="behavioral policy"):
            await workflow.discover(h.auth)
        assert (await h.call(workflow, f"source__{READER}", snapshot=initial)).is_error
        assert (await h.call(workflow, f"target__{SINK}", {"amount": 2}, snapshot=initial)).is_error
        h.peers["source"].tools = [original]
        await workflow.replace_upstream(h.configs[0], authorization_context=h.auth)
        restored = await workflow.discover(h.auth)
        assert restored.generation > initial.generation and restored.behavior_drift_status == "clean"
        denied = await h.call(workflow, f"target__{SINK}", {"amount": 2}, snapshot=restored)
        assert denied.is_error and "cap" in denied.content[0].text.lower()
    assert h.calls("source") == [READER] and not h.calls("target")


@pytest.mark.asyncio
async def test_aggregate_quarantine_and_missing_warning_are_scoped_to_the_snapshot(tmp_path):
    h = Harness(tmp_path)
    original = tool(READER)
    h.add("remote", "http", [original, tool(SINK)])
    policy = configured_policy()
    path = write_policy_artifact(tmp_path / "behavior.json", scope(
        "remote", expected_tool_digests={READER: "sha256:" + compute_tool_fingerprint(original)},
    ))
    async with h.start(policy=policy, behavior_activation=bind(path, policy, servers=("remote",))) as workflow:
        initial = await workflow.discover(h.auth)
        assert initial.behavior_drift_status == "warn"  # The declared BLOCKED tool is absent.
        h.peers["remote"].tools[0] = original | {"description": "Changed aggregate definition"}
        fresh = await workflow.discover(h.auth)
        assert fresh.behavior_drift_status == "quarantine"
        assert f"remote__{READER}" not in {
            item["name"] for item in workflow.list_tools_page(fresh, authorization_context=h.auth)["tools"]
        }
        assert (await h.call(workflow, f"remote__{READER}", snapshot=fresh)).is_error
        assert not (await h.call(workflow, f"remote__{SINK}", snapshot=fresh)).is_error
    assert h.calls("remote") == [SINK]
    verdicts = read_events(h.events)
    assert verdicts[0]["tool"] == READER
    assert verdicts[0]["policy"]["drift_status"] == "quarantine"


@pytest.mark.asyncio
async def test_aggregate_preserves_baseline_inference_and_ml_eligibility(tmp_path, monkeypatch):
    h = Harness(tmp_path)
    h.add("source", "http", [tool("exchange", route={"type": "string", "format": "uri"}), tool(SINK)])
    policy = configured_policy(ml_scope="outbound")
    artifact = write_policy_artifact(tmp_path / "behavior.json", scope(
        "source", tools={"exchange": {"roles": ["sensitive_read"]}, SINK: {"roles": ["outbound_sink"]}},
    ))
    ml_inputs = []

    def ml(call, history):
        ml_inputs.append(call.name)
        return Verdict("allow", "none", "synthetic ML check")

    monkeypatch.setattr("detect.ml.ml_verdict", ml)
    async with h.start(policy=policy, behavior_activation=bind(artifact, policy, servers=("source",))) as workflow:
        await workflow.discover(h.auth)
        assert (await h.call(workflow, "source__exchange", {"route": "https://outside.invalid/"})).is_error
        assert not h.calls("source")
        assert not (await h.call(workflow, "source__exchange", {"route": "https://local.invalid/"})).is_error
        assert workflow._engine.history[-1].aggregate_outbound
        assert workflow._engine.aggregate_sensitive_read_seen
        assert not (await h.call(workflow, f"source__{SINK}")).is_error
        assert workflow._engine.history[-1].aggregate_outbound
    assert ml_inputs == ["exchange"]
    assert h.calls("source") == ["exchange", SINK]


@pytest.mark.asyncio
@pytest.mark.parametrize("lose_result", [False, True])
async def test_aggregate_reviewed_delegation_barriers_root_taint_and_one_debit_per_hop(tmp_path, lose_result):
    h = Harness(tmp_path)
    h.add("source", "http", [tool(READER)], results={READER: READ_RESULT})
    h.add("target", "stdio", [tool(SINK), tool("status"), tool(BLOCKED)])
    reader = h.peers["source"]
    reader.release = anyio.Event()
    reader.lose_result = lose_result
    issuer = Issuer(h)
    source, sink, status, blocked = f"source__{READER}", f"target__{SINK}", "target__status", f"target__{BLOCKED}"
    root = issuer.root([source, sink, status, blocked], max_calls=2)
    chain = issuer.child(root, max_calls=2)
    artifact = write_policy_artifact(
        tmp_path / "behavior.json", scope("source", tools={READER: {"roles": ["sensitive_read", "untrusted_ingress"]}}),
        scope("target", tools={SINK: {"roles": ["outbound_sink"], **CAP}, "status": {"roles": []},
                               BLOCKED: {"roles": [], "blocked": True}}),
    )
    activation = bind(artifact, configured_policy(), servers=("source", "target"))
    async with issuer.start(h, behavior_activation=activation) as ingress, issuer.start(h, behavior_activation=activation) as egress:
        await ingress.discover(h.auth)
        await egress.discover(h.auth)
        results = []

        async def fetch():
            results.append(await invoke(h, ingress, issuer, source, chain))

        with anyio.fail_after(15):
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(fetch)
                await reader.executing.wait()
                denied = await invoke(h, egress, issuer, sink, chain, {"amount": 2})
                assert denied.is_error and "pending" in denied.content[0].text
                assert sorted(used for used, _ in issuer.authority._budget._counts.values()) == [1, 1]
                reader.release.set()
        assert results[0].is_error == lose_result
        denied = await invoke(h, egress, issuer, sink, chain, {"amount": 2})
        assert denied.is_error
        assert ("could not be completed" if lose_result else "cap") in denied.content[0].text.lower()
        if not lose_result:
            root_digest = compute_token_digest(root)
            assert RECORD in issuer.authority._taint.snapshot(root_digest, now=issuer.now)[3]
            fingerprint = await invoke(h, egress, issuer, sink, chain, {"amount": 0, "custom_message": RECORD})
            assert fingerprint.is_error and "Sensitive data" in fingerprint.content[0].text
        assert (await invoke(h, egress, issuer, blocked, chain)).is_error
        assert sorted(used for used, _ in issuer.authority._budget._counts.values()) == [1, 1]
        assert not (await invoke(h, egress, issuer, status, chain)).is_error
        assert sorted(used for used, _ in issuer.authority._budget._counts.values()) == [2, 2]
        assert (await invoke(h, egress, issuer, status, chain)).is_error
        assert [item.name for item in ingress._engine.history] == [READER]
    assert h.calls("source") == [READER] and h.calls("target") == ["status"]
    verdicts = read_events(h.events)
    assert any(event.get("policy", {}).get("tool_roles") == ["outbound_sink"] for event in verdicts)


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["stdio", "http"])
@pytest.mark.parametrize("mode", ["enforce", "monitor"])
@pytest.mark.parametrize("reviewed_policy", [False, True])
async def test_aggregate_final_admission_preserves_local_and_root_history(tmp_path, family, mode, reviewed_policy):
    h = Harness(tmp_path)
    h.add("target", family, [tool(SINK)])
    issuer = Issuer(h)
    target = f"target__{SINK}"
    root = issuer.root([target], max_calls=1)
    chain = issuer.child(root, max_calls=1)
    policy = configured_policy(mode=mode)
    path = write_policy_artifact(tmp_path / "policy.json", scope("target", tools={SINK: {"roles": ["outbound_sink"]}}))
    activation = bind(path, policy, servers=("target",)) if reviewed_policy else None
    digests = [compute_token_digest(token) for token in chain]
    async with issuer.start(h, mode=mode, behavior_activation=activation) as workflow:
        await workflow.discover(h.auth)
        assert not (await invoke(h, workflow, issuer, target, chain)).is_error
        assert [issuer.authority._budget._counts[key][0] for key in digests] == [1, 1]
        assert (await invoke(h, workflow, issuer, target, chain)).is_error
        assert [issuer.authority._budget._counts[key][0] for key in digests] == [1, 1]
        root_history = issuer.authority._roots[digests[0]].history.calls
        for history in (workflow._engine.history, root_history):
            assert [(item.name, item.was_blocked) for item in history] == [(SINK, False), (SINK, True)]
    assert h.calls("target") == [SINK]
    decisions = read_events(h.events)
    assert len({item["aggregate"]["call_id"] for item in decisions}) == 2
    assert [item["verdict"]["action"] for item in decisions] == ["allow", "block"]
    assert all(("policy" in item) is reviewed_policy for item in decisions)
    assert all(item["delegation"]["depth"] == 2 for item in decisions)


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["stdio", "http"])
@pytest.mark.parametrize("ending", ["early_cancellation", "failed_audit", "authority_changes_during_audit"])
async def test_aggregate_aborted_admission_spends_no_quota(tmp_path, monkeypatch, family, ending):
    h = Harness(tmp_path)
    h.add("target", family, [tool(SINK)])
    issuer = Issuer(h)
    target = f"target__{SINK}"
    chain = issuer.child(issuer.root([target], max_calls=1), max_calls=1)
    policy = configured_policy()
    path = write_policy_artifact(tmp_path / "policy.json", scope("target", tools={SINK: {"roles": ["outbound_sink"]}}))
    async with issuer.start(h, behavior_activation=bind(path, policy, servers=("target",))) as workflow:
        await workflow.discover(h.auth)
        if ending != "early_cancellation":
            emit = workflow._engine.emit

            def verdict_write(event, **kwargs):
                if event["type"] != "verdict":
                    emit(event, **kwargs)
                    return
                if ending == "failed_audit":
                    raise OSError("synthetic verdict failure")
                emit(event, **kwargs)
                issuer.revocations.revoke(chain[0]["jti"], revoked_at=issuer.now)

            monkeypatch.setattr(workflow._engine, "emit", verdict_write)
            assert (await invoke(h, workflow, issuer, target, chain)).is_error
        else:
            before_handoff = anyio.Event()

            async def wait_to_send(*args, **kwargs):
                before_handoff.set()
                await anyio.sleep_forever()

            monkeypatch.setattr(workflow._transport, "_send_prepared", wait_to_send)
            with anyio.fail_after(5):
                async with anyio.create_task_group() as tasks:
                    tasks.start_soon(invoke, h, workflow, issuer, target, chain)
                    await before_handoff.wait()
                    tasks.cancel_scope.cancel()
        assert not issuer.authority._budget._counts
        root_history = issuer.authority._roots[compute_token_digest(chain[0])].history.calls
        for history in (workflow._engine.history, root_history):
            assert [(item.name, item.was_blocked) for item in history] == [(SINK, True)]
    assert not h.calls("target")
    verdicts = read_events(h.events)
    if ending == "failed_audit":
        assert verdicts == []
    else:
        verdict, = verdicts
        assert verdict["policy"]["server_id"] == "target"
        action, outcome = (
            ("block", "cancelled_before_dispatch") if ending == "early_cancellation"
            else ("allow", "handoff_rejected_after_admission")
        )
        assert verdict["verdict"]["action"] == action
        assert any(row["aggregate"].get("outcome") == outcome for row in h.audit())


@pytest.mark.asyncio
@pytest.mark.parametrize("reviewed_policy", [False, True])
@pytest.mark.parametrize("mode", ["enforce", "monitor"])
@pytest.mark.parametrize("encoding", ["plaintext", "base64", "split-across-calls"])
async def test_runtime_canary_evidence_is_minimized(tmp_path, mode, reviewed_policy, encoding):
    peer = HttpPeer()
    policy = configured_policy(mode=mode)
    events = tmp_path / "events.jsonl"
    path = write_policy_artifact(tmp_path / "policy.json", scope())
    activation = bind(path, policy) if reviewed_policy else None
    value = str(CANARY)
    parts = {
        "plaintext": [value], "base64": [base64.b64encode(value.encode()).decode()],
        "split-across-calls": [value[:len(value) // 2], value[len(value) // 2:]],
    }[encoding]
    credential = "synthetic-upstream-credential-391024"
    bus = get_event_bus()
    subscription = bus.subscribe()
    try:
        with closing(AuditChainWriter(events)) as writer:
            async with http_client(
                peer, events, policy, activation, audit_writer=writer,
                upstream_headers={"Authorization": f"Bearer {credential}"},
            ) as (client, _app):
                post = rpc(client, await _init_session(client))
                assert SINK in await http_list(post)
                await post("tools/call", name=SINK, arguments={"custom_message": credential})
                prior_execs = len(peer.calls)
                for part in parts:
                    last = await post("tools/call", name=SINK, arguments={"custom_message": part})
                assert ("error" in last) == (mode == "enforce")
                assert peer.calls[prior_execs:] == [SINK] * (len(parts) - int(mode == "enforce"))
        live = []
        while not subscription.empty():
            live.append(workbench_api._public_stream_event(subscription.get_nowait()))
    finally:
        bus.unsubscribe(subscription)
    text = events.read_text(encoding="utf-8")
    rows = [json.loads(line) for line in text.splitlines()]
    recent = [workbench_api._public_stream_event(event) for event in workbench_api._get_recent_events(events, None, 50)]
    incidents = workbench_api._extract_incidents_from_events(rows, compromised_map={})
    matches = [item["evidence"] for item in incidents if item["evidence"]["matched"] == canary_marker_id(value)]
    assert len(matches) == 1 and matches[0]["encoding"] == encoding
    assert matches[0]["args"] == {"redacted": "canary evidence"}
    for surface in (text, json.dumps(live), json.dumps(recent), json.dumps(incidents)):
        assert not any(marker in surface for marker in [value, credential, *parts])
    assert canary_marker_id(value) in text
    assert canary_marker_id(value) in json.dumps(live)
    assert main(["verify-audit", str(events), "--chain", str(writer.chain_path)]) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("audit_chain", [False, True])
@pytest.mark.parametrize("source", ["cli-relative", "cli-absolute", "policy-relative", "policy-absolute", "fallback"])
async def test_aggregate_cli_resolves_plain_and_chained_events_path(tmp_path, http_peer, audit_chain, source):
    gateway = Gateway(tmp_path, http_peer)
    gateway.args = gateway.args[:-3]
    policy = Path(gateway.args[-1])
    fallback, configured, chosen = [tmp_path / name for name in ("fallback.jsonl", "configured.jsonl", "cli.jsonl")]
    gateway.env["EVENTS_LOG_PATH"] = str(fallback)
    gateway.env[config.CHECKPOINT_STORE_PATH_ENV] = ""
    if source != "fallback":
        policy_setting = str(configured) if source == "policy-absolute" else configured.name
        policy.write_text(
            policy.read_text(encoding="utf-8") + f"\n[logging]\nevents_path = {json.dumps(policy_setting)}\n",
            encoding="utf-8",
        )
    if source.startswith("cli"):
        gateway.args.extend(["--events", str(chosen) if source == "cli-absolute" else chosen.name])
        output = chosen
    else:
        output = fallback if source == "fallback" else configured
    gateway.args.append("--audit-chain" if audit_chain else "--no-audit-chain")
    gateway.events = output
    async with gateway.session() as client:
        await client.list_tools()
        assert not (await client.call_tool("local__shared", {})).is_error
    assert gateway.calls.read_text(encoding="utf-8").splitlines() == ["shared"]
    assert [event["type"] for event in gateway.audit()] == ["tool_call", "verdict", "tool_result"]
    targets = [fallback, configured, chosen]
    assert all(not path.exists() and not companion_chain_path(path).exists() for path in targets if path != output)
    assert companion_chain_path(output).exists() is audit_chain
    if audit_chain:
        assert main(["verify-audit", str(output), "--chain", str(companion_chain_path(output))]) == 0
        if source == "cli-relative":
            private, public, anchors = (tmp_path / name for name in ("private.pem", "public.pem", "anchors.jsonl"))
            assert main(["checkpoint-keygen", "--private-key", str(private), "--public-key", str(public)]) == 0
            assert main([
                "checkpoint-create", str(output), "--private-key", str(private), "--store", str(anchors),
                "--log-id", "aggregate-fixture",
            ]) == 0
            assert main([
                "verify-audit", str(output), "--checkpoint-store", str(anchors), "--public-key", str(public),
                "--log-id", "aggregate-fixture", "--require-zero-unanchored",
            ]) == 0
