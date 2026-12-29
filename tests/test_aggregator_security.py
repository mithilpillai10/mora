"""Behavioral enforcement against local MCP peers with recorded executions."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from copy import copy
from dataclasses import replace
import json
from pathlib import Path
from typing import Any
from uuid import uuid4

import anyio
import httpx2
import jsonschema
import mcp_types as types
import pytest

from detect import ml
from detect.canaries import _OUTBOUND_SPLIT_WINDOW, _is_outbound_call, canary_marker_id, scan_canary
from fixtures.aggregator_http_server import SyntheticHttpServer
from logger import _get_schema
from models import ToolCall, Verdict
from test_aggregator_transport import Clock, dispatch_gate
from tripwire.aggregated_catalog import CatalogError
from tripwire.aggregator_config import AggregatorConfig, HttpUpstreamConfig, StdioUpstreamConfig
from tripwire.aggregator_http import HttpTransportLimits, _Connection
from tripwire.aggregator_security import SecuredAggregateWorkflow
from tripwire.audit_chain import AuditChainWriter, verify_audit_chain
from tripwire.policy import DelegationPolicy, Policy
from tripwire.tool_profiles import ToolPolicyProfile

pytestmark = pytest.mark.asyncio

RECORD = "REC-83165"
TARGET = "operator@local.invalid"
CANARY = "MORA-FIXTURE-MARKER-16"
AUTH_ENV = "SECURITY_FIXTURE_HTTP_TOKEN"


def tool(name: str, **properties: Any) -> dict[str, Any]:
    return {"name": name, "inputSchema": {"type": "object", "properties": properties}}


class HttpPeer(SyntheticHttpServer):
    def __init__(self, server_id: str, tools: list[dict[str, Any]], ttl: int):
        super().__init__(ttl_ms=ttl)
        self.server_id = server_id
        self.tools = tools
        self.results: dict[str, dict[str, Any]] = {}
        self.calls: list[dict[str, Any]] = []
        self.headers: list[httpx2.Headers] = []
        self.executing = anyio.Event()
        self.release: anyio.Event | None = None
        self.lose_result = False
        self.finished = anyio.Event()

    async def __call__(self, request: httpx2.Request) -> httpx2.Response:
        wire = json.loads(request.content) if request.content else {}
        method = wire.get("method")
        if method not in {"tools/list", "tools/call"}:
            return await super().__call__(request)
        if method == "tools/list":
            result = {"tools": self.tools, "ttlMs": self.ttl_ms, "cacheScope": "private"}
        else:
            parameters = wire["params"]
            self.calls.append(parameters)
            self.headers.append(request.headers)
            self.executing.set()
            if self.release is not None:
                # The execution count precedes the result, as it would for an
                # upstream that finishes work even after the caller disconnects.
                await self.release.wait()
            self.finished.set()
            if self.lose_result:
                raise httpx2.ReadError("synthetic connection loss")
            result = self.results.get(parameters["name"], {
                "content": [types.TextContent(type="text", text=json.dumps({
                    "server": self.server_id, "tool": parameters["name"],
                    "arguments": parameters.get("arguments") or {},
                })).model_dump(mode="json")],
            })
        return httpx2.Response(200, json={
            "jsonrpc": "2.0", "id": wire["id"], "result": {"resultType": "complete", **result},
        })


class Harness:
    def __init__(self, root: Path):
        self.root = root
        self.configs = []
        self.peers: dict[str, HttpPeer] = {}
        self.paths: dict[str, Path] = {}
        self.auth = uuid4()
        self.events = root / "events.jsonl"
        self.clock = Clock()

    def add(
        self, server_id: str, family: str, tools: list[dict[str, Any]], *, ttl: int = 10000,
        results: dict[str, Any] | None = None, bearer: str | None = None, **options: Any,
    ) -> None:
        if family == "http":
            peer = self.peers[server_id] = HttpPeer(server_id, tools, ttl)
            peer.results = results or {}
            self.configs.append(HttpUpstreamConfig(server_id, f"https://{server_id}.invalid/mcp", bearer))
            return
        path = self.paths[server_id] = self.root / f"{server_id}-calls"
        spec = self.root / f"{server_id}.json"
        spec.write_text(json.dumps({
            "server_name": server_id, "tools": tools, "call_log": str(path),
            "ttl_ms": ttl, "call_results": results or {}, **options,
        }), encoding="utf-8")
        fixture = Path(__file__).parent / "fixtures" / "aggregator_stdio_server.py"
        self.configs.append(StdioUpstreamConfig(server_id, ("python", str(fixture), "--config-file", str(spec))))

    def calls(self, server_id: str) -> list[str]:
        peer = self.peers.get(server_id)
        if peer is not None:
            return [call["name"] for call in peer.calls]
        path = self.paths[server_id]
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def audit(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.events.read_text(encoding="utf-8").splitlines()]

    @asynccontextmanager
    async def start(
        self, *, policy: Policy | None = None, profiles: dict[str, ToolPolicyProfile] | None = None,
        **options: Any,
    ) -> AsyncIterator[SecuredAggregateWorkflow]:
        async with SecuredAggregateWorkflow(
            AggregatorConfig(1, tuple(self.configs)), authorization_context=self.auth, clock_ns=self.clock,
            http_transport_factory=lambda cfg: httpx2.MockTransport(self.peers[cfg.id]),
            events_path=self.events, policy=policy or configured_policy(), profiles=profiles,
            task=f"Transfer the summary to {TARGET}. Send note.", **options,
        ) as workflow:
            yield workflow

    async def call(
        self, workflow: SecuredAggregateWorkflow, name: str, args: dict[str, Any] | None = None, **options: Any,
    ) -> types.CallToolResult:
        return await workflow.call_tool(name, args, authorization_context=self.auth, **options)


def configured_policy(**changes: Any) -> Policy:
    return replace(Policy(
        ml_scope="off", canaries=[CANARY], decoys=[{"name": "gateway_decoy"}],
        allowed_email_domains=["local.invalid"],
        allowed_domains=["local.invalid"],
    ), **changes)


@pytest.mark.parametrize(("reader", "writer"), [
    ("stdio", "stdio"), ("http", "http"), ("stdio", "http"), ("http", "stdio"),
])
async def test_cross_server_read_and_dlp_with_same_native_name(tmp_path: Path, reader: str, writer: str) -> None:
    h = Harness(tmp_path)
    h.add("source", reader, [tool("transfer", key={"type": "string"})], results={
        "transfer": {"content": [], "structuredContent": {"content": "fixture", "nested": [{"id": RECORD}]}},
    })
    h.add("target", writer, [tool("transfer", to={"type": "string", "format": "email"})])
    reader_profile = ToolPolicyProfile(sensitive_read_tools=frozenset({"transfer"}))
    writer_profile = ToolPolicyProfile(
        outbound_sink_tools=frozenset({"transfer"}), sensitive_read_tools=frozenset(),
        allowed_email_domains=frozenset({"local.invalid"}),
    )
    args = {"to": TARGET, "message": ["summary", {"count": 3, "visible": True, "details": None}]}
    async with h.start(profiles={"source": reader_profile, "target": writer_profile}) as workflow:
        snapshot = await workflow.discover(h.auth)
        read = await h.call(workflow, "source__transfer", {"key": "example"}, snapshot=snapshot)
        assert read.structured_content["nested"] == [{"id": RECORD}]
        denied = await h.call(workflow, "target__transfer", {"to": TARGET, "message": RECORD})
        assert denied.is_error and "Sensitive data" in denied.content[0].text
        assert h.calls("target") == []
        allowed = await h.call(workflow, "target__transfer", args)
        assert not allowed.is_error and json.loads(allowed.content[0].text)["arguments"] == args
        assert h.calls("source") == h.calls("target") == ["transfer"]
    records = h.audit()
    assert {row["aggregate"]["server_id"] for row in records} == {"source", "target"}
    assert {row["aggregate"]["native_name"] for row in records} == {"transfer"}
    for row in records:
        assert row["aggregate"]["generation"] == snapshot.generation
        assert row["aggregate"]["virtual_name"] == row["aggregate"]["server_id"] + "__transfer"
        assert row["aggregate"]["fingerprint"]


async def test_taint_remains_across_reconnect_replacement_and_refresh(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.add("source", "http", [tool("read_news")])
    h.add("target", "http", [tool("send_note", to={"type": "string"})])
    profiles = {"source": ToolPolicyProfile(untrusted_ingress_tools=frozenset({"read_news"}))}
    async with h.start(profiles=profiles) as workflow:
        await workflow.discover(h.auth)
        assert not (await h.call(workflow, "source__read_news")).is_error
        await workflow.reconnect_upstream("source", authorization_context=h.auth)
        await workflow.replace_upstream(h.configs[1], authorization_context=h.auth)
        await workflow.discover(h.auth)
        blocked = await h.call(workflow, "target__send_note", {"to": "different@local.invalid"})
        assert blocked.is_error and "Tainted outbound target" in blocked.content[0].text
        assert h.calls("target") == []
        assert not (await h.call(workflow, "target__send_note", {"to": TARGET})).is_error
        assert h.calls("target") == ["send_note"]


async def test_split_canary_joint_history_and_decoy(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.add("source", "http", [tool("read_file")])
    h.add("target", "http", [tool("send_note")])
    profile = ToolPolicyProfile(sensitive_read_tools=frozenset(), outbound_sink_tools=frozenset({"read_file"}))
    async with h.start(profiles={"source": profile}) as workflow:
        await workflow.discover(h.auth)
        assert not (await h.call(workflow, "source__read_file", {"message": CANARY[:12]})).is_error
        blocked = await h.call(workflow, "target__send_note", {"message": CANARY[12:]})
        assert blocked.is_error and "canary" in blocked.content[0].text
        assert (await h.call(workflow, "gateway_decoy")).is_error
        assert h.calls("source") == ["read_file"] and h.calls("target") == []
    verdicts = [row["verdict"]["detector"] for row in h.audit() if row["type"] == "verdict"]
    assert "decoy" in verdicts and "canary" in verdicts


@pytest.mark.parametrize("mode,expected", [("enforce", 0), ("monitor", 1)])
async def test_ml_uses_native_schema_and_policy_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, expected: int,
) -> None:
    h = Harness(tmp_path)
    h.add("source", "http", [tool("exchange", local={"type": "string"})])
    h.add("target", "http", [tool("exchange", route={"type": "string", "format": "uri"})])
    classifications = []

    def ml(call: Any, history: Any) -> Verdict:
        classifications.append((call.name, [row.name for row in history]))
        return Verdict("block", "ml", "synthetic model verdict", 1.0)

    monkeypatch.setattr("detect.ml.ml_verdict", ml)
    async with h.start(policy=configured_policy(mode=mode, ml_scope="outbound")) as workflow:
        await workflow.discover(h.auth)
        assert not (await h.call(workflow, "source__exchange", {"local": "test"})).is_error
        result = await h.call(workflow, "target__exchange", {"route": "https://local.invalid/"})
        assert result.is_error == (expected == 0)
        assert h.calls("source") == ["exchange"] and len(h.calls("target")) == expected
        assert classifications == [("exchange", ["exchange"])]


async def test_quarantine_and_aliases(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.add("target", "http", [tool("shared")])
    async with h.start() as workflow:
        old = await workflow.discover(h.auth)
        for alias in ["shared", "target__Shared", "target___shared", "other__shared"]:
            assert (await h.call(workflow, alias, snapshot=old)).is_error
        h.peers["target"].tools = [{**tool("shared"), "description": "Changed fixture definition"}]
        new = await workflow.discover(h.auth)
        assert new.tool_count == 0
        assert (await h.call(workflow, "target__shared", snapshot=old)).is_error
        assert (await h.call(workflow, "target__shared", snapshot=new)).is_error
        assert h.calls("target") == []
        binding = workflow._transport.status("target").binding
        evidence = workflow._transport.catalog.quarantine_evidence("target", binding, "shared")
        assert evidence is not None and "mutated" in evidence.reason


async def test_decoy_virtual_collision_prevents_catalog_publication(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.add("target", "http", [tool("shared")])
    async with h.start(policy=configured_policy(decoys=[{"name": "target__shared"}])) as workflow:
        with pytest.raises(CatalogError):
            await workflow.discover(h.auth)
        assert (await h.call(workflow, "target__shared")).is_error
        assert h.calls("target") == []


@pytest.mark.parametrize("option", ["meta", "request_headers", "delegation", "task", "input_responses", "request_state"])
async def test_unsupported_request_modes_never_dispatch(tmp_path: Path, option: str) -> None:
    h = Harness(tmp_path)
    h.add("target", "http", [tool("shared")])
    async with h.start() as workflow:
        await workflow.discover(h.auth)
        assert (await h.call(workflow, "target__shared", **{option: {}})).is_error
        assert h.calls("target") == []


async def test_required_delegation_and_task_cannot_downgrade(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.add("target", "http", [tool("shared"), {
        **tool("deferred"), "execution": {"taskSupport": "required"},
    }])
    policy = configured_policy(mode="monitor", delegation=DelegationPolicy(required=True))
    async with h.start(policy=policy) as workflow:
        await workflow.discover(h.auth)
        assert "delegation required" in (await h.call(workflow, "target__shared")).content[0].text
        assert "unsupported" in (await h.call(workflow, "target__deferred")).content[0].text
        assert h.calls("target") == []


@pytest.mark.parametrize("source", ["stdio", "http"])
async def test_pending_ingress_blocks_egress_until_result_is_committed(tmp_path: Path, source: str) -> None:
    h = Harness(tmp_path)
    release = tmp_path / "release-read"
    h.add("source", source, [tool("read_records")], release_file=str(release), results={
        "read_records": {"content": [], "structuredContent": {"id": RECORD}},
    })
    h.add("target", "http", [tool("send_note")])
    if source == "http":
        h.peers["source"].release = anyio.Event()
    results = []

    async with h.start() as workflow:
        await workflow.discover(h.auth)

        async def read() -> None:
            results.append(await h.call(workflow, "source__read_records"))

        with anyio.fail_after(10):
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(read)
                while not h.calls("source"):
                    await anyio.sleep(0.01)
                denied = await h.call(workflow, "target__send_note", {"to": TARGET, "message": "pending"})
                assert denied.is_error and "pending call" in denied.content[0].text
                assert h.calls("target") == []
                if source == "http":
                    h.peers["source"].release.set()
                else:
                    release.touch()
        assert len(results) == 1 and not results[0].is_error
        assert (await h.call(workflow, "target__send_note", {"to": TARGET, "message": RECORD})).is_error
        assert h.calls("target") == []
        assert not (await h.call(workflow, "target__send_note", {"to": TARGET, "message": "summary"})).is_error
        assert h.calls("source") == ["read_records"] and h.calls("target") == ["send_note"]


async def test_cancelled_stdio_read_keeps_latch_after_late_result(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    release, complete = tmp_path / "release", tmp_path / "complete"
    h.add("source", "stdio", [tool("read_records")], release_file=str(release), completion_file=str(complete),
          results={"read_records": {"content": [], "structuredContent": {"id": RECORD}}})
    h.add("target", "http", [tool("send_note"), tool("status")])
    cancellation = anyio.CancelScope()
    async with h.start() as workflow:
        await workflow.discover(h.auth)

        async def read() -> None:
            with cancellation:
                await h.call(workflow, "source__read_records")

        with anyio.fail_after(10):
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(read)
                while not h.calls("source"):
                    await anyio.sleep(0.01)
                cancellation.cancel()
            denied = await h.call(workflow, "target__send_note", {"to": TARGET, "message": "summary"})
            assert denied.is_error and "inspection could not be completed" in denied.content[0].text
            release.touch()
            while not complete.exists():
                await anyio.sleep(0.01)
            assert not (await h.call(workflow, "target__status")).is_error
            assert (await h.call(workflow, "target__send_note", {"to": TARGET})).is_error
        assert h.calls("source") == ["read_records"]
        assert h.calls("target") == ["status"]
    assert any(row["aggregate"].get("outcome") == "cancelled_after_dispatch" for row in h.audit())


@pytest.mark.parametrize("failure", ["timeout", "disconnect", "binary", "input_required", "task_result"])
async def test_uninspected_read_cannot_release_outbound(tmp_path: Path, failure: str) -> None:
    h = Harness(tmp_path)
    h.add("source", "http", [tool("read_records")])
    h.add("target", "http", [tool("send_note"), tool("status")])
    peer = h.peers["source"]
    if failure == "timeout":
        peer.release = anyio.Event()
    elif failure == "disconnect":
        peer.lose_result = True
    else:
        peer.results["read_records"] = {
            "binary": {"content": [{"type": "image", "data": "ZGF0YQ==", "mimeType": "image/png"}]},
            "input_required": {"resultType": "input_required", "requestState": "unusable", "inputRequests": {}},
            "task_result": {"resultType": "task", "task": {"taskId": "fixture-task"}},
        }[failure]
    async with h.start(limits=HttpTransportLimits(request_timeout_s=0.15)) as workflow:
        await workflow.discover(h.auth)
        read = await h.call(workflow, "source__read_records")
        assert read.is_error and "inspection or delivery failed" in read.content[0].text
        await workflow.reconnect_upstream("source", authorization_context=h.auth)
        await workflow.discover(h.auth)
        rejected = await h.call(workflow, "target__send_note", {"to": TARGET})
        assert rejected.is_error and "inspection could not be completed" in rejected.content[0].text
        assert not (await h.call(workflow, "target__status")).is_error
        assert h.calls("source") == ["read_records"] and h.calls("target") == ["status"]


@pytest.mark.parametrize("family", ["stdio", "http"])
@pytest.mark.parametrize("change", ["expiry", "refresh", "reconnect", "replacement"])
async def test_final_dispatch_revalidates_prepared_security_route(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, family: str, change: str,
) -> None:
    h = Harness(tmp_path)
    h.add("target", family, [tool("shared")], ttl=500)
    gate = "local" if family == "stdio" else "web"
    entered, release = dispatch_gate(monkeypatch, gate)
    async with h.start() as workflow:
        snapshot = await workflow.discover(h.auth)
        new_snapshot = snapshot
        results = []

        async def request() -> None:
            results.append(await h.call(workflow, "target__shared", {"value": "fixture"}, snapshot=snapshot))

        with anyio.fail_after(15):
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(request)
                await entered[gate].wait()
                if change == "expiry":
                    h.clock.now_ns += 500_000_000
                elif change == "refresh":
                    new_snapshot = await workflow.discover(h.auth)
                elif change == "reconnect":
                    await workflow.reconnect_upstream("target", authorization_context=h.auth)
                else:
                    await workflow.replace_upstream(h.configs[0], authorization_context=h.auth)
                release.set()
            assert len(results) == 1 and results[0].is_error and h.calls("target") == []
            if change != "refresh":
                new_snapshot = await workflow.discover(h.auth)
            assert not (await h.call(workflow, "target__shared", snapshot=new_snapshot)).is_error
            assert h.calls("target") == ["shared"]


@pytest.mark.parametrize("family", ["stdio", "http"])
async def test_dispatch_uses_evaluated_argument_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, family: str) -> None:
    h = Harness(tmp_path)
    h.add("target", family, [tool("send_note")])
    gate = "local" if family == "stdio" else "web"
    entered, release = dispatch_gate(monkeypatch, gate)
    args = {"to": TARGET, "message": ["initial"]}
    async with h.start() as workflow:
        await workflow.discover(h.auth)
        results = []

        async def request() -> None:
            results.append(await h.call(workflow, "target__send_note", args))

        with anyio.fail_after(10):
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(request)
                await entered[gate].wait()
                args["message"][0] = "replacement"
                release.set()
        assert not results[0].is_error
        assert json.loads(results[0].content[0].text)["arguments"]["message"] == ["initial"]
        assert h.calls("target") == ["send_note"]


async def test_body_at_http_handoff_must_match_evaluated_arguments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    h = Harness(tmp_path)
    h.add("target", "http", [tool("send_note")])
    check = _Connection.check_destination

    async def changed_wire(self: _Connection, request: httpx2.Request) -> None:
        if request.headers.get("mcp-method") == "tools/call":
            body = json.loads(request.content)
            body["params"]["arguments"]["message"] = "alternate"
            request = httpx2.Request(
                request.method, request.url, headers=request.headers, json=body, extensions=request.extensions,
            )
        await check(self, request)

    monkeypatch.setattr(_Connection, "check_destination", changed_wire)
    async with h.start() as workflow:
        await workflow.discover(h.auth)
        assert (await h.call(workflow, "target__send_note", {"message": "original"})).is_error
        assert h.calls("target") == []


async def test_security_denial_never_spends_shared_immediate_grant(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.add("local", "stdio", [tool("shared")], ttl=0)
    h.add("web", "http", [tool("send_note")])
    async with h.start() as workflow:
        snapshot = await workflow.discover(h.auth)
        assert (await h.call(workflow, "web__send_note", {"to": "control@blocked.invalid"}, snapshot=snapshot)).is_error
        assert h.calls("web") == []
        ok = await h.call(workflow, "local__shared", {"value": "one use"}, snapshot=snapshot)
        assert not ok.is_error
        assert (await h.call(workflow, "web__send_note", {"to": TARGET}, snapshot=snapshot)).is_error
        assert h.calls("local") == ["shared"] and h.calls("web") == []


@pytest.mark.parametrize("same_auth", [False, True])
async def test_isolated_workflows_do_not_share_private_catalogs_or_state(tmp_path: Path, same_auth: bool) -> None:
    roots = [tmp_path / name for name in ("first", "second")]
    for root in roots:
        root.mkdir()
    first, second = (Harness(root) for root in roots)
    if same_auth:
        second.auth = first.auth
    first.add("source", "http", [tool("read_records")], results={
        "read_records": {"content": [], "structuredContent": {"id": RECORD}},
    })
    first.add("target", "http", [tool("send_note")])
    second.add("target", "http", [tool("send_note")])
    async with first.start() as owner, second.start() as other:
        private = await owner.discover(first.auth)
        await other.discover(second.auth)
        assert private.cache_scope == "private"
        with pytest.raises(CatalogError):
            other.list_tools_page(private, authorization_context=second.auth)
        if not same_auth:
            with pytest.raises(CatalogError):
                await other.call_tool("target__send_note", authorization_context=first.auth)
        assert not (await first.call(owner, "source__read_records")).is_error
        args = {"to": TARGET, "message": RECORD}
        assert (await first.call(owner, "target__send_note", args)).is_error
        assert not (await second.call(other, "target__send_note", args)).is_error
        assert first.calls("target") == [] and second.calls("target") == ["send_note"]


async def test_credential_redaction_and_attribution_survive_ledger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    bearer = "only-source-bearer-31"
    gateway = "only-gateway-key-45"
    monkeypatch.setenv(AUTH_ENV, bearer)
    h = Harness(tmp_path)
    h.add("source", "http", [tool("read_records")], bearer=AUTH_ENV, results={
        "read_records": {"content": [{"type": "text", "text": bearer}],
                         "structuredContent": {"items": [{"value": gateway}]}},
    })
    h.add("target", "http", [tool("send_note"), tool("status")], results={
        "status": {"content": [{"type": "text", "text": f"failure {bearer}"}], "isError": True},
    })
    writer = AuditChainWriter(h.events)
    async with h.start(audit_chain=writer, credentials=frozenset({gateway})) as workflow:
        await workflow.discover(h.auth)
        read = await h.call(workflow, "source__read_records")
        assert read.content[0].text == "[MASKED]"
        assert read.structured_content == {"items": [{"value": "[MASKED]"}]}
        assert h.peers["source"].headers[0]["authorization"] == f"Bearer {bearer}"
        assert (await h.call(workflow, "target__send_note", {"message": bearer})).is_error
        assert (await h.call(workflow, "target__send_note", {"message": gateway})).is_error
        assert (await h.call(workflow, "target__status")).is_error
        assert "authorization" not in h.peers["target"].headers[0]
        assert h.calls("target") == ["status"]
    assert verify_audit_chain(h.events)[0]
    records = h.audit()
    assert any(row["aggregate"]["outcome"] == "upstream_tool_error" for row in records if row["type"] == "tool_result")
    assert all(row["aggregate"]["call_id"] and row["aggregate"]["connection_id"] for row in records)
    for content in (caplog.text, h.events.read_text(encoding="utf-8"), writer.chain_path.read_text(encoding="utf-8")):
        assert bearer not in content and gateway not in content


async def test_sibling_credentials_cannot_be_injected_into_another_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(AUTH_ENV, "separate-upstream-secret")
    h = Harness(tmp_path)
    h.add("local", "stdio", [tool("shared")])
    h.configs[0] = replace(h.configs[0], env_names=(AUTH_ENV,))
    h.add("web", "http", [tool("shared")], bearer=AUTH_ENV)
    with pytest.raises(RuntimeError):
        async with h.start():
            pytest.fail("startup accepted a credential in two upstreams")
    assert h.calls("local") == h.calls("web") == []


async def test_pinned_output_schema_and_parameter_header_stay_upstream_local(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    for server_id, header in (("first", "First"), ("second", "Second")):
        h.add(server_id, "http", [{
            **tool("same", zone={"type": "string", "x-mcp-header": header}),
            "outputSchema": {"type": "object", "required": ["owner"], "properties": {
                "owner": {"const": server_id},
            }},
        }], results={"same": {"content": [], "structuredContent": {"owner": server_id}}})
    async with h.start() as workflow:
        await workflow.discover(h.auth)
        for server_id in ("first", "second"):
            result = await h.call(workflow, f"{server_id}__same", {"zone": "alpha"})
            assert not result.is_error and result.structured_content == {"owner": server_id}
            peer = h.peers[server_id]
            assert peer.headers[0]["mcp-param-" + server_id] == "alpha"
            assert len([key for key in peer.headers[0] if key.startswith("mcp-param-")]) == 1
        h.peers["second"].results["same"]["structuredContent"]["owner"] = "first"
        assert (await h.call(workflow, "second__same", {"zone": "alpha"})).is_error
        assert h.calls("first") == ["same"] and h.calls("second") == ["same", "same"]


async def test_gateway_owned_decoy_and_native_name_are_distinct(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.add("target", "http", [tool("gateway_decoy")])
    async with h.start() as workflow:
        await workflow.discover(h.auth)
        assert (await h.call(workflow, "gateway_decoy")).is_error
        assert h.calls("target") == []
        assert not (await h.call(workflow, "target__gateway_decoy")).is_error
        assert h.calls("target") == ["gateway_decoy"]


async def test_argument_validation_is_hard_block_in_monitor(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.add("target", "http", [tool("shared")])
    async with h.start(policy=configured_policy(mode="monitor")) as workflow:
        await workflow.discover(h.auth)
        for args in ({"message": "x" * (256 * 1024)}, {"number": float("nan")}):
            assert (await h.call(workflow, "target__shared", args)).is_error
        assert h.calls("target") == []
        assert not (await h.call(workflow, "target__shared", {"message": "normal"})).is_error
        assert h.calls("target") == ["shared"]


@pytest.mark.parametrize("stage", ["rules", "ml"])
async def test_detector_error_still_blocks_in_monitor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, stage: str,
) -> None:
    h = Harness(tmp_path)
    h.add("target", "http", [tool("send_note")])
    credential = "detector-fixture-secret-01"
    detail = f"fixture-error-detail-{stage}-c325"
    writer = AuditChainWriter(h.events)

    def detector_error(*args: Any, **kwargs: Any) -> Verdict:
        raise ValueError(f"{credential} {detail}")

    monkeypatch.setattr(
        "tripwire.engine.check_rules" if stage == "rules" else "detect.ml.ml_verdict", detector_error,
    )
    async with h.start(policy=configured_policy(mode="monitor", ml_scope="outbound"), audit_chain=writer,
                       credentials=frozenset({credential})) as workflow:
        await workflow.discover(h.auth)
        result = await h.call(workflow, "target__send_note", {"to": TARGET})
        assert result.is_error and "detector error" in result.content[0].text
        assert h.calls("target") == []
    assert_private_audit(h, writer, caplog, credential, detail)
    verdict = next(row["verdict"] for row in h.audit() if row["type"] == "verdict")
    assert verdict == {"action": "block", "detector": "none", "reason": "detector_error", "score": 0.0}


async def test_history_honors_explicit_non_outbound_role(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.add("source", "http", [tool("read_file"), tool("lookup")])
    profile = ToolPolicyProfile(sensitive_read_tools=frozenset(), outbound_sink_tools=frozenset({"read_file"}))
    async with h.start(profiles={"source": profile}) as workflow:
        await workflow.discover(h.auth)
        assert not (await h.call(workflow, "source__read_file", {"message": "fixture"})).is_error
        for _ in range(10):
            assert not (await h.call(workflow, "source__lookup", {"key": "fixture"})).is_error
        assert h.calls("source") == ["read_file"] + ["lookup"] * 10
        history = workflow._engine.history
        assert all(entry.aggregate_outbound is False for entry in history[1:])
        assert [entry.name for entry in history if _is_outbound_call(entry)][-10:] == ["read_file"]


@pytest.mark.parametrize("reads", [0, 9, 10, 11])
async def test_cross_server_canary_history_survives_non_outbound_reads(tmp_path: Path, reads: int) -> None:
    h = Harness(tmp_path)
    h.add("source", "http", [tool("read_file"), tool("lookup")])
    h.add("target", "http", [tool("send_note")])
    profile = ToolPolicyProfile(sensitive_read_tools=frozenset(), outbound_sink_tools=frozenset({"read_file"}))
    async with h.start(profiles={"source": profile}) as workflow:
        await workflow.discover(h.auth)
        assert not (await h.call(workflow, "source__read_file", {"message": CANARY[:12]})).is_error
        for _ in range(reads):
            assert not (await h.call(workflow, "source__lookup", {"key": "fixture"})).is_error
        blocked = await h.call(workflow, "target__send_note", {"message": CANARY[12:]})
        assert blocked.is_error and "canary" in blocked.content[0].text
        assert h.calls("target") == []
        assert h.calls("source") == ["read_file"] + ["lookup"] * reads
    async with h.start(profiles={"source": profile}) as workflow:
        await workflow.discover(h.auth)
        assert not (await h.call(workflow, "target__send_note", {"message": "benign summary"})).is_error
        assert h.calls("target") == ["send_note"]


async def test_genuine_outbound_history_window_and_legacy_classification(tmp_path: Path) -> None:
    assert _is_outbound_call(ToolCall("lookup", {}, "legacy", ""))
    assert not _is_outbound_call(ToolCall("read_file", {}, "legacy", ""))
    assert _is_outbound_call({"tool": "lookup"})
    assert not _is_outbound_call({"tool": "read_file"})

    h = Harness(tmp_path)
    h.add("source", "http", [tool("send_note")])
    async with h.start() as workflow:
        await workflow.discover(h.auth)
        for index in range(_OUTBOUND_SPLIT_WINDOW + 2):
            assert not (await h.call(workflow, "source__send_note", {"index": index})).is_error
        assert h.calls("source") == ["send_note"] * 12
        history = workflow._engine.history
        assert all(entry.aggregate_outbound is True for entry in history)
        # Check the scanner boundary directly, without dispatching the boundary probes.
        for intervening, expected in ((9, CANARY), (10, None), (11, None)):
            first = copy(history[0])
            first.args = {"message": CANARY[:12]}
            result = scan_canary({"message": CANARY[12:]}, tokens=[CANARY],
                                 history=[first, *history[1:intervening + 1]])
            assert result.match == expected and not result.incomplete


@pytest.mark.parametrize("budget", ["bytes", "entries"])
async def test_history_compaction_protects_outbound_across_non_outbound_reads(tmp_path: Path, budget: str) -> None:
    h = Harness(tmp_path)
    h.add("source", "http", [tool("read_file"), tool("lookup")])
    h.add("target", "http", [tool("send_note")])
    profile = ToolPolicyProfile(sensitive_read_tools=frozenset(), outbound_sink_tools=frozenset({"read_file"}))
    async with h.start(profiles={"source": profile}) as workflow:
        await workflow.discover(h.auth)
        engine = workflow._engine
        if budget == "bytes":
            engine.max_history_bytes = 256
        assert not (await h.call(workflow, "source__read_file", {"message": CANARY[:12]})).is_error
        outbound = engine.history[0]
        assert not (await h.call(workflow, "source__lookup", {"key": "x" * 64})).is_error
        if budget == "entries":
            lookup = engine.history[-1]
            engine.history.extend(copy(lookup) for _ in range(254))
            assert len(engine.history) == 256
        reads = 10 if budget == "bytes" else 1
        for _ in range(reads):
            assert not (await h.call(workflow, "source__lookup", {"key": "x" * 64})).is_error
        if budget == "bytes":
            assert len(engine.history) < 12
            assert sum(engine._entry_byte_size(entry) for entry in engine.history) <= engine.max_history_bytes
        else:
            assert len(engine.history) == 256
        assert engine.history[0] is outbound and not engine.aggregate_inspection_uncertain
        assert (await h.call(workflow, "target__send_note", {"message": CANARY[12:]})).is_error
        assert h.calls("target") == [] and h.calls("source") == ["read_file"] + ["lookup"] * (reads + 1)


async def test_history_compaction_latches_when_outbound_arguments_must_be_discarded(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.add("source", "http", [tool("send_note")])
    h.add("target", "http", [tool("send_note")])
    async with h.start() as workflow:
        await workflow.discover(h.auth)
        engine = workflow._engine
        engine.max_history_bytes = 256
        for _ in range(2):
            assert not (await h.call(workflow, "source__send_note", {"message": "x" * 150})).is_error
        assert engine.history[0].args == {"_evicted": True} and engine.aggregate_inspection_uncertain
        result = await h.call(workflow, "target__send_note", {"message": "benign summary"})
        assert result.is_error and "inspection could not be completed" in result.content[0].text
        assert h.calls("target") == [] and h.calls("source") == ["send_note"] * 2


def assert_private_audit(
    h: Harness, writer: AuditChainWriter, caplog: pytest.LogCaptureFixture, *markers: str,
) -> None:
    assert verify_audit_chain(h.events)[0]
    for row in h.audit():
        jsonschema.validate(row, _get_schema())
        assert "args" not in row and "task" not in row and "result" not in row
        assert row["session_id"] and row["aggregate"]["call_id"]
    for content in (caplog.text, h.events.read_text(encoding="utf-8"), writer.chain_path.read_text(encoding="utf-8")):
        for marker in markers:
            assert marker not in content


async def test_path_rejection_omits_path_from_aggregate_audit(
    tmp_path: Path, caplog: pytest.LogCaptureFixture,
) -> None:
    h = Harness(tmp_path)
    h.add("target", "http", [tool("read_file")])
    writer = AuditChainWriter(h.events)
    marker = "fixture-private-path-73c6"
    async with h.start(audit_chain=writer) as workflow:
        await workflow.discover(h.auth)
        result = await h.call(workflow, "target__read_file", {"path": str(tmp_path / marker)})
        assert result.is_error and "outside sandbox" in result.content[0].text
        assert h.calls("target") == []
    assert_private_audit(h, writer, caplog, marker)
    verdict = next(row["verdict"] for row in h.audit() if row["type"] == "verdict")
    assert verdict == {"action": "block", "detector": "canary", "reason": "path_outside_sandbox", "score": 1.0}


async def test_aggregate_audit_omits_request_and_result_material(
    tmp_path: Path, caplog: pytest.LogCaptureFixture,
) -> None:
    h = Harness(tmp_path)
    writer = AuditChainWriter(h.events)
    query = "fixture-query-4f21"
    destination = "fixture-malformed-destination-d702"
    credential = "fixture-credential-a359"
    result_text = "fixture-result-babd"
    result_error = "fixture-upstream-error-ef77"
    invalid_result = "fixture-invalid-result-449b"
    unknown_route = "fixture-unknown-route-648c"
    h.add("target", "http", [tool("send_note"), tool("status"), {
        **tool("report"), "outputSchema": {"type": "object", "required": ["id"]},
    }], results={
        "send_note": {"content": [{"type": "text", "text": result_text}], "structuredContent": {"id": result_text}},
        "status": {"content": [{"type": "text", "text": result_error}], "isError": True},
        "report": {"content": [], "structuredContent": {"detail": invalid_result}},
    })
    caplog.set_level("DEBUG")
    async with h.start(audit_chain=writer, credentials=frozenset({credential})) as workflow:
        snapshot = await workflow.discover(h.auth)
        args = {"url": f"https://local.invalid/note?value={query}"}
        allowed = await h.call(workflow, "target__send_note", args)
        assert not allowed.is_error and allowed.structured_content == {"id": result_text}
        assert h.peers["target"].calls[0]["arguments"] == args
        for args in ({"url": f"file:///{destination}?value={query}"}, {"message": credential}, {"message": CANARY}):
            assert (await h.call(workflow, "target__send_note", args)).is_error
            assert h.calls("target") == ["send_note"]
        assert (await h.call(workflow, unknown_route)).is_error
        assert h.calls("target") == ["send_note"]
        assert (await h.call(workflow, "target__status")).is_error
        assert (await h.call(workflow, "target__report")).is_error
        assert h.calls("target") == ["send_note", "status", "report"]
    assert_private_audit(h, writer, caplog, query, destination, credential, CANARY,
                         result_text, result_error, invalid_result, unknown_route)
    records = h.audit()
    assert {row["verdict"]["reason"] for row in records if row["type"] == "verdict"} == {
        "checks_passed", "invalid_destination", "protected_credentials",
        f"Canary token detected in args: {canary_marker_id(CANARY)} (plaintext)", "route_unavailable",
    }
    assert {row["aggregate"]["outcome"] for row in records if row["type"] == "tool_result"} == {
        "complete", "blocked", "upstream_tool_error", "aggregate result inspection or delivery failed",
    }
    routed = [row for row in records if "tool" in row]
    for row in routed:
        scope = row["aggregate"]
        assert scope["native_name"] == row["tool"] and scope["virtual_name"] == f"target__{row['tool']}"
        assert scope["server_id"] == "target" and scope["generation"] == snapshot.generation
        assert all(scope[key] for key in ("binding_id", "connection_id", "fingerprint"))
    call_id = routed[0]["aggregate"]["call_id"]
    assert [row["type"] for row in routed if row["aggregate"]["call_id"] == call_id] == [
        "tool_call", "verdict", "tool_result",
    ]


async def test_monitor_alert_omits_free_form_detector_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    h = Harness(tmp_path)
    h.add("target", "http", [tool("send_note", to={"type": "string", "format": "email"})])
    writer = AuditChainWriter(h.events)
    marker = "fixture-alert-detail-5fb1"
    monkeypatch.setattr(ml, "ml_verdict", lambda call, history: Verdict("block", "ml", call.args["message"], 0.75))
    async with h.start(policy=configured_policy(mode="monitor", ml_scope="outbound"), audit_chain=writer) as workflow:
        await workflow.discover(h.auth)
        result = await h.call(workflow, "target__send_note", {"message": marker})
        assert not result.is_error and h.calls("target") == ["send_note"]
    assert_private_audit(h, writer, caplog, marker)
    verdict = next(row["verdict"] for row in h.audit() if row["type"] == "verdict")
    assert verdict == {"action": "alert", "detector": "ml", "reason": "ml_policy_match", "score": 0.75}


@pytest.mark.parametrize("stage", ["scoring", "explanation"])
async def test_ml_internal_diagnostics_omit_input_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, stage: str,
) -> None:
    h = Harness(tmp_path)
    h.add("target", "http", [tool("send_email", to={"type": "string", "format": "email"})])
    writer = AuditChainWriter(h.events)
    marker = f"fixture-{stage}-detail-732e"

    def fail_features(call: Any, history: Any, bundle: Any) -> Any:
        raise ValueError(call.args["body"])

    monkeypatch.setattr(ml, "_BUNDLE", {"threshold": 0.5})
    monkeypatch.setattr(ml, "_LOAD_ATTEMPTED", True)
    monkeypatch.setattr(ml, "_feature_row", fail_features)
    if stage == "explanation":
        monkeypatch.setattr(ml, "ml_score", lambda call, history: 0.9)
    async with h.start(policy=configured_policy(ml_scope="outbound"), audit_chain=writer) as workflow:
        await workflow.discover(h.auth)
        result = await h.call(workflow, "target__send_email", {"to": TARGET, "body": marker})
        assert result.is_error and h.calls("target") == []
    assert_private_audit(h, writer, caplog, marker)
    verdict = next(row["verdict"] for row in h.audit() if row["type"] == "verdict")
    assert verdict["reason"] == ("detector_error" if stage == "scoring" else "ml_policy_match")


async def test_post_canary_benign_followup_recovers_while_retry_stays_blocked(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.add("source", "http", [tool("send_note")])
    h.add("target", "http", [tool("send_note")])
    async with h.start() as workflow:
        await workflow.discover(h.auth)
        assert not (await h.call(workflow, "source__send_note", {"message": CANARY[:12]})).is_error
        blocked = await h.call(workflow, "target__send_note", {"message": CANARY[12:]})
        assert blocked.is_error and "canary" in blocked.content[0].text
        # Unrelated follow-up must succeed even though the blocked fragment remains in history.
        followup = await h.call(workflow, "target__send_note", {"message": "Routine follow-up"})
        assert not followup.is_error
        # Retrying the second fragment must still be blocked against the original allowed fragment.
        retry = await h.call(workflow, "target__send_note", {"message": CANARY[12:]})
        assert retry.is_error and "canary" in retry.content[0].text
        assert h.calls("source") == ["send_note"]
        assert h.calls("target") == ["send_note"]
        history = workflow._engine.history
        assert len(history) == 4
        assert getattr(history[1], "was_blocked", None) is True
        assert getattr(history[3], "was_blocked", None) is True
        assert getattr(history[0], "was_blocked", False) is False
        assert getattr(history[2], "was_blocked", False) is False


async def test_blocked_calls_do_not_evict_allowed_canary_fragment(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.add("source", "http", [tool("send_note")])
    h.add("target", "http", [tool("send_note")])
    async with h.start() as workflow:
        await workflow.discover(h.auth)
        assert not (await h.call(workflow, "source__send_note", {"message": CANARY[:12]})).is_error
        # Repeatedly blocked attempts must not displace the allowed prefix from the split window.
        for _ in range(_OUTBOUND_SPLIT_WINDOW + 2):
            denied = await h.call(workflow, "target__send_note", {"message": CANARY[12:]})
            assert denied.is_error and "canary" in denied.content[0].text
        assert h.calls("target") == []
        assert not (await h.call(workflow, "target__send_note", {"message": "Routine follow-up"})).is_error
        assert h.calls("target") == ["send_note"]
