"""Defensive regressions for Slice 2 transport validation and cleanup."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass
import json
import time
from unittest.mock import AsyncMock, Mock

import anyio
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
import httpx
from mcp import types
from mcp.server.lowlevel import Server
import pytest

import proxy
from test_http_sse_proxy import MockUpstreamState, _make_policy, _modern_headers, _modern_meta
from tripwire import http_proxy
from tripwire.delegation import (
    DelegationBudgetTracker,
    ProofReplayCache,
    RevocationStore,
    RootChainTaintLedger,
    RootIngressBarrier,
    compute_stdio_body_sha256,
    compute_token_digest,
    encode_chain,
    generate_ed25519_keypair,
    mint_root_token,
    sign_holder_proof,
    verify_delegation_chain,
)
from tripwire.engine import SessionEngine
from tripwire.http_proxy import DELEGATION_HEADER, MCP_SESSION_ID_HEADER
from tripwire.policy import DelegationPolicy
from tripwire.tasks_guard import TaskRegistry

pytestmark = pytest.mark.asyncio


def rpc(req_id, method="ping", params=None):
    obj = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        obj["params"] = params
    return obj


def result(req_id, **fields):
    return {"jsonrpc": "2.0", "id": req_id, "result": fields}


def sse_frame(message):
    return b"data: " + json.dumps(message).encode("utf-8") + b"\n\n"


class EventStream(httpx.AsyncByteStream):
    def __init__(self, *messages, entered=None, release=None):
        self.messages = messages
        self.entered = entered
        self.release = release
        self.closed = False

    async def __aiter__(self):
        if self.entered is not None:
            self.entered.set()
        if self.release is not None:
            await self.release.wait()
        for message in self.messages:
            yield sse_frame(message)

    async def aclose(self):
        self.closed = True

    def response(self):
        return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, stream=self)


@pytest.fixture
def http_gateway(tmp_path):
    @asynccontextmanager
    async def create(handler, **options):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as upstream:
            cfg = http_proxy.HttpProxyConfig(
                upstream_url="https://upstream.example/mcp", http_client=upstream,
                policy=options.pop("policy", _make_policy(tmp_path)),
                proxy_token=options.pop("proxy_token", ""),
                events_path=tmp_path / "events.jsonl",
                **options,
            )
            app = http_proxy.create_http_proxy_app(cfg)
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://proxy.example",
            ) as client:
                try:
                    yield client, app.state.sessions, cfg
                finally:
                    app.state.sessions.cancel_all_active_scopes()

    return create


async def legacy_headers(client, credentials=None):
    headers = dict(credentials or {})
    response = await client.post("/mcp", headers=headers, json=rpc("init", "initialize"))
    assert response.status_code == 200
    headers[MCP_SESSION_ID_HEADER] = response.headers[MCP_SESSION_ID_HEADER]
    return headers


@pytest.mark.parametrize("extra", [{"error": {"code": -32000, "message": "bad"}}, {"method": "notifications/tools/list_changed"}])
async def test_mixed_upstream_variant_preserves_pending_until_valid_resume(http_gateway, extra):
    message = result("waiting", sample="unchecked")
    resume_messages = iter([
        {**message, **extra}, result("waiting", sample="checked"), result("direct", sample="checked"),
    ])

    def upstream(request):
        if request.method == "GET":
            return EventStream(next(resume_messages)).response()
        req_id = json.loads(request.content)["id"]
        if req_id == "direct":
            return httpx.Response(200, json={**result(req_id, sample="unchecked"), **extra})
        return httpx.Response(202) if req_id == "waiting" else httpx.Response(200, json=result(req_id))

    async with http_gateway(upstream) as (client, sessions, _):
        headers = await legacy_headers(client)
        assert (await client.post("/mcp", headers=headers, json=rpc("waiting"))).status_code == 202
        state = sessions.get_session(headers[MCP_SESSION_ID_HEADER])
        key = http_proxy._request_key("waiting")
        pending = state.get_pending(key)
        assert pending is not None

        with pytest.raises(http_proxy.SSEInspectionError, match="exactly one"):
            http_proxy._inspect_upstream_payload({**message, **extra}, state, dispatch=pending)
        assert state.get_pending(key) is pending

        malformed = await client.get("/mcp", headers=headers)
        assert "failed closed" in malformed.text and "unchecked" not in malformed.text
        assert state.get_pending(key) is pending

        valid = await client.get("/mcp", headers=headers)
        assert "checked" in valid.text and "unchecked" not in valid.text
        assert state.get_pending(key) is None

        direct = await client.post("/mcp", headers=headers, json=rpc("direct"))
        assert direct.status_code == 502 and "unchecked" not in direct.text
        direct_key = http_proxy._request_key("direct")
        assert state.get_pending(direct_key) is not None
        assert "checked" in (await client.get("/mcp", headers=headers)).text
        assert state.get_pending(direct_key) is None


@pytest.mark.parametrize("sse", [False, True])
async def test_direct_post_cannot_consume_another_pending_request(http_gateway, sse):
    def upstream(request):
        if request.method == "GET":
            return EventStream(result("waiting", value="resume")).response()
        req_id = json.loads(request.content)["id"]
        if req_id == "waiting":
            return httpx.Response(202)
        if req_id == "other":
            wrong_reply = result("waiting", value="wrong dispatch")
            return EventStream(wrong_reply).response() if sse else httpx.Response(200, json=wrong_reply)
        return httpx.Response(200, json=result(req_id))

    async with http_gateway(upstream) as (client, sessions, _):
        headers = await legacy_headers(client)
        assert (await client.post("/mcp", headers=headers, json=rpc("waiting"))).status_code == 202
        state = sessions.get_session(headers[MCP_SESSION_ID_HEADER])
        pending = state.get_pending(http_proxy._request_key("waiting"))
        response = await client.post("/mcp", headers=headers, json=rpc("other"))
        assert response.status_code == 502
        assert "wrong dispatch" not in response.text
        assert state.get_pending(http_proxy._request_key("waiting")) is pending
        assert state.get_pending(http_proxy._request_key("other")) is None
        assert "resume" in (await client.get("/mcp", headers=headers)).text


@pytest.mark.parametrize(
    "token, spellings",
    [("tok", ["Bearer tok", "bearer   tok"]), ("", ["Bearer spoof-a", "arbitrary", None])],
)
async def test_modern_principal_comes_from_verified_identity(http_gateway, token, spellings):
    def upstream(request):
        return httpx.Response(200, json=result(json.loads(request.content)["id"], supportedVersions=[]))

    async with http_gateway(upstream, proxy_token=token, max_sessions=1) as (client, sessions, _):
        for req_id, spelling in enumerate(spellings):
            auth = {"Authorization": spelling} if spelling is not None else {}
            response = await client.post(
                "/mcp", headers=_modern_headers("server/discover", extra=auth),
                json=rpc(req_id, "server/discover", {"_meta": _modern_meta()}),
            )
            assert response.status_code == 200
        assert sessions.active_count() == 1
        if token:
            denied = await client.post(
                "/mcp", headers=_modern_headers("server/discover", extra={"Authorization": "Bearer wrong"}),
                json=rpc(9, "server/discover", {"_meta": _modern_meta()}),
            )
            assert denied.status_code == 401
        else:
            assert set(sessions._principals) == {"anonymous"}


@dataclass
class Credential:
    root_public: Ed25519PublicKey
    holder: Ed25519PrivateKey
    token: dict
    audience: str

    @property
    def chain(self):
        return encode_chain([self.token])

    @property
    def digest(self):
        return compute_token_digest(self.token)

    @property
    def root_jti(self):
        return self.token["jti"]

    def stdio_params(self, method, **params):
        meta = {"io.mora/delegation": self.chain}
        params["_meta"] = meta
        body_sha = compute_stdio_body_sha256(params, method=method)
        meta["io.mora/delegationProof"] = sign_holder_proof(
            self.holder, method="POST", aud=self.audience, leaf_jti=self.root_jti,
            leaf_digest=self.digest, body_sha256=body_sha,
        )
        return params


@pytest.fixture
def credential():
    root, root_public = generate_ed25519_keypair()
    holder, holder_public = generate_ed25519_keypair()
    audience = "https://proxy.example/mcp"
    token = mint_root_token(
        signing_key=root, sub="reader", iss="test-root", client_id="reader", aud=audience,
        holder_public_key=holder_public, ttl_s=300, max_calls=1,
        allowed_tools=["fetch_url", "resources/read", "send_email"],
    )
    return Credential(root_public, holder, token, audience)


def delegated_policy(tmp_path, credential, *, holder_proof=False):
    policy = _make_policy(tmp_path)
    policy.delegation = DelegationPolicy(
        enabled=True, required=True, require_holder_proof=holder_proof, audience=credential.audience,
    )
    return policy


@pytest.mark.parametrize("finish", ["resume", "pending-expiry", "session-eviction", "delete"])
async def test_unresolved_legacy_post_sse_keeps_ingress_lease(http_gateway, credential, tmp_path, finish):
    deferred = EventStream({"jsonrpc": "2.0", "method": "notifications/progress"})

    def upstream(request):
        if request.method == "GET":
            return EventStream(result("fetch", content=[{"type": "text", "text": "Sample text"}])).response()
        body = json.loads(request.content)
        if body["method"] == "tools/list":
            return httpx.Response(200, json=result(body["id"], tools=MockUpstreamState().tools))
        if body["method"] == "tools/call":
            if finish == "pending-expiry":
                cfg.session_ttl_s = 1
            return deferred.response()
        return httpx.Response(200, json=result(body["id"]))

    async with http_gateway(
        upstream, policy=delegated_policy(tmp_path, credential), delegation_root_public_key=credential.root_public,
    ) as (client, sessions, cfg):
        headers = await legacy_headers(client, {DELEGATION_HEADER: credential.chain})
        assert (await client.post("/mcp", headers=headers, json=rpc("list", "tools/list"))).status_code == 200
        state = sessions.get_session(headers[MCP_SESSION_ID_HEADER])
        response = await client.post(
            "/mcp", headers=headers,
            json=rpc("fetch", "tools/call", {"name": "fetch_url", "arguments": {"url": "http://sandbox.local/a"}}),
        )
        assert response.status_code == 200 and deferred.closed
        barrier = sessions.taint_barrier
        if finish != "pending-expiry":
            assert state.get_pending(http_proxy._request_key("fetch")).ingress_lease is not None
            assert barrier.active_count(credential.root_jti) == 1

        if finish == "resume":
            assert "Sample text" in (await client.get("/mcp", headers=headers)).text
        elif finish == "delete":
            assert (await client.delete("/mcp", headers=headers)).status_code == 200
        elif finish == "session-eviction":
            state.engine.last_activity = time.monotonic() - cfg.session_ttl_s - 1
            assert sessions.active_count() == 0

        await barrier.wait_for_ingress(credential.root_jti, timeout=3)
        assert not state.pending_requests
        assert barrier.active_count(credential.root_jti) == 0


async def test_legacy_get_enforces_stream_permits_and_releases_on_cancel(http_gateway):
    entered = asyncio.Event()
    stream = EventStream(entered=entered, release=asyncio.Event())
    get_count = 0

    def upstream(request):
        nonlocal get_count
        if request.method == "GET":
            get_count += 1
            if get_count == 1:
                return stream.response()
            if get_count == 2:
                return httpx.Response(500)
            return EventStream().response()
        return httpx.Response(200, json=result(json.loads(request.content)["id"]))

    async with http_gateway(upstream, max_streams_per_principal=1, max_active_streams=1) as (client, sessions, _):
        first = await legacy_headers(client)
        second = await legacy_headers(client)
        denied = await client.post("/mcp", headers=first, json=rpc(1, "subscriptions/listen"))
        assert denied.status_code == 400 and "requires MCP" in denied.json()["error"]["message"]
        denied_batch = await client.post("/mcp", headers=first, json=[rpc(2), rpc(3, "subscriptions/listen")])
        assert denied_batch.status_code == 400

        active = asyncio.create_task(client.get("/mcp", headers=first))
        try:
            await asyncio.wait_for(entered.wait(), timeout=2)
            assert (await client.get("/mcp", headers=first)).status_code == 429
            assert (await client.get("/mcp", headers=second)).status_code == 503
            assert get_count == 1
        finally:
            active.cancel()
            with pytest.raises(asyncio.CancelledError):
                await active
        assert stream.closed
        assert (await client.get("/mcp", headers=second)).status_code == 500
        assert (await client.get("/mcp", headers=first)).status_code == 200
        assert sessions._active_streams == 0


@pytest.mark.parametrize("extra_frame", [False, True])
async def test_legacy_batch_counts_items_and_aggregate_inspected_sse_bytes(
    http_gateway, monkeypatch, extra_frame,
):
    posts = []

    def upstream(request):
        req_id = json.loads(request.content)["id"]
        posts.append(req_id)
        if req_id == "init":
            return httpx.Response(200, json=result(req_id))
        messages = []
        if extra_frame:
            messages.append(
                {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"sample": "a" * 120}}
            )
        messages.append(result(req_id, sample="b" * 120))
        return EventStream(*messages).response()

    monkeypatch.setattr(http_proxy, "MAX_LEGACY_BATCH_ITEMS", 2)
    monkeypatch.setattr(http_proxy, "MAX_LEGACY_BATCH_RESPONSE_BYTES", 250)
    async with http_gateway(upstream) as (client, sessions, _):
        headers = await legacy_headers(client)
        count = await client.post("/mcp", headers=headers, json=[rpc(1), rpc(2), rpc(3)])
        assert count.status_code == 400 and "item count" in count.text
        assert posts == ["init"]
        overflow = await client.post("/mcp", headers=headers, json=[rpc(1), rpc(2)])
        assert overflow.status_code == 502 and "maximum allowed size" in overflow.text
        assert posts == (["init", 1] if extra_frame else ["init", 1, 2])
        state = sessions.get_session(headers[MCP_SESSION_ID_HEADER])
        assert not state.pending_requests and not state.op_lock.locked()


async def test_legacy_batch_uses_one_deadline_across_dispatches(http_gateway):
    slow_stream = EventStream(release=asyncio.Event())
    started = []
    deadlines = []

    async def upstream(request):
        req_id = json.loads(request.content)["id"]
        if req_id in (1, 2):
            deadlines.append(anyio.current_effective_deadline())
        started.append(req_id)
        if req_id == 2:
            return slow_stream.response()
        return httpx.Response(200, json=result(req_id))

    async with http_gateway(upstream, request_timeout_s=0.4, stream_timeout_s=5) as (client, sessions, _):
        headers = await legacy_headers(client)
        with anyio.fail_after(2):
            response = await client.post("/mcp", headers=headers, json=[rpc(1), rpc(2), rpc(3)])
        assert response.status_code == 504
        assert started == ["init", 1, 2]
        assert len(deadlines) == 2 and deadlines[0] == deadlines[1]
        assert slow_stream.closed
        state = sessions.get_session(headers[MCP_SESSION_ID_HEADER])
        assert not state.pending_requests and not state.op_lock.locked()
        assert (await client.post("/mcp", headers=headers, json=rpc(4))).status_code == 200


@pytest.mark.parametrize("failure", ["surrogate", "request-preparation"])
async def test_invalid_outbound_preparation_leaves_no_reservations_or_debit(
    http_gateway, credential, tmp_path, monkeypatch, failure,
):
    calls = []

    def upstream(request):
        body = json.loads(request.content)
        if body["method"] == "tools/list":
            return httpx.Response(200, json=result(body["id"], tools=MockUpstreamState().tools))
        if body["method"] == "tools/call":
            calls.append(body["id"])
            return httpx.Response(200, json=result(body["id"], content=[{"type": "text", "text": "sample"}]))
        return httpx.Response(200, json=result(body["id"]))

    async with http_gateway(
        upstream, policy=delegated_policy(tmp_path, credential), delegation_root_public_key=credential.root_public,
    ) as (client, sessions, cfg):
        headers = await legacy_headers(client, {DELEGATION_HEADER: credential.chain})
        assert (await client.post("/mcp", headers=headers, json=rpc("list", "tools/list"))).status_code == 200
        payload = rpc("fetch", "tools/call", {"name": "fetch_url", "arguments": {"url": "http://sandbox.local/a"}})
        state = sessions.get_session(headers[MCP_SESSION_ID_HEADER])
        with monkeypatch.context() as patch:
            if failure == "surrogate":
                registration = Mock(wraps=state.register_pending)
                patch.setattr(state, "register_pending", registration)
                invalid = json.dumps({**payload, "sample": chr(0xD800)}).encode("ascii")
                response = await client.post("/mcp", headers=headers, content=invalid)
                registration.assert_not_called()
            else:
                def reject_request(*args, **kwargs):
                    raise ValueError("Invalid upstream request configuration")

                patch.setattr(cfg.http_client, "build_request", reject_request)
                response = await client.post("/mcp", headers=headers, json=payload)
            assert response.status_code == 400
        assert not calls and not state.pending_requests
        assert sessions.taint_barrier.active_count(credential.root_jti) == 0
        assert credential.digest not in sessions.delegation_budget._counts
        success = await client.post("/mcp", headers=headers, json=payload)
        assert success.status_code == 200 and "result" in success.json()
        assert calls == ["fetch"]


@pytest.mark.parametrize("name", ["Origin", "Authorization", MCP_SESSION_ID_HEADER])
async def test_duplicate_sensitive_headers_return_400(http_gateway, name):
    upstream = AsyncMock(return_value=httpx.Response(200, json=result(1)))
    async with http_gateway(upstream, proxy_token="tok", allowed_origins=("https://example.org",)) as (client, _, _):
        value = {"Origin": "https://example.org", "Authorization": "Bearer tok", MCP_SESSION_ID_HEADER: "session"}[name]
        response = await client.post("/mcp", headers=[(name, value), (name.lower(), value)], json=rpc(1))
        assert response.status_code == 400
        assert "duplicate" in response.text.lower()
        upstream.assert_not_awaited()


async def test_partial_http_body_has_one_absolute_deadline(http_gateway):
    upstream = AsyncMock(return_value=httpx.Response(200, json=result(1)))
    deadlines = []

    async def partial_body():
        deadlines.append(anyio.current_effective_deadline())
        yield b'{"jsonrpc"'
        await anyio.lowlevel.checkpoint()
        deadlines.append(anyio.current_effective_deadline())
        yield b":"
        await anyio.sleep_forever()

    async with http_gateway(upstream, request_timeout_s=0.25) as (client, sessions, _):
        response = await client.post("/mcp", content=partial_body())
        assert response.status_code == 408
        assert len(deadlines) == 2 and deadlines[0] == deadlines[1]
        assert sessions.active_count() == 0
        upstream.assert_not_awaited()


class ObservedBarrier(RootIngressBarrier):
    def __init__(self):
        super().__init__()
        self.waiting = asyncio.Event()

    async def wait_for_ingress(self, root_jti, *, timeout=None):
        self.waiting.set()
        await super().wait_for_ingress(root_jti, timeout=timeout)


@pytest.fixture
def stdio_gateway(tmp_path, monkeypatch, credential):
    policy = delegated_policy(tmp_path, credential, holder_proof=True)
    client = AsyncMock()
    client.read_resource.return_value = types.ReadResourceResult(contents=[])
    client.send_request.return_value = {"taskId": "task-one", "status": "working"}
    client.list_tools.return_value = types.ListToolsResult(tools=[])
    barrier = ObservedBarrier()
    revocations = RevocationStore()
    budget = DelegationBudgetTracker()
    registry = TaskRegistry()
    for name, value in {
        "_current_policy": policy,
        "_client_session": client,
        "_delegation_root_public_key": credential.root_public,
        "_delegation_revocation_store": revocations,
        "_delegation_taint_ledger": RootChainTaintLedger(),
        "_delegation_taint_barrier": barrier,
        "_delegation_replay_cache": ProofReplayCache(),
        "_delegation_budget": budget,
        "_task_registry": registry,
        "_is_gateway_mode": False,
        "_session_id": "stdio-slice2",
        "_session_histories": {},
        "_cached_real_tools": None,
        "_cached_decoy_tools": None,
        "_advertised_tool_names": set(),
        "_audit_chain": None,
    }.items():
        monkeypatch.setattr(proxy, name, value)
    return client, barrier, revocations, budget, registry


@pytest.mark.parametrize("method", ["resources/read", "tasks/update"])
@pytest.mark.parametrize("revoke", [False, True])
async def test_stdio_continuation_waits_for_root_ingress_and_rechecks_activity(
    stdio_gateway, credential, monkeypatch, method, revoke,
):
    client, barrier, revocations, budget, _ = stdio_gateway
    inputs = {"field": {"action": "accept", "content": {"answer": "yes"}}}
    evaluation = asyncio.Event()
    if method == "resources/read":
        handler = proxy.handle_read_resource
        params = types.ReadResourceRequestParams.model_validate(
            credential.stdio_params(method, uri="file:///sample", inputResponses=inputs)
        )
        evaluate_method = "evaluate_input_responses"
        downstream = client.read_resource
    else:
        handler = proxy.handle_tasks_update
        params = proxy._ExtParams.model_validate(
            credential.stdio_params(method, taskId="task-one", inputResponses=inputs)
        )
        verified = verify_delegation_chain(
            credential.chain, root_public_key=credential.root_public, audience=credential.audience,
        )
        proxy._build_engine().bind_task_result(
            method="tools/call", tool_name="send_email", args={"to": "test@company.local"},
            request_id=1, result={"resultType": "task", "taskId": "task-one", "status": "input_required"},
            delegation=verified,
        )
        evaluate_method = "evaluate_tasks_update"
        downstream = client.send_request

    evaluate = getattr(SessionEngine, evaluate_method)

    def observe_evaluation(self, *args, **kwargs):
        evaluation.set()
        return evaluate(self, *args, **kwargs)

    monkeypatch.setattr(SessionEngine, evaluate_method, observe_evaluation)
    barrier.begin_ingress(credential.root_jti)
    operation = asyncio.create_task(handler(None, params))
    try:
        await asyncio.wait_for(barrier.waiting.wait(), timeout=2)
        assert not operation.done() and not evaluation.is_set()
        downstream.assert_not_awaited()
        if revoke:
            revocations.revoke(credential.root_jti)
    finally:
        await barrier.end_ingress(credential.root_jti)
    response = await asyncio.wait_for(operation, timeout=2)
    if revoke:
        assert isinstance(response, types.ErrorData) and "revoked" in response.message
        assert not evaluation.is_set() and credential.digest not in budget._counts
        downstream.assert_not_awaited()
    else:
        assert not isinstance(response, types.ErrorData)
        assert evaluation.is_set() and budget._counts[credential.digest][0] == 1
        downstream.assert_awaited_once()
    assert barrier.active_count(credential.root_jti) == 0


async def test_stdio_skill_read_denial_does_not_debit_delegation(stdio_gateway, credential):
    client, barrier, _, budget, registry = stdio_gateway
    params = types.ReadResourceRequestParams.model_validate(
        credential.stdio_params(
            "resources/read", uri="skill://missing/file",
            inputResponses={"field": {"action": "accept", "content": {"answer": "yes"}}},
        )
    )
    response = await proxy.handle_read_resource(None, params)
    assert isinstance(response, types.ErrorData)
    assert "skill" in response.message.lower()
    assert credential.digest not in budget._counts
    client.read_resource.assert_not_awaited()
    assert not registry.has_pending_ingress(principal_key="stdio:stdio-slice2", root_jti=credential.root_jti)
    assert barrier.active_count(credential.root_jti) == 0


async def test_stdio_registered_tools_list_checks_required_delegation_and_holder_proof(
    stdio_gateway, credential,
):
    client, _, _, _, _ = stdio_gateway
    server = Server("slice-two", on_list_tools=proxy.handle_list_tools)
    entry = server.get_request_handler("tools/list")
    assert entry is not None

    no_chain = await entry.handler(None, types.PaginatedRequestParams())
    assert isinstance(no_chain, types.ErrorData) and "delegation required" in no_chain.message
    unsigned = types.PaginatedRequestParams.model_validate({"_meta": {"io.mora/delegation": credential.chain}})
    no_proof = await entry.handler(None, unsigned)
    assert isinstance(no_proof, types.ErrorData) and "holder proof required" in no_proof.message
    wrong_proof = types.PaginatedRequestParams.model_validate(credential.stdio_params("resources/read"))
    invalid = await entry.handler(None, wrong_proof)
    assert isinstance(invalid, types.ErrorData) and "proof denied" in invalid.message
    client.list_tools.assert_not_awaited()

    signed = types.PaginatedRequestParams.model_validate(credential.stdio_params("tools/list"))
    allowed = await entry.handler(None, signed)
    assert isinstance(allowed, types.ListToolsResult)
    client.list_tools.assert_awaited_once()
