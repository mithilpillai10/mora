"""Internal delegation through real stdio and isolated HTTP tool peers."""

from dataclasses import replace
import json
from pathlib import Path
from typing import Any

import anyio
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx2
import pytest

from detect.canaries import _OUTBOUND_SPLIT_WINDOW
from test_aggregator_security import (
    AUTH_ENV, CANARY, RECORD, TARGET, Harness, assert_private_audit, configured_policy, tool,
)
from test_aggregator_transport import dispatch_gate
from tripwire.aggregator_delegation import AggregateDelegation, AggregateDelegationAuthority, AggregatePrincipal
from tripwire.aggregator_http import HttpTransportLimits, _Connection
from tripwire.aggregator_stdio import _StdioDispatchWriter
from tripwire.audit_chain import AuditChainWriter
from tripwire.delegation import (
    PROOF_MAX_SKEW_S, RevocationStore, attenuate_token, compute_token_digest, encode_chain, mint_root_token,
    sign_holder_proof,
)
from tripwire.policy import DelegationPolicy
from tripwire.tool_profiles import ToolPolicyProfile

pytestmark = pytest.mark.asyncio

EPOCH = 1_800_000_000
GATEWAY = "https://gateway.invalid/mcp"
SUBJECT = "synthetic-principal"
ACTOR = "fixture-worker"
READ = "source__transfer"
SEND = "target__transfer"
PROFILES = {
    "source": ToolPolicyProfile(sensitive_read_tools=frozenset({"transfer"})),
    "target": ToolPolicyProfile(
        outbound_sink_tools=frozenset({"transfer"}), allowed_email_domains=frozenset({"local.invalid"}),
    ),
}


class Issuer:
    def __init__(self, *harnesses: Harness, max_roots: int = 256):
        self.now = EPOCH
        self.counter = 0
        self.root_key, self.parent_key, self.holder_key = (
            Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32) for seed in (30, 31, 32)
        )
        self.revocations = RevocationStore()
        self.audiences = {
            config: f"urn:mora:fixture:{config.id}" for h in harnesses for config in h.configs
        }
        self.authority = AggregateDelegationAuthority(
            gateway_audience="https://GATEWAY.invalid:443/mcp", destinations=self.audiences,
            root_public_key=self.root_key.public_key(), revocations=self.revocations,
            clock=lambda: self.now, max_roots=max_roots,
        )

    def identifier(self) -> str:
        self.counter += 1
        return f"fixture-id-{self.counter}"

    def root(self, tools: list[str], **overrides: Any) -> dict[str, Any]:
        options = {
            "sub": SUBJECT, "aud": [GATEWAY, *self.audiences.values()], "exp": self.now + 100,
        }
        return mint_root_token(
            signing_key=self.root_key, iss="fixture-issuer", client_id="fixture-parent",
            holder_public_key=self.parent_key.public_key(), allowed_tools=tools,
            now=self.now, jti=self.identifier(), **(options | overrides),
        )

    def child(self, root: dict[str, Any], actor: str = ACTOR, **bounds: Any) -> list[dict[str, Any]]:
        return attenuate_token(
            root, delegator_signing_key=self.parent_key, client_id=actor,
            holder_public_key=self.holder_key.public_key(), jti=self.identifier(), now=self.now, **bounds,
        )

    def proof(self, workflow, name, chain, args=None, *, snapshot=None, **overrides):
        leaf = chain[-1]
        digest = workflow.delegation_request_digest(
            name, args, authorization_context=workflow._auth, snapshot=snapshot,
        )
        options = {
            "aud": GATEWAY, "body_sha256": digest, "leaf_jti": leaf["jti"],
            "leaf_digest": compute_token_digest(leaf), "iat": self.now, "jti": self.identifier(),
        }
        return AggregateDelegation(
            encode_chain(chain), sign_holder_proof(self.holder_key, method="POST", **(options | overrides)),
        )

    def start(self, h, *, actor=ACTOR, subject=SUBJECT, required=True, mode="enforce", **options):
        return h.start(
            delegation_authority=self.authority, delegation_principal=AggregatePrincipal(subject, actor),
            policy=configured_policy(
                mode=mode, delegation=DelegationPolicy(enabled=True, required=required, audience=GATEWAY),
            ),
            **options,
        )


def add_source(h: Harness, family: str, **options: Any) -> None:
    h.add("source", family, [tool("transfer", record={"type": "string"})], results={
        "transfer": {"content": [], "structuredContent": {"record": RECORD}},
    }, **options)


def add_target(h: Harness, family: str, **options: Any) -> None:
    h.add("target", family, [tool("transfer", to={"type": "string", "format": "email"}), tool("status")], **options)


async def invoke(h, workflow, issuer, name, chain, args=None, *, snapshot=None):
    envelope = issuer.proof(workflow, name, chain, args, snapshot=snapshot)
    return await h.call(workflow, name, args, delegation=envelope, snapshot=snapshot)


@pytest.mark.parametrize(("source", "target"), [
    ("stdio", "stdio"), ("http", "http"), ("stdio", "http"), ("http", "stdio"),
])
async def test_delegated_native_calls_and_cross_server_dlp(tmp_path, source, target):
    h = Harness(tmp_path)
    add_source(h, source)
    add_target(h, target)
    issuer = Issuer(h)
    root = issuer.root([READ, SEND], max_calls=2)
    child = issuer.child(root, max_calls=2)
    async with issuer.start(h, profiles=PROFILES) as workflow:
        snapshot = await workflow.discover(h.auth)
        read = await invoke(h, workflow, issuer, READ, child, snapshot=snapshot)
        assert read.structured_content == {"record": RECORD}
        outbound = {"to": TARGET, "message": RECORD}
        denied = await invoke(h, workflow, issuer, SEND, child, outbound)
        assert denied.is_error and "Sensitive data" in denied.content[0].text
        assert h.calls("source") == ["transfer"] and h.calls("target") == []
        outbound["message"] = "summary"
        allowed = await invoke(h, workflow, issuer, SEND, child, outbound)
        assert not allowed.is_error and json.loads(allowed.content[0].text)["arguments"] == outbound
        assert h.calls("target") == ["transfer"]
        assert (await invoke(h, workflow, issuer, SEND, child, outbound)).is_error
        assert h.calls("target") == ["transfer"]
    meta = [row["delegation"] for row in h.audit() if row["aggregate"].get("virtual_name") == SEND]
    assert all(item["sub"] == SUBJECT and item["root_jti"] == root["jti"] and item["inherited_taint"] for item in meta)


@pytest.mark.parametrize("violation", [
    "missing", "forged_alias", "sibling", "legacy_name", "gateway_audience", "destination_audience",
    "proof_audience", "actor", "subject", "arguments", "replay", "bad_proof", "bad_chain",
    "attenuated_tool", "domain", "expired", "revoked",
])
async def test_delegation_denials_are_hard_in_monitor(tmp_path, violation):
    h = Harness(tmp_path)
    add_source(h, "http")
    add_target(h, "http")
    issuer = Issuer(h)
    name, args = SEND, {"to": TARGET, "message": "summary"}
    options = {}
    root_tools = [READ] if violation == "sibling" else [SEND, READ]
    if violation == "legacy_name":
        root_tools = ["transfer"]
    if violation == "gateway_audience":
        options["aud"] = list(issuer.audiences.values())
    if violation == "destination_audience":
        options["aud"] = [GATEWAY, issuer.audiences[h.configs[0]]]
    if violation == "domain":
        options["allowed_domains"] = ["another.invalid"]
    root = issuer.root(root_tools, **options)
    chain = issuer.child(root, actor="another-agent" if violation == "actor" else ACTOR,
                         **({"allowed_tools": [READ]} if violation == "attenuated_tool" else {}))
    async with issuer.start(h, mode="monitor", subject="other" if violation == "subject" else SUBJECT,
                            profiles=PROFILES) as workflow:
        await workflow.discover(h.auth)
        proof = issuer.proof(workflow, name, chain, args,
                             **({"aud": "https://wrong.invalid/mcp"} if violation == "proof_audience" else {}))
        if violation == "missing":
            proof = None
        elif violation == "forged_alias":
            name = "TARGET__transfer"
        elif violation == "arguments":
            args = {**args, "message": "changed after signing"}
        elif violation == "bad_proof":
            proof = replace(proof, proof="malformed-proof")
        elif violation == "bad_chain":
            changed = [*chain[:-1], dict(chain[-1], scope=root["scope"] | {"max_calls": 200})]
            proof = replace(proof, chain=encode_chain(changed))
        elif violation == "expired":
            issuer.now = chain[-1]["exp"]
        elif violation == "revoked":
            issuer.revocations.revoke(root["jti"])
        elif violation == "replay":
            assert not (await h.call(workflow, name, args, delegation=proof)).is_error
        count = len(h.calls("target"))
        assert (await h.call(workflow, name, args, delegation=proof)).is_error
        assert len(h.calls("target")) == count == int(violation == "replay")
        assert not h.calls("source")
        valid = issuer.child(issuer.root([SEND], sub="other" if violation == "subject" else SUBJECT))
        assert not (await invoke(h, workflow, issuer, SEND, valid, {"to": TARGET, "message": "control"})).is_error
        assert len(h.calls("target")) == count + 1


@pytest.mark.parametrize("path", ["private/record", "report/../private/record", "report/sub%252fitem", "report/item."])
async def test_pinned_schema_path_scope(tmp_path, path):
    h = Harness(tmp_path)
    h.add("source", "http", [tool("transfer", storage={"type": "string", "format": "file-path"})])
    issuer = Issuer(h)
    chain = issuer.child(issuer.root([READ], allowed_path_prefixes=["report"]), max_calls=1)
    async with issuer.start(h, mode="monitor", profiles={"source": PROFILES["source"]}) as workflow:
        await workflow.discover(h.auth)
        denied = await invoke(h, workflow, issuer, READ, chain, {"storage": path})
        assert denied.is_error and "scope denied" in denied.content[0].text
        assert not h.calls("source")
        assert not (await invoke(h, workflow, issuer, READ, chain, {"storage": "report/item"})).is_error
        assert h.calls("source") == ["transfer"]


@pytest.mark.parametrize("family", ["stdio", "http"])
@pytest.mark.parametrize("change", ["revocation", "expiry", "replacement", "mutation"])
async def test_final_handoff_rechecks_delegation(tmp_path, monkeypatch, family, change):
    h = Harness(tmp_path)
    add_target(h, family)
    issuer = Issuer(h)
    root = issuer.root([SEND], max_calls=1)
    chain = issuer.child(root, **({"exp": issuer.now + 10} if change == "expiry" else {}))
    mutate = False
    stdio_send, http_check = _StdioDispatchWriter.send, _Connection.check_destination

    async def changed_stdio(self, item):
        if mutate and getattr(item.message, "method", None) == "tools/call":
            item.message.params["arguments"]["message"] = "mutated"
        await stdio_send(self, item)

    async def changed_http(self, request):
        if mutate and request.headers.get("mcp-method") == "tools/call":
            body = json.loads(request.content)
            body["params"]["arguments"]["message"] = "mutated"
            request = httpx2.Request(
                request.method, request.url, headers=request.headers, json=body, extensions=request.extensions,
            )
        await http_check(self, request)

    if change == "mutation":
        monkeypatch.setattr(_StdioDispatchWriter, "send", changed_stdio)
        monkeypatch.setattr(_Connection, "check_destination", changed_http)
    gate = "local" if family == "stdio" else "web"
    entered, release = dispatch_gate(monkeypatch, gate)
    args = {"to": TARGET, "message": "summary"}
    results = []
    async with issuer.start(h, profiles={"target": PROFILES["target"]}) as workflow:
        snapshot = await workflow.discover(h.auth)
        envelope = issuer.proof(workflow, SEND, chain, args, snapshot=snapshot)

        async def request():
            results.append(await h.call(workflow, SEND, args, snapshot=snapshot, delegation=envelope))

        with anyio.fail_after(12):
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(request)
                await entered[gate].wait()
                if change == "revocation":
                    issuer.revocations.revoke(root["jti"])
                elif change == "expiry":
                    issuer.now = chain[-1]["exp"]
                elif change == "replacement":
                    await workflow.replace_upstream(h.configs[0], authorization_context=h.auth)
                else:
                    mutate = True
                release.set()
        assert len(results) == 1 and results[0].is_error and h.calls("target") == []
        mutate = False
        if change == "replacement":
            await workflow.discover(h.auth)
        if change == "expiry":
            chain = issuer.child(root)
        elif change == "revocation":
            chain = issuer.child(issuer.root([SEND], max_calls=1))
        assert not (await invoke(h, workflow, issuer, SEND, chain, {"to": TARGET, "message": "control"})).is_error
        assert h.calls("target") == ["transfer"]


@pytest.mark.parametrize("family", ["stdio", "http"])
@pytest.mark.parametrize("ttl", [1000, 0])
@pytest.mark.parametrize("advance_ns", [15_000_000_000, 1_000_000_000], ids=["past-expiry", "at-expiry"])
async def test_freshness_expires_during_final_delegation_validation(tmp_path, monkeypatch, family, ttl, advance_ns):
    h = Harness(tmp_path)
    add_target(h, family, ttl=ttl)
    issuer = Issuer(h)
    chain = issuer.child(issuer.root([SEND], max_calls=1), max_calls=1)
    check_dispatch_activity = issuer.authority._check_dispatch_activity
    validations = 0

    def advance_at_handoff(verified):
        nonlocal validations
        validations += 1
        h.clock.now_ns += advance_ns
        check_dispatch_activity(verified)

    args = {"to": TARGET, "message": "summary"}
    async with issuer.start(
        h, profiles={"target": PROFILES["target"]}, limits=HttpTransportLimits(immediate_grace_s=1.0),
    ) as workflow:
        stale = await workflow.discover(h.auth)
        nonce = issuer.identifier()
        proof = issuer.proof(workflow, SEND, chain, args, snapshot=stale, jti=nonce)
        with monkeypatch.context() as patch:
            patch.setattr(issuer.authority, "_check_dispatch_activity", advance_at_handoff)
            denied = await h.call(workflow, SEND, args, snapshot=stale, delegation=proof)
        assert validations == 1
        assert (h.calls("target"), len(issuer.authority._budget._counts), denied.is_error) == ([], 0, True)
        h.clock.now_ns -= advance_ns
        rolled_back = await h.call(workflow, SEND, args, snapshot=stale, delegation=proof)
        assert rolled_back.is_error and "route is unavailable" in rolled_back.content[0].text
        h.clock.now_ns += advance_ns
        fresh = await workflow.discover(h.auth)
        replay = issuer.proof(workflow, SEND, chain, args, snapshot=fresh, jti=nonce)
        denied = await h.call(workflow, SEND, args, snapshot=fresh, delegation=replay)
        assert denied.is_error and "proof rejected" in denied.content[0].text
        assert h.calls("target") == []
        assert not (await invoke(h, workflow, issuer, SEND, chain, args, snapshot=fresh)).is_error
        assert h.calls("target") == ["transfer"]
        assert sorted(used for used, _ in issuer.authority._budget._counts.values()) == [1, 1]


async def test_transport_freshness_is_checked_inside_quota_admission(tmp_path, monkeypatch):
    h = Harness(tmp_path)
    add_target(h, "http", ttl=0)
    issuer = Issuer(h)
    chain = issuer.child(issuer.root([SEND], max_calls=1), max_calls=1)
    budget = issuer.authority._budget
    prune = budget._prune_expired_locked

    def time_spent_under_quota_lock(now):
        h.clock.now_ns += 1_000_000_000
        return prune(now)

    args = {"to": TARGET}
    async with issuer.start(h, profiles={"target": PROFILES["target"]}) as workflow:
        snapshot = await workflow.discover(h.auth)
        with monkeypatch.context() as patch:
            patch.setattr(budget, "_prune_expired_locked", time_spent_under_quota_lock)
            denied = await invoke(h, workflow, issuer, SEND, chain, args, snapshot=snapshot)
        assert denied.is_error and h.calls("target") == [] and budget._counts == {}
        fresh = await workflow.discover(h.auth)
        assert not (await invoke(h, workflow, issuer, SEND, chain, args, snapshot=fresh)).is_error
        assert h.calls("target") == ["transfer"]
        assert sorted(used for used, _ in budget._counts.values()) == [1, 1]


@pytest.mark.parametrize("family", ["stdio", "http"])
@pytest.mark.parametrize("deadline", ["leaf", "root", "proof"])
@pytest.mark.parametrize("offset_ms", [-10, 0, 10], ids=["before", "at", "after"])
async def test_delegation_deadlines_during_quota_admission(tmp_path, monkeypatch, family, deadline, offset_ms):
    h = Harness(tmp_path)
    add_target(h, family, ttl=10_000)
    issuer = Issuer(h)
    cutoff = EPOCH + int(PROOF_MAX_SKEW_S)
    root = issuer.root([SEND], max_calls=1, exp=cutoff if deadline == "root" else cutoff + 100)
    child_exp = cutoff if deadline == "leaf" else root["exp"]
    chain = issuer.child(root, max_calls=1, exp=child_exp)
    budget = issuer.authority._budget
    prune = budget._prune_expired_locked
    pruning_times = []

    def advance_during_pruning(now):
        pruning_times.append(now)
        issuer.now += 0.020
        h.clock.now_ns += 20_000_000
        return prune(now)

    args = {"to": TARGET}
    issuer.now = cutoff + (offset_ms - 20) / 1000
    nonce = issuer.identifier()
    async with issuer.start(h, profiles={"target": PROFILES["target"]}) as workflow:
        snapshot = await workflow.discover(h.auth)
        proof = issuer.proof(workflow, SEND, chain, args, snapshot=snapshot, jti=nonce,
                             iat=EPOCH if deadline == "proof" else cutoff - 1)
        with monkeypatch.context() as patch:
            patch.setattr(budget, "_prune_expired_locked", advance_during_pruning)
            result = await h.call(workflow, SEND, args, snapshot=snapshot, delegation=proof)

        assert len(pruning_times) == 1 and pruning_times[0] < cutoff
        assert issuer.now == pytest.approx(cutoff + offset_ms / 1000, rel=0, abs=0.000001)
        expected_debits = {compute_token_digest(hop): (1, hop["exp"]) for hop in chain}
        allowed = offset_ms < 0 or (deadline == "proof" and offset_ms == 0)
        assert (h.calls("target"), budget._counts, result.is_error) == (
            (["transfer"], expected_debits, False) if allowed else ([], {}, True)
        )
        if allowed:
            return
        assert "inactive" in result.content[0].text

        if deadline == "proof":
            replay = issuer.proof(workflow, SEND, chain, args, snapshot=snapshot, iat=cutoff, jti=nonce)
            repeated = await h.call(workflow, SEND, args, snapshot=snapshot, delegation=replay)
            assert repeated.is_error and "proof rejected" in repeated.content[0].text
            assert h.calls("target") == [] and budget._counts == {}
        elif deadline == "leaf":
            chain = issuer.child(root, max_calls=1)
        else:
            chain = issuer.child(issuer.root([SEND], exp=cutoff + 100, max_calls=1), max_calls=1)
        fresh = issuer.proof(workflow, SEND, chain, args, snapshot=snapshot, iat=cutoff)
        assert not (await h.call(workflow, SEND, args, snapshot=snapshot, delegation=fresh)).is_error
        assert h.calls("target") == ["transfer"]
        assert budget._counts == {compute_token_digest(hop): (1, hop["exp"]) for hop in chain}


@pytest.mark.parametrize("family", ["stdio", "http"])
@pytest.mark.parametrize("revoke_hop", [0, 1, 2], ids=["root", "intermediate", "leaf"])
async def test_cascading_revocation_during_quota_admission(tmp_path, monkeypatch, family, revoke_hop):
    h = Harness(tmp_path)
    add_target(h, family, ttl=0)
    issuer = Issuer(h)
    root = issuer.root([SEND], max_calls=1)
    parent = issuer.child(root, actor="fixture-intermediate", max_calls=1)
    chain = attenuate_token(
        parent, delegator_signing_key=issuer.holder_key, client_id=ACTOR,
        holder_public_key=issuer.holder_key.public_key(), jti=issuer.identifier(), now=issuer.now,
    )
    budget = issuer.authority._budget
    prune = budget._prune_expired_locked

    def revoke_during_pruning(now):
        issuer.revocations.revoke(chain[revoke_hop]["jti"], revoked_at=EPOCH)
        return prune(now)

    args = {"to": TARGET}
    async with issuer.start(h, profiles={"target": PROFILES["target"]}) as workflow:
        snapshot = await workflow.discover(h.auth)
        grant = workflow._transport._grant
        assert grant is not None
        with monkeypatch.context() as patch:
            patch.setattr(budget, "_prune_expired_locked", revoke_during_pruning)
            denied = await invoke(h, workflow, issuer, SEND, chain, args, snapshot=snapshot)
        assert (h.calls("target"), budget._counts, denied.is_error) == ([], {}, True)
        assert "inactive" in denied.content[0].text and workflow._transport._grant is grant

        control_root = issuer.root([SEND], max_calls=1) if revoke_hop == 0 else root
        control = issuer.child(control_root, max_calls=1)
        assert not (await invoke(h, workflow, issuer, SEND, control, args, snapshot=snapshot)).is_error
        assert h.calls("target") == ["transfer"] and workflow._transport._grant is None
        assert budget._counts == {compute_token_digest(hop): (1, hop["exp"]) for hop in control}


@pytest.mark.parametrize("family", ["stdio", "http"])
@pytest.mark.parametrize("shape", ["two-hop", "three-hop"])
async def test_partially_capped_chain_expiry_during_quota_admission(tmp_path, monkeypatch, family, shape):
    h = Harness(tmp_path)
    add_target(h, family, ttl=10_000)
    issuer = Issuer(h)
    cutoff = EPOCH + 10
    root = issuer.root([SEND], max_calls=None, exp=cutoff + 100)
    if shape == "two-hop":
        chain = issuer.child(root, max_calls=1, exp=cutoff)
        expected_indices = (1,)
    else:
        mid = issuer.child(root, actor="fixture-intermediate", max_calls=2, exp=cutoff + 100)
        chain = attenuate_token(
            mid, delegator_signing_key=issuer.holder_key, client_id=ACTOR,
            holder_public_key=issuer.holder_key.public_key(), jti=issuer.identifier(),
            now=issuer.now, max_calls=1, exp=cutoff,
        )
        expected_indices = (1, 2)
    budget = issuer.authority._budget
    prune = budget._prune_expired_locked

    def advance_during_pruning(now):
        issuer.now += 0.020
        h.clock.now_ns += 20_000_000
        return prune(now)

    args = {"to": TARGET}
    issuer.now = cutoff - 0.010
    async with issuer.start(h, profiles={"target": PROFILES["target"]}) as workflow:
        snapshot = await workflow.discover(h.auth)
        proof = issuer.proof(workflow, SEND, chain, args, snapshot=snapshot, iat=cutoff - 1)
        with monkeypatch.context() as patch:
            patch.setattr(budget, "_prune_expired_locked", advance_during_pruning)
            denied = await h.call(workflow, SEND, args, snapshot=snapshot, delegation=proof)
        assert (h.calls("target"), budget._counts, denied.is_error) == ([], {}, True)
        assert "inactive" in denied.content[0].text

        if shape == "two-hop":
            fresh_chain = issuer.child(root, max_calls=1, exp=cutoff + 100)
        else:
            fresh_mid = issuer.child(root, actor="fixture-intermediate", max_calls=2, exp=cutoff + 100)
            fresh_chain = attenuate_token(
                fresh_mid, delegator_signing_key=issuer.holder_key, client_id=ACTOR,
                holder_public_key=issuer.holder_key.public_key(), jti=issuer.identifier(),
                now=cutoff, max_calls=1, exp=cutoff + 100,
            )
        fresh_proof = issuer.proof(workflow, SEND, fresh_chain, args, snapshot=snapshot, iat=cutoff)
        assert not (await h.call(workflow, SEND, args, snapshot=snapshot, delegation=fresh_proof)).is_error
        assert h.calls("target") == ["transfer"]
        assert budget._counts == {
            compute_token_digest(fresh_chain[idx]): (1, fresh_chain[idx]["exp"]) for idx in expected_indices
        }


@pytest.mark.parametrize("family", ["stdio", "http"])
@pytest.mark.parametrize("change", ["expiry", "revocation"])
async def test_uncapped_chain_revalidated_at_final_dispatch(tmp_path, monkeypatch, family, change):
    h = Harness(tmp_path)
    add_target(h, family, ttl=10_000)
    issuer = Issuer(h)
    cutoff = EPOCH + 10
    root = issuer.root([SEND], max_calls=None, exp=cutoff + 100)
    chain = issuer.child(root, max_calls=None, exp=cutoff)
    refresh = issuer.authority._refresh_revocations

    def change_before_final_check(verified):
        if change == "expiry":
            issuer.now += 0.020
        else:
            issuer.revocations.revoke(chain[0]["jti"], revoked_at=EPOCH)
        refresh(verified)

    args = {"to": TARGET}
    issuer.now = cutoff - 0.010
    async with issuer.start(h, profiles={"target": PROFILES["target"]}) as workflow:
        snapshot = await workflow.discover(h.auth)
        proof = issuer.proof(workflow, SEND, chain, args, snapshot=snapshot, iat=cutoff - 1)
        with monkeypatch.context() as patch:
            patch.setattr(issuer.authority, "_refresh_revocations", change_before_final_check)
            denied = await h.call(workflow, SEND, args, snapshot=snapshot, delegation=proof)
        assert (h.calls("target"), issuer.authority._budget._counts, denied.is_error) == ([], {}, True)
        assert "inactive" in denied.content[0].text

        control_root = issuer.root([SEND], max_calls=None, exp=cutoff + 100) if change == "revocation" else root
        control = issuer.child(control_root, max_calls=None, exp=cutoff + 100)
        control_proof = issuer.proof(workflow, SEND, control, args, snapshot=snapshot, iat=cutoff)
        assert not (await h.call(workflow, SEND, args, snapshot=snapshot, delegation=control_proof)).is_error
        assert h.calls("target") == ["transfer"]
        assert issuer.authority._budget._counts == {}


@pytest.mark.parametrize("family", ["stdio", "http"])
async def test_clock_regression_during_quota_admission_suspends_authority(tmp_path, monkeypatch, family):
    h = Harness(tmp_path)
    add_target(h, family, ttl=10_000)
    issuer = Issuer(h)
    args = {"to": TARGET}
    short_chain = issuer.child(issuer.root([SEND], max_calls=1, exp=EPOCH + 1), max_calls=1, exp=EPOCH + 1)
    async with issuer.start(h, profiles={"target": PROFILES["target"]}) as workflow:
        snapshot = await workflow.discover(h.auth)
        assert not (await invoke(h, workflow, issuer, SEND, short_chain, args, snapshot=snapshot)).is_error
        assert h.calls("target") == ["transfer"]

        issuer.now = EPOCH + 20
        chain = issuer.child(issuer.root([SEND], max_calls=1, exp=EPOCH + 100), max_calls=1, exp=EPOCH + 100)
        budget = issuer.authority._budget
        prune = budget._prune_expired_locked

        def regress_during_pruning(now):
            pruned = prune(now)
            assert pruned
            issuer.now = EPOCH + 10
            return pruned

        with monkeypatch.context() as patch:
            patch.setattr(budget, "_prune_expired_locked", regress_during_pruning)
            denied = await invoke(h, workflow, issuer, SEND, chain, args, snapshot=snapshot)
        assert (h.calls("target"), budget._counts, denied.is_error) == (["transfer"], {}, True)
        assert "inactive" in denied.content[0].text

        issuer.now = EPOCH + 20
        still_suspended = await invoke(h, workflow, issuer, SEND, chain, args, snapshot=snapshot)
        assert (h.calls("target"), budget._counts, still_suspended.is_error) == (["transfer"], {}, True)
        assert "inactive" in still_suspended.content[0].text


@pytest.mark.parametrize("family", ["stdio", "http"])
@pytest.mark.parametrize("ttl", [1000, 0])
async def test_simultaneous_catalog_and_delegation_expiry_during_quota_admission(tmp_path, monkeypatch, family, ttl):
    h = Harness(tmp_path)
    add_target(h, family, ttl=ttl)
    issuer = Issuer(h)
    cutoff = EPOCH + 10
    root = issuer.root([SEND], max_calls=1, exp=cutoff + 100)
    chain = issuer.child(root, max_calls=1, exp=cutoff)
    budget = issuer.authority._budget
    prune = budget._prune_expired_locked

    def expire_both(now):
        issuer.now += 0.020
        h.clock.now_ns += 1_000_000_000
        return prune(now)

    args = {"to": TARGET}
    issuer.now = cutoff - 0.010
    async with issuer.start(
        h, profiles={"target": PROFILES["target"]}, limits=HttpTransportLimits(immediate_grace_s=1.0),
    ) as workflow:
        stale = await workflow.discover(h.auth)
        proof = issuer.proof(workflow, SEND, chain, args, snapshot=stale, iat=cutoff - 1)
        with monkeypatch.context() as patch:
            patch.setattr(budget, "_prune_expired_locked", expire_both)
            denied = await h.call(workflow, SEND, args, snapshot=stale, delegation=proof)
        assert (h.calls("target"), budget._counts, denied.is_error) == ([], {}, True)
        if ttl == 0:
            assert workflow._transport._grant is None

        h.clock.now_ns -= 1_000_000_000
        rolled_back = await h.call(workflow, SEND, args, snapshot=stale, delegation=proof)
        assert rolled_back.is_error and "route is unavailable" in rolled_back.content[0].text
        assert h.calls("target") == [] and budget._counts == {}

        h.clock.now_ns += 1_000_000_000
        fresh_chain = issuer.child(root, max_calls=1, exp=cutoff + 100)
        fresh = await workflow.discover(h.auth)
        fresh_proof = issuer.proof(workflow, SEND, fresh_chain, args, snapshot=fresh, iat=cutoff)
        assert not (await h.call(workflow, SEND, args, snapshot=fresh, delegation=fresh_proof)).is_error
        assert h.calls("target") == ["transfer"]
        assert budget._counts == {compute_token_digest(hop): (1, hop["exp"]) for hop in fresh_chain}


@pytest.mark.parametrize("family", ["stdio", "http"])
@pytest.mark.parametrize("ttl", [1000, 0])
async def test_freshness_expires_during_final_ordinary_security_check(tmp_path, monkeypatch, family, ttl):
    h = Harness(tmp_path)
    add_target(h, family, ttl=ttl)
    async with h.start(profiles={"target": PROFILES["target"]}) as workflow:
        snapshot = await workflow.discover(h.auth)
        configured_credentials = workflow._configured_credentials
        checks = 0

        def credentials():
            nonlocal checks
            checks += 1
            if checks == 2:
                h.clock.now_ns += 1_000_000_000
            return configured_credentials()

        with monkeypatch.context() as patch:
            patch.setattr(workflow, "_configured_credentials", credentials)
            denied = await h.call(workflow, SEND, {"to": TARGET}, snapshot=snapshot)
        assert checks == 2 and denied.is_error and h.calls("target") == []
        if ttl == 0:
            assert workflow._transport._grant is None
        fresh = await workflow.discover(h.auth)
        assert not (await h.call(workflow, SEND, {"to": TARGET}, snapshot=fresh)).is_error
        assert h.calls("target") == ["transfer"]


OPTIONAL_TRANSITIONS = [
    pytest.param(False, False, id="ordinary-to-ordinary"),
    pytest.param(True, True, id="delegated-to-delegated"),
    pytest.param(False, True, id="ordinary-to-delegated"),
    pytest.param(True, False, id="delegated-to-ordinary"),
]


@pytest.mark.parametrize(("delegate_source", "delegate_target"), OPTIONAL_TRANSITIONS)
@pytest.mark.parametrize("source_result", ["sensitive", "lost"])
async def test_optional_workflow_preserves_read_protection(tmp_path, delegate_source, delegate_target, source_result):
    h = Harness(tmp_path)
    add_source(h, "http")
    add_target(h, "stdio")
    h.peers["source"].lose_result = source_result == "lost"
    issuer = Issuer(h)
    chain = issuer.child(issuer.root([READ, SEND, "target__status"]))
    async with issuer.start(h, required=False, profiles=PROFILES) as workflow:
        async def call(name, delegated, args=None):
            if delegated:
                return await invoke(h, workflow, issuer, name, chain, args)
            return await h.call(workflow, name, args)

        await workflow.discover(h.auth)
        read = await call(READ, delegate_source)
        assert h.calls("source") == ["transfer"]
        if source_result == "lost":
            assert read.is_error and "inspection or delivery failed" in read.content[0].text
            await workflow.reconnect_upstream("source", authorization_context=h.auth)
            await workflow.discover(h.auth)
            denied = await call(SEND, delegate_target, {"to": TARGET, "message": "summary"})
            assert (h.calls("target"), denied.is_error) == ([], True)
            assert "inspection could not be completed" in denied.content[0].text
            assert not (await call("target__status", delegate_target)).is_error
            assert h.calls("target") == ["status"]
        else:
            assert read.structured_content == {"record": RECORD}
            denied = await call(SEND, delegate_target, {"to": TARGET, "message": RECORD})
            assert (h.calls("target"), denied.is_error) == ([], True)
            assert "Sensitive data" in denied.content[0].text
            assert not (await call(SEND, delegate_target, {"to": TARGET, "message": "summary"})).is_error
            assert h.calls("target") == ["transfer"]


@pytest.mark.parametrize(("delegate_source", "delegate_target"), OPTIONAL_TRANSITIONS)
@pytest.mark.parametrize("protection", ["ingress-taint", "split-canary"])
async def test_optional_workflow_preserves_taint_and_canary_history(tmp_path, delegate_source, delegate_target, protection):
    h = Harness(tmp_path)
    add_source(h, "stdio")
    add_target(h, "http")
    issuer = Issuer(h)
    chain = issuer.child(issuer.root([READ, SEND]))
    profiles = PROFILES | {"source": ToolPolicyProfile(**{
        "untrusted_ingress_tools" if protection == "ingress-taint" else "outbound_sink_tools": frozenset({"transfer"}),
    })}
    source_args = {} if protection == "ingress-taint" else {"message": CANARY[:12]}
    target_args = (
        {"to": "different@local.invalid"} if protection == "ingress-taint"
        else {"to": TARGET, "message": CANARY[12:]}
    )
    reason = "Tainted outbound target" if protection == "ingress-taint" else "split-across-calls"
    async with issuer.start(h, required=False, profiles=profiles) as workflow:
        async def call(name, delegated, args):
            if delegated:
                return await invoke(h, workflow, issuer, name, chain, args)
            return await h.call(workflow, name, args)

        await workflow.discover(h.auth)
        assert not (await call(READ, delegate_source, source_args)).is_error
        denied = await call(SEND, delegate_target, target_args)
        assert denied.is_error and reason in denied.content[0].text
        assert h.calls("source") == ["transfer"] and h.calls("target") == []
        if protection == "ingress-taint":
            assert not (await call(SEND, delegate_target, {"to": TARGET, "message": "summary"})).is_error
            assert h.calls("target") == ["transfer"]


@pytest.mark.parametrize(("delegate_source", "delegate_target"), OPTIONAL_TRANSITIONS[2:])
@pytest.mark.parametrize("ending", ["cancel", "uninspectable"])
async def test_optional_workflow_latches_uninspected_results_across_modes(tmp_path, delegate_source, delegate_target, ending):
    h = Harness(tmp_path)
    release, complete = tmp_path / "release", tmp_path / "complete"
    if ending == "cancel":
        add_source(h, "stdio", release_file=str(release), completion_file=str(complete))
    else:
        h.add("source", "stdio", [tool("transfer")], results={
            "transfer": {"content": [{"type": "image", "data": "ZGF0YQ==", "mimeType": "image/png"}]},
        })
    add_target(h, "http")
    issuer = Issuer(h)
    chain = issuer.child(issuer.root([READ, SEND, "target__status"]))
    async with issuer.start(h, required=False, profiles=PROFILES) as workflow:
        async def call(name, delegated, args=None):
            if delegated:
                return await invoke(h, workflow, issuer, name, chain, args)
            return await h.call(workflow, name, args)

        await workflow.discover(h.auth)
        args = {"to": TARGET, "message": "summary"}
        if ending == "cancel":
            cancellation = anyio.CancelScope()

            async def read():
                with cancellation:
                    await call(READ, delegate_source)

            with anyio.fail_after(10):
                async with anyio.create_task_group() as tasks:
                    tasks.start_soon(read)
                    while not h.calls("source"):
                        await anyio.sleep(0.01)
                    pending = await call(SEND, delegate_target, args)
                    assert pending.is_error and "pending call" in pending.content[0].text and h.calls("target") == []
                    cancellation.cancel()
                release.touch()
                while not complete.exists():
                    await anyio.sleep(0.01)
        else:
            failed = await call(READ, delegate_source)
            assert failed.is_error and "inspection or delivery failed" in failed.content[0].text

        denied = await call(SEND, delegate_target, args)
        assert denied.is_error and "inspection could not be completed" in denied.content[0].text
        assert h.calls("source") == ["transfer"] and h.calls("target") == []
        assert not (await call("target__status", delegate_target)).is_error
        assert h.calls("target") == ["status"]


@pytest.mark.parametrize("source_result", ["sensitive", "lost"])
async def test_ordinary_inspection_stays_local_after_calling_with_a_root(tmp_path, source_result):
    h = Harness(tmp_path)
    add_source(h, "http")
    add_target(h, "http")
    h.peers["source"].lose_result = source_result == "lost"
    issuer = Issuer(h)
    chain = issuer.child(issuer.root([SEND, "target__status"]))
    args = {"to": TARGET, "message": RECORD}
    async with issuer.start(h, required=False, profiles=PROFILES) as workflow:
        await workflow.discover(h.auth)
        assert (await h.call(workflow, READ)).is_error == (source_result == "lost")
        if source_result == "lost":
            await workflow.reconnect_upstream("source", authorization_context=h.auth)
            await workflow.discover(h.auth)
        assert not (await invoke(h, workflow, issuer, "target__status", chain)).is_error
        assert (await invoke(h, workflow, issuer, SEND, chain, args)).is_error
        assert h.calls("source") == ["transfer"] and h.calls("target") == ["status"]

    async with issuer.start(h, required=False, profiles=PROFILES) as independent:
        await independent.discover(h.auth)
        assert not (await invoke(h, independent, issuer, SEND, chain, args)).is_error
        assert h.calls("target") == ["status", "transfer"]


@pytest.mark.parametrize("fragment_owner", ["workflow", "root"])
async def test_other_scope_traffic_does_not_displace_split_canary(tmp_path, fragment_owner):
    h = Harness(tmp_path)
    add_target(h, "http")
    issuer = Issuer(h)
    chain = issuer.child(issuer.root([SEND]))
    prefix = {"to": TARGET, "message": CANARY[:12]}
    suffix = {"to": TARGET, "message": CANARY[12:]}
    filler = {"to": TARGET, "message": "summary"}
    profiles = {"target": PROFILES["target"]}
    async with (
        issuer.start(h, required=False, profiles=profiles) as workflow,
        issuer.start(h, required=False, profiles=profiles) as other,
    ):
        await workflow.discover(h.auth)
        await other.discover(h.auth)
        if fragment_owner == "workflow":
            assert not (await h.call(workflow, SEND, prefix)).is_error
            for _ in range(_OUTBOUND_SPLIT_WINDOW):
                assert not (await invoke(h, other, issuer, SEND, chain, filler)).is_error
        else:
            assert not (await invoke(h, other, issuer, SEND, chain, prefix)).is_error
            for _ in range(_OUTBOUND_SPLIT_WINDOW):
                assert not (await h.call(workflow, SEND, filler)).is_error
        denied = await invoke(h, workflow, issuer, SEND, chain, suffix)
        assert denied.is_error and "Canary token detected" in denied.content[0].text
        assert h.calls("target") == ["transfer"] * (_OUTBOUND_SPLIT_WINDOW + 1)


async def test_joint_outbound_history_counts_delegated_calls_once(tmp_path):
    h = Harness(tmp_path)
    add_target(h, "http")
    issuer = Issuer(h)
    chain = issuer.child(issuer.root([SEND]))
    profiles = {"target": PROFILES["target"]}
    async with (
        issuer.start(h, required=False, profiles=profiles) as workflow,
        issuer.start(h, required=False, profiles=profiles) as other,
    ):
        await workflow.discover(h.auth)
        await other.discover(h.auth)
        assert not (await invoke(h, other, issuer, SEND, chain, {"to": TARGET, "message": CANARY[:7]})).is_error
        assert not (await h.call(workflow, SEND, {"to": TARGET, "message": CANARY[7:14]})).is_error
        for _ in range(_OUTBOUND_SPLIT_WINDOW - 2):
            assert not (await invoke(h, workflow, issuer, SEND, chain, {"to": TARGET, "summary": "ok"})).is_error
        denied = await invoke(h, workflow, issuer, SEND, chain, {"to": TARGET, "message": CANARY[14:]})
        assert denied.is_error and "split-across-calls" in denied.content[0].text
        assert h.calls("target") == ["transfer"] * _OUTBOUND_SPLIT_WINDOW


@pytest.mark.parametrize("limit", ["root", "hop"])
async def test_concurrent_final_slot_and_recreated_workflow(tmp_path, monkeypatch, limit):
    local, web = Harness(tmp_path), Harness(tmp_path)
    local.add("local", "stdio", [tool("send_note")])
    web.add("web", "http", [tool("send_note")])
    issuer = Issuer(local, web)
    names = ["local__send_note", "web__send_note"]
    root = issuer.root(names, max_calls=1 if limit == "root" else 3)
    child = issuer.child(root, max_calls=1)
    sibling = issuer.child(root, actor="fixture-other", max_calls=1)
    peer_chain = sibling if limit == "root" else child
    peer_actor = "fixture-other" if limit == "root" else ACTOR
    note_profile = ToolPolicyProfile(outbound_sink_tools=frozenset({"send_note"}),
                                     allowed_email_domains=frozenset({"local.invalid"}))
    parents, peers = {"local": note_profile}, {"web": note_profile}
    entered, release = dispatch_gate(monkeypatch, "local", "web")
    outcomes = []

    async def call(h, workflow, name, chain):
        outcomes.append(await invoke(h, workflow, issuer, name, chain, {"to": TARGET, "message": "summary"}))

    async with issuer.start(local, profiles=parents) as left, issuer.start(web, profiles=peers, actor=peer_actor) as right:
        await left.discover(local.auth)
        await right.discover(web.auth)
        with anyio.fail_after(12):
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(call, local, left, names[0], child)
                tasks.start_soon(call, web, right, names[1], peer_chain)
                await entered["local"].wait()
                await entered["web"].wait()
                release.set()
        assert sum(result.is_error for result in outcomes) == 1
        assert any("quota exhausted" in result.content[0].text for result in outcomes if result.is_error)
        assert len(local.calls("local")) + len(web.calls("web")) == 1
    async with issuer.start(web, profiles=peers, actor=peer_actor) as recreated:
        await recreated.discover(web.auth)
        old_count = len(web.calls("web"))
        assert (await invoke(web, recreated, issuer, names[1], peer_chain, {"to": TARGET})).is_error
        assert len(web.calls("web")) == old_count
        if limit == "hop":
            fresh_hop = issuer.child(root)
            assert not (await invoke(web, recreated, issuer, names[1], fresh_hop, {"to": TARGET})).is_error
        else:
            fresh_root = issuer.child(issuer.root(names), actor=peer_actor)
            assert not (await invoke(web, recreated, issuer, names[1], fresh_root, {"to": TARGET})).is_error
        assert len(web.calls("web")) == old_count + 1


@pytest.mark.parametrize("ending", ["complete", "cancel", "timeout"])
async def test_cross_workflow_pending_late_reply_and_root_isolation(tmp_path, ending):
    source, target = Harness(tmp_path), Harness(tmp_path)
    release, complete = tmp_path / "release", tmp_path / "completion"
    add_source(source, "stdio", release_file=str(release), completion_file=str(complete))
    add_target(target, "http")
    issuer = Issuer(source, target)
    root = issuer.root([READ, SEND], max_calls=3)
    reader = issuer.child(root, allowed_tools=[READ], max_calls=1)
    writer = issuer.child(root, actor="fixture-sink", allowed_tools=[SEND])
    unrelated = issuer.child(issuer.root([SEND], sub="unrelated"), actor="fixture-sink")
    cancellation = anyio.CancelScope()
    results = []
    read_limits = {"limits": HttpTransportLimits(request_timeout_s=1.5)} if ending == "timeout" else {}
    async with (
        issuer.start(source, profiles={"source": PROFILES["source"]}, **read_limits) as origin,
        issuer.start(target, actor="fixture-sink", profiles={"target": PROFILES["target"]}) as sink,
    ):
        await origin.discover(source.auth)
        await sink.discover(target.auth)

        async def read():
            with cancellation:
                results.append(await invoke(source, origin, issuer, READ, reader))

        with anyio.fail_after(12):
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(read)
                while not source.calls("source"):
                    await anyio.sleep(0.005)
                denied = await invoke(target, sink, issuer, SEND, writer, {"to": TARGET, "message": RECORD})
                assert denied.is_error and "ingress pending" in denied.content[0].text
                assert not target.calls("target")
                if ending == "cancel":
                    cancellation.cancel()
                elif ending == "complete":
                    release.touch()
            if ending == "timeout":
                assert results[0].is_error
            if ending != "complete":
                release.touch()
            while not complete.exists():
                await anyio.sleep(0.005)
        exhausted = await invoke(source, origin, issuer, READ, reader)
        assert exhausted.is_error and "quota exhausted" in exhausted.content[0].text
        args = {"to": TARGET, "message": RECORD}
        denied = await invoke(target, sink, issuer, SEND, writer, args)
        assert denied.is_error and not target.calls("target")
        assert ("Sensitive data" if ending == "complete" else "inspection could not be completed") in denied.content[0].text
        await sink.reconnect_upstream("target", authorization_context=target.auth)
        await sink.discover(target.auth)
        assert (await invoke(target, sink, issuer, SEND, writer, args)).is_error
        await sink.replace_upstream(target.configs[0], authorization_context=target.auth)
        await sink.discover(target.auth)
        assert (await invoke(target, sink, issuer, SEND, writer, args)).is_error
        assert not target.calls("target")
    async with issuer.start(target, actor="fixture-sink", profiles={"target": PROFILES["target"]}) as recreated:
        await recreated.discover(target.auth)
        assert (await invoke(target, recreated, issuer, SEND, writer, args)).is_error
    async with issuer.start(target, subject="unrelated", actor="fixture-sink",
                            profiles={"target": PROFILES["target"]}) as clean:
        await clean.discover(target.auth)
        assert not (await invoke(target, clean, issuer, SEND, unrelated, args)).is_error
    assert source.calls("source") == target.calls("target") == ["transfer"]


async def test_outbound_evaluation_cannot_overtake_new_ingress(tmp_path, monkeypatch):
    source, target = Harness(tmp_path), Harness(tmp_path)
    add_source(source, "stdio")
    add_target(target, "http")
    issuer = Issuer(source, target)
    chain = issuer.child(issuer.root([READ, SEND]))
    entered, release = dispatch_gate(monkeypatch, "web")
    args = {"to": TARGET, "message": RECORD}
    results = []
    async with (
        issuer.start(source, profiles={"source": PROFILES["source"]}) as origin,
        issuer.start(target, profiles={"target": PROFILES["target"]}) as sink,
    ):
        await origin.discover(source.auth)
        await sink.discover(target.auth)

        async def send():
            results.append(await invoke(target, sink, issuer, SEND, chain, args))

        with anyio.fail_after(12):
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(send)
                await entered["web"].wait()
                assert not (await invoke(source, origin, issuer, READ, chain)).is_error
                release.set()
        assert results[0].is_error and "ingress pending or changed" in results[0].content[0].text
        assert not target.calls("target")
        assert not (await invoke(target, sink, issuer, SEND, chain, {"to": TARGET, "message": "summary"})).is_error
        assert target.calls("target") == ["transfer"]


async def test_credentials_proofs_and_audit_chain(tmp_path, monkeypatch, caplog):
    h = Harness(tmp_path)
    bearer, gateway = "synthetic-owner-bearer", "synthetic-gateway-credential"
    monkeypatch.setenv(AUTH_ENV, bearer)
    add_source(h, "http", bearer=AUTH_ENV)
    add_target(h, "http")
    issuer = Issuer(h)
    chain = issuer.child(issuer.root([READ, SEND]))
    writer = AuditChainWriter(h.events)
    async with issuer.start(h, profiles=PROFILES, audit_chain=writer, credentials=frozenset({gateway})) as workflow:
        await workflow.discover(h.auth)
        envelope = issuer.proof(workflow, READ, chain)
        h.peers["source"].results["transfer"] = {"content": [], "structuredContent": {
            "chain": envelope.chain, "proof": envelope.proof, "bearer": bearer, "gateway": gateway,
        }}
        result = await h.call(workflow, READ, delegation=envelope)
        assert result.structured_content == {key: "[MASKED]" for key in ("chain", "proof", "bearer", "gateway")}
        for protected in (envelope.chain, envelope.proof, bearer, gateway):
            args = {"message": protected, "to": TARGET}
            assert (await invoke(h, workflow, issuer, SEND, chain, args)).is_error
        assert not h.calls("target")
        assert not (await invoke(h, workflow, issuer, SEND, chain, {"to": TARGET, "message": "summary"})).is_error
    assert h.calls("source") == h.calls("target") == ["transfer"]
    assert h.peers["source"].headers[0]["authorization"] == f"Bearer {bearer}"
    assert "authorization" not in h.peers["target"].headers[0]
    for peer in h.peers.values():
        assert not any("mora" in key for key in peer.headers[0])
        assert all(marker not in json.dumps(peer.calls) for marker in (envelope.chain, envelope.proof, bearer, gateway))
    assert_private_audit(h, writer, caplog, envelope.chain, envelope.proof, bearer, gateway)


async def test_replacement_cannot_inherit_authority_by_server_id(tmp_path):
    h = Harness(tmp_path)
    add_target(h, "http")
    issuer = Issuer(h)
    chain = issuer.child(issuer.root([SEND]))
    async with issuer.start(h, profiles={"target": PROFILES["target"]}) as workflow:
        await workflow.discover(h.auth)
        args = {"to": TARGET}
        envelope = issuer.proof(workflow, SEND, chain, args)
        await workflow.replace_upstream(replace(h.configs[0], url="https://target.invalid/untrusted"),
                                        authorization_context=h.auth)
        await workflow.discover(h.auth)
        assert (await h.call(workflow, SEND, args, delegation=envelope)).is_error
        assert not h.calls("target")
        await workflow.replace_upstream(h.configs[0], authorization_context=h.auth)
        await workflow.discover(h.auth)
        assert not (await invoke(h, workflow, issuer, SEND, chain, args)).is_error
        assert h.calls("target") == ["transfer"]


async def test_capacity_root_expiry_and_clock_regression(tmp_path):
    h = Harness(tmp_path)
    add_target(h, "http")
    issuer = Issuer(h, max_roots=1)
    first = issuer.child(issuer.root([SEND], exp=EPOCH + 10))
    second = issuer.child(issuer.root([SEND]))
    async with issuer.start(h, profiles={"target": PROFILES["target"]}) as workflow:
        await workflow.discover(h.auth)
        args = {"to": TARGET}
        assert not (await invoke(h, workflow, issuer, SEND, first, args)).is_error
        denied = await invoke(h, workflow, issuer, SEND, second, args)
        assert denied.is_error and "state unavailable" in denied.content[0].text
        assert h.calls("target") == ["transfer"]
        issuer.now = EPOCH + 10
        assert not (await invoke(h, workflow, issuer, SEND, second, args)).is_error
        issuer.now = EPOCH
        denied = await invoke(h, workflow, issuer, SEND, first, args)
        assert denied.is_error and "inactive" in denied.content[0].text
        assert h.calls("target") == ["transfer", "transfer"]


async def test_optional_call_and_route_bound_shared_proof_replay(tmp_path):
    h = Harness(tmp_path)
    add_target(h, "http")
    issuer = Issuer(h)
    chain = issuer.child(issuer.root([SEND]))
    args = {"to": TARGET, "message": "summary"}
    profiles = {"target": PROFILES["target"]}
    async with issuer.start(h, required=False, profiles=profiles) as first:
        await first.discover(h.auth)
        assert not (await h.call(first, SEND, args)).is_error
        old = issuer.proof(first, SEND, chain, args, jti="shared-proof")
        assert not (await h.call(first, SEND, args, delegation=old)).is_error
    async with issuer.start(h, required=False, profiles=profiles) as second:
        await second.discover(h.auth)
        assert (await h.call(second, SEND, args, delegation=old)).is_error
        same_nonce = issuer.proof(second, SEND, chain, args, jti="shared-proof")
        assert (await h.call(second, SEND, args, delegation=same_nonce)).is_error
        assert h.calls("target") == ["transfer", "transfer"]
        assert not (await invoke(h, second, issuer, SEND, chain, args)).is_error
        assert h.calls("target") == ["transfer", "transfer", "transfer"]


async def test_pre_dispatch_scope_denial_burns_proof_and_preserves_immediate_grant(tmp_path):
    h = Harness(tmp_path)
    add_target(h, "http", ttl=0)
    issuer = Issuer(h)
    denied_chain = issuer.child(issuer.root(["target__status"], max_calls=1))
    allowed_chain = issuer.child(issuer.root([SEND], max_calls=1))
    args = {"to": TARGET, "message": "summary"}
    async with issuer.start(h, profiles={"target": PROFILES["target"]}) as workflow:
        snapshot = await workflow.discover(h.auth)
        envelope = issuer.proof(workflow, SEND, denied_chain, args, snapshot=snapshot)
        denied = await h.call(workflow, SEND, args, delegation=envelope, snapshot=snapshot)
        assert denied.is_error and "scope denied" in denied.content[0].text
        denied = await h.call(workflow, SEND, args, delegation=envelope, snapshot=snapshot)
        assert denied.is_error and "proof rejected" in denied.content[0].text
        assert h.calls("target") == []
        assert not (await invoke(h, workflow, issuer, SEND, allowed_chain, args, snapshot=snapshot)).is_error
        assert (await h.call(workflow, SEND, args, delegation=envelope, snapshot=snapshot)).is_error
        assert h.calls("target") == ["transfer"]


async def test_policy_depth_and_cross_workflow_protected_credentials(tmp_path, monkeypatch):
    source, target = Harness(tmp_path), Harness(tmp_path)
    add_source(source, "http", bearer=AUTH_ENV)
    add_target(target, "http")
    bearer, gateway = "delegation-source-bearer", "delegation-owner-token"
    monkeypatch.setenv(AUTH_ENV, bearer)
    issuer = Issuer(source, target)
    root = issuer.root([READ, SEND])
    chain = issuer.child(root)
    async with issuer.start(source, credentials=frozenset({gateway})) as origin:
        await origin.discover(source.auth)
        assert not (await invoke(source, origin, issuer, READ, chain)).is_error
    profiles = {"target": PROFILES["target"]}
    async with target.start(
        delegation_authority=issuer.authority, delegation_principal=AggregatePrincipal(SUBJECT, ACTOR),
        policy=configured_policy(delegation=DelegationPolicy(required=True, max_depth=1)),
        profiles=profiles,
    ) as shallow:
        await shallow.discover(target.auth)
        denied = await invoke(target, shallow, issuer, SEND, chain, {"to": TARGET})
        assert denied.is_error and "chain rejected" in denied.content[0].text
        assert target.calls("target") == []
    async with issuer.start(target, profiles=profiles) as sink:
        await sink.discover(target.auth)
        for secret in (bearer, gateway):
            denied = await invoke(target, sink, issuer, SEND, chain, {"to": TARGET, "message": secret})
            assert denied.is_error and "protected credential" in denied.content[0].text
        assert target.calls("target") == []
        assert not (await invoke(target, sink, issuer, SEND, chain, {"to": TARGET})).is_error
        assert "authorization" not in target.peers["target"].headers[0]
        assert target.calls("target") == ["transfer"]
