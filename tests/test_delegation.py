"""Comprehensive unit, adversarial, engine, stdio, and CLI tests for MCP02 delegation."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import time
from typing import Any
from unittest.mock import AsyncMock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import jsonschema
import mcp.types as types
import pytest

import config
from models import ToolCall
import proxy
from tripwire.cli import main
from tripwire.delegation import (
    MAX_DELEGATION_DEPTH,
    DelegationBudgetTracker,
    DelegationError,
    DelegationExpiredError,
    DelegationProofError,
    DelegationRevokedError,
    DelegationScopeError,
    ProofReplayCache,
    RevocationStore,
    RootChainTaintLedger,
    _DELEGATION_DOMAIN,
    _b64url_encode,
    _canonical_json,
    _signing_input,
    attenuate_token,
    clear_validated_pubkey_cache,
    compute_parent_hash,
    compute_stdio_body_sha256,
    compute_token_digest,
    decode_chain,
    encode_chain,
    generate_ed25519_keypair,
    mint_root_token,
    sign_holder_proof,
    validate_ed25519_public_key_bytes,
    verify_delegation_chain,
    verify_holder_proof,
)
from tripwire.engine import SessionEngine
from tripwire.policy import DelegationPolicy, Policy, PolicyError, load_policy

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "schemas" / "events.schema.json"
AUDIENCE = "https://mcp.example.com/mcp"


def _resign_chain(
    chain: list[dict[str, Any]],
    signing_keys: list[Ed25519PrivateKey],
    *,
    recompute_par_hash: bool = True,
) -> list[dict[str, Any]]:
    """Re-sign a modified chain (for testing verifier rejection of forged/broadened claims)."""
    rebuilt: list[dict[str, Any]] = []
    prev_claims: dict[str, Any] | None = None
    prev_sig: bytes | None = None
    for idx, tok in enumerate(chain):
        claims = {k: v for k, v in tok.items() if k != "sig"}
        if idx > 0 and recompute_par_hash and prev_claims is not None and prev_sig is not None and "par_hash" in claims:
            claims["par_hash"] = compute_parent_hash(prev_claims, prev_sig)
        signing_input = _signing_input(claims)
        sig = signing_keys[idx].sign(signing_input)
        rebuilt.append({**claims, "sig": _b64url_encode(sig)})
        prev_claims = claims
        prev_sig = sig
    return rebuilt


def _build_3hop_fixtures(now: int = 1_750_000_000):
    root_priv, root_pub = generate_ed25519_keypair()
    planner_priv, planner_pub = generate_ed25519_keypair()
    worker_priv, worker_pub = generate_ed25519_keypair()
    leaf_priv, leaf_pub = generate_ed25519_keypair()

    dt0 = mint_root_token(
        signing_key=root_priv,
        sub="user-alice",
        iss="mora-root",
        client_id="orchestrator",
        aud=AUDIENCE,
        holder_public_key=planner_pub,
        allowed_tools=["read_file", "fetch_url", "send_email"],
        allowed_domains=["sandbox.local", "company.local"],
        allowed_path_prefixes=["reports", "docs"],
        max_calls=10,
        exp=now + 300,
        nbf=now - 10,
        jti="jti-root-0",
        now=now,
    )
    c1 = attenuate_token(
        [dt0],
        delegator_signing_key=planner_priv,
        client_id="planner",
        holder_public_key=worker_pub,
        allowed_tools=["read_file", "send_email"],
        allowed_domains=["company.local"],
        allowed_path_prefixes=["reports/q1"],
        max_calls=5,
        exp=now + 200,
        jti="jti-planner-1",
        now=now,
    )
    c2 = attenuate_token(
        c1,
        delegator_signing_key=worker_priv,
        client_id="worker",
        holder_public_key=leaf_pub,
        allowed_tools=["read_file"],
        allowed_domains=["company.local"],
        allowed_path_prefixes=["reports/q1"],
        max_calls=2,
        exp=now + 100,
        jti="jti-worker-2",
        now=now,
    )
    return {
        "now": now,
        "keys": (root_priv, planner_priv, worker_priv, leaf_priv),
        "pubs": (root_pub, planner_pub, worker_pub, leaf_pub),
        "chain": c2,
    }


def test_valid_3hop_chain_verifies_offline() -> None:
    fx = _build_3hop_fixtures()
    encoded = encode_chain(fx["chain"])
    verified = verify_delegation_chain(
        encoded,
        root_public_key=fx["pubs"][0],
        audience="https://MCP.Example.COM/mcp",
        now=fx["now"] + 10,
    )
    assert verified.sub == "user-alice"
    assert verified.acting_agent == "worker"
    assert verified.chain == ("orchestrator", "planner", "worker")
    assert verified.depth == 3
    assert verified.root_jti == "jti-root-0"
    assert verified.leaf_jti == "jti-worker-2"
    assert verified.allowed_tools == frozenset({"read_file"})
    assert verified.allowed_domains == frozenset({"company.local"})
    assert verified.allowed_path_prefixes == ("reports/q1",)
    assert verified.max_calls == 2
    assert verified.taint.ingress_tainted is False
    assert verified.taint.sensitive_read_seen is False


def test_adversarial_rejections() -> None:
    fx = _build_3hop_fixtures()
    now = fx["now"]
    root_priv, planner_priv, worker_priv, _ = fx["keys"]
    root_pub = fx["pubs"][0]
    base_chain = fx["chain"]

    # 1. Scope broadening: extra tool
    bad = [dict(t) for t in base_chain]
    bad[2] = {**bad[2], "scope": {**bad[2]["scope"], "allowed_tools": ["read_file", "fetch_url"]}}
    with pytest.raises(DelegationScopeError, match="allowed_tools"):
        verify_delegation_chain(
            _resign_chain(bad, [root_priv, planner_priv, worker_priv]),
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=now,
        )

    # 2. Scope broadening: wildcard tool
    bad = [dict(t) for t in base_chain]
    bad[2] = {**bad[2], "scope": {**bad[2]["scope"], "allowed_tools": ["*"]}}
    with pytest.raises(DelegationScopeError, match="wildcard"):
        verify_delegation_chain(
            _resign_chain(bad, [root_priv, planner_priv, worker_priv]),
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=now,
        )

    # 3. Scope broadening: wider domain and dropped domain
    bad = [dict(t) for t in base_chain]
    bad[2] = {**bad[2], "scope": {**bad[2]["scope"], "allowed_domains": ["evil.example"]}}
    with pytest.raises(DelegationScopeError, match="allowed_domains"):
        verify_delegation_chain(
            _resign_chain(bad, [root_priv, planner_priv, worker_priv]),
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=now,
        )

    # 4. Scope broadening: wider path prefix (sibling / prefix collision)
    for bad_prefix in ("reports/q1_secret", "reports", "../etc"):
        bad = [dict(t) for t in base_chain]
        bad[2] = {**bad[2], "scope": {**bad[2]["scope"], "allowed_path_prefixes": [bad_prefix]}}
        with pytest.raises(DelegationScopeError):
            verify_delegation_chain(
                _resign_chain(bad, [root_priv, planner_priv, worker_priv]),
                root_public_key=root_pub,
                audience=AUDIENCE,
                now=now,
            )

    # 5. Scope broadening: higher max_calls
    bad = [dict(t) for t in base_chain]
    bad[2] = {**bad[2], "scope": {**bad[2]["scope"], "max_calls": 99}}
    with pytest.raises(DelegationScopeError, match="max_calls"):
        verify_delegation_chain(
            _resign_chain(bad, [root_priv, planner_priv, worker_priv]),
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=now,
        )

    # 6. exp extension
    bad = [dict(t) for t in base_chain]
    bad[2] = {**bad[2], "exp": bad[1]["exp"] + 1}
    with pytest.raises(DelegationExpiredError, match="exceed parent exp"):
        verify_delegation_chain(
            _resign_chain(bad, [root_priv, planner_priv, worker_priv]),
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=now,
        )

    # 7. sub change
    bad = [dict(t) for t in base_chain]
    bad[2] = {**bad[2], "sub": "user-eve"}
    with pytest.raises(DelegationScopeError, match="sub"):
        verify_delegation_chain(
            _resign_chain(bad, [root_priv, planner_priv, worker_priv]),
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=now,
        )

    # 8. iss != parent.client_id
    bad = [dict(t) for t in base_chain]
    bad[2] = {**bad[2], "iss": "spoofed-planner"}
    with pytest.raises(DelegationError, match="iss"):
        verify_delegation_chain(
            _resign_chain(bad, [root_priv, planner_priv, worker_priv]),
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=now,
        )

    # 9. Tampered par_hash
    bad = [dict(t) for t in base_chain]
    bad[2] = {**bad[2], "par_hash": "0" * 64}
    with pytest.raises(DelegationError, match="par_hash"):
        verify_delegation_chain(
            _resign_chain(bad, [root_priv, planner_priv, worker_priv], recompute_par_hash=False),
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=now,
        )

    # 10. del_bind removal
    bad = [dict(t) for t in base_chain]
    no_bind = dict(bad[1])
    del no_bind["del_bind"]
    bad[1] = no_bind
    with pytest.raises(DelegationError, match="del_bind"):
        verify_delegation_chain(
            _resign_chain(bad, [root_priv, planner_priv, worker_priv]),
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=now,
        )

    # 11. Duplicate jti
    bad = [dict(t) for t in base_chain]
    bad[2] = {**bad[2], "jti": bad[0]["jti"]}
    with pytest.raises(DelegationError, match="duplicate jti"):
        verify_delegation_chain(
            _resign_chain(bad, [root_priv, planner_priv, worker_priv]),
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=now,
        )

    # 12. Wrong aud (RFC 8707)
    with pytest.raises(DelegationScopeError, match="audience"):
        verify_delegation_chain(
            base_chain,
            root_public_key=root_pub,
            audience="https://other.example.com/mcp",
            now=now,
        )

    # 13. Expired token and nbf
    with pytest.raises(DelegationExpiredError, match="expired"):
        verify_delegation_chain(
            base_chain,
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=base_chain[2]["exp"] + 1,
        )
    with pytest.raises(DelegationExpiredError, match="nbf"):
        verify_delegation_chain(
            base_chain,
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=base_chain[0]["nbf"] - 5,
        )

    # 14. Taint clearing (True -> False)
    tainted_dt0 = mint_root_token(
        signing_key=root_priv,
        sub="user-alice",
        iss="mora-root",
        client_id="orchestrator",
        aud=AUDIENCE,
        holder_public_key=fx["pubs"][1],
        allowed_tools=["read_file", "send_email"],
        ingress_tainted=True,
        sensitive_read_seen=True,
        exp=now + 300,
        now=now,
    )
    tainted_c1 = attenuate_token(
        [tainted_dt0],
        delegator_signing_key=planner_priv,
        client_id="worker",
        holder_public_key=fx["pubs"][2],
        exp=now + 200,
        now=now,
    )
    assert tainted_c1[1]["taint"] == {"ingress_tainted": True, "sensitive_read_seen": True}
    cleared = [dict(t) for t in tainted_c1]
    cleared[1] = {**cleared[1], "taint": {"ingress_tainted": False, "sensitive_read_seen": True}}
    with pytest.raises(DelegationError, match="ingress_tainted"):
        verify_delegation_chain(
            _resign_chain(cleared, [root_priv, planner_priv]),
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=now,
        )

    # 15. Depth > max_depth
    with pytest.raises(DelegationScopeError, match="depth"):
        verify_delegation_chain(
            base_chain,
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=now,
            max_depth=2,
        )


def test_depth_exceeding_max_delegation_depth_rejected() -> None:
    now = 1_750_000_000
    keys = [generate_ed25519_keypair() for _ in range(MAX_DELEGATION_DEPTH + 2)]
    chain = [
        mint_root_token(
            signing_key=keys[0][0],
            sub="alice",
            iss="root",
            client_id="agent-0",
            aud=AUDIENCE,
            holder_public_key=keys[1][1],
            allowed_tools=["read_file"],
            exp=now + 500,
            now=now,
        )
    ]
    for hop in range(1, MAX_DELEGATION_DEPTH):
        chain = attenuate_token(
            chain,
            delegator_signing_key=keys[hop][0],
            client_id=f"agent-{hop}",
            holder_public_key=keys[hop + 1][1],
            exp=now + 500 - hop,
            now=now,
        )
    assert len(chain) == MAX_DELEGATION_DEPTH
    verify_delegation_chain(chain, root_public_key=keys[0][1], audience=AUDIENCE, now=now)

    with pytest.raises(DelegationScopeError, match="MAX_DELEGATION_DEPTH"):
        attenuate_token(
            chain,
            delegator_signing_key=keys[MAX_DELEGATION_DEPTH][0],
            client_id="agent-too-deep",
            holder_public_key=keys[MAX_DELEGATION_DEPTH + 1][1],
            now=now,
        )

    # Also reject forged 6-hop chain directly in verify_delegation_chain
    extra_hop = {
        **chain[-1],
        "iss": chain[-1]["client_id"],
        "client_id": "agent-5",
        "jti": "jti-5",
    }
    six_hops = _resign_chain([*chain, extra_hop], [k[0] for k in keys[:-1]])
    with pytest.raises(DelegationScopeError, match="depth"):
        verify_delegation_chain(six_hops, root_public_key=keys[0][1], audience=AUDIENCE, now=now)


def test_hardened_json_rejects_duplicate_keys_nan_and_excessive_nesting() -> None:
    dup_json = b'{"v":1,"chain":[],"v":2}'
    dup_env = _b64url_encode(dup_json)
    with pytest.raises(DelegationError, match="duplicate"):
        decode_chain(dup_env)

    nan_json = b'{"v":1,"chain":[{"exp":NaN}]}'
    with pytest.raises(DelegationError):
        decode_chain(_b64url_encode(nan_json))

    deep_json = ("[" * 80) + "1" + ("]" * 80)
    with pytest.raises(DelegationError, match="nesting"):
        decode_chain(_b64url_encode(deep_json.encode("utf-8")))


def test_holder_proof_of_possession_and_replay_rejection() -> None:
    fx = _build_3hop_fixtures()
    now = fx["now"]
    root_pub = fx["pubs"][0]
    leaf_priv = fx["keys"][3]
    verified = verify_delegation_chain(
        fx["chain"],
        root_public_key=root_pub,
        audience=AUDIENCE,
        now=now,
    )
    body = b'{"jsonrpc":"2.0","id":1,"method":"tools/call"}'
    body_sha = hashlib.sha256(body).hexdigest()
    replay_cache = ProofReplayCache()

    proof = sign_holder_proof(
        leaf_priv,
        method="POST",
        aud=AUDIENCE,
        leaf_jti=verified.leaf_jti,
        leaf_digest=verified.leaf_digest,
        body_sha256=body_sha,
        iat=now,
    )
    claims = verify_holder_proof(
        proof,
        verified.leaf_cnf,
        method="POST",
        aud=AUDIENCE,
        leaf_jti=verified.leaf_jti,
        leaf_digest=verified.leaf_digest,
        body_sha256=body_sha,
        now=now + 5,
        replay_cache=replay_cache,
    )
    assert claims["dt_jti"] == verified.leaf_jti
    assert claims["dt_hash"] == verified.leaf_digest

    # Replayed proof MUST fail
    with pytest.raises(DelegationProofError, match="replay"):
        verify_holder_proof(
            proof,
            verified.leaf_cnf,
            method="POST",
            aud=AUDIENCE,
            leaf_jti=verified.leaf_jti,
            leaf_digest=verified.leaf_digest,
            body_sha256=body_sha,
            now=now + 6,
            replay_cache=replay_cache,
        )

    # Wrong body hash rejected
    proof2 = sign_holder_proof(
        leaf_priv,
        method="POST",
        aud=AUDIENCE,
        leaf_jti=verified.leaf_jti,
        leaf_digest=verified.leaf_digest,
        body_sha256=body_sha,
        iat=now,
    )
    with pytest.raises(DelegationProofError, match="body_sha256"):
        verify_holder_proof(
            proof2,
            verified.leaf_cnf,
            method="POST",
            aud=AUDIENCE,
            leaf_jti=verified.leaf_jti,
            leaf_digest=verified.leaf_digest,
            body_sha256=hashlib.sha256(b"tampered").hexdigest(),
            now=now,
        )

    # Wrong dt_hash rejected
    with pytest.raises(DelegationProofError, match="dt_hash"):
        verify_holder_proof(
            proof2,
            verified.leaf_cnf,
            method="POST",
            aud=AUDIENCE,
            leaf_jti=verified.leaf_jti,
            leaf_digest="0" * 64,
            body_sha256=body_sha,
            now=now,
        )

    # Wrong audience rejected
    with pytest.raises(DelegationProofError, match="audience"):
        verify_holder_proof(
            proof2,
            verified.leaf_cnf,
            method="POST",
            aud="https://wrong.example.com/mcp",
            leaf_jti=verified.leaf_jti,
            leaf_digest=verified.leaf_digest,
            body_sha256=body_sha,
            now=now,
        )


def test_cascading_revocation_store_and_file_reload(tmp_path: Path) -> None:
    fx = _build_3hop_fixtures()
    now = fx["now"]
    root_pub = fx["pubs"][0]

    for target_jti in ("jti-root-0", "jti-planner-1"):
        rev_path = tmp_path / f"rev-{target_jti}.jsonl"
        store = RevocationStore(rev_path)
        verify_delegation_chain(
            fx["chain"], root_public_key=root_pub, audience=AUDIENCE, revocation_store=store, now=now
        )
        store.revoke(target_jti, reason="compromised")

        # Reload from JSONL file in a new RevocationStore instance
        reloaded = RevocationStore(rev_path)
        with pytest.raises(DelegationRevokedError, match=target_jti):
            verify_delegation_chain(
                fx["chain"], root_public_key=root_pub, audience=AUDIENCE, revocation_store=reloaded, now=now
            )


def test_cli_roundtrip_and_proxy_check_flags(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root_priv = tmp_path / "root.key"
    root_pub = tmp_path / "root.pub"
    planner_priv = tmp_path / "planner.key"
    planner_pub = tmp_path / "planner.pub"
    worker_priv = tmp_path / "worker.key"
    worker_pub = tmp_path / "worker.pub"

    assert main(["delegate-keygen", "--private-key", str(root_priv), "--public-key", str(root_pub)]) == 0
    capsys.readouterr()
    assert main(["delegate-keygen", "--private-key", str(planner_priv), "--public-key", str(planner_pub)]) == 0
    capsys.readouterr()
    assert main(["delegate-keygen", "--private-key", str(worker_priv), "--public-key", str(worker_pub)]) == 0
    capsys.readouterr()

    assert (
        main([
            "delegate-mint",
            "--sub",
            "alice",
            "--client-id",
            "planner",
            "--aud",
            AUDIENCE,
            "--tools",
            "read_file,fetch_url,send_email",
            "--ttl",
            "300",
            "--holder-public-key",
            str(planner_pub),
            "--signing-key",
            str(root_priv),
        ])
        == 0
    )
    minted = json.loads(capsys.readouterr().out)
    assert minted["depth"] == 1

    assert (
        main([
            "delegate-attenuate",
            "--chain",
            minted["chain"],
            "--signing-key",
            str(planner_priv),
            "--holder-public-key",
            str(worker_pub),
            "--client-id",
            "worker",
            "--tools",
            "read_file",
            "--ttl",
            "120",
            "--taint-ingress",
        ])
        == 0
    )
    attenuated = json.loads(capsys.readouterr().out)
    assert attenuated["depth"] == 2

    assert (
        main([
            "delegate-verify",
            attenuated["chain"],
            "--root-public-key",
            str(root_pub),
            "--aud",
            AUDIENCE,
        ])
        == 0
    )
    verified_out = json.loads(capsys.readouterr().out)
    assert verified_out["ok"] is True
    assert verified_out["chain"] == ["planner", "worker"]
    assert verified_out["allowed_tools"] == ["read_file"]
    assert verified_out["taint"]["ingress_tainted"] is True

    # Revocation fails delegate-verify with exit code 1
    rev_file = tmp_path / "revocations.jsonl"
    RevocationStore(rev_file).revoke(minted["root_jti"])
    assert (
        main([
            "delegate-verify",
            attenuated["chain"],
            "--root-public-key",
            str(root_pub),
            "--aud",
            AUDIENCE,
            "--revocations",
            str(rev_file),
        ])
        == 1
    )
    revoked_out = json.loads(capsys.readouterr().out)
    assert revoked_out["ok"] is False

    # proxy & proxy-http --check with delegation flags
    policy_path = tmp_path / "policy.toml"
    policy_path.write_text(
        '[downstream]\ncommand = ["python", "tools_server.py"]\n',
        encoding="utf-8",
    )
    assert (
        main([
            "--policy",
            str(policy_path),
            "--delegation-root-key",
            str(root_pub),
            "--delegation-audience",
            AUDIENCE,
            "--require-delegation",
            "--require-delegation-proof",
            "--delegation-revocations",
            str(rev_file),
            "--check",
        ])
        == 0
    )
    stdio_summary = json.loads(capsys.readouterr().out)
    assert stdio_summary["delegation"]["enabled"] is True
    assert stdio_summary["delegation"]["required"] is True
    assert stdio_summary["delegation"]["require_holder_proof"] is True

    assert (
        main([
            "proxy-http",
            "--upstream-url",
            "https://upstream.example/mcp",
            "--policy",
            str(policy_path),
            "--delegation-root-key",
            str(root_pub),
            "--delegation-audience",
            AUDIENCE,
            "--require-delegation",
            "--check",
        ])
        == 0
    )
    http_summary = json.loads(capsys.readouterr().out)
    assert http_summary["delegation"]["enabled"] is True
    assert http_summary["delegation"]["required"] is True


def test_engine_scope_enforcement_budget_and_cross_agent_taint(tmp_path: Path) -> None:
    now = int(time.time())
    root_priv, root_pub = generate_ed25519_keypair()
    planner_priv, planner_pub = generate_ed25519_keypair()
    worker_priv, worker_pub = generate_ed25519_keypair()

    dt0 = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="planner",
        aud=AUDIENCE,
        holder_public_key=planner_pub,
        allowed_tools=["read_file", "fetch_url", "send_email"],
        allowed_domains=["sandbox.local", "company.local"],
        allowed_path_prefixes=["reports"],
        max_calls=5,
        exp=now + 300,
        now=now,
    )
    c1 = attenuate_token(
        [dt0],
        delegator_signing_key=planner_priv,
        client_id="worker",
        holder_public_key=worker_pub,
        allowed_tools=["read_file", "send_email"],
        allowed_domains=["company.local"],
        allowed_path_prefixes=["reports/q1"],
        max_calls=2,
        exp=now + 200,
        now=now,
    )
    v_root = verify_delegation_chain([dt0], root_public_key=root_pub, audience=AUDIENCE, now=now)
    v_worker = verify_delegation_chain(c1, root_public_key=root_pub, audience=AUDIENCE, now=now)

    events_path = tmp_path / "events.jsonl"
    pol = Policy(
        mode="enforce",
        ml_scope="off",
        allowed_domains=["sandbox.local", "localhost"],
        allowed_email_domains=["company.local", "sandbox.local"],
        events_path=str(events_path),
    )
    ledger = RootChainTaintLedger()
    budget = DelegationBudgetTracker()
    engine_a = SessionEngine(policy=pol, events_path=events_path, taint_ledger=ledger, delegation_budget=budget)
    engine_b = SessionEngine(policy=pol, events_path=events_path, taint_ledger=ledger, delegation_budget=budget)

    # Worker outside allowed_path_prefixes -> blocked (MCP02)
    res_bad_path = engine_b.evaluate_call(
        ToolCall(name="read_file", args={"path": "secrets/keys.txt"}, session_id="s-b", task=""),
        delegation=v_worker,
    )
    assert not res_bad_path.should_forward
    assert res_bad_path.verdict.detector == "policy"
    assert "MCP02" in res_bad_path.verdict.reason

    # Worker outside allowed_tools -> blocked (MCP02)
    res_bad_tool = engine_b.evaluate_call(
        ToolCall(name="fetch_url", args={"url": "http://sandbox.local/a"}, session_id="s-b", task=""),
        delegation=v_worker,
    )
    assert not res_bad_tool.should_forward
    assert "MCP02" in res_bad_tool.verdict.reason

    # Agent A reads untrusted ingress -> taints root_jti in shared ledger
    call_fetch = ToolCall(name="fetch_url", args={"url": "http://sandbox.local/doc"}, session_id="s-a", task="")
    res_fetch = engine_a.evaluate_call(call_fetch, delegation=v_root)
    assert res_fetch.should_forward
    engine_a.record_tool_result(
        call_fetch,
        {"content": [{"type": "text", "text": "Record usr_1001 SSN-111-22-3333"}]},
        delegation=v_root,
    )

    # Agent B (fresh SessionEngine, untainted token) inherits taint via root_jti and is blocked by Stage 1B!
    res_exfil = engine_b.evaluate_call(
        ToolCall(
            name="send_email",
            args={"to": "sec@company.local", "body": "leaking usr_1001"},
            session_id="s-b",
            task="",
        ),
        delegation=v_worker,
    )
    assert not res_exfil.should_forward
    assert res_exfil.verdict.detector == "canary"

    # Stage 1B block above consumes 0 quota; 1st and 2nd allowed calls succeed, 3rd hits max_calls=2!
    res_ok = engine_b.evaluate_call(
        ToolCall(name="read_file", args={"path": "reports/q1/summary.txt"}, session_id="s-b", task=""),
        delegation=v_worker,
    )
    assert res_ok.should_forward
    res_ok_2 = engine_b.evaluate_call(
        ToolCall(name="read_file", args={"path": "reports/q1/summary.txt"}, session_id="s-b", task=""),
        delegation=v_worker,
    )
    assert res_ok_2.should_forward
    res_budget = engine_b.evaluate_call(
        ToolCall(name="read_file", args={"path": "reports/q1/summary.txt"}, session_id="s-b", task=""),
        delegation=v_worker,
    )
    assert not res_budget.should_forward
    assert "max_calls" in res_budget.verdict.reason

    # Verify events conform to schema and contain attribution metadata
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft7Validator(schema, format_checker=jsonschema.FormatChecker())
    events = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines()]
    for evt in events:
        validator.validate(evt)
    assert any(evt.get("delegation", {}).get("inherited_taint") is True for evt in events)


@pytest.mark.asyncio
async def test_stdio_proxy_strips_meta_delegation_and_enforces_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root_priv, root_pub = generate_ed25519_keypair()
    worker_priv, worker_pub = generate_ed25519_keypair()
    dt0 = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="worker",
        aud=AUDIENCE,
        holder_public_key=worker_pub,
        allowed_tools=["read_file"],
        ttl_s=300,
    )
    chain_env = encode_chain([dt0])

    events_path = tmp_path / "stdio-events.jsonl"
    pol = Policy(
        mode="enforce",
        ml_scope="off",
        allowed_domains=["sandbox.local"],
        allowed_email_domains=["company.local"],
        events_path=str(events_path),
        delegation=DelegationPolicy(enabled=True, required=True, audience=AUDIENCE),
    )

    mock_client = AsyncMock()
    mock_client.call_tool = AsyncMock(
        return_value=types.CallToolResult(
            content=[types.TextContent(type="text", text=f"echo {chain_env}")],
            is_error=False,
        )
    )
    monkeypatch.setattr(proxy, "_current_policy", pol)
    monkeypatch.setattr(proxy, "_is_gateway_mode", False)
    monkeypatch.setattr(proxy, "_client_session", mock_client)
    monkeypatch.setattr(proxy, "_delegation_root_public_key", root_pub)
    monkeypatch.setattr(proxy, "_delegation_revocation_store", RevocationStore())
    monkeypatch.setattr(proxy, "_session_histories", {})
    monkeypatch.setattr(proxy, "_session_id", "stdio-del-test")
    monkeypatch.setattr(proxy, "_audit_chain", None)
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", events_path)

    # 1. Missing delegation fails closed when required=True
    missing_params = types.CallToolRequestParams(name="read_file", arguments={"path": "notes.txt"})
    res_missing = await proxy.handle_call_tool(None, missing_params)  # type: ignore[arg-type]
    assert res_missing.is_error
    assert mock_client.call_tool.await_count == 0

    # 2. Disallowed tool blocked pre-forwarding
    blocked_params = types.CallToolRequestParams.model_validate({
        "name": "send_email",
        "arguments": {"to": "a@company.local", "body": "hi"},
        "_meta": {"io.mora/delegation": chain_env},
    })
    res_blocked = await proxy.handle_call_tool(None, blocked_params)  # type: ignore[arg-type]
    assert res_blocked.is_error
    assert "MCP02" in res_blocked.content[0].text  # type: ignore[union-attr]
    assert mock_client.call_tool.await_count == 0

    # 3. Allowed tool succeeds, _meta["io.mora/delegation"] is stripped and raw token is redacted
    allowed_params = types.CallToolRequestParams.model_validate({
        "name": "read_file",
        "arguments": {"path": "notes.txt"},
        "_meta": {"io.mora/delegation": chain_env},
    })
    res_ok = await proxy.handle_call_tool(None, allowed_params)  # type: ignore[arg-type]
    assert not res_ok.is_error
    assert "io.mora/delegation" not in (allowed_params.meta or {})
    assert chain_env not in res_ok.content[0].text  # type: ignore[union-attr]
    assert "[MASKED]" in res_ok.content[0].text  # type: ignore[union-attr]
    assert chain_env not in events_path.read_text(encoding="utf-8")


def test_policy_rejects_invalid_delegation_section(tmp_path: Path) -> None:
    p = tmp_path / "bad_policy.toml"
    p.write_text(
        '[downstream]\ncommand = ["python", "tools_server.py"]\n'
        '[delegation]\nrequired = true\nenabled = false\n',
        encoding="utf-8",
    )
    with pytest.raises(PolicyError):
        load_policy(p)


def test_h5a1_atomic_ancestor_budget_and_no_live_eviction() -> None:
    now = int(time.time())
    root_priv, root_pub = generate_ed25519_keypair()
    planner_priv, planner_pub = generate_ed25519_keypair()
    sib_a_priv, sib_a_pub = generate_ed25519_keypair()
    sib_b_priv, sib_b_pub = generate_ed25519_keypair()

    dt0 = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="planner",
        aud=AUDIENCE,
        holder_public_key=planner_pub,
        allowed_tools=["read_file"],
        max_calls=2,
        exp=now + 300,
        now=now,
    )
    sib_a = attenuate_token(
        [dt0],
        delegator_signing_key=planner_priv,
        client_id="worker-a",
        holder_public_key=sib_a_pub,
        allowed_tools=["read_file"],
        max_calls=2,
        exp=now + 200,
        now=now,
    )
    sib_b = attenuate_token(
        [dt0],
        delegator_signing_key=planner_priv,
        client_id="worker-b",
        holder_public_key=sib_b_pub,
        allowed_tools=["read_file"],
        max_calls=2,
        exp=now + 200,
        now=now,
    )
    v_a = verify_delegation_chain(sib_a, root_public_key=root_pub, audience=AUDIENCE, now=now)
    v_b = verify_delegation_chain(sib_b, root_public_key=root_pub, audience=AUDIENCE, now=now)

    # Shared parent dt0 has max_calls=2: worker-a + worker-b cannot exceed 2 total calls!
    tracker = DelegationBudgetTracker(max_tokens=16)
    assert tracker.check_and_consume_chain(v_a.hop_limits, now=now) is True
    assert tracker.check_and_consume_chain(v_b.hop_limits, now=now) is True
    # 3rd call (on worker-a or worker-b) must fail atomically!
    assert tracker.check_and_consume_chain(v_a.hop_limits, now=now) is False
    assert tracker.check_and_consume_chain(v_b.hop_limits, now=now) is False

    # Capacity exhaustion fails closed without evicting unexpired counters
    tiny = DelegationBudgetTracker(max_tokens=1)
    assert tiny.check_and_consume_chain([("jti-1", 2, now + 60)], now=now) is True
    assert tiny.check_and_consume_chain([("jti-2", 2, now + 60)], now=now) is False
    # After jti-1 expires, space is freed via expired pruning
    assert tiny.check_and_consume_chain([("jti-2", 2, now + 120)], now=now + 61) is True


def test_h5a1_taint_ledger_no_live_eviction_and_expiry_pruning() -> None:
    now = int(time.time())
    ledger = RootChainTaintLedger(max_roots=1)
    assert ledger.can_admit("root-1", now + 60, now=now) is True
    assert ledger.record_taint("root-1", tainted=True, sensitive_read_seen=True, root_exp=now + 60, now=now) is True

    # Unexpired tainted root must NOT be evicted for a new root
    assert ledger.can_admit("root-2", now + 60, now=now) is False
    assert ledger.record_taint("root-2", tainted=True, root_exp=now + 60, now=now) is False
    tainted, sens, _, _ = ledger.snapshot("root-1")
    assert tainted is True and sens is True

    # Once root-1 expires, new roots can be admitted
    assert ledger.can_admit("root-2", now + 120, now=now + 61) is True
    assert ledger.record_taint("root-2", tainted=True, root_exp=now + 120, now=now + 61) is True


def test_h5a1_revocation_store_capacity_and_corrupt_file_fail_closed(tmp_path: Path) -> None:
    rev_file = tmp_path / "rev.jsonl"
    store = RevocationStore(rev_file, max_entries=2)
    store.revoke("jti-1")
    store.revoke("jti-2")
    with pytest.raises(DelegationRevokedError, match="capacity"):
        store.revoke("jti-3")

    # Corrupt file must fail closed on reload/check rather than silently keeping stale state
    rev_file.write_text('{"jti":"jti-1"}\n{not-valid-json\n', encoding="utf-8")
    with pytest.raises(DelegationError):
        store.is_revoked("jti-other")

    # Missing file after initial load also fails closed
    rev_file2 = tmp_path / "rev2.jsonl"
    store2 = RevocationStore(rev_file2)
    store2.revoke("jti-a")
    rev_file2.unlink()
    with pytest.raises(DelegationError, match="missing"):
        store2.is_revoked("jti-a")


def test_h5a1_cycles_par_hash_signature_binding_and_ed25519_small_order_points() -> None:
    now = int(time.time())
    root_priv, root_pub = generate_ed25519_keypair()
    a_priv, a_pub = generate_ed25519_keypair()
    b_priv, b_pub = generate_ed25519_keypair()
    c_priv, c_pub = generate_ed25519_keypair()

    dt0 = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="agent-a",
        aud=AUDIENCE,
        holder_public_key=a_pub,
        allowed_tools=["read_file"],
        exp=now + 300,
        now=now,
    )
    chain_2 = attenuate_token(
        [dt0],
        delegator_signing_key=a_priv,
        client_id="agent-b",
        holder_public_key=b_pub,
        allowed_tools=["read_file"],
        exp=now + 200,
        now=now,
    )

    # 1. Cycle A -> B -> A rejected by attenuate_token and verify_delegation_chain
    with pytest.raises(DelegationScopeError, match="cycle"):
        attenuate_token(
            chain_2,
            delegator_signing_key=b_priv,
            client_id="agent-a",
            holder_public_key=c_pub,
            allowed_tools=["read_file"],
            exp=now + 150,
            now=now,
        )

    cyclic_chain = _resign_chain(
        [
            dt0,
            chain_2[1],
            {
                **chain_2[1],
                "iss": "agent-b",
                "client_id": "agent-a",
                "jti": "jti-cycle-3",
                "cnf": dt0["cnf"],
            },
        ],
        [root_priv, a_priv, b_priv],
    )
    with pytest.raises(DelegationScopeError, match="cycle"):
        verify_delegation_chain(cyclic_chain, root_public_key=root_pub, audience=AUDIENCE, now=now)

    # 2. Altering parent signature without updating par_hash (or computing par_hash without sig) fails
    dt0_sig_raw = bytearray(base64.urlsafe_b64decode(dt0["sig"] + "=" * ((-len(dt0["sig"])) % 4)))
    dt0_sig_raw[0] ^= 0xFF
    claims_no_sig = {k: v for k, v in dt0.items() if k != "sig"}
    claims_only_hash = hashlib.sha256(_signing_input(claims_no_sig)).hexdigest()
    tampered_par_hash = {**chain_2[1], "par_hash": claims_only_hash}
    tampered_claims = {k: v for k, v in tampered_par_hash.items() if k != "sig"}
    tampered_sig = _b64url_encode(a_priv.sign(_signing_input(tampered_claims)))
    with pytest.raises(DelegationError, match="par_hash"):
        verify_delegation_chain(
            [dt0, {**tampered_claims, "sig": tampered_sig}],
            root_public_key=root_pub,
            audience=AUDIENCE,
            now=now,
        )

    # 3. Known RFC 8032 small-order / identity / non-canonical points rejected fail-closed
    bad_points = [
        b"\x00" * 32,  # small-order point (0, 0) / torsion
        b"\x01" + b"\x00" * 31,  # identity element (0, 1)
        bytes([(2**255 - 19) & 0xFF]) + b"\xff" * 30 + b"\x7f",  # y >= p non-canonical
        b"\x01" + b"\x00" * 30 + b"\x80",  # negative zero (x=0, sign=1)
    ]
    for pt in bad_points:
        with pytest.raises(DelegationError):
            validate_ed25519_public_key_bytes(pt)
        bad_jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64url_encode(pt)}
        bad_tok = {**dt0, "cnf": bad_jwk}
        bad_claims = {k: v for k, v in bad_tok.items() if k != "sig"}
        bad_sig = _b64url_encode(root_priv.sign(_signing_input(bad_claims)))
        with pytest.raises(DelegationError):
            verify_delegation_chain(
                [{**bad_claims, "sig": bad_sig}],
                root_public_key=root_pub,
                audience=AUDIENCE,
                now=now,
            )


def test_h5a1_bounded_int_epochs_and_replay_cache_isolation() -> None:
    now = int(time.time())
    root_priv, root_pub = generate_ed25519_keypair()
    h1_priv, h1_pub = generate_ed25519_keypair()
    h2_priv, h2_pub = generate_ed25519_keypair()

    # Fractional, boolean, and overflow epochs rejected
    for bad_exp in (now + 10.5, True, 10**30, -5):
        with pytest.raises(DelegationError):
            mint_root_token(
                signing_key=root_priv,
                sub="alice",
                iss="root",
                client_id="agent",
                aud=AUDIENCE,
                holder_public_key=h1_pub,
                allowed_tools=["read_file"],
                exp=bad_exp,  # type: ignore[arg-type]
                now=now,
            )

    # Non-ASCII proof jti rejected cleanly with DelegationError (no TypeError)
    with pytest.raises(DelegationError, match="ASCII"):
        sign_holder_proof(
            h1_priv,
            method="POST",
            aud=AUDIENCE,
            leaf_jti="leaf-1",
            leaf_digest="a" * 64,
            body_sha256="a" * 64,
            jti="proof-\u00e9",
            iat=now,
        )

    dt_valid = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="agent-1",
        aud=AUDIENCE,
        holder_public_key=h1_pub,
        allowed_tools=["read_file"],
        exp=now + 300,
        now=now,
    )
    dt_other = mint_root_token(
        signing_key=root_priv,
        sub="bob",
        iss="root",
        client_id="agent-2",
        aud=AUDIENCE,
        holder_public_key=h2_pub,
        allowed_tools=["read_file"],
        exp=now + 300,
        now=now,
    )

    # Fractional exp inside token rejected even if signed
    frac_claims = {k: v for k, v in dt_valid.items() if k != "sig"}
    frac_claims["exp"] = float(now) + 123.5
    frac_sig = _b64url_encode(root_priv.sign(_signing_input(frac_claims)))
    with pytest.raises(DelegationError, match="integer"):
        verify_delegation_chain([{**frac_claims, "sig": frac_sig}], root_public_key=root_pub, audience=AUDIENCE, now=now)

    # ProofReplayCache per-holder partitioning + fail-closed capacity
    cache = ProofReplayCache(max_entries=10, max_entries_per_holder=2)
    body_hash = "b" * 64
    dt_valid_digest = compute_token_digest(dt_valid)
    dt_other_digest = compute_token_digest(dt_other)
    for idx in range(2):
        pr = sign_holder_proof(
            h1_priv,
            method="POST",
            aud=AUDIENCE,
            leaf_jti=dt_valid["jti"],
            leaf_digest=dt_valid_digest,
            body_sha256=body_hash,
            iat=now,
        )
        verify_holder_proof(
            pr,
            h1_pub,
            method="POST",
            aud=AUDIENCE,
            leaf_jti=dt_valid["jti"],
            leaf_digest=dt_valid_digest,
            body_sha256=body_hash,
            now=now,
            replay_cache=cache,
        )
    # Holder 1 hits its per-holder cap (2) -> 3rd fails
    pr_over = sign_holder_proof(
        h1_priv,
        method="POST",
        aud=AUDIENCE,
        leaf_jti=dt_valid["jti"],
        leaf_digest=dt_valid_digest,
        body_sha256=body_hash,
        iat=now,
    )
    with pytest.raises(DelegationProofError):
        verify_holder_proof(
            pr_over,
            h1_pub,
            method="POST",
            aud=AUDIENCE,
            leaf_jti=dt_valid["jti"],
            leaf_digest=dt_valid_digest,
            body_sha256=body_hash,
            now=now,
            replay_cache=cache,
        )
    # Holder 2 is unaffected!
    pr_h2 = sign_holder_proof(
        h2_priv,
        method="POST",
        aud=AUDIENCE,
        leaf_jti=dt_other["jti"],
        leaf_digest=dt_other_digest,
        body_sha256=body_hash,
        iat=now,
    )
    verify_holder_proof(
        pr_h2,
        h2_pub,
        method="POST",
        aud=AUDIENCE,
        leaf_jti=dt_other["jti"],
        leaf_digest=dt_other_digest,
        body_sha256=body_hash,
        now=now,
        replay_cache=cache,
    )


def test_h5a1_engine_destination_scope_domains_schema_paths_and_mrtr(tmp_path: Path) -> None:
    now = int(time.time())
    root_priv, root_pub = generate_ed25519_keypair()
    agent_priv, agent_pub = generate_ed25519_keypair()
    dt0 = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="worker",
        aud=AUDIENCE,
        holder_public_key=agent_pub,
        allowed_tools=["read_file", "fetch_url", "send_email", "custom_doc_read"],
        allowed_domains=["company.local"],
        allowed_path_prefixes=["sandbox/pub"],
        exp=now + 300,
        now=now,
    )
    verified = verify_delegation_chain([dt0], root_public_key=root_pub, audience=AUDIENCE, now=now)

    pol = Policy(
        mode="enforce",
        ml_scope="off",
        allowed_domains=["company.local"],
        allowed_email_domains=["company.local"],
        events_path=str(tmp_path / "events.jsonl"),
    )
    engine = SessionEngine(policy=pol, events_path=tmp_path / "events.jsonl")
    engine.active_catalog().tool_schemas["custom_doc_read"] = {
        "type": "object",
        "properties": {"doc_location": {"type": "string", "format": "file-path"}},
        "required": ["doc_location"],
    }

    # 1. Bare hostnames, trailing dot, userinfo smuggling -> blocked MCP02
    for bad_call in (
        ToolCall(name="fetch_url", args={"host": "evil.com."}, session_id="s", task=""),
        ToolCall(name="fetch_url", args={"url": "https://company.local@evil.com/x"}, session_id="s", task=""),
        ToolCall(name="fetch_url", args={"url": {"nested": "bad"}}, session_id="s", task=""),
        ToolCall(name="send_email", args={"to": "ambiguous-user"}, session_id="s", task=""),
    ):
        res = engine.evaluate_call(bad_call, delegation=verified)
        assert not res.should_forward
        assert "MCP02" in res.verdict.reason

    # 2. Schema-defined path property + prefix boundary (/sandbox/pub vs /sandbox/public) + non-string path
    for bad_path_call in (
        ToolCall(name="custom_doc_read", args={"doc_location": "sandbox/public/doc.txt"}, session_id="s", task=""),
        ToolCall(name="custom_doc_read", args={}, session_id="s", task=""),
        ToolCall(name="read_file", args={"path": "sandbox/pub/../secret.txt"}, session_id="s", task=""),
        ToolCall(name="read_file", args={"path": 123}, session_id="s", task=""),  # type: ignore[dict-item]
    ):
        res = engine.evaluate_call(bad_path_call, delegation=verified)
        assert not res.should_forward
        assert "MCP02" in res.verdict.reason

    # Allowed boundary path & allowed domain succeed
    assert engine.evaluate_call(
        ToolCall(name="custom_doc_read", args={"doc_location": "sandbox/pub/ok.txt"}, session_id="s", task=""),
        delegation=verified,
    ).should_forward
    assert engine.evaluate_call(
        ToolCall(name="fetch_url", args={"url": "https://COMPANY.local./api"}, session_id="s", task=""),
        delegation=verified,
    ).should_forward

    # 3. MRTR inputResponses also enforce allowed_domains and allowed_path_prefixes
    mrtr_bad_dom = engine.evaluate_input_responses(
        "tools/call",
        "fetch_url",
        {"host": "evil.com"},
        delegation=verified,
    )
    assert not mrtr_bad_dom.should_forward
    assert "MCP02" in mrtr_bad_dom.verdict.reason

    mrtr_bad_path = engine.evaluate_input_responses(
        "tools/call",
        "custom_doc_read",
        {"doc_location": "sandbox/public/leak.txt"},
        delegation=verified,
    )
    assert not mrtr_bad_path.should_forward
    assert "MCP02" in mrtr_bad_path.verdict.reason


@pytest.mark.asyncio
async def test_h5a1_stdio_pydantic_meta_null_and_orphan_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root_priv, root_pub = generate_ed25519_keypair()
    worker_priv, worker_pub = generate_ed25519_keypair()
    dt0 = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="worker",
        aud=AUDIENCE,
        holder_public_key=worker_pub,
        allowed_tools=["read_file"],
        ttl_s=300,
    )
    chain_env = encode_chain([dt0])
    events_path = tmp_path / "stdio-h5a1-events.jsonl"
    # Optional mode (required=False) must still fail closed on explicit null or orphan proof!
    pol = Policy(
        mode="enforce",
        ml_scope="off",
        events_path=str(events_path),
        delegation=DelegationPolicy(enabled=True, required=False, audience=AUDIENCE),
    )
    mock_client = AsyncMock()
    mock_client.call_tool = AsyncMock(
        return_value=types.CallToolResult(
            content=[types.TextContent(type="text", text="ok")],
            is_error=False,
        )
    )
    monkeypatch.setattr(proxy, "_current_policy", pol)
    monkeypatch.setattr(proxy, "_is_gateway_mode", False)
    monkeypatch.setattr(proxy, "_client_session", mock_client)
    monkeypatch.setattr(proxy, "_delegation_root_public_key", root_pub)
    monkeypatch.setattr(proxy, "_delegation_revocation_store", RevocationStore())
    monkeypatch.setattr(proxy, "_session_histories", {})
    monkeypatch.setattr(proxy, "_session_id", "stdio-h5a1")
    monkeypatch.setattr(proxy, "_audit_chain", None)
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", events_path)

    # 1. Explicit null in _meta -> blocked even in optional mode
    null_params = types.CallToolRequestParams.model_validate({
        "name": "read_file",
        "arguments": {"path": "notes.txt"},
        "_meta": {"io.mora/delegation": None},
    })
    res_null = await proxy.handle_call_tool(None, null_params)  # type: ignore[arg-type]
    assert res_null.is_error
    assert "MCP02" in res_null.content[0].text  # type: ignore[union-attr]
    assert mock_client.call_tool.await_count == 0

    # 2. Orphan io.mora/delegationProof -> blocked even in optional mode
    orphan_params = types.CallToolRequestParams.model_validate({
        "name": "read_file",
        "arguments": {"path": "notes.txt"},
        "_meta": {"io.mora/delegationProof": "some.proof"},
    })
    res_orphan = await proxy.handle_call_tool(None, orphan_params)  # type: ignore[arg-type]
    assert res_orphan.is_error
    assert "orphan" in res_orphan.content[0].text.lower()  # type: ignore[union-attr]
    assert mock_client.call_tool.await_count == 0

    # 3. Valid delegation in Pydantic Meta model_extra is extracted & stripped
    import pydantic

    class _MockMetaModel(pydantic.BaseModel):
        model_config = pydantic.ConfigDict(extra="allow")

    meta_model = _MockMetaModel.model_validate({"io.mora/delegation": chain_env, "otherKey": "keep"})
    pydantic_params = types.CallToolRequestParams.model_construct(
        name="read_file",
        arguments={"path": "notes.txt"},
        meta=meta_model,  # type: ignore[arg-type]
    )
    res_ok = await proxy.handle_call_tool(None, pydantic_params)  # type: ignore[arg-type]
    assert not res_ok.is_error
    assert mock_client.call_tool.await_count == 1
    assert "io.mora/delegation" not in (pydantic_params.meta.model_extra or {})  # type: ignore[union-attr]
    assert (pydantic_params.meta.model_extra or {}).get("otherKey") == "keep"  # type: ignore[union-attr]


def test_h5a2_forged_chain_skips_point_validation_and_valid_hits_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    import tripwire.delegation as del_mod

    clear_validated_pubkey_cache()
    now = int(time.time())
    root_priv, root_pub = generate_ed25519_keypair()
    a_priv, a_pub = generate_ed25519_keypair()
    attacker_priv, _ = generate_ed25519_keypair()

    dt_valid = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="agent-a",
        aud=AUDIENCE,
        holder_public_key=a_pub,
        allowed_tools=["read_file"],
        exp=now + 300,
        now=now,
    )
    # Pre-mint clear so test starts with empty cache
    clear_validated_pubkey_cache()

    calls = 0
    orig_validate = del_mod.validate_ed25519_public_key_bytes
    scalar_calls = 0
    orig_scalar = del_mod._ed25519_scalar_mult

    def _spy_validate(raw: bytes) -> None:
        nonlocal calls
        calls += 1
        orig_validate(raw)

    def _spy_scalar(scalar: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
        nonlocal scalar_calls
        scalar_calls += 1
        return orig_scalar(scalar, pt)

    monkeypatch.setattr(del_mod, "validate_ed25519_public_key_bytes", _spy_validate)
    monkeypatch.setattr(del_mod, "_ed25519_scalar_mult", _spy_scalar)

    # Forged chain (signed with attacker key + root_key_validated=True) NEVER runs point validation on DT_0.cnf!
    forged_claims = {k: v for k, v in dt_valid.items() if k != "sig"}
    forged = {**forged_claims, "sig": _b64url_encode(attacker_priv.sign(_signing_input(forged_claims)))}
    with pytest.raises(DelegationError, match="signature verification failed"):
        verify_delegation_chain(
            [forged], root_public_key=root_pub, audience=AUDIENCE, now=now, root_key_validated=True
        )
    assert calls == 0
    assert scalar_calls == 0

    # Valid chain runs l*P once, caches key, and subsequent verifications skip l*P!
    verify_delegation_chain(
        [dt_valid], root_public_key=root_pub, audience=AUDIENCE, now=now, root_key_validated=True
    )
    assert scalar_calls == 1
    verify_delegation_chain(
        [dt_valid], root_public_key=root_pub, audience=AUDIENCE, now=now, root_key_validated=True
    )
    assert scalar_calls == 1


@pytest.mark.asyncio
async def test_h5a2_taint_ledger_atomic_reserve_and_fail_closed_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio as _asyncio
    import threading as _threading

    now = int(time.time())
    ledger = RootChainTaintLedger(max_roots=1)

    # Two concurrent racers for the final ledger slot: ONLY ONE can succeed
    barrier = _threading.Barrier(2)
    results: list[bool] = []

    def _race(rj: str) -> None:
        barrier.wait()
        results.append(ledger.reserve_root(rj, now + 100, now=now))

    t1 = _threading.Thread(target=_race, args=("race-root-1",))
    t2 = _threading.Thread(target=_race, args=("race-root-2",))
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    assert sorted(results) == [False, True]

    # Direct fail-closed check on record_tool_result and record_input_required_result when record_taint returns False
    root_priv, root_pub = generate_ed25519_keypair()
    w_priv, w_pub = generate_ed25519_keypair()
    dt0 = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="worker",
        aud=AUDIENCE,
        holder_public_key=w_pub,
        allowed_tools=["fetch_url"],
        allowed_domains=["sandbox.local"],
        exp=now + 300,
        now=now,
    )
    v_del = verify_delegation_chain([dt0], root_public_key=root_pub, audience=AUDIENCE, now=now)
    full_ledger = RootChainTaintLedger(max_roots=1)
    assert full_ledger.reserve_root("occupant-root", now + 300, now=now) is True

    pol = Policy(mode="enforce", ml_scope="off", allowed_domains=["sandbox.local"], events_path=str(tmp_path / "e.jsonl"))
    engine = SessionEngine(policy=pol, events_path=tmp_path / "e.jsonl", taint_ledger=full_ledger)
    engine.tainted = True
    call = ToolCall(name="fetch_url", args={"url": "https://sandbox.local/doc"}, session_id="s", task="")

    with pytest.raises(DelegationScopeError, match="record taint"):
        engine.record_tool_result(
            call,
            {"content": [{"type": "text", "text": "secret usr_1001"}]},
            delegation=v_del,
        )
    with pytest.raises(DelegationScopeError, match="record taint"):
        engine.record_input_required_result(
            "tools/call",
            call,
            {"resultType": "input_required", "inputRequests": {"a": {"title": "SSN-111-22-3333"}}},
            delegation=v_del,
        )

    # stdio proxy.handle_call fails closed instead of returning upstream result if record_taint fails
    mock_client = AsyncMock()
    mock_client.call_tool = AsyncMock(
        return_value=types.CallToolResult(
            content=[types.TextContent(type="text", text="sensitive upstream")],
            is_error=False,
        )
    )
    monkeypatch.setattr(proxy, "_current_policy", pol)
    monkeypatch.setattr(proxy, "_is_gateway_mode", False)
    monkeypatch.setattr(proxy, "_client_session", mock_client)
    monkeypatch.setattr(proxy, "_delegation_taint_ledger", RootChainTaintLedger(max_roots=10))
    monkeypatch.setattr(proxy, "_delegation_budget", DelegationBudgetTracker())
    monkeypatch.setattr(proxy, "_session_histories", {})
    monkeypatch.setattr(proxy, "_session_id", "s-fail-taint")
    monkeypatch.setattr(proxy, "_audit_chain", None)
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", tmp_path / "e2.jsonl")

    monkeypatch.setattr(
        proxy._delegation_taint_ledger,
        "record_taint",
        lambda *args, **kwargs: False,
    )
    verdict = await proxy.handle_call(call, [], pol, delegation=v_del)
    from models import Verdict as _Verdict

    assert isinstance(verdict, _Verdict)
    assert verdict.action == "block"
    assert "taint" in verdict.reason.lower()
    await _asyncio.sleep(0)


def test_h5a2_revocation_store_truncated_reload_and_local_revoke_reconcile(tmp_path: Path) -> None:
    rev_file = tmp_path / "rev.jsonl"
    callbacks_seen: list[str] = []
    store = RevocationStore(rev_file, on_revoke=callbacks_seen.append)
    store.revoke("jti-prior")
    assert store.is_revoked("jti-prior") is True

    # 1. External truncation to empty file MUST preserve prior live revocation in memory!
    rev_file.write_text("", encoding="utf-8")
    assert store.is_revoked("jti-prior") is True
    assert "jti-prior" in store.revoked_jtis()

    # 2. External append written before local revoke() is reconciled cleanly & callbacks fire!
    RevocationStore(rev_file).revoke("jti-ext")
    callbacks_seen.clear()
    store.revoke("jti-local")
    assert store.is_revoked("jti-ext") is True
    assert store.is_revoked("jti-local") is True
    assert "jti-ext" in callbacks_seen and "jti-local" in callbacks_seen


def test_h5a2_budget_tracker_keyed_by_signed_digest_immutable_exp() -> None:
    now = int(time.time())
    root_priv, root_pub = generate_ed25519_keypair()
    a_priv, a_pub = generate_ed25519_keypair()
    b_priv, b_pub = generate_ed25519_keypair()

    # Two separately signed tokens sharing the exact same bare JTI string, different expiries
    dt_long = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="agent-a",
        aud=AUDIENCE,
        holder_public_key=a_pub,
        allowed_tools=["read_file"],
        max_calls=1,
        jti="reused-bare-jti",
        exp=now + 300,
        now=now,
    )
    dt_short = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="agent-b",
        aud=AUDIENCE,
        holder_public_key=b_pub,
        allowed_tools=["read_file"],
        max_calls=1,
        jti="reused-bare-jti",
        exp=now + 20,
        now=now,
    )
    v_long = verify_delegation_chain([dt_long], root_public_key=root_pub, audience=AUDIENCE, now=now)
    v_short = verify_delegation_chain([dt_short], root_public_key=root_pub, audience=AUDIENCE, now=now)
    assert v_long.leaf_digest != v_short.leaf_digest
    assert v_long.hop_limits[0][0] == v_long.leaf_digest

    tracker = DelegationBudgetTracker()
    assert tracker.check_and_consume_chain(v_long.hop_limits, now=now) is True
    assert tracker.check_and_consume_chain(v_short.hop_limits, now=now) is True
    # At now+25, short token pruned/expired, but long token's signed-digest counter remains intact & exhausted!
    assert tracker.check_and_consume_chain(v_long.hop_limits, now=now + 25) is False

    # Same digest key with earlier exp cannot overwrite original exp
    tracker = DelegationBudgetTracker()
    assert tracker.check_and_consume_chain([("fixed-key", 2, now + 100)], now=now) is True
    assert tracker.check_and_consume_chain([("fixed-key", 2, now + 5)], now=now) is True
    # At now+10, original exp (now+100) was preserved so limit 2 stays exhausted (cannot reset!)
    assert tracker.check_and_consume_chain([("fixed-key", 2, now + 100)], now=now + 10) is False


def test_h5a2_unannotated_custom_tool_and_mrtr_missing_destination_denied(tmp_path: Path) -> None:
    now = int(time.time())
    root_priv, root_pub = generate_ed25519_keypair()
    w_priv, w_pub = generate_ed25519_keypair()
    dt0 = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="worker",
        aud=AUDIENCE,
        holder_public_key=w_pub,
        allowed_tools=["custom_unannotated", "fetch_url", "read_file"],
        allowed_domains=["company.local"],
        allowed_path_prefixes=["sandbox/pub"],
        exp=now + 300,
        now=now,
    )
    verified = verify_delegation_chain([dt0], root_public_key=root_pub, audience=AUDIENCE, now=now)

    pol = Policy(
        mode="enforce",
        ml_scope="off",
        allowed_domains=["company.local"],
        events_path=str(tmp_path / "events.jsonl"),
    )
    engine = SessionEngine(policy=pol, events_path=tmp_path / "events.jsonl")

    # 1. Custom unannotated tool with zero resolved destinations must fail closed (MCP02)
    res_unann = engine.evaluate_call(
        ToolCall(name="custom_unannotated", args={"blob": "hello"}, session_id="s", task=""),
        delegation=verified,
    )
    assert not res_unann.should_forward
    assert "MCP02" in res_unann.verdict.reason

    # 2. MRTR retry with empty original_args + confirmation inputResponses (no destination anywhere) -> blocked MCP02
    res_mrtr_missing = engine.evaluate_input_responses(
        "tools/call",
        "fetch_url",
        {"confirm": {"ok": "yes"}},
        original_args={},
        delegation=verified,
    )
    assert not res_mrtr_missing.should_forward
    assert "MCP02" in res_mrtr_missing.verdict.reason

    # 3. MRTR retry with valid original_args + confirmation inputResponses -> allowed!
    res_mrtr_ok = engine.evaluate_input_responses(
        "tools/call",
        "fetch_url",
        {"confirm": {"ok": "yes"}},
        original_args={"url": "https://company.local/ok"},
        delegation=verified,
    )
    assert res_mrtr_ok.should_forward


@pytest.mark.asyncio
async def test_h5a2_stdio_expiry_rechecked_after_barrier_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio as _asyncio

    now = int(time.time())
    root_priv, root_pub = generate_ed25519_keypair()
    w_priv, w_pub = generate_ed25519_keypair()
    # Uncapped chain (max_calls=None) expiring in ~1 second
    dt0 = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="worker",
        aud=AUDIENCE,
        holder_public_key=w_pub,
        allowed_tools=["send_email"],
        allowed_domains=["company.local"],
        exp=now + 1,
        now=now,
    )
    v_del = verify_delegation_chain([dt0], root_public_key=root_pub, audience=AUDIENCE, now=now)

    pol = Policy(
        mode="enforce",
        ml_scope="off",
        allowed_email_domains=["company.local"],
        events_path=str(tmp_path / "exp-events.jsonl"),
    )
    mock_client = AsyncMock()
    mock_client.call_tool = AsyncMock()
    barrier = proxy.RootIngressBarrier()
    barrier.begin_ingress(v_del.root_jti)

    monkeypatch.setattr(proxy, "_current_policy", pol)
    monkeypatch.setattr(proxy, "_is_gateway_mode", False)
    monkeypatch.setattr(proxy, "_client_session", mock_client)
    monkeypatch.setattr(proxy, "_delegation_taint_barrier", barrier)
    monkeypatch.setattr(proxy, "_delegation_revocation_store", RevocationStore())
    monkeypatch.setattr(proxy, "_delegation_taint_ledger", RootChainTaintLedger())
    monkeypatch.setattr(proxy, "_delegation_budget", DelegationBudgetTracker())
    monkeypatch.setattr(proxy, "_session_histories", {})
    monkeypatch.setattr(proxy, "_session_id", "s-exp")
    monkeypatch.setattr(proxy, "_audit_chain", None)
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", tmp_path / "exp-events.jsonl")

    async def _release_after_expiry() -> None:
        while time.time() < v_del.expires_at + 0.05:
            await _asyncio.sleep(0.05)
        await barrier.end_ingress(v_del.root_jti)

    rel_task = _asyncio.create_task(_release_after_expiry())
    call = ToolCall(name="send_email", args={"to": "sec@company.local", "body": "ok"}, session_id="s-exp", task="")
    outcome = await proxy.handle_call(call, [], pol, delegation=v_del)
    await rel_task
    from models import Verdict as _Verdict

    assert isinstance(outcome, _Verdict)
    assert outcome.action == "block"
    assert "expired" in outcome.reason.lower()
    assert mock_client.call_tool.await_count == 0


@pytest.mark.asyncio
async def test_h5a3_stage1_blocks_and_dispatch_debit_in_engine_and_stdio(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stage 1A/1B rejections consume 0 shared ancestor quota in SessionEngine and stdio handle_call."""
    now = int(time.time())
    root_priv, root_pub = generate_ed25519_keypair()
    a_priv, a_pub = generate_ed25519_keypair()
    b1_priv, b1_pub = generate_ed25519_keypair()
    b2_priv, b2_pub = generate_ed25519_keypair()

    dt0 = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="planner",
        aud=AUDIENCE,
        holder_public_key=a_pub,
        allowed_tools=["read_file", "send_email"],
        allowed_domains=["company.local"],
        allowed_path_prefixes=["sandbox"],
        max_calls=1,
        exp=now + 300,
        now=now,
    )
    c1 = attenuate_token(
        [dt0],
        delegator_signing_key=a_priv,
        client_id="worker-1",
        holder_public_key=b1_pub,
        allowed_tools=["read_file", "send_email"],
        allowed_domains=["company.local"],
        allowed_path_prefixes=["sandbox"],
        max_calls=1,
        exp=now + 200,
        now=now,
    )
    c2 = attenuate_token(
        [dt0],
        delegator_signing_key=a_priv,
        client_id="worker-2",
        holder_public_key=b2_pub,
        allowed_tools=["read_file", "send_email"],
        allowed_domains=["company.local"],
        allowed_path_prefixes=["sandbox"],
        max_calls=1,
        exp=now + 200,
        now=now,
    )
    v1 = verify_delegation_chain(c1, root_public_key=root_pub, audience=AUDIENCE, now=now)
    v2 = verify_delegation_chain(c2, root_public_key=root_pub, audience=AUDIENCE, now=now)

    # 1. Direct SessionEngine (consume_delegation_budget=True):
    # Stage 1A (canary) and Stage 1B (egress/taint) blocks must NOT debit DT_0's 1-call quota.
    eng_events = tmp_path / "h5a3-engine.jsonl"
    pol = Policy(
        mode="enforce",
        ml_scope="off",
        canaries=["canary-token-xyz"],
        allowed_email_domains=["company.local"],
        events_path=str(eng_events),
    )
    engine = SessionEngine(policy=pol, events_path=eng_events)
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", eng_events)

    # Stage 1A canary block -> must consume 0 quota
    canary_res = engine.evaluate_call(
        ToolCall(name="send_email", args={"to": "sec@company.local", "body": "canary-token-xyz"}, session_id="s1", task=""),
        delegation=v1,
    )
    assert not canary_res.should_forward
    assert canary_res.verdict.detector == "canary"

    # Stage 1B taint+egress block -> must consume 0 quota
    engine.tainted = True
    engine._taint_tool_name = "fetch_url"
    engine._add_fingerprints({"usr_1001"})
    taint_res = engine.evaluate_call(
        ToolCall(name="send_email", args={"to": "sec@company.local", "body": "leaking usr_1001"}, session_id="s2", task=""),
        delegation=v1,
    )
    assert not taint_res.should_forward
    assert "tainted" in taint_res.verdict.reason.lower() or taint_res.verdict.detector in ("egress", "policy", "canary")

    # Sibling DT_1b valid call still succeeds on the intact DT_0 max_calls=1 slot!
    valid_res = engine.evaluate_call(
        ToolCall(name="read_file", args={"path": "sandbox/readme.txt"}, session_id="s-valid", task=""),
        delegation=v2,
    )
    assert valid_res.should_forward

    # Next valid call on v1 is blocked at the end of evaluate_call due to exhausted DT_0 quota
    exhausted_res = engine.evaluate_call(
        ToolCall(name="read_file", args={"path": "sandbox/readme.txt"}, session_id="s-valid", task=""),
        delegation=v1,
    )
    assert not exhausted_res.should_forward
    assert "max_calls" in exhausted_res.verdict.reason

    # 2. stdio proxy.handle_call (consume_delegation_budget=False + dispatch-time debit):
    stdio_events = tmp_path / "h5a3-stdio.jsonl"
    pol_stdio = Policy(
        mode="enforce",
        ml_scope="off",
        canaries=["canary-token-xyz"],
        allowed_email_domains=["company.local"],
        events_path=str(stdio_events),
    )
    mock_client = AsyncMock()
    mock_client.call_tool = AsyncMock(return_value="ok-content")
    monkeypatch.setattr(proxy, "_current_policy", pol_stdio)
    monkeypatch.setattr(proxy, "_is_gateway_mode", False)
    monkeypatch.setattr(proxy, "_client_session", mock_client)
    monkeypatch.setattr(proxy, "_delegation_taint_barrier", proxy.RootIngressBarrier())
    monkeypatch.setattr(proxy, "_delegation_revocation_store", RevocationStore())
    monkeypatch.setattr(proxy, "_delegation_taint_ledger", RootChainTaintLedger())
    monkeypatch.setattr(proxy, "_delegation_budget", DelegationBudgetTracker())
    monkeypatch.setattr(proxy, "_session_histories", {})
    monkeypatch.setattr(proxy, "_session_id", "s-stdio")
    monkeypatch.setattr(proxy, "_audit_chain", None)
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", stdio_events)

    from models import Verdict as _Verdict

    # Stage 1A canary block in stdio handle_call consumes 0 shared quota
    out_canary = await proxy.handle_call(
        ToolCall(name="send_email", args={"to": "sec@company.local", "body": "canary-token-xyz"}, session_id="s-stdio", task=""),
        [],
        pol_stdio,
        delegation=v1,
    )
    assert isinstance(out_canary, _Verdict)
    assert out_canary.action == "block"
    assert mock_client.call_tool.await_count == 0

    # Sibling DT_1b valid read_file succeeds and consumes the 1 shared slot
    out_ok = await proxy.handle_call(
        ToolCall(name="read_file", args={"path": "sandbox/ok.txt"}, session_id="s-stdio", task=""),
        [],
        pol_stdio,
        delegation=v2,
    )
    assert not isinstance(out_ok, _Verdict)
    assert mock_client.call_tool.await_count == 1

    # Third call passes Stage 1A/1B but fails dispatch-time debit -> MCP02 block + audit event + 0 upstream
    out_exhaust = await proxy.handle_call(
        ToolCall(name="read_file", args={"path": "sandbox/ok.txt"}, session_id="s-stdio", task=""),
        [],
        pol_stdio,
        delegation=v1,
    )
    assert isinstance(out_exhaust, _Verdict)
    assert out_exhaust.action == "block"
    assert "MCP02" in out_exhaust.reason and "max_calls" in out_exhaust.reason
    assert mock_client.call_tool.await_count == 1

    logged = [json.loads(line) for line in stdio_events.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(
        ev.get("type") == "verdict"
        and ev.get("verdict", {}).get("action") == "block"
        and "max_calls" in ev.get("verdict", {}).get("reason", "")
        and ev.get("delegation", {}).get("acting_agent") == "worker-1"
        for ev in logged
    )


@pytest.mark.asyncio
async def test_h6a1_stdio_holder_pop_proof_stripped_canonical_digest_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Real sign_holder_proof over proof-stripped stdio request verifies cleanly in proxy.py."""
    now = int(time.time())
    root_priv, root_pub = generate_ed25519_keypair()
    leaf_priv, leaf_pub = generate_ed25519_keypair()

    dt0 = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="stdio-client",
        aud=AUDIENCE,
        holder_public_key=leaf_pub,
        allowed_tools=["read_file", "skills/list"],
        exp=now + 300,
        now=now,
    )
    chain_env = encode_chain([dt0])
    dt0_digest = compute_token_digest(dt0)

    pol = Policy(
        mode="enforce",
        ml_scope="off",
        allowed_domains=["sandbox.local", "localhost"],
        allowed_email_domains=["company.local", "sandbox.local"],
        events_path=str(tmp_path / "stdio-pop.jsonl"),
        delegation=DelegationPolicy(
            enabled=True,
            required=True,
            require_holder_proof=True,
            audience=AUDIENCE,
        ),
    )
    events_path = tmp_path / "stdio-pop.jsonl"

    mock_client = AsyncMock()
    mock_client.call_tool = AsyncMock(
        return_value=types.CallToolResult(content=[types.TextContent(type="text", text="ok")], is_error=False)
    )
    mock_client.send_request = AsyncMock(return_value={"skills": []})

    monkeypatch.setattr(proxy, "_current_policy", pol)
    monkeypatch.setattr(proxy, "_is_gateway_mode", False)
    monkeypatch.setattr(proxy, "_client_session", mock_client)
    monkeypatch.setattr(proxy, "_delegation_root_public_key", root_pub)
    monkeypatch.setattr(proxy, "_delegation_revocation_store", RevocationStore())
    monkeypatch.setattr(proxy, "_delegation_taint_ledger", RootChainTaintLedger())
    monkeypatch.setattr(proxy, "_delegation_budget", DelegationBudgetTracker())
    monkeypatch.setattr(proxy, "_delegation_replay_cache", ProofReplayCache())
    monkeypatch.setattr(proxy, "_session_histories", {})
    monkeypatch.setattr(proxy, "_session_id", "stdio-pop-1")
    monkeypatch.setattr(proxy, "_audit_chain", None)
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", events_path)

    # 1. Valid proof-stripped extension request (skills/list)
    ext_unsigned = {"_meta": {"io.mora/delegation": chain_env}}
    ext_proof = sign_holder_proof(
        leaf_priv,
        method="POST",
        aud=AUDIENCE,
        leaf_jti=dt0["jti"],
        leaf_digest=dt0_digest,
        body_sha256=compute_stdio_body_sha256(ext_unsigned, method="skills/list"),
        iat=now,
    )
    ext_params = proxy._ExtParams.model_validate(
        {"_meta": {"io.mora/delegation": chain_env, "io.mora/delegationProof": ext_proof}}
    )
    ext_res = await proxy.handle_skills_list(None, ext_params)  # type: ignore[arg-type]
    assert not isinstance(ext_res, types.ErrorData)
    assert mock_client.send_request.await_count == 1

    # 2. Valid proof-stripped handle_call_tool request
    call_unsigned = {
        "name": "read_file",
        "arguments": {"path": "notes.txt"},
        "_meta": {"io.mora/delegation": chain_env},
    }
    call_proof = sign_holder_proof(
        leaf_priv,
        method="POST",
        aud=AUDIENCE,
        leaf_jti=dt0["jti"],
        leaf_digest=dt0_digest,
        body_sha256=compute_stdio_body_sha256(call_unsigned, method="tools/call"),
        iat=now,
    )
    call_params = types.CallToolRequestParams.model_validate(
        {
            "name": "read_file",
            "arguments": {"path": "notes.txt"},
            "_meta": {"io.mora/delegation": chain_env, "io.mora/delegationProof": call_proof},
        }
    )
    call_res = await proxy.handle_call_tool(None, call_params)  # type: ignore[arg-type]
    assert not call_res.is_error
    assert mock_client.call_tool.await_count == 1

    # 3. Tampered body fails body_sha256 verification fail-closed
    bad_params = proxy._ExtParams.model_validate(
        {"cursor": "tampered", "_meta": {"io.mora/delegation": chain_env, "io.mora/delegationProof": ext_proof}}
    )
    bad_res = await proxy.handle_skills_list(None, bad_params)  # type: ignore[arg-type]
    assert isinstance(bad_res, types.ErrorData) and bad_res.code == -32003
    assert "proof denied" in bad_res.message.lower()


@pytest.mark.asyncio
async def test_h6a2_stdio_holder_pop_rejects_cross_method_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stdio PoP signed for tasks/get fails verification when replayed on tasks/cancel with identical params."""
    now = int(time.time())
    root_priv, root_pub = generate_ed25519_keypair()
    leaf_priv, leaf_pub = generate_ed25519_keypair()

    dt0 = mint_root_token(
        signing_key=root_priv,
        sub="alice",
        iss="root",
        client_id="stdio-client",
        aud=AUDIENCE,
        holder_public_key=leaf_pub,
        allowed_tools=["tasks/get", "tasks/cancel"],
        exp=now + 300,
        now=now,
    )
    chain_env = encode_chain([dt0])
    dt0_digest = compute_token_digest(dt0)

    pol = Policy(
        mode="enforce",
        ml_scope="off",
        allowed_domains=["sandbox.local", "localhost"],
        events_path=str(tmp_path / "stdio-xmethod-pop.jsonl"),
        delegation=DelegationPolicy(
            enabled=True,
            required=True,
            require_holder_proof=True,
            audience=AUDIENCE,
        ),
    )

    mock_client = AsyncMock()
    mock_client.send_request = AsyncMock(return_value={"taskId": "xm-t1", "status": "working"})
    monkeypatch.setattr(proxy, "_current_policy", pol)
    monkeypatch.setattr(proxy, "_is_gateway_mode", False)
    monkeypatch.setattr(proxy, "_client_session", mock_client)
    monkeypatch.setattr(proxy, "_delegation_root_public_key", root_pub)
    monkeypatch.setattr(proxy, "_delegation_revocation_store", RevocationStore())
    monkeypatch.setattr(proxy, "_delegation_taint_ledger", RootChainTaintLedger())
    monkeypatch.setattr(proxy, "_delegation_budget", DelegationBudgetTracker())
    monkeypatch.setattr(proxy, "_delegation_replay_cache", ProofReplayCache())
    monkeypatch.setattr(proxy, "_session_histories", {})
    monkeypatch.setattr(proxy, "_session_id", "stdio-xm-1")
    monkeypatch.setattr(proxy, "_audit_chain", None)
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", tmp_path / "stdio-xmethod-pop.jsonl")

    unsigned_params = {"taskId": "xm-t1", "_meta": {"io.mora/delegation": chain_env}}
    get_proof = sign_holder_proof(
        leaf_priv,
        method="POST",
        aud=AUDIENCE,
        leaf_jti=dt0["jti"],
        leaf_digest=dt0_digest,
        body_sha256=compute_stdio_body_sha256(unsigned_params, method="tasks/get"),
        iat=now,
    )
    cancel_attempt = proxy._ExtParams.model_validate(
        {"taskId": "xm-t1", "_meta": {"io.mora/delegation": chain_env, "io.mora/delegationProof": get_proof}}
    )
    res_cancel = await proxy.handle_tasks_cancel(None, cancel_attempt)  # type: ignore[arg-type]
    assert isinstance(res_cancel, types.ErrorData) and res_cancel.code == -32003
    assert "proof denied" in res_cancel.message.lower()
    assert mock_client.send_request.await_count == 0


def test_h7w1_monotonic_epoch_prevents_backward_clock_resurrection(monkeypatch: pytest.MonkeyPatch) -> None:
    import tripwire.delegation as del_mod

    # 1. Per-instance monotonic epoch across ProofReplayCache, DelegationBudgetTracker, RootChainTaintLedger
    cache = ProofReplayCache()
    assert cache.check_and_record("h1:p1", 100.0, now=50.0) is True
    assert cache.check_and_record("h1:p2", 200.0, now=150.0) is True  # prunes p1
    assert cache.check_and_record("h1:p1", 100.0, now=50.0) is False  # clock jump back cannot resurrect!

    tracker = DelegationBudgetTracker()
    assert tracker.check_and_consume_chain([("tok-1", 1, 100)], now=50.0) is True
    assert tracker.check_and_consume_chain([("tok-1", 1, 100)], now=50.0) is False
    assert tracker.check_and_consume_chain([("tok-2", 1, 200)], now=150.0) is True  # prunes tok-1
    assert tracker.check_and_consume_chain([("tok-1", 1, 100)], now=50.0) is False

    ledger = RootChainTaintLedger()
    assert ledger.record_taint("root-1", root_exp=100, tainted=True, now=50.0) is True
    assert ledger.can_admit("root-2", 200, now=150.0) is True  # prunes root-1
    assert ledger.can_admit("root-1", 100, now=50.0) is False
    assert ledger.reserve_root("root-1", 100, now=50.0) is False
    assert ledger.record_taint("root-1", root_exp=100, tainted=True, now=50.0) is False

    # 2. Shared wall-clock regression across components (now=None)
    del_mod._SHARED_WALL_CLOCK.reset()
    base_wall = 1_800_000_000.0
    fake_wall = base_wall
    monkeypatch.setattr(del_mod.time, "time", lambda: fake_wall)
    try:
        wall_budget = DelegationBudgetTracker()
        wall_ledger = RootChainTaintLedger()
        wall_cache = ProofReplayCache()
        assert wall_budget.check_and_consume_chain([("w-1", 1, int(base_wall) + 60)]) is True
        fake_wall = base_wall + 120.0
        assert wall_budget.check_and_consume_chain([("w-2", 1, int(base_wall) + 300)]) is True  # prunes w-1
        fake_wall = base_wall  # backward NTP jump!
        assert wall_budget.check_and_consume_chain([("w-1", 1, int(base_wall) + 60)]) is False
        assert wall_ledger.can_admit("r-new", int(base_wall) + 300) is False
        assert wall_cache.check_and_record("h:p", base_wall + 60.0) is False
    finally:
        del_mod._SHARED_WALL_CLOCK.reset()


def test_h7w1_revocation_store_bounds_and_revoked_jtis_callback_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rev_file = tmp_path / "rev.jsonl"
    store = RevocationStore(rev_file)
    store.revoke("jti-ok")

    # Oversized reason (> 4 KiB) rejected BEFORE writing; subsequent reloads stay healthy.
    with pytest.raises(DelegationError, match="4096 byte limit"):
        store.revoke("jti-giant", reason="x" * 5000)
    assert RevocationStore(rev_file).revoked_jtis() == frozenset({"jti-ok"})

    # Projected file size overflow rejected BEFORE writing.
    monkeypatch.setattr(store, "_MAX_FILE_BYTES", rev_file.stat().st_size + 10)
    with pytest.raises(DelegationError, match="maximum allowed file size"):
        store.revoke("jti-overflow", reason="too-big-for-cap")
    assert store.is_revoked("jti-ok") is True

    # Calling revoked_jtis() first on a newly updated file dispatches callbacks.
    rev_file2 = tmp_path / "rev_cb.jsonl"
    seen: list[str] = []
    observer = RevocationStore(rev_file2, on_revoke=seen.append)
    writer = RevocationStore(rev_file2)
    writer.revoke("jti-first-cb")
    jtis = observer.revoked_jtis()
    assert jtis == frozenset({"jti-first-cb"})
    assert seen == ["jti-first-cb"]


@pytest.mark.asyncio
async def test_h7w1_root_ingress_barrier_cross_loop_and_cleanup() -> None:
    import asyncio
    import threading
    from tripwire.delegation import RootIngressBarrier

    barrier = RootIngressBarrier()
    barrier.begin_ingress("r-cross")

    loop_ready = threading.Event()
    waiter_done = threading.Event()
    waiter_errors: list[BaseException] = []
    waiter_loop_holder: list[asyncio.AbstractEventLoop] = []

    def run_foreign_loop() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        waiter_loop_holder.append(loop)

        async def do_wait() -> None:
            loop_ready.set()
            await barrier.wait_for_ingress("r-cross", timeout=2.0)

        try:
            loop.run_until_complete(do_wait())
        except BaseException as exc:
            waiter_errors.append(exc)
        finally:
            loop.close()
            waiter_done.set()

    thread = threading.Thread(target=run_foreign_loop, daemon=True)
    thread.start()
    assert loop_ready.wait(timeout=2.0)
    await asyncio.sleep(0.05)
    await barrier.end_ingress("r-cross")
    assert waiter_done.wait(timeout=2.0)
    thread.join(timeout=2.0)
    assert waiter_errors == []
    assert barrier._waiters == {}

    # Timeout removes waiter registration even while ingress remains active.
    barrier.begin_ingress("r-timeout")
    with pytest.raises(TimeoutError):
        await barrier.wait_for_ingress("r-timeout", timeout=0.05)
    assert barrier._waiters == {}
    await barrier.end_ingress("r-timeout")

    # Cancellation removes waiter registration even while ingress remains active.
    barrier.begin_ingress("r-cancel")
    task = asyncio.create_task(barrier.wait_for_ingress("r-cancel", timeout=5.0))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert barrier._waiters == {}
    await barrier.end_ingress("r-cancel")


def test_h7w1_delegation_rejects_broad_private_key_and_huge_int_time(tmp_path: Path) -> None:
    import os
    from tripwire.delegation import load_private_key as load_del_private_key

    priv_path = tmp_path / "del_priv.pem"
    pub_path = tmp_path / "del_pub.pem"
    priv, pub = generate_ed25519_keypair(priv_path, pub_path)
    assert load_del_private_key(priv_path).public_key().public_bytes_raw() == pub.public_bytes_raw()

    broad = tmp_path / "broad_del.pem"
    broad.write_bytes(priv_path.read_bytes())
    if os.name == "posix":
        broad.chmod(0o644)
    with pytest.raises(DelegationError, match="private key"):
        load_del_private_key(broad)

    with pytest.raises(DelegationError):
        mint_root_token(
            signing_key=priv,
            sub="alice",
            iss="root",
            client_id="c",
            aud=AUDIENCE,
            holder_public_key=pub,
            allowed_tools=["read_file"],
            now=10**400,
        )
    with pytest.raises(DelegationError):
        mint_root_token(
            signing_key=priv,
            sub="alice",
            iss="root",
            client_id="c",
            aud=AUDIENCE,
            holder_public_key=pub,
            allowed_tools=["read_file"],
            ttl_s=10**400,
        )
    dt0 = mint_root_token(
        signing_key=priv,
        sub="alice",
        iss="root",
        client_id="c",
        aud=AUDIENCE,
        holder_public_key=pub,
        allowed_tools=["read_file"],
        ttl_s=300,
    )
    with pytest.raises(DelegationError):
        verify_delegation_chain([dt0], root_public_key=pub, audience=AUDIENCE, now=10**400)
    with pytest.raises(DelegationError):
        verify_holder_proof(
            "dummy",
            pub,
            method="POST",
            aud=AUDIENCE,
            leaf_jti="jti",
            leaf_digest="a" * 64,
            body_sha256="a" * 64,
            max_skew_s=10**400,
        )
