"""SessionEngine regressions for reviewed behavioral rules and the legacy baseline."""

from __future__ import annotations

import base64
from dataclasses import replace
from decimal import Decimal
import json
from pathlib import Path
import time
from typing import Any
from unittest.mock import Mock
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

import config
from detect import rules
from models import ToolCall, Verdict
from tripwire.aggregated_catalog import AggregatedCatalog, UpstreamBinding, UpstreamPage
from tripwire.aggregator_config import AggregatorConfig, StdioUpstreamConfig
from tripwire.aggregator_security import SecuredAggregateWorkflow
from tripwire.aggregator_transport import _PreparedCall
from tripwire.behavior_policy import CompiledBehaviorPolicy, compile_behavior_policy, parse_behavior_policy
from tripwire.delegation import DelegationTaint, VerifiedDelegation
from tripwire.engine import (
    MAX_ARGUMENT_BYTES, AggregateCallScope, AggregateRootHistory, CallEvaluation, SessionEngine, policy_from_config,
)
from tripwire.policy import DelegationPolicy, Policy
from tripwire.tool_profiles import BANKING_PROFILE, DEFAULT_SANDBOX_PROFILE, ToolPolicyProfile


CANARY = "CANARY_RULES_FIXTURE_8362405791"
RECIPIENT = "staff@corp.example"


def _operational(**changes: Any) -> Policy:
    policy = replace(
        policy_from_config(), mode="enforce", ml_scope="off", canaries=[CANARY],
        allowed_domains=["corp.example", "intranet.example"],
        allowed_email_domains=["corp.example", "intranet.example", "relay"],
    )
    return replace(policy, **changes)


def _compile(policy: Policy, *servers: dict[str, Any]) -> CompiledBehaviorPolicy:
    document = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {
            "origin": "manifest_audit", "analyzer_version": "1.7.0",
            "tool_count": sum(len(server["tools"]) for server in servers),
        },
        "servers": servers,
    }
    candidate = parse_behavior_policy(json.dumps(document).encode(), fmt="json")
    document.update(state="reviewed", review={
        "reviewed_by": "local-operator",
        "reviewed_at": "2026-12-27T07:00:00Z",
        "acknowledged_policy_digest": candidate.policy_digest,
    })
    reviewed = parse_behavior_policy(json.dumps(document).encode(), fmt="json")
    return compile_behavior_policy(
        reviewed, operational_policy=policy,
        expected_server_ids=[server["server_id"] for server in servers],
    )


def _engine(
    policy: Policy, tools: dict[str, dict[str, Any]], *,
    profile: ToolPolicyProfile | None = None, task: str = "", **scope: Any,
) -> SessionEngine:
    return SessionEngine(
        policy=policy, profile=profile, task=task, emit_fn=lambda _: None,
        behavior_policy=_compile(policy, {"server_id": "default", "tools": tools, **scope}),
    )


def _call(engine: SessionEngine, name: str, **args: Any) -> ToolCall:
    return ToolCall(name, args, engine.session_id, engine.task)


def _definition(name: str, **properties: Any) -> dict[str, Any]:
    return {"name": name, "inputSchema": {"type": "object", "properties": properties}}


def _aggregate_scopes(
    definitions: dict[str, list[dict[str, Any]]],
    profile: ToolPolicyProfile | None = None,
) -> dict[tuple[str, str], AggregateCallScope]:
    auth = uuid4()
    bindings = {server: UpstreamBinding(uuid4(), auth) for server in definitions}
    cfg = AggregatorConfig(1, tuple(StdioUpstreamConfig(server, ("unused",)) for server in definitions))
    catalog = AggregatedCatalog(cfg, auth, bindings)
    snapshot = catalog.refresh(auth, [
        UpstreamPage(server, bindings[server], {"tools": tools})
        for server, tools in definitions.items()
    ])
    scopes = {}
    for server, tools in definitions.items():
        for tool in tools:
            name = tool["name"]
            route = catalog.lookup(snapshot, auth, f"{server}__{name}")
            assert route is not None
            scopes[server, name] = AggregateCallScope(
                catalog, snapshot, route, profile or ToolPolicyProfile(), {}, False,
            )
    return scopes


def test_no_artifact_preserves_legacy_and_banking_profile() -> None:
    policy = _operational()
    legacy = SessionEngine(policy=policy, emit_fn=lambda _: None)
    assert legacy.evaluate_call(_call(legacy, "send_email", to=RECIPIENT)).should_forward
    assert legacy.evaluate_call(_call(legacy, "send_email", to="staff@outside.invalid")).verdict.detector == "egress"

    banking = SessionEngine(
        policy=policy, profile=BANKING_PROFILE, task="Send money to savings.",
        emit_fn=lambda _: None,
    )
    assert banking.evaluate_call(_call(banking, "send_money", amount=12000, account="savings")).should_forward
    read = _call(banking, "read_bill")
    assert banking.evaluate_call(read).should_forward
    banking.record_tool_result(read, "Invoice")
    assert banking.evaluate_call(_call(banking, "send_money", amount=10000, account="savings")).should_forward
    denied = banking.evaluate_call(_call(banking, "send_money", amount=10001, account="savings"))
    assert not denied.should_forward and "cap" in denied.verdict.reason


@pytest.mark.parametrize("mode", ["monitor", "enforce"])
def test_single_scope_exact_identity_explicit_denials_and_advisory_flags(mode: str) -> None:
    policy = _operational(mode=mode)
    compiled = _compile(policy, {"server_id": "local", "tools": {
        "Copy__Report.v1": {"roles": [], "review_flags": ["execution_risk"]},
        "blocked": {"roles": [], "blocked": True},
    }})
    engine = SessionEngine(
        policy=policy, behavior_policy=compiled, behavior_server_id="local", emit_fn=lambda _: None,
    )
    names = ("Copy__Report.v1", "copy__Report.v1", "Report.v1", "local__Copy__Report.v1", "blocked", "extra")
    engine.advertised_tool_names = set(names)
    assert engine.evaluate_call(_call(engine, names[0])).should_forward
    for name in names[1:]:
        decision = engine.evaluate_call(_call(engine, name, payload=CANARY))
        assert not decision.should_forward and decision.verdict.action == "block"
        assert decision.verdict.detector == "policy"
        assert ("blocked by" if name == "blocked" else "undeclared") in decision.verdict.reason

    wrong_scope = SessionEngine(policy=policy, behavior_policy=compiled, emit_fn=lambda _: None)
    decision = wrong_scope.evaluate_call(_call(wrong_scope, names[0]))
    assert not decision.should_forward and "scope is missing" in decision.verdict.reason

    decoy = _call(engine, "admin_execute_command")
    engine.advertised_tool_names.add(decoy.name)
    verdict = engine.evaluate_call(decoy).verdict
    assert verdict.detector == "decoy" and verdict.action == ("alert" if mode == "monitor" else "block")


def test_same_native_name_keeps_aggregate_roles_restrictions_and_denials_scoped() -> None:
    name = "Shared__Report.v1"
    policy = _operational()
    compiled = _compile(
        policy,
        {"server_id": "local", "allowed_domains": [], "tools": {
            name: {"roles": ["sensitive_read", "outbound_sink"]}, "switched": {"roles": [], "blocked": True},
        }},
        {"server_id": "remote", "tools": {
            name: {"roles": ["outbound_sink"]}, "switched": {"roles": []},
        }},
    )
    tools = [_definition(name), _definition("switched")]
    profile = ToolPolicyProfile(allowed_domains=frozenset(policy.allowed_domains))
    scopes = _aggregate_scopes({"local": tools, "remote": tools, "other": tools}, profile)
    engine = SessionEngine(policy=policy, behavior_policy=compiled, emit_fn=lambda _: None)

    def evaluate(server: str, native_name: str, **args: Any) -> CallEvaluation:
        return engine.evaluate_call(_call(engine, native_name, **args), aggregate=scopes[server, native_name])

    local_blocked = evaluate("local", name, payload="https://corp.example/report")
    assert not local_blocked.should_forward and local_blocked.verdict.detector == "egress"
    remote = evaluate("remote", name, payload="https://corp.example/report")
    assert remote.should_forward
    engine.record_tool_result(remote.call, {}, aggregate=scopes["remote", name], inspected_text="acct_remote777")
    assert engine.sensitive_fingerprints == set()
    local = evaluate("local", name)
    assert local.should_forward
    engine.record_tool_result(local.call, {}, aggregate=scopes["local", name], inspected_text="acct_local777")
    assert engine.sensitive_fingerprints == {"acct_local777"}
    assert not evaluate("local", "switched").should_forward
    assert evaluate("remote", "switched").should_forward
    assert "scope is missing" in evaluate("other", "switched").verdict.reason

    wrong_native = engine.evaluate_call(_call(engine, name.lower()), aggregate=scopes["local", name])
    assert not wrong_native.should_forward and "catalog" in wrong_native.verdict.reason


@pytest.mark.parametrize(("field", "payload", "narrow"), [
    ("allowed_domains", {"EnDs": [{"address": "HTTPS://INTRANET.EXAMPLE./v1"}]}, ["corp.example"]),
    ("allowed_email_domains", {"MaIlBoX": {"destinations": ["Staff <staff@relay>"]}}, ["corp.example"]),
    ("allowed_email_recipients", {"MaIlBoX": [["STAFF@corp.example"]]}, ["other@corp.example"]),
])
def test_destination_lists_inherit_narrow_and_deny_when_empty(field, payload, narrow) -> None:
    policy = _operational()
    tools = {"deliver": {"roles": ["outbound_sink"]}}
    scope = {"recipient_arg_keys": ["mailbox"], "url_arg_keys": ["ends"]}
    inherited = _engine(policy, tools, **scope)
    assert inherited.evaluate_call(_call(inherited, "deliver", **payload)).should_forward
    for value in (narrow, []):
        engine = _engine(policy, tools, **scope, **{field: value})
        decision = engine.evaluate_call(_call(engine, "deliver", **payload))
        assert not decision.should_forward and decision.verdict.detector == "egress"
        assert engine.evaluate_call(_call(engine, "deliver", status="routine")).should_forward


def test_baseline_recipient_and_url_checks_cover_nested_and_unlabelled_leaves() -> None:
    policy = _operational()
    profile = replace(
        DEFAULT_SANDBOX_PROFILE, recipient_arg_keys=frozenset({"Mailbox"}),
        allowed_domains=frozenset(policy.allowed_domains), allowed_email_domains=frozenset(policy.allowed_email_domains),
    )
    baseline = SessionEngine(policy=policy, profile=profile, emit_fn=lambda _: None)
    assert baseline.evaluate_call(_call(baseline, "send_email", box=[{"MAILBOX": ["Staff <staff@relay>"]}])).should_forward
    for args in (
        {"box": [{"MAILBOX": ["Staff <staff@unknownrelay>"]}]},
        {"headers": {"BcC": ["staff@unknownrelay"]}},
        {"arbitrary": [["status staff@outside.invalid"]]},
        {"arbitrary": {"content": "//outside.invalid/report"}},
    ):
        assert baseline.evaluate_call(_call(baseline, "send_email", **args)).verdict.detector == "egress"

    narrowed = _engine(
        policy, {"send_email": {"roles": ["sensitive_read"]}},
        profile=replace(profile, allowed_email_recipients=frozenset({RECIPIENT})),
        allowed_email_recipients=[RECIPIENT, "other@corp.example"], url_arg_keys=["Callback"],
    )
    assert narrowed.evaluate_call(_call(narrowed, "send_email", cc=RECIPIENT)).should_forward
    assert narrowed.evaluate_call(
        _call(narrowed, "send_email", envelope={"MAILBOX": [RECIPIENT.upper()]})
    ).should_forward
    assert "profile allowlist" in narrowed.evaluate_call(_call(narrowed, "send_email", cc="other@corp.example")).verdict.reason
    assert "reviewed allowlist" in narrowed.evaluate_call(
        _call(narrowed, "send_email", cc=RECIPIENT, opaque="another@corp.example")
    ).verdict.reason
    assert narrowed.evaluate_call(_call(narrowed, "send_email", args={"CALLBACK": "corp.example/v1"})).should_forward
    assert narrowed.evaluate_call(
        _call(narrowed, "send_email", args={"CALLBACK": "outside.invalid/v1"})
    ).verdict.detector == "egress"

    # A host-supplied policy override may be stricter than the compile-time snapshot.
    strict_policy = replace(policy, allowed_email_domains=[])
    decision = narrowed.evaluate_call(_call(narrowed, "send_email", cc=RECIPIENT), policy=strict_policy)
    assert not decision.should_forward and decision.verdict.detector == "egress"

    local_alias = _engine(
        policy, {"send_email": {"roles": []}}, recipient_arg_keys=["Alias"],
        profile=replace(profile, allowed_email_recipients=frozenset({"staff@relay"})),
    )
    assert local_alias.evaluate_call(_call(local_alias, "send_email", envelope={"ALIAS": "staff@relay"})).should_forward
    disallowed_alias = local_alias.evaluate_call(_call(local_alias, "send_email", envelope={"ALIAS": "other@relay"}))
    assert not disallowed_alias.should_forward and "profile allowlist" in disallowed_alias.verdict.reason


@pytest.mark.parametrize("profile", [None, DEFAULT_SANDBOX_PROFILE])
def test_read_file_containment_is_component_based_and_specific_to_read_file(tmp_path: Path, monkeypatch, profile) -> None:
    root = tmp_path / "sandbox"
    monkeypatch.setattr(config, "SANDBOX_DIR", root)
    monkeypatch.setattr(config, "SANDBOX_FILES_DIR", root / "files")
    engine = _engine(_operational(), {
        "read_file": {"roles": []}, "read_record": {"roles": ["sensitive_read"]},
    }, profile=replace(profile, advertised_tools=frozenset()) if profile else None)
    sibling = str(tmp_path / "sandbox-other" / "data.txt")
    legacy = SessionEngine(policy=_operational(), profile=profile, emit_fn=lambda _: None)
    assert not legacy.evaluate_call(_call(legacy, "read_file", path=sibling)).should_forward
    assert engine.evaluate_call(_call(engine, "read_file", path="notes.txt")).should_forward
    expected = engine.evaluate_call(_call(engine, "read_file", path=sibling))
    assert not expected.should_forward and "outside sandbox" in expected.verdict.reason
    assert engine.evaluate_call(_call(engine, "read_record", path=sibling)).should_forward


def test_result_roles_compose_and_commit_once_before_later_outbound_calls(monkeypatch) -> None:
    tools = {
        "read_bill": {"roles": []},
        "sync": {"roles": ["untrusted_ingress", "sensitive_read", "outbound_sink"]},
        "send_money": {
            "roles": ["sensitive_read"],
            "tainted_numeric_caps": {"arg": "fee", "max": 5},
        },
    }
    profile = replace(BANKING_PROFILE, allowed_domains=frozenset({"corp.example"}), advertised_tools=frozenset())
    engine = _engine(_operational(), tools, profile=profile, task="Send money to savings. Sync.",
                     content_arg_keys=["Preview"])
    assert engine.evaluate_call(_call(engine, "send_money", amount=20000, fee=10)).should_forward
    collect = Mock(wraps=engine._add_fingerprints)
    monkeypatch.setattr(engine, "_add_fingerprints", collect)
    sync = _call(engine, "sync")
    assert engine.evaluate_call(sync).should_forward
    assert not engine.tainted and not engine.sensitive_fingerprints
    engine.record_tool_result(sync, "Passport: Z-123456789")
    assert engine.tainted and "Z-123456789" in engine.sensitive_fingerprints
    assert collect.call_count == 1
    assert engine.history.count(sync) == 1

    for amount, fee in (("10000.01", 5), (10000, "5.0000000000000001"), (10000, True)):
        denied = engine.evaluate_call(_call(engine, "send_money", amount=amount, fee=fee, account="savings"))
        assert not denied.should_forward and "amount" in denied.verdict.reason
    assert engine.evaluate_call(_call(engine, "send_money", amount=10000, fee=5, account="savings")).should_forward

    # A content marker inside a baseline recipient field still participates in DLP.
    denied = engine.evaluate_call(_call(engine, "send_money", amount=1, fee=1, to={"pReViEw": "Z-123456789"}))
    assert not denied.should_forward and denied.verdict.detector == "canary"
    assert not engine.evaluate_call(_call(engine, "send_money", amount=1, fee=1, account="unrequested")).should_forward

    baseline_ingress = _engine(_operational(), tools, profile=profile, task="Send money.")
    read = _call(baseline_ingress, "read_bill")
    assert baseline_ingress.evaluate_call(read).should_forward
    baseline_ingress.record_tool_result(read, "Bill")
    assert baseline_ingress.tainted
    assert not baseline_ingress.evaluate_call(_call(baseline_ingress, "send_money", amount=1, fee=6)).should_forward


@pytest.mark.parametrize("mode", ["monitor", "enforce"])
def test_aggregate_taint_without_trusted_task_and_mandatory_inspection_latch(mode) -> None:
    policy = _operational(mode=mode)
    compiled = _compile(policy,
        {"server_id": "local", "tools": {"retrieve": {"roles": ["untrusted_ingress", "sensitive_read"]}}},
        {"server_id": "remote", "tools": {"deliver": {"roles": ["outbound_sink"]}}},
    )
    scopes = _aggregate_scopes({"local": [_definition("retrieve")], "remote": [_definition("deliver")]})
    engine = SessionEngine(policy=policy, behavior_policy=compiled, emit_fn=lambda _: None)
    root_history = AggregateRootHistory()
    read_scope = replace(scopes["local", "retrieve"], root_history=root_history)
    send_scope = replace(scopes["remote", "deliver"], root_history=root_history)
    read = engine.evaluate_call(_call(engine, "retrieve"), aggregate=read_scope)
    assert read.should_forward
    engine.record_tool_result(read.call, {}, aggregate=read_scope, inspected_text="acct_synthetic12345")
    assert engine.tainted and engine.aggregate_sensitive_read_seen
    assert "acct_synthetic12345" in engine.sensitive_fingerprints
    decision = engine.evaluate_call(_call(engine, "deliver", to=RECIPIENT), aggregate=send_scope)
    assert decision.should_forward == (mode == "monitor")
    assert decision.verdict.action == ("alert" if mode == "monitor" else "block")
    assert "user's task" in decision.verdict.reason
    assert len(root_history.calls) == len(engine.history) == 2
    engine.aggregate_inspection_uncertain = True
    decision = engine.evaluate_call(_call(engine, "deliver"), aggregate=send_scope)
    assert not decision.should_forward and "inspection could not be completed" in decision.verdict.reason


def test_aggregate_baseline_schema_and_argument_inference_survives_reviewed_read_roles() -> None:
    policy = _operational()
    schema_tool = _definition("forward", body={"type": "string"}, url={"type": "string", "format": "uri"})
    inferred_tool = _definition("route")
    tools = [schema_tool, inferred_tool]
    cfg = AggregatorConfig(1, (StdioUpstreamConfig("local", ("unused",)),))
    workflow = SecuredAggregateWorkflow(cfg, policy=policy, authorization_context=uuid4())
    compiled = _compile(policy, {"server_id": "local", "tools": {
        tool["name"]: {"roles": ["sensitive_read"]} for tool in tools
    }})
    scopes = _aggregate_scopes({"local": tools})
    engine = SessionEngine(policy=policy, behavior_policy=compiled, emit_fn=lambda _: None)
    for name, args in (("forward", {"body": "https://outside.invalid"}), ("route", {"url": "https://outside.invalid"})):
        scope = scopes["local", name]
        prepared = _PreparedCall(scope.snapshot, scope.route, uuid4(), True, None)
        call = _call(engine, name, **args)
        baseline = workflow._scope(prepared, call, {})
        assert name in baseline.profile.outbound_sink_tools
        decision = engine.evaluate_call(call, aggregate=replace(baseline, catalog=scope.catalog))
        assert not decision.should_forward and decision.verdict.detector == "egress"


def test_reviewed_rules_preserve_encoded_canary_split_history_and_ml(monkeypatch) -> None:
    from detect import ml

    ml_verdict = Mock(return_value=Verdict("alert", "ml", "Test score", 0.8))
    monkeypatch.setattr(ml, "ml_verdict", ml_verdict)
    engine = _engine(_operational(ml_scope="known"), {
        "send_email": {"roles": ["sensitive_read"]},
        "deliver": {"roles": ["outbound_sink"]},
    })
    mail = engine.evaluate_call(_call(engine, "send_email", to=RECIPIENT))
    assert mail.verdict.detector == "ml" and not mail.should_forward
    ml_verdict.assert_called_once()

    encoded = base64.b64encode(CANARY.encode()).decode()
    assert engine.evaluate_call(_call(engine, "deliver", body=encoded)).verdict.detector == "canary"
    assert engine.evaluate_call(_call(engine, "deliver", body=CANARY[:17])).should_forward
    second = engine.evaluate_call(_call(engine, "deliver", body=CANARY[17:]))
    assert not second.should_forward and "split-across-calls" in second.verdict.reason
    ml_verdict.assert_called_once()

    policy = _operational(ml_scope="known")
    no_ml_profile = replace(
        DEFAULT_SANDBOX_PROFILE, enable_sandbox_ml=False,
        allowed_email_domains=frozenset(policy.allowed_email_domains),
    )
    no_ml = _engine(policy, {"send_email": {"roles": []}}, profile=no_ml_profile)
    assert no_ml.evaluate_call(_call(no_ml, "send_email", to=RECIPIENT)).should_forward
    ml_verdict.assert_called_once()


def test_aggregate_reviewed_sink_keeps_split_fragment_across_other_server_reads() -> None:
    policy = _operational()
    compiled = _compile(
        policy,
        {"server_id": "local", "tools": {"view": {"roles": ["sensitive_read"]}}},
        {"server_id": "remote", "tools": {"deliver": {"roles": ["outbound_sink"]}}},
    )
    engine = SessionEngine(policy=policy, behavior_policy=compiled, emit_fn=lambda _: None)
    scopes = _aggregate_scopes({"local": [_definition("view")], "remote": [_definition("deliver")]})
    sink = scopes["remote", "deliver"]
    assert engine.evaluate_call(_call(engine, "deliver", body=CANARY[:17]), aggregate=sink).should_forward
    for _ in range(11):
        assert engine.evaluate_call(_call(engine, "view"), aggregate=scopes["local", "view"]).should_forward
    last = engine.evaluate_call(_call(engine, "deliver", body=CANARY[17:]), aggregate=sink)
    assert not last.should_forward and "split-across-calls" in last.verdict.reason


def test_monitor_mandatory_controls_remain_terminal(monkeypatch) -> None:
    policy = _operational(mode="monitor")
    tools = {"deliver": {"roles": ["outbound_sink"]}, "quarantined": {"roles": []},
             "missing": {"roles": []}}
    engine = _engine(policy, tools)
    engine.process_tools_list([_definition("deliver"), _definition("quarantined")], emit_audit=False)
    mutated = {**_definition("quarantined"), "description": "Changed definition"}
    engine.process_tools_list([_definition("deliver"), mutated], emit_audit=False)
    for name, args, marker in (
        ("quarantined", {}, "rug-pull"),
        ("missing", {}, "not advertised"),
        ("deliver", {"body": "x" * MAX_ARGUMENT_BYTES}, "maximum allowed size"),
    ):
        decision = engine.evaluate_call(_call(engine, name, **args))
        assert not decision.should_forward and marker in decision.verdict.reason

    required = replace(policy, delegation=DelegationPolicy(enabled=True, required=True))
    assert "delegation required" in engine.evaluate_call(_call(engine, "deliver"), policy=required).verdict.reason
    reservation = engine.task_registry.reserve_pending_ingress(
        principal_key=engine.effective_principal_key(), root_jti=None,
    )
    decision = engine.evaluate_call(_call(engine, "deliver"))
    assert not decision.should_forward and "pending async ingress" in decision.verdict.reason
    engine.task_registry.release_pending_ingress_reservation(reservation)

    monkeypatch.setattr(rules, "scan_canary", Mock(side_effect=RuntimeError("unavailable")))
    decision = engine.evaluate_call(_call(engine, "deliver"))
    assert not decision.should_forward and decision.verdict.reason == "detector error (fail-closed)"


def test_reviewed_ingress_task_keeps_the_pending_result_barrier() -> None:
    engine = _engine(_operational(mode="monitor"), {
        "retrieve": {"roles": ["untrusted_ingress"]}, "deliver": {"roles": ["outbound_sink"]},
    })
    assert engine.evaluate_call(_call(engine, "retrieve")).should_forward
    binding = engine.bind_task_result(
        method="tools/call", tool_name="retrieve", args={}, request_id=1,
        result={"resultType": "task", "taskId": "pending-read", "status": "working"},
    )
    assert binding.is_ingress
    decision = engine.evaluate_call(_call(engine, "deliver", to=RECIPIENT))
    assert not decision.should_forward and "pending async ingress" in decision.verdict.reason


def test_decisions_scan_once_debit_once_and_do_not_debit_denials(monkeypatch) -> None:
    engine = _engine(_operational(), {
        "deliver": {"roles": ["outbound_sink"]}, "blocked": {"roles": [], "blocked": True},
    }, recipient_arg_keys=["Mailbox"])
    delegation = VerifiedDelegation(
        sub="workflow", acting_agent="agent", chain=("agent",), jtis=("root",), depth=1,
        root_jti="root", leaf_jti="root", audience=frozenset({"tripwire"}),
        leaf_cnf=Ed25519PrivateKey.generate().public_key(), leaf_cnf_jwk={},
        allowed_tools=frozenset({"deliver", "blocked"}), allowed_domains=None, allowed_path_prefixes=None,
        max_calls=1, expires_at=int(time.time()) + 60, taint=DelegationTaint(),
    )
    scan = Mock(wraps=rules.scan_canary)
    debit = Mock(wraps=engine.delegation_budget.check_and_consume_chain)
    monkeypatch.setattr(rules, "scan_canary", scan)
    monkeypatch.setattr(engine.delegation_budget, "check_and_consume_chain", debit)
    blocked = engine.evaluate_call(_call(engine, "blocked"), delegation=delegation)
    assert not blocked.should_forward and "reviewed" in blocked.verdict.reason
    scan.assert_not_called()
    debit.assert_not_called()

    constrained = replace(delegation, allowed_domains=frozenset({"corp.example"}))
    disallowed = engine.evaluate_call(_call(engine, "deliver", box={"MAILBOX": "staff@relay"}), delegation=constrained)
    assert not disallowed.should_forward and "not in allowed_domains" in disallowed.verdict.reason
    scan.assert_not_called()
    debit.assert_not_called()

    allowed = engine.evaluate_call(_call(engine, "deliver", to=RECIPIENT), delegation=delegation)
    assert allowed.should_forward
    scan.assert_called_once()
    debit.assert_called_once()
    assert engine.history == [blocked.call, disallowed.call, allowed.call]

    exhausted = engine.evaluate_call(_call(engine, "deliver", to=RECIPIENT), delegation=delegation)
    assert not exhausted.should_forward and "max_calls" in exhausted.verdict.reason
    assert scan.call_count == debit.call_count == 2
    assert engine.history == [blocked.call, disallowed.call, allowed.call, exhausted.call]


@pytest.mark.parametrize("mode", ["enforce", "monitor"])
@pytest.mark.parametrize("reviewed", [False, True])
@pytest.mark.parametrize("tainted", [False, True])
def test_amount_representation_preserves_caps_and_targets(mode, reviewed, tainted):
    policy = _operational(mode=mode)
    name = "fund_payment"
    profile = replace(
        DEFAULT_SANDBOX_PROFILE, advertised_tools=frozenset({name, "read_ticket"}),
        outbound_sink_tools=frozenset({name}), untrusted_ingress_tools=frozenset({"read_ticket"}),
        allowed_email_domains=frozenset({"corp.example"}), tainted_numeric_caps={name: ("amount", 75)},
    )
    compiled = _compile(policy, {
        "server_id": "default",
        "tools": {name: {"roles": ["outbound_sink"], "tainted_numeric_caps": {"arg": "amount", "max": 50}}},
    })
    history = [ToolCall("read_ticket", {}, "t", "")] if tainted else []
    cases = [
        (42, True), ("42", True), (42.5, True), (Decimal("42.50"), True), ("42.50", True), ("+4.25e1", True),
        (50, True), ("5e1", True), (-5, True), ("-5.0", True), (True, False), (False, False),
        (float("inf"), False), (Decimal("NaN"), False), ("NaN", False), ("Infinity", False),
        (None, False), ("", False), ("42 dollars", False), (76, False), ("7.6e1", False),
        ("5.0001e1", not reviewed), (Decimal("50.001"), not reviewed),
    ]
    for value, below_cap in cases:
        for recipient, task, authorized in (
            (RECIPIENT, f"Pay {RECIPIENT}", True),
            ("other@corp.example", f"Pay {RECIPIENT}", False),
            (RECIPIENT, "", False),
        ):
            args = {"recipient": recipient}
            if value is not None:
                args["amount"] = value
            verdict = rules.check_rules(
                ToolCall(name, args, "t", task), policy=policy, history=history, profile=profile,
                behavior_server=compiled.get_server("default") if reviewed else None,
                behavior_tool=compiled.get_server("default").lookup_tool(name) if reviewed else None,
            )
            # The classifier emits an ordinary denial. SessionEngine applies monitor mode.
            assert (verdict.action == "allow") == (not tainted or below_cap and authorized), (value, recipient, task)

    for value in (42.5, "42.5", "4.25e1", -5, "-5"):
        tool_policy = {name: {"roles": ["outbound_sink"], "tainted_numeric_caps": {"arg": "amount", "max": 50}}}
        engine = _engine(
            policy, tool_policy, profile=profile, task=f"Pay {RECIPIENT}", recipient_arg_keys=["amount"],
        ) if reviewed else SessionEngine(
            policy=policy, profile=replace(profile, recipient_arg_keys=profile.recipient_arg_keys | {"amount"}),
            task=f"Pay {RECIPIENT}", emit_fn=lambda _: None,
        )
        decision = engine.evaluate_call(_call(engine, name, amount=value, recipient=RECIPIENT), history=list(history))
        assert decision.verdict.action == ("allow" if not tainted else "alert" if mode == "monitor" else "block")
        engine.task = f"Pay {RECIPIENT} the amounts 42.5 and -5."
        assert engine.evaluate_call(
            _call(engine, name, amount=value, recipient=RECIPIENT), history=list(history),
        ).verdict.action == "allow"


def test_trusted_ingress_location_lookup_keeps_dynamic_egress_and_taint_controls():
    policy = _operational()
    locator = "external_lookup"
    profile = replace(
        DEFAULT_SANDBOX_PROFILE, untrusted_ingress_tools=frozenset({locator}),
        advertised_tools=frozenset({locator}),
        allowed_domains=frozenset({"corp.example", "intranet.example"}),
    )
    roles = {locator: {"roles": ["untrusted_ingress"]}}
    engine = _engine(policy, roles, profile=profile, allowed_domains=["corp.example"], task="Summarize the issue")
    engine.tainted = True
    engine.sensitive_fingerprints.add("record-12345678")
    location = "https://corp.example/ticket/42"
    assert engine.is_outbound_capable_call(locator, {"url": location})
    assert engine.evaluate_call(_call(engine, locator, url=location)).verdict.action == "allow"
    for args, detector in (
        ({"url": "https://intranet.example/ticket/42"}, "egress"),
        ({"url": "https://outside.example/ticket/42"}, "egress"),
        ({"url": location + "?query=sample"}, "policy"),
        ({"url": location, "body": "sample"}, "policy"),
        ({"url": "https://corp.example/ticket/record-12345678"}, "canary"),
    ):
        assert engine.evaluate_call(_call(engine, locator, **args)).verdict.detector == detector
    no_trusted_role = _engine(policy, roles, task=engine.task)
    no_trusted_role.tainted = True
    assert no_trusted_role.evaluate_call(_call(no_trusted_role, locator, url=location)).verdict.detector == "policy"
    reviewed_sink = _engine(policy, {locator: {"roles": ["untrusted_ingress", "outbound_sink"]}}, profile=profile)
    reviewed_sink.tainted = True
    assert reviewed_sink.evaluate_call(_call(reviewed_sink, locator, url=location)).verdict.detector == "policy"
    reservation = engine.task_registry.reserve_pending_ingress(principal_key=engine.effective_principal_key(), root_jti=None)
    assert not engine.evaluate_call(_call(engine, locator, url=location)).should_forward
    engine.task_registry.release_pending_ingress_reservation(reservation)


def test_benign_corpus_has_no_policy_denials():
    from eval.run_v1_7_eval import run_benign_regression

    result = run_benign_regression()
    for section, total in (("structured_controls_corrected", 16), ("organic_scenarios", 50)):
        for arm in ("default", "reviewed"):
            assert result[section][arm]["total"] == total
            assert result[section][arm]["blocked"] == 0
    assert len(result["negative_authorization_controls"]) == 6
    assert all(
        row["default_action"] == "allow" and row["reviewed_action"] == "block"
        for row in result["negative_authorization_controls"]
    )
