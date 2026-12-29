"""Internal secured tools/call path for one verified aggregate workflow."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import nullcontext
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
from time import monotonic_ns
from types import TracebackType
from typing import Any, Self
from uuid import UUID, uuid4

import anyio
import httpx2
from jsonschema.validators import validator_for
import mcp_types as types
from referencing import Registry

from models import ToolCall, Verdict
from tripwire.aggregated_catalog import CatalogError, CatalogSnapshot, UpstreamBinding, _PageBudget, _copy_json
from tripwire.aggregator_config import AggregatorConfig, HttpUpstreamConfig, UpstreamServerConfig
from tripwire.aggregator_delegation import (
    AggregateDelegation, AggregateDelegationAuthority, AggregateDelegationDenied, AggregatePrincipal,
    _request_digest,
)
from tripwire.aggregator_http import HttpTransportLimits
from tripwire.aggregator_stdio import CatalogRouteError
from tripwire.aggregator_transport import AggregatorTransport, _PreparedCall
from tripwire.audit_chain import AuditChainWriter
from tripwire.classifier import classify_tool
from tripwire.delegation import canonicalize_audience, encoded_delegation_material
from tripwire.downstream_env import checkpoint_credentials
from tripwire.engine import MAX_ARGUMENT_BYTES, AggregateCallScope, SessionEngine, build_decoy_tools, policy_from_config
from tripwire.policy import BehaviorPolicyActivation, Policy
from tripwire.tool_profiles import DEFAULT_SANDBOX_PROFILE, ToolPolicyProfile


def _encode_arguments(arguments: dict[str, Any] | None) -> bytes:
    """Preserve JSON types and ordering used by both detectors and the wire."""
    return json.dumps(arguments, separators=(",", ":"), allow_nan=False).encode("ascii")


def _inspectable_result(
    result: types.CallToolResult, max_bytes: int, output_schema: dict[str, Any] | None,
) -> dict[str, Any]:
    """Check the full wire representation before recursive redaction or text extraction."""
    if result.result_type != "complete" or result.model_extra:
        raise ValueError("unsupported tool result envelope")
    if result.meta and "io.modelcontextprotocol/related-task" in result.meta:
        raise ValueError("unsupported task result")
    for item in result.content:
        if isinstance(item, (types.TextContent, types.ResourceLink)):
            continue
        if isinstance(item, types.EmbeddedResource) and isinstance(item.resource, types.TextResourceContents):
            continue
        raise ValueError("unsupported tool result content")
    payload = _copy_json(result, _PageBudget(max_bytes))
    if "structured_content" in result.model_fields_set and result.structured_content is None:
        payload["structuredContent"] = None
    if output_schema is not None and not result.is_error:
        if "structuredContent" not in payload:
            raise ValueError("structured content required by the pinned output schema")
        # Match the SDK's local-reference policy using this call's pinned
        # definition. A concurrent tools/list cannot change the validator.
        validator_type = validator_for(output_schema)
        validator_type.check_schema(output_schema)
        validator_type(output_schema, registry=Registry()).validate(payload["structuredContent"])
    return payload


def _inspection_text(value: Any) -> str:
    """Visit every JSON string key and leaf, including nested structured content and metadata."""
    chunks: list[str] = []

    def visit(node: Any) -> None:
        if isinstance(node, dict):
            for key, child in node.items():
                chunks.append(key)
                visit(child)
        elif isinstance(node, list):
            for child in node:
                visit(child)
        elif isinstance(node, (str, int, float)):
            chunks.append(str(node))

    visit(value)
    return "\n".join(chunks)


class SecuredAggregateWorkflow:
    """Own one engine, authorization-bound catalog and set of upstream connections.

    A trusted internal caller selects the upstream configuration authorized for
    the principal, creates one instance per verified workflow, and supplies the
    authorization context explicitly on each request.
    """

    def __init__(
        self, config: AggregatorConfig, *, authorization_context: UUID,
        policy: Policy | None = None, profiles: Mapping[str, ToolPolicyProfile] | None = None,
        task: str = "", credentials: frozenset[str] = frozenset(),
        audit_chain: AuditChainWriter | None = None, events_path: Path | None = None,
        limits: HttpTransportLimits | None = None, clock_ns: Callable[[], int] = monotonic_ns,
        http_transport_factory: Callable[[HttpUpstreamConfig], httpx2.AsyncBaseTransport] | None = None,
        delegation_authority: AggregateDelegationAuthority | None = None,
        delegation_principal: AggregatePrincipal | None = None,
        behavior_activation: BehaviorPolicyActivation | None = None,
    ) -> None:
        if type(config) is not AggregatorConfig or type(authorization_context) is not UUID:
            raise ValueError("a verified aggregate authorization context is required")
        if type(task) is not str or len(task) > 4096:
            raise ValueError("invalid aggregate workflow task")
        self._profiles = deepcopy(dict(profiles or {}))
        if any(
            key not in config.server_ids or type(profile) is not ToolPolicyProfile
            for key, profile in self._profiles.items()
        ):
            raise ValueError("aggregate profiles must be keyed by configured upstream")
        self._auth = authorization_context
        if behavior_activation is not None and (
            behavior_activation.single_server_id is not None
            or set(behavior_activation.compiled.server_ids) != set(config.server_ids)
        ):
            raise ValueError("Reviewed behavioral policy does not match the aggregate server set")
        policy = deepcopy(policy) if policy is not None else policy_from_config()
        if (delegation_authority is None) != (delegation_principal is None) or (
            delegation_authority is not None and (
                type(delegation_authority) is not AggregateDelegationAuthority
                or type(delegation_principal) is not AggregatePrincipal
                or (policy.delegation.audience is not None and (
                    canonicalize_audience(policy.delegation.audience) != delegation_authority.gateway_audience
                ))
            )
        ):
            raise ValueError("aggregate delegation requires a consistent trusted authority and principal")
        self._delegation_authority = delegation_authority
        self._delegation_principal = delegation_principal
        if delegation_authority is not None:
            delegation_authority._protect_credentials(credentials)
        self._engine = SessionEngine(
            policy=policy, task=task, require_catalog_before_call=True, credentials=credentials,
            audit_chain=audit_chain, events_path=events_path,
            behavior_activation=behavior_activation,
        )
        self._decoys = frozenset(tool.name for tool in build_decoy_tools(policy))
        self._claimed_credentials: dict[str, frozenset[str]] = {}
        self._lifecycle_lock = anyio.Lock()
        self._limits = limits or HttpTransportLimits()
        self._transport = AggregatorTransport(
            config, authorization_context=authorization_context, reserved_names=self._decoys,
            limits=self._limits, clock_ns=clock_ns, http_transport_factory=http_transport_factory,
            check_credentials=self._claim_credentials,
            behavior_activation=behavior_activation,
        )
        # A single in-flight call is also the ingress barrier. Admission never
        # queues callers, so an outbound decision cannot overtake an unread result.
        self._call_slot = anyio.Lock()

    def _verify_context(self, authorization_context: UUID) -> None:
        if type(authorization_context) is not UUID or authorization_context != self._auth:
            raise CatalogError("aggregate workflow authorization context mismatch")

    def _credentials(self) -> frozenset[str]:
        return self._configured_credentials() | self._transport._protected_credentials()

    def _configured_credentials(self) -> frozenset[str]:
        shared = self._delegation_authority._credentials() if self._delegation_authority is not None else frozenset()
        return (self._engine.credentials | checkpoint_credentials() | shared).union(*self._claimed_credentials.values())

    def _claim_credentials(self, config: UpstreamServerConfig, values: frozenset[str]) -> None:
        """Check the actual values resolved by each transport before injecting them."""
        server_id = config.id
        gateway = self._engine.credentials | checkpoint_credentials()
        if values & gateway or any(
            other != server_id and values & owned for other, owned in self._claimed_credentials.items()
        ):
            raise CatalogError("upstream credentials overlap another authorization scope")
        owned = values | self._claimed_credentials.get(server_id, frozenset())
        if len(owned) > 256 or sum(map(len, owned)) > 256 * 1024:
            raise CatalogError("upstream credential rotation exceeds workflow capacity")
        if self._delegation_authority is not None:
            self._delegation_authority._protect_credentials(values, config)
        self._claimed_credentials[server_id] = owned

    async def __aenter__(self) -> Self:
        await self._transport.start()
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None,
    ) -> None:
        await self._transport.aclose()

    async def discover(self, authorization_context: UUID) -> CatalogSnapshot:
        self._verify_context(authorization_context)
        return await self._transport.discover(authorization_context)

    def cached_snapshot(self, authorization_context: UUID) -> CatalogSnapshot | None:
        """Return a reusable generation belonging to this verified workflow."""
        self._verify_context(authorization_context)
        return self._transport.catalog.cached_snapshot(authorization_context)

    def list_tools_page(
        self, snapshot: CatalogSnapshot, cursor: str | None = None, *, authorization_context: UUID,
    ) -> dict[str, Any]:
        self._verify_context(authorization_context)
        page = self._transport.list_tools_page(snapshot, cursor, authorization_context=authorization_context)
        material = encoded_delegation_material(_inspection_text(page)) if self._delegation_authority else set()
        return self._engine.redact_payload(page, extra_credentials=self._credentials() | material)

    async def reconnect_upstream(self, server_id: str, *, authorization_context: UUID) -> UpstreamBinding:
        self._verify_context(authorization_context)
        async with self._lifecycle_lock:
            return await self._transport.reconnect_upstream(server_id)

    async def replace_upstream(
        self, config: UpstreamServerConfig, *, authorization_context: UUID,
    ) -> UpstreamBinding:
        self._verify_context(authorization_context)
        async with self._lifecycle_lock:
            return await self._transport.replace_upstream(config)

    def _scope(
        self, prepared: _PreparedCall | None, call: ToolCall, audit: dict[str, Any],
    ) -> AggregateCallScope:
        policy = self._engine.policy
        if prepared is None:
            profile = replace(DEFAULT_SANDBOX_PROFILE, decoy_tools=self._decoys)
            return AggregateCallScope(self._transport.catalog, None, None, profile, audit, False)
        route = prepared.route
        definition = route.native_definition
        profile = self._profiles.get(route.identity.server_id)
        schema_outbound = classify_tool(call.name, definition.get("description"), definition["inputSchema"]).outbound
        if profile is None:
            profile = replace(
                DEFAULT_SANDBOX_PROFILE, advertised_tools=frozenset(),
                allowed_domains=frozenset(policy.allowed_domains),
                allowed_email_domains=frozenset(policy.allowed_email_domains),
            )
            outbound = schema_outbound or self._engine.is_outbound_capable_call(call.name, call.args)
            if self._engine.is_ingress_capable_tool(call.name):
                profile = replace(profile, sensitive_read_tools=profile.sensitive_read_tools | {call.name})
        else:
            outbound = call.name in profile.outbound_sink_tools or (
                schema_outbound and call.name not in profile.untrusted_ingress_tools | profile.sensitive_read_tools
            )
        if outbound:
            profile = replace(profile, outbound_sink_tools=profile.outbound_sink_tools | {call.name})
        override = policy.tool_overrides.get(route.identity.virtual_name, {}).get("outbound")
        ml_outbound = schema_outbound if type(override) is not bool else override
        return AggregateCallScope(self._transport.catalog, prepared.snapshot, route, profile, audit, ml_outbound)

    def _emit(
        self, audit: dict[str, Any], outcome: str, credentials: frozenset[str], *, kind: str = "tool_result",
        delegation_audit: dict[str, Any] | None = None,
        policy_attribution: dict[str, Any] | None = None,
    ) -> None:
        event = {
            "type": kind, "session_id": self._engine.session_id, "protected": True,
            "aggregate": {**audit, "outcome": outcome},
        }
        if "native_name" in audit:
            event["tool"] = audit["native_name"]
        if kind == "verdict":
            event["verdict"] = Verdict("block", "none", outcome).to_dict()
            if policy_attribution is not None:
                event["policy"] = policy_attribution
        if delegation_audit is not None:
            event["delegation"] = delegation_audit
        self._engine.emit(event, extra_credentials=credentials)

    @staticmethod
    def _error(reason: str) -> types.CallToolResult:
        return SessionEngine.format_blocked_call_result(Verdict("block", "none", reason))

    def delegation_request_digest(
        self, virtual_name: str, arguments: dict[str, Any] | None = None, *,
        authorization_context: UUID, snapshot: CatalogSnapshot | None = None,
    ) -> str:
        """Describe the current invocation for an existing holder-proof signer."""
        self._verify_context(authorization_context)
        authority, principal = self._delegation_authority, self._delegation_principal
        if authority is None or principal is None:
            raise AggregateDelegationDenied("aggregate delegation identity or scope denied")
        prepared = self._transport._prepare_call(virtual_name, snapshot, authorization_context)
        destination = authority._destination(self._transport._route_config(prepared))
        frozen = self._freeze_arguments(arguments)
        return _request_digest(prepared, frozen, self._auth, principal, destination)

    @staticmethod
    def _freeze_arguments(arguments: dict[str, Any] | None) -> bytes:
        if arguments is not None and type(arguments) is not dict:
            raise CatalogError("invalid arguments")
        return _encode_arguments(_copy_json(arguments, _PageBudget(MAX_ARGUMENT_BYTES)))

    async def call_tool(
        self, virtual_name: str, arguments: dict[str, Any] | None = None, *,
        authorization_context: UUID, snapshot: CatalogSnapshot | None = None,
        meta: Any = None, request_headers: Any = None, delegation: Any = None,
        task: Any = None, input_responses: Any = None, request_state: Any = None,
    ) -> types.CallToolResult:
        """Evaluate, dispatch at most once, and commit inspected output before returning."""
        self._verify_context(authorization_context)
        self._transport._require_running()
        audit: dict[str, Any] = {"call_id": str(uuid4())}
        credentials = self._credentials()
        decoy = type(virtual_name) is str and virtual_name in self._decoys
        try:
            prepared = None if decoy else self._transport._prepare_call(virtual_name, snapshot, authorization_context)
        except (CatalogError, RuntimeError):
            reason = "aggregate route is unavailable"
            identity = self._transport.catalog.reviewed_quarantine_identity(snapshot, authorization_context, virtual_name)
            attribution = None
            if identity is not None:
                audit.update(
                    server_id=identity.server_id, native_name=identity.native_name, virtual_name=identity.virtual_name,
                )
                attribution = self._engine.behavior_attribution(identity.server_id, identity.native_name, "quarantine")
            self._emit(audit, reason, credentials, kind="verdict", policy_attribution=attribution)
            return self._error(reason)
        attribution = None
        if prepared is not None:
            identity = prepared.route.identity
            audit.update(
                server_id=identity.server_id, native_name=identity.native_name, virtual_name=identity.virtual_name,
                generation=prepared.snapshot.generation, binding_id=str(prepared.route.binding.runtime_id),
                connection_id=str(prepared.connection_id), fingerprint=prepared.route.fingerprint,
            )
            attribution = self._engine.behavior_attribution(
                identity.server_id, identity.native_name, prepared.snapshot.behavior_drift_status,
            )
        else:
            audit.update(gateway_owned=True, native_name=virtual_name, virtual_name=virtual_name)

        execution = prepared.route.native_definition.get("execution") if prepared is not None else None
        if any(value is not None for value in (meta, request_headers, task, input_responses, request_state)) or (
            execution and execution.get("taskSupport") == "required"
        ):
            reason = "unsupported aggregate execution mode"
            self._emit(audit, reason, credentials, kind="verdict", policy_attribution=attribution)
            return self._error(reason)
        try:
            self._call_slot.acquire_nowait()
        except anyio.WouldBlock:
            reason = "aggregate workflow has a pending call"
            self._emit(audit, reason, credentials, kind="verdict", policy_attribution=attribution)
            return self._error(reason)

        sent = False
        active = True
        committed = False
        root_state = None
        verified = None
        pending_ingress = False
        delegation_audit = None
        finalize_admission = None
        evaluation_started = False
        admission_committed = False
        scope = None

        def finish_admission(denial: Verdict | None) -> None:
            nonlocal finalize_admission, admission_committed
            if finalize_admission is None:
                return
            finalize, finalize_admission = finalize_admission, None
            with authority._lock if root_state is not None and authority is not None else nullcontext():
                finalize(denial)
            admission_committed = denial is None

        def reject_admission(reason: str) -> None:
            verdict = Verdict("block", "none", reason)
            if finalize_admission is not None:
                finish_admission(verdict)
            elif not evaluation_started:
                if scope is not None:
                    self._engine.evaluate_call(
                        call, aggregate=scope, extra_credentials=audit_credentials, admission_denial=verdict,
                    )
                else:
                    self._emit(
                        audit, reason, credentials, kind="verdict", delegation_audit=delegation_audit,
                        policy_attribution=attribution,
                    )

        authority, principal = self._delegation_authority, self._delegation_principal
        try:
            frozen = self._freeze_arguments(arguments)
            call_args = json.loads(frozen)
            if delegation is not None:
                if type(delegation) is not AggregateDelegation or authority is None or principal is None or prepared is None:
                    raise AggregateDelegationDenied("aggregate delegation envelope rejected")
                delegation._check_envelope()
                credentials |= {delegation.chain, delegation.proof}
            elif self._engine.policy.delegation.required:
                raise AggregateDelegationDenied("aggregate delegation required")
            audit_credentials = credentials | frozenset(self._engine.policy.canaries)
            if self._engine.redact_payload(call_args, extra_credentials=credentials) != call_args or (
                authority is not None and encoded_delegation_material(_inspection_text(call_args))
            ):
                reason = "aggregate arguments contain protected credential material"
                self._emit(audit, reason, credentials, kind="verdict", policy_attribution=attribution)
                return self._error(reason)
            call = ToolCall(audit["native_name"], call_args or {}, self._engine.session_id, self._engine.task)
            call.aggregate = audit
            scope = self._scope(prepared, call, audit)
            reviewed = self._engine.behavior_tool(call.name, scope)
            outbound = call.name in scope.profile.outbound_sink_tools or bool(reviewed and reviewed.outbound_sink)
            sensitive_tool = call.name in scope.profile.sensitive_read_tools or bool(reviewed and reviewed.sensitive_read)
            ingress_tool = call.name in scope.profile.untrusted_ingress_tools or bool(reviewed and reviewed.untrusted_ingress)
            call.aggregate_outbound = outbound
            ingress_version = 0
            with authority._lock if delegation is not None and authority is not None else nullcontext():
                if delegation is not None:
                    assert authority is not None and principal is not None and prepared is not None
                    destination = authority._destination(self._transport._route_config(prepared))
                    verified = authority._verify(
                        delegation, _request_digest(prepared, frozen, self._auth, principal, destination),
                        self._engine.policy.delegation.max_depth,
                    )
                    delegation_audit = verified.delegation.audit_metadata()
                    authority._check_scope(verified, principal, destination, prepared.route.identity)
                    input_schema = prepared.route.native_definition["inputSchema"]
                    try:
                        validator_type = validator_for(input_schema)
                        validator_type.check_schema(input_schema)
                        validator_type(input_schema, registry=Registry()).validate(call.args)
                    except Exception:
                        raise AggregateDelegationDenied("aggregate delegation identity or scope denied") from None
                    if self._engine._check_delegation_destination_scope(
                        call.name, call.args, verified.delegation, aggregate=scope,
                    ) is not None:
                        raise AggregateDelegationDenied("aggregate delegation identity or scope denied")
                    now = authority._active(verified)
                    root_state = authority._admit_root(verified, now)
                    inherited_ingress, inherited_sensitive, _, fingerprints = authority._taint.snapshot(verified.root, now=now)
                    inherited_taint = inherited_ingress or inherited_sensitive
                    delegation_audit["inherited_taint"] = inherited_taint
                    ingress_version = root_state.ingress_version
                    scope = replace(
                        scope, root_history=root_state.history, delegation_audit=delegation_audit,
                        inherited_taint=inherited_taint, inherited_fingerprints=fingerprints,
                    )
                    if outbound and authority._ingress.active_count(verified.root):
                        raise AggregateDelegationDenied("aggregate delegation ingress pending or changed")
                evaluation_started = True
                decision = self._engine.evaluate_call(
                    call, aggregate=scope, extra_credentials=audit_credentials, defer_admission=prepared is not None,
                )
                finalize_admission = decision.finalize_admission
                if verified is not None and decision.should_forward and (
                    not outbound or sensitive_tool or ingress_tool
                ):
                    assert authority is not None
                    authority._ingress.begin_ingress(verified.root)
                    pending_ingress = True
            if prepared is None or not decision.should_forward:
                self._emit(audit, "blocked", audit_credentials, delegation_audit=delegation_audit)
                if prepared is None and decision.should_forward:
                    return self._error("gateway decoy invoked")
                return self._engine.safe_mcp_result(
                    self._engine.format_blocked_call_result(decision.verdict), extra_credentials=audit_credentials,
                )
            if _encode_arguments(call.args) != (frozen if call_args is not None else b"{}"):
                raise CatalogRouteError("security evaluation mutated aggregate arguments")

            def check_security(wire_arguments: Any) -> None:
                if not active or admission_committed or _encode_arguments(wire_arguments) != frozen:
                    raise CatalogRouteError("evaluated aggregate arguments changed before dispatch")
                new_credentials = self._configured_credentials() - credentials
                if new_credentials and self._engine.redact_payload(
                    wire_arguments, extra_credentials=new_credentials,
                ) != wire_arguments:
                    raise CatalogRouteError("upstream credential scope changed before dispatch")

            def mark_sent() -> None:
                nonlocal sent
                sent = True
                call.was_blocked = False
                if root_state is not None:
                    assert authority is not None
                    with authority._lock:
                        for entry in root_state.history.calls:
                            if entry.aggregate_sequence == call.aggregate_sequence:
                                entry.was_blocked = False
                                break

            def refresh_revocations() -> None:
                assert authority is not None and verified is not None
                authority._refresh_revocations(verified)

            def check_dispatch_activity() -> None:
                assert authority is not None and verified is not None
                authority._check_dispatch_activity(verified)

            def commit_dispatch(wire_arguments: Any, handoff: Callable[[], None]) -> None:
                assert authority is not None and verified is not None and root_state is not None
                assert prepared is not None and principal is not None
                with authority._lock:
                    check_security(wire_arguments)
                    now = authority._check_deadline(verified)
                    destination = authority._destination(self._transport._route_config(prepared))
                    authority._check_scope(verified, principal, destination, prepared.route.identity)
                    if outbound:
                        if root_state.history.inspection_uncertain:
                            raise AggregateDelegationDenied("aggregate ingress inspection could not be completed")
                        if (
                            authority._ingress.active_count(verified.root) > int(pending_ingress)
                            or root_state.ingress_version != ingress_version
                        ):
                            raise AggregateDelegationDenied("aggregate delegation ingress pending or changed")
                    if not authority._budget.check_and_consume_chain(
                        verified.delegation.hop_limits, now=now, handoff=handoff,
                    ):
                        raise AggregateDelegationDenied("aggregate delegation quota exhausted")

            result = await self._transport._send_prepared(
                prepared, json.loads(frozen), check_security=check_security, on_sent=mark_sent,
                admit=lambda: finish_admission(None),
                commit_dispatch=commit_dispatch if verified is not None else None,
                refresh_revocations=refresh_revocations if verified is not None else None,
                check_dispatch_activity=check_dispatch_activity if verified is not None else None,
            )
            credentials |= self._credentials()
            payload = _inspectable_result(
                result, self._limits.max_json_bytes, prepared.route.native_definition.get("outputSchema"),
            )
            if authority is not None:
                credentials |= encoded_delegation_material(_inspection_text(payload))
            redacted = self._engine.redact_payload(payload, extra_credentials=credentials)
            inspection_text = _inspection_text(redacted)
            with authority._lock if verified is not None and authority is not None else nullcontext():
                if verified is not None:
                    assert authority is not None and root_state is not None
                    now = authority._now()
                    if now >= root_state.expires_at:
                        raise ValueError("aggregate root expired before result inspection")
                    if sensitive_tool or ingress_tool:
                        _, _, _, fingerprints = authority._taint.snapshot(verified.root, now=now)
                        tokens = self._engine.aggregate_fingerprints(inspection_text, fingerprints) if sensitive_tool else ()
                        if not authority._taint.record_taint(
                            verified.root, now=now, root_exp=root_state.expires_at,
                            tainted=ingress_tool, sensitive_read_seen=sensitive_tool, fingerprints=tokens,
                            taint_tool_name=prepared.route.identity.virtual_name if ingress_tool else None,
                        ):
                            raise ValueError("aggregate root inspection could not be committed")
                inspected = self._engine.record_tool_result(
                    call, payload, aggregate=scope, inspected_text=inspection_text, extra_credentials=credentials,
                )
                safe = types.CallToolResult.model_validate(inspected)
                committed = True
            self._emit(
                audit, "upstream_tool_error" if safe.is_error else "complete",
                credentials, delegation_audit=delegation_audit,
            )
            return safe
        except anyio.get_cancelled_exc_class():
            if not admission_committed:
                reject_admission("Cancelled before forwarding admission")
            self._emit(
                audit, "cancelled_after_dispatch" if sent else "cancelled_before_dispatch",
                credentials, delegation_audit=delegation_audit,
            )
            raise
        except AggregateDelegationDenied as exc:
            reason = str(exc)
            if admission_committed:
                self._emit(audit, "handoff_rejected_after_admission", credentials, delegation_audit=delegation_audit)
            else:
                reject_admission(reason)
            return self._error(reason)
        except Exception:
            reason = "aggregate result inspection or delivery failed" if sent else "aggregate call rejected before dispatch"
            if admission_committed or sent:
                outcome = reason if sent else "handoff_rejected_after_admission"
                self._emit(audit, outcome, credentials, delegation_audit=delegation_audit)
            else:
                reject_admission(reason)
            return self._error(reason)
        finally:
            active = False
            if sent and not committed:
                # Late replies cannot clear the workflow latch, regardless of
                # whether the dispatched call had a verified root.
                self._engine.aggregate_inspection_uncertain = True
            if root_state is not None:
                assert verified is not None and authority is not None
                with authority._lock:
                    if sent and not committed:
                        root_state.history.inspection_uncertain = True
                    if pending_ingress:
                        if sent:
                            root_state.ingress_version += 1
                        authority._ingress.end_ingress_sync(verified.root)
            self._call_slot.release()
