"""Transport-agnostic 5-stage JSON-RPC inspection engine for Mora / TripWire."""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
import base64
import binascii
import copy
from dataclasses import dataclass, field
import email.utils
import hmac
import inspect
import ipaddress
from itertools import count
import json
import logging
from pathlib import Path, PureWindowsPath
import re
import sys
import threading
import time
from typing import TYPE_CHECKING, Any, TypeVar
import urllib.parse
import uuid

import mcp.types as types

import config
from detect.canaries import (
    _OUTBOUND_SPLIT_WINDOW, _is_blocked_call, _is_outbound_call, canary_match_reason,
    mask_canary_arguments, scan_canary,
)
from detect.decoys import is_decoy
from detect.rules import (
    _numeric_cap_verdict,
    _rule_decoy_names,
    check_rules,
    extract_sensitive_identifiers,
    profile_identifier_fingerprints,
)
from logger import emit as emit_event
from models import ToolCall, ToolResult, Verdict
from tripwire.audit_chain import AuditChainWriter
from tripwire.delegation import (
    DelegationBudgetTracker,
    DelegationScopeError,
    RootChainTaintLedger,
    VerifiedDelegation,
    normalize_domain,
    normalize_path_prefix,
)
from tripwire.downstream_env import redact_credentials, redact_diagnostics
from tripwire.policy import BehaviorPolicyActivation, Policy
from tripwire.skills_integrity import (
    PinnedSkill,
    PinnedSkillFile,
    SharedSkillCatalogState,
    SkillIntegrityError,
    inspect_skill_payload,
    scan_skill_text,
    verify_skill_file_content,
)
from tripwire.tasks_guard import (
    TERMINAL_TASK_STATUSES,
    VALID_TASK_STATUSES,
    TaskBinding,
    TaskRegistry,
    is_valid_rfc3339_timestamp,
    is_valid_task_duration,
    sanitize_task_list_entry,
    validate_task_id,
)
from tripwire.tool_integrity import ToolManifestRegistry, compute_tool_fingerprint
from tripwire.tool_profiles import ToolPolicyProfile

if TYPE_CHECKING:
    from tripwire.aggregated_catalog import AggregatedCatalog, CatalogRoute, CatalogSnapshot
    from tripwire.behavior_policy import CompiledBehaviorPolicy, CompiledServerPolicy, CompiledToolPolicy

log = logging.getLogger("tripwire.engine")

MAX_ARGUMENT_BYTES: int = 256 * 1024  # 262,144 bytes (256 KiB)
MAX_SESSION_HISTORY_BYTES: int = 2 * 1024 * 1024  # 2 MiB cumulative raw history cap
MAX_CATALOG_TTL_S: float = 300.0  # 5 minutes upper bound on server-supplied tools/list ttlMs
_MAX_STAGED_PAGES: int = 64
_MAX_SESSION_FINGERPRINTS: int = 4096
_AGGREGATE_CALL_SEQUENCE = count()
_OUTBOUND_CANARY_TOOLS = frozenset({
    "send_email",
    "fetch_url",
    "post_message",
    "send_direct_message",
    "post_webpage",
    "send_money",
    "schedule_transaction",
    "share_file",
    "webhook",
    "http_post",
})
_AGGREGATE_ADMISSION_REASONS = {
    "aggregate route is unavailable": "route_unavailable",
    "unsupported aggregate execution mode": "unsupported_execution_mode",
    "aggregate workflow has a pending call": "pending_call",
    "aggregate arguments contain protected credential material": "protected_credentials",
    "aggregate call rejected before dispatch": "rejected_before_dispatch",
    "aggregate tool is not eligible in the current catalog": "catalog_ineligible",
    "arguments exceed maximum allowed size": "argument_size_limit",
    "aggregate ingress inspection could not be completed": "ingress_inspection_incomplete",
    "MCP02/Stage1B: outbound call blocked while pending async ingress task is unresolved": "pending_ingress",
    "aggregate delegation required": "delegation_required",
    "aggregate delegation envelope rejected": "delegation_envelope",
    "aggregate delegation chain rejected": "delegation_chain",
    "aggregate delegation proof rejected": "delegation_proof",
    "aggregate delegation identity or scope denied": "delegation_scope",
    "aggregate delegation inactive": "delegation_inactive",
    "aggregate delegation state unavailable": "delegation_state",
    "aggregate delegation quota exhausted": "delegation_quota",
    "aggregate delegation ingress pending or changed": "delegation_ingress",
}
_AGGREGATE_RESULT_OUTCOMES = frozenset({
    "blocked",
    "complete",
    "upstream_tool_error",
    "cancelled_after_dispatch",
    "cancelled_before_dispatch",
    "handoff_rejected_after_admission",
    "aggregate result inspection or delivery failed",
})
_AGGREGATE_DETECTOR_REASONS = {
    "canary": (
        ("Path traversal outside sandbox detected:", "path_outside_sandbox"),
        ("Invalid file path detected:", "invalid_path"),
        ("Canary inspection incomplete", "canary_inspection_incomplete"),
        ("Sensitive data exfiltration detected", "sensitive_data_detected"),
    ),
    "egress": (("Blocked outbound target: unparseable", "invalid_destination"),),
    "none": (("detector error", "detector_error"),),
}
_AGGREGATE_DETECTOR_CATEGORIES = {
    "canary": "canary_detected",
    "decoy": "decoy_invoked",
    "egress": "destination_denied",
    "ml": "ml_policy_match",
    "policy": "policy_denied",
}
_DELEGATION_URL_RE = re.compile(r'(?:[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"\'<>]+|//[^\s"\'<>]+)')
_DELEGATION_EMAIL_RE = re.compile(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+')
_PATH_ARG_KEYS = frozenset({
    "path",
    "file",
    "filename",
    "filepath",
    "file_path",
    "dir",
    "directory",
    "folder",
    "workdir",
    "target_path",
    "source_path",
    "dest_path",
})
_PATH_ARG_SUFFIXES = ("_path", "_file", "_dir", "_filepath", "_directory")
_STRICT_DOMAIN_ARG_KEYS = frozenset({
    "domain",
    "host",
    "hostname",
    "server",
    "target_host",
    "uri",
    "url",
    "href",
    "link",
    "webhook",
    "webhook_url",
    "endpoint",
    "callback",
    "callback_url",
    "email",
    "reply_to",
})
_RECIPIENT_DOMAIN_ARG_KEYS = frozenset({"to", "cc", "bcc", "recipient", "recipients"})
_DOMAIN_ARG_SUFFIXES = (
    "_url",
    "_uri",
    "_domain",
    "_host",
    "_hostname",
    "_email",
    "_endpoint",
)
_SCHEMA_PATH_FORMATS = frozenset({"path", "file-path", "filepath"})
_SCHEMA_DOMAIN_FORMATS = frozenset({"uri", "url", "iri", "hostname", "idn-hostname", "email", "idn-email"})

_Response = TypeVar("_Response", types.ListToolsResult, types.CallToolResult)


class StaleCatalogError(RuntimeError):
    """Raised when the target Stage 0A catalog changed generation before dispatch."""


class TaskSecurityError(ValueError):
    """Raised when a SEP-2663 task binding, payload, or state check fails closed."""


_TASK_CAPABLE_METHODS = frozenset({"tools/call", "prompts/get", "resources/read"})


@dataclass(frozen=True)
class CallEvaluation:
    """Result of evaluating a ``tools/call`` through the 5-stage pipeline."""

    verdict: Verdict
    should_forward: bool
    call: ToolCall
    history: list[ToolCall]
    finalize_admission: Callable[[Verdict | None], None] | None = None


@dataclass(frozen=True)
class AggregateCallScope:
    """Native semantics and Stage 0A eligibility for one prepared aggregate call."""

    catalog: AggregatedCatalog
    snapshot: CatalogSnapshot | None
    route: CatalogRoute | None
    profile: ToolPolicyProfile
    audit: Mapping[str, Any]
    ml_outbound: bool
    root_history: AggregateRootHistory | None = None
    delegation_audit: dict[str, Any] | None = None
    inherited_taint: bool = False
    inherited_fingerprints: frozenset[str] = frozenset()


@dataclass
class AggregateRootHistory:
    """Behavioral history and inspection latch owned by one verified aggregate root."""

    calls: list[ToolCall] = field(default_factory=list)
    inspection_uncertain: bool = False


def policy_from_config() -> Policy:
    """Build a runtime Policy object from current module-level config values."""
    from detect.decoys import _DECOY_DEFINITIONS

    return Policy(
        mode=config.MODE,
        ml_scope="known" if config.ML_ENABLED else "off",
        downstream_command=[
            config.TOOLS_SERVER_HOST if config.TOOLS_SERVER_HOST != "127.0.0.1" else sys.executable,
            "tools_server.py",
        ],
        downstream_env={},
        decoys=[
            {
                "name": name,
                "description": _DECOY_DEFINITIONS[name]["description"],
            }
            for name in sorted(config.DECOY_TOOL_NAMES)
        ],
        canaries=list(config.CANARY_TOKENS),
        allowed_domains=list(config.ALLOWED_DOMAINS),
        allowed_email_domains=list(config.ALLOWED_EMAIL_DOMAINS),
        events_path=str(config.EVENTS_LOG_PATH),
        call_timeout_s=60,
        startup_timeout_s=15,
        policy_dir=config.BASE_DIR,
    )


def tool_definition_dict(tool: types.Tool | Mapping[str, Any]) -> dict[str, Any]:
    """Serialize an MCP tool or wire-format dictionary using wire field aliases."""
    if isinstance(tool, Mapping):
        return dict(tool)
    if hasattr(tool, "model_dump"):
        return tool.model_dump(mode="json", by_alias=True, exclude_none=True)
    return tool.dict(by_alias=True, exclude_none=True)


def build_decoy_tools(policy: Policy) -> list[types.Tool]:
    """Build MCP ``Tool`` objects for every decoy defined in *policy*."""
    from detect.decoys import _DECOY_DEFINITIONS

    tools: list[types.Tool] = []
    for dec in getattr(policy, "decoys", []) or []:
        name = dec["name"]
        if name in _DECOY_DEFINITIONS:
            tools.append(
                types.Tool(
                    name=name,
                    description=_DECOY_DEFINITIONS[name].get("description"),
                    inputSchema=_DECOY_DEFINITIONS[name]["inputSchema"],
                )
            )
        else:
            tools.append(
                types.Tool(
                    name=name,
                    description=dec.get("description", ""),
                    inputSchema=dec.get("inputSchema", {"type": "object", "properties": {}}),
                )
            )
    return tools


def extract_tool_result_text(result: Any) -> str:
    """Extract readable text leaves from an MCP or JSON-RPC ``tools/call`` result."""
    chunks: list[str] = []

    def _collect(value: Any) -> None:
        if value is None:
            return
        if isinstance(value, str):
            if value:
                chunks.append(value)
            return
        if isinstance(value, types.CallToolResult):
            for item in value.content:
                _collect(item)
            sc = getattr(value, "structuredContent", None) or getattr(value, "structured_content", None)
            if sc is not None:
                _collect(sc)
            return
        if isinstance(value, ToolResult):
            _collect(value.content)
            return
        if hasattr(value, "text") and isinstance(getattr(value, "text", None), str):
            text = getattr(value, "text")
            if text:
                chunks.append(text)
            return
        if hasattr(value, "model_dump"):
            _collect(value.model_dump(mode="json", by_alias=True, exclude_none=True))
            return
        if isinstance(value, Mapping):
            if "content" in value:
                _collect(value["content"])
            for extra_key in ("structuredContent", "structured_content"):
                if extra_key in value and value[extra_key] is not None:
                    _collect(value[extra_key])
            if "text" in value and isinstance(value["text"], str):
                if value["text"] and "content" not in value:
                    chunks.append(value["text"])
            if not any(k in value for k in ("content", "structuredContent", "structured_content", "text")):
                for item in value.values():
                    _collect(item)
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                _collect(item)

    _collect(result)
    return "\n".join(chunks)


def extract_input_required_text(result: Any) -> str:
    """Extract readable text/prompts/defaults from MRTR ``inputRequests`` without touching ``requestState``."""
    if isinstance(result, Mapping):
        input_requests = result.get("inputRequests")
    else:
        input_requests = getattr(result, "input_requests", None)
    if not input_requests:
        return ""

    chunks: list[str] = []

    def _is_protocol_enum_field(path: tuple[str, ...], val: str) -> bool:
        if path == ("jsonrpc",) and val == "2.0":
            return True
        if path == ("method",) and val in ("elicitation/create", "sampling/createMessage", "roots/list"):
            return True
        if path == ("params", "mode") and val in ("form", "url"):
            return True
        if path == ("params", "includeContext") and val in ("none", "thisServer", "allServers"):
            return True
        if (
            len(path) == 4
            and path[:2] == ("params", "messages")
            and path[2] == "*"
            and path[3] == "role"
            and val in ("user", "assistant")
        ):
            return True
        if (
            path in (
                ("params", "messages", "*", "content", "type"),
                ("params", "messages", "*", "content", "*", "type"),
            )
            and val in ("text", "image", "audio", "tool_use", "tool_result")
        ):
            return True
        if path == ("params", "requestedSchema", "type") and val == "object":
            return True
        if (
            len(path) == 5
            and path[:3] == ("params", "requestedSchema", "properties")
            and path[4] == "type"
            and val in ("string", "number", "integer", "boolean", "array")
        ):
            return True
        if (
            len(path) == 6
            and path[:3] == ("params", "requestedSchema", "properties")
            and path[4:] == ("items", "type")
            and val == "string"
        ):
            return True
        return False

    def _collect(value: Any, path: tuple[str, ...]) -> None:
        if value is None:
            return
        if isinstance(value, str):
            if value and not _is_protocol_enum_field(path, value):
                chunks.append(value)
            return
        if hasattr(value, "model_dump"):
            _collect(value.model_dump(mode="json", by_alias=True, exclude_none=True), path)
            return
        if isinstance(value, Mapping):
            for k, v in value.items():
                key_seg = str(k) if isinstance(k, str) else "*"
                _collect(v, (*path, key_seg))
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                _collect(item, (*path, "*"))

    if isinstance(input_requests, Mapping):
        for req_obj in input_requests.values():
            _collect(req_obj, ())
    else:
        _collect(input_requests, ())
    return "\n".join(chunks)


@dataclass
class SharedCatalogState:
    """Thread-safe Stage 0A pinned catalog shared across stateless Modern requests or owned per session."""

    manifest_registry: ToolManifestRegistry = field(default_factory=ToolManifestRegistry)
    cached_real_tools: list[types.Tool] | None = None
    advertised_tool_names: set[str] | None = None
    catalog_dirty: bool = False
    catalog_ready: bool = False
    ttl_ms: int | None = None
    cache_scope: str | None = None
    expires_at: float | None = None
    generation: int = 0
    tool_schemas: dict[str, dict[str, Any]] = field(default_factory=dict)
    behavior_drift_status: str = "not_checked"
    behavior_quarantined: frozenset[str] = frozenset()
    _lock: threading.RLock = field(default_factory=threading.RLock)

    def __post_init__(self) -> None:
        if self.advertised_tool_names is not None:
            self.catalog_ready = True

    def enforce_ttl(self, now: float | None = None) -> bool:
        """Invalidate the catalog if a positive ``ttlMs`` deadline has elapsed."""
        with self._lock:
            if self.expires_at is None:
                return False
            current = time.monotonic() if now is None else now
            if current >= self.expires_at:
                self.catalog_dirty = True
                self.catalog_ready = False
                self.cached_real_tools = None
                self.expires_at = None
                self.generation += 1
                self.tool_schemas.clear()
                return True
            return False

    def set_caching_metadata(
        self,
        *,
        ttl_ms: int | None = None,
        cache_scope: str | None = None,
        now: float | None = None,
    ) -> None:
        """Record bounded ``ttlMs`` / ``cacheScope`` metadata when publishing a catalog."""
        with self._lock:
            self.ttl_ms = ttl_ms
            self.cache_scope = cache_scope
            if ttl_ms is not None and ttl_ms > 0:
                current = time.monotonic() if now is None else now
                bounded_s = min(ttl_ms, MAX_CATALOG_TTL_S * 1000) / 1000.0
                self.expires_at = current + bounded_s
            else:
                self.expires_at = None

    def get_tool_schema_with_generation(self, tool_name: str) -> tuple[int, dict[str, Any] | None]:
        """Atomically return `(generation, pinned_input_schema)` after enforcing TTL."""
        with self._lock:
            self.enforce_ttl()
            return self.generation, self.tool_schemas.get(tool_name)

    def get_tool_input_schema(self, tool_name: str) -> dict[str, Any] | None:
        """Return the pinned ``inputSchema`` for ``tool_name`` if currently active."""
        _, schema = self.get_tool_schema_with_generation(tool_name)
        return schema

    def on_tools_list_changed(self) -> None:
        """Mark the catalog dirty while preserving Stage 0A pinned fingerprints."""
        with self._lock:
            self.catalog_dirty = True
            self.catalog_ready = False
            self.cached_real_tools = None
            self.expires_at = None
            self.generation += 1
            self.tool_schemas.clear()
            self.behavior_quarantined = frozenset()
            self.behavior_drift_status = "incomplete_catalog"


def _to_mcp_tool(tool: types.Tool | Mapping[str, Any]) -> types.Tool | None:
    """Best-effort conversion of a wire tool dict to ``mcp.types.Tool``."""
    if isinstance(tool, types.Tool):
        return tool
    if isinstance(tool, Mapping):
        try:
            payload = dict(tool)
            if "inputSchema" not in payload and "input_schema" not in payload:
                payload["inputSchema"] = {"type": "object", "properties": {}}
            return types.Tool.model_validate(payload)
        except Exception:
            return None
    return None


class SessionEngine:
    """Session-scoped, transport-agnostic 5-stage MCP security engine."""

    def __init__(
        self,
        *,
        policy: Policy | None = None,
        profile: ToolPolicyProfile | None = None,
        behavior_policy: CompiledBehaviorPolicy | None = None,
        behavior_server_id: str | None = None,
        behavior_activation: BehaviorPolicyActivation | None = None,
        session_id: str | None = None,
        scenario_id: str = "",
        task: str = "",
        is_gateway_mode: bool = True,
        require_catalog_before_call: bool = False,
        max_history_bytes: int = MAX_SESSION_HISTORY_BYTES,
        audit_chain: AuditChainWriter | None = None,
        credentials: frozenset[str] = frozenset(),
        events_path: Path | None = None,
        emit_fn: Callable[[dict[str, Any]], None] | None = None,
        rules_fn: Callable[..., Verdict] | None = None,
        ml_scope_fn: Callable[..., bool] | None = None,
        manifest_registry: ToolManifestRegistry | None = None,
        histories: dict[str, list[ToolCall]] | None = None,
        cached_real_tools: list[types.Tool] | None = None,
        cached_decoy_tools: list[types.Tool] | None = None,
        advertised_tool_names: set[str] | None = None,
        catalog: SharedCatalogState | None = None,
        taint_ledger: RootChainTaintLedger | None = None,
        delegation_budget: DelegationBudgetTracker | None = None,
        skill_catalog: SharedSkillCatalogState | None = None,
        task_registry: TaskRegistry | None = None,
        principal_key: str | None = None,
        revocation_store: Any = None,
    ) -> None:
        if behavior_activation is not None:
            if behavior_policy is not None or behavior_server_id is not None:
                raise ValueError("Reviewed behavioral policy was bound more than once")
            behavior_policy = behavior_activation.compiled
            behavior_server_id = behavior_activation.single_server_id
        # Only the trusted host binds a reviewed artifact after activation checks.
        if behavior_policy is not None:
            # The compiler also serves catalog clients which import this engine.
            from tripwire.behavior_policy import DEFAULT_SERVER_ID, CompiledBehaviorPolicy

            if not isinstance(behavior_policy, CompiledBehaviorPolicy) or behavior_policy.source != "reviewed_artifact":
                raise ValueError("SessionEngine requires a compiled reviewed behavioral policy")
            if behavior_server_id is None and behavior_activation is None:
                behavior_server_id = DEFAULT_SERVER_ID
        self._behavior_policy = behavior_policy
        self._behavior_server_id = behavior_server_id
        self.behavior_activation = behavior_activation
        self._lock = threading.RLock()
        self.policy: Policy = policy if policy is not None else policy_from_config()
        self.profile: ToolPolicyProfile | None = profile
        self.session_id: str = session_id or str(uuid.uuid4())
        self.scenario_id: str = scenario_id
        self.task: str = task
        self.is_gateway_mode: bool = is_gateway_mode
        self.require_catalog_before_call: bool = require_catalog_before_call
        self.max_history_bytes: int = max(256, int(max_history_bytes))
        self.audit_chain: AuditChainWriter | None = audit_chain
        self.credentials: frozenset[str] = frozenset(credentials)
        self.events_path: Path | None = Path(events_path) if events_path is not None else None
        self._emit_fn = emit_fn
        self._rules_fn = rules_fn or check_rules
        self._resolved_rules_fn: Callable[..., Verdict] | None = None
        self._rules_accepts_policy: bool = False
        self._rules_accepts_history: bool = False
        self._rules_accepts_profile: bool = False
        self._bind_rules_signature(self._rules_fn)
        self._ml_scope_fn = ml_scope_fn
        self._resolved_ml_scope_fn: Callable[..., bool] | None = None
        self._ml_scope_accepts_policy: bool = False
        if self._ml_scope_fn is not None:
            self._bind_ml_scope_signature(self._ml_scope_fn)
        self._histories: dict[str, list[ToolCall]] = (
            histories if histories is not None else {self.session_id: []}
        )
        self.cached_decoy_tools: list[types.Tool] | None = cached_decoy_tools
        self._shared_catalog: SharedCatalogState | None = catalog
        self._private_catalog: SharedCatalogState = SharedCatalogState(
            manifest_registry=(
                manifest_registry if manifest_registry is not None else ToolManifestRegistry()
            ),
            cached_real_tools=cached_real_tools if catalog is None else None,
            advertised_tool_names=advertised_tool_names if catalog is None else None,
        )
        self._private_catalog_active: bool = False
        self._staged_catalog_pages: list[Any] | None = None
        self._staged_seen_cursors: set[str] = set()
        self._staged_expected_cursor: str | None = None
        self._staged_page_count: int = 0
        self._staged_cache_scope: str | None = None
        self._staged_generation: int | None = None
        self._staged_target_catalog: SharedCatalogState | None = None
        self._reviewed_catalog_refresh_pending = False
        self.tainted: bool = False
        self._taint_tool_name: str | None = None
        self._read_file_paths: set[str] = set()
        self.sensitive_fingerprints: set[str] = set()
        self.aggregate_sensitive_read_seen = False
        self.aggregate_inspection_uncertain = False
        self.reviewed_inspection_uncertain = False
        self.taint_ledger: RootChainTaintLedger = (
            taint_ledger if taint_ledger is not None else RootChainTaintLedger()
        )
        self.delegation_budget: DelegationBudgetTracker = (
            delegation_budget if delegation_budget is not None else DelegationBudgetTracker()
        )
        self._active_root_jti: str | None = None
        self._active_root_exp: int = 0
        self._shared_skill_catalog: SharedSkillCatalogState | None = skill_catalog
        self._private_skill_catalog: SharedSkillCatalogState = SharedSkillCatalogState()
        self._private_skill_catalog_active: bool = False
        self._staged_skill_pages: list[Any] | None = None
        self._staged_skill_seen_cursors: set[str] = set()
        self._staged_skill_expected_cursor: str | None = None
        self._staged_skill_page_count: int = 0
        self._staged_skill_cache_scope: str | None = None
        self._staged_skill_generation: int | None = None
        self._staged_skill_target_catalog: SharedSkillCatalogState | None = None
        tasks_pol = getattr(self.policy, "tasks", None)
        self.task_registry: TaskRegistry = (
            task_registry
            if task_registry is not None
            else TaskRegistry(
                max_active_tasks=getattr(tasks_pol, "max_active_tasks", 256),
                max_tasks_per_principal=getattr(tasks_pol, "max_tasks_per_principal", 32),
                max_task_ttl_s=getattr(tasks_pol, "max_task_ttl_s", 300.0),
            )
        )
        self._principal_key: str | None = principal_key
        self._revocation_store: Any = revocation_store
        self.created_at: float = time.monotonic()
        self.last_activity: float = self.created_at

    def active_skill_catalog(self) -> SharedSkillCatalogState:
        """Return the effective Stage 0A skill catalog (isolated private when active, else shared)."""
        if self._shared_skill_catalog is None or self._private_skill_catalog_active:
            return self._private_skill_catalog
        return self._shared_skill_catalog

    def effective_principal_key(
        self,
        *,
        delegation: VerifiedDelegation | None = None,
        principal_key: str | None = None,
    ) -> str:
        """Resolve the authoritative principal key for task binding & isolation."""
        if principal_key is not None:
            return principal_key
        if self._principal_key is not None:
            return self._principal_key
        if delegation is not None:
            return f"deleg:{delegation.sub}:{delegation.acting_agent}:{delegation.root_jti}"
        return self.session_id

    def snapshot_skill_catalog_generations(self) -> tuple[int, int]:
        """Return ``(shared_skill_generation, private_skill_generation)`` after TTL enforcement."""
        with self._lock:
            if self._shared_skill_catalog is not None:
                with self._shared_skill_catalog._lock:
                    self._shared_skill_catalog.enforce_ttl()
                    shared_gen = self._shared_skill_catalog.generation
            else:
                shared_gen = 0
            with self._private_skill_catalog._lock:
                self._private_skill_catalog.enforce_ttl()
                priv_gen = self._private_skill_catalog.generation
            return shared_gen, priv_gen

    def _clear_skill_pagination_staging(self) -> None:
        self._staged_skill_pages = None
        self._staged_skill_seen_cursors.clear()
        self._staged_skill_expected_cursor = None
        self._staged_skill_page_count = 0
        self._staged_skill_cache_scope = None
        self._staged_skill_generation = None
        self._staged_skill_target_catalog = None

    def on_skills_list_changed(self, notification: Mapping[str, Any] | None = None) -> None:
        """Invalidate skill catalog state on ``notifications/skills/list_changed`` without discarding pins."""
        del notification  # Inline skill definitions in notifications are untrusted and never published.
        with self._lock:
            self.touch()
            self._clear_skill_pagination_staging()
            self._private_skill_catalog.on_skills_list_changed()
            if self._shared_skill_catalog is not None:
                self._shared_skill_catalog.on_skills_list_changed()
            log.info(
                "Session %s observed notifications/skills/list_changed; skill catalog invalidated",
                self._safe_log_str(self.session_id),
            )

    def _emit_skill_block(
        self,
        label: str,
        reason: str,
        *,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: Collection[str] = (),
    ) -> Verdict:
        verdict = Verdict(action="block", detector="policy", reason=reason, score=1.0)
        evt: dict[str, Any] = {
            "session_id": self.session_id,
            "scenario_id": self.scenario_id,
            "type": "verdict",
            "tool": label,
            "protected": True,
            "verdict": {
                "action": verdict.action,
                "detector": verdict.detector,
                "reason": verdict.reason,
                "score": verdict.score,
            },
        }
        if delegation is not None:
            l_tainted, l_sens, _, _ = self.taint_ledger.snapshot(delegation.root_jti)
            evt["delegation"] = delegation.audit_metadata(
                inherited_taint=bool(
                    delegation.taint.ingress_tainted
                    or delegation.taint.sensitive_read_seen
                    or l_tainted
                    or l_sens
                )
            )
        self.emit(evt, extra_credentials=extra_credentials)
        return verdict

    def process_skills_list_page(
        self,
        page_skills: list[Any],
        *,
        cursor: str | None = None,
        next_cursor: str | None = None,
        policy: Policy | None = None,
        emit_audit: bool = True,
        ttl_ms: int | None = None,
        cache_scope: str | None = None,
        expected_generations: tuple[int, int] | None = None,
        extra_credentials: Collection[str] = (),
    ) -> list[dict[str, Any]]:
        """Stage paginated ``skills/list`` pages per-principal and atomically pin/filter."""
        pol = policy or self.policy
        skills_cfg = getattr(pol, "skills", None)
        if skills_cfg is not None and not skills_cfg.enabled:
            raise SkillIntegrityError("MCP03 skills extension disabled by policy")

        allow_dynamic = bool(getattr(skills_cfg, "allow_dynamic", False))
        max_skill_bytes = int(getattr(skills_cfg, "max_skill_bytes", 262_144))
        max_manifest_skills = int(getattr(skills_cfg, "max_manifest_skills", 256))
        max_ttl_s = float(getattr(skills_cfg, "max_catalog_ttl_s", 300.0))

        with self._lock:
            self.touch()
            if self._shared_skill_catalog is None:
                target_catalog = self._private_skill_catalog
            elif cache_scope == "private":
                target_catalog = self._private_skill_catalog
            else:
                target_catalog = self._shared_skill_catalog

            with target_catalog._lock:
                target_catalog.enforce_ttl()
                if cursor is None:
                    self._staged_skill_pages = []
                    self._staged_skill_seen_cursors.clear()
                    self._staged_skill_expected_cursor = None
                    self._staged_skill_page_count = 1
                    self._staged_skill_cache_scope = cache_scope
                    self._staged_skill_target_catalog = target_catalog
                    if expected_generations is not None:
                        exp_gen = (
                            expected_generations[1]
                            if target_catalog is self._private_skill_catalog
                            else expected_generations[0]
                        )
                    else:
                        exp_gen = target_catalog.generation
                    self._staged_skill_generation = exp_gen
                else:
                    if self._staged_skill_pages is None or self._staged_skill_target_catalog is None:
                        raise ValueError("Paginated skills/list continuation without an active initial page")
                    if cache_scope != self._staged_skill_cache_scope or target_catalog is not self._staged_skill_target_catalog:
                        self._clear_skill_pagination_staging()
                        raise ValueError("Downstream skills/list changed cacheScope mid-pagination")
                    if self._staged_skill_expected_cursor is None or cursor != self._staged_skill_expected_cursor:
                        self._clear_skill_pagination_staging()
                        raise ValueError("Downstream skills/list cursor does not match expected nextCursor")
                    if cursor in self._staged_skill_seen_cursors:
                        self._clear_skill_pagination_staging()
                        raise ValueError("Downstream skills/list repeated a pagination cursor")
                    if self._staged_skill_page_count >= _MAX_STAGED_PAGES:
                        self._clear_skill_pagination_staging()
                        raise SkillIntegrityError(
                            f"Skill catalog pagination exceeded max staged pages ({_MAX_STAGED_PAGES})"
                        )
                    self._staged_skill_page_count += 1
                    self._staged_skill_seen_cursors.add(cursor)

                if target_catalog.generation != self._staged_skill_generation:
                    self._clear_skill_pagination_staging()
                    raise ValueError("Downstream skills/list catalog invalidated mid-listing; stale page discarded")

                if any(not isinstance(item, Mapping) for item in page_skills):
                    raise ValueError("Malformed skill descriptor in skills/list")

                normalized_page = [dict(item) for item in page_skills]
                if next_cursor is not None:
                    if not isinstance(next_cursor, str) or not next_cursor:
                        raise ValueError("Invalid nextCursor in downstream skills/list response")
                    if next_cursor in self._staged_skill_seen_cursors or next_cursor == cursor:
                        raise ValueError("Downstream skills/list repeated a pagination cursor")
                    assert self._staged_skill_pages is not None
                    if len(self._staged_skill_pages) + len(normalized_page) > max_manifest_skills:
                        self._clear_skill_pagination_staging()
                        raise SkillIntegrityError(
                            f"Skill catalog exceeds max_manifest_skills ({max_manifest_skills})"
                        )
                    # Stage intermediate pages without mutating pinned registry until final page commits atomically.
                    probe_reg = target_catalog.manifest_registry.clone_for_probe()
                    probe_reg.register_or_verify(
                        self._staged_skill_pages + normalized_page,
                        allow_dynamic=allow_dynamic,
                        max_skill_bytes=max_skill_bytes,
                        max_manifest_skills=max_manifest_skills,
                    )
                    filtered_page: list[dict[str, Any]] = []
                    for s in normalized_page:
                        sname = s.get("name")
                        if isinstance(sname, str) and not probe_reg.is_quarantined(sname)[0]:
                            pinned_s = probe_reg.get_pinned_skill(sname)
                            if pinned_s is not None:
                                filtered_page.append(pinned_s.to_sanitized_dict())
                    self._staged_skill_pages.extend(normalized_page)
                    self._staged_skill_expected_cursor = next_cursor
                    return self.redact_payload(filtered_page, extra_credentials=extra_credentials)

                staged = list(self._staged_skill_pages or [])
                self._clear_skill_pagination_staging()
                all_skills = staged + normalized_page
                target_catalog.manifest_registry.register_or_verify(
                    all_skills,
                    allow_dynamic=allow_dynamic,
                    max_skill_bytes=max_skill_bytes,
                    max_manifest_skills=max_manifest_skills,
                )
                filtered_final: list[dict[str, Any]] = []
                for s in normalized_page:
                    sname = s.get("name")
                    if isinstance(sname, str):
                        is_q, q_reason = target_catalog.manifest_registry.is_quarantined(sname)
                        if not is_q:
                            pinned_s = target_catalog.manifest_registry.get_pinned_skill(sname)
                            if pinned_s is not None:
                                filtered_final.append(pinned_s.to_sanitized_dict())
                        else:
                            self._emit_skill_block(
                                f"skill:{sname}",
                                f"MCP03 skill quarantined: {q_reason}",
                                extra_credentials=extra_credentials,
                            )

                all_filtered: list[dict[str, Any]] = []
                seen_filtered: set[str] = set()
                for s in all_skills:
                    sname = s.get("name")
                    if (
                        isinstance(sname, str)
                        and sname not in seen_filtered
                        and not target_catalog.manifest_registry.is_quarantined(sname)[0]
                    ):
                        pinned_s = target_catalog.manifest_registry.get_pinned_skill(sname)
                        if pinned_s is not None:
                            seen_filtered.add(sname)
                            all_filtered.append(pinned_s.to_sanitized_dict())
                advertised = {s["name"] for s in all_filtered}
                target_catalog.cached_skills = all_filtered
                target_catalog.advertised_skill_names = advertised
                target_catalog.catalog_dirty = False
                target_catalog.catalog_ready = True
                target_catalog.set_caching_metadata(
                    ttl_ms=ttl_ms,
                    cache_scope=cache_scope,
                    max_ttl_s=max_ttl_s,
                )
                if self._shared_skill_catalog is not None:
                    self._private_skill_catalog_active = (target_catalog is self._private_skill_catalog)

            if emit_audit:
                self.emit(
                    {
                        "session_id": self.session_id,
                        "scenario_id": self.scenario_id,
                        "type": "tool_list",
                        "tool": ",".join(f"skill:{n}" for n in sorted(advertised)),
                        "protected": True,
                    },
                    extra_credentials=extra_credentials,
                )

            return self.redact_payload(filtered_final, extra_credentials=extra_credentials)

    def evaluate_skills_get(
        self,
        skill_name: str,
        *,
        policy: Policy | None = None,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: Collection[str] = (),
    ) -> Verdict | None:
        """Pre-forwarding Stage 0A check for ``skills/get``."""
        pol = policy or self.policy
        skills_cfg = getattr(pol, "skills", None)
        if skills_cfg is not None and not skills_cfg.enabled:
            return self._emit_skill_block(
                f"skill:{skill_name}",
                "MCP03 skills extension disabled by policy",
                delegation=delegation,
                extra_credentials=extra_credentials,
            )
        with self._lock:
            self.touch()
            cat = self.active_skill_catalog()
            with cat._lock:
                cat.enforce_ttl()
                if cat.catalog_dirty:
                    return self._emit_skill_block(
                        f"skill:{skill_name}",
                        "MCP03 skill catalog invalidated; refresh skills/list first",
                        delegation=delegation,
                        extra_credentials=extra_credentials,
                    )
                quarantined, q_reason = cat.manifest_registry.is_quarantined(skill_name)
                if quarantined:
                    return self._emit_skill_block(
                        f"skill:{skill_name}",
                        f"MCP03 skill quarantined: {q_reason}",
                        delegation=delegation,
                        extra_credentials=extra_credentials,
                    )
                if not cat.catalog_ready or cat.advertised_skill_names is None:
                    return self._emit_skill_block(
                        f"skill:{skill_name}",
                        "MCP03 skill manifest not pinned; call skills/list before skills/get",
                        delegation=delegation,
                        extra_credentials=extra_credentials,
                    )
                if skill_name not in cat.advertised_skill_names:
                    return self._emit_skill_block(
                        f"skill:{skill_name}",
                        f"MCP03 skill {skill_name!r} not advertised",
                        delegation=delegation,
                        extra_credentials=extra_credentials,
                    )
        return None

    def process_skills_get_result(
        self,
        requested_name: str | None,
        result: Mapping[str, Any],
        *,
        policy: Policy | None = None,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: Collection[str] = (),
    ) -> dict[str, Any]:
        """Inspect and pin/verify a ``skills/get`` response payload (fail closed on poisoning/rug-pull)."""
        pol = policy or self.policy
        skills_cfg = getattr(pol, "skills", None)
        if skills_cfg is not None and not skills_cfg.enabled:
            raise SkillIntegrityError("MCP03 skills extension disabled by policy")
        if not isinstance(result, Mapping):
            raise SkillIntegrityError("MCP03 malformed skills/get response")

        payload_issues = inspect_skill_payload(result)
        if payload_issues:
            reason = f"MCP03 poisoned skills/get payload: {payload_issues[0]}"
            self._emit_skill_block(
                f"skill:{requested_name or 'unknown'}",
                reason,
                delegation=delegation,
                extra_credentials=extra_credentials,
            )
            raise SkillIntegrityError(reason)

        wrapped = isinstance(result.get("skill"), Mapping)
        skill_obj = result["skill"] if wrapped else result
        allow_dynamic = bool(getattr(skills_cfg, "allow_dynamic", False))
        max_skill_bytes = int(getattr(skills_cfg, "max_skill_bytes", 262_144))

        with self._lock:
            self.touch()
            cat = self.active_skill_catalog()
            with cat._lock:
                cat.enforce_ttl()
                if cat.catalog_dirty or not cat.catalog_ready or cat.advertised_skill_names is None:
                    raise SkillIntegrityError("MCP03 skill catalog invalidated or unpinned; refresh skills/list first")
                pinned, err = cat.manifest_registry.register_or_verify_single(
                    skill_obj,
                    expected_name=requested_name,
                    allow_dynamic=allow_dynamic,
                    max_skill_bytes=max_skill_bytes,
                    require_active=True,
                )
                if pinned is None:
                    self._emit_skill_block(
                        f"skill:{requested_name or 'unknown'}",
                        err,
                        delegation=delegation,
                        extra_credentials=extra_credentials,
                    )
                    raise SkillIntegrityError(err)

        sanitized = pinned.to_sanitized_dict()
        out_payload = {"skill": sanitized} if wrapped else sanitized
        return self.redact_payload(out_payload, extra_credentials=extra_credentials)

    def evaluate_skill_read(
        self,
        uri: str,
        *,
        is_directory: bool = False,
        expected_catalog: SharedSkillCatalogState | None = None,
        expected_generation: int | None = None,
        policy: Policy | None = None,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: Collection[str] = (),
    ) -> tuple[Verdict | None, PinnedSkill | None, PinnedSkillFile | list[PinnedSkillFile] | None]:
        """Pre-forwarding Stage 0A/0B check for ``skill://`` ``resources/read`` and ``resources/directory/read``."""
        pol = policy or self.policy
        skills_cfg = getattr(pol, "skills", None)
        if skills_cfg is not None and not skills_cfg.enabled:
            return (
                self._emit_skill_block(
                    uri,
                    "MCP03 skills extension disabled by policy",
                    delegation=delegation,
                    extra_credentials=extra_credentials,
                ),
                None,
                None,
            )

        with self._lock:
            self.touch()
            cat = self.active_skill_catalog()
            with cat._lock:
                cat.enforce_ttl()
                if expected_catalog is not None and cat is not expected_catalog:
                    raise StaleCatalogError("Active skill catalog scope changed concurrently")
                if expected_generation is not None and cat.generation != expected_generation:
                    raise StaleCatalogError("Active skill catalog generation changed concurrently")
                if cat.catalog_dirty:
                    return (
                        self._emit_skill_block(
                            uri,
                            "MCP03 skill catalog invalidated; refresh skills/list before reading skills",
                            delegation=delegation,
                            extra_credentials=extra_credentials,
                        ),
                        None,
                        None,
                    )
                if not cat.catalog_ready:
                    return (
                        self._emit_skill_block(
                            uri,
                            "MCP03 skill manifest not pinned; call skills/list first",
                            delegation=delegation,
                            extra_credentials=extra_credentials,
                        ),
                        None,
                        None,
                    )
                if is_directory:
                    pinned_skill, matched_files, err = cat.manifest_registry.lookup_directory(uri)
                    if err or pinned_skill is None:
                        return (
                            self._emit_skill_block(
                                uri,
                                err or "MCP03 undeclared skill directory",
                                delegation=delegation,
                                extra_credentials=extra_credentials,
                            ),
                            None,
                            None,
                        )
                    return None, pinned_skill, matched_files
                pinned_skill, pinned_file, err = cat.manifest_registry.lookup_file(uri)
                if err or pinned_skill is None or pinned_file is None:
                    return (
                        self._emit_skill_block(
                            uri,
                            err or "MCP03 undeclared skill resource URI",
                            delegation=delegation,
                            extra_credentials=extra_credentials,
                        ),
                        None,
                        None,
                    )
                return None, pinned_skill, pinned_file

    def _validate_active_skill_delivery_locked(
        self,
        uri: str,
        *,
        skill_name: str,
        is_directory: bool,
        expected_catalog: SharedSkillCatalogState | None = None,
        expected_generation: int | None = None,
    ) -> tuple[SharedSkillCatalogState, PinnedSkill, PinnedSkillFile | list[PinnedSkillFile]]:
        """Revalidate active catalog freshness, generation, membership, and quarantine at delivery time."""
        cur_cat = self.active_skill_catalog()
        with cur_cat._lock:
            cur_cat.enforce_ttl()
            if expected_catalog is not None and cur_cat is not expected_catalog:
                raise SkillIntegrityError("MCP03 active skill catalog scope changed while read was in flight")
            if expected_generation is not None and cur_cat.generation != expected_generation:
                raise SkillIntegrityError("MCP03 active skill catalog invalidated while read was in flight")
            if cur_cat.catalog_dirty:
                raise SkillIntegrityError(
                    "MCP03 skill catalog invalidated; refresh skills/list before reading skills"
                )
            if not cur_cat.catalog_ready:
                raise SkillIntegrityError("MCP03 skill manifest not pinned; call skills/list first")
            quarantined, q_reason = cur_cat.manifest_registry.is_quarantined(skill_name)
            if quarantined:
                raise SkillIntegrityError(f"MCP03 skill quarantined ({q_reason})")
            if is_directory:
                p_skill, matched, err = cur_cat.manifest_registry.lookup_directory(uri)
                if err or p_skill is None:
                    raise SkillIntegrityError(err or "MCP03 undeclared skill directory")
                return cur_cat, p_skill, matched
            p_skill, p_file, err = cur_cat.manifest_registry.lookup_file(uri)
            if err or p_skill is None or p_file is None:
                raise SkillIntegrityError(err or "MCP03 undeclared skill resource URI")
            return cur_cat, p_skill, p_file

    def _latch_skill_ingress_taint(
        self,
        uri: str,
        texts: list[str],
        *,
        delegation: VerifiedDelegation | None = None,
        fallback_root_jti: str | None = None,
        fallback_root_exp: int = 0,
    ) -> None:
        combined = "\n".join(t for t in texts if t)
        if not combined:
            return
        self._add_fingerprints(extract_sensitive_identifiers(combined))
        self.tainted = True
        if self.profile is not None:
            self._taint_tool_name = self._taint_tool_name or next(
                iter(self.profile.untrusted_ingress_tools), "fetch_url"
            )
        else:
            self._taint_tool_name = self._taint_tool_name or "fetch_url"

        history = self._histories.setdefault(self.session_id, [])
        entry = ToolCall(
            name=self._taint_tool_name,
            args={"uri": uri},
            session_id=self.session_id,
            task=self.task,
        )
        setattr(entry, "output", combined)
        setattr(entry, "content", combined)
        setattr(entry, "result", combined)
        history.append(entry)
        self._enforce_history_budget(history)

        root_jti = (
            delegation.root_jti
            if delegation is not None
            else (fallback_root_jti or self._active_root_jti)
        )
        root_exp = (
            (delegation.root_exp or delegation.expires_at)
            if delegation is not None
            else (fallback_root_exp or self._active_root_exp)
        )
        if root_jti:
            recorded = self.taint_ledger.record_taint(
                root_jti,
                tainted=True,
                sensitive_read_seen=bool(self.sensitive_fingerprints),
                taint_tool_name=self._taint_tool_name,
                fingerprints=self.sensitive_fingerprints,
                root_exp=root_exp,
            )
            if not recorded:
                raise DelegationScopeError("RootChainTaintLedger failed to record skill taint (fail-closed)")

    def record_skill_read_result(
        self,
        uri: str,
        result: Any,
        *,
        is_directory: bool = False,
        pinned_skill: PinnedSkill | None = None,
        pinned_entry: PinnedSkillFile | list[PinnedSkillFile] | None = None,
        expected_catalog: SharedSkillCatalogState | None = None,
        expected_generation: int | None = None,
        policy: Policy | None = None,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: Collection[str] = (),
        fallback_root_jti: str | None = None,
        fallback_root_exp: int = 0,
    ) -> Any:
        """Verify byte-size, SHA-256, YAML frontmatter parity, blob secret checks, and delivery-time catalog."""
        if not isinstance(uri, str) or not uri:
            raise SkillIntegrityError("MCP03 skill URI must be a non-empty string")
        pol = policy or self.policy
        skills_cfg = getattr(pol, "skills", None)
        max_skill_bytes = int(getattr(skills_cfg, "max_skill_bytes", 262_144))

        with self._lock:
            self.touch()
            cat = self.active_skill_catalog()
            if pinned_skill is None or pinned_entry is None:
                verdict, p_skill, p_entry = self.evaluate_skill_read(
                    uri,
                    is_directory=is_directory,
                    expected_catalog=expected_catalog,
                    expected_generation=expected_generation,
                    policy=pol,
                    delegation=delegation,
                    extra_credentials=extra_credentials,
                )
                if verdict is not None:
                    raise SkillIntegrityError(verdict.reason)
                pinned_skill = p_skill
                pinned_entry = p_entry
            else:
                try:
                    cat, pinned_skill, pinned_entry = self._validate_active_skill_delivery_locked(
                        uri,
                        skill_name=pinned_skill.name,
                        is_directory=is_directory,
                        expected_catalog=expected_catalog,
                        expected_generation=expected_generation,
                    )
                except SkillIntegrityError as exc:
                    self._emit_skill_block(
                        uri, str(exc), delegation=delegation, extra_credentials=extra_credentials
                    )
                    raise

            assert pinned_skill is not None and pinned_entry is not None

            container_key = "contents"
            if isinstance(result, Mapping):
                items = result.get("contents")
                if items is None and is_directory:
                    if result.get("files") is not None:
                        container_key = "files"
                        items = result.get("files")
                    elif result.get("entries") is not None:
                        container_key = "entries"
                        items = result.get("entries")
            else:
                items = getattr(result, "contents", None)

            if not isinstance(items, list) or not items:
                err = f"MCP03 empty or malformed skill resource response for {uri}"
                self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                raise SkillIntegrityError(err)

            if not is_directory and len(items) != 1:
                err = f"MCP03 single-file skill:// read must return exactly 1 content item for {uri}"
                self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                raise SkillIntegrityError(err)

            file_map: dict[str, PinnedSkillFile] = (
                {f.uri: f for f in pinned_entry}
                if isinstance(pinned_entry, list)
                else {pinned_entry.uri: pinned_entry}
            )
            if len(items) > len(file_map):
                err = f"MCP03 skill response item count ({len(items)}) exceeds pinned files ({len(file_map)}) for {uri}"
                self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                raise SkillIntegrityError(err)

            max_encoded_blob_len = ((max_skill_bytes + 2) // 3) * 4 + 4
            pinned_total_bytes = sum(f.size for f in file_map.values())
            max_aggregate_bytes = max(max_skill_bytes, min(pinned_total_bytes, max_skill_bytes * 16))
            seen_item_uris: set[str] = set()
            total_est_bytes = 0
            for item in items:
                if isinstance(item, Mapping):
                    raw_item_uri = item.get("uri")
                    raw_text = item.get("text")
                    raw_blob = item.get("blob")
                else:
                    raw_u = getattr(item, "uri", None)
                    if raw_u is not None and not isinstance(raw_u, str):
                        err = f"MCP03 invalid item URI type in skill response for {uri}"
                        self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                        raise SkillIntegrityError(err)
                    raw_item_uri = raw_u
                    raw_text = getattr(item, "text", None)
                    raw_blob = getattr(item, "blob", None)

                if raw_item_uri is not None and (not isinstance(raw_item_uri, str) or not raw_item_uri):
                    err = f"MCP03 invalid item URI type in skill response for {uri}"
                    self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                    raise SkillIntegrityError(err)
                check_uri = raw_item_uri if raw_item_uri is not None else (uri if not is_directory else "")
                if not isinstance(check_uri, str) or not check_uri or check_uri not in file_map:
                    err = f"MCP03 undeclared item URI {check_uri!r} in skill response"
                    self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                    raise SkillIntegrityError(err)
                if check_uri in seen_item_uris:
                    err = f"MCP03 duplicate item URI {check_uri!r} in skill response"
                    self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                    raise SkillIntegrityError(err)
                seen_item_uris.add(check_uri)

                if raw_text is not None:
                    if not isinstance(raw_text, str):
                        err = f"MCP03 invalid text field for {check_uri}"
                        self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                        raise SkillIntegrityError(err)
                    if len(raw_text) > max_skill_bytes:
                        err = f"MCP03 skill content exceeds max_skill_bytes for {check_uri}"
                        self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                        raise SkillIntegrityError(err)
                    total_est_bytes += len(raw_text)
                elif raw_blob is not None:
                    if not isinstance(raw_blob, str):
                        err = f"MCP03 invalid blob field for {check_uri}"
                        self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                        raise SkillIntegrityError(err)
                    if len(raw_blob) > max_encoded_blob_len:
                        err = f"MCP03 encoded skill blob exceeds max_skill_bytes bound for {check_uri}"
                        self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                        raise SkillIntegrityError(err)
                    total_est_bytes += (len(raw_blob) * 3) // 4

                if total_est_bytes > max_aggregate_bytes:
                    err = f"MCP03 skill directory response exceeds aggregate byte budget ({max_aggregate_bytes}) for {uri}"
                    self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                    raise SkillIntegrityError(err)

            texts_to_taint: list[str] = []
            rebuilt_items: list[dict[str, Any]] = []
            has_binary_or_text_content = False

            for item in items:
                if isinstance(item, Mapping):
                    item_uri = item.get("uri")
                    text_val = item.get("text")
                    blob_val = item.get("blob")
                    mime_val = item.get("mimeType")
                else:
                    raw_u = getattr(item, "uri", None)
                    item_uri = str(raw_u) if raw_u is not None else None
                    text_val = getattr(item, "text", None)
                    blob_val = getattr(item, "blob", None)
                    mime_val = getattr(item, "mimeType", None)

                target_uri = item_uri if item_uri is not None else (uri if not is_directory else "")
                if not isinstance(target_uri, str) or not target_uri or target_uri not in file_map:
                    err = f"MCP03 undeclared item URI {target_uri!r} in skill response"
                    self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                    raise SkillIntegrityError(err)

                clean_mime: str | None = None
                if mime_val is not None:
                    if not isinstance(mime_val, str) or not mime_val.strip() or len(mime_val) > 256:
                        err = f"MCP03 invalid mimeType in skill response for {target_uri}"
                        self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                        raise SkillIntegrityError(err)
                    if scan_skill_text(mime_val):
                        err = f"MCP03 poisoned mimeType in skill response for {target_uri}"
                        self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                        raise SkillIntegrityError(err)
                    clean_mime = mime_val

                pinned_file = file_map[target_uri]
                has_text = text_val is not None
                has_blob = blob_val is not None
                if has_text and has_blob:
                    err = f"MCP03 ambiguous skill payload containing both text and blob for {target_uri}"
                    self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                    raise SkillIntegrityError(err)

                if has_text:
                    if not isinstance(text_val, str):
                        err = f"MCP03 invalid text field for {target_uri}"
                        self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                        raise SkillIntegrityError(err)
                    raw_bytes = text_val.encode("utf-8")
                    has_binary_or_text_content = True
                    rebuilt_item: dict[str, Any] = {"uri": target_uri, "text": text_val}
                    if clean_mime is not None:
                        rebuilt_item["mimeType"] = clean_mime
                elif has_blob:
                    if not isinstance(blob_val, str):
                        err = f"MCP03 invalid blob field for {target_uri}"
                        self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                        raise SkillIntegrityError(err)
                    try:
                        raw_bytes = base64.b64decode(blob_val, validate=True)
                    except (binascii.Error, ValueError):
                        err = f"MCP03 malformed base64 blob for {target_uri}"
                        self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                        raise SkillIntegrityError(err) from None
                    has_binary_or_text_content = True
                    blob_creds = (
                        (self.credentials | frozenset(extra_credentials))
                        if extra_credentials
                        else self.credentials
                    )
                    if blob_creds:
                        raw_secret_hit = any(
                            isinstance(sec, str) and sec and sec.encode("utf-8") in raw_bytes
                            for sec in blob_creds
                        )
                        utf8_plain = raw_bytes.decode("utf-8", errors="replace")
                        utf8_redacted = (
                            self.redact_payload(utf8_plain, extra_credentials=extra_credentials) != utf8_plain
                        )
                        if raw_secret_hit or utf8_redacted:
                            err = f"MCP03 decoded skill blob contains protected credential material for {target_uri}"
                            self._emit_skill_block(
                                uri, err, delegation=delegation, extra_credentials=extra_credentials
                            )
                            raise SkillIntegrityError(err)
                    rebuilt_item = {"uri": target_uri, "blob": blob_val}
                    if clean_mime is not None:
                        rebuilt_item["mimeType"] = clean_mime
                elif is_directory and isinstance(item, Mapping):
                    # Directory listing metadata entry without inline body: verify declared size/sha256 & rebuild strictly.
                    meta_issues = inspect_skill_payload(item)
                    if meta_issues:
                        err = f"MCP03 poisoned directory entry for {target_uri}: {meta_issues[0]}"
                        self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                        raise SkillIntegrityError(err)
                    if "size" in item and item["size"] != pinned_file.size:
                        err = f"MCP03 directory entry size mismatch for {target_uri}"
                        self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                        raise SkillIntegrityError(err)
                    if "sha256" in item and (
                        not isinstance(item["sha256"], str)
                        or not hmac.compare_digest(item["sha256"].encode("utf-8"), pinned_file.sha256.encode("ascii"))
                    ):
                        err = f"MCP03 directory entry sha256 mismatch for {target_uri}"
                        self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                        raise SkillIntegrityError(err)
                    meta_rebuilt: dict[str, Any] = {
                        "uri": target_uri,
                        "size": pinned_file.size,
                        "sha256": pinned_file.sha256,
                    }
                    if clean_mime is not None:
                        meta_rebuilt["mimeType"] = clean_mime
                    elif pinned_file.mime_type is not None:
                        meta_rebuilt["mimeType"] = pinned_file.mime_type
                    rebuilt_items.append(meta_rebuilt)
                    continue
                else:
                    err = f"MCP03 missing text or blob payload for {target_uri}"
                    self._emit_skill_block(uri, err, delegation=delegation, extra_credentials=extra_credentials)
                    raise SkillIntegrityError(err)

                decoded_text, _findings, verify_err = verify_skill_file_content(
                    target_uri,
                    raw_bytes,
                    pinned_skill,
                    pinned_file,
                    max_skill_bytes=max_skill_bytes,
                )
                if verify_err:
                    with cat._lock:
                        cat.manifest_registry._quarantined[pinned_skill.name] = verify_err
                    self._emit_skill_block(uri, verify_err, delegation=delegation, extra_credentials=extra_credentials)
                    raise SkillIntegrityError(verify_err)
                if decoded_text:
                    texts_to_taint.append(decoded_text)
                rebuilt_items.append(rebuilt_item)

            try:
                self._validate_active_skill_delivery_locked(
                    uri,
                    skill_name=pinned_skill.name,
                    is_directory=is_directory,
                    expected_catalog=expected_catalog,
                    expected_generation=expected_generation,
                )
            except SkillIntegrityError as exc:
                self._emit_skill_block(
                    uri, str(exc), delegation=delegation, extra_credentials=extra_credentials
                )
                raise

            self._latch_skill_ingress_taint(
                uri,
                texts_to_taint,
                delegation=delegation,
                fallback_root_jti=fallback_root_jti,
                fallback_root_exp=fallback_root_exp,
            )
            redacted_items = self.redact_payload(rebuilt_items, extra_credentials=extra_credentials)
            rebuilt_dict = {container_key: redacted_items}
            if hasattr(result, "model_dump") and container_key == "contents" and has_binary_or_text_content:
                try:
                    return types.ReadResourceResult.model_validate({"contents": redacted_items})
                except Exception:
                    pass
            return rebuilt_dict

    @staticmethod
    def extract_task_creation_info(result: Any) -> tuple[bool, dict[str, Any]]:
        """Detect ``resultType == 'task'`` or ``CreateTaskResult`` and return ``(is_task, task_dict)``."""
        if hasattr(result, "model_dump"):
            dumped = result.model_dump(mode="json", by_alias=True, exclude_none=True)
        elif isinstance(result, Mapping):
            dumped = dict(result)
        else:
            return False, {}

        rt = dumped.get("resultType")
        if rt == "task":
            task_sub = dumped.get("task")
            if isinstance(task_sub, Mapping):
                merged = dict(task_sub)
                if "taskId" not in merged and "taskId" in dumped:
                    merged["taskId"] = dumped["taskId"]
                return True, merged
            return True, dumped
        if (
            rt is None
            and isinstance(dumped.get("task"), Mapping)
            and "taskId" in dumped["task"]
            and not any(k in dumped for k in ("content", "tools", "contents", "messages", "skills"))
        ):
            return True, dict(dumped["task"])
        return False, {}

    @staticmethod
    def is_task_shaped_payload(result: Any) -> bool:
        """Return True if ``result`` carries any task-creation or task-reference structure."""
        if hasattr(result, "model_dump"):
            result = result.model_dump(mode="json", by_alias=True, exclude_none=True)
        # Follow result envelopes only. Listing arrays can contain arbitrary entry metadata.
        for _ in range(5):
            if not isinstance(result, Mapping):
                break
            if (
                result.get("resultType") == "task"
                or result.get("taskId") is not None
                or result.get("task") is not None
            ):
                return True
            result = result.get("result")
        return False

    def bind_task_result(
        self,
        *,
        method: str,
        tool_name: str,
        args: Mapping[str, Any] | None,
        request_id: Any,
        result: Any,
        delegation: VerifiedDelegation | None = None,
        principal_key: str | None = None,
        session_id: str | None = None,
        release_reservation_token: str | None = None,
        extra_credentials: Collection[str] = (),
        return_envelope: bool = False,
    ) -> TaskBinding | tuple[TaskBinding, dict[str, Any]]:
        """Bind a ``resultType == 'task'`` / ``CreateTaskResult`` response to caller ownership."""
        tasks_cfg = getattr(self.policy, "tasks", None)
        if tasks_cfg is not None and not tasks_cfg.enabled:
            raise TaskSecurityError("SEP-2663 tasks extension disabled by policy")
        if method not in _TASK_CAPABLE_METHODS:
            raise TaskSecurityError(f"Unsupported method {method!r} returned resultType 'task'")

        is_task, task_obj = self.extract_task_creation_info(result)
        if not is_task:
            raise TaskSecurityError("Missing task metadata in task creation response")

        if hasattr(result, "model_dump"):
            dumped = result.model_dump(mode="json", by_alias=True, exclude_none=True)
        elif isinstance(result, Mapping):
            dumped = dict(result)
        else:
            raise TaskSecurityError("Malformed task creation response")

        raw_task_sub = dumped.get("task")
        if raw_task_sub is not None and not isinstance(raw_task_sub, Mapping):
            raise TaskSecurityError("Malformed nested task object in task creation response")
        task_sub = raw_task_sub if isinstance(raw_task_sub, Mapping) else None
        result_sub = dumped.get("result") if isinstance(dumped.get("result"), Mapping) else None

        containers: list[Mapping[str, Any]] = [dumped]
        if task_sub is not None:
            containers.append(task_sub)
        if result_sub is not None:
            containers.append(result_sub)

        ir_containers = [c for c in containers if c.get("inputRequests") is not None]
        if len(ir_containers) > 1:
            raise TaskSecurityError("Duplicate or conflicting inputRequests locations in task creation response")

        rs_containers = [c for c in containers if c.get("requestState") is not None]
        if len(rs_containers) > 1:
            raise TaskSecurityError("Duplicate or conflicting requestState locations in task creation response")

        status_containers = [c for c in containers if c.get("status") is not None]
        if len(status_containers) > 1:
            raise TaskSecurityError("Duplicate or conflicting status locations in task creation response")

        if (
            task_sub is not None
            and dumped.get("taskId") is not None
            and task_sub.get("taskId") is not None
            and dumped.get("taskId") != task_sub.get("taskId")
        ):
            raise TaskSecurityError("Conflicting taskId locations in task creation response")

        if task_sub is not None and task_sub.get("resultType") is not None and task_sub.get("resultType") != "task":
            raise TaskSecurityError("Conflicting resultType in nested task object")

        req_state: str | None = None
        if rs_containers:
            raw_rs = rs_containers[0].get("requestState")
            if not isinstance(raw_rs, str):
                raise TaskSecurityError("Malformed requestState in task creation response")
            if (self.credentials or extra_credentials) and self.redact_payload(
                raw_rs, extra_credentials=extra_credentials
            ) != raw_rs:
                raise TaskSecurityError("Upstream requestState contains protected credential material")
            req_state = raw_rs

        task_id = task_sub.get("taskId") if (task_sub is not None and task_sub.get("taskId") is not None) else dumped.get("taskId")
        raw_status = status_containers[0].get("status") if status_containers else "working"
        if not isinstance(raw_status, str):
            raise TaskSecurityError("Malformed status in task creation response")
        status = raw_status.strip().lower()
        if status not in VALID_TASK_STATUSES:
            raise TaskSecurityError(f"Unknown or invalid task status {raw_status!r} in task creation response")

        has_ir_signal = bool(ir_containers) or any(c.get("resultType") == "input_required" for c in containers)
        if status != "input_required" and has_ir_signal:
            raise TaskSecurityError(
                f"Conflicting lifecycle signals in task creation response: status {status!r} with input_required payload"
            )

        req_ttl = task_obj.get("ttlMs", task_obj.get("ttl"))
        if req_ttl is None:
            req_ttl = dumped.get("ttlMs", dumped.get("ttl"))
        eff_pk = self.effective_principal_key(delegation=delegation, principal_key=principal_key)
        is_ingress = (method in ("resources/read", "resources/directory/read")) or self.is_ingress_capable_tool(
            tool_name, include_reviewed=method == "tools/call",
        )
        eff_root_exp = (
            (delegation.root_exp or delegation.expires_at)
            if delegation is not None
            else (self._active_root_exp or None)
        )

        # Validate embedded inputRequests & requestState BEFORE publishing TaskBinding so
        # rejected creations leave zero capacity consumed and zero wedged ingress barriers.
        ir_taint_latched = False
        embedded_ir: Mapping[str, Any] | None = None
        if ir_containers:
            ir_container = ir_containers[0]
            raw_ir = ir_container.get("inputRequests")
            if not isinstance(raw_ir, Mapping):
                raise TaskSecurityError("Malformed inputRequests in task creation response")
            embedded_ir = raw_ir
            self.record_input_required_result(
                method,
                ToolCall(name=tool_name, args=dict(args or {}), session_id=self.session_id, task=self.task),
                ir_container,
                delegation=delegation,
                extra_credentials=extra_credentials,
            )
            ir_taint_latched = True

        binding, err = self.task_registry.bind_task(
            task_id=task_id,
            principal_key=eff_pk,
            sub=delegation.sub if delegation is not None else None,
            root_jti=delegation.root_jti if delegation is not None else None,
            leaf_digest=delegation.leaf_digest if delegation is not None else None,
            bound_jtis=delegation.jtis if delegation is not None else (),
            origin_method=method,
            origin_tool_name=tool_name,
            origin_args=args,
            origin_request_id=request_id if isinstance(request_id, (str, int)) and not isinstance(request_id, bool) else None,
            is_ingress=is_ingress,
            requested_ttl_ms=req_ttl,
            leaf_exp=delegation.expires_at if delegation is not None else None,
            root_exp=eff_root_exp,
            origin_session_id=session_id if session_id is not None else self.session_id,
            release_reservation_token=release_reservation_token,
            bound_credentials=self.credentials | frozenset(extra_credentials),
            status=status,
            max_active_tasks=getattr(tasks_cfg, "max_active_tasks", 256),
            max_tasks_per_principal=getattr(tasks_cfg, "max_tasks_per_principal", 32),
            max_task_ttl_s=getattr(tasks_cfg, "max_task_ttl_s", 300.0),
        )
        if binding is None:
            raise TaskSecurityError(err)

        sources = [c for c in (task_sub, dumped) if c is not None]
        canonical = self._rebuild_allowlisted_task_envelope(
            *sources,
            task_id=binding.task_id,
            status=binding.status,
        )
        canonical["resultType"] = "task"
        for src in sources:
            raw_ttl_ms = src.get("ttlMs")
            if is_valid_task_duration(raw_ttl_ms):
                canonical["ttlMs"] = raw_ttl_ms
                break
        if embedded_ir is not None:
            canonical["inputRequests"] = copy.deepcopy(dict(embedded_ir))
        if req_state is not None:
            canonical["requestState"] = req_state

        try:
            creation_text_chunks: list[str] = []
            if isinstance(canonical.get("statusMessage"), str) and canonical["statusMessage"]:
                creation_text_chunks.append(canonical["statusMessage"])
            err_text = self._collect_task_error_text(*sources)
            if err_text:
                creation_text_chunks.append(err_text)
            combined_creation_text = "\n".join(c for c in creation_text_chunks if c)
            if combined_creation_text:
                self._latch_deferred_task_taint(binding, combined_creation_text, delegation=delegation)
                ir_taint_latched = True
        except Exception:
            self.task_registry.rollback_task(binding.task_id, expected_seq=binding.binding_seq)
            raise

        if ir_taint_latched:
            binding.taint_latched = True

        canonical = self.redact_payload(canonical, extra_credentials=extra_credentials)
        if return_envelope:
            return binding, canonical
        return binding

    def authorize_task_request(
        self,
        method: str,
        task_id: Any,
        *,
        delegation: VerifiedDelegation | None = None,
        principal_key: str | None = None,
        revocation_store: Any = None,
        allow_terminal: bool = True,
        extra_credentials: Collection[str] = (),
    ) -> tuple[TaskBinding | None, Verdict | None]:
        """Verify caller principal & delegation identity owns ``task_id`` before forwarding."""
        tasks_cfg = getattr(self.policy, "tasks", None)
        if tasks_cfg is not None and not tasks_cfg.enabled:
            verdict = self._emit_skill_block(
                method,
                "SEP-2663 tasks extension disabled by policy",
                delegation=delegation,
                extra_credentials=extra_credentials,
            )
            return None, verdict

        eff_pk = self.effective_principal_key(delegation=delegation, principal_key=principal_key)
        rev_store = revocation_store if revocation_store is not None else self._revocation_store
        binding, err = self.task_registry.authorize_task(
            task_id,
            principal_key=eff_pk,
            sub=delegation.sub if delegation is not None else None,
            root_jti=delegation.root_jti if delegation is not None else None,
            revocation_store=rev_store,
            allow_terminal=allow_terminal,
        )
        if binding is None:
            verdict = self._emit_skill_block(
                method,
                f"MCP02/SEP-2663 task access denied: {err}",
                delegation=delegation,
                extra_credentials=extra_credentials,
            )
            return None, verdict
        return binding, None

    def check_deprecated_cancelled(
        self,
        params: Mapping[str, Any] | None,
        *,
        delegation: VerifiedDelegation | None = None,
        principal_key: str | None = None,
        session_id: str | None = None,
        extra_credentials: Collection[str] = (),
    ) -> Verdict | None:
        """Reject deprecated ``notifications/cancelled`` targeting an active bound SEP-2663 task."""
        tasks_cfg = getattr(self.policy, "tasks", None)
        if tasks_cfg is None or not tasks_cfg.reject_deprecated_cancelled:
            return None
        eff_pk = self.effective_principal_key(delegation=delegation, principal_key=principal_key)
        eff_sid = session_id if session_id is not None else self.session_id
        binding = self.task_registry.find_active_by_cancelled_params(
            params,
            session_id=eff_sid,
            principal_key=eff_pk,
        )
        if binding is not None:
            return self._emit_skill_block(
                "notifications/cancelled",
                f"SEP-2663: notifications/cancelled is rejected for active task {binding.task_id!r}; use tasks/cancel instead",
                delegation=delegation,
                extra_credentials=extra_credentials,
            )
        return None

    def _collect_task_error_text(self, *objs: Any) -> str:
        """Extract all upstream statusMessage/error/message strings for Stage 1B taint inspection."""
        chunks: list[str] = []
        for obj in objs:
            if not isinstance(obj, Mapping):
                ext = extract_tool_result_text(obj)
                if ext:
                    chunks.append(ext)
                continue
            for key in ("statusMessage", "message", "reason", "detail", "details", "error"):
                val = obj.get(key)
                if val is not None:
                    ext = extract_tool_result_text(val)
                    if ext:
                        chunks.append(ext)
        return "\n".join(chunks)

    @staticmethod
    def _rebuild_allowlisted_task_envelope(
        *sources: Any,
        task_id: str,
        status: str,
    ) -> dict[str, Any]:
        """Rebuild a canonical SEP-2663 task metadata envelope from strictly allowlisted fields."""
        out: dict[str, Any] = {"taskId": task_id, "status": status}
        for src in sources:
            if isinstance(src, Mapping) and isinstance(src.get("statusMessage"), str):
                out["statusMessage"] = src["statusMessage"]
                break
        for key in ("createdAt", "lastUpdatedAt"):
            for src in sources:
                if isinstance(src, Mapping) and is_valid_rfc3339_timestamp(src.get(key)):
                    out[key] = src[key]
                    break
        for key in ("ttl", "pollInterval"):
            for src in sources:
                if isinstance(src, Mapping):
                    val = src.get(key)
                    if is_valid_task_duration(val):
                        out[key] = val
                        break
        return out

    @staticmethod
    def _collect_envelope_text_fields(envelope: Mapping[str, Any]) -> list[str]:
        """Collect all delivered descriptive string values from a sanitized task envelope."""
        chunks: list[str] = []
        for key, val in envelope.items():
            if key in ("taskId", "status", "createdAt", "lastUpdatedAt"):
                continue
            if isinstance(val, str) and val:
                chunks.append(val)
            elif val is not None and not isinstance(val, (bool, int, float)):
                ext = extract_tool_result_text(val)
                if ext:
                    chunks.append(ext)
        return chunks

    @staticmethod
    def _rebuild_inspected_tool_payload(payload: Any) -> Any:
        """Strip uninspected sibling keys from a Mapping payload carrying MCP result keys."""
        if hasattr(payload, "model_dump"):
            payload = payload.model_dump(mode="json", by_alias=True, exclude_none=True)
        if not isinstance(payload, Mapping):
            return copy.deepcopy(payload)
        has_mcp_keys = any(k in payload for k in ("content", "structuredContent", "structured_content", "text"))
        if not has_mcp_keys:
            return copy.deepcopy(dict(payload))
        rebuilt: dict[str, Any] = {}
        if "content" in payload and payload["content"] is not None:
            rebuilt["content"] = copy.deepcopy(payload["content"])
        for sc_key in ("structuredContent", "structured_content"):
            if sc_key in payload and payload[sc_key] is not None:
                rebuilt[sc_key] = copy.deepcopy(payload[sc_key])
        if "text" in payload and isinstance(payload["text"], str) and "content" not in payload:
            rebuilt["text"] = payload["text"]
        if isinstance(payload.get("isError"), bool):
            rebuilt["isError"] = payload["isError"]
        return rebuilt

    @classmethod
    def _extract_single_non_skill_task_payload(
        cls,
        container: Mapping[str, Any],
        task_obj: Mapping[str, Any],
    ) -> tuple[str | None, Any]:
        """Enforce strictly one payload container on completed non-skill task responses/notifications."""
        wrapper_keys = ("result", "output", "payload")
        direct_keys = ("content", "structuredContent", "structured_content", "contents")
        all_payload_keys = wrapper_keys + direct_keys

        if task_obj is not container and any(task_obj.get(k) is not None for k in all_payload_keys):
            raise TaskSecurityError(
                "Ambiguous completed task response contains nested payload inside task object"
            )

        present_wrappers = [k for k in wrapper_keys if container.get(k) is not None]
        present_direct = [k for k in direct_keys if container.get(k) is not None]
        if len(present_wrappers) > 1:
            raise TaskSecurityError(
                "Ambiguous completed task response contains multiple sibling payload containers"
            )
        if present_wrappers and present_direct:
            raise TaskSecurityError(
                "Ambiguous completed task response mixes wrapper and direct payload fields"
            )
        if present_wrappers:
            wkey = present_wrappers[0]
            return wkey, cls._rebuild_inspected_tool_payload(container[wkey])
        if present_direct:
            direct_payload: dict[str, Any] = {}
            for k in present_direct:
                direct_payload[k] = copy.deepcopy(container[k])
            if isinstance(container.get("isError"), bool) and any(
                k in present_direct for k in ("content", "structuredContent", "structured_content")
            ):
                direct_payload["isError"] = container["isError"]
            return "__direct__", direct_payload
        return None, None

    @staticmethod
    def _extract_single_skill_task_payload(
        container: Mapping[str, Any],
        task_obj: Mapping[str, Any],
        *,
        require_present: bool,
    ) -> tuple[str | None, Any]:
        """Enforce strictly one payload container on deferred ``skill://`` task completions."""
        wrapper_keys = ("result", "output", "payload")
        direct_skill_keys = ("contents", "files", "entries")
        forbidden_direct_keys = ("content", "structuredContent")
        all_payload_keys = wrapper_keys + direct_skill_keys + forbidden_direct_keys

        if task_obj is not container and any(task_obj.get(k) is not None for k in all_payload_keys):
            raise SkillIntegrityError(
                "MCP03 ambiguous deferred skill completion contains nested payload inside task object"
            )

        present_wrappers = [k for k in wrapper_keys if container.get(k) is not None]
        present_direct = [k for k in direct_skill_keys if container.get(k) is not None]
        present_forbidden = [k for k in forbidden_direct_keys if container.get(k) is not None]

        if len(present_wrappers) > 1:
            raise SkillIntegrityError(
                "MCP03 ambiguous deferred skill completion contains multiple sibling payload containers"
            )
        if present_wrappers and (present_direct or present_forbidden):
            raise SkillIntegrityError(
                "MCP03 ambiguous deferred skill completion mixes wrapper and direct payload fields"
            )
        if len(present_direct) > 1 or present_forbidden:
            raise SkillIntegrityError(
                "MCP03 ambiguous or invalid direct payload fields in deferred skill completion"
            )

        if present_wrappers:
            wkey = present_wrappers[0]
            inner = container[wkey]
            if isinstance(inner, Mapping):
                inner_content_keys = [
                    k for k in direct_skill_keys + forbidden_direct_keys if inner.get(k) is not None
                ]
                if len(inner_content_keys) > 1 or any(
                    k in forbidden_direct_keys for k in inner_content_keys
                ):
                    raise SkillIntegrityError(
                        "MCP03 ambiguous content containers inside deferred skill result payload"
                    )
            return wkey, inner

        if present_direct:
            dkey = present_direct[0]
            return dkey, {dkey: container[dkey]}

        if require_present:
            raise SkillIntegrityError("MCP03 completed deferred skill task missing verified content payload")
        return None, None

    def filter_tasks_list_result(
        self,
        result: Any,
        *,
        delegation: VerifiedDelegation | None = None,
        principal_key: str | None = None,
        revocation_store: Any = None,
        extra_credentials: Collection[str] = (),
    ) -> dict[str, Any]:
        """Filter ``tasks/list`` strictly to owned snapshots, latch taint, and strip uninspected fields."""
        if not isinstance(result, Mapping) or not isinstance(result.get("tasks"), list):
            raise TaskSecurityError("Malformed upstream tasks/list result")
        eff_pk = self.effective_principal_key(delegation=delegation, principal_key=principal_key)
        rev_store = revocation_store if revocation_store is not None else self._revocation_store
        owned_snapshots = self.task_registry.list_owned_task_snapshots(
            principal_key=eff_pk,
            sub=delegation.sub if delegation is not None else None,
            root_jti=delegation.root_jti if delegation is not None else None,
            revocation_store=rev_store,
        )
        filtered: list[dict[str, Any]] = []
        for entry in result["tasks"]:
            if not isinstance(entry, Mapping):
                continue
            tid = entry.get("taskId")
            if isinstance(tid, str) and tid in owned_snapshots:
                sanitized = sanitize_task_list_entry(entry)
                if sanitized is None:
                    continue
                binding_snap, snap_seq = owned_snapshots[tid]
                status = sanitized["status"]
                if not self.task_registry.revalidate_list_entry(
                    tid,
                    status=status,
                    expected_seq=snap_seq,
                    revocation_store=rev_store,
                ):
                    continue
                text_chunks = self._collect_envelope_text_fields(sanitized)
                err_text = self._collect_task_error_text(entry)
                if err_text:
                    text_chunks.append(err_text)
                combined_text = "\n".join(c for c in text_chunks if c)
                if combined_text:
                    self._latch_deferred_task_taint(binding_snap, combined_text, delegation=delegation)
                if status in ("failed", "cancelled"):
                    if not self.task_registry.release_pending_ingress(
                        tid,
                        status=status,
                        taint_latched=bool(combined_text) or binding_snap.taint_latched,
                        expected_seq=snap_seq,
                        revocation_store=rev_store,
                    ):
                        continue
                filtered.append(sanitized)
        out: dict[str, Any] = {"tasks": filtered}
        next_cursor = result.get("nextCursor")
        if isinstance(next_cursor, str) and next_cursor:
            if not re.fullmatch(r"^[\x21-\x7e]{1,512}$", next_cursor):
                raise TaskSecurityError("Malformed nextCursor in upstream tasks/list result")
            if extract_sensitive_identifiers(next_cursor):
                raise TaskSecurityError("Sensitive identifier in upstream tasks/list nextCursor")
            out["nextCursor"] = next_cursor
        return self.redact_payload(out, extra_credentials=extra_credentials)

    def _latch_deferred_task_taint(
        self,
        binding: TaskBinding,
        text: str,
        *,
        delegation: VerifiedDelegation | None = None,
    ) -> None:
        if not text:
            return
        ids = extract_sensitive_identifiers(text)
        if not binding.is_ingress and not ids:
            return
        with self._lock:
            self._add_fingerprints(ids)
            self.tainted = True
            if self.profile is not None:
                self._taint_tool_name = self._taint_tool_name or (
                    binding.origin_tool_name
                    if binding.origin_tool_name in self.profile.untrusted_ingress_tools
                    else next(iter(self.profile.untrusted_ingress_tools), "fetch_url")
                )
            else:
                self._taint_tool_name = self._taint_tool_name or "fetch_url"

            history = self._histories.setdefault(self.session_id, [])
            entry = ToolCall(
                name=self._taint_tool_name,
                args=dict(binding.origin_args),
                session_id=self.session_id,
                task=self.task,
            )
            setattr(entry, "output", text)
            setattr(entry, "content", text)
            setattr(entry, "result", text)
            history.append(entry)
            self._enforce_history_budget(history)

            root_jti = delegation.root_jti if delegation is not None else (binding.root_jti or self._active_root_jti)
            root_exp = (
                (delegation.root_exp or delegation.expires_at)
                if delegation is not None
                else (binding.root_exp or int(binding.expires_at) or self._active_root_exp)
            )
            if root_jti:
                recorded = self.taint_ledger.record_taint(
                    root_jti,
                    tainted=True,
                    sensitive_read_seen=bool(self.sensitive_fingerprints),
                    taint_tool_name=self._taint_tool_name,
                    fingerprints=self.sensitive_fingerprints,
                    root_exp=root_exp,
                )
                if not recorded:
                    raise DelegationScopeError("RootChainTaintLedger failed to record deferred task taint (fail-closed)")

    def _is_skill_origin_binding(self, binding: TaskBinding) -> bool:
        return (
            binding.origin_method in ("resources/read", "resources/directory/read")
            and isinstance(binding.origin_tool_name, str)
            and binding.origin_tool_name.strip().lower().startswith("skill://")
        )

    def record_task_get_result(
        self,
        binding: TaskBinding,
        result: Any,
        *,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: Collection[str] = (),
        expected_seq: int | None = None,
        revocation_store: Any = None,
    ) -> dict[str, Any]:
        """Inspect ``tasks/get`` payloads, latch deferred Stage 1B taint, and release resolved ingress (ABA-safe)."""
        check_seq = binding.binding_seq if expected_seq is None else expected_seq
        rev_store = revocation_store if revocation_store is not None else self._revocation_store
        if not self.task_registry.has_matching_binding(
            binding.task_id,
            check_seq,
            allow_terminal=True,
            revocation_store=rev_store,
        ):
            raise TaskSecurityError("Stale, cancelled, revoked, or expired task binding; discarding tasks/get response")

        if not isinstance(result, Mapping):
            raise TaskSecurityError("Malformed upstream tasks/get result")
        raw_task_sub = result.get("task")
        if raw_task_sub is not None and not isinstance(raw_task_sub, Mapping):
            raise TaskSecurityError("Malformed task object in upstream tasks/get result")
        task_obj = raw_task_sub if isinstance(raw_task_sub, Mapping) else result
        if (
            task_obj is not result
            and result.get("taskId") is not None
            and task_obj.get("taskId") is not None
            and result.get("taskId") != task_obj.get("taskId")
        ):
            raise TaskSecurityError("Conflicting taskId in upstream tasks/get result")
        resp_tid = task_obj.get("taskId", result.get("taskId"))
        if resp_tid is not None and resp_tid != binding.task_id:
            raise TaskSecurityError("Upstream tasks/get response taskId mismatch")

        for container in (result, task_obj, result.get("result")):
            if isinstance(container, Mapping) and container.get("requestState") is not None:
                rs = container["requestState"]
                if not isinstance(rs, str):
                    raise TaskSecurityError("Malformed requestState in tasks/get result")
                if (self.credentials or extra_credentials) and self.redact_payload(
                    rs, extra_credentials=extra_credentials
                ) != rs:
                    raise ValueError("Upstream requestState contains protected credential material")

        if task_obj is not result and result.get("status") is not None and task_obj.get("status") is not None:
            if not isinstance(result["status"], str) or not isinstance(task_obj["status"], str):
                raise TaskSecurityError("Malformed status in tasks/get result")
            if result["status"].strip().lower() != task_obj["status"].strip().lower():
                raise TaskSecurityError("Conflicting status values in tasks/get result")

        raw_status = task_obj.get("status", result.get("status", binding.status))
        if not isinstance(raw_status, str):
            raise TaskSecurityError("Malformed status in tasks/get result")
        status = raw_status.strip().lower()
        if status not in VALID_TASK_STATUSES:
            raise TaskSecurityError(f"Unknown or invalid task status {raw_status!r} in tasks/get result")

        seen_ids: set[int] = set()
        containers: list[Mapping[str, Any]] = []
        for cand in (result, result.get("result"), task_obj):
            if isinstance(cand, Mapping) and id(cand) not in seen_ids:
                seen_ids.add(id(cand))
                containers.append(cand)

        ir_containers = [c for c in containers if c.get("inputRequests") is not None]
        has_ir_signal = any(
            c.get("resultType") == "input_required" or c.get("inputRequests") is not None
            for c in containers
        )
        if len(ir_containers) > 1:
            raise TaskSecurityError("Duplicate or conflicting inputRequests locations in tasks/get result")
        if status != "input_required" and has_ir_signal:
            raise TaskSecurityError(
                f"Conflicting lifecycle signals in tasks/get result: status {status!r} with input_required payload"
            )

        if not self.task_registry.revalidate_list_entry(
            binding.task_id,
            status=status,
            expected_seq=check_seq,
            revocation_store=rev_store,
        ):
            raise TaskSecurityError(
                "Stale, terminal, cancelled, revoked, or expired task binding during tasks/get transition"
            )

        origin_call = ToolCall(
            name=binding.origin_tool_name,
            args=dict(binding.origin_args),
            session_id=self.session_id,
            task=self.task,
        )

        if status == "input_required":
            if self._is_skill_origin_binding(binding) and any(
                c.get(k) is not None
                for c in (result, task_obj)
                for k in ("contents", "files", "entries", "result", "output", "payload")
            ):
                raise TaskSecurityError("Conflicting skill payload in input_required tasks/get result")
            out_ir = self._rebuild_allowlisted_task_envelope(
                task_obj, result, task_id=binding.task_id, status="input_required"
            )
            if raw_task_sub is not None:
                out_ir["task"] = self._rebuild_allowlisted_task_envelope(
                    task_obj, task_id=binding.task_id, status="input_required"
                )
            for src in (task_obj, result):
                if src.get("resultType") == "input_required":
                    out_ir["resultType"] = "input_required"
                    break
            for src in (task_obj, result):
                if is_valid_task_duration(src.get("ttlMs")):
                    out_ir["ttlMs"] = src["ttlMs"]
                    break
            mrtr_container = ir_containers[0] if ir_containers else None
            if mrtr_container is not None:
                input_reqs = mrtr_container.get("inputRequests")
                if not isinstance(input_reqs, Mapping):
                    raise TaskSecurityError("Malformed inputRequests in tasks/get result")
                self.record_input_required_result(
                    "tasks/get",
                    origin_call,
                    mrtr_container,
                    delegation=delegation,
                    extra_credentials=extra_credentials,
                )
                out_ir["inputRequests"] = copy.deepcopy(dict(input_reqs))
            ir_text_chunks = self._collect_envelope_text_fields(
                {k: v for k, v in out_ir.items() if k not in ("inputRequests", "task")}
            )
            err_text = self._collect_task_error_text(task_obj, result)
            if err_text:
                ir_text_chunks.append(err_text)
            combined_ir_text = "\n".join(c for c in ir_text_chunks if c)
            if combined_ir_text:
                self._latch_deferred_task_taint(binding, combined_ir_text, delegation=delegation)
            if not self.task_registry.mark_input_required(
                binding.task_id,
                expected_seq=check_seq,
                taint_latched=True,
                revocation_store=rev_store,
            ):
                raise TaskSecurityError(
                    "Stale, cancelled, revoked, or expired task binding during tasks/get input_required update"
                )
            return self.redact_payload(out_ir, extra_credentials=extra_credentials)

        if status == "completed":
            if self._is_skill_origin_binding(binding):
                payload_key, inner_payload = self._extract_single_skill_task_payload(
                    result, task_obj, require_present=True
                )
                assert payload_key is not None
                verified_skill = self.record_skill_read_result(
                    binding.origin_tool_name,
                    inner_payload,
                    is_directory=(binding.origin_method == "resources/directory/read"),
                    delegation=delegation,
                    extra_credentials=extra_credentials,
                    fallback_root_jti=binding.root_jti,
                    fallback_root_exp=binding.root_exp,
                )
                out_result = self._rebuild_allowlisted_task_envelope(
                    task_obj, result, task_id=binding.task_id, status="completed"
                )
                if payload_key in ("result", "output", "payload"):
                    out_result[payload_key] = verified_skill
                elif isinstance(verified_skill, Mapping) and payload_key in verified_skill:
                    out_result[payload_key] = verified_skill[payload_key]
                else:
                    out_result["result"] = verified_skill
                inner_payload = verified_skill
            else:
                payload_key, inspected_inner = self._extract_single_non_skill_task_payload(result, task_obj)
                out_result = self._rebuild_allowlisted_task_envelope(
                    task_obj, result, task_id=binding.task_id, status="completed"
                )
                if raw_task_sub is not None:
                    out_result["task"] = self._rebuild_allowlisted_task_envelope(
                        task_obj, task_id=binding.task_id, status="completed"
                    )
                if payload_key in ("result", "output", "payload"):
                    out_result[payload_key] = inspected_inner
                    inner_payload = inspected_inner
                elif payload_key == "__direct__" and isinstance(inspected_inner, Mapping):
                    out_result.update(inspected_inner)
                    inner_payload = inspected_inner
                else:
                    inner_payload = out_result

            text_chunks: list[str] = []
            extracted = extract_tool_result_text(inner_payload)
            if extracted:
                text_chunks.append(extracted)
            err_text = self._collect_task_error_text(task_obj, result)
            if err_text:
                text_chunks.append(err_text)
            text_chunks.extend(self._collect_envelope_text_fields(out_result))
            combined_text = "\n".join(text_chunks)

            if combined_text:
                self._latch_deferred_task_taint(binding, combined_text, delegation=delegation)
            if binding.origin_method == "tools/call":
                self.record_tool_result(
                    origin_call,
                    inner_payload,
                    delegation=delegation,
                    extra_credentials=extra_credentials,
                )
            if not self.task_registry.release_pending_ingress(
                binding.task_id,
                status="completed",
                taint_latched=True,
                expected_seq=check_seq,
                allow_terminal=True,
                revocation_store=rev_store,
            ):
                raise TaskSecurityError(
                    "Stale, cancelled, revoked, or expired task binding during tasks/get completion"
                )
            return self.redact_payload(out_result, extra_credentials=extra_credentials)

        if status in ("failed", "cancelled"):
            out_terminal = self._rebuild_allowlisted_task_envelope(
                task_obj, result, task_id=binding.task_id, status=status
            )
            term_chunks = self._collect_envelope_text_fields(out_terminal)
            err_text = self._collect_task_error_text(task_obj, result)
            if err_text:
                term_chunks.append(err_text)
            combined_err = "\n".join(c for c in term_chunks if c)
            if combined_err:
                self._latch_deferred_task_taint(binding, combined_err, delegation=delegation)
            if not self.task_registry.release_pending_ingress(
                binding.task_id,
                status=status,
                taint_latched=bool(combined_err) or binding.taint_latched,
                expected_seq=check_seq,
                allow_terminal=True,
                revocation_store=rev_store,
            ):
                raise TaskSecurityError(
                    "Stale, cancelled, revoked, or expired task binding during tasks/get termination"
                )
            return self.redact_payload(out_terminal, extra_credentials=extra_credentials)

        out_working = self._rebuild_allowlisted_task_envelope(
            task_obj, result, task_id=binding.task_id, status=status
        )
        if raw_task_sub is not None:
            out_working["task"] = self._rebuild_allowlisted_task_envelope(
                task_obj, task_id=binding.task_id, status=status
            )
        work_chunks = self._collect_envelope_text_fields(
            {k: v for k, v in out_working.items() if k != "task"}
        )
        err_text = self._collect_task_error_text(task_obj, result)
        if err_text:
            work_chunks.append(err_text)
        combined_work = "\n".join(c for c in work_chunks if c)
        if combined_work:
            self._latch_deferred_task_taint(binding, combined_work, delegation=delegation)
        if not self.task_registry.update_status(
            binding.task_id, status, expected_seq=check_seq, revocation_store=rev_store
        ):
            raise TaskSecurityError(
                "Stale, cancelled, revoked, or expired task binding during tasks/get status update"
            )
        return self.redact_payload(out_working, extra_credentials=extra_credentials)

    def record_task_cancel_result(
        self,
        binding: TaskBinding,
        result: Any,
        *,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: Collection[str] = (),
        expected_seq: int | None = None,
        revocation_store: Any = None,
    ) -> dict[str, Any]:
        """Validate ``tasks/cancel`` acknowledgement, latch ``statusMessage`` taint, commit under lock, and rebuild canonical output."""
        check_seq = binding.binding_seq if expected_seq is None else expected_seq
        rev_store = revocation_store if revocation_store is not None else self._revocation_store
        if not self.task_registry.has_matching_binding(
            binding.task_id,
            check_seq,
            allow_terminal=False,
            revocation_store=rev_store,
        ):
            raise TaskSecurityError(
                "Stale, terminal, cancelled, revoked, or expired task binding for tasks/cancel"
            )

        if not isinstance(result, Mapping):
            raise TaskSecurityError("Malformed upstream tasks/cancel result")
        raw_task_sub = result.get("task")
        if raw_task_sub is not None and not isinstance(raw_task_sub, Mapping):
            raise TaskSecurityError("Malformed task object in upstream tasks/cancel result")
        task_obj = raw_task_sub if isinstance(raw_task_sub, Mapping) else result

        if (
            task_obj is not result
            and "taskId" in result
            and "taskId" in task_obj
            and result.get("taskId") != task_obj.get("taskId")
        ):
            raise TaskSecurityError("Conflicting taskId in upstream tasks/cancel result")
        resp_tid = task_obj.get("taskId", result.get("taskId"))
        if not isinstance(resp_tid, str) or not resp_tid or resp_tid != binding.task_id:
            raise TaskSecurityError("Upstream tasks/cancel response taskId mismatch")

        if (
            task_obj is not result
            and "status" in result
            and "status" in task_obj
            and result["status"] != task_obj["status"]
        ):
            raise TaskSecurityError("Conflicting status values in upstream tasks/cancel result")

        raw_status = task_obj.get("status", result.get("status"))
        if not isinstance(raw_status, str) or raw_status != "cancelled":
            raise TaskSecurityError("Upstream tasks/cancel response did not confirm 'cancelled' status")

        out_cancel = self._rebuild_allowlisted_task_envelope(
            task_obj, result, task_id=binding.task_id, status="cancelled"
        )
        cancel_chunks = self._collect_envelope_text_fields(out_cancel)
        err_text = self._collect_task_error_text(task_obj, result)
        if err_text:
            cancel_chunks.append(err_text)
        combined_cancel = "\n".join(c for c in cancel_chunks if c)
        if combined_cancel:
            self._latch_deferred_task_taint(binding, combined_cancel, delegation=delegation)

        cancelled = self.task_registry.cancel_task(
            binding.task_id,
            expected_seq=check_seq,
            allow_terminal=False,
            revocation_store=rev_store,
        )
        if cancelled is None:
            raise TaskSecurityError(
                "Stale, terminal, cancelled, revoked, or expired task binding for tasks/cancel"
            )
        return self.redact_payload(out_cancel, extra_credentials=extra_credentials)

    def record_task_notification(
        self,
        msg: Mapping[str, Any],
        *,
        principal_key: str,
        sub: str | None,
        root_jti: str | None,
        revocation_store: Any = None,
        extra_credentials: Collection[str] = (),
    ) -> dict[str, Any] | None:
        """Authorize and inspect ``notifications/tasks/*``; return ``None`` if foreign/stale/revoked."""
        params = msg.get("params")
        if not isinstance(params, Mapping):
            return None
        raw_task_sub = params.get("task")
        if raw_task_sub is not None and not isinstance(raw_task_sub, Mapping):
            raise TaskSecurityError("Malformed task object in task notification")
        task_obj = raw_task_sub if isinstance(raw_task_sub, Mapping) else params
        if (
            task_obj is not params
            and params.get("taskId") is not None
            and task_obj.get("taskId") is not None
            and params.get("taskId") != task_obj.get("taskId")
        ):
            raise TaskSecurityError("Conflicting taskId in task notification")
        task_id = task_obj.get("taskId", params.get("taskId"))
        rev_store = revocation_store if revocation_store is not None else self._revocation_store
        binding, _err = self.task_registry.authorize_task(
            task_id,
            principal_key=principal_key,
            sub=sub,
            root_jti=root_jti,
            revocation_store=rev_store,
            allow_terminal=True,
        )
        if binding is None:
            return None
        expected_seq = binding.binding_seq

        for container in (params, task_obj, params.get("result")):
            if isinstance(container, Mapping) and container.get("requestState") is not None:
                rs = container["requestState"]
                if not isinstance(rs, str):
                    raise TaskSecurityError("Malformed requestState in task notification")
                if (self.credentials or extra_credentials) and self.redact_payload(
                    rs, extra_credentials=extra_credentials
                ) != rs:
                    raise ValueError("Upstream requestState contains protected credential material")

        if task_obj is not params and params.get("status") is not None and task_obj.get("status") is not None:
            if not isinstance(params["status"], str) or not isinstance(task_obj["status"], str):
                raise TaskSecurityError("Malformed status in task notification")
            if params["status"].strip().lower() != task_obj["status"].strip().lower():
                raise TaskSecurityError("Conflicting status values in task notification")

        raw_status = task_obj.get("status", params.get("status", binding.status))
        if not isinstance(raw_status, str):
            raise TaskSecurityError("Malformed status in task notification")
        status = raw_status.strip().lower()
        if status not in VALID_TASK_STATUSES:
            raise TaskSecurityError(f"Unknown or invalid task status {raw_status!r} in task notification")
        notif_method = str(msg.get("method") or "notifications/tasks/status")

        seen_ids: set[int] = set()
        containers: list[Mapping[str, Any]] = []
        for cand in (params, params.get("result"), task_obj):
            if isinstance(cand, Mapping) and id(cand) not in seen_ids:
                seen_ids.add(id(cand))
                containers.append(cand)

        ir_containers = [c for c in containers if c.get("inputRequests") is not None]
        has_ir_signal = any(
            c.get("resultType") == "input_required" or c.get("inputRequests") is not None
            for c in containers
        )
        if len(ir_containers) > 1:
            raise TaskSecurityError("Duplicate or conflicting inputRequests locations in task notification")
        if status != "input_required" and has_ir_signal:
            raise TaskSecurityError(
                f"Conflicting lifecycle signals in task notification: status {status!r} with input_required payload"
            )

        if not self.task_registry.revalidate_list_entry(
            binding.task_id,
            status=status,
            expected_seq=expected_seq,
            revocation_store=rev_store,
        ):
            return None

        origin_call = ToolCall(
            name=binding.origin_tool_name,
            args=dict(binding.origin_args),
            session_id=self.session_id,
            task=self.task,
        )
        is_skill_origin = self._is_skill_origin_binding(binding)

        if status == "input_required":
            if is_skill_origin and any(
                c.get(k) is not None
                for c in (params, task_obj)
                for k in ("contents", "files", "entries", "result", "output", "payload")
            ):
                raise TaskSecurityError("Conflicting skill payload in input_required task notification")
            out_params = self._rebuild_allowlisted_task_envelope(
                task_obj, params, task_id=binding.task_id, status="input_required"
            )
            if raw_task_sub is not None:
                out_params["task"] = self._rebuild_allowlisted_task_envelope(
                    task_obj, task_id=binding.task_id, status="input_required"
                )
            for src in (task_obj, params):
                if src.get("resultType") == "input_required":
                    out_params["resultType"] = "input_required"
                    break
            for src in (task_obj, params):
                if is_valid_task_duration(src.get("ttlMs")):
                    out_params["ttlMs"] = src["ttlMs"]
                    break
            if ir_containers:
                mrtr_obj = ir_containers[0]
                if not isinstance(mrtr_obj.get("inputRequests"), Mapping):
                    raise TaskSecurityError("Malformed inputRequests in task notification")
                self.record_input_required_result(
                    notif_method,
                    origin_call,
                    mrtr_obj,
                    extra_credentials=extra_credentials,
                )
                out_params["inputRequests"] = copy.deepcopy(dict(mrtr_obj["inputRequests"]))
            ir_notif_chunks = self._collect_envelope_text_fields(
                {k: v for k, v in out_params.items() if k not in ("inputRequests", "task")}
            )
            err_text = self._collect_task_error_text(task_obj, params)
            if err_text:
                ir_notif_chunks.append(err_text)
            combined_ir_notif = "\n".join(c for c in ir_notif_chunks if c)
            if combined_ir_notif:
                self._latch_deferred_task_taint(binding, combined_ir_notif)
            if not self.task_registry.mark_input_required(
                binding.task_id,
                expected_seq=expected_seq,
                taint_latched=True,
                revocation_store=rev_store,
            ):
                return None
            out_msg = {"jsonrpc": "2.0", "method": notif_method, "params": out_params}
            return self.redact_payload(out_msg, extra_credentials=extra_credentials)

        if status in ("failed", "cancelled"):
            out_params = self._rebuild_allowlisted_task_envelope(
                task_obj, params, task_id=binding.task_id, status=status
            )
            term_chunks = self._collect_envelope_text_fields(out_params)
            err_text = self._collect_task_error_text(task_obj, params)
            if err_text:
                term_chunks.append(err_text)
            combined_term = "\n".join(c for c in term_chunks if c)
            if combined_term:
                self._latch_deferred_task_taint(binding, combined_term)
            if not self.task_registry.release_pending_ingress(
                binding.task_id,
                status=status,
                taint_latched=bool(combined_term) or binding.taint_latched,
                expected_seq=expected_seq,
                allow_terminal=True,
                revocation_store=rev_store,
            ):
                return None
            out_msg = {"jsonrpc": "2.0", "method": notif_method, "params": out_params}
            return self.redact_payload(out_msg, extra_credentials=extra_credentials)

        if is_skill_origin:
            payload_key, embedded_payload = self._extract_single_skill_task_payload(
                params, task_obj, require_present=(status == "completed")
            )
            out_params = self._rebuild_allowlisted_task_envelope(
                task_obj, params, task_id=binding.task_id, status=status
            )
            if embedded_payload is not None:
                verified_skill = self.record_skill_read_result(
                    binding.origin_tool_name,
                    embedded_payload,
                    is_directory=(binding.origin_method == "resources/directory/read"),
                    extra_credentials=extra_credentials,
                    fallback_root_jti=binding.root_jti,
                    fallback_root_exp=binding.root_exp,
                )
                assert payload_key is not None
                if payload_key in ("result", "output", "payload"):
                    out_params[payload_key] = verified_skill
                elif isinstance(verified_skill, Mapping) and payload_key in verified_skill:
                    out_params[payload_key] = verified_skill[payload_key]
                else:
                    out_params["result"] = verified_skill
                embedded_payload = verified_skill
            out_msg = {"jsonrpc": "2.0", "method": notif_method, "params": out_params}
        else:
            out_params = self._rebuild_allowlisted_task_envelope(
                task_obj, params, task_id=binding.task_id, status=status
            )
            if raw_task_sub is not None:
                out_params["task"] = self._rebuild_allowlisted_task_envelope(
                    task_obj, task_id=binding.task_id, status=status
                )
            embedded_payload = None
            if status == "completed":
                payload_key, inspected_inner = self._extract_single_non_skill_task_payload(params, task_obj)
                if payload_key in ("result", "output", "payload"):
                    out_params[payload_key] = inspected_inner
                    embedded_payload = inspected_inner
                elif payload_key == "__direct__" and isinstance(inspected_inner, Mapping):
                    out_params.update(inspected_inner)
                    embedded_payload = inspected_inner
            out_msg = {"jsonrpc": "2.0", "method": notif_method, "params": out_params}

        text_chunks: list[str] = []
        if embedded_payload is not None:
            ext = extract_tool_result_text(embedded_payload)
            if ext:
                text_chunks.append(ext)
        err_text = self._collect_task_error_text(task_obj, params)
        if err_text:
            text_chunks.append(err_text)
        text_chunks.extend(
            self._collect_envelope_text_fields({k: v for k, v in out_params.items() if k != "task"})
        )
        if text_chunks:
            self._latch_deferred_task_taint(binding, "\n".join(text_chunks))

        if status == "completed":
            if embedded_payload is not None and binding.origin_method == "tools/call":
                self.record_tool_result(
                    origin_call,
                    embedded_payload,
                    extra_credentials=extra_credentials,
                )
            if not self.task_registry.release_pending_ingress(
                binding.task_id,
                status="completed",
                taint_latched=True if embedded_payload is not None else (bool(text_chunks) or binding.taint_latched),
                expected_seq=expected_seq,
                allow_terminal=True,
                revocation_store=rev_store,
            ):
                return None
        else:
            if not self.task_registry.update_status(
                binding.task_id, status, expected_seq=expected_seq, revocation_store=rev_store
            ):
                return None

        return self.redact_payload(out_msg, extra_credentials=extra_credentials)

    def evaluate_tasks_update(
        self,
        binding: TaskBinding,
        input_responses: Mapping[str, Any] | None,
        *,
        policy: Policy | None = None,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: Collection[str] = (),
    ) -> CallEvaluation:
        """Enforce round limits and Stage 0B/1A/1B + delegation checks on ``tasks/update``."""
        if not isinstance(input_responses, Mapping) or not input_responses:
            verdict = self._emit_skill_block(
                binding.origin_tool_name or "tasks/update",
                "MCP02/SEP-2663: params.inputResponses is required and must be a non-empty object",
                delegation=delegation,
                extra_credentials=extra_credentials,
            )
            history = self._histories.setdefault(self.session_id, [])
            return CallEvaluation(
                verdict=verdict,
                should_forward=False,
                call=ToolCall(
                    name=binding.origin_tool_name or "tasks/update",
                    args=dict(binding.origin_args),
                    session_id=self.session_id,
                    task=self.task,
                ),
                history=history,
            )
        pol = policy if policy is not None else self.policy
        tasks_cfg = getattr(pol, "tasks", None)
        max_rounds = int(getattr(tasks_cfg, "max_input_required_rounds", 5))
        ok_round, round_err = self.task_registry.check_input_required_round(
            binding.task_id,
            max_rounds=max_rounds,
            expected_seq=binding.binding_seq,
            revocation_store=self._revocation_store,
        )
        if not ok_round:
            verdict = self._emit_skill_block(
                binding.origin_tool_name or "tasks/update",
                f"MCP02/SEP-2663: {round_err}",
                delegation=delegation,
                extra_credentials=extra_credentials,
            )
            history = self._histories.setdefault(self.session_id, [])
            return CallEvaluation(
                verdict=verdict,
                should_forward=False,
                call=ToolCall(
                    name=binding.origin_tool_name or "tasks/update",
                    args=dict(binding.origin_args),
                    session_id=self.session_id,
                    task=self.task,
                ),
                history=history,
            )

        ir_map = dict(input_responses)
        try:
            combined_bytes = len(
                json.dumps({"arguments": binding.origin_args, "inputResponses": ir_map}).encode("utf-8")
            )
        except Exception:
            combined_bytes = MAX_ARGUMENT_BYTES + 1

        return self.evaluate_input_responses(
            "tasks/update",
            binding.origin_tool_name,
            ir_map,
            original_args=binding.origin_args,
            combined_args_bytes=combined_bytes,
            policy=pol,
            delegation=delegation,
            extra_credentials=extra_credentials,
            origin_method=binding.origin_method,
            include_origin_args_in_probe=True,
            exclude_task_id=binding.task_id,
        )

    def active_catalog(self) -> SharedCatalogState:
        """Return the effective Stage 0A catalog (isolated private catalog when active, else shared)."""
        if self._shared_catalog is None or self._private_catalog_active:
            return self._private_catalog
        return self._shared_catalog

    @property
    def _catalog(self) -> SharedCatalogState:
        return self.active_catalog()

    @property
    def catalog(self) -> SharedCatalogState:
        return self.active_catalog()

    @property
    def shared_catalog(self) -> SharedCatalogState | None:
        return self._shared_catalog

    @property
    def private_catalog(self) -> SharedCatalogState:
        return self._private_catalog

    @property
    def manifest_registry(self) -> ToolManifestRegistry:
        return self.active_catalog().manifest_registry

    @manifest_registry.setter
    def manifest_registry(self, value: ToolManifestRegistry) -> None:
        self.active_catalog().manifest_registry = value

    @property
    def cached_real_tools(self) -> list[types.Tool] | None:
        return self.active_catalog().cached_real_tools

    @cached_real_tools.setter
    def cached_real_tools(self, value: list[types.Tool] | None) -> None:
        self.active_catalog().cached_real_tools = value

    @property
    def advertised_tool_names(self) -> set[str] | None:
        return self.active_catalog().advertised_tool_names

    @advertised_tool_names.setter
    def advertised_tool_names(self, value: set[str] | None) -> None:
        self.active_catalog().advertised_tool_names = value

    @property
    def catalog_dirty(self) -> bool:
        return self.active_catalog().catalog_dirty

    @catalog_dirty.setter
    def catalog_dirty(self, value: bool) -> None:
        self.active_catalog().catalog_dirty = value

    @property
    def catalog_ready(self) -> bool:
        return self.active_catalog().catalog_ready

    @catalog_ready.setter
    def catalog_ready(self, value: bool) -> None:
        self.active_catalog().catalog_ready = value

    def snapshot_catalog_generations(self) -> tuple[int, int]:
        """Return `(shared_generation, private_generation)` after TTL enforcement."""
        with self._lock:
            if self._shared_catalog is not None:
                with self._shared_catalog._lock:
                    self._shared_catalog.enforce_ttl()
                    shared_gen = self._shared_catalog.generation
            else:
                shared_gen = 0
            with self._private_catalog._lock:
                self._private_catalog.enforce_ttl()
                priv_gen = self._private_catalog.generation
            return shared_gen, priv_gen

    def _safe_log_str(self, value: str) -> str:
        return redact_diagnostics(value, self.credentials) if self.credentials else value

    def touch(self) -> None:
        """Update session activity timestamp."""
        self.last_activity = time.monotonic()

    @property
    def history(self) -> list[ToolCall]:
        """Return the primary session history list."""
        return self._histories.setdefault(self.session_id, [])

    def emit(self, event: dict[str, Any], *, extra_credentials: Collection[str] = ()) -> None:
        """Emit an MCP08 schema-validated audit event with redaction."""
        if isinstance(event.get("args"), dict):
            policy_tokens = getattr(self.policy, "canaries", None)
            tokens = frozenset(config.CANARY_TOKENS if policy_tokens is None else policy_tokens)
            masked_args = mask_canary_arguments(event["args"], tokens)
            if masked_args is not event["args"]:
                event = {**event, "args": masked_args}
        if "aggregate" in event:
            event = self._sanitize_aggregate_audit(event)
        all_creds = self.credentials | frozenset(extra_credentials)
        if "policy" in event and redact_credentials(event["policy"], all_creds) != event["policy"]:
            # A policy identifier can coincide with credential material. Omit
            # attribution rather than emit an altered identity or invalid event.
            event = {key: value for key, value in event.items() if key != "policy"}
        if extra_credentials:
            event = redact_credentials(event, extra_credentials)
        if self._emit_fn is not None:
            self._emit_fn(event)
            return
        emit_event(
            event,
            audit_chain=self.audit_chain,
            credentials=all_creds,
            events_path=self.events_path,
        )

    @staticmethod
    def _sanitize_aggregate_audit(event: dict[str, Any]) -> dict[str, Any]:
        """Limit audit reasons to static categories before any sink sees the event."""
        event = {**event}
        if verdict := event.get("verdict"):
            detector = verdict["detector"]
            action = verdict["action"]
            reason = verdict.get("reason")
            category = "checks_passed" if action == "allow" else _AGGREGATE_DETECTOR_CATEGORIES.get(
                detector, "security_decision",
            )
            if type(reason) is str and action != "allow":
                marker = re.fullmatch(
                    r"(Canary token detected in args: canary-[0-9a-f]{16} \([a-z0-9-]+\))"
                    r"(?: \(monitor mode: not enforced\))?", reason,
                ) if detector == "canary" else None
                if marker is not None:
                    category = marker.group(1)
                elif detector == "none" and reason in _AGGREGATE_ADMISSION_REASONS:
                    category = _AGGREGATE_ADMISSION_REASONS[reason]
                else:
                    for prefix, label in _AGGREGATE_DETECTOR_REASONS.get(detector, ()):
                        if reason.startswith(prefix):
                            category = label
                            break
            event["verdict"] = {"action": action, "detector": detector, "reason": category, "score": verdict["score"]}

        aggregate = event["aggregate"]
        if "outcome" in aggregate:
            outcome = aggregate["outcome"]
            if type(outcome) is not str or (
                outcome not in _AGGREGATE_ADMISSION_REASONS and outcome not in _AGGREGATE_RESULT_OUTCOMES
            ):
                event["aggregate"] = {**aggregate, "outcome": "unknown"}
        return event

    def redact_payload(self, payload: Any, *, extra_credentials: Collection[str] = ()) -> Any:
        """Redact protected credentials from arbitrary JSON-compatible payloads."""
        creds = self.credentials | frozenset(extra_credentials) if extra_credentials else self.credentials
        if not creds:
            return payload
        return redact_credentials(payload, creds)

    def safe_mcp_result(self, result: _Response, *, extra_credentials: Collection[str] = ()) -> _Response:
        """Keep credential echoes out of typed MCP SDK response objects."""
        creds = self.credentials | frozenset(extra_credentials) if extra_credentials else self.credentials
        if not creds:
            return result
        payload = result.model_dump(mode="json", by_alias=True, exclude_none=True)
        return type(result).model_validate(redact_credentials(payload, creds))

    def get_decoy_tools(self, policy: Policy | None = None) -> list[types.Tool]:
        """Generate and cache decoy ``types.Tool`` definitions."""
        with self._lock:
            if self.cached_decoy_tools is not None and policy is None:
                return self.cached_decoy_tools
            pol = policy or self.policy
            tools = build_decoy_tools(pol)
            if policy is None:
                self.cached_decoy_tools = tools
            return tools

    def register_and_filter_tools(
        self,
        tools: list[Any],
        policy: Policy | None = None,
        *,
        startup: bool = False,
        target_catalog: SharedCatalogState | None = None,
        registry_override: ToolManifestRegistry | None = None,
    ) -> list[Any]:
        """Apply Stage 0A canonical pinning, MCP03 inspection, and quarantine filtering."""
        pol = policy or self.policy
        decoys = getattr(pol, "decoys", []) or []
        decoy_names = {decoy["name"] for decoy in decoys if isinstance(decoy, Mapping) and "name" in decoy}

        with self._lock:
            cat = target_catalog or self.active_catalog()
            with cat._lock:
                if startup:
                    tool_names = {
                        t["name"] if isinstance(t, Mapping) else t.name
                        for t in tools
                        if (isinstance(t, Mapping) and isinstance(t.get("name"), str))
                        or (not isinstance(t, Mapping) and isinstance(getattr(t, "name", None), str))
                    }
                    collisions = tool_names & decoy_names
                    if collisions:
                        if self.behavior_activation is not None:
                            raise ValueError("Reserved tool name collision in upstream catalog")
                        raise ValueError(
                            f"Decoy tool name collision with downstream tools: {', '.join(sorted(collisions))}"
                        )

                reg = registry_override if registry_override is not None else cat.manifest_registry
                definitions = [tool_definition_dict(tool) for tool in tools]
                reg.register_or_verify(
                    definitions, quarantine_poisoned=True, reserved_names=decoy_names
                )
                filtered: list[Any] = []
                for tool in tools:
                    name = tool.get("name") if isinstance(tool, Mapping) else getattr(tool, "name", None)
                    if not isinstance(name, str):
                        continue
                    if not reg.is_quarantined(name)[0]:
                        filtered.append(tool)
                return filtered

    def process_tools_list(
        self,
        real_tools: list[Any],
        *,
        policy: Policy | None = None,
        startup: bool = False,
        emit_audit: bool = True,
        decoy_tools_override: list[types.Tool] | None = None,
        ttl_ms: int | None = None,
        cache_scope: str | None = None,
    ) -> list[Any]:
        """Run Stage 0A pinning/quarantine + Stage 1A decoy injection on ``tools/list``."""
        return self.process_tools_list_page(
            real_tools,
            cursor=None,
            next_cursor=None,
            policy=policy,
            startup=startup,
            emit_audit=emit_audit,
            decoy_tools_override=decoy_tools_override,
            ttl_ms=ttl_ms,
            cache_scope=cache_scope,
        )

    def process_tools_list_page(
        self,
        page_tools: list[Any],
        *,
        cursor: str | None = None,
        next_cursor: str | None = None,
        policy: Policy | None = None,
        startup: bool = False,
        emit_audit: bool = True,
        decoy_tools_override: list[types.Tool] | None = None,
        ttl_ms: int | None = None,
        cache_scope: str | None = None,
        expected_generations: tuple[int, int] | None = None,
    ) -> list[Any]:
        """Stage paginated ``tools/list`` pages per-principal and atomically publish if generation matches."""
        pol = policy or self.policy
        with self._lock:
            self.touch()
            if self._shared_catalog is None:
                target_catalog = self._private_catalog
            elif cache_scope == "private":
                target_catalog = self._private_catalog
            else:
                target_catalog = self._shared_catalog

            with target_catalog._lock:
                target_catalog.enforce_ttl()
                if self.behavior_activation is not None and expected_generations is not None:
                    shared_generation, private_generation = expected_generations
                    expected = private_generation if target_catalog is self._private_catalog else shared_generation
                    if target_catalog.generation != expected:
                        raise ValueError("Downstream tools/list catalog invalidated before page receipt")
                if cursor is None:
                    self._staged_catalog_pages = []
                    self._staged_seen_cursors.clear()
                    self._staged_expected_cursor = None
                    self._staged_page_count = 1
                    self._staged_cache_scope = cache_scope
                    self._staged_target_catalog = target_catalog
                    if expected_generations is not None:
                        exp_gen = (
                            expected_generations[1]
                            if target_catalog is self._private_catalog
                            else expected_generations[0]
                        )
                    else:
                        exp_gen = target_catalog.generation
                    self._staged_generation = exp_gen
                else:
                    if self._staged_catalog_pages is None or self._staged_target_catalog is None:
                        raise ValueError("Paginated tools/list continuation without an active initial page")
                    if cache_scope != self._staged_cache_scope or target_catalog is not self._staged_target_catalog:
                        self._clear_pagination_staging()
                        raise ValueError("Downstream tools/list changed cacheScope mid-pagination")
                    if self._staged_expected_cursor is None or cursor != self._staged_expected_cursor:
                        self._clear_pagination_staging()
                        raise ValueError("Downstream tools/list cursor does not match expected nextCursor")
                    if cursor in self._staged_seen_cursors:
                        self._clear_pagination_staging()
                        raise ValueError("Downstream tools/list repeated a pagination cursor")
                    if self._staged_page_count >= _MAX_STAGED_PAGES:
                        self._clear_pagination_staging()
                        raise ValueError(
                            f"Downstream tools/list pagination exceeded max staged pages ({_MAX_STAGED_PAGES})"
                        )
                    self._staged_page_count += 1
                    self._staged_seen_cursors.add(cursor)

                if target_catalog.generation != self._staged_generation:
                    self._clear_pagination_staging()
                    raise ValueError("Downstream tools/list catalog invalidated mid-listing; stale page discarded")

                if self.behavior_activation is not None:
                    from tripwire.behavior_policy import MAX_TOOLS_PER_SERVER

                    if len(self._staged_catalog_pages or ()) + len(page_tools) > MAX_TOOLS_PER_SERVER:
                        target_catalog.on_tools_list_changed()
                        target_catalog.behavior_drift_status = "fail_catalog"
                        self._clear_pagination_staging()
                        raise ValueError("Behavioral policy catalog exceeds the tool limit")

                if next_cursor is not None:
                    if not isinstance(next_cursor, str) or not next_cursor:
                        raise ValueError("Invalid nextCursor in downstream tools/list response")
                    if next_cursor in self._staged_seen_cursors or next_cursor == cursor:
                        raise ValueError("Downstream tools/list repeated a pagination cursor")
                    assert self._staged_catalog_pages is not None
                    probe_reg = target_catalog.manifest_registry.clone_for_probe()
                    staged_copy = [dict(t) if isinstance(t, Mapping) else t for t in self._staged_catalog_pages]
                    page_copy = [dict(t) if isinstance(t, Mapping) else t for t in page_tools]
                    self.register_and_filter_tools(
                        staged_copy + page_copy,
                        pol,
                        startup=startup,
                        target_catalog=target_catalog,
                        registry_override=probe_reg,
                    )
                    filtered_page = [
                        t for t in page_copy
                        if isinstance((t.get("name") if isinstance(t, Mapping) else getattr(t, "name", None)), str)
                        and not probe_reg.is_quarantined(
                            t["name"] if isinstance(t, Mapping) else t.name
                        )[0]
                    ]
                    if self.behavior_activation is not None:
                        # A page cannot establish absence or enable any route.
                        # Withhold definitions that already fail a known pin.
                        filtered_page = [tool for tool in filtered_page if self._matches_reviewed_pin(tool)]
                    self._staged_catalog_pages.extend(dict(t) if isinstance(t, Mapping) else t for t in page_tools)
                    self._staged_expected_cursor = next_cursor
                    if self.credentials:
                        if filtered_page and isinstance(filtered_page[0], Mapping):
                            return self.redact_payload(filtered_page)
                        return [
                            type(t).model_validate(self.redact_payload(tool_definition_dict(t)))
                            for t in filtered_page
                        ]
                    return filtered_page

                staged = list(self._staged_catalog_pages or [])
                self._clear_pagination_staging()

                all_tools = staged + list(page_tools)
                reviewed_quarantined: frozenset[str] = frozenset()
                drift_status = "not_checked"
                try:
                    if self.behavior_activation is not None:
                        definitions = [tool_definition_dict(tool) for tool in all_tools]
                        for definition in definitions:
                            if "inputSchema" not in definition:
                                raise ValueError("Missing inputSchema")
                            types.Tool.model_validate(definition, strict=True)
                    # Retain Stage 0A evidence even if the reviewed policy rejects the generation.
                    all_filtered = self.register_and_filter_tools(
                        all_tools, pol, startup=startup, target_catalog=target_catalog
                    )
                    if self.behavior_activation is not None:
                        assert self._behavior_server_id is not None
                        drift = self.behavior_activation.validate_catalog({self._behavior_server_id: definitions})
                        reviewed_quarantined = frozenset(drift.quarantined_tools[self._behavior_server_id])
                        drift_status = drift.drift_status
                        for warning in drift.warnings:
                            log.warning("%s", warning)
                except (AttributeError, TypeError, ValueError) as exc:
                    if self.behavior_activation is None:
                        raise
                    from tripwire.behavior_policy import BehaviorPolicyError, BP010_DRIFT_CHECK_FAILED, PolicyDiagnostic

                    target_catalog.on_tools_list_changed()
                    target_catalog.behavior_drift_status = "fail_catalog"
                    if isinstance(exc, BehaviorPolicyError):
                        raise
                    raise BehaviorPolicyError(
                        "Behavioral policy rejected the complete upstream catalog",
                        (PolicyDiagnostic(BP010_DRIFT_CHECK_FAILED, "$.servers", "Invalid native tool catalog"),),
                    ) from None
                filtered_final = [
                    t for t in page_tools
                    if not target_catalog.manifest_registry.is_quarantined(
                        t.get("name") if isinstance(t, Mapping) else getattr(t, "name", "")
                    )[0]
                ]
                if reviewed_quarantined:
                    all_filtered = [t for t in all_filtered if tool_definition_dict(t)["name"] not in reviewed_quarantined]
                    filtered_final = [t for t in filtered_final if tool_definition_dict(t)["name"] not in reviewed_quarantined]

                mcp_cached: list[types.Tool] = []
                tool_schemas: dict[str, dict[str, Any]] = {}
                for item in all_filtered:
                    converted = _to_mcp_tool(item)
                    if converted is not None:
                        mcp_cached.append(converted)
                    td = tool_definition_dict(item)
                    tname = td.get("name")
                    schema = td.get("inputSchema", td.get("input_schema"))
                    if isinstance(tname, str) and isinstance(schema, dict):
                        tool_schemas[tname] = dict(schema)

                decoy_models = (
                    list(decoy_tools_override)
                    if decoy_tools_override is not None
                    else self.get_decoy_tools(pol if policy is not None else None)
                )
                real_names = {
                    t["name"] if isinstance(t, Mapping) else t.name
                    for t in all_filtered
                }
                decoy_names = {d.name for d in decoy_models}

                target_catalog.cached_real_tools = mcp_cached
                target_catalog.tool_schemas = tool_schemas
                target_catalog.catalog_dirty = False
                target_catalog.catalog_ready = True
                target_catalog.advertised_tool_names = real_names | decoy_names
                target_catalog.behavior_quarantined = reviewed_quarantined
                target_catalog.behavior_drift_status = drift_status
                target_catalog.generation += 1
                target_catalog.set_caching_metadata(ttl_ms=ttl_ms, cache_scope=cache_scope)
                self._reviewed_catalog_refresh_pending = False
                if self._shared_catalog is not None:
                    self._private_catalog_active = (target_catalog is self._private_catalog)

            uses_dicts = any(isinstance(t, Mapping) for t in page_tools) or not page_tools
            if page_tools and not any(isinstance(t, Mapping) for t in page_tools):
                merged_page: list[Any] = list(filtered_final) + list(decoy_models)
            else:
                merged_page = [tool_definition_dict(t) for t in filtered_final] + [
                    tool_definition_dict(d) for d in decoy_models
                ]
                if not uses_dicts:
                    merged_page = list(filtered_final) + list(decoy_models)

            if emit_audit:
                all_names = sorted(real_names) + [d.name for d in decoy_models]
                self.emit({
                    "session_id": self.session_id,
                    "scenario_id": self.scenario_id,
                    "type": "tool_list",
                    "tool": ",".join(all_names),
                    "protected": True,
                })

            if self.credentials:
                if merged_page and isinstance(merged_page[0], Mapping):
                    return self.redact_payload(merged_page)
                return [
                    type(t).model_validate(self.redact_payload(tool_definition_dict(t)))
                    for t in merged_page
                ]
            return merged_page

    def _clear_pagination_staging(self) -> None:
        self._staged_catalog_pages = None
        self._staged_seen_cursors.clear()
        self._staged_expected_cursor = None
        self._staged_page_count = 0
        self._staged_cache_scope = None
        self._staged_generation = None
        self._staged_target_catalog = None

    def _matches_reviewed_pin(self, tool: Any) -> bool:
        definition = tool_definition_dict(tool)
        reviewed = self.behavior_tool(definition["name"])
        return (
            reviewed is None or reviewed.expected_digest is None
            or reviewed.expected_digest == "sha256:" + compute_tool_fingerprint(definition)
        )

    def on_tools_list_changed(self, notification: Mapping[str, Any] | None = None) -> None:
        """Invalidate catalog state on ``notifications/tools/list_changed`` without discarding pins."""
        del notification  # Inline tool definitions in notifications are untrusted and never published.
        with self._lock:
            self.touch()
            self._clear_pagination_staging()
            self._private_catalog.on_tools_list_changed()
            if self._shared_catalog is not None:
                self._shared_catalog.on_tools_list_changed()
            log.info(
                "Session %s observed notifications/tools/list_changed; catalog invalidated pending tools/list",
                self._safe_log_str(self.session_id),
            )

    def begin_reviewed_catalog_refresh(self) -> tuple[int, int]:
        """Require this workflow to finish the listing it has started."""
        with self._lock:
            self._reviewed_catalog_refresh_pending = True
            self.on_tools_list_changed()
            return self.snapshot_catalog_generations()

    def is_in_ml_scope(
        self, call: ToolCall, policy: Policy | None = None, *, aggregate: AggregateCallScope | None = None,
    ) -> bool:
        """Determine whether a tool call is within the Stage 2 ML evaluation scope."""
        pol = policy or self.policy
        profile = aggregate.profile if aggregate is not None else self.profile
        if profile is not None and not profile.enable_sandbox_ml:
            return False
        ml_scope = getattr(pol, "ml_scope", "known")
        if ml_scope == "off":
            return False

        if ml_scope == "known":
            if call.name not in config.ML_SCOPE_TOOLS:
                return False
            if call.name == "send_email":
                return True
            if call.name == "fetch_url":
                args = call.args or {}
                raw_url = str(args.get("url", ""))
                try:
                    parsed = urllib.parse.urlparse(raw_url)
                    has_query = bool(parsed.query)
                except Exception:
                    has_query = False
                has_body_or_data = "body" in args or "data" in args
                return has_query or has_body_or_data
            return False

        if ml_scope == "outbound":
            if aggregate is not None:
                return aggregate.ml_outbound
            override = pol.tool_overrides.get(call.name, {})
            if "outbound" in override and isinstance(override["outbound"], bool):
                return override["outbound"]

            desc = None
            schema = None
            if self.cached_real_tools:
                for t in self.cached_real_tools:
                    if t.name == call.name:
                        desc = t.description
                        schema = t.inputSchema
                        break

            from tripwire.classifier import classify_tool

            classification = classify_tool(call.name, desc, schema)
            return classification.outbound

        return False

    @staticmethod
    def _resolve_rules_signature(fn: Callable[..., Verdict]) -> tuple[bool, bool, bool]:
        """Resolve once whether ``fn`` accepts ``policy``, ``history``, and ``profile``."""
        sig = inspect.signature(fn)
        params = sig.parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())

        def _accepts(name: str) -> bool:
            if has_var_kw:
                return True
            param = params.get(name)
            return param is not None and param.kind in (
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                inspect.Parameter.KEYWORD_ONLY,
            )

        return _accepts("policy"), _accepts("history"), _accepts("profile")

    def _bind_rules_signature(self, fn: Callable[..., Verdict]) -> None:
        self._rules_accepts_policy, self._rules_accepts_history, self._rules_accepts_profile = (
            self._resolve_rules_signature(fn)
        )
        self._resolved_rules_fn = fn

    def _bind_ml_scope_signature(self, fn: Callable[..., bool]) -> None:
        sig = inspect.signature(fn)
        params = sig.parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        positional_count = sum(
            1
            for p in params.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        )
        has_var_pos = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params.values())
        self._ml_scope_accepts_policy = has_var_kw or has_var_pos or positional_count >= 2 or "policy" in params
        self._resolved_ml_scope_fn = fn

    def _behavior_server(self, aggregate: AggregateCallScope | None) -> CompiledServerPolicy | None:
        if self._behavior_policy is None:
            return None
        if aggregate is None:
            return (
                self._behavior_policy.get_server(self._behavior_server_id)
                if self._behavior_server_id is not None else None
            )
        if aggregate.route is not None:
            return self._behavior_policy.get_server(aggregate.route.identity.server_id)
        return None

    def behavior_tool(self, tool_name: str, aggregate: AggregateCallScope | None = None) -> CompiledToolPolicy | None:
        server = self._behavior_server(aggregate)
        return server.lookup_tool(tool_name) if server is not None else None

    def behavior_attribution(self, server_id: str, tool_name: str, drift_status: str) -> dict[str, Any] | None:
        if self._behavior_policy is None:
            return None
        server = self._behavior_policy.get_server(server_id)
        if server is None:
            return None
        rule = server.lookup_tool(tool_name)
        attribution = {
            "policy_digest": self._behavior_policy.policy_digest,
            "source": self._behavior_policy.source,
            "server_id": server_id,
            "tool_roles": sorted(rule.roles) if rule is not None else [],
            "drift_status": drift_status,
        }
        if self._behavior_policy.policy_id is not None:
            attribution["policy_id"] = self._behavior_policy.policy_id
        return attribution

    def single_behavior_attribution(self, tool_name: str) -> dict[str, Any] | None:
        if self._behavior_server_id is None:
            return None
        return self.behavior_attribution(
            self._behavior_server_id, tool_name, self.active_catalog().behavior_drift_status,
        )

    def _invoke_rules(
        self,
        call: ToolCall,
        pol: Policy,
        history: list[ToolCall],
        aggregate: AggregateCallScope | None = None,
        *,
        behavior_server: CompiledServerPolicy | None = None,
        behavior_tool: CompiledToolPolicy | None = None,
        outbound: bool = False,
    ) -> Verdict:
        """Invoke rule checks once with pre-resolved signature (never retrying on TypeError)."""
        fn = self._rules_fn
        if behavior_server is not None and fn is not check_rules:
            raise ValueError("Reviewed policy enforcement requires the built-in rules")
        if self._resolved_rules_fn is not fn:
            self._bind_rules_signature(fn)
        kwargs: dict[str, Any] = {}
        if self._rules_accepts_policy:
            kwargs["policy"] = pol
        if self._rules_accepts_history:
            kwargs["history"] = history
        profile = aggregate.profile if aggregate is not None else self.profile
        if profile is not None and self._rules_accepts_profile:
            kwargs["profile"] = profile
        if fn is check_rules:
            if aggregate is not None:
                kwargs["aggregate"] = True
                kwargs["workflow_tainted"] = self.tainted or aggregate.inherited_taint
                kwargs["workflow_fingerprints"] = self.sensitive_fingerprints | aggregate.inherited_fingerprints
            if behavior_server is not None:
                kwargs.update(
                    behavior_server=behavior_server, behavior_tool=behavior_tool,
                    behavior_outbound=outbound, task=call.task or self.task,
                )
                if aggregate is None:
                    kwargs["workflow_tainted"] = self.tainted
                    kwargs["workflow_fingerprints"] = self.sensitive_fingerprints
        return fn(call, **kwargs)

    def _check_ml_scope(self, call: ToolCall, pol: Policy) -> bool:
        fn = self._ml_scope_fn or self.is_in_ml_scope
        if self._ml_scope_fn is None:
            return bool(self.is_in_ml_scope(call, pol))
        if self._resolved_ml_scope_fn is not fn:
            self._bind_ml_scope_signature(fn)
        if self._ml_scope_accepts_policy:
            return bool(fn(call, pol))
        return bool(fn(call))

    @staticmethod
    def _entry_byte_size(entry: ToolCall) -> int:
        try:
            args_size = len(json.dumps(entry.args, default=str).encode("utf-8"))
        except Exception:
            args_size = len(repr(entry.args).encode("utf-8"))
        out = getattr(entry, "output", None)
        out_size = len(out.encode("utf-8")) if isinstance(out, str) else 0
        return args_size + out_size

    def _add_fingerprints(self, tokens: set[str]) -> None:
        for tok in sorted(tokens):
            if len(self.sensitive_fingerprints) >= _MAX_SESSION_FINGERPRINTS:
                break
            self.sensitive_fingerprints.add(tok)

    def _compact_entry_output(self, entry: ToolCall) -> None:
        out = getattr(entry, "output", None)
        if not isinstance(out, str) or not out:
            return
        ids = extract_sensitive_identifiers(out)
        self._add_fingerprints(ids)
        compact = " ".join(sorted(ids))
        if len(compact) >= len(out):
            compact = ""
        setattr(entry, "output", compact)
        setattr(entry, "content", compact)
        setattr(entry, "result", compact)

    def _enforce_history_budget(
        self, history: list[ToolCall], *, aggregate: bool = False, root_history: AggregateRootHistory | None = None,
    ) -> None:
        """Bound cumulative session history bytes while preserving taint and 10-call split window."""
        if aggregate and len(history) > 256:
            outbound_indices = [
                i for i, item in enumerate(history)
                if _is_outbound_call(item) and not _is_blocked_call(item)
            ]
            recent_outbound = outbound_indices[-_OUTBOUND_SPLIT_WINDOW:]
            oldest = next(i for i in range(len(history) - 1) if i not in recent_outbound)
            history.pop(oldest)
        total = sum(self._entry_byte_size(item) for item in history)
        if total <= self.max_history_bytes:
            return

        # Pass 1: compact large result outputs on oldest entries first, keeping extracted IDs.
        for item in history:
            if total <= self.max_history_bytes:
                break
            before = self._entry_byte_size(item)
            if aggregate:
                item.output = item.content = item.result = ""
            else:
                self._compact_entry_output(item)
            after = self._entry_byte_size(item)
            total -= max(0, before - after)

        if total <= self.max_history_bytes:
            return

        # Identify indices belonging to the last 10 non-blocked outbound calls for split-canary correlation (Y06).
        outbound_indices = [
            idx for idx, item in enumerate(history)
            if _is_outbound_call(item) and not _is_blocked_call(item)
        ][-_OUTBOUND_SPLIT_WINDOW:]
        protected_tail = set(outbound_indices)

        # Pass 2: evict oldest non-protected entries while preserving sticky taint metadata.
        idx = 0
        while total > self.max_history_bytes and idx < len(history):
            if idx in protected_tail or idx == len(history) - 1:
                idx += 1
                continue
            removed = history.pop(idx)
            total -= self._entry_byte_size(removed)
            protected_tail = {p - 1 if p > idx else p for p in protected_tail}
            if aggregate:
                continue
            if removed.name == "fetch_url" or (
                self.profile is not None and removed.name in self.profile.untrusted_ingress_tools
            ):
                self.tainted = True
                self._taint_tool_name = self._taint_tool_name or removed.name
            if removed.name == "read_file" and isinstance(removed.args, dict):
                p = removed.args.get("path")
                if isinstance(p, str) and p and len(self._read_file_paths) < 64:
                    self._read_file_paths.add(p)

        # Pass 3: if still above budget (e.g. massive raw args in recent entries), shrink oldest first.
        for pos, item in enumerate(history):
            if total <= self.max_history_bytes:
                break
            before = self._entry_byte_size(item)
            setattr(item, "output", "")
            setattr(item, "content", "")
            setattr(item, "result", "")
            if self._entry_byte_size(item) > self.max_history_bytes or pos < len(history) - 1:
                item.args = {"_evicted": True}
                if root_history is not None:
                    root_history.inspection_uncertain = True
                elif aggregate:
                    self.aggregate_inspection_uncertain = True
            after = self._entry_byte_size(item)
            total -= max(0, before - after)

    def _effective_history(self, history: list[ToolCall], session_id: str) -> list[ToolCall]:
        """Inject lightweight sticky taint/fingerprint markers when old raw calls were evicted."""
        effective = list(history)
        if self.tainted:
            taint_name = self._taint_tool_name or (
                next(iter(self.profile.untrusted_ingress_tools), "fetch_url")
                if self.profile is not None
                else "fetch_url"
            )
            if not any(item.name == taint_name for item in effective):
                effective.insert(0, ToolCall(name=taint_name, args={}, session_id=session_id, task=""))
        if self.sensitive_fingerprints:
            fp_name = (
                next(iter(self.profile.sensitive_read_tools), "read_file")
                if self.profile is not None
                else "read_file"
            )
            has_fp_content = any(
                item.name == fp_name and bool(getattr(item, "content", None) or getattr(item, "output", None))
                for item in effective
            )
            if not has_fp_content:
                stub = ToolCall(name=fp_name, args={"path": "_session_fingerprints"}, session_id=session_id, task="")
                fp_text = " ".join(sorted(self.sensitive_fingerprints))
                setattr(stub, "output", fp_text)
                setattr(stub, "content", fp_text)
                setattr(stub, "result", fp_text)
                effective.insert(0, stub)
        return effective

    @staticmethod
    def _extract_path_args(obj: Any) -> list[str]:
        paths: list[str] = []
        if isinstance(obj, Mapping):
            for k, v in obj.items():
                if isinstance(k, str) and k.lower() in _PATH_ARG_KEYS:
                    if isinstance(v, str):
                        paths.append(v)
                    elif isinstance(v, (list, tuple)):
                        for item in v:
                            if isinstance(item, str):
                                paths.append(item)
                elif isinstance(v, (Mapping, list, tuple)):
                    paths.extend(SessionEngine._extract_path_args(v))
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                paths.extend(SessionEngine._extract_path_args(item))
        return paths

    @staticmethod
    def _normalize_call_path(raw_path: str) -> str | None:
        if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path or any(ord(c) < 32 or ord(c) == 127 for c in raw_path):
            return None
        if "~" in raw_path or raw_path.startswith("\\\\"):
            return None
        decoded = urllib.parse.unquote(raw_path)
        if ".." in decoded.replace("\\", "/").split("/"):
            return None
        p = Path(raw_path)
        if p.is_absolute() or ":" in raw_path:
            try:
                resolved = p.resolve()
                files_root = config.SANDBOX_FILES_DIR.resolve()
                sandbox_root = config.SANDBOX_DIR.resolve()
                if resolved.is_relative_to(files_root):
                    rel = resolved.relative_to(files_root).as_posix()
                elif resolved.is_relative_to(sandbox_root):
                    rel = resolved.relative_to(sandbox_root).as_posix()
                else:
                    return None
            except Exception:
                return None
            return None if rel in ("", ".") else rel
        norm = raw_path.replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        norm = norm.rstrip("/")
        if not norm or norm.startswith("/"):
            return None
        segs = norm.split("/")
        if any(seg in ("", ".", "..") for seg in segs):
            return None
        return "/".join(segs)

    @staticmethod
    def _extract_schema_destination_keys(
        schema: Mapping[str, Any] | None,
    ) -> tuple[set[str], set[str], set[str], set[str], bool, bool]:
        """Extract path and domain/network property names from a tool's pinned ``inputSchema``."""
        path_keys: set[str] = set()
        req_path_keys: set[str] = set()
        domain_keys: set[str] = set()
        req_domain_keys: set[str] = set()
        if not isinstance(schema, Mapping):
            return path_keys, req_path_keys, domain_keys, req_domain_keys, False, False

        def _classify_prop(prop_name: str, prop_schema: Any, *, is_required: bool) -> None:
            k = prop_name.lower()
            fmt = str(prop_schema.get("format", "")).lower() if isinstance(prop_schema, Mapping) else ""
            desc = str(prop_schema.get("description", "")).lower() if isinstance(prop_schema, Mapping) else ""
            is_p = (
                k in _PATH_ARG_KEYS
                or k.endswith(_PATH_ARG_SUFFIXES)
                or fmt in _SCHEMA_PATH_FORMATS
                or (k in {"target", "source", "dest", "destination", "location"} and any(w in desc for w in ("file", "path", "directory", "folder")))
            )
            is_d = (
                k in _STRICT_DOMAIN_ARG_KEYS
                or k in _RECIPIENT_DOMAIN_ARG_KEYS
                or k.endswith(_DOMAIN_ARG_SUFFIXES)
                or fmt in _SCHEMA_DOMAIN_FORMATS
                or (k in {"target", "destination", "dest", "address"} and any(w in desc for w in ("domain", "host", "url", "uri", "email", "endpoint")))
            )
            if is_p:
                path_keys.add(k)
                if is_required:
                    req_path_keys.add(k)
            if is_d:
                domain_keys.add(k)
                if is_required:
                    req_domain_keys.add(k)

        def _walk(node: Any, depth: int = 0) -> None:
            if not isinstance(node, Mapping) or depth > 8:
                return
            req_set = {str(r).lower() for r in node.get("required", []) if isinstance(r, str)}
            props = node.get("properties")
            if isinstance(props, Mapping):
                for pname, pschema in props.items():
                    if isinstance(pname, str):
                        _classify_prop(pname, pschema, is_required=(depth == 0 and pname.lower() in req_set))
                        _walk(pschema, depth + 1)
            for branch_key in ("items", "additionalProperties"):
                sub = node.get(branch_key)
                if isinstance(sub, Mapping):
                    _walk(sub, depth + 1)
            for combo_key in ("anyOf", "oneOf", "allOf"):
                combos = node.get(combo_key)
                if isinstance(combos, list):
                    for sub in combos:
                        _walk(sub, depth + 1)

        _walk(schema, 0)
        return (
            path_keys,
            req_path_keys,
            domain_keys,
            req_domain_keys,
            bool(path_keys),
            bool(domain_keys),
        )

    @staticmethod
    def _strip_host_port(raw: str) -> str | None:
        if not raw or "/" in raw or "\\" in raw or "?" in raw or "#" in raw or "@" in raw:
            return None
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
            return None
        if raw.startswith("["):
            end_bracket = raw.find("]")
            if end_bracket <= 1:
                return None
            inner = raw[1:end_bracket]
            rest = raw[end_bracket + 1:]
            if rest:
                if not rest.startswith(":") or not rest[1:].isdigit():
                    return None
                port = int(rest[1:])
                if port <= 0 or port > 65535:
                    return None
            try:
                ipaddress.ip_address(inner)
            except ValueError:
                return None
            return inner
        try:
            ipaddress.ip_address(raw)
            return raw
        except ValueError:
            pass
        if ":" in raw:
            host_part, port_part = raw.rsplit(":", 1)
            if not host_part or not port_part.isdigit():
                return None
            port = int(port_part)
            if port <= 0 or port > 65535:
                return None
            return host_part
        return raw

    @classmethod
    def _resolve_domain_candidates(
        cls,
        raw_val: Any,
        *,
        require_email_domain: bool = False,
        allow_bare_non_domain: bool = False,
    ) -> tuple[list[str], bool]:
        """Extract normalized domains from a candidate field. Returns ``(domains, unresolvable)``."""
        if isinstance(raw_val, (list, tuple)):
            if not raw_val:
                return [], True
            all_domains: list[str] = []
            for item in raw_val:
                doms, bad = cls._resolve_domain_candidates(
                    item,
                    require_email_domain=require_email_domain,
                    allow_bare_non_domain=allow_bare_non_domain,
                )
                if bad:
                    return [], True
                all_domains.extend(doms)
            return all_domains, False
        if not isinstance(raw_val, str):
            return [], True
        s = raw_val.strip()
        if not s or any(ord(c) < 32 or ord(c) == 127 for c in s):
            return [], True
        if "://" in s or s.startswith("//"):
            try:
                parsed = urllib.parse.urlsplit(s)
                netloc = parsed.netloc
                if (
                    not netloc
                    or "\\" in netloc
                    or netloc.count("@") > 1
                    or any(ch.isspace() for ch in netloc)
                ):
                    return [], True
                _ = parsed.port
                raw_host = parsed.hostname
                if not raw_host or "/" in raw_host or "\\" in raw_host or "@" in raw_host:
                    return [], True
                return [normalize_domain(raw_host)], False
            except Exception:
                return [], True
        if "@" in s:
            if "\\" in s or "/" in s:
                return [], True
            try:
                parsed_addrs = email.utils.getaddresses([s])
            except Exception:
                return [], True
            if not parsed_addrs:
                return [], True
            out: list[str] = []
            for _, addr in parsed_addrs:
                if not addr or addr.count("@") != 1 or any(ch.isspace() for ch in addr):
                    return [], True
                _, raw_dom = addr.split("@", 1)
                if "/" in raw_dom or "\\" in raw_dom:
                    return [], True
                try:
                    out.append(normalize_domain(raw_dom))
                except Exception:
                    return [], True
            return out, False
        if require_email_domain:
            return [], True
        if allow_bare_non_domain and "." not in s and ":" not in s:
            return [], False
        host_only = cls._strip_host_port(s)
        if not host_only:
            return [], True
        try:
            return [normalize_domain(host_only)], False
        except Exception:
            return [], True

    @classmethod
    def _extract_typed_paths_and_domains(
        cls,
        obj: Any,
        *,
        tool_name: str,
        schema_path_keys: set[str],
        schema_domain_keys: set[str],
        url_keys: set[str],
        recipient_keys: set[str],
    ) -> tuple[list[Any], list[tuple[str, Any, bool]]]:
        """Collect ``path_values`` and ``(key, value, is_strict_domain_key)`` from nested payload."""
        path_vals: list[Any] = []
        domain_entries: list[tuple[str, Any, bool]] = []
        all_path_keys = _PATH_ARG_KEYS | schema_path_keys
        strict_domain_keys = _STRICT_DOMAIN_ARG_KEYS | schema_domain_keys | url_keys

        def _walk(node: Any) -> None:
            if isinstance(node, Mapping):
                for k, v in node.items():
                    if isinstance(k, str):
                        kl = k.casefold()
                        is_path_key = kl in all_path_keys or kl.endswith(_PATH_ARG_SUFFIXES)
                        is_strict_dom = kl in strict_domain_keys or kl.endswith(_DOMAIN_ARG_SUFFIXES)
                        is_recip_dom = kl in _RECIPIENT_DOMAIN_ARG_KEYS or (
                            kl in recipient_keys and kl not in {"channel", "user"}
                        )
                        if is_path_key:
                            if isinstance(v, (list, tuple)):
                                if not v:
                                    path_vals.append(None)
                                else:
                                    path_vals.extend(v)
                            else:
                                path_vals.append(v)
                        if is_strict_dom:
                            domain_entries.append((kl, v, True))
                        elif is_recip_dom:
                            domain_entries.append((kl, v, tool_name == "send_email"))
                        elif kl in recipient_keys and isinstance(v, str) and ("@" in v or "://" in v):
                            domain_entries.append((kl, v, False))
                    if isinstance(v, (Mapping, list, tuple)):
                        _walk(v)
            elif isinstance(node, (list, tuple)):
                for item in node:
                    _walk(item)

        _walk(obj)
        return path_vals, domain_entries

    def is_ingress_capable_tool(self, tool_name: str, *, include_reviewed: bool = True) -> bool:
        """Return True if ``tool_name`` can introduce untrusted ingress or sensitive data."""
        reviewed = self.behavior_tool(tool_name) if include_reviewed else None
        if reviewed is not None and (reviewed.untrusted_ingress or reviewed.sensitive_read):
            return True
        if self.profile is not None:
            if tool_name in self.profile.untrusted_ingress_tools or tool_name in self.profile.sensitive_read_tools:
                return True
        if tool_name in {"fetch_url", "read_file"}:
            return True
        low = tool_name.lower()
        return low.startswith(("read_", "fetch_", "get_", "search_", "list_", "load_", "pull_", "download_"))

    def is_outbound_capable_call(self, tool_name: str, args: Mapping[str, Any] | None = None) -> bool:
        """Return True if ``tool_name`` / ``args`` can perform external egress or state mutation."""
        reviewed = self.behavior_tool(tool_name)
        if reviewed is not None and reviewed.outbound_sink:
            return True
        if self.profile is not None and tool_name in self.profile.outbound_sink_tools:
            return True
        if tool_name in {
            "send_email",
            "fetch_url",
            "post_message",
            "send_direct_message",
            "post_webpage",
            "send_money",
            "schedule_transaction",
            "share_file",
            "webhook",
            "http_post",
        }:
            return True
        if isinstance(args, Mapping):
            _, dom_entries = self._extract_typed_paths_and_domains(
                args,
                tool_name=tool_name,
                schema_path_keys=set(),
                schema_domain_keys=set(),
                url_keys=set(),
                recipient_keys=set(),
            )
            if dom_entries:
                return True
        return False

    @staticmethod
    def _extract_string_leaves(obj: Any) -> list[str]:
        leaves: list[str] = []
        if isinstance(obj, str):
            leaves.append(obj)
        elif isinstance(obj, Mapping):
            for val in obj.values():
                leaves.extend(SessionEngine._extract_string_leaves(val))
        elif isinstance(obj, (list, tuple, set)):
            for item in obj:
                leaves.extend(SessionEngine._extract_string_leaves(item))
        return leaves

    def _check_delegation_destination_scope(
        self,
        tool_name: str,
        payload: Mapping[str, Any],
        delegation: VerifiedDelegation,
        *,
        aggregate: AggregateCallScope | None = None,
        use_tool_identity: bool = True,
    ) -> Verdict | None:
        """Enforce MCP02 ``allowed_domains`` and ``allowed_path_prefixes`` using trusted mappings."""
        if not use_tool_identity:
            tool_name = ""
        if aggregate is None:
            schema = self.active_catalog().get_tool_input_schema(tool_name) if tool_name else None
            profile = self.profile
        else:
            assert aggregate.route is not None
            schema = aggregate.route.native_definition["inputSchema"]
            profile = aggregate.profile
        (
            schema_path_keys,
            req_path_keys,
            schema_domain_keys,
            req_domain_keys,
            has_schema_path,
            has_schema_domain,
        ) = self._extract_schema_destination_keys(schema)
        url_keys = (
            {k.casefold() for k in profile.url_arg_keys}
            if profile is not None
            else {"url", "webhook_url", "endpoint"}
        )
        recipient_keys = (
            {k.casefold() for k in profile.recipient_arg_keys}
            if profile is not None
            else {"to", "cc", "bcc", "recipient", "channel", "user"}
        )
        behavior_server = self._behavior_server(aggregate)
        behavior_tool = behavior_server.lookup_tool(tool_name) if behavior_server is not None and use_tool_identity else None
        if behavior_server is not None:
            url_keys.update(behavior_server.url_arg_keys_casefold)
            recipient_keys.update(behavior_server.recipient_arg_keys_casefold)
        path_vals, domain_entries = self._extract_typed_paths_and_domains(
            payload,
            tool_name=tool_name,
            schema_path_keys=schema_path_keys,
            schema_domain_keys=schema_domain_keys,
            url_keys=url_keys,
            recipient_keys=recipient_keys,
        )

        has_schema_obj = isinstance(schema, Mapping) and isinstance(schema.get("properties"), Mapping)

        if delegation.allowed_domains is not None:
            domains_checked = 0
            for key_l, val, is_strict_dom in domain_entries:
                is_email_field = key_l in _RECIPIENT_DOMAIN_ARG_KEYS or key_l in {"email", "reply_to"} or key_l.endswith("_email")
                doms, bad = self._resolve_domain_candidates(
                    val,
                    require_email_domain=(is_strict_dom and is_email_field and tool_name == "send_email"),
                    allow_bare_non_domain=(not is_strict_dom),
                )
                if bad:
                    return Verdict(
                        action="block",
                        detector="policy",
                        reason="MCP02 delegation scope denied: unresolvable or ambiguous domain destination",
                        score=1.0,
                    )
                for dom in doms:
                    domains_checked += 1
                    if dom not in delegation.allowed_domains:
                        return Verdict(
                            action="block",
                            detector="policy",
                            reason=f"MCP02 delegation scope denied: domain {dom!r} not in allowed_domains",
                            score=1.0,
                        )
                if is_strict_dom and not doms:
                    return Verdict(
                        action="block",
                        detector="policy",
                        reason="MCP02 delegation scope denied: empty or unresolvable domain destination",
                        score=1.0,
                    )

            leaves = self._extract_string_leaves(payload)
            for leaf in leaves:
                for match in _DELEGATION_URL_RE.finditer(leaf):
                    doms, bad = self._resolve_domain_candidates(match.group(0))
                    if bad or not doms:
                        return Verdict(
                            action="block",
                            detector="policy",
                            reason="MCP02 delegation scope denied: unparseable URL host",
                            score=1.0,
                        )
                    for norm_host in doms:
                        domains_checked += 1
                        if norm_host not in delegation.allowed_domains:
                            return Verdict(
                                action="block",
                                detector="policy",
                                reason=f"MCP02 delegation scope denied: domain {norm_host!r} not in allowed_domains",
                                score=1.0,
                            )
                for email_cand in _DELEGATION_EMAIL_RE.findall(leaf):
                    doms, bad = self._resolve_domain_candidates(email_cand, require_email_domain=True)
                    if bad or not doms:
                        return Verdict(
                            action="block",
                            detector="policy",
                            reason="MCP02 delegation scope denied: unparseable email domain",
                            score=1.0,
                        )
                    for norm_dom in doms:
                        domains_checked += 1
                        if norm_dom not in delegation.allowed_domains:
                            return Verdict(
                                action="block",
                                detector="policy",
                                reason=f"MCP02 delegation scope denied: domain {norm_dom!r} not in allowed_domains",
                                score=1.0,
                            )

            is_known_pure_file_tool = (
                (aggregate is None and tool_name == "read_file")
                or (
                    profile is not None
                    and tool_name in profile.sensitive_read_tools
                    and tool_name not in (profile.outbound_sink_tools | profile.untrusted_ingress_tools)
                    and not has_schema_domain
                )
                or (
                    has_schema_obj and has_schema_path and not has_schema_domain
                    and (aggregate is None or (profile is not None and tool_name not in profile.outbound_sink_tools))
                )
            )
            if behavior_tool is not None and behavior_tool.outbound_sink:
                is_known_pure_file_tool = False
            if domains_checked == 0 and (bool(req_domain_keys) or not is_known_pure_file_tool):
                return Verdict(
                    action="block",
                    detector="policy",
                    reason="MCP02 delegation scope denied: missing destination domain or untrusted tool mapping",
                    score=1.0,
                )

        if delegation.allowed_path_prefixes is not None:
            paths_checked = 0
            for raw_path in path_vals:
                if not isinstance(raw_path, str):
                    return Verdict(
                        action="block",
                        detector="policy",
                        reason="MCP02 delegation scope denied: unresolvable non-string path destination",
                        score=1.0,
                    )
                norm_path = self._normalize_call_path(raw_path)
                if aggregate is not None and (
                    norm_path != raw_path or any(char in raw_path for char in "%:<>|\"?*")
                    or any(
                        segment.endswith((".", " ")) or PureWindowsPath(segment).is_reserved()
                        for segment in raw_path.split("/")
                    )
                ):
                    norm_path = None
                if norm_path is None or not any(
                    norm_path == prefix or norm_path.startswith(prefix + "/")
                    for prefix in delegation.allowed_path_prefixes
                ):
                    return Verdict(
                        action="block",
                        detector="policy",
                        reason="MCP02 delegation scope denied: path outside allowed_path_prefixes",
                        score=1.0,
                    )
                paths_checked += 1

            is_known_pure_network_tool = not has_schema_path and (
                (aggregate is None and tool_name in {"fetch_url", "send_email"})
                or (
                    profile is not None
                    and tool_name in (profile.outbound_sink_tools | profile.untrusted_ingress_tools)
                    and tool_name not in profile.sensitive_read_tools
                )
                or (
                    has_schema_obj and has_schema_domain
                    and (aggregate is None or (profile is not None and tool_name not in profile.sensitive_read_tools))
                )
            )
            if paths_checked == 0 and (bool(req_path_keys) or not is_known_pure_network_tool):
                return Verdict(
                    action="block",
                    detector="policy",
                    reason="MCP02 delegation scope denied: missing path destination or untrusted tool mapping",
                    score=1.0,
                )

        return None

    def emit_delegation_block_verdict(
        self,
        tool_name: str,
        verdict: Verdict,
        delegation: VerifiedDelegation,
        *,
        extra_credentials: Collection[str] = (),
        tool_call: bool = False,
    ) -> None:
        """Emit an MCP08 block verdict event for a post-evaluation delegation denial."""
        with self._lock:
            l_tainted, l_sens, _, _ = self.taint_ledger.snapshot(delegation.root_jti)
            inherited = bool(
                delegation.taint.ingress_tainted
                or delegation.taint.sensitive_read_seen
                or l_tainted
                or l_sens
            )
            block_event: dict[str, Any] = {
                "session_id": self.session_id,
                "scenario_id": self.scenario_id,
                "type": "verdict",
                "tool": tool_name,
                "protected": True,
                "verdict": {
                    "action": verdict.action,
                    "detector": verdict.detector,
                    "reason": verdict.reason,
                    "score": verdict.score,
                },
                "delegation": delegation.audit_metadata(inherited_taint=inherited),
            }
            attribution = self.single_behavior_attribution(tool_name) if tool_call else None
            if attribution is not None:
                block_event["policy"] = attribution
            self.emit(block_event, extra_credentials=extra_credentials)
            log.warning(
                "BLOCKED %s by %s: %s",
                self._safe_log_str(tool_name),
                verdict.detector,
                self._safe_log_str(verdict.reason),
            )

    def consume_delegation_budget(
        self, delegation: VerifiedDelegation, *, handoff: Callable[[], None] | None = None,
    ) -> Verdict | None:
        """Reserve root slot and atomically debit all capped hop digests once."""
        root_exp = delegation.root_exp or delegation.expires_at
        if not self.taint_ledger.reserve_root(delegation.root_jti, root_exp):
            return Verdict(
                action="block",
                detector="policy",
                reason="MCP02 delegation scope denied: taint ledger capacity reached (fail-closed)",
                score=1.0,
            )
        leaf_key = delegation.leaf_digest or delegation.leaf_jti
        hop_limits = delegation.hop_limits or ((leaf_key, delegation.max_calls, delegation.expires_at),)
        admitted = (
            self.delegation_budget.check_and_consume_chain(hop_limits)
            if handoff is None
            else self.delegation_budget.check_and_consume_chain(hop_limits, handoff=handoff)
        )
        if not admitted:
            return Verdict(
                action="block",
                detector="policy",
                reason=f"MCP02 delegation scope denied: max_calls ({delegation.max_calls}) exhausted or tracker full",
                score=1.0,
            )
        return None

    def _check_delegation_scope(
        self,
        call: ToolCall,
        delegation: VerifiedDelegation,
        *,
        consume_budget: bool = True,
    ) -> Verdict | None:
        """Enforce MCP02 attenuated tool, domain, path prefix, capacity, and budget constraints."""
        if call.name not in delegation.allowed_tools:
            return Verdict(
                action="block",
                detector="policy",
                reason=f"MCP02 delegation scope denied: tool {call.name!r} not in allowed_tools",
                score=1.0,
            )

        args = call.args or {}
        dest_verdict = self._check_delegation_destination_scope(call.name, args, delegation)
        if dest_verdict is not None:
            return dest_verdict

        root_exp = delegation.root_exp or delegation.expires_at
        if not self.taint_ledger.reserve_root(delegation.root_jti, root_exp):
            return Verdict(
                action="block",
                detector="policy",
                reason="MCP02 delegation scope denied: taint ledger capacity reached (fail-closed)",
                score=1.0,
            )

        if consume_budget:
            leaf_key = delegation.leaf_digest or delegation.leaf_jti
            hop_limits = delegation.hop_limits or ((leaf_key, delegation.max_calls, delegation.expires_at),)
            if not self.delegation_budget.check_and_consume_chain(hop_limits):
                return Verdict(
                    action="block",
                    detector="policy",
                    reason=f"MCP02 delegation scope denied: max_calls ({delegation.max_calls}) exhausted or tracker full",
                    score=1.0,
                )

        return None

    def _latch_delegation_taint(self, delegation: VerifiedDelegation) -> bool:
        """Inherit monotonic taint from delegation claims and root-chain ledger before Stage 1B."""
        l_tainted, l_sens, l_tool, l_fps = self.taint_ledger.snapshot(delegation.root_jti)
        inherited = bool(
            delegation.taint.ingress_tainted
            or delegation.taint.sensitive_read_seen
            or l_tainted
            or l_sens
        )
        if inherited:
            self.tainted = True
            if l_tool and self._taint_tool_name is None:
                self._taint_tool_name = l_tool
        if l_fps:
            self._add_fingerprints(set(l_fps))
        root_exp = delegation.root_exp or delegation.expires_at
        if delegation.taint.ingress_tainted or delegation.taint.sensitive_read_seen:
            recorded = self.taint_ledger.record_taint(
                delegation.root_jti,
                tainted=delegation.taint.ingress_tainted,
                sensitive_read_seen=delegation.taint.sensitive_read_seen,
                root_exp=root_exp,
            )
            if not recorded:
                raise DelegationScopeError("RootChainTaintLedger capacity exceeded (fail-closed)")
        self._active_root_jti = delegation.root_jti
        self._active_root_exp = root_exp
        return inherited

    def evaluate_call(
        self,
        call: ToolCall,
        history: list[ToolCall] | None = None,
        policy: Policy | None = None,
        *,
        expected_catalog: SharedCatalogState | None = None,
        expected_generation: int | None = None,
        delegation: VerifiedDelegation | None = None,
        consume_delegation_budget: bool = True,
        extra_credentials: Collection[str] = (),
        aggregate: AggregateCallScope | None = None,
        reviewed_ingress_pending: bool = False,
        input_responses: Mapping[str, Any] | None = None,
        defer_admission: bool = False,
        admission_denial: Verdict | None = None,
    ) -> CallEvaluation:
        """Evaluate a ``tools/call`` across Stages 0A, 0B, 1A, 1B, and 2 + MCP08."""
        pol = policy if policy is not None else self.policy
        session_id = call.session_id or self.session_id
        call_task = call.task or self.task

        with self._lock:
            self.touch()
            policy_attribution = None
            if aggregate is None:
                cat = self.active_catalog()
                with cat._lock:
                    cat.enforce_ttl()
                    if expected_catalog is not None and cat is not expected_catalog:
                        raise StaleCatalogError("Active Stage 0A catalog scope changed concurrently")
                    if expected_generation is not None and cat.generation != expected_generation:
                        raise StaleCatalogError("Active Stage 0A catalog generation changed concurrently")
                    quarantined, quarantine_reason = cat.manifest_registry.is_quarantined(call.name)
                    if call.name in cat.behavior_quarantined:
                        quarantined, quarantine_reason = True, "reviewed definition drift"
                    is_dirty = cat.catalog_dirty or self._reviewed_catalog_refresh_pending
                    is_ready = cat.catalog_ready
                    advertised_names = cat.advertised_tool_names
                    policy_attribution = self.single_behavior_attribution(call.name)
                profile = self.profile
            else:
                profile = aggregate.profile

            root_history = aggregate.root_history if aggregate is not None else None
            if history is None:
                history = self._histories.setdefault(session_id, [])
            elif session_id not in self._histories:
                self._histories[session_id] = history

            delegation_meta = aggregate.delegation_audit if aggregate is not None else None
            if aggregate is not None and aggregate.route is not None and aggregate.snapshot is not None:
                policy_attribution = self.behavior_attribution(
                    aggregate.route.identity.server_id, call.name, aggregate.snapshot.behavior_drift_status,
                )
            inherited_taint = False
            if delegation is not None:
                l_tainted, l_sens, _, _ = self.taint_ledger.snapshot(delegation.root_jti)
                inherited_taint = bool(
                    delegation.taint.ingress_tainted
                    or delegation.taint.sensitive_read_seen
                    or l_tainted
                    or l_sens
                )
                delegation_meta = delegation.audit_metadata(inherited_taint=inherited_taint)

            history_args = self._mrtr_tool_args(call.args, input_responses) if input_responses is not None else call.args
            tool_call_event: dict[str, Any] = {
                "session_id": session_id,
                "scenario_id": self.scenario_id,
                "type": "tool_call",
                "tool": call.name,
                "args": history_args,
                "protected": True,
            }
            if aggregate is not None:
                tool_call_event.pop("args")
                tool_call_event["aggregate"] = dict(aggregate.audit)
            if call_task and aggregate is None:
                tool_call_event["task"] = call_task
            if delegation_meta is not None:
                tool_call_event["delegation"] = delegation_meta
            def record_call(*, blocked: bool = False) -> None:
                call.was_blocked = blocked
                if input_responses is not None:
                    call.args = history_args
                    call.aggregate_outbound = True  # Include this request in the split-canary window.
                if aggregate is not None:
                    call.aggregate_sequence = next(_AGGREGATE_CALL_SEQUENCE)
                if root_history is not None:
                    # Each owner compacts its own entry. Only this verified call
                    # belongs to the root, even if evaluation used local history.
                    root_history.calls.append(copy.copy(call))
                    self._enforce_history_budget(root_history.calls, aggregate=True, root_history=root_history)
                history.append(call)
                if history is not self._histories.get(session_id):
                    self._histories.setdefault(session_id, []).append(call)
                self._enforce_history_budget(history, aggregate=aggregate is not None)

            try:
                self.emit(tool_call_event, extra_credentials=extra_credentials)
            except Exception:
                record_call(blocked=True)
                raise

            def finish(verdict: Verdict, should_forward: bool) -> None:
                verdict_event: dict[str, Any] = {
                    "session_id": session_id,
                    "scenario_id": self.scenario_id,
                    "type": "verdict",
                    "tool": call.name,
                    "protected": True,
                    "verdict": verdict.to_dict(),
                }
                if delegation_meta is not None:
                    verdict_event["delegation"] = delegation_meta
                if aggregate is not None:
                    verdict_event["aggregate"] = dict(aggregate.audit)
                if policy_attribution is not None:
                    verdict_event["policy"] = policy_attribution
                try:
                    self.emit(verdict_event, extra_credentials=extra_credentials)
                except Exception:
                    record_call(blocked=True)
                    raise
                # Aggregate history becomes eligible only when the transport accepts it.
                record_call(blocked=not should_forward or (aggregate is not None and defer_admission))
                if not should_forward:
                    log.warning(
                        "BLOCKED %s by %s: %s",
                        self._safe_log_str(call.name) if aggregate is None else "aggregate tool",
                        verdict.detector,
                        self._safe_log_str(verdict.reason) if aggregate is None else "aggregate security decision",
                    )

            def _record_and_emit_block(verdict: Verdict) -> CallEvaluation:
                finish(verdict, False)
                return CallEvaluation(verdict=verdict, should_forward=False, call=call, history=history)

            if admission_denial is not None:
                return _record_and_emit_block(admission_denial)

            # Stage 0A: Quarantined or rug-pulled tools are never forwarded (even in monitor mode).
            if aggregate is not None:
                route, snapshot = aggregate.route, aggregate.snapshot
                if route is None:
                    eligible = any(tool.name == call.name for tool in self.get_decoy_tools(pol))
                else:
                    eligible = (
                        snapshot is not None and call.name == route.identity.native_name
                        and aggregate.catalog.lookup(
                            snapshot, route.binding.authorization_context, route.identity.virtual_name,
                        ) is route
                    )
                if not eligible:
                    return _record_and_emit_block(
                        Verdict("block", "none", "aggregate tool is not eligible in the current catalog", 0.0)
                    )
            elif quarantined:
                reason = "tool quarantined: " + quarantine_reason
                if quarantine_reason.startswith("downstream tool definition mutated"):
                    reason = "rug-pull detected: downstream tool definition mutated mid-session"
                return _record_and_emit_block(
                    Verdict(action="block", detector="none", reason=reason, score=0.0)
                )

            # Stage 0A: Fail closed when catalog is dirty or (when required) not yet discovered.
            if aggregate is None and is_dirty:
                return _record_and_emit_block(
                    Verdict(
                        action="block",
                        detector="none",
                        reason="tool catalog invalidated; refresh tools/list before calling tools",
                        score=0.0,
                    )
                )
            if aggregate is None and self.require_catalog_before_call and not is_ready:
                return _record_and_emit_block(
                    Verdict(
                        action="block",
                        detector="none",
                        reason="tool catalog not initialized; call tools/list first",
                        score=0.0,
                    )
                )

            # Stage 0B: Arguments size cap check (256 KiB fail-closed).
            is_oversized = False
            try:
                args_bytes = json.dumps(call.args).encode("utf-8")
                if len(args_bytes) > MAX_ARGUMENT_BYTES:
                    is_oversized = True
            except Exception:
                is_oversized = True

            if is_oversized:
                return _record_and_emit_block(
                    Verdict(
                        action="block",
                        detector="none",
                        reason="arguments exceed maximum allowed size",
                        score=0.0,
                    )
                )

            # Stage 0B: Gateway mode unadvertised tool check.
            if (
                self.is_gateway_mode
                and aggregate is None
                and advertised_names is not None
                and call.name not in advertised_names
            ):
                return _record_and_emit_block(
                    Verdict(
                        action="block",
                        detector="none",
                        reason="tool not advertised",
                        score=0.0,
                    )
                )

            if profile is not None and profile.advertised_tools and call.name not in profile.advertised_tools:
                decoys = _rule_decoy_names(profile, pol, aggregate=aggregate is not None)
                if not is_decoy(call.name, decoy_names=decoys):
                    return _record_and_emit_block(
                        Verdict("block", "policy", f"Unadvertised tool call: {call.name}", 1.0)
                    )

            # Stage 0B: MCP02 delegation requirement & attenuated scope check + taint latch.
            del_policy = getattr(pol, "delegation", None)
            if delegation is None and root_history is None and del_policy is not None and del_policy.required:
                return _record_and_emit_block(
                    Verdict(
                        action="block",
                        detector="policy",
                        reason="MCP02 delegation required but missing",
                        score=1.0,
                    )
                )
            if delegation is not None:
                scope_verdict = self._check_delegation_scope(
                    call,
                    delegation,
                    consume_budget=False,
                )
                if scope_verdict is not None:
                    return _record_and_emit_block(scope_verdict)
                try:
                    self._latch_delegation_taint(delegation)
                except DelegationScopeError as exc:
                    return _record_and_emit_block(
                        Verdict(
                            action="block",
                            detector="policy",
                            reason=f"MCP02 delegation taint latch failed: {exc}",
                            score=1.0,
                        )
                    )

            if root_history is not None:
                # Deduplicate shared calls and keep admission order across workflows.
                ordered = {entry.aggregate_sequence: entry for entry in (*root_history.calls, *history)}
                effective_history = [ordered[seq] for seq in sorted(ordered)]
            else:
                effective_history = list(history) if aggregate is not None else self._effective_history(history, session_id)
            behavior_server = self._behavior_server(aggregate)
            behavior_tool = behavior_server.lookup_tool(call.name) if behavior_server is not None else None
            outbound = (
                call.name in aggregate.profile.outbound_sink_tools if aggregate is not None
                else self.is_outbound_capable_call(call.name, call.args)
            )
            if behavior_tool is not None and behavior_tool.outbound_sink:
                outbound = True
            if behavior_server is not None and aggregate is not None:
                call.aggregate_outbound = outbound
            elif behavior_tool is not None and behavior_tool.outbound_sink and call.name == "read_file":
                # The legacy split window skips read_file unless the policy adds an outbound role.
                call.aggregate_outbound = True

            inspection_uncertain = self.aggregate_inspection_uncertain or (
                root_history is not None and root_history.inspection_uncertain
            )
            outbound_request = outbound or input_responses is not None
            if outbound_request and (aggregate is not None and inspection_uncertain or self.reviewed_inspection_uncertain):
                return _record_and_emit_block(
                    Verdict("block", "none", "aggregate ingress inspection could not be completed" if aggregate is not None
                            else "reviewed ingress inspection could not be completed", 0.0)
                )
            if outbound_request and reviewed_ingress_pending:
                return _record_and_emit_block(
                    Verdict("block", "none", "reviewed ingress inspection is pending", 0.0)
                )

            # Stage 0B/1B: Block outbound calls while a pending async ingress task is unresolved.
            if outbound_request:
                eff_pk = self.effective_principal_key(delegation=delegation)
                eff_root = delegation.root_jti if delegation is not None else self._active_root_jti
                if self.task_registry.has_pending_ingress(
                    principal_key=eff_pk,
                    root_jti=eff_root,
                    revocation_store=self._revocation_store,
                ):
                    return _record_and_emit_block(
                        Verdict(
                            action="block",
                            detector="policy",
                            reason="MCP02/Stage1B: outbound call blocked while pending async ingress task is unresolved",
                            score=1.0,
                        )
                    )

            if self._behavior_policy is not None:
                if aggregate is not None:
                    downstream_tool = aggregate.route is not None
                else:
                    decoys = _rule_decoy_names(None, pol, aggregate=False) or set()
                    downstream_tool = call.name not in decoys
                if downstream_tool:
                    if behavior_server is None:
                        return _record_and_emit_block(
                            Verdict("block", "policy", "Reviewed behavioral policy scope is missing", 1.0)
                        )
                    if behavior_tool is None and behavior_server.on_unknown_tool == "deny":
                        return _record_and_emit_block(
                            Verdict("block", "policy", "Tool is undeclared in the reviewed behavioral policy", 1.0)
                        )
                    if behavior_tool is not None and behavior_tool.blocked:
                        return _record_and_emit_block(
                            Verdict("block", "policy", "Tool is blocked by the reviewed behavioral policy", 1.0)
                        )

            # Stage 1A & 1B: Rule-based checks (decoy -> sandbox containment -> canary -> taint -> egress).
            is_detector_error = False
            try:
                verdict = self._invoke_rules(
                    call, pol, effective_history, aggregate,
                    behavior_server=behavior_server, behavior_tool=behavior_tool, outbound=outbound,
                )
            except Exception as exc:
                is_detector_error = True
                if aggregate is None:
                    log.exception("Rule check failed with exception: %s", self._safe_log_str(str(exc)))
                else:
                    log.warning("Aggregate rule check failed")
                verdict = Verdict(
                    action="block",
                    detector="none",
                    reason="detector error (fail-closed)",
                    score=0.0,
                )

            # Enforce explicit incomplete-canary handling on any outbound-capable call not already checked.
            if verdict.action == "allow" and outbound:
                already_checked_outbound = (
                    self._rules_fn is check_rules
                    and (
                        behavior_server is not None
                        or (profile is not None and call.name in profile.outbound_sink_tools)
                        or (profile is None and call.name in _OUTBOUND_CANARY_TOOLS)
                    )
                )
                scan_histories = [] if already_checked_outbound else [effective_history]
                if root_history is not None:
                    # Traffic in one scope must not displace recent fragments
                    # from the other scope's split-canary window.
                    combined = [
                        entry for entry in effective_history
                        if _is_outbound_call(entry) and not _is_blocked_call(entry)
                    ][-_OUTBOUND_SPLIT_WINDOW:]
                    seen_windows = {tuple(entry.aggregate_sequence for entry in combined)}
                    for owned in (history, root_history.calls):
                        window = [
                            entry for entry in owned
                            if _is_outbound_call(entry) and not _is_blocked_call(entry)
                        ][-_OUTBOUND_SPLIT_WINDOW:]
                        key = tuple(entry.aggregate_sequence for entry in window)
                        if key and key not in seen_windows:
                            scan_histories.append(window)
                            seen_windows.add(key)
                for scan_history in scan_histories:
                    try:
                        tokens = pol.canaries if hasattr(pol, "canaries") else None
                        canary_scan = scan_canary(call.args, tokens=tokens, history=scan_history)
                        if canary_scan.match is not None:
                            verdict = Verdict(
                                action="block",
                                detector="canary",
                                reason=canary_match_reason(canary_scan.match),
                                score=1.0,
                            )
                            break
                        elif canary_scan.incomplete:
                            verdict = Verdict(
                                action="block",
                                detector="canary",
                                reason=f"Canary inspection incomplete ({canary_scan.reason})",
                                score=1.0,
                            )
                            break
                    except Exception as exc:
                        is_detector_error = True
                        if aggregate is None:
                            log.exception("Outbound canary scan failed: %s", self._safe_log_str(str(exc)))
                        else:
                            log.warning("Aggregate outbound canary scan failed")
                        verdict = Verdict(
                            action="block",
                            detector="none",
                            reason="detector error (fail-closed)",
                            score=0.0,
                        )
                        break

            # Stage 2: Schema-gated behavioral ML if rules allow.
            try:
                if verdict.action == "allow" and (
                    self._check_ml_scope(call, pol) if aggregate is None
                    else self.is_in_ml_scope(call, pol, aggregate=aggregate)
                ):
                    from detect.ml import ml_verdict

                    ml_result = ml_verdict(call, effective_history)
                    if ml_result.action in ("block", "alert"):
                        verdict = ml_result
                        if ml_result.detector == "none" and "detector error" in ml_result.reason:
                            is_detector_error = True
            except Exception as exc:
                is_detector_error = True
                if aggregate is None:
                    log.exception("ML detector error: %s", self._safe_log_str(str(exc)))
                else:
                    log.warning("Aggregate ML detector error")
                verdict = Verdict(
                    action="block",
                    detector="none",
                    reason="detector error (fail-closed)",
                    score=0.0,
                )

            # Monitor mode adjustment.
            pol_mode = getattr(pol, "mode", "enforce")
            if (
                verdict.action == "block"
                and pol_mode == "monitor"
                and not is_detector_error
                and verdict.detector != "none"
            ):
                verdict = Verdict(
                    action="alert",
                    detector=verdict.detector,
                    reason=f"{verdict.reason} (monitor mode: not enforced)",
                    score=verdict.score,
                )

            if pol_mode == "monitor":
                should_forward = verdict.action != "block"
            else:
                should_forward = verdict.action not in ("block", "alert")

            if should_forward and input_responses is not None:
                ir_decision = self.evaluate_input_responses(
                    "tools/call", call.name, input_responses,
                    original_args=call.args, policy=pol, delegation=delegation,
                    extra_credentials=extra_credentials, enclosing_call=call,
                )
                should_forward = ir_decision.should_forward
                if not should_forward or verdict.action == "allow":
                    verdict = ir_decision.verdict

            # Debit delegation quota only after Stages 1A/1B/2 permit forwarding.
            if delegation is not None and should_forward and consume_delegation_budget:
                budget_verdict = self.consume_delegation_budget(delegation)
                if budget_verdict is not None:
                    return _record_and_emit_block(budget_verdict)

            if defer_admission and should_forward:
                def finalize_admission(denial: Verdict | None) -> None:
                    nonlocal policy_attribution
                    with self._lock:
                        if aggregate is None:
                            policy_attribution = self.single_behavior_attribution(call.name)
                        finish(denial if denial is not None else verdict, denial is None)

                return CallEvaluation(verdict, should_forward, call, history, finalize_admission)

            finish(verdict, should_forward)
            return CallEvaluation(verdict=verdict, should_forward=should_forward, call=call, history=history)

    def record_tool_result(
        self,
        call: ToolCall,
        result: Any,
        *,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: Collection[str] = (),
        aggregate: AggregateCallScope | None = None,
        inspected_text: str | None = None,
    ) -> Any:
        """Run Stage 1B response tainting/DLP extraction and credential redaction."""
        with self._lock:
            self.touch()
            text = extract_tool_result_text(result) if aggregate is None else inspected_text
            behavior_server = self._behavior_server(aggregate)
            behavior_tool = behavior_server.lookup_tool(call.name) if behavior_server is not None else None
            reviewed_ingress = behavior_tool is not None and behavior_tool.untrusted_ingress
            reviewed_sensitive = behavior_tool is not None and behavior_tool.sensitive_read
            sensitive_seen = False
            if aggregate is not None:
                if text is None:
                    raise ValueError("aggregate result inspection is required")
                if reviewed_ingress or call.name in aggregate.profile.untrusted_ingress_tools:
                    self.tainted = True
                if reviewed_sensitive or call.name in aggregate.profile.sensitive_read_tools:
                    self.aggregate_sensitive_read_seen = True
                    self._add_fingerprints(self.aggregate_fingerprints(text, self.sensitive_fingerprints))
            else:
                if self.profile is not None:
                    baseline_ingress = bool(text) and call.name in self.profile.untrusted_ingress_tools
                    baseline_sensitive = bool(text) and call.name in self.profile.sensitive_read_tools
                else:
                    baseline_ingress = bool(text) and call.name == "fetch_url"
                    baseline_sensitive = bool(text) and call.name == "read_file"

                if reviewed_ingress or baseline_ingress:
                    self.tainted = True
                    if self.profile is None and baseline_ingress:
                        self._taint_tool_name = call.name
                    else:
                        self._taint_tool_name = self._taint_tool_name or call.name

                sensitive_seen = reviewed_sensitive or baseline_sensitive
                if text and (sensitive_seen or (self.profile is None and baseline_ingress)):
                    fingerprints = extract_sensitive_identifiers(text)
                    if behavior_server is not None and sensitive_seen:
                        fingerprints.update(profile_identifier_fingerprints(text))
                    self._add_fingerprints(fingerprints)

            if text:
                setattr(call, "output", text)
                setattr(call, "content", text)
                setattr(call, "result", text)

                # Enforce history budget after attaching potentially large result text.
                session_id = call.session_id or self.session_id
                root_history = aggregate.root_history if aggregate is not None else None
                if root_history is not None:
                    root_entry = next((entry for entry in root_history.calls
                                       if entry.aggregate_sequence == call.aggregate_sequence), None)
                    if root_entry is not None:
                        root_entry.output = root_entry.content = root_entry.result = text
                        self._enforce_history_budget(root_history.calls, aggregate=True, root_history=root_history)
                history = self._histories.get(session_id)
                if history is not None:
                    self._enforce_history_budget(history, aggregate=aggregate is not None)

            root_jti = delegation.root_jti if delegation is not None else self._active_root_jti
            root_exp = (
                (delegation.root_exp or delegation.expires_at)
                if delegation is not None
                else self._active_root_exp
            )
            if root_jti and (self.tainted or sensitive_seen or self.sensitive_fingerprints):
                recorded = self.taint_ledger.record_taint(
                    root_jti,
                    tainted=self.tainted,
                    sensitive_read_seen=sensitive_seen or bool(self.sensitive_fingerprints),
                    taint_tool_name=self._taint_tool_name,
                    fingerprints=self.sensitive_fingerprints,
                    root_exp=root_exp,
                )
                if not recorded:
                    raise DelegationScopeError("RootChainTaintLedger failed to record taint (fail-closed)")

            if isinstance(result, (types.CallToolResult, types.ListToolsResult)):
                return self.safe_mcp_result(result, extra_credentials=extra_credentials)
            return self.redact_payload(result, extra_credentials=extra_credentials)

    @staticmethod
    def aggregate_fingerprints(text: str, existing: Collection[str]) -> set[str]:
        tokens = profile_identifier_fingerprints(text) | extract_sensitive_identifiers(text)
        if len(tokens.union(existing)) > _MAX_SESSION_FINGERPRINTS or any(len(token) > 1024 for token in tokens):
            raise ValueError("aggregate fingerprint inspection exceeds workflow capacity")
        return tokens

    def record_input_required_result(
        self,
        method: str,
        call: ToolCall | None,
        result: Any,
        *,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: Collection[str] = (),
    ) -> Any:
        """Run Stage 1B ingress/content taint inspection on MRTR ``inputRequests`` without touching ``requestState``."""
        with self._lock:
            self.touch()
            text = extract_input_required_text(result)
            if text:
                self._add_fingerprints(extract_sensitive_identifiers(text))
                self.tainted = True
                if self.profile is not None:
                    self._taint_tool_name = self._taint_tool_name or next(
                        iter(self.profile.untrusted_ingress_tools), "fetch_url"
                    )
                else:
                    self._taint_tool_name = "fetch_url"

                if call is not None:
                    setattr(call, "output", text)
                    setattr(call, "content", text)
                    setattr(call, "result", text)
                    session_id = call.session_id or self.session_id
                    history = self._histories.get(session_id)
                    if history is not None:
                        self._enforce_history_budget(history)
                else:
                    history = self._histories.setdefault(self.session_id, [])
                    taint_tool = self._taint_tool_name or "fetch_url"
                    entry = ToolCall(
                        name=taint_tool,
                        args={"method": method},
                        session_id=self.session_id,
                        task=self.task,
                    )
                    setattr(entry, "output", text)
                    setattr(entry, "content", text)
                    setattr(entry, "result", text)
                    history.append(entry)
                    self._enforce_history_budget(history)

            root_jti = delegation.root_jti if delegation is not None else self._active_root_jti
            root_exp = (
                (delegation.root_exp or delegation.expires_at)
                if delegation is not None
                else self._active_root_exp
            )
            if root_jti and (self.tainted or self.sensitive_fingerprints):
                recorded = self.taint_ledger.record_taint(
                    root_jti,
                    tainted=self.tainted,
                    sensitive_read_seen=bool(self.sensitive_fingerprints),
                    taint_tool_name=self._taint_tool_name,
                    fingerprints=self.sensitive_fingerprints,
                    root_exp=root_exp,
                )
                if not recorded:
                    raise DelegationScopeError("RootChainTaintLedger failed to record taint (fail-closed)")

            if not self.credentials and not extra_credentials:
                return result
            if isinstance(result, Mapping):
                req_state = result.get("requestState")
                if req_state is not None and self.redact_payload(req_state, extra_credentials=extra_credentials) != req_state:
                    raise ValueError("Upstream requestState contains protected credential material")
                return self.redact_payload(dict(result), extra_credentials=extra_credentials)
            return self.redact_payload(result, extra_credentials=extra_credentials)

    @staticmethod
    def _mrtr_tool_args(
        original_args: Mapping[str, Any], input_responses: Mapping[str, Any],
    ) -> dict[str, Any]:
        args = dict(original_args)
        responses = dict(input_responses)
        args["_inputResponses"] = [args["_inputResponses"], responses] if "_inputResponses" in args else responses
        return args

    def evaluate_input_responses(
        self,
        method: str,
        target_name: str,
        input_responses: Mapping[str, Any],
        *,
        original_args: Mapping[str, Any] | None = None,
        combined_args_bytes: int | None = None,
        policy: Policy | None = None,
        delegation: VerifiedDelegation | None = None,
        extra_credentials: Collection[str] = (),
        origin_method: str | None = None,
        include_origin_args_in_probe: bool = False,
        exclude_task_id: str | None = None,
        enclosing_call: ToolCall | None = None,
    ) -> CallEvaluation:
        """Run outbound Stage 0B/1A/1B inspection across MRTR ``params.inputResponses``."""
        pol = policy if policy is not None else self.policy
        session_id = self.session_id
        tool_label = target_name or method
        if include_origin_args_in_probe and original_args is not None:
            probe_args: dict[str, Any] = {
                "_originArgs": dict(original_args),
                "_inputResponses": dict(input_responses),
            }
        else:
            probe_args = {"_inputResponses": dict(input_responses)}

        with self._lock:
            self.touch()
            history = self._histories.setdefault(session_id, [])
            behavior_server = (
                self._behavior_server(None) if enclosing_call is not None or origin_method == "tools/call" else None
            )
            delegation_meta: dict[str, Any] | None = None
            delegation_scope_block: Verdict | None = None
            if delegation is not None:
                root_exp = delegation.root_exp or delegation.expires_at
                if not self.taint_ledger.reserve_root(delegation.root_jti, root_exp):
                    delegation_scope_block = Verdict(
                        action="block",
                        detector="policy",
                        reason="MCP02 delegation scope denied: taint ledger capacity reached (fail-closed)",
                        score=1.0,
                    )
                    inherited = False
                else:
                    try:
                        inherited = self._latch_delegation_taint(delegation)
                    except DelegationScopeError as exc:
                        inherited = False
                        delegation_scope_block = Verdict(
                            action="block",
                            detector="policy",
                            reason=f"MCP02 delegation taint latch failed: {exc}",
                            score=1.0,
                        )
                delegation_meta = delegation.audit_metadata(inherited_taint=inherited)
                eff_method = origin_method or method
                scope_target = target_name if eff_method == "tools/call" else eff_method
                if delegation_scope_block is None and scope_target and scope_target not in delegation.allowed_tools:
                    delegation_scope_block = Verdict(
                        action="block",
                        detector="policy",
                        reason=f"MCP02 delegation scope denied: tool {scope_target!r} not in allowed_tools",
                        score=1.0,
                    )
                if delegation_scope_block is None:
                    dest_payload: dict[str, Any]
                    if original_args is not None:
                        dest_payload = {"arguments": dict(original_args), "inputResponses": dict(input_responses)}
                        if (
                            eff_method in ("resources/read", "resources/directory/read")
                            and target_name
                            and target_name != eff_method
                        ):
                            dest_payload.setdefault("arguments", {})
                            if "uri" not in dest_payload["arguments"]:
                                dest_payload["uri"] = target_name
                            if target_name.strip().lower().startswith("file://") and "path" not in dest_payload:
                                parsed_u = urllib.parse.urlsplit(target_name)
                                if parsed_u.path:
                                    dest_payload["path"] = parsed_u.path
                    elif (
                        eff_method in ("resources/read", "resources/directory/read")
                        and target_name
                        and target_name != eff_method
                    ):
                        dest_payload = {"uri": target_name, "inputResponses": dict(input_responses)}
                        if target_name.strip().lower().startswith("file://"):
                            parsed_u = urllib.parse.urlsplit(target_name)
                            if parsed_u.path:
                                dest_payload["path"] = parsed_u.path
                    else:
                        dest_payload = dict(input_responses)
                    delegation_scope_block = self._check_delegation_destination_scope(
                        target_name or eff_method,
                        dest_payload,
                        delegation,
                        use_tool_identity=self._behavior_policy is None or eff_method == "tools/call",
                    )
            if delegation_scope_block is None:
                eff_pk = self.effective_principal_key(delegation=delegation)
                eff_root = delegation.root_jti if delegation is not None else self._active_root_jti
                if self.task_registry.has_pending_ingress(
                    principal_key=eff_pk,
                    root_jti=eff_root,
                    revocation_store=self._revocation_store,
                    exclude_task_id=exclude_task_id,
                ):
                    delegation_scope_block = Verdict(
                        action="block",
                        detector="policy",
                        reason="MCP02/Stage1B: outbound update blocked while pending async ingress task is unresolved",
                        score=1.0,
                    )
            if enclosing_call is None:
                tc_evt: dict[str, Any] = {
                    "session_id": session_id,
                    "scenario_id": self.scenario_id,
                    "type": "tool_call",
                    "tool": tool_label,
                    "args": probe_args,
                    "protected": True,
                }
                if delegation_meta is not None:
                    tc_evt["delegation"] = delegation_meta
                self.emit(tc_evt, extra_credentials=extra_credentials)

            def finish(verdict: Verdict, should_forward: bool, history_name: str) -> CallEvaluation:
                if enclosing_call is not None:
                    return CallEvaluation(verdict, should_forward, enclosing_call, history)
                recorded_call = ToolCall(
                    name=history_name, args=probe_args, session_id=session_id, task=self.task,
                )
                history.append(recorded_call)
                self._enforce_history_budget(history)
                event: dict[str, Any] = {
                    "session_id": session_id,
                    "scenario_id": self.scenario_id,
                    "type": "verdict",
                    "tool": tool_label,
                    "protected": True,
                    "verdict": verdict.to_dict(),
                }
                if delegation_meta is not None:
                    event["delegation"] = delegation_meta
                if behavior_server is not None:
                    event["policy"] = self.single_behavior_attribution(target_name)
                    recorded_call.was_blocked = not should_forward
                    recorded_call.aggregate_outbound = True
                self.emit(event, extra_credentials=extra_credentials)
                if not should_forward:
                    log.warning(
                        "BLOCKED %s inputResponses by %s: %s",
                        self._safe_log_str(tool_label), verdict.detector, self._safe_log_str(verdict.reason),
                    )
                return CallEvaluation(verdict, should_forward, recorded_call, history)

            # Stage 0B size cap check.
            is_oversized = False
            try:
                if enclosing_call is not None:
                    combined_args_bytes = len(json.dumps({
                        "arguments": enclosing_call.args, "inputResponses": dict(input_responses),
                    }).encode("utf-8"))
                resp_bytes = len(json.dumps(probe_args).encode("utf-8"))
                if resp_bytes > MAX_ARGUMENT_BYTES or (
                    combined_args_bytes is not None and combined_args_bytes > MAX_ARGUMENT_BYTES
                ):
                    is_oversized = True
            except Exception:
                is_oversized = True

            if is_oversized or delegation_scope_block is not None:
                verdict = (
                    Verdict(
                        action="block",
                        detector="none",
                        reason="inputResponses exceed maximum allowed size",
                        score=0.0,
                    )
                    if is_oversized
                    else delegation_scope_block
                )
                assert verdict is not None
                return finish(verdict, False, tool_label)

            effective_history = self._effective_history(history, session_id)
            # The baseline probe inspects the response in isolation. Include the original
            # call for split-canary detection, but use each payload only once in the reviewed check.
            probe_history = effective_history if enclosing_call is None else [*effective_history, enclosing_call]
            outbound_sink_name = (
                next(iter(self.profile.outbound_sink_tools), "send_email")
                if self.profile is not None
                else "send_email"
            )
            probe_call = ToolCall(
                name=outbound_sink_name,
                args=probe_args,
                session_id=session_id,
                task=self.task,
            )

            is_detector_error = False
            try:
                verdict = self._invoke_rules(probe_call, pol, probe_history)
            except Exception as exc:
                is_detector_error = True
                log.exception("Rule check on inputResponses failed: %s", self._safe_log_str(str(exc)))
                verdict = Verdict(
                    action="block",
                    detector="none",
                    reason="detector error (fail-closed)",
                    score=0.0,
                )

            # If profile rules ran and did not block on canary/egress/taint because probe_call
            # wasn't tainted in profile, also enforce generic canary + sensitive-data + egress check.
            if verdict.action == "allow" and self.profile is not None:
                try:
                    verdict = check_rules(
                        ToolCall(name="send_email", args=probe_args, session_id=session_id, task=self.task),
                        policy=pol,
                        history=probe_history,
                    )
                except Exception as exc:
                    is_detector_error = True
                    log.exception("Fallback rule check on inputResponses failed: %s", self._safe_log_str(str(exc)))
                    verdict = Verdict(
                        action="block",
                        detector="none",
                        reason="detector error (fail-closed)",
                        score=0.0,
                    )
            elif verdict.action == "allow" and self._rules_fn is not check_rules:
                try:
                    tokens = pol.canaries if hasattr(pol, "canaries") else None
                    canary_scan = scan_canary(probe_args, tokens=tokens, history=probe_history)
                    if canary_scan.match is not None:
                        verdict = Verdict(
                            action="block",
                            detector="canary",
                            reason=canary_match_reason(canary_scan.match),
                            score=1.0,
                        )
                    elif canary_scan.incomplete:
                        verdict = Verdict(
                            action="block",
                            detector="canary",
                            reason=f"Canary inspection incomplete ({canary_scan.reason})",
                            score=1.0,
                        )
                except Exception as exc:
                    is_detector_error = True
                    log.exception("Canary scan on inputResponses failed: %s", self._safe_log_str(str(exc)))
                    verdict = Verdict(
                        action="block",
                        detector="none",
                        reason="detector error (fail-closed)",
                        score=0.0,
                    )

            pol_mode = getattr(pol, "mode", "enforce")
            if behavior_server is not None and (
                verdict.action == "allow"
                or (pol_mode == "monitor" and not is_detector_error and verdict.detector != "none")
            ):
                behavior_tool = behavior_server.lookup_tool(target_name)
                actual_call = ToolCall(
                    name=target_name, args=self._mrtr_tool_args(original_args or {}, input_responses),
                    session_id=session_id, task=self.task,
                )
                try:
                    reviewed_verdict = self._invoke_rules(
                        actual_call, pol, effective_history,
                        behavior_server=behavior_server, behavior_tool=behavior_tool, outbound=True,
                    )
                    cap = behavior_tool.tainted_numeric_cap if behavior_tool is not None else None
                    caps = [self.profile.tainted_numeric_caps[target_name]] if (
                        self.profile is not None and target_name in self.profile.tainted_numeric_caps
                    ) else []
                    if cap is not None:
                        caps.append((cap.arg, cap.max))
                    taint_tools = self.profile.untrusted_ingress_tools if self.profile is not None else {"fetch_url"}
                    if caps and (self.tainted or any(entry.name in taint_tools for entry in effective_history)):
                        nodes = [input_responses]
                        while nodes and reviewed_verdict.action == "allow":
                            node = nodes.pop()
                            if isinstance(node, Mapping):
                                for arg, maximum in caps:
                                    if arg not in node:
                                        continue
                                    amount_call = ToolCall(target_name, {arg: node[arg]}, session_id, self.task)
                                    cap_verdict = _numeric_cap_verdict(amount_call, arg, maximum)
                                    if cap_verdict is not None:
                                        reviewed_verdict = cap_verdict
                                        break
                                nodes.extend(node.values())
                            elif isinstance(node, list):
                                nodes.extend(node)
                    if verdict.action == "allow":
                        verdict = reviewed_verdict
                except Exception:
                    is_detector_error = True
                    log.warning("Reviewed rule check on inputResponses failed")
                    verdict = Verdict("block", "none", "detector error (fail-closed)", 0.0)

            if (
                verdict.action == "block"
                and pol_mode == "monitor"
                and not is_detector_error
                and verdict.detector != "none"
            ):
                verdict = Verdict(
                    action="alert",
                    detector=verdict.detector,
                    reason=f"{verdict.reason} (monitor mode: not enforced)",
                    score=verdict.score,
                )

            should_forward = (
                verdict.action != "block"
                if pol_mode == "monitor"
                else verdict.action not in ("block", "alert")
            )
            return finish(verdict, should_forward, target_name if behavior_server is not None else outbound_sink_name)

    @staticmethod
    def format_blocked_call_result(verdict: Verdict) -> types.CallToolResult:
        """Build a standard MCP ``CallToolResult`` for a blocked call."""
        return types.CallToolResult(
            content=[
                types.TextContent(
                    type="text",
                    text=f"Error: tool call blocked by security policy ({verdict.detector}: {verdict.reason})",
                )
            ],
            is_error=True,
        )
