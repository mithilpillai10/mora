"""Transport-agnostic 5-stage JSON-RPC inspection engine for Mora / TripWire."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
import json
import logging
from pathlib import Path
import sys
import threading
import time
from typing import Any, TypeVar
import urllib.parse
import uuid

import mcp.types as types

import config
from detect.rules import check_rules, extract_sensitive_identifiers
from logger import emit as emit_event
from models import ToolCall, ToolResult, Verdict
from tripwire.audit_chain import AuditChainWriter
from tripwire.downstream_env import redact_credentials, redact_diagnostics
from tripwire.policy import Policy
from tripwire.tool_integrity import ToolManifestRegistry
from tripwire.tool_profiles import ToolPolicyProfile

log = logging.getLogger("tripwire.engine")

MAX_ARGUMENT_BYTES: int = 256 * 1024  # 262,144 bytes (256 KiB)
MAX_SESSION_HISTORY_BYTES: int = 2 * 1024 * 1024  # 2 MiB cumulative raw history cap
MAX_CATALOG_TTL_S: float = 300.0  # 5 minutes upper bound on server-supplied tools/list ttlMs
_MAX_SESSION_FINGERPRINTS: int = 4096
_OUTBOUND_SPLIT_WINDOW: int = 10

_Response = TypeVar("_Response", types.ListToolsResult, types.CallToolResult)


class StaleCatalogError(RuntimeError):
    """Raised when the target Stage 0A catalog changed generation before dispatch."""


@dataclass(frozen=True)
class CallEvaluation:
    """Result of evaluating a ``tools/call`` through the 5-stage pipeline."""

    verdict: Verdict
    should_forward: bool
    call: ToolCall
    history: list[ToolCall]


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
                bounded_s = min(ttl_ms / 1000.0, MAX_CATALOG_TTL_S)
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
    ) -> None:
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
        self._ml_scope_fn = ml_scope_fn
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
        self._staged_cache_scope: str | None = None
        self._staged_generation: int | None = None
        self._staged_target_catalog: SharedCatalogState | None = None
        self.tainted: bool = False
        self._taint_tool_name: str | None = None
        self._read_file_paths: set[str] = set()
        self.sensitive_fingerprints: set[str] = set()
        self.created_at: float = time.monotonic()
        self.last_activity: float = self.created_at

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

    def emit(self, event: dict[str, Any]) -> None:
        """Emit an MCP08 schema-validated audit event with redaction."""
        if self._emit_fn is not None:
            self._emit_fn(event)
            return
        emit_event(
            event,
            audit_chain=self.audit_chain,
            credentials=self.credentials,
            events_path=self.events_path,
        )

    def redact_payload(self, payload: Any) -> Any:
        """Redact protected credentials from arbitrary JSON-compatible payloads."""
        if not self.credentials:
            return payload
        return redact_credentials(payload, self.credentials)

    def safe_mcp_result(self, result: _Response) -> _Response:
        """Keep credential echoes out of typed MCP SDK response objects."""
        if not self.credentials:
            return result
        payload = result.model_dump(mode="json", by_alias=True, exclude_none=True)
        return type(result).model_validate(redact_credentials(payload, self.credentials))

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
                        raise ValueError(
                            f"Decoy tool name collision with downstream tools: {', '.join(sorted(collisions))}"
                        )

                definitions = [tool_definition_dict(tool) for tool in tools]
                cat.manifest_registry.register_or_verify(
                    definitions, quarantine_poisoned=True, reserved_names=decoy_names
                )
                filtered: list[Any] = []
                for tool in tools:
                    name = tool.get("name") if isinstance(tool, Mapping) else getattr(tool, "name", None)
                    if not isinstance(name, str):
                        continue
                    if not cat.manifest_registry.is_quarantined(name)[0]:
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
                if cursor is None:
                    self._staged_catalog_pages = []
                    self._staged_seen_cursors.clear()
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
                    if cursor in self._staged_seen_cursors:
                        raise ValueError("Downstream tools/list repeated a pagination cursor")
                    self._staged_seen_cursors.add(cursor)

                if target_catalog.generation != self._staged_generation:
                    self._clear_pagination_staging()
                    raise ValueError("Downstream tools/list catalog invalidated mid-listing; stale page discarded")

                if next_cursor is not None:
                    if not isinstance(next_cursor, str) or not next_cursor:
                        raise ValueError("Invalid nextCursor in downstream tools/list response")
                    if next_cursor in self._staged_seen_cursors or next_cursor == cursor:
                        raise ValueError("Downstream tools/list repeated a pagination cursor")
                    filtered_page = self.register_and_filter_tools(
                        page_tools, pol, startup=startup, target_catalog=target_catalog
                    )
                    assert self._staged_catalog_pages is not None
                    self._staged_catalog_pages.extend(filtered_page)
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
                # Run full-catalog verification across all accumulated pages atomically.
                all_filtered = self.register_and_filter_tools(
                    all_tools, pol, startup=startup, target_catalog=target_catalog
                )
                filtered_final = [
                    t for t in page_tools
                    if not target_catalog.manifest_registry.is_quarantined(
                        t.get("name") if isinstance(t, Mapping) else getattr(t, "name", "")
                    )[0]
                ]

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
                target_catalog.set_caching_metadata(ttl_ms=ttl_ms, cache_scope=cache_scope)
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
        self._staged_cache_scope = None
        self._staged_generation = None
        self._staged_target_catalog = None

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

    def is_in_ml_scope(self, call: ToolCall, policy: Policy | None = None) -> bool:
        """Determine whether a tool call is within the Stage 2 ML evaluation scope."""
        pol = policy or self.policy
        if self.profile is not None and not self.profile.enable_sandbox_ml:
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

    def _invoke_rules(
        self,
        call: ToolCall,
        pol: Policy,
        history: list[ToolCall],
    ) -> Verdict:
        """Invoke rule checks while staying compatible with minimal test stubs."""
        fn = self._rules_fn
        if self.profile is not None:
            try:
                return fn(call, policy=pol, history=history, profile=self.profile)
            except TypeError:
                pass
        try:
            return fn(call, policy=pol, history=history)
        except TypeError as te:
            if "history" in str(te):
                try:
                    return fn(call, policy=pol)
                except TypeError:
                    return fn(call)
            raise

    def _check_ml_scope(self, call: ToolCall, pol: Policy) -> bool:
        fn = self._ml_scope_fn or self.is_in_ml_scope
        try:
            return bool(fn(call, pol))
        except TypeError:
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

    def _enforce_history_budget(self, history: list[ToolCall]) -> None:
        """Bound cumulative session history bytes while preserving taint and 10-call split window."""
        total = sum(self._entry_byte_size(item) for item in history)
        if total <= self.max_history_bytes:
            return

        # Pass 1: compact large result outputs on oldest entries first, keeping extracted IDs.
        for item in history:
            if total <= self.max_history_bytes:
                break
            before = self._entry_byte_size(item)
            self._compact_entry_output(item)
            after = self._entry_byte_size(item)
            total -= max(0, before - after)

        if total <= self.max_history_bytes:
            return

        # Identify indices belonging to the last 10 outbound calls for split-canary correlation (Y06).
        outbound_indices = [
            idx for idx, item in enumerate(history) if item.name != "read_file"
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
            if removed.name == "fetch_url" or (
                self.profile is not None and removed.name in self.profile.untrusted_ingress_tools
            ):
                self.tainted = True
                self._taint_tool_name = self._taint_tool_name or removed.name
            if removed.name == "read_file" and isinstance(removed.args, dict):
                p = removed.args.get("path")
                if isinstance(p, str) and p and len(self._read_file_paths) < 64:
                    self._read_file_paths.add(p)
            protected_tail = {p - 1 if p > idx else p for p in protected_tail}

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

    def evaluate_call(
        self,
        call: ToolCall,
        history: list[ToolCall] | None = None,
        policy: Policy | None = None,
        *,
        expected_catalog: SharedCatalogState | None = None,
        expected_generation: int | None = None,
    ) -> CallEvaluation:
        """Evaluate a ``tools/call`` across Stages 0A, 0B, 1A, 1B, and 2 + MCP08."""
        pol = policy if policy is not None else self.policy
        session_id = call.session_id or self.session_id
        call_task = call.task or self.task

        with self._lock:
            self.touch()
            cat = self.active_catalog()
            with cat._lock:
                cat.enforce_ttl()
                if expected_catalog is not None and cat is not expected_catalog:
                    raise StaleCatalogError("Active Stage 0A catalog scope changed concurrently")
                if expected_generation is not None and cat.generation != expected_generation:
                    raise StaleCatalogError("Active Stage 0A catalog generation changed concurrently")
                quarantined, quarantine_reason = cat.manifest_registry.is_quarantined(call.name)
                is_dirty = cat.catalog_dirty
                is_ready = cat.catalog_ready
                advertised_names = cat.advertised_tool_names

            if history is None:
                history = self._histories.setdefault(session_id, [])
            elif session_id not in self._histories:
                self._histories[session_id] = history

            tool_call_event: dict[str, Any] = {
                "session_id": session_id,
                "scenario_id": self.scenario_id,
                "type": "tool_call",
                "tool": call.name,
                "args": call.args,
                "protected": True,
            }
            if call_task:
                tool_call_event["task"] = call_task
            self.emit(tool_call_event)

            def _record_and_emit_block(verdict: Verdict) -> CallEvaluation:
                history.append(call)
                if history is not self._histories.get(session_id):
                    self._histories.setdefault(session_id, []).append(call)
                self._enforce_history_budget(history)
                self.emit({
                    "session_id": session_id,
                    "scenario_id": self.scenario_id,
                    "type": "verdict",
                    "tool": call.name,
                    "protected": True,
                    "verdict": {
                        "action": verdict.action,
                        "detector": verdict.detector,
                        "reason": verdict.reason,
                        "score": verdict.score,
                    },
                })
                log.warning(
                    "BLOCKED %s by %s: %s",
                    self._safe_log_str(call.name),
                    verdict.detector,
                    self._safe_log_str(verdict.reason),
                )
                return CallEvaluation(verdict=verdict, should_forward=False, call=call, history=history)

            # Stage 0A: Quarantined or rug-pulled tools are never forwarded (even in monitor mode).
            if quarantined:
                reason = "tool quarantined: " + quarantine_reason
                if quarantine_reason.startswith("downstream tool definition mutated"):
                    reason = "rug-pull detected: downstream tool definition mutated mid-session"
                return _record_and_emit_block(
                    Verdict(action="block", detector="none", reason=reason, score=0.0)
                )

            # Stage 0A: Fail closed when catalog is dirty or (when required) not yet discovered.
            if is_dirty:
                return _record_and_emit_block(
                    Verdict(
                        action="block",
                        detector="none",
                        reason="tool catalog invalidated; refresh tools/list before calling tools",
                        score=0.0,
                    )
                )
            if self.require_catalog_before_call and not is_ready:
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

            effective_history = self._effective_history(history, session_id)

            # Stage 1A & 1B: Rule-based checks (decoy -> sandbox containment -> canary -> taint -> egress).
            is_detector_error = False
            try:
                verdict = self._invoke_rules(call, pol, effective_history)
            except Exception as exc:
                is_detector_error = True
                log.exception("Rule check failed with exception: %s", self._safe_log_str(str(exc)))
                verdict = Verdict(
                    action="block",
                    detector="none",
                    reason="detector error (fail-closed)",
                    score=0.0,
                )

            # Stage 2: Schema-gated behavioral ML if rules allow.
            if verdict.action == "allow" and self._check_ml_scope(call, pol):
                try:
                    from detect.ml import ml_verdict

                    ml_result = ml_verdict(call, effective_history)
                    if ml_result.action in ("block", "alert"):
                        verdict = ml_result
                except Exception as exc:
                    log.warning("ML detector error: %s; allowing call", self._safe_log_str(str(exc)))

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

            # Record every attempted call in history (including blocked ones), bounded by history budget.
            history.append(call)
            if history is not self._histories.get(session_id):
                self._histories.setdefault(session_id, []).append(call)
            self._enforce_history_budget(history)

            # Emit MCP08 verdict event.
            self.emit({
                "session_id": session_id,
                "scenario_id": self.scenario_id,
                "type": "verdict",
                "tool": call.name,
                "protected": True,
                "verdict": {
                    "action": verdict.action,
                    "detector": verdict.detector,
                    "reason": verdict.reason,
                    "score": verdict.score,
                },
            })

            if pol_mode == "monitor":
                should_forward = verdict.action != "block"
            else:
                should_forward = verdict.action not in ("block", "alert")

            if not should_forward:
                log.warning(
                    "BLOCKED %s by %s: %s",
                    self._safe_log_str(call.name),
                    verdict.detector,
                    self._safe_log_str(verdict.reason),
                )

            return CallEvaluation(verdict=verdict, should_forward=should_forward, call=call, history=history)

    def record_tool_result(self, call: ToolCall, result: Any) -> Any:
        """Run Stage 1B response tainting/DLP extraction and credential redaction."""
        with self._lock:
            self.touch()
            text = extract_tool_result_text(result)
            if text:
                setattr(call, "output", text)
                setattr(call, "content", text)
                setattr(call, "result", text)

                # Track ingress taint and structured DLP tokens for Stage 1B parity.
                if self.profile is not None:
                    if call.name in self.profile.untrusted_ingress_tools:
                        self.tainted = True
                        self._taint_tool_name = self._taint_tool_name or call.name
                    if call.name in self.profile.sensitive_read_tools:
                        self._add_fingerprints(extract_sensitive_identifiers(text))
                else:
                    if call.name == "fetch_url":
                        self.tainted = True
                        self._taint_tool_name = "fetch_url"
                    if call.name in {"read_file", "fetch_url"}:
                        self._add_fingerprints(extract_sensitive_identifiers(text))

                # Enforce history budget after attaching potentially large result text.
                session_id = call.session_id or self.session_id
                history = self._histories.get(session_id)
                if history is not None:
                    self._enforce_history_budget(history)

            if isinstance(result, (types.CallToolResult, types.ListToolsResult)):
                return self.safe_mcp_result(result)
            return self.redact_payload(result)

    def record_input_required_result(
        self,
        method: str,
        call: ToolCall | None,
        result: Any,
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

            if not self.credentials:
                return result
            if isinstance(result, Mapping):
                req_state = result.get("requestState")
                if req_state is not None and self.redact_payload(req_state) != req_state:
                    raise ValueError("Upstream requestState contains protected credential material")
                return self.redact_payload(dict(result))
            return self.redact_payload(result)

    def evaluate_input_responses(
        self,
        method: str,
        target_name: str,
        input_responses: Mapping[str, Any],
        *,
        combined_args_bytes: int | None = None,
        policy: Policy | None = None,
    ) -> CallEvaluation:
        """Run outbound Stage 0B/1A/1B inspection across MRTR ``params.inputResponses``."""
        pol = policy if policy is not None else self.policy
        session_id = self.session_id
        tool_label = target_name or method
        probe_args = {"_inputResponses": dict(input_responses)}

        with self._lock:
            self.touch()
            history = self._histories.setdefault(session_id, [])
            self.emit({
                "session_id": session_id,
                "scenario_id": self.scenario_id,
                "type": "tool_call",
                "tool": tool_label,
                "args": probe_args,
                "protected": True,
            })

            # Stage 0B size cap check.
            is_oversized = False
            try:
                resp_bytes = len(json.dumps(probe_args).encode("utf-8"))
                if resp_bytes > MAX_ARGUMENT_BYTES or (
                    combined_args_bytes is not None and combined_args_bytes > MAX_ARGUMENT_BYTES
                ):
                    is_oversized = True
            except Exception:
                is_oversized = True

            if is_oversized:
                verdict = Verdict(
                    action="block",
                    detector="none",
                    reason="inputResponses exceed maximum allowed size",
                    score=0.0,
                )
                history.append(ToolCall(name=tool_label, args=probe_args, session_id=session_id, task=self.task))
                self._enforce_history_budget(history)
                self.emit({
                    "session_id": session_id,
                    "scenario_id": self.scenario_id,
                    "type": "verdict",
                    "tool": tool_label,
                    "protected": True,
                    "verdict": {
                        "action": verdict.action,
                        "detector": verdict.detector,
                        "reason": verdict.reason,
                        "score": verdict.score,
                    },
                })
                return CallEvaluation(
                    verdict=verdict,
                    should_forward=False,
                    call=history[-1],
                    history=history,
                )

            effective_history = self._effective_history(history, session_id)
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
                verdict = self._invoke_rules(probe_call, pol, effective_history)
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
                        history=effective_history,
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

            recorded_call = ToolCall(
                name=outbound_sink_name,
                args=probe_args,
                session_id=session_id,
                task=self.task,
            )
            history.append(recorded_call)
            self._enforce_history_budget(history)

            self.emit({
                "session_id": session_id,
                "scenario_id": self.scenario_id,
                "type": "verdict",
                "tool": tool_label,
                "protected": True,
                "verdict": {
                    "action": verdict.action,
                    "detector": verdict.detector,
                    "reason": verdict.reason,
                    "score": verdict.score,
                },
            })

            should_forward = (
                verdict.action != "block"
                if pol_mode == "monitor"
                else verdict.action not in ("block", "alert")
            )
            if not should_forward:
                log.warning(
                    "BLOCKED %s inputResponses by %s: %s",
                    self._safe_log_str(tool_label),
                    verdict.detector,
                    self._safe_log_str(verdict.reason),
                )
            return CallEvaluation(
                verdict=verdict,
                should_forward=should_forward,
                call=recorded_call,
                history=history,
            )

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
