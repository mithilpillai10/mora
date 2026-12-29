"""Pure behavioral policy schema, validation, digesting, generation, and compilation.

Implements the ``mora.behavior_policy`` v1 contract defined in
``docs/dev/V1_7_ARCHITECTURE.md`` sections 5-10 without side effects, runtime
transport wiring, or detector changes.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
import email.utils
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
import tomllib
from types import MappingProxyType
from typing import Any, Literal
import unicodedata

from tripwire.aggregator_trifecta import _CANONICAL_ARG_KEYS
from tripwire.audit_chain import _strict_json_loads
from tripwire.policy import Policy, read_bounded_regular_file
from tripwire.tool_identity import ToolIdentity, ToolIdentityError, ToolRouteIndex
from tripwire.tool_integrity import compute_tool_fingerprint, tool_name_key
from tripwire.tool_profiles import ToolPolicyProfile
from tripwire.trifecta_audit import analyze_tool_manifest

# ---------------------------------------------------------------------------
# Public constants and limits (§5.1, §5.7)
# ---------------------------------------------------------------------------

BEHAVIOR_POLICY_ARTIFACT_KIND = "mora.behavior_policy"
BEHAVIOR_POLICY_SCHEMA_VERSION = 1
CANDIDATE_ANALYZER_VERSION = "1.7.0"
DEFAULT_SERVER_ID = "default"

MAX_BEHAVIOR_POLICY_BYTES = 256 * 1024  # 256 KiB
MAX_NESTING_DEPTH = 16
MAX_SERVERS = 32
MAX_TOOLS_PER_SERVER = 1024
MAX_TOTAL_TOOLS = 1024
MAX_ARG_KEYS_PER_CATEGORY = 64
MAX_TAINTED_NUMERIC_CAPS_PER_SERVER = 128
MAX_ALLOWLIST_ENTRIES = 256
MAX_NUMERIC_CAP = (1 << 53) - 1  # 2^53 - 1
MAX_DIAGNOSTICS = 64
MAX_DIAGNOSTIC_RESPONSE_BYTES = 16 * 1024

MAX_SERVER_ID_LEN = 32
MAX_NATIVE_NAME_LEN = 128
MAX_ARG_KEY_LEN = 128
MAX_POLICY_ID_LEN = 64
MAX_REVIEWED_BY_LEN = 128
MAX_NOTES_LEN = 512
MAX_DOMAIN_LEN = 253
MAX_EMAIL_LOCAL_LEN = 64
MAX_EMAIL_LEN = 320
MAX_ORIGIN_LEN = 64
MAX_ANALYZER_VERSION_LEN = 64

# Diagnostic codes (§5.7)
BP001_CANDIDATE_NOT_ACTIVATABLE = "BP001_CANDIDATE_NOT_ACTIVATABLE"
BP002_DIGEST_MISMATCH = "BP002_DIGEST_MISMATCH"
BP003_UNKNOWN_KEY = "BP003_UNKNOWN_KEY"
BP004_WIDENS_EGRESS = "BP004_WIDENS_EGRESS"
BP005_SERVER_MISMATCH = "BP005_SERVER_MISMATCH"
BP006_FORBIDDEN_KEY = "BP006_FORBIDDEN_KEY"
BP007_DUPLICATE_IDENTITY = "BP007_DUPLICATE_IDENTITY"
BP008_LIMIT_EXCEEDED = "BP008_LIMIT_EXCEEDED"
BP009_INVALID_SCHEMA = "BP009_INVALID_SCHEMA"
BP010_DRIFT_CHECK_FAILED = "BP010_DRIFT_CHECK_FAILED"

ALL_DIAGNOSTIC_CODES: frozenset[str] = frozenset({
    BP001_CANDIDATE_NOT_ACTIVATABLE,
    BP002_DIGEST_MISMATCH,
    BP003_UNKNOWN_KEY,
    BP004_WIDENS_EGRESS,
    BP005_SERVER_MISMATCH,
    BP006_FORBIDDEN_KEY,
    BP007_DUPLICATE_IDENTITY,
    BP008_LIMIT_EXCEEDED,
    BP009_INVALID_SCHEMA,
    BP010_DRIFT_CHECK_FAILED,
})

VALID_STATES: frozenset[str] = frozenset({"candidate", "reviewed"})
VALID_UNKNOWN_TOOL_ACTIONS: frozenset[str] = frozenset({"deny"})
VALID_MISSING_TOOL_ACTIONS: frozenset[str] = frozenset({"warn", "fail_catalog"})
VALID_DRIFT_ACTIONS: frozenset[str] = frozenset({"quarantine", "fail_catalog"})
VALID_ROLES: frozenset[str] = frozenset({
    "untrusted_ingress",
    "sensitive_read",
    "outbound_sink",
})
VALID_REVIEW_FLAGS: frozenset[str] = frozenset({
    "execution_risk",
    "unguarded_sink",
    "mutation_review",
})
ARG_KEY_CATEGORIES: tuple[str, ...] = (
    "recipient_arg_keys",
    "url_arg_keys",
    "content_arg_keys",
)

# Forbidden operational keys (§6.3)
FORBIDDEN_KEYS: frozenset[str] = frozenset({
    "command",
    "cwd",
    "env",
    "env_names",
    "auth_token_env",
    "url",
    "root_public_key_path",
    "revocations_path",
    "events_path",
    "tokens",
})

_ROOT_KEYS: frozenset[str] = frozenset({
    "artifact_kind",
    "schema_version",
    "state",
    "policy_id",
    "source",
    "review",
    "servers",
})
_SOURCE_KEYS: frozenset[str] = frozenset({
    "origin",
    "manifest_sha256",
    "tool_count",
    "analyzer_version",
})
_REVIEW_KEYS: frozenset[str] = frozenset({
    "reviewed_by",
    "reviewed_at",
    "acknowledged_policy_digest",
    "notes",
})
_SERVER_KEYS: frozenset[str] = frozenset({
    "server_id",
    "on_unknown_tool",
    "on_missing_tool",
    "on_definition_drift",
    "recipient_arg_keys",
    "url_arg_keys",
    "content_arg_keys",
    "allowed_domains",
    "allowed_email_domains",
    "allowed_email_recipients",
    "expected_tool_digests",
    "tools",
})
_TOOL_KEYS: frozenset[str] = frozenset({
    "roles",
    "blocked",
    "tainted_numeric_caps",
    "review_flags",
})
_CAP_KEYS: frozenset[str] = frozenset({"arg", "max"})

_POLICY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_SHA256_PREF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_RFC3339_UTC_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|\+00:00)$"
)
_ORIGIN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_TOML_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_EMAIL_LOCAL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$")

_FORMAT_EXTENSIONS: dict[str, Literal["toml", "json"]] = {
    ".toml": "toml",
    ".json": "json",
}


# ---------------------------------------------------------------------------
# Diagnostics and exceptions (§5.7)
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class PolicyDiagnostic:
    """Safe, structured validation diagnostic without untrusted value echoes."""

    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        """Return a JSON-serializable representation."""
        return {"code": self.code, "path": self.path, "message": self.message}


class BehaviorPolicyError(ValueError):
    """Raised when a behavioral policy cannot be parsed, validated, or compiled."""

    def __init__(
        self,
        message: str,
        diagnostics: Sequence[PolicyDiagnostic] = (),
        *,
        truncated: bool = False,
    ) -> None:
        super().__init__(message)
        self.diagnostics: tuple[PolicyDiagnostic, ...] = tuple(diagnostics)
        self.truncated: bool = truncated


class _DiagnosticCollector:
    """Accumulate bounded, safe diagnostics."""

    def __init__(
        self,
        *,
        max_count: int = MAX_DIAGNOSTICS,
        max_bytes: int = MAX_DIAGNOSTIC_RESPONSE_BYTES,
    ) -> None:
        self._items: list[PolicyDiagnostic] = []
        self._max_count = max_count
        self._max_bytes = max_bytes
        self._used_bytes = 2  # Account for surrounding JSON brackets.
        self.truncated = False

    def add(self, code: str, path: str, message: str) -> None:
        if len(self._items) >= self._max_count:
            self.truncated = True
            return
        diag = PolicyDiagnostic(code=code, path=path, message=message)
        encoded_len = len(
            json.dumps(
                diag.to_dict(),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        ) + (1 if self._items else 0)
        if self._used_bytes + encoded_len > self._max_bytes:
            self.truncated = True
            return
        self._items.append(diag)
        self._used_bytes += encoded_len

    def __bool__(self) -> bool:
        return bool(self._items)

    def to_tuple(self) -> tuple[PolicyDiagnostic, ...]:
        return tuple(self._items)


def _raise_if_diagnostics(
    diags: _DiagnosticCollector,
    summary: str = "Behavior policy validation failed",
) -> None:
    if diags:
        raise BehaviorPolicyError(summary, diags.to_tuple(), truncated=diags.truncated)


# ---------------------------------------------------------------------------
# Pure immutable schema models (§5.1 - §5.4)
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class TaintedNumericCap:
    """Bounded integer cap enforced on tainted outbound calls."""

    arg: str
    max: int

    def to_dict(self) -> dict[str, Any]:
        return {"arg": self.arg, "max": self.max}


@dataclass(frozen=True, slots=True)
class BehaviorToolRule:
    """Immutable rule declaration for one exact native tool name."""

    roles: frozenset[str]
    blocked: bool = False
    tainted_numeric_caps: TaintedNumericCap | None = None
    review_flags: frozenset[str] = frozenset()

    def to_normalized_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "blocked": self.blocked,
            "review_flags": sorted(self.review_flags),
            "roles": sorted(self.roles),
        }
        if self.tainted_numeric_caps is not None:
            out["tainted_numeric_caps"] = self.tainted_numeric_caps.to_dict()
        return out


@dataclass(frozen=True, slots=True)
class BehaviorServerPolicy:
    """Immutable per-server behavioral policy scope."""

    server_id: str
    on_unknown_tool: str = "deny"
    on_missing_tool: str = "warn"
    on_definition_drift: str = "quarantine"
    recipient_arg_keys: tuple[str, ...] = ()
    url_arg_keys: tuple[str, ...] = ()
    content_arg_keys: tuple[str, ...] = ()
    allowed_domains: tuple[str, ...] | None = None
    allowed_email_domains: tuple[str, ...] | None = None
    allowed_email_recipients: tuple[str, ...] | None = None
    expected_tool_digests: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )
    tools: Mapping[str, BehaviorToolRule] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "expected_tool_digests",
            MappingProxyType(dict(sorted(self.expected_tool_digests.items()))),
        )
        object.__setattr__(
            self,
            "tools",
            MappingProxyType(dict(sorted(self.tools.items()))),
        )

    @property
    def unpinned_tool_count(self) -> int:
        """Number of declared tools without an ``expected_tool_digests`` pin."""
        return sum(1 for name in self.tools if name not in self.expected_tool_digests)

    def to_normalized_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "content_arg_keys": list(self.content_arg_keys),
            "expected_tool_digests": dict(self.expected_tool_digests),
            "on_definition_drift": self.on_definition_drift,
            "on_missing_tool": self.on_missing_tool,
            "on_unknown_tool": self.on_unknown_tool,
            "recipient_arg_keys": list(self.recipient_arg_keys),
            "server_id": self.server_id,
            "tools": {
                name: rule.to_normalized_dict()
                for name, rule in self.tools.items()
            },
            "url_arg_keys": list(self.url_arg_keys),
        }
        if self.allowed_domains is not None:
            out["allowed_domains"] = list(self.allowed_domains)
        if self.allowed_email_domains is not None:
            out["allowed_email_domains"] = list(self.allowed_email_domains)
        if self.allowed_email_recipients is not None:
            out["allowed_email_recipients"] = list(self.allowed_email_recipients)
        return out


@dataclass(frozen=True, slots=True)
class BehaviorPolicySource:
    """Provenance metadata for a generated candidate (or promoted reviewed) policy."""

    origin: str
    tool_count: int
    analyzer_version: str
    manifest_sha256: str | None = None

    def to_normalized_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "analyzer_version": self.analyzer_version,
            "origin": self.origin,
            "tool_count": self.tool_count,
        }
        if self.manifest_sha256 is not None:
            out["manifest_sha256"] = self.manifest_sha256
        return out


@dataclass(frozen=True, slots=True)
class BehaviorPolicyReview:
    """Self-reported human review acknowledgement metadata (not authentication)."""

    reviewed_by: str
    reviewed_at: str
    acknowledged_policy_digest: str
    notes: str | None = None

    def to_normalized_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "acknowledged_policy_digest": self.acknowledged_policy_digest,
            "reviewed_at": self.reviewed_at,
            "reviewed_by": self.reviewed_by,
        }
        if self.notes is not None:
            out["notes"] = self.notes
        return out


@dataclass(frozen=True, slots=True)
class BehaviorPolicy:
    """Validated, deeply immutable ``mora.behavior_policy`` v1 artifact."""

    artifact_kind: str
    schema_version: int
    state: Literal["candidate", "reviewed"]
    servers: tuple[BehaviorServerPolicy, ...]
    policy_id: str | None = None
    source: BehaviorPolicySource | None = None
    review: BehaviorPolicyReview | None = None
    policy_digest: str = field(init=False)
    artifact_digest: str = field(init=False)
    _servers_by_id: Mapping[str, BehaviorServerPolicy] = field(
        init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        ordered_servers = tuple(sorted(self.servers, key=lambda s: s.server_id))
        object.__setattr__(self, "servers", ordered_servers)
        object.__setattr__(
            self,
            "_servers_by_id",
            MappingProxyType({s.server_id: s for s in ordered_servers}),
        )
        rules_doc = self.to_canonical_rules_dict()
        full_doc = self.to_normalized_dict()
        object.__setattr__(self, "policy_digest", compute_digest(rules_doc))
        object.__setattr__(self, "artifact_digest", compute_digest(full_doc))

    def get_server(self, server_id: str) -> BehaviorServerPolicy | None:
        """Return the server scope for exact ``server_id``, or None."""
        if type(server_id) is not str:
            return None
        return self._servers_by_id.get(server_id)

    def unpinned_tool_counts(self) -> dict[str, int]:
        """Return per-server counts of declared tools lacking a definition pin."""
        return {s.server_id: s.unpinned_tool_count for s in self.servers}

    @property
    def total_unpinned_tools(self) -> int:
        """Return total declared tools lacking a definition pin across all servers."""
        return sum(s.unpinned_tool_count for s in self.servers)

    def to_canonical_rules_dict(self) -> dict[str, Any]:
        """Return the normalized rules-and-scope object covered by ``policy_digest``."""
        return {
            "artifact_kind": self.artifact_kind,
            "schema_version": self.schema_version,
            "servers": [s.to_normalized_dict() for s in self.servers],
        }

    def to_normalized_dict(self) -> dict[str, Any]:
        """Return the full normalized artifact object covered by ``artifact_digest``."""
        out: dict[str, Any] = {
            "artifact_kind": self.artifact_kind,
            "schema_version": self.schema_version,
            "state": self.state,
            "servers": [s.to_normalized_dict() for s in self.servers],
        }
        if self.policy_id is not None:
            out["policy_id"] = self.policy_id
        if self.source is not None:
            out["source"] = self.source.to_normalized_dict()
        if self.review is not None:
            out["review"] = self.review.to_normalized_dict()
        return out

    def to_canonical_json(self) -> str:
        """Serialize the full normalized artifact as canonical UTF-8 JSON."""
        return canonical_json(self.to_normalized_dict())

    def to_canonical_toml(self) -> str:
        """Export a deterministic, round-trippable TOML representation."""
        return export_behavior_policy_toml(self)


# ---------------------------------------------------------------------------
# Validation, drift, candidate generation, and compiled runtime models
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class DriftReport:
    """Structured catalog drift assessment for a validated behavioral policy."""

    catalog_complete: bool
    drift_status: str  # "not_checked" | "incomplete_catalog" | "clean" | "warn" | "quarantine" | "fail_catalog"
    unknown_tools: Mapping[str, tuple[str, ...]]
    missing_tools: Mapping[str, tuple[str, ...]]
    drifted_tools: Mapping[str, tuple[str, ...]]
    quarantined_tools: Mapping[str, tuple[str, ...]]
    unpinned_tools: Mapping[str, tuple[str, ...]]
    unpinned_counts: Mapping[str, int]
    warnings: tuple[str, ...]

    @property
    def total_unpinned_tools(self) -> int:
        return sum(self.unpinned_counts.values())


@dataclass(frozen=True, slots=True)
class ValidationResult:
    """Outcome of offline or contextual behavioral policy validation."""

    valid: bool
    activatable: bool
    policy: BehaviorPolicy | None
    policy_digest: str | None
    artifact_digest: str | None
    diagnostics: tuple[PolicyDiagnostic, ...]
    truncated: bool
    pending_checks: tuple[str, ...]
    unpinned_counts: Mapping[str, int]
    drift_report: DriftReport | None

    def to_dict(self) -> dict[str, Any]:
        """Return a safe, JSON-serializable validation report."""
        out: dict[str, Any] = {
            "valid": self.valid,
            "activatable": self.activatable,
            "state": self.policy.state if self.policy is not None else None,
            "policy_id": self.policy.policy_id if self.policy is not None else None,
            "policy_digest": self.policy_digest,
            "artifact_digest": self.artifact_digest,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
            "truncated": self.truncated,
            "pending_checks": list(self.pending_checks),
            "unpinned_counts": dict(self.unpinned_counts),
            "total_unpinned_tools": sum(self.unpinned_counts.values()),
        }
        if self.drift_report is not None:
            out["drift_status"] = self.drift_report.drift_status
        return out


@dataclass(frozen=True, slots=True)
class CandidateGenerationResult:
    """Deterministic candidate policy artifact plus preserved legacy audit output."""

    policy: BehaviorPolicy
    toml: str
    json_text: str
    policy_digest: str
    artifact_digest: str
    suppressed_arg_keys_count: Mapping[str, int]
    total_suppressed_arg_keys: int
    unpinned_counts: Mapping[str, int]
    total_unpinned_tools: int
    review_warnings: tuple[str, ...]
    audit_report: dict[str, Any]


@dataclass(frozen=True, slots=True)
class CompiledToolPolicy:
    """Deeply immutable compiled rule for one exact tool identity."""

    server_id: str
    native_name: str
    virtual_name: str
    roles: frozenset[str]
    untrusted_ingress: bool
    sensitive_read: bool
    outbound_sink: bool
    blocked: bool
    tainted_numeric_cap: TaintedNumericCap | None
    expected_digest: str | None
    review_flags: frozenset[str]


@dataclass(frozen=True, slots=True)
class CompiledServerPolicy:
    """Deeply immutable compiled per-server behavioral policy scope."""

    server_id: str
    on_unknown_tool: str
    on_missing_tool: str
    on_definition_drift: str
    recipient_arg_keys: frozenset[str]
    recipient_arg_keys_casefold: frozenset[str]
    url_arg_keys: frozenset[str]
    url_arg_keys_casefold: frozenset[str]
    content_arg_keys: frozenset[str]
    content_arg_keys_casefold: frozenset[str]
    allowed_domains: frozenset[str] | None
    allowed_email_domains: frozenset[str] | None
    allowed_email_recipients: frozenset[str] | None
    tools: Mapping[str, CompiledToolPolicy]
    expected_tool_digests: Mapping[str, str]
    unpinned_tool_count: int
    legacy_tainted_numeric_caps: Mapping[str, tuple[str, float]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    legacy_enable_sandbox_ml: bool | None = None
    legacy_advertised_tools: frozenset[str] = frozenset()
    legacy_decoy_tools: frozenset[str] = frozenset()

    def lookup_tool(self, native_name: str) -> CompiledToolPolicy | None:
        """O(1) exact case-sensitive native tool lookup."""
        if type(native_name) is not str:
            return None
        return self.tools.get(native_name)


@dataclass(frozen=True, slots=True)
class CompiledBehaviorPolicy:
    """Deeply immutable runtime behavioral policy shared across all transports."""

    source: Literal["reviewed_artifact", "legacy_profile", "empty_baseline"]
    policy_id: str | None
    policy_digest: str | None
    artifact_digest: str | None
    server_ids: tuple[str, ...]
    servers: Mapping[str, CompiledServerPolicy]
    by_scoped_identity: Mapping[tuple[str, str], CompiledToolPolicy]
    by_virtual_name: Mapping[str, CompiledToolPolicy]
    unpinned_tool_count: int
    operational_allowed_domains: frozenset[str] | None = None
    operational_allowed_email_domains: frozenset[str] | None = None
    drift_report: DriftReport | None = None

    @property
    def has_unpinned_tools(self) -> bool:
        return self.unpinned_tool_count > 0

    def get_server(self, server_id: str) -> CompiledServerPolicy | None:
        """O(1) exact server scope lookup."""
        if type(server_id) is not str:
            return None
        return self.servers.get(server_id)

    def lookup_tool(self, server_id: str, native_name: str) -> CompiledToolPolicy | None:
        """O(1) exact case-sensitive ``(server_id, native_name)`` lookup."""
        if type(server_id) is not str or type(native_name) is not str:
            return None
        return self.by_scoped_identity.get((server_id, native_name))

    def lookup_virtual(self, virtual_name: str) -> CompiledToolPolicy | None:
        """O(1) exact case-sensitive virtual name lookup."""
        if type(virtual_name) is not str:
            return None
        return self.by_virtual_name.get(virtual_name)

    def is_tool_blocked(self, server_id: str, native_name: str) -> bool:
        """Return True if the tool is explicitly blocked or denied as unknown."""
        server = self.get_server(server_id)
        if server is None:
            return self.source == "reviewed_artifact"
        tool = server.lookup_tool(native_name)
        if tool is None:
            return self.source == "reviewed_artifact" and server.on_unknown_tool == "deny"
        return tool.blocked

    def roles_for(self, server_id: str, native_name: str) -> frozenset[str]:
        """Return the declared roles for an exact ``(server_id, native_name)``."""
        tool = self.lookup_tool(server_id, native_name)
        return tool.roles if tool is not None else frozenset()

    def audit_attribution(
        self,
        server_id: str,
        native_name: str,
        *,
        drift_status: str = "clean",
    ) -> dict[str, Any]:
        """Return the safe MCP08 ``policy`` attribution object (§5.8)."""
        roles = sorted(self.roles_for(server_id, native_name))
        out: dict[str, Any] = {
            "source": self.source,
            "server_id": server_id,
            "tool_roles": roles,
            "drift_status": drift_status,
        }
        if self.policy_id is not None:
            out["policy_id"] = self.policy_id
        if self.policy_digest is not None:
            out["policy_digest"] = self.policy_digest
        return out

    def to_tool_policy_profile(self, server_id: str = DEFAULT_SERVER_ID) -> ToolPolicyProfile:
        """Build a detached ``ToolPolicyProfile`` view for one server scope."""
        server = self.get_server(server_id)
        if server is None:
            raise BehaviorPolicyError("Requested server scope is not present in compiled policy")
        ingress = frozenset(name for name, rule in server.tools.items() if rule.untrusted_ingress)
        sensitive = frozenset(name for name, rule in server.tools.items() if rule.sensitive_read)
        outbound = frozenset(name for name, rule in server.tools.items() if rule.outbound_sink)
        caps: dict[str, tuple[str, float]] = dict(server.legacy_tainted_numeric_caps)
        if not caps:
            for name, rule in server.tools.items():
                if rule.tainted_numeric_cap is not None:
                    caps[name] = (rule.tainted_numeric_cap.arg, float(rule.tainted_numeric_cap.max))
        advertised = (
            server.legacy_advertised_tools
            if self.source == "legacy_profile"
            else frozenset(server.tools)
        )
        return ToolPolicyProfile(
            untrusted_ingress_tools=ingress,
            sensitive_read_tools=sensitive,
            outbound_sink_tools=outbound,
            recipient_arg_keys=server.recipient_arg_keys,
            url_arg_keys=server.url_arg_keys,
            content_arg_keys=server.content_arg_keys,
            allowed_email_recipients=server.allowed_email_recipients or frozenset(),
            allowed_domains=server.allowed_domains or frozenset(),
            allowed_email_domains=server.allowed_email_domains or frozenset(),
            tainted_numeric_caps=caps,
            advertised_tools=advertised,
            decoy_tools=server.legacy_decoy_tools,
            enable_sandbox_ml=(
                bool(server.legacy_enable_sandbox_ml)
                if server.legacy_enable_sandbox_ml is not None
                else True
            ),
        )


# ---------------------------------------------------------------------------
# Canonical JSON, digesting, and TOML export helpers (§5.1)
# ---------------------------------------------------------------------------

def canonical_json(value: Any) -> str:
    """Serialize ``value`` as canonical UTF-8 JSON without BOM or trailing newline."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def compute_digest(normalized_obj: Mapping[str, Any]) -> str:
    """Compute ``sha256:<lowercase hex>`` over canonical JSON of ``normalized_obj``."""
    raw = canonical_json(normalized_obj).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _toml_escape_string(value: str) -> str:
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\r":
            out.append("\\r")
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _toml_key(key: str) -> str:
    if _TOML_BARE_KEY_RE.fullmatch(key) is not None:
        return key
    return _toml_escape_string(key)


def _toml_string_array(items: Sequence[str]) -> str:
    return "[" + ", ".join(_toml_escape_string(item) for item in items) + "]"


def export_behavior_policy_toml(policy: BehaviorPolicy) -> str:
    """Render a deterministic, round-trippable TOML representation of ``policy``."""
    lines: list[str] = [
        f"artifact_kind = {_toml_escape_string(policy.artifact_kind)}",
        f"schema_version = {policy.schema_version}",
        f"state = {_toml_escape_string(policy.state)}",
    ]
    if policy.policy_id is not None:
        lines.append(f"policy_id = {_toml_escape_string(policy.policy_id)}")

    if policy.source is not None:
        lines.append("")
        lines.append("[source]")
        lines.append(f"origin = {_toml_escape_string(policy.source.origin)}")
        if policy.source.manifest_sha256 is not None:
            lines.append(f"manifest_sha256 = {_toml_escape_string(policy.source.manifest_sha256)}")
        lines.append(f"tool_count = {policy.source.tool_count}")
        lines.append(f"analyzer_version = {_toml_escape_string(policy.source.analyzer_version)}")

    if policy.review is not None:
        lines.append("")
        lines.append("[review]")
        lines.append(f"reviewed_by = {_toml_escape_string(policy.review.reviewed_by)}")
        lines.append(f"reviewed_at = {_toml_escape_string(policy.review.reviewed_at)}")
        lines.append(
            f"acknowledged_policy_digest = {_toml_escape_string(policy.review.acknowledged_policy_digest)}"
        )
        if policy.review.notes is not None:
            lines.append(f"notes = {_toml_escape_string(policy.review.notes)}")

    for server in policy.servers:
        lines.append("")
        lines.append("[[servers]]")
        lines.append(f"server_id = {_toml_escape_string(server.server_id)}")
        lines.append(f"on_unknown_tool = {_toml_escape_string(server.on_unknown_tool)}")
        lines.append(f"on_missing_tool = {_toml_escape_string(server.on_missing_tool)}")
        lines.append(f"on_definition_drift = {_toml_escape_string(server.on_definition_drift)}")
        lines.append(f"recipient_arg_keys = {_toml_string_array(server.recipient_arg_keys)}")
        lines.append(f"url_arg_keys = {_toml_string_array(server.url_arg_keys)}")
        lines.append(f"content_arg_keys = {_toml_string_array(server.content_arg_keys)}")
        if server.allowed_domains is not None:
            lines.append(f"allowed_domains = {_toml_string_array(server.allowed_domains)}")
        if server.allowed_email_domains is not None:
            lines.append(f"allowed_email_domains = {_toml_string_array(server.allowed_email_domains)}")
        if server.allowed_email_recipients is not None:
            lines.append(f"allowed_email_recipients = {_toml_string_array(server.allowed_email_recipients)}")

        if server.expected_tool_digests:
            lines.append("")
            lines.append("[servers.expected_tool_digests]")
            for tool_name, digest in server.expected_tool_digests.items():
                lines.append(f"{_toml_key(tool_name)} = {_toml_escape_string(digest)}")

        for tool_name, rule in server.tools.items():
            lines.append("")
            lines.append(f"[servers.tools.{_toml_key(tool_name)}]")
            lines.append(f"roles = {_toml_string_array(sorted(rule.roles))}")
            if rule.blocked:
                lines.append("blocked = true")
            if rule.tainted_numeric_caps is not None:
                cap = rule.tainted_numeric_caps
                lines.append(
                    f"tainted_numeric_caps = {{ arg = {_toml_escape_string(cap.arg)}, max = {cap.max} }}"
                )
            if rule.review_flags:
                lines.append(f"review_flags = {_toml_string_array(sorted(rule.review_flags))}")

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Low-level syntax, Unicode, depth, domain, and email validators
# ---------------------------------------------------------------------------

def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _has_control_or_surrogate(text: str) -> bool:
    for ch in text:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            return True
        if ch == "\x00" or unicodedata.category(ch) == "Cc":
            return True
    return False


def _validate_unicode_scalars(root: Any, diags: _DiagnosticCollector) -> bool:
    """Iteratively reject any lone UTF-16 surrogates in keys or string values."""
    stack: list[tuple[Any, str]] = [(root, "$")]
    while stack:
        node, path = stack.pop()
        if isinstance(node, str):
            if _has_surrogate(node):
                diags.add(BP009_INVALID_SCHEMA, path, "String contains invalid Unicode scalar value")
                return False
        elif isinstance(node, dict):
            for key, value in node.items():
                if not isinstance(key, str) or _has_surrogate(key):
                    diags.add(BP009_INVALID_SCHEMA, path, "Object key contains invalid Unicode scalar value")
                    return False
                if isinstance(value, (str, dict, list)):
                    stack.append((value, path))
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                if isinstance(item, (str, dict, list)):
                    stack.append((item, f"{path}[{idx}]"))
    return True


def _check_nesting_depth(root: Any, max_depth: int, diags: _DiagnosticCollector) -> bool:
    """Iteratively enforce maximum container nesting depth."""
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            diags.add(
                BP008_LIMIT_EXCEEDED,
                "$",
                f"Artifact exceeds maximum nesting depth of {max_depth}",
            )
            return False
        if isinstance(node, dict):
            for value in node.values():
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
    return True


def _check_allowed_keys(
    table: Mapping[str, Any],
    allowed: frozenset[str],
    path: str,
    diags: _DiagnosticCollector,
) -> None:
    for key in table:
        if key in FORBIDDEN_KEYS:
            diags.add(
                BP006_FORBIDDEN_KEY,
                path,
                "Forbidden operational or credential field is not allowed in behavioral policy",
            )
        elif key not in allowed:
            diags.add(
                BP003_UNKNOWN_KEY,
                path,
                "Unknown field is not allowed in closed mora.behavior_policy schema",
            )


def _validate_rfc3339_utc(value: str) -> bool:
    match = _RFC3339_UTC_RE.fullmatch(value)
    if match is None:
        return False
    year, month, day, hour, minute, second, frac, _tz = match.groups()
    microsecond = int((frac or "").ljust(6, "0")[:6])
    try:
        dt = datetime(
            int(year), int(month), int(day),
            int(hour), int(minute), int(second),
            microsecond,
            tzinfo=timezone.utc,
        )
    except ValueError:
        return False
    return dt.utcoffset() == timezone.utc.utcoffset(dt)


def _normalize_operational_domain(raw: str) -> str | None:
    """Normalize a domain with the operational matcher semantics or return None."""
    if type(raw) is not str or not raw or len(raw) > MAX_DOMAIN_LEN:
        return None
    if _has_control_or_surrogate(raw) or any(ch.isspace() for ch in raw):
        return None
    if any(ch in raw for ch in ("*", "/", "@", "?", "#", "\\")):
        return None
    if raw.startswith(".") or raw.endswith(".") or ".." in raw:
        return None
    try:
        ip = ipaddress.ip_address(raw)
        return str(ip)
    except ValueError:
        pass
    lowered = raw.lower()
    if raw != lowered:
        return None
    try:
        ascii_host = lowered.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeDecodeError):
        return None
    if ascii_host != raw or len(ascii_host) > MAX_DOMAIN_LEN:
        return None
    labels = ascii_host.split(".")
    if any(_HOSTNAME_LABEL_RE.fullmatch(label) is None for label in labels):
        return None
    return ascii_host


def _validate_canonical_email_recipient(raw: str) -> tuple[str, str] | None:
    """Validate an exact ``local@domain`` recipient without ambiguity.

    Returns ``(recipient, canonical_domain)`` or ``None`` on error.
    """
    if type(raw) is not str or not raw or len(raw) > MAX_EMAIL_LEN:
        return None
    if _has_control_or_surrogate(raw) or any(ch.isspace() for ch in raw):
        return None
    if any(ch in raw for ch in ("*", "<", ">", ",", ";", '"', "\\")):
        return None
    if raw.count("@") != 1:
        return None
    local, domain = raw.split("@", 1)
    if not local or len(local) > MAX_EMAIL_LOCAL_LEN:
        return None
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return None
    if _EMAIL_LOCAL_RE.fullmatch(local) is None:
        return None
    norm_domain = _normalize_operational_domain(domain)
    if norm_domain is None:
        return None
    parsed = email.utils.getaddresses([raw])
    if len(parsed) != 1 or parsed[0][0] or parsed[0][1] != raw:
        return None
    return raw, norm_domain


def _validate_arg_key_list(
    raw: Any,
    path: str,
    diags: _DiagnosticCollector,
) -> tuple[str, ...]:
    if type(raw) is not list:
        diags.add(BP009_INVALID_SCHEMA, path, "Argument key list must be an array of strings")
        return ()
    if len(raw) > MAX_ARG_KEYS_PER_CATEGORY:
        diags.add(
            BP008_LIMIT_EXCEEDED,
            path,
            f"Argument key list exceeds limit of {MAX_ARG_KEYS_PER_CATEGORY} entries",
        )
        return ()
    seen_exact: set[str] = set()
    seen_casefold: set[str] = set()
    items: list[str] = []
    for idx, entry in enumerate(raw):
        item_path = f"{path}[{idx}]"
        if type(entry) is not str:
            diags.add(BP009_INVALID_SCHEMA, item_path, "Argument key must be a string")
            continue
        if not entry or len(entry) > MAX_ARG_KEY_LEN or _has_control_or_surrogate(entry) or any(ch.isspace() for ch in entry):
            diags.add(
                BP009_INVALID_SCHEMA,
                item_path,
                f"Argument key must be 1-{MAX_ARG_KEY_LEN} non-whitespace printable characters",
            )
            continue
        if "*" in entry or "?" in entry:
            diags.add(BP009_INVALID_SCHEMA, item_path, "Wildcards are not allowed in argument keys")
            continue
        if entry in seen_exact:
            diags.add(BP007_DUPLICATE_IDENTITY, item_path, "Duplicate argument key entry")
            continue
        folded = entry.casefold()
        if folded in seen_casefold:
            diags.add(
                BP007_DUPLICATE_IDENTITY,
                item_path,
                "Case-insensitive collision within argument key category",
            )
            continue
        seen_exact.add(entry)
        seen_casefold.add(folded)
        items.append(entry)
    return tuple(sorted(items))


def _validate_domain_list(
    raw: Any,
    path: str,
    diags: _DiagnosticCollector,
) -> tuple[str, ...]:
    if type(raw) is not list:
        diags.add(BP009_INVALID_SCHEMA, path, "Domain allowlist must be an array of strings")
        return ()
    if len(raw) > MAX_ALLOWLIST_ENTRIES:
        diags.add(
            BP008_LIMIT_EXCEEDED,
            path,
            f"Domain allowlist exceeds limit of {MAX_ALLOWLIST_ENTRIES} entries",
        )
        return ()
    seen: set[str] = set()
    items: list[str] = []
    for idx, entry in enumerate(raw):
        item_path = f"{path}[{idx}]"
        if type(entry) is not str:
            diags.add(BP009_INVALID_SCHEMA, item_path, "Domain entry must be a string")
            continue
        if len(entry) > MAX_DOMAIN_LEN:
            diags.add(BP008_LIMIT_EXCEEDED, item_path, f"Domain exceeds {MAX_DOMAIN_LEN} characters")
            continue
        norm = _normalize_operational_domain(entry)
        if norm is None:
            diags.add(
                BP009_INVALID_SCHEMA,
                item_path,
                "Domain must be a canonical lowercase hostname or IP literal without wildcards",
            )
            continue
        if norm in seen:
            diags.add(BP007_DUPLICATE_IDENTITY, item_path, "Duplicate domain entry")
            continue
        seen.add(norm)
        items.append(norm)
    return tuple(sorted(items))


def _validate_email_recipient_list(
    raw: Any,
    path: str,
    diags: _DiagnosticCollector,
) -> tuple[str, ...]:
    if type(raw) is not list:
        diags.add(BP009_INVALID_SCHEMA, path, "Recipient allowlist must be an array of strings")
        return ()
    if len(raw) > MAX_ALLOWLIST_ENTRIES:
        diags.add(
            BP008_LIMIT_EXCEEDED,
            path,
            f"Recipient allowlist exceeds limit of {MAX_ALLOWLIST_ENTRIES} entries",
        )
        return ()
    seen_fold: set[str] = set()
    items: list[str] = []
    for idx, entry in enumerate(raw):
        item_path = f"{path}[{idx}]"
        if type(entry) is not str:
            diags.add(BP009_INVALID_SCHEMA, item_path, "Recipient entry must be a string")
            continue
        if len(entry) > MAX_EMAIL_LEN:
            diags.add(BP008_LIMIT_EXCEEDED, item_path, f"Recipient exceeds {MAX_EMAIL_LEN} characters")
            continue
        validated = _validate_canonical_email_recipient(entry)
        if validated is None:
            diags.add(
                BP009_INVALID_SCHEMA,
                item_path,
                "Recipient must be an exact canonical email address without display names or wildcards",
            )
            continue
        addr, _domain = validated
        folded = addr.casefold()
        if folded in seen_fold:
            diags.add(BP007_DUPLICATE_IDENTITY, item_path, "Duplicate recipient entry")
            continue
        seen_fold.add(folded)
        items.append(addr)
    return tuple(sorted(items))


def _validate_enum_string_set(
    raw: Any,
    allowed: frozenset[str],
    path: str,
    label: str,
    diags: _DiagnosticCollector,
) -> frozenset[str]:
    if type(raw) is not list:
        diags.add(BP009_INVALID_SCHEMA, path, f"{label} must be an array of strings")
        return frozenset()
    seen: set[str] = set()
    for idx, entry in enumerate(raw):
        item_path = f"{path}[{idx}]"
        if type(entry) is not str:
            diags.add(BP009_INVALID_SCHEMA, item_path, f"{label} entry must be a string")
            continue
        if entry not in allowed:
            diags.add(BP009_INVALID_SCHEMA, item_path, f"Unsupported {label} value")
            continue
        if entry in seen:
            diags.add(BP007_DUPLICATE_IDENTITY, item_path, f"Duplicate {label} entry")
            continue
        seen.add(entry)
    return frozenset(seen)


# ---------------------------------------------------------------------------
# Strict parsing and AST validation (§5.1 - §5.5, §5.7)
# ---------------------------------------------------------------------------

def _detect_format(path: Path, fmt: Literal["toml", "json"] | None) -> Literal["toml", "json"]:
    if fmt is not None:
        if fmt not in ("toml", "json"):
            raise BehaviorPolicyError(
                "Unsupported behavioral policy format",
                (PolicyDiagnostic(BP009_INVALID_SCHEMA, "$", "Format must be 'toml' or 'json'"),),
            )
        return fmt
    ext = path.suffix.lower()
    if ext in _FORMAT_EXTENSIONS:
        return _FORMAT_EXTENSIONS[ext]
    return "toml"


def _parse_raw_bytes(
    raw_bytes: bytes,
    fmt: Literal["toml", "json"],
    diags: _DiagnosticCollector,
) -> dict[str, Any] | None:
    if not isinstance(raw_bytes, (bytes, bytearray)):
        diags.add(BP009_INVALID_SCHEMA, "$", "Behavioral policy input must be UTF-8 bytes")
        return None
    data_bytes = bytes(raw_bytes)
    if len(data_bytes) > MAX_BEHAVIOR_POLICY_BYTES:
        diags.add(
            BP008_LIMIT_EXCEEDED,
            "$",
            f"Behavioral policy exceeds maximum allowed size of {MAX_BEHAVIOR_POLICY_BYTES} bytes",
        )
        return None
    if fmt == "json":
        try:
            parsed = _strict_json_loads(data_bytes, max_bytes=MAX_BEHAVIOR_POLICY_BYTES)
        except UnicodeDecodeError:
            diags.add(BP009_INVALID_SCHEMA, "$", "Behavioral policy JSON must be valid UTF-8")
            return None
        except ValueError as exc:
            text = str(exc).lower()
            if "depth" in text or "limit" in text or "nesting" in text:
                diags.add(BP008_LIMIT_EXCEEDED, "$", "Behavioral policy JSON exceeds parser limit")
            else:
                diags.add(BP009_INVALID_SCHEMA, "$", "Behavioral policy contains invalid or ambiguous JSON")
            return None
    elif fmt == "toml":
        if data_bytes.startswith(b"\xef\xbb\xbf"):
            diags.add(BP009_INVALID_SCHEMA, "$", "Behavioral policy TOML must not contain a UTF-8 BOM")
            return None
        try:
            raw_text = data_bytes.decode("utf-8")
        except UnicodeDecodeError:
            diags.add(BP009_INVALID_SCHEMA, "$", "Behavioral policy TOML must be valid UTF-8")
            return None
        try:
            parsed = tomllib.loads(raw_text)
        except RecursionError:
            diags.add(BP008_LIMIT_EXCEEDED, "$", "Behavioral policy TOML exceeds nesting limit")
            return None
        except (tomllib.TOMLDecodeError, ValueError):
            diags.add(BP009_INVALID_SCHEMA, "$", "Behavioral policy contains invalid or duplicate-key TOML")
            return None
    else:
        diags.add(BP009_INVALID_SCHEMA, "$", "Format must be 'toml' or 'json'")
        return None

    if type(parsed) is not dict:
        diags.add(BP009_INVALID_SCHEMA, "$", "Behavioral policy root must be an object/table")
        return None
    if not _check_nesting_depth(parsed, MAX_NESTING_DEPTH, diags):
        return None
    if not _validate_unicode_scalars(parsed, diags):
        return None
    return parsed


def _validate_source_fields(
    raw: Mapping[str, Any],
    diags: _DiagnosticCollector,
) -> BehaviorPolicySource | None:
    """Validate provenance fields shared by schema parsing and candidate generation."""
    origin: str | None = None
    if "origin" not in raw:
        diags.add(BP009_INVALID_SCHEMA, "$.source.origin", "source.origin is required")
    elif type(raw["origin"]) is not str or _ORIGIN_RE.fullmatch(raw["origin"]) is None:
        diags.add(BP009_INVALID_SCHEMA, "$.source.origin", "source.origin must be a valid bounded identifier")
    else:
        origin = raw["origin"]

    analyzer_version: str | None = None
    if "analyzer_version" not in raw:
        diags.add(BP009_INVALID_SCHEMA, "$.source.analyzer_version", "source.analyzer_version is required")
    else:
        val = raw["analyzer_version"]
        if (
            type(val) is not str
            or not val
            or len(val) > MAX_ANALYZER_VERSION_LEN
            or _has_control_or_surrogate(val)
        ):
            diags.add(
                BP009_INVALID_SCHEMA,
                "$.source.analyzer_version",
                "source.analyzer_version must be a non-empty bounded printable string",
            )
        else:
            analyzer_version = val

    tool_count: int | None = None
    if "tool_count" not in raw:
        diags.add(BP009_INVALID_SCHEMA, "$.source.tool_count", "source.tool_count is required")
    else:
        val = raw["tool_count"]
        if type(val) is not int or val < 0:
            diags.add(
                BP009_INVALID_SCHEMA,
                "$.source.tool_count",
                "source.tool_count must be a nonnegative integer",
            )
        elif val > MAX_TOTAL_TOOLS:
            diags.add(
                BP008_LIMIT_EXCEEDED,
                "$.source.tool_count",
                f"source.tool_count exceeds maximum of {MAX_TOTAL_TOOLS}",
            )
        else:
            tool_count = val

    manifest_sha256: str | None = None
    if "manifest_sha256" in raw:
        val = raw["manifest_sha256"]
        if type(val) is not str or _SHA256_PREF_RE.fullmatch(val) is None:
            diags.add(
                BP009_INVALID_SCHEMA,
                "$.source.manifest_sha256",
                "source.manifest_sha256 must match sha256:<64 lowercase hex>",
            )
        else:
            manifest_sha256 = val

    if origin is None or analyzer_version is None or tool_count is None:
        return None
    return BehaviorPolicySource(
        origin=origin,
        tool_count=tool_count,
        analyzer_version=analyzer_version,
        manifest_sha256=manifest_sha256,
    )


def _parse_source(raw: Any, diags: _DiagnosticCollector) -> BehaviorPolicySource | None:
    if type(raw) is not dict:
        diags.add(BP009_INVALID_SCHEMA, "$.source", "source must be a table/object")
        return None
    _check_allowed_keys(raw, _SOURCE_KEYS, "$.source", diags)
    return _validate_source_fields(raw, diags)


def _parse_review(raw: Any, diags: _DiagnosticCollector) -> BehaviorPolicyReview | None:
    if type(raw) is not dict:
        diags.add(BP009_INVALID_SCHEMA, "$.review", "review must be a table/object")
        return None
    _check_allowed_keys(raw, _REVIEW_KEYS, "$.review", diags)

    reviewed_by: str | None = None
    if "reviewed_by" not in raw:
        diags.add(BP009_INVALID_SCHEMA, "$.review.reviewed_by", "review.reviewed_by is required")
    else:
        val = raw["reviewed_by"]
        if (
            type(val) is not str
            or not val.strip()
            or len(val) > MAX_REVIEWED_BY_LEN
            or _has_control_or_surrogate(val)
        ):
            diags.add(
                BP009_INVALID_SCHEMA,
                "$.review.reviewed_by",
                f"review.reviewed_by must be 1-{MAX_REVIEWED_BY_LEN} printable characters",
            )
        else:
            reviewed_by = val

    reviewed_at: str | None = None
    if "reviewed_at" not in raw:
        diags.add(BP009_INVALID_SCHEMA, "$.review.reviewed_at", "review.reviewed_at is required")
    else:
        val = raw["reviewed_at"]
        if type(val) is not str or not _validate_rfc3339_utc(val):
            diags.add(
                BP009_INVALID_SCHEMA,
                "$.review.reviewed_at",
                "review.reviewed_at must be a valid RFC 3339 UTC timestamp string",
            )
        else:
            reviewed_at = val

    acknowledged: str | None = None
    if "acknowledged_policy_digest" not in raw:
        diags.add(
            BP009_INVALID_SCHEMA,
            "$.review.acknowledged_policy_digest",
            "review.acknowledged_policy_digest is required",
        )
    else:
        val = raw["acknowledged_policy_digest"]
        if type(val) is not str or _SHA256_PREF_RE.fullmatch(val) is None:
            diags.add(
                BP009_INVALID_SCHEMA,
                "$.review.acknowledged_policy_digest",
                "review.acknowledged_policy_digest must match sha256:<64 lowercase hex>",
            )
        else:
            acknowledged = val

    notes: str | None = None
    if "notes" in raw:
        val = raw["notes"]
        if type(val) is not str:
            diags.add(BP009_INVALID_SCHEMA, "$.review.notes", "review.notes must be a string")
        elif len(val) > MAX_NOTES_LEN:
            diags.add(
                BP008_LIMIT_EXCEEDED,
                "$.review.notes",
                f"review.notes exceeds {MAX_NOTES_LEN} characters",
            )
        elif _has_control_or_surrogate(val):
            diags.add(
                BP009_INVALID_SCHEMA,
                "$.review.notes",
                "review.notes must contain only printable characters without control codes",
            )
        else:
            notes = val

    if reviewed_by is None or reviewed_at is None or acknowledged is None:
        return None
    return BehaviorPolicyReview(
        reviewed_by=reviewed_by,
        reviewed_at=reviewed_at,
        acknowledged_policy_digest=acknowledged,
        notes=notes,
    )


def _parse_server(
    raw: Any,
    server_idx: int,
    diags: _DiagnosticCollector,
) -> tuple[BehaviorServerPolicy | None, int]:
    base_path = f"$.servers[{server_idx}]"
    if type(raw) is not dict:
        diags.add(BP009_INVALID_SCHEMA, base_path, "Server entry must be a table/object")
        return None, 0
    _check_allowed_keys(raw, _SERVER_KEYS, base_path, diags)

    server_id: str | None = None
    if "server_id" not in raw:
        diags.add(BP009_INVALID_SCHEMA, f"{base_path}.server_id", "server_id is required")
    else:
        raw_sid = raw["server_id"]
        if type(raw_sid) is not str:
            diags.add(BP009_INVALID_SCHEMA, f"{base_path}.server_id", "server_id must be a string")
        else:
            try:
                ToolIdentity(raw_sid, "a")
            except ToolIdentityError:
                diags.add(
                    BP009_INVALID_SCHEMA,
                    f"{base_path}.server_id",
                    "server_id must match [a-z][a-z0-9-]{0,31}",
                )
            else:
                server_id = raw_sid

    on_unknown_tool = "deny"
    if "on_unknown_tool" in raw:
        val = raw["on_unknown_tool"]
        if type(val) is not str:
            diags.add(BP009_INVALID_SCHEMA, f"{base_path}.on_unknown_tool", "on_unknown_tool must be a string")
        elif val == "restrict":
            diags.add(
                BP009_INVALID_SCHEMA,
                f"{base_path}.on_unknown_tool",
                "on_unknown_tool 'restrict' is deferred and unsupported in v1",
            )
        elif val not in VALID_UNKNOWN_TOOL_ACTIONS:
            diags.add(BP009_INVALID_SCHEMA, f"{base_path}.on_unknown_tool", "on_unknown_tool must be 'deny'")
        else:
            on_unknown_tool = val

    on_missing_tool = "warn"
    if "on_missing_tool" in raw:
        val = raw["on_missing_tool"]
        if type(val) is not str or val not in VALID_MISSING_TOOL_ACTIONS:
            diags.add(
                BP009_INVALID_SCHEMA,
                f"{base_path}.on_missing_tool",
                "on_missing_tool must be 'warn' or 'fail_catalog'",
            )
        else:
            on_missing_tool = val

    on_definition_drift = "quarantine"
    if "on_definition_drift" in raw:
        val = raw["on_definition_drift"]
        if type(val) is not str or val not in VALID_DRIFT_ACTIONS:
            diags.add(
                BP009_INVALID_SCHEMA,
                f"{base_path}.on_definition_drift",
                "on_definition_drift must be 'quarantine' or 'fail_catalog'",
            )
        else:
            on_definition_drift = val

    recipient_arg_keys = (
        _validate_arg_key_list(raw["recipient_arg_keys"], f"{base_path}.recipient_arg_keys", diags)
        if "recipient_arg_keys" in raw
        else ()
    )
    url_arg_keys = (
        _validate_arg_key_list(raw["url_arg_keys"], f"{base_path}.url_arg_keys", diags)
        if "url_arg_keys" in raw
        else ()
    )
    content_arg_keys = (
        _validate_arg_key_list(raw["content_arg_keys"], f"{base_path}.content_arg_keys", diags)
        if "content_arg_keys" in raw
        else ()
    )

    allowed_domains: tuple[str, ...] | None = None
    if "allowed_domains" in raw:
        allowed_domains = _validate_domain_list(raw["allowed_domains"], f"{base_path}.allowed_domains", diags)

    allowed_email_domains: tuple[str, ...] | None = None
    if "allowed_email_domains" in raw:
        allowed_email_domains = _validate_domain_list(
            raw["allowed_email_domains"], f"{base_path}.allowed_email_domains", diags
        )

    allowed_email_recipients: tuple[str, ...] | None = None
    if "allowed_email_recipients" in raw:
        allowed_email_recipients = _validate_email_recipient_list(
            raw["allowed_email_recipients"], f"{base_path}.allowed_email_recipients", diags
        )

    # Parse tools table
    tools_out: dict[str, BehaviorToolRule] = {}
    cap_count = 0
    raw_tools = raw.get("tools", {})
    if "tools" in raw and type(raw_tools) is not dict:
        diags.add(BP009_INVALID_SCHEMA, f"{base_path}.tools", "tools must be a table/object")
        raw_tools = {}
    if len(raw_tools) > MAX_TOOLS_PER_SERVER:
        diags.add(
            BP008_LIMIT_EXCEEDED,
            f"{base_path}.tools",
            f"Server exceeds maximum of {MAX_TOOLS_PER_SERVER} tools",
        )
    else:
        seen_norm_keys: set[str] = set()
        for tool_idx, (native_name, raw_rule) in enumerate(raw_tools.items()):
            tool_path = f"{base_path}.tools[{tool_idx}]"
            if type(native_name) is not str:
                diags.add(BP009_INVALID_SCHEMA, tool_path, "Tool name must be a string")
                continue
            if "*" in native_name or "?" in native_name:
                diags.add(BP009_INVALID_SCHEMA, tool_path, "Wildcards are not allowed in tool names")
                continue
            if server_id is not None:
                try:
                    ToolIdentity(server_id, native_name)
                except ToolIdentityError:
                    diags.add(
                        BP009_INVALID_SCHEMA,
                        tool_path,
                        "Tool name must match native grammar and 128-character virtual limit",
                    )
                    continue
            norm_key = tool_name_key(native_name)
            if norm_key in seen_norm_keys:
                diags.add(
                    BP007_DUPLICATE_IDENTITY,
                    tool_path,
                    "Normalized tool name collision within server scope",
                )
                continue
            seen_norm_keys.add(norm_key)

            if type(raw_rule) is not dict:
                diags.add(BP009_INVALID_SCHEMA, tool_path, "Tool rule must be a table/object")
                continue
            _check_allowed_keys(raw_rule, _TOOL_KEYS, tool_path, diags)

            if "roles" not in raw_rule:
                diags.add(BP009_INVALID_SCHEMA, f"{tool_path}.roles", "tool roles array is required")
                roles: frozenset[str] = frozenset()
            else:
                roles = _validate_enum_string_set(
                    raw_rule["roles"], VALID_ROLES, f"{tool_path}.roles", "role", diags
                )

            blocked = False
            if "blocked" in raw_rule:
                val = raw_rule["blocked"]
                if type(val) is not bool:
                    diags.add(BP009_INVALID_SCHEMA, f"{tool_path}.blocked", "blocked must be a boolean")
                else:
                    blocked = val

            cap: TaintedNumericCap | None = None
            if "tainted_numeric_caps" in raw_rule:
                cap_count += 1
                if cap_count > MAX_TAINTED_NUMERIC_CAPS_PER_SERVER:
                    diags.add(
                        BP008_LIMIT_EXCEEDED,
                        f"{tool_path}.tainted_numeric_caps",
                        f"Server exceeds maximum of {MAX_TAINTED_NUMERIC_CAPS_PER_SERVER} tainted numeric caps",
                    )
                else:
                    raw_cap = raw_rule["tainted_numeric_caps"]
                    cap_path = f"{tool_path}.tainted_numeric_caps"
                    if type(raw_cap) is not dict:
                        diags.add(BP009_INVALID_SCHEMA, cap_path, "tainted_numeric_caps must be a table/object")
                    else:
                        _check_allowed_keys(raw_cap, _CAP_KEYS, cap_path, diags)
                        arg_name: str | None = None
                        if "arg" not in raw_cap:
                            diags.add(BP009_INVALID_SCHEMA, f"{cap_path}.arg", "cap arg is required")
                        else:
                            aval = raw_cap["arg"]
                            if (
                                type(aval) is not str
                                or not aval
                                or len(aval) > MAX_ARG_KEY_LEN
                                or _has_control_or_surrogate(aval)
                                or any(ch.isspace() for ch in aval)
                            ):
                                diags.add(
                                    BP009_INVALID_SCHEMA,
                                    f"{cap_path}.arg",
                                    f"cap arg must be 1-{MAX_ARG_KEY_LEN} non-whitespace printable characters",
                                )
                            else:
                                arg_name = aval
                        max_val: int | None = None
                        if "max" not in raw_cap:
                            diags.add(BP009_INVALID_SCHEMA, f"{cap_path}.max", "cap max is required")
                        else:
                            mval = raw_cap["max"]
                            if type(mval) is not int or mval < 0 or mval > MAX_NUMERIC_CAP:
                                diags.add(
                                    BP009_INVALID_SCHEMA,
                                    f"{cap_path}.max",
                                    "cap max must be an integer between 0 and 2^53-1",
                                )
                            else:
                                max_val = mval
                        if arg_name is not None and max_val is not None:
                            cap = TaintedNumericCap(arg=arg_name, max=max_val)

            review_flags: frozenset[str] = frozenset()
            if "review_flags" in raw_rule:
                review_flags = _validate_enum_string_set(
                    raw_rule["review_flags"],
                    VALID_REVIEW_FLAGS,
                    f"{tool_path}.review_flags",
                    "review_flag",
                    diags,
                )

            tools_out[native_name] = BehaviorToolRule(
                roles=roles,
                blocked=blocked,
                tainted_numeric_caps=cap,
                review_flags=review_flags,
            )

    # Parse expected_tool_digests
    digests_out: dict[str, str] = {}
    if "expected_tool_digests" in raw:
        raw_digests = raw["expected_tool_digests"]
        if type(raw_digests) is not dict:
            diags.add(
                BP009_INVALID_SCHEMA,
                f"{base_path}.expected_tool_digests",
                "expected_tool_digests must be a table/object",
            )
        elif len(raw_digests) > MAX_TOOLS_PER_SERVER:
            diags.add(
                BP008_LIMIT_EXCEEDED,
                f"{base_path}.expected_tool_digests",
                f"expected_tool_digests exceeds maximum of {MAX_TOOLS_PER_SERVER} entries",
            )
        else:
            for d_idx, (tool_name, digest_val) in enumerate(raw_digests.items()):
                d_path = f"{base_path}.expected_tool_digests[{d_idx}]"
                if type(tool_name) is not str:
                    diags.add(BP009_INVALID_SCHEMA, d_path, "Digest tool key must be a string")
                    continue
                if tool_name not in tools_out:
                    diags.add(
                        BP009_INVALID_SCHEMA,
                        d_path,
                        "expected_tool_digests entries must reference declared tools",
                    )
                    continue
                if type(digest_val) is not str or _SHA256_PREF_RE.fullmatch(digest_val) is None:
                    diags.add(
                        BP009_INVALID_SCHEMA,
                        d_path,
                        "Expected tool digest must match sha256:<64 lowercase hex>",
                    )
                    continue
                digests_out[tool_name] = digest_val

    if server_id is None:
        return None, len(tools_out)

    return (
        BehaviorServerPolicy(
            server_id=server_id,
            on_unknown_tool=on_unknown_tool,
            on_missing_tool=on_missing_tool,
            on_definition_drift=on_definition_drift,
            recipient_arg_keys=recipient_arg_keys,
            url_arg_keys=url_arg_keys,
            content_arg_keys=content_arg_keys,
            allowed_domains=allowed_domains,
            allowed_email_domains=allowed_email_domains,
            allowed_email_recipients=allowed_email_recipients,
            expected_tool_digests=digests_out,
            tools=tools_out,
        ),
        len(tools_out),
    )


def _parse_policy_dict(
    data: dict[str, Any],
    diags: _DiagnosticCollector,
    *,
    allow_source_free_draft: bool = False,
) -> BehaviorPolicy | None:
    _check_allowed_keys(data, _ROOT_KEYS, "$", diags)

    artifact_kind: str | None = None
    if "artifact_kind" not in data:
        diags.add(BP009_INVALID_SCHEMA, "$.artifact_kind", "artifact_kind is required")
    elif type(data["artifact_kind"]) is not str or data["artifact_kind"] != BEHAVIOR_POLICY_ARTIFACT_KIND:
        diags.add(
            BP009_INVALID_SCHEMA,
            "$.artifact_kind",
            "artifact_kind must equal 'mora.behavior_policy'",
        )
    else:
        artifact_kind = data["artifact_kind"]

    schema_version: int | None = None
    if "schema_version" not in data:
        diags.add(BP009_INVALID_SCHEMA, "$.schema_version", "schema_version is required")
    elif type(data["schema_version"]) is not int or data["schema_version"] != BEHAVIOR_POLICY_SCHEMA_VERSION:
        diags.add(
            BP009_INVALID_SCHEMA,
            "$.schema_version",
            "schema_version must be integer 1",
        )
    else:
        schema_version = data["schema_version"]

    state: Literal["candidate", "reviewed"] | None = None
    if "state" not in data:
        diags.add(BP009_INVALID_SCHEMA, "$.state", "state is required")
    else:
        raw_state = data["state"]
        if type(raw_state) is not str:
            diags.add(BP009_INVALID_SCHEMA, "$.state", "state must be a string")
        elif raw_state == "active":
            diags.add(
                BP009_INVALID_SCHEMA,
                "$.state",
                "Persisted 'active' state is forbidden; activation is host-bound",
            )
        elif raw_state not in VALID_STATES:
            diags.add(BP009_INVALID_SCHEMA, "$.state", "state must be 'candidate' or 'reviewed'")
        else:
            state = raw_state  # type: ignore[assignment]

    policy_id: str | None = None
    if "policy_id" in data:
        raw_pid = data["policy_id"]
        if type(raw_pid) is not str or _POLICY_ID_RE.fullmatch(raw_pid) is None:
            diags.add(
                BP009_INVALID_SCHEMA,
                "$.policy_id",
                f"policy_id must match [a-z0-9][a-z0-9._-]{{0,{MAX_POLICY_ID_LEN - 1}}}",
            )
        else:
            policy_id = raw_pid

    source: BehaviorPolicySource | None = None
    if "source" in data:
        source = _parse_source(data["source"], diags)
    elif state == "candidate" and not allow_source_free_draft:
        diags.add(BP009_INVALID_SCHEMA, "$.source", "candidate policy requires a source section")

    review: BehaviorPolicyReview | None = None
    if "review" in data:
        if state == "candidate":
            diags.add(BP009_INVALID_SCHEMA, "$.review", "candidate policy must not include a review section")
        else:
            review = _parse_review(data["review"], diags)
    elif state == "reviewed":
        diags.add(BP009_INVALID_SCHEMA, "$.review", "reviewed policy requires a review section")

    servers_out: list[BehaviorServerPolicy] = []
    if "servers" not in data:
        diags.add(BP009_INVALID_SCHEMA, "$.servers", "servers array is required")
    elif type(data["servers"]) is not list:
        diags.add(BP009_INVALID_SCHEMA, "$.servers", "servers must be an array of tables/objects")
    else:
        raw_servers = data["servers"]
        if len(raw_servers) == 0:
            diags.add(BP009_INVALID_SCHEMA, "$.servers", "servers must contain at least 1 entry")
        elif len(raw_servers) > MAX_SERVERS:
            diags.add(
                BP008_LIMIT_EXCEEDED,
                "$.servers",
                f"servers exceeds maximum of {MAX_SERVERS} entries",
            )
        else:
            seen_ids: set[str] = set()
            total_tools = 0
            for idx, entry in enumerate(raw_servers):
                parsed_server, tool_count = _parse_server(entry, idx, diags)
                total_tools += tool_count
                if parsed_server is not None:
                    if parsed_server.server_id in seen_ids:
                        diags.add(
                            BP007_DUPLICATE_IDENTITY,
                            f"$.servers[{idx}].server_id",
                            "Duplicate server_id in behavioral policy",
                        )
                        continue
                    seen_ids.add(parsed_server.server_id)
                    servers_out.append(parsed_server)
            if total_tools > MAX_TOTAL_TOOLS:
                diags.add(
                    BP008_LIMIT_EXCEEDED,
                    "$.servers",
                    f"Total tools across servers exceeds maximum of {MAX_TOTAL_TOOLS}",
                )

    if artifact_kind is None or schema_version is None or state is None or not servers_out:
        return None
    if diags:
        return None

    # Validate global ToolIdentity uniqueness across all declared server/tool pairs.
    all_identities = [
        ToolIdentity(server.server_id, native_name)
        for server in servers_out
        for native_name in server.tools
    ]
    if all_identities:
        try:
            ToolRouteIndex(all_identities, capacity=MAX_TOTAL_TOOLS)
        except ToolIdentityError:
            diags.add(
                BP007_DUPLICATE_IDENTITY,
                "$.servers",
                "Tool identity collision or capacity exceeded across servers",
            )
            return None

    policy = BehaviorPolicy(
        artifact_kind=artifact_kind,
        schema_version=schema_version,
        state=state,
        servers=tuple(servers_out),
        policy_id=policy_id,
        source=source,
        review=review,
    )

    if state == "reviewed" and review is not None:
        if not hmac.compare_digest(review.acknowledged_policy_digest, policy.policy_digest):
            diags.add(
                BP002_DIGEST_MISMATCH,
                "$.review.acknowledged_policy_digest",
                "review.acknowledged_policy_digest does not match computed policy_digest",
            )

    return policy


def parse_behavior_policy(
    raw_bytes: bytes,
    *,
    fmt: Literal["toml", "json"] = "toml",
) -> BehaviorPolicy:
    """Parse strict UTF-8 TOML or JSON into a validated ``BehaviorPolicy``."""
    diags = _DiagnosticCollector()
    data = _parse_raw_bytes(raw_bytes, fmt, diags)
    if data is None:
        _raise_if_diagnostics(diags)
        raise BehaviorPolicyError("Behavior policy parsing failed")
    policy = _parse_policy_dict(data, diags)
    _raise_if_diagnostics(diags)
    if policy is None:
        raise BehaviorPolicyError("Behavior policy validation failed")
    return policy


def load_behavior_policy_snapshot(
    path: str | Path,
    *,
    fmt: Literal["toml", "json"] | None = None,
    expected_artifact_sha256: str | None = None,
) -> tuple[BehaviorPolicy, bytes]:
    """Read one bounded regular-file snapshot, verify optional pin, and parse it."""
    policy_path = Path(path)
    resolved_fmt = _detect_format(policy_path, fmt)
    try:
        raw_bytes = read_bounded_regular_file(policy_path, MAX_BEHAVIOR_POLICY_BYTES)
    except OSError:
        raise BehaviorPolicyError(
            "Could not read behavioral policy file",
            (PolicyDiagnostic(BP009_INVALID_SCHEMA, "$", "Behavioral policy file is unreadable or not a regular file"),),
        ) from None
    policy = parse_behavior_policy(raw_bytes, fmt=resolved_fmt)
    if expected_artifact_sha256 is not None:
        diags = _DiagnosticCollector()
        _verify_artifact_pin(policy, expected_artifact_sha256, diags)
        _raise_if_diagnostics(diags)
    return policy, raw_bytes


# ---------------------------------------------------------------------------
# Contextual validation: operational policy, scope, egress, and catalogs (§5.3-§5.6)
# ---------------------------------------------------------------------------

def _verify_artifact_pin(
    policy: BehaviorPolicy,
    expected_artifact_sha256: str,
    diags: _DiagnosticCollector,
) -> None:
    if type(expected_artifact_sha256) is not str or _SHA256_HEX_RE.fullmatch(expected_artifact_sha256) is None:
        diags.add(
            BP002_DIGEST_MISMATCH,
            "$",
            "Artifact SHA-256 pin must be exactly 64 lowercase hex digits",
        )
        return
    actual_hex = policy.artifact_digest.removeprefix("sha256:")
    if not hmac.compare_digest(actual_hex, expected_artifact_sha256):
        diags.add(
            BP002_DIGEST_MISMATCH,
            "$",
            "Artifact digest does not match trusted SHA-256 pin",
        )


def _resolve_operational_domains(
    raw_domains: Iterable[str] | None,
    path: str,
    diags: _DiagnosticCollector,
) -> frozenset[str] | None:
    if raw_domains is None:
        return None
    normalized: set[str] = set()
    for entry in raw_domains:
        if type(entry) is not str:
            diags.add(BP009_INVALID_SCHEMA, path, "Operational domain allowlist contains non-string entry")
            continue
        norm = _normalize_operational_domain(entry)
        if norm is None:
            diags.add(BP009_INVALID_SCHEMA, path, "Operational domain allowlist contains ambiguous entry")
            continue
        normalized.add(norm)
    return frozenset(normalized)


def _collect_reserved_keys(
    operational_policy: Policy | None,
    reserved_tool_names: Iterable[str] | None,
) -> set[str]:
    reserved: set[str] = set()
    if operational_policy is not None:
        for decoy in operational_policy.decoys:
            if isinstance(decoy, Mapping):
                name = decoy.get("name")
                if isinstance(name, str):
                    reserved.add(tool_name_key(name))
    if reserved_tool_names is not None:
        for name in reserved_tool_names:
            if isinstance(name, str):
                reserved.add(tool_name_key(name))
    return reserved


def _evaluate_catalog_drift(
    policy: BehaviorPolicy,
    catalogs: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    catalog_complete: bool,
    diags: _DiagnosticCollector,
) -> DriftReport:
    if not catalog_complete:
        diags.add(
            BP010_DRIFT_CHECK_FAILED,
            "$",
            "Incomplete catalog cannot be used to evaluate missing tools or definition drift",
        )
        unpinned_map = policy.unpinned_tool_counts()
        return DriftReport(
            catalog_complete=False,
            drift_status="incomplete_catalog",
            unknown_tools=MappingProxyType({}),
            missing_tools=MappingProxyType({}),
            drifted_tools=MappingProxyType({}),
            quarantined_tools=MappingProxyType({}),
            unpinned_tools=MappingProxyType({
                s.server_id: tuple(sorted(name for name in s.tools if name not in s.expected_tool_digests))
                for s in policy.servers
            }),
            unpinned_counts=MappingProxyType(unpinned_map),
            warnings=("Catalog pagination incomplete; missing-tool evaluation refused.",),
        )

    policy_server_ids = {s.server_id for s in policy.servers}
    catalog_server_ids = set(catalogs.keys())
    if policy_server_ids != catalog_server_ids:
        diags.add(
            BP005_SERVER_MISMATCH,
            "$.servers",
            "Behavioral policy server set does not match supplied catalog server set",
        )

    unpinned_tools_map: dict[str, tuple[str, ...]] = {
        s.server_id: tuple(sorted(name for name in s.tools if name not in s.expected_tool_digests))
        for s in policy.servers
    }
    unpinned_counts_map: dict[str, int] = {
        sid: len(names) for sid, names in unpinned_tools_map.items()
    }

    # Check per-server and aggregate advertised tool limits before per-tool processing.
    total_catalog_tools = 0
    catalog_overflow = False
    for raw_tools in catalogs.values():
        count = len(raw_tools)
        if count > MAX_TOOLS_PER_SERVER:
            diags.add(
                BP008_LIMIT_EXCEEDED,
                "$.servers",
                f"Supplied catalog exceeds {MAX_TOOLS_PER_SERVER} tools for server",
            )
            catalog_overflow = True
        total_catalog_tools += count
    if total_catalog_tools > MAX_TOTAL_TOOLS:
        diags.add(
            BP008_LIMIT_EXCEEDED,
            "$.servers",
            f"Supplied catalogs exceed maximum of {MAX_TOTAL_TOOLS} total tools",
        )
        catalog_overflow = True
    if catalog_overflow:
        return DriftReport(
            catalog_complete=True,
            drift_status="fail_catalog",
            unknown_tools=MappingProxyType({}),
            missing_tools=MappingProxyType({}),
            drifted_tools=MappingProxyType({}),
            quarantined_tools=MappingProxyType({}),
            unpinned_tools=MappingProxyType(unpinned_tools_map),
            unpinned_counts=MappingProxyType(unpinned_counts_map),
            warnings=(),
        )

    unknown_map: dict[str, tuple[str, ...]] = {}
    missing_map: dict[str, tuple[str, ...]] = {}
    drifted_map: dict[str, tuple[str, ...]] = {}
    quarantined_map: dict[str, tuple[str, ...]] = {}
    warnings: list[str] = []
    worst_status = "clean"

    def _bump(status: str) -> None:
        nonlocal worst_status
        rank = {"clean": 0, "warn": 1, "quarantine": 2, "fail_catalog": 3}
        if rank[status] > rank[worst_status]:
            worst_status = status

    for s_idx, server in enumerate(policy.servers):
        sid = server.server_id
        if sid not in catalogs:
            continue
        raw_tools = catalogs[sid]

        live_by_name: dict[str, Mapping[str, Any]] = {}
        seen_norm: set[str] = set()
        for t_idx, tool_def in enumerate(raw_tools):
            if not isinstance(tool_def, Mapping):
                diags.add(
                    BP009_INVALID_SCHEMA,
                    f"$.servers[{s_idx}].tools[{t_idx}]",
                    "Catalog tool definition must be an object/mapping",
                )
                _bump("fail_catalog")
                continue
            name = tool_def.get("name")
            if type(name) is not str:
                diags.add(
                    BP009_INVALID_SCHEMA,
                    f"$.servers[{s_idx}].tools[{t_idx}]",
                    "Catalog tool definition requires string name",
                )
                _bump("fail_catalog")
                continue
            try:
                ToolIdentity(sid, name)
            except ToolIdentityError:
                diags.add(
                    BP009_INVALID_SCHEMA,
                    f"$.servers[{s_idx}].tools[{t_idx}]",
                    "Catalog tool name violates ToolIdentity grammar or length limit",
                )
                _bump("fail_catalog")
                continue
            norm = tool_name_key(name)
            if name in live_by_name or norm in seen_norm:
                diags.add(
                    BP007_DUPLICATE_IDENTITY,
                    f"$.servers[{s_idx}].tools[{t_idx}]",
                    "Duplicate or normalized tool name collision in supplied catalog",
                )
                _bump("fail_catalog")
                continue
            seen_norm.add(norm)
            live_by_name[name] = tool_def

        unknown = tuple(sorted(name for name in live_by_name if name not in server.tools))
        missing = tuple(sorted(name for name in server.tools if name not in live_by_name))
        unknown_map[sid] = unknown
        missing_map[sid] = missing

        if missing:
            if server.on_missing_tool == "fail_catalog":
                diags.add(
                    BP010_DRIFT_CHECK_FAILED,
                    f"$.servers[{s_idx}].tools",
                    "Declared tools are missing from complete catalog and on_missing_tool='fail_catalog'",
                )
                _bump("fail_catalog")
            else:
                warnings.append(f"Server scope {s_idx}: {len(missing)} declared tool(s) missing from catalog.")
                _bump("warn")

        drifted: list[str] = []
        quarantined: list[str] = []
        for name, expected_digest in server.expected_tool_digests.items():
            live_def = live_by_name.get(name)
            if live_def is None:
                continue
            if not _is_complete_tool_definition(live_def):
                diags.add(
                    BP010_DRIFT_CHECK_FAILED,
                    f"$.servers[{s_idx}].expected_tool_digests",
                    "Pinned tool definition in catalog is incomplete",
                )
                drifted.append(name)
                _bump("fail_catalog")
                continue
            actual_digest = "sha256:" + compute_tool_fingerprint(dict(live_def))
            if not hmac.compare_digest(actual_digest, expected_digest):
                drifted.append(name)
                if server.on_definition_drift == "fail_catalog":
                    diags.add(
                        BP010_DRIFT_CHECK_FAILED,
                        f"$.servers[{s_idx}].expected_tool_digests",
                        "Tool definition digest mismatch and on_definition_drift='fail_catalog'",
                    )
                    _bump("fail_catalog")
                else:
                    quarantined.append(name)
                    _bump("quarantine")

        if quarantined:
            warnings.append(
                f"Server scope {s_idx}: {len(quarantined)} tool(s) quarantined due to definition drift."
            )
        drifted_map[sid] = tuple(sorted(drifted))
        quarantined_map[sid] = tuple(sorted(quarantined))

    return DriftReport(
        catalog_complete=True,
        drift_status=worst_status,
        unknown_tools=MappingProxyType(unknown_map),
        missing_tools=MappingProxyType(missing_map),
        drifted_tools=MappingProxyType(drifted_map),
        quarantined_tools=MappingProxyType(quarantined_map),
        unpinned_tools=MappingProxyType(unpinned_tools_map),
        unpinned_counts=MappingProxyType(unpinned_counts_map),
        warnings=tuple(warnings),
    )


def validate_behavior_policy(
    policy: BehaviorPolicy,
    *,
    operational_policy: Policy | None = None,
    allowed_domains: Collection[str] | None = None,
    allowed_email_domains: Collection[str] | None = None,
    expected_server_ids: Collection[str] | None = None,
    single_server_id: str | None = None,
    catalogs: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    catalog_complete: bool = True,
    reserved_tool_names: Iterable[str] | None = None,
    require_activatable: bool = False,
    expected_artifact_sha256: str | None = None,
) -> ValidationResult:
    """Validate a parsed ``BehaviorPolicy`` against lifecycle, policy, scope, and catalogs."""
    diags = _DiagnosticCollector()
    pending_checks: list[str] = []

    if require_activatable and policy.state != "reviewed":
        diags.add(
            BP001_CANDIDATE_NOT_ACTIVATABLE,
            "$.state",
            "Candidate behavioral policy cannot be compiled or activated; human review is required",
        )

    if policy.state == "reviewed":
        if policy.review is None:
            diags.add(BP009_INVALID_SCHEMA, "$.review", "reviewed policy requires a review section")
        elif not hmac.compare_digest(policy.review.acknowledged_policy_digest, policy.policy_digest):
            diags.add(
                BP002_DIGEST_MISMATCH,
                "$.review.acknowledged_policy_digest",
                "review.acknowledged_policy_digest does not match computed policy_digest",
            )

    if expected_artifact_sha256 is not None:
        _verify_artifact_pin(policy, expected_artifact_sha256, diags)

    # Server scope checks
    policy_server_ids = {s.server_id for s in policy.servers}
    if single_server_id is not None:
        try:
            ToolIdentity(single_server_id, "a")
        except ToolIdentityError:
            diags.add(BP009_INVALID_SCHEMA, "$.servers", "Invalid single_server_id")
        else:
            if len(policy.servers) != 1 or policy.servers[0].server_id != single_server_id:
                diags.add(
                    BP005_SERVER_MISMATCH,
                    "$.servers",
                    "Single-server activation requires exactly one matching server scope",
                )
    if expected_server_ids is not None:
        expected_set = set(expected_server_ids)
        if policy_server_ids != expected_set:
            diags.add(
                BP005_SERVER_MISMATCH,
                "$.servers",
                "Behavioral policy server set does not match configured server set",
            )
    if single_server_id is None and expected_server_ids is None:
        pending_checks.append("server_scope")

    # Operational policy and monotonic egress narrowing
    raw_op_domains: Iterable[str] | None = (
        allowed_domains
        if allowed_domains is not None
        else (operational_policy.allowed_domains if operational_policy is not None else None)
    )
    raw_op_email_domains: Iterable[str] | None = (
        allowed_email_domains
        if allowed_email_domains is not None
        else (operational_policy.allowed_email_domains if operational_policy is not None else None)
    )
    op_domains = _resolve_operational_domains(raw_op_domains, "$", diags)
    op_email_domains = _resolve_operational_domains(raw_op_email_domains, "$", diags)

    if op_domains is None or op_email_domains is None:
        pending_checks.append("operational_egress")

    reserved_keys = _collect_reserved_keys(operational_policy, reserved_tool_names)
    if operational_policy is None and reserved_tool_names is None:
        pending_checks.append("reserved_names")

    for s_idx, server in enumerate(policy.servers):
        base_path = f"$.servers[{s_idx}]"
        # Check reserved/decoy collisions
        if reserved_keys:
            for t_idx, native_name in enumerate(server.tools):
                if tool_name_key(native_name) in reserved_keys:
                    diags.add(
                        BP007_DUPLICATE_IDENTITY,
                        f"{base_path}.tools[{t_idx}]",
                        "Tool name collides with gateway decoy or reserved name",
                    )
                else:
                    virtual = ToolIdentity(server.server_id, native_name).virtual_name
                    if tool_name_key(virtual) in reserved_keys:
                        diags.add(
                            BP007_DUPLICATE_IDENTITY,
                            f"{base_path}.tools[{t_idx}]",
                            "Virtual tool name collides with gateway decoy or reserved name",
                        )

        # Monotonic egress narrowing: domains
        if op_domains is not None and server.allowed_domains is not None:
            for d_idx, dom in enumerate(server.allowed_domains):
                if dom not in op_domains:
                    diags.add(
                        BP004_WIDENS_EGRESS,
                        f"{base_path}.allowed_domains[{d_idx}]",
                        "Server allowed_domains widens operational policy allowlist",
                    )

        # Monotonic egress narrowing: email domains
        if op_email_domains is not None and server.allowed_email_domains is not None:
            for d_idx, dom in enumerate(server.allowed_email_domains):
                if dom not in op_email_domains:
                    diags.add(
                        BP004_WIDENS_EGRESS,
                        f"{base_path}.allowed_email_domains[{d_idx}]",
                        "Server allowed_email_domains widens operational policy allowlist",
                    )

        # Effective email domains for recipient checking
        if op_email_domains is not None:
            if server.allowed_email_domains is None:
                eff_email_domains = op_email_domains
            else:
                eff_email_domains = op_email_domains & frozenset(server.allowed_email_domains)
        elif server.allowed_email_domains is not None:
            eff_email_domains = frozenset(server.allowed_email_domains)
        else:
            eff_email_domains = None

        if eff_email_domains is not None and server.allowed_email_recipients is not None:
            for r_idx, recipient in enumerate(server.allowed_email_recipients):
                _, r_domain = recipient.split("@", 1)
                if r_domain not in eff_email_domains:
                    diags.add(
                        BP004_WIDENS_EGRESS,
                        f"{base_path}.allowed_email_recipients[{r_idx}]",
                        "Recipient domain is not permitted by effective allowed_email_domains",
                    )

    drift_report: DriftReport | None = None
    if catalogs is not None:
        drift_report = _evaluate_catalog_drift(
            policy, catalogs, catalog_complete=catalog_complete, diags=diags
        )
    else:
        pending_checks.append("catalog_drift")

    valid = not bool(diags)
    activatable = valid and policy.state == "reviewed"
    return ValidationResult(
        valid=valid,
        activatable=activatable,
        policy=policy,
        policy_digest=policy.policy_digest,
        artifact_digest=policy.artifact_digest,
        diagnostics=diags.to_tuple(),
        truncated=diags.truncated,
        pending_checks=tuple(pending_checks),
        unpinned_counts=MappingProxyType(policy.unpinned_tool_counts()),
        drift_report=drift_report,
    )


def validate_behavior_policy_bytes(
    raw_bytes: bytes,
    *,
    fmt: Literal["toml", "json"] = "toml",
    operational_policy: Policy | None = None,
    allowed_domains: Collection[str] | None = None,
    allowed_email_domains: Collection[str] | None = None,
    expected_server_ids: Collection[str] | None = None,
    single_server_id: str | None = None,
    catalogs: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    catalog_complete: bool = True,
    reserved_tool_names: Iterable[str] | None = None,
    require_activatable: bool = False,
    expected_artifact_sha256: str | None = None,
    allow_source_free_draft: bool = False,
) -> ValidationResult:
    """Parse and validate raw TOML/JSON bytes without raising on schema errors."""
    diags = _DiagnosticCollector()
    data = _parse_raw_bytes(raw_bytes, fmt, diags)
    if data is None:
        return ValidationResult(
            valid=False,
            activatable=False,
            policy=None,
            policy_digest=None,
            artifact_digest=None,
            diagnostics=diags.to_tuple(),
            truncated=diags.truncated,
            pending_checks=("server_scope", "operational_egress", "reserved_names", "catalog_drift"),
            unpinned_counts=MappingProxyType({}),
            drift_report=None,
        )
    policy = _parse_policy_dict(data, diags, allow_source_free_draft=allow_source_free_draft and not require_activatable)
    if policy is None or diags:
        # Preserve BP002_DIGEST_MISMATCH or schema failures as ValidationResult.
        return ValidationResult(
            valid=False,
            activatable=False,
            policy=policy,
            policy_digest=policy.policy_digest if policy is not None else None,
            artifact_digest=policy.artifact_digest if policy is not None else None,
            diagnostics=diags.to_tuple(),
            truncated=diags.truncated,
            pending_checks=("server_scope", "operational_egress", "reserved_names", "catalog_drift"),
            unpinned_counts=MappingProxyType(policy.unpinned_tool_counts()) if policy is not None else MappingProxyType({}),
            drift_report=None,
        )
    return validate_behavior_policy(
        policy,
        operational_policy=operational_policy,
        allowed_domains=allowed_domains,
        allowed_email_domains=allowed_email_domains,
        expected_server_ids=expected_server_ids,
        single_server_id=single_server_id,
        catalogs=catalogs,
        catalog_complete=catalog_complete,
        reserved_tool_names=reserved_tool_names,
        require_activatable=require_activatable,
        expected_artifact_sha256=expected_artifact_sha256,
    )


# ---------------------------------------------------------------------------
# Deterministic candidate generation (§5.1, §5.4, §7.2)
# ---------------------------------------------------------------------------

def _is_complete_tool_definition(tool_def: Mapping[str, Any]) -> bool:
    """Return True if ``tool_def`` contains a full MCP input schema mapping."""
    if not isinstance(tool_def.get("name"), str):
        return False
    if "inputSchema" in tool_def:
        return isinstance(tool_def["inputSchema"], Mapping)
    if "input_schema" in tool_def:
        return isinstance(tool_def["input_schema"], Mapping)
    return False


def _filter_canonical_arg_keys(
    category: str,
    keys: Iterable[str],
) -> tuple[tuple[str, ...], int]:
    """Keep only canonical keys for ``category``; return ``(sorted_kept, suppressed_count)``."""
    allowed = _CANONICAL_ARG_KEYS[category]
    ordered = sorted(set(keys))
    kept: list[str] = []
    suppressed = 0
    for key in ordered:
        if key in allowed:
            kept.append(key)
        else:
            suppressed += 1
    if len(kept) > MAX_ARG_KEYS_PER_CATEGORY:
        raise BehaviorPolicyError(
            "Generated argument keys exceed category limit",
            (PolicyDiagnostic(BP008_LIMIT_EXCEEDED, f"$.servers[0].{category}", "Argument key limit exceeded"),),
        )
    return tuple(kept), suppressed


def _canonical_manifest_sha256(
    servers_tools: Mapping[str, Sequence[Mapping[str, Any]]],
) -> str:
    canonical_payload = {
        "servers": [
            {
                "server_id": sid,
                "tools": [
                    dict(t)
                    for t in sorted(
                        servers_tools[sid],
                        key=lambda item: str(item.get("name", "")),
                    )
                ],
            }
            for sid in sorted(servers_tools)
        ]
    }
    return compute_digest(canonical_payload)


def _build_server_candidate(
    server_id: str,
    raw_tools: Sequence[Mapping[str, Any]],
    *,
    single_report: dict[str, Any] | None = None,
) -> tuple[BehaviorServerPolicy, dict[str, int], int, list[str]]:
    try:
        ToolIdentity(server_id, "a")
    except ToolIdentityError:
        raise BehaviorPolicyError(
            "Invalid server_id for candidate generation",
            (PolicyDiagnostic(BP009_INVALID_SCHEMA, "$.servers", "Invalid server_id grammar"),),
        ) from None

    if len(raw_tools) > MAX_TOOLS_PER_SERVER:
        raise BehaviorPolicyError(
            "Tool manifest exceeds maximum tools per server",
            (PolicyDiagnostic(BP008_LIMIT_EXCEEDED, "$.servers", f"Exceeds {MAX_TOOLS_PER_SERVER} tools"),),
        )

    seen_norm: set[str] = set()
    ordered_tools: list[dict[str, Any]] = []
    for t_idx, tool_def in enumerate(raw_tools):
        if not isinstance(tool_def, Mapping):
            raise BehaviorPolicyError(
                "Tool definition must be a mapping",
                (PolicyDiagnostic(BP009_INVALID_SCHEMA, f"$.servers[0].tools[{t_idx}]", "Expected mapping"),),
            )
        name = tool_def.get("name")
        if type(name) is not str:
            raise BehaviorPolicyError(
                "Tool definition requires string name",
                (PolicyDiagnostic(BP009_INVALID_SCHEMA, f"$.servers[0].tools[{t_idx}]", "Missing string name"),),
            )
        try:
            ToolIdentity(server_id, name)
        except ToolIdentityError:
            raise BehaviorPolicyError(
                "Tool name violates ToolIdentity grammar or length limit",
                (PolicyDiagnostic(BP009_INVALID_SCHEMA, f"$.servers[0].tools[{t_idx}]", "Invalid tool name"),),
            ) from None
        norm = tool_name_key(name)
        if norm in seen_norm:
            raise BehaviorPolicyError(
                "Duplicate or normalized tool name collision in manifest",
                (PolicyDiagnostic(BP007_DUPLICATE_IDENTITY, f"$.servers[0].tools[{t_idx}]", "Tool name collision"),),
            )
        seen_norm.add(norm)
        ordered_tools.append(dict(tool_def))

    ordered_tools.sort(key=lambda item: item["name"])
    report = single_report if single_report is not None else analyze_tool_manifest(ordered_tools)

    ingress_set = set(report["untrusted_ingress_tools"])
    sensitive_set = set(report["sensitive_read_tools"])
    sink_set = set(report["outbound_sink_tools"])
    exec_set = set(report["execution_risk_tools"])
    unguarded_set = set(report["unguarded_sinks"])
    mutation_set = set(report["mutation_review_tools"])

    tools_map: dict[str, BehaviorToolRule] = {}
    digests_map: dict[str, str] = {}
    unpinned_count = 0

    for tool_def in ordered_tools:
        name = tool_def["name"]
        roles: set[str] = set()
        if name in ingress_set:
            roles.add("untrusted_ingress")
        if name in sensitive_set:
            roles.add("sensitive_read")
        if name in sink_set:
            roles.add("outbound_sink")
        flags: set[str] = set()
        if name in exec_set:
            flags.add("execution_risk")
        if name in unguarded_set:
            flags.add("unguarded_sink")
        if name in mutation_set:
            flags.add("mutation_review")
        tools_map[name] = BehaviorToolRule(
            roles=frozenset(roles),
            blocked=False,
            tainted_numeric_caps=None,
            review_flags=frozenset(flags),
        )
        if _is_complete_tool_definition(tool_def):
            digests_map[name] = "sha256:" + compute_tool_fingerprint(tool_def)
        else:
            unpinned_count += 1

    suppressed: dict[str, int] = {}
    filtered_keys: dict[str, tuple[str, ...]] = {}
    warnings: list[str] = []
    for cat in ARG_KEY_CATEGORIES:
        kept, sup_count = _filter_canonical_arg_keys(cat, report[cat])
        filtered_keys[cat] = kept
        suppressed[cat] = sup_count
        if sup_count > 0:
            warnings.append(
                f"Suppressed {sup_count} non-canonical key(s) in {cat}; add explicitly during human review if required."
            )
    if unpinned_count > 0:
        warnings.append(
            f"{unpinned_count} tool(s) lack a complete native definition and are unpinned."
        )

    server_policy = BehaviorServerPolicy(
        server_id=server_id,
        on_unknown_tool="deny",
        on_missing_tool="warn",
        on_definition_drift="quarantine",
        recipient_arg_keys=filtered_keys["recipient_arg_keys"],
        url_arg_keys=filtered_keys["url_arg_keys"],
        content_arg_keys=filtered_keys["content_arg_keys"],
        allowed_domains=None,
        allowed_email_domains=None,
        allowed_email_recipients=None,
        expected_tool_digests=digests_map,
        tools=tools_map,
    )
    return server_policy, suppressed, unpinned_count, warnings


def _validate_candidate_source_and_id(
    *,
    policy_id: str | None,
    origin: str,
    analyzer_version: str,
    tool_count: int = 0,
    manifest_sha256: str | None = None,
) -> BehaviorPolicySource:
    """Validate candidate policy_id and source provenance using parser rules."""
    diags = _DiagnosticCollector()
    if policy_id is not None and (type(policy_id) is not str or _POLICY_ID_RE.fullmatch(policy_id) is None):
        diags.add(
            BP009_INVALID_SCHEMA,
            "$.policy_id",
            f"policy_id must match [a-z0-9][a-z0-9._-]{{0,{MAX_POLICY_ID_LEN - 1}}}",
        )
    raw_source: dict[str, Any] = {
        "origin": origin,
        "analyzer_version": analyzer_version,
        "tool_count": tool_count,
    }
    if manifest_sha256 is not None:
        raw_source["manifest_sha256"] = manifest_sha256
    source = _validate_source_fields(raw_source, diags)
    _raise_if_diagnostics(diags, "Invalid candidate policy metadata")
    assert source is not None
    return source


def _finalize_candidate(
    servers: list[BehaviorServerPolicy],
    servers_tools: Mapping[str, Sequence[Mapping[str, Any]]],
    suppressed_totals: dict[str, int],
    unpinned_counts: dict[str, int],
    warnings: list[str],
    audit_report: dict[str, Any],
    *,
    policy_id: str | None,
    origin: str,
    analyzer_version: str,
    include_manifest_sha256: bool,
) -> CandidateGenerationResult:
    if len(servers) > MAX_SERVERS:
        raise BehaviorPolicyError(
            "Candidate exceeds maximum server limit",
            (PolicyDiagnostic(BP008_LIMIT_EXCEEDED, "$.servers", f"Exceeds {MAX_SERVERS} servers"),),
        )
    total_tools = sum(len(s.tools) for s in servers)
    if total_tools > MAX_TOTAL_TOOLS:
        raise BehaviorPolicyError(
            "Candidate exceeds maximum total tool limit",
            (PolicyDiagnostic(BP008_LIMIT_EXCEEDED, "$.servers", f"Exceeds {MAX_TOTAL_TOOLS} total tools"),),
        )
    manifest_sha = _canonical_manifest_sha256(servers_tools) if include_manifest_sha256 else None
    source = _validate_candidate_source_and_id(
        policy_id=policy_id,
        origin=origin,
        analyzer_version=analyzer_version,
        tool_count=total_tools,
        manifest_sha256=manifest_sha,
    )

    # Validate cross-server ToolIdentity uniqueness before finalizing.
    identities = [
        ToolIdentity(s.server_id, name)
        for s in servers
        for name in s.tools
    ]
    if identities:
        try:
            ToolRouteIndex(identities, capacity=MAX_TOTAL_TOOLS)
        except ToolIdentityError:
            raise BehaviorPolicyError(
                "Cross-server tool identity collision or limit exceeded",
                (PolicyDiagnostic(BP007_DUPLICATE_IDENTITY, "$.servers", "Tool identity collision"),),
            ) from None

    policy = BehaviorPolicy(
        artifact_kind=BEHAVIOR_POLICY_ARTIFACT_KIND,
        schema_version=BEHAVIOR_POLICY_SCHEMA_VERSION,
        state="candidate",
        servers=tuple(servers),
        policy_id=policy_id,
        source=source,
        review=None,
    )
    toml_text = policy.to_canonical_toml()
    json_text = policy.to_canonical_json()
    if len(toml_text.encode("utf-8")) > MAX_BEHAVIOR_POLICY_BYTES or len(json_text.encode("utf-8")) > MAX_BEHAVIOR_POLICY_BYTES:
        raise BehaviorPolicyError(
            "Generated candidate artifact exceeds 256 KiB limit",
            (PolicyDiagnostic(BP008_LIMIT_EXCEEDED, "$", "Candidate artifact exceeds 256 KiB"),),
        )

    return CandidateGenerationResult(
        policy=policy,
        toml=toml_text,
        json_text=json_text,
        policy_digest=policy.policy_digest,
        artifact_digest=policy.artifact_digest,
        suppressed_arg_keys_count=MappingProxyType(dict(suppressed_totals)),
        total_suppressed_arg_keys=sum(suppressed_totals.values()),
        unpinned_counts=MappingProxyType(dict(sorted(unpinned_counts.items()))),
        total_unpinned_tools=sum(unpinned_counts.values()),
        review_warnings=tuple(warnings),
        audit_report=audit_report,
    )


def generate_candidate_policy(
    tools: Sequence[Mapping[str, Any]],
    *,
    server_id: str = DEFAULT_SERVER_ID,
    policy_id: str | None = None,
    origin: str = "manifest_audit",
    analyzer_version: str = CANDIDATE_ANALYZER_VERSION,
    include_manifest_sha256: bool = False,
) -> CandidateGenerationResult:
    """Generate a deterministic ``state='candidate'`` policy from a single-server manifest.

    Preserves the full legacy ``analyze_tool_manifest`` report in ``audit_report``.
    """
    _validate_candidate_source_and_id(
        policy_id=policy_id,
        origin=origin,
        analyzer_version=analyzer_version,
    )
    ordered_input = sorted(
        (dict(t) for t in tools if isinstance(t, Mapping)),
        key=lambda item: str(item.get("name", "")),
    )
    if len(ordered_input) != len(tools):
        raise BehaviorPolicyError(
            "Tool manifest entries must be mappings",
            (PolicyDiagnostic(BP009_INVALID_SCHEMA, "$.servers[0].tools", "Invalid tool entry"),),
        )
    report = analyze_tool_manifest(ordered_input)
    server_policy, suppressed, unpinned, warnings = _build_server_candidate(
        server_id, ordered_input, single_report=report
    )
    return _finalize_candidate(
        [server_policy],
        {server_id: ordered_input},
        suppressed,
        {server_id: unpinned},
        warnings,
        report,
        policy_id=policy_id,
        origin=origin,
        analyzer_version=analyzer_version,
        include_manifest_sha256=include_manifest_sha256,
    )


def generate_aggregate_candidate_policy(
    servers_tools: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    policy_id: str | None = None,
    origin: str = "aggregate_manifest_audit",
    analyzer_version: str = CANDIDATE_ANALYZER_VERSION,
    include_manifest_sha256: bool = False,
    audit_report: dict[str, Any] | None = None,
) -> CandidateGenerationResult:
    """Generate a deterministic multi-server ``state='candidate'`` policy from full tool maps."""
    _validate_candidate_source_and_id(
        policy_id=policy_id,
        origin=origin,
        analyzer_version=analyzer_version,
    )
    if not servers_tools:
        raise BehaviorPolicyError(
            "Aggregate candidate generation requires at least one server",
            (PolicyDiagnostic(BP009_INVALID_SCHEMA, "$.servers", "At least one server is required"),),
        )
    if len(servers_tools) > MAX_SERVERS:
        raise BehaviorPolicyError(
            "Aggregate candidate exceeds maximum server limit",
            (PolicyDiagnostic(BP008_LIMIT_EXCEEDED, "$.servers", f"Exceeds {MAX_SERVERS} servers"),),
        )

    servers_out: list[BehaviorServerPolicy] = []
    suppressed_totals = {cat: 0 for cat in ARG_KEY_CATEGORIES}
    unpinned_counts: dict[str, int] = {}
    warnings: list[str] = []
    per_server_reports: dict[str, dict[str, Any]] = {}

    for sid in sorted(servers_tools):
        raw_tools = servers_tools[sid]
        server_policy, suppressed, unpinned, srv_warnings = _build_server_candidate(sid, raw_tools)
        servers_out.append(server_policy)
        unpinned_counts[sid] = unpinned
        for cat in ARG_KEY_CATEGORIES:
            suppressed_totals[cat] += suppressed[cat]
        for msg in srv_warnings:
            warnings.append(f"[{sid}] {msg}")
        if audit_report is None:
            per_server_reports[sid] = analyze_tool_manifest(
                sorted((dict(t) for t in raw_tools), key=lambda item: str(item.get("name", "")))
            )

    combined_report = (
        audit_report
        if audit_report is not None
        else {"per_server": per_server_reports}
    )
    return _finalize_candidate(
        servers_out,
        servers_tools,
        suppressed_totals,
        unpinned_counts,
        warnings,
        combined_report,
        policy_id=policy_id,
        origin=origin,
        analyzer_version=analyzer_version,
        include_manifest_sha256=include_manifest_sha256,
    )


def generate_candidate_policy_from_catalog(
    catalog: Any,
    snapshot: Any,
    authorization_context: Any,
    *,
    policy_id: str | None = None,
    origin: str = "aggregate_catalog_audit",
    analyzer_version: str = CANDIDATE_ANALYZER_VERSION,
    include_manifest_sha256: bool = False,
) -> CandidateGenerationResult:
    """Generate a candidate policy from one authorized ``AggregatedCatalog`` generation.

    Reads complete eligible routes directly via ``snapshot_routes`` rather than
    reconstructing rules from truncated display witness reports.
    """
    from tripwire.aggregator_trifecta import analyze_aggregated_catalog

    _validate_candidate_source_and_id(
        policy_id=policy_id,
        origin=origin,
        analyzer_version=analyzer_version,
    )
    view = catalog.snapshot_routes(snapshot, authorization_context)
    report = analyze_aggregated_catalog(catalog, snapshot, authorization_context)
    servers_tools: dict[str, list[dict[str, Any]]] = {sid: [] for sid in view.server_ids}
    for route in view.routes:
        servers_tools[route.identity.server_id].append(route.native_definition)
    return generate_aggregate_candidate_policy(
        servers_tools,
        policy_id=policy_id,
        origin=origin,
        analyzer_version=analyzer_version,
        include_manifest_sha256=include_manifest_sha256,
        audit_report=report,
    )


# ---------------------------------------------------------------------------
# Compiler (§4.2, §5.6, Requirement 7)
# ---------------------------------------------------------------------------

def _compile_from_behavior_policy(
    policy: BehaviorPolicy,
    *,
    operational_policy: Policy | None,
    allowed_domains: Collection[str] | None,
    allowed_email_domains: Collection[str] | None,
    expected_server_ids: Collection[str] | None,
    single_server_id: str | None,
    catalogs: Mapping[str, Sequence[Mapping[str, Any]]] | None,
    catalog_complete: bool,
    reserved_tool_names: Iterable[str] | None,
    expected_artifact_sha256: str | None,
) -> CompiledBehaviorPolicy:
    result = validate_behavior_policy(
        policy,
        operational_policy=operational_policy,
        allowed_domains=allowed_domains,
        allowed_email_domains=allowed_email_domains,
        expected_server_ids=expected_server_ids,
        single_server_id=single_server_id,
        catalogs=catalogs,
        catalog_complete=catalog_complete,
        reserved_tool_names=reserved_tool_names,
        require_activatable=True,
        expected_artifact_sha256=expected_artifact_sha256,
    )
    if not result.valid or not result.activatable:
        raise BehaviorPolicyError(
            "Behavioral policy failed activation validation",
            result.diagnostics,
            truncated=result.truncated,
        )

    op_domains = _resolve_operational_domains(
        allowed_domains
        if allowed_domains is not None
        else (operational_policy.allowed_domains if operational_policy is not None else None),
        "$",
        _DiagnosticCollector(),
    )
    op_email_domains = _resolve_operational_domains(
        allowed_email_domains
        if allowed_email_domains is not None
        else (operational_policy.allowed_email_domains if operational_policy is not None else None),
        "$",
        _DiagnosticCollector(),
    )

    compiled_servers: dict[str, CompiledServerPolicy] = {}
    by_scoped: dict[tuple[str, str], CompiledToolPolicy] = {}
    by_virtual: dict[str, CompiledToolPolicy] = {}
    total_unpinned = 0

    for server in policy.servers:
        if server.allowed_domains is not None:
            srv_domains = (
                op_domains & frozenset(server.allowed_domains)
                if op_domains is not None
                else frozenset(server.allowed_domains)
            )
        else:
            srv_domains = op_domains

        if server.allowed_email_domains is not None:
            srv_email_domains = (
                op_email_domains & frozenset(server.allowed_email_domains)
                if op_email_domains is not None
                else frozenset(server.allowed_email_domains)
            )
        else:
            srv_email_domains = op_email_domains

        srv_recipients = (
            frozenset(addr.casefold() for addr in server.allowed_email_recipients)
            if server.allowed_email_recipients is not None
            else None
        )

        compiled_tools: dict[str, CompiledToolPolicy] = {}
        for native_name, rule in server.tools.items():
            virtual_name = ToolIdentity(server.server_id, native_name).virtual_name
            c_tool = CompiledToolPolicy(
                server_id=server.server_id,
                native_name=native_name,
                virtual_name=virtual_name,
                roles=frozenset(rule.roles),
                untrusted_ingress="untrusted_ingress" in rule.roles,
                sensitive_read="sensitive_read" in rule.roles,
                outbound_sink="outbound_sink" in rule.roles,
                blocked=rule.blocked,
                tainted_numeric_cap=rule.tainted_numeric_caps,
                expected_digest=server.expected_tool_digests.get(native_name),
                review_flags=frozenset(rule.review_flags),
            )
            compiled_tools[native_name] = c_tool
            by_scoped[(server.server_id, native_name)] = c_tool
            by_virtual[virtual_name] = c_tool

        unpinned = server.unpinned_tool_count
        total_unpinned += unpinned
        compiled_servers[server.server_id] = CompiledServerPolicy(
            server_id=server.server_id,
            on_unknown_tool=server.on_unknown_tool,
            on_missing_tool=server.on_missing_tool,
            on_definition_drift=server.on_definition_drift,
            recipient_arg_keys=frozenset(server.recipient_arg_keys),
            recipient_arg_keys_casefold=frozenset(k.casefold() for k in server.recipient_arg_keys),
            url_arg_keys=frozenset(server.url_arg_keys),
            url_arg_keys_casefold=frozenset(k.casefold() for k in server.url_arg_keys),
            content_arg_keys=frozenset(server.content_arg_keys),
            content_arg_keys_casefold=frozenset(k.casefold() for k in server.content_arg_keys),
            allowed_domains=srv_domains,
            allowed_email_domains=srv_email_domains,
            allowed_email_recipients=srv_recipients,
            tools=MappingProxyType(compiled_tools),
            expected_tool_digests=MappingProxyType(dict(server.expected_tool_digests)),
            unpinned_tool_count=unpinned,
        )

    return CompiledBehaviorPolicy(
        source="reviewed_artifact",
        policy_id=policy.policy_id,
        policy_digest=policy.policy_digest,
        artifact_digest=policy.artifact_digest,
        server_ids=tuple(s.server_id for s in policy.servers),
        servers=MappingProxyType(compiled_servers),
        by_scoped_identity=MappingProxyType(by_scoped),
        by_virtual_name=MappingProxyType(by_virtual),
        unpinned_tool_count=total_unpinned,
        operational_allowed_domains=op_domains,
        operational_allowed_email_domains=op_email_domains,
        drift_report=result.drift_report,
    )


def _compile_from_legacy_profile(
    profile: ToolPolicyProfile,
    *,
    server_id: str,
    operational_policy: Policy | None,
) -> CompiledBehaviorPolicy:
    try:
        ToolIdentity(server_id, "a")
    except ToolIdentityError:
        raise BehaviorPolicyError(
            "Invalid server_id for legacy profile compilation",
            (PolicyDiagnostic(BP009_INVALID_SCHEMA, "$.servers", "Invalid server_id grammar"),),
        ) from None

    # Defensive copies so later caller mutation cannot affect compiled state.
    ingress = frozenset(profile.untrusted_ingress_tools)
    sensitive = frozenset(profile.sensitive_read_tools)
    outbound = frozenset(profile.outbound_sink_tools)
    rec_keys = frozenset(profile.recipient_arg_keys)
    url_keys = frozenset(profile.url_arg_keys)
    cnt_keys = frozenset(profile.content_arg_keys)
    advertised = frozenset(profile.advertised_tools)
    decoys = frozenset(profile.decoy_tools)
    legacy_caps = {
        str(k): (str(v[0]), float(v[1]))
        for k, v in dict(profile.tainted_numeric_caps).items()
    }
    all_names = sorted(ingress | sensitive | outbound | advertised | set(legacy_caps))

    compiled_tools: dict[str, CompiledToolPolicy] = {}
    by_scoped: dict[tuple[str, str], CompiledToolPolicy] = {}
    by_virtual: dict[str, CompiledToolPolicy] = {}

    for native_name in all_names:
        roles: set[str] = set()
        if native_name in ingress:
            roles.add("untrusted_ingress")
        if native_name in sensitive:
            roles.add("sensitive_read")
        if native_name in outbound:
            roles.add("outbound_sink")
        try:
            virtual_name = ToolIdentity(server_id, native_name).virtual_name
        except ToolIdentityError:
            virtual_name = f"{server_id}__{native_name}"
        c_tool = CompiledToolPolicy(
            server_id=server_id,
            native_name=native_name,
            virtual_name=virtual_name,
            roles=frozenset(roles),
            untrusted_ingress=native_name in ingress,
            sensitive_read=native_name in sensitive,
            outbound_sink=native_name in outbound,
            blocked=False,
            tainted_numeric_cap=None,
            expected_digest=None,
            review_flags=frozenset(),
        )
        compiled_tools[native_name] = c_tool
        by_scoped[(server_id, native_name)] = c_tool
        by_virtual[virtual_name] = c_tool

    op_domains = (
        frozenset(operational_policy.allowed_domains)
        if operational_policy is not None
        else None
    )
    op_email_domains = (
        frozenset(operational_policy.allowed_email_domains)
        if operational_policy is not None
        else None
    )

    server = CompiledServerPolicy(
        server_id=server_id,
        on_unknown_tool="deny",
        on_missing_tool="warn",
        on_definition_drift="quarantine",
        recipient_arg_keys=rec_keys,
        recipient_arg_keys_casefold=frozenset(k.casefold() for k in rec_keys),
        url_arg_keys=url_keys,
        url_arg_keys_casefold=frozenset(k.casefold() for k in url_keys),
        content_arg_keys=cnt_keys,
        content_arg_keys_casefold=frozenset(k.casefold() for k in cnt_keys),
        allowed_domains=frozenset(profile.allowed_domains),
        allowed_email_domains=frozenset(profile.allowed_email_domains),
        allowed_email_recipients=frozenset(a.casefold() for a in profile.allowed_email_recipients),
        tools=MappingProxyType(compiled_tools),
        expected_tool_digests=MappingProxyType({}),
        unpinned_tool_count=len(compiled_tools),
        legacy_tainted_numeric_caps=MappingProxyType(legacy_caps),
        legacy_enable_sandbox_ml=bool(profile.enable_sandbox_ml),
        legacy_advertised_tools=advertised,
        legacy_decoy_tools=decoys,
    )
    return CompiledBehaviorPolicy(
        source="legacy_profile",
        policy_id=None,
        policy_digest=None,
        artifact_digest=None,
        server_ids=(server_id,),
        servers=MappingProxyType({server_id: server}),
        by_scoped_identity=MappingProxyType(by_scoped),
        by_virtual_name=MappingProxyType(by_virtual),
        unpinned_tool_count=len(compiled_tools),
        operational_allowed_domains=op_domains,
        operational_allowed_email_domains=op_email_domains,
        drift_report=None,
    )


def _compile_empty_baseline(
    *,
    server_id: str,
    operational_policy: Policy | None,
) -> CompiledBehaviorPolicy:
    try:
        ToolIdentity(server_id, "a")
    except ToolIdentityError:
        raise BehaviorPolicyError(
            "Invalid server_id for empty baseline compilation",
            (PolicyDiagnostic(BP009_INVALID_SCHEMA, "$.servers", "Invalid server_id grammar"),),
        ) from None

    op_domains = (
        frozenset(operational_policy.allowed_domains)
        if operational_policy is not None
        else None
    )
    op_email_domains = (
        frozenset(operational_policy.allowed_email_domains)
        if operational_policy is not None
        else None
    )
    server = CompiledServerPolicy(
        server_id=server_id,
        on_unknown_tool="deny",
        on_missing_tool="warn",
        on_definition_drift="quarantine",
        recipient_arg_keys=frozenset(),
        recipient_arg_keys_casefold=frozenset(),
        url_arg_keys=frozenset(),
        url_arg_keys_casefold=frozenset(),
        content_arg_keys=frozenset(),
        content_arg_keys_casefold=frozenset(),
        allowed_domains=op_domains,
        allowed_email_domains=op_email_domains,
        allowed_email_recipients=None,
        tools=MappingProxyType({}),
        expected_tool_digests=MappingProxyType({}),
        unpinned_tool_count=0,
    )
    return CompiledBehaviorPolicy(
        source="empty_baseline",
        policy_id=None,
        policy_digest=None,
        artifact_digest=None,
        server_ids=(server_id,),
        servers=MappingProxyType({server_id: server}),
        by_scoped_identity=MappingProxyType({}),
        by_virtual_name=MappingProxyType({}),
        unpinned_tool_count=0,
        operational_allowed_domains=op_domains,
        operational_allowed_email_domains=op_email_domains,
        drift_report=None,
    )


def compile_behavior_policy(
    source: BehaviorPolicy | ToolPolicyProfile | None = None,
    *,
    server_id: str = DEFAULT_SERVER_ID,
    operational_policy: Policy | None = None,
    allowed_domains: Collection[str] | None = None,
    allowed_email_domains: Collection[str] | None = None,
    expected_server_ids: Collection[str] | None = None,
    single_server_id: str | None = None,
    catalogs: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    catalog_complete: bool = True,
    reserved_tool_names: Iterable[str] | None = None,
    expected_artifact_sha256: str | None = None,
) -> CompiledBehaviorPolicy:
    """Compile a reviewed ``BehaviorPolicy``, legacy ``ToolPolicyProfile``, or empty baseline."""
    if source is None:
        return _compile_empty_baseline(
            server_id=server_id,
            operational_policy=operational_policy,
        )
    if isinstance(source, ToolPolicyProfile):
        return _compile_from_legacy_profile(
            source,
            server_id=server_id,
            operational_policy=operational_policy,
        )
    if isinstance(source, BehaviorPolicy):
        return _compile_from_behavior_policy(
            source,
            operational_policy=operational_policy,
            allowed_domains=allowed_domains,
            allowed_email_domains=allowed_email_domains,
            expected_server_ids=expected_server_ids,
            single_server_id=single_server_id,
            catalogs=catalogs,
            catalog_complete=catalog_complete,
            reserved_tool_names=reserved_tool_names,
            expected_artifact_sha256=expected_artifact_sha256,
        )
    raise BehaviorPolicyError(
        "Unsupported source type for compile_behavior_policy",
        (PolicyDiagnostic(BP009_INVALID_SCHEMA, "$", "Expected BehaviorPolicy, ToolPolicyProfile, or None"),),
    )


def compile_behavior_policy_file(
    path: str | Path,
    *,
    fmt: Literal["toml", "json"] | None = None,
    expected_artifact_sha256: str | None = None,
    operational_policy: Policy | None = None,
    allowed_domains: Collection[str] | None = None,
    allowed_email_domains: Collection[str] | None = None,
    expected_server_ids: Collection[str] | None = None,
    single_server_id: str | None = None,
    catalogs: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    catalog_complete: bool = True,
    reserved_tool_names: Iterable[str] | None = None,
) -> CompiledBehaviorPolicy:
    """Load one bounded file snapshot, verify pin, validate, and compile it."""
    policy, _raw = load_behavior_policy_snapshot(
        path,
        fmt=fmt,
        expected_artifact_sha256=expected_artifact_sha256,
    )
    return compile_behavior_policy(
        policy,
        operational_policy=operational_policy,
        allowed_domains=allowed_domains,
        allowed_email_domains=allowed_email_domains,
        expected_server_ids=expected_server_ids,
        single_server_id=single_server_id,
        catalogs=catalogs,
        catalog_complete=catalog_complete,
        reserved_tool_names=reserved_tool_names,
        expected_artifact_sha256=expected_artifact_sha256,
    )
