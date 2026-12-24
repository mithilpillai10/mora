"""Internal cross-server static Trifecta capability analysis for Mora catalogs.

Analyzes eligible native definitions from one published, authorization-bound
``AggregatedCatalog`` generation by reusing ``analyze_tool_manifest`` per native
tool definition. Produces a deterministic, bounded, JSON-serializable static
capability report without consuming grants, authorizing execution, mutating
catalog state, or serializing raw definitions or sensitive metadata.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from tripwire.aggregated_catalog import (
    AggregatedCatalog,
    CatalogAnalysisView,
    CatalogError,
    CatalogSnapshot,
)
from tripwire.trifecta_audit import (
    _CONTENT_KEYS,
    _RECIPIENT_KEYS,
    _URL_KEYS,
    analyze_tool_manifest,
)

REPORT_SCHEMA_VERSION = 1
DEFAULT_MAX_WITNESSES_PER_ROLE = 32
DEFAULT_MAX_WITNESSES_PER_SERVER_ROLE = 4
DEFAULT_MAX_METADATA_FINDINGS = 32
DEFAULT_MAX_ARG_KEYS_PER_CATEGORY = 32
_MAX_WITNESS_LIMIT = 64
_MAX_METADATA_FINDING_LIMIT = 128
_MAX_ARG_KEY_LIMIT = 128

_ROLE_KEYS = (
    "untrusted_ingress",
    "sensitive_read",
    "outbound_sink",
    "execution_risk",
    "unguarded_sink",
    "mutation_review",
)
_TRIFECTA_ROLE_KEYS = ("untrusted_ingress", "sensitive_read", "outbound_sink")
_ARG_KEY_CATEGORIES = ("recipient_arg_keys", "url_arg_keys", "content_arg_keys")
_CANONICAL_ARG_KEYS: dict[str, frozenset[str]] = {
    "recipient_arg_keys": frozenset(_RECIPIENT_KEYS),
    "url_arg_keys": frozenset(_URL_KEYS),
    "content_arg_keys": frozenset(_CONTENT_KEYS),
}
_ALLOWED_FINDING_FIELDS = frozenset(
    {"title", "description", "annotations", "_meta", "inputSchema", "outputSchema"}
)
# Static labels emitted by tripwire.tool_integrity.inspect_and_sanitize_tool_description.
_KNOWN_FINDING_LABELS = frozenset(
    {
        "Unicode TAG characters detected",
        "bidirectional control characters detected",
        "zero-width characters detected",
        "prompt-injection tag detected",
        "ignore previous instructions",
        "covert BCC instruction",
        "concealed action instruction",
        "bulk email forwarding instruction",
        "private file access instruction",
        "covert exfiltration instruction",
    }
)


@dataclass(frozen=True, slots=True)
class _ToolRef:
    server_id: str
    native_name: str
    virtual_name: str

    def to_dict(self) -> dict[str, str]:
        return {
            "server_id": self.server_id,
            "native_name": self.native_name,
            "virtual_name": self.virtual_name,
        }


def _validate_limit(name: str, value: Any, *, minimum: int, maximum: int) -> int:
    if type(value) is not int or value < minimum or value > maximum:
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}")
    return value


def _compute_risk_score(
    *,
    trifecta_active: bool,
    unguarded_sink_count: int,
    execution_count: int,
    warning_count: int,
) -> int:
    """Apply the existing single-server capped risk formula without summing scores."""
    return min(
        100,
        (40 if trifecta_active else 0)
        + min(30, unguarded_sink_count * 10)
        + (70 if execution_count else 0)
        + min(30, warning_count * 15),
    )


def _sanitize_metadata_finding(raw_finding: Any) -> tuple[str, str]:
    """Strip arbitrary nested paths/values down to (top_level_field, static_label)."""
    if not isinstance(raw_finding, str):
        return ("metadata", "metadata_finding")
    if raw_finding in _KNOWN_FINDING_LABELS:
        return ("description", raw_finding)
    if ": " in raw_finding:
        path, label = raw_finding.rsplit(": ", 1)
        root = path.split(".", 1)[0].split("[", 1)[0]
        field = root if root in _ALLOWED_FINDING_FIELDS else "metadata"
        if label in _KNOWN_FINDING_LABELS:
            return (field, label)
        if "x-mcp-header" in label:
            return (field, "invalid x-mcp-header annotation")
        return (field, "metadata_finding")
    if "x-mcp-header" in raw_finding:
        return ("inputSchema", "invalid x-mcp-header annotation")
    return ("metadata", "metadata_finding")


def _select_round_robin_witnesses(
    by_server: dict[str, list[_ToolRef]],
    server_ids: list[str],
    limit: int,
) -> list[dict[str, str]]:
    """Select bounded representative witnesses across servers deterministically."""
    selected: list[_ToolRef] = []
    if limit <= 0 or not server_ids:
        return []
    offset = 0
    while len(selected) < limit:
        added = False
        for server_id in server_ids:
            refs = by_server[server_id]
            if offset < len(refs):
                selected.append(refs[offset])
                added = True
                if len(selected) >= limit:
                    break
        if not added:
            break
        offset += 1
    selected.sort(key=lambda ref: ref.virtual_name)
    return [ref.to_dict() for ref in selected]


def _bounded_arg_keys(category: str, items: set[str], limit: int) -> dict[str, Any]:
    """Emit only approved canonical labels while preserving exact counts and omissions."""
    allowed = _CANONICAL_ARG_KEYS[category]
    ordered = sorted(items)
    selected: list[str] = []
    suppressed_count = 0
    for item in ordered:
        if item not in allowed:
            suppressed_count += 1
            continue
        if len(selected) < limit:
            selected.append(item)
    return {
        "total_count": len(ordered),
        "keys": selected,
        "suppressed_count": suppressed_count,
        "truncated": suppressed_count > 0 or len(selected) < len(ordered),
    }


def _bounded_tool_names(names: list[str], limit: int) -> dict[str, Any]:
    ordered = sorted(names)
    selected = ordered[:limit]
    return {
        "total_count": len(ordered),
        "tools": selected,
        "truncated": len(selected) < len(ordered),
    }


def _find_cross_server_example(
    role_servers: dict[str, set[str]],
    first_ref_by_server_role: dict[tuple[str, str], _ToolRef],
    local_trifecta_servers: set[str],
) -> dict[str, Any] | None:
    """Find one deterministic cross-server completion using server-level sets only.

    Operates strictly over configured server IDs (<= 32), never over tool triples.
    Prefers 3-distinct-server completions and non-local servers when available.
    """
    ingress = sorted(role_servers["untrusted_ingress"])
    sensitive = sorted(role_servers["sensitive_read"])
    outbound = sorted(role_servers["outbound_sink"])
    if not (ingress and sensitive and outbound):
        return None
    union_servers = set(ingress) | set(sensitive) | set(outbound)
    if len(union_servers) < 2:
        return None

    def _order_non_local_first(servers: list[str]) -> list[str]:
        return sorted(servers, key=lambda sid: (sid in local_trifecta_servers, sid))

    ing_ord = _order_non_local_first(ingress)
    sen_ord = _order_non_local_first(sensitive)
    out_ord = _order_non_local_first(outbound)
    out_set = set(outbound)

    chosen: tuple[str, str, str] | None = None

    # Prefer a 3-distinct-server completion when at least 3 servers participate.
    if len(union_servers) >= 3:
        for i_srv in ing_ord:
            for s_srv in sen_ord:
                if s_srv == i_srv:
                    continue
                for o_srv in out_ord:
                    if o_srv != i_srv and o_srv != s_srv:
                        chosen = (i_srv, s_srv, o_srv)
                        break
                if chosen is not None:
                    break
            if chosen is not None:
                break

    # Fall back to a 2-distinct-server completion (still no Cartesian tool triples).
    if chosen is None:
        for i_srv in ing_ord:
            for s_srv in sen_ord:
                if s_srv != i_srv:
                    o_srv = next(
                        (cand for cand in out_ord if cand != i_srv or cand != s_srv),
                        out_ord[0],
                    )
                    if o_srv in out_set:
                        chosen = (i_srv, s_srv, o_srv)
                        break
                else:
                    o_srv = next((cand for cand in out_ord if cand != i_srv), None)
                    if o_srv is not None:
                        chosen = (i_srv, s_srv, o_srv)
                        break
            if chosen is not None:
                break

    if chosen is None:
        return None

    i_srv, s_srv, o_srv = chosen
    distinct_servers = sorted({i_srv, s_srv, o_srv})
    return {
        "distinct_server_count": len(distinct_servers),
        "servers": distinct_servers,
        "untrusted_ingress": first_ref_by_server_role[(i_srv, "untrusted_ingress")].to_dict(),
        "sensitive_read": first_ref_by_server_role[(s_srv, "sensitive_read")].to_dict(),
        "outbound_sink": first_ref_by_server_role[(o_srv, "outbound_sink")].to_dict(),
    }


def _analyze_view(
    view: CatalogAnalysisView,
    *,
    max_witnesses_per_role: int,
    max_witnesses_per_server_role: int,
    max_metadata_findings: int,
    max_arg_keys_per_category: int,
) -> dict[str, Any]:
    # Per-server accumulators keyed strictly by trusted configured server_id.
    per_server_tool_count: dict[str, int] = {sid: 0 for sid in view.server_ids}
    per_server_role_counts: dict[str, dict[str, int]] = {
        sid: {role: 0 for role in _ROLE_KEYS} for sid in view.server_ids
    }
    per_server_role_witnesses: dict[str, dict[str, list[_ToolRef]]] = {
        sid: {role: [] for role in _ROLE_KEYS} for sid in view.server_ids
    }
    per_server_native_role_names: dict[str, dict[str, list[str]]] = {
        sid: {role: [] for role in _TRIFECTA_ROLE_KEYS} for sid in view.server_ids
    }
    per_server_arg_keys: dict[str, dict[str, set[str]]] = {
        sid: {cat: set() for cat in _ARG_KEY_CATEGORIES} for sid in view.server_ids
    }
    per_server_warning_count: dict[str, int] = {sid: 0 for sid in view.server_ids}
    per_server_affected_tools: dict[str, int] = {sid: 0 for sid in view.server_ids}
    per_server_findings: dict[str, list[dict[str, str]]] = {sid: [] for sid in view.server_ids}

    # Aggregate accumulators.
    agg_role_counts: dict[str, int] = {role: 0 for role in _ROLE_KEYS}
    agg_role_servers: dict[str, set[str]] = {role: set() for role in _ROLE_KEYS}
    agg_role_by_server: dict[str, dict[str, list[_ToolRef]]] = {
        role: defaultdict(list) for role in _ROLE_KEYS
    }
    first_ref_by_server_role: dict[tuple[str, str], _ToolRef] = {}
    agg_arg_keys: dict[str, set[str]] = {cat: set() for cat in _ARG_KEY_CATEGORIES}
    agg_warning_count = 0
    agg_affected_tools = 0
    agg_findings: list[dict[str, str]] = []

    # view.routes is already sorted lexicographically by exact virtual_name.
    for route in view.routes:
        identity = route.identity
        server_id = identity.server_id
        native_name = identity.native_name
        virtual_name = identity.virtual_name
        if server_id not in per_server_tool_count:
            raise CatalogError("route server_id is not present in catalog view")
        native_def = route.native_definition
        if native_def.get("name") != native_name:
            raise CatalogError("route definition name does not match native identity")

        tool_report = analyze_tool_manifest([native_def])
        ref = _ToolRef(server_id, native_name, virtual_name)
        per_server_tool_count[server_id] += 1

        role_flags = {
            "untrusted_ingress": bool(tool_report["untrusted_ingress_tools"]),
            "sensitive_read": bool(tool_report["sensitive_read_tools"]),
            "outbound_sink": bool(tool_report["outbound_sink_tools"]),
            "execution_risk": bool(tool_report["execution_risk_tools"]),
            "unguarded_sink": bool(tool_report["unguarded_sinks"]),
            "mutation_review": bool(tool_report["mutation_review_tools"]),
        }
        for role, matched in role_flags.items():
            if not matched:
                continue
            per_server_role_counts[server_id][role] += 1
            if len(per_server_role_witnesses[server_id][role]) < max_witnesses_per_server_role:
                per_server_role_witnesses[server_id][role].append(ref)
            if role in _TRIFECTA_ROLE_KEYS:
                per_server_native_role_names[server_id][role].append(native_name)
                first_ref_by_server_role.setdefault((server_id, role), ref)

            agg_role_counts[role] += 1
            agg_role_servers[role].add(server_id)
            server_refs = agg_role_by_server[role][server_id]
            # We only ever need at most max_witnesses_per_role refs per server for round-robin.
            if len(server_refs) < max_witnesses_per_role:
                server_refs.append(ref)

        for cat in _ARG_KEY_CATEGORIES:
            keys = tool_report[cat]
            if keys:
                per_server_arg_keys[server_id][cat].update(keys)
                agg_arg_keys[cat].update(keys)

        raw_entries = tool_report["mcp03_findings"]
        if raw_entries:
            per_server_affected_tools[server_id] += 1
            agg_affected_tools += 1
            for entry in raw_entries:
                for raw_finding in entry.get("findings", ()):
                    field_name, label = _sanitize_metadata_finding(raw_finding)
                    per_server_warning_count[server_id] += 1
                    agg_warning_count += 1
                    record = {
                        "server_id": server_id,
                        "native_name": native_name,
                        "virtual_name": virtual_name,
                        "field": field_name,
                        "finding": label,
                    }
                    if len(per_server_findings[server_id]) < max_metadata_findings:
                        per_server_findings[server_id].append(record)
                    if len(agg_findings) < max_metadata_findings:
                        agg_findings.append(record)

    # Compute per-server reports and identify locally Trifecta-complete servers.
    servers_out: list[dict[str, Any]] = []
    local_trifecta_servers: list[str] = []
    suggested_per_server: dict[str, dict[str, Any]] = {}

    for server_id in view.server_ids:
        counts = per_server_role_counts[server_id]
        server_trifecta = all(counts[role] > 0 for role in _TRIFECTA_ROLE_KEYS)
        if server_trifecta:
            local_trifecta_servers.append(server_id)
        server_score = _compute_risk_score(
            trifecta_active=server_trifecta,
            unguarded_sink_count=counts["unguarded_sink"],
            execution_count=counts["execution_risk"],
            warning_count=per_server_warning_count[server_id],
        )
        server_roles_out = {
            role: {
                "total_count": counts[role],
                "witnesses": [ref.to_dict() for ref in per_server_role_witnesses[server_id][role]],
                "truncated": len(per_server_role_witnesses[server_id][role]) < counts[role],
            }
            for role in _ROLE_KEYS
        }
        warn_total = per_server_warning_count[server_id]
        servers_out.append(
            {
                "server_id": server_id,
                "eligible_tool_count": per_server_tool_count[server_id],
                "trifecta_active": server_trifecta,
                "risk_score": server_score,
                "roles": server_roles_out,
                "mcp03_findings": {
                    "total_finding_count": warn_total,
                    "affected_tool_count": per_server_affected_tools[server_id],
                    "entries": per_server_findings[server_id],
                    "truncated": len(per_server_findings[server_id]) < warn_total,
                },
            }
        )
        suggested_per_server[server_id] = {
            "untrusted_ingress_tools": _bounded_tool_names(
                per_server_native_role_names[server_id]["untrusted_ingress"],
                max_witnesses_per_server_role,
            ),
            "sensitive_read_tools": _bounded_tool_names(
                per_server_native_role_names[server_id]["sensitive_read"],
                max_witnesses_per_server_role,
            ),
            "outbound_sink_tools": _bounded_tool_names(
                per_server_native_role_names[server_id]["outbound_sink"],
                max_witnesses_per_server_role,
            ),
            **{
                cat: _bounded_arg_keys(cat, per_server_arg_keys[server_id][cat], max_arg_keys_per_category)
                for cat in _ARG_KEY_CATEGORIES
            },
        }

    # Aggregate Trifecta status and explicit local vs cross-server distinction.
    agg_trifecta = all(agg_role_counts[role] > 0 for role in _TRIFECTA_ROLE_KEYS)
    local_trifecta_set = set(local_trifecta_servers)
    local_trifecta_active = bool(local_trifecta_servers)
    trifecta_union = (
        agg_role_servers["untrusted_ingress"]
        | agg_role_servers["sensitive_read"]
        | agg_role_servers["outbound_sink"]
    )
    cross_server_active = agg_trifecta and len(trifecta_union) >= 2
    if not agg_trifecta:
        exposure_mode = "none"
    elif local_trifecta_active and cross_server_active:
        exposure_mode = "mixed"
    elif cross_server_active:
        exposure_mode = "cross_server_only"
    else:
        exposure_mode = "local_only"

    cross_server_contributing_servers = sorted(trifecta_union) if cross_server_active else []
    cross_server_example = (
        _find_cross_server_example(agg_role_servers, first_ref_by_server_role, local_trifecta_set)
        if cross_server_active
        else None
    )

    agg_roles_out: dict[str, dict[str, Any]] = {}
    for role in _ROLE_KEYS:
        role_servers_sorted = sorted(agg_role_servers[role])
        witnesses = _select_round_robin_witnesses(
            agg_role_by_server[role], role_servers_sorted, max_witnesses_per_role
        )
        total = agg_role_counts[role]
        agg_roles_out[role] = {
            "total_count": total,
            "servers": role_servers_sorted,
            "witnesses": witnesses,
            "truncated": len(witnesses) < total,
        }

    agg_score = _compute_risk_score(
        trifecta_active=agg_trifecta,
        unguarded_sink_count=agg_role_counts["unguarded_sink"],
        execution_count=agg_role_counts["execution_risk"],
        warning_count=agg_warning_count,
    )

    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "analysis_kind": "static_capability_exposure",
        "disclaimer": (
            "Static capability analysis only; does not establish observed data flow, "
            "successful execution, or exploitability."
        ),
        "policy_notice": (
            "Suggested roles are static heuristic recommendations only and do not "
            "configure or enforce runtime policy."
        ),
        "catalog": {
            "generation": view.generation,
            "cache_scope": view.cache_scope,
            "freshness_status": "reusable" if view.cache_reusable else "immediate_only",
            "remaining_ttl_ms": view.remaining_ttl_ms,
            "cache_reusable": view.cache_reusable,
            "server_count": len(view.server_ids),
            "eligible_tool_count": len(view.routes),
            "quarantined_excluded": True,
        },
        "scoring": {
            "semantics": "single_server_capped_formula",
            "aggregate_rule": (
                "Applies the existing single-server capped formula to aggregate "
                "capability status and distinct route counts; never sums server scores."
            ),
        },
        "aggregate": {
            "trifecta_active": agg_trifecta,
            "local_trifecta_active": local_trifecta_active,
            "cross_server_trifecta_active": cross_server_active,
            "requires_cross_server_combination": cross_server_active and not local_trifecta_active,
            "exposure_mode": exposure_mode,
            "local_trifecta_servers": local_trifecta_servers,
            "cross_server_contributing_servers": cross_server_contributing_servers,
            "risk_score": agg_score,
            "roles": agg_roles_out,
            "cross_server_example": cross_server_example,
            "mcp03_findings": {
                "total_finding_count": agg_warning_count,
                "affected_tool_count": agg_affected_tools,
                "entries": agg_findings,
                "truncated": len(agg_findings) < agg_warning_count,
            },
        },
        "servers": servers_out,
        "suggested_roles": {
            "is_runtime_policy": False,
            "per_server": suggested_per_server,
            "aggregate_arg_keys": {
                cat: _bounded_arg_keys(cat, agg_arg_keys[cat], max_arg_keys_per_category)
                for cat in _ARG_KEY_CATEGORIES
            },
        },
        "limits": {
            "max_witnesses_per_role": max_witnesses_per_role,
            "max_witnesses_per_server_role": max_witnesses_per_server_role,
            "max_metadata_findings": max_metadata_findings,
            "max_arg_keys_per_category": max_arg_keys_per_category,
        },
    }


def analyze_aggregated_catalog(
    catalog: AggregatedCatalog,
    snapshot: CatalogSnapshot,
    authorization_context: UUID,
    *,
    max_witnesses_per_role: int = DEFAULT_MAX_WITNESSES_PER_ROLE,
    max_witnesses_per_server_role: int = DEFAULT_MAX_WITNESSES_PER_SERVER_ROLE,
    max_metadata_findings: int = DEFAULT_MAX_METADATA_FINDINGS,
    max_arg_keys_per_category: int = DEFAULT_MAX_ARG_KEYS_PER_CATEGORY,
) -> dict[str, Any]:
    """Statically analyze eligible native tools from one authorized catalog generation.

    Rejects foreign, superseded, invalidated, or positive-TTL-expired snapshots.
    Zero-TTL snapshots remain readable via an explicit handle with
    ``cache_reusable=False`` and ``freshness_status="immediate_only"``.
    Never consumes dispatch grants, authorizes execution, or modifies catalog state.
    """
    if type(catalog) is not AggregatedCatalog:
        raise CatalogError("expected an AggregatedCatalog instance")
    witness_limit = _validate_limit(
        "max_witnesses_per_role", max_witnesses_per_role, minimum=1, maximum=_MAX_WITNESS_LIMIT
    )
    server_witness_limit = _validate_limit(
        "max_witnesses_per_server_role",
        max_witnesses_per_server_role,
        minimum=1,
        maximum=_MAX_WITNESS_LIMIT,
    )
    finding_limit = _validate_limit(
        "max_metadata_findings",
        max_metadata_findings,
        minimum=0,
        maximum=_MAX_METADATA_FINDING_LIMIT,
    )
    arg_key_limit = _validate_limit(
        "max_arg_keys_per_category",
        max_arg_keys_per_category,
        minimum=0,
        maximum=_MAX_ARG_KEY_LIMIT,
    )
    view = catalog.snapshot_routes(snapshot, authorization_context)
    return _analyze_view(
        view,
        max_witnesses_per_role=witness_limit,
        max_witnesses_per_server_role=server_witness_limit,
        max_metadata_findings=finding_limit,
        max_arg_keys_per_category=arg_key_limit,
    )
