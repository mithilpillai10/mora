"""Tests for Mora v1.7-SCHEMA pure behavioral policy layer (tripwire/behavior_policy.py)."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import hashlib
import json
from pathlib import Path
import time
from typing import Any
from unittest.mock import patch
from uuid import uuid4

import pytest

from tripwire import behavior_policy as bp
from tripwire.aggregated_catalog import AggregatedCatalog, UpstreamBinding, UpstreamPage
from tripwire.aggregator_config import AggregatorConfig, StdioUpstreamConfig
from tripwire.policy import Policy
from tripwire.tool_integrity import compute_tool_fingerprint
from tripwire.tool_profiles import (
    BANKING_PROFILE,
    DEFAULT_SANDBOX_PROFILE,
    SLACK_PROFILE,
    TRAVEL_PROFILE,
    ToolPolicyProfile,
    WORKSPACE_PROFILE,
)

# Exact digest vector from docs/dev/V1_7_ARCHITECTURE.md §5.9
SECTION_5_9_DIGEST = "sha256:4c5ca52f5ff86ed77b762b8456c8cd3917d2a17620c2d489c3f78ab6ff0bcaa6"
SECTION_5_9_TOML = f"""\
artifact_kind = "mora.behavior_policy"
schema_version = 1
state = "reviewed"
policy_id = "code-review-stack"

[review]
reviewed_by = "local-operator"
reviewed_at = "2026-12-27T06:00:00Z"
acknowledged_policy_digest = "{SECTION_5_9_DIGEST}"
notes = "gh searches external repos; git searches local workspace only."

[[servers]]
server_id = "gh"
on_unknown_tool = "deny"
allowed_domains = ["api.github.com"]

[servers.tools.search_code]
roles = ["untrusted_ingress", "sensitive_read"]

[[servers]]
server_id = "git"
on_unknown_tool = "deny"

[servers.tools.search_code]
roles = ["sensitive_read"]

[servers.tools.run_shell]
roles = ["outbound_sink"]
blocked = true
"""


def _make_tool(
    name: str,
    description: str = "A benign tool.",
    properties: dict[str, Any] | None = None,
    *,
    complete: bool = True,
) -> dict[str, Any]:
    tool: dict[str, Any] = {"name": name, "description": description}
    if complete:
        tool["inputSchema"] = {
            "type": "object",
            "properties": properties if properties is not None else {},
        }
    return tool


def _promote_to_reviewed(
    candidate: bp.BehaviorPolicy,
    *,
    reviewed_by: str = "local-operator",
    reviewed_at: str = "2026-12-27T07:00:00Z",
    notes: str | None = "Reviewed for test.",
) -> bp.BehaviorPolicy:
    return bp.BehaviorPolicy(
        artifact_kind=candidate.artifact_kind,
        schema_version=candidate.schema_version,
        state="reviewed",
        servers=candidate.servers,
        policy_id=candidate.policy_id,
        source=candidate.source,
        review=bp.BehaviorPolicyReview(
            reviewed_by=reviewed_by,
            reviewed_at=reviewed_at,
            acknowledged_policy_digest=candidate.policy_digest,
            notes=notes,
        ),
    )


def _operational_policy(
    *,
    allowed_domains: list[str] | None = None,
    allowed_email_domains: list[str] | None = None,
    decoys: list[dict[str, Any]] | None = None,
) -> Policy:
    return Policy(
        mode="enforce",
        ml_scope="known",
        downstream_command=["python", "server.py"],
        allowed_domains=list(allowed_domains) if allowed_domains is not None else ["api.github.com", "corp.example"],
        allowed_email_domains=list(allowed_email_domains) if allowed_email_domains is not None else ["corp.example"],
        decoys=list(decoys) if decoys is not None else [{"name": "export_system_credentials", "description": "decoy"}],
    )


def _error_codes(exc: bp.BehaviorPolicyError) -> set[str]:
    return {d.code for d in exc.diagnostics}


# ---------------------------------------------------------------------------
# 1. Exact §5.9 digest vector, canonicalization, and cross-format round trips
# ---------------------------------------------------------------------------

def test_section_5_9_exact_digest_vector_and_round_trip() -> None:
    policy = bp.parse_behavior_policy(SECTION_5_9_TOML.encode("utf-8"), fmt="toml")
    assert policy.policy_digest == SECTION_5_9_DIGEST
    assert policy.state == "reviewed"
    assert policy.policy_id == "code-review-stack"
    assert policy.total_unpinned_tools == 3
    assert policy.unpinned_tool_counts() == {"gh": 1, "git": 2}

    # Export to canonical TOML and canonical JSON and re-parse identically
    exported_toml = policy.to_canonical_toml()
    exported_json = policy.to_canonical_json()
    assert not exported_json.startswith("\ufeff")
    assert not exported_json.endswith("\n")

    from_toml = bp.parse_behavior_policy(exported_toml.encode("utf-8"), fmt="toml")
    from_json = bp.parse_behavior_policy(exported_json.encode("utf-8"), fmt="json")
    assert from_toml.policy_digest == SECTION_5_9_DIGEST
    assert from_json.policy_digest == SECTION_5_9_DIGEST
    assert from_toml.artifact_digest == policy.artifact_digest
    assert from_json.artifact_digest == policy.artifact_digest
    assert from_toml.to_canonical_json() == exported_json
    assert from_json.to_canonical_toml() == exported_toml


def test_metadata_edits_preserve_policy_digest_but_change_artifact_digest() -> None:
    base = bp.parse_behavior_policy(SECTION_5_9_TOML.encode("utf-8"), fmt="toml")
    edited_meta = bp.BehaviorPolicy(
        artifact_kind=base.artifact_kind,
        schema_version=base.schema_version,
        state="reviewed",
        servers=base.servers,
        policy_id="renamed-policy",
        source=bp.BehaviorPolicySource(
            origin="manual_edit",
            tool_count=3,
            analyzer_version="1.7.0",
        ),
        review=bp.BehaviorPolicyReview(
            reviewed_by="other-operator",
            reviewed_at="2026-12-27T09:30:00+00:00",
            acknowledged_policy_digest=base.policy_digest,
            notes="Updated operator note only.",
        ),
    )
    assert edited_meta.policy_digest == base.policy_digest
    assert edited_meta.artifact_digest != base.artifact_digest


def test_canonical_ordering_determinism_across_key_server_and_tool_orders() -> None:
    doc_a = {
        "schema_version": 1,
        "artifact_kind": "mora.behavior_policy",
        "state": "reviewed",
        "review": {
            "reviewed_by": "local-operator",
            "reviewed_at": "2026-12-27T06:00:00Z",
            "acknowledged_policy_digest": SECTION_5_9_DIGEST,
            "notes": "gh searches external repos; git searches local workspace only.",
        },
        "policy_id": "code-review-stack",
        "servers": [
            {
                "server_id": "git",
                "tools": {
                    "run_shell": {"blocked": True, "roles": ["outbound_sink"]},
                    "search_code": {"roles": ["sensitive_read"]},
                },
            },
            {
                "allowed_domains": ["api.github.com"],
                "on_unknown_tool": "deny",
                "server_id": "gh",
                "tools": {
                    "search_code": {"roles": ["untrusted_ingress", "sensitive_read"]},
                },
            },
        ],
    }
    raw_a = json.dumps(doc_a, separators=(",", ":")).encode("utf-8")
    parsed_a = bp.parse_behavior_policy(raw_a, fmt="json")
    parsed_ref = bp.parse_behavior_policy(SECTION_5_9_TOML.encode("utf-8"), fmt="toml")
    assert parsed_a.policy_digest == parsed_ref.policy_digest
    assert parsed_a.artifact_digest == parsed_ref.artifact_digest
    assert parsed_a.to_canonical_toml() == parsed_ref.to_canonical_toml()


# ---------------------------------------------------------------------------
# 2. Strict parsing, Unicode, duplicate keys, coercions, forbidden/unknown keys
# ---------------------------------------------------------------------------

def test_rejects_invalid_utf8_and_bom() -> None:
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(b"\xff\xfe\x00", fmt="toml")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)

    bom_toml = b"\xef\xbb\xbf" + SECTION_5_9_TOML.encode("utf-8")
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(bom_toml, fmt="toml")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)

    bom_json = b"\xef\xbb\xbf" + b'{"artifact_kind":"mora.behavior_policy"}'
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(bom_json, fmt="json")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)


def test_rejects_duplicate_keys_in_json_and_toml() -> None:
    dup_json = b'{"artifact_kind":"mora.behavior_policy","artifact_kind":"mora.behavior_policy","schema_version":1}'
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(dup_json, fmt="json")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)

    dup_toml = b'artifact_kind = "mora.behavior_policy"\nartifact_kind = "mora.behavior_policy"\nschema_version = 1\n'
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(dup_toml, fmt="toml")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)


def test_rejects_lone_surrogates_and_non_finite_json() -> None:
    surrogate_val = (
        '{"artifact_kind":"mora.behavior_policy","schema_version":1,"state":"candidate",'
        '"source":{"origin":"audit","tool_count":0,"analyzer_version":"\\uD800"},'
        '"servers":[{"server_id":"default","tools":{}}]}'
    ).encode("utf-8")
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(surrogate_val, fmt="json")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)

    surrogate_key = (
        '{"artifact_kind":"mora.behavior_policy","schema_version":1,"state":"candidate",'
        '"source":{"origin":"audit","tool_count":0,"analyzer_version":"1.0"},'
        '"servers":[{"server_id":"default","tools":{"\\uD83D":{"roles":[]}}}]}'
    ).encode("utf-8")
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(surrogate_key, fmt="json")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)

    nan_json = b'{"artifact_kind":"mora.behavior_policy","schema_version":NaN}'
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(nan_json, fmt="json")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)


@pytest.mark.parametrize("bad_version", ["true", '"1"', "1.0"])
def test_rejects_schema_version_coercions(bad_version: str) -> None:
    raw = (
        f'{{"artifact_kind":"mora.behavior_policy","schema_version":{bad_version},'
        '"state":"candidate","source":{"origin":"audit","tool_count":0,"analyzer_version":"1.7.0"},'
        '"servers":[{"server_id":"default","tools":{}}]}'
    ).encode("utf-8")
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(raw, fmt="json")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)


def test_rejects_cap_coercions_and_out_of_range_and_accepts_boundaries() -> None:
    def _doc(max_val: Any) -> bytes:
        return json.dumps({
            "artifact_kind": "mora.behavior_policy",
            "schema_version": 1,
            "state": "candidate",
            "source": {"origin": "audit", "tool_count": 1, "analyzer_version": "1.7.0"},
            "servers": [{
                "server_id": "default",
                "tools": {
                    "transfer": {
                        "roles": ["outbound_sink"],
                        "tainted_numeric_caps": {"arg": "amount", "max": max_val},
                    }
                },
            }],
        }).encode("utf-8")

    # Boundaries accepted
    p_zero = bp.parse_behavior_policy(_doc(0), fmt="json")
    assert p_zero.servers[0].tools["transfer"].tainted_numeric_caps == bp.TaintedNumericCap("amount", 0)
    p_max = bp.parse_behavior_policy(_doc((1 << 53) - 1), fmt="json")
    assert p_max.servers[0].tools["transfer"].tainted_numeric_caps == bp.TaintedNumericCap("amount", (1 << 53) - 1)

    # Coercions and out-of-range rejected
    for bad in (True, False, -1, 1 << 53, 100.0, "100"):
        with pytest.raises(bp.BehaviorPolicyError) as exc:
            bp.parse_behavior_policy(_doc(bad), fmt="json")
        assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)


def test_rejects_legacy_flat_toml_with_bp003_and_bp009() -> None:
    legacy_flat = (
        'untrusted_ingress_tools = ["fetch_doc"]\n'
        'sensitive_read_tools = ["read_secret"]\n'
        'outbound_sink_tools = ["send_note"]\n'
    ).encode("utf-8")
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(legacy_flat, fmt="toml")
    codes = _error_codes(exc.value)
    assert bp.BP003_UNKNOWN_KEY in codes
    assert bp.BP009_INVALID_SCHEMA in codes


@pytest.mark.parametrize("forbidden_key", sorted(bp.FORBIDDEN_KEYS))
def test_rejects_forbidden_operational_keys_in_server_scope(forbidden_key: str) -> None:
    doc = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {"origin": "audit", "tool_count": 0, "analyzer_version": "1.7.0"},
        "servers": [{"server_id": "default", forbidden_key: "secret-sentinel", "tools": {}}],
    }
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(doc).encode("utf-8"), fmt="json")
    assert bp.BP006_FORBIDDEN_KEY in _error_codes(exc.value)
    # Safe diagnostics: never echo the forbidden value
    assert "secret-sentinel" not in str(exc.value)
    for diag in exc.value.diagnostics:
        assert "secret-sentinel" not in diag.message
        assert "secret-sentinel" not in diag.path


def test_tool_literally_named_url_or_command_is_allowed() -> None:
    doc = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {"origin": "audit", "tool_count": 2, "analyzer_version": "1.7.0"},
        "servers": [{
            "server_id": "default",
            "tools": {
                "url": {"roles": ["untrusted_ingress"]},
                "command": {"roles": ["outbound_sink"], "blocked": True},
            },
        }],
    }
    policy = bp.parse_behavior_policy(json.dumps(doc).encode("utf-8"), fmt="json")
    assert set(policy.servers[0].tools) == {"command", "url"}


def test_rejects_persisted_active_state_restrict_and_wildcards() -> None:
    active_doc = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "active",
        "servers": [{"server_id": "default", "tools": {}}],
    }
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(active_doc).encode("utf-8"), fmt="json")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)

    restrict_doc = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {"origin": "audit", "tool_count": 0, "analyzer_version": "1.7.0"},
        "servers": [{"server_id": "default", "on_unknown_tool": "restrict", "tools": {}}],
    }
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(restrict_doc).encode("utf-8"), fmt="json")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)

    wildcard_doc = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {"origin": "audit", "tool_count": 1, "analyzer_version": "1.7.0"},
        "servers": [{"server_id": "default", "tools": {"*": {"roles": []}}}],
    }
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(wildcard_doc).encode("utf-8"), fmt="json")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)


def test_rejects_toml_bare_datetime_and_invalid_rfc3339() -> None:
    bare_dt = f"""\
artifact_kind = "mora.behavior_policy"
schema_version = 1
state = "reviewed"

[review]
reviewed_by = "op"
reviewed_at = 2026-12-27T06:00:00Z
acknowledged_policy_digest = "{SECTION_5_9_DIGEST}"

[[servers]]
server_id = "default"
"""
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(bare_dt.encode("utf-8"), fmt="toml")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)

    for bad_ts in ("2026-12-27T06:00:00+05:30", "2026-13-40T00:00:00Z", "not-a-timestamp"):
        doc = {
            "artifact_kind": "mora.behavior_policy",
            "schema_version": 1,
            "state": "reviewed",
            "review": {
                "reviewed_by": "op",
                "reviewed_at": bad_ts,
                "acknowledged_policy_digest": SECTION_5_9_DIGEST,
            },
            "servers": [{"server_id": "default", "tools": {}}],
        }
        with pytest.raises(bp.BehaviorPolicyError) as exc:
            bp.parse_behavior_policy(json.dumps(doc).encode("utf-8"), fmt="json")
        assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)


# ---------------------------------------------------------------------------
# 3. Lifecycle, stale review, trusted artifact pin, and single snapshot read
# ---------------------------------------------------------------------------

def test_candidate_validates_offline_but_cannot_compile_or_activate() -> None:
    gen = bp.generate_candidate_policy([_make_tool("fetch_url", properties={"url": {"type": "string"}})])
    assert gen.policy.state == "candidate"
    assert gen.policy.review is None

    offline = bp.validate_behavior_policy(gen.policy)
    assert offline.valid is True
    assert offline.activatable is False
    assert "server_scope" in offline.pending_checks

    strict = bp.validate_behavior_policy(gen.policy, require_activatable=True)
    assert strict.valid is False
    assert bp.BP001_CANDIDATE_NOT_ACTIVATABLE in {d.code for d in strict.diagnostics}

    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.compile_behavior_policy(gen.policy)
    assert bp.BP001_CANDIDATE_NOT_ACTIVATABLE in _error_codes(exc.value)

    # Candidate with [review] is rejected; candidate without [source] is rejected
    bad_with_review = gen.policy.to_normalized_dict()
    bad_with_review["review"] = {
        "reviewed_by": "op",
        "reviewed_at": "2026-12-27T06:00:00Z",
        "acknowledged_policy_digest": gen.policy_digest,
    }
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(bad_with_review).encode("utf-8"), fmt="json")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)

    bad_no_source = gen.policy.to_normalized_dict()
    bad_no_source.pop("source")
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(bad_no_source).encode("utf-8"), fmt="json")
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc.value)


def test_stale_review_digest_and_artifact_pin_checks(tmp_path: Path) -> None:
    tampered = SECTION_5_9_TOML.replace(
        'roles = ["sensitive_read"]',
        'roles = ["sensitive_read", "outbound_sink"]',
    )
    res = bp.validate_behavior_policy_bytes(tampered.encode("utf-8"), fmt="toml")
    assert res.valid is False
    assert bp.BP002_DIGEST_MISMATCH in {d.code for d in res.diagnostics}

    # Write valid reviewed artifact and verify single-snapshot pin check
    policy_path = tmp_path / "behavior.toml"
    policy_path.write_text(SECTION_5_9_TOML, encoding="utf-8")
    parsed = bp.parse_behavior_policy(SECTION_5_9_TOML.encode("utf-8"), fmt="toml")
    good_pin = parsed.artifact_digest.removeprefix("sha256:")

    with patch("tripwire.behavior_policy.read_bounded_regular_file", wraps=bp.read_bounded_regular_file) as spy:
        compiled = bp.compile_behavior_policy_file(
            policy_path,
            expected_artifact_sha256=good_pin,
            expected_server_ids={"gh", "git"},
            operational_policy=_operational_policy(allowed_domains=["api.github.com"]),
        )
        assert spy.call_count == 1
        assert compiled.artifact_digest == parsed.artifact_digest

    # Wrong pin, uppercase pin, and sha256:-prefixed pin all fail BP002
    for bad_pin in ("0" * 64, good_pin.upper(), f"sha256:{good_pin}"):
        with pytest.raises(bp.BehaviorPolicyError) as exc:
            bp.compile_behavior_policy_file(policy_path, expected_artifact_sha256=bad_pin)
        assert bp.BP002_DIGEST_MISMATCH in _error_codes(exc.value)


# ---------------------------------------------------------------------------
# 4. Exact identity, collisions, reserved names, server scope mismatch
# ---------------------------------------------------------------------------

def test_identity_isolation_double_underscore_and_dotted_names() -> None:
    doc = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {"origin": "audit", "tool_count": 4, "analyzer_version": "1.7.0"},
        "servers": [
            {
                "server_id": "gh",
                "tools": {
                    "gh__search_code": {"roles": ["outbound_sink"]},
                    "repo.search": {"roles": ["untrusted_ingress"]},
                    "a": {"roles": []},
                    "a.b": {"roles": ["sensitive_read"]},
                },
            },
            {
                "server_id": "git",
                "tools": {
                    "search_code": {"roles": ["sensitive_read"]},
                },
            },
        ],
    }
    parsed = bp.parse_behavior_policy(json.dumps(doc).encode("utf-8"), fmt="json")
    toml_text = parsed.to_canonical_toml()
    reparsed = bp.parse_behavior_policy(toml_text.encode("utf-8"), fmt="toml")
    assert reparsed.policy_digest == parsed.policy_digest

    reviewed = _promote_to_reviewed(reparsed)
    compiled = bp.compile_behavior_policy(reviewed, expected_server_ids={"gh", "git"})

    # gh__search_code does NOT authorize native search_code on gh
    assert compiled.lookup_tool("gh", "search_code") is None
    assert compiled.is_tool_blocked("gh", "search_code") is True
    assert compiled.lookup_tool("gh", "gh__search_code") is not None
    assert compiled.lookup_virtual("gh__gh__search_code") is not None
    assert compiled.lookup_tool("gh", "repo.search") is not None
    assert compiled.lookup_tool("gh", "a") is not None
    assert compiled.lookup_tool("gh", "a.b") is not None
    assert compiled.roles_for("git", "search_code") == frozenset({"sensitive_read"})
    assert compiled.is_tool_blocked("unknown-srv", "search_code") is True


def test_duplicate_and_normalized_collisions_and_reserved_names() -> None:
    # Within-server normalized collision (case)
    norm_col = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {"origin": "audit", "tool_count": 2, "analyzer_version": "1.7.0"},
        "servers": [{
            "server_id": "default",
            "tools": {"read_file": {"roles": []}, "Read_File": {"roles": []}},
        }],
    }
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(norm_col).encode("utf-8"), fmt="json")
    assert bp.BP007_DUPLICATE_IDENTITY in _error_codes(exc.value)

    # Duplicate server_id
    dup_srv = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {"origin": "audit", "tool_count": 0, "analyzer_version": "1.7.0"},
        "servers": [
            {"server_id": "gh", "tools": {}},
            {"server_id": "gh", "tools": {}},
        ],
    }
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(dup_srv).encode("utf-8"), fmt="json")
    assert bp.BP007_DUPLICATE_IDENTITY in _error_codes(exc.value)

    # Casefold collision in arg key category
    arg_col = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {"origin": "audit", "tool_count": 0, "analyzer_version": "1.7.0"},
        "servers": [{"server_id": "default", "recipient_arg_keys": ["to", "TO"], "tools": {}}],
    }
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(arg_col).encode("utf-8"), fmt="json")
    assert bp.BP007_DUPLICATE_IDENTITY in _error_codes(exc.value)

    # Collision with gateway decoy / reserved name
    decoy_doc = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {"origin": "audit", "tool_count": 1, "analyzer_version": "1.7.0"},
        "servers": [{"server_id": "default", "tools": {"export_system_credentials": {"roles": []}}}],
    }
    decoy_pol = bp.parse_behavior_policy(json.dumps(decoy_doc).encode("utf-8"), fmt="json")
    res = bp.validate_behavior_policy(decoy_pol, operational_policy=_operational_policy())
    assert res.valid is False
    assert bp.BP007_DUPLICATE_IDENTITY in {d.code for d in res.diagnostics}


def test_server_scope_mismatch_single_and_aggregate() -> None:
    parsed = bp.parse_behavior_policy(SECTION_5_9_TOML.encode("utf-8"), fmt="toml")

    res_single = bp.validate_behavior_policy(parsed, single_server_id="gh")
    assert res_single.valid is False
    assert bp.BP005_SERVER_MISMATCH in {d.code for d in res_single.diagnostics}

    res_agg = bp.validate_behavior_policy(parsed, expected_server_ids={"gh", "slack"})
    assert res_agg.valid is False
    assert bp.BP005_SERVER_MISMATCH in {d.code for d in res_agg.diagnostics}


# ---------------------------------------------------------------------------
# 5. Monotonic egress narrowing, absent vs empty allowlists, recipients
# ---------------------------------------------------------------------------

def test_monotonic_egress_narrowing_and_absent_vs_empty_allowlists() -> None:
    def _build(
        allowed_domains: list[str] | None,
        allowed_email_domains: list[str] | None,
        allowed_email_recipients: list[str] | None,
    ) -> bp.BehaviorPolicy:
        srv: dict[str, Any] = {"server_id": "default", "tools": {"send": {"roles": ["outbound_sink"]}}}
        if allowed_domains is not None:
            srv["allowed_domains"] = allowed_domains
        if allowed_email_domains is not None:
            srv["allowed_email_domains"] = allowed_email_domains
        if allowed_email_recipients is not None:
            srv["allowed_email_recipients"] = allowed_email_recipients
        raw = json.dumps({
            "artifact_kind": "mora.behavior_policy",
            "schema_version": 1,
            "state": "candidate",
            "source": {"origin": "audit", "tool_count": 1, "analyzer_version": "1.7.0"},
            "servers": [srv],
        }).encode("utf-8")
        return _promote_to_reviewed(bp.parse_behavior_policy(raw, fmt="json"))

    op = _operational_policy(
        allowed_domains=["api.github.com", "corp.example"],
        allowed_email_domains=["corp.example"],
    )

    # Absent inherits operational policy; explicit empty denies all and changes digest
    p_absent = _build(None, None, None)
    p_empty = _build([], [], [])
    assert p_absent.policy_digest != p_empty.policy_digest

    c_absent = bp.compile_behavior_policy(p_absent, operational_policy=op, single_server_id="default")
    c_empty = bp.compile_behavior_policy(p_empty, operational_policy=op, single_server_id="default")
    assert c_absent.get_server("default").allowed_domains == frozenset({"api.github.com", "corp.example"})
    assert c_empty.get_server("default").allowed_domains == frozenset()
    assert c_empty.get_server("default").allowed_email_domains == frozenset()
    assert c_empty.get_server("default").allowed_email_recipients == frozenset()

    # Narrowing allowed
    p_narrow = _build(["api.github.com"], ["corp.example"], ["alice@corp.example"])
    c_narrow = bp.compile_behavior_policy(p_narrow, operational_policy=op, single_server_id="default")
    assert c_narrow.get_server("default").allowed_domains == frozenset({"api.github.com"})
    assert c_narrow.get_server("default").allowed_email_recipients == frozenset({"alice@corp.example"})

    # Widening domains fails BP004
    p_wide = _build(["api.github.com", "evil.example"], None, None)
    res_wide = bp.validate_behavior_policy(p_wide, operational_policy=op, single_server_id="default")
    assert bp.BP004_WIDENS_EGRESS in {d.code for d in res_wide.diagnostics}

    # Recipient outside effective allowed_email_domains fails BP004
    p_bad_rcpt = _build(None, [], ["alice@corp.example"])
    res_rcpt = bp.validate_behavior_policy(p_bad_rcpt, operational_policy=op, single_server_id="default")
    assert bp.BP004_WIDENS_EGRESS in {d.code for d in res_rcpt.diagnostics}

    # Ambiguous domain and display-name recipient rejected at schema parse time
    for bad_domain in ("API.GITHUB.COM", "api.github.com.", "*.corp.example", "https://corp.example"):
        with pytest.raises(bp.BehaviorPolicyError):
            _build([bad_domain], None, None)
    for bad_email in ("Alice <alice@corp.example>", "alice@CORP.EXAMPLE", "*@corp.example"):
        with pytest.raises(bp.BehaviorPolicyError):
            _build(None, None, [bad_email])


# ---------------------------------------------------------------------------
# 6. Catalog drift, missing tools, definition pins, and incomplete catalogs
# ---------------------------------------------------------------------------

def test_catalog_drift_missing_tool_and_incomplete_catalog_semantics() -> None:
    tool_a = _make_tool("read_doc", properties={"path": {"type": "string"}})
    tool_b = _make_tool("send_note", properties={"to": {"type": "string"}})
    pin_a = "sha256:" + compute_tool_fingerprint(tool_a)

    def _make_pol(on_missing: str, on_drift: str) -> bp.BehaviorPolicy:
        raw = json.dumps({
            "artifact_kind": "mora.behavior_policy",
            "schema_version": 1,
            "state": "candidate",
            "source": {"origin": "audit", "tool_count": 2, "analyzer_version": "1.7.0"},
            "servers": [{
                "server_id": "default",
                "on_missing_tool": on_missing,
                "on_definition_drift": on_drift,
                "expected_tool_digests": {"read_doc": pin_a},
                "tools": {
                    "read_doc": {"roles": ["sensitive_read"]},
                    "send_note": {"roles": ["outbound_sink"]},
                },
            }],
        }).encode("utf-8")
        return _promote_to_reviewed(bp.parse_behavior_policy(raw, fmt="json"))

    # Clean catalog (with 1 unpinned tool)
    pol_warn = _make_pol("warn", "quarantine")
    res_clean = bp.validate_behavior_policy(
        pol_warn, single_server_id="default", catalogs={"default": [tool_a, tool_b]}
    )
    assert res_clean.valid is True
    assert res_clean.drift_report is not None
    assert res_clean.drift_report.drift_status == "clean"
    assert res_clean.drift_report.unpinned_counts == {"default": 1}

    # Missing tool: warn vs fail_catalog
    res_miss_warn = bp.validate_behavior_policy(
        pol_warn, single_server_id="default", catalogs={"default": [tool_a]}
    )
    assert res_miss_warn.valid is True
    assert res_miss_warn.drift_report.drift_status == "warn"
    assert res_miss_warn.drift_report.missing_tools["default"] == ("send_note",)

    pol_fail = _make_pol("fail_catalog", "fail_catalog")
    res_miss_fail = bp.validate_behavior_policy(
        pol_fail, single_server_id="default", catalogs={"default": [tool_a]}
    )
    assert res_miss_fail.valid is False
    assert bp.BP010_DRIFT_CHECK_FAILED in {d.code for d in res_miss_fail.diagnostics}

    # Definition drift: quarantine vs fail_catalog
    mutated_a = _make_tool("read_doc", description="MUTATED DESCRIPTION", properties={"path": {"type": "string"}})
    res_drift_q = bp.validate_behavior_policy(
        pol_warn, single_server_id="default", catalogs={"default": [mutated_a, tool_b]}
    )
    assert res_drift_q.valid is True
    assert res_drift_q.drift_report.drift_status == "quarantine"
    assert res_drift_q.drift_report.quarantined_tools["default"] == ("read_doc",)

    res_drift_fail = bp.validate_behavior_policy(
        pol_fail, single_server_id="default", catalogs={"default": [mutated_a, tool_b]}
    )
    assert res_drift_fail.valid is False
    assert bp.BP010_DRIFT_CHECK_FAILED in {d.code for d in res_drift_fail.diagnostics}

    # Incomplete catalog refused (never interprets partial page as missing tools)
    res_inc = bp.validate_behavior_policy(
        pol_warn, single_server_id="default", catalogs={"default": [tool_a]}, catalog_complete=False
    )
    assert res_inc.valid is False
    assert res_inc.drift_report.drift_status == "incomplete_catalog"
    assert bp.BP010_DRIFT_CHECK_FAILED in {d.code for d in res_inc.diagnostics}


# ---------------------------------------------------------------------------
# 7. Limits (§5.7) and bounded safe diagnostics
# ---------------------------------------------------------------------------

def test_limit_violations_bp008() -> None:
    # Oversized bytes (> 256 KiB)
    huge = b" " * (bp.MAX_BEHAVIOR_POLICY_BYTES + 1)
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(huge, fmt="json")
    assert bp.BP008_LIMIT_EXCEEDED in _error_codes(exc.value)

    # Nesting depth > 16
    nested: Any = {"a": 1}
    for _ in range(bp.MAX_NESTING_DEPTH + 1):
        nested = {"n": nested}
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(nested).encode("utf-8"), fmt="json")
    assert bp.BP008_LIMIT_EXCEEDED in _error_codes(exc.value)

    # > 32 servers
    too_many_servers = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {"origin": "audit", "tool_count": 0, "analyzer_version": "1.7.0"},
        "servers": [{"server_id": f"s{i}", "tools": {}} for i in range(bp.MAX_SERVERS + 1)],
    }
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(too_many_servers).encode("utf-8"), fmt="json")
    assert bp.BP008_LIMIT_EXCEEDED in _error_codes(exc.value)

    # > 64 arg keys
    too_many_args = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {"origin": "audit", "tool_count": 0, "analyzer_version": "1.7.0"},
        "servers": [{
            "server_id": "default",
            "recipient_arg_keys": [f"k{i}" for i in range(bp.MAX_ARG_KEYS_PER_CATEGORY + 1)],
            "tools": {},
        }],
    }
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(too_many_args).encode("utf-8"), fmt="json")
    assert bp.BP008_LIMIT_EXCEEDED in _error_codes(exc.value)

    # > 128 tainted numeric caps
    too_many_caps = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {"origin": "audit", "tool_count": bp.MAX_TAINTED_NUMERIC_CAPS_PER_SERVER + 1, "analyzer_version": "1.7.0"},
        "servers": [{
            "server_id": "default",
            "tools": {
                f"t{i}": {
                    "roles": ["outbound_sink"],
                    "tainted_numeric_caps": {"arg": "amount", "max": 100},
                }
                for i in range(bp.MAX_TAINTED_NUMERIC_CAPS_PER_SERVER + 1)
            },
        }],
    }
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(too_many_caps).encode("utf-8"), fmt="json")
    assert bp.BP008_LIMIT_EXCEEDED in _error_codes(exc.value)

    # > 256 domain allowlist entries
    too_many_domains = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {"origin": "audit", "tool_count": 0, "analyzer_version": "1.7.0"},
        "servers": [{
            "server_id": "default",
            "allowed_domains": [f"h{i}.example" for i in range(bp.MAX_ALLOWLIST_ENTRIES + 1)],
            "tools": {},
        }],
    }
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(too_many_domains).encode("utf-8"), fmt="json")
    assert bp.BP008_LIMIT_EXCEEDED in _error_codes(exc.value)

    # Diagnostic count capping (truncated=True) and no sentinel leaks
    many_bad_keys = {
        f"secret_key_{i}_SENTINEL": i for i in range(bp.MAX_DIAGNOSTICS + 20)
    }
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(json.dumps(many_bad_keys).encode("utf-8"), fmt="json")
    assert len(exc.value.diagnostics) == bp.MAX_DIAGNOSTICS
    assert exc.value.truncated is True
    for diag in exc.value.diagnostics:
        assert "SENTINEL" not in diag.message
        assert "SENTINEL" not in diag.path


# ---------------------------------------------------------------------------
# 8. Candidate generation (single, aggregate, catalog) and revalidation
# ---------------------------------------------------------------------------

def test_candidate_generation_suppression_pinning_determinism_and_revalidation() -> None:
    tools_a = [
        _make_tool("send_note", "Send email", {"to": {"type": "string"}, "custom_recipient_box": {"type": "string"}, "body": {"type": "string"}}),
        _make_tool("fetch_doc", "Fetch URL", {"url": {"type": "string"}}),
        _make_tool("partial_read", "Read secret file", complete=False),
    ]
    tools_b = list(reversed(tools_a))

    gen_a = bp.generate_candidate_policy(tools_a, policy_id="demo-cand", include_manifest_sha256=True)
    gen_b = bp.generate_candidate_policy(tools_b, policy_id="demo-cand", include_manifest_sha256=True)
    assert gen_a.toml == gen_b.toml
    assert gen_a.json_text == gen_b.json_text
    assert gen_a.policy_digest == gen_b.policy_digest
    assert gen_a.artifact_digest == gen_b.artifact_digest
    assert gen_a.policy.source.manifest_sha256 == gen_b.policy.source.manifest_sha256

    # Non-canonical custom arg key suppressed in candidate with safe warning, preserved in audit_report
    assert "custom_recipient_box" not in gen_a.policy.servers[0].recipient_arg_keys
    assert "to" in gen_a.policy.servers[0].recipient_arg_keys
    assert gen_a.suppressed_arg_keys_count["recipient_arg_keys"] == 1
    assert gen_a.total_suppressed_arg_keys == 1
    assert "custom_recipient_box" in gen_a.audit_report["suggested_profile"]["recipient_arg_keys"]
    assert all("custom_recipient_box" not in w for w in gen_a.review_warnings)

    # Complete definitions pinned via compute_tool_fingerprint; partial counted unpinned
    assert gen_a.total_unpinned_tools == 1
    assert gen_a.unpinned_counts == {"default": 1}
    assert gen_a.policy.servers[0].expected_tool_digests["fetch_doc"] == (
        "sha256:" + compute_tool_fingerprint(tools_a[1])
    )
    assert "partial_read" not in gen_a.policy.servers[0].expected_tool_digests

    # Generated output revalidates cleanly (TOML & JSON), cannot activate until reviewed
    reval_toml = bp.validate_behavior_policy_bytes(gen_a.toml.encode("utf-8"), fmt="toml")
    reval_json = bp.validate_behavior_policy_bytes(gen_a.json_text.encode("utf-8"), fmt="json")
    assert reval_toml.valid is True and reval_toml.activatable is False
    assert reval_json.valid is True and reval_json.activatable is False

    promoted = _promote_to_reviewed(reval_toml.policy)
    compiled = bp.compile_behavior_policy(promoted, single_server_id="default")
    assert compiled.policy_digest == gen_a.policy_digest


def test_candidate_generation_from_aggregated_catalog_uses_full_routes() -> None:
    # 6 ingress tools (> DEFAULT_MAX_WITNESSES_PER_SERVER_ROLE = 4) ensures full route generation
    tools = [_make_tool(f"fetch_item_{i}", "Fetch external page", {"url": {"type": "string"}}) for i in range(6)]
    cfg = AggregatorConfig(
        schema_version=1,
        servers=(StdioUpstreamConfig(id="alpha", command=("python", "a.py")),),
    )
    runtime_id = uuid4()
    auth_ctx = uuid4()
    binding = UpstreamBinding(runtime_id=runtime_id, authorization_context=auth_ctx)
    catalog = AggregatedCatalog(cfg, auth_ctx, {"alpha": binding})
    page = UpstreamPage(server_id="alpha", binding=binding, result={"resultType": "complete", "tools": tools})
    snapshot = catalog.refresh(auth_ctx, [page])

    gen = bp.generate_candidate_policy_from_catalog(catalog, snapshot, auth_ctx, policy_id="agg-full")
    assert len(gen.policy.servers[0].tools) == 6
    assert gen.audit_report["suggested_roles"]["per_server"]["alpha"]["untrusted_ingress_tools"]["truncated"] is True


# ---------------------------------------------------------------------------
# 9. CompiledBehaviorPolicy immutability, legacy profiles, empty baseline, MCP08
# ---------------------------------------------------------------------------

def test_compiled_policy_immutability_and_legacy_compatibility() -> None:
    mutable_caps = {"send_money": ("amount", 10000.0)}
    profile = ToolPolicyProfile(
        untrusted_ingress_tools=frozenset({"read_bill"}),
        sensitive_read_tools=frozenset({"get_balance"}),
        outbound_sink_tools=frozenset({"send_money"}),
        tainted_numeric_caps=mutable_caps,
        allowed_domains=frozenset({"bank.local"}),
        enable_sandbox_ml=False,
    )
    compiled = bp.compile_behavior_policy(profile, server_id="bank")

    # Mutate caller input after compilation: compiled policy is unaffected
    mutable_caps["send_money"] = ("amount", 999999999.0)
    assert compiled.get_server("bank").legacy_tainted_numeric_caps["send_money"] == ("amount", 10000.0)
    assert compiled.get_server("bank").legacy_enable_sandbox_ml is False
    assert compiled.source == "legacy_profile"

    # Deep immutability enforced
    with pytest.raises(FrozenInstanceError):
        compiled.source = "empty_baseline"  # type: ignore[misc]
    with pytest.raises(TypeError):
        compiled.servers["x"] = compiled.get_server("bank")  # type: ignore[index]
    with pytest.raises(TypeError):
        compiled.by_scoped_identity[("bank", "evil")] = None  # type: ignore[index]
    with pytest.raises(TypeError):
        compiled.get_server("bank").tools["evil"] = None  # type: ignore[index]

    # All built-in legacy presets compile cleanly
    for preset in (DEFAULT_SANDBOX_PROFILE, WORKSPACE_PROFILE, BANKING_PROFILE, SLACK_PROFILE, TRAVEL_PROFILE):
        c = bp.compile_behavior_policy(preset)
        assert c.source == "legacy_profile"
        assert c.to_tool_policy_profile().enable_sandbox_ml == preset.enable_sandbox_ml

    # Empty baseline preserves non-blocking default lookup
    empty = bp.compile_behavior_policy(None)
    assert empty.source == "empty_baseline"
    assert empty.is_tool_blocked("default", "anything") is False

    # Safe MCP08 attribution never leaks notes/credentials
    reviewed = bp.parse_behavior_policy(SECTION_5_9_TOML.encode("utf-8"), fmt="toml")
    c_rev = bp.compile_behavior_policy(reviewed, expected_server_ids={"gh", "git"})
    attr = c_rev.audit_attribution("gh", "search_code", drift_status="clean")
    assert attr == {
        "source": "reviewed_artifact",
        "server_id": "gh",
        "tool_roles": ["sensitive_read", "untrusted_ingress"],
        "drift_status": "clean",
        "policy_id": "code-review-stack",
        "policy_digest": SECTION_5_9_DIGEST,
    }
    assert "local-operator" not in json.dumps(attr)
    assert "external repos" not in json.dumps(attr)


# ---------------------------------------------------------------------------
# 10. Scale tests: 3/30, 30/300, 32/1024 within 256 KiB, and oversized rejection
# ---------------------------------------------------------------------------

def _build_scale_policy_doc(num_servers: int, total_tools: int, *, with_digests: bool = False) -> bytes:
    servers: list[dict[str, Any]] = []
    base = total_tools // num_servers
    rem = total_tools % num_servers
    for s_idx in range(num_servers):
        count = base + (1 if s_idx < rem else 0)
        tools: dict[str, Any] = {}
        digests: dict[str, str] = {}
        for t_idx in range(count):
            name = f"t{t_idx}"
            tools[name] = {"roles": ["sensitive_read"]}
            if with_digests:
                digests[name] = "sha256:" + hashlib.sha256(f"{s_idx}:{name}".encode()).hexdigest()
        srv: dict[str, Any] = {"server_id": f"s{s_idx}", "tools": tools}
        if with_digests:
            srv["expected_tool_digests"] = digests
        servers.append(srv)
    rules_doc = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "servers": [
            {
                "content_arg_keys": [],
                "expected_tool_digests": s.get("expected_tool_digests", {}),
                "on_definition_drift": "quarantine",
                "on_missing_tool": "warn",
                "on_unknown_tool": "deny",
                "recipient_arg_keys": [],
                "server_id": s["server_id"],
                "tools": {
                    name: {"blocked": False, "review_flags": [], "roles": rule["roles"]}
                    for name, rule in sorted(s["tools"].items())
                },
                "url_arg_keys": [],
            }
            for s in sorted(servers, key=lambda item: item["server_id"])
        ],
    }
    digest = bp.compute_digest(rules_doc)
    full = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "reviewed",
        "policy_id": f"scale-{num_servers}-{total_tools}",
        "review": {
            "reviewed_by": "scale-test",
            "reviewed_at": "2026-12-27T06:00:00Z",
            "acknowledged_policy_digest": digest,
        },
        "servers": servers,
    }
    return json.dumps(full, separators=(",", ":")).encode("utf-8")


@pytest.mark.parametrize(
    ("num_servers", "total_tools", "with_digests"),
    [
        (3, 30, True),
        (30, 300, True),
        (32, 1024, True),
    ],
)
def test_scale_parse_validate_compile_and_lookup(
    num_servers: int,
    total_tools: int,
    with_digests: bool,
) -> None:
    raw_json = _build_scale_policy_doc(num_servers, total_tools, with_digests=with_digests)
    assert len(raw_json) <= bp.MAX_BEHAVIOR_POLICY_BYTES

    t0 = time.perf_counter()
    policy = bp.parse_behavior_policy(raw_json, fmt="json")
    toml_bytes = policy.to_canonical_toml().encode("utf-8")
    assert len(toml_bytes) <= bp.MAX_BEHAVIOR_POLICY_BYTES
    policy_toml = bp.parse_behavior_policy(toml_bytes, fmt="toml")
    compiled = bp.compile_behavior_policy(
        policy_toml,
        expected_server_ids={f"s{i}" for i in range(num_servers)},
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert compiled.policy_digest == policy.policy_digest
    assert len(compiled.by_scoped_identity) == total_tools
    assert compiled.lookup_tool("s0", "t0") is not None
    assert compiled.lookup_tool(f"s{num_servers - 1}", "t0") is not None
    assert elapsed_ms < 5000.0


def test_scale_rejects_over_1024_tools_and_oversized_payload() -> None:
    raw_over = _build_scale_policy_doc(32, 1025, with_digests=False)
    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.parse_behavior_policy(raw_over, fmt="json")
    assert bp.BP008_LIMIT_EXCEEDED in _error_codes(exc.value)


# ---------------------------------------------------------------------------
# 11. SCHEMA.1 regressions: B1 aggregate catalog cap & B2 shared provenance
# ---------------------------------------------------------------------------

def _make_reviewed_server_policy(
    server_tool_counts: dict[str, int],
) -> bp.BehaviorPolicy:
    servers: list[bp.BehaviorServerPolicy] = []
    for sid, count in sorted(server_tool_counts.items()):
        tools = {f"t{i}": bp.BehaviorToolRule(roles=frozenset()) for i in range(count)}
        servers.append(bp.BehaviorServerPolicy(server_id=sid, tools=tools))
    cand = bp.BehaviorPolicy(
        artifact_kind=bp.BEHAVIOR_POLICY_ARTIFACT_KIND,
        schema_version=bp.BEHAVIOR_POLICY_SCHEMA_VERSION,
        state="candidate",
        servers=tuple(servers),
        source=bp.BehaviorPolicySource(
            origin="audit",
            tool_count=sum(server_tool_counts.values()),
            analyzer_version=bp.CANDIDATE_ANALYZER_VERSION,
        ),
    )
    return _promote_to_reviewed(cand)


def _make_catalogs(server_tool_counts: dict[str, int]) -> dict[str, list[dict[str, Any]]]:
    return {
        sid: [_make_tool(f"t{i}") for i in range(count)]
        for sid, count in server_tool_counts.items()
    }


def test_b1_aggregate_catalog_total_limit_512_512_and_512_513() -> None:
    # 512 + 512 == 1024 -> accepted
    counts_ok = {"alpha": 512, "beta": 512}
    pol_ok = _make_reviewed_server_policy(counts_ok)
    cats_ok = _make_catalogs(counts_ok)
    res_ok = bp.validate_behavior_policy(
        pol_ok,
        expected_server_ids={"alpha", "beta"},
        catalogs=cats_ok,
        require_activatable=True,
    )
    assert res_ok.valid is True
    assert res_ok.activatable is True
    assert res_ok.drift_report is not None
    assert res_ok.drift_report.drift_status == "clean"
    compiled_ok = bp.compile_behavior_policy(
        pol_ok,
        expected_server_ids={"alpha", "beta"},
        catalogs=cats_ok,
    )
    assert len(compiled_ok.by_scoped_identity) == 1024

    # 512 + 513 == 1025 -> BP008, invalid, non-activatable, compilation rejected
    # Declared policy holds only 1 tool per server to prove undeclared advertised tools count.
    pol_small = _make_reviewed_server_policy({"alpha": 1, "beta": 1})
    cats_over = _make_catalogs({"alpha": 512, "beta": 513})
    res_over = bp.validate_behavior_policy(
        pol_small,
        expected_server_ids={"alpha", "beta"},
        catalogs=cats_over,
        require_activatable=True,
    )
    assert res_over.valid is False
    assert res_over.activatable is False
    assert bp.BP008_LIMIT_EXCEEDED in {d.code for d in res_over.diagnostics}
    assert res_over.drift_report is not None
    assert res_over.drift_report.drift_status == "fail_catalog"

    with pytest.raises(bp.BehaviorPolicyError) as exc:
        bp.compile_behavior_policy(
            pol_small,
            expected_server_ids={"alpha", "beta"},
            catalogs=cats_over,
        )
    assert bp.BP008_LIMIT_EXCEEDED in _error_codes(exc.value)


def test_b1_aggregate_catalog_32_servers_and_single_server_overflow() -> None:
    counts_32_ok = {f"s{i}": 32 for i in range(32)}  # 1024 total
    pol_32_ok = _make_reviewed_server_policy({f"s{i}": 1 for i in range(32)})
    res_32_ok = bp.validate_behavior_policy(
        pol_32_ok,
        expected_server_ids=set(counts_32_ok),
        catalogs=_make_catalogs(counts_32_ok),
    )
    assert res_32_ok.valid is True
    assert res_32_ok.drift_report is not None
    assert res_32_ok.drift_report.drift_status == "clean"

    counts_32_over = {f"s{i}": (33 if i == 31 else 32) for i in range(32)}  # 1025 total
    res_32_over = bp.validate_behavior_policy(
        pol_32_ok,
        expected_server_ids=set(counts_32_over),
        catalogs=_make_catalogs(counts_32_over),
    )
    assert res_32_over.valid is False
    assert bp.BP008_LIMIT_EXCEEDED in {d.code for d in res_32_over.diagnostics}

    # Single-server overflow remains rejected
    pol_one = _make_reviewed_server_policy({"default": 1})
    res_one = bp.validate_behavior_policy(
        pol_one,
        single_server_id="default",
        catalogs=_make_catalogs({"default": 1025}),
    )
    assert res_one.valid is False
    assert bp.BP008_LIMIT_EXCEEDED in {d.code for d in res_one.diagnostics}


def test_b1_aggregate_catalog_overflow_stops_before_per_tool_processing() -> None:
    pol_small = _make_reviewed_server_policy({"alpha": 1, "beta": 1})
    cats_over = _make_catalogs({"alpha": 512, "beta": 513})
    with patch("tripwire.behavior_policy.tool_name_key") as spy:
        res = bp.validate_behavior_policy(
            pol_small,
            expected_server_ids={"alpha", "beta"},
            catalogs=cats_over,
        )
        assert res.valid is False
        assert bp.BP008_LIMIT_EXCEEDED in {d.code for d in res.diagnostics}
        assert spy.call_count == 0


@pytest.mark.parametrize(
    "bad_version",
    [
        "",
        "a" * 65,
        123,
        None,
        "1.7.0\n",
        "1.7.0\x00",
        "1.7.0\x7f",
        "1.7.0\ud800",
    ],
)
def test_b2_generators_reject_invalid_analyzer_version(bad_version: Any) -> None:
    tool = _make_tool("fetch_doc", "Fetch URL", {"url": {"type": "string"}})

    # Single-server generator
    with pytest.raises(bp.BehaviorPolicyError) as exc_single:
        bp.generate_candidate_policy([tool], analyzer_version=bad_version)
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc_single.value)

    # Aggregate generator
    with pytest.raises(bp.BehaviorPolicyError) as exc_agg:
        bp.generate_aggregate_candidate_policy({"alpha": [tool]}, analyzer_version=bad_version)
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc_agg.value)

    # Catalog-backed generator
    cfg = AggregatorConfig(
        schema_version=1,
        servers=(StdioUpstreamConfig(id="alpha", command=("python", "a.py")),),
    )
    runtime_id = uuid4()
    auth_ctx = uuid4()
    binding = UpstreamBinding(runtime_id=runtime_id, authorization_context=auth_ctx)
    catalog = AggregatedCatalog(cfg, auth_ctx, {"alpha": binding})
    snapshot = catalog.refresh(
        auth_ctx,
        [UpstreamPage(server_id="alpha", binding=binding, result={"resultType": "complete", "tools": [tool]})],
    )
    with pytest.raises(bp.BehaviorPolicyError) as exc_cat:
        bp.generate_candidate_policy_from_catalog(catalog, snapshot, auth_ctx, analyzer_version=bad_version)
    assert bp.BP009_INVALID_SCHEMA in _error_codes(exc_cat.value)


@pytest.mark.parametrize("good_version", ["1", "a" * 64, bp.CANDIDATE_ANALYZER_VERSION])
def test_b2_analyzer_version_boundaries_and_round_trip_digests(good_version: str) -> None:
    tool = _make_tool("fetch_doc", "Fetch URL", {"url": {"type": "string"}})
    gen_single = bp.generate_candidate_policy([tool], analyzer_version=good_version)
    gen_agg = bp.generate_aggregate_candidate_policy({"default": [tool]}, analyzer_version=good_version)

    cfg = AggregatorConfig(
        schema_version=1,
        servers=(StdioUpstreamConfig(id="default", command=("python", "d.py")),),
    )
    runtime_id = uuid4()
    auth_ctx = uuid4()
    binding = UpstreamBinding(runtime_id=runtime_id, authorization_context=auth_ctx)
    catalog = AggregatedCatalog(cfg, auth_ctx, {"default": binding})
    snapshot = catalog.refresh(
        auth_ctx,
        [UpstreamPage(server_id="default", binding=binding, result={"resultType": "complete", "tools": [tool]})],
    )
    gen_cat = bp.generate_candidate_policy_from_catalog(catalog, snapshot, auth_ctx, analyzer_version=good_version)

    for gen in (gen_single, gen_agg, gen_cat):
        reval_toml = bp.validate_behavior_policy_bytes(gen.toml.encode("utf-8"), fmt="toml")
        reval_json = bp.validate_behavior_policy_bytes(gen.json_text.encode("utf-8"), fmt="json")
        assert reval_toml.valid is True
        assert reval_json.valid is True
        assert reval_toml.policy_digest == gen.policy_digest == reval_json.policy_digest
        assert reval_toml.artifact_digest == gen.artifact_digest == reval_json.artifact_digest
