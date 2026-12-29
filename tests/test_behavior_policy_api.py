"""API, review-lifecycle, CLI round-trip, and MCP08 attribution tests for v1.7-WORKBENCH."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient
import jsonschema
import pytest

import api.main as api_main
import config
from tripwire import behavior_policy as bp
from tripwire.cli import main as cli_main
from tripwire.policy import BehaviorPolicyActivation, Policy
from tripwire.tool_integrity import compute_tool_fingerprint

ROOT = Path(__file__).resolve().parents[1]
EVENT_SCHEMA = json.loads((ROOT / "schemas" / "events.schema.json").read_text(encoding="utf-8"))
TOKEN = "workbench-test-bearer-token"


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    events_path = tmp_path / "events.jsonl"
    events_path.write_text("", encoding="utf-8")
    monkeypatch.setattr(config, "API_EVENTS_PATH", events_path)
    monkeypatch.setattr(config, "API_TOKEN", "", raising=False)
    monkeypatch.delenv("TRIPWIRE_API_TOKEN", raising=False)
    with TestClient(api_main.app) as tc:
        yield tc, events_path


def _enable_auth(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    monkeypatch.setattr(config, "API_TOKEN", TOKEN, raising=False)
    monkeypatch.setenv("TRIPWIRE_API_TOKEN", TOKEN)
    return {"Authorization": f"Bearer {TOKEN}"}


def _tool(name: str, description: str = "A tool.", properties: dict[str, Any] | None = None, *, complete: bool = True) -> dict[str, Any]:
    out: dict[str, Any] = {"name": name, "description": description}
    if complete:
        out["inputSchema"] = {"type": "object", "properties": properties or {}}
    return out


# ---------------------------------------------------------------------------
# A. Candidate generation
# ---------------------------------------------------------------------------

def test_single_server_candidate_generation_and_legacy_preservation(client):
    tc, _ = client
    manifest = {
        "tools": [
            _tool("fetch__page.v1", "Fetch remote webpage", {"url": {"type": "string"}, "custom_hdr_tok": {"type": "string"}}),
            _tool("read_secret", "Read local secret file", {"path": {"type": "string"}}),
            _tool(
                "send_email",
                "Send email message",
                {
                    "to": {"type": "string"},
                    "body": {"type": "string"},
                    "priv_email_target": {"type": "string"},
                },
            ),
            _tool("unpinned_note", "Update note", complete=False),
        ]
    }
    resp = tc.post("/audit/manifest?server_name=My%20Demo%20Server", json=manifest)
    assert resp.status_code == 200
    body = resp.json()

    # Legacy fields preserved (including non-canonical key inside suggested_profile).
    assert body["server_name"] == "My Demo Server"
    assert body["tool_count"] == 4
    assert body["trifecta_complete"] is True
    assert "priv_email_target" in body["suggested_profile"]["json"]["recipient_arg_keys"]
    assert "priv_email_target" in body["suggested_profile"]["toml"]

    # Additive candidate_policy preserves exact native names, suppresses custom keys, pins complete defs.
    cand = body["candidate_policy"]
    assert cand["available"] is True
    assert cand["state"] == "candidate"
    assert cand["activatable"] is False
    assert cand["server_ids"] == ["default"]
    assert cand["policy_digest"].startswith("sha256:")
    assert cand["artifact_digest"].startswith("sha256:")
    assert cand["policy_digest"] != cand["artifact_digest"]

    parsed_toml = bp.parse_behavior_policy(cand["toml"].encode("utf-8"), fmt="toml")
    parsed_json = bp.parse_behavior_policy(json.dumps(cand["json"]).encode("utf-8"), fmt="json")
    assert parsed_toml.policy_digest == cand["policy_digest"] == parsed_json.policy_digest
    assert parsed_toml.artifact_digest == cand["artifact_digest"] == parsed_json.artifact_digest

    srv = parsed_toml.get_server("default")
    assert srv is not None
    assert "fetch__page.v1" in srv.tools
    assert srv.expected_tool_digests["fetch__page.v1"] == "sha256:" + compute_tool_fingerprint(manifest["tools"][0])
    assert "unpinned_note" not in srv.expected_tool_digests
    assert cand["unpinned_counts"] == {"default": 1}
    assert cand["total_unpinned_tools"] == 1
    assert "priv_email_target" not in srv.recipient_arg_keys
    assert "priv_email_target" not in cand["toml"]
    assert cand["total_suppressed_arg_keys"] >= 1
    assert cand["suppressed_arg_keys_count"]["recipient_arg_keys"] >= 1
    assert parsed_toml.source is not None
    assert parsed_toml.source.origin == "manifest_audit"
    assert parsed_toml.source.tool_count == 4
    assert any("non-canonical" in w.lower() for w in cand["warnings"])
    assert any("unpinned" in w.lower() for w in cand["warnings"])


def test_single_server_partial_manifest_refuses_candidate_keeps_report(client):
    tc, _ = client
    manifest = {"tools": [_tool("read_file", "Read a file")], "nextCursor": "page-2"}
    resp = tc.post("/audit/manifest", json=manifest)
    assert resp.status_code == 200
    body = resp.json()
    assert body["tool_count"] == 1
    assert "read_file" in body["sensitive_read_tools"]
    cand = body["candidate_policy"]
    assert cand["available"] is False
    assert cand["json"] is None
    assert cand["toml"] is None
    assert cand["policy_digest"] is None
    assert cand["diagnostics"][0]["code"] == bp.BP010_DRIFT_CHECK_FAILED


def test_single_server_collision_refuses_partial_candidate_keeps_report(client):
    tc, _ = client
    manifest = {
        "tools": [
            _tool("FooTool", "Read a secret file"),
            _tool("footool", "Send an email", {"to": {"type": "string"}}),
        ]
    }
    resp = tc.post("/audit/manifest", json=manifest)
    assert resp.status_code == 200
    body = resp.json()
    assert body["tool_count"] == 2
    assert "suggested_profile" in body
    cand = body["candidate_policy"]
    assert cand["available"] is False
    assert cand["json"] is None
    assert cand["toml"] is None
    assert any(d["code"] == bp.BP007_DUPLICATE_IDENTITY for d in cand["diagnostics"])
    # Ensure untrusted tool name is not echoed in safe diagnostic message.
    assert "FooTool" not in json.dumps(cand["diagnostics"])
    assert "footool" not in json.dumps(cand["diagnostics"])


def test_aggregate_candidate_preserves_full_scope_despite_display_truncation_and_collisions(client):
    tc, _ = client
    # 20 ingress tools exceeds MAX_WITNESSES_PER_SERVER_ROLE display truncation (5),
    # while both servers expose colliding native name search__code.
    gh_tools = [
        _tool(f"fetch_item_{i:02d}", "Fetch remote item", {"url": {"type": "string"}})
        for i in range(18)
    ] + [_tool("search__code", "Search remote repository code", {"url": {"type": "string"}})]
    git_tools = [
        _tool("search__code", "Read local workspace secret files", {"path": {"type": "string"}}),
        _tool(
            "send_note",
            "Send outbound note",
            {"to": {"type": "string"}, "body": {"type": "string"}, "custom_secret_email_tok": {"type": "string"}},
        ),
    ]
    resp = tc.post(
        "/audit/manifest/aggregate",
        json={"servers": [{"server_id": "gh", "tools": gh_tools}, {"server_id": "git", "tools": git_tools}]},
    )
    assert resp.status_code == 200
    body = resp.json()

    # Display witness list is truncated, confirming full-input candidate generation is necessary.
    gh_report = next(s for s in body["servers"] if s["server_id"] == "gh")
    assert gh_report["roles"]["untrusted_ingress"]["truncated"] is True

    cand = body["candidate_policy"]
    assert cand["available"] is True
    assert cand["state"] == "candidate"
    assert cand["activatable"] is False
    assert cand["server_ids"] == ["gh", "git"]
    parsed = bp.parse_behavior_policy(cand["toml"].encode("utf-8"), fmt="toml")

    gh_srv = parsed.get_server("gh")
    git_srv = parsed.get_server("git")
    assert gh_srv is not None and git_srv is not None
    assert len(gh_srv.tools) == 19  # ALL 19 tools preserved despite display truncation!
    assert "search__code" in gh_srv.tools
    assert "search__code" in git_srv.tools
    assert "untrusted_ingress" in gh_srv.tools["search__code"].roles
    assert "sensitive_read" in git_srv.tools["search__code"].roles
    assert "custom_secret_email_tok" not in git_srv.recipient_arg_keys
    assert "custom_secret_email_tok" not in cand["toml"]
    assert cand["suppressed_arg_keys_count"]["recipient_arg_keys"] >= 1


def test_aggregate_candidate_failure_keeps_audit_report_with_safe_diagnostic(client):
    tc, _ = client
    manifest = {
        "servers": [
            {"server_id": "docs", "tools": [_tool("fetch_doc", "Fetch remote doc")]},
        ]
    }
    err = bp.BehaviorPolicyError(
        "limit",
        (bp.PolicyDiagnostic(bp.BP008_LIMIT_EXCEEDED, "$", "Candidate artifact exceeds 256 KiB"),),
    )
    with patch.object(api_main, "generate_aggregate_candidate_policy", side_effect=err):
        resp = tc.post("/audit/manifest/aggregate", json=manifest)
    assert resp.status_code == 200
    body = resp.json()
    assert body["catalog"]["eligible_tool_count"] == 1
    assert body["suggested_roles"]["is_runtime_policy"] is False
    cand = body["candidate_policy"]
    assert cand["available"] is False
    assert cand["json"] is None
    assert cand["toml"] is None
    assert cand["diagnostics"][0]["code"] == bp.BP008_LIMIT_EXCEEDED


# ---------------------------------------------------------------------------
# B. Validation and explicit digest-bound review
# ---------------------------------------------------------------------------

def test_validate_endpoint_auth_and_origin_protections(client, monkeypatch: pytest.MonkeyPatch):
    tc, _ = client
    headers = _enable_auth(monkeypatch)
    payload = {"format": "toml", "content": ""}

    # Missing, wrong, malformed tokens rejected with 401.
    for auth in (None, "Bearer nope", "Basic abc"):
        h = {"Authorization": auth} if auth else {}
        r = tc.post("/policy/behavior/validate", json=payload, headers=h)
        assert r.status_code == 401
        assert r.headers.get("www-authenticate") == "Bearer"

    # Disallowed Origin rejected with 403 even with valid token.
    r = tc.post(
        "/policy/behavior/validate",
        json=payload,
        headers={**headers, "Origin": "https://evil.example"},
    )
    assert r.status_code == 403


def test_validate_candidate_lint_vs_activation_and_pending_checks(client):
    tc, _ = client
    audit = tc.post("/audit/manifest", json={"tools": [_tool("fetch_url", "Fetch page", {"url": {"type": "string"}})]}).json()
    cand_toml = audit["candidate_policy"]["toml"]

    resp = tc.post("/policy/behavior/validate", json={"format": "toml", "content": cand_toml})
    assert resp.status_code == 200
    body = resp.json()
    assert body["valid"] is True
    assert body["offline_valid"] is True
    assert body["structurally_valid"] is True
    assert body["state"] == "candidate"
    assert body["review_confirmed"] is False
    assert body["activatable"] is False
    assert body["runtime_activation_eligible"] is False
    assert body["reviewed_artifact"] is None
    assert body["policy_digest"] == audit["candidate_policy"]["policy_digest"]
    assert set(body["pending_checks"]) == {
        "server_scope", "operational_egress", "reserved_names", "catalog_drift",
    }


def test_validate_rejects_malformed_strict_and_oversized_inputs_safely(client):
    tc, _ = client
    secret = "TOP_SECRET_CREDENTIAL_9988"

    cases = [
        # Duplicate TOML key
        ("toml", f'artifact_kind = "mora.behavior_policy"\nschema_version = 1\nstate = "candidate"\nstate = "candidate"\n'),
        # Forbidden key containing secret
        (
            "toml",
            f'artifact_kind = "mora.behavior_policy"\nschema_version = 1\nstate = "candidate"\n'
            f'[source]\norigin = "manifest_audit"\nanalyzer_version = "1.7.0"\ntool_count = 0\n'
            f'[[servers]]\nserver_id = "default"\nenv = {{ API = "{secret}" }}\n',
        ),
        # Duplicate JSON key
        ("json", '{"artifact_kind":"mora.behavior_policy","artifact_kind":"mora.behavior_policy","schema_version":1}'),
        # Non-finite JSON number
        ("json", '{"artifact_kind":"mora.behavior_policy","schema_version":1,"x":NaN}'),
        # Escaped lone surrogate
        ("json", '{"artifact_kind":"\\ud800","schema_version":1}'),
        # Deeply nested JSON > 16
        ("json", '{"a":' * 20 + '1' + '}' * 20),
        # Oversized policy > 256 KiB
        ("toml", "# " + "x" * (bp.MAX_BEHAVIOR_POLICY_BYTES + 10)),
        # Unknown key / wildcard
        (
            "toml",
            f'artifact_kind = "mora.behavior_policy"\nschema_version = 1\nstate = "candidate"\n'
            f'[source]\norigin = "manifest_audit"\nanalyzer_version = "1.7.0"\ntool_count = 0\n'
            f'[[servers]]\nserver_id = "default"\n[servers.tools."*"]\nroles = []\n',
        ),
    ]
    for fmt, content in cases:
        resp = tc.post("/policy/behavior/validate", json={"format": fmt, "content": content})
        assert resp.status_code == 200
        body = resp.json()
        assert body["valid"] is False
        assert body["offline_valid"] is False
        assert body["activatable"] is False
        assert body["review_confirmed"] is False
        assert body["reviewed_artifact"] is None
        assert len(body["diagnostics"]) >= 1
        assert secret not in json.dumps(body["diagnostics"])

    # Invalid envelope / caller-supplied path field rejected with 422.
    bad_env = tc.post("/policy/behavior/validate", json={"format": "toml", "content": "", "path": "C:/Windows/win.ini"})
    assert bad_env.status_code == 422

    # Oversized HTTP body > 512 KiB rejected with 413.
    huge = json.dumps({"format": "toml", "content": "a" * (520 * 1024)})
    too_big = tc.post("/policy/behavior/validate", content=huge, headers={"Content-Type": "application/json"})
    assert too_big.status_code == 413


def test_review_confirmation_stale_digest_rejection_and_digest_distinction(client):
    tc, _ = client
    audit = tc.post(
        "/audit/manifest",
        json={
            "tools": [
                _tool("fetch_doc", "Fetch remote doc", {"url": {"type": "string"}}),
                _tool("run_shell", "Execute command", {"command": {"type": "string"}}),
            ]
        },
    ).json()
    draft = copy.deepcopy(audit["candidate_policy"]["json"])
    preview = tc.post("/policy/behavior/validate", json={"format": "json", "content": json.dumps(draft)}).json()
    assert preview["valid"] is True
    old_digest = preview["policy_digest"]
    old_artifact_digest = preview["artifact_digest"]

    # Edit blocked state -> stale digest confirmation MUST fail with 409 BP002_DIGEST_MISMATCH.
    edited = copy.deepcopy(draft)
    edited["servers"][0]["tools"]["run_shell"]["blocked"] = True
    stale_resp = tc.post(
        "/policy/behavior/validate",
        json={
            "format": "json",
            "content": json.dumps(edited),
            "review": {
                "reviewed_by": "operator-a",
                "acknowledged_policy_digest": old_digest,
                "notes": "Stale ack after blocking shell",
            },
        },
    )
    assert stale_resp.status_code == 409
    stale_body = stale_resp.json()
    assert stale_body["valid"] is False
    assert stale_body["review_confirmed"] is False
    assert stale_body["reviewed_artifact"] is None
    assert stale_body["diagnostics"][0]["code"] == bp.BP002_DIGEST_MISMATCH

    # Re-validate edited snapshot and confirm with the exact new preview digest.
    preview2 = tc.post("/policy/behavior/validate", json={"format": "json", "content": json.dumps(edited)}).json()
    assert preview2["policy_digest"] != old_digest
    confirmed_resp = tc.post(
        "/policy/behavior/validate",
        json={
            "format": "json",
            "content": json.dumps(edited),
            "review": {
                "reviewed_by": "operator-a",
                "acknowledged_policy_digest": preview2["policy_digest"],
                "notes": "Confirmed after blocking shell",
            },
        },
    )
    assert confirmed_resp.status_code == 200
    confirmed = confirmed_resp.json()
    assert confirmed["valid"] is True
    assert confirmed["review_confirmed"] is True
    assert confirmed["state"] == "reviewed"
    # Offline endpoint still refuses to claim runtime activation eligibility.
    assert confirmed["activatable"] is False
    assert confirmed["runtime_activation_eligible"] is False
    assert set(confirmed["pending_checks"]) == {
        "server_scope", "operational_egress", "reserved_names", "catalog_drift",
    }

    art = confirmed["reviewed_artifact"]
    assert art["self_reported"] is True
    assert art["policy_digest"] == preview2["policy_digest"]
    assert art["acknowledged_policy_digest"] == preview2["policy_digest"]
    assert art["artifact_digest"] != art["policy_digest"]
    assert art["artifact_digest"] != old_artifact_digest
    assert art["artifact_sha256"] == art["artifact_digest"].removeprefix("sha256:")
    # Provenance retained.
    assert art["json"]["source"]["origin"] == "manifest_audit"
    assert art["json"]["source"]["tool_count"] == 2

    # Role edit also changes policy_digest and invalidates prior confirmation.
    role_edited = copy.deepcopy(edited)
    role_edited["servers"][0]["tools"]["fetch_doc"]["roles"].append("outbound_sink")
    role_stale = tc.post(
        "/policy/behavior/validate",
        json={
            "format": "json",
            "content": json.dumps(role_edited),
            "review": {
                "reviewed_by": "operator-a",
                "acknowledged_policy_digest": preview2["policy_digest"],
            },
        },
    )
    assert role_stale.status_code == 409
    assert role_stale.json()["diagnostics"][0]["code"] == bp.BP002_DIGEST_MISMATCH


# ---------------------------------------------------------------------------
# C. End-to-end compatibility: API -> review -> TOML -> CLI -> runtime pin
# ---------------------------------------------------------------------------

def test_end_to_end_single_and_aggregate_round_trip(client, tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    tc, _ = client
    op_policy_path = tmp_path / "policy.toml"
    op_policy_path.write_text(
        '[gateway]\nmode = "enforce"\n[downstream]\ncommand = ["python", "server.py"]\n'
        '[egress]\nallowed_domains = ["corp.example"]\nallowed_email_domains = ["corp.example"]\n',
        encoding="utf-8",
    )
    op_policy = Policy(mode="enforce", allowed_domains=["corp.example"], allowed_email_domains=["corp.example"])

    # --- Single-server round trip ---
    single_manifest = {
        "tools": [
            _tool("fetch__doc.v1", "Fetch remote document", {"url": {"type": "string"}}),
            _tool("send_note", "Send outbound note", {"to": {"type": "string"}, "body": {"type": "string"}}),
        ]
    }
    single_audit = tc.post("/audit/manifest", json=single_manifest).json()
    cand_path = tmp_path / "single-candidate.toml"
    cand_path.write_text(single_audit["candidate_policy"]["toml"], encoding="utf-8")

    # Candidate passes --check lint with activatable=False, but activation MUST reject BP001.
    capsys.readouterr()
    rc_cand = cli_main(["--policy", str(op_policy_path), "--behavior-policy", str(cand_path), "--check"])
    cand_check = json.loads(capsys.readouterr().out)
    assert rc_cand == 0
    assert cand_check["behavior_policy"]["state"] == "candidate"
    assert cand_check["behavior_policy"]["activatable"] is False
    cand_artifact, _ = bp.load_behavior_policy_snapshot(cand_path)
    with pytest.raises(bp.BehaviorPolicyError) as cand_exc:
        BehaviorPolicyActivation.bind(cand_artifact, op_policy, single_server_id="default")
    assert any(d.code == bp.BP001_CANDIDATE_NOT_ACTIVATABLE for d in cand_exc.value.diagnostics)

    draft = copy.deepcopy(single_audit["candidate_policy"]["json"])
    draft["servers"][0]["tools"]["send_note"]["blocked"] = True
    prev = tc.post("/policy/behavior/validate", json={"format": "json", "content": json.dumps(draft)}).json()
    conf = tc.post(
        "/policy/behavior/validate",
        json={
            "format": "json",
            "content": json.dumps(draft),
            "review": {"reviewed_by": "qa-operator", "acknowledged_policy_digest": prev["policy_digest"]},
        },
    ).json()
    art = conf["reviewed_artifact"]
    rev_path = tmp_path / "single-reviewed.toml"
    rev_path.write_text(art["toml"], encoding="utf-8")

    # Validate via mora validate-policy --json
    capsys.readouterr()
    rc_val = cli_main(["validate-policy", "--behavior-policy", str(rev_path), "--policy", str(op_policy_path), "--json"])
    out_val = json.loads(capsys.readouterr().out)
    assert rc_val == 0
    assert out_val["valid"] is True
    assert out_val["policy_digest"] == art["policy_digest"]
    assert out_val["artifact_digest"] == art["artifact_digest"]

    # Wrong pin rejected
    rc_bad_pin = cli_main([
        "--policy", str(op_policy_path),
        "--behavior-policy", str(rev_path),
        "--behavior-policy-sha256", "0" * 64,
        "--check",
    ])
    capsys.readouterr()
    assert rc_bad_pin == 2

    # Exact artifact_digest pin accepted by CLI and runtime BehaviorPolicyActivation.bind
    rc_ok = cli_main([
        "--policy", str(op_policy_path),
        "--behavior-policy", str(rev_path),
        "--behavior-policy-sha256", art["artifact_sha256"],
        "--check",
    ])
    check_out = json.loads(capsys.readouterr().out)
    assert rc_ok == 0
    assert check_out["behavior_policy"]["artifact_digest"] == art["artifact_digest"]

    loaded, _ = bp.load_behavior_policy_snapshot(rev_path, expected_artifact_sha256=art["artifact_sha256"])
    activation, bind_res = BehaviorPolicyActivation.bind(
        loaded, op_policy, single_server_id="default", expected_artifact_sha256=art["artifact_sha256"],
    )
    assert bind_res.pending_checks == ("catalog_drift",)
    assert activation.compiled.is_tool_blocked("default", "send_note") is True

    # --- Aggregate round trip ---
    agg_manifest = {
        "servers": [
            {"server_id": "gh", "tools": [_tool("search__code", "Fetch remote code")]},
            {"server_id": "git", "tools": [_tool("search__code", "Read local file", {"path": {"type": "string"}})]},
        ]
    }
    agg_cfg_path = tmp_path / "agg.toml"
    agg_cfg_path.write_text(
        'schema_version = 1\n'
        '[[servers]]\nid = "gh"\ntransport = "stdio"\ncommand = ["python", "gh.py"]\n'
        '[[servers]]\nid = "git"\ntransport = "stdio"\ncommand = ["python", "git.py"]\n',
        encoding="utf-8",
    )
    agg_audit = tc.post("/audit/manifest/aggregate", json=agg_manifest).json()
    agg_draft = copy.deepcopy(agg_audit["candidate_policy"]["json"])
    agg_draft["servers"][1]["tools"]["search__code"]["blocked"] = True
    agg_prev = tc.post("/policy/behavior/validate", json={"format": "json", "content": json.dumps(agg_draft)}).json()
    agg_conf = tc.post(
        "/policy/behavior/validate",
        json={
            "format": "json",
            "content": json.dumps(agg_draft),
            "review": {"reviewed_by": "qa-operator", "acknowledged_policy_digest": agg_prev["policy_digest"]},
        },
    ).json()
    agg_art = agg_conf["reviewed_artifact"]
    agg_rev_path = tmp_path / "agg-reviewed.toml"
    agg_rev_path.write_text(agg_art["toml"], encoding="utf-8")

    capsys.readouterr()
    rc_agg = cli_main([
        "validate-policy",
        "--behavior-policy", str(agg_rev_path),
        "--aggregator", str(agg_cfg_path),
        "--policy", str(op_policy_path),
        "--json",
    ])
    agg_out = json.loads(capsys.readouterr().out)
    assert rc_agg == 0
    assert agg_out["artifact_digest"] == agg_art["artifact_digest"]

    loaded_agg, _ = bp.load_behavior_policy_snapshot(agg_rev_path, expected_artifact_sha256=agg_art["artifact_sha256"])
    agg_act, _ = BehaviorPolicyActivation.bind(
        loaded_agg,
        op_policy,
        expected_server_ids=("gh", "git"),
        expected_artifact_sha256=agg_art["artifact_sha256"],
    )
    assert agg_act.compiled.is_tool_blocked("gh", "search__code") is False
    assert agg_act.compiled.is_tool_blocked("git", "search__code") is True


# ---------------------------------------------------------------------------
# D. Historical MCP08 policy attribution preservation
# ---------------------------------------------------------------------------

def test_events_and_incidents_project_policy_attribution_and_legacy_events(client):
    tc, events_path = client
    digest = "sha256:" + "a" * 64
    attributed_verdict = {
        "id": "11111111-1111-1111-1111-111111111111",
        "ts": "2026-12-28T08:00:01Z",
        "session_id": "sess-attr",
        "type": "verdict",
        "protected": True,
        "tool": "send_email",
        "verdict": {"action": "block", "detector": "policy", "reason": "Blocked by reviewed policy"},
        "policy": {
            "policy_id": "stack-v1",
            "policy_digest": digest,
            "source": "reviewed_artifact",
            "server_id": "mailer",
            "tool_roles": ["outbound_sink"],
            "drift_status": "quarantine",
        },
    }
    jsonschema.validate(attributed_verdict, EVENT_SCHEMA)

    legacy_verdict = {
        "id": "22222222-2222-2222-2222-222222222222",
        "ts": "2026-12-28T08:00:02Z",
        "session_id": "sess-leg",
        "type": "verdict",
        "protected": True,
        "tool": "read_file",
        "verdict": {"action": "alert", "detector": "ml", "reason": "Legacy event"},
    }
    malformed_attr = {
        "id": "33333333-3333-3333-3333-333333333333",
        "ts": "2026-12-28T08:00:03Z",
        "session_id": "sess-bad",
        "type": "verdict",
        "protected": True,
        "tool": "fetch_url",
        "verdict": {"action": "block", "detector": "policy", "reason": "Extra secret field"},
        "policy": {
            "policy_digest": digest,
            "source": "reviewed_artifact",
            "server_id": "web",
            "tool_roles": ["outbound_sink"],
            "drift_status": "clean",
            "reviewer_notes": "SHOULD_NOT_LEAK",
        },
    }
    events_path.write_text(
        "\n".join(json.dumps(e) for e in (attributed_verdict, legacy_verdict, malformed_attr)) + "\n",
        encoding="utf-8",
    )

    ev_resp = tc.get("/events").json()
    by_id = {e["id"]: e for e in ev_resp}
    assert by_id[attributed_verdict["id"]]["policy"] == attributed_verdict["policy"]
    assert "policy" not in by_id[legacy_verdict["id"]]
    assert "reviewer_notes" not in json.dumps(by_id[malformed_attr["id"]])

    inc_resp = tc.get("/incidents").json()
    inc_by_id = {i["id"]: i for i in inc_resp["incidents"]}
    assert inc_by_id["INC-11111111"]["policy"] == attributed_verdict["policy"]
    assert "policy" not in inc_by_id["INC-22222222"]

    detail = tc.get("/incidents/INC-11111111").json()
    assert detail["policy"] == attributed_verdict["policy"]


# ---------------------------------------------------------------------------
# E. v1.7-WORKBENCH.1 regressions (B1-B4 backend contracts)
# ---------------------------------------------------------------------------

def _large_single_manifest(count: int) -> dict[str, Any]:
    return {
        "tools": [
            {
                "name": ("x" * 45) + f"tool_{i}",
                "description": "Tool",
                "inputSchema": {"type": "object", "properties": {}},
            }
            for i in range(count)
        ]
    }


@pytest.mark.parametrize("tool_count,expected_toml,expected_compact,expected_pretty", [
    (950, 201555, 221511, 283402),
    (1024, 217292, 238802, 305503),
])
def test_b4_large_single_server_compact_vs_pretty_json_validation(
    client, tool_count: int, expected_toml: int, expected_compact: int, expected_pretty: int,
):
    tc, _ = client
    audit = tc.post("/audit/manifest", json=_large_single_manifest(tool_count))
    assert audit.status_code == 200
    cand = audit.json()["candidate_policy"]
    assert cand["available"] is True

    toml_text = cand["toml"]
    compact_json = json.dumps(cand["json"], separators=(",", ":"), ensure_ascii=False)
    pretty_json = json.dumps(cand["json"], indent=2, ensure_ascii=False)
    assert len(toml_text.encode("utf-8")) == expected_toml <= bp.MAX_BEHAVIOR_POLICY_BYTES
    assert len(compact_json.encode("utf-8")) == expected_compact <= bp.MAX_BEHAVIOR_POLICY_BYTES
    assert len(pretty_json.encode("utf-8")) == expected_pretty > bp.MAX_BEHAVIOR_POLICY_BYTES

    # Negative control: pretty-printed JSON exceeds 256 KiB and is rejected with BP008.
    r_pretty = tc.post("/policy/behavior/validate", json={"format": "json", "content": pretty_json})
    assert r_pretty.status_code == 200
    pretty_body = r_pretty.json()
    assert pretty_body["valid"] is False
    assert pretty_body["diagnostics"][0]["code"] == bp.BP008_LIMIT_EXCEEDED

    # Compact JSON passes and matches TOML policy_digest; edit + review confirm succeeds.
    edited = copy.deepcopy(cand["json"])
    target_name = ("x" * 45) + "tool_0"
    edited["servers"][0]["tools"][target_name]["blocked"] = True
    edited_compact = json.dumps(edited, separators=(",", ":"), ensure_ascii=False)
    assert len(edited_compact.encode("utf-8")) <= bp.MAX_BEHAVIOR_POLICY_BYTES

    r_prev = tc.post("/policy/behavior/validate", json={"format": "json", "content": edited_compact})
    assert r_prev.status_code == 200
    prev = r_prev.json()
    assert prev["valid"] is True
    assert prev["normalized"]["toml"] is not None
    assert "blocked = true" in prev["normalized"]["toml"]

    r_conf = tc.post(
        "/policy/behavior/validate",
        json={
            "format": "json",
            "content": edited_compact,
            "review": {
                "reviewed_by": "b4-operator",
                "acknowledged_policy_digest": prev["policy_digest"],
                "notes": "Verified large compact draft",
            },
        },
    )
    assert r_conf.status_code == 200
    conf = r_conf.json()
    assert conf["valid"] is True
    assert conf["review_confirmed"] is True
    assert len(conf["reviewed_artifact"]["toml"].encode("utf-8")) <= bp.MAX_BEHAVIOR_POLICY_BYTES
    assert conf["reviewed_artifact"]["json"]["servers"][0]["tools"][target_name]["blocked"] is True


def test_b4_large_aggregate_and_review_metadata_toml_overflow(client):
    tc, _ = client
    # 16 servers * 60 tools = 960 tools across aggregate scope.
    servers = [
        {
            "server_id": f"srv-{s:02d}",
            "tools": [
                {
                    "name": ("y" * 30) + f"op_{s:02d}_{i:02d}",
                    "description": "Op",
                    "inputSchema": {"type": "object", "properties": {}},
                }
                for i in range(60)
            ],
        }
        for s in range(16)
    ]
    agg = tc.post("/audit/manifest/aggregate", json={"servers": servers})
    assert agg.status_code == 200
    cand = agg.json()["candidate_policy"]
    assert cand["available"] is True
    compact = json.dumps(cand["json"], separators=(",", ":"), ensure_ascii=False)
    assert len(compact.encode("utf-8")) <= bp.MAX_BEHAVIOR_POLICY_BYTES
    prev = tc.post("/policy/behavior/validate", json={"format": "json", "content": compact}).json()
    assert prev["valid"] is True
    assert prev["tool_count"] == 960

    # Multibyte UTF-8 characters push JSON content over 256 KiB bytes even when len(str) < 262144.
    multibyte_pad = "é" * 140_000  # 140k chars, 280k UTF-8 bytes
    r_mb = tc.post("/policy/behavior/validate", json={"format": "toml", "content": f"# {multibyte_pad}"})
    assert r_mb.status_code == 200
    assert r_mb.json()["valid"] is False
    assert r_mb.json()["diagnostics"][0]["code"] == bp.BP008_LIMIT_EXCEEDED

    # Construct a valid candidate TOML just under 256 KiB so adding review notes overflows final TOML.
    # Pad with valid allowed_domains entries (~40 bytes each in TOML, valid hostnames).
    base = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "source": {"origin": "manifest_audit", "analyzer_version": "1.7.0", "tool_count": 1024},
        "servers": [
            {
                "server_id": "default",
                "on_unknown_tool": "deny",
                "on_missing_tool": "warn",
                "on_definition_drift": "quarantine",
                "recipient_arg_keys": [],
                "url_arg_keys": [],
                "content_arg_keys": [],
                "expected_tool_digests": {},
                "tools": {},
            }
        ],
    }
    sha_hex = "a" * 64
    base["source"]["tool_count"] = 1024
    for i in range(1024):
        name = ("z" * 100) + f"_{i:04d}"
        base["servers"][0]["tools"][name] = {"roles": [], "blocked": False}
        base["servers"][0]["expected_tool_digests"][name] = f"sha256:{sha_hex}"
    # Verify this exceeds 256 KiB cleanly -> BP008_LIMIT_EXCEEDED without partial export.
    r_over = tc.post(
        "/policy/behavior/validate",
        json={"format": "json", "content": json.dumps(base, separators=(",", ":"))},
    )
    assert r_over.status_code == 200
    assert r_over.json()["valid"] is False
    assert r_over.json()["diagnostics"][0]["code"] == bp.BP008_LIMIT_EXCEEDED

    # Build a candidate whose TOML is ~262,050 bytes (fits without [review], overflows with 512-byte notes).
    near = copy.deepcopy(base)
    near["servers"][0]["tools"] = {}
    near["servers"][0]["expected_tool_digests"] = {}
    # Find exact tool count so TOML lands in [261700, 262130] bytes.
    tool_n = 1024
    for i in range(tool_n):
        name = ("q" * 110) + f"_{i:04d}"
        near["servers"][0]["tools"][name] = {"roles": [], "blocked": False}
        near["servers"][0]["expected_tool_digests"][name] = f"sha256:{sha_hex}"
    near_policy = bp.BehaviorPolicy(
        artifact_kind="mora.behavior_policy",
        schema_version=1,
        state="candidate",
        servers=(
            bp.BehaviorServerPolicy(
                server_id="default",
                expected_tool_digests=near["servers"][0]["expected_tool_digests"],
                tools={k: bp.BehaviorToolRule(roles=frozenset()) for k in near["servers"][0]["tools"]},
            ),
        ),
        source=bp.BehaviorPolicySource(origin="manifest_audit", analyzer_version="1.7.0", tool_count=tool_n),
    )
    # Trim until TOML <= 262144 and adding 512-byte notes pushes reviewed TOML > 262144.
    while len(near_policy.to_canonical_toml().encode("utf-8")) > bp.MAX_BEHAVIOR_POLICY_BYTES - 50:
        last_name = sorted(near_policy.servers[0].tools)[-1]
        new_tools = {k: v for k, v in near_policy.servers[0].tools.items() if k != last_name}
        new_digs = {k: v for k, v in near_policy.servers[0].expected_tool_digests.items() if k != last_name}
        near_policy = bp.BehaviorPolicy(
            artifact_kind="mora.behavior_policy",
            schema_version=1,
            state="candidate",
            servers=(
                bp.BehaviorServerPolicy(
                    server_id="default",
                    expected_tool_digests=new_digs,
                    tools=new_tools,
                ),
            ),
            source=bp.BehaviorPolicySource(origin="manifest_audit", analyzer_version="1.7.0", tool_count=len(new_tools)),
        )
    near_toml = near_policy.to_canonical_toml()
    assert bp.MAX_BEHAVIOR_POLICY_BYTES - 600 < len(near_toml.encode("utf-8")) <= bp.MAX_BEHAVIOR_POLICY_BYTES
    r_near_prev = tc.post("/policy/behavior/validate", json={"format": "toml", "content": near_toml})
    assert r_near_prev.status_code == 200
    near_prev = r_near_prev.json()
    assert near_prev["valid"] is True
    r_near_conf = tc.post(
        "/policy/behavior/validate",
        json={
            "format": "toml",
            "content": near_toml,
            "review": {
                "reviewed_by": "overflow-reviewer",
                "acknowledged_policy_digest": near_prev["policy_digest"],
                "notes": "n" * 512,
            },
        },
    )
    assert r_near_conf.status_code == 200
    near_conf = r_near_conf.json()
    assert near_conf["valid"] is False
    assert near_conf["review_confirmed"] is False
    assert near_conf["reviewed_artifact"] is None
    assert near_conf["diagnostics"][0]["code"] == bp.BP008_LIMIT_EXCEEDED


def test_b1_b2_b3_backend_round_trip_scope_advanced_fields_and_metadata_digests(client):
    tc, _ = client
    doc = {
        "artifact_kind": "mora.behavior_policy",
        "schema_version": 1,
        "state": "candidate",
        "policy_id": "adv-policy-1",
        "source": {"origin": "manifest_audit", "analyzer_version": "1.7.0", "tool_count": 1},
        "servers": [
            {
                "server_id": "other",
                "on_unknown_tool": "deny",
                "on_missing_tool": "fail_catalog",
                "on_definition_drift": "fail_catalog",
                "recipient_arg_keys": ["custom_to"],
                "url_arg_keys": ["target_url"],
                "content_arg_keys": ["payload_body"],
                "allowed_domains": ["corp.example"],
                "allowed_email_domains": ["corp.example"],
                "allowed_email_recipients": ["sec@corp.example"],
                "expected_tool_digests": {"emit__note.v1": "sha256:" + "b" * 64},
                "tools": {
                    "emit__note.v1": {
                        "roles": ["outbound_sink"],
                        "blocked": True,
                        "tainted_numeric_caps": {"arg": "amount", "max": 5},
                    }
                },
            }
        ],
    }
    p1 = tc.post("/policy/behavior/validate", json={"format": "json", "content": json.dumps(doc)}).json()
    assert p1["valid"] is True
    assert p1["server_ids"] == ["other"]
    # Round-trip through backend-generated TOML preserves every advanced field and digest.
    p2 = tc.post("/policy/behavior/validate", json={"format": "toml", "content": p1["normalized"]["toml"]}).json()
    assert p2["valid"] is True
    assert p2["policy_digest"] == p1["policy_digest"]
    srv = p2["normalized"]["json"]["servers"][0]
    assert srv["server_id"] == "other"
    assert srv["allowed_domains"] == ["corp.example"]
    assert srv["allowed_email_recipients"] == ["sec@corp.example"]
    assert srv["tools"]["emit__note.v1"]["blocked"] is True
    assert srv["tools"]["emit__note.v1"]["tainted_numeric_caps"] == {"arg": "amount", "max": 5}
    assert srv["expected_tool_digests"]["emit__note.v1"] == "sha256:" + "b" * 64

    # B3: changing reviewer label or notes preserves policy_digest but changes artifact_digest.
    c_a = tc.post(
        "/policy/behavior/validate",
        json={
            "format": "toml",
            "content": p1["normalized"]["toml"],
            "review": {"reviewed_by": "reviewer-a", "acknowledged_policy_digest": p2["policy_digest"], "notes": "note-1"},
        },
    ).json()
    c_b = tc.post(
        "/policy/behavior/validate",
        json={
            "format": "toml",
            "content": p1["normalized"]["toml"],
            "review": {"reviewed_by": "reviewer-b", "acknowledged_policy_digest": p2["policy_digest"], "notes": "note-2"},
        },
    ).json()
    assert c_a["review_confirmed"] is True and c_b["review_confirmed"] is True
    assert c_a["policy_digest"] == c_b["policy_digest"] == p2["policy_digest"]
    assert c_a["artifact_digest"] != c_b["artifact_digest"]
    assert c_a["reviewed_artifact"]["reviewed_by"] == "reviewer-a"
    assert c_b["reviewed_artifact"]["reviewed_by"] == "reviewer-b"
    assert c_b["reviewed_artifact"]["notes"] == "note-2"


# ---------------------------------------------------------------------------
# F. v1.7-WORKBENCH.2 real-coordinator + real-backend regressions (B3, B1, combined)
# ---------------------------------------------------------------------------

def test_wb2_real_coordinator_b3_b1_and_combined_matrix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import shutil
    import socket
    import subprocess
    import threading
    import time
    import urllib.request
    import uvicorn

    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required")

    events_path = tmp_path / "events.jsonl"
    events_path.write_text("", encoding="utf-8")
    monkeypatch.setattr(config, "API_EVENTS_PATH", events_path)
    monkeypatch.setattr(config, "API_TOKEN", "", raising=False)
    monkeypatch.delenv("TRIPWIRE_API_TOKEN", raising=False)

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    server = uvicorn.Server(uvicorn.Config(api_main.app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            urllib.request.urlopen(f"{base_url}/health", timeout=1)
            break
        except Exception:
            time.sleep(0.1)

    script = r"""
import assert from 'node:assert/strict';
import { behaviorPolicyStartupCommands, createBehaviorPolicyReviewCoordinator } from './frontend/src/utils/behaviorPolicyReview.ts';

const BASE = process.argv[1];

async function postJson(path, body) {
  const res = await fetch(BASE + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return res.json();
}
const validateExec = (payload) => postJson('/policy/behavior/validate', payload);

const singleManifest = {
  tools: [
    { name: 'fetch_url', description: 'Fetch remote page', inputSchema: { type: 'object', properties: { url: { type: 'string' } } } },
    { name: 'send_email', description: 'Send email', inputSchema: { type: 'object', properties: { to: { type: 'string' }, body: { type: 'string' } } } },
  ],
};
const singleAudit = await postJson('/audit/manifest', singleManifest);
const aggAudit = await postJson('/audit/manifest/aggregate', {
  servers: [
    { server_id: 'gh', tools: [{ name: 'search__code', description: 'Fetch remote code', inputSchema: { type: 'object', properties: { url: { type: 'string' } } } }] },
    { server_id: 'git', tools: [{ name: 'search__code', description: 'Read local file', inputSchema: { type: 'object', properties: { path: { type: 'string' } } } }] },
  ],
});

async function assertNoStaleReview(coord, aliceDigest, expectedPolicyDigest, label) {
  assert.equal(coord.canExportConfirmed(), null, label + ': canExportConfirmed must be null');
  assert.equal(coord.currentPreviewDigest(), expectedPolicyDigest, label + ': policy_digest must stay stable');
  const st = coord.getState();
  assert.equal(st.validation.state, 'candidate', label + ': preview state must remain candidate');
  assert.notEqual(st.validation.artifact_digest, aliceDigest, label + ': preview artifact_digest must not match Alice');
  if (st.editorMode === 'raw') {
    const check = await validateExec({ format: st.rawFormat, content: st.rawText });
    assert.equal(check.valid, true, label + ': raw must be valid');
    assert.equal(check.state, 'candidate', label + ': raw must be candidate (no [review] leak)');
    assert.equal(st.rawText.includes('Alice'), false, label + ': Alice metadata leaked');
    assert.equal(st.rawText.includes('[review]'), false, label + ': [review] table leaked');
    assert.notEqual(check.artifact_digest, aliceDigest, label + ': artifact_digest matched Alice');
    assert.equal(check.policy_digest, expectedPolicyDigest, label + ': policy_digest drifted');
  }
}

// --- B3 matrix A-I on single-server ---
const c = createBehaviorPolicyReviewCoordinator();
c.loadCandidate(singleAudit.candidate_policy);
c.toggleToolBlocked('default', 'send_email');
await c.switchEditorMode('raw', 'toml', validateExec);
await c.switchEditorMode('raw', 'json', validateExec);
const changed = JSON.parse(c.getState().rawText);
changed.servers[0].server_id = 'other';
c.setRawText(JSON.stringify(changed, null, 2));
await c.runValidate(validateExec);
await c.switchEditorMode('structured', undefined, validateExec);
const ruleDigest = c.currentPreviewDigest();

async function confirmAlice(note = 'alice-note') {
  c.setReviewerLabel('Alice');
  c.setReviewNotes(note);
  c.setAckChecked(true);
  const res = await c.runConfirmReview(validateExec);
  assert.equal(res.ok, true);
  assert.equal(res.artifact.reviewed_by, 'Alice');
  assert.equal(res.artifact.policy_digest, ruleDigest);
  return res.artifact.artifact_digest;
}

// A. Confirm Alice -> Bob -> Raw TOML
let aliceDig = await confirmAlice();
c.setReviewerLabel('Bob');
await assertNoStaleReview(c, aliceDig, ruleDigest, 'B3-A-before');
await c.switchEditorMode('raw', 'toml', validateExec);
assert.ok(c.getState().rawText.includes('blocked = true'));
assert.ok(c.getState().rawText.includes('server_id = "other"'));
await assertNoStaleReview(c, aliceDig, ruleDigest, 'B3-A-toml');

// B. Confirm Alice -> Bob -> Raw JSON
await c.switchEditorMode('structured', undefined, validateExec);
aliceDig = await confirmAlice();
c.setReviewerLabel('Bob');
await c.switchEditorMode('raw', 'json', validateExec);
await assertNoStaleReview(c, aliceDig, ruleDigest, 'B3-B-json');

// C. Confirm Alice -> edit notes -> all editor modes
await c.switchEditorMode('structured', undefined, validateExec);
aliceDig = await confirmAlice('note-one');
c.setReviewNotes('note-two');
await assertNoStaleReview(c, aliceDig, ruleDigest, 'B3-C-struct');
await c.switchEditorMode('raw', 'toml', validateExec);
await assertNoStaleReview(c, aliceDig, ruleDigest, 'B3-C-toml');
await c.switchEditorMode('raw', 'json', validateExec);
await assertNoStaleReview(c, aliceDig, ruleDigest, 'B3-C-json');

// D. Confirm Alice -> clear notes -> switch editor modes
await c.switchEditorMode('structured', undefined, validateExec);
aliceDig = await confirmAlice('has-note');
c.setReviewNotes('');
await c.switchEditorMode('raw', 'toml', validateExec);
await assertNoStaleReview(c, aliceDig, ruleDigest, 'B3-D-toml');

// E. Confirm Alice -> withdraw ack -> switch editor modes
await c.switchEditorMode('structured', undefined, validateExec);
aliceDig = await confirmAlice();
c.setAckChecked(false);
await c.switchEditorMode('raw', 'toml', validateExec);
await assertNoStaleReview(c, aliceDig, ruleDigest, 'B3-E-toml');

// F. Confirm Alice -> Bob -> Alice -> switch editor modes
await c.switchEditorMode('structured', undefined, validateExec);
aliceDig = await confirmAlice();
c.setReviewerLabel('Bob');
c.setReviewerLabel('Alice');
assert.equal(c.canExportConfirmed(), null);
await c.switchEditorMode('raw', 'toml', validateExec);
await assertNoStaleReview(c, aliceDig, ruleDigest, 'B3-F-toml');

// G. Delayed confirmation while metadata changes
await c.switchEditorMode('structured', undefined, validateExec);
c.setReviewerLabel('Alice');
c.setAckChecked(true);
let releaseDelayed;
const held = new Promise((r) => { releaseDelayed = r; });
const lateProm = c.runConfirmReview(async (payload) => {
  const real = await validateExec(payload);
  await held;
  return real;
});
c.setReviewerLabel('Bob');
releaseDelayed();
const lateRes = await lateProm;
assert.equal(lateRes.stale, true);
await c.switchEditorMode('raw', 'toml', validateExec);
await assertNoStaleReview(c, aliceDig, ruleDigest, 'B3-G-delayed');

// H. Confirm Alice -> change metadata -> validate again -> switch editor modes
await c.switchEditorMode('structured', undefined, validateExec);
aliceDig = await confirmAlice();
c.setReviewerLabel('Bob');
await c.runValidate(validateExec);
await c.switchEditorMode('raw', 'toml', validateExec);
await assertNoStaleReview(c, aliceDig, ruleDigest, 'B3-H-reval');

// I. Confirm Alice -> change metadata -> reconfirm Bob -> verify actual artifact
await c.switchEditorMode('structured', undefined, validateExec);
aliceDig = await confirmAlice('a-note');
c.setReviewerLabel('Bob');
c.setReviewNotes('b-note');
c.setAckChecked(true);
const bobRes = await c.runConfirmReview(validateExec);
assert.equal(bobRes.ok, true);
assert.equal(bobRes.artifact.reviewed_by, 'Bob');
assert.equal(bobRes.artifact.notes, 'b-note');
assert.equal(bobRes.artifact.policy_digest, ruleDigest);
assert.notEqual(bobRes.artifact.artifact_digest, aliceDig);
const bobCheck = await validateExec({ format: 'toml', content: bobRes.artifact.toml });
assert.equal(bobCheck.valid, true);
assert.equal(bobCheck.state, 'reviewed');
assert.equal(bobCheck.artifact_digest, bobRes.artifact.artifact_digest);

// J. Aggregate policy B3 critical case
const aggC = createBehaviorPolicyReviewCoordinator();
aggC.loadCandidate(aggAudit.candidate_policy);
aggC.toggleToolBlocked('git', 'search__code');
await aggC.runValidate(validateExec);
const aggDigest = aggC.currentPreviewDigest();
aggC.setReviewerLabel('Alice');
aggC.setAckChecked(true);
const aggAlice = await aggC.runConfirmReview(validateExec);
assert.equal(aggAlice.ok, true);
aggC.setReviewerLabel('Bob');
await aggC.switchEditorMode('raw', 'toml', validateExec);
await assertNoStaleReview(aggC, aggAlice.artifact.artifact_digest, aggDigest, 'B3-J-agg');

// K. Explicitly imported reviewed document remains intact without silent rewriting
const imp = createBehaviorPolicyReviewCoordinator();
imp.loadCandidate({ available: false, state: null, activatable: false, server_ids: [], policy_digest: null, artifact_digest: null, json: null, toml: null, suppressed_arg_keys_count: {}, total_suppressed_arg_keys: 0, unpinned_counts: {}, total_unpinned_tools: 0, warnings: [], diagnostics: [], truncated: false, error: 'none' });
await imp.switchEditorMode('raw', 'toml', validateExec);
imp.setRawText(bobRes.artifact.toml);
const impVal = await imp.runValidate(validateExec);
assert.equal(impVal.ok, true);
assert.equal(impVal.response.state, 'reviewed');
assert.equal(impVal.response.artifact_digest, bobRes.artifact.artifact_digest);
await imp.switchEditorMode('raw', 'json', validateExec);
assert.equal(imp.getState().validation.state, 'reviewed');
await imp.switchEditorMode('raw', 'toml', validateExec);
assert.ok(imp.getState().rawText.includes('reviewed_by = "Bob"'));

const handAuthored = structuredClone(bobRes.artifact.json);
delete handAuthored.source;
handAuthored.servers[0].server_id = 'stage-a';
const scopeCandidate = structuredClone(singleAudit.candidate_policy.json);
scopeCandidate.servers = handAuthored.servers;
const scoped = await validateExec({ format: 'json', content: JSON.stringify(scopeCandidate) });
assert.equal(scoped.valid, true);
handAuthored.review.acknowledged_policy_digest = scoped.policy_digest;
const sourceFree = createBehaviorPolicyReviewCoordinator();
await sourceFree.switchEditorMode('raw', 'json', validateExec);
sourceFree.setRawText(JSON.stringify(handAuthored));
assert.equal((await sourceFree.runValidate(validateExec)).ok, true);
assert.equal((await sourceFree.switchEditorMode('structured', undefined, validateExec)).ok, true);
const previousBlocked = handAuthored.servers[0].tools.send_email.blocked;
sourceFree.toggleToolBlocked('stage-a', 'send_email');
assert.equal(sourceFree.canExportConfirmed(), null);
const draftPreview = await sourceFree.runValidate(validateExec);
assert.equal(draftPreview.ok, true);
const normalizedDraft = draftPreview.response.normalized.json;
assert.equal(normalizedDraft.source, undefined);
assert.equal(normalizedDraft.review, undefined);
assert.equal(normalizedDraft.servers[0].tools.send_email.blocked, !previousBlocked);
assert.notEqual(draftPreview.response.policy_digest, handAuthored.review.acknowledged_policy_digest);
const strictResult = await validateExec({ format: 'json', content: JSON.stringify(normalizedDraft) });
assert.equal(strictResult.valid, false);
assert.equal((await sourceFree.switchEditorMode('raw', 'toml', validateExec)).ok, true);
assert.equal((await sourceFree.runValidate(validateExec)).ok, true);
assert.equal((await sourceFree.switchEditorMode('structured', undefined, validateExec)).ok, true);
sourceFree.setReviewerLabel('Fresh review');
assert.equal((await sourceFree.runConfirmReview(validateExec)).ok, false);
sourceFree.setAckChecked(true);
const fresh = await sourceFree.runConfirmReview(validateExec);
assert.equal(fresh.ok, true);
assert.equal(fresh.artifact.json.source, undefined);
assert.equal(fresh.artifact.json.review.reviewed_by, 'Fresh review');
assert.equal((await validateExec({ format: 'toml', content: fresh.artifact.toml })).valid, true);
const customCommands = behaviorPolicyStartupCommands(fresh.artifact, 'reviewed.toml', false);
assert.equal(customCommands.match(/--server-id stage-a/g).length, 2);
const defaultReview = await validateExec({
  format: 'json', content: JSON.stringify(singleAudit.candidate_policy.json),
  review: { reviewed_by: 'Default scope', acknowledged_policy_digest: singleAudit.candidate_policy.policy_digest },
});
assert.equal(behaviorPolicyStartupCommands(defaultReview.reviewed_artifact, 'reviewed.toml', false).match(/--server-id default/g).length, 2);
const aggregateCommands = behaviorPolicyStartupCommands(aggAlice.artifact, 'reviewed.toml', false);
assert.match(aggregateCommands, /--aggregator aggregator.toml/);
assert.match(aggregateCommands, /--dedicated-workflow/);
assert.doesNotMatch(aggregateCommands, /--server-id/);

// --- B1 empty / whitespace-only matrix (both TOML and JSON) ---
const blanks = ['', ' ', '   ', '\t', '\n', ' \t\r\n '];
for (const fmt of ['toml', 'json']) {
  for (const blank of blanks) {
    const b1 = createBehaviorPolicyReviewCoordinator();
    b1.loadCandidate(singleAudit.candidate_policy);
    b1.toggleToolBlocked('default', 'send_email');
    await b1.switchEditorMode('raw', fmt, validateExec);
    b1.setRawText(blank);
    const sw = await b1.switchEditorMode('structured', undefined, validateExec);
    assert.equal(sw.ok, false, `B1 blank (${JSON.stringify(blank)}) in ${fmt} must refuse`);
    assert.equal(b1.getState().editorMode, 'raw');
    assert.equal(b1.getState().rawText, blank);
    assert.equal(b1.getState().activeContent, blank);
    assert.equal(b1.getState().validation, null);
    assert.equal(b1.canExportConfirmed(), null);
    // Raw format switch preserves exact whitespace verbatim without restoring policy!
    const otherFmt = fmt === 'toml' ? 'json' : 'toml';
    const swFmt = await b1.switchEditorMode('raw', otherFmt, validateExec);
    assert.equal(swFmt.ok, true);
    assert.equal(b1.getState().rawFormat, otherFmt);
    assert.equal(b1.getState().rawText, blank);
    assert.equal(b1.getState().activeContent, blank);
  }
}

// B1 extra cases: confirmed -> clear -> Structured, invalid control, delayed response on cleared buffer, recovery
const b1Full = createBehaviorPolicyReviewCoordinator();
b1Full.loadCandidate(singleAudit.candidate_policy);
await b1Full.runValidate(validateExec);
b1Full.setReviewerLabel('Alice');
b1Full.setAckChecked(true);
await b1Full.runConfirmReview(validateExec);
await b1Full.switchEditorMode('raw', 'toml', validateExec);
b1Full.setRawText('');
assert.equal((await b1Full.switchEditorMode('structured', undefined, validateExec)).ok, false);
assert.equal(b1Full.getState().rawText, '');
assert.equal(b1Full.canExportConfirmed(), null);

// Delayed earlier validation response must NOT restore cleared buffer!
b1Full.setRawText(singleAudit.candidate_policy.toml);
let releaseVal;
const valGate = new Promise((r) => { releaseVal = r; });
const oldValProm = b1Full.runValidate(async (payload) => {
  const real = await validateExec(payload);
  await valGate;
  return real;
});
b1Full.setRawText('');
releaseVal();
assert.equal((await oldValProm).stale, true);
assert.equal(b1Full.getState().rawText, '');
assert.equal(b1Full.getState().validation, null);

// Invalid nonempty control
b1Full.setRawText('broken = = toml');
assert.equal((await b1Full.switchEditorMode('structured', undefined, validateExec)).ok, false);
assert.equal(b1Full.getState().rawText, 'broken = = toml');

// Aggregate cleared raw buffer refuses conversion
const b1Agg = createBehaviorPolicyReviewCoordinator();
b1Agg.loadCandidate(aggAudit.candidate_policy);
await b1Agg.switchEditorMode('raw', 'toml', validateExec);
b1Agg.setRawText('  \t ');
assert.equal((await b1Agg.switchEditorMode('structured', undefined, validateExec)).ok, false);
assert.equal(b1Agg.getState().rawText, '  \t ');

// --- Combined B1/B3 workflow (steps 1-15) ---
const comb = createBehaviorPolicyReviewCoordinator();
comb.loadCandidate(singleAudit.candidate_policy);
comb.toggleToolBlocked('default', 'send_email');
comb.toggleToolRole('default', 'fetch_url', 'outbound_sink');
await comb.switchEditorMode('raw', 'json', validateExec);
const combDoc = JSON.parse(comb.getState().rawText);
combDoc.servers[0].server_id = 'stage-a';
comb.setRawText(JSON.stringify(combDoc, null, 2));
await comb.runValidate(validateExec);
await comb.switchEditorMode('structured', undefined, validateExec);
comb.setReviewerLabel('Alice');
comb.setAckChecked(true);
const combAlice = await comb.runConfirmReview(validateExec);
assert.equal(combAlice.ok, true);
comb.setReviewerLabel('Bob');
await comb.switchEditorMode('raw', 'toml', validateExec);
assert.equal(comb.getState().rawText.includes('Alice'), false);
assert.equal(comb.getState().rawText.includes('[review]'), false);
assert.ok(comb.getState().rawText.includes('blocked = true'));
assert.ok(comb.getState().rawText.includes('server_id = "stage-a"'));
comb.setRawText('');
assert.equal((await comb.switchEditorMode('structured', undefined, validateExec)).ok, false);
assert.equal(comb.getState().rawText, '');
assert.equal(comb.canExportConfirmed(), null);

// Enter completely different valid candidate and confirm as Bob
const newAudit = await postJson('/audit/manifest', {
  tools: [{ name: 'read_note', description: 'Read local file', inputSchema: { type: 'object', properties: { path: { type: 'string' } } } }],
});
const newDoc = structuredClone(newAudit.candidate_policy.json);
newDoc.servers[0].server_id = 'fresh-scope';
await comb.switchEditorMode('raw', 'json', validateExec);
assert.equal(comb.getState().rawText, '');
comb.setRawText(JSON.stringify(newDoc, null, 2));
const combNewVal = await comb.runValidate(validateExec);
assert.equal(combNewVal.ok, true);
assert.deepEqual(combNewVal.response.server_ids, ['fresh-scope']);
comb.setReviewerLabel('Bob');
comb.setReviewNotes('fresh-confirmed');
comb.setAckChecked(true);
const combBob = await comb.runConfirmReview(validateExec);
assert.equal(combBob.ok, true);
const indepComb = await validateExec({ format: 'toml', content: combBob.artifact.toml });
assert.equal(indepComb.valid, true);
assert.equal(indepComb.state, 'reviewed');
assert.deepEqual(indepComb.server_ids, ['fresh-scope']);
assert.equal(indepComb.artifact_digest, combBob.artifact.artifact_digest);
assert.equal(combBob.artifact.reviewed_by, 'Bob');
assert.equal(combBob.artifact.notes, 'fresh-confirmed');
assert.notEqual(combBob.artifact.artifact_digest, combAlice.artifact.artifact_digest);
assert.equal(combBob.artifact.toml.includes('Alice'), false);
assert.equal(combBob.artifact.toml.includes('stage-a'), false);
"""
    try:
        run = subprocess.run(
            [node, "--input-type=module", "-e", script, base_url],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
    finally:
        server.should_exit = True
        thread.join(timeout=5)
    assert run.returncode == 0, run.stderr
