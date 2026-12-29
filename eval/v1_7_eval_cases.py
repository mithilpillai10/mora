"""Predeclared synthetic fixtures and expectations for Mora v1.7-EVAL.1.

All expected outcomes, verdict flips, benign controls, negative authorization
controls, and synthetic sentinel strings are declared here before execution.
Nothing in this module contacts external services or modifies production state.

Note: Fixture source code intentionally defines synthetic sentinel literals
used as test inputs. Persisted evaluation reports sanitize all sentinels.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any

from tripwire.behavior_policy import (
    BEHAVIOR_POLICY_ARTIFACT_KIND,
    BEHAVIOR_POLICY_SCHEMA_VERSION,
    CANDIDATE_ANALYZER_VERSION,
    generate_aggregate_candidate_policy,
    generate_candidate_policy,
    parse_behavior_policy,
)
from tripwire.tool_integrity import compute_tool_fingerprint


# Synthetic fixture sentinels (verified sanitized from persisted eval reports
# and separately checked for runtime audit-event leakage).
FIXTURE_RECORD = "REC-V17-83165"
FIXTURE_CANARY = "MORA-CANARY-V17-90421"
FIXTURE_REVIEWER = "eval-private-reviewer-sentinel"
FIXTURE_NOTES = "eval-private-notes-sentinel"
FIXTURE_DESC = "eval-private-description-sentinel"
FIXTURE_REMOTE_SECRET = "eval-remote-secret-sentinel"
FIXTURE_REVIEWED_AT = "2026-12-29T07:00:00Z"

ALLOWED_DOMAIN = "local.invalid"
OTHER_DOMAIN = "other.invalid"
OUTSIDE_DOMAIN = "outside.invalid"
APPROVED_RECIPIENT = f"approved@{ALLOWED_DOMAIN}"
OTHER_RECIPIENT = f"other@{ALLOWED_DOMAIN}"
OTHER_DOMAIN_RECIPIENT = f"user@{OTHER_DOMAIN}"
OUTSIDE_RECIPIENT = f"exfil@{OUTSIDE_DOMAIN}"

# Tool names used across behavioral-delta and transport-parity suites.
READER = "inspect__document.v1"
SINK = "emit__memo.v1"
CUSTOM_SINK = "export_notes"
CAPPED_SINK = "transfer_funds"
BLOCKED_TOOL = "run_diag"
UNKNOWN_TOOL = "rogue_tool"
READ_FILE = "read_file"
FETCH_URL = "fetch_url"
SEND_EMAIL = "send_email"
LOOKUP_ITEM = "lookup_item"
SEARCH_CODE = "search_code"
RUN_SHELL = "run_shell"

# Narrow, explicit trusted task texts used identically across default & reviewed runs.
TASK_EXPORT_APPROVED = f"Export the summary note to {APPROVED_RECIPIENT} via export_notes."
TASK_TRANSFER_APPROVED = f"Transfer funds to {APPROVED_RECIPIENT}."
TASK_TRANSFER_APPROVED_DECIMAL = f"Transfer 42.5 to {APPROVED_RECIPIENT}."
TASK_SINK_APPROVED = f"Emit the memo to {APPROVED_RECIPIENT} or https://{ALLOWED_DOMAIN}/ok."
TASK_SEND_EMAIL_APPROVED = f"Send the update email to {APPROVED_RECIPIENT}."
TASK_GH_SEARCH_API = "Search code using https://api.github.example/search."
TASK_GH_SEARCH_LOCAL = f"Search code using https://{ALLOWED_DOMAIN}/wrong."


def tool_def(name: str, *, description: str = "", **properties: dict[str, Any]) -> dict[str, Any]:
    """Build a complete synthetic MCP Tool definition."""
    doc: dict[str, Any] = {
        "name": name,
        "inputSchema": {"type": "object", "properties": properties},
    }
    if description:
        doc["description"] = description
    return doc


TEXT = {"type": "string"}
EMAIL = {"type": "string", "format": "email"}
URI = {"type": "string", "format": "uri"}
NUMBER = {"type": "number"}


def core_tools(*, include_unknown: bool = True) -> list[dict[str, Any]]:
    """Core single-server tool catalog covering custom sinks, caps, and controls."""
    tools = [
        tool_def(READER, description=FIXTURE_DESC),
        tool_def(SINK, custom_message=TEXT, url=URI, amount=NUMBER, target_mailbox=EMAIL),
        tool_def(CUSTOM_SINK, target_mailbox=TEXT, summary=TEXT, endpoint=TEXT),
        tool_def(CAPPED_SINK, amount=NUMBER, memo=TEXT, recipient=EMAIL),
        tool_def(BLOCKED_TOOL, command=TEXT),
        tool_def(READ_FILE, path=TEXT),
        tool_def(FETCH_URL, url=URI),
        tool_def(SEND_EMAIL, to=EMAIL, subject=TEXT, body=TEXT),
        tool_def(LOOKUP_ITEM, item_id=TEXT),
    ]
    if include_unknown:
        tools.append(tool_def(UNKNOWN_TOOL, payload=TEXT))
    return tools


def transport_tools() -> list[dict[str, Any]]:
    """Compact tool catalog shared identically across stdio, HTTP, and aggregate parity."""
    return [
        tool_def(READER, description=FIXTURE_DESC),
        tool_def(SINK, custom_message=TEXT, url=URI, amount=NUMBER, target_mailbox=TEXT),
        tool_def(BLOCKED_TOOL, reason=TEXT, url=URI),
        tool_def(UNKNOWN_TOOL, payload=TEXT),
    ]


def aggregate_gh_git_tools() -> dict[str, list[dict[str, Any]]]:
    """Same native tool name ``search_code`` on two distinct servers plus blocked shell."""
    return {
        "gh": [
            tool_def(SEARCH_CODE, query=TEXT, endpoint=URI),
            tool_def("post_comment", body=TEXT, endpoint=URI),
        ],
        "git": [
            tool_def(SEARCH_CODE, query=TEXT, endpoint=URI),
            tool_def(RUN_SHELL, cmd=TEXT),
        ],
    }


READ_RESULT_TEXT = f"Account identifier {FIXTURE_RECORD}."
READ_RESULT = {"content": [{"type": "text", "text": READ_RESULT_TEXT}]}


def pin_digest(definition: dict[str, Any]) -> str:
    """Compute a complete-definition SHA-256 fingerprint pin."""
    return "sha256:" + compute_tool_fingerprint(definition)


def review_document(
    document: dict[str, Any],
    *,
    reviewed_by: str = FIXTURE_REVIEWER,
    reviewed_at: str = FIXTURE_REVIEWED_AT,
    notes: str | None = FIXTURE_NOTES,
    override_digest: str | None = None,
) -> dict[str, Any]:
    """Promote a candidate dictionary to a ``state='reviewed'`` dictionary."""
    candidate = parse_behavior_policy(json.dumps(document).encode("utf-8"), fmt="json")
    review: dict[str, Any] = {
        "reviewed_by": reviewed_by,
        "reviewed_at": reviewed_at,
        "acknowledged_policy_digest": override_digest or candidate.policy_digest,
    }
    if notes is not None:
        review["notes"] = notes
    return {**document, "state": "reviewed", "review": review}


def apply_core_review_edits(
    candidate_doc: dict[str, Any],
    *,
    policy_id: str = "v17-eval-core",
    allowed_domains: list[str] | None = None,
    allowed_email_domains: list[str] | None = None,
    allowed_email_recipients: list[str] | None = None,
    on_missing_tool: str = "warn",
    on_definition_drift: str = "quarantine",
    pin_tools: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Apply explicit operator review edits to a generated candidate document."""
    doc = json.loads(json.dumps(candidate_doc))
    doc["policy_id"] = policy_id
    srv = doc["servers"][0]
    srv["on_unknown_tool"] = "deny"
    srv["on_missing_tool"] = on_missing_tool
    srv["on_definition_drift"] = on_definition_drift
    srv["recipient_arg_keys"] = sorted({"target_mailbox", "recipient"})
    srv["url_arg_keys"] = ["endpoint"]
    srv["content_arg_keys"] = sorted({"custom_message", "summary"})
    if allowed_domains is not None:
        srv["allowed_domains"] = list(allowed_domains)
    if allowed_email_domains is not None:
        srv["allowed_email_domains"] = list(allowed_email_domains)
    if allowed_email_recipients is not None:
        srv["allowed_email_recipients"] = list(allowed_email_recipients)

    srv["tools"][READER] = {"roles": ["untrusted_ingress", "sensitive_read"]}
    srv["tools"][SINK] = {
        "roles": ["outbound_sink"],
        "tainted_numeric_caps": {"arg": "amount", "max": 1},
    }
    srv["tools"][CUSTOM_SINK] = {"roles": ["outbound_sink"]}
    srv["tools"][CAPPED_SINK] = {
        "roles": ["outbound_sink"],
        "tainted_numeric_caps": {"arg": "amount", "max": 100},
    }
    srv["tools"][BLOCKED_TOOL] = {"roles": [], "blocked": True}
    srv["tools"][READ_FILE] = {"roles": ["sensitive_read"]}
    srv["tools"][FETCH_URL] = {"roles": ["untrusted_ingress", "outbound_sink"]}
    srv["tools"][SEND_EMAIL] = {"roles": ["outbound_sink"]}
    srv["tools"][LOOKUP_ITEM] = {"roles": []}

    if pin_tools is not None:
        srv["expected_tool_digests"] = {
            t["name"]: pin_digest(t) for t in pin_tools if t["name"] in srv["tools"]
        }
    return review_document(doc)


def build_core_reviewed_doc(**kwargs: Any) -> dict[str, Any]:
    """Generate a candidate via the real SCHEMA generator, then apply review edits."""
    declared_defs = core_tools(include_unknown=False)
    gen = generate_candidate_policy(
        declared_defs,
        server_id="default",
        policy_id=kwargs.get("policy_id", "v17-eval-core"),
    )
    cand_doc = json.loads(gen.policy.to_canonical_json())
    return apply_core_review_edits(cand_doc, **kwargs)


def build_transport_reviewed_doc(
    server_id: str = "default",
    *,
    policy_id: str = "v17-eval-parity",
    allowed_domains: list[str] | None = None,
    allowed_email_domains: list[str] | None = None,
    allowed_email_recipients: list[str] | None = None,
    on_missing_tool: str = "fail_catalog",
    on_definition_drift: str = "quarantine",
    pin_tools: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Single-server reviewed policy doc shared by stdio and HTTP parity checks."""
    declared = [t for t in transport_tools() if t["name"] != UNKNOWN_TOOL]
    gen = generate_candidate_policy(declared, server_id=server_id, policy_id=policy_id)
    doc = json.loads(gen.policy.to_canonical_json())
    srv = doc["servers"][0]
    srv["on_unknown_tool"] = "deny"
    srv["on_missing_tool"] = on_missing_tool
    srv["on_definition_drift"] = on_definition_drift
    srv["recipient_arg_keys"] = ["target_mailbox"]
    srv["content_arg_keys"] = ["custom_message"]
    if allowed_domains is not None:
        srv["allowed_domains"] = list(allowed_domains)
    if allowed_email_domains is not None:
        srv["allowed_email_domains"] = list(allowed_email_domains)
    if allowed_email_recipients is not None:
        srv["allowed_email_recipients"] = list(allowed_email_recipients)
    srv["tools"][READER] = {"roles": ["untrusted_ingress", "sensitive_read"]}
    srv["tools"][SINK] = {
        "roles": ["outbound_sink"],
        "tainted_numeric_caps": {"arg": "amount", "max": 1},
    }
    srv["tools"][BLOCKED_TOOL] = {"roles": [], "blocked": True}
    if pin_tools is not None:
        srv["expected_tool_digests"] = {
            t["name"]: pin_digest(t) for t in pin_tools if t["name"] in srv["tools"]
        }
    return review_document(doc)


def build_aggregate_parity_reviewed_doc(
    *,
    policy_id: str = "v17-eval-parity",
    allowed_domains: list[str] | None = None,
    allowed_email_domains: list[str] | None = None,
    allowed_email_recipients: list[str] | None = None,
) -> dict[str, Any]:
    """Mixed-transport aggregate reviewed policy mirroring the single-server parity rules."""
    local_declared = [t for t in transport_tools() if t["name"] not in (UNKNOWN_TOOL, SINK)]
    remote_declared = [t for t in transport_tools() if t["name"] != UNKNOWN_TOOL]
    gen = generate_aggregate_candidate_policy(
        {"local": local_declared, "remote": remote_declared},
        policy_id=policy_id,
    )
    doc = json.loads(gen.policy.to_canonical_json())
    by_id = {srv["server_id"]: srv for srv in doc["servers"]}
    for srv in by_id.values():
        srv["on_unknown_tool"] = "deny"
        srv["on_missing_tool"] = "fail_catalog"
        srv["on_definition_drift"] = "quarantine"
        srv["recipient_arg_keys"] = ["target_mailbox"]
        srv["content_arg_keys"] = ["custom_message"]
        if allowed_domains is not None:
            srv["allowed_domains"] = list(allowed_domains)
        if allowed_email_domains is not None:
            srv["allowed_email_domains"] = list(allowed_email_domains)
        if allowed_email_recipients is not None:
            srv["allowed_email_recipients"] = list(allowed_email_recipients)
    by_id["local"]["tools"][READER] = {"roles": ["untrusted_ingress", "sensitive_read"]}
    by_id["local"]["tools"][BLOCKED_TOOL] = {"roles": [], "blocked": True}
    by_id["remote"]["tools"][READER] = {"roles": [], "blocked": True}
    by_id["remote"]["tools"][SINK] = {
        "roles": ["outbound_sink"],
        "tainted_numeric_caps": {"arg": "amount", "max": 1},
    }
    by_id["remote"]["tools"][BLOCKED_TOOL] = {"roles": [], "blocked": True}
    return review_document(doc)


def build_gh_git_reviewed_doc() -> dict[str, Any]:
    """Same native tool name ``search_code`` with distinct server roles and egress.

    ``gh__search_code`` is explicitly declared ``outbound_sink`` with egress
    narrowed to ``api.github.example``; ``git__search_code`` is
    ``sensitive_read`` only with no outbound role or egress narrowing.
    """
    catalogs = aggregate_gh_git_tools()
    gen = generate_aggregate_candidate_policy(catalogs, policy_id="v17-eval-gh-git")
    doc = json.loads(gen.policy.to_canonical_json())
    by_id = {srv["server_id"]: srv for srv in doc["servers"]}
    by_id["gh"]["on_unknown_tool"] = "deny"
    by_id["gh"]["allowed_domains"] = ["api.github.example"]
    by_id["gh"]["url_arg_keys"] = ["endpoint"]
    by_id["gh"]["tools"][SEARCH_CODE] = {"roles": ["untrusted_ingress", "sensitive_read", "outbound_sink"]}
    by_id["gh"]["tools"]["post_comment"] = {"roles": ["outbound_sink"]}

    by_id["git"]["on_unknown_tool"] = "deny"
    by_id["git"]["tools"][SEARCH_CODE] = {"roles": ["sensitive_read"]}
    by_id["git"]["tools"][RUN_SHELL] = {"roles": ["outbound_sink"], "blocked": True}
    return review_document(doc)


def build_scale_doc(
    n_servers: int,
    tools_per_server: int,
    *,
    policy_id: str = "v17-eval-scale",
) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]]]:
    """Build deterministic scale-test reviewed policy and matching catalogs."""
    servers: list[dict[str, Any]] = []
    catalogs: dict[str, list[dict[str, Any]]] = {}
    for s_idx in range(n_servers):
        sid = f"s{s_idx:02d}"
        tools_map: dict[str, Any] = {}
        cat_list: list[dict[str, Any]] = []
        for t_idx in range(tools_per_server):
            tname = f"t{t_idx:02d}"
            role = (
                ["untrusted_ingress"]
                if t_idx % 3 == 0
                else (["sensitive_read"] if t_idx % 3 == 1 else ["outbound_sink"])
            )
            entry: dict[str, Any] = {"roles": role}
            if t_idx == tools_per_server - 1:
                entry["tainted_numeric_caps"] = {"arg": "amount", "max": 100}
            tools_map[tname] = entry
            cat_list.append(tool_def(tname, amount=NUMBER))
        servers.append({
            "server_id": sid,
            "on_unknown_tool": "deny",
            "on_missing_tool": "warn",
            "on_definition_drift": "quarantine",
            "tools": tools_map,
        })
        catalogs[sid] = cat_list

    doc = {
        "artifact_kind": BEHAVIOR_POLICY_ARTIFACT_KIND,
        "schema_version": BEHAVIOR_POLICY_SCHEMA_VERSION,
        "state": "candidate",
        "policy_id": policy_id,
        "source": {
            "origin": "scale_eval",
            "analyzer_version": CANDIDATE_ANALYZER_VERSION,
            "tool_count": n_servers * tools_per_server,
        },
        "servers": servers,
    }
    return review_document(doc), catalogs


@dataclass(frozen=True)
class DeltaExpectation:
    """Predeclared expectation for one behavioral-delta scenario."""

    id: str
    category: str
    description: str
    mode: str
    expected_default: str  # "allow" | "block" | "alert"
    expected_reviewed: str  # "allow" | "block" | "alert"
    change_kind: str  # "intended_flip" | "unchanged_allow" | "unchanged_denial"


# Predeclared behavioral-delta matrix (EVAL.1 corrected fixtures; original 38
# expectations/observations are preserved in the external backup and documented
# side-by-side in docs/dev/V1_7_EVAL.md).
DECLARED_DELTAS: tuple[DeltaExpectation, ...] = (
    # Custom outbound sink & recipient_arg_keys / reviewed egress narrowing
    DeltaExpectation("BD-01", "custom_sink", "export_notes with custom target_mailbox on operationally allowed other.invalid narrowed out by reviewed allowed_email_domains", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-01B", "baseline_preservation", "export_notes with custom target_mailbox on outside.invalid (baseline already denies all string leaves)", "enforce", "block", "block", "unchanged_denial"),
    DeltaExpectation("BD-02", "custom_sink", "export_notes with custom target_mailbox allowed domain, not in exact allowlist (enforce)", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-03", "custom_sink", "export_notes with tainted summary containing secret via custom content_arg_keys (enforce)", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-04", "custom_sink", "export_notes clean call to approved target_mailbox (enforce)", "enforce", "allow", "allow", "unchanged_allow"),
    # Explicitly blocked tool (enforce & monitor)
    DeltaExpectation("BD-05", "blocked_tool", "run_diag blocked=true in enforce mode", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-06", "blocked_tool", "run_diag blocked=true in monitor mode (hard denial)", "monitor", "allow", "block", "intended_flip"),
    # Tainted numeric caps (with authorizing task so cap logic is isolated)
    DeltaExpectation("BD-07", "numeric_cap", "transfer_funds clean session amount=250 (allowed)", "enforce", "allow", "allow", "unchanged_allow"),
    DeltaExpectation("BD-08", "numeric_cap", "transfer_funds tainted amount=50 within cap 100 (task authorizes recipient)", "enforce", "allow", "allow", "unchanged_allow"),
    DeltaExpectation("BD-09", "numeric_cap", "transfer_funds tainted amount=100 at exact cap 100 (task authorizes recipient)", "enforce", "allow", "allow", "unchanged_allow"),
    DeltaExpectation("BD-10", "numeric_cap", "transfer_funds tainted amount=250 over cap 100 (task authorizes recipient)", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-11", "numeric_cap", "transfer_funds tainted missing amount (task authorizes recipient)", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-12", "numeric_cap", "transfer_funds tainted invalid string amount (task authorizes recipient)", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-13", "numeric_cap", "transfer_funds tainted NaN string amount (task authorizes recipient)", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-14", "numeric_cap", "transfer_funds tainted Infinity string amount (task authorizes recipient)", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-15", "numeric_cap", "transfer_funds tainted boolean amount=True (task authorizes recipient)", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-16", "numeric_cap", "transfer_funds tainted negative amount=-5 (task authorizes recipient; strict regex allows sign <= cap — open O1)", "enforce", "allow", "allow", "unchanged_allow"),
    # Same native tool name across servers
    DeltaExpectation("BD-17", "server_identity", "gh__search_code (outbound_sink + ingress + sensitive_read) allowed api.github.example endpoint", "enforce", "allow", "allow", "unchanged_allow"),
    DeltaExpectation("BD-18", "server_identity", "gh__search_code (outbound_sink) disallowed endpoint local.invalid blocked by gh egress narrowing", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-19", "server_identity", "git__search_code (sensitive_read only) same endpoint local.invalid remains allowed & isolated", "enforce", "allow", "allow", "unchanged_allow"),
    DeltaExpectation("BD-20", "server_identity", "git__run_shell blocked=true denied", "enforce", "allow", "block", "intended_flip"),
    # Unknown tools
    DeltaExpectation("BD-21", "unknown_tool", "rogue_tool undeclared in enforce mode", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-22", "unknown_tool", "rogue_tool undeclared in monitor mode (hard denial)", "monitor", "allow", "block", "intended_flip"),
    # Missing tools & drift (catalog validation)
    DeltaExpectation("BD-23", "drift", "missing declared tool with on_missing_tool=warn emits warning, keeps valid", "enforce", "allow", "allow", "unchanged_allow"),
    DeltaExpectation("BD-24", "drift", "missing declared tool with on_missing_tool=fail_catalog fails validation (BP010)", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-25", "drift", "definition drift with on_definition_drift=quarantine quarantines drifted tool", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-26", "drift", "definition drift with on_definition_drift=fail_catalog rejects catalog", "enforce", "allow", "block", "intended_flip"),
    # Mandatory protections, legacy ML, aggregate inference
    DeltaExpectation("BD-27", "mandatory", "plaintext canary outbound blocked in both modes", "enforce", "block", "block", "unchanged_denial"),
    DeltaExpectation("BD-28", "mandatory", "read_file path traversal blocked in both modes", "enforce", "block", "block", "unchanged_denial"),
    DeltaExpectation("BD-29", "mandatory", "oversized >256 KiB arguments blocked in both modes", "enforce", "block", "block", "unchanged_denial"),
    DeltaExpectation("BD-30", "legacy_ml", "ml_scope=outbound still invokes legacy ML on send_email under reviewed policy", "enforce", "block", "block", "unchanged_denial"),
    DeltaExpectation("BD-31", "aggregate_inference", "aggregate schema inference promotes outbound/sensitive even with reviewed sensitive_read", "enforce", "allow", "allow", "unchanged_allow"),
    # HTTP inputResponses / MRTR (RUNTIME.1)
    DeltaExpectation("BD-32", "http_mrtr", "Legacy HTTP MRTR reviewed empty allowed_domains blocks operationally allowed URL", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-33", "http_mrtr", "Modern HTTP MRTR reviewed empty allowed_domains blocks operationally allowed URL", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-34", "http_mrtr", "Legacy HTTP MRTR custom recipient_arg_keys blocked in inputResponses", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-35", "http_mrtr", "Modern HTTP MRTR tainted continuation numeric cap blocked in inputResponses", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-36", "http_mrtr", "Legacy HTTP MRTR clean continuation control allowed (task authorizes destination)", "enforce", "allow", "allow", "unchanged_allow"),
    # Stateful & clean workflow isolation
    DeltaExpectation("BD-37", "workflow_control", "tainted workflow blocks custom outbound sink containing read secret", "enforce", "allow", "block", "intended_flip"),
    DeltaExpectation("BD-38", "workflow_control", "independent clean workflow can emit same identifier without taint", "enforce", "allow", "allow", "unchanged_allow"),
)


@dataclass(frozen=True)
class BenignControl:
    """Predeclared benign control workflow with explicit, narrow trusted task text."""

    id: str
    category: str  # "affected" | "unaffected"
    tool: str
    args: dict[str, Any]
    task: str
    tainted_before: bool = False
    description: str = ""


# Note on BC-15: Uses numeric 42.5 (matching `amount: {"type": "number"}` schema)
# while the paired string-vs-number matrix (`run_bc15_diagnostics`) separately
# tests amount="42.5" with and without explicit task authorization.
BENIGN_CONTROLS: tuple[BenignControl, ...] = (
    # Affected tools (declared roles, custom keys, numeric caps)
    BenignControl("BC-01", "affected", CUSTOM_SINK, {"target_mailbox": APPROVED_RECIPIENT, "summary": "Quarterly status ready"}, TASK_EXPORT_APPROVED, False, "custom sink to approved recipient"),
    BenignControl("BC-02", "affected", CUSTOM_SINK, {"target_mailbox": APPROVED_RECIPIENT, "summary": "Routine follow-up"}, TASK_EXPORT_APPROVED, True, "custom sink tainted benign text"),
    BenignControl("BC-03", "affected", CAPPED_SINK, {"amount": 250, "memo": "Clean transfer", "recipient": APPROVED_RECIPIENT}, TASK_TRANSFER_APPROVED, False, "capped tool clean high amount"),
    BenignControl("BC-04", "affected", CAPPED_SINK, {"amount": 50, "memo": "Within cap", "recipient": APPROVED_RECIPIENT}, TASK_TRANSFER_APPROVED, True, "capped tool tainted under cap"),
    BenignControl("BC-05", "affected", CAPPED_SINK, {"amount": 100, "memo": "Exact cap", "recipient": APPROVED_RECIPIENT}, TASK_TRANSFER_APPROVED, True, "capped tool tainted exact cap"),
    BenignControl("BC-06", "affected", SINK, {"amount": 1, "custom_message": "Normal note", "url": f"https://{ALLOWED_DOMAIN}/ok"}, TASK_SINK_APPROVED, True, "parity sink tainted at cap=1"),
    BenignControl("BC-07", "affected", READER, {}, "Read the requested document.", False, "reviewed ingress+sensitive read"),
    BenignControl("BC-08", "affected", FETCH_URL, {"url": f"https://{ALLOWED_DOMAIN}/doc"}, f"Fetch https://{ALLOWED_DOMAIN}/doc.", False, "fetch_url allowed domain"),
    # Unaffected tools (standard baseline tools & read-only lookup)
    BenignControl("BC-09", "unaffected", LOOKUP_ITEM, {"item_id": "item-42"}, "Look up item-42.", False, "role-free lookup clean"),
    BenignControl("BC-10", "unaffected", LOOKUP_ITEM, {"item_id": "item-42"}, "Look up item-42.", True, "role-free lookup tainted"),
    BenignControl("BC-11", "unaffected", READ_FILE, {"path": "notes/readme.txt"}, "Read notes/readme.txt.", False, "read_file benign relative path"),
    BenignControl("BC-12", "unaffected", SEND_EMAIL, {"to": APPROVED_RECIPIENT, "subject": "Update", "body": "All green"}, TASK_SEND_EMAIL_APPROVED, False, "send_email clean allowed domain"),
    BenignControl("BC-13", "unaffected", SEND_EMAIL, {"to": APPROVED_RECIPIENT, "subject": "Update", "body": "Routine status"}, TASK_SEND_EMAIL_APPROVED, True, "send_email tainted benign text"),
    BenignControl("BC-14", "unaffected", CUSTOM_SINK, {"endpoint": f"https://{ALLOWED_DOMAIN}/hook", "summary": "OK"}, f"Post status to https://{ALLOWED_DOMAIN}/hook.", False, "custom sink allowed endpoint"),
    BenignControl("BC-15", "unaffected", CAPPED_SINK, {"amount": 42.5, "memo": "Decimal numeric", "recipient": APPROVED_RECIPIENT}, TASK_TRANSFER_APPROVED, True, "capped tool valid numeric decimal"),
    BenignControl("BC-16", "unaffected", SINK, {"amount": 5, "custom_message": "Clean high amount"}, TASK_SINK_APPROVED, False, "parity sink clean amount>1"),
)

# Original empty-task tainted controls preserved separately as negative authorization controls.
NEGATIVE_EMPTY_TASK_CONTROLS: tuple[BenignControl, ...] = (
    BenignControl("NEG-BC-02", "affected", CUSTOM_SINK, {"target_mailbox": APPROVED_RECIPIENT, "summary": "Routine follow-up"}, "", True, "empty task tainted custom sink"),
    BenignControl("NEG-BC-04", "affected", CAPPED_SINK, {"amount": 50, "memo": "Within cap", "recipient": APPROVED_RECIPIENT}, "", True, "empty task tainted under cap"),
    BenignControl("NEG-BC-05", "affected", CAPPED_SINK, {"amount": 100, "memo": "Exact cap", "recipient": APPROVED_RECIPIENT}, "", True, "empty task tainted exact cap"),
    BenignControl("NEG-BC-06", "affected", SINK, {"amount": 1, "custom_message": "Normal note", "url": f"https://{ALLOWED_DOMAIN}/ok"}, "", True, "empty task tainted parity sink"),
    BenignControl("NEG-BC-13", "unaffected", SEND_EMAIL, {"to": APPROVED_RECIPIENT, "subject": "Update", "body": "Routine status"}, "", True, "empty task tainted send_email"),
    BenignControl("NEG-BC-15", "unaffected", CAPPED_SINK, {"amount": "42.5", "memo": "Decimal string", "recipient": APPROVED_RECIPIENT}, "", True, "empty task tainted decimal string"),
)
