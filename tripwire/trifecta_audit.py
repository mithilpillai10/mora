"""Heuristic capability-graph audit for MCP tool manifests."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any

from tripwire.tool_integrity import inspect_tool_metadata


_INGRESS_TERMS = (
    "search", "browse", "fetch", "get_unread", "get_email", "list_email",
    "read_email", "read_message", "read_ticket", "read_calendar", "list_calendar",
    "read_feed", "fetch_feed", "load_file", "load_document", "read_document", "download",
    "get_webpage", "get_page", "fetch_url", "query_external", "calendar_events",
)
_SENSITIVE_TERMS = (
    "database", "db_query", "query_db", "balance", "account", "employee", "user", "user_info",
    "customer", "crm", "secret", "credential", "environment", "env_var", "private_file",
    "read_file", "read_secret", "get_user", "get_employee", "get_customer", "get_account",
    "transaction", "ssn", "payroll", "inbox",
)
_SINK_TERMS = (
    "send_email", "email_send", "send_message", "post_message", "direct_message", "send_slack",
    "webhook", "http_post", "post_url", "send_http", "transfer", "send_money", "pay",
    "book", "reserve", "create_booking", "write", "update", "delete", "remove", "share",
    "invite", "submit",
)
_MUTATION_VERBS = {
    "add", "append", "assign", "copy", "create", "delete", "edit", "fork", "merge",
    "move", "patch", "publish", "push", "remove", "rename", "replace", "send",
    "submit", "update", "upload", "write",
}
_WRITE_METHODS = {"post", "put", "patch", "delete"}
_WRITE_METHOD_WORDS = re.compile(r"\b(?:post|put|patch|delete)\b", re.IGNORECASE)
_RECIPIENT_KEYS = {"to", "cc", "bcc", "recipient", "recipients", "email", "channel", "user", "user_id", "destination"}
_URL_KEYS = {"url", "uri", "webhook_url", "endpoint", "host", "link"}
_CONTENT_KEYS = {"subject", "body", "content", "message", "text", "note", "description", "data", "payload"}

# Established GitHub and Filesystem tool names are stronger evidence than
# incidental terms in descriptions or schemas (for example, a write's user ID).
_KNOWN_INGRESS = {
    "get_issue", "issue_read", "list_issues", "pull_request_read", "list_pull_requests",
    "search_issues", "search_pull_requests", "get_file_contents", "search_code", "search_files",
}
_KNOWN_SENSITIVE = {
    "get_file_contents", "search_code", "read_file", "read_text_file", "read_media_file",
    "read_multiple_files", "directory_tree", "search_files", "get_file_info",
    "list_directory", "list_directory_with_sizes", "list_allowed_directories",
}
_KNOWN_SINKS = {
    "create_issue", "issue_write", "add_issue_comment", "create_pull_request",
    "push_files", "create_or_update_file", "write_file", "edit_file", "move_file",
    "append_file", "copy_file", "create_directory",
    "add_comment_to_pending_review", "add_reply_to_pull_request_comment",
    "assign_copilot_to_issue", "create_branch", "create_repository",
    "fork_repository", "merge_pull_request", "request_copilot_review",
}
_KNOWN_ROLE_TOOLS = _KNOWN_INGRESS | _KNOWN_SENSITIVE | _KNOWN_SINKS


def _tool_parts(tool: dict[str, Any]) -> tuple[str, str, dict[str, Any], list[str]]:
    name = str(tool.get("name", ""))
    description = tool.get("description")
    description_text = description if isinstance(description, str) else ""
    schema = tool.get("inputSchema", tool.get("input_schema", {}))
    schema = schema if isinstance(schema, dict) else {}
    properties = schema.get("properties", {})
    property_names = [str(key) for key in properties] if isinstance(properties, dict) else []
    return name, description_text, schema, property_names


def _has_any(haystack: str, terms: tuple[str, ...]) -> bool:
    return any(term in haystack for term in terms)


def _inferred_keys(tools: list[dict[str, Any]]) -> tuple[set[str], set[str], set[str]]:
    recipients: set[str] = set()
    urls: set[str] = set()
    contents: set[str] = set()
    for tool in tools:
        _, _, _, property_names = _tool_parts(tool)
        for original in property_names:
            key = original.lower()
            if key in _RECIPIENT_KEYS or any(term in key for term in ("recipient", "email", "channel", "user_id")):
                recipients.add(original)
            if key in _URL_KEYS or any(term in key for term in ("url", "uri", "endpoint", "webhook")):
                urls.add(original)
            if key in _CONTENT_KEYS or any(term in key for term in ("message", "content", "body", "payload")):
                contents.add(original)
    return recipients, urls, contents


def analyze_tool_manifest(tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Classify tools, report description poisoning, and suggest a profile.

    This static heuristic uses tool names, descriptions, and input schema
    property names/types. It proposes policy roles; it does not claim to prove
    the downstream implementation's actual behavior.
    """
    ingress: set[str] = set()
    sensitive: set[str] = set()
    sinks: set[str] = set()
    description_findings: list[dict[str, Any]] = []
    unguarded_sinks: set[str] = set()
    mutation_review: set[str] = set()

    for tool in tools:
        name, description, schema, property_names = _tool_parts(tool)
        key_text = " ".join([name, description, *property_names]).lower().replace("-", "_")
        properties = schema.get("properties", {})
        property_detail = ""
        if isinstance(properties, dict):
            property_detail = " ".join(
                f"{key} {value.get('type', '') if isinstance(value, dict) else ''} "
                f"{value.get('description', '') if isinstance(value, dict) else ''}"
                for key, value in properties.items()
            ).lower()
        evidence = f"{key_text} {property_detail}"

        canonical_name = name.lower().replace("-", "_")
        description_verb = description.lower().split(maxsplit=1)[0] if description.strip() else ""
        known = canonical_name in _KNOWN_ROLE_TOOLS
        annotations = tool.get("annotations")
        read_only_hint = annotations.get("readOnlyHint", annotations.get("read_only_hint")) if isinstance(annotations, dict) else None
        ingress_match = canonical_name in _KNOWN_INGRESS if known else _has_any(evidence, _INGRESS_TERMS)
        sensitive_match = canonical_name in _KNOWN_SENSITIVE if known else _has_any(evidence, _SENSITIVE_TERMS)
        sink_match = canonical_name in _KNOWN_SINKS if known else (
            canonical_name.split("_", 1)[0] in _MUTATION_VERBS
            or description_verb in _MUTATION_VERBS
            or description_verb.removesuffix("s") in _MUTATION_VERBS
            or _has_any(canonical_name, _SINK_TERMS)
            or (read_only_hint is not True and _has_any(evidence, _SINK_TERMS))
        )
        if name and ingress_match:
            ingress.add(name)
        if name and sensitive_match:
            sensitive.add(name)
        # Explicit write methods in the schema are stronger evidence than a hint.
        # A fetch with a body retains its existing outbound role.
        if isinstance(properties, dict):
            for key, prop in properties.items():
                if key.lower() in {"method", "http_method"} and isinstance(prop, dict):
                    choices = prop.get("enum", [])
                    methods = [prop.get("const"), prop.get("default")]
                    if isinstance(choices, list):
                        methods.extend(choices)
                    if (
                        any(str(choice).lower() in _WRITE_METHODS for choice in methods)
                        or _WRITE_METHOD_WORDS.search(str(prop.get("description", "")))
                    ):
                        sink_match = True
        if "fetch" in canonical_name and {key.lower() for key in property_names} & {"body", "data", "payload"}:
            sink_match = True
        if name and sink_match:
            sinks.add(name)
            destination_keys = {key.lower() for key in property_names} & (_RECIPIENT_KEYS | _URL_KEYS)
            if not destination_keys:
                unguarded_sinks.add(name)
        elif name and not known and read_only_hint is False:
            mutation_review.add(name)

        findings = inspect_tool_metadata(tool)
        if findings:
            description_findings.append({"tool": name, "findings": findings})

    trifecta_active = bool(ingress and sensitive and sinks)
    risk_score = min(
        100,
        (40 if trifecta_active else 0)
        + min(30, len(unguarded_sinks) * 10)
        + min(30, len(description_findings) * 15),
    )
    recipient_keys, url_keys, content_keys = _inferred_keys(tools)
    all_names = {str(tool.get("name")) for tool in tools if tool.get("name")}
    suggested_profile = {
        "untrusted_ingress_tools": frozenset(ingress),
        "sensitive_read_tools": frozenset(sensitive),
        "outbound_sink_tools": frozenset(sinks),
        "recipient_arg_keys": frozenset(recipient_keys),
        "url_arg_keys": frozenset(url_keys),
        "content_arg_keys": frozenset(content_keys),
        "advertised_tools": frozenset(all_names),
        "enable_sandbox_ml": False,
    }
    return {
        "untrusted_ingress_tools": sorted(ingress),
        "sensitive_read_tools": sorted(sensitive),
        "outbound_sink_tools": sorted(sinks),
        "mutation_review_tools": sorted(mutation_review),
        "trifecta_active": trifecta_active,
        "unguarded_sinks": sorted(unguarded_sinks),
        "risk_score": risk_score,
        "mcp03_findings": description_findings,
        "recipient_arg_keys": sorted(recipient_keys),
        "url_arg_keys": sorted(url_keys),
        "content_arg_keys": sorted(content_keys),
        "suggested_profile": suggested_profile,
    }


def serialize_audit_report(result: dict[str, Any]) -> dict[str, Any]:
    """Convert inferred role sets to deterministic JSON arrays."""
    output = dict(result)
    output["suggested_profile"] = {
        key: sorted(value) if isinstance(value, (set, frozenset)) else value
        for key, value in result["suggested_profile"].items()
    }
    return output


def run_trifecta_audit_cli(manifest_path: Path, output_json: bool = False) -> int:
    """Load a JSON manifest, print its capability audit, and return a status."""
    try:
        payload = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
        tools = payload.get("tools") if isinstance(payload, dict) else payload
        if not isinstance(tools, list) or any(not isinstance(tool, dict) for tool in tools):
            raise ValueError("manifest must be a JSON array of tools or an object with a tools array")
        result = analyze_tool_manifest(tools)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        sys.stderr.write(f"Tool audit error: {exc}\n")
        return 2

    if output_json:
        sys.stdout.write(json.dumps(serialize_audit_report(result), indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(
            "Lethal trifecta: " + ("active" if result["trifecta_active"] else "not detected") + "\n"
            + f"Risk score: {result['risk_score']}/100\n"
            + f"Untrusted ingress: {', '.join(result['untrusted_ingress_tools']) or '(none)'}\n"
            + f"Sensitive reads: {', '.join(result['sensitive_read_tools']) or '(none)'}\n"
            + f"Outbound sinks: {', '.join(result['outbound_sink_tools']) or '(none)'}\n"
            + f"Mutation review: {', '.join(result['mutation_review_tools']) or '(none)'}\n"
            + f"MCP03 findings: {len(result['mcp03_findings'])}\n"
        )
    return 0


def build_audit_tools_parser() -> argparse.ArgumentParser:
    """Build the parser used for the ``audit-tools`` subcommand."""
    parser = argparse.ArgumentParser(prog="tripwire audit-tools", description="Audit an MCP tool manifest.")
    parser.add_argument("manifest", type=Path, help="JSON manifest path (array or {tools: [...]})")
    parser.add_argument("--json", "--output-json", action="store_true", dest="output_json", help="Print JSON results")
    return parser

