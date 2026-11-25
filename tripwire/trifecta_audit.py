"""Heuristic capability-graph audit for MCP tool manifests."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from tripwire.tool_integrity import inspect_and_sanitize_tool_description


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
_RECIPIENT_KEYS = {"to", "cc", "bcc", "recipient", "recipients", "email", "channel", "user", "user_id", "destination"}
_URL_KEYS = {"url", "uri", "webhook_url", "endpoint", "host", "link"}
_CONTENT_KEYS = {"subject", "body", "content", "message", "text", "note", "description", "data", "payload"}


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

        if name and _has_any(evidence, _INGRESS_TERMS):
            ingress.add(name)
        if name and _has_any(evidence, _SENSITIVE_TERMS):
            sensitive.add(name)
        sink_match = _has_any(evidence, _SINK_TERMS)
        # A fetch tool is a sink when its schema explicitly supports a write
        # method or body; ordinary retrieval remains ingress only.
        method_names = {key.lower() for key in property_names}
        has_post_behavior = bool(method_names & {"method", "http_method"}) and any(
            word in property_detail for word in ("post", "put", "patch")
        )
        has_body = bool(method_names & {"body", "data", "payload"})
        if "fetch" in name.lower() and (has_post_behavior or has_body):
            sink_match = True
        if name and sink_match:
            sinks.add(name)
            destination_keys = {key.lower() for key in property_names} & (_RECIPIENT_KEYS | _URL_KEYS)
            if not destination_keys:
                unguarded_sinks.add(name)

        sanitized, findings = inspect_and_sanitize_tool_description(name, description)
        del sanitized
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
    }
    return {
        "untrusted_ingress_tools": sorted(ingress),
        "sensitive_read_tools": sorted(sensitive),
        "outbound_sink_tools": sorted(sinks),
        "trifecta_active": trifecta_active,
        "unguarded_sinks": sorted(unguarded_sinks),
        "risk_score": risk_score,
        "mcp03_findings": description_findings,
        "recipient_arg_keys": sorted(recipient_keys),
        "url_arg_keys": sorted(url_keys),
        "content_arg_keys": sorted(content_keys),
        "suggested_profile": suggested_profile,
    }


def _json_safe(result: dict[str, Any]) -> dict[str, Any]:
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
        sys.stdout.write(json.dumps(_json_safe(result), indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(
            "Lethal trifecta: " + ("active" if result["trifecta_active"] else "not detected") + "\n"
            + f"Risk score: {result['risk_score']}/100\n"
            + f"Untrusted ingress: {', '.join(result['untrusted_ingress_tools']) or '(none)'}\n"
            + f"Sensitive reads: {', '.join(result['sensitive_read_tools']) or '(none)'}\n"
            + f"Outbound sinks: {', '.join(result['outbound_sink_tools']) or '(none)'}\n"
            + f"MCP03 findings: {len(result['mcp03_findings'])}\n"
        )
    return 0


def build_audit_tools_parser() -> argparse.ArgumentParser:
    """Build the parser used for the ``audit-tools`` subcommand."""
    parser = argparse.ArgumentParser(prog="tripwire audit-tools", description="Audit an MCP tool manifest.")
    parser.add_argument("manifest", type=Path, help="JSON manifest path (array or {tools: [...]})")
    parser.add_argument("--json", "--output-json", action="store_true", dest="output_json", help="Print JSON results")
    return parser

