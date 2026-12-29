"""Heuristic capability-graph audit for MCP tool manifests."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile
from typing import Any
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict, Field, model_validator

from tripwire.audit_chain import _strict_json_loads
from tripwire.policy import read_bounded_regular_file
from tripwire.tool_integrity import inspect_and_sanitize_tool_description, inspect_tool_metadata


MAX_MANIFEST_BYTES = 512 * 1024
_MAX_SCHEMA_DEPTH = 24
_MAX_SCHEMA_NODES = 2048


class _ManifestTool(BaseModel):
    model_config = ConfigDict(strict=True, extra="allow")

    name: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.-]+$")
    title: str | None = None
    description: str | None = None
    inputSchema: dict[str, Any] = Field(default_factory=dict)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    outputSchema: dict[str, Any] | None = None
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] | None = None
    metadata: dict[str, Any] | None = Field(default=None, alias="_meta")
    meta: dict[str, Any] | None = None

    @model_validator(mode="after")
    def validate_descriptor(self) -> _ManifestTool:
        for wire, alias in (("inputSchema", "input_schema"), ("outputSchema", "output_schema"), ("metadata", "meta")):
            if wire in self.model_fields_set and alias in self.model_fields_set:
                raise ValueError("Duplicate tool field aliases")
        annotations = self.annotations or {}
        for name in ("readOnlyHint", "read_only_hint", "destructiveHint", "idempotentHint", "openWorldHint"):
            if name in annotations and type(annotations[name]) is not bool:
                raise ValueError("Invalid tool annotation")
        if "title" in annotations and not isinstance(annotations["title"], str):
            raise ValueError("Invalid tool annotation title")
        return self


class _Manifest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    tools: list[_ManifestTool]
    server_name: str = ""
    nextCursor: str | None = None
    metadata: dict[str, Any] | None = Field(default=None, alias="_meta")
    resultType: str | None = None


def parse_tool_manifest(body: bytes | bytearray) -> dict[str, Any]:
    """Apply the same JSON and descriptor constraints to file and HTTP input."""
    if len(body) > MAX_MANIFEST_BYTES:
        raise ValueError("Tool manifest exceeds 512 KiB")
    payload = _strict_json_loads(bytes(body))
    if isinstance(payload, list):
        payload = {"tools": payload}
    manifest = _Manifest.model_validate(payload)
    if len({tool.name for tool in manifest.tools}) != len(manifest.tools):
        raise ValueError("Duplicate tool names")
    # Validate UTF-8 even in schemas and opaque extension metadata.
    json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return payload


_INGRESS_TERMS = (
    "search", "browse", "fetch", "get_unread", "get_email", "list_email",
    "read_email", "read_message", "read_ticket", "read_calendar", "list_calendar",
    "read_feed", "fetch_feed", "load_file", "load_document", "read_document", "download",
    "get_webpage", "get_page", "fetch_url", "query_external", "calendar_events",
)
_SENSITIVE_NOUNS = {
    "account", "balance", "credential", "crm", "customer", "database", "db", "employee",
    "env", "environment", "file", "inbox", "payroll", "secret", "ssn", "transaction", "user",
}
_FILE_PATH_KEYS = {"path", "file_path"}
_READ_VERBS = {
    "access", "download", "fetch", "get", "inspect", "load", "lookup", "open", "query",
    "read", "retrieve", "search", "view",
}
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
_EXECUTION_VERBS = {"eval", "evaluate", "exec", "execute", "invoke", "run", "spawn"}
_NON_READ_VERBS = _MUTATION_VERBS | _EXECUTION_VERBS | {"enumerate", "list", "save"}
_SHELL_NAMES = {"bash", "cmd", "powershell", "pwsh", "sh", "shell", "terminal", "zsh"}
_EXECUTION_TARGETS = _SHELL_NAMES | {"code", "command", "commands", "script", "scripts"}
_COMMAND_KEYS = {"cmd", "code", "command", "commands", "script", "shell_command", "source_code"}
_CAMEL_CASE_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_CAPABILITY_TOKEN = re.compile(r"[a-z0-9]+")
_EXECUTION_DESCRIPTION = re.compile(
    r"(?<!not )(?<!never )\b(?:eval(?:uate)?|exec(?:ute)?|invoke|run|spawn)s?\s+"
    r"(?:(?:a|an|any|arbitrary|provided|user supplied|native|system|host|local|shell|"
    r"bash|powershell|python|javascript|os)\s+)*(?:code|commands?|scripts?|shell|bash|powershell)\b"
)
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


def _resolve_schema_ref(root: dict[str, Any], ref: Any) -> Any:
    if ref == "#":
        return root
    if not isinstance(ref, str) or not ref.startswith("#/") or len(ref) > 1024:
        return None
    target: Any = root
    for key in unquote(ref[2:]).split("/"):
        if re.search(r"~(?![01])", key):
            return None
        key = key.replace("~1", "/").replace("~0", "~")
        if isinstance(target, dict) and key in target:
            target = target[key]
        elif isinstance(target, list) and re.fullmatch(r"0|[1-9][0-9]{0,8}", key) and int(key) < len(target):
            target = target[int(key)]
        else:
            return None
    return target


def _schema_capabilities(root: dict[str, Any]) -> tuple[dict[str, list[dict[str, Any]]], bool, bool]:
    properties: dict[str, list[dict[str, Any]]] = {}
    active: set[tuple[int, bool]] = set()
    visited: set[tuple[int, bool]] = set()
    writes = False
    unresolved = False
    remaining = _MAX_SCHEMA_NODES

    def visit(schema: Any, depth: int, is_method: bool = False) -> None:
        nonlocal writes, unresolved, remaining
        visit_key = (id(schema), is_method)
        if remaining <= 0:
            unresolved = True
            return
        remaining -= 1
        if depth > _MAX_SCHEMA_DEPTH or visit_key in active:
            unresolved = True
            return
        if type(schema) is bool or visit_key in visited:
            return
        if not isinstance(schema, dict):
            unresolved = True
            return
        active.add(visit_key)
        if is_method:
            choices = schema.get("enum", [])
            if any(
                isinstance(value, str) and value.lower() in _WRITE_METHODS
                for value in (schema.get("const"), schema.get("default"))
            ) or (
                isinstance(choices, list)
                and any(isinstance(value, str) and value.lower() in _WRITE_METHODS for value in choices)
            ) or (
                isinstance(description := schema.get("description"), str)
                and _WRITE_METHOD_WORDS.search(description)
            ):
                writes = True
        if "$ref" in schema:
            visit(_resolve_schema_ref(root, schema["$ref"]), depth + 1, is_method)
        for keyword in ("anyOf", "oneOf", "allOf"):
            branches = schema.get(keyword, [])
            if not isinstance(branches, list):
                unresolved = True
                continue
            for branch in branches:
                visit(branch, depth + 1, is_method)
                if remaining <= 0:
                    break
        declared = schema.get("properties", {})
        if isinstance(declared, dict):
            for name, child in declared.items():
                if remaining <= 0:
                    unresolved = True
                    break
                definitions = properties.setdefault(name, [])
                if isinstance(child, dict):
                    definitions.append(child)
                visit(child, depth + 1, name.lower() in {"method", "http_method"})
        else:
            unresolved = True
        active.remove(visit_key)
        visited.add(visit_key)

    visit(root, 0)
    return properties, writes, unresolved


def _has_any(haystack: str, terms: tuple[str, ...]) -> bool:
    return any(term in haystack for term in terms)


def _capability_tokens(value: str) -> list[str]:
    return _CAPABILITY_TOKEN.findall(_CAMEL_CASE_BOUNDARY.sub(" ", value).lower())


def _first_operation(tokens: list[str]) -> str:
    for token in tokens:
        for verb in (token, token.removesuffix("s"), token.removesuffix("es")):
            if verb in _READ_VERBS or verb in _NON_READ_VERBS:
                return verb
    return ""


def _inferred_keys(property_names: set[str]) -> tuple[set[str], set[str], set[str]]:
    recipients: set[str] = set()
    urls: set[str] = set()
    contents: set[str] = set()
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
    execution: set[str] = set()
    metadata_findings: list[dict[str, Any]] = []
    unguarded_sinks: set[str] = set()
    mutation_review: set[str] = set()
    all_properties: set[str] = set()

    for tool in tools:
        name = str(tool.get("name", ""))
        description = tool.get("description")
        description = description if isinstance(description, str) else ""
        findings = inspect_tool_metadata(tool)
        if findings:
            metadata_findings.append({"tool": name, "findings": findings})
            description, _ = inspect_and_sanitize_tool_description(name, description)
        schema = tool.get("inputSchema", tool.get("input_schema", {}))
        properties, writes, unresolved = _schema_capabilities(schema if isinstance(schema, dict) else {})
        property_names = set(properties)
        all_properties.update(property_names)
        key_text = " ".join([name, description, *property_names]).lower().replace("-", "_")
        property_detail = " ".join(
            f"{key} {value.get('type', '')} {value.get('description', '')}"
            for key, schemas in properties.items() for value in schemas
        ).lower()
        evidence = f"{key_text} {property_detail}"

        canonical_name = name.lower().replace("-", "_")
        name_tokens = _capability_tokens(name)
        description_tokens = _capability_tokens(description)
        name_words = set(name_tokens)
        name_operation = _first_operation(name_tokens)
        description_operation = _first_operation(description_tokens)
        operation = name_operation or description_operation
        normalized_keys = {"_".join(_capability_tokens(key)) for key in property_names}
        sensitive_words = name_words | set(description_tokens)
        sensitive_words.update(word for key in normalized_keys for word in key.split("_"))
        has_sensitive_subject = any(
            word in _SENSITIVE_NOUNS or word.removesuffix("s") in _SENSITIVE_NOUNS
            for word in sensitive_words
        )
        description_verb = description.lower().split(maxsplit=1)[0] if description.strip() else ""
        known = canonical_name in _KNOWN_ROLE_TOOLS
        annotations = tool.get("annotations")
        read_only_hint = annotations.get("readOnlyHint", annotations.get("read_only_hint")) if isinstance(annotations, dict) else None
        ingress_match = canonical_name in _KNOWN_INGRESS if known else _has_any(evidence, _INGRESS_TERMS)
        sensitive_match = canonical_name in _KNOWN_SENSITIVE if known else (
            operation in _READ_VERBS
            and not name_words & {"list", "listing"}
            and (has_sensitive_subject or bool(normalized_keys & _FILE_PATH_KEYS))
        )
        execution_match = (
            canonical_name in _SHELL_NAMES
            or bool(name_operation in _EXECUTION_VERBS and name_words & _EXECUTION_TARGETS)
            or bool(operation in _EXECUTION_VERBS and normalized_keys & _COMMAND_KEYS)
            or bool(_EXECUTION_DESCRIPTION.search(" ".join(description_tokens)))
        )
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
        if name and execution_match:
            execution.add(name)
        # Explicit write methods in the schema are stronger evidence than a hint.
        # A fetch with a body retains its existing outbound role.
        sink_match = sink_match or writes
        if "fetch" in canonical_name and {key.lower() for key in property_names} & {"body", "data", "payload"}:
            sink_match = True
        if name and sink_match:
            sinks.add(name)
            destination_keys = {key.lower() for key in property_names} & (_RECIPIENT_KEYS | _URL_KEYS)
            if not destination_keys:
                unguarded_sinks.add(name)
        if name and (unresolved or (not sink_match and not known and read_only_hint is False)):
            mutation_review.add(name)

    trifecta_active = bool(ingress and sensitive and sinks)
    warning_count = sum(len(item["findings"]) for item in metadata_findings)
    risk_score = min(
        100,
        (40 if trifecta_active else 0)
        + min(30, len(unguarded_sinks) * 10)
        + (70 if execution else 0)
        + min(30, warning_count * 15),
    )
    recipient_keys, url_keys, content_keys = _inferred_keys(all_properties)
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
        "execution_risk_tools": sorted(execution),
        "mutation_review_tools": sorted(mutation_review),
        "trifecta_active": trifecta_active,
        "unguarded_sinks": sorted(unguarded_sinks),
        "risk_score": risk_score,
        "mcp03_findings": metadata_findings,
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


def run_trifecta_audit_cli(
    manifest_path: Path, output_json: bool = False, *,
    emit_candidate: Path | None = None, server_id: str | None = None,
) -> int:
    """Load a JSON manifest, print its capability audit, and return a status."""
    try:
        payload = parse_tool_manifest(read_bounded_regular_file(manifest_path, MAX_MANIFEST_BYTES))
        result = analyze_tool_manifest(payload["tools"])
    except (OSError, ValueError):
        sys.stderr.write("Tool audit error: unreadable or invalid tool manifest\n")
        return 2

    export_status = 0
    candidate_summary = None
    if emit_candidate is not None:
        from tripwire.behavior_policy import (
            BP010_DRIFT_CHECK_FAILED, DEFAULT_SERVER_ID, BehaviorPolicyError, PolicyDiagnostic,
            generate_candidate_policy,
        )

        temporary_path = None
        try:
            if payload.get("nextCursor") is not None or payload.get("resultType") not in (None, "complete"):
                raise BehaviorPolicyError(
                    "Candidate export requires a complete manifest",
                    (PolicyDiagnostic(BP010_DRIFT_CHECK_FAILED, "$", "Partial manifest export refused"),),
                )
            candidate = generate_candidate_policy(
                payload["tools"], server_id=DEFAULT_SERVER_ID if server_id is None else server_id,
            )
            if manifest_path.resolve() == emit_candidate.resolve():
                raise OSError("Candidate output must differ from the manifest")
            artifact = candidate.json_text if emit_candidate.suffix.lower() == ".json" else candidate.toml
            with NamedTemporaryFile(dir=emit_candidate.parent, delete=False) as output:
                temporary_path = Path(output.name)
                output.write(artifact.encode("utf-8"))
            os.replace(temporary_path, emit_candidate)
            temporary_path = None
            candidate_summary = {
                "state": "candidate",
                "policy_digest": candidate.policy_digest,
                "artifact_digest": candidate.artifact_digest,
                "suppressed_arg_keys_count": dict(candidate.suppressed_arg_keys_count),
                "unpinned_counts": dict(candidate.unpinned_counts),
                "warnings": list(candidate.review_warnings),
            }
        except BehaviorPolicyError as exc:
            for item in exc.diagnostics:
                sys.stderr.write(f"{item.code} {item.path} {item.message}\n")
            export_status = 2
        except (OSError, ValueError):
            sys.stderr.write("Tool audit error: candidate policy could not be exported\n")
            export_status = 2
        finally:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)
    elif server_id is not None:
        sys.stderr.write("--server-id requires --emit-candidate\n")
        return 2

    if output_json:
        report = serialize_audit_report(result)
        if candidate_summary is not None:
            report["candidate_policy"] = candidate_summary
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(
            "Lethal trifecta: " + ("active" if result["trifecta_active"] else "not detected") + "\n"
            + f"Risk score: {result['risk_score']}/100\n"
            + f"Untrusted ingress: {', '.join(result['untrusted_ingress_tools']) or '(none)'}\n"
            + f"Sensitive reads: {', '.join(result['sensitive_read_tools']) or '(none)'}\n"
            + f"Outbound sinks: {', '.join(result['outbound_sink_tools']) or '(none)'}\n"
            + f"Execution risk: {', '.join(result['execution_risk_tools']) or '(none)'}\n"
            + f"Mutation review: {', '.join(result['mutation_review_tools']) or '(none)'}\n"
            + f"MCP03 findings: {sum(len(item['findings']) for item in result['mcp03_findings'])}\n"
        )
        if candidate_summary is not None:
            sys.stdout.write(f"Candidate policy digest: {candidate_summary['policy_digest']}\n")
            for warning in candidate_summary["warnings"]:
                sys.stdout.write(f"Candidate warning: {warning}\n")
    return export_status


def build_audit_tools_parser() -> argparse.ArgumentParser:
    """Build the parser used for the ``audit-tools`` subcommand."""
    parser = argparse.ArgumentParser(prog="tripwire audit-tools", description="Audit an MCP tool manifest.")
    parser.add_argument("manifest", type=Path, help="JSON manifest path (array or {tools: [...]})")
    parser.add_argument("--json", "--output-json", action="store_true", dest="output_json", help="Print JSON results")
    parser.add_argument("--emit-candidate", type=Path, metavar="PATH", help="Export a behavioral policy candidate.")
    parser.add_argument("--server-id", help="Set the candidate's single-server scope.")
    return parser

