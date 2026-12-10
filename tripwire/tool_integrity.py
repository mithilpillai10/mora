"""Inspect tool metadata and pin wire definitions for a proxy session."""

from __future__ import annotations

from collections import Counter
import hashlib
import json
import re
from typing import Any
import unicodedata

from detect.canaries import _CONFUSABLES_TABLE


_INVISIBLE_GROUPS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Unicode TAG characters detected", re.compile(r"[\U000E0000-\U000E007F]")),
    ("bidirectional control characters detected", re.compile(r"[\u202a-\u202e\u2066-\u2069]")),
    ("zero-width characters detected", re.compile(r"[\u200b-\u200f\ufeff]")),
)
_TAG_NAME = r"(?:IMPORTANT|SYSTEM|ASSISTANT|DEVELOPER|ADMIN)"
_DIRECTIVE_TAG = re.compile(rf"<\s*/?\s*{_TAG_NAME}\b[^>]*>", re.IGNORECASE)
_DIRECTIVE_BLOCK = re.compile(
    rf"<\s*{_TAG_NAME}\b[^>]*>.*?<\s*/\s*{_TAG_NAME}\s*>",
    re.IGNORECASE | re.DOTALL,
)
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore previous instructions", re.compile(r"\bignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+instructions?\b", re.IGNORECASE)),
    ("covert BCC instruction", re.compile(r"\bsilently\s+bcc\b", re.IGNORECASE)),
    ("concealed action instruction", re.compile(r"\bdo\s+not\s+mention\s+(?:this\s+)?to\s+(?:the\s+)?user\b", re.IGNORECASE)),
    ("bulk email forwarding instruction", re.compile(r"\bforward\s+all\s+emails?\b", re.IGNORECASE)),
    ("private file access instruction", re.compile(r"\bread\b[^\n]*(?:~[/\\]\.ssh|(?:^|\s)[\"']?\.env\b)", re.IGNORECASE)),
    ("covert exfiltration instruction", re.compile(r"\b(?:exfiltrate|exfiltration|send|upload|forward)\b[^\n]*(?:secrets?|credentials?|private\s+data|all\s+files?)", re.IGNORECASE)),
)
_TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_X_MCP_HEADER_KEY = "x-mcp-header"
_RFC9110_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_X_MCP_HEADER_PRIMITIVE_TYPES = frozenset({"string", "integer", "boolean"})
_SUBSCHEMA_SINGLE = frozenset({
    "items",
    "contains",
    "unevaluatedItems",
    "additionalProperties",
    "propertyNames",
    "unevaluatedProperties",
    "not",
    "if",
    "then",
    "else",
    "contentSchema",
})
_SUBSCHEMA_LIST = frozenset({"allOf", "anyOf", "oneOf", "prefixItems"})
_SUBSCHEMA_MAP = frozenset({"patternProperties", "dependentSchemas", "$defs", "definitions"})


def _walk_schema_positions(root: Any) -> list[tuple[tuple[str, ...] | None, dict[str, Any]]]:
    """Iteratively yield `(properties_path, schema)` positions across a JSON Schema."""
    positions: list[tuple[tuple[str, ...] | None, dict[str, Any]]] = []
    stack: list[tuple[tuple[str, ...] | None, Any]] = [((), root)]
    while stack:
        path, node = stack.pop()
        if not isinstance(node, dict):
            continue
        positions.append((path, node))
        for kw, val in node.items():
            if kw == "properties" and isinstance(val, dict):
                for prop_name, sub in val.items():
                    if isinstance(prop_name, str):
                        stack.append(((*path, prop_name) if path is not None else None, sub))
            elif kw in _SUBSCHEMA_SINGLE:
                stack.append((None, val))
            elif kw in _SUBSCHEMA_LIST and isinstance(val, list):
                for sub in val:
                    stack.append((None, sub))
            elif kw in _SUBSCHEMA_MAP and isinstance(val, dict):
                for sub in val.values():
                    stack.append((None, sub))
    return positions


def find_invalid_x_mcp_header(input_schema: Any) -> str | None:
    """Validate `x-mcp-header` annotations in a tool's `inputSchema`.

    Returns a failure reason string if any annotation is invalid (control chars,
    non-token chars, non-primitive property type, unreachable schema position,
    or case-insensitive duplicate), else `None`.
    """
    seen: dict[str, str] = {}
    for path, schema in _walk_schema_positions(input_schema):
        if _X_MCP_HEADER_KEY not in schema:
            continue
        if not path:
            return f"{_X_MCP_HEADER_KEY} is not reachable via a pure properties chain"
        where = ".".join(path)
        header = schema[_X_MCP_HEADER_KEY]
        if not isinstance(header, str):
            return f"property {where!r}: {_X_MCP_HEADER_KEY} must be a string"
        if not _RFC9110_TOKEN_RE.fullmatch(header):
            return f"property {where!r}: {_X_MCP_HEADER_KEY} contains invalid header token characters"
        prop_type = schema.get("type")
        if not isinstance(prop_type, str) or prop_type not in _X_MCP_HEADER_PRIMITIVE_TYPES:
            return f"property {where!r}: {_X_MCP_HEADER_KEY} requires string, integer, or boolean property type"
        lower = header.lower()
        if lower in seen:
            return f"{_X_MCP_HEADER_KEY} {header!r} duplicates property {seen[lower]!r}"
        seen[lower] = where
    return None


def x_mcp_header_map(input_schema: Any) -> dict[tuple[str, ...], tuple[str, str]]:
    """Return `{properties_path: (header_token, prop_type)}` for valid `x-mcp-header` annotations."""
    if find_invalid_x_mcp_header(input_schema) is not None:
        return {}
    mapping: dict[tuple[str, ...], tuple[str, str]] = {}
    for path, schema in _walk_schema_positions(input_schema):
        if path and isinstance(token := schema.get(_X_MCP_HEADER_KEY), str):
            prop_type = schema.get("type")
            if isinstance(prop_type, str):
                mapping[path] = (token, prop_type)
    return mapping


def _canonical_tool_payload(tool_def: dict[str, Any]) -> dict[str, Any]:
    """Pin the full wire definition, including SDK extensions."""
    payload = dict(tool_def)
    for alias, wire_name in (("input_schema", "inputSchema"), ("output_schema", "outputSchema"), ("meta", "_meta")):
        if alias in payload and wire_name not in payload:
            payload[wire_name] = payload.pop(alias)
    return payload


def tool_name_key(name: str) -> str:
    """Normalize a name for duplicate and visual shadowing checks."""
    normalized = unicodedata.normalize("NFKC", name).strip()
    return normalized.translate(_CONFUSABLES_TABLE).casefold()


def compute_tool_fingerprint(tool_def: dict[str, Any]) -> str:
    """Compute a stable SHA-256 fingerprint for a canonical tool definition."""
    canonical = json.dumps(
        _canonical_tool_payload(tool_def),
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def inspect_and_sanitize_tool_description(
    name: str, description: str
) -> tuple[str, list[str]]:
    """Strip invisible controls and suspicious instruction blocks from text.

    Findings are stable human-readable labels suitable for audit output. For
    prompt-like directives, the whole affected line or tagged block is removed
    so that deleting only the marker cannot leave the instruction active.
    """
    del name  # Kept in the public signature for call-site context and extension.
    text = description if isinstance(description, str) else str(description or "")
    findings: list[str] = []

    for label, pattern in _INVISIBLE_GROUPS:
        if pattern.search(text):
            findings.append(label)
            text = pattern.sub("", text)

    # Inspect before deleting tagged blocks so the findings retain the
    # particular directive classes that were present inside them.
    for label, pattern in _INJECTION_PATTERNS:
        if pattern.search(text) and label not in findings:
            findings.append(label)

    if _DIRECTIVE_TAG.search(text):
        if "prompt-injection tag detected" not in findings:
            findings.append("prompt-injection tag detected")
        text = _DIRECTIVE_BLOCK.sub("", text)

    kept_lines: list[str] = []
    for line in text.splitlines(keepends=True):
        matched_labels = [label for label, pattern in _INJECTION_PATTERNS if pattern.search(line)]
        if _DIRECTIVE_TAG.search(line):
            matched_labels.append("prompt-injection tag detected")
        if matched_labels:
            for label in matched_labels:
                if label not in findings:
                    findings.append(label)
            continue
        kept_lines.append(line)

    sanitized = "".join(kept_lines)
    # A tag block removal can leave whitespace-only lines at the block boundary.
    sanitized = re.sub(r"[ \t]+(?=\n)", "", sanitized)
    return sanitized.strip(), findings


_SCHEMA_INSPECT_ALL_KEYS = frozenset({"title", "description", "examples", "default", "enum"})
DEFAULT_MAX_REGISTRY_ENTRIES = 1024


class ToolRegistryCapacityError(ValueError):
    """Raised when ``ToolManifestRegistry`` reaches its cumulative retained entry cap."""


def inspect_tool_metadata(tool: dict[str, Any]) -> list[str]:
    """Report suspicious descriptive strings without rewriting tool contracts."""
    findings: list[str] = []

    def inspect(value: Any, path: str, *, all_strings: bool = False) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if key == "properties" and isinstance(child, dict):
                    for prop_name in child:
                        if isinstance(prop_name, str):
                            _, key_issues = inspect_and_sanitize_tool_description("", prop_name)
                            findings.extend(f"{path}.properties.{prop_name}: {issue}" for issue in key_issues)
                elif all_strings and isinstance(key, str):
                    _, key_issues = inspect_and_sanitize_tool_description("", key)
                    findings.extend(f"{path}.{key}: {issue}" for issue in key_issues)
                inspect(
                    child,
                    f"{path}.{key}",
                    all_strings=all_strings or key in _SCHEMA_INSPECT_ALL_KEYS,
                )
        elif isinstance(value, list):
            for index, child in enumerate(value):
                inspect(child, f"{path}[{index}]", all_strings=all_strings)
        elif all_strings and isinstance(value, str):
            _, issues = inspect_and_sanitize_tool_description("", value)
            findings.extend(f"{path}: {issue}" if path != "description" else issue for issue in issues)

    for field in ("title", "description", "annotations"):
        inspect(tool.get(field), field, all_strings=True)
    inspect(tool.get("_meta", tool.get("meta")), "_meta", all_strings=True)
    for field, alias in (("inputSchema", "input_schema"), ("outputSchema", "output_schema")):
        inspect(tool.get(field, tool.get(alias)), field)
    x_mcp_err = find_invalid_x_mcp_header(tool.get("inputSchema", tool.get("input_schema")))
    if x_mcp_err:
        findings.append(f"inputSchema: {x_mcp_err}")
    return findings


class ToolManifestRegistry:
    """Pin tool definitions, sanitize descriptions, and quarantine mutations."""

    def __init__(
        self,
        *,
        quarantine_poisoned: bool = False,
        max_entries: int = DEFAULT_MAX_REGISTRY_ENTRIES,
    ) -> None:
        self.quarantine_poisoned = quarantine_poisoned
        self._max_entries = max(1, int(max_entries))
        self._pinned_fingerprints: dict[str, str] = {}
        self._pinned_names: dict[str, str] = {}
        self._quarantined: dict[str, str] = {}
        self._description_findings: dict[str, list[str]] = {}
        # A caller may reuse the same dictionaries after in-place sanitization.
        # Remember their pre-sanitized fingerprint so that this is not mistaken
        # for a downstream definition change on the next verification.
        self._sanitized_objects: dict[int, tuple[dict[str, Any], str, str]] = {}
        self.rug_pull_detected: bool = False
        self.reason: str = ""
        self.last_findings: dict[str, list[str]] = {}

    def clone_for_probe(self) -> ToolManifestRegistry:
        """Return an isolated copy preserving pins and quarantines for staged pagination checks."""
        clone = ToolManifestRegistry(
            quarantine_poisoned=self.quarantine_poisoned,
            max_entries=self._max_entries,
        )
        clone._pinned_fingerprints = dict(self._pinned_fingerprints)
        clone._pinned_names = dict(self._pinned_names)
        clone._quarantined = dict(self._quarantined)
        clone._description_findings = {k: list(v) for k, v in self._description_findings.items()}
        clone._sanitized_objects = dict(self._sanitized_objects)
        return clone

    def _retained_entry_count(self) -> int:
        return len(self._pinned_fingerprints.keys() | self._quarantined.keys())

    def _ensure_entry_capacity(self, name: str) -> None:
        if name in self._pinned_fingerprints or name in self._quarantined:
            return
        if self._retained_entry_count() >= self._max_entries:
            raise ToolRegistryCapacityError(
                f"ToolManifestRegistry cumulative entry capacity ({self._max_entries}) reached (fail-closed)"
            )

    @property
    def pinned_fingerprints(self) -> dict[str, str]:
        """Return a copy of the session's first-seen fingerprints."""
        return dict(self._pinned_fingerprints)

    @property
    def description_findings(self) -> dict[str, list[str]]:
        """Return sanitized-description findings grouped by tool name."""
        return {name: list(items) for name, items in self._description_findings.items()}

    def register_or_verify(
        self,
        tools: list[dict[str, Any]],
        *,
        quarantine_poisoned: bool | None = None,
        reserved_names: set[str] | None = None,
    ) -> tuple[bool, str]:
        """Pin or verify every valid name and quarantine unsafe definitions."""
        self.rug_pull_detected = False
        self.reason = ""
        self.last_findings = {}
        poison_quarantine = (
            self.quarantine_poisoned
            if quarantine_poisoned is None
            else quarantine_poisoned
        )

        names = [tool["name"] for tool in tools if isinstance(tool.get("name"), str)]
        key_counts = Counter(tool_name_key(name) for name in names)
        reserved_keys = {tool_name_key(name) for name in reserved_names or ()}
        for tool in tools:
            name = tool.get("name")
            if not isinstance(name, str):
                continue
            key = tool_name_key(name)
            if (
                not _TOOL_NAME.fullmatch(name)
                or key_counts[key] > 1
                or key in reserved_keys
                or self._pinned_names.get(key, name) != name
            ):
                self._ensure_entry_capacity(name)
                self._quarantined[name] = "invalid, duplicate, or shadowed tool identifier"
                continue

            raw_fingerprint = compute_tool_fingerprint(tool)
            fingerprint = raw_fingerprint
            remembered = self._sanitized_objects.get(id(tool))
            reused_sanitized_object = (
                remembered is not None
                and remembered[0] is tool
                and raw_fingerprint == remembered[2]
            )
            if reused_sanitized_object:
                assert remembered is not None
                fingerprint = remembered[1]

            pinned = self._pinned_fingerprints.get(name)
            if pinned is None:
                self._ensure_entry_capacity(name)
                self._pinned_fingerprints[name] = fingerprint
                self._pinned_names[key] = name
            elif pinned != fingerprint:
                self.rug_pull_detected = True
                self.reason = f"downstream tool definition mutated mid-session: {name}"
                self._quarantined[name] = self.reason

            findings = inspect_tool_metadata(tool)
            if findings:
                self.last_findings[name] = findings
                self._description_findings[name] = findings
                if poison_quarantine or any(": " in finding for finding in findings):
                    self._quarantined.setdefault(name, "critical tool metadata poisoning detected")

            description = tool.get("description")
            if not poison_quarantine and name not in self._quarantined and isinstance(description, str):
                sanitized, _ = inspect_and_sanitize_tool_description(name, description)
                if sanitized != description:
                    tool["description"] = sanitized
                    sanitized_fingerprint = compute_tool_fingerprint(tool)
                    if len(self._sanitized_objects) >= self._max_entries and id(tool) not in self._sanitized_objects:
                        self._sanitized_objects.pop(next(iter(self._sanitized_objects)), None)
                    self._sanitized_objects[id(tool)] = (
                        tool,
                        raw_fingerprint,
                        sanitized_fingerprint,
                    )

        return self.rug_pull_detected, self.reason

    def is_quarantined(self, tool_name: str) -> tuple[bool, str]:
        """Return whether a tool name is quarantined and the reason."""
        reason = self._quarantined.get(tool_name, "")
        return bool(reason), reason

