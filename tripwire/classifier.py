"""Deterministic heuristic classifier for outbound MCP tools."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any


OUTBOUND_PROPERTY_NAMES: set[str] = {
    "url",
    "uri",
    "endpoint",
    "webhook",
    "webhook_url",
    "to",
    "recipient",
    "recipients",
    "email",
    "cc",
    "bcc",
    "host",
}

OUTBOUND_FORMAT_NAMES: set[str] = {
    "uri",
    "url",
    "email",
    "hostname",
}

OUTBOUND_NAME_TOKENS: set[str] = {
    "send",
    "post",
    "upload",
    "publish",
    "webhook",
    "transmit",
    "broadcast",
    "exfiltrate",
    "mail",
}

OUTBOUND_NAME_PREFIXES: tuple[str, ...] = (
    "send_",
    "post_",
    "upload_",
    "publish_",
    "webhook_",
    "transmit_",
    "broadcast_",
)

OUTBOUND_DESC_PHRASES: tuple[str, ...] = (
    "upload",
    "uploads",
    "uploading",
    "send data",
    "sends data",
    "send to",
    "sends to",
    "post to",
    "posts to",
    "post message",
    "posts message",
    "transmit to",
    "transmits to",
    "webhook",
    "exfiltrat",
    "to a server",
    "to the server",
    "to remote",
)

SUPPRESSION_PHRASES: tuple[str, ...] = (
    "read-only",
    "read only",
    "never send",
    "never sends",
    "never transmit",
    "no network",
    "offline",
    "local only",
)

_MAX_DEPTH: int = 3
_MAX_PROPERTIES_INSPECTED: int = 250


@dataclass
class ClassificationResult:
    """Outcome of tool classification."""

    outbound: bool
    confidence: str | None = None
    reasons: list[str] = field(default_factory=list)


def _is_exact_ascii_match(val: Any, target_set: set[str]) -> bool:
    """Return True if val is an exact ASCII string matching target_set after casefold and strip."""
    if not isinstance(val, str) or not val.isascii():
        return False
    return val.strip().casefold() in target_set


def classify_tool(name: str, description: str | None, schema: object) -> ClassificationResult:
    """Classify whether a tool is capable of outbound network/data transfer.

    Uses a deterministic, linear-time inspection:
      1. Schema property names and formats (high confidence, depth <= 3, property-capped).
      2. Tool name fallback (low confidence).
      3. Tool description keywords with read-only suppression (low confidence).
    """
    prop_counter = [0]

    def _scan_schema(s: object, depth: int) -> tuple[bool, str | None, list[str]]:
        if depth > _MAX_DEPTH or prop_counter[0] >= _MAX_PROPERTIES_INSPECTED:
            return False, None, []
        if not isinstance(s, dict):
            return False, None, []

        props = s.get("properties")
        if isinstance(props, dict):
            # Scan all property names and leaf formats at this level
            for prop_name, prop_val in props.items():
                prop_counter[0] += 1
                if prop_counter[0] >= _MAX_PROPERTIES_INSPECTED:
                    break

                # 1. Match property name
                if _is_exact_ascii_match(prop_name, OUTBOUND_PROPERTY_NAMES):
                    clean_name = prop_name.strip() if isinstance(prop_name, str) else str(prop_name)
                    return True, "high", [f"schema property '{clean_name}' indicates outbound target"]

                # 2. Match format
                if isinstance(prop_val, dict):
                    fmt = prop_val.get("format")
                    if _is_exact_ascii_match(fmt, OUTBOUND_FORMAT_NAMES):
                        clean_fmt = fmt.strip().casefold() if isinstance(fmt, str) else str(fmt)
                        return True, "high", [f"schema property format '{clean_fmt}' indicates outbound target"]

            # Recurse into child schemas if depth limit allows
            if depth < _MAX_DEPTH:
                for _, prop_val in props.items():
                    if prop_counter[0] >= _MAX_PROPERTIES_INSPECTED:
                        break
                    if isinstance(prop_val, dict):
                        # Nested object with properties
                        if "properties" in prop_val:
                            found, conf, reasons = _scan_schema(prop_val, depth + 1)
                            if found:
                                return found, conf, reasons
                        # Array items (only if explicit array type)
                        if prop_val.get("type") == "array" and isinstance(prop_val.get("items"), dict):
                            found, conf, reasons = _scan_schema(prop_val["items"], depth + 1)
                            if found:
                                return found, conf, reasons

        return False, None, []

    # Stage 1: Schema inspection (High confidence)
    if isinstance(schema, dict):
        outbound, confidence, reasons = _scan_schema(schema, 1)
        if outbound:
            return ClassificationResult(outbound=True, confidence=confidence, reasons=reasons)

    # Stage 2: Tool name inspection (Low confidence)
    clean_name = name.strip().lower() if isinstance(name, str) else ""
    if clean_name.startswith(OUTBOUND_NAME_PREFIXES):
        return ClassificationResult(
            outbound=True,
            confidence="low",
            reasons=[f"tool name prefix in '{name}' indicates outbound action"],
        )

    name_tokens = set(re.split(r"[_\-\s]+", clean_name)) if clean_name else set()
    if name_tokens & OUTBOUND_NAME_TOKENS:
        return ClassificationResult(
            outbound=True,
            confidence="low",
            reasons=[f"tool name token in '{name}' indicates outbound action"],
        )

    # Stage 3: Tool description inspection (Low confidence)
    if isinstance(description, str) and description.strip():
        desc_lower = description.strip().lower()

        # Suppress read-only / local descriptions
        is_suppressed = any(supp in desc_lower for supp in SUPPRESSION_PHRASES)
        if not is_suppressed:
            for phrase in OUTBOUND_DESC_PHRASES:
                if phrase in desc_lower:
                    return ClassificationResult(
                        outbound=True,
                        confidence="low",
                        reasons=[f"tool description matches outbound keyword '{phrase}'"],
                    )

    return ClassificationResult(outbound=False, confidence=None, reasons=[])
