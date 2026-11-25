"""Tool manifest integrity checks and safe description sanitization.

The registry pins a tool's protocol-relevant definition for the lifetime of a
proxy session. It intentionally fingerprints only the fields used by the MCP
tool contract requested by TripWire: name, description, input schema, and
annotations.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any


_INVISIBLE_GROUPS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Unicode TAG characters removed", re.compile(r"[\U000E0000-\U000E007F]")),
    ("bidirectional control characters removed", re.compile(r"[\u202a-\u202e\u2066-\u2069]")),
    ("zero-width characters removed", re.compile(r"[\u200b-\u200f\ufeff]")),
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


def _canonical_tool_payload(tool_def: dict[str, Any]) -> dict[str, Any]:
    """Return the exact protocol fields that participate in a tool pin."""
    return {
        "name": tool_def.get("name"),
        "description": tool_def.get("description"),
        "inputSchema": tool_def.get("inputSchema", tool_def.get("input_schema")),
        "annotations": tool_def.get("annotations"),
    }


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


class ToolManifestRegistry:
    """Pin tool definitions, sanitize descriptions, and quarantine mutations."""

    def __init__(self, *, quarantine_poisoned: bool = False) -> None:
        self.quarantine_poisoned = quarantine_poisoned
        self._pinned_fingerprints: dict[str, str] = {}
        self._quarantined: dict[str, str] = {}
        self._description_findings: dict[str, list[str]] = {}
        # A caller may reuse the same dictionaries after in-place sanitization.
        # Remember their pre-sanitized fingerprint so that this is not mistaken
        # for a downstream definition change on the next verification.
        self._sanitized_objects: dict[int, tuple[dict[str, Any], str, str]] = {}
        self.rug_pull_detected: bool = False
        self.reason: str = ""
        self.last_findings: dict[str, list[str]] = {}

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
    ) -> tuple[bool, str]:
        """Sanitize a listing in place and pin or verify every named tool.

        A definition mutation always quarantines the affected tool. Description
        findings quarantine only when the effective ``quarantine_poisoned``
        option is true; this allows sanitize-only first discovery.
        """
        self.rug_pull_detected = False
        self.reason = ""
        self.last_findings = {}
        poison_quarantine = (
            self.quarantine_poisoned
            if quarantine_poisoned is None
            else quarantine_poisoned
        )

        for tool in tools:
            name = str(tool.get("name", ""))
            if not name:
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
                self._pinned_fingerprints[name] = fingerprint
            elif pinned != fingerprint:
                self.rug_pull_detected = True
                self.reason = f"downstream tool definition mutated mid-session: {name}"
                self._quarantined[name] = self.reason

            description = tool.get("description")
            if isinstance(description, str):
                sanitized, findings = inspect_and_sanitize_tool_description(name, description)
                if findings:
                    self.last_findings[name] = findings
                    self._description_findings[name] = findings
                    if poison_quarantine:
                        self._quarantined[name] = "critical description poisoning detected"
                if sanitized != description:
                    tool["description"] = sanitized
                    sanitized_fingerprint = compute_tool_fingerprint(tool)
                    self._sanitized_objects[id(tool)] = (
                        tool,
                        raw_fingerprint,
                        sanitized_fingerprint,
                    )
                elif reused_sanitized_object:
                    # Keep the original digest association while the same
                    # in-place sanitized object is reused by its caller.
                    assert remembered is not None
                    self._sanitized_objects[id(tool)] = remembered
                else:
                    self._sanitized_objects.pop(id(tool), None)

        return self.rug_pull_detected, self.reason

    def is_quarantined(self, tool_name: str) -> tuple[bool, str]:
        """Return whether a tool name is quarantined and the reason."""
        reason = self._quarantined.get(tool_name, "")
        return bool(reason), reason

