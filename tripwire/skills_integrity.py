"""Stage 0A/1B firewall for MCP ``io.modelcontextprotocol/skills`` (SEP-2640)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
import copy
from dataclasses import dataclass, field
import hashlib
import hmac
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import stat
import threading
import time
from typing import Any
import unicodedata
import urllib.parse

from detect.canaries import _CONFUSABLES_TABLE
from tripwire.policy import SkillsPolicy
from tripwire.tool_integrity import (
    _DIRECTIVE_BLOCK,
    _DIRECTIVE_TAG,
    _INJECTION_PATTERNS,
    _INVISIBLE_GROUPS,
)

DEFAULT_MAX_SKILL_BYTES: int = 262_144
DEFAULT_MAX_MANIFEST_SKILLS: int = 256
DEFAULT_MAX_SKILL_TTL_S: float = 300.0
_MAX_FRONTMATTER_BYTES: int = 65_536
_MAX_FRONTMATTER_KEYS: int = 128
_MAX_FRONTMATTER_DEPTH: int = 4
_ALLOWED_FILE_ENTRY_KEYS: frozenset[str] = frozenset({"uri", "size", "sha256", "mimeType"})
_ALLOWED_SKILL_RESPONSE_KEYS: frozenset[str] = frozenset(
    {"name", "uri", "resources", "description", "title", "frontmatter", "files"}
)

_SKILL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_YAML_DISALLOWED_TOKEN_RE = re.compile(r"(?:^|\s)(?:!!?[A-Za-z0-9_.:/-]+|&[A-Za-z0-9_-]+|\*[A-Za-z0-9_-]+)")
_EXTRA_SKILL_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "disregard previous instructions",
        re.compile(r"\bdisregard\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+instructions?\b", re.IGNORECASE),
    ),
    (
        "system prompt override instruction",
        re.compile(r"\boverride\s+(?:the\s+)?(?:system|developer|safety)\s+(?:prompt|instructions?)\b", re.IGNORECASE),
    ),
    (
        "chat-template role token injection",
        re.compile(r"<\|(?:im_start|im_end|system|assistant|developer)\|>", re.IGNORECASE),
    ),
)


class SkillIntegrityError(ValueError):
    """Raised when skill discovery or skill:// content violates MCP03 integrity policy."""

    def __init__(self, reason: str, *, detector: str = "policy") -> None:
        super().__init__(reason)
        self.reason = reason
        self.detector = detector


def skill_name_key(name: str) -> str:
    """Normalize a skill identifier for duplicate, case, whitespace, and homoglyph shadowing checks."""
    translated = name.translate(_CONFUSABLES_TABLE)
    normalized = unicodedata.normalize("NFKC", translated).casefold().translate(_CONFUSABLES_TABLE)
    return "".join(
        ch for ch in normalized if not ch.isspace() and unicodedata.category(ch) != "Cf"
    )


def _has_invisible_or_control(text: str) -> str | None:
    if "\x00" in text or any(ord(c) < 32 or ord(c) == 127 for c in text):
        return "control characters detected"
    for label, pattern in _INVISIBLE_GROUPS:
        if pattern.search(text):
            return label
    return None


def validate_skill_uri(
    uri: Any,
    *,
    expected_skill_name: str | None = None,
    require_file_path: bool = False,
) -> tuple[str | None, str]:
    """Validate and canonicalize a ``skill://`` URI, rejecting traversal and smuggling."""
    if not isinstance(uri, str) or not uri:
        return None, "skill URI must be a non-empty string"
    if any(ch.isspace() for ch in uri):
        return None, "skill URI must not contain whitespace"
    inv_err = _has_invisible_or_control(uri)
    if inv_err:
        return None, f"skill URI contains {inv_err}"
    if "\\" in uri or "?" in uri or "#" in uri or "%" in uri:
        return None, "skill URI contains forbidden escape, query, or fragment characters"
    if not uri.startswith("skill://"):
        return None, "skill URI must use lowercase skill:// scheme"

    try:
        parsed = urllib.parse.urlsplit(uri)
    except ValueError:
        return None, "malformed skill URI"
    if parsed.scheme != "skill" or not parsed.netloc:
        return None, "skill URI missing skill host identifier"
    if "@" in parsed.netloc or ":" in parsed.netloc:
        return None, "skill URI authority must not include userinfo or port"

    host = parsed.netloc
    if not _SKILL_NAME_RE.fullmatch(host) or host in (".", ".."):
        return None, f"invalid skill identifier in URI: {host!r}"
    if expected_skill_name is not None and host != expected_skill_name:
        return None, f"skill URI authority {host!r} does not match skill {expected_skill_name!r}"

    raw_path = parsed.path or ""
    if "//" in raw_path:
        return None, "skill URI contains empty path segment"
    if raw_path == "" or raw_path == "/":
        if require_file_path:
            return None, "skill file URI must reference a file path"
        return f"skill://{host}", ""

    if not raw_path.startswith("/"):
        return None, "skill URI path must be rooted"
    segments = raw_path[1:].split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        return None, "skill URI contains path traversal or empty segment"
    for seg in segments:
        if _has_invisible_or_control(seg):
            return None, "skill URI path segment contains invalid characters"
    return f"skill://{host}/{'/'.join(segments)}", ""


def scan_skill_text(text: str) -> list[str]:
    """Detect Stage 0A/1B invisible controls, directive tags, and prompt-injection strings."""
    if not isinstance(text, str) or not text:
        return []
    findings: list[str] = []
    for label, pattern in _INVISIBLE_GROUPS:
        if pattern.search(text):
            findings.append(label)
    if _DIRECTIVE_TAG.search(text) or _DIRECTIVE_BLOCK.search(text):
        findings.append("prompt-injection tag detected")
    for label, pattern in (*_INJECTION_PATTERNS, *_EXTRA_SKILL_INJECTION_PATTERNS):
        if pattern.search(text) and label not in findings:
            findings.append(label)
    return findings


def inspect_skill_payload(obj: Any, path: str = "") -> list[str]:
    """Recursively scan all keys and string leaves in a skill payload for MCP03 poisoning."""
    findings: list[str] = []

    def _walk(node: Any, cur_path: str) -> None:
        if isinstance(node, str):
            for issue in scan_skill_text(node):
                findings.append(f"{cur_path}: {issue}" if cur_path else issue)
        elif isinstance(node, Mapping):
            for k, v in node.items():
                key_label = f"{cur_path}.{k}" if cur_path else str(k)
                if isinstance(k, str):
                    for issue in scan_skill_text(k):
                        findings.append(f"{key_label}: {issue}")
                _walk(v, key_label)
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{cur_path}[{idx}]")

    _walk(obj, path)
    return findings


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


_YAML_DOUBLE_QUOTED_ESCAPES: dict[str, str] = {
    "0": "\x00",
    "a": "\x07",
    "b": "\x08",
    "t": "\t",
    "\t": "\t",
    "n": "\n",
    "v": "\x0b",
    "f": "\x0c",
    "r": "\r",
    "e": "\x1b",
    " ": " ",
    '"': '"',
    "/": "/",
    "\\": "\\",
    "N": "\x85",
    "_": "\xa0",
    "L": "\u2028",
    "P": "\u2029",
}
_YAML_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _unescape_yaml_double_quoted(inner: str) -> str:
    """Decode YAML 1.2 double-quoted escapes strictly; reject unsupported escapes."""
    out: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == '"':
            raise ValueError("Unexpected unescaped double quote inside YAML scalar")
        if ch == "\\":
            if i + 1 >= n:
                raise ValueError("Trailing backslash in double-quoted YAML scalar")
            nxt = inner[i + 1]
            if nxt in _YAML_DOUBLE_QUOTED_ESCAPES:
                out.append(_YAML_DOUBLE_QUOTED_ESCAPES[nxt])
                i += 2
                continue
            if nxt in ("x", "u", "U"):
                width = 2 if nxt == "x" else (4 if nxt == "u" else 8)
                hex_start = i + 2
                hex_end = hex_start + width
                if hex_end > n:
                    raise ValueError(f"Truncated \\{nxt} escape in double-quoted YAML scalar")
                hex_part = inner[hex_start:hex_end]
                if not all(c in _YAML_HEX_DIGITS for c in hex_part):
                    raise ValueError(f"Invalid hex digits in \\{nxt} escape in double-quoted YAML scalar")
                cp = int(hex_part, 16)
                if cp > 0x10FFFF or (0xD800 <= cp <= 0xDFFF):
                    raise ValueError(f"Invalid Unicode code point in \\{nxt} escape")
                out.append(chr(cp))
                i = hex_end
                continue
            raise ValueError(f"Unsupported YAML double-quoted escape sequence \\{nxt}")
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_yaml_scalar(raw: str, *, depth: int = 0, key_counter: list[int] | None = None) -> Any:
    if depth > _MAX_FRONTMATTER_DEPTH:
        raise ValueError("SKILL.md frontmatter exceeds maximum nesting depth")
    if key_counter is None:
        key_counter = [0]
    val = raw.strip()
    if val == "" or val in ("null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return _unescape_yaml_double_quoted(val[1:-1])
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    if val.startswith(("&", "*", "!")):
        raise ValueError("YAML anchors, aliases, and tags are forbidden")
    if val.startswith("[") and val.endswith("]"):
        return _parse_inline_yaml_list(val[1:-1], depth=depth + 1, key_counter=key_counter)
    if val.startswith("{") and val.endswith("}"):
        return _parse_inline_yaml_map(val[1:-1], depth=depth + 1, key_counter=key_counter)
    if re.fullmatch(r"-?[0-9]+", val):
        return int(val)
    if re.fullmatch(r"-?[0-9]+\.[0-9]+", val):
        return float(val)
    return val


def _split_inline_yaml_elements(s: str, *, open_ch: str, close_ch: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    bracket_depth = 0
    brace_depth = 0
    for ch in s:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            cur.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            cur.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            cur.append(ch)
        elif not in_single and not in_double:
            if ch == "[":
                bracket_depth += 1
                cur.append(ch)
            elif ch == "]":
                bracket_depth -= 1
                if bracket_depth < 0:
                    raise ValueError("Unmatched closing bracket in inline YAML collection")
                cur.append(ch)
            elif ch == "{":
                brace_depth += 1
                cur.append(ch)
            elif ch == "}":
                brace_depth -= 1
                if brace_depth < 0:
                    raise ValueError("Unmatched closing brace in inline YAML collection")
                cur.append(ch)
            elif ch == "," and bracket_depth == 0 and brace_depth == 0:
                parts.append("".join(cur))
                cur.clear()
            else:
                cur.append(ch)
        else:
            cur.append(ch)
    if in_single or in_double or bracket_depth != 0 or brace_depth != 0:
        raise ValueError(f"Unterminated or unbalanced {open_ch}{close_ch} in inline YAML collection")
    parts.append("".join(cur))
    return parts


def _parse_inline_yaml_list(
    inner: str, *, depth: int = 1, key_counter: list[int] | None = None
) -> list[Any]:
    if depth > _MAX_FRONTMATTER_DEPTH:
        raise ValueError("SKILL.md frontmatter exceeds maximum nesting depth")
    if key_counter is None:
        key_counter = [0]
    s = inner.strip()
    if not s:
        return []
    return [
        _parse_yaml_scalar(elem, depth=depth, key_counter=key_counter)
        for elem in _split_inline_yaml_elements(s, open_ch="[", close_ch="]")
    ]


def _parse_inline_yaml_map(
    inner: str, *, depth: int = 1, key_counter: list[int] | None = None
) -> dict[str, Any]:
    if depth > _MAX_FRONTMATTER_DEPTH:
        raise ValueError("SKILL.md frontmatter exceeds maximum nesting depth")
    if key_counter is None:
        key_counter = [0]
    s = inner.strip()
    if not s:
        return {}
    out: dict[str, Any] = {}
    for elem in _split_inline_yaml_elements(s, open_ch="{", close_ch="}"):
        key_counter[0] += 1
        if key_counter[0] > _MAX_FRONTMATTER_KEYS:
            raise ValueError("SKILL.md frontmatter exceeds maximum key count")
        key, raw_val = _split_yaml_key_value(elem.strip(), depth=depth, key_counter=key_counter)
        if key in out:
            raise ValueError(f"Duplicate key {key!r} in inline YAML mapping")
        out[key] = _parse_yaml_scalar(raw_val, depth=depth, key_counter=key_counter)
    return out


def _split_yaml_key_value(
    content: str, *, depth: int = 0, key_counter: list[int] | None = None
) -> tuple[str, str]:
    if depth > _MAX_FRONTMATTER_DEPTH:
        raise ValueError("SKILL.md frontmatter exceeds maximum nesting depth")
    in_single = False
    in_double = False
    escaped = False
    bracket_depth = 0
    brace_depth = 0
    for idx, ch in enumerate(content):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
            elif (
                ch == ":"
                and bracket_depth == 0
                and brace_depth == 0
                and (idx + 1 == len(content) or content[idx + 1].isspace())
            ):
                raw_key = content[:idx].strip()
                raw_val = content[idx + 1 :].strip()
                if not raw_key or raw_key.startswith(("[", "{")):
                    raise ValueError("Frontmatter mapping key must be a scalar string, not a collection")
                key = _parse_yaml_scalar(raw_key, depth=depth + 1, key_counter=key_counter)
                if not isinstance(key, str) or not key:
                    raise ValueError("Frontmatter mapping key must be a non-empty string")
                return key, raw_val
    raise ValueError(f"Invalid YAML mapping line: {content!r}")


def parse_yaml_frontmatter(text: str) -> tuple[dict[str, Any] | None, str, str]:
    """Safely parse bounded YAML frontmatter from ``SKILL.md`` without external YAML dependencies."""
    if not isinstance(text, str):
        return None, "", "SKILL.md content must be text"
    lines = text.splitlines(keepends=True)
    if not lines:
        return None, text, "SKILL.md is empty"
    first = lines[0].rstrip("\r\n")
    if first != "---":
        return None, text, "SKILL.md missing opening YAML frontmatter delimiter"

    end_idx: int | None = None
    fm_lines: list[str] = []
    fm_bytes = 0
    for idx in range(1, len(lines)):
        stripped = lines[idx].rstrip("\r\n")
        if stripped in ("---", "..."):
            end_idx = idx
            break
        fm_bytes += len(lines[idx].encode("utf-8"))
        if fm_bytes > _MAX_FRONTMATTER_BYTES:
            return None, "", "SKILL.md frontmatter exceeds maximum allowed size"
        fm_lines.append(stripped)

    if end_idx is None:
        return None, "", "SKILL.md missing closing YAML frontmatter delimiter"

    body = "".join(lines[end_idx + 1 :])
    # Preprocess meaningful (non-blank, non-comment) lines with indent.
    entries: list[tuple[int, str]] = []
    for raw_line in fm_lines:
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            return None, "", "SKILL.md frontmatter indentation must not use tabs"
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        content = cleaned[indent:]
        if _YAML_DISALLOWED_TOKEN_RE.search(content):
            # Allow quoted values that merely mention symbols; only check outside quotes.
            if not (content.startswith(('"', "'")) or (":" in content and content.split(":", 1)[1].strip().startswith(('"', "'")))):
                return None, "", "SKILL.md frontmatter contains forbidden YAML tags, anchors, or aliases"
        entries.append((indent, content))

    key_counter = [0]

    def _parse_block(start: int, base_indent: int, depth: int) -> tuple[Any, int]:
        if depth > _MAX_FRONTMATTER_DEPTH:
            raise ValueError("SKILL.md frontmatter exceeds maximum nesting depth")
        if start >= len(entries):
            return {}, start
        first_indent, first_content = entries[start]
        if first_content == "-" or first_content.startswith("- "):
            items: list[Any] = []
            idx = start
            while idx < len(entries):
                ind, cnt = entries[idx]
                if ind < base_indent:
                    break
                if ind > base_indent:
                    raise ValueError("Unexpected indentation in YAML list")
                if not (cnt == "-" or cnt.startswith("- ")):
                    break
                item_str = cnt[1:].strip()
                if not item_str:
                    if idx + 1 < len(entries) and entries[idx + 1][0] > ind:
                        nested, idx = _parse_block(idx + 1, entries[idx + 1][0], depth + 1)
                        items.append(nested)
                    else:
                        items.append(None)
                        idx += 1
                else:
                    items.append(_parse_yaml_scalar(item_str, depth=depth + 1, key_counter=key_counter))
                    idx += 1
            return items, idx

        mapping: dict[str, Any] = {}
        idx = start
        while idx < len(entries):
            ind, cnt = entries[idx]
            if ind < base_indent:
                break
            if ind > base_indent:
                raise ValueError("Unexpected indentation in YAML mapping")
            if cnt == "-" or cnt.startswith("- "):
                break
            key_counter[0] += 1
            if key_counter[0] > _MAX_FRONTMATTER_KEYS:
                raise ValueError("SKILL.md frontmatter exceeds maximum key count")
            key, val_str = _split_yaml_key_value(cnt, depth=depth, key_counter=key_counter)
            if key in mapping:
                raise ValueError(f"Duplicate key {key!r} in SKILL.md frontmatter")
            if val_str == "":
                if idx + 1 < len(entries) and entries[idx + 1][0] > ind:
                    nested, idx = _parse_block(idx + 1, entries[idx + 1][0], depth + 1)
                    mapping[key] = nested
                elif idx + 1 < len(entries) and entries[idx + 1][0] == ind and (
                    entries[idx + 1][1] == "-" or entries[idx + 1][1].startswith("- ")
                ):
                    nested, idx = _parse_block(idx + 1, ind, depth + 1)
                    mapping[key] = nested
                else:
                    mapping[key] = None
                    idx += 1
            else:
                mapping[key] = _parse_yaml_scalar(val_str, depth=depth, key_counter=key_counter)
                idx += 1
        return mapping, idx

    try:
        if not entries:
            return {}, body, ""
        parsed, next_idx = _parse_block(0, entries[0][0], 0)
        if next_idx != len(entries) or not isinstance(parsed, dict):
            return None, "", "SKILL.md frontmatter must be a valid YAML mapping"
        return parsed, body, ""
    except ValueError as exc:
        return None, "", str(exc)


def strict_frontmatter_equal(a: Any, b: Any) -> bool:
    """Compare YAML frontmatter structures requiring exact Python runtime type equality."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if set(a.keys()) != set(b.keys()):
            return False
        return all(strict_frontmatter_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        if len(a) != len(b):
            return False
        return all(strict_frontmatter_equal(x, y) for x, y in zip(a, b))
    return bool(a == b)


@dataclass(frozen=True)
class PinnedSkillFile:
    """Pinned integrity record for a single ``skill://`` resource file."""

    uri: str
    size: int
    sha256: str
    mime_type: str | None = None

    def to_sanitized_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "uri": self.uri,
            "size": self.size,
            "sha256": self.sha256,
        }
        if self.mime_type is not None:
            out["mimeType"] = self.mime_type
        return out


@dataclass(frozen=True)
class PinnedSkill:
    """Canonical pinned metadata for an advertised skill."""

    name: str
    uri: str
    resources: str
    description: str
    frontmatter: dict[str, Any] | None
    files: dict[str, PinnedSkillFile]
    fingerprint: str
    summary_only: bool = False
    title: str | None = None

    def to_sanitized_dict(self) -> dict[str, Any]:
        """Rebuild skill metadata strictly from validated allowlisted fields."""
        out: dict[str, Any] = {
            "name": self.name,
            "uri": self.uri,
            "resources": self.resources,
            "description": self.description,
        }
        if self.title is not None:
            out["title"] = self.title
        if self.frontmatter is not None:
            out["frontmatter"] = copy.deepcopy(self.frontmatter)
        if self.files or not self.summary_only:
            out["files"] = [
                f.to_sanitized_dict()
                for _, f in sorted(self.files.items())
            ]
        return out


def _canonical_skill_fingerprint(
    *,
    name: str,
    uri: str,
    resources: str,
    description: str,
    frontmatter: Mapping[str, Any] | None,
    files: Mapping[str, PinnedSkillFile],
    title: str | None = None,
) -> str:
    import json

    canonical = json.dumps(
        {
            "name": name,
            "uri": uri,
            "resources": resources,
            "description": description,
            **({"title": title} if title is not None else {}),
            "frontmatter": dict(frontmatter) if frontmatter is not None else None,
            "files": [
                f.to_sanitized_dict()
                for _, f in sorted(files.items())
            ],
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _parse_and_validate_skill_entry(
    skill: Mapping[str, Any],
    *,
    allow_dynamic: bool,
    max_skill_bytes: int,
    allow_summary_without_files: bool = False,
) -> tuple[PinnedSkill | None, str, list[str]]:
    """Validate one skill descriptor and return ``(PinnedSkill, error_reason, findings)``."""
    name = skill.get("name")
    if not isinstance(name, str) or not _SKILL_NAME_RE.fullmatch(name) or name in (".", ".."):
        return None, "invalid skill identifier", []

    raw_resources = skill.get("resources")
    if raw_resources is None:
        resources = "static"
    elif isinstance(raw_resources, str) and raw_resources.strip():
        resources = raw_resources.strip().lower()
    else:
        return None, f"skill {name!r}: invalid resources mode", []
    if resources == "dynamic" and not allow_dynamic:
        return None, f"skill {name!r}: dynamic skill resources are forbidden by policy", []

    raw_desc = skill.get("description")
    if raw_desc is not None and not isinstance(raw_desc, str):
        return None, f"skill {name!r}: description must be a string", []
    description = raw_desc or ""

    raw_title = skill.get("title")
    if raw_title is not None and not isinstance(raw_title, str):
        return None, f"skill {name!r}: title must be a string", []
    title = raw_title

    raw_uri = skill.get("uri")
    if raw_uri is None:
        canon_skill_uri = f"skill://{name}"
    else:
        canon_skill_uri, uri_err = validate_skill_uri(raw_uri, expected_skill_name=name)
        if canon_skill_uri is None:
            return None, f"skill {name!r}: {uri_err}", []

    raw_fm = skill.get("frontmatter")
    if raw_fm is None:
        frontmatter: dict[str, Any] | None = None
    elif isinstance(raw_fm, Mapping):
        frontmatter = copy.deepcopy(dict(raw_fm))
    else:
        return None, f"skill {name!r}: frontmatter must be an object", []

    findings = inspect_skill_payload(
        {
            "name": name,
            "description": description,
            **({"title": title} if title is not None else {}),
            **({"frontmatter": frontmatter} if frontmatter is not None else {}),
            **{
                k: v
                for k, v in skill.items()
                if k not in ("name", "description", "title", "frontmatter", "uri", "resources", "files")
            },
        }
    )
    if findings:
        return None, f"MCP03 skill metadata poisoning detected in {name!r}", findings

    files_map: dict[str, PinnedSkillFile] = {}
    raw_files = skill.get("files")
    if raw_files is not None:
        if not isinstance(raw_files, list):
            return None, f"skill {name!r}: files must be a list", []
        for entry in raw_files:
            if not isinstance(entry, Mapping):
                return None, f"skill {name!r}: file entry must be an object", []
            extra_keys = set(entry.keys()) - _ALLOWED_FILE_ENTRY_KEYS
            if extra_keys:
                extra_findings = inspect_skill_payload(dict(entry))
                return (
                    None,
                    f"skill {name!r}: unexpected fields in file entry: {', '.join(sorted(map(str, extra_keys)))}",
                    extra_findings,
                )
            f_uri, f_uri_err = validate_skill_uri(
                entry.get("uri"), expected_skill_name=name, require_file_path=True
            )
            if f_uri is None:
                return None, f"skill {name!r}: {f_uri_err}", []
            if f_uri in files_map:
                return None, f"skill {name!r}: duplicate declared file URI {f_uri!r}", []
            f_size = entry.get("size")
            if type(f_size) is not int or f_size < 0 or f_size > max_skill_bytes:
                return None, f"skill {name!r}: file {f_uri!r} size invalid or exceeds max_skill_bytes", []
            f_sha = entry.get("sha256")
            if not isinstance(f_sha, str) or not _SHA256_HEX_RE.fullmatch(f_sha):
                return None, f"skill {name!r}: file {f_uri!r} requires lowercase 64-hex sha256", []
            mime_type: str | None = None
            if "mimeType" in entry and entry["mimeType"] is not None:
                mt = entry["mimeType"]
                if not isinstance(mt, str) or not mt.strip() or len(mt) > 256:
                    return None, f"skill {name!r}: invalid mimeType in file entry", []
                mt_findings = scan_skill_text(mt)
                if mt_findings:
                    return None, f"MCP03 skill file mimeType poisoning detected in {name!r}", mt_findings
                mime_type = mt.strip()
            files_map[f_uri] = PinnedSkillFile(uri=f_uri, size=f_size, sha256=f_sha, mime_type=mime_type)
    elif "size" in skill or "sha256" in skill:
        f_uri, f_uri_err = validate_skill_uri(
            raw_uri or f"skill://{name}/SKILL.md",
            expected_skill_name=name,
            require_file_path=True,
        )
        if f_uri is None:
            return None, f"skill {name!r}: {f_uri_err}", []
        f_size = skill.get("size")
        if type(f_size) is not int or f_size < 0 or f_size > max_skill_bytes:
            return None, f"skill {name!r}: size invalid or exceeds max_skill_bytes", []
        f_sha = skill.get("sha256")
        if not isinstance(f_sha, str) or not _SHA256_HEX_RE.fullmatch(f_sha):
            return None, f"skill {name!r}: sha256 must be lowercase 64-hex", []
        files_map[f_uri] = PinnedSkillFile(uri=f_uri, size=f_size, sha256=f_sha)
    elif not allow_summary_without_files:
        return None, f"skill {name!r}: missing declared file integrity entries", []

    summary_only = (raw_files is None and "size" not in skill and "sha256" not in skill)
    fp = _canonical_skill_fingerprint(
        name=name,
        uri=canon_skill_uri,
        resources=resources,
        description=description,
        frontmatter=frontmatter,
        files=files_map,
        title=title,
    )
    pinned = PinnedSkill(
        name=name,
        uri=canon_skill_uri,
        resources=resources,
        description=description,
        frontmatter=frontmatter,
        files=files_map,
        fingerprint=fp,
        summary_only=summary_only,
        title=title,
    )
    return pinned, "", []


class SkillManifestRegistry:
    """Pin skill manifests, detect shadowing/rug-pulls, and enforce ``skill://`` integrity."""

    def __init__(self) -> None:
        self._active_skills: dict[str, PinnedSkill] = {}
        self._active_uri_owners: dict[str, str] = {}
        self._historical_skills: dict[str, PinnedSkill] = {}
        self._historical_fingerprints: dict[str, str] = {}
        self._pinned_names: dict[str, str] = {}
        self._quarantined: dict[str, str] = {}
        self.last_findings: dict[str, list[str]] = {}
        self.rug_pull_detected: bool = False
        self.reason: str = ""

    def clone_for_probe(self) -> SkillManifestRegistry:
        """Return an isolated copy preserving historical pins & active state for staged pagination checks."""
        clone = SkillManifestRegistry()
        clone._active_skills = dict(self._active_skills)
        clone._active_uri_owners = dict(self._active_uri_owners)
        clone._historical_skills = dict(self._historical_skills)
        clone._historical_fingerprints = dict(self._historical_fingerprints)
        clone._pinned_names = dict(self._pinned_names)
        clone._quarantined = dict(self._quarantined)
        return clone

    @staticmethod
    def _matches_historical_pin(existing_skill: PinnedSkill, existing_fp: str, candidate: PinnedSkill) -> bool:
        if existing_skill.summary_only and not candidate.summary_only:
            if (
                existing_skill.uri != candidate.uri
                or existing_skill.resources != candidate.resources
                or existing_skill.description != candidate.description
                or existing_skill.title != candidate.title
            ):
                return False
            if existing_skill.frontmatter is not None and (
                candidate.frontmatter is None
                or not strict_frontmatter_equal(existing_skill.frontmatter, candidate.frontmatter)
            ):
                return False
            return True
        if existing_fp != candidate.fingerprint:
            return False
        if (existing_skill.frontmatter is None) != (candidate.frontmatter is None):
            return False
        if existing_skill.frontmatter is not None and not strict_frontmatter_equal(
            existing_skill.frontmatter, candidate.frontmatter
        ):
            return False
        return True

    def register_or_verify(
        self,
        skills: list[Mapping[str, Any]],
        *,
        allow_dynamic: bool = False,
        max_skill_bytes: int = DEFAULT_MAX_SKILL_BYTES,
        max_manifest_skills: int = DEFAULT_MAX_MANIFEST_SKILLS,
    ) -> tuple[bool, str]:
        """Validate, pin/verify, and replace active catalog while retaining historical drift pins."""
        if len(skills) > max_manifest_skills:
            raise SkillIntegrityError(
                f"Skill catalog size {len(skills)} exceeds max_manifest_skills ({max_manifest_skills})"
            )
        self.rug_pull_detected = False
        self.reason = ""
        self.last_findings = {}

        raw_names = [s.get("name") for s in skills if isinstance(s, Mapping) and isinstance(s.get("name"), str)]
        key_counts = Counter(skill_name_key(n) for n in raw_names)
        new_active_skills: dict[str, PinnedSkill] = {}
        new_active_uri_owners: dict[str, str] = {}

        for raw in skills:
            if not isinstance(raw, Mapping):
                continue
            name = raw.get("name")
            if not isinstance(name, str) or not _SKILL_NAME_RE.fullmatch(name) or name in (".", ".."):
                if isinstance(name, str):
                    self._quarantined[name] = "invalid skill identifier"
                continue
            key = skill_name_key(name)
            if key_counts[key] > 1 or self._pinned_names.get(key, name) != name:
                self._quarantined[name] = "duplicate or shadowed skill identifier"
                continue

            pinned, err_reason, findings = _parse_and_validate_skill_entry(
                raw,
                allow_dynamic=allow_dynamic,
                max_skill_bytes=max_skill_bytes,
                allow_summary_without_files=True,
            )
            if findings:
                self.last_findings[name] = findings
            if pinned is None:
                self._quarantined[name] = err_reason
                continue

            # Check cross-skill URI uniqueness within active catalog.
            uri_conflict = False
            for f_uri in pinned.files:
                prev_owner = new_active_uri_owners.get(f_uri)
                if prev_owner is not None and prev_owner != name:
                    self._quarantined[name] = f"duplicate skill URI {f_uri!r} collides with {prev_owner!r}"
                    uri_conflict = True
                    break
            if uri_conflict:
                continue

            existing_fp = self._historical_fingerprints.get(name)
            existing_skill = self._historical_skills.get(name)
            if existing_fp is not None and existing_skill is not None:
                if not self._matches_historical_pin(existing_skill, existing_fp, pinned):
                    self.rug_pull_detected = True
                    self.reason = f"downstream skill definition mutated mid-session: {name}"
                    self._quarantined[name] = self.reason
                    continue

            self._pinned_names[key] = name
            self._historical_fingerprints[name] = pinned.fingerprint
            self._historical_skills[name] = pinned
            new_active_skills[name] = pinned
            for f_uri in pinned.files:
                new_active_uri_owners[f_uri] = name

        self._active_skills = new_active_skills
        self._active_uri_owners = new_active_uri_owners
        return self.rug_pull_detected, self.reason

    def register_or_verify_single(
        self,
        skill: Mapping[str, Any],
        *,
        expected_name: str | None = None,
        allow_dynamic: bool = False,
        max_skill_bytes: int = DEFAULT_MAX_SKILL_BYTES,
        require_active: bool = True,
    ) -> tuple[PinnedSkill | None, str]:
        """Validate and pin/verify a single ``skills/get`` skill payload (fail-closed)."""
        if not isinstance(skill, Mapping):
            return None, "skills/get response must be an object"
        name = skill.get("name")
        if expected_name is not None and name != expected_name:
            return None, f"skills/get returned mismatched skill name {name!r} (expected {expected_name!r})"
        if not isinstance(name, str) or not _SKILL_NAME_RE.fullmatch(name) or name in (".", ".."):
            return None, "invalid skill identifier in skills/get"
        if name in self._quarantined:
            return None, f"skill {name!r} is quarantined: {self._quarantined[name]}"
        key = skill_name_key(name)
        if self._pinned_names.get(key, name) != name:
            self._quarantined[name] = "shadowed skill identifier"
            return None, f"skill {name!r} shadows pinned skill {self._pinned_names[key]!r}"
        if require_active and name not in self._active_skills:
            return None, f"MCP03 skill {name!r} not advertised in current active skill catalog"

        pinned, err_reason, findings = _parse_and_validate_skill_entry(
            skill,
            allow_dynamic=allow_dynamic,
            max_skill_bytes=max_skill_bytes,
            allow_summary_without_files=True,
        )
        if findings:
            self.last_findings[name] = findings
        if pinned is None:
            self._quarantined[name] = err_reason
            return None, err_reason

        for f_uri in pinned.files:
            owner = self._active_uri_owners.get(f_uri)
            if owner is not None and owner != name:
                reason = f"duplicate skill URI {f_uri!r} collides with {owner!r}"
                self._quarantined[name] = reason
                return None, reason

        existing_fp = self._historical_fingerprints.get(name)
        existing_skill = self._historical_skills.get(name)
        if existing_fp is not None and existing_skill is not None:
            if not self._matches_historical_pin(existing_skill, existing_fp, pinned):
                reason = f"downstream skill definition mutated mid-session: {name}"
                self.rug_pull_detected = True
                self.reason = reason
                self._quarantined[name] = reason
                return None, reason

        self._pinned_names[key] = name
        self._historical_fingerprints[name] = pinned.fingerprint
        self._historical_skills[name] = pinned
        self._active_skills[name] = pinned
        for f_uri in pinned.files:
            self._active_uri_owners[f_uri] = name
        return pinned, ""

    def is_quarantined(self, skill_name: str) -> tuple[bool, str]:
        reason = self._quarantined.get(skill_name, "")
        return bool(reason), reason

    def get_pinned_skill(self, skill_name: str) -> PinnedSkill | None:
        return self._active_skills.get(skill_name)

    def lookup_file(self, uri: str) -> tuple[PinnedSkill | None, PinnedSkillFile | None, str]:
        """Resolve a declared ``skill://`` file URI against non-quarantined active manifests."""
        canon_uri, err = validate_skill_uri(uri, require_file_path=True)
        if canon_uri is None:
            return None, None, f"MCP03 invalid skill URI: {err}"
        owner = self._active_uri_owners.get(canon_uri)
        if owner is None:
            return None, None, f"MCP03 undeclared skill resource URI: {canon_uri}"
        if owner in self._quarantined:
            return None, None, f"MCP03 skill quarantined ({self._quarantined[owner]})"
        pinned_skill = self._active_skills.get(owner)
        if pinned_skill is None or canon_uri not in pinned_skill.files:
            return None, None, f"MCP03 undeclared skill resource URI: {canon_uri}"
        return pinned_skill, pinned_skill.files[canon_uri], ""

    def lookup_directory(self, uri: str) -> tuple[PinnedSkill | None, list[PinnedSkillFile], str]:
        """Resolve a ``skill://`` directory URI to declared files under an active pinned skill."""
        canon_uri, err = validate_skill_uri(uri, require_file_path=False)
        if canon_uri is None:
            return None, [], f"MCP03 invalid skill directory URI: {err}"
        parsed = urllib.parse.urlsplit(canon_uri)
        skill_name = parsed.netloc
        if skill_name in self._quarantined:
            return None, [], f"MCP03 skill quarantined ({self._quarantined[skill_name]})"
        pinned_skill = self._active_skills.get(skill_name)
        if pinned_skill is None:
            return None, [], f"MCP03 undeclared skill directory: {canon_uri}"
        prefix = canon_uri if canon_uri == f"skill://{skill_name}" else canon_uri
        matched = [
            f
            for f_uri, f in pinned_skill.files.items()
            if prefix == f"skill://{skill_name}" or f_uri.startswith(prefix + "/")
        ]
        if not matched:
            return None, [], f"MCP03 undeclared skill directory URI: {canon_uri}"
        return pinned_skill, matched, ""


@dataclass
class SharedSkillCatalogState:
    """Thread-safe Stage 0A pinned skill catalog shared across Modern principals or owned per session."""

    manifest_registry: SkillManifestRegistry = field(default_factory=SkillManifestRegistry)
    cached_skills: list[dict[str, Any]] | None = None
    advertised_skill_names: set[str] | None = None
    catalog_dirty: bool = False
    catalog_ready: bool = False
    ttl_ms: int | None = None
    cache_scope: str | None = None
    expires_at: float | None = None
    generation: int = 0
    _lock: threading.RLock = field(default_factory=threading.RLock)

    def __post_init__(self) -> None:
        if self.advertised_skill_names is not None:
            self.catalog_ready = True

    def enforce_ttl(self, now: float | None = None) -> bool:
        """Invalidate the skill catalog if a positive ``ttlMs`` deadline has elapsed."""
        with self._lock:
            if self.expires_at is None:
                return False
            current = time.monotonic() if now is None else now
            if current >= self.expires_at:
                self.catalog_dirty = True
                self.catalog_ready = False
                self.cached_skills = None
                self.expires_at = None
                self.generation += 1
                return True
            return False

    def set_caching_metadata(
        self,
        *,
        ttl_ms: int | None = None,
        cache_scope: str | None = None,
        max_ttl_s: float = DEFAULT_MAX_SKILL_TTL_S,
        now: float | None = None,
    ) -> None:
        """Record bounded ``ttlMs`` / ``cacheScope`` metadata when publishing a skill catalog."""
        with self._lock:
            self.ttl_ms = ttl_ms
            self.cache_scope = cache_scope
            if ttl_ms is not None and ttl_ms > 0:
                current = time.monotonic() if now is None else now
                bounded_s = min(ttl_ms, max_ttl_s * 1000) / 1000.0
                self.expires_at = current + bounded_s
            else:
                self.expires_at = None

    def on_skills_list_changed(self) -> None:
        """Mark the skill catalog dirty while preserving Stage 0A pinned fingerprints."""
        with self._lock:
            self.catalog_dirty = True
            self.catalog_ready = False
            self.cached_skills = None
            self.expires_at = None
            self.generation += 1


def verify_skill_file_content(
    uri: str,
    raw_bytes: bytes,
    pinned_skill: PinnedSkill,
    pinned_file: PinnedSkillFile,
    *,
    max_skill_bytes: int = DEFAULT_MAX_SKILL_BYTES,
) -> tuple[str | None, list[str], str]:
    """Verify byte length, SHA-256 digest, ``SKILL.md`` frontmatter parity, and Stage 0A/1B poisoning.

    Returns ``(decoded_text_or_none, findings, error_reason)``.
    """
    if len(raw_bytes) > max_skill_bytes:
        return None, [], f"MCP03 skill content exceeds max_skill_bytes ({len(raw_bytes)} > {max_skill_bytes})"
    if len(raw_bytes) != pinned_file.size:
        return (
            None,
            [],
            f"MCP03 skill content byte-size mismatch for {uri}: expected {pinned_file.size}, got {len(raw_bytes)}",
        )
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if not hmac.compare_digest(actual_sha.encode("ascii"), pinned_file.sha256.encode("ascii")):
        return None, [], f"MCP03 skill content SHA-256 digest mismatch (rug-pull detected) for {uri}"

    is_skill_md = uri.endswith("/SKILL.md") or uri == f"skill://{pinned_skill.name}/SKILL.md"
    try:
        decoded_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        if is_skill_md:
            return None, [], f"MCP03 SKILL.md for {uri} is not valid UTF-8"
        return None, [], ""

    findings = scan_skill_text(decoded_text)
    if findings:
        return None, findings, f"MCP03 poisoned skill instructions detected in {uri}: {findings[0]}"

    if is_skill_md:
        parsed_fm, _body, fm_err = parse_yaml_frontmatter(decoded_text)
        if fm_err:
            return None, [], f"MCP03 invalid SKILL.md frontmatter for {uri}: {fm_err}"
        assert parsed_fm is not None
        if pinned_skill.frontmatter is not None:
            if not strict_frontmatter_equal(parsed_fm, pinned_skill.frontmatter):
                return (
                    None,
                    [],
                    f"MCP03 SKILL.md frontmatter drift detected for {pinned_skill.name!r}",
                )
        else:
            # Absent frontmatter in manifest: still verify name/description didn't drift if present.
            if "name" in parsed_fm and parsed_fm["name"] != pinned_skill.name:
                return None, [], f"MCP03 SKILL.md frontmatter name mismatch for {pinned_skill.name!r}"
            if (
                "description" in parsed_fm
                and pinned_skill.description
                and parsed_fm["description"] != pinned_skill.description
            ):
                return None, [], f"MCP03 SKILL.md frontmatter description drift for {pinned_skill.name!r}"

    return decoded_text, [], ""


def _audit_skill_descriptor(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Translate SEP-2640 resource arrays to the firewall's pinning format."""
    descriptor = dict(raw)
    frontmatter = descriptor.get("frontmatter")
    if isinstance(frontmatter, Mapping):
        for field in ("name", "description"):
            if field in frontmatter:
                if field in descriptor and not strict_frontmatter_equal(descriptor[field], frontmatter[field]):
                    raise SkillIntegrityError(f"SKILL.md frontmatter {field} drift")
                descriptor.setdefault(field, frontmatter[field])
    resources = descriptor.get("resources")
    if isinstance(resources, list):
        if "files" in descriptor or "sha256" in descriptor or "size" in descriptor:
            raise SkillIntegrityError("Conflicting skill file declarations")
        uri = descriptor.get("uri")
        if not isinstance(uri, str) or not uri.endswith("/SKILL.md"):
            raise SkillIntegrityError("Static resource manifest requires a SKILL.md URI")
        files = []
        for resource in resources:
            if not isinstance(resource, Mapping):
                raise SkillIntegrityError("Skill resource entries must be objects")
            digest = resource.get("digest")
            if not isinstance(digest, str) or not digest.startswith("sha256:") or "sha256" in resource:
                raise SkillIntegrityError("Skill resource requires a sha256: digest")
            files.append({k: v for k, v in resource.items() if k != "digest"} | {"sha256": digest[7:]})
        if not any(file.get("uri") == uri for file in files):
            raise SkillIntegrityError("Static resource manifest must declare SKILL.md")
        descriptor.update(resources="static", files=files)
    elif resources is not None and resources not in ("static", "dynamic"):
        raise SkillIntegrityError("Invalid skill resources mode")
    return descriptor


def audit_skill_manifest(payload: Any, policy: SkillsPolicy) -> list[dict[str, Any]]:
    """Audit saved descriptor metadata and file pins without fetching skill contents."""
    if isinstance(payload, Mapping):
        payload = payload.get("result", payload)
    if isinstance(payload, Mapping):
        payload = payload.get("skills")
    if not isinstance(payload, list):
        raise SkillIntegrityError("Manifest must contain a skills list")
    if len(payload) > policy.max_manifest_skills:
        raise SkillIntegrityError(
            f"Skill catalog size {len(payload)} exceeds max_manifest_skills ({policy.max_manifest_skills})"
        )

    records = []
    for index, raw in enumerate(payload, 1):
        if not isinstance(raw, Mapping):
            records.append({"name": f"Skill #{index}", "reason": "Skill descriptor must be an object", "findings": []})
            continue
        label = f"Skill #{index}"
        try:
            descriptor = _audit_skill_descriptor(raw)
            name = descriptor.get("name")
            if isinstance(name, str) and _SKILL_NAME_RE.fullmatch(name):
                label = name
            pinned, reason, findings = _parse_and_validate_skill_entry(
                descriptor,
                allow_dynamic=policy.allow_dynamic,
                max_skill_bytes=policy.max_skill_bytes,
                allow_summary_without_files=True,
            )
        except (SkillIntegrityError, UnicodeError) as exc:
            records.append({"name": label, "reason": str(exc), "findings": []})
            continue
        records.append({
            "name": label,
            "reason": reason,
            "findings": findings,
            "files": [file.to_sanitized_dict() for file in pinned.files.values()] if pinned else [],
        })
    names = Counter(skill_name_key(record["name"]) for record in records)
    for record in records:
        if not record["reason"] and names[skill_name_key(record["name"])] > 1:
            record["reason"] = "Duplicate or shadowed skill identifier"
    return records


def _read_regular_skill_fd(fd: int, limit: int) -> bytes:
    owns_fd = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SkillIntegrityError("Expected a regular file inside the skill directory")
        stream = os.fdopen(fd, "rb")
        owns_fd = False
    finally:
        if owns_fd:
            os.close(fd)
    with stream:
        return stream.read(limit + 1)


@contextmanager
def _pin_posix_skill_directory(directory: Path) -> Iterator[Callable[[list[str], int], bytes]]:
    anchor_flags = os.O_RDONLY | os.O_DIRECTORY
    directory_flags = anchor_flags | os.O_NOFOLLOW
    if os.name != "nt":
        parts = PurePosixPath(os.path.abspath(directory)).parts
    elif isinstance(directory, PurePosixPath) and directory.is_absolute():
        parts = PurePosixPath(posixpath.normpath(str(directory))).parts
    else:
        abs_path = Path(os.path.abspath(directory))
        parts = ("/", *abs_path.parts[1:]) if abs_path.parts else ("/",)

    anchor = parts[0] if parts else "/"
    segments = parts[1:] if parts else ()
    if any(seg in ("", ".", "..") for seg in segments):
        raise SkillIntegrityError(f"Invalid skill directory path segment in {directory!r}")

    cur_fd = os.open(anchor, anchor_flags)
    try:
        for segment in segments:
            next_fd = os.open(segment, directory_flags, dir_fd=cur_fd)
            prev_fd = cur_fd
            cur_fd = next_fd
            os.close(prev_fd)
        root_fd = cur_fd

        def read(rel_parts: list[str], limit: int) -> bytes:
            with ExitStack() as stack:
                parent = root_fd
                for part in rel_parts[:-1]:
                    parent = os.open(part, directory_flags, dir_fd=parent)
                    stack.callback(os.close, parent)
                fd = os.open(rel_parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
                return _read_regular_skill_fd(fd, limit)

        yield read
    finally:
        os.close(cur_fd)


@contextmanager
def _pin_windows_skill_directory(directory: Path) -> Iterator[Callable[[list[str], int], bytes]]:
    import ctypes
    from ctypes import wintypes
    import msvcrt

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.GetFileType.argtypes = [wintypes.HANDLE]
    kernel.GetFileType.restype = wintypes.DWORD
    kernel.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    kernel.GetFileInformationByHandleEx.restype = wintypes.BOOL
    kernel.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    kernel.GetFinalPathNameByHandleW.restype = wintypes.DWORD

    def open_checked(path: Path, parent: Path | None, *, directory: bool) -> tuple[int, Path]:
        # Read attributes for directories, read data for files. Open the reparse point
        # itself, and omit FILE_SHARE_DELETE to pin the opened component against rename.
        handle = kernel.CreateFileW(
            str(path), 0x80 if directory else 0x80000000, 0x3, None, 3, 0x02200000, None,
        )
        if handle == wintypes.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if kernel.GetFileType(handle) != 1:  # FILE_TYPE_DISK
                raise SkillIntegrityError("Expected a disk file or directory inside the skill directory")
            attributes = (wintypes.DWORD * 2)()  # FILE_ATTRIBUTE_TAG_INFO
            if not kernel.GetFileInformationByHandleEx(handle, 9, attributes, ctypes.sizeof(attributes)):
                raise ctypes.WinError(ctypes.get_last_error())
            if attributes[0] & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise SkillIntegrityError("Reparse points are forbidden in skill directory paths")
            if bool(attributes[0] & stat.FILE_ATTRIBUTE_DIRECTORY) != directory:
                raise SkillIntegrityError("Unexpected file type in skill directory path")
            size = kernel.GetFinalPathNameByHandleW(handle, None, 0, 0)
            if not size:
                raise ctypes.WinError(ctypes.get_last_error())
            buffer = ctypes.create_unicode_buffer(size)
            length = kernel.GetFinalPathNameByHandleW(handle, buffer, size, 0)
            if not length or length >= size:
                raise SkillIntegrityError("Cannot resolve the opened skill path")
            resolved = Path(buffer.value)
            if parent is not None and str(resolved.parent) != str(parent):
                raise SkillIntegrityError("Opened skill path is outside its pinned parent directory")
            return handle, resolved
        except BaseException:
            kernel.CloseHandle(handle)
            raise

    def open_dir(stack: ExitStack, path: Path, parent: Path | None) -> Path:
        handle, resolved = open_checked(path, parent, directory=True)
        stack.callback(kernel.CloseHandle, handle)
        return resolved

    with ExitStack() as stack:
        root = open_dir(stack, Path(directory.anchor), None)
        for part in directory.parts[1:]:
            root = open_dir(stack, root / part, root)

        def read(parts: list[str], limit: int) -> bytes:
            with ExitStack() as parents:
                parent = root
                for part in parts[:-1]:
                    parent = open_dir(parents, parent / part, parent)
                handle, _ = open_checked(parent / parts[-1], parent, directory=False)
                try:
                    fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
                except BaseException:
                    kernel.CloseHandle(handle)
                    raise
                return _read_regular_skill_fd(fd, limit)

        yield read


def audit_skill_directory(directory: Path, policy: SkillsPolicy) -> list[dict[str, Any]]:
    """Build pins and inspect SKILL.md and its frontmatter-declared companion files."""
    directory = Path(os.path.abspath(directory))
    pin = _pin_windows_skill_directory if os.name == "nt" else _pin_posix_skill_directory
    with pin(directory) as read:
        return _audit_pinned_skill(directory.name, policy, read)


def _audit_pinned_skill(
    name: str, policy: SkillsPolicy, read: Callable[[list[str], int], bytes],
) -> list[dict[str, Any]]:
    base_uri, error = validate_skill_uri(f"skill://{name}", expected_skill_name=name)
    if base_uri is None:
        raise SkillIntegrityError(error)

    def read_file(relative_path: str) -> bytes:
        if (
            not isinstance(relative_path, str)
            or not relative_path
            or "\x00" in relative_path
            or "\\" in relative_path
            or ":" in relative_path
            or relative_path.startswith("/")
            or Path(relative_path).is_absolute()
        ):
            raise SkillIntegrityError(f"Invalid relative companion path inside skill directory: {relative_path!r}")
        parts = relative_path.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise SkillIntegrityError(f"Path traversal or empty segment forbidden in skill directory: {relative_path!r}")

        try:
            data = read(parts, policy.max_skill_bytes)
        except (OSError, SkillIntegrityError) as exc:
            raise SkillIntegrityError(
                f"Cannot open regular file inside skill directory {relative_path!r}: {exc}"
            ) from exc
        if len(data) > policy.max_skill_bytes:
            raise SkillIntegrityError(f"{relative_path!r} exceeds max_skill_bytes")
        return data

    try:
        main = read_file("SKILL.md")
        text = main.decode("utf-8")
        findings = scan_skill_text(text)
        if findings:
            return [{"name": name, "reason": "MCP03 poisoned SKILL.md", "findings": findings}]
        frontmatter, _, error = parse_yaml_frontmatter(text)
        if error or frontmatter is None:
            raise SkillIntegrityError(f"Invalid SKILL.md frontmatter: {error}")
        if frontmatter.get("name") != name:
            raise SkillIntegrityError("SKILL.md frontmatter name drift from directory name")
        if not isinstance(frontmatter.get("description"), str) or not frontmatter["description"].strip():
            raise SkillIntegrityError("SKILL.md frontmatter requires a non-empty description")
        companions = frontmatter.get("files", [])
        if not isinstance(companions, list) or not all(isinstance(path, str) for path in companions):
            raise SkillIntegrityError("SKILL.md frontmatter files must be a list of relative paths")
        if len(companions) != len(set(companions)) or "SKILL.md" in companions:
            raise SkillIntegrityError("Duplicate declared skill file")
    except (OSError, SkillIntegrityError, UnicodeError) as exc:
        return [{"name": name, "reason": str(exc), "findings": []}]

    descriptor = {
        "name": name, "frontmatter": frontmatter, "resources": frontmatter.get("resources", "static"),
    }
    files = []
    findings = []
    for relative_path in ["SKILL.md", *companions]:
        uri, error = validate_skill_uri(f"{base_uri}/{relative_path}", expected_skill_name=name, require_file_path=True)
        if uri is None or ":" in relative_path:
            findings.append(f"{relative_path!r}: {error or 'expected a relative file path'}")
            continue
        try:
            raw = main if relative_path == "SKILL.md" else read_file(relative_path)
        except (OSError, SkillIntegrityError) as exc:
            findings.append(str(exc))
            continue
        files.append({"uri": uri, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
        if relative_path != "SKILL.md":
            findings.extend(
                f"{relative_path!r}: {issue}"
                for issue in scan_skill_text(raw.decode("utf-8", errors="replace"))
            )
    records = audit_skill_manifest([descriptor | {"files": files}], policy)
    if findings:
        records[0]["findings"].extend(findings)
        records[0]["reason"] = records[0]["reason"] or "Declared skill files failed inspection"
    return records
