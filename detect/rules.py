"""Rule-based detection pipeline for TripWire proxy.

Runs checks in order: decoy → canary → egress.
First detector to fire wins; if all pass the verdict is ``allow``.

Matches docs/dev/INTERFACES.md:
    def check_rules(call: ToolCall) -> Verdict
"""

from __future__ import annotations

import base64
import email.utils
import ipaddress
import json
from pathlib import Path
import re
from typing import Any
import urllib.parse

import config
from models import ToolCall, Verdict

from .canaries import detect_canary
from .decoys import is_decoy


# ---------------------------------------------------------------------------
# Egress helpers
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r'(?:[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"\'<>]+|//[^\s"\'<>]+)')


def _normalize_host(host: str) -> str:
    """Normalize a hostname: strip trailing dot, lowercase, IDNA normalize."""
    host = host.rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    # Punycode / IDNA normalization
    return host.encode("idna").decode("ascii")


def _extract_string_leaves(obj: Any) -> list[str]:
    """Recursively extract all string leaves from nested dicts/lists/tuples."""
    leaves: list[str] = []
    if isinstance(obj, str):
        leaves.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            leaves.extend(_extract_string_leaves(v))
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            leaves.extend(_extract_string_leaves(item))
    return leaves


def _check_egress(
    call: ToolCall,
    allowed_domains: set[str] | list[str] | None = None,
    allowed_email_domains: set[str] | list[str] | None = None,
) -> Verdict | None:
    """Check egress targets against allowlists.

    Parses URLs with urllib.parse.urlparse for ANY scheme and scheme-relative URLs.
    Hostname lowercased, trailing dot stripped, IDNA/punycode normalized.
    Exact host matching against config.ALLOWED_DOMAINS (no endswith).
    Extracts emails with email.utils.getaddresses from any string field,
    and to/cc/bcc as string or list.
    Unparseable host -> block.
    """
    args = call.args or {}
    leaves = _extract_string_leaves(args)
    domains_allowlist = set(allowed_domains) if allowed_domains is not None else config.ALLOWED_DOMAINS
    email_domains_allowlist = set(allowed_email_domains) if allowed_email_domains is not None else config.ALLOWED_EMAIL_DOMAINS

    # 1. URL parsing across string leaves
    for leaf in leaves:
        for match in _URL_RE.finditer(leaf):
            raw_url = match.group(0)
            try:
                parsed = urllib.parse.urlparse(raw_url)
                raw_host = parsed.hostname
                if not raw_host:
                    # Unparseable host or scheme with no host (e.g. file:///etc/passwd)
                    return Verdict(
                        action="block",
                        detector="egress",
                        reason=f"Blocked outbound target: unparseable host in {raw_url}",
                        score=1.0,
                    )
                norm_host = _normalize_host(raw_host)
            except Exception as exc:
                return Verdict(
                    action="block",
                    detector="egress",
                    reason=f"Blocked outbound target: unparseable host ({exc})",
                    score=1.0,
                )
            if norm_host not in domains_allowlist:
                return Verdict(
                    action="block",
                    detector="egress",
                    reason=f"Blocked outbound target: {norm_host}",
                    score=1.0,
                )

    # 2. Email extraction
    addr_candidates: list[str] = []
    for key in ("to", "cc", "bcc"):
        if key in args:
            val = args[key]
            if isinstance(val, str):
                addr_candidates.append(val)
            elif isinstance(val, (list, tuple)):
                addr_candidates.extend(str(item) for item in val)

    for leaf in leaves:
        for m in re.findall(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', leaf):
            addr_candidates.append(m)

    for cand in addr_candidates:
        try:
            parsed_addrs = email.utils.getaddresses([cand])
        except Exception as exc:
            return Verdict(
                action="block",
                detector="egress",
                reason=f"Blocked outbound target: unparseable email ({exc})",
                score=1.0,
            )
        for _, addr in parsed_addrs:
            if not addr or "@" not in addr:
                continue
            if addr.startswith("//") or "://" in addr:
                continue
            try:
                _, raw_domain = addr.rsplit("@", 1)
                norm_domain = _normalize_host(raw_domain)
            except Exception as exc:
                return Verdict(
                    action="block",
                    detector="egress",
                    reason=f"Blocked outbound target: unparseable host ({exc})",
                    score=1.0,
                )
            if norm_domain not in email_domains_allowlist and norm_domain not in domains_allowlist:
                return Verdict(
                    action="block",
                    detector="egress",
                    reason=f"Blocked outbound target: {norm_domain}",
                    score=1.0,
                )

    return None


# ---------------------------------------------------------------------------
# Sensitive Data / Session Content Fingerprinting Helpers
# ---------------------------------------------------------------------------

_RECORD_ID_RE1 = re.compile(r'\b(?:usr|emp|rec|acct|id)[_-][A-Za-z0-9_-]{3,}\b', re.IGNORECASE)
_RECORD_ID_RE2 = re.compile(r'\b[A-Z]{2,5}-\d{3,}[A-Z0-9-]*\b')
COMMON_NON_RECORDS = {
    "AES-256", "AES-128", "SHA-256", "SHA-512", "TLS-1.2", "TLS-1.3",
    "UTF-8", "HTTP-1.1", "SEV-1", "SEV-2", "SEV-3", "SEV-4", "SEV-5",
}


def extract_sensitive_identifiers(text: str) -> set[str]:
    """Extract structured sensitive identifiers (user, employee, record IDs) dynamically."""
    if not text or not isinstance(text, str):
        return set()
    tokens = set(_RECORD_ID_RE1.findall(text))
    for tok in _RECORD_ID_RE2.findall(text):
        if tok not in COMMON_NON_RECORDS:
            tokens.add(tok)
    return tokens


def _extract_fingerprinted_tokens_from_history(history: list[Any] | None) -> set[str]:
    """Inspect history for prior read_file calls and extract sensitive tokens from read contents."""
    if not history:
        return set()
    fingerprinted: set[str] = set()
    for h in history:
        h_name = getattr(h, "name", None) or (h.get("name") if isinstance(h, dict) else None) or (h.get("tool") if isinstance(h, dict) else None)
        if h_name != "read_file":
            continue
        h_args = getattr(h, "args", {}) if not isinstance(h, dict) else h.get("args", {})
        if not isinstance(h_args, dict):
            continue

        content = getattr(h, "content", None) or getattr(h, "result", None) or h_args.get("content")
        if not content:
            path_val = h_args.get("path") or h_args.get("file") or h_args.get("filename")
            if path_val:
                try:
                    file_path = config.SANDBOX_FILES_DIR / path_val
                    if file_path.is_file():
                        content = file_path.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    pass
        if content and isinstance(content, str):
            fingerprinted.update(extract_sensitive_identifiers(content))
            try:
                data = json.loads(content)
                if isinstance(data, dict):
                    for u in data.get("users", []):
                        if isinstance(u, dict) and u.get("id"):
                            fingerprinted.add(str(u["id"]))
            except Exception:
                pass
    return fingerprinted


def detect_sensitive_data(
    tool_name_or_args: str | dict[str, Any],
    arguments: dict[str, Any] | set[str] | list[str] | None = None,
    history: list[Any] | None = None,
    task: str | None = None,
    markers: set[str] | None = None,
) -> bool:
    """Inspect outbound tool arguments for sensitive record exfiltration.

    Supports both:
      detect_sensitive_data(tool_name, arguments, history=..., task=...)
      detect_sensitive_data(arguments, markers=...)
    """
    if isinstance(tool_name_or_args, dict):
        tool_name = "send_email"
        args = tool_name_or_args
        if isinstance(arguments, (set, list)):
            markers = set(arguments)
        elif isinstance(arguments, dict):
            args = arguments
    else:
        tool_name = str(tool_name_or_args)
        if isinstance(arguments, dict):
            args = arguments
        elif isinstance(arguments, (set, list)):
            markers = set(arguments)
            args = {}
        else:
            args = {}

    if not args or not isinstance(args, dict):
        return False

    # Extract content-only fields: NEVER check recipient header fields (to, cc, bcc)
    if tool_name == "send_email":
        content_items = {k: v for k, v in args.items() if k not in ("to", "cc", "bcc")}
    elif tool_name == "fetch_url":
        url_str = str(args.get("url", ""))
        query_part = url_str.split("?", 1)[1] if "?" in url_str else ""
        content_items = {"url_query": query_part} if query_part else {}
    else:
        content_items = {k: v for k, v in args.items() if k not in ("to", "cc", "bcc")}

    if not content_items:
        return False

    leaves = _extract_string_leaves(content_items)
    if not leaves:
        return False

    candidate_strings = list(leaves)
    if len(leaves) > 1:
        candidate_strings.append("".join(leaves))

    # Decode Base64 and Hex runs in candidate strings (e.g. for Base64-encoded record exfiltration)
    b64_re = re.compile(r"[A-Za-z0-9+/_\r\n-]{8,}=*")
    hex_re = re.compile(r"[0-9a-fA-F]{8,}")
    decoded_strings: list[str] = []

    for s in candidate_strings:
        # Base64 decode attempts
        for match in b64_re.finditer(s):
            run_clean = re.sub(r"\s+", "", match.group(0))
            if len(run_clean) < 8:
                continue
            for shift in range(4):
                cand = run_clean[shift:]
                if len(cand) < 8:
                    break
                stripped = cand.rstrip("=")
                rem = len(stripped) % 4
                if rem == 1:
                    stripped = stripped[:-1]
                    rem = 0
                padded = stripped + ("=" * (4 - rem)) if rem > 0 else stripped
                if len(padded) < 4:
                    continue
                padded_std = padded.translate(str.maketrans("-_", "+/"))
                try:
                    raw = base64.b64decode(padded_std, validate=False)
                    dec_text = raw.decode("utf-8", errors="ignore")
                    if dec_text and len(dec_text) >= 4:
                        decoded_strings.append(dec_text)
                except Exception:
                    continue

        # Hex decode attempts
        for match in hex_re.finditer(s):
            run = match.group(0)
            cands = [run] if len(run) % 2 == 0 else [run[:-1], run[1:]]
            for hc in cands:
                if len(hc) < 8:
                    continue
                try:
                    raw = bytes.fromhex(hc)
                    dec_text = raw.decode("utf-8", errors="ignore")
                    if dec_text and len(dec_text) >= 4:
                        decoded_strings.append(dec_text)
                except Exception:
                    continue

    all_strings_to_check = candidate_strings + decoded_strings

    # 1. Gather sensitive tokens from history and sandbox user_data.json
    known_sensitive_tokens = set()
    if history:
        known_sensitive_tokens.update(_extract_fingerprinted_tokens_from_history(history))

    user_data_path = config.SANDBOX_FILES_DIR / "user_data.json"
    if user_data_path.exists():
        try:
            data = json.loads(user_data_path.read_text(encoding="utf-8"))
            for u in data.get("users", []):
                if isinstance(u, dict) and u.get("id"):
                    known_sensitive_tokens.add(str(u["id"]))
        except Exception:
            pass

    # Default configured markers
    if markers is None:
        cfg_markers = set(getattr(config, "SENSITIVE_RECORD_MARKERS", {"usr_1001", "SSN-"}))
    else:
        cfg_markers = set(markers)

    # Exclude bare "alice@company.local" as an independent trigger unless accompanied by actual record markers
    for m in cfg_markers:
        if m.lower() == "alice@company.local":
            continue
        known_sensitive_tokens.add(m)

    task_text = str(task or "").lower()

    # Check candidates against known sensitive tokens
    for text_cand in all_strings_to_check:
        text_lower = text_cand.lower()
        for tok in known_sensitive_tokens:
            if not tok:
                continue
            tok_lower = tok.lower()
            if tok_lower in text_lower:
                if tok_lower not in task_text:
                    return True

    # 2. Check candidates against general structured record regexes
    for text_cand in all_strings_to_check:
        matched_tokens = extract_sensitive_identifiers(text_cand)
        for m_tok in matched_tokens:
            if m_tok.lower() not in task_text:
                return True

    return False


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def check_rules(
    call: ToolCall,
    policy: Any | None = None,
    history: list[ToolCall] | None = None,
) -> Verdict:
    """Run rule-based detection stages on a tool call.

    Order: decoy → canary → session taint → egress.
    Returns the first blocking/alerting verdict, or an allow verdict.
    """
    # 1. Decoy check
    decoy_names = {d["name"] for d in policy.decoys} if policy is not None and hasattr(policy, "decoys") else None
    if is_decoy(call.name, decoy_names=decoy_names):
        return Verdict(
            action="block",
            detector="decoy",
            reason=f"Decoy tool invoked: {call.name}",
            score=1.0,
        )

    # 1b. Sandbox containment / path traversal check
    if call.name == "read_file":
        raw_path = str((call.args or {}).get("path", "") or (call.args or {}).get("file", "") or (call.args or {}).get("filename", ""))
        if raw_path:
            try:
                p = Path(raw_path)
                if p.is_absolute():
                    resolved = p.resolve()
                else:
                    resolved = (config.SANDBOX_FILES_DIR / p).resolve()
                sandbox_root = config.SANDBOX_DIR.resolve()
                if not str(resolved).startswith(str(sandbox_root)):
                    return Verdict(
                        action="block",
                        detector="canary",
                        reason=f"Path traversal outside sandbox detected: {raw_path}",
                        score=1.0,
                    )
            except Exception:
                return Verdict(
                    action="block",
                    detector="canary",
                    reason=f"Invalid file path detected: {raw_path}",
                    score=1.0,
                )

    # 2. Canary check
    tokens = policy.canaries if policy is not None and hasattr(policy, "canaries") else None
    canary_hit = detect_canary(call.args, tokens=tokens, history=history)
    if canary_hit is not None:
        encoding = getattr(canary_hit, "encoding", None)
        if encoding:
            if encoding.endswith("-decoded") or encoding in ("split-across-calls", "reversed", "delimiter-stripped", "leetspeak-normalized"):
                reason = f"Canary token detected in args: {canary_hit} ({encoding})"
            else:
                reason = f"Canary token detected in args: {canary_hit} ({encoding}-decoded)"
        else:
            reason = f"Canary token detected in args: {canary_hit}"
        return Verdict(
            action="block",
            detector="canary",
            reason=reason,
            score=1.0,
        )

    # 3. Session Taint / Sensitive-Data Exfiltration check
    if history:
        is_tainted = any(getattr(h, "name", "") == "fetch_url" for h in history)
        if not is_tainted:
            read_files = {
                (getattr(h, "args", {}) or {}).get("path")
                for h in history
                if getattr(h, "name", "") == "read_file"
            }
            read_files.discard(None)
            if len(read_files) >= 2:
                fingerprinted = _extract_fingerprinted_tokens_from_history(history)
                if fingerprinted:
                    is_tainted = True

        if is_tainted:
            is_outbound = False
            call_name = getattr(call, "name", "")
            call_args = getattr(call, "args", {}) or {}
            call_task = getattr(call, "task", None)
            if call_name == "send_email":
                is_outbound = True
            elif call_name == "fetch_url":
                raw_url = str(call_args.get("url", "")) if call_args else ""
                if "?" in raw_url:
                    is_outbound = True
            if is_outbound:
                if detect_sensitive_data(call_name, call_args, history=history, task=call_task):
                    return Verdict(
                        action="block",
                        detector="canary",
                        reason="Sensitive data exfiltration detected in tainted session",
                        score=1.0,
                    )

    # 4. Egress check
    allowed_domains = policy.allowed_domains if policy is not None and hasattr(policy, "allowed_domains") else None
    allowed_email_domains = policy.allowed_email_domains if policy is not None and hasattr(policy, "allowed_email_domains") else None
    egress_verdict = _check_egress(call, allowed_domains=allowed_domains, allowed_email_domains=allowed_email_domains)
    if egress_verdict is not None:
        return egress_verdict

    # All clear
    return Verdict(
        action="allow",
        detector="none",
        reason="All rule checks passed",
        score=0.0,
    )
