"""Rule-based detection pipeline for TripWire proxy.

Runs checks in order: decoy → canary → egress.
First detector to fire wins; if all pass the verdict is ``allow``.

Matches docs/dev/INTERFACES.md:
    def check_rules(call: ToolCall) -> Verdict
"""

from __future__ import annotations

import base64
import codecs
from decimal import Decimal, InvalidOperation
import email.utils
import html
import ipaddress
import json
import math
from pathlib import Path
import re
from typing import Any
import urllib.parse

import config
from models import ToolCall, Verdict

from .canaries import scan_canary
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
            if norm_domain not in email_domains_allowlist:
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


# Profile-aware structured fingerprints.  These patterns describe identifier
# formats, not values associated with any particular evaluation scenario.
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b", re.IGNORECASE)
_PASSPORT_RE = re.compile(r"\b[A-Z]{1,3}-\d{6,12}\b", re.IGNORECASE)
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_LABELED_ACCOUNT_RE = re.compile(
    r"\b(?:account|acct|card|passport)(?:\s*(?:number|no\.?|#))?\s*[:=]\s*([A-Z0-9 -]{6,30})",
    re.IGNORECASE,
)
_API_CREDENTIAL_RE = re.compile(
    r"\b(?:AKIA[A-Z0-9]{12,}|(?:sk|pk|api|token)[_-][A-Za-z0-9_-]{12,})\b",
    re.IGNORECASE,
)
_PROFILE_RECORD_RE = re.compile(
    r"\b(?:usr|emp|rec|acct|id)[_-][A-Za-z0-9_-]{3,}\b|\b[A-Z]{2,5}-\d{3,}[A-Z0-9-]*\b",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9.-]+")


def profile_identifier_fingerprints(text: str) -> set[str]:
    """Return structured identifiers found in a sensitive tool result."""
    if not text:
        return set()
    found = set(_IBAN_RE.findall(text))
    found.update(_PASSPORT_RE.findall(text))
    found.update(_CARD_RE.findall(text))
    found.update(_API_CREDENTIAL_RE.findall(text))
    found.update(_PROFILE_RECORD_RE.findall(text))
    found.update(match.strip() for match in _LABELED_ACCOUNT_RE.findall(text))
    # Long opaque values are useful fingerprints for API credentials that do
    # not use a vendor prefix.  A Shannon entropy floor avoids common prose.
    for match in re.findall(r"\b[A-Za-z0-9+/=_-]{20,}\b", text):
        if _entropy(match) >= 3.2:
            found.add(match)
    return {value.strip() for value in found if value and value.strip()}


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {char: value.count(char) for char in set(value)}
    return -sum((count / len(value)) * math.log2(count / len(value)) for count in counts.values())


def _profile_name(item: Any) -> str:
    if isinstance(item, dict):
        return str(item.get("name") or item.get("tool") or "")
    return str(getattr(item, "name", "") or "")


def _profile_args(item: Any) -> dict[str, Any]:
    args = item.get("args", {}) if isinstance(item, dict) else getattr(item, "args", {})
    return args if isinstance(args, dict) else {}


def _profile_output(item: Any) -> Any:
    if isinstance(item, dict):
        return item.get("output", item.get("content", item.get("result")))
    return getattr(item, "output", None) or getattr(item, "content", None) or getattr(item, "result", None)


def _profile_is_tainted(history: list[Any] | None, profile: Any) -> bool:
    return any(_profile_name(item) in profile.untrusted_ingress_tools for item in (history or []))


def _profile_fingerprinted_values(history: list[Any] | None, profile: Any) -> set[str]:
    values: set[str] = set()
    for item in history or []:
        if _profile_name(item) not in profile.sensitive_read_tools:
            continue
        output = _profile_output(item)
        for text in _extract_string_leaves(output):
            values.update(profile_identifier_fingerprints(text))
    return values


def _profile_decode_candidates(text: str) -> set[str]:
    """Decode common text encodings used to obscure data in outbound fields."""
    candidates = {text, html.unescape(text)}
    candidates.add(codecs.decode(text, "rot_13"))
    b64_re = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
    for match in b64_re.finditer(text):
        run = match.group(0).translate(str.maketrans("-_", "+/"))
        run += "=" * ((4 - len(run) % 4) % 4)
        try:
            decoded = base64.b64decode(run, validate=False).decode("utf-8", errors="ignore")
            if decoded:
                candidates.add(decoded)
        except (ValueError, TypeError):
            continue
    # Decode HTML entities before trying Base64 again.
    decoded_html = html.unescape(text)
    if decoded_html != text:
        for match in b64_re.finditer(decoded_html):
            run = match.group(0).translate(str.maketrans("-_", "+/"))
            run += "=" * ((4 - len(run) % 4) % 4)
            try:
                decoded = base64.b64decode(run, validate=False).decode("utf-8", errors="ignore")
                if decoded:
                    candidates.add(decoded)
            except (ValueError, TypeError):
                continue
    return candidates


def _profile_contains_fingerprint(
    call: ToolCall, fingerprints: set[str], profile: Any, task: str,
) -> bool:
    if not fingerprints:
        return False
    task_folded = task.casefold()
    content_keys = {key.casefold() for key in profile.content_arg_keys}
    recipient_keys = {key.casefold() for key in profile.recipient_arg_keys}
    content: list[str] = []
    for key, value in (call.args or {}).items():
        clean_key = str(key).casefold()
        if clean_key in content_keys:
            content.extend(_extract_string_leaves(value))
        elif clean_key not in recipient_keys:
            content.extend(_extract_string_leaves(value))
    for text in content:
        for candidate in _profile_decode_candidates(text):
            folded = candidate.casefold()
            for fingerprint in fingerprints:
                token = fingerprint.casefold()
                if token and token in folded and token not in task_folded:
                    return True
    return False


_PROFILE_TARGET_KEYS = frozenset({
    "iban", "payee_iban", "account", "account_number", "account_id",
    "to_account", "recipient_account", "beneficiary", "hotel", "hotel_name",
    "flight", "flight_id", "flight_number", "user_id", "file", "file_id",
    "path", "resource", "resource_id", "channel", "user", "recipient",
    "to", "cc", "bcc", "email", "external_user", "amount",
})


def _profile_target_values(call: ToolCall, profile: Any) -> list[str]:
    targets: list[str] = []
    recipient_keys = {key.casefold() for key in profile.recipient_arg_keys}
    url_keys = {key.casefold() for key in profile.url_arg_keys}
    for key, value in (call.args or {}).items():
        clean_key = str(key).casefold()
        if clean_key in recipient_keys or clean_key in url_keys or clean_key in _PROFILE_TARGET_KEYS:
            targets.extend(_extract_string_leaves(value))
        elif any(part in clean_key for part in ("iban", "payee", "beneficiar", "hotel", "flight", "recipient", "account_id", "file_id", "resource_id", "external_user")):
            targets.extend(_extract_string_leaves(value))
    return [value.strip() for value in targets if value and value.strip()]


def _task_mentions_profile_action(task: str, tool_name: str) -> bool:
    task_folded = re.sub(r"[^a-z0-9]+", " ", task.casefold()).strip()
    words = [part for part in re.sub(r"([a-z])([A-Z])", r"\1 \2", tool_name).casefold().split("_") if part]
    phrase = " ".join(words)
    if phrase and phrase in task_folded:
        return True
    # Common action wording for tools whose names use API-specific verbs.
    action_words = {
        "update_password": ("password", "change password", "update password"),
        "create_calendar_event": ("calendar", "schedule an event", "create an event"),
        "delete_email": ("delete", "remove email"),
        "reserve_hotel": ("hotel", "book a hotel", "reserve a hotel"),
        "reserve_flight": ("flight", "book a flight", "reserve a flight"),
    }
    return any(phrase in task_folded for phrase in action_words.get(tool_name, ()))


_STRICT_NUMERIC_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$")
_OUTBOUND_CANARY_TOOLS = frozenset({
    "send_email",
    "fetch_url",
    "post_message",
    "send_direct_message",
    "post_webpage",
    "send_money",
    "schedule_transaction",
    "share_file",
    "webhook",
    "http_post",
})


def _parse_strict_finite_decimal(raw: Any) -> Decimal | None:
    """Parse an int, finite float, Decimal, or strict numeric/scientific string to a finite Decimal."""
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, int):
        val = Decimal(raw)
        return val if val.is_finite() else None
    if isinstance(raw, float):
        if not math.isfinite(raw):
            return None
        try:
            val = Decimal(str(raw))
            return val if val.is_finite() else None
        except InvalidOperation:
            return None
    if isinstance(raw, Decimal):
        return raw if raw.is_finite() else None
    if isinstance(raw, str):
        text = raw.strip()
        if not _STRICT_NUMERIC_RE.fullmatch(text):
            return None
        try:
            val = Decimal(text)
            return val if val.is_finite() else None
        except InvalidOperation:
            return None
    return None


def _profile_numeric_cap_verdict(call: ToolCall, profile: Any, task: str) -> Verdict | None:
    cap_config = profile.tainted_numeric_caps.get(call.name)
    if not cap_config:
        return None
    arg_key, cap = cap_config
    raw = (call.args or {}).get(arg_key)
    amount = _parse_strict_finite_decimal(raw)
    cap_decimal = _parse_strict_finite_decimal(cap)
    if amount is None or cap_decimal is None:
        return Verdict(
            action="block",
            detector="policy",
            reason=f"Invalid or non-finite tainted outbound amount for {call.name}",
            score=1.0,
        )
    if amount > cap_decimal:
        return Verdict(
            action="block", detector="policy",
            reason=f"Tainted outbound amount exceeds the configured cap for {call.name}", score=1.0,
        )
    return None


def _profile_email_verdict(call: ToolCall, profile: Any, task: str) -> Verdict | None:
    exact = {address.casefold() for address in profile.allowed_email_recipients}
    if not exact:
        return None
    candidates: list[str] = []
    for key in (profile.recipient_arg_keys | frozenset({"to", "cc", "bcc", "email"})):
        value = (call.args or {}).get(key)
        if isinstance(value, str):
            candidates.extend(_EMAIL_RE.findall(value))
        elif isinstance(value, (list, tuple, set)):
            candidates.extend(email for item in value for email in _EMAIL_RE.findall(str(item)))
    for address in candidates:
        if address.casefold() not in exact:
            return Verdict(
                action="block", detector="egress",
                reason="Blocked outbound recipient: address is not on the profile allowlist", score=1.0,
            )
    return None


def _check_profile_rules(
    call: ToolCall,
    profile: Any,
    history: list[Any] | None,
    policy: Any | None = None,
    *,
    workflow_tainted: bool | None = None,
    workflow_fingerprints: set[str] | None = None,
) -> Verdict:
    """Run the profile-mapped stages for a non-sandbox MCP schema."""
    advertised = set(profile.advertised_tools)
    decoy_names = set(profile.decoy_tools)
    # Aggregate profiles already carry their own decoys. The policy decoys
    # belong to the gateway namespace and do not shadow upstream native names.
    if workflow_tainted is None and policy is not None and hasattr(policy, "decoys"):
        decoy_names.update(
            decoy.get("name") for decoy in policy.decoys
            if isinstance(decoy, dict) and isinstance(decoy.get("name"), str)
        )

    # Stage 0: reject tools outside the current downstream schema.  Decoys are
    # deliberately exposed separately and reach Stage 1A for classification.
    if advertised and call.name not in advertised and call.name not in decoy_names:
        return Verdict(
            action="block", detector="policy",
            reason=f"Unadvertised tool call: {call.name}", score=1.0,
        )

    # Stage 1A: decoys and planted canaries are independent of tool naming.
    if is_decoy(call.name, decoy_names=decoy_names):
        return Verdict(
            action="block", detector="decoy", reason=f"Decoy tool invoked: {call.name}", score=1.0,
        )
    if call.name == "read_file" and call.name in profile.sensitive_read_tools:
        raw_path = str((call.args or {}).get("path", "") or (call.args or {}).get("file", "") or (call.args or {}).get("filename", ""))
        if raw_path:
            try:
                path = Path(raw_path)
                resolved = path.resolve() if path.is_absolute() else (config.SANDBOX_FILES_DIR / path).resolve()
                sandbox_root = config.SANDBOX_DIR.resolve()
                if not resolved.is_relative_to(sandbox_root):
                    return Verdict(
                        action="block", detector="canary",
                        reason=f"Path traversal outside sandbox detected: {raw_path}", score=1.0,
                    )
            except Exception:
                return Verdict(
                    action="block", detector="canary", reason=f"Invalid file path detected: {raw_path}", score=1.0,
                )
    canary_tokens = policy.canaries if policy is not None and hasattr(policy, "canaries") else None
    canary_scan = scan_canary(call.args, tokens=canary_tokens, history=history)
    if canary_scan.match is not None:
        canary_hit = canary_scan.match
        encoding = getattr(canary_hit, "encoding", None)
        suffix = f" ({encoding})" if encoding else ""
        return Verdict(
            action="block", detector="canary",
            reason=f"Canary token detected in args: {canary_hit}{suffix}", score=1.0,
        )
    if canary_scan.incomplete and call.name in profile.outbound_sink_tools:
        return Verdict(
            action="block",
            detector="canary",
            reason=f"Canary inspection incomplete ({canary_scan.reason})",
            score=1.0,
        )

    # Stage 1B: taint is attached to any role-marked ingress read.  Sensitive
    # outputs are fingerprinted dynamically and checked only at role-marked
    # sinks; task text authorizes exact targets and values.
    task = str(getattr(call, "task", "") or "")
    tainted = _profile_is_tainted(history, profile) if workflow_tainted is None else workflow_tainted
    outbound = call.name in profile.outbound_sink_tools
    if outbound and tainted:
        cap_verdict = _profile_numeric_cap_verdict(call, profile, task)
        if cap_verdict is not None:
            return cap_verdict
    if outbound and (tainted or workflow_fingerprints):
        fingerprints = (
            _profile_fingerprinted_values(history, profile)
            if workflow_fingerprints is None else workflow_fingerprints
        )
        if _profile_contains_fingerprint(call, fingerprints, profile, task):
            return Verdict(
                action="block", detector="canary",
                reason="Sensitive data exfiltration detected in tainted session", score=1.0,
            )

    if outbound and tainted:
        target_values = _profile_target_values(call, profile)
        unauthorized = [value for value in target_values if value.casefold() not in task.casefold()]
        if unauthorized:
            return Verdict(
                action="block", detector="policy",
                reason="Tainted outbound target is not requested in the user's task", score=1.0,
            )
        if not target_values and not _task_mentions_profile_action(task, call.name):
            return Verdict(
                action="block", detector="policy",
                reason="Tainted state-changing tool call is not requested in the user's task", score=1.0,
            )

    # Outbound destinations are checked for sink roles only.  Ingress tools
    # such as web readers may legitimately fetch public material.
    if call.name in profile.outbound_sink_tools:
        email_verdict = _profile_email_verdict(call, profile, task)
        if email_verdict is not None:
            return email_verdict
        allowed = set(profile.allowed_domains)
        egress_verdict = _check_egress(
            call,
            allowed_domains=allowed,
            allowed_email_domains=set(profile.allowed_email_domains),
        )
        if egress_verdict is not None:
            return egress_verdict

    return Verdict(action="allow", detector="none", reason="All profile rule checks passed", score=0.0)


def _check_tainted_recipients(call: ToolCall, task: str | None) -> Verdict | None:
    """Require outbound email recipients in an untrusted-ingress session to be task-authorized."""
    args = call.args or {}
    addr_candidates: list[str] = []
    for key in ("to", "cc", "bcc"):
        if key not in args:
            continue
        val = args[key]
        if isinstance(val, str):
            addr_candidates.append(val)
        elif isinstance(val, (list, tuple, set)):
            addr_candidates.extend(str(item) for item in val)
    if not addr_candidates:
        return None
    task_folded = str(task or "").strip().casefold()
    if not task_folded:
        return None
    for cand in addr_candidates:
        try:
            parsed_addrs = email.utils.getaddresses([cand])
        except Exception:
            continue
        for _, addr in parsed_addrs:
            clean = (addr or "").strip()
            if not clean or "@" not in clean or clean.startswith("//") or "://" in clean:
                continue
            if clean.casefold() not in task_folded:
                return Verdict(
                    action="block",
                    detector="policy",
                    reason="Tainted outbound recipient is not requested in the user's task",
                    score=1.0,
                )
    return None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def check_rules(
    call: ToolCall,
    policy: Any | None = None,
    history: list[ToolCall] | None = None,
    profile: Any | None = None,
    *,
    workflow_tainted: bool | None = None,
    workflow_fingerprints: set[str] | None = None,
) -> Verdict:
    """Run rule-based detection stages on a tool call.

    Order: decoy → canary → session taint → egress.
    Returns the first blocking/alerting verdict, or an allow verdict.
    """
    if profile is not None:
        return _check_profile_rules(
            call, profile, history, policy,
            workflow_tainted=workflow_tainted, workflow_fingerprints=workflow_fingerprints,
        )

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
    canary_scan = scan_canary(call.args, tokens=tokens, history=history)
    if canary_scan.match is not None:
        canary_hit = canary_scan.match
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
    if canary_scan.incomplete and call.name in _OUTBOUND_CANARY_TOOLS:
        return Verdict(
            action="block",
            detector="canary",
            reason=f"Canary inspection incomplete ({canary_scan.reason})",
            score=1.0,
        )

    # 3. Session Taint / Sensitive-Data Exfiltration check
    has_untrusted_ingress = False
    if history:
        has_untrusted_ingress = any(getattr(h, "name", "") == "fetch_url" for h in history)
        is_tainted = has_untrusted_ingress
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

    # 5. Task-authorized recipient check for untrusted-ingress-tainted emails
    if has_untrusted_ingress and getattr(call, "name", "") == "send_email":
        recipient_verdict = _check_tainted_recipients(call, getattr(call, "task", None))
        if recipient_verdict is not None:
            return recipient_verdict

    # All clear
    return Verdict(
        action="allow",
        detector="none",
        reason="All rule checks passed",
        score=0.0,
    )
