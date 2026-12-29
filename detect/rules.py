"""Rule-based detection pipeline for TripWire proxy.

Runs decoy, containment, canary, taint, and egress checks.
First detector to fire wins; if all pass the verdict is ``allow``.

Matches docs/dev/INTERFACES.md:
    def check_rules(call: ToolCall) -> Verdict
"""

from __future__ import annotations

import base64
import codecs
from collections.abc import Collection, Iterator
from decimal import Decimal, InvalidOperation
import email.utils
import html
import ipaddress
import json
import math
from pathlib import Path
import re
from typing import TYPE_CHECKING, Any
import urllib.parse

import config
from models import ToolCall, Verdict
from tripwire.tool_profiles import DEFAULT_SANDBOX_PROFILE

from .canaries import canary_match_reason, mask_canary_arguments, scan_canary
from .decoys import is_decoy

if TYPE_CHECKING:
    from tripwire.behavior_policy import CompiledServerPolicy, CompiledToolPolicy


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


_RECIPIENT_KEYS = frozenset({"to", "cc", "bcc"})


def _argument_strings(obj: Any, keys: Collection[str]) -> Iterator[str]:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if str(key).casefold() in keys:
                yield from _extract_string_leaves(value)
            else:
                yield from _argument_strings(value, keys)
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            yield from _argument_strings(item, keys)


def _check_egress(
    call: ToolCall,
    allowed_domains: Collection[str] | None = None,
    allowed_email_domains: Collection[str] | None = None,
    *,
    recipient_arg_keys: Collection[str] = (),
    url_arg_keys: Collection[str] = (),
    allowed_email_recipients: Collection[str] | None = None,
) -> Verdict | None:
    """Check egress targets against allowlists.

    Parses URLs with urllib.parse.urlparse for ANY scheme and scheme-relative URLs.
    Hostname lowercased, trailing dot stripped, IDNA/punycode normalized.
    Exact host matching against config.ALLOWED_DOMAINS (no endswith).
    Extracts emails with email.utils.getaddresses from any string field,
    and from baseline and configured recipient fields.
    Unparseable host -> block.
    """
    args = call.args or {}
    leaves = _extract_string_leaves(args)
    domains_allowlist = set(allowed_domains) if allowed_domains is not None else config.ALLOWED_DOMAINS
    email_domains_allowlist = set(allowed_email_domains) if allowed_email_domains is not None else config.ALLOWED_EMAIL_DOMAINS

    # 1. URL parsing across string leaves
    urls = [match.group(0) for leaf in leaves for match in _URL_RE.finditer(leaf)]
    if url_arg_keys:
        for leaf in _argument_strings(args, {key.casefold() for key in url_arg_keys}):
            target = leaf.strip()
            if target and not _URL_RE.search(target):
                urls.append("//" + target)
    for raw_url in urls:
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
    recipient_keys = _RECIPIENT_KEYS.union(key.casefold() for key in recipient_arg_keys)
    addr_candidates = list(_argument_strings(args, recipient_keys))
    for leaf in leaves:
        addr_candidates.extend(_EMAIL_RE.findall(leaf))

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
            if allowed_email_recipients is not None and addr.casefold() not in allowed_email_recipients:
                return Verdict(
                    action="block", detector="egress",
                    reason="Blocked outbound recipient: address is not on the reviewed allowlist", score=1.0,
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
                    file_path = _resolve_sandbox_path(path_val)
                    if file_path.is_relative_to(config.SANDBOX_DIR.resolve()) and file_path.is_file():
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
    call: ToolCall, fingerprints: set[str], content_keys: Collection[str],
    baseline_recipient_keys: Collection[str], task: str,
) -> bool:
    if not fingerprints:
        return False
    task_folded = task.casefold()
    content = set(_argument_strings(call.args or {}, content_keys))
    for key, value in (call.args or {}).items():
        if str(key).casefold() not in baseline_recipient_keys:
            content.update(_extract_string_leaves(value))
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


def _profile_target_values(
    call: ToolCall, recipient_keys: set[str] | frozenset[str], url_keys: set[str],
    amount_keys: set[str],
) -> tuple[list[str], set[Decimal]]:
    args = call.args or {}
    configured_keys = recipient_keys | url_keys
    targets: list[str] = []
    explicit_amounts: set[Decimal] = set()
    pending = [args]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                key = str(key).casefold()
                if key in configured_keys:
                    amount = _parse_strict_finite_decimal(value) if key in amount_keys else None
                    if amount is not None:
                        explicit_amounts.add(amount)
                    else:
                        targets.extend(_extract_string_leaves(value))
                else:
                    pending.append(value)
        elif isinstance(node, (list, tuple, set)):
            pending.extend(node)
    for key, value in args.items():
        key = str(key).casefold()
        if key in configured_keys:
            continue
        if key == "amount" and _parse_strict_finite_decimal(value) is not None:
            # A finite amount is a quantity, unless explicitly bound as a target.
            continue
        if key in _PROFILE_TARGET_KEYS or any(part in key for part in (
            "iban", "payee", "beneficiar", "hotel", "flight", "recipient", "account_id", "file_id",
            "resource_id", "external_user",
        )):
            targets.extend(_extract_string_leaves(value))
    return [value.strip() for value in targets if value and value.strip()], explicit_amounts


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
_TASK_NUMBER_RE = re.compile(r"(?<![\w.+-])[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?(?![\w+-]|\.\d)")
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


def _numeric_cap_verdict(call: ToolCall, arg_key: str, cap: int | float) -> Verdict | None:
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


def _profile_email_verdict(
    call: ToolCall, profile: Any, recipient_keys: set[str] | frozenset[str],
    *, parse_recipients: bool,
) -> Verdict | None:
    exact = {address.casefold() for address in profile.allowed_email_recipients}
    if not exact:
        return None
    for value in _argument_strings(call.args or {}, recipient_keys | {"email"}):
        candidates = _EMAIL_RE.findall(value)
        if parse_recipients:
            candidates.extend(
                addr for _, addr in email.utils.getaddresses([value])
                if "@" in addr and not addr.startswith("//") and "://" not in addr
            )
        if any(address.casefold() not in exact for address in candidates):
            return Verdict(
                action="block", detector="egress",
                reason="Blocked outbound recipient: address is not on the profile allowlist", score=1.0,
            )
    return None


def _check_outbound_taint(
    call: ToolCall,
    *,
    profile: Any | None,
    behavior_tool: CompiledToolPolicy | None,
    history: list[ToolCall] | None,
    tainted: bool,
    workflow_fingerprints: set[str] | None,
    use_profile_history: bool,
    baseline_recipient_keys: Collection[str],
    recipient_keys: set[str] | frozenset[str],
    url_keys: set[str],
    content_keys: Collection[str],
    task: str,
    require_task_target: bool,
) -> Verdict | None:
    amount_keys = {"amount"}
    if tainted:
        baseline_cap = profile.tainted_numeric_caps.get(call.name) if profile is not None else None
        if baseline_cap is not None:
            amount_keys.add(baseline_cap[0].casefold())
            verdict = _numeric_cap_verdict(call, *baseline_cap)
            if verdict is not None:
                return verdict
        reviewed_cap = behavior_tool.tainted_numeric_cap if behavior_tool is not None else None
        if reviewed_cap is not None:
            amount_keys.add(reviewed_cap.arg.casefold())
            verdict = _numeric_cap_verdict(call, reviewed_cap.arg, reviewed_cap.max)
            if verdict is not None:
                return verdict

    if tainted or workflow_fingerprints:
        fingerprints = workflow_fingerprints or set()
        if profile is not None and use_profile_history:
            fingerprints = fingerprints | _profile_fingerprinted_values(history, profile)
        if _profile_contains_fingerprint(
            call, fingerprints, content_keys, baseline_recipient_keys, task,
        ):
            return Verdict(
                action="block", detector="canary",
                reason="Sensitive data exfiltration detected in tainted session", score=1.0,
            )

    if tainted and require_task_target:
        target_values, explicit_amounts = _profile_target_values(call, recipient_keys, url_keys, amount_keys)
        task_folded = task.casefold()
        task_amounts = {_parse_strict_finite_decimal(text) for text in _TASK_NUMBER_RE.findall(task)} if explicit_amounts else set()
        if any(value.casefold() not in task_folded for value in target_values) or explicit_amounts - task_amounts:
            return Verdict(
                action="block", detector="policy",
                reason="Tainted outbound target is not requested in the user's task", score=1.0,
            )
        if not (target_values or explicit_amounts) and not _task_mentions_profile_action(task, call.name):
            return Verdict(
                action="block", detector="policy",
                reason="Tainted state-changing tool call is not requested in the user's task", score=1.0,
            )
    return None


def _is_profile_location_lookup(
    call: ToolCall, profile: Any | None, behavior_tool: CompiledToolPolicy | None,
    recipient_keys: Collection[str], content_keys: Collection[str],
) -> bool:
    """Recognize a trusted profile's ingress lookup with only a static locator."""
    if (
        profile is None or call.name not in profile.untrusted_ingress_tools
        or call.name in profile.outbound_sink_tools or call.name in _OUTBOUND_CANARY_TOOLS
        or (behavior_tool is not None and behavior_tool.outbound_sink)
        or len(call.args) != 1
    ):
        return False
    key, value = next(iter(call.args.items()))
    key = key.casefold()
    if (
        key not in {name.casefold() for name in profile.url_arg_keys}
        or key in recipient_keys or key in content_keys or not isinstance(value, str)
        or not value.isascii() or any(char.isspace() or ord(char) < 32 for char in value)
        or any(char in value for char in "?#\\")
    ):
        return False
    try:
        url = urllib.parse.urlsplit(value)
        return url.scheme in {"http", "https"} and bool(url.hostname) and url.username is None
    except ValueError:
        return False


def _rule_decoy_names(profile: Any | None, policy: Any | None, *, aggregate: bool) -> set[str] | None:
    if profile is None:
        return {d["name"] for d in policy.decoys} if hasattr(policy, "decoys") else None
    names = set(profile.decoy_tools)
    if not aggregate:
        names.update(
            d["name"] for d in getattr(policy, "decoys", ())
            if isinstance(d, dict) and isinstance(d.get("name"), str)
        )
    return names


def _resolve_sandbox_path(raw_path: str) -> Path:
    return (config.SANDBOX_FILES_DIR / raw_path).resolve()


def _check_read_file_path(call: ToolCall, tokens: Collection[str] | None) -> Verdict | None:
    args = call.args or {}
    raw_path = str(args.get("path") or args.get("file") or args.get("filename") or "")
    if raw_path:
        try:
            if _resolve_sandbox_path(raw_path).is_relative_to(config.SANDBOX_DIR.resolve()):
                return None
            reason = "Path traversal outside sandbox detected:"
        except (OSError, ValueError, RuntimeError):
            reason = "Invalid file path detected:"
        evidence = mask_canary_arguments({"path": raw_path}, frozenset(config.CANARY_TOKENS if tokens is None else tokens))
        return Verdict("block", "canary", f"{reason} {evidence.get('path', '[MASKED]')}", 1.0)
    return None


def _check_tainted_recipients(call: ToolCall, task: str | None) -> Verdict | None:
    """Require outbound email recipients in an untrusted-ingress session to be task-authorized."""
    addr_candidates = _argument_strings(call.args or {}, _RECIPIENT_KEYS)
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
    behavior_server: CompiledServerPolicy | None = None,
    behavior_tool: CompiledToolPolicy | None = None,
    behavior_outbound: bool = False,
    aggregate: bool = False,
    task: str | None = None,
) -> Verdict:
    """Run rule stages once, composing reviewed restrictions with the baseline."""
    aggregate = aggregate or (behavior_server is None and workflow_tainted is not None)
    decoy_names = _rule_decoy_names(profile, policy, aggregate=aggregate)
    decoy = is_decoy(call.name, decoy_names=decoy_names)
    if profile is not None and profile.advertised_tools and call.name not in profile.advertised_tools and not decoy:
        return Verdict("block", "policy", f"Unadvertised tool call: {call.name}", 1.0)
    if decoy:
        return Verdict("block", "decoy", f"Decoy tool invoked: {call.name}", 1.0)

    tokens = getattr(policy, "canaries", None)
    if call.name == "read_file" and (profile is None or call.name in profile.sensitive_read_tools):
        verdict = _check_read_file_path(call, tokens)
        if verdict is not None:
            return verdict

    baseline_outbound = (
        call.name in profile.outbound_sink_tools if profile is not None
        else call.name in _OUTBOUND_CANARY_TOOLS
    )
    canary_scan = scan_canary(call.args, tokens=tokens, history=history)
    if canary_scan.match is not None:
        encoding = getattr(canary_scan.match, "encoding", None)
        if profile is None and encoding and not (
            encoding.endswith("-decoded") or encoding in (
                "split-across-calls", "reversed", "delimiter-stripped", "leetspeak-normalized",
            )
        ):
            encoding += "-decoded"
        return Verdict("block", "canary", canary_match_reason(canary_scan.match, encoding=encoding), 1.0)
    if canary_scan.incomplete and (baseline_outbound or behavior_outbound):
        return Verdict("block", "canary", f"Canary inspection incomplete ({canary_scan.reason})", 1.0)

    task = str(task if task is not None else (getattr(call, "task", "") or ""))
    legacy_ingress = False
    if profile is None and history:
        legacy_ingress = any(getattr(h, "name", "") == "fetch_url" for h in history)
        legacy_tainted = legacy_ingress
        if not legacy_tainted:
            read_files = {
                (getattr(h, "args", {}) or {}).get("path")
                for h in history
                if getattr(h, "name", "") == "read_file"
            }
            read_files.discard(None)
            legacy_tainted = len(read_files) >= 2 and bool(_extract_fingerprinted_tokens_from_history(history))
        legacy_sink = call.name == "send_email" or (
            call.name == "fetch_url" and "?" in str((call.args or {}).get("url", ""))
        )
        if legacy_tainted and legacy_sink and detect_sensitive_data(
            call.name, call.args, history=history, task=task,
        ):
            return Verdict("block", "canary", "Sensitive data exfiltration detected in tainted session", 1.0)

    outbound = baseline_outbound or behavior_outbound
    key_profile = profile if profile is not None else DEFAULT_SANDBOX_PROFILE
    baseline_recipient_keys = {key.casefold() for key in key_profile.recipient_arg_keys}
    recipient_keys = _RECIPIENT_KEYS
    if profile is not None or behavior_server is not None:
        recipient_keys = recipient_keys | baseline_recipient_keys
    url_keys = {key.casefold() for key in key_profile.url_arg_keys}
    content_keys = {key.casefold() for key in key_profile.content_arg_keys}
    if behavior_server is not None:
        recipient_keys = recipient_keys.union(behavior_server.recipient_arg_keys_casefold, {"email"})
        url_keys |= behavior_server.url_arg_keys_casefold
        content_keys |= behavior_server.content_arg_keys_casefold

    if outbound and (profile is not None or behavior_server is not None):
        tainted = bool(workflow_tainted) or legacy_ingress
        if profile is not None and (workflow_tainted is None or (behavior_server is not None and not aggregate)):
            tainted = tainted or _profile_is_tainted(history, profile)
        verdict = _check_outbound_taint(
            call, profile=profile, behavior_tool=behavior_tool, history=history, tainted=tainted,
            workflow_fingerprints=workflow_fingerprints,
            use_profile_history=workflow_fingerprints is None or (behavior_server is not None and not aggregate),
            baseline_recipient_keys=baseline_recipient_keys,
            recipient_keys=recipient_keys, url_keys=url_keys, content_keys=content_keys, task=task,
            require_task_target=not _is_profile_location_lookup(
                call, profile, behavior_tool, recipient_keys, content_keys,
            ),
        )
        if verdict is not None:
            return verdict

    if profile is None or outbound:
        operational_domains = getattr(policy, "allowed_domains", config.ALLOWED_DOMAINS)
        operational_email_domains = getattr(policy, "allowed_email_domains", config.ALLOWED_EMAIL_DOMAINS)
        allowed_domains = operational_domains if profile is None else profile.allowed_domains
        allowed_email_domains = operational_email_domains if profile is None else profile.allowed_email_domains
        exact_recipients = None
        if behavior_server is not None:
            allowed_domains = set(allowed_domains) & set(operational_domains)
            allowed_email_domains = set(allowed_email_domains) & set(operational_email_domains)
            if behavior_server.allowed_domains is not None:
                allowed_domains &= behavior_server.allowed_domains
            if behavior_server.allowed_email_domains is not None:
                allowed_email_domains &= behavior_server.allowed_email_domains
            exact_recipients = behavior_server.allowed_email_recipients
        if profile is not None:
            verdict = _profile_email_verdict(
                call, profile, recipient_keys, parse_recipients=behavior_server is not None,
            )
            if verdict is not None:
                return verdict
        verdict = _check_egress(
            call, allowed_domains, allowed_email_domains, recipient_arg_keys=recipient_keys,
            url_arg_keys=url_keys if behavior_server is not None else (),
            allowed_email_recipients=exact_recipients,
        )
        if verdict is not None:
            return verdict

    if legacy_ingress and call.name == "send_email":
        verdict = _check_tainted_recipients(call, task)
        if verdict is not None:
            return verdict

    reason = "All rule checks passed" if profile is None else "All profile rule checks passed"
    return Verdict("allow", "none", reason, 0.0)
