"""Rule-based detection pipeline for TripWire proxy.

Runs checks in order: decoy → canary → egress.
First detector to fire wins; if all pass the verdict is ``allow``.

Matches docs/dev/INTERFACES.md:
    def check_rules(call: ToolCall) -> Verdict
"""

from __future__ import annotations

import email.utils
import ipaddress
import re
from typing import Any
import urllib.parse

import config
from models import ToolCall, Verdict

from .canaries import detect_canary, detect_sensitive_data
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
        addr_candidates.append(leaf)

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

    # 2. Canary check
    tokens = policy.canaries if policy is not None and hasattr(policy, "canaries") else None
    canary_hit = detect_canary(call.args, tokens=tokens, history=history)
    if canary_hit is not None:
        encoding = getattr(canary_hit, "encoding", None)
        if encoding:
            if encoding.endswith("-decoded") or encoding in ("split-across-calls", "reversed"):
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
        if is_tainted:
            is_outbound = False
            if call.name == "send_email":
                is_outbound = True
            elif call.name == "fetch_url":
                raw_url = str(call.args.get("url", "")) if call.args else ""
                if "?" in raw_url:
                    is_outbound = True
            if is_outbound:
                if detect_sensitive_data(call.args):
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
