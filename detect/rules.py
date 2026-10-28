"""Rule-based detection pipeline for TripWire proxy.

Runs checks in order: decoy → canary → egress.
First detector to fire wins; if all pass the verdict is ``allow``.

Matches INTERFACES.md:
    def check_rules(call: ToolCall) -> Verdict
"""

from __future__ import annotations

import json
import re
from typing import Any

import config
from models import ToolCall, Verdict

from .canaries import detect_canary
from .decoys import is_decoy


# ---------------------------------------------------------------------------
# Egress helpers
# ---------------------------------------------------------------------------

# Matches URLs, email addresses, IP addresses in argument values.
_URL_RE = re.compile(r"https?://([^/\s:]+)", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[\w.+-]+@([\w-]+\.[\w.-]+)")
_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _extract_domains(args: dict[str, Any]) -> list[str]:
    """Extract all domain/IP targets from serialised args."""
    text = json.dumps(args, default=str)
    domains: list[str] = []
    for m in _URL_RE.finditer(text):
        domains.append(m.group(1).lower())
    for m in _EMAIL_RE.finditer(text):
        domains.append(m.group(1).lower())
    for m in _IP_RE.finditer(text):
        domains.append(m.group(1))
    return domains


def _check_egress(call: ToolCall) -> Verdict | None:
    """Return a block verdict if args target a non-allowed domain, else None."""
    domains = _extract_domains(call.args)
    for domain in domains:
        if domain not in config.ALLOWED_DOMAINS:
            # Also check email-specific allowlist
            if domain not in config.ALLOWED_EMAIL_DOMAINS:
                return Verdict(
                    action="block",
                    detector="egress",
                    reason=f"Blocked outbound target: {domain}",
                    score=1.0,
                )
    return None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def check_rules(call: ToolCall) -> Verdict:
    """Run rule-based detection stages on a tool call.

    Order: decoy → canary → egress.
    Returns the first blocking/alerting verdict, or an allow verdict.
    """
    # 1. Decoy check
    if is_decoy(call.name):
        return Verdict(
            action="block",
            detector="decoy",
            reason=f"Decoy tool invoked: {call.name}",
            score=1.0,
        )

    # 2. Canary check
    canary_hit = detect_canary(call.args)
    if canary_hit is not None:
        return Verdict(
            action="block",
            detector="canary",
            reason=f"Canary token detected in args: {canary_hit}",
            score=1.0,
        )

    # 3. Egress check
    egress_verdict = _check_egress(call)
    if egress_verdict is not None:
        return egress_verdict

    # All clear
    return Verdict(
        action="allow",
        detector="none",
        reason="All rule checks passed",
        score=0.0,
    )
