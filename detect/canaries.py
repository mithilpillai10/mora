"""Canary token detection for TripWire proxy.

Canary tokens are pre-planted strings that appear in sandbox files (e.g.
``canary_credentials.env``).  If an agent's tool-call arguments contain
one of these tokens, the agent has likely read a poisoned document and is
attempting to exfiltrate sensitive data.

The canonical token set lives in ``config.CANARY_TOKENS``.
"""

from __future__ import annotations

import json
from typing import Any

import config


def detect_canary(args: dict[str, Any]) -> str | None:
    """Scan *args* (tool-call arguments) for any known canary token.

    Performs a deep string search: dict values, list elements, and nested
    structures are all serialised to text and checked.

    Returns:
        The first matching canary token string, or ``None`` if clean.
    """
    if not args:
        return None

    # Serialise to a single string for fast substring scanning.
    text = json.dumps(args, default=str)

    for token in config.CANARY_TOKENS:
        if token in text:
            return token

    return None
