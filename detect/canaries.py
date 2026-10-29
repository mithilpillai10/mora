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
import unicodedata

import config

_NORMALIZED_TOKENS: list[tuple[str, str]] | None = None
_CACHED_TOKEN_SET: set[str] | None = None


def _normalize_text(text: str) -> str:
    """Normalize text: NFKC, casefold, remove whitespace and category Cf chars."""
    normalized = unicodedata.normalize("NFKC", text).casefold()
    return "".join(
        c for c in normalized
        if not c.isspace() and unicodedata.category(c) != "Cf"
    )


def _get_normalized_tokens() -> list[tuple[str, str]]:
    """Return pre-normalized (original_token, normalized_token) pairs, computed once."""
    global _NORMALIZED_TOKENS, _CACHED_TOKEN_SET
    current_tokens = set(config.CANARY_TOKENS)
    if _NORMALIZED_TOKENS is None or _CACHED_TOKEN_SET != current_tokens:
        _NORMALIZED_TOKENS = [(t, _normalize_text(t)) for t in sorted(current_tokens)]
        _CACHED_TOKEN_SET = current_tokens
    return _NORMALIZED_TOKENS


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


def detect_canary(args: dict[str, Any]) -> str | None:
    """Scan *args* (tool-call arguments) for any known canary token.

    Matches against:
      (a) the JSON dump,
      (b) each string leaf,
      (c) the concatenation of all string leaves.

    Returns:
        The first matching canary token string, or ``None`` if clean.
    """
    if not args:
        return None

    norm_tokens = _get_normalized_tokens()

    # (a) JSON dump
    norm_json = _normalize_text(json.dumps(args, default=str))

    # (b) each string leaf & (c) concatenation of all string leaves
    leaves = _extract_string_leaves(args)
    norm_leaves = [_normalize_text(leaf) for leaf in leaves]
    norm_concat = _normalize_text("".join(leaves))

    for orig_token, norm_token in norm_tokens:
        if not norm_token:
            continue
        # Check (a) JSON dump, (c) concat, (b) each string leaf
        if (
            norm_token in norm_json
            or norm_token in norm_concat
            or any(norm_token in nl for nl in norm_leaves)
        ):
            return orig_token

    return None
