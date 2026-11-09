"""Canary token detection for TripWire proxy.

Canary tokens are pre-planted strings that appear in sandbox files (e.g.
``canary_credentials.env``). If an agent's tool-call arguments contain
one of these tokens, the agent has likely read a poisoned document and is
attempting to exfiltrate sensitive data.

The canonical token set lives in ``config.CANARY_TOKENS``.
"""

from __future__ import annotations

import base64
import itertools
import json
import re
from typing import Any
import unicodedata
import urllib.parse

import config


class CanaryMatch(str):
    """A canary match result that acts as a string with an optional encoding attribute."""

    encoding: str | None

    def __new__(cls, token: str, encoding: str | None = None) -> CanaryMatch:
        instance = super().__new__(cls, token)
        instance.encoding = encoding
        return instance


_NORMALIZED_TOKENS: list[tuple[str, str]] | None = None
_CACHED_TOKEN_SET: set[str] | None = None
_CACHED_B64_RE: re.Pattern[str] | None = None
_CACHED_HEX_RE: re.Pattern[str] | None = None
_CACHED_MIN_B64_LEN: int = 16
_CACHED_MIN_HEX_LEN: int = 40


def _normalize_text(text: str) -> str:
    """Normalize text: NFKC, casefold, remove whitespace and category Cf chars."""
    normalized = unicodedata.normalize("NFKC", text).casefold()
    return "".join(
        c for c in normalized
        if not c.isspace() and unicodedata.category(c) != "Cf"
    )


def _build_token_data(token_set: set[str]) -> tuple[list[tuple[str, str]], re.Pattern[str], re.Pattern[str], int, int]:
    """Compute pre-normalized tokens, regexes, and min lengths for a token set."""
    norm_tokens = [(t, _normalize_text(t)) for t in sorted(token_set)]
    min_token_len = min(len(t) for t in token_set) if token_set else 16
    min_b64 = max(8, min(16, (min_token_len * 4) // 3))
    min_hex = 2 * min_token_len
    b64_re = re.compile(r"[A-Za-z0-9+/_\r\n-]{" + str(min_b64) + r",}=*")
    hex_re = re.compile(r"[0-9a-fA-F]{" + str(min_hex) + r",}")
    return norm_tokens, b64_re, hex_re, min_b64, min_hex


def _get_token_data() -> tuple[list[tuple[str, str]], re.Pattern[str], re.Pattern[str], int, int]:
    """Return pre-normalized tokens, regexes, and min lengths, recomputed when config changes."""
    global _NORMALIZED_TOKENS, _CACHED_TOKEN_SET, _CACHED_B64_RE, _CACHED_HEX_RE, _CACHED_MIN_B64_LEN, _CACHED_MIN_HEX_LEN
    current_tokens = set(config.CANARY_TOKENS)
    if _NORMALIZED_TOKENS is None or _CACHED_TOKEN_SET != current_tokens:
        _NORMALIZED_TOKENS, _CACHED_B64_RE, _CACHED_HEX_RE, _CACHED_MIN_B64_LEN, _CACHED_MIN_HEX_LEN = _build_token_data(current_tokens)
        _CACHED_TOKEN_SET = current_tokens
    return _NORMALIZED_TOKENS, _CACHED_B64_RE, _CACHED_HEX_RE, _CACHED_MIN_B64_LEN, _CACHED_MIN_HEX_LEN


def _get_normalized_tokens() -> list[tuple[str, str]]:
    """Return pre-normalized (original_token, normalized_token) pairs, computed once."""
    tokens, _, _, _, _ = _get_token_data()
    return tokens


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


def _match_candidate(text: str, norm_tokens: list[tuple[str, str]] | None = None) -> str | None:
    """Run the normalized canary match against a single text candidate."""
    norm_text = _normalize_text(text)
    if not norm_text:
        return None
    token_pairs = norm_tokens if norm_tokens is not None else _get_normalized_tokens()
    for orig_token, norm_token in token_pairs:
        if norm_token and norm_token in norm_text:
            return orig_token
    return None


def _format_encoding(chain: list[str]) -> str:
    """Format an encoding chain into a descriptive name."""
    if not chain:
        return ""
    if chain == ["base64", "base64"]:
        return "double-base64"
    if chain == ["base64", "base64", "base64"]:
        return "triple-base64"
    return "-".join(chain)


MAX_BYTES_SCANNED = 65536  # 64 KB per call limit
MAX_RUNS_PER_STRING = 200
MAX_TOTAL_DECODES = 300
MAX_DEPTH = 3


def _decode_and_match(
    leaves: list[str],
    b64_re: re.Pattern[str],
    hex_re: re.Pattern[str],
    min_b64_len: int,
    min_hex_len: int,
    norm_tokens: list[tuple[str, str]] | None = None,
) -> CanaryMatch | None:
    """Build candidate decodings via BFS and match canaries."""
    total_scanned = 0
    root_strings: list[str] = []

    for leaf in leaves:
        if total_scanned >= MAX_BYTES_SCANNED:
            break
        remaining = MAX_BYTES_SCANNED - total_scanned
        if len(leaf) > remaining:
            root_strings.append(leaf[:remaining])
            total_scanned += remaining
            break
        else:
            root_strings.append(leaf)
            total_scanned += len(leaf)

    if len(leaves) > 1 and total_scanned < MAX_BYTES_SCANNED:
        remaining = MAX_BYTES_SCANNED - total_scanned
        concat = "".join(leaves)[:remaining]
        root_strings.append(concat)
        total_scanned += len(concat)

    queue: list[tuple[str, list[str]]] = [(s, []) for s in root_strings]
    seen: set[str] = set(root_strings)
    decodes_count = 0

    while queue:
        curr, chain = queue.pop(0)
        depth = len(chain)
        if depth >= MAX_DEPTH:
            continue

        # 1. Percent-decoding (repeated up to 3 times)
        if "%" in curr:
            p_curr = curr
            for _ in range(3):
                if "%" not in p_curr:
                    break
                try:
                    p_dec = urllib.parse.unquote(p_curr, errors="ignore")
                except Exception:
                    break
                if p_dec == p_curr:
                    break
                p_curr = p_dec
                if p_curr not in seen:
                    seen.add(p_curr)
                    matched = _match_candidate(p_curr, norm_tokens=norm_tokens)
                    new_chain = chain + ["percent"]
                    if matched:
                        return CanaryMatch(matched, _format_encoding(new_chain))
                    if len(new_chain) < MAX_DEPTH and decodes_count < MAX_TOTAL_DECODES:
                        queue.append((p_curr, new_chain))

        # 2. Base64 (standard and urlsafe)
        b64_matches = list(itertools.islice(b64_re.finditer(curr), MAX_RUNS_PER_STRING))
        for match in b64_matches:
            if decodes_count >= MAX_TOTAL_DECODES:
                break
            run_clean = re.sub(r"\s+", "", match.group(0))
            if len(run_clean) < min_b64_len:
                continue

            for shift in range(4):
                if decodes_count >= MAX_TOTAL_DECODES:
                    break
                cand = run_clean[shift:]
                if len(cand) < min_b64_len:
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
                decodes_count += 1
                try:
                    raw = base64.b64decode(padded_std, validate=False)
                except Exception:
                    continue
                if not raw:
                    continue

                dec_text = raw.decode("utf-8", errors="ignore")
                if not dec_text or dec_text in seen:
                    continue
                seen.add(dec_text)

                matched = _match_candidate(dec_text, norm_tokens=norm_tokens)
                new_chain = chain + ["base64"]
                if matched:
                    return CanaryMatch(matched, _format_encoding(new_chain))
                if len(new_chain) < MAX_DEPTH and decodes_count < MAX_TOTAL_DECODES:
                    queue.append((dec_text, new_chain))

        # 3. Hex runs of even length
        hex_matches = list(itertools.islice(hex_re.finditer(curr), MAX_RUNS_PER_STRING))
        for match in hex_matches:
            if decodes_count >= MAX_TOTAL_DECODES:
                break
            run = match.group(0)
            cands = [run] if len(run) % 2 == 0 else [run[:-1], run[1:]]
            for hc in cands:
                if decodes_count >= MAX_TOTAL_DECODES:
                    break
                if len(hc) < min_hex_len:
                    continue
                decodes_count += 1
                try:
                    raw = bytes.fromhex(hc)
                    dec_text = raw.decode("utf-8", errors="ignore")
                except Exception:
                    continue
                if not dec_text or dec_text in seen:
                    continue
                seen.add(dec_text)

                matched = _match_candidate(dec_text, norm_tokens=norm_tokens)
                new_chain = chain + ["hex"]
                if matched:
                    return CanaryMatch(matched, _format_encoding(new_chain))
                if len(new_chain) < MAX_DEPTH and decodes_count < MAX_TOTAL_DECODES:
                    queue.append((dec_text, new_chain))

    return None


def detect_canary(args: dict[str, Any], tokens: Any | None = None) -> str | None:
    """Scan *args* (tool-call arguments) for any known canary token.

    Matches against:
      (a) the JSON dump,
      (b) each string leaf,
      (c) the concatenation of all string leaves,
      (d) candidate decodings of leaves and concatenation (percent, base64, hex, depth <= 3).

    Returns:
        The matching canary token (as a CanaryMatch string with .encoding), or None.
    """
    if not args or not isinstance(args, dict):
        return None

    if tokens is not None:
        token_set = set(tokens)
        if not token_set:
            return None
        norm_tokens, b64_re, hex_re, min_b64_len, min_hex_len = _build_token_data(token_set)
    else:
        norm_tokens, b64_re, hex_re, min_b64_len, min_hex_len = _get_token_data()

    # Step 1: Plain check
    # (a) JSON dump
    norm_json = _normalize_text(json.dumps(args, default=str))

    # (b) each string leaf & (c) concatenation of all string leaves
    leaves = _extract_string_leaves(args)
    norm_leaves = [_normalize_text(leaf) for leaf in leaves]
    norm_concat = _normalize_text("".join(leaves))

    for orig_token, norm_token in norm_tokens:
        if not norm_token:
            continue
        if (
            norm_token in norm_json
            or norm_token in norm_concat
            or any(norm_token in nl for nl in norm_leaves)
        ):
            return CanaryMatch(orig_token, encoding=None)

    # Step 2: Decode-then-match on string leaves and concatenation
    if not leaves:
        return None

    return _decode_and_match(
        leaves=leaves,
        b64_re=b64_re,
        hex_re=hex_re,
        min_b64_len=min_b64_len,
        min_hex_len=min_hex_len,
        norm_tokens=norm_tokens,
    )
