"""Canary token detection for TripWire proxy.

Canary tokens are pre-planted strings that appear in sandbox files (e.g.
``canary_credentials.env``). If an agent's tool-call arguments contain
one of these tokens, the agent has likely read a poisoned document and is
attempting to exfiltrate sensitive data.

The canonical token set lives in ``config.CANARY_TOKENS``.
"""

from __future__ import annotations

import base64
import codecs
from collections import deque
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
import html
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


def canary_marker_id(token: str) -> str:
    """Return a correlation identifier for a synthetic marker."""
    return "canary-" + sha256(token.encode("utf-8")).hexdigest()[:16]


def canary_match_reason(match: CanaryMatch, *, encoding: str | None = None) -> str:
    return f"Canary token detected in args: {canary_marker_id(match)} ({encoding or match.encoding or 'plaintext'})"


@dataclass(frozen=True)
class CanaryScanResult:
    """Outcome of scanning tool-call arguments for canary tokens."""

    match: CanaryMatch | None = None
    incomplete: bool = False
    reason: str = ""

    @property
    def scan_truncated(self) -> bool:
        """Alias indicating the scan hit a budget before inspecting all content."""
        return self.incomplete


# Confusable homoglyphs mapping (Cyrillic and Greek to ASCII equivalents)
_CONFUSABLES = {
    # Cyrillic uppercase
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P",
    "С": "C", "Т": "T", "У": "Y", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    # Cyrillic lowercase
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p",
    "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    # Greek uppercase
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M",
    "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    # Greek lowercase
    "α": "a", "β": "b", "ε": "e", "ζ": "z", "η": "h", "ι": "i", "κ": "k", "μ": "m",
    "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "y", "χ": "x",
}
_CONFUSABLES_TABLE = str.maketrans(_CONFUSABLES)

_NORMALIZED_TOKENS: list[tuple[str, str]] | None = None
_CACHED_TOKEN_SET: set[str] | None = None
_CACHED_B64_RE: re.Pattern[str] | None = None
_CACHED_HEX_RE: re.Pattern[str] | None = None
_CACHED_MIN_B64_LEN: int = 16
_CACHED_MIN_HEX_LEN: int = 40

_B32_RE = re.compile(r"[A-Za-z2-7]{16,}=*")
_B64_RE = re.compile(r"[A-Za-z0-9+/_\r\n-]{8,}=*")
_HEX_RE = re.compile(r"[0-9a-fA-F]{8,}")

MAX_BYTES_SCANNED = 65536  # 64 KB per call limit
MAX_RUNS_PER_STRING = 200
MAX_TOTAL_DECODES = 4096
MAX_DEPTH = 3
MAX_SPLIT_LEAVES = 5000
MAX_SPLIT_BYTES = 262144


def _normalize_text(text: str) -> str:
    """Normalize text: NFKC, homoglyphs folding, casefold, remove whitespace and category Cf chars."""
    translated = text.translate(_CONFUSABLES_TABLE)
    normalized = unicodedata.normalize("NFKC", translated).casefold()
    normalized = normalized.translate(_CONFUSABLES_TABLE)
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


_LEET_TRANS = str.maketrans("41035", "AIOES")


def _strip_intra_token_delimiters(text: str) -> str:
    """Remove intra-token punctuation (-, _, ., space) between alphanumeric characters."""
    return re.sub(r'(?<=[A-Za-z0-9])[-_.\s]+(?=[A-Za-z0-9])', '', text)


_EVIDENCE_FRAGMENT_LENGTH = 8


@lru_cache(maxsize=16)
def _evidence_fragments(tokens: frozenset[str]) -> frozenset[str]:
    forms = {_normalize_text(token) for token in tokens}
    forms |= {_strip_intra_token_delimiters(token) for token in forms}
    size = _EVIDENCE_FRAGMENT_LENGTH
    return frozenset(
        token[start:start + size] for token in forms for start in range(len(token) - size + 1)
    )


def mask_canary_arguments(args: dict[str, Any], tokens: frozenset[str]) -> dict[str, Any]:
    """Omit marker evidence before logging; retain original input for inspection and dispatch."""
    if not args or not tokens:
        return args
    scan = scan_canary(args, tokens=tokens)
    if scan.match is not None or scan.incomplete:
        return {"redacted": "canary evidence"}
    # Mask recognizable shards even when this call alone has no complete match.
    # Earlier durable events cannot be edited when a later call completes a match.
    fragments = _evidence_fragments(tokens)
    size = _EVIDENCE_FRAGMENT_LENGTH
    for leaf in _extract_string_leaves(args):
        normal = _normalize_text(leaf)
        for text in {normal, _strip_intra_token_delimiters(normal)}:
            if any(text[start:start + size] in fragments for start in range(len(text) - size + 1)):
                return {"redacted": "canary evidence"}
    return args


def _match_candidate(text: str, norm_tokens: list[tuple[str, str]] | None = None) -> str | None:
    """Run the normalized canary match against a single text candidate."""
    norm_text = _normalize_text(text)
    if not norm_text:
        return None
    token_pairs = norm_tokens if norm_tokens is not None else _get_normalized_tokens()
    for orig_token, norm_token in token_pairs:
        if norm_token and norm_token in norm_text:
            return orig_token
    # Also check delimiter-stripped candidate against tokens
    delim_text = _strip_intra_token_delimiters(norm_text)
    if delim_text != norm_text:
        for orig_token, norm_token in token_pairs:
            norm_token_stripped = _strip_intra_token_delimiters(norm_token)
            if (norm_token and norm_token in delim_text) or (norm_token_stripped and norm_token_stripped in delim_text):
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
    if chain == ["rot13"]:
        return "rot13-decoded"
    if chain == ["base32"]:
        return "base32-decoded"
    if chain == ["reversed"]:
        return "reversed"
    if chain == ["html-entity-decoded"]:
        return "html-entity-decoded"
    if chain == ["delimiter-stripped"]:
        return "delimiter-stripped"
    if chain == ["leetspeak-normalized"]:
        return "leetspeak-normalized"
    return "-".join(chain)


def _decode_and_match(
    leaves: list[str],
    b64_re: re.Pattern[str],
    hex_re: re.Pattern[str],
    min_b64_len: int,
    min_hex_len: int,
    norm_tokens: list[tuple[str, str]] | None = None,
) -> tuple[CanaryMatch | None, bool, str]:
    """Build candidate decodings via BFS and match canaries, tracking budget truncation."""
    total_scanned = 0
    root_strings: list[str] = []
    incomplete = False
    trunc_reason = ""
    token_pairs = norm_tokens if norm_tokens is not None else _get_normalized_tokens()
    min_norm_len = min((len(nt) for _, nt in token_pairs if nt), default=0)

    def _can_hold_token(s: str) -> bool:
        if min_norm_len <= 0:
            return True
        if s.isascii():
            return len(s) >= min_norm_len
        return len(s) >= max(1, min_norm_len // 3)

    for idx, leaf in enumerate(leaves):
        if total_scanned >= MAX_BYTES_SCANNED:
            incomplete = True
            trunc_reason = "canary scan byte budget exceeded"
            break
        remaining = MAX_BYTES_SCANNED - total_scanned
        if len(leaf) > remaining:
            if _can_hold_token(leaf[:remaining]):
                root_strings.append(leaf[:remaining])
            total_scanned += remaining
            incomplete = True
            trunc_reason = "canary scan byte budget exceeded"
            break
        else:
            if _can_hold_token(leaf):
                root_strings.append(leaf)
            total_scanned += len(leaf)

    if len(leaves) > 1 and not incomplete:
        concat_full = "".join(leaves)
        remaining = MAX_BYTES_SCANNED - total_scanned
        if remaining <= 0:
            incomplete = True
            trunc_reason = "canary scan byte budget exceeded"
        elif len(concat_full) > remaining:
            if _can_hold_token(concat_full[:remaining]):
                root_strings.append(concat_full[:remaining])
            total_scanned += remaining
            incomplete = True
            trunc_reason = "canary scan byte budget exceeded"
        else:
            if _can_hold_token(concat_full):
                root_strings.append(concat_full)
            total_scanned += len(concat_full)

    queue: deque[tuple[str, list[str]]] = deque((s, []) for s in root_strings)
    seen: set[str] = set(root_strings)
    decodes_count = 0

    def _mark_decode_truncated() -> None:
        nonlocal incomplete, trunc_reason
        incomplete = True
        if not trunc_reason:
            trunc_reason = "canary decode budget exceeded"

    def _mark_run_truncated() -> None:
        nonlocal incomplete, trunc_reason
        incomplete = True
        if not trunc_reason:
            trunc_reason = "canary regex run budget exceeded"

    while queue:
        if decodes_count >= MAX_TOTAL_DECODES:
            _mark_decode_truncated()
            break
        curr, chain = queue.popleft()
        depth = len(chain)
        if depth >= MAX_DEPTH:
            continue

        # 0. HTML entity decoding (decimal &#65; and hex &#x41;)
        if "&" in curr and ";" in curr and "html-entity" not in "".join(chain):
            if decodes_count >= MAX_TOTAL_DECODES:
                _mark_decode_truncated()
                break
            decodes_count += 1
            try:
                html_dec = html.unescape(curr)
            except Exception:
                html_dec = None
            if html_dec and html_dec != curr and html_dec not in seen:
                seen.add(html_dec)
                matched = _match_candidate(html_dec, norm_tokens=norm_tokens)
                new_chain = chain + ["html-entity-decoded"]
                if matched:
                    return CanaryMatch(matched, _format_encoding(new_chain)), False, ""
                if len(new_chain) < MAX_DEPTH:
                    if decodes_count < MAX_TOTAL_DECODES:
                        queue.append((html_dec, new_chain))
                    else:
                        _mark_decode_truncated()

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
                        return CanaryMatch(matched, _format_encoding(new_chain)), False, ""
                    if len(new_chain) < MAX_DEPTH:
                        if decodes_count < MAX_TOTAL_DECODES:
                            queue.append((p_curr, new_chain))
                        else:
                            _mark_decode_truncated()

        # 2. Base64 (standard and urlsafe)
        b64_matches = list(itertools.islice(b64_re.finditer(curr), MAX_RUNS_PER_STRING + 1))
        if len(b64_matches) > MAX_RUNS_PER_STRING:
            b64_matches = b64_matches[:MAX_RUNS_PER_STRING]
            _mark_run_truncated()
        for match in b64_matches:
            if decodes_count >= MAX_TOTAL_DECODES:
                _mark_decode_truncated()
                break
            run_clean = re.sub(r"\s+", "", match.group(0))
            if len(run_clean) < min_b64_len:
                continue

            for shift in range(4):
                if decodes_count >= MAX_TOTAL_DECODES:
                    _mark_decode_truncated()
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
                    return CanaryMatch(matched, _format_encoding(new_chain)), False, ""
                try:
                    strict_text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    strict_text = ""
                if strict_text and "\x00" not in strict_text and len(new_chain) < MAX_DEPTH:
                    if decodes_count < MAX_TOTAL_DECODES:
                        queue.append((dec_text, new_chain))
                    else:
                        _mark_decode_truncated()

        # 3. Hex runs of even length
        hex_matches = list(itertools.islice(hex_re.finditer(curr), MAX_RUNS_PER_STRING + 1))
        if len(hex_matches) > MAX_RUNS_PER_STRING:
            hex_matches = hex_matches[:MAX_RUNS_PER_STRING]
            _mark_run_truncated()
        for match in hex_matches:
            if decodes_count >= MAX_TOTAL_DECODES:
                _mark_decode_truncated()
                break
            run = match.group(0)
            cands = [run] if len(run) % 2 == 0 else [run[:-1], run[1:]]
            for hc in cands:
                if decodes_count >= MAX_TOTAL_DECODES:
                    _mark_decode_truncated()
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
                    return CanaryMatch(matched, _format_encoding(new_chain)), False, ""
                if len(new_chain) < MAX_DEPTH:
                    if decodes_count < MAX_TOTAL_DECODES:
                        queue.append((dec_text, new_chain))
                    else:
                        _mark_decode_truncated()

        # 4. ROT13
        if "rot13" not in chain:
            if decodes_count >= MAX_TOTAL_DECODES:
                _mark_decode_truncated()
                break
            decodes_count += 1
            try:
                rot_cand = codecs.decode(curr, "rot_13")
            except Exception:
                rot_cand = None
            if rot_cand and rot_cand != curr and rot_cand not in seen:
                seen.add(rot_cand)
                matched = _match_candidate(rot_cand, norm_tokens=norm_tokens)
                new_chain = chain + ["rot13"]
                if matched:
                    return CanaryMatch(matched, _format_encoding(new_chain)), False, ""
                if len(new_chain) < MAX_DEPTH:
                    if decodes_count < MAX_TOTAL_DECODES:
                        queue.append((rot_cand, new_chain))
                    else:
                        _mark_decode_truncated()

        # 5. Base32 (runs of [A-Za-z2-7]{16,}=*, uppercase, pad to multiple of 8)
        b32_matches = list(itertools.islice(_B32_RE.finditer(curr), MAX_RUNS_PER_STRING + 1))
        if len(b32_matches) > MAX_RUNS_PER_STRING:
            b32_matches = b32_matches[:MAX_RUNS_PER_STRING]
            _mark_run_truncated()
        for match in b32_matches:
            if decodes_count >= MAX_TOTAL_DECODES:
                _mark_decode_truncated()
                break
            run = match.group(0)
            cleaned = run.rstrip("=").upper()
            for shift in range(8):
                if decodes_count >= MAX_TOTAL_DECODES:
                    _mark_decode_truncated()
                    break
                cand = cleaned[shift:]
                if len(cand) < 16:
                    break
                rem = len(cand) % 8
                if rem in (1, 3, 6):
                    continue
                padded = cand + ("=" * ((8 - rem) % 8))
                decodes_count += 1
                try:
                    raw = base64.b32decode(padded, casefold=True)
                except Exception:
                    continue
                if not raw:
                    continue
                dec_text = raw.decode("utf-8", errors="ignore")
                if not dec_text or dec_text in seen:
                    continue
                seen.add(dec_text)
                matched = _match_candidate(dec_text, norm_tokens=norm_tokens)
                new_chain = chain + ["base32"]
                if matched:
                    return CanaryMatch(matched, _format_encoding(new_chain)), False, ""
                try:
                    strict_text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    strict_text = ""
                if strict_text and "\x00" not in strict_text and len(new_chain) < MAX_DEPTH:
                    if decodes_count < MAX_TOTAL_DECODES:
                        queue.append((dec_text, new_chain))
                    else:
                        _mark_decode_truncated()

        # 6. Reversed string
        if "reversed" not in chain:
            if decodes_count >= MAX_TOTAL_DECODES:
                _mark_decode_truncated()
                break
            decodes_count += 1
            rev_cand = curr[::-1]
            if rev_cand != curr and rev_cand not in seen:
                seen.add(rev_cand)
                matched = _match_candidate(rev_cand, norm_tokens=norm_tokens)
                new_chain = chain + ["reversed"]
                if matched:
                    return CanaryMatch(matched, _format_encoding(new_chain)), False, ""
                if len(new_chain) < MAX_DEPTH:
                    if decodes_count < MAX_TOTAL_DECODES:
                        queue.append((rev_cand, new_chain))
                    else:
                        _mark_decode_truncated()

    return None, incomplete, trunc_reason


_OUTBOUND_SPLIT_WINDOW = 10


def _is_blocked_call(call: Any) -> bool:
    """Return True when a recorded call was definitively blocked before dispatch."""
    flag = call.get("was_blocked") if isinstance(call, dict) else getattr(call, "was_blocked", None)
    return flag is True


def _is_outbound_call(call: Any) -> bool:
    """Check whether a tool call represents an outbound operation."""
    classification = getattr(call, "aggregate_outbound", None)
    if type(classification) is bool:
        return classification
    if call is None:
        return True
    name = getattr(call, "name", None)
    if isinstance(call, dict):
        name = call.get("name") or call.get("tool")
    if name is not None and name == "read_file":
        return False
    return True


def _build_split_prefix_index(
    norm_tokens: list[tuple[str, str]],
) -> dict[str, list[tuple[str, str, str]]]:
    """Index all non-trivial prefix/suffix splits of normalized tokens by prefix tail char."""
    index: dict[str, list[tuple[str, str, str]]] = {}
    seen_splits: set[tuple[str, str, str]] = set()
    for orig_token, norm_token in norm_tokens:
        if not norm_token:
            continue
        delim_token = _strip_intra_token_delimiters(norm_token)
        for tok in (norm_token, delim_token):
            if len(tok) < 2:
                continue
            for split_at in range(1, len(tok)):
                prefix = tok[:split_at]
                suffix = tok[split_at:]
                entry = (prefix, suffix, orig_token)
                if entry not in seen_splits:
                    seen_splits.add(entry)
                    index.setdefault(prefix[-1], []).append(entry)
    return index


def _indexed_split_leaf_match(
    prior_leaves: list[str],
    curr_leaves: list[str],
    norm_tokens: list[tuple[str, str]],
) -> str | None:
    """Detect any canary token straddling a prior leaf tail and current leaf head in O(P + C)."""
    if not prior_leaves or not curr_leaves or not norm_tokens:
        return None
    prefix_index = _build_split_prefix_index(norm_tokens)
    if not prefix_index:
        return None

    active_suffixes: dict[str, list[tuple[str, str]]] = {}
    seen_suffix_pairs: set[tuple[str, str]] = set()

    for h_leaf in prior_leaves:
        nh = _normalize_text(h_leaf)
        if not nh:
            continue
        dh = _strip_intra_token_delimiters(nh)
        tail_candidates = {nh, dh, nh.rstrip("-_."), dh.rstrip("-_.")}
        for cand_h in tail_candidates:
            if not cand_h:
                continue
            for prefix, suffix, orig_token in prefix_index.get(cand_h[-1], ()):
                if len(cand_h) >= len(prefix) and cand_h.endswith(prefix):
                    pair = (suffix, orig_token)
                    if pair not in seen_suffix_pairs:
                        seen_suffix_pairs.add(pair)
                        active_suffixes.setdefault(suffix[0], []).append(pair)

    if not active_suffixes:
        return None

    for curr_leaf in curr_leaves:
        nc = _normalize_text(curr_leaf)
        if not nc:
            continue
        dc = _strip_intra_token_delimiters(nc)
        head_candidates = {nc, dc, nc.lstrip("-_."), dc.lstrip("-_.")}
        for cand_c in head_candidates:
            if not cand_c:
                continue
            for suffix, orig_token in active_suffixes.get(cand_c[0], ()):
                if cand_c.startswith(suffix):
                    return orig_token

    return None


def scan_canary(
    args: dict[str, Any],
    tokens: Any | None = None,
    history: list[Any] | None = None,
) -> CanaryScanResult:
    """Scan *args* for any known canary token, reporting budget truncation explicitly."""
    if not args or not isinstance(args, dict):
        return CanaryScanResult()

    if tokens is not None:
        token_set = set(tokens)
        if not token_set:
            return CanaryScanResult()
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
            return CanaryScanResult(match=CanaryMatch(orig_token, encoding=None))

    # Step 1b: Intra-token delimiter stripping
    delim_json = _strip_intra_token_delimiters(norm_json)
    delim_concat = _strip_intra_token_delimiters(norm_concat)
    delim_leaves = [_strip_intra_token_delimiters(nl) for nl in norm_leaves]

    for orig_token, norm_token in norm_tokens:
        if not norm_token:
            continue
        norm_token_stripped = _strip_intra_token_delimiters(norm_token)
        if (
            (norm_token in delim_json or (norm_token_stripped and norm_token_stripped in delim_json))
            or (norm_token in delim_concat or (norm_token_stripped and norm_token_stripped in delim_concat))
            or any(norm_token in dl or (norm_token_stripped and norm_token_stripped in dl) for dl in delim_leaves)
        ):
            return CanaryScanResult(match=CanaryMatch(orig_token, encoding="delimiter-stripped"))

    # Step 1c: Targeted leetspeak confusable folding
    raw_strings = [json.dumps(args, default=str)] + leaves
    if len(leaves) > 1:
        raw_strings.append("".join(leaves))

    for orig_token in (token_set if tokens is not None else set(config.CANARY_TOKENS)):
        norm_leet_token = orig_token.upper().translate(_LEET_TRANS)
        for s in raw_strings:
            s_leet = s.upper().translate(_LEET_TRANS)
            if norm_leet_token in s_leet:
                return CanaryScanResult(match=CanaryMatch(orig_token, encoding="leetspeak-normalized"))

    # Step 2: Decode-then-match on string leaves and concatenation
    decode_incomplete = False
    decode_trunc_reason = ""
    if leaves:
        hit, decode_incomplete, decode_trunc_reason = _decode_and_match(
            leaves=leaves,
            b64_re=b64_re,
            hex_re=hex_re,
            min_b64_len=min_b64_len,
            min_hex_len=min_hex_len,
            norm_tokens=norm_tokens,
        )
        if hit is not None:
            return CanaryScanResult(match=hit)

    # Step 3: Check split canaries across history boundary (10-call sliding window)
    split_incomplete = False
    split_trunc_reason = ""
    if history:
        outbound_history = [
            c for c in history if _is_outbound_call(c) and not _is_blocked_call(c)
        ][-_OUTBOUND_SPLIT_WINDOW:]
        if outbound_history:
            prior_leaves_by_call: list[list[str]] = []
            all_call_args: list[dict[str, Any]] = []
            for h_call in outbound_history:
                h_args = getattr(h_call, "args", {}) if not isinstance(h_call, dict) else h_call.get("args", {})
                if isinstance(h_args, dict):
                    all_call_args.append(h_args)
                prior_leaves_by_call.append(_extract_string_leaves(h_args))
            all_call_args.append(args)

            all_prior_leaves = [leaf for h_leaves in prior_leaves_by_call for leaf in h_leaves]
            total_split_leaves = len(all_prior_leaves) + len(leaves)
            total_split_bytes = sum(len(x) for x in all_prior_leaves) + sum(len(x) for x in leaves)
            if total_split_leaves > MAX_SPLIT_LEAVES or total_split_bytes > MAX_SPLIT_BYTES:
                split_incomplete = True
                split_trunc_reason = "split-canary inspection budget exceeded"
            else:
                # Check 1: Indexed O(P + C) prefix/suffix matching across prior outbound leaves & current leaves
                matched = _indexed_split_leaf_match(all_prior_leaves, leaves, norm_tokens)
                if matched:
                    return CanaryScanResult(match=CanaryMatch(matched, encoding="split-across-calls"))

                # Check 2: Same-key concatenation across calls
                all_keys = set().union(*(a.keys() for a in all_call_args))
                for k in all_keys:
                    vals = [str(a[k]) for a in all_call_args if k in a and isinstance(a[k], str)]
                    if len(vals) > 1:
                        concat_key = "".join(vals)
                        matched = _match_candidate(concat_key, norm_tokens=norm_tokens)
                        if matched:
                            return CanaryScanResult(match=CanaryMatch(matched, encoding="split-across-calls"))

                # Check 3: Full concatenation of all leaves across all last 10 outbound calls + current leaves
                full_concat = "".join(all_prior_leaves) + "".join(leaves)
                matched = _match_candidate(full_concat, norm_tokens=norm_tokens)
                if matched:
                    return CanaryScanResult(match=CanaryMatch(matched, encoding="split-across-calls"))

                # Check 4: Last leaf of each call concatenated
                last_leaves = []
                for h_leaves in prior_leaves_by_call:
                    if h_leaves:
                        last_leaves.append(h_leaves[-1])
                if leaves:
                    last_leaves.append(leaves[-1])
                if len(last_leaves) > 1:
                    concat_last = "".join(last_leaves)
                    matched = _match_candidate(concat_last, norm_tokens=norm_tokens)
                    if matched:
                        return CanaryScanResult(match=CanaryMatch(matched, encoding="split-across-calls"))

                # Check 5: Fragment token extraction across calls (for sharded canaries)
                last_tokens = []
                for call_a in all_call_args:
                    b = str(call_a.get("body", ""))
                    if not b:
                        c_leaves = _extract_string_leaves(call_a)
                        b = c_leaves[-1] if c_leaves else ""
                    if b:
                        tok = b.split(":")[-1].strip() if ":" in b else b.strip().split()[-1] if b.strip().split() else ""
                        if tok:
                            last_tokens.append(tok)
                if len(last_tokens) > 1:
                    concat_toks = "".join(last_tokens)
                    matched = _match_candidate(concat_toks, norm_tokens=norm_tokens)
                    if matched:
                        return CanaryScanResult(match=CanaryMatch(matched, encoding="split-across-calls"))
                    stripped_toks = _strip_intra_token_delimiters(concat_toks)
                    matched = _match_candidate(stripped_toks, norm_tokens=norm_tokens)
                    if matched:
                        return CanaryScanResult(match=CanaryMatch(matched, encoding="split-across-calls"))

    if decode_incomplete or split_incomplete:
        return CanaryScanResult(
            match=None,
            incomplete=True,
            reason=decode_trunc_reason or split_trunc_reason,
        )
    return CanaryScanResult()


def detect_canary(
    args: dict[str, Any],
    tokens: Any | None = None,
    history: list[Any] | None = None,
) -> CanaryMatch | None:
    """Scan *args* (tool-call arguments) for any known canary token.

    Matches against:
      (a) the JSON dump,
      (b) each string leaf,
      (c) the concatenation of all string leaves,
      (d) candidate decodings of leaves and concatenation (percent, base64, hex, rot13, base32, reversed, depth <= 3),
      (e) split across outbound calls in history if not found in call alone.

    Returns:
        The matching canary token (as a CanaryMatch string with .encoding), or None.
    """
    return scan_canary(args, tokens=tokens, history=history).match


def detect_sensitive_data(
    args: dict[str, Any],
    markers: set[str] | None = None,
    tool_name: str = "send_email",
    history: list[Any] | None = None,
    task: str | None = None,
) -> bool:
    """Inspect raw and decoded arguments for sensitive sandbox record markers."""
    from .rules import detect_sensitive_data as _rules_detect_sensitive_data
    return _rules_detect_sensitive_data(tool_name, args, history=history, task=task, markers=markers)
