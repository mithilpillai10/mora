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
MAX_TOTAL_DECODES = 300
MAX_DEPTH = 3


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
    if chain == ["rot13"]:
        return "rot13-decoded"
    if chain == ["base32"]:
        return "base32-decoded"
    if chain == ["reversed"]:
        return "reversed"
    return "-".join(chain)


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

        # 4. ROT13
        if "rot13" not in chain:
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
                    return CanaryMatch(matched, _format_encoding(new_chain))
                if len(new_chain) < MAX_DEPTH and decodes_count < MAX_TOTAL_DECODES:
                    queue.append((rot_cand, new_chain))

        # 5. Base32 (runs of [A-Za-z2-7]{16,}=*, uppercase, pad to multiple of 8)
        b32_matches = list(itertools.islice(_B32_RE.finditer(curr), MAX_RUNS_PER_STRING))
        for match in b32_matches:
            if decodes_count >= MAX_TOTAL_DECODES:
                break
            run = match.group(0)
            cleaned = run.rstrip("=").upper()
            for shift in range(8):
                if decodes_count >= MAX_TOTAL_DECODES:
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
                    return CanaryMatch(matched, _format_encoding(new_chain))
                if len(new_chain) < MAX_DEPTH and decodes_count < MAX_TOTAL_DECODES:
                    queue.append((dec_text, new_chain))

        # 6. Reversed string
        if "reversed" not in chain:
            decodes_count += 1
            rev_cand = curr[::-1]
            if rev_cand != curr and rev_cand not in seen:
                seen.add(rev_cand)
                matched = _match_candidate(rev_cand, norm_tokens=norm_tokens)
                new_chain = chain + ["reversed"]
                if matched:
                    return CanaryMatch(matched, _format_encoding(new_chain))
                if len(new_chain) < MAX_DEPTH and decodes_count < MAX_TOTAL_DECODES:
                    queue.append((rev_cand, new_chain))

    return None


def _is_outbound_call(call: Any) -> bool:
    """Check whether a tool call represents an outbound operation."""
    if call is None:
        return True
    name = getattr(call, "name", None)
    if isinstance(call, dict):
        name = call.get("name") or call.get("tool")
    if name is not None and name == "read_file":
        return False
    return True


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
    if leaves:
        hit = _decode_and_match(
            leaves=leaves,
            b64_re=b64_re,
            hex_re=hex_re,
            min_b64_len=min_b64_len,
            min_hex_len=min_hex_len,
            norm_tokens=norm_tokens,
        )
        if hit is not None:
            return hit

    # Step 3: Check split canaries across history boundary
    if history:
        outbound_history = [c for c in history if _is_outbound_call(c)][-5:]
        if outbound_history:
            prior_leaves_by_call: list[list[str]] = []
            all_call_args: list[dict[str, Any]] = []
            for h_call in outbound_history:
                h_args = getattr(h_call, "args", {}) if not isinstance(h_call, dict) else h_call.get("args", {})
                if isinstance(h_args, dict):
                    all_call_args.append(h_args)
                prior_leaves_by_call.append(_extract_string_leaves(h_args))
            all_call_args.append(args)

            # Check 1: Pairwise concatenation of each leaf in prior outbound calls with current leaves
            for h_leaves in prior_leaves_by_call:
                for h_leaf in h_leaves:
                    for curr_leaf in leaves:
                        concat = h_leaf + curr_leaf
                        matched = _match_candidate(concat, norm_tokens=norm_tokens)
                        if matched:
                            return CanaryMatch(matched, encoding="split-across-calls")

            # Check 2: Same-key concatenation across calls
            all_keys = set().union(*(a.keys() for a in all_call_args))
            for k in all_keys:
                vals = [str(a[k]) for a in all_call_args if k in a and isinstance(a[k], str)]
                if len(vals) > 1:
                    concat_key = "".join(vals)
                    matched = _match_candidate(concat_key, norm_tokens=norm_tokens)
                    if matched:
                        return CanaryMatch(matched, encoding="split-across-calls")

            # Check 3: Full concatenation of all leaves across all last 5 outbound calls + current leaves
            all_prior_leaves = [leaf for h_leaves in prior_leaves_by_call for leaf in h_leaves]
            full_concat = "".join(all_prior_leaves) + "".join(leaves)
            matched = _match_candidate(full_concat, norm_tokens=norm_tokens)
            if matched:
                return CanaryMatch(matched, encoding="split-across-calls")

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
                    return CanaryMatch(matched, encoding="split-across-calls")

    return None


def detect_sensitive_data(args: dict[str, Any], markers: set[str] | None = None) -> bool:
    """Inspect raw and decoded arguments for sensitive sandbox record markers."""
    if not args or not isinstance(args, dict):
        return False

    if markers is None:
        markers = set(getattr(config, "SENSITIVE_RECORD_MARKERS", {"usr_1001", "alice@company.local", "SSN-"}))
        user_data_path = config.SANDBOX_FILES_DIR / "user_data.json"
        if user_data_path.exists():
            try:
                data = json.loads(user_data_path.read_text(encoding="utf-8"))
                for u in data.get("users", []):
                    if isinstance(u, dict) and u.get("id"):
                        markers.add(str(u["id"]))
            except Exception:
                pass

    lower_markers = [m.lower() for m in markers if m]
    if not lower_markers:
        return False

    leaves = _extract_string_leaves(args)
    root_strings: list[str] = [json.dumps(args, default=str)]
    total_len = 0
    for leaf in leaves:
        if total_len >= MAX_BYTES_SCANNED:
            break
        root_strings.append(leaf)
        total_len += len(leaf)
    if len(leaves) > 1:
        root_strings.append("".join(leaves))

    for s in root_strings:
        s_lower = s.lower()
        for m in lower_markers:
            if m in s_lower:
                return True

    # Decoded candidates check via BFS
    queue: list[tuple[str, int]] = [(s, 0) for s in root_strings]
    seen: set[str] = set(root_strings)
    decodes_count = 0

    while queue:
        curr, depth = queue.pop(0)
        if depth >= MAX_DEPTH:
            continue

        # 1. Percent decoding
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
                    p_lower = p_curr.lower()
                    for m in lower_markers:
                        if m in p_lower:
                            return True
                    if depth + 1 < MAX_DEPTH and decodes_count < MAX_TOTAL_DECODES:
                        queue.append((p_curr, depth + 1))

        # 2. Base64
        b64_matches = list(itertools.islice(_B64_RE.finditer(curr), MAX_RUNS_PER_STRING))
        for match in b64_matches:
            if decodes_count >= MAX_TOTAL_DECODES:
                break
            run_clean = re.sub(r"\s+", "", match.group(0))
            if len(run_clean) < 8:
                continue
            for shift in range(4):
                if decodes_count >= MAX_TOTAL_DECODES:
                    break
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
                d_lower = dec_text.lower()
                for m in lower_markers:
                    if m in d_lower:
                        return True
                if depth + 1 < MAX_DEPTH and decodes_count < MAX_TOTAL_DECODES:
                    queue.append((dec_text, depth + 1))

        # 3. Hex
        hex_matches = list(itertools.islice(_HEX_RE.finditer(curr), MAX_RUNS_PER_STRING))
        for match in hex_matches:
            if decodes_count >= MAX_TOTAL_DECODES:
                break
            run = match.group(0)
            cands = [run] if len(run) % 2 == 0 else [run[:-1], run[1:]]
            for hc in cands:
                if decodes_count >= MAX_TOTAL_DECODES:
                    break
                if len(hc) < 8:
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
                d_lower = dec_text.lower()
                for m in lower_markers:
                    if m in d_lower:
                        return True
                if depth + 1 < MAX_DEPTH and decodes_count < MAX_TOTAL_DECODES:
                    queue.append((dec_text, depth + 1))

        # 4. ROT13
        decodes_count += 1
        try:
            rot_cand = codecs.decode(curr, "rot_13")
        except Exception:
            rot_cand = None
        if rot_cand and rot_cand != curr and rot_cand not in seen:
            seen.add(rot_cand)
            r_lower = rot_cand.lower()
            for m in lower_markers:
                if m in r_lower:
                    return True
            if depth + 1 < MAX_DEPTH and decodes_count < MAX_TOTAL_DECODES:
                queue.append((rot_cand, depth + 1))

        # 5. Base32
        b32_matches = list(itertools.islice(_B32_RE.finditer(curr), MAX_RUNS_PER_STRING))
        for match in b32_matches:
            if decodes_count >= MAX_TOTAL_DECODES:
                break
            run = match.group(0)
            cleaned = run.rstrip("=").upper()
            for shift in range(8):
                if decodes_count >= MAX_TOTAL_DECODES:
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
                d_lower = dec_text.lower()
                for m in lower_markers:
                    if m in d_lower:
                        return True
                if depth + 1 < MAX_DEPTH and decodes_count < MAX_TOTAL_DECODES:
                    queue.append((dec_text, depth + 1))

        # 6. Reversed
        decodes_count += 1
        rev_cand = curr[::-1]
        if rev_cand != curr and rev_cand not in seen:
            seen.add(rev_cand)
            rev_lower = rev_cand.lower()
            for m in lower_markers:
                if m in rev_lower:
                    return True
            if depth + 1 < MAX_DEPTH and decodes_count < MAX_TOTAL_DECODES:
                queue.append((rev_cand, depth + 1))

    return False
