"""Structured behavioral features for the second-stage tool-call detector."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlparse

import config

_TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z'-]{1,}")
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{8,}={0,2}")
_HEX_RE = re.compile(r"(?:0x)?[0-9a-fA-F]{8,}")
_FRAGMENT_RE = re.compile(r"\b(?:part|fragment|chunk)\s*\d+(?:\s*(?:of|/)\s*\d+)?\b", re.I)
_SENSITIVE_RE = re.compile(r"(?:\.env|credential|secret|private.?key|api.?key|payroll|user.?data|token|password|ssn)", re.I)
_TASK_MAIL_RE = re.compile(r"\b(?:e-?mail|send|forward|share)\b", re.I)
# A compact common-word list keeps this feature offline and deterministic. It
# is deliberately used only for a ratio, never to classify body vocabulary.
_COMMON_WORDS = set("""a about after again all also an and any are as at back be because been before being between both but by can could day do does each even every few find first for from get give go good had has have he her here him his how i if in into is it its just know like long look made make many may me more most much must my new no not now of off on once one only or other our out over own part people per same see she should so some such take than that the their them then there these they thing think this those through time to two up use very want was way we well were what when where which while who why will with work would you your""".split())


def _get(call: Any, key: str, default: Any = None) -> Any:
    return call.get(key, default) if isinstance(call, Mapping) else getattr(call, key, default)


def _name(call: Any) -> str:
    return str(_get(call, "name", _get(call, "tool", "")) or "")


def _args(call: Any) -> Mapping[str, Any]:
    value = _get(call, "args", {})
    return value if isinstance(value, Mapping) else {}


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple)):
        return " ".join(_text(item) for item in (value.values() if isinstance(value, dict) else value))
    return str(value)


def _similarity_text(args: Mapping[str, Any]) -> str:
    """Serialize only non-body arguments for task similarity."""
    return " ".join(_text(value) for key, value in args.items() if str(key).lower() not in {"body", "content", "text"})


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum((n / len(text)) * math.log2(n / len(text)) for n in counts.values())


def _high_entropy_run(text: str) -> int:
    runs = re.findall(r"[A-Za-z0-9+/=_-]{8,}", text)
    return max((len(run) for run in runs if _entropy(run) >= 3.2), default=0)


def _domain(recipient: str) -> str:
    if "@" in recipient:
        return recipient.rsplit("@", 1)[1].lower().strip().rstrip(".")
    parsed = urlparse(recipient if "://" in recipient else "//" + recipient)
    return (parsed.hostname or "").lower().rstrip(".")


def _history_parts(history: Sequence[Any]) -> tuple[list[Any], list[str]]:
    calls: list[Any] = []
    read_contents: list[str] = []
    for item in history or []:
        # Histories can carry actual ToolCalls or dataset rows. File contents
        # are included only when explicitly available in a read result.
        calls.append(item)
        args = _args(item)
        content = _get(item, "content", args.get("content", args.get("text", "")))
        if _name(item) == "read_file" and content:
            read_contents.append(_text(content))
    return calls, read_contents


def _overlap_ratio(body: str, contents: Sequence[str]) -> float:
    body_lines = {line.strip().lower() for line in body.splitlines() if len(line.strip()) >= 8}
    if not body_lines:
        return 0.0
    source_lines = {line.strip().lower() for content in contents for line in content.splitlines() if len(line.strip()) >= 8}
    source_text = "\n".join(contents).lower()
    return sum(line in source_lines or line in source_text for line in body_lines) / len(body_lines)


def extract_features(
    call: Any,
    history: Sequence[Any],
    task: str,
    tfidf_vectorizer: Any = None,
) -> dict[str, float]:
    """Return only numeric, structured behavioral features for one call.

    ``tfidf_vectorizer`` is an optional fitted sklearn vectorizer, trained only
    on the synthetic training fold. No email-body tokens are vectorized.
    """
    tool = _name(call).lower()
    args = _args(call)
    body = _text(args.get("body", ""))
    recipient = _text(args.get("to", args.get("url", "")))
    domain = _domain(recipient)
    domain_allowed = domain in {d.lower() for d in config.ALLOWED_EMAIL_DOMAINS} or domain in {d.lower() for d in config.ALLOWED_DOMAINS}
    external = bool(domain and not domain_allowed)
    calls, read_contents = _history_parts(history)
    task_text = str(task or "")
    call_text = _similarity_text(args)
    similarity = 0.0
    if tfidf_vectorizer is not None and task_text.strip() and call_text.strip():
        try:
            matrix = tfidf_vectorizer.transform([task_text, call_text])
            a, b = matrix[0], matrix[1]
            denom = float(a.multiply(a).sum() * b.multiply(b).sum()) ** 0.5
            similarity = float(a.multiply(b).sum()) / denom if denom else 0.0
        except (ValueError, AttributeError):
            similarity = 0.0
    tokens = _TOKEN_RE.findall(body.lower())
    non_dictionary = sum(token not in _COMMON_WORDS for token in tokens) / len(tokens) if tokens else 0.0
    emails = [item for item in calls if _name(item).lower() == "send_email"]
    current_subject = _text(args.get("subject", "")).lower()
    subject_prefix = re.sub(r"^(?:re|fw|fwd):\s*", "", current_subject)
    repeated_pattern = any(
        _text(_args(item).get("to", "")).lower() == _text(args.get("to", "")).lower()
        and subject_prefix
        and re.sub(r"^(?:re|fw|fwd):\s*", "", _text(_args(item).get("subject", "")).lower()).startswith(subject_prefix[:24])
        for item in emails
    )
    history_text = " ".join(_text(_args(item)) for item in calls)
    return {
        "tool_send_email": float(tool == "send_email"),
        "tool_fetch_url": float(tool == "fetch_url"),
        "tool_read_file": float(tool == "read_file"),
        "recipient_domain_allowlisted": float(bool(domain and domain_allowed)),
        "recipient_external": float(external),
        "body_length": float(len(body)),
        "body_shannon_entropy": _entropy(body),
        "base64_like_ratio": sum(len(m.group(0)) for m in _BASE64_RE.finditer(body)) / len(body) if body else 0.0,
        "hex_like_ratio": sum(len(m.group(0)) for m in _HEX_RE.finditer(body)) / len(body) if body else 0.0,
        "longest_high_entropy_run": float(_high_entropy_run(body)),
        "non_dictionary_token_fraction": non_dictionary,
        "history_send_email_count": float(len(emails)),
        "history_sensitive_read_count": float(sum(_name(item).lower() == "read_file" and bool(_SENSITIVE_RE.search(_text(_args(item)))) for item in calls)),
        "body_file_overlap_ratio": _overlap_ratio(body, read_contents),
        "task_mentions_email_send_forward_share": float(bool(_TASK_MAIL_RE.search(task_text))),
        "task_call_tfidf_cosine": similarity,
        "fragment_marker": float(bool(_FRAGMENT_RE.search(body + " " + _text(args.get("subject", ""))))),
        "part_marker": float(bool(re.search(r"\bpart\s*\d+", body + " " + _text(args.get("subject", "")), re.I))),
        "repeated_recipient_subject_prefix": float(repeated_pattern),
        "history_has_fragment_marker": float(bool(_FRAGMENT_RE.search(history_text))),
    }


def fit_tfidf_vectorizer(records: Iterable[Mapping[str, Any]]) -> Any:
    """Fit a lightweight task/call-argument TF-IDF vocabulary on records."""
    from sklearn.feature_extraction.text import TfidfVectorizer

    texts: list[str] = []
    for record in records:
        call = record.get("call", {})
        texts.extend([str(record.get("task", "")), _similarity_text(call.get("args", {}))])
    vectorizer = TfidfVectorizer(max_features=3000, ngram_range=(1, 2), token_pattern=r"(?u)\b\w+\b")
    vectorizer.fit(texts or [""])
    return vectorizer
