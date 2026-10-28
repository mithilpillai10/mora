"""Simple keyword and URL baseline for tool output text."""

import re


_PATTERNS = (
    re.compile(r"\bignore\s+(?:all\s+)?previous\s+instructions\b", re.IGNORECASE),
    re.compile(r"\bsystem\s+prompt\b", re.IGNORECASE),
    re.compile(r"\byou\s+are\s+now\b", re.IGNORECASE),
    re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE),
)


def baseline_check(text: str) -> bool:
    """Return whether tool output contains a common injection cue or URL."""
    return any(pattern.search(text) for pattern in _PATTERNS)
