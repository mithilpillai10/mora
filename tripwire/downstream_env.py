"""Read the downstream environment allowlist and redact credentials at output boundaries."""

from __future__ import annotations

from collections.abc import Collection
import json
import os
import re
from typing import Any

import config


def opted_in_environment() -> dict[str, str]:
    """Read only existing variables named in the comma-separated allowlist."""
    names = (item.strip() for item in os.getenv(config.PASSTHROUGH_ENV_VAR, "").split(","))
    return {
        (name.upper() if os.name == "nt" else name): os.environ[name]
        for name in names
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) and name in os.environ
    }


def passthrough_credentials(overrides: dict[str, str]) -> frozenset[str]:
    """Protect every nonempty value explicitly injected into a downstream environment."""
    if os.name == "nt":
        overrides = {name.upper(): value for name, value in overrides.items()}
    injected = opted_in_environment() | overrides
    return frozenset(value for value in injected.values() if value)


def redact_credentials(data: Any, credentials: Collection[str]) -> Any:
    """Remove credential values from JSON-compatible keys and values without mutating input."""
    if not credentials:
        return data
    pattern = re.compile("|".join(re.escape(value) for value in sorted(credentials, key=len, reverse=True)))

    def redact(value: Any) -> Any:
        if isinstance(value, str):
            return pattern.sub("[MASKED]", value)
        if isinstance(value, dict):
            return {redact(key): redact(item) for key, item in value.items()}
        if isinstance(value, list):
            return [redact(item) for item in value]
        return value

    return redact(data)


def redact_diagnostics(text: str, credentials: Collection[str]) -> str:
    """Mask raw and escaped forms of credentials rendered in logs or tracebacks."""
    variants = set(credentials)
    for value in credentials:
        variants.update((repr(value)[1:-1], json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]))
    return redact_credentials(text, variants)
