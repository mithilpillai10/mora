"""Read the downstream environment allowlist and redact credentials at output boundaries."""

from __future__ import annotations

from collections.abc import Collection
import json
import os
import re
from threading import Lock
from typing import Any

import config


_FILE_PEM_SECRETS: set[str] = set()
_FILE_PEM_LOCK = Lock()


def _pem_secrets(pem: str) -> set[str]:
    lines = (line.strip() for line in pem.splitlines())
    return {pem} | {line for line in lines if line and not line.startswith("-----")}


def register_checkpoint_pem(pem: str) -> None:
    """Protect a loaded file-backed key for gateway logs and shutdown diagnostics."""
    with _FILE_PEM_LOCK:
        _FILE_PEM_SECRETS.update(_pem_secrets(pem))


def checkpoint_secret_env_names(token_env: str | None = None) -> frozenset[str]:
    """Identify names reserved for checkpoint secrets in the current process."""
    names = {config.CHECKPOINT_PRIVATE_KEY_PEM_ENV, config.CHECKPOINT_WEBHOOK_TOKEN_ENV}
    custom_name = token_env or os.getenv(config.CHECKPOINT_WEBHOOK_TOKEN_NAME_ENV)
    if custom_name:
        names.add(custom_name)
    return frozenset(name.upper() if os.name == "nt" else name for name in names)


def _checkpoint_environment_credentials(token_env: str | None = None) -> set[str]:
    values = {value for name in checkpoint_secret_env_names(token_env) if (value := os.getenv(name))}
    if pem := os.getenv(config.CHECKPOINT_PRIVATE_KEY_PEM_ENV):
        values.update(_pem_secrets(pem))
    return values


def checkpoint_credentials(token_env: str | None = None) -> frozenset[str]:
    """Protect checkpoint tokens and both whole and line-wrapped PEM values."""
    values = _checkpoint_environment_credentials(token_env)
    with _FILE_PEM_LOCK:
        values.update(_FILE_PEM_SECRETS)
    return frozenset(values)


def opted_in_environment() -> dict[str, str]:
    """Read only existing variables named in the comma-separated allowlist."""
    names = (item.strip() for item in os.getenv(config.PASSTHROUGH_ENV_VAR, "").split(","))
    reserved = checkpoint_secret_env_names()
    return {
        (name.upper() if os.name == "nt" else name): os.environ[name]
        for name in names
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) and name in os.environ
        and (name.upper() if os.name == "nt" else name) not in reserved
    }


def passthrough_credentials(overrides: dict[str, str]) -> frozenset[str]:
    """Protect every explicitly injected value and reserved checkpoint environment secret."""
    if os.name == "nt":
        overrides = {name.upper(): value for name, value in overrides.items()}
    injected = opted_in_environment() | overrides
    return frozenset({value for value in injected.values() if value} | _checkpoint_environment_credentials())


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
